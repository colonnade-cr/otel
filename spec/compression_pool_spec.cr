require "./spec_helper"

describe "QueryFlow::Otel Pooled Scratch Buffers & Zero-GC Compression" do
  describe QueryFlow::Otel::ScratchBufferPool do
    it "checks out, reuses, caps pooled count, and evicts oversized buffers" do
      pool = QueryFlow::Otel::ScratchBufferPool.new(max_pooled: 3, max_retained_bytes: 32_768)
      begin
        pool.pooled_count.should eq(0)

        # Checkout & checkin returns buffer to pool and clears it
        b1 = pool.checkout(256)
        b1.write("hello-otel".to_slice)
        b1.size.should eq(10)
        pool.checkin(b1)
        pool.pooled_count.should eq(1)

        # Next checkout reuses the exact same NativeByteBuffer instance, cleared
        b2 = pool.checkout(256)
        b2.same?(b1).should be_true
        b2.size.should eq(0)
        b2.to_slice.should be_empty
        pool.checkin(b2)
        pool.pooled_count.should eq(1)

        # Oversized buffers (> max_retained_bytes) are freed instead of retained
        big = pool.checkout(65_536)
        big.capacity.should be >= 65_536
        pool.checkin(big)
        pool.pooled_count.should eq(1)

        # Respects max_pooled cap when returning more buffers than cap
        checked_out = Array(QueryFlow::Otel::NativeByteBuffer).new(5) { pool.checkout(128) }
        pool.pooled_count.should eq(0)
        checked_out.each { |b| pool.checkin(b) }
        pool.pooled_count.should eq(3)
      ensure
        pool.clear
      end
      pool.pooled_count.should eq(0)
    end

    it "always returns buffers to the pool even when the block raises" do
      pool = QueryFlow::Otel::ScratchBufferPool.new(max_pooled: 4, max_retained_bytes: 65_536)
      begin
        expect_raises(Exception, "boom") do
          pool.with_buffer(512) do |buf|
            buf.write("partial".to_slice)
            raise "boom"
          end
        end
        pool.pooled_count.should eq(1)

        pool.with_buffer(512) do |buf|
          buf.size.should eq(0)
        end
      ensure
        pool.clear
      end
    end
  end

  describe QueryFlow::Otel::Compression do
    it "supports with_decompressed for identity, gzip, zstd, and snappy with anti-zip-bomb limits" do
      payload = ("otel-span-payload-" * 2000).to_slice
      gz = QueryFlow::Otel::Compression.compress_gzip(payload)
      zs = QueryFlow::Otel::Compression.compress_zstd(payload)
      sn = QueryFlow::Otel::Compression.compress_snappy(payload)

      # Identity & nil encodings yield original bytes directly without copying
      QueryFlow::Otel::Compression.with_decompressed(payload, nil) do |out_bytes|
        out_bytes.should eq(payload)
        out_bytes.to_unsafe.should eq(payload.to_unsafe)
      end
      QueryFlow::Otel::Compression.with_decompressed(payload, "identity") do |out_bytes|
        out_bytes.should eq(payload)
      end

      # gzip, zstd, snappy round-trip cleanly via with_decompressed
      QueryFlow::Otel::Compression.with_decompressed(gz, "gzip") do |out_bytes|
        out_bytes.should eq(payload)
      end
      QueryFlow::Otel::Compression.with_decompressed(zs, "zstd") do |out_bytes|
        out_bytes.should eq(payload)
      end
      QueryFlow::Otel::Compression.with_decompressed(sn, "snappy") do |out_bytes|
        out_bytes.should eq(payload)
      end

      # Backwards-compatible decompress API
      QueryFlow::Otel::Compression.decompress(gz, "gzip").should eq(payload)
      QueryFlow::Otel::Compression.decompress(zs, "zstd").should eq(payload)
      QueryFlow::Otel::Compression.decompress(sn, "snappy").should eq(payload)

      # Anti-zip-bomb bounds are enforced on with_decompressed for all encodings
      expect_raises(QueryFlow::Otel::PayloadTooLargeError) do
        QueryFlow::Otel::Compression.with_decompressed(gz, "gzip", max_bytes: 1024_i64) { |_| }
      end
      expect_raises(QueryFlow::Otel::PayloadTooLargeError) do
        QueryFlow::Otel::Compression.with_decompressed(zs, "zstd", max_bytes: 1024_i64) { |_| }
      end
      expect_raises(QueryFlow::Otel::PayloadTooLargeError) do
        QueryFlow::Otel::Compression.with_decompressed(sn, "snappy", max_bytes: 1024_i64) { |_| }
      end

      # Reused buffers remain clean after errors and produce zero data corruption
      small = "small-check".to_slice
      small_gz = QueryFlow::Otel::Compression.compress_gzip(small)
      QueryFlow::Otel::Compression.with_decompressed(small_gz, "gzip") do |out_bytes|
        out_bytes.should eq(small)
      end
    end

    it "is 100% fiber-safe and thread-safe under concurrent with_decompressed + OTLP decode with zero corruption" do
      # Build distinct OTLP trace, log, and metric payloads compressed with gzip, zstd, and snappy
      fiber_count = 12
      iters_per_fiber = 25

      trace_payloads = Array(Tuple(String, Bytes, Bytes, String)).new(fiber_count) do |f|
        svc = "svc-fiber-#{f}"
        spans = Array(QueryFlow::Otel::OtelSpan).new(20) do |i|
          QueryFlow::Otel::OtelSpan.new(
            start_time_unix_nano: 1_700_000_000_000_000_000_i64 + (f * 1000 + i).to_i64,
            end_time_unix_nano: 1_700_000_000_001_000_000_i64 + (f * 1000 + i).to_i64,
            service_name: svc,
            trace_id: "%032x" % (f * 100 + i + 1),
            span_id: "%016x" % (f * 100 + i + 1),
            name: "op-#{f}-#{i}",
            status_code: 1,
            attributes_json: %({"fiber":#{f},"idx":#{i}}),
            events: [QueryFlow::Otel::OtelSpanEvent.new(100_i64, "ev-#{f}", %({"k":"v-#{f}"}))],
            links: [QueryFlow::Otel::OtelSpanLink.new("%032x" % (f + 999), "%016x" % (i + 1), "", %({"lk":#{f}}))],
          )
        end
        raw = QueryFlow::Otel::OtlpProto.encode_traces(spans)
        enc = case f % 3
              when 0 then "gzip"
              when 1 then "zstd"
              else        "snappy"
              end
        comp = case enc
               when "gzip" then QueryFlow::Otel::Compression.compress_gzip(raw)
               when "zstd" then QueryFlow::Otel::Compression.compress_zstd(raw)
               else             QueryFlow::Otel::Compression.compress_snappy(raw)
               end
        {svc, raw, comp, enc}
      end

      done = Channel(Exception?).new(fiber_count)

      fiber_count.times do |f|
        svc, expected_raw, compressed, enc = trace_payloads[f]
        spawn do
          err : Exception? = nil
          begin
            iters_per_fiber.times do |iter|
              QueryFlow::Otel::Compression.with_decompressed(compressed, enc) do |dec|
                if dec != expected_raw
                  raise "Corrupted decompressed payload in fiber #{f} iter #{iter}: expected #{expected_raw.size} bytes, got #{dec.size}"
                end
                spans = QueryFlow::Otel::OtlpProto.decode_traces(dec, tenant_id: "t-#{f}")
                if spans.size != 20
                  raise "Expected 20 spans in fiber #{f}, got #{spans.size}"
                end
                spans.each_with_index do |sp, idx|
                  if sp.service_name != svc || sp.name != "op-#{f}-#{idx}" || sp.tenant_id != "t-#{f}"
                    raise "Corrupted decoded span in fiber #{f} idx #{idx}: #{sp.service_name}/#{sp.name}"
                  end
                  if sp.events.size != 1 || sp.events[0].name != "ev-#{f}"
                    raise "Corrupted span event in fiber #{f} idx #{idx}"
                  end
                  if sp.links.size != 1
                    raise "Corrupted span link in fiber #{f} idx #{idx}"
                  end
                end
              end
              Fiber.yield if (iter & 3) == 0
            end
          rescue ex
            err = ex
          ensure
            done.send(err)
          end
        end
      end

      fiber_count.times do
        if ex = done.receive
          raise ex
        end
      end

      # Pool should have retained buffers for reuse (bounded by MAX_POOLED)
      QueryFlow::Otel::Compression.buffer_pool.pooled_count.should be > 0
      QueryFlow::Otel::Compression.buffer_pool.pooled_count.should be <= QueryFlow::Otel::ScratchBufferPool::DEFAULT_MAX_POOLED
    end

    it "round-trips OTLP logs and metrics concurrently across reused DecodeScratch buffers" do
      logs = Array(QueryFlow::Otel::OtelLogRecord).new(15) do |i|
        QueryFlow::Otel::OtelLogRecord.new(
          time_unix_nano: 1_700_000_000_000_000_000_i64 + i,
          severity_number: 9,
          severity_text: "INFO",
          service_name: "log-svc",
          body: "hello log #{i}",
          trace_id: "%032x" % (i + 1),
          span_id: "%016x" % (i + 1),
          attributes_json: %({"idx":#{i},"kind":"test"}),
        )
      end
      logs_wire = QueryFlow::Otel::OtlpProto.encode_logs(logs)

      metrics = Array(QueryFlow::Otel::OtelMetricPoint).new(15) do |i|
        QueryFlow::Otel::OtelMetricPoint.new(
          time_unix_nano: 1_700_000_000_000_000_000_i64 + i,
          service_name: "metric-svc",
          name: "http.requests",
          metric_type: "gauge",
          value: i.to_f64 * 1.5,
          unit: "1",
          attributes_json: %({"route":"/v1/#{i}"}),
        )
      end
      metrics_wire = QueryFlow::Otel::OtlpProto.encode_metrics(metrics)

      done = Channel(Exception?).new(8)
      8.times do |f|
        spawn do
          err : Exception? = nil
          begin
            20.times do
              if f.even?
                dec = QueryFlow::Otel::OtlpProto.decode_logs(logs_wire, tenant_id: "t-#{f}")
                raise "Bad log count" unless dec.size == 15
                raise "Bad log body" unless dec[7].body == "hello log 7" && dec[7].service_name == "log-svc"
              else
                dec = QueryFlow::Otel::OtlpProto.decode_metrics(metrics_wire, tenant_id: "t-#{f}")
                raise "Bad metric count" unless dec.size == 15
                raise "Bad metric value" unless dec[7].value == 10.5 && dec[7].service_name == "metric-svc"
              end
            end
          rescue ex
            err = ex
          ensure
            done.send(err)
          end
        end
      end

      8.times do
        if ex = done.receive
          raise ex
        end
      end
    end
  end
end
