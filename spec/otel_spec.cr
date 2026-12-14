require "./spec_helper"

private def read_strings(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(String?)
  result = [] of String?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Utf8ViewArray)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

private def read_i64s(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(Int64?)
  result = [] of Int64?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Int64Array)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

private def read_i32s(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(Int32?)
  result = [] of Int32?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Int32Array)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

private def read_f64s(batches : Array(Querious::Columnar::RecordBatch), col_name : String) : Array(Float64?)
  result = [] of Float64?
  batches.each do |b|
    arr = b[col_name].as(Querious::Columnar::Float64Array)
    if sel = b.selection
      sel.length.times { |i| result << arr[sel[i].to_i32] }
    else
      b.row_count.times { |i| result << arr[i] }
    end
  end
  result
end

describe "Querious OpenTelemetry (querious-otel)" do
  describe "OtlpProto wire codecs" do
    it "round-trips ExportLogsServiceRequest via official OTLP Protobuf" do
      logs = [
        Querious::Otel::OtelLogRecord.new(
          time_unix_nano: 1_700_000_001_000_000_000_i64,
          severity_number: 17,
          severity_text: "ERROR",
          service_name: "checkout-api",
          body: "Payment gateway timeout",
          trace_id: "0102030405060708090a0b0c0d0e0f10",
          span_id: "1122334455667788",
          attributes_json: %({"http.status_code":504,"retry":true,"region":"us-east-1"}),
        ),
        Querious::Otel::OtelLogRecord.new(
          time_unix_nano: 1_700_000_002_000_000_000_i64,
          severity_number: 9,
          severity_text: "INFO",
          service_name: "auth-service",
          body: "Token issued",
          trace_id: "a1a2a3a4a5a6a7a8a9aaabacadaeafb0",
          span_id: "0102030405060708",
          attributes_json: "{}",
        ),
      ]

      wire = Querious::Otel::OtlpProto.encode_logs(logs)
      wire.size.should be > 0

      decoded = Querious::Otel::OtlpProto.decode_logs(wire)
      decoded.size.should eq(2)

      by_svc = decoded.index_by(&.service_name)
      c = by_svc["checkout-api"]
      c.time_unix_nano.should eq(1_700_000_001_000_000_000_i64)
      c.severity_number.should eq(17)
      c.severity_text.should eq("ERROR")
      c.body.should eq("Payment gateway timeout")
      c.trace_id.should eq("0102030405060708090a0b0c0d0e0f10")
      c.span_id.should eq("1122334455667788")
      attrs = JSON.parse(c.attributes_json)
      attrs["http.status_code"].as_i64.should eq(504_i64)
      attrs["retry"].as_bool.should be_true
      attrs["region"].as_s.should eq("us-east-1")

      a = by_svc["auth-service"]
      a.severity_number.should eq(9)
      a.severity_text.should eq("INFO")
      a.body.should eq("Token issued")
      a.attributes_json.should eq("{}")
    end

    it "round-trips ExportMetricsServiceRequest (Gauge and Sum) via official OTLP Protobuf" do
      points = [
        Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: 1_700_000_010_000_000_000_i64,
          service_name: "checkout-api",
          name: "http.server.active_requests",
          metric_type: "gauge",
          value: 42.5,
          unit: "{requests}",
          attributes_json: %({"route":"/checkout"}),
        ),
        Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: 1_700_000_011_000_000_000_i64,
          service_name: "checkout-api",
          name: "http.server.request_count",
          metric_type: "sum",
          value: 1200.0,
          unit: "{requests}",
          attributes_json: %({"method":"POST","status":200}),
        ),
        Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: 1_700_000_012_000_000_000_i64,
          service_name: "worker-pool",
          name: "queue.depth",
          metric_type: "gauge",
          value: 0.0,
          unit: "{items}",
          attributes_json: "{}",
        ),
      ]

      wire = Querious::Otel::OtlpProto.encode_metrics(points)
      wire.size.should be > 0

      decoded = Querious::Otel::OtlpProto.decode_metrics(wire)
      decoded.size.should eq(3)

      by_name = decoded.index_by(&.name)
      g = by_name["http.server.active_requests"]
      g.service_name.should eq("checkout-api")
      g.metric_type.should eq("gauge")
      g.value.should be_close(42.5, 1e-9)
      g.unit.should eq("{requests}")
      JSON.parse(g.attributes_json)["route"].as_s.should eq("/checkout")

      s = by_name["http.server.request_count"]
      s.service_name.should eq("checkout-api")
      s.metric_type.should eq("sum")
      s.value.should be_close(1200.0, 1e-9)
      JSON.parse(s.attributes_json)["status"].as_i64.should eq(200_i64)

      z = by_name["queue.depth"]
      z.service_name.should eq("worker-pool")
      z.metric_type.should eq("gauge")
      z.value.should eq(0.0)
    end

    it "round-trips ExportTraceServiceRequest via official OTLP Protobuf" do
      spans = [
        Querious::Otel::OtelSpan.new(
          start_time_unix_nano: 1_700_000_100_000_000_000_i64,
          end_time_unix_nano: 1_700_000_100_085_000_000_i64,
          service_name: "api-gateway",
          trace_id: "abcdef0123456789abcdef0123456789",
          span_id: "1111222233334444",
          parent_span_id: "",
          name: "POST /v1/orders",
          status_code: 1,
          attributes_json: %({"http.method":"POST","latency_bucket":"slow"}),
        ),
        Querious::Otel::OtelSpan.new(
          start_time_unix_nano: 1_700_000_100_010_000_000_i64,
          end_time_unix_nano: 1_700_000_100_070_000_000_i64,
          service_name: "db-proxy",
          trace_id: "abcdef0123456789abcdef0123456789",
          span_id: "5555666677778888",
          parent_span_id: "1111222233334444",
          name: "SELECT orders",
          status_code: 2,
          attributes_json: %({"db.system":"postgresql"}),
        ),
      ]

      wire = Querious::Otel::OtlpProto.encode_traces(spans)
      wire.size.should be > 0

      decoded = Querious::Otel::OtlpProto.decode_traces(wire)
      decoded.size.should eq(2)

      by_span = decoded.index_by(&.span_id)
      root = by_span["1111222233334444"]
      root.service_name.should eq("api-gateway")
      root.trace_id.should eq("abcdef0123456789abcdef0123456789")
      root.parent_span_id.should eq("")
      root.name.should eq("POST /v1/orders")
      root.duration_ns.should eq(85_000_000_i64)
      root.status_code.should eq(1)
      JSON.parse(root.attributes_json)["http.method"].as_s.should eq("POST")

      child = by_span["5555666677778888"]
      child.service_name.should eq("db-proxy")
      child.parent_span_id.should eq("1111222233334444")
      child.duration_ns.should eq(60_000_000_i64)
      child.status_code.should eq(2)
      JSON.parse(child.attributes_json)["db.system"].as_s.should eq("postgresql")
    end

    it "decodes OTLP/JSON payloads for logs, metrics, and traces" do
      logs_json = <<-JSON
      {
        "resourceLogs": [{
          "resource": {
            "attributes": [{"key": "service.name", "value": {"stringValue": "billing"}}]
          },
          "scopeLogs": [{
            "logRecords": [{
              "timeUnixNano": "1700000005000000000",
              "severityNumber": "SEVERITY_NUMBER_ERROR",
              "severityText": "ERROR",
              "body": {"stringValue": "Invoice failed"},
              "traceId": "00112233445566778899aabbccddeeff",
              "spanId": "0011223344556677",
              "attributes": [{"key": "attempt", "value": {"intValue": "3"}}]
            }]
          }]
        }]
      }
      JSON

      logs = Querious::Otel::OtlpProto.decode_logs_json(logs_json)
      logs.size.should eq(1)
      logs[0].service_name.should eq("billing")
      logs[0].severity_number.should eq(17)
      logs[0].body.should eq("Invoice failed")
      JSON.parse(logs[0].attributes_json)["attempt"].as_i64.should eq(3_i64)

      metrics_json = <<-JSON
      {
        "resourceMetrics": [{
          "resource": {
            "attributes": [{"key": "service.name", "value": {"stringValue": "billing"}}]
          },
          "scopeMetrics": [{
            "metrics": [
              {
                "name": "cpu.utilization",
                "unit": "1",
                "gauge": {
                  "dataPoints": [{
                    "timeUnixNano": "1700000006000000000",
                    "asDouble": 0.72,
                    "attributes": [{"key": "core", "value": {"intValue": 0}}]
                  }]
                }
              },
              {
                "name": "invoices.processed",
                "unit": "{invoices}",
                "sum": {
                  "dataPoints": [{
                    "timeUnixNano": "1700000007000000000",
                    "asInt": "250"
                  }]
                }
              }
            ]
          }]
        }]
      }
      JSON

      metrics = Querious::Otel::OtlpProto.decode_metrics_json(metrics_json)
      metrics.size.should eq(2)
      metrics[0].name.should eq("cpu.utilization")
      metrics[0].metric_type.should eq("gauge")
      metrics[0].value.should be_close(0.72, 1e-9)
      metrics[1].name.should eq("invoices.processed")
      metrics[1].metric_type.should eq("sum")
      metrics[1].value.should be_close(250.0, 1e-9)

      traces_json = <<-JSON
      {
        "resourceSpans": [{
          "resource": {
            "attributes": [{"key": "service.name", "value": {"stringValue": "billing"}}]
          },
          "scopeSpans": [{
            "spans": [{
              "traceId": "deadbeefdeadbeefdeadbeefdeadbeef",
              "spanId": "1234567890abcdef",
              "parentSpanId": "",
              "name": "charge_card",
              "startTimeUnixNano": "1700000010000000000",
              "endTimeUnixNano": "1700000010120000000",
              "status": {"code": "STATUS_CODE_ERROR"},
              "attributes": [{"key": "provider", "value": {"stringValue": "stripe"}}]
            }]
          }]
        }]
      }
      JSON

      spans = Querious::Otel::OtlpProto.decode_traces_json(traces_json)
      spans.size.should eq(1)
      spans[0].service_name.should eq("billing")
      spans[0].duration_ns.should eq(120_000_000_i64)
      spans[0].status_code.should eq(2)
      JSON.parse(spans[0].attributes_json)["provider"].as_s.should eq("stripe")
    end

    it "handles sfixed64 as_int metric points, observed_time_unix_nano fallback, and empty payloads" do
      # Construct raw OTLP NumberDataPoint using field 6 (as_int sfixed64)
      dp = Querious::Otel::WireWriter.new
      dp.write_fixed64_field(3, 1_700_000_500_000_000_000_i64)
      dp.write_sfixed64_field(6, -42_i64)

      sum_w = Querious::Otel::WireWriter.new
      sum_w.write_message_field(1, dp.to_slice)
      sum_w.write_varint_field(2, 2)

      metric_w = Querious::Otel::WireWriter.new
      metric_w.write_string_field(1, "delta.balance")
      metric_w.write_string_field(3, "USD")
      metric_w.write_message_field(7, sum_w.to_slice)

      sm_w = Querious::Otel::WireWriter.new
      sm_w.write_message_field(2, metric_w.to_slice)

      rm_w = Querious::Otel::WireWriter.new
      rm_w.write_message_field(2, sm_w.to_slice)

      req_w = Querious::Otel::WireWriter.new
      req_w.write_message_field(1, rm_w.to_slice)

      pts = Querious::Otel::OtlpProto.decode_metrics(req_w.to_slice)
      pts.size.should eq(1)
      pts[0].name.should eq("delta.balance")
      pts[0].metric_type.should eq("sum")
      pts[0].value.should be_close(-42.0, 1e-9)
      pts[0].unit.should eq("USD")

      # Construct LogRecord with observed_time_unix_nano (field 11) and no time_unix_nano
      lr = Querious::Otel::WireWriter.new
      lr.write_fixed64_field(11, 1_700_000_999_000_000_000_i64)
      lr.write_varint_field(2, 13)
      lr.write_string_field(3, "WARN")
      sl = Querious::Otel::WireWriter.new
      sl.write_message_field(2, lr.to_slice)
      rl = Querious::Otel::WireWriter.new
      rl.write_message_field(2, sl.to_slice)
      lreq = Querious::Otel::WireWriter.new
      lreq.write_message_field(1, rl.to_slice)

      logs = Querious::Otel::OtlpProto.decode_logs(lreq.to_slice)
      logs.size.should eq(1)
      logs[0].time_unix_nano.should eq(1_700_000_999_000_000_000_i64)
      logs[0].severity_number.should eq(13)

      # Empty payloads decode cleanly to empty arrays
      Querious::Otel::OtlpProto.decode_logs(Bytes.empty).should be_empty
      Querious::Otel::OtlpProto.decode_metrics(Bytes.empty).should be_empty
      Querious::Otel::OtlpProto.decode_traces(Bytes.empty).should be_empty
      Querious::Otel::OtlpProto.decode_logs_json("{}").should be_empty
      Querious::Otel::OtlpProto.decode_metrics_json("{}").should be_empty
      Querious::Otel::OtlpProto.decode_traces_json("{}").should be_empty
    end
  end

  describe "OtelIngestHub & off-GC memory hygiene" do
    it "releases undrained batches cleanly on finish(drain: true) / close with zero leaks" do
      with_checked_pool do |pool|
        hub = Querious::Otel::OtelIngestHub.new(pool: pool, channel_capacity: 16)
        hub.push_logs([
          Querious::Otel::OtelLogRecord.new(time_unix_nano: 1_i64, service_name: "svc-a", body: "hello"),
        ]).should eq(1_i64)
        hub.push_metrics([
          Querious::Otel::OtelMetricPoint.new(time_unix_nano: 1_i64, service_name: "svc-a", name: "m", value: 1.5),
        ]).should eq(1_i64)
        hub.push_traces([
          Querious::Otel::OtelSpan.new(start_time_unix_nano: 10_i64, end_time_unix_nano: 20_i64, service_name: "svc-a", name: "op"),
        ]).should eq(1_i64)
        hub.push_watermark(100_i64)

        pool.used_bytes.should be > 0_i64

        hub.finish(drain: true)
        hub.finished?.should be_true
        hub.closed?.should be_true

        # Pushing after finish must not leak
        hub.push_logs([
          Querious::Otel::OtelLogRecord.new(time_unix_nano: 2_i64, service_name: "svc-a", body: "dropped"),
        ]).should eq(0_i64)
      end
    end
  end

  describe "OtlpHttpReceiver live HTTP ingestion & SQL querying" do
    it "ingests POST /v1/logs (Protobuf), POST /v1/metrics (Protobuf & JSON), and POST /v1/traces (Protobuf) and queries with SQL" do
      with_checked_pool do |pool|
        env = Querious::RuntimeEnv.new(memory_pool: pool)
        session = Querious::Session.new(env)
        hub = Querious::Otel::OtelIngestHub.new(pool: pool, channel_capacity: 32)
        hub.register_tables(session)

        receiver = Querious::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
        port = receiver.start
        port.should be > 0

        begin
          # 1. POST /v1/logs (Protobuf)
          logs_payload = Querious::Otel::OtlpProto.encode_logs([
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 1_700_000_001_000_000_000_i64,
              severity_number: 17,
              severity_text: "ERROR",
              service_name: "checkout",
              body: "db timeout",
              trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              span_id: "1111111111111111",
            ),
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 1_700_000_002_000_000_000_i64,
              severity_number: 21,
              severity_text: "FATAL",
              service_name: "checkout",
              body: "panic in handler",
              trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              span_id: "2222222222222222",
            ),
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 1_700_000_003_000_000_000_i64,
              severity_number: 9,
              severity_text: "INFO",
              service_name: "checkout",
              body: "health ok",
            ),
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 1_700_000_004_000_000_000_i64,
              severity_number: 17,
              severity_text: "ERROR",
              service_name: "payments",
              body: "card declined",
            ),
          ])

          res_logs = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf"},
            body: logs_payload,
          )
          res_logs.status_code.should eq(200)

          # 2. POST /v1/metrics (Protobuf)
          metrics_proto = Querious::Otel::OtlpProto.encode_metrics([
            Querious::Otel::OtelMetricPoint.new(
              time_unix_nano: 1_700_000_010_000_000_000_i64,
              service_name: "checkout",
              name: "http.latency_ms",
              metric_type: "gauge",
              value: 20.0,
              unit: "ms",
            ),
            Querious::Otel::OtelMetricPoint.new(
              time_unix_nano: 1_700_000_011_000_000_000_i64,
              service_name: "checkout",
              name: "http.latency_ms",
              metric_type: "gauge",
              value: 40.0,
              unit: "ms",
            ),
          ])
          res_m1 = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/metrics",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf"},
            body: metrics_proto,
          )
          res_m1.status_code.should eq(200)

          # 3. POST /v1/metrics (JSON)
          metrics_json = <<-JSON
          {
            "resourceMetrics": [{
              "resource": {
                "attributes": [{"key": "service.name", "value": {"stringValue": "payments"}}]
              },
              "scopeMetrics": [{
                "metrics": [{
                  "name": "http.latency_ms",
                  "unit": "ms",
                  "gauge": {
                    "dataPoints": [
                      {"timeUnixNano": "1700000012000000000", "asDouble": 100.0},
                      {"timeUnixNano": "1700000013000000000", "asDouble": 200.0}
                    ]
                  }
                }]
              }]
            }]
          }
          JSON
          res_m2 = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/metrics",
            headers: HTTP::Headers{"Content-Type" => "application/json; charset=utf-8"},
            body: metrics_json,
          )
          res_m2.status_code.should eq(200)
          res_m2.body.should eq("{}")

          # 4. POST /v1/traces (Protobuf)
          traces_proto = Querious::Otel::OtlpProto.encode_traces([
            Querious::Otel::OtelSpan.new(
              start_time_unix_nano: 1_700_000_020_000_000_000_i64,
              end_time_unix_nano: 1_700_000_020_015_000_000_i64,
              service_name: "checkout",
              trace_id: "0102030405060708090a0b0c0d0e0f10",
              span_id: "aaaabbbbccccdddd",
              name: "fast_cache_lookup",
              status_code: 1,
            ),
            Querious::Otel::OtelSpan.new(
              start_time_unix_nano: 1_700_000_020_000_000_000_i64,
              end_time_unix_nano: 1_700_000_020_090_000_000_i64,
              service_name: "checkout",
              trace_id: "0102030405060708090a0b0c0d0e0f10",
              span_id: "1111222233334444",
              name: "slow_db_query",
              status_code: 2,
            ),
            Querious::Otel::OtelSpan.new(
              start_time_unix_nano: 1_700_000_020_000_000_000_i64,
              end_time_unix_nano: 1_700_000_020_150_000_000_i64,
              service_name: "payments",
              trace_id: "0102030405060708090a0b0c0d0e0f10",
              span_id: "5555666677778888",
              name: "charge_gateway",
              status_code: 1,
            ),
          ])
          res_t = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/traces",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf"},
            body: traces_proto,
          )
          res_t.status_code.should eq(200)

          # Verify error responses for invalid HTTP requests
          HTTP::Client.get("http://127.0.0.1:#{port}/v1/logs").status_code.should eq(405)
          HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "text/plain"},
            body: "bad",
          ).status_code.should eq(415)
          HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/json"},
            body: "{not-json",
          ).status_code.should eq(400)

          hub.logs_ingested.should eq(4_i64)
          hub.metrics_ingested.should eq(4_i64)
          hub.traces_ingested.should eq(3_i64)

          # Seal streams so bounded SQL aggregations complete cleanly
          hub.finish

          # Query 1: Error log counting grouped by service_name
          log_batches = session.collect(session.sql(
            "SELECT service_name, COUNT(*) AS err_count " \
            "FROM otel_logs WHERE severity_number >= 17 " \
            "GROUP BY service_name ORDER BY service_name"
          ))
          begin
            read_strings(log_batches, "service_name").should eq(["checkout", "payments"])
            read_i64s(log_batches, "err_count").should eq([2_i64, 1_i64])
          ensure
            log_batches.each(&.release)
          end

          # Query 2: Metrics aggregation across Protobuf + JSON ingested points
          metric_batches = session.collect(session.sql(
            "SELECT service_name, AVG(value) AS avg_ms, SUM(value) AS sum_ms " \
            "FROM otel_metrics GROUP BY service_name ORDER BY service_name"
          ))
          begin
            read_strings(metric_batches, "service_name").should eq(["checkout", "payments"])
            read_f64s(metric_batches, "avg_ms").should eq([30.0, 150.0])
            read_f64s(metric_batches, "sum_ms").should eq([60.0, 300.0])
          ensure
            metric_batches.each(&.release)
          end

          # Query 3: Trace latency filtering (>= 50ms) ordered by duration descending
          trace_batches = session.collect(session.sql(
            "SELECT service_name, name, duration_ns, status_code " \
            "FROM otel_traces WHERE duration_ns >= 50000000 ORDER BY duration_ns DESC"
          ))
          begin
            read_strings(trace_batches, "service_name").should eq(["payments", "checkout"])
            read_strings(trace_batches, "name").should eq(["charge_gateway", "slow_db_query"])
            read_i64s(trace_batches, "duration_ns").should eq([150_000_000_i64, 90_000_000_i64])
            read_i32s(trace_batches, "status_code").should eq([1, 2])
          ensure
            trace_batches.each(&.release)
          end
        ensure
          receiver.stop
          hub.close
        end
      end
    end

    it "streams live unbounded OTLP logs concurrently to a running SQL query until finish" do
      with_checked_pool do |pool|
        env = Querious::RuntimeEnv.new(memory_pool: pool)
        session = Querious::Session.new(env)
        hub = Querious::Otel::OtelIngestHub.new(pool: pool, channel_capacity: 8)
        hub.register_tables(session)

        receiver = Querious::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
        port = receiver.start

        begin
          done = Channel(Array(String?)).new(1)
          # Start a streaming SQL query while the hub is still unbounded (not finished)
          spawn do
            batches = session.collect(session.sql(
              "SELECT body FROM otel_logs WHERE severity_number >= 17"
            ))
            begin
              done.send(read_strings(batches, "body"))
            ensure
              batches.each(&.release)
            end
          end

          Fiber.yield

          payload1 = Querious::Otel::OtlpProto.encode_logs([
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 1_000_i64,
              severity_number: 9,
              service_name: "edge",
              body: "ignore info",
            ),
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 2_000_i64,
              severity_number: 17,
              service_name: "edge",
              body: "err-1",
            ),
          ])
          HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf"},
            body: payload1,
          ).status_code.should eq(200)

          hub.push_watermark(2_500_i64)

          payload2 = Querious::Otel::OtlpProto.encode_logs([
            Querious::Otel::OtelLogRecord.new(
              time_unix_nano: 3_000_i64,
              severity_number: 21,
              service_name: "edge",
              body: "err-2",
            ),
          ])
          HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf"},
            body: payload2,
          ).status_code.should eq(200)

          hub.finish
          bodies = done.receive
          bodies.should eq(["err-1", "err-2"])
        ensure
          receiver.stop
          hub.close
        end
      end
    end
  end

  describe "PrometheusExporter & OtlpMetricsExporter" do
    it "exports Querious QueryRegistry and MemoryPool metrics to Prometheus text and OTLP Protobuf" do
      with_checked_pool do |pool|
        env = Querious::RuntimeEnv.new(memory_pool: pool)
        session = Querious::Session.new(env)
        registry = Querious::Metrics::QueryRegistry.new

        schema = Querious::Columnar::Schema.new([
          Querious::Columnar::Field.new("dept", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("val", Querious::Columnar::DataType.int64, nullable: false),
        ])

        input_batch = Querious::Columnar::RecordBatch.new(schema, [
          Querious::Columnar::Utf8ViewArray.from_values(["eng", "eng", "sales"], pool: pool),
          Querious::Columnar::Int64Array.from_values([10_i64, 20_i64, 5_i64], pool: pool),
        ] of Querious::Columnar::ColumnArray)

        table = session.register_batches("items", schema, [input_batch])
        begin
          batches1, _, rec1 = registry.execute_with_metrics(
            session,
            "SELECT dept, SUM(val) AS total FROM items GROUP BY dept ORDER BY dept",
          )
          begin
            rec1.state.should eq("completed")
            rec1.output_rows.should eq(2_i64)
          ensure
            batches1.each(&.release)
          end

          batches2, _, rec2 = registry.execute_with_metrics(
            session,
            "SELECT dept FROM items WHERE val >= 10",
          )
          begin
            rec2.state.should eq("completed")
            rec2.output_rows.should eq(2_i64)
          ensure
            batches2.each(&.release)
          end

          # 1. Verify Prometheus text exposition format
          prom = Querious::Otel::PrometheusExporter.render(registry, pool)
          prom.should contain("# HELP querious_queries_total")
          prom.should contain("# TYPE querious_queries_total counter")
          prom.should contain(%(querious_queries_total{state="completed"} 2))
          prom.should contain("# TYPE querious_query_duration_seconds_total counter")
          prom.should contain("querious_query_output_rows_total 4")
          prom.should contain("# TYPE querious_operator_output_rows_total counter")
          prom.should contain(%(querious_operator_output_rows_total{operator="MemorySourceExec"}))
          prom.should contain("# TYPE querious_memory_pool_used_bytes gauge")
          prom.should contain("querious_memory_pool_used_bytes #{pool.used_bytes}")
          prom.should contain("# TYPE querious_memory_pool_slab_hit_rate gauge")
          prom.should contain("querious_memory_pool_slab_hit_rate ")

          # 2. Verify GET /metrics endpoint on OtlpHttpReceiver
          hub = Querious::Otel::OtelIngestHub.new(pool: pool)
          receiver = Querious::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0, registry: registry, pool: pool)
          port = receiver.start
          begin
            resp = HTTP::Client.get("http://127.0.0.1:#{port}/metrics")
            resp.status_code.should eq(200)
            resp.body.should contain(%(querious_queries_total{state="completed"} 2))
            resp.body.should contain("querious_memory_pool_slab_hit_rate ")
          ensure
            receiver.stop
            hub.close
          end

          # 3. Verify OtlpMetricsExporter round-trip via OtlpProto.decode_metrics
          proto_bytes = Querious::Otel::OtlpMetricsExporter.export_protobuf(registry, service_name: "querious-node-1")
          proto_bytes.size.should be > 0

          decoded = Querious::Otel::OtlpProto.decode_metrics(proto_bytes)
          decoded.size.should be >= 4
          decoded.all? { |p| p.service_name == "querious-node-1" }.should be_true

          q_total = decoded.find { |p| p.name == "querious.queries.total" }.not_nil!
          q_total.metric_type.should eq("sum")
          q_total.value.should be_close(2.0, 1e-9)
          JSON.parse(q_total.attributes_json)["state"].as_s.should eq("completed")

          q_rows = decoded.find { |p| p.name == "querious.query.output_rows" }.not_nil!
          q_rows.value.should be_close(4.0, 1e-9)

          # Re-ingest exported OTLP metrics into Querious itself and query via SQL!
          self_hub = Querious::Otel::OtelIngestHub.new(pool: pool)
          self_session = Querious::Session.new(env)
          self_hub.register_tables(self_session)
          begin
            self_hub.push_metrics(decoded)
            self_hub.finish

            q_batches = self_session.collect(self_session.sql(
              "SELECT name, value FROM otel_metrics WHERE name = 'querious.query.output_rows'"
            ))
            begin
              read_strings(q_batches, "name").should eq(["querious.query.output_rows"])
              read_f64s(q_batches, "value").should eq([4.0])
            ensure
              q_batches.each(&.release)
            end
          ensure
            self_hub.close
          end
        ensure
          table.release
        end
      end
    end
  end
end
