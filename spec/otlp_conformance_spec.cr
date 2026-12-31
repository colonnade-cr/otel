require "./spec_helper"

describe "OpenTelemetry 4-Signal Conformance (queryflow-otel)" do
  describe "Traces full spec & SemConv" do
    it "round-trips status_message, trace_state, flags, kind, events, links (+flags), schema_url, dropped counts, and SemConv attributes" do
      span = QueryFlow::Otel::OtelSpan.new(
        start_time_unix_nano: 1_700_000_000_000_000_000_i64,
        end_time_unix_nano: 1_700_000_000_250_000_000_i64,
        service_name: "llm-gateway",
        trace_id: "0102030405060708090a0b0c0d0e0f10",
        span_id: "aabbccddeeff0011",
        parent_span_id: "1122334455667788",
        name: "gen_ai.chat",
        status_code: 2,
        status_message: "rate limit exceeded",
        trace_state: "vendor1=val1,vendor2=val2",
        flags: 0x101_u32,
        kind: 3, # CLIENT
        attributes_json: {
        "gen_ai.system"        => "openai",
        "gen_ai.request.model" => "gpt-4o",
        "faas.invocation_id"   => "inv-99",
        "custom.tag"           => "keep",
      }.to_json,
        resource_attributes_json: {
          "service.name"   => "llm-gateway",
          "cloud.provider" => "aws",
          "host.name"      => "node-7",
          "container.id"   => "ctr-abc",
          "process.pid"    => 4242,
        }.to_json,
        scope_name: "queryflow.ai",
        scope_version: "1.2.3",
        schema_url: "https://opentelemetry.io/schemas/1.28.0",
        dropped_attributes_count: 2_u32,
        dropped_events_count: 1_u32,
        dropped_links_count: 3_u32,
        events: [
          QueryFlow::Otel::OtelSpanEvent.new(
            time_unix_nano: 1_700_000_000_100_000_000_i64,
            name: "exception",
            attributes_json: %({"exception.type":"RateLimitError"}),
            dropped_attributes_count: 1_u32,
          ),
        ],
        links: [
          QueryFlow::Otel::OtelSpanLink.new(
            trace_id: "ffeeddccbbaa99887766554433221100",
            span_id: "9988776655443322",
            trace_state: "linked=1",
            attributes_json: %({"link.role":"retry"}),
            dropped_attributes_count: 2_u32,
            flags: 0x01_u32,
          ),
        ],
      )

      wire = QueryFlow::Otel::OtlpProto.encode_traces([span])
      decoded = QueryFlow::Otel::OtlpProto.decode_traces(wire, tenant_id: "acme")
      decoded.size.should eq(1)
      d = decoded[0]

      d.tenant_id.should eq("acme")
      d.status_code.should eq(2)
      d.status_message.should eq("rate limit exceeded")
      d.trace_state.should eq("vendor1=val1,vendor2=val2")
      d.flags.should eq(0x101_u32)
      d.kind.should eq(3)
      d.schema_url.should eq("https://opentelemetry.io/schemas/1.28.0")
      d.scope_name.should eq("queryflow.ai")
      d.scope_version.should eq("1.2.3")
      d.dropped_attributes_count.should eq(2_u32)
      d.dropped_events_count.should eq(1_u32)
      d.dropped_links_count.should eq(3_u32)

      d.events.size.should eq(1)
      d.events[0].name.should eq("exception")
      d.events[0].dropped_attributes_count.should eq(1_u32)

      d.links.size.should eq(1)
      d.links[0].trace_id.should eq("ffeeddccbbaa99887766554433221100")
      d.links[0].trace_state.should eq("linked=1")
      d.links[0].flags.should eq(0x01_u32)

      semconv = d.semconv_attributes
      semconv["gen_ai.system"].as_s.should eq("openai")
      semconv["cloud.provider"].as_s.should eq("aws")
      semconv["host.name"].as_s.should eq("node-7")
      semconv["container.id"].as_s.should eq("ctr-abc")
      semconv["process.pid"].as_i64.should eq(4242_i64)
      semconv["faas.invocation_id"].as_s.should eq("inv-99")
      semconv.has_key?("custom.tag").should be_false
    end
  end

  describe "Metrics full spec: ZigZag ExponentialHistogram, Histogram, Summary, Exemplars, Series Identity" do
    it "round-trips ExponentialHistogram with negative ZigZag sint32 scale & offsets, zero_threshold, min/max, exemplars, and metadata" do
      ex = QueryFlow::Otel::OtelExemplar.new(
        time_unix_nano: 1_700_000_000_500_000_000_i64,
        value: 0.42,
        trace_id: "0102030405060708090a0b0c0d0e0f10",
        span_id: "1122334455667788",
        filtered_attributes_json: %({"http.route":"/pay"}),
      )

      exp_pt = QueryFlow::Otel::OtelMetricPoint.new(
        time_unix_nano: 1_700_000_001_000_000_000_i64,
        start_time_unix_nano: 1_700_000_000_000_000_000_i64,
        service_name: "checkout",
        name: "http.server.duration",
        metric_type: "exponential_histogram",
        unit: "s",
        description: "HTTP latency",
        metadata_json: %({"owner":"payments-team"}),
        aggregation_temporality: QueryFlow::Otel::OtlpProto::AGGREGATION_TEMPORALITY_DELTA,
        flags: 1_u32,
        count: 15_u64,
        sum: 4.75,
        min: 0.01,
        max: 1.8,
        scale: -2, # negative ZigZag sint32!
        zero_count: 2_u64,
        zero_threshold: 0.001,
        positive_offset: -5, # negative ZigZag sint32!
        positive_bucket_counts: [1_u64, 4_u64, 6_u64],
        negative_offset: -3,
        negative_bucket_counts: [2_u64],
        exemplars: [ex],
        attributes_json: %({"method":"POST"}),
        resource_attributes_json: %({"service.name":"checkout","k8s.pod.name":"checkout-pod-1"}),
      )

      sum_pt = QueryFlow::Otel::OtelMetricPoint.new(
        time_unix_nano: 1_700_000_001_000_000_000_i64,
        start_time_unix_nano: 1_700_000_000_000_000_000_i64,
        service_name: "checkout",
        name: "rpc.latency.summary",
        metric_type: "summary",
        unit: "ms",
        count: 100_u64,
        sum: 2500.0,
        quantile_values: [
          QueryFlow::Otel::OtelSummaryQuantile.new(0.5, 20.0),
          QueryFlow::Otel::OtelSummaryQuantile.new(0.99, 120.5),
        ],
      )

      wire = QueryFlow::Otel::OtlpProto.encode_metrics([exp_pt, sum_pt])
      decoded = QueryFlow::Otel::OtlpProto.decode_metrics(wire, tenant_id: "acme")
      decoded.size.should eq(2)

      by_name = decoded.index_by(&.name)
      eh = by_name["http.server.duration"]
      eh.metric_type.should eq("exponential_histogram")
      eh.scale.should eq(-2)
      eh.positive_offset.should eq(-5)
      eh.positive_bucket_counts.should eq([1_u64, 4_u64, 6_u64])
      eh.negative_offset.should eq(-3)
      eh.negative_bucket_counts.should eq([2_u64])
      eh.zero_count.should eq(2_u64)
      eh.zero_threshold.should eq(0.001)
      eh.min.should eq(0.01)
      eh.max.should eq(1.8)
      eh.start_time_unix_nano.should eq(1_700_000_000_000_000_000_i64)
      eh.aggregation_temporality.should eq(QueryFlow::Otel::OtlpProto::AGGREGATION_TEMPORALITY_DELTA)
      eh.flags.should eq(1_u32)
      JSON.parse(eh.metadata_json)["owner"].as_s.should eq("payments-team")
      eh.exemplars.size.should eq(1)
      eh.exemplars[0].trace_id.should eq("0102030405060708090a0b0c0d0e0f10")
      eh.exemplars[0].span_id.should eq("1122334455667788")

      sm = by_name["rpc.latency.summary"]
      sm.metric_type.should eq("summary")
      sm.quantile_values.size.should eq(2)
      sm.quantile_values[1].quantile.should eq(0.99)
      sm.quantile_values[1].value.should eq(120.5)
    end

    it "prevents multi-pod series collisions via resource_id in series_id and queries SeriesStore via SQL" do
      pod1 = QueryFlow::Otel::OtelMetricPoint.new(
        time_unix_nano: 100_i64,
        service_name: "api",
        name: "http_requests_total",
        value: 10.0,
        attributes_json: %({"b":"2","a":"1"}),
        resource_attributes_json: %({"service.name":"api","k8s.pod.name":"api-pod-1"}),
        tenant_id: "t1",
      )
      # Same attributes in different key order -> same series_id for same pod
      pod1_reordered = QueryFlow::Otel::OtelMetricPoint.new(
        time_unix_nano: 200_i64,
        service_name: "api",
        name: "http_requests_total",
        value: 20.0,
        attributes_json: %({"a":"1","b":"2"}),
        resource_attributes_json: %({"k8s.pod.name":"api-pod-1","service.name":"api"}),
        tenant_id: "t1",
      )
      # Different pod -> DIFFERENT resource_id and DIFFERENT series_id!
      pod2 = QueryFlow::Otel::OtelMetricPoint.new(
        time_unix_nano: 100_i64,
        service_name: "api",
        name: "http_requests_total",
        value: 15.0,
        attributes_json: %({"a":"1","b":"2"}),
        resource_attributes_json: %({"service.name":"api","k8s.pod.name":"api-pod-2"}),
        tenant_id: "t1",
      )

      pod1.series_id.should eq(pod1_reordered.series_id)
      pod1.resource_id.should_not eq(pod2.resource_id)
      pod1.series_id.should_not eq(pod2.series_id)

      with_checked_pool do |pool|
        store = QueryFlow::Otel::SeriesStore.new(max_series_per_tenant: 2_i64)
        store.record(pod1).should be_true
        store.record(pod1_reordered).should be_true
        store.record(pod2).should be_true
        store.series_count("t1").should eq(2_i64)

        # 3rd unique series exceeds cardinality cap
        pod3 = QueryFlow::Otel::OtelMetricPoint.new(
          time_unix_nano: 300_i64,
          service_name: "api",
          name: "http_requests_total",
          value: 5.0,
          attributes_json: %({"a":"1","b":"2"}),
          resource_attributes_json: %({"service.name":"api","k8s.pod.name":"api-pod-3"}),
          tenant_id: "t1",
        )
        store.record(pod3, raise_on_cap: false).should be_false

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        session.register_table("otel_series", store)
        batches = session.collect(session.sql("SELECT COUNT(*) AS cnt FROM otel_series WHERE tenant_id = 't1'"))
        begin
          batches[0]["cnt"].as(Arrow::Int64Array)[0].should eq(2_i64)
        ensure
          batches.each(&.release)
        end
      end
    end
  end

  describe "Logs full spec: structured AnyValue body, observed_time, event_name, trace_flags, all severity sub-levels" do
    it "preserves structured body_type/body_json, observed_time_unix_nano, event_name, trace_flags, and severity sub-levels" do
      json_payload = <<-JSON
      {
        "resourceLogs": [{
          "resource": {
            "attributes": [{"key": "service.name", "value": {"stringValue": "audit"}}]
          },
          "schemaUrl": "https://opentelemetry.io/schemas/1.28.0",
          "scopeLogs": [{
            "scope": {"name": "audit.events", "version": "2.0"},
            "logRecords": [
              {
                "timeUnixNano": "1700000001000000000",
                "observedTimeUnixNano": "1700000001000500000",
                "severityNumber": "SEVERITY_NUMBER_WARN3",
                "severityText": "WARN3",
                "eventName": "user.login.failed",
                "flags": 1,
                "droppedAttributesCount": 4,
                "body": {
                  "kvlistValue": {
                    "values": [
                      {"key": "attempts", "value": {"intValue": "5"}},
                      {"key": "locked", "value": {"boolValue": true}}
                    ]
                  }
                }
              },
              {
                "timeUnixNano": "1700000002000000000",
                "severityNumber": "SEVERITY_NUMBER_FATAL4",
                "body": {"stringValue": "crash"}
              }
            ]
          }]
        }]
      }
      JSON

      logs = QueryFlow::Otel::OtlpProto.decode_logs_json(json_payload, tenant_id: "acme")
      logs.size.should eq(2)
      l0 = logs[0]
      l0.time_unix_nano.should eq(1_700_000_001_000_000_000_i64)
      l0.observed_time_unix_nano.should eq(1_700_000_001_000_500_000_i64)
      l0.severity_number.should eq(15) # WARN3
      l0.event_name.should eq("user.login.failed")
      l0.trace_flags.should eq(1_u32)
      l0.dropped_attributes_count.should eq(4_u32)
      l0.schema_url.should eq("https://opentelemetry.io/schemas/1.28.0")
      l0.body_type.should eq("kvlist")
      parsed_body = JSON.parse(l0.body_json)
      parsed_body["attempts"].as_i64.should eq(5_i64)
      parsed_body["locked"].as_bool.should be_true

      logs[1].severity_number.should eq(24) # FATAL4

      # Protobuf round-trip preserves event_name, observed_time, trace_flags, structured body
      wire = QueryFlow::Otel::OtlpProto.encode_logs([l0])
      rt = QueryFlow::Otel::OtlpProto.decode_logs(wire)
      rt.size.should eq(1)
      rt[0].event_name.should eq("user.login.failed")
      rt[0].observed_time_unix_nano.should eq(1_700_000_001_000_500_000_i64)
      rt[0].trace_flags.should eq(1_u32)
      rt[0].body_type.should eq("kvlist")
      JSON.parse(rt[0].body_json)["locked"].as_bool.should be_true
    end
  end

  describe "Profiles (OTLP v1development Protobuf/JSON + pprof)" do
    it "round-trips OTLP v1development profiles with dictionary, link_table trace correlation, multi-values, and queries via SQL" do
      sample = QueryFlow::Otel::OtelProfileSample.new(
        time_unix_nano: 1_700_000_050_000_000_000_i64,
        duration_nano: 10_000_000_000_i64,
        service_name: "order-engine",
        profile_id: "00112233445566778899aabbccddeeff",
        sample_type: "cpu/nanoseconds",
        values: [42_000_000_i64, 12_i64],
        timestamps_unix_nano: [1_700_000_050_000_000_000_i64],
        period_type: "cpu/nanoseconds",
        period: 10_000_000_i64,
        stack_trace: "main;handle_order;pg_query",
        trace_id: "abcdef0123456789abcdef0123456789",
        span_id: "1122334455667788",
        attributes_json: %({"thread.name":"worker-1"}),
        tenant_id: "acme",
      )

      wire = QueryFlow::Otel::ProfilesCodec.encode_otlp_profiles([sample])
      decoded = QueryFlow::Otel::ProfilesCodec.decode_otlp_profiles(wire, tenant_id: "acme")
      decoded.size.should eq(1)
      d = decoded[0]
      d.service_name.should eq("order-engine")
      d.profile_id.should eq("00112233445566778899aabbccddeeff")
      d.sample_type.should eq("cpu/nanoseconds")
      d.values.should eq([42_000_000_i64, 12_i64])
      d.value.should eq(42_000_000_i64)
      d.duration_nano.should eq(10_000_000_000_i64)
      d.period_type.should eq("cpu/nanoseconds")
      d.period.should eq(10_000_000_i64)
      d.stack_trace.should eq("main;handle_order;pg_query")
      d.trace_id.should eq("abcdef0123456789abcdef0123456789")
      d.span_id.should eq("1122334455667788")
      JSON.parse(d.attributes_json)["thread.name"].as_s.should eq("worker-1")

      # Also test OTLP/JSON profiles decoding
      profiles_json = <<-JSON
      {
        "dictionary": {
          "stringTable": ["", "cpu", "nanoseconds", "main", "compute"],
          "functionTable": [
            {"nameStrindex": 0},
            {"nameStrindex": 3},
            {"nameStrindex": 4}
          ],
          "locationTable": [
            {"address": "0"},
            {"address": "4096", "line": [{"functionIndex": 1, "line": "10"}]},
            {"address": "8192", "line": [{"functionIndex": 2, "line": "42"}]}
          ],
          "linkTable": [
            {},
            {"traceId": "deadbeefdeadbeefdeadbeefdeadbeef", "spanId": "1111222233334444"}
          ]
        },
        "resourceProfiles": [{
          "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "json-svc"}}]},
          "scopeProfiles": [{
            "profiles": [{
              "sampleType": [{"typeStrindex": 1, "unitStrindex": 2}],
              "locationIndices": [1, 2],
              "timeNanos": "1700000060000000000",
              "durationNanos": "5000000000",
              "sample": [{
                "locationsStartIndex": 0,
                "locationsLength": 2,
                "value": ["99000"],
                "linkIndex": 1
              }]
            }]
          }]
        }]
      }
      JSON

      jdec = QueryFlow::Otel::ProfilesCodec.decode_otlp_profiles_json(profiles_json)
      jdec.size.should eq(1)
      jdec[0].service_name.should eq("json-svc")
      jdec[0].stack_trace.should eq("main;compute")
      jdec[0].value.should eq(99_000_i64)
      jdec[0].trace_id.should eq("deadbeefdeadbeefdeadbeefdeadbeef")

      # Also test pprof (gzip-compressed perftools.profiles.Profile) decoding & SQL query
      pprof_raw = QueryFlow::Otel::ProfilesCodec.encode_pprof([sample])
      pprof_gz = QueryFlow::Otel::Compression.compress_gzip(pprof_raw)
      pprof_dec = QueryFlow::Otel::ProfilesCodec.decode_pprof(pprof_gz, service_name: "pprof-svc", tenant_id: "acme")
      pprof_dec.size.should eq(1)
      pprof_dec[0].stack_trace.should eq("main;handle_order;pg_query")
      pprof_dec[0].values.should eq([42_000_000_i64, 12_i64])
      pprof_dec[0].trace_id.should eq("abcdef0123456789abcdef0123456789")

      with_checked_pool do |pool|
        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        hub = QueryFlow::Otel::OtelIngestHub.new(pool: pool)
        hub.register_tables(session)
        begin
          hub.push_profiles(pprof_dec).should eq(1_i64)
          hub.finish
          batches = session.collect(session.sql("SELECT service_name, stack_trace, value FROM otel_profiles"))
          begin
            batches.sum(&.row_count).should eq(1)
            String.new(batches[0]["stack_trace"].as(Arrow::Utf8ViewArray).raw_bytes(0)).should eq("main;handle_order;pg_query")
            batches[0]["value"].as(Arrow::Int64Array)[0].should eq(42_000_000_i64)
          ensure
            batches.each(&.release)
          end
        ensure
          hub.close
        end
      end
    end

    it "decodes OTLP v1development profiles in opentelemetry-proto 0.31 stack_table wire format" do
      # Build a v0.31 ExportProfilesServiceRequest with dictionary.stack_table (field 7),
      # Sample.stack_index (field 1), Sample.values (field 2), Sample.timestamps_unix_nano (fixed64 field 5),
      # Profile.time_unix_nano (fixed64 field 3), and Profile.profile_id (bytes field 8).
      w = QueryFlow::Otel::WireWriter.new
      rpw = QueryFlow::Otel::WireWriter.new
      rw = QueryFlow::Otel::WireWriter.new
      rw.write_message_field(1, QueryFlow::Otel::OtlpProto.encode_key_value("service.name", JSON::Any.new("v031-svc")))
      rpw.write_message_field(1, rw.to_slice)

      spw = QueryFlow::Otel::WireWriter.new
      pw = QueryFlow::Otel::WireWriter.new
      vtw = QueryFlow::Otel::WireWriter.new
      vtw.write_varint_field(1, 1) # "cpu"
      vtw.write_varint_field(2, 2) # "nanoseconds"
      pw.write_message_field(1, vtw.to_slice)

      sw = QueryFlow::Otel::WireWriter.new
      sw.write_varint_field(1, 1) # stack_index = 1
      sw.write_packed_int64_field(2, [777_000_i64])
      sw.write_packed_fixed64_field(5, [1_700_000_099_000_000_000_u64])
      pw.write_message_field(2, sw.to_slice)
      pw.write_fixed64_field(3, 1_700_000_090_000_000_000_u64)
      pw.write_varint_field(4, 5_000_000_000_u64)
      pw.write_bytes_field(8, QueryFlow::Otel::OtlpProto.hex_to_bytes("11223344556677889900aabbccddeeff"))
      spw.write_message_field(2, pw.to_slice)
      rpw.write_message_field(2, spw.to_slice)
      w.write_message_field(1, rpw.to_slice)

      dw = QueryFlow::Otel::WireWriter.new
      dw.write_message_field(1, Bytes.empty) # mapping_table[0]
      dw.write_message_field(2, Bytes.empty) # location_table[0]
      [1, 2].each do |fi|
        lw = QueryFlow::Otel::WireWriter.new
        lnw = QueryFlow::Otel::WireWriter.new
        lnw.write_varint_field(1, fi)
        lw.write_message_field(3, lnw.to_slice)
        dw.write_message_field(2, lw.to_slice)
      end
      dw.write_message_field(3, Bytes.empty) # function_table[0]
      [3, 4].each do |si|
        fw = QueryFlow::Otel::WireWriter.new
        fw.write_varint_field(1, si)
        dw.write_message_field(3, fw.to_slice)
      end
      dw.write_message_field(4, Bytes.empty) # link_table[0]
      ["", "cpu", "nanoseconds", "leaf_fn", "root_fn"].each { |s| dw.write_string_field_always(5, s) }
      dw.write_message_field(7, Bytes.empty) # stack_table[0]
      stw = QueryFlow::Otel::WireWriter.new
      stw.write_packed_int32_field(1, [1, 2])
      dw.write_message_field(7, stw.to_slice)
      w.write_message_field(2, dw.to_slice)

      dec = QueryFlow::Otel::ProfilesCodec.decode_otlp_profiles(w.to_slice, tenant_id: "v031-tenant")
      dec.size.should eq(1)
      dec[0].service_name.should eq("v031-svc")
      dec[0].profile_id.should eq("11223344556677889900aabbccddeeff")
      dec[0].sample_type.should eq("cpu/nanoseconds")
      dec[0].value.should eq(777_000_i64)
      dec[0].time_unix_nano.should eq(1_700_000_099_000_000_000_i64)
      dec[0].duration_nano.should eq(5_000_000_000_i64)
      dec[0].stack_trace.should eq("leaf_fn;root_fn")
      dec[0].tenant_id.should eq("v031-tenant")
    end
  end
end
