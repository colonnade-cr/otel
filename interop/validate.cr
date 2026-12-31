require "file_utils"
require "json"
require "../src/queryflow-otel"

# Self-contained bidirectional protobuf validation suite for queryflow-otel:
#   Direction 1 (Crystal -> Rust opentelemetry-proto 0.31 / prost 0.14):
#     Crystal encodes OTLP ExportTraceServiceRequest, ExportLogsServiceRequest,
#     and ExportMetricsServiceRequest protobuf bytes -> Rust decodes & verifies
#     every resource attr, scope, span, event, link, status, log record, and
#     gauge/sum/histogram metric datapoint.
#   Direction 2 (Rust opentelemetry-proto 0.31 / prost 0.14 -> Crystal):
#     Rust encodes ExportTraceServiceRequest, ExportLogsServiceRequest, and
#     ExportMetricsServiceRequest protobuf bytes (including Gauge double+int64,
#     Sum, Histogram+Exemplar, ExponentialHistogram with negative ZigZag sint32
#     scale/offset, and Summary quantiles) -> Crystal QueryFlow::Otel::OtlpProto
#     decodes & verifies every field!
#
# Run from shards/queryflow-otel:
#   crystal run -Dexecution_context interop/validate.cr

RS_DIR = File.join(__DIR__, "rs")
RS_BIN = File.join(RS_DIR, "target", "release", "otel_interop_rs")

def run_cmd(cmd : String, args : Array(String), chdir : String? = nil) : {Int32, String, String}
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = Process.run(cmd, args, output: out_io, error: err_io, chdir: chdir)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def ensure_rust_helper! : String
  needs_build = !File.exists?(RS_BIN)
  unless needs_build
    bin_mtime = File.info(RS_BIN).modification_time
    [File.join(RS_DIR, "Cargo.toml"), File.join(RS_DIR, "src", "main.rs")].each do |src|
      if File.exists?(src) && File.info(src).modification_time > bin_mtime
        needs_build = true
        break
      end
    end
  end

  if needs_build
    puts "  · Building Rust validator (cargo build --release in #{RS_DIR})..."
    STDOUT.flush
    code, out_s, err_s = run_cmd("cargo", ["build", "--release"], chdir: RS_DIR)
    raise "cargo build --release failed (exit=#{code}):\n#{err_s}\n#{out_s}" unless code == 0
  end
  RS_BIN
end

def assert_eq(actual, expected, label : String) : Nil
  unless actual == expected
    raise "Assertion failed (#{label}): expected #{expected.inspect}, got #{actual.inspect}"
  end
end

def assert_close(actual : Float64?, expected : Float64, label : String, tol : Float64 = 1e-12) : Nil
  raise "Assertion failed (#{label}): expected #{expected}, got nil" if actual.nil?
  unless (actual - expected).abs <= tol
    raise "Assertion failed (#{label}): expected #{expected} (±#{tol}), got #{actual}"
  end
end

puts "========================================================================"
puts "queryflow-otel Bidirectional Protobuf Interop vs. opentelemetry-proto 0.31"
puts "========================================================================"

t0 = Time.instant
work_dir = File.tempname("queryflow_otel_interop")
Dir.mkdir_p(work_dir)

begin
  rust_bin = ensure_rust_helper!

  # ==========================================================================
  # Direction 1: Crystal OtlpProto -> Rust opentelemetry-proto 0.31 (prost)
  # ==========================================================================
  puts "  [1/2] Direction 1: Crystal OtlpProto encode -> Rust opentelemetry-proto decode & verify..."

  crystal_spans = [
    QueryFlow::Otel::OtelSpan.new(
      start_time_unix_nano: 1_700_000_000_000_000_000_i64,
      end_time_unix_nano: 1_700_000_000_045_000_000_i64,
      service_name: "checkout-api",
      trace_id: "0102030405060708090a0b0c0d0e0f10",
      span_id: "1112131415161718",
      parent_span_id: "",
      name: "POST /checkout",
      status_code: 1,
      status_message: "created",
      trace_state: "rojo=00f067aa0ba902b7",
      flags: 257_u32,
      kind: 2,
      attributes_json: %({"http.request.method":"POST","http.response.status_code":201,"cart.total":149.95,"cart.express":true}),
      events: [
        QueryFlow::Otel::OtelSpanEvent.new(
          time_unix_nano: 1_700_000_000_020_000_000_i64,
          name: "payment.authorized",
          attributes_json: %({"provider":"stripe"}),
        ),
      ],
      links: [
        QueryFlow::Otel::OtelSpanLink.new(
          trace_id: "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
          span_id: "b0b1b2b3b4b5b6b7",
          trace_state: "congo=t61rcWkgMzE",
          attributes_json: %({"link.reason":"retry"}),
          flags: 1_u32,
        ),
      ],
      schema_url: "https://opentelemetry.io/schemas/1.26.0",
      resource_attributes_json: %({"service.name":"checkout-api","deployment.environment":"production","host.arch":"arm64"}),
      scope_name: "queryflow.http",
      scope_version: "2.1.0",
    ),
    QueryFlow::Otel::OtelSpan.new(
      start_time_unix_nano: 1_700_000_000_010_000_000_i64,
      end_time_unix_nano: 1_700_000_000_035_000_000_i64,
      service_name: "checkout-api",
      trace_id: "0102030405060708090a0b0c0d0e0f10",
      span_id: "2122232425262728",
      parent_span_id: "1112131415161718",
      name: "SELECT inventory",
      status_code: 2,
      status_message: "lock timeout",
      kind: 3,
      attributes_json: %({"db.system":"postgresql"}),
      schema_url: "https://opentelemetry.io/schemas/1.26.0",
      resource_attributes_json: %({"service.name":"checkout-api","deployment.environment":"production","host.arch":"arm64"}),
      scope_name: "queryflow.http",
      scope_version: "2.1.0",
    ),
  ]

  crystal_logs = [
    QueryFlow::Otel::OtelLogRecord.new(
      time_unix_nano: 1_700_000_010_000_000_000_i64,
      observed_time_unix_nano: 1_700_000_010_000_500_000_i64,
      severity_number: 17,
      severity_text: "ERROR",
      service_name: "billing-worker",
      body: "card declined for order #99",
      trace_id: "0102030405060708090a0b0c0d0e0f10",
      span_id: "2122232425262728",
      trace_flags: 1_u32,
      event_name: "invoice.failed",
      attributes_json: %({"order.id":99,"retryable":false}),
      resource_attributes_json: %({"service.name":"billing-worker","service.version":"4.2.0"}),
      scope_name: "queryflow.logger",
      scope_version: "1.0.0",
    ),
    QueryFlow::Otel::OtelLogRecord.new(
      time_unix_nano: 1_700_000_011_000_000_000_i64,
      severity_number: 9,
      severity_text: "INFO",
      service_name: "billing-worker",
      body: "",
      body_type: "kvlist",
      body_json: %({"action":"reconcile","processed":42}),
      resource_attributes_json: %({"service.name":"billing-worker","service.version":"4.2.0"}),
      scope_name: "queryflow.logger",
      scope_version: "1.0.0",
    ),
  ]

  crystal_metrics = [
    QueryFlow::Otel::OtelMetricPoint.new(
      time_unix_nano: 1_700_000_020_000_000_000_i64,
      start_time_unix_nano: 1_700_000_000_000_000_000_i64,
      service_name: "edge-proxy",
      name: "system.cpu.utilization",
      description: "CPU utilization ratio",
      metric_type: "gauge",
      value: 0.725,
      unit: "1",
      attributes_json: %({"cpu.mode":"user"}),
      exemplars: [
        QueryFlow::Otel::OtelExemplar.new(
          time_unix_nano: 1_700_000_019_000_000_000_i64,
          value: 0.725,
          trace_id: "0102030405060708090a0b0c0d0e0f10",
          span_id: "1112131415161718",
        ),
      ],
      resource_attributes_json: %({"service.name":"edge-proxy","cloud.region":"us-east-1"}),
      scope_name: "queryflow.metrics",
      scope_version: "0.9.0",
    ),
    QueryFlow::Otel::OtelMetricPoint.new(
      time_unix_nano: 1_700_000_020_000_000_000_i64,
      start_time_unix_nano: 1_700_000_000_000_000_000_i64,
      service_name: "edge-proxy",
      name: "http.server.requests",
      metric_type: "sum",
      value: 142.0,
      unit: "{req}",
      aggregation_temporality: QueryFlow::Otel::OtlpProto::AGGREGATION_TEMPORALITY_CUMULATIVE,
      is_monotonic: true,
      attributes_json: %({"http.route":"/v1/orders","http.status_code":200}),
      resource_attributes_json: %({"service.name":"edge-proxy","cloud.region":"us-east-1"}),
      scope_name: "queryflow.metrics",
      scope_version: "0.9.0",
    ),
    QueryFlow::Otel::OtelMetricPoint.new(
      time_unix_nano: 1_700_000_020_000_000_000_i64,
      start_time_unix_nano: 1_700_000_000_000_000_000_i64,
      service_name: "edge-proxy",
      name: "http.server.duration",
      metric_type: "histogram",
      unit: "ms",
      aggregation_temporality: QueryFlow::Otel::OtlpProto::AGGREGATION_TEMPORALITY_CUMULATIVE,
      count: 10_u64,
      sum: 245.5,
      min: 1.25,
      max: 98.75,
      bucket_counts: [2_u64, 5_u64, 2_u64, 1_u64],
      explicit_bounds: [10.0, 50.0, 100.0],
      attributes_json: %({"http.method":"GET"}),
      resource_attributes_json: %({"service.name":"edge-proxy","cloud.region":"us-east-1"}),
      scope_name: "queryflow.metrics",
      scope_version: "0.9.0",
    ),
  ]

  traces_pb = QueryFlow::Otel::OtlpProto.encode_traces(crystal_spans)
  logs_pb = QueryFlow::Otel::OtlpProto.encode_logs(crystal_logs)
  metrics_pb = QueryFlow::Otel::OtlpProto.encode_metrics(crystal_metrics)

  File.write(File.join(work_dir, "traces.pb"), traces_pb)
  File.write(File.join(work_dir, "logs.pb"), logs_pb)
  File.write(File.join(work_dir, "metrics.pb"), metrics_pb)

  code, out_s, err_s = run_cmd(rust_bin, ["verify-crystal", work_dir])
  raise "Rust verify-crystal failed (exit=#{code}):\n#{err_s}\n#{out_s}" unless code == 0

  rep = JSON.parse(out_s)
  assert_eq(rep["status"].as_s, "ok", "Rust verify-crystal status")
  assert_eq(rep["spans_verified"].as_i, 2, "spans_verified")
  assert_eq(rep["logs_verified"].as_i, 2, "logs_verified")
  assert_eq(rep["metrics_verified"].as_i, 3, "metrics_verified")
  puts "    · Verified Crystal -> Rust protobuf (traces=#{traces_pb.size}B, logs=#{logs_pb.size}B, metrics=#{metrics_pb.size}B)"

  # ==========================================================================
  # Direction 2: Rust opentelemetry-proto 0.31 (prost) -> Crystal OtlpProto
  # ==========================================================================
  puts "  [2/2] Direction 2: Rust opentelemetry-proto encode -> Crystal OtlpProto decode & verify..."

  code, out_s, err_s = run_cmd(rust_bin, ["generate-rust", work_dir])
  raise "Rust generate-rust failed (exit=#{code}):\n#{err_s}\n#{out_s}" unless code == 0

  # 2a. Decode Rust traces
  rust_traces_bytes = File.read(File.join(work_dir, "rust_traces.pb")).to_slice
  spans = QueryFlow::Otel::OtlpProto.decode_traces(rust_traces_bytes)
  assert_eq(spans.size, 2, "decoded Rust span count")

  s0 = spans[0]
  assert_eq(s0.service_name, "rust-ingestor", "s0.service_name")
  assert_eq(s0.scope_name, "opentelemetry.rust.test", "s0.scope_name")
  assert_eq(s0.scope_version, "0.31.0", "s0.scope_version")
  assert_eq(s0.schema_url, "https://opentelemetry.io/schemas/1.27.0", "s0.schema_url")
  assert_eq(s0.trace_id, "fedcba98765432100123456789abcdef", "s0.trace_id")
  assert_eq(s0.span_id, "0011223344556677", "s0.span_id")
  assert_eq(s0.parent_span_id, "", "s0.parent_span_id")
  assert_eq(s0.trace_state, "vendor=rust-ok", "s0.trace_state")
  assert_eq(s0.name, "grpc.ingest", "s0.name")
  assert_eq(s0.kind, 2, "s0.kind")
  assert_eq(s0.start_time_unix_nano, 1_710_000_000_000_000_000_i64, "s0.start_time_unix_nano")
  assert_eq(s0.end_time_unix_nano, 1_710_000_000_080_000_000_i64, "s0.end_time_unix_nano")
  assert_eq(s0.duration_ns, 80_000_000_i64, "s0.duration_ns")
  assert_eq(s0.status_code, 1, "s0.status_code")
  assert_eq(s0.status_message, "accepted", "s0.status_message")
  assert_eq(s0.flags, 1_u32, "s0.flags")
  assert_eq(s0.dropped_attributes_count, 1_u32, "s0.dropped_attributes_count")

  s0_res = JSON.parse(s0.resource_attributes_json).as_h
  assert_eq(s0_res["service.namespace"].as_s, "analytics", "s0 resource service.namespace")
  assert_eq(s0_res["host.cpu.count"].as_i64, 16_i64, "s0 resource host.cpu.count")

  s0_scope = JSON.parse(s0.scope_attributes_json).as_h
  assert_eq(s0_scope["scope.tag"].as_s, "interop", "s0 scope.tag")

  s0_attrs = JSON.parse(s0.attributes_json).as_h
  assert_eq(s0_attrs["rpc.system"].as_s, "grpc", "s0 attr rpc.system")
  assert_eq(s0_attrs["rpc.grpc.status_code"].as_i64, 0_i64, "s0 attr rpc.grpc.status_code")
  assert_close(s0_attrs["payload.ratio"].as_f, 0.875, "s0 attr payload.ratio")
  assert_eq(s0_attrs["compressed"].as_bool, true, "s0 attr compressed")

  assert_eq(s0.events.size, 1, "s0.events.size")
  assert_eq(s0.events[0].name, "batch.decoded", "s0.events[0].name")
  assert_eq(s0.events[0].time_unix_nano, 1_710_000_000_030_000_000_i64, "s0.events[0].time_unix_nano")
  assert_eq(JSON.parse(s0.events[0].attributes_json)["batch.rows"].as_i64, 2048_i64, "s0.events[0] batch.rows")

  assert_eq(s0.links.size, 1, "s0.links.size")
  assert_eq(s0.links[0].trace_id, "101112131415161718191a1b1c1d1e1f", "s0.links[0].trace_id")
  assert_eq(s0.links[0].span_id, "8899aabbccddeeff", "s0.links[0].span_id")
  assert_eq(s0.links[0].trace_state, "upstream=1", "s0.links[0].trace_state")
  assert_eq(s0.links[0].flags, 3_u32, "s0.links[0].flags")
  assert_eq(JSON.parse(s0.links[0].attributes_json)["link.type"].as_s, "follows_from", "s0.links[0] link.type")

  s1 = spans[1]
  assert_eq(s1.span_id, "7766554433221100", "s1.span_id")
  assert_eq(s1.parent_span_id, "0011223344556677", "s1.parent_span_id")
  assert_eq(s1.name, "wal.append", "s1.name")
  assert_eq(s1.kind, 1, "s1.kind")
  assert_eq(s1.status_code, 2, "s1.status_code")
  assert_eq(s1.status_message, "disk full", "s1.status_message")
  assert_eq(JSON.parse(s1.attributes_json)["wal.bytes"].as_i64, 65536_i64, "s1 attr wal.bytes")

  # 2b. Decode Rust logs
  rust_logs_bytes = File.read(File.join(work_dir, "rust_logs.pb")).to_slice
  logs = QueryFlow::Otel::OtlpProto.decode_logs(rust_logs_bytes)
  assert_eq(logs.size, 2, "decoded Rust log count")

  l0 = logs[0]
  assert_eq(l0.service_name, "rust-scheduler", "l0.service_name")
  assert_eq(JSON.parse(l0.resource_attributes_json)["k8s.pod.name"].as_s, "sched-0", "l0 resource k8s.pod.name")
  assert_eq(l0.scope_name, "rust.log.bridge", "l0.scope_name")
  assert_eq(l0.scope_version, "1.4.2", "l0.scope_version")
  assert_eq(l0.time_unix_nano, 1_710_000_100_000_000_000_i64, "l0.time_unix_nano")
  assert_eq(l0.observed_time_unix_nano, 1_710_000_100_001_000_000_i64, "l0.observed_time_unix_nano")
  assert_eq(l0.severity_number, 13, "l0.severity_number")
  assert_eq(l0.severity_text, "WARN", "l0.severity_text")
  assert_eq(l0.body_type, "string", "l0.body_type")
  assert_eq(l0.body, "compaction queue depth high", "l0.body")
  assert_eq(l0.trace_id, "fedcba98765432100123456789abcdef", "l0.trace_id")
  assert_eq(l0.span_id, "0011223344556677", "l0.span_id")
  assert_eq(l0.trace_flags, 1_u32, "l0.trace_flags")
  assert_eq(l0.dropped_attributes_count, 2_u32, "l0.dropped_attributes_count")
  assert_eq(l0.event_name, "compaction.backpressure", "l0.event_name")
  l0_attrs = JSON.parse(l0.attributes_json).as_h
  assert_eq(l0_attrs["queue.depth"].as_i64, 512_i64, "l0 attr queue.depth")
  assert_eq(l0_attrs["shard"].as_s, "s-04", "l0 attr shard")

  l1 = logs[1]
  assert_eq(l1.severity_number, 9, "l1.severity_number")
  assert_eq(l1.body_type, "kvlist", "l1.body_type")
  l1_body = JSON.parse(l1.body_json).as_h
  assert_eq(l1_body["phase"].as_s, "flush", "l1 body phase")
  assert_eq(l1_body["segments"].as_i64, 7_i64, "l1 body segments")
  assert_eq(l1_body["tags"].as_a.map(&.raw), ["fast", 3_i64], "l1 body tags array")
  assert_eq(JSON.parse(l1.attributes_json)["async"].as_bool, true, "l1 attr async")

  # 2c. Decode Rust metrics
  rust_metrics_bytes = File.read(File.join(work_dir, "rust_metrics.pb")).to_slice
  metrics = QueryFlow::Otel::OtlpProto.decode_metrics(rust_metrics_bytes)
  assert_eq(metrics.size, 6, "decoded Rust metric datapoints (2 gauge + 1 sum + 1 hist + 1 exp_hist + 1 summary)")

  g_arena = metrics.find { |m| m.name == "memory.usage" && JSON.parse(m.attributes_json)["pool"].as_s == "arena" }.not_nil!
  assert_eq(g_arena.service_name, "rust-telemetry", "g_arena.service_name")
  assert_eq(g_arena.scope_name, "rust.meter", "g_arena.scope_name")
  assert_eq(g_arena.scope_version, "3.0.1", "g_arena.scope_version")
  assert_eq(g_arena.metric_type, "gauge", "g_arena.metric_type")
  assert_eq(g_arena.unit, "By", "g_arena.unit")
  assert_eq(g_arena.description, "Heap memory bytes", "g_arena.description")
  assert_close(g_arena.value, 8_388_608.0, "g_arena.value")
  assert_eq(JSON.parse(g_arena.metadata_json)["owner"].as_s, "core", "g_arena metadata owner")

  g_cache = metrics.find { |m| m.name == "memory.usage" && JSON.parse(m.attributes_json)["pool"].as_s == "cache" }.not_nil!
  assert_close(g_cache.value, 4_194_304.5, "g_cache.value")

  m_sum = metrics.find { |m| m.name == "rpc.requests" }.not_nil!
  assert_eq(m_sum.metric_type, "sum", "m_sum.metric_type")
  assert_eq(m_sum.aggregation_temporality, QueryFlow::Otel::OtlpProto::AGGREGATION_TEMPORALITY_DELTA, "m_sum.temporality")
  assert_eq(m_sum.is_monotonic?, true, "m_sum.is_monotonic?")
  assert_close(m_sum.value, 9001.0, "m_sum.value")

  m_hist = metrics.find { |m| m.name == "query.latency" }.not_nil!
  assert_eq(m_hist.metric_type, "histogram", "m_hist.metric_type")
  assert_eq(m_hist.count, 15_u64, "m_hist.count")
  assert_close(m_hist.sum, 312.5, "m_hist.sum")
  assert_close(m_hist.min, 0.5, "m_hist.min")
  assert_close(m_hist.max, 120.0, "m_hist.max")
  assert_eq(m_hist.bucket_counts, [3_u64, 7_u64, 4_u64, 1_u64], "m_hist.bucket_counts")
  assert_eq(m_hist.explicit_bounds, [5.0, 25.0, 100.0], "m_hist.explicit_bounds")
  assert_eq(m_hist.exemplars.size, 1, "m_hist.exemplars.size")
  assert_close(m_hist.exemplars[0].value, 42.25, "m_hist.exemplars[0].value")
  assert_eq(m_hist.exemplars[0].trace_id, "fedcba98765432100123456789abcdef", "m_hist.exemplars[0].trace_id")
  assert_eq(JSON.parse(m_hist.exemplars[0].filtered_attributes_json)["tenant"].as_s, "acme", "m_hist.exemplars[0] tenant")

  m_exp = metrics.find { |m| m.name == "rpc.duration.exp" }.not_nil!
  assert_eq(m_exp.metric_type, "exponential_histogram", "m_exp.metric_type")
  assert_eq(m_exp.count, 20_u64, "m_exp.count")
  assert_eq(m_exp.scale, -2, "m_exp.scale (negative ZigZag sint32)")
  assert_eq(m_exp.zero_count, 3_u64, "m_exp.zero_count")
  assert_eq(m_exp.positive_offset, -1, "m_exp.positive_offset (negative ZigZag sint32)")
  assert_eq(m_exp.positive_bucket_counts, [5_u64, 8_u64, 4_u64], "m_exp.positive_bucket_counts")
  assert_close(m_exp.zero_threshold, 0.001, "m_exp.zero_threshold")

  m_summary = metrics.find { |m| m.name == "gc.pause.summary" }.not_nil!
  assert_eq(m_summary.metric_type, "summary", "m_summary.metric_type")
  assert_eq(m_summary.count, 100_u64, "m_summary.count")
  assert_close(m_summary.sum, 450.0, "m_summary.sum")
  assert_eq(m_summary.quantile_values.size, 2, "m_summary.quantile_values.size")
  assert_close(m_summary.quantile_values[0].quantile, 0.5, "m_summary q50 quantile")
  assert_close(m_summary.quantile_values[0].value, 3.2, "m_summary q50 value")
  assert_close(m_summary.quantile_values[1].quantile, 0.99, "m_summary q99 quantile")
  assert_close(m_summary.quantile_values[1].value, 18.7, "m_summary q99 value")

  puts "    · Verified Rust -> Crystal protobuf (traces=#{rust_traces_bytes.size}B, logs=#{rust_logs_bytes.size}B, metrics=#{rust_metrics_bytes.size}B)"

  elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
  puts "=> PASS queryflow-otel (bidirectional traces/logs/metrics protobuf verified, #{elapsed_ms}ms)"
rescue ex
  puts "=> FAIL queryflow-otel: #{ex.class}: #{ex.message}"
  exit 1
ensure
  FileUtils.rm_rf(work_dir)
end
