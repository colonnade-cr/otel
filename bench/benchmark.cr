require "json"
require "../src/colonnade-otel"

private struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

private struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

private def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 10,
  &block : -> Nil
) : BenchResult
  warmup.times { block.call }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    block.call
    samples << (Time.instant - t0).total_milliseconds
  end

  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = ((samples.size - 1) * 0.95).ceil.to_i
  p95_ms = samples[Math.min(p95_idx, samples.size - 1)]

  ops_per_sec = median_ms > 0.0 ? 1000.0 / median_ms : 0.0
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: iterations,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

private def print_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
    return
  end

  puts "=== #{report.shard} benchmarks ==="
  puts "%-34s %5s %10s %10s %10s %14s %s" % {"benchmark", "iters", "min(ms)", "med(ms)", "p95(ms)", "throughput", "unit"}
  puts "-" * 96
  report.benchmarks.each do |b|
    puts "%-34s %5d %10.3f %10.3f %10.3f %14.1f %s" % {
      b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.items_per_sec, b.unit,
    }
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64
pool = Arrow::MemoryPool.new

# 1. OTLP protobuf trace decode -> RecordBatch (10k spans)
base_ns = 1_700_000_000_000_000_000_i64
services = ["api-gateway", "checkout-svc", "payment-svc", "auth-svc", "inventory-svc", "search-svc", "billing-svc", "notify-svc"]
ops = ["GET /v1/orders", "POST /v1/checkout", "RPC ChargeCard", "SELECT users", "REDIS GET session", "POST /v1/auth"]

spans = Array(Colonnade::Otel::OtelSpan).new(10_000) do |i|
  st = base_ns + i.to_i64 * 100_000_i64
  dur = ((i % 200) + 1).to_i64 * 250_000_i64
  Colonnade::Otel::OtelSpan.new(
    start_time_unix_nano: st,
    end_time_unix_nano: st + dur,
    service_name: services[i % services.size],
    trace_id: "%032x" % (i // 4 + 1),
    span_id: "%016x" % (i + 1),
    parent_span_id: (i % 4 == 0) ? "" : ("%016x" % (i)),
    name: ops[i % ops.size],
    status_code: (i % 20 == 0) ? 2 : 1,
    attributes_json: %({"http.method":"POST","http.status_code":#{(i % 20 == 0) ? 500 : 200},"region":"us-east-1"}),
  )
end
trace_wire = Colonnade::Otel::OtlpProto.encode_traces(spans)

results << run_bench("otlp_trace_decode_10k_spans", 10_000_i64, "spans/s", warmup: 2, iterations: 10) do
  decoded = Colonnade::Otel::OtlpProto.decode_traces(trace_wire)
  batch = Colonnade::Otel::OtelBatchEncoder.encode_traces(decoded, pool)
  begin
    sink &+= batch.row_count
  ensure
    batch.release
  end
end

# 2. SeriesStore label matching (=~ regex + = filter) over 50k series
series_store = Colonnade::Otel::SeriesStore.new(max_series_per_tenant: 60_000_i64)
envs = ["prod", "staging", "dev", "canary"]
regions = ["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"]
50_000.times do |i|
  svc = "svc-#{i % 25}"
  host = "host-#{(i % 100).to_s.rjust(2, '0')}"
  env = envs[i % envs.size]
  region = regions[i % regions.size]
  attrs = %({"env":"#{env}","host":"#{host}","region":"#{region}","pod":"pod-#{i}"})
  pt = Colonnade::Otel::OtelMetricPoint.new(
    time_unix_nano: base_ns + i.to_i64,
    service_name: svc,
    name: "http_requests_total",
    metric_type: "sum",
    value: 1.0,
    attributes_json: attrs,
    resource_attributes_json: "{}",
    resource_id: "res-#{i % 8}",
    tenant_id: "acme",
  )
  series_store.record(pt)
end

match_session = Colonnade::Session.new(Colonnade::RuntimeEnv.new(memory_pool: pool))
match_engine = Colonnade::Otel::PromQL::Engine.new(match_session, series_store: series_store)
selectors = [%{http_requests_total{env="prod",host=~"host-0[1-5]",region=~"us-.*"}}]

results << run_bench("series_store_match_50k", 50_000_i64, "series/s", warmup: 2, iterations: 15) do
  matched = match_engine.series(selectors, tenant_id: "acme")
  sink &+= matched.size
end

# 3. PromQL query_range rate over 1h across 10k datapoints (50 series x 200 timestamps)
# Range: [base_sec + 300, base_sec + 3900] (1h) with 5m lookback covered by [base_sec, base_sec + 3900]
prom_store = Colonnade::Otel::SeriesStore.new(max_series_per_tenant: 1_000_i64)
prom_services = ["api", "checkout", "payments", "auth", "search"]
prom_points = Array(Colonnade::Otel::OtelMetricPoint).new(10_000)

50.times do |s_idx|
  svc = prom_services[s_idx % prom_services.size]
  inst = "inst-#{s_idx // prom_services.size}"
  attrs = %({"service":"#{svc}","instance":"#{inst}","env":"prod"})
  200.times do |t_idx|
    ts_ns = base_ns + t_idx.to_i64 * 20_000_000_000_i64 # every 20s -> 4000s (~66.6m)
    pt = Colonnade::Otel::OtelMetricPoint.new(
      time_unix_nano: ts_ns,
      service_name: svc,
      name: "http_requests_total",
      metric_type: "sum",
      value: (t_idx * (10 + (s_idx % 7))).to_f64,
      unit: "1",
      attributes_json: attrs,
      tenant_id: "acme",
    )
    prom_store.record(pt) if t_idx == 0
    prom_points << pt
  end
end

prom_session = Colonnade::Session.new(Colonnade::RuntimeEnv.new(memory_pool: pool))
prom_batch = Colonnade::Otel::OtelBatchEncoder.encode_metrics(prom_points, pool)
prom_tbl = prom_session.register_batches("otel_metrics", Colonnade::Otel::METRICS_SCHEMA, [prom_batch])
begin
  prom_engine = Colonnade::Otel::PromQL::Engine.new(prom_session, series_store: prom_store)
  start_sec = (base_ns // 1_000_000_000_i64 + 300_i64).to_f64
  end_sec = start_sec + 3600.0
  promql = "sum by (service) (rate(http_requests_total[5m]))"

  results << run_bench("promql_query_range_rate", 10_000_i64, "pts/s", warmup: 2, iterations: 10) do
    range_series = prom_engine.query_range(promql, start_sec, end_sec, 60.0, tenant_id: "acme")
    sink &+= range_series.size
  end
ensure
  prom_tbl.release
end

raise "unreachable" if sink == -1_i64
print_report(BenchReport.new("colonnade-otel", results), json_mode)
