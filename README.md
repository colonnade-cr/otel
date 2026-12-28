# colonnade-otel

OpenTelemetry OTLP (Protobuf and JSON) streaming ingestion, Prometheus Remote-Write, PromQL query integration, and Prometheus/OTLP metrics export for Colonnade—playing the role of an embedded OpenTelemetry Collector + analytical observability ingestion layer built directly on top of a DataFusion-style SQL engine.

Built on [`Qard/otlp.cr`](https://github.com/Qard/otlp.cr), [`Qard/protobuf.cr`](https://github.com/Qard/protobuf.cr), [`compress-cr/zstd`](https://github.com/compress-cr/zstd) (for bounded Zstd decompression), [`colonnade-cr/engine`](https://github.com/colonnade-cr/engine), [`colonnade-cr/metrics`](https://github.com/colonnade-cr/metrics), [`colonnade-cr/functions`](https://github.com/colonnade-cr/functions), and [`colonnade-cr/promql`](https://github.com/colonnade-cr/promql).

## Features

- **Spec-compliant OTLP & pprof codecs (`OtlpProto`, `ProfilesCodec`, `Compression`):** Decodes and encodes OpenTelemetry `ExportLogsServiceRequest`, `ExportMetricsServiceRequest`, `ExportTraceServiceRequest`, OTLP Profiles (`v1development`), and Google `pprof` payloads via `Qard/otlp.cr` and `Qard/protobuf.cr`, with bounded-memory Gzip, Zstd (`compress-cr/zstd`), and Snappy decompression using pooled off-GC scratch buffers.
- **Turnkey HTTP OTLP & Remote-Write receiver (`OtlpHttpReceiver`):** Serves `POST /v1/logs`, `/v1/metrics`, `/v1/traces`, `/v1development/profiles`, `/api/v1/write` (Prometheus Remote-Write), `GET /health`, and `GET /metrics` with optional `AuthProvider`, `QuotaEnforcer`, `UsageMeter`, TLS, CORS, and `google.rpc.Status` / `partialSuccess` responses.
- **Pre-storage ingestion pipeline (`Pipeline`, `PiiRedactor`, `TailSampler`):** Scrubs sensitive keys and PII patterns (emails, SSNs, bearer tokens, credit cards) prior to storage and applies per-tenant isolated tail-based trace sampling (100% error/high-latency retention + deterministic probabilistic sampling).
- **Streaming SQL signal tables & series index (`OtelIngestHub`, `OtelStreamTable`, `SeriesStore`):** `hub.register_tables(session)` exposes incoming telemetry directly as streaming `otel_logs`, `otel_metrics`, `otel_traces`, `otel_profiles`, and `otel_series` SQL tables with cardinality-bounded, TTL-evictable inverted label indexing (`SeriesStore`).
- **Distributed fan-out, PromQL & exporters (`OtlpDistributor`, `BrokerIngestBridge`, `RemoteWriteCodec`, `PrometheusExporter`, `OtlpMetricsExporter`):** Consistent-hash quorum OTLP distribution across replica ingesters, Kafka/NATS broker envelope bridging, `PromQL::SeriesIndex` integration, and Prometheus/OTLP metrics export.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  colonnade-otel:
    github: colonnade-cr/otel
    branch: main
```

**Native prerequisites:** `libzstd-dev`, `pkg-config` (Zstd OTLP payloads via `compress-cr/zstd`), and `libssl-dev` (TLS and `colonnade-metrics`).

## Quick Example

```crystal
require "colonnade-otel"

pool = Arrow::MemoryPool.new
session = Colonnade::Session.new(Colonnade::RuntimeEnv.new(memory_pool: pool))

series_store = Colonnade::Otel::SeriesStore.new(max_series_per_tenant: 100_000)
hub = Colonnade::Otel::OtelIngestHub.new(pool: pool, series_store: series_store)
hub.register_tables(session)

pipeline = Colonnade::Otel::Pipeline.new(
  hub,
  redactor: Colonnade::Otel::PiiRedactor.new,
  series_store: series_store,
)

receiver = Colonnade::Otel::OtlpHttpReceiver.new(
  hub,
  host: "127.0.0.1",
  port: 4318,
  pipeline: pipeline,
)
bound_port = receiver.start
puts "OTLP HTTP receiver listening on :#{bound_port} (query otel_logs, otel_metrics, otel_traces, otel_profiles, otel_series)"
receiver.stop
hub.close
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```

## License

MIT
