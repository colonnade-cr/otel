# querious-otel

OpenTelemetry OTLP (Protobuf and JSON) streaming ingestion, PromQL query support, and Prometheus/OTLP metrics export for Querious—playing the role of an embedded OpenTelemetry Collector + analytical observability ingestion layer built directly on top of a DataFusion-style SQL engine.

## Features

- **Spec-compliant OTLP Protobuf & JSON codecs (`otlp_proto.cr`, `profiles.cr`):** Zero-dependency decoding of OpenTelemetry `ExportLogsServiceRequest`, `ExportMetricsServiceRequest`, `ExportTraceServiceRequest`, and profiles payloads with bounded Gzip/Zstd decompression (`Otel::Compression`).
- **Turnkey HTTP OTLP receiver (`OtlpHttpReceiver`):** Serves `/v1/logs`, `/v1/metrics`, `/v1/traces`, and profiles endpoints with optional `AuthProvider`, `QuotaEnforcer`, `UsageMeter`, TLS, CORS, and configurable ingestion `Pipeline` processors.
- **Streaming SQL signal tables (`OtelIngestHub`):** `hub.register_tables(session)` exposes incoming telemetry directly as streaming `otel_logs`, `otel_metrics`, `otel_traces`, and profiles SQL tables backed by `OtelStreamTable` and `SeriesStore`.
- **PromQL & exporters:** Includes PromQL translation (`promql.cr`), broker-backed `BrokerIngestBridge` / `Distributor` routing (`distributor.cr`), and `PrometheusExporter` / `OtlpMetricsExporter` for exporting Querious metrics.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  querious-otel:
    github: querious-cr/otel
    branch: main
```

**Native prerequisites:** `libzstd-dev`, `pkg-config` (Zstd OTLP payloads), and `libssl-dev` (TLS and `querious-metrics`).

## Quick Example

```crystal
require "querious-otel"

pool = Querious::Columnar::MemoryPool.new
session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))

hub = Querious::Otel::OtelIngestHub.new(pool: pool)
hub.register_tables(session)

receiver = Querious::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 4318)
bound_port = receiver.start
puts "OTLP HTTP receiver listening on :#{bound_port} (query otel_logs, otel_metrics, otel_traces)"
receiver.stop
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
