require "querious-engine"
require "protobuf"
require "otlp"
require "querious-metrics"
require "querious-functions"
require "querious-promql"
require "./querious/otel/compression"
require "./querious/otel/otlp_proto"
require "./querious/otel/profiles"
require "./querious/otel/series_store"
require "./querious/otel/tables"
require "./querious/otel/pipeline"
require "./querious/otel/promql"
require "./querious/otel/exporter"
require "./querious/otel/receiver"
require "./querious/otel/distributor"

module Querious
  # OpenTelemetry OTLP (Protobuf & JSON), OTLP Profiles / Google `pprof`, and
  # Prometheus Remote-Write ingestion into streaming Querious SQL tables
  # (`otel_logs`, `otel_metrics`, `otel_traces`, `otel_profiles`, `otel_series`),
  # with PII redaction, tail-based sampling, consistent-hash quorum distribution,
  # PromQL series indexing, and Prometheus/OTLP metrics export.
  #
  # Built on `Qard/otlp.cr`, `Qard/protobuf.cr`, and `compress-cr/zstd`.
  #
  # ```
  # require "querious-otel"
  #
  # pool = Arrow::MemoryPool.new
  # session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
  #
  # hub = Querious::Otel::OtelIngestHub.new(pool: pool)
  # hub.register_tables(session)
  #
  # receiver = Querious::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
  # port = receiver.start
  # puts "OTLP receiver listening on :#{port}"
  # receiver.stop
  # hub.close
  # ```
  module Otel
  end
end
