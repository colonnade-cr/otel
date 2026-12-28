require "colonnade-engine"
require "protobuf"
require "otlp"
require "colonnade-metrics"
require "colonnade-functions"
require "colonnade-promql"
require "./colonnade/otel/compression"
require "./colonnade/otel/otlp_proto"
require "./colonnade/otel/profiles"
require "./colonnade/otel/series_store"
require "./colonnade/otel/tables"
require "./colonnade/otel/pipeline"
require "./colonnade/otel/promql"
require "./colonnade/otel/exporter"
require "./colonnade/otel/receiver"
require "./colonnade/otel/distributor"

module Colonnade
  # OpenTelemetry OTLP (Protobuf & JSON), OTLP Profiles / Google `pprof`, and
  # Prometheus Remote-Write ingestion into streaming Colonnade SQL tables
  # (`otel_logs`, `otel_metrics`, `otel_traces`, `otel_profiles`, `otel_series`),
  # with PII redaction, tail-based sampling, consistent-hash quorum distribution,
  # PromQL series indexing, and Prometheus/OTLP metrics export.
  #
  # Built on `Qard/otlp.cr`, `Qard/protobuf.cr`, and `compress-cr/zstd`.
  #
  # ```
  # require "colonnade-otel"
  #
  # pool = Arrow::MemoryPool.new
  # session = Colonnade::Session.new(Colonnade::RuntimeEnv.new(memory_pool: pool))
  #
  # hub = Colonnade::Otel::OtelIngestHub.new(pool: pool)
  # hub.register_tables(session)
  #
  # receiver = Colonnade::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
  # port = receiver.start
  # puts "OTLP receiver listening on :#{port}"
  # receiver.stop
  # hub.close
  # ```
  module Otel
  end
end
