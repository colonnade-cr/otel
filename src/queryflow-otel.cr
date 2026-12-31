require "queryflow-engine"
require "protobuf"
require "otlp"
require "queryflow-metrics"
require "queryflow-functions"
require "queryflow-promql"
require "./queryflow/otel/compression"
require "./queryflow/otel/otlp_proto"
require "./queryflow/otel/profiles"
require "./queryflow/otel/series_store"
require "./queryflow/otel/tables"
require "./queryflow/otel/pipeline"
require "./queryflow/otel/promql"
require "./queryflow/otel/exporter"
require "./queryflow/otel/receiver"
require "./queryflow/otel/distributor"

module QueryFlow
  # OpenTelemetry OTLP (Protobuf & JSON), OTLP Profiles / Google `pprof`, and
  # Prometheus Remote-Write ingestion into streaming QueryFlow SQL tables
  # (`otel_logs`, `otel_metrics`, `otel_traces`, `otel_profiles`, `otel_series`),
  # with PII redaction, tail-based sampling, consistent-hash quorum distribution,
  # PromQL series indexing, and Prometheus/OTLP metrics export.
  #
  # Built on `Qard/otlp.cr`, `Qard/protobuf.cr`, and `compress-cr/zstd`.
  #
  # ```
  # require "queryflow-otel"
  #
  # pool = Arrow::MemoryPool.new
  # session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
  #
  # hub = QueryFlow::Otel::OtelIngestHub.new(pool: pool)
  # hub.register_tables(session)
  #
  # receiver = QueryFlow::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
  # port = receiver.start
  # puts "OTLP receiver listening on :#{port}"
  # receiver.stop
  # hub.close
  # ```
  module Otel
  end
end
