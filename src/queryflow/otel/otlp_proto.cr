require "json"
require "base64"
require "digest/sha256"
require "sync"
require "protobuf"
require "otlp"

module QueryFlow
  module Otel
    # Canonical OpenTelemetry Semantic Conventions extractor covering
    # `service.*`, `http.*`, `db.*`, `rpc.*`, `messaging.*`, `k8s.*`,
    # `gen_ai.*`, `cloud.*`, `host.*`, `container.*`, `process.*`, and `faas.*`.
    #
    # ```
    # attrs = QueryFlow::Otel::SemConv.extract(
    #   %({"http.request.method":"GET","custom.key":"ignored"}),
    #   %({"service.name":"api"}),
    # )
    # ```
    module SemConv
      extend self

      # Recognized OpenTelemetry Semantic Convention attribute key prefixes.
      PREFIXES = {
        "service.", "http.", "url.", "network.", "server.", "client.",
        "db.", "rpc.", "messaging.", "k8s.",
        "gen_ai.", "cloud.", "host.", "container.", "process.", "faas.",
      }

      # Extracts recognized SemConv keys from datapoint/span/log attributes and
      # resource attributes (with entity attributes taking precedence over resource).
      def extract(attributes_json : String, resource_attributes_json : String = "{}") : Hash(String, JSON::Any)
        result = {} of String => JSON::Any
        collect_from_json(resource_attributes_json, result)
        collect_from_json(attributes_json, result)
        result
      end

      # Returns `true` if `key` starts with any prefix in `PREFIXES`.
      def semconv_key?(key : String) : Bool
        PREFIXES.any? { |p| key.starts_with?(p) }
      end

      # Parses a JSON attributes object `raw` and inserts recognized SemConv keys into `out_hash`.
      private def collect_from_json(raw : String, out_hash : Hash(String, JSON::Any)) : Nil
        return if raw.empty? || raw == "{}"
        parsed = JSON.parse(raw)
        if h = parsed.as_h?
          h.each do |k, v|
            out_hash[k] = v if semconv_key?(k)
          end
        end
      rescue JSON::ParseException
      end
    end

    # Deterministic series & resource identity computation preventing multi-pod
    # metric collisions by incorporating `tenant_id` + `resource_id` + `metric_name`
    # + sorted datapoint attributes.
    #
    # ```
    # res_id = QueryFlow::Otel::SeriesIdentity.compute_resource_id(%({"service.name":"api"}))
    # sid = QueryFlow::Otel::SeriesIdentity.compute_series_id("acme", res_id, "cpu_usage", %({"host":"a"}))
    # ```
    module SeriesIdentity
      extend self

      # Computes a stable 16-hex-char resource identifier from sorted resource attributes.
      def compute_resource_id(resource_attributes_json : String) : String
        return "0000000000000000" if resource_attributes_json.empty? || resource_attributes_json == "{}"
        digest = Digest::SHA256.new
        canonicalize_json_into(resource_attributes_json, digest)
        digest.final[0, 8].hexstring
      end

      # Computes a deterministic 64-bit `series_id` incorporating:
      # `tenant_id` + `resource_id` + `metric_name` + sorted datapoint attributes.
      def compute_series_id(
        tenant_id : String,
        resource_id : String,
        metric_name : String,
        attributes_json : String,
      ) : UInt64
        digest = Digest::SHA256.new
        digest.update(tenant_id)
        digest.update("\0")
        digest.update(resource_id)
        digest.update("\0")
        digest.update(metric_name)
        digest.update("\0")
        canonicalize_json_into(attributes_json, digest)
        bytes = digest.final
        IO::ByteFormat::BigEndian.decode(UInt64, bytes[0, 8])
      end

      # Feeds sorted `key=json_value` pairs from `raw` into `digest` for deterministic hashing.
      private def canonicalize_json_into(raw : String, digest : Digest::SHA256) : Nil
        return if raw.empty? || raw == "{}"
        parsed = JSON.parse(raw)
        if h = parsed.as_h?
          h.keys.sort.each do |k|
            digest.update(k)
            digest.update("=")
            digest.update(h[k].to_json)
            digest.update("\0")
          end
        else
          digest.update(raw)
        end
      rescue JSON::ParseException
        digest.update(raw)
      end
    end

    # OTLP `Export*ServiceResponse.partial_success` payload (aliased to `::OTLP::ExportPartialSuccess`).
    alias ExportPartialSuccess = ::OTLP::ExportPartialSuccess

    # `google.rpc.Status` wire representation for OTLP/HTTP protobuf & JSON error responses,
    # delegating protobuf wire encoding/decoding to `::OTLP::Protobuf`.
    #
    # ```
    # status = QueryFlow::Otel::RpcStatus.new(
    #   QueryFlow::Otel::RpcStatus::CODE_INVALID_ARGUMENT,
    #   "Invalid OTLP payload",
    # )
    # roundtrip = QueryFlow::Otel::RpcStatus.from_proto(status.to_proto)
    # ```
    struct RpcStatus
      # gRPC status code `OK` (`0`).
      CODE_OK = ::OTLP::RpcStatus::CODE_OK
      # gRPC status code `CANCELLED` (`1`).
      CODE_CANCELLED = ::OTLP::RpcStatus::CODE_CANCELLED
      # gRPC status code `UNKNOWN` (`2`).
      CODE_UNKNOWN = ::OTLP::RpcStatus::CODE_UNKNOWN
      # gRPC status code `INVALID_ARGUMENT` (`3`).
      CODE_INVALID_ARGUMENT = ::OTLP::RpcStatus::CODE_INVALID_ARGUMENT
      # gRPC status code `DEADLINE_EXCEEDED` (`4`).
      CODE_DEADLINE_EXCEEDED = ::OTLP::RpcStatus::CODE_DEADLINE_EXCEEDED
      # gRPC status code `NOT_FOUND` (`5`).
      CODE_NOT_FOUND = ::OTLP::RpcStatus::CODE_NOT_FOUND
      # gRPC status code `PERMISSION_DENIED` (`7`).
      CODE_PERMISSION_DENIED = ::OTLP::RpcStatus::CODE_PERMISSION_DENIED
      # gRPC status code `RESOURCE_EXHAUSTED` (`8`).
      CODE_RESOURCE_EXHAUSTED = ::OTLP::RpcStatus::CODE_RESOURCE_EXHAUSTED
      # gRPC status code `INTERNAL` (`13`).
      CODE_INTERNAL = ::OTLP::RpcStatus::CODE_INTERNAL
      # gRPC status code `UNAVAILABLE` (`14`).
      CODE_UNAVAILABLE = ::OTLP::RpcStatus::CODE_UNAVAILABLE
      # gRPC status code `UNAUTHENTICATED` (`16`).
      CODE_UNAUTHENTICATED = ::OTLP::RpcStatus::CODE_UNAUTHENTICATED

      # Numeric `google.rpc.Code` status value.
      getter code : Int32
      # Human-readable error message.
      getter message : String
      # Optional serialized `google.protobuf.Any` error detail payloads.
      getter details : Array(Bytes)

      # Creates a new `RpcStatus` with `code`, `message`, and optional binary `details`.
      def initialize(
        @code : Int32,
        @message : String,
        @details : Array(Bytes) = [] of Bytes,
      )
      end

      # Encodes this status as a `google.rpc.Status` Protobuf message.
      def to_proto : Bytes
        anys = @details.empty? ? ([] of ::Protobuf::Any) : @details.map { |d| ::Protobuf::Any.from_proto(d) }
        ::OTLP::Protobuf.encode_rpc_status(::OTLP::RpcStatus.new(@code, @message, anys))
      end

      # Decodes a `google.rpc.Status` Protobuf message into an `RpcStatus`.
      def self.from_proto(bytes : Bytes) : RpcStatus
        decoded = ::OTLP::Protobuf.decode_rpc_status(bytes)
        raw_details = decoded.details.empty? ? ([] of Bytes) : decoded.details.map(&.to_proto)
        new(decoded.code, decoded.message, raw_details)
      end

      # Serializes `code` and `message` as a JSON object via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "code", @code
          json.field "message", @message
        end
      end
    end

    # Span Event (`opentelemetry.proto.trace.v1.Span.Event`).
    struct OtelSpanEvent
      # Event timestamp in nanoseconds since the Unix epoch.
      getter time_unix_nano : Int64
      # Event name (e.g. `"exception"`).
      getter name : String
      # JSON object of event attributes.
      getter attributes_json : String
      # Count of event attributes dropped by the instrumentation SDK.
      getter dropped_attributes_count : UInt32

      # Creates a new `OtelSpanEvent`.
      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @name : String = "",
        @attributes_json : String = "{}",
        @dropped_attributes_count : UInt32 = 0_u32,
      )
      end

      # Serializes this span event to JSON via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "time_unix_nano", @time_unix_nano
          json.field "name", @name
          json.field "attributes_json", @attributes_json
          json.field "dropped_attributes_count", @dropped_attributes_count
        end
      end
    end

    # Span Link (`opentelemetry.proto.trace.v1.Span.Link`).
    struct OtelSpanLink
      # Hex-encoded trace identifier of the linked span.
      getter trace_id : String
      # Hex-encoded span identifier of the linked span.
      getter span_id : String
      # W3C `tracestate` header associated with the link.
      getter trace_state : String
      # JSON object of link attributes.
      getter attributes_json : String
      # Count of link attributes dropped by the instrumentation SDK.
      getter dropped_attributes_count : UInt32
      # W3C trace flags bitmask attached to the link.
      getter flags : UInt32

      # Creates a new `OtelSpanLink`.
      def initialize(
        @trace_id : String = "",
        @span_id : String = "",
        @trace_state : String = "",
        @attributes_json : String = "{}",
        @dropped_attributes_count : UInt32 = 0_u32,
        @flags : UInt32 = 0_u32,
      )
      end

      # Serializes this span link to JSON via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "trace_id", @trace_id
          json.field "span_id", @span_id
          json.field "trace_state", @trace_state
          json.field "attributes_json", @attributes_json
          json.field "dropped_attributes_count", @dropped_attributes_count
          json.field "flags", @flags
        end
      end
    end

    # Summary quantile (`SummaryDataPoint.ValueAtQuantile`).
    struct OtelSummaryQuantile
      # Quantile rank in `0.0..1.0` (e.g. `0.5`, `0.99`).
      getter quantile : Float64
      # Observed value at `quantile`.
      getter value : Float64

      # Creates a new `OtelSummaryQuantile` pair.
      def initialize(@quantile : Float64, @value : Float64)
      end

      # Serializes this quantile entry to JSON via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "quantile", @quantile
          json.field "value", @value
        end
      end
    end

    # Metric Exemplar (`opentelemetry.proto.metrics.v1.Exemplar`).
    struct OtelExemplar
      # Exemplar measurement timestamp in nanoseconds since the Unix epoch.
      getter time_unix_nano : Int64
      # Measured exemplar numeric value.
      getter value : Float64
      # Hex-encoded trace ID correlated with this exemplar.
      getter trace_id : String
      # Hex-encoded span ID correlated with this exemplar.
      getter span_id : String
      # JSON object of filtered attributes attached to this exemplar.
      getter filtered_attributes_json : String

      # Creates a new `OtelExemplar`.
      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @value : Float64 = 0.0,
        @trace_id : String = "",
        @span_id : String = "",
        @filtered_attributes_json : String = "{}",
      )
      end

      # Serializes this exemplar to JSON via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "time_unix_nano", @time_unix_nano
          json.field "value", @value
          json.field "trace_id", @trace_id
          json.field "span_id", @span_id
          json.field "filtered_attributes_json", @filtered_attributes_json
        end
      end
    end

    # Canonical OpenTelemetry log record (full v1/v2 spec, backward-compatible with `otel_logs`).
    struct OtelLogRecord
      # Event timestamp in nanoseconds since the Unix epoch (falls back to `observed_time_unix_nano`).
      getter time_unix_nano : Int64
      # Collector/SDK observation timestamp in nanoseconds since the Unix epoch.
      getter observed_time_unix_nano : Int64
      # OpenTelemetry severity number (`0`..`24`).
      getter severity_number : Int32
      # Human-readable severity label (e.g. `"INFO"`, `"ERROR"`).
      getter severity_text : String
      # Logical service name extracted from `service.name` resource attribute.
      getter service_name : String
      # Stringified log message body.
      getter body : String
      # OTLP `AnyValue` kind of the original log body (`"string"`, `"kvlist"`, `"array"`, `"int"`, `"double"`, `"bool"`, `"bytes"`, `"empty"`).
      getter body_type : String
      # Lossless JSON serialization of the original structured or scalar log body.
      getter body_json : String
      # Optional OTLP v1.3+ semantic event name.
      getter event_name : String
      # Correlated hex-encoded 16-byte trace ID, if present.
      getter trace_id : String
      # Correlated hex-encoded 8-byte span ID, if present.
      getter span_id : String
      # W3C trace flags bitmask.
      getter trace_flags : UInt32
      # Count of log attributes dropped by the instrumentation SDK.
      getter dropped_attributes_count : UInt32
      # OpenTelemetry schema URL from the enclosing scope or resource.
      getter schema_url : String
      # JSON object of log record attributes.
      getter attributes_json : String
      # JSON object of resource attributes.
      getter resource_attributes_json : String
      # Instrumentation scope name.
      getter scope_name : String
      # Instrumentation scope version.
      getter scope_version : String
      # Multi-tenant isolation identifier (defaults to `"default"`).
      getter tenant_id : String

      # Creates a new `OtelLogRecord`.
      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @severity_number : Int32 = 0,
        @severity_text : String = "",
        @service_name : String = "",
        @body : String = "",
        @trace_id : String = "",
        @span_id : String = "",
        @attributes_json : String = "{}",
        @observed_time_unix_nano : Int64 = 0_i64,
        @body_type : String = "string",
        body_json : String? = nil,
        @event_name : String = "",
        @trace_flags : UInt32 = 0_u32,
        @dropped_attributes_count : UInt32 = 0_u32,
        @schema_url : String = "",
        @resource_attributes_json : String = "{}",
        @scope_name : String = "",
        @scope_version : String = "",
        @tenant_id : String = "default",
      )
        @body_json = body_json || (@body.empty? ? "" : @body.to_json)
      end
    end

    # Canonical OpenTelemetry metric data point (full Gauge, Sum, Histogram,
    # ExponentialHistogram, Summary, Exemplars, metadata, and series identity;
    # 100% backward-compatible with existing `OtelMetricPoint` constructors).
    struct OtelMetricPoint
      # Data point end/observation timestamp in nanoseconds since the Unix epoch.
      getter time_unix_nano : Int64
      # Data point start timestamp in nanoseconds since the Unix epoch (for cumulative/delta windows).
      getter start_time_unix_nano : Int64
      # Logical service name extracted from `service.name` resource attribute.
      getter service_name : String
      # Metric instrument name.
      getter name : String
      # Metric kind (`"gauge"`, `"sum"`, `"histogram"`, `"exponential_histogram"`, `"summary"`).
      getter metric_type : String
      # Primary scalar value (for histograms/summaries, equals `sum || count`).
      getter value : Float64
      # Measurement unit string (UCUM/OTel convention).
      getter unit : String
      # Human-readable metric description.
      getter description : String
      # JSON object of metric-level metadata attributes.
      getter metadata_json : String
      # JSON object of datapoint attributes.
      getter attributes_json : String
      # JSON object of resource attributes.
      getter resource_attributes_json : String
      # Deterministic 16-hex-character resource identity hash.
      getter resource_id : String
      # Instrumentation scope name.
      getter scope_name : String
      # Instrumentation scope version.
      getter scope_version : String
      # OpenTelemetry schema URL from the enclosing scope or resource.
      getter schema_url : String
      # Multi-tenant isolation identifier (defaults to `"default"`).
      getter tenant_id : String
      # Deterministic 64-bit series identity hash computed by `SeriesIdentity.compute_series_id`.
      getter series_id : UInt64
      # OTLP `AggregationTemporality` integer (`0` = unspecified, `1` = delta, `2` = cumulative).
      getter aggregation_temporality : Int32
      # Whether a `sum` metric is monotonic (counter).
      getter? is_monotonic : Bool
      # OTLP `DataPointFlags` bitmask.
      getter flags : UInt32
      # Observation count for histogram, exponential histogram, and summary points.
      getter count : UInt64?
      # Sum of observations for histogram, exponential histogram, and summary points.
      getter sum : Float64?
      # Minimum observed value for histogram and exponential histogram points.
      getter min : Float64?
      # Maximum observed value for histogram and exponential histogram points.
      getter max : Float64?
      # Explicit histogram bucket observation counts.
      getter bucket_counts : Array(UInt64)
      # Explicit histogram upper bucket boundaries.
      getter explicit_bounds : Array(Float64)
      # Exponential histogram scale factor.
      getter scale : Int32?
      # Exponential histogram zero-bucket observation count.
      getter zero_count : UInt64?
      # Exponential histogram zero-bucket threshold width.
      getter zero_threshold : Float64?
      # Starting bucket index offset for positive exponential histogram buckets.
      getter positive_offset : Int32?
      # Bucket counts for positive exponential histogram buckets.
      getter positive_bucket_counts : Array(UInt64)
      # Starting bucket index offset for negative exponential histogram buckets.
      getter negative_offset : Int32?
      # Bucket counts for negative exponential histogram buckets.
      getter negative_bucket_counts : Array(UInt64)
      # Quantile value entries for `summary` metrics.
      getter quantile_values : Array(OtelSummaryQuantile)
      # Trace-linked exemplars attached to this data point.
      getter exemplars : Array(OtelExemplar)

      # Creates a new `OtelMetricPoint`, automatically deriving `resource_id` and
      # `series_id` when not explicitly provided.
      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @service_name : String = "",
        @name : String = "",
        @metric_type : String = "gauge",
        @value : Float64 = 0.0,
        @unit : String = "",
        @attributes_json : String = "{}",
        @start_time_unix_nano : Int64 = 0_i64,
        @aggregation_temporality : Int32 = 0,
        @is_monotonic : Bool = false,
        @flags : UInt32 = 0_u32,
        @description : String = "",
        @metadata_json : String = "{}",
        @count : UInt64? = nil,
        @sum : Float64? = nil,
        @min : Float64? = nil,
        @max : Float64? = nil,
        @bucket_counts : Array(UInt64) = [] of UInt64,
        @explicit_bounds : Array(Float64) = [] of Float64,
        @scale : Int32? = nil,
        @zero_count : UInt64? = nil,
        @zero_threshold : Float64? = nil,
        @positive_offset : Int32? = nil,
        @positive_bucket_counts : Array(UInt64) = [] of UInt64,
        @negative_offset : Int32? = nil,
        @negative_bucket_counts : Array(UInt64) = [] of UInt64,
        @quantile_values : Array(OtelSummaryQuantile) = [] of OtelSummaryQuantile,
        @exemplars : Array(OtelExemplar) = [] of OtelExemplar,
        @resource_attributes_json : String = "{}",
        resource_id : String? = nil,
        @scope_name : String = "",
        @scope_version : String = "",
        @schema_url : String = "",
        @tenant_id : String = "default",
        series_id : UInt64? = nil,
      )
        @resource_id = resource_id || SeriesIdentity.compute_resource_id(@resource_attributes_json)
        @series_id = series_id || SeriesIdentity.compute_series_id(@tenant_id, @resource_id, @name, @attributes_json)
      end
    end

    # Canonical OpenTelemetry trace span (full spec: status_message, trace_state,
    # flags, kind, events, links + Link.flags, schema_url, dropped_*_count,
    # resource/scope metadata; 100% backward-compatible with `otel_traces`).
    struct OtelSpan
      # Span start timestamp in nanoseconds since the Unix epoch.
      getter start_time_unix_nano : Int64
      # Span end timestamp in nanoseconds since the Unix epoch.
      getter end_time_unix_nano : Int64
      # Computed span duration in nanoseconds (`end_time_unix_nano - start_time_unix_nano`).
      getter duration_ns : Int64
      # Logical service name extracted from `service.name` resource attribute.
      getter service_name : String
      # Hex-encoded 16-byte OpenTelemetry trace ID.
      getter trace_id : String
      # Hex-encoded 8-byte OpenTelemetry span ID.
      getter span_id : String
      # Hex-encoded parent span ID (empty string for root spans).
      getter parent_span_id : String
      # W3C `tracestate` header string.
      getter trace_state : String
      # Operation / span name.
      getter name : String
      # OTLP `SpanKind` integer (`0` = unspecified, `1` = internal, `2` = server, `3` = client, `4` = producer, `5` = consumer).
      getter kind : Int32
      # OTLP `StatusCode` integer (`0` = unset, `1` = ok, `2` = error).
      getter status_code : Int32
      # Human-readable status description (populated on error spans).
      getter status_message : String
      # W3C trace flags bitmask.
      getter flags : UInt32
      # JSON object of span attributes.
      getter attributes_json : String
      # JSON object of resource attributes.
      getter resource_attributes_json : String
      # Instrumentation scope name.
      getter scope_name : String
      # Instrumentation scope version.
      getter scope_version : String
      # JSON object of instrumentation scope attributes.
      getter scope_attributes_json : String
      # OpenTelemetry schema URL from the enclosing scope or resource.
      getter schema_url : String
      # Count of span attributes dropped by the instrumentation SDK.
      getter dropped_attributes_count : UInt32
      # Count of span events dropped by the instrumentation SDK.
      getter dropped_events_count : UInt32
      # Count of span links dropped by the instrumentation SDK.
      getter dropped_links_count : UInt32
      # Timestamped events recorded during this span.
      getter events : Array(OtelSpanEvent)
      # Causal links to spans in the same or other traces.
      getter links : Array(OtelSpanLink)
      # Multi-tenant isolation identifier (defaults to `"default"`).
      getter tenant_id : String

      # Creates a new `OtelSpan`, automatically deriving `duration_ns` when omitted.
      def initialize(
        @start_time_unix_nano : Int64 = 0_i64,
        @end_time_unix_nano : Int64 = 0_i64,
        duration_ns : Int64? = nil,
        @service_name : String = "",
        @trace_id : String = "",
        @span_id : String = "",
        @parent_span_id : String = "",
        @name : String = "",
        @status_code : Int32 = 0,
        @attributes_json : String = "{}",
        @status_message : String = "",
        @trace_state : String = "",
        @flags : UInt32 = 0_u32,
        @kind : Int32 = 0,
        @events : Array(OtelSpanEvent) = [] of OtelSpanEvent,
        @links : Array(OtelSpanLink) = [] of OtelSpanLink,
        @schema_url : String = "",
        @dropped_attributes_count : UInt32 = 0_u32,
        @dropped_events_count : UInt32 = 0_u32,
        @dropped_links_count : UInt32 = 0_u32,
        @resource_attributes_json : String = "{}",
        @scope_name : String = "",
        @scope_version : String = "",
        @scope_attributes_json : String = "{}",
        @tenant_id : String = "default",
      )
        @duration_ns = duration_ns || (
          @end_time_unix_nano >= @start_time_unix_nano ? (@end_time_unix_nano - @start_time_unix_nano) : 0_i64
        )
      end

      # Extracts recognized OpenTelemetry Semantic Convention attributes from this
      # span's `attributes_json` and `resource_attributes_json`.
      def semconv_attributes : Hash(String, JSON::Any)
        SemConv.extract(@attributes_json, @resource_attributes_json)
      end
    end

    # Backwards-compatible Protobuf v3 wire writer delegating to `::Protobuf::Writer`
    # with `*_always` convenience helpers for downstream callers.
    class WireWriter < ::Protobuf::Writer
      # Writes a Protobuf varint field at `field_num` even when `value` is `0`.
      def write_varint_field_always(field_num : Int32, value : Int64 | UInt64 | Int32 | UInt32) : Nil
        write_varint_field(field_num, value, emit_default: true)
      end

      # Writes a Protobuf string field at `field_num` even when `str` is empty.
      def write_string_field_always(field_num : Int32, str : String) : Nil
        write_string_field(field_num, str, emit_empty: true)
      end
    end

    # Backwards-compatible Protobuf v3 wire reader alias delegating directly to `::Protobuf::Reader`.
    alias WireReader = ::Protobuf::Reader

    # Official OpenTelemetry OTLP v1/v2 Protobuf & JSON wire codecs (backed by
    # `Qard/otlp.cr` and `Qard/protobuf.cr`) for:
    # - `ExportLogsServiceRequest` (`opentelemetry.proto.collector.logs.v1`)
    # - `ExportMetricsServiceRequest` (`opentelemetry.proto.collector.metrics.v1`)
    # - `ExportTraceServiceRequest` (`opentelemetry.proto.collector.trace.v1`)
    # - `Export*ServiceResponse` (`partial_success`) & `google.rpc.Status`
    #
    # ```
    # bytes = QueryFlow::Otel::OtlpProto.encode_logs([
    #   QueryFlow::Otel::OtelLogRecord.new(service_name: "api", body: "started"),
    # ])
    # records = QueryFlow::Otel::OtlpProto.decode_logs(bytes)
    # ```
    module OtlpProto
      extend self

      # OTLP `AGGREGATION_TEMPORALITY_UNSPECIFIED` (`0`).
      AGGREGATION_TEMPORALITY_UNSPECIFIED = 0
      # OTLP `AGGREGATION_TEMPORALITY_DELTA` (`1`).
      AGGREGATION_TEMPORALITY_DELTA = 1
      # OTLP `AGGREGATION_TEMPORALITY_CUMULATIVE` (`2`).
      AGGREGATION_TEMPORALITY_CUMULATIVE = 2

      # 64-bit FNV-1a initial offset basis (`0xcbf29ce484222325`).
      FNV1A_64_OFFSET_BASIS = 0xcbf29ce484222325_u64
      # 64-bit FNV-1a prime multiplier (`0x00000100000001b3`).
      FNV1A_64_PRIME = 0x00000100000001b3_u64

      # Computes a deterministic 64-bit FNV-1a hash for collision-free resource,
      # scope, and partition IDs (eliminating 32-bit FNV-1a's ~77k birthday cliff).
      def fnv1a_64(bytes : Bytes) : UInt64
        hash = FNV1A_64_OFFSET_BASIS
        bytes.each do |b|
          hash ^= b.to_u64
          hash &*= FNV1A_64_PRIME
        end
        hash
      end

      # Overload accepting a `String` without intermediate allocation.
      def fnv1a_64(str : String) : UInt64
        fnv1a_64(str.to_slice)
      end

      # Alias for `fnv1a_64` computing a 64-bit collision-resistant hash.
      def hash64(bytes : Bytes) : UInt64
        fnv1a_64(bytes)
      end

      # Alias for `fnv1a_64` accepting a `String`.
      def hash64(str : String) : UInt64
        fnv1a_64(str.to_slice)
      end

      # Encodes an OTLP `Export*ServiceResponse` protobuf message with optional `partial_success`.
      def encode_export_response(partial_success : ExportPartialSuccess? = nil) : Bytes
        ::OTLP::Protobuf.encode_export_response(:traces, partial_success)
      end

      # Encodes an OTLP/JSON `Export*ServiceResponse` payload with signal-specific `partialSuccess` keys.
      def encode_export_response_json(signal : Symbol, partial_success : ExportPartialSuccess? = nil) : String
        ::OTLP::JSON.encode_export_response(signal, partial_success)
      end

      # ------------------------------------------------------------------
      # Logs: ExportLogsServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `records` into an OTLP `ExportLogsServiceRequest` Protobuf payload.
      def encode_logs(records : Array(OtelLogRecord)) : Bytes
        return Bytes.empty if records.empty?

        grouped = group_by_service(records, &.service_name)
        resource_logs = grouped.map do |service_name, svc_records|
          first = svc_records[0]
          res = build_otlp_resource(service_name, first.resource_attributes_json)
          scope = build_otlp_scope(first.scope_name, first.scope_version)
          otlp_records = svc_records.map do |rec|
            body = if rec.body_type != "empty" && (!rec.body.empty? || !rec.body_json.empty?)
                     if !rec.body_json.empty? && rec.body_type != "string"
                       begin
                         json_to_otlp_any(JSON.parse(rec.body_json))
                       rescue JSON::ParseException
                         ::OTLP::AnyValue.new(rec.body)
                       end
                     else
                       ::OTLP::AnyValue.new(rec.body)
                     end
                   end
            ::OTLP::LogRecord.new(
              time_unix_nano: rec.time_unix_nano.to_u64!,
              observed_time_unix_nano: rec.observed_time_unix_nano.to_u64!,
              severity_number: ::OTLP::SeverityNumber.from_value?(rec.severity_number) || ::OTLP::SeverityNumber::Unspecified,
              severity_text: rec.severity_text,
              body: body,
              attributes: json_attrs_to_otlp_kvs(rec.attributes_json),
              dropped_attributes_count: rec.dropped_attributes_count,
              flags: rec.trace_flags,
              trace_id: rec.trace_id.empty? ? Bytes.empty : hex_to_bytes(rec.trace_id),
              span_id: rec.span_id.empty? ? Bytes.empty : hex_to_bytes(rec.span_id),
              event_name: rec.event_name,
            )
          end
          ::OTLP::ResourceLogs.new(
            resource: res,
            scope_logs: [::OTLP::ScopeLogs.new(scope: scope, log_records: otlp_records, schema_url: first.schema_url)],
            schema_url: first.schema_url,
          )
        end
        ::OTLP::Protobuf.encode_logs(::OTLP::LogsData.new(resource_logs))
      end

      # Decodes an OTLP `ExportLogsServiceRequest` Protobuf payload into `OtelLogRecord`s.
      def decode_logs(bytes : Bytes, tenant_id : String = "default") : Array(OtelLogRecord)
        return [] of OtelLogRecord if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        records = Array(OtelLogRecord).new(est)

        with_decode_scratch do |scratch|
          cur = ::Protobuf::SliceReader.new(bytes)
          cur.each_field do |fn, wt|
            if fn == 1 && wt == ::Protobuf::WIRE_LEN
              decode_resource_logs_fast(cur.read_slice, records, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        records
      end

      # Decodes an OTLP/JSON `ExportLogsServiceRequest` payload into `OtelLogRecord`s.
      def decode_logs_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelLogRecord)
        str = payload.is_a?(String) ? payload : String.new(payload)
        return [] of OtelLogRecord if str.blank?

        data = ::OTLP::JSON.decode_logs(str)
        records = [] of OtelLogRecord

        data.resource_logs.each do |rl|
          service_name, res_attrs_json = otlp_resource_to_service_and_json(rl.resource)
          rl_schema_url = rl.schema_url

          rl.scope_logs.each do |sl|
            scope_name = sl.scope.try(&.name) || ""
            scope_ver = sl.scope.try(&.version) || ""
            sl_schema_url = sl.schema_url.empty? ? rl_schema_url : sl.schema_url

            sl.log_records.each do |lr|
              raw_time_ns = lr.time_unix_nano.to_i64!
              observed_ns = lr.observed_time_unix_nano.to_i64!
              time_ns = raw_time_ns != 0_i64 ? raw_time_ns : observed_ns
              body_type, body_str, body_json = otlp_any_to_body(lr.body)

              records << OtelLogRecord.new(
                time_unix_nano: time_ns,
                severity_number: lr.severity_number.value,
                severity_text: lr.severity_text,
                service_name: service_name,
                body: body_str,
                trace_id: lr.trace_id_hex,
                span_id: lr.span_id_hex,
                attributes_json: otlp_kvs_to_json(lr.attributes),
                observed_time_unix_nano: observed_ns,
                body_type: body_type,
                body_json: body_json,
                event_name: lr.event_name,
                trace_flags: lr.flags,
                dropped_attributes_count: lr.dropped_attributes_count,
                schema_url: sl_schema_url,
                resource_attributes_json: res_attrs_json,
                scope_name: scope_name,
                scope_version: scope_ver,
                tenant_id: tenant_id,
              )
            end
          end
        end

        records
      end

      # ------------------------------------------------------------------
      # Metrics: ExportMetricsServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `points` into an OTLP `ExportMetricsServiceRequest` Protobuf payload.
      def encode_metrics(points : Array(OtelMetricPoint)) : Bytes
        return Bytes.empty if points.empty?

        grouped = group_by_service(points, &.service_name)
        resource_metrics = grouped.map do |service_name, svc_points|
          first = svc_points[0]
          res = build_otlp_resource(service_name, first.resource_attributes_json)
          scope = build_otlp_scope(first.scope_name, first.scope_version)

          metric_groups = {} of {String, String, String} => Array(OtelMetricPoint)
          svc_points.each do |pt|
            key = {pt.name, pt.metric_type.downcase, pt.unit}
            list = metric_groups[key]?
            if list
              list << pt
            else
              metric_groups[key] = [pt]
            end
          end

          otlp_metrics = metric_groups.map do |(name, mtype, unit), mpoints|
            mfirst = mpoints[0]
            temp_val = mfirst.aggregation_temporality > 0 ? mfirst.aggregation_temporality : AGGREGATION_TEMPORALITY_CUMULATIVE
            temp = ::OTLP::AggregationTemporality.from_value?(temp_val) || ::OTLP::AggregationTemporality::Cumulative
            metric_data : ::OTLP::MetricData = case mtype
            when "sum", "counter"
              ::OTLP::Sum.new(
                data_points: mpoints.map { |pt| build_otlp_number_dp(pt) },
                aggregation_temporality: temp,
                is_monotonic: mfirst.is_monotonic? || mtype == "counter",
              )
            when "histogram"
              ::OTLP::Histogram.new(
                data_points: mpoints.map { |pt| build_otlp_histogram_dp(pt) },
                aggregation_temporality: temp,
              )
            when "exponential_histogram"
              ::OTLP::ExponentialHistogram.new(
                data_points: mpoints.map { |pt| build_otlp_exp_histogram_dp(pt) },
                aggregation_temporality: temp,
              )
            when "summary"
              ::OTLP::Summary.new(
                data_points: mpoints.map { |pt| build_otlp_summary_dp(pt) },
              )
            else
              ::OTLP::Gauge.new(
                data_points: mpoints.map { |pt| build_otlp_number_dp(pt) },
              )
            end
            ::OTLP::Metric.new(
              name: name,
              description: mfirst.description,
              unit: unit,
              data: metric_data,
              metadata: json_attrs_to_otlp_kvs(mfirst.metadata_json),
            )
          end

          ::OTLP::ResourceMetrics.new(
            resource: res,
            scope_metrics: [::OTLP::ScopeMetrics.new(scope: scope, metrics: otlp_metrics, schema_url: first.schema_url)],
            schema_url: first.schema_url,
          )
        end
        ::OTLP::Protobuf.encode_metrics(::OTLP::MetricsData.new(resource_metrics))
      end

      # Decodes an OTLP `ExportMetricsServiceRequest` Protobuf payload into `OtelMetricPoint`s.
      def decode_metrics(bytes : Bytes, tenant_id : String = "default") : Array(OtelMetricPoint)
        return [] of OtelMetricPoint if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        points = Array(OtelMetricPoint).new(est)

        with_decode_scratch do |scratch|
          cur = ::Protobuf::SliceReader.new(bytes)
          cur.each_field do |fn, wt|
            if fn == 1 && wt == ::Protobuf::WIRE_LEN
              decode_resource_metrics_fast(cur.read_slice, points, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        points
      end

      # Decodes an OTLP/JSON `ExportMetricsServiceRequest` payload into `OtelMetricPoint`s.
      def decode_metrics_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelMetricPoint)
        str = payload.is_a?(String) ? payload : String.new(payload)
        return [] of OtelMetricPoint if str.blank?

        data = ::OTLP::JSON.decode_metrics(str)
        points = [] of OtelMetricPoint

        data.resource_metrics.each do |rm|
          service_name, res_attrs_json = otlp_resource_to_service_and_json(rm.resource)
          res_id = SeriesIdentity.compute_resource_id(res_attrs_json)
          rm_schema_url = rm.schema_url

          rm.scope_metrics.each do |sm|
            scope_name = sm.scope.try(&.name) || ""
            scope_ver = sm.scope.try(&.version) || ""
            sm_schema_url = sm.schema_url.empty? ? rm_schema_url : sm.schema_url

            sm.metrics.each do |m|
              meta_json = otlp_kvs_to_json(m.metadata)
              case md = m.data
              when ::OTLP::Gauge
                md.data_points.each do |dp|
                  points << OtelMetricPoint.new(
                    time_unix_nano: dp.time_unix_nano.to_i64!,
                    service_name: service_name,
                    name: m.name,
                    metric_type: "gauge",
                    value: dp.value.to_f64,
                    unit: m.unit,
                    attributes_json: otlp_kvs_to_json(dp.attributes),
                    start_time_unix_nano: dp.start_time_unix_nano.to_i64!,
                    aggregation_temporality: 0,
                    is_monotonic: false,
                    flags: dp.flags,
                    description: m.description,
                    metadata_json: meta_json,
                    exemplars: convert_otlp_exemplars(dp.exemplars),
                    resource_attributes_json: res_attrs_json,
                    resource_id: res_id,
                    scope_name: scope_name,
                    scope_version: scope_ver,
                    schema_url: sm_schema_url,
                    tenant_id: tenant_id,
                  )
                end
              when ::OTLP::Sum
                md.data_points.each do |dp|
                  points << OtelMetricPoint.new(
                    time_unix_nano: dp.time_unix_nano.to_i64!,
                    service_name: service_name,
                    name: m.name,
                    metric_type: "sum",
                    value: dp.value.to_f64,
                    unit: m.unit,
                    attributes_json: otlp_kvs_to_json(dp.attributes),
                    start_time_unix_nano: dp.start_time_unix_nano.to_i64!,
                    aggregation_temporality: md.aggregation_temporality.value,
                    is_monotonic: md.is_monotonic?,
                    flags: dp.flags,
                    description: m.description,
                    metadata_json: meta_json,
                    exemplars: convert_otlp_exemplars(dp.exemplars),
                    resource_attributes_json: res_attrs_json,
                    resource_id: res_id,
                    scope_name: scope_name,
                    scope_version: scope_ver,
                    schema_url: sm_schema_url,
                    tenant_id: tenant_id,
                  )
                end
              when ::OTLP::Histogram
                md.data_points.each do |dp|
                  points << OtelMetricPoint.new(
                    time_unix_nano: dp.time_unix_nano.to_i64!,
                    service_name: service_name,
                    name: m.name,
                    metric_type: "histogram",
                    value: dp.sum || dp.count.to_f64,
                    unit: m.unit,
                    attributes_json: otlp_kvs_to_json(dp.attributes),
                    start_time_unix_nano: dp.start_time_unix_nano.to_i64!,
                    aggregation_temporality: md.aggregation_temporality.value,
                    flags: dp.flags,
                    description: m.description,
                    metadata_json: meta_json,
                    count: dp.count,
                    sum: dp.sum,
                    min: dp.min,
                    max: dp.max,
                    bucket_counts: dp.bucket_counts,
                    explicit_bounds: dp.explicit_bounds,
                    exemplars: convert_otlp_exemplars(dp.exemplars),
                    resource_attributes_json: res_attrs_json,
                    resource_id: res_id,
                    scope_name: scope_name,
                    scope_version: scope_ver,
                    schema_url: sm_schema_url,
                    tenant_id: tenant_id,
                  )
                end
              when ::OTLP::ExponentialHistogram
                md.data_points.each do |dp|
                  points << OtelMetricPoint.new(
                    time_unix_nano: dp.time_unix_nano.to_i64!,
                    service_name: service_name,
                    name: m.name,
                    metric_type: "exponential_histogram",
                    value: dp.sum || dp.count.to_f64,
                    unit: m.unit,
                    attributes_json: otlp_kvs_to_json(dp.attributes),
                    start_time_unix_nano: dp.start_time_unix_nano.to_i64!,
                    aggregation_temporality: md.aggregation_temporality.value,
                    flags: dp.flags,
                    description: m.description,
                    metadata_json: meta_json,
                    count: dp.count,
                    sum: dp.sum,
                    min: dp.min,
                    max: dp.max,
                    scale: dp.scale,
                    zero_count: dp.zero_count,
                    zero_threshold: dp.zero_threshold,
                    positive_offset: dp.positive.offset,
                    positive_bucket_counts: dp.positive.bucket_counts,
                    negative_offset: dp.negative.offset,
                    negative_bucket_counts: dp.negative.bucket_counts,
                    exemplars: convert_otlp_exemplars(dp.exemplars),
                    resource_attributes_json: res_attrs_json,
                    resource_id: res_id,
                    scope_name: scope_name,
                    scope_version: scope_ver,
                    schema_url: sm_schema_url,
                    tenant_id: tenant_id,
                  )
                end
              when ::OTLP::Summary
                md.data_points.each do |dp|
                  qvs = dp.quantile_values.map { |qv| OtelSummaryQuantile.new(qv.quantile, qv.value) }
                  points << OtelMetricPoint.new(
                    time_unix_nano: dp.time_unix_nano.to_i64!,
                    service_name: service_name,
                    name: m.name,
                    metric_type: "summary",
                    value: dp.sum,
                    unit: m.unit,
                    attributes_json: otlp_kvs_to_json(dp.attributes),
                    start_time_unix_nano: dp.start_time_unix_nano.to_i64!,
                    flags: dp.flags,
                    description: m.description,
                    metadata_json: meta_json,
                    count: dp.count,
                    sum: dp.sum,
                    quantile_values: qvs,
                    resource_attributes_json: res_attrs_json,
                    resource_id: res_id,
                    scope_name: scope_name,
                    scope_version: scope_ver,
                    schema_url: sm_schema_url,
                    tenant_id: tenant_id,
                  )
                end
              end
            end
          end
        end

        points
      end

      # ------------------------------------------------------------------
      # Traces: ExportTraceServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `spans` into an OTLP `ExportTraceServiceRequest` Protobuf payload
      # using a pooled off-GC `Protobuf::FastWriter`.
      #
      # ```
      # bytes = QueryFlow::Otel::OtlpProto.encode_traces([
      #   QueryFlow::Otel::OtelSpan.new(service_name: "api", name: "GET /items"),
      # ])
      # spans = QueryFlow::Otel::OtlpProto.decode_traces(bytes)
      # ```
      def encode_traces(spans : Array(OtelSpan)) : Bytes
        return Bytes.empty if spans.empty?

        with_encode_scratch do |scratch|
          w = scratch.writer_ref
          encode_traces_into(w, spans, scratch)
          scratch.to_gc_bytes
        end
      end

      # :nodoc:
      EMPTY_EVENTS = [] of OtelSpanEvent
      # :nodoc:
      EMPTY_LINKS = [] of OtelSpanLink
      # :nodoc:
      EMPTY_EXEMPLARS = [] of OtelExemplar
      # :nodoc:
      SERVICE_NAME_BYTES = "service.name".to_slice

      # :nodoc:
      HEX_DIGITS_LUT = begin
        lut = StaticArray(UInt16, 256).new(0_u16)
        chars = "0123456789abcdef".to_slice
        256.times do |i|
          lo = chars[i >> 4].to_u16
          hi = chars[i & 0x0F].to_u16
          lut[i] = lo | (hi << 8)
        end
        lut
      end

      # :nodoc:
      HEX_NIBBLE_LUT = begin
        lut = StaticArray(UInt8, 256).new(0xFF_u8)
        10.times { |i| lut['0'.ord + i] = i.to_u8 }
        6.times do |i|
          lut['a'.ord + i] = (10 + i).to_u8
          lut['A'.ord + i] = (10 + i).to_u8
        end
        lut
      end

      # Pooled per-encode scratch state for zero-sub-allocation OTLP trace encoding.
      private class TraceEncodeScratch
        # Default initial native byte capacity for the protobuf `FastWriter` (256 KiB).
        DEFAULT_FW_CAP = 262_144
        # Maximum retained `FastWriter` buffer capacity (2 MiB); larger buffers are freed on reset.
        MAX_RETAINED_FW_CAP = 2_097_152
        # Maximum retained string-unescape buffer capacity (64 KiB) before reallocating on reset.
        MAX_RETAINED_STR_CAP = 65_536
        # Maximum number of `TraceEncodeScratch` instances kept in the shared pool.
        MAX_POOLED_SCRATCHES = 16
        # Number of direct-mapped slots in the per-encode encoded-attributes cache (power of two).
        ATTR_CACHE_SIZE = 128
        # Bitmask (`ATTR_CACHE_SIZE - 1`) for fast modulo indexing into the attribute cache.
        ATTR_CACHE_MASK = ATTR_CACHE_SIZE - 1
        # Maximum encoded byte length eligible for caching in `attr_arena`.
        MAX_CACHED_ATTR_LEN = 512
        # Maximum byte capacity of `attr_arena` for caching encoded span attribute blobs (64 KiB).
        MAX_ATTR_ARENA_BYTES = 65_536

        @fw : ::Protobuf::FastWriter
        # Reusable off-GC buffer for unescaping JSON string literals during attribute encoding.
        getter unescape_buf : NativeByteBuffer
        # Reusable off-GC arena storing pre-encoded protobuf attribute byte sequences.
        getter attr_arena : NativeByteBuffer
        # Direct-mapped cache keys storing the source `attributes_json` string per slot.
        getter attr_cache_keys : Slice(String?)
        # Byte offsets into `attr_arena` corresponding to each `attr_cache_keys` slot.
        getter attr_cache_offs : Slice(Int32)
        # Encoded byte lengths in `attr_arena` corresponding to each `attr_cache_keys` slot.
        getter attr_cache_lens : Slice(Int32)
        # Scratch array tracking contiguous service-name runs during trace encoding.
        getter run_services : Array(String)
        # Scratch array of start indices for each contiguous service run in `spans`.
        getter run_starts : Array(Int32)
        # Scratch array of exclusive end indices for each contiguous service run in `spans`.
        getter run_ends : Array(Int32)

        # Allocates a new `TraceEncodeScratch` with native off-GC buffers and empty caches.
        def initialize
          @fw = ::Protobuf::FastWriter.new_native(DEFAULT_FW_CAP)
          @unescape_buf = NativeByteBuffer.new(256)
          @attr_arena = NativeByteBuffer.new(8192)
          @attr_cache_keys = Slice(String?).new(ATTR_CACHE_SIZE, nil)
          @attr_cache_offs = Slice(Int32).new(ATTR_CACHE_SIZE, 0)
          @attr_cache_lens = Slice(Int32).new(ATTR_CACHE_SIZE, 0)
          @run_services = Array(String).new(8)
          @run_starts = Array(Int32).new(8)
          @run_ends = Array(Int32).new(8)
        end

        # Frees the native `FastWriter` buffer when this scratch instance is garbage-collected.
        def finalize
          @fw.free
        end

        # Returns a lightweight pointer reference to the internal native `FastWriter`.
        @[AlwaysInline]
        def writer_ref : ::Protobuf::FastWriterRef
          ::Protobuf::FastWriterRef.new(pointerof(@fw))
        end

        # Copies the encoded protobuf bytes from the native `FastWriter` into a GC `Bytes`.
        @[AlwaysInline]
        def to_gc_bytes : Bytes
          @fw.to_gc_bytes
        end

        # Clears all buffers, caches, and run arrays, shrinking any oversized native allocations.
        def reset : Nil
          if @fw.cap > MAX_RETAINED_FW_CAP
            @fw.free
            @fw = ::Protobuf::FastWriter.new_native(DEFAULT_FW_CAP)
          else
            @fw.clear
          end
          if @unescape_buf.capacity > MAX_RETAINED_STR_CAP
            @unescape_buf.free
            @unescape_buf = NativeByteBuffer.new(256)
          else
            @unescape_buf.clear
          end
          if @attr_arena.capacity > MAX_ATTR_ARENA_BYTES * 2
            @attr_arena.free
            @attr_arena = NativeByteBuffer.new(8192)
          else
            @attr_arena.clear
          end
          @attr_cache_keys.fill(nil)
          @run_services.clear
          @run_starts.clear
          @run_ends.clear
        end

        # Computes a direct-mapped cache slot index in `0...ATTR_CACHE_SIZE` for `str`.
        @[AlwaysInline]
        def attr_cache_slot(str : String) : Int32
          len = str.bytesize
          ptr = str.to_unsafe
          h = len.to_u32 &* 0x9e3779b1_u32
          if len >= 4
            w0 = 0_u32
            w1 = 0_u32
            Intrinsics.memcpy(pointerof(w0).as(Void*), ptr.as(Void*), 4_u64, false)
            Intrinsics.memcpy(pointerof(w1).as(Void*), (ptr + (len - 4)).as(Void*), 4_u64, false)
            h ^= w0 &* 0x85ebca6b_u32
            h ^= w1 &* 0xc2b2ae35_u32
            h ^= ptr[len >> 1].to_u32 << 16
          else
            len.times { |i| h = (h &* 31_u32) ^ ptr[i].to_u32 }
          end
          h ^= h >> 16
          (h & ATTR_CACHE_MASK).to_i32
        end
      end

      @@encode_scratch_mutex = Sync::Mutex.new
      @@encode_scratch_pool = Array(TraceEncodeScratch).new(TraceEncodeScratch::MAX_POOLED_SCRATCHES)

      # Checks out a pooled `TraceEncodeScratch`, yields it to the block, and resets/returns it in `ensure`.
      private def with_encode_scratch(& : TraceEncodeScratch -> T) : T forall T
        scratch = @@encode_scratch_mutex.synchronize { @@encode_scratch_pool.pop? } || TraceEncodeScratch.new
        begin
          yield scratch
        ensure
          scratch.reset
          @@encode_scratch_mutex.synchronize do
            if @@encode_scratch_pool.size < TraceEncodeScratch::MAX_POOLED_SCRATCHES
              @@encode_scratch_pool << scratch
            end
          end
        end
      end

      # Pooled per-decode scratch state shared safely across `decode_traces`,
      # `decode_logs`, and `decode_metrics` calls (checked out exclusively per call
      # and cleared before return so no request strings or input slices are retained).
      private class TraceDecodeScratch
        # Number of direct-mapped slots in the per-decode string interning caches (power of two).
        CACHE_SIZE = 64
        # Bitmask (`CACHE_SIZE - 1`) for fast modulo indexing into `name_cache` and `attr_cache`.
        CACHE_MASK = CACHE_SIZE - 1
        # Maximum retained off-GC attribute scratch buffer capacity (64 KiB).
        MAX_RETAINED_IO_CAP = 65_536
        # Maximum retained slice-array length before replacing with a fresh small array on reset.
        MAX_RETAINED_SLICES = 4096
        # Maximum number of `TraceDecodeScratch` instances retained in the shared pool.
        MAX_POOLED_SCRATCHES = 16

        # Primary off-GC buffer used to assemble JSON attributes for top-level records.
        getter attr_io : NativeByteBuffer
        # Secondary off-GC buffer used to assemble JSON for nested resources, scopes, events, and links.
        getter sub_attr_io : NativeByteBuffer
        # Scratch array holding raw `Scope*` protobuf sub-message slices.
        getter scope_slices : Array(Bytes)
        # Scratch array holding raw span, log, or metric protobuf sub-message slices.
        getter item_slices : Array(Bytes)
        # Scratch array holding raw metric datapoint protobuf sub-message slices.
        getter dp_slices : Array(Bytes)
        # Direct-mapped string interning cache for repeated span, metric, and event names.
        getter name_cache : Slice(String?)
        # Direct-mapped string interning cache for repeated serialized JSON attribute objects.
        getter attr_cache : Slice(String?)
        # Cached raw 16-byte trace ID from the most recently decoded span/log/exemplar.
        property last_trace_raw : StaticArray(UInt8, 16)
        # Byte length of `last_trace_raw` (`16` when valid, `-1` when empty).
        property last_trace_len : Int32
        # Cached 32-character hex string corresponding to `last_trace_raw`.
        property last_trace_hex : String

        # Allocates a new `TraceDecodeScratch` with native off-GC buffers and empty intern caches.
        def initialize
          @attr_io = NativeByteBuffer.new(256)
          @sub_attr_io = NativeByteBuffer.new(128)
          @scope_slices = Array(Bytes).new(8)
          @item_slices = Array(Bytes).new(64)
          @dp_slices = Array(Bytes).new(32)
          @name_cache = Slice(String?).new(CACHE_SIZE, nil)
          @attr_cache = Slice(String?).new(CACHE_SIZE, nil)
          @last_trace_raw = StaticArray(UInt8, 16).new(0_u8)
          @last_trace_len = -1
          @last_trace_hex = ""
        end

        # Clears all buffers, slice arrays, and string caches so no request memory is retained.
        def reset : Nil
          if @attr_io.capacity > MAX_RETAINED_IO_CAP
            @attr_io.free
            @attr_io = NativeByteBuffer.new(256)
          else
            @attr_io.clear
          end
          if @sub_attr_io.capacity > MAX_RETAINED_IO_CAP
            @sub_attr_io.free
            @sub_attr_io = NativeByteBuffer.new(128)
          else
            @sub_attr_io.clear
          end
          if @scope_slices.size > 1024
            @scope_slices = Array(Bytes).new(8)
          else
            @scope_slices.clear
          end
          if @item_slices.size > MAX_RETAINED_SLICES
            @item_slices = Array(Bytes).new(64)
          else
            @item_slices.clear
          end
          if @dp_slices.size > MAX_RETAINED_SLICES
            @dp_slices = Array(Bytes).new(32)
          else
            @dp_slices.clear
          end
          @name_cache.fill(nil)
          @attr_cache.fill(nil)
          @last_trace_len = -1
          @last_trace_hex = ""
        end

        # Interns a UTF-8 name `slice` via `name_cache` to avoid duplicate string allocations.
        @[AlwaysInline]
        def intern_name(slice : Bytes) : String
          return "" if slice.empty?
          intern_into(@name_cache, slice)
        end

        # Interns a serialized JSON attributes `slice` via `attr_cache`.
        @[AlwaysInline]
        def intern_attr(slice : Bytes) : String
          intern_into(@attr_cache, slice)
        end

        # Converts raw trace ID `slice` to lowercase hex, reusing `last_trace_hex` on consecutive matches.
        @[AlwaysInline]
        def hex_trace_id(slice : Bytes) : String
          len = slice.size
          return "" if len == 0
          if len == 16 && @last_trace_len == 16 &&
             LibC.memcmp(@last_trace_raw.to_unsafe.as(Void*), slice.to_unsafe.as(Void*), 16_u64) == 0
            return @last_trace_hex
          end
          hex = OtlpProto.fast_hexstring(slice)
          if len == 16
            Intrinsics.memcpy(@last_trace_raw.to_unsafe.as(Void*), slice.to_unsafe.as(Void*), 16_u64, false)
            @last_trace_len = 16
            @last_trace_hex = hex
          end
          hex
        end

        # Looks up or inserts `slice` in the direct-mapped string `cache`.
        @[AlwaysInline]
        private def intern_into(cache : Slice(String?), slice : Bytes) : String
          len = slice.size
          ptr = slice.to_unsafe
          # Fast hash sampling start, middle, end + length
          h = len.to_u32 &* 0x9e3779b1_u32
          if len >= 4
            w0 = 0_u32
            w1 = 0_u32
            Intrinsics.memcpy(pointerof(w0).as(Void*), ptr.as(Void*), 4_u64, false)
            Intrinsics.memcpy(pointerof(w1).as(Void*), (ptr + (len - 4)).as(Void*), 4_u64, false)
            h ^= w0 &* 0x85ebca6b_u32
            h ^= w1 &* 0xc2b2ae35_u32
            h ^= ptr[len >> 1].to_u32 << 16
          else
            len.times { |i| h = (h &* 31_u32) ^ ptr[i].to_u32 }
          end
          h ^= h >> 16
          slot = (h & CACHE_MASK).to_i32
          if existing = cache[slot]
            if existing.bytesize == len && LibC.memcmp(existing.to_unsafe.as(Void*), ptr.as(Void*), len.to_u64) == 0
              return existing
            end
          end
          str = String.new(slice)
          cache[slot] = str
          str
        end
      end

      # :nodoc:
      @[AlwaysInline]
      def fast_hexstring(bytes : Bytes) : String
        len = bytes.size
        return "" if len == 0
        out_len = len * 2
        String.new(out_len) do |buf|
          src = bytes.to_unsafe
          dst16 = buf.as(Pointer(UInt16))
          lut = HEX_DIGITS_LUT.to_unsafe
          i = 0
          while i < len
            dst16[i] = lut[src[i]]
            i += 1
          end
          {out_len, out_len}
        end
      end

      @@decode_scratch_mutex = Sync::Mutex.new
      @@decode_scratch_pool = Array(TraceDecodeScratch).new(TraceDecodeScratch::MAX_POOLED_SCRATCHES)

      # Checks out a pooled `TraceDecodeScratch`, yields it to the block, and resets/returns it in `ensure`.
      private def with_decode_scratch(& : TraceDecodeScratch -> T) : T forall T
        scratch = @@decode_scratch_mutex.synchronize { @@decode_scratch_pool.pop? } || TraceDecodeScratch.new
        begin
          yield scratch
        ensure
          scratch.reset
          @@decode_scratch_mutex.synchronize do
            if @@decode_scratch_pool.size < TraceDecodeScratch::MAX_POOLED_SCRATCHES
              @@decode_scratch_pool << scratch
            end
          end
        end
      end

      # Decodes an OTLP `ExportTraceServiceRequest` Protobuf payload into `OtelSpan`s.
      def decode_traces(bytes : Bytes, tenant_id : String = "default") : Array(OtelSpan)
        return [] of OtelSpan if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        spans = Array(OtelSpan).new(est)

        with_decode_scratch do |scratch|
          cur = ::Protobuf::SliceReader.new(bytes)
          cur.each_field do |fn, wt|
            if fn == 1 && wt == ::Protobuf::WIRE_LEN
              decode_resource_spans_fast(cur.read_slice, spans, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        spans
      end

      # Decodes an OTLP/JSON `ExportTraceServiceRequest` payload into `OtelSpan`s.
      def decode_traces_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelSpan)
        str = payload.is_a?(String) ? payload : String.new(payload)
        return [] of OtelSpan if str.blank?

        data = ::OTLP::JSON.decode_traces(str)
        spans = [] of OtelSpan

        data.resource_spans.each do |rs|
          service_name, res_attrs_json = otlp_resource_to_service_and_json(rs.resource)
          rs_schema_url = rs.schema_url

          rs.scope_spans.each do |ss|
            scope_name = ss.scope.try(&.name) || ""
            scope_ver = ss.scope.try(&.version) || ""
            scope_attrs_json = ss.scope.try { |sc| otlp_kvs_to_json(sc.attributes) } || "{}"
            ss_schema_url = ss.schema_url.empty? ? rs_schema_url : ss.schema_url

            ss.spans.each do |sp|
              events = sp.events.map do |ev|
                OtelSpanEvent.new(
                  time_unix_nano: ev.time_unix_nano.to_i64!,
                  name: ev.name,
                  attributes_json: otlp_kvs_to_json(ev.attributes),
                  dropped_attributes_count: ev.dropped_attributes_count,
                )
              end
              links = sp.links.map do |lk|
                OtelSpanLink.new(
                  trace_id: lk.trace_id_hex,
                  span_id: lk.span_id_hex,
                  trace_state: lk.trace_state,
                  attributes_json: otlp_kvs_to_json(lk.attributes),
                  dropped_attributes_count: lk.dropped_attributes_count,
                  flags: lk.flags,
                )
              end

              spans << OtelSpan.new(
                start_time_unix_nano: sp.start_time_unix_nano.to_i64!,
                end_time_unix_nano: sp.end_time_unix_nano.to_i64!,
                service_name: service_name,
                trace_id: sp.trace_id_hex,
                span_id: sp.span_id_hex,
                parent_span_id: sp.parent_span_id_hex,
                name: sp.name,
                status_code: sp.status.try(&.code.value) || 0,
                attributes_json: otlp_kvs_to_json(sp.attributes),
                status_message: sp.status.try(&.message) || "",
                trace_state: sp.trace_state,
                flags: sp.flags,
                kind: sp.kind.value,
                events: events,
                links: links,
                schema_url: ss_schema_url,
                dropped_attributes_count: sp.dropped_attributes_count,
                dropped_events_count: sp.dropped_events_count,
                dropped_links_count: sp.dropped_links_count,
                resource_attributes_json: res_attrs_json,
                scope_name: scope_name,
                scope_version: scope_ver,
                scope_attributes_json: scope_attrs_json,
                tenant_id: tenant_id,
              )
            end
          end
        end

        spans
      end

      # ------------------------------------------------------------------
      # Shared `::OTLP` <-> `JSON::Any` / Flattened Row Conversion Helpers
      # ------------------------------------------------------------------

      # Converts an `::OTLP::AnyValue` into a `JSON::Any` value.
      def otlp_any_to_json(val : ::OTLP::AnyValue?) : JSON::Any
        _kind, jv = otlp_any_to_json_typed(val)
        jv
      end

      # Converts an `::OTLP::AnyValue` into `{kind, json_value}` where `kind` is one of
      # `"empty"`, `"string"`, `"bool"`, `"int"`, `"double"`, `"bytes"`, `"array"`, or `"kvlist"`.
      def otlp_any_to_json_typed(val : ::OTLP::AnyValue?) : {String, JSON::Any}
        return {"empty", JSON::Any.new("")} unless val
        case raw = val.raw
        when Nil
          {"empty", JSON::Any.new("")}
        when String
          {"string", JSON::Any.new(raw)}
        when Bool
          {"bool", JSON::Any.new(raw)}
        when Int64
          {"int", JSON::Any.new(raw)}
        when Float64
          {"double", JSON::Any.new(raw)}
        when Bytes
          {"bytes", JSON::Any.new(Base64.strict_encode(raw))}
        when Array(::OTLP::AnyValue)
          {"array", JSON::Any.new(raw.map { |e| otlp_any_to_json(e) })}
        when Hash(String, ::OTLP::AnyValue)
          h = {} of String => JSON::Any
          raw.each { |k, v| h[k] = otlp_any_to_json(v) }
          {"kvlist", JSON::Any.new(h)}
        else
          {"empty", JSON::Any.new("")}
        end
      end

      # Converts an `::OTLP::AnyValue` log body into `{body_type, body_string, body_json}`.
      def otlp_any_to_body(val : ::OTLP::AnyValue?) : {String, String, String}
        kind, jv = otlp_any_to_json_typed(val)
        return {"empty", "", ""} if kind == "empty"
        {kind, any_to_string(jv), jv.to_json}
      end

      # Converts a `JSON::Any` value into an `::OTLP::AnyValue`.
      def json_to_otlp_any(val : JSON::Any) : ::OTLP::AnyValue
        case raw = val.raw
        when String
          ::OTLP::AnyValue.new(raw)
        when Bool
          ::OTLP::AnyValue.new(raw)
        when Int64
          ::OTLP::AnyValue.new(raw)
        when Float64
          ::OTLP::AnyValue.new(raw)
        when Array(JSON::Any)
          ::OTLP::AnyValue.new(raw.map { |e| json_to_otlp_any(e) })
        when Hash(String, JSON::Any)
          h = {} of String => ::OTLP::AnyValue
          raw.each { |k, v| h[k] = json_to_otlp_any(v) }
          ::OTLP::AnyValue.new(h)
        else
          ::OTLP::AnyValue.new("")
        end
      end

      # Serializes an array of `::OTLP::KeyValue` attributes into a JSON object string.
      def otlp_kvs_to_json(kvs : Array(::OTLP::KeyValue)) : String
        return "{}" if kvs.empty?
        h = {} of String => JSON::Any
        kvs.each do |kv|
          h[kv.key] = otlp_any_to_json(kv.value) unless kv.key.empty?
        end
        serialize_attributes(h)
      end

      # Extracts `{service_name, resource_attributes_json}` from an `::OTLP::Resource`.
      def otlp_resource_to_service_and_json(res : ::OTLP::Resource?) : {String, String}
        return {"", "{}"} unless res && !res.attributes.empty?
        service_name = ""
        h = {} of String => JSON::Any
        res.attributes.each do |kv|
          next if kv.key.empty?
          v = otlp_any_to_json(kv.value)
          h[kv.key] = v
          service_name = any_to_string(v) if kv.key == "service.name"
        end
        {service_name, serialize_attributes(h)}
      end

      # Parses a JSON object string into an array of `::OTLP::KeyValue` attributes.
      def json_attrs_to_otlp_kvs(attrs_json : String) : Array(::OTLP::KeyValue)
        return [] of ::OTLP::KeyValue if attrs_json.empty? || attrs_json == "{}"
        parsed = JSON.parse(attrs_json)
        if obj = parsed.as_h?
          kvs = Array(::OTLP::KeyValue).new(obj.size)
          obj.each { |k, v| kvs << ::OTLP::KeyValue.new(k, json_to_otlp_any(v)) }
          kvs
        else
          [] of ::OTLP::KeyValue
        end
      rescue JSON::ParseException
        [] of ::OTLP::KeyValue
      end

      # Builds an `::OTLP::Resource` from `service_name` and optional `res_attrs_json`.
      def build_otlp_resource(service_name : String, res_attrs_json : String = "{}") : ::OTLP::Resource?
        kvs = json_attrs_to_otlp_kvs(res_attrs_json)
        has_svc = kvs.any? { |kv| kv.key == "service.name" }
        if !has_svc && !service_name.empty?
          kvs << ::OTLP::KeyValue.new("service.name", service_name)
        end
        kvs.empty? ? nil : ::OTLP::Resource.new(attributes: kvs)
      end

      # Builds an `::OTLP::InstrumentationScope` from `name`, `version`, and `attrs_json`, or `nil` if all empty.
      private def build_otlp_scope(name : String, version : String, attrs_json : String = "{}") : ::OTLP::InstrumentationScope?
        kvs = json_attrs_to_otlp_kvs(attrs_json)
        return nil if name.empty? && version.empty? && kvs.empty?
        ::OTLP::InstrumentationScope.new(name: name, version: version, attributes: kvs)
      end

      # Converts `::OTLP::Exemplar` structs into canonical `OtelExemplar` values.
      private def convert_otlp_exemplars(exemplars : Array(::OTLP::Exemplar)) : Array(OtelExemplar)
        return EMPTY_EXEMPLARS if exemplars.empty?
        exemplars.map do |ex|
          OtelExemplar.new(
            time_unix_nano: ex.time_unix_nano.to_i64!,
            value: ex.value.to_f64,
            trace_id: ex.trace_id_hex,
            span_id: ex.span_id_hex,
            filtered_attributes_json: otlp_kvs_to_json(ex.filtered_attributes),
          )
        end
      end

      # Converts canonical `OtelExemplar` values into `::OTLP::Exemplar` protobuf structs.
      private def build_otlp_exemplars(exemplars : Array(OtelExemplar)) : Array(::OTLP::Exemplar)
        return [] of ::OTLP::Exemplar if exemplars.empty?
        exemplars.map do |ex|
          ::OTLP::Exemplar.new(
            filtered_attributes: json_attrs_to_otlp_kvs(ex.filtered_attributes_json),
            time_unix_nano: ex.time_unix_nano.to_u64!,
            value: ex.value,
            span_id: ex.span_id.empty? ? Bytes.empty : hex_to_bytes(ex.span_id),
            trace_id: ex.trace_id.empty? ? Bytes.empty : hex_to_bytes(ex.trace_id),
          )
        end
      end

      # Converts a gauge or sum `OtelMetricPoint` into an `::OTLP::NumberDataPoint`.
      private def build_otlp_number_dp(pt : OtelMetricPoint) : ::OTLP::NumberDataPoint
        ::OTLP::NumberDataPoint.new(
          attributes: json_attrs_to_otlp_kvs(pt.attributes_json),
          start_time_unix_nano: pt.start_time_unix_nano.to_u64!,
          time_unix_nano: pt.time_unix_nano.to_u64!,
          value: pt.value,
          exemplars: build_otlp_exemplars(pt.exemplars),
          flags: pt.flags,
        )
      end

      # Converts a histogram `OtelMetricPoint` into an `::OTLP::HistogramDataPoint`.
      private def build_otlp_histogram_dp(pt : OtelMetricPoint) : ::OTLP::HistogramDataPoint
        ::OTLP::HistogramDataPoint.new(
          attributes: json_attrs_to_otlp_kvs(pt.attributes_json),
          start_time_unix_nano: pt.start_time_unix_nano.to_u64!,
          time_unix_nano: pt.time_unix_nano.to_u64!,
          count: pt.count || 0_u64,
          sum: pt.sum,
          bucket_counts: pt.bucket_counts,
          explicit_bounds: pt.explicit_bounds,
          exemplars: build_otlp_exemplars(pt.exemplars),
          flags: pt.flags,
          min: pt.min,
          max: pt.max,
        )
      end

      # Converts an exponential histogram `OtelMetricPoint` into an `::OTLP::ExponentialHistogramDataPoint`.
      private def build_otlp_exp_histogram_dp(pt : OtelMetricPoint) : ::OTLP::ExponentialHistogramDataPoint
        ::OTLP::ExponentialHistogramDataPoint.new(
          attributes: json_attrs_to_otlp_kvs(pt.attributes_json),
          start_time_unix_nano: pt.start_time_unix_nano.to_u64!,
          time_unix_nano: pt.time_unix_nano.to_u64!,
          count: pt.count || 0_u64,
          sum: pt.sum,
          scale: pt.scale || 0,
          zero_count: pt.zero_count || 0_u64,
          positive: ::OTLP::ExponentialHistogramBuckets.new(pt.positive_offset || 0, pt.positive_bucket_counts),
          negative: ::OTLP::ExponentialHistogramBuckets.new(pt.negative_offset || 0, pt.negative_bucket_counts),
          flags: pt.flags,
          exemplars: build_otlp_exemplars(pt.exemplars),
          min: pt.min,
          max: pt.max,
          zero_threshold: pt.zero_threshold || 0.0,
        )
      end

      # Converts a summary `OtelMetricPoint` into an `::OTLP::SummaryDataPoint`.
      private def build_otlp_summary_dp(pt : OtelMetricPoint) : ::OTLP::SummaryDataPoint
        ::OTLP::SummaryDataPoint.new(
          attributes: json_attrs_to_otlp_kvs(pt.attributes_json),
          start_time_unix_nano: pt.start_time_unix_nano.to_u64!,
          time_unix_nano: pt.time_unix_nano.to_u64!,
          count: pt.count || 0_u64,
          sum: pt.sum || 0.0,
          quantile_values: pt.quantile_values.map { |qv| ::OTLP::QuantileValue.new(qv.quantile, qv.value) },
          flags: pt.flags,
        )
      end

      # ------------------------------------------------------------------
      # Shared Protobuf Helpers (also usable by ProfilesCodec)
      # ------------------------------------------------------------------

      # Decodes a Protobuf `opentelemetry.proto.resource.v1.Resource` message into
      # `{service_name, attributes_json}`.
      def decode_resource(bytes : Bytes) : {String, String}
        service_name = ""
        attrs = {} of String => JSON::Any
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == ::Protobuf::WIRE_LEN
            k, v = decode_key_value(r.read_bytes)
            unless k.empty?
              attrs[k] = v
              service_name = any_to_string(v) if k == "service.name"
            end
          else
            r.skip(wt)
          end
        end
        {service_name, serialize_attributes(attrs)}
      end

      # Decodes a Protobuf `InstrumentationScope` message into `{name, version, attributes_json}`.
      def decode_scope(bytes : Bytes) : {String, String, String}
        name = ""
        version = ""
        attrs = {} of String => JSON::Any
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then name = r.read_string
          when 2 then version = r.read_string
          when 3
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          else
            r.skip(wt)
          end
        end
        {name, version, serialize_attributes(attrs)}
      end

      # Decodes a Protobuf `KeyValue` message into `{key, json_value}`.
      def decode_key_value(bytes : Bytes) : {String, JSON::Any}
        key = ""
        val = JSON::Any.new("")
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then key = r.read_string
          when 2 then val = decode_any_value(r.read_bytes)
          else        r.skip(wt)
          end
        end
        {key, val}
      end

      # Decodes a Protobuf `AnyValue` message into a `JSON::Any` value.
      def decode_any_value(bytes : Bytes) : JSON::Any
        _kind, val = decode_any_value_typed(bytes)
        val
      end

      # Decodes a Protobuf `AnyValue` message into `{kind, json_value}`.
      def decode_any_value_typed(bytes : Bytes) : {String, JSON::Any}
        kind = "empty"
        result = JSON::Any.new("")
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1
            kind = "string"
            result = JSON::Any.new(r.read_string)
          when 2
            kind = "bool"
            result = JSON::Any.new(r.read_bool)
          when 3
            kind = "int"
            result = JSON::Any.new(r.read_int64)
          when 4
            kind = "double"
            result = JSON::Any.new(r.read_double)
          when 5
            kind = "array"
            arr = [] of JSON::Any
            ar = WireReader.new(r.read_bytes)
            ar.each_field do |afn, awt|
              if afn == 1 && awt == ::Protobuf::WIRE_LEN
                arr << decode_any_value(ar.read_bytes)
              else
                ar.skip(awt)
              end
            end
            result = JSON::Any.new(arr)
          when 6
            kind = "kvlist"
            h = {} of String => JSON::Any
            kr = WireReader.new(r.read_bytes)
            kr.each_field do |kfn, kwt|
              if kfn == 1 && kwt == ::Protobuf::WIRE_LEN
                k, v = decode_key_value(kr.read_bytes)
                h[k] = v
              else
                kr.skip(kwt)
              end
            end
            result = JSON::Any.new(h)
          when 7
            kind = "bytes"
            result = JSON::Any.new(Base64.strict_encode(r.read_bytes))
          else
            r.skip(wt)
          end
        end
        {kind, result}
      end

      # Encodes a `{key, val}` attribute pair as a Protobuf `KeyValue` message.
      def encode_key_value(key : String, val : JSON::Any) : Bytes
        w = WireWriter.new
        w.write_string_field(1, key)
        w.write_message_field(2, encode_any_value(val))
        w.to_slice
      end

      # Encodes a `JSON::Any` value as a Protobuf `AnyValue` message.
      def encode_any_value(val : JSON::Any) : Bytes
        w = WireWriter.new
        raw = val.raw
        case raw
        when String
          w.write_string_field_always(1, raw)
        when Bool
          w.write_bool_field(2, raw, emit_default: true)
        when Int64
          w.write_varint_field_always(3, raw)
        when Float64
          w.write_double_field(4, raw, emit_default: true)
        when Array(JSON::Any)
          aw = WireWriter.new
          raw.each { |elem| aw.write_message_field(1, encode_any_value(elem)) }
          w.write_message_field(5, aw.to_slice)
        when Hash(String, JSON::Any)
          kw = WireWriter.new
          raw.each { |k, v| kw.write_message_field(1, encode_key_value(k, v)) }
          w.write_message_field(6, kw.to_slice)
        else
          w.write_string_field_always(1, "")
        end
        w.to_slice
      end

      # Serializes a `Hash(String, JSON::Any)` attribute map to a JSON object string (or `"{}"` when empty).
      def serialize_attributes(attrs : Hash(String, JSON::Any)) : String
        return "{}" if attrs.empty?
        attrs.to_json
      end

      # Converts a `JSON::Any` scalar or composite value to its plain string representation.
      def any_to_string(val : JSON::Any) : String
        raw = val.raw
        case raw
        when String  then raw
        when Nil     then ""
        when Int64   then raw.to_s
        when Float64 then raw.to_s
        when Bool    then raw.to_s
        else              val.to_json
        end
      end

      # Decodes an even-length hexadecimal string into raw bytes, falling back to
      # UTF-8 slice bytes if `hex` is not valid hexadecimal.
      def hex_to_bytes(hex : String) : Bytes
        return Bytes.empty if hex.empty?
        if hex.bytesize.even? && hex.each_byte.all? { |b| hex_digit?(b) }
          hex.hexbytes
        else
          hex.to_slice
        end
      end

      # Extracts `{service_name, resource_attributes_json}` from an OTLP/JSON `resource` object.
      def extract_resource_json(resource : JSON::Any?) : {String, String}
        return {"", "{}"} unless resource
        attrs = resource["attributes"]?.try(&.as_a?)
        return {"", "{}"} unless attrs && !attrs.empty?
        service_name = ""
        res = {} of String => JSON::Any
        attrs.each do |kv|
          k = kv["key"]?.try(&.as_s?)
          next unless k && !k.empty?
          v = parse_any_value_json(kv["value"]?)
          res[k] = v
          service_name = any_to_string(v) if k == "service.name"
        end
        {service_name, serialize_attributes(res)}
      end

      # Extracts `{name, version, attributes_json}` from an OTLP/JSON `scope` object.
      def extract_scope_json(scope : JSON::Any?) : {String, String, String}
        return {"", "", "{}"} unless scope
        name = scope["name"]?.try(&.as_s?) || ""
        ver = scope["version"]?.try(&.as_s?) || ""
        attrs = parse_attributes_json(scope["attributes"]?)
        {name, ver, attrs}
      end

      # Converts an OTLP/JSON `attributes` array of `KeyValue` objects into a flat JSON object string.
      def parse_attributes_json(attrs_node : JSON::Any?) : String
        return "{}" unless attrs_node
        arr = attrs_node.as_a?
        return "{}" unless arr && !arr.empty?

        result = {} of String => JSON::Any
        arr.each do |kv|
          k = kv["key"]?.try(&.as_s?)
          next unless k && !k.empty?
          result[k] = parse_any_value_json(kv["value"]?)
        end
        serialize_attributes(result)
      end

      # Unwraps an OTLP/JSON `AnyValue` object (`stringValue`, `intValue`, etc.) into a `JSON::Any`.
      def parse_any_value_json(node : JSON::Any?) : JSON::Any
        _kind, val = parse_any_value_typed_json(node)
        val
      end

      # Coerces a JSON number or numeric string into `Int64` (defaulting to `0`).
      def parse_json_i64(node : JSON::Any?) : Int64
        return 0_i64 unless node
        case raw = node.raw
        when Int64   then raw
        when Float64 then raw.to_i64
        when String  then raw.to_i64? || 0_i64
        else              0_i64
        end
      end

      # Coerces a non-negative JSON number or numeric string into `UInt64` (defaulting to `0`).
      def parse_json_u64(node : JSON::Any?) : UInt64
        return 0_u64 unless node
        case raw = node.raw
        when Int64   then raw >= 0 ? raw.to_u64 : 0_u64
        when Float64 then raw >= 0 ? raw.to_u64 : 0_u64
        when String  then raw.to_u64? || 0_u64
        else              0_u64
        end
      end

      # Coerces a non-negative JSON number or numeric string into `UInt32` (defaulting to `0`).
      def parse_json_u32(node : JSON::Any?) : UInt32
        return 0_u32 unless node
        case raw = node.raw
        when Int64   then raw >= 0 ? raw.to_u32! : 0_u32
        when Float64 then raw >= 0 ? raw.to_u32 : 0_u32
        when String  then raw.to_u32? || 0_u32
        else              0_u32
        end
      end

      # Coerces a JSON number or numeric string into `Float64` (defaulting to `0.0`).
      def parse_json_f64(node : JSON::Any?) : Float64
        return 0.0 unless node
        case raw = node.raw
        when Float64 then raw
        when Int64   then raw.to_f64
        when String  then raw.to_f64? || 0.0
        else              0.0
        end
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers
      # ------------------------------------------------------------------

      # Groups `items` by the service name returned by `block`.
      private def group_by_service(items : Array(T), &block : T -> String) : Hash(String, Array(T)) forall T
        grouped = {} of String => Array(T)
        items.each do |item|
          svc = yield item
          list = grouped[svc]?
          if list
            list << item
          else
            grouped[svc] = [item]
          end
        end
        grouped
      end

      # Returns `true` if ASCII byte `b` is a valid hexadecimal digit (`0-9`, `a-f`, `A-F`).
      private def hex_digit?(b : UInt8) : Bool
        (b >= '0'.ord && b <= '9'.ord) ||
          (b >= 'a'.ord && b <= 'f'.ord) ||
          (b >= 'A'.ord && b <= 'F'.ord)
      end

      # Fast-path extraction of a string value from a raw protobuf `AnyValue` slice.
      private def extract_any_value_string_fast(val_slice : Bytes) : String
        return "" if val_slice.empty?
        vc = ::Protobuf::SliceReader.new(val_slice)
        while vc.remaining?
          tag = vc.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          if fn == 1 && wt == ::Protobuf::WIRE_LEN
            return vc.read_string
          else
            return any_to_string(decode_any_value(val_slice))
          end
        end
        ""
      end

      # Zero-DOM decoder for an OTLP `Resource` message returning `{service_name, attributes_json}`.
      private def decode_resource_fast(bytes : Bytes, scratch : TraceDecodeScratch) : {String, String}
        service_name = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          if fn == 1 && wt == ::Protobuf::WIRE_LEN
            kv_slice = cur.read_slice
            key_slice = Bytes.empty
            val_slice = Bytes.empty
            has_val = false
            kvc = ::Protobuf::SliceReader.new(kv_slice)
            while kvc.remaining?
              ktag = kvc.read_varint
              kfn = (ktag >> 3).to_i32
              kwt = (ktag & 0x07_u64).to_u8
              case kfn
              when 1 then key_slice = kvc.read_slice
              when 2
                val_slice = kvc.read_slice
                has_val = true
              else
                kvc.skip(kwt)
              end
            end
            next if key_slice.empty?
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            else
              attr_io.write_byte(','.ord.to_u8)
            end
            append_json_string_bytes(key_slice, attr_io)
            attr_io.write_byte(':'.ord.to_u8)
            if has_val
              append_any_value_json(val_slice, attr_io)
              if key_slice.size == SERVICE_NAME_BYTES.size &&
                 LibC.memcmp(key_slice.to_unsafe.as(Void*), SERVICE_NAME_BYTES.to_unsafe.as(Void*), SERVICE_NAME_BYTES.size.to_u64) == 0
                service_name = extract_any_value_string_fast(val_slice)
              end
            else
              attr_io.write(%("").to_slice)
            end
            attr_count += 1
          else
            cur.skip(wt)
          end
        end
        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       String.new(attr_io.to_slice)
                     end
        {service_name, attrs_json}
      end

      # Zero-DOM decoder for an OTLP `InstrumentationScope` message returning `{name, version, attributes_json}`.
      private def decode_scope_fast(bytes : Bytes, scratch : TraceDecodeScratch) : {String, String, String}
        name = ""
        version = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then name = cur.read_string
          when 2 then version = cur.read_string
          when 3
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, attr_io, attr_count > 0)
          else
            cur.skip(wt)
          end
        end
        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       String.new(attr_io.to_slice)
                     end
        {name, version, attrs_json}
      end

      # Decodes a `ResourceLogs` protobuf slice and appends flattened `OtelLogRecord`s to `out_records`.
      private def decode_resource_logs_fast(
        bytes : Bytes,
        out_records : Array(OtelLogRecord),
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rl_schema_url = ""
        scope_slices = scratch.scope_slices
        scope_slices.clear

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then service_name, res_attrs_json = decode_resource_fast(cur.read_slice, scratch)
          when 2 then scope_slices << cur.read_slice
          when 3 then rl_schema_url = cur.read_string
          else        cur.skip(wt)
          end
        end

        item_slices = scratch.item_slices
        scope_slices.each do |blob|
          scope_name = ""
          scope_ver = ""
          sl_schema_url = rl_schema_url
          item_slices.clear

          sc = ::Protobuf::SliceReader.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_u8
            case sfn
            when 1 then scope_name, scope_ver, _ = decode_scope_fast(sc.read_slice, scratch)
            when 2 then item_slices << sc.read_slice
            when 3 then sl_schema_url = sc.read_string
            else        sc.skip(swt)
            end
          end

          item_slices.each do |lb|
            out_records << decode_log_record_fast(lb, service_name, res_attrs_json, scope_name, scope_ver, sl_schema_url, tenant_id, scratch)
          end
        end
      end

      # Decodes a single OTLP `LogRecord` protobuf slice into an `OtelLogRecord` using `scratch`.
      private def decode_log_record_fast(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : OtelLogRecord
        time_ns = 0_i64
        observed_ns = 0_i64
        sev_num = 0
        sev_text = ""
        body_type = "empty"
        body = ""
        body_json = ""
        trace_id = ""
        span_id = ""
        trace_flags = 0_u32
        dropped_attrs = 0_u32
        event_name = ""
        attr_count = 0
        attr_io = scratch.attr_io

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then time_ns = cur.read_fixed64.to_i64!
          when 2 then sev_num = cur.read_int32
          when 3 then sev_text = scratch.intern_name(cur.read_slice)
          when 5
            body_slice = cur.read_slice
            fast_string = false
            unless body_slice.empty?
              bc = ::Protobuf::SliceReader.new(body_slice)
              btag = bc.read_varint
              bfn = (btag >> 3).to_i32
              bwt = (btag & 0x07_u64).to_u8
              if bfn == 1 && bwt == ::Protobuf::WIRE_LEN
                str_slice = bc.read_slice
                if !bc.remaining?
                  body_type = "string"
                  body = str_slice.empty? ? "" : String.new(str_slice)
                  sub_io = scratch.sub_attr_io
                  sub_io.clear
                  append_json_string_bytes(str_slice, sub_io)
                  body_json = String.new(sub_io.to_slice)
                  fast_string = true
                end
              end
            end
            unless fast_string
              body_type, any_val = decode_any_value_typed(body_slice)
              body = any_to_string(any_val)
              body_json = any_val.to_json
            end
          when 6
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, attr_io, attr_count > 0)
          when  7 then dropped_attrs = cur.read_uint32
          when  8 then trace_flags = cur.read_fixed32
          when  9 then trace_id = scratch.hex_trace_id(cur.read_slice)
          when 10 then span_id = fast_hexstring(cur.read_slice)
          when 11 then observed_ns = cur.read_fixed64.to_i64!
          when 12 then event_name = scratch.intern_name(cur.read_slice)
          else         cur.skip(wt)
          end
        end

        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(attr_io.to_slice)
                     end

        OtelLogRecord.new(
          time_unix_nano: time_ns != 0_i64 ? time_ns : observed_ns,
          severity_number: sev_num,
          severity_text: sev_text,
          service_name: service_name,
          body: body,
          trace_id: trace_id,
          span_id: span_id,
          attributes_json: attrs_json,
          observed_time_unix_nano: observed_ns,
          body_type: body_type,
          body_json: body_json,
          event_name: event_name,
          trace_flags: trace_flags,
          dropped_attributes_count: dropped_attrs,
          schema_url: schema_url,
          resource_attributes_json: res_attrs_json,
          scope_name: scope_name,
          scope_version: scope_ver,
          tenant_id: tenant_id,
        )
      end

      # Decodes a `ResourceMetrics` protobuf slice and appends flattened `OtelMetricPoint`s to `out_points`.
      private def decode_resource_metrics_fast(
        bytes : Bytes,
        out_points : Array(OtelMetricPoint),
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rm_schema_url = ""
        scope_slices = scratch.scope_slices
        scope_slices.clear

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then service_name, res_attrs_json = decode_resource_fast(cur.read_slice, scratch)
          when 2 then scope_slices << cur.read_slice
          when 3 then rm_schema_url = cur.read_string
          else        cur.skip(wt)
          end
        end

        res_id = SeriesIdentity.compute_resource_id(res_attrs_json)
        item_slices = scratch.item_slices

        scope_slices.each do |blob|
          scope_name = ""
          scope_ver = ""
          sm_schema_url = rm_schema_url
          item_slices.clear

          sc = ::Protobuf::SliceReader.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_u8
            case sfn
            when 1 then scope_name, scope_ver, _ = decode_scope_fast(sc.read_slice, scratch)
            when 2 then item_slices << sc.read_slice
            when 3 then sm_schema_url = sc.read_string
            else        sc.skip(swt)
            end
          end

          item_slices.each do |mb|
            decode_metric_fast(mb, service_name, res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, out_points, scratch)
          end
        end
      end

      # Decodes a single OTLP `Metric` protobuf slice and dispatches to its datapoint container decoder.
      private def decode_metric_fast(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
        scratch : TraceDecodeScratch,
      ) : Nil
        name = ""
        desc = ""
        unit = ""
        meta_io = scratch.sub_attr_io
        meta_count = 0
        gauge_blob : Bytes? = nil
        sum_blob : Bytes? = nil
        hist_blob : Bytes? = nil
        exp_hist_blob : Bytes? = nil
        summary_blob : Bytes? = nil

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when  1 then name = scratch.intern_name(cur.read_slice)
          when  2 then desc = cur.read_string
          when  3 then unit = scratch.intern_name(cur.read_slice)
          when  5 then gauge_blob = cur.read_slice
          when  7 then sum_blob = cur.read_slice
          when  9 then hist_blob = cur.read_slice
          when 10 then exp_hist_blob = cur.read_slice
          when 11 then summary_blob = cur.read_slice
          when 12
            if meta_count == 0
              meta_io.clear
              meta_io.write_byte('{'.ord.to_u8)
            end
            meta_count += 1 if append_kv_json(cur.read_slice, meta_io, meta_count > 0)
          else
            cur.skip(wt)
          end
        end

        meta_json = if meta_count == 0
                      "{}"
                    else
                      meta_io.write_byte('}'.ord.to_u8)
                      scratch.intern_attr(meta_io.to_slice)
                    end

        if gb = gauge_blob
          decode_data_point_container_fast(gb, service_name, name, "gauge", unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points, scratch)
        elsif sb = sum_blob
          decode_data_point_container_fast(sb, service_name, name, "sum", unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points, scratch)
        elsif hb = hist_blob
          decode_histogram_container_fast(hb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points, scratch)
        elsif ehb = exp_hist_blob
          decode_exp_histogram_container_fast(ehb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points, scratch)
        elsif sumb = summary_blob
          decode_summary_container_fast(sumb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points, scratch)
        end
      end

      # Decodes a single OTLP metric `Exemplar` protobuf slice into an `OtelExemplar`.
      private def decode_exemplar_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelExemplar
        time_ns = 0_i64
        val = 0.0
        span_id = ""
        trace_id = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 2 then time_ns = cur.read_fixed64.to_i64!
          when 3 then val = cur.read_double
          when 4 then span_id = fast_hexstring(cur.read_slice)
          when 5 then trace_id = scratch.hex_trace_id(cur.read_slice)
          when 6 then val = cur.read_sfixed64.to_f64
          when 7
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, attr_io, attr_count > 0)
          else
            cur.skip(wt)
          end
        end

        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(attr_io.to_slice)
                     end

        OtelExemplar.new(
          time_unix_nano: time_ns,
          value: val,
          trace_id: trace_id,
          span_id: span_id,
          filtered_attributes_json: attrs_json,
        )
      end

      # Decodes an OTLP `Gauge` or `Sum` datapoint container and appends `OtelMetricPoint`s to `out_points`.
      private def decode_data_point_container_fast(
        bytes : Bytes,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
        desc : String,
        meta_json : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
        scratch : TraceDecodeScratch,
      ) : Nil
        dp_slices = scratch.dp_slices
        dp_slices.clear
        temporality = 0
        is_monotonic = false

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then dp_slices << cur.read_slice
          when 2 then temporality = cur.read_int32
          when 3 then is_monotonic = cur.read_bool
          else        cur.skip(wt)
          end
        end

        dp_slices.each do |blob|
          out_points << decode_number_data_point_fast(
            blob, service_name, name, metric_type, unit, desc, meta_json,
            temporality, is_monotonic, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, scratch
          )
        end
      end

      # Decodes a single OTLP `NumberDataPoint` protobuf slice into an `OtelMetricPoint`.
      private def decode_number_data_point_fast(
        bytes : Bytes,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
        desc : String,
        meta_json : String,
        temporality : Int32,
        is_monotonic : Bool,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : OtelMetricPoint
        start_ns = 0_i64
        time_ns = 0_i64
        value = 0.0
        flags = 0_u32
        attr_count = 0
        attr_io = scratch.attr_io
        exemplars : Array(OtelExemplar)? = nil

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 2 then start_ns = cur.read_fixed64.to_i64!
          when 3 then time_ns = cur.read_fixed64.to_i64!
          when 4 then value = cur.read_double
          when 5
            ex_list = exemplars ||= [] of OtelExemplar
            ex_list << decode_exemplar_fast(cur.read_slice, scratch)
          when 6 then value = cur.read_sfixed64.to_f64
          when 7
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, attr_io, attr_count > 0)
          when 8 then flags = cur.read_uint32
          else        cur.skip(wt)
          end
        end

        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(attr_io.to_slice)
                     end

        OtelMetricPoint.new(
          time_unix_nano: time_ns,
          service_name: service_name,
          name: name,
          metric_type: metric_type,
          value: value,
          unit: unit,
          attributes_json: attrs_json,
          start_time_unix_nano: start_ns,
          aggregation_temporality: temporality,
          is_monotonic: is_monotonic,
          flags: flags,
          description: desc,
          metadata_json: meta_json,
          exemplars: exemplars || EMPTY_EXEMPLARS,
          resource_attributes_json: res_attrs_json,
          resource_id: res_id,
          scope_name: scope_name,
          scope_version: scope_ver,
          schema_url: schema_url,
          tenant_id: tenant_id,
        )
      end

      # Decodes an OTLP `Histogram` container and appends histogram `OtelMetricPoint`s to `out_points`.
      private def decode_histogram_container_fast(
        bytes : Bytes,
        service_name : String,
        name : String,
        unit : String,
        desc : String,
        meta_json : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
        scratch : TraceDecodeScratch,
      ) : Nil
        dp_slices = scratch.dp_slices
        dp_slices.clear
        temporality = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then dp_slices << cur.read_slice
          when 2 then temporality = cur.read_int32
          else        cur.skip(wt)
          end
        end

        attr_io = scratch.attr_io
        dp_slices.each do |blob|
          start_ns = 0_i64
          time_ns = 0_i64
          count = 0_u64
          sum_val : Float64? = nil
          min_val : Float64? = nil
          max_val : Float64? = nil
          flags = 0_u32
          bucket_counts = [] of UInt64
          explicit_bounds = [] of Float64
          exemplars : Array(OtelExemplar)? = nil
          attr_count = 0

          dc = ::Protobuf::SliceReader.new(blob)
          while dc.remaining?
            dtag = dc.read_varint
            dfn = (dtag >> 3).to_i32
            dwt = (dtag & 0x07_u64).to_u8
            case dfn
            when 2 then start_ns = dc.read_fixed64.to_i64!
            when 3 then time_ns = dc.read_fixed64.to_i64!
            when 4 then count = dc.read_fixed64
            when 5 then sum_val = dc.read_double
            when 6
              if dwt == ::Protobuf::WIRE_LEN
                dc.read_packed_fixed64s(dwt, into: bucket_counts)
              else
                bucket_counts << dc.read_fixed64
              end
            when 7
              if dwt == ::Protobuf::WIRE_LEN
                dc.read_packed_doubles(dwt, into: explicit_bounds)
              else
                explicit_bounds << dc.read_double
              end
            when 8
              ex_list = exemplars ||= [] of OtelExemplar
              ex_list << decode_exemplar_fast(dc.read_slice, scratch)
            when 9
              if attr_count == 0
                attr_io.clear
                attr_io.write_byte('{'.ord.to_u8)
              end
              attr_count += 1 if append_kv_json(dc.read_slice, attr_io, attr_count > 0)
            when 10 then flags = dc.read_uint32
            when 11 then min_val = dc.read_double
            when 12 then max_val = dc.read_double
            else         dc.skip(dwt)
            end
          end

          attrs_json = if attr_count == 0
                         "{}"
                       else
                         attr_io.write_byte('}'.ord.to_u8)
                         scratch.intern_attr(attr_io.to_slice)
                       end

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: attrs_json,
            start_time_unix_nano: start_ns,
            aggregation_temporality: temporality,
            flags: flags,
            description: desc,
            metadata_json: meta_json,
            count: count,
            sum: sum_val,
            min: min_val,
            max: max_val,
            bucket_counts: bucket_counts,
            explicit_bounds: explicit_bounds,
            exemplars: exemplars || EMPTY_EXEMPLARS,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      # Decodes an `ExponentialHistogramDataPoint.Buckets` slice into `{offset, bucket_counts}`.
      private def decode_exp_histogram_buckets_fast(bytes : Bytes) : {Int32, Array(UInt64)}
        offset = 0
        counts = [] of UInt64
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then offset = cur.read_sint32
          when 2
            if wt == ::Protobuf::WIRE_LEN
              cur.read_packed_uint64s(wt, into: counts)
            else
              counts << cur.read_varint
            end
          else
            cur.skip(wt)
          end
        end
        {offset, counts}
      end

      # Decodes an OTLP `ExponentialHistogram` container and appends `OtelMetricPoint`s to `out_points`.
      private def decode_exp_histogram_container_fast(
        bytes : Bytes,
        service_name : String,
        name : String,
        unit : String,
        desc : String,
        meta_json : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
        scratch : TraceDecodeScratch,
      ) : Nil
        dp_slices = scratch.dp_slices
        dp_slices.clear
        temporality = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then dp_slices << cur.read_slice
          when 2 then temporality = cur.read_int32
          else        cur.skip(wt)
          end
        end

        attr_io = scratch.attr_io
        dp_slices.each do |blob|
          start_ns = 0_i64
          time_ns = 0_i64
          count = 0_u64
          sum_val : Float64? = nil
          scale = 0
          zero_count = 0_u64
          pos_offset = 0
          pos_counts = [] of UInt64
          neg_offset = 0
          neg_counts = [] of UInt64
          flags = 0_u32
          min_val : Float64? = nil
          max_val : Float64? = nil
          zero_threshold : Float64? = nil
          exemplars : Array(OtelExemplar)? = nil
          attr_count = 0

          dc = ::Protobuf::SliceReader.new(blob)
          while dc.remaining?
            dtag = dc.read_varint
            dfn = (dtag >> 3).to_i32
            dwt = (dtag & 0x07_u64).to_u8
            case dfn
            when 1
              if attr_count == 0
                attr_io.clear
                attr_io.write_byte('{'.ord.to_u8)
              end
              attr_count += 1 if append_kv_json(dc.read_slice, attr_io, attr_count > 0)
            when  2 then start_ns = dc.read_fixed64.to_i64!
            when  3 then time_ns = dc.read_fixed64.to_i64!
            when  4 then count = dc.read_fixed64
            when  5 then sum_val = dc.read_double
            when  6 then scale = dc.read_sint32
            when  7 then zero_count = dc.read_fixed64
            when  8 then pos_offset, pos_counts = decode_exp_histogram_buckets_fast(dc.read_slice)
            when  9 then neg_offset, neg_counts = decode_exp_histogram_buckets_fast(dc.read_slice)
            when 10 then flags = dc.read_uint32
            when 11
              ex_list = exemplars ||= [] of OtelExemplar
              ex_list << decode_exemplar_fast(dc.read_slice, scratch)
            when 12 then min_val = dc.read_double
            when 13 then max_val = dc.read_double
            when 14 then zero_threshold = dc.read_double
            else         dc.skip(dwt)
            end
          end

          attrs_json = if attr_count == 0
                         "{}"
                       else
                         attr_io.write_byte('}'.ord.to_u8)
                         scratch.intern_attr(attr_io.to_slice)
                       end

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "exponential_histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: attrs_json,
            start_time_unix_nano: start_ns,
            aggregation_temporality: temporality,
            flags: flags,
            description: desc,
            metadata_json: meta_json,
            count: count,
            sum: sum_val,
            min: min_val,
            max: max_val,
            scale: scale,
            zero_count: zero_count,
            zero_threshold: zero_threshold,
            positive_offset: pos_offset,
            positive_bucket_counts: pos_counts,
            negative_offset: neg_offset,
            negative_bucket_counts: neg_counts,
            exemplars: exemplars || EMPTY_EXEMPLARS,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      # Decodes an OTLP `Summary` container and appends summary `OtelMetricPoint`s to `out_points`.
      private def decode_summary_container_fast(
        bytes : Bytes,
        service_name : String,
        name : String,
        unit : String,
        desc : String,
        meta_json : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
        scratch : TraceDecodeScratch,
      ) : Nil
        attr_io = scratch.attr_io
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          if fn == 1 && wt == ::Protobuf::WIRE_LEN
            start_ns = 0_i64
            time_ns = 0_i64
            count = 0_u64
            sum_val : Float64? = nil
            flags = 0_u32
            quantiles = [] of OtelSummaryQuantile
            attr_count = 0

            dc = ::Protobuf::SliceReader.new(cur.read_slice)
            while dc.remaining?
              dtag = dc.read_varint
              dfn = (dtag >> 3).to_i32
              dwt = (dtag & 0x07_u64).to_u8
              case dfn
              when 2 then start_ns = dc.read_fixed64.to_i64!
              when 3 then time_ns = dc.read_fixed64.to_i64!
              when 4 then count = dc.read_fixed64
              when 5 then sum_val = dc.read_double
              when 6
                q = 0.0
                v = 0.0
                qc = ::Protobuf::SliceReader.new(dc.read_slice)
                while qc.remaining?
                  qtag = qc.read_varint
                  qfn = (qtag >> 3).to_i32
                  qwt = (qtag & 0x07_u64).to_u8
                  case qfn
                  when 1 then q = qc.read_double
                  when 2 then v = qc.read_double
                  else        qc.skip(qwt)
                  end
                end
                quantiles << OtelSummaryQuantile.new(q, v)
              when 7
                if attr_count == 0
                  attr_io.clear
                  attr_io.write_byte('{'.ord.to_u8)
                end
                attr_count += 1 if append_kv_json(dc.read_slice, attr_io, attr_count > 0)
              when 8 then flags = dc.read_uint32
              else        dc.skip(dwt)
              end
            end

            attrs_json = if attr_count == 0
                           "{}"
                         else
                           attr_io.write_byte('}'.ord.to_u8)
                           scratch.intern_attr(attr_io.to_slice)
                         end

            out_points << OtelMetricPoint.new(
              time_unix_nano: time_ns,
              service_name: service_name,
              name: name,
              metric_type: "summary",
              value: sum_val || count.to_f64,
              unit: unit,
              attributes_json: attrs_json,
              start_time_unix_nano: start_ns,
              flags: flags,
              description: desc,
              metadata_json: meta_json,
              count: count,
              sum: sum_val,
              quantile_values: quantiles,
              resource_attributes_json: res_attrs_json,
              resource_id: res_id,
              scope_name: scope_name,
              scope_version: scope_ver,
              schema_url: schema_url,
              tenant_id: tenant_id,
            )
          else
            cur.skip(wt)
          end
        end
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Traces
      # ------------------------------------------------------------------

      # Encodes `spans` grouped by `service_name` into `ExportTraceServiceRequest` wire bytes via `w`.
      private def encode_traces_into(
        w : ::Protobuf::FastWriterRef,
        spans : Array(OtelSpan),
        scratch : TraceEncodeScratch,
      ) : Nil
        n = spans.size
        return if n == 0
        spans_ptr = spans.to_unsafe

        run_svcs = scratch.run_services
        run_starts = scratch.run_starts
        run_ends = scratch.run_ends
        run_svcs.clear
        run_starts.clear
        run_ends.clear

        cur_svc = (spans_ptr + 0).value.service_name
        run_svcs << cur_svc
        run_starts << 0
        interleaved = false

        i = 1
        while i < n
          svc = (spans_ptr + i).value.service_name
          if !svc.same?(cur_svc) && svc != cur_svc
            # Check if svc already appeared in an earlier run
            j = 0
            rsz = run_svcs.size
            while j < rsz
              prev = run_svcs[j]
              if svc.same?(prev) || svc == prev
                interleaved = true
                break
              end
              j += 1
            end
            break if interleaved
            run_ends << i
            run_svcs << svc
            run_starts << i
            cur_svc = svc
          end
          i += 1
        end

        if !interleaved
          run_ends << n
          r = 0
          rc = run_svcs.size
          while r < rc
            svc_name = run_svcs[r]
            rs_start = run_starts[r]
            rs_end = run_ends[r]
            encode_resource_spans_range(w, svc_name, spans_ptr, rs_start, rs_end, scratch)
            r += 1
          end
        else
          # Fallback for interleaved services: group Int32 indices (never copying OtelSpan structs)
          groups = {} of String => Array(Int32)
          idx = 0
          while idx < n
            svc = (spans_ptr + idx).value.service_name
            list = groups[svc]?
            if list
              list << idx
            else
              groups[svc] = [idx]
            end
            idx += 1
          end
          groups.each do |svc_name, indices|
            encode_resource_spans_indices(w, svc_name, spans_ptr, indices, scratch)
          end
        end
      end

      # Encodes a contiguous slice `spans_ptr[start_idx...end_idx]` as a single `ResourceSpans` message.
      private def encode_resource_spans_range(
        w : ::Protobuf::FastWriterRef,
        service_name : String,
        spans_ptr : Pointer(OtelSpan),
        start_idx : Int32,
        end_idx : Int32,
        scratch : TraceEncodeScratch,
      ) : Nil
        first_ptr = spans_ptr + start_idx
        count = end_idx - start_idx
        res_reserve = count >= 64 ? 3 : 2

        w.write_message(1, res_reserve) do
          encode_resource_fast(w, service_name, first_ptr.value.resource_attributes_json, scratch)

          w.write_message(2, res_reserve) do
            encode_scope_fast(w, first_ptr.value.scope_name, first_ptr.value.scope_version, first_ptr.value.scope_attributes_json, scratch)
            i = start_idx
            while i < end_idx
              w.write_message(2, 2) do
                encode_span_fast(w, spans_ptr + i, scratch)
              end
              i += 1
            end
            schema_url = first_ptr.value.schema_url
            w.write_string_field(3, schema_url) unless schema_url.empty?
          end

          schema_url = first_ptr.value.schema_url
          w.write_string_field(3, schema_url) unless schema_url.empty?
        end
      end

      # Encodes non-contiguous `indices` of `spans_ptr` sharing `service_name` as a single `ResourceSpans` message.
      private def encode_resource_spans_indices(
        w : ::Protobuf::FastWriterRef,
        service_name : String,
        spans_ptr : Pointer(OtelSpan),
        indices : Array(Int32),
        scratch : TraceEncodeScratch,
      ) : Nil
        first_ptr = spans_ptr + indices[0]
        res_reserve = indices.size >= 64 ? 3 : 2

        w.write_message(1, res_reserve) do
          encode_resource_fast(w, service_name, first_ptr.value.resource_attributes_json, scratch)

          w.write_message(2, res_reserve) do
            encode_scope_fast(w, first_ptr.value.scope_name, first_ptr.value.scope_version, first_ptr.value.scope_attributes_json, scratch)
            indices.each do |idx|
              w.write_message(2, 2) do
                encode_span_fast(w, spans_ptr + idx, scratch)
              end
            end
            schema_url = first_ptr.value.schema_url
            w.write_string_field(3, schema_url) unless schema_url.empty?
          end

          schema_url = first_ptr.value.schema_url
          w.write_string_field(3, schema_url) unless schema_url.empty?
        end
      end

      # Encodes an OTLP `Resource` protobuf message directly from `service_name` and `resource_attrs_json`.
      private def encode_resource_fast(
        w : ::Protobuf::FastWriterRef,
        service_name : String,
        resource_attrs_json : String,
        scratch : TraceEncodeScratch,
      ) : Nil
        w.write_message_if_nonempty(1, 1) do
          has_svc = encode_json_attributes_fast(w, 1, resource_attrs_json, scratch.unescape_buf, check_service_name: true)
          if !has_svc && !service_name.empty?
            write_kv_string_fast(w, 1, SERVICE_NAME_BYTES.to_unsafe, SERVICE_NAME_BYTES.size, service_name.to_unsafe, service_name.bytesize)
          end
        end
      end

      # Encodes an OTLP `InstrumentationScope` protobuf message directly via `w`.
      private def encode_scope_fast(
        w : ::Protobuf::FastWriterRef,
        name : String,
        version : String,
        attrs_json : String,
        scratch : TraceEncodeScratch,
      ) : Nil
        return if name.empty? && version.empty? && (attrs_json.empty? || attrs_json == "{}")
        w.write_message_if_nonempty(1, 1) do
          w.write_string_field(1, name) unless name.empty?
          w.write_string_field(2, version) unless version.empty?
          encode_json_attributes_fast(w, 3, attrs_json, scratch.unescape_buf)
        end
      end

      # Encodes a single `OtelSpan` pointed to by `sp` directly into `w` with zero intermediate allocations.
      @[AlwaysInline]
      private def encode_span_fast(
        w : ::Protobuf::FastWriterRef,
        sp : Pointer(OtelSpan),
        scratch : TraceEncodeScratch,
      ) : Nil
        trace_id = sp.value.trace_id
        write_hex_bytes_field(w, 1, trace_id) unless trace_id.empty?

        span_id = sp.value.span_id
        write_hex_bytes_field(w, 2, span_id) unless span_id.empty?

        trace_state = sp.value.trace_state
        w.write_string_field(3, trace_state) unless trace_state.empty?

        parent_span_id = sp.value.parent_span_id
        write_hex_bytes_field(w, 4, parent_span_id) unless parent_span_id.empty?

        name = sp.value.name
        w.write_string_field(5, name) unless name.empty?

        kind = sp.value.kind
        w.write_int32_field(6, kind) if kind != 0

        start_ns = sp.value.start_time_unix_nano
        w.write_fixed64_field(7, start_ns) if start_ns != 0_i64

        end_ns = sp.value.end_time_unix_nano
        w.write_fixed64_field(8, end_ns) if end_ns != 0_i64

        attrs_json = sp.value.attributes_json
        encode_span_attributes_cached(w, 9, attrs_json, scratch)

        dropped_attrs = sp.value.dropped_attributes_count
        w.write_uint32_field(10, dropped_attrs) if dropped_attrs > 0_u32

        events = sp.value.events
        unless events.empty?
          events.each do |ev|
            w.write_message(11, 1) do
              w.write_fixed64_field(1, ev.time_unix_nano) if ev.time_unix_nano != 0_i64
              w.write_string_field(2, ev.name) unless ev.name.empty?
              encode_json_attributes_fast(w, 3, ev.attributes_json, scratch.unescape_buf)
              w.write_uint32_field(4, ev.dropped_attributes_count) if ev.dropped_attributes_count > 0_u32
            end
          end
        end

        dropped_events = sp.value.dropped_events_count
        w.write_uint32_field(12, dropped_events) if dropped_events > 0_u32

        links = sp.value.links
        unless links.empty?
          links.each do |lk|
            w.write_message(13, 1) do
              write_hex_bytes_field(w, 1, lk.trace_id) unless lk.trace_id.empty?
              write_hex_bytes_field(w, 2, lk.span_id) unless lk.span_id.empty?
              w.write_string_field(3, lk.trace_state) unless lk.trace_state.empty?
              encode_json_attributes_fast(w, 4, lk.attributes_json, scratch.unescape_buf)
              w.write_uint32_field(5, lk.dropped_attributes_count) if lk.dropped_attributes_count > 0_u32
              w.write_fixed32_field(6, lk.flags) if lk.flags > 0_u32
            end
          end
        end

        dropped_links = sp.value.dropped_links_count
        w.write_uint32_field(14, dropped_links) if dropped_links > 0_u32

        status_code = sp.value.status_code
        status_msg = sp.value.status_message
        if status_code != 0 || !status_msg.empty?
          w.write_message(15, 1) do
            w.write_string_field(2, status_msg) unless status_msg.empty?
            w.write_int32_field(3, status_code) if status_code != 0
          end
        end

        flags = sp.value.flags
        w.write_fixed32_field(16, flags) if flags > 0_u32
      end

      # Decodes a hex string `hex` directly into a protobuf length-delimited `bytes` field in `w`.
      @[AlwaysInline]
      private def write_hex_bytes_field(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        hex : String,
      ) : Nil
        n = hex.bytesize
        return if n == 0
        if (n & 1) == 0
          out_len = n >> 1
          saved = w.len
          w.ensure_capacity(saved + 12 + out_len)
          if field_num < 16 && out_len < 128
            dst_hdr = w.ptr + saved
            dst_hdr[0] = ((field_num << 3) | ::Protobuf::WIRE_LEN).to_u8
            dst_hdr[1] = out_len.to_u8
            dst = dst_hdr + 2
            src = hex.to_unsafe
            lut = HEX_NIBBLE_LUT.to_unsafe
            bad = 0_u8
            i = 0
            while i < out_len
              hi = lut[src[i << 1]]
              lo = lut[src[(i << 1) | 1]]
              bad |= hi | lo
              dst[i] = (hi << 4) | lo
              i += 1
            end
            if bad < 16_u8
              w.advance(2 + out_len)
              return
            end
            w.write_bytes_ptr_field(field_num, src, n)
            return
          end
          w.write_tag(field_num, ::Protobuf::WIRE_LEN)
          w.write_varint(out_len.to_u64)
          dst = w.reserve_tail(out_len)
          src = hex.to_unsafe
          lut = HEX_NIBBLE_LUT.to_unsafe
          i = 0
          while i < out_len
            hi = lut[src[i << 1]]
            lo = lut[src[(i << 1) | 1]]
            if (hi | lo) >= 16_u8
              w.rewind(saved)
              w.write_bytes_ptr_field(field_num, src, n)
              return
            end
            dst[i] = (hi << 4) | lo
            i += 1
          end
          w.advance(out_len)
        else
          w.write_bytes_ptr_field(field_num, hex.to_unsafe, n)
        end
      end

      # Encodes `attrs_json` as repeated OTLP `KeyValue` fields, caching encoded bytes in `scratch.attr_arena`.
      @[AlwaysInline]
      private def encode_span_attributes_cached(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        attrs_json : String,
        scratch : TraceEncodeScratch,
      ) : Nil
        len = attrs_json.bytesize
        return if len == 0 || (len == 2 && attrs_json.to_unsafe[0] == '{'.ord.to_u8 && attrs_json.to_unsafe[1] == '}'.ord.to_u8)

        slot = scratch.attr_cache_slot(attrs_json)
        if cached_key = scratch.attr_cache_keys[slot]
          if cached_key.same?(attrs_json) ||
             (cached_key.bytesize == len && LibC.memcmp(cached_key.to_unsafe.as(Void*), attrs_json.to_unsafe.as(Void*), len.to_u64) == 0)
            off = scratch.attr_cache_offs[slot]
            clen = scratch.attr_cache_lens[slot]
            w.write_raw_ptr(scratch.attr_arena.to_slice.to_unsafe + off, clen) if clen > 0
            return
          end
        end

        before = w.len
        encode_json_attributes_fast(w, field_num, attrs_json, scratch.unescape_buf)
        enc_len = w.len - before
        if enc_len > 0 && enc_len <= TraceEncodeScratch::MAX_CACHED_ATTR_LEN &&
           scratch.attr_arena.size + enc_len <= TraceEncodeScratch::MAX_ATTR_ARENA_BYTES
          off = scratch.attr_arena.size
          scratch.attr_arena.write(Bytes.new(w.ptr + before, enc_len))
          scratch.attr_cache_keys[slot] = attrs_json
          scratch.attr_cache_offs[slot] = off
          scratch.attr_cache_lens[slot] = enc_len
        end
      end

      # Writes a single string-valued OTLP `KeyValue` protobuf field directly from raw key/value pointers.
      @[AlwaysInline]
      private def write_kv_string_fast(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        k_ptr : Pointer(UInt8),
        k_len : Int32,
        v_ptr : Pointer(UInt8),
        v_len : Int32,
      ) : Nil
        v_vsz = ::Protobuf.varint_size(v_len.to_u64)
        any_len = 1 + v_vsz + v_len
        any_vsz = ::Protobuf.varint_size(any_len.to_u64)
        k_total = k_len > 0 ? (1 + ::Protobuf.varint_size(k_len.to_u64) + k_len) : 0
        kv_len = k_total + 1 + any_vsz + any_len

        w.ensure_capacity(w.len + 15 + kv_len)
        w.write_tag(field_num, ::Protobuf::WIRE_LEN)
        w.write_varint(kv_len.to_u64)
        if k_len > 0
          w.write_byte(0x0A_u8) # field 1, WIRE_LEN
          w.write_varint(k_len.to_u64)
          w.write_raw_ptr(k_ptr, k_len)
        end
        w.write_byte(0x12_u8) # field 2, WIRE_LEN
        w.write_varint(any_len.to_u64)
        w.write_byte(0x0A_u8) # AnyValue field 1 (string_value), WIRE_LEN
        w.write_varint(v_len.to_u64)
        w.write_raw_ptr(v_ptr, v_len) if v_len > 0
      end

      # Advances `pos` past ASCII JSON whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`).
      @[AlwaysInline]
      private def skip_json_ws(ptr : Pointer(UInt8), len : Int32, pos : Int32) : Int32
        while pos < len
          b = ptr[pos]
          break unless b == 0x20_u8 || b == 0x09_u8 || b == 0x0A_u8 || b == 0x0D_u8
          pos += 1
        end
        pos
      end

      # Scans a JSON string token starting at `pos`, returning `{bytes_ptr, bytes_len, next_pos, ok}`.
      @[AlwaysInline]
      private def scan_json_string(
        ptr : Pointer(UInt8),
        len : Int32,
        pos : Int32,
        unescape_buf : NativeByteBuffer,
      ) : {Pointer(UInt8), Int32, Int32, Bool}
        return {Pointer(UInt8).null, 0, pos, false} if pos >= len || ptr[pos] != '"'.ord.to_u8
        pos += 1
        start = pos
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            return {ptr + start, pos - start, pos + 1, true}
          elsif b == '\\'.ord.to_u8
            return scan_json_string_escaped(ptr, len, start, pos, unescape_buf)
          elsif b < 0x20_u8
            return {Pointer(UInt8).null, 0, pos, false}
          end
          pos += 1
        end
        {Pointer(UInt8).null, 0, pos, false}
      end

      # Slow path for `#scan_json_string` handling backslash escapes and `\uXXXX` surrogate pairs into `unescape_buf`.
      @[NoInline]
      private def scan_json_string_escaped(
        ptr : Pointer(UInt8),
        len : Int32,
        start : Int32,
        esc_pos : Int32,
        unescape_buf : NativeByteBuffer,
      ) : {Pointer(UInt8), Int32, Int32, Bool}
        unescape_buf.clear
        unescape_buf.write(Bytes.new(ptr + start, esc_pos - start)) if esc_pos > start
        pos = esc_pos
        while pos < len
          b = ptr[pos]
          if b == '"'.ord.to_u8
            sl = unescape_buf.to_slice
            return {sl.to_unsafe, sl.size, pos + 1, true}
          elsif b == '\\'.ord.to_u8
            pos += 1
            return {Pointer(UInt8).null, 0, pos, false} if pos >= len
            esc = ptr[pos]
            pos += 1
            case esc
            when '"'.ord.to_u8, '\\'.ord.to_u8, '/'.ord.to_u8
              unescape_buf.write_byte(esc)
            when 'b'.ord.to_u8 then unescape_buf.write_byte(0x08_u8)
            when 'f'.ord.to_u8 then unescape_buf.write_byte(0x0C_u8)
            when 'n'.ord.to_u8 then unescape_buf.write_byte(0x0A_u8)
            when 'r'.ord.to_u8 then unescape_buf.write_byte(0x0D_u8)
            when 't'.ord.to_u8 then unescape_buf.write_byte(0x09_u8)
            when 'u'.ord.to_u8
              return {Pointer(UInt8).null, 0, pos, false} if pos + 4 > len
              cp = parse_hex4(ptr + pos)
              return {Pointer(UInt8).null, 0, pos, false} if cp < 0
              pos += 4
              if cp >= 0xD800 && cp <= 0xDBFF
                if pos + 6 <= len && ptr[pos] == '\\'.ord.to_u8 && ptr[pos + 1] == 'u'.ord.to_u8
                  low = parse_hex4(ptr + pos + 2)
                  return {Pointer(UInt8).null, 0, pos, false} if low < 0xDC00 || low > 0xDFFF
                  pos += 6
                  cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                else
                  return {Pointer(UInt8).null, 0, pos, false}
                end
              elsif cp >= 0xDC00 && cp <= 0xDFFF
                return {Pointer(UInt8).null, 0, pos, false}
              end
              append_utf8_codepoint(cp, unescape_buf)
            else
              return {Pointer(UInt8).null, 0, pos, false}
            end
          elsif b < 0x20_u8
            return {Pointer(UInt8).null, 0, pos, false}
          else
            unescape_buf.write_byte(b)
            pos += 1
          end
        end
        {Pointer(UInt8).null, 0, pos, false}
      end

      # Parses 4 hexadecimal ASCII bytes at `ptr` into a 16-bit integer, or `-1` if invalid.
      @[AlwaysInline]
      private def parse_hex4(ptr : Pointer(UInt8)) : Int32
        lut = HEX_NIBBLE_LUT.to_unsafe
        h0 = lut[ptr[0]]
        h1 = lut[ptr[1]]
        h2 = lut[ptr[2]]
        h3 = lut[ptr[3]]
        return -1 if (h0 | h1 | h2 | h3) >= 16_u8
        (h0.to_i32 << 12) | (h1.to_i32 << 8) | (h2.to_i32 << 4) | h3.to_i32
      end

      # Encodes Unicode codepoint `cp` as UTF-8 bytes into `buf`.
      @[AlwaysInline]
      private def append_utf8_codepoint(cp : Int32, buf : NativeByteBuffer) : Nil
        if cp < 0x80
          buf.write_byte(cp.to_u8)
        elsif cp < 0x800
          buf.write_byte((0xC0 | (cp >> 6)).to_u8)
          buf.write_byte((0x80 | (cp & 0x3F)).to_u8)
        elsif cp < 0x10000
          buf.write_byte((0xE0 | (cp >> 12)).to_u8)
          buf.write_byte((0x80 | ((cp >> 6) & 0x3F)).to_u8)
          buf.write_byte((0x80 | (cp & 0x3F)).to_u8)
        else
          buf.write_byte((0xF0 | (cp >> 18)).to_u8)
          buf.write_byte((0x80 | ((cp >> 12) & 0x3F)).to_u8)
          buf.write_byte((0x80 | ((cp >> 6) & 0x3F)).to_u8)
          buf.write_byte((0x80 | (cp & 0x3F)).to_u8)
        end
      end

      # Zero-allocation streaming JSON object -> OTLP `repeated KeyValue` protobuf encoder.
      # Returns `true` if `check_service_name` is set and a `"service.name"` key was encoded.
      private def encode_json_attributes_fast(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        attributes_json : String,
        unescape_buf : NativeByteBuffer,
        check_service_name : Bool = false,
      ) : Bool
        len = attributes_json.bytesize
        return false if len == 0
        ptr = attributes_json.to_unsafe
        return false if len == 2 && ptr[0] == '{'.ord.to_u8 && ptr[1] == '}'.ord.to_u8

        saved = w.len
        pos = skip_json_ws(ptr, len, 0)
        return false if pos >= len || ptr[pos] != '{'.ord.to_u8
        pos = skip_json_ws(ptr, len, pos + 1)
        if pos < len && ptr[pos] == '}'.ord.to_u8
          return false
        end

        has_svc = false
        loop do
          k_ptr, k_len, pos, ok = scan_json_string(ptr, len, pos, unescape_buf)
          unless ok
            w.rewind(saved)
            return false
          end

          if check_service_name && !has_svc && k_len == SERVICE_NAME_BYTES.size &&
             LibC.memcmp(k_ptr.as(Void*), SERVICE_NAME_BYTES.to_unsafe.as(Void*), SERVICE_NAME_BYTES.size.to_u64) == 0
            has_svc = true
          end

          pos = skip_json_ws(ptr, len, pos)
          if pos >= len || ptr[pos] != ':'.ord.to_u8
            w.rewind(saved)
            return false
          end
          pos = skip_json_ws(ptr, len, pos + 1)
          if pos >= len
            w.rewind(saved)
            return false
          end

          pos, ok = encode_json_kv_entry_fast(w, field_num, k_ptr, k_len, ptr, len, pos, unescape_buf, 0)
          unless ok
            w.rewind(saved)
            return false
          end

          pos = skip_json_ws(ptr, len, pos)
          if pos >= len
            w.rewind(saved)
            return false
          end
          sep = ptr[pos]
          if sep == ','.ord.to_u8
            pos = skip_json_ws(ptr, len, pos + 1)
          elsif sep == '}'.ord.to_u8
            pos = skip_json_ws(ptr, len, pos + 1)
            if pos != len
              w.rewind(saved)
              return false
            end
            break
          else
            w.rewind(saved)
            return false
          end
        end

        has_svc
      end

      # Encodes one JSON object member (`k_ptr[0, k_len]` + value at `pos`) as an OTLP `KeyValue` field.
      @[AlwaysInline]
      private def encode_json_kv_entry_fast(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        k_ptr : Pointer(UInt8),
        k_len : Int32,
        ptr : Pointer(UInt8),
        len : Int32,
        pos : Int32,
        unescape_buf : NativeByteBuffer,
        depth : Int32,
      ) : {Int32, Bool}
        # Fast inline path when value is a plain unescaped string (no unescape_buf aliasing with k_ptr!)
        vb = ptr[pos]
        if vb == '"'.ord.to_u8 && k_ptr != unescape_buf.to_slice.to_unsafe
          v_ptr, v_len, next_pos, ok = scan_json_string(ptr, len, pos, unescape_buf)
          return {next_pos, false} unless ok
          write_kv_string_fast(w, field_num, k_ptr, k_len, v_ptr, v_len)
          return {next_pos, true}
        end

        ok = true
        next_pos = pos
        w.write_message(field_num, 1) do
          w.write_bytes_ptr_field(1, k_ptr, k_len) if k_len > 0
          next_pos, ok = encode_json_any_value_fast(w, 2, ptr, len, pos, unescape_buf, depth)
        end
        {next_pos, ok}
      end

      # Streaming encoder translating a JSON value at `ptr[pos]` directly into an OTLP `AnyValue` protobuf field.
      private def encode_json_any_value_fast(
        w : ::Protobuf::FastWriterRef,
        field_num : Int32,
        ptr : Pointer(UInt8),
        len : Int32,
        pos : Int32,
        unescape_buf : NativeByteBuffer,
        depth : Int32,
      ) : {Int32, Bool}
        return {pos, false} if pos >= len || depth > 64
        b = ptr[pos]

        case b
        when '"'.ord.to_u8
          v_ptr, v_len, next_pos, ok = scan_json_string(ptr, len, pos, unescape_buf)
          return {next_pos, false} unless ok
          v_vsz = ::Protobuf.varint_size(v_len.to_u64)
          any_len = 1 + v_vsz + v_len
          w.ensure_capacity(w.len + 15 + any_len)
          w.write_tag(field_num, ::Protobuf::WIRE_LEN)
          w.write_varint(any_len.to_u64)
          w.write_byte(0x0A_u8) # field 1 (string_value), WIRE_LEN
          w.write_varint(v_len.to_u64)
          w.write_raw_ptr(v_ptr, v_len) if v_len > 0
          {next_pos, true}
        when 't'.ord.to_u8
          if pos + 4 <= len && ptr[pos + 1] == 'r'.ord.to_u8 && ptr[pos + 2] == 'u'.ord.to_u8 && ptr[pos + 3] == 'e'.ord.to_u8
            w.ensure_capacity(w.len + 8)
            w.write_tag(field_num, ::Protobuf::WIRE_LEN)
            w.write_byte(0x02_u8)
            w.write_byte(0x10_u8) # field 2 (bool_value), WIRE_VARINT
            w.write_byte(0x01_u8)
            {pos + 4, true}
          else
            {pos, false}
          end
        when 'f'.ord.to_u8
          if pos + 5 <= len && ptr[pos + 1] == 'a'.ord.to_u8 && ptr[pos + 2] == 'l'.ord.to_u8 &&
             ptr[pos + 3] == 's'.ord.to_u8 && ptr[pos + 4] == 'e'.ord.to_u8
            w.ensure_capacity(w.len + 8)
            w.write_tag(field_num, ::Protobuf::WIRE_LEN)
            w.write_byte(0x02_u8)
            w.write_byte(0x10_u8) # field 2 (bool_value), WIRE_VARINT
            w.write_byte(0x00_u8)
            {pos + 5, true}
          else
            {pos, false}
          end
        when 'n'.ord.to_u8
          if pos + 4 <= len && ptr[pos + 1] == 'u'.ord.to_u8 && ptr[pos + 2] == 'l'.ord.to_u8 && ptr[pos + 3] == 'l'.ord.to_u8
            w.ensure_capacity(w.len + 8)
            w.write_tag(field_num, ::Protobuf::WIRE_LEN)
            w.write_byte(0x02_u8)
            w.write_byte(0x0A_u8) # field 1 (string_value = ""), WIRE_LEN
            w.write_byte(0x00_u8)
            {pos + 4, true}
          else
            {pos, false}
          end
        when '['.ord.to_u8
          ok = true
          next_pos = skip_json_ws(ptr, len, pos + 1)
          w.write_message(field_num, 1) do
            w.write_message(5, 1) do
              if next_pos < len && ptr[next_pos] == ']'.ord.to_u8
                next_pos += 1
              else
                loop do
                  next_pos, ok = encode_json_any_value_fast(w, 1, ptr, len, next_pos, unescape_buf, depth + 1)
                  break unless ok
                  next_pos = skip_json_ws(ptr, len, next_pos)
                  if next_pos >= len
                    ok = false
                    break
                  end
                  sep = ptr[next_pos]
                  if sep == ','.ord.to_u8
                    next_pos = skip_json_ws(ptr, len, next_pos + 1)
                  elsif sep == ']'.ord.to_u8
                    next_pos += 1
                    break
                  else
                    ok = false
                    break
                  end
                end
              end
            end
          end
          {next_pos, ok}
        when '{'.ord.to_u8
          ok = true
          next_pos = skip_json_ws(ptr, len, pos + 1)
          w.write_message(field_num, 1) do
            w.write_message(6, 1) do
              if next_pos < len && ptr[next_pos] == '}'.ord.to_u8
                next_pos += 1
              else
                loop do
                  k_ptr, k_len, next_pos, ok = scan_json_string(ptr, len, next_pos, unescape_buf)
                  break unless ok
                  next_pos = skip_json_ws(ptr, len, next_pos)
                  if next_pos >= len || ptr[next_pos] != ':'.ord.to_u8
                    ok = false
                    break
                  end
                  next_pos = skip_json_ws(ptr, len, next_pos + 1)
                  if next_pos >= len
                    ok = false
                    break
                  end
                  next_pos, ok = encode_json_kv_entry_fast(w, 1, k_ptr, k_len, ptr, len, next_pos, unescape_buf, depth + 1)
                  break unless ok
                  next_pos = skip_json_ws(ptr, len, next_pos)
                  if next_pos >= len
                    ok = false
                    break
                  end
                  sep = ptr[next_pos]
                  if sep == ','.ord.to_u8
                    next_pos = skip_json_ws(ptr, len, next_pos + 1)
                  elsif sep == '}'.ord.to_u8
                    next_pos += 1
                    break
                  else
                    ok = false
                    break
                  end
                end
              end
            end
          end
          {next_pos, ok}
        else
          # Number (integer or float)
          start = pos
          neg = false
          if b == '-'.ord.to_u8
            neg = true
            pos += 1
            return {pos, false} if pos >= len
          end
          d0 = ptr[pos]
          return {pos, false} unless d0 >= '0'.ord.to_u8 && d0 <= '9'.ord.to_u8

          val = (d0 - '0'.ord.to_u8).to_u64
          pos += 1
          overflow = false
          while pos < len
            db = ptr[pos]
            break unless db >= '0'.ord.to_u8 && db <= '9'.ord.to_u8
            d = (db - '0'.ord.to_u8).to_u64
            if val > 1844674407370955161_u64 || (val == 1844674407370955161_u64 && d > 5_u64)
              overflow = true
            else
              val = val * 10_u64 + d
            end
            pos += 1
          end

          is_float = false
          if pos < len && ptr[pos] == '.'.ord.to_u8
            is_float = true
            pos += 1
            return {pos, false} if pos >= len || ptr[pos] < '0'.ord.to_u8 || ptr[pos] > '9'.ord.to_u8
            while pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
              pos += 1
            end
          end
          if pos < len && (ptr[pos] == 'e'.ord.to_u8 || ptr[pos] == 'E'.ord.to_u8)
            is_float = true
            pos += 1
            if pos < len && (ptr[pos] == '+'.ord.to_u8 || ptr[pos] == '-'.ord.to_u8)
              pos += 1
            end
            return {pos, false} if pos >= len || ptr[pos] < '0'.ord.to_u8 || ptr[pos] > '9'.ord.to_u8
            while pos < len && ptr[pos] >= '0'.ord.to_u8 && ptr[pos] <= '9'.ord.to_u8
              pos += 1
            end
          end

          if !is_float && !overflow && (neg ? val <= 9223372036854775808_u64 : val <= 9223372036854775807_u64)
            u_val = neg ? (0_u64 &- val) : val
            vsz = ::Protobuf.varint_size(u_val)
            w.ensure_capacity(w.len + 16)
            w.write_tag(field_num, ::Protobuf::WIRE_LEN)
            w.write_byte((1 + vsz).to_u8)
            w.write_byte(0x18_u8) # field 3 (int_value), WIRE_VARINT
            w.write_varint(u_val)
            {pos, true}
          else
            f = String.new(Bytes.new(ptr + start, pos - start)).to_f64?
            return {pos, false} unless f
            bits = f.unsafe_as(UInt64)
            w.ensure_capacity(w.len + 16)
            w.write_tag(field_num, ::Protobuf::WIRE_LEN)
            w.write_byte(0x09_u8)
            w.write_byte(0x21_u8) # field 4 (double_value), WIRE_FIXED64
            dst = w.reserve_tail(8)
            Intrinsics.memcpy(dst.as(Void*), pointerof(bits).as(Void*), 8_u64, false)
            w.advance(8)
            {pos, true}
          end
        end
      end

      # Decodes a `ResourceSpans` protobuf slice and appends flattened `OtelSpan`s to `out_spans`.
      private def decode_resource_spans_fast(
        bytes : Bytes,
        out_spans : Array(OtelSpan),
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rs_schema_url = ""
        scope_spans_slices = scratch.scope_slices
        scope_spans_slices.clear

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then service_name, res_attrs_json = decode_resource_fast(cur.read_slice, scratch)
          when 2 then scope_spans_slices << cur.read_slice
          when 3 then rs_schema_url = cur.read_string
          else        cur.skip(wt)
          end
        end

        span_slices = scratch.item_slices
        scope_spans_slices.each do |blob|
          scope_name = ""
          scope_ver = ""
          scope_attrs_json = "{}"
          ss_schema_url = rs_schema_url
          span_slices.clear

          sc = ::Protobuf::SliceReader.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_u8
            case sfn
            when 1 then scope_name, scope_ver, scope_attrs_json = decode_scope_fast(sc.read_slice, scratch)
            when 2 then span_slices << sc.read_slice
            when 3 then ss_schema_url = sc.read_string
            else        sc.skip(swt)
            end
          end

          span_slices.each do |sb|
            out_spans << decode_span_fast(sb, service_name, res_attrs_json, scope_name, scope_ver, scope_attrs_json, ss_schema_url, tenant_id, scratch)
          end
        end
      end

      # Decodes a single OTLP `Span` protobuf slice into an `OtelSpan` using `scratch`.
      private def decode_span_fast(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        scope_name : String,
        scope_ver : String,
        scope_attrs_json : String,
        schema_url : String,
        tenant_id : String,
        scratch : TraceDecodeScratch,
      ) : OtelSpan
        trace_id = ""
        span_id = ""
        trace_state = ""
        parent_span_id = ""
        name = ""
        kind = 0
        start_ns = 0_i64
        end_ns = 0_i64
        status_code = 0
        status_msg = ""
        flags = 0_u32
        dropped_attrs = 0_u32
        dropped_events = 0_u32
        dropped_links = 0_u32
        events : Array(OtelSpanEvent)? = nil
        links : Array(OtelSpanLink)? = nil
        attr_count = 0
        attr_io = scratch.attr_io

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then trace_id = scratch.hex_trace_id(cur.read_slice)
          when 2 then span_id = fast_hexstring(cur.read_slice)
          when 3 then trace_state = cur.read_string
          when 4 then parent_span_id = fast_hexstring(cur.read_slice)
          when 5 then name = scratch.intern_name(cur.read_slice)
          when 6 then kind = cur.read_int32
          when 7 then start_ns = cur.read_fixed64.to_i64!
          when 8 then end_ns = cur.read_fixed64.to_i64!
          when 9
            kv_slice = cur.read_slice
            if attr_count == 0
              attr_io.clear
              attr_io.write_byte('{'.ord.to_u8)
            end
            if append_kv_json(kv_slice, attr_io, attr_count > 0)
              attr_count += 1
            end
          when 10 then dropped_attrs = cur.read_uint32
          when 11
            ev_list = events ||= [] of OtelSpanEvent
            ev_list << decode_span_event_fast(cur.read_slice, scratch)
          when 12 then dropped_events = cur.read_uint32
          when 13
            lk_list = links ||= [] of OtelSpanLink
            lk_list << decode_span_link_fast(cur.read_slice, scratch)
          when 14 then dropped_links = cur.read_uint32
          when 15
            st = ::Protobuf::SliceReader.new(cur.read_slice)
            while st.remaining?
              stag = st.read_varint
              sfn = (stag >> 3).to_i32
              swt = (stag & 0x07_u64).to_u8
              case sfn
              when 2 then status_msg = st.read_string
              when 3 then status_code = st.read_int32
              else        st.skip(swt)
              end
            end
          when 16 then flags = cur.read_fixed32
          else         cur.skip(wt)
          end
        end

        attrs_json = if attr_count == 0
                       "{}"
                     else
                       attr_io.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(attr_io.to_slice)
                     end

        OtelSpan.new(
          start_time_unix_nano: start_ns,
          end_time_unix_nano: end_ns,
          service_name: service_name,
          trace_id: trace_id,
          span_id: span_id,
          parent_span_id: parent_span_id,
          name: name,
          status_code: status_code,
          attributes_json: attrs_json,
          status_message: status_msg,
          trace_state: trace_state,
          flags: flags,
          kind: kind,
          events: events || EMPTY_EVENTS,
          links: links || EMPTY_LINKS,
          schema_url: schema_url,
          dropped_attributes_count: dropped_attrs,
          dropped_events_count: dropped_events,
          dropped_links_count: dropped_links,
          resource_attributes_json: res_attrs_json,
          scope_name: scope_name,
          scope_version: scope_ver,
          scope_attributes_json: scope_attrs_json,
          tenant_id: tenant_id,
        )
      end

      # Writes `slice` as a JSON-quoted string to `io`, escaping only when control chars, `"`, or `\` appear.
      @[AlwaysInline]
      private def append_json_string_bytes(slice : Bytes, io : IO) : Nil
        ptr = slice.to_unsafe
        len = slice.size
        needs_escape = false
        i = 0
        while i < len
          b = ptr[i]
          if b < 0x20_u8 || b == '"'.ord.to_u8 || b == '\\'.ord.to_u8
            needs_escape = true
            break
          end
          i += 1
        end

        if !needs_escape
          io.write_byte('"'.ord.to_u8)
          io.write(slice) if len > 0
          io.write_byte('"'.ord.to_u8)
        else
          String.new(slice).to_json(io)
        end
      end

      # Decodes an OTLP `KeyValue` protobuf slice and appends `"key":value` JSON directly to `io`.
      private def append_kv_json(bytes : Bytes, io : IO, need_comma : Bool) : Bool
        key_slice = Bytes.empty
        val_slice = Bytes.empty
        has_val = false

        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then key_slice = cur.read_slice
          when 2
            val_slice = cur.read_slice
            has_val = true
          else
            cur.skip(wt)
          end
        end

        return false if key_slice.empty?
        io.write_byte(','.ord.to_u8) if need_comma
        append_json_string_bytes(key_slice, io)
        io.write_byte(':'.ord.to_u8)
        if has_val
          append_any_value_json(val_slice, io)
        else
          io.write(%("").to_slice)
        end
        true
      end

      # Decodes an OTLP `AnyValue` protobuf slice and writes its JSON representation directly to `io`.
      private def append_any_value_json(bytes : Bytes, io : IO) : Nil
        if bytes.empty?
          io.write(%("").to_slice)
          return
        end

        written = false
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1
            append_json_string_bytes(cur.read_slice, io)
            written = true
            break
          when 2
            io.write(cur.read_bool ? "true".to_slice : "false".to_slice)
            written = true
            break
          when 3
            write_i64_ascii(cur.read_int64, io)
            written = true
            break
          when 4
            d = cur.read_double
            if d.finite?
              d.to_s(io)
            else
              d.to_json(io)
            end
            written = true
            break
          when 5
            io.write_byte('['.ord.to_u8)
            first = true
            ac = ::Protobuf::SliceReader.new(cur.read_slice)
            while ac.remaining?
              atag = ac.read_varint
              afn = (atag >> 3).to_i32
              awt = (atag & 0x07_u64).to_u8
              if afn == 1 && awt == ::Protobuf::WIRE_LEN
                io.write_byte(','.ord.to_u8) unless first
                append_any_value_json(ac.read_slice, io)
                first = false
              else
                ac.skip(awt)
              end
            end
            io.write_byte(']'.ord.to_u8)
            written = true
            break
          when 6
            io.write_byte('{'.ord.to_u8)
            count = 0
            kc = ::Protobuf::SliceReader.new(cur.read_slice)
            while kc.remaining?
              ktag = kc.read_varint
              kfn = (ktag >> 3).to_i32
              kwt = (ktag & 0x07_u64).to_u8
              if kfn == 1 && kwt == ::Protobuf::WIRE_LEN
                if append_kv_json(kc.read_slice, io, count > 0)
                  count += 1
                end
              else
                kc.skip(kwt)
              end
            end
            io.write_byte('}'.ord.to_u8)
            written = true
            break
          when 7
            Base64.strict_encode(cur.read_slice).to_json(io)
            written = true
            break
          else
            cur.skip(wt)
          end
        end

        io.write(%("").to_slice) unless written
      end

      # Writes the base-10 ASCII representation of `v` directly to `io` without heap allocation.
      @[AlwaysInline]
      private def write_i64_ascii(v : Int64, io : IO) : Nil
        if v == 0_i64
          io.write_byte('0'.ord.to_u8)
          return
        end
        buf = uninitialized StaticArray(UInt8, 24)
        idx = 24
        neg = v < 0_i64
        n = neg ? (0_u64 &- v.to_u64!) : v.to_u64!
        while n > 0_u64
          idx -= 1
          buf[idx] = ('0'.ord.to_u64 + (n % 10_u64)).to_u8
          n //= 10_u64
        end
        if neg
          idx -= 1
          buf[idx] = '-'.ord.to_u8
        end
        io.write(Bytes.new(buf.to_unsafe + idx, 24 - idx))
      end

      # Decodes an OTLP `Span.Event` protobuf slice into an `OtelSpanEvent` using `scratch`.
      private def decode_span_event_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelSpanEvent
        time_ns = 0_i64
        name = ""
        dropped = 0_u32
        aio = scratch.sub_attr_io
        attr_count = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then time_ns = cur.read_fixed64.to_i64!
          when 2 then name = cur.read_string
          when 3
            if attr_count == 0
              aio.clear
              aio.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, aio, attr_count > 0)
          when 4 then dropped = cur.read_uint32
          else        cur.skip(wt)
          end
        end
        attrs_json = if attr_count > 0
                       aio.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(aio.to_slice)
                     else
                       "{}"
                     end
        OtelSpanEvent.new(time_ns, name, attrs_json, dropped)
      end

      # Decodes an OTLP `Span.Link` protobuf slice into an `OtelSpanLink` using `scratch`.
      private def decode_span_link_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelSpanLink
        trace_id = ""
        span_id = ""
        trace_state = ""
        dropped = 0_u32
        flags = 0_u32
        aio = scratch.sub_attr_io
        attr_count = 0
        cur = ::Protobuf::SliceReader.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_u8
          case fn
          when 1 then trace_id = fast_hexstring(cur.read_slice)
          when 2 then span_id = fast_hexstring(cur.read_slice)
          when 3 then trace_state = cur.read_string
          when 4
            if attr_count == 0
              aio.clear
              aio.write_byte('{'.ord.to_u8)
            end
            attr_count += 1 if append_kv_json(cur.read_slice, aio, attr_count > 0)
          when 5 then dropped = cur.read_uint32
          when 6 then flags = cur.read_fixed32
          else        cur.skip(wt)
          end
        end
        attrs_json = if attr_count > 0
                       aio.write_byte('}'.ord.to_u8)
                       scratch.intern_attr(aio.to_slice)
                     else
                       "{}"
                     end
        OtelSpanLink.new(trace_id, span_id, trace_state, attrs_json, dropped, flags)
      end

      # ------------------------------------------------------------------
      # Private OTLP/JSON Helpers
      # ------------------------------------------------------------------

      # Parses an OTLP/JSON `AnyValue` object into `{kind, json_value}`.
      private def parse_any_value_typed_json(node : JSON::Any?) : {String, JSON::Any}
        return {"empty", JSON::Any.new("")} unless node
        raw = node.raw
        unless raw.is_a?(Hash(String, JSON::Any))
          kind = case raw
                 when String  then "string"
                 when Bool    then "bool"
                 when Int64   then "int"
                 when Float64 then "double"
                 when Array   then "array"
                 else              "empty"
                 end
          return {kind, node}
        end

        if sv = node["stringValue"]?
          {"string", JSON::Any.new(sv.as_s? || sv.to_s)}
        elsif bv = node["boolValue"]?
          {"bool", JSON::Any.new(bv.as_bool? || false)}
        elsif iv = node["intValue"]?
          {"int", JSON::Any.new(parse_json_i64(iv))}
        elsif dv = node["doubleValue"]?
          {"double", JSON::Any.new(parse_json_f64(dv))}
        elsif av = node["arrayValue"]?
          vals = av["values"]?.try(&.as_a?) || [] of JSON::Any
          {"array", JSON::Any.new(vals.map { |v| parse_any_value_json(v) })}
        elsif kv = node["kvlistValue"]?
          vals = kv["values"]?.try(&.as_a?) || [] of JSON::Any
          h = {} of String => JSON::Any
          vals.each do |entry|
            k = entry["key"]?.try(&.as_s?)
            h[k] = parse_any_value_json(entry["value"]?) if k
          end
          {"kvlist", JSON::Any.new(h)}
        elsif by = node["bytesValue"]?
          {"bytes", JSON::Any.new(by.as_s? || "")}
        else
          {"empty", JSON::Any.new("")}
        end
      end
    end
  end
end
