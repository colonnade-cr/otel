require "json"
require "base64"
require "digest/sha256"
require "querious-proto"

module Querious
  module Otel
    # Canonical OpenTelemetry Semantic Conventions extractor covering
    # `service.*`, `http.*`, `db.*`, `rpc.*`, `messaging.*`, `k8s.*`,
    # `gen_ai.*`, `cloud.*`, `host.*`, `container.*`, `process.*`, and `faas.*`.
    module SemConv
      extend self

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

      def semconv_key?(key : String) : Bool
        PREFIXES.any? { |p| key.starts_with?(p) }
      end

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

    # OTLP `Export*ServiceResponse.partial_success` payload.
    struct ExportPartialSuccess
      getter rejected_count : Int64
      getter error_message : String

      def initialize(@rejected_count : Int64 = 0_i64, @error_message : String = "")
      end

      def empty? : Bool
        @rejected_count <= 0_i64 && @error_message.empty?
      end
    end

    # `google.rpc.Status` wire representation for OTLP/HTTP protobuf & JSON error responses.
    struct RpcStatus
      # Standard gRPC / google.rpc.Code values
      CODE_OK                 =  0
      CODE_CANCELLED          =  1
      CODE_UNKNOWN            =  2
      CODE_INVALID_ARGUMENT   =  3
      CODE_DEADLINE_EXCEEDED  =  4
      CODE_NOT_FOUND          =  5
      CODE_PERMISSION_DENIED  =  7
      CODE_RESOURCE_EXHAUSTED =  8
      CODE_INTERNAL           = 13
      CODE_UNAVAILABLE        = 14
      CODE_UNAUTHENTICATED    = 16

      getter code : Int32
      getter message : String
      getter details : Array(Bytes)

      def initialize(
        @code : Int32,
        @message : String,
        @details : Array(Bytes) = [] of Bytes,
      )
      end

      def to_proto : Bytes
        w = WireWriter.new
        w.write_varint_field(1, @code)
        w.write_string_field(2, @message)
        @details.each { |d| w.write_bytes_field(3, d) }
        w.to_slice
      end

      def self.from_proto(bytes : Bytes) : RpcStatus
        code = 0
        message = ""
        details = [] of Bytes
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then code = r.read_int32
          when 2 then message = r.read_string
          when 3 then details << r.read_bytes
          else        r.skip(wt)
          end
        end
        new(code, message, details)
      end

      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "code", @code
          json.field "message", @message
        end
      end
    end

    # Span Event (`opentelemetry.proto.trace.v1.Span.Event`).
    struct OtelSpanEvent
      getter time_unix_nano : Int64
      getter name : String
      getter attributes_json : String
      getter dropped_attributes_count : UInt32

      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @name : String = "",
        @attributes_json : String = "{}",
        @dropped_attributes_count : UInt32 = 0_u32,
      )
      end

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
      getter trace_id : String
      getter span_id : String
      getter trace_state : String
      getter attributes_json : String
      getter dropped_attributes_count : UInt32
      getter flags : UInt32

      def initialize(
        @trace_id : String = "",
        @span_id : String = "",
        @trace_state : String = "",
        @attributes_json : String = "{}",
        @dropped_attributes_count : UInt32 = 0_u32,
        @flags : UInt32 = 0_u32,
      )
      end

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
      getter quantile : Float64
      getter value : Float64

      def initialize(@quantile : Float64, @value : Float64)
      end

      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "quantile", @quantile
          json.field "value", @value
        end
      end
    end

    # Metric Exemplar (`opentelemetry.proto.metrics.v1.Exemplar`).
    struct OtelExemplar
      getter time_unix_nano : Int64
      getter value : Float64
      getter trace_id : String
      getter span_id : String
      getter filtered_attributes_json : String

      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @value : Float64 = 0.0,
        @trace_id : String = "",
        @span_id : String = "",
        @filtered_attributes_json : String = "{}",
      )
      end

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
      getter time_unix_nano : Int64
      getter observed_time_unix_nano : Int64
      getter severity_number : Int32
      getter severity_text : String
      getter service_name : String
      getter body : String
      getter body_type : String
      getter body_json : String
      getter event_name : String
      getter trace_id : String
      getter span_id : String
      getter trace_flags : UInt32
      getter dropped_attributes_count : UInt32
      getter schema_url : String
      getter attributes_json : String
      getter resource_attributes_json : String
      getter scope_name : String
      getter scope_version : String
      getter tenant_id : String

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
      getter time_unix_nano : Int64
      getter start_time_unix_nano : Int64
      getter service_name : String
      getter name : String
      getter metric_type : String
      getter value : Float64
      getter unit : String
      getter description : String
      getter metadata_json : String
      getter attributes_json : String
      getter resource_attributes_json : String
      getter resource_id : String
      getter scope_name : String
      getter scope_version : String
      getter schema_url : String
      getter tenant_id : String
      getter series_id : UInt64
      getter aggregation_temporality : Int32
      getter? is_monotonic : Bool
      getter flags : UInt32
      getter count : UInt64?
      getter sum : Float64?
      getter min : Float64?
      getter max : Float64?
      getter bucket_counts : Array(UInt64)
      getter explicit_bounds : Array(Float64)
      getter scale : Int32?
      getter zero_count : UInt64?
      getter zero_threshold : Float64?
      getter positive_offset : Int32?
      getter positive_bucket_counts : Array(UInt64)
      getter negative_offset : Int32?
      getter negative_bucket_counts : Array(UInt64)
      getter quantile_values : Array(OtelSummaryQuantile)
      getter exemplars : Array(OtelExemplar)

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
      getter start_time_unix_nano : Int64
      getter end_time_unix_nano : Int64
      getter duration_ns : Int64
      getter service_name : String
      getter trace_id : String
      getter span_id : String
      getter parent_span_id : String
      getter trace_state : String
      getter name : String
      getter kind : Int32
      getter status_code : Int32
      getter status_message : String
      getter flags : UInt32
      getter attributes_json : String
      getter resource_attributes_json : String
      getter scope_name : String
      getter scope_version : String
      getter scope_attributes_json : String
      getter schema_url : String
      getter dropped_attributes_count : UInt32
      getter dropped_events_count : UInt32
      getter dropped_links_count : UInt32
      getter events : Array(OtelSpanEvent)
      getter links : Array(OtelSpanLink)
      getter tenant_id : String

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

      def semconv_attributes : Hash(String, JSON::Any)
        SemConv.extract(@attributes_json, @resource_attributes_json)
      end
    end

    # Protobuf v3 wire writer extending `Querious::Flight::Protobuf::Writer` with
    # fixed64, sfixed64, fixed32, IEEE 754 double, bool, ZigZag sint32/sint64,
    # packed repeated writers, and explicit oneof writers.
    class WireWriter < Querious::Flight::Protobuf::Writer
      def write_fixed64_field(field_num : Int32, value : UInt64 | Int64, emit_zero : Bool = false) : Nil
        v = value.to_u64!
        return if !emit_zero && v == 0_u64
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_FIXED64)
        IO::ByteFormat::LittleEndian.encode(v, @io)
      end

      def write_sfixed64_field(field_num : Int32, value : Int64, emit_zero : Bool = false) : Nil
        return if !emit_zero && value == 0_i64
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_FIXED64)
        IO::ByteFormat::LittleEndian.encode(value, @io)
      end

      def write_double_field(field_num : Int32, value : Float64, emit_zero : Bool = false) : Nil
        return if !emit_zero && value == 0.0
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_FIXED64)
        IO::ByteFormat::LittleEndian.encode(value, @io)
      end

      def write_fixed32_field(field_num : Int32, value : UInt32, emit_zero : Bool = false) : Nil
        return if !emit_zero && value == 0_u32
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_FIXED32)
        IO::ByteFormat::LittleEndian.encode(value, @io)
      end

      def write_bool_field(field_num : Int32, value : Bool, emit_false : Bool = false) : Nil
        return if !emit_false && !value
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_VARINT)
        write_varint(value ? 1_u64 : 0_u64)
      end

      def write_sint32_field(field_num : Int32, value : Int32, emit_zero : Bool = false) : Nil
        return if !emit_zero && value == 0
        zigzag = ((value << 1) ^ (value >> 31)).to_u32!.to_u64
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_VARINT)
        write_varint(zigzag)
      end

      def write_sint64_field(field_num : Int32, value : Int64, emit_zero : Bool = false) : Nil
        return if !emit_zero && value == 0_i64
        zigzag = ((value << 1) ^ (value >> 63)).to_u64!
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_VARINT)
        write_varint(zigzag)
      end

      def write_varint_field(field_num : Int32, value : UInt32) : Nil
        write_varint_field(field_num, value.to_u64)
      end

      def write_varint_field_always(field_num : Int32, value : Int64 | UInt64 | Int32 | UInt32) : Nil
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_VARINT)
        write_varint(value.to_u64!)
      end

      def write_string_field_always(field_num : Int32, str : String) : Nil
        bytes = str.to_slice
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint(bytes.size.to_u64)
        @io.write(bytes) unless bytes.empty?
      end

      private def varint_byte_size(value : UInt64) : Int32
        v = value
        n = 1
        while v >= 0x80_u64
          v >>= 7
          n += 1
        end
        n
      end

      def write_packed_uint64_field(field_num : Int32, values : Array(UInt64)) : Nil
        return if values.empty?
        total = 0_u64
        values.each { |v| total += varint_byte_size(v).to_u64 }
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint(total)
        values.each { |v| write_varint(v) }
      end

      def write_packed_int64_field(field_num : Int32, values : Array(Int64)) : Nil
        return if values.empty?
        total = 0_u64
        values.each { |v| total += varint_byte_size(v.to_u64!).to_u64 }
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint(total)
        values.each { |v| write_varint(v.to_u64!) }
      end

      def write_packed_int32_field(field_num : Int32, values : Array(Int32)) : Nil
        return if values.empty?
        total = 0_u64
        values.each { |v| total += varint_byte_size(v.to_i64.to_u64!).to_u64 }
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint(total)
        values.each { |v| write_varint(v.to_i64.to_u64!) }
      end

      def write_packed_fixed64_field(field_num : Int32, values : Array(UInt64)) : Nil
        return if values.empty?
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint((values.size.to_u64) * 8_u64)
        values.each { |v| IO::ByteFormat::LittleEndian.encode(v, @io) }
      end

      def write_packed_double_field(field_num : Int32, values : Array(Float64)) : Nil
        return if values.empty?
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint((values.size.to_u64) * 8_u64)
        values.each { |v| IO::ByteFormat::LittleEndian.encode(v, @io) }
      end

      def write_raw_varint(value : UInt64) : Nil
        write_varint(value)
      end
    end

    # Protobuf v3 wire reader extending `Querious::Flight::Protobuf::Reader` with
    # fixed64, sfixed64, fixed32, IEEE 754 double, bool, ZigZag sint32/sint64,
    # and packed repeated field readers.
    class WireReader < Querious::Flight::Protobuf::Reader
      def read_fixed64 : UInt64
        ensure_remaining(8)
        IO::ByteFormat::LittleEndian.decode(UInt64, @io)
      end

      def read_sfixed64 : Int64
        ensure_remaining(8)
        IO::ByteFormat::LittleEndian.decode(Int64, @io)
      end

      def read_double : Float64
        ensure_remaining(8)
        IO::ByteFormat::LittleEndian.decode(Float64, @io)
      end

      def read_fixed32 : UInt32
        ensure_remaining(4)
        IO::ByteFormat::LittleEndian.decode(UInt32, @io)
      end

      def read_bool : Bool
        read_varint != 0_u64
      end

      def read_int64 : Int64
        read_varint.to_i64!
      end

      def read_int32 : Int32
        read_varint.to_i32!
      end

      def read_uint32 : UInt32
        read_varint.to_u32!
      end

      # Decodes a Protobuf ZigZag-encoded `sint32` (essential for OTLP
      # `ExponentialHistogramDataPoint.scale` and `Buckets.offset`).
      def read_sint32 : Int32
        v = read_varint.to_u32!
        ((v >> 1).to_i32!) ^ -((v & 1_u32).to_i32!)
      end

      # Decodes a Protobuf ZigZag-encoded `sint64`.
      def read_sint64 : Int64
        v = read_varint
        ((v >> 1).to_i64!) ^ -((v & 1_u64).to_i64!)
      end

      def read_packed_uint64s(out_arr : Array(UInt64)) : Nil
        sub = WireReader.new(read_bytes)
        while sub.remaining?
          out_arr << sub.read_varint
        end
      end

      def read_packed_int64s(out_arr : Array(Int64)) : Nil
        sub = WireReader.new(read_bytes)
        while sub.remaining?
          out_arr << sub.read_int64
        end
      end

      def read_packed_int32s(out_arr : Array(Int32)) : Nil
        sub = WireReader.new(read_bytes)
        while sub.remaining?
          out_arr << sub.read_int32
        end
      end

      def read_packed_fixed64s(out_arr : Array(UInt64)) : Nil
        sub = WireReader.new(read_bytes)
        while sub.remaining?
          out_arr << sub.read_fixed64
        end
      end

      def read_packed_doubles(out_arr : Array(Float64)) : Nil
        sub = WireReader.new(read_bytes)
        while sub.remaining?
          out_arr << sub.read_double
        end
      end

      def remaining? : Bool
        @io.pos < @len
      end

      private def ensure_remaining(n : Int32) : Nil
        if @io.pos + n > @len
          raise Querious::Error.new("Unexpected EOF in Protobuf fixed field (need #{n} bytes)")
        end
      end
    end

    # Official OpenTelemetry OTLP v1/v2 Protobuf & JSON wire codecs for:
    # - `ExportLogsServiceRequest` (`opentelemetry.proto.collector.logs.v1`)
    # - `ExportMetricsServiceRequest` (`opentelemetry.proto.collector.metrics.v1`)
    # - `ExportTraceServiceRequest` (`opentelemetry.proto.collector.trace.v1`)
    # - `Export*ServiceResponse` (`partial_success`) & `google.rpc.Status`
    module OtlpProto
      extend self

      AGGREGATION_TEMPORALITY_UNSPECIFIED = 0
      AGGREGATION_TEMPORALITY_DELTA       = 1
      AGGREGATION_TEMPORALITY_CUMULATIVE  = 2

      FNV1A_64_OFFSET_BASIS = 0xcbf29ce484222325_u64
      FNV1A_64_PRIME        = 0x00000100000001b3_u64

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
        w = WireWriter.new
        if ps = partial_success
          unless ps.empty?
            pw = WireWriter.new
            pw.write_varint_field(1, ps.rejected_count) if ps.rejected_count > 0
            pw.write_string_field(2, ps.error_message) unless ps.error_message.empty?
            w.write_message_field(1, pw.to_slice)
          end
        end
        w.to_slice
      end

      # Encodes an OTLP/JSON `Export*ServiceResponse` payload with signal-specific `partialSuccess` keys.
      def encode_export_response_json(signal : Symbol, partial_success : ExportPartialSuccess? = nil) : String
        return "{}" unless partial_success && !partial_success.empty?
        rejected_key = case signal
                       when :traces   then "rejectedSpans"
                       when :metrics  then "rejectedDataPoints"
                       when :logs     then "rejectedLogRecords"
                       when :profiles then "rejectedProfiles"
                       else                "rejectedCount"
                       end
        JSON.build do |json|
          json.object do
            json.field "partialSuccess" do
              json.object do
                if partial_success.rejected_count > 0
                  json.field rejected_key, partial_success.rejected_count.to_s
                end
                unless partial_success.error_message.empty?
                  json.field "errorMessage", partial_success.error_message
                end
              end
            end
          end
        end
      end

      # ------------------------------------------------------------------
      # Logs: ExportLogsServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      def encode_logs(records : Array(OtelLogRecord)) : Bytes
        w = WireWriter.new
        return w.to_slice if records.empty?

        grouped = group_by_service(records, &.service_name)
        grouped.each do |service_name, svc_records|
          w.write_message_field(1, encode_resource_logs(service_name, svc_records))
        end
        w.to_slice
      end

      def decode_logs(bytes : Bytes, tenant_id : String = "default") : Array(OtelLogRecord)
        return [] of OtelLogRecord if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        records = Array(OtelLogRecord).new(est)

        with_decode_scratch do |scratch|
          cur = ProtoCursor.new(bytes)
          while cur.remaining?
            tag = cur.read_varint
            fn = (tag >> 3).to_i32
            wt = (tag & 0x07_u64).to_i32
            if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
              decode_resource_logs_fast(cur.read_slice, records, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        records
      end

      def decode_logs_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelLogRecord)
        str = payload.is_a?(String) ? payload : String.new(payload)
        records = [] of OtelLogRecord
        return records if str.blank?

        root = JSON.parse(str)
        resource_logs = root["resourceLogs"]?.try(&.as_a?)
        return records unless resource_logs

        resource_logs.each do |rl|
          service_name, res_attrs_json = extract_resource_json(rl["resource"]?)
          rl_schema_url = rl["schemaUrl"]?.try(&.as_s?) || ""
          scope_logs = rl["scopeLogs"]?.try(&.as_a?)
          next unless scope_logs

          scope_logs.each do |sl|
            scope_name, scope_ver, _scope_attrs = extract_scope_json(sl["scope"]?)
            sl_schema_url = sl["schemaUrl"]?.try(&.as_s?) || rl_schema_url
            log_records = sl["logRecords"]?.try(&.as_a?)
            next unless log_records

            log_records.each do |lr|
              raw_time_ns = parse_json_i64(lr["timeUnixNano"]?)
              observed_ns = parse_json_i64(lr["observedTimeUnixNano"]?)
              time_ns = raw_time_ns != 0_i64 ? raw_time_ns : observed_ns
              sev_num = parse_severity_number_json(lr["severityNumber"]?)
              sev_text = lr["severityText"]?.try(&.as_s?) || ""
              body_type, body_str, body_json = parse_structured_any_value_json(lr["body"]?)
              trace_id = lr["traceId"]?.try(&.as_s?) || ""
              span_id = lr["spanId"]?.try(&.as_s?) || ""
              trace_flags = parse_json_u32(lr["flags"]?)
              dropped_attrs = parse_json_u32(lr["droppedAttributesCount"]?)
              event_name = lr["eventName"]?.try(&.as_s?) || ""
              attrs = parse_attributes_json(lr["attributes"]?)

              records << OtelLogRecord.new(
                time_unix_nano: time_ns,
                severity_number: sev_num,
                severity_text: sev_text,
                service_name: service_name,
                body: body_str,
                trace_id: trace_id,
                span_id: span_id,
                attributes_json: attrs,
                observed_time_unix_nano: observed_ns,
                body_type: body_type,
                body_json: body_json,
                event_name: event_name,
                trace_flags: trace_flags,
                dropped_attributes_count: dropped_attrs,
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

      def encode_metrics(points : Array(OtelMetricPoint)) : Bytes
        w = WireWriter.new
        return w.to_slice if points.empty?

        grouped = group_by_service(points, &.service_name)
        grouped.each do |service_name, svc_points|
          w.write_message_field(1, encode_resource_metrics(service_name, svc_points))
        end
        w.to_slice
      end

      def decode_metrics(bytes : Bytes, tenant_id : String = "default") : Array(OtelMetricPoint)
        return [] of OtelMetricPoint if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        points = Array(OtelMetricPoint).new(est)

        with_decode_scratch do |scratch|
          cur = ProtoCursor.new(bytes)
          while cur.remaining?
            tag = cur.read_varint
            fn = (tag >> 3).to_i32
            wt = (tag & 0x07_u64).to_i32
            if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
              decode_resource_metrics_fast(cur.read_slice, points, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        points
      end

      def decode_metrics_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelMetricPoint)
        str = payload.is_a?(String) ? payload : String.new(payload)
        points = [] of OtelMetricPoint
        return points if str.blank?

        root = JSON.parse(str)
        resource_metrics = root["resourceMetrics"]?.try(&.as_a?)
        return points unless resource_metrics

        resource_metrics.each do |rm|
          service_name, res_attrs_json = extract_resource_json(rm["resource"]?)
          res_id = SeriesIdentity.compute_resource_id(res_attrs_json)
          rm_schema_url = rm["schemaUrl"]?.try(&.as_s?) || ""
          scope_metrics = rm["scopeMetrics"]?.try(&.as_a?)
          next unless scope_metrics

          scope_metrics.each do |sm|
            scope_name, scope_ver, _scope_attrs = extract_scope_json(sm["scope"]?)
            sm_schema_url = sm["schemaUrl"]?.try(&.as_s?) || rm_schema_url
            metrics = sm["metrics"]?.try(&.as_a?)
            next unless metrics

            metrics.each do |m|
              name = m["name"]?.try(&.as_s?) || ""
              desc = m["description"]?.try(&.as_s?) || ""
              unit = m["unit"]?.try(&.as_s?) || ""
              meta_json = parse_attributes_json(m["metadata"]?)

              if gauge = m["gauge"]?
                decode_number_data_points_json(
                  gauge["dataPoints"]?, service_name, name, "gauge", unit, desc, meta_json,
                  0, false, res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, points
                )
              elsif sum = m["sum"]?
                temp = parse_temporality_json(sum["aggregationTemporality"]?)
                mono = sum["isMonotonic"]?.try(&.as_bool?) || false
                decode_number_data_points_json(
                  sum["dataPoints"]?, service_name, name, "sum", unit, desc, meta_json,
                  temp, mono, res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, points
                )
              elsif hist = m["histogram"]?
                temp = parse_temporality_json(hist["aggregationTemporality"]?)
                decode_histogram_data_points_json(
                  hist["dataPoints"]?, service_name, name, unit, desc, meta_json, temp,
                  res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, points
                )
              elsif ehist = m["exponentialHistogram"]?
                temp = parse_temporality_json(ehist["aggregationTemporality"]?)
                decode_exp_histogram_data_points_json(
                  ehist["dataPoints"]?, service_name, name, unit, desc, meta_json, temp,
                  res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, points
                )
              elsif summary = m["summary"]?
                decode_summary_data_points_json(
                  summary["dataPoints"]?, service_name, name, unit, desc, meta_json,
                  res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, points
                )
              end
            end
          end
        end

        points
      end

      # ------------------------------------------------------------------
      # Traces: ExportTraceServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      def encode_traces(spans : Array(OtelSpan)) : Bytes
        return Bytes.empty if spans.empty?

        with_encode_scratch do |scratch|
          w = scratch.writer_ref
          encode_traces_into(w, spans, scratch)
          scratch.to_gc_bytes
        end
      end

      EMPTY_EVENTS       = [] of OtelSpanEvent
      EMPTY_LINKS        = [] of OtelSpanLink
      EMPTY_EXEMPLARS    = [] of OtelExemplar
      SERVICE_NAME_BYTES = "service.name".to_slice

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
        DEFAULT_FW_CAP       =   262_144
        MAX_RETAINED_FW_CAP  = 2_097_152
        MAX_RETAINED_STR_CAP =    65_536
        MAX_POOLED_SCRATCHES =        16
        ATTR_CACHE_SIZE      =       128
        ATTR_CACHE_MASK      = ATTR_CACHE_SIZE - 1
        MAX_CACHED_ATTR_LEN  =    512
        MAX_ATTR_ARENA_BYTES = 65_536

        @fw : Querious::Flight::Protobuf::FastWriter
        getter unescape_buf : NativeByteBuffer
        getter attr_arena : NativeByteBuffer
        getter attr_cache_keys : Slice(String?)
        getter attr_cache_offs : Slice(Int32)
        getter attr_cache_lens : Slice(Int32)
        getter run_services : Array(String)
        getter run_starts : Array(Int32)
        getter run_ends : Array(Int32)

        def initialize
          @fw = Querious::Flight::Protobuf::FastWriter.new_native(DEFAULT_FW_CAP)
          @unescape_buf = NativeByteBuffer.new(256)
          @attr_arena = NativeByteBuffer.new(8192)
          @attr_cache_keys = Slice(String?).new(ATTR_CACHE_SIZE, nil)
          @attr_cache_offs = Slice(Int32).new(ATTR_CACHE_SIZE, 0)
          @attr_cache_lens = Slice(Int32).new(ATTR_CACHE_SIZE, 0)
          @run_services = Array(String).new(8)
          @run_starts = Array(Int32).new(8)
          @run_ends = Array(Int32).new(8)
        end

        def finalize
          @fw.free
        end

        @[AlwaysInline]
        def writer_ref : Querious::Flight::Protobuf::FastWriterRef
          Querious::Flight::Protobuf::FastWriterRef.new(pointerof(@fw))
        end

        @[AlwaysInline]
        def to_gc_bytes : Bytes
          @fw.to_gc_bytes
        end

        def reset : Nil
          if @fw.cap > MAX_RETAINED_FW_CAP
            @fw.free
            @fw = Querious::Flight::Protobuf::FastWriter.new_native(DEFAULT_FW_CAP)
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

      @@encode_scratch_mutex = Mutex.new
      @@encode_scratch_pool = Array(TraceEncodeScratch).new(TraceEncodeScratch::MAX_POOLED_SCRATCHES)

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

      # Zero-allocation stack cursor over a raw protobuf byte slice.
      private struct ProtoCursor
        getter ptr : Pointer(UInt8)
        getter len : Int32
        property pos : Int32

        def initialize(bytes : Bytes)
          @ptr = bytes.to_unsafe
          @len = bytes.size
          @pos = 0
        end

        def initialize(@ptr : Pointer(UInt8), @len : Int32)
          @pos = 0
        end

        @[AlwaysInline]
        def remaining? : Bool
          @pos < @len
        end

        @[AlwaysInline]
        def read_varint : UInt64
          raise Querious::Error.new("Unexpected EOF in Protobuf varint") if @pos >= @len
          b0 = @ptr[@pos]
          @pos += 1
          return b0.to_u64 if (b0 & 0x80_u8) == 0_u8

          res = (b0 & 0x7F_u8).to_u64
          shift = 7
          loop do
            raise Querious::Error.new("Unexpected EOF in Protobuf varint") if @pos >= @len
            b = @ptr[@pos]
            @pos += 1
            res |= ((b & 0x7F_u8).to_u64 << shift)
            return res if (b & 0x80_u8) == 0_u8
            shift += 7
            raise Querious::Error.new("Protobuf varint overflow") if shift >= 64
          end
        end

        @[AlwaysInline]
        def read_int32 : Int32
          read_varint.to_i32!
        end

        @[AlwaysInline]
        def read_uint32 : UInt32
          read_varint.to_u32!
        end

        @[AlwaysInline]
        def read_int64 : Int64
          read_varint.to_i64!
        end

        @[AlwaysInline]
        def read_bool : Bool
          read_varint != 0_u64
        end

        @[AlwaysInline]
        def read_fixed64 : UInt64
          raise Querious::Error.new("Unexpected EOF in Protobuf fixed64") if @pos + 8 > @len
          v = 0_u64
          Intrinsics.memcpy(pointerof(v).as(Void*), (@ptr + @pos).as(Void*), 8_u64, false)
          @pos += 8
          v
        end

        @[AlwaysInline]
        def read_sint32 : Int32
          v = read_varint.to_u32!
          ((v >> 1).to_i32!) ^ -((v & 1_u32).to_i32!)
        end

        @[AlwaysInline]
        def read_sfixed64 : Int64
          read_fixed64.unsafe_as(Int64)
        end

        @[AlwaysInline]
        def read_double : Float64
          read_fixed64.unsafe_as(Float64)
        end

        @[AlwaysInline]
        def read_fixed32 : UInt32
          raise Querious::Error.new("Unexpected EOF in Protobuf fixed32") if @pos + 4 > @len
          v = 0_u32
          Intrinsics.memcpy(pointerof(v).as(Void*), (@ptr + @pos).as(Void*), 4_u64, false)
          @pos += 4
          v
        end

        def read_packed_fixed64s(out_arr : Array(UInt64)) : Nil
          slice = read_slice
          ptr = slice.to_unsafe
          len = slice.size
          pos = 0
          while pos + 8 <= len
            v = 0_u64
            Intrinsics.memcpy(pointerof(v).as(Void*), (ptr + pos).as(Void*), 8_u64, false)
            out_arr << v
            pos += 8
          end
        end

        def read_packed_doubles(out_arr : Array(Float64)) : Nil
          slice = read_slice
          ptr = slice.to_unsafe
          len = slice.size
          pos = 0
          while pos + 8 <= len
            v = 0_u64
            Intrinsics.memcpy(pointerof(v).as(Void*), (ptr + pos).as(Void*), 8_u64, false)
            out_arr << v.unsafe_as(Float64)
            pos += 8
          end
        end

        def read_packed_uint64s(out_arr : Array(UInt64)) : Nil
          sub = ProtoCursor.new(read_slice)
          while sub.remaining?
            out_arr << sub.read_varint
          end
        end

        @[AlwaysInline]
        def read_slice : Bytes
          n = read_varint.to_i32
          raise Querious::Error.new("Unexpected EOF in Protobuf length-delimited field") if n < 0 || @pos + n > @len
          slice = Bytes.new(@ptr + @pos, n)
          @pos += n
          slice
        end

        @[AlwaysInline]
        def read_string : String
          slice = read_slice
          slice.empty? ? "" : String.new(slice)
        end

        def skip(wire_type : Int32) : Nil
          case wire_type
          when Querious::Flight::Protobuf::WIRE_VARINT
            read_varint
          when Querious::Flight::Protobuf::WIRE_FIXED64
            raise Querious::Error.new("Unexpected EOF skipping fixed64") if @pos + 8 > @len
            @pos += 8
          when Querious::Flight::Protobuf::WIRE_LEN
            n = read_varint.to_i32
            raise Querious::Error.new("Unexpected EOF skipping length-delimited") if n < 0 || @pos + n > @len
            @pos += n
          when Querious::Flight::Protobuf::WIRE_FIXED32
            raise Querious::Error.new("Unexpected EOF skipping fixed32") if @pos + 4 > @len
            @pos += 4
          else
            raise Querious::Error.new("Unsupported Protobuf wire type: #{wire_type}")
          end
        end
      end

      # Pooled per-decode scratch state shared safely across `decode_traces`,
      # `decode_logs`, and `decode_metrics` calls (checked out exclusively per call
      # and cleared before return so no request strings or input slices are retained).
      private class TraceDecodeScratch
        CACHE_SIZE           = 64
        CACHE_MASK           = CACHE_SIZE - 1
        MAX_RETAINED_IO_CAP  = 65_536
        MAX_RETAINED_SLICES  =   4096
        MAX_POOLED_SCRATCHES =     16

        getter attr_io : NativeByteBuffer
        getter sub_attr_io : NativeByteBuffer
        getter scope_slices : Array(Bytes)
        getter item_slices : Array(Bytes)
        getter dp_slices : Array(Bytes)
        getter name_cache : Slice(String?)
        getter attr_cache : Slice(String?)
        property last_trace_raw : StaticArray(UInt8, 16)
        property last_trace_len : Int32
        property last_trace_hex : String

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

        @[AlwaysInline]
        def intern_name(slice : Bytes) : String
          return "" if slice.empty?
          intern_into(@name_cache, slice)
        end

        @[AlwaysInline]
        def intern_attr(slice : Bytes) : String
          intern_into(@attr_cache, slice)
        end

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

      @@decode_scratch_mutex = Mutex.new
      @@decode_scratch_pool = Array(TraceDecodeScratch).new(TraceDecodeScratch::MAX_POOLED_SCRATCHES)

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

      def decode_traces(bytes : Bytes, tenant_id : String = "default") : Array(OtelSpan)
        return [] of OtelSpan if bytes.empty?
        est = Math.max(16, bytes.size // 128)
        spans = Array(OtelSpan).new(est)

        with_decode_scratch do |scratch|
          cur = ProtoCursor.new(bytes)
          while cur.remaining?
            tag = cur.read_varint
            fn = (tag >> 3).to_i32
            wt = (tag & 0x07_u64).to_i32
            if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
              decode_resource_spans_fast(cur.read_slice, spans, tenant_id, scratch)
            else
              cur.skip(wt)
            end
          end
        end
        spans
      end

      def decode_traces_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelSpan)
        str = payload.is_a?(String) ? payload : String.new(payload)
        spans = [] of OtelSpan
        return spans if str.blank?

        root = JSON.parse(str)
        resource_spans = root["resourceSpans"]?.try(&.as_a?)
        return spans unless resource_spans

        resource_spans.each do |rs|
          service_name, res_attrs_json = extract_resource_json(rs["resource"]?)
          rs_schema_url = rs["schemaUrl"]?.try(&.as_s?) || ""
          scope_spans = rs["scopeSpans"]?.try(&.as_a?)
          next unless scope_spans

          scope_spans.each do |ss|
            scope_name, scope_ver, scope_attrs_json = extract_scope_json(ss["scope"]?)
            ss_schema_url = ss["schemaUrl"]?.try(&.as_s?) || rs_schema_url
            span_list = ss["spans"]?.try(&.as_a?)
            next unless span_list

            span_list.each do |sp|
              start_ns = parse_json_i64(sp["startTimeUnixNano"]?)
              end_ns = parse_json_i64(sp["endTimeUnixNano"]?)
              trace_id = sp["traceId"]?.try(&.as_s?) || ""
              span_id = sp["spanId"]?.try(&.as_s?) || ""
              parent_span_id = sp["parentSpanId"]?.try(&.as_s?) || ""
              trace_state = sp["traceState"]?.try(&.as_s?) || ""
              name = sp["name"]?.try(&.as_s?) || ""
              kind = parse_span_kind_json(sp["kind"]?)
              status_code = parse_status_code_json(sp["status"]?)
              status_msg = sp["status"]?.try { |s| s["message"]?.try(&.as_s?) } || ""
              flags = parse_json_u32(sp["flags"]?)
              dropped_attrs = parse_json_u32(sp["droppedAttributesCount"]?)
              dropped_events = parse_json_u32(sp["droppedEventsCount"]?)
              dropped_links = parse_json_u32(sp["droppedLinksCount"]?)
              attrs = parse_attributes_json(sp["attributes"]?)
              events = parse_span_events_json(sp["events"]?)
              links = parse_span_links_json(sp["links"]?)

              spans << OtelSpan.new(
                start_time_unix_nano: start_ns,
                end_time_unix_nano: end_ns,
                service_name: service_name,
                trace_id: trace_id,
                span_id: span_id,
                parent_span_id: parent_span_id,
                name: name,
                status_code: status_code,
                attributes_json: attrs,
                status_message: status_msg,
                trace_state: trace_state,
                flags: flags,
                kind: kind,
                events: events,
                links: links,
                schema_url: ss_schema_url,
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
          end
        end

        spans
      end

      # ------------------------------------------------------------------
      # Shared Protobuf Helpers (also usable by ProfilesCodec)
      # ------------------------------------------------------------------

      def decode_resource(bytes : Bytes) : {String, String}
        service_name = ""
        attrs = {} of String => JSON::Any
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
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

      def decode_any_value(bytes : Bytes) : JSON::Any
        _kind, val = decode_any_value_typed(bytes)
        val
      end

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
              if afn == 1 && awt == Querious::Flight::Protobuf::WIRE_LEN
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
              if kfn == 1 && kwt == Querious::Flight::Protobuf::WIRE_LEN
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

      def encode_key_value(key : String, val : JSON::Any) : Bytes
        w = WireWriter.new
        w.write_string_field(1, key)
        w.write_message_field(2, encode_any_value(val))
        w.to_slice
      end

      def encode_any_value(val : JSON::Any) : Bytes
        w = WireWriter.new
        raw = val.raw
        case raw
        when String
          w.write_string_field_always(1, raw)
        when Bool
          w.write_bool_field(2, raw, emit_false: true)
        when Int64
          w.write_varint_field_always(3, raw)
        when Float64
          w.write_double_field(4, raw, emit_zero: true)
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

      def serialize_attributes(attrs : Hash(String, JSON::Any)) : String
        return "{}" if attrs.empty?
        attrs.to_json
      end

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

      def hex_to_bytes(hex : String) : Bytes
        return Bytes.empty if hex.empty?
        if hex.bytesize.even? && hex.each_byte.all? { |b| hex_digit?(b) }
          hex.hexbytes
        else
          hex.to_slice
        end
      end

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

      def extract_scope_json(scope : JSON::Any?) : {String, String, String}
        return {"", "", "{}"} unless scope
        name = scope["name"]?.try(&.as_s?) || ""
        ver = scope["version"]?.try(&.as_s?) || ""
        attrs = parse_attributes_json(scope["attributes"]?)
        {name, ver, attrs}
      end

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

      def parse_any_value_json(node : JSON::Any?) : JSON::Any
        _kind, val = parse_any_value_typed_json(node)
        val
      end

      def parse_json_i64(node : JSON::Any?) : Int64
        return 0_i64 unless node
        case raw = node.raw
        when Int64   then raw
        when Float64 then raw.to_i64
        when String  then raw.to_i64? || 0_i64
        else              0_i64
        end
      end

      def parse_json_u64(node : JSON::Any?) : UInt64
        return 0_u64 unless node
        case raw = node.raw
        when Int64   then raw >= 0 ? raw.to_u64 : 0_u64
        when Float64 then raw >= 0 ? raw.to_u64 : 0_u64
        when String  then raw.to_u64? || 0_u64
        else              0_u64
        end
      end

      def parse_json_u32(node : JSON::Any?) : UInt32
        return 0_u32 unless node
        case raw = node.raw
        when Int64   then raw >= 0 ? raw.to_u32! : 0_u32
        when Float64 then raw >= 0 ? raw.to_u32 : 0_u32
        when String  then raw.to_u32? || 0_u32
        else              0_u32
        end
      end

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

      private def encode_resource(service_name : String, resource_attrs_json : String = "{}") : Bytes
        w = WireWriter.new
        has_svc = false
        unless resource_attrs_json.empty? || resource_attrs_json == "{}"
          begin
            if h = JSON.parse(resource_attrs_json).as_h?
              h.each do |k, v|
                has_svc = true if k == "service.name"
                w.write_message_field(1, encode_key_value(k, v))
              end
            end
          rescue JSON::ParseException
          end
        end
        if !has_svc && !service_name.empty?
          w.write_message_field(1, encode_kv_string("service.name", service_name))
        end
        w.to_slice
      end

      private def encode_scope(name : String, version : String, attrs_json : String = "{}") : Bytes
        w = WireWriter.new
        w.write_string_field(1, name)
        w.write_string_field(2, version)
        encode_attributes_json_fields(w, 3, attrs_json)
        w.to_slice
      end

      private def encode_kv_string(key : String, val : String) : Bytes
        w = WireWriter.new
        w.write_string_field(1, key)
        av = WireWriter.new
        av.write_string_field_always(1, val)
        w.write_message_field(2, av.to_slice)
        w.to_slice
      end

      private def encode_attributes_json_fields(writer : WireWriter, field_num : Int32, attributes_json : String) : Nil
        return if attributes_json.empty? || attributes_json == "{}"
        parsed = JSON.parse(attributes_json)
        if obj = parsed.as_h?
          obj.each do |k, v|
            writer.write_message_field(field_num, encode_key_value(k, v))
          end
        end
      rescue JSON::ParseException
      end

      private def hex_digit?(b : UInt8) : Bool
        (b >= '0'.ord && b <= '9'.ord) ||
          (b >= 'a'.ord && b <= 'f'.ord) ||
          (b >= 'A'.ord && b <= 'F'.ord)
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Logs
      # ------------------------------------------------------------------

      private def encode_resource_logs(service_name : String, records : Array(OtelLogRecord)) : Bytes
        w = WireWriter.new
        first = records[0]
        res_bytes = encode_resource(service_name, first.resource_attributes_json)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        sw = WireWriter.new
        scope_bytes = encode_scope(first.scope_name, first.scope_version)
        sw.write_message_field(1, scope_bytes) unless scope_bytes.empty?
        records.each do |rec|
          sw.write_message_field(2, encode_log_record(rec))
        end
        sw.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.write_message_field(2, sw.to_slice)
        w.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.to_slice
      end

      private def encode_log_record(rec : OtelLogRecord) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(1, rec.time_unix_nano)
        w.write_varint_field(2, rec.severity_number)
        w.write_string_field(3, rec.severity_text)
        if rec.body_type != "empty" && (!rec.body.empty? || !rec.body_json.empty?)
          if !rec.body_json.empty? && rec.body_type != "string"
            begin
              w.write_message_field(5, encode_any_value(JSON.parse(rec.body_json)))
            rescue JSON::ParseException
              bw = WireWriter.new
              bw.write_string_field_always(1, rec.body)
              w.write_message_field(5, bw.to_slice)
            end
          else
            bw = WireWriter.new
            bw.write_string_field_always(1, rec.body)
            w.write_message_field(5, bw.to_slice)
          end
        end
        encode_attributes_json_fields(w, 6, rec.attributes_json)
        w.write_varint_field(7, rec.dropped_attributes_count) if rec.dropped_attributes_count > 0
        w.write_fixed32_field(8, rec.trace_flags) if rec.trace_flags > 0
        w.write_bytes_field(9, hex_to_bytes(rec.trace_id)) unless rec.trace_id.empty?
        w.write_bytes_field(10, hex_to_bytes(rec.span_id)) unless rec.span_id.empty?
        w.write_fixed64_field(11, rec.observed_time_unix_nano) if rec.observed_time_unix_nano != 0
        w.write_string_field(12, rec.event_name) unless rec.event_name.empty?
        w.to_slice
      end

      private def extract_any_value_string_fast(val_slice : Bytes) : String
        return "" if val_slice.empty?
        vc = ProtoCursor.new(val_slice)
        while vc.remaining?
          tag = vc.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            return vc.read_string
          else
            return any_to_string(decode_any_value(val_slice))
          end
        end
        ""
      end

      private def decode_resource_fast(bytes : Bytes, scratch : TraceDecodeScratch) : {String, String}
        service_name = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            kv_slice = cur.read_slice
            key_slice = Bytes.empty
            val_slice = Bytes.empty
            has_val = false
            kvc = ProtoCursor.new(kv_slice)
            while kvc.remaining?
              ktag = kvc.read_varint
              kfn = (ktag >> 3).to_i32
              kwt = (ktag & 0x07_u64).to_i32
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

      private def decode_scope_fast(bytes : Bytes, scratch : TraceDecodeScratch) : {String, String, String}
        name = ""
        version = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

          sc = ProtoCursor.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
          case fn
          when 1 then time_ns = cur.read_fixed64.to_i64!
          when 2 then sev_num = cur.read_int32
          when 3 then sev_text = scratch.intern_name(cur.read_slice)
          when 5
            body_slice = cur.read_slice
            fast_string = false
            unless body_slice.empty?
              bc = ProtoCursor.new(body_slice)
              btag = bc.read_varint
              bfn = (btag >> 3).to_i32
              bwt = (btag & 0x07_u64).to_i32
              if bfn == 1 && bwt == Querious::Flight::Protobuf::WIRE_LEN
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

      private def decode_resource_logs(bytes : Bytes, out_records : Array(OtelLogRecord), tenant_id : String) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rl_schema_url = ""
        scope_logs_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then service_name, res_attrs_json = decode_resource(r.read_bytes)
          when 2 then scope_logs_blobs << r.read_bytes
          when 3 then rl_schema_url = r.read_string
          else        r.skip(wt)
          end
        end

        scope_logs_blobs.each do |blob|
          scope_name = ""
          scope_ver = ""
          sl_schema_url = rl_schema_url
          log_blobs = [] of Bytes
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            case sfn
            when 1 then scope_name, scope_ver, _ = decode_scope(sr.read_bytes)
            when 2 then log_blobs << sr.read_bytes
            when 3 then sl_schema_url = sr.read_string
            else        sr.skip(swt)
            end
          end

          log_blobs.each do |lb|
            out_records << decode_log_record(lb, service_name, res_attrs_json, scope_name, scope_ver, sl_schema_url, tenant_id)
          end
        end
      end

      private def decode_log_record(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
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
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then time_ns = r.read_fixed64.to_i64!
          when 2 then sev_num = r.read_int32
          when 3 then sev_text = r.read_string
          when 5
            body_type, any_val = decode_any_value_typed(r.read_bytes)
            body = any_to_string(any_val)
            body_json = any_val.to_json
          when 6
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when  7 then dropped_attrs = r.read_uint32
          when  8 then trace_flags = r.read_fixed32
          when  9 then trace_id = r.read_bytes.hexstring
          when 10 then span_id = r.read_bytes.hexstring
          when 11 then observed_ns = r.read_fixed64.to_i64!
          when 12 then event_name = r.read_string
          else         r.skip(wt)
          end
        end

        OtelLogRecord.new(
          time_unix_nano: time_ns != 0_i64 ? time_ns : observed_ns,
          severity_number: sev_num,
          severity_text: sev_text,
          service_name: service_name,
          body: body,
          trace_id: trace_id,
          span_id: span_id,
          attributes_json: serialize_attributes(attrs),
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

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Metrics
      # ------------------------------------------------------------------

      private def encode_resource_metrics(service_name : String, points : Array(OtelMetricPoint)) : Bytes
        w = WireWriter.new
        first = points[0]
        res_bytes = encode_resource(service_name, first.resource_attributes_json)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        metric_groups = {} of {String, String, String} => Array(OtelMetricPoint)
        points.each do |pt|
          key = {pt.name, pt.metric_type.downcase, pt.unit}
          list = metric_groups[key]?
          if list
            list << pt
          else
            metric_groups[key] = [pt]
          end
        end

        sw = WireWriter.new
        scope_bytes = encode_scope(first.scope_name, first.scope_version)
        sw.write_message_field(1, scope_bytes) unless scope_bytes.empty?
        metric_groups.each do |(name, mtype, unit), mpoints|
          sw.write_message_field(2, encode_metric(name, mtype, unit, mpoints))
        end
        sw.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.write_message_field(2, sw.to_slice)
        w.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.to_slice
      end

      private def encode_metric(name : String, metric_type : String, unit : String, points : Array(OtelMetricPoint)) : Bytes
        first = points[0]
        w = WireWriter.new
        w.write_string_field(1, name)
        w.write_string_field(2, first.description) unless first.description.empty?
        w.write_string_field(3, unit)

        case metric_type
        when "sum", "counter"
          dw = WireWriter.new
          points.each { |pt| dw.write_message_field(1, encode_number_data_point(pt)) }
          temp = first.aggregation_temporality > 0 ? first.aggregation_temporality : AGGREGATION_TEMPORALITY_CUMULATIVE
          dw.write_varint_field(2, temp)
          dw.write_bool_field(3, first.is_monotonic? || metric_type == "counter")
          w.write_message_field(7, dw.to_slice)
        when "histogram"
          dw = WireWriter.new
          points.each { |pt| dw.write_message_field(1, encode_histogram_data_point(pt)) }
          temp = first.aggregation_temporality > 0 ? first.aggregation_temporality : AGGREGATION_TEMPORALITY_CUMULATIVE
          dw.write_varint_field(2, temp)
          w.write_message_field(9, dw.to_slice)
        when "exponential_histogram"
          dw = WireWriter.new
          points.each { |pt| dw.write_message_field(1, encode_exp_histogram_data_point(pt)) }
          temp = first.aggregation_temporality > 0 ? first.aggregation_temporality : AGGREGATION_TEMPORALITY_CUMULATIVE
          dw.write_varint_field(2, temp)
          w.write_message_field(10, dw.to_slice)
        when "summary"
          dw = WireWriter.new
          points.each { |pt| dw.write_message_field(1, encode_summary_data_point(pt)) }
          w.write_message_field(11, dw.to_slice)
        else
          dw = WireWriter.new
          points.each { |pt| dw.write_message_field(1, encode_number_data_point(pt)) }
          w.write_message_field(5, dw.to_slice)
        end

        encode_attributes_json_fields(w, 12, first.metadata_json)
        w.to_slice
      end

      private def encode_exemplar(ex : OtelExemplar) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(2, ex.time_unix_nano)
        w.write_double_field(3, ex.value, emit_zero: true)
        w.write_bytes_field(4, hex_to_bytes(ex.span_id)) unless ex.span_id.empty?
        w.write_bytes_field(5, hex_to_bytes(ex.trace_id)) unless ex.trace_id.empty?
        encode_attributes_json_fields(w, 7, ex.filtered_attributes_json)
        w.to_slice
      end

      private def encode_number_data_point(pt : OtelMetricPoint) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(2, pt.start_time_unix_nano) if pt.start_time_unix_nano != 0
        w.write_fixed64_field(3, pt.time_unix_nano)
        w.write_double_field(4, pt.value, emit_zero: true)
        pt.exemplars.each { |ex| w.write_message_field(5, encode_exemplar(ex)) }
        encode_attributes_json_fields(w, 7, pt.attributes_json)
        w.write_varint_field(8, pt.flags) if pt.flags > 0
        w.to_slice
      end

      private def encode_histogram_data_point(pt : OtelMetricPoint) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(2, pt.start_time_unix_nano) if pt.start_time_unix_nano != 0
        w.write_fixed64_field(3, pt.time_unix_nano)
        w.write_fixed64_field(4, pt.count || 0_u64, emit_zero: true)
        if s = pt.sum
          w.write_double_field(5, s, emit_zero: true)
        end
        w.write_packed_fixed64_field(6, pt.bucket_counts)
        w.write_packed_double_field(7, pt.explicit_bounds)
        pt.exemplars.each { |ex| w.write_message_field(8, encode_exemplar(ex)) }
        encode_attributes_json_fields(w, 9, pt.attributes_json)
        w.write_varint_field(10, pt.flags) if pt.flags > 0
        if mn = pt.min
          w.write_double_field(11, mn, emit_zero: true)
        end
        if mx = pt.max
          w.write_double_field(12, mx, emit_zero: true)
        end
        w.to_slice
      end

      private def encode_exp_histogram_buckets(offset : Int32, counts : Array(UInt64)) : Bytes
        w = WireWriter.new
        w.write_sint32_field(1, offset)
        w.write_packed_uint64_field(2, counts)
        w.to_slice
      end

      private def encode_exp_histogram_data_point(pt : OtelMetricPoint) : Bytes
        w = WireWriter.new
        encode_attributes_json_fields(w, 1, pt.attributes_json)
        w.write_fixed64_field(2, pt.start_time_unix_nano) if pt.start_time_unix_nano != 0
        w.write_fixed64_field(3, pt.time_unix_nano)
        w.write_fixed64_field(4, pt.count || 0_u64, emit_zero: true)
        if s = pt.sum
          w.write_double_field(5, s, emit_zero: true)
        end
        if sc = pt.scale
          w.write_sint32_field(6, sc, emit_zero: true)
        end
        w.write_fixed64_field(7, pt.zero_count || 0_u64) if pt.zero_count
        if !pt.positive_bucket_counts.empty? || pt.positive_offset
          w.write_message_field(8, encode_exp_histogram_buckets(pt.positive_offset || 0, pt.positive_bucket_counts))
        end
        if !pt.negative_bucket_counts.empty? || pt.negative_offset
          w.write_message_field(9, encode_exp_histogram_buckets(pt.negative_offset || 0, pt.negative_bucket_counts))
        end
        w.write_varint_field(10, pt.flags) if pt.flags > 0
        pt.exemplars.each { |ex| w.write_message_field(11, encode_exemplar(ex)) }
        if mn = pt.min
          w.write_double_field(12, mn, emit_zero: true)
        end
        if mx = pt.max
          w.write_double_field(13, mx, emit_zero: true)
        end
        if zt = pt.zero_threshold
          w.write_double_field(14, zt, emit_zero: true)
        end
        w.to_slice
      end

      private def encode_summary_data_point(pt : OtelMetricPoint) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(2, pt.start_time_unix_nano) if pt.start_time_unix_nano != 0
        w.write_fixed64_field(3, pt.time_unix_nano)
        w.write_fixed64_field(4, pt.count || 0_u64, emit_zero: true)
        if s = pt.sum
          w.write_double_field(5, s, emit_zero: true)
        end
        pt.quantile_values.each do |qv|
          qw = WireWriter.new
          qw.write_double_field(1, qv.quantile, emit_zero: true)
          qw.write_double_field(2, qv.value, emit_zero: true)
          w.write_message_field(6, qw.to_slice)
        end
        encode_attributes_json_fields(w, 7, pt.attributes_json)
        w.write_varint_field(8, pt.flags) if pt.flags > 0
        w.to_slice
      end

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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

          sc = ProtoCursor.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

      private def decode_exemplar_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelExemplar
        time_ns = 0_i64
        val = 0.0
        span_id = ""
        trace_id = ""
        attr_io = scratch.sub_attr_io
        attr_count = 0

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

          dc = ProtoCursor.new(blob)
          while dc.remaining?
            dtag = dc.read_varint
            dfn = (dtag >> 3).to_i32
            dwt = (dtag & 0x07_u64).to_i32
            case dfn
            when 2 then start_ns = dc.read_fixed64.to_i64!
            when 3 then time_ns = dc.read_fixed64.to_i64!
            when 4 then count = dc.read_fixed64
            when 5 then sum_val = dc.read_double
            when 6
              if dwt == Querious::Flight::Protobuf::WIRE_LEN
                dc.read_packed_fixed64s(bucket_counts)
              else
                bucket_counts << dc.read_fixed64
              end
            when 7
              if dwt == Querious::Flight::Protobuf::WIRE_LEN
                dc.read_packed_doubles(explicit_bounds)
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

      private def decode_exp_histogram_buckets_fast(bytes : Bytes) : {Int32, Array(UInt64)}
        offset = 0
        counts = [] of UInt64
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
          case fn
          when 1 then offset = cur.read_sint32
          when 2
            if wt == Querious::Flight::Protobuf::WIRE_LEN
              cur.read_packed_uint64s(counts)
            else
              counts << cur.read_varint
            end
          else
            cur.skip(wt)
          end
        end
        {offset, counts}
      end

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
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

          dc = ProtoCursor.new(blob)
          while dc.remaining?
            dtag = dc.read_varint
            dfn = (dtag >> 3).to_i32
            dwt = (dtag & 0x07_u64).to_i32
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
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            start_ns = 0_i64
            time_ns = 0_i64
            count = 0_u64
            sum_val : Float64? = nil
            flags = 0_u32
            quantiles = [] of OtelSummaryQuantile
            attr_count = 0

            dc = ProtoCursor.new(cur.read_slice)
            while dc.remaining?
              dtag = dc.read_varint
              dfn = (dtag >> 3).to_i32
              dwt = (dtag & 0x07_u64).to_i32
              case dfn
              when 2 then start_ns = dc.read_fixed64.to_i64!
              when 3 then time_ns = dc.read_fixed64.to_i64!
              when 4 then count = dc.read_fixed64
              when 5 then sum_val = dc.read_double
              when 6
                q = 0.0
                v = 0.0
                qc = ProtoCursor.new(dc.read_slice)
                while qc.remaining?
                  qtag = qc.read_varint
                  qfn = (qtag >> 3).to_i32
                  qwt = (qtag & 0x07_u64).to_i32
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

      private def decode_resource_metrics(bytes : Bytes, out_points : Array(OtelMetricPoint), tenant_id : String) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rm_schema_url = ""
        scope_metrics_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then service_name, res_attrs_json = decode_resource(r.read_bytes)
          when 2 then scope_metrics_blobs << r.read_bytes
          when 3 then rm_schema_url = r.read_string
          else        r.skip(wt)
          end
        end

        res_id = SeriesIdentity.compute_resource_id(res_attrs_json)

        scope_metrics_blobs.each do |blob|
          scope_name = ""
          scope_ver = ""
          sm_schema_url = rm_schema_url
          metric_blobs = [] of Bytes
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            case sfn
            when 1 then scope_name, scope_ver, _ = decode_scope(sr.read_bytes)
            when 2 then metric_blobs << sr.read_bytes
            when 3 then sm_schema_url = sr.read_string
            else        sr.skip(swt)
            end
          end

          metric_blobs.each do |mb|
            decode_metric(mb, service_name, res_attrs_json, res_id, scope_name, scope_ver, sm_schema_url, tenant_id, out_points)
          end
        end
      end

      private def decode_metric(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        name = ""
        desc = ""
        unit = ""
        meta = {} of String => JSON::Any
        gauge_blob : Bytes? = nil
        sum_blob : Bytes? = nil
        hist_blob : Bytes? = nil
        exp_hist_blob : Bytes? = nil
        summary_blob : Bytes? = nil

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when  1 then name = r.read_string
          when  2 then desc = r.read_string
          when  3 then unit = r.read_string
          when  5 then gauge_blob = r.read_bytes
          when  7 then sum_blob = r.read_bytes
          when  9 then hist_blob = r.read_bytes
          when 10 then exp_hist_blob = r.read_bytes
          when 11 then summary_blob = r.read_bytes
          when 12
            k, v = decode_key_value(r.read_bytes)
            meta[k] = v unless k.empty?
          else
            r.skip(wt)
          end
        end

        meta_json = serialize_attributes(meta)

        if gb = gauge_blob
          decode_data_point_container(gb, service_name, name, "gauge", unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points)
        elsif sb = sum_blob
          decode_data_point_container(sb, service_name, name, "sum", unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points)
        elsif hb = hist_blob
          decode_histogram_container(hb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points)
        elsif ehb = exp_hist_blob
          decode_exp_histogram_container(ehb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points)
        elsif sumb = summary_blob
          decode_summary_container(sumb, service_name, name, unit, desc, meta_json, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id, out_points)
        end
      end

      private def decode_exemplar(bytes : Bytes) : OtelExemplar
        time_ns = 0_i64
        val = 0.0
        span_id = ""
        trace_id = ""
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 2 then time_ns = r.read_fixed64.to_i64!
          when 3 then val = r.read_double
          when 4 then span_id = r.read_bytes.hexstring
          when 5 then trace_id = r.read_bytes.hexstring
          when 6 then val = r.read_sfixed64.to_f64
          when 7
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          else
            r.skip(wt)
          end
        end

        OtelExemplar.new(
          time_unix_nano: time_ns,
          value: val,
          trace_id: trace_id,
          span_id: span_id,
          filtered_attributes_json: serialize_attributes(attrs),
        )
      end

      private def decode_data_point_container(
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
      ) : Nil
        dp_blobs = [] of Bytes
        temporality = 0
        is_monotonic = false

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then dp_blobs << r.read_bytes
          when 2 then temporality = r.read_int32
          when 3 then is_monotonic = r.read_bool
          else        r.skip(wt)
          end
        end

        dp_blobs.each do |blob|
          out_points << decode_number_data_point(
            blob, service_name, name, metric_type, unit, desc, meta_json,
            temporality, is_monotonic, res_attrs_json, res_id, scope_name, scope_ver, schema_url, tenant_id
          )
        end
      end

      private def decode_number_data_point(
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
      ) : OtelMetricPoint
        start_ns = 0_i64
        time_ns = 0_i64
        value = 0.0
        flags = 0_u32
        attrs = {} of String => JSON::Any
        exemplars = [] of OtelExemplar

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 2 then start_ns = r.read_fixed64.to_i64!
          when 3 then time_ns = r.read_fixed64.to_i64!
          when 4 then value = r.read_double
          when 5 then exemplars << decode_exemplar(r.read_bytes)
          when 6 then value = r.read_sfixed64.to_f64
          when 7
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 8 then flags = r.read_uint32
          else        r.skip(wt)
          end
        end

        OtelMetricPoint.new(
          time_unix_nano: time_ns,
          service_name: service_name,
          name: name,
          metric_type: metric_type,
          value: value,
          unit: unit,
          attributes_json: serialize_attributes(attrs),
          start_time_unix_nano: start_ns,
          aggregation_temporality: temporality,
          is_monotonic: is_monotonic,
          flags: flags,
          description: desc,
          metadata_json: meta_json,
          exemplars: exemplars,
          resource_attributes_json: res_attrs_json,
          resource_id: res_id,
          scope_name: scope_name,
          scope_version: scope_ver,
          schema_url: schema_url,
          tenant_id: tenant_id,
        )
      end

      private def decode_histogram_container(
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
      ) : Nil
        dp_blobs = [] of Bytes
        temporality = 0
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then dp_blobs << r.read_bytes
          when 2 then temporality = r.read_int32
          else        r.skip(wt)
          end
        end

        dp_blobs.each do |blob|
          start_ns = 0_i64
          time_ns = 0_i64
          count = 0_u64
          sum_val : Float64? = nil
          min_val : Float64? = nil
          max_val : Float64? = nil
          flags = 0_u32
          bucket_counts = [] of UInt64
          explicit_bounds = [] of Float64
          exemplars = [] of OtelExemplar
          attrs = {} of String => JSON::Any

          dr = WireReader.new(blob)
          dr.each_field do |dfn, dwt|
            case dfn
            when 2 then start_ns = dr.read_fixed64.to_i64!
            when 3 then time_ns = dr.read_fixed64.to_i64!
            when 4 then count = dr.read_fixed64
            when 5 then sum_val = dr.read_double
            when 6
              if dwt == Querious::Flight::Protobuf::WIRE_LEN
                dr.read_packed_fixed64s(bucket_counts)
              else
                bucket_counts << dr.read_fixed64
              end
            when 7
              if dwt == Querious::Flight::Protobuf::WIRE_LEN
                dr.read_packed_doubles(explicit_bounds)
              else
                explicit_bounds << dr.read_double
              end
            when 8 then exemplars << decode_exemplar(dr.read_bytes)
            when 9
              k, v = decode_key_value(dr.read_bytes)
              attrs[k] = v unless k.empty?
            when 10 then flags = dr.read_uint32
            when 11 then min_val = dr.read_double
            when 12 then max_val = dr.read_double
            else         dr.skip(dwt)
            end
          end

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: serialize_attributes(attrs),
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
            exemplars: exemplars,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_exp_histogram_buckets(bytes : Bytes) : {Int32, Array(UInt64)}
        offset = 0
        counts = [] of UInt64
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then offset = r.read_sint32 # ZigZag sint32!
          when 2
            if wt == Querious::Flight::Protobuf::WIRE_LEN
              r.read_packed_uint64s(counts)
            else
              counts << r.read_varint
            end
          else
            r.skip(wt)
          end
        end
        {offset, counts}
      end

      private def decode_exp_histogram_container(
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
      ) : Nil
        dp_blobs = [] of Bytes
        temporality = 0
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then dp_blobs << r.read_bytes
          when 2 then temporality = r.read_int32
          else        r.skip(wt)
          end
        end

        dp_blobs.each do |blob|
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
          exemplars = [] of OtelExemplar
          attrs = {} of String => JSON::Any

          dr = WireReader.new(blob)
          dr.each_field do |dfn, dwt|
            case dfn
            when 1
              k, v = decode_key_value(dr.read_bytes)
              attrs[k] = v unless k.empty?
            when  2 then start_ns = dr.read_fixed64.to_i64!
            when  3 then time_ns = dr.read_fixed64.to_i64!
            when  4 then count = dr.read_fixed64
            when  5 then sum_val = dr.read_double
            when  6 then scale = dr.read_sint32 # ZigZag sint32!
            when  7 then zero_count = dr.read_fixed64
            when  8 then pos_offset, pos_counts = decode_exp_histogram_buckets(dr.read_bytes)
            when  9 then neg_offset, neg_counts = decode_exp_histogram_buckets(dr.read_bytes)
            when 10 then flags = dr.read_uint32
            when 11 then exemplars << decode_exemplar(dr.read_bytes)
            when 12 then min_val = dr.read_double
            when 13 then max_val = dr.read_double
            when 14 then zero_threshold = dr.read_double
            else         dr.skip(dwt)
            end
          end

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "exponential_histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: serialize_attributes(attrs),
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
            exemplars: exemplars,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_summary_container(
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
      ) : Nil
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            start_ns = 0_i64
            time_ns = 0_i64
            count = 0_u64
            sum_val : Float64? = nil
            flags = 0_u32
            quantiles = [] of OtelSummaryQuantile
            attrs = {} of String => JSON::Any

            dr = WireReader.new(r.read_bytes)
            dr.each_field do |dfn, dwt|
              case dfn
              when 2 then start_ns = dr.read_fixed64.to_i64!
              when 3 then time_ns = dr.read_fixed64.to_i64!
              when 4 then count = dr.read_fixed64
              when 5 then sum_val = dr.read_double
              when 6
                q = 0.0
                v = 0.0
                qr = WireReader.new(dr.read_bytes)
                qr.each_field do |qfn, qwt|
                  case qfn
                  when 1 then q = qr.read_double
                  when 2 then v = qr.read_double
                  else        qr.skip(qwt)
                  end
                end
                quantiles << OtelSummaryQuantile.new(q, v)
              when 7
                k, v = decode_key_value(dr.read_bytes)
                attrs[k] = v unless k.empty?
              when 8 then flags = dr.read_uint32
              else        dr.skip(dwt)
              end
            end

            out_points << OtelMetricPoint.new(
              time_unix_nano: time_ns,
              service_name: service_name,
              name: name,
              metric_type: "summary",
              value: sum_val || count.to_f64,
              unit: unit,
              attributes_json: serialize_attributes(attrs),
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
            r.skip(wt)
          end
        end
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Traces
      # ------------------------------------------------------------------

      private def encode_traces_into(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      private def encode_resource_spans_range(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      private def encode_resource_spans_indices(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      private def encode_resource_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      private def encode_scope_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      @[AlwaysInline]
      private def encode_span_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      @[AlwaysInline]
      private def write_hex_bytes_field(
        w : Querious::Flight::Protobuf::FastWriterRef,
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
            dst_hdr[0] = ((field_num << 3) | Querious::Flight::Protobuf::WIRE_LEN).to_u8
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
          w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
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

      @[AlwaysInline]
      private def encode_span_attributes_cached(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      @[AlwaysInline]
      private def write_kv_string_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
        field_num : Int32,
        k_ptr : Pointer(UInt8),
        k_len : Int32,
        v_ptr : Pointer(UInt8),
        v_len : Int32,
      ) : Nil
        v_vsz = Querious::Flight::Protobuf.varint_size(v_len.to_u64)
        any_len = 1 + v_vsz + v_len
        any_vsz = Querious::Flight::Protobuf.varint_size(any_len.to_u64)
        k_total = k_len > 0 ? (1 + Querious::Flight::Protobuf.varint_size(k_len.to_u64) + k_len) : 0
        kv_len = k_total + 1 + any_vsz + any_len

        w.ensure_capacity(w.len + 15 + kv_len)
        w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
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

      @[AlwaysInline]
      private def skip_json_ws(ptr : Pointer(UInt8), len : Int32, pos : Int32) : Int32
        while pos < len
          b = ptr[pos]
          break unless b == 0x20_u8 || b == 0x09_u8 || b == 0x0A_u8 || b == 0x0D_u8
          pos += 1
        end
        pos
      end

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
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      @[AlwaysInline]
      private def encode_json_kv_entry_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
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

      private def encode_json_any_value_fast(
        w : Querious::Flight::Protobuf::FastWriterRef,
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
          v_vsz = Querious::Flight::Protobuf.varint_size(v_len.to_u64)
          any_len = 1 + v_vsz + v_len
          w.ensure_capacity(w.len + 15 + any_len)
          w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
          w.write_varint(any_len.to_u64)
          w.write_byte(0x0A_u8) # field 1 (string_value), WIRE_LEN
          w.write_varint(v_len.to_u64)
          w.write_raw_ptr(v_ptr, v_len) if v_len > 0
          {next_pos, true}
        when 't'.ord.to_u8
          if pos + 4 <= len && ptr[pos + 1] == 'r'.ord.to_u8 && ptr[pos + 2] == 'u'.ord.to_u8 && ptr[pos + 3] == 'e'.ord.to_u8
            w.ensure_capacity(w.len + 8)
            w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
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
            w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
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
            w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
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
            vsz = Querious::Flight::Protobuf.varint_size(u_val)
            w.ensure_capacity(w.len + 16)
            w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
            w.write_byte((1 + vsz).to_u8)
            w.write_byte(0x18_u8) # field 3 (int_value), WIRE_VARINT
            w.write_varint(u_val)
            {pos, true}
          else
            f = String.new(Bytes.new(ptr + start, pos - start)).to_f64?
            return {pos, false} unless f
            bits = f.unsafe_as(UInt64)
            w.ensure_capacity(w.len + 16)
            w.write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
            w.write_byte(0x09_u8)
            w.write_byte(0x21_u8) # field 4 (double_value), WIRE_FIXED64
            dst = w.reserve_tail(8)
            Intrinsics.memcpy(dst.as(Void*), pointerof(bits).as(Void*), 8_u64, false)
            w.advance(8)
            {pos, true}
          end
        end
      end

      private def encode_resource_spans(service_name : String, spans : Array(OtelSpan)) : Bytes
        w = WireWriter.new
        first = spans[0]
        res_bytes = encode_resource(service_name, first.resource_attributes_json)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        sw = WireWriter.new
        scope_bytes = encode_scope(first.scope_name, first.scope_version, first.scope_attributes_json)
        sw.write_message_field(1, scope_bytes) unless scope_bytes.empty?
        spans.each do |sp|
          sw.write_message_field(2, encode_span(sp))
        end
        sw.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.write_message_field(2, sw.to_slice)
        w.write_string_field(3, first.schema_url) unless first.schema_url.empty?
        w.to_slice
      end

      private def encode_span(sp : OtelSpan) : Bytes
        w = WireWriter.new
        w.write_bytes_field(1, hex_to_bytes(sp.trace_id)) unless sp.trace_id.empty?
        w.write_bytes_field(2, hex_to_bytes(sp.span_id)) unless sp.span_id.empty?
        w.write_string_field(3, sp.trace_state) unless sp.trace_state.empty?
        w.write_bytes_field(4, hex_to_bytes(sp.parent_span_id)) unless sp.parent_span_id.empty?
        w.write_string_field(5, sp.name)
        w.write_varint_field(6, sp.kind) if sp.kind != 0
        w.write_fixed64_field(7, sp.start_time_unix_nano)
        w.write_fixed64_field(8, sp.end_time_unix_nano)
        encode_attributes_json_fields(w, 9, sp.attributes_json)
        w.write_varint_field(10, sp.dropped_attributes_count) if sp.dropped_attributes_count > 0
        sp.events.each do |ev|
          ew = WireWriter.new
          ew.write_fixed64_field(1, ev.time_unix_nano)
          ew.write_string_field(2, ev.name)
          encode_attributes_json_fields(ew, 3, ev.attributes_json)
          ew.write_varint_field(4, ev.dropped_attributes_count) if ev.dropped_attributes_count > 0
          w.write_message_field(11, ew.to_slice)
        end
        w.write_varint_field(12, sp.dropped_events_count) if sp.dropped_events_count > 0
        sp.links.each do |lk|
          lw = WireWriter.new
          lw.write_bytes_field(1, hex_to_bytes(lk.trace_id)) unless lk.trace_id.empty?
          lw.write_bytes_field(2, hex_to_bytes(lk.span_id)) unless lk.span_id.empty?
          lw.write_string_field(3, lk.trace_state) unless lk.trace_state.empty?
          encode_attributes_json_fields(lw, 4, lk.attributes_json)
          lw.write_varint_field(5, lk.dropped_attributes_count) if lk.dropped_attributes_count > 0
          lw.write_fixed32_field(6, lk.flags) if lk.flags > 0
          w.write_message_field(13, lw.to_slice)
        end
        w.write_varint_field(14, sp.dropped_links_count) if sp.dropped_links_count > 0
        if sp.status_code != 0 || !sp.status_message.empty?
          stw = WireWriter.new
          stw.write_string_field(2, sp.status_message) unless sp.status_message.empty?
          stw.write_varint_field(3, sp.status_code) if sp.status_code != 0
          w.write_message_field(15, stw.to_slice)
        end
        w.write_fixed32_field(16, sp.flags) if sp.flags > 0
        w.to_slice
      end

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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

          sc = ProtoCursor.new(blob)
          while sc.remaining?
            tag = sc.read_varint
            sfn = (tag >> 3).to_i32
            swt = (tag & 0x07_u64).to_i32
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

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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
            st = ProtoCursor.new(cur.read_slice)
            while st.remaining?
              stag = st.read_varint
              sfn = (stag >> 3).to_i32
              swt = (stag & 0x07_u64).to_i32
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

      private def append_kv_json(bytes : Bytes, io : IO, need_comma : Bool) : Bool
        key_slice = Bytes.empty
        val_slice = Bytes.empty
        has_val = false

        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

      private def append_any_value_json(bytes : Bytes, io : IO) : Nil
        if bytes.empty?
          io.write(%("").to_slice)
          return
        end

        written = false
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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
            ac = ProtoCursor.new(cur.read_slice)
            while ac.remaining?
              atag = ac.read_varint
              afn = (atag >> 3).to_i32
              awt = (atag & 0x07_u64).to_i32
              if afn == 1 && awt == Querious::Flight::Protobuf::WIRE_LEN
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
            kc = ProtoCursor.new(cur.read_slice)
            while kc.remaining?
              ktag = kc.read_varint
              kfn = (ktag >> 3).to_i32
              kwt = (ktag & 0x07_u64).to_i32
              if kfn == 1 && kwt == Querious::Flight::Protobuf::WIRE_LEN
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

      private def decode_span_event_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelSpanEvent
        time_ns = 0_i64
        name = ""
        dropped = 0_u32
        aio = scratch.sub_attr_io
        attr_count = 0
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

      private def decode_span_link_fast(bytes : Bytes, scratch : TraceDecodeScratch) : OtelSpanLink
        trace_id = ""
        span_id = ""
        trace_state = ""
        dropped = 0_u32
        flags = 0_u32
        aio = scratch.sub_attr_io
        attr_count = 0
        cur = ProtoCursor.new(bytes)
        while cur.remaining?
          tag = cur.read_varint
          fn = (tag >> 3).to_i32
          wt = (tag & 0x07_u64).to_i32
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

      private def decode_resource_spans(bytes : Bytes, out_spans : Array(OtelSpan), tenant_id : String) : Nil
        service_name = ""
        res_attrs_json = "{}"
        rs_schema_url = ""
        scope_spans_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then service_name, res_attrs_json = decode_resource(r.read_bytes)
          when 2 then scope_spans_blobs << r.read_bytes
          when 3 then rs_schema_url = r.read_string
          else        r.skip(wt)
          end
        end

        scope_spans_blobs.each do |blob|
          scope_name = ""
          scope_ver = ""
          scope_attrs_json = "{}"
          ss_schema_url = rs_schema_url
          span_blobs = [] of Bytes
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            case sfn
            when 1 then scope_name, scope_ver, scope_attrs_json = decode_scope(sr.read_bytes)
            when 2 then span_blobs << sr.read_bytes
            when 3 then ss_schema_url = sr.read_string
            else        sr.skip(swt)
            end
          end

          span_blobs.each do |sb|
            out_spans << decode_span(sb, service_name, res_attrs_json, scope_name, scope_ver, scope_attrs_json, ss_schema_url, tenant_id)
          end
        end
      end

      private def decode_span(
        bytes : Bytes,
        service_name : String,
        res_attrs_json : String,
        scope_name : String,
        scope_ver : String,
        scope_attrs_json : String,
        schema_url : String,
        tenant_id : String,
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
        events = [] of OtelSpanEvent
        links = [] of OtelSpanLink
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then trace_id = r.read_bytes.hexstring
          when 2 then span_id = r.read_bytes.hexstring
          when 3 then trace_state = r.read_string
          when 4 then parent_span_id = r.read_bytes.hexstring
          when 5 then name = r.read_string
          when 6 then kind = r.read_int32
          when 7 then start_ns = r.read_fixed64.to_i64!
          when 8 then end_ns = r.read_fixed64.to_i64!
          when 9
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 10 then dropped_attrs = r.read_uint32
          when 11 then events << decode_span_event(r.read_bytes)
          when 12 then dropped_events = r.read_uint32
          when 13 then links << decode_span_link(r.read_bytes)
          when 14 then dropped_links = r.read_uint32
          when 15
            sr = WireReader.new(r.read_bytes)
            sr.each_field do |sfn, swt|
              case sfn
              when 2 then status_msg = sr.read_string
              when 3 then status_code = sr.read_int32
              else        sr.skip(swt)
              end
            end
          when 16 then flags = r.read_fixed32
          else         r.skip(wt)
          end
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
          attributes_json: serialize_attributes(attrs),
          status_message: status_msg,
          trace_state: trace_state,
          flags: flags,
          kind: kind,
          events: events,
          links: links,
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

      private def decode_span_event(bytes : Bytes) : OtelSpanEvent
        time_ns = 0_i64
        name = ""
        attrs = {} of String => JSON::Any
        dropped = 0_u32
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then time_ns = r.read_fixed64.to_i64!
          when 2 then name = r.read_string
          when 3
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 4 then dropped = r.read_uint32
          else        r.skip(wt)
          end
        end
        OtelSpanEvent.new(time_ns, name, serialize_attributes(attrs), dropped)
      end

      private def decode_span_link(bytes : Bytes) : OtelSpanLink
        trace_id = ""
        span_id = ""
        trace_state = ""
        attrs = {} of String => JSON::Any
        dropped = 0_u32
        flags = 0_u32
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then trace_id = r.read_bytes.hexstring
          when 2 then span_id = r.read_bytes.hexstring
          when 3 then trace_state = r.read_string
          when 4
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 5 then dropped = r.read_uint32
          when 6 then flags = r.read_fixed32
          else        r.skip(wt)
          end
        end
        OtelSpanLink.new(trace_id, span_id, trace_state, serialize_attributes(attrs), dropped, flags)
      end

      # ------------------------------------------------------------------
      # Private OTLP/JSON Helpers
      # ------------------------------------------------------------------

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

      private def parse_structured_any_value_json(node : JSON::Any?) : {String, String, String}
        kind, val = parse_any_value_typed_json(node)
        return {"empty", "", ""} if kind == "empty"
        {kind, any_to_string(val), val.to_json}
      end

      private def parse_severity_number_json(node : JSON::Any?) : Int32
        return 0 unless node
        case raw = node.raw
        when Int64  then raw.to_i32
        when String then parse_severity_enum(raw)
        else             0
        end
      end

      private def parse_severity_enum(name : String) : Int32
        return name.to_i32 if name.to_i32?
        case name.upcase
        when "SEVERITY_NUMBER_TRACE"  then 1
        when "SEVERITY_NUMBER_TRACE2" then 2
        when "SEVERITY_NUMBER_TRACE3" then 3
        when "SEVERITY_NUMBER_TRACE4" then 4
        when "SEVERITY_NUMBER_DEBUG"  then 5
        when "SEVERITY_NUMBER_DEBUG2" then 6
        when "SEVERITY_NUMBER_DEBUG3" then 7
        when "SEVERITY_NUMBER_DEBUG4" then 8
        when "SEVERITY_NUMBER_INFO"   then 9
        when "SEVERITY_NUMBER_INFO2"  then 10
        when "SEVERITY_NUMBER_INFO3"  then 11
        when "SEVERITY_NUMBER_INFO4"  then 12
        when "SEVERITY_NUMBER_WARN"   then 13
        when "SEVERITY_NUMBER_WARN2"  then 14
        when "SEVERITY_NUMBER_WARN3"  then 15
        when "SEVERITY_NUMBER_WARN4"  then 16
        when "SEVERITY_NUMBER_ERROR"  then 17
        when "SEVERITY_NUMBER_ERROR2" then 18
        when "SEVERITY_NUMBER_ERROR3" then 19
        when "SEVERITY_NUMBER_ERROR4" then 20
        when "SEVERITY_NUMBER_FATAL"  then 21
        when "SEVERITY_NUMBER_FATAL2" then 22
        when "SEVERITY_NUMBER_FATAL3" then 23
        when "SEVERITY_NUMBER_FATAL4" then 24
        else                               0
        end
      end

      private def parse_span_kind_json(node : JSON::Any?) : Int32
        return 0 unless node
        case raw = node.raw
        when Int64 then raw.to_i32
        when String
          return raw.to_i32 if raw.to_i32?
          case raw.upcase
          when "SPAN_KIND_INTERNAL" then 1
          when "SPAN_KIND_SERVER"   then 2
          when "SPAN_KIND_CLIENT"   then 3
          when "SPAN_KIND_PRODUCER" then 4
          when "SPAN_KIND_CONSUMER" then 5
          else                           0
          end
        else 0
        end
      end

      private def parse_temporality_json(node : JSON::Any?) : Int32
        return 0 unless node
        case raw = node.raw
        when Int64 then raw.to_i32
        when String
          return raw.to_i32 if raw.to_i32?
          case raw.upcase
          when "AGGREGATION_TEMPORALITY_DELTA"      then AGGREGATION_TEMPORALITY_DELTA
          when "AGGREGATION_TEMPORALITY_CUMULATIVE" then AGGREGATION_TEMPORALITY_CUMULATIVE
          else                                           AGGREGATION_TEMPORALITY_UNSPECIFIED
          end
        else 0
        end
      end

      private def parse_status_code_json(status_node : JSON::Any?) : Int32
        return 0 unless status_node
        code = status_node["code"]?
        return 0 unless code
        case raw = code.raw
        when Int64 then raw.to_i32
        when String
          return raw.to_i32 if raw.to_i32?
          case raw.upcase
          when "STATUS_CODE_OK"    then 1
          when "STATUS_CODE_ERROR" then 2
          else                          0
          end
        else 0
        end
      end

      private def parse_span_events_json(node : JSON::Any?) : Array(OtelSpanEvent)
        arr = node.try(&.as_a?)
        return [] of OtelSpanEvent unless arr
        arr.map do |ev|
          OtelSpanEvent.new(
            time_unix_nano: parse_json_i64(ev["timeUnixNano"]?),
            name: ev["name"]?.try(&.as_s?) || "",
            attributes_json: parse_attributes_json(ev["attributes"]?),
            dropped_attributes_count: parse_json_u32(ev["droppedAttributesCount"]?),
          )
        end
      end

      private def parse_span_links_json(node : JSON::Any?) : Array(OtelSpanLink)
        arr = node.try(&.as_a?)
        return [] of OtelSpanLink unless arr
        arr.map do |lk|
          OtelSpanLink.new(
            trace_id: lk["traceId"]?.try(&.as_s?) || "",
            span_id: lk["spanId"]?.try(&.as_s?) || "",
            trace_state: lk["traceState"]?.try(&.as_s?) || "",
            attributes_json: parse_attributes_json(lk["attributes"]?),
            dropped_attributes_count: parse_json_u32(lk["droppedAttributesCount"]?),
            flags: parse_json_u32(lk["flags"]?),
          )
        end
      end

      private def parse_exemplars_json(node : JSON::Any?) : Array(OtelExemplar)
        arr = node.try(&.as_a?)
        return [] of OtelExemplar unless arr
        arr.map do |ex|
          val = if ad = ex["asDouble"]?
                  parse_json_f64(ad)
                elsif ai = ex["asInt"]?
                  parse_json_i64(ai).to_f64
                else
                  0.0
                end
          OtelExemplar.new(
            time_unix_nano: parse_json_i64(ex["timeUnixNano"]?),
            value: val,
            trace_id: ex["traceId"]?.try(&.as_s?) || "",
            span_id: ex["spanId"]?.try(&.as_s?) || "",
            filtered_attributes_json: parse_attributes_json(ex["filteredAttributes"]?),
          )
        end
      end

      private def decode_number_data_points_json(
        dps_node : JSON::Any?,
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
        out_points : Array(OtelMetricPoint),
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          start_ns = parse_json_i64(dp["startTimeUnixNano"]?)
          val = if ad = dp["asDouble"]?
                  parse_json_f64(ad)
                elsif ai = dp["asInt"]?
                  parse_json_i64(ai).to_f64
                else
                  0.0
                end
          attrs = parse_attributes_json(dp["attributes"]?)
          flags = parse_json_u32(dp["flags"]?)
          exemplars = parse_exemplars_json(dp["exemplars"]?)

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: metric_type,
            value: val,
            unit: unit,
            attributes_json: attrs,
            start_time_unix_nano: start_ns,
            aggregation_temporality: temporality,
            is_monotonic: is_monotonic,
            flags: flags,
            description: desc,
            metadata_json: meta_json,
            exemplars: exemplars,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_histogram_data_points_json(
        dps_node : JSON::Any?,
        service_name : String,
        name : String,
        unit : String,
        desc : String,
        meta_json : String,
        temporality : Int32,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          start_ns = parse_json_i64(dp["startTimeUnixNano"]?)
          count = parse_json_u64(dp["count"]?)
          sum_val = dp["sum"]?.try { |s| parse_json_f64(s) }
          min_val = dp["min"]?.try { |m| parse_json_f64(m) }
          max_val = dp["max"]?.try { |m| parse_json_f64(m) }
          bcounts = (dp["bucketCounts"]?.try(&.as_a?) || [] of JSON::Any).map { |v| parse_json_u64(v) }
          ebounds = (dp["explicitBounds"]?.try(&.as_a?) || [] of JSON::Any).map { |v| parse_json_f64(v) }

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: parse_attributes_json(dp["attributes"]?),
            start_time_unix_nano: start_ns,
            aggregation_temporality: temporality,
            flags: parse_json_u32(dp["flags"]?),
            description: desc,
            metadata_json: meta_json,
            count: count,
            sum: sum_val,
            min: min_val,
            max: max_val,
            bucket_counts: bcounts,
            explicit_bounds: ebounds,
            exemplars: parse_exemplars_json(dp["exemplars"]?),
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_exp_histogram_data_points_json(
        dps_node : JSON::Any?,
        service_name : String,
        name : String,
        unit : String,
        desc : String,
        meta_json : String,
        temporality : Int32,
        res_attrs_json : String,
        res_id : String,
        scope_name : String,
        scope_ver : String,
        schema_url : String,
        tenant_id : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          start_ns = parse_json_i64(dp["startTimeUnixNano"]?)
          count = parse_json_u64(dp["count"]?)
          sum_val = dp["sum"]?.try { |s| parse_json_f64(s) }
          min_val = dp["min"]?.try { |m| parse_json_f64(m) }
          max_val = dp["max"]?.try { |m| parse_json_f64(m) }
          scale = parse_json_i64(dp["scale"]?).to_i32
          zero_count = parse_json_u64(dp["zeroCount"]?)
          zero_thr = dp["zeroThreshold"]?.try { |z| parse_json_f64(z) }

          pos = dp["positive"]?
          pos_off = pos ? parse_json_i64(pos["offset"]?).to_i32 : 0
          pos_cnts = pos ? (pos["bucketCounts"]?.try(&.as_a?) || [] of JSON::Any).map { |v| parse_json_u64(v) } : [] of UInt64

          neg = dp["negative"]?
          neg_off = neg ? parse_json_i64(neg["offset"]?).to_i32 : 0
          neg_cnts = neg ? (neg["bucketCounts"]?.try(&.as_a?) || [] of JSON::Any).map { |v| parse_json_u64(v) } : [] of UInt64

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "exponential_histogram",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: parse_attributes_json(dp["attributes"]?),
            start_time_unix_nano: start_ns,
            aggregation_temporality: temporality,
            flags: parse_json_u32(dp["flags"]?),
            description: desc,
            metadata_json: meta_json,
            count: count,
            sum: sum_val,
            min: min_val,
            max: max_val,
            scale: scale,
            zero_count: zero_count,
            zero_threshold: zero_thr,
            positive_offset: pos_off,
            positive_bucket_counts: pos_cnts,
            negative_offset: neg_off,
            negative_bucket_counts: neg_cnts,
            exemplars: parse_exemplars_json(dp["exemplars"]?),
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_summary_data_points_json(
        dps_node : JSON::Any?,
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
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          start_ns = parse_json_i64(dp["startTimeUnixNano"]?)
          count = parse_json_u64(dp["count"]?)
          sum_val = dp["sum"]?.try { |s| parse_json_f64(s) }
          qvs = (dp["quantileValues"]?.try(&.as_a?) || [] of JSON::Any).map do |qv|
            OtelSummaryQuantile.new(parse_json_f64(qv["quantile"]?), parse_json_f64(qv["value"]?))
          end

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: "summary",
            value: sum_val || count.to_f64,
            unit: unit,
            attributes_json: parse_attributes_json(dp["attributes"]?),
            start_time_unix_nano: start_ns,
            flags: parse_json_u32(dp["flags"]?),
            description: desc,
            metadata_json: meta_json,
            count: count,
            sum: sum_val,
            quantile_values: qvs,
            resource_attributes_json: res_attrs_json,
            resource_id: res_id,
            scope_name: scope_name,
            scope_version: scope_ver,
            schema_url: schema_url,
            tenant_id: tenant_id,
          )
        end
      end
    end
  end
end
