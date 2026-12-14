require "json"
require "base64"
require "querious-proto"

module Querious
  module Otel
    # Canonical OpenTelemetry log record flattened for SQL querying in `otel_logs`.
    struct OtelLogRecord
      getter time_unix_nano : Int64
      getter severity_number : Int32
      getter severity_text : String
      getter service_name : String
      getter body : String
      getter trace_id : String
      getter span_id : String
      getter attributes_json : String

      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @severity_number : Int32 = 0,
        @severity_text : String = "",
        @service_name : String = "",
        @body : String = "",
        @trace_id : String = "",
        @span_id : String = "",
        @attributes_json : String = "{}",
      )
      end
    end

    # Canonical OpenTelemetry metric data point flattened for SQL querying in `otel_metrics`.
    struct OtelMetricPoint
      getter time_unix_nano : Int64
      getter service_name : String
      getter name : String
      getter metric_type : String
      getter value : Float64
      getter unit : String
      getter attributes_json : String

      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @service_name : String = "",
        @name : String = "",
        @metric_type : String = "gauge",
        @value : Float64 = 0.0,
        @unit : String = "",
        @attributes_json : String = "{}",
      )
      end
    end

    # Canonical OpenTelemetry trace span flattened for SQL querying in `otel_traces`.
    struct OtelSpan
      getter start_time_unix_nano : Int64
      getter end_time_unix_nano : Int64
      getter duration_ns : Int64
      getter service_name : String
      getter trace_id : String
      getter span_id : String
      getter parent_span_id : String
      getter name : String
      getter status_code : Int32
      getter attributes_json : String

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
      )
        @duration_ns = duration_ns || (
          @end_time_unix_nano >= @start_time_unix_nano ? (@end_time_unix_nano - @start_time_unix_nano) : 0_i64
        )
      end
    end

    # Protobuf v3 wire writer extending `Querious::Flight::Protobuf::Writer` with
    # fixed64, sfixed64, fixed32, IEEE 754 double, bool, and explicit oneof writers
    # required by official OpenTelemetry OTLP `.proto` schemas.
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

      def write_varint_field_always(field_num : Int32, value : Int64 | UInt64 | Int32) : Nil
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_VARINT)
        write_varint(value.to_u64!)
      end

      def write_string_field_always(field_num : Int32, str : String) : Nil
        bytes = str.to_slice
        write_tag(field_num, Querious::Flight::Protobuf::WIRE_LEN)
        write_varint(bytes.size.to_u64)
        @io.write(bytes) unless bytes.empty?
      end
    end

    # Protobuf v3 wire reader extending `Querious::Flight::Protobuf::Reader` with
    # fixed64, sfixed64, fixed32, IEEE 754 double, bool, and signed integer readers.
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

      private def ensure_remaining(n : Int32) : Nil
        if @io.pos + n > @len
          raise Querious::Error.new("Unexpected EOF in Protobuf fixed field (need #{n} bytes)")
        end
      end
    end

    # Official OpenTelemetry OTLP v1 Protobuf & JSON wire codecs for:
    # - `ExportLogsServiceRequest` (`opentelemetry.proto.collector.logs.v1`)
    # - `ExportMetricsServiceRequest` (`opentelemetry.proto.collector.metrics.v1`)
    # - `ExportTraceServiceRequest` (`opentelemetry.proto.collector.trace.v1`)
    module OtlpProto
      extend self

      # AggregationTemporality enum values from `metrics.proto`
      AGGREGATION_TEMPORALITY_DELTA      = 1
      AGGREGATION_TEMPORALITY_CUMULATIVE = 2

      # ------------------------------------------------------------------
      # Logs: ExportLogsServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `OtelLogRecord`s into an official OTLP `ExportLogsServiceRequest`
      # Protobuf payload, grouped by `service_name`.
      def encode_logs(records : Array(OtelLogRecord)) : Bytes
        w = WireWriter.new
        return w.to_slice if records.empty?

        grouped = group_by_service(records, &.service_name)
        grouped.each do |service_name, svc_records|
          w.write_message_field(1, encode_resource_logs(service_name, svc_records))
        end
        w.to_slice
      end

      # Decodes an official OTLP `ExportLogsServiceRequest` Protobuf payload.
      def decode_logs(bytes : Bytes) : Array(OtelLogRecord)
        records = [] of OtelLogRecord
        return records if bytes.empty?

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            decode_resource_logs(r.read_bytes, records)
          else
            r.skip(wt)
          end
        end
        records
      end

      # Decodes an OTLP/JSON `ExportLogsServiceRequest` payload.
      def decode_logs_json(payload : String | Bytes) : Array(OtelLogRecord)
        str = payload.is_a?(String) ? payload : String.new(payload)
        records = [] of OtelLogRecord
        return records if str.blank?

        root = JSON.parse(str)
        resource_logs = root["resourceLogs"]?.try(&.as_a?)
        return records unless resource_logs

        resource_logs.each do |rl|
          service_name = extract_service_name_json(rl["resource"]?)
          scope_logs = rl["scopeLogs"]?.try(&.as_a?)
          next unless scope_logs

          scope_logs.each do |sl|
            log_records = sl["logRecords"]?.try(&.as_a?)
            next unless log_records

            log_records.each do |lr|
              time_ns = parse_json_i64(lr["timeUnixNano"]?)
              if time_ns == 0_i64
                time_ns = parse_json_i64(lr["observedTimeUnixNano"]?)
              end
              sev_num = parse_severity_number_json(lr["severityNumber"]?)
              sev_text = lr["severityText"]?.try(&.as_s?) || ""
              body = parse_any_value_string_json(lr["body"]?)
              trace_id = lr["traceId"]?.try(&.as_s?) || ""
              span_id = lr["spanId"]?.try(&.as_s?) || ""
              attrs = parse_attributes_json(lr["attributes"]?)

              records << OtelLogRecord.new(
                time_unix_nano: time_ns,
                severity_number: sev_num,
                severity_text: sev_text,
                service_name: service_name,
                body: body,
                trace_id: trace_id,
                span_id: span_id,
                attributes_json: attrs,
              )
            end
          end
        end

        records
      end

      # ------------------------------------------------------------------
      # Metrics: ExportMetricsServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `OtelMetricPoint`s into an official OTLP `ExportMetricsServiceRequest`
      # Protobuf payload (supporting `gauge` and `sum` metric types).
      def encode_metrics(points : Array(OtelMetricPoint)) : Bytes
        w = WireWriter.new
        return w.to_slice if points.empty?

        grouped = group_by_service(points, &.service_name)
        grouped.each do |service_name, svc_points|
          w.write_message_field(1, encode_resource_metrics(service_name, svc_points))
        end
        w.to_slice
      end

      # Decodes an official OTLP `ExportMetricsServiceRequest` Protobuf payload.
      def decode_metrics(bytes : Bytes) : Array(OtelMetricPoint)
        points = [] of OtelMetricPoint
        return points if bytes.empty?

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            decode_resource_metrics(r.read_bytes, points)
          else
            r.skip(wt)
          end
        end
        points
      end

      # Decodes an OTLP/JSON `ExportMetricsServiceRequest` payload.
      def decode_metrics_json(payload : String | Bytes) : Array(OtelMetricPoint)
        str = payload.is_a?(String) ? payload : String.new(payload)
        points = [] of OtelMetricPoint
        return points if str.blank?

        root = JSON.parse(str)
        resource_metrics = root["resourceMetrics"]?.try(&.as_a?)
        return points unless resource_metrics

        resource_metrics.each do |rm|
          service_name = extract_service_name_json(rm["resource"]?)
          scope_metrics = rm["scopeMetrics"]?.try(&.as_a?)
          next unless scope_metrics

          scope_metrics.each do |sm|
            metrics = sm["metrics"]?.try(&.as_a?)
            next unless metrics

            metrics.each do |m|
              name = m["name"]?.try(&.as_s?) || ""
              unit = m["unit"]?.try(&.as_s?) || ""

              if gauge = m["gauge"]?
                decode_number_data_points_json(gauge["dataPoints"]?, service_name, name, "gauge", unit, points)
              elsif sum = m["sum"]?
                decode_number_data_points_json(sum["dataPoints"]?, service_name, name, "sum", unit, points)
              elsif hist = m["histogram"]?
                decode_aggregate_data_points_json(hist["dataPoints"]?, service_name, name, "histogram", unit, points)
              elsif summary = m["summary"]?
                decode_aggregate_data_points_json(summary["dataPoints"]?, service_name, name, "summary", unit, points)
              end
            end
          end
        end

        points
      end

      # ------------------------------------------------------------------
      # Traces: ExportTraceServiceRequest (Protobuf & JSON)
      # ------------------------------------------------------------------

      # Encodes `OtelSpan`s into an official OTLP `ExportTraceServiceRequest`
      # Protobuf payload, grouped by `service_name`.
      def encode_traces(spans : Array(OtelSpan)) : Bytes
        w = WireWriter.new
        return w.to_slice if spans.empty?

        grouped = group_by_service(spans, &.service_name)
        grouped.each do |service_name, svc_spans|
          w.write_message_field(1, encode_resource_spans(service_name, svc_spans))
        end
        w.to_slice
      end

      # Decodes an official OTLP `ExportTraceServiceRequest` Protobuf payload.
      def decode_traces(bytes : Bytes) : Array(OtelSpan)
        spans = [] of OtelSpan
        return spans if bytes.empty?

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            decode_resource_spans(r.read_bytes, spans)
          else
            r.skip(wt)
          end
        end
        spans
      end

      # Decodes an OTLP/JSON `ExportTraceServiceRequest` payload.
      def decode_traces_json(payload : String | Bytes) : Array(OtelSpan)
        str = payload.is_a?(String) ? payload : String.new(payload)
        spans = [] of OtelSpan
        return spans if str.blank?

        root = JSON.parse(str)
        resource_spans = root["resourceSpans"]?.try(&.as_a?)
        return spans unless resource_spans

        resource_spans.each do |rs|
          service_name = extract_service_name_json(rs["resource"]?)
          scope_spans = rs["scopeSpans"]?.try(&.as_a?)
          next unless scope_spans

          scope_spans.each do |ss|
            span_list = ss["spans"]?.try(&.as_a?)
            next unless span_list

            span_list.each do |sp|
              start_ns = parse_json_i64(sp["startTimeUnixNano"]?)
              end_ns = parse_json_i64(sp["endTimeUnixNano"]?)
              trace_id = sp["traceId"]?.try(&.as_s?) || ""
              span_id = sp["spanId"]?.try(&.as_s?) || ""
              parent_span_id = sp["parentSpanId"]?.try(&.as_s?) || ""
              name = sp["name"]?.try(&.as_s?) || ""
              status_code = parse_status_code_json(sp["status"]?)
              attrs = parse_attributes_json(sp["attributes"]?)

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
              )
            end
          end
        end

        spans
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Resource, Common, KeyValue, AnyValue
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

      private def encode_resource(service_name : String) : Bytes
        w = WireWriter.new
        unless service_name.empty?
          w.write_message_field(1, encode_kv_string("service.name", service_name))
        end
        w.to_slice
      end

      private def decode_resource_service_name(bytes : Bytes) : String
        service_name = ""
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            k, v = decode_key_value(r.read_bytes)
            if k == "service.name"
              service_name = any_to_string(v)
            end
          else
            r.skip(wt)
          end
        end
        service_name
      end

      private def encode_kv_string(key : String, val : String) : Bytes
        w = WireWriter.new
        w.write_string_field(1, key)
        av = WireWriter.new
        av.write_string_field_always(1, val)
        w.write_message_field(2, av.to_slice)
        w.to_slice
      end

      private def encode_any_value(val : JSON::Any) : Bytes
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

      private def encode_key_value(key : String, val : JSON::Any) : Bytes
        w = WireWriter.new
        w.write_string_field(1, key)
        w.write_message_field(2, encode_any_value(val))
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

      private def decode_key_value(bytes : Bytes) : {String, JSON::Any}
        key = ""
        val = JSON::Any.new("")
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1
            key = r.read_string
          when 2
            val = decode_any_value(r.read_bytes)
          else
            r.skip(wt)
          end
        end
        {key, val}
      end

      private def decode_any_value(bytes : Bytes) : JSON::Any
        result = JSON::Any.new("")
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # string_value
            result = JSON::Any.new(r.read_string)
          when 2 # bool_value
            result = JSON::Any.new(r.read_bool)
          when 3 # int_value
            result = JSON::Any.new(r.read_int64)
          when 4 # double_value
            result = JSON::Any.new(r.read_double)
          when 5 # array_value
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
          when 6 # kvlist_value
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
          when 7 # bytes_value
            result = JSON::Any.new(Base64.strict_encode(r.read_bytes))
          else
            r.skip(wt)
          end
        end
        result
      end

      private def any_to_string(val : JSON::Any) : String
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

      private def serialize_attributes(attrs : Hash(String, JSON::Any)) : String
        return "{}" if attrs.empty?
        attrs.to_json
      end

      private def hex_to_bytes(hex : String) : Bytes
        return Bytes.empty if hex.empty?
        if hex.bytesize.even? && hex.each_byte.all? { |b| hex_digit?(b) }
          hex.hexbytes
        else
          hex.to_slice
        end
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
        res_bytes = encode_resource(service_name)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        sw = WireWriter.new
        records.each do |rec|
          sw.write_message_field(2, encode_log_record(rec))
        end
        w.write_message_field(2, sw.to_slice)
        w.to_slice
      end

      private def encode_log_record(rec : OtelLogRecord) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(1, rec.time_unix_nano)
        w.write_varint_field(2, rec.severity_number)
        w.write_string_field(3, rec.severity_text)
        unless rec.body.empty?
          bw = WireWriter.new
          bw.write_string_field_always(1, rec.body)
          w.write_message_field(5, bw.to_slice)
        end
        encode_attributes_json_fields(w, 6, rec.attributes_json)
        w.write_bytes_field(9, hex_to_bytes(rec.trace_id)) unless rec.trace_id.empty?
        w.write_bytes_field(10, hex_to_bytes(rec.span_id)) unless rec.span_id.empty?
        w.to_slice
      end

      private def decode_resource_logs(bytes : Bytes, out_records : Array(OtelLogRecord)) : Nil
        service_name = ""
        scope_logs_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # resource
            service_name = decode_resource_service_name(r.read_bytes)
          when 2 # scope_logs
            scope_logs_blobs << r.read_bytes
          else
            r.skip(wt)
          end
        end

        scope_logs_blobs.each do |blob|
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            if sfn == 2 && swt == Querious::Flight::Protobuf::WIRE_LEN
              out_records << decode_log_record(sr.read_bytes, service_name)
            else
              sr.skip(swt)
            end
          end
        end
      end

      private def decode_log_record(bytes : Bytes, service_name : String) : OtelLogRecord
        time_ns = 0_i64
        observed_ns = 0_i64
        sev_num = 0
        sev_text = ""
        body = ""
        trace_id = ""
        span_id = ""
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # time_unix_nano (fixed64)
            time_ns = r.read_fixed64.to_i64!
          when 2 # severity_number (enum / varint)
            sev_num = r.read_int32
          when 3 # severity_text
            sev_text = r.read_string
          when 5 # body (AnyValue)
            body = any_to_string(decode_any_value(r.read_bytes))
          when 6 # attributes (repeated KeyValue)
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 9 # trace_id (bytes)
            trace_id = r.read_bytes.hexstring
          when 10 # span_id (bytes)
            span_id = r.read_bytes.hexstring
          when 11 # observed_time_unix_nano (fixed64)
            observed_ns = r.read_fixed64.to_i64!
          else
            r.skip(wt)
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
        )
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Metrics
      # ------------------------------------------------------------------

      private def encode_resource_metrics(service_name : String, points : Array(OtelMetricPoint)) : Bytes
        w = WireWriter.new
        res_bytes = encode_resource(service_name)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        # Group points into Metric messages by {name, metric_type, unit}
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
        metric_groups.each do |(name, mtype, unit), mpoints|
          sw.write_message_field(2, encode_metric(name, mtype, unit, mpoints))
        end
        w.write_message_field(2, sw.to_slice)
        w.to_slice
      end

      private def encode_metric(name : String, metric_type : String, unit : String, points : Array(OtelMetricPoint)) : Bytes
        w = WireWriter.new
        w.write_string_field(1, name)
        w.write_string_field(3, unit)

        dw = WireWriter.new
        points.each do |pt|
          dw.write_message_field(1, encode_number_data_point(pt))
        end

        if metric_type == "sum" || metric_type == "counter"
          dw.write_varint_field(2, AGGREGATION_TEMPORALITY_CUMULATIVE)
          dw.write_bool_field(3, true)
          w.write_message_field(7, dw.to_slice)
        else
          # Default to Gauge (field 5)
          w.write_message_field(5, dw.to_slice)
        end

        w.to_slice
      end

      private def encode_number_data_point(pt : OtelMetricPoint) : Bytes
        w = WireWriter.new
        w.write_fixed64_field(3, pt.time_unix_nano)
        w.write_double_field(4, pt.value, emit_zero: true)
        encode_attributes_json_fields(w, 7, pt.attributes_json)
        w.to_slice
      end

      private def decode_resource_metrics(bytes : Bytes, out_points : Array(OtelMetricPoint)) : Nil
        service_name = ""
        scope_metrics_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # resource
            service_name = decode_resource_service_name(r.read_bytes)
          when 2 # scope_metrics
            scope_metrics_blobs << r.read_bytes
          else
            r.skip(wt)
          end
        end

        scope_metrics_blobs.each do |blob|
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            if sfn == 2 && swt == Querious::Flight::Protobuf::WIRE_LEN
              decode_metric(sr.read_bytes, service_name, out_points)
            else
              sr.skip(swt)
            end
          end
        end
      end

      private def decode_metric(bytes : Bytes, service_name : String, out_points : Array(OtelMetricPoint)) : Nil
        name = ""
        unit = ""
        gauge_blob : Bytes? = nil
        sum_blob : Bytes? = nil
        hist_blob : Bytes? = nil
        summary_blob : Bytes? = nil

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when  1 then name = r.read_string
          when  3 then unit = r.read_string
          when  5 then gauge_blob = r.read_bytes
          when  7 then sum_blob = r.read_bytes
          when  9 then hist_blob = r.read_bytes
          when 11 then summary_blob = r.read_bytes
          else         r.skip(wt)
          end
        end

        if gb = gauge_blob
          decode_data_point_container(gb, service_name, name, "gauge", unit, out_points)
        elsif sb = sum_blob
          decode_data_point_container(sb, service_name, name, "sum", unit, out_points)
        elsif hb = hist_blob
          decode_histogram_container(hb, service_name, name, unit, out_points)
        elsif sumb = summary_blob
          decode_summary_container(sumb, service_name, name, unit, out_points)
        end
      end

      private def decode_data_point_container(
        bytes : Bytes,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            out_points << decode_number_data_point(r.read_bytes, service_name, name, metric_type, unit)
          else
            r.skip(wt)
          end
        end
      end

      private def decode_number_data_point(
        bytes : Bytes,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
      ) : OtelMetricPoint
        time_ns = 0_i64
        value = 0.0
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 3 # time_unix_nano (fixed64)
            time_ns = r.read_fixed64.to_i64!
          when 4 # as_double (double)
            value = r.read_double
          when 6 # as_int (sfixed64)
            value = r.read_sfixed64.to_f64
          when 7 # attributes (repeated KeyValue)
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          else
            r.skip(wt)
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
        )
      end

      private def decode_histogram_container(
        bytes : Bytes,
        service_name : String,
        name : String,
        unit : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            time_ns = 0_i64
            count = 0_u64
            sum_val : Float64? = nil
            attrs = {} of String => JSON::Any

            dr = WireReader.new(r.read_bytes)
            dr.each_field do |dfn, dwt|
              case dfn
              when 3 then time_ns = dr.read_fixed64.to_i64!
              when 4 then count = dr.read_fixed64
              when 5 then sum_val = dr.read_double
              when 9
                k, v = decode_key_value(dr.read_bytes)
                attrs[k] = v unless k.empty?
              else
                dr.skip(dwt)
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
            )
          else
            r.skip(wt)
          end
        end
      end

      private def decode_summary_container(
        bytes : Bytes,
        service_name : String,
        name : String,
        unit : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          if fn == 1 && wt == Querious::Flight::Protobuf::WIRE_LEN
            time_ns = 0_i64
            count = 0_u64
            sum_val : Float64? = nil
            attrs = {} of String => JSON::Any

            dr = WireReader.new(r.read_bytes)
            dr.each_field do |dfn, dwt|
              case dfn
              when 3 then time_ns = dr.read_fixed64.to_i64!
              when 4 then count = dr.read_fixed64
              when 5 then sum_val = dr.read_double
              when 7
                k, v = decode_key_value(dr.read_bytes)
                attrs[k] = v unless k.empty?
              else
                dr.skip(dwt)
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
            )
          else
            r.skip(wt)
          end
        end
      end

      # ------------------------------------------------------------------
      # Private Protobuf Helpers: Traces
      # ------------------------------------------------------------------

      private def encode_resource_spans(service_name : String, spans : Array(OtelSpan)) : Bytes
        w = WireWriter.new
        res_bytes = encode_resource(service_name)
        w.write_message_field(1, res_bytes) unless res_bytes.empty?

        sw = WireWriter.new
        spans.each do |sp|
          sw.write_message_field(2, encode_span(sp))
        end
        w.write_message_field(2, sw.to_slice)
        w.to_slice
      end

      private def encode_span(sp : OtelSpan) : Bytes
        w = WireWriter.new
        w.write_bytes_field(1, hex_to_bytes(sp.trace_id)) unless sp.trace_id.empty?
        w.write_bytes_field(2, hex_to_bytes(sp.span_id)) unless sp.span_id.empty?
        w.write_bytes_field(4, hex_to_bytes(sp.parent_span_id)) unless sp.parent_span_id.empty?
        w.write_string_field(5, sp.name)
        w.write_fixed64_field(7, sp.start_time_unix_nano)
        w.write_fixed64_field(8, sp.end_time_unix_nano)
        encode_attributes_json_fields(w, 9, sp.attributes_json)
        if sp.status_code != 0
          stw = WireWriter.new
          stw.write_varint_field(3, sp.status_code)
          w.write_message_field(15, stw.to_slice)
        end
        w.to_slice
      end

      private def decode_resource_spans(bytes : Bytes, out_spans : Array(OtelSpan)) : Nil
        service_name = ""
        scope_spans_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # resource
            service_name = decode_resource_service_name(r.read_bytes)
          when 2 # scope_spans
            scope_spans_blobs << r.read_bytes
          else
            r.skip(wt)
          end
        end

        scope_spans_blobs.each do |blob|
          sr = WireReader.new(blob)
          sr.each_field do |sfn, swt|
            if sfn == 2 && swt == Querious::Flight::Protobuf::WIRE_LEN
              out_spans << decode_span(sr.read_bytes, service_name)
            else
              sr.skip(swt)
            end
          end
        end
      end

      private def decode_span(bytes : Bytes, service_name : String) : OtelSpan
        trace_id = ""
        span_id = ""
        parent_span_id = ""
        name = ""
        start_ns = 0_i64
        end_ns = 0_i64
        status_code = 0
        attrs = {} of String => JSON::Any

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # trace_id (bytes)
            trace_id = r.read_bytes.hexstring
          when 2 # span_id (bytes)
            span_id = r.read_bytes.hexstring
          when 4 # parent_span_id (bytes)
            parent_span_id = r.read_bytes.hexstring
          when 5 # name
            name = r.read_string
          when 7 # start_time_unix_nano (fixed64)
            start_ns = r.read_fixed64.to_i64!
          when 8 # end_time_unix_nano (fixed64)
            end_ns = r.read_fixed64.to_i64!
          when 9 # attributes (repeated KeyValue)
            k, v = decode_key_value(r.read_bytes)
            attrs[k] = v unless k.empty?
          when 15 # status (Status)
            sr = WireReader.new(r.read_bytes)
            sr.each_field do |sfn, swt|
              if sfn == 3
                status_code = sr.read_int32
              else
                sr.skip(swt)
              end
            end
          else
            r.skip(wt)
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
        )
      end

      # ------------------------------------------------------------------
      # Private OTLP/JSON Helpers
      # ------------------------------------------------------------------

      private def extract_service_name_json(resource : JSON::Any?) : String
        return "" unless resource
        attrs = resource["attributes"]?.try(&.as_a?)
        return "" unless attrs
        attrs.each do |kv|
          if kv["key"]?.try(&.as_s?) == "service.name"
            return parse_any_value_string_json(kv["value"]?)
          end
        end
        ""
      end

      private def parse_attributes_json(attrs_node : JSON::Any?) : String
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

      private def parse_any_value_json(node : JSON::Any?) : JSON::Any
        return JSON::Any.new("") unless node
        raw = node.raw
        return node unless raw.is_a?(Hash(String, JSON::Any))

        if sv = node["stringValue"]?
          JSON::Any.new(sv.as_s? || sv.to_s)
        elsif bv = node["boolValue"]?
          JSON::Any.new(bv.as_bool? || false)
        elsif iv = node["intValue"]?
          JSON::Any.new(parse_json_i64(iv))
        elsif dv = node["doubleValue"]?
          JSON::Any.new(parse_json_f64(dv))
        elsif av = node["arrayValue"]?
          vals = av["values"]?.try(&.as_a?) || [] of JSON::Any
          JSON::Any.new(vals.map { |v| parse_any_value_json(v) })
        elsif kv = node["kvlistValue"]?
          vals = kv["values"]?.try(&.as_a?) || [] of JSON::Any
          h = {} of String => JSON::Any
          vals.each do |entry|
            k = entry["key"]?.try(&.as_s?)
            h[k] = parse_any_value_json(entry["value"]?) if k
          end
          JSON::Any.new(h)
        elsif by = node["bytesValue"]?
          JSON::Any.new(by.as_s? || "")
        else
          JSON::Any.new("")
        end
      end

      private def parse_any_value_string_json(node : JSON::Any?) : String
        return "" unless node
        any_to_string(parse_any_value_json(node))
      end

      private def parse_json_i64(node : JSON::Any?) : Int64
        return 0_i64 unless node
        case raw = node.raw
        when Int64   then raw
        when Float64 then raw.to_i64
        when String  then raw.to_i64? || 0_i64
        else              0_i64
        end
      end

      private def parse_json_f64(node : JSON::Any?) : Float64
        return 0.0 unless node
        case raw = node.raw
        when Float64 then raw
        when Int64   then raw.to_f64
        when String  then raw.to_f64? || 0.0
        else              0.0
        end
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
        when "SEVERITY_NUMBER_TRACE" then 1
        when "SEVERITY_NUMBER_DEBUG" then 5
        when "SEVERITY_NUMBER_INFO"  then 9
        when "SEVERITY_NUMBER_WARN"  then 13
        when "SEVERITY_NUMBER_ERROR" then 17
        when "SEVERITY_NUMBER_FATAL" then 21
        else                              0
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

      private def decode_number_data_points_json(
        dps_node : JSON::Any?,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          val = if ad = dp["asDouble"]?
                  parse_json_f64(ad)
                elsif ai = dp["asInt"]?
                  parse_json_i64(ai).to_f64
                else
                  0.0
                end
          attrs = parse_attributes_json(dp["attributes"]?)

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: metric_type,
            value: val,
            unit: unit,
            attributes_json: attrs,
          )
        end
      end

      private def decode_aggregate_data_points_json(
        dps_node : JSON::Any?,
        service_name : String,
        name : String,
        metric_type : String,
        unit : String,
        out_points : Array(OtelMetricPoint),
      ) : Nil
        arr = dps_node.try(&.as_a?)
        return unless arr

        arr.each do |dp|
          time_ns = parse_json_i64(dp["timeUnixNano"]?)
          val = if s = dp["sum"]?
                  parse_json_f64(s)
                elsif c = dp["count"]?
                  parse_json_i64(c).to_f64
                else
                  0.0
                end
          attrs = parse_attributes_json(dp["attributes"]?)

          out_points << OtelMetricPoint.new(
            time_unix_nano: time_ns,
            service_name: service_name,
            name: name,
            metric_type: metric_type,
            value: val,
            unit: unit,
            attributes_json: attrs,
          )
        end
      end
    end
  end
end
