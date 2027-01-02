require "json"
require "queryflow-engine"
require "queryflow-functions"
require "queryflow-promql"
require "./otlp_proto"
require "./compression"
require "./series_store"

module QueryFlow
  module Otel
    # Re-export the standalone `QueryFlow::PromQL` shard under `QueryFlow::Otel::PromQL`
    # for full backwards compatibility.
    alias PromQL = ::QueryFlow::PromQL

    # Adapts `QueryFlow::Otel::SeriesStore` to `QueryFlow::PromQL::SeriesIndex` so
    # `PromQL::Engine` accelerates `label_names`, `label_values`, `series`, and
    # `series_id` pushdown via `SeriesStore`'s inverted postings without any
    # reverse dependency from `queryflow-promql` on `queryflow-otel`.
    class SeriesStore
      include ::QueryFlow::PromQL::SeriesIndex

      # Returns sorted distinct label names indexed for `tenant_id` (or across all
      # tenants when `nil`) for PromQL metadata queries.
      def promql_label_names(tenant_id : String? = nil) : Array(String)
        label_names(tenant_id)
      end

      # Returns sorted distinct values for `label_name` (optionally scoped to `tenant_id`)
      # for PromQL label-values queries.
      def promql_label_values(label_name : String, tenant_id : String? = nil) : Array(String)
        label_values(label_name, tenant_id)
      end

      # Returns label maps for every active series (optionally scoped to `tenant_id`).
      def promql_all_series_labels(tenant_id : String? = nil) : Array(Hash(String, String))
        (tenant_id ? series_for_tenant(tenant_id) : all_series).map(&.labels)
      end

      # Evaluates PromQL `matchers` against the inverted postings index and returns
      # matching `{series_id, labels}` pairs.
      def promql_match_series(
        matchers : Array(::QueryFlow::PromQL::Matcher),
        tenant_id : String? = nil,
      ) : Array({UInt64, Hash(String, String)})
        store_matchers = Array(LabelMatcher).new(matchers.size)
        matchers.each do |m|
          op = case m.op
               when .eq?        then LabelMatchOp::Eq
               when .neq?       then LabelMatchOp::Neq
               when .regex?     then LabelMatchOp::Regex
               when .not_regex? then LabelMatchOp::NotRegex
               else                  LabelMatchOp::Eq
               end
          store_matchers << LabelMatcher.new(m.name, op, m.value, m.regex)
        end
        match_label_matchers(store_matchers, tenant_id).map { |e| {e.series_id, e.labels} }
      end

      # Returns the number of active series (optionally scoped to `tenant_id`).
      def promql_series_count(tenant_id : String? = nil) : Int64
        series_count(tenant_id)
      end

      # Returns the pre-parsed label map for `series_id`, or `nil` if unknown.
      def promql_labels_for(series_id : UInt64, tenant_id : String? = nil) : Hash(String, String)?
        labels_for(series_id, tenant_id)
      end

      # Returns `true` if a series with the given `(tenant_id, metric_name, service_name,
      # attributes_json)` tuple exists in the store.
      def promql_has_series_tuple?(
        tenant_id : String,
        metric_name : String,
        service_name : String,
        attributes_json : String,
      ) : Bool
        has_series_tuple?(tenant_id, metric_name, service_name, attributes_json)
      end
    end

    # Official Prometheus Remote-Write (`prometheus.WriteRequest`) protobuf
    # decoder & encoder with Snappy block decompression, mapping Prometheus
    # `TimeSeries` and `MetricMetadata` directly into canonical `OtelMetricPoint`s.
    #
    # ```
    # ts = QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
    #   labels: {"__name__" => "http_requests_total", "service" => "api"},
    #   samples: [QueryFlow::Otel::RemoteWriteCodec::PromSample.new(42.0, 1_700_000_000_000_i64)],
    # )
    # wire = QueryFlow::Otel::RemoteWriteCodec.encode([ts])
    # points = QueryFlow::Otel::RemoteWriteCodec.decode(wire, tenant_id: "acme")
    # ```
    module RemoteWriteCodec
      extend self

      # Metric family metadata descriptor re-exported from `QueryFlow::PromQL::MetricMeta`.
      alias MetricMeta = ::QueryFlow::PromQL::MetricMeta

      # Single numeric sample (`value`, `timestamp_ms`) within a Prometheus Remote-Write `TimeSeries`.
      struct PromSample
        # Floating-point sample value.
        getter value : Float64
        # Sample timestamp in milliseconds since the Unix epoch.
        getter timestamp_ms : Int64

        # Creates a new `PromSample` with the given `value` and millisecond `timestamp_ms`.
        def initialize(@value : Float64, @timestamp_ms : Int64)
        end
      end

      # Prometheus Remote-Write `TimeSeries` containing metric labels, samples, and optional exemplars.
      struct PromTimeSeries
        # Label key-value pairs identifying the series (including `"__name__"`).
        getter labels : Hash(String, String)
        # Ordered numeric samples belonging to this series.
        getter samples : Array(PromSample)
        # Optional trace-linked exemplars associated with this series.
        getter exemplars : Array(OtelExemplar)

        # Creates a new `PromTimeSeries` with `labels`, `samples`, and optional `exemplars`.
        def initialize(
          @labels : Hash(String, String),
          @samples : Array(PromSample),
          @exemplars : Array(OtelExemplar) = [] of OtelExemplar,
        )
        end
      end

      # Decodes a Snappy-compressed (or raw protobuf when `compressed: false`)
      # Prometheus Remote-Write `WriteRequest` into `OtelMetricPoint`s.
      def decode(
        bytes : Bytes,
        tenant_id : String = "default",
        compressed : Bool = true,
        max_decompressed_bytes : Int64 = Compression::DEFAULT_MAX_DECOMPRESSED_BYTES,
      ) : Array(OtelMetricPoint)
        return [] of OtelMetricPoint if bytes.empty?
        if compressed
          Compression.with_decompressed(bytes, "snappy", max_decompressed_bytes) do |raw|
            decode_proto(raw, tenant_id)
          end
        else
          decode_proto(bytes, tenant_id)
        end
      end

      # Decodes an uncompressed `prometheus.WriteRequest` protobuf payload.
      def decode_proto(bytes : Bytes, tenant_id : String = "default") : Array(OtelMetricPoint)
        series_list = [] of PromTimeSeries
        metadata = {} of String => MetricMeta

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # repeated TimeSeries timeseries
            series_list << decode_time_series(r.read_bytes)
          when 3 # repeated MetricMetadata metadata
            name, meta = decode_metadata(r.read_bytes)
            metadata[name] = meta unless name.empty?
          else
            r.skip(wt)
          end
        end

        points = [] of OtelMetricPoint
        series_list.each do |ts|
          metric_name = ts.labels["__name__"]? || ""
          next if metric_name.empty?
          service_name = ts.labels["service_name"]? || ts.labels["service"]? || ts.labels["job"]? || ""

          meta = metadata[metric_name]?
          mtype = meta ? meta.metric_type : (metric_name.ends_with?("_total") ? "sum" : "gauge")
          unit = meta ? meta.unit : ""
          desc = meta ? meta.help : ""

          attrs = {} of String => JSON::Any
          ts.labels.each do |k, v|
            next if k == "__name__"
            attrs[k] = JSON::Any.new(v)
          end
          attrs_json = OtlpProto.serialize_attributes(attrs)
          res_attrs = service_name.empty? ? "{}" : {"service.name" => service_name}.to_json
          res_id = SeriesIdentity.compute_resource_id(res_attrs)

          ts.samples.each do |s|
            points << OtelMetricPoint.new(
              time_unix_nano: s.timestamp_ms * 1_000_000_i64,
              service_name: service_name,
              name: metric_name,
              metric_type: mtype,
              value: s.value,
              unit: unit,
              attributes_json: attrs_json,
              aggregation_temporality: mtype == "sum" ? OtlpProto::AGGREGATION_TEMPORALITY_CUMULATIVE : 0,
              is_monotonic: mtype == "sum",
              description: desc,
              exemplars: ts.exemplars,
              resource_attributes_json: res_attrs,
              resource_id: res_id,
              tenant_id: tenant_id,
            )
          end
        end

        points
      end

      # Encodes `PromTimeSeries` and optional metadata into a Snappy-compressed
      # (or raw) Prometheus Remote-Write `WriteRequest`.
      def encode(
        series_list : Array(PromTimeSeries),
        metadata : Hash(String, MetricMeta) = {} of String => MetricMeta,
        compress : Bool = true,
      ) : Bytes
        w = WireWriter.new
        series_list.each do |ts|
          tw = WireWriter.new
          ts.labels.keys.sort.each do |k|
            lw = WireWriter.new
            lw.write_string_field(1, k)
            lw.write_string_field(2, ts.labels[k])
            tw.write_message_field(1, lw.to_slice)
          end
          ts.samples.each do |s|
            sw = WireWriter.new
            sw.write_double_field(1, s.value, emit_default: true)
            sw.write_varint_field(2, s.timestamp_ms)
            tw.write_message_field(2, sw.to_slice)
          end
          ts.exemplars.each do |ex|
            ew = WireWriter.new
            unless ex.trace_id.empty?
              lw = WireWriter.new
              lw.write_string_field(1, "trace_id")
              lw.write_string_field(2, ex.trace_id)
              ew.write_message_field(1, lw.to_slice)
            end
            unless ex.span_id.empty?
              lw = WireWriter.new
              lw.write_string_field(1, "span_id")
              lw.write_string_field(2, ex.span_id)
              ew.write_message_field(1, lw.to_slice)
            end
            ew.write_double_field(2, ex.value, emit_default: true)
            ew.write_varint_field(3, ex.time_unix_nano // 1_000_000_i64)
            tw.write_message_field(3, ew.to_slice)
          end
          w.write_message_field(1, tw.to_slice)
        end

        metadata.each do |family, meta|
          mw = WireWriter.new
          type_code = case meta.metric_type.downcase
                      when "sum", "counter" then 1
                      when "gauge"          then 2
                      when "histogram"      then 3
                      when "summary"        then 5
                      else                       0
                      end
          mw.write_varint_field(1, type_code)
          mw.write_string_field(2, family)
          mw.write_string_field(4, meta.help)
          mw.write_string_field(5, meta.unit)
          w.write_message_field(3, mw.to_slice)
        end

        raw = w.to_slice
        compress ? Compression.compress_snappy(raw) : raw
      end

      # Decodes a single `prometheus.TimeSeries` protobuf message into a `PromTimeSeries`.
      private def decode_time_series(bytes : Bytes) : PromTimeSeries
        labels = {} of String => String
        samples = [] of PromSample
        exemplars = [] of OtelExemplar

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # Label
            k = ""
            v = ""
            lr = WireReader.new(r.read_bytes)
            lr.each_field do |lfn, lwt|
              case lfn
              when 1 then k = lr.read_string
              when 2 then v = lr.read_string
              else        lr.skip(lwt)
              end
            end
            labels[k] = v unless k.empty?
          when 2 # Sample
            val = 0.0
            ts_ms = 0_i64
            sr = WireReader.new(r.read_bytes)
            sr.each_field do |sfn, swt|
              case sfn
              when 1 then val = sr.read_double
              when 2 then ts_ms = sr.read_int64
              else        sr.skip(swt)
              end
            end
            samples << PromSample.new(val, ts_ms)
          when 3 # Exemplar
            ex_labels = {} of String => JSON::Any
            ex_val = 0.0
            ex_ts_ms = 0_i64
            trace_id = ""
            span_id = ""
            er = WireReader.new(r.read_bytes)
            er.each_field do |efn, ewt|
              case efn
              when 1
                ek = ""
                ev = ""
                lr = WireReader.new(er.read_bytes)
                lr.each_field do |lfn, lwt|
                  case lfn
                  when 1 then ek = lr.read_string
                  when 2 then ev = lr.read_string
                  else        lr.skip(lwt)
                  end
                end
                unless ek.empty?
                  if ek == "trace_id" || ek == "traceID"
                    trace_id = ev
                  elsif ek == "span_id" || ek == "spanID"
                    span_id = ev
                  else
                    ex_labels[ek] = JSON::Any.new(ev)
                  end
                end
              when 2 then ex_val = er.read_double
              when 3 then ex_ts_ms = er.read_int64
              else        er.skip(ewt)
              end
            end
            exemplars << OtelExemplar.new(
              time_unix_nano: ex_ts_ms * 1_000_000_i64,
              value: ex_val,
              trace_id: trace_id,
              span_id: span_id,
              filtered_attributes_json: OtlpProto.serialize_attributes(ex_labels),
            )
          else
            r.skip(wt)
          end
        end

        PromTimeSeries.new(labels, samples, exemplars)
      end

      # Decodes a `prometheus.MetricMetadata` protobuf message into `{metric_family_name, MetricMeta}`.
      private def decode_metadata(bytes : Bytes) : {String, MetricMeta}
        mtype = "gauge"
        family = ""
        help = ""
        unit = ""
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1
            mtype = case r.read_int32
                    when 1 then "sum"
                    when 2 then "gauge"
                    when 3 then "histogram"
                    when 5 then "summary"
                    else        "gauge"
                    end
          when 2 then family = r.read_string
          when 4 then help = r.read_string
          when 5 then unit = r.read_string
          else        r.skip(wt)
          end
        end
        {family, MetricMeta.new(mtype, help, unit)}
      end
    end
  end
end
