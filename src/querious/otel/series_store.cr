require "json"
require "querious-engine"
require "querious-metrics"
require "./otlp_proto"

module Querious
  module Otel
    # Canonical metadata entry for an active metric time series.
    struct SeriesEntry
      getter series_id : UInt64
      getter tenant_id : String
      getter resource_id : String
      getter service_name : String
      getter metric_name : String
      getter metric_type : String
      getter unit : String
      getter attributes_json : String
      getter resource_attributes_json : String
      getter first_seen_ns : Int64
      getter last_seen_ns : Int64

      def initialize(
        @series_id : UInt64,
        @tenant_id : String,
        @resource_id : String,
        @service_name : String,
        @metric_name : String,
        @metric_type : String,
        @unit : String,
        @attributes_json : String,
        @resource_attributes_json : String,
        @first_seen_ns : Int64,
        @last_seen_ns : Int64,
      )
      end

      # Returns merged Prometheus-compatible label map (`__name__`, `service_name`,
      # resource attributes, and datapoint attributes).
      def labels : Hash(String, String)
        result = {} of String => String
        result["__name__"] = @metric_name
        result["service_name"] = @service_name unless @service_name.empty?
        merge_json_labels(@resource_attributes_json, result)
        merge_json_labels(@attributes_json, result)
        result
      end

      private def merge_json_labels(raw : String, target : Hash(String, String)) : Nil
        return if raw.empty? || raw == "{}"
        if h = JSON.parse(raw).as_h?
          h.each { |k, v| target[k] = OtlpProto.any_to_string(v) }
        end
      rescue JSON::ParseException
      end
    end

    # Cardinality-bounded, tenant-scoped, SQL-queryable `TableProvider` tracking
    # active OTel metric series keyed by `series_id` (`tenant_id + resource_id +
    # metric_name + sorted datapoint attributes`).
    #
    # Prevents multi-pod series collisions and supports Prometheus metadata
    # endpoints (`/api/v1/labels`, `/api/v1/label/:name/values`, `/api/v1/series`).
    class SeriesStore
      include TableProvider

      SCHEMA = Columnar::Schema.new([
        Columnar::Field.new("series_id", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("tenant_id", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("resource_id", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("service_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("metric_name", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("metric_type", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("unit", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("attributes_json", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("resource_attributes_json", Columnar::DataType.utf8_view, nullable: false),
        Columnar::Field.new("first_seen_ns", Columnar::DataType.int64, nullable: false),
        Columnar::Field.new("last_seen_ns", Columnar::DataType.int64, nullable: false),
      ])

      getter max_series_per_tenant : Int64
      getter quota_enforcer : Security::QuotaEnforcer?

      @mutex = Mutex.new
      @tenants = {} of String => Hash(UInt64, SeriesEntry)

      def initialize(
        @max_series_per_tenant : Int64 = 100_000_i64,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
      )
      end

      def schema : Columnar::Schema
        SCHEMA
      end

      def boundedness : Boundedness
        Boundedness::Bounded
      end

      # Registers or updates a metric point's series identity. Returns `true` if
      # accepted or `false` if rejected due to cardinality cap (when `raise_on_cap: false`).
      def record(point : OtelMetricPoint, raise_on_cap : Bool = true) : Bool
        tid = point.tenant_id
        sid = point.series_id

        if qe = @quota_enforcer
          begin
            qe.check_series!(tid, sid)
          rescue ex : Security::QuotaExceededError
            raise ex if raise_on_cap
            return false
          end
        end

        @mutex.synchronize do
          bucket = @tenants[tid] ||= {} of UInt64 => SeriesEntry
          if existing = bucket[sid]?
            bucket[sid] = SeriesEntry.new(
              series_id: sid,
              tenant_id: tid,
              resource_id: existing.resource_id,
              service_name: existing.service_name,
              metric_name: existing.metric_name,
              metric_type: existing.metric_type,
              unit: existing.unit,
              attributes_json: existing.attributes_json,
              resource_attributes_json: existing.resource_attributes_json,
              first_seen_ns: Math.min(existing.first_seen_ns, point.time_unix_nano),
              last_seen_ns: Math.max(existing.last_seen_ns, point.time_unix_nano),
            )
            return true
          end

          if @max_series_per_tenant > 0 && bucket.size.to_i64 >= @max_series_per_tenant
            if raise_on_cap
              raise Security::QuotaExceededError.new(
                tenant_id: tid,
                resource: "active_series",
                message: "SeriesStore cardinality limit reached for tenant #{tid} (#{@max_series_per_tenant})",
                retry_after_seconds: 60,
                limit: @max_series_per_tenant,
                current: bucket.size.to_i64,
              )
            end
            return false
          end

          bucket[sid] = SeriesEntry.new(
            series_id: sid,
            tenant_id: tid,
            resource_id: point.resource_id,
            service_name: point.service_name,
            metric_name: point.name,
            metric_type: point.metric_type,
            unit: point.unit,
            attributes_json: point.attributes_json,
            resource_attributes_json: point.resource_attributes_json,
            first_seen_ns: point.time_unix_nano,
            last_seen_ns: point.time_unix_nano,
          )
          true
        end
      end

      def series_count(tenant_id : String? = nil) : Int64
        @mutex.synchronize do
          if tid = tenant_id
            @tenants[tid]?.try(&.size.to_i64) || 0_i64
          else
            @tenants.values.sum(0_i64, &.size.to_i64)
          end
        end
      end

      def series_for_tenant(tenant_id : String) : Array(SeriesEntry)
        @mutex.synchronize do
          @tenants[tenant_id]?.try(&.values) || [] of SeriesEntry
        end
      end

      def all_series : Array(SeriesEntry)
        @mutex.synchronize do
          out = [] of SeriesEntry
          @tenants.each_value { |h| out.concat(h.values) }
          out
        end
      end

      def label_names(tenant_id : String? = nil) : Array(String)
        entries = tenant_id ? series_for_tenant(tenant_id) : all_series
        names = Set(String).new
        entries.each do |e|
          e.labels.each_key { |k| names.add(k) }
        end
        names.to_a.sort!
      end

      def label_values(label_name : String, tenant_id : String? = nil) : Array(String)
        entries = tenant_id ? series_for_tenant(tenant_id) : all_series
        vals = Set(String).new
        entries.each do |e|
          if v = e.labels[label_name]?
            vals.add(v)
          end
        end
        vals.to_a.sort!
      end

      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        store = self
        Metrics::VirtualTableExec.new("otel_series", SCHEMA, projection, fetch) do |pool|
          entries = store.all_series
          next nil if entries.empty?
          entries.sort_by! { |e| {e.tenant_id, e.metric_name, e.series_id} }

          cols = Array(Columnar::ColumnArray).new(11)
          begin
            cols << Columnar::Int64Array.from_values(entries.map(&.series_id.to_i64!), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.tenant_id), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.resource_id), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.service_name), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.metric_name), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.metric_type), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.unit), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.attributes_json), pool: pool)
            cols << Columnar::Utf8ViewArray.from_values(entries.map(&.resource_attributes_json), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.first_seen_ns), pool: pool)
            cols << Columnar::Int64Array.from_values(entries.map(&.last_seen_ns), pool: pool)
            Columnar::RecordBatch.new(SCHEMA, cols)
          rescue ex
            cols.each(&.release)
            raise ex
          end
        end
      end
    end
  end
end
