require "json"
require "set"
require "sync"
require "queryflow-engine"
require "queryflow-metrics"
require "./otlp_proto"

module QueryFlow
  module Otel
    # Canonical metadata entry for an active metric time series.
    # Pre-parses and caches its Prometheus-compatible label map once on creation
    # to eliminate repeated `JSON.parse` overhead across queries and metadata APIs.
    struct SeriesEntry
      # Deterministic 64-bit series identity hash computed by `SeriesIdentity.compute_series_id`.
      getter series_id : UInt64
      # Owning tenant identifier.
      getter tenant_id : String
      # Stable 16-hex-character resource identity computed by `SeriesIdentity.compute_resource_id`.
      getter resource_id : String
      # Logical service name extracted from `service.name`.
      getter service_name : String
      # Metric instrument name (exposed as `"__name__"` in Prometheus labels).
      getter metric_name : String
      # Canonical metric type (`"gauge"`, `"sum"`, `"histogram"`, `"exponential_histogram"`, `"summary"`).
      getter metric_type : String
      # Measurement unit string (e.g. `"s"`, `"By"`).
      getter unit : String
      # JSON-encoded datapoint attributes.
      getter attributes_json : String
      # JSON-encoded resource attributes.
      getter resource_attributes_json : String
      # Earliest observation timestamp recorded for this series (nanoseconds since Unix epoch).
      getter first_seen_ns : Int64
      # Most recent observation timestamp recorded for this series (nanoseconds since Unix epoch).
      getter last_seen_ns : Int64

      @cached_labels : Hash(String, String)

      # Creates a new `SeriesEntry`, pre-parsing its Prometheus label map unless `parsed_labels` is supplied.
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
        parsed_labels : Hash(String, String)? = nil,
      )
        @cached_labels = parsed_labels || SeriesEntry.parse_labels(
          @metric_name,
          @service_name,
          @resource_attributes_json,
          @attributes_json,
        )
      end

      # Returns a safe copy of the merged Prometheus-compatible label map
      # (`__name__`, `service_name`, resource attributes, and datapoint attributes).
      def labels : Hash(String, String)
        @cached_labels.dup
      end

      # Returns the cached pre-parsed label map directly for read-only callers
      # (zero `JSON.parse`, zero hash allocation). Do not mutate the returned hash.
      def cached_labels : Hash(String, String)
        @cached_labels
      end

      # Merges `metric_name`, `service_name`, `resource_attributes_json`, and
      # `attributes_json` into a flat Prometheus-compatible label map.
      def self.parse_labels(
        metric_name : String,
        service_name : String,
        resource_attributes_json : String,
        attributes_json : String,
      ) : Hash(String, String)
        result = {} of String => String
        result["__name__"] = metric_name
        result["service_name"] = service_name unless service_name.empty?
        merge_json_labels(resource_attributes_json, result)
        merge_json_labels(attributes_json, result)
        result
      end

      # Parses a JSON attributes object `raw` and merges its stringified key-value pairs into `target`.
      private def self.merge_json_labels(raw : String, target : Hash(String, String)) : Nil
        return if raw.empty? || raw == "{}"
        if h = JSON.parse(raw).as_h?
          h.each { |k, v| target[k] = OtlpProto.any_to_string(v) }
        end
      rescue JSON::ParseException
      end
    end

    # Cardinality-bounded, TTL-evictable, tenant-scoped, SQL-queryable `TableProvider`
    # tracking active OTel metric series keyed by `series_id` (`tenant_id + resource_id +
    # metric_name + sorted datapoint attributes`).
    #
    # Maintains per-tenant pre-parsed label caches and inverted `{key, value} => Set(UInt64)`
    # postings so `label_names`, `label_values`, `series`, and PromQL `series_id -> labels`
    # lookups execute without per-row `JSON.parse`. Supports `tenant_id` / `metric_name`
    # filter pushdown in `#scan` and `evict_stale(cutoff_ns)` TTL cleanup.
    #
    # ```
    # store = QueryFlow::Otel::SeriesStore.new(max_series_per_tenant: 50_000)
    # store.record(QueryFlow::Otel::OtelMetricPoint.new(name: "cpu_usage", value: 0.72, service_name: "api"))
    # puts store.label_names
    # ```
    class SeriesStore
      include TableProvider

      # Per-tenant inverted index and metadata container for active metric series.
      private class TenantBucket
        # Active series entries keyed by 64-bit `series_id`.
        getter entries = {} of UInt64 => SeriesEntry
        # Inverted postings index mapping `{label_name, label_value}` to matching `series_id`s.
        getter inverted = {} of {String, String} => Set(UInt64)
        # Reference-counted map of `label_name => {label_value => active_series_count}`.
        getter label_values = {} of String => Hash(String, Int64)
        # Reference-counted map of `{metric_name, service_name, attributes_json}` tuples.
        getter tuple_counts = {} of {String, String, String} => Int64

        # Inserts `entry` into the bucket and updates inverted postings, label value counts, and tuple counts.
        def insert(entry : SeriesEntry) : Nil
          sid = entry.series_id
          @entries[sid] = entry
          entry.cached_labels.each do |k, v|
            postings = @inverted[{k, v}] ||= Set(UInt64).new
            postings.add(sid)

            val_counts = @label_values[k] ||= {} of String => Int64
            val_counts[v] = (val_counts[v]? || 0_i64) + 1_i64
          end
          tkey = {entry.metric_name, entry.service_name, entry.attributes_json}
          @tuple_counts[tkey] = (@tuple_counts[tkey]? || 0_i64) + 1_i64
        end

        # Removes the series `sid` from the bucket and decrements/prunes all associated index entries.
        def remove(sid : UInt64) : SeriesEntry?
          entry = @entries.delete(sid)
          return nil unless entry

          entry.cached_labels.each do |k, v|
            if postings = @inverted[{k, v}]?
              postings.delete(sid)
              @inverted.delete({k, v}) if postings.empty?
            end
            if val_counts = @label_values[k]?
              if cnt = val_counts[v]?
                if cnt <= 1_i64
                  val_counts.delete(v)
                  @label_values.delete(k) if val_counts.empty?
                else
                  val_counts[v] = cnt - 1_i64
                end
              end
            end
          end

          tkey = {entry.metric_name, entry.service_name, entry.attributes_json}
          if tcnt = @tuple_counts[tkey]?
            if tcnt <= 1_i64
              @tuple_counts.delete(tkey)
            else
              @tuple_counts[tkey] = tcnt - 1_i64
            end
          end
          entry
        end

        # Returns `true` when this tenant bucket contains no active series.
        def empty? : Bool
          @entries.empty?
        end

        # Returns the number of active series stored in this tenant bucket.
        def size : Int32
          @entries.size
        end
      end

      # Comparison operator for `SeriesStore::LabelMatcher` (`=`, `!=`, `=~`, `!~`).
      enum LabelMatchOp : UInt8
        # Exact label value equality (`=`).
        Eq
        # Label value inequality (`!=`).
        Neq
        # Full-string regular expression match (`=~`).
        Regex
        # Negated full-string regular expression match (`!~`).
        NotRegex
      end

      # Single label matcher evaluated against `SeriesStore`'s inverted postings index.
      struct LabelMatcher
        # Label name to match against (e.g. `"__name__"`, `"service_name"`, `"env"`).
        getter name : String
        # Comparison operator (`Eq`, `Neq`, `Regex`, or `NotRegex`).
        getter op : LabelMatchOp
        # Literal value or regex pattern string compared against the label value.
        getter value : String
        # Pre-compiled anchored `Regex` when `op` is `Regex` or `NotRegex`.
        getter regex : ::Regex?

        # Creates a new `LabelMatcher`, compiling an anchored `Regex` automatically
        # for regex operators when `regex` is not supplied.
        def initialize(@name : String, @op : LabelMatchOp, @value : String, regex : ::Regex? = nil)
          @regex = if regex
                     regex
                   elsif @op.regex? || @op.not_regex?
                     ::Regex.new("\\A(?:#{@value})\\z")
                   else
                     nil
                   end
        end

        # Evaluates this matcher against the given `labels` map.
        def matches?(labels : Hash(String, String)) : Bool
          actual = labels[@name]? || ""
          case @op
          when .eq?        then actual == @value
          when .neq?       then actual != @value
          when .regex?     then (@regex || ::Regex.new("\\A(?:#{@value})\\z")).matches?(actual)
          when .not_regex? then !(@regex || ::Regex.new("\\A(?:#{@value})\\z")).matches?(actual)
          else                  false
          end
        end
      end

      # Columnar Arrow schema exposed by `SeriesStore` when registered as `otel_series`.
      SCHEMA = Arrow::Schema.new([
        Arrow::Field.new("series_id", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("tenant_id", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("resource_id", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("service_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("metric_name", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("metric_type", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("unit", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("attributes_json", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("resource_attributes_json", Arrow::DataType.utf8_view, nullable: false),
        Arrow::Field.new("first_seen_ns", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("last_seen_ns", Arrow::DataType.int64, nullable: false),
      ])

      # Maximum number of active series permitted per tenant (`<= 0` disables the limit).
      getter max_series_per_tenant : Int64
      # Optional external `Security::QuotaEnforcer` checked before inserting a new series.
      getter quota_enforcer : Security::QuotaEnforcer?

      @mutex = Sync::RWLock.new
      @tenants = {} of String => TenantBucket
      @by_id = {} of UInt64 => SeriesEntry

      # Creates a new `SeriesStore` enforcing `max_series_per_tenant` and optional `quota_enforcer`.
      def initialize(
        @max_series_per_tenant : Int64 = 100_000_i64,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
      )
      end

      # Returns `SCHEMA` for the `otel_series` virtual SQL table.
      def schema : Arrow::Schema
        SCHEMA
      end

      # Always returns `Boundedness::Bounded` because `otel_series` snapshots active metadata.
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

        @mutex.write do
          bucket = @tenants[tid] ||= TenantBucket.new
          if existing = bucket.entries[sid]?
            updated = SeriesEntry.new(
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
              parsed_labels: existing.cached_labels,
            )
            bucket.entries[sid] = updated
            @by_id[sid] = updated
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

          entry = SeriesEntry.new(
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
          bucket.insert(entry)
          @by_id[sid] = entry
          true
        end
      end

      # Evicts all series whose `last_seen_ns < cutoff_ns` (optionally scoped to a
      # single `tenant_id`), reclaiming RAM, inverted postings, and label dictionaries.
      # Returns the number of evicted series.
      def evict_stale(cutoff_ns : Int64, tenant_id : String? = nil) : Int64
        evicted = 0_i64
        @mutex.write do
          if tid = tenant_id
            if bucket = @tenants[tid]?
              evicted += evict_bucket_unlocked(bucket, cutoff_ns)
              @tenants.delete(tid) if bucket.empty?
            end
          else
            empty_tenants = [] of String
            @tenants.each do |t, bucket|
              evicted += evict_bucket_unlocked(bucket, cutoff_ns)
              empty_tenants << t if bucket.empty?
            end
            empty_tenants.each { |t| @tenants.delete(t) }
          end
        end
        evicted
      end

      # O(1) lookup of a `SeriesEntry` by `series_id` (optionally scoped to `tenant_id`).
      def entry_for(series_id : UInt64, tenant_id : String? = nil) : SeriesEntry?
        @mutex.read do
          if tid = tenant_id
            @tenants[tid]?.try(&.entries[series_id]?)
          else
            @by_id[series_id]?
          end
        end
      end

      # O(1) lookup of pre-parsed labels for `series_id` with zero `JSON.parse`.
      def labels_for(series_id : UInt64, tenant_id : String? = nil) : Hash(String, String)?
        @mutex.read do
          entry = tenant_id ? @tenants[tenant_id]?.try(&.entries[series_id]?) : @by_id[series_id]?
          entry.try(&.cached_labels)
        end
      end

      # Returns series IDs matching `{key, value}` from the inverted postings index.
      def postings(key : String, value : String, tenant_id : String? = nil) : Set(UInt64)
        @mutex.read do
          if tid = tenant_id
            if set = @tenants[tid]?.try(&.inverted[{key, value}]?)
              set.dup
            else
              Set(UInt64).new
            end
          else
            out = Set(UInt64).new
            @tenants.each_value do |bucket|
              if set = bucket.inverted[{key, value}]?
                set.each { |sid| out.add(sid) }
              end
            end
            out
          end
        end
      end

      # Intersects inverted `{key, value}` postings for exact equality matchers
      # and returns matching `SeriesEntry` records without any `JSON.parse`.
      def match_entries(
        eq_matchers : Array({String, String}),
        tenant_id : String? = nil,
      ) : Array(SeriesEntry)
        @mutex.read do
          if tid = tenant_id
            bucket = @tenants[tid]?
            return [] of SeriesEntry unless bucket
            match_bucket_unlocked(bucket, eq_matchers)
          else
            out = [] of SeriesEntry
            @tenants.each_value do |bucket|
              out.concat(match_bucket_unlocked(bucket, eq_matchers))
            end
            out
          end
        end
      end

      # Evaluates full PromQL label matchers (`=`, `!=`, `=~`, `!~`) directly
      # against each tenant's inverted postings and distinct `label_values`
      # dictionary, eliminating O(total_series) scans for selective regexes.
      def match_label_matchers(
        matchers : Array(LabelMatcher),
        tenant_id : String? = nil,
      ) : Array(SeriesEntry)
        @mutex.read do
          if tid = tenant_id
            bucket = @tenants[tid]?
            return [] of SeriesEntry unless bucket
            match_bucket_full_unlocked(bucket, matchers)
          else
            out = [] of SeriesEntry
            @tenants.each_value do |bucket|
              out.concat(match_bucket_full_unlocked(bucket, matchers))
            end
            out
          end
        end
      end

      # O(1) check whether a flat `(metric_name, service_name, attributes_json)` tuple
      # belongs to `tenant_id` in this `SeriesStore`.
      def has_series_tuple?(
        tenant_id : String,
        metric_name : String,
        service_name : String,
        attributes_json : String,
      ) : Bool
        @mutex.read do
          bucket = @tenants[tenant_id]?
          return false unless bucket
          (bucket.tuple_counts[{metric_name, service_name, attributes_json}]? || 0_i64) > 0_i64
        end
      end

      # Returns the count of active series for `tenant_id`, or across all tenants when `nil`.
      def series_count(tenant_id : String? = nil) : Int64
        @mutex.read do
          if tid = tenant_id
            @tenants[tid]?.try(&.size.to_i64) || 0_i64
          else
            @tenants.values.sum(0_i64, &.size.to_i64)
          end
        end
      end

      # Returns a snapshot array of all active `SeriesEntry` records belonging to `tenant_id`.
      def series_for_tenant(tenant_id : String) : Array(SeriesEntry)
        @mutex.read do
          @tenants[tenant_id]?.try(&.entries.values) || [] of SeriesEntry
        end
      end

      # Returns a snapshot array of all active `SeriesEntry` records across every tenant.
      def all_series : Array(SeriesEntry)
        @mutex.read do
          out = [] of SeriesEntry
          @tenants.each_value { |b| out.concat(b.entries.values) }
          out
        end
      end

      # Returns sorted distinct label names directly from the pre-parsed label index
      # (zero `JSON.parse`).
      def label_names(tenant_id : String? = nil) : Array(String)
        @mutex.read do
          if tid = tenant_id
            bucket = @tenants[tid]?
            return [] of String unless bucket
            bucket.label_values.keys.sort!
          else
            names = Set(String).new
            @tenants.each_value do |bucket|
              bucket.label_values.each_key { |k| names.add(k) }
            end
            names.to_a.sort!
          end
        end
      end

      # Returns sorted distinct values for `label_name` directly from the pre-parsed
      # label index (zero `JSON.parse`).
      def label_values(label_name : String, tenant_id : String? = nil) : Array(String)
        @mutex.read do
          if tid = tenant_id
            bucket = @tenants[tid]?
            return [] of String unless bucket
            bucket.label_values[label_name]?.try(&.keys.sort!) || [] of String
          else
            vals = Set(String).new
            @tenants.each_value do |bucket|
              if vc = bucket.label_values[label_name]?
                vc.each_key { |v| vals.add(v) }
              end
            end
            vals.to_a.sort!
          end
        end
      end

      # Advertises exact filter pushdown for `tenant_id` and `metric_name` equality /
      # `IN (...)` predicates so SQL queries never scan other tenants' series.
      def supports_filter_pushdown(filters : Array(LogicalExpr)) : Array(FilterPushdown)
        filters.map do |expr|
          if extract_string_filter(expr, "tenant_id") || extract_string_filter(expr, "metric_name")
            FilterPushdown::Exact
          else
            FilterPushdown::Unsupported
          end
        end
      end

      # Builds a virtual table scan `ExecutionPlan` over active series, pushing down
      # `tenant_id` and `metric_name` filters directly to the inverted index.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        allowed_tenants = intersect_string_filters(filters, "tenant_id")
        allowed_metrics = intersect_string_filters(filters, "metric_name")
        store = self
        Metrics::VirtualTableExec.new("otel_series", SCHEMA, projection, fetch) do |pool|
          entries = store.snapshot_filtered(allowed_tenants, allowed_metrics)
          next nil if entries.empty?
          entries.sort_by! { |e| {e.tenant_id, e.metric_name, e.series_id} }

          cols = Array(Arrow::ColumnArray).new(11)
          begin
            cols << Arrow::Int64Array.from_values(entries.map(&.series_id.to_i64!), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.tenant_id), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.resource_id), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.service_name), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.metric_name), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.metric_type), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.unit), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.attributes_json), pool: pool)
            cols << Arrow::Utf8ViewArray.from_values(entries.map(&.resource_attributes_json), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.first_seen_ns), pool: pool)
            cols << Arrow::Int64Array.from_values(entries.map(&.last_seen_ns), pool: pool)
            Arrow::RecordBatch.new(SCHEMA, cols)
          rescue ex
            cols.each(&.release)
            raise ex
          end
        end
      end

      # :nodoc:
      protected def snapshot_filtered(
        allowed_tenants : Set(String)?,
        allowed_metrics : Set(String)?,
      ) : Array(SeriesEntry)
        @mutex.read do
          if allowed_tenants && allowed_tenants.empty?
            return [] of SeriesEntry
          end
          if allowed_metrics && allowed_metrics.empty?
            return [] of SeriesEntry
          end

          buckets = [] of TenantBucket
          if tids = allowed_tenants
            tids.each do |tid|
              if b = @tenants[tid]?
                buckets << b
              end
            end
          else
            @tenants.each_value { |b| buckets << b }
          end

          out = [] of SeriesEntry
          if metrics = allowed_metrics
            buckets.each do |bucket|
              metrics.each do |mname|
                if sids = bucket.inverted[{"__name__", mname}]?
                  sids.each do |sid|
                    if e = bucket.entries[sid]?
                      out << e
                    end
                  end
                end
              end
            end
          else
            buckets.each { |bucket| out.concat(bucket.entries.values) }
          end
          out
        end
      end

      # Evicts all entries in `bucket` with `last_seen_ns < cutoff_ns` under caller-held write lock.
      private def evict_bucket_unlocked(bucket : TenantBucket, cutoff_ns : Int64) : Int64
        stale_ids = [] of UInt64
        bucket.entries.each do |sid, entry|
          stale_ids << sid if entry.last_seen_ns < cutoff_ns
        end
        stale_ids.each do |sid|
          bucket.remove(sid)
          @by_id.delete(sid)
        end
        stale_ids.size.to_i64
      end

      # Evaluates exact `{label, value}` equality matchers against `bucket`'s inverted postings.
      private def match_bucket_unlocked(
        bucket : TenantBucket,
        eq_matchers : Array({String, String}),
      ) : Array(SeriesEntry)
        return bucket.entries.values if eq_matchers.empty?

        # Pick posting sets for every equality matcher and intersect starting from smallest
        sets = Array(Set(UInt64)).new(eq_matchers.size)
        eq_matchers.each do |(k, v)|
          s = bucket.inverted[{k, v}]?
          return [] of SeriesEntry unless s
          sets << s
        end
        sets.sort_by!(&.size)

        smallest = sets[0]
        out = [] of SeriesEntry
        smallest.each do |sid|
          matched = true
          i = 1
          while i < sets.size
            unless sets[i].includes?(sid)
              matched = false
              break
            end
            i += 1
          end
          if matched
            if e = bucket.entries[sid]?
              out << e
            end
          end
        end
        out
      end

      # Evaluates arbitrary `LabelMatcher` predicates (`=`, `!=`, `=~`, `!~`) against `bucket`
      # using inverted postings intersection/union plus residual filtering.
      private def match_bucket_full_unlocked(
        bucket : TenantBucket,
        matchers : Array(LabelMatcher),
      ) : Array(SeriesEntry)
        return bucket.entries.values if matchers.empty?

        # 1. Resolve positive posting sets for `=` (non-empty) and selective `=~`
        #    (where regex does not match empty string) by scanning distinct label values!
        positive_sets = [] of Set(UInt64)
        # Union groups from regex matchers: each element is {total_estimated_size, array_of_posting_sets}
        regex_unions = [] of {Int32, Array(Set(UInt64))}
        residual = [] of LabelMatcher

        matchers.each do |m|
          case m.op
          when .eq?
            if m.value.empty?
              residual << m
            else
              s = bucket.inverted[{m.name, m.value}]?
              return [] of SeriesEntry unless s
              positive_sets << s
            end
          when .regex?
            re = m.regex || ::Regex.new("\\A(?:#{m.value})\\z")
            if re.matches?("")
              # Missing labels also match -> evaluate as residual filter (or skip if matches everything)
              residual << m unless m.value == ".*" || m.value == ".+"
            else
              val_counts = bucket.label_values[m.name]?
              return [] of SeriesEntry unless val_counts
              matched_sets = [] of Set(UInt64)
              est_size = 0
              val_counts.each_key do |val|
                if re.matches?(val)
                  if ps = bucket.inverted[{m.name, val}]?
                    matched_sets << ps
                    est_size += ps.size
                  end
                end
              end
              return [] of SeriesEntry if matched_sets.empty?
              if matched_sets.size == 1
                positive_sets << matched_sets[0]
              else
                regex_unions << {est_size, matched_sets}
              end
            end
          when .neq?
            residual << m
          when .not_regex?
            re = m.regex || ::Regex.new("\\A(?:#{m.value})\\z")
            if re.matches?("")
              # Label must exist and NOT match regex
              val_counts = bucket.label_values[m.name]?
              return [] of SeriesEntry unless val_counts
              matched_sets = [] of Set(UInt64)
              est_size = 0
              val_counts.each_key do |val|
                unless re.matches?(val)
                  if ps = bucket.inverted[{m.name, val}]?
                    matched_sets << ps
                    est_size += ps.size
                  end
                end
              end
              return [] of SeriesEntry if matched_sets.empty?
              if matched_sets.size == 1
                positive_sets << matched_sets[0]
              else
                regex_unions << {est_size, matched_sets}
              end
            else
              residual << m
            end
          end
        end

        # 2. Pick the smallest candidate source (either smallest exact posting set or smallest regex union)
        positive_sets.sort_by!(&.size)
        regex_unions.sort_by!(&.[0])

        smallest_pos = positive_sets.first?.try(&.size) || Int32::MAX
        smallest_reg = regex_unions.first?.try(&.[0]) || Int32::MAX

        results = [] of SeriesEntry
        if smallest_pos == Int32::MAX && smallest_reg == Int32::MAX
          # No positive index constraints (e.g. only `!=` matchers) -> scan bucket directly under lock
          bucket.entries.each_value do |entry|
            if residual_matches?(entry.cached_labels, residual)
              results << entry
            end
          end
          return results
        end

        if smallest_reg < smallest_pos
          # Drive iteration from the smallest regex union. Because each series has
          # at most one value per label name, posting sets for distinct values of
          # the same label are pairwise disjoint — zero dedup set needed!
          driver_sets = regex_unions[0][1]
          other_unions = regex_unions.size > 1 ? regex_unions[1..] : nil

          driver_sets.each do |ps|
            ps.each do |sid|
              next unless in_all_sets?(sid, positive_sets, 0)
              next if other_unions && !in_all_unions?(sid, other_unions)
              if entry = bucket.entries[sid]?
                if residual.empty? || residual_matches?(entry.cached_labels, residual)
                  results << entry
                end
              end
            end
          end
        else
          # Drive iteration from the smallest exact posting set
          driver = positive_sets[0]
          driver.each do |sid|
            next unless in_all_sets?(sid, positive_sets, 1)
            next if !regex_unions.empty? && !in_all_unions?(sid, regex_unions)
            if entry = bucket.entries[sid]?
              if residual.empty? || residual_matches?(entry.cached_labels, residual)
                results << entry
              end
            end
          end
        end

        results
      end

      # Returns `true` if `sid` is present in every posting set from `start_idx` onward.
      @[AlwaysInline]
      private def in_all_sets?(sid : UInt64, sets : Array(Set(UInt64)), start_idx : Int32) : Bool
        i = start_idx
        while i < sets.size
          return false unless sets[i].includes?(sid)
          i += 1
        end
        true
      end

      # Returns `true` if `sid` appears in at least one posting set of every regex union group.
      @[AlwaysInline]
      private def in_all_unions?(sid : UInt64, unions : Array({Int32, Array(Set(UInt64))})) : Bool
        unions.each do |(_, group)|
          found = false
          group.each do |ps|
            if ps.includes?(sid)
              found = true
              break
            end
          end
          return false unless found
        end
        true
      end

      # Evaluates all unindexed `residual` label matchers against `labels`.
      @[AlwaysInline]
      private def residual_matches?(labels : Hash(String, String), residual : Array(LabelMatcher)) : Bool
        residual.each do |m|
          return false unless m.matches?(labels)
        end
        true
      end

      # Intersects all equality and `IN`-list string filter values on `col_name` across `filters`.
      private def intersect_string_filters(filters : Array(LogicalExpr), col_name : String) : Set(String)?
        allowed : Set(String)? = nil
        filters.each do |expr|
          expr.split_conjuncts.each do |conj|
            if vals = extract_string_filter(conj, col_name)
              if cur = allowed
                allowed = cur & vals
              else
                allowed = vals
              end
            end
          end
        end
        allowed
      end

      # Extracts an allowed set of string literals for `col_name` from an equality or `IN` predicate.
      private def extract_string_filter(expr : LogicalExpr, col_name : String) : Set(String)?
        case expr
        when BinaryExpr
          return nil unless expr.op.eq?
          if expr.left.is_a?(ColumnExpr) && expr.left.as(ColumnExpr).name == col_name && expr.right.is_a?(LiteralExpr)
            if s = expr.right.as(LiteralExpr).value.value.as?(String)
              return Set{s}
            end
          elsif expr.right.is_a?(ColumnExpr) && expr.right.as(ColumnExpr).name == col_name && expr.left.is_a?(LiteralExpr)
            if s = expr.left.as(LiteralExpr).value.value.as?(String)
              return Set{s}
            end
          end
        when InListExpr
          return nil if expr.negated?
          if expr.expr.is_a?(ColumnExpr) && expr.expr.as(ColumnExpr).name == col_name
            vals = Set(String).new
            expr.list.each do |item|
              return nil unless item.is_a?(LiteralExpr)
              if s = item.value.value.as?(String)
                vals.add(s)
              else
                return nil
              end
            end
            return vals
          end
        end
        nil
      end
    end
  end
end
