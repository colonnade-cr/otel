require "digest/sha256"
require "json"
require "set"
require "sync"
require "queryflow-metrics"
require "./otlp_proto"
require "./profiles"
require "./series_store"

module QueryFlow
  module Otel
    # Configuration for the pre-storage PII Redaction / Scrubbing Processor.
    struct PiiRedactionConfig
      # Default sensitive attribute keys (matched case-insensitively or by dot-suffix)
      # whose values are replaced with `replacement`.
      DEFAULT_REDACTED_KEYS = [
        "password", "passwd", "secret", "token", "access_token", "refresh_token",
        "api_key", "apikey", "authorization", "cookie", "set-cookie",
        "credit_card", "card_number", "cvv", "ssn", "social_security",
      ]

      # Default regular expressions scrubbing emails, US SSNs, credit card numbers, and Bearer tokens.
      DEFAULT_PATTERNS = [
        # Email addresses
        /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/,
        # US SSN (NNN-NN-NNNN)
        /\b\d{3}-\d{2}-\d{4}\b/,
        # Credit card numbers (13-19 digits with optional spaces/dashes)
        /\b(?:\d[ -]*?){13,19}\b/,
        # Bearer tokens
        /\bBearer\s+[A-Za-z0-9\-._~+\/]+=*/i,
      ]

      # Lowercased set of sensitive attribute key names to redact unconditionally.
      getter redacted_keys : Set(String)
      # Regular expressions scrubbed from string values, log bodies, and status messages.
      getter patterns : Array(Regex)
      # Replacement placeholder inserted for redacted keys and pattern matches.
      getter replacement : String

      # Creates a new `PiiRedactionConfig` with custom `redacted_keys`, `patterns`, and `replacement`.
      def initialize(
        redacted_keys : Enumerable(String) = DEFAULT_REDACTED_KEYS,
        @patterns : Array(Regex) = DEFAULT_PATTERNS,
        @replacement : String = "[REDACTED]",
      )
        @redacted_keys = Set(String).new
        redacted_keys.each { |k| @redacted_keys.add(k.downcase) }
      end
    end

    # Scrubs sensitive keys and regex-matched PII from span/log/metric/profile
    # attributes, resource attributes, and log bodies prior to storage.
    #
    # ```
    # redactor = QueryFlow::Otel::PiiRedactor.new
    # clean = redactor.redact_string("contact alice@example.com")
    # # => "contact [REDACTED]"
    # ```
    class PiiRedactor
      # Active redaction rules and replacement configuration.
      getter config : PiiRedactionConfig

      # Creates a new `PiiRedactor` with the given `config`.
      def initialize(@config : PiiRedactionConfig = PiiRedactionConfig.new)
      end

      # Replaces all matches of `config.patterns` within `text` with `config.replacement`.
      def redact_string(text : String) : String
        return text if text.empty? || @config.patterns.empty?
        out = text
        @config.patterns.each do |re|
          out = out.gsub(re, @config.replacement)
        end
        out
      end

      # Recursively scrubs sensitive keys and regex matches from a JSON attributes string.
      def redact_attributes_json(raw : String) : String
        return raw if raw.empty? || raw == "{}"
        parsed = JSON.parse(raw)
        redacted = redact_json_any(parsed)
        redacted.to_json
      rescue JSON::ParseException
        redact_string(raw)
      end

      # Returns a copy of `span` with attributes, resource/scope attributes,
      # status message, and event names/attributes redacted.
      def redact_span(span : OtelSpan) : OtelSpan
        redacted_events = span.events.map do |ev|
          OtelSpanEvent.new(
            time_unix_nano: ev.time_unix_nano,
            name: redact_string(ev.name),
            attributes_json: redact_attributes_json(ev.attributes_json),
            dropped_attributes_count: ev.dropped_attributes_count,
          )
        end

        OtelSpan.new(
          start_time_unix_nano: span.start_time_unix_nano,
          end_time_unix_nano: span.end_time_unix_nano,
          duration_ns: span.duration_ns,
          service_name: span.service_name,
          trace_id: span.trace_id,
          span_id: span.span_id,
          parent_span_id: span.parent_span_id,
          name: span.name,
          status_code: span.status_code,
          attributes_json: redact_attributes_json(span.attributes_json),
          status_message: redact_string(span.status_message),
          trace_state: span.trace_state,
          flags: span.flags,
          kind: span.kind,
          events: redacted_events,
          links: span.links,
          schema_url: span.schema_url,
          dropped_attributes_count: span.dropped_attributes_count,
          dropped_events_count: span.dropped_events_count,
          dropped_links_count: span.dropped_links_count,
          resource_attributes_json: redact_attributes_json(span.resource_attributes_json),
          scope_name: span.scope_name,
          scope_version: span.scope_version,
          scope_attributes_json: redact_attributes_json(span.scope_attributes_json),
          tenant_id: span.tenant_id,
        )
      end

      # Returns a copy of `log` with body, `body_json`, attributes, and resource attributes redacted.
      def redact_log(log : OtelLogRecord) : OtelLogRecord
        new_body = redact_string(log.body)
        new_body_json = log.body_type == "string" ? new_body.to_json : redact_attributes_json(log.body_json)
        OtelLogRecord.new(
          time_unix_nano: log.time_unix_nano,
          severity_number: log.severity_number,
          severity_text: log.severity_text,
          service_name: log.service_name,
          body: new_body,
          trace_id: log.trace_id,
          span_id: log.span_id,
          attributes_json: redact_attributes_json(log.attributes_json),
          observed_time_unix_nano: log.observed_time_unix_nano,
          body_type: log.body_type,
          body_json: new_body_json,
          event_name: log.event_name,
          trace_flags: log.trace_flags,
          dropped_attributes_count: log.dropped_attributes_count,
          schema_url: log.schema_url,
          resource_attributes_json: redact_attributes_json(log.resource_attributes_json),
          scope_name: log.scope_name,
          scope_version: log.scope_version,
          tenant_id: log.tenant_id,
        )
      end

      # Returns a copy of `pt` with attributes, metadata, and resource attributes redacted.
      def redact_metric(pt : OtelMetricPoint) : OtelMetricPoint
        OtelMetricPoint.new(
          time_unix_nano: pt.time_unix_nano,
          service_name: pt.service_name,
          name: pt.name,
          metric_type: pt.metric_type,
          value: pt.value,
          unit: pt.unit,
          attributes_json: redact_attributes_json(pt.attributes_json),
          start_time_unix_nano: pt.start_time_unix_nano,
          aggregation_temporality: pt.aggregation_temporality,
          is_monotonic: pt.is_monotonic?,
          flags: pt.flags,
          description: pt.description,
          metadata_json: redact_attributes_json(pt.metadata_json),
          count: pt.count,
          sum: pt.sum,
          min: pt.min,
          max: pt.max,
          bucket_counts: pt.bucket_counts,
          explicit_bounds: pt.explicit_bounds,
          scale: pt.scale,
          zero_count: pt.zero_count,
          zero_threshold: pt.zero_threshold,
          positive_offset: pt.positive_offset,
          positive_bucket_counts: pt.positive_bucket_counts,
          negative_offset: pt.negative_offset,
          negative_bucket_counts: pt.negative_bucket_counts,
          quantile_values: pt.quantile_values,
          exemplars: pt.exemplars,
          resource_attributes_json: redact_attributes_json(pt.resource_attributes_json),
          scope_name: pt.scope_name,
          scope_version: pt.scope_version,
          schema_url: pt.schema_url,
          tenant_id: pt.tenant_id,
        )
      end

      # Returns a copy of `sample` with attributes and resource attributes redacted.
      def redact_profile(sample : OtelProfileSample) : OtelProfileSample
        OtelProfileSample.new(
          time_unix_nano: sample.time_unix_nano,
          duration_nano: sample.duration_nano,
          service_name: sample.service_name,
          profile_id: sample.profile_id,
          sample_type: sample.sample_type,
          sample_types_json: sample.sample_types_json,
          values: sample.values,
          timestamps_unix_nano: sample.timestamps_unix_nano,
          period_type: sample.period_type,
          period: sample.period,
          stack_trace: sample.stack_trace,
          frames_json: sample.frames_json,
          trace_id: sample.trace_id,
          span_id: sample.span_id,
          attributes_json: redact_attributes_json(sample.attributes_json),
          resource_attributes_json: redact_attributes_json(sample.resource_attributes_json),
          tenant_id: sample.tenant_id,
        )
      end

      # In-place redaction operating directly on parsed `OtelSpan` structs without
      # allocating a second array or re-encoding protobuf payloads.
      def redact_spans(spans : Array(OtelSpan)) : Array(OtelSpan)
        spans.map! { |sp| redact_span(sp) }
        spans
      end

      # In-place redaction operating directly on parsed `OtelLogRecord` structs
      # without allocating a second array or re-encoding protobuf payloads.
      def redact_logs(records : Array(OtelLogRecord)) : Array(OtelLogRecord)
        records.map! { |rec| redact_log(rec) }
        records
      end

      # In-place redaction operating directly on parsed `OtelMetricPoint` structs.
      def redact_metrics(points : Array(OtelMetricPoint)) : Array(OtelMetricPoint)
        points.map! { |pt| redact_metric(pt) }
        points
      end

      # In-place redaction operating directly on parsed `OtelProfileSample` structs.
      def redact_profiles(samples : Array(OtelProfileSample)) : Array(OtelProfileSample)
        samples.map! { |s| redact_profile(s) }
        samples
      end

      # Returns `true` if `key` (or its final dot-delimited segment) is in `config.redacted_keys`.
      private def key_sensitive?(key : String) : Bool
        low = key.downcase
        return true if @config.redacted_keys.includes?(low)
        # Also match suffix segment after '.' (e.g., "http.request.header.authorization", "db.password")
        if idx = low.rindex('.')
          return true if @config.redacted_keys.includes?(low[(idx + 1)..])
        end
        false
      end

      # Recursively walks a parsed `JSON::Any` value, replacing sensitive keys and regex matches.
      private def redact_json_any(val : JSON::Any) : JSON::Any
        case raw = val.raw
        when String
          JSON::Any.new(redact_string(raw))
        when Array(JSON::Any)
          JSON::Any.new(raw.map { |e| redact_json_any(e) })
        when Hash(String, JSON::Any)
          result = {} of String => JSON::Any
          raw.each do |k, v|
            if key_sensitive?(k)
              result[k] = JSON::Any.new(@config.replacement)
            else
              result[k] = redact_json_any(v)
            end
          end
          JSON::Any.new(result)
        else
          val
        end
      end
    end

    # Configuration for `TailSampler` trace-level sampling policies.
    struct TailSamplerConfig
      # Whether traces containing at least one error span (`status_code == 2`) are always retained.
      getter? keep_errors : Bool
      # Minimum trace duration in nanoseconds above which traces are always retained (`0` disables).
      getter latency_threshold_ns : Int64
      # Deterministic probabilistic sampling rate in `0.0..1.0` applied to healthy fast traces.
      getter sample_rate : Float64
      # How long spans for a trace are buffered before making a sampling decision.
      getter decision_wait : Time::Span
      # Global maximum number of concurrently buffered traces across all tenants.
      getter max_traces : Int32
      # Per-tenant maximum number of concurrently buffered traces for noisy-neighbor isolation.
      getter max_traces_per_tenant : Int32

      # Creates a new `TailSamplerConfig`.
      # Raises `ArgumentError` if `sample_rate` is outside `0.0..1.0` or capacity limits are `< 1`.
      def initialize(
        @keep_errors : Bool = true,
        @latency_threshold_ns : Int64 = 0_i64,
        @sample_rate : Float64 = 1.0,
        @decision_wait : Time::Span = 5.seconds,
        @max_traces : Int32 = 10_000,
        max_traces_per_tenant : Int32? = nil,
      )
        raise ArgumentError.new("sample_rate must be in 0.0..1.0") if @sample_rate < 0.0 || @sample_rate > 1.0
        raise ArgumentError.new("max_traces must be >= 1") if @max_traces < 1
        per_tenant = max_traces_per_tenant || @max_traces
        raise ArgumentError.new("max_traces_per_tenant must be >= 1") if per_tenant < 1
        @max_traces_per_tenant = per_tenant
      end
    end

    # Stateful, per-tenant isolated tail-based trace sampler assembling spans by
    # `{tenant_id, trace_id}` with:
    # - 100% retention of traces containing any error span (`status_code == 2`)
    # - 100% retention of traces exceeding `latency_threshold_ns`
    # - Deterministic probabilistic sampling (`sample_rate`) for healthy traces
    # - Per-tenant `max_traces_per_tenant` isolation caps (a bursty tenant can never
    #   evict another tenant's buffered traces)
    # - O(1) FIFO `Deque` expiry queue ordered by insertion/expiry timestamp
    #
    # ```
    # sampler = QueryFlow::Otel::TailSampler.new(
    #   QueryFlow::Otel::TailSamplerConfig.new(keep_errors: true, sample_rate: 0.1)
    # )
    # sampler.add_spans([QueryFlow::Otel::OtelSpan.new(trace_id: "abcd", status_code: 2)])
    # kept = sampler.flush_all
    # ```
    class TailSampler
      # Composite key `{tenant_id, trace_id}` isolating buffered traces per tenant.
      alias TraceKey = {String, String}

      # Internal per-trace span assembly buffer tracking error status and duration bounds.
      private class TraceBuffer
        # Owning tenant identifier for this trace.
        getter tenant_id : String
        # Trace identifier grouping buffered spans.
        getter trace_id : String
        # Wall-clock timestamp when the first span of this trace arrived.
        getter first_seen : Time
        # Accumulated spans belonging to this trace.
        getter spans : Array(OtelSpan)
        # Whether any buffered span reported `status_code == 2` (error).
        property has_error : Bool = false
        # Earliest non-zero span start timestamp observed in nanoseconds.
        property min_start_ns : Int64 = Int64::MAX
        # Latest span end timestamp observed in nanoseconds.
        property max_end_ns : Int64 = 0_i64
        # Maximum individual span duration observed in nanoseconds.
        property max_span_duration_ns : Int64 = 0_i64

        # Creates a new `TraceBuffer` for `{tenant_id, trace_id}` first observed at `first_seen`.
        def initialize(@tenant_id : String, @trace_id : String, @first_seen : Time)
          @spans = [] of OtelSpan
        end

        # Appends `span` to the buffer and updates error and latency tracking bounds.
        def add(span : OtelSpan) : Nil
          @spans << span
          @has_error = true if span.status_code == 2
          @min_start_ns = span.start_time_unix_nano if span.start_time_unix_nano > 0 && span.start_time_unix_nano < @min_start_ns
          @max_end_ns = span.end_time_unix_nano if span.end_time_unix_nano > @max_end_ns
          @max_span_duration_ns = span.duration_ns if span.duration_ns > @max_span_duration_ns
        end

        # Returns the effective trace duration in nanoseconds (maximum of end-to-end span
        # envelope and longest single span).
        def effective_duration_ns : Int64
          trace_dur = (@max_end_ns > @min_start_ns && @min_start_ns < Int64::MAX) ? (@max_end_ns - @min_start_ns) : 0_i64
          Math.max(trace_dur, @max_span_duration_ns)
        end
      end

      # Active tail-sampling policy configuration.
      getter config : TailSamplerConfig

      @mutex = Sync::Mutex.new
      @buffers = {} of TraceKey => TraceBuffer
      @tenant_queues = {} of String => Deque(TraceKey)
      @tenant_counts = {} of String => Int32
      @expiry_queue = Deque({Time, TraceKey}).new
      @kept_traces = Atomic(Int64).new(0_i64)
      @dropped_traces = Atomic(Int64).new(0_i64)

      # Creates a new `TailSampler` configured with `config`.
      def initialize(@config : TailSamplerConfig = TailSamplerConfig.new)
      end

      # Returns the cumulative number of traces retained after sampling decisions.
      def kept_traces : Int64
        @kept_traces.get
      end

      # Returns the cumulative number of traces dropped after sampling decisions.
      def dropped_traces : Int64
        @dropped_traces.get
      end

      # Returns the number of traces currently awaiting a decision (for `tenant_id`,
      # or globally when `nil`).
      def buffered_trace_count(tenant_id : String? = nil) : Int32
        @mutex.synchronize do
          if tid = tenant_id
            @tenant_counts[tid]? || 0
          else
            @buffers.size
          end
        end
      end

      # Adds spans to tenant-isolated trace assembly buffers. Returns any spans
      # immediately decided due to per-tenant/global capacity eviction or expired
      # `decision_wait` (O(1) amortized via FIFO `Deque`).
      def add_spans(spans : Array(OtelSpan), now : Time = Time.utc) : Array(OtelSpan)
        emitted = [] of OtelSpan
        @mutex.synchronize do
          spans.each do |sp|
            tenant = sp.tenant_id.empty? ? "default" : sp.tenant_id
            tid = sp.trace_id.empty? ? "anon:#{sp.span_id}" : sp.trace_id
            key = {tenant, tid}
            buf = @buffers[key]?
            unless buf
              # Enforce per-tenant cap first so one bursty tenant never evicts another tenant
              while (@tenant_counts[tenant]? || 0) >= @config.max_traces_per_tenant
                break unless evict_oldest_for_tenant_unlocked(tenant, emitted)
              end

              # Enforce global cap fairly by evicting from the tenant with the largest footprint
              while @buffers.size >= @config.max_traces
                victim_tenant = largest_tenant_unlocked(tenant)
                break unless victim_tenant
                break unless evict_oldest_for_tenant_unlocked(victim_tenant, emitted)
              end

              buf = TraceBuffer.new(tenant, tid, now)
              @buffers[key] = buf
              tq = @tenant_queues[tenant] ||= Deque(TraceKey).new
              tq.push(key)
              @tenant_counts[tenant] = (@tenant_counts[tenant]? || 0) + 1
              enqueue_expiry_unlocked(now, key)
            end
            buf.add(sp)
          end

          flush_expired_unlocked(now, emitted)
        end
        emitted
      end

      # Decides and emits all buffered traces whose `decision_wait` TTL has elapsed.
      def flush_expired(now : Time = Time.utc) : Array(OtelSpan)
        emitted = [] of OtelSpan
        @mutex.synchronize do
          flush_expired_unlocked(now, emitted)
        end
        emitted
      end

      # Forces a sampling decision on every currently buffered trace.
      def flush_all : Array(OtelSpan)
        emitted = [] of OtelSpan
        @mutex.synchronize do
          @buffers.each_value { |buf| decide_and_collect(buf, emitted) }
          @buffers.clear
          @tenant_queues.clear
          @tenant_counts.clear
          @expiry_queue.clear
        end
        emitted
      end

      # Inserts `{first_seen, key}` into the FIFO expiry `Deque` in O(1) for the
      # normal monotonic timestamp case (preserving ordering even if out-of-order
      # timestamps are supplied in tests).
      private def enqueue_expiry_unlocked(first_seen : Time, key : TraceKey) : Nil
        if @expiry_queue.empty? || @expiry_queue.last[0] <= first_seen
          @expiry_queue.push({first_seen, key})
          return
        end
        # Rare out-of-order timestamp: insert in sorted position from the tail
        tmp = [] of {Time, TraceKey}
        while !@expiry_queue.empty? && @expiry_queue.last[0] > first_seen
          tmp << @expiry_queue.pop
        end
        @expiry_queue.push({first_seen, key})
        tmp.reverse_each { |item| @expiry_queue.push(item) }
      end

      # O(1) amortized FIFO expiry check — stops at the first non-expired trace.
      private def flush_expired_unlocked(now : Time, emitted : Array(OtelSpan)) : Nil
        wait = @config.decision_wait
        while !@expiry_queue.empty?
          first_seen, key = @expiry_queue.first
          buf = @buffers[key]?
          if buf.nil? || buf.first_seen != first_seen
            # Entry was already evicted; discard stale queue node in O(1)
            @expiry_queue.shift
            next
          end
          break if (now - first_seen) < wait
          @expiry_queue.shift
          remove_buffer_unlocked(key, emitted)
        end
      end

      # Evicts and decides the oldest buffered trace belonging to `tenant`, returning `true` if one was evicted.
      private def evict_oldest_for_tenant_unlocked(tenant : String, emitted : Array(OtelSpan)) : Bool
        tq = @tenant_queues[tenant]?
        return false unless tq
        while !tq.empty?
          oldest_key = tq.shift
          if @buffers.has_key?(oldest_key)
            remove_buffer_unlocked(oldest_key, emitted)
            return true
          end
        end
        @tenant_queues.delete(tenant) if tq.empty?
        false
      end

      # Returns the tenant currently holding the most buffered traces (or `fallback` if none).
      private def largest_tenant_unlocked(fallback : String) : String?
        best_tenant : String? = nil
        best_count = 0
        @tenant_counts.each do |t, cnt|
          if cnt > best_count
            best_count = cnt
            best_tenant = t
          end
        end
        best_tenant || (@tenant_counts.has_key?(fallback) ? fallback : nil)
      end

      # Removes the trace buffer for `key`, updates per-tenant counts, and evaluates its sampling decision.
      private def remove_buffer_unlocked(key : TraceKey, emitted : Array(OtelSpan)) : Nil
        if buf = @buffers.delete(key)
          tenant = key[0]
          if cnt = @tenant_counts[tenant]?
            if cnt <= 1
              @tenant_counts.delete(tenant)
              @tenant_queues.delete(tenant)
            else
              @tenant_counts[tenant] = cnt - 1
            end
          end
          decide_and_collect(buf, emitted)
        end
      end

      # Applies `#keep_trace?` to `buf`, updating kept/dropped counters and appending kept spans to `emitted`.
      private def decide_and_collect(buf : TraceBuffer, emitted : Array(OtelSpan)) : Nil
        if keep_trace?(buf)
          @kept_traces.add(1_i64)
          emitted.concat(buf.spans)
        else
          @dropped_traces.add(1_i64)
        end
      end

      # Evaluates error, latency threshold, and deterministic SHA-256 hash-based sampling rules for `buf`.
      private def keep_trace?(buf : TraceBuffer) : Bool
        return true if @config.keep_errors? && buf.has_error
        return true if @config.latency_threshold_ns > 0_i64 && buf.effective_duration_ns >= @config.latency_threshold_ns
        return true if @config.sample_rate >= 1.0
        return false if @config.sample_rate <= 0.0

        # Deterministic hash of trace_id in [0.0, 1.0)
        digest = Digest::SHA256.digest(buf.trace_id)
        val = IO::ByteFormat::BigEndian.decode(UInt64, digest[0, 8])
        ratio = val.to_f64 / UInt64::MAX.to_f64
        ratio < @config.sample_rate
      end
    end

    # Result of passing a signal batch through `Pipeline`.
    struct PipelineResult
      # Number of records accepted by the pipeline and downstream hub.
      getter accepted : Int64
      # Number of records rejected (e.g. due to series cardinality caps or closed hub).
      getter rejected : Int64
      # Diagnostic error message describing why records were rejected, if any.
      getter error_message : String

      # Creates a new `PipelineResult` with accepted/rejected counts and optional `error_message`.
      def initialize(@accepted : Int64 = 0_i64, @rejected : Int64 = 0_i64, @error_message : String = "")
      end

      # Returns an OTLP `ExportPartialSuccess` when any items were rejected or an
      # error message is present, or `nil` for full success.
      def partial_success : ExportPartialSuccess?
        return nil if @rejected <= 0_i64 && @error_message.empty?
        ExportPartialSuccess.new(@rejected, @error_message)
      end
    end

    # Composable pre-storage telemetry ingest pipeline supporting PII redaction,
    # tail-based trace sampling, active series cardinality tracking (`SeriesStore`),
    # and forwarding into an `OtelIngestHub`.
    #
    # ```
    # hub = QueryFlow::Otel::OtelIngestHub.new
    # pipeline = QueryFlow::Otel::Pipeline.new(
    #   hub,
    #   redactor: QueryFlow::Otel::PiiRedactor.new,
    #   tail_sampler: QueryFlow::Otel::TailSampler.new,
    #   series_store: QueryFlow::Otel::SeriesStore.new,
    # )
    # result = pipeline.process_logs([QueryFlow::Otel::OtelLogRecord.new(body: "user@example.com")])
    # hub.close
    # ```
    class Pipeline
      # Downstream `OtelIngestHub` receiving processed batches.
      getter hub : OtelIngestHub
      # Optional `PiiRedactor` applied before sampling/storage.
      getter redactor : PiiRedactor?
      # Optional `TailSampler` buffering and deciding traces before hub ingestion.
      getter tail_sampler : TailSampler?
      # Optional `SeriesStore` enforcing per-tenant active series cardinality caps.
      getter series_store : SeriesStore?

      # Creates a new `Pipeline` feeding `hub` with optional redaction, tail sampling, and series tracking.
      def initialize(
        @hub : OtelIngestHub,
        @redactor : PiiRedactor? = nil,
        @tail_sampler : TailSampler? = nil,
        @series_store : SeriesStore? = nil,
      )
      end

      # Runs PII redaction (if configured) on `records` and pushes them to `hub`.
      def process_logs(records : Array(OtelLogRecord)) : PipelineResult
        return PipelineResult.new if records.empty?
        processed = if r = @redactor
                      records.map { |rec| r.redact_log(rec) }
                    else
                      records
                    end
        accepted = @hub.push_logs(processed)
        PipelineResult.new(accepted: accepted, rejected: processed.size.to_i64 - accepted)
      end

      # Runs PII redaction and series cardinality checks (if configured) on `points`
      # and pushes accepted points to `hub`.
      def process_metrics(points : Array(OtelMetricPoint)) : PipelineResult
        return PipelineResult.new if points.empty?
        processed = if r = @redactor
                      points.map { |pt| r.redact_metric(pt) }
                    else
                      points
                    end

        accepted_points = [] of OtelMetricPoint
        rejected = 0_i64
        err_msg = ""

        if store = @series_store
          processed.each do |pt|
            if store.record(pt, raise_on_cap: false)
              accepted_points << pt
            else
              rejected += 1_i64
              err_msg = "Series cardinality cap exceeded for tenant #{pt.tenant_id}" if err_msg.empty?
            end
          end
        else
          accepted_points = processed
        end

        pushed = accepted_points.empty? ? 0_i64 : @hub.push_metrics(accepted_points)
        PipelineResult.new(accepted: pushed, rejected: rejected, error_message: err_msg)
      end

      # Runs PII redaction and tail-based sampling (if configured) on `spans`,
      # forwarding decided spans to `hub`.
      def process_traces(spans : Array(OtelSpan), now : Time = Time.utc) : PipelineResult
        return PipelineResult.new if spans.empty?
        processed = if r = @redactor
                      spans.map { |sp| r.redact_span(sp) }
                    else
                      spans
                    end

        if sampler = @tail_sampler
          decided = sampler.add_spans(processed, now)
          @hub.push_traces(decided) unless decided.empty?
          PipelineResult.new(accepted: processed.size.to_i64)
        else
          pushed = @hub.push_traces(processed)
          PipelineResult.new(accepted: pushed, rejected: processed.size.to_i64 - pushed)
        end
      end

      # Flushes expired (or all, when `all: true`) buffered traces from `tail_sampler`
      # into `hub`, returning the number of spans pushed.
      def flush_traces(now : Time = Time.utc, all : Bool = false) : Int64
        sampler = @tail_sampler
        return 0_i64 unless sampler
        decided = all ? sampler.flush_all : sampler.flush_expired(now)
        decided.empty? ? 0_i64 : @hub.push_traces(decided)
      end

      # Runs PII redaction (if configured) on `samples` and pushes them to `hub`.
      def process_profiles(samples : Array(OtelProfileSample)) : PipelineResult
        return PipelineResult.new if samples.empty?
        processed = if r = @redactor
                      samples.map { |s| r.redact_profile(s) }
                    else
                      samples
                    end
        pushed = @hub.push_profiles(processed)
        PipelineResult.new(accepted: pushed, rejected: processed.size.to_i64 - pushed)
      end

      # Zero-re-encode helper: redacts `OtelSpan` structs in-place without
      # protobuf re-encoding or intermediate array copies.
      def redact_spans(spans : Array(OtelSpan)) : Array(OtelSpan)
        return spans if spans.empty?
        if r = @redactor
          r.redact_spans(spans)
        end
        spans
      end

      # Zero-re-encode helper: redacts `OtelLogRecord` structs in-place without
      # protobuf re-encoding or intermediate array copies.
      def redact_logs(records : Array(OtelLogRecord)) : Array(OtelLogRecord)
        return records if records.empty?
        if r = @redactor
          r.redact_logs(records)
        end
        records
      end

      # Zero-re-encode helper: redacts `OtelMetricPoint` structs in-place.
      def redact_metrics(points : Array(OtelMetricPoint)) : Array(OtelMetricPoint)
        return points if points.empty?
        if r = @redactor
          r.redact_metrics(points)
        end
        points
      end

      # Zero-re-encode helper: redacts `OtelProfileSample` structs in-place.
      def redact_profiles(samples : Array(OtelProfileSample)) : Array(OtelProfileSample)
        return samples if samples.empty?
        if r = @redactor
          r.redact_profiles(samples)
        end
        samples
      end

      # Zero-re-encode trace pipeline helper: redacts `spans` in-place and passes
      # them through `tail_sampler` (when configured), returning decided spans directly
      # as parsed `OtelSpan` structs for immediate storage ingestion.
      def filter_spans(spans : Array(OtelSpan), now : Time = Time.utc) : Array(OtelSpan)
        return spans if spans.empty?
        redact_spans(spans)
        if sampler = @tail_sampler
          sampler.add_spans(spans, now)
        else
          spans
        end
      end
    end
  end
end
