require "queryflow-engine"
require "./otlp_proto"
require "./profiles"
require "./series_store"

module QueryFlow
  module Otel
    # Standard QueryFlow columnar schema for OpenTelemetry logs (`otel_logs`).
    LOGS_SCHEMA = Arrow::Schema.new([
      Arrow::Field.new("time_unix_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("severity_number", Arrow::DataType.int32, nullable: false),
      Arrow::Field.new("severity_text", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("service_name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("body", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("trace_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("span_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("attributes_json", Arrow::DataType.utf8_view, nullable: false),
    ])

    # Standard QueryFlow columnar schema for OpenTelemetry metrics (`otel_metrics`).
    METRICS_SCHEMA = Arrow::Schema.new([
      Arrow::Field.new("time_unix_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("service_name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("metric_type", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("value", Arrow::DataType.float64, nullable: false),
      Arrow::Field.new("unit", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("attributes_json", Arrow::DataType.utf8_view, nullable: false),
    ])

    # Standard QueryFlow columnar schema for OpenTelemetry traces (`otel_traces`).
    TRACES_SCHEMA = Arrow::Schema.new([
      Arrow::Field.new("start_time_unix_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("end_time_unix_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("duration_ns", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("service_name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("trace_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("span_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("parent_span_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("status_code", Arrow::DataType.int32, nullable: false),
      Arrow::Field.new("attributes_json", Arrow::DataType.utf8_view, nullable: false),
    ])

    # Standard QueryFlow columnar schema for OpenTelemetry / pprof profiles (`otel_profiles`).
    PROFILES_SCHEMA = Arrow::Schema.new([
      Arrow::Field.new("time_unix_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("duration_nano", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("service_name", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("profile_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("sample_type", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("value", Arrow::DataType.int64, nullable: false),
      Arrow::Field.new("values_json", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("stack_trace", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("trace_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("span_id", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("attributes_json", Arrow::DataType.utf8_view, nullable: false),
      Arrow::Field.new("tenant_id", Arrow::DataType.utf8_view, nullable: false),
    ])

    # Encodes canonical OpenTelemetry records into off-GC QueryFlow `RecordBatch`es
    # with exception-safe column cleanup so no off-GC buffers can leak.
    #
    # ```
    # pool = Arrow::MemoryPool.new
    # batch = QueryFlow::Otel::OtelBatchEncoder.encode_logs(
    #   [QueryFlow::Otel::OtelLogRecord.new(service_name: "api", body: "started")],
    #   pool: pool,
    # )
    # batch.release
    # ```
    module OtelBatchEncoder
      extend self

      # Encodes `records` into an `Arrow::RecordBatch` conforming to `LOGS_SCHEMA`.
      def encode_logs(
        records : Array(OtelLogRecord),
        pool : Arrow::MemoryPool = Arrow::MemoryPool.default,
      ) : Arrow::RecordBatch
        cols = Array(Arrow::ColumnArray).new(8)
        begin
          cols << Arrow::Int64Array.from_values(records.map(&.time_unix_nano), pool: pool)
          cols << Arrow::Int32Array.from_values(records.map(&.severity_number), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.severity_text), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.service_name), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.body), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.trace_id), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.span_id), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(records.map(&.attributes_json), pool: pool)
          Arrow::RecordBatch.new(LOGS_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
          raise ex
        end
      end

      # Encodes `points` into an `Arrow::RecordBatch` conforming to `METRICS_SCHEMA`.
      def encode_metrics(
        points : Array(OtelMetricPoint),
        pool : Arrow::MemoryPool = Arrow::MemoryPool.default,
      ) : Arrow::RecordBatch
        cols = Array(Arrow::ColumnArray).new(7)
        begin
          cols << Arrow::Int64Array.from_values(points.map(&.time_unix_nano), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(points.map(&.service_name), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(points.map(&.name), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(points.map(&.metric_type), pool: pool)
          cols << Arrow::Float64Array.from_values(points.map(&.value), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(points.map(&.unit), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(points.map(&.attributes_json), pool: pool)
          Arrow::RecordBatch.new(METRICS_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
          raise ex
        end
      end

      # Encodes `spans` into an `Arrow::RecordBatch` conforming to `TRACES_SCHEMA`
      # using direct off-GC `Utf8View` builders with consecutive-duplicate deduplication.
      def encode_traces(
        spans : Array(OtelSpan),
        pool : Arrow::MemoryPool = Arrow::MemoryPool.default,
      ) : Arrow::RecordBatch
        n = spans.size
        start_buf : Arrow::AlignedBuffer? = nil
        end_buf : Arrow::AlignedBuffer? = nil
        dur_buf : Arrow::AlignedBuffer? = nil
        status_buf : Arrow::AlignedBuffer? = nil
        svc_views : Arrow::AlignedBuffer? = nil
        svc_data : Arrow::BufferBuilder? = nil
        tid_views : Arrow::AlignedBuffer? = nil
        tid_data : Arrow::BufferBuilder? = nil
        sid_views : Arrow::AlignedBuffer? = nil
        sid_data : Arrow::BufferBuilder? = nil
        psid_views : Arrow::AlignedBuffer? = nil
        psid_data : Arrow::BufferBuilder? = nil
        name_views : Arrow::AlignedBuffer? = nil
        name_data : Arrow::BufferBuilder? = nil
        attr_views : Arrow::AlignedBuffer? = nil
        attr_data : Arrow::BufferBuilder? = nil

        begin
          start_buf = Arrow::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          end_buf = Arrow::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          dur_buf = Arrow::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          status_buf = Arrow::AlignedBuffer.allocate(n.to_i64 * sizeof(Int32), pool: pool, zero: false)

          view_bytes = n.to_i64 * sizeof(Arrow::StringView)
          svc_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          tid_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          sid_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          psid_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          name_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          attr_views = Arrow::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)

          start_ptr = start_buf.as_ptr(Int64)
          end_ptr = end_buf.as_ptr(Int64)
          dur_ptr = dur_buf.as_ptr(Int64)
          status_ptr = status_buf.as_ptr(Int32)

          svc_vptr = svc_views.as_ptr(Arrow::StringView)
          tid_vptr = tid_views.as_ptr(Arrow::StringView)
          sid_vptr = sid_views.as_ptr(Arrow::StringView)
          psid_vptr = psid_views.as_ptr(Arrow::StringView)
          name_vptr = name_views.as_ptr(Arrow::StringView)
          attr_vptr = attr_views.as_ptr(Arrow::StringView)

          # Track last String object identity for consecutive duplicate dedup in Utf8View data buffers
          prev_svc : String? = nil
          prev_svc_view = Arrow::StringView.new
          prev_tid : String? = nil
          prev_tid_view = Arrow::StringView.new
          prev_name : String? = nil
          prev_name_view = Arrow::StringView.new
          prev_attr : String? = nil
          prev_attr_view = Arrow::StringView.new

          spans_ptr = spans.to_unsafe
          n.times do |i|
            sp = spans_ptr[i]
            start_ptr[i] = sp.start_time_unix_nano
            end_ptr[i] = sp.end_time_unix_nano
            dur_ptr[i] = sp.duration_ns
            status_ptr[i] = sp.status_code

            # service_name (heavily repeated across consecutive spans!)
            s = sp.service_name
            if prev_svc.same?(s)
              svc_vptr[i] = prev_svc_view
            else
              slen = s.bytesize
              v = if slen <= Arrow::StringView::INLINE_MAX_LEN
                    Arrow::StringView.make_inline(s.to_unsafe, slen)
                  else
                    db = svc_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 4), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(s.to_unsafe, slen)
                    Arrow::StringView.make_outline(s.to_unsafe, slen, 0, off)
                  end
              svc_vptr[i] = v
              prev_svc = s
              prev_svc_view = v
            end

            # trace_id
            t = sp.trace_id
            if prev_tid.same?(t)
              tid_vptr[i] = prev_tid_view
            else
              tlen = t.bytesize
              v = if tlen <= Arrow::StringView::INLINE_MAX_LEN
                    Arrow::StringView.make_inline(t.to_unsafe, tlen)
                  else
                    db = tid_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 32), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(t.to_unsafe, tlen)
                    Arrow::StringView.make_outline(t.to_unsafe, tlen, 0, off)
                  end
              tid_vptr[i] = v
              prev_tid = t
              prev_tid_view = v
            end

            # span_id
            sid = sp.span_id
            sidlen = sid.bytesize
            if sidlen <= Arrow::StringView::INLINE_MAX_LEN
              sid_vptr[i] = Arrow::StringView.make_inline(sid.to_unsafe, sidlen)
            else
              db = sid_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 16), pool: pool)
              off = db.byte_length.to_i32
              db.append_bytes(sid.to_unsafe, sidlen)
              sid_vptr[i] = Arrow::StringView.make_outline(sid.to_unsafe, sidlen, 0, off)
            end

            # parent_span_id
            psid = sp.parent_span_id
            psidlen = psid.bytesize
            if psidlen <= Arrow::StringView::INLINE_MAX_LEN
              psid_vptr[i] = Arrow::StringView.make_inline(psid.to_unsafe, psidlen)
            else
              db = psid_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 16), pool: pool)
              off = db.byte_length.to_i32
              db.append_bytes(psid.to_unsafe, psidlen)
              psid_vptr[i] = Arrow::StringView.make_outline(psid.to_unsafe, psidlen, 0, off)
            end

            # name
            nm = sp.name
            if prev_name.same?(nm)
              name_vptr[i] = prev_name_view
            else
              nmlen = nm.bytesize
              v = if nmlen <= Arrow::StringView::INLINE_MAX_LEN
                    Arrow::StringView.make_inline(nm.to_unsafe, nmlen)
                  else
                    db = name_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 24), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(nm.to_unsafe, nmlen)
                    Arrow::StringView.make_outline(nm.to_unsafe, nmlen, 0, off)
                  end
              name_vptr[i] = v
              prev_name = nm
              prev_name_view = v
            end

            # attributes_json
            aj = sp.attributes_json
            if prev_attr.same?(aj)
              attr_vptr[i] = prev_attr_view
            else
              ajlen = aj.bytesize
              v = if ajlen <= Arrow::StringView::INLINE_MAX_LEN
                    Arrow::StringView.make_inline(aj.to_unsafe, ajlen)
                  else
                    db = attr_data ||= Arrow::BufferBuilder.new(Math.max(256, n * 64), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(aj.to_unsafe, ajlen)
                    Arrow::StringView.make_outline(aj.to_unsafe, ajlen, 0, off)
                  end
              attr_vptr[i] = v
              prev_attr = aj
              prev_attr_view = v
            end
          end

          cols = Array(Arrow::ColumnArray).new(10)
          cols << Arrow::Int64Array.new(start_buf, n, nil)
          start_buf = nil
          cols << Arrow::Int64Array.new(end_buf, n, nil)
          end_buf = nil
          cols << Arrow::Int64Array.new(dur_buf, n, nil)
          dur_buf = nil

          svc_bufs = svc_data ? [svc_data.finish] : [] of Arrow::AlignedBuffer
          svc_data = nil
          cols << Arrow::Utf8ViewArray.new(svc_views, svc_bufs, n, nil)
          svc_views = nil

          tid_bufs = tid_data ? [tid_data.finish] : [] of Arrow::AlignedBuffer
          tid_data = nil
          cols << Arrow::Utf8ViewArray.new(tid_views, tid_bufs, n, nil)
          tid_views = nil

          sid_bufs = sid_data ? [sid_data.finish] : [] of Arrow::AlignedBuffer
          sid_data = nil
          cols << Arrow::Utf8ViewArray.new(sid_views, sid_bufs, n, nil)
          sid_views = nil

          psid_bufs = psid_data ? [psid_data.finish] : [] of Arrow::AlignedBuffer
          psid_data = nil
          cols << Arrow::Utf8ViewArray.new(psid_views, psid_bufs, n, nil)
          psid_views = nil

          name_bufs = name_data ? [name_data.finish] : [] of Arrow::AlignedBuffer
          name_data = nil
          cols << Arrow::Utf8ViewArray.new(name_views, name_bufs, n, nil)
          name_views = nil

          cols << Arrow::Int32Array.new(status_buf, n, nil)
          status_buf = nil

          attr_bufs = attr_data ? [attr_data.finish] : [] of Arrow::AlignedBuffer
          attr_data = nil
          cols << Arrow::Utf8ViewArray.new(attr_views, attr_bufs, n, nil)
          attr_views = nil

          Arrow::RecordBatch.new(TRACES_SCHEMA, cols)
        rescue ex
          start_buf.try(&.release)
          end_buf.try(&.release)
          dur_buf.try(&.release)
          status_buf.try(&.release)
          svc_views.try(&.release)
          svc_data.try(&.release)
          tid_views.try(&.release)
          tid_data.try(&.release)
          sid_views.try(&.release)
          sid_data.try(&.release)
          psid_views.try(&.release)
          psid_data.try(&.release)
          name_views.try(&.release)
          name_data.try(&.release)
          attr_views.try(&.release)
          attr_data.try(&.release)
          raise ex
        end
      end

      # Encodes `samples` into an `Arrow::RecordBatch` conforming to `PROFILES_SCHEMA`.
      def encode_profiles(
        samples : Array(OtelProfileSample),
        pool : Arrow::MemoryPool = Arrow::MemoryPool.default,
      ) : Arrow::RecordBatch
        cols = Array(Arrow::ColumnArray).new(12)
        begin
          cols << Arrow::Int64Array.from_values(samples.map(&.time_unix_nano), pool: pool)
          cols << Arrow::Int64Array.from_values(samples.map(&.duration_nano), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.service_name), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.profile_id), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.sample_type), pool: pool)
          cols << Arrow::Int64Array.from_values(samples.map(&.value), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.values_json), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.stack_trace), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.trace_id), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.span_id), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.attributes_json), pool: pool)
          cols << Arrow::Utf8ViewArray.from_values(samples.map(&.tenant_id), pool: pool)
          Arrow::RecordBatch.new(PROFILES_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
          raise ex
        end
      end
    end

    # Physical source plan for `OtelStreamTable` that reports `Boundedness::Unbounded`
    # while live ingestion is open and transitions to `Boundedness::Bounded` once
    # `OtelIngestHub#finish` seals the stream.
    class OtelChannelSourceExec < ExecutionPlan
      # Output schema of this scan (projected when `projection` is specified).
      getter schema : Arrow::Schema
      # Underlying bounded `Channel(StreamMessage)` supplying `RecordBatch`es.
      getter channel : Channel(StreamMessage)
      # Optional column projection indices applied to the full table schema.
      getter projection : Array(Int32)?
      # Optional row limit pushed down from a `LIMIT` clause.
      getter fetch : Int64?

      @full_schema : Arrow::Schema
      @hub : OtelIngestHub

      # Creates a physical channel source plan reading from `channel` under `hub`.
      def initialize(
        @full_schema : Arrow::Schema,
        @channel : Channel(StreamMessage),
        @hub : OtelIngestHub,
        @projection : Array(Int32)? = nil,
        @fetch : Int64? = nil,
      )
        @schema = if proj = @projection
                    @full_schema.project(proj)
                  else
                    @full_schema
                  end
      end

      # Returns `Boundedness::Bounded` when `fetch` is set or the hub is finished,
      # otherwise `Boundedness::Unbounded`.
      def boundedness : Boundedness
        (@fetch || @hub.finished?) ? Boundedness::Bounded : Boundedness::Unbounded
      end

      # Returns an empty array because a channel source is a leaf execution plan.
      def children : Array(ExecutionPlan)
        [] of ExecutionPlan
      end

      # Executes this plan for `partition` and returns a `RecordBatchStream` reading
      # from the underlying ingest channel.
      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        Physical::ChannelSourceExec.new(@full_schema, @channel, @projection, @fetch).execute(partition, context)
      end

      # Writes a human-readable physical plan description to `io` for `EXPLAIN`.
      def describe(io : IO, indent : Int32 = 0) : Nil
        parts = ["OtelChannelSourceExec: mode=#{boundedness}"]
        if proj = @projection
          parts << "projection=[#{proj.join(", ")}]"
        end
        if f = @fetch
          parts << "fetch=#{f}"
        end
        write_line(io, indent, parts.join(' '))
      end
    end

    # Streaming `TableProvider` backed by a bounded `Channel(StreamMessage)` owned
    # by an `OtelIngestHub`.
    class OtelStreamTable
      include TableProvider

      # Columnar Arrow schema exposed by this streaming table.
      getter schema : Arrow::Schema
      # Underlying bounded stream channel receiving `RecordBatch`es and watermarks.
      getter channel : Channel(StreamMessage)

      @hub : OtelIngestHub

      # Creates a new `OtelStreamTable` backed by `channel` and owned by `hub`.
      def initialize(
        @schema : Arrow::Schema,
        @channel : Channel(StreamMessage),
        @hub : OtelIngestHub,
      )
      end

      # Returns `Boundedness::Bounded` once `hub` has finished, otherwise `Boundedness::Unbounded`.
      def boundedness : Boundedness
        @hub.finished? ? Boundedness::Bounded : Boundedness::Unbounded
      end

      # Builds an `OtelChannelSourceExec` physical scan plan for this table.
      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        OtelChannelSourceExec.new(@schema, @channel, @hub, projection, fetch)
      end
    end

    # Manages bounded streaming channels for `otel_logs`, `otel_metrics`,
    # `otel_traces`, and `otel_profiles`, registers tables on any `QueryFlow::Session`,
    # and guarantees deterministic off-GC `RecordBatch` release on shutdown.
    #
    # ```
    # hub = QueryFlow::Otel::OtelIngestHub.new
    # session = QueryFlow::Session.new
    # hub.register_tables(session)
    # hub.push_logs([QueryFlow::Otel::OtelLogRecord.new(service_name: "api", body: "ok")])
    # hub.finish
    # batches = session.collect(session.sql("SELECT service_name, body FROM otel_logs"))
    # batches.each(&.release)
    # hub.close
    # ```
    class OtelIngestHub
      # Off-GC `Arrow::MemoryPool` used to allocate encoded `RecordBatch`es.
      getter pool : Arrow::MemoryPool
      # Maximum number of buffered `StreamMessage` items per signal channel.
      getter channel_capacity : Int32
      # Bounded streaming channel backing `otel_logs`.
      getter logs_channel : Channel(StreamMessage)
      # Bounded streaming channel backing `otel_metrics`.
      getter metrics_channel : Channel(StreamMessage)
      # Bounded streaming channel backing `otel_traces`.
      getter traces_channel : Channel(StreamMessage)
      # Bounded streaming channel backing `otel_profiles`.
      getter profiles_channel : Channel(StreamMessage)
      # Optional `SeriesStore` automatically updated on `#push_metrics` and registered as `otel_series`.
      getter series_store : SeriesStore?

      @finished = Atomic(Bool).new(false)
      @closed = Atomic(Bool).new(false)
      @logs_ingested = Atomic(Int64).new(0_i64)
      @metrics_ingested = Atomic(Int64).new(0_i64)
      @traces_ingested = Atomic(Int64).new(0_i64)
      @profiles_ingested = Atomic(Int64).new(0_i64)

      # Creates a new `OtelIngestHub` with bounded signal channels of size `channel_capacity`.
      # Raises `ArgumentError` if `channel_capacity < 1`.
      def initialize(
        @pool : Arrow::MemoryPool = Arrow::MemoryPool.default,
        @channel_capacity : Int32 = 128,
        @series_store : SeriesStore? = nil,
      )
        raise ArgumentError.new("channel_capacity must be >= 1") if @channel_capacity < 1
        @logs_channel = Channel(StreamMessage).new(@channel_capacity)
        @metrics_channel = Channel(StreamMessage).new(@channel_capacity)
        @traces_channel = Channel(StreamMessage).new(@channel_capacity)
        @profiles_channel = Channel(StreamMessage).new(@channel_capacity)
      end

      # Returns `true` once `#finish` or `#close` has been called.
      def finished? : Bool
        @finished.get
      end

      # Returns `true` once `#close` (or `#release`) has drained and closed all channels.
      def closed? : Bool
        @closed.get
      end

      # Returns the cumulative number of log rows pushed into the hub.
      def logs_ingested : Int64
        @logs_ingested.get
      end

      # Returns the cumulative number of metric datapoint rows pushed into the hub.
      def metrics_ingested : Int64
        @metrics_ingested.get
      end

      # Returns the cumulative number of trace span rows pushed into the hub.
      def traces_ingested : Int64
        @traces_ingested.get
      end

      # Returns the cumulative number of profile sample rows pushed into the hub.
      def profiles_ingested : Int64
        @profiles_ingested.get
      end

      # Registers `otel_logs`, `otel_metrics`, `otel_traces`, `otel_profiles`,
      # and (when configured) `otel_series` onto `session`.
      def register_tables(
        session : Session,
        logs_table : String = "otel_logs",
        metrics_table : String = "otel_metrics",
        traces_table : String = "otel_traces",
        profiles_table : String = "otel_profiles",
        series_table : String = "otel_series",
      ) : Nil
        session.register_table(logs_table, OtelStreamTable.new(LOGS_SCHEMA, @logs_channel, self))
        session.register_table(metrics_table, OtelStreamTable.new(METRICS_SCHEMA, @metrics_channel, self))
        session.register_table(traces_table, OtelStreamTable.new(TRACES_SCHEMA, @traces_channel, self))
        session.register_table(profiles_table, OtelStreamTable.new(PROFILES_SCHEMA, @profiles_channel, self))
        if store = @series_store
          session.register_table(series_table, store)
        end
      end

      # Encodes and pushes `records` to the logs stream, returning the number of rows accepted.
      def push_logs(records : Array(OtelLogRecord)) : Int64
        return 0_i64 if records.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_logs(records, @pool)
        push_logs(batch)
      end

      # Pushes a pre-encoded `RecordBatch` to the logs stream, taking ownership of `batch`
      # (releasing it if the hub is already finished or closed). Returns rows accepted.
      def push_logs(batch : Arrow::RecordBatch) : Int64
        rows = batch.row_count.to_i64
        if rows == 0_i64
          batch.release
          return 0_i64
        end
        if send_batch(@logs_channel, batch)
          @logs_ingested.add(rows)
          rows
        else
          0_i64
        end
      end

      # Records series metadata (when `series_store` is attached), encodes `points`, and
      # pushes them to the metrics stream. Returns the number of rows accepted.
      def push_metrics(points : Array(OtelMetricPoint)) : Int64
        return 0_i64 if points.empty? || @finished.get || @closed.get
        if store = @series_store
          points.each { |pt| store.record(pt, raise_on_cap: false) }
        end
        batch = OtelBatchEncoder.encode_metrics(points, @pool)
        push_metrics(batch)
      end

      # Pushes a pre-encoded `RecordBatch` to the metrics stream, taking ownership of `batch`.
      # Returns the number of rows accepted.
      def push_metrics(batch : Arrow::RecordBatch) : Int64
        rows = batch.row_count.to_i64
        if rows == 0_i64
          batch.release
          return 0_i64
        end
        if send_batch(@metrics_channel, batch)
          @metrics_ingested.add(rows)
          rows
        else
          0_i64
        end
      end

      # Encodes and pushes `spans` to the traces stream, returning the number of rows accepted.
      def push_traces(spans : Array(OtelSpan)) : Int64
        return 0_i64 if spans.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_traces(spans, @pool)
        push_traces(batch)
      end

      # Pushes a pre-encoded `RecordBatch` to the traces stream, taking ownership of `batch`.
      # Returns the number of rows accepted.
      def push_traces(batch : Arrow::RecordBatch) : Int64
        rows = batch.row_count.to_i64
        if rows == 0_i64
          batch.release
          return 0_i64
        end
        if send_batch(@traces_channel, batch)
          @traces_ingested.add(rows)
          rows
        else
          0_i64
        end
      end

      # Encodes and pushes `samples` to the profiles stream, returning the number of rows accepted.
      def push_profiles(samples : Array(OtelProfileSample)) : Int64
        return 0_i64 if samples.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_profiles(samples, @pool)
        push_profiles(batch)
      end

      # Pushes a pre-encoded `RecordBatch` to the profiles stream, taking ownership of `batch`.
      # Returns the number of rows accepted.
      def push_profiles(batch : Arrow::RecordBatch) : Int64
        rows = batch.row_count.to_i64
        if rows == 0_i64
          batch.release
          return 0_i64
        end
        if send_batch(@profiles_channel, batch)
          @profiles_ingested.add(rows)
          rows
        else
          0_i64
        end
      end

      # Broadcasts a streaming `Watermark` at `timestamp_ns` (nanoseconds since Unix epoch)
      # to all signal channels.
      def push_watermark(timestamp_ns : Int64) : Nil
        push_watermark(Watermark.new(timestamp_ns))
      end

      # Broadcasts `watermark` to all active signal channels.
      def push_watermark(watermark : Watermark) : Nil
        return if @finished.get || @closed.get
        each_channel do |ch|
          begin
            ch.send(watermark)
          rescue Channel::ClosedError
          end
        end
      end

      # Marks ingestion complete so streaming tables transition to `Boundedness::Bounded`
      # and emits `EndOfStream` before closing channels. Pass `drain: true` to immediately
      # close and release any unconsumed queued batches.
      def finish(drain : Bool = false) : Nil
        already_finished = @finished.swap(true)
        if drain
          close
          return
        end
        return if already_finished

        each_channel do |ch|
          begin
            select
            when ch.send(EndOfStream.new)
            else
            end
          rescue Channel::ClosedError
          end
          ch.close
        end
      end

      # Closes all signal channels and drains/releases any unconsumed off-GC `RecordBatch`es.
      # Safe to call multiple times.
      def close : Nil
        @finished.set(true)
        return if @closed.swap(true)

        each_channel do |ch|
          ch.close
          drain_channel(ch)
        end
      end

      # Alias for `#close`, releasing all queued off-GC `RecordBatch`es.
      def release : Nil
        close
      end

      # Yields each of the four signal channels (logs, metrics, traces, profiles).
      private def each_channel(& : Channel(StreamMessage) ->) : Nil
        yield @logs_channel
        yield @metrics_channel
        yield @traces_channel
        yield @profiles_channel
      end

      # Sends `batch` onto `ch`, releasing its off-GC memory and returning `false`
      # if the hub is already finished or closed.
      private def send_batch(ch : Channel(StreamMessage), batch : Arrow::RecordBatch) : Bool
        if @finished.get || @closed.get
          batch.release
          return false
        end

        begin
          ch.send(batch)
          true
        rescue Channel::ClosedError
          batch.release
          false
        end
      end

      # Drains any remaining queued messages from `ch` and releases off-GC `RecordBatch` buffers.
      private def drain_channel(ch : Channel(StreamMessage)) : Nil
        while (queued = ch.receive?)
          queued.release if queued.is_a?(Arrow::RecordBatch)
        end
      end
    end
  end
end
