require "querious-engine"
require "./otlp_proto"
require "./profiles"
require "./series_store"

module Querious
  module Otel
    # Standard Querious columnar schema for OpenTelemetry logs (`otel_logs`).
    LOGS_SCHEMA = Columnar::Schema.new([
      Columnar::Field.new("time_unix_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("severity_number", Columnar::DataType.int32, nullable: false),
      Columnar::Field.new("severity_text", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("service_name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("body", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("trace_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("span_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("attributes_json", Columnar::DataType.utf8_view, nullable: false),
    ])

    # Standard Querious columnar schema for OpenTelemetry metrics (`otel_metrics`).
    METRICS_SCHEMA = Columnar::Schema.new([
      Columnar::Field.new("time_unix_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("service_name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("metric_type", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("value", Columnar::DataType.float64, nullable: false),
      Columnar::Field.new("unit", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("attributes_json", Columnar::DataType.utf8_view, nullable: false),
    ])

    # Standard Querious columnar schema for OpenTelemetry traces (`otel_traces`).
    TRACES_SCHEMA = Columnar::Schema.new([
      Columnar::Field.new("start_time_unix_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("end_time_unix_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("duration_ns", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("service_name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("trace_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("span_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("parent_span_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("status_code", Columnar::DataType.int32, nullable: false),
      Columnar::Field.new("attributes_json", Columnar::DataType.utf8_view, nullable: false),
    ])

    # Standard Querious columnar schema for OpenTelemetry / pprof profiles (`otel_profiles`).
    PROFILES_SCHEMA = Columnar::Schema.new([
      Columnar::Field.new("time_unix_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("duration_nano", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("service_name", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("profile_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("sample_type", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("value", Columnar::DataType.int64, nullable: false),
      Columnar::Field.new("values_json", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("stack_trace", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("trace_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("span_id", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("attributes_json", Columnar::DataType.utf8_view, nullable: false),
      Columnar::Field.new("tenant_id", Columnar::DataType.utf8_view, nullable: false),
    ])

    # Encodes canonical OpenTelemetry records into off-GC Querious `RecordBatch`es
    # with exception-safe column cleanup so no off-GC buffers can leak.
    module OtelBatchEncoder
      extend self

      def encode_logs(
        records : Array(OtelLogRecord),
        pool : Columnar::MemoryPool = Columnar::MemoryPool.default,
      ) : Columnar::RecordBatch
        cols = Array(Columnar::ColumnArray).new(8)
        begin
          cols << Columnar::Int64Array.from_values(records.map(&.time_unix_nano), pool: pool)
          cols << Columnar::Int32Array.from_values(records.map(&.severity_number), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.severity_text), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.service_name), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.body), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.trace_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.span_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(records.map(&.attributes_json), pool: pool)
          Columnar::RecordBatch.new(LOGS_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
          raise ex
        end
      end

      def encode_metrics(
        points : Array(OtelMetricPoint),
        pool : Columnar::MemoryPool = Columnar::MemoryPool.default,
      ) : Columnar::RecordBatch
        cols = Array(Columnar::ColumnArray).new(7)
        begin
          cols << Columnar::Int64Array.from_values(points.map(&.time_unix_nano), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(points.map(&.service_name), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(points.map(&.name), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(points.map(&.metric_type), pool: pool)
          cols << Columnar::Float64Array.from_values(points.map(&.value), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(points.map(&.unit), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(points.map(&.attributes_json), pool: pool)
          Columnar::RecordBatch.new(METRICS_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
          raise ex
        end
      end

      def encode_traces(
        spans : Array(OtelSpan),
        pool : Columnar::MemoryPool = Columnar::MemoryPool.default,
      ) : Columnar::RecordBatch
        n = spans.size
        start_buf : Columnar::AlignedBuffer? = nil
        end_buf : Columnar::AlignedBuffer? = nil
        dur_buf : Columnar::AlignedBuffer? = nil
        status_buf : Columnar::AlignedBuffer? = nil
        svc_views : Columnar::AlignedBuffer? = nil
        svc_data : Columnar::BufferBuilder? = nil
        tid_views : Columnar::AlignedBuffer? = nil
        tid_data : Columnar::BufferBuilder? = nil
        sid_views : Columnar::AlignedBuffer? = nil
        sid_data : Columnar::BufferBuilder? = nil
        psid_views : Columnar::AlignedBuffer? = nil
        psid_data : Columnar::BufferBuilder? = nil
        name_views : Columnar::AlignedBuffer? = nil
        name_data : Columnar::BufferBuilder? = nil
        attr_views : Columnar::AlignedBuffer? = nil
        attr_data : Columnar::BufferBuilder? = nil

        begin
          start_buf = Columnar::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          end_buf = Columnar::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          dur_buf = Columnar::AlignedBuffer.allocate(n.to_i64 * sizeof(Int64), pool: pool, zero: false)
          status_buf = Columnar::AlignedBuffer.allocate(n.to_i64 * sizeof(Int32), pool: pool, zero: false)

          view_bytes = n.to_i64 * sizeof(Columnar::StringView)
          svc_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          tid_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          sid_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          psid_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          name_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)
          attr_views = Columnar::AlignedBuffer.allocate(view_bytes, pool: pool, zero: false)

          start_ptr = start_buf.as_ptr(Int64)
          end_ptr = end_buf.as_ptr(Int64)
          dur_ptr = dur_buf.as_ptr(Int64)
          status_ptr = status_buf.as_ptr(Int32)

          svc_vptr = svc_views.as_ptr(Columnar::StringView)
          tid_vptr = tid_views.as_ptr(Columnar::StringView)
          sid_vptr = sid_views.as_ptr(Columnar::StringView)
          psid_vptr = psid_views.as_ptr(Columnar::StringView)
          name_vptr = name_views.as_ptr(Columnar::StringView)
          attr_vptr = attr_views.as_ptr(Columnar::StringView)

          # Track last String object identity for consecutive duplicate dedup in Utf8View data buffers
          prev_svc : String? = nil
          prev_svc_view = Columnar::StringView.new
          prev_tid : String? = nil
          prev_tid_view = Columnar::StringView.new
          prev_name : String? = nil
          prev_name_view = Columnar::StringView.new
          prev_attr : String? = nil
          prev_attr_view = Columnar::StringView.new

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
              v = if slen <= Columnar::StringView::INLINE_MAX_LEN
                    Columnar::StringView.make_inline(s.to_unsafe, slen)
                  else
                    db = svc_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 4), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(s.to_unsafe, slen)
                    Columnar::StringView.make_outline(s.to_unsafe, slen, 0, off)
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
              v = if tlen <= Columnar::StringView::INLINE_MAX_LEN
                    Columnar::StringView.make_inline(t.to_unsafe, tlen)
                  else
                    db = tid_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 32), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(t.to_unsafe, tlen)
                    Columnar::StringView.make_outline(t.to_unsafe, tlen, 0, off)
                  end
              tid_vptr[i] = v
              prev_tid = t
              prev_tid_view = v
            end

            # span_id
            sid = sp.span_id
            sidlen = sid.bytesize
            if sidlen <= Columnar::StringView::INLINE_MAX_LEN
              sid_vptr[i] = Columnar::StringView.make_inline(sid.to_unsafe, sidlen)
            else
              db = sid_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 16), pool: pool)
              off = db.byte_length.to_i32
              db.append_bytes(sid.to_unsafe, sidlen)
              sid_vptr[i] = Columnar::StringView.make_outline(sid.to_unsafe, sidlen, 0, off)
            end

            # parent_span_id
            psid = sp.parent_span_id
            psidlen = psid.bytesize
            if psidlen <= Columnar::StringView::INLINE_MAX_LEN
              psid_vptr[i] = Columnar::StringView.make_inline(psid.to_unsafe, psidlen)
            else
              db = psid_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 16), pool: pool)
              off = db.byte_length.to_i32
              db.append_bytes(psid.to_unsafe, psidlen)
              psid_vptr[i] = Columnar::StringView.make_outline(psid.to_unsafe, psidlen, 0, off)
            end

            # name
            nm = sp.name
            if prev_name.same?(nm)
              name_vptr[i] = prev_name_view
            else
              nmlen = nm.bytesize
              v = if nmlen <= Columnar::StringView::INLINE_MAX_LEN
                    Columnar::StringView.make_inline(nm.to_unsafe, nmlen)
                  else
                    db = name_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 24), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(nm.to_unsafe, nmlen)
                    Columnar::StringView.make_outline(nm.to_unsafe, nmlen, 0, off)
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
              v = if ajlen <= Columnar::StringView::INLINE_MAX_LEN
                    Columnar::StringView.make_inline(aj.to_unsafe, ajlen)
                  else
                    db = attr_data ||= Columnar::BufferBuilder.new(Math.max(256, n * 64), pool: pool)
                    off = db.byte_length.to_i32
                    db.append_bytes(aj.to_unsafe, ajlen)
                    Columnar::StringView.make_outline(aj.to_unsafe, ajlen, 0, off)
                  end
              attr_vptr[i] = v
              prev_attr = aj
              prev_attr_view = v
            end
          end

          cols = Array(Columnar::ColumnArray).new(10)
          cols << Columnar::Int64Array.new(start_buf, n, nil)
          start_buf = nil
          cols << Columnar::Int64Array.new(end_buf, n, nil)
          end_buf = nil
          cols << Columnar::Int64Array.new(dur_buf, n, nil)
          dur_buf = nil

          svc_bufs = svc_data ? [svc_data.finish] : [] of Columnar::AlignedBuffer
          svc_data = nil
          cols << Columnar::Utf8ViewArray.new(svc_views, svc_bufs, n, nil)
          svc_views = nil

          tid_bufs = tid_data ? [tid_data.finish] : [] of Columnar::AlignedBuffer
          tid_data = nil
          cols << Columnar::Utf8ViewArray.new(tid_views, tid_bufs, n, nil)
          tid_views = nil

          sid_bufs = sid_data ? [sid_data.finish] : [] of Columnar::AlignedBuffer
          sid_data = nil
          cols << Columnar::Utf8ViewArray.new(sid_views, sid_bufs, n, nil)
          sid_views = nil

          psid_bufs = psid_data ? [psid_data.finish] : [] of Columnar::AlignedBuffer
          psid_data = nil
          cols << Columnar::Utf8ViewArray.new(psid_views, psid_bufs, n, nil)
          psid_views = nil

          name_bufs = name_data ? [name_data.finish] : [] of Columnar::AlignedBuffer
          name_data = nil
          cols << Columnar::Utf8ViewArray.new(name_views, name_bufs, n, nil)
          name_views = nil

          cols << Columnar::Int32Array.new(status_buf, n, nil)
          status_buf = nil

          attr_bufs = attr_data ? [attr_data.finish] : [] of Columnar::AlignedBuffer
          attr_data = nil
          cols << Columnar::Utf8ViewArray.new(attr_views, attr_bufs, n, nil)
          attr_views = nil

          Columnar::RecordBatch.new(TRACES_SCHEMA, cols)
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

      def encode_profiles(
        samples : Array(OtelProfileSample),
        pool : Columnar::MemoryPool = Columnar::MemoryPool.default,
      ) : Columnar::RecordBatch
        cols = Array(Columnar::ColumnArray).new(12)
        begin
          cols << Columnar::Int64Array.from_values(samples.map(&.time_unix_nano), pool: pool)
          cols << Columnar::Int64Array.from_values(samples.map(&.duration_nano), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.service_name), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.profile_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.sample_type), pool: pool)
          cols << Columnar::Int64Array.from_values(samples.map(&.value), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.values_json), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.stack_trace), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.trace_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.span_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.attributes_json), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(samples.map(&.tenant_id), pool: pool)
          Columnar::RecordBatch.new(PROFILES_SCHEMA, cols)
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
      getter schema : Columnar::Schema
      getter channel : Channel(StreamMessage)
      getter projection : Array(Int32)?
      getter fetch : Int64?

      @full_schema : Columnar::Schema
      @hub : OtelIngestHub

      def initialize(
        @full_schema : Columnar::Schema,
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

      def boundedness : Boundedness
        (@fetch || @hub.finished?) ? Boundedness::Bounded : Boundedness::Unbounded
      end

      def children : Array(ExecutionPlan)
        [] of ExecutionPlan
      end

      def execute(partition : Int32, context : TaskContext) : RecordBatchStream
        Physical::ChannelSourceExec.new(@full_schema, @channel, @projection, @fetch).execute(partition, context)
      end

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

      getter schema : Columnar::Schema
      getter channel : Channel(StreamMessage)

      @hub : OtelIngestHub

      def initialize(
        @schema : Columnar::Schema,
        @channel : Channel(StreamMessage),
        @hub : OtelIngestHub,
      )
      end

      def boundedness : Boundedness
        @hub.finished? ? Boundedness::Bounded : Boundedness::Unbounded
      end

      def scan(
        projection : Array(Int32)?,
        filters : Array(LogicalExpr),
        fetch : Int64?,
      ) : ExecutionPlan
        OtelChannelSourceExec.new(@schema, @channel, @hub, projection, fetch)
      end
    end

    # Manages bounded streaming channels for `otel_logs`, `otel_metrics`,
    # `otel_traces`, and `otel_profiles`, registers tables on any `Querious::Session`,
    # and guarantees deterministic off-GC `RecordBatch` release on shutdown.
    class OtelIngestHub
      getter pool : Columnar::MemoryPool
      getter channel_capacity : Int32
      getter logs_channel : Channel(StreamMessage)
      getter metrics_channel : Channel(StreamMessage)
      getter traces_channel : Channel(StreamMessage)
      getter profiles_channel : Channel(StreamMessage)
      getter series_store : SeriesStore?

      @finished = Atomic(Bool).new(false)
      @closed = Atomic(Bool).new(false)
      @logs_ingested = Atomic(Int64).new(0_i64)
      @metrics_ingested = Atomic(Int64).new(0_i64)
      @traces_ingested = Atomic(Int64).new(0_i64)
      @profiles_ingested = Atomic(Int64).new(0_i64)

      def initialize(
        @pool : Columnar::MemoryPool = Columnar::MemoryPool.default,
        @channel_capacity : Int32 = 128,
        @series_store : SeriesStore? = nil,
      )
        raise ArgumentError.new("channel_capacity must be >= 1") if @channel_capacity < 1
        @logs_channel = Channel(StreamMessage).new(@channel_capacity)
        @metrics_channel = Channel(StreamMessage).new(@channel_capacity)
        @traces_channel = Channel(StreamMessage).new(@channel_capacity)
        @profiles_channel = Channel(StreamMessage).new(@channel_capacity)
      end

      def finished? : Bool
        @finished.get
      end

      def closed? : Bool
        @closed.get
      end

      def logs_ingested : Int64
        @logs_ingested.get
      end

      def metrics_ingested : Int64
        @metrics_ingested.get
      end

      def traces_ingested : Int64
        @traces_ingested.get
      end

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

      def push_logs(records : Array(OtelLogRecord)) : Int64
        return 0_i64 if records.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_logs(records, @pool)
        push_logs(batch)
      end

      def push_logs(batch : Columnar::RecordBatch) : Int64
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

      def push_metrics(points : Array(OtelMetricPoint)) : Int64
        return 0_i64 if points.empty? || @finished.get || @closed.get
        if store = @series_store
          points.each { |pt| store.record(pt, raise_on_cap: false) }
        end
        batch = OtelBatchEncoder.encode_metrics(points, @pool)
        push_metrics(batch)
      end

      def push_metrics(batch : Columnar::RecordBatch) : Int64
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

      def push_traces(spans : Array(OtelSpan)) : Int64
        return 0_i64 if spans.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_traces(spans, @pool)
        push_traces(batch)
      end

      def push_traces(batch : Columnar::RecordBatch) : Int64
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

      def push_profiles(samples : Array(OtelProfileSample)) : Int64
        return 0_i64 if samples.empty? || @finished.get || @closed.get
        batch = OtelBatchEncoder.encode_profiles(samples, @pool)
        push_profiles(batch)
      end

      def push_profiles(batch : Columnar::RecordBatch) : Int64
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

      def push_watermark(timestamp_ns : Int64) : Nil
        push_watermark(Watermark.new(timestamp_ns))
      end

      def push_watermark(watermark : Watermark) : Nil
        return if @finished.get || @closed.get
        each_channel do |ch|
          begin
            ch.send(watermark)
          rescue Channel::ClosedError
          end
        end
      end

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

      def close : Nil
        @finished.set(true)
        return if @closed.swap(true)

        each_channel do |ch|
          ch.close
          drain_channel(ch)
        end
      end

      def release : Nil
        close
      end

      private def each_channel(& : Channel(StreamMessage) ->) : Nil
        yield @logs_channel
        yield @metrics_channel
        yield @traces_channel
        yield @profiles_channel
      end

      private def send_batch(ch : Channel(StreamMessage), batch : Columnar::RecordBatch) : Bool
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

      private def drain_channel(ch : Channel(StreamMessage)) : Nil
        while (queued = ch.receive?)
          queued.release if queued.is_a?(Columnar::RecordBatch)
        end
      end
    end
  end
end
