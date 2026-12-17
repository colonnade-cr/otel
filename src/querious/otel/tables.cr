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
        cols = Array(Columnar::ColumnArray).new(10)
        begin
          cols << Columnar::Int64Array.from_values(spans.map(&.start_time_unix_nano), pool: pool)
          cols << Columnar::Int64Array.from_values(spans.map(&.end_time_unix_nano), pool: pool)
          cols << Columnar::Int64Array.from_values(spans.map(&.duration_ns), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.service_name), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.trace_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.span_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.parent_span_id), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.name), pool: pool)
          cols << Columnar::Int32Array.from_values(spans.map(&.status_code), pool: pool)
          cols << Columnar::Utf8ViewArray.from_values(spans.map(&.attributes_json), pool: pool)
          Columnar::RecordBatch.new(TRACES_SCHEMA, cols)
        rescue ex
          cols.each(&.release)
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
