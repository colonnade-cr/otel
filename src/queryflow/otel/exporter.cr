require "json"
require "queryflow-metrics"
require "./otlp_proto"

module QueryFlow
  module Otel
    # Renders QueryFlow runtime query telemetry (`Metrics::QueryRegistry`) and
    # off-GC `Arrow::MemoryPool` statistics in Prometheus text exposition
    # format (0.0.4).
    #
    # ```
    # registry = QueryFlow::Metrics::QueryRegistry.new
    # pool = Arrow::MemoryPool.new
    # body = QueryFlow::Otel::PrometheusExporter.render(registry, pool: pool)
    # puts body
    # ```
    module PrometheusExporter
      extend self

      # Renders query execution metrics, per-operator snapshots, and optional
      # `Arrow::MemoryPool` off-GC memory statistics in Prometheus 0.0.4 text format.
      def render(
        registry : Metrics::QueryRegistry,
        pool : Arrow::MemoryPool? = nil,
      ) : String
        queries = registry.queries
        snapshots = registry.all_snapshots

        state_counts = {} of String => Int64
        total_duration_ns = 0_i64
        max_duration_ns = 0_i64
        total_output_rows = 0_i64
        max_peak_mem = 0_i64

        queries.each do |q|
          state_counts[q.state] = (state_counts[q.state]? || 0_i64) + 1_i64
          total_duration_ns += q.duration_ns
          max_duration_ns = q.duration_ns if q.duration_ns > max_duration_ns
          total_output_rows += q.output_rows
          max_peak_mem = q.peak_memory_bytes if q.peak_memory_bytes > max_peak_mem
        end

        op_rows = {} of String => Int64
        op_batches = {} of String => Int64
        op_compute_ns = {} of String => Int64
        op_peak_mem = {} of String => Int64

        snapshots.each do |(_, snap)|
          name = snap.operator_name
          op_rows[name] = (op_rows[name]? || 0_i64) + snap.output_rows
          op_batches[name] = (op_batches[name]? || 0_i64) + snap.output_batches
          op_compute_ns[name] = (op_compute_ns[name]? || 0_i64) + snap.elapsed_compute_ns
          prev_peak = op_peak_mem[name]? || 0_i64
          op_peak_mem[name] = snap.peak_memory_bytes if snap.peak_memory_bytes > prev_peak
        end

        String.build do |io|
          # 1. Total queries by state
          io << "# HELP queryflow_queries_total Total number of executed queries by state.\n"
          io << "# TYPE queryflow_queries_total counter\n"
          if state_counts.empty?
            io << "queryflow_queries_total{state=\"completed\"} 0\n"
          else
            state_counts.keys.sort.each do |state|
              io << "queryflow_queries_total{state=\"" << escape_label(state) << "\"} " << state_counts[state] << '\n'
            end
          end

          # 2. Query duration
          io << "# HELP queryflow_query_duration_seconds_total Cumulative query execution duration in seconds.\n"
          io << "# TYPE queryflow_query_duration_seconds_total counter\n"
          io << "queryflow_query_duration_seconds_total " << format_float(total_duration_ns.to_f64 / 1_000_000_000.0) << '\n'

          io << "# HELP queryflow_query_duration_seconds_max Maximum observed query execution duration in seconds.\n"
          io << "# TYPE queryflow_query_duration_seconds_max gauge\n"
          io << "queryflow_query_duration_seconds_max " << format_float(max_duration_ns.to_f64 / 1_000_000_000.0) << '\n'

          # 3. Rows emitted & query peak memory
          io << "# HELP queryflow_query_output_rows_total Total number of output rows emitted across executed queries.\n"
          io << "# TYPE queryflow_query_output_rows_total counter\n"
          io << "queryflow_query_output_rows_total " << total_output_rows << '\n'

          io << "# HELP queryflow_query_peak_memory_bytes Maximum observed query peak off-GC memory usage in bytes.\n"
          io << "# TYPE queryflow_query_peak_memory_bytes gauge\n"
          io << "queryflow_query_peak_memory_bytes " << max_peak_mem << '\n'

          # 4. Per-operator metrics
          unless op_rows.empty?
            sorted_ops = op_rows.keys.sort

            io << "# HELP queryflow_operator_output_rows_total Total rows emitted per physical operator.\n"
            io << "# TYPE queryflow_operator_output_rows_total counter\n"
            sorted_ops.each do |op|
              io << "queryflow_operator_output_rows_total{operator=\"" << escape_label(op) << "\"} " << op_rows[op] << '\n'
            end

            io << "# HELP queryflow_operator_output_batches_total Total batches emitted per physical operator.\n"
            io << "# TYPE queryflow_operator_output_batches_total counter\n"
            sorted_ops.each do |op|
              io << "queryflow_operator_output_batches_total{operator=\"" << escape_label(op) << "\"} " << op_batches[op] << '\n'
            end

            io << "# HELP queryflow_operator_compute_seconds_total Cumulative compute duration in seconds per physical operator.\n"
            io << "# TYPE queryflow_operator_compute_seconds_total counter\n"
            sorted_ops.each do |op|
              sec = op_compute_ns[op].to_f64 / 1_000_000_000.0
              io << "queryflow_operator_compute_seconds_total{operator=\"" << escape_label(op) << "\"} " << format_float(sec) << '\n'
            end

            io << "# HELP queryflow_operator_peak_memory_bytes Peak off-GC memory usage in bytes per physical operator.\n"
            io << "# TYPE queryflow_operator_peak_memory_bytes gauge\n"
            sorted_ops.each do |op|
              io << "queryflow_operator_peak_memory_bytes{operator=\"" << escape_label(op) << "\"} " << op_peak_mem[op] << '\n'
            end
          end

          # 5. Off-GC MemoryPool metrics
          if mp = pool
            hits = mp.slab_hits
            misses = mp.slab_misses
            total_allocs = hits + misses
            hit_rate = total_allocs > 0_i64 ? (hits.to_f64 / total_allocs.to_f64) : 0.0

            io << "# HELP queryflow_memory_pool_used_bytes Current off-GC memory pool bytes in use.\n"
            io << "# TYPE queryflow_memory_pool_used_bytes gauge\n"
            io << "queryflow_memory_pool_used_bytes " << mp.used_bytes << '\n'

            io << "# HELP queryflow_memory_pool_peak_bytes Peak off-GC memory pool bytes allocated.\n"
            io << "# TYPE queryflow_memory_pool_peak_bytes gauge\n"
            io << "queryflow_memory_pool_peak_bytes " << mp.peak_bytes << '\n'

            io << "# HELP queryflow_memory_pool_live_allocations Current number of live off-GC allocations.\n"
            io << "# TYPE queryflow_memory_pool_live_allocations gauge\n"
            io << "queryflow_memory_pool_live_allocations " << mp.live_allocations << '\n'

            io << "# HELP queryflow_memory_pool_cached_bytes Current off-GC slab cache bytes retained.\n"
            io << "# TYPE queryflow_memory_pool_cached_bytes gauge\n"
            io << "queryflow_memory_pool_cached_bytes " << mp.cached_bytes << '\n'

            io << "# HELP queryflow_memory_pool_slab_hit_rate Ratio of slab cache hits to total off-GC allocations.\n"
            io << "# TYPE queryflow_memory_pool_slab_hit_rate gauge\n"
            io << "queryflow_memory_pool_slab_hit_rate " << format_float(hit_rate) << '\n'
          end
        end
      end

      # Escapes backslashes, double quotes, and newlines for Prometheus label values.
      private def escape_label(value : String) : String
        value.gsub('\\', "\\\\").gsub('"', "\\\"").gsub('\n', "\\n")
      end

      # Formats a 64-bit floating-point metric value in compact Prometheus text notation.
      private def format_float(val : Float64) : String
        sprintf("%.9g", val)
      end
    end

    # Encodes QueryFlow's own `Metrics::QueryRegistry` telemetry (and optional
    # `Arrow::MemoryPool` stats) into an official OTLP
    # `ExportMetricsServiceRequest` Protobuf payload.
    #
    # ```
    # registry = QueryFlow::Metrics::QueryRegistry.new
    # payload = QueryFlow::Otel::OtlpMetricsExporter.export_protobuf(
    #   registry,
    #   service_name: "queryflow-node",
    # )
    # ```
    module OtlpMetricsExporter
      extend self

      # Exports runtime telemetry from `registry` (and optional `pool`) as a
      # serialized OTLP `ExportMetricsServiceRequest` Protobuf payload.
      def export_protobuf(
        registry : Metrics::QueryRegistry,
        service_name : String = "queryflow",
        pool : Arrow::MemoryPool? = nil,
      ) : Bytes
        points = build_points(registry, service_name, pool)
        OtlpProto.encode_metrics(points)
      end

      # Builds canonical `OtelMetricPoint` records from `registry` query/operator
      # snapshots and optional `Arrow::MemoryPool` statistics.
      def build_points(
        registry : Metrics::QueryRegistry,
        service_name : String = "queryflow",
        pool : Arrow::MemoryPool? = nil,
      ) : Array(OtelMetricPoint)
        now_ns = Time.utc.to_unix_ns.to_i64
        queries = registry.queries
        snapshots = registry.all_snapshots
        points = [] of OtelMetricPoint

        state_counts = {} of String => Int64
        total_duration_ns = 0_i64
        total_output_rows = 0_i64
        max_peak_mem = 0_i64

        queries.each do |q|
          state_counts[q.state] = (state_counts[q.state]? || 0_i64) + 1_i64
          total_duration_ns += q.duration_ns
          total_output_rows += q.output_rows
          max_peak_mem = q.peak_memory_bytes if q.peak_memory_bytes > max_peak_mem
        end

        if state_counts.empty?
          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.queries.total",
            metric_type: "sum",
            value: 0.0,
            unit: "{queries}",
            attributes_json: {"state" => "completed"}.to_json,
          )
        else
          state_counts.keys.sort.each do |state|
            points << OtelMetricPoint.new(
              time_unix_nano: now_ns,
              service_name: service_name,
              name: "queryflow.queries.total",
              metric_type: "sum",
              value: state_counts[state].to_f64,
              unit: "{queries}",
              attributes_json: {"state" => state}.to_json,
            )
          end
        end

        points << OtelMetricPoint.new(
          time_unix_nano: now_ns,
          service_name: service_name,
          name: "queryflow.query.duration_ns",
          metric_type: "sum",
          value: total_duration_ns.to_f64,
          unit: "ns",
        )

        points << OtelMetricPoint.new(
          time_unix_nano: now_ns,
          service_name: service_name,
          name: "queryflow.query.output_rows",
          metric_type: "sum",
          value: total_output_rows.to_f64,
          unit: "{rows}",
        )

        points << OtelMetricPoint.new(
          time_unix_nano: now_ns,
          service_name: service_name,
          name: "queryflow.query.peak_memory_bytes",
          metric_type: "gauge",
          value: max_peak_mem.to_f64,
          unit: "By",
        )

        op_rows = {} of String => Int64
        op_batches = {} of String => Int64
        op_compute_ns = {} of String => Int64

        snapshots.each do |(_, snap)|
          name = snap.operator_name
          op_rows[name] = (op_rows[name]? || 0_i64) + snap.output_rows
          op_batches[name] = (op_batches[name]? || 0_i64) + snap.output_batches
          op_compute_ns[name] = (op_compute_ns[name]? || 0_i64) + snap.elapsed_compute_ns
        end

        op_rows.keys.sort.each do |op|
          attrs = {"operator" => op}.to_json
          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.operator.output_rows",
            metric_type: "sum",
            value: op_rows[op].to_f64,
            unit: "{rows}",
            attributes_json: attrs,
          )
          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.operator.output_batches",
            metric_type: "sum",
            value: op_batches[op].to_f64,
            unit: "{batches}",
            attributes_json: attrs,
          )
          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.operator.compute_ns",
            metric_type: "sum",
            value: op_compute_ns[op].to_f64,
            unit: "ns",
            attributes_json: attrs,
          )
        end

        if mp = pool
          hits = mp.slab_hits
          misses = mp.slab_misses
          total_allocs = hits + misses
          hit_rate = total_allocs > 0_i64 ? (hits.to_f64 / total_allocs.to_f64) : 0.0

          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.memory_pool.used_bytes",
            metric_type: "gauge",
            value: mp.used_bytes.to_f64,
            unit: "By",
          )
          points << OtelMetricPoint.new(
            time_unix_nano: now_ns,
            service_name: service_name,
            name: "queryflow.memory_pool.slab_hit_rate",
            metric_type: "gauge",
            value: hit_rate,
            unit: "1",
          )
        end

        points
      end
    end
  end
end
