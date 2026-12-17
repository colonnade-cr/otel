require "http/server"
require "json"
require "uri"
require "querious-engine"
require "querious-functions"
require "./otlp_proto"
require "./compression"
require "./series_store"

module Querious
  module Otel
    # Official Prometheus Remote-Write (`prometheus.WriteRequest`) protobuf
    # decoder & encoder with Snappy block decompression, mapping Prometheus
    # `TimeSeries` and `MetricMetadata` directly into canonical `OtelMetricPoint`s.
    module RemoteWriteCodec
      extend self

      struct MetricMeta
        getter metric_type : String
        getter help : String
        getter unit : String

        def initialize(@metric_type : String = "gauge", @help : String = "", @unit : String = "")
        end
      end

      struct PromSample
        getter value : Float64
        getter timestamp_ms : Int64

        def initialize(@value : Float64, @timestamp_ms : Int64)
        end
      end

      struct PromTimeSeries
        getter labels : Hash(String, String)
        getter samples : Array(PromSample)
        getter exemplars : Array(OtelExemplar)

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
        raw = compressed ? Compression.decompress_snappy(bytes, max_decompressed_bytes) : bytes
        decode_proto(raw, tenant_id)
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
            sw.write_double_field(1, s.value, emit_zero: true)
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
            ew.write_double_field(2, ex.value, emit_zero: true)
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

    # PromQL Parser, AST, SQL-backed Translator/Evaluator, and Prometheus/Grafana
    # HTTP API (`/api/v1/query`, `/api/v1/query_range`, `/api/v1/labels`,
    # `/api/v1/label/:name/values`, `/api/v1/series`).
    module PromQL
      class ParseError < Querious::Error
      end

      enum MatchOp : UInt8
        Eq
        Neq
        Regex
        NotRegex

        def matches?(actual : String, pattern : String, regex : ::Regex? = nil) : Bool
          case self
          when Eq       then actual == pattern
          when Neq      then actual != pattern
          when Regex    then (regex || ::Regex.new("\\A(?:#{pattern})\\z")).matches?(actual)
          when NotRegex then !(regex || ::Regex.new("\\A(?:#{pattern})\\z")).matches?(actual)
          else               false
          end
        end
      end

      struct Matcher
        getter name : String
        getter op : MatchOp
        getter value : String
        getter regex : Regex?

        def initialize(@name : String, @op : MatchOp, @value : String)
          @regex = (@op.regex? || @op.not_regex?) ? Regex.new("\\A(?:#{@value})\\z") : nil
        end

        def matches?(labels : Hash(String, String)) : Bool
          @op.matches?(labels[@name]? || "", @value, @regex)
        end
      end

      abstract class Expr
      end

      class NumberLit < Expr
        getter value : Float64

        def initialize(@value : Float64)
        end
      end

      class VectorSelector < Expr
        getter metric_name : String
        getter matchers : Array(Matcher)

        def initialize(@metric_name : String, @matchers : Array(Matcher) = [] of Matcher)
        end
      end

      class MatrixSelector < Expr
        getter selector : VectorSelector
        getter range_ns : Int64

        def initialize(@selector : VectorSelector, @range_ns : Int64)
        end
      end

      class CallExpr < Expr
        getter func : String
        getter args : Array(Expr)

        def initialize(@func : String, @args : Array(Expr))
        end
      end

      class AggregateExpr < Expr
        getter op : String
        getter expr : Expr
        getter grouping : Array(String)
        getter? without : Bool

        def initialize(@op : String, @expr : Expr, @grouping : Array(String) = [] of String, @without : Bool = false)
        end
      end

      class BinaryExpr < Expr
        getter op : String
        getter lhs : Expr
        getter rhs : Expr

        def initialize(@op : String, @lhs : Expr, @rhs : Expr)
        end
      end

      struct InstantSample
        getter labels : Hash(String, String)
        getter timestamp_sec : Float64
        getter value : Float64

        def initialize(@labels : Hash(String, String), @timestamp_sec : Float64, @value : Float64)
        end
      end

      struct RangeSeries
        getter labels : Hash(String, String)
        getter values : Array({Float64, Float64})

        def initialize(@labels : Hash(String, String), @values : Array({Float64, Float64}))
        end
      end

      # Parses PromQL duration literals such as `5m`, `30s`, `1h30m`, `500ms`.
      def self.parse_duration_ns(raw : String) : Int64
        total = 0_i64
        pos = 0
        while pos < raw.size
          m = /\A(\d+)(ms|s|m|h|d|w|y)/.match(raw, pos)
          raise ParseError.new("Invalid PromQL duration: #{raw.inspect}") unless m
          num = m[1].to_i64
          unit_ns = case m[2]
                    when "ms" then 1_000_000_i64
                    when "s"  then 1_000_000_000_i64
                    when "m"  then 60_i64 * 1_000_000_000_i64
                    when "h"  then 3_600_i64 * 1_000_000_000_i64
                    when "d"  then 86_400_i64 * 1_000_000_000_i64
                    when "w"  then 7_i64 * 86_400_i64 * 1_000_000_000_i64
                    when "y"  then 365_i64 * 86_400_i64 * 1_000_000_000_i64
                    else           raise ParseError.new("Unknown duration unit: #{m[2]}")
                    end
          total += num * unit_ns
          pos = m.end(0)
        end
        raise ParseError.new("Empty PromQL duration") if total <= 0_i64
        total
      end

      # Recursive-descent PromQL parser supporting selectors, regex matchers,
      # range vectors, range functions, aggregations (`by`/`without`),
      # `histogram_quantile`, and binary operators with standard precedence.
      class Parser
        AGG_OPS = {"sum", "avg", "min", "max", "count"}

        @src : String
        @pos = 0

        def initialize(@src : String)
        end

        def self.parse(query : String) : Expr
          p = new(query)
          expr = p.parse_expr
          p.skip_ws
          unless p.eof?
            raise ParseError.new("Unexpected trailing token in PromQL near #{query[p.pos..].inspect}")
          end
          expr
        end

        protected getter pos : Int32

        protected def eof? : Bool
          @pos >= @src.size
        end

        protected def skip_ws : Nil
          while @pos < @src.size && @src[@pos].ascii_whitespace?
            @pos += 1
          end
        end

        def parse_expr : Expr
          parse_comparison
        end

        private def parse_comparison : Expr
          lhs = parse_additive
          loop do
            skip_ws
            op = match_any_op(["==", "!=", "<=", ">=", "<", ">"])
            break unless op
            rhs = parse_additive
            lhs = BinaryExpr.new(op, lhs, rhs)
          end
          lhs
        end

        private def parse_additive : Expr
          lhs = parse_multiplicative
          loop do
            skip_ws
            op = match_any_op(["+", "-"])
            break unless op
            rhs = parse_multiplicative
            lhs = BinaryExpr.new(op, lhs, rhs)
          end
          lhs
        end

        private def parse_multiplicative : Expr
          lhs = parse_unary
          loop do
            skip_ws
            op = match_any_op(["*", "/", "%"])
            break unless op
            rhs = parse_unary
            lhs = BinaryExpr.new(op, lhs, rhs)
          end
          lhs
        end

        private def parse_unary : Expr
          skip_ws
          if peek == '-'
            @pos += 1
            return BinaryExpr.new("*", NumberLit.new(-1.0), parse_unary)
          elsif peek == '+'
            @pos += 1
            return parse_unary
          end
          parse_primary
        end

        private def parse_primary : Expr
          skip_ws
          raise ParseError.new("Unexpected end of PromQL expression") if eof?

          ch = @src[@pos]
          if ch == '('
            @pos += 1
            inner = parse_expr
            skip_ws
            expect_char(')')
            return inner
          end

          if ch.ascii_number? || (ch == '.' && @pos + 1 < @src.size && @src[@pos + 1].ascii_number?)
            return parse_number
          end

          if ch == '{'
            matchers = parse_matchers
            return maybe_matrix(VectorSelector.new("", matchers))
          end

          ident = read_ident
          raise ParseError.new("Expected identifier or literal at position #{@pos}") if ident.empty?

          low = ident.downcase
          skip_ws

          # Aggregation operator: `sum by (a, b) (expr)` or `sum(expr) by (a, b)`
          if AGG_OPS.includes?(low)
            saved = @pos
            grouping, without, has_prefix_clause = try_parse_grouping_clause
            skip_ws
            if peek == '('
              @pos += 1
              arg = parse_expr
              skip_ws
              expect_char(')')
              unless has_prefix_clause
                grouping, without, _ = try_parse_grouping_clause
              end
              return AggregateExpr.new(low, arg, grouping, without)
            else
              @pos = saved
            end
          end

          # Function call: `rate(m[5m])`, `histogram_quantile(0.95, ...)`
          if peek == '('
            @pos += 1
            args = [] of Expr
            skip_ws
            unless peek == ')'
              loop do
                args << parse_expr
                skip_ws
                break unless peek == ','
                @pos += 1
              end
            end
            expect_char(')')
            return CallExpr.new(low, args)
          end

          # Vector / Matrix selector
          matchers = peek == '{' ? parse_matchers : [] of Matcher
          maybe_matrix(VectorSelector.new(ident, matchers))
        end

        private def maybe_matrix(sel : VectorSelector) : Expr
          skip_ws
          if peek == '['
            @pos += 1
            start = @pos
            while @pos < @src.size && @src[@pos] != ']'
              @pos += 1
            end
            expect_char(']')
            dur_str = @src[start...(@pos - 1)].strip
            return MatrixSelector.new(sel, PromQL.parse_duration_ns(dur_str))
          end
          sel
        end

        private def try_parse_grouping_clause : {Array(String), Bool, Bool}
          skip_ws
          saved = @pos
          word = read_ident.downcase
          if word == "by" || word == "without"
            skip_ws
            expect_char('(')
            cols = [] of String
            skip_ws
            unless peek == ')'
              loop do
                skip_ws
                c = read_ident
                cols << c unless c.empty?
                skip_ws
                break unless peek == ','
                @pos += 1
              end
            end
            expect_char(')')
            return {cols, word == "without", true}
          end
          @pos = saved
          {[] of String, false, false}
        end

        private def parse_matchers : Array(Matcher)
          expect_char('{')
          matchers = [] of Matcher
          skip_ws
          unless peek == '}'
            loop do
              skip_ws
              break if peek == '}'
              name = read_ident
              raise ParseError.new("Expected label name in matcher") if name.empty?
              skip_ws
              op_str = match_any_op(["=~", "!~", "!=", "="]) || raise ParseError.new("Expected matcher operator after #{name}")
              op = case op_str
                   when "="  then MatchOp::Eq
                   when "!=" then MatchOp::Neq
                   when "=~" then MatchOp::Regex
                   when "!~" then MatchOp::NotRegex
                   else           raise ParseError.new("Unsupported matcher op #{op_str}")
                   end
              skip_ws
              val = read_quoted_string
              matchers << Matcher.new(name, op, val)
              skip_ws
              break unless peek == ','
              @pos += 1
            end
          end
          expect_char('}')
          matchers
        end

        private def parse_number : NumberLit
          start = @pos
          while @pos < @src.size && (@src[@pos].ascii_number? || @src[@pos] == '.')
            @pos += 1
          end
          if @pos < @src.size && (@src[@pos] == 'e' || @src[@pos] == 'E')
            @pos += 1
            @pos += 1 if @pos < @src.size && (@src[@pos] == '+' || @src[@pos] == '-')
            while @pos < @src.size && @src[@pos].ascii_number?
              @pos += 1
            end
          end
          raw = @src[start...@pos]
          val = raw.to_f64? || raise ParseError.new("Invalid number literal: #{raw.inspect}")
          NumberLit.new(val)
        end

        private def read_ident : String
          start = @pos
          while @pos < @src.size
            c = @src[@pos]
            if c.ascii_alphanumeric? || c == '_' || c == ':' || c == '.'
              @pos += 1
            else
              break
            end
          end
          @src[start...@pos]
        end

        private def read_quoted_string : String
          q = peek
          unless q == '"' || q == '\'' || q == '`'
            raise ParseError.new("Expected quoted string in PromQL matcher at pos #{@pos}")
          end
          @pos += 1
          String.build do |io|
            while @pos < @src.size
              c = @src[@pos]
              @pos += 1
              break if c == q
              if c == '\\' && q != '`' && @pos < @src.size
                esc = @src[@pos]
                @pos += 1
                case esc
                when 'n'  then io << '\n'
                when 't'  then io << '\t'
                when '\\' then io << '\\'
                when '"'  then io << '"'
                when '\'' then io << '\''
                else           io << esc
                end
              else
                io << c
              end
            end
          end
        end

        private def match_any_op(ops : Array(String)) : String?
          ops.each do |op|
            if @src[@pos, op.size]? == op
              @pos += op.size
              return op
            end
          end
          nil
        end

        private def peek : Char?
          @pos < @src.size ? @src[@pos] : nil
        end

        private def expect_char(ch : Char) : Nil
          if peek != ch
            raise ParseError.new("Expected #{ch.inspect} at position #{@pos} in PromQL")
          end
          @pos += 1
        end
      end

      # Executes PromQL instant & range queries by translating vector/matrix
      # selectors into SQL queries against Querious's `otel_metrics` table and
      # applying `Querious::Functions` observability primitives.
      class Engine
        DEFAULT_LOOKBACK_NS = 300_i64 * 1_000_000_000_i64 # 5 minutes

        getter session : Session
        getter metrics_table : String
        getter series_store : SeriesStore?
        getter series_table : String?
        getter lookback_ns : Int64

        def initialize(
          @session : Session,
          @metrics_table : String = "otel_metrics",
          @series_store : SeriesStore? = nil,
          @lookback_ns : Int64 = DEFAULT_LOOKBACK_NS,
          @series_table : String? = nil,
        )
        end

        # Evaluates a PromQL instant query at `eval_time_sec` (Unix seconds).
        def query_instant(
          promql : String,
          eval_time_sec : Float64 = Time.utc.to_unix_f,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Array(InstantSample)
          ast = Parser.parse(promql)
          eval_ns = (eval_time_sec * 1_000_000_000.0).to_i64
          eval_expr(ast, eval_ns, cancellation)
        end

        # Evaluates a PromQL range query over `[start_sec, end_sec]` with `step_sec`.
        def query_range(
          promql : String,
          start_sec : Float64,
          end_sec : Float64,
          step_sec : Float64,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Array(RangeSeries)
          raise ArgumentError.new("step must be > 0") if step_sec <= 0.0
          raise ArgumentError.new("end must be >= start") if end_sec < start_sec

          ast = Parser.parse(promql)
          by_key = {} of String => {Hash(String, String), Array({Float64, Float64})}

          t = start_sec
          while t <= end_sec + 1e-9
            cancellation.check!
            eval_ns = (t * 1_000_000_000.0).to_i64
            samples = eval_expr(ast, eval_ns, cancellation)
            samples.each do |s|
              key = label_set_key(s.labels)
              entry = by_key[key]?
              unless entry
                entry = {s.labels, [] of {Float64, Float64}}
                by_key[key] = entry
              end
              entry[1] << {t, s.value}
            end
            t += step_sec
          end

          by_key.values.map { |(lbls, vals)| RangeSeries.new(lbls, vals) }
        end

        # Lists all distinct label names from `series_store` or SQL `otel_metrics`.
        def label_names(tenant_id : String? = nil) : Array(String)
          if store = @series_store
            return store.label_names(tenant_id)
          end
          names = Set(String).new
          fetch_all_series_labels.each do |lbls|
            lbls.each_key { |k| names.add(k) }
          end
          names.to_a.sort!
        end

        # Lists all distinct values for `label_name`.
        def label_values(label_name : String, tenant_id : String? = nil) : Array(String)
          if store = @series_store
            return store.label_values(label_name, tenant_id)
          end
          vals = Set(String).new
          fetch_all_series_labels.each do |lbls|
            if v = lbls[label_name]?
              vals.add(v)
            end
          end
          vals.to_a.sort!
        end

        # Lists matching series label sets for `/api/v1/series?match[]=...`.
        def series(match_selectors : Array(String) = [] of String, tenant_id : String? = nil) : Array(Hash(String, String))
          parsed_matchers = match_selectors.map do |sel_str|
            ast = Parser.parse(sel_str)
            unless ast.is_a?(VectorSelector)
              raise ParseError.new("Series match[] must be a vector selector: #{sel_str.inspect}")
            end
            ast
          end

          all = if store = @series_store
                  (tenant_id ? store.series_for_tenant(tenant_id) : store.all_series).map(&.labels)
                else
                  fetch_all_series_labels
                end

          return all if parsed_matchers.empty?
          all.select do |lbls|
            parsed_matchers.any? { |sel| matches_selector?(lbls, sel) }
          end
        end

        private def eval_expr(expr : Expr, eval_ns : Int64, cancel : CancellationToken) : Array(InstantSample)
          eval_sec = eval_ns.to_f64 / 1_000_000_000.0
          case expr
          when NumberLit
            [InstantSample.new({} of String => String, eval_sec, expr.value)]
          when VectorSelector
            rows = fetch_selector_series(expr, eval_ns - @lookback_ns, eval_ns, cancel)
            out = [] of InstantSample
            rows.each do |lbls, pts|
              next if pts.empty?
              pts.sort_by!(&.[0])
              last_ts, last_val = pts.last
              out << InstantSample.new(lbls, eval_sec, last_val) if last_ts <= eval_ns
            end
            out
          when CallExpr
            eval_call(expr, eval_ns, eval_sec, cancel)
          when AggregateExpr
            eval_aggregate(expr, eval_ns, eval_sec, cancel)
          when BinaryExpr
            eval_binary(expr, eval_ns, eval_sec, cancel)
          else
            raise ParseError.new("Unsupported PromQL expression: #{expr.class}")
          end
        end

        private def eval_call(expr : CallExpr, eval_ns : Int64, eval_sec : Float64, cancel : CancellationToken) : Array(InstantSample)
          case expr.func
          when "rate", "irate", "increase", "delta", "avg_over_time", "sum_over_time", "min_over_time", "max_over_time", "count_over_time"
            unless expr.args.size == 1 && expr.args[0].is_a?(MatrixSelector)
              raise ParseError.new("#{expr.func} requires a single range vector argument")
            end
            mat = expr.args[0].as(MatrixSelector)
            series_map = fetch_selector_series(mat.selector, eval_ns - mat.range_ns, eval_ns, cancel)
            out = [] of InstantSample
            series_map.each do |lbls, pts|
              next if pts.empty?
              pts.sort_by!(&.[0])
              ts = pts.map(&.[0])
              vals = pts.map(&.[1])
              computed : Float64? = case expr.func
                                    when "rate"            then Functions.prom_rate(vals, ts)
                                    when "irate"           then Functions.prom_irate(vals, ts)
                                    when "increase"        then Functions.prom_increase(vals, ts)
                                    when "delta"           then Functions.prom_delta(vals, ts)
                                    when "avg_over_time"   then vals.sum / vals.size.to_f64
                                    when "sum_over_time"   then vals.sum
                                    when "min_over_time"   then vals.min
                                    when "max_over_time"   then vals.max
                                    when "count_over_time" then vals.size.to_f64
                                    else                        nil
                                    end
              if v = computed
                res_lbls = lbls.dup
                res_lbls.delete("__name__")
                out << InstantSample.new(res_lbls, eval_sec, v)
              end
            end
            out
          when "histogram_quantile"
            unless expr.args.size == 2
              raise ParseError.new("histogram_quantile expects 2 arguments (phi, vector)")
            end
            phi_vec = eval_expr(expr.args[0], eval_ns, cancel)
            raise ParseError.new("histogram_quantile first argument must be a scalar") if phi_vec.empty?
            phi = phi_vec[0].value

            vec = eval_expr(expr.args[1], eval_ns, cancel)
            # Group buckets by all labels except `le` and `__name__`
            groups = {} of String => {Hash(String, String), Array({Float64, Float64})}
            vec.each do |s|
              le_str = s.labels["le"]?
              next unless le_str
              bound = le_str == "+Inf" ? Float64::INFINITY : (le_str.to_f64? || next)
              grp_lbls = s.labels.dup
              grp_lbls.delete("le")
              grp_lbls.delete("__name__")
              key = label_set_key(grp_lbls)
              entry = groups[key]?
              unless entry
                entry = {grp_lbls, [] of {Float64, Float64}}
                groups[key] = entry
              end
              entry[1] << {bound, s.value}
            end

            out = [] of InstantSample
            groups.each_value do |(grp_lbls, buckets)|
              buckets.sort_by!(&.[0])
              bounds = buckets.map(&.[0])
              counts = buckets.map(&.[1])
              if qv = Functions.histogram_quantile(phi, bounds, counts)
                out << InstantSample.new(grp_lbls, eval_sec, qv)
              end
            end
            out
          else
            raise ParseError.new("Unsupported PromQL function: #{expr.func}")
          end
        end

        private def eval_aggregate(expr : AggregateExpr, eval_ns : Int64, eval_sec : Float64, cancel : CancellationToken) : Array(InstantSample)
          input = eval_expr(expr.expr, eval_ns, cancel)
          groups = {} of String => {Hash(String, String), Array(Float64)}

          input.each do |s|
            grp_lbls = {} of String => String
            if expr.without?
              s.labels.each do |k, v|
                next if k == "__name__" || expr.grouping.includes?(k)
                grp_lbls[k] = v
              end
            else
              expr.grouping.each do |k|
                if v = s.labels[k]?
                  grp_lbls[k] = v
                end
              end
            end
            key = label_set_key(grp_lbls)
            entry = groups[key]?
            unless entry
              entry = {grp_lbls, [] of Float64}
              groups[key] = entry
            end
            entry[1] << s.value
          end

          out = [] of InstantSample
          groups.each_value do |(grp_lbls, vals)|
            next if vals.empty?
            agg = case expr.op
                  when "sum"   then vals.sum
                  when "avg"   then vals.sum / vals.size.to_f64
                  when "min"   then vals.min
                  when "max"   then vals.max
                  when "count" then vals.size.to_f64
                  else              raise ParseError.new("Unsupported aggregation op: #{expr.op}")
                  end
            out << InstantSample.new(grp_lbls, eval_sec, agg)
          end
          out
        end

        private def eval_binary(expr : BinaryExpr, eval_ns : Int64, eval_sec : Float64, cancel : CancellationToken) : Array(InstantSample)
          left = eval_expr(expr.lhs, eval_ns, cancel)
          right = eval_expr(expr.rhs, eval_ns, cancel)

          left_scalar = expr.lhs.is_a?(NumberLit) && left.size == 1
          right_scalar = expr.rhs.is_a?(NumberLit) && right.size == 1

          out = [] of InstantSample
          if left_scalar && right_scalar
            if v = apply_binary(expr.op, left[0].value, right[0].value)
              out << InstantSample.new({} of String => String, eval_sec, v)
            end
          elsif right_scalar
            rv = right[0].value
            left.each do |l|
              if v = apply_binary(expr.op, l.value, rv)
                lbls = l.labels.dup
                lbls.delete("__name__") unless comparison_op?(expr.op)
                out << InstantSample.new(lbls, eval_sec, v)
              end
            end
          elsif left_scalar
            lv = left[0].value
            right.each do |r|
              if v = apply_binary(expr.op, lv, r.value)
                lbls = r.labels.dup
                lbls.delete("__name__") unless comparison_op?(expr.op)
                out << InstantSample.new(lbls, eval_sec, v)
              end
            end
          else
            # Vector-to-vector matching on identical non-`__name__` label sets
            right_map = {} of String => InstantSample
            right.each do |r|
              rk = label_set_key_without_name(r.labels)
              right_map[rk] = r
            end
            left.each do |l|
              lk = label_set_key_without_name(l.labels)
              if r = right_map[lk]?
                if v = apply_binary(expr.op, l.value, r.value)
                  lbls = l.labels.dup
                  lbls.delete("__name__")
                  out << InstantSample.new(lbls, eval_sec, v)
                end
              end
            end
          end
          out
        end

        private def comparison_op?(op : String) : Bool
          op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">="
        end

        private def apply_binary(op : String, a : Float64, b : Float64) : Float64?
          case op
          when "+"  then a + b
          when "-"  then a - b
          when "*"  then a * b
          when "/"  then b == 0.0 ? Float64::NAN : (a / b)
          when "%"  then b == 0.0 ? Float64::NAN : (a % b)
          when "==" then a == b ? a : nil
          when "!=" then a != b ? a : nil
          when "<"  then a < b ? a : nil
          when "<=" then a <= b ? a : nil
          when ">"  then a > b ? a : nil
          when ">=" then a >= b ? a : nil
          else           raise ParseError.new("Unsupported binary op: #{op}")
          end
        end

        # Translates a PromQL selector + time bounds into a SQL query over `otel_metrics`
        # and returns grouped `{label_map => [(time_unix_nano, value), ...]}`.
        private def fetch_selector_series(
          selector : VectorSelector,
          start_ns : Int64,
          end_ns : Int64,
          cancel : CancellationToken,
        ) : Hash(Hash(String, String), Array({Int64, Float64}))
          if stbl = @series_table
            return fetch_normalized_selector_series(stbl, selector, start_ns, end_ns, cancel)
          end

          where_clauses = [
            "time_unix_nano >= #{start_ns}",
            "time_unix_nano <= #{end_ns}",
          ]
          metric_name = selector.metric_name
          if metric_name.empty?
            selector.matchers.each do |m|
              if m.name == "__name__" && m.op.eq?
                metric_name = m.value
                break
              end
            end
          end
          unless metric_name.empty?
            where_clauses << "name = '#{escape_sql(metric_name)}'"
          end
          selector.matchers.each do |m|
            if m.name == "service_name" && m.op.eq?
              where_clauses << "service_name = '#{escape_sql(m.value)}'"
            end
          end

          sql = "SELECT time_unix_nano, service_name, name, value, attributes_json " \
                "FROM #{@metrics_table} WHERE #{where_clauses.join(" AND ")}"

          stream = @session.execute_stream(@session.sql(sql), cancel)
          grouped = {} of String => {Hash(String, String), Array({Int64, Float64})}
          begin
            stream.each_batch do |batch|
              begin
                ts_col = batch["time_unix_nano"].as(Columnar::Int64Array)
                svc_col = batch["service_name"].as(Columnar::Utf8ViewArray)
                name_col = batch["name"].as(Columnar::Utf8ViewArray)
                val_col = batch["value"].as(Columnar::Float64Array)
                attrs_col = batch["attributes_json"].as(Columnar::Utf8ViewArray)

                each_logical_row(batch) do |r|
                  lbls = build_row_labels(
                    String.new(name_col.raw_bytes(r)),
                    String.new(svc_col.raw_bytes(r)),
                    String.new(attrs_col.raw_bytes(r)),
                  )
                  next unless matches_selector?(lbls, selector)
                  key = label_set_key(lbls)
                  entry = grouped[key]?
                  unless entry
                    entry = {lbls, [] of {Int64, Float64}}
                    grouped[key] = entry
                  end
                  entry[1] << {ts_col.raw_value(r), val_col.raw_value(r)}
                end
              ensure
                batch.release
              end
            end
          ensure
            stream.close
          end

          result = {} of Hash(String, String) => Array({Int64, Float64})
          grouped.each_value { |(lbls, pts)| result[lbls] = pts }
          result
        end

        private def fetch_normalized_selector_series(
          series_table : String,
          selector : VectorSelector,
          start_ns : Int64,
          end_ns : Int64,
          cancel : CancellationToken,
        ) : Hash(Hash(String, String), Array({Int64, Float64}))
          where_clauses = [
            "d.time_unix_nano >= #{start_ns}",
            "d.time_unix_nano <= #{end_ns}",
          ]
          metric_name = selector.metric_name
          if metric_name.empty?
            selector.matchers.each do |m|
              if m.name == "__name__" && m.op.eq?
                metric_name = m.value
                break
              end
            end
          end
          unless metric_name.empty?
            where_clauses << "s.metric_name = '#{escape_sql(metric_name)}'"
          end

          sql = "SELECT d.time_unix_nano, s.metric_name, d.value, s.attributes " \
                "FROM #{@metrics_table} d JOIN #{series_table} s ON d.series_id = s.series_id " \
                "WHERE #{where_clauses.join(" AND ")}"

          stream = @session.execute_stream(@session.sql(sql), cancel)
          grouped = {} of String => {Hash(String, String), Array({Int64, Float64})}
          begin
            stream.each_batch do |batch|
              begin
                ts_col = batch["time_unix_nano"].as(Columnar::Int64Array)
                name_col = batch["metric_name"].as(Columnar::Utf8ViewArray)
                val_col = batch["value"].as(Columnar::Float64Array)
                attrs_col = batch["attributes"].as(Columnar::Utf8ViewArray)

                each_logical_row(batch) do |r|
                  lbls = build_row_labels(
                    String.new(name_col.raw_bytes(r)),
                    "",
                    String.new(attrs_col.raw_bytes(r)),
                  )
                  next unless matches_selector?(lbls, selector)
                  key = label_set_key(lbls)
                  entry = grouped[key]?
                  unless entry
                    entry = {lbls, [] of {Int64, Float64}}
                    grouped[key] = entry
                  end
                  entry[1] << {ts_col.raw_value(r), val_col.raw_value(r)}
                end
              ensure
                batch.release
              end
            end
          ensure
            stream.close
          end

          result = {} of Hash(String, String) => Array({Int64, Float64})
          grouped.each_value { |(lbls, pts)| result[lbls] = pts }
          result
        end

        private def fetch_all_series_labels : Array(Hash(String, String))
          if stbl = @series_table
            sql = "SELECT metric_name, attributes FROM #{stbl}"
            batches = @session.collect(@session.sql(sql))
            seen = {} of String => Hash(String, String)
            begin
              batches.each do |batch|
                name_col = batch["metric_name"].as(Columnar::Utf8ViewArray)
                attrs_col = batch["attributes"].as(Columnar::Utf8ViewArray)
                each_logical_row(batch) do |r|
                  lbls = build_row_labels(
                    String.new(name_col.raw_bytes(r)),
                    "",
                    String.new(attrs_col.raw_bytes(r)),
                  )
                  seen[label_set_key(lbls)] = lbls
                end
              end
            ensure
              batches.each(&.release)
            end
            return seen.values
          end

          sql = "SELECT service_name, name, attributes_json FROM #{@metrics_table}"
          batches = @session.collect(@session.sql(sql))
          seen = {} of String => Hash(String, String)
          begin
            batches.each do |batch|
              svc_col = batch["service_name"].as(Columnar::Utf8ViewArray)
              name_col = batch["name"].as(Columnar::Utf8ViewArray)
              attrs_col = batch["attributes_json"].as(Columnar::Utf8ViewArray)
              each_logical_row(batch) do |r|
                lbls = build_row_labels(
                  String.new(name_col.raw_bytes(r)),
                  String.new(svc_col.raw_bytes(r)),
                  String.new(attrs_col.raw_bytes(r)),
                )
                seen[label_set_key(lbls)] = lbls
              end
            end
          ensure
            batches.each(&.release)
          end
          seen.values
        end

        private def build_row_labels(name : String, service_name : String, attrs_json : String) : Hash(String, String)
          lbls = {"__name__" => name}
          lbls["service_name"] = service_name unless service_name.empty?
          unless attrs_json.empty? || attrs_json == "{}"
            begin
              if h = JSON.parse(attrs_json).as_h?
                h.each { |k, v| lbls[k] = OtlpProto.any_to_string(v) }
              end
            rescue JSON::ParseException
            end
          end
          lbls
        end

        private def matches_selector?(labels : Hash(String, String), selector : VectorSelector) : Bool
          if !selector.metric_name.empty? && labels["__name__"]? != selector.metric_name
            return false
          end
          selector.matchers.all?(&.matches?(labels))
        end

        private def label_set_key(labels : Hash(String, String)) : String
          String.build do |io|
            labels.keys.sort.each do |k|
              io << k << '=' << labels[k] << '\0'
            end
          end
        end

        private def label_set_key_without_name(labels : Hash(String, String)) : String
          String.build do |io|
            labels.keys.sort.each do |k|
              next if k == "__name__"
              io << k << '=' << labels[k] << '\0'
            end
          end
        end

        private def escape_sql(s : String) : String
          s.gsub('\'', "''")
        end

        private def each_logical_row(batch : Columnar::RecordBatch, & : Int32 ->) : Nil
          if sel = batch.selection
            sel_ptr = sel.indices_ptr
            sel.length.times { |k| yield sel_ptr[k].to_i32 }
          else
            batch.physical_row_count.times { |r| yield r }
          end
        end
      end

      # Reusable Prometheus/Grafana HTTP API handler mounting:
      # - `GET|POST /api/v1/query`
      # - `GET|POST /api/v1/query_range`
      # - `GET|POST /api/v1/labels`
      # - `GET /api/v1/label/:name/values`
      # - `GET|POST /api/v1/series`
      class HttpApiHandler
        getter engine : Engine

        def initialize(@engine : Engine)
        end

        # Attempts to handle `req`. Returns `true` if the path matched a
        # Prometheus API endpoint, or `false` otherwise.
        def handle?(
          req : HTTP::Request,
          res : HTTP::Server::Response,
          tenant_id : String? = nil,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Bool
          path = req.path
          case path
          when "/api/v1/query"
            handle_query(req, res, cancellation)
            true
          when "/api/v1/query_range"
            handle_query_range(req, res, cancellation)
            true
          when "/api/v1/labels"
            write_success(res) { |json| json.array { @engine.label_names(tenant_id).each { |n| json.string(n) } } }
            true
          when "/api/v1/series"
            params = extract_params(req)
            matches = params.fetch_all("match[]")
            series_list = @engine.series(matches, tenant_id)
            write_success(res) do |json|
              json.array do
                series_list.each do |lbls|
                  json.object { lbls.each { |k, v| json.field k, v } }
                end
              end
            end
            true
          else
            if m = /\A\/api\/v1\/label\/([^\/]+)\/values\z/.match(path)
              label_name = URI.decode(m[1])
              vals = @engine.label_values(label_name, tenant_id)
              write_success(res) { |json| json.array { vals.each { |v| json.string(v) } } }
              true
            else
              false
            end
          end
        rescue ex : ParseError | ArgumentError
          write_error(res, HTTP::Status::BAD_REQUEST, "bad_data", ex.message || ex.class.name)
          true
        rescue ex : QueryTimeoutError
          write_error(res, HTTP::Status::UNPROCESSABLE_ENTITY, "timeout", ex.message || "query timed out")
          true
        rescue ex : Querious::Error
          write_error(res, HTTP::Status::UNPROCESSABLE_ENTITY, "execution", ex.message || ex.class.name)
          true
        end

        private def handle_query(req : HTTP::Request, res : HTTP::Server::Response, cancel : CancellationToken) : Nil
          params = extract_params(req)
          query = params["query"]?.try(&.strip)
          if query.nil? || query.empty?
            write_error(res, HTTP::Status::BAD_REQUEST, "bad_data", "missing required parameter 'query'")
            return
          end
          eval_time = parse_prom_time(params["time"]?) || Time.utc.to_unix_f
          samples = @engine.query_instant(query, eval_time, cancel)

          write_success(res) do |json|
            json.object do
              json.field "resultType", "vector"
              json.field "result" do
                json.array do
                  samples.each do |s|
                    json.object do
                      json.field "metric" do
                        json.object { s.labels.each { |k, v| json.field k, v } }
                      end
                      json.field "value" do
                        json.array do
                          json.number(s.timestamp_sec)
                          json.string(format_prom_value(s.value))
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end

        private def handle_query_range(req : HTTP::Request, res : HTTP::Server::Response, cancel : CancellationToken) : Nil
          params = extract_params(req)
          query = params["query"]?.try(&.strip)
          if query.nil? || query.empty?
            write_error(res, HTTP::Status::BAD_REQUEST, "bad_data", "missing required parameter 'query'")
            return
          end
          start_t = parse_prom_time(params["start"]?) || raise ArgumentError.new("missing required parameter 'start'")
          end_t = parse_prom_time(params["end"]?) || raise ArgumentError.new("missing required parameter 'end'")
          step_t = parse_prom_step(params["step"]?) || raise ArgumentError.new("missing required parameter 'step'")

          series_list = @engine.query_range(query, start_t, end_t, step_t, cancel)
          write_success(res) do |json|
            json.object do
              json.field "resultType", "matrix"
              json.field "result" do
                json.array do
                  series_list.each do |rs|
                    json.object do
                      json.field "metric" do
                        json.object { rs.labels.each { |k, v| json.field k, v } }
                      end
                      json.field "values" do
                        json.array do
                          rs.values.each do |(ts, val)|
                            json.array do
                              json.number(ts)
                              json.string(format_prom_value(val))
                            end
                          end
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end

        private def extract_params(req : HTTP::Request) : URI::Params
          params = req.query_params.dup
          if req.method == "POST"
            ct = (req.headers["Content-Type"]? || "").downcase
            if ct.includes?("application/x-www-form-urlencoded")
              if body = req.body.try(&.gets_to_end)
                URI::Params.parse(body).each { |k, v| params.add(k, v) }
              end
            end
          end
          params
        end

        private def parse_prom_time(raw : String?) : Float64?
          return nil unless raw
          trimmed = raw.strip
          return nil if trimmed.empty?
          return trimmed.to_f64 if trimmed.to_f64?
          Time.parse_rfc3339(trimmed).to_unix_f
        rescue Time::Format::Error
          raise ArgumentError.new("Invalid timestamp: #{raw.inspect}")
        end

        private def parse_prom_step(raw : String?) : Float64?
          return nil unless raw
          trimmed = raw.strip
          return nil if trimmed.empty?
          return trimmed.to_f64 if trimmed.to_f64?
          PromQL.parse_duration_ns(trimmed).to_f64 / 1_000_000_000.0
        end

        private def format_prom_value(v : Float64) : String
          return "NaN" if v.nan?
          return v > 0 ? "+Inf" : "-Inf" if v.infinite?
          v.to_s
        end

        private def write_success(res : HTTP::Server::Response, & : JSON::Builder ->) : Nil
          res.status = HTTP::Status::OK
          res.content_type = "application/json"
          JSON.build(res) do |json|
            json.object do
              json.field "status", "success"
              json.field "data" do
                yield json
              end
            end
          end
        end

        private def write_error(res : HTTP::Server::Response, status : HTTP::Status, error_type : String, msg : String) : Nil
          res.status = status
          res.content_type = "application/json"
          JSON.build(res) do |json|
            json.object do
              json.field "status", "error"
              json.field "errorType", error_type
              json.field "error", msg
            end
          end
        end
      end
    end
  end
end
