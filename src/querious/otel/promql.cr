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
    # `/api/v1/label/:name/values`, `/api/v1/series`, `/api/v1/metadata`).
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

      enum AtModifierKind : UInt8
        None
        Timestamp
        Start
        End
      end

      struct AtModifier
        getter kind : AtModifierKind
        getter timestamp_ns : Int64

        def initialize(@kind : AtModifierKind = AtModifierKind::None, @timestamp_ns : Int64 = 0_i64)
        end

        def none? : Bool
          @kind.none?
        end

        def resolve(eval_ns : Int64, query_start_ns : Int64, query_end_ns : Int64) : Int64
          case @kind
          when AtModifierKind::Timestamp then @timestamp_ns
          when AtModifierKind::Start     then query_start_ns
          when AtModifierKind::End       then query_end_ns
          else                                eval_ns
          end
        end
      end

      enum VectorMatchCardinality : UInt8
        OneToOne
        ManyToOne # group_left
        OneToMany # group_right
      end

      struct VectorMatching
        getter? on : Bool
        getter matching_labels : Array(String)
        getter cardinality : VectorMatchCardinality
        getter include_labels : Array(String)
        getter? return_bool : Bool

        def initialize(
          @on : Bool = false,
          @matching_labels : Array(String) = [] of String,
          @cardinality : VectorMatchCardinality = VectorMatchCardinality::OneToOne,
          @include_labels : Array(String) = [] of String,
          @return_bool : Bool = false,
        )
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
        getter offset_ns : Int64
        getter at_modifier : AtModifier

        def initialize(
          @metric_name : String,
          @matchers : Array(Matcher) = [] of Matcher,
          @offset_ns : Int64 = 0_i64,
          @at_modifier : AtModifier = AtModifier.new,
        )
        end
      end

      class MatrixSelector < Expr
        getter selector : VectorSelector
        getter range_ns : Int64
        getter offset_ns : Int64
        getter at_modifier : AtModifier

        def initialize(
          @selector : VectorSelector,
          @range_ns : Int64,
          @offset_ns : Int64 = 0_i64,
          @at_modifier : AtModifier = AtModifier.new,
        )
        end
      end

      class SubqueryExpr < Expr
        getter expr : Expr
        getter range_ns : Int64
        getter step_ns : Int64
        getter offset_ns : Int64
        getter at_modifier : AtModifier

        def initialize(
          @expr : Expr,
          @range_ns : Int64,
          @step_ns : Int64,
          @offset_ns : Int64 = 0_i64,
          @at_modifier : AtModifier = AtModifier.new,
        )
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
        getter param : Expr?

        def initialize(
          @op : String,
          @expr : Expr,
          @grouping : Array(String) = [] of String,
          @without : Bool = false,
          @param : Expr? = nil,
        )
        end
      end

      class BinaryExpr < Expr
        getter op : String
        getter lhs : Expr
        getter rhs : Expr
        getter matching : VectorMatching

        def initialize(
          @op : String,
          @lhs : Expr,
          @rhs : Expr,
          @matching : VectorMatching = VectorMatching.new,
        )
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
      def self.parse_duration_ns(raw : String, allow_zero : Bool = false) : Int64
        raise ParseError.new("Empty PromQL duration") if raw.empty?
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
        raise ParseError.new("Empty PromQL duration") if !allow_zero && total <= 0_i64
        total
      end

      # Parses a signed PromQL duration literal (e.g., `5m`, `-1m`, `+30s`, `0s`).
      def self.parse_signed_duration_ns(raw : String) : Int64
        trimmed = raw.strip
        raise ParseError.new("Empty PromQL duration") if trimmed.empty?
        sign = 1_i64
        body = trimmed
        if body.starts_with?('-')
          sign = -1_i64
          body = body[1..]
        elsif body.starts_with?('+')
          body = body[1..]
        end
        sign * parse_duration_ns(body, allow_zero: true)
      end

      # Recursive-descent PromQL parser supporting selectors, regex matchers,
      # range vectors, subqueries, `offset`/`@` modifiers, range & instant functions,
      # aggregations (`by`/`without`, `topk`/`bottomk`/`quantile`),
      # `histogram_quantile`, binary operators with `bool`/`on`/`ignoring`/`group_left`/`group_right`,
      # and set operators (`and`/`or`/`unless`) with standard PromQL precedence.
      class Parser
        AGG_OPS                  = {"sum", "avg", "min", "max", "count", "stddev", "stdvar", "group", "topk", "bottomk", "quantile"}
        PARAM_AGG_OPS            = {"topk", "bottomk", "quantile"}
        DEFAULT_SUBQUERY_STEP_NS = 60_i64 * 1_000_000_000_i64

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
          parse_or
        end

        private def parse_or : Expr
          lhs = parse_and_unless
          loop do
            skip_ws
            if try_match_keyword("or")
              matching = parse_vector_matching(allow_bool: false)
              rhs = parse_and_unless
              lhs = BinaryExpr.new("or", lhs, rhs, matching)
            else
              break
            end
          end
          lhs
        end

        private def parse_and_unless : Expr
          lhs = parse_comparison
          loop do
            skip_ws
            op = if try_match_keyword("and")
                   "and"
                 elsif try_match_keyword("unless")
                   "unless"
                 else
                   nil
                 end
            break unless op
            matching = parse_vector_matching(allow_bool: false)
            rhs = parse_comparison
            lhs = BinaryExpr.new(op, lhs, rhs, matching)
          end
          lhs
        end

        private def parse_comparison : Expr
          lhs = parse_additive
          loop do
            skip_ws
            op = match_any_op(["==", "!=", "<=", ">=", "<", ">"])
            break unless op
            matching = parse_vector_matching(allow_bool: true)
            rhs = parse_additive
            lhs = BinaryExpr.new(op, lhs, rhs, matching)
          end
          lhs
        end

        private def parse_additive : Expr
          lhs = parse_multiplicative
          loop do
            skip_ws
            op = match_any_op(["+", "-"])
            break unless op
            matching = parse_vector_matching(allow_bool: false)
            rhs = parse_multiplicative
            lhs = BinaryExpr.new(op, lhs, rhs, matching)
          end
          lhs
        end

        private def parse_multiplicative : Expr
          lhs = parse_unary
          loop do
            skip_ws
            op = match_any_op(["*", "/", "%"])
            break unless op
            matching = parse_vector_matching(allow_bool: false)
            rhs = parse_unary
            lhs = BinaryExpr.new(op, lhs, rhs, matching)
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
          parse_power
        end

        private def parse_power : Expr
          lhs = parse_postfix(parse_primary)
          skip_ws
          if peek == '^'
            @pos += 1
            matching = parse_vector_matching(allow_bool: false)
            rhs = parse_unary
            return BinaryExpr.new("^", lhs, rhs, matching)
          end
          lhs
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
            return VectorSelector.new("", matchers)
          end

          ident = read_ident
          raise ParseError.new("Expected identifier or literal at position #{@pos}") if ident.empty?

          low = ident.downcase
          skip_ws

          # Aggregation operator: `sum by (a, b) (expr)`, `sum(expr) by (a, b)`,
          # `topk(2, expr)`, `topk by (s) (2, expr)`, `topk(2, expr) by (s)`
          if AGG_OPS.includes?(low)
            saved = @pos
            grouping, without, has_prefix_clause = try_parse_grouping_clause
            skip_ws
            if peek == '('
              @pos += 1
              param : Expr? = nil
              if PARAM_AGG_OPS.includes?(low)
                param = parse_expr
                skip_ws
                expect_char(',')
              end
              arg = parse_expr
              skip_ws
              expect_char(')')
              unless has_prefix_clause
                grouping, without, _ = try_parse_grouping_clause
              end
              return AggregateExpr.new(low, arg, grouping, without, param)
            else
              @pos = saved
            end
          end

          # Function call: `rate(m[5m])`, `histogram_quantile(0.95, ...)`, `absent(m)`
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

          # Special floating-point literals `Inf` and `NaN`
          if (low == "inf" || low == "nan") && peek != '{' && peek != '['
            return NumberLit.new(low == "inf" ? Float64::INFINITY : Float64::NAN)
          end

          # Vector selector (matrix/subquery/offset/@ handled by `parse_postfix`)
          matchers = peek == '{' ? parse_matchers : [] of Matcher
          VectorSelector.new(ident, matchers)
        end

        private def parse_postfix(expr : Expr) : Expr
          loop do
            skip_ws
            if peek == '['
              @pos += 1
              start = @pos
              while @pos < @src.size && @src[@pos] != ']'
                @pos += 1
              end
              expect_char(']')
              inside = @src[start...(@pos - 1)].strip
              if colon_idx = inside.index(':')
                range_str = inside[0...colon_idx].strip
                step_str = inside[(colon_idx + 1)..].strip
                range_ns = PromQL.parse_duration_ns(range_str)
                step_ns = step_str.empty? ? DEFAULT_SUBQUERY_STEP_NS : PromQL.parse_duration_ns(step_str)
                offset_ns, at_mod = parse_optional_time_modifiers
                expr = SubqueryExpr.new(expr, range_ns, step_ns, offset_ns, at_mod)
              else
                unless expr.is_a?(VectorSelector)
                  raise ParseError.new("Range selector [#{inside}] requires a vector selector (use [range:step] for subqueries)")
                end
                unless expr.offset_ns == 0_i64 && expr.at_modifier.none?
                  raise ParseError.new("Cannot apply range selector after offset/@ modifier")
                end
                range_ns = PromQL.parse_duration_ns(inside)
                offset_ns, at_mod = parse_optional_time_modifiers
                expr = MatrixSelector.new(expr, range_ns, offset_ns, at_mod)
              end
            elsif expr.is_a?(VectorSelector) && expr.offset_ns == 0_i64 && expr.at_modifier.none? && has_time_modifier_ahead?
              offset_ns, at_mod = parse_optional_time_modifiers
              expr = VectorSelector.new(expr.metric_name, expr.matchers, offset_ns, at_mod)
            else
              break
            end
          end
          expr
        end

        private def has_time_modifier_ahead? : Bool
          skip_ws
          return true if peek == '@'
          peek_keyword?("offset")
        end

        private def parse_optional_time_modifiers : {Int64, AtModifier}
          offset_ns = 0_i64
          at_mod = AtModifier.new
          seen_offset = false
          seen_at = false

          2.times do
            skip_ws
            if !seen_offset && try_match_keyword("offset")
              skip_ws
              dur_start = @pos
              if peek == '-' || peek == '+'
                @pos += 1
              end
              while @pos < @src.size && @src[@pos].ascii_alphanumeric?
                @pos += 1
              end
              dur_raw = @src[dur_start...@pos]
              offset_ns = PromQL.parse_signed_duration_ns(dur_raw)
              seen_offset = true
            elsif !seen_at && peek == '@'
              @pos += 1
              skip_ws
              if try_match_keyword("start")
                skip_ws
                expect_char('(')
                skip_ws
                expect_char(')')
                at_mod = AtModifier.new(AtModifierKind::Start)
              elsif try_match_keyword("end")
                skip_ws
                expect_char('(')
                skip_ws
                expect_char(')')
                at_mod = AtModifier.new(AtModifierKind::End)
              else
                sign = 1.0
                if peek == '-'
                  sign = -1.0
                  @pos += 1
                elsif peek == '+'
                  @pos += 1
                end
                skip_ws
                ts_sec = sign * parse_number.value
                at_mod = AtModifier.new(AtModifierKind::Timestamp, (ts_sec * 1_000_000_000.0).to_i64)
              end
              seen_at = true
            else
              break
            end
          end

          {offset_ns, at_mod}
        end

        private def parse_vector_matching(allow_bool : Bool) : VectorMatching
          return_bool = false
          if allow_bool
            skip_ws
            if try_match_keyword("bool")
              return_bool = true
            end
          end

          is_on = false
          matching_labels = [] of String
          skip_ws
          if try_match_keyword("on")
            is_on = true
            matching_labels = parse_label_list
          elsif try_match_keyword("ignoring")
            is_on = false
            matching_labels = parse_label_list
          end

          cardinality = VectorMatchCardinality::OneToOne
          include_labels = [] of String
          skip_ws
          if try_match_keyword("group_left")
            cardinality = VectorMatchCardinality::ManyToOne
            include_labels = try_parse_optional_group_label_list
          elsif try_match_keyword("group_right")
            cardinality = VectorMatchCardinality::OneToMany
            include_labels = try_parse_optional_group_label_list
          end

          VectorMatching.new(
            on: is_on,
            matching_labels: matching_labels,
            cardinality: cardinality,
            include_labels: include_labels,
            return_bool: return_bool,
          )
        end

        private def parse_label_list : Array(String)
          skip_ws
          expect_char('(')
          cols = [] of String
          skip_ws
          unless peek == ')'
            loop do
              skip_ws
              c = read_ident
              raise ParseError.new("Expected label name in label list at position #{@pos}") if c.empty?
              cols << c
              skip_ws
              break unless peek == ','
              @pos += 1
              skip_ws
              break if peek == ')'
            end
          end
          expect_char(')')
          cols
        end

        private def try_parse_optional_group_label_list : Array(String)
          skip_ws
          return [] of String unless peek == '('
          saved = @pos
          begin
            cols = parse_label_list
            skip_ws
            # If nothing valid follows for the RHS expression, this `(...)` was
            # actually the parenthesized RHS expression itself (e.g. `a * on(x) group_left (b)`).
            if eof? || peek == ')' || peek == ',' || peek == ']'
              @pos = saved
              return [] of String
            end
            cols
          rescue ParseError
            @pos = saved
            [] of String
          end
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
                skip_ws
                break if peek == ')'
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

        private def ident_char?(c : Char) : Bool
          c.ascii_alphanumeric? || c == '_' || c == ':' || c == '.'
        end

        private def peek_keyword?(kw : String) : Bool
          return false if @pos + kw.size > @src.size
          slice = @src[@pos, kw.size]
          return false unless slice.compare(kw, case_insensitive: true) == 0
          after = @pos + kw.size
          return true if after >= @src.size
          !ident_char?(@src[after])
        end

        private def try_match_keyword(kw : String) : Bool
          if peek_keyword?(kw)
            @pos += kw.size
            true
          else
            false
          end
        end

        private def read_ident : String
          start = @pos
          while @pos < @src.size && ident_char?(@src[@pos])
            @pos += 1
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
      # selectors into single-scan SQL queries against Querious's `otel_metrics`
      # (or normalized `datapoints` + `series`) tables and applying vectorized
      # sliding-window evaluation in $O(S + T)$ with optional distributed
      # `query_runner` execution and strict `tenant_id` isolation.
      class Engine
        DEFAULT_LOOKBACK_NS = 300_i64 * 1_000_000_000_i64 # 5 minutes

        alias QueryRunner = Proc(String, String?, CancellationToken, RecordBatchStream)

        # Pre-sorted, prefix-indexed time series cached once per selector scan
        # for O(S + T) sliding-window evaluation across all range steps.
        private class CachedSeries
          getter labels : Hash(String, String)
          getter timestamps : Array(Int64)
          getter values : Array(Float64)
          getter prefix_inc : Array(Float64)
          getter prefix_sum : Array(Float64)
          getter? has_non_finite : Bool

          def initialize(@labels : Hash(String, String), pts : Array({Int64, Float64}))
            pts.sort_by!(&.[0])
            n = pts.size
            @timestamps = Array(Int64).new(n)
            @values = Array(Float64).new(n)
            @prefix_inc = Array(Float64).new(n)
            @prefix_sum = Array(Float64).new(n)
            non_finite = false

            inc_acc = 0.0
            sum_acc = 0.0
            pts.each_with_index do |(ts, val), i|
              @timestamps << ts
              @values << val
              non_finite = true unless val.finite?
              if i > 0
                prev = @values[i - 1]
                inc_acc += (val < prev ? val : (val - prev))
              end
              sum_acc += val
              @prefix_inc << inc_acc
              @prefix_sum << sum_acc
            end
            @has_non_finite = non_finite
          end

          # Counter increase over `[left, right)` in O(1) via precomputed prefix sums
          # (with direct scan fallback for tiny windows or non-finite values).
          def range_increase(left : Int32, right : Int32) : Float64?
            n = right - left
            return nil if n < 2
            if @has_non_finite || n <= 8
              total = 0.0
              prev = @values[left]
              i = left + 1
              while i < right
                curr = @values[i]
                total += (curr < prev ? curr : (curr - prev))
                prev = curr
                i += 1
              end
              return total
            end
            @prefix_inc[right - 1] - @prefix_inc[left]
          end

          # Sum over `[left, right)` in O(1) via precomputed prefix sums
          # (with direct scan fallback for tiny windows or non-finite values).
          def range_sum(left : Int32, right : Int32) : Float64
            n = right - left
            return 0.0 if n <= 0
            if @has_non_finite || n <= 8
              acc = 0.0
              i = left
              while i < right
                acc += @values[i]
                i += 1
              end
              return acc
            end
            left == 0 ? @prefix_sum[right - 1] : (@prefix_sum[right - 1] - @prefix_sum[left - 1])
          end
        end

        # Monotonic sliding-window cursor for O(S + T) evaluation of range
        # functions across monotonically increasing evaluation timestamps.
        private class WindowCursor
          property left : Int32 = 0
          property right : Int32 = 0
          property last_eval_ns : Int64 = Int64::MIN
          getter deque = Deque(Int32).new

          def reset : Nil
            @left = 0
            @right = 0
            @last_eval_ns = Int64::MIN
            @deque.clear
          end

          # Advances `[left, right)` to cover `[window_start, eval_ns]` in O(1) amortized.
          def advance(ts : Array(Int64), window_start : Int64, eval_ns : Int64) : Nil
            reset if eval_ns < @last_eval_ns
            @last_eval_ns = eval_ns
            n = ts.size
            while @right < n && ts[@right] <= eval_ns
              @right += 1
            end
            while @left < @right && ts[@left] < window_start
              @left += 1
            end
          end

          # Advances `[left, right)` while maintaining a monotonic deque for
          # O(1) amortized `min_over_time` (`is_min: true`) or `max_over_time`.
          def advance_extremum(
            ts : Array(Int64),
            vals : Array(Float64),
            window_start : Int64,
            eval_ns : Int64,
            is_min : Bool,
          ) : Nil
            reset if eval_ns < @last_eval_ns
            @last_eval_ns = eval_ns
            n = ts.size
            while @right < n && ts[@right] <= eval_ns
              v = vals[@right]
              if is_min
                while !@deque.empty? && vals[@deque.last] >= v
                  @deque.pop
                end
              else
                while !@deque.empty? && vals[@deque.last] <= v
                  @deque.pop
                end
              end
              @deque.push(@right)
              @right += 1
            end
            while @left < @right && ts[@left] < window_start
              @left += 1
            end
            while !@deque.empty? && @deque.first < @left
              @deque.shift
            end
          end
        end

        # Pre-fetched selector cache and per-AST-node sliding-window state for
        # single-scan vectorized `query_range` evaluation.
        private class RangeEvalContext
          getter selector_data : Hash(String, Array(CachedSeries))
          getter query_start_ns : Int64
          getter query_end_ns : Int64
          getter vector_cursors = {} of UInt64 => {Array(Int32), Int64}
          getter matrix_cursors = {} of UInt64 => Array(WindowCursor)

          def initialize(
            @selector_data : Hash(String, Array(CachedSeries)),
            @query_start_ns : Int64 = 0_i64,
            @query_end_ns : Int64 = 0_i64,
          )
          end

          def fork_cursors : RangeEvalContext
            RangeEvalContext.new(@selector_data, @query_start_ns, @query_end_ns)
          end

          def series_for(sel_key : String) : Array(CachedSeries)
            @selector_data[sel_key]? || [] of CachedSeries
          end

          def vector_cursor_array(node_id : UInt64, count : Int32, eval_ns : Int64) : Array(Int32)
            if entry = @vector_cursors[node_id]?
              arr, last_ts = entry
              if eval_ns < last_ts
                arr.fill(0)
              end
              @vector_cursors[node_id] = {arr, eval_ns}
              arr
            else
              arr = Array(Int32).new(count, 0)
              @vector_cursors[node_id] = {arr, eval_ns}
              arr
            end
          end

          def matrix_cursor_array(node_id : UInt64, count : Int32) : Array(WindowCursor)
            @matrix_cursors[node_id] ||= Array(WindowCursor).new(count) { WindowCursor.new }
          end
        end

        getter session : Session
        getter metrics_table : String
        getter series_store : SeriesStore?
        getter series_table : String?
        getter lookback_ns : Int64
        getter query_runner : QueryRunner?

        def initialize(
          @session : Session,
          @metrics_table : String = "otel_metrics",
          @series_store : SeriesStore? = nil,
          @lookback_ns : Int64 = DEFAULT_LOOKBACK_NS,
          @series_table : String? = nil,
          @query_runner : QueryRunner? = nil,
        )
        end

        # Evaluates a PromQL instant query at `eval_time_sec` (Unix seconds),
        # optionally scoped to `tenant_id`.
        def query_instant(
          promql : String,
          eval_time_sec : Float64 = Time.utc.to_unix_f,
          cancellation : CancellationToken = CancellationToken.new,
          tenant_id : String? = nil,
        ) : Array(InstantSample)
          ast = Parser.parse(promql)
          eval_ns = (eval_time_sec * 1_000_000_000.0).to_i64
          range_ctx = prefetch_selectors(ast, eval_ns, eval_ns, cancellation, tenant_id)
          eval_expr_cached(ast, eval_ns, eval_time_sec, cancellation, range_ctx)
        end

        # Evaluates a PromQL range query over `[start_sec, end_sec]` with `step_sec`.
        # Pre-fetches every unique selector in ONE single SQL/query scan over
        # the full required range + lookback + offsets/subqueries and evaluates
        # all timestamps in memory via O(S + T) sliding-window pointers.
        def query_range(
          promql : String,
          start_sec : Float64,
          end_sec : Float64,
          step_sec : Float64,
          cancellation : CancellationToken = CancellationToken.new,
          tenant_id : String? = nil,
        ) : Array(RangeSeries)
          raise ArgumentError.new("step must be > 0") if step_sec <= 0.0
          raise ArgumentError.new("end must be >= start") if end_sec < start_sec

          ast = Parser.parse(promql)
          start_ns = (start_sec * 1_000_000_000.0).to_i64
          end_ns = (end_sec * 1_000_000_000.0).to_i64

          # Single-scan pre-fetch of all referenced selectors over full range + lookback
          range_ctx = prefetch_selectors(ast, start_ns, end_ns, cancellation, tenant_id)

          by_key = {} of String => {Hash(String, String), Array({Float64, Float64})}
          step_idx = 0_i64
          loop do
            t = start_sec + step_idx.to_f64 * step_sec
            break if t > end_sec + 1e-9
            cancellation.check!
            eval_ns = (t * 1_000_000_000.0).to_i64
            samples = eval_expr_cached(ast, eval_ns, t, cancellation, range_ctx)
            samples.each do |s|
              key = label_set_key(s.labels)
              entry = by_key[key]?
              unless entry
                entry = {s.labels, [] of {Float64, Float64}}
                by_key[key] = entry
              end
              entry[1] << {t, s.value}
            end
            step_idx += 1_i64
          end

          by_key.values.map { |(lbls, vals)| RangeSeries.new(lbls, vals) }
        end

        # Lists all distinct label names from `series_store` or SQL `otel_metrics`,
        # scoped to `tenant_id` when provided.
        def label_names(
          tenant_id : String? = nil,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Array(String)
          if store = @series_store
            return store.label_names(tenant_id)
          end
          names = Set(String).new
          fetch_all_series_labels(tenant_id, cancellation).each do |lbls|
            lbls.each_key { |k| names.add(k) }
          end
          names.to_a.sort!
        end

        # Lists all distinct values for `label_name`, scoped to `tenant_id` when provided.
        def label_values(
          label_name : String,
          tenant_id : String? = nil,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Array(String)
          if store = @series_store
            return store.label_values(label_name, tenant_id)
          end
          vals = Set(String).new
          fetch_all_series_labels(tenant_id, cancellation).each do |lbls|
            if v = lbls[label_name]?
              vals.add(v)
            end
          end
          vals.to_a.sort!
        end

        # Returns metric metadata keyed by metric name for `/api/v1/metadata`,
        # optionally filtered by `metric` and capped by `limit`.
        def metadata(
          metric : String? = nil,
          limit : Int32? = nil,
          tenant_id : String? = nil,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Hash(String, Array(RemoteWriteCodec::MetricMeta))
          names = label_values("__name__", tenant_id, cancellation)
          if m = metric
            unless m.empty?
              names.select! { |n| n == m }
            end
          end
          if lim = limit
            raise ArgumentError.new("limit must be >= 0") if lim < 0
            names = names.first(lim)
          end
          result = {} of String => Array(RemoteWriteCodec::MetricMeta)
          names.each do |name|
            result[name] = [RemoteWriteCodec::MetricMeta.new("gauge", "", "")]
          end
          result
        end

        # Lists matching series label sets for `/api/v1/series?match[]=...`,
        # using `SeriesStore` inverted postings when attached (zero `JSON.parse`).
        def series(
          match_selectors : Array(String) = [] of String,
          tenant_id : String? = nil,
          cancellation : CancellationToken = CancellationToken.new,
        ) : Array(Hash(String, String))
          parsed_matchers = match_selectors.map do |sel_str|
            ast = Parser.parse(sel_str)
            unless ast.is_a?(VectorSelector)
              raise ParseError.new("Series match[] must be a vector selector: #{sel_str.inspect}")
            end
            ast
          end

          if store = @series_store
            if parsed_matchers.empty?
              return (tenant_id ? store.series_for_tenant(tenant_id) : store.all_series).map(&.labels)
            end
            matched_ids = Set(UInt64).new
            results = [] of Hash(String, String)
            parsed_matchers.each do |sel|
              store_matchers = build_store_matchers(sel)
              candidates = store.match_label_matchers(store_matchers, tenant_id)
              candidates.each do |entry|
                next if matched_ids.includes?(entry.series_id)
                matched_ids.add(entry.series_id)
                results << entry.labels
              end
            end
            return results
          end

          all = fetch_all_series_labels(tenant_id, cancellation)
          return all if parsed_matchers.empty?
          all.select do |lbls|
            parsed_matchers.any? { |sel| matches_selector?(lbls, sel) }
          end
        end

        # Walks the PromQL AST and pre-fetches every unique `VectorSelector` in
        # ONE single SQL/query scan covering the union of all required ranges,
        # lookbacks, `offset`/`@` modifiers, and nested subqueries.
        private def prefetch_selectors(
          ast : Expr,
          start_ns : Int64,
          end_ns : Int64,
          cancel : CancellationToken,
          tenant_id : String?,
        ) : RangeEvalContext
          selectors = {} of String => {VectorSelector, Int64, Int64}
          collect_selectors(ast, start_ns, end_ns, start_ns, end_ns, selectors)

          selector_data = {} of String => Array(CachedSeries)
          selectors.each do |sel_key, (selector, fetch_start, fetch_end)|
            cancel.check!
            raw_series = fetch_selector_series(selector, fetch_start, fetch_end, cancel, tenant_id)
            cached = Array(CachedSeries).new(raw_series.size)
            raw_series.each do |lbls, pts|
              next if pts.empty?
              cached << CachedSeries.new(lbls, pts)
            end
            selector_data[sel_key] = cached
          end

          RangeEvalContext.new(selector_data, start_ns, end_ns)
        end

        private def resolve_window_bounds(
          cur_start_ns : Int64,
          cur_end_ns : Int64,
          query_start_ns : Int64,
          query_end_ns : Int64,
          offset_ns : Int64,
          at_mod : AtModifier,
        ) : {Int64, Int64}
          if at_mod.none?
            {cur_start_ns - offset_ns, cur_end_ns - offset_ns}
          else
            ts = at_mod.resolve(cur_start_ns, query_start_ns, query_end_ns) - offset_ns
            {ts, ts}
          end
        end

        private def record_selector_window(
          selector : VectorSelector,
          win_start : Int64,
          win_end : Int64,
          collected : Hash(String, {VectorSelector, Int64, Int64}),
        ) : Nil
          key = selector_cache_key(selector)
          if existing = collected[key]?
            collected[key] = {existing[0], Math.min(existing[1], win_start), Math.max(existing[2], win_end)}
          else
            collected[key] = {selector, win_start, win_end}
          end
        end

        private def collect_selectors(
          expr : Expr,
          cur_start_ns : Int64,
          cur_end_ns : Int64,
          query_start_ns : Int64,
          query_end_ns : Int64,
          collected : Hash(String, {VectorSelector, Int64, Int64}),
        ) : Nil
          case expr
          when VectorSelector
            eff_start, eff_end = resolve_window_bounds(
              cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, expr.offset_ns, expr.at_modifier
            )
            record_selector_window(expr, eff_start - @lookback_ns, eff_end, collected)
          when MatrixSelector
            eff_start, eff_end = resolve_window_bounds(
              cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, expr.offset_ns, expr.at_modifier
            )
            record_selector_window(expr.selector, eff_start - expr.range_ns - @lookback_ns, eff_end, collected)
          when SubqueryExpr
            eff_start, eff_end = resolve_window_bounds(
              cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, expr.offset_ns, expr.at_modifier
            )
            collect_selectors(
              expr.expr,
              eff_start - expr.range_ns - expr.step_ns,
              eff_end,
              query_start_ns,
              query_end_ns,
              collected,
            )
          when CallExpr
            expr.args.each do |a|
              collect_selectors(a, cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, collected)
            end
          when AggregateExpr
            if p = expr.param
              collect_selectors(p, cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, collected)
            end
            collect_selectors(expr.expr, cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, collected)
          when BinaryExpr
            collect_selectors(expr.lhs, cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, collected)
            collect_selectors(expr.rhs, cur_start_ns, cur_end_ns, query_start_ns, query_end_ns, collected)
          end
        end

        private def apply_time_modifiers(
          eval_ns : Int64,
          offset_ns : Int64,
          at_mod : AtModifier,
          ctx : RangeEvalContext,
        ) : Int64
          at_mod.resolve(eval_ns, ctx.query_start_ns, ctx.query_end_ns) - offset_ns
        end

        private def selector_cache_key(selector : VectorSelector) : String
          String.build do |io|
            io << selector.metric_name << '\0'
            sorted = selector.matchers.sort_by { |m| {m.name, m.op.value, m.value} }
            sorted.each do |m|
              io << m.name << '\u0001' << m.op.value << '\u0001' << m.value << '\0'
            end
          end
        end

        private def eval_expr_cached(
          expr : Expr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
        ) : Array(InstantSample)
          case expr
          when NumberLit
            [InstantSample.new({} of String => String, eval_sec, expr.value)]
          when VectorSelector
            eff_eval_ns = apply_time_modifiers(eval_ns, expr.offset_ns, expr.at_modifier, ctx)
            series_list = ctx.series_for(selector_cache_key(expr))
            cursors = ctx.vector_cursor_array(expr.object_id, series_list.size, eff_eval_ns)
            lookback_start = eff_eval_ns - @lookback_ns
            out = [] of InstantSample
            series_list.each_with_index do |series, idx|
              ts = series.timestamps
              n = ts.size
              r = cursors[idx]
              while r < n && ts[r] <= eff_eval_ns
                r += 1
              end
              cursors[idx] = r
              if r > 0 && ts[r - 1] >= lookback_start
                out << InstantSample.new(series.labels, eval_sec, series.values[r - 1])
              end
            end
            out
          when CallExpr
            eval_call_cached(expr, eval_ns, eval_sec, cancel, ctx)
          when AggregateExpr
            eval_aggregate_cached(expr, eval_ns, eval_sec, cancel, ctx)
          when BinaryExpr
            eval_binary_cached(expr, eval_ns, eval_sec, cancel, ctx)
          else
            raise ParseError.new("Unsupported PromQL expression: #{expr.class}")
          end
        end

        private def eval_subquery(
          sub : SubqueryExpr,
          eval_ns : Int64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
        ) : {Array(CachedSeries), Int64}
          eff_eval_ns = apply_time_modifiers(eval_ns, sub.offset_ns, sub.at_modifier, ctx)
          step_ns = sub.step_ns
          num_steps = sub.range_ns // step_ns
          first_ns = eff_eval_ns - num_steps * step_ns

          sub_ctx = ctx.fork_cursors
          by_key = {} of String => {Hash(String, String), Array({Int64, Float64})}

          t_ns = first_ns
          while t_ns <= eff_eval_ns
            cancel.check!
            t_sec = t_ns.to_f64 / 1_000_000_000.0
            samples = eval_expr_cached(sub.expr, t_ns, t_sec, cancel, sub_ctx)
            samples.each do |s|
              key = label_set_key(s.labels)
              entry = by_key[key]?
              unless entry
                entry = {s.labels, [] of {Int64, Float64}}
                by_key[key] = entry
              end
              entry[1] << {t_ns, s.value}
            end
            t_ns += step_ns
          end

          result = Array(CachedSeries).new(by_key.size)
          by_key.each_value do |(lbls, pts)|
            next if pts.empty?
            result << CachedSeries.new(lbls, pts)
          end
          {result, eff_eval_ns}
        end

        private def eval_range_call(
          expr : CallExpr,
          range_arg : Expr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
          extra_param : Float64 = 0.0,
        ) : Array(InstantSample)
          case range_arg
          when MatrixSelector
            eff_eval_ns = apply_time_modifiers(eval_ns, range_arg.offset_ns, range_arg.at_modifier, ctx)
            series_list = ctx.series_for(selector_cache_key(range_arg.selector))
            cursors = ctx.matrix_cursor_array(expr.object_id, series_list.size)
            window_start = eff_eval_ns - range_arg.range_ns
            is_min = expr.func == "min_over_time"
            is_max = expr.func == "max_over_time"

            out = [] of InstantSample
            series_list.each_with_index do |series, idx|
              cursor = cursors[idx]
              ts = series.timestamps
              vals = series.values
              if (is_min || is_max) && !series.has_non_finite?
                cursor.advance_extremum(ts, vals, window_start, eff_eval_ns, is_min)
              else
                cursor.advance(ts, window_start, eff_eval_ns)
              end

              left = cursor.left
              right = cursor.right
              next if right <= left

              computed = compute_range_value(
                expr.func, series, left, right, eff_eval_ns, extra_param,
                use_cursor_deque: true, cursor: cursor
              )
              if v = computed
                res_lbls = series.labels.dup
                res_lbls.delete("__name__")
                out << InstantSample.new(res_lbls, eval_sec, v)
              end
            end
            out
          when SubqueryExpr
            series_list, eff_eval_ns = eval_subquery(range_arg, eval_ns, cancel, ctx)
            out = [] of InstantSample
            series_list.each do |series|
              n = series.timestamps.size
              next if n <= 0
              computed = compute_range_value(
                expr.func, series, 0, n, eff_eval_ns, extra_param,
                use_cursor_deque: false, cursor: nil
              )
              if v = computed
                res_lbls = series.labels.dup
                res_lbls.delete("__name__")
                out << InstantSample.new(res_lbls, eval_sec, v)
              end
            end
            out
          else
            raise ParseError.new("#{expr.func} requires a range vector or subquery argument")
          end
        end

        private def compute_range_value(
          func : String,
          series : CachedSeries,
          left : Int32,
          right : Int32,
          eff_eval_ns : Int64,
          extra_param : Float64,
          use_cursor_deque : Bool = false,
          cursor : WindowCursor? = nil,
        ) : Float64?
          count = right - left
          return nil if count <= 0
          ts = series.timestamps
          vals = series.values

          case func
          when "rate"
            if count >= 2
              dt_ns = ts[right - 1] - ts[left]
              if dt_ns > 0_i64
                if inc = series.range_increase(left, right)
                  inc / (dt_ns.to_f64 / 1_000_000_000.0)
                end
              end
            end
          when "irate"
            if count >= 2
              dt_ns = ts[right - 1] - ts[right - 2]
              if dt_ns > 0_i64
                prev = vals[right - 2]
                curr = vals[right - 1]
                diff = curr < prev ? curr : (curr - prev)
                diff / (dt_ns.to_f64 / 1_000_000_000.0)
              end
            end
          when "increase"
            series.range_increase(left, right)
          when "delta"
            count >= 2 ? (vals[right - 1] - vals[left]) : nil
          when "idelta"
            count >= 2 ? (vals[right - 1] - vals[right - 2]) : nil
          when "avg_over_time"
            series.range_sum(left, right) / count.to_f64
          when "sum_over_time"
            series.range_sum(left, right)
          when "min_over_time"
            if use_cursor_deque && !series.has_non_finite? && (cur = cursor) && !cur.deque.empty?
              vals[cur.deque.first]
            else
              m = vals[left]
              i = left + 1
              while i < right
                v = vals[i]
                m = v if m.nan? || (!v.nan? && v < m)
                i += 1
              end
              m
            end
          when "max_over_time"
            if use_cursor_deque && !series.has_non_finite? && (cur = cursor) && !cur.deque.empty?
              vals[cur.deque.first]
            else
              m = vals[left]
              i = left + 1
              while i < right
                v = vals[i]
                m = v if m.nan? || (!v.nan? && v > m)
                i += 1
              end
              m
            end
          when "count_over_time"
            count.to_f64
          when "last_over_time"
            vals[right - 1]
          when "present_over_time"
            1.0
          when "stddev_over_time", "stdvar_over_time"
            mean = series.range_sum(left, right) / count.to_f64
            var_sum = 0.0
            i = left
            while i < right
              d = vals[i] - mean
              var_sum += d * d
              i += 1
            end
            variance = var_sum / count.to_f64
            func == "stdvar_over_time" ? variance : Math.sqrt(variance)
          when "quantile_over_time"
            slice = Array(Float64).new(count) { |k| vals[left + k] }
            compute_quantile(extra_param, slice)
          when "changes"
            cnt = 0.0
            prev = vals[left]
            i = left + 1
            while i < right
              curr = vals[i]
              if curr != prev && !(curr.nan? && prev.nan?)
                cnt += 1.0
              end
              prev = curr
              i += 1
            end
            cnt
          when "resets"
            cnt = 0.0
            prev = vals[left]
            i = left + 1
            while i < right
              curr = vals[i]
              cnt += 1.0 if curr < prev
              prev = curr
              i += 1
            end
            cnt
          when "deriv"
            if count >= 2
              t0 = ts[left]
              sum_x = 0.0
              sum_y = 0.0
              i = left
              while i < right
                sum_x += (ts[i] - t0).to_f64 / 1_000_000_000.0
                sum_y += vals[i]
                i += 1
              end
              n_f = count.to_f64
              mean_x = sum_x / n_f
              mean_y = sum_y / n_f
              cov_xy = 0.0
              var_x = 0.0
              i = left
              while i < right
                dx = (ts[i] - t0).to_f64 / 1_000_000_000.0 - mean_x
                dy = vals[i] - mean_y
                cov_xy += dx * dy
                var_x += dx * dx
                i += 1
              end
              var_x == 0.0 ? Float64::NAN : (cov_xy / var_x)
            end
          when "predict_linear"
            if count >= 2
              t0 = ts[left]
              sum_x = 0.0
              sum_y = 0.0
              i = left
              while i < right
                sum_x += (ts[i] - t0).to_f64 / 1_000_000_000.0
                sum_y += vals[i]
                i += 1
              end
              n_f = count.to_f64
              mean_x = sum_x / n_f
              mean_y = sum_y / n_f
              cov_xy = 0.0
              var_x = 0.0
              i = left
              while i < right
                dx = (ts[i] - t0).to_f64 / 1_000_000_000.0 - mean_x
                dy = vals[i] - mean_y
                cov_xy += dx * dy
                var_x += dx * dx
                i += 1
              end
              if var_x == 0.0
                Float64::NAN
              else
                slope = cov_xy / var_x
                x_target = (eff_eval_ns - t0).to_f64 / 1_000_000_000.0 + extra_param
                mean_y + slope * (x_target - mean_x)
              end
            end
          else
            nil
          end
        end

        private def compute_quantile(q : Float64, vals : Array(Float64)) : Float64
          return Float64::NAN if q.nan?
          return -Float64::INFINITY if q < 0.0
          return Float64::INFINITY if q > 1.0
          clean = vals.reject(&.nan?)
          return Float64::NAN if clean.empty?
          clean.sort!
          n = clean.size
          return clean[0] if n == 1
          rank = q * (n - 1).to_f64
          lo = rank.floor.to_i32
          hi = Math.min(lo + 1, n - 1)
          frac = rank - lo.to_f64
          clean[lo] + frac * (clean[hi] - clean[lo])
        end

        private def round_promql(v : Float64, to_nearest : Float64) : Float64
          return v if v.nan? || v.infinite?
          return Float64::NAN if to_nearest.nan?
          return v if to_nearest == 0.0
          step = to_nearest.abs
          if step >= 1.0
            (v / step + 0.5).floor * step
          else
            inv = 1.0 / step
            (v * inv + 0.5).floor / inv
          end
        end

        private def extract_absent_labels(sel : VectorSelector) : Hash(String, String)
          name_counts = {} of String => Int32
          sel.matchers.each do |m|
            next if m.name == "__name__"
            name_counts[m.name] = (name_counts[m.name]? || 0) + 1
          end
          lbls = {} of String => String
          sel.matchers.each do |m|
            next unless m.op.eq?
            next if m.name == "__name__" || m.value.empty?
            next unless name_counts[m.name]? == 1
            lbls[m.name] = m.value
          end
          lbls
        end

        private def eval_scalar_arg(
          arg : Expr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
          desc : String,
        ) : Float64
          vec = eval_expr_cached(arg, eval_ns, eval_sec, cancel, ctx)
          raise ParseError.new("#{desc} must be a scalar") if vec.empty?
          vec[0].value
        end

        private def map_instant_vector(
          vec : Array(InstantSample),
          eval_sec : Float64,
          & : Float64 -> Float64
        ) : Array(InstantSample)
          out = Array(InstantSample).new(vec.size)
          vec.each do |s|
            lbls = s.labels.dup
            lbls.delete("__name__")
            out << InstantSample.new(lbls, eval_sec, yield s.value)
          end
          out
        end

        private def eval_call_cached(
          expr : CallExpr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
        ) : Array(InstantSample)
          case expr.func
          when "rate", "irate", "increase", "delta", "idelta",
               "avg_over_time", "sum_over_time", "min_over_time", "max_over_time", "count_over_time",
               "last_over_time", "present_over_time", "stddev_over_time", "stdvar_over_time",
               "changes", "resets", "deriv"
            unless expr.args.size == 1
              raise ParseError.new("#{expr.func} requires a single range vector argument")
            end
            eval_range_call(expr, expr.args[0], eval_ns, eval_sec, cancel, ctx)
          when "quantile_over_time"
            unless expr.args.size == 2
              raise ParseError.new("quantile_over_time expects 2 arguments (quantile, range_vector)")
            end
            q = eval_scalar_arg(expr.args[0], eval_ns, eval_sec, cancel, ctx, "quantile_over_time first argument")
            eval_range_call(expr, expr.args[1], eval_ns, eval_sec, cancel, ctx, extra_param: q)
          when "predict_linear"
            unless expr.args.size == 2
              raise ParseError.new("predict_linear expects 2 arguments (range_vector, t)")
            end
            t = eval_scalar_arg(expr.args[1], eval_ns, eval_sec, cancel, ctx, "predict_linear second argument")
            eval_range_call(expr, expr.args[0], eval_ns, eval_sec, cancel, ctx, extra_param: t)
          when "absent_over_time"
            unless expr.args.size == 1
              raise ParseError.new("absent_over_time expects 1 range vector argument")
            end
            arg = expr.args[0]
            present = eval_range_call(CallExpr.new("present_over_time", [arg]), arg, eval_ns, eval_sec, cancel, ctx)
            return [] of InstantSample unless present.empty?
            lbls = arg.is_a?(MatrixSelector) ? extract_absent_labels(arg.selector) : ({} of String => String)
            [InstantSample.new(lbls, eval_sec, 1.0)]
          when "absent"
            unless expr.args.size == 1
              raise ParseError.new("absent expects 1 argument")
            end
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            return [] of InstantSample unless vec.empty?
            arg = expr.args[0]
            lbls = arg.is_a?(VectorSelector) ? extract_absent_labels(arg) : ({} of String => String)
            [InstantSample.new(lbls, eval_sec, 1.0)]
          when "clamp"
            unless expr.args.size == 3
              raise ParseError.new("clamp expects 3 arguments (vector, min, max)")
            end
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            min_v = eval_scalar_arg(expr.args[1], eval_ns, eval_sec, cancel, ctx, "clamp min argument")
            max_v = eval_scalar_arg(expr.args[2], eval_ns, eval_sec, cancel, ctx, "clamp max argument")
            return [] of InstantSample if min_v > max_v
            map_instant_vector(vec, eval_sec) do |v|
              if min_v.nan? || max_v.nan?
                Float64::NAN
              elsif v.nan?
                Float64::NAN
              elsif v < min_v
                min_v
              elsif v > max_v
                max_v
              else
                v
              end
            end
          when "clamp_min"
            unless expr.args.size == 2
              raise ParseError.new("clamp_min expects 2 arguments (vector, min)")
            end
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            min_v = eval_scalar_arg(expr.args[1], eval_ns, eval_sec, cancel, ctx, "clamp_min min argument")
            map_instant_vector(vec, eval_sec) do |v|
              if min_v.nan? || v.nan?
                Float64::NAN
              else
                v < min_v ? min_v : v
              end
            end
          when "clamp_max"
            unless expr.args.size == 2
              raise ParseError.new("clamp_max expects 2 arguments (vector, max)")
            end
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            max_v = eval_scalar_arg(expr.args[1], eval_ns, eval_sec, cancel, ctx, "clamp_max max argument")
            map_instant_vector(vec, eval_sec) do |v|
              if max_v.nan? || v.nan?
                Float64::NAN
              else
                v > max_v ? max_v : v
              end
            end
          when "abs"
            raise ParseError.new("abs expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec, &.abs)
          when "ceil"
            raise ParseError.new("ceil expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec, &.ceil)
          when "floor"
            raise ParseError.new("floor expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec, &.floor)
          when "round"
            unless expr.args.size == 1 || expr.args.size == 2
              raise ParseError.new("round expects 1 or 2 arguments (vector[, to_nearest])")
            end
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            to_nearest = expr.args.size == 2 ? eval_scalar_arg(expr.args[1], eval_ns, eval_sec, cancel, ctx, "round second argument") : 1.0
            map_instant_vector(vec, eval_sec) { |v| round_promql(v, to_nearest) }
          when "sgn"
            raise ParseError.new("sgn expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) do |v|
              if v.nan?
                Float64::NAN
              elsif v > 0.0
                1.0
              elsif v < 0.0
                -1.0
              else
                0.0
              end
            end
          when "sqrt"
            raise ParseError.new("sqrt expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) do |v|
              v < 0.0 ? Float64::NAN : Math.sqrt(v)
            end
          when "ln"
            raise ParseError.new("ln expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) do |v|
              if v.nan? || v < 0.0
                Float64::NAN
              elsif v == 0.0
                -Float64::INFINITY
              else
                Math.log(v)
              end
            end
          when "log2"
            raise ParseError.new("log2 expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) do |v|
              if v.nan? || v < 0.0
                Float64::NAN
              elsif v == 0.0
                -Float64::INFINITY
              else
                Math.log2(v)
              end
            end
          when "log10"
            raise ParseError.new("log10 expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) do |v|
              if v.nan? || v < 0.0
                Float64::NAN
              elsif v == 0.0
                -Float64::INFINITY
              else
                Math.log10(v)
              end
            end
          when "exp"
            raise ParseError.new("exp expects 1 argument") unless expr.args.size == 1
            map_instant_vector(eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx), eval_sec) { |v| Math.exp(v) }
          when "scalar"
            raise ParseError.new("scalar expects 1 argument") unless expr.args.size == 1
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            val = vec.size == 1 ? vec[0].value : Float64::NAN
            [InstantSample.new({} of String => String, eval_sec, val)]
          when "vector"
            raise ParseError.new("vector expects 1 argument") unless expr.args.size == 1
            val = eval_scalar_arg(expr.args[0], eval_ns, eval_sec, cancel, ctx, "vector argument")
            [InstantSample.new({} of String => String, eval_sec, val)]
          when "time"
            raise ParseError.new("time expects 0 arguments") unless expr.args.empty?
            [InstantSample.new({} of String => String, eval_sec, eval_sec)]
          when "pi"
            raise ParseError.new("pi expects 0 arguments") unless expr.args.empty?
            [InstantSample.new({} of String => String, eval_sec, Math::PI)]
          when "sort"
            raise ParseError.new("sort expects 1 argument") unless expr.args.size == 1
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            vec.sort do |a, b|
              if a.value.nan? && b.value.nan?
                label_set_key(a.labels) <=> label_set_key(b.labels)
              elsif a.value.nan?
                1
              elsif b.value.nan?
                -1
              else
                cmp = (a.value <=> b.value) || 0
                cmp == 0 ? (label_set_key(a.labels) <=> label_set_key(b.labels)) : cmp
              end
            end
          when "sort_desc"
            raise ParseError.new("sort_desc expects 1 argument") unless expr.args.size == 1
            vec = eval_expr_cached(expr.args[0], eval_ns, eval_sec, cancel, ctx)
            vec.sort do |a, b|
              if a.value.nan? && b.value.nan?
                label_set_key(a.labels) <=> label_set_key(b.labels)
              elsif a.value.nan?
                1
              elsif b.value.nan?
                -1
              else
                cmp = (b.value <=> a.value) || 0
                cmp == 0 ? (label_set_key(a.labels) <=> label_set_key(b.labels)) : cmp
              end
            end
          when "histogram_quantile"
            unless expr.args.size == 2
              raise ParseError.new("histogram_quantile expects 2 arguments (phi, vector)")
            end
            phi = eval_scalar_arg(expr.args[0], eval_ns, eval_sec, cancel, ctx, "histogram_quantile first argument")

            vec = eval_expr_cached(expr.args[1], eval_ns, eval_sec, cancel, ctx)
            # Group buckets by all labels except `le` and `__name__`
            groups = {} of String => {Hash(String, String), Array({Float64, Float64})}
            vec.each do |s|
              le_str = s.labels["le"]?
              next unless le_str
              le_low = le_str.downcase
              bound = if le_low == "+inf" || le_low == "inf"
                        Float64::INFINITY
                      elsif le_low == "-inf"
                        -Float64::INFINITY
                      else
                        le_str.to_f64? || next
                      end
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
              if phi.nan?
                out << InstantSample.new(grp_lbls, eval_sec, Float64::NAN)
                next
              elsif phi < 0.0
                out << InstantSample.new(grp_lbls, eval_sec, -Float64::INFINITY)
                next
              elsif phi > 1.0
                out << InstantSample.new(grp_lbls, eval_sec, Float64::INFINITY)
                next
              elsif buckets.size < 2 || buckets.any? { |(_, c)| c.nan? }
                out << InstantSample.new(grp_lbls, eval_sec, Float64::NAN)
                next
              end
              buckets.sort! { |a, b| (a[0] <=> b[0]) || 0 }
              bounds = buckets.map(&.[0])
              counts = buckets.map(&.[1])
              qv = Functions.histogram_quantile(phi, bounds, counts) || Float64::NAN
              out << InstantSample.new(grp_lbls, eval_sec, qv)
            end
            out
          else
            raise ParseError.new("Unsupported PromQL function: #{expr.func}")
          end
        end

        private def eval_aggregate_cached(
          expr : AggregateExpr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
        ) : Array(InstantSample)
          input = eval_expr_cached(expr.expr, eval_ns, eval_sec, cancel, ctx)

          # `topk` / `bottomk` preserve original series labels and return up to `k` series per group
          if expr.op == "topk" || expr.op == "bottomk"
            param_expr = expr.param || raise ParseError.new("#{expr.op} requires a scalar k parameter")
            k_val = eval_scalar_arg(param_expr, eval_ns, eval_sec, cancel, ctx, "#{expr.op} parameter")
            return [] of InstantSample if k_val.nan? || k_val < 1.0
            k = k_val >= Int32::MAX.to_f64 ? Int32::MAX : k_val.to_i32

            sample_groups = {} of String => Array(InstantSample)
            input.each do |s|
              grp_lbls = group_labels_for(s.labels, expr.grouping, expr.without?)
              key = label_set_key(grp_lbls)
              list = sample_groups[key]?
              unless list
                list = [] of InstantSample
                sample_groups[key] = list
              end
              list << s
            end

            desc = expr.op == "topk"
            topk_out = [] of InstantSample
            sample_groups.each_value do |list|
              valid = list.reject { |s| s.value.nan? }
              valid.sort! do |a, b|
                cmp = desc ? ((b.value <=> a.value) || 0) : ((a.value <=> b.value) || 0)
                cmp == 0 ? (label_set_key(a.labels) <=> label_set_key(b.labels)) : cmp
              end
              valid.first(k).each do |s|
                topk_out << InstantSample.new(s.labels.dup, eval_sec, s.value)
              end
            end
            return topk_out
          end

          quantile_phi = 0.0
          if expr.op == "quantile"
            param_expr = expr.param || raise ParseError.new("quantile requires a scalar phi parameter")
            quantile_phi = eval_scalar_arg(param_expr, eval_ns, eval_sec, cancel, ctx, "quantile parameter")
          end

          groups = {} of String => {Hash(String, String), Array(Float64)}
          input.each do |s|
            grp_lbls = group_labels_for(s.labels, expr.grouping, expr.without?)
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
                  when "sum" then vals.sum
                  when "avg" then vals.sum / vals.size.to_f64
                  when "min"
                    m = vals[0]
                    vals.each { |v| m = v if m.nan? || (!v.nan? && v < m) }
                    m
                  when "max"
                    m = vals[0]
                    vals.each { |v| m = v if m.nan? || (!v.nan? && v > m) }
                    m
                  when "count" then vals.size.to_f64
                  when "group" then 1.0
                  when "stddev", "stdvar"
                    mean = vals.sum / vals.size.to_f64
                    var_sum = 0.0
                    vals.each { |v| d = v - mean; var_sum += d * d }
                    variance = var_sum / vals.size.to_f64
                    expr.op == "stdvar" ? variance : Math.sqrt(variance)
                  when "quantile"
                    compute_quantile(quantile_phi, vals)
                  else
                    raise ParseError.new("Unsupported aggregation op: #{expr.op}")
                  end
            out << InstantSample.new(grp_lbls, eval_sec, agg)
          end
          out
        end

        private def group_labels_for(
          labels : Hash(String, String),
          grouping : Array(String),
          without : Bool,
        ) : Hash(String, String)
          grp_lbls = {} of String => String
          if without
            labels.each do |k, v|
              next if k == "__name__" || grouping.includes?(k)
              grp_lbls[k] = v
            end
          else
            grouping.each do |k|
              if v = labels[k]?
                grp_lbls[k] = v
              end
            end
          end
          grp_lbls
        end

        private def is_scalar_expr?(expr : Expr) : Bool
          case expr
          when NumberLit
            true
          when CallExpr
            expr.func == "scalar" || expr.func == "time" || expr.func == "pi"
          when BinaryExpr
            is_scalar_expr?(expr.lhs) && is_scalar_expr?(expr.rhs)
          else
            false
          end
        end

        private def eval_binary_cached(
          expr : BinaryExpr,
          eval_ns : Int64,
          eval_sec : Float64,
          cancel : CancellationToken,
          ctx : RangeEvalContext,
        ) : Array(InstantSample)
          left = eval_expr_cached(expr.lhs, eval_ns, eval_sec, cancel, ctx)
          right = eval_expr_cached(expr.rhs, eval_ns, eval_sec, cancel, ctx)

          matching = expr.matching
          is_comp = comparison_op?(expr.op)
          ret_bool = matching.return_bool?
          drop_name = !is_comp || ret_bool

          left_scalar = is_scalar_expr?(expr.lhs) && left.size == 1
          right_scalar = is_scalar_expr?(expr.rhs) && right.size == 1

          results = [] of InstantSample
          if left_scalar && right_scalar
            if v = apply_binary(expr.op, left[0].value, right[0].value, ret_bool)
              results << InstantSample.new({} of String => String, eval_sec, v)
            end
            return results
          elsif right_scalar
            rv = right[0].value
            left.each do |l|
              if v = apply_binary(expr.op, l.value, rv, ret_bool)
                lbls = l.labels.dup
                lbls.delete("__name__") if drop_name
                results << InstantSample.new(lbls, eval_sec, v)
              end
            end
            return results
          elsif left_scalar
            lv = left[0].value
            right.each do |r|
              v = if is_comp && !ret_bool
                    compare_values(expr.op, lv, r.value) ? r.value : nil
                  else
                    apply_binary(expr.op, lv, r.value, ret_bool)
                  end
              if val = v
                lbls = r.labels.dup
                lbls.delete("__name__") if drop_name
                results << InstantSample.new(lbls, eval_sec, val)
              end
            end
            return results
          end

          # Vector-to-vector set operators (`and`, `or`, `unless`)
          case expr.op
          when "and"
            right_keys = Set(String).new
            right.each { |r| right_keys.add(vector_match_key(r.labels, matching)) }
            left.each do |l|
              if right_keys.includes?(vector_match_key(l.labels, matching))
                results << InstantSample.new(l.labels.dup, eval_sec, l.value)
              end
            end
            return results
          when "unless"
            right_keys = Set(String).new
            right.each { |r| right_keys.add(vector_match_key(r.labels, matching)) }
            left.each do |l|
              unless right_keys.includes?(vector_match_key(l.labels, matching))
                results << InstantSample.new(l.labels.dup, eval_sec, l.value)
              end
            end
            return results
          when "or"
            left_keys = Set(String).new
            left.each do |l|
              left_keys.add(vector_match_key(l.labels, matching))
              results << InstantSample.new(l.labels.dup, eval_sec, l.value)
            end
            right.each do |r|
              unless left_keys.includes?(vector_match_key(r.labels, matching))
                results << InstantSample.new(r.labels.dup, eval_sec, r.value)
              end
            end
            return results
          end

          # Vector-to-vector arithmetic & comparison with `on`/`ignoring`/`group_left`/`group_right`
          left_groups = {} of String => Array(InstantSample)
          left.each do |l|
            lk = vector_match_key(l.labels, matching)
            (left_groups[lk] ||= [] of InstantSample) << l
          end
          right_groups = {} of String => Array(InstantSample)
          right.each do |r|
            rk = vector_match_key(r.labels, matching)
            (right_groups[rk] ||= [] of InstantSample) << r
          end

          left_groups.each do |key, l_list|
            r_list = right_groups[key]?
            next unless r_list

            case matching.cardinality
            when VectorMatchCardinality::OneToOne
              if l_list.size > 1 || r_list.size > 1
                raise Querious::Error.new("found duplicate series for the match group; use group_left or group_right")
              end
            when VectorMatchCardinality::ManyToOne
              if r_list.size > 1
                raise Querious::Error.new("found duplicate series for the match group on the right-hand side of group_left")
              end
            when VectorMatchCardinality::OneToMany
              if l_list.size > 1
                raise Querious::Error.new("found duplicate series for the match group on the left-hand side of group_right")
              end
            end

            l_list.each do |l|
              r_list.each do |r|
                if v = apply_binary(expr.op, l.value, r.value, ret_bool)
                  res_lbls = build_binary_result_labels(l.labels, r.labels, matching, drop_name)
                  results << InstantSample.new(res_lbls, eval_sec, v)
                end
              end
            end
          end

          results
        end

        private def vector_match_key(labels : Hash(String, String), matching : VectorMatching) : String
          String.build do |io|
            if matching.on?
              matching.matching_labels.sort.each do |k|
                v = labels[k]? || ""
                io << k << '=' << v << '\0'
              end
            else
              labels.keys.sort.each do |k|
                next if k == "__name__"
                next if matching.matching_labels.includes?(k)
                v = labels[k]
                next if v.empty?
                io << k << '=' << v << '\0'
              end
            end
          end
        end

        private def build_binary_result_labels(
          lhs : Hash(String, String),
          rhs : Hash(String, String),
          matching : VectorMatching,
          drop_name : Bool,
        ) : Hash(String, String)
          case matching.cardinality
          when VectorMatchCardinality::ManyToOne
            lbls = lhs.dup
            lbls.delete("__name__") if drop_name
            matching.include_labels.each do |inc|
              if rv = rhs[inc]?
                lbls[inc] = rv unless rv.empty?
              end
            end
            lbls
          when VectorMatchCardinality::OneToMany
            lbls = rhs.dup
            lbls.delete("__name__") if drop_name
            matching.include_labels.each do |inc|
              if lv = lhs[inc]?
                lbls[inc] = lv unless lv.empty?
              end
            end
            lbls
          else
            # OneToOne
            if matching.on?
              lbls = {} of String => String
              if !drop_name && (name = lhs["__name__"]?)
                lbls["__name__"] = name
              end
              matching.matching_labels.each do |k|
                if v = lhs[k]?
                  lbls[k] = v unless v.empty?
                end
              end
              lbls
            else
              lbls = lhs.dup
              lbls.delete("__name__") if drop_name
              matching.matching_labels.each { |k| lbls.delete(k) }
              lbls
            end
          end
        end

        private def comparison_op?(op : String) : Bool
          op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">="
        end

        private def compare_values(op : String, a : Float64, b : Float64) : Bool
          case op
          when "==" then a == b
          when "!=" then a != b
          when "<"  then a < b
          when "<=" then a <= b
          when ">"  then a > b
          when ">=" then a >= b
          else           false
          end
        end

        private def apply_binary(op : String, a : Float64, b : Float64, return_bool : Bool = false) : Float64?
          case op
          when "+" then a + b
          when "-" then a - b
          when "*" then a * b
          when "/" then a / b
          when "%" then b == 0.0 ? Float64::NAN : (a - (a / b).trunc * b)
          when "^" then a ** b
          when "==", "!=", "<", "<=", ">", ">="
            cond = compare_values(op, a, b)
            if return_bool
              cond ? 1.0 : 0.0
            else
              cond ? a : nil
            end
          else
            raise ParseError.new("Unsupported binary op: #{op}")
          end
        end

        # Executes `sql` via the configured distributed `@query_runner` when
        # present, or falls back to local `@session.execute_stream`.
        private def execute_sql_stream(
          sql : String,
          tenant_id : String?,
          cancel : CancellationToken,
        ) : RecordBatchStream
          if runner = @query_runner
            runner.call(sql, tenant_id, cancel)
          else
            @session.execute_stream(@session.sql(sql), cancel)
          end
        end

        # Looks up the registered schema for `table_name` in `@session` so SQL
        # pushdown predicates adapt safely to both flat and multi-tenant schemas.
        private def lookup_table_schema(table_name : String) : Columnar::Schema?
          parts = table_name.split('.')
          if parts.size == 1
            cat = @session.catalog?(@session.default_catalog_name)
            sch = cat.try(&.schema?(@session.default_schema_name))
            sch.try(&.table?(parts[0])).try(&.schema)
          elsif parts.size == 2
            cat = @session.catalog?(@session.default_catalog_name)
            sch = cat.try(&.schema?(parts[0]))
            sch.try(&.table?(parts[1])).try(&.schema)
          elsif parts.size == 3
            cat = @session.catalog?(parts[0])
            sch = cat.try(&.schema?(parts[1]))
            sch.try(&.table?(parts[2])).try(&.schema)
          else
            nil
          end
        end

        private def extract_metric_name(selector : VectorSelector) : String
          return selector.metric_name unless selector.metric_name.empty?
          selector.matchers.each do |m|
            return m.value if m.name == "__name__" && m.op.eq?
          end
          ""
        end

        private def build_store_matchers(selector : VectorSelector) : Array(SeriesStore::LabelMatcher)
          list = Array(SeriesStore::LabelMatcher).new(selector.matchers.size + (selector.metric_name.empty? ? 0 : 1))
          unless selector.metric_name.empty?
            list << SeriesStore::LabelMatcher.new("__name__", SeriesStore::LabelMatchOp::Eq, selector.metric_name)
          end
          selector.matchers.each do |m|
            op = case m.op
                 when .eq?        then SeriesStore::LabelMatchOp::Eq
                 when .neq?       then SeriesStore::LabelMatchOp::Neq
                 when .regex?     then SeriesStore::LabelMatchOp::Regex
                 when .not_regex? then SeriesStore::LabelMatchOp::NotRegex
                 else                  SeriesStore::LabelMatchOp::Eq
                 end
            list << SeriesStore::LabelMatcher.new(m.name, op, m.value, m.regex)
          end
          list
        end

        private def extract_eq_matchers(selector : VectorSelector) : Array({String, String})
          pairs = [] of {String, String}
          unless selector.metric_name.empty?
            pairs << {"__name__", selector.metric_name}
          end
          selector.matchers.each do |m|
            pairs << {m.name, m.value} if m.op.eq? && !m.value.empty?
          end
          pairs
        end

        private def read_series_id(col : Columnar::ColumnArray, row : Int32) : UInt64
          case col
          when Columnar::UInt64Array
            col.raw_value(row)
          when Columnar::Int64Array
            col.raw_value(row).to_u64!
          else
            raise Querious::Error.new("Unsupported series_id column type: #{col.class}")
          end
        end

        private def safe_json_key_for_like?(key : String) : Bool
          return false if key.empty?
          key.each_char do |c|
            return false unless c.ascii_alphanumeric? || c == '.' || c == '-' || c == ':' || c == '/'
          end
          true
        end

        private def safe_json_val_for_like?(val : String) : Bool
          return false if val.empty?
          # Avoid float formatting edge cases (e.g. "1.0" vs JSON 1)
          return false if val.includes?('.') && val.to_f64?
          val.each_char do |c|
            return false unless c.ascii_alphanumeric? || c == '.' || c == '-' || c == ':' || c == '/' || c == '+' || c == '@'
          end
          true
        end

        private def push_exact_attr_like_clauses(
          where_clauses : Array(String),
          selector : VectorSelector,
          attrs_col_sql : String,
          direct_cols : Set(String),
        ) : Nil
          selector.matchers.each do |m|
            next unless m.op.eq?
            next if m.name == "__name__" || m.value.empty? || direct_cols.includes?(m.name)
            if safe_json_key_for_like?(m.name)
              where_clauses << "#{attrs_col_sql} LIKE '%\"#{m.name}\"%'"
            end
            if safe_json_val_for_like?(m.value)
              where_clauses << "#{attrs_col_sql} LIKE '%#{m.value}%'"
            end
          end
        end

        private def schema_has_col?(schema : Columnar::Schema?, name : String) : Bool
          return false unless schema
          !schema.index_of?(name).nil?
        end

        private def schema_field(schema : Columnar::Schema?, name : String) : Columnar::Field?
          return nil unless schema
          if idx = schema.index_of?(name)
            schema[idx]
          end
        end

        # Translates a PromQL selector + time bounds into a single SQL query over
        # `otel_metrics` (or normalized `datapoints` + `series`) and returns
        # grouped `{label_map => [(time_unix_nano, value), ...]}`.
        private def fetch_selector_series(
          selector : VectorSelector,
          start_ns : Int64,
          end_ns : Int64,
          cancel : CancellationToken,
          tenant_id : String? = nil,
        ) : Hash(Hash(String, String), Array({Int64, Float64}))
          if stbl = @series_table
            return fetch_normalized_selector_series(stbl, selector, start_ns, end_ns, cancel, tenant_id)
          end

          m_schema = lookup_table_schema(@metrics_table)
          has_tenant = m_schema ? schema_has_col?(m_schema, "tenant_id") : !@query_runner.nil?
          has_sid = m_schema ? schema_has_col?(m_schema, "series_id") : false
          has_svc = m_schema ? schema_has_col?(m_schema, "service_name") : true
          name_col_name = (m_schema && !schema_has_col?(m_schema, "name") && schema_has_col?(m_schema, "metric_name")) ? "metric_name" : "name"
          has_name = m_schema ? (schema_has_col?(m_schema, "name") || schema_has_col?(m_schema, "metric_name")) : true
          attrs_col_name = (m_schema && !schema_has_col?(m_schema, "attributes_json") && schema_has_col?(m_schema, "attributes")) ? "attributes" : "attributes_json"
          has_attrs = m_schema ? (schema_has_col?(m_schema, "attributes_json") || schema_has_col?(m_schema, "attributes")) : true

          where_clauses = [
            "time_unix_nano >= #{start_ns}",
            "time_unix_nano <= #{end_ns}",
          ]

          if (tid = tenant_id) && has_tenant
            where_clauses << "tenant_id = '#{escape_sql(tid)}'"
          end

          metric_name = extract_metric_name(selector)
          if !metric_name.empty? && has_name
            where_clauses << "#{name_col_name} = '#{escape_sql(metric_name)}'"
          end

          direct_cols = Set(String).new
          if has_svc
            direct_cols.add("service_name")
          end
          if has_tenant
            direct_cols.add("tenant_id")
          end
          if m_schema
            m_schema.fields.each do |f|
              if f.data_type.kind.utf8_view? && f.name != attrs_col_name && f.name != name_col_name
                direct_cols.add(f.name)
              end
            end
          end

          selector.matchers.each do |m|
            next unless m.op.eq?
            next if m.name == "__name__"
            if direct_cols.includes?(m.name)
              where_clauses << "#{m.name} = '#{escape_sql(m.value)}'"
            end
          end

          # Fast SeriesStore series_id pushdown & O(1) label lookup when series_id column exists
          store = @series_store
          allowed_sids : Set(UInt64)? = nil
          if has_sid && store
            store_matchers = build_store_matchers(selector)
            matched_entries = store.match_label_matchers(store_matchers, tenant_id)
            if matched_entries.empty? && store.series_count(tenant_id) > 0
              return {} of Hash(String, String) => Array({Int64, Float64})
            end
            unless matched_entries.empty?
              allowed_sids = Set(UInt64).new(matched_entries.size)
              matched_entries.each { |e| allowed_sids.add(e.series_id) }
              if allowed_sids.size <= 512
                sid_field = schema_field(m_schema, "series_id")
                is_i64 = sid_field.try(&.data_type.kind.int64?) || false
                if is_i64
                  in_list = matched_entries.map(&.series_id.to_i64!.to_s).join(", ")
                  where_clauses << "series_id IN (#{in_list})"
                elsif matched_entries.all? { |e| e.series_id <= Int64::MAX.to_u64 }
                  in_list = matched_entries.map(&.series_id.to_s).join(", ")
                  where_clauses << "series_id IN (#{in_list})"
                end
              end
            end
          elsif has_attrs
            push_exact_attr_like_clauses(where_clauses, selector, attrs_col_name, direct_cols)
          end

          select_cols = ["time_unix_nano", "value"]
          select_cols << "series_id" if has_sid
          select_cols << "service_name" if has_svc
          select_cols << name_col_name if has_name
          select_cols << attrs_col_name if has_attrs

          sql = "SELECT #{select_cols.join(", ")} FROM #{@metrics_table} WHERE #{where_clauses.join(" AND ")}"

          stream = execute_sql_stream(sql, tenant_id, cancel)
          grouped = {} of String => {Hash(String, String), Array({Int64, Float64})}
          sid_cache = {} of UInt64 => {Hash(String, String), Bool, String}
          tuple_cache = {} of {String, String, String} => {Hash(String, String), Bool, String}
          filter_tenant_via_store = !tenant_id.nil? && !has_tenant && !store.nil?

          begin
            stream.each_batch do |batch|
              begin
                ts_col = batch["time_unix_nano"].as(Columnar::Int64Array)
                val_col = batch["value"].as(Columnar::Float64Array)
                sid_col = has_sid ? batch["series_id"] : nil
                svc_col = has_svc ? batch["service_name"].as(Columnar::Utf8ViewArray) : nil
                name_col = has_name ? batch[name_col_name].as(Columnar::Utf8ViewArray) : nil
                attrs_col = has_attrs ? batch[attrs_col_name].as(Columnar::Utf8ViewArray) : nil

                each_logical_row(batch) do |r|
                  lbls : Hash(String, String)? = nil
                  matched = false
                  key = ""

                  if sid_c = sid_col
                    sid = read_series_id(sid_c, r)
                    if allowed = allowed_sids
                      next unless allowed.includes?(sid)
                    end
                    if cached = sid_cache[sid]?
                      lbls, matched, key = cached
                    else
                      # Resolve series_id -> pre-parsed labels in O(1) without JSON.parse!
                      if s = store
                        if pre = s.labels_for(sid, tenant_id)
                          lbls = pre
                        end
                      end
                      unless lbls
                        if name_c = name_col
                          n_str = String.new(name_c.raw_bytes(r))
                          sv_str = svc_col ? String.new(svc_col.raw_bytes(r)) : ""
                          at_str = attrs_col ? String.new(attrs_col.raw_bytes(r)) : "{}"
                          lbls = build_row_labels(n_str, sv_str, at_str)
                        end
                      end
                      if l = lbls
                        matched = matches_selector?(l, selector)
                        key = matched ? label_set_key(l) : ""
                        sid_cache[sid] = {l, matched, key}
                      else
                        sid_cache[sid] = { {} of String => String, false, "" }
                      end
                    end
                  else
                    n_str = name_col ? String.new(name_col.raw_bytes(r)) : ""
                    sv_str = svc_col ? String.new(svc_col.raw_bytes(r)) : ""
                    at_str = attrs_col ? String.new(attrs_col.raw_bytes(r)) : "{}"
                    tkey = {n_str, sv_str, at_str}
                    if cached = tuple_cache[tkey]?
                      lbls, matched, key = cached
                    else
                      if filter_tenant_via_store && (tid = tenant_id) && (s = store)
                        unless s.has_series_tuple?(tid, n_str, sv_str, at_str)
                          tuple_cache[tkey] = { {} of String => String, false, "" }
                          next
                        end
                      end
                      l = build_row_labels(n_str, sv_str, at_str)
                      matched = matches_selector?(l, selector)
                      key = matched ? label_set_key(l) : ""
                      lbls = l
                      tuple_cache[tkey] = {l, matched, key}
                    end
                  end

                  next unless matched && lbls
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
          tenant_id : String? = nil,
        ) : Hash(Hash(String, String), Array({Int64, Float64}))
          d_schema = lookup_table_schema(@metrics_table)
          s_schema = lookup_table_schema(series_table)
          d_has_tenant = d_schema ? schema_has_col?(d_schema, "tenant_id") : !@query_runner.nil?
          s_has_tenant = s_schema ? schema_has_col?(s_schema, "tenant_id") : true
          s_attrs_col = (s_schema && !schema_has_col?(s_schema, "attributes") && schema_has_col?(s_schema, "attributes_json")) ? "attributes_json" : "attributes"

          where_clauses = [
            "d.time_unix_nano >= #{start_ns}",
            "d.time_unix_nano <= #{end_ns}",
          ]

          if tid = tenant_id
            where_clauses << "s.tenant_id = '#{escape_sql(tid)}'" if s_has_tenant
            where_clauses << "d.tenant_id = '#{escape_sql(tid)}'" if d_has_tenant
          end

          metric_name = extract_metric_name(selector)
          unless metric_name.empty?
            where_clauses << "s.metric_name = '#{escape_sql(metric_name)}'"
          end

          direct_cols = Set(String).new
          direct_cols.add("tenant_id") if s_has_tenant
          if s_schema
            s_schema.fields.each do |f|
              if f.data_type.kind.utf8_view? && f.name != s_attrs_col && f.name != "metric_name"
                direct_cols.add(f.name)
              end
            end
          end

          selector.matchers.each do |m|
            next unless m.op.eq?
            next if m.name == "__name__"
            if direct_cols.includes?(m.name)
              where_clauses << "s.#{m.name} = '#{escape_sql(m.value)}'"
            end
          end
          push_exact_attr_like_clauses(where_clauses, selector, "s.#{s_attrs_col}", direct_cols)

          sql = "SELECT d.series_id, d.time_unix_nano, s.metric_name, d.value, s.#{s_attrs_col} " \
                "FROM #{@metrics_table} d JOIN #{series_table} s ON d.series_id = s.series_id " \
                "WHERE #{where_clauses.join(" AND ")}"

          stream = execute_sql_stream(sql, tenant_id, cancel)
          grouped = {} of String => {Hash(String, String), Array({Int64, Float64})}
          sid_cache = {} of UInt64 => {Hash(String, String), Bool, String}
          store = @series_store

          begin
            stream.each_batch do |batch|
              begin
                sid_col = batch["series_id"]
                ts_col = batch["time_unix_nano"].as(Columnar::Int64Array)
                name_col = batch["metric_name"].as(Columnar::Utf8ViewArray)
                val_col = batch["value"].as(Columnar::Float64Array)
                attrs_col = batch[s_attrs_col].as(Columnar::Utf8ViewArray)

                each_logical_row(batch) do |r|
                  sid = read_series_id(sid_col, r)
                  lbls : Hash(String, String)
                  matched : Bool
                  key : String

                  if cached = sid_cache[sid]?
                    lbls, matched, key = cached
                  else
                    # O(1) pre-parsed labels lookup via SeriesStore when available;
                    # otherwise parse once per unique series_id (zero per-row JSON.parse).
                    pre = store.try(&.labels_for(sid, tenant_id))
                    lbls = pre || build_row_labels(
                      String.new(name_col.raw_bytes(r)),
                      "",
                      String.new(attrs_col.raw_bytes(r)),
                    )
                    matched = matches_selector?(lbls, selector)
                    key = matched ? label_set_key(lbls) : ""
                    sid_cache[sid] = {lbls, matched, key}
                  end

                  next unless matched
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

        private def fetch_all_series_labels(
          tenant_id : String? = nil,
          cancel : CancellationToken = CancellationToken.new,
        ) : Array(Hash(String, String))
          if stbl = @series_table
            s_schema = lookup_table_schema(stbl)
            s_has_tenant = s_schema ? schema_has_col?(s_schema, "tenant_id") : true
            s_attrs_col = (s_schema && !schema_has_col?(s_schema, "attributes") && schema_has_col?(s_schema, "attributes_json")) ? "attributes_json" : "attributes"
            where_sql = (tenant_id && s_has_tenant) ? " WHERE tenant_id = '#{escape_sql(tenant_id)}'" : ""
            sql = "SELECT metric_name, #{s_attrs_col} FROM #{stbl}#{where_sql}"

            stream = execute_sql_stream(sql, tenant_id, cancel)
            seen = {} of String => Hash(String, String)
            begin
              stream.each_batch do |batch|
                begin
                  name_col = batch["metric_name"].as(Columnar::Utf8ViewArray)
                  attrs_col = batch[s_attrs_col].as(Columnar::Utf8ViewArray)
                  each_logical_row(batch) do |r|
                    lbls = build_row_labels(
                      String.new(name_col.raw_bytes(r)),
                      "",
                      String.new(attrs_col.raw_bytes(r)),
                    )
                    seen[label_set_key(lbls)] = lbls
                  end
                ensure
                  batch.release
                end
              end
            ensure
              stream.close
            end
            return seen.values
          end

          m_schema = lookup_table_schema(@metrics_table)
          has_tenant = m_schema ? schema_has_col?(m_schema, "tenant_id") : !@query_runner.nil?
          where_sql = (tenant_id && has_tenant) ? " WHERE tenant_id = '#{escape_sql(tenant_id)}'" : ""
          sql = "SELECT service_name, name, attributes_json FROM #{@metrics_table}#{where_sql}"

          stream = execute_sql_stream(sql, tenant_id, cancel)
          seen = {} of String => Hash(String, String)
          begin
            stream.each_batch do |batch|
              begin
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
              ensure
                batch.release
              end
            end
          ensure
            stream.close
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
      # - `GET /api/v1/metadata`
      class HttpApiHandler
        DEFAULT_MAX_BODY_BYTES = 4_i64 * 1024_i64 * 1024_i64

        getter engine : Engine
        getter max_body_bytes : Int64

        def initialize(
          @engine : Engine,
          @max_body_bytes : Int64 = DEFAULT_MAX_BODY_BYTES,
        )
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
            handle_query(req, res, tenant_id, cancellation)
            true
          when "/api/v1/query_range"
            handle_query_range(req, res, tenant_id, cancellation)
            true
          when "/api/v1/labels"
            write_success(res) { |json| json.array { @engine.label_names(tenant_id, cancellation).each { |n| json.string(n) } } }
            true
          when "/api/v1/series"
            params = extract_params(req)
            matches = params.fetch_all("match[]")
            series_list = @engine.series(matches, tenant_id, cancellation)
            write_success(res) do |json|
              json.array do
                series_list.each do |lbls|
                  json.object { lbls.each { |k, v| json.field k, v } }
                end
              end
            end
            true
          when "/api/v1/metadata"
            handle_metadata(req, res, tenant_id, cancellation)
            true
          else
            if m = /\A\/api\/v1\/label\/([^\/]+)\/values\z/.match(path)
              label_name = URI.decode(m[1])
              vals = @engine.label_values(label_name, tenant_id, cancellation)
              write_success(res) { |json| json.array { vals.each { |v| json.string(v) } } }
              true
            else
              false
            end
          end
        rescue ex : PayloadTooLargeError
          write_error(res, HTTP::Status::PAYLOAD_TOO_LARGE, "bad_data", ex.message || "request body too large")
          true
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

        private def handle_metadata(
          req : HTTP::Request,
          res : HTTP::Server::Response,
          tenant_id : String?,
          cancel : CancellationToken,
        ) : Nil
          params = extract_params(req)
          metric = params["metric"]?.try(&.strip)
          limit : Int32? = nil
          if raw_limit = params["limit"]?.try(&.strip)
            unless raw_limit.empty?
              limit = raw_limit.to_i32? || raise ArgumentError.new("Invalid limit: #{raw_limit.inspect}")
            end
          end
          limit_per_metric : Int32? = nil
          if raw_lpm = params["limit_per_metric"]?.try(&.strip)
            unless raw_lpm.empty?
              limit_per_metric = raw_lpm.to_i32? || raise ArgumentError.new("Invalid limit_per_metric: #{raw_lpm.inspect}")
              raise ArgumentError.new("limit_per_metric must be >= 0") if limit_per_metric < 0
            end
          end

          meta_map = @engine.metadata(metric: metric, limit: limit, tenant_id: tenant_id, cancellation: cancel)
          write_success(res) do |json|
            json.object do
              meta_map.each do |name, entries|
                capped = limit_per_metric ? entries.first(limit_per_metric) : entries
                json.field name do
                  json.array do
                    capped.each do |entry|
                      json.object do
                        json.field "type", entry.metric_type
                        json.field "help", entry.help
                        json.field "unit", entry.unit
                      end
                    end
                  end
                end
              end
            end
          end
        end

        private def handle_query(
          req : HTTP::Request,
          res : HTTP::Server::Response,
          tenant_id : String?,
          cancel : CancellationToken,
        ) : Nil
          params = extract_params(req)
          query = params["query"]?.try(&.strip)
          if query.nil? || query.empty?
            write_error(res, HTTP::Status::BAD_REQUEST, "bad_data", "missing required parameter 'query'")
            return
          end
          eval_time = parse_prom_time(params["time"]?) || Time.utc.to_unix_f
          samples = @engine.query_instant(query, eval_time, cancel, tenant_id: tenant_id)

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

        private def handle_query_range(
          req : HTTP::Request,
          res : HTTP::Server::Response,
          tenant_id : String?,
          cancel : CancellationToken,
        ) : Nil
          params = extract_params(req)
          query = params["query"]?.try(&.strip)
          if query.nil? || query.empty?
            write_error(res, HTTP::Status::BAD_REQUEST, "bad_data", "missing required parameter 'query'")
            return
          end
          start_t = parse_prom_time(params["start"]?) || raise ArgumentError.new("missing required parameter 'start'")
          end_t = parse_prom_time(params["end"]?) || raise ArgumentError.new("missing required parameter 'end'")
          step_t = parse_prom_step(params["step"]?) || raise ArgumentError.new("missing required parameter 'step'")

          series_list = @engine.query_range(query, start_t, end_t, step_t, cancel, tenant_id: tenant_id)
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
              if body_io = req.body
                body_bytes = Compression.read_bounded(body_io, @max_body_bytes)
                URI::Params.parse(String.new(body_bytes)).each { |k, v| params.add(k, v) }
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
          return "0" if v == 0.0
          if v == v.trunc && v.abs <= 9_007_199_254_740_992.0
            v.to_i64.to_s
          else
            v.to_s
          end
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
