require "json"
require "./otlp_proto"
require "./compression"

module QueryFlow
  module Otel
    # Sample value type descriptor (`type_name` and `unit`) inside an OTLP or pprof profile.
    struct ProfileValueType
      # Value type name (e.g. `"cpu"`, `"alloc_space"`, `"samples"`).
      getter type_name : String
      # Measurement unit (e.g. `"nanoseconds"`, `"bytes"`, `"count"`).
      getter unit : String
      # OTLP `AggregationTemporality` enum integer value.
      getter aggregation_temporality : Int32

      # Creates a new `ProfileValueType` descriptor.
      def initialize(
        @type_name : String = "",
        @unit : String = "",
        @aggregation_temporality : Int32 = 0,
      )
      end

      # Formats the value type as `"type_name/unit"` (or `"type_name"` when `unit` is empty).
      def label : String
        @unit.empty? ? @type_name : "#{@type_name}/#{@unit}"
      end

      # Serializes this descriptor to JSON via `json`.
      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "type", @type_name
          json.field "unit", @unit
          json.field "aggregation_temporality", @aggregation_temporality
        end
      end
    end

    # Symbolized function entry referenced by `ProfileLine`.
    struct ProfileFunction
      # Demangled human-readable function name.
      getter name : String
      # Mangled or system symbol name.
      getter system_name : String
      # Source file path containing the function definition.
      getter filename : String
      # Starting source line number of the function.
      getter start_line : Int64

      # Creates a new `ProfileFunction` entry.
      def initialize(
        @name : String = "",
        @system_name : String = "",
        @filename : String = "",
        @start_line : Int64 = 0_i64,
      )
      end
    end

    # Binary memory mapping descriptor referenced by `ProfileLocation`.
    struct ProfileMapping
      # Inclusive start virtual memory address of the mapped binary segment.
      getter memory_start : UInt64
      # Exclusive end virtual memory address of the mapped binary segment.
      getter memory_limit : UInt64
      # Byte offset within the backing object file.
      getter file_offset : UInt64
      # Path or name of the mapped executable or shared library.
      getter filename : String
      # Indices into `ProfilesDictionary#attribute_table` for mapping attributes.
      getter attribute_indices : Array(Int32)

      # Creates a new `ProfileMapping` descriptor.
      def initialize(
        @memory_start : UInt64 = 0_u64,
        @memory_limit : UInt64 = 0_u64,
        @file_offset : UInt64 = 0_u64,
        @filename : String = "",
        @attribute_indices : Array(Int32) = [] of Int32,
      )
      end
    end

    # Source line and column inside a `ProfileLocation`.
    struct ProfileLine
      # Index into `ProfilesDictionary#function_table`.
      getter function_index : Int32
      # 1-based source line number (`0` if unknown).
      getter line : Int64
      # 1-based source column number (`0` if unknown).
      getter column : Int64

      # Creates a new `ProfileLine` referencing `function_index` at `line`/`column`.
      def initialize(@function_index : Int32 = 0, @line : Int64 = 0_i64, @column : Int64 = 0_i64)
      end
    end

    # Instruction address and symbolized source lines inside a stack trace.
    struct ProfileLocation
      # Index into `ProfilesDictionary#mapping_table`.
      getter mapping_index : Int32
      # Virtual instruction address captured during sampling.
      getter address : UInt64
      # Symbolized inlined/non-inlined source lines at this location.
      getter lines : Array(ProfileLine)
      # Indices into `ProfilesDictionary#attribute_table` for location attributes.
      getter attribute_indices : Array(Int32)

      # Creates a new `ProfileLocation`.
      def initialize(
        @mapping_index : Int32 = 0,
        @address : UInt64 = 0_u64,
        @lines : Array(ProfileLine) = [] of ProfileLine,
        @attribute_indices : Array(Int32) = [] of Int32,
      )
      end
    end

    # Trace/span correlation link attached to a profile sample.
    struct ProfileLink
      # Hex-encoded OpenTelemetry trace identifier.
      getter trace_id : String
      # Hex-encoded OpenTelemetry span identifier.
      getter span_id : String

      # Creates a new `ProfileLink` associating a sample with `trace_id` and `span_id`.
      def initialize(@trace_id : String = "", @span_id : String = "")
      end
    end

    # Shared dictionary for `opentelemetry.proto.profiles.v1development.ProfilesData`.
    class ProfilesDictionary
      # Deduplicated binary memory mappings.
      getter mapping_table : Array(ProfileMapping)
      # Deduplicated stack frame instruction locations.
      getter location_table : Array(ProfileLocation)
      # Deduplicated symbolized functions.
      getter function_table : Array(ProfileFunction)
      # Deduplicated trace/span correlation links.
      getter link_table : Array(ProfileLink)
      # Deduplicated interned string table (index `0` is always `""`).
      getter string_table : Array(String)
      # Deduplicated `{key, value}` attribute entries.
      getter attribute_table : Array({String, JSON::Any})
      # Deduplicated stacks represented as arrays of `location_table` indices.
      getter stack_table : Array(Array(Int32))

      # Creates a new `ProfilesDictionary` from its constituent lookup tables.
      def initialize(
        @mapping_table = [] of ProfileMapping,
        @location_table = [] of ProfileLocation,
        @function_table = [] of ProfileFunction,
        @link_table = [] of ProfileLink,
        @string_table = [] of String,
        @attribute_table = [] of {String, JSON::Any},
        @stack_table = [] of Array(Int32),
      )
      end

      # Safely returns the string at `idx` in `string_table`, or `""` if out of bounds.
      def string_at(idx : Int32) : String
        (idx >= 0 && idx < @string_table.size) ? @string_table[idx] : ""
      end

      # Resolves `indices` into a `Hash(String, JSON::Any)` from `attribute_table`.
      def resolve_attributes(indices : Array(Int32)) : Hash(String, JSON::Any)
        attrs = {} of String => JSON::Any
        indices.each do |idx|
          if idx >= 0 && idx < @attribute_table.size
            k, v = @attribute_table[idx]
            attrs[k] = v unless k.empty?
          end
        end
        attrs
      end
    end

    # Canonical flattened OpenTelemetry / pprof profile sample for SQL querying in `otel_profiles`.
    struct OtelProfileSample
      # Sample observation timestamp in nanoseconds since the Unix epoch.
      getter time_unix_nano : Int64
      # Profile capture window duration in nanoseconds.
      getter duration_nano : Int64
      # Logical service name extracted from `service.name` resource attribute.
      getter service_name : String
      # Hex-encoded unique profile identifier.
      getter profile_id : String
      # Primary sample value type label (e.g. `"cpu/nanoseconds"`).
      getter sample_type : String
      # JSON array of all `ProfileValueType` descriptors for this profile.
      getter sample_types_json : String
      # Primary numeric sample value (`values.first? || 0`).
      getter value : Int64
      # All numeric sample values aligned with `sample_types_json`.
      getter values : Array(Int64)
      # JSON-encoded representation of `values`.
      getter values_json : String
      # Per-observation timestamps in nanoseconds since the Unix epoch.
      getter timestamps_unix_nano : Array(Int64)
      # JSON-encoded representation of `timestamps_unix_nano`.
      getter timestamps_json : String
      # Sampling period type label (e.g. `"cpu/nanoseconds"`).
      getter period_type : String
      # Sampling period interval in units of `period_type`.
      getter period : Int64
      # Folded flamegraph stack trace (`"root;caller;leaf"`).
      getter stack_trace : String
      # JSON array of symbolized frame objects (`function`, `filename`, `line`, `address`).
      getter frames_json : String
      # Correlated hex-encoded trace ID, if linked.
      getter trace_id : String
      # Correlated hex-encoded span ID, if linked.
      getter span_id : String
      # JSON object of sample and profile attributes.
      getter attributes_json : String
      # JSON object of resource attributes.
      getter resource_attributes_json : String
      # Multi-tenant isolation identifier (defaults to `"default"`).
      getter tenant_id : String

      # Creates a new flattened `OtelProfileSample`.
      def initialize(
        @time_unix_nano : Int64 = 0_i64,
        @duration_nano : Int64 = 0_i64,
        @service_name : String = "",
        @profile_id : String = "",
        @sample_type : String = "",
        @sample_types_json : String = "[]",
        @values : Array(Int64) = [] of Int64,
        @timestamps_unix_nano : Array(Int64) = [] of Int64,
        @period_type : String = "",
        @period : Int64 = 0_i64,
        @stack_trace : String = "",
        @frames_json : String = "[]",
        @trace_id : String = "",
        @span_id : String = "",
        @attributes_json : String = "{}",
        @resource_attributes_json : String = "{}",
        @tenant_id : String = "default",
      )
        @value = @values.first? || 0_i64
        @values_json = @values.to_json
        @timestamps_json = @timestamps_unix_nano.to_json
      end
    end

    # Full OpenTelemetry Profiles (`opentelemetry.proto.profiles.v1development`)
    # Protobuf + JSON codec (delegating wire/JSON serialization to `::OTLP`)
    # AND Google `pprof` (`perftools.profiles.Profile`) decoder/encoder mapping
    # into canonical `OtelProfileSample` structures.
    #
    # ```
    # payload = QueryFlow::Otel::ProfilesCodec.encode_otlp_profiles([
    #   QueryFlow::Otel::OtelProfileSample.new(
    #     service_name: "api",
    #     sample_type: "cpu/nanoseconds",
    #     values: [1_000_000_i64],
    #     stack_trace: "main;handle_request;parse",
    #   ),
    # ])
    # samples = QueryFlow::Otel::ProfilesCodec.decode_otlp_profiles(payload)
    # ```
    module ProfilesCodec
      extend self

      # ------------------------------------------------------------------
      # OTLP Profiles v1development (Protobuf) — delegated to `::OTLP::Protobuf`
      # ------------------------------------------------------------------

      # Decodes an OTLP v1development `ExportProfilesServiceRequest` / `ProfilesData`
      # Protobuf payload into flattened `OtelProfileSample`s.
      def decode_otlp_profiles(bytes : Bytes, tenant_id : String = "default") : Array(OtelProfileSample)
        return [] of OtelProfileSample if bytes.empty?
        flatten_otlp_profiles(::OTLP::Protobuf.decode_profiles(bytes), tenant_id)
      end

      # Encodes canonical `OtelProfileSample`s into an OTLP v1development
      # `ExportProfilesServiceRequest` / `ProfilesData` Protobuf payload via `::OTLP::Protobuf`.
      def encode_otlp_profiles(samples : Array(OtelProfileSample)) : Bytes
        return Bytes.empty if samples.empty?
        ::OTLP::Protobuf.encode_profiles(build_otlp_profiles_data(samples))
      end

      # ------------------------------------------------------------------
      # OTLP Profiles v1development (JSON) — delegated to `::OTLP::JSON`
      # ------------------------------------------------------------------

      # Decodes an OTLP/JSON v1development profiles payload into flattened `OtelProfileSample`s.
      def decode_otlp_profiles_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelProfileSample)
        str = payload.is_a?(String) ? payload : String.new(payload)
        return [] of OtelProfileSample if str.blank?
        flatten_otlp_profiles(::OTLP::JSON.decode_profiles(str), tenant_id)
      end

      # ------------------------------------------------------------------
      # Google pprof (`perftools.profiles.Profile`, raw or gzip)
      # ------------------------------------------------------------------

      # Decodes a Google `pprof` (`perftools.profiles.Profile`) Protobuf payload
      # (automatically handling gzip-compressed payloads) into `OtelProfileSample`s.
      def decode_pprof(
        bytes : Bytes,
        service_name : String = "",
        tenant_id : String = "default",
        max_decompressed_bytes : Int64 = Compression::DEFAULT_MAX_DECOMPRESSED_BYTES,
      ) : Array(OtelProfileSample)
        return [] of OtelProfileSample if bytes.empty?

        if bytes.size >= 2 && bytes[0] == 0x1F_u8 && bytes[1] == 0x8B_u8
          Compression.with_decompressed(bytes, "gzip", max_decompressed_bytes) do |raw|
            decode_pprof_raw(raw, service_name, tenant_id)
          end
        else
          decode_pprof_raw(bytes, service_name, tenant_id)
        end
      end

      # Decodes an uncompressed `perftools.profiles.Profile` protobuf payload into `OtelProfileSample`s.
      private def decode_pprof_raw(
        raw : Bytes,
        service_name : String,
        tenant_id : String,
      ) : Array(OtelProfileSample)
        string_table = [] of String
        sample_types_raw = [] of {Int64, Int64}
        sample_blobs = [] of Bytes
        mappings = {} of UInt64 => {UInt64, UInt64, UInt64, Int64}
        locations = {} of UInt64 => {UInt64, UInt64, Array({UInt64, Int64})}
        functions = {} of UInt64 => {Int64, Int64, Int64, Int64}
        time_nanos = 0_i64
        duration_nanos = 0_i64
        period_type_raw : {Int64, Int64}? = nil
        period = 0_i64

        r = ::Protobuf::Reader.new(raw)
        r.each_field do |fn, wt|
          case fn
          when 1 # sample_type
            sample_types_raw << decode_pprof_value_type(r.read_bytes)
          when 2 # sample
            sample_blobs << r.read_bytes
          when 3 # mapping
            id, ms, ml, fo, fidx = decode_pprof_mapping(r.read_bytes)
            mappings[id] = {ms, ml, fo, fidx}
          when 4 # location
            id, mid, addr, lines = decode_pprof_location(r.read_bytes)
            locations[id] = {mid, addr, lines}
          when 5 # function
            id, name_i, sys_i, file_i, start_ln = decode_pprof_function(r.read_bytes)
            functions[id] = {name_i, sys_i, file_i, start_ln}
          when 6 # string_table
            string_table << r.read_string
          when  9 then time_nanos = r.read_int64
          when 10 then duration_nanos = r.read_int64
          when 11 then period_type_raw = decode_pprof_value_type(r.read_bytes)
          when 12 then period = r.read_int64
          else         r.skip(wt)
          end
        end

        str_at = ->(i : Int64) : String {
          (i >= 0 && i < string_table.size) ? string_table[i.to_i32] : ""
        }

        sample_types = sample_types_raw.map do |(ti, ui)|
          ProfileValueType.new(str_at.call(ti), str_at.call(ui))
        end
        primary_st = sample_types.first?.try(&.label) || ""
        st_json = sample_types.to_json
        pt_label = if pt = period_type_raw
                     ProfileValueType.new(str_at.call(pt[0]), str_at.call(pt[1])).label
                   else
                     ""
                   end

        out = [] of OtelProfileSample
        sample_blobs.each do |sb|
          loc_ids = [] of UInt64
          values = [] of Int64
          attrs = {} of String => JSON::Any
          trace_id = ""
          span_id = ""

          sr = ::Protobuf::Reader.new(sb)
          sr.each_field do |sfn, swt|
            case sfn
            when 1
              sr.read_packed_uint64s(swt, into: loc_ids)
            when 2
              sr.read_packed_int64s(swt, into: values)
            when 3 # Label
              k_i = 0_i64
              s_i = 0_i64
              num = 0_i64
              has_str = false
              lr = ::Protobuf::Reader.new(sr.read_bytes)
              lr.each_field do |lfn, lwt|
                case lfn
                when 1 then k_i = lr.read_int64
                when 2
                  s_i = lr.read_int64
                  has_str = true
                when 3 then num = lr.read_int64
                else        lr.skip(lwt)
                end
              end
              k = str_at.call(k_i)
              unless k.empty?
                if has_str
                  sv = str_at.call(s_i)
                  attrs[k] = JSON::Any.new(sv)
                  trace_id = sv if k == "trace_id"
                  span_id = sv if k == "span_id"
                else
                  attrs[k] = JSON::Any.new(num)
                end
              end
            else
              sr.skip(swt)
            end
          end

          # Resolve stack trace (leaf-to-root in pprof -> reverse to root;...;leaf folded stack)
          frame_names = [] of String
          frames_arr = [] of JSON::Any
          loc_ids.reverse_each do |lid|
            if loc = locations[lid]?
              mid, addr, lines = loc
              map_file = if m = mappings[mid]?
                           str_at.call(m[3])
                         else
                           ""
                         end
              if lines.empty?
                fname = "0x#{addr.to_s(16)}"
                frame_names << fname
                frames_arr << JSON::Any.new({
                  "function" => JSON::Any.new(fname),
                  "filename" => JSON::Any.new(map_file),
                  "line"     => JSON::Any.new(0_i64),
                  "address"  => JSON::Any.new(addr.to_i64!),
                })
              else
                lines.reverse_each do |(fid, ln)|
                  fn_info = functions[fid]?
                  fname = fn_info ? str_at.call(fn_info[0]) : "func_#{fid}"
                  ffile = fn_info ? str_at.call(fn_info[2]) : map_file
                  frame_names << fname
                  frames_arr << JSON::Any.new({
                    "function" => JSON::Any.new(fname),
                    "filename" => JSON::Any.new(ffile),
                    "line"     => JSON::Any.new(ln),
                    "address"  => JSON::Any.new(addr.to_i64!),
                  })
                end
              end
            end
          end

          out << OtelProfileSample.new(
            time_unix_nano: time_nanos,
            duration_nano: duration_nanos,
            service_name: service_name,
            sample_type: primary_st,
            sample_types_json: st_json,
            values: values,
            period_type: pt_label,
            period: period,
            stack_trace: frame_names.join(';'),
            frames_json: frames_arr.to_json,
            trace_id: trace_id,
            span_id: span_id,
            attributes_json: OtlpProto.serialize_attributes(attrs),
            tenant_id: tenant_id,
          )
        end

        out
      end

      # Encodes canonical `OtelProfileSample`s into a `perftools.profiles.Profile` protobuf.
      def encode_pprof(samples : Array(OtelProfileSample)) : Bytes
        w = ::Protobuf::Writer.new
        return w.to_slice if samples.empty?

        strings = [""]
        str_idx = {"" => 0_i64}
        intern = ->(s : String) : Int64 {
          if idx = str_idx[s]?
            idx
          else
            idx = strings.size.to_i64
            strings << s
            str_idx[s] = idx
            idx
          end
        }

        first = samples[0]
        st_parts = first.sample_type.split('/', 2)
        vtw = ::Protobuf::Writer.new
        vtw.write_varint_field(1, intern.call(st_parts[0]? || "cpu"))
        vtw.write_varint_field(2, intern.call(st_parts[1]? || "nanoseconds"))
        w.write_message_field(1, vtw.to_slice)

        func_ids = {} of String => UInt64
        loc_ids_map = {} of String => UInt64
        funcs = [] of {UInt64, Int64}
        locs = [] of {UInt64, UInt64}

        samples.each do |samp|
          sw = ::Protobuf::Writer.new
          frames = samp.stack_trace.empty? ? [] of String : samp.stack_trace.split(';')
          # pprof stores leaf-first
          samp_loc_ids = [] of UInt64
          frames.reverse_each do |fname|
            lid = loc_ids_map[fname]? || begin
              fid = func_ids[fname]? || begin
                nf = (funcs.size + 1).to_u64
                funcs << {nf, intern.call(fname)}
                func_ids[fname] = nf
                nf
              end
              nl = (locs.size + 1).to_u64
              locs << {nl, fid}
              loc_ids_map[fname] = nl
              nl
            end
            samp_loc_ids << lid
          end
          sw.write_packed_uint64_field(1, samp_loc_ids) unless samp_loc_ids.empty?
          sw.write_packed_int64_field(2, samp.values) unless samp.values.empty?
          unless samp.trace_id.empty?
            lw = ::Protobuf::Writer.new
            lw.write_varint_field(1, intern.call("trace_id"))
            lw.write_varint_field(2, intern.call(samp.trace_id))
            sw.write_message_field(3, lw.to_slice)
          end
          unless samp.span_id.empty?
            lw = ::Protobuf::Writer.new
            lw.write_varint_field(1, intern.call("span_id"))
            lw.write_varint_field(2, intern.call(samp.span_id))
            sw.write_message_field(3, lw.to_slice)
          end
          w.write_message_field(2, sw.to_slice)
        end

        locs.each do |(lid, fid)|
          lw = ::Protobuf::Writer.new
          lw.write_varint_field(1, lid)
          lnw = ::Protobuf::Writer.new
          lnw.write_varint_field(1, fid)
          lw.write_message_field(4, lnw.to_slice)
          w.write_message_field(4, lw.to_slice)
        end

        funcs.each do |(fid, name_i)|
          fw = ::Protobuf::Writer.new
          fw.write_varint_field(1, fid)
          fw.write_varint_field(2, name_i)
          w.write_message_field(5, fw.to_slice)
        end

        strings.each { |s| w.write_string_field(6, s, emit_empty: true) }
        w.write_varint_field(9, first.time_unix_nano) if first.time_unix_nano > 0
        w.write_varint_field(10, first.duration_nano) if first.duration_nano > 0
        unless first.period_type.empty?
          pt_parts = first.period_type.split('/', 2)
          ptw = ::Protobuf::Writer.new
          ptw.write_varint_field(1, intern.call(pt_parts[0]? || ""))
          ptw.write_varint_field(2, intern.call(pt_parts[1]? || ""))
          w.write_message_field(11, ptw.to_slice)
        end
        w.write_varint_field(12, first.period) if first.period > 0
        w.to_slice
      end

      # ------------------------------------------------------------------
      # Private OTLP <-> Flattened Row Conversion Helpers
      # ------------------------------------------------------------------

      # Flattens a decoded `::OTLP::ProfilesData` hierarchy into tabular `OtelProfileSample` rows.
      private def flatten_otlp_profiles(data : ::OTLP::ProfilesData, tenant_id : String) : Array(OtelProfileSample)
        samples = [] of OtelProfileSample
        dict = convert_dictionary(data.dictionary)

        data.resource_profiles.each do |rp|
          service_name, res_attrs_json = OtlpProto.otlp_resource_to_service_and_json(rp.resource)
          rp.scope_profiles.each do |sp|
            sp.profiles.each do |prof|
              sample_types = prof.sample_types.map do |vt|
                ProfileValueType.new(
                  dict.string_at(vt.type_strindex),
                  dict.string_at(vt.unit_strindex),
                  vt.aggregation_temporality.value,
                )
              end
              primary_st = sample_types.first?.try(&.label) || ""
              st_json = sample_types.to_json
              pt_label = if pt = prof.period_type
                           ProfileValueType.new(
                             dict.string_at(pt.type_strindex),
                             dict.string_at(pt.unit_strindex),
                             pt.aggregation_temporality.value,
                           ).label
                         else
                           ""
                         end
              prof_attrs = dict.resolve_attributes(prof.attribute_indices)
              time_ns = prof.time_unix_nano.to_i64!
              duration_ns = prof.duration_nano.to_i64!
              profile_id = prof.profile_id_hex

              prof.samples.each do |samp|
                resolved_locs = (samp.stack_index >= 0 && samp.stack_index < dict.stack_table.size) ? dict.stack_table[samp.stack_index] : [] of Int32
                stack_str, frames_json = resolve_otlp_stack(resolved_locs, dict)
                link = (samp.link_index > 0 && samp.link_index < dict.link_table.size) ? dict.link_table[samp.link_index] : ProfileLink.new
                merged_attrs = prof_attrs.merge(dict.resolve_attributes(samp.attribute_indices))
                timestamps = samp.timestamps_unix_nano.map(&.to_i64!)

                samples << OtelProfileSample.new(
                  time_unix_nano: timestamps.first? || time_ns,
                  duration_nano: duration_ns,
                  service_name: service_name,
                  profile_id: profile_id,
                  sample_type: primary_st,
                  sample_types_json: st_json,
                  values: samp.values,
                  timestamps_unix_nano: timestamps,
                  period_type: pt_label,
                  period: prof.period,
                  stack_trace: stack_str,
                  frames_json: frames_json,
                  trace_id: link.trace_id,
                  span_id: link.span_id,
                  attributes_json: OtlpProto.serialize_attributes(merged_attrs),
                  resource_attributes_json: res_attrs_json,
                  tenant_id: tenant_id,
                )
              end
            end
          end
        end

        samples
      end

      # Converts an `::OTLP::ProfilesDictionary` into the QueryFlow `ProfilesDictionary` representation.
      private def convert_dictionary(d : ::OTLP::ProfilesDictionary) : ProfilesDictionary
        strings = d.string_table
        mappings = d.mapping_table.map do |m|
          ProfileMapping.new(
            memory_start: m.memory_start,
            memory_limit: m.memory_limit,
            file_offset: m.file_offset,
            filename: d.string_at(m.filename_strindex),
            attribute_indices: m.attribute_indices,
          )
        end
        locations = d.location_table.map do |loc|
          lines = loc.lines.map { |ln| ProfileLine.new(ln.function_index, ln.line, ln.column) }
          ProfileLocation.new(loc.mapping_index, loc.address, lines, loc.attribute_indices)
        end
        functions = d.function_table.map do |f|
          ProfileFunction.new(
            name: d.string_at(f.name_strindex),
            system_name: d.string_at(f.system_name_strindex),
            filename: d.string_at(f.filename_strindex),
            start_line: f.start_line,
          )
        end
        links = d.link_table.map { |lk| ProfileLink.new(lk.trace_id_hex, lk.span_id_hex) }
        attrs = d.attribute_table.map do |kvu|
          {d.string_at(kvu.key_strindex), OtlpProto.otlp_any_to_json(kvu.value)}
        end
        stacks = d.stack_table.map(&.location_indices)
        ProfilesDictionary.new(mappings, locations, functions, links, strings, attrs, stacks)
      end

      # Packs `OtelProfileSample` rows into a dictionary-encoded `::OTLP::ProfilesData` structure.
      private def build_otlp_profiles_data(samples : Array(OtelProfileSample)) : ::OTLP::ProfilesData
        string_table = [""]
        string_idx = {"" => 0}
        intern = ->(s : String) : Int32 {
          if idx = string_idx[s]?
            idx
          else
            idx = string_table.size
            string_table << s
            string_idx[s] = idx
            idx
          end
        }

        mapping_table = [::OTLP::ProfileMapping.new]
        func_table = [::OTLP::ProfileFunction.new]
        func_idx = {} of String => Int32
        loc_table = [::OTLP::ProfileLocation.new]
        loc_idx = {} of Int32 => Int32
        link_table = [::OTLP::ProfileLink.new]
        link_idx = {} of {String, String} => Int32
        attr_table = [::OTLP::KeyValueAndUnit.new]
        stack_table = [::OTLP::ProfileStack.new]
        stack_idx = {} of Array(Int32) => Int32

        grouped = {} of String => Array(OtelProfileSample)
        samples.each do |s|
          list = grouped[s.service_name]?
          if list
            list << s
          else
            grouped[s.service_name] = [s]
          end
        end

        resource_profiles = [] of ::OTLP::ResourceProfiles
        grouped.each do |svc_name, svc_samples|
          first = svc_samples[0]
          res = OtlpProto.build_otlp_resource(svc_name, first.resource_attributes_json)

          st_parts = first.sample_type.split('/', 2)
          sample_types = [::OTLP::ProfileValueType.new(
            type_strindex: intern.call(st_parts[0]? || "samples"),
            unit_strindex: intern.call(st_parts[1]? || "count"),
          )]

          otlp_samples = [] of ::OTLP::ProfileSample
          svc_samples.each do |samp|
            frames = samp.stack_trace.empty? ? [] of String : samp.stack_trace.split(';')
            loc_indices = frames.map do |fname|
              fidx = func_idx[fname]? || begin
                fi = func_table.size
                func_table << ::OTLP::ProfileFunction.new(name_strindex: intern.call(fname))
                func_idx[fname] = fi
                fi
              end
              loc_idx[fidx]? || begin
                li = loc_table.size
                loc_table << ::OTLP::ProfileLocation.new(lines: [::OTLP::ProfileLine.new(function_index: fidx, line: 0_i64)])
                loc_idx[fidx] = li
                li
              end
            end

            si = if loc_indices.empty?
                   0
                 else
                   stack_idx[loc_indices]? || begin
                     idx = stack_table.size
                     stack_table << ::OTLP::ProfileStack.new(loc_indices)
                     stack_idx[loc_indices] = idx
                     idx
                   end
                 end

            attr_indices = [] of Int32
            if !samp.attributes_json.empty? && samp.attributes_json != "{}"
              begin
                if h = JSON.parse(samp.attributes_json).as_h?
                  h.each do |k, v|
                    attr_indices << attr_table.size
                    attr_table << ::OTLP::KeyValueAndUnit.new(
                      key_strindex: intern.call(k),
                      value: OtlpProto.json_to_otlp_any(v),
                    )
                  end
                end
              rescue JSON::ParseException
              end
            end

            li = 0
            if !samp.trace_id.empty? || !samp.span_id.empty?
              lkey = {samp.trace_id, samp.span_id}
              li = link_idx[lkey]? || begin
                idx = link_table.size
                link_table << ::OTLP::ProfileLink.new(
                  trace_id: OtlpProto.hex_to_bytes(samp.trace_id),
                  span_id: OtlpProto.hex_to_bytes(samp.span_id),
                )
                link_idx[lkey] = idx
                idx
              end
            end

            otlp_samples << ::OTLP::ProfileSample.new(
              stack_index: si,
              values: samp.values,
              attribute_indices: attr_indices,
              link_index: li,
              timestamps_unix_nano: samp.timestamps_unix_nano.map(&.to_u64!),
            )
          end

          period_type = unless first.period_type.empty?
            pt_parts = first.period_type.split('/', 2)
            ::OTLP::ProfileValueType.new(
              type_strindex: intern.call(pt_parts[0]? || ""),
              unit_strindex: intern.call(pt_parts[1]? || ""),
            )
          end

          prof = ::OTLP::Profile.new(
            sample_types: sample_types,
            samples: otlp_samples,
            time_unix_nano: first.time_unix_nano > 0 ? first.time_unix_nano.to_u64! : 0_u64,
            duration_nano: first.duration_nano > 0 ? first.duration_nano.to_u64! : 0_u64,
            period_type: period_type,
            period: first.period,
            profile_id: first.profile_id.empty? ? Bytes.empty : OtlpProto.hex_to_bytes(first.profile_id),
          )

          resource_profiles << ::OTLP::ResourceProfiles.new(
            resource: res,
            scope_profiles: [::OTLP::ScopeProfiles.new(profiles: [prof])],
          )
        end

        dict = ::OTLP::ProfilesDictionary.new(
          mapping_table: mapping_table,
          location_table: loc_table,
          function_table: func_table,
          link_table: link_table,
          string_table: string_table,
          attribute_table: attr_table,
          stack_table: stack_table,
        )
        ::OTLP::ProfilesData.new(resource_profiles, dict)
      end

      # Resolves `loc_indices` against `dict` into a folded `";"`-delimited stack string and frames JSON array.
      private def resolve_otlp_stack(loc_indices : Array(Int32), dict : ProfilesDictionary) : {String, String}
        names = [] of String
        frames = [] of JSON::Any
        loc_indices.each do |lidx|
          next unless lidx >= 0 && lidx < dict.location_table.size
          loc = dict.location_table[lidx]
          map_file = (loc.mapping_index >= 0 && loc.mapping_index < dict.mapping_table.size) ? dict.mapping_table[loc.mapping_index].filename : ""
          if loc.lines.empty?
            fname = "0x#{loc.address.to_s(16)}"
            names << fname
            frames << JSON::Any.new({
              "function" => JSON::Any.new(fname),
              "filename" => JSON::Any.new(map_file),
              "line"     => JSON::Any.new(0_i64),
              "address"  => JSON::Any.new(loc.address.to_i64!),
            })
          else
            loc.lines.each do |ln|
              fn = (ln.function_index >= 0 && ln.function_index < dict.function_table.size) ? dict.function_table[ln.function_index] : ProfileFunction.new
              fname = fn.name.empty? ? "func_#{ln.function_index}" : fn.name
              ffile = fn.filename.empty? ? map_file : fn.filename
              names << fname
              frames << JSON::Any.new({
                "function" => JSON::Any.new(fname),
                "filename" => JSON::Any.new(ffile),
                "line"     => JSON::Any.new(ln.line),
                "address"  => JSON::Any.new(loc.address.to_i64!),
              })
            end
          end
        end
        {names.join(';'), frames.to_json}
      end

      # Decodes a `pprof` `ValueType` message into `{type_string_idx, unit_string_idx}`.
      private def decode_pprof_value_type(bytes : Bytes) : {Int64, Int64}
        t = 0_i64
        u = 0_i64
        r = ::Protobuf::Reader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then t = r.read_int64
          when 2 then u = r.read_int64
          else        r.skip(wt)
          end
        end
        {t, u}
      end

      # Decodes a `pprof` `Mapping` message into `{id, memory_start, memory_limit, file_offset, filename_idx}`.
      private def decode_pprof_mapping(bytes : Bytes) : {UInt64, UInt64, UInt64, UInt64, Int64}
        id = 0_u64
        ms = 0_u64
        ml = 0_u64
        fo = 0_u64
        fi = 0_i64
        r = ::Protobuf::Reader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then id = r.read_varint
          when 2 then ms = r.read_varint
          when 3 then ml = r.read_varint
          when 4 then fo = r.read_varint
          when 5 then fi = r.read_int64
          else        r.skip(wt)
          end
        end
        {id, ms, ml, fo, fi}
      end

      # Decodes a `pprof` `Location` message into `{id, mapping_id, address, lines}`.
      private def decode_pprof_location(bytes : Bytes) : {UInt64, UInt64, UInt64, Array({UInt64, Int64})}
        id = 0_u64
        mid = 0_u64
        addr = 0_u64
        lines = [] of {UInt64, Int64}
        r = ::Protobuf::Reader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then id = r.read_varint
          when 2 then mid = r.read_varint
          when 3 then addr = r.read_varint
          when 4
            fid = 0_u64
            ln = 0_i64
            lr = ::Protobuf::Reader.new(r.read_bytes)
            lr.each_field do |lfn, lwt|
              case lfn
              when 1 then fid = lr.read_varint
              when 2 then ln = lr.read_int64
              else        lr.skip(lwt)
              end
            end
            lines << {fid, ln}
          else
            r.skip(wt)
          end
        end
        {id, mid, addr, lines}
      end

      # Decodes a `pprof` `Function` message into `{id, name_idx, system_name_idx, filename_idx, start_line}`.
      private def decode_pprof_function(bytes : Bytes) : {UInt64, Int64, Int64, Int64, Int64}
        id = 0_u64
        ni = 0_i64
        si = 0_i64
        fi = 0_i64
        sl = 0_i64
        r = ::Protobuf::Reader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then id = r.read_varint
          when 2 then ni = r.read_int64
          when 3 then si = r.read_int64
          when 4 then fi = r.read_int64
          when 5 then sl = r.read_int64
          else        r.skip(wt)
          end
        end
        {id, ni, si, fi, sl}
      end
    end
  end
end
