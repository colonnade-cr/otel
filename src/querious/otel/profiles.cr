require "json"
require "./otlp_proto"
require "./compression"

module Querious
  module Otel
    struct ProfileValueType
      getter type_name : String
      getter unit : String
      getter aggregation_temporality : Int32

      def initialize(
        @type_name : String = "",
        @unit : String = "",
        @aggregation_temporality : Int32 = 0,
      )
      end

      def label : String
        @unit.empty? ? @type_name : "#{@type_name}/#{@unit}"
      end

      def to_json(json : JSON::Builder) : Nil
        json.object do
          json.field "type", @type_name
          json.field "unit", @unit
          json.field "aggregation_temporality", @aggregation_temporality
        end
      end
    end

    struct ProfileFunction
      getter name : String
      getter system_name : String
      getter filename : String
      getter start_line : Int64

      def initialize(
        @name : String = "",
        @system_name : String = "",
        @filename : String = "",
        @start_line : Int64 = 0_i64,
      )
      end
    end

    struct ProfileMapping
      getter memory_start : UInt64
      getter memory_limit : UInt64
      getter file_offset : UInt64
      getter filename : String
      getter attribute_indices : Array(Int32)

      def initialize(
        @memory_start : UInt64 = 0_u64,
        @memory_limit : UInt64 = 0_u64,
        @file_offset : UInt64 = 0_u64,
        @filename : String = "",
        @attribute_indices : Array(Int32) = [] of Int32,
      )
      end
    end

    struct ProfileLine
      getter function_index : Int32
      getter line : Int64
      getter column : Int64

      def initialize(@function_index : Int32 = 0, @line : Int64 = 0_i64, @column : Int64 = 0_i64)
      end
    end

    struct ProfileLocation
      getter mapping_index : Int32
      getter address : UInt64
      getter lines : Array(ProfileLine)
      getter attribute_indices : Array(Int32)

      def initialize(
        @mapping_index : Int32 = 0,
        @address : UInt64 = 0_u64,
        @lines : Array(ProfileLine) = [] of ProfileLine,
        @attribute_indices : Array(Int32) = [] of Int32,
      )
      end
    end

    struct ProfileLink
      getter trace_id : String
      getter span_id : String

      def initialize(@trace_id : String = "", @span_id : String = "")
      end
    end

    # Shared dictionary for `opentelemetry.proto.profiles.v1development.ProfilesData`.
    class ProfilesDictionary
      getter mapping_table : Array(ProfileMapping)
      getter location_table : Array(ProfileLocation)
      getter function_table : Array(ProfileFunction)
      getter link_table : Array(ProfileLink)
      getter string_table : Array(String)
      getter attribute_table : Array({String, JSON::Any})
      getter stack_table : Array(Array(Int32))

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

      def string_at(idx : Int32) : String
        (idx >= 0 && idx < @string_table.size) ? @string_table[idx] : ""
      end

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
      getter time_unix_nano : Int64
      getter duration_nano : Int64
      getter service_name : String
      getter profile_id : String
      getter sample_type : String
      getter sample_types_json : String
      getter value : Int64
      getter values : Array(Int64)
      getter values_json : String
      getter timestamps_unix_nano : Array(Int64)
      getter timestamps_json : String
      getter period_type : String
      getter period : Int64
      getter stack_trace : String
      getter frames_json : String
      getter trace_id : String
      getter span_id : String
      getter attributes_json : String
      getter resource_attributes_json : String
      getter tenant_id : String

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
    # Protobuf + JSON codec AND Google `pprof` (`perftools.profiles.Profile`)
    # decoder/encoder mapping into canonical `OtelProfileSample` structures.
    module ProfilesCodec
      extend self

      # ------------------------------------------------------------------
      # OTLP Profiles v1development (Protobuf)
      # ------------------------------------------------------------------

      def decode_otlp_profiles(bytes : Bytes, tenant_id : String = "default") : Array(OtelProfileSample)
        samples = [] of OtelProfileSample
        return samples if bytes.empty?

        resource_blobs = [] of Bytes
        dict = ProfilesDictionary.new

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then resource_blobs << r.read_bytes
          when 2 then dict = decode_dictionary(r.read_bytes)
          else        r.skip(wt)
          end
        end

        resource_blobs.each do |rb|
          decode_resource_profiles(rb, dict, tenant_id, samples)
        end
        samples
      end

      # Encodes canonical `OtelProfileSample`s into an OTLP v1development
      # `ExportProfilesServiceRequest` / `ProfilesData` Protobuf payload.
      def encode_otlp_profiles(samples : Array(OtelProfileSample)) : Bytes
        w = WireWriter.new
        return w.to_slice if samples.empty?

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

        func_table = [ProfileFunction.new]
        func_idx = {} of String => Int32
        loc_table = [ProfileLocation.new]
        loc_idx = {} of Int32 => Int32
        link_table = [ProfileLink.new]
        link_idx = {} of {String, String} => Int32
        attr_table = [] of {String, JSON::Any}

        # Group by service_name
        grouped = {} of String => Array(OtelProfileSample)
        samples.each do |s|
          list = grouped[s.service_name]?
          if list
            list << s
          else
            grouped[s.service_name] = [s]
          end
        end

        grouped.each do |svc_name, svc_samples|
          rpw = WireWriter.new
          # resource
          rw = WireWriter.new
          unless svc_name.empty?
            rw.write_message_field(1, OtlpProto.encode_key_value("service.name", JSON::Any.new(svc_name)))
          end
          rpw.write_message_field(1, rw.to_slice) unless rw.to_slice.empty?

          # scope_profiles
          spw = WireWriter.new
          first = svc_samples[0]
          pw = WireWriter.new

          # sample_type[]
          st_parts = first.sample_type.split('/', 2)
          vtw = WireWriter.new
          vtw.write_varint_field(1, intern.call(st_parts[0]? || "samples"))
          vtw.write_varint_field(2, intern.call(st_parts[1]? || "count"))
          pw.write_message_field(1, vtw.to_slice)

          profile_loc_indices = [] of Int32
          svc_samples.each do |samp|
            sw = WireWriter.new
            frames = samp.stack_trace.empty? ? [] of String : samp.stack_trace.split(';')
            start_idx = profile_loc_indices.size
            frames.each do |fname|
              fidx = func_idx[fname]? || begin
                fi = func_table.size
                func_table << ProfileFunction.new(name: fname)
                func_idx[fname] = fi
                fi
              end
              lidx = loc_idx[fidx]? || begin
                li = loc_table.size
                loc_table << ProfileLocation.new(lines: [ProfileLine.new(function_index: fidx, line: 0_i64)])
                loc_idx[fidx] = li
                li
              end
              profile_loc_indices << lidx
            end

            sw.write_varint_field(1, start_idx) if start_idx > 0
            sw.write_varint_field(2, frames.size) if frames.size > 0
            sw.write_packed_int64_field(3, samp.values)

            # attributes -> attribute_table
            attr_indices = [] of Int32
            if !samp.attributes_json.empty? && samp.attributes_json != "{}"
              begin
                if h = JSON.parse(samp.attributes_json).as_h?
                  h.each do |k, v|
                    attr_indices << attr_table.size
                    attr_table << {k, v}
                  end
                end
              rescue JSON::ParseException
              end
            end
            sw.write_packed_int32_field(4, attr_indices) unless attr_indices.empty?

            if !samp.trace_id.empty? || !samp.span_id.empty?
              lkey = {samp.trace_id, samp.span_id}
              li = link_idx[lkey]? || begin
                idx = link_table.size
                link_table << ProfileLink.new(samp.trace_id, samp.span_id)
                link_idx[lkey] = idx
                idx
              end
              sw.write_varint_field(5, li)
            end

            unless samp.timestamps_unix_nano.empty?
              sw.write_packed_uint64_field(6, samp.timestamps_unix_nano.map(&.to_u64!))
            end

            pw.write_message_field(2, sw.to_slice)
          end

          pw.write_packed_int32_field(3, profile_loc_indices) unless profile_loc_indices.empty?
          pw.write_varint_field(4, first.time_unix_nano) if first.time_unix_nano > 0
          pw.write_varint_field(5, first.duration_nano) if first.duration_nano > 0
          unless first.period_type.empty?
            pt_parts = first.period_type.split('/', 2)
            ptw = WireWriter.new
            ptw.write_varint_field(1, intern.call(pt_parts[0]? || ""))
            ptw.write_varint_field(2, intern.call(pt_parts[1]? || ""))
            pw.write_message_field(6, ptw.to_slice)
          end
          pw.write_varint_field(7, first.period) if first.period > 0
          unless first.profile_id.empty?
            pw.write_bytes_field(10, OtlpProto.hex_to_bytes(first.profile_id))
          end

          spw.write_message_field(2, pw.to_slice)
          rpw.write_message_field(2, spw.to_slice)
          w.write_message_field(1, rpw.to_slice)
        end

        # Write ProfilesDictionary (field 2)
        dw = WireWriter.new
        loc_table.each do |loc|
          lw = WireWriter.new
          lw.write_varint_field(1, loc.mapping_index) if loc.mapping_index > 0
          lw.write_varint_field(2, loc.address) if loc.address > 0
          loc.lines.each do |ln|
            lnw = WireWriter.new
            lnw.write_varint_field(1, ln.function_index) if ln.function_index > 0
            lnw.write_varint_field(2, ln.line) if ln.line > 0
            lnw.write_varint_field(3, ln.column) if ln.column > 0
            lw.write_message_field(3, lnw.to_slice)
          end
          dw.write_message_field(2, lw.to_slice)
        end
        func_table.each do |fn|
          fw = WireWriter.new
          fw.write_varint_field(1, intern.call(fn.name)) unless fn.name.empty?
          fw.write_varint_field(2, intern.call(fn.system_name)) unless fn.system_name.empty?
          fw.write_varint_field(3, intern.call(fn.filename)) unless fn.filename.empty?
          fw.write_varint_field(4, fn.start_line) if fn.start_line > 0
          dw.write_message_field(3, fw.to_slice)
        end
        link_table.each do |lk|
          lkw = WireWriter.new
          lkw.write_bytes_field(1, OtlpProto.hex_to_bytes(lk.trace_id)) unless lk.trace_id.empty?
          lkw.write_bytes_field(2, OtlpProto.hex_to_bytes(lk.span_id)) unless lk.span_id.empty?
          dw.write_message_field(4, lkw.to_slice)
        end
        string_table.each do |str|
          dw.write_string_field_always(5, str)
        end
        attr_table.each do |(k, v)|
          dw.write_message_field(6, OtlpProto.encode_key_value(k, v))
        end

        w.write_message_field(2, dw.to_slice)
        w.to_slice
      end

      # ------------------------------------------------------------------
      # OTLP Profiles v1development (JSON)
      # ------------------------------------------------------------------

      def decode_otlp_profiles_json(payload : String | Bytes, tenant_id : String = "default") : Array(OtelProfileSample)
        str = payload.is_a?(String) ? payload : String.new(payload)
        samples = [] of OtelProfileSample
        return samples if str.blank?

        root = JSON.parse(str)
        dict = parse_dictionary_json(root["dictionary"]?)
        resource_profiles = root["resourceProfiles"]?.try(&.as_a?)
        return samples unless resource_profiles

        resource_profiles.each do |rp|
          service_name, res_attrs_json = OtlpProto.extract_resource_json(rp["resource"]?)
          scope_profiles = rp["scopeProfiles"]?.try(&.as_a?)
          next unless scope_profiles

          scope_profiles.each do |sp|
            profiles = sp["profiles"]?.try(&.as_a?)
            next unless profiles

            profiles.each do |prof|
              decode_profile_json(prof, dict, service_name, res_attrs_json, tenant_id, samples)
            end
          end
        end

        samples
      end

      # ------------------------------------------------------------------
      # Google pprof (`perftools.profiles.Profile`, raw or gzip)
      # ------------------------------------------------------------------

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

        r = WireReader.new(raw)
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

          sr = WireReader.new(sb)
          sr.each_field do |sfn, swt|
            case sfn
            when 1
              if swt == Querious::Flight::Protobuf::WIRE_LEN
                sr.read_packed_uint64s(loc_ids)
              else
                loc_ids << sr.read_varint
              end
            when 2
              if swt == Querious::Flight::Protobuf::WIRE_LEN
                sr.read_packed_int64s(values)
              else
                values << sr.read_int64
              end
            when 3 # Label
              k_i = 0_i64
              s_i = 0_i64
              num = 0_i64
              has_str = false
              lr = WireReader.new(sr.read_bytes)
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
        w = WireWriter.new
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
        vtw = WireWriter.new
        vtw.write_varint_field(1, intern.call(st_parts[0]? || "cpu"))
        vtw.write_varint_field(2, intern.call(st_parts[1]? || "nanoseconds"))
        w.write_message_field(1, vtw.to_slice)

        func_ids = {} of String => UInt64
        loc_ids_map = {} of String => UInt64
        funcs = [] of {UInt64, Int64}
        locs = [] of {UInt64, UInt64}

        samples.each do |samp|
          sw = WireWriter.new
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
            lw = WireWriter.new
            lw.write_varint_field(1, intern.call("trace_id"))
            lw.write_varint_field(2, intern.call(samp.trace_id))
            sw.write_message_field(3, lw.to_slice)
          end
          unless samp.span_id.empty?
            lw = WireWriter.new
            lw.write_varint_field(1, intern.call("span_id"))
            lw.write_varint_field(2, intern.call(samp.span_id))
            sw.write_message_field(3, lw.to_slice)
          end
          w.write_message_field(2, sw.to_slice)
        end

        locs.each do |(lid, fid)|
          lw = WireWriter.new
          lw.write_varint_field(1, lid)
          lnw = WireWriter.new
          lnw.write_varint_field(1, fid)
          lw.write_message_field(4, lnw.to_slice)
          w.write_message_field(4, lw.to_slice)
        end

        funcs.each do |(fid, name_i)|
          fw = WireWriter.new
          fw.write_varint_field(1, fid)
          fw.write_varint_field(2, name_i)
          w.write_message_field(5, fw.to_slice)
        end

        strings.each { |s| w.write_string_field_always(6, s) }
        w.write_varint_field(9, first.time_unix_nano) if first.time_unix_nano > 0
        w.write_varint_field(10, first.duration_nano) if first.duration_nano > 0
        unless first.period_type.empty?
          pt_parts = first.period_type.split('/', 2)
          ptw = WireWriter.new
          ptw.write_varint_field(1, intern.call(pt_parts[0]? || ""))
          ptw.write_varint_field(2, intern.call(pt_parts[1]? || ""))
          w.write_message_field(11, ptw.to_slice)
        end
        w.write_varint_field(12, first.period) if first.period > 0
        w.to_slice
      end

      # ------------------------------------------------------------------
      # Private OTLP Profiles Helpers
      # ------------------------------------------------------------------

      private def decode_dictionary(bytes : Bytes) : ProfilesDictionary
        mappings_raw = [] of {UInt64, UInt64, UInt64, Int32, Array(Int32)}
        locations = [] of ProfileLocation
        functions_raw = [] of {Int32, Int32, Int32, Int64}
        links = [] of ProfileLink
        strings = [] of String
        attrs = [] of {String, JSON::Any}
        stacks = [] of Array(Int32)

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 # mapping_table
            ms = 0_u64
            ml = 0_u64
            fo = 0_u64
            fi = 0
            ai = [] of Int32
            mr = WireReader.new(r.read_bytes)
            mr.each_field do |mfn, mwt|
              case mfn
              when 1 then ms = mr.read_varint
              when 2 then ml = mr.read_varint
              when 3 then fo = mr.read_varint
              when 4 then fi = mr.read_int32
              when 5
                mwt == Querious::Flight::Protobuf::WIRE_LEN ? mr.read_packed_int32s(ai) : (ai << mr.read_int32)
              else
                mr.skip(mwt)
              end
            end
            mappings_raw << {ms, ml, fo, fi, ai}
          when 2 # location_table
            midx = 0
            addr = 0_u64
            lines = [] of ProfileLine
            ai = [] of Int32
            lr = WireReader.new(r.read_bytes)
            lr.each_field do |lfn, lwt|
              case lfn
              when 1 then midx = lr.read_int32
              when 2 then addr = lr.read_varint
              when 3
                fidx = 0
                ln = 0_i64
                col = 0_i64
                lnr = WireReader.new(lr.read_bytes)
                lnr.each_field do |lnfn, lnwt|
                  case lnfn
                  when 1 then fidx = lnr.read_int32
                  when 2 then ln = lnr.read_int64
                  when 3 then col = lnr.read_int64
                  else        lnr.skip(lnwt)
                  end
                end
                lines << ProfileLine.new(fidx, ln, col)
              when 4
                lwt == Querious::Flight::Protobuf::WIRE_LEN ? lr.read_packed_int32s(ai) : (ai << lr.read_int32)
              else
                lr.skip(lwt)
              end
            end
            locations << ProfileLocation.new(midx, addr, lines, ai)
          when 3 # function_table
            ni = 0
            si = 0
            fi = 0
            sl = 0_i64
            fr = WireReader.new(r.read_bytes)
            fr.each_field do |ffn, fwt|
              case ffn
              when 1 then ni = fr.read_int32
              when 2 then si = fr.read_int32
              when 3 then fi = fr.read_int32
              when 4 then sl = fr.read_int64
              else        fr.skip(fwt)
              end
            end
            functions_raw << {ni, si, fi, sl}
          when 4 # link_table
            tid = ""
            sid = ""
            lkr = WireReader.new(r.read_bytes)
            lkr.each_field do |lkfn, lkwt|
              case lkfn
              when 1 then tid = lkr.read_bytes.hexstring
              when 2 then sid = lkr.read_bytes.hexstring
              else        lkr.skip(lkwt)
              end
            end
            links << ProfileLink.new(tid, sid)
          when 5 # string_table
            strings << r.read_string
          when 6 # attribute_table
            attrs << OtlpProto.decode_key_value(r.read_bytes)
          when 7 # stack_table (opentelemetry-proto 0.31+)
            slocs = [] of Int32
            str = WireReader.new(r.read_bytes)
            str.each_field do |sfn, swt|
              if sfn == 1
                swt == Querious::Flight::Protobuf::WIRE_LEN ? str.read_packed_int32s(slocs) : (slocs << str.read_int32)
              else
                str.skip(swt)
              end
            end
            stacks << slocs
          else
            r.skip(wt)
          end
        end

        str_at = ->(i : Int32) : String { (i >= 0 && i < strings.size) ? strings[i] : "" }
        mappings = mappings_raw.map { |(ms, ml, fo, fi, ai)| ProfileMapping.new(ms, ml, fo, str_at.call(fi), ai) }
        functions = functions_raw.map { |(ni, si, fi, sl)| ProfileFunction.new(str_at.call(ni), str_at.call(si), str_at.call(fi), sl) }

        ProfilesDictionary.new(mappings, locations, functions, links, strings, attrs, stacks)
      end

      private def decode_resource_profiles(
        bytes : Bytes,
        dict : ProfilesDictionary,
        tenant_id : String,
        out_samples : Array(OtelProfileSample),
      ) : Nil
        service_name = ""
        res_attrs_json = "{}"
        scope_blobs = [] of Bytes

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then service_name, res_attrs_json = OtlpProto.decode_resource(r.read_bytes)
          when 2 then scope_blobs << r.read_bytes
          else        r.skip(wt)
          end
        end

        scope_blobs.each do |sb|
          sr = WireReader.new(sb)
          sr.each_field do |sfn, swt|
            if sfn == 2 && swt == Querious::Flight::Protobuf::WIRE_LEN
              decode_profile(sr.read_bytes, dict, service_name, res_attrs_json, tenant_id, out_samples)
            else
              sr.skip(swt)
            end
          end
        end
      end

      private def decode_profile(
        bytes : Bytes,
        dict : ProfilesDictionary,
        service_name : String,
        res_attrs_json : String,
        tenant_id : String,
        out_samples : Array(OtelProfileSample),
      ) : Nil
        sample_types = [] of ProfileValueType
        sample_blobs = [] of Bytes
        loc_indices = [] of Int32
        time_ns = 0_i64
        duration_ns = 0_i64
        period_type = ""
        period = 0_i64
        profile_id = ""
        prof_attr_indices = [] of Int32

        has_stack_table = !dict.stack_table.empty?
        saw_v031_time = false

        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then sample_types << decode_value_type(r.read_bytes, dict)
          when 2 then sample_blobs << r.read_bytes
          when 3
            if wt == Querious::Flight::Protobuf::WIRE_FIXED64
              time_ns = r.read_fixed64.to_i64!
              saw_v031_time = true
            else
              wt == Querious::Flight::Protobuf::WIRE_LEN ? r.read_packed_int32s(loc_indices) : (loc_indices << r.read_int32)
            end
          when 4
            if has_stack_table || saw_v031_time
              duration_ns = r.read_int64
            else
              time_ns = (wt == Querious::Flight::Protobuf::WIRE_FIXED64) ? r.read_fixed64.to_i64! : r.read_int64
            end
          when 5
            if wt == Querious::Flight::Protobuf::WIRE_LEN
              period_type = decode_value_type(r.read_bytes, dict).label
            else
              duration_ns = r.read_int64
            end
          when 6
            if wt == Querious::Flight::Protobuf::WIRE_LEN
              period_type = decode_value_type(r.read_bytes, dict).label
            else
              period = r.read_int64
            end
          when 7 then period = r.read_int64
          when 8
            if (has_stack_table || saw_v031_time) && wt == Querious::Flight::Protobuf::WIRE_LEN
              profile_id = r.read_bytes.hexstring
            else
              r.skip(wt)
            end
          when 10
            if !(has_stack_table || saw_v031_time) && wt == Querious::Flight::Protobuf::WIRE_LEN
              profile_id = r.read_bytes.hexstring
            else
              r.skip(wt)
            end
          when 14
            wt == Querious::Flight::Protobuf::WIRE_LEN ? r.read_packed_int32s(prof_attr_indices) : (prof_attr_indices << r.read_int32)
          else
            r.skip(wt)
          end
        end

        primary_st = sample_types.first?.try(&.label) || ""
        st_json = sample_types.to_json
        prof_attrs = dict.resolve_attributes(prof_attr_indices)

        sample_blobs.each do |sb|
          loc_start = 0
          loc_len = 0
          stack_index = 0
          direct_locs = [] of Int32
          values = [] of Int64
          attr_indices = [] of Int32
          link_index = 0
          timestamps = [] of Int64

          sr = WireReader.new(sb)
          if has_stack_table
            sr.each_field do |sfn, swt|
              case sfn
              when 1 then stack_index = sr.read_int32
              when 2
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int64s(values)
                else
                  values << sr.read_int64
                end
              when 3
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int32s(attr_indices)
                else
                  attr_indices << sr.read_int32
                end
              when 4 then link_index = sr.read_int32
              when 5
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  tmp_ts = [] of UInt64
                  sr.read_packed_fixed64s(tmp_ts)
                  tmp_ts.each { |t| timestamps << t.to_i64! }
                elsif swt == Querious::Flight::Protobuf::WIRE_FIXED64
                  timestamps << sr.read_fixed64.to_i64!
                else
                  timestamps << sr.read_int64
                end
              else
                sr.skip(swt)
              end
            end
          else
            sr.each_field do |sfn, swt|
              case sfn
              when 1
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int32s(direct_locs)
                else
                  v = sr.read_int32
                  loc_start = v
                  direct_locs << v
                end
              when 2 then loc_len = sr.read_int32
              when 3
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int64s(values)
                else
                  values << sr.read_int64
                end
              when 4
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int32s(attr_indices)
                else
                  attr_indices << sr.read_int32
                end
              when 5 then link_index = sr.read_int32
              when 6
                if swt == Querious::Flight::Protobuf::WIRE_LEN
                  sr.read_packed_int64s(timestamps)
                elsif swt == Querious::Flight::Protobuf::WIRE_FIXED64
                  timestamps << sr.read_fixed64.to_i64!
                else
                  timestamps << sr.read_int64
                end
              else
                sr.skip(swt)
              end
            end
          end

          resolved_locs = if has_stack_table
                            (stack_index >= 0 && stack_index < dict.stack_table.size) ? dict.stack_table[stack_index] : [] of Int32
                          elsif loc_len > 0 && !loc_indices.empty?
                            slice_end = Math.min(loc_start + loc_len, loc_indices.size)
                            loc_start < slice_end ? loc_indices[loc_start...slice_end] : [] of Int32
                          elsif !direct_locs.empty? && direct_locs.size > 1
                            direct_locs
                          elsif loc_len == 0 && loc_indices.empty? && !direct_locs.empty? && direct_locs[0] > 0
                            direct_locs
                          else
                            [] of Int32
                          end

          stack_str, frames_json = resolve_otlp_stack(resolved_locs, dict)
          link = (link_index > 0 && link_index < dict.link_table.size) ? dict.link_table[link_index] : ProfileLink.new
          merged_attrs = prof_attrs.merge(dict.resolve_attributes(attr_indices))

          out_samples << OtelProfileSample.new(
            time_unix_nano: timestamps.first? || time_ns,
            duration_nano: duration_ns,
            service_name: service_name,
            profile_id: profile_id,
            sample_type: primary_st,
            sample_types_json: st_json,
            values: values,
            timestamps_unix_nano: timestamps,
            period_type: period_type,
            period: period,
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

      private def decode_value_type(bytes : Bytes, dict : ProfilesDictionary) : ProfileValueType
        ti = 0
        ui = 0
        temp = 0
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then ti = r.read_int32
          when 2 then ui = r.read_int32
          when 3 then temp = r.read_int32
          else        r.skip(wt)
          end
        end
        ProfileValueType.new(dict.string_at(ti), dict.string_at(ui), temp)
      end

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

      private def parse_dictionary_json(node : JSON::Any?) : ProfilesDictionary
        return ProfilesDictionary.new unless node
        strings = (node["stringTable"]?.try(&.as_a?) || [] of JSON::Any).map { |s| s.as_s? || "" }
        str_at = ->(i : Int32) : String { (i >= 0 && i < strings.size) ? strings[i] : "" }

        mappings = (node["mappingTable"]?.try(&.as_a?) || [] of JSON::Any).map do |m|
          ProfileMapping.new(
            memory_start: OtlpProto.parse_json_u64(m["memoryStart"]?),
            memory_limit: OtlpProto.parse_json_u64(m["memoryLimit"]?),
            file_offset: OtlpProto.parse_json_u64(m["fileOffset"]?),
            filename: str_at.call(OtlpProto.parse_json_i64(m["filenameStrindex"]?).to_i32),
          )
        end

        functions = (node["functionTable"]?.try(&.as_a?) || [] of JSON::Any).map do |f|
          ProfileFunction.new(
            name: str_at.call(OtlpProto.parse_json_i64(f["nameStrindex"]?).to_i32),
            system_name: str_at.call(OtlpProto.parse_json_i64(f["systemNameStrindex"]?).to_i32),
            filename: str_at.call(OtlpProto.parse_json_i64(f["filenameStrindex"]?).to_i32),
            start_line: OtlpProto.parse_json_i64(f["startLine"]?),
          )
        end

        locations = (node["locationTable"]?.try(&.as_a?) || [] of JSON::Any).map do |loc|
          lines = (loc["line"]?.try(&.as_a?) || [] of JSON::Any).map do |ln|
            ProfileLine.new(
              function_index: OtlpProto.parse_json_i64(ln["functionIndex"]?).to_i32,
              line: OtlpProto.parse_json_i64(ln["line"]?),
              column: OtlpProto.parse_json_i64(ln["column"]?),
            )
          end
          ProfileLocation.new(
            mapping_index: OtlpProto.parse_json_i64(loc["mappingIndex"]?).to_i32,
            address: OtlpProto.parse_json_u64(loc["address"]?),
            lines: lines,
          )
        end

        links = (node["linkTable"]?.try(&.as_a?) || [] of JSON::Any).map do |lk|
          ProfileLink.new(
            trace_id: lk["traceId"]?.try(&.as_s?) || "",
            span_id: lk["spanId"]?.try(&.as_s?) || "",
          )
        end

        attrs = (node["attributeTable"]?.try(&.as_a?) || [] of JSON::Any).map do |kv|
          {kv["key"]?.try(&.as_s?) || "", OtlpProto.parse_any_value_json(kv["value"]?)}
        end

        ProfilesDictionary.new(mappings, locations, functions, links, strings, attrs)
      end

      private def decode_profile_json(
        prof : JSON::Any,
        dict : ProfilesDictionary,
        service_name : String,
        res_attrs_json : String,
        tenant_id : String,
        out_samples : Array(OtelProfileSample),
      ) : Nil
        sample_types = (prof["sampleType"]?.try(&.as_a?) || [] of JSON::Any).map do |st|
          ProfileValueType.new(
            dict.string_at(OtlpProto.parse_json_i64(st["typeStrindex"]?).to_i32),
            dict.string_at(OtlpProto.parse_json_i64(st["unitStrindex"]?).to_i32),
          )
        end
        primary_st = sample_types.first?.try(&.label) || ""
        st_json = sample_types.to_json

        loc_indices = (prof["locationIndices"]?.try(&.as_a?) || [] of JSON::Any).map { |v| OtlpProto.parse_json_i64(v).to_i32 }
        time_ns = OtlpProto.parse_json_i64(prof["timeNanos"]? || prof["timeUnixNano"]?)
        duration_ns = OtlpProto.parse_json_i64(prof["durationNanos"]?)
        period = OtlpProto.parse_json_i64(prof["period"]?)
        pt_label = if pt = prof["periodType"]?
                     ProfileValueType.new(
                       dict.string_at(OtlpProto.parse_json_i64(pt["typeStrindex"]?).to_i32),
                       dict.string_at(OtlpProto.parse_json_i64(pt["unitStrindex"]?).to_i32),
                     ).label
                   else
                     ""
                   end
        profile_id = prof["profileId"]?.try(&.as_s?) || ""

        samples = prof["sample"]?.try(&.as_a?) || [] of JSON::Any
        samples.each do |s|
          lstart = OtlpProto.parse_json_i64(s["locationsStartIndex"]?).to_i32
          llen = OtlpProto.parse_json_i64(s["locationsLength"]?).to_i32
          resolved_locs = if llen > 0 && !loc_indices.empty?
                            loc_indices[lstart...Math.min(lstart + llen, loc_indices.size)]
                          else
                            (s["locationIndex"]?.try(&.as_a?) || [] of JSON::Any).map { |v| OtlpProto.parse_json_i64(v).to_i32 }
                          end
          vals = (s["value"]?.try(&.as_a?) || [] of JSON::Any).map { |v| OtlpProto.parse_json_i64(v) }
          ts = (s["timestampsUnixNano"]?.try(&.as_a?) || [] of JSON::Any).map { |v| OtlpProto.parse_json_i64(v) }
          attr_idxs = (s["attributeIndices"]?.try(&.as_a?) || [] of JSON::Any).map { |v| OtlpProto.parse_json_i64(v).to_i32 }
          link_idx = OtlpProto.parse_json_i64(s["linkIndex"]?).to_i32
          link = (link_idx > 0 && link_idx < dict.link_table.size) ? dict.link_table[link_idx] : ProfileLink.new
          stack_str, frames_json = resolve_otlp_stack(resolved_locs, dict)

          out_samples << OtelProfileSample.new(
            time_unix_nano: ts.first? || time_ns,
            duration_nano: duration_ns,
            service_name: service_name,
            profile_id: profile_id,
            sample_type: primary_st,
            sample_types_json: st_json,
            values: vals,
            timestamps_unix_nano: ts,
            period_type: pt_label,
            period: period,
            stack_trace: stack_str,
            frames_json: frames_json,
            trace_id: link.trace_id,
            span_id: link.span_id,
            attributes_json: OtlpProto.serialize_attributes(dict.resolve_attributes(attr_idxs)),
            resource_attributes_json: res_attrs_json,
            tenant_id: tenant_id,
          )
        end
      end

      private def decode_pprof_value_type(bytes : Bytes) : {Int64, Int64}
        t = 0_i64
        u = 0_i64
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then t = r.read_int64
          when 2 then u = r.read_int64
          else        r.skip(wt)
          end
        end
        {t, u}
      end

      private def decode_pprof_mapping(bytes : Bytes) : {UInt64, UInt64, UInt64, UInt64, Int64}
        id = 0_u64
        ms = 0_u64
        ml = 0_u64
        fo = 0_u64
        fi = 0_i64
        r = WireReader.new(bytes)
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

      private def decode_pprof_location(bytes : Bytes) : {UInt64, UInt64, UInt64, Array({UInt64, Int64})}
        id = 0_u64
        mid = 0_u64
        addr = 0_u64
        lines = [] of {UInt64, Int64}
        r = WireReader.new(bytes)
        r.each_field do |fn, wt|
          case fn
          when 1 then id = r.read_varint
          when 2 then mid = r.read_varint
          when 3 then addr = r.read_varint
          when 4
            fid = 0_u64
            ln = 0_i64
            lr = WireReader.new(r.read_bytes)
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

      private def decode_pprof_function(bytes : Bytes) : {UInt64, Int64, Int64, Int64, Int64}
        id = 0_u64
        ni = 0_i64
        si = 0_i64
        fi = 0_i64
        sl = 0_i64
        r = WireReader.new(bytes)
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
