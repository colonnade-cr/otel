require "compress/gzip"
require "querious-engine"

module Querious
  module Otel
    # Raised when an HTTP request body or decompressed payload exceeds configured
    # safety limits (anti-zip-bomb protection -> HTTP 413 Payload Too Large).
    class PayloadTooLargeError < Querious::Error
      getter limit_bytes : Int64

      def initialize(message : String, @limit_bytes : Int64)
        super(message)
      end
    end

    # Minimal libzstd C bindings for streaming decompression with strict output
    # byte bounds (protecting against zstd zip bombs).
    @[Link("zstd", pkg_config: "libzstd")]
    lib LibZstd
      struct InBuffer
        src : Void*
        size : LibC::SizeT
        pos : LibC::SizeT
      end

      struct OutBuffer
        dst : Void*
        size : LibC::SizeT
        pos : LibC::SizeT
      end

      fun create_dstream = ZSTD_createDStream : Void*
      fun free_dstream = ZSTD_freeDStream(zds : Void*) : LibC::SizeT
      fun init_dstream = ZSTD_initDStream(zds : Void*) : LibC::SizeT
      fun decompress_stream = ZSTD_decompressStream(zds : Void*, output : Void*, input : Void*) : LibC::SizeT
      fun compress = ZSTD_compress(dst : Void*, dst_capacity : LibC::SizeT, src : Void*, src_size : LibC::SizeT, level : LibC::Int) : LibC::SizeT
      fun compress_bound = ZSTD_compressBound(src_size : LibC::SizeT) : LibC::SizeT
      fun is_error = ZSTD_isError(code : LibC::SizeT) : LibC::UInt
      fun get_error_name = ZSTD_getErrorName(code : LibC::SizeT) : LibC::Char*
    end

    # Bounded-memory compression & decompression codecs for OTLP (`gzip`, `zstd`)
    # and Prometheus Remote-Write (raw block `snappy`).
    module Compression
      extend self

      DEFAULT_MAX_DECOMPRESSED_BYTES = 64_i64 * 1024_i64 * 1024_i64

      # Reads at most `max_bytes` from `io`. Raises `PayloadTooLargeError` if
      # the stream contains more than `max_bytes`.
      def read_bounded(io : IO, max_bytes : Int64) : Bytes
        out = IO::Memory.new
        buf = uninitialized UInt8[16_384]
        total = 0_i64
        loop do
          n = io.read(buf.to_slice)
          break if n == 0
          total += n.to_i64
          if max_bytes > 0 && total > max_bytes
            raise PayloadTooLargeError.new("Request body exceeds maximum size of #{max_bytes} bytes", max_bytes)
          end
          out.write(buf.to_slice[0, n])
        end
        out.to_slice
      end

      # Compresses `bytes` using gzip (helper for tests and clients).
      def compress_gzip(bytes : Bytes) : Bytes
        io = IO::Memory.new
        Compress::Gzip::Writer.open(io) do |gz|
          gz.write(bytes)
        end
        io.to_slice
      end

      # Decompresses gzip `bytes`, aborting immediately if output exceeds `max_bytes`.
      def decompress_gzip(bytes : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if bytes.empty?
        out = IO::Memory.new
        buf = uninitialized UInt8[16_384]
        total = 0_i64
        begin
          Compress::Gzip::Reader.open(IO::Memory.new(bytes, writable: false)) do |gz|
            loop do
              n = gz.read(buf.to_slice)
              break if n == 0
              total += n.to_i64
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new("Decompressed gzip payload exceeds maximum of #{max_bytes} bytes", max_bytes)
              end
              out.write(buf.to_slice[0, n])
            end
          end
        rescue ex : PayloadTooLargeError
          raise ex
        rescue ex : Exception
          raise Querious::Error.new("Invalid gzip payload: #{ex.message}")
        end
        out.to_slice
      end

      # Compresses `bytes` using Zstandard (`libzstd`).
      def compress_zstd(bytes : Bytes, level : Int32 = 3) : Bytes
        bound = LibZstd.compress_bound(bytes.size.to_u64)
        dst = Bytes.new(bound.to_i32)
        written = LibZstd.compress(
          dst.to_unsafe.as(Void*),
          bound,
          bytes.to_unsafe.as(Void*),
          bytes.size.to_u64,
          level,
        )
        if LibZstd.is_error(written) != 0
          msg = String.new(LibZstd.get_error_name(written))
          raise Querious::Error.new("Zstd compression failed: #{msg}")
        end
        dst[0, written.to_i32]
      end

      # Decompresses Zstandard `bytes` via streaming `ZSTD_decompressStream`,
      # enforcing `max_bytes` on every output chunk to defeat zip bombs.
      def decompress_zstd(bytes : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if bytes.empty?

        dstream = LibZstd.create_dstream
        raise Querious::Error.new("Failed to allocate Zstd DStream") if dstream.null?

        begin
          init_res = LibZstd.init_dstream(dstream)
          if LibZstd.is_error(init_res) != 0
            raise Querious::Error.new("Zstd init failed: #{String.new(LibZstd.get_error_name(init_res))}")
          end

          in_buf = LibZstd::InBuffer.new(
            src: bytes.to_unsafe.as(Void*),
            size: bytes.size.to_u64,
            pos: 0_u64,
          )
          chunk = uninitialized UInt8[16_384]
          out = IO::Memory.new
          total = 0_i64
          last_ret = 1_u64

          while in_buf.pos < in_buf.size
            out_buf = LibZstd::OutBuffer.new(
              dst: chunk.to_unsafe.as(Void*),
              size: chunk.size.to_u64,
              pos: 0_u64,
            )
            ret = LibZstd.decompress_stream(dstream, pointerof(out_buf).as(Void*), pointerof(in_buf).as(Void*))
            if LibZstd.is_error(ret) != 0
              raise Querious::Error.new("Invalid zstd payload: #{String.new(LibZstd.get_error_name(ret))}")
            end
            last_ret = ret
            if out_buf.pos > 0
              produced = out_buf.pos.to_i64
              total += produced
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new("Decompressed zstd payload exceeds maximum of #{max_bytes} bytes", max_bytes)
              end
              out.write(chunk.to_slice[0, out_buf.pos.to_i32])
            end
          end

          # Drain any buffered output if frame did not finish on last input byte
          while last_ret != 0
            out_buf = LibZstd::OutBuffer.new(
              dst: chunk.to_unsafe.as(Void*),
              size: chunk.size.to_u64,
              pos: 0_u64,
            )
            ret = LibZstd.decompress_stream(dstream, pointerof(out_buf).as(Void*), pointerof(in_buf).as(Void*))
            if LibZstd.is_error(ret) != 0
              raise Querious::Error.new("Invalid zstd payload: #{String.new(LibZstd.get_error_name(ret))}")
            end
            if out_buf.pos > 0
              produced = out_buf.pos.to_i64
              total += produced
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new("Decompressed zstd payload exceeds maximum of #{max_bytes} bytes", max_bytes)
              end
              out.write(chunk.to_slice[0, out_buf.pos.to_i32])
            elsif ret == last_ret
              raise Querious::Error.new("Truncated zstd frame")
            end
            last_ret = ret
          end

          out.to_slice
        ensure
          LibZstd.free_dstream(dstream)
        end
      end

      # Pure-Crystal raw Snappy block compressor (used by Prometheus Remote-Write).
      # Emits valid Snappy varint uncompressed length + literal/copy tags.
      def compress_snappy(input : Bytes) : Bytes
        io = IO::Memory.new(input.size + 16)
        # Write uncompressed length as little-endian base-128 varint
        n = input.size.to_u64
        loop do
          b = (n & 0x7F_u64).to_u8
          n >>= 7
          if n > 0
            io.write_byte(b | 0x80_u8)
          else
            io.write_byte(b)
            break
          end
        end

        return io.to_slice if input.empty?

        # Hash-table LZ77 Snappy encoder (4-byte match hashing, 4096-entry table)
        table = Slice(Int32).new(4096, -1)
        pos = 0
        next_emit = 0
        len = input.size

        while pos + 4 <= len
          h = snappy_hash4(input, pos)
          candidate = table[h]
          table[h] = pos

          if candidate >= 0 && (pos - candidate) <= 65_535 &&
             input[candidate] == input[pos] &&
             input[candidate + 1] == input[pos + 1] &&
             input[candidate + 2] == input[pos + 2] &&
             input[candidate + 3] == input[pos + 3]
            if pos > next_emit
              write_snappy_literal(io, input[next_emit, pos - next_emit])
            end

            offset = pos - candidate
            match_len = 4
            while pos + match_len < len && match_len < 64 && input[candidate + match_len] == input[pos + match_len]
              match_len += 1
            end

            write_snappy_copy(io, offset, match_len)
            pos += match_len
            next_emit = pos
          else
            pos += 1
          end
        end

        if next_emit < len
          write_snappy_literal(io, input[next_emit, len - next_emit])
        end

        io.to_slice
      end

      # Pure-Crystal raw Snappy block decompressor compliant with Google Snappy
      # block format (used by Prometheus Remote-Write `/api/v1/write`). Enforces
      # `max_bytes` before allocating the output buffer to prevent zip bombs.
      def decompress_snappy(input : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if input.empty?

        pos = 0
        len = input.size

        # 1. Read uncompressed length varint
        uncompressed_len = 0_u64
        shift = 0
        loop do
          raise Querious::Error.new("Truncated Snappy length varint") if pos >= len
          b = input[pos]
          pos += 1
          uncompressed_len |= (b.to_u64 & 0x7F_u64) << shift
          break if (b & 0x80_u8) == 0_u8
          shift += 7
          raise Querious::Error.new("Snappy length varint overflow") if shift > 35
        end

        if max_bytes > 0 && uncompressed_len > max_bytes.to_u64
          raise PayloadTooLargeError.new(
            "Decompressed Snappy payload (#{uncompressed_len} bytes) exceeds maximum of #{max_bytes} bytes",
            max_bytes,
          )
        end

        target = uncompressed_len.to_i32
        return Bytes.empty if target == 0

        dst = Bytes.new(target)
        out_pos = 0

        while pos < len
          tag = input[pos]
          pos += 1
          tag_type = tag & 0x03_u8

          case tag_type
          when 0_u8 # Literal
            lit_len_code = (tag >> 2).to_i32
            lit_len = case lit_len_code
                      when 0..59
                        lit_len_code + 1
                      when 60
                        raise Querious::Error.new("Truncated Snappy literal length") if pos + 1 > len
                        v = input[pos].to_i32 + 1
                        pos += 1
                        v
                      when 61
                        raise Querious::Error.new("Truncated Snappy literal length") if pos + 2 > len
                        v = (input[pos].to_i32 | (input[pos + 1].to_i32 << 8)) + 1
                        pos += 2
                        v
                      when 62
                        raise Querious::Error.new("Truncated Snappy literal length") if pos + 3 > len
                        v = (input[pos].to_i32 | (input[pos + 1].to_i32 << 8) | (input[pos + 2].to_i32 << 16)) + 1
                        pos += 3
                        v
                      else # 63
                        raise Querious::Error.new("Truncated Snappy literal length") if pos + 4 > len
                        v = (input[pos].to_u32 | (input[pos + 1].to_u32 << 8) | (input[pos + 2].to_u32 << 16) | (input[pos + 3].to_u32 << 24)).to_i64 + 1_i64
                        pos += 4
                        raise Querious::Error.new("Snappy literal length overflow") if v > target
                        v.to_i32
                      end

            if pos + lit_len > len || out_pos + lit_len > target
              raise Querious::Error.new("Snappy literal out of bounds")
            end
            dst[out_pos, lit_len].copy_from(input[pos, lit_len])
            pos += lit_len
            out_pos += lit_len
          when 1_u8 # Copy with 1-byte offset
            raise Querious::Error.new("Truncated Snappy copy-1") if pos >= len
            copy_len = ((tag >> 2) & 0x07_u8).to_i32 + 4
            offset = (((tag.to_i32 & 0xE0) << 3) | input[pos].to_i32)
            pos += 1
            out_pos = apply_snappy_copy(dst, out_pos, offset, copy_len, target)
          when 2_u8 # Copy with 2-byte offset
            raise Querious::Error.new("Truncated Snappy copy-2") if pos + 2 > len
            copy_len = (tag >> 2).to_i32 + 1
            offset = input[pos].to_i32 | (input[pos + 1].to_i32 << 8)
            pos += 2
            out_pos = apply_snappy_copy(dst, out_pos, offset, copy_len, target)
          else # 3_u8: Copy with 4-byte offset
            raise Querious::Error.new("Truncated Snappy copy-4") if pos + 4 > len
            copy_len = (tag >> 2).to_i32 + 1
            offset_u = input[pos].to_u32 | (input[pos + 1].to_u32 << 8) | (input[pos + 2].to_u32 << 16) | (input[pos + 3].to_u32 << 24)
            pos += 4
            raise Querious::Error.new("Snappy copy-4 offset out of bounds") if offset_u == 0 || offset_u > out_pos.to_u32
            out_pos = apply_snappy_copy(dst, out_pos, offset_u.to_i32, copy_len, target)
          end
        end

        if out_pos != target
          raise Querious::Error.new("Snappy decompressed length mismatch: expected #{target}, got #{out_pos}")
        end

        dst
      end

      @[AlwaysInline]
      private def apply_snappy_copy(dst : Bytes, out_pos : Int32, offset : Int32, copy_len : Int32, target : Int32) : Int32
        if offset <= 0 || offset > out_pos || out_pos + copy_len > target
          raise Querious::Error.new("Invalid Snappy copy offset=#{offset} len=#{copy_len} out_pos=#{out_pos}")
        end
        src = out_pos - offset
        i = 0
        while i < copy_len
          dst[out_pos + i] = dst[src + i]
          i += 1
        end
        out_pos + copy_len
      end

      @[AlwaysInline]
      private def snappy_hash4(buf : Bytes, pos : Int32) : Int32
        v = buf[pos].to_u32 | (buf[pos + 1].to_u32 << 8) | (buf[pos + 2].to_u32 << 16) | (buf[pos + 3].to_u32 << 24)
        ((v &* 0x1e35a7bd_u32) >> 20).to_i32 & 0xFFF
      end

      private def write_snappy_literal(io : IO::Memory, lit : Bytes) : Nil
        n = lit.size
        return if n == 0
        if n <= 60
          io.write_byte(((n - 1) << 2).to_u8)
        elsif n <= 256
          io.write_byte((60 << 2).to_u8)
          io.write_byte((n - 1).to_u8)
        elsif n <= 65_536
          io.write_byte((61 << 2).to_u8)
          v = n - 1
          io.write_byte((v & 0xFF).to_u8)
          io.write_byte(((v >> 8) & 0xFF).to_u8)
        else
          io.write_byte((62 << 2).to_u8)
          v = n - 1
          io.write_byte((v & 0xFF).to_u8)
          io.write_byte(((v >> 8) & 0xFF).to_u8)
          io.write_byte(((v >> 16) & 0xFF).to_u8)
        end
        io.write(lit)
      end

      private def write_snappy_copy(io : IO::Memory, offset : Int32, length : Int32) : Nil
        if length >= 4 && length <= 11 && offset < 2048
          tag = (1_u8 | (((length - 4) << 2).to_u8) | (((offset >> 8) << 5).to_u8))
          io.write_byte(tag)
          io.write_byte((offset & 0xFF).to_u8)
        else
          tag = (2_u8 | (((length - 1) << 2).to_u8))
          io.write_byte(tag)
          io.write_byte((offset & 0xFF).to_u8)
          io.write_byte(((offset >> 8) & 0xFF).to_u8)
        end
      end
    end
  end
end
