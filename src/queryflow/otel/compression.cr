require "compress/gzip"
require "sync"
require "queryflow-engine"

module QueryFlow
  module Otel
    # Raised when an HTTP request body or decompressed payload exceeds configured
    # safety limits (anti-zip-bomb protection -> HTTP 413 Payload Too Large).
    class PayloadTooLargeError < QueryFlow::Error
      # Configured maximum byte limit that was exceeded.
      getter limit_bytes : Int64

      # Creates a new `PayloadTooLargeError` with diagnostic `message` and `limit_bytes`.
      def initialize(message : String, @limit_bytes : Int64)
        super(message)
      end
    end

    # :nodoc:
    @[Link("zstd", pkg_config: "libzstd")]
    lib LibZstd
      # Input buffer descriptor (`ZSTD_inBuffer`) passed to streaming zstd decompression.
      struct InBuffer
        src : Void*
        size : LibC::SizeT
        pos : LibC::SizeT
      end

      # Output buffer descriptor (`ZSTD_outBuffer`) passed to streaming zstd decompression.
      struct OutBuffer
        dst : Void*
        size : LibC::SizeT
        pos : LibC::SizeT
      end

      fun create_dstream = ZSTD_createDStream : Void*
      fun free_dstream = ZSTD_freeDStream(zds : Void*) : LibC::SizeT
      fun init_dstream = ZSTD_initDStream(zds : Void*) : LibC::SizeT
      fun get_frame_content_size = ZSTD_getFrameContentSize(src : Void*, src_size : LibC::SizeT) : UInt64
      fun compress = ZSTD_compress(dst : Void*, dst_capacity : LibC::SizeT, src : Void*, src_size : LibC::SizeT, level : LibC::Int) : LibC::SizeT
      fun compress_bound = ZSTD_compressBound(src_size : LibC::SizeT) : LibC::SizeT
      fun is_error = ZSTD_isError(code : LibC::SizeT) : LibC::UInt
      fun get_error_name = ZSTD_getErrorName(code : LibC::SizeT) : LibC::Char*
    end

    # :nodoc:
    @[Link("z")]
    lib LibZReset
      fun inflate_reset = inflateReset(stream : LibZ::ZStream*) : LibZ::Error
    end

    # Off-GC `LibC.malloc`-backed growable byte buffer (`IO`) for zero-GC-churn
    # compression, decompression, and bounded request reading.
    #
    # Memory is invisible to Boehm GC (no mark-phase scanning, no heap pressure).
    # Callers MUST NOT retain slices returned by `#to_slice` after returning the
    # buffer to `ScratchBufferPool` or calling `#free`.
    class NativeByteBuffer < IO
      # Default initial off-GC allocation size in bytes (16 KiB).
      DEFAULT_INITIAL_CAPACITY = 16_384

      @ptr : Pointer(UInt8)
      @cap : Int32
      @len : Int32
      @freed : Bool = false

      # Current number of valid bytes written to the buffer.
      getter size : Int32
      # Allocated off-GC capacity of the buffer in bytes.
      getter capacity : Int32

      # Allocates a new off-GC `NativeByteBuffer` with at least `initial_capacity` bytes (minimum 64).
      def initialize(initial_capacity : Int32 = DEFAULT_INITIAL_CAPACITY)
        cap = Math.max(initial_capacity, 64)
        raw = LibC.malloc(LibC::SizeT.new(cap))
        raise QueryFlow::Error.new("Failed to allocate #{cap}-byte native scratch buffer") if raw.null?
        @ptr = raw.as(Pointer(UInt8))
        @cap = cap
        @len = 0
        @size = 0
        @capacity = cap
      end

      # Frees the underlying native allocation when garbage-collected.
      def finalize
        free
      end

      # Releases the underlying `LibC.malloc` memory immediately. Safe to call multiple times.
      def free : Nil
        return if @freed
        @freed = true
        unless @ptr.null?
          LibC.free(@ptr.as(Void*))
          @ptr = Pointer(UInt8).null
        end
        @cap = 0
        @len = 0
        @size = 0
        @capacity = 0
      end

      # Returns `true` if no bytes are currently stored in the buffer.
      @[AlwaysInline]
      def empty? : Bool
        @len == 0
      end

      # Resets the write length to zero without releasing the allocated off-GC memory.
      @[AlwaysInline]
      def clear : Nil
        @len = 0
        @size = 0
      end

      # Returns a zero-copy `Bytes` view of the currently written contents.
      # Callers must not retain this slice past `#clear`, `#free`, or buffer checkin.
      @[AlwaysInline]
      def to_slice : Bytes
        @len == 0 ? Bytes.empty : Bytes.new(@ptr, @len)
      end

      # Copies the current buffer contents into a single exact-sized GC `Bytes`.
      def to_gc_bytes : Bytes
        return Bytes.empty if @len == 0
        result = Bytes.new(@len)
        Intrinsics.memcpy(result.to_unsafe.as(Void*), @ptr.as(Void*), @len.to_u64, false)
        result
      end

      # Grows the underlying native buffer via `LibC.realloc` to hold at least `needed` bytes.
      def ensure_capacity(needed : Int32) : Nil
        return if needed <= @cap
        raise QueryFlow::Error.new("NativeByteBuffer capacity overflow") if needed < 0
        new_cap = @cap.to_i64
        new_cap = 64_i64 if new_cap < 64_i64
        while new_cap < needed.to_i64
          new_cap <<= 1
        end
        if new_cap > Int32::MAX.to_i64
          new_cap = needed.to_i64
        end
        raw = LibC.realloc(@ptr.as(Void*), LibC::SizeT.new(new_cap))
        raise QueryFlow::Error.new("Failed to grow native scratch buffer to #{new_cap} bytes") if raw.null?
        @ptr = raw.as(Pointer(UInt8))
        @cap = new_cap.to_i32
        @capacity = @cap
      end

      # Ensures at least `min_bytes` of contiguous writable tail space and returns
      # a slice of the available tail (`>= min_bytes`). Pair with `#advance`.
      @[AlwaysInline]
      def writable_slice(min_bytes : Int32) : Bytes
        needed = @len.to_i64 + min_bytes.to_i64
        raise QueryFlow::Error.new("NativeByteBuffer size overflow") if needed > Int32::MAX.to_i64
        ensure_capacity(needed.to_i32)
        Bytes.new(@ptr + @len, @cap - @len)
      end

      # Advances the buffer's written length by `n` bytes after writing into `#writable_slice`.
      @[AlwaysInline]
      def advance(n : Int32) : Nil
        @len += n
        @size = @len
      end

      # Appends all bytes from `slice` to the buffer, growing capacity if required.
      def write(slice : Bytes) : Nil
        n = slice.size
        return if n == 0
        needed = @len.to_i64 + n.to_i64
        raise QueryFlow::Error.new("NativeByteBuffer size overflow") if needed > Int32::MAX.to_i64
        ensure_capacity(needed.to_i32)
        Intrinsics.memcpy((@ptr + @len).as(Void*), slice.to_unsafe.as(Void*), n.to_u64, false)
        @len += n
        @size = @len
      end

      # Appends a single `byte` to the buffer.
      @[AlwaysInline]
      def write_byte(byte : UInt8) : Nil
        ensure_capacity(@len + 1) if @len >= @cap
        @ptr[@len] = byte
        @len += 1
        @size = @len
      end

      # Returns the current write position in bytes (equivalent to `#size.to_i64`).
      @[AlwaysInline]
      def pos : Int64
        @len.to_i64
      end

      # Implements `IO#read`; always returns `0` because `NativeByteBuffer` is write-only.
      def read(slice : Bytes) : Int32
        0
      end
    end

    # Thread-safe and fiber-safe pool of off-GC `NativeByteBuffer` instances.
    # Oversized buffers (`> max_retained_bytes`) are freed immediately on checkin
    # rather than pinned in the pool.
    #
    # ```
    # pool = QueryFlow::Otel::ScratchBufferPool.new
    # bytes = pool.with_buffer do |buf|
    #   buf.write("hello".to_slice)
    #   buf.to_gc_bytes
    # end
    # pool.clear
    # ```
    class ScratchBufferPool
      # Default maximum number of idle buffers retained in the pool.
      DEFAULT_MAX_POOLED = 16
      # Default maximum capacity (4 MiB) of a buffer retained on checkin; larger buffers are freed.
      DEFAULT_MAX_RETAINED_BYTES = 4 * 1024 * 1024 # 4 MiB
      # Default initial allocation capacity (16 KiB) for newly created buffers.
      DEFAULT_INITIAL_CAPACITY = 16_384

      # Maximum number of buffers retained in the pool.
      getter max_pooled : Int32
      # Maximum capacity in bytes for a buffer to be kept on `#checkin`.
      getter max_retained_bytes : Int32

      @mutex = Sync::Mutex.new
      @pool : Array(NativeByteBuffer)

      # Creates a new `ScratchBufferPool` retaining up to `max_pooled` buffers
      # whose capacity does not exceed `max_retained_bytes`.
      def initialize(
        @max_pooled : Int32 = DEFAULT_MAX_POOLED,
        @max_retained_bytes : Int32 = DEFAULT_MAX_RETAINED_BYTES,
      )
        @pool = Array(NativeByteBuffer).new(@max_pooled)
      end

      # Checks out a cleared `NativeByteBuffer` with at least `min_capacity` bytes.
      def checkout(min_capacity : Int32 = DEFAULT_INITIAL_CAPACITY) : NativeByteBuffer
        # Avoid popping and growing a warm pooled buffer for one-off oversized requests
        if min_capacity > @max_retained_bytes
          return NativeByteBuffer.new(min_capacity)
        end
        buf = @mutex.synchronize { @pool.pop? }
        if buf
          buf.clear
          buf.ensure_capacity(min_capacity) if min_capacity > buf.capacity
          buf
        else
          NativeByteBuffer.new(Math.max(min_capacity, DEFAULT_INITIAL_CAPACITY))
        end
      end

      # Returns `buf` to the pool (clearing it) or frees it if oversized or the pool is full.
      def checkin(buf : NativeByteBuffer) : Nil
        if buf.capacity > @max_retained_bytes
          buf.free
          return
        end
        buf.clear
        discard = false
        @mutex.synchronize do
          if @pool.size < @max_pooled
            @pool << buf
          else
            discard = true
          end
        end
        buf.free if discard
      end

      # Checks out a `NativeByteBuffer`, yields it to the block, and guarantees
      # `#checkin` in `ensure`.
      def with_buffer(min_capacity : Int32 = DEFAULT_INITIAL_CAPACITY, & : NativeByteBuffer -> T) : T forall T
        buf = checkout(min_capacity)
        begin
          yield buf
        ensure
          checkin(buf)
        end
      end

      # Returns the number of idle buffers currently held in the pool.
      def pooled_count : Int32
        @mutex.synchronize { @pool.size }
      end

      # Drains and frees every idle buffer currently retained in the pool.
      def clear : Nil
        drained = @mutex.synchronize do
          list = @pool.dup
          @pool.clear
          list
        end
        drained.each(&.free)
      end
    end

    # Bounded-memory compression & decompression codecs for OTLP (`gzip`, `zstd`)
    # and Prometheus Remote-Write (raw block `snappy`).
    #
    # ```
    # raw = "hello telemetry".to_slice
    # gz = QueryFlow::Otel::Compression.compress_gzip(raw)
    # restored = QueryFlow::Otel::Compression.decompress(gz, "gzip")
    # ```
    module Compression
      extend self

      # Default anti-zip-bomb decompressed payload cap (64 MiB).
      DEFAULT_MAX_DECOMPRESSED_BYTES = 64_i64 * 1024_i64 * 1024_i64
      # :nodoc:
      ZSTD_CONTENTSIZE_UNKNOWN = UInt64::MAX
      # :nodoc:
      ZSTD_CONTENTSIZE_ERROR = UInt64::MAX - 1_u64
      # Maximum number of pooled native zlib/zstd codec contexts kept per codec type.
      MAX_POOLED_CODECS = 16

      @@buffer_pool = ScratchBufferPool.new
      @@zstd_dstream_mutex = Sync::Mutex.new
      @@zstd_dstreams = Array(Void*).new(MAX_POOLED_CODECS)
      @@zlib_inflate_mutex = Sync::Mutex.new
      @@zlib_inflates = Array(Pointer(LibZ::ZStream)).new(MAX_POOLED_CODECS)
      @@zlib_deflate_mutex = Sync::Mutex.new
      @@zlib_deflates = Array(Pointer(LibZ::ZStream)).new(MAX_POOLED_CODECS)

      # Exposes the shared off-GC scratch buffer pool for inspection and direct reuse.
      def buffer_pool : ScratchBufferPool
        @@buffer_pool
      end

      # Reads at most `max_bytes` from `io` into a pooled off-GC buffer, yields a
      # temporary `Bytes` slice valid for the duration of the block, and returns
      # the buffer to the pool in `ensure`. Zero GC buffer allocations.
      def with_read_bounded(io : IO, max_bytes : Int64, & : Bytes -> T) : T forall T
        @@buffer_pool.with_buffer do |buf|
          total = 0_i64
          loop do
            dst = buf.writable_slice(16_384)
            read_cap = dst.size
            if max_bytes > 0
              rem = max_bytes - total + 1_i64
              if rem < read_cap.to_i64
                read_cap = Math.max(1, rem.to_i32)
              end
            end
            n = io.read(dst[0, read_cap])
            break if n == 0
            total += n.to_i64
            if max_bytes > 0 && total > max_bytes
              raise PayloadTooLargeError.new("Request body exceeds maximum size of #{max_bytes} bytes", max_bytes)
            end
            buf.advance(n)
          end
          yield buf.to_slice
        end
      end

      # Reads at most `max_bytes` from `io`. Raises `PayloadTooLargeError` if
      # the stream contains more than `max_bytes`.
      def read_bounded(io : IO, max_bytes : Int64) : Bytes
        with_read_bounded(io, max_bytes) do |slice|
          copy_to_gc_bytes(slice)
        end
      end

      # Decompresses `bytes` according to `encoding` (`nil`, `""`, `"identity"`,
      # `"gzip"` / `"x-gzip"`, `"zstd"` / `"zstandard"`, `"snappy"`) into a pooled
      # off-GC buffer, yields the temporary `Bytes` view to the block, and returns
      # the buffer in `ensure`.
      #
      # The yielded `Bytes` slice MUST NOT be retained beyond the block!
      def with_decompressed(
        bytes : Bytes,
        encoding : String?,
        max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        & : Bytes -> T
      ) : T forall T
        if encoding.nil? || encoding.empty? || encoding == "identity"
          return yield bytes
        end

        case encoding
        when "gzip", "x-gzip"
          return with_decompressed_gzip(bytes, max_bytes) { |s| yield s }
        when "zstd", "zstandard"
          return with_decompressed_zstd(bytes, max_bytes) { |s| yield s }
        when "snappy"
          return with_decompressed_snappy(bytes, max_bytes) { |s| yield s }
        end

        enc = encoding.strip.downcase
        return yield bytes if enc.empty? || enc == "identity"

        case enc
        when "gzip", "x-gzip"
          with_decompressed_gzip(bytes, max_bytes) { |s| yield s }
        when "zstd", "zstandard"
          with_decompressed_zstd(bytes, max_bytes) { |s| yield s }
        when "snappy"
          with_decompressed_snappy(bytes, max_bytes) { |s| yield s }
        else
          raise QueryFlow::Error.new("Unsupported Content-Encoding: #{enc}")
        end
      end

      # Backwards-compatible allocating `decompress` helper returning an owned GC `Bytes`.
      def decompress(
        bytes : Bytes,
        encoding : String?,
        max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
      ) : Bytes
        if encoding.nil? || encoding.empty? || encoding == "identity"
          return bytes
        end
        with_decompressed(bytes, encoding, max_bytes) do |slice|
          slice.same?(bytes) ? bytes : copy_to_gc_bytes(slice)
        end
      end

      # Compresses `bytes` using gzip into a pooled off-GC buffer and yields the
      # compressed `Bytes` view (valid only for the block duration).
      def with_compressed_gzip(bytes : Bytes, & : Bytes -> T) : T forall T
        @@buffer_pool.with_buffer(Math.max(1024, bytes.size // 2 + 64)) do |buf|
          compress_gzip_into(bytes, buf)
          yield buf.to_slice
        end
      end

      # Compresses `bytes` using gzip (helper for tests and clients).
      def compress_gzip(bytes : Bytes) : Bytes
        with_compressed_gzip(bytes) { |s| copy_to_gc_bytes(s) }
      end

      # Decompresses gzip `bytes` into a pooled off-GC buffer and yields the
      # decompressed `Bytes` view (valid only for the block duration).
      def with_decompressed_gzip(
        bytes : Bytes,
        max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        & : Bytes -> T
      ) : T forall T
        return yield Bytes.empty if bytes.empty?
        est = Math.min(Math.max(16_384_i64, bytes.size.to_i64 * 4_i64), max_bytes > 0 ? max_bytes : 4_194_304_i64)
        est = Math.min(est, 4_194_304_i64)
        @@buffer_pool.with_buffer(est.to_i32) do |buf|
          decompress_gzip_into(bytes, buf, max_bytes)
          yield buf.to_slice
        end
      end

      # Decompresses gzip `bytes`, aborting immediately if output exceeds `max_bytes`.
      def decompress_gzip(bytes : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if bytes.empty?
        with_decompressed_gzip(bytes, max_bytes) { |s| copy_to_gc_bytes(s) }
      end

      # Compresses `bytes` using Zstandard into a pooled off-GC buffer and yields
      # the compressed `Bytes` view (valid only for the block duration).
      def with_compressed_zstd(bytes : Bytes, level : Int32 = 3, & : Bytes -> T) : T forall T
        bound = LibZstd.compress_bound(bytes.size.to_u64)
        @@buffer_pool.with_buffer(bound.to_i32) do |buf|
          dst = buf.writable_slice(bound.to_i32)
          written = LibZstd.compress(
            dst.to_unsafe.as(Void*),
            bound,
            bytes.to_unsafe.as(Void*),
            bytes.size.to_u64,
            level,
          )
          if LibZstd.is_error(written) != 0
            msg = String.new(LibZstd.get_error_name(written))
            raise QueryFlow::Error.new("Zstd compression failed: #{msg}")
          end
          buf.advance(written.to_i32)
          yield buf.to_slice
        end
      end

      # Compresses `bytes` using Zstandard (`libzstd`).
      def compress_zstd(bytes : Bytes, level : Int32 = 3) : Bytes
        with_compressed_zstd(bytes, level) { |s| copy_to_gc_bytes(s) }
      end

      # Decompresses Zstandard `bytes` via streaming `ZSTD_decompressStream` into a
      # pooled off-GC buffer, enforcing `max_bytes` on every output chunk to defeat
      # zip bombs, and yields the temporary `Bytes` view.
      def with_decompressed_zstd(
        bytes : Bytes,
        max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        & : Bytes -> T
      ) : T forall T
        return yield Bytes.empty if bytes.empty?

        declared = LibZstd.get_frame_content_size(bytes.to_unsafe.as(Void*), bytes.size.to_u64)
        if declared == ZSTD_CONTENTSIZE_ERROR
          raise QueryFlow::Error.new("Invalid zstd payload: malformed frame header")
        elsif declared != ZSTD_CONTENTSIZE_UNKNOWN
          if max_bytes > 0 && declared > max_bytes.to_u64
            raise PayloadTooLargeError.new(
              "Decompressed zstd payload exceeds maximum of #{max_bytes} bytes",
              max_bytes,
            )
          end
        end

        init_cap = if declared != ZSTD_CONTENTSIZE_UNKNOWN && declared <= 4_194_304_u64
                     Math.max(declared.to_i32, 64)
                   else
                     Math.min(Math.max(16_384, bytes.size * 4), 4_194_304)
                   end

        @@buffer_pool.with_buffer(init_cap) do |buf|
          decompress_zstd_into(bytes, buf, max_bytes)
          yield buf.to_slice
        end
      end

      # Decompresses Zstandard `bytes` via streaming `ZSTD_decompressStream`,
      # enforcing `max_bytes` on every output chunk to defeat zip bombs.
      def decompress_zstd(bytes : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if bytes.empty?
        with_decompressed_zstd(bytes, max_bytes) { |s| copy_to_gc_bytes(s) }
      end

      # Pure-Crystal raw Snappy block compressor (used by Prometheus Remote-Write).
      # Emits valid Snappy varint uncompressed length + literal/copy tags.
      def compress_snappy(input : Bytes) : Bytes
        @@buffer_pool.with_buffer(input.size + 16) do |buf|
          compress_snappy_into(input, buf)
          buf.to_gc_bytes
        end
      end

      # Decompresses raw Snappy block into a pooled off-GC buffer and yields the
      # temporary `Bytes` view (valid only for the block duration).
      def with_decompressed_snappy(
        input : Bytes,
        max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        & : Bytes -> T
      ) : T forall T
        return yield Bytes.empty if input.empty?

        pos, target = parse_snappy_header(input, max_bytes)
        return yield Bytes.empty if target == 0

        @@buffer_pool.with_buffer(target) do |buf|
          dst = buf.writable_slice(target)[0, target]
          decompress_snappy_body(input, pos, dst, target)
          buf.advance(target)
          yield buf.to_slice
        end
      end

      # Pure-Crystal raw Snappy block decompressor compliant with Google Snappy
      # block format (used by Prometheus Remote-Write `/api/v1/write`). Enforces
      # `max_bytes` before allocating the output buffer to prevent zip bombs.
      def decompress_snappy(input : Bytes, max_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES) : Bytes
        return Bytes.empty if input.empty?

        pos, target = parse_snappy_header(input, max_bytes)
        return Bytes.empty if target == 0

        dst = Bytes.new(target)
        decompress_snappy_body(input, pos, dst, target)
        dst
      end

      # ------------------------------------------------------------------
      # Internal pooled zlib / zstd / snappy codec engines
      # ------------------------------------------------------------------

      # Copies `slice` into a newly allocated, exact-sized GC-managed `Bytes` buffer.
      @[AlwaysInline]
      private def copy_to_gc_bytes(slice : Bytes) : Bytes
        return Bytes.empty if slice.empty?
        result = Bytes.new(slice.size)
        Intrinsics.memcpy(result.to_unsafe.as(Void*), slice.to_unsafe.as(Void*), slice.size.to_u64, false)
        result
      end

      # Checks out and resets a pooled native `LibZ::ZStream` configured for gzip inflate,
      # or allocates and initializes a new one if the pool is empty.
      private def checkout_zlib_inflate : Pointer(LibZ::ZStream)
        ptr = @@zlib_inflate_mutex.synchronize { @@zlib_inflates.pop? }
        if ptr
          ret = LibZReset.inflate_reset(ptr)
          return ptr if ret.ok?
          LibZ.inflateEnd(ptr)
          LibC.free(ptr.as(Void*))
        end

        raw = LibC.malloc(LibC::SizeT.new(sizeof(LibZ::ZStream)))
        raise QueryFlow::Error.new("Failed to allocate zlib inflate stream") if raw.null?
        Intrinsics.memset(raw, 0_u8, sizeof(LibZ::ZStream).to_u64, false)
        stream = raw.as(Pointer(LibZ::ZStream))
        ret = LibZ.inflateInit2(stream, LibZ::MAX_BITS + 16, LibZ.zlibVersion, sizeof(LibZ::ZStream))
        unless ret.ok?
          LibC.free(stream.as(Void*))
          raise QueryFlow::Error.new("zlib inflateInit2 failed: #{ret}")
        end
        stream
      end

      # Returns `stream` to the inflate pool when `reusable` and under capacity,
      # otherwise finalizes and frees the native `LibZ::ZStream`.
      private def checkin_zlib_inflate(stream : Pointer(LibZ::ZStream), reusable : Bool) : Nil
        if reusable
          pooled = @@zlib_inflate_mutex.synchronize do
            if @@zlib_inflates.size < MAX_POOLED_CODECS
              @@zlib_inflates << stream
              true
            else
              false
            end
          end
          return if pooled
        end
        LibZ.inflateEnd(stream)
        LibC.free(stream.as(Void*))
      end

      # Checks out and resets a pooled native `LibZ::ZStream` configured for gzip deflate,
      # or allocates and initializes a new one if the pool is empty.
      private def checkout_zlib_deflate : Pointer(LibZ::ZStream)
        ptr = @@zlib_deflate_mutex.synchronize { @@zlib_deflates.pop? }
        if ptr
          ret = LibZ.deflateReset(ptr)
          return ptr if ret.ok?
          LibZ.deflateEnd(ptr)
          LibC.free(ptr.as(Void*))
        end

        raw = LibC.malloc(LibC::SizeT.new(sizeof(LibZ::ZStream)))
        raise QueryFlow::Error.new("Failed to allocate zlib deflate stream") if raw.null?
        Intrinsics.memset(raw, 0_u8, sizeof(LibZ::ZStream).to_u64, false)
        stream = raw.as(Pointer(LibZ::ZStream))
        ret = LibZ.deflateInit2(
          stream,
          -1, # Z_DEFAULT_COMPRESSION
          LibZ::Z_DEFLATED,
          LibZ::MAX_BITS + 16,
          LibZ::DEF_MEM_LEVEL,
          0, # Z_DEFAULT_STRATEGY
          LibZ.zlibVersion,
          sizeof(LibZ::ZStream),
        )
        unless ret.ok?
          LibC.free(stream.as(Void*))
          raise QueryFlow::Error.new("zlib deflateInit2 failed: #{ret}")
        end
        stream
      end

      # Returns `stream` to the deflate pool when `reusable` and under capacity,
      # otherwise finalizes and frees the native `LibZ::ZStream`.
      private def checkin_zlib_deflate(stream : Pointer(LibZ::ZStream), reusable : Bool) : Nil
        if reusable
          pooled = @@zlib_deflate_mutex.synchronize do
            if @@zlib_deflates.size < MAX_POOLED_CODECS
              @@zlib_deflates << stream
              true
            else
              false
            end
          end
          return if pooled
        end
        LibZ.deflateEnd(stream)
        LibC.free(stream.as(Void*))
      end

      # Streams gzip-compressed `bytes` into `buf` (supporting concatenated RFC 1952
      # members) while enforcing `max_bytes` against zip bombs.
      private def decompress_gzip_into(bytes : Bytes, buf : NativeByteBuffer, max_bytes : Int64) : Nil
        stream = checkout_zlib_inflate
        reusable = false
        begin
          stream.value.next_in = bytes.to_unsafe
          stream.value.avail_in = bytes.size.to_u32
          total = 0_i64

          loop do
            out_slice = buf.writable_slice(16_384)
            chunk_cap = out_slice.size
            if max_bytes > 0
              rem = max_bytes - total + 1_i64
              if rem < chunk_cap.to_i64
                chunk_cap = Math.max(1, rem.to_i32)
              end
            end

            stream.value.next_out = out_slice.to_unsafe
            stream.value.avail_out = chunk_cap.to_u32

            ret = LibZ.inflate(stream, LibZ::Flush::NO_FLUSH)
            produced = chunk_cap - stream.value.avail_out.to_i32
            if produced > 0
              total += produced.to_i64
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new(
                  "Decompressed gzip payload exceeds maximum of #{max_bytes} bytes",
                  max_bytes,
                )
              end
              buf.advance(produced)
            end

            case ret
            when LibZ::Error::STREAM_END
              if stream.value.avail_in > 0_u32
                # Support concatenated gzip members (RFC 1952)
                reset_ret = LibZReset.inflate_reset(stream)
                unless reset_ret.ok?
                  raise QueryFlow::Error.new("Invalid gzip payload: #{reset_ret}")
                end
              else
                reusable = true
                break
              end
            when LibZ::Error::OK
              if stream.value.avail_in == 0_u32 && produced == 0
                raise QueryFlow::Error.new("Invalid gzip payload: truncated gzip stream")
              end
            when LibZ::Error::BUF_ERROR
              if stream.value.avail_out == 0_u32
                # Output slice filled; loop to grow buffer
              else
                raise QueryFlow::Error.new("Invalid gzip payload: truncated gzip stream")
              end
            else
              msg = stream.value.msg.null? ? ret.to_s : String.new(stream.value.msg)
              raise QueryFlow::Error.new("Invalid gzip payload: #{msg}")
            end
          end
        ensure
          checkin_zlib_inflate(stream, reusable)
        end
      end

      # Compresses `bytes` into `buf` using a pooled native gzip deflate stream.
      private def compress_gzip_into(bytes : Bytes, buf : NativeByteBuffer) : Nil
        stream = checkout_zlib_deflate
        reusable = false
        begin
          stream.value.next_in = bytes.empty? ? Pointer(UInt8).null : bytes.to_unsafe
          stream.value.avail_in = bytes.size.to_u32

          loop do
            out_slice = buf.writable_slice(16_384)
            chunk_cap = out_slice.size
            stream.value.next_out = out_slice.to_unsafe
            stream.value.avail_out = chunk_cap.to_u32

            ret = LibZ.deflate(stream, LibZ::Flush::FINISH)
            produced = chunk_cap - stream.value.avail_out.to_i32
            buf.advance(produced) if produced > 0

            case ret
            when LibZ::Error::STREAM_END
              reusable = true
              break
            when LibZ::Error::OK, LibZ::Error::BUF_ERROR
              # Needs more output buffer space
            else
              raise QueryFlow::Error.new("Gzip compression failed: #{ret}")
            end
          end
        ensure
          checkin_zlib_deflate(stream, reusable)
        end
      end

      # Checks out and initializes a pooled `ZSTD_DStream` context, or creates one if empty.
      private def checkout_zstd_dstream : Void*
        dstream = @@zstd_dstream_mutex.synchronize { @@zstd_dstreams.pop? }
        unless dstream
          dstream = LibZstd.create_dstream
          raise QueryFlow::Error.new("Failed to allocate Zstd DStream") if dstream.null?
        end
        init_res = LibZstd.init_dstream(dstream)
        if LibZstd.is_error(init_res) != 0
          LibZstd.free_dstream(dstream)
          raise QueryFlow::Error.new("Zstd init failed: #{String.new(LibZstd.get_error_name(init_res))}")
        end
        dstream
      end

      # Returns `dstream` to the pool when `reusable` and under capacity, otherwise frees it.
      private def checkin_zstd_dstream(dstream : Void*, reusable : Bool) : Nil
        if reusable
          pooled = @@zstd_dstream_mutex.synchronize do
            if @@zstd_dstreams.size < MAX_POOLED_CODECS
              @@zstd_dstreams << dstream
              true
            else
              false
            end
          end
          return if pooled
        end
        LibZstd.free_dstream(dstream)
      end

      # Streams Zstandard-compressed `bytes` into `buf` via `ZSTD_decompressStream`,
      # enforcing `max_bytes` on every output chunk.
      private def decompress_zstd_into(bytes : Bytes, buf : NativeByteBuffer, max_bytes : Int64) : Nil
        dstream = checkout_zstd_dstream
        reusable = false
        begin
          in_buf = ::LibZstd::InBuffer.new(
            src: bytes.to_unsafe.as(Void*),
            size: bytes.size.to_u64,
            pos: 0_u64,
          )
          total = 0_i64
          last_ret = 1_u64

          while in_buf.pos < in_buf.size
            out_slice = buf.writable_slice(16_384)
            chunk_cap = out_slice.size
            if max_bytes > 0
              rem = max_bytes - total + 1_i64
              if rem < chunk_cap.to_i64
                chunk_cap = Math.max(1, rem.to_i32)
              end
            end

            out_buf = ::LibZstd::OutBuffer.new(
              dst: out_slice.to_unsafe.as(Void*),
              size: chunk_cap.to_u64,
              pos: 0_u64,
            )
            ret = ::LibZstd.decompress_stream(dstream, pointerof(out_buf), pointerof(in_buf))
            if LibZstd.is_error(ret) != 0
              raise QueryFlow::Error.new("Invalid zstd payload: #{String.new(LibZstd.get_error_name(ret))}")
            end
            last_ret = ret
            if out_buf.pos > 0
              produced = out_buf.pos.to_i64
              total += produced
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new(
                  "Decompressed zstd payload exceeds maximum of #{max_bytes} bytes",
                  max_bytes,
                )
              end
              buf.advance(produced.to_i32)
            end
          end

          # Drain any buffered output if frame did not finish on last input byte
          while last_ret != 0
            out_slice = buf.writable_slice(16_384)
            chunk_cap = out_slice.size
            if max_bytes > 0
              rem = max_bytes - total + 1_i64
              if rem < chunk_cap.to_i64
                chunk_cap = Math.max(1, rem.to_i32)
              end
            end

            out_buf = ::LibZstd::OutBuffer.new(
              dst: out_slice.to_unsafe.as(Void*),
              size: chunk_cap.to_u64,
              pos: 0_u64,
            )
            ret = ::LibZstd.decompress_stream(dstream, pointerof(out_buf), pointerof(in_buf))
            if LibZstd.is_error(ret) != 0
              raise QueryFlow::Error.new("Invalid zstd payload: #{String.new(LibZstd.get_error_name(ret))}")
            end
            if out_buf.pos > 0
              produced = out_buf.pos.to_i64
              total += produced
              if max_bytes > 0 && total > max_bytes
                raise PayloadTooLargeError.new(
                  "Decompressed zstd payload exceeds maximum of #{max_bytes} bytes",
                  max_bytes,
                )
              end
              buf.advance(produced.to_i32)
            elsif ret == last_ret
              raise QueryFlow::Error.new("Truncated zstd frame")
            end
            last_ret = ret
          end

          reusable = true
        ensure
          checkin_zstd_dstream(dstream, reusable)
        end
      end

      # Parses the leading Snappy varint uncompressed length header, enforcing
      # `max_bytes`, and returns `{body_start_offset, uncompressed_length}`.
      private def parse_snappy_header(input : Bytes, max_bytes : Int64) : {Int32, Int32}
        pos = 0
        len = input.size
        uncompressed_len = 0_u64
        shift = 0
        loop do
          raise QueryFlow::Error.new("Truncated Snappy length varint") if pos >= len
          b = input[pos]
          pos += 1
          uncompressed_len |= (b.to_u64 & 0x7F_u64) << shift
          break if (b & 0x80_u8) == 0_u8
          shift += 7
          raise QueryFlow::Error.new("Snappy length varint overflow") if shift > 35
        end

        if max_bytes > 0 && uncompressed_len > max_bytes.to_u64
          raise PayloadTooLargeError.new(
            "Decompressed Snappy payload (#{uncompressed_len} bytes) exceeds maximum of #{max_bytes} bytes",
            max_bytes,
          )
        end

        {pos, uncompressed_len.to_i32}
      end

      # Decodes Snappy literal and copy tags from `input[start_pos..]` into `dst`,
      # verifying the final decompressed byte count matches `target`.
      private def decompress_snappy_body(input : Bytes, start_pos : Int32, dst : Bytes, target : Int32) : Nil
        pos = start_pos
        len = input.size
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
                        raise QueryFlow::Error.new("Truncated Snappy literal length") if pos + 1 > len
                        v = input[pos].to_i32 + 1
                        pos += 1
                        v
                      when 61
                        raise QueryFlow::Error.new("Truncated Snappy literal length") if pos + 2 > len
                        v = (input[pos].to_i32 | (input[pos + 1].to_i32 << 8)) + 1
                        pos += 2
                        v
                      when 62
                        raise QueryFlow::Error.new("Truncated Snappy literal length") if pos + 3 > len
                        v = (input[pos].to_i32 | (input[pos + 1].to_i32 << 8) | (input[pos + 2].to_i32 << 16)) + 1
                        pos += 3
                        v
                      else # 63
                        raise QueryFlow::Error.new("Truncated Snappy literal length") if pos + 4 > len
                        v = (input[pos].to_u32 | (input[pos + 1].to_u32 << 8) | (input[pos + 2].to_u32 << 16) | (input[pos + 3].to_u32 << 24)).to_i64 + 1_i64
                        pos += 4
                        raise QueryFlow::Error.new("Snappy literal length overflow") if v > target
                        v.to_i32
                      end

            if pos + lit_len > len || out_pos + lit_len > target
              raise QueryFlow::Error.new("Snappy literal out of bounds")
            end
            dst[out_pos, lit_len].copy_from(input[pos, lit_len])
            pos += lit_len
            out_pos += lit_len
          when 1_u8 # Copy with 1-byte offset
            raise QueryFlow::Error.new("Truncated Snappy copy-1") if pos >= len
            copy_len = ((tag >> 2) & 0x07_u8).to_i32 + 4
            offset = (((tag.to_i32 & 0xE0) << 3) | input[pos].to_i32)
            pos += 1
            out_pos = apply_snappy_copy(dst, out_pos, offset, copy_len, target)
          when 2_u8 # Copy with 2-byte offset
            raise QueryFlow::Error.new("Truncated Snappy copy-2") if pos + 2 > len
            copy_len = (tag >> 2).to_i32 + 1
            offset = input[pos].to_i32 | (input[pos + 1].to_i32 << 8)
            pos += 2
            out_pos = apply_snappy_copy(dst, out_pos, offset, copy_len, target)
          else # 3_u8: Copy with 4-byte offset
            raise QueryFlow::Error.new("Truncated Snappy copy-4") if pos + 4 > len
            copy_len = (tag >> 2).to_i32 + 1
            offset_u = input[pos].to_u32 | (input[pos + 1].to_u32 << 8) | (input[pos + 2].to_u32 << 16) | (input[pos + 3].to_u32 << 24)
            pos += 4
            raise QueryFlow::Error.new("Snappy copy-4 offset out of bounds") if offset_u == 0 || offset_u > out_pos.to_u32
            out_pos = apply_snappy_copy(dst, out_pos, offset_u.to_i32, copy_len, target)
          end
        end

        if out_pos != target
          raise QueryFlow::Error.new("Snappy decompressed length mismatch: expected #{target}, got #{out_pos}")
        end
      end

      # Compresses `input` in raw Snappy block format into `io` using a 4096-entry
      # off-GC LZ77 hash table.
      private def compress_snappy_into(input : Bytes, io : NativeByteBuffer) : Nil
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

        return if input.empty?

        # Hash-table LZ77 Snappy encoder (4-byte match hashing, 4096-entry table in off-GC scratch)
        @@buffer_pool.with_buffer(4096 * 4) do |table_buf|
          table_bytes = table_buf.writable_slice(4096 * 4)
          Intrinsics.memset(table_bytes.to_unsafe.as(Void*), 0xFF_u8, (4096 * 4).to_u64, false)
          table = table_bytes.to_unsafe.as(Pointer(Int32))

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
        end
      end

      # Executes a Snappy back-reference copy of `copy_len` bytes from `out_pos - offset`
      # into `dst[out_pos]`, supporting overlapping run-length copies.
      @[AlwaysInline]
      private def apply_snappy_copy(dst : Bytes, out_pos : Int32, offset : Int32, copy_len : Int32, target : Int32) : Int32
        if offset <= 0 || offset > out_pos || out_pos + copy_len > target
          raise QueryFlow::Error.new("Invalid Snappy copy offset=#{offset} len=#{copy_len} out_pos=#{out_pos}")
        end
        src = out_pos - offset
        i = 0
        while i < copy_len
          dst[out_pos + i] = dst[src + i]
          i += 1
        end
        out_pos + copy_len
      end

      # Computes a 12-bit multiplicative hash of the 4 bytes at `buf[pos, 4]` for Snappy LZ77 matching.
      @[AlwaysInline]
      private def snappy_hash4(buf : Bytes, pos : Int32) : Int32
        v = buf[pos].to_u32 | (buf[pos + 1].to_u32 << 8) | (buf[pos + 2].to_u32 << 16) | (buf[pos + 3].to_u32 << 24)
        ((v &* 0x1e35a7bd_u32) >> 20).to_i32 & 0xFFF
      end

      # Writes a Snappy literal tag and raw literal byte slice `lit` into `io`.
      private def write_snappy_literal(io : NativeByteBuffer, lit : Bytes) : Nil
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

      # Writes a Snappy copy-1 or copy-2 tag with `offset` and `length` into `io`.
      private def write_snappy_copy(io : NativeByteBuffer, offset : Int32, length : Int32) : Nil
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
