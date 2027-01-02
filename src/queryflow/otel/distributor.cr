require "base64"
require "http/client"
require "json"
require "uri"
require "wait_group"
require "queryflow-engine"
require "./otlp_proto"

module QueryFlow
  module Otel
    # Normalized broker message envelope compatible with Kafka and NATS topics,
    # supporting both compact binary framing (`"QBE1"`) and JSON+Base64 encoding.
    #
    # ```
    # env = QueryFlow::Otel::BrokerEnvelope.new(
    #   tenant_id: "acme",
    #   signal: "traces",
    #   encoding: "protobuf",
    #   payload: Bytes[1, 2, 3],
    # )
    # decoded = QueryFlow::Otel::BrokerEnvelope.decode(env.to_binary)
    # ```
    struct BrokerEnvelope
      # 4-byte magic prefix (`"QBE1"`) identifying binary-framed envelopes.
      BINARY_MAGIC = "QBE1".to_slice
      # Binary wire format version number (`1`).
      BINARY_VERSION = 1_u8

      # Owning tenant identifier.
      getter tenant_id : String
      # OTLP signal name (e.g. `"traces"`, `"logs"`, `"metrics"`, `"profiles"`).
      getter signal : String
      # Payload encoding identifier (e.g. `"protobuf"`, `"json"`).
      getter encoding : String
      # Raw serialized telemetry payload bytes.
      getter payload : Bytes
      # Optional broker/consistent-hash partition routing key.
      getter partition_key : String
      # Ingestion receipt timestamp in nanoseconds since the Unix epoch.
      getter received_at_ns : Int64

      # Creates a new `BrokerEnvelope` wrapping a telemetry batch payload.
      def initialize(
        @tenant_id : String,
        @signal : String,
        @encoding : String,
        @payload : Bytes,
        @partition_key : String = "",
        @received_at_ns : Int64 = Time.utc.to_unix_ns.to_i64,
      )
      end

      # Encodes the envelope as a compact binary frame (`"QBE1"` + v1 header +
      # big-endian length-prefixed fields + raw payload bytes without Base64 overhead).
      def to_binary : Bytes
        io = IO::Memory.new(32 + @tenant_id.bytesize + @signal.bytesize + @encoding.bytesize + @partition_key.bytesize + @payload.size)
        io.write(BINARY_MAGIC)
        io.write_byte(BINARY_VERSION)
        write_len_str(io, @tenant_id)
        write_len_str(io, @signal)
        write_len_str(io, @encoding)
        write_len_str(io, @partition_key)
        io.write_bytes(@received_at_ns, IO::ByteFormat::BigEndian)
        io.write_bytes(@payload.size.to_u32, IO::ByteFormat::BigEndian)
        io.write(@payload) unless @payload.empty?
        io.to_slice
      end

      # Decodes a `"QBE1"` binary broker envelope frame.
      def self.from_binary(bytes : Bytes) : BrokerEnvelope
        if bytes.size < 5 || bytes[0, 4] != BINARY_MAGIC
          raise QueryFlow::Error.new("Invalid BrokerEnvelope binary magic header")
        end
        version = bytes[4]
        unless version == BINARY_VERSION
          raise QueryFlow::Error.new("Unsupported BrokerEnvelope binary version: #{version}")
        end

        io = IO::Memory.new(bytes[5..], writable: false)
        tenant_id = read_len_str(io)
        signal = read_len_str(io)
        encoding = read_len_str(io)
        partition_key = read_len_str(io)
        received_at_ns = io.read_bytes(Int64, IO::ByteFormat::BigEndian)
        payload_len = io.read_bytes(UInt32, IO::ByteFormat::BigEndian).to_i32
        if payload_len < 0 || io.pos + payload_len > bytes.size - 5
          raise QueryFlow::Error.new("Truncated BrokerEnvelope binary payload")
        end
        payload = Bytes.new(payload_len)
        io.read_fully(payload) if payload_len > 0

        new(
          tenant_id: tenant_id,
          signal: signal,
          encoding: encoding,
          payload: payload,
          partition_key: partition_key,
          received_at_ns: received_at_ns,
        )
      end

      # Encodes the envelope as a JSON string with Base64-encoded payload.
      def to_json_string : String
        JSON.build do |json|
          json.object do
            json.field "tenant_id", @tenant_id
            json.field "signal", @signal
            json.field "encoding", @encoding
            json.field "payload_b64", Base64.strict_encode(@payload)
            json.field "partition_key", @partition_key unless @partition_key.empty?
            json.field "received_at_ns", @received_at_ns
          end
        end
      end

      # Encodes the envelope as UTF-8 JSON bytes with a Base64-encoded payload.
      def to_json_bytes : Bytes
        to_json_string.to_slice
      end

      # Decodes a JSON broker envelope (`payload_b64` or UTF-8 `payload` string).
      def self.from_json(raw : String | Bytes) : BrokerEnvelope
        str = raw.is_a?(String) ? raw : String.new(raw)
        parsed = JSON.parse(str)
        obj = parsed.as_h? || raise QueryFlow::Error.new("BrokerEnvelope JSON must be an object")

        tenant_id = obj["tenant_id"]?.try(&.as_s?) || "default"
        signal = obj["signal"]?.try(&.as_s?) || raise QueryFlow::Error.new("BrokerEnvelope missing 'signal'")
        encoding = obj["encoding"]?.try(&.as_s?) || "protobuf"
        partition_key = obj["partition_key"]?.try(&.as_s?) || ""
        received_at_ns = obj["received_at_ns"]?.try(&.as_i64?) || Time.utc.to_unix_ns.to_i64

        payload = if b64 = obj["payload_b64"]?.try(&.as_s?)
                    Base64.decode(b64)
                  elsif pstr = obj["payload"]?.try(&.as_s?)
                    pstr.to_slice.dup
                  else
                    Bytes.empty
                  end

        new(
          tenant_id: tenant_id,
          signal: signal,
          encoding: encoding,
          payload: payload,
          partition_key: partition_key,
          received_at_ns: received_at_ns,
        )
      rescue ex : JSON::ParseException | Base64::Error
        raise QueryFlow::Error.new("Invalid BrokerEnvelope JSON: #{ex.message}")
      end

      # Auto-detects `"QBE1"` binary framing vs JSON encoding and decodes.
      def self.decode(bytes : Bytes) : BrokerEnvelope
        if bytes.size >= 4 && bytes[0, 4] == BINARY_MAGIC
          from_binary(bytes)
        else
          from_json(bytes)
        end
      end

      # Writes a big-endian `UInt32` byte-length prefix followed by `value`'s UTF-8 bytes.
      private def write_len_str(io : IO, value : String) : Nil
        slice = value.to_slice
        io.write_bytes(slice.size.to_u32, IO::ByteFormat::BigEndian)
        io.write(slice) unless slice.empty?
      end

      # Reads a big-endian `UInt32` byte-length-prefixed UTF-8 string from `io`.
      private def self.read_len_str(io : IO) : String
        len = io.read_bytes(UInt32, IO::ByteFormat::BigEndian).to_i32
        return "" if len == 0
        buf = Bytes.new(len)
        io.read_fully(buf)
        String.new(buf)
      end
    end

    # Point-in-time metrics snapshot for `BrokerIngestBridge`.
    struct BrokerBridgeStats
      # Cumulative number of envelopes accepted into the queue or processed synchronously.
      getter enqueued_messages : Int64
      # Cumulative number of envelopes successfully handled by the batch callback.
      getter processed_messages : Int64
      # Cumulative number of telemetry events returned by the batch callback.
      getter processed_events : Int64
      # Cumulative number of envelopes that exhausted retries and failed.
      getter failed_messages : Int64
      # Cumulative number of envelopes dropped due to full queue, timeout, or closed bridge.
      getter dropped_messages : Int64
      # Cumulative number of backpressure occurrences observed during `#submit`.
      getter backpressure_events : Int64
      # Current number of envelopes queued or actively being processed.
      getter in_flight : Int64
      # Cumulative payload bytes processed across successful envelopes.
      getter bytes_processed : Int64

      # Creates a new `BrokerBridgeStats` snapshot with all counters populated.
      def initialize(
        @enqueued_messages : Int64,
        @processed_messages : Int64,
        @processed_events : Int64,
        @failed_messages : Int64,
        @dropped_messages : Int64,
        @backpressure_events : Int64,
        @in_flight : Int64,
        @bytes_processed : Int64,
      )
      end
    end

    # Reusable durable broker ingest consumer adapter accepting normalized
    # `BrokerEnvelope` messages (Kafka/NATS JSON or binary frames) and dispatching
    # batches with bounded-channel backpressure, worker concurrency, retries, and
    # Prometheus metrics into any `on_batch : Proc(String, String, Bytes, Int64)`.
    #
    # ```
    # bridge = QueryFlow::Otel::BrokerIngestBridge.new(
    #   on_batch: ->(tenant : String, signal : String, payload : Bytes) { 1_i64 },
    #   worker_count: 2,
    # ).start
    # bridge.submit(QueryFlow::Otel::BrokerEnvelope.new("acme", "logs", "protobuf", Bytes.empty))
    # bridge.stop
    # ```
    class BrokerIngestBridge
      # Callback invoked per envelope with `(tenant_id, signal, payload)` returning accepted event count.
      alias BatchHandler = Proc(String, String, Bytes, Int64)
      # Callback invoked when an envelope exhausts retries with `(envelope, exception)`.
      alias ErrorHandler = Proc(BrokerEnvelope, Exception, Nil)

      # Maximum number of envelopes buffered in the internal bounded channel.
      getter queue_capacity : Int32
      # Number of concurrent worker fibers consuming queued envelopes.
      getter worker_count : Int32
      # Whether `#submit` immediately drops envelopes when the queue is full instead of blocking.
      getter? drop_on_full : Bool
      # Maximum number of retry attempts after an initial handler failure.
      getter max_retries : Int32
      # Base backoff interval (doubled exponentially per retry attempt).
      getter retry_backoff : Time::Span

      @on_batch : BatchHandler
      @runtime_env : RuntimeEnv?
      @on_error : ErrorHandler?
      @queue : Channel(BrokerEnvelope)
      @worker_wg = WaitGroup.new
      @running = Atomic(Bool).new(false)
      @closed = Atomic(Bool).new(false)

      @enqueued_messages = Atomic(Int64).new(0_i64)
      @processed_messages = Atomic(Int64).new(0_i64)
      @processed_events = Atomic(Int64).new(0_i64)
      @failed_messages = Atomic(Int64).new(0_i64)
      @dropped_messages = Atomic(Int64).new(0_i64)
      @backpressure_events = Atomic(Int64).new(0_i64)
      @in_flight = Atomic(Int64).new(0_i64)
      @bytes_processed = Atomic(Int64).new(0_i64)

      # Creates a new `BrokerIngestBridge` dispatching envelopes to `on_batch`.
      # Raises `ArgumentError` if `queue_capacity < 1`, `worker_count < 1`, or `max_retries < 0`.
      def initialize(
        @on_batch : BatchHandler,
        @queue_capacity : Int32 = 1_024,
        @worker_count : Int32 = 2,
        @drop_on_full : Bool = false,
        @max_retries : Int32 = 2,
        @retry_backoff : Time::Span = 25.milliseconds,
        @runtime_env : RuntimeEnv? = nil,
        @on_error : ErrorHandler? = nil,
      )
        raise ArgumentError.new("queue_capacity must be >= 1") if @queue_capacity < 1
        raise ArgumentError.new("worker_count must be >= 1") if @worker_count < 1
        raise ArgumentError.new("max_retries must be >= 0") if @max_retries < 0
        @queue = Channel(BrokerEnvelope).new(@queue_capacity)
      end

      # Returns `true` while background workers are running and the bridge is not closed.
      def running? : Bool
        @running.get && !@closed.get
      end

      # Starts background worker fibers consuming from the bounded queue.
      def start : self
        return self if @running.swap(true)
        @closed.set(false)

        @worker_wg.add(@worker_count)
        @worker_count.times do
          spawn_worker do
            begin
              while env = @queue.receive?
                dispatch_envelope(env)
              end
            ensure
              @worker_wg.done
            end
          end
        end
        self
      end

      # Stops accepting new messages and waits for workers to drain queued batches.
      def stop(drain : Bool = true) : Nil
        return if @closed.swap(true)
        was_running = @running.swap(false)
        @queue.close
        unless drain
          # Drain any unconsumed items quickly if caller asked not to process them
          while @queue.receive?
            @in_flight.sub(1_i64)
          end
        end
        if was_running
          done_ch = Channel(Nil).new(1)
          spawn do
            @worker_wg.wait
            done_ch.send(nil) rescue nil
          end
          select
          when done_ch.receive?
          when timeout(5.seconds)
          end
        end
      end

      # Enqueues `envelope` into the bounded worker channel with backpressure.
      # Returns `true` if accepted, or `false` if dropped due to full queue / timeout / closed.
      def submit(envelope : BrokerEnvelope, timeout : Time::Span? = nil) : Bool
        return false if @closed.get

        if @drop_on_full
          select
          when @queue.send(envelope)
            @enqueued_messages.add(1_i64)
            @in_flight.add(1_i64)
            return true
          else
            @backpressure_events.add(1_i64)
            @dropped_messages.add(1_i64)
            return false
          end
        elsif to = timeout
          @backpressure_events.add(1_i64) if @in_flight.get >= @queue_capacity.to_i64
          select
          when @queue.send(envelope)
            @enqueued_messages.add(1_i64)
            @in_flight.add(1_i64)
            return true
          when timeout(to)
            @backpressure_events.add(1_i64)
            @dropped_messages.add(1_i64)
            return false
          end
        else
          @backpressure_events.add(1_i64) if @in_flight.get >= @queue_capacity.to_i64
          @queue.send(envelope)
          @enqueued_messages.add(1_i64)
          @in_flight.add(1_i64)
          true
        end
      rescue Channel::ClosedError
        @dropped_messages.add(1_i64)
        false
      end

      # Decodes a raw binary or JSON `BrokerEnvelope` frame and enqueues it.
      def submit_raw(bytes : Bytes, timeout : Time::Span? = nil) : Bool
        submit(BrokerEnvelope.decode(bytes), timeout: timeout)
      end

      # Synchronously processes a single `BrokerEnvelope` with retry handling and metrics
      # (useful for inline broker poll loops without extra channel hops).
      def process_sync(envelope : BrokerEnvelope) : Int64
        @enqueued_messages.add(1_i64)
        @in_flight.add(1_i64)
        dispatch_envelope(envelope)
      end

      # Returns an atomic point-in-time `BrokerBridgeStats` snapshot.
      def stats : BrokerBridgeStats
        BrokerBridgeStats.new(
          enqueued_messages: @enqueued_messages.get,
          processed_messages: @processed_messages.get,
          processed_events: @processed_events.get,
          failed_messages: @failed_messages.get,
          dropped_messages: @dropped_messages.get,
          backpressure_events: @backpressure_events.get,
          in_flight: @in_flight.get,
          bytes_processed: @bytes_processed.get,
        )
      end

      # Renders bridge throughput, backpressure, and error counters in Prometheus text format.
      def to_prometheus : String
        s = stats
        String.build do |io|
          io << "# TYPE queryflow_broker_bridge_messages_total counter\n"
          io << "queryflow_broker_bridge_messages_total{status=\"enqueued\"} " << s.enqueued_messages << '\n'
          io << "queryflow_broker_bridge_messages_total{status=\"processed\"} " << s.processed_messages << '\n'
          io << "queryflow_broker_bridge_messages_total{status=\"failed\"} " << s.failed_messages << '\n'
          io << "queryflow_broker_bridge_messages_total{status=\"dropped\"} " << s.dropped_messages << '\n'
          io << "# TYPE queryflow_broker_bridge_events_total counter\n"
          io << "queryflow_broker_bridge_events_total " << s.processed_events << '\n'
          io << "# TYPE queryflow_broker_bridge_backpressure_total counter\n"
          io << "queryflow_broker_bridge_backpressure_total " << s.backpressure_events << '\n'
          io << "# TYPE queryflow_broker_bridge_in_flight gauge\n"
          io << "queryflow_broker_bridge_in_flight " << s.in_flight << '\n'
          io << "# TYPE queryflow_broker_bridge_bytes_total counter\n"
          io << "queryflow_broker_bridge_bytes_total " << s.bytes_processed << '\n'
        end
      end

      # Invokes `@on_batch` for `env` with exponential-backoff retries, updating atomic stats.
      private def dispatch_envelope(env : BrokerEnvelope) : Int64
        attempt = 0
        last_err : Exception? = nil
        begin
          loop do
            begin
              events = @on_batch.call(env.tenant_id, env.signal, env.payload)
              @processed_messages.add(1_i64)
              @processed_events.add(events) if events > 0_i64
              @bytes_processed.add(env.payload.size.to_i64)
              return events
            rescue ex
              last_err = ex
              if attempt < @max_retries
                attempt += 1
                backoff = @retry_backoff * (1 << (attempt - 1))
                sleep(backoff) if backoff > Time::Span.zero
              else
                @failed_messages.add(1_i64)
                @on_error.try(&.call(env, ex))
                return 0_i64
              end
            end
          end
        ensure
          @in_flight.sub(1_i64)
        end
      end

      # Spawns a worker fiber via `@runtime_env` when configured, otherwise `spawn`.
      private def spawn_worker(&block : ->) : Fiber
        if env = @runtime_env
          env.spawn_work(&block)
        else
          spawn(&block)
        end
      end
    end

    # Target ingester replica selected by `OtlpDistributor`'s consistent-hash router.
    struct ReplicaTarget
      # Unique identifier for this ingester replica node.
      getter node_id : String
      # Base HTTP/HTTPS OTLP endpoint URL (e.g. `"http://10.0.0.1:4318"`).
      getter endpoint : String
      # Whether this target represents the local ingester process.
      getter? local : Bool

      # Creates a new `ReplicaTarget` for `node_id` at `endpoint`.
      def initialize(@node_id : String, @endpoint : String, @local : Bool = false)
      end
    end

    # Outcome of a quorum-replicated OTLP fan-out across replica ingesters.
    struct DistributeResult
      # Number of replicas that successfully acknowledged the batch.
      getter acked_replicas : Int32
      # Minimum acknowledgements required for write quorum.
      getter required_quorum : Int32
      # Total number of replica targets attempted.
      getter total_replicas : Int32
      # Maximum number of accepted events reported by acknowledging replicas.
      getter events_accepted : Int64
      # Node identifiers of replicas that acknowledged the batch.
      getter acked_nodes : Array(String)
      # Map of failed node identifiers to their error descriptions.
      getter failed_nodes : Hash(String, String)
      # Whether the local fallback ingester was invoked to help satisfy quorum.
      getter? local_fallback_used : Bool

      # Creates a new `DistributeResult` summarizing a replica fan-out attempt.
      def initialize(
        @acked_replicas : Int32,
        @required_quorum : Int32,
        @total_replicas : Int32,
        @events_accepted : Int64,
        @acked_nodes : Array(String),
        @failed_nodes : Hash(String, String),
        @local_fallback_used : Bool = false,
      )
      end

      # Returns `true` if `acked_replicas >= required_quorum`.
      def quorum_met? : Bool
        @acked_replicas >= @required_quorum
      end
    end

    # Raised by `OtlpDistributor#distribute!` when fewer than `write_quorum`
    # replicas acknowledged an OTLP write batch.
    class QuorumFailedError < QueryFlow::Error
      # Detailed `DistributeResult` describing acknowledged and failed replicas.
      getter result : DistributeResult

      # Creates a new `QuorumFailedError` wrapping `result` and an optional `message`.
      def initialize(@result : DistributeResult, message : String? = nil)
        super(message || "OTLP distributor write quorum not met (#{@result.acked_replicas}/#{@result.required_quorum} acked)")
      end
    end

    # Stateless consistent-hash OTLP distributor fanning out incoming OTLP batches
    # to `RF` replica ingesters selected by `route_replicas(tenant_id, signal, partition_key, rf)`
    # with quorum acknowledgement (`write_quorum = (rf // 2) + 1`), bounded retries,
    # and optional local fallback when remote peers are unreachable.
    #
    # ```
    # peers = [
    #   QueryFlow::Otel::ReplicaTarget.new("ingester-1", "http://10.0.0.1:4318"),
    #   QueryFlow::Otel::ReplicaTarget.new("ingester-2", "http://10.0.0.2:4318"),
    # ]
    # router = ->(tenant : String, signal : String, key : String, rf : Int32) {
    #   QueryFlow::Otel::OtlpDistributor.consistent_hash_replicas(peers, tenant, signal, key, rf)
    # }
    # distributor = QueryFlow::Otel::OtlpDistributor.new(router, replication_factor: 2, write_quorum: 1)
    # ```
    class OtlpDistributor
      # Router callback `(tenant_id, signal, partition_key, rf)` returning target replicas.
      alias RouteReplicasProc = Proc(String, String, String, Int32, Array(ReplicaTarget))
      # Custom remote forwarding callback `(target, tenant_id, signal, content_type, payload)` returning accepted event count.
      alias RemoteForwardProc = Proc(ReplicaTarget, String, String, String, Bytes, Int64)
      # Local ingest callback `(tenant_id, signal, content_type, payload)` returning accepted event count.
      alias LocalIngestProc = Proc(String, String, String, Bytes, Int64)

      # Target replication factor (`RF`) requested from the replica router.
      getter replication_factor : Int32
      # Maximum number of retries per remote replica on transient forwarding failure.
      getter max_retries : Int32
      # Base exponential backoff interval between replica retry attempts.
      getter retry_backoff : Time::Span
      # Connect and read timeout applied to default HTTP replica forwarding requests.
      getter forward_timeout : Time::Span
      # Whether local ingestion may be used as a fallback when remote peers fail or are absent.
      getter? allow_local_fallback : Bool
      # Optional bearer token sent in `Authorization` headers when forwarding over HTTP.
      getter auth_token : String?

      @route_replicas : RouteReplicasProc
      @configured_quorum : Int32?
      @remote_forward : RemoteForwardProc?
      @local_ingest : LocalIngestProc?
      @runtime_env : RuntimeEnv?

      @requests_total = Atomic(Int64).new(0_i64)
      @quorum_succeeded = Atomic(Int64).new(0_i64)
      @quorum_failed = Atomic(Int64).new(0_i64)
      @replica_retries = Atomic(Int64).new(0_i64)
      @local_fallbacks = Atomic(Int64).new(0_i64)

      # Creates a new `OtlpDistributor` using `route_replicas` to pick targets per write.
      # Raises `ArgumentError` if `replication_factor < 1`, `max_retries < 0`, or `write_quorum < 1`.
      def initialize(
        @route_replicas : RouteReplicasProc,
        @replication_factor : Int32 = 3,
        write_quorum : Int32? = nil,
        @max_retries : Int32 = 2,
        @retry_backoff : Time::Span = 20.milliseconds,
        @forward_timeout : Time::Span = 5.seconds,
        @remote_forward : RemoteForwardProc? = nil,
        @local_ingest : LocalIngestProc? = nil,
        @runtime_env : RuntimeEnv? = nil,
        @allow_local_fallback : Bool = true,
        @auth_token : String? = nil,
      )
        raise ArgumentError.new("replication_factor must be >= 1") if @replication_factor < 1
        raise ArgumentError.new("max_retries must be >= 0") if @max_retries < 0
        if q = write_quorum
          raise ArgumentError.new("write_quorum must be >= 1") if q < 1
        end
        @configured_quorum = write_quorum
      end

      # Returns the configured write quorum, or majority quorum `(rf // 2) + 1` by default.
      def write_quorum(rf : Int32 = @replication_factor) : Int32
        @configured_quorum || ((rf // 2) + 1)
      end

      # Returns the cumulative number of `#distribute` / `#distribute!` calls.
      def requests_total : Int64
        @requests_total.get
      end

      # Returns the cumulative number of fan-out writes that satisfied quorum.
      def quorum_succeeded : Int64
        @quorum_succeeded.get
      end

      # Returns the cumulative number of fan-out writes that failed to reach quorum.
      def quorum_failed : Int64
        @quorum_failed.get
      end

      # Returns the cumulative number of replica retry attempts performed.
      def replica_retries : Int64
        @replica_retries.get
      end

      # Returns the cumulative number of times local fallback ingestion was invoked.
      def local_fallbacks : Int64
        @local_fallbacks.get
      end

      # Built-in 64-bit FNV-1a consistent-hash replica selector returning up to
      # `rf` distinct `ReplicaTarget` nodes ordered clockwise around a virtual-node ring.
      def self.consistent_hash_replicas(
        peers : Array(ReplicaTarget),
        tenant_id : String,
        signal : String,
        partition_key : String,
        rf : Int32,
        virtual_nodes : Int32 = 32,
      ) : Array(ReplicaTarget)
        return [] of ReplicaTarget if peers.empty? || rf <= 0
        desired = Math.min(rf, peers.size)
        return peers.dup if peers.size == 1

        ring = Array({UInt64, ReplicaTarget}).new(peers.size * virtual_nodes)
        peers.each do |peer|
          virtual_nodes.times do |vn|
            token = OtlpProto.fnv1a_64("#{peer.node_id}##{vn}")
            ring << {token, peer}
          end
        end
        ring.sort_by!(&.[0])

        key_hash = OtlpProto.fnv1a_64("#{tenant_id}\0#{signal}\0#{partition_key}")
        start_idx = ring.bsearch_index { |entry| entry[0] >= key_hash } || 0

        selected = Array(ReplicaTarget).new(desired)
        seen_nodes = Set(String).new(desired)
        ring.size.times do |offset|
          peer = ring[(start_idx + offset) % ring.size][1]
          unless seen_nodes.includes?(peer.node_id)
            seen_nodes.add(peer.node_id)
            selected << peer
            break if selected.size >= desired
          end
        end
        selected
      end

      # Fans out an OTLP payload to `RF` replica ingesters and returns a
      # `DistributeResult` (raises `QuorumFailedError` if quorum cannot be met).
      def distribute!(
        tenant_id : String,
        signal : String,
        payload : Bytes,
        partition_key : String = "",
        content_type : String = "application/x-protobuf",
      ) : DistributeResult
        result = distribute(tenant_id, signal, payload, partition_key, content_type)
        unless result.quorum_met?
          raise QuorumFailedError.new(result)
        end
        result
      end

      # Fans out an OTLP payload to `RF` replica ingesters and returns a
      # `DistributeResult` (check `#quorum_met?`).
      def distribute(
        tenant_id : String,
        signal : String,
        payload : Bytes,
        partition_key : String = "",
        content_type : String = "application/x-protobuf",
      ) : DistributeResult
        @requests_total.add(1_i64)
        pkey = partition_key.empty? ? "#{tenant_id}:#{signal}" : partition_key
        targets = @route_replicas.call(tenant_id, signal, pkey, @replication_factor)

        # No peers available -> attempt local fallback if configured
        if targets.empty?
          if @allow_local_fallback && (local = @local_ingest)
            begin
              accepted = local.call(tenant_id, signal, content_type, payload)
              @local_fallbacks.add(1_i64)
              @quorum_succeeded.add(1_i64)
              return DistributeResult.new(
                acked_replicas: 1,
                required_quorum: 1,
                total_replicas: 1,
                events_accepted: accepted,
                acked_nodes: ["local"],
                failed_nodes: {} of String => String,
                local_fallback_used: true,
              )
            rescue ex
              @quorum_failed.add(1_i64)
              return DistributeResult.new(
                acked_replicas: 0,
                required_quorum: 1,
                total_replicas: 1,
                events_accepted: 0_i64,
                acked_nodes: [] of String,
                failed_nodes: {"local" => ex.message || ex.class.name},
                local_fallback_used: true,
              )
            end
          end

          @quorum_failed.add(1_i64)
          return DistributeResult.new(
            acked_replicas: 0,
            required_quorum: write_quorum(@replication_factor),
            total_replicas: 0,
            events_accepted: 0_i64,
            acked_nodes: [] of String,
            failed_nodes: {"router" => "no replica targets available"},
            local_fallback_used: false,
          )
        end

        eff_rf = targets.size
        required_q = Math.min(write_quorum(eff_rf), eff_rf)
        outcome_ch = Channel({String, Bool, Int64, String?}).new(eff_rf)
        had_local_target = targets.any?(&.local?)

        targets.each do |target|
          spawn_worker do
            ok, events, err = send_to_replica(target, tenant_id, signal, content_type, payload)
            outcome_ch.send({target.node_id, ok, events, err})
          end
        end

        acked_nodes = [] of String
        failed_nodes = {} of String => String
        max_events = 0_i64

        eff_rf.times do
          node_id, ok, events, err = outcome_ch.receive
          if ok
            acked_nodes << node_id
            max_events = events if events > max_events
          else
            failed_nodes[node_id] = err || "forward failed"
          end
        end

        local_fallback_used = false
        if acked_nodes.size < required_q && @allow_local_fallback && !had_local_target
          if local = @local_ingest
            local_fallback_used = true
            @local_fallbacks.add(1_i64)
            begin
              accepted = local.call(tenant_id, signal, content_type, payload)
              acked_nodes << "local-fallback"
              max_events = accepted if accepted > max_events
            rescue ex
              failed_nodes["local-fallback"] = ex.message || ex.class.name
            end
          end
        end

        res = DistributeResult.new(
          acked_replicas: acked_nodes.size,
          required_quorum: required_q,
          total_replicas: eff_rf,
          events_accepted: max_events,
          acked_nodes: acked_nodes,
          failed_nodes: failed_nodes,
          local_fallback_used: local_fallback_used,
        )

        if res.quorum_met?
          @quorum_succeeded.add(1_i64)
        else
          @quorum_failed.add(1_i64)
        end
        res
      end

      # Renders distributor request, quorum, retry, and fallback counters in Prometheus text format.
      def to_prometheus : String
        String.build do |io|
          io << "# TYPE queryflow_otlp_distributor_requests_total counter\n"
          io << "queryflow_otlp_distributor_requests_total " << requests_total << '\n'
          io << "# TYPE queryflow_otlp_distributor_quorum_total counter\n"
          io << "queryflow_otlp_distributor_quorum_total{outcome=\"success\"} " << quorum_succeeded << '\n'
          io << "queryflow_otlp_distributor_quorum_total{outcome=\"failure\"} " << quorum_failed << '\n'
          io << "# TYPE queryflow_otlp_distributor_replica_retries_total counter\n"
          io << "queryflow_otlp_distributor_replica_retries_total " << replica_retries << '\n'
          io << "# TYPE queryflow_otlp_distributor_local_fallbacks_total counter\n"
          io << "queryflow_otlp_distributor_local_fallbacks_total " << local_fallbacks << '\n'
        end
      end

      # Dispatches a payload to a single `ReplicaTarget` (local or remote) with exponential-backoff retries.
      private def send_to_replica(
        target : ReplicaTarget,
        tenant_id : String,
        signal : String,
        content_type : String,
        payload : Bytes,
      ) : {Bool, Int64, String?}
        if target.local?
          if local = @local_ingest
            begin
              accepted = local.call(tenant_id, signal, content_type, payload)
              return {true, accepted, nil}
            rescue ex
              return {false, 0_i64, ex.message || ex.class.name}
            end
          end
        end

        attempt = 0
        last_err = "unknown error"
        loop do
          begin
            accepted = if fwd = @remote_forward
                         fwd.call(target, tenant_id, signal, content_type, payload)
                       else
                         http_forward(target, tenant_id, signal, content_type, payload)
                       end
            return {true, accepted, nil}
          rescue ex
            last_err = ex.message || ex.class.name
            if attempt < @max_retries
              attempt += 1
              @replica_retries.add(1_i64)
              backoff = @retry_backoff * (1 << (attempt - 1))
              sleep(backoff) if backoff > Time::Span.zero
            else
              return {false, 0_i64, last_err}
            end
          end
        end
      end

      # Forwards an OTLP batch to a remote replica over HTTP POST with tenant and optional bearer auth headers.
      private def http_forward(
        target : ReplicaTarget,
        tenant_id : String,
        signal : String,
        content_type : String,
        payload : Bytes,
      ) : Int64
        path = signal_path(signal)
        base = target.endpoint.rstrip('/')
        uri = URI.parse("#{base}#{path}")
        client = HTTP::Client.new(uri)
        client.connect_timeout = @forward_timeout
        client.read_timeout = @forward_timeout
        begin
          headers = HTTP::Headers{
            "Content-Type"                => content_type,
            "X-Scope-OrgID"               => tenant_id,
            "X-QueryFlow-Replica-Forward" => "1",
          }
          if token = @auth_token
            unless token.empty?
              headers["Authorization"] = token.starts_with?("Bearer ") ? token : "Bearer #{token}"
            end
          end
          resp = client.post(uri.request_target, headers: headers, body: payload)
          unless resp.status_code >= 200 && resp.status_code < 300
            raise QueryFlow::Error.new("Replica #{target.node_id} returned HTTP #{resp.status_code}: #{resp.body}")
          end
          1_i64
        ensure
          client.close
        end
      end

      # Maps an OTLP signal name (`"traces"`, `"logs"`, `"metrics"`, `"profiles"`) to its HTTP ingest path.
      private def signal_path(signal : String) : String
        case signal.downcase
        when "traces", "trace"     then "/v1/traces"
        when "logs", "log"         then "/v1/logs"
        when "metrics", "metric"   then "/v1/metrics"
        when "profiles", "profile" then "/v1development/profiles"
        else                            "/v1/#{signal}"
        end
      end

      # Spawns a replica fan-out fiber via `@runtime_env` when configured, otherwise `spawn`.
      private def spawn_worker(&block : ->) : Fiber
        if env = @runtime_env
          env.spawn_work(&block)
        else
          spawn(&block)
        end
      end
    end
  end
end
