require "http/server"
require "openssl"
require "socket"
require "queryflow-metrics"
require "./otlp_proto"
require "./profiles"
require "./compression"
require "./tables"
require "./pipeline"
require "./exporter"
require "./promql"

module QueryFlow
  module Otel
    # Hardened OTLP/HTTP & Prometheus Remote-Write receiver built on Crystal stdlib `HTTP::Server`.
    #
    # Supports:
    # - `POST /v1/traces` (Protobuf & JSON)
    # - `POST /v1/logs` (Protobuf & JSON)
    # - `POST /v1/metrics` (Protobuf & JSON)
    # - `POST /v1development/profiles` (Protobuf & JSON)
    # - `POST /api/v1/write` (Prometheus Remote-Write Snappy Protobuf)
    # - `GET /health` -> `200 OK` JSON health check
    # - `GET /metrics` -> Prometheus exposition (optional `QueryRegistry` + `UsageMeter`)
    # - Optional CORS (`OPTIONS` preflight + `Access-Control-Allow-*` headers)
    # - `gzip`, `zstd`, and `snappy` decompression with anti-zip-bomb byte limits
    # - `Export*ServiceResponse` `partialSuccess` encoding & `google.rpc.Status` errors
    # - Optional TLS (`OpenSSL::SSL::Context::Server`)
    # - Optional `Security::AuthProvider` + `QuotaEnforcer` + `UsageMeter` + `Pipeline`
    #
    # ```
    # hub = QueryFlow::Otel::OtelIngestHub.new
    # receiver = QueryFlow::Otel::OtlpHttpReceiver.new(hub, host: "127.0.0.1", port: 0)
    # port = receiver.start
    # puts "Listening on http://127.0.0.1:#{port}"
    # receiver.stop
    # hub.close
    # ```
    class OtlpHttpReceiver
      # Default maximum accepted HTTP request body size (16 MiB).
      DEFAULT_MAX_BODY_BYTES = 16_i64 * 1024_i64 * 1024_i64
      # Default maximum decompressed payload size for anti-zip-bomb protection (64 MiB).
      DEFAULT_MAX_DECOMPRESSED_BYTES = 64_i64 * 1024_i64 * 1024_i64

      # Destination `OtelIngestHub` receiving decoded telemetry batches when no `pipeline` is configured.
      getter hub : OtelIngestHub
      # Host interface address the HTTP/HTTPS listener binds to.
      getter host : String
      # Optional `Metrics::QueryRegistry` exposed via `GET /metrics`.
      getter registry : Metrics::QueryRegistry?
      # Optional `Arrow::MemoryPool` whose statistics are included in `GET /metrics`.
      getter pool : Arrow::MemoryPool?
      # Optional authentication and RBAC authorization provider for ingest endpoints.
      getter auth_provider : Security::AuthProvider?
      # Optional per-tenant ingest byte and event quota enforcer.
      getter quota_enforcer : Security::QuotaEnforcer?
      # Optional per-tenant usage meter recording ingested bytes and events.
      getter usage_meter : Security::UsageMeter?
      # Optional pre-storage `Pipeline` (PII redaction, tail sampling, series tracking).
      getter pipeline : Pipeline?
      # Maximum allowed raw HTTP request body size in bytes (`<= 0` disables the limit).
      getter max_body_bytes : Int64
      # Maximum allowed decompressed payload size in bytes (`<= 0` disables the limit).
      getter max_decompressed_bytes : Int64
      # Configured `Access-Control-Allow-Origin` header value, or `nil` to disable CORS headers.
      getter cors_allowed_origin : String?
      # Optional TLS server context enabling HTTPS when non-`nil`.
      getter ssl_context : OpenSSL::SSL::Context::Server?

      @configured_port : Int32
      @bound_port : Int32 = 0
      @server : HTTP::Server? = nil
      @running = Atomic(Bool).new(false)
      @stopped = Atomic(Bool).new(false)
      @requests_received = Atomic(Int64).new(0_i64)

      # Creates a new OTLP/HTTP and Prometheus Remote-Write receiver forwarding
      # ingested telemetry to `hub` (or through `pipeline` when provided).
      def initialize(
        @hub : OtelIngestHub,
        @host : String = "127.0.0.1",
        port : Int32 = 0,
        @registry : Metrics::QueryRegistry? = nil,
        @pool : Arrow::MemoryPool? = nil,
        @auth_provider : Security::AuthProvider? = nil,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
        @usage_meter : Security::UsageMeter? = nil,
        @pipeline : Pipeline? = nil,
        @max_body_bytes : Int64 = DEFAULT_MAX_BODY_BYTES,
        @max_decompressed_bytes : Int64 = DEFAULT_MAX_DECOMPRESSED_BYTES,
        @cors_allowed_origin : String? = "*",
        @ssl_context : OpenSSL::SSL::Context::Server? = nil,
      )
        @configured_port = port
      end

      # Returns the actual bound TCP port once started, or the configured port prior to `#start`.
      def port : Int32
        @bound_port > 0 ? @bound_port : @configured_port
      end

      # Returns `"https"` if an `ssl_context` is configured, otherwise `"http"`.
      def scheme : String
        @ssl_context ? "https" : "http"
      end

      # Returns `true` while the listener is actively accepting requests.
      def running? : Bool
        @running.get && !@stopped.get
      end

      # Returns the cumulative number of OTLP ingest requests received.
      def requests_received : Int64
        @requests_received.get
      end

      # Binds the HTTP or HTTPS listener synchronously so `#port` is immediately known,
      # then spawns the accept loop fiber in the background. Returns the bound port.
      def start : Int32
        return port if @running.swap(true)
        @stopped.set(false)

        server = HTTP::Server.new do |context|
          handle_request(context)
        end

        address = if ssl = @ssl_context
                    server.bind_tls(@host, @configured_port, ssl)
                  else
                    server.bind_tcp(@host, @configured_port)
                  end
        @bound_port = address.port
        @server = server

        spawn do
          begin
            server.listen
          rescue IO::Error | Socket::Error
          ensure
            @running.set(false)
          end
        end

        Fiber.yield
        @bound_port
      end

      # Stops the HTTP server cleanly. Safe to call multiple times.
      def stop : Nil
        return if @stopped.swap(true)
        @running.set(false)
        if srv = @server
          @server = nil
          begin
            srv.close
          rescue IO::Error | Socket::Error
          end
        end
      end

      # Top-level HTTP router dispatching CORS preflight, `/health`, `/metrics`,
      # OTLP ingest endpoints, and Prometheus Remote-Write requests.
      private def handle_request(context : HTTP::Server::Context) : Nil
        req = context.request
        res = context.response
        path = req.path
        method = req.method

        apply_cors_headers(res)

        if method == "OPTIONS"
          res.status = HTTP::Status::NO_CONTENT
          return
        end

        if path == "/health"
          unless method == "GET"
            res.status = HTTP::Status::METHOD_NOT_ALLOWED
            res.content_type = "text/plain"
            res.print("Method Not Allowed")
            return
          end
          res.status = HTTP::Status::OK
          res.content_type = "application/json"
          res.print(%({"status":"ok"}))
          return
        end

        if path == "/metrics" && method == "GET"
          if reg = @registry
            res.status = HTTP::Status::OK
            res.content_type = "text/plain; version=0.0.4; charset=utf-8"
            body = PrometheusExporter.render(reg, @pool || @hub.pool)
            if meter = @usage_meter
              body += meter.to_prometheus
            end
            res.print(body)
            return
          elsif meter = @usage_meter
            res.status = HTTP::Status::OK
            res.content_type = "text/plain; version=0.0.4; charset=utf-8"
            res.print(meter.to_prometheus)
            return
          end
        end

        case path
        when "/v1/logs", "/v1/metrics", "/v1/traces", "/v1development/profiles"
          handle_otlp_ingest(req, res, path)
        when "/api/v1/write"
          handle_prom_remote_write(req, res)
        else
          res.status = HTTP::Status::NOT_FOUND
          res.content_type = "text/plain"
          res.print("Not Found")
        end
      end

      # Handles `POST /v1/{logs,metrics,traces}` and `/v1development/profiles`,
      # enforcing auth, compression limits, quotas, pipeline processing, and OTLP responses.
      private def handle_otlp_ingest(req : HTTP::Request, res : HTTP::Server::Response, path : String) : Nil
        unless req.method == "POST"
          res.status = HTTP::Status::METHOD_NOT_ALLOWED
          res.content_type = "text/plain"
          res.print("Method Not Allowed")
          return
        end

        raw_ct = req.headers["Content-Type"]? || "application/x-protobuf"
        media_type = raw_ct.split(';', 2)[0].strip.downcase
        is_json = case media_type
                  when "application/json"
                    true
                  when "application/x-protobuf", "application/protobuf", ""
                    false
                  else
                    res.status = HTTP::Status::UNSUPPORTED_MEDIA_TYPE
                    res.content_type = "text/plain"
                    res.print("Unsupported Content-Type: #{media_type}")
                    return
                  end

        # Authenticate & authorize if AuthProvider is configured
        tenant_id = "default"
        if auth = @auth_provider
          begin
            ctx = auth.authenticate_http(req.headers, Security::Role::Ingest)
            tenant_id = ctx.tenant_id
          rescue ex : Security::AuthenticationError
            res.headers["WWW-Authenticate"] = "Bearer"
            write_rpc_error(res, HTTP::Status::UNAUTHORIZED, RpcStatus::CODE_UNAUTHENTICATED, ex.message || "Unauthorized", is_json)
            return
          rescue ex : Security::AuthorizationError
            write_rpc_error(res, HTTP::Status::FORBIDDEN, RpcStatus::CODE_PERMISSION_DENIED, ex.message || "Forbidden", is_json)
            return
          end
        end

        # Read bounded body & decompress gzip/zstd/snappy into pooled off-GC buffers
        # so the decoder reads straight from `Bytes` with zero GC payload copies.
        signal : Symbol = :traces
        partial : ExportPartialSuccess? = nil
        event_count = 0_i64
        handled_error = false

        begin
          with_request_body(req) do |raw|
            Compression.with_decompressed(raw, req.headers["Content-Encoding"]?, @max_decompressed_bytes) do |body_bytes|
              @requests_received.add(1_i64)

              # Enforce ingest byte quota before decoding
              if qe = @quota_enforcer
                begin
                  qe.check_ingest!(tenant_id, bytes: body_bytes.size.to_i64)
                rescue ex : Security::QuotaExceededError
                  res.headers["Retry-After"] = ex.retry_after_seconds.to_s
                  write_rpc_error(res, HTTP::Status::TOO_MANY_REQUESTS, RpcStatus::CODE_RESOURCE_EXHAUSTED, ex.message || "Quota exceeded", is_json)
                  handled_error = true
                  next
                end
              end

              begin
                case path
                when "/v1/logs"
                  signal = :logs
                  records = is_json ? OtlpProto.decode_logs_json(body_bytes, tenant_id) : OtlpProto.decode_logs(body_bytes, tenant_id)
                  event_count = records.size.to_i64
                  check_event_quota!(tenant_id, event_count)
                  if pipe = @pipeline
                    partial = pipe.process_logs(records).partial_success
                  else
                    @hub.push_logs(records)
                  end
                  @usage_meter.try(&.record_ingest(tenant_id, bytes: body_bytes.size.to_i64, logs: event_count))
                when "/v1/metrics"
                  signal = :metrics
                  points = is_json ? OtlpProto.decode_metrics_json(body_bytes, tenant_id) : OtlpProto.decode_metrics(body_bytes, tenant_id)
                  event_count = points.size.to_i64
                  check_event_quota!(tenant_id, event_count)
                  if pipe = @pipeline
                    partial = pipe.process_metrics(points).partial_success
                  else
                    @hub.push_metrics(points)
                  end
                  @usage_meter.try(&.record_ingest(tenant_id, bytes: body_bytes.size.to_i64, datapoints: event_count))
                when "/v1/traces"
                  signal = :traces
                  spans = is_json ? OtlpProto.decode_traces_json(body_bytes, tenant_id) : OtlpProto.decode_traces(body_bytes, tenant_id)
                  event_count = spans.size.to_i64
                  check_event_quota!(tenant_id, event_count)
                  if pipe = @pipeline
                    partial = pipe.process_traces(spans).partial_success
                  else
                    @hub.push_traces(spans)
                  end
                  @usage_meter.try(&.record_ingest(tenant_id, bytes: body_bytes.size.to_i64, spans: event_count))
                else # "/v1development/profiles"
                  signal = :profiles
                  samples = is_json ? ProfilesCodec.decode_otlp_profiles_json(body_bytes, tenant_id) : ProfilesCodec.decode_otlp_profiles(body_bytes, tenant_id)
                  event_count = samples.size.to_i64
                  check_event_quota!(tenant_id, event_count)
                  if pipe = @pipeline
                    partial = pipe.process_profiles(samples).partial_success
                  else
                    @hub.push_profiles(samples)
                  end
                  @usage_meter.try(&.record_ingest(tenant_id, bytes: body_bytes.size.to_i64, profiles: event_count))
                end
              rescue ex : Security::QuotaExceededError
                res.headers["Retry-After"] = ex.retry_after_seconds.to_s
                write_rpc_error(res, HTTP::Status::TOO_MANY_REQUESTS, RpcStatus::CODE_RESOURCE_EXHAUSTED, ex.message || "Quota exceeded", is_json)
                handled_error = true
              rescue ex : JSON::ParseException | QueryFlow::Error | ::Protobuf::Error | ::OTLP::Error
                write_rpc_error(res, HTTP::Status::BAD_REQUEST, RpcStatus::CODE_INVALID_ARGUMENT, "Invalid OTLP payload: #{ex.message}", is_json)
                handled_error = true
              end
            end
          end
        rescue ex : PayloadTooLargeError
          write_rpc_error(res, HTTP::Status::PAYLOAD_TOO_LARGE, RpcStatus::CODE_RESOURCE_EXHAUSTED, ex.message || "Payload too large", is_json)
          return
        rescue ex : QueryFlow::Error
          write_rpc_error(res, HTTP::Status::BAD_REQUEST, RpcStatus::CODE_INVALID_ARGUMENT, ex.message || "Invalid Content-Encoding payload", is_json)
          return
        end

        return if handled_error

        res.status = HTTP::Status::OK
        if is_json
          res.content_type = "application/json"
          res.print(OtlpProto.encode_export_response_json(signal, partial))
        else
          res.content_type = "application/x-protobuf"
          payload = OtlpProto.encode_export_response(partial)
          res.write(payload) unless payload.empty?
        end
      end

      # Handles `POST /api/v1/write` Prometheus Remote-Write requests with optional
      # Snappy decompression, auth, quotas, and pipeline/hub ingestion.
      private def handle_prom_remote_write(req : HTTP::Request, res : HTTP::Server::Response) : Nil
        unless req.method == "POST"
          res.status = HTTP::Status::METHOD_NOT_ALLOWED
          res.content_type = "text/plain"
          res.print("Method Not Allowed")
          return
        end

        tenant_id = "default"
        if auth = @auth_provider
          begin
            ctx = auth.authenticate_http(req.headers, Security::Role::Ingest)
            tenant_id = ctx.tenant_id
          rescue ex : Security::AuthenticationError
            res.headers["WWW-Authenticate"] = "Bearer"
            write_rpc_error(res, HTTP::Status::UNAUTHORIZED, RpcStatus::CODE_UNAUTHENTICATED, ex.message || "Unauthorized", false)
            return
          rescue ex : Security::AuthorizationError
            write_rpc_error(res, HTTP::Status::FORBIDDEN, RpcStatus::CODE_PERMISSION_DENIED, ex.message || "Forbidden", false)
            return
          end
        end

        enc = (req.headers["Content-Encoding"]? || "snappy").strip.downcase
        compressed = (enc == "snappy" || enc.empty?)

        begin
          with_request_body(req) do |raw_body|
            if qe = @quota_enforcer
              qe.check_ingest!(tenant_id, bytes: raw_body.size.to_i64)
            end

            points = RemoteWriteCodec.decode(
              raw_body,
              tenant_id: tenant_id,
              compressed: compressed,
              max_decompressed_bytes: @max_decompressed_bytes,
            )
            check_event_quota!(tenant_id, points.size.to_i64)
            if pipe = @pipeline
              pipe.process_metrics(points)
            else
              @hub.push_metrics(points)
            end
            @usage_meter.try(&.record_ingest(tenant_id, bytes: raw_body.size.to_i64, datapoints: points.size.to_i64))
          end
        rescue ex : PayloadTooLargeError
          res.status = HTTP::Status::PAYLOAD_TOO_LARGE
          res.content_type = "text/plain"
          res.print(ex.message || "Payload too large")
          return
        rescue ex : Security::QuotaExceededError
          res.headers["Retry-After"] = ex.retry_after_seconds.to_s
          res.status = HTTP::Status::TOO_MANY_REQUESTS
          res.content_type = "text/plain"
          res.print(ex.message || "Quota exceeded")
          return
        rescue ex : QueryFlow::Error | ::Protobuf::Error | ::OTLP::Error
          res.status = HTTP::Status::BAD_REQUEST
          res.content_type = "text/plain"
          res.print("Invalid Remote-Write payload: #{ex.message}")
          return
        end

        res.status = HTTP::Status::NO_CONTENT
      end

      # Checks per-tenant event count quotas when `quota_enforcer` is configured.
      private def check_event_quota!(tenant_id : String, events : Int64) : Nil
        if (qe = @quota_enforcer) && events > 0_i64
          qe.check_ingest!(tenant_id, events: events)
        end
      end

      # Validates `Content-Length` and reads the request body into a pooled off-GC
      # buffer bounded by `max_body_bytes`, yielding a temporary `Bytes` slice.
      private def with_request_body(req : HTTP::Request, & : Bytes ->) : Nil
        if cl = req.content_length
          if @max_body_bytes > 0 && cl > @max_body_bytes
            raise PayloadTooLargeError.new("Content-Length #{cl} exceeds limit #{@max_body_bytes}", @max_body_bytes)
          end
        end
        if io = req.body
          Compression.with_read_bounded(io, @max_body_bytes) { |raw| yield raw }
        else
          yield Bytes.empty
        end
      end

      # Writes `Access-Control-Allow-*` headers onto `res` when `cors_allowed_origin` is set.
      private def apply_cors_headers(res : HTTP::Server::Response) : Nil
        if origin = @cors_allowed_origin
          res.headers["Access-Control-Allow-Origin"] = origin
          res.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
          res.headers["Access-Control-Allow-Headers"] = "Content-Type, Content-Encoding, Authorization, X-API-Key, X-Scope-OrgID, X-Tenant-Id"
          res.headers["Access-Control-Max-Age"] = "86400"
        end
      end

      # Serializes a `google.rpc.Status` error response in JSON or Protobuf format.
      private def write_rpc_error(
        res : HTTP::Server::Response,
        http_status : HTTP::Status,
        rpc_code : Int32,
        message : String,
        is_json : Bool,
      ) : Nil
        status = RpcStatus.new(rpc_code, message)
        res.status = http_status
        if is_json
          res.content_type = "application/json"
          res.print(status.to_json)
        else
          res.content_type = "application/x-protobuf"
          res.write(status.to_proto)
        end
      end
    end
  end
end
