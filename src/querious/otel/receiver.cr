require "http/server"
require "socket"
require "querious-metrics"
require "./otlp_proto"
require "./tables"
require "./exporter"

module Querious
  module Otel
    # Lightweight OTLP/HTTP receiver built on Crystal's stdlib `HTTP::Server`.
    #
    # Accepts official OpenTelemetry OTLP HTTP endpoints:
    # - `POST /v1/logs` (`application/x-protobuf` or `application/json`)
    # - `POST /v1/metrics` (`application/x-protobuf` or `application/json`)
    # - `POST /v1/traces` (`application/x-protobuf` or `application/json`)
    #
    # Optionally exposes `GET /metrics` in Prometheus text exposition format when
    # initialized with a `Metrics::QueryRegistry`.
    class OtlpHttpReceiver
      getter hub : OtelIngestHub
      getter host : String
      getter registry : Metrics::QueryRegistry?
      getter pool : Columnar::MemoryPool?

      @configured_port : Int32
      @bound_port : Int32 = 0
      @server : HTTP::Server? = nil
      @running = Atomic(Bool).new(false)
      @stopped = Atomic(Bool).new(false)
      @requests_received = Atomic(Int64).new(0_i64)

      def initialize(
        @hub : OtelIngestHub,
        @host : String = "127.0.0.1",
        port : Int32 = 0,
        @registry : Metrics::QueryRegistry? = nil,
        @pool : Columnar::MemoryPool? = nil,
      )
        @configured_port = port
      end

      def port : Int32
        @bound_port > 0 ? @bound_port : @configured_port
      end

      def running? : Bool
        @running.get && !@stopped.get
      end

      def requests_received : Int64
        @requests_received.get
      end

      # Binds the HTTP listener synchronously so `#port` is immediately known,
      # then spawns the accept loop fiber in the background. Returns the bound port.
      def start : Int32
        return port if @running.swap(true)
        @stopped.set(false)

        server = HTTP::Server.new do |context|
          handle_request(context)
        end

        address = server.bind_tcp(@host, @configured_port)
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

      private def handle_request(context : HTTP::Server::Context) : Nil
        req = context.request
        res = context.response
        path = req.path
        method = req.method

        if path == "/metrics" && method == "GET"
          if reg = @registry
            res.status = HTTP::Status::OK
            res.content_type = "text/plain; version=0.0.4; charset=utf-8"
            res.print(PrometheusExporter.render(reg, @pool || @hub.pool))
            return
          end
        end

        case path
        when "/v1/logs", "/v1/metrics", "/v1/traces"
          unless method == "POST"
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

          body_bytes = if io = req.body
                         io.getb_to_end
                       else
                         Bytes.empty
                       end

          @requests_received.add(1_i64)

          begin
            case path
            when "/v1/logs"
              records = is_json ? OtlpProto.decode_logs_json(body_bytes) : OtlpProto.decode_logs(body_bytes)
              @hub.push_logs(records)
            when "/v1/metrics"
              points = is_json ? OtlpProto.decode_metrics_json(body_bytes) : OtlpProto.decode_metrics(body_bytes)
              @hub.push_metrics(points)
            when "/v1/traces"
              spans = is_json ? OtlpProto.decode_traces_json(body_bytes) : OtlpProto.decode_traces(body_bytes)
              @hub.push_traces(spans)
            end
          rescue ex : JSON::ParseException | Querious::Error
            res.status = HTTP::Status::BAD_REQUEST
            res.content_type = "text/plain"
            res.print("Invalid OTLP payload: #{ex.message}")
            return
          end

          res.status = HTTP::Status::OK
          if is_json
            res.content_type = "application/json"
            res.print("{}")
          else
            res.content_type = "application/x-protobuf"
          end
        else
          res.status = HTTP::Status::NOT_FOUND
          res.content_type = "text/plain"
          res.print("Not Found")
        end
      end
    end
  end
end
