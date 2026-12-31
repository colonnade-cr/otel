require "./spec_helper"

describe "Hardened OtlpHttpReceiver, Pipeline, Remote-Write & PromQL" do
  describe "Pipeline: PiiRedactor & TailSampler" do
    it "scrubs sensitive keys and regex PII patterns before storage" do
      redactor = QueryFlow::Otel::PiiRedactor.new

      log = QueryFlow::Otel::OtelLogRecord.new(
        time_unix_nano: 100_i64,
        service_name: "auth",
        body: "Login failed for alice@example.com with SSN 123-45-6789 and Bearer tok_secret_123",
        attributes_json: %({"http.request.header.authorization":"Bearer xyz","db.password":"hunter2","safe":"ok"}),
        resource_attributes_json: %({"service.name":"auth","api_key":"sk-live-123"}),
      )

      clean = redactor.redact_log(log)
      clean.body.should_not contain("alice@example.com")
      clean.body.should_not contain("123-45-6789")
      clean.body.should_not contain("tok_secret_123")
      clean.body.should contain("[REDACTED]")

      attrs = JSON.parse(clean.attributes_json)
      attrs["http.request.header.authorization"].as_s.should eq("[REDACTED]")
      attrs["db.password"].as_s.should eq("[REDACTED]")
      attrs["safe"].as_s.should eq("ok")

      res_attrs = JSON.parse(clean.resource_attributes_json)
      res_attrs["api_key"].as_s.should eq("[REDACTED]")
    end

    it "keeps 100% of error and high-latency traces while sampling healthy traces deterministically" do
      sampler = QueryFlow::Otel::TailSampler.new(
        QueryFlow::Otel::TailSamplerConfig.new(
          keep_errors: true,
          latency_threshold_ns: 500_000_000_i64, # 500ms
          sample_rate: 0.0,                      # drop 100% of healthy fast traces
          decision_wait: 5.seconds,
          max_traces: 100,
        )
      )

      t0 = Time.utc(2026, 6, 1, 12, 0, 0)
      spans = [
        # Error trace (2 spans: root OK, child ERROR -> whole trace kept!)
        QueryFlow::Otel::OtelSpan.new(start_time_unix_nano: 1_000_i64, end_time_unix_nano: 2_000_i64, trace_id: "trace-err", span_id: "s1", status_code: 1),
        QueryFlow::Otel::OtelSpan.new(start_time_unix_nano: 1_100_i64, end_time_unix_nano: 1_900_i64, trace_id: "trace-err", span_id: "s2", status_code: 2),
        # Slow healthy trace (600ms > 500ms threshold -> kept!)
        QueryFlow::Otel::OtelSpan.new(start_time_unix_nano: 1_000_000_000_i64, end_time_unix_nano: 1_600_000_000_i64, trace_id: "trace-slow", span_id: "s3", status_code: 1),
        # Fast healthy trace (10ms -> dropped!)
        QueryFlow::Otel::OtelSpan.new(start_time_unix_nano: 1_000_000_000_i64, end_time_unix_nano: 1_010_000_000_i64, trace_id: "trace-fast", span_id: "s4", status_code: 1),
      ]

      sampler.add_spans(spans, now: t0).should be_empty
      sampler.buffered_trace_count.should eq(3)

      # After decision_wait expires, error & slow traces are emitted, fast trace is dropped
      decided = sampler.flush_expired(now: t0 + 6.seconds)
      decided.map(&.trace_id).sort.should eq(["trace-err", "trace-err", "trace-slow"])
      sampler.kept_traces.should eq(2_i64)
      sampler.dropped_traces.should eq(1_i64)
    end
  end

  describe "Hardened OtlpHttpReceiver" do
    it "supports CORS, gzip & zstd decompression, zip-bomb 413 protection, auth 401/403, quota 429+Retry-After, partialSuccess, /v1development/profiles, /health, and Remote-Write" do
      with_checked_pool do |pool|
        auth = QueryFlow::Security::AuthProvider.new
        auth.add_api_key("ingest-k1", "acme", [QueryFlow::Security::Role::Ingest])
        auth.add_api_key("query-only", "acme", [QueryFlow::Security::Role::Query])

        quota = QueryFlow::Security::QuotaEnforcer.new(
          QueryFlow::Security::QuotaConfig.new(
            ingest_events_per_sec: 100_i64,
            max_active_series: 1_i64,
          )
        )
        meter = QueryFlow::Security::UsageMeter.new
        series_store = QueryFlow::Otel::SeriesStore.new(max_series_per_tenant: 1_i64, quota_enforcer: quota)
        hub = QueryFlow::Otel::OtelIngestHub.new(pool: pool, series_store: series_store)
        pipeline = QueryFlow::Otel::Pipeline.new(hub, redactor: QueryFlow::Otel::PiiRedactor.new, series_store: series_store)

        receiver = QueryFlow::Otel::OtlpHttpReceiver.new(
          hub,
          host: "127.0.0.1",
          port: 0,
          auth_provider: auth,
          quota_enforcer: quota,
          usage_meter: meter,
          pipeline: pipeline,
          max_body_bytes: 1_048_576_i64,
          max_decompressed_bytes: 4096_i64, # tight cap for zip-bomb test
        )
        port = receiver.start

        begin
          # 1. GET /health
          h = HTTP::Client.get("http://127.0.0.1:#{port}/health")
          h.status_code.should eq(200)
          JSON.parse(h.body)["status"].as_s.should eq("ok")

          # 2. CORS OPTIONS preflight
          opt = HTTP::Client.options("http://127.0.0.1:#{port}/v1/traces")
          opt.status_code.should eq(204)
          opt.headers["Access-Control-Allow-Origin"].should eq("*")

          # 3. Missing auth -> 401 with google.rpc.Status protobuf
          unauth = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/x-protobuf", "X-Scope-OrgID" => "acme"},
            body: Bytes.empty,
          )
          unauth.status_code.should eq(401)
          rpc = QueryFlow::Otel::RpcStatus.from_proto(unauth.body.to_slice)
          rpc.code.should eq(QueryFlow::Otel::RpcStatus::CODE_UNAUTHENTICATED)

          # 4. Wrong role -> 403 Forbidden
          forb = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/json", "Authorization" => "Bearer query-only"},
            body: "{}",
          )
          forb.status_code.should eq(403)
          JSON.parse(forb.body)["code"].as_i.should eq(QueryFlow::Otel::RpcStatus::CODE_PERMISSION_DENIED)

          # 5. gzip-compressed /v1/logs
          logs_wire = QueryFlow::Otel::OtlpProto.encode_logs([
            QueryFlow::Otel::OtelLogRecord.new(time_unix_nano: 1_i64, service_name: "web", body: "contact bob@acme.io"),
          ])
          gz_res = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{
              "Content-Type"     => "application/x-protobuf",
              "Content-Encoding" => "gzip",
              "Authorization"    => "Bearer ingest-k1",
            },
            body: QueryFlow::Otel::Compression.compress_gzip(logs_wire),
          )
          gz_res.status_code.should eq(200)
          hub.logs_ingested.should eq(1_i64)

          # 6. zstd-compressed /v1development/profiles
          prof_wire = QueryFlow::Otel::ProfilesCodec.encode_otlp_profiles([
            QueryFlow::Otel::OtelProfileSample.new(
              time_unix_nano: 100_i64,
              service_name: "worker",
              sample_type: "cpu/nanoseconds",
              values: [5000_i64],
              stack_trace: "main;work",
            ),
          ])
          zstd_res = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1development/profiles",
            headers: HTTP::Headers{
              "Content-Type"     => "application/x-protobuf",
              "Content-Encoding" => "zstd",
              "Authorization"    => "Bearer ingest-k1",
            },
            body: QueryFlow::Otel::Compression.compress_zstd(prof_wire),
          )
          zstd_res.status_code.should eq(200)
          hub.profiles_ingested.should eq(1_i64)

          # 7. Zip-bomb protection -> 413 Payload Too Large (10KB of zeroes compressed to tiny zstd frame)
          bomb = QueryFlow::Otel::Compression.compress_zstd(Bytes.new(10_000, 0_u8))
          bomb_res = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{
              "Content-Type"     => "application/x-protobuf",
              "Content-Encoding" => "zstd",
              "Authorization"    => "Bearer ingest-k1",
            },
            body: bomb,
          )
          bomb_res.status_code.should eq(413)

          # 8. PartialSuccess on series cardinality cap (2 distinct series, cap = 1 -> 1 accepted, 1 rejected)
          m_json = <<-JSON
          {
            "resourceMetrics": [{
              "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "s"}}]},
              "scopeMetrics": [{
                "metrics": [
                  {"name": "m1", "gauge": {"dataPoints": [{"timeUnixNano": "100", "asDouble": 1.0}]}},
                  {"name": "m2", "gauge": {"dataPoints": [{"timeUnixNano": "100", "asDouble": 2.0}]}}
                ]
              }]
            }]
          }
          JSON
          ps_res = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/metrics",
            headers: HTTP::Headers{"Content-Type" => "application/json", "Authorization" => "Bearer ingest-k1"},
            body: m_json,
          )
          ps_res.status_code.should eq(200)
          ps_body = JSON.parse(ps_res.body)
          ps_body["partialSuccess"]["rejectedDataPoints"].as_s.should eq("1")

          # 9. Quota exceeded -> 429 Too Many Requests + Retry-After
          quota.set_tenant_quota("acme", QueryFlow::Security::QuotaConfig.new(ingest_bytes_per_sec: 5_i64))
          q_res = HTTP::Client.post(
            "http://127.0.0.1:#{port}/v1/logs",
            headers: HTTP::Headers{"Content-Type" => "application/json", "Authorization" => "Bearer ingest-k1"},
            body: %({"resourceLogs":[]}),
          )
          q_res.status_code.should eq(429)
          q_res.headers["Retry-After"].to_i.should be >= 1
          JSON.parse(q_res.body)["code"].as_i.should eq(QueryFlow::Otel::RpcStatus::CODE_RESOURCE_EXHAUSTED)

          # 10. UsageMeter recorded acme's ingestion
          snap = meter.snapshot("acme")
          snap.ingested_logs.should eq(1_i64)
          snap.ingested_profiles.should eq(1_i64)
          snap.ingested_datapoints.should eq(2_i64)
        ensure
          receiver.stop
          hub.close
        end
      end
    end
  end

  describe "Prometheus Remote-Write & PromQL Engine + HTTP API" do
    it "decodes Snappy Remote-Write into OTel metrics and executes PromQL instant, range, rate, sum by, histogram_quantile, binary ops, and metadata APIs" do
      with_checked_pool do |pool|
        base_ms = 1_700_000_000_000_i64 # 1700000000s

        # Build Snappy-compressed Prometheus Remote-Write payload
        series = [
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_requests_total", "service" => "api", "env" => "prod", "status" => "200"},
            samples: [
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(100.0, base_ms),
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(160.0, base_ms + 60_000_i64),
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(280.0, base_ms + 120_000_i64),
            ],
          ),
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_requests_total", "service" => "api", "env" => "prod", "status" => "500"},
            samples: [
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(10.0, base_ms),
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(40.0, base_ms + 60_000_i64),
              QueryFlow::Otel::RemoteWriteCodec::PromSample.new(70.0, base_ms + 120_000_i64),
            ],
          ),
          # Histogram buckets for histogram_quantile(0.95, ...)
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_latency_bucket", "service" => "api", "le" => "0.1"},
            samples: [QueryFlow::Otel::RemoteWriteCodec::PromSample.new(50.0, base_ms + 120_000_i64)],
          ),
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_latency_bucket", "service" => "api", "le" => "0.5"},
            samples: [QueryFlow::Otel::RemoteWriteCodec::PromSample.new(90.0, base_ms + 120_000_i64)],
          ),
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_latency_bucket", "service" => "api", "le" => "1.0"},
            samples: [QueryFlow::Otel::RemoteWriteCodec::PromSample.new(100.0, base_ms + 120_000_i64)],
          ),
          QueryFlow::Otel::RemoteWriteCodec::PromTimeSeries.new(
            labels: {"__name__" => "http_latency_bucket", "service" => "api", "le" => "+Inf"},
            samples: [QueryFlow::Otel::RemoteWriteCodec::PromSample.new(100.0, base_ms + 120_000_i64)],
          ),
        ]

        snappy_payload = QueryFlow::Otel::RemoteWriteCodec.encode(
          series,
          metadata: {"http_requests_total" => QueryFlow::Otel::RemoteWriteCodec::MetricMeta.new("sum", "Total HTTP requests", "1")},
        )

        decoded_points = QueryFlow::Otel::RemoteWriteCodec.decode(snappy_payload, tenant_id: "acme")
        decoded_points.size.should eq(10)

        store = QueryFlow::Otel::SeriesStore.new
        decoded_points.each { |pt| store.record(pt) }

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(decoded_points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session, series_store: store)
          eval_t = (base_ms + 120_000_i64).to_f64 / 1000.0

          # 1. Selector with regex matcher
          sel = engine.query_instant(%(http_requests_total{env="prod", status=~"2.."}), eval_t)
          sel.size.should eq(1)
          sel[0].value.should be_close(280.0, 1e-6)

          # 2. rate(...[2m]) -> (280 - 100) / 120s = 1.5 req/s
          rates = engine.query_instant(%(rate(http_requests_total{status="200"}[2m])), eval_t)
          rates.size.should eq(1)
          rates[0].value.should be_close(1.5, 1e-6)

          # 3. irate(...[2m]) -> (280 - 160) / 60s = 2.0 req/s
          irates = engine.query_instant(%(irate(http_requests_total{status="200"}[2m])), eval_t)
          irates.size.should eq(1)
          irates[0].value.should be_close(2.0, 1e-6)

          # 4. increase(...[2m]) -> 180.0
          inc = engine.query_instant(%(increase(http_requests_total{status="200"}[2m])), eval_t)
          inc[0].value.should be_close(180.0, 1e-6)

          # 5. sum by (service) (rate(http_requests_total[2m])) -> 1.5 + 0.5 = 2.0
          summed = engine.query_instant(%(sum by (service) (rate(http_requests_total[2m]))), eval_t)
          summed.size.should eq(1)
          summed[0].labels["service"].should eq("api")
          summed[0].value.should be_close(2.0, 1e-6)

          # 6. histogram_quantile(0.95, http_latency_bucket) -> 0.5 + ((95 - 90)/10)*(1.0 - 0.5) = 0.75
          hq = engine.query_instant(%(histogram_quantile(0.95, http_latency_bucket)), eval_t)
          hq.size.should eq(1)
          hq[0].value.should be_close(0.75, 1e-6)

          # 7. Binary ops: (sum by (service) (rate(http_requests_total{status="500"}[2m])) / sum by (service) (rate(http_requests_total[2m]))) * 100 -> 25%
          err_pct = engine.query_instant(
            %((sum by (service) (rate(http_requests_total{status="500"}[2m])) / sum by (service) (rate(http_requests_total[2m]))) * 100),
            eval_t,
          )
          err_pct.size.should eq(1)
          err_pct[0].value.should be_close(25.0, 1e-6)

          # 8. Range query over 2 steps
          rng = engine.query_range(%(http_requests_total{status="200"}), eval_t - 60.0, eval_t, 60.0)
          rng.size.should eq(1)
          rng[0].values.size.should eq(2)
          rng[0].values[0][1].should be_close(160.0, 1e-6)
          rng[0].values[1][1].should be_close(280.0, 1e-6)

          # 9. Metadata APIs: labels, label_values, series
          engine.label_names("acme").should contain("status")
          engine.label_values("status", "acme").should eq(["200", "500"])
          engine.series([%(http_requests_total{status="500"})], "acme").size.should eq(1)
        ensure
          batch.release
        end
      end
    end
  end
end
