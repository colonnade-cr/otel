require "./spec_helper"

describe "Wave 2C: Vectorized Multi-Tenant PromQL, TTL SeriesStore, Isolated TailSampler, BrokerIngestBridge & OtlpDistributor" do
  describe "Vectorized Single-Scan Multi-Tenant PromQL::Engine & HttpApiHandler" do
    it "executes query_range across 60 steps with ONE single SQL scan per selector, pushes down tenant_id + metric_name + exact matchers, and evaluates all range functions accurately" do
      with_checked_pool do |pool|
        base_sec = 1_700_000_000_i64
        # Build 70 samples at 10s intervals for two tenants ("acme" and "beta")
        # Include a counter reset at sample index 35 for acme!
        schema = Querious::Columnar::Schema.new([
          Querious::Columnar::Field.new("time_unix_nano", Querious::Columnar::DataType.int64, nullable: false),
          Querious::Columnar::Field.new("service_name", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("name", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("metric_type", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("value", Querious::Columnar::DataType.float64, nullable: false),
          Querious::Columnar::Field.new("unit", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("attributes_json", Querious::Columnar::DataType.utf8_view, nullable: false),
          Querious::Columnar::Field.new("tenant_id", Querious::Columnar::DataType.utf8_view, nullable: false),
        ])

        ts_vals = [] of Int64
        svc_vals = [] of String
        name_vals = [] of String
        type_vals = [] of String
        val_vals = [] of Float64
        unit_vals = [] of String
        attr_vals = [] of String
        tenant_vals = [] of String

        # Counter series: increments by 10 every 10s (= 1.0 req/s), resets at i == 35
        counter = 0.0
        70.times do |i|
          ts = (base_sec + i.to_i64 * 10_i64) * 1_000_000_000_i64
          counter = i == 35 ? 10.0 : (counter + 10.0)

          # acme prod
          ts_vals << ts
          svc_vals << "api"
          name_vals << "http_requests_total"
          type_vals << "sum"
          val_vals << counter
          unit_vals << "1"
          attr_vals << %({"env":"prod","status":"200"})
          tenant_vals << "acme"

          # acme staging (should be pruned by exact matcher env="prod")
          ts_vals << ts
          svc_vals << "api"
          name_vals << "http_requests_total"
          type_vals << "sum"
          val_vals << (counter * 5.0)
          unit_vals << "1"
          attr_vals << %({"env":"staging","status":"200"})
          tenant_vals << "acme"

          # beta prod (different tenant — must NEVER leak into acme!)
          ts_vals << ts
          svc_vals << "api"
          name_vals << "http_requests_total"
          type_vals << "sum"
          val_vals << (counter * 100.0)
          unit_vals << "1"
          attr_vals << %({"env":"prod","status":"200"})
          tenant_vals << "beta"

          # gauge for min/max/avg/sum/count/delta_over_time
          ts_vals << ts
          svc_vals << "api"
          name_vals << "cpu_usage"
          type_vals << "gauge"
          val_vals << (i % 10).to_f64 + 1.0
          unit_vals << "%"
          attr_vals << %({"env":"prod"})
          tenant_vals << "acme"
        end

        batch = Querious::Columnar::RecordBatch.new(
          schema,
          [
            Querious::Columnar::Int64Array.from_values(ts_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(svc_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(name_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(type_vals, pool: pool),
            Querious::Columnar::Float64Array.from_values(val_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(unit_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(attr_vals, pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(tenant_vals, pool: pool),
          ] of Querious::Columnar::ColumnArray
        )

        session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        tbl = session.register_batches("otel_metrics", schema, [batch])

        sql_calls = Atomic(Int64).new(0_i64)
        executed_sql = [] of String
        executed_tenants = [] of String?

        runner = Querious::Otel::PromQL::Engine::QueryRunner.new do |sql, tid, cancel|
          sql_calls.add(1_i64)
          executed_sql << sql
          executed_tenants << tid
          session.execute_stream(session.sql(sql), cancel)
        end

        begin
          engine = Querious::Otel::PromQL::Engine.new(session, query_runner: runner)

          # 60-step range query -> MUST execute ONLY ONE SQL scan!
          start_t = (base_sec + 100_i64).to_f64
          end_t = (base_sec + 690_i64).to_f64
          res = engine.query_range(
            %(rate(http_requests_total{env="prod"}[60s])),
            start_t,
            end_t,
            10.0,
            tenant_id: "acme",
          )

          sql_calls.get.should eq(1_i64)
          executed_tenants.should eq(["acme"])
          executed_sql[0].should contain("tenant_id = 'acme'")
          executed_sql[0].should contain("name = 'http_requests_total'")
          executed_sql[0].should contain("prod")

          res.size.should eq(1)
          res[0].labels["env"].should eq("prod")
          res[0].values.size.should eq(60)
          # Rate should be 1.0 req/s even across the counter reset at sample 35!
          res[0].values.each do |(_, v)|
            v.should be_close(1.0, 1e-6)
          end

          # Verify sliding-window min_over_time, max_over_time, avg_over_time, sum_over_time, count_over_time
          sql_calls.set(0_i64)
          min_res = engine.query_range(%(min_over_time(cpu_usage{env="prod"}[90s])), start_t, end_t, 10.0, tenant_id: "acme")
          sql_calls.get.should eq(1_i64)
          min_res.size.should eq(1)
          min_res[0].values.size.should eq(60)
          # Every 10-sample window (0..90s inclusive = 10 points) covers 1.0..10.0 -> min=1.0
          min_res[0].values.each { |(_, v)| v.should be_close(1.0, 1e-6) }

          max_res = engine.query_range(%(max_over_time(cpu_usage{env="prod"}[90s])), start_t, end_t, 10.0, tenant_id: "acme")
          max_res[0].values.each { |(_, v)| v.should be_close(10.0, 1e-6) }

          avg_res = engine.query_range(%(avg_over_time(cpu_usage{env="prod"}[90s])), start_t, end_t, 10.0, tenant_id: "acme")
          avg_res[0].values.each { |(_, v)| v.should be_close(5.5, 1e-6) }

          cnt_res = engine.query_range(%(count_over_time(cpu_usage{env="prod"}[90s])), start_t, end_t, 10.0, tenant_id: "acme")
          cnt_res[0].values.each { |(_, v)| v.should be_close(10.0, 1e-6) }

          # Cross-tenant check: beta sees ONLY beta's 100x rate (100.0 req/s), never acme!
          beta_res = engine.query_instant(%(rate(http_requests_total{env="prod"}[60s])), end_t, tenant_id: "beta")
          beta_res.size.should eq(1)
          beta_res[0].value.should be_close(100.0, 1e-6)
        ensure
          tbl.release
        end
      end
    end

    it "resolves series_id -> pre-parsed labels from SeriesStore in O(1) without JSON.parse and isolates tenants via HttpApiHandler" do
      with_checked_pool do |pool|
        store = Querious::Otel::SeriesStore.new
        base_ns = 1_700_000_000_000_000_000_i64

        pt_acme_1 = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: base_ns,
          service_name: "billing",
          name: "latency_ms",
          metric_type: "gauge",
          value: 42.0,
          attributes_json: %({"env":"prod","region":"us-east"}),
          tenant_id: "acme",
        )
        pt_acme_2 = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: base_ns + 60_000_000_000_i64,
          service_name: "billing",
          name: "latency_ms",
          metric_type: "gauge",
          value: 84.0,
          attributes_json: %({"env":"prod","region":"us-east"}),
          tenant_id: "acme",
        )
        pt_beta = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: base_ns + 60_000_000_000_i64,
          service_name: "secret-svc",
          name: "latency_ms",
          metric_type: "gauge",
          value: 999.0,
          attributes_json: %({"env":"prod","region":"eu-west"}),
          tenant_id: "beta",
        )
        store.record(pt_acme_1)
        store.record(pt_acme_2)
        store.record(pt_beta)

        # Datapoints table has ONLY series_id + time_unix_nano + value + tenant_id (NO attributes_json column!)
        dp_schema = Querious::Columnar::Schema.new([
          Querious::Columnar::Field.new("series_id", Querious::Columnar::DataType.int64, nullable: false),
          Querious::Columnar::Field.new("time_unix_nano", Querious::Columnar::DataType.int64, nullable: false),
          Querious::Columnar::Field.new("value", Querious::Columnar::DataType.float64, nullable: false),
          Querious::Columnar::Field.new("tenant_id", Querious::Columnar::DataType.utf8_view, nullable: false),
        ])
        dp_batch = Querious::Columnar::RecordBatch.new(
          dp_schema,
          [
            Querious::Columnar::Int64Array.from_values([pt_acme_1.series_id.to_i64!, pt_acme_2.series_id.to_i64!, pt_beta.series_id.to_i64!], pool: pool),
            Querious::Columnar::Int64Array.from_values([pt_acme_1.time_unix_nano, pt_acme_2.time_unix_nano, pt_beta.time_unix_nano], pool: pool),
            Querious::Columnar::Float64Array.from_values([pt_acme_1.value, pt_acme_2.value, pt_beta.value], pool: pool),
            Querious::Columnar::Utf8ViewArray.from_values(["acme", "acme", "beta"], pool: pool),
          ] of Querious::Columnar::ColumnArray
        )

        session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        tbl = session.register_batches("datapoints", dp_schema, [dp_batch])

        begin
          engine = Querious::Otel::PromQL::Engine.new(
            session,
            metrics_table: "datapoints",
            series_store: store,
          )
          eval_t = (base_ns + 60_000_000_000_i64).to_f64 / 1_000_000_000.0

          acme_samples = engine.query_instant(%(latency_ms{env="prod"}), eval_t, tenant_id: "acme")
          acme_samples.size.should eq(1)
          acme_samples[0].value.should be_close(84.0, 1e-6)
          acme_samples[0].labels["region"].should eq("us-east")

          beta_samples = engine.query_instant(%(latency_ms{env="prod"}), eval_t, tenant_id: "beta")
          beta_samples.size.should eq(1)
          beta_samples[0].value.should be_close(999.0, 1e-6)
          beta_samples[0].labels["region"].should eq("eu-west")

          # Verify HttpApiHandler forwards tenant_id to /api/v1/query, /api/v1/query_range, /api/v1/labels, /values, /series
          handler = Querious::Otel::PromQL::HttpApiHandler.new(engine)
          call_api = ->(path : String, tid : String) {
            io = IO::Memory.new
            req = HTTP::Request.new("GET", path)
            res = HTTP::Server::Response.new(io)
            handler.handle?(req, res, tenant_id: tid).should be_true
            res.close
            io.rewind
            parsed_resp = HTTP::Client::Response.from_io(io)
            parsed_resp.status_code.should eq(200)
            JSON.parse(parsed_resp.body)
          }

          q_acme = call_api.call("/api/v1/query?query=latency_ms&time=#{eval_t}", "acme")
          q_acme["data"]["result"].as_a.size.should eq(1)
          q_acme["data"]["result"][0]["value"][1].as_s.to_f64.should be_close(84.0, 1e-6)

          r_beta = call_api.call("/api/v1/query_range?query=latency_ms&start=#{eval_t - 60.0}&end=#{eval_t}&step=60s", "beta")
          r_beta["data"]["result"].as_a.size.should eq(1)
          r_beta["data"]["result"][0]["metric"]["region"].as_s.should eq("eu-west")

          vals_acme = call_api.call("/api/v1/label/region/values", "acme")
          vals_acme["data"].as_a.map(&.as_s).should eq(["us-east"])

          ser_acme = call_api.call("/api/v1/series?match[]=latency_ms", "acme")
          ser_acme["data"].as_a.size.should eq(1)
          ser_acme["data"][0]["region"].as_s.should eq("us-east")
        ensure
          tbl.release
        end
      end
    end
  end

  describe "High-Cardinality TTL SeriesStore & 64-bit FNV-1a Hashing" do
    it "computes collision-free 64-bit FNV-1a hashes via OtlpProto.fnv1a_64 and hash64" do
      Querious::Otel::OtlpProto.fnv1a_64(Bytes.empty).should eq(0xcbf29ce484222325_u64)
      Querious::Otel::OtlpProto.fnv1a_64("a").should eq(0xaf63dc4c8601ec8c_u64)
      Querious::Otel::OtlpProto.fnv1a_64("foobar").should eq(0x85944171f73967e8_u64)
      Querious::Otel::OtlpProto.hash64("foobar".to_slice).should eq(0x85944171f73967e8_u64)

      seen = Set(UInt64).new(5_000)
      5_000.times do |i|
        h = Querious::Otel::OtlpProto.fnv1a_64("k8s.pod.uid=pod-#{i};service.name=checkout")
        seen.add(h)
      end
      seen.size.should eq(5_000)
    end

    it "maintains cached pre-parsed labels, inverted postings, evict_stale TTL cleanup, and tenant_id pushdown in SeriesStore#scan" do
      with_checked_pool do |pool|
        store = Querious::Otel::SeriesStore.new
        t_old = 1_000_000_000_i64
        t_new = 5_000_000_000_i64

        old_pod = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: t_old,
          service_name: "web",
          name: "pod_cpu",
          value: 0.5,
          attributes_json: %({"pod":"ephemeral-1","env":"prod"}),
          tenant_id: "acme",
        )
        active_pod = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: t_new,
          service_name: "web",
          name: "pod_cpu",
          value: 0.8,
          attributes_json: %({"pod":"active-1","env":"prod"}),
          tenant_id: "acme",
        )
        other_tenant = Querious::Otel::OtelMetricPoint.new(
          time_unix_nano: t_old,
          service_name: "db",
          name: "db_conn",
          value: 12.0,
          attributes_json: %({"pod":"beta-pod","env":"staging"}),
          tenant_id: "beta",
        )

        store.record(old_pod)
        store.record(active_pod)
        store.record(other_tenant)

        # Verify inverted postings & O(1) pre-parsed labels lookup
        store.postings("env", "prod", tenant_id: "acme").size.should eq(2)
        store.postings("pod", "ephemeral-1", tenant_id: "acme").should eq(Set{old_pod.series_id})
        store.labels_for(active_pod.series_id, tenant_id: "acme").not_nil!["pod"].should eq("active-1")
        store.label_values("pod", tenant_id: "acme").should eq(["active-1", "ephemeral-1"])

        # Verify tenant_id filter pushdown in SeriesStore#supports_filter_pushdown & #scan
        session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        session.register_table("otel_series", store)

        col_expr = Querious::ColumnExpr.new("tenant_id")
        eq_filter = col_expr.eq("acme")
        store.supports_filter_pushdown([eq_filter]).should eq([Querious::FilterPushdown::Exact])

        batches = session.collect(session.sql("SELECT tenant_id, metric_name FROM otel_series WHERE tenant_id = 'acme'"))
        begin
          rows = batches.sum(&.row_count)
          rows.should eq(2)
          batches.each do |b|
            t_col = b["tenant_id"].as(Querious::Columnar::Utf8ViewArray)
            b.row_count.times { |r| String.new(t_col.raw_bytes(r)).should eq("acme") }
          end
        ensure
          batches.each(&.release)
        end

        # Evict stale series with last_seen_ns < 3_000_000_000 for acme only
        evicted_acme = store.evict_stale(3_000_000_000_i64, tenant_id: "acme")
        evicted_acme.should eq(1_i64)
        store.series_count("acme").should eq(1_i64)
        store.series_count("beta").should eq(1_i64)
        store.postings("pod", "ephemeral-1", tenant_id: "acme").should be_empty
        store.label_values("pod", tenant_id: "acme").should eq(["active-1"])
        store.entry_for(old_pod.series_id).should be_nil

        # Evict stale series across all tenants
        evicted_all = store.evict_stale(3_000_000_000_i64)
        evicted_all.should eq(1_i64)
        store.series_count("beta").should eq(0_i64)
        store.series_count.should eq(1_i64)
      end
    end
  end

  describe "Per-Tenant Isolated TailSampler & Zero-Re-Encode Pipeline" do
    it "isolates traces by {tenant_id, trace_id}, prevents bursty tenant eviction, expires via O(1) FIFO Deque, and redacts in-place" do
      sampler = Querious::Otel::TailSampler.new(
        Querious::Otel::TailSamplerConfig.new(
          keep_errors: true,
          sample_rate: 1.0,
          decision_wait: 5.seconds,
          max_traces: 100,
          max_traces_per_tenant: 3,
        )
      )

      t0 = Time.utc(2026, 6, 1, 12, 0, 0)
      # Quiet tenant sends 2 traces (including same trace_id "shared-tid" as noisy!)
      sampler.add_spans([
        Querious::Otel::OtelSpan.new(trace_id: "shared-tid", span_id: "q1", tenant_id: "quiet", status_code: 1),
        Querious::Otel::OtelSpan.new(trace_id: "quiet-2", span_id: "q2", tenant_id: "quiet", status_code: 1),
      ], now: t0).should be_empty

      # Noisy tenant floods 10 traces (exceeding max_traces_per_tenant = 3)
      evicted_from_noisy = [] of Querious::Otel::OtelSpan
      10.times do |i|
        tid = i == 0 ? "shared-tid" : "noisy-#{i}"
        emitted = sampler.add_spans([
          Querious::Otel::OtelSpan.new(trace_id: tid, span_id: "n#{i}", tenant_id: "noisy", status_code: 1),
        ], now: t0 + i.milliseconds)
        evicted_from_noisy.concat(emitted)
      end

      # Only noisy's oldest 7 traces were evicted; quiet's 2 traces are 100% untouched!
      evicted_from_noisy.size.should eq(7)
      evicted_from_noisy.all? { |s| s.tenant_id == "noisy" }.should be_true
      sampler.buffered_trace_count("quiet").should eq(2)
      sampler.buffered_trace_count("noisy").should eq(3)
      sampler.buffered_trace_count.should eq(5)

      # FIFO expiry emits quiet's traces at t0 + 5s while keeping newer traces until their TTL
      t_late = t0 + 10.seconds
      sampler.add_spans([
        Querious::Otel::OtelSpan.new(trace_id: "fresh-1", span_id: "f1", tenant_id: "quiet", status_code: 1),
      ], now: t_late).size.should eq(5) # all 5 old traces (quiet=2 + noisy=3) expired in FIFO order
      sampler.buffered_trace_count("quiet").should eq(1)
      sampler.buffered_trace_count("noisy").should eq(0)

      # Zero-re-encode in-place redact_spans / redact_logs on PiiRedactor & Pipeline
      with_checked_pool do |pool|
        hub = Querious::Otel::OtelIngestHub.new(pool: pool)
        begin
          redactor = Querious::Otel::PiiRedactor.new
          pipeline = Querious::Otel::Pipeline.new(hub, redactor: redactor)

          spans = [
            Querious::Otel::OtelSpan.new(
              trace_id: "t1",
              span_id: "s1",
              status_message: "user alice@corp.io failed",
              attributes_json: %({"db.password":"secret123","safe":"ok"}),
              tenant_id: "acme",
            ),
          ]
          returned_spans = pipeline.redact_spans(spans)
          returned_spans.same?(spans).should be_true
          spans[0].status_message.should_not contain("alice@corp.io")
          JSON.parse(spans[0].attributes_json)["db.password"].as_s.should eq("[REDACTED]")
          JSON.parse(spans[0].attributes_json)["safe"].as_s.should eq("ok")

          logs = [
            Querious::Otel::OtelLogRecord.new(
              body: "SSN 123-45-6789 leaked",
              attributes_json: %({"authorization":"Bearer tok_abc"}),
              tenant_id: "acme",
            ),
          ]
          returned_logs = pipeline.redact_logs(logs)
          returned_logs.same?(logs).should be_true
          logs[0].body.should_not contain("123-45-6789")
          JSON.parse(logs[0].attributes_json)["authorization"].as_s.should eq("[REDACTED]")
        ensure
          hub.close
        end
      end
    end
  end

  describe "BrokerIngestBridge & OtlpDistributor" do
    it "round-trips BrokerEnvelope in binary (QBE1) and JSON codecs and dispatches batches with retries, backpressure, and Prometheus metrics" do
      payload = Bytes[1_u8, 2_u8, 3_u8, 4_u8, 255_u8]
      env = Querious::Otel::BrokerEnvelope.new(
        tenant_id: "acme",
        signal: "traces",
        encoding: "protobuf",
        payload: payload,
        partition_key: "svc-a",
        received_at_ns: 123_456_789_i64,
      )

      bin = env.to_binary
      dec_bin = Querious::Otel::BrokerEnvelope.decode(bin)
      dec_bin.tenant_id.should eq("acme")
      dec_bin.signal.should eq("traces")
      dec_bin.encoding.should eq("protobuf")
      dec_bin.partition_key.should eq("svc-a")
      dec_bin.received_at_ns.should eq(123_456_789_i64)
      dec_bin.payload.should eq(payload)

      js = env.to_json_bytes
      dec_js = Querious::Otel::BrokerEnvelope.decode(js)
      dec_js.tenant_id.should eq("acme")
      dec_js.signal.should eq("traces")
      dec_js.payload.should eq(payload)

      # Dispatch through BrokerIngestBridge with transient retry on first call
      attempts = Atomic(Int32).new(0)
      received = [] of {String, String, Int32}
      mu = Mutex.new

      bridge = Querious::Otel::BrokerIngestBridge.new(
        on_batch: ->(tid : String, sig : String, bytes : Bytes) {
          n = attempts.add(1) + 1
          raise "transient broker sink error" if n == 1
          mu.synchronize { received << {tid, sig, bytes.size} }
          10_i64
        },
        queue_capacity: 4,
        worker_count: 2,
        max_retries: 2,
        retry_backoff: 1.millisecond,
      )
      bridge.start
      begin
        bridge.submit_raw(bin).should be_true
        bridge.submit_raw(js).should be_true
      ensure
        bridge.stop(drain: true)
      end

      mu.synchronize { received.size }.should eq(2)
      st = bridge.stats
      st.processed_messages.should eq(2_i64)
      st.processed_events.should eq(20_i64)
      st.failed_messages.should eq(0_i64)
      st.bytes_processed.should eq(10_i64)
      bridge.to_prometheus.should contain("querious_broker_bridge_events_total 20")

      # Verify drop_on_full backpressure tracking
      gate = Channel(Nil).new
      bp_bridge = Querious::Otel::BrokerIngestBridge.new(
        on_batch: ->(_t : String, _s : String, _b : Bytes) {
          gate.receive?
          1_i64
        },
        queue_capacity: 1,
        worker_count: 1,
        drop_on_full: true,
      )
      # Submit without starting workers so channel fills deterministically
      bp_bridge.submit(env).should be_true
      bp_bridge.submit(env).should be_false
      bp_bridge.stats.dropped_messages.should eq(1_i64)
      bp_bridge.stats.backpressure_events.should eq(1_i64)
      gate.close
      bp_bridge.stop(drain: false)
    end

    it "fans out OTLP batches via consistent-hash OtlpDistributor with RF quorum acks, retries, and local fallback" do
      peers = [
        Querious::Otel::ReplicaTarget.new("ingester-1", "http://10.0.0.1:4318"),
        Querious::Otel::ReplicaTarget.new("ingester-2", "http://10.0.0.2:4318"),
        Querious::Otel::ReplicaTarget.new("ingester-3", "http://10.0.0.3:4318"),
        Querious::Otel::ReplicaTarget.new("ingester-4", "http://10.0.0.4:4318"),
      ]

      router = Querious::Otel::OtlpDistributor::RouteReplicasProc.new do |tid, sig, pkey, rf|
        Querious::Otel::OtlpDistributor.consistent_hash_replicas(peers, tid, sig, pkey, rf)
      end

      # Consistent hash must be deterministic and select RF distinct replicas
      r1 = router.call("acme", "traces", "trace-42", 3)
      r2 = router.call("acme", "traces", "trace-42", 3)
      r1.map(&.node_id).should eq(r2.map(&.node_id))
      r1.map(&.node_id).uniq.size.should eq(3)

      # Case 1: 1 permanent failure + 1 transient retry + 1 clean success -> 2/3 acks meets quorum(3) = 2!
      fail_node = r1[0].node_id
      flaky_node = r1[1].node_id
      flaky_attempts = Atomic(Int32).new(0)

      dist = Querious::Otel::OtlpDistributor.new(
        route_replicas: router,
        replication_factor: 3,
        max_retries: 2,
        retry_backoff: 1.millisecond,
        remote_forward: ->(target : Querious::Otel::ReplicaTarget, _tid : String, _sig : String, _ct : String, _body : Bytes) {
          if target.node_id == fail_node
            raise "node down"
          elsif target.node_id == flaky_node
            c = flaky_attempts.add(1) + 1
            raise "temporary 503" if c == 1
          end
          5_i64
        },
      )

      res = dist.distribute!("acme", "traces", Bytes[1_u8, 2_u8], partition_key: "trace-42")
      res.quorum_met?.should be_true
      res.acked_replicas.should eq(2)
      res.required_quorum.should eq(2)
      res.events_accepted.should eq(5_i64)
      res.failed_nodes.has_key?(fail_node).should be_true
      dist.replica_retries.should be >= 1_i64
      dist.quorum_succeeded.should eq(1_i64)

      # Case 2: 2 remote failures without local fallback -> QuorumFailedError!
      fail_dist = Querious::Otel::OtlpDistributor.new(
        route_replicas: router,
        replication_factor: 3,
        max_retries: 0,
        allow_local_fallback: false,
        remote_forward: ->(target : Querious::Otel::ReplicaTarget, _tid : String, _sig : String, _ct : String, _body : Bytes) {
          raise "down" unless target.node_id == r1[2].node_id
          3_i64
        },
      )
      expect_raises(Querious::Otel::QuorumFailedError) do
        fail_dist.distribute!("acme", "traces", Bytes[1_u8], partition_key: "trace-42")
      end
      fail_dist.quorum_failed.should eq(1_i64)

      # Case 3: Local fallback when 1/3 remote acks -> local adds 2nd ack to satisfy quorum=2!
      local_calls = Atomic(Int32).new(0)
      fb_dist = Querious::Otel::OtlpDistributor.new(
        route_replicas: router,
        replication_factor: 3,
        max_retries: 0,
        allow_local_fallback: true,
        remote_forward: ->(target : Querious::Otel::ReplicaTarget, _tid : String, _sig : String, _ct : String, _body : Bytes) {
          raise "down" unless target.node_id == r1[2].node_id
          4_i64
        },
        local_ingest: ->(_tid : String, _sig : String, _ct : String, _body : Bytes) {
          local_calls.add(1)
          4_i64
        },
      )
      fb_res = fb_dist.distribute!("acme", "traces", Bytes[1_u8], partition_key: "trace-42")
      fb_res.quorum_met?.should be_true
      fb_res.local_fallback_used?.should be_true
      fb_res.acked_replicas.should eq(2)
      local_calls.get.should eq(1)
      fb_dist.local_fallbacks.should eq(1_i64)

      # Case 4: Empty peer ring -> local fallback handles standalone write cleanly!
      empty_dist = Querious::Otel::OtlpDistributor.new(
        route_replicas: ->(_t : String, _s : String, _k : String, _rf : Int32) { [] of Querious::Otel::ReplicaTarget },
        replication_factor: 3,
        local_ingest: ->(_tid : String, _sig : String, _ct : String, _body : Bytes) { 7_i64 },
      )
      standalone = empty_dist.distribute!("acme", "logs", Bytes[9_u8])
      standalone.quorum_met?.should be_true
      standalone.local_fallback_used?.should be_true
      standalone.events_accepted.should eq(7_i64)
    end

    it "bounds PromQL HttpApiHandler POST form body size (HTTP 413) and sends Authorization + X-Querious-Replica-Forward in OtlpDistributor#http_forward" do
      with_checked_pool do |pool|
        # 1. PromQL::HttpApiHandler bounded POST body read
        session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        engine = Querious::Otel::PromQL::Engine.new(session)
        handler = Querious::Otel::PromQL::HttpApiHandler.new(engine, max_body_bytes: 32_i64)
        handler.max_body_bytes.should eq(32_i64)

        # Oversized POST body (> 32 bytes) -> HTTP 413 Payload Too Large!
        big_body = "query=" + ("x" * 100)
        io_big = IO::Memory.new
        req_big = HTTP::Request.new(
          "POST",
          "/api/v1/query",
          headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"},
          body: big_body,
        )
        res_big = HTTP::Server::Response.new(io_big)
        handler.handle?(req_big, res_big, tenant_id: "acme").should be_true
        res_big.close
        io_big.rewind
        parsed_big = HTTP::Client::Response.from_io(io_big)
        parsed_big.status_code.should eq(413)

        # Small valid POST body (<= 32 bytes) -> HTTP 200 OK!
        small_body = "query=42"
        io_ok = IO::Memory.new
        req_ok = HTTP::Request.new(
          "POST",
          "/api/v1/query",
          headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"},
          body: small_body,
        )
        res_ok = HTTP::Server::Response.new(io_ok)
        handler.handle?(req_ok, res_ok, tenant_id: "acme").should be_true
        res_ok.close
        io_ok.rewind
        parsed_ok = HTTP::Client::Response.from_io(io_ok)
        parsed_ok.status_code.should eq(200)
      end

      # 2. OtlpDistributor#http_forward sends Authorization: Bearer and X-Querious-Replica-Forward: 1
      captured_headers = [] of HTTP::Headers
      srv = HTTP::Server.new do |ctx|
        captured_headers << ctx.request.headers.dup
        ctx.request.body.try(&.gets_to_end)
        ctx.response.status = HTTP::Status::OK
        ctx.response.print("{}")
      end
      addr = srv.bind_tcp("127.0.0.1", 0)
      spawn { srv.listen rescue nil }
      Fiber.yield

      begin
        target = Querious::Otel::ReplicaTarget.new("ingester-remote", "http://127.0.0.1:#{addr.port}")
        router = ->(_t : String, _s : String, _k : String, _rf : Int32) { [target] }

        # With auth_token configured
        auth_dist = Querious::Otel::OtlpDistributor.new(
          route_replicas: router,
          replication_factor: 1,
          max_retries: 0,
          allow_local_fallback: false,
          auth_token: "cluster-secret-42",
        )
        res1 = auth_dist.distribute!("acme", "traces", Bytes[1_u8, 2_u8, 3_u8])
        res1.quorum_met?.should be_true
        captured_headers.size.should eq(1)
        captured_headers[0]["Authorization"]?.should eq("Bearer cluster-secret-42")
        captured_headers[0]["X-Querious-Replica-Forward"]?.should eq("1")
        captured_headers[0]["X-Scope-OrgID"]?.should eq("acme")

        # Without auth_token: omits Authorization, still sends X-Querious-Replica-Forward: 1
        no_auth_dist = Querious::Otel::OtlpDistributor.new(
          route_replicas: router,
          replication_factor: 1,
          max_retries: 0,
          allow_local_fallback: false,
        )
        res2 = no_auth_dist.distribute!("beta", "logs", Bytes[9_u8])
        res2.quorum_met?.should be_true
        captured_headers.size.should eq(2)
        captured_headers[1]["Authorization"]?.should be_nil
        captured_headers[1]["X-Querious-Replica-Forward"]?.should eq("1")
        captured_headers[1]["X-Scope-OrgID"]?.should eq("beta")
      ensure
        srv.close rescue nil
      end
    end
  end
end
