require "./spec_helper"

private def call_promql_http(
  handler : QueryFlow::Otel::PromQL::HttpApiHandler,
  resource : String,
  tenant_id : String? = nil,
  method : String = "GET",
  body : String? = nil,
  content_type : String? = nil,
) : {HTTP::Status, JSON::Any}
  io = IO::Memory.new
  headers = HTTP::Headers.new
  headers["Content-Type"] = content_type if content_type
  req = HTTP::Request.new(method, resource, headers: headers, body: body)
  res = HTTP::Server::Response.new(io)
  handled = handler.handle?(req, res, tenant_id: tenant_id)
  handled.should be_true
  res.close
  parsed_res = HTTP::Client::Response.from_io(IO::Memory.new(io.to_s))
  {parsed_res.status, JSON.parse(parsed_res.body)}
end

describe "PromQL & Grafana Prometheus Datasource Compliance" do
  describe "GET /api/v1/metadata" do
    it "returns Prometheus metadata JSON with optional metric, limit, limit_per_metric, and tenant scoping" do
      with_checked_pool do |pool|
        base_ns = 1_700_000_000_000_000_000_i64
        points = [
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: base_ns,
            service_name: "api",
            name: "alpha_requests_total",
            metric_type: "sum",
            value: 10.0,
            attributes_json: %({"service":"api"}),
            tenant_id: "acme",
          ),
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: base_ns,
            service_name: "api",
            name: "beta_latency_seconds",
            metric_type: "gauge",
            value: 0.25,
            attributes_json: %({"service":"api"}),
            tenant_id: "acme",
          ),
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: base_ns,
            service_name: "worker",
            name: "gamma_queue_depth",
            metric_type: "gauge",
            value: 5.0,
            attributes_json: %({"service":"worker"}),
            tenant_id: "beta",
          ),
        ]

        store = QueryFlow::Otel::SeriesStore.new
        points.each { |pt| store.record(pt) }

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session, series_store: store)
          handler = QueryFlow::Otel::PromQL::HttpApiHandler.new(engine)

          # All metrics for tenant acme
          status, json = call_promql_http(handler, "/api/v1/metadata", tenant_id: "acme")
          status.should eq(HTTP::Status::OK)
          json["status"].as_s.should eq("success")
          data = json["data"].as_h
          data.keys.sort.should eq(["alpha_requests_total", "beta_latency_seconds"])
          entry = data["alpha_requests_total"].as_a[0].as_h
          entry["type"].as_s.should eq("gauge")
          entry["help"].as_s.should eq("")
          entry["unit"].as_s.should eq("")

          # Filtered by ?metric=...
          status, json = call_promql_http(handler, "/api/v1/metadata?metric=beta_latency_seconds", tenant_id: "acme")
          status.should eq(HTTP::Status::OK)
          json["data"].as_h.keys.should eq(["beta_latency_seconds"])

          # Unknown metric -> empty object
          status, json = call_promql_http(handler, "/api/v1/metadata?metric=nonexistent", tenant_id: "acme")
          status.should eq(HTTP::Status::OK)
          json["data"].as_h.should be_empty

          # Capped by ?limit=1
          status, json = call_promql_http(handler, "/api/v1/metadata?limit=1", tenant_id: "acme")
          status.should eq(HTTP::Status::OK)
          json["data"].as_h.size.should eq(1)

          # limit_per_metric=0
          status, json = call_promql_http(handler, "/api/v1/metadata?limit_per_metric=0", tenant_id: "acme")
          status.should eq(HTTP::Status::OK)
          json["data"]["alpha_requests_total"].as_a.should be_empty

          # Invalid limit -> 400 bad_data
          status, json = call_promql_http(handler, "/api/v1/metadata?limit=abc", tenant_id: "acme")
          status.should eq(HTTP::Status::BAD_REQUEST)
          json["status"].as_s.should eq("error")
          json["errorType"].as_s.should eq("bad_data")

          # Tenant isolation: beta only sees gamma_queue_depth
          status, json = call_promql_http(handler, "/api/v1/metadata", tenant_id: "beta")
          status.should eq(HTTP::Status::OK)
          json["data"].as_h.keys.should eq(["gamma_queue_depth"])
        ensure
          batch.release
        end
      end
    end
  end

  describe "Top-K & Bottom-K Aggregators" do
    it "evaluates topk and bottomk with and without by/without grouping while preserving labels and ignoring NaN" do
      with_checked_pool do |pool|
        base_ns = 1_700_000_000_000_000_000_i64
        eval_t = base_ns.to_f64 / 1_000_000_000.0
        points = [
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "cpu_usage", value: 80.0, attributes_json: %({"service":"api","instance":"a1"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "cpu_usage", value: 25.0, attributes_json: %({"service":"api","instance":"a2"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "cpu_usage", value: Float64::NAN, attributes_json: %({"service":"api","instance":"a_nan"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "web", name: "cpu_usage", value: 60.0, attributes_json: %({"service":"web","instance":"w1"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "web", name: "cpu_usage", value: 15.0, attributes_json: %({"service":"web","instance":"w2"})),
        ]

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)

          # Global topk(2, cpu_usage) -> 80 (a1), 60 (w1), preserving __name__ & instance labels
          top2 = engine.query_instant("topk(2, cpu_usage)", eval_t)
          top2.size.should eq(2)
          top2.map(&.value).should eq([80.0, 60.0])
          top2[0].labels["__name__"].should eq("cpu_usage")
          top2[0].labels["instance"].should eq("a1")
          top2[1].labels["instance"].should eq("w1")

          # Global bottomk(2, cpu_usage) -> 15 (w2), 25 (a2) (NaN ignored!)
          bot2 = engine.query_instant("bottomk(2, cpu_usage)", eval_t)
          bot2.size.should eq(2)
          bot2.map(&.value).should eq([15.0, 25.0])
          bot2[0].labels["instance"].should eq("w2")
          bot2[1].labels["instance"].should eq("a2")

          # Prefix grouping: topk by (service) (1, cpu_usage) -> a1 (80), w1 (60)
          top_by_pre = engine.query_instant("topk by (service) (1, cpu_usage)", eval_t)
          top_by_pre.size.should eq(2)
          by_svc = top_by_pre.to_h { |s| {s.labels["service"], {s.labels["instance"], s.value}} }
          by_svc["api"].should eq({"a1", 80.0})
          by_svc["web"].should eq({"w1", 60.0})

          # Postfix grouping: topk(1, cpu_usage) by (service)
          top_by_post = engine.query_instant("topk(1, cpu_usage) by (service)", eval_t)
          top_by_post.size.should eq(2)
          by_svc_post = top_by_post.to_h { |s| {s.labels["service"], {s.labels["instance"], s.value}} }
          by_svc_post["api"].should eq({"a1", 80.0})
          by_svc_post["web"].should eq({"w1", 60.0})

          # Postfix without grouping: bottomk(1, cpu_usage) without (instance)
          bot_without = engine.query_instant("bottomk(1, cpu_usage) without (instance)", eval_t)
          bot_without.size.should eq(2)
          by_svc_bot = bot_without.to_h { |s| {s.labels["service"], {s.labels["instance"], s.value}} }
          by_svc_bot["api"].should eq({"a2", 25.0})
          by_svc_bot["web"].should eq({"w2", 15.0})

          # k <= 0 returns empty
          engine.query_instant("topk(0, cpu_usage)", eval_t).should be_empty
        ensure
          batch.release
        end
      end
    end
  end

  describe "Binary Operator Vector Matching Modifiers & Set Operators" do
    it "supports on(), ignoring(), group_left(), group_right(), bool, ^, and, or, unless" do
      with_checked_pool do |pool|
        base_ns = 1_700_000_000_000_000_000_i64
        eval_t = base_ns.to_f64 / 1_000_000_000.0
        points = [
          # req_count has (service, path)
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "req_count", value: 100.0, attributes_json: %({"service":"api","path":"/users"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "req_count", value: 50.0, attributes_json: %({"service":"api","path":"/orders"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "web", name: "req_count", value: 20.0, attributes_json: %({"service":"web","path":"/"})),
          # svc_weight has (service, tier) - one per service
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "svc_weight", value: 2.0, attributes_json: %({"service":"api","tier":"gold"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "web", name: "svc_weight", value: 4.0, attributes_json: %({"service":"web","tier":"silver"})),
          # pair_a and pair_b for 1:1 on/ignoring
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "pair_a", value: 10.0, attributes_json: %({"service":"api","role":"primary","env":"prod"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "pair_b", value: 3.0, attributes_json: %({"service":"api","role":"secondary","env":"prod"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "db", name: "pair_b", value: 7.0, attributes_json: %({"service":"db","role":"secondary","env":"prod"})),
        ]

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)

          # 1. One-to-one with `on(service)`
          res_on = engine.query_instant("pair_a + on(service) pair_b", eval_t)
          res_on.size.should eq(1)
          res_on[0].value.should be_close(13.0, 1e-6)
          res_on[0].labels.should eq({"service" => "api"})

          # 2. One-to-one with `ignoring(role)`
          res_ign = engine.query_instant("pair_a - ignoring(role) pair_b", eval_t)
          res_ign.size.should eq(1)
          res_ign[0].value.should be_close(7.0, 1e-6)
          res_ign[0].labels["service"].should eq("api")
          res_ign[0].labels["env"].should eq("prod")
          res_ign[0].labels.has_key?("role").should be_false
          res_ign[0].labels.has_key?("__name__").should be_false

          # 3. Many-to-one with `on(service) group_left(tier)`
          res_gl = engine.query_instant("req_count / on(service) group_left(tier) svc_weight", eval_t)
          res_gl.size.should eq(3)
          gl_map = res_gl.to_h { |s| {s.labels["path"], {s.labels["tier"], s.value}} }
          gl_map["/users"].should eq({"gold", 50.0})
          gl_map["/orders"].should eq({"gold", 25.0})
          gl_map["/"].should eq({"silver", 5.0})

          # 4. Many-to-one `group_left` without parens: `req_count * on(service) group_left svc_weight`
          res_gl_noparen = engine.query_instant("req_count * on(service) group_left svc_weight", eval_t)
          res_gl_noparen.size.should eq(3)
          gl_np_map = res_gl_noparen.to_h { |s| {s.labels["path"], s.value} }
          gl_np_map["/users"].should be_close(200.0, 1e-6)
          gl_np_map["/orders"].should be_close(100.0, 1e-6)
          gl_np_map["/"].should be_close(80.0, 1e-6)

          # 5. One-to-many with `on(service) group_right(tier)`
          res_gr = engine.query_instant("svc_weight * on(service) group_right(tier) req_count", eval_t)
          res_gr.size.should eq(3)
          gr_map = res_gr.to_h { |s| {s.labels["path"], {s.labels["tier"], s.value}} }
          gr_map["/users"].should eq({"gold", 200.0})
          gr_map["/orders"].should eq({"gold", 100.0})
          gr_map["/"].should eq({"silver", 80.0})

          # 6. Power operator `^` (right-associative: 2 ^ 3 ^ 2 == 512)
          engine.query_instant("2 ^ 3 ^ 2", eval_t)[0].value.should be_close(512.0, 1e-6)
          engine.query_instant("-2 ^ 2", eval_t)[0].value.should be_close(-4.0, 1e-6)

          # 7. Comparison filtering and `bool` modifier
          gt_filt = engine.query_instant("req_count > 40", eval_t)
          gt_filt.size.should eq(2)
          gt_filt.all? { |s| s.labels["__name__"] == "req_count" }.should be_true

          # Scalar on left filtering returns vector value, not scalar
          lt_left = engine.query_instant("40 < req_count", eval_t)
          lt_left.size.should eq(2)
          lt_left.map(&.value).sort.should eq([50.0, 100.0])

          # `bool` modifier returns 1.0 / 0.0 and drops __name__
          gt_bool = engine.query_instant("req_count > bool 40", eval_t)
          gt_bool.size.should eq(3)
          gt_bool.all? { |s| !s.labels.has_key?("__name__") }.should be_true
          bool_map = gt_bool.to_h { |s| {s.labels["path"], s.value} }
          bool_map["/users"].should eq(1.0)
          bool_map["/orders"].should eq(1.0)
          bool_map["/"].should eq(0.0)

          # Vector-to-vector comparison with `bool` + `on(service)`
          cmp_bool = engine.query_instant("pair_a > bool on(service) pair_b", eval_t)
          cmp_bool.size.should eq(1)
          cmp_bool[0].value.should eq(1.0)

          # 8. Set operators: `and`, `unless`, `or`
          res_and = engine.query_instant("pair_b and on(service) pair_a", eval_t)
          res_and.size.should eq(1)
          res_and[0].labels["service"].should eq("api")
          res_and[0].value.should eq(3.0)

          res_unless = engine.query_instant("pair_b unless on(service) pair_a", eval_t)
          res_unless.size.should eq(1)
          res_unless[0].labels["service"].should eq("db")
          res_unless[0].value.should eq(7.0)

          res_or = engine.query_instant("pair_a or on(service) pair_b", eval_t)
          res_or.size.should eq(2)
          or_map = res_or.to_h { |s| {s.labels["service"], s.value} }
          or_map["api"].should eq(10.0) # from LHS pair_a
          or_map["db"].should eq(7.0)   # unmatched from RHS pair_b

          # Idiomatic Grafana fallback: missing_metric or vector(0)
          fallback = engine.query_instant("missing_metric or vector(0)", eval_t)
          fallback.size.should eq(1)
          fallback[0].value.should eq(0.0)
        ensure
          batch.release
        end
      end
    end
  end

  describe "Standard PromQL Functions (Instant & Range)" do
    it "evaluates absent, clamp*, abs, round, ceil, floor, sgn, sqrt, ln, log2, log10, exp, scalar, vector, sort, sort_desc, and histogram_quantile edge cases" do
      with_checked_pool do |pool|
        base_ns = 1_700_000_000_000_000_000_i64
        eval_t = base_ns.to_f64 / 1_000_000_000.0
        points = [
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "temp_c", value: -3.7, attributes_json: %({"zone":"a"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "temp_c", value: 0.0, attributes_json: %({"zone":"b"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "temp_c", value: 16.0, attributes_json: %({"zone":"c"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "single_val", value: 42.0, attributes_json: %({"service":"api"})),
          # Empty histogram buckets (total == 0 -> NaN)
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "empty_hist_bucket", value: 0.0, attributes_json: %({"le":"0.5"})),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: base_ns, service_name: "api", name: "empty_hist_bucket", value: 0.0, attributes_json: %({"le":"+Inf"})),
        ]

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)

          # absent() on missing metric carries equality matchers (not __name__ or !=)
          abs_miss = engine.query_instant(%(absent(no_such_metric{env="prod", region="us-east", status!="500"})), eval_t)
          abs_miss.size.should eq(1)
          abs_miss[0].value.should eq(1.0)
          abs_miss[0].labels.should eq({"env" => "prod", "region" => "us-east"})

          # absent() on existing metric returns empty vector
          engine.query_instant("absent(single_val)", eval_t).should be_empty

          # clamp, clamp_min, clamp_max
          clamped = engine.query_instant("clamp(temp_c, 0, 10)", eval_t).to_h { |s| {s.labels["zone"], s.value} }
          clamped["a"].should eq(0.0)
          clamped["b"].should eq(0.0)
          clamped["c"].should eq(10.0)
          engine.query_instant("clamp(temp_c, 10, 0)", eval_t).should be_empty

          cmin = engine.query_instant("clamp_min(temp_c, -1)", eval_t).to_h { |s| {s.labels["zone"], s.value} }
          cmin["a"].should eq(-1.0)
          cmin["c"].should eq(16.0)

          cmax = engine.query_instant("clamp_max(temp_c, 5)", eval_t).to_h { |s| {s.labels["zone"], s.value} }
          cmax["a"].should eq(-3.7)
          cmax["c"].should eq(5.0)

          # abs, ceil, floor, round, sgn
          engine.query_instant(%(abs(temp_c{zone="a"})), eval_t)[0].value.should be_close(3.7, 1e-6)
          engine.query_instant(%(ceil(temp_c{zone="a"})), eval_t)[0].value.should eq(-3.0)
          engine.query_instant(%(floor(temp_c{zone="a"})), eval_t)[0].value.should eq(-4.0)
          engine.query_instant(%(round(temp_c{zone="a"})), eval_t)[0].value.should eq(-4.0)
          engine.query_instant(%(round(temp_c{zone="a"}, 0.5)), eval_t)[0].value.should be_close(-3.5, 1e-6)
          engine.query_instant(%(round(single_val, 10)), eval_t)[0].value.should eq(40.0)

          sgns = engine.query_instant("sgn(temp_c)", eval_t).to_h { |s| {s.labels["zone"], s.value} }
          sgns["a"].should eq(-1.0)
          sgns["b"].should eq(0.0)
          sgns["c"].should eq(1.0)

          # sqrt, ln, log2, log10, exp
          engine.query_instant(%(sqrt(temp_c{zone="c"})), eval_t)[0].value.should be_close(4.0, 1e-6)
          engine.query_instant(%(sqrt(temp_c{zone="a"})), eval_t)[0].value.nan?.should be_true
          engine.query_instant(%(log2(temp_c{zone="c"})), eval_t)[0].value.should be_close(4.0, 1e-6)
          engine.query_instant(%(log10(vector(1000))), eval_t)[0].value.should be_close(3.0, 1e-6)
          engine.query_instant(%(ln(exp(vector(2.5)))), eval_t)[0].value.should be_close(2.5, 1e-6)

          # scalar() & vector()
          engine.query_instant("scalar(single_val)", eval_t)[0].value.should eq(42.0)
          engine.query_instant("scalar(temp_c)", eval_t)[0].value.nan?.should be_true
          engine.query_instant("scalar(missing_metric)", eval_t)[0].value.nan?.should be_true
          engine.query_instant(%(temp_c{zone="b"} + scalar(single_val)), eval_t)[0].value.should eq(42.0)

          # sort & sort_desc preserve labels
          sorted = engine.query_instant("sort(temp_c)", eval_t)
          sorted.map(&.value).should eq([-3.7, 0.0, 16.0])
          sorted[0].labels["__name__"].should eq("temp_c")

          sorted_desc = engine.query_instant("sort_desc(temp_c)", eval_t)
          sorted_desc.map(&.value).should eq([16.0, 0.0, -3.7])

          # histogram_quantile on empty buckets -> NaN
          hq_empty = engine.query_instant("histogram_quantile(0.95, empty_hist_bucket)", eval_t)
          hq_empty.size.should eq(1)
          hq_empty[0].value.nan?.should be_true
        ensure
          batch.release
        end
      end
    end

    it "evaluates range-vector functions (*_over_time, quantile_over_time, changes, resets, deriv, predict_linear)" do
      with_checked_pool do |pool|
        base_s = 1_700_000_000_i64
        sec = 1_000_000_000_i64
        # Series `gauge_m`: linear 10, 20, 30, 40 at t = 0, 60, 120, 180s
        # Series `counter_m`: 10, 20, 20, 5, 15 at t = 0, 30, 60, 90, 120s (3 changes, 1 reset)
        points = [
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 0) * sec, service_name: "api", name: "gauge_m", value: 10.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 60) * sec, service_name: "api", name: "gauge_m", value: 20.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 120) * sec, service_name: "api", name: "gauge_m", value: 30.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 180) * sec, service_name: "api", name: "gauge_m", value: 40.0),

          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 0) * sec, service_name: "api", name: "counter_m", value: 10.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 30) * sec, service_name: "api", name: "counter_m", value: 20.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 60) * sec, service_name: "api", name: "counter_m", value: 20.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 90) * sec, service_name: "api", name: "counter_m", value: 5.0),
          QueryFlow::Otel::OtelMetricPoint.new(time_unix_nano: (base_s + 120) * sec, service_name: "api", name: "counter_m", value: 15.0),
        ]

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)
          eval_t = (base_s + 180).to_f64

          engine.query_instant("avg_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(25.0, 1e-6)
          engine.query_instant("min_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(10.0, 1e-6)
          engine.query_instant("max_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(40.0, 1e-6)
          engine.query_instant("sum_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(100.0, 1e-6)
          engine.query_instant("count_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(4.0, 1e-6)
          engine.query_instant("last_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(40.0, 1e-6)
          engine.query_instant("present_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(1.0, 1e-6)

          # Population stddev of [10, 20, 30, 40] = sqrt(125) ~= 11.1803398875
          engine.query_instant("stddev_over_time(gauge_m[3m])", eval_t)[0].value.should be_close(Math.sqrt(125.0), 1e-6)

          # quantile_over_time(0.5, [10, 20, 30, 40]) = 25.0; q=0.75 -> 32.5
          engine.query_instant("quantile_over_time(0.5, gauge_m[3m])", eval_t)[0].value.should be_close(25.0, 1e-6)
          engine.query_instant("quantile_over_time(0.75, gauge_m[3m])", eval_t)[0].value.should be_close(32.5, 1e-6)

          # changes & resets on counter_m at t = base + 120s
          eval_c = (base_s + 120).to_f64
          engine.query_instant("changes(counter_m[2m])", eval_c)[0].value.should be_close(3.0, 1e-6)
          engine.query_instant("resets(counter_m[2m])", eval_c)[0].value.should be_close(1.0, 1e-6)

          # deriv of linear y = 10 + (1/6)*t -> slope = 1/6 per second
          engine.query_instant("deriv(gauge_m[3m])", eval_t)[0].value.should be_close(1.0 / 6.0, 1e-6)

          # predict_linear 60s ahead of t=180 (value=40, slope=10/60s) -> 50.0
          engine.query_instant("predict_linear(gauge_m[3m], 60)", eval_t)[0].value.should be_close(50.0, 1e-6)
        ensure
          batch.release
        end
      end
    end
  end

  describe "offset, @ Modifiers, and Subqueries" do
    it "evaluates offset, negative offset, @ timestamp, and subqueries across instant and range queries" do
      with_checked_pool do |pool|
        base_s = 1_700_000_000_i64
        sec = 1_000_000_000_i64
        # Counter samples every 30s:
        # t+0:   0
        # t+30:  30  (rate over 30s = 1.0/s)
        # t+60:  60  (rate over 1m  = 1.0/s)
        # t+90:  120 (rate over 1m  = (120-30)/60 = 1.5/s)
        # t+120: 210 (rate over 1m  = (210-60)/60 = 2.5/s)
        # t+150: 240 (rate over 1m  = (240-120)/60 = 2.0/s)
        samples = [
          {0_i64, 0.0},
          {30_i64, 30.0},
          {60_i64, 60.0},
          {90_i64, 120.0},
          {120_i64, 210.0},
          {150_i64, 240.0},
        ]
        points = samples.map do |(dt, val)|
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: (base_s + dt) * sec,
            service_name: "api",
            name: "prom_http_requests_total",
            metric_type: "sum",
            value: val,
            attributes_json: %({"service":"api"}),
          )
        end

        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])

        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)
          eval_t = (base_s + 120).to_f64

          # 1. Instant vector selector with `offset 1m`
          off1 = engine.query_instant("prom_http_requests_total offset 1m", eval_t)
          off1.size.should eq(1)
          off1[0].value.should be_close(60.0, 1e-6)
          off1[0].timestamp_sec.should be_close(eval_t, 1e-6) # stamped at original eval_t!

          # 2. Difference vs offset: current(210) - offset 1m(60) = 150
          diff = engine.query_instant("prom_http_requests_total - prom_http_requests_total offset 1m", eval_t)
          diff.size.should eq(1)
          diff[0].value.should be_close(150.0, 1e-6)

          # 3. Negative offset: `offset -30s` looks forward to t+150 (240)
          neg_off = engine.query_instant("prom_http_requests_total offset -30s", eval_t)
          neg_off.size.should eq(1)
          neg_off[0].value.should be_close(240.0, 1e-6)

          # 4. `@ <timestamp>` modifier (and combined with offset)
          at_res = engine.query_instant("prom_http_requests_total @ #{base_s + 90}", eval_t)
          at_res.size.should eq(1)
          at_res[0].value.should be_close(120.0, 1e-6)
          at_res[0].timestamp_sec.should be_close(eval_t, 1e-6)

          at_off = engine.query_instant("prom_http_requests_total @ #{base_s + 90} offset 30s", eval_t)
          at_off[0].value.should be_close(60.0, 1e-6)

          # 5. Matrix selector with `offset 30s`: rate at t+90 over 1m = (120 - 30)/60 = 1.5
          mat_off = engine.query_instant("rate(prom_http_requests_total[1m] offset 30s)", eval_t)
          mat_off.size.should eq(1)
          mat_off[0].value.should be_close(1.5, 1e-6)

          # 6. Subquery: max_over_time(rate(prom_http_requests_total[1m])[2m:30s]) at t+120
          # Subquery steps: t+0(empty), t+30(1.0), t+60(1.0), t+90(1.5), t+120(2.5) -> max = 2.5
          sub_max = engine.query_instant("max_over_time(rate(prom_http_requests_total[1m])[2m:30s])", eval_t)
          sub_max.size.should eq(1)
          sub_max[0].value.should be_close(2.5, 1e-6)

          sub_avg = engine.query_instant("avg_over_time(rate(prom_http_requests_total[1m])[2m:30s])", eval_t)
          sub_avg[0].value.should be_close(1.5, 1e-6)

          # 7. Subquery with default step `[2m:]` (60s): steps t+0(empty), t+60(1.0), t+120(2.5) -> avg = 1.75
          sub_def = engine.query_instant("avg_over_time(rate(prom_http_requests_total[1m])[2m:])", eval_t)
          sub_def.size.should eq(1)
          sub_def[0].value.should be_close(1.75, 1e-6)

          # 8. Subquery with `offset 30s`: evaluates over [t-30, t+90] -> max = 1.5
          sub_off = engine.query_instant("max_over_time(rate(prom_http_requests_total[1m])[2m:30s] offset 30s)", eval_t)
          sub_off.size.should eq(1)
          sub_off[0].value.should be_close(1.5, 1e-6)

          # 9. Subquery inside query_range (verifies cursor isolation across outer range steps)
          rng_sub = engine.query_range(
            "max_over_time(rate(prom_http_requests_total[1m])[1m:30s])",
            (base_s + 90).to_f64,
            (base_s + 150).to_f64,
            30.0,
          )
          rng_sub.size.should eq(1)
          # t+90: steps [t+30(1.0), t+60(1.0), t+90(1.5)] -> 1.5
          # t+120: steps [t+60(1.0), t+90(1.5), t+120(2.5)] -> 2.5
          # t+150: steps [t+90(1.5), t+120(2.5), t+150(2.0)] -> 2.5
          rng_sub[0].values.map(&.[1]).should eq([1.5, 2.5, 2.5])
        ensure
          batch.release
        end
      end
    end

    it "formats whole-number floats without trailing .0 in PromQL HTTP JSON responses (including > bool)" do
      with_checked_pool do |pool|
        base_s = 1_700_000_000_i64
        points = [
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: base_s * 1_000_000_000_i64,
            service_name: "svc",
            name: "set_a",
            metric_type: "gauge",
            value: 80.0,
            attributes_json: %({"env":"prod"}),
          ),
          QueryFlow::Otel::OtelMetricPoint.new(
            time_unix_nano: base_s * 1_000_000_000_i64,
            service_name: "svc",
            name: "set_a",
            metric_type: "gauge",
            value: 30.0,
            attributes_json: %({"env":"staging"}),
          ),
        ]
        session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
        batch = QueryFlow::Otel::OtelBatchEncoder.encode_metrics(points, pool)
        session.register_batches("otel_metrics", QueryFlow::Otel::METRICS_SCHEMA, [batch])
        begin
          engine = QueryFlow::Otel::PromQL::Engine.new(session)
          http_api = QueryFlow::Otel::PromQL::HttpApiHandler.new(engine)

          status, parsed = call_promql_http(
            http_api,
            "/api/v1/query",
            method: "POST",
            body: "query=set_a+%3E+bool+50&time=#{base_s}",
            content_type: "application/x-www-form-urlencoded",
          )
          status.should eq(HTTP::Status::OK)
          parsed["status"].as_s.should eq("success")
          results = parsed["data"]["result"].as_a
          by_env = {} of String => String
          results.each do |item|
            by_env[item["metric"]["env"].as_s] = item["value"][1].as_s
          end
          by_env["prod"].should eq("1")
          by_env["staging"].should eq("0")
        ensure
          batch.release
        end
      end
    end
  end
end
