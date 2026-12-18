require "./spec_helper"

describe "SeriesStore Inverted Label Matchers (=, !=, =~, !~)" do
  it "accelerates regex, negation, and empty-matching regexes with exact PromQL semantics" do
    store = Querious::Otel::SeriesStore.new(max_series_per_tenant: 50_000_i64)
    base_ns = 1_700_000_000_000_000_000_i64

    # Insert 2,000 series across 20 services, 50 hosts, 3 envs, and an optional `region` label on half the series
    2_000.times do |i|
      svc = "svc-#{i % 20}"
      host = "host-#{(i % 50).to_s.rjust(2, '0')}"
      env = (i % 3 == 0) ? "prod" : ((i % 3 == 1) ? "staging" : "dev")
      attrs = if i.even?
                %({"env":"#{env}","host":"#{host}","region":"us-east","pod":"pod-#{i}"})
              else
                %({"env":"#{env}","host":"#{host}","pod":"pod-#{i}"})
              end
      pt = Querious::Otel::OtelMetricPoint.new(
        time_unix_nano: base_ns + i.to_i64,
        service_name: svc,
        name: "http_requests_total",
        metric_type: "sum",
        value: 1.0,
        attributes_json: attrs,
        resource_attributes_json: "{}",
        resource_id: "res-#{i % 5}",
        tenant_id: "acme",
      )
      store.record(pt).should be_true
    end

    sess = Querious::Session.new
    engine = Querious::Otel::PromQL::Engine.new(sess, series_store: store)
    all = store.series_for_tenant("acme")

    selectors = [
      %{http_requests_total{host=~"host-0[1-5]"}},
      %{{host=~"host-0[1-3]",env!="dev"}},
      %{http_requests_total{env!~"dev|staging",host=~"host-1.*"}},
      %{http_requests_total{region=~".*"}},          # matches empty string (missing label) too!
      %{http_requests_total{region=~"us-east|"}},     # matches both "us-east" and missing label!
      %{http_requests_total{region=""}},              # matches ONLY series without region!
      %{http_requests_total{region!=""}},             # matches ONLY series WITH region!
      %{http_requests_total{region!~"us-.*"}},        # matches series without region!
      %{http_requests_total{region!~""}},             # matches ONLY series WITH region!
    ]

    selectors.each do |sel_str|
      actual = engine.series([sel_str], tenant_id: "acme")
      # Compare against brute-force reference evaluation over all 2,000 series
      ast = Querious::Otel::PromQL::Parser.parse(sel_str).as(Querious::Otel::PromQL::VectorSelector)
      expected = all.select do |entry|
        lbls = entry.cached_labels
        ok = ast.metric_name.empty? || lbls["__name__"]? == ast.metric_name
        ok && ast.matchers.all?(&.matches?(lbls))
      end
      actual.size.should eq(expected.size), "Mismatch for selector #{sel_str}: actual=#{actual.size} expected=#{expected.size}"
    end
  end
end
