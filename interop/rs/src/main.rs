use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyVal;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::exemplar::Value as ExemplarVal;
use opentelemetry_proto::tonic::metrics::v1::exponential_histogram_data_point::Buckets;
use opentelemetry_proto::tonic::metrics::v1::metric::Data as MetricData;
use opentelemetry_proto::tonic::metrics::v1::number_data_point::Value as NumberVal;
use opentelemetry_proto::tonic::metrics::v1::summary_data_point::ValueAtQuantile;
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Exemplar, ExponentialHistogram, ExponentialHistogramDataPoint, Gauge,
    Histogram, HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
    Summary, SummaryDataPoint,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::span::{Event, Link};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use serde_json::json;

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn kv_str(k: &str, v: &str) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: Some(AnyValue {
            value: Some(AnyVal::StringValue(v.to_string())),
        }),
    }
}

fn kv_int(k: &str, v: i64) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: Some(AnyValue {
            value: Some(AnyVal::IntValue(v)),
        }),
    }
}

fn kv_double(k: &str, v: f64) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: Some(AnyValue {
            value: Some(AnyVal::DoubleValue(v)),
        }),
    }
}

fn kv_bool(k: &str, v: bool) -> KeyValue {
    KeyValue {
        key: k.to_string(),
        value: Some(AnyValue {
            value: Some(AnyVal::BoolValue(v)),
        }),
    }
}

fn attrs_to_map(kvs: &[KeyValue]) -> BTreeMap<String, AnyVal> {
    let mut m = BTreeMap::new();
    for kv in kvs {
        if let Some(av) = &kv.value {
            if let Some(v) = &av.value {
                m.insert(kv.key.clone(), v.clone());
            }
        }
    }
    m
}

fn assert_str_attr(map: &BTreeMap<String, AnyVal>, key: &str, expected: &str) -> Result<()> {
    match map.get(key) {
        Some(AnyVal::StringValue(s)) if s == expected => Ok(()),
        other => bail!("attr {key:?}: expected StringValue({expected:?}), got {other:?}"),
    }
}

fn assert_int_attr(map: &BTreeMap<String, AnyVal>, key: &str, expected: i64) -> Result<()> {
    match map.get(key) {
        Some(AnyVal::IntValue(v)) if *v == expected => Ok(()),
        other => bail!("attr {key:?}: expected IntValue({expected}), got {other:?}"),
    }
}

fn assert_double_attr(map: &BTreeMap<String, AnyVal>, key: &str, expected: f64) -> Result<()> {
    match map.get(key) {
        Some(AnyVal::DoubleValue(v)) if (*v - expected).abs() < 1e-12 => Ok(()),
        other => bail!("attr {key:?}: expected DoubleValue({expected}), got {other:?}"),
    }
}

fn assert_bool_attr(map: &BTreeMap<String, AnyVal>, key: &str, expected: bool) -> Result<()> {
    match map.get(key) {
        Some(AnyVal::BoolValue(v)) if *v == expected => Ok(()),
        other => bail!("attr {key:?}: expected BoolValue({expected}), got {other:?}"),
    }
}

fn verify_crystal(dir: &Path) -> Result<()> {
    // 1. Verify traces.pb
    let traces_bytes = fs::read(dir.join("traces.pb")).context("reading traces.pb")?;
    let trace_req = ExportTraceServiceRequest::decode(traces_bytes.as_slice())
        .context("decoding Crystal ExportTraceServiceRequest")?;

    if trace_req.resource_spans.len() != 1 {
        bail!(
            "expected 1 ResourceSpans, got {}",
            trace_req.resource_spans.len()
        );
    }
    let rs = &trace_req.resource_spans[0];
    let res_attrs = attrs_to_map(&rs.resource.as_ref().context("missing resource")?.attributes);
    assert_str_attr(&res_attrs, "service.name", "checkout-api")?;
    assert_str_attr(&res_attrs, "deployment.environment", "production")?;
    assert_str_attr(&res_attrs, "host.arch", "arm64")?;
    if rs.schema_url != "https://opentelemetry.io/schemas/1.26.0" {
        bail!("unexpected resource schema_url: {:?}", rs.schema_url);
    }

    if rs.scope_spans.len() != 1 {
        bail!("expected 1 ScopeSpans, got {}", rs.scope_spans.len());
    }
    let ss = &rs.scope_spans[0];
    let scope = ss.scope.as_ref().context("missing trace scope")?;
    if scope.name != "queryflow.http" || scope.version != "2.1.0" {
        bail!("unexpected trace scope: {scope:?}");
    }
    if ss.spans.len() != 2 {
        bail!("expected 2 spans, got {}", ss.spans.len());
    }

    let root = &ss.spans[0];
    let child = &ss.spans[1];
    if hex_encode(&root.trace_id) != "0102030405060708090a0b0c0d0e0f10" {
        bail!("root trace_id mismatch: {}", hex_encode(&root.trace_id));
    }
    if hex_encode(&root.span_id) != "1112131415161718" {
        bail!("root span_id mismatch: {}", hex_encode(&root.span_id));
    }
    if !root.parent_span_id.is_empty() {
        bail!("expected empty root parent_span_id");
    }
    if root.trace_state != "rojo=00f067aa0ba902b7" {
        bail!("root trace_state mismatch: {:?}", root.trace_state);
    }
    if root.name != "POST /checkout" || root.kind != 2 {
        bail!("root name/kind mismatch: {:?} / {}", root.name, root.kind);
    }
    if root.start_time_unix_nano != 1_700_000_000_000_000_000
        || root.end_time_unix_nano != 1_700_000_000_045_000_000
    {
        bail!(
            "root timestamps mismatch: {}..{}",
            root.start_time_unix_nano,
            root.end_time_unix_nano
        );
    }
    if root.flags != 257 {
        bail!("root flags mismatch: {}", root.flags);
    }
    let root_attrs = attrs_to_map(&root.attributes);
    assert_str_attr(&root_attrs, "http.request.method", "POST")?;
    assert_int_attr(&root_attrs, "http.response.status_code", 201)?;
    assert_double_attr(&root_attrs, "cart.total", 149.95)?;
    assert_bool_attr(&root_attrs, "cart.express", true)?;

    if root.events.len() != 1 {
        bail!("expected 1 event on root span, got {}", root.events.len());
    }
    let ev = &root.events[0];
    if ev.name != "payment.authorized" || ev.time_unix_nano != 1_700_000_000_020_000_000 {
        bail!("root event mismatch: {ev:?}");
    }
    let ev_attrs = attrs_to_map(&ev.attributes);
    assert_str_attr(&ev_attrs, "provider", "stripe")?;

    if root.links.len() != 1 {
        bail!("expected 1 link on root span, got {}", root.links.len());
    }
    let lk = &root.links[0];
    if hex_encode(&lk.trace_id) != "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        || hex_encode(&lk.span_id) != "b0b1b2b3b4b5b6b7"
        || lk.trace_state != "congo=t61rcWkgMzE"
        || lk.flags != 1
    {
        bail!("root link mismatch: {lk:?}");
    }
    let lk_attrs = attrs_to_map(&lk.attributes);
    assert_str_attr(&lk_attrs, "link.reason", "retry")?;

    let root_status = root.status.as_ref().context("missing root status")?;
    if root_status.code != 1 || root_status.message != "created" {
        bail!("root status mismatch: {root_status:?}");
    }

    if hex_encode(&child.parent_span_id) != "1112131415161718"
        || hex_encode(&child.span_id) != "2122232425262728"
        || child.name != "SELECT inventory"
        || child.kind != 3
    {
        bail!("child span mismatch: {child:?}");
    }
    let child_status = child.status.as_ref().context("missing child status")?;
    if child_status.code != 2 || child_status.message != "lock timeout" {
        bail!("child status mismatch: {child_status:?}");
    }

    // 2. Verify logs.pb
    let logs_bytes = fs::read(dir.join("logs.pb")).context("reading logs.pb")?;
    let logs_req = ExportLogsServiceRequest::decode(logs_bytes.as_slice())
        .context("decoding Crystal ExportLogsServiceRequest")?;

    if logs_req.resource_logs.len() != 1 {
        bail!(
            "expected 1 ResourceLogs, got {}",
            logs_req.resource_logs.len()
        );
    }
    let rl = &logs_req.resource_logs[0];
    let log_res_attrs = attrs_to_map(&rl.resource.as_ref().context("missing log resource")?.attributes);
    assert_str_attr(&log_res_attrs, "service.name", "billing-worker")?;
    assert_str_attr(&log_res_attrs, "service.version", "4.2.0")?;
    let sl = &rl.scope_logs[0];
    let log_scope = sl.scope.as_ref().context("missing log scope")?;
    if log_scope.name != "queryflow.logger" || log_scope.version != "1.0.0" {
        bail!("unexpected log scope: {log_scope:?}");
    }
    if sl.log_records.len() != 2 {
        bail!("expected 2 log records, got {}", sl.log_records.len());
    }

    let l0 = &sl.log_records[0];
    if l0.time_unix_nano != 1_700_000_010_000_000_000
        || l0.observed_time_unix_nano != 1_700_000_010_000_500_000
        || l0.severity_number != 17
        || l0.severity_text != "ERROR"
        || l0.event_name != "invoice.failed"
        || l0.flags != 1
        || hex_encode(&l0.trace_id) != "0102030405060708090a0b0c0d0e0f10"
        || hex_encode(&l0.span_id) != "2122232425262728"
    {
        bail!("log[0] metadata mismatch: {l0:?}");
    }
    match l0.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(AnyVal::StringValue(s)) if s == "card declined for order #99" => {}
        other => bail!("log[0] body mismatch: {other:?}"),
    }
    let l0_attrs = attrs_to_map(&l0.attributes);
    assert_int_attr(&l0_attrs, "order.id", 99)?;
    assert_bool_attr(&l0_attrs, "retryable", false)?;

    let l1 = &sl.log_records[1];
    if l1.severity_number != 9 || l1.severity_text != "INFO" {
        bail!("log[1] severity mismatch: {l1:?}");
    }
    match l1.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(AnyVal::KvlistValue(kvl)) => {
            let bmap = attrs_to_map(&kvl.values);
            assert_str_attr(&bmap, "action", "reconcile")?;
            assert_int_attr(&bmap, "processed", 42)?;
        }
        other => bail!("log[1] expected KvlistValue body, got {other:?}"),
    }

    // 3. Verify metrics.pb
    let metrics_bytes = fs::read(dir.join("metrics.pb")).context("reading metrics.pb")?;
    let metrics_req = ExportMetricsServiceRequest::decode(metrics_bytes.as_slice())
        .context("decoding Crystal ExportMetricsServiceRequest")?;

    if metrics_req.resource_metrics.len() != 1 {
        bail!(
            "expected 1 ResourceMetrics, got {}",
            metrics_req.resource_metrics.len()
        );
    }
    let rm = &metrics_req.resource_metrics[0];
    let m_res_attrs = attrs_to_map(&rm.resource.as_ref().context("missing metric resource")?.attributes);
    assert_str_attr(&m_res_attrs, "service.name", "edge-proxy")?;
    assert_str_attr(&m_res_attrs, "cloud.region", "us-east-1")?;

    let sm = &rm.scope_metrics[0];
    let m_scope = sm.scope.as_ref().context("missing metric scope")?;
    if m_scope.name != "queryflow.metrics" || m_scope.version != "0.9.0" {
        bail!("unexpected metric scope: {m_scope:?}");
    }
    if sm.metrics.len() != 3 {
        bail!("expected 3 metrics, got {}", sm.metrics.len());
    }

    let mut found_gauge = false;
    let mut found_sum = false;
    let mut found_hist = false;

    for m in &sm.metrics {
        match m.name.as_str() {
            "system.cpu.utilization" => {
                found_gauge = true;
                if m.unit != "1" || m.description != "CPU utilization ratio" {
                    bail!("gauge metadata mismatch: {m:?}");
                }
                let Some(MetricData::Gauge(g)) = &m.data else {
                    bail!("expected Gauge data for {}", m.name);
                };
                if g.data_points.len() != 1 {
                    bail!("expected 1 gauge datapoint");
                }
                let dp = &g.data_points[0];
                if dp.time_unix_nano != 1_700_000_020_000_000_000 {
                    bail!("gauge timestamp mismatch: {}", dp.time_unix_nano);
                }
                match dp.value {
                    Some(NumberVal::AsDouble(v)) if (v - 0.725).abs() < 1e-12 => {}
                    other => bail!("gauge value mismatch: {other:?}"),
                }
                let dp_attrs = attrs_to_map(&dp.attributes);
                assert_str_attr(&dp_attrs, "cpu.mode", "user")?;
                if dp.exemplars.len() != 1 {
                    bail!("expected 1 gauge exemplar");
                }
                let ex = &dp.exemplars[0];
                if hex_encode(&ex.trace_id) != "0102030405060708090a0b0c0d0e0f10"
                    || hex_encode(&ex.span_id) != "1112131415161718"
                {
                    bail!("gauge exemplar ids mismatch: {ex:?}");
                }
            }
            "http.server.requests" => {
                found_sum = true;
                if m.unit != "{req}" {
                    bail!("sum unit mismatch: {:?}", m.unit);
                }
                let Some(MetricData::Sum(s)) = &m.data else {
                    bail!("expected Sum data for {}", m.name);
                };
                if s.aggregation_temporality != AggregationTemporality::Cumulative as i32
                    || !s.is_monotonic
                {
                    bail!(
                        "sum temporality/monotonic mismatch: {} / {}",
                        s.aggregation_temporality,
                        s.is_monotonic
                    );
                }
                let dp = &s.data_points[0];
                match dp.value {
                    Some(NumberVal::AsDouble(v)) if (v - 142.0).abs() < 1e-12 => {}
                    other => bail!("sum value mismatch: {other:?}"),
                }
                let dp_attrs = attrs_to_map(&dp.attributes);
                assert_str_attr(&dp_attrs, "http.route", "/v1/orders")?;
                assert_int_attr(&dp_attrs, "http.status_code", 200)?;
            }
            "http.server.duration" => {
                found_hist = true;
                if m.unit != "ms" {
                    bail!("histogram unit mismatch: {:?}", m.unit);
                }
                let Some(MetricData::Histogram(h)) = &m.data else {
                    bail!("expected Histogram data for {}", m.name);
                };
                if h.aggregation_temporality != AggregationTemporality::Cumulative as i32 {
                    bail!("histogram temporality mismatch: {}", h.aggregation_temporality);
                }
                let dp = &h.data_points[0];
                if dp.count != 10
                    || dp.sum != Some(245.5)
                    || dp.min != Some(1.25)
                    || dp.max != Some(98.75)
                    || dp.bucket_counts != vec![2, 5, 2, 1]
                    || dp.explicit_bounds != vec![10.0, 50.0, 100.0]
                {
                    bail!("histogram datapoint mismatch: {dp:?}");
                }
                let dp_attrs = attrs_to_map(&dp.attributes);
                assert_str_attr(&dp_attrs, "http.method", "GET")?;
            }
            other => bail!("unexpected metric name: {other:?}"),
        }
    }

    if !found_gauge || !found_sum || !found_hist {
        bail!("missing metric type: gauge={found_gauge}, sum={found_sum}, hist={found_hist}");
    }

    let report = json!({
        "command": "verify-crystal",
        "status": "ok",
        "spans_verified": ss.spans.len(),
        "logs_verified": sl.log_records.len(),
        "metrics_verified": sm.metrics.len(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn generate_rust(dir: &Path) -> Result<()> {
    // 1. Generate rust_traces.pb
    let trace_req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![
                    kv_str("service.name", "rust-ingestor"),
                    kv_str("service.namespace", "analytics"),
                    kv_int("host.cpu.count", 16),
                ],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "opentelemetry.rust.test".to_string(),
                    version: "0.31.0".to_string(),
                    attributes: vec![kv_str("scope.tag", "interop")],
                    ..Default::default()
                }),
                spans: vec![
                    Span {
                        trace_id: hex_decode("fedcba98765432100123456789abcdef"),
                        span_id: hex_decode("0011223344556677"),
                        trace_state: "vendor=rust-ok".to_string(),
                        parent_span_id: vec![],
                        flags: 1,
                        name: "grpc.ingest".to_string(),
                        kind: 2, // SERVER
                        start_time_unix_nano: 1_710_000_000_000_000_000,
                        end_time_unix_nano: 1_710_000_000_080_000_000,
                        attributes: vec![
                            kv_str("rpc.system", "grpc"),
                            kv_int("rpc.grpc.status_code", 0),
                            kv_double("payload.ratio", 0.875),
                            kv_bool("compressed", true),
                        ],
                        dropped_attributes_count: 1,
                        events: vec![Event {
                            time_unix_nano: 1_710_000_000_030_000_000,
                            name: "batch.decoded".to_string(),
                            attributes: vec![kv_int("batch.rows", 2048)],
                            dropped_attributes_count: 0,
                        }],
                        dropped_events_count: 0,
                        links: vec![Link {
                            trace_id: hex_decode("101112131415161718191a1b1c1d1e1f"),
                            span_id: hex_decode("8899aabbccddeeff"),
                            trace_state: "upstream=1".to_string(),
                            attributes: vec![kv_str("link.type", "follows_from")],
                            dropped_attributes_count: 0,
                            flags: 3,
                        }],
                        dropped_links_count: 0,
                        status: Some(Status {
                            message: "accepted".to_string(),
                            code: 1, // OK
                        }),
                    },
                    Span {
                        trace_id: hex_decode("fedcba98765432100123456789abcdef"),
                        span_id: hex_decode("7766554433221100"),
                        trace_state: String::new(),
                        parent_span_id: hex_decode("0011223344556677"),
                        flags: 1,
                        name: "wal.append".to_string(),
                        kind: 1, // INTERNAL
                        start_time_unix_nano: 1_710_000_000_035_000_000,
                        end_time_unix_nano: 1_710_000_000_070_000_000,
                        attributes: vec![kv_int("wal.bytes", 65536)],
                        status: Some(Status {
                            message: "disk full".to_string(),
                            code: 2, // ERROR
                        }),
                        ..Default::default()
                    },
                ],
                schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
            }],
            schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
        }],
    };
    fs::write(dir.join("rust_traces.pb"), trace_req.encode_to_vec())
        .context("writing rust_traces.pb")?;

    // 2. Generate rust_logs.pb
    let logs_req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![
                    kv_str("service.name", "rust-scheduler"),
                    kv_str("k8s.pod.name", "sched-0"),
                ],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope {
                    name: "rust.log.bridge".to_string(),
                    version: "1.4.2".to_string(),
                    ..Default::default()
                }),
                log_records: vec![
                    LogRecord {
                        time_unix_nano: 1_710_000_100_000_000_000,
                        observed_time_unix_nano: 1_710_000_100_001_000_000,
                        severity_number: 13, // WARN
                        severity_text: "WARN".to_string(),
                        body: Some(AnyValue {
                            value: Some(AnyVal::StringValue(
                                "compaction queue depth high".to_string(),
                            )),
                        }),
                        attributes: vec![
                            kv_int("queue.depth", 512),
                            kv_str("shard", "s-04"),
                        ],
                        dropped_attributes_count: 2,
                        flags: 1,
                        trace_id: hex_decode("fedcba98765432100123456789abcdef"),
                        span_id: hex_decode("0011223344556677"),
                        event_name: "compaction.backpressure".to_string(),
                    },
                    LogRecord {
                        time_unix_nano: 1_710_000_200_000_000_000,
                        observed_time_unix_nano: 1_710_000_200_000_250_000,
                        severity_number: 9, // INFO
                        severity_text: "INFO".to_string(),
                        body: Some(AnyValue {
                            value: Some(AnyVal::KvlistValue(KeyValueList {
                                values: vec![
                                    kv_str("phase", "flush"),
                                    kv_int("segments", 7),
                                    KeyValue {
                                        key: "tags".to_string(),
                                        value: Some(AnyValue {
                                            value: Some(AnyVal::ArrayValue(ArrayValue {
                                                values: vec![
                                                    AnyValue {
                                                        value: Some(AnyVal::StringValue(
                                                            "fast".to_string(),
                                                        )),
                                                    },
                                                    AnyValue {
                                                        value: Some(AnyVal::IntValue(3)),
                                                    },
                                                ],
                                            })),
                                        }),
                                    },
                                ],
                            })),
                        }),
                        attributes: vec![kv_bool("async", true)],
                        ..Default::default()
                    },
                ],
                schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
            }],
            schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
        }],
    };
    fs::write(dir.join("rust_logs.pb"), logs_req.encode_to_vec())
        .context("writing rust_logs.pb")?;

    // 3. Generate rust_metrics.pb (Gauge double+int, Sum, Histogram, ExponentialHistogram, Summary)
    let metrics_req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![
                    kv_str("service.name", "rust-telemetry"),
                    kv_str("cloud.provider", "gcp"),
                ],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: "rust.meter".to_string(),
                    version: "3.0.1".to_string(),
                    ..Default::default()
                }),
                metrics: vec![
                    Metric {
                        name: "memory.usage".to_string(),
                        description: "Heap memory bytes".to_string(),
                        unit: "By".to_string(),
                        metadata: vec![kv_str("owner", "core")],
                        data: Some(MetricData::Gauge(Gauge {
                            data_points: vec![
                                NumberDataPoint {
                                    attributes: vec![kv_str("pool", "arena")],
                                    start_time_unix_nano: 1_710_000_000_000_000_000,
                                    time_unix_nano: 1_710_000_060_000_000_000,
                                    value: Some(NumberVal::AsInt(8_388_608)),
                                    exemplars: vec![],
                                    flags: 0,
                                },
                                NumberDataPoint {
                                    attributes: vec![kv_str("pool", "cache")],
                                    start_time_unix_nano: 1_710_000_000_000_000_000,
                                    time_unix_nano: 1_710_000_060_000_000_000,
                                    value: Some(NumberVal::AsDouble(4_194_304.5)),
                                    exemplars: vec![],
                                    flags: 0,
                                },
                            ],
                        })),
                    },
                    Metric {
                        name: "rpc.requests".to_string(),
                        description: "Total RPC requests".to_string(),
                        unit: "{req}".to_string(),
                        metadata: vec![],
                        data: Some(MetricData::Sum(Sum {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![kv_str("method", "Query")],
                                start_time_unix_nano: 1_710_000_000_000_000_000,
                                time_unix_nano: 1_710_000_060_000_000_000,
                                value: Some(NumberVal::AsInt(9001)),
                                exemplars: vec![],
                                flags: 0,
                            }],
                            aggregation_temporality: AggregationTemporality::Delta as i32,
                            is_monotonic: true,
                        })),
                    },
                    Metric {
                        name: "query.latency".to_string(),
                        description: "SQL query latency".to_string(),
                        unit: "ms".to_string(),
                        metadata: vec![],
                        data: Some(MetricData::Histogram(Histogram {
                            data_points: vec![HistogramDataPoint {
                                attributes: vec![kv_str("engine", "queryflow")],
                                start_time_unix_nano: 1_710_000_000_000_000_000,
                                time_unix_nano: 1_710_000_060_000_000_000,
                                count: 15,
                                sum: Some(312.5),
                                bucket_counts: vec![3, 7, 4, 1],
                                explicit_bounds: vec![5.0, 25.0, 100.0],
                                exemplars: vec![Exemplar {
                                    filtered_attributes: vec![kv_str("tenant", "acme")],
                                    time_unix_nano: 1_710_000_055_000_000_000,
                                    value: Some(ExemplarVal::AsDouble(42.25)),
                                    span_id: hex_decode("0011223344556677"),
                                    trace_id: hex_decode("fedcba98765432100123456789abcdef"),
                                }],
                                flags: 0,
                                min: Some(0.5),
                                max: Some(120.0),
                            }],
                            aggregation_temporality: AggregationTemporality::Cumulative as i32,
                        })),
                    },
                    Metric {
                        name: "rpc.duration.exp".to_string(),
                        description: "Exponential histogram latency".to_string(),
                        unit: "s".to_string(),
                        metadata: vec![],
                        data: Some(MetricData::ExponentialHistogram(ExponentialHistogram {
                            data_points: vec![ExponentialHistogramDataPoint {
                                attributes: vec![kv_str("route", "/query")],
                                start_time_unix_nano: 1_710_000_000_000_000_000,
                                time_unix_nano: 1_710_000_060_000_000_000,
                                count: 20,
                                sum: Some(12.5),
                                scale: -2,
                                zero_count: 3,
                                positive: Some(Buckets {
                                    offset: -1,
                                    bucket_counts: vec![5, 8, 4],
                                }),
                                negative: Some(Buckets {
                                    offset: 0,
                                    bucket_counts: vec![],
                                }),
                                flags: 0,
                                exemplars: vec![],
                                min: Some(0.01),
                                max: Some(3.5),
                                zero_threshold: 0.001,
                            }],
                            aggregation_temporality: AggregationTemporality::Cumulative as i32,
                        })),
                    },
                    Metric {
                        name: "gc.pause.summary".to_string(),
                        description: "GC pause quantiles".to_string(),
                        unit: "ms".to_string(),
                        metadata: vec![],
                        data: Some(MetricData::Summary(Summary {
                            data_points: vec![SummaryDataPoint {
                                attributes: vec![kv_str("gen", "major")],
                                start_time_unix_nano: 1_710_000_000_000_000_000,
                                time_unix_nano: 1_710_000_060_000_000_000,
                                count: 100,
                                sum: 450.0,
                                quantile_values: vec![
                                    ValueAtQuantile {
                                        quantile: 0.5,
                                        value: 3.2,
                                    },
                                    ValueAtQuantile {
                                        quantile: 0.99,
                                        value: 18.7,
                                    },
                                ],
                                flags: 0,
                            }],
                        })),
                    },
                ],
                schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
            }],
            schema_url: "https://opentelemetry.io/schemas/1.27.0".to_string(),
        }],
    };
    fs::write(dir.join("rust_metrics.pb"), metrics_req.encode_to_vec())
        .context("writing rust_metrics.pb")?;

    let report = json!({
        "command": "generate-rust",
        "status": "ok",
        "files": ["rust_traces.pb", "rust_logs.pb", "rust_metrics.pb"],
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        bail!("usage: otel_interop_rs <verify-crystal|generate-rust> <dir>");
    }
    let dir = Path::new(&args[2]);
    match args[1].as_str() {
        "verify-crystal" => verify_crystal(dir),
        "generate-rust" => generate_rust(dir),
        other => bail!("unknown subcommand: {other}"),
    }
}
