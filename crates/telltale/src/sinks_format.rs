//! Wire-format encoders and payload compression for external event sinks
//! (REQ: OBS-006, OBS-010, T59.2, ADR-292).
//!
//! All encoders build target wire payloads directly from typed [`SinkEvent`] values without an
//! intermediate JSON parse round-trip, using only crates already linked into `telltale`
//! (`serde_json`, `miniz_oxide`, `zstd`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};
use telltale_api::model::QueryRow;
use telltale_config::{SinkCompression, SinkConfig, SinkFormat, SinkStream};

/// A resolved event emitted into one or more external sinks.
#[derive(Debug, Clone)]
pub(crate) enum SinkEvent {
    Query {
        row: QueryRow,
        blocked: bool,
        trace_id: String,
    },
    Audit(AuditSinkEvent),
    Anomaly(AnomalySinkEvent),
    Annotation(AnnotationSinkEvent),
    Test(TestSinkEvent),
}

/// Tamper-evident admin/auth audit entry (already redacted by `secret_fields::hide_audit`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditSinkEvent {
    pub(crate) stream: &'static str,
    pub(crate) seq: u64,
    pub(crate) time: String,
    pub(crate) ts_unix_micros: u64,
    pub(crate) node: String,
    pub(crate) actor: String,
    pub(crate) actor_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) remote: Option<String>,
    pub(crate) action: String,
    pub(crate) target: String,
    pub(crate) detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) chain_hash: String,
}

/// Behavioral device anomaly finding.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnomalySinkEvent {
    pub(crate) stream: &'static str,
    pub(crate) time: String,
    pub(crate) ts_unix_micros: u64,
    pub(crate) node: String,
    pub(crate) kind: String,
    pub(crate) client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) domain: Option<String>,
    pub(crate) window_secs: u32,
    pub(crate) observed: f64,
    pub(crate) baseline: f64,
    pub(crate) spread: f64,
    pub(crate) threshold: f64,
    pub(crate) detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) muted_by: Option<String>,
}

/// Operational change marker / annotation.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnnotationSinkEvent {
    pub(crate) stream: &'static str,
    pub(crate) time: String,
    pub(crate) ts_unix_micros: u64,
    pub(crate) node: String,
    pub(crate) kind: String,
    pub(crate) summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) actor: Option<String>,
}

/// Synthetic connectivity test event (used by `POST /api/v1/telemetry/sinks/{name}/test`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TestSinkEvent {
    pub(crate) stream: &'static str,
    pub(crate) time: String,
    pub(crate) ts_unix_micros: u64,
    pub(crate) node: String,
    pub(crate) message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QueryJson<'a> {
    stream: &'static str,
    #[serde(flatten)]
    row: &'a QueryRow,
    #[serde(skip_serializing_if = "str::is_empty")]
    trace_id: &'a str,
}

impl SinkEvent {
    /// Stream classification (`None` only for synthetic test events).
    pub(crate) const fn stream(&self) -> Option<SinkStream> {
        match self {
            Self::Query { .. } => Some(SinkStream::Queries),
            Self::Audit(_) => Some(SinkStream::Audit),
            Self::Anomaly(_) => Some(SinkStream::Anomalies),
            Self::Annotation(_) => Some(SinkStream::Annotations),
            Self::Test(_) => None,
        }
    }

    pub(crate) const fn stream_label(&self) -> &'static str {
        match self {
            Self::Query { .. } => "queries",
            Self::Audit(_) => "audit",
            Self::Anomaly(_) => "anomalies",
            Self::Annotation(_) => "annotations",
            Self::Test(_) => "test",
        }
    }

    pub(crate) const fn syslog_msgid(&self) -> &'static str {
        match self {
            Self::Query { .. } => "query",
            Self::Audit(_) => "audit",
            Self::Anomaly(_) => "anomaly",
            Self::Annotation(_) => "annotation",
            Self::Test(_) => "test",
        }
    }

    pub(crate) fn time_rfc3339(&self) -> &str {
        match self {
            Self::Query { row, .. } => &row.time,
            Self::Audit(e) => &e.time,
            Self::Anomaly(e) => &e.time,
            Self::Annotation(e) => &e.time,
            Self::Test(e) => &e.time,
        }
    }

    pub(crate) const fn ts_unix_micros(&self) -> u64 {
        match self {
            Self::Query { row, .. } => row.ts_unix_micros,
            Self::Audit(e) => e.ts_unix_micros,
            Self::Anomaly(e) => e.ts_unix_micros,
            Self::Annotation(e) => e.ts_unix_micros,
            Self::Test(e) => e.ts_unix_micros,
        }
    }

    /// RFC 5424 severity code (4=Warning, 5=Notice, 6=Informational).
    pub(crate) const fn syslog_severity(&self) -> u8 {
        match self {
            Self::Query { blocked, .. } => {
                if *blocked {
                    5
                } else {
                    6
                }
            }
            Self::Audit(_) => 5,
            Self::Anomaly(_) => 4,
            Self::Annotation(_) | Self::Test(_) => 6,
        }
    }

    /// Serializes this event as one canonical JSON object (no trailing newline).
    pub(crate) fn to_json_string(&self) -> Option<String> {
        match self {
            Self::Query { row, trace_id, .. } => serde_json::to_string(&QueryJson {
                stream: "queries",
                row,
                trace_id,
            })
            .ok(),
            Self::Audit(e) => serde_json::to_string(e).ok(),
            Self::Anomaly(e) => serde_json::to_string(e).ok(),
            Self::Annotation(e) => serde_json::to_string(e).ok(),
            Self::Test(e) => serde_json::to_string(e).ok(),
        }
    }

    /// Serializes this event into a `serde_json::Value` (for envelopes such as Splunk HEC).
    pub(crate) fn to_json_value(&self) -> Option<Value> {
        match self {
            Self::Query { row, trace_id, .. } => serde_json::to_value(QueryJson {
                stream: "queries",
                row,
                trace_id,
            })
            .ok(),
            Self::Audit(e) => serde_json::to_value(e).ok(),
            Self::Anomaly(e) => serde_json::to_value(e).ok(),
            Self::Annotation(e) => serde_json::to_value(e).ok(),
            Self::Test(e) => serde_json::to_value(e).ok(),
        }
    }
}

/// Formats lowercase hex bytes without extra crate dependencies.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes the deterministic 32-hex-char trace ID matching OTLP traces and OpenMetrics exemplars.
pub(crate) fn query_trace_id(row: &QueryRow) -> String {
    let id =
        telltale_telemetry::event::trace_id(row.ts_unix_micros, &row.client, &row.qtype, &row.name);
    hex_lower(&id)
}

/// Content-Type header for a webhook sink format.
pub(crate) const fn webhook_content_type(format: SinkFormat) -> &'static str {
    match format {
        SinkFormat::JsonLines | SinkFormat::SplunkHec | SinkFormat::ElasticBulk => {
            "application/x-ndjson"
        }
        SinkFormat::JsonArray | SinkFormat::OtlpLogs | SinkFormat::Loki | SinkFormat::Json => {
            "application/json"
        }
        SinkFormat::Cef => "text/plain",
    }
}

/// REQ: OBS-010 (T59.2, ADR-292) — compresses a webhook payload with gzip (RFC 1952 via
/// `miniz_oxide` + `archive::crc32`) or zstd, returning `(bytes, optional Content-Encoding)`.
pub(crate) fn compress_payload(
    compression: SinkCompression,
    raw: Vec<u8>,
) -> Result<(Vec<u8>, Option<&'static str>), String> {
    match compression {
        SinkCompression::None => Ok((raw, None)),
        SinkCompression::Gzip => {
            let compressed = miniz_oxide::deflate::compress_to_vec(&raw, 6);
            let mut out = Vec::with_capacity(10 + compressed.len() + 8);
            // RFC 1952 gzip header: ID1, ID2, CM=deflate, FLG=0, MTIME=0, XFL=0, OS=unknown
            out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
            out.extend_from_slice(&compressed);
            out.extend_from_slice(&crate::archive::crc32(&raw).to_le_bytes());
            #[allow(clippy::cast_possible_truncation)] // RFC 1952 ISIZE is len mod 2^32
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            Ok((out, Some("gzip")))
        }
        SinkCompression::Zstd => {
            let out = zstd::bulk::compress(&raw, 3).map_err(|e| format!("zstd compress: {e}"))?;
            Ok((out, Some("zstd")))
        }
    }
}

/// Encodes one RFC 5424 syslog message (`<PRI>1 TIME HOST telltale - MSGID - PAYLOAD`).
pub(crate) fn syslog_message_with_msgid(
    facility: u8,
    severity: u8,
    time: &str,
    host: &str,
    msgid: &str,
    payload: &str,
) -> String {
    let pri = u16::from(facility) * 8 + u16::from(severity.min(7));
    let host: String = host
        .chars()
        .filter(char::is_ascii_graphic)
        .take(255)
        .collect();
    let host = if host.is_empty() {
        "-".to_owned()
    } else {
        host
    };
    format!("<{pri}>1 {time} {host} telltale - {msgid} - {payload}")
}

/// Escapes a CEF header field (`\` and `|`, replacing newlines with spaces).
fn cef_escape_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a CEF extension value (`\`, `=`, newlines).
fn cef_escape_ext(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn push_cef_kv(ext: &mut String, key: &str, val: &str) {
    if val.is_empty() {
        return;
    }
    if !ext.is_empty() {
        ext.push(' ');
    }
    ext.push_str(key);
    ext.push('=');
    ext.push_str(&cef_escape_ext(val));
}

/// REQ: OBS-010 (T59.2, ADR-292) — encodes a [`SinkEvent`] as Common Event Format (CEF:0).
pub(crate) fn cef_payload(ev: &SinkEvent) -> String {
    let ver = crate::build_info::VERSION;
    let mut ext = String::with_capacity(192);
    let (class_id, name, sev) = match ev {
        SinkEvent::Query { row, blocked, .. } => {
            push_cef_kv(&mut ext, "src", &row.client);
            if let Some(cn) = &row.client_name {
                push_cef_kv(&mut ext, "shost", cn);
            }
            push_cef_kv(&mut ext, "qname", &row.name);
            push_cef_kv(&mut ext, "qtype", &row.qtype);
            push_cef_kv(&mut ext, "act", &row.status);
            push_cef_kv(&mut ext, "proto", &row.proto);
            if let Some(rc) = &row.rcode {
                push_cef_kv(&mut ext, "outcome", rc);
            }
            if let Some(g) = &row.group {
                push_cef_kv(&mut ext, "cs1Label", "group");
                push_cef_kv(&mut ext, "cs1", g);
            }
            if let Some(l) = &row.list {
                push_cef_kv(&mut ext, "cs2Label", "list");
                push_cef_kv(&mut ext, "cs2", l);
            }
            if let Some(r) = &row.rule {
                push_cef_kv(&mut ext, "cs3Label", "rule");
                push_cef_kv(&mut ext, "cs3", r);
            }
            if let Some(u) = &row.upstream {
                push_cef_kv(&mut ext, "dst", u);
            }
            if let Some(n) = &row.node {
                push_cef_kv(&mut ext, "dvchost", n);
            }
            let rt_ms = row.ts_unix_micros / 1000;
            let _ = write!(ext, " rt={rt_ms}");
            let class = if *blocked { "dns.blocked" } else { "dns.query" };
            let title = if *blocked {
                "DNS Query Blocked"
            } else {
                "DNS Query"
            };
            (class, title, if *blocked { 5u8 } else { 2u8 })
        }
        SinkEvent::Audit(e) => {
            push_cef_kv(&mut ext, "suser", &e.actor);
            push_cef_kv(&mut ext, "act", &e.action);
            push_cef_kv(&mut ext, "dproc", &e.target);
            if let Some(r) = &e.remote {
                push_cef_kv(&mut ext, "src", r);
            }
            push_cef_kv(&mut ext, "dvchost", &e.node);
            push_cef_kv(&mut ext, "cs1Label", "chainHash");
            push_cef_kv(&mut ext, "cs1", &e.chain_hash);
            push_cef_kv(&mut ext, "msg", &e.detail);
            let _ = write!(ext, " rt={}", e.ts_unix_micros / 1000);
            ("audit", e.action.as_str(), 5)
        }
        SinkEvent::Anomaly(e) => {
            push_cef_kv(&mut ext, "src", &e.client);
            if let Some(d) = &e.domain {
                push_cef_kv(&mut ext, "dhost", d);
            }
            push_cef_kv(&mut ext, "dvchost", &e.node);
            push_cef_kv(&mut ext, "msg", &e.detail);
            let _ = write!(ext, " rt={}", e.ts_unix_micros / 1000);
            ("anomaly", e.kind.as_str(), 7)
        }
        SinkEvent::Annotation(e) => {
            push_cef_kv(&mut ext, "dvchost", &e.node);
            if let Some(a) = &e.actor {
                push_cef_kv(&mut ext, "suser", a);
            }
            push_cef_kv(&mut ext, "msg", &e.summary);
            let _ = write!(ext, " rt={}", e.ts_unix_micros / 1000);
            ("annotation", e.kind.as_str(), 3)
        }
        SinkEvent::Test(e) => {
            push_cef_kv(&mut ext, "dvchost", &e.node);
            push_cef_kv(&mut ext, "msg", &e.message);
            let _ = write!(ext, " rt={}", e.ts_unix_micros / 1000);
            ("test", "TelltaleDNS Sink Test", 1)
        }
    };
    format!(
        "CEF:0|TelltaleDNS|TelltaleDNS|{}|{}|{}|{}|{}",
        cef_escape_header(ver),
        cef_escape_header(class_id),
        cef_escape_header(name),
        sev,
        ext,
    )
}

/// Encodes one syslog event (either RFC 5424 JSON or RFC 5424 CEF).
pub(crate) fn format_syslog_event(c: &SinkConfig, ev: &SinkEvent, host: &str) -> Option<String> {
    let payload = if c.format == SinkFormat::Cef {
        cef_payload(ev)
    } else {
        ev.to_json_string()?
    };
    Some(syslog_message_with_msgid(
        c.facility,
        ev.syslog_severity(),
        ev.time_rfc3339(),
        host,
        ev.syslog_msgid(),
        &payload,
    ))
}

/// Encodes a batch of typed [`SinkEvent`] values into the sink's configured webhook wire format.
pub(crate) fn encode_webhook_batch(
    c: &SinkConfig,
    events: &[Arc<SinkEvent>],
    host: &str,
    resource: Option<&Value>,
) -> String {
    match c.format {
        SinkFormat::JsonLines | SinkFormat::Json | SinkFormat::Cef => {
            let mut out = String::with_capacity(events.len() * 220);
            for e in events {
                if let Some(line) = e.to_json_string() {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            out
        }
        SinkFormat::JsonArray => {
            let mut out = String::with_capacity(events.len() * 220 + 2);
            out.push('[');
            let mut first = true;
            for e in events {
                if let Some(line) = e.to_json_string() {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&line);
                }
            }
            out.push(']');
            out
        }
        SinkFormat::OtlpLogs => encode_otlp_logs(events, host, resource),
        SinkFormat::SplunkHec => encode_splunk_hec(c, events, host),
        SinkFormat::Loki => encode_loki_push(c, events, host),
        SinkFormat::ElasticBulk => encode_elastic_bulk(c, events),
    }
}

/// Splunk HEC `time` field in float epoch seconds (52-bit mantissa keeps microsecond precision).
#[allow(clippy::cast_precision_loss)]
fn splunk_epoch_secs(ts_us: u64) -> f64 {
    ts_us as f64 / 1_000_000.0
}

/// Encodes spilled JSON lines (from `<data_dir>/sinks/<name>.spill`) for webhook replay.
pub(crate) fn encode_webhook_spilled_lines(
    c: &SinkConfig,
    lines: &[String],
    host: &str,
    resource: Option<&Value>,
) -> String {
    match c.format {
        SinkFormat::JsonLines | SinkFormat::Json | SinkFormat::Cef => {
            let mut s = lines.join("\n");
            s.push('\n');
            s
        }
        SinkFormat::JsonArray => format!("[{}]", lines.join(",")),
        SinkFormat::OtlpLogs => {
            let fallback;
            let res = if let Some(r) = resource {
                r
            } else {
                fallback = crate::otlp::resource(host);
                &fallback
            };
            crate::otlp::logs_body(lines, res)
        }
        SinkFormat::SplunkHec => {
            let mut out = String::with_capacity(lines.len() * 280);
            let source = c.source.as_deref().unwrap_or("telltale");
            let sourcetype = c.sourcetype.as_deref().unwrap_or("telltale:dns");
            for l in lines {
                if let Ok(val) = serde_json::from_str::<Value>(l) {
                    let ts_us = val.get("tsUnixMicros").and_then(Value::as_u64).unwrap_or(0);
                    let mut env = json!({
                        "time": splunk_epoch_secs(ts_us),
                        "host": host,
                        "source": source,
                        "sourcetype": sourcetype,
                        "event": val,
                    });
                    if let Some(idx) = &c.index
                        && let Some(obj) = env.as_object_mut()
                    {
                        obj.insert("index".to_owned(), Value::String(idx.to_string()));
                    }
                    if let Ok(s) = serde_json::to_string(&env) {
                        out.push_str(&s);
                        out.push('\n');
                    }
                }
            }
            out
        }
        SinkFormat::Loki => {
            let mut grouped: BTreeMap<String, Vec<[String; 2]>> = BTreeMap::new();
            for l in lines {
                let (stream, ns) = serde_json::from_str::<Value>(l).map_or_else(
                    |_| ("queries".to_owned(), "0".to_owned()),
                    |v| {
                        let st = v
                            .get("stream")
                            .and_then(Value::as_str)
                            .unwrap_or("queries")
                            .to_owned();
                        let ns = v
                            .get("tsUnixMicros")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .saturating_mul(1000)
                            .to_string();
                        (st, ns)
                    },
                );
                grouped.entry(stream).or_default().push([ns, l.clone()]);
            }
            build_loki_payload(c, host, grouped)
        }
        SinkFormat::ElasticBulk => {
            let mut out = String::with_capacity(lines.len() * 280);
            for l in lines {
                let stream = serde_json::from_str::<Value>(l)
                    .ok()
                    .and_then(|v| v.get("stream").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "queries".to_owned());
                let idx = c
                    .index
                    .as_deref()
                    .map_or_else(|| format!("telltale-{stream}"), str::to_owned);
                if let Ok(meta) = serde_json::to_string(&json!({"create": {"_index": idx}})) {
                    out.push_str(&meta);
                    out.push('\n');
                    out.push_str(l);
                    out.push('\n');
                }
            }
            out
        }
    }
}

/// REQ: OBS-006 (T59.2, ADR-292) — OTLP/HTTP JSON logs for all 4 streams (plus traceId on queries).
fn encode_otlp_logs(events: &[Arc<SinkEvent>], host: &str, resource: Option<&Value>) -> String {
    let fallback;
    let res = if let Some(r) = resource {
        r
    } else {
        fallback = crate::otlp::resource(host);
        &fallback
    };
    let records: Vec<Value> = events.iter().map(|e| otlp_log_record(e)).collect();
    json!({"resourceLogs": [{
        "resource": res,
        "scopeLogs": [{"scope": {"name": "telltaledns", "version": crate::build_info::VERSION}, "logRecords": records}],
    }]})
    .to_string()
}

fn otlp_attr(k: &str, v: &str) -> Value {
    json!({"key": k, "value": {"stringValue": v}})
}

fn otlp_query_record(ts_ns: &str, row: &QueryRow, blocked: bool, trace_id: &str) -> Value {
    let mut attrs = Vec::with_capacity(13);
    attrs.push(otlp_attr("telltale.stream", "queries"));
    attrs.push(otlp_attr("dns.question.name", &row.name));
    attrs.push(otlp_attr("dns.question.type", &row.qtype));
    attrs.push(otlp_attr(
        "dns.response_code",
        row.rcode.as_deref().unwrap_or(""),
    ));
    attrs.push(otlp_attr("client.address", &row.client));
    attrs.push(otlp_attr("network.transport", &row.proto));
    attrs.push(otlp_attr("telltale.status", &row.status));
    for (k, v) in [
        ("client.name", row.client_name.as_deref()),
        ("telltale.group", row.group.as_deref()),
        ("telltale.list", row.list.as_deref()),
        ("telltale.rule", row.rule.as_deref()),
        ("telltale.node", row.node.as_deref()),
    ] {
        if let Some(v) = v
            && !v.is_empty()
        {
            attrs.push(otlp_attr(k, v));
        }
    }
    attrs.push(json!({"key": "telltale.duration_ms", "value": {"doubleValue": row.total_ms}}));
    let mut rec = json!({
        "timeUnixNano": ts_ns,
        "observedTimeUnixNano": ts_ns,
        "severityNumber": if blocked { 13 } else { 9 },
        "severityText": if blocked { "WARN" } else { "INFO" },
        "body": {"stringValue": format!("{} {} from {}: {}", row.qtype, row.name, row.client, row.status)},
        "attributes": attrs,
    });
    if !trace_id.is_empty()
        && let Some(obj) = rec.as_object_mut()
    {
        obj.insert("traceId".to_owned(), Value::String(trace_id.to_owned()));
    }
    rec
}

fn otlp_log_record(ev: &SinkEvent) -> Value {
    let ts_ns = ev.ts_unix_micros().saturating_mul(1000).to_string();
    match ev {
        SinkEvent::Query {
            row,
            blocked,
            trace_id,
        } => otlp_query_record(&ts_ns, row, *blocked, trace_id),
        SinkEvent::Audit(e) => {
            let mut attrs = vec![
                otlp_attr("telltale.stream", "audit"),
                otlp_attr("telltale.node", &e.node),
                otlp_attr("enduser.id", &e.actor),
                otlp_attr("telltale.actor_kind", &e.actor_kind),
                otlp_attr("telltale.action", &e.action),
                otlp_attr("telltale.target", &e.target),
                otlp_attr("telltale.chain_hash", &e.chain_hash),
            ];
            if let Some(r) = &e.remote {
                attrs.push(otlp_attr("client.address", r));
            }
            json!({
                "timeUnixNano": ts_ns,
                "observedTimeUnixNano": ts_ns,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {"stringValue": format!("audit {} {} by {}", e.action, e.target, e.actor)},
                "attributes": attrs,
            })
        }
        SinkEvent::Anomaly(e) => {
            let mut attrs = vec![
                otlp_attr("telltale.stream", "anomalies"),
                otlp_attr("telltale.node", &e.node),
                otlp_attr("telltale.anomaly_kind", &e.kind),
                otlp_attr("client.address", &e.client),
            ];
            if let Some(d) = &e.domain {
                attrs.push(otlp_attr("dns.question.name", d));
            }
            json!({
                "timeUnixNano": ts_ns,
                "observedTimeUnixNano": ts_ns,
                "severityNumber": 13,
                "severityText": "WARN",
                "body": {"stringValue": format!("anomaly {} on {}: {}", e.kind, e.client, e.detail)},
                "attributes": attrs,
            })
        }
        SinkEvent::Annotation(e) => {
            let mut attrs = vec![
                otlp_attr("telltale.stream", "annotations"),
                otlp_attr("telltale.node", &e.node),
                otlp_attr("telltale.annotation_kind", &e.kind),
            ];
            if let Some(a) = &e.actor {
                attrs.push(otlp_attr("enduser.id", a));
            }
            json!({
                "timeUnixNano": ts_ns,
                "observedTimeUnixNano": ts_ns,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {"stringValue": e.summary},
                "attributes": attrs,
            })
        }
        SinkEvent::Test(e) => {
            json!({
                "timeUnixNano": ts_ns,
                "observedTimeUnixNano": ts_ns,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {"stringValue": e.message},
                "attributes": [
                    otlp_attr("telltale.stream", "test"),
                    otlp_attr("telltale.node", &e.node),
                ],
            })
        }
    }
}

/// REQ: OBS-010 (T59.2, ADR-292) — Splunk HEC NDJSON envelope batch.
fn encode_splunk_hec(c: &SinkConfig, events: &[Arc<SinkEvent>], host: &str) -> String {
    let mut out = String::with_capacity(events.len() * 280);
    let source = c.source.as_deref().unwrap_or("telltale");
    for e in events {
        let Some(val) = e.to_json_value() else {
            continue;
        };
        let default_st = format!("telltale:{}", e.stream_label());
        let sourcetype = c.sourcetype.as_deref().unwrap_or(&default_st);
        let mut env = json!({
            "time": splunk_epoch_secs(e.ts_unix_micros()),
            "host": host,
            "source": source,
            "sourcetype": sourcetype,
            "event": val,
        });
        if let Some(idx) = &c.index
            && let Some(obj) = env.as_object_mut()
        {
            obj.insert("index".to_owned(), Value::String(idx.to_string()));
        }
        if let Ok(line) = serde_json::to_string(&env) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// REQ: OBS-010 (T59.2, ADR-292) — Grafana Loki Push API (`/loki/api/v1/push`) payload,
/// grouped by stream for low-cardinality labels.
fn encode_loki_push(c: &SinkConfig, events: &[Arc<SinkEvent>], host: &str) -> String {
    let mut grouped: BTreeMap<String, Vec<[String; 2]>> = BTreeMap::new();
    for e in events {
        let Some(line) = e.to_json_string() else {
            continue;
        };
        let ns = e.ts_unix_micros().saturating_mul(1000).to_string();
        grouped
            .entry(e.stream_label().to_owned())
            .or_default()
            .push([ns, line]);
    }
    build_loki_payload(c, host, grouped)
}

fn build_loki_payload(
    c: &SinkConfig,
    host: &str,
    grouped: BTreeMap<String, Vec<[String; 2]>>,
) -> String {
    let streams: Vec<Value> = grouped
        .into_iter()
        .map(|(stream_name, values)| {
            let mut labels = serde_json::Map::new();
            labels.insert(
                "service_name".to_owned(),
                Value::String("telltaledns".to_owned()),
            );
            labels.insert("node".to_owned(), Value::String(host.to_owned()));
            labels.insert("stream".to_owned(), Value::String(stream_name));
            for (k, v) in &c.labels {
                labels.insert(k.to_string(), Value::String(v.to_string()));
            }
            json!({
                "stream": labels,
                "values": values,
            })
        })
        .collect();
    json!({"streams": streams}).to_string()
}

/// REQ: OBS-010 (T59.2, ADR-292) — Elasticsearch / `OpenSearch` NDJSON `_bulk` payload.
fn encode_elastic_bulk(c: &SinkConfig, events: &[Arc<SinkEvent>]) -> String {
    let mut out = String::with_capacity(events.len() * 280);
    for e in events {
        let Some(line) = e.to_json_string() else {
            continue;
        };
        let idx = c
            .index
            .as_deref()
            .map_or_else(|| format!("telltale-{}", e.stream_label()), str::to_owned);
        if let Ok(meta) = serde_json::to_string(&json!({"create": {"_index": idx}})) {
            out.push_str(&meta);
            out.push('\n');
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}
