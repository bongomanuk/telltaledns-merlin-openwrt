//! Event sinks (REQ: OBS-010, OBS-002, OBS-006, CLU-004, `spec/06` §5; T7.13, T59.1, T59.2,
//! ADR-292): query, audit, anomaly, and annotation events exported off the hot path and off the
//! aggregator thread to rotating JSON-lines files, container `stdout`, syslog (RFC 5424 JSON or
//! CEF over UDP, TCP, TLS, or Unix sockets), or batched HTTP webhooks (`json_lines`,
//! `json_array`, `otlp_logs`, `splunk_hec`, `loki`, `elastic_bulk`) with gzip/zstd compression,
//! persistent HTTP/1.1 keep-alive connections, cached credentials/headers, retries, optional
//! `[outbound] proxy`, and optional disk spill.
//!
//! # Zero-penalty architecture (ADR-292)
//! - DNS worker threads never touch sinks; they push `Copy` records into the existing wait-free
//!   `rtrb` ring.
//! - On the aggregator thread, [`AggregatorSink`] checks a single relaxed `AtomicBool` when no
//!   enabled sink subscribes to queries (~0.5 ns, 0 allocations). When active, it performs
//!   zero-alloc integer/bitmask pre-filtering (`statuses`, `rcodes`, `groups`, `min_latency_ms`)
//!   and batches `Copy` [`RawQueryEvent`] values into a recycled `Vec` pool, handing sealed
//!   batches via non-blocking `try_send` to a dedicated low-priority router thread
//!   (`telltale_net::background_thread()`).
//! - Non-query streams (`audit`, `anomalies`, `annotations`) check a single relaxed `AtomicBool`
//!   and deliver non-blocking via `try_send` directly to subscribed sinks.
//! - [`SinkManager::reconcile`] hot-reloads sink changes live via `ArcSwap` without restarting the
//!   process; unchanged sinks keep their worker threads, keep-alive connections, and counters.

#[path = "sinks_format.rs"]
pub(crate) mod format;

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use telltale_api::model::{Annotation, QueryRow};
use telltale_config::{Config, SinkConfig, SinkFormat, SinkKind, SinkStream};
use telltale_store::state::AuditEntry;
use telltale_telemetry::Status;
use telltale_telemetry::anomaly::Finding;
use telltale_telemetry::event::{Name, QueryEvent, Record};
use telltale_telemetry::ring::Sink;
use tracing::{info, warn};

use self::format::{
    AnnotationSinkEvent, AnomalySinkEvent, AuditSinkEvent, SinkEvent, TestSinkEvent,
    compress_payload, encode_webhook_batch, encode_webhook_spilled_lines, format_syslog_event,
    hex_lower, query_trace_id, webhook_content_type,
};
use crate::pipeline::Pipeline;

/// Raw query events accumulated per aggregator batch before handing off to the router thread.
const BATCH_CAP: usize = 256;
/// Maximum number of raw batches queued between the aggregator and the router thread
/// (32 × 256 = 8,192 raw events, bounded memory ~2.6 MiB worst case).
const BATCH_QUEUE_CAP: usize = 32;
/// How long cached `token_file` / `headers_file` contents stay valid before re-reading from disk.
const SECRET_CACHE_TTL: Duration = Duration::from_secs(60);
/// Maximum webhook HTTP response body read before discarding.
const MAX_HTTP_RESP_BYTES: usize = 64 * 1024;
/// Per-request HTTP timeout (connect + write + response).
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-attempt syslog TCP/TLS connect and I/O timeout.
const SYSLOG_TIMEOUT: Duration = Duration::from_secs(5);
/// Bit in `rcode_mask` representing `rcode == None`.
const RCODE_NONE_BIT: u32 = 1u32 << 31;

/// A fixed-size, `Copy` raw query event handed from the aggregator thread to the router thread
/// with zero heap allocation.
#[derive(Clone, Copy)]
struct RawQueryEvent {
    ev: QueryEvent,
    name: Name,
}

type RawBatch = Vec<RawQueryEvent>;
type RouterChannels = (Receiver<RawBatch>, SyncSender<RawBatch>);
type DropWatchers = Arc<ArcSwap<Vec<(String, Arc<AtomicU64>)>>>;

/// Maps a [`Status`] to a single bit in a `u16` mask (13 variants fit comfortably in 16 bits).
const fn status_bit(s: Status) -> u16 {
    let idx = s as u8;
    if idx < 16 { 1u16 << idx } else { 0 }
}

/// Maps a [`SinkStream`] to a bit in a `u8` mask.
const fn stream_bit(s: SinkStream) -> u8 {
    match s {
        SinkStream::Queries => 1 << 0,
        SinkStream::Audit => 1 << 1,
        SinkStream::Anomalies => 1 << 2,
        SinkStream::Annotations => 1 << 3,
    }
}

fn build_stream_mask(streams: &[SinkStream]) -> u8 {
    let mut m = 0u8;
    for s in streams {
        m |= stream_bit(*s);
    }
    m
}

/// Builds a `u16` status bitmask from config status labels (empty = all statuses).
fn build_status_mask(statuses: &[telltale_config::SafeString]) -> u16 {
    if statuses.is_empty() {
        return u16::MAX;
    }
    let mut mask = 0u16;
    for s in statuses {
        if let Some(st) = Status::ALL
            .iter()
            .copied()
            .find(|st| st.label() == s.as_str())
        {
            mask |= status_bit(st);
        }
    }
    mask
}

/// Maps an RCODE wire value (or `None`) to a single bit in a `u32` mask.
const fn rcode_bit(rc: Option<u8>) -> u32 {
    match rc {
        Some(n) if n < 31 => 1u32 << n,
        Some(_) => 0,
        None => RCODE_NONE_BIT,
    }
}

/// Parses a configured RCODE name or numeric value into its wire number (`0..=16`).
fn parse_rcode_value(s: &str) -> Option<u8> {
    match s.to_ascii_uppercase().as_str() {
        "NOERROR" => Some(0),
        "FORMERR" => Some(1),
        "SERVFAIL" => Some(2),
        "NXDOMAIN" => Some(3),
        "NOTIMP" => Some(4),
        "REFUSED" => Some(5),
        "YXDOMAIN" => Some(6),
        "YXRRSET" => Some(7),
        "NXRRSET" => Some(8),
        "NOTAUTH" => Some(9),
        "NOTZONE" => Some(10),
        "BADVERS" => Some(16),
        other => other.parse::<u8>().ok().filter(|n| *n <= 16),
    }
}

/// Builds a `u32` RCODE bitmask from config labels (empty = all RCODEs including `None`).
fn build_rcode_mask(rcodes: &[telltale_config::SafeString]) -> u32 {
    if rcodes.is_empty() {
        return u32::MAX;
    }
    let mut mask = 0u32;
    for r in rcodes {
        if let Some(n) = parse_rcode_value(r.as_str()) {
            mask |= 1u32 << n;
        }
    }
    mask
}

/// Maps a client group index (`0..64`) to a bit in a `u64` mask (`>= 64` uses bit 63 fallback).
const fn group_bit(group: u16) -> u64 {
    if group < 63 {
        1u64 << group
    } else {
        1u64 << 63
    }
}

/// Resolves configured group names into a `u64` group-index bitmask (empty = all groups).
fn build_group_mask(groups: &[telltale_config::SafeString], cfg: &Config) -> u64 {
    if groups.is_empty() {
        return u64::MAX;
    }
    let mut mask = 0u64;
    // Group index 0 is always "default"; configured `[[group]]` entries follow in order (or
    // override "default" if named "default"). Match against the live policy's group list order.
    let mut idx = 0u16;
    let has_default = cfg
        .group
        .iter()
        .any(|g| g.name.as_str().eq_ignore_ascii_case("default"));
    if !has_default {
        if groups
            .iter()
            .any(|w| w.as_str().eq_ignore_ascii_case("default"))
        {
            mask |= group_bit(0);
        }
        idx = 1;
    }
    for g in &cfg.group {
        if groups
            .iter()
            .any(|w| w.as_str().eq_ignore_ascii_case(g.name.as_str()))
        {
            mask |= group_bit(idx);
        }
        idx = idx.saturating_add(1);
    }
    mask
}

/// Zero-alloc query pre-filter compiled per sink and unioned on the aggregator fast path.
#[derive(Clone, Copy)]
struct QueryFilterState {
    privacy_level: u8,
    status_mask: u16,
    rcode_mask: u32,
    group_mask: u64,
    min_latency_us: u32,
}

impl QueryFilterState {
    #[inline]
    fn matches(&self, ev: &QueryEvent) -> bool {
        if self.privacy_level >= 3 {
            return false;
        }
        if self.status_mask & status_bit(ev.status) == 0 {
            return false;
        }
        if self.rcode_mask & rcode_bit(ev.rcode) == 0 {
            return false;
        }
        if self.group_mask & group_bit(ev.group) == 0 {
            return false;
        }
        ev.t_total_us >= self.min_latency_us
    }
}

/// Shared atomic counters and live health state for one sink.
struct SinkMetrics {
    dropped: Arc<AtomicU64>,
    /// Per-stream sent counts indexed by [`SinkStream::index`] (`queries`, `audit`, `anomalies`, `annotations`).
    sent: Arc<[AtomicU64; 4]>,
    errors: Arc<AtomicU64>,
    spill_bytes: Arc<AtomicU64>,
    last_ok_unix: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl SinkMetrics {
    fn new() -> Self {
        Self {
            dropped: Arc::new(AtomicU64::new(0)),
            sent: Arc::new([
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ]),
            errors: Arc::new(AtomicU64::new(0)),
            spill_bytes: Arc::new(AtomicU64::new(0)),
            last_ok_unix: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
        }
    }

    fn record_sent(&self, stream: Option<SinkStream>, count: u64) {
        if let Some(s) = stream {
            self.sent[s.index()].fetch_add(count, Ordering::Relaxed);
        }
        self.last_ok_unix.store(now_unix_secs(), Ordering::Relaxed);
        if let Ok(mut e) = self.last_error.lock()
            && e.is_some()
        {
            *e = None;
        }
    }

    fn record_error(&self, msg: &str) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut e) = self.last_error.lock() {
            *e = Some(msg.to_owned());
        }
    }

    fn sent_total(&self) -> u64 {
        self.sent.iter().map(|c| c.load(Ordering::Relaxed)).sum()
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One sink target as seen by the router thread and non-query stream emitters.
struct RouterTarget {
    stream_mask: u8,
    status_mask: u16,
    rcode_mask: u32,
    group_mask: u64,
    min_latency_us: u32,
    sample_every: u32,
    sample_counter: Arc<AtomicU64>,
    tx: SyncSender<Arc<SinkEvent>>,
    dropped: Arc<AtomicU64>,
}

impl RouterTarget {
    fn wants_query(&self, ev: &QueryEvent) -> bool {
        if self.stream_mask & stream_bit(SinkStream::Queries) == 0 {
            return false;
        }
        if self.status_mask & status_bit(ev.status) == 0 {
            return false;
        }
        if self.rcode_mask & rcode_bit(ev.rcode) == 0 {
            return false;
        }
        if self.group_mask & group_bit(ev.group) == 0 {
            return false;
        }
        if ev.t_total_us < self.min_latency_us {
            return false;
        }
        if self.sample_every > 1 {
            let n = self.sample_counter.fetch_add(1, Ordering::Relaxed);
            return n.is_multiple_of(u64::from(self.sample_every));
        }
        true
    }
}

/// Router-side snapshot swapped atomically by [`SinkManager::reconcile`].
struct RouterTargets {
    privacy_level: u8,
    node: String,
    query_union: QueryFilterState,
    outs: Vec<RouterTarget>,
}

/// Live health snapshot of one configured sink (used by `/metrics` and `/api/v1/system/sinks`).
#[derive(Debug, Clone)]
pub(crate) struct SinkHealthSnapshot {
    pub(crate) name: String,
    pub(crate) kind: SinkKind,
    pub(crate) format: SinkFormat,
    pub(crate) streams: Vec<SinkStream>,
    pub(crate) enabled: bool,
    pub(crate) sent_total: u64,
    pub(crate) dropped_total: u64,
    pub(crate) errors_total: u64,
    pub(crate) spill_bytes: u64,
    pub(crate) last_ok_unix: Option<u64>,
    pub(crate) last_error: Option<String>,
}

/// Live worker bookkeeping owned by [`SinkManager`] (only touched on startup / reload).
struct RunningSink {
    config: SinkConfig,
    proxy: Option<String>,
    tx: SyncSender<Arc<SinkEvent>>,
    metrics: Arc<SinkMetrics>,
    sample_counter: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RunningSink {
    fn signal_stop(&self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

/// Mutex-protected reconciliation state inside [`SinkManager`].
struct ManagerState {
    running: HashMap<String, RunningSink>,
    /// All configured sinks in order (including `enabled = false` for health reporting).
    configured: Vec<SinkConfig>,
    /// Active (running) sink names in configuration order.
    order: Vec<String>,
    /// `Some` until the router thread is lazily spawned on first active query sink.
    router_init: Option<RouterChannels>,
    router_handle: Option<std::thread::JoinHandle<()>>,
}

/// REQ: OBS-010, OBS-002 (T59.1, T59.2, ADR-292) — manages live external event sinks with
/// off-aggregator raw batching, selectable streams, and zero-downtime hot reload.
pub(crate) struct SinkManager {
    /// True when at least one enabled sink subscribes to `queries`.
    active_queries: Arc<AtomicBool>,
    /// True when at least one enabled sink subscribes to `audit`, `anomalies`, or `annotations`.
    active_non_queries: Arc<AtomicBool>,
    filter: Arc<ArcSwap<QueryFilterState>>,
    targets: Arc<ArcSwap<RouterTargets>>,
    batch_tx: SyncSender<RawBatch>,
    router_dropped: Arc<AtomicU64>,
    pipeline: Arc<Pipeline>,
    rt: tokio::runtime::Handle,
    state: Mutex<ManagerState>,
    aggregator_free_rx: Mutex<Option<Receiver<RawBatch>>>,
    drop_watchers: DropWatchers,
}

impl std::fmt::Debug for SinkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkManager")
            .field(
                "active_queries",
                &self.active_queries.load(Ordering::Relaxed),
            )
            .field(
                "active_non_queries",
                &self.active_non_queries.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl SinkManager {
    /// Creates a [`SinkManager`] and reconciles the initial configuration's sinks.
    /// When `cfg.telemetry.sink` has no enabled sinks, spawns zero threads and allocates zero
    /// batch buffers.
    pub(crate) fn new(cfg: &Config, pipeline: &Arc<Pipeline>, rt: tokio::runtime::Handle) -> Self {
        let (batch_tx, batch_rx) = sync_channel::<RawBatch>(BATCH_QUEUE_CAP);
        let (free_tx, free_rx) = sync_channel::<RawBatch>(BATCH_QUEUE_CAP);
        let empty_filter = QueryFilterState {
            privacy_level: cfg.telemetry.qlog.privacy_level,
            status_mask: 0,
            rcode_mask: 0,
            group_mask: 0,
            min_latency_us: u32::MAX,
        };
        let mgr = Self {
            active_queries: Arc::new(AtomicBool::new(false)),
            active_non_queries: Arc::new(AtomicBool::new(false)),
            filter: Arc::new(ArcSwap::from_pointee(empty_filter)),
            targets: Arc::new(ArcSwap::from_pointee(RouterTargets {
                privacy_level: cfg.telemetry.qlog.privacy_level,
                node: crate::http::node_name(cfg),
                query_union: empty_filter,
                outs: Vec::new(),
            })),
            batch_tx,
            router_dropped: Arc::new(AtomicU64::new(0)),
            pipeline: Arc::clone(pipeline),
            rt,
            state: Mutex::new(ManagerState {
                running: HashMap::new(),
                configured: Vec::new(),
                order: Vec::new(),
                router_init: Some((batch_rx, free_tx)),
                router_handle: None,
            }),
            aggregator_free_rx: Mutex::new(Some(free_rx)),
            drop_watchers: Arc::new(ArcSwap::from_pointee(Vec::new())),
        };
        mgr.reconcile(cfg);
        mgr
    }

    /// Returns the aggregator-side [`Sink`] handle. Should be called once during startup.
    pub(crate) fn aggregator_sink(&self) -> Box<dyn Sink> {
        let free_rx = self
            .aggregator_free_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| sync_channel::<RawBatch>(1).1);
        Box::new(AggregatorSink {
            active: Arc::clone(&self.active_queries),
            filter: Arc::clone(&self.filter),
            batch_tx: self.batch_tx.clone(),
            free_rx,
            buf: Vec::new(),
            router_dropped: Arc::clone(&self.router_dropped),
            watchers: Arc::clone(&self.drop_watchers),
            reported: HashMap::new(),
            reported_router: 0,
            last_report: Instant::now(),
        })
    }

    /// REQ: OBS-010 (T59.1, T59.2, ADR-292) — reconciles running sinks to match `cfg.telemetry.sink`
    /// live without restarting the server. Unchanged enabled sinks keep their worker threads,
    /// buffers, HTTP keep-alive connections, and counters.
    pub(crate) fn reconcile(&self, cfg: &Config) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let host = crate::http::node_name(cfg);
        let data_dir = cfg.node.data_dir.as_str();
        let privacy_level = cfg.telemetry.qlog.privacy_level;
        let outbound_proxy = cfg.outbound.proxy.as_deref().map(str::to_owned);

        st.configured.clone_from(&cfg.telemetry.sink);

        // Only enabled sinks run workers.
        let mut desired_names: Vec<String> = Vec::with_capacity(cfg.telemetry.sink.len());
        let mut desired_map: HashMap<String, &SinkConfig> =
            HashMap::with_capacity(cfg.telemetry.sink.len());
        for s in cfg.telemetry.sink.iter().filter(|s| s.enabled) {
            let name = s.name.to_string();
            if desired_map.insert(name.clone(), s).is_none() {
                desired_names.push(name);
            }
        }

        // Stop sinks that were removed, disabled, or whose config / effective proxy changed.
        let to_stop: Vec<String> = st
            .running
            .iter()
            .filter(|(name, running)| {
                let effective_proxy = desired_map
                    .get(name.as_str())
                    .filter(|s| s.use_proxy)
                    .and(outbound_proxy.as_deref());
                desired_map.get(name.as_str()).is_none_or(|wanted| {
                    **wanted != running.config || running.proxy.as_deref() != effective_proxy
                })
            })
            .map(|(name, _)| name.clone())
            .collect();

        let mut stopped = Vec::with_capacity(to_stop.len());
        for name in to_stop {
            if let Some(old) = st.running.remove(&name) {
                old.signal_stop();
                info!(sink = %name, "event sink stopping");
                stopped.push(old);
            }
        }

        for name in &desired_names {
            if st.running.contains_key(name) {
                continue;
            }
            let Some(s) = desired_map.get(name.as_str()) else {
                continue;
            };
            let proxy = s.use_proxy.then(|| outbound_proxy.clone()).flatten();
            if let Some(running) = spawn_worker(s, proxy, &host, data_dir, &self.rt) {
                st.running.insert(name.clone(), running);
            }
        }

        st.order = desired_names
            .into_iter()
            .filter(|n| st.running.contains_key(n))
            .collect();

        let (router_outs, watchers, union_filter, has_queries, has_non_queries) =
            build_router_snapshot(&st, cfg, privacy_level);

        if has_queries {
            self.ensure_router_started(&mut st, &mut stopped);
        }

        self.targets.store(Arc::new(RouterTargets {
            privacy_level,
            node: host,
            query_union: union_filter,
            outs: router_outs,
        }));
        self.filter.store(Arc::new(union_filter));
        self.drop_watchers.store(Arc::new(watchers));
        self.active_queries.store(has_queries, Ordering::Release);
        self.active_non_queries
            .store(has_non_queries, Ordering::Release);

        drop(st);
        for mut old in stopped {
            drop(old.tx);
            drop(old.handle.take());
        }
    }

    fn ensure_router_started(&self, st: &mut ManagerState, stopped: &mut Vec<RunningSink>) {
        if st.order.is_empty() || st.router_handle.is_some() {
            return;
        }
        let Some((batch_rx, free_tx)) = st.router_init.take() else {
            return;
        };
        let pipeline = Arc::clone(&self.pipeline);
        let targets = Arc::clone(&self.targets);
        match std::thread::Builder::new()
            .name("sink-router".to_owned())
            .spawn(move || {
                telltale_net::background_thread();
                router_loop(&pipeline, &targets, &batch_rx, &free_tx);
            }) {
            Ok(h) => st.router_handle = Some(h),
            Err(e) => {
                warn!(error = %e, "event sink router thread could not start; sinks disabled");
                for (_, r) in st.running.drain() {
                    r.signal_stop();
                    stopped.push(r);
                }
                st.order.clear();
            }
        }
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — non-blocking audit log emission to subscribed sinks.
    pub(crate) fn emit_audit(&self, entry: &AuditEntry) {
        if !self.active_non_queries.load(Ordering::Relaxed) {
            return;
        }
        let cur = self.targets.load();
        let bit = stream_bit(SinkStream::Audit);
        if !cur.outs.iter().any(|o| o.stream_mask & bit != 0) {
            return;
        }
        let ts_us = entry.ts.saturating_mul(1_000_000);
        let ev = Arc::new(SinkEvent::Audit(AuditSinkEvent {
            stream: "audit",
            seq: entry.seq,
            time: telltale_api::time::format_us(ts_us),
            ts_unix_micros: ts_us,
            node: cur.node.clone(),
            actor: entry.actor.clone(),
            actor_kind: entry.actor_kind.clone(),
            remote: entry.remote.clone(),
            action: entry.action.clone(),
            target: entry.target.clone(),
            detail: entry.detail.clone(),
            reason: entry.reason.clone(),
            chain_hash: hex_lower(&entry.hash),
        }));
        fanout_non_query(&cur, bit, &ev);
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — non-blocking device anomaly emission to subscribed sinks.
    pub(crate) fn emit_anomaly(&self, finding: &Finding) {
        if !self.active_non_queries.load(Ordering::Relaxed) {
            return;
        }
        let cur = self.targets.load();
        let bit = stream_bit(SinkStream::Anomalies);
        if !cur.outs.iter().any(|o| o.stream_mask & bit != 0) {
            return;
        }
        let ts_us = finding.window_start_s.saturating_mul(1_000_000);
        let client = if cur.privacy_level >= 2 {
            "::".to_owned()
        } else {
            telltale_telemetry::agg::client_text(finding.client)
        };
        let ev = Arc::new(SinkEvent::Anomaly(AnomalySinkEvent {
            stream: "anomalies",
            time: telltale_api::time::format_us(ts_us),
            ts_unix_micros: ts_us,
            node: cur.node.clone(),
            kind: finding.kind.label().to_owned(),
            client,
            domain: finding.domain.clone(),
            window_secs: finding.window_s,
            observed: finding.observed,
            baseline: finding.baseline,
            spread: finding.spread,
            threshold: finding.threshold,
            detail: finding.detail.clone(),
            muted_by: finding.muted_by.clone(),
        }));
        fanout_non_query(&cur, bit, &ev);
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — non-blocking annotation emission to subscribed sinks.
    pub(crate) fn emit_annotation(&self, ann: &Annotation) {
        if !self.active_non_queries.load(Ordering::Relaxed) {
            return;
        }
        let cur = self.targets.load();
        let bit = stream_bit(SinkStream::Annotations);
        if !cur.outs.iter().any(|o| o.stream_mask & bit != 0) {
            return;
        }
        let ts_us = ann.t_unix_ms.saturating_mul(1000);
        let time = if ann.t.is_empty() {
            telltale_api::time::format_us(ts_us)
        } else {
            ann.t.clone()
        };
        let ev = Arc::new(SinkEvent::Annotation(AnnotationSinkEvent {
            stream: "annotations",
            time,
            ts_unix_micros: ts_us,
            node: cur.node.clone(),
            kind: ann.kind.clone(),
            summary: ann.summary.clone(),
            source: ann.source.clone(),
            actor: ann.actor.clone(),
        }));
        fanout_non_query(&cur, bit, &ev);
    }

    /// Events each active sink dropped since it started (`telltale_sink_dropped_total`).
    pub(crate) fn drops(&self) -> Vec<(String, u64)> {
        let watchers = self.drop_watchers.load();
        let mut out: Vec<(String, u64)> = watchers
            .iter()
            .map(|(n, d)| (n.clone(), d.load(Ordering::Relaxed)))
            .collect();
        let router_drops = self.router_dropped.load(Ordering::Relaxed);
        if router_drops > 0 {
            out.push(("_router".to_owned(), router_drops));
        }
        out
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — `(sink, stream, count)` delivered per active sink
    /// (`telltale_sink_sent_total{sink,stream}`).
    pub(crate) fn sent(&self) -> Vec<(String, &'static str, u64)> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for name in &st.order {
            if let Some(r) = st.running.get(name) {
                for s in SinkStream::ALL {
                    let count = r.metrics.sent[s.index()].load(Ordering::Relaxed);
                    if count > 0 || r.config.streams.contains(&s) {
                        out.push((name.clone(), s.label(), count));
                    }
                }
            }
        }
        out
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — transport/write errors per active sink
    /// (`telltale_sink_errors_total{sink}`).
    pub(crate) fn errors(&self) -> Vec<(String, u64)> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.order
            .iter()
            .filter_map(|name| {
                let r = st.running.get(name)?;
                Some((name.clone(), r.metrics.errors.load(Ordering::Relaxed)))
            })
            .collect()
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — current disk spill bytes per active webhook sink
    /// (`telltale_sink_spill_bytes{sink}`).
    pub(crate) fn spill_bytes(&self) -> Vec<(String, u64)> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.order
            .iter()
            .filter_map(|name| {
                let r = st.running.get(name)?;
                r.config.spill_max_bytes?;
                Some((name.clone(), r.metrics.spill_bytes.load(Ordering::Relaxed)))
            })
            .collect()
    }

    /// Live per-sink health snapshot (used by `GET /api/v1/system/sinks`).
    pub(crate) fn health(&self) -> Vec<SinkHealthSnapshot> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.configured
            .iter()
            .map(|c| {
                if let Some(r) = st.running.get(c.name.as_str()) {
                    let last_ok = r.metrics.last_ok_unix.load(Ordering::Relaxed);
                    let last_error = r.metrics.last_error.lock().ok().and_then(|e| e.clone());
                    SinkHealthSnapshot {
                        name: c.name.to_string(),
                        kind: c.kind,
                        format: c.format,
                        streams: c.streams.clone(),
                        enabled: c.enabled,
                        sent_total: r.metrics.sent_total(),
                        dropped_total: r.metrics.dropped.load(Ordering::Relaxed),
                        errors_total: r.metrics.errors.load(Ordering::Relaxed),
                        spill_bytes: r.metrics.spill_bytes.load(Ordering::Relaxed),
                        last_ok_unix: (last_ok > 0).then_some(last_ok),
                        last_error,
                    }
                } else {
                    SinkHealthSnapshot {
                        name: c.name.to_string(),
                        kind: c.kind,
                        format: c.format,
                        streams: c.streams.clone(),
                        enabled: c.enabled,
                        sent_total: 0,
                        dropped_total: 0,
                        errors_total: 0,
                        spill_bytes: 0,
                        last_ok_unix: None,
                        last_error: None,
                    }
                }
            })
            .collect()
    }

    /// Snapshot of `(name, sent, dropped, errors)` for active sinks (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn stats(&self) -> Vec<(String, u64, u64, u64)> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.order
            .iter()
            .filter_map(|name| {
                let r = st.running.get(name)?;
                Some((
                    name.clone(),
                    r.metrics.sent_total(),
                    r.metrics.dropped.load(Ordering::Relaxed),
                    r.metrics.errors.load(Ordering::Relaxed),
                ))
            })
            .collect()
    }
}

/// Sends one synthetic test event synchronously to `c` (bounded timeout; used by
/// `POST /api/v1/telemetry/sinks/{name}/test`).
pub(crate) async fn send_test_event(
    c: &SinkConfig,
    proxy: Option<&str>,
    host: &str,
) -> Result<(), String> {
    let now_us = now_unix_secs().saturating_mul(1_000_000);
    let ev = Arc::new(SinkEvent::Test(TestSinkEvent {
        stream: "test",
        time: telltale_api::time::format_us(now_us),
        ts_unix_micros: now_us,
        node: host.to_owned(),
        message: format!("TelltaleDNS sink connectivity test ({})", c.name.as_str()),
    }));
    match c.kind {
        SinkKind::File => {
            let path = c.path.as_deref().ok_or("missing path")?;
            let line = ev.to_json_string().ok_or("serialize failed")?;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("{path}: {e}"))?;
            writeln!(f, "{line}").map_err(|e| format!("{path}: {e}"))?;
            f.flush().map_err(|e| format!("{path}: {e}"))
        }
        SinkKind::Stdout => {
            let line = ev.to_json_string().ok_or("serialize failed")?;
            let mut out = std::io::stdout().lock();
            writeln!(out, "{line}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())
        }
        SinkKind::Syslog => {
            let msg = format_syslog_event(c, &ev, host).ok_or("serialize failed")?;
            let addr = c.address.as_deref().unwrap_or("");
            send_one_syslog_message(c, addr, &msg)
        }
        SinkKind::Webhook => {
            let eff_proxy = c.use_proxy.then_some(proxy).flatten().map(str::to_owned);
            let mut client = WebhookHttpClient::new(c, eff_proxy)?;
            let resource = (c.format == SinkFormat::OtlpLogs).then(|| crate::otlp::resource(host));
            let raw = encode_webhook_batch(c, std::slice::from_ref(&ev), host, resource.as_ref());
            let (body, enc) = compress_payload(c.compression, raw.into_bytes())?;
            tokio::time::timeout(
                Duration::from_secs(5),
                client.post(webhook_content_type(c.format), Bytes::from(body), enc),
            )
            .await
            .map_err(|_| "timed out".to_owned())?
        }
    }
}

fn fanout_non_query(cur: &RouterTargets, stream_b: u8, ev: &Arc<SinkEvent>) {
    for o in &cur.outs {
        if o.stream_mask & stream_b == 0 {
            continue;
        }
        match o.tx.try_send(Arc::clone(ev)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                o.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

type SnapshotTuple = (
    Vec<RouterTarget>,
    Vec<(String, Arc<AtomicU64>)>,
    QueryFilterState,
    bool,
    bool,
);

fn build_router_snapshot(st: &ManagerState, cfg: &Config, privacy_level: u8) -> SnapshotTuple {
    let mut union_status = 0u16;
    let mut union_rcode = 0u32;
    let mut union_group = 0u64;
    let mut union_min_latency_us = u32::MAX;
    let mut has_queries = false;
    let mut has_non_queries = false;

    let mut router_outs = Vec::with_capacity(st.order.len());
    let mut watchers = Vec::with_capacity(st.order.len());
    let query_bit = stream_bit(SinkStream::Queries);

    for name in &st.order {
        if let Some(r) = st.running.get(name) {
            let smask = build_stream_mask(&r.config.streams);
            let status_mask = build_status_mask(&r.config.statuses);
            let rcode_mask = build_rcode_mask(&r.config.rcodes);
            let group_mask = build_group_mask(&r.config.groups, cfg);
            let min_latency_us = r.config.min_latency_ms.saturating_mul(1000);

            if smask & query_bit != 0 {
                has_queries = true;
                union_status |= status_mask;
                union_rcode |= rcode_mask;
                union_group |= group_mask;
                union_min_latency_us = union_min_latency_us.min(min_latency_us);
            }
            if smask & !query_bit != 0 {
                has_non_queries = true;
            }

            router_outs.push(RouterTarget {
                stream_mask: smask,
                status_mask,
                rcode_mask,
                group_mask,
                min_latency_us,
                sample_every: r.config.sample_every.max(1),
                sample_counter: Arc::clone(&r.sample_counter),
                tx: r.tx.clone(),
                dropped: Arc::clone(&r.metrics.dropped),
            });
            watchers.push((name.clone(), Arc::clone(&r.metrics.dropped)));
        }
    }

    let union_filter = QueryFilterState {
        privacy_level,
        status_mask: union_status,
        rcode_mask: union_rcode,
        group_mask: union_group,
        min_latency_us: if has_queries {
            union_min_latency_us
        } else {
            u32::MAX
        },
    };
    (
        router_outs,
        watchers,
        union_filter,
        has_queries,
        has_non_queries,
    )
}

impl Drop for SinkManager {
    fn drop(&mut self) {
        self.active_queries.store(false, Ordering::Release);
        self.active_non_queries.store(false, Ordering::Release);
        let empty = QueryFilterState {
            privacy_level: 0,
            status_mask: 0,
            rcode_mask: 0,
            group_mask: 0,
            min_latency_us: u32::MAX,
        };
        self.targets.store(Arc::new(RouterTargets {
            privacy_level: 0,
            node: String::new(),
            query_union: empty,
            outs: Vec::new(),
        }));
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, r) in st.running.drain() {
            r.signal_stop();
        }
        st.order.clear();
    }
}

/// Spawns one sink worker thread on a low-priority background thread.
fn spawn_worker(
    s: &SinkConfig,
    proxy: Option<String>,
    host: &str,
    data_dir: &str,
    rt: &tokio::runtime::Handle,
) -> Option<RunningSink> {
    let cap = usize::try_from(s.max_buffer.max(1)).unwrap_or(10_000);
    let (tx, rx) = sync_channel::<Arc<SinkEvent>>(cap);
    let metrics = Arc::new(SinkMetrics::new());
    let sample_counter = Arc::new(AtomicU64::new(0));
    let shutdown = Arc::new(AtomicBool::new(false));

    let name = s.name.to_string();
    let c = s.clone();
    let worker_metrics = Arc::clone(&metrics);
    let worker_shutdown = Arc::clone(&shutdown);
    let worker_proxy = proxy.clone();
    let rt = rt.clone();
    let host = host.to_owned();
    let spill = Spill::new(s, data_dir, Arc::clone(&metrics.spill_bytes));

    let spawned = std::thread::Builder::new()
        .name(format!("sink-{name}"))
        .spawn(move || {
            telltale_net::background_thread();
            match c.kind {
                SinkKind::File => file_writer(&c, &rx, &worker_metrics),
                SinkKind::Stdout => stdout_writer(&rx, &worker_metrics),
                SinkKind::Syslog => {
                    syslog_writer(&c, &rx, &host, &worker_metrics, &worker_shutdown);
                }
                SinkKind::Webhook => {
                    webhook_writer(
                        &c,
                        worker_proxy,
                        &rx,
                        &worker_metrics,
                        &worker_shutdown,
                        &rt,
                        &host,
                        spill.as_ref(),
                    );
                }
            }
        });

    match spawned {
        Ok(handle) => {
            info!(sink = %name, kind = ?s.kind, "event sink started");
            Some(RunningSink {
                config: s.clone(),
                proxy,
                tx,
                metrics,
                sample_counter,
                shutdown,
                handle: Some(handle),
            })
        }
        Err(e) => {
            warn!(sink = %name, error = %e, "event sink disabled: cannot start its thread");
            None
        }
    }
}

/// Aggregator-side half (runs on the single telemetry aggregator thread).
/// Performs zero heap allocations when disabled and zero steady-state heap allocations when
/// batching raw query events.
struct AggregatorSink {
    active: Arc<AtomicBool>,
    filter: Arc<ArcSwap<QueryFilterState>>,
    batch_tx: SyncSender<RawBatch>,
    free_rx: Receiver<RawBatch>,
    buf: RawBatch,
    router_dropped: Arc<AtomicU64>,
    watchers: DropWatchers,
    reported: HashMap<String, u64>,
    reported_router: u64,
    last_report: Instant,
}

impl AggregatorSink {
    fn flush_batch(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let next = self
            .free_rx
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(BATCH_CAP));
        let batch = std::mem::replace(&mut self.buf, next);
        match self.batch_tx.try_send(batch) {
            Ok(()) => {}
            Err(TrySendError::Full(mut rejected) | TrySendError::Disconnected(mut rejected)) => {
                let n = rejected.len() as u64;
                self.router_dropped.fetch_add(n, Ordering::Relaxed);
                rejected.clear();
                self.buf = rejected;
            }
        }
    }
}

impl Sink for AggregatorSink {
    fn record(&mut self, r: &Record) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let Record::Query(e, name) = r else { return };
        let f = self.filter.load();
        if !f.matches(e) {
            return;
        }
        if self.buf.capacity() == 0 {
            self.buf = self
                .free_rx
                .try_recv()
                .unwrap_or_else(|_| Vec::with_capacity(BATCH_CAP));
        }
        self.buf.push(RawQueryEvent {
            ev: *e,
            name: *name,
        });
        if self.buf.len() >= BATCH_CAP {
            self.flush_batch();
        }
    }

    fn tick(&mut self, now: Instant) {
        if !self.buf.is_empty() {
            self.flush_batch();
        }
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        if now.duration_since(self.last_report) >= Duration::from_secs(60) {
            self.last_report = now;
            let rd = self.router_dropped.load(Ordering::Relaxed);
            if rd > self.reported_router {
                warn!(
                    dropped = rd - self.reported_router,
                    "event sink router fell behind; raw query events dropped"
                );
                self.reported_router = rd;
            }
            let watchers = self.watchers.load();
            for (name, counter) in watchers.iter() {
                let d = counter.load(Ordering::Relaxed);
                let prev = self.reported.entry(name.clone()).or_insert(0);
                if d > *prev {
                    warn!(
                        sink = %name,
                        dropped = d - *prev,
                        "event sink fell behind; events dropped"
                    );
                    *prev = d;
                }
            }
            self.reported
                .retain(|k, _| watchers.iter().any(|(name, _)| name == k));
        }
    }
}

/// Dedicated low-priority router thread: resolves `RawQueryEvent` batches into typed
/// `SinkEvent::Query` rows and fans out `Arc<SinkEvent>` to each matching sink's bounded channel.
fn router_loop(
    pipeline: &Arc<Pipeline>,
    targets: &Arc<ArcSwap<RouterTargets>>,
    batch_rx: &Receiver<RawBatch>,
    free_tx: &SyncSender<RawBatch>,
) {
    let mut lists: Vec<String> = Vec::new();
    let mut snapshot: usize = 0;

    while let Ok(mut batch) = batch_rx.recv() {
        let cur = targets.load();
        if !cur.outs.is_empty() && cur.privacy_level < 3 {
            refresh_lists(pipeline, &mut lists, &mut snapshot);
            let state = pipeline.current();
            let schedules = pipeline.schedules.load();
            for raw in batch.drain(..) {
                if !cur.query_union.matches(&raw.ev) {
                    continue;
                }
                let mut matched_any = false;
                let mut resolved: Option<Arc<SinkEvent>> = None;
                for o in &cur.outs {
                    if !o.wants_query(&raw.ev) {
                        continue;
                    }
                    let ev = resolved.get_or_insert_with(|| {
                        matched_any = true;
                        let row = resolve_query_row(
                            &raw.ev,
                            raw.name.as_wire(),
                            cur.privacy_level,
                            &cur.node,
                            pipeline,
                            &state,
                            &lists,
                            &schedules.names,
                        );
                        let trace_id = query_trace_id(&row);
                        Arc::new(SinkEvent::Query {
                            blocked: raw.ev.status == Status::Blocked,
                            row,
                            trace_id,
                        })
                    });
                    match o.tx.try_send(Arc::clone(ev)) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                            o.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let _ = matched_any;
            }
        } else {
            batch.clear();
        }
        let _ = free_tx.try_send(batch);
    }
}

fn refresh_lists(pipeline: &Arc<Pipeline>, lists: &mut Vec<String>, snapshot: &mut usize) {
    let f = pipeline.filter.load();
    let snap = f.as_ref().and_then(|f| f.matcher.snapshot());
    let ptr = snap.map_or(0, |s| Arc::as_ptr(s) as usize);
    if ptr != *snapshot {
        *lists = snap
            .map(|s| s.manifest.lists.iter().map(|l| l.name.clone()).collect())
            .unwrap_or_default();
        *snapshot = ptr;
    }
}

/// REQ: OBS-010 (T59.1, ADR-292) — resolves a raw query event into the API's [`QueryRow`] on the
/// router thread, respecting the privacy level and resolving `ev.client_ref` first so MAC- and
/// client-ID-matched devices keep their configured `clientName`.
#[allow(clippy::too_many_arguments)]
fn resolve_query_row(
    e: &QueryEvent,
    wire: &[u8],
    privacy: u8,
    node: &str,
    pipeline: &Pipeline,
    state: &crate::pipeline::Dynamic,
    lists: &[String],
    schedule_names: &[(u16, String)],
) -> QueryRow {
    let mut ev = *e;
    if privacy >= 2 {
        ev.client_ip = [0; 16];
        ev.client_ref = 0;
    }
    let name = if privacy >= 1 {
        telltale_telemetry::event::dotted(&telltale_store::qlog::hidden_name(wire))
    } else {
        telltale_telemetry::event::dotted(wire)
    };
    let policy = &state.policy;
    let (client_name, by_client_id) = if privacy < 2 {
        if let Some(idx) = ev
            .client_ref
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            && let Some(c) = policy.clients.clients().get(idx)
        {
            (
                Some(c.name.to_string()),
                policy.clients.client_id_keyed(idx),
            )
        } else {
            let v6 = std::net::Ipv6Addr::from(ev.client_ip);
            let ip = v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4);
            let id =
                policy
                    .clients
                    .identify(ip, None, None, &pipeline.neighbors, &pipeline.workloads);
            (policy.clients.client(id).map(|c| c.name.to_string()), false)
        }
    } else {
        (None, false)
    };
    let (list, rule) =
        crate::api_backend::rule_labels(ev.rule, lists, &policy.quick, schedule_names);
    let upstream = (ev.upstream != 0)
        .then(|| {
            state
                .router
                .upstreams()
                .iter()
                .find(|u| u.id == ev.upstream)
                .map(|u| u.name.clone())
        })
        .flatten();
    QueryRow {
        time: telltale_api::time::format_us(ev.ts_us),
        ts_unix_micros: ev.ts_us,
        client: telltale_telemetry::agg::client_text(ev.client_ip),
        client_name,
        by_client_id,
        group: policy
            .clients
            .groups()
            .get(usize::from(ev.group))
            .map(|g| g.name.to_string()),
        name,
        qtype: crate::api_backend::qtype_name(ev.qtype),
        status: ev.status.label().to_owned(),
        rcode: ev.rcode.map(crate::api_backend::rcode_name),
        proto: ev.proto.label().to_owned(),
        list,
        rule,
        upstream,
        total_ms: crate::api_backend::ms(u64::from(ev.t_total_us)),
        upstream_ms: crate::api_backend::ms(u64::from(ev.t_upstream_us)),
        response_bytes: ev.resp_size,
        answers: ev.answers,
        node: Some(node.to_owned()),
    }
}

/// JSON lines appended to `path`, rotated at `max_bytes` to `<path>.1` .. `<path>.<keep>`.
fn file_writer(c: &SinkConfig, rx: &Receiver<Arc<SinkEvent>>, metrics: &SinkMetrics) {
    let Some(path) = c
        .path
        .as_ref()
        .map(|p| std::path::PathBuf::from(p.as_str()))
    else {
        return;
    };
    let open = |p: &std::path::Path| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map(|f| {
                let len = f.metadata().map_or(0, |m| m.len());
                (std::io::BufWriter::new(f), len)
            })
    };
    let mut file = match open(&path) {
        Ok(f) => Some(f),
        Err(e) => {
            metrics.record_error(&e.to_string());
            warn!(sink = %c.name, path = %path.display(), error = %e, "event sink can't open its file");
            None
        }
    };
    loop {
        let ev = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if file.is_none() {
            file = open(&path).ok();
        }
        let Some((w, len)) = file.as_mut() else {
            if ev.is_some() {
                metrics.record_error("file unavailable");
                metrics.dropped.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        };
        let Some(ev) = ev else {
            let _ = w.flush();
            continue;
        };
        let Some(line) = ev.to_json_string() else {
            continue;
        };
        if let Err(e) = writeln!(w, "{line}") {
            metrics.record_error(&e.to_string());
            metrics.dropped.fetch_add(1, Ordering::Relaxed);
            file = None;
            continue;
        }
        metrics.record_sent(ev.stream(), 1);
        *len += line.len() as u64 + 1;
        if *len >= c.max_bytes.bytes() {
            let _ = w.flush();
            drop(file.take());
            rotate(&path, c.keep);
            file = open(&path).ok();
        }
    }
    if let Some((mut w, _)) = file {
        let _ = w.flush();
    }
}

/// REQ: OBS-010 (T59.2, ADR-292) — JSON lines written to process stdout (for Kubernetes `DaemonSets`).
fn stdout_writer(rx: &Receiver<Arc<SinkEvent>>, metrics: &SinkMetrics) {
    let mut writer = std::io::BufWriter::new(std::io::stdout());
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => {
                if let Some(line) = ev.to_json_string() {
                    if let Err(e) = writeln!(writer, "{line}") {
                        metrics.record_error(&e.to_string());
                        metrics.dropped.fetch_add(1, Ordering::Relaxed);
                    } else {
                        metrics.record_sent(ev.stream(), 1);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = writer.flush();
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = writer.flush();
}

/// `path` → `path.1` → ... → `path.<keep>` (the oldest is removed).
fn rotate(path: &std::path::Path, keep: u32) {
    let numbered = |n: u32| {
        let mut s = path.as_os_str().to_owned();
        s.push(format!(".{n}"));
        std::path::PathBuf::from(s)
    };
    if keep == 0 {
        let _ = std::fs::remove_file(path);
        return;
    }
    let _ = std::fs::remove_file(numbered(keep));
    for n in (1..keep).rev() {
        let _ = std::fs::rename(numbered(n), numbered(n + 1));
    }
    let _ = std::fs::rename(path, numbered(1));
}

/// One RFC 5424 message for a query event (preserved for unit tests and callers).
#[cfg(test)]
pub(crate) fn syslog_message(
    facility: u8,
    blocked: bool,
    time: &str,
    host: &str,
    json: &str,
) -> String {
    self::format::syslog_message_with_msgid(
        facility,
        if blocked { 5 } else { 6 },
        time,
        host,
        "query",
        json,
    )
}

const MAX_PEM_FILE_BYTES: usize = 64 * 1024;

/// Reads a bounded regular PEM file (`<= 64 KiB`) without blocking on FIFOs or special devices.
fn read_pem_file(path: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.len() > MAX_PEM_FILE_BYTES as u64 {
        return Err(format!("{path}: exceeds {MAX_PEM_FILE_BYTES} bytes"));
    }
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// Parses optional PEM certificates from either a file (`tls_ca`) or inline PEM (`tls_ca_pem`).
fn load_extra_roots(
    tls_ca: Option<&str>,
    tls_ca_pem: Option<&str>,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject as _;
    let mut certs = Vec::new();
    if let Some(f) = tls_ca {
        let raw = read_pem_file(f)?;
        let mut slice = raw.as_slice();
        for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut slice) {
            certs.push(cert.map_err(|e| format!("{f}: {e}"))?);
        }
    }
    if let Some(pem) = tls_ca_pem {
        let mut slice = pem.as_bytes();
        for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut slice) {
            certs.push(cert.map_err(|e| format!("tls_ca_pem: {e}"))?);
        }
    }
    Ok(certs)
}

/// REQ: OBS-010 (T59.6, ADR-292) — parses optional mTLS client certificate chain and private key
/// from either files (`tls_cert_file` / `tls_key_file`) or inline PEM (`tls_cert_pem` / `tls_key_pem`).
fn load_client_identity(
    c: &SinkConfig,
) -> Result<
    Option<(
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
    String,
> {
    use rustls::pki_types::pem::PemObject as _;
    let (cert_bytes, key_bytes, label) =
        if let (Some(cf), Some(kf)) = (c.tls_cert_file.as_deref(), c.tls_key_file.as_deref()) {
            (read_pem_file(cf)?, read_pem_file(kf)?, "tls_cert_file")
        } else if let (Some(cp), Some(kp)) = (c.tls_cert_pem.as_deref(), c.tls_key_pem.as_deref()) {
            (
                cp.as_bytes().to_vec(),
                kp.as_bytes().to_vec(),
                "tls_cert_pem",
            )
        } else {
            return Ok(None);
        };
    let mut cert_slice = cert_bytes.as_slice();
    let mut certs = Vec::new();
    for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut cert_slice) {
        certs.push(cert.map_err(|e| format!("{label}: {e}"))?);
    }
    if certs.is_empty() {
        return Err(format!("{label}: no PEM certificate found"));
    }
    let mut key_slice = key_bytes.as_slice();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut key_slice)
        .map_err(|e| format!("mTLS private key: {e}"))?;
    Ok(Some((certs, key)))
}

/// Builds a `rustls::ClientConfig` with public Mozilla roots, optional `tls_ca` / `tls_ca_pem`,
/// and optional mTLS client identity (`tls_cert_file`/`tls_key_file` or `tls_cert_pem`/`tls_key_pem`),
/// using the process-default hybrid post-quantum provider (ADR-247).
fn build_tls_config(c: &SinkConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in load_extra_roots(c.tls_ca.as_deref(), c.tls_ca_pem.as_deref())? {
        roots.add(cert).map_err(|e| format!("tls_ca: {e}"))?;
    }
    let builder =
        rustls::ClientConfig::builder_with_provider(telltale_net::tls::process_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots);
    let cfg = if let Some((certs, key)) = load_client_identity(c)? {
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("mTLS client cert/key: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime: Option<std::time::SystemTime>,
}

fn file_stamp(path: &str) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        len: meta.len(),
        mtime: meta.modified().ok(),
    })
}

/// REQ: OBS-010 (T59.6, ADR-292) — caches a `rustls::ClientConfig` and detects on-disk mTLS
/// certificate/key rotation (`tls_cert_file` / `tls_key_file`, e.g. cert-manager or Vault Agent)
/// without restarting TelltaleDNS.
struct TlsClientCache {
    sink: SinkConfig,
    cfg: Arc<rustls::ClientConfig>,
    last_check: Instant,
    stamps: Option<(Option<FileStamp>, Option<FileStamp>)>,
}

impl TlsClientCache {
    fn new(sink: &SinkConfig) -> Result<Self, String> {
        let cfg = build_tls_config(sink)?;
        let stamps = match (sink.tls_cert_file.as_deref(), sink.tls_key_file.as_deref()) {
            (Some(cf), Some(kf)) => Some((file_stamp(cf), file_stamp(kf))),
            _ => None,
        };
        Ok(Self {
            sink: sink.clone(),
            cfg,
            last_check: Instant::now(),
            stamps,
        })
    }

    fn current(&self) -> &Arc<rustls::ClientConfig> {
        &self.cfg
    }

    /// Checks for on-disk mTLS cert/key rotation once every `SECRET_CACHE_TTL` (or immediately
    /// when `force` is true, e.g. after a TLS error). Returns `true` when reloaded.
    fn refresh_if_rotated(&mut self, force: bool) -> bool {
        let (Some(cf), Some(kf)) = (
            self.sink.tls_cert_file.as_deref(),
            self.sink.tls_key_file.as_deref(),
        ) else {
            return false;
        };
        if !force && self.last_check.elapsed() < SECRET_CACHE_TTL {
            return false;
        }
        self.last_check = Instant::now();
        let next = Some((file_stamp(cf), file_stamp(kf)));
        if !force && next == self.stamps {
            return false;
        }
        match build_tls_config(&self.sink) {
            Ok(rebuilt) => {
                self.cfg = rebuilt;
                self.stamps = next;
                true
            }
            Err(e) => {
                warn!(sink = %self.sink.name, error = %e, "mTLS client cert reload failed; keeping previous identity");
                false
            }
        }
    }
}

fn tls_server_name(
    override_name: Option<&str>,
    fallback_host: &str,
) -> Result<rustls::pki_types::ServerName<'static>, String> {
    let raw = override_name.unwrap_or(fallback_host);
    rustls::pki_types::ServerName::try_from(raw.to_owned())
        .map_err(|_| format!("invalid TLS server name {raw}"))
}

/// REQ: OBS-010 (T9.11, T59.2, T59.6) — TLS client for `tls://` syslog collectors.
fn syslog_tls(c: &SinkConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    build_tls_config(c)
}

/// REQ: OBS-010, API-002 (T59.1, ADR-292) — resolves a syslog `host:port` target and refuses
/// link-local, cloud-metadata, and unspecified addresses (SSRF guard) while allowing loopback and
/// private LAN collectors.
pub(crate) fn resolve_syslog_addr(target: &str) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve {target}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {target}: no addresses"));
    }
    if let Some(bad) = addrs
        .iter()
        .find(|a| telltale_filter::fetch::is_link_local_or_metadata(a.ip()))
    {
        return Err(format!(
            "{target} resolved to refused link-local/metadata/unspecified address {}",
            bad.ip()
        ));
    }
    Ok(addrs[0])
}

/// A stream to a TCP or TLS syslog collector with bounded connect/write timeouts and SSRF check.
fn syslog_connect(
    target: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    sni_override: Option<&str>,
) -> Result<Box<dyn Write + Send>, String> {
    let addr = resolve_syslog_addr(target)?;
    let t = TcpStream::connect_timeout(&addr, SYSLOG_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = t.set_write_timeout(Some(SYSLOG_TIMEOUT));
    let _ = t.set_read_timeout(Some(SYSLOG_TIMEOUT));
    let Some(cfg) = tls else {
        return Ok(Box::new(t));
    };
    let host = target
        .rsplit_once(':')
        .map_or(target, |(h, _)| h)
        .trim_matches(|ch| ch == '[' || ch == ']');
    let name = tls_server_name(sni_override, host)?;
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).map_err(|e| e.to_string())?;
    Ok(Box::new(rustls::StreamOwned::new(conn, t)))
}

#[cfg(unix)]
fn send_unix_syslog(path: &str, msg: &str) -> Result<(), String> {
    use std::os::unix::net::{UnixDatagram, UnixStream};
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.set_write_timeout(Some(SYSLOG_TIMEOUT));
        if sock.send_to(msg.as_bytes(), path).is_ok() {
            return Ok(());
        }
    }
    let mut stream = UnixStream::connect(path).map_err(|e| format!("{path}: {e}"))?;
    let _ = stream.set_write_timeout(Some(SYSLOG_TIMEOUT));
    writeln!(stream, "{msg}").map_err(|e| format!("{path}: {e}"))?;
    stream.flush().map_err(|e| format!("{path}: {e}"))
}

#[cfg(not(unix))]
fn send_unix_syslog(_path: &str, _msg: &str) -> Result<(), String> {
    Err("unix:// syslog sockets are only supported on Unix".to_owned())
}

/// Sends one syslog message synchronously (for test-event delivery).
fn send_one_syslog_message(c: &SinkConfig, addr: &str, msg: &str) -> Result<(), String> {
    if let Some(path) = addr.strip_prefix("unix://") {
        return send_unix_syslog(path, msg);
    }
    if let Some(target) = addr.strip_prefix("udp://") {
        let dest = resolve_syslog_addr(target)?;
        let sock = UdpSocket::bind(if dest.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .map_err(|e| e.to_string())?;
        sock.send_to(msg.as_bytes(), dest)
            .map(|_| ())
            .map_err(|e| e.to_string())
    } else if let Some(target) = addr.strip_prefix("tcp://") {
        let mut s = syslog_connect(target, None, None)?;
        write!(s, "{} {msg}", msg.len()).map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())
    } else if let Some(target) = addr.strip_prefix("tls://") {
        let tls = syslog_tls(c)?;
        let mut s = syslog_connect(target, Some(&tls), c.tls_server_name.as_deref())?;
        write!(s, "{} {msg}", msg.len()).map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())
    } else {
        Err("invalid syslog address".to_owned())
    }
}

/// Syslog over UDP, TCP, TLS (RFC 6587/5425), or Unix socket (`unix:///dev/log`).
fn syslog_writer(
    c: &SinkConfig,
    rx: &Receiver<Arc<SinkEvent>>,
    host: &str,
    metrics: &SinkMetrics,
    shutdown: &AtomicBool,
) {
    let addr = c.address.as_ref().map_or("", |a| a.as_str()).to_owned();
    let Some((scheme, target)) = addr.split_once("://") else {
        return;
    };
    let target = target.to_owned();
    let mut tls_cache = if scheme == "tls" {
        match TlsClientCache::new(c) {
            Ok(t) => Some(t),
            Err(e) => {
                metrics.record_error(&e);
                warn!(sink = %c.name, error = %e, "event sink disabled: its TLS settings");
                return;
            }
        }
    } else {
        None
    };
    let sni = c.tls_server_name.as_deref();
    let mut sock: Option<UdpSocket> = None;
    let mut tcp: Option<Box<dyn Write + Send>> = None;
    let mut warned = false;
    loop {
        let ev = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => ev,
            Err(RecvTimeoutError::Timeout) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(cache) = tls_cache.as_mut()
            && cache.refresh_if_rotated(false)
        {
            tcp = None;
        }
        let Some(msg) = format_syslog_event(c, &ev, host) else {
            continue;
        };
        let result = match scheme {
            "unix" => send_unix_syslog(&target, &msg),
            "udp" => send_udp_syslog(&target, &msg, &mut sock),
            _ => send_stream_syslog(
                &target,
                tls_cache.as_ref().map(TlsClientCache::current),
                sni,
                &msg,
                &mut tcp,
            ),
        };
        match result {
            Ok(()) => {
                metrics.record_sent(ev.stream(), 1);
                warned = false;
            }
            Err(e) => {
                if let Some(cache) = tls_cache.as_mut()
                    && cache.refresh_if_rotated(true)
                {
                    tcp = None;
                }
                metrics.record_error(&e);
                metrics.dropped.fetch_add(1, Ordering::Relaxed);
                if !warned {
                    warn!(sink = %c.name, address = %addr, error = %e, "event sink can't reach its syslog collector");
                    warned = true;
                }
            }
        }
    }
}

fn send_udp_syslog(target: &str, msg: &str, sock: &mut Option<UdpSocket>) -> Result<(), String> {
    let dest = resolve_syslog_addr(target)?;
    if sock.is_none() {
        *sock = UdpSocket::bind(if dest.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .ok();
    }
    match sock.as_ref() {
        Some(s) => s
            .send_to(msg.as_bytes(), dest)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        None => Err("cannot bind UDP socket".to_owned()),
    }
}

fn send_stream_syslog(
    target: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    sni: Option<&str>,
    msg: &str,
    tcp: &mut Option<Box<dyn Write + Send>>,
) -> Result<(), String> {
    if tcp.is_none() {
        *tcp = Some(syslog_connect(target, tls, sni)?);
    }
    let ok = tcp
        .as_mut()
        .is_some_and(|t| write!(t, "{} {msg}", msg.len()).is_ok() && t.flush().is_ok());
    if ok {
        Ok(())
    } else {
        *tcp = None;
        Err("write failed".to_owned())
    }
}

/// Parsed HTTP webhook target (pre-computed once when the worker starts).
struct ParsedUrl {
    raw: String,
    https: bool,
    bare_host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        let uri: http::Uri = raw
            .parse()
            .map_err(|e| format!("invalid webhook url: {e}"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(format!(
                    "unsupported webhook scheme {}",
                    other.unwrap_or("(none)")
                ));
            }
        };
        let host = uri
            .host()
            .ok_or_else(|| "webhook url has no host".to_owned())?;
        let bare_host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let is_v6 = bare_host.contains(':');
        let host_header = match (is_v6, uri.port_u16()) {
            (true, Some(p)) => format!("[{bare_host}]:{p}"),
            (true, None) => format!("[{bare_host}]"),
            (false, Some(p)) => format!("{bare_host}:{p}"),
            (false, None) => bare_host.clone(),
        };
        let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
        Ok(Self {
            raw: raw.to_owned(),
            https,
            bare_host,
            port,
            host_header,
            path_and_query,
        })
    }
}

/// REQ: OBS-010 (T59.1, T59.2, ADR-292) — resolves inline or file-backed auth token and custom
/// HTTP headers with a 60 s cache TTL and immediate invalidation on HTTP 401/403.
struct SecretHeadersCache {
    inline_token: Option<String>,
    token_file: Option<String>,
    token_scheme: String,
    cached_token: Option<(String, Instant)>,
    inline_headers: Vec<(String, String)>,
    headers_file: Option<String>,
    cached_headers: Option<(Vec<(String, String)>, Instant)>,
}

impl SecretHeadersCache {
    fn from_config(c: &SinkConfig) -> Self {
        Self {
            inline_token: c.token.as_ref().map(|t| t.as_str().trim().to_owned()),
            token_file: c.token_file.as_ref().map(|p| p.as_str().to_owned()),
            token_scheme: c.token_scheme.as_str().to_owned(),
            cached_token: None,
            inline_headers: c
                .headers
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
                .collect(),
            headers_file: c.headers_file.as_ref().map(|p| p.as_str().to_owned()),
            cached_headers: None,
        }
    }

    fn invalidate(&mut self) {
        self.cached_token = None;
        self.cached_headers = None;
    }

    fn auth_header(&mut self) -> Result<Option<String>, String> {
        if let Some(tok) = &self.inline_token {
            return Ok(Some(format!("{} {tok}", self.token_scheme)));
        }
        let Some(path) = self.token_file.as_deref() else {
            return Ok(None);
        };
        if let Some((val, at)) = &self.cached_token
            && at.elapsed() < SECRET_CACHE_TTL
        {
            return Ok(Some(val.clone()));
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let header = format!("{} {}", self.token_scheme, raw.trim());
        self.cached_token = Some((header.clone(), Instant::now()));
        Ok(Some(header))
    }

    fn extra_headers(&mut self) -> Result<Vec<(String, String)>, String> {
        if let Some(path) = self.headers_file.as_deref() {
            if let Some((vals, at)) = &self.cached_headers
                && at.elapsed() < SECRET_CACHE_TTL
            {
                return Ok(vals.clone());
            }
            let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            let parsed = parse_headers_file(&raw)?;
            self.cached_headers = Some((parsed.clone(), Instant::now()));
            return Ok(parsed);
        }
        Ok(self.inline_headers.clone())
    }
}

fn parse_headers_file(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(format!(
                "headers_file line {}: expected `Name: Value`",
                idx + 1
            ));
        };
        let k = k.trim();
        if k.is_empty()
            || k.as_bytes()
                .iter()
                .any(|b| !b.is_ascii_graphic() || *b == b':')
        {
            return Err(format!(
                "headers_file line {}: invalid header name",
                idx + 1
            ));
        }
        out.push((k.to_owned(), v.trim().to_owned()));
    }
    Ok(out)
}

/// REQ: OBS-010 (T59.1, T59.2, ADR-292) — persistent HTTP/1.1 keep-alive client for one webhook
/// sink (or proxy-routed `fetch::Client` when `use_proxy = true` and `[outbound] proxy` is set).
struct WebhookHttpClient {
    target: ParsedUrl,
    tls_cache: Option<TlsClientCache>,
    tls_server_name: Option<String>,
    sender: Option<hyper::client::conn::http1::SendRequest<Full<Bytes>>>,
    conn_task: Option<tokio::task::JoinHandle<()>>,
    proxied: Option<telltale_filter::fetch::Client>,
    secrets: SecretHeadersCache,
}

impl WebhookHttpClient {
    fn new(c: &SinkConfig, proxy: Option<String>) -> Result<Self, String> {
        let raw_url = c.url.as_deref().unwrap_or("");
        let target = ParsedUrl::parse(raw_url)?;
        let proxied = if let Some(p) = proxy {
            let parsed = telltale_filter::fetch::Proxy::parse(&p)
                .map_err(|e| format!("[outbound] proxy: {e}"))?;
            let roots = load_extra_roots(c.tls_ca.as_deref(), c.tls_ca_pem.as_deref())?;
            Some(
                telltale_filter::fetch::Client::new(
                    Arc::new(telltale_filter::fetch::SystemResolver),
                    &roots,
                )?
                .with_proxy(Some(parsed)),
            )
        } else {
            None
        };
        let tls_cache = if target.https && proxied.is_none() {
            Some(TlsClientCache::new(c)?)
        } else {
            None
        };
        Ok(Self {
            target,
            tls_cache,
            tls_server_name: c.tls_server_name.as_deref().map(str::to_owned),
            sender: None,
            conn_task: None,
            proxied,
            secrets: SecretHeadersCache::from_config(c),
        })
    }

    fn drop_conn(&mut self) {
        self.sender = None;
        if let Some(task) = self.conn_task.take() {
            task.abort();
        }
    }

    async fn connect(&mut self) -> Result<(), String> {
        self.drop_conn();
        let addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((self.target.bare_host.as_str(), self.target.port))
                .await
                .map_err(|e| format!("resolve {}: {e}", self.target.bare_host))?
                .collect();
        if addrs.is_empty() {
            return Err(format!("resolve {}: no addresses", self.target.bare_host));
        }
        if let Some(bad) = addrs
            .iter()
            .find(|a| telltale_filter::fetch::is_link_local_or_metadata(a.ip()))
        {
            return Err(format!(
                "{} resolved to refused link-local/metadata/unspecified address {}",
                self.target.bare_host,
                bad.ip()
            ));
        }
        let mut last_err = String::new();
        let mut tcp = None;
        for addr in &addrs {
            match tokio::net::TcpStream::connect(*addr).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_err = format!("connect {addr}: {e}"),
            }
        }
        let tcp = tcp.ok_or(last_err)?;

        if let Some(cache) = &self.tls_cache {
            let tls = tokio_rustls::TlsConnector::from(Arc::clone(cache.current()));
            let name = tls_server_name(
                self.tls_server_name.as_deref(),
                self.target.bare_host.as_str(),
            )?;
            let stream = tls
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS with {}: {e}", self.target.bare_host))?;
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| format!("HTTP handshake: {e}"))?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            self.sender = Some(sender);
            self.conn_task = Some(task);
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| format!("HTTP handshake: {e}"))?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            self.sender = Some(sender);
            self.conn_task = Some(task);
        }
        Ok(())
    }

    async fn post(
        &mut self,
        content_type: &'static str,
        body: Bytes,
        content_encoding: Option<&'static str>,
    ) -> Result<(), String> {
        if let Some(cache) = self.tls_cache.as_mut()
            && cache.refresh_if_rotated(false)
        {
            self.drop_conn();
        }
        let auth = self.secrets.auth_header()?;
        let extra = self.secrets.extra_headers()?;
        if let Some(client) = &self.proxied {
            let mut req = http::Request::post(self.target.raw.as_str())
                .header(http::header::CONTENT_TYPE, content_type)
                .header(http::header::USER_AGENT, "TelltaleDNS");
            if let Some(enc) = content_encoding {
                req = req.header(http::header::CONTENT_ENCODING, enc);
            }
            if let Some(a) = &auth {
                req = req.header(http::header::AUTHORIZATION, a.as_str());
            }
            for (k, v) in &extra {
                req = req.header(k.as_str(), v.as_str());
            }
            let req = req.body(body.to_vec()).map_err(|e| e.to_string())?;
            let resp = client
                .request(req, MAX_HTTP_RESP_BYTES as u64)
                .await
                .map_err(|e| e.message)?;
            if resp.status().is_success() {
                return Ok(());
            }
            if matches!(resp.status().as_u16(), 401 | 403) {
                self.secrets.invalidate();
            }
            return Err(format!("HTTP {}", resp.status()));
        }
        self.post_keepalive(
            content_type,
            body,
            content_encoding,
            auth.as_deref(),
            &extra,
        )
        .await
    }

    async fn post_keepalive(
        &mut self,
        content_type: &'static str,
        body: Bytes,
        content_encoding: Option<&'static str>,
        auth: Option<&str>,
        extra: &[(String, String)],
    ) -> Result<(), String> {
        for attempt in 0..2u8 {
            let reused = if let Some(s) = self.sender.as_mut() {
                if s.ready().await.is_ok() {
                    true
                } else {
                    self.connect().await?;
                    false
                }
            } else {
                self.connect().await?;
                false
            };
            let mut req = http::Request::post(self.target.path_and_query.as_str())
                .header(http::header::HOST, self.target.host_header.as_str())
                .header(http::header::CONTENT_TYPE, content_type)
                .header(http::header::USER_AGENT, "TelltaleDNS")
                .header(http::header::CONNECTION, "keep-alive");
            if let Some(enc) = content_encoding {
                req = req.header(http::header::CONTENT_ENCODING, enc);
            }
            if let Some(a) = auth {
                req = req.header(http::header::AUTHORIZATION, a);
            }
            for (k, v) in extra {
                req = req.header(k.as_str(), v.as_str());
            }
            let req = req
                .body(Full::new(body.clone()))
                .map_err(|e| e.to_string())?;
            let Some(sender) = self.sender.as_mut() else {
                return Err("webhook connection unavailable".to_owned());
            };
            match sender.send_request(req).await {
                Ok(resp) => {
                    let status = resp.status();
                    let close = resp
                        .headers()
                        .get(http::header::CONNECTION)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.eq_ignore_ascii_case("close"));
                    let mut resp_body = resp.into_body();
                    let mut read = 0usize;
                    let mut drained_ok = true;
                    while let Some(frame) = resp_body.frame().await {
                        if let Ok(f) = frame {
                            if let Some(chunk) = f.data_ref() {
                                read += chunk.len();
                                if read > MAX_HTTP_RESP_BYTES {
                                    drained_ok = false;
                                    break;
                                }
                            }
                        } else {
                            drained_ok = false;
                            break;
                        }
                    }
                    if close || !drained_ok {
                        self.drop_conn();
                    }
                    if status.is_success() {
                        return Ok(());
                    }
                    if matches!(status.as_u16(), 401 | 403) {
                        self.secrets.invalidate();
                    }
                    return Err(format!("HTTP {status}"));
                }
                Err(e) => {
                    self.drop_conn();
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(format!("HTTP send: {e}"));
                }
            }
        }
        Err("webhook send failed".to_owned())
    }
}

impl Drop for WebhookHttpClient {
    fn drop(&mut self) {
        self.drop_conn();
    }
}

fn sleep_interruptible(dur: Duration, shutdown: &AtomicBool) -> bool {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if shutdown.load(Ordering::Acquire) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
    shutdown.load(Ordering::Acquire)
}

/// Batches of `batch` events (or whatever arrived in `flush_secs`) posted to `url`.
#[allow(clippy::too_many_arguments)]
fn webhook_writer(
    c: &SinkConfig,
    proxy: Option<String>,
    rx: &Receiver<Arc<SinkEvent>>,
    metrics: &SinkMetrics,
    shutdown: &AtomicBool,
    rt: &tokio::runtime::Handle,
    host: &str,
    spill: Option<&Spill>,
) {
    let mut client = match WebhookHttpClient::new(c, proxy) {
        Ok(cl) => cl,
        Err(e) => {
            metrics.record_error(&e);
            warn!(sink = %c.name, error = %e, "event sink disabled");
            return;
        }
    };
    let resource = (c.format == SinkFormat::OtlpLogs).then(|| crate::otlp::resource(host));
    let batch = usize::try_from(c.batch.max(1)).unwrap_or(500);
    let wait = Duration::from_secs(u64::from(c.flush_secs.max(1)));
    let ct = webhook_content_type(c.format);
    let mut buf: Vec<Arc<SinkEvent>> = Vec::with_capacity(batch);
    let mut first: Option<Instant> = None;
    let mut open = true;

    while open || !buf.is_empty() {
        let left = first
            .map_or(wait, |f| wait.saturating_sub(f.elapsed()))
            .min(Duration::from_secs(1));
        if open {
            match rx.recv_timeout(left) {
                Ok(ev) => {
                    first.get_or_insert_with(Instant::now);
                    buf.push(ev);
                    if buf.len() < batch {
                        continue;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if shutdown.load(Ordering::Acquire) {
                        open = false;
                    } else if let Some(f) = first
                        && f.elapsed() < wait
                    {
                        continue;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => open = false,
            }
        }
        if buf.is_empty() {
            first = None;
            if !shutdown.load(Ordering::Acquire)
                && let Some(s) = spill
            {
                replay(
                    s,
                    c,
                    &mut client,
                    rt,
                    host,
                    resource.as_ref(),
                    batch,
                    metrics,
                );
            }
            continue;
        }

        deliver_webhook_batch(
            c,
            &buf,
            ct,
            &mut client,
            rt,
            host,
            resource.as_ref(),
            batch,
            metrics,
            shutdown,
            spill,
        );
        buf.clear();
        first = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_webhook_batch(
    c: &SinkConfig,
    buf: &[Arc<SinkEvent>],
    ct: &'static str,
    client: &mut WebhookHttpClient,
    rt: &tokio::runtime::Handle,
    host: &str,
    resource: Option<&serde_json::Value>,
    batch: usize,
    metrics: &SinkMetrics,
    shutdown: &AtomicBool,
    spill: Option<&Spill>,
) {
    let raw = encode_webhook_batch(c, buf, host, resource);
    let (encoded, content_encoding) = match compress_payload(c.compression, raw.into_bytes()) {
        Ok(v) => v,
        Err(e) => {
            metrics.record_error(&e);
            metrics
                .dropped
                .fetch_add(buf.len() as u64, Ordering::Relaxed);
            return;
        }
    };
    let body = Bytes::from(encoded);
    let mut delivered = false;
    for attempt in 0..3u32 {
        let res = rt.block_on(async {
            tokio::time::timeout(
                HTTP_TIMEOUT,
                client.post(ct, body.clone(), content_encoding),
            )
            .await
            .map_err(|_| "timed out".to_owned())?
        });
        match res {
            Ok(()) => {
                delivered = true;
                break;
            }
            Err(e) => {
                metrics.record_error(&e);
                if attempt == 2 || shutdown.load(Ordering::Acquire) {
                    warn!(sink = %c.name, error = %e, events = buf.len(), "event sink batch failed");
                    break;
                }
                if sleep_interruptible(Duration::from_secs(1 << attempt), shutdown) {
                    break;
                }
            }
        }
    }

    match (delivered, spill) {
        (true, Some(s)) => {
            count_batch_sent(metrics, buf);
            if !shutdown.load(Ordering::Acquire) {
                replay(s, c, client, rt, host, resource, batch, metrics);
            }
        }
        (true, None) => count_batch_sent(metrics, buf),
        (false, Some(s)) => {
            let lines: Vec<String> = buf.iter().filter_map(|e| e.to_json_string()).collect();
            if s.push(&lines) {
                info!(sink = %c.name, events = buf.len(), "event sink batch kept on disk until the collector is back");
            } else {
                metrics
                    .dropped
                    .fetch_add(buf.len() as u64, Ordering::Relaxed);
            }
        }
        (false, None) => {
            metrics
                .dropped
                .fetch_add(buf.len() as u64, Ordering::Relaxed);
        }
    }
}

fn count_batch_sent(metrics: &SinkMetrics, buf: &[Arc<SinkEvent>]) {
    let mut per_stream = [0u64; 4];
    for e in buf {
        if let Some(s) = e.stream() {
            per_stream[s.index()] += 1;
        }
    }
    for s in SinkStream::ALL {
        let n = per_stream[s.index()];
        if n > 0 {
            metrics.record_sent(Some(s), n);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn replay(
    s: &Spill,
    c: &SinkConfig,
    client: &mut WebhookHttpClient,
    rt: &tokio::runtime::Handle,
    host: &str,
    resource: Option<&serde_json::Value>,
    batch: usize,
    metrics: &SinkMetrics,
) {
    let ct = webhook_content_type(c.format);
    for _ in 0..20 {
        let (events, next) = s.take(batch);
        if events.is_empty() {
            return;
        }
        let count = events.len() as u64;
        let raw = encode_webhook_spilled_lines(c, &events, host, resource);
        let Ok((encoded, enc)) = compress_payload(c.compression, raw.into_bytes()) else {
            return;
        };
        let res = rt.block_on(async {
            tokio::time::timeout(HTTP_TIMEOUT, client.post(ct, Bytes::from(encoded), enc))
                .await
                .map_err(|_| "timed out".to_owned())?
        });
        if let Err(e) = res {
            metrics.record_error(&e);
            return;
        }
        metrics.record_sent(Some(SinkStream::Queries), count);
        s.commit(next);
    }
}

/// REQ: OBS-010 (T9.11, T59.2) — a webhook sink's refused batches on disk with live byte tracking.
pub(crate) struct Spill {
    path: std::path::PathBuf,
    pos: std::path::PathBuf,
    max: u64,
    bytes: Arc<AtomicU64>,
}

impl Spill {
    fn new(c: &SinkConfig, data_dir: &str, bytes: Arc<AtomicU64>) -> Option<Self> {
        let max = c.spill_max_bytes?.bytes();
        let safe: String = c
            .name
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let dir = std::path::Path::new(data_dir).join("sinks");
        let path = dir.join(format!("{safe}.spill"));
        let pos = dir.join(format!("{safe}.spill.pos"));
        let initial = std::fs::metadata(&path).map_or(0, |m| m.len());
        bytes.store(initial, Ordering::Relaxed);
        Some(Self {
            path,
            pos,
            max,
            bytes,
        })
    }

    fn update_bytes(&self) {
        let size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        self.bytes.store(size, Ordering::Relaxed);
    }

    fn offset(&self) -> u64 {
        std::fs::read_to_string(&self.pos)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    fn push(&self, events: &[String]) -> bool {
        let mut size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        let add: u64 = events.iter().map(|e| e.len() as u64 + 1).sum();
        if size + add > self.max {
            self.compact();
            size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
            if size + add > self.max {
                return false;
            }
        }
        if let Some(d) = self.path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        else {
            return false;
        };
        let mut out = String::with_capacity(usize::try_from(add).unwrap_or(0));
        for e in events {
            out.push_str(e);
            out.push('\n');
        }
        let ok = f.write_all(out.as_bytes()).is_ok();
        self.update_bytes();
        ok
    }

    fn take(&self, limit: usize) -> (Vec<String>, u64) {
        use std::io::{BufRead as _, Seek as _};
        let start = self.offset();
        let Ok(mut file) = std::fs::File::open(&self.path) else {
            return (Vec::new(), start);
        };
        if file.seek(std::io::SeekFrom::Start(start)).is_err() {
            return (Vec::new(), start);
        }
        let mut reader = std::io::BufReader::new(file);
        let (mut events, mut at) = (Vec::new(), start);
        let mut line = String::new();
        while events.len() < limit {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    at += read as u64;
                    let event = line.trim_end_matches('\n');
                    if !event.is_empty() {
                        events.push(event.to_owned());
                    }
                }
            }
        }
        (events, at)
    }

    fn commit(&self, next: u64) {
        let size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        if next >= size {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(&self.pos);
        } else {
            let _ = std::fs::write(&self.pos, next.to_string());
        }
        self.update_bytes();
    }

    fn compact(&self) {
        let start = self.offset();
        if start == 0 {
            return;
        }
        let Ok(data) = std::fs::read(&self.path) else {
            return;
        };
        let rest = data
            .get(usize::try_from(start).unwrap_or(usize::MAX)..)
            .unwrap_or_default();
        let tmp = self.path.with_extension("spill.tmp");
        if std::fs::write(&tmp, rest).is_ok() && std::fs::rename(&tmp, &self.path).is_ok() {
            let _ = std::fs::remove_file(&self.pos);
        }
        self.update_bytes();
    }
}

/// Unused helper import guard when `BTreeMap` is only needed by format/tests.
#[allow(dead_code)]
fn _keep_btree(_: &BTreeMap<String, String>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use telltale_telemetry::Proto;
    use telltale_telemetry::anomaly::Kind as AnomalyKind;

    fn sample_query_event(ip: Ipv4Addr, client_ref: u32, status: Status) -> QueryEvent {
        QueryEvent {
            ts_us: 1_760_000_000_000_000,
            client_ip: ip.to_ipv6_mapped().octets(),
            client_ref,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status,
            proto: Proto::Udp,
            flags: 0x8180,
            rule: None,
            upstream: 0,
            attempts: 0,
            t_total_us: 1200,
            t_upstream_us: 0,
            t_dnssec_us: 0,
            resp_size: 64,
            answers: 1,
        }
    }

    fn test_pipeline(toml: &str) -> (Config, Arc<Pipeline>) {
        let cfg = telltale_config::Loader::new()
            .toml_str("test.toml", toml)
            .load()
            .unwrap()
            .config;
        let router = Arc::new(telltale_upstream::Router::default());
        let policy =
            crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default());
        let cache = Arc::new(telltale_cache::Cache::new(
            telltale_cache::CachePolicy::default(),
        ));
        let pipeline = Pipeline::new(crate::pipeline::Settings::default(), cache, router, policy);
        (cfg, pipeline)
    }

    #[test]
    fn obs_010_syslog_tls_prefers_the_hybrid_key_exchange() {
        let c: SinkConfig = toml::from_str(
            "name = \"syslog/1\"\ntype = \"syslog\"\naddress = \"tls://collector.test:6514\"\n",
        )
        .unwrap();
        let cfg = syslog_tls(&c).unwrap();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&rustls::NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn obs_010_syslog_message() {
        let m = syslog_message(16, true, "2026-10-06T10:00:00.000Z", "pi dns", "{\"a\":1}");
        assert_eq!(
            m,
            "<133>1 2026-10-06T10:00:00.000Z pidns telltale - query - {\"a\":1}"
        );
        let m = syslog_message(1, false, "t", "", "{}");
        assert!(m.starts_with("<14>1 t - telltale"), "{m}");
    }

    #[test]
    fn obs_010_syslog_ssrf_rejects_metadata_and_allows_lan() {
        assert!(resolve_syslog_addr("169.254.169.254:514").is_err());
        assert!(resolve_syslog_addr("[fe80::1]:514").is_err());
        assert!(resolve_syslog_addr("[fd00:ec2::254]:514").is_err());
        assert!(resolve_syslog_addr("0.0.0.0:514").is_err());
        assert!(resolve_syslog_addr("[::]:514").is_err());

        assert!(resolve_syslog_addr("127.0.0.1:514").is_ok());
        assert!(resolve_syslog_addr("10.20.30.40:514").is_ok());
        assert!(resolve_syslog_addr("192.168.1.50:6514").is_ok());
    }

    #[test]
    fn obs_010_client_ref_resolves_mac_and_client_id_devices() {
        let toml = r#"
[[client]]
name = "mac-laptop"
match = ["aa:bb:cc:dd:ee:ff"]

[[client]]
name = "phone-doh"
match = ["id:phone-1"]
"#;
        let (_cfg, pipeline) = test_pipeline(toml);
        let state = pipeline.current();
        let wire = b"\x07example\x03com\x00";

        let ev_mac = sample_query_event(Ipv4Addr::new(192, 0, 2, 10), 1, Status::Cached);
        let row_mac = resolve_query_row(&ev_mac, wire, 0, "n1", &pipeline, &state, &[], &[]);
        assert_eq!(row_mac.client_name.as_deref(), Some("mac-laptop"));
        assert!(!row_mac.by_client_id);

        let ev_id = sample_query_event(Ipv4Addr::new(192, 0, 2, 11), 2, Status::Cached);
        let row_id = resolve_query_row(&ev_id, wire, 0, "n1", &pipeline, &state, &[], &[]);
        assert_eq!(row_id.client_name.as_deref(), Some("phone-doh"));
        assert!(row_id.by_client_id);

        let row_p2 = resolve_query_row(&ev_id, wire, 2, "n1", &pipeline, &state, &[], &[]);
        assert_eq!(row_p2.client_name, None);
        assert!(!row_p2.by_client_id);
        assert_eq!(row_p2.client, "::");
    }

    #[tokio::test]
    async fn obs_010_privacy_level_3_suppresses_query_sink_events() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("events.jsonl");
        let toml = format!(
            "[telemetry.qlog]\nprivacy_level = 3\n[[telemetry.sink]]\nname = \"f\"\ntype = \"file\"\npath = \"{}\"\n",
            file.display()
        );
        let (cfg, pipeline) = test_pipeline(&toml);
        let mgr = SinkManager::new(&cfg, &pipeline, tokio::runtime::Handle::current());
        let mut agg = mgr.aggregator_sink();

        let rec = Record::Query(
            sample_query_event(Ipv4Addr::new(10, 0, 0, 5), 0, Status::Blocked),
            Name::from_wire(b"\x04ads\x07example\x03com\x00"),
        );
        agg.record(&rec);
        agg.tick(Instant::now());
        tokio::time::sleep(Duration::from_millis(120)).await;

        assert!(
            !file.exists()
                || std::fs::read_to_string(&file)
                    .unwrap_or_default()
                    .is_empty(),
            "privacy_level = 3 must not write query rows to sinks"
        );
    }

    #[tokio::test]
    async fn obs_010_sink_manager_hot_reloads_live() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("one.jsonl");
        let f2 = dir.path().join("two.jsonl");

        let (cfg0, pipeline) = test_pipeline("");
        let mgr = SinkManager::new(&cfg0, &pipeline, tokio::runtime::Handle::current());
        assert!(!mgr.active_queries.load(Ordering::Relaxed));
        let mut agg = mgr.aggregator_sink();

        let rec = Record::Query(
            sample_query_event(Ipv4Addr::new(10, 0, 0, 1), 0, Status::Cached),
            Name::from_wire(b"\x03one\x04test\x00"),
        );
        agg.record(&rec);
        agg.tick(Instant::now());

        let cfg1 = telltale_config::Loader::new()
            .toml_str(
                "c1",
                format!(
                    "[[telemetry.sink]]\nname = \"s1\"\ntype = \"file\"\npath = \"{}\"\n",
                    f1.display()
                ),
            )
            .load()
            .unwrap()
            .config;
        mgr.reconcile(&cfg1);
        assert!(mgr.active_queries.load(Ordering::Relaxed));

        agg.record(&rec);
        agg.tick(Instant::now());
        let mut saw_s1 = false;
        for _ in 0..30 {
            if mgr
                .stats()
                .iter()
                .any(|(n, sent, _, _)| n == "s1" && *sent >= 1)
            {
                saw_s1 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_s1, "s1 should receive event after hot add");

        let cfg2 = telltale_config::Loader::new()
            .toml_str(
                "c2",
                format!(
                    "[[telemetry.sink]]\nname = \"s1\"\ntype = \"file\"\npath = \"{}\"\n[[telemetry.sink]]\nname = \"s2\"\ntype = \"file\"\npath = \"{}\"\n",
                    f1.display(),
                    f2.display()
                ),
            )
            .load()
            .unwrap()
            .config;
        mgr.reconcile(&cfg2);
        assert!(
            mgr.stats()
                .iter()
                .any(|(n, sent, _, _)| n == "s1" && *sent >= 1),
            "unchanged sink s1 must keep its worker and counters across reconcile"
        );

        agg.record(&rec);
        agg.tick(Instant::now());
        let mut saw_both = false;
        for _ in 0..30 {
            let stats = mgr.stats();
            let s1_ok = stats.iter().any(|(n, sent, _, _)| n == "s1" && *sent >= 2);
            let s2_ok = stats.iter().any(|(n, sent, _, _)| n == "s2" && *sent >= 1);
            if s1_ok && s2_ok {
                saw_both = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_both, "both s1 and s2 should deliver after reconcile");

        mgr.reconcile(&cfg0);
        assert!(!mgr.active_queries.load(Ordering::Relaxed));
        assert_eq!(mgr.drops(), Vec::<(String, u64)>::new());
    }

    #[tokio::test]
    async fn obs_010_blackholed_sink_isolates_aggregator_and_telemetry_ring() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tarpit = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                conns.push(s);
            }
        });

        let toml = format!(
            "[[telemetry.sink]]\nname = \"tarpit\"\ntype = \"webhook\"\nurl = \"http://{addr}/ingest\"\nbatch = 10\nflush_secs = 1\nmax_buffer = 100\n"
        );
        let (cfg, pipeline) = test_pipeline(&toml);
        let mgr = Arc::new(SinkManager::new(
            &cfg,
            &pipeline,
            tokio::runtime::Handle::current(),
        ));
        let _agg = pipeline
            .telemetry
            .spawn_aggregator(Duration::from_millis(10), Some(mgr.aggregator_sink()))
            .unwrap();

        let ev = sample_query_event(Ipv4Addr::new(10, 0, 0, 9), 0, Status::Forwarded);
        for _ in 0..500 {
            pipeline
                .telemetry
                .emit_query(&ev, b"\x04slow\x07example\x03com\x00");
        }

        let mut sink_dropped = false;
        for _ in 0..40 {
            if mgr.drops().iter().any(|(n, d)| n == "tarpit" && *d > 0) {
                sink_dropped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(sink_dropped);
        assert_eq!(pipeline.telemetry.dropped_total(), 0);
        let empty = test_pipeline("").0;
        let t0 = Instant::now();
        mgr.reconcile(&empty);
        assert!(t0.elapsed() < Duration::from_secs(1));
        tarpit.abort();
    }

    #[test]
    fn obs_006_direct_otlp_logs_matches_json_roundtrip() {
        let (_cfg, pipeline) = test_pipeline("");
        let state = pipeline.current();
        let ev = sample_query_event(Ipv4Addr::new(10, 1, 2, 3), 0, Status::Blocked);
        let row = resolve_query_row(
            &ev,
            b"\x03ads\x07example\x03com\x00",
            0,
            "node-a",
            &pipeline,
            &state,
            &[],
            &[],
        );
        let res = crate::otlp::resource("node-a");
        let c: SinkConfig = toml::from_str(
            "name = \"ot\"\ntype = \"webhook\"\nurl = \"http://otel:4318/v1/logs\"\nformat = \"otlp_logs\"\n",
        )
        .unwrap();
        let line = serde_json::to_string(&row).unwrap();
        let direct = encode_webhook_batch(
            &c,
            &[Arc::new(SinkEvent::Query {
                row,
                blocked: true,
                trace_id: String::new(),
            })],
            "node-a",
            Some(&res),
        );
        let legacy = crate::otlp::logs_body(&[line], &res);
        let a: serde_json::Value = serde_json::from_str(&direct).unwrap();
        let b: serde_json::Value = serde_json::from_str(&legacy).unwrap();
        assert_eq!(
            a["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"],
            b["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]
        );
    }

    /// REQ: OBS-010, OBS-006 (T59.2, ADR-292) — all SIEM wire formats (`splunk_hec`, `loki`,
    /// `elastic_bulk`, `otlp_logs` with traceId, syslog `cef`) and `gzip`/`zstd` compression
    /// round-trip cleanly.
    #[test]
    fn obs_010_siem_formats_and_compression_roundtrip() {
        let (_cfg, pipeline) = test_pipeline("");
        let state = pipeline.current();
        let ev = sample_query_event(Ipv4Addr::new(10, 1, 2, 3), 0, Status::Blocked);
        let row = resolve_query_row(
            &ev,
            b"\x03ads\x07example\x03com\x00",
            0,
            "node-a",
            &pipeline,
            &state,
            &[],
            &[],
        );
        let trace_id = query_trace_id(&row);
        let qev = Arc::new(SinkEvent::Query {
            row,
            blocked: true,
            trace_id: trace_id.clone(),
        });
        let aev = Arc::new(SinkEvent::Audit(AuditSinkEvent {
            stream: "audit",
            seq: 42,
            time: "2026-10-06T10:00:00.000Z".to_owned(),
            ts_unix_micros: 1_760_000_000_000_000,
            node: "node-a".to_owned(),
            actor: "admin".to_owned(),
            actor_kind: "user".to_owned(),
            remote: Some("10.0.0.1".to_owned()),
            action: "rule.create".to_owned(),
            target: "ads.example.com".to_owned(),
            detail: "k=v|pipe".to_owned(),
            reason: None,
            chain_hash: "deadbeef".to_owned(),
        }));
        let batch = vec![Arc::clone(&qev), Arc::clone(&aev)];

        // Splunk HEC
        let c_splunk: SinkConfig = toml::from_str(
            "name = \"sp\"\ntype = \"webhook\"\nurl = \"https://splunk:8088/services/collector/event\"\nformat = \"splunk_hec\"\nindex = \"dns_prod\"\nsource = \"telltale\"\n",
        )
        .unwrap();
        let splunk_body = encode_webhook_batch(&c_splunk, &batch, "node-a", None);
        let lines: Vec<&str> = splunk_body.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["index"], "dns_prod");
        assert_eq!(first["host"], "node-a");
        assert_eq!(first["sourcetype"], "telltale:queries");
        assert_eq!(first["event"]["stream"], "queries");

        // Loki push (grouped by stream + custom static labels)
        let c_loki: SinkConfig = toml::from_str(
            "name = \"lk\"\ntype = \"webhook\"\nurl = \"http://loki:3100/loki/api/v1/push\"\nformat = \"loki\"\nlabels = { env = \"prod\" }\n",
        )
        .unwrap();
        let loki_val: serde_json::Value =
            serde_json::from_str(&encode_webhook_batch(&c_loki, &batch, "node-a", None)).unwrap();
        assert_eq!(loki_val["streams"].as_array().unwrap().len(), 2);
        assert_eq!(loki_val["streams"][0]["stream"]["env"], "prod");
        assert_eq!(
            loki_val["streams"][0]["stream"]["service_name"],
            "telltaledns"
        );

        // Elasticsearch / OpenSearch _bulk
        let c_es: SinkConfig = toml::from_str(
            "name = \"es\"\ntype = \"webhook\"\nurl = \"https://es:9200/_bulk\"\nformat = \"elastic_bulk\"\n",
        )
        .unwrap();
        let es_body = encode_webhook_batch(&c_es, &batch, "node-a", None);
        let es_lines: Vec<&str> = es_body.lines().collect();
        assert_eq!(es_lines.len(), 4);
        let meta0: serde_json::Value = serde_json::from_str(es_lines[0]).unwrap();
        let meta1: serde_json::Value = serde_json::from_str(es_lines[2]).unwrap();
        assert_eq!(meta0["create"]["_index"], "telltale-queries");
        assert_eq!(meta1["create"]["_index"], "telltale-audit");

        // OTLP logs (includes traceId on queries + audit record)
        let c_otlp: SinkConfig = toml::from_str(
            "name = \"ot\"\ntype = \"webhook\"\nurl = \"http://otel:4318/v1/logs\"\nformat = \"otlp_logs\"\n",
        )
        .unwrap();
        let otlp_val: serde_json::Value =
            serde_json::from_str(&encode_webhook_batch(&c_otlp, &batch, "node-a", None)).unwrap();
        let recs = otlp_val["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0]["traceId"], trace_id);

        // Syslog CEF escaping
        let c_cef: SinkConfig = toml::from_str(
            "name = \"cf\"\ntype = \"syslog\"\naddress = \"udp://127.0.0.1:514\"\nformat = \"cef\"\n",
        )
        .unwrap();
        let cef_audit = format_syslog_event(&c_cef, &aev, "node-a").unwrap();
        assert!(
            cef_audit.contains("CEF:0|TelltaleDNS|TelltaleDNS|"),
            "{cef_audit}"
        );
        assert!(cef_audit.contains("msg=k\\=v|pipe"), "{cef_audit}");
        assert!(cef_audit.contains(" - audit - "), "{cef_audit}");
    }

    #[test]
    fn obs_010_siem_payload_compression_roundtrip() {
        let payload =
            b"{\"event\":{\"stream\":\"queries\",\"name\":\"ads.example.com\"}}\n".repeat(8);
        let (gz, enc_gz) =
            compress_payload(telltale_config::SinkCompression::Gzip, payload.clone()).unwrap();
        assert_eq!(enc_gz, Some("gzip"));
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 0x08]);
        let inflated = miniz_oxide::inflate::decompress_to_vec(&gz[10..gz.len() - 8]).unwrap();
        assert_eq!(inflated, payload);

        let (zs, enc_zs) =
            compress_payload(telltale_config::SinkCompression::Zstd, payload.clone()).unwrap();
        assert_eq!(enc_zs, Some("zstd"));
        let decoded = zstd::bulk::decompress(&zs, payload.len() + 64).unwrap();
        assert_eq!(decoded, payload);
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — query pre-filters (`rcodes`, `groups`, `min_latency_ms`,
    /// `sample_every`), non-query streams (`audit`, `anomalies`, `annotations`), and `enabled = false`.
    #[tokio::test]
    async fn obs_010_streams_prefilters_and_enabled_toggle() {
        let dir = tempfile::tempdir().unwrap();
        let q_file = dir.path().join("q.jsonl");
        let s_file = dir.path().join("streams.jsonl");
        let off_file = dir.path().join("off.jsonl");

        let toml = format!(
            "[[group]]\nname = \"kids\"\nnetworks = [\"10.9.0.0/24\"]\n\
             [[telemetry.sink]]\nname = \"slow-nx\"\ntype = \"file\"\npath = \"{}\"\nstreams = [\"queries\"]\nrcodes = [\"NXDOMAIN\"]\nmin_latency_ms = 5\nsample_every = 2\n\
             [[telemetry.sink]]\nname = \"sec-streams\"\ntype = \"file\"\npath = \"{}\"\nstreams = [\"audit\", \"anomalies\", \"annotations\"]\n\
             [[telemetry.sink]]\nname = \"paused\"\ntype = \"file\"\npath = \"{}\"\nenabled = false\n",
            q_file.display(),
            s_file.display(),
            off_file.display()
        );
        let (cfg, pipeline) = test_pipeline(&toml);
        let mgr = SinkManager::new(&cfg, &pipeline, tokio::runtime::Handle::current());
        let mut agg = mgr.aggregator_sink();

        // Fast NOERROR query -> filtered out.
        let mut e_fast = sample_query_event(Ipv4Addr::new(10, 0, 0, 1), 0, Status::Cached);
        e_fast.t_total_us = 1000;
        e_fast.rcode = Some(0);
        agg.record(&Record::Query(
            e_fast,
            Name::from_wire(b"\x01a\x04test\x00"),
        ));

        // 4 slow NXDOMAIN queries -> sample_every = 2 should ship exactly 2!
        let mut e_slow = sample_query_event(Ipv4Addr::new(10, 0, 0, 2), 0, Status::Forwarded);
        e_slow.t_total_us = 12_000; // 12 ms >= 5 ms
        e_slow.rcode = Some(3); // NXDOMAIN
        for _ in 0..4 {
            agg.record(&Record::Query(
                e_slow,
                Name::from_wire(b"\x02nx\x04test\x00"),
            ));
        }
        agg.tick(Instant::now());

        // Emit one event on each non-query stream.
        mgr.emit_audit(&AuditEntry {
            seq: 1,
            ts: 1_760_000_000,
            actor: "admin".to_owned(),
            actor_kind: "user".to_owned(),
            remote: None,
            action: "config.update".to_owned(),
            target: "sink".to_owned(),
            detail: "{}".to_owned(),
            reason: None,
            prev_hash: vec![0; 4],
            hash: vec![0xab, 0xcd],
        });
        mgr.emit_anomaly(&Finding {
            kind: AnomalyKind::NxdomainStorm,
            client: Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped().octets(),
            domain: Some("evil.test".to_owned()),
            window_start_s: 1_760_000_000,
            window_s: 60,
            observed: 200.0,
            baseline: 5.0,
            spread: 2.0,
            threshold: 50.0,
            detail: "storm".to_owned(),
            muted_by: None,
            storm_mute: None,
        });
        mgr.emit_annotation(&Annotation {
            t: "2026-10-06T10:00:00.000Z".to_owned(),
            t_unix_ms: 1_760_000_000_000,
            kind: "note".to_owned(),
            summary: "deployed v0.13".to_owned(),
            node: None,
            source: Some("ui".to_owned()),
            actor: Some("admin".to_owned()),
            ..Annotation::default()
        });

        let mut ready = false;
        for _ in 0..40 {
            let s = mgr.stats();
            if s.iter().any(|(n, c, _, _)| n == "slow-nx" && *c == 2)
                && s.iter().any(|(n, c, _, _)| n == "sec-streams" && *c == 3)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "unexpected sink counts: {:?}", mgr.stats());
        assert!(!off_file.exists(), "disabled sink must not create file");
        let sent = mgr.sent();
        for st in ["audit", "anomalies", "annotations"] {
            assert!(sent.contains(&("sec-streams".to_owned(), st, 1)));
        }
        assert!(
            mgr.health()
                .iter()
                .any(|h| h.name == "paused" && !h.enabled)
        );
    }

    #[tokio::test]
    async fn obs_010_send_test_event_writes_synthetic_record() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("test-event.jsonl");
        let c_test: SinkConfig = toml::from_str(&format!(
            "name = \"t\"\ntype = \"file\"\npath = \"{}\"\n",
            test_file.display()
        ))
        .unwrap();
        send_test_event(&c_test, None, "node-a").await.unwrap();
        let written = std::fs::read_to_string(&test_file).unwrap();
        assert!(written.contains("\"stream\":\"test\""), "{written}");
    }

    #[tokio::test]
    async fn obs_010_webhook_reuses_keepalive_and_caches_token() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        std::fs::write(&tok, "secret-1\n").unwrap();
        let hdrs = dir.path().join("hdrs");
        std::fs::write(&hdrs, "# comment\nX-Scope-OrgID: tenant-a\n").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicU64::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("authorization: Bearer secret-1"), "{req}");
                assert!(req.contains("x-scope-orgid: tenant-a"), "{req}");
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                )
                .await
                .unwrap();
            }
        });

        let c: SinkConfig = toml::from_str(&format!(
            "name = \"ka\"\ntype = \"webhook\"\nurl = \"http://{addr}/v1\"\ntoken_file = \"{}\"\nheaders_file = \"{}\"\n",
            tok.display(),
            hdrs.display()
        ))
        .unwrap();
        let mut client = WebhookHttpClient::new(&c, None).unwrap();
        client
            .post("application/x-ndjson", Bytes::from_static(b"{}\n"), None)
            .await
            .unwrap();
        std::fs::write(&tok, "secret-2\n").unwrap();
        client
            .post("application/x-ndjson", Bytes::from_static(b"{}\n"), None)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        client.secrets.invalidate();
        assert_eq!(
            client.secrets.auth_header().unwrap().as_deref(),
            Some("Bearer secret-2")
        );
    }

    #[cfg(unix)]
    #[test]
    fn obs_010_unix_syslog_socket_delivers_message() {
        use std::os::unix::net::UnixDatagram;
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("syslog.sock");
        let server = UnixDatagram::bind(&sock_path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_unix_syslog(
            sock_path.to_str().unwrap(),
            "<134>1 t h telltale - query - {}",
        )
        .unwrap();
        let mut buf = [0u8; 256];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"<134>1 t h telltale - query - {}");
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn obs_010_spill_keeps_order_and_cap() {
        let d = tempfile::tempdir().unwrap();
        let c: SinkConfig = toml::from_str(
            "name = \"hook/1\"\ntype = \"webhook\"\nurl = \"http://x\"\nspill_max_bytes = \"1MiB\"\n",
        )
        .unwrap();
        let bytes = Arc::new(AtomicU64::new(0));
        let s = Spill::new(&c, d.path().to_str().unwrap(), Arc::clone(&bytes)).unwrap();
        assert!(s.path.ends_with("sinks/hook_1.spill"));
        let ev = |i: usize| format!("{{\"n\":{i}}}");
        assert!(s.push(&(0..3).map(ev).collect::<Vec<_>>()));
        assert!(bytes.load(Ordering::Relaxed) > 0);
        assert!(s.push(&(3..5).map(ev).collect::<Vec<_>>()));
        let (a, next) = s.take(2);
        assert_eq!(a, vec![ev(0), ev(1)]);
        assert_eq!(s.take(2).0, a);
        s.commit(next);
        let (b, next) = s.take(10);
        assert_eq!(b, (2..5).map(ev).collect::<Vec<_>>());
        s.commit(next);
        assert!(!s.path.exists() && !s.pos.exists());
        assert_eq!(bytes.load(Ordering::Relaxed), 0);
        let big = "x".repeat(300 * 1024);
        assert!(s.push(&[big.clone(), big.clone(), big.clone()]));
        assert!(!s.push(std::slice::from_ref(&big)), "over 1 MiB");
        let (_, next) = s.take(2);
        s.commit(next);
        assert!(s.push(std::slice::from_ref(&big)), "room after compaction");
        assert_eq!(s.take(10).0.len(), 2);
    }

    #[test]
    fn obs_010_file_rotation() {
        let dir = std::env::temp_dir().join(format!("tt-sink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("events.jsonl");
        for i in 0..4 {
            std::fs::write(&p, format!("{i}")).unwrap();
            rotate(&p, 2);
        }
        assert!(!p.exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("events.jsonl.1")).unwrap(),
            "3"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("events.jsonl.2")).unwrap(),
            "2"
        );
        assert!(!dir.join("events.jsonl.3").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct MtlsTestPki {
        ca_pem: String,
        server_cert: rustls::pki_types::CertificateDer<'static>,
        server_key: rustls::pki_types::PrivateKeyDer<'static>,
        client_cert_pem: String,
        client_key_pem: String,
        verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    }

    fn make_mtls_pki(server_san: &str) -> MtlsTestPki {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec![server_san.to_owned()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let cli_key = KeyPair::generate().unwrap();
        let mut cli_params = CertificateParams::new(vec!["telltale-client".to_owned()]).unwrap();
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            telltale_net::tls::process_provider(),
        )
        .build()
        .unwrap();

        let server_key =
            rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap();
        MtlsTestPki {
            ca_pem: ca_cert.pem(),
            server_cert: srv_cert.der().clone(),
            server_key,
            client_cert_pem: cli_cert.pem(),
            client_key_pem: cli_key.serialize_pem(),
            verifier,
        }
    }

    /// REQ: OBS-010 (T59.6, ADR-292) — HTTPS webhook mTLS with inline `tls_cert_pem`/`tls_key_pem`
    /// and `tls_server_name` succeeds against a strict mTLS server, while omitting client auth fails.
    #[tokio::test]
    async fn obs_010_https_webhook_mtls_inline_pem_and_sni() {
        let pki = make_mtls_pki("siem.internal");
        let srv_cfg =
            rustls::ServerConfig::builder_with_provider(telltale_net::tls::process_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(pki.verifier)
                .with_single_cert(vec![pki.server_cert], pki.server_key)
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..2 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 2048];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                }
            }
        });

        // Without mTLS client cert: handshake must fail against strict verifier.
        let no_mtls: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "no-mtls",
            "type": "webhook",
            "url": format!("https://127.0.0.1:{port}/ingest"),
            "tls_ca_pem": pki.ca_pem,
            "tls_server_name": "siem.internal"
        }))
        .unwrap();
        let mut bad_client = WebhookHttpClient::new(&no_mtls, None).unwrap();
        assert!(
            bad_client
                .post("application/x-ndjson", Bytes::from_static(b"{}\n"), None)
                .await
                .is_err(),
            "strict mTLS server must reject webhook without client cert"
        );

        // With inline mTLS cert + key + SNI override: succeeds cleanly.
        let with_mtls: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "mtls",
            "type": "webhook",
            "url": format!("https://127.0.0.1:{port}/ingest"),
            "tls_ca_pem": pki.ca_pem,
            "tls_cert_pem": pki.client_cert_pem,
            "tls_key_pem": pki.client_key_pem,
            "tls_server_name": "siem.internal"
        }))
        .unwrap();
        let mut ok_client = WebhookHttpClient::new(&with_mtls, None).unwrap();
        ok_client
            .post("application/x-ndjson", Bytes::from_static(b"{}\n"), None)
            .await
            .unwrap();
        let _ = srv.await;
    }

    /// REQ: OBS-010 (T59.6, ADR-292) — `tls://` syslog mTLS with file-based `tls_cert_file` /
    /// `tls_key_file`, `tls_server_name` SNI override, and live cert-rotation detection.
    #[test]
    fn obs_010_syslog_tls_mtls_files_sni_and_rotation() {
        let pki = make_mtls_pki("syslog.internal");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();

        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(telltale_net::tls::process_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(pki.verifier)
                .with_single_cert(vec![pki.server_cert], pki.server_key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(std::sync::Mutex::new(String::new()));
        let rec_clone = Arc::clone(&received);
        let handle = std::thread::spawn(move || {
            use std::io::Read as _;
            let (sock, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut s = String::new();
            let _ = tls.read_to_string(&mut s);
            *rec_clone.lock().unwrap() = s;
        });

        let cfg: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "syslog-mtls",
            "type": "syslog",
            "address": format!("tls://127.0.0.1:{port}"),
            "tls_ca_pem": pki.ca_pem,
            "tls_cert_file": cert_path.to_str().unwrap(),
            "tls_key_file": key_path.to_str().unwrap(),
            "tls_server_name": "syslog.internal"
        }))
        .unwrap();
        send_one_syslog_message(
            &cfg,
            cfg.address.as_deref().unwrap(),
            "<134>1 t h telltale - query - {\"ok\":true}",
        )
        .unwrap();
        handle.join().unwrap();
        assert!(received.lock().unwrap().contains("{\"ok\":true}"));

        // Cert rotation detection: replacing cert file causes TlsClientCache::refresh_if_rotated to reload.
        let mut cache = TlsClientCache::new(&cfg).unwrap();
        assert!(!cache.refresh_if_rotated(false));
        let rotated = format!("{}\n", pki.client_cert_pem);
        std::fs::write(&cert_path, rotated).unwrap();
        assert!(cache.refresh_if_rotated(true));
    }
}
