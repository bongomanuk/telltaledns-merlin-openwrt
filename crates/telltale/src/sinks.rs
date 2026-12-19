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

/// The client groups in the order of the live client table, so a group's position is the number a
/// query event carries in `ev.group`: the configured `[[group]]` entries in file order, then a
/// synthetic `default` last unless one is configured (`ClientTable::for_site`).
fn group_names_in_table_order(cfg: &Config) -> Vec<&str> {
    let mut names: Vec<&str> = cfg.group.iter().map(|g| g.name.as_str()).collect();
    if !names.contains(&"default") {
        names.push("default");
    }
    names
}

/// Resolves configured group names into a `u64` group-index bitmask (empty = all groups).
fn build_group_mask(groups: &[telltale_config::SafeString], cfg: &Config) -> u64 {
    if groups.is_empty() {
        return u64::MAX;
    }
    let mut mask = 0u64;
    for (idx, name) in group_names_in_table_order(cfg).into_iter().enumerate() {
        if groups.iter().any(|w| w.as_str().eq_ignore_ascii_case(name)) {
            mask |= group_bit(u16::try_from(idx).unwrap_or(u16::MAX));
        }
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
    /// The host names and addresses this sink is configured with: the errors it records never
    /// carry them ([`scrub_hosts`]).
    hidden: Arc<Vec<String>>,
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
            hidden: Arc::new(Vec::new()),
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
            *e = Some(scrub_hosts(msg, &self.hidden));
        }
    }

    fn sent_total(&self) -> u64 {
        self.sent.iter().map(|c| c.load(Ordering::Relaxed)).sum()
    }
}

/// What a sink's errors say in place of a host name or address it is configured with.
const HIDDEN_HOST: &str = "(hidden)";

/// REQ: OBS-010, API-005 (ADR-292) — the host names, server names, and addresses a sink is
/// configured with (`address`, the `url` host, `tls_server_name`), for [`scrub_hosts`].
fn sink_hosts(c: &SinkConfig) -> Vec<String> {
    fn host_of(authority: &str) -> Option<String> {
        let a = authority.rsplit('@').next().unwrap_or(authority);
        let a = a.split(['/', '?', '#']).next().unwrap_or(a);
        let h = match a.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(rest),
            None => a.rsplit_once(':').map_or(a, |(h, p)| {
                if p.bytes().all(|b| b.is_ascii_digit()) {
                    h
                } else {
                    a
                }
            }),
        };
        (!h.is_empty()).then(|| h.to_owned())
    }
    let mut out = Vec::new();
    for raw in [c.address.as_deref(), c.url.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some((scheme, rest)) = raw.split_once("://")
            && scheme != "unix"
            && let Some(h) = host_of(rest)
        {
            out.push(h);
        }
    }
    if let Some(n) = c.tls_server_name.as_deref().filter(|n| !n.is_empty()) {
        out.push(n.trim_end_matches('.').to_owned());
    }
    out.sort_by_key(|h| std::cmp::Reverse(h.len()));
    out.dedup();
    out
}

/// REQ: OBS-010, API-005 (ADR-292) — `text` without any of `hosts` (ASCII case aside), each
/// replaced by `(hidden)`: an error from a resolver or a TLS library can quote the name it was
/// given. Works on text of any script: a match is always whole characters.
fn scrub_hosts(text: &str, hosts: &[String]) -> String {
    let hosts: Vec<&[u8]> = hosts
        .iter()
        .filter(|h| !h.is_empty())
        .map(String::as_bytes)
        .collect();
    if hosts.is_empty() {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if let Some(len) = hosts
            .iter()
            .find(|h| bytes.len() - i >= h.len() && bytes[i..i + h.len()].eq_ignore_ascii_case(h))
            .map(|h| h.len())
            && text.is_char_boundary(i + len)
        {
            out.push_str(HIDDEN_HOST);
            i += len;
            continue;
        }
        // One whole character.
        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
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

/// Hard limit on one `/test` send, whatever the blocking steps (name lookup, connect, TLS
/// handshake, file I/O) do: longer than the longest bounded path, short enough for an API call.
const TEST_EVENT_TIMEOUT: Duration = Duration::from_secs(22);

/// Sends one synthetic test event to `c` (used by `POST /api/v1/telemetry/sinks/{name}/test`).
///
/// REQ: NFR-001, OBS-010 (ADR-292) — every step that can block (name lookup, connect, TLS
/// handshake, certificate/key/file reads and writes) runs on a blocking thread, never on a
/// runtime worker, and the whole send has a hard timeout.
pub(crate) async fn send_test_event(
    c: &SinkConfig,
    proxy: Option<&str>,
    host: &str,
) -> Result<(), String> {
    // One test per sink at a time: a send that is still running (after the answer gave up on it,
    // a name lookup can run on) keeps the next one out until its thread ends.
    let Some(guard) = TestGuard::take(c.name.as_str()) else {
        return Err(TEST_BUSY.to_owned());
    };
    let hidden = sink_hosts(c);
    let c = c.clone();
    let proxy = proxy.map(str::to_owned);
    let host = host.to_owned();
    let rt = tokio::runtime::Handle::current();
    let job = tokio::task::spawn_blocking(move || {
        let res = send_test_event_blocking(&c, proxy.as_deref(), &host, &rt);
        drop(guard);
        res
    });
    let res = match tokio::time::timeout(TEST_EVENT_TIMEOUT, job).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("the test send stopped unexpectedly".to_owned()),
        Err(_) => Err("timed out".to_owned()),
    };
    // The text of an error never names the host the sink is configured with.
    res.map_err(|e| scrub_hosts(&e, &hidden))
}

/// What `send_test_event` answers while a test of the same sink is still running.
pub(crate) const TEST_BUSY: &str = "a test of this sink is already running";

/// The sinks with a test running (by name); a [`TestGuard`] holds one place and gives it back
/// when dropped, wherever the blocking job ends.
static TESTS_RUNNING: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct TestGuard(String);

impl TestGuard {
    fn take(name: &str) -> Option<Self> {
        let mut running = TESTS_RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if running.iter().any(|n| n == name) {
            return None;
        }
        running.push(name.to_owned());
        Some(Self(name.to_owned()))
    }
}

impl Drop for TestGuard {
    fn drop(&mut self) {
        let mut running = TESTS_RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        running.retain(|n| n != &self.0);
    }
}

fn send_test_event_blocking(
    c: &SinkConfig,
    proxy: Option<&str>,
    host: &str,
    rt: &tokio::runtime::Handle,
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
            rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    client.post(webhook_content_type(c.format), Bytes::from(body), enc),
                )
                .await
                .map_err(|_| "timed out".to_owned())?
            })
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
    let mut sink_metrics = SinkMetrics::new();
    sink_metrics.hidden = Arc::new(sink_hosts(s));
    let metrics = Arc::new(sink_metrics);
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
                        worker_proxy.as_deref(),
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
///
/// REQ: OBS-010, API-005 (ADR-292) — the messages name the failing `field` only: the file path and
/// the OS error text never go into an error (the error reaches logs, health, `/test` and audit).
fn read_pem_file(path: &str, field: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| format!("{field}: cannot read the file"))?;
    if !meta.is_file() {
        return Err(format!("{field}: not a regular file"));
    }
    if meta.len() > MAX_PEM_FILE_BYTES as u64 {
        return Err(format!("{field}: file exceeds {MAX_PEM_FILE_BYTES} bytes"));
    }
    std::fs::read(path).map_err(|_| format!("{field}: cannot read the file"))
}

/// Parses optional PEM certificates from either a file (`tls_ca`) or inline PEM (`tls_ca_pem`).
fn load_extra_roots(
    tls_ca: Option<&str>,
    tls_ca_pem: Option<&str>,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject as _;
    let mut certs = Vec::new();
    if let Some(f) = tls_ca {
        let raw = read_pem_file(f, "tls_ca")?;
        let mut slice = raw.as_slice();
        for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut slice) {
            certs.push(cert.map_err(|_| "tls_ca: not a valid PEM certificate".to_owned())?);
        }
    }
    if let Some(pem) = tls_ca_pem {
        let mut slice = pem.as_bytes();
        for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut slice) {
            certs.push(cert.map_err(|_| "tls_ca_pem: not a valid PEM certificate".to_owned())?);
        }
    }
    Ok(certs)
}

/// Whether any client-identity field (certificate or key, file or inline) is set.
fn has_client_identity_field(c: &SinkConfig) -> bool {
    c.tls_cert_file.is_some()
        || c.tls_key_file.is_some()
        || c.tls_cert_pem.is_some()
        || c.tls_key_pem.is_some()
}

/// REQ: OBS-010 (T59.6, ADR-292) — parses optional mTLS client certificate chain and private key
/// from either files (`tls_cert_file` / `tls_key_file`) or inline PEM (`tls_cert_pem` / `tls_key_pem`).
///
/// A half-set pair is an error, never "no client identity": the sink must not quietly connect
/// without the credentials that were asked for. Error texts are fixed strings: the text of the
/// underlying PEM / TLS error can contain pieces of the key, so it is never included.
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
    // REQ: OBS-010 (ADR-292) — files and inline text for the pair are one or the other, whether
    // each is complete or not (the validator says so too; a sink that did not go through it is refused here).
    if (c.tls_cert_file.is_some() || c.tls_key_file.is_some())
        && (c.tls_cert_pem.is_some() || c.tls_key_pem.is_some())
    {
        return Err(
            "mTLS: give the client certificate and key as files or as inline text, not both"
                .to_owned(),
        );
    }
    let (cert_bytes, key_bytes, cert_field, key_field) =
        if let (Some(cf), Some(kf)) = (c.tls_cert_file.as_deref(), c.tls_key_file.as_deref()) {
            (
                read_pem_file(cf, "tls_cert_file")?,
                read_pem_file(kf, "tls_key_file")?,
                "tls_cert_file",
                "tls_key_file",
            )
        } else if let (Some(cp), Some(kp)) = (c.tls_cert_pem.as_deref(), c.tls_key_pem.as_deref()) {
            (
                cp.as_bytes().to_vec(),
                kp.as_bytes().to_vec(),
                "tls_cert_pem",
                "tls_key_pem",
            )
        } else if has_client_identity_field(c) {
            return Err(
                "mTLS needs both a client certificate and its key (tls_cert_* with tls_key_*)"
                    .to_owned(),
            );
        } else {
            return Ok(None);
        };
    let mut cert_slice = cert_bytes.as_slice();
    let mut certs = Vec::new();
    for cert in rustls::pki_types::CertificateDer::pem_reader_iter(&mut cert_slice) {
        certs.push(cert.map_err(|_| format!("{cert_field}: not a valid PEM certificate"))?);
    }
    if certs.is_empty() {
        return Err(format!("{cert_field}: no PEM certificate found"));
    }
    let mut key_slice = key_bytes.as_slice();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_reader(&mut key_slice)
        .map_err(|_| format!("{key_field}: not a valid PEM private key"))?;
    Ok(Some((certs, key)))
}

/// Builds a `rustls::ClientConfig` with public Mozilla roots, optional `tls_ca` / `tls_ca_pem`,
/// and optional mTLS client identity (`tls_cert_file`/`tls_key_file` or `tls_cert_pem`/`tls_key_pem`),
/// using the process-default hybrid post-quantum provider (ADR-247).
fn build_tls_config(c: &SinkConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in load_extra_roots(c.tls_ca.as_deref(), c.tls_ca_pem.as_deref())? {
        roots
            .add(cert)
            .map_err(|_| "tls_ca: not a usable CA certificate".to_owned())?;
    }
    let builder =
        rustls::ClientConfig::builder_with_provider(telltale_net::tls::process_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots);
    let cfg = if let Some((certs, key)) = load_client_identity(c)? {
        builder.with_client_auth_cert(certs, key).map_err(|_| {
            "mTLS: the client certificate and key are unusable or do not match".to_owned()
        })?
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
    /// When the certificate/key files were last re-read because of a TLS error.
    last_forced: Option<Instant>,
    stamps: Option<(Option<FileStamp>, Option<FileStamp>)>,
}

/// Shortest time between two certificate/key re-reads that a TLS error asks for: a collector
/// that keeps rejecting the connection must not turn into a file read (and a log line) per event.
const MIN_FORCED_RELOAD: Duration = Duration::from_secs(10);

/// Whether an I/O error from a rustls stream is a TLS error (handshake, alert, certificate) as
/// opposed to a refused/reset/timed-out connection.
fn is_tls_io_error(e: &std::io::Error) -> bool {
    matches!(e.get_ref(), Some(inner) if inner.is::<rustls::Error>())
}

impl TlsClientCache {
    fn new(sink: &SinkConfig) -> Result<Self, String> {
        // The stamps are taken before the files are read: a rotation in between then shows at
        // the next check instead of being taken for what was read.
        let stamps = match (sink.tls_cert_file.as_deref(), sink.tls_key_file.as_deref()) {
            (Some(cf), Some(kf)) => Some((file_stamp(cf), file_stamp(kf))),
            _ => None,
        };
        let cfg = build_tls_config(sink)?;
        Ok(Self {
            sink: sink.clone(),
            cfg,
            last_check: Instant::now(),
            last_forced: None,
            stamps,
        })
    }

    fn current(&self) -> &Arc<rustls::ClientConfig> {
        &self.cfg
    }

    /// Checks for on-disk mTLS cert/key rotation once every `SECRET_CACHE_TTL` (or after a TLS
    /// error, see [`Self::reload_after_tls_error`]). Returns `true` when reloaded.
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

    /// REQ: OBS-010 (T59.6, ADR-292) — re-reads the certificate/key files after a TLS error (a
    /// collector that just started to require the rotated certificate), at most once per
    /// [`MIN_FORCED_RELOAD`]; refusals, resets and DNS errors never call this. Returns `true`
    /// when the identity was reloaded.
    fn reload_after_tls_error(&mut self) -> bool {
        if self
            .last_forced
            .is_some_and(|t| t.elapsed() < MIN_FORCED_RELOAD)
        {
            return false;
        }
        self.last_forced = Some(Instant::now());
        self.refresh_if_rotated(true)
    }
}

fn tls_server_name(
    override_name: Option<&str>,
    fallback_host: &str,
) -> Result<rustls::pki_types::ServerName<'static>, String> {
    let raw = override_name.unwrap_or(fallback_host);
    rustls::pki_types::ServerName::try_from(raw.to_owned())
        .map_err(|_| "the TLS server name is not valid".to_owned())
}

/// REQ: OBS-010 (T9.11, T59.2, T59.6) — TLS client for `tls://` syslog collectors.
fn syslog_tls(c: &SinkConfig) -> Result<Arc<rustls::ClientConfig>, String> {
    build_tls_config(c)
}

/// Total time one connection attempt may spend across all addresses a collector name resolves to
/// (three per-address timeouts: enough for a dual-stack name whose first address is dead).
const SYSLOG_CONNECT_BUDGET: Duration = Duration::from_secs(15);

/// REQ: OBS-010, API-002 (T59.1, ADR-292) — the destination-address check for a resolved
/// collector: the whole target is refused when any address is link-local, cloud-metadata, or
/// unspecified, while loopback and private LAN collectors are allowed.
fn check_destinations(addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("the collector's name resolved to no address".to_owned());
    }
    if let Some(bad) = addrs
        .iter()
        .find(|a| telltale_filter::fetch::is_link_local_or_metadata(a.ip()))
    {
        return Err(format!(
            "the collector resolved to a refused link-local/metadata/unspecified address {}",
            bad.ip()
        ));
    }
    Ok(())
}

/// REQ: OBS-010, API-002 (T59.1, ADR-292) — resolves a syslog `host:port` target to every
/// address it names, after the destination-address check.
pub(crate) fn resolve_syslog_addrs(target: &str) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve the collector's name: {e}"))?
        .collect();
    check_destinations(&addrs)?;
    Ok(addrs)
}

/// REQ: OBS-010 (T59.1) — connects to the first address that answers, in resolver order (a
/// dual-stack name whose first address has no listener still connects over the second). Each
/// attempt is bounded by `SYSLOG_TIMEOUT` and the whole walk by `SYSLOG_CONNECT_BUDGET`; the
/// error is the last attempt's.
fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, String> {
    let deadline = Instant::now() + SYSLOG_CONNECT_BUDGET;
    let mut last = "no address to connect to".to_owned();
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, SYSLOG_TIMEOUT.min(left)) {
            Ok(t) => return Ok(t),
            Err(e) => last = format!("connect {addr}: {e}"),
        }
    }
    Err(last)
}

/// Syslog collector stream: plain TCP or TLS over TCP.
enum SyslogStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Write for SyslogStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// A stream to a TCP or TLS syslog collector with bounded connect/write timeouts and the
/// destination-address check. With TLS the handshake runs on the first write.
fn syslog_connect(
    target: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    sni_override: Option<&str>,
) -> Result<SyslogStream, String> {
    let addrs = resolve_syslog_addrs(target)?;
    let t = connect_any(&addrs)?;
    let _ = t.set_write_timeout(Some(SYSLOG_TIMEOUT));
    let _ = t.set_read_timeout(Some(SYSLOG_TIMEOUT));
    let Some(cfg) = tls else {
        return Ok(SyslogStream::Plain(t));
    };
    let host = target
        .rsplit_once(':')
        .map_or(target, |(h, _)| h)
        .trim_matches(|ch| ch == '[' || ch == ']');
    let name = tls_server_name(sni_override, host)?;
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).map_err(|e| e.to_string())?;
    Ok(SyslogStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, t,
    ))))
}

/// How long the `/test` send waits after the write for a TLS alert from the collector (a TLS 1.3
/// server that rejects the client certificate reports it after the client has finished).
const TEST_ALERT_WAIT: Duration = Duration::from_millis(250);

/// After the test write on a TLS stream: a short bounded read that turns a TLS alert into an
/// error. Silence, a close, or data are all fine: only a TLS-level refusal counts.
fn check_tls_alert(s: &mut SyslogStream, wait: Duration) -> Result<(), String> {
    use std::io::Read as _;
    let SyslogStream::Tls(st) = s else {
        return Ok(());
    };
    let _ = st.sock.set_read_timeout(Some(wait));
    let mut byte = [0u8; 1];
    match st.read(&mut byte) {
        Err(e) if is_tls_io_error(&e) => {
            Err(format!("TLS: the collector refused the connection ({e})"))
        }
        _ => Ok(()),
    }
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

/// Sends one syslog message synchronously (for test-event delivery). Blocking: callers run it on
/// a blocking thread (see [`send_test_event`]).
fn send_one_syslog_message(c: &SinkConfig, addr: &str, msg: &str) -> Result<(), String> {
    send_one_syslog_message_wait(c, addr, msg, TEST_ALERT_WAIT)
}

/// [`send_one_syslog_message`] with the time to wait for a TLS alert after the write.
fn send_one_syslog_message_wait(
    c: &SinkConfig,
    addr: &str,
    msg: &str,
    alert_wait: Duration,
) -> Result<(), String> {
    if let Some(path) = addr.strip_prefix("unix://") {
        return send_unix_syslog(path, msg);
    }
    if let Some(target) = addr.strip_prefix("udp://") {
        let addrs = resolve_syslog_addrs(target)?;
        udp_send_any(&addrs, msg, &mut None)
    } else if let Some(target) = addr.strip_prefix("tcp://") {
        let mut s = syslog_connect(target, None, None)?;
        s.write_all(format!("{} {msg}", msg.len()).as_bytes())
            .map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())
    } else if let Some(target) = addr.strip_prefix("tls://") {
        let tls = syslog_tls(c)?;
        let mut s = syslog_connect(target, Some(&tls), c.tls_server_name.as_deref())?;
        s.write_all(format!("{} {msg}", msg.len()).as_bytes())
            .map_err(|e| e.to_string())?;
        s.flush().map_err(|e| e.to_string())?;
        check_tls_alert(&mut s, alert_wait)
    } else {
        Err("invalid syslog address".to_owned())
    }
}

/// Seconds between attempts to build the TLS client of a sink whose certificate or key files are
/// missing or invalid (the sink stays enabled and reports the error in its health meanwhile).
const TLS_SETUP_RETRY: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(60)
};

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
    let mut tls_cache: Option<TlsClientCache> = None;
    // REQ: OBS-010 (T59.6) — a TLS sink whose certificate/key files can't be loaded keeps
    // retrying (every `TLS_SETUP_RETRY`) instead of staying off until the next reconcile; its
    // events are dropped and counted meanwhile, and the error shows in the sink's health.
    let mut next_tls_try = Instant::now();
    let mut tls_warned = false;
    let sni = c.tls_server_name.as_deref();
    let mut sock: Option<UdpSocket> = None;
    let mut tcp: Option<SyslogStream> = None;
    let mut warned = false;
    loop {
        if scheme == "tls" && tls_cache.is_none() && Instant::now() >= next_tls_try {
            match TlsClientCache::new(c) {
                Ok(t) => {
                    tls_cache = Some(t);
                    tls_warned = false;
                }
                Err(e) => {
                    next_tls_try = Instant::now() + TLS_SETUP_RETRY;
                    metrics.record_error(&e);
                    if !tls_warned {
                        warn!(sink = %c.name, error = %e, "event sink can't load its TLS settings; retrying every minute");
                        tls_warned = true;
                    }
                }
            }
        }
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
        if scheme == "tls" && tls_cache.is_none() {
            metrics.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if let Some(cache) = tls_cache.as_mut()
            && cache.refresh_if_rotated(false)
        {
            tcp = None;
        }
        let Some(msg) = format_syslog_event(c, &ev, host) else {
            continue;
        };
        let mut tls_failed = false;
        let result = match scheme {
            "unix" => send_unix_syslog(&target, &msg),
            "udp" => send_udp_syslog(&target, &msg, &mut sock),
            _ => send_stream_syslog(
                &target,
                tls_cache.as_ref().map(TlsClientCache::current),
                sni,
                &msg,
                &mut tcp,
                &mut tls_failed,
            ),
        };
        match result {
            Ok(()) => {
                metrics.record_sent(ev.stream(), 1);
                warned = false;
            }
            Err(e) => {
                // Only a TLS error (handshake, alert, certificate) re-reads the certificate
                // files, and at most once per `MIN_FORCED_RELOAD`.
                if tls_failed
                    && let Some(cache) = tls_cache.as_mut()
                    && cache.reload_after_tls_error()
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

fn udp_bind_for(dest: &SocketAddr) -> Option<UdpSocket> {
    UdpSocket::bind(if dest.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .ok()
}

/// REQ: OBS-010 (T59.1) — sends one datagram to the first resolved address that accepts it
/// (UDP can't tell a dead listener from a live one, so only a local send error moves on).
fn udp_send_any(
    addrs: &[SocketAddr],
    msg: &str,
    sock: &mut Option<UdpSocket>,
) -> Result<(), String> {
    let mut last = "no address to send to".to_owned();
    for dest in addrs {
        let fits = sock
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .is_some_and(|l| l.is_ipv6() == dest.is_ipv6());
        if !fits {
            *sock = udp_bind_for(dest);
        }
        let Some(s) = sock.as_ref() else {
            "cannot bind UDP socket".clone_into(&mut last);
            continue;
        };
        match s.send_to(msg.as_bytes(), dest) {
            Ok(_) => return Ok(()),
            Err(e) => last = format!("send {dest}: {e}"),
        }
    }
    Err(last)
}

fn send_udp_syslog(target: &str, msg: &str, sock: &mut Option<UdpSocket>) -> Result<(), String> {
    let addrs = resolve_syslog_addrs(target)?;
    udp_send_any(&addrs, msg, sock)
}

/// Writes one framed message on the (re)connected stream. `tls_failed` is set when the failure
/// was a TLS error (handshake, alert, certificate) rather than a refused or reset connection.
fn send_stream_syslog(
    target: &str,
    tls: Option<&Arc<rustls::ClientConfig>>,
    sni: Option<&str>,
    msg: &str,
    tcp: &mut Option<SyslogStream>,
    tls_failed: &mut bool,
) -> Result<(), String> {
    if tcp.is_none() {
        *tcp = Some(syslog_connect(target, tls, sni)?);
    }
    let res = match tcp.as_mut() {
        Some(t) => t
            .write_all(format!("{} {msg}", msg.len()).as_bytes())
            .and_then(|()| t.flush()),
        None => return Err("write failed".to_owned()),
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) => {
            *tcp = None;
            *tls_failed = is_tls_io_error(&e);
            if *tls_failed {
                Err(format!("write failed: TLS error ({e})"))
            } else {
                Err("write failed".to_owned())
            }
        }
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
        // The error names the field only: a path never goes into an error text (OBS-010).
        let raw = std::fs::read_to_string(path)
            .map_err(|_| "token_file: cannot read the file".to_owned())?;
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
            let raw = std::fs::read_to_string(path)
                .map_err(|_| "headers_file: cannot read the file".to_owned())?;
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
        // REQ: OBS-010 (T59.6) — the proxy client has no client-certificate or SNI settings, so a
        // sink that asks for them must fail instead of connecting without them.
        if proxy.is_some()
            && target.https
            && (has_client_identity_field(c) || c.tls_server_name.is_some())
        {
            return Err(
                "mTLS client certificates and tls_server_name can't be used through [outbound] proxy; set use_proxy = false"
                    .to_owned(),
            );
        }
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
                .map_err(|e| format!("resolve the collector's name: {e}"))?
                .collect();
        if addrs.is_empty() {
            return Err("the collector's name resolved to no address".to_owned());
        }
        if let Some(bad) = addrs
            .iter()
            .find(|a| telltale_filter::fetch::is_link_local_or_metadata(a.ip()))
        {
            return Err(format!(
                "the collector resolved to a refused link-local/metadata/unspecified address {}",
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
            let stream = match tls.connect(name, tcp).await {
                Ok(s) => s,
                Err(e) => {
                    // A TLS error (handshake, alert, certificate) re-reads the certificate files
                    // for the next attempt, at most once per `MIN_FORCED_RELOAD` (OBS-010).
                    let tls_err = is_tls_io_error(&e);
                    if tls_err && let Some(cache) = self.tls_cache.as_mut() {
                        cache.reload_after_tls_error();
                    }
                    return Err(format!("TLS handshake with the collector: {e}"));
                }
            };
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

/// Waits up to `dur`, counting every event that arrives as dropped. Returns `true` when the
/// worker should stop (shutdown, or the channel closed).
fn wait_discarding(
    rx: &Receiver<Arc<SinkEvent>>,
    metrics: &SinkMetrics,
    shutdown: &AtomicBool,
    dur: Duration,
) -> bool {
    let deadline = Instant::now() + dur;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match rx.recv_timeout(left.min(Duration::from_secs(1))) {
            Ok(_) => {
                metrics.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return true,
        }
    }
}

/// Batches of `batch` events (or whatever arrived in `flush_secs`) posted to `url`.
#[allow(clippy::too_many_arguments)]
fn webhook_writer(
    c: &SinkConfig,
    proxy: Option<&str>,
    rx: &Receiver<Arc<SinkEvent>>,
    metrics: &SinkMetrics,
    shutdown: &AtomicBool,
    rt: &tokio::runtime::Handle,
    host: &str,
    spill: Option<&Spill>,
) {
    // REQ: OBS-010 (T59.6) — a client that can't be built (certificate or key files missing or
    // invalid, say) is retried every `TLS_SETUP_RETRY`; the events that arrive meanwhile are
    // dropped and counted, and the error shows in the sink's health.
    let mut setup_warned = false;
    let mut client = loop {
        match WebhookHttpClient::new(c, proxy.map(str::to_owned)) {
            Ok(cl) => break cl,
            Err(e) => {
                metrics.record_error(&e);
                if !setup_warned {
                    warn!(sink = %c.name, error = %e, "event sink can't start; retrying every minute");
                    setup_warned = true;
                }
                if wait_discarding(rx, metrics, shutdown, TLS_SETUP_RETRY) {
                    return;
                }
            }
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
    fn obs_010_syslog_destination_check_refuses_metadata_and_allows_lan() {
        assert!(resolve_syslog_addrs("169.254.169.254:514").is_err());
        assert!(resolve_syslog_addrs("[fe80::1]:514").is_err());
        assert!(resolve_syslog_addrs("[fd00:ec2::254]:514").is_err());
        assert!(resolve_syslog_addrs("0.0.0.0:514").is_err());
        assert!(resolve_syslog_addrs("[::]:514").is_err());

        assert!(resolve_syslog_addrs("127.0.0.1:514").is_ok());
        assert!(resolve_syslog_addrs("10.20.30.40:514").is_ok());
        assert!(resolve_syslog_addrs("192.168.1.50:6514").is_ok());
    }

    /// REQ: OBS-010 (T59.1) — a name that resolves to several addresses connects over the first
    /// one that answers (the dual-stack case: `::1` first, a listener on `127.0.0.1` only), and
    /// the whole target is refused when any of its addresses fails the destination check.
    #[test]
    fn obs_010_syslog_connect_tries_every_resolved_address() {
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live.local_addr().unwrap();
        // A port nothing listens on: bind, note the port, close.
        let dead_addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let stream = connect_any(&[dead_addr, live_addr]).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        let (_srv, peer) = live.accept().unwrap();
        assert_eq!(peer, stream.local_addr().unwrap());

        let err = connect_any(&[dead_addr]).unwrap_err();
        assert!(err.starts_with("connect 127.0.0.1:"), "{err}");

        let metadata: SocketAddr = "169.254.169.254:514".parse().unwrap();
        assert!(check_destinations(&[dead_addr, metadata]).is_err());
        assert!(check_destinations(&[dead_addr, live_addr]).is_ok());
        assert!(check_destinations(&[]).is_err());
    }

    /// REQ: OBS-010 (T59.1) — UDP syslog sends over the first address that accepts the datagram.
    #[test]
    fn obs_010_syslog_udp_sends_over_the_first_address_that_accepts() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let ok = rx.local_addr().unwrap();
        let mut sock = None;
        udp_send_any(&[ok], "<14>1 hello", &mut sock).unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"<14>1 hello");
        assert!(udp_send_any(&[], "x", &mut sock).is_err());
    }

    /// REQ: OBS-010 (T59.6, ADR-292) — the validator takes a `tls_server_name` exactly when the TLS
    /// client does (rustls' `ServerName`), so a name that validates never fails at connect time.
    #[test]
    fn obs_010_tls_server_name_validation_matches_the_client() {
        let long_label = "a".repeat(64);
        let long_name = format!(
            "{}.{}.{}.{}.example",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        // Names at the 253-character limit, with and without a trailing dot.
        let at_limit = |last: usize, dot: bool| {
            let l = "a".repeat(63);
            format!(
                "{l}.{l}.{l}.{}{}",
                "a".repeat(last),
                if dot { "." } else { "" }
            )
        };
        let (n253, n254, n253_dot, n254_dot) = (
            at_limit(61, false),
            at_limit(62, false),
            at_limit(60, true),
            at_limit(61, true),
        );
        assert_eq!(
            [n253.len(), n254.len(), n253_dot.len(), n254_dot.len()],
            [253, 254, 253, 254]
        );
        let names = [
            n253.as_str(),
            n254.as_str(),
            n253_dot.as_str(),
            n254_dot.as_str(),
            "siem.internal",
            "SIEM-1.example.com",
            "siem.internal.",
            "a_b.example",
            "_dmarc.example",
            "10.0.0.5",
            "::1",
            "2001:db8::1",
            "localhost",
            "1",
            "1.2.3",
            "",
            ".",
            "-bad.example",
            "bad-.example",
            "a..b",
            "has space.example",
            "tab\there",
            "under/slash",
            "siem.internal:6514",
            "[::1]",
            "tls://siem.internal",
            "ünï.example",
            long_label.as_str(),
            long_name.as_str(),
        ];
        let mut off = Vec::new();
        for name in names {
            let validates = telltale_config::Loader::new()
                .toml_str(
                    "t.toml",
                    format!(
                        "[[telemetry.sink]]\nname = \"s\"\ntype = \"syslog\"\naddress = \"tls://siem.internal:6514\"\ntls_server_name = {}\n",
                        serde_json::to_string(name).unwrap()
                    ),
                )
                .load()
                .is_ok();
            let client_takes = rustls::pki_types::ServerName::try_from(name.to_owned()).is_ok();
            assert_eq!(
                client_takes,
                tls_server_name(Some(name), "x.example").is_ok(),
                "{name:?}"
            );
            if validates != client_takes {
                off.push((name, validates, client_takes));
            }
        }
        assert!(
            off.is_empty(),
            "(name, validated, TLS client takes it): {off:?}"
        );
    }

    /// REQ: OBS-010, API-002 (T59.1, T59.6) — the destination check is part of the connect.
    #[test]
    fn obs_010_syslog_connect_refuses_a_metadata_destination() {
        assert!(syslog_connect("169.254.169.254:6514", None, None).is_err());
    }

    /// REQ: OBS-010 (ADR-292) — the client-group pre-filter selects by the position the live
    /// client table gives a group: configured groups in file order, the synthetic `default`
    /// last (`ClientTable::for_site`).
    #[test]
    fn obs_010_group_mask_follows_the_client_table_order() {
        let cfg = telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[group]]\nname = \"kids\"\nnetworks = [\"10.9.0.0/24\"]\n\
                 [[group]]\nname = \"iot\"\nnetworks = [\"10.8.0.0/24\"]\n",
            )
            .load()
            .unwrap()
            .config;
        let table = telltale_policy::clients::ClientTable::from_config(&cfg);
        let index_of = |name: &str| -> u16 {
            u16::try_from(
                table
                    .groups()
                    .iter()
                    .position(|g| &*g.name == name)
                    .unwrap(),
            )
            .unwrap()
        };
        let sel = |names: &[&str]| -> u64 {
            let v: Vec<telltale_config::SafeString> = names
                .iter()
                .map(|n| telltale_config::SafeString::new(*n).unwrap())
                .collect();
            build_group_mask(&v, &cfg)
        };
        assert_eq!(sel(&["default"]), group_bit(index_of("default")));
        assert_eq!(sel(&["kids"]), group_bit(index_of("kids")));
        assert_eq!(sel(&["iot"]), group_bit(index_of("iot")));
        assert_eq!(
            sel(&["kids", "default"]),
            group_bit(index_of("kids")) | group_bit(index_of("default"))
        );
        assert_eq!(sel(&[]), u64::MAX);
        assert_eq!(sel(&["nobody"]), 0);
        // A configured `default` keeps its own position.
        let cfg2 = telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[group]]\nname = \"default\"\n[[group]]\nname = \"kids\"\nnetworks = [\"10.9.0.0/24\"]\n",
            )
            .load()
            .unwrap()
            .config;
        let table2 = telltale_policy::clients::ClientTable::from_config(&cfg2);
        let pos = |n: &str| table2.groups().iter().position(|g| &*g.name == n).unwrap();
        let v = vec![telltale_config::SafeString::new("default").unwrap()];
        assert_eq!(
            build_group_mask(&v, &cfg2),
            group_bit(u16::try_from(pos("default")).unwrap())
        );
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
        // The control: the same sink and event at privacy level 0 does write a row, and it is
        // what the test waits on (a bounded poll), so "nothing written" is not just "not yet".
        let control = dir.path().join("control.jsonl");
        let make = |level: u8, path: &std::path::Path| {
            let toml = format!(
                "[telemetry.qlog]\nprivacy_level = {level}\n[[telemetry.sink]]\nname = \"f\"\ntype = \"file\"\npath = \"{}\"\n",
                path.display()
            );
            let (cfg, pipeline) = test_pipeline(&toml);
            let mgr = SinkManager::new(&cfg, &pipeline, tokio::runtime::Handle::current());
            (mgr, pipeline)
        };
        let (mgr3, _p3) = make(3, &file);
        let (mgr0, _p0) = make(0, &control);
        let rec = Record::Query(
            sample_query_event(Ipv4Addr::new(10, 0, 0, 5), 0, Status::Blocked),
            Name::from_wire(b"\x04ads\x07example\x03com\x00"),
        );
        for mgr in [&mgr3, &mgr0] {
            let mut agg = mgr.aggregator_sink();
            agg.record(&rec);
            agg.tick(Instant::now());
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(&control)
            .unwrap_or_default()
            .is_empty()
        {
            assert!(Instant::now() < deadline, "the level 0 control never wrote");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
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
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    impl MtlsTestPki {
        /// A new client certificate and key (PEM) from the same CA, as a rotation would write.
        fn issue_client(&self, name: &str) -> (String, String) {
            use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            (cert.pem(), key.serialize_pem())
        }
    }

    fn pem_to_der(pem: &str) -> Vec<u8> {
        use rustls::pki_types::pem::PemObject as _;
        rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec()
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
            issuer,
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

    fn mtls_server_config(pki: &MtlsTestPki) -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(telltale_net::tls::process_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(Arc::clone(&pki.verifier))
                .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())
                .unwrap(),
        )
    }

    /// What one accepted connection showed the collector: the client certificate (DER) it presented
    /// and the bytes it wrote.
    type Seen = (Option<Vec<u8>>, Vec<u8>);

    /// A TLS collector thread that takes `n` connections one after the other and reports each.
    fn spawn_tls_collector(
        srv_cfg: Arc<rustls::ServerConfig>,
        listener: std::net::TcpListener,
        n: usize,
    ) -> std::sync::mpsc::Receiver<Seen> {
        use std::io::Read as _;
        let (tx, rx) = std::sync::mpsc::channel::<Seen>();
        std::thread::spawn(move || {
            for _ in 0..n {
                let Ok((sock, _)) = listener.accept() else {
                    break;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let mut data = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => data.extend_from_slice(&buf[..k]),
                    }
                }
                let peer = tls
                    .conn
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| c.as_ref().to_vec());
                let _ = tx.send((peer, data));
                // Let the client finish before closing, so unread bytes never turn the close
                // into a reset that hides a TLS alert from it.
                let _ = std::io::copy(&mut tls.sock, &mut std::io::sink());
            }
        });
        rx
    }

    /// REQ: OBS-010 (T59.6, ADR-292) — `tls://` syslog mTLS with file-based `tls_cert_file` /
    /// `tls_key_file` and the `tls_server_name` SNI override; a rotation (a new certificate and key
    /// written to the same files) is what the next connection presents, and a half-rotated pair
    /// (new certificate, old key) keeps the previous identity.
    #[test]
    fn obs_010_syslog_tls_mtls_files_sni_and_rotation() {
        let pki = make_mtls_pki("syslog.internal");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = spawn_tls_collector(mtls_server_config(&pki), listener, 4);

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
        let wait = Duration::from_secs(10);
        let old_der = pem_to_der(&pki.client_cert_pem);

        // Files, SNI override, and the message arrives.
        send_one_syslog_message(
            &cfg,
            cfg.address.as_deref().unwrap(),
            "<134>1 t h telltale - query - {\"ok\":true}",
        )
        .unwrap();
        let (peer, data) = seen.recv_timeout(wait).unwrap();
        assert_eq!(peer.as_deref(), Some(old_der.as_slice()));
        assert!(String::from_utf8_lossy(&data).contains("{\"ok\":true}"));

        // One cached client, one connection per step.
        let target = format!("127.0.0.1:{port}");
        let send_with = |cache: &TlsClientCache| {
            let mut s =
                syslog_connect(&target, Some(cache.current()), Some("syslog.internal")).unwrap();
            write!(s, "5 hello").unwrap();
            s.flush().unwrap();
        };
        let mut cache = TlsClientCache::new(&cfg).unwrap();
        assert!(!cache.refresh_if_rotated(false));
        send_with(&cache);
        assert_eq!(
            seen.recv_timeout(wait).unwrap().0.as_deref(),
            Some(old_der.as_slice())
        );

        // Rotation: a NEW pair from the same CA in the same files; the next connection presents it.
        let (cert2, key2) = pki.issue_client("telltale-client-2");
        std::fs::write(&cert_path, &cert2).unwrap();
        std::fs::write(&key_path, &key2).unwrap();
        assert!(cache.refresh_if_rotated(true));
        send_with(&cache);
        let new_der = pem_to_der(&cert2);
        assert_ne!(new_der, old_der);
        assert_eq!(
            seen.recv_timeout(wait).unwrap().0.as_deref(),
            Some(new_der.as_slice())
        );

        // Half-rotated: a third certificate arrives before its key; the reload fails and the
        // identity from the second pair stays in use.
        let (cert3, _key3) = pki.issue_client("telltale-client-3");
        std::fs::write(&cert_path, &cert3).unwrap();
        assert!(!cache.refresh_if_rotated(true));
        send_with(&cache);
        assert_eq!(
            seen.recv_timeout(wait).unwrap().0.as_deref(),
            Some(new_der.as_slice())
        );
    }

    /// REQ: OBS-010 (T59.6) — a collector that requires a client certificate refuses a sink that
    /// has none, and the `/test` send reports it (TLS 1.3 sends the alert after the client has
    /// finished, so the send waits briefly for it).
    #[test]
    fn obs_010_syslog_tls_server_requiring_a_client_certificate_refuses_a_sink_without_one() {
        let pki = make_mtls_pki("syslog.internal");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = spawn_tls_collector(mtls_server_config(&pki), listener, 2);
        let bare: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "syslog-bare",
            "type": "syslog",
            "address": format!("tls://127.0.0.1:{port}"),
            "tls_ca_pem": pki.ca_pem,
            "tls_server_name": "syslog.internal"
        }))
        .unwrap();
        let err = send_one_syslog_message_wait(
            &bare,
            bare.address.as_deref().unwrap(),
            "<134>1 t h telltale - query - {}",
            Duration::from_secs(10),
        )
        .unwrap_err();
        // The collector's alert reaches us on the read after the write, or on the write itself.
        assert!(
            err.contains("TLS") || err.to_lowercase().contains("alert"),
            "{err}"
        );
        let (peer, _) = seen.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(peer.is_none());

        // The control: with a client certificate the same collector takes the message.
        let with_cert: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "syslog-cert",
            "type": "syslog",
            "address": format!("tls://127.0.0.1:{port}"),
            "tls_ca_pem": pki.ca_pem,
            "tls_cert_pem": pki.client_cert_pem,
            "tls_key_pem": pki.client_key_pem,
            "tls_server_name": "syslog.internal"
        }))
        .unwrap();
        send_one_syslog_message_wait(
            &with_cert,
            with_cert.address.as_deref().unwrap(),
            "<134>1 t h telltale - query - {}",
            Duration::from_secs(10),
        )
        .unwrap();
        let (peer, _) = seen.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            peer.as_deref(),
            Some(pem_to_der(&pki.client_cert_pem).as_slice())
        );
    }

    /// REQ: OBS-010, API-005 (T59.6, ADR-292) — an error about a certificate, a key, or a file
    /// never carries the text of the underlying parser error or the file path: for a key pasted on
    /// one line that text can hold pieces of the key, and the error reaches logs, health, `/test`,
    /// and the audit trail.
    #[test]
    fn obs_010_client_identity_errors_never_carry_key_text() {
        let pki = make_mtls_pki("syslog.internal");
        let marker = "MIIEvQIBADANBgkqhkiG9w0BAQEFAAS!KEYTEXTMARKER";
        let one_line_key =
            format!("-----BEGIN PRIVATE KEY----- {marker} -----END PRIVATE KEY-----");
        let one_line_cert =
            format!("-----BEGIN CERTIFICATE----- {marker} -----END CERTIFICATE-----");
        let broken_body_key =
            format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----\n");
        let broken_body_cert =
            format!("-----BEGIN CERTIFICATE-----\n{marker}\n-----END CERTIFICATE-----\n");
        for (cert, key, want) in [
            (
                pki.client_cert_pem.as_str(),
                one_line_key.as_str(),
                "tls_key_pem: not a valid PEM private key",
            ),
            (
                pki.client_cert_pem.as_str(),
                broken_body_key.as_str(),
                "tls_key_pem: not a valid PEM private key",
            ),
            (one_line_cert.as_str(), pki.client_key_pem.as_str(), ""),
            (
                broken_body_cert.as_str(),
                pki.client_key_pem.as_str(),
                "tls_cert_pem: not a valid PEM certificate",
            ),
        ] {
            let c: SinkConfig = serde_json::from_value(serde_json::json!({
                "name": "k",
                "type": "syslog",
                "address": "tls://127.0.0.1:6514",
                "tls_cert_pem": cert,
                "tls_key_pem": key,
            }))
            .unwrap();
            let err = load_client_identity(&c).unwrap_err();
            if want.is_empty() {
                // A one-line certificate is "no certificate" or "not valid": both fixed texts.
                assert!(
                    err == "tls_cert_pem: no PEM certificate found"
                        || err == "tls_cert_pem: not a valid PEM certificate",
                    "{err}"
                );
            } else {
                assert_eq!(err, want);
            }
            assert!(!err.contains(marker), "{err}");
            let err = build_tls_config(&c).map(|_| ()).unwrap_err();
            assert!(!err.contains(marker), "{err}");
        }

        // A key that parses but doesn't belong to the certificate: a fixed message.
        let (_other_cert, other_key) = pki.issue_client("someone-else");
        let c: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "k",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
            "tls_cert_pem": pki.client_cert_pem,
            "tls_key_pem": other_key,
        }))
        .unwrap();
        let err = build_tls_config(&c).map(|_| ()).unwrap_err();
        assert!(err.starts_with("mTLS: "), "{err}");

        // File problems name the field, never the path or the OS error.
        let dir = tempfile::tempdir().unwrap();
        let missing_cert = dir.path().join("no-such-dir").join("client.crt");
        let key_file = dir.path().join("client.key");
        std::fs::write(&key_file, &one_line_key).unwrap();
        let c: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "k",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
            "tls_cert_file": missing_cert.to_str().unwrap(),
            "tls_key_file": key_file.to_str().unwrap(),
        }))
        .unwrap();
        let err = load_client_identity(&c).unwrap_err();
        assert_eq!(err, "tls_cert_file: cannot read the file");
        assert!(!err.contains("no-such-dir"), "{err}");
        let cert_file = dir.path().join("client.crt");
        std::fs::write(&cert_file, &pki.client_cert_pem).unwrap();
        let c: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "k",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
            "tls_cert_file": cert_file.to_str().unwrap(),
            "tls_key_file": key_file.to_str().unwrap(),
        }))
        .unwrap();
        let err = load_client_identity(&c).unwrap_err();
        assert_eq!(err, "tls_key_file: not a valid PEM private key");
        assert!(!err.contains(marker), "{err}");
        assert!(!err.contains(key_file.to_str().unwrap()), "{err}");
    }

    /// REQ: OBS-010 (T59.6) — `PemString`'s `Debug` shows a length, never the text (a `SinkConfig`
    /// derives `Debug`, and one of its fields is a key).
    #[test]
    fn obs_010_pem_string_debug_shows_no_text() {
        let c: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "k",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
            "tls_key_pem": "-----BEGIN PRIVATE KEY-----\nKEYTEXTMARKER\n-----END PRIVATE KEY-----\n",
        }))
        .unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("KEYTEXTMARKER"), "{dbg}");
        assert!(dbg.contains("PemString"), "{dbg}");
    }

    /// REQ: OBS-010 (T59.6) — a half-set client identity, or one that a proxy route can't carry, is
    /// an error at run time: the sink never connects without credentials it was asked to present.
    #[test]
    fn obs_010_a_half_set_or_proxied_client_identity_fails_closed() {
        let pki = make_mtls_pki("siem.internal");
        for half in [
            serde_json::json!({"tls_cert_pem": pki.client_cert_pem}),
            serde_json::json!({"tls_key_pem": pki.client_key_pem}),
            serde_json::json!({"tls_cert_file": "/nonexistent/client.crt"}),
            serde_json::json!({"tls_key_file": "/nonexistent/client.key"}),
            serde_json::json!({"tls_cert_file": "/nonexistent/client.crt", "tls_key_pem": pki.client_key_pem}),
        ] {
            let mut v = serde_json::json!({
                "name": "half",
                "type": "syslog",
                "address": "tls://127.0.0.1:6514",
            });
            v.as_object_mut()
                .unwrap()
                .extend(half.as_object().unwrap().clone());
            let c: SinkConfig = serde_json::from_value(v).unwrap();
            let err = load_client_identity(&c).unwrap_err();
            // A file half with an inline half is "both ways" rather than "half".
            assert!(
                err.starts_with("mTLS needs both") || err.starts_with("mTLS: give"),
                "{err}"
            );
            assert!(build_tls_config(&c).is_err());
            assert!(TlsClientCache::new(&c).is_err());
        }

        // The control: neither half set is "no client identity", not an error.
        let none: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "none",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
        }))
        .unwrap();
        assert!(load_client_identity(&none).unwrap().is_none());

        // A webhook through `[outbound] proxy` can't carry a client certificate or an SNI name.
        for extra in [
            serde_json::json!({"tls_cert_pem": pki.client_cert_pem, "tls_key_pem": pki.client_key_pem}),
            serde_json::json!({"tls_server_name": "siem.internal"}),
        ] {
            let mut v = serde_json::json!({
                "name": "hook",
                "type": "webhook",
                "url": "https://siem.internal/ingest",
            });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let c: SinkConfig = serde_json::from_value(v).unwrap();
            let err = WebhookHttpClient::new(&c, Some("http://127.0.0.1:3128".to_owned()))
                .err()
                .unwrap();
            assert!(err.contains("[outbound] proxy"), "{err}");
        }
    }

    /// REQ: OBS-010 (T59.6) — a TLS error re-reads the certificate files at most once per
    /// `MIN_FORCED_RELOAD`, however many errors arrive.
    #[test]
    fn obs_010_forced_certificate_reload_is_rate_limited() {
        let pki = make_mtls_pki("syslog.internal");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();
        let cfg: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "limited",
            "type": "syslog",
            "address": "tls://127.0.0.1:6514",
            "tls_cert_file": cert_path.to_str().unwrap(),
            "tls_key_file": key_path.to_str().unwrap(),
        }))
        .unwrap();
        let mut cache = TlsClientCache::new(&cfg).unwrap();
        assert!(cache.reload_after_tls_error(), "the first error reloads");
        for _ in 0..5 {
            assert!(
                !cache.reload_after_tls_error(),
                "within the interval: no read"
            );
        }
        cache.last_forced = Instant::now().checked_sub(MIN_FORCED_RELOAD + Duration::from_secs(1));
        assert!(cache.reload_after_tls_error(), "after the interval: reload");
        // The ordinary timer path is not forced: unchanged files, nothing to do.
        assert!(!cache.refresh_if_rotated(false));
    }

    /// REQ: OBS-010, CLU-004 (T59.6) — a TLS syslog sink whose certificate files can't be loaded
    /// keeps its worker running and retrying: events are dropped and counted, the error is in its
    /// health, and once the files are valid the next event is delivered.
    #[test]
    fn obs_010_syslog_tls_worker_retries_when_the_certificate_files_appear() {
        let pki = make_mtls_pki("syslog.internal");
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = spawn_tls_collector(mtls_server_config(&pki), listener, 1);
        let cfg: SinkConfig = serde_json::from_value(serde_json::json!({
            "name": "retrying",
            "type": "syslog",
            "address": format!("tls://127.0.0.1:{port}"),
            "tls_ca_pem": pki.ca_pem,
            "tls_cert_file": cert_path.to_str().unwrap(),
            "tls_key_file": key_path.to_str().unwrap(),
            "tls_server_name": "syslog.internal"
        }))
        .unwrap();
        let metrics = SinkMetrics::new();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = sync_channel::<Arc<SinkEvent>>(16);
        let ev = || {
            Arc::new(SinkEvent::Test(TestSinkEvent {
                stream: "test",
                time: "2026-12-17T10:00:00.000Z".to_owned(),
                ts_unix_micros: 1_760_000_000_000_000,
                node: "n".to_owned(),
                message: "hello".to_owned(),
            }))
        };
        let worker = {
            let cfg = cfg.clone();
            let shutdown = Arc::clone(&shutdown);
            let dropped = Arc::clone(&metrics.dropped);
            let errors = Arc::clone(&metrics.errors);
            let last_error = Arc::clone(&metrics.last_error);
            let last_ok_unix = Arc::clone(&metrics.last_ok_unix);
            let sent = Arc::clone(&metrics.sent);
            std::thread::spawn(move || {
                let m = SinkMetrics {
                    hidden: Arc::new(Vec::new()),
                    dropped,
                    sent,
                    errors,
                    spill_bytes: Arc::new(AtomicU64::new(0)),
                    last_ok_unix,
                    last_error,
                };
                syslog_writer(&cfg, &rx, "node-a", &m, &shutdown);
            })
        };
        let poll = |what: &str, cond: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !cond() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        // No files yet: the error is in the health, the worker is still running.
        tx.send(ev()).unwrap();
        poll("the setup error", &|| {
            metrics.errors.load(Ordering::Relaxed) > 0
        });
        poll("the dropped event", &|| {
            metrics.dropped.load(Ordering::Relaxed) > 0
        });
        let shown = metrics.last_error.lock().unwrap().clone().unwrap();
        assert!(shown.starts_with("tls_cert_file: "), "{shown}");
        assert!(!worker.is_finished());

        // The files appear; a later event is delivered (the retry runs on a short test timer).
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while metrics.last_ok_unix.load(Ordering::Relaxed) == 0 {
            assert!(
                Instant::now() < deadline,
                "the worker never recovered: {:?} (errors {}, dropped {})",
                metrics.last_error.lock().unwrap(),
                metrics.errors.load(Ordering::Relaxed),
                metrics.dropped.load(Ordering::Relaxed)
            );
            let _ = tx.try_send(ev());
            std::thread::sleep(Duration::from_millis(100));
        }
        // The collector reports a connection once it has been quiet for its read timeout.
        let got = seen
            .recv_timeout(Duration::from_secs(10))
            .expect("the collector saw the connection");
        assert!(String::from_utf8_lossy(&got.1).contains("hello"));

        shutdown.store(true, Ordering::Release);
        drop(tx);
        worker.join().unwrap();
    }

    fn sink_from(v: serde_json::Value) -> SinkConfig {
        serde_json::from_value(v).unwrap()
    }

    /// REQ: OBS-010, API-005 (ADR-292) — a sink's errors never carry a host name or address it is
    /// configured with, in any letter case or script, including the name a TLS library quotes.
    #[test]
    fn obs_010_a_sinks_errors_never_name_its_configured_host() {
        let c = sink_from(serde_json::json!({
            "name": "s", "type": "syslog", "address": "tls://SIEM.internal:6514",
            "tls_server_name": "Collector.Example."
        }));
        let hosts = sink_hosts(&c);
        assert_eq!(hosts, ["Collector.Example", "SIEM.internal"]);
        let rustls_style = r#"invalid peer certificate: certificate not valid for name "siem.INTERNAL"; certificate is only valid for DnsName("other.example")"#;
        let got = scrub_hosts(rustls_style, &hosts);
        assert!(!got.to_lowercase().contains("siem.internal"), "{got}");
        assert!(got.contains("invalid peer certificate"), "{got}");
        // Text in other scripts, and a host name in one: whole characters only.
        let multi = sink_from(serde_json::json!({
            "name": "m", "type": "webhook", "url": "https://u:pw@münchen.例え.example:8088/in?x=1"
        }));
        let hosts = sink_hosts(&multi);
        assert_eq!(hosts, ["münchen.例え.example"]);
        assert_eq!(
            scrub_hosts(
                "Fehler ✓ MÜNCHEN.例え.example münchen.例え.example 失败 ü",
                &hosts
            ),
            "Fehler ✓ MÜNCHEN.例え.example (hidden) 失败 ü",
            "only an ASCII letter case is folded: a name in another script is matched as written"
        );
        assert_eq!(scrub_hosts("ünï 例え", &hosts), "ünï 例え");
        // Addresses: IPv6 in brackets, a unix path is no host, no hosts is no change.
        assert_eq!(
            sink_hosts(&sink_from(
                serde_json::json!({"name": "a", "type": "syslog", "address": "udp://[::1]:514"})
            )),
            ["::1"]
        );
        assert_eq!(
            sink_hosts(&sink_from(
                serde_json::json!({"name": "u", "type": "syslog", "address": "unix:///dev/log"})
            )),
            Vec::<String>::new()
        );
        assert_eq!(scrub_hosts("anything at all", &[]), "anything at all");
        // What a sink records is scrubbed on its way in.
        let mut m = SinkMetrics::new();
        m.hidden = Arc::new(sink_hosts(&c));
        m.record_error("TLS handshake with the collector: not valid for name \"siem.internal\"");
        let shown = m.last_error.lock().unwrap().clone().unwrap();
        assert!(!shown.contains("siem.internal"), "{shown}");
    }

    /// REQ: OBS-010, API-005 (ADR-292) — the error of a test send names no configured host: not
    /// one a lookup could not resolve, over syslog or HTTP.
    #[test]
    fn obs_010_a_test_send_error_names_no_configured_host() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        for v in [
            serde_json::json!({"name": "gone-sys", "type": "syslog", "address": "tcp://collector-gone.invalid:514"}),
            serde_json::json!({"name": "gone-tls", "type": "syslog", "address": "tls://collector-gone.invalid:6514"}),
            serde_json::json!({"name": "gone-web", "type": "webhook", "url": "https://collector-gone.invalid/in"}),
        ] {
            let c = sink_from(v);
            let e = rt
                .block_on(send_test_event(&c, None, "node-a"))
                .unwrap_err();
            assert!(!e.contains("collector-gone"), "{e}");
        }
    }

    /// REQ: OBS-010, NFR-001 (ADR-292) — one test of a sink runs at a time: while one holds the
    /// sink's place a second is refused at once, other sinks are not held up, and the place
    /// comes back when the first ends.
    #[test]
    fn obs_010_a_second_test_of_a_sink_is_refused_while_one_runs() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let c = sink_from(serde_json::json!({"name": "guarded-sink", "type": "stdout"}));
        let held = TestGuard::take("guarded-sink").unwrap();
        assert!(TestGuard::take("guarded-sink").is_none());
        assert_eq!(
            rt.block_on(send_test_event(&c, None, "node-a"))
                .unwrap_err(),
            TEST_BUSY
        );
        drop(TestGuard::take("another-sink").unwrap());
        drop(held);
        assert!(rt.block_on(send_test_event(&c, None, "node-a")).is_ok());
        // The place is back once the send has ended.
        assert!(TestGuard::take("guarded-sink").is_some());
    }

    /// REQ: OBS-010 (ADR-292) — a client identity given as files and as inline text at once is an
    /// error when the sink starts (the validator refuses it as well), whether each pair is
    /// complete or not, and the error holds no key text.
    #[test]
    fn obs_010_a_client_identity_as_files_and_inline_fails_closed() {
        let pki = make_mtls_pki("syslog.internal");
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("c.crt"), dir.path().join("c.key"));
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();
        let base = |extra: serde_json::Value| {
            let mut v = serde_json::json!({
                "name": "both", "type": "syslog", "address": "tls://127.0.0.1:6514",
                "tls_ca_pem": pki.ca_pem
            });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            sink_from(v)
        };
        let files = serde_json::json!({
            "tls_cert_file": cert_path.to_str().unwrap(), "tls_key_file": key_path.to_str().unwrap()
        });
        let inline = serde_json::json!({
            "tls_cert_pem": pki.client_cert_pem, "tls_key_pem": pki.client_key_pem
        });
        // Each way alone works.
        assert!(
            load_client_identity(&base(files.clone()))
                .unwrap()
                .is_some()
        );
        assert!(
            load_client_identity(&base(inline.clone()))
                .unwrap()
                .is_some()
        );
        let mut both = files.as_object().unwrap().clone();
        both.extend(inline.as_object().unwrap().clone());
        let mixed = serde_json::json!({
            "tls_cert_file": cert_path.to_str().unwrap(), "tls_key_pem": pki.client_key_pem
        });
        for extra in [serde_json::Value::Object(both), mixed] {
            let e = load_client_identity(&base(extra)).unwrap_err();
            assert!(e.contains("not both"), "{e}");
            assert!(!e.contains("PRIVATE KEY"), "{e}");
        }
    }
}
