//! Query-log ship mode (REQ: CLU-007; T5.8, ADR-055): store-and-forward to another node.
//!
//! A node with `[telemetry] mode = "ship"` writes its query log as usual, but bounded to
//! `[telemetry.ship] buffer_bytes`, and closes a segment part at least every `interval_secs`.
//! [`run`] delivers closed parts, oldest first, to the target node (the primary by default)
//! over the cluster channel in chunks. It deletes each part only once the target has verified
//! and stored the whole file. While the target is unreachable, parts wait in the buffer, and
//! the oldest give way when it's full.
//!
//! The receiver keeps them unchanged (the same columnar files, so nothing is re-encoded)
//! under `<data_dir>/qlog-nodes/<node-id>/`. Its query-log search includes them, labelled with
//! the node they came from. Every row lives in exactly one place (the sender's buffer until
//! delivered, then the receiver), so federated reads never count a row twice.
//!
//! The receiver does no retention work while it acknowledges a part (ADR-299): [`run_sweeper`]
//! expires shipped logs by age, and keeps all of them within one byte limit, in the background.
//!
//! None of this is on the query path: the shipper and the sweeper are background tasks, and
//! the receiver and the sweep's file work run on blocking threads (CLU-004).

use std::collections::HashSet;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use telltale_cluster::net::Cluster;
use telltale_store::qlog::retention::{self, ClockWatch, Pace, Plan};
use telltale_store::qlog::{SegmentId, list_segments, segment_path};
use tracing::{debug, info, warn};

/// The RPC that carries one chunk of a segment.
pub(crate) const KIND: &str = "qlog.put";
/// Bytes per chunk (well under the 1 MiB frame limit).
const CHUNK: usize = 512 * 1024;
/// Largest segment accepted (a part closes every few minutes; this is far beyond that).
const MAX_SEGMENT: u64 = 256 << 20;
/// How often the shipper looks for closed parts.
const EVERY: Duration = Duration::from_secs(15);
/// How long one chunk may take.
const CHUNK_DEADLINE: Duration = Duration::from_secs(30);

/// REQ: CLU-007 (T9.3) — the RPC that carries a node's recent per-minute counts.
pub(crate) const ROLLUP_KIND: &str = "rollup.put";
/// Minutes re-sent each time (covers late events and a target that was briefly away).
const ROLLUP_WINDOW_S: u64 = 30 * 60;

/// `[start u64][len u32][encoded Counts]...`, big-endian.
fn encode_minutes(rows: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (start, data) in rows {
        out.extend_from_slice(&start.to_be_bytes());
        out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn decode_minutes(mut b: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut rows = Vec::new();
    while !b.is_empty() {
        let start = b
            .get(..8)
            .and_then(|x| <[u8; 8]>::try_from(x).ok())
            .map(u64::from_be_bytes);
        let len = b
            .get(8..12)
            .and_then(|x| <[u8; 4]>::try_from(x).ok())
            .map(u32::from_be_bytes);
        let (Some(start), Some(len)) = (start, len) else {
            return Err("short minute".into());
        };
        let len = usize::try_from(len).map_err(|e| e.to_string())?;
        let data = b.get(12..12 + len).ok_or("short minute data")?;
        rows.push((start, data.to_vec()));
        b = &b[12 + len..];
        if rows.len() > 2 * 1440 {
            return Err("too many minutes".into());
        }
    }
    Ok(rows)
}

/// Stores minutes `peer` (its mTLS node ID) sent (T9.3).
pub(crate) fn receive_rollups(
    db: &telltale_store::rollup::Rollups,
    peer: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if !valid_node_id(peer) {
        return Err("bad node ID".into());
    }
    let rows = decode_minutes(body)?;
    db.put_shipped(peer, &rows).map_err(|e| {
        // REQ: OBS-040 (ADR-225) — the history store's failures are counted where they happen.
        crate::rollup_errors::global().shipped_write_failed();
        e.to_string()
    })?;
    Ok(b"ok".to_vec())
}

/// REQ: CLU-007 (T9.3) — a node in ship mode sends its recent per-minute counts to the same
/// target as its query log, so the dashboard keeps them after the node is gone (an
/// ephemeral pod restarts with an empty volume).
pub(crate) async fn run_rollups(
    cluster: Arc<Cluster>,
    db: Arc<telltale_store::rollup::Rollups>,
    to: Option<String>,
    every: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
        }
        let me = cluster.identity.meta.node_id.clone();
        let Some(t) = target(&cluster, to.as_deref()).filter(|t| *t != me) else {
            continue;
        };
        let now = now_s();
        let d = Arc::clone(&db);
        let rows = tokio::task::spawn_blocking(move || {
            d.range(
                telltale_store::rollup::Level::Minute,
                now.saturating_sub(ROLLUP_WINDOW_S),
                now,
            )
        })
        .await;
        let Ok(Ok(rows)) = rows else { continue };
        if rows.is_empty() {
            continue;
        }
        let rows: Vec<(u64, Vec<u8>)> = rows
            .iter()
            .map(|(s, c)| (*s, telltale_store::rollup::encode(c)))
            .collect();
        if let Err(e) = cluster
            .call(&t, ROLLUP_KIND, encode_minutes(&rows), CHUNK_DEADLINE)
            .await
        {
            debug!("rollup shipping: {e}");
        }
    }
}

/// Where a node keeps the query logs others ship to it.
pub(crate) fn shipped_root(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join("qlog-nodes")
}

/// Shipped query logs present here: `(source node ID, its directory)`.
pub(crate) fn shipped_dirs(data_dir: &str) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(shipped_root(data_dir)) else {
        return Vec::new();
    };
    let mut v: Vec<(String, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| Some((e.file_name().to_str()?.to_owned(), e.path())))
        .filter(|(id, _)| valid_node_id(id))
        .collect();
    v.sort();
    v
}

/// REQ: CLU-007 (ADR-303) — the longest site name a marker holds, and the most that is read of one.
const SITE_MAX: usize = 256;

/// REQ: CLU-007 (ADR-303) — notes in the directory of the logs node `node` delivered here which site
/// that node is in, as `site`: the caller's own view of the node (the cluster's registry), never
/// anything the node sent. Only a directory that exists (a part was stored), and only when the
/// marker changes; a write goes through a temporary file of its own name, so deliveries of one node
/// that run together never share one.
pub(crate) fn note_site(data_dir: &str, node: &str, site: &str) {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    if !valid_node_id(node) || site.is_empty() || site.len() > SITE_MAX {
        return;
    }
    let dir = shipped_root(data_dir).join(node);
    if !dir.is_dir() || marked_site(&dir).as_deref() == Some(site) {
        return;
    }
    let tmp = dir.join(format!(
        ".site.{}.{}.tmp",
        std::process::id(),
        WRITES.fetch_add(1, Ordering::Relaxed)
    ));
    if std::fs::write(&tmp, site).is_err()
        || std::fs::rename(&tmp, dir.join(telltale_store::qlog::SITE_MARKER)).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// REQ: CLU-007 (ADR-303) — the site named in a delivered node's directory, or none: no file, an
/// empty one, one longer than [`SITE_MAX`] (at most that many bytes are read), or one that isn't a
/// single line of text.
pub(crate) fn marked_site(dir: &Path) -> Option<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(dir.join(telltale_store::qlog::SITE_MARKER)).ok()?;
    let text = io::read_to_string(file.take(SITE_MAX as u64 + 1)).ok()?;
    let site = text.trim();
    (!site.is_empty() && site.len() <= SITE_MAX && !site.chars().any(char::is_control))
        .then(|| site.to_owned())
}

/// Node IDs are lowercase hex; anything else never becomes a path.
fn valid_node_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Shipping counters (for `/metrics`).
#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub(crate) segments_shipped: AtomicU64,
    pub(crate) bytes_shipped: AtomicU64,
    pub(crate) errors: AtomicU64,
    /// Closed parts waiting to be delivered.
    pub(crate) pending: AtomicU64,
    pub(crate) segments_received: AtomicU64,
    pub(crate) last_error: Mutex<Option<String>>,
    /// The hour of the oldest closed part still waiting here; 0: none.
    pub(crate) oldest_pending_hour: AtomicU64,
    /// Bytes of shipped logs held here: set by each sweep, raised by each part received.
    pub(crate) held_bytes: AtomicU64,
    /// Bytes of parts received, ever: a sweep keeps what arrived while it ran.
    received_bytes: AtomicU64,
    /// The bytes held passed `retention_bytes` since the last sweep: a sweep is due.
    pub(crate) sweep_wanted: AtomicBool,
    pub(crate) poke: tokio::sync::Notify,
    /// Shipped segments the sweep removed, by reason.
    pub(crate) expired_segments: AtomicU64,
    pub(crate) expired_bytes: AtomicU64,
    pub(crate) budget_segments: AtomicU64,
    pub(crate) budget_bytes: AtomicU64,
    /// Wall clock of the last finished sweep; 0: none yet.
    pub(crate) last_sweep_s: AtomicU64,
    /// Parts acknowledged and dropped because their hour is past retention or ahead of the clock.
    pub(crate) dropped_old: AtomicU64,
    pub(crate) dropped_ahead: AtomicU64,
    /// When the clock warning for `dropped_ahead` was last logged.
    warned_ahead_s: AtomicU64,
}

/// One chunk's description; the chunk's bytes follow it in the RPC body.
#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    hour: u64,
    node: u16,
    part: u32,
    offset: u64,
    total: u64,
    /// BLAKE3 of the whole file, hex.
    hash: String,
}

fn encode(c: &Chunk, data: &[u8]) -> Vec<u8> {
    let head = serde_json::to_vec(c).unwrap_or_default();
    let mut out = Vec::with_capacity(4 + head.len() + data.len());
    out.extend_from_slice(&u32::try_from(head.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(data);
    out
}

fn decode(body: &[u8]) -> Result<(Chunk, &[u8]), String> {
    let len = body
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .ok_or("short chunk")?;
    let len = usize::try_from(len).map_err(|e| e.to_string())?;
    let head = body.get(4..4 + len).ok_or("short chunk header")?;
    let c: Chunk = serde_json::from_slice(head).map_err(|e| format!("bad chunk header: {e}"))?;
    Ok((c, &body[4 + len..]))
}

/// Stores one chunk from `peer` (its mTLS node ID). Answers `done` once the whole file is
/// verified and in place, `more` before that.
///
/// REQ: CLU-007 (ADR-299) — nothing here lists or deletes anything but this part's own files:
/// retention is the sweeper's work ([`run_sweeper`]), so an acknowledgement never waits for it.
/// `retention_bytes` only tells when the sweeper should be woken early.
pub(crate) fn receive(
    data_dir: &str,
    peer: &str,
    body: &[u8],
    retention_days: u32,
    retention_bytes: u64,
    stats: &Stats,
) -> Result<Vec<u8>, String> {
    if !valid_node_id(peer) {
        return Err("unexpected node ID".into());
    }
    let (c, data) = decode(body)?;
    if c.total > MAX_SEGMENT || c.offset + data.len() as u64 > c.total {
        return Err(format!(
            "segment too large or chunk out of range ({} bytes)",
            c.total
        ));
    }
    // REQ: CLU-007 (T10.7) — only hours this node keeps: a segment past retention, or more
    // than a day ahead of this node's clock, is acknowledged and dropped (the sweeper would
    // delete it, and an error would make the sender retry it forever). Both are counted; a
    // part ahead of the clock says so in the log, at most once an hour.
    let now = now_s();
    let now_hour = now / 3600;
    let ahead = c.hour > now_hour + 24;
    if ahead || now_hour.saturating_sub(c.hour) > u64::from(retention_days.max(1)) * 24 {
        if ahead {
            stats.dropped_ahead.fetch_add(1, Ordering::Relaxed);
            if hourly(&stats.warned_ahead_s, now) {
                warn!(
                    "shipped query log parts dated more than a day ahead of this node's clock are \
                     being dropped: check the clock of this node and of the senders"
                );
            }
        } else {
            stats.dropped_old.fetch_add(1, Ordering::Relaxed);
            debug!("shipped segment outside retention: dropped");
        }
        return Ok(b"done".to_vec());
    }
    let dir = shipped_root(data_dir).join(peer);
    let incoming = dir.join(".incoming");
    retry_removed(|| std::fs::create_dir_all(&incoming)).map_err(|e| e.to_string())?;
    let tmp = incoming.join(format!("{}-{}-{}.seg.part", c.hour, c.node, c.part));
    let io = |e: io::Error| e.to_string();
    let mut f = if c.offset == 0 {
        // REQ: CLU-007 (T10.7) — a sender has a few segments in flight at most: unfinished
        // ones aren't counted by retention, so they'd otherwise fill the disk.
        let open = std::fs::read_dir(&incoming)
            .map_or(0, |d| d.flatten().filter(|e| e.path() != tmp).count());
        if open >= MAX_IN_FLIGHT {
            return Err(format!(
                "{open} segments from this node are still unfinished; finish or wait for them"
            ));
        }
        create_tmp(&incoming, &tmp).map_err(io)?
    } else {
        let f = std::fs::OpenOptions::new()
            .append(true)
            .open(&tmp)
            .map_err(io)?;
        let have = f.metadata().map_err(io)?.len();
        if have != c.offset {
            return Err(format!("expected offset {have}, got {}", c.offset));
        }
        f
    };
    f.write_all(data).map_err(io)?;
    if c.offset + (data.len() as u64) < c.total {
        return Ok(b"more".to_vec());
    }
    f.sync_all().map_err(io)?;
    drop(f);
    // REQ: CLU-007 (ADR-299) — hashed from the file in pieces: memory per call is the chunk
    // and a small buffer, however large the part and however many senders finish at once.
    if hash_file(&tmp).map_err(io)? != c.hash {
        let _ = std::fs::remove_file(&tmp);
        return Err("checksum mismatch; resend".into());
    }
    if store(&dir, &tmp, &c).map_err(io)? {
        stats.segments_received.fetch_add(1, Ordering::Relaxed);
        stats.received_bytes.fetch_add(c.total, Ordering::Relaxed);
        let held = stats.held_bytes.fetch_add(c.total, Ordering::Relaxed) + c.total;
        if retention_bytes > 0 && held > retention_bytes {
            stats.sweep_wanted.store(true, Ordering::Relaxed);
            stats.poke.notify_one();
        }
    }
    Ok(b"done".to_vec())
}

/// True at most once an hour per `slot` (the wall-clock second of the last time).
fn hourly(slot: &AtomicU64, now_s: u64) -> bool {
    let last = slot.load(Ordering::Relaxed);
    now_s.saturating_sub(last) >= 3600
        && slot
            .compare_exchange(last, now_s, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// The BLAKE3 of a file, hex, read in pieces.
fn hash_file(path: &Path) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    h.update_reader(std::fs::File::open(path)?)?;
    Ok(h.finalize().to_hex().to_string())
}

/// Creates the half-received file (and its `.incoming` folder).
fn create_tmp(incoming: &Path, tmp: &Path) -> io::Result<std::fs::File> {
    create_tmp_with(incoming, tmp, &|| {})
}

/// [`create_tmp`], calling `between` after the folder exists and before the file is made: where a
/// sweep may remove the (empty) folder (a test removes it there, on purpose).
fn create_tmp_with(incoming: &Path, tmp: &Path, between: &dyn Fn()) -> io::Result<std::fs::File> {
    retry_removed(|| {
        std::fs::create_dir_all(incoming)?;
        between();
        std::fs::File::create(tmp)
    })
}

/// Moves a finished file into place (making its day folder first).
fn place(tmp: &Path, dest: &Path) -> io::Result<()> {
    place_with(tmp, dest, &|| {})
}

/// [`place`], calling `between` after the folders exist and before the move: where a sweep may
/// remove them (a test removes them there, on purpose).
fn place_with(tmp: &Path, dest: &Path, between: &dyn Fn()) -> io::Result<()> {
    retry_removed(|| {
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        between();
        match std::fs::rename(tmp, dest) {
            // The part itself is gone (not a folder): that is the real error, at once.
            Err(e) if e.kind() == io::ErrorKind::NotFound && !tmp.exists() => Ok(Err(e)),
            r => r.map(Ok),
        }
    })
    .and_then(|r| r)
}

/// REQ: CLU-007 (ADR-299) — runs a step that makes a folder and then uses it, again from the start
/// when it fails because a folder is gone (`NotFound`): the sweep removes empty folders, and one
/// it removes between the two moments is made again. That covers `create_dir_all` too, which
/// reports `NotFound` when a folder it just made is removed before the next level. A sweep
/// removes each folder once a pass and passes are at least a minute apart, so a second miss in a
/// row needs a second pass in the same microseconds; after `PLACE_TRIES` the error says so, and
/// nothing is lost: the part stays in `.incoming` unacknowledged and the sender sends it again.
fn retry_removed<T>(mut step: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 1;
    loop {
        match step() {
            Err(e) if e.kind() == io::ErrorKind::NotFound && tries < PLACE_TRIES => tries += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "a folder was removed {PLACE_TRIES} times in a row while a shipped part \
                         was filed (the sender sends it again): {e}"
                    ),
                ));
            }
            r => return r,
        }
    }
}

/// How often a step that makes a folder and then uses it is tried ([`retry_removed`]).
const PLACE_TRIES: u32 = 8;
/// Parts of one hour and node that a sender can have numbered again (a restart within the
/// hour, on a node that keeps its ID): the name's part number plus `k << 20`, for `k` up to this.
const REMAP_SLOTS: u32 = 64;
/// Part numbers below this get a second name when theirs is taken by a different file.
const REMAP_FROM: u32 = 1 << 20;

/// REQ: CLU-007 (ADR-299) — files the finished part under its name. A resend of a part this
/// node already holds (a lost acknowledgement) is the same bytes and adds nothing; a different
/// file under the same name (the sender restarted within the hour and numbered its parts again)
/// is kept next to it, under the part number plus `k << 20` (names alone give the order the
/// search follows, so it sorts after the first). After `REMAP_SLOTS` such files, the last
/// replaces the first, as before. Returns whether a new file was stored.
fn store(dir: &Path, tmp: &Path, c: &Chunk) -> io::Result<bool> {
    let slots = if c.part < REMAP_FROM { REMAP_SLOTS } else { 0 };
    for k in 0..=slots {
        let dest = segment_path(dir, c.hour, c.node, c.part + (k << 20));
        match std::fs::metadata(&dest) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                place(tmp, &dest)?;
                return Ok(true);
            }
            Err(e) => return Err(e),
            // The same size first: a file of another size can't be the same file, and
            // reading a few hundred megabytes for each slot would hold the sender up.
            Ok(m) if m.len() == c.total && hash_file(&dest)? == c.hash => {
                let _ = std::fs::remove_file(tmp);
                return Ok(false);
            }
            Ok(_) => {}
        }
    }
    warn!(
        "shipped query log: every numbering of a part is taken by a different file; replacing the first"
    );
    place(tmp, &segment_path(dir, c.hour, c.node, c.part))?;
    Ok(true)
}

/// Unfinished segments a sender may have at once (it sends one at a time).
const MAX_IN_FLIGHT: usize = 4;

/// How long a half-received segment may wait for the rest of it.
const PARTIAL_MAX_AGE: Duration = Duration::from_hours(24);

/// The sweeper's first pass, this long after start (the node has settled; not a boot-time load).
const FIRST_PASS: Duration = Duration::from_secs(120);
/// A pass at least this often.
const PASS_EVERY: Duration = Duration::from_secs(3600);
/// An early pass (the byte limit passed) at most this often.
const POKED_EVERY: Duration = Duration::from_secs(60);
/// How often the sweeper looks at the clock.
const SWEEP_TICK: Duration = Duration::from_secs(15);
/// A pass pauses 20 ms after every 2,000 file operations: a Pi's SD card keeps answering.
const PACE: Pace = Pace {
    every: 2000,
    pause: Duration::from_millis(20),
};

/// REQ: OBS-003, CLU-007 (ADR-299) — when a sweep is due: the first one `FIRST_PASS` after
/// start, then one every hour, and one at most every minute while the byte limit is passed.
/// `since_last` is the time since the previous pass ended.
pub(crate) fn sweep_due(since_start: Duration, since_last: Option<Duration>, poked: bool) -> bool {
    match since_last {
        None => since_start >= FIRST_PASS,
        Some(a) => a >= PASS_EVERY || (poked && a >= POKED_EVERY),
    }
}

/// REQ: OBS-003, CLU-007 (ADR-299) — the background sweep of shipped query logs, until `stop`.
/// It reads the configuration at every pass, so a changed `retention_days` or `retention_bytes`
/// applies at the next one. Each pass runs on a blocking thread and never overlaps itself.
pub(crate) async fn run_sweeper(
    src: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let started = Instant::now();
    let mut last_end: Option<Instant> = None;
    let mut clock = ClockWatch::new(now_s(), started);
    loop {
        tokio::select! {
            () = tokio::time::sleep(SWEEP_TICK) => {}
            () = src.ship.poke.notified() => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
        }
        let wanted = src.ship.sweep_wanted.load(Ordering::Relaxed);
        if !sweep_due(started.elapsed(), last_end.map(|t| t.elapsed()), wanted) {
            continue;
        }
        src.ship.sweep_wanted.store(false, Ordering::Relaxed);
        let (data_dir, days, bytes) = {
            let cfg = src.config.load();
            let q = &cfg.telemetry.qlog;
            (
                cfg.node.data_dir.to_string(),
                q.retention_days,
                q.retention_bytes.bytes(),
            )
        };
        let (wall, mono) = (now_s(), Instant::now());
        let first = last_end.is_none();
        let (ship, stopped, mut watch) = (Arc::clone(&src.ship), stop.clone(), clock);
        let pass = tokio::task::spawn_blocking(move || {
            clocked_pass(
                &data_dir,
                (days, bytes),
                (&mut watch, wall, mono),
                first,
                &ship,
                &|| *stopped.borrow(),
                &|p| std::fs::remove_file(p),
            );
            watch
        })
        .await;
        match pass {
            Ok(watch) => clock = watch,
            Err(e) => warn!("shipped query log sweep failed: {e}"),
        }
        last_end = Some(Instant::now());
    }
}

/// REQ: OBS-003 (ADR-299) — one pass of the sweeper with the clock check that feeds it: when the
/// wall clock stepped since the last pass (`clock`), the pass measures age from the newest part
/// held, and says so.
fn clocked_pass(
    data_dir: &str,
    keep: (u32, u64),
    (clock, wall_s, mono): (&mut ClockWatch, u64, Instant),
    first: bool,
    stats: &Stats,
    stop: &dyn Fn() -> bool,
    remove: &dyn Fn(&Path) -> io::Result<()>,
) -> retention::Report {
    let jump = clock.check(wall_s, mono);
    if let Some(seconds) = jump {
        warn!(
            seconds,
            "the system clock changed: this pass of the shipped query log sweep measures age \
             from the newest segment held"
        );
    }
    sweep_pass(
        data_dir,
        keep,
        (wall_s, jump.is_some(), first),
        stats,
        stop,
        remove,
    )
}

/// One pass: stale half-received files, then every sender's directory as one set. Logs what it
/// removed (always, on the `first` pass), and records the totals in `stats`.
pub(crate) fn sweep_pass(
    data_dir: &str,
    (days, max_bytes): (u32, u64),
    (wall_s, stepped, first): (u64, bool, bool),
    stats: &Stats,
    stop: &dyn Fn() -> bool,
    remove: &dyn Fn(&Path) -> io::Result<()>,
) -> retention::Report {
    let arrived_before = stats.received_bytes.load(Ordering::Relaxed);
    let partials = remove_partials(&shipped_root(data_dir), PARTIAL_MAX_AGE);
    if partials > 0 {
        info!(
            files = partials,
            "shipped query log: removed half-received segments older than a day"
        );
    }
    let dirs: Vec<PathBuf> = shipped_dirs(data_dir).into_iter().map(|(_, p)| p).collect();
    let plan = Plan {
        wall_hour: wall_s / 3600,
        stepped,
        days,
        max_bytes,
    };
    let scan = retention::scan(&dirs, &plan, PACE, stop);
    if scan.expire.files + scan.over_budget.files > 0 {
        // Said before the deletes start, so a pass that is cut short leaves a trace.
        info!(
            expiring = scan.expire.files,
            expiring_bytes = scan.expire.bytes,
            over_limit = scan.over_budget.files,
            over_limit_bytes = scan.over_budget.bytes,
            "shipped query logs: sweeping"
        );
    }
    if scan.unreadable > 0 {
        warn!(
            directories = scan.unreadable,
            "shipped query logs: directories that couldn't be read were left alone"
        );
    }
    let r = scan.execute(PACE, stop, remove);
    if r.interrupted {
        return r;
    }
    let add = |c: &AtomicU64, n: u64| c.fetch_add(n, Ordering::Relaxed);
    add(&stats.expired_segments, r.expired.files);
    add(&stats.expired_bytes, r.expired.bytes);
    add(&stats.budget_segments, r.over_budget.files);
    add(&stats.budget_bytes, r.over_budget.bytes);
    // What arrived while the pass ran may or may not be in its listing: counted once more, so the
    // total errs high until the next pass, which makes the sweep early, never late.
    let arrived = stats
        .received_bytes
        .load(Ordering::Relaxed)
        .saturating_sub(arrived_before);
    stats
        .held_bytes
        .store(r.kept.bytes.saturating_add(arrived), Ordering::Relaxed);
    stats.last_sweep_s.store(wall_s, Ordering::Relaxed);
    if first || r.expired.files + r.over_budget.files > 0 {
        info!(
            expired = r.expired.files,
            expired_bytes = r.expired.bytes,
            over_limit = r.over_budget.files,
            over_limit_bytes = r.over_budget.bytes,
            senders = r.senders,
            empty_directories = r.removed_dirs,
            kept = r.kept.files,
            kept_bytes = r.kept.bytes,
            oldest_kept_hour = r.oldest_kept_hour,
            days,
            "shipped query logs: swept"
        );
    }
    if r.failed > 0 {
        warn!(
            failed = r.failed,
            error = r.first_error.as_deref().unwrap_or(""),
            "shipped query logs: some segments couldn't be removed"
        );
    }
    if max_bytes == 0 && r.kept.files > 0 {
        warn!(
            "retention_bytes is 0: shipped query logs have no byte limit, only retention_days applies"
        );
    }
    r
}

/// Removes `<root>/<sender>/.incoming/*.part` files last written more than `max_age` ago.
fn remove_partials(root: &std::path::Path, max_age: Duration) -> usize {
    let Ok(senders) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for sender in senders.flatten() {
        let Ok(files) = std::fs::read_dir(sender.path().join(".incoming")) else {
            continue;
        };
        for f in files.flatten() {
            let path = f.path();
            let stale = f
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > max_age);
            if stale
                && path.extension().is_some_and(|e| e == "part")
                && std::fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The node this node ships to: `to` (a node ID or site) or the primary, if reachable.
fn target(cluster: &Cluster, to: Option<&str>) -> Option<String> {
    match to {
        None => cluster.reachable_primary(),
        Some(t) => {
            let reachable = cluster.reachable_peers();
            cluster
                .members()
                .into_iter()
                .find(|m| (m.node_id == t || m.site == t) && reachable.contains(&m.node_id))
                .map(|m| m.node_id)
        }
    }
}

/// What the query-log writer is doing, as far as the shipper may know (REQ: CLU-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writer {
    /// Nothing says: the newest part is taken to be the open one (what ship mode always did).
    Unknown,
    /// This part is open.
    Open(SegmentId),
    /// No part is open: every part on disk is finished.
    Idle,
}

/// REQ: CLU-007, OBS-003 (ADR-297, ADR-299) — the writer's state as `run` is given it: the part
/// the writer has open, none open, or (no writer to ask) unknown. Asked AFTER the directory is
/// listed (see [`closed`]).
pub(crate) fn writer_state(qlog: Option<&telltale_store::qlog::Stats>) -> Writer {
    match qlog {
        None => Writer::Unknown,
        Some(stats) => stats.open_part().map_or(Writer::Idle, Writer::Open),
    }
}

/// REQ: CLU-007 (ADR-299) — closed parts, oldest first. The directory is listed FIRST and
/// `writer` is asked AFTERWARDS: a part that is not in the list can't be shipped, and one in the
/// list that `writer` doesn't name as open was finished before it was asked. Asked first, a
/// part the writer opened between the two would be in the list, taken for finished, shipped
/// half-written and deleted.
fn closed(qlog: &Path, writer: &dyn Fn() -> Writer) -> Vec<(SegmentId, PathBuf)> {
    let mut segs = list_segments(qlog).unwrap_or_default();
    segs.sort_by_key(|(id, _)| *id);
    match writer() {
        Writer::Unknown => {
            segs.pop();
        }
        Writer::Open(open) => segs.retain(|(id, _)| *id != open),
        Writer::Idle => {}
    }
    segs
}

/// Why a part wasn't delivered.
enum Fail {
    /// Not now: the next round tries again (the target is away, a chunk was refused).
    Retry(String),
    /// Never, in this form: the next part may go.
    Refused(String),
}

/// Delivers one segment; `Ok` once the receiver has it all.
async fn ship_one(cluster: &Cluster, to: &str, id: SegmentId, path: &Path) -> Result<u64, Fail> {
    let p = path.to_owned();
    let bytes = tokio::task::spawn_blocking(move || read_part(&p))
        .await
        .map_err(|e| Fail::Retry(e.to_string()))??;
    let total = bytes.len() as u64;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let mut offset = 0usize;
    loop {
        let end = (offset + CHUNK).min(bytes.len());
        let c = Chunk {
            hour: id.hour,
            node: id.node,
            part: id.part,
            offset: offset as u64,
            total,
            hash: hash.clone(),
        };
        let reply = cluster
            .call(to, KIND, encode(&c, &bytes[offset..end]), CHUNK_DEADLINE)
            .await
            .map_err(Fail::Retry)?;
        if reply == b"done" {
            return Ok(total);
        }
        if end >= bytes.len() {
            return Err(Fail::Retry(
                "the receiver didn't confirm the whole file".into(),
            ));
        }
        offset = end;
    }
}

/// REQ: CLU-007 (ADR-299) — reads a part for sending. Its size is checked before it is read: a
/// file over `MAX_SEGMENT` is refused unread (the receiver would refuse it too). Blocking.
fn read_part(path: &Path) -> Result<Vec<u8>, Fail> {
    let len = std::fs::metadata(path)
        .map_err(|e| Fail::Retry(e.to_string()))?
        .len();
    if len > MAX_SEGMENT {
        return Err(Fail::Refused(format!(
            "{} is too large to ship ({len} bytes)",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| Fail::Retry(e.to_string()))
}

/// The first day the writer may still create a directory in: the day of an hour ago. Empty
/// directories before it are the shipper's to remove; none the writer is about to use is.
fn recent_day(now_s: u64) -> u64 {
    now_s.saturating_sub(3600) / 86_400
}

/// Deletes a delivered part, and its day directory when that day is over (a day directory is
/// never removed while the writer may create in it, and month and year directories are left to
/// the hourly [`retention::prune_empty`]). Blocking.
fn remove(path: &Path, id: SegmentId, now_s: u64) {
    if let Err(e) = std::fs::remove_file(path) {
        warn!("couldn't remove shipped segment {}: {e}", path.display());
        return;
    }
    if id.hour / 24 < recent_day(now_s)
        && let Some(day) = path.parent()
    {
        let _ = std::fs::remove_dir(day);
    }
}

/// A refused part is passed over for the next one; a part to retry holds the rest back.
fn skips_part(f: &Fail) -> bool {
    matches!(f, Fail::Refused(_))
}

/// REQ: CLU-007 (ADR-299) — one round of delivery, oldest part first. A delivered part is removed
/// from the sender; a part refused for good (`Fail::Refused`) is told once and passed over; a part
/// to retry (`Fail::Retry`) ends the round, so the order holds. `send` delivers one part.
async fn ship_parts<F>(
    parts: Vec<(SegmentId, PathBuf)>,
    stats: &Stats,
    refused: &mut HashSet<SegmentId>,
    send: impl Fn(SegmentId, PathBuf) -> F,
) where
    F: Future<Output = Result<u64, Fail>>,
{
    for (id, path) in parts {
        match send(id, path.clone()).await {
            Ok(n) => {
                let _ = tokio::task::spawn_blocking(move || remove(&path, id, now_s())).await;
                stats.segments_shipped.fetch_add(1, Ordering::Relaxed);
                stats.bytes_shipped.fetch_add(n, Ordering::Relaxed);
                stats.pending.fetch_sub(1, Ordering::Relaxed);
            }
            Err(f) => {
                let (Fail::Retry(why) | Fail::Refused(why)) = &f;
                // A refused part is told once; it stays for the buffer's limit.
                if !skips_part(&f) || refused.insert(id) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    if skips_part(&f) {
                        warn!("query log part not shipped, kept for the buffer limit: {why}");
                    } else {
                        debug!("query log shipping paused: {why}");
                    }
                    *stats
                        .last_error
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(why.clone());
                }
                if !skips_part(&f) {
                    break;
                }
            }
        }
    }
    if refused.len() > 256 {
        refused.clear();
    }
}

/// The shipper: until `stop`, delivers closed parts of `qlog` to the target. `writer` says which
/// part is open (asked after the directory is listed, see [`closed`]).
pub(crate) async fn run(
    cluster: Arc<Cluster>,
    qlog: PathBuf,
    to: Option<String>,
    stats: Arc<Stats>,
    writer: impl Fn() -> Writer + Send + Sync + 'static,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    info!(
        to = to.as_deref().unwrap_or("the primary"),
        "query log ship mode: delivering closed parts"
    );
    let writer = Arc::new(writer);
    let mut said_self = false;
    let mut refused: HashSet<SegmentId> = HashSet::new();
    let mut last_prune = Instant::now();
    loop {
        let (here, open_part) = (qlog.clone(), Arc::clone(&writer));
        let parts = tokio::task::spawn_blocking(move || closed(&here, &*open_part))
            .await
            .unwrap_or_default();
        stats.pending.store(parts.len() as u64, Ordering::Relaxed);
        stats.oldest_pending_hour.store(
            parts.first().map_or(0, |(id, _)| id.hour),
            Ordering::Relaxed,
        );
        let me = cluster.identity.meta.node_id.clone();
        match target(&cluster, to.as_deref()) {
            _ if parts.is_empty() => {}
            None if to.is_none() && cluster.is_primary() => {
                if !said_self {
                    info!(
                        "this node is the primary: its query log stays here (ship mode has no other target)"
                    );
                    said_self = true;
                }
            }
            None => debug!(
                "query log target unreachable; {} parts buffered",
                parts.len()
            ),
            Some(t) if t == me => {}
            Some(t) => {
                let (cluster, to) = (&*cluster, t.as_str());
                ship_parts(parts, &stats, &mut refused, move |id, path| async move {
                    ship_one(cluster, to, id, &path).await
                })
                .await;
            }
        }
        // REQ: CLU-007 (ADR-299) — once an hour, empty directories of days that are over.
        if last_prune.elapsed() >= PASS_EVERY {
            last_prune = Instant::now();
            let q = qlog.clone();
            let _ = tokio::task::spawn_blocking(move || {
                retention::prune_empty(&q, recent_day(now_s()))
            })
            .await;
        }
        tokio::select! {
            () = tokio::time::sleep(EVERY) => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLU-007 (review 05-11) — half-received segments older than a day are removed under
    // every sender; fresh ones and other files stay.
    #[test]
    fn clu_007_stale_partial_segments_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let incoming = tmp.path().join("0123456789abcdef").join(".incoming");
        std::fs::create_dir_all(&incoming).unwrap();
        let stale = incoming.join("1-0-0.seg.part");
        let fresh = incoming.join("2-0-0.seg.part");
        let other = incoming.join("notes.txt");
        let two_days_ago = std::time::SystemTime::now() - 2 * PARTIAL_MAX_AGE;
        for p in [&stale, &fresh, &other] {
            std::fs::write(p, b"x").unwrap();
        }
        for p in [&stale, &other] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(two_days_ago)
                .unwrap();
        }
        assert_eq!(remove_partials(tmp.path(), PARTIAL_MAX_AGE), 1);
        assert!(!stale.exists() && fresh.exists() && other.exists());
    }

    // REQ: CLU-007 — a segment arrives in chunks, is verified, and lands under the sender's
    // node ID; a bad checksum or a hostile node ID never lands.
    #[test]
    fn clu_007_receiver_assembles_verifies_and_files_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let file: Vec<u8> = (0..(CHUNK + 1000))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let hash = blake3::hash(&file).to_hex().to_string();
        let chunk = |offset: usize, end: usize, hash: &str| {
            encode(
                &Chunk {
                    hour: now_s() / 3600,
                    node: 0,
                    part: 3,
                    offset: offset as u64,
                    total: file.len() as u64,
                    hash: hash.into(),
                },
                &file[offset..end],
            )
        };
        let put = |b: &[u8]| receive(dd, "abc123", b, 30, u64::MAX, &stats);
        assert_eq!(put(&chunk(0, CHUNK, &hash)).unwrap(), b"more");
        assert!(put(&chunk(10, 20, &hash)).is_err(), "out-of-order chunk");
        assert_eq!(put(&chunk(CHUNK, file.len(), &hash)).unwrap(), b"done");
        let dirs = shipped_dirs(dd);
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].0, "abc123");
        let stored = std::fs::read(segment_path(&dirs[0].1, now_s() / 3600, 0, 3)).unwrap();
        assert_eq!(stored, file);
        // Wrong hash: refused, nothing filed.
        assert_eq!(put(&chunk(0, CHUNK, "00")).unwrap(), b"more");
        assert!(
            put(&chunk(CHUNK, file.len(), "00"))
                .unwrap_err()
                .contains("checksum")
        );
        assert!(receive(dd, "../etc", &chunk(0, 10, &hash), 30, u64::MAX, &stats).is_err());
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 1);
    }

    // REQ: CLU-007 (T10.7) — a sender can't fill the disk with unfinished segments (a few in
    // flight at most), and a segment for an hour this node doesn't keep is acknowledged and
    // dropped (an error would stall the sender on it).
    #[test]
    fn clu_007_shipping_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let start = |hour: u64, part: u32| {
            encode(
                &Chunk {
                    hour,
                    node: 0,
                    part,
                    offset: 0,
                    total: 100,
                    hash: "00".into(),
                },
                b"x",
            )
        };
        let hour = now_s() / 3600;
        let put = |b: &[u8]| receive(dd, "abc123", b, 7, u64::MAX, &stats);
        for part in 0..4 {
            assert_eq!(put(&start(hour, part)).unwrap(), b"more");
        }
        assert!(
            put(&start(hour, 4)).unwrap_err().contains("unfinished"),
            "a fifth in flight"
        );
        assert_eq!(
            put(&start(hour, 0)).unwrap(),
            b"more",
            "restarting one is fine"
        );
        assert_eq!(
            put(&start(hour - 8 * 24, 9)).unwrap(),
            b"done",
            "past retention"
        );
        assert_eq!(put(&start(hour + 48, 9)).unwrap(), b"done", "far ahead");
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(shipped_dirs(dd).len(), 1);
    }

    #[test]
    fn clu_007_only_closed_parts_ship() {
        let tmp = tempfile::tempdir().unwrap();
        for part in 0..3 {
            let p = segment_path(tmp.path(), 490_000, 0, part);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
        let c = closed(tmp.path(), &|| Writer::Unknown);
        assert_eq!(
            c.iter().map(|(id, _)| id.part).collect::<Vec<_>>(),
            [0, 1],
            "the newest is still being written"
        );
    }

    /// REQ: CLU-007 (T9.3) — minutes survive the trip and land per node; damaged bodies
    /// are refused.
    #[test]
    fn clu_007_rollup_minutes_ship() {
        let db = telltale_store::rollup::Rollups::in_memory().unwrap();
        let c = telltale_telemetry::agg::Counts {
            total: 7,
            ..Default::default()
        };
        let rows = vec![
            (600, telltale_store::rollup::encode(&c)),
            (660, telltale_store::rollup::encode(&c)),
        ];
        let body = encode_minutes(&rows);
        assert_eq!(receive_rollups(&db, "abc123", &body).unwrap(), b"ok");
        assert!(receive_rollups(&db, "abc123", &body[..body.len() - 1]).is_err());
        assert!(receive_rollups(&db, "../etc", &body).is_err());
        let got = db.shipped_range(0, 10_000, &[]).unwrap();
        assert_eq!(
            got.iter().map(|(s, c)| (*s, c.total)).collect::<Vec<_>>(),
            vec![(600, 7), (660, 7)]
        );
        assert!(
            db.shipped_range(0, 10_000, &["abc123".to_owned()])
                .unwrap()
                .is_empty(),
            "a live node isn't counted twice"
        );
    }

    /// REQ: OBS-041, CLU-007 — a node's sets of distinct clients never leave it with its minutes:
    /// the rows `run_rollups` sends are read from a database that holds sets and written by
    /// `encode`, which never writes one, and the receiver stores them and holds no set; nothing in
    /// this file reads or writes the table that holds them.
    #[test]
    fn obs_041_shipping_never_carries_a_set() {
        use telltale_store::rollup::{Level, Rollups, clients_of, encode};
        use telltale_telemetry::client_key::ClientKey;
        use telltale_telemetry::clients::{Sketch, encode_section};
        let db = Rollups::in_memory().unwrap();
        let start = 1_791_072_000u64;
        let c = telltale_telemetry::agg::Counts {
            total: 7,
            ..Default::default()
        };
        db.put_minutes(&[(start, c.clone()), (start + 60, c)])
            .unwrap();
        let key = ClientKey::derive(&[8u8; 32]);
        let mut s = Sketch::new();
        for i in 0..50u8 {
            s.insert_hash(key.hash(&[i; 16]));
        }
        assert!(
            db.put_client_set(start, &encode_section(key.kid(), 0, &s))
                .unwrap()
        );
        assert_eq!(db.client_sets(start, start + 300).unwrap().sets.len(), 1);
        // The bytes `run_rollups` makes of this database's minutes.
        let rows: Vec<(u64, Vec<u8>)> = db
            .range(Level::Minute, start, start + 300)
            .unwrap()
            .iter()
            .map(|(s, c)| (*s, encode(c)))
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|(_, b)| clients_of(b).is_none()));
        let there = Rollups::in_memory().unwrap();
        assert_eq!(
            receive_rollups(&there, "abc123", &encode_minutes(&rows)).unwrap(),
            b"ok"
        );
        assert!(
            there.client_sets(0, u64::MAX / 2).unwrap().sets.is_empty(),
            "the receiver holds no set"
        );
        // The shipping code doesn't touch the table of sets, or the functions that use it.
        let own_source = include_str!("ship.rs");
        let tests_at = own_source.find("mod tests").unwrap_or(own_source.len());
        for name in [
            "client_set",
            "client_sets",
            "put_client_set",
            "client_counts",
            "client_set_of",
        ] {
            assert!(
                !own_source[..tests_at].contains(name),
                "shipping must not use `{name}`: it sends minutes written by `encode`"
            );
        }
    }

    /// A whole part of `file` as one chunk from the sender, for `hour` and `part`.
    fn whole(hour: u64, part: u32, file: &[u8]) -> Vec<u8> {
        encode(
            &Chunk {
                hour,
                node: 0,
                part,
                offset: 0,
                total: file.len() as u64,
                hash: blake3::hash(file).to_hex().to_string(),
            },
            file,
        )
    }

    fn deliver(dd: &str, stats: &Stats, part: u32, file: &[u8]) -> Result<Vec<u8>, String> {
        receive(
            dd,
            "abc123",
            &whole(now_s() / 3600, part, file),
            30,
            u64::MAX,
            stats,
        )
    }

    fn sender_dir(dd: &str) -> PathBuf {
        shipped_root(dd).join("abc123")
    }

    fn marker(dd: &str) -> Option<String> {
        std::fs::read_to_string(sender_dir(dd).join(".site")).ok()
    }

    // REQ: CLU-007 (ADR-303) — the keeping node notes the site of a node beside its parts: not before a
    // part is stored (no directory is made for it), not again when it is the same, and rewritten when
    // the node's site changed; the write leaves no temporary file behind.
    #[test]
    fn clu_007_the_site_marker_is_written_beside_the_parts_and_only_when_it_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        note_site(dd, "abc123", "r");
        assert!(
            !sender_dir(dd).exists(),
            "no directory for a node with no part"
        );
        deliver(dd, &Stats::default(), 0, b"part").unwrap();
        assert_eq!(marker(dd), None, "storing a part notes no site by itself");
        note_site(dd, "abc123", "r");
        assert_eq!(marker(dd).as_deref(), Some("r"));
        note_site(dd, "abc123", "r");
        note_site(dd, "abc123", "k8s");
        assert_eq!(marker(dd).as_deref(), Some("k8s"));
        for bad in ["", &"x".repeat(SITE_MAX + 1)] {
            note_site(dd, "abc123", bad);
        }
        note_site(dd, "../x", "r");
        assert_eq!(marker(dd).as_deref(), Some("k8s"));
        let names: Vec<String> = std::fs::read_dir(sender_dir(dd))
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        assert!(
            names
                .iter()
                .all(|n| n == ".site" || n == ".incoming" || n.chars().all(|c| c.is_ascii_digit())),
            "{names:?}"
        );
        assert!(shipped_dirs(dd).iter().all(|(id, _)| id == "abc123"));
    }

    // REQ: CLU-007 (ADR-303) — the marker is read for at most as many bytes as a site name may have, and
    // an empty file, a file of several lines and a file that is not text name no site.
    #[test]
    fn clu_007_a_site_marker_is_read_to_a_bound_and_odd_files_name_no_site() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let put = |bytes: &[u8]| std::fs::write(dir.join(".site"), bytes).unwrap();
        assert_eq!(marked_site(dir), None, "no file");
        put(b"k8s\n");
        assert_eq!(marked_site(dir).as_deref(), Some("k8s"));
        for odd in [
            &b""[..],
            b"  \n",
            b"a\nb",
            b"\xff\xfe",
            &[b'x'; SITE_MAX + 1],
        ] {
            put(odd);
            assert_eq!(marked_site(dir), None, "{odd:?}");
        }
        put(&[b'x'; SITE_MAX]);
        assert_eq!(marked_site(dir).map(|s| s.len()), Some(SITE_MAX));
        std::fs::remove_file(dir.join(".site")).unwrap();
        std::fs::create_dir(dir.join(".site")).unwrap();
        assert_eq!(marked_site(dir), None, "not a file");
    }

    // REQ: CLU-007 (ADR-303) — `receive` takes no site: nothing a chunk says puts a marker in a node's
    // directory; it is noted by the caller from its own registry, once the part is stored.
    #[test]
    fn clu_007_a_marker_is_not_taken_from_the_chunk() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        deliver(dd, &Stats::default(), 0, b"site: other").unwrap();
        deliver(dd, &Stats::default(), 1, b".site").unwrap();
        assert_eq!(marker(dd), None);
    }

    // REQ: CLU-007 (ADR-299) — acknowledging a part does no retention work: an expired file
    // stays until the sweeper runs; the bytes held are counted, and the sweeper is asked to run
    // early only when they pass the limit (never for a limit of 0).
    #[test]
    fn clu_007_receive_leaves_retention_to_the_sweeper() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let hour = now_s() / 3600;
        let old = segment_path(&sender_dir(dd), hour - 40 * 24, 0, 0);
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"old").unwrap();
        let stats = Stats::default();
        let put = |part: u32, budget: u64| {
            let b = whole(hour, part, &[7u8; 100]);
            receive(dd, "abc123", &b, 30, budget, &stats).unwrap()
        };
        assert_eq!(put(0, u64::MAX), b"done");
        assert!(old.exists(), "no retention while acknowledging");
        assert_eq!(stats.held_bytes.load(Ordering::Relaxed), 100);
        assert!(!stats.sweep_wanted.load(Ordering::Relaxed));
        put(1, 0);
        assert!(!stats.sweep_wanted.load(Ordering::Relaxed), "0 is no limit");
        put(2, 250);
        assert!(
            stats.sweep_wanted.load(Ordering::Relaxed),
            "300 bytes held, limit 250"
        );
    }

    // REQ: CLU-007 (ADR-299) — the receiver hashes a finished part from the file in pieces:
    // nothing reads the whole file into memory.
    #[test]
    fn clu_007_receiver_hash_streams() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let file: Vec<u8> = (0..(3u32 << 20) + 17)
            .map(|i| u8::try_from(i % 253).unwrap())
            .collect();
        let f = tmp.path().join("big");
        std::fs::write(&f, &file).unwrap();
        assert_eq!(
            hash_file(&f).unwrap(),
            blake3::hash(&file).to_hex().as_str()
        );
        let stats = Stats::default();
        let hour = now_s() / 3600;
        let hash = blake3::hash(&file).to_hex().to_string();
        let mut offset = 0;
        let mut last = Vec::new();
        while offset < file.len() {
            let end = (offset + CHUNK).min(file.len());
            let c = Chunk {
                hour,
                node: 0,
                part: 1,
                offset: offset as u64,
                total: file.len() as u64,
                hash: hash.clone(),
            };
            last = receive(
                dd,
                "abc123",
                &encode(&c, &file[offset..end]),
                30,
                u64::MAX,
                &stats,
            )
            .unwrap();
            offset = end;
        }
        assert_eq!(last, b"done");
        assert_eq!(
            std::fs::read(segment_path(&sender_dir(dd), hour, 0, 1)).unwrap(),
            file
        );
        let src = include_str!("ship.rs");
        let code = &src[..src.find("mod tests").unwrap_or(src.len())];
        assert!(
            !code.contains("read_to_end"),
            "the receiver reads a part whole"
        );
    }

    // REQ: CLU-007 (ADR-299) — a part sent again (the acknowledgement was lost) is the same
    // bytes: acknowledged, and counted once.
    #[test]
    fn clu_007_resend_of_a_delivered_part_is_acknowledged_once() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        assert_eq!(deliver(dd, &stats, 0, &[1u8; 500]).unwrap(), b"done");
        assert_eq!(deliver(dd, &stats, 0, &[1u8; 500]).unwrap(), b"done");
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 1);
        assert_eq!(stats.held_bytes.load(Ordering::Relaxed), 500);
        assert_eq!(list_segments(&sender_dir(dd)).unwrap().len(), 1);
        let left = std::fs::read_dir(sender_dir(dd).join(".incoming"))
            .unwrap()
            .count();
        assert_eq!(left, 0, "the second copy is not kept");
    }

    // REQ: CLU-007 (ADR-299) — a different file under a name that is taken (the sender restarted
    // within the hour and numbered its parts again) is kept next to the first, at the part number
    // plus k << 20; its own resend adds nothing; after 64 of them the last replaces the first.
    #[test]
    fn clu_007_a_different_part_with_the_same_name_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let hour = now_s() / 3600;
        let at = |part: u32| std::fs::read(segment_path(&sender_dir(dd), hour, 0, part));
        // A different size: told apart without reading the first.
        deliver(dd, &stats, 0, &[1u8; 1000]).unwrap();
        deliver(dd, &stats, 0, &[1u8; 999]).unwrap();
        assert_eq!(at(0).unwrap(), [1u8; 1000]);
        assert_eq!(at(1 << 20).unwrap(), [1u8; 999]);
        // The same size, different bytes.
        for i in 2..=64u32 {
            let fill = u8::try_from(i).unwrap();
            deliver(dd, &stats, 0, &[fill; 1000]).unwrap();
            assert_eq!(at(i << 20).unwrap(), [fill; 1000]);
        }
        assert_eq!(list_segments(&sender_dir(dd)).unwrap().len(), 65);
        let n = stats.segments_received.load(Ordering::Relaxed);
        deliver(dd, &stats, 0, &[9u8; 1000]).unwrap();
        assert_eq!(
            stats.segments_received.load(Ordering::Relaxed),
            n,
            "a resend"
        );
        // Every numbering taken: the first is replaced, as it was before.
        deliver(dd, &stats, 0, &[200u8; 1000]).unwrap();
        assert_eq!(at(0).unwrap(), [200u8; 1000]);
        assert_eq!(list_segments(&sender_dir(dd)).unwrap().len(), 65);
        // A part number from the second range up is never renumbered.
        let high = (1 << 20) + 5;
        deliver(dd, &stats, high, &[1u8; 10]).unwrap();
        deliver(dd, &stats, high, &[2u8; 10]).unwrap();
        assert_eq!(at(high).unwrap(), [2u8; 10]);
        // The search follows the file names: a renumbered part sorts after the first.
        let mut ids: Vec<_> = list_segments(&sender_dir(dd)).unwrap();
        ids.sort();
        assert_eq!(ids[0].0.part, 0);
        assert_eq!(ids[1].0.part, 1 << 20);
    }

    // REQ: CLU-007 (ADR-299) — a part is filed when the sweep removes the whole empty date tree
    // (day, month and year) between making it and the move, however many times short of the
    // bound: the hook does what the sweep does, at that moment, `removals` times.
    #[test]
    fn clu_007_place_survives_a_pruned_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sender");
        let dest = root.join("2026/12/18/00-0-0.seg");
        let from = tmp.path().join("in.part");
        for removals in 0..PLACE_TRIES {
            std::fs::write(&from, b"x").unwrap();
            let calls = std::cell::Cell::new(0);
            place_with(&from, &dest, &|| {
                calls.set(calls.get() + 1);
                if calls.get() <= removals {
                    assert_eq!(retention::prune_empty(&root, u64::MAX), 3);
                }
            })
            .unwrap();
            assert_eq!(calls.get(), removals + 1);
            assert!(dest.exists() && !from.exists(), "{removals} removals");
            std::fs::remove_file(&dest).unwrap();
        }
    }

    // REQ: CLU-007 (ADR-299) — a part over `MAX_SEGMENT` is refused by its size, before it is
    // read; the shipper then goes on to the next part, while a part to retry holds the rest back.
    #[test]
    fn clu_007_oversized_part_is_refused_unread() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.seg");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_SEGMENT + 1)
            .unwrap();
        let Err(f) = read_part(&big) else {
            panic!("an oversized part was read")
        };
        assert!(matches!(f, Fail::Refused(_)) && skips_part(&f));
        let small = tmp.path().join("small.seg");
        std::fs::write(&small, b"rows").unwrap();
        assert_eq!(read_part(&small).ok().unwrap(), b"rows");
        let Err(f) = read_part(&tmp.path().join("gone.seg")) else {
            panic!("a missing part was read")
        };
        assert!(matches!(f, Fail::Retry(_)) && !skips_part(&f));
    }

    fn parts_in(dir: &Path, parts: &[(u64, u32)]) {
        for (hour, part) in parts {
            let p = segment_path(dir, *hour, 0, *part);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
    }

    fn ids(v: &[(SegmentId, PathBuf)]) -> Vec<(u64, u32)> {
        v.iter().map(|(id, _)| (id.hour, id.part)).collect()
    }

    // REQ: CLU-007, OBS-003 (ADR-297, ADR-299) — the closure `server.rs` gives `run` is
    // `writer_state` over the node's query-log source: no source is `Unknown`, a source with no
    // part open is `Idle`, and a source with a part open is `Open(that part)`, which `closed`
    // then leaves out of the round (an idle node's last part is shipped, an open one is not).
    #[test]
    fn clu_007_the_shipper_reads_the_writers_state() {
        use telltale_store::qlog::{Builder, Settings};
        use telltale_telemetry::event::QueryEvent;
        use telltale_telemetry::{Proto, Status};

        assert_eq!(writer_state(None), Writer::Unknown, "no source");

        let tmp = tempfile::tempdir().unwrap();
        let mut b = Builder::spawn(Settings {
            dir: tmp.path().to_owned(),
            node: 0,
            privacy: 0,
            flush_interval: Duration::from_secs(1),
            fsync: false,
            retention_days: 30,
            retention_bytes: u64::MAX,
            rotate_after: Some(Duration::from_secs(3600)),
        })
        .unwrap();
        let stats = b.stats();
        assert_eq!(writer_state(Some(&stats)), Writer::Idle, "nothing written");

        let now_us = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap();
        let ev = QueryEvent {
            ts_us: now_us,
            client_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 9],
            client_ref: 0,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status: Status::Forwarded,
            proto: Proto::Udp,
            flags: 0x8180,
            rule: None,
            upstream: 1,
            attempts: 1,
            t_total_us: 900,
            t_dnssec_us: 0,
            t_upstream_us: 800,
            resp_size: 60,
            answers: 1,
        };
        let wire = telltale_proto::NameBuf::from_presentation("a.example").unwrap();
        b.push(&ev, wire.as_wire());
        b.tick(Instant::now() + Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !matches!(writer_state(Some(&stats)), Writer::Open(_)) {
            assert!(Instant::now() < deadline, "the writer never opened a part");
            std::thread::sleep(Duration::from_millis(10));
        }
        let Writer::Open(open) = writer_state(Some(&stats)) else {
            unreachable!("the loop ends on Open")
        };
        assert_eq!(
            ids(&closed(tmp.path(), &|| writer_state(Some(&stats)))),
            Vec::<(u64, u32)>::new(),
            "the one part on disk is the open one: nothing to ship"
        );
        assert_eq!(list_segments(tmp.path()).unwrap()[0].0, open);

        // Dropping the writer finishes its part: it is closed and goes out.
        drop(b);
        assert_eq!(writer_state(Some(&stats)), Writer::Idle);
        assert_eq!(
            ids(&closed(tmp.path(), &|| writer_state(Some(&stats)))),
            [(open.hour, open.part)]
        );
    }

    // REQ: CLU-007 (ADR-299) — which parts are closed follows what the writer says; a part left
    // by an earlier run is closed whatever the writer has open now.
    #[test]
    fn clu_007_closed_parts_follow_the_writers_open_part() {
        let tmp = tempfile::tempdir().unwrap();
        // An earlier run's part (hour 490_000), then this run's two.
        parts_in(tmp.path(), &[(490_000, 0), (490_005, 0), (490_005, 1)]);
        let id = |hour, part| SegmentId {
            hour,
            node: 0,
            part,
        };
        assert_eq!(
            ids(&closed(tmp.path(), &|| Writer::Unknown)),
            [(490_000, 0), (490_005, 0)],
            "unknown: the newest is taken to be open"
        );
        assert_eq!(
            ids(&closed(tmp.path(), &|| Writer::Open(id(490_005, 1)))),
            [(490_000, 0), (490_005, 0)]
        );
        assert_eq!(
            ids(&closed(tmp.path(), &|| Writer::Open(id(490_005, 0)))),
            [(490_000, 0), (490_005, 1)],
            "only the part named is held back"
        );
        assert_eq!(
            ids(&closed(tmp.path(), &|| Writer::Idle)),
            [(490_000, 0), (490_005, 0), (490_005, 1)]
        );
        assert_eq!(closed(&tmp.path().join("none"), &|| Writer::Idle).len(), 0);
    }

    // REQ: CLU-007 (ADR-299) — the directory is listed BEFORE the writer is asked. A writer that
    // opens a part at the moment it is asked, and says it is idle (the order that would ship an
    // open part half-written and delete it), must not make that part appear: it isn't in the list.
    // Asked first, the listing would contain it.
    #[test]
    fn clu_007_closed_lists_first_and_asks_the_writer_second() {
        let tmp = tempfile::tempdir().unwrap();
        parts_in(tmp.path(), &[(490_005, 0), (490_005, 1)]);
        let dir = tmp.path().to_owned();
        let opens_one = move || {
            parts_in(&dir, &[(490_005, 2)]);
            Writer::Idle
        };
        assert_eq!(
            ids(&closed(tmp.path(), &opens_one)),
            [(490_005, 0), (490_005, 1)],
            "a part created after the listing is not shipped"
        );
        assert_eq!(list_segments(tmp.path()).unwrap().len(), 3, "it exists now");
    }

    // REQ: CLU-007 (ADR-299) — a delivered part's day directory is removed only once that day is
    // over for the writer (the day of an hour ago); a part shipped late for today's early hours
    // leaves today's directory, and month and year directories are never removed by a delivery.
    #[test]
    fn clu_007_remove_keeps_recent_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let day = 20_000u64;
        let at = |hour: u64, part: u32| {
            let id = SegmentId {
                hour,
                node: 0,
                part,
            };
            let p = segment_path(tmp.path(), hour, 0, part);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
            (id, p)
        };
        // 10:00 today, a part of 03:00 shipped late (the target was away): today's directory stays.
        let now = day * 86_400 + 10 * 3600;
        let (id, p) = at(day * 24 + 3, 0);
        remove(&p, id, now);
        assert!(!p.exists() && p.parent().unwrap().exists());
        // Yesterday's: gone with its file; the month and year remain.
        let (id, p) = at((day - 1) * 24 + 23, 0);
        remove(&p, id, now);
        assert!(!p.parent().unwrap().exists());
        assert!(p.parent().unwrap().parent().unwrap().exists());
        // 00:30: the writer may still be finishing the last hour of yesterday.
        let now = day * 86_400 + 1800;
        let (id, p) = at((day - 1) * 24 + 23, 1);
        remove(&p, id, now);
        assert!(p.parent().unwrap().exists());
        // The hourly prune takes empty days that are over, and nothing else.
        let (_, keep) = at(day * 24, 0);
        let old = segment_path(tmp.path(), (day - 3) * 24, 0, 0)
            .parent()
            .unwrap()
            .to_owned();
        std::fs::create_dir_all(&old).unwrap();
        retention::prune_empty(tmp.path(), recent_day(now));
        assert!(!old.exists(), "an empty day that is over goes");
        assert!(
            p.parent().unwrap().exists(),
            "yesterday is not over at 00:30"
        );
        assert!(keep.exists());
    }

    // REQ: OBS-003, CLU-007 (ADR-299) — when a sweep is due: 120 s after start, then hourly, and
    // early (once a minute at most) while the byte limit is passed.
    #[test]
    fn clu_007_sweeper_schedule() {
        let s = Duration::from_secs;
        assert!(!sweep_due(s(119), None, false));
        assert!(sweep_due(s(120), None, false));
        assert!(!sweep_due(s(500), Some(s(59)), true));
        assert!(sweep_due(s(500), Some(s(60)), true));
        assert!(!sweep_due(s(500), Some(s(1800)), false));
        assert!(sweep_due(s(5000), Some(s(3600)), false));
        assert!(!sweep_due(s(5000), Some(s(3599)), false));
        // A first pass waits for its time even when poked.
        assert!(!sweep_due(s(10), None, true));
        let slot = AtomicU64::new(0);
        assert!(hourly(&slot, 10_000));
        assert!(!hourly(&slot, 10_000 + 3599));
        assert!(hourly(&slot, 10_000 + 3600));
    }

    // REQ: OBS-003, CLU-007 (ADR-299) — a pass records what it removed and what is held, keeps the
    // bytes of a part that arrived while it ran, and removes nothing but what age or the limit
    // plans; with `retention_bytes` at 0 only age counts.
    #[test]
    fn clu_007_sweeper_pass_records_what_it_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let wall = now_s();
        let hour = wall / 3600;
        let a = shipped_root(dd).join("aa");
        let b = shipped_root(dd).join("bb");
        parts_in(&a, &[(hour - 1, 0), (hour - 2, 0)]);
        parts_in(&b, &[(hour - 40 * 24, 0), (hour - 3, 0)]);
        let arriving = std::cell::Cell::new(true);
        let r = sweep_pass(dd, (30, 0), (wall, false, true), &stats, &|| false, &|p| {
            // A part is delivered while the pass deletes.
            if arriving.replace(false) {
                deliver(dd, &stats, 5, &[3u8; 100]).unwrap();
            }
            std::fs::remove_file(p)
        });
        assert_eq!(
            (r.expired.files, r.over_budget.files, r.kept.files),
            (1, 0, 3)
        );
        assert_eq!(stats.expired_segments.load(Ordering::Relaxed), 1);
        assert_eq!(stats.expired_bytes.load(Ordering::Relaxed), 1);
        assert_eq!(stats.last_sweep_s.load(Ordering::Relaxed), wall);
        assert_eq!(
            stats.held_bytes.load(Ordering::Relaxed),
            3 + 100,
            "what was kept, and what arrived during the pass"
        );
        assert_eq!(
            list_segments(&sender_dir(dd)).unwrap().len(),
            1,
            "it is filed"
        );
        // Over the limit: the oldest go, counted by reason.
        // 103 bytes against a limit of 50: the three small parts are the oldest, and the big one
        // is the newest, so all four go (down to 90% of 50 takes it).
        let r = sweep_pass(
            dd,
            (30, 50),
            (wall, false, false),
            &stats,
            &|| false,
            &|p| std::fs::remove_file(p),
        );
        assert_eq!(r.over_budget.files, 4);
        assert_eq!(stats.budget_segments.load(Ordering::Relaxed), 4);
        assert_eq!(stats.budget_bytes.load(Ordering::Relaxed), 103);
        assert_eq!(stats.held_bytes.load(Ordering::Relaxed), 0);
    }

    // REQ: CLU-007 (ADR-299) — a part sent again after the sweeper removed it is stored again.
    #[test]
    fn clu_007_resend_after_the_sweep_removed_the_part_is_stored() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        deliver(dd, &stats, 0, &[4u8; 300]).unwrap();
        sweep_pass(
            dd,
            (30, 1),
            (now_s(), false, true),
            &stats,
            &|| false,
            &|p| std::fs::remove_file(p),
        );
        assert_eq!(list_segments(&sender_dir(dd)).unwrap_or_default().len(), 0);
        deliver(dd, &stats, 0, &[4u8; 300]).unwrap();
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 2);
        assert_eq!(list_segments(&sender_dir(dd)).unwrap().len(), 1);
    }

    // REQ: CLU-007 (ADR-299) — a sweep before every delivery (it removes the empty sender,
    // `.incoming` and date folders each time) loses nothing: all the parts are filed. The moments
    // inside a delivery are covered by the hook tests of `place` and `create_tmp`.
    #[test]
    fn clu_007_parts_delivered_between_sweeps_are_all_filed() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let sweep = || {
            sweep_pass(
                dd,
                (30, 0),
                (now_s(), false, false),
                &stats,
                &|| false,
                &|p| std::fs::remove_file(p),
            )
        };
        for part in 0..60 {
            sweep();
            assert_eq!(
                deliver(dd, &stats, part, &[u8::try_from(part).unwrap(); 10]).unwrap(),
                b"done"
            );
        }
        sweep();
        assert_eq!(list_segments(&sender_dir(dd)).unwrap().len(), 60);
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 60);
    }

    // REQ: CLU-007 (ADR-299) — parts outside the hours this node keeps are acknowledged and
    // counted; one dated ahead of the clock says so in the log at most once an hour.
    #[test]
    fn clu_007_dropped_parts_are_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let hour = now_s() / 3600;
        let put = |h: u64| receive(dd, "abc123", &whole(h, 0, b"x"), 7, u64::MAX, &stats).unwrap();
        assert_eq!(put(hour - 8 * 24), b"done");
        assert_eq!(put(hour + 48), b"done");
        assert_eq!(put(hour + 49), b"done");
        assert_eq!(stats.dropped_old.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dropped_ahead.load(Ordering::Relaxed), 2);
        assert_ne!(stats.warned_ahead_s.load(Ordering::Relaxed), 0);
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(stats.held_bytes.load(Ordering::Relaxed), 0);
    }

    // REQ: OBS-003, CLU-007 (ADR-299) — the families the sweep and the receiver add, with their
    // reasons, and the age of the oldest part waiting on the sender; no node IDs in any label.
    #[test]
    fn obs_003_received_metrics_render() {
        let stats = Stats::default();
        stats.held_bytes.store(1234, Ordering::Relaxed);
        stats.expired_segments.store(3, Ordering::Relaxed);
        stats.expired_bytes.store(300, Ordering::Relaxed);
        stats.budget_segments.store(2, Ordering::Relaxed);
        stats.budget_bytes.store(200, Ordering::Relaxed);
        stats.dropped_ahead.store(4, Ordering::Relaxed);
        stats.last_sweep_s.store(1_800_000_000, Ordering::Relaxed);
        stats
            .oldest_pending_hour
            .store(now_s() / 3600 - 2, Ordering::Relaxed);
        let mut w = telltale_telemetry::prom::PromWriter::new();
        crate::http::render_ship(&mut w, &stats);
        let text = w.finish();
        for line in [
            "telltale_qlog_received_bytes 1234",
            "telltale_qlog_received_removed_segments_total{reason=\"expired\"} 3",
            "telltale_qlog_received_removed_segments_total{reason=\"budget\"} 2",
            "telltale_qlog_received_removed_bytes_total{reason=\"expired\"} 300",
            "telltale_qlog_received_removed_bytes_total{reason=\"budget\"} 200",
            "telltale_qlog_received_dropped_total{reason=\"ahead\"} 4",
            "telltale_qlog_received_dropped_total{reason=\"old\"} 0",
            "telltale_qlog_received_last_sweep_timestamp_seconds 1800000000",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing `{line}` in\n{text}"
            );
        }
        let age = text
            .lines()
            .find_map(|l| l.strip_prefix("telltale_qlog_ship_oldest_pending_age_seconds "))
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((7200..7200 + 3700).contains(&age), "{age}");
        let none = Stats::default();
        let mut w = telltale_telemetry::prom::PromWriter::new();
        crate::http::render_ship(&mut w, &none);
        assert!(
            w.finish()
                .lines()
                .any(|l| l == "telltale_qlog_ship_oldest_pending_age_seconds 0")
        );
    }

    // REQ: CLU-007 (ADR-299) — the move into place is made again when the day folder was removed
    // between making it and the move: up to `PLACE_TRIES - 1` removals in a row are survived. One
    // more is an error that says why; the part is still in `.incoming`, not acknowledged, and the
    // sender's next send files it.
    #[test]
    fn clu_007_place_retries_a_removed_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("in.part");
        let dest = tmp.path().join("s/2026/12/18/00-0-0.seg");
        let day = dest.parent().unwrap().to_owned();
        for removals in 0..=PLACE_TRIES {
            std::fs::write(&from, b"x").unwrap();
            let calls = std::cell::Cell::new(0);
            let r = place_with(&from, &dest, &|| {
                calls.set(calls.get() + 1);
                if calls.get() <= removals {
                    std::fs::remove_dir(&day).unwrap();
                }
            });
            if removals < PLACE_TRIES {
                r.unwrap();
                assert!(dest.exists() && !from.exists(), "{removals} removals");
                std::fs::remove_file(&dest).unwrap();
            } else {
                let e = r.unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::NotFound);
                assert!(e.to_string().contains("sender sends it again"), "{e}");
                assert_eq!(calls.get(), PLACE_TRIES, "tried the bound, no more");
                assert!(from.exists() && !dest.exists(), "nothing is lost or filed");
                // The sender's next send of the part files it.
                place(&from, &dest).unwrap();
                assert!(dest.exists());
            }
        }
    }

    // REQ: CLU-007 (ADR-299) — the bound the tests above cross is the one that was decided on
    // (lowering it to the old three would otherwise pass them: they follow the constant).
    const _: () = assert!(PLACE_TRIES >= 8);

    // REQ: CLU-007 (ADR-299) — a part that is itself missing (not a folder) is the real error at
    // once: one try, and the text does not blame a removed folder.
    #[test]
    fn clu_007_place_of_a_missing_part_fails_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("gone.part");
        let dest = tmp.path().join("s/2026/12/18/00-0-0.seg");
        let calls = std::cell::Cell::new(0);
        let e = place_with(&from, &dest, &|| calls.set(calls.get() + 1)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert_eq!(calls.get(), 1, "not retried");
        assert!(!e.to_string().contains("removed"), "{e}");
        assert!(!dest.exists());
    }

    // REQ: CLU-007 (ADR-299) — the same for the half-received file and its `.incoming` folder.
    #[test]
    fn clu_007_create_tmp_retries_a_removed_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let incoming = tmp.path().join("s/.incoming");
        let part = incoming.join("1-0-0.seg.part");
        for removals in 0..=PLACE_TRIES {
            let calls = std::cell::Cell::new(0);
            let r = create_tmp_with(&incoming, &part, &|| {
                calls.set(calls.get() + 1);
                if calls.get() <= removals {
                    std::fs::remove_dir(&incoming).unwrap();
                }
            });
            if removals < PLACE_TRIES {
                drop(r.unwrap());
                std::fs::remove_file(&part).unwrap();
            } else {
                let e = r.unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::NotFound);
                assert!(e.to_string().contains("sender sends it again"), "{e}");
                assert_eq!(calls.get(), PLACE_TRIES);
                assert!(!part.exists(), "nothing was written");
            }
        }
    }

    // REQ: CLU-007 (ADR-299) — a step that fails with `NotFound` from anywhere inside it (the
    // folder it made was removed before the next level of `create_dir_all`, say) is run again; any
    // other error is returned at once; the last `NotFound` is returned with the reason.
    #[test]
    fn clu_007_retry_removed_runs_the_whole_step_again() {
        let calls = std::cell::Cell::new(0u32);
        let missing = || io::Error::from(io::ErrorKind::NotFound);
        let r = retry_removed(|| {
            calls.set(calls.get() + 1);
            if calls.get() < PLACE_TRIES {
                Err(missing())
            } else {
                Ok(calls.get())
            }
        });
        assert_eq!(r.unwrap(), PLACE_TRIES);
        calls.set(0);
        let r: io::Result<()> = retry_removed(|| {
            calls.set(calls.get() + 1);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.get(), 1, "not retried");
        calls.set(0);
        let r: io::Result<()> = retry_removed(|| {
            calls.set(calls.get() + 1);
            Err(missing())
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(calls.get(), PLACE_TRIES);
    }

    // REQ: CLU-007 (ADR-299) — a retired sender whose only other file is a stale half-received
    // one goes in the same pass (the stale file is removed first); a fresh one keeps its sender.
    #[test]
    fn clu_007_a_retired_sender_with_a_stale_partial_goes_in_one_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let wall = now_s();
        let hour = wall / 3600;
        let (retired, fresh) = (shipped_root(dd).join("bb"), shipped_root(dd).join("cc"));
        parts_in(&retired, &[(hour - 40 * 24, 0)]);
        parts_in(&fresh, &[(hour - 40 * 24, 0)]);
        let partial = |sender: &Path| {
            let dir = sender.join(".incoming");
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("1-0-0.seg.part");
            std::fs::write(&f, b"half").unwrap();
            f
        };
        let (stale, young) = (partial(&retired), partial(&fresh));
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - 2 * PARTIAL_MAX_AGE)
            .unwrap();
        let r = sweep_pass(
            dd,
            (30, u64::MAX),
            (wall, false, false),
            &Stats::default(),
            &|| false,
            &|p| std::fs::remove_file(p),
        );
        assert_eq!(r.expired.files, 2);
        assert!(!retired.exists(), "the stale partial went first");
        assert!(young.exists(), "a partial that is still arriving stays");
    }

    // REQ: OBS-003 (ADR-299) — the sweeper's clock check feeds its pass: a pass after a step of
    // the wall clock measures age from the newest part held, and the next steady pass from the
    // wall clock. (Without the check passed on, the first pass would expire everything.)
    #[test]
    fn obs_003_a_stepped_clock_pass_measures_from_the_newest_part() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let (wall0, t0) = (2_000_000_000u64, Instant::now());
        let h0 = wall0 / 3600;
        let dir = shipped_root(dd).join("aa");
        parts_in(&dir, &[(h0 - 1, 0), (h0 - 20 * 24, 0), (h0 - 40 * 24, 0)]);
        let stats = Stats::default();
        let mut clock = ClockWatch::new(wall0, t0);
        let mut pass = |wall: u64, mono: Instant| {
            clocked_pass(
                dd,
                (30, u64::MAX),
                (&mut clock, wall, mono),
                false,
                &stats,
                &|| false,
                &|p| std::fs::remove_file(p),
            )
        };
        // The wall clock jumps five years in an hour of monotonic time.
        let jump = 5 * 365 * 86_400;
        let r = pass(wall0 + jump, t0 + Duration::from_secs(3600));
        assert_eq!(r.reference_hour, h0, "an hour past the newest part");
        assert_eq!((r.expired.files, r.kept.files), (1, 2));
        // An hour later on both clocks: steady, so age is the wall clock's.
        let r = pass(wall0 + jump + 3600, t0 + Duration::from_secs(7200));
        assert_eq!(r.reference_hour, (wall0 + jump + 3600) / 3600);
        assert_eq!((r.expired.files, r.kept.files), (2, 0));
    }

    // REQ: CLU-007 (ADR-299) — a round of delivery goes past a part refused for good (told once),
    // stops at a part to retry, and removes what was delivered.
    #[tokio::test]
    async fn clu_007_a_refused_part_does_not_hold_back_the_next() {
        let tmp = tempfile::tempdir().unwrap();
        let hour = now_s() / 3600 - 5;
        parts_in(tmp.path(), &[(hour, 0), (hour, 1), (hour, 2), (hour, 3)]);
        let file = |part: u32| segment_path(tmp.path(), hour, 0, part);
        let stats = Stats::default();
        let mut refused = HashSet::new();
        let calls = std::sync::Mutex::new(Vec::new());
        let away = AtomicBool::new(true);
        let send = |id: SegmentId, _path: PathBuf| {
            calls.lock().unwrap().push(id.part);
            std::future::ready(match id.part {
                0 => Err(Fail::Refused("too large".into())),
                2 if away.load(Ordering::Relaxed) => Err(Fail::Retry("away".into())),
                _ => Ok(7),
            })
        };
        let round = closed(tmp.path(), &|| Writer::Idle);
        stats.pending.store(round.len() as u64, Ordering::Relaxed);
        ship_parts(round, &stats, &mut refused, &send).await;
        assert_eq!(
            *calls.lock().unwrap(),
            [0, 1, 2],
            "the retry stops the round"
        );
        assert!(file(0).exists() && !file(1).exists() && file(2).exists() && file(3).exists());
        assert_eq!(stats.errors.load(Ordering::Relaxed), 2);
        assert_eq!(stats.segments_shipped.load(Ordering::Relaxed), 1);
        assert_eq!(stats.bytes_shipped.load(Ordering::Relaxed), 7);
        // The next round: the refused part is passed over again without a second report.
        away.store(false, Ordering::Relaxed);
        calls.lock().unwrap().clear();
        let round = closed(tmp.path(), &|| Writer::Idle);
        ship_parts(round, &stats, &mut refused, &send).await;
        assert_eq!(*calls.lock().unwrap(), [0, 2, 3]);
        assert!(file(0).exists() && !file(2).exists() && !file(3).exists());
        assert_eq!(stats.errors.load(Ordering::Relaxed), 2, "told once");
        assert_eq!(stats.segments_shipped.load(Ordering::Relaxed), 3);
    }

    /// REQ: CLU-007 (ADR-299) — the count-based check behind the 60 s ship interval: with a tree of
    /// `TT_SWEEP_FILES` shipped parts (default 86,400: two senders at 60 s for 30 days) a pass makes
    /// one `symlink_metadata` per part and the receive path none; receiving does not remove or list
    /// them, so its cost does not grow with the files held. Run with `--ignored --nocapture`; the
    /// times are printed, the counts are asserted.
    #[test]
    #[ignore = "plants a large tree; run on purpose (see the doc comment)"]
    fn clu_007_sweep_scale_check() {
        let n: u64 = std::env::var("TT_SWEEP_FILES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(86_400);
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let hour = now_s() / 3600;
        let t = Instant::now();
        for s in 0..2u64 {
            let dir = shipped_root(dd).join(format!("{:02x}", 0xa0 + s));
            for i in 0..n / 2 {
                // One part a minute for the last 30 days: 60 parts an hour.
                let h = hour - i / 60 % (30 * 24);
                let part = u32::try_from(i % 60 + 60 * (i / (60 * 30 * 24))).unwrap_or(0);
                let p = segment_path(&dir, h, 0, part);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b"x").unwrap();
            }
        }
        println!("planted {n} files in {:?}", t.elapsed());
        let stats = Stats::default();
        let t = Instant::now();
        for part in 0..20 {
            deliver(dd, &stats, part, &[1u8; 1000]).unwrap();
        }
        println!("20 receives with {n} files held: {:?}", t.elapsed());
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 20);
        let t = Instant::now();
        let r = sweep_pass(
            dd,
            (30, u64::MAX),
            (now_s(), false, true),
            &stats,
            &|| false,
            &|p| std::fs::remove_file(p),
        );
        println!(
            "pass: {} stats for {} files held, {} removed, in {:?}",
            r.stats,
            n + 20,
            r.expired.files,
            t.elapsed()
        );
        assert_eq!(r.stats, n + 20, "one stat per file");
        assert_eq!(r.kept.files, n + 20);
    }
}
