//! Query-log write path (`spec/06` §4 "Write path").
//!
//! [`Builder`] runs on the telemetry aggregator thread: it interns names and clients into the
//! segment dictionary, applies the privacy level, and collects rows. It never compresses or
//! touches the disk. Full or aged blocks go through a bounded channel to the writer thread,
//! which encodes, compresses, checksums, appends, rotates segments, writes footers, and
//! enforces retention. If the channel is full (slow disk), the block is dropped and counted,
//! and the builder starts a fresh segment part, because later blocks must never reference
//! dictionary entries that only the dropped block introduced.
//!
//! A block the writer thread fails to write is handled the same way (ADR-297): the part is
//! abandoned (cut back to its last good block, footer written, deleted if it holds none), the
//! block's rows count as dropped, the queued blocks of that part are dropped with it, and the
//! builder starts a fresh part on its next tick. The failure is logged, counted, and shown as the
//! health reason `query_log_failing` (see [`super::failing`]); DNS never waits for any of it.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use telltale_telemetry::QueryEvent;

use super::failing::{self, Cause, FailState, Failing, LogLimit};
use super::format::{
    self, BLOCK_HEADER, BlockHeader, COLUMNS, Col, HEADER_LEN, MAX_ROWS, SegmentHeader,
};
use super::{SegmentId, retention, segment_path};

/// Dictionary entries per segment part (names and clients each); beyond that a new part
/// starts. Bounds the builder's memory under floods of unique names.
///
/// REQ: NFR-002 (T10.2) — 16,384 keeps the open part's dictionary near 1 MiB. At 65,536 its
/// name table grew to 131,072 buckets (4 MiB) plus the names during a burst of unique names;
/// a home network rarely sees more than 16,384 new names in an hour, and when it does, the
/// hour just gets another part.
pub const MAX_DICT: usize = 1 << 14;
/// Blocks queued for the writer thread.
const QUEUE: usize = 8;

/// Query-log settings.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The `qlog` directory.
    pub dir: PathBuf,
    pub node: u16,
    /// 0 full; 1 hide domains; 2 hide domains and clients; 3 no per-query log.
    pub privacy: u8,
    /// Flush a block after this long even if it isn't full.
    pub flush_interval: Duration,
    pub fsync: bool,
    pub retention_days: u32,
    pub retention_bytes: u64,
    /// Start a new part at least this often (ship mode closes parts so they can be shipped).
    pub rotate_after: Option<Duration>,
}

/// Write-path counters (for `/metrics`).
#[derive(Debug, Default)]
pub struct Stats {
    pub rows_written: AtomicU64,
    pub rows_dropped: AtomicU64,
    pub blocks_written: AtomicU64,
    pub bytes_written: AtomicU64,
    pub segments_removed: AtomicU64,
    pub write_errors: AtomicU64,
    /// REQ: NFR-007 — time spent encoding and writing blocks (µs; with `blocks_written`, the
    /// average write latency).
    pub block_write_micros: AtomicU64,
    /// REQ: NFR-007 — segment files on disk (counted at start and at each retention pass, plus
    /// the parts opened since).
    pub segments: AtomicU64,
    /// The last write error, for logs and status.
    pub last_error: Mutex<Option<String>>,
    /// REQ: CLU-007 (ADR-297) - the part the writer has open (set before its file exists, cleared
    /// after its footer is written): the shipper sends every other part. Read it AFTER listing the
    /// segments: a part is never in a listing without being marked, and a part is complete before
    /// it is unmarked.
    open: Mutex<Option<SegmentId>>,
    /// REQ: OBS-003 (ADR-297) - failed blocks, counted: the builder starts a fresh part when this
    /// changes (the failed block's part can't take later blocks).
    pub(crate) restart: AtomicU64,
    /// REQ: OBS-015 (ADR-297) - the failure history behind the health reason and the gauge.
    fail: failing::Shared,
    /// Test-only failure switch: the next time the writer reaches each listed step, that step
    /// fails with the given error kind (consumed once per entry).
    #[cfg(test)]
    pub(crate) inject: Mutex<Vec<(Step, io::ErrorKind)>>,
}

impl Stats {
    /// REQ: CLU-007 (ADR-297) — the part the writer has open now. Ship mode sends every other
    /// part; list the segments first and call this second (see the field).
    pub fn open_part(&self) -> Option<SegmentId> {
        *self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_open(&self, id: Option<SegmentId>) {
        *self.open.lock().unwrap_or_else(PoisonError::into_inner) = id;
    }

    /// REQ: OBS-015 (ADR-297) — the query log is failing at `now_ms` (Unix ms): the cause of the
    /// last failed block and the blocks that failed. `None` while it works.
    pub fn failing(&self, now_ms: u64) -> Option<Failing> {
        self.fail
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .failing(now_ms)
    }

    /// [`Stats::failing`] now.
    pub fn failing_now(&self) -> Option<Failing> {
        self.failing(failing::now_ms())
    }

    /// Takes one lock for a state change and returns what it said.
    fn with_fail<R>(&self, f: impl FnOnce(&mut FailState) -> R) -> R {
        f(&mut self.fail.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A step of the writer that a test can make fail (see `Stats::inject`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Step {
    /// Creating the part's file.
    Create,
    /// Encoding the block.
    Encode,
    /// Appending the block; nothing reaches the file.
    Append,
    /// Appending the block; half of its bytes reach the file first (the shape of a full volume).
    AppendHalf,
    /// Flushing the block with `sync_data`.
    Sync,
    /// Writing the footer of a part.
    Footer,
}

/// Fails with the kind a test asked for, once, when it asked for `step`; never in a release build.
#[cfg(test)]
fn inject(stats: &Stats, step: Step) -> io::Result<()> {
    let mut q = stats.inject.lock().unwrap_or_else(PoisonError::into_inner);
    match q.iter().position(|(s, _)| *s == step) {
        Some(i) => Err(io::Error::new(q.remove(i).1, "injected failure")),
        None => Ok(()),
    }
}

#[cfg(not(test))]
#[inline]
#[allow(clippy::unnecessary_wraps)] // the same signature as the test build's
fn inject(_: &Stats, _: Step) -> io::Result<()> {
    Ok(())
}

/// One row as the builder holds it.
#[derive(Debug, Clone, Copy)]
struct RowIn {
    ev: QueryEvent,
    name_id: u32,
    client_id: u32,
    /// Bloom keys of the stored name and client (computed once per dictionary entry).
    name_key: u64,
    client_key: u64,
}

/// Which segment part a block belongs to: hour plus a per-process sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PartKey {
    hour: u64,
    seq: u32,
}

/// A sealed block on its way to the writer thread.
#[derive(Debug)]
struct RawBlock {
    key: PartKey,
    rows: Vec<RowIn>,
    /// Dictionary entries introduced by this block, in ID order.
    new_names: Vec<Box<[u8]>>,
    new_clients: Vec<[u8; 16]>,
}

enum Msg {
    Block(RawBlock),
    /// REQ: OBS-003, CLU-007 (ADR-297) — finish the open part (write its footer): sent when a
    /// ship-mode part has been open for `rotate_after`, so a node with no queries still delivers
    /// what it has.
    Finish,
    /// Finish the current part (write its footer); sent on shutdown.
    Close,
}

/// The aggregator-side half: collects rows into blocks.
#[derive(Debug)]
pub struct Builder {
    settings: Settings,
    tx: Option<SyncSender<Msg>>,
    stats: Arc<Stats>,
    key: Option<PartKey>,
    next_seq: u32,
    /// Name → (ID, bloom key of the stored form).
    names: HashMap<Box<[u8]>, (u32, u64)>,
    clients: HashMap<[u8; 16], (u32, u64)>,
    rows: Vec<RowIn>,
    new_names: Vec<Box<[u8]>>,
    new_clients: Vec<[u8; 16]>,
    opened: Instant,
    /// When the current part started (for `rotate_after`).
    part_opened: Instant,
    /// `Stats::restart` as this builder last saw it.
    seen_restart: u64,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Builder {
    /// Starts the writer thread. With privacy level 3 nothing is ever written.
    pub fn spawn(settings: Settings) -> io::Result<Self> {
        let stats = Arc::new(Stats::default());
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (tx, thread) = if settings.privacy >= 3 {
            (None, None)
        } else {
            let (s, st) = (settings.clone(), Arc::clone(&stats));
            let t = std::thread::Builder::new()
                .name("telltale-qlog".into())
                .spawn(move || writer_loop(&s, &st, &rx))?;
            (Some(tx), Some(t))
        };
        Ok(Self {
            settings,
            tx,
            stats,
            key: None,
            next_seq: 0,
            names: HashMap::new(),
            clients: HashMap::new(),
            rows: Vec::with_capacity(MAX_ROWS),
            new_names: Vec::new(),
            new_clients: Vec::new(),
            opened: Instant::now(),
            part_opened: Instant::now(),
            seen_restart: 0,
            thread,
        })
    }

    pub fn stats(&self) -> Arc<Stats> {
        Arc::clone(&self.stats)
    }

    /// Adds one query (REQ: OBS-003). `name` is the wire-format qname.
    pub fn push(&mut self, ev: &QueryEvent, name: &[u8]) {
        if self.tx.is_none() {
            return;
        }
        let hour = ev.ts_us / 3_600_000_000;
        match self.key {
            // A new hour starts a new segment; late events from an earlier hour stay in the
            // current one (search prunes by row time, not by file).
            Some(k) if hour > k.hour => self.rotate(hour),
            Some(k)
                if self
                    .settings
                    .rotate_after
                    .is_some_and(|d| self.part_opened.elapsed() >= d) =>
            {
                self.rotate(k.hour);
            }
            Some(_) => {}
            None => self.rotate(hour),
        }
        if self.names.len() >= MAX_DICT || self.clients.len() >= MAX_DICT {
            let h = self.key.map_or(hour, |k| k.hour);
            self.rotate(h);
        }
        let mut ev = *ev;
        let privacy = self.settings.privacy;
        if privacy >= 2 {
            ev.client_ip = [0; 16];
            ev.client_ref = 0;
        }
        let (name_id, name_key) = if let Some(&v) = self.names.get(name) {
            v
        } else {
            let id = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
            let stored: Box<[u8]> = if privacy >= 1 {
                hidden_name(name)
            } else {
                name.into()
            };
            let key = format::name_key(&stored);
            self.names.insert(name.into(), (id, key));
            self.new_names.push(stored);
            (id, key)
        };
        let (client_id, client_key) = if let Some(&v) = self.clients.get(&ev.client_ip) {
            v
        } else {
            let id = u32::try_from(self.clients.len()).unwrap_or(u32::MAX);
            let key = format::client_key(&ev.client_ip);
            self.clients.insert(ev.client_ip, (id, key));
            self.new_clients.push(ev.client_ip);
            (id, key)
        };
        self.rows.push(RowIn {
            ev,
            name_id,
            client_id,
            name_key,
            client_key,
        });
        if self.rows.len() >= MAX_ROWS {
            self.seal();
        }
    }

    /// Flushes a block that has been open longer than the flush interval, starts over after a
    /// block the writer couldn't write, and closes a ship-mode part that has been open for
    /// `rotate_after`. Call regularly (the aggregator does, every 25 ms: two comparisons and one
    /// load; nothing here runs per query).
    pub fn tick(&mut self, now: Instant) {
        // REQ: OBS-003 (ADR-297) — the writer abandoned a part: its failed block's names are gone,
        // so no later block of that part may refer to them. Rows already queued for it are dropped
        // by the writer; the rows held here go with the part, then the next push starts a new one.
        let restarts = self.stats.restart.load(Ordering::Relaxed);
        if restarts != self.seen_restart {
            self.seen_restart = restarts;
            self.start_over();
        }
        if !self.rows.is_empty() && now.duration_since(self.opened) >= self.settings.flush_interval
        {
            self.seal();
        }
        // REQ: OBS-003, CLU-007 (ADR-297) — an idle ship-mode node still closes its part, so the
        // shipper delivers it. The next query opens a new part (and starts the clock again).
        if self.key.is_some()
            && self
                .settings
                .rotate_after
                .is_some_and(|d| now.saturating_duration_since(self.part_opened) >= d)
        {
            self.seal();
            // A full queue keeps the part open: the next tick tries again.
            if self
                .tx
                .as_ref()
                .is_some_and(|tx| tx.try_send(Msg::Finish).is_ok())
            {
                self.start_over();
            }
        }
    }

    /// Hands over the open block and forgets the part: the next push starts a new one with an
    /// empty dictionary.
    fn start_over(&mut self) {
        self.seal();
        self.key = None;
        self.names.clear();
        self.clients.clear();
    }

    /// Starts a new segment part with an empty dictionary.
    fn rotate(&mut self, hour: u64) {
        self.seal();
        self.key = Some(PartKey {
            hour,
            seq: self.next_seq,
        });
        self.next_seq = self.next_seq.wrapping_add(1);
        self.part_opened = Instant::now();
        self.names.clear();
        self.clients.clear();
    }

    /// Hands the open block to the writer thread.
    fn seal(&mut self) {
        let (Some(key), Some(tx)) = (self.key, &self.tx) else {
            return;
        };
        if self.rows.is_empty() {
            return;
        }
        let rows = std::mem::replace(&mut self.rows, Vec::with_capacity(MAX_ROWS));
        let n = rows.len() as u64;
        let block = RawBlock {
            key,
            rows,
            new_names: std::mem::take(&mut self.new_names),
            new_clients: std::mem::take(&mut self.new_clients),
        };
        self.opened = Instant::now();
        match tx.try_send(Msg::Block(block)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.stats.rows_dropped.fetch_add(n, Ordering::Relaxed);
                // Later blocks may not reference names this block introduced.
                let hour = key.hour;
                self.key = None;
                self.rotate(hour);
            }
        }
    }
}

impl Drop for Builder {
    /// Flushes the open block and finishes the segment (footer) before the thread exits.
    fn drop(&mut self) {
        self.seal();
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Msg::Close);
            drop(tx);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl telltale_telemetry::ring::Sink for Builder {
    fn record(&mut self, r: &telltale_telemetry::event::Record) {
        if let telltale_telemetry::event::Record::Query(ev, name) = r {
            self.push(ev, name.as_wire());
        }
    }
    fn tick(&mut self, now: Instant) {
        Self::tick(self, now);
    }
}

pub use telltale_telemetry::event::hidden_name;

/// The open segment file on the writer thread.
struct Open {
    key: PartKey,
    /// The part number on disk (`HH-<node>-<part>.seg`).
    part: u32,
    path: PathBuf,
    file: File,
    len: u64,
    index: Vec<(u64, BlockHeader)>,
    /// Bloom keys of every name in the part, for the footer's name filter.
    name_keys: Vec<u64>,
}

/// What the writer thread keeps between blocks.
#[derive(Default)]
struct Writer {
    open: Option<Open>,
    /// Hour and number of the part that was open last (finished or abandoned), so the next part
    /// of the same hour numbers after it.
    last: Option<(u64, u32)>,
    /// REQ: OBS-003 (ADR-297) — the part whose block failed. Blocks of it still in the queue
    /// may use names that block introduced: they are dropped, not written.
    broken: Option<PartKey>,
    limit: LogLimit,
}

fn writer_loop(s: &Settings, stats: &Stats, rx: &Receiver<Msg>) {
    let mut w = Writer::default();
    let mut last_retention = Instant::now();
    run_retention(s, stats, None);
    loop {
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(Msg::Block(b)) => w.block(s, stats, &b),
            Ok(Msg::Finish) => note(stats, w.finish(s, stats)),
            Ok(Msg::Close) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                note(stats, w.finish(s, stats));
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if last_retention.elapsed() >= Duration::from_secs(600) {
            run_retention(s, stats, w.open.as_ref().map(|o| o.path.as_path()));
            last_retention = Instant::now();
        }
    }
}

fn note(stats: &Stats, r: io::Result<()>) {
    if let Err(e) = r {
        note_error(stats, &e);
    }
}

fn note_error(stats: &Stats, e: &io::Error) {
    stats.write_errors.fetch_add(1, Ordering::Relaxed);
    *stats
        .last_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
}

fn run_retention(s: &Settings, stats: &Stats, current: Option<&Path>) {
    let now_hour = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 3600);
    match retention::enforce(
        &s.dir,
        now_hour,
        s.retention_days,
        s.retention_bytes,
        current,
    ) {
        Ok(n) => {
            stats
                .segments_removed
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        Err(e) => note(stats, Err(e)),
    }
    if let Ok(segs) = super::list_segments(&s.dir) {
        stats.segments.store(segs.len() as u64, Ordering::Relaxed);
    }
}

impl Writer {
    /// Writes one block, or handles its failure.
    fn block(&mut self, s: &Settings, stats: &Stats, b: &RawBlock) {
        if self.broken == Some(b.key) {
            // REQ: OBS-003 (ADR-297) — queued behind the block that failed in this part.
            stats
                .rows_dropped
                .fetch_add(b.rows.len() as u64, Ordering::Relaxed);
            return;
        }
        self.broken = None;
        match self.write(s, stats, b) {
            Ok(()) => {
                // REQ: OBS-015 (ADR-297) — once per run of failures, in the log.
                if let Some(n) = stats.with_fail(|f| f.succeeded(failing::now_ms())) {
                    tracing::info!(failed_blocks = n, "query log: writes work again");
                }
            }
            Err(e) => self.failed(s, stats, b, &e),
        }
    }

    /// REQ: OBS-003, OBS-015 (ADR-297) — whatever step of a block's write failed (the footer of
    /// the part before it, creating the file, encoding, appending, syncing), the block's
    /// dictionary entries are lost, and an entry's ID is its place in the part: so the part
    /// ends here, and the builder starts a new one. The rows are counted as dropped, the failure
    /// is counted, logged (rate limited) and given to the health reason.
    fn failed(&mut self, s: &Settings, stats: &Stats, b: &RawBlock, e: &io::Error) {
        let cause = Cause::of(e);
        self.abandon(s, stats);
        self.broken = Some(b.key);
        stats
            .rows_dropped
            .fetch_add(b.rows.len() as u64, Ordering::Relaxed);
        stats.restart.fetch_add(1, Ordering::Relaxed);
        let in_a_row = stats.with_fail(|f| f.failed(failing::now_ms(), cause));
        if let Some(held_back) = self.limit.due(Instant::now()) {
            // No names, clients or rows in the line: a directory, a cause and the error.
            tracing::warn!(
                cause = cause.label(),
                error = %e,
                failed_blocks = in_a_row,
                held_back,
                dir = %s.dir.display(),
                "query log: a block couldn't be written, its rows are dropped (DNS is not affected)"
            );
        }
        // Last, so that whoever waits for the error count (the tests do) finds the rest done.
        note_error(stats, e);
    }

    /// The part number the next part of `hour` starts probing from: after the one that is
    /// open, or was open last.
    fn next_part(&self, hour: u64) -> u32 {
        self.open
            .as_ref()
            .map(|o| (o.key.hour, o.part))
            .or(self.last)
            .filter(|(h, _)| *h == hour)
            .map_or(0, |(_, p)| p + 1)
    }

    fn write(&mut self, s: &Settings, stats: &Stats, b: &RawBlock) -> io::Result<()> {
        if self.open.as_ref().is_none_or(|o| o.key != b.key) {
            // REQ: OBS-003 (review 04-06) — the next part of the same hour starts after the one
            // just closed: under a unique-name flood an hour has hundreds of parts, and probing
            // every number from 0 for each new one is quadratic in `stat` calls.
            let from = self.next_part(b.key.hour);
            self.finish(s, stats)?;
            self.open = Some(create(s, stats, b.key, from)?);
            stats.segments.fetch_add(1, Ordering::Relaxed);
        }
        let started = Instant::now();
        let Some(o) = self.open.as_mut() else {
            return Ok(());
        };
        inject(stats, Step::Encode)?;
        let (header, body) = encode_block(b)?;
        let mut buf = Vec::with_capacity(BLOCK_HEADER + body.len());
        header.write(&mut buf);
        buf.extend_from_slice(&body);
        if let Err(e) = inject(stats, Step::AppendHalf) {
            o.file.write_all(&buf[..buf.len() / 2])?;
            return Err(e);
        }
        inject(stats, Step::Append)?;
        o.file.write_all(&buf)?;
        if s.fsync {
            inject(stats, Step::Sync)?;
            o.file.sync_data()?;
        }
        o.index.push((o.len, header));
        o.len += buf.len() as u64;
        o.name_keys
            .extend(b.new_names.iter().map(|n| format::name_key(n)));
        stats
            .rows_written
            .fetch_add(b.rows.len() as u64, Ordering::Relaxed);
        stats.blocks_written.fetch_add(1, Ordering::Relaxed);
        stats
            .bytes_written
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        stats.block_write_micros.fetch_add(
            u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        Ok(())
    }

    /// Writes the footer (block index) and closes the part.
    fn finish(&mut self, s: &Settings, stats: &Stats) -> io::Result<()> {
        let Some(mut o) = self.open.take() else {
            return Ok(());
        };
        self.last = Some((o.key.hour, o.part));
        let r = inject(stats, Step::Footer).and_then(|()| footer(&mut o, s.fsync));
        // After the footer, so the shipper never sees a part it may send while it is unfinished.
        stats.set_open(None);
        r
    }

    /// Ends the open part after a failed block: cuts the file back to its last good block (a
    /// block half written is no block), writes the footer for the blocks before it, or deletes
    /// the file when it holds none. Every step is best effort: the volume may be failing.
    fn abandon(&mut self, s: &Settings, stats: &Stats) {
        let Some(mut o) = self.open.take() else {
            return;
        };
        self.last = Some((o.key.hour, o.part));
        let cut = o.file.set_len(o.len).is_ok();
        if o.index.is_empty() {
            let _ = fs::remove_file(&o.path);
            stats
                .segments
                .update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    v.saturating_sub(1)
                });
        } else if cut {
            let _ = footer(&mut o, s.fsync);
        }
        stats.set_open(None);
    }
}

/// Writes the footer of `o`.
fn footer(o: &mut Open, fsync: bool) -> io::Result<()> {
    let mut buf = Vec::new();
    let names = format::NameFilter::build(&o.name_keys);
    format::write_footer(&o.index, &names, &mut buf, o.len);
    o.file.write_all(&buf)?;
    if fsync {
        o.file.sync_all()?;
    }
    Ok(())
}

/// Creates the file for a new part: the first part number from `from` on that isn't on disk
/// for this hour.
fn create(s: &Settings, stats: &Stats, key: PartKey, from: u32) -> io::Result<Open> {
    let mut part = from;
    let path = loop {
        let p = segment_path(&s.dir, key.hour, s.node, part);
        if !p.exists() {
            break p;
        }
        part += 1;
    };
    // REQ: CLU-007 (ADR-297) — marked open BEFORE the file exists: the shipper lists the
    // segments and then reads the mark, so a part it finds is never one it may send.
    stats.set_open(Some(SegmentId {
        hour: key.hour,
        node: s.node,
        part,
    }));
    let made = create_file(s, stats, key, part, path, &mut |_| {});
    if made.is_err() {
        stats.set_open(None);
    }
    made
}

/// Creates the file and writes the part's header. `gap` runs between making the directories and
/// creating the file (and gets the attempt number): a test removes the directory there.
fn create_file(
    s: &Settings,
    stats: &Stats,
    key: PartKey,
    part: u32,
    path: PathBuf,
    gap: &mut dyn FnMut(u32),
) -> io::Result<Open> {
    inject(stats, Step::Create)?;
    let mut file = create_new(&path, gap)?;
    let mut head = Vec::with_capacity(HEADER_LEN);
    SegmentHeader {
        node: s.node,
        hour: key.hour,
        part,
    }
    .write(&mut head);
    if let Err(e) = file.write_all(&head) {
        // No file with a half header is left for the next block to number around.
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(Open {
        key,
        part,
        path,
        file,
        len: HEADER_LEN as u64,
        index: Vec::new(),
        name_keys: Vec::new(),
    })
}

/// REQ: CLU-007 (ADR-297) — makes the date directories and creates the file. In ship mode the
/// shipper deletes a delivered part and then the date directories it leaves empty, which can
/// land between the two steps here: when the file can't be created because its directory is
/// gone, make the directories again and try once more.
pub(super) fn create_new(path: &Path, gap: &mut dyn FnMut(u32)) -> io::Result<File> {
    let mut attempt = 0;
    loop {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        gap(attempt);
        match OpenOptions::new().create_new(true).append(true).open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && attempt == 0 => attempt += 1,
            r => return r,
        }
    }
}

/// A complete segment (header, blocks, footer) in memory, with the same encoding as the
/// writer thread. For tests and the fuzzer's structure-aware mode; no threads, no files.
pub fn encode_in_memory(rows: &[(QueryEvent, Vec<u8>)], hour: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    SegmentHeader {
        node: 0,
        hour,
        part: 0,
    }
    .write(&mut out);
    let mut names: HashMap<Vec<u8>, (u32, u64)> = HashMap::new();
    let mut clients: HashMap<[u8; 16], (u32, u64)> = HashMap::new();
    let mut index = Vec::new();
    let mut keys = Vec::new();
    for chunk in rows.chunks(MAX_ROWS) {
        let mut block = RawBlock {
            key: PartKey { hour, seq: 0 },
            rows: Vec::with_capacity(chunk.len()),
            new_names: Vec::new(),
            new_clients: Vec::new(),
        };
        for (ev, name) in chunk {
            let next = u32::try_from(names.len()).unwrap_or(u32::MAX);
            let (name_id, name_key) = *names.entry(name.clone()).or_insert_with(|| {
                block.new_names.push(name.clone().into());
                (next, format::name_key(name))
            });
            let next = u32::try_from(clients.len()).unwrap_or(u32::MAX);
            let (client_id, client_key) = *clients.entry(ev.client_ip).or_insert_with(|| {
                block.new_clients.push(ev.client_ip);
                (next, format::client_key(&ev.client_ip))
            });
            block.rows.push(RowIn {
                ev: *ev,
                name_id,
                client_id,
                name_key,
                client_key,
            });
        }
        keys.extend(block.new_names.iter().map(|n| format::name_key(n)));
        let (h, body) = encode_block(&block)?;
        index.push((out.len() as u64, h.clone()));
        h.write(&mut out);
        out.extend_from_slice(&body);
    }
    let at = out.len() as u64;
    format::write_footer(&index, &format::NameFilter::build(&keys), &mut out, at);
    Ok(out)
}

/// Encodes a block: rows sorted by time, dictionary deltas, then one section per column.
fn encode_block(b: &RawBlock) -> io::Result<(BlockHeader, Vec<u8>)> {
    let mut rows = b.rows.clone();
    rows.sort_by_key(|r| r.ev.ts_us);
    let mut h = BlockHeader::empty();
    h.rows = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    h.new_names = u32::try_from(b.new_names.len()).unwrap_or(u32::MAX);
    h.new_clients = u32::try_from(b.new_clients.len()).unwrap_or(u32::MAX);
    for r in &rows {
        h.min_ts = h.min_ts.min(r.ev.ts_us);
        h.max_ts = h.max_ts.max(r.ev.ts_us);
        h.status_mask |= 1 << (r.ev.status as u32 & 31);
        h.rcode_mask |= 1
            << match r.ev.rcode {
                Some(rc) if rc < 16 => u32::from(rc),
                Some(_) => 16,
                None => 17,
            };
        h.max_total_us = h.max_total_us.max(r.ev.t_total_us);
        h.bloom_insert(r.name_key);
        h.bloom_insert(r.client_key);
    }
    let mut body = Vec::new();
    let mut raw = Vec::new();
    let mut k = 0;
    let mut add = |raw: &[u8], body: &mut Vec<u8>, h: &mut BlockHeader| -> io::Result<()> {
        let frame = format::deflate(raw)?;
        h.sections[k] = (
            u32::try_from(frame.len()).unwrap_or(u32::MAX),
            format::checksum(&frame),
        );
        k += 1;
        body.extend_from_slice(&frame);
        Ok(())
    };
    for n in &b.new_names {
        raw.push(u8::try_from(n.len()).unwrap_or(0));
        raw.extend_from_slice(n);
    }
    add(&raw, &mut body, &mut h)?;
    raw.clear();
    for c in &b.new_clients {
        raw.extend_from_slice(c);
    }
    add(&raw, &mut body, &mut h)?;
    for col in COLUMNS {
        raw.clear();
        for r in &rows {
            put(&mut raw, col, r, h.min_ts);
        }
        add(&raw, &mut body, &mut h)?;
    }
    h.body_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    Ok((h, body))
}

fn put(out: &mut Vec<u8>, col: Col, r: &RowIn, min_ts: u64) {
    let e = &r.ev;
    let v: u64 = match col {
        Col::Ts => e.ts_us - min_ts,
        Col::NameId => u64::from(r.name_id),
        Col::ClientId => u64::from(r.client_id),
        Col::ClientRef => u64::from(e.client_ref),
        Col::Group => u64::from(e.group),
        Col::Qtype => u64::from(e.qtype),
        Col::Qclass => u64::from(e.qclass),
        Col::Rcode => u64::from(e.rcode.unwrap_or(u8::MAX)),
        Col::Status => e.status as u64,
        Col::Proto => e.proto as u64,
        Col::Flags => u64::from(e.flags),
        Col::RuleList => e.rule.map_or(0, |r| u64::from(r.list) + 1),
        Col::RuleKind => e.rule.map_or(0, |r| {
            u64::from(r.kind as u8 | if r.allow { 0x80 } else { 0 })
        }),
        Col::Upstream => u64::from(e.upstream),
        Col::Attempts => u64::from(e.attempts),
        Col::TotalUs => u64::from(e.t_total_us),
        Col::UpstreamUs => u64::from(e.t_upstream_us),
        Col::RespSize => u64::from(e.resp_size),
        Col::Answers => u64::from(e.answers),
    };
    if col.is_byte() {
        #[allow(clippy::cast_possible_truncation)] // byte columns hold u8 values
        out.push(v as u8);
    } else {
        format::put_varint(out, v);
    }
}
