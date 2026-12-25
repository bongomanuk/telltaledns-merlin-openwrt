//! REQ: OBS-050 (ADR-320) — this node's count of the query log for one stretch of time: per bin, the
//! queries by client, by name and by status, from its own log and the logs delivered to it.
//!
//! Bounded for a Raspberry Pi: one count runs at a time (409 otherwise), on a background-priority
//! thread, reads at most [`MAX_ROWS`] rows within [`DEADLINE`] (the oldest are left out, and the
//! answer says so), and tracks at most [`MAX_CLIENTS`] clients and [`MAX_NAMES`] names. Nothing
//! here is on the query path.

use std::collections::HashMap;
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use telltale_api::problem::{Code, Problem};
use telltale_api::traffic::{NodeReach, TrafficKey, TrafficPart, TrafficQuery};
use telltale_policy::WorkloadTable;
use telltale_store::qlog::reader::Dictionary;
use telltale_store::qlog::scan::{self, Cut, RowRef, ScanRange, Tally};
use telltale_telemetry::Status;

/// Most rows one count reads.
pub(crate) const MAX_ROWS: u64 = 5_000_000;
/// How long one count reads.
pub(crate) const DEADLINE: Duration = Duration::from_secs(8);
/// Most distinct clients and names one count tracks (a Raspberry Pi's memory: about 8 MiB of
/// client counters at 240 bins, and about as much for names).
const MAX_CLIENTS: usize = 8_192;
const MAX_NAMES: usize = 65_536;
/// How long a count waits for the one before it, and how many may be waiting: past that a request is
/// refused at once, so that repeating it can't hold one blocking thread each.
const SLOT_WAIT: Duration = Duration::from_secs(5);
const MAX_WAITING: usize = 2;
/// Statuses fit in this many counters.
const STATUSES: usize = 32;

/// The bounds of one count.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) rows: u64,
    pub(crate) time: Duration,
    pub(crate) clients: usize,
    pub(crate) names: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            rows: MAX_ROWS,
            time: DEADLINE,
            clients: MAX_CLIENTS,
            names: MAX_NAMES,
        }
    }
}

/// Which workload held a pod address when.
#[derive(Debug, Default)]
pub(crate) struct Holders {
    /// Address (v4-mapped) → `(from_s, to_s, workload)`, the history.
    history: HashMap<[u8; 16], Vec<(u64, u64, String)>>,
    /// Address → the workload that holds it now.
    now: HashMap<[u8; 16], String>,
}

fn mapped(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => v6.octets(),
    }
}

impl Holders {
    /// The history, and the current holder of each address the history or the live pods name.
    pub(crate) fn of(t: &WorkloadTable) -> Self {
        let mut h = Self::default();
        for (ip, intervals) in t.history() {
            h.history.insert(
                mapped(*ip),
                intervals
                    .iter()
                    .map(|i| (i.from_s, i.to_s.unwrap_or(u64::MAX), i.text.to_string()))
                    .collect(),
            );
        }
        for w in t.workloads() {
            for p in w.pods.iter().filter(|p| p.deleted_s.is_none()) {
                for ip in &p.ips {
                    if let Some(hit) = t.get(*ip) {
                        h.now.insert(mapped(*ip), hit.workload.text.to_string());
                    }
                }
            }
        }
        h
    }

    #[cfg(test)]
    pub(crate) fn with(history: &[([u8; 16], u64, u64, &str)], now: &[([u8; 16], &str)]) -> Self {
        let mut h = Self::default();
        for (ip, from, to, text) in history {
            h.history
                .entry(*ip)
                .or_default()
                .push((*from, *to, (*text).to_owned()));
        }
        for (ip, text) in now {
            h.now.insert(*ip, (*text).to_owned());
        }
        h
    }
}

/// A set of keys with their counts per bin, bounded.
struct Keys<K> {
    index: HashMap<K, usize>,
    seen: Vec<(K, Option<String>)>,
    /// `bins` counters per key.
    counts: Vec<u32>,
    bins: usize,
    max: usize,
    /// A key was left out.
    capped: bool,
}

impl<K: Hash + Eq + Clone> Keys<K> {
    fn new(bins: usize, max: usize) -> Self {
        Self {
            index: HashMap::new(),
            seen: Vec::new(),
            counts: Vec::new(),
            bins,
            max,
            capped: false,
        }
    }

    fn at(&mut self, key: &K, holder_now: Option<&str>) -> Option<usize> {
        if let Some(&i) = self.index.get(key) {
            return Some(i);
        }
        if self.seen.len() >= self.max {
            self.capped = true;
            return None;
        }
        let i = self.seen.len();
        self.index.insert(key.clone(), i);
        self.seen.push((key.clone(), holder_now.map(str::to_owned)));
        self.counts.resize(self.counts.len() + self.bins, 0);
        Some(i)
    }

    fn add(&mut self, key: usize, bin: usize) {
        if let Some(c) = self.counts.get_mut(key * self.bins + bin) {
            *c = c.saturating_add(1);
        }
    }

    fn of(&self, key: usize) -> &[u32] {
        &self.counts[key * self.bins..(key + 1) * self.bins]
    }

    /// The largest `top` keys by total, by the last bin, and (with `rise`) by the rise of the
    /// last bin over the median of the others: each once.
    fn largest(&self, top: usize, rise: bool) -> Vec<usize> {
        let total = |i: usize| self.of(i).iter().map(|&n| u64::from(n)).sum::<u64>();
        let newest = |i: usize| u64::from(self.of(i).last().copied().unwrap_or(0));
        let risen = |i: usize| {
            let v = self.of(i);
            let earlier: Vec<u64> = v[..v.len().saturating_sub(1)]
                .iter()
                .map(|&n| u64::from(n))
                .collect();
            newest(i).saturating_sub(telltale_api::traffic::median(&earlier).unwrap_or(0))
        };
        let mut rankings: Vec<&dyn Fn(usize) -> u64> = vec![&total];
        if rise {
            rankings.push(&newest);
            rankings.push(&risen);
        }
        let mut picked = vec![false; self.seen.len()];
        for rank in rankings {
            let mut order: Vec<(u64, usize)> = (0..self.seen.len()).map(|i| (rank(i), i)).collect();
            // Ties by the order first seen, so an answer is the same every time.
            order.sort_unstable_by_key(|&(n, i)| (std::cmp::Reverse(n), i));
            for &(n, i) in order.iter().take(top) {
                picked[i] |= n > 0;
            }
        }
        (0..self.seen.len()).filter(|&i| picked[i]).collect()
    }

    fn rows(&self, picked: &[usize], text: impl Fn(&K) -> String) -> Vec<TrafficKey> {
        picked
            .iter()
            .map(|&i| TrafficKey {
                key: text(&self.seen[i].0),
                holder_now: self.seen[i].1.clone(),
                counts: self.of(i).iter().map(|&n| u64::from(n)).collect(),
            })
            .collect()
    }
}

/// Where one client of a segment counts.
#[derive(Clone, Copy)]
struct Place {
    /// `None`: not tracked (over the bound, or clients not counted).
    key: Option<usize>,
    /// Its queries belong to the client asked for (every one does when none is).
    wanted: bool,
}

/// One segment's client: by its address, or by the workload that held it at a row's time.
#[derive(Default)]
struct SegClient {
    /// Placed as an address.
    plain: Option<Place>,
    /// Placed as each workload of the address's history.
    held: Vec<Option<Place>>,
}

struct Counter<'a> {
    q: &'a TrafficQuery,
    holders: &'a Holders,
    clients_on: bool,
    all: Vec<u64>,
    totals: Vec<u64>,
    statuses: Vec<u64>,
    clients: Keys<String>,
    names: Keys<Box<[u8]>>,
    seg_clients: Vec<SegClient>,
    /// Name ID of this segment → key + 1; 0: not seen; `u32::MAX`: not tracked.
    seg_names: Vec<u32>,
}

impl Counter<'_> {
    fn place(&mut self, ip: [u8; 16], client_id: usize, ts_s: u64) -> Place {
        let held = self.holders.history.get(&ip).and_then(|v| {
            v.iter()
                .rposition(|(from, to, _)| *from <= ts_s && ts_s < *to)
        });
        if self.seg_clients.len() <= client_id {
            self.seg_clients
                .resize_with(client_id + 1, SegClient::default);
        }
        let c = &self.seg_clients[client_id];
        let known = match held {
            Some(i) => c.held.get(i).copied().flatten(),
            None => c.plain,
        };
        if let Some(p) = known {
            return p;
        }
        // REQ: FLT-017 — the workload that held the address then. Without that, the address: the
        // workload that holds it now is only said as such.
        let (key, holder_now) = match held {
            Some(i) => (self.holders.history[&ip][i].2.clone(), None),
            None => (
                telltale_telemetry::agg::client_text(ip),
                self.holders.now.get(&ip),
            ),
        };
        let wanted = self.q.client.as_ref().is_none_or(|w| *w == key);
        let place = Place {
            key: if self.clients_on && wanted {
                self.clients.at(&key, holder_now.map(String::as_str))
            } else {
                None
            },
            wanted,
        };
        let c = &mut self.seg_clients[client_id];
        match held {
            Some(i) => {
                if c.held.len() <= i {
                    c.held.resize(i + 1, None);
                }
                c.held[i] = Some(place);
            }
            None => c.plain = Some(place),
        }
        place
    }

    fn name(&mut self, dict: &Dictionary, name_id: usize) -> Option<usize> {
        if self.seg_names.len() <= name_id {
            if name_id >= dict.name_count() {
                return None;
            }
            self.seg_names.resize(dict.name_count(), 0);
        }
        match self.seg_names[name_id] {
            0 => {
                let wire: Box<[u8]> = dict.name(name_id)?.into();
                let key = self.names.at(&wire, None);
                self.seg_names[name_id] = key
                    .and_then(|k| u32::try_from(k + 1).ok())
                    .unwrap_or(u32::MAX);
                key
            }
            u32::MAX => None,
            n => Some(n as usize - 1),
        }
    }
}

impl Tally for Counter<'_> {
    fn segment(&mut self, _: &Dictionary) {
        self.seg_clients.clear();
        self.seg_names.clear();
    }

    fn row(&mut self, dict: &Dictionary, r: RowRef) {
        let bins = self.q.bins as usize;
        let Ok(bin) = usize::try_from(r.ts_us.saturating_sub(self.q.from_us) / self.q.bin_us)
        else {
            return;
        };
        if bin >= bins {
            return;
        }
        self.all[bin] += 1;
        if self.clients_on || self.q.client.is_some() {
            let Some(&ip) = dict.clients.get(r.client_id) else {
                return;
            };
            let place = self.place(ip, r.client_id, r.ts_us / 1_000_000);
            if !place.wanted {
                return;
            }
            if let Some(k) = place.key {
                self.clients.add(k, bin);
            }
        }
        self.totals[bin] += 1;
        let status = usize::from(r.status).min(STATUSES - 1);
        self.statuses[status * bins + bin] += 1;
        if self.q.names
            && let Some(k) = self.name(dict, r.name_id)
        {
            self.names.add(k, bin);
        }
    }
}

/// Counts `dirs` for `q`, on the calling thread. At `privacy` 1 and above no names; at 2 and
/// above no clients (the log then holds none that mean anything).
pub(crate) fn count(
    dirs: &[PathBuf],
    q: &TrafficQuery,
    holders: &Holders,
    privacy: u8,
    bounds: Bounds,
) -> Result<TrafficPart, Problem> {
    let mut q = q.clone();
    q.names &= privacy == 0;
    if privacy >= 2 && q.client.is_some() {
        return Err(Problem::new(
            Code::PrivacyLevel,
            format!("the query log's privacy level ({privacy}) hides devices"),
        ));
    }
    let bins = q.bins as usize;
    let mut c = Counter {
        holders,
        clients_on: privacy < 2,
        all: vec![0; bins],
        totals: vec![0; bins],
        statuses: vec![0; STATUSES * bins],
        clients: Keys::new(bins, bounds.clients),
        names: Keys::new(bins, bounds.names),
        seg_clients: Vec::new(),
        seg_names: Vec::new(),
        q: &q,
    };
    let range = ScanRange {
        from_us: q.from_us,
        to_us: q.to_us(),
        names: q.names,
        max_rows: bounds.rows,
        deadline: Instant::now() + bounds.time,
    };
    let done = scan::scan(dirs, &range, &mut c)
        .map_err(|e| Problem::internal(format!("query log: {e}")))?;
    let top = q.top as usize;
    let clients = c.clients.largest(top, q.rise);
    let names = c.names.largest(top, q.rise);
    let statuses = Status::ALL
        .iter()
        .filter_map(|s| {
            let at = *s as usize * bins;
            let counts = c.statuses.get(at..at + bins)?;
            counts
                .iter()
                .any(|&n| n > 0)
                .then(|| (s.label().to_owned(), counts.to_vec()))
        })
        .collect();
    Ok(TrafficPart {
        statuses,
        clients: c.clients.rows(&clients, Clone::clone),
        names: c
            .names
            .rows(&names, |w| telltale_telemetry::event::dotted(w)),
        complete_from_us: done.complete_from_us,
        log_from_us: done.log_from_us,
        stopped: done.cut.map(|c| match c {
            Cut::Rows => format!(
                "stopped after {} logged queries; the oldest were left out",
                bounds.rows
            ),
            Cut::Deadline => format!(
                "stopped after {} s; the oldest were left out",
                bounds.time.as_secs()
            ),
        }),
        keys_capped: c.clients.capped || c.names.capped,
        clients_hidden: privacy >= 2,
        names_hidden: privacy >= 1,
        nodes: Vec::new(),
        all: c.all,
        totals: c.totals,
    })
}

/// The node's one count at a time (a simulation has a slot of its own).
static SLOT: Mutex<()> = Mutex::new(());
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// What a busy node says: a node that asked another tells it from a node that didn't answer.
pub(crate) const BUSY: &str = "this node is already counting the query log for another view";

fn busy() -> Problem {
    Problem::new(Code::Conflict, BUSY)
        .hint("Retry in a few seconds: one such count runs at a time on a node.")
        .retry_after(5)
}

/// The slot if it is free now. (A count that panicked guards nothing but its turn.)
fn free() -> Option<MutexGuard<'static, ()>> {
    match SLOT.try_lock() {
        Ok(g) => Some(g),
        Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

fn slot() -> Result<MutexGuard<'static, ()>, Problem> {
    if let Some(g) = free() {
        return Ok(g);
    }
    if WAITING.fetch_add(1, Ordering::AcqRel) >= MAX_WAITING {
        WAITING.fetch_sub(1, Ordering::AcqRel);
        return Err(busy());
    }
    let until = Instant::now() + SLOT_WAIT;
    let turn = loop {
        std::thread::sleep(Duration::from_millis(50));
        match free() {
            Some(g) => break Ok(g),
            None if Instant::now() >= until => break Err(busy()),
            None => {}
        }
    };
    WAITING.fetch_sub(1, Ordering::AcqRel);
    turn
}

/// One log directory a count reads.
#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub(crate) dir: PathBuf,
    /// The node whose rows these are, and what it is called; `None` for one that comes and goes
    /// (a resolver pod): its short log limits no comparison.
    pub(crate) node: Option<(String, String)>,
}

/// REQ: OBS-050 (ADR-320) — how far the log in each lasting node's directory reaches.
pub(crate) fn reaches(sources: &[Source]) -> Vec<NodeReach> {
    sources
        .iter()
        .filter_map(|s| {
            let (node, label) = s.node.clone()?;
            let (oldest_us, newest_us) = scan::span(&s.dir).ok().flatten()?;
            Some(NodeReach {
                node,
                label,
                oldest_us,
                newest_us,
            })
        })
        .collect()
}

/// [`count`] in the node's one slot, on a thread at background priority (it only uses CPU that
/// DNS doesn't need). Blocks: call it off the runtime's workers.
pub(crate) fn count_in_turn(
    sources: &[Source],
    q: &TrafficQuery,
    holders: impl FnOnce() -> Holders,
    privacy: u8,
) -> Result<TrafficPart, Problem> {
    let _turn = slot()?;
    // Built in turn: requests that are waiting or refused copy no history.
    let holders = holders();
    let dirs: Vec<PathBuf> = sources.iter().map(|s| s.dir.clone()).collect();
    std::thread::scope(|s| {
        s.spawn(|| {
            telltale_net::background_thread();
            let mut part = count(&dirs, q, &holders, privacy, Bounds::default())?;
            part.nodes = reaches(sources);
            Ok(part)
        })
        .join()
        .unwrap_or_else(|_| Err(Problem::internal("the query-log count failed")))
    })
}

/// Tests that count, or hold the slot, take turns: the slot is the process's.
#[cfg(test)]
pub(crate) fn test_turn() -> MutexGuard<'static, ()> {
    static TESTS: Mutex<()> = Mutex::new(());
    TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The slot, held by a test.
#[cfg(test)]
pub(crate) fn hold_slot() -> Result<MutexGuard<'static, ()>, Problem> {
    slot()
}

#[cfg(test)]
#[path = "traffic_tests.rs"]
mod tests;
