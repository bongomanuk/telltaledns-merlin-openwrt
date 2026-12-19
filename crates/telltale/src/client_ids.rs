//! REQ: OBS-001, OBS-004, API-010 (ADR-218) — devices recognized by client ID as devices of the
//! per-device analytics: which `client_ref` is which device key (published to the aggregator at
//! every device-list change), the node's own history of that (`client-refs.json`, read by the
//! restart replay), and the names the API shows for the keys and takes for them.
//!
//! The key is made from the device's name (`telltale_telemetry::client_id::key`), never from an
//! ID; the API shows the name, never the key or an ID. The history file is node-local: never
//! replicated, shipped, backed up or put in a support package; it holds only `client_ref`s, times
//! and keys.
//!
//! REQ: OBS-001, API-010 (ADR-231) — the process holds the same history ([`History`]), and with it
//! names the query log's rows when the API reads them ([`RowNames`]): this node's own rows only, by
//! a row's `client_ref` and time, never at privacy level 2 and above.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use telltale_policy::ClientTable;
use telltale_store::qlog::{ClientPiece, ClientSpans, TooManyPieces};
use telltale_telemetry::client_id::{self, GUARD_US, Span, Spans};

/// The history file, in the data directory.
pub(crate) const FILE: &str = "client-refs.json";
/// The history file's format.
const VERSION: u32 = 1;

/// REQ: OBS-001 (ADR-218) — `(client_ref, key)` of every device in `clients` that the analytics
/// count under a key of its own (an `id:` key, no network wider than one address, a name that can
/// be keyed: `telltale_config::client_id_keyed`, the same check `config check` warns by): the table
/// the aggregator keys by. Empty when none is.
pub(crate) fn refs(clients: &ClientTable) -> Vec<(u32, [u8; 16])> {
    clients
        .clients()
        .iter()
        .enumerate()
        .filter(|(i, _)| clients.client_id_keyed(*i))
        .filter_map(|(i, c)| {
            let r = u32::try_from(i).ok()?.checked_add(1)?;
            Some((r, client_id::key(&c.name)))
        })
        .collect()
}

/// REQ: API-010 (ADR-218) — the devices recognized by client ID in the device list in force, by
/// key and by name (any case).
#[derive(Debug, Default)]
pub(crate) struct Names {
    by_key: HashMap<[u8; 16], String>,
    by_name: HashMap<String, [u8; 16]>,
}

impl Names {
    pub(crate) fn of(clients: &ClientTable) -> Self {
        let mut n = Self::default();
        for (i, c) in clients.clients().iter().enumerate() {
            if clients.client_id_keyed(i) {
                let k = client_id::key(&c.name);
                n.by_key.insert(k, c.name.to_string());
                // The first of two names that differ only by spaces at their ends keeps it.
                n.by_name
                    .entry(c.name.trim().to_ascii_lowercase())
                    .or_insert(k);
            }
        }
        n
    }

    /// The configured name of the device whose key is `key`.
    pub(crate) fn name(&self, key: &[u8; 16]) -> Option<&str> {
        self.by_key.get(key).map(String::as_str)
    }

    /// No device in the list in force has a key.
    pub(crate) fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// The key and configured name of the device named `name` (any case).
    pub(crate) fn device(&self, name: &str) -> Option<([u8; 16], &str)> {
        let k = *self.by_name.get(&name.trim().to_ascii_lowercase())?;
        Some((k, self.name(&k)?))
    }
}

pub(crate) use telltale_api::client_ids::{id_value_refused, is_id_value};

// ---- The history (`client-refs.json`) ----

#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    version: u32,
    /// The latest time the history has recorded (a span's start, a clean stop): a clock behind it
    /// names nothing from then on ([`Spans::record`]).
    #[serde(default)]
    floor_us: u64,
    spans: Vec<SavedSpan>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedSpan {
    from_us: u64,
    to_us: Option<u64>,
    /// `(client_ref, key)`.
    refs: Vec<(u32, Ipv6Addr)>,
}

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

/// A file that doesn't parse is logged once per process.
static BAD_LOGGED: AtomicBool = AtomicBool::new(false);

/// REQ: OBS-004 (ADR-218, condition 7) — the node's history, or `None` without one. A file that
/// doesn't parse, or of another version, is ignored (logged once): the rows it would have named
/// keep their addresses, never a device from today's list (ADR-040).
pub(crate) fn load(data_dir: &Path) -> Option<Spans> {
    load_noting(data_dir, &BAD_LOGGED)
}

/// [`load`], with the flag that says whether a bad file was logged already.
pub(crate) fn load_noting(data_dir: &Path, logged: &AtomicBool) -> Option<Spans> {
    let bytes = std::fs::read(path(data_dir)).ok()?;
    match serde_json::from_slice::<Saved>(&bytes) {
        Ok(s) if s.version == VERSION => Some(Spans::restore(
            s.spans
                .into_iter()
                .map(|x| Span {
                    from_us: x.from_us,
                    to_us: x.to_us,
                    refs: x.refs.into_iter().map(|(r, k)| (r, k.octets())).collect(),
                })
                .collect(),
            s.floor_us,
        )),
        _ => {
            if !logged.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    file = %path(data_dir).display(),
                    "analytics: the client-ID device history isn't readable; it is started \
                     afresh, and queries logged before now keep their addresses after a restart"
                );
            }
            None
        }
    }
}

/// Writes the history atomically (a temporary file, then a rename); whether it worked.
fn save(data_dir: &Path, spans: &Spans) -> bool {
    let saved = Saved {
        version: VERSION,
        floor_us: spans.floor_us(),
        spans: spans
            .spans()
            .iter()
            .map(|s| SavedSpan {
                from_us: s.from_us,
                to_us: s.to_us,
                refs: s
                    .refs
                    .iter()
                    .map(|(r, k)| (*r, Ipv6Addr::from(*k)))
                    .collect(),
            })
            .collect(),
    };
    let file = path(data_dir);
    let tmp = file.with_extension("json.tmp");
    let r = serde_json::to_vec(&saved)
        .map_err(std::io::Error::other)
        .and_then(|b| std::fs::write(&tmp, b))
        .and_then(|()| std::fs::rename(&tmp, &file));
    if let Err(e) = &r {
        tracing::warn!(
            "analytics: the client-ID device history wasn't saved to {}: {e}",
            file.display()
        );
    }
    r.is_ok()
}

/// REQ: OBS-004 (ADR-218, ADR-231) — what the history is now: the process's own copy, and the file only
/// while the process holds none (at start).
fn current(history: &History, data_dir: &Path) -> Option<Spans> {
    match history.spans.load_full() {
        Some(held) => Some((*held).clone()),
        None => load(data_dir),
    }
}

/// REQ: OBS-004 (ADR-218, ADR-231) — `spans` is the history from now on: the process holds it, and
/// the file is written whole when `write` says so or an earlier write failed (so a failed write
/// leaves the file behind, never the names, and the next call catches it up).
fn keep(history: &History, data_dir: &Path, spans: Spans, write: bool) {
    let write = write || history.unsaved.load(Ordering::Relaxed);
    if write {
        let saved = save(data_dir, &spans);
        history.unsaved.store(!saved, Ordering::Relaxed);
    }
    history.spans.store(Some(Arc::new(spans)));
}

/// REQ: OBS-004 (ADR-218, condition 7; ADR-231) — the device list in force from `at_us` on (a start, a
/// reload): a span is added when it differs from the last, the history is pruned to what the
/// query log keeps (`retention_days`) and to [`client_id::MAX_SPANS`], held by the process (`history`)
/// and written. The history is taken from the process's own copy; the file is read only while the
/// process holds none. The file is written when the list changed, a span was pruned, the file is
/// missing, or an earlier write failed. Nothing is written while no device ever had an `id:` key. A
/// clock behind what the history recorded names nothing from `at_us` on ([`Spans::record`]).
pub(crate) fn record_change(
    history: &History,
    data_dir: &Path,
    at_us: u64,
    refs: Vec<(u32, [u8; 16])>,
    retention_days: u32,
) {
    let had = path(data_dir).exists();
    if !had && refs.is_empty() && history.spans.load().is_none() {
        return;
    }
    let mut spans = current(history, data_dir).unwrap_or_default();
    let added = spans.record(at_us, refs);
    let before = spans.spans().len();
    spans.prune(at_us.saturating_sub(u64::from(retention_days).saturating_mul(86_400_000_000)));
    let pruned = spans.spans().len() != before;
    keep(history, data_dir, spans, added || pruned || !had);
}

/// REQ: OBS-004 (ADR-218; ADR-231) — a clean stop at `at_us`: the span in force ends there.
pub(crate) fn record_stop(history: &History, data_dir: &Path, at_us: u64) {
    if let Some(mut spans) = current(history, data_dir) {
        spans.close(at_us);
        keep(history, data_dir, spans, true);
    }
}

/// REQ: OBS-004 (ADR-218, ADR-040; ADR-231) — a reload: the pipeline takes the new policy, then the
/// device list in force is recorded in the history. The time is taken before the pipeline swaps the
/// list in, so the history's span starts no later than the analytics' (which take theirs inside
/// `Pipeline::reload`, after its wait for the aggregates). A row identified under the old list in the
/// interval between the two stamps (the length of that wait) is read through the new span, and the
/// one-second guard of [`Spans::key_at`] leaves it unnamed where the two lists give different keys.
pub(crate) fn apply_reload(
    pipeline: &crate::pipeline::Pipeline,
    history: &History,
    data_dir: &Path,
    retention_days: u32,
    router: Arc<telltale_upstream::Router>,
    policy: crate::pipeline::Policy,
) {
    let at_us = pipeline.telemetry.ts_us(std::time::Instant::now());
    pipeline.reload(router, policy);
    record_change(
        history,
        data_dir,
        at_us,
        refs(&pipeline.current().policy.clients),
        retention_days,
    );
}

/// REQ: OBS-001, OBS-004 (ADR-218) — the node's client-ID history as the process holds it: what
/// names this node's own query-log rows when they are read.
#[derive(Debug, Default)]
pub(crate) struct History {
    spans: ArcSwapOption<Spans>,
    /// The file is behind what this process holds (a write failed): the next call writes it whole.
    unsaved: AtomicBool,
}

impl History {
    /// The history, or `None` while there is none (no device ever had an `id:` key here).
    pub(crate) fn spans(&self) -> Option<Arc<Spans>> {
        self.spans.load_full()
    }
}

/// REQ: OBS-001, API-010 (ADR-218) — the device a query-log row names: `client_ref` at the row's
/// time through the node's history, then the device's current name.
#[derive(Debug)]
pub(crate) struct RowNames {
    spans: Arc<Spans>,
    names: Names,
}

impl RowNames {
    /// What names this node's own rows now: `None` at privacy level 2 and above, without a history
    /// or without a device that has a key in the list in force.
    pub(crate) fn of(history: &History, clients: &ClientTable, privacy_level: u8) -> Option<Self> {
        Self::with(history, Names::of(clients), privacy_level)
    }

    /// [`Self::of`] with the names of the list in force already built: a search by a device's name
    /// reads the list and the history once, so the filter and the rows it names agree (REQ: OBS-003,
    /// ADR-301).
    pub(crate) fn with(history: &History, names: Names, privacy_level: u8) -> Option<Self> {
        // REQ: OBS-003, OBS-009 (ADR-231) — at level 2 and above a row holds no client: none is named.
        if privacy_level >= 2 {
            return None;
        }
        let spans = history.spans().filter(|s| s.any())?;
        (!names.is_empty()).then_some(Self { spans, names })
    }

    /// REQ: OBS-003 (ADR-301) — the span filter of a search by the name of a device recognized by
    /// client ID (any case, spaces at its ends dropped): what this history names as that device, in
    /// the pieces that meet the time range (`to_us` 0 is no end). Empty (it matches no row) at a
    /// name that is no keyed device of the list.
    pub(crate) fn device_spans(
        &self,
        name: &str,
        (from_us, to_us): (u64, u64),
    ) -> Result<ClientSpans, TooManyPieces> {
        let Some((key, _)) = self.names.device(name) else {
            return ClientSpans::new(Vec::new());
        };
        let mut pieces = pieces_of(&self.spans, &key)?;
        // The filter's own range: `to_us` 0 is no end.
        let to_us = if to_us == 0 { u64::MAX } else { to_us };
        pieces.retain(|p| p.to_us >= from_us && p.from_us <= to_us);
        ClientSpans::new(pieces)
    }

    /// The configured name of the device `client_ref` was at `ts_us`.
    pub(crate) fn name(&self, client_ref: u32, ts_us: u64) -> Option<&str> {
        let key = self.spans.key_at(client_ref, ts_us)?;
        self.names.name(&key)
    }
}

/// REQ: OBS-003 (ADR-301) — the stretches of time in which `spans` gives some `client_ref` the key
/// `key`: exactly the `(client_ref, time)` pairs where [`Spans::key_at`] answers `Some(key)`, as
/// closed ranges. Per span and per device of the span with that key: from the span's start to just
/// before the next span's start, or to its clean stop if that comes first (none before the first
/// span, none between a clean stop and the next start); and with the guard of `key_at` cut out
/// (across a boundary whose earlier span has no clean stop and where the device's key on the other
/// side differs, the later piece starts [`GUARD_US`] after the change and the earlier one ends
/// [`GUARD_US`] before it; a stretch shorter than that gives none).
///
/// More than `MAX_RAW` pieces (a hand-made history) is refused as too many: nothing is ever cut.
pub(crate) fn pieces_of(spans: &Spans, key: &[u8; 16]) -> Result<Vec<ClientPiece>, TooManyPieces> {
    /// Far above what a history this node wrote can give (256 spans, a handful of devices each).
    const MAX_RAW: usize = 65_536;
    let all = spans.spans();
    let mut out = Vec::new();
    for (i, s) in all.iter().enumerate() {
        let prev = i.checked_sub(1).and_then(|j| all.get(j));
        let next = all.get(i + 1);
        for (cr, k) in &s.refs {
            if k != key || *cr == 0 {
                continue;
            }
            let mut from = s.from_us;
            // A running process's earlier span is still open at the change: the first second after it
            // names nothing where its key for this device differs.
            if prev.is_some_and(|p| p.to_us.is_none() && p.key(*cr) != Some(*key)) {
                from = from.saturating_add(GUARD_US);
            }
            let mut to = u64::MAX;
            if let Some(n) = next {
                to = n.from_us.saturating_sub(1);
                if s.to_us.is_none() && n.key(*cr) != Some(*key) {
                    // The second before the next change names nothing either; the change itself is
                    // within a guard of the start when the next span starts earlier than that.
                    match n.from_us.checked_sub(GUARD_US) {
                        Some(end) => to = to.min(end),
                        None => continue,
                    }
                }
            }
            if let Some(stop) = s.to_us {
                to = to.min(stop);
            }
            if from <= to {
                out.push(ClientPiece {
                    client_ref: *cr,
                    from_us: from,
                    to_us: to,
                });
                if out.len() > MAX_RAW {
                    return Err(TooManyPieces(out.len()));
                }
            }
        }
    }
    Ok(out)
}

/// Microseconds since the Unix epoch, now.
pub(crate) fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(toml: &str) -> ClientTable {
        let cfg = telltale_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        ClientTable::from_config(&cfg)
    }

    /// The span filter of a search by `name` over all time, as the backend builds it.
    fn device_spans(
        h: &History,
        t: &ClientTable,
        level: u8,
        name: &str,
    ) -> Result<ClientSpans, TooManyPieces> {
        RowNames::of(h, t, level).map_or_else(
            || ClientSpans::new(Vec::new()),
            |r| r.device_spans(name, (0, u64::MAX)),
        )
    }

    const DEVICES: &str = r#"
[[client]]
name = "tv"
match = ["10.0.0.20"]

[[client]]
name = "Phone-A"
match = ["id:fake-alpha-1"]

[[client]]
name = "laptop"
match = ["10.0.0.30", "id:fake-gamma-3"]
"#;

    // REQ: OBS-001, API-010 (ADR-218) — the devices with an `id:` key, and only they, get a key,
    // by their configured index + 1; names are found in any case and give back the configured one.
    #[test]
    fn obs_001_devices_with_an_id_have_keys_by_index_and_name() {
        let t = table(DEVICES);
        assert_eq!(
            refs(&t),
            vec![
                (2, client_id::key("phone-a")),
                (3, client_id::key("laptop"))
            ]
        );
        let n = Names::of(&t);
        assert_eq!(
            n.device("PHONE-a"),
            Some((client_id::key("phone-a"), "Phone-A"))
        );
        assert_eq!(n.name(&client_id::key("laptop")), Some("laptop"));
        assert_eq!(n.device("tv"), None, "no ID: its address is its key");
        assert_eq!(
            refs(&table(
                "[[client]]\nname = \"tv\"\nmatch = [\"10.0.0.20\"]\n"
            )),
            Vec::new()
        );
    }

    // REQ: OBS-004 (ADR-218, condition 7) — the history is written atomically, only when there is
    // something to keep, grows a span only when the list changes, ends the span in force at a clean
    // stop, and keeps nothing older than the query log's retention.
    #[test]
    fn obs_004_history_file_follows_the_device_list() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        record_change(&h, d, 1_000, Vec::new(), 30);
        assert!(!path(d).exists(), "no device with an ID: no file");
        let a = vec![(1, client_id::key("phone-a"))];
        record_change(&h, d, 2_000, a.clone(), 30);
        record_change(&h, d, 3_000, a.clone(), 30);
        assert_eq!(load(d).unwrap().spans().len(), 1, "unchanged list");
        record_change(&h, d, 4_000, vec![(1, client_id::key("phone-b"))], 30);
        record_stop(&h, d, 5_000);
        let s = load(d).unwrap();
        assert_eq!(s.spans().len(), 2);
        assert_eq!(s.spans()[1].to_us, Some(5_000));
        assert!(!d.join("client-refs.json.tmp").exists());
        // Only refs, times and keys: nothing else is in the file.
        let text = std::fs::read_to_string(path(d)).unwrap();
        assert!(!text.contains("phone"), "{text}");
        // Days later, the old spans fall out with the query log's retention (1 day here).
        let later = 4_000 + 3 * 86_400_000_000;
        record_change(&h, d, later, a, 1);
        let s = load(d).unwrap();
        assert_eq!(s.spans().len(), 1, "{s:?}");
        assert_eq!(s.spans()[0].from_us, later);
    }

    // REQ: OBS-001 (ADR-218) — a device that also has a network wider than one address in its
    // `match` isn't keyed: every host of the network is its own row in the analytics, as before
    // (one key would make the whole network one row). A single-host network doesn't count.
    #[test]
    fn obs_001_a_device_with_an_id_and_a_network_keeps_its_addresses() {
        let t = table(
            r#"
[[client]]
name = "office"
match = ["10.0.5.0/24", "id:fake-office-1"]

[[client]]
name = "desk"
match = ["10.0.6.7/32", "id:fake-desk-1"]

[[client]]
name = "lab"
match = ["fd00:0:0:5::/64", "id:fake-lab-1"]
"#,
        );
        assert_eq!(refs(&t), vec![(2, client_id::key("desk"))]);
        let n = Names::of(&t);
        assert_eq!(n.device("office"), None);
        assert_eq!(n.device("lab"), None);
        assert_eq!(n.device("desk").map(|(_, name)| name), Some("desk"));
    }

    // REQ: OBS-004 (ADR-218, condition 7) — the history is replaced whole or not at all: when the
    // new one can't be written (here the temporary file's place is taken), the old one stays as it
    // was, readable, and names what it named.
    #[test]
    fn obs_004_history_is_replaced_whole_or_not_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        let (a, b) = (client_id::key("phone-a"), client_id::key("phone-b"));
        record_change(&h, d, 1_000_000, vec![(1, a)], 30);
        let before = std::fs::read(path(d)).unwrap();
        std::fs::create_dir(d.join("client-refs.json.tmp")).unwrap();
        record_change(&h, d, 2_000_000, vec![(1, b)], 30);
        assert_eq!(std::fs::read(path(d)).unwrap(), before);
        assert_eq!(load(d).unwrap().key_at(1, 3_000_000), Some(a));
    }

    // REQ: OBS-004 (ADR-218, condition 7) — the history file keeps at most 256 spans, the newest.
    #[test]
    fn obs_004_history_keeps_at_most_256_spans() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        for i in 0..300_u64 {
            let k = client_id::key(if i % 2 == 0 { "phone-a" } else { "phone-b" });
            record_change(&h, d, 1_000_000 * (i + 1), vec![(1, k)], 30);
        }
        let s = load(d).unwrap();
        assert_eq!(s.spans().len(), client_id::MAX_SPANS);
        assert_eq!(s.spans()[0].from_us, 1_000_000 * 45);
    }

    // REQ: OBS-004 (ADR-218, condition 7) — a history file that can't be read is said once in the
    // log, however often it is read (each start, each reload), and names nothing.
    #[test]
    fn obs_004_an_unreadable_history_is_logged_once() {
        use tracing_subscriber::layer::SubscriberExt as _;
        #[derive(Clone, Default)]
        struct Warnings(std::sync::Arc<std::sync::Mutex<u32>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
            fn on_event(
                &self,
                e: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *e.metadata().level() == tracing::Level::WARN
                    && let Ok(mut n) = self.0.lock()
                {
                    *n += 1;
                }
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(path(tmp.path()), "{not json").unwrap();
        let seen = Warnings::default();
        let flag = AtomicBool::new(false);
        let loads: Vec<bool> = tracing::subscriber::with_default(
            tracing_subscriber::registry().with(seen.clone()),
            || {
                (0..3)
                    .map(|_| load_noting(tmp.path(), &flag).is_none())
                    .collect()
            },
        );
        assert_eq!(loads, [true, true, true]);
        assert_eq!(*seen.0.lock().unwrap(), 1);
    }

    // REQ: OBS-004 (ADR-218, ADR-040) — a clock behind what the history has recorded (a start with
    // a stale clock, before NTP) can't tell the rows it is about to log from the previous run's:
    // from that time on, the history names no device (the rows keep their addresses) until the clock
    // is past everything recorded. What was recorded before that time is kept.
    #[test]
    fn obs_004_history_behind_the_clock_falls_back_to_the_address() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let history = History::default();
        let (a, b) = (client_id::key("phone-a"), client_id::key("phone-b"));
        record_change(&history, d, 1_000_000_000, vec![(1, a)], 30);
        record_stop(&history, d, 2_000_000_000);
        // The next start's clock is behind the clean stop, and the device list changed.
        record_change(&history, d, 1_500_000_000, vec![(1, b)], 30);
        let s = load(d).unwrap();
        assert_eq!(
            s.key_at(1, 1_200_000_000),
            Some(a),
            "recorded before that time"
        );
        assert_eq!(
            s.key_at(1, 1_800_000_000),
            None,
            "the previous run's rows after it"
        );
        assert_eq!(s.key_at(1, 2_500_000_000), None);
        // Once the clock is past everything recorded, the list in force counts again.
        record_change(&history, d, 3_000_000_000, vec![(1, b)], 30);
        let s = load(d).unwrap();
        assert_eq!(s.key_at(1, 3_100_000_000), Some(b));
        assert_eq!(s.key_at(1, 2_500_000_000), None);
        // No clean stop this time (a crash), and a clock behind the last span's start.
        record_change(&history, d, 2_900_000_000, vec![(1, a)], 30);
        let s = load(d).unwrap();
        assert_eq!(s.key_at(1, 3_100_000_000), None, "{s:?}");
        assert_eq!(s.key_at(1, 1_200_000_000), Some(a));
    }

    // REQ: OBS-004 (ADR-218, condition 7) — a write that fails leaves the file behind what the
    // process holds, never the process: the handle names right at once, and the next call writes the
    // whole history even when the device list didn't change (else the file stays stale for the run).
    #[test]
    fn obs_004_a_failed_save_keeps_naming_right_and_the_next_save_writes_the_whole_history() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        let (a, b) = (client_id::key("phone-a"), client_id::key("phone-b"));
        record_change(&h, d, 1_000_000, vec![(1, a)], 30);
        std::fs::create_dir(d.join("client-refs.json.tmp")).unwrap();
        record_change(&h, d, 10_000_000, vec![(1, b)], 30);
        assert_eq!(load(d).unwrap().spans().len(), 1, "the file is behind");
        let held = h.spans().expect("the process holds the history");
        assert_eq!(held.spans().len(), 2);
        assert_eq!(held.key_at(1, 5_000_000), Some(a));
        assert_eq!(held.key_at(1, 15_000_000), Some(b));
        // The way is clear, the list is the same: the whole history is written.
        std::fs::remove_dir(d.join("client-refs.json.tmp")).unwrap();
        record_change(&h, d, 20_000_000, vec![(1, b)], 30);
        let file = load(d).unwrap();
        assert_eq!(file.spans().len(), 2, "{file:?}");
        assert_eq!(file.key_at(1, 5_000_000), Some(a));
        assert_eq!(file.key_at(1, 15_000_000), Some(b));
        // And nothing is written while nothing is behind (a write would fail here, and say so).
        std::fs::create_dir(d.join("client-refs.json.tmp")).unwrap();
        record_change(&h, d, 30_000_000, vec![(1, b)], 30);
        assert!(
            !h.unsaved.load(Ordering::Relaxed),
            "an unchanged list wrote the file again"
        );
    }

    // REQ: OBS-004 (ADR-218, ADR-040) — the history's span starts no later than the analytics': a
    // reload takes its time before the pipeline swaps the new list in, as the analytics do, so a row
    // logged between the two is never read through the old list. Another thread holds the aggregates
    // (a reload takes them before it stamps the analytics' span) for 100 ms.
    #[test]
    fn obs_004_the_history_span_starts_no_later_than_the_analytics_span() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        let cache = Arc::new(telltale_cache::Cache::new(
            telltale_cache::CachePolicy::default(),
        ));
        let pipeline = crate::pipeline::Pipeline::new(
            crate::pipeline::Settings::default(),
            cache,
            Arc::new(telltale_upstream::Router::default()),
            crate::pipeline::Policy::default(),
        );
        let cfg = telltale_config::Loader::new()
            .toml_str("t.toml", DEVICES)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let policy = crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default())
        };
        let hub = Arc::clone(&pipeline.telemetry);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _aggregates = hub.aggregates();
            held_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        held_rx.recv().unwrap();
        apply_reload(
            &pipeline,
            &h,
            d,
            30,
            Arc::new(telltale_upstream::Router::default()),
            policy,
        );
        holder.join().unwrap();
        let ours = load(d).unwrap().spans().last().unwrap().from_us;
        let live = pipeline
            .telemetry
            .client_ids()
            .expect("the analytics keyed the devices");
        let theirs = live.spans().last().unwrap().from_us;
        assert!(
            ours <= theirs,
            "the history's span starts at {ours}, the analytics' at {theirs}"
        );
        assert!(
            theirs - ours >= 40_000,
            "the time was taken before the reload waited for the aggregates ({ours} against {theirs})"
        );
        assert_eq!(h.spans().unwrap().spans().last().unwrap().from_us, ours);
    }

    // REQ: OBS-001, OBS-003, OBS-004, API-010 (ADR-218, ADR-040) — a row is named by its `client_ref`
    // through the history at the row's time, then by the device that key is in the list in force: not
    // before the first span, not after a clean stop, not inside the guard around a change, not for a
    // device no longer in the list; and at privacy level 2 and above nothing is named.
    #[test]
    fn obs_001_row_names_follow_key_at_and_the_current_list() {
        const S: u64 = 1_000_000;
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        let h = History::default();
        let clients = table(DEVICES);
        assert!(RowNames::of(&h, &clients, 0).is_none(), "no history");
        record_change(&h, d, 100 * S, refs(&clients), 30);
        let n = RowNames::of(&h, &clients, 0).expect("history and a keyed device");
        assert_eq!(n.name(2, 50 * S), None, "before the first span");
        assert_eq!(
            n.name(2, 200 * S),
            Some("Phone-A"),
            "the name as configured"
        );
        assert_eq!(n.name(3, 200 * S), Some("laptop"));
        assert_eq!(
            n.name(1, 200 * S),
            None,
            "a device without an ID is named by address"
        );
        assert_eq!(n.name(0, 200 * S), None, "no device recognized");
        assert!(
            RowNames::of(&h, &clients, 1).is_some(),
            "level 1 keeps client_ref"
        );
        assert!(RowNames::of(&h, &clients, 2).is_none(), "level 2");
        assert!(RowNames::of(&h, &clients, 3).is_none(), "level 3");
        // Two devices swap places: each side of the change is named by its own list, and the second
        // around the change by neither.
        record_change(
            &h,
            d,
            300 * S,
            vec![
                (2, client_id::key("laptop")),
                (3, client_id::key("phone-a")),
            ],
            30,
        );
        let n = RowNames::of(&h, &clients, 0).unwrap();
        assert_eq!(
            n.name(2, 200 * S),
            Some("Phone-A"),
            "the old list before the change"
        );
        assert_eq!(
            n.name(2, 300 * S + 500_000),
            None,
            "inside the guard, after"
        );
        assert_eq!(
            n.name(2, 299 * S + 500_000),
            None,
            "inside the guard, before"
        );
        assert_eq!(n.name(2, 302 * S), Some("laptop"), "the new list after it");
        assert_eq!(n.name(3, 302 * S), Some("Phone-A"));
        // A device taken out of the configuration: its old rows name nothing (a key no device has).
        let without =
            table("[[client]]\nname = \"laptop\"\nmatch = [\"10.0.0.30\", \"id:fake-gamma-3\"]\n");
        let n = RowNames::of(&h, &without, 0).unwrap();
        assert_eq!(n.name(2, 302 * S), Some("laptop"));
        assert_eq!(n.name(3, 302 * S), None, "Phone-A is gone");
        assert!(
            RowNames::of(
                &h,
                &table("[[client]]\nname = \"tv\"\nmatch = [\"10.0.0.20\"]\n"),
                0
            )
            .is_none(),
            "no device with an ID in the list in force"
        );
        // A clean stop ends the span in force: later rows are named by nothing.
        record_stop(&h, d, 400 * S);
        let n = RowNames::of(&h, &clients, 0).unwrap();
        assert_eq!(n.name(2, 399 * S), Some("laptop"));
        assert_eq!(n.name(2, 401 * S), None, "after a clean stop");
    }

    /// A small deterministic generator (no dependency).
    fn next(x: &mut u64) -> u64 {
        *x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *x >> 33
    }

    fn keys() -> [[u8; 16]; 3] {
        [
            client_id::key("phone-a"),
            client_id::key("phone-b"),
            client_id::key("laptop"),
        ]
    }

    /// Whether `(cr, ts)` is in one of `pieces`, by a scan.
    fn in_pieces(pieces: &[ClientPiece], cr: u32, ts: u64) -> bool {
        pieces
            .iter()
            .any(|p| p.client_ref == cr && p.from_us <= ts && ts <= p.to_us)
    }

    // REQ: OBS-001, OBS-003 (ADR-301) — the pieces of a key are exactly where `key_at` answers that
    // key: on random histories (starts closer than the guard, clean stops, devices that appear, go
    // and change key), at every boundary and a second around it, for every device and key.
    #[test]
    fn obs_001_pieces_of_a_key_match_key_at_everywhere() {
        let ks = keys();
        let mut x = 11;
        for round in 0..400 {
            let mut raw = Vec::new();
            let mut at = next(&mut x) % 3_000_000;
            for _ in 0..=(next(&mut x) % 6) {
                at += 1 + next(&mut x) % 3_500_000;
                let mut refs = Vec::new();
                for cr in 1..=4u32 {
                    if !next(&mut x).is_multiple_of(3) {
                        refs.push((cr, ks[usize::try_from(next(&mut x) % 3).unwrap()]));
                    }
                }
                let to_us = next(&mut x)
                    .is_multiple_of(4)
                    .then(|| at + next(&mut x) % 5_000_000);
                raw.push(Span {
                    from_us: at,
                    to_us,
                    refs,
                });
            }
            let spans = Spans::restore(raw, 0);
            let mut times = vec![0, u64::MAX];
            for s in spans.spans() {
                for t in [Some(s.from_us), s.to_us].into_iter().flatten() {
                    for d in [0, 1, GUARD_US - 1, GUARD_US, GUARD_US + 1, 2 * GUARD_US] {
                        times.push(t.saturating_add(d));
                        times.push(t.saturating_sub(d));
                    }
                }
            }
            for key in &ks {
                let pieces = pieces_of(&spans, key).unwrap();
                for cr in 0..=5u32 {
                    for &ts in &times {
                        assert_eq!(
                            in_pieces(&pieces, cr, ts),
                            spans.key_at(cr, ts) == Some(*key),
                            "round {round}: client_ref {cr} at {ts}: {spans:?} -> {pieces:?}"
                        );
                    }
                }
                // The merged filter says the same.
                let f = ClientSpans::new(pieces).unwrap();
                for cr in 0..=5u32 {
                    for &ts in &times {
                        assert_eq!(f.contains(cr, ts), spans.key_at(cr, ts) == Some(*key));
                    }
                }
            }
        }
    }

    // REQ: OBS-001, OBS-003 (ADR-301) — the pieces follow the list in force: a device that keeps its
    // key across a change is one stretch, a change of key or of the device's number splits it with
    // a second cut out on each side of a running process's change, a clean stop and a later start
    // leave a gap with no guard, a device that is gone ends its stretch; and the name rules:
    // other case and spaces at its ends find the device, a device without a key, an unknown name
    // and privacy level 2 give no piece, and without a history nothing is named.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn obs_001_pieces_follow_the_list_in_force_and_the_name_rules() {
        const S: u64 = 1_000_000;
        let (a, b) = (client_id::key("phone-a"), client_id::key("phone-b"));
        let spans = Spans::restore(
            vec![
                Span {
                    from_us: 100 * S,
                    to_us: None,
                    refs: vec![(1, a), (2, b)],
                },
                // The list changed in a running process: phone-a keeps its number, phone-b goes.
                Span {
                    from_us: 200 * S,
                    to_us: Some(300 * S),
                    refs: vec![(1, a)],
                },
                // A restart after a clean stop: phone-a is number 2 now.
                Span {
                    from_us: 400 * S,
                    to_us: None,
                    refs: vec![(2, a)],
                },
            ],
            0,
        );
        let piece = |client_ref, from, to| ClientPiece {
            client_ref,
            from_us: from,
            to_us: to,
        };
        let pa = pieces_of(&spans, &a).unwrap();
        assert_eq!(
            pa,
            vec![
                // Same key across the running change: one stretch each side, no guard.
                piece(1, 100 * S, 199 * S + (S - 1)),
                // Stops cleanly at 300 s.
                piece(1, 200 * S, 300 * S),
                // After the stop: no guard (the earlier span ended cleanly), until the end of time.
                piece(2, 400 * S, u64::MAX),
            ]
        );
        // phone-b: the running change at 200 s ends it, with a second cut off before the change.
        assert_eq!(
            pieces_of(&spans, &b).unwrap(),
            vec![piece(2, 100 * S, 199 * S)]
        );
        // A device that appears at a running change: its first second names nothing.
        let later = Spans::restore(
            vec![
                Span {
                    from_us: 10 * S,
                    to_us: None,
                    refs: vec![(1, a)],
                },
                Span {
                    from_us: 20 * S,
                    to_us: None,
                    refs: vec![(1, a), (2, b)],
                },
            ],
            0,
        );
        assert_eq!(
            pieces_of(&later, &b).unwrap(),
            vec![piece(2, 21 * S, u64::MAX)]
        );
        // Two changes within a second: the stretch between them is shorter than two guards.
        let quick = Spans::restore(
            vec![
                Span {
                    from_us: 10 * S,
                    to_us: None,
                    refs: vec![(1, b)],
                },
                Span {
                    from_us: 20 * S,
                    to_us: None,
                    refs: vec![(1, a)],
                },
                Span {
                    from_us: 20 * S + 500_000,
                    to_us: None,
                    refs: vec![(1, b)],
                },
            ],
            0,
        );
        assert_eq!(
            pieces_of(&quick, &a).unwrap(),
            Vec::new(),
            "half a second between two changes is inside both guards"
        );
        // The pieces are what `key_at` says at the edges.
        assert_eq!(spans.key_at(1, 100 * S), Some(a));
        assert_eq!(spans.key_at(1, 301 * S), None);

        // The names: through the list in force and the history.
        let t = table(DEVICES);
        let h = History::default();
        let tmp = tempfile::tempdir().unwrap();
        // No history: no piece.
        assert!(device_spans(&h, &t, 0, "Phone-A").unwrap().is_empty());
        record_change(
            &h,
            tmp.path(),
            100 * S,
            vec![
                (2, client_id::key("phone-a")),
                (3, client_id::key("laptop")),
            ],
            30,
        );
        let want = vec![piece(2, 100 * S, u64::MAX)];
        for name in ["Phone-A", "phone-a", "  PHONE-a  "] {
            assert_eq!(
                device_spans(&h, &t, 0, name).unwrap().pieces(),
                want,
                "{name:?}"
            );
        }
        // Only the pieces that meet the time range are carried: a shorter range is how a history
        // with more pieces than a search can carry is searched.
        let rows = RowNames::of(&h, &t, 0).unwrap();
        assert!(
            rows.device_spans("phone-a", (0, 99 * S))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            rows.device_spans("phone-a", (200 * S, u64::MAX))
                .unwrap()
                .pieces(),
            want
        );
        assert!(device_spans(&h, &t, 0, "tv").unwrap().is_empty(), "no ID");
        assert!(device_spans(&h, &t, 0, "nobody").unwrap().is_empty());
        assert!(device_spans(&h, &t, 0, "10.0.0.20").unwrap().is_empty());
        assert!(!device_spans(&h, &t, 1, "phone-a").unwrap().is_empty());
        assert!(device_spans(&h, &t, 2, "phone-a").unwrap().is_empty());
        assert!(device_spans(&h, &t, 3, "phone-a").unwrap().is_empty());
        // A device whose name is not in the list in force is not found (the old name's rows stay
        // unnamed), though the history still holds its key.
        let renamed = table(
            "[[client]]\nname = \"tv\"\nmatch = [\"10.0.0.20\"]\n\n[[client]]\nname = \"Phone-C\"\nmatch = [\"id:fake-alpha-1\"]\n",
        );
        assert!(device_spans(&h, &renamed, 0, "phone-a").unwrap().is_empty());
    }

    // REQ: OBS-003 (ADR-301) — a history that gives a device more pieces than a search can carry is
    // an error with the count, never a shortened list.
    #[test]
    fn obs_003_a_history_with_more_pieces_than_the_bound_gives_a_clear_error() {
        let (a, b) = (client_id::key("phone-a"), client_id::key("phone-b"));
        // 256 spans, alternating keys for one number: at most 256 pieces, fine.
        let spans = Spans::restore(
            (0..256u64)
                .map(|i| Span {
                    from_us: (i + 1) * 10_000_000,
                    to_us: None,
                    refs: vec![(1, if i % 2 == 0 { a } else { b })],
                })
                .collect(),
            0,
        );
        assert_eq!(
            ClientSpans::new(pieces_of(&spans, &a).unwrap())
                .unwrap()
                .pieces()
                .len(),
            128
        );
        // A hand-made file with a device number per span, 2,000 pieces apart: refused.
        let many = Spans::restore(
            vec![Span {
                from_us: 1,
                to_us: None,
                refs: (1..=2_000u32).map(|r| (r, a)).collect(),
            }],
            0,
        );
        let pieces = pieces_of(&many, &a).unwrap();
        assert_eq!(pieces.len(), 2_000);
        assert_eq!(
            ClientSpans::new(pieces).unwrap_err(),
            TooManyPieces(2_000),
            "the count is told, nothing is cut"
        );
    }
}
