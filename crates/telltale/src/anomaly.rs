//! The device anomaly engine in the server (REQ: OBS-013; `spec/06` §7.1, ADR-043): fed by the
//! aggregator thread through a telemetry [`Sink`], persisted to `<data_dir>/anomaly.json` every
//! hour and on shutdown, so a restart (or a pod reschedule with its volume) keeps each device's
//! learned baseline instead of starting the learning period over. Never on the query path;
//! a failure to load or save only costs history, never answers.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

type AnomalyHook = Arc<dyn Fn(&Finding) + Send + Sync>;

struct AnomalyHookSlot(OnceLock<AnomalyHook>);

impl std::fmt::Debug for AnomalyHookSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AnomalyHookSlot")
            .field(&self.0.get().is_some())
            .finish()
    }
}

use telltale_config::{AnomalyKind, AnomalySensitivity, Cidr, Config};
use telltale_telemetry::anomaly::{
    Engine, Finding, Kind, MuteTable, PairRhythm, RHYTHM_BINS, Relearned, Sensitivity, Settings,
};
use telltale_telemetry::event::Record;
use telltale_telemetry::ring::Sink;
use tracing::{info, warn};

/// How often the state is written.
const SAVE_EVERY: Duration = Duration::from_secs(3600);

/// The engine, shared by the aggregator sink and the API.
#[derive(Debug)]
pub(crate) struct Anomalies {
    engine: Mutex<Engine>,
    path: PathBuf,
    /// REQ: OBS-049 — one save at a time: the aggregator's and a relearn's share one temporary
    /// file, and the later state must be the one that stays.
    saving: Mutex<()>,
    /// REQ: OBS-010 (T59.2, ADR-292) — non-blocking event sink fan-out hook for new findings.
    hook: AnomalyHookSlot,
}

fn settings(cfg: &Config) -> Settings {
    let a = &cfg.telemetry.anomaly;
    Settings {
        learning_days: a.learning_days,
        sensitivity: match a.sensitivity {
            AnomalySensitivity::Low => Sensitivity::Low,
            AnomalySensitivity::Normal => Sensitivity::Normal,
            AnomalySensitivity::High => Sensitivity::High,
        },
        max_clients: usize::try_from(a.max_clients).unwrap_or(usize::MAX),
        ignore_domains: a
            .ignore_domains
            .iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect(),
        nxdomain_per_minute: a.nxdomain_per_minute.max(1),
        nxdomain_percent: a.nxdomain_percent.min(100),
        // REQ: OBS-047 (ADR-305) — the floor is clamped as a second net: the validation refuses
        // more, and no hour has more than 65,535 queries in the engine's count.
        disabled: Kind::mask(
            &a.disabled_kinds
                .iter()
                .map(|k| kind(*k))
                .collect::<Vec<_>>(),
        ),
        volume_floor: a.volume_floor.min(telltale_config::MAX_VOLUME_FLOOR),
    }
}

/// REQ: OBS-047 (ADR-305) — one line for the log: what is switched off and the floor.
fn switches_text(disabled: u16, floor: u32) -> String {
    let off: Vec<&str> = Kind::ALL
        .iter()
        .filter(|k| Kind::mask(&[**k]) & disabled != 0)
        .map(|k| k.label())
        .collect();
    let kinds = if off.is_empty() {
        "none".to_owned()
    } else {
        off.join(", ")
    };
    format!("anomaly detectors switched off: {kinds}; volume floor: {floor}")
}

/// REQ: OBS-038 (ADR-161) — a mute's kind, as the engine names it.
const fn kind(k: AnomalyKind) -> Kind {
    match k {
        AnomalyKind::RateSpike => Kind::RateSpike,
        AnomalyKind::DomainVolume => Kind::DomainVolume,
        AnomalyKind::Drift => Kind::Drift,
        AnomalyKind::Beacon => Kind::Beacon,
        AnomalyKind::NxdomainStorm => Kind::NxdomainStorm,
        AnomalyKind::Dga => Kind::Dga,
        AnomalyKind::ChattyLoop => Kind::ChattyLoop,
        AnomalyKind::ReverseSweep => Kind::ReverseSweep,
    }
}

/// A network as the engine matches it: the v4-mapped form, the prefix over 128 bits.
fn mapped(c: &Cidr) -> ([u8; 16], u8) {
    match c.addr {
        std::net::IpAddr::V4(a) => (a.to_ipv6_mapped().octets(), 96 + c.prefix),
        std::net::IpAddr::V6(a) => (a.octets(), c.prefix),
    }
}

/// REQ: OBS-038 — the mutes of `cfg`, with device names and groups resolved to networks.
fn mute_table(cfg: &Config) -> MuteTable {
    let mut t = MuteTable::default();
    for m in telltale_config::mute::resolve(cfg) {
        let kinds: Vec<Kind> = m.kinds.iter().map(|k| kind(*k)).collect();
        // REQ: OBS-038, OBS-001 (ADR-218) — a device recognized by client ID is counted under its
        // own key: a mute that names it, or a group it is in, covers that key too.
        let keys = cfg
            .anomaly_mute
            .iter()
            .find(|x| x.name.as_str() == m.name)
            .map(|x| client_id_keys(cfg, x))
            .unwrap_or_default();
        t.add(
            &m.name,
            m.nets
                .iter()
                .map(mapped)
                .chain(keys.into_iter().map(|k| (k, 128))),
            &kinds,
            m.expires_unix,
        );
    }
    t
}

/// The keys of the devices counted under a key of their own (ADR-218) that the mute `m` names, by
/// name or by group.
fn client_id_keys(cfg: &Config, m: &telltale_config::AnomalyMuteConfig) -> Vec<[u8; 16]> {
    cfg.client
        .iter()
        .filter(|c| telltale_config::client_id_keyed(c))
        .filter(|c| {
            m.devices.iter().any(|d| d.eq_ignore_ascii_case(&c.name))
                || c.groups.iter().any(|g| m.groups.iter().any(|x| x == g))
        })
        .map(|c| telltale_telemetry::client_id::key(&c.name))
        .collect()
}

impl Anomalies {
    /// The engine for `cfg`, with saved state when there is some. `None` when disabled or the
    /// query-log privacy level hides names (1 and above: findings name domains and devices,
    /// and the DGA score would read hashed names as random; review 04-04, `spec/06` §7.1).
    pub(crate) fn start(cfg: &Config) -> Option<Arc<Self>> {
        if !cfg.telemetry.anomaly.enabled || cfg.telemetry.qlog.privacy_level >= 1 {
            return None;
        }
        let path = PathBuf::from(cfg.node.data_dir.as_str()).join("anomaly.json");
        let engine = match std::fs::read(&path) {
            Ok(b) => match serde_json::from_slice::<Engine>(&b) {
                Ok(mut e) => {
                    e.repair();
                    e.set_settings(settings(cfg));
                    info!(devices = e.clients(), "anomaly baselines loaded");
                    e
                }
                Err(e) => {
                    warn!("anomaly state unreadable ({e}); devices learn again");
                    Engine::new(settings(cfg))
                }
            },
            Err(_) => Engine::new(settings(cfg)),
        };
        let mut engine = engine;
        engine.set_mutes(mute_table(cfg));
        let s = engine.settings();
        if s.disabled != 0 || s.volume_floor != 0 {
            info!("{}", switches_text(s.disabled, s.volume_floor));
        }
        Some(Arc::new(Self {
            engine: Mutex::new(engine),
            path,
            saving: Mutex::new(()),
            hook: AnomalyHookSlot(OnceLock::new()),
        }))
    }

    /// REQ: OBS-049 — the addresses (keys) of the devices with state.
    pub(crate) fn keys(&self) -> Vec<[u8; 16]> {
        self.lock().keys().collect()
    }

    /// REQ: OBS-049 (ADR-318) — resets the volume baselines of `keys` (see [`Engine::relearn`]),
    /// or with `dry_run` only counts them; keys without state are left out. The state is saved
    /// at once, so that a restart doesn't bring the old baselines back, also when there was
    /// nothing left to reset: relearning again is how a failed save is made up. `false` with it:
    /// the save failed.
    pub(crate) fn relearn(
        &self,
        keys: &[[u8; 16]],
        dry_run: bool,
    ) -> (Vec<([u8; 16], Relearned)>, bool) {
        let done: Vec<([u8; 16], Relearned)> = {
            let mut e = self.lock();
            keys.iter()
                .filter_map(|k| e.relearn(*k, !dry_run).map(|r| (*k, r)))
                .collect()
        };
        let saved = dry_run || done.is_empty() || self.save();
        (done, saved)
    }

    /// REQ: OBS-010 (T59.2, ADR-292) — installs a non-blocking observer notified when a new
    /// anomaly finding is emitted (external SIEM sinks).
    pub(crate) fn set_hook(&self, hook: AnomalyHook) {
        let _ = self.hook.0.set(hook);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: OBS-031 — findings, newest first, each beacon with its pair's rhythm at report time.
    pub(crate) fn findings_with_rhythm(&self) -> Vec<(Finding, Option<[u16; RHYTHM_BINS]>)> {
        let e = self.lock();
        e.findings()
            .iter()
            .rev()
            .map(|f| (f.clone(), e.beacon_rhythm(f)))
            .collect()
    }

    /// REQ: OBS-031 — a device's tracked pairs with their rhythms.
    pub(crate) fn rhythm(&self, client: [u8; 16]) -> Vec<PairRhythm> {
        self.lock().rhythm(client)
    }

    /// REQ: OBS-009 (T7.14) — first-seen domains since `since` (Unix seconds), newest first,
    /// at most `limit`.
    pub(crate) fn new_domains(
        &self,
        since: u64,
        limit: usize,
    ) -> Vec<telltale_telemetry::anomaly::NewDomain> {
        self.lock()
            .new_domains()
            .rev()
            .take_while(|d| d.ts_s >= since)
            .take(limit)
            .cloned()
            .collect()
    }

    /// REQ: OBS-010 (T9.5) — devices first seen since `since` (Unix seconds).
    pub(crate) fn new_clients(&self, since: u64) -> Vec<([u8; 16], u64)> {
        self.lock().new_clients(since)
    }

    /// Findings so far by kind, devices with state, and devices evicted (for `/metrics`).
    pub(crate) fn counters(&self) -> (Vec<(Kind, u64)>, usize, u64) {
        let e = self.lock();
        let totals = Kind::ALL
            .iter()
            .map(|k| (*k, e.total.get(k).copied().unwrap_or(0)))
            .collect();
        (totals, e.clients(), e.evicted)
    }

    /// REQ: OBS-038 — findings a mute matched when they were created, by kind (for `/metrics`).
    pub(crate) fn muted_totals(&self) -> Vec<(Kind, u64)> {
        let e = self.lock();
        Kind::ALL
            .iter()
            .map(|k| (*k, e.total_muted.get(k).copied().unwrap_or(0)))
            .collect()
    }

    /// REQ: OBS-047 (ADR-305) — for each kind whether it is switched on, and the volume floor (for
    /// `/metrics`).
    pub(crate) fn switches(&self) -> (Vec<(Kind, bool)>, u32) {
        let e = self.lock();
        let s = e.settings();
        (
            Kind::ALL.iter().map(|k| (*k, !s.kind_off(*k))).collect(),
            s.volume_floor,
        )
    }

    /// Applies new settings and mutes (a reload); learned state is kept. A change of what is
    /// switched off, or of the floor, is logged (REQ: OBS-047).
    pub(crate) fn reconfigure(&self, cfg: &Config) {
        let new = settings(cfg);
        let mut e = self.lock();
        let was = (e.settings().disabled, e.settings().volume_floor);
        let now = (new.disabled, new.volume_floor);
        e.set_settings(new);
        e.set_mutes(mute_table(cfg));
        drop(e);
        if was != now {
            info!("{}", switches_text(now.0, now.1));
        }
    }

    /// Writes the state atomically (temp file + rename); `false`: it couldn't.
    pub(crate) fn save(&self) -> bool {
        let _one = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let json = match serde_json::to_vec(&*self.lock()) {
            Ok(j) => j,
            Err(e) => {
                warn!("anomaly state not saved: {e}");
                return false;
            }
        };
        let tmp = self.path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &self.path))
        {
            warn!("anomaly state not saved to {}: {e}", self.path.display());
            return false;
        }
        true
    }

    /// The aggregator's sink.
    pub(crate) fn sink(self: &Arc<Self>) -> AnomalySink {
        AnomalySink {
            shared: Arc::clone(self),
            saved: Instant::now(),
        }
    }
}

/// Feeds query events to the engine on the aggregator thread.
pub(crate) struct AnomalySink {
    shared: Arc<Anomalies>,
    saved: Instant,
}

impl Sink for AnomalySink {
    fn record(&mut self, r: &Record) {
        if let Record::Query(e, name) = r {
            let mut eng = self.shared.lock();
            let before_len = eng.findings().len();
            let before_tail = eng
                .findings()
                .last()
                .map(|f| (f.window_start_s, f.client, f.kind));
            // REQ: OBS-031 — microseconds: the rhythm counts gaps in milliseconds.
            eng.observe_query(e.ts_us, e.client_ip, name.as_wire(), e.rcode);
            let hook = self.shared.hook.0.get();
            if let Some(hook) = hook {
                let findings = eng.findings();
                let new_tail = findings
                    .last()
                    .map(|f| (f.window_start_s, f.client, f.kind));
                if findings.len() > before_len {
                    let added: Vec<Finding> = findings[before_len..].to_vec();
                    drop(eng);
                    for f in &added {
                        hook(f);
                    }
                } else if !findings.is_empty()
                    && new_tail != before_tail
                    && let Some(last) = findings.last().cloned()
                {
                    drop(eng);
                    hook(&last);
                }
            }
        }
    }

    /// REQ: FLT-017 — baselines, findings, and rhythms per workload, not per pod: the engine
    /// takes the analytics' view (keyed, briefly held for unknown addresses), not the log's.
    fn record_log(&mut self, _r: &Record) {}

    fn record_analytics(&mut self, keyed: &Record) {
        self.record(keyed);
    }

    fn tick(&mut self, now: Instant) {
        if now.duration_since(self.saved) >= SAVE_EVERY {
            self.saved = now;
            let _ = self.shared.save();
        }
    }
}

impl Drop for AnomalySink {
    fn drop(&mut self) {
        let _ = self.shared.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire form of a name.
    fn wire(name: &str) -> Vec<u8> {
        let mut w = Vec::new();
        for l in name.split('.') {
            w.push(u8::try_from(l.len()).unwrap());
            w.extend_from_slice(l.as_bytes());
        }
        w.push(0);
        w
    }

    /// 40 NXDOMAIN answers of 50 queries in the minute that starts at `t`, then the hour closes
    /// (a query an hour later): one `nxdomain_storm` finding for a device that isn't muted.
    fn storm(a: &Anomalies, t: u64) {
        let mut e = a.lock();
        for i in 0..50u64 {
            let rc = if i < 40 { 3 } else { 0 };
            e.observe_answer(
                t + i % 60,
                [9; 16],
                &wire(&format!("q{i}.bad.example")),
                Some(rc),
            );
        }
        e.observe_answer(t + 3600, [8; 16], &wire("x.example"), Some(0));
    }

    fn started(cfg: &Config) -> (tempfile::TempDir, Arc<Anomalies>) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = cfg.clone();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let a = Anomalies::start(&cfg).unwrap();
        (dir, a)
    }

    fn with_off(kinds: &[AnomalyKind], floor: u32) -> Config {
        let mut cfg = Config::default();
        cfg.telemetry.anomaly.disabled_kinds = kinds.to_vec();
        cfg.telemetry.anomaly.volume_floor = floor;
        cfg
    }

    /// REQ: OBS-047 (ADR-305) — the keys reach the engine: each listed kind is one bit, the floor is
    /// clamped to what the engine can count, and the defaults are the engine's defaults.
    #[test]
    fn obs_047_the_keys_reach_the_engine_settings() {
        let s = settings(&Config::default());
        assert_eq!((s.disabled, s.volume_floor), (0, 0));
        let all: Vec<AnomalyKind> = Kind::ALL
            .iter()
            .map(|k| serde_json::from_value(serde_json::json!(k.label())).unwrap())
            .collect();
        let s = settings(&with_off(&all, 500));
        assert_eq!(s.disabled, Kind::mask(&Kind::ALL));
        assert_eq!(s.volume_floor, 500);
        let s = settings(&with_off(&[AnomalyKind::Dga], 0));
        assert!(s.kind_off(Kind::Dga) && !s.kind_off(Kind::Drift));
        // The validation refuses more than 65,535; the clamp is a second net.
        assert_eq!(settings(&with_off(&[], 70_000)).volume_floor, 65_535);
        assert_eq!(settings(&with_off(&[], u32::MAX)).volume_floor, 65_535);
    }

    /// REQ: OBS-047 (ADR-305) — a reload applies the switch to the running engine: no restart, the
    /// findings already listed stay, the kind's counter stays where it was while it is off, the
    /// gauge flips, and the kind counts again when it is switched back on.
    #[test]
    fn obs_047_a_reload_applies_the_switch_to_the_running_engine() {
        let (_dir, a) = started(&Config::default());
        let t0 = 1_790_000_000 / 86_400 * 86_400 + 600;
        storm(&a, t0);
        let total = |a: &Anomalies| {
            a.counters()
                .0
                .into_iter()
                .find(|(k, _)| *k == Kind::NxdomainStorm)
                .map(|(_, n)| n)
        };
        assert_eq!(total(&a), Some(1));
        let (kinds, floor) = a.switches();
        assert!(kinds.iter().all(|(_, on)| *on) && kinds.len() == 8 && floor == 0);
        // Off: a second storm, two hours later, records nothing and counts nothing.
        a.reconfigure(&with_off(&[AnomalyKind::NxdomainStorm], 500));
        let (kinds, floor) = a.switches();
        assert_eq!(floor, 500);
        assert_eq!(
            kinds
                .iter()
                .filter(|(_, on)| !*on)
                .map(|(k, _)| *k)
                .collect::<Vec<_>>(),
            [Kind::NxdomainStorm]
        );
        storm(&a, t0 + 7200);
        assert_eq!(total(&a), Some(1), "flat while it is off");
        let listed = a.findings_with_rhythm();
        assert_eq!(listed.len(), 1, "the finding recorded before stays");
        // On again: the next storm counts.
        a.reconfigure(&Config::default());
        assert!(a.switches().0.iter().all(|(_, on)| *on));
        storm(&a, t0 + 14_400);
        assert_eq!(total(&a), Some(2));
        assert_eq!(a.findings_with_rhythm().len(), 2);
    }

    /// A node over `toml`, its state in a temporary directory, with the engine and its backend.
    fn relearn_node(
        toml: &str,
    ) -> (
        tempfile::TempDir,
        Config,
        Arc<Anomalies>,
        crate::api_backend::ApiBackend,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = telltale_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let a = Anomalies::start(&cfg).unwrap();
        let mut s = crate::http::tests::sources_in(dir.path());
        s.config = arc_swap::ArcSwap::from_pointee(cfg.clone());
        s.anomalies = Some(Arc::clone(&a));
        s.pipeline.reload(
            Arc::new(telltale_upstream::Router::default()),
            crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default()),
        );
        let api = crate::api_backend::ApiBackend { src: Arc::new(s) };
        (dir, cfg, a, api)
    }

    fn v4(a: u8, b: u8) -> [u8; 16] {
        std::net::Ipv4Addr::new(10, 0, a, b)
            .to_ipv6_mapped()
            .octets()
    }

    /// Three days of state for each of `keys`: every baseline has samples.
    fn with_samples(a: &Anomalies, keys: &[[u8; 16]]) {
        let mut e = a.lock();
        for at in [1_790_000_000, 1_790_000_000 + 3 * 86_400] {
            for key in keys {
                e.observe(at, *key, &wire("a.example"));
            }
        }
    }

    /// REQ: OBS-049 (ADR-318) — a relearn that is applied: the addresses the MAC table gives the
    /// device are reset and saved at once, another device's aren't; a node that knows no address
    /// for the MAC says so; a save that fails is reported and relearning again makes it up.
    #[test]
    fn obs_049_a_relearn_is_applied_saved_and_retried() {
        use telltale_api::Backend as _;
        let (dir, cfg, a, api) = relearn_node(
            r#"
[[client]]
name = "laptop"
match = ["aa:bb:cc:00:00:07"]
"#,
        );
        with_samples(&a, &[v4(0, 7), v4(0, 8)]);
        assert!(a.save(), "the file holds the samples before the relearn");
        let saved = |key: [u8; 16]| {
            let again = Anomalies::start(&cfg).unwrap();
            again.relearn(&[key], true).0[0].1
        };
        let one = |client: &str| api.anomaly_relearn(client, None, false).unwrap().remove(0);

        // No address for the MAC: nothing is reset, and the node says so.
        let row = one("laptop");
        assert_eq!(row.device_count, 0);
        assert!(
            row.warning.as_deref().is_some_and(|w| w.contains("MAC")),
            "{row:?}"
        );
        assert_eq!(saved(v4(0, 7)).hours, 24);

        api.src
            .pipeline
            .neighbors
            .replace([("10.0.0.7".parse().unwrap(), [0xaa, 0xbb, 0xcc, 0, 0, 7])]);
        let row = one("laptop");
        assert_eq!(row.devices, ["10.0.0.7"]);
        assert_eq!(
            (
                row.hourly_baselines,
                row.domain_baselines,
                row.daily_baselines
            ),
            (24, 1, 1)
        );
        assert_eq!(row.warning, None);
        assert!(saved(v4(0, 7)).is_empty(), "applied and saved");
        assert_eq!(saved(v4(0, 8)).hours, 24, "another device");

        // The save fails: the temporary file's name is taken by a directory.
        let tmp = dir.path().join("anomaly.json.tmp");
        std::fs::create_dir(&tmp).unwrap();
        let row = one("10.0.0.8");
        assert_eq!(row.hourly_baselines, 24, "reset in memory");
        assert!(
            row.warning
                .as_deref()
                .is_some_and(|w| w.contains("not saved")),
            "{row:?}"
        );
        assert_eq!(saved(v4(0, 8)).hours, 24, "not on disk");
        std::fs::remove_dir(&tmp).unwrap();
        let row = one("10.0.0.8");
        assert_eq!((row.hourly_baselines, row.warning), (0, None));
        assert!(saved(v4(0, 8)).is_empty(), "saved by relearning again");
    }

    /// REQ: OBS-049 (ADR-318) — what a relearn's `client` covers on a node: a named device by what
    /// the resolver gives it (an address a more specific device claims isn't the network's), a
    /// client-ID device by its own key, an address alone; a name that is nothing is refused, and so
    /// is a client ID.
    #[test]
    fn obs_049_a_named_device_covers_what_the_resolver_gives_it() {
        use telltale_api::Backend as _;
        let (_dir, _cfg, a, api) = relearn_node(
            r#"
[[client]]
name = "phone"
match = ["id:fake-phone-1"]

[[client]]
name = "tv"
match = ["10.0.0.20", "fd00::20"]

[[client]]
name = "office"
match = ["10.0.5.0/24"]

[[client]]
name = "printer"
match = ["10.0.5.10"]
"#,
        );
        let v6 = "fd00::20".parse::<std::net::Ipv6Addr>().unwrap().octets();
        for key in [
            v4(0, 20),
            v6,
            v4(5, 9),
            v4(5, 10),
            v4(0, 99),
            telltale_telemetry::client_id::key("phone"),
        ] {
            a.lock().observe(1_790_000_000, key, &wire("a.example"));
        }
        let network =
            |client: &str| api.anomaly_relearn(client, None, true).unwrap()[0].covers_network;
        assert!(network("office"));
        assert!(!network("tv") && !network("phone") && !network("10.0.5.9"));
        let covered = |client: &str| {
            let rows = api.anomaly_relearn(client, None, true).unwrap();
            assert_eq!(rows.len(), 1);
            let mut devices = rows[0].devices.clone();
            devices.sort();
            devices
        };
        assert_eq!(covered("TV"), ["10.0.0.20", "fd00::20"]);
        assert_eq!(
            covered("office"),
            ["10.0.5.9"],
            "the printer isn't the network's"
        );
        assert_eq!(covered("printer"), ["10.0.5.10"]);
        assert_eq!(covered("phone"), ["phone"]);
        assert_eq!(covered("10.0.0.99"), ["10.0.0.99"]);
        assert_eq!(
            covered("10.0.0.20"),
            ["10.0.0.20"],
            "an address is that address"
        );
        assert_eq!(covered("10.0.0.77"), Vec::<String>::new(), "no state there");
        for bad in ["nobody", "id:fake-phone-1", "10.0.5.0/24"] {
            assert!(api.anomaly_relearn(bad, None, true).is_err(), "{bad}");
        }
    }

    /// A finding as the API lists it, of `kind`.
    fn listed(kind: &str) -> telltale_api::model::AnomalyFinding {
        telltale_api::model::AnomalyFinding {
            id: kind.into(),
            kind: kind.into(),
            client: "192.0.2.9".into(),
            client_name: None,
            domain: None,
            window_start: "2026-10-17T03:00:00.000Z".into(),
            window_seconds: 3600,
            observed: 40.0,
            baseline: 1.0,
            spread: 1.0,
            threshold: 10.0,
            detail: String::new(),
            nodes: Vec::new(),
            acknowledged: None,
            rhythm: None,
            informational: false,
            muted_by: None,
            storm_mute: None,
            kind_disabled: false,
        }
    }

    /// REQ: OBS-047 (ADR-305) — open findings of a switched-off kind stay listed and are marked
    /// `kindDisabled`; the mark follows the answering node's settings, so a finding another node
    /// carried as disabled (or not) is set again here, and switching the kind back on clears it.
    #[test]
    fn obs_047_open_findings_of_a_switched_off_kind_stay_listed_and_are_marked() {
        use crate::api_backend::mark_kind_disabled;
        let (_dir, a) = started(&Config::default());
        storm(&a, 1_790_000_000 / 86_400 * 86_400 + 600);
        let mut items = vec![listed("nxdomain_storm"), listed("drift")];
        mark_kind_disabled(&mut items, Some(&a));
        assert_eq!(
            items.iter().map(|f| f.kind_disabled).collect::<Vec<_>>(),
            [false, false]
        );
        a.reconfigure(&with_off(&[AnomalyKind::NxdomainStorm], 0));
        assert_eq!(a.findings_with_rhythm().len(), 1, "it stays listed");
        // One carried a stale `true` from another node: the answering node's settings win, both ways.
        items[1].kind_disabled = true;
        mark_kind_disabled(&mut items, Some(&a));
        assert_eq!(
            items.iter().map(|f| f.kind_disabled).collect::<Vec<_>>(),
            [true, false]
        );
        // Back on: the mark is gone.
        a.reconfigure(&Config::default());
        mark_kind_disabled(&mut items, Some(&a));
        assert!(items.iter().all(|f| !f.kind_disabled));
        // No engine on this node (detection is off): nothing is marked.
        items[0].kind_disabled = true;
        mark_kind_disabled(&mut items, None);
        assert!(items.iter().all(|f| !f.kind_disabled));
        // The flag is left out of the JSON when false (a client that does not know it sees no change).
        let v = serde_json::to_value(&items[0]).unwrap();
        assert!(v.get("kindDisabled").is_none(), "{v}");
        items[0].kind_disabled = true;
        let v = serde_json::to_value(&items[0]).unwrap();
        assert_eq!(v["kindDisabled"], true, "{v}");
    }

    /// REQ: OBS-047 (ADR-305) — state saved by a run with a kind off carries no setting, so a start
    /// takes the switch from the configuration, not from the file: off at the first start, on at
    /// the second.
    #[test]
    fn obs_047_a_saved_state_takes_the_new_settings_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = with_off(&[AnomalyKind::Drift, AnomalyKind::Dga], 300);
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let a = Anomalies::start(&cfg).unwrap();
        a.lock().observe(1_790_000_000, [9; 16], &wire("a.example"));
        a.save();
        let text = std::fs::read_to_string(dir.path().join("anomaly.json")).unwrap();
        assert!(
            !text.contains("disabled") && !text.contains("volume_floor"),
            "{text}"
        );
        let again = Anomalies::start(&cfg).unwrap();
        assert_eq!(again.counters().1, 1, "the state came back");
        let off: Vec<Kind> = again
            .switches()
            .0
            .into_iter()
            .filter(|(_, on)| !*on)
            .map(|(k, _)| k)
            .collect();
        assert_eq!(off, [Kind::Drift, Kind::Dga]);
        assert_eq!(again.switches().1, 300);
        cfg.telemetry.anomaly.disabled_kinds.clear();
        cfg.telemetry.anomaly.volume_floor = 0;
        let third = Anomalies::start(&cfg).unwrap();
        assert!(third.switches().0.iter().all(|(_, on)| *on));
        assert_eq!(third.switches().1, 0);
    }

    /// REQ: OBS-047 (ADR-305) — a change of what is switched off, or of the floor, is one line at the
    /// level of `info`, naming the kinds; a reload that changes neither logs nothing.
    #[test]
    fn obs_047_a_reload_logs_the_switched_off_kinds() {
        let (_dir, a) = started(&Config::default());
        let ((), lines) = crate::test_log::said(|| {
            a.reconfigure(&with_off(&[AnomalyKind::Drift, AnomalyKind::Beacon], 500));
        });
        let ours: Vec<&(tracing::Level, String)> = lines
            .iter()
            .filter(|(_, l)| l.contains("switched off"))
            .collect();
        assert_eq!(ours.len(), 1, "{lines:?}");
        assert_eq!(ours[0].0, tracing::Level::INFO);
        assert!(
            ours[0].1.contains("drift, beacon") && ours[0].1.contains("volume floor: 500"),
            "{}",
            ours[0].1
        );
        // The same settings again: nothing.
        let ((), lines) = crate::test_log::said(|| {
            a.reconfigure(&with_off(&[AnomalyKind::Drift, AnomalyKind::Beacon], 500));
        });
        assert!(
            !lines.iter().any(|(_, l)| l.contains("switched off")),
            "{lines:?}"
        );
        // Taking them away says so.
        let ((), lines) = crate::test_log::said(|| a.reconfigure(&Config::default()));
        assert!(
            lines
                .iter()
                .any(|(_, l)| l.contains("switched off: none") && l.contains("volume floor: 0")),
            "{lines:?}"
        );
    }

    #[test]
    fn obs_013_state_is_saved_and_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let a = Anomalies::start(&cfg).unwrap();
        a.lock()
            .observe(1_790_000_000, [9; 16], b"\x01a\x07example\x00");
        a.save();
        let b = Anomalies::start(&cfg).unwrap();
        assert_eq!(b.counters().1, 1, "the device's state came back");
        // Privacy levels that hide names: no engine (review 04-04).
        for level in [1, 2, 3] {
            cfg.telemetry.qlog.privacy_level = level;
            assert!(Anomalies::start(&cfg).is_none(), "level {level}");
        }
    }

    // REQ: OBS-038, OBS-001 (ADR-218) — a mute that names a device recognized by client ID (with no
    // address in its `match`), or a group it is in, covers the device's own row; a device with an
    // ID and a network keeps its hosts' rows, which the mute covers by the network. The IDs here
    // are made up.
    #[test]
    fn obs_038_a_mute_covers_a_device_recognized_by_client_id() {
        let cfg = telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[group]]
name = "phones"

[[client]]
name = "phone"
match = ["id:fake-phone-1"]

[[client]]
name = "tablet"
match = ["id:fake-tablet-1"]
groups = ["phones"]

[[client]]
name = "office"
match = ["10.0.5.0/24", "id:fake-office-1"]

[[anomaly_mute]]
name = "by-name"
devices = ["phone", "office"]
kinds = ["rate_spike"]

[[anomaly_mute]]
name = "by-group"
groups = ["phones"]
kinds = ["dga"]
"#,
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let t = mute_table(&cfg);
        let key = telltale_telemetry::client_id::key;
        assert_eq!(
            t.matching(key("phone"), Kind::RateSpike, 0),
            Some("by-name")
        );
        assert_eq!(t.matching(key("phone"), Kind::Dga, 0), None);
        assert_eq!(t.matching(key("tablet"), Kind::Dga, 0), Some("by-group"));
        assert_eq!(t.matching(key("office"), Kind::RateSpike, 0), None);
        let host = std::net::Ipv4Addr::new(10, 0, 5, 9)
            .to_ipv6_mapped()
            .octets();
        assert_eq!(t.matching(host, Kind::RateSpike, 0), Some("by-name"));
    }

    // REQ: OBS-038 (ADR-186) — every kind the engine reports can be named in a mute, and the
    // mute means that kind (the configuration and the engine each have their own enum).
    #[test]
    fn obs_038_config_and_engine_kinds_agree() {
        for k in Kind::ALL {
            let a: AnomalyKind = serde_json::from_value(serde_json::json!(k.label()))
                .unwrap_or_else(|e| panic!("{}: {e}", k.label()));
            assert_eq!(kind(a), k, "{}", k.label());
            assert_eq!(a.label(), k.label());
        }
    }

    // REQ: OBS-009, OBS-037 (ADR-186, ADR-152) — the anomaly engine and the resolver each have a
    // check for reverse names of private addresses (the telemetry crate doesn't depend on the
    // resolver's): they answer alike at every edge of every range.
    #[test]
    fn obs_009_the_sweep_and_the_resolver_agree_on_private_reverse_names() {
        use telltale_policy::{Special, classify};
        use telltale_proto::{NameBuf, build_query, parse_query, rtype};
        use telltale_telemetry::internal::InternalNames;
        let v4 = |a: &str| format!("{a}.in-addr.arpa");
        // 32 nibbles, least significant first: zeros, then the most significant ones given.
        let v6 = |top: &str| {
            let n = top.split('.').count();
            format!("{}{top}.ip6.arpa", "0.".repeat(32 - n))
        };
        let mut corpus: Vec<(String, bool)> = [
            ("1.0.15.172", false),
            ("1.0.16.172", true),
            ("1.0.31.172", true),
            ("1.0.32.172", false),
            ("1.0.63.100", false),
            ("1.0.64.100", true),
            ("1.0.127.100", true),
            ("1.0.128.100", false),
            ("1.0.0.10", true),
            ("1.0.0.11", false),
            ("1.1.168.192", true),
            ("1.1.169.192", false),
            ("1.1.254.169", true),
            ("1.1.0.127", true),
            ("1.1.1.0", true),
            ("8.8.8.8", false),
            ("1.1.1.1", false),
            ("4.3.2.1", false),
            ("1.113.0.203", false),
            ("10", true),
            ("168.192", true),
            ("b._dns-sd._udp.0.1.168.192", true),
        ]
        .iter()
        .map(|(a, want)| (v4(a), *want))
        .collect();
        corpus.push(("in-addr.arpa".into(), false));
        // Upper case (both read lowercased names), and labels that only end in the zone's bytes
        // (a length byte inside them): not under `in-addr.arpa` or `ip6.arpa`.
        corpus.push(("1.0.0.10.IN-ADDR.ARPA".into(), true));
        corpus.push(("1.0.0.10.x\\007in-addr.arpa".into(), false));
        corpus.push(("1.d.f.x\\003ip6.arpa".into(), false));
        for (top, want) in [
            ("b.f", false),
            ("c.f", true),
            ("d.f", true),
            ("0.e.f", false),
            ("7.e.f", false),
            ("8.e.f", true),
            ("b.e.f", true),
            ("c.e.f", false),
        ] {
            corpus.push((v6(top), want));
        }
        corpus.push((format!("1.{}ip6.arpa", "0.".repeat(31)), true)); // ::1
        corpus.push((format!("2.{}ip6.arpa", "0.".repeat(31)), false)); // ::2
        let engine = InternalNames::default();
        for (name, want) in &corpus {
            let mut buf = [0u8; 512];
            let n = NameBuf::from_presentation(name).unwrap();
            let len = build_query(&mut buf, 1, &n, rtype::A, 1, true, None).unwrap();
            let q = parse_query(&buf[..len]).unwrap();
            let resolver = classify(&q, &telltale_config::SpecialConfig::default())
                == Some(Special::PrivatePtr);
            let sweep = engine.is_internal(q.qname.as_wire());
            assert_eq!(resolver, sweep, "the two checks disagree on {name}");
            assert_eq!(resolver, *want, "{name}");
        }
    }
}
