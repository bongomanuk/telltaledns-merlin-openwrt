//! Device names from reverse DNS (REQ: API-015; T48.1, ADR-270): a device with no other name (one
//! given to it, its router's DHCP name, its mDNS name, another node's) is named by the PTR record
//! of its address. Off by default (`[reverse_dns]`); only the addresses its `networks` cover
//! (none when it's empty), never `::`, `0.0.0.0` or a multicast address, and nothing while the
//! query log hides clients (`privacy_level` 2 or higher).
//!
//! Never on the DNS path. An address is asked for when something that shows devices (the query
//! log, top lists, a device's page) finds no other name for it; one task answers the requests,
//! paced, each the way a client's PTR query is answered (`Pipeline::lookup_ptr`: local names and
//! zones, the routes, then the upstreams), and keeps the name for its TTL (an hour to a day; an
//! hour when there is none, five minutes after a failure). The name only names: it never
//! identifies a device for its groups or rules, since whoever controls the PTR record chose it.
//! Only a plain name is kept, as from a dnsmasq lease file (T48.2, ADR-275); the lookups are
//! counted in `/metrics`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use telltale_config::Config;
use tokio::sync::mpsc;

/// Lookups per second.
const RATE: u64 = 20;
/// Addresses waiting for a lookup.
const QUEUE: usize = 4096;
/// Addresses remembered.
const MAX_ENTRIES: usize = 10_000;
/// A full table is swept for expired entries at most this often, not on every call.
const SWEEP: Duration = Duration::from_mins(1);
/// The `result` label of `telltale_reverse_dns_lookups_total`, by index: an answer with a name
/// kept, an answer without one (no PTR record, or a name that isn't kept), no usable answer.
const RESULTS: [&str; 3] = ["named", "unnamed", "failed"];
/// How long a name (or its absence) is kept, whatever the TTL says.
const MIN_KEEP: Duration = Duration::from_hours(1);
const MAX_KEEP: Duration = Duration::from_hours(24);
/// How long after a failed lookup the address is asked again.
const RETRY: Duration = Duration::from_secs(300);

#[derive(Debug)]
struct Entry {
    name: Option<String>,
    until: Instant,
    /// Waiting for a lookup (asked once until it's answered).
    asked: bool,
}

#[derive(Debug, Default)]
struct Table {
    entries: HashMap<IpAddr, Entry>,
    /// When a full table may be swept again ([`SWEEP`]).
    next_sweep: Option<Instant>,
}

/// The names, and the queue of addresses to look up.
#[derive(Debug)]
pub(crate) struct ReverseNames {
    table: Mutex<Table>,
    wanted: mpsc::Sender<IpAddr>,
    rx: Mutex<Option<mpsc::Receiver<IpAddr>>>,
    /// The lookups' results, counted by [`RESULTS`].
    lookups: [AtomicU64; RESULTS.len()],
}

impl Default for ReverseNames {
    fn default() -> Self {
        let (wanted, rx) = mpsc::channel(QUEUE);
        Self {
            table: Mutex::default(),
            wanted,
            rx: Mutex::new(Some(rx)),
            lookups: Default::default(),
        }
    }
}

/// REQ: API-015, FLT-006 (T48.2, ADR-275) — a name as kept: at most 253 characters, all letters,
/// digits, `.`, `_` or `-`, as the dnsmasq lease reader keeps them. Anything else (an escaped
/// byte, a space, markup) names nothing. `plain_name` itself checks the 253 characters.
fn kept_name(name: &str) -> bool {
    crate::routers::plain_name(name)
}

/// Whether any address is looked up: on, and the query log doesn't hide clients.
fn active(cfg: &Config) -> bool {
    cfg.reverse_dns.enabled && cfg.telemetry.qlog.privacy_level < 2
}

/// Whether `ip` is looked up.
fn looked_up(cfg: &Config, ip: IpAddr) -> bool {
    active(cfg) && cfg.reverse_dns.covers(ip)
}

impl ReverseNames {
    /// The reverse-DNS name of `ip` when `cfg` looks it up. Unknown or expired, it's asked for
    /// (once), and an expired name is still shown until the new answer arrives.
    pub(crate) fn name(&self, ip: IpAddr, cfg: &Config) -> Option<String> {
        if !looked_up(cfg, ip) {
            return None;
        }
        let now = Instant::now();
        let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = t.entries.get_mut(&ip) {
            if e.until <= now && !e.asked {
                e.asked = self.wanted.try_send(ip).is_ok();
            }
            return e.name.clone();
        }
        if t.entries.len() >= MAX_ENTRIES {
            if t.next_sweep.is_some_and(|at| now < at) {
                return None;
            }
            t.next_sweep = Some(now + SWEEP);
            t.entries.retain(|_, e| e.asked || e.until > now);
            if t.entries.len() >= MAX_ENTRIES {
                return None;
            }
        }
        if self.wanted.try_send(ip).is_ok() {
            t.entries.insert(
                ip,
                Entry {
                    name: None,
                    until: now,
                    asked: true,
                },
            );
        }
        None
    }

    /// Records a lookup's result, and counts it: `Some((name, ttl))` for an answer (with or
    /// without a name; only a [`kept_name`] one names the device), `None` for a failure, which
    /// keeps the last name and asks again after [`RETRY`].
    pub(crate) fn store(&self, ip: IpAddr, result: Option<(Option<String>, u32)>) {
        let now = Instant::now();
        let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let e = t.entries.entry(ip).or_insert(Entry {
            name: None,
            until: now,
            asked: false,
        });
        e.asked = false;
        let result = if let Some((name, ttl)) = result {
            e.name = name.filter(|n| kept_name(n));
            e.until = now + Duration::from_secs(u64::from(ttl)).clamp(MIN_KEEP, MAX_KEEP);
            usize::from(e.name.is_none())
        } else {
            e.until = now + RETRY;
            2
        };
        self.lookups[result].fetch_add(1, Ordering::Relaxed);
    }

    /// REQ: API-015, OBS-001 (T48.2, ADR-275) — `telltale_reverse_dns_lookups_total{result}`.
    pub(crate) fn render(&self, w: &mut telltale_telemetry::prom::PromWriter) {
        let name = "telltale_reverse_dns_lookups_total";
        w.family(
            name,
            "counter",
            "Reverse-DNS lookups of devices' addresses ([reverse_dns]), by result: named (a name was kept), unnamed (no PTR record, or a name that isn't kept), failed (no usable answer: asked again after five minutes).",
        );
        for (result, n) in RESULTS.into_iter().zip(&self.lookups) {
            w.sample(name, &[("result", result)], n.load(Ordering::Relaxed));
        }
    }

    fn forget(&self, ip: IpAddr) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .remove(&ip);
    }

    fn clear(&self) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .clear();
    }
}

/// At most [`RATE`] ticks a second, after an idle stretch too: missed ticks are not made up for
/// (tokio's default fires them all at once).
fn pace() -> tokio::time::Interval {
    let mut tick = tokio::time::interval(Duration::from_millis(1000 / RATE));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

/// The lookup task: answers the requests, at most [`RATE`] a second, while `[reverse_dns]` is
/// on (it can be turned on and off without a restart).
pub(crate) async fn run(
    sources: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let names = &sources.pipeline.reverse_names;
    let Some(mut rx) = names
        .rx
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    else {
        return;
    };
    let mut tick = pace();
    loop {
        let ip = tokio::select! {
            _ = stop.changed() => return,
            ip = rx.recv() => match ip {
                Some(ip) => ip,
                None => return,
            },
        };
        let cfg = sources.config.load();
        if !looked_up(&cfg, ip) {
            // Turned off, the query log hides clients now, or the networks changed since it was
            // asked for.
            if active(&cfg) {
                names.forget(ip);
            } else {
                names.clear();
            }
            continue;
        }
        drop(cfg);
        tick.tick().await;
        let result = sources.pipeline.lookup_ptr(ip).await;
        names.store(ip, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telltale_config::ReverseDnsConfig;

    /// The longest name kept: the lease reader's limit, checked by `routers::plain_name`.
    const NAME_MAX: usize = 253;

    fn on(networks: &[&str]) -> Config {
        Config {
            reverse_dns: ReverseDnsConfig {
                enabled: true,
                networks: networks
                    .iter()
                    .map(|n| telltale_config::Cidr::parse(n).unwrap())
                    .collect(),
            },
            ..Config::default()
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The `i`-th address of 10.0.0.0/8.
    fn nth(i: usize) -> IpAddr {
        std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(i).unwrap()).into()
    }

    fn kept(n: &ReverseNames, ip: IpAddr) -> bool {
        n.table.lock().unwrap().entries.contains_key(&ip)
    }

    /// REQ: API-015 — off, outside `networks`, with `networks` empty, for an address that
    /// identifies no device, or while the query log hides clients, an address is neither named
    /// nor asked for; `::/0` covers IPv6 addresses.
    #[test]
    fn api_015_only_covered_addresses_are_asked_for() {
        let n = ReverseNames::default();
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        let mut hidden = on(&["10.0.0.0/8"]);
        hidden.telemetry.qlog.privacy_level = 2;
        assert_eq!(n.name(ip("10.0.0.5"), &Config::default()), None);
        assert_eq!(n.name(ip("192.168.1.5"), &on(&["10.0.0.0/8"])), None);
        assert_eq!(n.name(ip("10.0.0.5"), &on(&[])), None);
        assert_eq!(n.name(ip("10.0.0.5"), &hidden), None);
        assert_eq!(n.name(ip("ff02::fb"), &on(&["::/0"])), None);
        assert_eq!(n.name(ip("0.0.0.0"), &on(&["0.0.0.0/0"])), None);
        assert!(rx.try_recv().is_err(), "nothing asked for");
        assert_eq!(n.name(ip("10.1.2.3"), &on(&["10.0.0.0/8"])), None);
        assert_eq!(n.name(ip("fd00::5"), &on(&["::/0"])), None);
        assert_eq!(rx.try_recv().ok(), Some(ip("10.1.2.3")));
        assert_eq!(rx.try_recv().ok(), Some(ip("fd00::5")));
    }

    /// REQ: API-015 — an address is asked for once until its answer arrives; the name is then
    /// shown, kept at least an hour, and a failure keeps the last name.
    #[test]
    fn api_015_asked_once_then_named() {
        let n = ReverseNames::default();
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["0.0.0.0/0"]);
        let a = ip("10.0.0.7");
        assert_eq!(n.name(a, &cfg), None);
        assert_eq!(n.name(a, &cfg), None);
        assert_eq!(rx.try_recv().ok(), Some(a));
        assert!(rx.try_recv().is_err(), "asked once");
        n.store(a, Some((Some("pc7.corp.example".into()), 60)));
        assert_eq!(n.name(a, &cfg).as_deref(), Some("pc7.corp.example"));
        assert!(rx.try_recv().is_err(), "60 s is kept for an hour");
        n.store(a, None);
        assert_eq!(n.name(a, &cfg).as_deref(), Some("pc7.corp.example"));
        // Turned off: nothing is shown.
        assert_eq!(n.name(a, &Config::default()), None);
    }

    /// REQ: API-015 — a name is kept for its TTL, but at least an hour and at most a day.
    #[test]
    fn api_015_the_ttl_is_kept_between_an_hour_and_a_day() {
        let n = ReverseNames::default();
        let a = ip("10.0.0.8");
        let until = || n.table.lock().unwrap().entries[&a].until;
        let before = Instant::now();
        n.store(a, Some((Some("short.corp.example".into()), 0)));
        assert!(until() >= before + MIN_KEEP && until() <= Instant::now() + MIN_KEEP);
        let before = Instant::now();
        n.store(a, Some((Some("long.corp.example".into()), u32::MAX)));
        assert!(until() >= before + MAX_KEEP && until() <= Instant::now() + MAX_KEEP);
        let before = Instant::now();
        n.store(a, Some((None, 7200)));
        let two_hours = Duration::from_hours(2);
        assert!(until() >= before + two_hours && until() <= Instant::now() + two_hours);
    }

    /// REQ: API-015 — a name of up to 253 characters is kept; a longer one names nothing.
    #[test]
    fn api_015_a_name_over_253_characters_is_not_kept() {
        let n = ReverseNames::default();
        let _rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["10.0.0.0/8"]);
        let a = ip("10.0.0.9");
        let longest = format!("{}.example", "a".repeat(NAME_MAX - 8));
        n.store(a, Some((Some(longest.clone()), 3600)));
        assert_eq!(n.name(a, &cfg), Some(longest));
        n.store(
            a,
            Some((Some(format!("{}.example", "a".repeat(NAME_MAX - 7))), 3600)),
        );
        assert_eq!(n.name(a, &cfg), None);
    }

    /// REQ: API-015, FLT-006 (T48.2, ADR-275) — only letters, digits, `.`, `_` and `-` are kept,
    /// as from a dnsmasq lease file: a name with an escaped byte (a space, a quote, a control
    /// character, or a 255-byte wire name shown as up to 1,003 characters), markup or a letter
    /// outside ASCII names nothing.
    #[test]
    fn api_015_only_a_plain_name_is_kept() {
        let n = ReverseNames::default();
        let _rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["10.0.0.0/8"]);
        let a = ip("10.0.0.10");
        for plain in ["PC-12.corp.example", "_dc1.corp.example", "host7"] {
            n.store(a, Some((Some(plain.into()), 3600)));
            assert_eq!(n.name(a, &cfg).as_deref(), Some(plain));
        }
        for odd in [
            "my\\032pc.corp.example",
            "a\\\"b.corp.example",
            "bell\\007.corp.example",
            "<b>pc</b>.corp.example",
            "café.corp.example",
            &"\\255".repeat(250),
        ] {
            n.store(a, Some((Some(odd.into()), 3600)));
            assert_eq!(n.name(a, &cfg), None, "{odd}");
        }
    }

    /// REQ: API-015, OBS-001 (T48.2, ADR-275) — every lookup is counted once, by result: a name
    /// kept, no name (none in the answer, or one that isn't kept), or no usable answer.
    #[test]
    fn api_015_lookups_are_counted_by_result() {
        let n = ReverseNames::default();
        let a = ip("10.0.0.11");
        n.store(a, Some((Some("pc11.corp.example".into()), 3600)));
        n.store(a, Some((None, 3600)));
        n.store(a, Some((Some("pc 11".into()), 3600)));
        n.store(a, None);
        assert_eq!(counts(&n), [1, 2, 1]);
        let mut w = telltale_telemetry::prom::PromWriter::new();
        n.render(&mut w);
        let text = w.finish();
        for line in [
            "# TYPE telltale_reverse_dns_lookups_total counter",
            "telltale_reverse_dns_lookups_total{result=\"named\"} 1",
            "telltale_reverse_dns_lookups_total{result=\"unnamed\"} 2",
            "telltale_reverse_dns_lookups_total{result=\"failed\"} 1",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }

    fn counts(n: &ReverseNames) -> [u64; RESULTS.len()] {
        n.lookups.each_ref().map(|c| c.load(Ordering::Relaxed))
    }

    /// Until `n` has counted `want` lookups; at most five seconds (of the test's paused clock).
    async fn lookups_reach(n: &ReverseNames, want: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while counts(n).iter().sum::<u64>() < want {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    /// Until `ip` is no longer in `n`'s table; at most five seconds (of the paused clock).
    async fn forgotten(n: &ReverseNames, ip: IpAddr) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while kept(n, ip) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    /// REQ: API-015 (T48.2) — the task itself (`run`), on a node with a local record and no
    /// upstream: after an idle second, five queued addresses are looked up 50 ms apart, not in a
    /// burst, and named (the local record's PTR) or not (private, with no route); an address is
    /// checked again when its turn comes: one the networks no longer cover is forgotten without a
    /// lookup, and turned off, the table is cleared.
    #[tokio::test(start_paused = true)]
    async fn api_015_the_task_paces_lookups_and_checks_each_address_again() {
        let file = telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[record]]\nname = \"pc1.lab.example\"\ntype = \"A\"\nvalue = \"10.0.0.1\"\n\
                 [reverse_dns]\nenabled = true\nnetworks = [\"10.0.0.0/8\"]\n",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::http::tests::sources_in(dir.path());
        s.pipeline = crate::pipeline::tests_support::pipeline_from(&file);
        s.config = arc_swap::ArcSwap::from_pointee(file);
        let src = Arc::new(s);
        let (_stop, stop) = tokio::sync::watch::channel(false);
        tokio::spawn(run(Arc::clone(&src), stop));
        let names = &src.pipeline.reverse_names;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let cfg = src.config.load_full();
        let start = tokio::time::Instant::now();
        for i in 1..=5 {
            names.name(nth(i), &cfg);
        }
        lookups_reach(names, 5).await;
        let spaced = Duration::from_millis(4 * 1000 / RATE);
        assert!(start.elapsed() >= spaced, "{:?}", start.elapsed());
        assert_eq!(counts(names), [1, 4, 0]);
        assert_eq!(names.name(nth(1), &cfg).as_deref(), Some("pc1.lab.example"));
        // The networks change while an address waits: it's forgotten, not looked up.
        let waiting = nth(9);
        names.name(waiting, &cfg);
        let mut narrower = (*cfg).clone();
        narrower.reverse_dns.networks = vec![telltale_config::Cidr::parse("10.1.0.0/16").unwrap()];
        src.config.store(Arc::new(narrower.clone()));
        forgotten(names, waiting).await;
        assert_eq!(counts(names).iter().sum::<u64>(), 5);
        // Turned off while an address waits: the table is cleared.
        names.name(ip("10.1.0.5"), &narrower);
        let mut off = narrower;
        off.reverse_dns.enabled = false;
        src.config.store(Arc::new(off));
        forgotten(names, ip("10.1.0.5")).await;
        assert!(
            src.pipeline
                .reverse_names
                .table
                .lock()
                .unwrap()
                .entries
                .is_empty()
        );
        assert_eq!(counts(names).iter().sum::<u64>(), 5);
    }

    /// REQ: API-015 — at most [`QUEUE`] addresses wait: one more is neither asked for nor
    /// remembered, and is asked for once there is room.
    #[test]
    fn api_015_the_queue_is_bounded() {
        let n = ReverseNames::default();
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["10.0.0.0/8"]);
        for i in 0..QUEUE {
            n.name(nth(i), &cfg);
        }
        let extra = nth(QUEUE);
        assert_eq!(n.name(extra, &cfg), None);
        assert!(!kept(&n, extra), "not remembered while the queue is full");
        assert_eq!(rx.try_recv().ok(), Some(nth(0)));
        n.name(extra, &cfg);
        assert!(kept(&n, extra), "asked for once there is room");
    }

    /// REQ: API-015 — at most [`MAX_ENTRIES`] addresses are remembered: a full table takes a new
    /// one only after a sweep drops expired entries, and is swept at most once a [`SWEEP`], not
    /// on every call.
    #[test]
    fn api_015_a_full_table_is_swept_at_most_once_a_minute() {
        let n = ReverseNames::default();
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["10.0.0.0/8"]);
        for i in 0..MAX_ENTRIES {
            n.store(nth(i), Some((None, 3600)));
        }
        let (a, b, c) = (nth(MAX_ENTRIES), nth(MAX_ENTRIES + 1), nth(MAX_ENTRIES + 2));
        assert_eq!(n.name(a, &cfg), None);
        assert!(!kept(&n, a), "full, nothing expired");
        // Everything expires; the next call within the minute doesn't sweep.
        let now = Instant::now();
        for e in n.table.lock().unwrap().entries.values_mut() {
            e.until = now;
        }
        assert_eq!(n.name(b, &cfg), None);
        assert!(!kept(&n, b));
        assert_eq!(n.table.lock().unwrap().entries.len(), MAX_ENTRIES);
        // A minute later, the sweep drops the expired entries and the address is asked for.
        n.table.lock().unwrap().next_sweep = Some(Instant::now());
        assert_eq!(n.name(c, &cfg), None);
        assert!(kept(&n, c));
        assert_eq!(n.table.lock().unwrap().entries.len(), 1);
        assert_eq!(rx.try_recv().ok(), Some(c));
    }

    /// REQ: API-015 — after an idle stretch the lookups stay at [`RATE`] a second: missed ticks
    /// are not made up for at once.
    #[tokio::test(start_paused = true)]
    async fn api_015_lookups_stay_paced_after_an_idle_stretch() {
        let mut tick = pace();
        tick.tick().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let start = tokio::time::Instant::now();
        for _ in 0..15 {
            tick.tick().await;
        }
        let spaced = Duration::from_millis(14 * 1000 / RATE);
        assert!(start.elapsed() >= spaced, "{:?}", start.elapsed());
    }

    /// REQ: API-015 — the numbers the documentation states, as literals: the other tests compare
    /// with the constants, so they would not notice one of them being changed.
    #[test]
    fn api_015_the_documented_numbers() {
        assert_eq!(RATE, 20);
        assert_eq!(QUEUE, 4096);
        assert_eq!(MAX_ENTRIES, 10_000);
        assert_eq!(SWEEP, Duration::from_secs(60));
        assert_eq!(MIN_KEEP, Duration::from_secs(3600));
        assert_eq!(MAX_KEEP, Duration::from_hours(24));
        assert_eq!(RETRY, Duration::from_secs(300));
    }
}
