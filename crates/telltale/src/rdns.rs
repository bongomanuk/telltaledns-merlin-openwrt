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

use std::collections::HashMap;
use std::net::IpAddr;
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
/// The longest name kept, as for the other sources (a DNS name's presentation form); a longer
/// one names nothing.
const NAME_MAX: usize = 253;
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
}

impl Default for ReverseNames {
    fn default() -> Self {
        let (wanted, rx) = mpsc::channel(QUEUE);
        Self {
            table: Mutex::default(),
            wanted,
            rx: Mutex::new(Some(rx)),
        }
    }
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

    /// Records a lookup's result: `Some((name, ttl))` for an answer (with or without a name; a
    /// name over [`NAME_MAX`] is not kept), `None` for a failure, which keeps the last name and
    /// asks again after [`RETRY`].
    pub(crate) fn store(&self, ip: IpAddr, result: Option<(Option<String>, u32)>) {
        let now = Instant::now();
        let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let e = t.entries.entry(ip).or_insert(Entry {
            name: None,
            until: now,
            asked: false,
        });
        e.asked = false;
        match result {
            Some((name, ttl)) => {
                e.name = name.filter(|n| n.len() <= NAME_MAX);
                e.until = now + Duration::from_secs(u64::from(ttl)).clamp(MIN_KEEP, MAX_KEEP);
            }
            None => e.until = now + RETRY,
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

    /// REQ: API-015 — a name of up to 253 characters is kept; a longer one (a 255-byte wire name
    /// with escaped bytes is up to 1,003) names nothing.
    #[test]
    fn api_015_a_name_over_253_characters_is_not_kept() {
        let n = ReverseNames::default();
        let _rx = n.rx.lock().unwrap().take().unwrap();
        let cfg = on(&["10.0.0.0/8"]);
        let a = ip("10.0.0.9");
        let longest = format!("{}.example", "a".repeat(NAME_MAX - 8));
        n.store(a, Some((Some(longest.clone()), 3600)));
        assert_eq!(n.name(a, &cfg), Some(longest));
        n.store(a, Some((Some("\\255".repeat(250)), 3600)));
        assert_eq!(n.name(a, &cfg), None);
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
        assert_eq!(NAME_MAX, 253);
        assert_eq!(MIN_KEEP, Duration::from_secs(3600));
        assert_eq!(MAX_KEEP, Duration::from_hours(24));
        assert_eq!(RETRY, Duration::from_secs(300));
    }
}
