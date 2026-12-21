//! REQ: CLU-014 (ADR-151) — who uses this node, for failover drills and the affinity view.
//!
//! - [`Seen`]: per client key (a workload's key for pods, FLT-017) the first and last time it
//!   asked this node, how often in all, and per day over the last week. A drill's baseline is
//!   the devices seen in the hour before it; the affinity view sums the days. Capped at
//!   [`MAX_CLIENTS`]: past it, new clients aren't tracked and `overflow` counts them. Saved by
//!   the binary hourly and at shutdown; entries unseen for [`EXPIRY_S`] go.
//! - [`Window`]: while a drill runs anywhere in the cluster, every node keeps per client the
//!   first and last query, how many, how many it dropped, and the first one it dropped. The
//!   drilled node merges every node's window into the report.
//!
//! Both are updated on the telemetry thread with the analytics (after exclusions and probes),
//! never on the query path.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{QueryEvent, Status};

/// Most clients a table keeps.
pub const MAX_CLIENTS: usize = 4_096;
/// A client unseen this long leaves the seen table.
pub const EXPIRY_S: u64 = 30 * 86_400;
/// Days kept per client for the affinity view (today and the six before).
pub const DAYS: usize = 7;
/// REQ: OBS-046 (ADR-300) — most client-ID devices the last-seen counter keeps: the hard bound
/// (a key can only come from a configured device's span, and the 30-day expiry drops the rest).
pub const MAX_DEVICES: usize = MAX_CLIENTS;

/// One client in the seen table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenEntry {
    pub first_s: u64,
    pub last_s: u64,
    pub queries: u64,
    /// `(day index, queries)` by `day % DAYS`.
    #[serde(default)]
    pub days: [(u32, u32); DAYS],
}

impl SeenEntry {
    /// Queries in the `n` days up to `now_s` (today included).
    pub fn recent(&self, now_s: u64, n: usize) -> u64 {
        let today = day(now_s);
        let n = u32::try_from(n.clamp(1, DAYS)).unwrap_or(1);
        self.days
            .iter()
            .filter(|(d, _)| *d + n > today && *d <= today)
            .map(|(_, q)| u64::from(*q))
            .sum()
    }
}

fn day(ts_s: u64) -> u32 {
    u32::try_from(ts_s / 86_400).unwrap_or(u32::MAX)
}

/// Every client that asked this node, bounded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// Keyed by the client's 16-byte address (or analytics key).
    #[serde(with = "pairs")]
    pub clients: HashMap<[u8; 16], SeenEntry>,
    /// Clients not tracked because the table was full.
    pub overflow: u64,
    /// REQ: OBS-046 (ADR-300) — the latest query second per client-ID device key
    /// ([`crate::client_id::key`]). Kept apart from `clients`: a device key stays out of the
    /// seen table and the drill tables (ADR-218 condition 8). At most [`MAX_DEVICES`] entries;
    /// an entry older than [`EXPIRY_S`] goes. Only keys and times are stored.
    #[serde(default, with = "device_pairs")]
    pub devices: HashMap<[u8; 16], u64>,
    /// REQ: OBS-046 (ADR-300) — the Unix second from which this node's per-device times are
    /// complete (`0`: not set yet). The binary sets it to the process start when the saved file has
    /// none; it moves to now on every tick at query-log privacy level 2 and above.
    #[serde(default)]
    pub since_s: u64,
    /// REQ: OBS-046 — `since_s` was stamped by this process from a clock that may not be set yet
    /// (a Pi has no RTC): a step of the clock moves it, until the first save. Not saved.
    #[serde(skip)]
    pub since_provisional: bool,
}

impl Seen {
    /// REQ: OBS-046 — counts a query of the device with `key` at `ts_s`: the latest time wins; a
    /// new key past [`MAX_DEVICES`] is not counted.
    pub fn touch_device(&mut self, key: [u8; 16], ts_s: u64) {
        let full = self.devices.len() >= MAX_DEVICES;
        match self.devices.get_mut(&key) {
            Some(t) => *t = (*t).max(ts_s),
            None if full => {}
            None => {
                self.devices.insert(key, ts_s);
            }
        }
    }

    /// REQ: OBS-046 — the hub followed a step of the wall clock and it is `now_s`: a `since_s` this
    /// process stamped from a clock that was not set yet moves with it.
    pub fn clock_step(&mut self, now_s: u64) {
        if self.since_provisional {
            self.since_s = now_s;
        }
    }

    /// Counts one query from `client` at `ts_s`.
    pub fn add(&mut self, client: [u8; 16], ts_s: u64) {
        let full = self.clients.len() >= MAX_CLIENTS;
        let e = match self.clients.get_mut(&client) {
            Some(e) => e,
            None if full => {
                self.overflow = self.overflow.saturating_add(1);
                return;
            }
            None => self.clients.entry(client).or_insert_with(|| SeenEntry {
                first_s: ts_s,
                ..SeenEntry::default()
            }),
        };
        e.first_s = e.first_s.min(ts_s);
        e.last_s = e.last_s.max(ts_s);
        e.queries = e.queries.saturating_add(1);
        let d = day(ts_s);
        let slot = &mut e.days[usize::try_from(d).unwrap_or(0) % DAYS];
        if slot.0 != d {
            *slot = (d, 0);
        }
        slot.1 = slot.1.saturating_add(1);
    }

    /// Clients seen in `[from_s, to_s]`.
    pub fn between(&self, from_s: u64, to_s: u64) -> impl Iterator<Item = (&[u8; 16], &SeenEntry)> {
        self.clients
            .iter()
            .filter(move |(_, e)| e.last_s >= from_s && e.first_s <= to_s)
    }

    /// Drops clients unseen for [`EXPIRY_S`]. REQ: OBS-046 — the same for the device counter. A
    /// time after `now_s` stays as it is, and so does the start of counting: a clock that is behind
    /// the saved data (a node that starts without a clock) must not rewrite them; the reads show a
    /// time after now as now.
    pub fn expire(&mut self, now_s: u64) {
        self.clients
            .retain(|_, e| e.last_s.saturating_add(EXPIRY_S) >= now_s);
        self.devices
            .retain(|_, t| t.saturating_add(EXPIRY_S) >= now_s);
    }

    /// Folds a saved table in (after a restart): earliest first, latest last, counts added.
    pub fn merge(&mut self, other: Seen) {
        for (k, o) in other.clients {
            if !self.clients.contains_key(&k) && self.clients.len() >= MAX_CLIENTS {
                self.overflow = self.overflow.saturating_add(1);
                continue;
            }
            let e = self.clients.entry(k).or_insert_with(|| SeenEntry {
                first_s: o.first_s,
                ..SeenEntry::default()
            });
            e.first_s = e.first_s.min(o.first_s);
            e.last_s = e.last_s.max(o.last_s);
            e.queries = e.queries.saturating_add(o.queries);
            for (d, q) in o.days {
                let slot = &mut e.days[usize::try_from(d).unwrap_or(0) % DAYS];
                if slot.0 == d {
                    slot.1 = slot.1.saturating_add(q);
                } else if slot.0 < d {
                    *slot = (d, q);
                }
            }
        }
        self.overflow = self.overflow.saturating_add(other.overflow);
        // REQ: OBS-046 — the latest time per device key, within the cap; times are complete only
        // from the later of two starts (when both are set).
        for (k, t) in other.devices {
            self.touch_device(k, t);
        }
        self.since_s = match (self.since_s, other.since_s) {
            (0, o) => o,
            (s, 0) => s,
            (s, o) => s.max(o),
        };
    }
}

/// One client during a drill window, on one node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowEntry {
    pub first_ms: u64,
    pub last_ms: u64,
    pub queries: u32,
    /// Queries this node didn't answer because of the drill.
    pub drilled: u32,
    /// The first and last of those (0: none).
    pub first_drilled_ms: u64,
    pub last_drilled_ms: u64,
}

/// What one node saw while a drill ran (its "part" of the report).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub id: String,
    pub since_ms: u64,
    #[serde(with = "pairs")]
    pub clients: HashMap<[u8; 16], WindowEntry>,
    pub overflow: u64,
}

impl Window {
    pub fn new(id: &str, since_ms: u64) -> Self {
        Self {
            id: id.to_owned(),
            since_ms,
            ..Self::default()
        }
    }

    /// Counts one query.
    pub fn add(&mut self, e: &QueryEvent) {
        let ms = e.ts_us / 1_000;
        if ms < self.since_ms {
            return;
        }
        let full = self.clients.len() >= MAX_CLIENTS;
        let w = match self.clients.get_mut(&e.client_ip) {
            Some(w) => w,
            None if full => {
                self.overflow = self.overflow.saturating_add(1);
                return;
            }
            None => self.clients.entry(e.client_ip).or_insert(WindowEntry {
                first_ms: ms,
                ..WindowEntry::default()
            }),
        };
        w.first_ms = w.first_ms.min(ms);
        w.last_ms = w.last_ms.max(ms);
        w.queries = w.queries.saturating_add(1);
        if e.status == Status::Drilled {
            w.drilled = w.drilled.saturating_add(1);
            if w.first_drilled_ms == 0 || ms < w.first_drilled_ms {
                w.first_drilled_ms = ms;
            }
            w.last_drilled_ms = w.last_drilled_ms.max(ms);
        }
    }
}

/// `HashMap<[u8; 16], V>` as a list of pairs (JSON keys must be strings).
mod pairs {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer, V: Serialize>(
        m: &HashMap<[u8; 16], V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut v: Vec<(&[u8; 16], &V)> = m.iter().collect();
        v.sort_by_key(|(k, _)| **k);
        v.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        d: D,
    ) -> Result<HashMap<[u8; 16], V>, D::Error> {
        Ok(Vec::<([u8; 16], V)>::deserialize(d)?.into_iter().collect())
    }
}

/// REQ: OBS-046 — the device times as a list of `(key, second)` pairs, in no order (the table is
/// small and not compared as text): no sort, which `pairs` needs for the seen table's stable file,
/// so this adds no sorting code to the binary.
mod device_pairs {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        m: &HashMap<[u8; 16], u64>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(m)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<HashMap<[u8; 16], u64>, D::Error> {
        Ok(Vec::<([u8; 16], u64)>::deserialize(d)?
            .into_iter()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> [u8; 16] {
        std::net::Ipv4Addr::new(192, 168, 1, last)
            .to_ipv6_mapped()
            .octets()
    }

    // REQ: CLU-014 (AC 6) — the seen table: first/last/counts per client, capped with
    // `overflow` counted, days for the affinity view, expiry, and a lossless round trip.
    #[test]
    fn clu_014_seen_table_caps_counts_and_round_trips() {
        let mut s = Seen::default();
        let t = 20_000 * 86_400;
        s.add(ip(10), t);
        s.add(ip(10), t + 60);
        s.add(ip(10), t + 86_400);
        let e = &s.clients[&ip(10)];
        assert_eq!((e.first_s, e.last_s, e.queries), (t, t + 86_400, 3));
        assert_eq!(e.recent(t + 86_400, 1), 1, "today only");
        assert_eq!(e.recent(t + 86_400, 7), 3, "the week");
        for i in 0..MAX_CLIENTS {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            s.add(k, t);
        }
        assert_eq!(s.clients.len(), MAX_CLIENTS);
        assert_eq!(s.overflow, 1, "one past the cap");
        assert_eq!(s.between(t + 86_400, t + 86_400).count(), 1);
        let json = serde_json::to_vec(&s).unwrap();
        assert_eq!(serde_json::from_slice::<Seen>(&json).unwrap(), s);
        s.expire(t + EXPIRY_S + 1);
        assert_eq!(s.clients.len(), 1, "the one seen a day later stays");
        // A restart: the saved table merges into what was counted since.
        let mut after = Seen::default();
        after.add(ip(10), t + 2 * 86_400);
        after.merge(s);
        let e = &after.clients[&ip(10)];
        assert_eq!((e.first_s, e.queries), (t, 4));
    }

    fn device(n: u64) -> [u8; 16] {
        crate::client_id::key(&format!("device-{n}"))
    }

    fn query(ts_s: u64, client: [u8; 16]) -> crate::event::Record {
        crate::event::Record::Query(
            QueryEvent {
                ts_us: ts_s * 1_000_000,
                client_ip: client,
                client_ref: 1,
                group: 0,
                qtype: 1,
                qclass: 1,
                rcode: Some(0),
                status: Status::Forwarded,
                proto: crate::Proto::Dot,
                flags: 0x8180,
                rule: None,
                upstream: 1,
                attempts: 1,
                t_total_us: 100,
                t_dnssec_us: 0,
                t_upstream_us: 90,
                resp_size: 60,
                answers: 1,
            },
            crate::event::Name::from_wire(b"\x07example\x03com\x00"),
        )
    }

    // REQ: OBS-046 (ADR-300, AC 1) — a client-ID device's query moves its counter time (the latest
    // wins) and writes no seen-table row, no drill window entry; a forged-source value counts
    // nowhere here; a real address goes to the seen table only.
    #[test]
    fn obs_046_a_client_id_event_updates_the_device_counter_only() {
        let mut agg = crate::Aggregates::new();
        agg.start_window("d1", 0);
        let k = device(1);
        let t0 = 1_800_000_000;
        agg.record(&query(t0, k));
        agg.record(&query(t0 + 90, k));
        agg.record(&query(t0 + 30, k));
        agg.record(&query(t0 + 10, crate::client_id::FORGED));
        agg.record(&query(t0 + 20, ip(7)));
        assert_eq!(
            agg.seen().devices.get(&k),
            Some(&(t0 + 90)),
            "the latest wins"
        );
        assert_eq!(agg.seen().devices.len(), 1, "the forged value is no device");
        assert!(
            !agg.seen().clients.contains_key(&k),
            "never in the seen table"
        );
        assert!(agg.seen().clients.contains_key(&ip(7)), "a real address is");
        assert!(
            !agg.window().unwrap().clients.contains_key(&k),
            "never in a drill window"
        );
    }

    // REQ: OBS-046 (ADR-300, AC 2; review must 1) — the counter holds at most MAX_DEVICES entries (a
    // new key past it is not counted, a known key still moves), nothing is pruned against any
    // list of devices (only the cap and the 30-day expiry bound it), the expiry drops what is
    // older than 30 days, and a time after "now" (a clock behind the saved data) is kept as it is.
    #[test]
    fn obs_046_the_counter_is_capped_and_expires_and_clamps() {
        let t = 20_000 * 86_400;
        let mut s = Seen::default();
        for i in 0..MAX_DEVICES {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&crate::client_id::PREFIX);
            k[8..].copy_from_slice(&(i as u64).to_be_bytes());
            s.touch_device(k, t);
        }
        assert_eq!(s.devices.len(), MAX_DEVICES);
        s.touch_device(device(99_999), t + 5);
        assert_eq!(s.devices.len(), MAX_DEVICES, "past the cap: not counted");
        assert!(!s.devices.contains_key(&device(99_999)));
        let first = *s.devices.keys().next().unwrap();
        s.touch_device(first, t + 7);
        assert_eq!(s.devices[&first], t + 7, "a known key still moves");
        s.touch_device(first, t + 3);
        assert_eq!(s.devices[&first], t + 7, "never backwards");
        assert_eq!(s.clients.len(), 0, "the seen table is not touched");

        // Expiry: 30 days since the last query; a time after now is kept (the reads clamp it).
        let mut s = Seen::default();
        let (old, edge, fresh, future) = (device(1), device(2), device(3), device(4));
        s.touch_device(old, t);
        s.touch_device(edge, t + 100);
        s.touch_device(fresh, t + EXPIRY_S + 50);
        s.touch_device(future, t + EXPIRY_S + 5_000);
        s.since_s = t + EXPIRY_S + 9_000;
        let now = t + EXPIRY_S + 100;
        s.expire(now);
        assert!(!s.devices.contains_key(&old), "30 days and a second old");
        assert_eq!(s.devices[&edge], t + 100, "exactly 30 days stays");
        assert_eq!(s.devices[&fresh], t + EXPIRY_S + 50);
        // A time after now is kept as it is (the reads show it as now): a clock that is behind
        // the saved data, as at the start of a node without a clock, must not rewrite history.
        assert_eq!(s.devices[&future], t + EXPIRY_S + 5_000);
        assert_eq!(s.since_s, t + EXPIRY_S + 9_000, "nor the start of counting");
    }

    // REQ: OBS-046 (ADR-300) — a node that starts with its clock behind the saved data (a Pi without
    // a clock) keeps every stored time and the start of counting through the expiry, so that when
    // the clock is right again the devices read as last seen when they were, not as quiet.
    #[test]
    fn obs_046_a_clock_behind_the_saved_data_leaves_the_times_and_the_start_alone() {
        let yesterday = 20_000 * 86_400;
        let mut s = Seen::default();
        s.touch_device(device(1), yesterday + 3_600);
        s.touch_device(device(2), yesterday + 7_200);
        s.since_s = yesterday - 10 * 86_400;
        let before = s.clone();
        // The boot clock reads 1970 plus a minute.
        s.expire(60);
        assert_eq!(s, before, "nothing is pulled back to the clock");
        s.expire(yesterday + 86_400);
        assert_eq!(s.devices, before.devices);
        assert_eq!(s.since_s, before.since_s);
    }

    // REQ: OBS-046 (ADR-300, AC 1) — the saved file: the new fields round trip, `since_provisional`
    // is not saved, a file from before this change (no `devices`, no `since_s`) reads, and a build
    // that does not know the fields reads a new file.
    #[test]
    fn obs_046_the_file_round_trips_and_an_old_file_reads() {
        #[derive(Deserialize)]
        struct OldSeen {
            clients: Vec<([u8; 16], SeenEntry)>,
            overflow: u64,
        }
        let t = 20_000 * 86_400;
        let mut s = Seen::default();
        s.add(ip(10), t);
        s.touch_device(device(1), t + 5);
        s.touch_device(device(2), t + 9);
        s.since_s = t - 86_400;
        s.since_provisional = true;
        let json = serde_json::to_vec(&s).unwrap();
        let back: Seen = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.devices, s.devices);
        assert_eq!(back.since_s, s.since_s);
        assert!(!back.since_provisional, "not saved");
        // A 0.13 file.
        let old = br#"{"clients":[],"overflow":3}"#;
        let r: Seen = serde_json::from_slice(old).unwrap();
        assert_eq!((r.devices.len(), r.since_s, r.overflow), (0, 0, 3));
        // An older build ignores the fields it does not know.
        let older: OldSeen = serde_json::from_slice(&json).unwrap();
        assert_eq!((older.clients.len(), older.overflow), (1, 0));
    }

    // REQ: OBS-046 (ADR-300) — folding a saved file into a counter that already holds times keeps
    // the latest time per key, respects the cap, and the start of counting is the later of the two
    // when both are set (a time is complete only from the later start), else the one that is set.
    #[test]
    fn obs_046_merge_keeps_the_latest() {
        let now = 20_000 * 86_400;
        let mut mine = Seen::default();
        mine.touch_device(device(1), now + 10);
        mine.touch_device(device(2), now + 50);
        let mut saved = Seen::default();
        saved.touch_device(device(1), now + 40);
        saved.touch_device(device(2), now + 20);
        saved.touch_device(device(3), now + 5);
        saved.since_s = now - 100;
        mine.merge(saved);
        assert_eq!(mine.devices[&device(1)], now + 40);
        assert_eq!(mine.devices[&device(2)], now + 50);
        assert_eq!(mine.devices[&device(3)], now + 5);
        assert_eq!(
            mine.since_s,
            now - 100,
            "unset on one side: the one that is set"
        );
        let mut later = Seen {
            since_s: now,
            ..Seen::default()
        };
        let earlier = Seen {
            since_s: now - 500,
            ..Seen::default()
        };
        later.merge(earlier);
        assert_eq!(later.since_s, now, "both set: the later start");
        // The cap holds across a merge.
        let mut full = Seen::default();
        for i in 0..MAX_DEVICES as u64 {
            let mut key = [0u8; 16];
            key[8..].copy_from_slice(&i.to_be_bytes());
            full.touch_device(key, now);
        }
        let mut more = Seen::default();
        more.touch_device(device(77), now);
        full.merge(more);
        assert_eq!(full.devices.len(), MAX_DEVICES);
    }

    // REQ: OBS-046 (ADR-300; review must 2) — a start stamped by this process from a clock that was
    // not set yet moves with the step of that clock; a start read from a file does not.
    #[test]
    fn obs_046_a_start_stamped_before_a_clock_step_moves_with_it() {
        let mut s = Seen {
            since_s: 1_000,
            since_provisional: true,
            ..Seen::default()
        };
        s.clock_step(1_800_000_000);
        assert_eq!(s.since_s, 1_800_000_000, "the unset clock was stepped");
        let mut kept = Seen {
            since_s: 1_700_000_000,
            ..Seen::default()
        };
        kept.clock_step(1_800_000_000);
        assert_eq!(
            kept.since_s, 1_700_000_000,
            "a start read from the file stays"
        );
    }

    // REQ: OBS-046 (ADR-300, AC 1) — privacy level 2 and above records no device (the event has no
    // client), and every tick at that level moves the start of counting to now, so lowering the
    // level later says the times are complete only from then; a stored time stays.
    #[test]
    fn obs_046_level_2_records_nothing_and_restarts_the_count() {
        let mut agg = crate::Aggregates::new();
        let t = 1_800_000_000;
        agg.record_private(&query(t, device(1)), 0);
        agg.seen_mut().since_s = t - 86_400;
        agg.record_private(&query(t + 60, device(1)), 2);
        assert_eq!(
            agg.seen().devices.get(&device(1)),
            Some(&t),
            "level 2 adds nothing"
        );
        assert_eq!(agg.seen().devices.len(), 1);
        agg.close_client_slots_with(t + 70, 2, || None, || 0);
        assert_eq!(agg.seen().since_s, t + 70, "the count restarts at level 2");
        agg.close_client_slots_with(t + 90, 0, || None, || 0);
        assert_eq!(
            agg.seen().since_s,
            t + 70,
            "and stays when the level is lowered"
        );
        assert_eq!(
            agg.seen().devices.get(&device(1)),
            Some(&t),
            "stored time kept"
        );
    }

    // REQ: OBS-046 (review must 2) — the wiring: the aggregator thread, when its hub follows a step
    // of the wall clock, moves a start this process stamped; and at privacy level 2 each tick moves
    // the start to now.
    #[test]
    fn obs_046_the_thread_follows_a_clock_step_and_level_2() {
        use std::time::{Duration, Instant};
        let hub = crate::Hub::new(1 << 16);
        {
            let mut a = hub.aggregates();
            let s = a.seen_mut();
            s.since_s = 1_000;
            s.since_provisional = true;
        }
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(0));
        assert!(
            hub.resync_to(wall + 3_600_000_000, Instant::now())
                .is_some()
        );
        let aggregator = hub
            .spawn_aggregator(Duration::from_millis(5), None)
            .unwrap();
        let mut got = 0;
        for _ in 0..400 {
            got = hub.aggregates().seen().since_s;
            if got > 1_000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(got > 1_700_000_000, "moved with the clock step, got {got}");
        drop(aggregator);

        let hub = crate::Hub::new(1 << 16);
        hub.set_privacy(2);
        hub.aggregates().seen_mut().since_s = 1_000;
        let aggregator = hub
            .spawn_aggregator(Duration::from_millis(5), None)
            .unwrap();
        let mut got = 0;
        for _ in 0..400 {
            got = hub.aggregates().seen().since_s;
            if got > 1_000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(got > 1_700_000_000, "level 2 restarts the count, got {got}");
        drop(aggregator);
    }

    // REQ: CLU-014 — a drill window counts queries and dropped ones per client, from its start.
    #[test]
    fn clu_014_window_counts_drilled_queries() {
        let mut w = Window::new("d1", 1_000);
        let ev = |ms: u64, status| QueryEvent {
            ts_us: ms * 1_000,
            client_ip: ip(14),
            client_ref: 0,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: None,
            status,
            proto: crate::Proto::Udp,
            flags: 0,
            rule: None,
            upstream: 0,
            attempts: 0,
            t_total_us: 0,
            t_dnssec_us: 0,
            t_upstream_us: 0,
            resp_size: 0,
            answers: 0,
        };
        w.add(&ev(999, Status::Cached));
        w.add(&ev(1_500, Status::Drilled));
        w.add(&ev(2_500, Status::Drilled));
        w.add(&ev(3_000, Status::Cached));
        let e = w.clients[&ip(14)];
        assert_eq!(
            (e.queries, e.drilled),
            (3, 2),
            "the one before the start isn't counted"
        );
        assert_eq!((e.first_drilled_ms, e.last_drilled_ms), (1_500, 2_500));
        assert_eq!((e.first_ms, e.last_ms), (1_500, 3_000));
    }
}
