//! REQ: OBS-046 (ADR-300) — when each configured device last asked: the cluster's merge of the
//! nodes' per-device times, and the rules that turn them into `lastSeen`, `lastSeenState` and
//! `lastSeenSince` on `GET /api/v1/clients`. Pure functions, so every branch is a unit test.

use std::collections::{BTreeMap, HashMap};

use crate::model::{ClientInfo, CountBasis, DeviceActivity, DeviceTime, LastSeenState};

/// How far back a time is kept and shown: 30 days (the seen table's expiry).
pub const WINDOW_S: u64 = 30 * 86_400;

/// REQ: OBS-046 — the nodes' parts as one: per device the latest time (a time after `now` is
/// `now`) and the best basis (one node can count by, then MAC not recognized, then nothing), the
/// latest start of counting (not known when any node's is not), and `incomplete` when any node
/// held back (`None`: a node at privacy level 2 and above, or one that cannot say). `None` when
/// every part is `None`.
#[must_use]
pub fn merge(parts: Vec<Option<DeviceActivity>>, now: u64) -> Option<DeviceActivity> {
    let incomplete = parts
        .iter()
        .any(|p| p.as_ref().is_none_or(|a| a.incomplete));
    let rank = |b: CountBasis| match b {
        CountBasis::Counted => 2,
        CountBasis::MacNotRecognized => 1,
        CountBasis::NotApplicable => 0,
    };
    let mut answered = false;
    let mut since = 0;
    let mut since_known = true;
    let mut devices: BTreeMap<String, DeviceTime> = BTreeMap::new();
    for a in parts.into_iter().flatten() {
        answered = true;
        since_known &= a.since_unix_seconds != 0;
        since = since.max(a.since_unix_seconds);
        for d in a.devices {
            let t = d.last_seen_unix_seconds.min(now);
            match devices.get_mut(&d.name) {
                Some(e) => {
                    e.last_seen_unix_seconds = e.last_seen_unix_seconds.max(t);
                    if rank(d.basis) > rank(e.basis) {
                        e.basis = d.basis;
                    }
                }
                None => {
                    devices.insert(
                        d.name.clone(),
                        DeviceTime {
                            last_seen_unix_seconds: t,
                            ..d
                        },
                    );
                }
            }
        }
    }
    answered.then(|| DeviceActivity {
        since_unix_seconds: if since_known { since } else { 0 },
        incomplete,
        devices: devices.into_values().collect(),
    })
}

/// REQ: OBS-046 — sets `lastSeen`, `lastSeenState` and `lastSeenSince` on `items` from `act`
/// (`now`: Unix seconds). `missing`: some node did not answer, so an absent time is not known. A
/// time within 30 days is `lastSeen` (one after `now` is `now`); an absent one is
/// `none_in_30_days` only when every node answered and counted for 30 days, else `incomplete` (with
/// the date counting began only when that is why); a device with nothing to count by says so.
pub fn apply(items: &mut [ClientInfo], act: &DeviceActivity, now: u64, missing: bool) {
    let floor = now.saturating_sub(WINDOW_S);
    let by_name: HashMap<&str, &DeviceTime> =
        act.devices.iter().map(|d| (d.name.as_str(), d)).collect();
    let answered = !missing && !act.incomplete;
    let since = act.since_unix_seconds;
    let counted_long = since != 0 && since.saturating_add(WINDOW_S) <= now;
    for c in items {
        let found = by_name.get(c.name.as_str()).copied();
        let t = found.map_or(0, |d| d.last_seen_unix_seconds);
        if t != 0 && t >= floor {
            c.last_seen = Some(crate::time::format_us(t.min(now).saturating_mul(1_000_000)));
            continue;
        }
        let state = match found.map(|d| d.basis) {
            Some(CountBasis::NotApplicable) => LastSeenState::NotApplicable,
            Some(CountBasis::MacNotRecognized) => LastSeenState::MacNotRecognized,
            Some(CountBasis::Counted) if answered && counted_long => LastSeenState::NoneIn30Days,
            _ => LastSeenState::Incomplete,
        };
        if state == LastSeenState::Incomplete && found.is_some() && answered && since != 0 {
            c.last_seen_since = Some(crate::time::format_us(since.saturating_mul(1_000_000)));
        }
        c.last_seen_state = Some(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    fn item(name: &str) -> ClientInfo {
        ClientInfo {
            name: name.to_owned(),
            matches: Vec::new(),
            groups: Vec::new(),
            source: "file".to_owned(),
            effective_groups: Vec::new(),
            groups_from: "device".to_owned(),
            groups_by_site: Vec::new(),
            kind: None,
            identity: None,
            last_seen: None,
            last_seen_state: None,
            last_seen_since: None,
        }
    }

    fn dt(name: &str, t: u64, basis: CountBasis) -> DeviceTime {
        DeviceTime {
            name: name.to_owned(),
            last_seen_unix_seconds: t,
            basis,
        }
    }

    fn act(since: u64, devices: Vec<DeviceTime>) -> DeviceActivity {
        DeviceActivity {
            since_unix_seconds: since,
            incomplete: false,
            devices,
        }
    }

    fn iso(t: u64) -> String {
        crate::time::format_us(t * 1_000_000)
    }

    /// The row of `name` after applying `a`.
    fn row(a: &DeviceActivity, name: &str, missing: bool) -> ClientInfo {
        let mut items = vec![item(name)];
        apply(&mut items, a, NOW, missing);
        items.remove(0)
    }

    // REQ: OBS-046 (ADR-300, AC 4) — every branch of the rule: a time within 30 days is shown
    // (one after now reads as now, one older is no time); an absent time is `none_in_30_days` only
    // when every node answered and has counted 30 days; else `incomplete`, with the date counting
    // began only when that is why; a device with nothing to count by says so.
    #[test]
    fn obs_046_the_states() {
        use CountBasis::{Counted, MacNotRecognized, NotApplicable};
        let old = NOW - 31 * DAY;
        let a = act(
            old,
            vec![
                dt("recent", NOW - 3_600, Counted),
                dt("old", NOW - 31 * DAY, Counted),
                dt("edge", NOW - WINDOW_S, Counted),
                dt("future", NOW + 5_000, Counted),
                dt("quiet", 0, Counted),
                dt("net", 0, NotApplicable),
                dt("mac", 0, MacNotRecognized),
                dt("stale-net", NOW - 60, NotApplicable),
            ],
        );
        let r = row(&a, "recent", false);
        assert_eq!(r.last_seen.as_deref(), Some(iso(NOW - 3_600).as_str()));
        assert_eq!((r.last_seen_state, r.last_seen_since), (None, None));
        assert_eq!(
            row(&a, "edge", false).last_seen.as_deref(),
            Some(iso(NOW - WINDOW_S).as_str())
        );
        assert_eq!(
            row(&a, "future", false).last_seen.as_deref(),
            Some(iso(NOW).as_str())
        );
        assert_eq!(
            row(&a, "stale-net", false).last_seen.as_deref(),
            Some(iso(NOW - 60).as_str())
        );
        let r = row(&a, "old", false);
        assert_eq!(r.last_seen, None, "31 days old is no time");
        assert_eq!(r.last_seen_state, Some(LastSeenState::NoneIn30Days));
        assert_eq!(
            row(&a, "quiet", false).last_seen_state,
            Some(LastSeenState::NoneIn30Days)
        );
        assert_eq!(
            row(&a, "net", false).last_seen_state,
            Some(LastSeenState::NotApplicable)
        );
        assert_eq!(
            row(&a, "mac", false).last_seen_state,
            Some(LastSeenState::MacNotRecognized)
        );
        // A node did not answer: not known, no date.
        let r = row(&a, "quiet", true);
        assert_eq!(r.last_seen_state, Some(LastSeenState::Incomplete));
        assert_eq!(r.last_seen_since, None);
        // A node held back (privacy level 2, or cannot say): the same.
        let held = DeviceActivity {
            incomplete: true,
            ..a.clone()
        };
        let r = row(&held, "quiet", false);
        assert_eq!(
            (r.last_seen_state, r.last_seen_since),
            (Some(LastSeenState::Incomplete), None)
        );
        // A device the node did not list.
        let r = row(&a, "unknown", false);
        assert_eq!(
            (r.last_seen_state, r.last_seen_since),
            (Some(LastSeenState::Incomplete), None)
        );
        // Counting began 5 days ago: not known, with the date.
        let young = act(NOW - 5 * DAY, vec![dt("quiet", 0, Counted)]);
        let r = row(&young, "quiet", false);
        assert_eq!(r.last_seen_state, Some(LastSeenState::Incomplete));
        assert_eq!(
            r.last_seen_since.as_deref(),
            Some(iso(NOW - 5 * DAY).as_str())
        );
        // Counting began exactly 30 days ago: complete. A start that is not known (0): no date.
        let exact = act(NOW - WINDOW_S, vec![dt("quiet", 0, Counted)]);
        assert_eq!(
            row(&exact, "quiet", false).last_seen_state,
            Some(LastSeenState::NoneIn30Days)
        );
        let unknown = act(0, vec![dt("quiet", 0, Counted)]);
        let r = row(&unknown, "quiet", false);
        assert_eq!(
            (r.last_seen_state, r.last_seen_since),
            (Some(LastSeenState::Incomplete), None)
        );
    }

    // REQ: OBS-046 (ADR-300, AC 5) — the cluster's part: the latest time per device over the nodes
    // (a time after now reads as now), the best basis, the latest start of counting, and
    // `incomplete` when a node held back; nothing when every node did.
    #[test]
    fn obs_046_merge_takes_the_latest_over_the_nodes() {
        use CountBasis::{Counted, MacNotRecognized, NotApplicable};
        let a = act(
            NOW - 40 * DAY,
            vec![
                dt("tv", NOW - 500, Counted),
                dt("phone", 0, NotApplicable),
                dt("only-here", NOW - 10, Counted),
                dt("sky", NOW + 9_000, Counted),
            ],
        );
        let b = act(
            NOW - 2 * DAY,
            vec![
                dt("tv", NOW - 900, Counted),
                dt("phone", NOW - 20, MacNotRecognized),
                dt("sky", NOW - 1, Counted),
            ],
        );
        let m = merge(vec![Some(a.clone()), Some(b.clone())], NOW).unwrap();
        let get = |n: &str| m.devices.iter().find(|d| d.name == n).unwrap();
        assert_eq!(get("tv").last_seen_unix_seconds, NOW - 500);
        assert_eq!(get("phone").last_seen_unix_seconds, NOW - 20);
        assert_eq!(get("phone").basis, MacNotRecognized, "the better basis");
        assert_eq!(get("only-here").last_seen_unix_seconds, NOW - 10);
        assert_eq!(
            get("sky").last_seen_unix_seconds,
            NOW,
            "after now reads as now"
        );
        assert_eq!(m.since_unix_seconds, NOW - 2 * DAY, "the latest start");
        assert!(!m.incomplete);
        let m = merge(vec![Some(a), None, Some(b)], NOW).unwrap();
        assert!(m.incomplete, "a node held back");
        assert!(merge(vec![None, None], NOW).is_none());
        assert!(merge(Vec::new(), NOW).is_none());
    }
}
