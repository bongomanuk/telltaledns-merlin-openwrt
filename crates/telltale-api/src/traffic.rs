//! REQ: OBS-050 (ADR-320) — what made up the traffic of a stretch of time, read from the query log:
//! the counts each node makes ([`TrafficQuery`], [`TrafficPart`]), how they are merged, and the
//! answer of `GET /api/v1/analytics/changes` ("what caused this?"): the clients and names that added
//! the most queries compared with the median of the four equal stretches just before. REQ: OBS-051
//! (ADR-321) — and the same counts as the dashboard chart's view by client
//! (`GET /api/v1/analytics/breakdown`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::model::{Step, TimeBucket};
use crate::problem::{Code, Problem};
use crate::{Backend, Shared, blocking, check_scope, pick, time_param};

/// How many equal stretches before the chosen one "usual" is the median of.
pub const STRETCHES: u32 = 4;
/// The longest stretch `changes` explains.
pub const MAX_CHANGES_WINDOW_S: u64 = 6 * 3600;
/// The shortest stretch.
pub const MIN_WINDOW_S: u64 = 60;
/// REQ: OBS-051 (ADR-321) — the longest range the view by client draws.
pub const MAX_BREAKDOWN_WINDOW_S: u64 = 48 * 3600;
/// Clients a node returns for that view: each has a count per bucket, so fewer than for a list.
const CHART_NODE_TOP: u32 = 200;
/// Most bins one count makes.
pub const MAX_BINS: u32 = 240;
/// The longest span one count reads (five stretches of six hours, or 48 hours of a chart).
pub const MAX_SPAN_S: u64 = 50 * 3600;
/// Most clients (and names) a node returns per ranking.
pub const NODE_TOP: u32 = 500;
/// The rollups keep minutes this long: past it, what was logged is not compared with what was
/// counted.
const COUNTED_REACH_S: u64 = 7 * 86_400;

/// One count over the query logs: `bins` bins of `bin_us`, the first starting at `from_us`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQuery {
    /// Unix microseconds.
    pub from_us: u64,
    pub bin_us: u64,
    pub bins: u32,
    /// Count names too.
    pub names: bool,
    /// Only this client's queries (its key: an address, or `namespace/kind/name`) in `totals`,
    /// `statuses`, and `names`.
    pub client: Option<String>,
    /// Rank by the rise of the last bin over the others as well as by size.
    pub rise: bool,
    /// Keys a node returns per ranking.
    pub top: u32,
}

impl TrafficQuery {
    pub fn to_us(&self) -> u64 {
        self.from_us
            .saturating_add(self.bin_us.saturating_mul(u64::from(self.bins)))
    }

    /// REQ: CLU-004 — a peer's count isn't trusted to be small: checked before a row is read.
    pub fn check(&self) -> Result<(), String> {
        let span = self.bin_us.saturating_mul(u64::from(self.bins));
        if self.bins == 0
            || self.bins > MAX_BINS
            || self.bin_us < 1_000_000
            || span > MAX_SPAN_S.saturating_mul(1_000_000)
            || self.top > NODE_TOP
            || self.client.as_ref().is_some_and(|c| c.len() > 512)
        {
            return Err("this count is larger than any the API makes".to_owned());
        }
        Ok(())
    }
}

/// Which query logs a node counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficLogs {
    /// Its own and every log delivered to it.
    All,
    /// Its own only.
    Own,
    /// Only what this node (its ID) delivered here.
    ShippedFrom(String),
    /// Only what the nodes of this site delivered here.
    ShippedSite(String),
    /// Its own, and what the nodes of this site delivered here: one read for a node that is both.
    OwnAndShippedSite(String),
}

/// A client's or a name's queries per bin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficKey {
    /// A client's address or `namespace/kind/name`; or a name.
    pub key: String,
    /// A pod address the workload history does not cover at the time of its queries: the workload
    /// that holds it **now**, which may not be the one that asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_now: Option<String>,
    pub counts: Vec<u64>,
}

/// How far one node's query log reaches (its own log and what it delivered, wherever that is kept).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReach {
    /// The node's ID.
    pub node: String,
    /// What it is called: its site, else its ID.
    pub label: String,
    pub oldest_us: u64,
    pub newest_us: u64,
}

/// One node's (or the merged) counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficPart {
    /// Every logged query per bin, whatever client was asked for.
    pub all: Vec<u64>,
    /// The queries per bin (of the client asked for, when one is).
    pub totals: Vec<u64>,
    /// The same by status.
    pub statuses: Vec<(String, Vec<u64>)>,
    pub clients: Vec<TrafficKey>,
    pub names: Vec<TrafficKey>,
    /// Counted in full at and after this (µs); older rows were left out by a bound.
    pub complete_from_us: u64,
    /// The oldest query the logs read hold.
    pub log_from_us: Option<u64>,
    /// Why rows were left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// More distinct clients or names than a count tracks: the rest are only in the totals.
    #[serde(default)]
    pub keys_capped: bool,
    #[serde(default)]
    pub clients_hidden: bool,
    #[serde(default)]
    pub names_hidden: bool,
    /// How far each lasting node's log reaches. Resolver pods, which come and go, are not listed.
    #[serde(default)]
    pub nodes: Vec<NodeReach>,
}

fn add(into: &mut Vec<u64>, from: &[u64]) {
    if into.len() < from.len() {
        into.resize(from.len(), 0);
    }
    for (a, b) in into.iter_mut().zip(from) {
        *a = a.saturating_add(*b);
    }
}

/// The nodes' counts added up.
pub fn merge(parts: Vec<TrafficPart>, bins: u32) -> TrafficPart {
    let bins = bins as usize;
    let mut out = TrafficPart {
        all: vec![0; bins],
        totals: vec![0; bins],
        ..TrafficPart::default()
    };
    let mut statuses: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut clients: HashMap<String, TrafficKey> = HashMap::new();
    let mut names: HashMap<String, TrafficKey> = HashMap::new();
    let mut nodes: BTreeMap<String, NodeReach> = BTreeMap::new();
    for p in parts {
        // One node's log can be in several places (its buffer, and what it delivered).
        for n in p.nodes {
            match nodes.get_mut(&n.node) {
                Some(e) => {
                    e.oldest_us = e.oldest_us.min(n.oldest_us);
                    e.newest_us = e.newest_us.max(n.newest_us);
                }
                None => {
                    nodes.insert(n.node.clone(), n);
                }
            }
        }
        add(&mut out.all, &p.all);
        add(&mut out.totals, &p.totals);
        for (s, counts) in p.statuses {
            add(statuses.entry(s).or_insert_with(|| vec![0; bins]), &counts);
        }
        for (list, map) in [(p.clients, &mut clients), (p.names, &mut names)] {
            for k in list {
                let e = map.entry(k.key.clone()).or_insert_with(|| TrafficKey {
                    key: k.key,
                    holder_now: None,
                    counts: vec![0; bins],
                });
                add(&mut e.counts, &k.counts);
                e.holder_now = e.holder_now.take().or(k.holder_now);
            }
        }
        out.complete_from_us = out.complete_from_us.max(p.complete_from_us);
        out.log_from_us = match (out.log_from_us, p.log_from_us) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        out.stopped = out.stopped.take().or(p.stopped);
        out.keys_capped |= p.keys_capped;
        out.clients_hidden |= p.clients_hidden;
        out.names_hidden |= p.names_hidden;
    }
    out.nodes = nodes.into_values().collect();
    out.statuses = statuses.into_iter().collect();
    out.clients = clients.into_values().collect();
    out.names = names.into_values().collect();
    for v in [&mut out.all, &mut out.totals] {
        v.truncate(bins);
    }
    out
}

/// The median of `values` (the mean of the middle two of an even count, rounded).
pub fn median(values: &[u64]) -> Option<u64> {
    let mut v = values.to_vec();
    v.sort_unstable();
    let n = v.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(v[n / 2]),
        _ => Some(v[n / 2 - 1].midpoint(v[n / 2])),
    }
}

/// `GET /api/v1/analytics/changes` parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ChangesParams {
    /// Start of the stretch to explain: RFC 3339, Unix seconds, or relative (`-1h`). Default: one
    /// hour before `to`. Rounded down to a whole minute.
    pub from: Option<String>,
    /// End of the stretch (default: now). Rounded up to a whole minute. The stretch is 1 minute to
    /// 6 hours.
    pub to: Option<String>,
    /// Only this client's queries, so that the names are its names: a `clients[].client` value
    /// (an address, or `namespace/kind/name`).
    pub client: Option<String>,
    /// Which nodes: `cluster` (default), `node:<name or ID>`, `node:local`, or `site:<name>`.
    pub scope: Option<String>,
    /// Most clients and most names returned (1 to 100, default 10).
    pub limit: Option<usize>,
}

/// A count in the stretch and what is usual.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Compared {
    pub count: u64,
    /// The median of the earlier stretches used; absent when there is nothing to compare with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usual: Option<u64>,
}

/// Queries of one status.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusChange {
    /// `blocked`, `cached`, `forwarded`, ...
    pub status: String,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usual: Option<u64>,
}

/// A client that rose (or, with nothing to compare with, one of the busiest).
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangedClient {
    /// The client's address, or its workload (`namespace/kind/name`): what `client=` here and on
    /// `GET /api/v1/queries` take.
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `name` is who holds the address **now**; another device may have held it then.
    pub name_current: bool,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usual: Option<u64>,
    /// `count - usual`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<u64>,
    /// `added` as a share of the whole rise (percent, at most 100).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_percent: Option<f64>,
    /// It asked nothing in any earlier stretch used.
    pub new: bool,
}

/// A name that rose (or one of the most asked).
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangedName {
    pub name: String,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usual: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<u64>,
    pub new: bool,
}

/// One of the four stretches before the chosen one.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EarlierStretch {
    pub from_unix_seconds: u64,
    pub to_unix_seconds: u64,
    /// Part of "usual".
    pub used: bool,
    /// Why not: `before_log` (the log does not reach back that far), `cut_short` (the read stopped
    /// first), `no_data` (nothing was logged or counted), `partly_logged` (the log holds a much
    /// smaller part of it than of the chosen stretch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// REQ: OBS-050 — what made a stretch what it was.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangesReport {
    pub from_unix_seconds: u64,
    pub to_unix_seconds: u64,
    /// The client asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Logged queries (of `client`, when given).
    pub total: Compared,
    pub statuses: Vec<StatusChange>,
    /// Ranked by added queries; by count when nothing can be compared. Empty with `client`, and
    /// when `clientsHidden`.
    pub clients: Vec<ChangedClient>,
    /// The same for names. Empty when `namesHidden`.
    pub names: Vec<ChangedName>,
    /// The four stretches before, oldest first.
    pub stretches: Vec<EarlierStretch>,
    /// Privacy level 2 and above: the log keeps no clients.
    pub clients_hidden: bool,
    /// Privacy level 1 and above: names are stored as hashes.
    pub names_hidden: bool,
    /// The logged queries of the stretch as a percentage of the queries counted (excluded names
    /// and devices are counted and not logged).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logged_percent: Option<f64>,
    /// The log read reaches back to this time (in a cluster, for every node that logs now).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub covered_from_unix_seconds: Option<u64>,
    /// The node whose log begins last, when others reach further back: it sets
    /// `coveredFromUnixSeconds`, and stretches before that are not compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limited_by: Option<String>,
    /// The counts are partial (`truncatedReason`).
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
    /// Nodes whose logs are not in this answer.
    pub missing_nodes: Vec<String>,
}

#[allow(clippy::cast_precision_loss)] // query counts, far below 2^52
fn percent(part: u64, whole: u64) -> f64 {
    ((part as f64 / whole as f64) * 1000.0).round() / 10.0
}

/// REQ: OBS-050, OBS-051 (ADR-320) — the node whose log begins last among those that logged in the
/// stretch explained (the last bin; the whole range for a chart), when another log reaches further
/// back: before its beginning, the counts lack that node.
fn limiting<'a>(q: &TrafficQuery, part: &'a TrafficPart) -> Option<&'a NodeReach> {
    let from = if q.rise {
        q.to_us().saturating_sub(q.bin_us)
    } else {
        q.from_us
    };
    part.nodes
        .iter()
        .filter(|n| n.newest_us >= from && n.oldest_us < q.to_us())
        .max_by_key(|n| n.oldest_us)
        .filter(|n| part.log_from_us.is_some_and(|f| n.oldest_us > f))
}

/// Which of the earlier bins count towards "usual", and why the others don't.
fn stretches(q: &TrafficQuery, part: &TrafficPart, counted: &[Option<u64>]) -> Vec<EarlierStretch> {
    let last = q.bins.saturating_sub(1) as usize;
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    // What share of the chosen stretch's counted queries the log holds.
    let chosen = counted
        .get(last)
        .copied()
        .flatten()
        .filter(|&c| c > 0)
        .map(|c| (at(&part.all, last), c));
    // Every node that logs now was logging from here on.
    let every_from = part
        .log_from_us
        .map(|f| limiting(q, part).map_or(f, |n| n.oldest_us));
    (0..last)
        .map(|i| {
            let start = q.from_us + q.bin_us * i as u64;
            let (logged, counted) = (at(&part.all, i), counted.get(i).copied().flatten());
            let skipped = if start < part.complete_from_us {
                Some("cut_short")
            } else if every_from.is_none_or(|f| start < f) {
                Some("before_log")
            } else if logged == 0 && counted.unwrap_or(0) == 0 {
                // Never compare with empty time as if it were a quiet one.
                Some("no_data")
            } else if let (Some((l0, c0)), Some(c)) = (chosen, counted)
                && c > 0
                // logged/counted below half of the chosen stretch's.
                && u128::from(logged) * u128::from(c0) * 2 < u128::from(l0) * u128::from(c)
            {
                Some("partly_logged")
            } else {
                None
            };
            EarlierStretch {
                from_unix_seconds: start / 1_000_000,
                to_unix_seconds: (start + q.bin_us) / 1_000_000,
                used: skipped.is_none(),
                skipped: skipped.map(str::to_owned),
            }
        })
        .collect()
}

/// The count of the chosen (last) bin and the median of the bins `used`.
fn compare(counts: &[u64], used: &[usize]) -> (u64, Option<u64>) {
    let at = |i: usize| counts.get(i).copied().unwrap_or(0);
    let earlier: Vec<u64> = used.iter().map(|&i| at(i)).collect();
    (at(STRETCHES as usize), median(&earlier))
}

/// The keys that rose, the most added first; with nothing to compare with, the most asked.
fn ranked<'a>(
    list: &'a [TrafficKey],
    used: &[usize],
    limit: usize,
) -> Vec<(&'a TrafficKey, Compared, bool)> {
    let mut rows: Vec<(&'a TrafficKey, Compared, bool)> = list
        .iter()
        .filter_map(|k| {
            let (count, usual) = compare(&k.counts, used);
            let new = !used.is_empty()
                && used
                    .iter()
                    .all(|&i| k.counts.get(i).is_none_or(|&n| n == 0));
            let rose = usual.map_or(count > 0, |u| count > u);
            rose.then_some((k, Compared { count, usual }, new))
        })
        .collect();
    let added = |c: &Compared| c.count - c.usual.unwrap_or(0);
    rows.sort_by(|a, b| {
        added(&b.1)
            .cmp(&added(&a.1))
            .then_with(|| b.1.count.cmp(&a.1.count))
            .then_with(|| a.0.key.cmp(&b.0.key))
    });
    rows.truncate(limit);
    rows
}

/// Whether `text` reads as a workload (`namespace/kind/name`).
pub(crate) fn is_workload(text: &str) -> bool {
    let mut parts = text.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(_), Some(c), None) if !a.is_empty() && !c.is_empty()
    )
}

/// A client key's name now, and whether that name is only "who holds it now".
pub(crate) fn client_label(b: &dyn Backend, k: &TrafficKey) -> (Option<String>, bool) {
    if let Some(holder) = &k.holder_now {
        return (Some(holder.clone()), true);
    }
    if is_workload(&k.key) {
        return (Some(k.key.clone()), false);
    }
    let name = k.key.parse().ok().and_then(|ip| b.client_name(ip));
    // A workload's name for an address the count did not place: who holds it now.
    let current = name.as_deref().is_some_and(is_workload);
    (name, current)
}

/// What a client key is called now, and whether that is only who holds it now.
pub type Label<'a> = &'a dyn Fn(&TrafficKey) -> (Option<String>, bool);

/// The answer for `q`'s counts: `q.bins` is the four earlier stretches and the chosen one.
pub fn report(
    q: &TrafficQuery,
    part: &TrafficPart,
    counted: &[Option<u64>],
    limit: usize,
    label: Label<'_>,
) -> ChangesReport {
    let stretches = stretches(q, part, counted);
    let used: Vec<usize> = (0..stretches.len())
        .filter(|&i| stretches[i].used)
        .collect();
    let chosen = STRETCHES as usize;
    let from_us = q.from_us + q.bin_us * u64::from(STRETCHES);
    let (count, usual) = compare(&part.totals, &used);
    // The rise the shares are of: of the client asked for, when one is (then no list needs it).
    let rise = usual.and_then(|u| count.checked_sub(u)).filter(|&r| r > 0);
    let clients = if q.client.is_some() {
        Vec::new()
    } else {
        ranked(&part.clients, &used, limit)
            .into_iter()
            .map(|(k, c, new)| {
                let (name, name_current) = label(k);
                let added = c.usual.map(|u| c.count - u);
                ChangedClient {
                    client: k.key.clone(),
                    name,
                    name_current,
                    count: c.count,
                    usual: c.usual,
                    added,
                    share_percent: added.zip(rise).map(|(a, r)| percent(a, r).min(100.0)),
                    new,
                }
            })
            .collect()
    };
    let names = ranked(&part.names, &used, limit)
        .into_iter()
        .map(|(k, c, new)| ChangedName {
            name: k.key.clone(),
            count: c.count,
            usual: c.usual,
            added: c.usual.map(|u| c.count - u),
            new,
        })
        .collect();
    let mut statuses: Vec<StatusChange> = part
        .statuses
        .iter()
        .map(|(status, counts)| {
            let (count, usual) = compare(counts, &used);
            StatusChange {
                status: status.clone(),
                count,
                usual,
            }
        })
        .filter(|s| s.count > 0 || s.usual.unwrap_or(0) > 0)
        .collect();
    statuses.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.status.cmp(&b.status)));
    let logged_percent = counted
        .get(chosen)
        .copied()
        .flatten()
        .filter(|&c| c > 0)
        .map(|c| percent(part.all.get(chosen).copied().unwrap_or(0), c).min(100.0));
    let limit_node = limiting(q, part);
    let reach = part
        .log_from_us
        .map(|f| f.max(part.complete_from_us))
        .map(|f| f.max(limit_node.map_or(0, |n| n.oldest_us)));
    let truncated_reason = match (&part.stopped, part.keys_capped) {
        (Some(s), _) => Some(s.clone()),
        (None, true) => Some("more distinct clients or names than one count tracks".to_owned()),
        (None, false) => None,
    };
    ChangesReport {
        from_unix_seconds: from_us / 1_000_000,
        to_unix_seconds: q.to_us() / 1_000_000,
        client: q.client.clone(),
        total: Compared { count, usual },
        statuses,
        clients,
        names,
        stretches,
        clients_hidden: part.clients_hidden,
        names_hidden: part.names_hidden,
        logged_percent,
        covered_from_unix_seconds: reach.map(|us| us / 1_000_000),
        limited_by: limit_node.map(|n| n.label.clone()),
        truncated: truncated_reason.is_some(),
        truncated_reason,
        missing_nodes: Vec::new(),
    }
}

/// The queries the rollups counted in each of `q`'s bins (`None`: not known for that bin).
fn counted(q: &TrafficQuery, buckets: &[TimeBucket], now_s: u64) -> Vec<Option<u64>> {
    let oldest = now_s.saturating_sub(COUNTED_REACH_S - 3600);
    (0..u64::from(q.bins))
        .map(|i| {
            let start = (q.from_us + q.bin_us * i) / 1_000_000;
            let end = start + q.bin_us / 1_000_000;
            (start >= oldest).then(|| {
                buckets
                    .iter()
                    .filter(|b| b.start_unix_seconds >= start && b.start_unix_seconds < end)
                    .map(|b| u64::from(b.total))
                    .sum()
            })
        })
        .collect()
}

/// REQ: OBS-003, OBS-009 — the privacy level: no log to read at 3; no clients at 2 and above.
pub(crate) fn refuse_privacy(b: &dyn Backend, needs_clients: bool) -> Result<u8, Problem> {
    let privacy = b.qlog_privacy_level();
    if privacy >= 3 {
        return Err(Problem::unavailable(
            "the query log keeps no queries at privacy level 3",
        )
        .hint("This read comes from the query log: it needs [telemetry.qlog] privacy_level below 3."));
    }
    if needs_clients && privacy >= 2 {
        return Err(Problem::new(
            Code::PrivacyLevel,
            format!("the query log's privacy level ({privacy}) hides devices"),
        )
        .hint("Totals and answers by status are still shown; lower [telemetry.qlog] privacy_level to see clients."));
    }
    Ok(privacy)
}

/// `client=`: a client's key, as the answers give it. A workload by name or key, else an address.
fn client_key(b: &dyn Backend, client: &str) -> Result<String, Problem> {
    // REQ: API-010 (ADR-218) — the log keeps the address each query came from, so a device
    // recognized by client ID (or an ID) can't be the filter: refused with the reason.
    crate::client_ids::query_log(b, client)?;
    let client = client.trim();
    if let Some((text, _)) = b.workload(client) {
        return Ok(text);
    }
    if is_workload(client) {
        return Ok(client.to_owned());
    }
    let ip: std::net::IpAddr = client.parse().map_err(|_| {
        Problem::invalid(format!(
            "`client`: `{client}` is not an address or a workload"
        ))
        .hint("Give a clients[].client value of an earlier answer: an address, or namespace/kind/name.")
    })?;
    Ok(ip.to_canonical().to_string())
}

/// What caused this? (the traffic of a stretch against the stretches before it).
///
/// From the query log: the clients and names that added the most queries in `[from, to)` compared
/// with the median of the four stretches of the same length just before, and the answers by status.
/// With `client`, the names and answers are that client's. A stretch the log does not hold (or holds
/// only in part) is left out of "usual" and says why; with none left, the lists are the busiest
/// clients and names and have no `usual`. Read from each answering node's own query log and the logs
/// delivered to it; a node that keeps its log to itself and does not answer is in `missingNodes`.
/// Excluded names and devices are not logged. At privacy level 1 there are no names; at 2 no clients
/// either; at 3, or with the query log off, this is a 503. One such read runs on a node at a time.
/// Example: `GET /api/v1/analytics/changes?from=-2h&to=-30m`.
#[utoipa::path(get, path = "/api/v1/analytics/changes", tag = "queries", params(ChangesParams),
    responses((status = 200, body = ChangesReport, description = "The comparison."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 409, body = Problem, description = "This node, or another node of the read, is already counting the query log (`conflict`); retry after Retry-After seconds."),
        (status = 422, body = Problem, description = "`privacy_level`: `client` was given and the query log's privacy level (2 and above) hides clients; `client_id_device_unsupported` or `client_id_given`: `client` names a device recognized by client ID."),
        (status = 503, body = Problem, description = "The query log is off.")))]
pub(crate) async fn analytics_changes(
    State(b): State<Shared>,
    Query(p): Query<ChangesParams>,
) -> Result<Json<ChangesReport>, Problem> {
    let privacy = refuse_privacy(b.as_ref(), p.client.is_some())?;
    check_scope(p.scope.as_deref())?;
    let client = p
        .client
        .as_deref()
        .map(|c| client_key(b.as_ref(), c))
        .transpose()?;
    let now = b.now_unix_seconds();
    let to = time_param(p.to.as_deref(), now, now, "to")?;
    let from = time_param(p.from.as_deref(), to.saturating_sub(3600), now, "from")?;
    // Whole minutes (what the counted totals are kept in), and nothing past this minute.
    let to = to.min(now).div_ceil(60) * 60;
    let from = from / 60 * 60;
    let len = to.saturating_sub(from);
    if !(MIN_WINDOW_S..=MAX_CHANGES_WINDOW_S).contains(&len) {
        return Err(Problem::invalid(
            "`from` and `to`: the stretch must be 1 minute to 6 hours long",
        )
        .hint("Choose a shorter stretch of the chart."));
    }
    let start = from.saturating_sub(len * u64::from(STRETCHES));
    let q = TrafficQuery {
        from_us: start * 1_000_000,
        bin_us: len * 1_000_000,
        bins: STRETCHES + 1,
        names: privacy == 0,
        client,
        rise: true,
        top: NODE_TOP,
    };
    let limit = p.limit.unwrap_or(10).clamp(1, 100);
    // What the logs are compared with, over the same nodes.
    let totals_of = pick(&b, p.scope.as_deref())?;
    let whole = Arc::clone(&b);
    let scope = p.scope.clone();
    let out = blocking(move || {
        let (part, missing) = whole.traffic_window(scope.as_deref(), &q)?;
        let buckets = totals_of.timeseries(Step::Minute, start, to);
        let counted = counted(&q, &buckets, now);
        let label = |k: &TrafficKey| client_label(whole.as_ref(), k);
        let mut out = report(&q, &part, &counted, limit, &label);
        out.missing_nodes = missing;
        Ok(out)
    })
    .await?;
    Ok(Json(out))
}

/// `GET /api/v1/analytics/breakdown` parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BreakdownParams {
    /// What the series are: `client` (the only value now).
    pub by: Option<String>,
    /// Start: RFC 3339, Unix seconds, or relative (`-1h`). Default: 24 hours before `to`.
    pub from: Option<String>,
    /// End (default: now). `to - from` is 1 minute to 48 hours.
    pub to: Option<String>,
    /// Seconds per bucket (default: the range in about 100 buckets; at most 240 of them).
    pub bucket: Option<u64>,
    /// Clients with a series of their own (1 to 12, default 6); the rest are `other`.
    pub top: Option<usize>,
    /// Which nodes: `cluster` (default), `node:<name or ID>`, `node:local`, or `site:<name>`.
    pub scope: Option<String>,
}

/// One client's queries per bucket.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BreakdownSeries {
    /// The client's address, or its workload (`namespace/kind/name`).
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `name` is who holds the address **now**; another device may have held it then.
    pub name_current: bool,
    pub total: u64,
    /// Per bucket of `times`; `null`: the log read does not hold that bucket.
    pub values: Vec<Option<u64>>,
}

/// REQ: OBS-051 — the logged queries of a range by client.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BreakdownReport {
    pub by: String,
    pub bucket_seconds: u64,
    /// Bucket starts, Unix seconds.
    pub times: Vec<u64>,
    /// The busiest clients of the range, the busiest first.
    pub series: Vec<BreakdownSeries>,
    /// Everyone else, per bucket.
    pub other: Vec<Option<u64>>,
    /// Every logged query, per bucket: `series` and `other` add up to it.
    pub totals: Vec<Option<u64>>,
    /// The log read reaches back to this time (absent: it holds nothing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub covered_from_unix_seconds: Option<u64>,
    /// The node whose log begins last, when others reach further back: before that time the
    /// buckets lack its queries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limited_by: Option<String>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
    /// Nodes whose logs are not in this answer.
    pub missing_nodes: Vec<String>,
}

/// The bucket width for a range of `span` seconds.
fn bucket_width(span: u64, asked: Option<u64>) -> Result<u64, Problem> {
    const NICE: [u64; 9] = [10, 30, 60, 120, 300, 600, 900, 1800, 3600];
    let fits = |w: u64| span.div_ceil(w) < u64::from(MAX_BINS);
    match asked {
        Some(w) if w >= 1 && fits(w) => Ok(w),
        Some(_) => Err(Problem::invalid(
            "`bucket`: at least 1 second, and at most 240 buckets in the range",
        )
        .hint("Omit `bucket` for about 100 buckets.")),
        None => Ok(NICE
            .into_iter()
            .find(|&w| span.div_ceil(w) <= 120)
            .unwrap_or(3600)),
    }
}

/// The chart of `q`'s counts: the `top` busiest clients and everyone else.
pub fn breakdown(
    q: &TrafficQuery,
    part: &TrafficPart,
    top: usize,
    label: Label<'_>,
) -> BreakdownReport {
    let width = q.bin_us / 1_000_000;
    let start = q.from_us / 1_000_000;
    let times: Vec<u64> = (0..u64::from(q.bins)).map(|i| start + width * i).collect();
    // A bucket is drawn only if the log holds it: never a 0 made of missing rows.
    let held: Vec<bool> = times
        .iter()
        .map(|&t| {
            t * 1_000_000 >= part.complete_from_us
                && part
                    .log_from_us
                    .is_some_and(|f| (t + width) * 1_000_000 > f)
        })
        .collect();
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    let shown = |v: &dyn Fn(usize) -> u64| -> Vec<Option<u64>> {
        held.iter()
            .enumerate()
            .map(|(i, &h)| h.then(|| v(i)))
            .collect()
    };
    let mut ranked: Vec<(u64, &TrafficKey)> = part
        .clients
        .iter()
        .map(|k| {
            let total = (0..times.len())
                .filter(|&i| held[i])
                .map(|i| at(&k.counts, i))
                .sum();
            (total, k)
        })
        .filter(|(total, _)| *total > 0)
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.key.cmp(&b.1.key)));
    ranked.truncate(top);
    let series: Vec<BreakdownSeries> = ranked
        .iter()
        .map(|&(total, k)| {
            let (name, name_current) = label(k);
            BreakdownSeries {
                key: k.key.clone(),
                name,
                name_current,
                total,
                values: shown(&|i| at(&k.counts, i)),
            }
        })
        .collect();
    let other = shown(&|i| {
        at(&part.totals, i)
            .saturating_sub(ranked.iter().map(|(_, k)| at(&k.counts, i)).sum::<u64>())
    });
    let limit_node = limiting(q, part);
    let reach = part
        .log_from_us
        .map(|f| f.max(part.complete_from_us))
        .map(|f| f.max(limit_node.map_or(0, |n| n.oldest_us)));
    let truncated_reason = match (&part.stopped, part.keys_capped) {
        (Some(s), _) => Some(s.clone()),
        (None, true) => Some("more distinct clients than one count tracks".to_owned()),
        (None, false) => None,
    };
    BreakdownReport {
        by: "client".to_owned(),
        bucket_seconds: width,
        totals: shown(&|i| at(&part.totals, i)),
        times,
        series,
        other,
        covered_from_unix_seconds: reach.map(|us| us / 1_000_000),
        limited_by: limit_node.map(|n| n.label.clone()),
        truncated: truncated_reason.is_some(),
        truncated_reason,
        missing_nodes: Vec::new(),
    }
}

/// The logged queries of a range by client (the dashboard chart's Clients view).
///
/// From the query log: the busiest clients of `[from, to)` with a count per bucket, everyone else as
/// `other`, and the total they add up to. A bucket the log read does not hold is `null`, never 0. Read
/// from each answering node's own query log and the logs delivered to it (`missingNodes` names the
/// others). At privacy level 2 and above the log keeps no clients (`422`); with the query log off,
/// `503`. One such read runs on a node at a time.
/// Example: `GET /api/v1/analytics/breakdown?by=client&from=-6h`.
#[utoipa::path(get, path = "/api/v1/analytics/breakdown", tag = "queries", params(BreakdownParams),
    responses((status = 200, body = BreakdownReport, description = "The series."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 409, body = Problem, description = "This node, or another node of the read, is already counting the query log (`conflict`); retry after Retry-After seconds."),
        (status = 422, body = Problem, description = "`privacy_level`: the query log's privacy level (2 and above) hides clients."),
        (status = 503, body = Problem, description = "The query log is off.")))]
pub(crate) async fn analytics_breakdown(
    State(b): State<Shared>,
    Query(p): Query<BreakdownParams>,
) -> Result<Json<BreakdownReport>, Problem> {
    if p.by.as_deref().is_some_and(|by| by != "client") {
        return Err(Problem::invalid("`by`: only `client`").hint("Use by=client (or omit it)."));
    }
    refuse_privacy(b.as_ref(), true)?;
    check_scope(p.scope.as_deref())?;
    let now = b.now_unix_seconds();
    let to = time_param(p.to.as_deref(), now, now, "to")?.min(now);
    let from = time_param(p.from.as_deref(), to.saturating_sub(86_400), now, "from")?;
    let span = to.saturating_sub(from);
    // A minute of slack: a relative `from` is worked out a moment before `to`.
    if !(MIN_WINDOW_S..=MAX_BREAKDOWN_WINDOW_S + 60).contains(&span) {
        return Err(Problem::invalid(
            "`from` and `to`: the range must be 1 minute to 48 hours long",
        )
        .hint("Choose a shorter range, or use stats/timeseries for longer ones."));
    }
    let width = bucket_width(span, p.bucket)?;
    let start = from / width * width;
    // The bucket that holds `to`, so that what was just asked is in.
    let end = (to / width + 1) * width;
    let bins = u32::try_from((end - start) / width)
        .unwrap_or(u32::MAX)
        .min(MAX_BINS);
    let q = TrafficQuery {
        from_us: start * 1_000_000,
        bin_us: width * 1_000_000,
        bins,
        names: false,
        client: None,
        rise: false,
        top: CHART_NODE_TOP,
    };
    let top = p.top.unwrap_or(6).clamp(1, 12);
    let whole = Arc::clone(&b);
    let scope = p.scope.clone();
    let out = blocking(move || {
        let (part, missing) = whole.traffic_window(scope.as_deref(), &q)?;
        let label = |k: &TrafficKey| client_label(whole.as_ref(), k);
        let mut out = breakdown(&q, &part, top, &label);
        out.missing_nodes = missing;
        Ok(out)
    })
    .await?;
    Ok(Json(out))
}

pub(crate) fn routes(backend: Shared) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/analytics/breakdown", get(analytics_breakdown))
        .route("/api/v1/analytics/changes", get(analytics_changes))
        .with_state(backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = 1_000_000;

    fn query() -> TrafficQuery {
        TrafficQuery {
            from_us: 1000 * M,
            bin_us: 60 * M,
            bins: 5,
            names: true,
            client: None,
            rise: true,
            top: 10,
        }
    }

    fn key(k: &str, counts: [u64; 5]) -> TrafficKey {
        TrafficKey {
            key: k.to_owned(),
            holder_now: None,
            counts: counts.to_vec(),
        }
    }

    fn part(all: [u64; 5]) -> TrafficPart {
        TrafficPart {
            all: all.to_vec(),
            totals: all.to_vec(),
            complete_from_us: 1000 * M,
            log_from_us: Some(0),
            ..TrafficPart::default()
        }
    }

    #[test]
    fn obs_050_usual_is_the_median_of_the_earlier_stretches() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[7]), Some(7));
        assert_eq!(median(&[900, 1, 5]), Some(5));
        // An earlier small spike does not hide this one.
        assert_eq!(median(&[10, 500, 12, 14]), Some(13));
    }

    #[test]
    fn obs_050_an_earlier_stretch_with_no_data_is_not_a_quiet_one() {
        let q = query();
        // The log starts inside the second stretch; the third holds nothing at all; the fourth
        // holds a tenth of what was counted.
        let mut p = part([0, 100, 0, 10, 200]);
        p.log_from_us = Some(1070 * M);
        let counted = [Some(100), Some(100), Some(0), Some(100), Some(200)];
        let s = stretches(&q, &p, &counted);
        let why: Vec<_> = s.iter().map(|s| s.skipped.as_deref()).collect();
        assert_eq!(
            why,
            [
                Some("before_log"),
                Some("before_log"),
                Some("no_data"),
                Some("partly_logged")
            ]
        );
        // Cut short comes first: what the read did not reach says nothing.
        p.complete_from_us = 1200 * M;
        assert!(
            stretches(&q, &p, &counted)[..4]
                .iter()
                .all(|s| s.skipped.as_deref() == Some("cut_short"))
        );
        // A log with nothing in it compares with nothing.
        let mut p = part([1, 1, 1, 1, 1]);
        p.log_from_us = None;
        assert!(stretches(&q, &p, &[None; 5]).iter().all(|s| !s.used));
    }

    #[test]
    fn obs_050_the_lists_are_ranked_by_added_queries_not_by_count() {
        let q = query();
        let mut p = part([1000, 1000, 1000, 1000, 1900]);
        p.clients = vec![
            key("192.168.1.2", [600, 600, 600, 600, 610]),
            key("192.168.1.3", [0, 0, 0, 0, 800]),
            key("192.168.1.4", [100, 90, 120, 110, 300]),
            key("192.168.1.5", [300, 310, 280, 290, 190]),
        ];
        let r = report(&q, &p, &[None; 5], 10, &|_| (None, false));
        let got: Vec<_> = r
            .clients
            .iter()
            .map(|c| (c.client.as_str(), c.added, c.usual, c.new, c.share_percent))
            .collect();
        // The busiest client barely moved, so it comes last; the one that fell is not listed.
        assert_eq!(
            got,
            [
                ("192.168.1.3", Some(800), Some(0), true, Some(88.9)),
                ("192.168.1.4", Some(195), Some(105), false, Some(21.7)),
                ("192.168.1.2", Some(10), Some(600), false, Some(1.1)),
            ]
        );
        assert_eq!((r.total.count, r.total.usual), (1900, Some(1000)));
        assert_eq!(r.from_unix_seconds, 1240);
        assert_eq!(r.to_unix_seconds, 1300);

        // Nothing earlier to compare with: the busiest, with no `usual`.
        p.log_from_us = Some(1240 * M);
        p.complete_from_us = 1000 * M;
        let r = report(&q, &p, &[None; 5], 2, &|_| (None, false));
        assert_eq!((r.total.usual, r.clients.len()), (None, 2));
        assert_eq!(r.clients[0].client, "192.168.1.3");
        assert_eq!((r.clients[0].added, r.clients[0].new), (None, false));
        assert_eq!(r.clients[1].client, "192.168.1.2");
    }

    fn reach(node: &str, oldest: u64, newest: u64) -> NodeReach {
        NodeReach {
            node: node.to_owned(),
            label: node.to_owned(),
            oldest_us: oldest * M,
            newest_us: newest * M,
        }
    }

    // REQ: OBS-050, OBS-051 — a node that logs now but whose log begins late is not compared with
    // stretches it has nothing from, and is named; one that stopped before them limits nothing.
    #[test]
    fn obs_050_a_node_whose_log_begins_later_limits_what_is_compared() {
        let q = query();
        let mut home = part([100; 5]);
        home.nodes = vec![reach("home", 500, 1290), reach("gone", 1150, 1180)];
        let mut late = part([30; 5]);
        late.nodes = vec![reach("pi", 1200, 1290)];
        // The same node's log in a second place reaches further back.
        let mut buffer = part([0; 5]);
        buffer.nodes = vec![reach("pi", 1100, 1150)];
        let m = merge(vec![home, late, buffer], 5);
        assert_eq!(m.nodes[2], reach("pi", 1100, 1290));
        let r = report(&q, &m, &[None; 5], 10, &|_| (None, false));
        let used: Vec<_> = r.stretches.iter().map(|s| s.used).collect();
        assert_eq!(used, [false, false, true, true]);
        assert_eq!(r.limited_by.as_deref(), Some("pi"));
        assert_eq!(r.covered_from_unix_seconds, Some(1100));
        let chart = breakdown(&q, &m, 6, &|_| (None, false));
        assert_eq!(chart.limited_by.as_deref(), Some("pi"));
        assert_eq!(chart.covered_from_unix_seconds, Some(1100));
        // One node alone: its log's beginning is the log's.
        let mut one = part([1; 5]);
        one.log_from_us = Some(1100 * M);
        one.nodes = vec![reach("home", 1100, 1290)];
        let r = report(&q, &one, &[None; 5], 10, &|_| (None, false));
        assert_eq!(r.limited_by, None);
    }

    #[test]
    fn obs_050_the_nodes_counts_are_added_up() {
        let mut a = part([1, 2, 3, 4, 5]);
        a.clients = vec![key("192.168.1.2", [1, 0, 0, 0, 2])];
        a.statuses = vec![("cached".to_owned(), vec![1, 0, 0, 0, 1])];
        a.log_from_us = Some(50);
        let mut b = part([10, 20, 30, 40, 50]);
        b.clients = vec![key("192.168.1.2", [0, 1, 0, 0, 3])];
        b.statuses = vec![("cached".to_owned(), vec![0, 0, 0, 0, 4])];
        b.complete_from_us = 1100 * M;
        b.log_from_us = Some(20);
        b.stopped = Some("stopped".to_owned());
        b.names_hidden = true;
        let m = merge(vec![a, b], 5);
        assert_eq!(m.all, [11, 22, 33, 44, 55]);
        assert_eq!(m.clients, [key("192.168.1.2", [1, 1, 0, 0, 5])]);
        assert_eq!(m.statuses, [("cached".to_owned(), vec![1, 0, 0, 0, 5])]);
        // Complete only where every node is; reaching back as far as any does.
        assert_eq!((m.complete_from_us, m.log_from_us), (1100 * M, Some(20)));
        assert!(m.names_hidden && !m.clients_hidden);
        assert_eq!(m.stopped.as_deref(), Some("stopped"));
    }

    #[test]
    fn obs_051_the_chart_holds_the_busiest_and_the_rest_and_never_a_zero_for_missing_rows() {
        let q = query();
        let mut p = part([10, 20, 30, 40, 50]);
        p.clients = vec![
            key("192.168.1.2", [1, 2, 3, 4, 5]),
            key("192.168.1.3", [9, 9, 9, 9, 9]),
            key("192.168.1.4", [0, 0, 0, 0, 1]),
        ];
        // The log begins inside the second bucket.
        p.log_from_us = Some(1070 * M);
        let r = breakdown(&q, &p, 2, &|_| (None, false));
        assert_eq!(r.times, [1000, 1060, 1120, 1180, 1240]);
        assert_eq!(r.bucket_seconds, 60);
        let keys: Vec<_> = r.series.iter().map(|s| (s.key.as_str(), s.total)).collect();
        assert_eq!(keys, [("192.168.1.3", 36), ("192.168.1.2", 14)]);
        assert_eq!(
            r.series[1].values,
            [None, Some(2), Some(3), Some(4), Some(5)]
        );
        assert_eq!(r.other, [None, Some(9), Some(18), Some(27), Some(36)]);
        assert_eq!(r.totals, [None, Some(20), Some(30), Some(40), Some(50)]);
        assert_eq!(r.covered_from_unix_seconds, Some(1070));
        // Rows left out by a bound: the buckets before are not drawn either.
        p.complete_from_us = 1180 * M;
        p.stopped = Some("stopped".to_owned());
        let r = breakdown(&q, &p, 2, &|_| (None, false));
        assert_eq!(r.totals, [None, None, None, Some(40), Some(50)]);
        assert!(r.truncated);
        // A log that holds nothing draws nothing.
        p.log_from_us = None;
        let r = breakdown(&q, &p, 2, &|_| (None, false));
        assert!(r.series.is_empty() && r.totals.iter().all(Option::is_none));
        assert_eq!(r.covered_from_unix_seconds, None);
    }

    #[test]
    fn obs_051_a_range_gets_about_a_hundred_buckets() {
        assert_eq!(bucket_width(900, None).unwrap(), 10);
        assert_eq!(bucket_width(3600, None).unwrap(), 30);
        assert_eq!(bucket_width(86_400, None).unwrap(), 900);
        assert_eq!(bucket_width(172_860, None).unwrap(), 1800);
        assert_eq!(bucket_width(3600, Some(60)).unwrap(), 60);
        for bad in [Some(0), Some(1)] {
            assert!(bucket_width(86_400, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn obs_050_a_peers_count_is_bounded() {
        assert!(query().check().is_ok());
        for bad in [
            TrafficQuery { bins: 0, ..query() },
            TrafficQuery {
                bins: MAX_BINS + 1,
                ..query()
            },
            TrafficQuery {
                bin_us: u64::MAX,
                ..query()
            },
            TrafficQuery {
                top: NODE_TOP + 1,
                ..query()
            },
            TrafficQuery {
                client: Some("x".repeat(513)),
                ..query()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
    }
}
