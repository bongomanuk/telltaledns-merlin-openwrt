//! REQ: DNS-023 — the Gateway API reader: list-and-watch of `Gateway`, `HTTPRoute` and
//! `GRPCRoute` on the controller's watcher thread (read-only, like the pod watcher of FLT-017),
//! and the pure functions that turn them into names: which routes a Gateway has accepted, the
//! hostname intersection of a route and a listener, the address rule (with the ten-minute hold
//! of a Gateway that reports none), and one table per zone that takes names. Off by default
//! (`[kubernetes.gateway_api] enabled`, independent of `[kubernetes] enabled`). Nothing here is
//! on a query path: a pass hands the zones' names to the registry of `telltale-policy`, which
//! swaps them in.
//!
//! One loop (one list, one watch, one task shape) serves all three kinds, over one typed
//! object ([`object::Object`]); the model keeps the parsed objects as they are.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use telltale_policy::{ClusterName, ZoneKey};

use super::{Api, ApiError, Backoff, Kube, now_s};

mod object;
#[cfg(test)]
mod tests;

use object::{Address, Event, Listener, Object, Parent};

/// The Gateway API group and version read (Gateway API 1.0 or newer).
const API: &str = "/apis/gateway.networking.k8s.io/v1";
/// Most items kept of each kind (Gateway, `HTTPRoute`, `GRPCRoute`); past it an item is
/// dropped, counted.
const CAPS: [usize; 3] = [500, 2_000, 2_000];
const MAX_ADDRESSES: usize = telltale_policy::MAX_ADDRESSES;
/// The Gateway API's own limits: hostnames of a route, parent references of a route, listeners
/// of a Gateway; the rest are left out, counted.
const MAX_HOSTNAMES: usize = 16;
const MAX_PARENTS: usize = 32;
const MAX_LISTENERS: usize = 64;
/// Most names in all zones together.
pub(super) const MAX_NAMES: usize = 2_000;
/// Seconds a Gateway that reports no address keeps answering with its last addresses.
const HOLD_S: u64 = 600;
/// Most steps one rebuild takes: each (Gateway, route) pair and parent reference looked at, and
/// each (route, listener, hostname) combination that survives acceptance.
const MAX_WORK: usize = 100_000;
/// A kind whose CRD is missing is asked again this often.
const CRD_RETRY: Duration = Duration::from_secs(60);
/// A kind that was listed and then answers 404 keeps what it held for this long (an API server
/// that is starting can answer 404 for a moment); after it the kind counts as having no objects.
const KEEP_ON_404: Duration = Duration::from_secs(600);

/// Every kind, in the order of `Kind as usize`.
const KINDS: [Kind; 3] = [Kind::Gateway, Kind::Http, Kind::Grpc];

/// What a loop reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Gateway,
    Http,
    Grpc,
}

impl Kind {
    /// The `[kubernetes.gateway_api] routes` entry of a route kind.
    pub(super) fn of(name: &str) -> Option<Self> {
        match name {
            "HTTPRoute" => Some(Self::Http),
            "GRPCRoute" => Some(Self::Grpc),
            _ => None,
        }
    }

    fn resource(self) -> &'static str {
        ["gateways", "httproutes", "grpcroutes"][self as usize]
    }
}

/// The addresses a Gateway had before it reported none (a load balancer being replaced), kept
/// for [`HOLD_S`] seconds from the moment it reported none.
#[derive(Debug, Clone)]
struct Held {
    addresses: Vec<Address>,
    /// When the Gateway first reported no address; `None` while it has some.
    empty_since: Option<u64>,
}

/// The Gateways and routes last read.
#[derive(Debug, Default)]
pub(super) struct Model {
    /// By kind (`Kind as usize`), then (namespace, name).
    items: [BTreeMap<(String, String), Object>; 3],
    /// Per Gateway, its last non-empty addresses (4.5 of the design: names do not turn into
    /// NXDOMAIN, which clients keep, for the length of a load balancer replacement).
    held: BTreeMap<(String, String), Held>,
    /// Bumped by every change: a rebuild is skipped while it is the same.
    changes: u64,
    /// Items left out past the caps, per kind since its last list.
    dropped: [u64; 3],
    /// What the last list or watch of each kind failed with (fixed text, never an object's).
    errors: [Option<String>; 3],
    /// The kinds the API server does not know (the CRDs are not installed): a complete
    /// answer, asked again later.
    missing: [bool; 3],
    /// The kinds whose first list (or first 404) has come.
    listed: [bool; 3],
}

impl Model {
    /// Every kind in `kinds` has been listed (a 404 counts: the CRD is not installed, which is a
    /// complete answer), so what the model holds is the cluster's.
    fn complete(&self, kinds: &[Kind]) -> bool {
        kinds.iter().all(|k| self.listed[*k as usize])
    }

    /// Items left out past the caps, over the kinds.
    fn dropped_total(&self) -> u64 {
        self.dropped.iter().sum()
    }

    /// A list or watch of `kind` failed (`None`: it works again). A change of the text is a change.
    fn set_error(&mut self, kind: Kind, e: Option<String>) {
        if self.errors[kind as usize] != e {
            self.errors[kind as usize] = e;
            self.changes += 1;
        }
    }

    /// A list of `kind` answered 404 (the CRD is not served), `held_for` after the first 404 of
    /// this run of them. A kind never listed counts as listed with nothing, so the first table
    /// can be built; one that was listed keeps its objects through a short 404 and loses them
    /// when it lasts.
    fn not_found(&mut self, kind: Kind, held_for: Duration, now: u64) {
        let i = kind as usize;
        let flips = !self.missing[i];
        if !self.listed[i] || (held_for >= KEEP_ON_404 && !self.items[i].is_empty()) {
            self.replace_at(kind, Vec::new(), now);
        } else if flips {
            self.changes += 1;
        }
        self.missing[i] = true;
    }

    /// A kind that is no longer read: what it held goes.
    fn forget(&mut self, kind: Kind) {
        self.items[kind as usize].clear();
        self.missing[kind as usize] = false;
        self.listed[kind as usize] = false;
        self.dropped[kind as usize] = 0;
        self.errors[kind as usize] = None;
        if kind == Kind::Gateway {
            self.held.clear();
        }
        self.changes += 1;
    }

    /// A whole list of `kind`: replaces what was held.
    fn replace(&mut self, kind: Kind, items: Vec<Object>) {
        self.replace_at(kind, items, now_s());
    }

    fn replace_at(&mut self, kind: Kind, items: Vec<Object>, now: u64) {
        self.items[kind as usize].clear();
        self.missing[kind as usize] = false;
        self.listed[kind as usize] = true;
        self.dropped[kind as usize] = 0;
        self.errors[kind as usize] = None;
        if kind == Kind::Gateway {
            // A Gateway the list no longer has holds nothing.
            let listed: Vec<(String, String)> = items
                .iter()
                .map(|o| (o.metadata.namespace.clone(), o.metadata.name.clone()))
                .collect();
            self.held.retain(|k, _| listed.contains(k));
        }
        for o in items {
            self.apply_at(kind, o, false, now);
        }
        self.changes += 1;
    }

    /// One added, modified or deleted object.
    fn apply(&mut self, kind: Kind, o: Object, deleted: bool) {
        self.apply_at(kind, o, deleted, now_s());
    }

    fn apply_at(&mut self, kind: Kind, o: Object, deleted: bool, now: u64) {
        let key = (o.metadata.namespace.clone(), o.metadata.name.clone());
        if kind == Kind::Gateway {
            if deleted {
                self.held.remove(&key);
            } else if !o.status.addresses.is_empty() {
                self.held.insert(
                    key.clone(),
                    Held {
                        addresses: o.status.addresses.clone(),
                        empty_since: None,
                    },
                );
            } else if let Some(h) = self.held.get_mut(&key) {
                h.empty_since.get_or_insert(now);
            }
        }
        let map = &mut self.items[kind as usize];
        if deleted {
            map.remove(&key);
        } else if map.len() < CAPS[kind as usize] || map.contains_key(&key) {
            map.insert(key, o);
        } else {
            self.dropped[kind as usize] += 1;
        }
        self.changes += 1;
    }

    /// Forgets the held addresses whose time is up. True: something changed, so names must be
    /// built again even though no event came.
    fn expire(&mut self, now: u64) -> bool {
        let before = self.held.len();
        self.held.retain(|_, h| {
            h.empty_since
                .is_none_or(|t| now.saturating_sub(t) <= HOLD_S)
        });
        let changed = self.held.len() != before;
        if changed {
            self.changes += 1;
        }
        changed
    }

    fn gateways(&self) -> impl Iterator<Item = &Object> {
        self.items[Kind::Gateway as usize].values()
    }

    fn routes(&self) -> impl Iterator<Item = &Object> {
        self.items[Kind::Http as usize]
            .values()
            .chain(self.items[Kind::Grpc as usize].values())
    }
}

// ---- Names ----

/// What a name answers with: at most eight addresses (A and AAAA, sorted by text), or the
/// smallest Gateway hostname when no Gateway has an address.
pub(super) use telltale_policy::ClusterTarget as Target;

/// Why a name or a route left nothing out of the table, or what was done instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Skip {
    NotAccepted,
    OutsideZone,
    MatchesEveryName,
    NoAddress,
    /// A Gateway with no address answered with its held ones (counted once per Gateway).
    AddressHeld,
    CnameAtApex,
    Dropped,
}

impl Skip {
    pub(super) const ALL: [Self; 7] = [
        Self::NotAccepted,
        Self::OutsideZone,
        Self::MatchesEveryName,
        Self::NoAddress,
        Self::AddressHeld,
        Self::CnameAtApex,
        Self::Dropped,
    ];

    pub(super) fn label(self) -> &'static str {
        [
            "not_accepted",
            "outside_zone",
            "matches_every_name",
            "no_address",
            "address_held",
            "cname_at_apex",
            "dropped",
        ][self as usize]
    }
}

/// The finished names of one selection of Gateways.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Built {
    /// Names (`*.x` for a wildcard) and their answers.
    pub(super) names: BTreeMap<String, Target>,
    pub(super) skipped: [u64; Skip::ALL.len()],
}

/// A hostname as the Gateway API defines it (`*.` only as the first label).
fn valid(h: &str) -> bool {
    let body = h.strip_prefix("*.").unwrap_or(h);
    h.len() <= 253
        && body.split('.').all(|l| {
            (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Whether `name` is a proper subdomain of `suffix` (on a label boundary).
fn under(name: &str, suffix: &str) -> bool {
    name.len() > suffix.len()
        && name.ends_with(suffix)
        && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
}

/// The hostname intersection of a listener's and a route's hostnames (Gateway API, `Hostname`
/// matching): `None` for no match. A wildcard never matches the parent name itself.
fn intersect(listener: &str, route: &str) -> Option<String> {
    let (l, r) = (listener.strip_prefix("*."), route.strip_prefix("*."));
    match (l, r) {
        (None, None) => (listener == route).then(|| route.to_owned()),
        (Some(w), None) => under(route, w).then(|| route.to_owned()),
        (None, Some(w)) => under(listener, w).then(|| listener.to_owned()),
        // The longer one: its suffix is the more specific.
        (Some(a), Some(b)) if a == b || under(a, b) => Some(listener.to_owned()),
        (Some(a), Some(b)) => under(b, a).then(|| route.to_owned()),
    }
}

/// Whether a name is the zone's apex or under it (a wildcard by its suffix).
fn in_zone(name: &str, apex: &str) -> bool {
    let n = name.strip_prefix("*.").unwrap_or(name);
    n == apex || under(n, apex)
}

/// The listeners of `g` that route `r` is accepted on through its parent reference `p`: a
/// status entry must name the same Gateway and be accepted. It matches when it has the same
/// section (or none) and port (or none); a spec entry without a section takes the listeners
/// the accepted entries name (all, if one names none). Empty: not accepted.
fn accepted_listeners<'a>(r: &Object, p: &Parent, g: &'a Object) -> Vec<&'a Listener> {
    let ns = &r.metadata.namespace;
    let hits: Vec<&Parent> = r
        .status
        .parents
        .iter()
        .filter(|s| s.accepted() && s.parent_ref.names(ns, g))
        .map(|s| &s.parent_ref)
        .filter(|s| {
            (p.section_name.is_empty()
                || s.section_name.is_empty()
                || s.section_name == p.section_name)
                && (p.port == 0 || s.port == 0 || s.port == p.port)
        })
        .collect();
    if hits.is_empty() {
        return Vec::new();
    }
    g.spec
        .listeners
        .iter()
        .filter(|l| {
            let section = if p.section_name.is_empty() {
                hits.iter()
                    .any(|s| s.section_name.is_empty() || s.section_name == l.name)
            } else {
                p.section_name == l.name
            };
            section && (p.port == 0 || p.port == l.port)
        })
        .collect()
}

/// The names that the routes `m` holds get on the Gateways `selected` picks, answered with each
/// Gateway's addresses. `apex`: only names in that zone (the rest are counted).
#[cfg(test)]
fn build(m: &Model, selected: &dyn Fn(&Object) -> bool, apex: Option<&str>) -> Built {
    build_at(m, selected, apex, now_s())
}

/// The addresses a Gateway answers with at `now`: its own, else (for [`HOLD_S`] seconds after it
/// reported none) the last it had. The flag says the held ones are in use.
fn addresses_of<'a>(m: &'a Model, g: &'a Object, now: u64) -> (&'a [Address], bool) {
    if !g.status.addresses.is_empty() {
        return (&g.status.addresses, false);
    }
    let key = (g.metadata.namespace.clone(), g.metadata.name.clone());
    match m.held.get(&key) {
        Some(h)
            if h.empty_since
                .is_some_and(|t| now.saturating_sub(t) <= HOLD_S) =>
        {
            (&h.addresses, true)
        }
        _ => (&[], false),
    }
}

/// The parent references of route `r` that name Gateway `g`: the same reference twice counts
/// once, and a route has at most [`MAX_PARENTS`]. True: more were left out.
fn refs_naming<'a>(r: &'a Object, g: &Object) -> (Vec<&'a Parent>, bool) {
    let ns = &r.metadata.namespace;
    let mut refs: Vec<&Parent> = Vec::new();
    for p in r.spec.parent_refs.iter().filter(|p| p.names(ns, g)) {
        if refs.contains(&p) {
            continue;
        }
        if refs.len() >= MAX_PARENTS {
            return (refs, true);
        }
        refs.push(p);
    }
    (refs, false)
}

/// [`build`] at a given time (the hold of an empty address list is measured against it).
fn build_at(m: &Model, selected: &dyn Fn(&Object) -> bool, apex: Option<&str>, now: u64) -> Built {
    let mut out = Built::default();
    // name → (addresses, hostnames) over every Gateway that carries it
    let mut found: BTreeMap<String, (Vec<IpAddr>, Vec<&str>)> = BTreeMap::new();
    let mut work = 0usize;
    let skip = |out: &mut Built, why: Skip| out.skipped[why as usize] += 1;
    'gateways: for g in m.gateways().filter(|g| selected(g)) {
        let (addresses, held) = addresses_of(m, g, now);
        if held {
            skip(&mut out, Skip::AddressHeld);
        }
        for r in m.routes() {
            // The scan itself is work: a Gateway looks at every route and its parent references.
            work += 1 + r.spec.parent_refs.len();
            if work > MAX_WORK {
                skip(&mut out, Skip::Dropped);
                break 'gateways;
            }
            let (refs, over) = refs_naming(r, g);
            if over {
                skip(&mut out, Skip::Dropped);
            }
            for p in refs {
                let listeners = accepted_listeners(r, p, g);
                if listeners.is_empty() {
                    skip(&mut out, Skip::NotAccepted);
                    continue;
                }
                // A route with no hostnames takes the listener's.
                let routed: Vec<&str> = if r.spec.hostnames.is_empty() {
                    vec![""]
                } else {
                    if r.spec.hostnames.len() > MAX_HOSTNAMES {
                        skip(&mut out, Skip::Dropped);
                    }
                    r.spec
                        .hostnames
                        .iter()
                        .take(MAX_HOSTNAMES)
                        .map(String::as_str)
                        .collect()
                };
                if listeners.len() > MAX_LISTENERS {
                    skip(&mut out, Skip::Dropped);
                }
                for l in listeners.into_iter().take(MAX_LISTENERS) {
                    for h in &routed {
                        work += 1;
                        if work > MAX_WORK {
                            skip(&mut out, Skip::Dropped);
                            break 'gateways;
                        }
                        let name = match (l.hostname.as_str(), *h) {
                            ("", "") => {
                                skip(&mut out, Skip::MatchesEveryName);
                                continue;
                            }
                            (x, "") | ("", x) => Some(x.to_owned()),
                            (a, b) => intersect(a, b),
                        };
                        let Some(name) = name.map(|n| n.to_ascii_lowercase()) else {
                            continue;
                        };
                        if !valid(&name) {
                            skip(&mut out, Skip::Dropped);
                        } else if apex.is_some_and(|a| !in_zone(&name, a)) {
                            skip(&mut out, Skip::OutsideZone);
                        } else {
                            let e = found.entry(name).or_default();
                            for a in addresses {
                                match a.kind.as_str() {
                                    "Hostname" => e.1.push(&a.value),
                                    "" | "IPAddress" => e.0.extend(a.value.parse::<IpAddr>()),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for (name, (mut ips, mut hosts)) in found {
        hosts.sort_unstable();
        let target = if !ips.is_empty() {
            ips.sort_by_cached_key(ToString::to_string);
            ips.dedup();
            ips.truncate(MAX_ADDRESSES);
            Target::Addrs(ips)
        } else if let Some(h) = hosts.first() {
            if apex == Some(name.as_str()) {
                skip(&mut out, Skip::CnameAtApex);
                continue;
            }
            Target::Cname((*h).trim_end_matches('.').to_owned())
        } else {
            skip(&mut out, Skip::NoAddress);
            continue;
        };
        out.names.insert(name, target);
    }
    out
}

// ---- The table of a zone ----

/// A zone's choice of Gateways: by class, or by `namespace/name` (the union).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ZoneSel {
    pub(super) key: telltale_policy::ZoneKey,
    pub(super) classes: Vec<String>,
    pub(super) gateways: Vec<String>,
}

impl ZoneSel {
    fn selects(&self, g: &Object) -> bool {
        self.classes.contains(&g.spec.gateway_class_name)
            || self.gateways.iter().any(|x| {
                x.split_once('/')
                    .is_some_and(|(ns, name)| ns == g.metadata.namespace && name == g.metadata.name)
            })
    }
}

/// The names of every zone, ready for the wire.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Tables {
    /// One entry for every zone asked for, empty if need be.
    pub(super) tables: Vec<(telltale_policy::ZoneKey, Vec<telltale_policy::ClusterName>)>,
    pub(super) skipped: [u64; Skip::ALL.len()],
}

/// The names each zone of `zones` takes from the Gateways it selects, at `now`. At most
/// [`MAX_NAMES`] names in all (the rest are counted as dropped, the zones first listed keep
/// theirs).
pub(super) fn zone_tables(m: &Model, zones: &[ZoneSel], now: u64) -> Tables {
    let mut out = Tables::default();
    let mut room = MAX_NAMES;
    for z in zones {
        let apex = z.key.apex();
        let built = build_at(m, &|g| z.selects(g), Some(apex), now);
        for (i, n) in built.skipped.iter().enumerate() {
            out.skipped[i] += n;
        }
        let total = built.names.len();
        let names: Vec<telltale_policy::ClusterName> = built
            .names
            .into_iter()
            .take(room)
            .map(|(name, target)| telltale_policy::ClusterName { name, target })
            .collect();
        room -= names.len();
        out.skipped[Skip::Dropped as usize] += (total - names.len()) as u64;
        out.tables.push((z.key.clone(), names));
    }
    out
}

// ---- The names on the wire ----

/// Most bytes the names of one table take on the wire (the call that carries them also carries
/// the workload table, and an answer past the frame limit fails whole).
pub(super) const NAMES_CAP: usize = 256 * 1024;
/// Most zone keys, groups of a key, and bytes of a name or a target in a table received.
const MAX_ZONES: usize = 512;
const MAX_GROUPS: usize = 16;
const MAX_TEXT: usize = 253;

/// One zone key's names on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WireZone {
    pub(crate) apex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) groups: Vec<String>,
    pub(crate) names: Vec<WireName>,
}

/// One name: its addresses, or the CNAME target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WireName {
    pub(crate) name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) addrs: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cname: Option<String>,
}

/// Bytes a name takes on the wire, rounded up (the key names, the quotes, the commas).
fn cost(n: &WireName) -> usize {
    48 + n.name.len() + n.addrs.len() * 42 + n.cname.as_ref().map_or(0, |c| c.len() + 12)
}

/// The tables as they go on the wire: in order, at most [`NAMES_CAP`] bytes in all (the rest are
/// counted, never an error), at most eight addresses to a name.
pub(super) fn to_wire_names(tables: &[(ZoneKey, Vec<ClusterName>)]) -> (Vec<WireZone>, u64) {
    let (mut used, mut dropped, mut full) = (0usize, 0u64, false);
    let mut out = Vec::with_capacity(tables.len());
    for (key, names) in tables {
        let mut z = WireZone {
            apex: key.apex().to_owned(),
            groups: key.groups().to_vec(),
            names: Vec::new(),
        };
        used += 48 + z.apex.len() + z.groups.iter().map(|g| g.len() + 4).sum::<usize>();
        for n in names {
            let w = match &n.target {
                Target::Addrs(a) => WireName {
                    name: n.name.clone(),
                    addrs: a.iter().copied().take(MAX_ADDRESSES).collect(),
                    cname: None,
                },
                Target::Cname(c) => WireName {
                    name: n.name.clone(),
                    addrs: Vec::new(),
                    cname: Some(c.clone()),
                },
            };
            full = full || used + cost(&w) > NAMES_CAP;
            if full {
                dropped += 1;
            } else {
                used += cost(&w);
                z.names.push(w);
            }
        }
        out.push(z);
    }
    (out, dropped)
}

/// The tables of a received section, or why it is refused: past the counts or sizes a sender
/// keeps to (a peer's mistake must not grow this node), checked before anything is built.
pub(super) fn from_wire_names(
    zones: &[WireZone],
) -> Result<Vec<(ZoneKey, Vec<ClusterName>)>, String> {
    let refused = || "names: past the limits".to_owned();
    if zones.len() > MAX_ZONES {
        return Err(refused());
    }
    let (mut total, mut bytes) = (0usize, 0usize);
    for z in zones {
        if z.groups.len() > MAX_GROUPS || z.apex.len() > MAX_TEXT {
            return Err(refused());
        }
        total += z.names.len();
        bytes += 48 + z.apex.len() + z.groups.iter().map(|g| g.len() + 4).sum::<usize>();
        for n in &z.names {
            if n.addrs.len() > MAX_ADDRESSES
                || n.name.len() > MAX_TEXT
                || n.cname.as_ref().is_some_and(|c| c.len() > MAX_TEXT)
            {
                return Err(refused());
            }
            bytes += cost(n);
        }
        if total > MAX_NAMES || bytes > NAMES_CAP {
            return Err(refused());
        }
    }
    Ok(zones
        .iter()
        .map(|z| {
            let apex = z.apex.trim_end_matches('.').to_ascii_lowercase();
            let names = z
                .names
                .iter()
                // A name outside its zone is ignored.
                .filter(|n| in_zone(&n.name.to_ascii_lowercase(), &apex))
                .filter_map(|n| {
                    let target = match &n.cname {
                        Some(c) => Target::Cname(c.clone()),
                        None if !n.addrs.is_empty() => Target::Addrs(n.addrs.clone()),
                        None => return None,
                    };
                    Some(ClusterName {
                        name: n.name.to_ascii_lowercase(),
                        target,
                    })
                })
                .collect();
            (ZoneKey::new(&z.apex, &z.groups), names)
        })
        .collect())
}

// ---- What the status and /metrics say ----

/// The reader's counts, for the status and `/metrics` while `[kubernetes.gateway_api]` is on.
#[derive(Debug, Default, Clone)]
pub(crate) struct Stats {
    pub(crate) enabled: bool,
    pub(crate) gateways: usize,
    pub(crate) routes: usize,
    pub(crate) names: usize,
    /// Names per zone key: (apex, groups joined by a comma, names).
    pub(crate) zones: Vec<(String, String, usize)>,
    pub(crate) skipped: [u64; Skip::ALL.len()],
    /// A configured kind the API server does not know (the CRDs are not installed).
    pub(crate) crds_missing: bool,
    /// Per resource, what its last list or watch failed with (a refusal says what the service
    /// account needs); a zone whose kind fails is not ready.
    pub(crate) errors: Vec<(String, String)>,
}

/// The zones of `cfg` that take their names from Gateways.
pub(super) fn zones_of(cfg: &telltale_config::Config) -> Vec<ZoneSel> {
    cfg.zone
        .iter()
        .filter_map(|z| {
            let k = z.kubernetes.as_ref()?;
            Some(ZoneSel {
                key: telltale_policy::ZoneKey::new(
                    z.name.as_str(),
                    z.groups.iter().map(telltale_config::SafeString::as_str),
                ),
                classes: k.gateway_classes.iter().map(ToString::to_string).collect(),
                gateways: k.gateways.iter().map(ToString::to_string).collect(),
            })
        })
        .collect()
}

/// The kinds `[kubernetes.gateway_api] routes` asks for, and always the Gateways.
pub(super) fn kinds_of(routes: &[String]) -> Vec<Kind> {
    std::iter::once(Kind::Gateway)
        .chain(routes.iter().filter_map(|r| Kind::of(r)))
        .collect()
}

/// What the last pass of the watcher was made from: a pass is skipped while it is the same.
#[derive(Debug, Default)]
pub(super) struct Applied {
    changes: u64,
    zones: Vec<ZoneSel>,
    complete: bool,
    done: bool,
}

/// One pass of the watcher: forgets the held addresses whose time is up and, when the model, the
/// zones or the listed state changed since the last pass, builds every zone's names and keeps the
/// counts. A table is put in use (`names`) only when every kind asked for has been listed, so a
/// node that has not read the cluster yet changes nothing and no zone turns ready from nothing.
/// True: a table was put in use (the pusher sends it, and the node's table time moves).
pub(super) fn refresh(
    model: &Mutex<Model>,
    kube: &Kube,
    names: &telltale_policy::ClusterNames,
    zones: &[ZoneSel],
    kinds: &[Kind],
    applied: &mut Applied,
    now: u64,
) -> bool {
    let mut m = model.lock().unwrap_or_else(PoisonError::into_inner);
    m.expire(now);
    let complete = m.complete(kinds);
    if applied.done
        && applied.changes == m.changes
        && applied.complete == complete
        && applied.zones == zones
    {
        return false;
    }
    let t = zone_tables(&m, zones, now);
    let mut skipped = t.skipped;
    skipped[Skip::Dropped as usize] += m.dropped_total();
    let wire = complete.then(|| to_wire_names(&t.tables));
    if let Some((_, dropped)) = &wire {
        skipped[Skip::Dropped as usize] += dropped;
    }
    let stats = Stats {
        enabled: true,
        gateways: m.items[Kind::Gateway as usize].len(),
        routes: m.routes().count(),
        names: t.tables.iter().map(|(_, v)| v.len()).sum(),
        zones: t
            .tables
            .iter()
            .map(|(k, v)| (k.apex().to_owned(), k.groups().join(","), v.len()))
            .collect(),
        skipped,
        crds_missing: m.missing.contains(&true),
        errors: m
            .errors
            .iter()
            .zip(KINDS)
            .filter_map(|(e, k)| Some((k.resource().to_owned(), e.clone()?)))
            .collect(),
    };
    *applied = Applied {
        changes: m.changes,
        zones: zones.to_vec(),
        complete,
        done: true,
    };
    drop(m);
    if let Some((zones, _)) = wire {
        // The wire form first (a pull that reads it finds the table it was made from or a later
        // one), then the node's own zones, then the mark that nothing is pending.
        *kube.names.lock().unwrap_or_else(PoisonError::into_inner) = Some(zones);
        names.set(t.tables, true);
        kube.gw_pending.store(0, Ordering::Release);
    }
    *kube.gateway.lock().unwrap_or_else(PoisonError::into_inner) = stats;
    complete
}

impl Applied {
    /// The last pass had every kind listed.
    pub(super) fn complete(&self) -> bool {
        self.done && self.complete
    }
}

/// The kinds read changed: what a kind no longer read held goes; the rest stays until its new
/// list replaces it.
pub(super) fn narrow(model: &Mutex<Model>, kinds: &[Kind]) {
    let mut m = model.lock().unwrap_or_else(PoisonError::into_inner);
    for k in [Kind::Gateway, Kind::Http, Kind::Grpc] {
        if !kinds.contains(&k) && (m.listed[k as usize] || !m.items[k as usize].is_empty()) {
            m.forget(k);
        }
    }
}

/// The feature was turned off: nothing is kept, and no zone takes names.
pub(super) fn reset(
    model: &Mutex<Model>,
    kube: &Kube,
    names: &telltale_policy::ClusterNames,
    applied: &mut Applied,
) {
    *model.lock().unwrap_or_else(PoisonError::into_inner) = Model::default();
    *kube.gateway.lock().unwrap_or_else(PoisonError::into_inner) = Stats::default();
    *applied = Applied::default();
    *kube.names.lock().unwrap_or_else(PoisonError::into_inner) = None;
    kube.gw_pending.store(0, Ordering::Release);
    names.clear();
}

// ---- The reader as the watcher holds it ----

/// What a fixture file lists (the test hook of the cluster tests and the UI tests).
#[derive(Debug, Default, Deserialize)]
pub(super) struct FixtureLists {
    #[serde(default)]
    gateways: Vec<Object>,
    #[serde(default)]
    httproutes: Vec<Object>,
    #[serde(default)]
    grpcroutes: Vec<Object>,
}

/// The Gateway API reader of one watcher thread: its model, its loops, the kinds they were
/// started for (`None`: the reader is off), and what the last pass was made from.
#[derive(Default)]
pub(super) struct Reader {
    model: Arc<Mutex<Model>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    want: Option<Vec<Kind>>,
    applied: Applied,
    /// The fixture's lists are in the model.
    loaded: bool,
}

impl Reader {
    /// Starts, restarts or stops the loops to follow `[kubernetes.gateway_api]` in `cfg`. `api` is
    /// `None` for a fixture, which has no loops.
    pub(super) fn retarget(
        &mut self,
        cfg: &telltale_config::Config,
        api: Option<&Arc<Api>>,
        kube: &Arc<Kube>,
        changed: &Arc<tokio::sync::Notify>,
    ) {
        let g = &cfg.kubernetes.gateway_api;
        let routes: Vec<String> = g.routes.iter().map(ToString::to_string).collect();
        let want = g.enabled.then(|| kinds_of(&routes));
        if self.want == want {
            return;
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.loaded = false;
        match &want {
            Some(kinds) => {
                narrow(&self.model, kinds);
                // Nothing is announced until every kind has been listed (or the wait ends).
                kube.gw_pending.store(now_s(), Ordering::Release);
                if let Some(api) = api {
                    let shared = Shared {
                        model: Arc::clone(&self.model),
                        kube: Arc::clone(kube),
                        changed: Arc::clone(changed),
                    };
                    self.tasks = spawn(api, kinds, &shared);
                }
            }
            None => reset(
                &self.model,
                kube,
                telltale_policy::cluster_names(),
                &mut self.applied,
            ),
        }
        self.want = want;
    }

    /// The reader is on and a fixture's lists are not in yet.
    pub(super) fn needs_fixture(&self) -> bool {
        self.want.is_some() && !self.loaded
    }

    /// A fixture's lists stand for complete lists of every kind read.
    pub(super) fn load_fixture(&mut self, lists: FixtureLists) {
        let Some(kinds) = &self.want else {
            return;
        };
        let mut m = self.model.lock().unwrap_or_else(PoisonError::into_inner);
        for (kind, items) in [
            (Kind::Gateway, lists.gateways),
            (Kind::Http, lists.httproutes),
            (Kind::Grpc, lists.grpcroutes),
        ] {
            if kinds.contains(&kind) {
                m.replace(kind, items);
            }
        }
        self.loaded = true;
    }

    /// One pass: true when a table was put in use.
    pub(super) fn refresh(&mut self, cfg: &telltale_config::Config, kube: &Kube, now: u64) -> bool {
        let Some(kinds) = &self.want else {
            return false;
        };
        refresh(
            &self.model,
            kube,
            telltale_policy::cluster_names(),
            &zones_of(cfg),
            kinds,
            &mut self.applied,
            now,
        )
    }

    /// The last pass had every kind listed.
    pub(super) fn complete(&self) -> bool {
        self.applied.complete()
    }

    /// The watcher is going away: the loops stop.
    pub(super) fn stop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

// ---- Reading the API server ----

/// What a loop shares with the watcher.
#[derive(Clone)]
pub(super) struct Shared {
    pub(super) model: Arc<Mutex<Model>>,
    pub(super) kube: Arc<Kube>,
    pub(super) changed: Arc<tokio::sync::Notify>,
}

/// Starts a loop for each of `kinds` (the Gateways and the route kinds asked for).
pub(super) fn spawn(
    api: &Arc<Api>,
    kinds: &[Kind],
    shared: &Shared,
) -> Vec<tokio::task::JoinHandle<()>> {
    kinds
        .iter()
        .map(|kind| tokio::spawn(resource_loop(Arc::clone(api), *kind, shared.clone())))
        .collect()
}

/// One watch event line: applied to the model; the resource version it carries.
fn watch_line(m: &Mutex<Model>, kind: Kind, line: &[u8]) -> Result<Option<String>, ApiError> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    // The line is parsed straight into the typed event (no `serde_json::Value` between). The
    // parser's message can quote the text it choked on: it is not kept.
    let ev: Event = serde_json::from_slice(line)
        .map_err(|_| ApiError::Other("watch event: not a valid event".into()))?;
    if ev.kind == "ERROR" {
        return Err(if ev.object.code == 410 {
            ApiError::Gone
        } else {
            ApiError::Other(format!("watch error: code {}", ev.object.code))
        });
    }
    let rv = Some(ev.object.metadata.resource_version.clone()).filter(|v| !v.is_empty());
    if ev.kind != "BOOKMARK" {
        let mut m = m.lock().unwrap_or_else(PoisonError::into_inner);
        m.apply(kind, ev.object, ev.kind == "DELETED");
    }
    Ok(rv)
}

/// List, then watch until the watch ends, forever: one kind, in every namespace.
async fn resource_loop(api: Arc<Api>, kind: Kind, sh: Shared) {
    let path = format!("{API}/{}", kind.resource());
    let mut backoff = Backoff(0);
    let mut not_found_since: Option<Instant> = None;
    loop {
        let (items, rv) = match api.list::<Object>(&path, "").await {
            Ok(x) => x,
            Err(ApiError::NotFound(_)) => {
                // The CRDs are not installed (yet), or the API server is starting: asked again
                // later. What the kind held stays for a while (see `Model::not_found`).
                let since = *not_found_since.get_or_insert_with(Instant::now);
                sh.model
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .not_found(kind, since.elapsed(), now_s());
                sh.changed.notify_one();
                tokio::time::sleep(CRD_RETRY).await;
                continue;
            }
            Err(e) => {
                sh.kube.sync_failed.fetch_add(1, Ordering::Relaxed);
                fail(&sh, kind, &path, &e);
                backoff.wait().await;
                continue;
            }
        };
        not_found_since = None;
        sh.model
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(kind, items);
        sh.kube.sync_ok.fetch_add(1, Ordering::Relaxed);
        sh.kube.touch(now_s());
        sh.changed.notify_one();
        backoff.reset();
        let started = Instant::now();
        match api
            .watch(&path, "", &rv, |l| {
                let r = watch_line(&sh.model, kind, l);
                if r.is_ok() {
                    sh.kube.touch(now_s());
                    sh.changed.notify_one();
                }
                r
            })
            .await
        {
            Ok(_) if started.elapsed() < Duration::from_secs(5) => backoff.wait().await,
            Ok(_) | Err(ApiError::Gone) => {}
            Err(e) => {
                fail(&sh, kind, &path, &e);
                backoff.wait().await;
            }
        }
    }
}

/// A list or watch of `kind` failed: counted and logged, and kept for the status under the kind
/// (a sibling loop's success does not clear it; this kind's next list does).
fn fail(sh: &Shared, kind: Kind, path: &str, e: &ApiError) {
    let text = denied(e);
    sh.kube.note_error(path, &text);
    sh.model
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .set_error(kind, Some(format!("{path}: {text}")));
    sh.changed.notify_one();
}

/// An API error's text; a refusal says what the service account needs.
fn denied(e: &ApiError) -> String {
    match e {
        ApiError::Denied(_) => "not allowed (the service account needs get/list/watch on \
             gateways and the route kinds of gateway.networking.k8s.io)"
            .to_owned(),
        e => e.to_string(),
    }
}
