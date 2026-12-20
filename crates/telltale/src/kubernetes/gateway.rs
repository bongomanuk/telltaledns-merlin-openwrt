//! REQ: DNS-023 (C0, the size spike) — the Gateway API reader: list-and-watch of `Gateway`,
//! `HTTPRoute` and `GRPCRoute` on the controller's watcher thread (read-only, like the pod
//! watcher of FLT-017), and the pure functions that turn them into names: which routes a
//! Gateway has accepted, the hostname intersection of a route and a listener, and the address
//! rule. Off by default (`[kubernetes.gateway_api] enabled`). Nothing here is on a query path;
//! the names are counted (status, metrics) and not yet used by a zone.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use super::{Api, ApiError, Backoff, Kube, WatchEvent, now_s};

mod object;
#[cfg(test)]
mod tests;

use object::{GatewayObject, RouteObject, gateway_of, route_of};

/// The Gateway API group and version read (Gateway API 1.0 or newer).
const API: &str = "/apis/gateway.networking.k8s.io/v1";
/// Most Gateways, routes, and addresses per name kept; past them an item is dropped, counted.
const MAX_GATEWAYS: usize = 500;
const MAX_ROUTES: usize = 2_000;
const MAX_ADDRESSES: usize = 8;
/// Most (route, listener, hostname) combinations one rebuild visits.
const MAX_WORK: usize = 100_000;
/// A kind whose CRD is missing is asked again this often.
const CRD_RETRY: Duration = Duration::from_secs(60);

/// What a loop reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
        match self {
            Self::Gateway => "gateways",
            Self::Http => "httproutes",
            Self::Grpc => "grpcroutes",
        }
    }
}

// ---- What the model keeps ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Gateway {
    pub(super) namespace: String,
    pub(super) name: String,
    /// `spec.gatewayClassName`: what a zone selects by (the selection comes with the zones).
    #[allow(dead_code)] // REQ: DNS-023 — read by the zone selection, a later commit
    pub(super) class: String,
    pub(super) listeners: Vec<Listener>,
    pub(super) addresses: Vec<Address>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Listener {
    pub(super) name: String,
    pub(super) hostname: Option<String>,
    pub(super) port: u16,
}

/// A Gateway's address: an `IPAddress`, or a `Hostname`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Address {
    pub(super) host: bool,
    pub(super) value: String,
}

/// A reference to a Gateway, from a route's `spec.parentRefs` or `status.parents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Parent {
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) section: Option<String>,
    pub(super) port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Route {
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) hostnames: Vec<String>,
    /// `spec.parentRefs` that name a Gateway.
    pub(super) parents: Vec<Parent>,
    /// `status.parents` entries marked `Accepted=True` for a Gateway.
    pub(super) accepted: Vec<Parent>,
}

/// The Gateways and routes last read.
#[derive(Debug, Default)]
pub(super) struct Model {
    gateways: BTreeMap<(String, String), Gateway>,
    routes: BTreeMap<(Kind, String, String), Route>,
    /// Bumped by every change: a rebuild is skipped while it is the same.
    changes: u64,
    /// Items left out past the caps.
    dropped: u64,
    /// The kinds whose first list has completed (a 404 is a complete answer).
    listed: [bool; 3],
    /// The kinds whose CRD the API server does not know.
    missing: [bool; 3],
}

impl Model {
    fn gateways_listed(&mut self, items: Vec<GatewayObject>) {
        self.gateways.clear();
        for o in items {
            self.gateway_event(&o, false);
        }
        self.mark_listed(Kind::Gateway, false);
    }

    fn routes_listed(&mut self, kind: Kind, items: Vec<RouteObject>) {
        self.routes.retain(|k, _| k.0 != kind);
        for o in items {
            self.route_event(kind, &o, false);
        }
        self.mark_listed(kind, false);
    }

    fn gateway_event(&mut self, o: &GatewayObject, deleted: bool) {
        let g = gateway_of(o);
        let key = (g.namespace.clone(), g.name.clone());
        if deleted {
            self.gateways.remove(&key);
        } else if self.gateways.len() < MAX_GATEWAYS || self.gateways.contains_key(&key) {
            self.gateways.insert(key, g);
        } else {
            self.dropped += 1;
        }
        self.changes += 1;
    }

    fn route_event(&mut self, kind: Kind, o: &RouteObject, deleted: bool) {
        let r = route_of(o);
        let key = (kind, r.namespace.clone(), r.name.clone());
        if deleted {
            self.routes.remove(&key);
        } else if self.routes.len() < MAX_ROUTES || self.routes.contains_key(&key) {
            self.routes.insert(key, r);
        } else {
            self.dropped += 1;
        }
        self.changes += 1;
    }

    /// The first list of `kind` came back (`missing`: the API server has no such kind).
    fn mark_listed(&mut self, kind: Kind, missing: bool) {
        self.listed[kind as usize] = true;
        self.missing[kind as usize] = missing;
        self.changes += 1;
    }
}

// ---- Names ----

/// What a name answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // REQ: DNS-023 — the answers are read by the zone merge, a later commit
pub(super) enum Target {
    /// At most eight addresses (A and AAAA), sorted by text.
    Ips(Vec<IpAddr>),
    /// The smallest Gateway hostname, when no Gateway has an address.
    Cname(String),
}

/// Why a name or a route left nothing out of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Skip {
    NotAccepted,
    OutsideZone,
    MatchesEveryName,
    NoAddress,
    CnameAtApex,
    Dropped,
}

impl Skip {
    pub(super) const ALL: [Self; 6] = [
        Self::NotAccepted,
        Self::OutsideZone,
        Self::MatchesEveryName,
        Self::NoAddress,
        Self::CnameAtApex,
        Self::Dropped,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::NotAccepted => "not_accepted",
            Self::OutsideZone => "outside_zone",
            Self::MatchesEveryName => "matches_every_name",
            Self::NoAddress => "no_address",
            Self::CnameAtApex => "cname_at_apex",
            Self::Dropped => "dropped",
        }
    }
}

/// The finished names of one selection of Gateways.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Built {
    /// Lowercase names (`*.x` for a wildcard) and their answers.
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

/// A route's parent reference `p` names Gateway `g`.
fn names(p: &Parent, g: &Gateway) -> bool {
    p.namespace == g.namespace && p.name == g.name
}

/// The listeners of `g` that route `r` is accepted on through its parent reference `p`: the
/// status entry must name the same Gateway and be accepted. A status entry matches when it
/// has the same section (or none) and port (or none); a spec entry without a section takes the
/// listeners the accepted entries name (all, if one names none). Empty: not accepted.
fn accepted_listeners<'a>(r: &Route, p: &Parent, g: &'a Gateway) -> Vec<&'a Listener> {
    let hits: Vec<&Parent> = r
        .accepted
        .iter()
        .filter(|s| {
            names(s, g)
                && (p.section.is_none() || s.section.is_none() || s.section == p.section)
                && (p.port.is_none() || s.port.is_none() || s.port == p.port)
        })
        .collect();
    if hits.is_empty() {
        return Vec::new();
    }
    g.listeners
        .iter()
        .filter(|l| {
            let section = match &p.section {
                Some(n) => &l.name == n,
                None => {
                    hits.iter().any(|s| s.section.is_none())
                        || hits.iter().any(|s| s.section.as_deref() == Some(&l.name))
                }
            };
            section && p.port.is_none_or(|n| n == l.port)
        })
        .collect()
}

/// The names that the routes `m` holds get on the Gateways `selected` picks, answered with each
/// Gateway's addresses. `apex`: only names in that zone (the rest are counted).
pub(super) fn build(m: &Model, selected: &dyn Fn(&Gateway) -> bool, apex: Option<&str>) -> Built {
    let mut out = Built::default();
    // name → (addresses, hostnames) over every Gateway that carries it
    let mut found: BTreeMap<String, (Vec<IpAddr>, Vec<&str>)> = BTreeMap::new();
    let mut work = 0usize;
    let skip = |out: &mut Built, why: Skip| out.skipped[why as usize] += 1;
    'gateways: for g in m.gateways.values().filter(|g| selected(g)) {
        for r in m.routes.values() {
            for p in r.parents.iter().filter(|p| names(p, g)) {
                let listeners = accepted_listeners(r, p, g);
                if listeners.is_empty() {
                    skip(&mut out, Skip::NotAccepted);
                    continue;
                }
                let routed: Vec<Option<&str>> = if r.hostnames.is_empty() {
                    vec![None]
                } else {
                    r.hostnames.iter().map(|h| Some(h.as_str())).collect()
                };
                for l in listeners {
                    for h in &routed {
                        work += 1;
                        if work > MAX_WORK {
                            skip(&mut out, Skip::Dropped);
                            break 'gateways;
                        }
                        let name = match (l.hostname.as_deref(), *h) {
                            (None, None) => {
                                skip(&mut out, Skip::MatchesEveryName);
                                continue;
                            }
                            (Some(x), None) | (None, Some(x)) => Some(x.to_owned()),
                            (Some(a), Some(b)) => intersect(a, b),
                        };
                        let Some(name) = name else { continue };
                        if !valid(&name) {
                            skip(&mut out, Skip::Dropped);
                        } else if apex.is_some_and(|a| !in_zone(&name, a)) {
                            skip(&mut out, Skip::OutsideZone);
                        } else {
                            let e = found.entry(name).or_default();
                            for a in &g.addresses {
                                if a.host {
                                    e.1.push(&a.value);
                                } else if let Ok(ip) = a.value.parse() {
                                    e.0.push(ip);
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
            Target::Ips(ips)
        } else if let Some(h) = hosts.first() {
            if apex == Some(name.as_str()) {
                skip(&mut out, Skip::CnameAtApex);
                continue;
            }
            Target::Cname((*h).to_owned())
        } else {
            skip(&mut out, Skip::NoAddress);
            continue;
        };
        out.names.insert(name, target);
    }
    out
}

// ---- What the status and /metrics say ----

/// The reader's counts, for the status and `/metrics` while `[kubernetes.gateway_api]` is on.
#[derive(Debug, Default, Clone)]
pub(crate) struct Stats {
    pub(crate) enabled: bool,
    pub(crate) gateways: usize,
    pub(crate) routes: usize,
    pub(crate) names: usize,
    pub(crate) skipped: [u64; Skip::ALL.len()],
    /// A configured kind the API server does not know (the CRDs are not installed).
    #[allow(dead_code)] // REQ: DNS-023 — shown by the status, a later commit
    pub(crate) crds_missing: bool,
}

/// One pass of the watcher: builds the names (all Gateways; no zone yet) when the model has
/// changed since `seen`, and keeps the counts.
pub(super) fn refresh(model: &Mutex<Model>, kube: &Kube, seen: &mut u64) {
    let m = model.lock().unwrap_or_else(PoisonError::into_inner);
    if m.changes == *seen {
        return;
    }
    *seen = m.changes;
    let built = build(&m, &|_| true, None);
    let mut skipped = built.skipped;
    skipped[Skip::Dropped as usize] += m.dropped;
    let stats = Stats {
        enabled: true,
        gateways: m.gateways.len(),
        routes: m.routes.len(),
        names: built.names.len(),
        skipped,
        crds_missing: m.missing.contains(&true),
    };
    drop(m);
    *kube.gateway.lock().unwrap_or_else(PoisonError::into_inner) = stats;
}

/// The feature was turned off: nothing is kept.
pub(super) fn reset(model: &Mutex<Model>, kube: &Kube, seen: &mut u64) {
    *model.lock().unwrap_or_else(PoisonError::into_inner) = Model::default();
    *kube.gateway.lock().unwrap_or_else(PoisonError::into_inner) = Stats::default();
    *seen = 0;
}

// ---- Reading the API server ----

/// What a loop shares with the watcher.
#[derive(Clone)]
pub(super) struct Shared {
    pub(super) model: Arc<Mutex<Model>>,
    pub(super) kube: Arc<Kube>,
    pub(super) changed: Arc<tokio::sync::Notify>,
}

/// Starts a loop for the Gateways and one for each route kind in `routes`.
pub(super) fn spawn(
    api: &Arc<Api>,
    routes: &[String],
    shared: &Shared,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = vec![tokio::spawn(resource_loop::<GatewayObject>(
        Arc::clone(api),
        Kind::Gateway,
        shared.clone(),
        |m, _, items| m.gateways_listed(items),
        |m, _, o, deleted| m.gateway_event(&o, deleted),
    ))];
    for kind in routes.iter().filter_map(|r| Kind::of(r)) {
        tasks.push(tokio::spawn(resource_loop::<RouteObject>(
            Arc::clone(api),
            kind,
            shared.clone(),
            Model::routes_listed,
            |m, kind, o, deleted| m.route_event(kind, &o, deleted),
        )));
    }
    tasks
}

/// One watch event line: applied to the model; the resource version it carries.
fn watch_line<T: for<'de> Deserialize<'de>>(
    m: &Mutex<Model>,
    kind: Kind,
    line: &[u8],
    on_event: fn(&mut Model, Kind, T, bool),
) -> Result<Option<String>, ApiError> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let ev: WatchEvent =
        serde_json::from_slice(line).map_err(|e| ApiError::Other(format!("watch event: {e}")))?;
    if ev.kind == "ERROR" {
        let code = ev.object.get("code").and_then(Value::as_u64);
        return Err(if code == Some(410) {
            ApiError::Gone
        } else {
            ApiError::Other(format!("watch error: {}", ev.object))
        });
    }
    let rv = ev
        .object
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if ev.kind != "BOOKMARK" {
        // The parser's message can quote the text it choked on: it is not kept.
        let o: T = serde_json::from_value(ev.object).map_err(|e| {
            ApiError::Other(format!(
                "watch object: a field of the wrong kind ({:?})",
                e.classify()
            ))
        })?;
        let mut m = m.lock().unwrap_or_else(PoisonError::into_inner);
        on_event(&mut m, kind, o, ev.kind == "DELETED");
    }
    Ok(rv)
}

/// List, then watch until the watch ends, forever: one kind, in every namespace.
async fn resource_loop<T: for<'de> Deserialize<'de> + Default>(
    api: Arc<Api>,
    kind: Kind,
    sh: Shared,
    on_list: fn(&mut Model, Kind, Vec<T>),
    on_event: fn(&mut Model, Kind, T, bool),
) {
    let path = format!("{API}/{}", kind.resource());
    let what = kind.resource();
    let mut backoff = Backoff(0);
    loop {
        let (items, rv) = match api.list::<T>(&path, "").await {
            Ok(x) => x,
            Err(ApiError::NotFound(_)) => {
                // The CRDs are not installed (yet): a complete answer, asked again later.
                sh.model
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .mark_listed(kind, true);
                sh.changed.notify_one();
                tokio::time::sleep(CRD_RETRY).await;
                continue;
            }
            Err(e) => {
                sh.kube.sync_failed.fetch_add(1, Ordering::Relaxed);
                sh.kube.error(&format!("listing {what}"), &denied(&e, what));
                backoff.wait().await;
                continue;
            }
        };
        {
            let mut m = sh.model.lock().unwrap_or_else(PoisonError::into_inner);
            on_list(&mut m, kind, items);
        }
        sh.kube.sync_ok.fetch_add(1, Ordering::Relaxed);
        sh.kube.synced(now_s());
        sh.changed.notify_one();
        backoff.reset();
        let (m, k, c) = (
            Arc::clone(&sh.model),
            Arc::clone(&sh.kube),
            Arc::clone(&sh.changed),
        );
        let started = Instant::now();
        match api
            .watch(&path, "", &rv, |l| {
                let r = watch_line(&m, kind, l, on_event);
                if r.is_ok() {
                    k.synced(now_s());
                    c.notify_one();
                }
                r
            })
            .await
        {
            Ok(_) if started.elapsed() < Duration::from_secs(5) => backoff.wait().await,
            Ok(_) | Err(ApiError::Gone) => {}
            Err(e) => {
                sh.kube
                    .error(&format!("watching {what}"), &denied(&e, what));
                backoff.wait().await;
            }
        }
    }
}

/// An API error's text; a refusal names the resource the service account needs.
fn denied(e: &ApiError, what: &str) -> String {
    match e {
        ApiError::Denied(_) => format!(
            "{API}/{what}: not allowed (the service account needs get/list/watch on {what} of gateway.networking.k8s.io)"
        ),
        e => e.to_string(),
    }
}
