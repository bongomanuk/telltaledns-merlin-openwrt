//! REQ: DNS-023 (C0, the size spike) — the Gateway API reader: list-and-watch of `Gateway`,
//! `HTTPRoute` and `GRPCRoute` on the controller's watcher thread (read-only, like the pod
//! watcher of FLT-017), and the pure functions that turn them into names: which routes a
//! Gateway has accepted, the hostname intersection of a route and a listener, and the address
//! rule. Off by default (`[kubernetes.gateway_api] enabled`). Nothing here is on a query path;
//! the names are counted (status, metrics) and not yet used by a zone.
//!
//! One loop (one list, one watch, one task shape) serves all three kinds, over one typed
//! object ([`object::Object`]); the model keeps the parsed objects as they are.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{Api, ApiError, Backoff, Kube, WatchEvent, now_s};

mod object;
#[cfg(test)]
mod tests;

use object::{Listener, Object, Parent};

/// The Gateway API group and version read (Gateway API 1.0 or newer).
const API: &str = "/apis/gateway.networking.k8s.io/v1";
/// Most items kept of each kind (Gateway, `HTTPRoute`, `GRPCRoute`); past it an item is
/// dropped, counted.
const CAPS: [usize; 3] = [500, 2_000, 2_000];
const MAX_ADDRESSES: usize = 8;
/// Most (route, listener, hostname) combinations one rebuild visits.
const MAX_WORK: usize = 100_000;
/// A kind whose CRD is missing is asked again this often.
const CRD_RETRY: Duration = Duration::from_secs(60);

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

/// The Gateways and routes last read.
#[derive(Debug, Default)]
pub(super) struct Model {
    /// By kind (`Kind as usize`), then (namespace, name).
    items: [BTreeMap<(String, String), Object>; 3],
    /// Bumped by every change: a rebuild is skipped while it is the same.
    changes: u64,
    /// Items left out past the caps.
    dropped: u64,
    /// The kinds the API server does not know (the CRDs are not installed): a complete
    /// answer, asked again later.
    missing: [bool; 3],
}

impl Model {
    /// A whole list of `kind`: replaces what was held.
    fn replace(&mut self, kind: Kind, items: Vec<Object>) {
        self.items[kind as usize].clear();
        self.missing[kind as usize] = false;
        for o in items {
            self.apply(kind, o, false);
        }
        self.changes += 1;
    }

    /// One added, modified or deleted object.
    fn apply(&mut self, kind: Kind, o: Object, deleted: bool) {
        let map = &mut self.items[kind as usize];
        let key = (o.metadata.namespace.clone(), o.metadata.name.clone());
        if deleted {
            map.remove(&key);
        } else if map.len() < CAPS[kind as usize] || map.contains_key(&key) {
            map.insert(key, o);
        } else {
            self.dropped += 1;
        }
        self.changes += 1;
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
        [
            "not_accepted",
            "outside_zone",
            "matches_every_name",
            "no_address",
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
fn build(m: &Model, selected: &dyn Fn(&Object) -> bool, apex: Option<&str>) -> Built {
    let mut out = Built::default();
    // name → (addresses, hostnames) over every Gateway that carries it
    let mut found: BTreeMap<String, (Vec<IpAddr>, Vec<&str>)> = BTreeMap::new();
    let mut work = 0usize;
    let skip = |out: &mut Built, why: Skip| out.skipped[why as usize] += 1;
    'gateways: for g in m.gateways().filter(|g| selected(g)) {
        for r in m.routes() {
            let ns = &r.metadata.namespace;
            for p in r.spec.parent_refs.iter().filter(|p| p.names(ns, g)) {
                let listeners = accepted_listeners(r, p, g);
                if listeners.is_empty() {
                    skip(&mut out, Skip::NotAccepted);
                    continue;
                }
                // A route with no hostnames takes the listener's.
                let routed: Vec<&str> = if r.spec.hostnames.is_empty() {
                    vec![""]
                } else {
                    r.spec.hostnames.iter().map(String::as_str).collect()
                };
                for l in listeners {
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
                        let Some(name) = name else { continue };
                        if !valid(&name) {
                            skip(&mut out, Skip::Dropped);
                        } else if apex.is_some_and(|a| !in_zone(&name, a)) {
                            skip(&mut out, Skip::OutsideZone);
                        } else {
                            let e = found.entry(name).or_default();
                            for a in &g.status.addresses {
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
        gateways: m.items[Kind::Gateway as usize].len(),
        routes: m.routes().count(),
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
    std::iter::once(Kind::Gateway)
        .chain(routes.iter().filter_map(|r| Kind::of(r)))
        .map(|kind| tokio::spawn(resource_loop(Arc::clone(api), kind, shared.clone())))
        .collect()
}

/// One watch event line: applied to the model; the resource version it carries.
fn watch_line(m: &Mutex<Model>, kind: Kind, line: &[u8]) -> Result<Option<String>, ApiError> {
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
        let o: Object = serde_json::from_value(ev.object)
            .map_err(|_| ApiError::Other("watch object: a field of the wrong kind".into()))?;
        let mut m = m.lock().unwrap_or_else(PoisonError::into_inner);
        m.apply(kind, o, ev.kind == "DELETED");
    }
    Ok(rv)
}

/// List, then watch until the watch ends, forever: one kind, in every namespace.
async fn resource_loop(api: Arc<Api>, kind: Kind, sh: Shared) {
    let path = format!("{API}/{}", kind.resource());
    let mut backoff = Backoff(0);
    loop {
        let (items, rv) = match api.list::<Object>(&path, "").await {
            Ok(x) => x,
            Err(ApiError::NotFound(_)) => {
                // The CRDs are not installed (yet): a complete answer, asked again later.
                {
                    let mut m = sh.model.lock().unwrap_or_else(PoisonError::into_inner);
                    m.replace(kind, Vec::new());
                    m.missing[kind as usize] = true;
                }
                sh.changed.notify_one();
                tokio::time::sleep(CRD_RETRY).await;
                continue;
            }
            Err(e) => {
                sh.kube.sync_failed.fetch_add(1, Ordering::Relaxed);
                sh.kube.error(&path, &denied(&e));
                backoff.wait().await;
                continue;
            }
        };
        sh.model
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(kind, items);
        sh.kube.sync_ok.fetch_add(1, Ordering::Relaxed);
        sh.kube.synced(now_s());
        sh.changed.notify_one();
        backoff.reset();
        let started = Instant::now();
        match api
            .watch(&path, "", &rv, |l| {
                let r = watch_line(&sh.model, kind, l);
                if r.is_ok() {
                    sh.kube.synced(now_s());
                    sh.changed.notify_one();
                }
                r
            })
            .await
        {
            Ok(_) if started.elapsed() < Duration::from_secs(5) => backoff.wait().await,
            Ok(_) | Err(ApiError::Gone) => {}
            Err(e) => {
                sh.kube.error(&path, &denied(&e));
                backoff.wait().await;
            }
        }
    }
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
