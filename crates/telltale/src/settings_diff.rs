//! REQ: OPS-005, API-014 (ADR-287; GitHub issue #201, slice B) — what the settings stored on a node
//! (made in the web UI or through the API: the rows of `state.db`) change relative to the config
//! files, so an operator can bring the files in line by hand. Read-only and pure: it takes the
//! stored rows and the files as values and answers with data; it reads no file, opens no database
//! and starts no reload.
//!
//! The comparison is written once, over `serde_json::Value`, for every kind (not one instance per
//! kind: the binary stays the same size). A stored row has one of these states against "the file"
//! (the node's own files, or on a primary promoted from a replica the files plus the cluster version
//! it builds on):
//!
//! - `added`: the file has no entry of that name;
//! - `override`: the file has one, the definitions differ, and the stored one is in effect;
//! - `same`: they are equal (listed, not a difference);
//! - `hidden`: a marker that leaves a file entry out of effect;
//! - `stale_hidden`: a marker with no file entry left to hide (ADR-280, limit b);
//! - `shadowed`: the file wins over the row, so it is stored and not in effect. For devices, local
//!   names, forwarded domains and quick rules that is the rule on a node's own files (the files
//!   define the name, ADR-067, ADR-040); on an inherited cluster version a stored row overrides, and
//!   only a forwarded domain whose suffix a `[[route]]` with a group or type match names is skipped.
//!   Shadowing is decided with the keys the merge decides by (`managed::rule_in`,
//!   `managed::record_in`, `managed::route_takes`, `managed::has_non_plain_route`), which differ by
//!   kind (exact, or without regard to ASCII case).
//!
//! Only field NAMES that differ are reported, never values. Both sides are masked first by
//! `telltale_api::redact_definition`, the one function `GET /api/v1/config/entries` hides values
//! with, so a credential is never compared (an operator could otherwise probe a file's secret by
//! storing a guess) and a caller below administrator never learns that a field they cannot see
//! differs. A host path or name (a zone's `file`, a router's key files and sign-in name) is not compared,
//! for any caller: the API never stores a zone's path, and the others are this host's own.
//!
//! What cannot be compared is said, not guessed: `[[route]]` has no stable name (only a plain
//! suffix route is matched against a stored forwarded domain, and then without a field diff), the
//! upstreams and groups generated from forwarded domains are not rows, and a one-section kind
//! (`[ratelimit]`, `[dnssec]`, ...) cannot tell the file's defaults from no section (ADR-280, limit
//! c). A section is compared as the stored row changes it (`managed::apply_one_of`): `alerts_settings`
//! is only `interval_secs`, `rollout` is `cluster.rollout`, `kubernetes_settings` leaves `enabled`
//! and `map` alone.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use serde_json::Value;
use telltale_api::{ADMIN_ONLY_ENTRY_KINDS, ManagedKind, redact_definition};
use telltale_config::Config;

use crate::managed::{self, Entries, Named, Ovr};

/// The most rows an answer lists (the counts are complete).
pub(crate) const MAX_ROWS: usize = 500;

/// Every kind the comparison covers, in the order the answer lists them. The kinds with a name are
/// placed by [`stored_rows`], which names every field of [`managed::Entries`] (a new one does not
/// compile until placed); the one-section kinds are placed by [`present_singles`], which is not
/// checked by the compiler, so a test (`ops_005_every_managed_kind_is_compared`) holds the list to
/// [`kind_name`]'s.
pub(crate) const KINDS: [&str; 40] = [
    "client",
    "record",
    "forward",
    "rule",
    "upstream",
    "upstream_group",
    "list",
    "service",
    "group",
    "schedule",
    "anomaly_mute",
    "alert_destination",
    "telemetry_sink",
    "alert_rule",
    "router",
    "zone",
    "kubernetes_map",
    "ratelimit",
    "exclusions",
    "simulate",
    "reverse_dns",
    "rollout",
    "listen_interfaces",
    "outbound_proxy",
    "dnssec",
    "special",
    "slo",
    "upstream_check",
    "local",
    "identify",
    "alerts_settings",
    "access",
    "agents",
    "updates",
    "probe",
    "drill",
    "clients_settings",
    "filter_settings",
    "kubernetes_settings",
    "anomaly_settings",
];

/// The name of each kind of stored setting in the answer.
const fn kind_name(kind: ManagedKind) -> &'static str {
    // No wildcard arm: a new kind of stored setting must be placed here (and in [`KINDS`]).
    match kind {
        ManagedKind::Record => "record",
        ManagedKind::Forward => "forward",
        ManagedKind::Rule => "rule",
        ManagedKind::Upstream => "upstream",
        ManagedKind::UpstreamGroup => "upstream_group",
        ManagedKind::List => "list",
        ManagedKind::Group => "group",
        ManagedKind::AlertDestination => "alert_destination",
        ManagedKind::TelemetrySink => "telemetry_sink",
        ManagedKind::AlertRule => "alert_rule",
        ManagedKind::Schedule => "schedule",
        ManagedKind::Service => "service",
        ManagedKind::AnomalyMute => "anomaly_mute",
        ManagedKind::RateLimit => "ratelimit",
        ManagedKind::Exclusions => "exclusions",
        ManagedKind::Simulate => "simulate",
        ManagedKind::ReverseDns => "reverse_dns",
        ManagedKind::Rollout => "rollout",
        ManagedKind::KubernetesMap => "kubernetes_map",
        ManagedKind::Router => "router",
        ManagedKind::ListenInterfaces => "listen_interfaces",
        ManagedKind::OutboundProxy => "outbound_proxy",
        ManagedKind::Dnssec => "dnssec",
        ManagedKind::Special => "special",
        ManagedKind::Slo => "slo",
        ManagedKind::UpstreamCheck => "upstream_check",
        ManagedKind::Local => "local",
        ManagedKind::Identify => "identify",
        ManagedKind::AlertsSettings => "alerts_settings",
        ManagedKind::Zone => "zone",
        ManagedKind::Access => "access",
        ManagedKind::Agents => "agents",
        ManagedKind::Updates => "updates",
        ManagedKind::Probe => "probe",
        ManagedKind::Drill => "drill",
        ManagedKind::ClientsSettings => "clients_settings",
        ManagedKind::FilterSettings => "filter_settings",
        ManagedKind::KubernetesSettings => "kubernetes_settings",
        ManagedKind::AnomalySettings => "anomaly_settings",
    }
}

/// The kind names a request may name, and why a name is refused (the detail of a 400).
pub(crate) fn select(names: &[String]) -> Result<Vec<&'static str>, String> {
    if names.is_empty() {
        return Ok(KINDS.to_vec());
    }
    for n in names {
        if !KINDS.contains(&n.as_str()) {
            return Err(format!(
                "`{}` isn't a kind of setting that can be compared; the kinds are {}",
                n.chars().take(40).collect::<String>(),
                KINDS.join(", ")
            ));
        }
    }
    // The answer lists kinds in one order, whatever order they were asked for in.
    Ok(KINDS
        .iter()
        .copied()
        .filter(|k| names.iter().any(|n| n == k))
        .collect())
}

/// How a stored row stands against the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Added,
    Override,
    Same,
    Hidden,
    StaleHidden,
    Shadowed,
}

impl State {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Override => "override",
            Self::Same => "same",
            Self::Hidden => "hidden",
            Self::StaleHidden => "stale_hidden",
            Self::Shadowed => "shadowed",
        }
    }
}

/// One stored row compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    pub(crate) state: State,
    /// With an inherited cluster version: `file` (the node's own files hold the entry) or
    /// `inherited` (the cluster version does).
    pub(crate) against: Option<&'static str>,
    /// For `override`: the top-level fields that differ, by name.
    pub(crate) fields: Vec<String>,
    pub(crate) expired: bool,
    pub(crate) case_only: bool,
}

/// What the comparison could not compare, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotCompared {
    pub(crate) kind: &'static str,
    pub(crate) reason: &'static str,
}

/// A stored row the merge leaves out or changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeftOutRow {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    pub(crate) reason: &'static str,
}

/// What [`build`] answers with.
#[derive(Debug, Default)]
pub(crate) struct Diff {
    /// The rows listed, in the order of [`KINDS`] and by name within a kind: at most [`MAX_ROWS`], and
    /// when there are more, the differences are kept first (the order stays).
    pub(crate) rows: Vec<Row>,
    /// Every row, by kind and state name.
    pub(crate) counts: BTreeMap<String, BTreeMap<String, u32>>,
    /// Entries only the file defines, by kind.
    pub(crate) file_only: BTreeMap<String, u32>,
    pub(crate) not_compared: Vec<NotCompared>,
    pub(crate) left_out: Vec<LeftOutRow>,
    pub(crate) truncated: bool,
}

/// What [`build`] reads.
#[derive(Debug)]
pub(crate) struct Input<'a> {
    /// The stored rows.
    pub(crate) entries: &'a Entries,
    /// The node's own config files.
    pub(crate) own: &'a Config,
    /// What a reload merges the rows onto: `own`, or `own` plus the cluster version a promoted
    /// primary builds on (`inherited`).
    pub(crate) base: &'a Config,
    pub(crate) inherited: bool,
    /// The caller may see the sections only an administrator reads, and the fields that hide a path
    /// or a router's sign-in.
    pub(crate) admin: bool,
    /// The kinds to compare ([`select`]).
    pub(crate) kinds: &'a [&'static str],
    /// Now, in seconds since the epoch (for expired rules and mutes).
    pub(crate) now: i64,
    /// The names of the rows the database holds, by kind (for the kinds in `kinds`), as it was asked
    /// for them: a row that is here and was not decoded into `entries` is said under `left_out` as
    /// `undecodable`.
    pub(crate) raw: &'a [(&'static str, Vec<String>)],
}

/// A value as JSON text read back: the text serializer is the one the rest of the node already
/// carries for every configuration type, so no second copy of each type's serializer is built
/// for the value type.
fn val<T: Serialize>(t: &T) -> Value {
    serde_json::to_vec(t)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// A row with its definition as a value.
fn vals<T: Serialize>(rows: &[(String, Ovr<T>)]) -> Vec<(String, Ovr<Value>)> {
    rows.iter()
        .map(|(n, o)| {
            (
                n.clone(),
                match o {
                    Ovr::Set(t) => Ovr::Set(val(t)),
                    Ovr::Hidden => Ovr::Hidden,
                },
            )
        })
        .collect()
}

/// The key the merge compares a name of this kind by.
fn norm(kind: &str, name: &str, inherited: bool) -> String {
    match kind {
        "record" | "forward" => name.to_ascii_lowercase(),
        "rule" if inherited => name.to_ascii_lowercase(),
        _ => name.to_owned(),
    }
}

/// A local name's records as one comparable value: a multiset of (type, value, ttl), however the
/// files spread them over rows and however the stored list orders them.
fn records_value<'a>(recs: impl Iterator<Item = (&'a str, &'a str, Option<u32>)>) -> Value {
    let mut rows: Vec<String> = recs
        .map(|(t, v, ttl)| format!("{}\u{1f}{v}\u{1f}{ttl:?}", t.to_ascii_uppercase()))
        .collect();
    rows.sort_unstable();
    serde_json::json!({ "records": rows })
}

/// The file's side of a kind: its entries by key, and what decides whether it defines a name.
struct Side<'a> {
    kind: &'static str,
    cfg: &'a Config,
    /// Whether the merge onto this side lets a stored row replace or hide its entries.
    inherited: bool,
    /// The comparable value of each entry by key (`None`: it exists and has no comparable shape: a
    /// `[[route]]` is not a forwarded domain).
    map: HashMap<String, Option<Value>>,
    /// Whether the side holds upstreams or groups the node generates from forwarded domains.
    generated: bool,
}

impl<'a> Side<'a> {
    fn new(kind: &'static str, cfg: &'a Config, inherited: bool) -> Self {
        let mut generated = false;
        let named = |items: Vec<(String, Value)>| -> HashMap<String, Option<Value>> {
            items.into_iter().map(|(n, v)| (n, Some(v))).collect()
        };
        let map = match kind {
            "client" => named(
                cfg.client
                    .iter()
                    .map(|c| (c.name.to_string(), val(c)))
                    .collect(),
            ),
            "record" => {
                type Rec<'a> = (&'a str, &'a str, Option<u32>);
                let mut by: HashMap<String, Vec<Rec<'_>>> = HashMap::new();
                for r in &cfg.record {
                    by.entry(r.name.to_ascii_lowercase()).or_default().push((
                        r.rtype.as_str(),
                        r.value.as_str(),
                        r.ttl,
                    ));
                }
                by.into_iter()
                    .map(|(n, v)| (n, Some(records_value(v.into_iter()))))
                    .collect()
            }
            "forward" => cfg
                .route
                .iter()
                .filter(|r| r.match_group.is_empty() && r.match_qtype.is_empty())
                .flat_map(|r| r.match_suffix.iter())
                .map(|s| (s.to_ascii_lowercase(), None))
                .collect(),
            "rule" => named(
                cfg.rule
                    .iter()
                    .map(|r| (norm("rule", r.id.as_str(), inherited), val(r)))
                    .collect(),
            ),
            "upstream" => {
                generated = cfg
                    .upstream
                    .iter()
                    .any(|u| u.name.as_str().starts_with("forward:"));
                named(items(&cfg.upstream, |n| !n.starts_with("forward:")))
            }
            "upstream_group" => {
                generated = cfg
                    .upstream_group
                    .iter()
                    .any(|u| u.name.as_str().starts_with("forward:"));
                named(items(&cfg.upstream_group, |n| !n.starts_with("forward:")))
            }
            "list" => named(items(&cfg.list, |_| true)),
            "group" => named(items(&cfg.group, |_| true)),
            "schedule" => named(items(&cfg.schedule, |_| true)),
            "service" => named(items(&cfg.service, |_| true)),
            "anomaly_mute" => named(items(&cfg.anomaly_mute, |_| true)),
            "alert_destination" => named(items(&cfg.alerts.destination, |_| true)),
            "telemetry_sink" => named(items(&cfg.telemetry.sink, |_| true)),
            "alert_rule" => named(items(&cfg.alerts.rule, |_| true)),
            "router" => named(items(&cfg.router, |_| true)),
            "zone" => named(items(&cfg.zone, |_| true)),
            "kubernetes_map" => named(
                cfg.kubernetes
                    .map
                    .iter()
                    .map(|r| (r.key(), val(r)))
                    .collect(),
            ),
            _ => HashMap::new(),
        };
        Self {
            kind,
            cfg,
            inherited,
            map,
            generated,
        }
    }

    /// Whether this side defines `name`, by the key the merge uses for the kind.
    fn has(&self, name: &str) -> bool {
        match self.kind {
            "client" => self.cfg.client.iter().any(|c| c.name.as_str() == name),
            "record" => managed::record_in(self.cfg, name),
            "rule" => managed::rule_in(self.cfg, name, self.inherited),
            "forward" => managed::route_takes(self.cfg, name),
            _ => self.map.contains_key(name),
        }
    }

    /// Whether the merge skips a stored row of this name because this side wins over it (a stored
    /// marker included: it is inert too).
    fn shadows(&self, name: &str) -> bool {
        match self.kind {
            "client" | "record" | "rule" => !self.inherited && self.has(name),
            "forward" if self.inherited => managed::has_non_plain_route(self.cfg, name),
            "forward" => managed::route_takes(self.cfg, name),
            _ => false,
        }
    }

    /// The comparable value of the entry `name`, if this side has one.
    fn value(&self, name: &str) -> Option<&Value> {
        self.map
            .get(&norm(self.kind, name, self.inherited))
            .and_then(Option::as_ref)
    }

    /// Whether a name that this side does not define by the merge's key differs from one it defines
    /// only by letter case (a device or a quick rule: exact keys, validated without regard to case).
    fn case_only(&self, name: &str) -> bool {
        match self.kind {
            "client" => self
                .cfg
                .client
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(name)),
            "rule" => self
                .cfg
                .rule
                .iter()
                .any(|r| r.id.eq_ignore_ascii_case(name)),
            _ => false,
        }
    }
}

/// A list of named entries as (name, value), for the names `keep` says.
fn items<T: Named + Serialize>(list: &[T], keep: impl Fn(&str) -> bool) -> Vec<(String, Value)> {
    list.iter()
        .filter(|t| keep(t.name()))
        .map(|t| (t.name().to_owned(), val(t)))
        .collect()
}

/// `v` as it is compared: what the reader would not be shown is gone, and so is what the API never
/// stores or the files fill in.
fn prepare(kind: &str, v: &mut Value, admin: bool) {
    if let Some(o) = v.as_object_mut() {
        match kind {
            // The API never stores a zone's `file`: it would always differ.
            "zone" => {
                o.remove("file");
            }
            // Filled in by the API, as the export leaves them out.
            "rule" => {
                o.remove("created_by");
                o.remove("created");
            }
            _ => {}
        }
    }
    // A router's sign-in name and key files, and a zone's `file`, are paths and names of this host:
    // they are not compared for anyone, an administrator included (the reader's mask for a caller
    // below administrator hides exactly these).
    redact_definition(kind, v, admin && !matches!(kind, "router" | "zone"));
}

/// A device with no `groups` is in the group `default`, as one that names it is.
fn fold_default_group(v: &mut Value) {
    if let Some(o) = v.as_object_mut() {
        let default = serde_json::json!(["default"]);
        if o.get("groups")
            .is_none_or(|g| g.as_array().is_some_and(Vec::is_empty))
        {
            o.insert("groups".to_owned(), default);
        }
    }
}

/// A field name as it may be listed (never a value: only plain names).
fn safe_field(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The top-level fields in which `a` and `b` differ, by name, sorted.
fn differing_fields(a: &Value, b: &Value) -> Vec<String> {
    match (a.as_object(), b.as_object()) {
        (Some(x), Some(y)) => {
            let mut fields: Vec<String> = x
                .keys()
                .chain(y.keys().filter(|k| !x.contains_key(*k)))
                .filter(|k| x.get(*k) != y.get(*k))
                .map(|k| {
                    if safe_field(k) {
                        k.clone()
                    } else {
                        "(other)".to_owned()
                    }
                })
                .collect();
            fields.sort_unstable();
            fields
        }
        _ if a != b => vec!["value".to_owned()],
        _ => Vec::new(),
    }
}

/// Whether a rule's or mute's `expires` has passed, or is not a time (the export leaves both out).
fn expired(v: &Value, now: i64) -> bool {
    match v.get("expires").and_then(Value::as_str) {
        None => false,
        Some(t) => telltale_config::parse_rfc3339(t).is_none_or(|at| at <= now),
    }
}

/// The one-section kinds with a stored row.
fn present_singles(e: &Entries) -> Vec<ManagedKind> {
    let mut out = Vec::new();
    macro_rules! one {
        ($field:ident, $kind:expr) => {
            if e.$field.is_some() {
                out.push($kind);
            }
        };
    }
    one!(ratelimit, ManagedKind::RateLimit);
    one!(exclusions, ManagedKind::Exclusions);
    one!(simulate, ManagedKind::Simulate);
    one!(reverse_dns, ManagedKind::ReverseDns);
    one!(rollout, ManagedKind::Rollout);
    one!(listen_interfaces, ManagedKind::ListenInterfaces);
    one!(outbound_proxy, ManagedKind::OutboundProxy);
    one!(dnssec, ManagedKind::Dnssec);
    one!(special, ManagedKind::Special);
    one!(slo, ManagedKind::Slo);
    one!(upstream_check, ManagedKind::UpstreamCheck);
    one!(local, ManagedKind::Local);
    one!(identify, ManagedKind::Identify);
    one!(alerts_settings, ManagedKind::AlertsSettings);
    one!(access, ManagedKind::Access);
    one!(agents, ManagedKind::Agents);
    one!(updates, ManagedKind::Updates);
    one!(probe, ManagedKind::Probe);
    one!(drill, ManagedKind::Drill);
    one!(clients_settings, ManagedKind::ClientsSettings);
    one!(filter_settings, ManagedKind::FilterSettings);
    one!(kubernetes_settings, ManagedKind::KubernetesSettings);
    one!(anomaly_settings, ManagedKind::AnomalySettings);
    out
}

/// The section a one-section kind is, as a reader sees it: the same projection of the configuration
/// that `GET /api/v1/config/entries` lists (so a field kept in the files, such as a section's file
/// path, is not in it).
fn section(kind: ManagedKind, cfg: &Config) -> Value {
    crate::api_backend::singleton_section(kind, cfg)
}

/// The rows of a kind that can override the files, as values, and the row type they came from.
struct Stored {
    kind: &'static str,
    rows: Vec<(String, Ovr<Value>)>,
}

/// The stored rows of the kinds that carry a definition, as values, in the answer's order.
#[allow(clippy::too_many_lines)] // one entry per kind of stored row
fn stored_rows(e: &Entries) -> Vec<Stored> {
    // Every field of the stored rows is named, none is skipped with `..`: a new kind of stored
    // setting that is not placed below does not compile.
    let Entries {
        clients,
        records,
        forwards,
        rules,
        upstreams,
        upstream_groups,
        lists,
        groups,
        alert_destinations,
        telemetry_sinks,
        alert_rules,
        schedules,
        services,
        anomaly_mutes,
        ratelimit: _,
        exclusions: _,
        simulate: _,
        reverse_dns: _,
        rollout: _,
        kubernetes_map,
        routers,
        listen_interfaces: _,
        outbound_proxy: _,
        dnssec: _,
        special: _,
        slo: _,
        upstream_check: _,
        local: _,
        identify: _,
        alerts_settings: _,
        zones,
        access: _,
        agents: _,
        updates: _,
        probe: _,
        drill: _,
        clients_settings: _,
        filter_settings: _,
        kubernetes_settings: _,
        anomaly_settings: _,
    } = e;
    vec![
        Stored {
            kind: "client",
            rows: vals(clients),
        },
        Stored {
            kind: "record",
            rows: records
                .iter()
                .map(|(n, o)| {
                    (
                        n.clone(),
                        match o {
                            Ovr::Set(r) => Ovr::Set(records_value(
                                r.iter()
                                    .map(|x| (x.rtype.as_str(), x.value.as_str(), x.ttl)),
                            )),
                            Ovr::Hidden => Ovr::Hidden,
                        },
                    )
                })
                .collect(),
        },
        Stored {
            kind: "forward",
            rows: vals(forwards),
        },
        Stored {
            kind: "rule",
            rows: vals(rules),
        },
        Stored {
            kind: "upstream",
            rows: vals(upstreams),
        },
        Stored {
            kind: "upstream_group",
            rows: vals(upstream_groups),
        },
        Stored {
            kind: "list",
            rows: vals(lists),
        },
        Stored {
            kind: "group",
            rows: vals(groups),
        },
        Stored {
            kind: "schedule",
            rows: vals(schedules),
        },
        Stored {
            kind: "service",
            rows: vals(services),
        },
        Stored {
            kind: "anomaly_mute",
            rows: vals(anomaly_mutes),
        },
        Stored {
            kind: "alert_destination",
            rows: vals(alert_destinations),
        },
        Stored {
            kind: "telemetry_sink",
            rows: vals(telemetry_sinks),
        },
        Stored {
            kind: "alert_rule",
            rows: vals(alert_rules),
        },
        Stored {
            kind: "router",
            rows: vals(routers),
        },
        Stored {
            kind: "zone",
            rows: vals(zones),
        },
        Stored {
            kind: "kubernetes_map",
            rows: vals(kubernetes_map),
        },
    ]
}

/// What a stored row of the kinds that carry a definition is compared with.
#[allow(dead_code)] // the tests and other readers of the comparison; the backend lists every row (`build_with`)
pub(crate) fn build(i: &Input<'_>) -> Diff {
    build_with(i, MAX_ROWS)
}

/// [`build`] listing at most `max_rows` rows (the counts are complete either way). The settings
/// export of what differs (ADR-313) asks for every row: a row left out of the list would be an
/// entry left out of a file that is meant to be complete.
#[allow(clippy::too_many_lines)] // one pass over every kind of row, in the order the answer lists them
pub(crate) fn build_with(i: &Input<'_>, max_rows: usize) -> Diff {
    let stored = stored_rows(i.entries);
    let listed = |kind: &str| {
        i.kinds.contains(&kind) && (i.admin || !ADMIN_ONLY_ENTRY_KINDS.contains(&kind))
    };
    let mut out = Diff::default();
    let mut all: Vec<Row> = Vec::new();
    let mut generated = false;
    for s in stored.iter().filter(|s| listed(s.kind)) {
        let base = Side::new(s.kind, i.base, i.inherited);
        let own = i.inherited.then(|| Side::new(s.kind, i.own, i.inherited));
        generated |= base.generated;
        // The rows come by name, as the database lists them.
        for (name, row) in &s.rows {
            all.push(compare(i, s.kind, name, row, &base, own.as_ref()));
        }
        // The file's own entries that no stored row names (a count, not a difference).
        let named: HashSet<String> = s
            .rows
            .iter()
            .map(|(n, _)| norm(s.kind, n, i.inherited))
            .collect();
        let only = base.map.keys().filter(|k| !named.contains(*k)).count();
        if only > 0 {
            out.file_only
                .insert(s.kind.to_owned(), u32::try_from(only).unwrap_or(u32::MAX));
        }
    }
    // The one-section kinds: a stored row against the section the file gives.
    // The file's configuration with every stored section applied once; each section is read from it.
    let mut singles_listed = false;
    let mut after_cfg = i.base.clone();
    managed::apply_one_of(&mut after_cfg, i.entries);
    for mk in present_singles(i.entries) {
        let kind = kind_name(mk);
        if !listed(kind) {
            continue;
        }
        singles_listed = true;
        let before = section(mk, i.base);
        let after = section(mk, &after_cfg);
        let (mut a, mut b) = (before, after);
        redact_definition(kind, &mut a, i.admin);
        redact_definition(kind, &mut b, i.admin);
        let fields = differing_fields(&a, &b);
        all.push(Row {
            kind,
            name: "default".to_owned(),
            state: if fields.is_empty() {
                State::Same
            } else {
                State::Override
            },
            against: None,
            fields,
            expired: false,
            case_only: false,
        });
    }
    // `all` is in the order of [`KINDS`]: the kinds with a name come in the order `stored_rows` places
    // them (a test holds that to the list), then the one-section kinds in the order of
    // `present_singles`.
    for r in &all {
        *out.counts
            .entry(r.kind.to_owned())
            .or_default()
            .entry(r.state.name().to_owned())
            .or_default() += 1;
    }
    // Differences first when the list is cut, then the equal rows; the order of kinds is kept.
    if all.len() > max_rows {
        out.truncated = true;
        let mut keep = vec![false; all.len()];
        let mut room = max_rows;
        for equal in [false, true] {
            for (n, r) in all.iter().enumerate() {
                if room > 0
                    && (r.state == State::Same) == equal
                    && let Some(k) = keep.get_mut(n)
                {
                    *k = true;
                    room -= 1;
                }
            }
        }
        out.rows = all
            .into_iter()
            .zip(keep)
            .filter_map(|(r, k)| k.then_some(r))
            .collect();
    } else {
        out.rows = all;
    }
    out.not_compared = not_compared(&listed, generated, singles_listed);
    out.left_out = left_out(i, &listed);
    out.left_out.extend(undecodable(i, &stored, &listed));
    out
}

/// One stored row against the file side.
fn compare(
    i: &Input<'_>,
    kind: &'static str,
    name: &str,
    row: &Ovr<Value>,
    base: &Side<'_>,
    own: Option<&Side<'_>>,
) -> Row {
    let defined = base.has(name);
    let against = own
        .filter(|_| defined)
        .map(|o| if o.has(name) { "file" } else { "inherited" });
    let mut r = Row {
        kind,
        name: name.to_owned(),
        state: State::Added,
        against,
        fields: Vec::new(),
        expired: false,
        case_only: false,
    };
    let in_row = match row {
        Ovr::Set(v) => Some(v),
        Ovr::Hidden => None,
    };
    r.expired =
        matches!(kind, "rule" | "anomaly_mute") && in_row.is_some_and(|v| expired(v, i.now));
    r.state = if base.shadows(name) {
        State::Shadowed
    } else {
        match (in_row, defined) {
            (None, true) => State::Hidden,
            (None, false) => State::StaleHidden,
            (Some(_), false) => {
                r.case_only = base.case_only(name);
                State::Added
            }
            (Some(stored), true) => {
                // A forwarded domain has no comparable shape in a `[[route]]`: an override, no fields.
                match base.value(name) {
                    Some(file) => {
                        let (mut a, mut b) = (file.clone(), stored.clone());
                        prepare(kind, &mut a, i.admin);
                        prepare(kind, &mut b, i.admin);
                        if kind == "client" && !i.base.group.iter().any(|g| !g.networks.is_empty())
                        {
                            // A stored device can name `default` (releases up to 0.14.0 wrote it for
                            // a device saved with no group, ADR-329); an empty field also means
                            // `default` while no group places a device by its network (ADR-050):
                            // the same device.
                            fold_default_group(&mut a);
                            fold_default_group(&mut b);
                        }
                        r.fields = differing_fields(&a, &b);
                        if r.fields.is_empty() {
                            State::Same
                        } else {
                            State::Override
                        }
                    }
                    None => State::Override,
                }
            }
        }
    };
    // What a stored row that is not in effect changed in the file is nothing: no fields, no `against`.
    if matches!(r.state, State::Added | State::StaleHidden) {
        r.against = None;
    }
    r
}

/// What was not compared, for the kinds asked about.
fn not_compared(
    listed: &impl Fn(&str) -> bool,
    generated: bool,
    singles_listed: bool,
) -> Vec<NotCompared> {
    let mut v = vec![NotCompared {
        kind: "credentials",
        reason: "credentials are not compared: both sides are masked first, as the entries list masks them, so a changed password or key reads the same",
    }];
    if listed("forward") {
        v.push(NotCompared {
            kind: "route",
            reason: "[[route]] has no name to compare by: a plain suffix route is matched with a stored forwarded domain (no field diff), any other route is not compared",
        });
    }
    if generated {
        v.push(NotCompared {
            kind: "forward_upstreams",
            reason: "the upstreams and upstream groups named forward:* are generated from forwarded domains: they are not rows and are not counted as the file's own",
        });
    }
    if listed("zone") || listed("router") {
        v.push(NotCompared {
            kind: "paths",
            reason: "host paths and names are not compared, for anyone: a zone's file, a router's key files and its sign-in name",
        });
    }
    if singles_listed {
        v.push(NotCompared {
            kind: "sections",
            reason: "a one-section kind cannot tell the file's defaults from no section: a stored section equal to them reads same",
        });
    }
    v
}

/// The rows the merge leaves out or changes (plugin entries, a router key the files don't vouch
/// for), found by merging the stored rows onto the file and comparing what went in with what the
/// merge worked from. Reads the unvalidated merge: the validation is not needed to know.
fn left_out(i: &Input<'_>, listed: &impl Fn(&str) -> bool) -> Vec<LeftOutRow> {
    let merged = managed::merge_unvalidated(i.base, i.entries, i.inherited);
    let Some(used) = &merged.used else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut check = |kind: &'static str,
                     before: Vec<(String, Ovr<Value>)>,
                     after: Vec<(String, Ovr<Value>)>,
                     gone: &'static str,
                     changed: &'static str| {
        if !listed(kind) {
            return;
        }
        for (name, o) in before {
            match after.iter().find(|(n, _)| *n == name) {
                None => out.push(LeftOutRow {
                    kind,
                    name,
                    reason: gone,
                }),
                Some((_, now)) if *now != o => out.push(LeftOutRow {
                    kind,
                    name,
                    reason: changed,
                }),
                Some(_) => {}
            }
        }
    };
    let e = i.entries;
    check(
        "upstream",
        vals(&e.upstreams),
        vals(&used.upstreams),
        "plugin",
        "changed",
    );
    check(
        "upstream_group",
        vals(&e.upstream_groups),
        vals(&used.upstream_groups),
        "plugin",
        "changed",
    );
    check(
        "group",
        vals(&e.groups),
        vals(&used.groups),
        "plugin",
        "changed",
    );
    check(
        "forward",
        vals(&e.forwards),
        vals(&used.forwards),
        "plugin",
        "plugin_servers",
    );
    check(
        "router",
        vals(&e.routers),
        vals(&used.routers),
        "router_key",
        "changed",
    );
    out
}

/// The stored rows the database holds and the node could not decode (it skips them with a log line
/// when it merges): said, so a row that is not compared is not read as "no difference".
fn undecodable(
    i: &Input<'_>,
    stored: &[Stored],
    listed: &impl Fn(&str) -> bool,
) -> Vec<LeftOutRow> {
    let singles: Vec<&'static str> = present_singles(i.entries)
        .into_iter()
        .map(kind_name)
        .collect();
    let mut out = Vec::new();
    for (kind, names) in i.raw {
        if !listed(kind) {
            continue;
        }
        let decoded: Option<HashSet<&str>> = stored
            .iter()
            .find(|s| s.kind == *kind)
            .map(|s| s.rows.iter().map(|(n, _)| n.as_str()).collect());
        for name in names {
            let known = match &decoded {
                Some(set) => set.contains(name.as_str()),
                // A one-section kind keeps the first of its rows: any one decoded is enough.
                None => singles.contains(kind),
            };
            if !known {
                out.push(LeftOutRow {
                    kind,
                    name: name.clone(),
                    reason: "undecodable",
                });
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "settings_diff_tests.rs"]
mod tests;
