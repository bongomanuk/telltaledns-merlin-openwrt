//! Whether a stored entry says what the followed version says (REQ: CLU-005, CLU-003; ADR-338).
//! One that does is kept: merged over that version it changes nothing, and it stays editable on a
//! node that takes over. Every doubt (an entry that doesn't decode, a comparison that isn't sure)
//! answers no, and the entry is set aside, where it can still be read.
//!
//! The comparison is with the **version's shared configuration alone**, not with that merged over
//! this node's files: what the files add (an event sink of their own, their anomaly keys) is
//! exactly what a stored entry may be holding back.

use std::collections::HashMap;

use serde::de::DeserializeOwned;
use telltale_cluster::sync::{BlobStore, ClusterManifest};
use telltale_config::{ClientConfig, Config, LocalRecord, RuleConfig};
use telltale_store::state::Managed;

use crate::managed::{self, Entries, Named, Ovr, RecordValue};

/// A local name's records as `(type, value, ttl)`, sorted.
type Records = Vec<(String, String, Option<u32>)>;

/// The followed version, ready to be asked about one stored entry at a time.
pub(super) struct Followed<'m> {
    /// The version's shared sections; every section it doesn't send is at its default.
    shared: &'m Config,
    /// `shared` with the stored one-of sections applied.
    applied: Config,
    /// The stored one-of sections, decoded.
    stored: Entries,
    devices: HashMap<&'m str, &'m ClientConfig>,
    records: HashMap<String, Records>,
    rules: HashMap<String, &'m RuleConfig>,
}

/// The shared sections of `m` on their own, over the defaults.
pub(super) fn shared_of(file: &Config, m: &ClusterManifest) -> Result<Config, String> {
    let store = BlobStore::open(std::path::Path::new(file.node.data_dir.as_str()))
        .map_err(|e| e.to_string())?;
    let mut shared: serde_json::Value = serde_json::from_slice(&store.read(&m.config)?)
        .map_err(|e| format!("shared configuration: {e}"))?;
    // Of `[telemetry.anomaly]` only these two are shared (ADR-305); a newer primary's other keys
    // are ignored, as when the version is applied.
    if let Some(anomaly) = shared
        .pointer_mut("/telemetry/anomaly")
        .and_then(serde_json::Value::as_object_mut)
    {
        anomaly.retain(|k, _| k == "disabled_kinds" || k == "volume_floor");
    }
    telltale_config::shared::alone(shared).map_err(|e| format!("shared configuration: {e}"))
}

fn records_of<'a>(records: impl Iterator<Item = (&'a str, &'a str, Option<u32>)>) -> Records {
    let mut out: Records = records
        .map(|(t, v, ttl)| (t.to_ascii_uppercase(), v.to_owned(), ttl))
        .collect();
    out.sort();
    out
}

/// For a kind the stored entry replaces or hides by name (ADR-069): `Set` agrees when the version
/// has an equal entry, `Hidden` when it has none of that name.
fn named<T: Named + PartialEq + DeserializeOwned>(list: &[T], row: &Managed) -> bool {
    let has = |name: &str| list.iter().any(|x| x.name() == name);
    match managed::decode_row::<T>(&row.body) {
        Ok(Ovr::Hidden) => !has(&row.name),
        Ok(Ovr::Set(t)) => {
            list.iter().find(|x| x.name() == t.name()) == Some(&t)
                && (t.name() == row.name || !has(&row.name))
        }
        Err(_) => false,
    }
}

impl<'m> Followed<'m> {
    /// `one_of`: the stored one-of entries, decoded.
    pub(super) fn new(shared: &'m Config, stored: Entries) -> Self {
        let mut applied = shared.clone();
        managed::apply_one_of(&mut applied, &stored);
        let mut by_name: HashMap<String, Vec<&LocalRecord>> = HashMap::new();
        for r in &shared.record {
            by_name
                .entry(r.name.to_ascii_lowercase())
                .or_default()
                .push(r);
        }
        let records = by_name
            .into_iter()
            .map(|(name, rs)| {
                let rs = records_of(
                    rs.iter()
                        .map(|r| (r.rtype.as_str(), r.value.as_str(), r.ttl)),
                );
                (name, rs)
            })
            .collect();
        Self {
            shared,
            applied,
            stored,
            devices: shared.client.iter().map(|c| (c.name.as_str(), c)).collect(),
            records,
            rules: shared
                .rule
                .iter()
                .map(|r| (r.id.to_ascii_lowercase(), r))
                .collect(),
        }
    }

    /// Whether `row`, of a kind [`super::shared_kind`] knows, says what the version says.
    pub(super) fn agrees(&self, row: &Managed) -> bool {
        let s = self.shared;
        match row.kind.as_str() {
            managed::CLIENT => self.device(row),
            managed::RECORD => self.record(row),
            managed::FORWARD => self.forward(row),
            managed::RULE => self.rule(row),
            managed::UPSTREAM => named(&s.upstream, row),
            managed::UPSTREAM_GROUP => named(&s.upstream_group, row),
            managed::LIST => named(&s.list, row),
            managed::GROUP => named(&s.group, row),
            managed::ALERT_DESTINATION => named(&s.alerts.destination, row),
            managed::ALERT_RULE => named(&s.alerts.rule, row),
            managed::TELEMETRY_SINK => named(&s.telemetry.sink, row),
            managed::SCHEDULE => named(&s.schedule, row),
            managed::SERVICE => named(&s.service, row),
            managed::ANOMALY_MUTE => named(&s.anomaly_mute, row),
            managed::ROUTER => named(&s.router, row),
            managed::ZONE => named(&s.zone, row),
            managed::KUBERNETES_MAP => self.kubernetes_rule(row),
            _ => row.name == "default" && self.one_of(&row.kind),
        }
    }

    fn device(&self, row: &Managed) -> bool {
        match managed::decode_row::<ClientConfig>(&row.body) {
            Ok(Ovr::Hidden) => !self.devices.contains_key(row.name.as_str()),
            Ok(Ovr::Set(c)) => {
                self.devices.get(c.name.as_str()) == Some(&&c)
                    && (c.name.as_str() == row.name
                        || !self.devices.contains_key(row.name.as_str()))
            }
            Err(_) => false,
        }
    }

    fn rule(&self, row: &Managed) -> bool {
        let id = row.name.to_ascii_lowercase();
        match managed::decode_row::<RuleConfig>(&row.body) {
            Ok(Ovr::Hidden) => !self.rules.contains_key(&id),
            Ok(Ovr::Set(r)) => {
                let own = r.id.to_ascii_lowercase();
                self.rules.get(&own) == Some(&&r) && (own == id || !self.rules.contains_key(&id))
            }
            Err(_) => false,
        }
    }

    fn record(&self, row: &Managed) -> bool {
        let theirs = self.records.get(&row.name.to_ascii_lowercase());
        match managed::decode_row::<Vec<RecordValue>>(&row.body) {
            Ok(Ovr::Set(mine)) if !mine.is_empty() => {
                let mine = records_of(
                    mine.iter()
                        .map(|r| (r.rtype.as_str(), r.value.as_str(), r.ttl)),
                );
                theirs == Some(&mine)
            }
            Ok(_) => theirs.is_none(),
            Err(_) => false,
        }
    }

    /// A forwarded domain agrees when the version holds exactly what the merge would make of it:
    /// its upstreams, its group and its route.
    fn forward(&self, row: &Managed) -> bool {
        let s = self.shared;
        let domain = row.name.as_str();
        let group = managed::forward_group(domain);
        let plain_routes = s.route.iter().filter(|r| {
            r.match_group.is_empty()
                && r.match_qtype.is_empty()
                && r.match_suffix
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(domain))
        });
        match managed::decode_row::<managed::Forward>(&row.body) {
            Ok(Ovr::Hidden) => {
                plain_routes.count() == 0
                    && !s
                        .upstream_group
                        .iter()
                        .any(|g| g.name.eq_ignore_ascii_case(&group))
            }
            Ok(Ovr::Set(f)) => {
                let Some(made) = managed::forward_parts(domain, &f) else {
                    return false;
                };
                let mut routes = plain_routes;
                routes.next() == Some(&made.route)
                    && routes.next().is_none()
                    && s.upstream_group.contains(&made.group)
                    && made.upstreams.iter().all(|u| s.upstream.contains(u))
            }
            Err(_) => false,
        }
    }

    fn kubernetes_rule(&self, row: &Managed) -> bool {
        let theirs = self
            .shared
            .kubernetes
            .map
            .iter()
            .find(|r| r.key() == row.name);
        match managed::decode_row::<telltale_config::KubernetesMapRule>(&row.body) {
            Ok(Ovr::Hidden) => theirs.is_none(),
            Ok(Ovr::Set(r)) => theirs == Some(&r),
            Err(_) => false,
        }
    }

    /// A one-of section agrees when it decoded and applying it to the version changes nothing
    /// (a section the version doesn't send is at its default).
    fn one_of(&self, kind: &str) -> bool {
        let (a, b, e) = (&self.applied, self.shared, &self.stored);
        match kind {
            managed::RATELIMIT => e.ratelimit.is_some() && a.ratelimit == b.ratelimit,
            managed::EXCLUSIONS => e.exclusions.is_some() && a.exclusions == b.exclusions,
            managed::SIMULATE => e.simulate.is_some() && a.simulate == b.simulate,
            managed::REVERSE_DNS => e.reverse_dns.is_some() && a.reverse_dns == b.reverse_dns,
            managed::ROLLOUT => e.rollout.is_some() && a.cluster.rollout == b.cluster.rollout,
            managed::OUTBOUND_PROXY => {
                e.outbound_proxy.is_some() && a.outbound.proxy == b.outbound.proxy
            }
            managed::DNSSEC => e.dnssec.is_some() && a.dnssec == b.dnssec,
            managed::SPECIAL => e.special.is_some() && a.special == b.special,
            managed::SLO => e.slo.is_some() && a.slo == b.slo,
            managed::UPSTREAM_CHECK => {
                e.upstream_check.is_some() && a.upstream_check == b.upstream_check
            }
            managed::LOCAL => e.local.is_some() && a.local == b.local,
            managed::IDENTIFY => e.identify.is_some() && a.identify == b.identify,
            managed::ALERTS_SETTINGS => {
                e.alerts_settings.is_some() && a.alerts.interval_secs == b.alerts.interval_secs
            }
            managed::ACCESS => e.access.is_some() && a.access == b.access,
            managed::AGENTS => e.agents.is_some() && a.agents == b.agents,
            managed::UPDATES => e.updates.is_some() && a.updates == b.updates,
            managed::PROBE => e.probe.is_some() && a.probe == b.probe,
            managed::DRILL => e.drill.is_some() && a.drill == b.drill,
            managed::CLIENTS_SETTINGS => e.clients_settings.is_some() && a.clients == b.clients,
            managed::FILTER_SETTINGS => e.filter_settings.is_some() && a.filter == b.filter,
            managed::KUBERNETES_SETTINGS => {
                e.kubernetes_settings.is_some() && a.kubernetes == b.kubernetes
            }
            managed::ANOMALY_SETTINGS => {
                e.anomaly_settings.is_some() && a.telemetry.anomaly == b.telemetry.anomaly
            }
            _ => false,
        }
    }
}
