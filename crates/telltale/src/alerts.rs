//! Alerts (REQ: OBS-010, `spec/06` §8; T7.12): rules over the node's own read model (the same
//! data the API serves, federated in a cluster), checked every `[alerts] interval_secs` on the
//! primary (or a standalone node), sent to webhooks, ntfy, Gotify, Telegram, or Slack-compatible
//! hooks when a condition has held for the rule's `for_secs`, and again when it clears.
//!
//! Nothing here is on the DNS path: the task reads the API backend on a blocking thread and
//! sends from its own task, with a timeout per delivery. A failing destination is logged and
//! retried at the next change, never queued without bound.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use telltale_api::Backend;
use telltale_api::model::Step;
use telltale_config::{AlertDestination, AlertKind, AlertRule, AlertWhen, Config};
use tracing::{info, warn};

/// What a rule sees right now: `(subject, summary)` pairs (one per upstream, node, list, ...).
pub(crate) type Observed = Vec<(String, String)>;

/// REQ: OPS-010 (ADR-118) — the nodes in maintenance at this evaluation: their conditions are
/// left out, and an alert about one that was firing resolves with "(maintenance)".
#[derive(Default)]
pub(crate) struct Paused {
    /// Node IDs.
    ids: HashSet<String>,
    /// How conditions name them: pod, site, or ID.
    labels: HashSet<String>,
    /// This node (standalone or the evaluating cluster node) is in maintenance.
    me: bool,
    /// The windows, labelled (the `maintenance` rule and the Alerts page).
    pub(crate) windows: Vec<telltale_api::model::NodeMaintenance>,
    /// The same reads without the nodes in maintenance (cluster-wide shares such as
    /// SERVFAIL), when there are any and this is a cluster.
    without: Option<telltale_api::Shared>,
}

impl std::fmt::Debug for Paused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paused")
            .field("ids", &self.ids)
            .field("me", &self.me)
            .finish_non_exhaustive()
    }
}

impl Paused {
    /// From the cluster view (or, standalone, this node's own window).
    pub(crate) fn new(
        view: &telltale_api::model::ClusterView,
        local: Option<telltale_api::model::NodeMaintenance>,
        standalone_label: &str,
    ) -> Self {
        let mut p = Self::default();
        if view.enabled {
            for n in &view.nodes {
                let Some(m) = &n.maintenance else { continue };
                let label = n.pod.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| {
                    if n.site.is_empty() {
                        n.node_id.clone()
                    } else {
                        n.site.clone()
                    }
                });
                p.ids.insert(n.node_id.clone());
                p.labels.insert(label.clone());
                p.labels.insert(n.node_id.clone());
                if !n.site.is_empty() {
                    p.labels.insert(n.site.clone());
                }
                p.me |= n.this_node;
                let mut m = m.clone();
                m.node = Some(label);
                p.windows.push(m);
            }
        } else if let Some(mut m) = local {
            p.me = true;
            p.labels.insert("this node".to_owned());
            m.node = Some(standalone_label.to_owned());
            p.windows.push(m);
        }
        p
    }

    fn node(n: &telltale_api::model::ClusterNode) -> bool {
        n.maintenance.is_some()
    }

    /// Whether `label` (a probe's or reason's node) is in maintenance.
    fn label(&self, label: &str) -> bool {
        self.labels.contains(label)
    }

    /// Whether an alert subject is about a node in maintenance: the node itself, or
    /// `<node>|<target>`.
    fn covers(&self, subject: &str) -> bool {
        self.label(subject)
            || subject
                .split_once('|')
                .is_some_and(|(node, _)| self.label(node))
    }
}

/// One alert to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) rule: usize,
    pub(crate) subject: String,
    pub(crate) summary: String,
    /// `true` when it starts, `false` when it clears.
    pub(crate) firing: bool,
}

/// Which conditions hold since when, which alerts are out, and which one-off subjects (a
/// finding, a version) were already sent.
#[derive(Debug, Default)]
pub(crate) struct Engine {
    since: HashMap<(usize, String), u64>,
    firing: HashMap<(usize, String), String>,
    sent_once: HashSet<(usize, String)>,
    /// `sent_once` in the order sent, so the oldest go first past [`SENT_ONCE_CAP`].
    sent_order: std::collections::VecDeque<(usize, String)>,
}

/// One-off subjects remembered (REQ: OBS-010, review 04-10).
const SENT_ONCE_CAP: usize = 5000;

/// Conditions that go out once per subject and never "clear".
fn one_off(w: AlertWhen) -> bool {
    matches!(
        w,
        AlertWhen::Anomaly
            | AlertWhen::ChattyLoop
            | AlertWhen::UpdateAvailable
            | AlertWhen::NewDevice
            | AlertWhen::PlanPending
            | AlertWhen::RolloutFailed
            | AlertWhen::DrillReport
    )
}

impl Engine {
    /// One evaluation at `now` (Unix seconds): `observed[i]` is what rule `i` sees. Returns
    /// the alerts that start and clear. Pure, so it's tested without timers or HTTP.
    #[cfg(test)]
    pub(crate) fn step(
        &mut self,
        now: u64,
        rules: &[AlertRule],
        observed: &[Observed],
    ) -> Vec<Notice> {
        self.step_with(now, rules, observed, &Paused::default())
    }

    /// [`Engine::step`], with `paused` naming the nodes in maintenance: an alert about one of
    /// them that stops being seen resolves with "(maintenance)" (OPS-010).
    pub(crate) fn step_with(
        &mut self,
        now: u64,
        rules: &[AlertRule],
        observed: &[Observed],
        paused: &Paused,
    ) -> Vec<Notice> {
        let mut out = Vec::new();
        for (i, (rule, seen)) in rules.iter().zip(observed).enumerate() {
            if one_off(rule.when) {
                for (subject, summary) in seen {
                    if self.sent_once.insert((i, subject.clone())) {
                        self.sent_order.push_back((i, subject.clone()));
                        out.push(Notice {
                            rule: i,
                            subject: subject.clone(),
                            summary: summary.clone(),
                            firing: true,
                        });
                    }
                }
                // Bounded: keep the most recent few thousand. Forgetting only the oldest means
                // subjects still being observed (the last hour's) aren't sent again
                // (review 04-10: clearing the whole set re-sent all of them at once).
                while self.sent_order.len() > SENT_ONCE_CAP {
                    if let Some(old) = self.sent_order.pop_front() {
                        self.sent_once.remove(&old);
                    }
                }
                continue;
            }
            let now_subjects: HashSet<&str> = seen.iter().map(|(s, _)| s.as_str()).collect();
            for (subject, summary) in seen {
                let key = (i, subject.clone());
                let since = *self.since.entry(key.clone()).or_insert(now);
                if now.saturating_sub(since) >= u64::from(rule.for_secs)
                    && !self.firing.contains_key(&key)
                {
                    self.firing.insert(key, summary.clone());
                    out.push(Notice {
                        rule: i,
                        subject: subject.clone(),
                        summary: summary.clone(),
                        firing: true,
                    });
                }
            }
            // Cleared: not seen any more.
            self.since
                .retain(|(r, s), _| *r != i || now_subjects.contains(s.as_str()));
            let cleared: Vec<(usize, String)> = self
                .firing
                .keys()
                .filter(|(r, s)| *r == i && !now_subjects.contains(s.as_str()))
                .cloned()
                .collect();
            for key in cleared {
                if let Some(summary) = self.firing.remove(&key) {
                    // REQ: OPS-010 — not fixed: its node went into maintenance.
                    let summary = if rule.when != AlertWhen::Maintenance && paused.covers(&key.1) {
                        format!("{summary} (maintenance)")
                    } else {
                        summary
                    };
                    out.push(Notice {
                        rule: i,
                        subject: key.1,
                        summary,
                        firing: false,
                    });
                }
            }
        }
        out
    }
}

impl Engine {
    /// REQ: OBS-010 (T9.6) — the alerts firing now, for the status API.
    pub(crate) fn firing_now(&self, rules: &[AlertRule]) -> Vec<telltale_api::model::FiringAlert> {
        let mut v: Vec<telltale_api::model::FiringAlert> = self
            .firing
            .iter()
            .filter_map(|((r, subject), summary)| {
                Some(telltale_api::model::FiringAlert {
                    rule: rules.get(*r)?.name.to_string(),
                    subject: subject.clone(),
                    summary: summary.clone(),
                })
            })
            .collect();
        v.sort_by(|a, b| (&a.rule, &a.subject).cmp(&(&b.rule, &b.subject)));
        v
    }
}

/// REQ: OBS-010 (T9.6) — a test message to `d`, from `node`.
pub(crate) async fn send_test(d: &AlertDestination, node: &str) -> Result<(), String> {
    let n = Notice {
        rule: 0,
        subject: "test".to_owned(),
        summary: format!(
            "This is a test alert from TelltaleDNS on {node}. If you can read it, the destination `{}` works.",
            d.name.as_str()
        ),
        firing: true,
    };
    let client =
        telltale_filter::fetch::Client::new(Arc::new(telltale_filter::fetch::SystemResolver), &[])?;
    deliver(&client, d, "Test", &n, node).await
}

/// REQ: OBS-010 (ADR-179) — why this node doesn't send to some alert destinations, by name: a
/// credential file that isn't in a folder meant for secrets ([`crate::secret_path`]), on a
/// destination this node's own sources (`own`, [`own_destinations`]) don't define the same way.
/// That covers one made through the API here (stored by an older version, restored from a
/// backup), one this node took from another (a replica, a primary promoted after a failover or
/// pinned to a version), and an API override of a file's destination. Such a file isn't read.
/// Blocking (the check may look at the filesystem).
pub(crate) fn refused(cfg: &Config, own: &[AlertDestination]) -> HashMap<String, String> {
    let data_dir = cfg.node.data_dir.as_str();
    cfg.alerts
        .destination
        .iter()
        .filter(|d| !own.contains(d))
        .filter_map(|d| {
            let field = d
                .credential_files()
                .find(|(_, p)| !crate::secret_path::allowed(p.as_str(), data_dir))
                .map(|(f, _)| f)?;
            Some((
                d.name.to_string(),
                format!(
                    "not sent: `{field}` isn't in a folder meant for secrets; an administrator can save this destination again with {}",
                    crate::secret_path::places()
                ),
            ))
        })
        .collect()
}

/// REQ: OBS-010 (ADR-179) — the alert destinations this node's administrators control: its
/// config files' and, on a node that takes the cluster's configuration from Git, the commit in
/// use (`<data_dir>/cluster/git-shared.toml`). None while the files couldn't be read at start-up
/// (`file_config` then holds the running configuration, API entries and all): every destination
/// with a credential file is checked. Blocking (the commit is read from disk).
pub(crate) fn own_destinations(src: &crate::http::Sources) -> Vec<AlertDestination> {
    if src.files_unread.load(std::sync::atomic::Ordering::Acquire) {
        return Vec::new();
    }
    let file = src.file_config.load_full();
    let mut own = file.alerts.destination.clone();
    if file.cluster.git.is_some()
        && let Some(list) = crate::gitsource::shared(&file)
            .as_ref()
            .and_then(|s| s.get("alerts"))
            .and_then(|a| a.get("destination"))
        && let Ok(git) = serde_json::from_value::<Vec<AlertDestination>>(list.clone())
    {
        own.extend(git);
    }
    own
}

/// Why a destination with a credential file isn't sent while the check can't run.
const UNCHECKED: &str = "not sent: its credential file couldn't be checked; it is checked again at the next alert check";

/// REQ: OBS-010 (ADR-179) — the destinations [`refused`] for the configuration in effect, worked
/// out again only when it changes, so each refusal is logged once per change rather than at
/// every check.
#[derive(Debug, Default)]
struct Refusals {
    for_config: Option<Arc<Config>>,
    by_name: HashMap<String, String>,
    /// The last check couldn't run (logged once, until one runs again).
    failing: bool,
}

impl Refusals {
    fn stale(&self, cfg: &Arc<Config>) -> bool {
        self.for_config
            .as_ref()
            .is_none_or(|c| !Arc::ptr_eq(c, cfg))
    }

    /// Takes what the check for `cfg` found (`None`: it couldn't run). Returns the refusals that
    /// are new or say something new. Fails closed: without an answer, no destination with a
    /// credential file is sent, and `cfg` is checked again next time.
    fn take(
        &mut self,
        cfg: &Arc<Config>,
        checked: Option<HashMap<String, String>>,
    ) -> Vec<(String, String)> {
        let Some(now) = checked else {
            self.failing = true;
            self.for_config = None;
            self.by_name = cfg
                .alerts
                .destination
                .iter()
                .filter(|d| d.credential_files().next().is_some())
                .map(|d| (d.name.to_string(), UNCHECKED.to_owned()))
                .collect();
            return Vec::new();
        };
        self.failing = false;
        self.update(cfg, now)
    }

    /// Takes the refusals for `cfg`; returns the ones that are new or say something new.
    fn update(&mut self, cfg: &Arc<Config>, now: HashMap<String, String>) -> Vec<(String, String)> {
        let mut fresh: Vec<(String, String)> = now
            .iter()
            .filter(|(k, v)| self.by_name.get(*k) != Some(*v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        fresh.sort();
        self.by_name = now;
        self.for_config = Some(Arc::clone(cfg));
        fresh
    }

    fn reason(&self, name: &str) -> Option<&str> {
        self.by_name.get(name).map(String::as_str)
    }

    /// For a configuration not looked at yet: the destinations not to send to, each new one
    /// logged and shown as its last delivery on the Alerts page. Off the runtime's worker.
    async fn refresh(&mut self, sources: &Arc<crate::http::Sources>, cfg: &Arc<Config>) {
        if !self.stale(cfg) {
            return;
        }
        let (src, c) = (Arc::clone(sources), Arc::clone(cfg));
        let checked = tokio::task::spawn_blocking(move || refused(&c, &own_destinations(&src)))
            .await
            .ok();
        if checked.is_none() && !self.failing {
            warn!("{UNCHECKED} (the check's worker failed)");
        }
        for (name, why) in self.take(cfg, checked) {
            warn!(destination = %name, "{why}");
            record_delivery(sources, &name, &Err(why));
        }
    }
}

/// Records a delivery's outcome for the status API (the latest per destination).
fn record_delivery(sources: &crate::http::Sources, destination: &str, r: &Result<(), String>) {
    let mut s = sources
        .alerts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    s.deliveries.retain(|x| x.destination != destination);
    s.deliveries.push(telltale_api::model::AlertDelivery {
        destination: destination.to_owned(),
        unix_seconds: crate::pipeline::unix_now(),
        ok: r.is_ok(),
        error: r.as_ref().err().cloned(),
    });
    s.deliveries
        .sort_by(|a, b| a.destination.cmp(&b.destination));
}

/// What `rule` sees now, read from `b` (blocking: run it on a blocking thread). `pending`:
/// agents' plans waiting for approval on this node, as `(id, summary)`.
///
/// `health`: the cluster's health, read at most once per round and only for a rule that wants it
/// (REQ: OBS-010, ADR-278), so every rule of a round sees the same reasons.
#[allow(clippy::too_many_lines)] // one arm per condition
fn observe(
    b: &dyn Backend,
    rule: &AlertRule,
    now: u64,
    pending: &[(String, String)],
    m: &Paused,
    health: &std::cell::OnceCell<telltale_api::model::Health>,
) -> Observed {
    let node_label = |n: &telltale_api::model::ClusterNode| {
        if let Some(pod) = n.pod.as_ref().filter(|p| !p.is_empty()) {
            pod.clone()
        } else if n.site.is_empty() {
            n.node_id.clone()
        } else {
            n.site.clone()
        }
    };
    match rule.when {
        // REQ: OBS-010 (T9.5) — the new conditions.
        // REQ: OPS-010 — nodes in maintenance are left out of every per-node condition.
        AlertWhen::SyncLag => b
            .cluster()
            .nodes
            .into_iter()
            // REQ: CLU-008 (ADR-056) — a witness applies no configuration.
            .filter(|n| {
                !n.this_node
                    && !n.witness
                    && n.connected
                    && n.config_lag > 0
                    && !Paused::node(n)
            })
            .map(|n| {
                let s = format!(
                    "{} is {} configuration version(s) behind the primary{}",
                    node_label(&n),
                    n.config_lag,
                    n.behind_seconds
                        .map_or(String::new(), |s| format!(" (for {s} s)"))
                );
                (node_label(&n), s)
            })
            .collect(),
        AlertWhen::NewDevice => {
            // REQ: OBS-025 — say what it looks like, when that's known.
            let ids: std::collections::HashMap<String, telltale_api::model::DeviceIdentity> = b
                .identities()
                .into_iter()
                .map(|i| (i.client.clone(), i))
                .collect();
            b.new_devices(now.saturating_sub(3600))
                .into_iter()
                .map(|d| {
                    let who = d
                        .client_name
                        .clone()
                        .map_or_else(|| d.client.clone(), |n| format!("{n} ({})", d.client));
                    let like = ids
                        .get(&d.client)
                        .and_then(crate::identify::looks_like)
                        .map_or_else(String::new, |l| format!(", which {l}"));
                    (
                        d.client.clone(),
                        format!("a new device started using DNS: {who}{like}"),
                    )
                })
                .collect()
        }
        AlertWhen::DiskFull => {
            let limit = rule.threshold.unwrap_or(90.0);
            let c = b.cluster();
            let mut hosts: Vec<(String, telltale_api::model::HostReport)> = c
                .nodes
                .iter()
                .filter(|n| !Paused::node(n))
                .filter_map(|n| n.host.clone().map(|h| (node_label(n), h)))
                .collect();
            if hosts.is_empty()
                && !c.enabled
                && !m.me
                && let Some(h) = c.host.clone()
            {
                hosts.push(("this node".to_owned(), h));
            }
            hosts
                .into_iter()
                .filter_map(|(name, h)| {
                    let used = h.latest.disk_used_percent?;
                    (used > limit).then(|| {
                        let free = h
                            .latest
                            .disk_free_bytes
                            .map_or(String::new(), |f| format!(", {} MiB free", f / (1 << 20)));
                        (
                            name.clone(),
                            format!(
                                "{name}'s data disk is {used:.0}% full{free} (threshold {limit}%)"
                            ),
                        )
                    })
                })
                .collect()
        }
        AlertWhen::PlanPending => pending
            .iter()
            .map(|(id, summary)| {
                (
                    id.clone(),
                    format!("an AI agent's change waits for approval: {summary}"),
                )
            })
            .collect(),
        AlertWhen::UpstreamDown => b
            .upstreams()
            .into_iter()
            .filter(|u| u.breaker == "open")
            .map(|u| {
                let s = upstream_down_text(&u.name, &u.endpoint);
                (u.name, s)
            })
            .collect(),
        // REQ: OBS-010, UPS-013, OBS-015 (ADR-278) — the Health page's reasons of the same names,
        // for the whole cluster: one alert per node and group, read from one memoized read of the
        // cluster's health per round (a round without a rule of either kind makes none).
        AlertWhen::GroupOnBackup | AlertWhen::UpstreamGroupDown => {
            let code = if rule.when == AlertWhen::GroupOnBackup {
                "group_on_backup"
            } else {
                "upstream_group_down"
            };
            group_alerts(&health.get_or_init(|| b.health()).reasons, code, m)
        }
        AlertWhen::NodeDown => {
            let c = b.cluster();
            c.nodes
                .into_iter()
                .filter(|n| !n.this_node && !n.ephemeral && !n.connected && !Paused::node(n))
                .map(|n| {
                    let name = if n.site.is_empty() {
                        n.node_id.clone()
                    } else {
                        n.site.clone()
                    };
                    let s = format!(
                        "cluster node {name} is unreachable (last seen {} s ago)",
                        n.last_seen_seconds_ago
                    );
                    (name, s)
                })
                .collect()
        }
        AlertWhen::ListFailing => b
            .lists()
            .into_iter()
            .filter(|l| l.enabled && l.error.is_some())
            .map(|l| {
                // REQ: FLT-004 (ADR-180) — a local file's error stays on the node.
                let s = crate::health::list_failing_summary(&l);
                (l.name, s)
            })
            .collect(),
        // REQ: OBS-023 (T12.3) — downloads fine, but the content stopped changing.
        AlertWhen::ListStale => b
            .lists()
            .into_iter()
            .filter(|l| l.enabled && l.error.is_none())
            .filter_map(|l| {
                let days = l.stale_days?;
                let s = format!(
                    "list {} hasn't changed in {days} days: its source may be abandoned",
                    l.name
                );
                Some((l.name, s))
            })
            .collect(),
        // REQ: OBS-013, OBS-014 — every node's findings (federated), except ones someone
        // already acknowledged.
        // REQ: OBS-036 — informational findings only for a rule that asks for them by kind.
        AlertWhen::Anomaly | AlertWhen::ChattyLoop => b
            .anomalies(now.saturating_sub(3600))
            .into_iter()
            .filter(|f| f.acknowledged.is_none())
            // REQ: OBS-038 — a finding a mute matched never alerts.
            .filter(|f| f.muted_by.is_none())
            .filter(|f| {
                if rule.when == AlertWhen::ChattyLoop {
                    f.kind == "chatty_loop"
                } else {
                    !f.informational
                }
            })
            .map(|f| {
                let who = f.client_name.clone().unwrap_or_else(|| f.client.clone());
                let key = format!(
                    "{}|{}|{}|{}",
                    f.kind,
                    f.client,
                    f.domain.as_deref().unwrap_or(""),
                    f.window_start
                );
                (key, format!("{who}: {}", f.detail))
            })
            .collect(),
        AlertWhen::ServfailRate => {
            // REQ: OPS-010 — the share of the nodes not in maintenance (a standalone node in
            // maintenance has none).
            if m.me && m.without.is_none() {
                return Vec::new();
            }
            let b = m.without.as_deref().unwrap_or(b);
            let buckets = b.timeseries(Step::Minute, now.saturating_sub(300), now);
            let total: u64 = buckets.iter().map(|x| u64::from(x.total)).sum();
            let servfail: u64 = buckets
                .iter()
                .map(|x| u64::from(x.by_rcode.get("SERVFAIL").copied().unwrap_or(0)))
                .sum();
            let threshold = rule.threshold.unwrap_or(5.0);
            #[allow(clippy::cast_precision_loss)] // query counts
            let pct = if total > 0 {
                servfail as f64 * 100.0 / total as f64
            } else {
                0.0
            };
            if total >= 50 && pct > threshold {
                vec![(
                    "servfail".to_owned(),
                    format!(
                        "SERVFAIL for {pct:.1}% of {total} queries in the last 5 minutes (threshold {threshold}%)"
                    ),
                )]
            } else {
                Vec::new()
            }
        }
        // REQ: OBS-020 (ADR-107) — every node's probes and certificates.
        AlertWhen::ProbeFailing => b
            .probes()
            .into_iter()
            .filter(|p| {
                p.skipped.is_none() && p.consecutive_failures >= crate::probes::FAILING_AFTER
            })
            .map(|p| {
                let node = p.node.clone().unwrap_or_else(|| "this node".to_owned());
                (node, p)
            })
            .filter(|(node, _)| !m.label(node))
            .map(|(node, p)| {
                (
                    format!("{node}|{}", p.target),
                    format!(
                        "{} on {node} doesn't answer its probe ({} in a row: {})",
                        p.target,
                        p.consecutive_failures,
                        p.error.as_deref().unwrap_or("no answer")
                    ),
                )
            })
            .collect(),
        AlertWhen::CertExpiring => {
            let days = rule.threshold.unwrap_or(14.0);
            b.probes()
                .into_iter()
                .filter_map(|p| {
                    let left = p.cert_days_left?;
                    #[allow(clippy::cast_precision_loss)] // days
                    let soon = (left as f64) < days;
                    let node = p.node.clone().unwrap_or_else(|| "this node".to_owned());
                    (soon && !m.label(&node)).then(|| {
                        let when = if left < 0 {
                            format!("expired {} day(s) ago", -left)
                        } else {
                            format!("expires in {left} day(s)")
                        };
                        (
                            format!("{node}|{}", p.target),
                            format!("the certificate of {} on {node} {when}", p.target),
                        )
                    })
                })
                .collect()
        }
        // REQ: OBS-016 (ADR-105) — an objective spending its error budget fast (every node).
        AlertWhen::SloBurn => {
            let s = b.slo_settings();
            if !s.enabled {
                return Vec::new();
            }
            let minutes = b.timeseries(
                Step::Minute,
                now.saturating_sub(telltale_api::slo::MINUTE_SPAN_S),
                now + 1,
            );
            telltale_api::slo::burning(&s, now, &minutes)
                .into_iter()
                .map(|(name, _, summary)| (name, summary))
                .collect()
        }
        // REQ: CLU-013 — once per failed version; and while pinned.
        AlertWhen::RolloutFailed => b
            .cluster()
            .rollout
            .and_then(|r| r.last_failure)
            .map(|f| {
                (
                    f.version.clone(),
                    format!(
                        "a staged rollout failed: version {} ({}); the cluster is pinned to the version before it",
                        f.version, f.reason
                    ),
                )
            })
            .into_iter()
            .collect(),
        AlertWhen::ClusterPinned => b
            .cluster()
            .rollout
            .and_then(|r| r.pinned)
            .map(|p| {
                (
                    "cluster".to_owned(),
                    format!(
                        "the cluster is pinned to version {} since {} by {}: {}",
                        p.to, p.since, p.by, p.reason
                    ),
                )
            })
            .into_iter()
            .collect(),
        // REQ: OPS-010 — once when a node enters maintenance, resolved when it leaves.
        AlertWhen::Maintenance => m
            .windows
            .iter()
            .map(|w| {
                let node = w.node.clone().unwrap_or_else(|| "this node".to_owned());
                let s = format!(
                    "{node} is in maintenance until {} ({}), started by {}; it keeps answering DNS",
                    time_text(now + w.seconds_left),
                    w.reason,
                    w.by
                );
                (node, s)
            })
            .collect(),
        AlertWhen::UpdateAvailable => {
            let u = b.system_info().update;
            match (u.state.as_str(), u.latest) {
                ("available", Some(v)) => vec![(
                    v.clone(),
                    format!("TelltaleDNS {v} is available. {}", u.how),
                )],
                _ => Vec::new(),
            }
        }
        AlertWhen::DrillReport => drill_reports(b, now),
    }
}

/// REQ: CLU-004, CLU-014 (ADR-174) — how long the drill-report alert waits for the drill
/// reports; the bridge adds its 250 ms grace. The alert runs only on the primary or a standalone
/// node (`run`), where the read asks each member for 2 s at most (`drill::READ_DEADLINE`) and
/// relays nothing (`drill::via_primary` is a replica's): a second to spare. A node that stops being
/// the primary during the round relays through the new one, 2.5 s (its 2 s and a hop), which
/// still fits.
const DRILL_READ_DEADLINE: Duration = Duration::from_secs(3);

/// REQ: CLU-014 (owner 2026-10-19) — the `drill_report` alert's subjects: once per drill report,
/// from every node, for reports that ended in the last 2 hours (a restart doesn't send old ones
/// again). Blocking: run it on a blocking-pool thread, as [`observe`] is.
pub(crate) fn drill_reports(b: &dyn Backend, now: u64) -> Observed {
    let Ok(h) = tokio::runtime::Handle::try_current() else {
        return Vec::new();
    };
    // REQ: CLU-004 (ADR-174's known leftover; GitHub issue #7) — through the bridge, with a
    // deadline of the operating system's, never `Handle::block_on`: a runtime that can't run the
    // read costs this round its reports (each is sent once, so the next round sends it), never
    // this thread for as long as the runtime is stuck. The debug log says why a round had none.
    let page = crate::federated::read_within(
        &h,
        "the drill reports",
        b.drills(20, 0),
        DRILL_READ_DEADLINE,
    )
    .unwrap_or_default();
    let since = i64::try_from(now).unwrap_or(i64::MAX) - 2 * 3600;
    page.items
        .into_iter()
        .filter(|d| d.status == "complete")
        .filter(|d| {
            d.ended
                .as_deref()
                .and_then(telltale_config::parse_rfc3339)
                .is_some_and(|t| t >= since)
        })
        .map(|d| (d.id.clone(), drill_text(&d)))
        .collect()
}

/// REQ: OBS-010, UPS-013 (ADR-278) — bounds on text taken from other nodes: the reasons of one kind
/// read from one node, a node's name and a group's name (in characters), and a message (in
/// characters). A node on another build says what it says; the alert never grows with it.
const GROUP_REASONS_PER_NODE: usize = 64;
const GROUP_NAME_CHARS: usize = 100;
const GROUP_MESSAGE_CHARS: usize = 300;

/// At most `n` characters of `s`, cut on a character boundary.
fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// REQ: OBS-010, UPS-013, OPS-010, CLU-004 (ADR-278) — what a rule on `group_on_backup` or
/// `upstream_group_down` sees: the reasons of that code in the cluster's health, one alert per node
/// and group (`{node}|{group}`, `this node` outside a cluster). The text is the reason's own, with
/// the node in front in a cluster; it names groups and upstreams and never reads an upstream's
/// address. A group that is missing or isn't a text (a node on another build) is replaced by the
/// code. Nodes in maintenance are left out, as `probe_failing` leaves them out.
fn group_alerts(reasons: &[telltale_api::model::HealthReason], code: &str, m: &Paused) -> Observed {
    let mut per_node: HashMap<&str, usize> = HashMap::new();
    let mut out = Observed::new();
    for r in reasons.iter().filter(|r| r.code == code) {
        let node = r.node.as_deref().unwrap_or("this node");
        if m.label(node) {
            continue;
        }
        let taken = per_node.entry(node).or_insert(0);
        if *taken >= GROUP_REASONS_PER_NODE {
            continue;
        }
        *taken += 1;
        let group = match r.params.get("group") {
            Some(telltale_api::health_overview::CodedParam::Text(g)) => g.as_str(),
            _ => code,
        };
        let node_part = first_chars(node, GROUP_NAME_CHARS);
        let summary = if r.node.is_some() {
            format!("{node_part}: {}", r.summary)
        } else {
            r.summary.clone()
        };
        out.push((
            format!("{node_part}|{}", first_chars(group, GROUP_NAME_CHARS)),
            first_chars(&summary, GROUP_MESSAGE_CHARS),
        ));
    }
    out
}

/// REQ: API-002, FLT-004 (ADR-261) — the `upstream_down` alert's sentence. It goes to a webhook, a
/// chat or a topic, so the address is named without the credentials in it (a DoH token in the
/// query, a login in the user part).
fn upstream_down_text(name: &str, endpoint: &str) -> String {
    format!(
        "upstream {name} ({}) isn't answering: its circuit breaker is open",
        telltale_api::secret_fields::hide_url_credentials(endpoint)
    )
}

/// REQ: CLU-014 — a drill report in one sentence (the `drill_report` alert).
fn drill_text(d: &telltale_api::model::DrillSummary) -> String {
    let how = if d.by == "schedule" {
        "scheduled failover drill"
    } else {
        "failover drill"
    };
    let coverage = d
        .coverage_percent
        .map_or_else(String::new, |c| format!("; coverage {c:.0} %"));
    let missing = if d.missing_nodes.is_empty() {
        String::new()
    } else {
        format!(" (no answer from {})", d.missing_nodes.join(", "))
    };
    format!(
        "{how} on {} ({}): {} followed, {} stuck, {} quiet{coverage}{missing}. The report: Cluster → Drills.",
        d.node, d.targets, d.followed, d.stuck, d.quiet
    )
}

/// REQ: OBS-010 — `text` as a Slack-compatible sink wants message text: `&`, `<` and `>` written
/// `&amp;`, `&lt;` and `&gt;`, as Slack's documentation asks, so a name is shown as it is written.
fn slack_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// The message for a destination: (body, content type, extra headers).
fn render(
    d: &AlertDestination,
    token: Option<&str>,
    rule: &str,
    n: &Notice,
    node: &str,
) -> (String, &'static str, Vec<(String, String)>) {
    let state = if n.firing { "firing" } else { "resolved" };
    let title = if n.firing {
        format!("{rule}: {}", n.subject)
    } else {
        format!("Resolved: {rule}: {}", n.subject)
    };
    let text = if n.firing {
        n.summary.clone()
    } else {
        format!("Cleared: {}", n.summary)
    };
    match d.kind {
        AlertKind::Webhook => (
            serde_json::json!({
                "rule": rule, "status": state, "subject": n.subject, "summary": n.summary,
                "node": node, "time": crate::pipeline::unix_now(),
            })
            .to_string(),
            "application/json",
            Vec::new(),
        ),
        AlertKind::Ntfy => {
            let mut h = vec![
                ("Title".to_owned(), title),
                (
                    "Priority".to_owned(),
                    if n.firing { "high" } else { "default" }.to_owned(),
                ),
                (
                    "Tags".to_owned(),
                    if n.firing {
                        "warning"
                    } else {
                        "white_check_mark"
                    }
                    .to_owned(),
                ),
            ];
            if let Some(t) = token {
                h.push(("Authorization".to_owned(), format!("Bearer {t}")));
            }
            (text, "text/plain", h)
        }
        AlertKind::Gotify => {
            let mut h = Vec::new();
            if let Some(t) = token {
                h.push(("X-Gotify-Key".to_owned(), t.to_owned()));
            }
            (
                serde_json::json!({ "title": title, "message": text, "priority": if n.firing { 8 } else { 4 } }).to_string(),
                "application/json",
                h,
            )
        }
        AlertKind::Telegram => (format!("{title}\n{text}"), "text/plain", Vec::new()),
        // REQ: OBS-010 — the `*` around the title are ours and stay markup; the text is escaped.
        AlertKind::Slack => (
            serde_json::json!({
                "text": format!("*{}*\n{}", slack_escape(&title), slack_escape(&text)),
            })
            .to_string(),
            "application/json",
            Vec::new(),
        ),
        // Sent by `deliver_email`, not as HTTP.
        AlertKind::Email => (text, "text/plain", Vec::new()),
    }
}

/// REQ: OBS-010 (T9.4) — an alert as an email.
async fn deliver_email(
    d: &AlertDestination,
    rule: &str,
    n: &Notice,
    node: &str,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let (host, port, security) = crate::smtp::parse_url(d.url.as_str())?;
    let login = match (&d.username, &d.password_file) {
        (Some(u), Some(f)) => {
            let pw = read_secret_file_async(f.to_string(), "password_file", deadline).await?;
            Some((u.to_string(), pw.trim().to_owned()))
        }
        _ => None,
    };
    let extra_roots = match &d.tls_ca {
        Some(f) => {
            use rustls::pki_types::pem::PemObject as _;
            rustls::pki_types::CertificateDer::pem_file_iter(f.as_str())
                .map_err(|e| format!("{}: {e}", f.as_str()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{}: {e}", f.as_str()))?
        }
        None => Vec::new(),
    };
    let subject = if n.firing {
        format!("[TelltaleDNS] {rule}: {}", n.subject)
    } else {
        format!("[TelltaleDNS] Resolved: {rule}: {}", n.subject)
    };
    let body = format!(
        "{}\n\nRule: {rule}\nStatus: {}\nSubject: {}\nNode: {node}\nTime: {}\n\n-- \nSent by TelltaleDNS alerts ([alerts] in the configuration).\n",
        if n.firing {
            n.summary.clone()
        } else {
            format!("Cleared: {}", n.summary)
        },
        if n.firing { "firing" } else { "resolved" },
        n.subject,
        crate::alerts::time_text(crate::pipeline::unix_now()),
    );
    let server = crate::smtp::Server {
        host,
        port,
        security,
        login,
        extra_roots,
    };
    let m = crate::smtp::Message {
        from: d.from.as_ref().map(ToString::to_string).unwrap_or_default(),
        to: d.to.iter().map(ToString::to_string).collect(),
        subject,
        body,
    };
    tokio::time::timeout_at(deadline, crate::smtp::send(&server, &m))
        .await
        .map_err(|_| "timed out".to_owned())?
}

/// `2026-10-06 17:05:52 UTC`.
pub(crate) fn time_text(unix: u64) -> String {
    let t = telltale_store::qlog::format_ts(unix.saturating_mul(1_000_000));
    t.get(..19)
        .map_or(t.clone(), |s| format!("{} UTC", s.replace('T', " ")))
}

/// REQ: OBS-010 — Telegram counts characters in the complete plain-text message. REQ: OBS-010
/// (ADR-209) — link previews are off, so a name in an alert (a device's, a domain a device asked
/// for) never makes Telegram fetch it.
fn telegram_payload(chat: &str, text: &str) -> Result<String, String> {
    if text.chars().count() > 4096 {
        return Err("the message is longer than Telegram's 4096 characters".into());
    }
    Ok(serde_json::json!({
        "chat_id": chat,
        "text": text,
        "link_preview_options": {"is_disabled": true},
    })
    .to_string())
}

/// REQ: OBS-010 (ADR-209) — where Telegram messages go, always (tests point a delivery at a local
/// fake instead, through [`deliver_with`]).
const TELEGRAM_API: &str = "https://api.telegram.org";

/// REQ: OBS-010 (ADR-209) — the Bot API address at `api` for `token` (what the token file holds),
/// which goes in the path: anything but `<digits>:<letters, digits, - and _>` is refused, without
/// repeating it.
fn telegram_url(api: &str, token: &str) -> Result<String, String> {
    let token = token.trim();
    let valid = token.split_once(':').is_some_and(|(id, key)| {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    });
    if !valid {
        return Err("`bot_token_file` doesn't hold a Telegram bot token".into());
    }
    Ok(format!("{api}/bot{token}/sendMessage"))
}

/// REQ: OBS-010 (ADR-209) — the most a credential file (`bot_token_file`, `token_file`,
/// `password_file`, `webhook_secret_file`) may hold, in bytes.
pub(crate) const SECRET_FILE_MAX: u64 = 4096;

/// REQ: OBS-010 (ADR-209) — reads a credential file (`field`, e.g. `token_file`) at `path`.
/// It must be a regular file of at most [`SECRET_FILE_MAX`] bytes, checked before it is opened,
/// so a FIFO or a device is refused and never opened. The open never waits (what the name points
/// at may change after the check), the file is checked again as opened, and at most one byte
/// more than the limit is read. Blocking: async callers run it on a blocking thread via
/// [`read_secret_file_async`]. The errors name the path and `field`, never what the file holds.
pub(crate) fn read_secret_file(path: &str, field: &str) -> Result<String, String> {
    use std::io::Read as _;
    let not_regular = || format!("{path}: not a regular file (`{field}` must name one)");
    let too_big =
        || format!("{path}: larger than {SECRET_FILE_MAX} bytes (`{field}` holds only a secret)");
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    if meta.len() > SECRET_FILE_MAX {
        return Err(too_big());
    }
    let file = open_without_waiting(path).map_err(|e| format!("{path}: {e}"))?;
    if !file
        .metadata()
        .map_err(|e| format!("{path}: {e}"))?
        .is_file()
    {
        return Err(not_regular());
    }
    let mut held = Vec::new();
    file.take(SECRET_FILE_MAX + 1)
        .read_to_end(&mut held)
        .map_err(|e| format!("{path}: {e}"))?;
    if !u64::try_from(held.len()).is_ok_and(|n| n <= SECRET_FILE_MAX) {
        return Err(too_big());
    }
    String::from_utf8(held).map_err(|_| format!("{path}: not UTF-8 text"))
}

/// REQ: OBS-010 (ADR-209) — reads a credential file on a blocking thread, never on an async
/// runtime worker, bounded by `deadline`.
async fn read_secret_file_async(
    path: String,
    field: &'static str,
    deadline: tokio::time::Instant,
) -> Result<String, String> {
    let read = tokio::task::spawn_blocking(move || read_secret_file(&path, field));
    match tokio::time::timeout_at(deadline, read).await {
        Ok(Ok(held)) => held,
        Ok(Err(_)) => Err(format!("reading `{field}` failed")),
        Err(_) => Err(format!("timed out reading `{field}`")),
    }
}

/// Opens `path` to read without waiting: a FIFO put there after the check opens at once (and is
/// refused as not a regular file) instead of blocking until a writer comes.
#[cfg(unix)]
fn open_without_waiting(path: &str) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(std::fs::File::from(fd))
}

#[cfg(not(unix))]
fn open_without_waiting(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// REQ: OBS-010 (ADR-209) — why the Bot API refused a message, in its own words when it gives
/// them (`chat not found`, `Too Many Requests: retry after 5`), on one line. The description is
/// cleaned first: control characters become spaces, and the Unicode bidirectional controls
/// (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and the line and paragraph
/// separators (U+2028, U+2029) are left out, so the line reads in the order it was sent. Then the
/// secret part of `token` (what the token file holds), should the description quote it, becomes
/// `(token)`; then it is trimmed and cut to 200 characters. A description with nothing left gives
/// the status alone (`HTTP 400 Bad Request`).
fn telegram_error(status: http::StatusCode, body: &[u8], token: &str) -> String {
    let key = token
        .trim()
        .split_once(':')
        .map_or("", |(_, key)| key)
        .trim();
    let said = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| Some(v.get("description")?.as_str()?.to_owned()))
        .map(|s| {
            let cleaned: String = s
                .chars()
                .filter(|c| {
                    !matches!(
                        c,
                        '\u{061c}'
                            | '\u{200e}'
                            | '\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                    )
                })
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let cleaned = if key.is_empty() {
                cleaned
            } else {
                cleaned.replace(key, "(token)")
            };
            cleaned.trim().chars().take(200).collect::<String>()
        })
        .filter(|s| !s.is_empty());
    match said {
        // The code alone: Telegram's description starts with the reason phrase already.
        Some(s) => format!("HTTP {}: {s}", status.as_u16()),
        None => format!("HTTP {status}"),
    }
}

/// Sends one alert to one destination.
async fn deliver(
    client: &telltale_filter::fetch::Client,
    d: &AlertDestination,
    rule: &str,
    n: &Notice,
    node: &str,
) -> Result<(), String> {
    deliver_with(client, d, rule, n, node, TELEGRAM_API).await
}

/// [`deliver`], with Telegram's messages sent to `telegram_api` (always [`TELEGRAM_API`] outside
/// tests).
async fn deliver_with(
    client: &telltale_filter::fetch::Client,
    d: &AlertDestination,
    rule: &str,
    n: &Notice,
    node: &str,
    telegram_api: &str,
) -> Result<(), String> {
    if d.kind == AlertKind::Email {
        return deliver_email(d, rule, n, node).await;
    }
    // The delivery's 10 s: secret-file reads and the HTTP request share them.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    // REQ: OBS-010 — only ntfy and Gotify send a token: other kinds never read `token_file`.
    let token = match (&d.token_file, d.kind) {
        (Some(f), AlertKind::Ntfy | AlertKind::Gotify) => Some(
            read_secret_file_async(f.to_string(), "token_file", deadline)
                .await?
                .trim()
                .to_owned(),
        ),
        _ => None,
    };
    let (mut body, mut ct, headers) = render(d, token.as_deref(), rule, n, node);
    let mut url = d.url.to_string();
    // Telegram's bot token, kept to leave it out of a refusal's text.
    let mut bot_token = String::new();
    if d.kind == AlertKind::Telegram {
        let chat = d.chat_id.as_ref().ok_or("set chat_id")?;
        body = telegram_payload(chat.as_str(), &body)?;
        let path = d
            .bot_token_file
            .as_ref()
            .ok_or("set bot_token_file")?
            .to_string();
        // REQ: OBS-010 (ADR-209) — read on a blocking thread, never on a runtime worker, and
        // within the delivery's time.
        let secret = read_secret_file_async(path, "bot_token_file", deadline).await?;
        url = telegram_url(telegram_api, &secret)?;
        bot_token = secret;
        ct = "application/json";
    }
    if d.kind == AlertKind::Gotify {
        // REQ: OBS-010 — Gotify's token goes in `X-Gotify-Key` (set by `render`), not `?token=`.
        url = format!("{}/message", url.trim_end_matches('/'));
    }
    let mut req = http::Request::post(url)
        .header("content-type", ct)
        .header("user-agent", "TelltaleDNS");
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let req = req.body(body.into_bytes()).map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout_at(deadline, client.request(req, 64 * 1024))
        .await
        .map_err(|_| "timed out".to_owned())?
        // The client's errors name the host, never the path or the query (which hold a token).
        .map_err(|e| e.message)?;
    if resp.status().is_success() {
        Ok(())
    } else if d.kind == AlertKind::Telegram {
        Err(telegram_error(resp.status(), resp.body(), &bot_token))
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}

/// REQ: OBS-010 (T9.6) — the status API's view after a check.
fn publish_status(
    sources: &crate::http::Sources,
    engine: &Engine,
    rules: &[AlertRule],
    cfg: &Config,
    primary: bool,
    paused: &Paused,
) {
    let mut s = sources
        .alerts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    s.evaluating = primary;
    // REQ: OPS-010 — the Alerts page says whose alerts are paused, until when.
    s.maintenance.clone_from(&paused.windows);
    s.firing = if s.evaluating {
        engine.firing_now(rules)
    } else {
        Vec::new()
    };
    let names: Vec<&str> = cfg
        .alerts
        .destination
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    s.deliveries
        .retain(|x| names.contains(&x.destination.as_str()));
}

/// REQ: OBS-010 (T9.5) — plans waiting for approval on this node, as `(id, summary)`.
fn pending_plans(sources: &crate::http::Sources) -> Vec<(String, String)> {
    sources
        .auth
        .get()
        .map(|a| {
            a.plans()
                .list(None)
                .into_iter()
                .filter(|p| p.state == "pending")
                .map(|p| (p.id, format!("{} (by {})", p.summary, p.requested_by)))
                .collect()
        })
        .unwrap_or_default()
}

/// REQ: OPS-010 — which nodes are in maintenance now (from heartbeats, or this node's own
/// window when standalone), and the reads without them.
async fn paused_now(
    sources: &Arc<crate::http::Sources>,
    backend: &telltale_api::Shared,
    federated: Option<&Arc<crate::federated::Federated>>,
) -> Arc<Paused> {
    let (b, fed, src) = (Arc::clone(backend), federated.cloned(), Arc::clone(sources));
    let paused = tokio::task::spawn_blocking(move || {
        let now = crate::maintenance::now_ms();
        let mut paused = Paused::new(
            &b.cluster(),
            src.maintenance
                .current(now)
                .map(|w| crate::maintenance::api_window(&w.cluster_window(), now, None)),
            &crate::maintenance::label(&src),
        );
        if let Some(fed) = fed.filter(|_| !paused.ids.is_empty()) {
            paused.without = Some(Arc::new(fed.excluding(&paused.ids)));
        }
        paused
    })
    .await
    .unwrap_or_default();
    Arc::new(paused)
}

/// The alert task: every `interval_secs`, evaluate (on the primary or a standalone node) and
/// send what started or cleared.
pub(crate) async fn run(
    sources: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let local: telltale_api::Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&sources),
    });
    let federated = sources.cluster.as_ref().map(|c| {
        Arc::new(crate::federated::Federated::new(
            local.clone(),
            Arc::clone(c),
        ))
    });
    let backend: telltale_api::Shared = match &federated {
        Some(f) => Arc::clone(f) as telltale_api::Shared,
        None => local,
    };
    let client = match telltale_filter::fetch::Client::new(
        Arc::new(telltale_filter::fetch::SystemResolver),
        &[],
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            warn!("alerts disabled: {e}");
            return;
        }
    };
    let mut engine = Engine::default();
    let mut rules_for: Option<Vec<AlertRule>> = None;
    let mut refusals = Refusals::default();
    loop {
        let cfg: Arc<Config> = sources.config.load_full();
        let interval = Duration::from_secs(u64::from(cfg.alerts.interval_secs.max(5)));
        refusals.refresh(&sources, &cfg).await;
        let rules: Vec<AlertRule> = cfg
            .alerts
            .rule
            .iter()
            .filter(|r| r.enabled)
            .cloned()
            .collect();
        // New rules: start over (indexes changed).
        if rules_for.as_ref() != Some(&rules) {
            engine = Engine::default();
            rules_for = Some(rules.clone());
        }
        let primary = sources.cluster.as_ref().is_none_or(|c| c.is_primary());
        let paused = paused_now(&sources, &backend, federated.as_ref()).await;
        if primary && !rules.is_empty() {
            let now = crate::pipeline::unix_now();
            let b = Arc::clone(&backend);
            let rs = rules.clone();
            let in_maintenance = Arc::clone(&paused);
            let pending = pending_plans(&sources);
            let observed = tokio::task::spawn_blocking(move || {
                // REQ: OBS-010 (ADR-278) — one read of the cluster's health for the whole round.
                let health = std::cell::OnceCell::new();
                rs.iter()
                    .map(|r| observe(b.as_ref(), r, now, &pending, &in_maintenance, &health))
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            let node = crate::http::node_name(&cfg);
            for n in engine.step_with(now, &rules, &observed, &paused) {
                let rule = &rules[n.rule];
                info!(rule = %rule.name, subject = %n.subject, firing = n.firing, "alert");
                for to in &rule.to {
                    let Some(d) = cfg
                        .alerts
                        .destination
                        .iter()
                        .find(|d| d.name == *to)
                        .cloned()
                    else {
                        continue;
                    };
                    // REQ: OBS-010 (ADR-179) — not read, not sent; the Alerts page says why.
                    if let Some(why) = refusals.reason(d.name.as_str()) {
                        record_delivery(&sources, d.name.as_str(), &Err(why.to_owned()));
                        continue;
                    }
                    let (client, rname, n, node, src) = (
                        Arc::clone(&client),
                        rule.name.to_string(),
                        n.clone(),
                        node.clone(),
                        Arc::clone(&sources),
                    );
                    tokio::spawn(async move {
                        let r = deliver(&client, &d, &rname, &n, &node).await;
                        if let Err(e) = &r {
                            warn!(destination = %d.name, error = %e, "alert not delivered");
                        }
                        record_delivery(&src, d.name.as_str(), &r);
                    });
                }
            }
        }
        publish_status(&sources, &engine, &rules, &cfg, primary, &paused);
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: API-002, FLT-004 (ADR-261) — an alert about an upstream that stopped answering names its
    // address without a token in the query or a password in the user part.
    #[test]
    fn api_002_the_upstream_down_alert_names_no_credentials() {
        let t = upstream_down_text(
            "work",
            "https://u:SECRET4@dns.example/dns-query?token=SECRET5",
        );
        assert_eq!(
            t,
            "upstream work (https://u:(hidden)@dns.example/dns-query?token=(hidden)) isn't answering: its circuit breaker is open"
        );
        assert_eq!(
            upstream_down_text("plain", "udp://9.9.9.9:53"),
            "upstream plain (udp://9.9.9.9:53) isn't answering: its circuit breaker is open"
        );
    }

    // REQ: CLU-014 (owner 2026-10-19) — a drill report goes out once (a one-off, like a failed
    // rollout), saying scheduled or not, the counts, coverage, and missing nodes.
    #[test]
    fn clu_014_drill_report_alert() {
        assert!(one_off(AlertWhen::DrillReport));
        let d = telltale_api::model::DrillSummary {
            node: "home-pi".into(),
            targets: "everyone".into(),
            by: "schedule".into(),
            followed: 9,
            stuck: 1,
            quiet: 4,
            coverage_percent: Some(90.0),
            missing_nodes: vec!["telltaledns-resolver-x".into()],
            ..Default::default()
        };
        let t = drill_text(&d);
        assert!(t.starts_with("scheduled failover drill on home-pi (everyone): 9 followed, 1 stuck, 4 quiet; coverage 90 %"), "{t}");
        assert!(t.contains("no answer from telltaledns-resolver-x"), "{t}");
        let mut e = Engine::default();
        let rules = [rule(AlertWhen::DrillReport, 0)];
        let seen = vec![vec![("d1".to_owned(), t.clone())]];
        assert_eq!(e.step(100, &rules, &seen).len(), 1);
        assert!(e.step(200, &rules, &seen).is_empty(), "once");
    }

    fn rule(when: AlertWhen, for_secs: u32) -> AlertRule {
        AlertRule {
            name: telltale_config::SafeString::new("r").unwrap(),
            when,
            for_secs,
            threshold: None,
            to: Vec::new(),
            enabled: true,
        }
    }

    fn seen(subjects: &[&str]) -> Observed {
        subjects
            .iter()
            .map(|s| ((*s).to_owned(), format!("{s} is down")))
            .collect()
    }

    /// REQ: OBS-010 — an alert starts once a condition has held `for_secs`, once per subject,
    /// and clears when it stops; one-off conditions go out once each.
    #[test]
    fn obs_010_alerts_start_after_for_and_clear() {
        let rules = vec![
            rule(AlertWhen::UpstreamDown, 60),
            rule(AlertWhen::Anomaly, 0),
        ];
        let mut e = Engine::default();
        assert!(
            e.step(1000, &rules, &[seen(&["quad9"]), seen(&[])])
                .is_empty(),
            "not for 60 s yet"
        );
        assert!(
            e.step(1030, &rules, &[seen(&["quad9"]), seen(&[])])
                .is_empty(),
            "still not"
        );
        let n = e.step(1060, &rules, &[seen(&["quad9"]), seen(&["tv-burst"])]);
        assert_eq!(n.len(), 2);
        assert!(n.iter().all(|x| x.firing));
        assert!(
            e.step(1090, &rules, &[seen(&["quad9"]), seen(&["tv-burst"])])
                .is_empty(),
            "sent once"
        );
        let n = e.step(1120, &rules, &[seen(&[]), seen(&["tv-burst"])]);
        assert_eq!(
            n,
            vec![Notice {
                rule: 0,
                subject: "quad9".into(),
                summary: "quad9 is down".into(),
                firing: false
            }]
        );
        // A blip shorter than `for_secs` never alerts.
        assert!(
            e.step(1150, &rules, &[seen(&["cloudflare"]), seen(&[])])
                .is_empty(),
            "too soon"
        );
        assert!(
            e.step(1180, &rules, &[seen(&[]), seen(&[])]).is_empty(),
            "never fired"
        );
        assert!(
            e.step(1300, &rules, &[seen(&["cloudflare"]), seen(&[])])
                .is_empty(),
            "the timer restarted"
        );
    }

    /// REQ: OBS-036 — the `anomaly` rule leaves informational findings out; `chatty_loop`
    /// takes only those.
    #[test]
    fn obs_036_chatty_loops_alert_only_by_kind() {
        let finding = |kind: &str, informational: bool| telltale_api::model::AnomalyFinding {
            id: kind.into(),
            kind: kind.into(),
            client: "192.168.2.14".into(),
            client_name: None,
            domain: Some("ntp.org".into()),
            window_start: "2026-10-17T03:00:00.000Z".into(),
            window_seconds: 3600,
            observed: 1440.0,
            baseline: 2.5,
            spread: 98.0,
            threshold: 120.0,
            detail: format!("{kind} detail"),
            nodes: Vec::new(),
            acknowledged: None,
            rhythm: None,
            informational,
            muted_by: None,
            storm_mute: None,
            kind_disabled: false,
        };
        let b = Stub {
            view: telltale_api::model::ClusterView {
                enabled: false,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 0,
                healthy: true,
                checks: Vec::new(),
                nodes: Vec::new(),
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                host: None,
                rollout: None,
            },
            probes: Vec::new(),
            findings: vec![finding("beacon", false), finding("chatty_loop", true)],
            reads: StubReads::default(),
        };
        let o = |w: AlertWhen| {
            observe(
                &b,
                &rule(w, 0),
                1000,
                &[],
                &Paused::default(),
                &std::cell::OnceCell::default(),
            )
        };
        let anomaly = o(AlertWhen::Anomaly);
        let chatty = o(AlertWhen::ChattyLoop);
        assert_eq!(anomaly.len(), 1, "{anomaly:?}");
        assert!(anomaly.iter().all(|(k, _)| k.starts_with("beacon|")));
        assert_eq!(chatty.len(), 1, "{chatty:?}");
        assert!(chatty.iter().all(|(k, _)| k.starts_with("chatty_loop|")));
    }

    /// REQ: OBS-013, OBS-009 (ADR-186) — a sweep of private reverse names is counted, not
    /// informational: the `anomaly` rule takes it, as it takes a storm; `chatty_loop` doesn't.
    #[test]
    fn obs_013_the_anomaly_rule_alerts_on_a_reverse_sweep() {
        let sweep = telltale_api::model::AnomalyFinding {
            id: "reverse_sweep".into(),
            kind: "reverse_sweep".into(),
            client: "192.168.1.30".into(),
            client_name: Some("lg-tv".into()),
            domain: None,
            window_start: "2026-11-23T10:14:00.000Z".into(),
            window_seconds: 60,
            observed: 247.0,
            baseline: 254.0,
            spread: 0.0,
            threshold: 30.0,
            detail: "247 NXDOMAIN answers to reverse lookups of private addresses in a minute"
                .into(),
            nodes: Vec::new(),
            acknowledged: None,
            rhythm: None,
            informational: false,
            muted_by: None,
            storm_mute: None,
            kind_disabled: false,
        };
        let b = Stub {
            view: telltale_api::model::ClusterView {
                enabled: false,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 0,
                healthy: true,
                checks: Vec::new(),
                nodes: Vec::new(),
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                host: None,
                rollout: None,
            },
            probes: Vec::new(),
            findings: vec![sweep],
            reads: StubReads::default(),
        };
        let o = |w: AlertWhen| {
            observe(
                &b,
                &rule(w, 0),
                1000,
                &[],
                &Paused::default(),
                &std::cell::OnceCell::default(),
            )
        };
        let anomaly = o(AlertWhen::Anomaly);
        assert_eq!(anomaly.len(), 1, "{anomaly:?}");
        assert!(anomaly[0].0.starts_with("reverse_sweep|192.168.1.30|"));
        assert!(
            anomaly[0].1.starts_with("lg-tv: 247 NXDOMAIN"),
            "{anomaly:?}"
        );
        assert_eq!(o(AlertWhen::ChattyLoop), Vec::<(String, String)>::new());
    }

    /// REQ: OBS-010 (review 04-10) — past the cap, only the oldest one-off subjects are
    /// forgotten: one still being observed isn't sent again.
    #[test]
    fn obs_010_one_off_alerts_forget_only_the_oldest() {
        let rules = vec![rule(AlertWhen::Anomaly, 0)];
        let mut e = Engine::default();
        let all: Vec<String> = (0..=SENT_ONCE_CAP)
            .map(|i| format!("finding-{i}"))
            .collect();
        for chunk in all.chunks(500) {
            let names: Vec<&str> = chunk.iter().map(String::as_str).collect();
            assert_eq!(e.step(0, &rules, &[seen(&names)]).len(), chunk.len());
        }
        let newest = format!("finding-{SENT_ONCE_CAP}");
        assert!(
            e.step(1, &rules, &[seen(&[newest.as_str()])]).is_empty(),
            "still remembered"
        );
        assert_eq!(
            e.step(2, &rules, &[seen(&["finding-0"])]).len(),
            1,
            "the oldest was forgotten"
        );
    }

    /// What a [`Stub`] answers for the upstreams and the cluster's health, and how many times the
    /// health was read.
    #[derive(Default)]
    struct StubReads {
        upstreams: Vec<telltale_api::model::UpstreamInfo>,
        reasons: Vec<telltale_api::model::HealthReason>,
        health_reads: std::sync::atomic::AtomicUsize,
    }

    /// A read model with a cluster view and probes, nothing else.
    struct Stub {
        view: telltale_api::model::ClusterView,
        probes: Vec<telltale_api::model::ProbeResult>,
        findings: Vec<telltale_api::model::AnomalyFinding>,
        reads: StubReads,
    }

    impl Backend for Stub {
        fn health(&self) -> telltale_api::model::Health {
            self.reads
                .health_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            telltale_api::model::Health {
                level: "degraded".into(),
                reasons: self.reads.reasons.clone(),
                checked_at: String::new(),
                missing_nodes: Vec::new(),
                maintenance: Vec::new(),
            }
        }
        fn system_info(&self) -> telltale_api::model::SystemInfo {
            unreachable!("not read by these rules")
        }
        fn cluster(&self) -> telltale_api::model::ClusterView {
            self.view.clone()
        }
        fn probes(&self) -> Vec<telltale_api::model::ProbeResult> {
            self.probes.clone()
        }
        fn anomalies(&self, _: u64) -> Vec<telltale_api::model::AnomalyFinding> {
            self.findings.clone()
        }
        fn timeseries(&self, _: Step, _: u64, _: u64) -> Vec<telltale_api::model::TimeBucket> {
            Vec::new()
        }
        fn top(
            &self,
            _: telltale_api::model::TopKind,
            _: telltale_api::model::Hour,
            _: usize,
            _: Option<std::net::IpAddr>,
        ) -> Vec<telltale_api::model::TopItem> {
            Vec::new()
        }
        fn latency(
            &self,
            _: telltale_api::model::LatencyBy,
            _: telltale_api::model::Hour,
        ) -> Vec<telltale_api::model::LatencyRow> {
            Vec::new()
        }
        fn queries(
            &self,
            _: &telltale_api::model::QueryParams,
            _: u64,
            _: u64,
            _: usize,
        ) -> Result<telltale_api::model::QueryPage, telltale_api::problem::Problem> {
            Err(telltale_api::problem::Problem::unavailable("stub"))
        }
        fn explain(
            &self,
            _: &telltale_api::model::ExplainParams,
        ) -> Result<telltale_api::model::Explanation, telltale_api::problem::Problem> {
            Err(telltale_api::problem::Problem::unavailable("stub"))
        }
        fn lists(&self) -> Vec<telltale_api::model::ListInfo> {
            Vec::new()
        }
        fn groups(&self) -> Vec<telltale_api::model::GroupInfo> {
            Vec::new()
        }
        fn clients(&self) -> Vec<telltale_api::model::ClientInfo> {
            Vec::new()
        }
        fn upstreams(&self) -> Vec<telltale_api::model::UpstreamInfo> {
            self.reads.upstreams.clone()
        }
    }

    /// REQ: CLU-008 (ADR-056) — `sync_lag` names a replica that is behind but never a witness,
    /// which applies no configuration; a witness that isn't connected still raises `node_down`.
    #[test]
    fn clu_008_sync_lag_alert_leaves_a_witness_out() {
        use telltale_api::model::{ClusterNode, ClusterView};
        let node = |id: &str, site: &str| ClusterNode {
            node_id: id.into(),
            site: site.into(),
            connected: true,
            up: true,
            ..ClusterNode::default()
        };
        let mut me = node("id-pi", "home");
        me.this_node = true;
        me.role = "primary".into();
        let mut replica = node("id-hall", "hall");
        replica.config_lag = 3;
        // What a healthy witness reports: version 0, so behind for as long as it runs.
        let mut witness = node("id-attic", "attic");
        witness.witness = true;
        witness.config_lag = 12;
        witness.behind_seconds = Some(86_400);
        let stub = |nodes: Vec<ClusterNode>| Stub {
            view: ClusterView {
                enabled: true,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 12,
                healthy: true,
                checks: Vec::new(),
                nodes,
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                rollout: None,
                host: None,
            },
            probes: Vec::new(),
            findings: Vec::new(),
            reads: StubReads::default(),
        };
        let o = |b: &Stub, w: AlertWhen| {
            observe(
                b,
                &rule(w, 0),
                1000,
                &[],
                &Paused::default(),
                &std::cell::OnceCell::default(),
            )
        };
        let subjects = |found: &Observed| found.iter().map(|(x, _)| x.clone()).collect::<Vec<_>>();
        let connected = stub(vec![me.clone(), replica.clone(), witness.clone()]);
        assert_eq!(
            o(&connected, AlertWhen::SyncLag),
            [(
                "hall".to_owned(),
                "hall is 3 configuration version(s) behind the primary".to_owned()
            )]
        );
        assert_eq!(o(&connected, AlertWhen::NodeDown), Observed::new());
        // A witness that isn't connected is still reported, by `node_down`.
        witness.connected = false;
        witness.up = false;
        let away = stub(vec![me, replica, witness]);
        assert_eq!(subjects(&o(&away, AlertWhen::SyncLag)), ["hall"]);
        assert_eq!(subjects(&o(&away, AlertWhen::NodeDown)), ["attic"]);
    }

    /// REQ: OBS-010, OPS-010 (ADR-340, GitHub issue #266) — two nodes at one site with no name of
    /// their own keep their own alert states, and one in maintenance doesn't silence the other's.
    #[test]
    fn obs_010_two_nodes_at_one_site_alert_apart() {
        use telltale_api::model::NodeMaintenance;
        let n = crate::federated::bridge_tests::two_nodes_at_one_site();
        let _in = n.rt.enter();
        let seen = |paused: &Paused| {
            observe(
                n.fed.as_ref(),
                &rule(AlertWhen::ProbeFailing, 0),
                1000,
                &[],
                paused,
                &std::cell::OnceCell::default(),
            )
        };
        let found = seen(&Paused::default());
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].0, found[1].0, "one alert state per node");

        let mut view = crate::cluster::view(&n.replica, &crate::host::HostMonitor::default());
        for node in &mut view.nodes {
            if node.this_node {
                node.maintenance = Some(NodeMaintenance {
                    until: "2099-01-01T00:00:00Z".into(),
                    ..NodeMaintenance::default()
                });
            }
        }
        let found = seen(&Paused::new(&view, None, "unused"));
        assert_eq!(found.len(), 1, "only this node is paused: {found:?}");
    }

    /// REQ: OPS-010 (ADR-118) — a node in maintenance raises no `node_down` or probe alert;
    /// one that was firing resolves with "(maintenance)"; the `maintenance` rule fires while
    /// it lasts; after the window, `for_secs` counts from zero again.
    #[test]
    #[allow(clippy::too_many_lines)] // one scenario, step by step
    fn ops_010_alerts_skip_nodes_in_maintenance() {
        use telltale_api::model::{ClusterNode, ClusterView, NodeMaintenance, ProbeResult};
        let node = |id: &str, connected: bool| ClusterNode {
            node_id: id.into(),
            site: id.into(),
            connected,
            up: connected,
            ..ClusterNode::default()
        };
        let mut me = node("pi", true);
        me.this_node = true;
        let view = |maint: bool| {
            let mut away = node("pi2", false);
            if maint {
                away.maintenance = Some(NodeMaintenance {
                    until: "2026-10-09T14:00:00Z".into(),
                    reason: "SD card swap".into(),
                    by: "alice".into(),
                    seconds_left: 1800,
                    ..NodeMaintenance::default()
                });
            }
            ClusterView {
                enabled: true,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 0,
                healthy: true,
                checks: Vec::new(),
                nodes: vec![me.clone(), away, node("k3s", false)],
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                rollout: None,
                host: None,
            }
        };
        let probe = |who: &str| ProbeResult {
            node: Some(who.into()),
            target: "udp://127.0.0.1:53".into(),
            listener: true,
            consecutive_failures: 3,
            ..ProbeResult::default()
        };
        let stub = |maint: bool| Stub {
            view: view(maint),
            probes: vec![probe("pi2"), probe("k3s")],
            findings: Vec::new(),
            reads: StubReads::default(),
        };
        let rules = vec![
            rule(AlertWhen::NodeDown, 60),
            rule(AlertWhen::ProbeFailing, 0),
            rule(AlertWhen::Maintenance, 0),
        ];
        let seen = |backend: &Stub, paused: &Paused| -> Vec<Observed> {
            rules
                .iter()
                .map(|r| {
                    observe(
                        backend,
                        r,
                        1000,
                        &[],
                        paused,
                        &std::cell::OnceCell::default(),
                    )
                })
                .collect()
        };
        let subjects = |o: &Observed| o.iter().map(|(x, _)| x.clone()).collect::<Vec<_>>();
        // Before maintenance: both nodes are down and failing their probes.
        let before = stub(false);
        let quiet = Paused::new(&before.view, None, "pi");
        let observed = seen(&before, &quiet);
        assert_eq!(subjects(&observed[0]), ["pi2", "k3s"]);
        assert_eq!(
            subjects(&observed[1]),
            ["pi2|udp://127.0.0.1:53", "k3s|udp://127.0.0.1:53"]
        );
        assert_eq!(observed[2], Observed::new());
        let mut engine = Engine::default();
        engine.step_with(0, &rules, &observed, &quiet);
        assert_eq!(
            engine.step_with(60, &rules, &observed, &quiet).len(),
            2,
            "both node_down alerts fire"
        );
        // pi2 enters maintenance.
        let during = stub(true);
        let paused = Paused::new(&during.view, None, "pi");
        let observed = seen(&during, &paused);
        assert_eq!(subjects(&observed[0]), ["k3s"]);
        assert_eq!(subjects(&observed[1]), ["k3s|udp://127.0.0.1:53"]);
        assert_eq!(subjects(&observed[2]), ["pi2"]);
        assert!(
            observed[2][0].1.contains("SD card swap"),
            "{}",
            observed[2][0].1
        );
        let notices = engine.step_with(90, &rules, &observed, &paused);
        let resolved: Vec<&Notice> = notices.iter().filter(|x| !x.firing).collect();
        assert_eq!(
            resolved.len(),
            2,
            "node_down and the probe, both pi2's: {resolved:?}"
        );
        assert!(
            resolved
                .iter()
                .all(|x| x.subject.starts_with("pi2") && x.summary.ends_with("(maintenance)")),
            "{resolved:?}"
        );
        assert!(
            notices
                .iter()
                .any(|x| x.firing && x.rule == 2 && x.subject == "pi2")
        );
        // Maintenance ends with pi2 still down: node_down counts its 60 s from now.
        let after = stub(false);
        let observed = seen(&after, &quiet);
        let notices = engine.step_with(120, &rules, &observed, &quiet);
        assert!(
            notices.iter().any(|x| !x.firing && x.rule == 2),
            "the maintenance alert resolves"
        );
        assert!(
            !notices.iter().any(|x| x.firing && x.rule == 0),
            "not before for_secs"
        );
        let notices = engine.step_with(180, &rules, &observed, &quiet);
        assert!(
            notices
                .iter()
                .any(|x| x.firing && x.rule == 0 && x.subject == "pi2")
        );
    }

    #[test]
    fn obs_010_telegram_payload_preserves_text_and_checks_character_limit() {
        // 4,096 characters, three of them the ones the Slack sink writes as entities: this body
        // must carry them as they are.
        let text = format!("{}<&>", "é".repeat(4093));
        let json: serde_json::Value =
            serde_json::from_str(&telegram_payload("-1001", &text).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "chat_id": "-1001",
                "text": text,
                "link_preview_options": {"is_disabled": true},
            })
        );
        assert!(
            telegram_payload("-1001", &(text + "x"))
                .unwrap_err()
                .contains("4096")
        );
    }

    /// REQ: OBS-010 (ADR-209) — the token goes in the path, so only a token's characters may, and
    /// a refusal doesn't repeat what the file holds.
    #[test]
    fn obs_010_telegram_url_takes_only_a_bot_token() {
        assert_eq!(
            telegram_url(TELEGRAM_API, " 123456:AA-b_C9\n").unwrap(),
            "https://api.telegram.org/bot123456:AA-b_C9/sendMessage"
        );
        for bad in [
            "",
            "123456",
            ":AAbb",
            "123456:",
            "12a:AAbb",
            "123456:AA/../x",
            "123456:AA?x=1",
            "123456:AA#x",
            "123456:AA bb",
            "123456:AA\nbb",
            "123456:AA:bb",
            "root:x:0:0",
        ] {
            let e = telegram_url(TELEGRAM_API, bad).unwrap_err();
            assert!(e.contains("bot_token_file"), "{bad:?}: {e}");
            assert!(bad.len() < 5 || !e.contains(bad), "{bad:?}: {e}");
        }
    }

    /// REQ: OBS-010 (ADR-209) — a refusal says why in Telegram's words, on one bounded line; a
    /// body that isn't the Bot API's is left out.
    #[test]
    fn obs_010_telegram_error_says_why() {
        let bad = http::StatusCode::BAD_REQUEST;
        let token = "123456:AA-b_C9";
        assert_eq!(
            telegram_error(
                bad,
                br#"{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}"#,
                token
            ),
            "HTTP 400: Bad Request: chat not found"
        );
        for body in [
            &b""[..],
            b"<html>proxy</html>",
            br#"{"description":7}"#,
            br#"{"description":" "}"#,
        ] {
            assert_eq!(telegram_error(bad, body, token), "HTTP 400 Bad Request");
        }
        let long = serde_json::json!({ "description": format!("a\r\n{}", "é".repeat(500)) });
        let e = telegram_error(bad, long.to_string().as_bytes(), token);
        assert!(e.chars().count() < 250 && !e.contains(['\r', '\n']), "{e}");
    }

    /// A Telegram destination whose bot token is in `file`.
    fn telegram_to(file: &std::path::Path) -> AlertDestination {
        serde_json::from_value(serde_json::json!({
            "name": "tg", "type": "telegram", "chat_id": "-1001",
            "bot_token_file": file.to_str().unwrap(),
        }))
        .unwrap()
    }

    /// A local fake of the Bot API: its origin, and the one request it takes (the head and the
    /// body), answered with `status` (`200 OK`) and the JSON `answer`.
    async fn bot_api_fake(
        status: &'static str,
        answer: String,
    ) -> (String, tokio::task::JoinHandle<(String, Vec<u8>)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", fake.local_addr().unwrap());
        let got = tokio::spawn(async move {
            let (mut s, _) = fake.accept().await.unwrap();
            let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
            // The head, then as many bytes of body as it says.
            let (head, len) = loop {
                let n = s.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the request ended early");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8(buf[..end].to_vec()).unwrap();
                    let len = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
                    buf.drain(..end + 4);
                    break (head, len);
                }
            };
            while buf.len() < len {
                let n = s.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the body ended early");
                buf.extend_from_slice(&chunk[..n]);
            }
            let head_out = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                answer.len()
            );
            s.write_all(head_out.as_bytes()).await.unwrap();
            s.write_all(answer.as_bytes()).await.unwrap();
            (head, buf)
        });
        (api, got)
    }

    /// A delivery of a firing `upstreams` alert to a Telegram destination whose token file holds
    /// `123456:AA-b_C9`, sent to `api`.
    async fn deliver_to_bot(api: &str) -> Result<(), String> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bot-token");
        std::fs::write(&file, "123456:AA-b_C9\n").unwrap();
        let client = telltale_filter::fetch::Client::new(
            Arc::new(telltale_filter::fetch::SystemResolver),
            &[],
        )
        .unwrap();
        let n = Notice {
            rule: 0,
            subject: "quad9".into(),
            summary: "quad9 is down, see status.example".into(),
            firing: true,
        };
        deliver_with(&client, &telegram_to(&file), "upstreams", &n, "pi", api).await
    }

    /// REQ: OBS-010 (ADR-209) — a message asks Telegram for no link preview, so a name in an alert
    /// (a device's, a domain a device asked for) never makes Telegram fetch it. Checked on what a
    /// local fake of the Bot API receives: the token in the path, the chat, the text and the option.
    #[tokio::test]
    async fn obs_010_telegram_asks_the_bot_api_for_no_link_preview() {
        let (api, got) = bot_api_fake("200 OK", r#"{"ok":true,"result":{}}"#.to_owned()).await;
        deliver_to_bot(&api).await.unwrap();
        let (head, body) = tokio::time::timeout(Duration::from_secs(10), got)
            .await
            .unwrap()
            .unwrap();
        assert!(
            head.starts_with("POST /bot123456:AA-b_C9/sendMessage HTTP/1.1\r\n"),
            "{head}"
        );
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["link_preview_options"],
            serde_json::json!({"is_disabled": true}),
            "{v}"
        );
        assert_eq!(v["chat_id"], "-1001");
        assert_eq!(
            v["text"],
            "upstreams: quad9\nquad9 is down, see status.example"
        );
    }

    /// REQ: OBS-010 (ADR-209) — a refusal never shows the bot token, even when Telegram's
    /// description quotes it, whole or split by characters that are left out.
    #[tokio::test]
    async fn obs_010_telegram_refusal_never_shows_the_token() {
        for said in [
            "Unauthorized: bot123456:AA-b_C9 isn't valid",
            "Unauthorized: AA\u{200e}-b_\u{2066}C9",
        ] {
            let answer = serde_json::json!({"ok": false, "error_code": 401, "description": said});
            let (api, got) = bot_api_fake("401 Unauthorized", answer.to_string()).await;
            let e = deliver_to_bot(&api).await.unwrap_err();
            got.await.unwrap();
            assert!(e.starts_with("HTTP 401: Unauthorized: "), "{e:?}");
            assert!(!e.contains("AA-b_C9"), "{e:?}");
        }
    }

    /// REQ: OBS-010 (ADR-209) — Telegram's description is cleaned first (the bidirectional controls,
    /// the Arabic letter mark and the line and paragraph separators left out, control characters
    /// turned into spaces), then trimmed, then cut to 200 characters: characters that are left out
    /// don't push the text past the cut, and a description made only of them shows the status alone.
    #[tokio::test]
    async fn obs_010_telegram_refusal_is_cleaned_then_cut() {
        let marks = "\u{200e}\u{2066}".repeat(150);
        let cases = [
            (
                format!("{marks}chat not found"),
                "HTTP 400: chat not found".to_owned(),
            ),
            (marks.clone(), "HTTP 400 Bad Request".to_owned()),
            (
                "chat\u{061c} not\u{2028} found\u{2029}".to_owned(),
                "HTTP 400: chat not found".to_owned(),
            ),
            (
                format!("{}{}", "\u{2066}".repeat(50), "é".repeat(300)),
                format!("HTTP 400: {}", "é".repeat(200)),
            ),
        ];
        for (said, shown) in cases {
            let answer = serde_json::json!({"ok": false, "error_code": 400, "description": said});
            let (api, got) = bot_api_fake("400 Bad Request", answer.to_string()).await;
            let e = deliver_to_bot(&api).await.unwrap_err();
            got.await.unwrap();
            assert_eq!(e, shown);
        }
    }

    /// An origin nothing listens on: a request to it fails at once, and nothing leaves the host.
    fn closed_api() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    }

    /// REQ: OBS-010 (ADR-209) — `bot_token_file` must name a regular file: a FIFO, a device or a
    /// folder is refused before it is opened, at once and saying why (a FIFO with no writer would
    /// otherwise hold the delivery, and a thread, until one came). Bounded: a delivery that waits
    /// fails the test instead of hanging it.
    #[cfg(target_os = "linux")]
    #[test]
    fn obs_010_a_telegram_token_file_must_be_a_regular_file() {
        use rustix::fs::{CWD, FileType, Mode};
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        let api = closed_api();
        let mut wrong = Vec::new();
        for path in [
            fifo.clone(),
            std::path::PathBuf::from("/dev/null"),
            dir.path().to_owned(),
        ] {
            let (tx, rx) = std::sync::mpsc::channel();
            let (d, api) = (telegram_to(&path), api.clone());
            drop(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let client = telltale_filter::fetch::Client::new(
                    Arc::new(telltale_filter::fetch::SystemResolver),
                    &[],
                )
                .unwrap();
                let n = Notice {
                    rule: 0,
                    subject: "test".into(),
                    summary: "a test".into(),
                    firing: true,
                };
                let _ = tx.send(rt.block_on(deliver_with(&client, &d, "Test", &n, "pi", &api)));
            }));
            match rx.recv_timeout(Duration::from_secs(5)) {
                Err(_) => {
                    // Stuck on the FIFO: a writer lets that read end, and the test fails.
                    if path == fifo {
                        drop(std::fs::OpenOptions::new().write(true).open(&fifo));
                    }
                    wrong.push(format!("{}: the delivery waited 5 s", path.display()));
                }
                Ok(Ok(())) => wrong.push(format!("{}: sent", path.display())),
                Ok(Err(e)) if !e.contains("regular file") => {
                    wrong.push(format!("{}: {e}", path.display()));
                }
                Ok(Err(_)) => {}
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// REQ: OBS-010 (ADR-209) — at most 4 KiB is read from `bot_token_file` (a bot token is about 46
    /// bytes): a larger file is refused before anything is sent, and the error doesn't repeat what
    /// it holds; a file of exactly 4 KiB is read and sent.
    #[tokio::test]
    async fn obs_010_a_telegram_token_file_over_4_kib_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let client = telltale_filter::fetch::Client::new(
            Arc::new(telltale_filter::fetch::SystemResolver),
            &[],
        )
        .unwrap();
        let n = Notice {
            rule: 0,
            subject: "test".into(),
            summary: "a test".into(),
            firing: true,
        };
        let api = closed_api();
        let big = dir.path().join("big");
        std::fs::write(&big, format!("123456:{}", "A".repeat(5000))).unwrap();
        let e = deliver_with(&client, &telegram_to(&big), "Test", &n, "pi", &api)
            .await
            .unwrap_err();
        assert!(e.contains("4096") && !e.contains("AAAA"), "{e}");
        let fits = dir.path().join("fits");
        std::fs::write(&fits, format!("123456:{}", "A".repeat(4096 - 7))).unwrap();
        let e = deliver_with(&client, &telegram_to(&fits), "Test", &n, "pi", &api)
            .await
            .unwrap_err();
        assert!(
            e.starts_with("connect "),
            "read, then sent to a closed port: {e}"
        );
    }

    /// REQ: OBS-010 (ADR-209) — Telegram's description is shown without the Unicode bidirectional
    /// controls and isolates (U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), which could make
    /// the line on the Alerts page or in the log read in another order than it was sent.
    #[test]
    fn obs_010_telegram_error_leaves_out_bidirectional_controls() {
        let bidi = [
            '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        let said = format!(
            "Bad Request: {}chat not found",
            bidi.iter().collect::<String>()
        );
        let body = serde_json::json!({ "description": said }).to_string();
        let e = telegram_error(
            http::StatusCode::BAD_REQUEST,
            body.as_bytes(),
            "123456:AA-b_C9",
        );
        assert!(!e.contains(bidi), "{e:?}");
        assert!(e.ends_with("Bad Request: chat not found"), "{e:?}");
    }

    /// REQ: OBS-010 — destination formats.
    #[test]
    fn obs_010_destination_formats() {
        let d = |kind| AlertDestination {
            name: telltale_config::SafeString::new("d").unwrap(),
            kind,
            url: telltale_config::SafeString::new("https://example.test/x").unwrap(),
            chat_id: None,
            bot_token_file: None,
            token_file: None,
            from: None,
            to: Vec::new(),
            username: None,
            password_file: None,
            tls_ca: None,
        };
        let n = Notice {
            rule: 0,
            subject: "quad9".into(),
            summary: "quad9 is down".into(),
            firing: true,
        };
        let (body, ct, _) = render(&d(AlertKind::Webhook), None, "upstreams", &n, "pi");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (v["status"].as_str(), v["subject"].as_str(), ct),
            (Some("firing"), Some("quad9"), "application/json")
        );
        let (telegram, _, _) = render(&d(AlertKind::Telegram), None, "upstreams", &n, "pi");
        assert_eq!(telegram, "upstreams: quad9\nquad9 is down");
        let (body, ct, h) = render(&d(AlertKind::Ntfy), Some("tk"), "upstreams", &n, "pi");
        assert_eq!((body.as_str(), ct), ("quad9 is down", "text/plain"));
        assert!(h.contains(&("Title".into(), "upstreams: quad9".into())));
        assert!(h.contains(&("Authorization".into(), "Bearer tk".into())));
        let (body, _, _) = render(
            &d(AlertKind::Slack),
            None,
            "upstreams",
            &Notice { firing: false, ..n },
            "pi",
        );
        assert!(body.contains("Resolved: upstreams: quad9"), "{body}");
    }

    /// A destination of `kind`, for the tests of what each kind sends.
    fn dest_of(kind: AlertKind) -> AlertDestination {
        AlertDestination {
            name: telltale_config::SafeString::new("d").unwrap(),
            kind,
            url: telltale_config::SafeString::new("https://example.test/x").unwrap(),
            chat_id: None,
            bot_token_file: None,
            token_file: None,
            from: None,
            to: Vec::new(),
            username: None,
            password_file: None,
            tls_ca: None,
        }
    }

    /// A notice whose subject and summary hold `<`, `>` and `&`, as a name may.
    fn marked_up(firing: bool) -> Notice {
        Notice {
            rule: 0,
            subject: "<https://example.invalid|label> <!channel>".into(),
            summary: "&amp; a & b <!channel> <https://example.invalid|label>".into(),
            firing,
        }
    }

    /// REQ: OBS-010 — the text sent to a Slack-compatible sink has `&`, `<` and `>` escaped (`&`
    /// first), so names are shown as written; the `*` around the title stay markup.
    #[test]
    fn obs_010_slack_text_escapes_ampersand_and_angle_brackets() {
        let slack = dest_of(AlertKind::Slack);
        let (body, ct, headers) = render(&slack, None, "upstreams", &marked_up(true), "pi");
        assert_eq!(
            body,
            r#"{"text":"*upstreams: &lt;https://example.invalid|label&gt; &lt;!channel&gt;*\n&amp;amp; a &amp; b &lt;!channel&gt; &lt;https://example.invalid|label&gt;"}"#
        );
        assert_eq!((ct, headers.is_empty()), ("application/json", true));
        let (body, _, _) = render(&slack, None, "upstreams", &marked_up(false), "pi");
        assert_eq!(
            body,
            r#"{"text":"*Resolved: upstreams: &lt;https://example.invalid|label&gt; &lt;!channel&gt;*\nCleared: &amp;amp; a &amp; b &lt;!channel&gt; &lt;https://example.invalid|label&gt;"}"#
        );
        // Text with none of the three is sent as it is.
        let plain = Notice {
            subject: "quad9".into(),
            summary: "quad9 is down".into(),
            ..marked_up(true)
        };
        let (body, _, _) = render(&slack, None, "upstreams", &plain, "pi");
        assert_eq!(body, r#"{"text":"*upstreams: quad9*\nquad9 is down"}"#);
    }

    /// REQ: OBS-010 — the webhook body carries the subject and the summary as they are.
    #[test]
    fn obs_010_webhook_body_keeps_text_as_written() {
        let n = marked_up(true);
        let (body, ct, headers) = render(&dest_of(AlertKind::Webhook), None, "upstreams", &n, "pi");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["subject"].as_str(), Some(n.subject.as_str()));
        assert_eq!(v["summary"].as_str(), Some(n.summary.as_str()));
        assert_eq!(v["rule"].as_str(), Some("upstreams"));
        assert_eq!((ct, headers.is_empty()), ("application/json", true));
    }

    /// REQ: OBS-010 — ntfy gets the summary as its body and the title as a header, as they are.
    #[test]
    fn obs_010_ntfy_message_keeps_text_as_written() {
        let n = marked_up(true);
        let (body, ct, h) = render(&dest_of(AlertKind::Ntfy), None, "upstreams", &n, "pi");
        assert_eq!((body.as_str(), ct), (n.summary.as_str(), "text/plain"));
        assert!(h.contains(&(
            "Title".into(),
            "upstreams: <https://example.invalid|label> <!channel>".into()
        )));
    }

    /// REQ: OBS-010 — Gotify's title and message are the title and the summary, as they are.
    #[test]
    fn obs_010_gotify_message_keeps_text_as_written() {
        let n = marked_up(true);
        let (body, ct, headers) = render(&dest_of(AlertKind::Gotify), None, "upstreams", &n, "pi");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["title"].as_str(),
            Some("upstreams: <https://example.invalid|label> <!channel>")
        );
        assert_eq!(v["message"].as_str(), Some(n.summary.as_str()));
        assert_eq!(
            (v["priority"].as_i64(), ct, headers.is_empty()),
            (Some(8), "application/json", true)
        );
    }

    /// REQ: OBS-010 — Telegram's text is the title and the summary, as they are.
    #[test]
    fn obs_010_telegram_text_keeps_text_as_written() {
        let n = marked_up(true);
        let (body, ct, _) = render(&dest_of(AlertKind::Telegram), None, "upstreams", &n, "pi");
        assert_eq!(
            body,
            "upstreams: <https://example.invalid|label> <!channel>\n\
             &amp; a & b <!channel> <https://example.invalid|label>"
        );
        assert_eq!(ct, "text/plain");
    }

    /// REQ: OBS-010 — an email's text is the summary, as it is.
    #[test]
    fn obs_010_email_text_keeps_text_as_written() {
        let n = marked_up(true);
        let (body, ct, _) = render(&dest_of(AlertKind::Email), None, "upstreams", &n, "pi");
        assert_eq!((body.as_str(), ct), (n.summary.as_str(), "text/plain"));
    }

    /// REQ: OBS-010 (ADR-179) — the destinations not to send to are those in effect whose
    /// credential file isn't in a folder for secrets and that this node's own sources don't define
    /// the same way: the files' with the same file are sent, and one that differs from the files'
    /// entry of its name (an API override, another node's) is held.
    #[test]
    fn obs_010_refused_are_destinations_not_the_nodes_own_outside_the_secrets_folders() {
        let dest = |name: &str, token: Option<&str>, password: Option<&str>| AlertDestination {
            name: telltale_config::SafeString::new(name).unwrap(),
            kind: if password.is_some() {
                AlertKind::Email
            } else {
                AlertKind::Ntfy
            },
            url: telltale_config::SafeString::new("https://example.test/x").unwrap(),
            chat_id: None,
            bot_token_file: None,
            token_file: token.map(|t| telltale_config::SafeString::new(t).unwrap()),
            from: None,
            to: Vec::new(),
            username: password.map(|_| telltale_config::SafeString::new("me").unwrap()),
            password_file: password.map(|p| telltale_config::SafeString::new(p).unwrap()),
            tls_ca: None,
        };
        let bot = |name: &str, file: &str| AlertDestination {
            kind: AlertKind::Telegram,
            url: telltale_config::SafeString::default(),
            chat_id: Some(telltale_config::SafeString::new("-1001").unwrap()),
            bot_token_file: Some(telltale_config::SafeString::new(file).unwrap()),
            ..dest(name, None, None)
        };
        let mut cfg = Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new("/var/lib/telltale-test").unwrap();
        let own = vec![
            dest("file", Some("/etc/telltale/ntfy-token"), None),
            dest("overridden", Some("/etc/telltale/a"), None),
        ];
        cfg.alerts.destination = vec![
            dest("api-out", Some("/etc/telltale/ntfy-token"), None),
            dest("api-mail", None, Some("/var/lib/telltale-test/state.db")),
            dest("api-ok", Some("/run/secrets/ntfy-token"), None),
            dest("api-data", Some("/var/lib/telltale-test/secrets/t"), None),
            dest("api-none", None, None),
            dest("file", Some("/etc/telltale/ntfy-token"), None),
            dest("overridden", Some("/etc/telltale/b"), None),
            bot("api-bot", "/etc/telltale/bot-token"),
            bot("api-bot-ok", "/run/secrets/bot-token"),
        ];
        let r = refused(&cfg, &own);
        let mut names: Vec<&str> = r.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["api-bot", "api-mail", "api-out", "overridden"]);
        assert!(r["api-out"].contains("`token_file`"), "{r:?}");
        assert!(r["api-mail"].contains("`password_file`"), "{r:?}");
        assert!(r["api-bot"].contains("`bot_token_file`"), "{r:?}");
        assert!(r["api-out"].contains("/run/secrets/"), "{r:?}");

        // Worked out once per configuration; each refusal reported once.
        let mut s = Refusals::default();
        let a = Arc::new(cfg.clone());
        assert!(s.stale(&a));
        let fresh = s.take(&a, Some(r.clone()));
        assert_eq!(fresh.len(), 4);
        assert!(!s.stale(&a));
        assert!(s.reason("api-out").is_some() && s.reason("file").is_none());
        let b = Arc::new(cfg.clone());
        assert!(s.stale(&b), "a new configuration is looked at again");
        assert!(
            s.update(&b, r.clone()).is_empty(),
            "the same refusals aren't logged again"
        );
        assert!(
            s.update(&b, HashMap::new()).is_empty(),
            "nothing to log when a refusal goes away"
        );
        assert!(s.reason("api-out").is_none(), "saved again: sent again");

        // Fails closed: when the check can't run, no destination with a credential file goes
        // out (whatever the last configuration's answer was), the rest do, and the configuration
        // is checked again next time; an answer then replaces the stopgap.
        let third = Arc::new(cfg);
        assert!(
            s.take(&third, None).is_empty(),
            "nothing per destination to log"
        );
        assert!(s.failing);
        for name in [
            "api-out",
            "api-mail",
            "api-ok",
            "api-data",
            "api-bot-ok",
            "file",
            "overridden",
        ] {
            assert_eq!(s.reason(name), Some(UNCHECKED), "{name}");
        }
        assert_eq!(s.reason("api-none"), None);
        assert!(s.stale(&third), "looked at again at the next check");
        let fresh = s.take(&third, Some(r));
        assert!(!s.failing);
        assert_eq!(fresh.len(), 4, "the real answer is logged");
        assert_eq!(s.reason("api-ok"), None);
        assert!(!s.stale(&third));
    }

    /// REQ: OBS-010, API-002, OPS-011 (ADR-179, ADR-209) — every credential file an alert
    /// destination of any kind can name is guarded at each place that lists them: the API's
    /// administrator rule (`credential_fields`) and folder rule (`credential_place`), the check
    /// before sending (`refused`), its fail-closed stand-in when that check can't run
    /// (`Refusals::take`), and the support package's table, which keeps the destination's other
    /// secrets out too. Each of those places reads the one declared list of a destination's fields
    /// (`telltale_config::alert_fields`), which a test in `telltale-config` holds to the schema's
    /// fields; the table of kinds here is held to the schema's kinds and to that list's credential
    /// files, so a new kind or credential file fails this test until it is placed in it.
    #[test]
    #[allow(clippy::too_many_lines)] // one table, checked at every place that lists the fields
    fn obs_010_every_alert_credential_field_is_guarded() {
        use serde_json::Value;
        use telltale_support::classify::{Class, class_of};

        /// Every string under an `enum` or a `const` in `v`.
        fn words(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    for (k, x) in m {
                        match (k.as_str(), x) {
                            ("enum", Value::Array(a)) => {
                                out.extend(a.iter().filter_map(Value::as_str).map(str::to_owned));
                            }
                            ("const", Value::String(s)) => out.push(s.clone()),
                            _ => words(x, out),
                        }
                    }
                }
                Value::Array(a) => a.iter().for_each(|x| words(x, out)),
                _ => {}
            }
        }

        // Each kind with the credential files it reads (the node sends what they hold).
        let kinds: &[(&str, &[&str])] = &[
            ("webhook", &[]),
            ("ntfy", &["token_file"]),
            ("gotify", &["token_file"]),
            ("telegram", &["bot_token_file"]),
            ("slack", &[]),
            ("email", &["password_file"]),
        ];
        // A destination's other secrets, which the support package leaves out: they are read, with
        // every other field's classification, from the one declared list (`alert_fields`), which a
        // test in `telltale-config` holds to the type's schema.
        let secrets: Vec<&str> = telltale_config::alert_fields::ALERT_FIELDS
            .iter()
            .filter(|f| f.support == telltale_config::alert_fields::Support::Secret)
            .map(|f| f.name)
            .collect();

        let schema = serde_json::to_value(telltale_config::json_schema()).unwrap();
        let defs = schema
            .get("$defs")
            .or_else(|| schema.get("definitions"))
            .unwrap();
        let mut in_schema = Vec::new();
        words(&defs["AlertKind"], &mut in_schema);
        in_schema.sort_unstable();
        let mut here: Vec<&str> = kinds.iter().map(|(k, _)| *k).collect();
        here.sort_unstable();
        assert_eq!(
            in_schema, here,
            "every kind of destination is in this table"
        );
        let credentials: HashSet<&str> =
            kinds.iter().flat_map(|(_, f)| f.iter().copied()).collect();
        // The files the kinds read are exactly the fields the declared list says name a credential
        // file: a field added there is a field this test has to know a kind reads.
        let declared: HashSet<&str> =
            telltale_config::alert_fields::credential_file_names().collect();
        assert_eq!(
            credentials, declared,
            "every credential file is read by a kind in this table, and by no field the list does not name"
        );

        let data_dir = "/var/lib/telltale-test";
        let config = |d: Value| {
            let mut cfg = Config::default();
            cfg.node.data_dir = telltale_config::SafeString::new(data_dir).unwrap();
            cfg.alerts.destination = vec![serde_json::from_value(d).unwrap()];
            cfg
        };
        for (kind, files) in kinds {
            // Without a credential file: none of the guards holds it.
            let plain = serde_json::json!({ "name": "d", "type": kind });
            assert!(
                crate::api_backend::credential_fields(&plain).is_empty(),
                "{kind}"
            );
            let cfg = config(plain);
            assert!(refused(&cfg, &[]).is_empty(), "{kind}");
            let mut s = Refusals::default();
            s.take(&Arc::new(cfg), None);
            assert_eq!(s.reason("d"), None, "{kind}");

            for field in *files {
                let at = format!("{kind}.{field}");
                let mut d = serde_json::json!({ "name": "d", "type": kind });
                d[*field] = "/etc/telltale/secret".into();
                // The API: only an administrator sets it, and only in a folder for secrets.
                assert!(
                    crate::api_backend::credential_fields(&d).contains(field),
                    "{at}: credential_fields"
                );
                let outside = serde_json::from_value(d.clone()).unwrap();
                let p = crate::api_backend::credential_place(&outside, data_dir).unwrap_err();
                assert!(
                    p.detail.contains(&format!("`{field}`")),
                    "{at}: credential_place: {}",
                    p.detail
                );
                // Before sending: a file outside those folders isn't read or sent to.
                let r = refused(&config(d.clone()), &[]);
                assert!(
                    r.get("d")
                        .is_some_and(|why| why.contains(&format!("`{field}`"))),
                    "{at}: refused: {r:?}"
                );
                // When that check can't run, it isn't sent either, wherever the file is.
                d[*field] = "/run/secrets/secret".into();
                let cfg = config(d);
                assert!(
                    refused(&cfg, &[]).is_empty(),
                    "{at}: in a folder for secrets"
                );
                let mut s = Refusals::default();
                s.take(&Arc::new(cfg), None);
                assert_eq!(s.reason("d"), Some(UNCHECKED), "{at}: Refusals::take");
                // The support package: a path, redacted, never shown as it is.
                assert!(
                    matches!(
                        class_of(&format!("alerts.destination[].{field}")),
                        Some(Class::Scan | Class::Secret)
                    ),
                    "{at}: the support package's table"
                );
            }
        }
        for field in secrets {
            assert_eq!(
                class_of(&format!("alerts.destination[].{field}")),
                Some(Class::Secret),
                "{field}: the support package's table"
            );
        }
    }

    /// REQ: CLU-013 — `rollout_failed` goes out once per failed version; `cluster_pinned` fires
    /// while pinned (after its `for_secs`) and resolves when unpinned.
    #[test]
    fn clu_013_rollout_failed_and_cluster_pinned() {
        use telltale_api::model::{ClusterPin, ClusterRollout, ClusterView, RolloutFailure};
        let view = |r: Option<ClusterRollout>| ClusterView {
            enabled: true,
            cluster_id: None,
            name: None,
            this_node: None,
            newest_config_seq: 0,
            healthy: true,
            checks: Vec::new(),
            nodes: Vec::new(),
            events: Vec::new(),
            authority: None,
            conflicts: Vec::new(),
            failover: None,
            source: None,
            rollout: r,
            host: None,
        };
        let pinned = |failed: &str| ClusterRollout {
            stage: "pinned".into(),
            pinned: Some(ClusterPin {
                to: "1.6".into(),
                since: "2026-10-10T12:00:00Z".into(),
                by: "the guard".into(),
                reason: "SERVFAIL 28%".into(),
                ..ClusterPin::default()
            }),
            last_failure: Some(RolloutFailure {
                version: failed.into(),
                reason: "SERVFAIL 28%".into(),
                at: "2026-10-10T12:00:00Z".into(),
            }),
            ..ClusterRollout::default()
        };
        let rules = vec![
            rule(AlertWhen::RolloutFailed, 0),
            rule(AlertWhen::ClusterPinned, 60),
        ];
        let seen = |r: Option<ClusterRollout>| -> Vec<Observed> {
            let b = Stub {
                view: view(r),
                probes: Vec::new(),
                findings: Vec::new(),
                reads: StubReads::default(),
            };
            rules
                .iter()
                .map(|x| {
                    observe(
                        &b,
                        x,
                        1000,
                        &[],
                        &Paused::default(),
                        &std::cell::OnceCell::default(),
                    )
                })
                .collect()
        };
        let mut e = Engine::default();
        let first = e.step(0, &rules, &seen(Some(pinned("1.7"))));
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(
            first[0].summary.contains("version 1.7") && first[0].summary.contains("SERVFAIL 28%")
        );
        // Still pinned a minute later: the pin alert fires; the failure isn't sent again.
        let later = e.step(60, &rules, &seen(Some(pinned("1.7"))));
        assert_eq!(later.len(), 1, "{later:?}");
        assert_eq!(
            (later[0].rule, later[0].subject.as_str(), later[0].firing),
            (1, "cluster", true)
        );
        assert!(later[0].summary.contains("pinned to version 1.6"));
        // Unpinned: the pin alert resolves. A later failure of another version goes out.
        let cleared = e.step(120, &rules, &seen(None));
        assert_eq!(cleared.len(), 1);
        assert!(!cleared[0].firing);
        let again = e.step(180, &rules, &seen(Some(pinned("1.9"))));
        assert!(
            again.iter().any(|n| n.rule == 0 && n.subject == "1.9"),
            "{again:?}"
        );
    }

    // ---- ADR-278: the kinds `group_on_backup` and `upstream_group_down` ----

    use telltale_api::health_overview::CodedParam;
    use telltale_api::model::{HealthReason, UpstreamInfo};

    /// A regular member of `group`.
    fn member(name: &str, breaker: &str, group: &str) -> UpstreamInfo {
        UpstreamInfo {
            id: 1,
            name: name.into(),
            endpoint: format!("udp://{name}"),
            groups: vec![group.to_owned()],
            backup_groups: Vec::new(),
            breaker: breaker.into(),
            requests: 0,
            failures: 0,
            failures_by_kind: telltale_api::model::FailureKinds::default(),
            latency_ewma_ms: 0.0,
        }
    }

    /// A backup of `group`, a member of none.
    fn backup(name: &str, breaker: &str, group: &str) -> UpstreamInfo {
        UpstreamInfo {
            groups: Vec::new(),
            backup_groups: vec![group.to_owned()],
            ..member(name, breaker, group)
        }
    }

    /// The reasons a node with `ups` raises, worked out by the code the Health page uses, as the
    /// cluster's health lists them (`node`: the label a cluster gives them; `None`: a node on its
    /// own).
    fn reasons_of(ups: &[UpstreamInfo], node: Option<&str>) -> Vec<HealthReason> {
        let l = crate::health::Local {
            serving: true,
            upstreams: ups,
            recent: &[],
            lists: None,
            disk_used_percent: None,
            probes: &[],
            cert_warn_days: 14,
            kubernetes_stale_s: None,
            kubernetes_missing_s: None,
            history: None,
            unrouted_without_upstream: false,
            stored_refused: None,
            query_log: None,
        };
        crate::health::local_reasons(&l)
            .into_iter()
            .map(|mut r| {
                r.node = node.map(str::to_owned);
                r
            })
            .collect()
    }

    /// A reason as a node on any build may send it.
    fn reason_from(
        code: &str,
        node: Option<&str>,
        params: &[(&str, CodedParam)],
        summary: &str,
    ) -> HealthReason {
        HealthReason {
            level: "degraded".into(),
            code: code.into(),
            summary: summary.into(),
            params: params
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
            node: node.map(str::to_owned),
            link: None,
        }
    }

    fn plain_view() -> telltale_api::model::ClusterView {
        telltale_api::model::ClusterView {
            enabled: false,
            cluster_id: None,
            name: None,
            this_node: None,
            newest_config_seq: 0,
            healthy: true,
            checks: Vec::new(),
            nodes: Vec::new(),
            events: Vec::new(),
            authority: None,
            conflicts: Vec::new(),
            failover: None,
            source: None,
            host: None,
            rollout: None,
        }
    }

    /// A node on its own with these upstreams, whose health lists what they raise.
    fn alone(ups: Vec<UpstreamInfo>) -> Stub {
        let reasons = reasons_of(&ups, None);
        Stub {
            view: plain_view(),
            probes: Vec::new(),
            findings: Vec::new(),
            reads: StubReads {
                upstreams: ups,
                reasons,
                ..StubReads::default()
            },
        }
    }

    /// A cluster whose health lists exactly `reasons` (and whose own upstreams are `ups`).
    fn cluster_saying(reasons: Vec<HealthReason>, ups: Vec<UpstreamInfo>) -> Stub {
        Stub {
            view: plain_view(),
            probes: Vec::new(),
            findings: Vec::new(),
            reads: StubReads {
                upstreams: ups,
                reasons,
                ..StubReads::default()
            },
        }
    }

    /// One round of `rules` over `b`, as `run` makes it: one memo of the health for all of them.
    fn round(b: &Stub, rules: &[AlertRule], paused: &Paused) -> Vec<Observed> {
        let health = std::cell::OnceCell::new();
        rules
            .iter()
            .map(|r| observe(b, r, 1000, &[], paused, &health))
            .collect()
    }

    /// A round at `at`, taken through the engine.
    fn play(e: &mut Engine, at: u64, rules: &[AlertRule], b: &Stub) -> Vec<Notice> {
        let paused = Paused::default();
        e.step_with(at, rules, &round(b, rules, &paused), &paused)
    }

    fn names(o: &Observed) -> Vec<&str> {
        o.iter().map(|(s, _)| s.as_str()).collect()
    }

    const ON_BACKUP: &str = "group default is running on its backup cloudflare: every regular member is benched (quad9)";

    /// REQ: OBS-010, UPS-013 (ADR-278) — `group_on_backup` goes out once the group has run on its
    /// backup for `for_secs`, says what the Health page says, and resolves when a member closes.
    #[test]
    fn obs_010_group_on_backup_alerts_after_for_and_resolves_when_a_member_closes() {
        let rules = [rule(AlertWhen::GroupOnBackup, 60)];
        let on_backup = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let healthy = alone(vec![
            member("quad9", "closed", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let mut e = Engine::default();
        assert!(play(&mut e, 1000, &rules, &on_backup).is_empty(), "not yet");
        assert!(
            play(&mut e, 1030, &rules, &on_backup).is_empty(),
            "still not"
        );
        let fired = |firing: bool| Notice {
            rule: 0,
            subject: "this node|default".into(),
            summary: ON_BACKUP.into(),
            firing,
        };
        assert_eq!(play(&mut e, 1060, &rules, &on_backup), vec![fired(true)]);
        assert!(play(&mut e, 1090, &rules, &on_backup).is_empty(), "once");
        assert_eq!(play(&mut e, 1120, &rules, &healthy), vec![fired(false)]);
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a group without a backup whose only member is benched
    /// raises `upstream_group_down` and not `group_on_backup`; `upstream_down` still names the
    /// member: the two messages are both kept.
    #[test]
    fn obs_010_upstream_group_down_for_a_sole_member_with_no_backup() {
        let b = alone(vec![member("quad9", "open", "default")]);
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(o[0], Observed::new(), "no backup answers");
        assert_eq!(
            o[1],
            [(
                "this node|default".to_owned(),
                "no upstream in group default is answering (quad9): its devices' lookups fail"
                    .to_owned()
            )]
        );
        assert_eq!(
            names(&o[2]),
            ["quad9"],
            "the member is still an upstream_down"
        );
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a group on its backup that loses the backup too: the first
    /// alert resolves at once and the second goes out after its own `for_secs`.
    #[test]
    fn obs_010_group_on_backup_becomes_upstream_group_down_when_the_backup_is_benched_too() {
        let rules = [
            rule(AlertWhen::GroupOnBackup, 60),
            rule(AlertWhen::UpstreamGroupDown, 60),
        ];
        let on_backup = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let all_down = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "open", "default"),
        ]);
        let mut e = Engine::default();
        assert_eq!(play(&mut e, 1000, &rules, &on_backup), Vec::<Notice>::new());
        let n = play(&mut e, 1060, &rules, &on_backup);
        assert_eq!((n.len(), n[0].rule, n[0].firing), (1, 0, true));
        // The backup goes too: the first resolves now, the second has not waited yet.
        let n = play(&mut e, 1090, &rules, &all_down);
        assert_eq!(n.len(), 1, "{n:?}");
        assert_eq!((n[0].rule, n[0].firing), (0, false), "{n:?}");
        assert_eq!(n[0].summary, ON_BACKUP, "the text it went out with");
        assert!(
            play(&mut e, 1120, &rules, &all_down).is_empty(),
            "30 s of 60"
        );
        let n = play(&mut e, 1150, &rules, &all_down);
        assert_eq!(n.len(), 1, "{n:?}");
        assert_eq!((n[0].rule, n[0].firing), (1, true), "{n:?}");
        assert_eq!(n[0].subject, "this node|default");
        assert_eq!(
            n[0].summary,
            "no upstream in group default is answering (quad9, cloudflare): its devices' lookups fail"
        );
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a group of two members on its backup raises
    /// `group_on_backup` once for the group and `upstream_down` for each member that is down: the
    /// kinds add to each other, as the monitoring guide says ("a group on its backup also raises
    /// `upstream_down` for the member that is down"), and `upstream_down` skips none of them.
    #[test]
    fn obs_010_a_group_on_its_backup_still_raises_upstream_down_for_each_member_that_is_down() {
        let b = alone(vec![
            member("quad9", "open", "default"),
            member("adguard", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(
            names(&o[0]),
            ["this node|default"],
            "once for the group: {o:?}"
        );
        assert_eq!(
            names(&o[1]),
            ["quad9", "adguard"],
            "each member that is down: {o:?}"
        );
        // Taken through the engine, the group's message and the two members' go out together.
        let mut e = Engine::default();
        let n = play(&mut e, 1000, &rules, &b);
        let sent: Vec<(usize, &str, bool)> = n
            .iter()
            .map(|n| (n.rule, n.subject.as_str(), n.firing))
            .collect();
        assert_eq!(
            sent,
            [
                (0, "this node|default", true),
                (1, "quad9", true),
                (1, "adguard", true)
            ]
        );
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a group with a member that still answers raises neither
    /// kind: the benched member is an `upstream_down` and nothing more.
    #[test]
    fn obs_010_a_group_with_a_closed_member_raises_neither() {
        let b = alone(vec![
            member("quad9", "open", "default"),
            member("cloudflare", "closed", "default"),
            backup("pub", "closed", "default"),
        ]);
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(o[0], Observed::new());
        assert_eq!(o[1], Observed::new());
        assert_eq!(names(&o[2]), ["quad9"]);
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a backup that is benched while the members answer is
    /// only an `upstream_down`: knowing it before it is needed is what that kind is for.
    #[test]
    fn obs_010_a_benched_backup_with_an_answering_member_raises_only_upstream_down() {
        let b = alone(vec![
            member("quad9", "closed", "default"),
            backup("pub", "open", "default"),
        ]);
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(o[0], Observed::new());
        assert_eq!(o[1], Observed::new());
        assert_eq!(names(&o[2]), ["pub"]);
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a condition that clears for one round starts the wait
    /// again: a member that flaps faster than `for_secs` never sends a message.
    #[test]
    fn obs_010_group_alerts_start_over_when_the_condition_clears_for_one_round() {
        let rules = [rule(AlertWhen::GroupOnBackup, 60)];
        let on_backup = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let healthy = alone(vec![
            member("quad9", "closed", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let mut e = Engine::default();
        assert_eq!(play(&mut e, 1000, &rules, &on_backup), Vec::<Notice>::new());
        assert_eq!(play(&mut e, 1030, &rules, &on_backup), Vec::<Notice>::new());
        assert!(
            play(&mut e, 1045, &rules, &healthy).is_empty(),
            "cleared once"
        );
        assert!(
            play(&mut e, 1075, &rules, &on_backup).is_empty(),
            "the wait begins again"
        );
        assert!(
            play(&mut e, 1105, &rules, &on_backup).is_empty(),
            "30 s of 60"
        );
        assert_eq!(
            play(&mut e, 1135, &rules, &on_backup).len(),
            1,
            "60 s from 1075"
        );
    }

    /// REQ: OBS-010, UPS-013 (ADR-278) — a member that is half-open counts as benched, as it does
    /// in the Health page, so the moments its breaker is probed don't resolve the alert (and
    /// start the wait again); `upstream_down` still follows the open state only.
    #[test]
    fn obs_010_half_open_counts_as_benched_for_the_group_alerts() {
        let rules = [
            rule(AlertWhen::GroupOnBackup, 60),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let open = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let probing = alone(vec![
            member("quad9", "half_open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let o = round(&probing, &rules, &Paused::default());
        assert_eq!(o[0].len(), 1, "benched while probed: {o:?}");
        assert_eq!(o[1], Observed::new(), "upstream_down follows `open` only");
        let mut e = Engine::default();
        assert_eq!(play(&mut e, 1000, &rules[..1], &open), Vec::<Notice>::new());
        assert!(
            play(&mut e, 1030, &rules[..1], &probing).is_empty(),
            "no reset"
        );
        let n = play(&mut e, 1060, &rules[..1], &open);
        assert_eq!(n.len(), 1, "fires 60 s after the first round: {n:?}");
    }

    /// REQ: OPS-010 (ADR-118, ADR-278) — a node in maintenance raises no group alert, and one that
    /// was firing resolves with "(maintenance)", as the other per-node kinds do.
    #[test]
    fn ops_010_group_alerts_skip_nodes_in_maintenance() {
        use telltale_api::model::{ClusterNode, ClusterView, NodeMaintenance};
        let node = |id: &str| ClusterNode {
            node_id: id.into(),
            site: id.into(),
            connected: true,
            up: true,
            ..ClusterNode::default()
        };
        let mut pi2 = node("pi2");
        pi2.maintenance = Some(NodeMaintenance {
            until: "2026-10-09T14:00:00Z".into(),
            reason: "SD card swap".into(),
            by: "alice".into(),
            seconds_left: 1800,
            ..NodeMaintenance::default()
        });
        let mut me = node("pi");
        me.this_node = true;
        let view = ClusterView {
            enabled: true,
            nodes: vec![me, pi2],
            ..plain_view()
        };
        let ups = [
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ];
        let b = cluster_saying(
            [Some("pi"), Some("pi2")]
                .into_iter()
                .flat_map(|n| reasons_of(&ups, n))
                .collect(),
            Vec::new(),
        );
        let rules = [rule(AlertWhen::GroupOnBackup, 0)];
        let quiet = Paused::default();
        let both = round(&b, &rules, &quiet);
        assert_eq!(names(&both[0]), ["pi|default", "pi2|default"]);
        let mut e = Engine::default();
        assert_eq!(e.step_with(1000, &rules, &both, &quiet).len(), 2);
        // pi2 enters maintenance: its alert resolves with the note, pi's stays.
        let paused = Paused::new(&view, None, "pi");
        let during = round(&b, &rules, &paused);
        assert_eq!(names(&during[0]), ["pi|default"]);
        let n = e.step_with(1030, &rules, &during, &paused);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(!n[0].firing && n[0].subject == "pi2|default", "{n:?}");
        assert!(n[0].summary.ends_with("(maintenance)"), "{n:?}");
    }

    /// REQ: OBS-010, CLU-002 (ADR-278) — in a cluster each node's group is its own alert, named by
    /// the node, and the message starts with the node.
    #[test]
    fn clu_002_two_nodes_on_backup_send_two_alerts() {
        let ups = [
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ];
        let mut reasons = reasons_of(&ups, Some("pi"));
        reasons.extend(reasons_of(&ups, Some("hall")));
        let b = cluster_saying(reasons, Vec::new());
        let o = round(&b, &[rule(AlertWhen::GroupOnBackup, 0)], &Paused::default());
        assert_eq!(
            o[0],
            [
                ("pi|default".to_owned(), format!("pi: {ON_BACKUP}")),
                ("hall|default".to_owned(), format!("hall: {ON_BACKUP}")),
            ]
        );
    }

    /// REQ: OBS-010, CLU-002 (ADR-278) — one node on its backup is one alert, about that node.
    #[test]
    fn clu_002_one_node_on_backup_alerts_for_that_node_only() {
        let bad = [
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ];
        let fine = [
            member("quad9", "closed", "default"),
            backup("cloudflare", "closed", "default"),
        ];
        let mut reasons = reasons_of(&fine, Some("pi"));
        reasons.extend(reasons_of(&bad, Some("hall")));
        let b = cluster_saying(reasons, Vec::new());
        let o = round(&b, &[rule(AlertWhen::GroupOnBackup, 0)], &Paused::default());
        assert_eq!(names(&o[0]), ["hall|default"]);
    }

    /// REQ: OBS-010 (ADR-278) — a reason from a node on another build may have no `group` or a
    /// `group` that is not a text: the subject names the reason's code in its place.
    #[test]
    fn obs_010_a_group_that_is_not_text_falls_back_to_the_code() {
        let b = cluster_saying(
            vec![
                reason_from(
                    "group_on_backup",
                    Some("pi"),
                    &[],
                    "a group is on its backup",
                ),
                reason_from(
                    "group_on_backup",
                    Some("hall"),
                    &[("group", CodedParam::Int(7))],
                    "a group is on its backup",
                ),
                reason_from(
                    "upstream_group_down",
                    None,
                    &[("group", CodedParam::Text("lan".into()))],
                    "nothing answers",
                ),
            ],
            Vec::new(),
        );
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(names(&o[0]), ["pi|group_on_backup", "hall|group_on_backup"]);
        assert_eq!(
            names(&o[1]),
            ["this node|lan"],
            "a node on its own: no node, no prefix"
        );
        assert_eq!(o[1][0].1, "nothing answers");
    }

    /// REQ: OBS-010 (ADR-278) — text and counts taken from other nodes are bounded: a node's name
    /// and a group's name at 100 characters each, a message at 300, and 64 reasons of a kind from
    /// one node (another node's are still read).
    #[test]
    fn obs_010_text_taken_from_other_nodes_is_bounded() {
        let long_node = "n".repeat(150);
        let long_group = "é".repeat(150);
        let summary = "ü".repeat(400);
        let one = reason_from(
            "group_on_backup",
            Some(long_node.as_str()),
            &[("group", CodedParam::Text(long_group))],
            &summary,
        );
        let o = round(
            &cluster_saying(vec![one], Vec::new()),
            &[rule(AlertWhen::GroupOnBackup, 0)],
            &Paused::default(),
        );
        let (subject, text) = &o[0][0];
        assert_eq!(subject.chars().count(), 100 + 1 + 100, "{subject}");
        assert_eq!(text.chars().count(), 300, "the whole message is cut");
        assert!(
            text.starts_with(&format!("{}: ", "n".repeat(100))),
            "{text}"
        );

        let many = |node: &str, count: usize| -> Vec<HealthReason> {
            (0..count)
                .map(|i| {
                    reason_from(
                        "group_on_backup",
                        Some(node),
                        &[("group", CodedParam::Text(format!("g{i}")))],
                        "on its backup",
                    )
                })
                .collect()
        };
        let mut reasons = many("pi", 70);
        reasons.extend(many("hall", 3));
        let o = round(
            &cluster_saying(reasons, Vec::new()),
            &[rule(AlertWhen::GroupOnBackup, 0)],
            &Paused::default(),
        );
        assert_eq!(o[0].len(), 64 + 3, "{}", o[0].len());
        assert_eq!(o[0][63].0, "pi|g63");
        assert_eq!(
            o[0][64].0, "hall|g0",
            "another node's reasons are still taken"
        );
    }

    /// REQ: OBS-010, CLU-004 (ADR-278) — the cluster's health is read once for a round that has a
    /// rule of either kind, however many, and not at all for a round that has none.
    #[test]
    fn obs_010_one_health_read_per_round_for_the_group_rules() {
        let b = alone(vec![
            member("quad9", "open", "default"),
            backup("cloudflare", "closed", "default"),
        ]);
        let reads = || {
            b.reads
                .health_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
            rule(AlertWhen::GroupOnBackup, 120),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(reads(), 1, "three rules, one read");
        assert_eq!(o[0].len(), 1, "and the answer is used: {o:?}");
        assert_eq!(o[2], o[0]);
        let others = [
            rule(AlertWhen::UpstreamDown, 0),
            rule(AlertWhen::Maintenance, 0),
            rule(AlertWhen::NodeDown, 0),
        ];
        round(&b, &others, &Paused::default());
        assert_eq!(reads(), 1, "a round without a group rule reads nothing");
        // A new round, a new read.
        round(&b, &rules[..1], &Paused::default());
        assert_eq!(reads(), 2);
    }

    /// REQ: OBS-010, API-002, FLT-004 (ADR-261, ADR-278) — the group alerts name groups and
    /// upstreams and never an address: an upstream whose address holds a login and a query key is not
    /// shown, in the subject or the text, while `upstream_down` still names it with them hidden.
    #[test]
    fn obs_010_group_alert_text_names_no_address() {
        let mut quad9 = member("quad9", "open", "default");
        quad9.endpoint = "https://u:SECRET4@dns.example/dns-query?key=SECRET5".into();
        let mut cf = backup("cloudflare", "closed", "default");
        cf.endpoint = "https://v:SECRET6@one.example/dns-query?key=SECRET7".into();
        let b = alone(vec![quad9, cf]);
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
            rule(AlertWhen::UpstreamDown, 0),
        ];
        let o = round(&b, &rules, &Paused::default());
        assert_eq!(o[0].len(), 1, "{o:?}");
        let text = format!("{:?}", o[0]);
        for secret in ["SECRET", "dns.example", "one.example", "https://", "key="] {
            assert!(!text.contains(secret), "`{secret}` in {text}");
        }
        // The same node, with the backup benched too.
        let mut quad9 = member("quad9", "open", "default");
        quad9.endpoint = "https://u:SECRET4@dns.example/dns-query?key=SECRET5".into();
        let mut cf = backup("cloudflare", "open", "default");
        cf.endpoint = "https://v:SECRET6@one.example/dns-query?key=SECRET7".into();
        let down = alone(vec![quad9, cf]);
        let o = round(&down, &rules, &Paused::default());
        assert_eq!(o[1].len(), 1, "{o:?}");
        let text = format!("{:?}", o[1]);
        for secret in ["SECRET", "dns.example", "one.example", "https://", "key="] {
            assert!(!text.contains(secret), "`{secret}` in {text}");
        }
        assert_eq!(o[2].len(), 2, "both open upstreams are named: {:?}", o[2]);
        assert!(
            o[2].iter()
                .all(|(_, s)| s.contains("dns.example") || s.contains("one.example")),
            "the upstream_down text still names the address, credentials hidden: {:?}",
            o[2]
        );
    }

    /// REQ: OBS-010 (ADR-278) — the text of both kinds reaches each kind of destination as it is
    /// written, with a name that holds `&`, `<`, `>` and `|`: JSON where the destination is JSON,
    /// a header or a body as plain text where it isn't, and Slack's escapes where Slack wants them.
    #[test]
    fn obs_010_group_alert_texts_render_as_written_for_every_destination() {
        let group = "a&b<c>|d";
        let cluster = cluster_saying(
            vec![
                reason_from(
                    "group_on_backup",
                    Some("pi"),
                    &[("group", CodedParam::Text(group.into()))],
                    "group a&b<c>|d is running on its backup x: every regular member is benched (y)",
                ),
                reason_from(
                    "upstream_group_down",
                    Some("pi"),
                    &[("group", CodedParam::Text(group.into()))],
                    "no upstream in group a&b<c>|d is answering (y, x): its devices' lookups fail",
                ),
            ],
            Vec::new(),
        );
        let rules = [
            rule(AlertWhen::GroupOnBackup, 0),
            rule(AlertWhen::UpstreamGroupDown, 0),
        ];
        let seen_by_rule = round(&cluster, &rules, &Paused::default());
        for seen in &seen_by_rule {
            assert_eq!(seen.len(), 1, "{seen_by_rule:?}");
            let (subject, summary) = seen[0].clone();
            assert_eq!(subject, "pi|a&b<c>|d");
            let notice = Notice {
                rule: 0,
                subject: subject.clone(),
                summary: summary.clone(),
                firing: true,
            };
            let title = "r: pi|a&b<c>|d";
            let (body, _, _) = render(&dest_of(AlertKind::Webhook), None, "r", &notice, "pi");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["subject"].as_str(), Some(subject.as_str()));
            assert_eq!(json["summary"].as_str(), Some(summary.as_str()));
            let (body, _, headers) = render(&dest_of(AlertKind::Ntfy), None, "r", &notice, "pi");
            assert_eq!(body, summary);
            assert!(
                headers.contains(&("Title".into(), title.into())),
                "{headers:?}"
            );
            let (body, _, _) = render(&dest_of(AlertKind::Gotify), None, "r", &notice, "pi");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["title"].as_str(), Some(title));
            assert_eq!(json["message"].as_str(), Some(summary.as_str()));
            let (body, _, _) = render(&dest_of(AlertKind::Telegram), None, "r", &notice, "pi");
            assert_eq!(body, format!("{title}\n{summary}"));
            let (body, _, _) = render(&dest_of(AlertKind::Email), None, "r", &notice, "pi");
            assert_eq!(body, summary);
            let (body, _, _) = render(&dest_of(AlertKind::Slack), None, "r", &notice, "pi");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            let slack = json["text"].as_str().unwrap();
            assert!(slack.starts_with("*r: pi|a&amp;b&lt;c&gt;|d*\n"), "{slack}");
            assert!(!slack[1..].contains('<'), "no markup from a name: {slack}");
        }
    }

    /// REQ: OBS-010 (ADR-278) — `upstream_down` is as it was: it follows this node's own upstreams
    /// whose breaker is open (not half-open, not the cluster's other nodes, and not what a group's
    /// state makes of it), and doesn't read the cluster's health.
    #[test]
    fn obs_010_upstream_down_still_follows_this_nodes_open_breakers() {
        let b = cluster_saying(
            // What the cluster's health says is another node's: it must not reach this rule.
            reasons_of(
                &[
                    member("elsewhere", "open", "lan"),
                    backup("elsewhere-b", "closed", "lan"),
                ],
                Some("hall"),
            ),
            vec![
                member("quad9", "open", "default"),
                member("probing", "half_open", "default"),
                member("fine", "closed", "other"),
                backup("pub", "open", "default"),
            ],
        );
        let o = round(&b, &[rule(AlertWhen::UpstreamDown, 0)], &Paused::default());
        assert_eq!(names(&o[0]), ["quad9", "pub"]);
        assert_eq!(
            b.reads
                .health_reads
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "not read for this kind"
        );
    }

    /// Every alert kind, with the name its rule is written with: an exhaustive match, so a kind
    /// added to `AlertWhen` doesn't compile until it is named here (REQ: OBS-010, ADR-278).
    fn kind_code(w: AlertWhen) -> &'static str {
        match w {
            AlertWhen::UpstreamDown => "upstream_down",
            AlertWhen::GroupOnBackup => "group_on_backup",
            AlertWhen::UpstreamGroupDown => "upstream_group_down",
            AlertWhen::NodeDown => "node_down",
            AlertWhen::ListFailing => "list_failing",
            AlertWhen::ListStale => "list_stale",
            AlertWhen::Anomaly => "anomaly",
            AlertWhen::ServfailRate => "servfail_rate",
            AlertWhen::UpdateAvailable => "update_available",
            AlertWhen::SyncLag => "sync_lag",
            AlertWhen::NewDevice => "new_device",
            AlertWhen::DiskFull => "disk_full",
            AlertWhen::PlanPending => "plan_pending",
            AlertWhen::SloBurn => "slo_burn",
            AlertWhen::ProbeFailing => "probe_failing",
            AlertWhen::CertExpiring => "cert_expiring",
            AlertWhen::Maintenance => "maintenance",
            AlertWhen::RolloutFailed => "rollout_failed",
            AlertWhen::ClusterPinned => "cluster_pinned",
            AlertWhen::ChattyLoop => "chatty_loop",
            AlertWhen::DrillReport => "drill_report",
        }
    }

    const ALL_KINDS: [AlertWhen; 21] = [
        AlertWhen::UpstreamDown,
        AlertWhen::GroupOnBackup,
        AlertWhen::UpstreamGroupDown,
        AlertWhen::NodeDown,
        AlertWhen::ListFailing,
        AlertWhen::ListStale,
        AlertWhen::Anomaly,
        AlertWhen::ServfailRate,
        AlertWhen::UpdateAvailable,
        AlertWhen::SyncLag,
        AlertWhen::NewDevice,
        AlertWhen::DiskFull,
        AlertWhen::PlanPending,
        AlertWhen::SloBurn,
        AlertWhen::ProbeFailing,
        AlertWhen::CertExpiring,
        AlertWhen::Maintenance,
        AlertWhen::RolloutFailed,
        AlertWhen::ClusterPinned,
        AlertWhen::ChattyLoop,
        AlertWhen::DrillReport,
    ];

    /// REQ: OBS-010 (ADR-278) — the list the drift guards walk is every kind there is, named as
    /// the rule writes it: the names in the configuration's schema are the same set.
    #[test]
    fn obs_010_the_drift_guards_know_every_alert_kind() {
        let mut from_type: Vec<String> = ALL_KINDS
            .iter()
            .map(|w| {
                let v = serde_json::to_value(w).unwrap();
                assert_eq!(v.as_str(), Some(kind_code(*w)), "{w:?}");
                kind_code(*w).to_owned()
            })
            .collect();
        from_type.sort();
        let schema = serde_json::to_value(telltale_config::json_schema()).unwrap();
        let mut in_schema: Vec<String> = schema
            .pointer("/$defs/AlertWhen/oneOf")
            .and_then(|v| v.as_array())
            .expect("the schema lists the alert kinds")
            .iter()
            .filter_map(|v| v.get("const").and_then(|c| c.as_str()).map(str::to_owned))
            .collect();
        in_schema.sort();
        assert_eq!(from_type, in_schema, "ALL_KINDS is every `AlertWhen`");
    }

    /// REQ: OBS-010, OBS-015 (ADR-278) — which alert kind follows each Health reason, or why none
    /// does. A reason the code raises that is in neither column fails the test below: someone
    /// decides, the way the group reasons were decided.
    const REASON_ALERTS: &[(&str, Option<AlertWhen>, &str)] = &[
        ("servfail_rate", Some(AlertWhen::ServfailRate), ""),
        (
            "rate_limited",
            None,
            "a device's own limit being reached: the counter and the Health page show it",
        ),
        ("disk_full", Some(AlertWhen::DiskFull), ""),
        (
            "upstream_group_down",
            Some(AlertWhen::UpstreamGroupDown),
            "",
        ),
        ("group_on_backup", Some(AlertWhen::GroupOnBackup), ""),
        (
            "no_default_upstream",
            None,
            "wanted later: a rule of its own",
        ),
        (
            "stored_settings_not_applied",
            None,
            "wanted later: a rule of its own",
        ),
        (
            "upstream_down",
            Some(AlertWhen::UpstreamDown),
            "covered, differs: the alert fires for every open breaker of this node's own upstreams, the reason leaves out an upstream a group reason covers, counts half-open and comes from every node",
        ),
        (
            "not_serving",
            None,
            "seen through `probe_failing` and `node_down`",
        ),
        ("probe_failing", Some(AlertWhen::ProbeFailing), ""),
        ("cert_expiring", Some(AlertWhen::CertExpiring), ""),
        (
            "cert_expired",
            Some(AlertWhen::CertExpiring),
            "the same kind: a negative number of days left",
        ),
        ("list_failing", Some(AlertWhen::ListFailing), ""),
        ("list_stale", Some(AlertWhen::ListStale), ""),
        (
            "kubernetes_stale",
            None,
            "wanted later; a Prometheus rule in the chart covers it",
        ),
        (
            "kubernetes_table_missing",
            None,
            "wanted later: a rule of its own",
        ),
        ("node_down", Some(AlertWhen::NodeDown), ""),
        ("sync_lag", Some(AlertWhen::SyncLag), ""),
        (
            "rollout_stuck",
            None,
            "wanted later: `rollout_failed` is a different condition",
        ),
        ("cluster_pinned", Some(AlertWhen::ClusterPinned), ""),
        ("slo_burn", Some(AlertWhen::SloBurn), ""),
        (
            "history_unavailable",
            None,
            "never severe; the history's own error counter shows it",
        ),
        ("site_differs", None, "wanted later: a rule of its own"),
        ("site_empty", None, "wanted later: a rule of its own"),
        (
            "query_log_failing",
            None,
            "never severe; the gauge `telltale_qlog_writer_failing` shows it, and the chart can alert on that",
        ),
        (
            "cluster_proxy_not_shared",
            None,
            "a choice written in the primary's file: the Health page shows it",
        ),
        (
            "filter_waiting_for_lists",
            None,
            "the lists whose download fails alert as `list_failing`",
        ),
    ];

    /// REQ: OBS-010, OBS-015 (ADR-278) — every Health reason has an alert kind or a reason why it
    /// has none. The reasons are the rows of the table of codes in the running guide, which
    /// `obs_040_the_reason_parameters_are_in_the_docs` holds to every code the build raises.
    #[test]
    fn obs_010_every_health_reason_has_an_alert_kind_or_a_reason_not_to() {
        let docs = include_str!("../../../docs/running/web-ui-api-and-agents.md")
            .split("**Reasons and their parameters.**")
            .nth(1)
            .expect("the running guide has the table of parameters");
        let mut in_docs: Vec<&str> = docs
            .lines()
            .skip_while(|l| !l.starts_with("| Code |"))
            .take_while(|l| l.starts_with('|'))
            .skip(2)
            .filter_map(|l| l.strip_prefix("| `")?.split_once("` |").map(|(c, _)| c))
            .collect();
        in_docs.sort_unstable();
        let mut decided: Vec<&str> = REASON_ALERTS.iter().map(|(c, ..)| *c).collect();
        decided.sort_unstable();
        assert_eq!(
            decided, in_docs,
            "every reason code is in REASON_ALERTS (an alert kind, or the reason it has none)"
        );
        let covered = REASON_ALERTS.iter().filter(|(_, k, _)| k.is_some()).count();
        assert_eq!((covered, REASON_ALERTS.len() - covered), (14, 13));
        for (code, kind, why) in REASON_ALERTS {
            match kind {
                Some(k) if kind_code(*k) == *code => {}
                Some(k) => assert!(
                    !why.is_empty(),
                    "`{code}` is covered by `{}`, which has another name: say how",
                    kind_code(*k)
                ),
                None => assert!(!why.is_empty(), "`{code}` has no kind: say why"),
            }
        }
        let differs = REASON_ALERTS
            .iter()
            .find(|(c, ..)| *c == "upstream_down")
            .unwrap();
        assert!(differs.2.starts_with("covered, differs"), "{differs:?}");
    }

    /// The kinds the form on the Alerts page doesn't offer, and why. The form offers every kind
    /// since the config-to-UI parity work (a kind with its own threshold label, such as
    /// `cert_expiring`, shows it); a kind that is left out later is listed here with the reason.
    const NOT_IN_PICKER: [(AlertWhen, &str); 0] = [];

    /// REQ: OBS-010, API-004 (ADR-278) — every alert kind is an option of the rule form on the
    /// Alerts page, or is listed with the reason it isn't (yet).
    #[test]
    fn obs_010_every_alert_kind_is_a_picker_option_or_listed_why_not() {
        let page = include_str!("../../../ui/src/pages/Alerts.svelte");
        let picker = page
            .split("const conditions = [")
            .nth(1)
            .and_then(|s| s.split("];").next())
            .expect("the page lists the kinds its form offers");
        for w in ALL_KINDS {
            let code = kind_code(w);
            let offered = picker.contains(&format!("'{code}'"));
            let listed = NOT_IN_PICKER.iter().any(|(k, _)| *k == w);
            assert!(
                offered != listed,
                "`{code}`: {}",
                if offered {
                    "it is offered, so it isn't one of NOT_IN_PICKER"
                } else {
                    "the form doesn't offer it and NOT_IN_PICKER doesn't say why"
                }
            );
        }
    }

    /// REQ: OBS-010 — Gotify's token is sent via the `X-Gotify-Key` header, never interpolated
    /// into a `?token=` query string.
    #[tokio::test]
    async fn obs_010_f07_gotify_sends_token_in_x_gotify_key_header() {
        let n = Notice {
            rule: 0,
            subject: "quad9".into(),
            summary: "quad9 is down".into(),
            firing: true,
        };
        let (_, _, h) = render(
            &dest_of(AlertKind::Gotify),
            Some("app&tok=1"),
            "upstreams",
            &n,
            "pi",
        );
        assert!(
            h.contains(&("X-Gotify-Key".into(), "app&tok=1".into())),
            "{h:?}"
        );

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("gotify-token");
        std::fs::write(&file, "app&tok=1\n").unwrap();
        let (api, got) = bot_api_fake("200 OK", r#"{"id":1}"#.to_owned()).await;
        let d = AlertDestination {
            url: telltale_config::SafeString::new(api.as_str()).unwrap(),
            token_file: Some(telltale_config::SafeString::new(file.to_str().unwrap()).unwrap()),
            ..dest_of(AlertKind::Gotify)
        };
        let client = telltale_filter::fetch::Client::new(
            Arc::new(telltale_filter::fetch::SystemResolver),
            &[],
        )
        .unwrap();
        deliver_with(&client, &d, "upstreams", &n, "pi", TELEGRAM_API)
            .await
            .unwrap();
        let (head, body) = tokio::time::timeout(Duration::from_secs(10), got)
            .await
            .unwrap()
            .unwrap();
        assert!(
            head.starts_with("POST /message HTTP/1.1\r\n"),
            "token must not be in query string: {head}"
        );
        assert!(!head.contains("?token="), "no query token: {head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("x-gotify-key: app&tok=1\r\n"),
            "missing X-Gotify-Key header: {head}"
        );
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["title"], "upstreams: quad9");
        assert_eq!(v["message"], "quad9 is down");
    }

    /// REQ: OBS-010 (ADR-209) — ntfy/Gotify `token_file` and Email `password_file` use the same
    /// bounded, non-blocking regular-file secret reader as Telegram's `bot_token_file`.
    #[tokio::test]
    async fn obs_010_f07_ntfy_gotify_and_email_secret_files_are_bounded_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big-secret");
        std::fs::write(&big, "S".repeat(5000)).unwrap();
        let client = telltale_filter::fetch::Client::new(
            Arc::new(telltale_filter::fetch::SystemResolver),
            &[],
        )
        .unwrap();
        let n = Notice {
            rule: 0,
            subject: "test".into(),
            summary: "a test".into(),
            firing: true,
        };
        let api = closed_api();
        for kind in [AlertKind::Ntfy, AlertKind::Gotify] {
            let d = AlertDestination {
                url: telltale_config::SafeString::new(api.as_str()).unwrap(),
                token_file: Some(telltale_config::SafeString::new(big.to_str().unwrap()).unwrap()),
                ..dest_of(kind)
            };
            let err = deliver_with(&client, &d, "Test", &n, "pi", TELEGRAM_API)
                .await
                .unwrap_err();
            assert!(
                err.contains("4096") && err.contains("token_file") && !err.contains("SSSS"),
                "{kind:?}: {err}"
            );
        }
        let mail = AlertDestination {
            kind: AlertKind::Email,
            url: telltale_config::SafeString::new("smtp+insecure://127.0.0.1:9").unwrap(),
            from: Some(telltale_config::SafeString::new("a@example.test").unwrap()),
            to: vec![telltale_config::SafeString::new("b@example.test").unwrap()],
            username: Some(telltale_config::SafeString::new("user").unwrap()),
            password_file: Some(telltale_config::SafeString::new(big.to_str().unwrap()).unwrap()),
            ..dest_of(AlertKind::Email)
        };
        let err = deliver_with(&client, &mail, "Test", &n, "pi", TELEGRAM_API)
            .await
            .unwrap_err();
        assert!(
            err.contains("4096") && err.contains("password_file") && !err.contains("SSSS"),
            "email: {err}"
        );

        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{CWD, FileType, Mode};
            let fifo = dir.path().join("fifo-secret");
            rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
            for path in [
                fifo.as_path(),
                std::path::Path::new("/dev/null"),
                dir.path(),
            ] {
                let p = telltale_config::SafeString::new(path.to_str().unwrap()).unwrap();
                let ntfy = AlertDestination {
                    url: telltale_config::SafeString::new(api.as_str()).unwrap(),
                    token_file: Some(p.clone()),
                    ..dest_of(AlertKind::Ntfy)
                };
                let err = tokio::time::timeout(
                    Duration::from_secs(5),
                    deliver_with(&client, &ntfy, "Test", &n, "pi", TELEGRAM_API),
                )
                .await
                .expect("must not block on non-regular file")
                .unwrap_err();
                assert!(err.contains("regular file"), "{}: {err}", path.display());

                let email = AlertDestination {
                    password_file: Some(p),
                    ..mail.clone()
                };
                let err = tokio::time::timeout(
                    Duration::from_secs(5),
                    deliver_with(&client, &email, "Test", &n, "pi", TELEGRAM_API),
                )
                .await
                .expect("must not block on non-regular file")
                .unwrap_err();
                assert!(err.contains("regular file"), "{}: {err}", path.display());
            }
        }
    }

    /// REQ: OBS-010, DOC-006 (ADR-278) — every alert kind has a row in the table of the Alerts
    /// section of the monitoring guide.
    #[test]
    fn obs_010_every_alert_kind_has_a_docs_row() {
        let section = include_str!("../../../docs/running/monitoring.md")
            .split("\n## Alerts\n")
            .nth(1)
            .and_then(|s| s.split("\n### ").next())
            .expect("the monitoring guide has an Alerts section");
        for w in ALL_KINDS {
            let row = format!("| `{}` |", kind_code(w));
            assert!(
                section.lines().any(|l| l.starts_with(&row)),
                "no row for `{}` in the Alerts table",
                kind_code(w)
            );
        }
    }
}
