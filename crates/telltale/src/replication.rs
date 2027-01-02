//! Config replication wiring (REQ: CLU-003, CLU-004, CLU-006; ADR-047).
//!
//! - The **primary** publishes a signed manifest naming its shared configuration and its
//!   newest filter snapshot whenever either changes.
//! - A **replica** follows: it fetches missing blobs, checks the merged configuration, installs
//!   the snapshot, records what it applied in `<data_dir>/cluster/applied.json`, and reloads.
//!   Once a replica has synced, its configuration is its own node-local sections plus the
//!   primary's shared ones, it stops downloading lists (the primary compiles them), and it
//!   keeps serving the last applied version whatever happens to the primary.
//!
//! None of this is on the query path, and a failure here never stops DNS (rule 5).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use telltale_cluster::net::{BlobSource, Cluster};
use telltale_cluster::node::{self, Role};
use telltale_cluster::sync::{
    BlobRef, BlobStore, ClusterManifest, FilterRef, PinInfo, Signed, blob_ref, hash,
};
use telltale_config::Config;
use telltale_config::shared::shared_part;
use telltale_filter::snapshot::{MANIFEST, Manifest};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{error, info, warn};

use crate::http::Sources;
use crate::lists::Publisher;
use crate::rollout;

/// How often the primary looks for a changed configuration or snapshot.
const PUBLISH_EVERY: Duration = Duration::from_millis(500);
/// How long a follower waits to check its stored settings again after a failure (ADR-338).
const CLEAN_UP_RETRY: Duration = Duration::from_secs(5);
const APPLIED: &str = "applied.json";
const PUBLISHED: &str = "published.json";

fn data_dir(cfg: &Config) -> &Path {
    Path::new(cfg.node.data_dir.as_str())
}

/// This node's cluster identity, if it's in a cluster.
fn identity(cfg: &Config) -> Option<node::Identity> {
    node::Identity::load(data_dir(cfg)).ok().flatten()
}

/// The last manifest this node applied as a replica (kept after a promotion: a promoted node
/// builds on it).
pub(crate) fn last_applied(cfg: &Config) -> Option<ClusterManifest> {
    last_applied_in(data_dir(cfg))
}

/// [`last_applied`], from the data directory.
pub(crate) fn last_applied_in(data_dir: &Path) -> Option<ClusterManifest> {
    let dir = node::dir_of(data_dir);
    serde_json::from_slice(&std::fs::read(dir.join(APPLIED)).ok()?).ok()
}

/// The manifest this node follows: a synced replica's, or an emergency primary's (ADR-048: it
/// keeps the last authoritative version). `None` for a standalone node or a regular primary.
pub(crate) fn applied(cfg: &Config) -> Option<ClusterManifest> {
    match identity(cfg)?.meta.role {
        Some(node::Role::Primary) => None,
        _ => last_applied(cfg),
    }
}

/// Whether this node takes its configuration and lists from the primary.
pub(crate) fn follows_primary(cfg: &Config) -> bool {
    applied(cfg).is_some()
}

/// The effective configuration for `file` (the config files + environment), by role:
/// - standalone: the files plus what the UI/API stored (ADR-040);
/// - replica or emergency primary that has synced: its node-local sections plus the cluster's
///   shared ones (ADR-047);
/// - primary: its own files plus UI/API entries, except a primary promoted from replica (not
///   the Git-managed source itself), which builds on the last cluster version it applied so the
///   cluster's configuration carries on (ADR-051).
///
/// REQ: UPS-011, CLU-003 (ADR-251) — this is what the node RUNS: a plugin upstream that came with
/// another node's version is left out of it unless the node allows it ([`withhold`]). What the
/// node publishes is [`effective_and_received`]'s second part.
pub(crate) fn effective(file: &Config) -> Config {
    effective_and_received(file).0
}

/// REQ: UPS-011, CLU-003 (ADR-251) — [`effective`], and the shared part of the configuration as
/// the node received it when that differs from what it runs (`None`: they are the same). The
/// gate decides what a node runs, never what it publishes: a replica promoted to primary keeps
/// publishing the plugin upstreams (and the groups and routes that named them) of the version it
/// inherited, as an emergency primary does, whether or not it runs them.
pub(crate) fn effective_and_received(file: &Config) -> (Config, Option<serde_json::Value>) {
    let (run, notes) = effective_received_checked(file);
    (run, notes.received)
}

/// REQ: OBS-015, UPS-011, CLU-003 (ADR-251, ADR-280) — what a read of the config files says about
/// the configuration it made, besides the configuration: the shared part of it as the node received
/// it (see [`Running`](crate::http::Running)), and whether the merge of the files with the settings
/// saved from the web UI or API was refused. It is one value so that the two go in together:
/// [`Sources::set_running_checked`], the one function the start-up and every reload put the running
/// configuration in force with, takes it whole, and the refusal cannot be left out of the call.
/// `Default`: the files could not be read, so nothing was merged and nothing was refused.
#[derive(Debug, Default)]
pub(crate) struct LoadNotes {
    received: Option<serde_json::Value>,
    refused: Option<crate::managed::Refused>,
}

impl LoadNotes {
    /// The shared part as received, and the refusal, for the function that stores them.
    pub(crate) fn into_parts(self) -> (Option<serde_json::Value>, Option<crate::managed::Refused>) {
        (self.received, self.refused)
    }

    /// Notes with these two parts: what a test says a load found.
    #[cfg(test)]
    pub(crate) fn with(
        received: Option<serde_json::Value>,
        refused: Option<crate::managed::Refused>,
    ) -> Self {
        Self { received, refused }
    }
}

/// REQ: OBS-015 (ADR-280) — [`effective_and_received`], and what else the read says
/// ([`LoadNotes`]): whether the merge of the files with the settings saved from the web UI or API
/// was refused (the node runs without them, and the health reason `stored_settings_not_applied`
/// says so). Only the load and the reload of the running node read this: the pin's diff reads
/// [`unpinned`], which drops it.
pub(crate) fn effective_received_checked(file: &Config) -> (Config, LoadNotes) {
    let (received, foreign, refused) = received(file);
    let (run, shared) = withhold(file, received, foreign);
    // REQ: CLU-005, CLU-006 (ADR-317) — what a node with its own `[outbound]` publishes in its
    // place. A replica makes it too: a promotion publishes before its reload.
    let shared = with_cluster_outbound(file, &run, shared, true);
    note_cluster_proxy(file, &run);
    (
        run,
        LoadNotes {
            received: shared,
            refused,
        },
    )
}

/// REQ: OBS-015, UPS-011, CLU-003 (ADR-251, ADR-280) — what the load at start-up says besides the
/// configuration it made (the running configuration is the one the first read of the files made):
/// the same read of `own_files` as a reload makes, so a node that starts with a stored setting the
/// merge refuses says so from the start. `files_unread` (they could not be read, and the running
/// configuration stands in for them): nothing was merged, so nothing is said. It reads the stored
/// settings a second time; the first read made the configuration.
pub(crate) fn notes_at_start(own_files: &Config, files_unread: bool) -> LoadNotes {
    if files_unread {
        return LoadNotes::default();
    }
    effective_received_checked(own_files).1
}

/// REQ: CLU-013 — the configuration as received, before [`withhold`], and whether it is built on
/// another node's version (`true`: [`withhold`] holds it to the key), and whether the stored
/// settings were refused. That is `Some` only where the stored settings are merged (see
/// [`unpinned_origin`]): a pinned primary whose pinned version merges applies none, so it is
/// `None` there. A pinned primary serves the pinned version, whatever its own source says.
fn received(file: &Config) -> (Config, bool, Option<crate::managed::Refused>) {
    if let Some(id) = identity(file)
        && matches!(id.meta.role, Some(node::Role::Primary))
        && let Some(pm) = rollout::pinned_manifest(&node::dir_of(data_dir(file)))
    {
        match merged(file, &pm) {
            Ok(c) => {
                return (
                    crate::managed::apply_local_only(&c),
                    !shared_is_own(file),
                    None,
                );
            }
            Err(e) => {
                error!("the pinned cluster version doesn't merge with this node's settings: {e}");
            }
        }
    }
    unpinned_origin(file)
}

/// REQ: UPS-011, CLU-003 (ADR-251) — what `file`'s node runs of `received`, and the shared part of
/// `received` when that differs. A node whose configuration is its own (`foreign` is `false`: see
/// [`unpinned_origin`]) or that sets `[cluster] accept_shared_plugins` runs all of it. Any other
/// leaves out the plugin upstreams (`exec://`, `unix://`, or with `args`) that its own file doesn't
/// define identically, and what named them: the entries made through the API too, as the
/// reload merged them on the version as received. The rest of the configuration applies, and the
/// node says once per version which upstreams and route suffixes it left out.
fn withhold(file: &Config, received: Config, foreign: bool) -> (Config, Option<serde_json::Value>) {
    if !foreign {
        return (received, None);
    }
    let mut withheld_any = false;
    let mut run = if file.cluster.accept_shared_plugins {
        received.clone()
    } else {
        match telltale_config::shared::withhold_plugins(&received, file) {
            Ok((_, out)) if out.is_empty() => received.clone(),
            Ok((r, out)) => {
                warn_plugins_once(data_dir(file), version_in_use(file), &out);
                withheld_any = true;
                r
            }
            Err(e) => {
                error!(
                    "the plugin upstreams this node doesn't run can't be left out of its configuration ({e:?}); using this node's own configuration"
                );
                return (file.clone(), Some(shared_part(&received)));
            }
        }
    };
    // REQ: OBS-010, CLU-003 (T59.3, ADR-251, ADR-292) — withhold shared host-path / credential-file
    // telemetry sinks unless this node's own config file defines the identical sink.
    let (r, withheld_sinks) = telltale_config::shared::withhold_host_path_sinks(&run, file);
    if !withheld_sinks.is_empty() {
        warn!(
            sinks = ?withheld_sinks,
            "withheld shared telemetry sinks referencing host filesystem paths not defined in this node's own config"
        );
        withheld_any = true;
        run = r;
    }
    if withheld_any {
        (run, Some(shared_part(&received)))
    } else {
        (received, None)
    }
}

/// REQ: UPS-011, CLU-003 (ADR-251) — the (epoch, seq) of the cluster version the node's
/// configuration is built on: the one it pins, else the last it applied.
fn version_in_use(file: &Config) -> (u64, u64) {
    rollout::pinned_manifest(&node::dir_of(data_dir(file)))
        .or_else(|| last_applied(file))
        .map_or((0, 0), |m| (m.epoch, m.seq))
}

/// REQ: CLU-013 — [`effective`] as if the cluster weren't pinned.
pub(crate) fn unpinned(file: &Config) -> Config {
    unpinned_origin(file).0
}

/// REQ: CLU-013, CLU-005 (ADR-317) — what the primary would publish once unpinned (the pin's
/// diff compares it with the pinned version).
pub(crate) fn unpinned_shared(file: &Config) -> serde_json::Value {
    let run = unpinned(file);
    with_cluster_outbound(file, &run, None, false).unwrap_or_else(|| shared_part(&run))
}

/// The shared configuration kept in the blob store as `config`.
fn stored_shared(file: &Config, config: &BlobRef) -> Option<serde_json::Value> {
    let bytes = BlobStore::open(data_dir(file)).ok()?.read(config).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// REQ: CLU-005, CLU-013 (ADR-317) — the configuration of the newest version this node holds: the
/// last it applied as a replica, or the last it published to every node as primary, whichever is
/// later. A pinned publication and a canary that didn't pass don't count. Both are on disk
/// (`applied.json`, `versions.json` and their blobs), so it holds across a restart.
fn newest_held(file: &Config) -> Option<BlobRef> {
    let applied = last_applied(file).map(|m| ((m.epoch, m.seq), m.config));
    let published = rollout::Versions::load(&node::dir_of(data_dir(file)))
        .entries
        .into_iter()
        .rev()
        .find(rollout::VersionEntry::went_to_all)
        .map(|e| ((e.epoch, e.seq), e.config));
    applied
        .into_iter()
        .chain(published)
        .max_by_key(|(version, _)| *version)
        .map(|(_, config)| config)
}

/// The `[outbound] proxy` of a shared configuration.
fn proxy_of(shared: &serde_json::Value) -> Option<&serde_json::Value> {
    shared.get("outbound")?.get("proxy")
}

/// REQ: CLU-005, CLU-006 (ADR-317; GitHub issue #249) — the cluster's `[outbound]` as this node
/// last held it: of the version it pins (`use_pin`, a primary), else of the Git commit in use (a
/// primary with a Git source), else of [`newest_held`], whatever the config authority. `None`:
/// that version has none, or there is no version. An older one is never looked at, so a proxy the
/// cluster dropped or replaced doesn't come back. It holds the proxy's credentials as the rest of
/// a version does: never log it.
fn cluster_outbound(file: &Config, use_pin: bool) -> Option<serde_json::Value> {
    let id = identity(file)?;
    let primary = matches!(id.meta.role, Some(node::Role::Primary));
    let pin = (use_pin && primary)
        .then(|| rollout::pinned_manifest(&node::dir_of(data_dir(file))))
        .flatten();
    let shared = if let Some(pm) = pin {
        stored_shared(file, &pm.config)?
    } else if primary
        && file.cluster.git.is_some()
        && let Some(commit) = crate::gitsource::shared(file)
    {
        commit
    } else {
        stored_shared(file, &newest_held(file)?)?
    };
    let proxy = proxy_of(&shared)?.clone();
    Some(serde_json::json!({ "proxy": proxy }))
}

/// REQ: OBS-015 (ADR-317) — whether any version this node holds (applied or published) has a
/// cluster proxy: without one, `keep_cluster_proxy = false` takes nothing from anyone.
pub(crate) fn held_a_cluster_proxy(file: &Config) -> bool {
    let applied = last_applied(file).map(|m| m.config);
    let published = rollout::Versions::load(&node::dir_of(data_dir(file)))
        .entries
        .into_iter()
        .map(|e| e.config);
    applied
        .into_iter()
        .chain(published)
        .any(|c| stored_shared(file, &c).is_some_and(|s| proxy_of(&s).is_some()))
}

/// REQ: CLU-005, CLU-006 (ADR-317) — `received` (what [`withhold`] says this node publishes when
/// that isn't what it runs) with the cluster's `[outbound]` in it, on a node that keeps its own
/// (`node_only`) and `keep_cluster_proxy`. Any other node, and one that never received a cluster
/// proxy: `received` as it is.
fn with_cluster_outbound(
    file: &Config,
    run: &Config,
    received: Option<serde_json::Value>,
    use_pin: bool,
) -> Option<serde_json::Value> {
    if !run.outbound.node_only || !run.outbound.keeps_cluster_proxy() {
        return received;
    }
    let Some(theirs) = cluster_outbound(file, use_pin) else {
        return received;
    };
    let mut out = received.unwrap_or_else(|| shared_part(run));
    if let Some(sections) = out.as_object_mut() {
        sections.insert("outbound".to_owned(), theirs);
    }
    Some(out)
}

/// REQ: CLU-005, OBS-015 (ADR-317) — says, when a node is primary with
/// `keep_cluster_proxy = false`, that it publishes no `[outbound]`: once, and again when it comes
/// to be so after it wasn't. Kept per data directory, as [`say_once`] is.
fn note_cluster_proxy(file: &Config, run: &Config) {
    static SAID: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    let drops = run.outbound.drops_cluster_proxy()
        && identity(file).is_some_and(|id| matches!(id.meta.role, Some(node::Role::Primary)))
        && held_a_cluster_proxy(file);
    let mut said = SAID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !drops {
        said.remove(data_dir(file));
    } else if said.insert(data_dir(file).to_path_buf()) {
        warn!(
            "this node is primary and keeps its own [outbound] with keep_cluster_proxy = false: it publishes none, so nodes without their own [outbound] connect directly"
        );
    }
}

/// REQ: UPS-011, CLU-003 (ADR-251) — [`unpinned`], and whether it is built on a version that came
/// from another node (`true`) or on this node's own files, entries and Git source (`false`): the
/// plugin upstreams of the first are held to the key. A Git primary that has not fetched yet builds
/// on the last version the cluster published, which is another node's.
///
/// REQ: OBS-015 (ADR-280) — and `Some` when the one merge of the stored settings it makes was
/// refused. [`unpinned`] drops that: a read of the pin's diff never says anything about the node.
/// The stored settings are merged by a node outside a cluster, a primary on its own files (a first
/// primary, or one whose configuration authority is `gitops`), a promoted primary that carries on,
/// a replica that has applied no cluster version yet, and a node whose cluster version does not
/// merge with its own settings (it goes on with its own files). They are not merged by a replica
/// that applies a cluster version, nor by a primary with a Git source: those return `None`.
fn unpinned_origin(file: &Config) -> (Config, bool, Option<crate::managed::Refused>) {
    let Some(id) = identity(file) else {
        let (c, refused) = crate::managed::effective_checked(file, false);
        return (c, false, refused);
    };
    let base = last_applied(file);
    // REQ: CLU-003 (ADR-049) — a primary with a Git source uses the commit in use, else
    // (before its first fetch) the last version the cluster published.
    if file.cluster.git.is_some() && matches!(id.meta.role, Some(node::Role::Primary)) {
        if let Some(shared) = crate::gitsource::shared(file) {
            // REQ: UPS-011 (ADR-251) — the Git source is this primary's own: its plugin upstreams
            // run here as the files' do (ADR-180); other nodes run them only when they allow them.
            match telltale_config::shared::with_shared(file, &shared) {
                Ok(c) => return (crate::managed::apply_local_only(&c), false, None),
                Err(e) => {
                    error!("the Git commit in use doesn't merge with this node's settings: {e:?}");
                }
            }
        }
        if let Some(m) = &base
            && let Ok(c) = merged(file, m)
        {
            return (crate::managed::apply_local_only(&c), true, None);
        }
        return (crate::managed::apply_local_only(file), false, None);
    }
    let gitops_source = id.meta.config_authority == "gitops" && gitops_capable(file);
    let m = match id.meta.role {
        Some(node::Role::Primary) if gitops_source => None,
        Some(node::Role::Primary) => base.map(|m| (m, true)),
        _ => base.map(|m| (m, false)),
    };
    let Some((m, with_managed)) = m else {
        let (c, refused) = crate::managed::effective_checked(file, false);
        return (c, false, refused);
    };
    if with_managed {
        note_carried_on_once(
            data_dir(file),
            (m.epoch, m.seq),
            &telltale_config::shared::ignored_on_replica(file),
        );
    } else {
        warn_ignored_once(
            data_dir(file),
            &telltale_config::shared::ignored_on_replica(file),
        );
    }
    match merged(file, &m) {
        // A promoted primary carrying on: a refusal leaves it the files and the cluster version it
        // inherited (`c`), without the stored settings.
        Ok(c) if with_managed => {
            let (c, refused) = crate::managed::effective_checked(&c, true);
            (c, true, refused)
        }
        Ok(c) => (crate::managed::apply_local_only(&c), true, None),
        Err(e) => {
            error!(
                "cluster configuration seq {} unusable ({e}); using this node's own configuration",
                m.seq
            );
            let (c, refused) = crate::managed::effective_checked(file, false);
            (c, false, refused)
        }
    }
}

/// REQ: API-002, API-010, CLU-003 (ADR-040, ADR-051; GitHub issue #113) — what [`unpinned`] merges
/// the entries made through the API onto, when that isn't `file` alone: on a primary promoted from
/// replica (and not the Git-managed source itself), `file` plus the last cluster version it applied.
/// `None`: the files alone, or a node that doesn't apply those entries (a replica, a Git source).
/// The API checks a change against the same merge, so a change it accepts is one the reload
/// applies.
pub(crate) fn managed_base(file: &Config) -> Option<Config> {
    let id = identity(file)?;
    let promoted = matches!(id.meta.role, Some(node::Role::Primary))
        && file.cluster.git.is_none()
        && !(id.meta.config_authority == "gitops" && gitops_capable(file));
    if !promoted {
        return None;
    }
    merged(file, &last_applied(file)?).ok()
}

/// REQ: OPS-005, API-014 (ADR-280, ADR-287) — why this node applies none of the settings stored
/// from the web UI or the API, when it is a primary that doesn't (`None`: it merges them, or it is
/// not a primary: a replica is refused by the callers before this is asked). `pinned`: the cluster
/// is pinned to a version that merges, which a primary serves in place of its own; `git_source`: the
/// primary's configuration comes from Git. The order is the one [`received`] reads them in.
pub(crate) fn stored_not_applied(file: &Config) -> Option<&'static str> {
    let id = identity(file)?;
    if !matches!(id.meta.role, Some(node::Role::Primary)) {
        return None;
    }
    if let Some(pm) = rollout::pinned_manifest(&node::dir_of(data_dir(file)))
        && merged(file, &pm).is_ok()
    {
        return Some("pinned");
    }
    if file.cluster.git.is_some() {
        return Some("git_source");
    }
    None
}

/// What a node last said about the shared sections of its own configuration file (CLU-006).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Said {
    /// As a replica: the sections the cluster's primary replaces.
    Replica(Vec<String>),
    /// As a primary that carries on from the cluster version (epoch, seq) it applied as a
    /// replica: the sections of its file that aren't used (ADR-051, ADR-205).
    CarriedOn((u64, u64), Vec<String>),
}

/// REQ: CLU-006 (ADR-051, ADR-205; GitHub issue #121) — whether the node whose data directory is
/// `dir` has something new to say: every replicated change and every change made through the UI
/// or the API rebuilds the configuration, which would repeat it (2026-10-14 review). One memory
/// for both roles, so a role change says it again: a replica that warned, was promoted and
/// stepped down warns again, though its sections didn't change. Kept per data directory: one per
/// node (tests run several).
fn say_once(dir: &Path, now: Said) -> bool {
    static LAST: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, Said>>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.get(dir) == Some(&now) {
        return false;
    }
    last.insert(dir.to_path_buf(), now);
    true
}

/// REQ: CLU-006 — says which of this node's own shared settings the primary replaces, once per
/// set and role (see [`say_once`]). An empty set says nothing, but is remembered, so the warning
/// comes back when a section is set again.
fn warn_ignored_once(dir: &Path, ignored: &[String]) {
    if !say_once(dir, Said::Replica(ignored.to_vec())) || ignored.is_empty() {
        return;
    }
    warn!(
        sections = ?ignored,
        "this node's configuration file sets shared settings that the cluster's primary replaces; they're ignored (CLU-006)"
    );
}

/// REQ: CLU-006 (ADR-051, ADR-205) — says, once per version, set of sections and role (see
/// [`say_once`]), that the primary whose data directory is `dir` carries on from the cluster
/// version it applied as a replica (`version`), so the shared sections of its own configuration
/// file (`ignored`) aren't used: it was silent, and a node that had been a replica seemed to
/// ignore its own file.
fn note_carried_on_once(dir: &Path, version: (u64, u64), ignored: &[String]) {
    if !say_once(dir, Said::CarriedOn(version, ignored.to_vec())) {
        return;
    }
    let (epoch, seq) = version;
    if ignored.is_empty() {
        info!(
            epoch,
            seq,
            "this primary carries on from the cluster version it applied as a replica (ADR-051)"
        );
    } else {
        warn!(
            epoch,
            seq,
            sections = ?ignored,
            "this primary carries on from the cluster version it applied as a replica: the shared sections of its own configuration file aren't used (ADR-051); add, change, or remove entries through the UI or the API"
        );
    }
}

/// REQ: CLU-003 — `m`'s shared configuration merged with this node's own, as received (the plugin
/// upstreams in it included: what a node runs of it is [`withhold`]).
pub(crate) fn merged(file: &Config, m: &ClusterManifest) -> Result<Config, String> {
    let store = BlobStore::open(data_dir(file)).map_err(|e| e.to_string())?;
    let shared: serde_json::Value = serde_json::from_slice(&store.read(&m.config)?)
        .map_err(|e| format!("shared configuration: {e}"))?;
    let out = telltale_config::shared::with_shared(file, &shared).map_err(|errs| {
        errs.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    // REQ: OBS-010, CLU-006 (ADR-292) — this node's own event sinks that the primary's sink list
    // replaced: said once per set.
    warn_sinks_dropped_once(
        data_dir(file),
        &telltale_config::shared::dropped_local_sinks(file, &shared),
    );
    warn_anomaly_replaced_once(
        data_dir(file),
        &telltale_config::shared::replaced_local_anomaly(file, &shared),
    );
    Ok(out)
}

/// REQ: OBS-047, CLU-003 (ADR-305) — says, once per set of keys, which of this node's own
/// `[telemetry.anomaly]` keys (`disabled_kinds`, `volume_floor`) the primary's replaced. An empty
/// set says nothing, but is remembered.
fn warn_anomaly_replaced_once(dir: &Path, replaced: &[&'static str]) {
    static LAST: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, Vec<&'static str>>>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    {
        let mut last = LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.get(dir).is_some_and(|l| l == replaced) {
            return;
        }
        last.insert(dir.to_path_buf(), replaced.to_vec());
    }
    if replaced.is_empty() {
        return;
    }
    warn!(
        keys = ?replaced,
        "this node's configuration file sets [telemetry.anomaly] keys that the cluster's primary shares, so the primary's values are used here"
    );
}

/// REQ: OBS-010, CLU-006 (ADR-292) — says, once per set of names, which of this node's own
/// `[[telemetry.sink]]` entries the primary's sink list replaced (they aren't `node_only`, so
/// they are the cluster's to define). An empty set says nothing, but is remembered.
fn warn_sinks_dropped_once(dir: &Path, dropped: &[String]) {
    static LAST: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, Vec<String>>>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    {
        let mut last = LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.get(dir).is_some_and(|l| l == dropped) {
            return;
        }
        last.insert(dir.to_path_buf(), dropped.to_vec());
    }
    if dropped.is_empty() {
        return;
    }
    warn!(
        sinks = ?dropped,
        "this node's configuration file defines event sinks that the cluster's primary replaces with its own list, so they aren't used here; set `node_only = true` on a sink to keep it on this node"
    );
}

/// REQ: UPS-011, CLU-003 (ADR-251) — the bytes a primary publishes as the shared configuration
/// of what it runs: the shared part as the node received it when it runs less of it (a replica
/// promoted to primary that doesn't run a plugin upstream still publishes it), else the shared
/// part of the configuration it runs. One [`crate::http::Running`] is read, so the two always
/// belong together.
fn published_shared(run: &crate::http::Running) -> Vec<u8> {
    let bytes = match &run.received_shared {
        Some(received) => serde_json::to_vec(received),
        None => serde_json::to_vec(&shared_part(&run.config)),
    };
    bytes.unwrap_or_default()
}

/// REQ: UPS-011, CLU-003 (ADR-251) — whether the shared configuration on this node is its own
/// publication rather than what came from another node: a standalone node, a primary that has
/// never applied another node's version (it publishes its files and entries), or one that reads
/// a Git source. Only the other nodes' versions are held to `accept_shared_plugins`.
pub(crate) fn shared_is_own(file: &Config) -> bool {
    let Some(id) = identity(file) else {
        return true;
    };
    matches!(id.meta.role, Some(node::Role::Primary))
        && (file.cluster.git.is_some() || last_applied(file).is_none())
}

/// REQ: UPS-011, CLU-003 (ADR-251) — a candidate shared configuration (a simulation's) merged as
/// this node would run the version that comes after it: with the plugin upstreams left out on a
/// node that takes its configuration from another one and doesn't allow them. Nothing is started
/// either way: a simulation builds no plugin (see `simulate::build_candidate`).
pub(crate) fn with_shared_for_node(
    file: &Config,
    shared: &serde_json::Value,
) -> Result<Config, Vec<telltale_config::ConfigError>> {
    candidate_for_node(file, shared).map(|(_, run)| run)
}

/// REQ: UPS-011, CLU-003 (ADR-251) — [`with_shared_for_node`], and the candidate as the cluster
/// would publish it (as received, plugin upstreams included): the first is what this node
/// replays, the second what the peers are sent (each applies its own rule to it).
pub(crate) fn candidate_for_node(
    file: &Config,
    shared: &serde_json::Value,
) -> Result<(Config, Config), Vec<telltale_config::ConfigError>> {
    let received = telltale_config::shared::with_shared(file, shared)?;
    if file.cluster.accept_shared_plugins || shared_is_own(file) {
        return Ok((received.clone(), received));
    }
    let (run, _) = telltale_config::shared::withhold_plugins(&received, file)?;
    let (run, _) = telltale_config::shared::withhold_host_path_sinks(&run, file);
    Ok((received, run))
}

/// REQ: UPS-011, CLU-003 (ADR-251) — whether `left_out` of `version` is news for the node whose
/// data directory is `dir`: something was left out, and it wasn't said for this version yet. The
/// last two versions are remembered: a pinned primary builds the pinned version and the one it
/// would publish in turn.
fn plugins_news(
    dir: &Path,
    version: (u64, u64),
    left_out: &telltale_config::shared::PluginsLeftOut,
) -> bool {
    /// The versions said, newest first, per data directory.
    type VersionsSaid = HashMap<PathBuf, Vec<(u64, u64)>>;
    static LAST: std::sync::LazyLock<std::sync::Mutex<VersionsSaid>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if left_out.is_empty() {
        // The next version that names one says it again, even if it is the same set.
        last.remove(dir);
        return false;
    }
    let said = last.entry(dir.to_path_buf()).or_default();
    if said.contains(&version) {
        return false;
    }
    said.insert(0, version);
    said.truncate(2);
    true
}

/// How many route suffixes the warning names (the rest are counted).
const SUFFIXES_NAMED: usize = 10;

/// REQ: UPS-011, CLU-003 (ADR-251) — says once per version (every rebuild merges the same one
/// again) which plugin upstreams of the configuration this node leaves out, which route suffixes
/// went with them (the default upstream group answers those names now, unless it was left out too), and what would allow
/// them. One memory per data directory (tests run several nodes).
fn warn_plugins_once(
    dir: &Path,
    version: (u64, u64),
    left_out: &telltale_config::shared::PluginsLeftOut,
) {
    if !plugins_news(dir, version, left_out) {
        return;
    }
    let (epoch, seq) = version;
    let suffixes: Vec<&String> = left_out
        .route_suffixes
        .iter()
        .take(SUFFIXES_NAMED)
        .collect();
    warn!(
        epoch,
        seq,
        upstreams = ?left_out.upstreams,
        upstream_groups = ?left_out.upstream_groups,
        default_left_out = left_out.upstream_groups.iter().any(|g| g == "default"),
        client_groups = ?left_out.client_groups,
        routes_left_out = left_out.routes,
        route_suffixes = ?suffixes,
        route_suffixes_more = left_out.route_suffixes.len().saturating_sub(SUFFIXES_NAMED),
        "the cluster's configuration names plugin upstreams (exec://, unix://) that this node doesn't run; the rest of it applies, and the names of the routes left out are answered by the default upstream group (if `default` is among the upstream groups left out, there is none, and a name that no route matches has no upstream). To run them, define the same upstreams in this node's configuration file, or set [cluster] accept_shared_plugins = true (ADR-251)"
    );
}

/// Whether this node's own configuration comes from Git: rendered from a repository (the Helm
/// chart under Argo CD), or fetched from a `[cluster.git]` source (ADR-048, ADR-049).
pub(crate) fn gitops_capable(cfg: &Config) -> bool {
    cfg.cluster.config_source.as_str() == "gitops" || cfg.cluster.git.is_some()
}

/// The provenance of the configuration this primary publishes, from its Git source.
fn git_source(cfg: &Config) -> Option<telltale_cluster::sync::SourceInfo> {
    let g = cfg.cluster.git.as_ref()?;
    let s = crate::gitsource::status(cfg)?;
    Some(telltale_cluster::sync::SourceInfo {
        repo: g.repo.to_string(),
        git_ref: g.git_ref.to_string(),
        path: g.path.to_string(),
        commit: s.commit?,
        author: s.author,
        time: s.time,
        subject: s.subject,
        signed_by: s.signed_by,
    })
}

/// The snapshot directory a filter manifest installs to.
fn snapshot_dir(cfg: &Config, f: &FilterRef) -> PathBuf {
    data_dir(cfg).join("snapshots").join(f.version.to_string())
}

fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Installs a replicated filter snapshot as `<data_dir>/snapshots/<version>` (unless that's
/// already it) and removes the others, so `explain` and cold starts see exactly what the
/// primary compiled.
fn install_filter(cfg: &Config, store: &BlobStore, f: &FilterRef) -> Result<PathBuf, String> {
    let dir = snapshot_dir(cfg, f);
    let want = f
        .blobs
        .iter()
        .find(|b| b.name == MANIFEST)
        .ok_or("the filter has no manifest")?;
    let installed = std::fs::read(dir.join(MANIFEST)).is_ok_and(|b| hash(&b) == want.hash);
    let parent = data_dir(cfg).join("snapshots");
    if !installed {
        std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
        let tmp = parent.join(format!(".incoming-{}", f.version));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        for b in &f.blobs {
            if !safe_name(&b.name) {
                return Err(format!("unsafe blob name `{}`", b.name));
            }
            let src = store.path(&b.hash).ok_or("bad blob hash")?;
            let dst = tmp.join(&b.name);
            if std::fs::hard_link(&src, &dst).is_err() {
                std::fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir).map_err(|e| e.to_string())?;
    }
    for e in std::fs::read_dir(&parent).into_iter().flatten().flatten() {
        if e.path() != dir
            && e.file_name()
                .to_str()
                .is_some_and(|n| n.parse::<u64>().is_ok())
        {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    Ok(dir)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Starts replication: a supervisor runs the publisher while this node is primary and the
/// follower while it's a replica, switching when a promotion or fencing changes the role.
pub(crate) fn start(
    cluster: &Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: &Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    stop: &watch::Receiver<bool>,
) {
    cluster.set_config_source(if gitops_capable(&sources.config.load()) {
        "gitops"
    } else {
        "file"
    });
    tokio::spawn(serving_loop(
        Arc::clone(cluster),
        Arc::clone(sources),
        stop.clone(),
    ));
    // REQ: CLU-005 (ADR-048, review 05 q2) — a Git-managed node takes over from an emergency
    // primary by itself once it's back.
    tokio::spawn(crate::cluster::takeover(
        Arc::clone(cluster),
        Arc::clone(sources),
        gitops_capable(&sources.config.load()),
        stop.clone(),
    ));
    tokio::spawn(supervise(
        Arc::clone(cluster),
        files,
        Arc::clone(sources),
        reload,
        stop.clone(),
    ));
}

async fn supervise(
    cluster: Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut roles = cluster.role_watch();
    let mut first = true;
    loop {
        let (role, epoch) = *roles.borrow_and_update();
        let (child_stop, child) = watch::channel(false);
        match role {
            Role::Primary | Role::Emergency => {
                // REQ: CLU-003 (T9.1) — the primary is where users and tokens are managed.
                if let Some(a) = sources.auth.get() {
                    a.set_identity_primary(None);
                }
                // What is taken in next is taken in whole, whatever was before.
                sources
                    .identities_applied
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                info!(
                    epoch,
                    emergency = role == Role::Emergency,
                    "cluster role: primary"
                );
                tokio::spawn(publish_loop(
                    Arc::clone(&cluster),
                    Arc::clone(&sources),
                    child,
                    role == Role::Emergency,
                ));
            }
            Role::Replica => {
                info!(epoch, "cluster role: replica");
                start_follower(&cluster, files.clone(), &sources, reload.clone(), &child);
            }
        }
        if !first {
            // The effective configuration and whether this node fetches lists depend on the
            // role: re-evaluate both now.
            let (tx, _rx) = oneshot::channel();
            let _ = reload.send(tx).await;
        }
        first = false;
        tokio::select! {
            _ = stop.changed() => {
                let _ = child_stop.send(true);
                return;
            }
            r = roles.changed() => {
                let _ = child_stop.send(true);
                if r.is_err() { return; }
            }
        }
    }
}

/// Follows the primary (replica side, CLU-003).
fn start_follower(
    cluster: &Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: &Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    stop: &watch::Receiver<bool>,
) {
    let cfg = sources.config.load_full();
    let store = match BlobStore::open(data_dir(&cfg)) {
        Ok(s) => s,
        Err(e) => {
            error!("cluster: can't open the blob store ({e}); not following the primary");
            return;
        }
    };
    let publisher = Publisher::new(Arc::clone(&sources.pipeline));
    // CLU-004 — serve the last applied snapshot right away, before any contact.
    let last = last_applied(&cfg);
    if let Some(f) = last.as_ref().and_then(|m| m.filter.as_ref()) {
        let dir = snapshot_dir(&cfg, f);
        if dir.join(MANIFEST).is_file() {
            publisher.publish(dir);
        }
    }
    // REQ: CLU-005, CLU-003 (ADR-338; GitHub issue #271) — settings saved here while this node was
    // primary, that the version it last applied replaced: an upgrade, or a stop in between.
    {
        let (cluster, files, sources) = (Arc::clone(cluster), files.clone(), Arc::clone(sources));
        let mut stop = stop.clone();
        tokio::spawn(async move {
            while let Err(e) =
                crate::superseded::at_follower_start(&cluster, &files, &sources).await
            {
                warn!(
                    "cluster: settings saved on this node couldn't be checked against the version it follows (will retry): {e}"
                );
                tokio::select! {
                    _ = stop.changed() => return,
                    () = tokio::time::sleep(CLEAN_UP_RETRY) => {}
                }
            }
        });
    }
    let at = last.as_ref().map_or((0, 0), |m| (m.epoch, m.seq));
    let last_filter = Arc::new(std::sync::Mutex::new(
        last.and_then(|m| m.filter).map(|f| f.blobs),
    ));
    let store2 = store.clone();
    let cluster2 = Arc::clone(cluster);
    let sources2 = Arc::clone(sources);
    tokio::spawn(telltale_cluster::net::follow(
        Arc::clone(cluster),
        store,
        at,
        move |m: ClusterManifest| {
            let (store, files, reload, publisher, last_filter, cluster, sources) = (
                store2.clone(),
                files.clone(),
                reload.clone(),
                publisher.clone(),
                Arc::clone(&last_filter),
                Arc::clone(&cluster2),
                Arc::clone(&sources2),
            );
            async move {
                let blobs = m.filter.as_ref().map(|f| f.blobs.clone());
                let changed = *last_filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    != blobs;
                apply(
                    m, &cluster, &store, &files, &reload, &publisher, changed, &sources,
                )
                .await?;
                *last_filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = blobs;
                Ok(())
            }
        },
        stop.clone(),
    ));
}

/// Applies one replicated manifest on a replica.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn apply(
    m: ClusterManifest,
    cluster: &Cluster,
    store: &BlobStore,
    files: &[PathBuf],
    reload: &mpsc::Sender<oneshot::Sender<bool>>,
    publisher: &Publisher,
    filter_changed: bool,
    sources: &Sources,
) -> Result<(), String> {
    // Check the merged configuration before anything changes on disk.
    let file = crate::server::load_files_quiet(files)
        .ok_or("this node's own configuration files are invalid")?;
    // REQ: CLU-010 — a newer primary's settings this build doesn't know: keep serving the
    // last version and say what to do.
    merged(&file, &m).map_err(|e| {
        if m.schema > telltale_cluster::sync::SCHEMA {
            format!(
                "the primary publishes configuration schema {} and this node reads up to {}: upgrade this node ({e})",
                m.schema,
                telltale_cluster::sync::SCHEMA
            )
        } else {
            e
        }
    })?;
    let dir = match &m.filter {
        Some(f) => {
            let (cfg, store, f) = (file.clone(), store.clone(), f.clone());
            Some(
                tokio::task::spawn_blocking(move || install_filter(&cfg, &store, &f))
                    .await
                    .map_err(|e| e.to_string())??,
            )
        }
        None => None,
    };
    // REQ: OBS-003 (review 04-05) — hash level-1 names as the primary does.
    if let Some(k) = &m.privacy_key {
        crate::privacy::adopt(data_dir(&file), k);
    }
    let cdir = node::dir_of(data_dir(&file));
    // REQ: CLU-005 (ADR-338) — the term this node led, read and recorded before `record_orphans`
    // deletes `published.json`.
    let own_term = {
        let _one_at_a_time = sources.config_writes.lock().await;
        crate::superseded::own_term(data_dir(&file), &cluster.identity.meta.cluster_id)
    };
    // ADR-051 — versions this node published as primary after the new primary's base are
    // orphaned: keep them for the Conflicts list, never apply them. (Not while the term can't be
    // recorded: the next try does both.)
    if own_term.is_ok()
        && let Err(e) = record_orphans(&cdir, store, &m)
    {
        warn!("cluster: can't record orphaned versions: {e}");
    }
    // The registry and the cluster's authority travel in the manifest.
    if !m.nodes.is_empty()
        && let Err(e) = cluster.identity.save_registry(&m.nodes)
    {
        telltale_cluster::failover::log_registry_failure(&e);
    }
    // REQ: CLU-001 (ADR-155, GitHub issue #5) — and the nodes removed from the cluster.
    cluster.adopt_removed(&m.removed);
    if !m.authority.is_empty() {
        let _ = cluster.identity.save_authority(&m.authority);
    }
    if !m.failover.is_empty() {
        let _ = cluster.identity.save_failover(&m.failover);
    }
    // ADR-049 — the Git source the cluster is pinned to, and the commit this node serves.
    if let Some(s) = &m.source {
        crate::gitsource::save_pin(&file, &s.repo, &s.git_ref, &s.path);
    }
    let commit = m
        .source
        .as_ref()
        .map(|s| s.commit.clone())
        .unwrap_or_default();
    cluster.set_local(|l| l.source_commit = commit);
    // REQ: CLU-005 (ADR-338) — from here to `applied.json`, one change to the stored settings at a
    // time: a promotion through the API waits, and one by election is looked for before writing.
    let writes = sources.config_writes.lock().await;
    stop_if_primary(cluster, sources)?;
    // REQ: CLU-003 (T9.1, ADR-045) — the primary's users and tokens; not on a resolver pod,
    // which serves no API and isn't sent them (T10.7, ADR-143).
    if cluster.is_ephemeral() {
        drop_identities(sources).await?;
    } else if let Some(b) = &m.identities {
        let later_term = own_term.as_ref().is_ok_and(|term| {
            crate::superseded::from_later_term(&m, &cluster.identity.meta.node_id, *term)
        });
        import_identities(sources, store, b, &primary_label(&m), later_term).await?;
    }
    // REQ: OBS-014 (ADR-103) — the primary's acknowledged anomalies. Best effort: a failure
    // costs only the badge's accuracy, never the version.
    if let Some(b) = &m.anomaly_acks
        && let Err(e) = import_acks(sources, store, b).await
    {
        warn!("cluster: acknowledged anomalies not taken in: {e}");
    }
    // REQ: CLU-005, CLU-003, CLU-013 (ADR-338; GitHub issue #271) — what this node stored while it
    // was primary, and this version replaces, is set aside **before** the version counts as the
    // one to carry on from. A failure is returned after the reload, so the version takes effect
    // and the follow loop tries again.
    let cleared = match own_term {
        Ok(term) => {
            let (cfg, version) = (file.clone(), m.clone());
            tokio::task::spawn_blocking(move || crate::superseded::clean_up(&cfg, &version, term))
                .await
                .map_err(|e| e.to_string())
                .and_then(|done| done)
        }
        Err(e) => Err(e),
    }
    .map(|done| crate::superseded::report(&done, cluster));
    stop_if_primary(cluster, sources)?;
    let json = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
    write_atomic(&cdir.join(APPLIED), &json).map_err(|e| e.to_string())?;
    drop(writes);
    // REQ: OBS-033 — the marker: a replica knows the version and whether Git made it, not who.
    if let Some(a) = crate::annotations::get() {
        a.set_provenance(crate::annotations::Provenance {
            source: if m.source.is_some() {
                "gitops"
            } else {
                "cluster"
            }
            .to_owned(),
            actor: None,
            seq: Some(m.seq),
            filter_version: m.filter.as_ref().map(|f| f.version),
        });
    }
    // The normal reload path: validate, swap, audit-free (the primary audited the change).
    let (tx, rx) = oneshot::channel();
    reload
        .send(tx)
        .await
        .map_err(|_| "the server is shutting down")?;
    if !rx.await.unwrap_or(false) {
        return Err("the reload with the new configuration failed".into());
    }
    if filter_changed && let Some(dir) = dir {
        publisher.publish(dir);
    }
    cleared.map_err(|e| {
        format!(
            "{}settings saved on this node couldn't be set aside: {e}",
            telltale_cluster::net::IN_USE_BUT
        )
    })
}

/// REQ: CLU-005 (ADR-338) — a node that has become primary while a version was being taken in
/// leaves it: the version isn't written as the one to carry on from.
fn stop_if_primary(cluster: &Cluster, sources: &Sources) -> Result<(), String> {
    if !cluster.is_primary() {
        return Ok(());
    }
    if let Some(auth) = sources.auth.get() {
        auth.set_identity_primary(None);
    }
    Err("this node became the primary while taking it in: left as it is".into())
}

/// REQ: CLU-003 (T9.1, ADR-339) — a follower that already has another primary's users and tokens
/// refuses changes to them from the start, not only once the next version arrives.
pub(crate) fn mark_identity_primary(sources: &Sources, cluster: &Cluster) {
    let Some(auth) = sources.auth.get() else {
        return;
    };
    if cluster.is_primary() {
        return;
    }
    let Some(m) = last_applied(&sources.config.load()) else {
        return;
    };
    if m.identities.is_none() || m.primary == cluster.identity.meta.node_id {
        return;
    }
    auth.set_identity_primary(Some(primary_label(&m)));
    // Promoted meanwhile.
    if cluster.is_primary() {
        auth.set_identity_primary(None);
    }
}

/// The primary's identities as published (T9.1), or `None` before the API opened `state.db`.
async fn export_identities(sources: &Arc<Sources>) -> Option<Vec<u8>> {
    let auth = Arc::clone(sources.auth.get()?);
    tokio::task::spawn_blocking(move || {
        auth.state()
            .export_identities()
            .map_err(|e| warn!("cluster: can't read users and tokens to publish: {e}"))
            .ok()
            .and_then(|d| serde_json::to_vec(&d).ok())
    })
    .await
    .ok()
    .flatten()
}

/// The acknowledged anomalies as last exported: the set's change counter, the document, and its
/// hash.
type AcksCache = Option<(u64, Vec<u8>, String)>;

/// REQ: OBS-014 (ADR-103) — refreshes `cache` with the acknowledged anomalies to publish and
/// returns their hash, or `None` before the API opened `state.db`. Read again only when the set
/// changed (the loop runs twice a second). An empty set is published too, so taking the last one
/// back reaches every node.
async fn export_acks(sources: &Arc<Sources>, cache: &mut AcksCache) -> Option<String> {
    let auth = Arc::clone(sources.auth.get()?);
    let known = cache.as_ref().map(|(v, _, _)| *v);
    let fresh = tokio::task::spawn_blocking(move || {
        let state = auth.state();
        let version = state.anomaly_acks_version().ok()?;
        if known == Some(version) {
            return Some(None);
        }
        state
            .anomaly_acks()
            .map_err(|e| warn!("cluster: can't read acknowledged anomalies to publish: {e}"))
            .ok()
            .and_then(|d| serde_json::to_vec(&d).ok())
            .map(|bytes| Some((version, bytes)))
    })
    .await
    .ok()
    .flatten()?;
    if let Some((version, bytes)) = fresh {
        let h = hash(&bytes);
        *cache = Some((version, bytes, h));
    }
    cache.as_ref().map(|(_, _, h)| h.clone())
}

/// REQ: OBS-014 (ADR-103) — a replica takes the primary's acknowledged anomalies.
async fn import_acks(sources: &Sources, store: &BlobStore, b: &BlobRef) -> Result<(), String> {
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(()); // the API isn't up yet: the next version brings them again
    };
    let bytes = store.read(b)?;
    let acks: Vec<telltale_store::state::AnomalyAck> =
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let state = Arc::clone(auth.state());
    let n = acks.len();
    let changed = tokio::task::spawn_blocking(move || state.replace_anomaly_acks(&acks))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if changed {
        info!(
            acknowledged = n,
            "cluster: acknowledged anomalies synced from the primary"
        );
    }
    Ok(())
}

/// How the refusal on a replica names the primary: its site, else its node ID.
fn primary_label(m: &ClusterManifest) -> String {
    m.nodes
        .iter()
        .find(|n| n.node_id == m.primary)
        .map(|n| n.site.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| m.primary.clone())
}

/// REQ: CLU-003 (T10.7, ADR-143) — a resolver pod drops the users and tokens an older version
/// sent it (its own local users, if any, stay). Once per process.
async fn drop_identities(sources: &Sources) -> Result<(), String> {
    const DROPPED: &str = "dropped";
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(());
    };
    let applied = sources
        .identities_applied
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if applied == DROPPED {
        return Ok(());
    }
    let state = Arc::clone(auth.state());
    let dropped = tokio::task::spawn_blocking(move || state.drop_cluster_identities())
        .await
        .map_err(|e| format!("identities: {e}"))?
        .map_err(|e| format!("identities: {e}"))?;
    if dropped > 0 {
        info!(
            removed = dropped,
            "cluster: dropped the users and tokens synced to this resolver pod"
        );
    }
    DROPPED.clone_into(
        &mut sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Ok(())
}

/// REQ: CLU-003, API-003 (ADR-339) — takes in the users and tokens of `m`, the version this
/// node last applied, from a later term: at a follower's start (that version may have arrived
/// while this node ran an earlier build) and before a promotion. Without `sources` (no server
/// running) `state.db` is opened by path. Nothing once this process has taken in a document.
/// `true`: admin accounts were left as they are. Blocking.
pub(crate) fn import_applied_identities(
    sources: Option<&Sources>,
    file: &Config,
    m: &ClusterManifest,
) -> Result<bool, String> {
    let Some(b) = &m.identities else {
        return Ok(false);
    };
    if sources.is_some_and(|s| {
        !s.identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }) {
        return Ok(false);
    }
    let auth = sources.and_then(|s| s.auth.get());
    let opened;
    let state: &telltale_store::state::State = if let Some(a) = auth {
        a.state()
    } else {
        let path = crate::managed::state_path(file);
        if !path.exists() {
            return Ok(false);
        }
        opened = telltale_store::state::State::open(&path).map_err(|e| e.to_string())?;
        &opened
    };
    let bytes = BlobStore::open(data_dir(file))
        .map_err(|e| e.to_string())?
        .read(b)?;
    let doc: telltale_store::state::Identities =
        serde_json::from_slice(&bytes).map_err(|e| format!("identities: {e}"))?;
    let rep = state
        .import_identities_from(&doc, true)
        .map_err(|e| format!("identities: {e}"))?;
    if let Some(a) = auth {
        for id in &rep.signed_out {
            a.forget_basic(*id);
        }
    }
    say_admins_kept(&rep.admins_kept);
    Ok(!rep.admins_kept.is_empty())
}

/// REQ: CLU-003, API-003 (ADR-339) — says that admin accounts were left as they are.
fn say_admins_kept(admins: &[String]) {
    if !admins.is_empty() {
        warn!(users = ?admins, "cluster: these admin accounts are left as they are here: the primary's users would have left this node without an admin. Make an admin on the primary");
    }
}

/// Takes in the primary's identities on a replica (T9.1), skipping an unchanged document.
async fn import_identities(
    sources: &Sources,
    store: &BlobStore,
    b: &BlobRef,
    primary: &str,
    later_term: bool,
) -> Result<(), String> {
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(()); // the API isn't up yet: the next version brings them again
    };
    auth.set_identity_primary(Some(primary.to_owned()));
    let applied = || {
        sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    // The same document counts for more once it is a later term's.
    let key = format!("{}{}", b.hash, if later_term { "+" } else { "" });
    if applied() == key {
        return Ok(());
    }
    let bytes = store.read(b)?;
    let doc: telltale_store::state::Identities =
        serde_json::from_slice(&bytes).map_err(|e| format!("identities: {e}"))?;
    let state = Arc::clone(auth.state());
    let rep = tokio::task::spawn_blocking(move || state.import_identities_from(&doc, later_term))
        .await
        .map_err(|e| format!("identities: {e}"))?
        .map_err(|e| format!("identities: {e}"))?;
    info!(
        added = rep.users_added,
        updated = rep.users_updated,
        removed = rep.users_removed,
        tokens = rep.tokens,
        "cluster: users and tokens synced from the primary"
    );
    // REQ: CLU-003, API-003 (T10.7) — a password changed or account disabled on the primary
    // ends its sessions here too (the import did) and drops cached Basic results.
    for id in &rep.signed_out {
        auth.forget_basic(*id);
    }
    say_admins_kept(&rep.admins_kept);
    if !rep.replaced_local.is_empty() {
        warn!(users = ?rep.replaced_local, "cluster: users made on this node now use the primary's account of the same name");
    }
    if !rep.local_kept.is_empty() {
        info!(users = ?rep.local_kept, "cluster: users only on this node are kept (manage them on the primary to share them)");
    }
    key.clone_into(
        &mut sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Ok(())
}

/// A version this node published that the cluster moved on without (ADR-051).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Conflict {
    pub epoch: u64,
    pub seq: u64,
    /// When it was published (Unix ms).
    pub created_ms: u64,
    /// When the newer primary's version arrived (Unix ms).
    pub detected_ms: u64,
    /// The newer primary and the version it continued from.
    pub new_primary: String,
    pub base: (u64, u64),
    /// Settings that differ from the newer primary's version (dotted paths).
    pub changed: Vec<String>,
}

fn record_orphans(cdir: &Path, store: &BlobStore, m: &ClusterManifest) -> Result<(), String> {
    let path = cdir.join(PUBLISHED);
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(()); // never published
    };
    let mine: Published = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if m.epoch <= mine.epoch {
        return Ok(()); // not a newer primary's version
    }
    if let Some((be, bs)) = m.base
        && mine.epoch == be
        && mine.seq > bs
    {
        let old = std::fs::read(cdir.join("published-config.json")).unwrap_or_default();
        let new = store.read(&m.config).unwrap_or_default();
        let (a, b) = (
            serde_json::from_slice::<serde_json::Value>(&old).unwrap_or_default(),
            serde_json::from_slice::<serde_json::Value>(&new).unwrap_or_default(),
        );
        let mut changed = Vec::new();
        crate::server::changed_paths(&b, &a, String::new(), &mut changed);
        let c = Conflict {
            epoch: mine.epoch,
            seq: mine.seq,
            created_ms: mine.created_ms,
            detected_ms: now_ms(),
            new_primary: m.primary.clone(),
            base: (be, bs),
            changed,
        };
        let dir = cdir.join("conflicts");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let name = format!("{}-{}", c.epoch, c.seq);
        write_atomic(
            &dir.join(format!("{name}.json")),
            &serde_json::to_vec_pretty(&c).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if !old.is_empty() {
            write_atomic(&dir.join(format!("{name}.config.json")), &old)
                .map_err(|e| e.to_string())?;
        }
        warn!(
            epoch = c.epoch,
            seq = c.seq,
            "this node's last versions were never seen by the new primary: kept under Conflicts"
        );
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// Orphaned versions on this node, newest first.
pub(crate) fn conflicts(cfg: &Config) -> Vec<Conflict> {
    let dir = node::dir_of(data_dir(cfg)).join("conflicts");
    let mut v: Vec<Conflict> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                std::path::Path::new(n)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    && !n.ends_with(".config.json")
            })
        })
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
        .collect();
    v.sort_by_key(|c: &Conflict| std::cmp::Reverse((c.epoch, c.seq)));
    v
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What the primary last published (persisted, so `seq` only grows across restarts).
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Published {
    #[serde(default)]
    epoch: u64,
    seq: u64,
    config: String,
    filter: Option<u64>,
    #[serde(default)]
    created_ms: u64,
    /// Hash of the cluster-level settings that travel with the configuration (the member
    /// registry and the config authority): a change there is a new version too.
    #[serde(default)]
    meta: String,
    /// The version this epoch continued from (ADR-051), carried by every manifest of the
    /// epoch: peers only see the newest, and an old primary needs it to find its orphans.
    #[serde(default)]
    base: Option<(u64, u64)>,
    /// REQ: CLU-003 (T9.1) — hash of the published identities.
    #[serde(default)]
    identities: String,
    /// REQ: OBS-014 — hash of the published acknowledged anomalies.
    #[serde(default)]
    acks: String,
}

/// The newest filter snapshot as replicated blobs (its own manifest included).
fn filter_ref(dir: &Path, manifest: &Manifest) -> Option<(FilterRef, Vec<(String, PathBuf)>)> {
    let manifest_bytes = std::fs::read(dir.join(MANIFEST)).ok()?;
    let mut blobs = vec![blob_ref(MANIFEST, &manifest_bytes)];
    let mut paths = vec![(blobs[0].hash.clone(), dir.join(MANIFEST))];
    for b in &manifest.blobs {
        blobs.push(BlobRef {
            name: b.name.clone(),
            hash: b.blake3.clone(),
            bytes: b.bytes,
        });
        paths.push((b.blake3.clone(), dir.join(&b.name)));
    }
    Some((
        FilterRef {
            version: manifest.version,
            blobs,
        },
        paths,
    ))
}

/// An installed snapshot named by a filter reference (an inherited or emergency filter).
fn filter_paths(cfg: &Config, f: &FilterRef) -> Option<Vec<(String, PathBuf)>> {
    let dir = snapshot_dir(cfg, f);
    dir.join(MANIFEST).is_file().then(|| {
        f.blobs
            .iter()
            .map(|b| (b.hash.clone(), dir.join(&b.name)))
            .collect()
    })
}

/// What one pass gathered to publish: the content (the shared configuration and the snapshot)
/// and what travels with it.
struct Gathered {
    shared: Vec<u8>,
    filter: Option<(FilterRef, Vec<(String, PathBuf)>)>,
    config_hash: String,
    filter_version: Option<u64>,
    nodes: Vec<node::NodeRecord>,
    /// REQ: CLU-001 (ADR-155) — the nodes removed from the cluster.
    removed: Vec<String>,
    authority: String,
    failover: String,
    source: Option<telltale_cluster::sync::SourceInfo>,
    ca_bundle: String,
    privacy_key: Option<String>,
    meta_hash: String,
    identities: Option<Vec<u8>>,
    identities_hash: String,
    acks: Option<Vec<u8>>,
    acks_hash: String,
    /// The key that signs (a CA rotation switches it, T5.4c).
    key: String,
}

enum Gather {
    Ready(Box<Gathered>),
    /// Nothing to publish this pass (a pinned version's files are missing).
    Skip,
    /// Never anything to publish (an emergency primary that never synced).
    Stop,
}

/// How a version goes out.
enum Mode {
    /// To every node.
    Stable,
    /// To these canary nodes first (REQ: CLU-013).
    Canary(BTreeSet<String>),
}

/// Waiting this long after the publisher starts for a canary to come online before a change
/// goes to every node (a restart shouldn't skip the rollout because no peer reconnected yet).
const CANARY_GRACE: Duration = Duration::from_secs(60);
/// The guard looks every this often (heartbeats come every 5 s).
const GUARD_EVERY: Duration = Duration::from_secs(5);

/// The version baking, as the primary keeps it to promote: the manifest, its blobs, its
/// shared configuration, and the key it was signed with.
struct Canary {
    manifest: ClusterManifest,
    blobs: HashMap<String, BlobSource>,
    shared: Vec<u8>,
    key: String,
}

/// The primary's publisher: what it published, the rollout in progress, the pin.
struct Primary {
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    emergency: bool,
    cdir: PathBuf,
    state_path: PathBuf,
    last: Published,
    inherited: Option<ClusterManifest>,
    key: String,
    store: Option<BlobStore>,
    acks_cache: AcksCache,
    first: bool,
    /// Publish the content as new even if it's what was published last (a rollout that a
    /// restart interrupted, an unpin).
    force: bool,
    // REQ: CLU-013
    ro: rollout::State,
    versions: rollout::Versions,
    guard: rollout::Guard,
    last_guard: Option<std::time::Instant>,
    started: std::time::Instant,
    /// The stable head's version and shared configuration.
    stable: (u64, u64),
    stable_shared: Vec<u8>,
    /// The canary head as signed, its blobs, and its shared configuration (for promotion).
    canary: Option<Canary>,
    skipped: Option<String>,
    waiting_since_ms: Option<u64>,
    last_readings: Option<rollout::Readings>,
    last_failure: Option<rollout::Failure>,
    counts: std::collections::BTreeMap<String, u64>,
    canaries_offline_since: Option<u64>,
    /// REQ: CLU-005 (ADR-338) — the epoch last recorded in `state.db` as a term this node led.
    term_recorded: u64,
}

impl Primary {
    fn open(cluster: Arc<Cluster>, sources: Arc<Sources>, emergency: bool) -> Option<Self> {
        let cfg = sources.config.load_full();
        let cdir = node::dir_of(data_dir(&cfg));
        let state_path = cdir.join(PUBLISHED);
        let last: Published = std::fs::read(&state_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let inherited = last_applied(&cfg);
        let key = match cluster.identity.ca_key_pem() {
            Ok(k) => k,
            Err(e) => {
                error!("cluster: {e}; not publishing configuration");
                return None;
            }
        };
        let store = BlobStore::open(data_dir(&cfg)).ok();
        let mut ro = rollout::State::load(&cdir);
        let mut versions = rollout::Versions::load(&cdir);
        let mut force = false;
        // REQ: CLU-013 — a rollout a restart interrupted starts again (the canary version is
        // published anew, to the canaries first).
        if let Some(a) = ro.active.take() {
            versions.set_outcome(a.version, rollout::outcome::SUPERSEDED, None);
            force = true;
            info!(
                seq = a.version.1,
                "cluster: the rollout in progress starts again after the restart"
            );
        }
        // REQ: CLU-013 — a pin survives failover: a replica promoted from a pinned version keeps
        // serving it, pinned.
        if ro.pinned.is_none()
            && let Some(m) = inherited.as_ref()
            && let Some(pin) = m.pinned.clone()
        {
            info!(to = ?pin.to, "cluster: the cluster is pinned: staying pinned as its primary");
            ro.pinned = Some(pin);
            if let Ok(b) = serde_json::to_vec_pretty(m) {
                let _ = write_atomic(&cdir.join(rollout::PINNED), &b);
            }
        }
        let stable = (last.epoch, last.seq);
        let stable_shared = std::fs::read(cdir.join("published-config.json")).unwrap_or_default();
        Some(Self {
            cluster,
            sources,
            emergency,
            cdir,
            state_path,
            last,
            inherited,
            key,
            store,
            acks_cache: None,
            first: true,
            force,
            ro,
            versions,
            guard: rollout::Guard::default(),
            last_guard: None,
            started: std::time::Instant::now(),
            stable,
            stable_shared,
            canary: None,
            skipped: None,
            waiting_since_ms: None,
            last_readings: None,
            last_failure: None,
            counts: std::collections::BTreeMap::new(),
            canaries_offline_since: None,
            term_recorded: 0,
        })
    }

    /// The pinned manifest the primary serves, when pinned.
    fn pinned_manifest(&self) -> Option<ClusterManifest> {
        self.ro.pinned.as_ref()?;
        rollout::pinned_manifest(&self.cdir)
    }

    /// A filter whose blobs are all in the store, as paths in the store.
    fn store_paths(&self, f: &FilterRef) -> Option<Vec<(String, PathBuf)>> {
        let s = self.store.as_ref()?;
        f.blobs
            .iter()
            .map(|b| {
                s.has(b)
                    .then(|| s.path(&b.hash).map(|p| (b.hash.clone(), p)))
                    .flatten()
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)] // one pass: content, metadata, users, acknowledgements
    async fn gather(&mut self) -> Gather {
        // REQ: UPS-011, CLU-003 (ADR-251) — the configuration and the shared part received with it
        // are read once, as one value: a reload that changes both is seen whole or not at all.
        let run = self.sources.running();
        let cfg = Arc::clone(&run.config);
        let inherited = self.inherited.as_ref();
        // What to publish: this node's configuration and newest snapshot; an emergency
        // primary's last authoritative version unchanged; or a pinned version's content.
        let content = if self.emergency || self.ro.pinned.is_some() {
            let m = if self.emergency {
                inherited.cloned()
            } else {
                self.pinned_manifest()
            };
            let Some(m) = m else {
                if self.emergency {
                    error!(
                        "cluster: an emergency primary needs a version to keep, and this node never synced"
                    );
                    return Gather::Stop;
                }
                error!(
                    "cluster: the pinned version is missing ({}); not publishing",
                    rollout::PINNED
                );
                return Gather::Skip;
            };
            let Some(bytes) = self.store.as_ref().and_then(|s| s.read(&m.config).ok()) else {
                error!("cluster: the configuration to keep is missing from the blob store");
                return if self.emergency {
                    Gather::Stop
                } else {
                    Gather::Skip
                };
            };
            let filter = m.filter.as_ref().and_then(|f| {
                filter_paths(&cfg, f)
                    .or_else(|| self.store_paths(f))
                    .map(|p| (f.clone(), p))
            });
            (bytes, filter)
        } else {
            let shared = published_shared(&run);
            let compiled = self.sources.lists.load_full().and_then(|l| {
                l.compiled
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
            let filter = compiled
                .and_then(|c| {
                    let dir = data_dir(&cfg)
                        .join("snapshots")
                        .join(c.manifest.version.to_string());
                    filter_ref(&dir, &c.manifest)
                })
                // A newly promoted node serves the inherited snapshot until it compiles its own.
                .or_else(|| {
                    let f = inherited?.filter.as_ref()?;
                    filter_paths(&cfg, f).map(|p| (f.clone(), p))
                });
            (shared, filter)
        };
        let (shared, filter) = content;
        let config_hash = hash(&shared);
        let filter_version = filter.as_ref().map(|(f, _)| f.version);
        let nodes = self.cluster.identity.registry();
        let removed = self.cluster.identity.removed();
        let meta = self.cluster.identity.reload().meta;
        let (mut authority, failover) = (meta.config_authority, meta.failover);
        // REQ: CLU-003 (ADR-049) — a Git source makes the cluster GitOps-managed, and every
        // version names its commit.
        let source = git_source(&cfg);
        if source.is_some() {
            "gitops".clone_into(&mut authority);
            let _ = self.cluster.identity.save_authority("gitops");
        }
        // REQ: CLU-001 (T5.4c) — the trusted CAs travel with every version; a CA rotation
        // step is a new version.
        let id_now = self.cluster.identity.reload();
        let ca_bundle = id_now.ca_pem.clone();
        // REQ: OBS-003 (review 04-05) — the cluster's level-1 hash key (an emergency primary
        // passes on the one it inherited).
        let privacy_key = if self.emergency {
            inherited.and_then(|m| m.privacy_key.clone())
        } else {
            crate::privacy::current_hex(data_dir(&cfg))
        };
        // REQ: CLU-001 (ADR-155) — the removed nodes are part of it too, but only once there are
        // any, so a cluster that never removed a node keeps the hash it had.
        let meta_hash = if removed.is_empty() {
            hash(
                &serde_json::to_vec(&(
                    &nodes,
                    &authority,
                    &failover,
                    &source,
                    &ca_bundle,
                    &privacy_key,
                ))
                .unwrap_or_default(),
            )
        } else {
            hash(
                &serde_json::to_vec(&(
                    &nodes,
                    &authority,
                    &failover,
                    &source,
                    &ca_bundle,
                    &privacy_key,
                    &removed,
                ))
                .unwrap_or_default(),
            )
        };
        // REQ: CLU-003 (T9.1, ADR-045) — users and tokens travel too (an emergency primary
        // keeps the last authoritative ones).
        let identities: Option<Vec<u8>> = if self.emergency {
            inherited
                .and_then(|m| m.identities.as_ref())
                .and_then(|b| self.store.as_ref().and_then(|s| s.read(b).ok()))
        } else {
            export_identities(&self.sources).await
        };
        let identities_hash = identities.as_deref().map(hash).unwrap_or_default();
        // REQ: OBS-014 (ADR-103) — acknowledged anomalies travel the same way. An emergency
        // primary passes on the set it inherited.
        let (acks, acks_hash) = if self.emergency {
            let a: Option<Vec<u8>> = inherited
                .and_then(|m| m.anomaly_acks.as_ref())
                .and_then(|b| self.store.as_ref().and_then(|s| s.read(b).ok()));
            let h = a.as_deref().map(hash).unwrap_or_default();
            (a, h)
        } else {
            let h = export_acks(&self.sources, &mut self.acks_cache)
                .await
                .unwrap_or_default();
            (self.acks_cache.as_ref().map(|(_, b, _)| b.clone()), h)
        };
        let key = id_now.ca_key_pem().unwrap_or_else(|_| self.key.clone());
        Gather::Ready(Box::new(Gathered {
            shared,
            filter,
            config_hash,
            filter_version,
            nodes,
            removed,
            authority,
            failover,
            source,
            ca_bundle,
            privacy_key,
            meta_hash,
            identities,
            identities_hash,
            acks,
            acks_hash,
            key,
        }))
    }

    /// The manifest for `g` as version `(epoch, seq)`, and the blobs it names (stored too).
    fn build(
        &self,
        g: &Gathered,
        epoch: u64,
        seq: u64,
        epoch_base: Option<(u64, u64)>,
        rollout_info: Option<telltale_cluster::sync::RolloutInfo>,
    ) -> (ClusterManifest, HashMap<String, BlobSource>) {
        let mut blobs = HashMap::new();
        let config = blob_ref("config.json", &g.shared);
        if let Some(s) = &self.store {
            let _ = s.put(&config, &g.shared);
        }
        let _ = write_atomic(&self.cdir.join("published-config.json"), &g.shared);
        blobs.insert(
            config.hash.clone(),
            BlobSource::Bytes(Bytes::from(g.shared.clone())),
        );
        let put = |name: &str, bytes: &Option<Vec<u8>>, blobs: &mut HashMap<String, BlobSource>| {
            bytes.as_ref().map(|bytes| {
                let r = blob_ref(name, bytes);
                if let Some(s) = &self.store {
                    let _ = s.put(&r, bytes);
                }
                blobs.insert(
                    r.hash.clone(),
                    BlobSource::Bytes(Bytes::from(bytes.clone())),
                );
                r
            })
        };
        let identities = put("identities.json", &g.identities, &mut blobs);
        let anomaly_acks = put("anomaly-acks.json", &g.acks, &mut blobs);
        if let Some((_, paths)) = &g.filter {
            for (h, p) in paths {
                blobs.insert(h.clone(), BlobSource::File(p.clone()));
            }
        }
        let m = ClusterManifest {
            cluster_id: self.cluster.identity.meta.cluster_id.clone(),
            epoch,
            seq,
            created_ms: now_ms(),
            primary: self.cluster.identity.meta.node_id.clone(),
            config,
            filter: g.filter.as_ref().map(|(f, _)| f.clone()),
            nodes: g.nodes.clone(),
            removed: g.removed.clone(),
            authority: g.authority.clone(),
            base: epoch_base,
            emergency: self.emergency,
            failover: g.failover.clone(),
            schema: telltale_cluster::sync::SCHEMA,
            source: g.source.clone(),
            ca_bundle: g.ca_bundle.clone(),
            identities,
            privacy_key: g.privacy_key.clone(),
            anomaly_acks,
            rollout: rollout_info,
            // REQ: CLU-013 — every version published while pinned says so (and a promoted
            // node inherits the pin from it).
            pinned: self.ro.pinned.clone(),
        };
        (m, blobs)
    }

    /// The canary peers online now: connected, able to take part, and named by `spec`.
    fn canary_peers(&self, spec: &[String]) -> BTreeSet<String> {
        if spec.is_empty() {
            return BTreeSet::new();
        }
        let registry = self.cluster.identity.registry();
        self.cluster
            .members()
            .into_iter()
            .filter(|m| m.connected && m.rollouts)
            .filter(|m| {
                let ephemeral = registry
                    .iter()
                    .any(|r| r.node_id == m.node_id && r.ephemeral);
                rollout::is_canary(spec, &m.node_id, &m.site, ephemeral)
            })
            .map(|m| m.node_id)
            .collect()
    }

    /// Whether `shared` differs from the stable version only in `[cluster.rollout]`: such a
    /// change is published at once (a bad canary set must be fixable).
    fn rollout_only(&self, shared: &[u8]) -> bool {
        let strip = |b: &[u8]| {
            let mut v: serde_json::Value = serde_json::from_slice(b).ok()?;
            v.as_object_mut()?.remove("cluster");
            Some(v)
        };
        match (strip(shared), strip(&self.stable_shared)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// The history entry for a manifest just published.
    fn entry(m: &ClusterManifest, outcome: &str) -> rollout::VersionEntry {
        rollout::VersionEntry {
            epoch: m.epoch,
            seq: m.seq,
            created_ms: m.created_ms,
            by: m.source.as_ref().map_or_else(
                || "this node's configuration".to_owned(),
                |s| {
                    format!(
                        "Git commit {}",
                        s.commit.chars().take(8).collect::<String>()
                    )
                },
            ),
            outcome: outcome.to_owned(),
            readings: None,
            config: m.config.clone(),
            filter: m.filter.clone(),
            identities: m.identities.clone(),
            acks: m.anomaly_acks.clone(),
            pinned_to: m.pinned.as_ref().map(|p| p.to),
            reason: m.pinned.as_ref().map(|p| p.reason.clone()),
        }
    }

    /// Records the published version, persists the state, and keeps the blobs the history,
    /// the inherited version, and the pin need (the snapshot's files hard-linked in).
    fn persist(&mut self, filter: Option<&(FilterRef, Vec<(String, PathBuf)>)>) {
        if let Ok(b) = serde_json::to_vec(&self.last)
            && let Err(e) = write_atomic(&self.state_path, &b)
        {
            warn!("cluster: can't record the published version: {e}");
        }
        // REQ: CLU-005 (ADR-338) — the term also in `state.db`, beside the settings it is about.
        if !self.emergency && self.term_recorded < self.last.epoch {
            let cfg = self.sources.config.load();
            match crate::superseded::record_term(
                data_dir(&cfg),
                &self.cluster.identity.meta.cluster_id,
                self.last.epoch,
            ) {
                Ok(true) => self.term_recorded = self.last.epoch,
                Ok(false) => {}
                Err(e) => warn!("cluster: can't record the term this node leads: {e}"),
            }
        }
        let keep =
            usize::try_from(self.sources.config.load().cluster.rollout.history).unwrap_or(20);
        self.versions.trim(keep);
        let _ = self.versions.save(&self.cdir);
        let _ = self.ro.save(&self.cdir);
        let Some(store) = &self.store else { return };
        if let Some((f, paths)) = filter {
            for b in &f.blobs {
                if let Some((_, p)) = paths.iter().find(|(h, _)| *h == b.hash)
                    && let Err(e) = store.link(b, p)
                {
                    warn!("cluster: can't keep {} for pinning: {e}", b.name);
                }
            }
        }
        let mut keep: Vec<BlobRef> = self.versions.protected();
        for m in self.inherited.iter().chain(self.pinned_manifest().as_ref()) {
            keep.extend(m.blobs().into_iter().cloned());
        }
        let refs: Vec<&BlobRef> = keep.iter().collect();
        store.retain(&refs);
    }

    /// Publishes `g` if anything changed: to the canaries first when a rollout applies, else
    /// to every node.
    #[allow(clippy::too_many_lines)] // decide, build, sign, publish, record
    fn publish(&mut self, epoch: u64, g: &Gathered) {
        let new_epoch = epoch > self.last.epoch;
        let content_changed =
            self.force || g.config_hash != self.last.config || g.filter_version != self.last.filter;
        let changed = new_epoch
            || content_changed
            || g.meta_hash != self.last.meta
            || g.identities_hash != self.last.identities
            || g.acks_hash != self.last.acks;
        if !(changed || self.first) {
            return;
        }
        // REQ: CLU-013 — while a version bakes, a change of users, tokens, or the member list
        // waits for the bake to end: a version for everyone now would carry the canary's
        // content.
        if self.ro.active.is_some() && !content_changed && !new_epoch {
            return;
        }
        let rcfg = self.sources.config.load().cluster.rollout.clone();
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        let mut mode = Mode::Stable;
        if content_changed
            && !self.emergency
            && self.ro.pinned.is_none()
            && !spec.is_empty()
            && !self.rollout_only(&g.shared)
        {
            let peers = self.canary_peers(&spec);
            if peers.is_empty() {
                if self.started.elapsed() < CANARY_GRACE {
                    self.waiting_since_ms.get_or_insert_with(now_ms);
                    return; // a canary may still reconnect
                }
                if self.skipped.is_none() {
                    self.count("skipped");
                    warn!(
                        "cluster: rollout skipped: no canary online; the change goes to every node"
                    );
                }
                self.skipped = Some("no canary online".to_owned());
            } else {
                self.skipped = None;
                mode = Mode::Canary(peers);
            }
        }
        self.waiting_since_ms = None;
        let base = self
            .inherited
            .as_ref()
            .map_or((self.last.epoch, self.last.seq), |m| (m.epoch, m.seq));
        // The epoch's base: set by its first manifest, then carried by every later one.
        let epoch_base = if new_epoch {
            Some(base)
        } else {
            self.last.base
        };
        let seq = if changed {
            self.last.seq.max(base.1) + 1
        } else {
            self.last.seq.max(1)
        };
        let now = now_ms();
        let rollout_info = match &mode {
            Mode::Canary(peers) => Some(telltale_cluster::sync::RolloutInfo {
                stage: "canary".to_owned(),
                of: self.stable,
                started_ms: now,
                bake_secs: rcfg.bake_secs,
                canaries: peers.iter().cloned().collect(),
            }),
            Mode::Stable => None,
        };
        let (m, blobs) = self.build(g, epoch, seq, epoch_base, rollout_info);
        let signed = match Signed::sign(&m, &g.key) {
            Ok(s) => s,
            Err(e) => {
                error!("cluster: can't sign the configuration manifest: {e}");
                return;
            }
        };
        let to = match mode {
            Mode::Canary(peers) => {
                let n = peers.len();
                if !self.cluster.publish_canary_as(
                    epoch,
                    signed.clone(),
                    peers.clone(),
                    blobs.clone(),
                ) {
                    warn!(
                        epoch,
                        "cluster: no longer the primary of this epoch; not publishing"
                    );
                    return;
                }
                if let Some(old) = self.ro.active.take() {
                    self.versions
                        .set_outcome(old.version, rollout::outcome::SUPERSEDED, None);
                }
                let mut judged = peers.clone();
                judged.insert(self.cluster.identity.meta.node_id.clone());
                let bake_ms = u64::from(rcfg.bake_secs) * 1000;
                self.ro.active = Some(rollout::Active {
                    version: (epoch, seq),
                    stable: self.stable,
                    started_ms: now,
                    bake_secs: rcfg.bake_secs,
                    canaries: peers.into_iter().collect(),
                    before_pct: self.guard.pct(&judged, now.saturating_sub(bake_ms), now),
                });
                self.count("started");
                // The status shows the bake at once.
                self.last_guard = None;
                self.canary = Some(Canary {
                    manifest: m.clone(),
                    blobs,
                    shared: g.shared.clone(),
                    key: g.key.clone(),
                });
                self.versions
                    .record(Self::entry(&m, rollout::outcome::CANARY), usize::MAX);
                self.cluster.event(
                    "rollout_started",
                    &self.cluster.identity.meta.node_id,
                    format!(
                        "version {seq} to {n} canary node(s); everyone else after {} s if the guard passes",
                        rcfg.bake_secs
                    ),
                );
                rollout_marker(
                    "canary",
                    seq,
                    None,
                    format!("rollout: version {seq} to {n} canary node(s) first"),
                );
                format!(" to {n} canary node(s)")
            }
            Mode::Stable => {
                if !self.cluster.publish_as(epoch, signed, blobs) {
                    // The next pass finds the new role and waits.
                    warn!(
                        epoch,
                        "cluster: no longer the primary of this epoch; not publishing"
                    );
                    return;
                }
                if let Some(old) = self.ro.active.take() {
                    self.versions
                        .set_outcome(old.version, rollout::outcome::SUPERSEDED, None);
                }
                self.stable = (epoch, seq);
                self.stable_shared.clone_from(&g.shared);
                self.canary = None;
                let outcome = if self.ro.pinned.is_some() {
                    rollout::outcome::PINNED_TO
                } else {
                    rollout::outcome::STABLE
                };
                self.versions.record(Self::entry(&m, outcome), usize::MAX);
                String::new()
            }
        };
        let commit = m
            .source
            .as_ref()
            .map(|s| s.commit.clone())
            .unwrap_or_default();
        // REQ: OBS-033 — the reload's marker gets this version's sequence (a new commit: Git).
        if changed && let Some(a) = crate::annotations::get() {
            let git = !commit.is_empty() && commit != self.cluster.local_state().source_commit;
            a.published(seq, git, now);
        }
        // REQ: CLU-013 — while a canary version bakes, the nodes waiting for it aren't behind.
        let canary_of = if self.ro.active.is_some() {
            self.stable.1
        } else {
            0
        };
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.source_commit = commit;
            l.canary_of = canary_of;
        });
        self.cluster.set_sync_status(|s| {
            s.epoch = m.epoch;
            s.seq = seq;
            s.created_ms = now;
            s.applied_ms = now;
            s.error = None;
        });
        if changed {
            info!(epoch, seq, filter = ?g.filter_version, emergency = self.emergency, "published cluster configuration{to}");
            self.cluster.event(
                "published",
                &self.cluster.identity.meta.node_id,
                format!(
                    "version {seq}{}{}{to}",
                    g.filter_version
                        .map_or(String::new(), |v| format!(", filter snapshot {v}")),
                    if new_epoch {
                        format!(" (epoch {epoch})")
                    } else {
                        String::new()
                    }
                ),
            );
        }
        self.last = Published {
            epoch,
            seq,
            config: g.config_hash.clone(),
            filter: g.filter_version,
            created_ms: now,
            meta: g.meta_hash.clone(),
            base: epoch_base,
            identities: g.identities_hash.clone(),
            acks: g.acks_hash.clone(),
        };
        self.persist(g.filter.as_ref());
        self.first = false;
        self.force = false;
    }

    /// What the primary knows of every node now (the rollout's inputs).
    fn samples(&self) -> Vec<rollout::Sample> {
        let me = self.cluster.local_state();
        let mut v = vec![rollout::Sample {
            node: self.cluster.identity.meta.node_id.clone(),
            qps: me.qps,
            servfail_permille: me.servfail_permille,
            ready: me.ready,
            connected: true,
            applied_seq: self.last.seq,
            sync_error: None,
            probe_failing: me.probe_failing,
        }];
        v.extend(self.cluster.members().into_iter().map(|m| rollout::Sample {
            node: m.node_id,
            qps: m.qps,
            servfail_permille: m.servfail_permille,
            ready: m.ready,
            connected: m.connected,
            applied_seq: m.applied_seq,
            sync_error: (!m.sync_error.is_empty()).then_some(m.sync_error),
            probe_failing: m.probe_failing,
        }));
        v
    }

    /// Every few seconds: the guard's samples, its verdict on a version baking, and the status.
    async fn tick(&mut self, epoch: u64) {
        if self.last_guard.is_some_and(|t| t.elapsed() < GUARD_EVERY) {
            return;
        }
        self.last_guard = Some(std::time::Instant::now());
        let now = now_ms();
        let samples = self.samples();
        self.guard.observe(now, &samples);
        let rcfg = self.sources.config.load().cluster.rollout.clone();
        // REQ: CLU-013 — canaries set and none online: changes skip the bake (rollout_stuck).
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        if spec.is_empty() || !self.canary_peers(&spec).is_empty() {
            self.canaries_offline_since = None;
        } else {
            self.canaries_offline_since.get_or_insert(now);
        }
        if let Some(a) = self.ro.active.clone() {
            let mut judged: BTreeSet<String> = a.canaries.iter().cloned().collect();
            judged.insert(self.cluster.identity.meta.node_id.clone());
            match self.guard.verdict(&a, &rcfg, now, &samples, &judged) {
                rollout::Verdict::Baking => {
                    let (answers, servfails) = self.guard.share(&judged, a.started_ms, now);
                    self.last_readings = Some(rollout::Readings {
                        before_pct: a.before_pct,
                        after_pct: (answers > 0.0).then(|| servfails / answers * 100.0),
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        answers: answers as u64,
                        reason: None,
                    });
                }
                rollout::Verdict::Pass(r) => {
                    let _ = self.promote(epoch, r, "the guard");
                }
                rollout::Verdict::Fail(r) => {
                    let reason = r
                        .reason
                        .clone()
                        .unwrap_or_else(|| "the guard failed".into());
                    warn!(seq = a.version.1, "cluster: rollout failed: {reason}");
                    self.cluster.event(
                        "rollout_failed",
                        &self.cluster.identity.meta.node_id,
                        format!("version {}: {reason}", a.version.1),
                    );
                    rollout_marker(
                        "failed",
                        a.version.1,
                        None,
                        format!(
                            "rollout of version {} failed and was pinned back: {reason}",
                            a.version.1
                        ),
                    );
                    self.last_readings = Some(r.clone());
                    self.last_failure = Some(rollout::Failure {
                        version: a.version,
                        reason: reason.clone(),
                        at_ms: now,
                    });
                    self.count("failed");
                    let _ = self
                        .pin(
                            epoch,
                            a.stable,
                            "the guard",
                            &reason,
                            rollout::outcome::FAILED,
                            Some(r),
                        )
                        .await;
                }
            }
        }
        self.report(&rcfg, &samples);
    }

    /// The status the API shows.
    fn report(&self, rcfg: &telltale_config::RolloutConfig, samples: &[rollout::Sample]) {
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        let registry = self.cluster.identity.registry();
        let members = self.cluster.members();
        let nodes = samples
            .iter()
            .map(|s| {
                let site = members.iter().find(|m| m.node_id == s.node).map_or_else(
                    || self.cluster.identity.meta.site.clone(),
                    |m| m.site.clone(),
                );
                let ephemeral = registry.iter().any(|r| r.node_id == s.node && r.ephemeral);
                rollout::NodeRow {
                    canary: self.ro.active.as_ref().map_or_else(
                        || rollout::is_canary(&spec, &s.node, &site, ephemeral),
                        |a| a.canaries.contains(&s.node),
                    ),
                    node: s.node.clone(),
                    site,
                    applied_seq: s.applied_seq,
                    ready: s.ready,
                    connected: s.connected,
                    servfail_permille: s.servfail_permille,
                }
            })
            .collect();
        self.sources.rollout.set_status(rollout::Status {
            primary: true,
            emergency: self.emergency,
            canaries: spec,
            bake_secs: rcfg.bake_secs,
            stable: self.stable,
            active: self.ro.active.clone(),
            readings: self.last_readings.clone(),
            pinned: self.ro.pinned.clone(),
            nodes,
            skipped: self.skipped.clone(),
            waiting_since_ms: self.waiting_since_ms,
            canaries_offline_since_ms: self.canaries_offline_since,
            last_failure: self.last_failure.clone(),
            counts: self.counts.clone(),
        });
    }

    fn count(&mut self, outcome: &str) {
        *self.counts.entry(outcome.to_owned()).or_default() += 1;
    }

    /// The canary version to everyone (the guard passed, or an operator said so).
    fn promote(&mut self, epoch: u64, readings: rollout::Readings, by: &str) -> rollout::Reply {
        let Some(active) = self.ro.active.clone() else {
            return Err((
                telltale_api::problem::Code::NoRollout,
                "no version is baking".into(),
            ));
        };
        let Some(canary) = self.canary.take() else {
            return Err((
                telltale_api::problem::Code::NoRollout,
                "the canary version is gone".into(),
            ));
        };
        // The same content as a new version for everyone, marked stable: versions never go
        // backwards, and no node keeps a manifest that says "canary" after the bake.
        let now = now_ms();
        let seq = self.last.seq + 1;
        let mut next = canary.manifest.clone();
        next.seq = seq;
        next.created_ms = now;
        next.rollout = None;
        let signed = match Signed::sign(&next, &canary.key) {
            Ok(s) => s,
            Err(e) => {
                self.canary = Some(canary);
                return Err((
                    telltale_api::problem::Code::Internal,
                    format!("signing: {e}"),
                ));
            }
        };
        if !self.cluster.publish_as(epoch, signed, canary.blobs) {
            return Err((
                telltale_api::problem::Code::Conflict,
                "this node isn't the primary of the epoch any more".into(),
            ));
        }
        self.versions.set_outcome(
            active.version,
            rollout::outcome::PROMOTED,
            Some(readings.clone()),
        );
        let mut entry = Self::entry(&next, rollout::outcome::STABLE);
        entry.by = format!("version {} promoted ({by})", active.version.1);
        self.versions.record(entry, usize::MAX);
        self.stable = (epoch, seq);
        self.stable_shared = canary.shared;
        self.ro.active = None;
        self.last_readings = Some(readings);
        self.last.seq = seq;
        self.last.created_ms = now;
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.canary_of = 0;
        });
        self.cluster.set_sync_status(|s| {
            s.seq = seq;
            s.created_ms = now;
            s.applied_ms = now;
        });
        self.count("promoted");
        self.cluster.event(
            "rollout_promoted",
            &self.cluster.identity.meta.node_id,
            format!("version {} to every node as {seq} ({by})", active.version.1),
        );
        rollout_marker(
            "promoted",
            seq,
            None,
            format!(
                "rollout: version {} to every node as {seq} ({by})",
                active.version.1
            ),
        );
        info!(
            seq,
            canary = active.version.1,
            "cluster: rollout promoted ({by})"
        );
        self.persist(None);
        Ok(format!(
            "version {}.{} goes to every node (as {}.{seq})",
            active.version.0, active.version.1, epoch
        ))
    }

    /// REQ: CLU-013 — pins the cluster to `to`: a new version serving `to`'s content, on every
    /// node and on this one, until unpinned. A rollout in progress ends with `outcome`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // check, build, publish, apply
    async fn pin(
        &mut self,
        epoch: u64,
        to: (u64, u64),
        by: &str,
        reason: &str,
        outcome: &str,
        readings: Option<rollout::Readings>,
    ) -> rollout::Reply {
        use telltale_api::problem::Code;
        if self.emergency {
            return Err((
                Code::Conflict,
                "an emergency primary doesn't publish new versions".into(),
            ));
        }
        let Some(entry) = self.versions.find(to).cloned() else {
            return Err((
                Code::VersionUnknown,
                format!("version {}.{} isn't among the kept versions", to.0, to.1),
            ));
        };
        let Some(store) = self.store.clone() else {
            return Err((Code::Internal, "the blob store isn't open".into()));
        };
        if let Some(b) = entry.blobs().iter().find(|b| !store.has(b)) {
            return Err((
                Code::VersionBlobsMissing,
                format!(
                    "version {}.{}'s file {} is no longer kept",
                    to.0, to.1, b.name
                ),
            ));
        }
        let Gather::Ready(mut g) = self.gather().await else {
            return Err((Code::Internal, "nothing to publish".into()));
        };
        let Ok(shared) = store.read(&entry.config) else {
            return Err((
                Code::VersionBlobsMissing,
                "the version's configuration is missing".into(),
            ));
        };
        g.config_hash.clone_from(&entry.config.hash);
        g.shared = shared;
        g.filter = entry
            .filter
            .as_ref()
            .and_then(|f| self.store_paths(f).map(|p| (f.clone(), p)));
        g.filter_version = entry.filter.as_ref().map(|f| f.version);
        let pin = PinInfo {
            to,
            since_ms: now_ms(),
            by: by.to_owned(),
            reason: reason.to_owned(),
        };
        let previous_pin = self.ro.pinned.replace(pin.clone());
        let seq = self.last.seq + 1;
        let (m, blobs) = self.build(&g, epoch, seq, self.last.base, None);
        let signed = match Signed::sign(&m, &g.key) {
            Ok(s) => s,
            Err(e) => {
                self.ro.pinned = previous_pin;
                return Err((Code::Internal, format!("signing: {e}")));
            }
        };
        if !self.cluster.publish_as(epoch, signed, blobs) {
            self.ro.pinned = previous_pin;
            return Err((
                Code::Conflict,
                "this node isn't the primary of the epoch any more".into(),
            ));
        }
        if let Some(a) = self.ro.active.take() {
            self.versions.set_outcome(a.version, outcome, readings);
        }
        self.canary = None;
        if let Ok(b) = serde_json::to_vec_pretty(&m) {
            let _ = write_atomic(&self.cdir.join(rollout::PINNED), &b);
        }
        self.versions
            .record(Self::entry(&m, rollout::outcome::PINNED_TO), usize::MAX);
        self.stable = (epoch, seq);
        self.stable_shared.clone_from(&g.shared);
        let now = now_ms();
        self.last = Published {
            epoch,
            seq,
            config: g.config_hash.clone(),
            filter: g.filter_version,
            created_ms: now,
            meta: g.meta_hash.clone(),
            base: self.last.base,
            identities: g.identities_hash.clone(),
            acks: g.acks_hash.clone(),
        };
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.canary_of = 0;
        });
        self.persist(None);
        self.cluster.event(
            "pinned",
            &self.cluster.identity.meta.node_id,
            format!("to version {}.{} by {by}: {reason}", to.0, to.1),
        );
        warn!(to = ?to, by, reason, "cluster: pinned");
        apply_pin_locally(&self.sources, &store, &m).await;
        Ok(format!(
            "pinned to version {}.{} (published as {seq})",
            to.0, to.1
        ))
    }

    /// REQ: CLU-013 — unpins: this node serves its own configuration again, and the next pass
    /// publishes it (through a rollout when canaries are set).
    async fn unpin(&mut self, by: &str) -> rollout::Reply {
        if self.ro.pinned.take().is_none() {
            return Err((
                telltale_api::problem::Code::Conflict,
                "the cluster isn't pinned".into(),
            ));
        }
        let _ = std::fs::remove_file(self.cdir.join(rollout::PINNED));
        let _ = self.ro.save(&self.cdir);
        self.force = true;
        self.cluster.event(
            "unpinned",
            &self.cluster.identity.meta.node_id,
            format!("by {by}"),
        );
        info!(by, "cluster: unpinned");
        unapply_pin_locally(&self.sources).await;
        Ok("unpinned: the current configuration is published again".to_owned())
    }

    /// The operators' commands queued since the last pass.
    async fn commands(&mut self, epoch: u64) {
        while let Some((cmd, reply)) = self.sources.rollout.next() {
            let what = match &cmd {
                rollout::Cmd::Promote { .. } => None,
                rollout::Cmd::Abort { .. } => Some("aborted"),
                rollout::Cmd::Pin { .. } => Some("pinned"),
                rollout::Cmd::Unpin { .. } => Some("unpinned"),
            };
            let who = match &cmd {
                rollout::Cmd::Promote { by }
                | rollout::Cmd::Abort { by }
                | rollout::Cmd::Pin { by, .. }
                | rollout::Cmd::Unpin { by } => by.clone(),
            };
            let r = match cmd {
                rollout::Cmd::Promote { by } => {
                    let r = self.last_readings.clone().unwrap_or_default();
                    self.promote(epoch, r, &format!("promoted by {by}"))
                }
                rollout::Cmd::Abort { by } => match self.ro.active.clone() {
                    Some(a) => {
                        self.pin(
                            epoch,
                            a.stable,
                            &by,
                            &format!("aborted by {by}"),
                            rollout::outcome::ABORTED,
                            self.last_readings.clone(),
                        )
                        .await
                    }
                    None => Err((
                        telltale_api::problem::Code::NoRollout,
                        "no version is baking".into(),
                    )),
                },
                rollout::Cmd::Pin { to, by, reason } => {
                    self.pin(epoch, to, &by, &reason, rollout::outcome::ABORTED, None)
                        .await
                }
                rollout::Cmd::Unpin { by } => self.unpin(&by).await,
            };
            if let (Ok(done), Some(w)) = (&r, what) {
                self.count(w);
                // REQ: OBS-033 — operators' rollout commands are markers too.
                rollout_marker(w, self.last.seq, Some(who), format!("rollout: {done}"));
            }
            // The status shows the outcome before the answer goes back.
            let rcfg = self.sources.config.load().cluster.rollout.clone();
            let samples = self.samples();
            self.report(&rcfg, &samples);
            let _ = reply.send(r);
        }
    }
}

/// REQ: OBS-033 — a `rollout.stage` marker on the primary.
fn rollout_marker(stage: &str, seq: u64, actor: Option<String>, summary: String) {
    crate::annotations::record(telltale_api::model::Annotation {
        stage: Some(stage.to_owned()),
        version: Some(seq.to_string()),
        actor,
        href: Some("#/cluster?tab=rollouts".into()),
        ..crate::annotations::marker("rollout.stage", crate::annotations::now_ms(), summary)
    });
}

/// REQ: CLU-013 — this node serves the pinned version: its snapshot (installed beside the
/// compiled ones, under `snapshots/pinned-<version>`, which no compile prunes) and, through
/// the reload, its configuration (`replication::effective` reads `pinned.json`).
async fn apply_pin_locally(sources: &Arc<Sources>, store: &BlobStore, m: &ClusterManifest) {
    let cfg = sources.config.load_full();
    if let Some(f) = &m.filter {
        let dir = data_dir(&cfg)
            .join("snapshots")
            .join(format!("pinned-{}", f.version));
        let installed = (|| -> Result<(), String> {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            for b in &f.blobs {
                if !safe_name(&b.name) {
                    return Err(format!("unsafe blob name `{}`", b.name));
                }
                let src = store.path(&b.hash).ok_or("bad blob hash")?;
                let dst = dir.join(&b.name);
                if std::fs::hard_link(&src, &dst).is_err() {
                    std::fs::copy(&src, &dst).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        })();
        match installed {
            Ok(()) => {
                sources
                    .pipeline
                    .filter_pin
                    .store(Some(Arc::new(dir.clone())));
                Publisher::new(Arc::clone(&sources.pipeline)).publish(dir);
            }
            Err(e) => error!("cluster: can't install the pinned snapshot: {e}"),
        }
    }
    reload_now(sources).await;
}

/// Back to this node's own snapshot (the newest compiled) and configuration.
async fn unapply_pin_locally(sources: &Arc<Sources>) {
    let cfg = sources.config.load_full();
    let snapshots = data_dir(&cfg).join("snapshots");
    sources.pipeline.filter_pin.store(None);
    let newest = std::fs::read_dir(&snapshots)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let v = e.file_name().to_str()?.parse::<u64>().ok()?;
            e.path().join(MANIFEST).is_file().then(|| (v, e.path()))
        })
        .max_by_key(|(v, _)| *v);
    if let Some((_, dir)) = newest {
        Publisher::new(Arc::clone(&sources.pipeline)).publish(dir);
    }
    for e in std::fs::read_dir(&snapshots)
        .into_iter()
        .flatten()
        .flatten()
    {
        if e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("pinned-"))
        {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    reload_now(sources).await;
}

/// Reloads the configuration and waits for it (bounded).
async fn reload_now(sources: &Sources) {
    let (tx, rx) = oneshot::channel();
    if sources.reload.send(tx).await.is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(15), rx).await;
    }
}

/// Primary side (CLU-003, CLU-013): republishes whenever the shared configuration or the
/// snapshot changes, to the canary nodes first when `[cluster.rollout] canaries` names some
/// that are online, then to everyone once the guard passes. An emergency primary (ADR-048)
/// republishes the last authoritative version once, in its new epoch, and never changes it; a
/// pinned cluster publishes the pinned version's content until it's unpinned.
async fn publish_loop(
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    mut stop: watch::Receiver<bool>,
    emergency: bool,
) {
    let Some(mut p) = Primary::open(Arc::clone(&cluster), Arc::clone(&sources), emergency) else {
        return;
    };
    // REQ: CLU-013 — a pinned primary serves the pinned version from the start.
    if let (Some(m), Some(store)) = (p.pinned_manifest(), p.store.clone()) {
        apply_pin_locally(&sources, &store, &m).await;
    }
    loop {
        // REQ: CLU-005 — in automatic failover, publish only while the lease holds (ADR-056).
        // ADR-049 — with a Git source, nothing is published before the first good commit.
        let git_waiting = {
            let c = sources.config.load();
            c.cluster.git.is_some()
                && crate::gitsource::status(&c)
                    .and_then(|s| s.commit)
                    .is_none()
        };
        // ADR-051 — the role and epoch together: a node fenced since the check above must not
        // publish (least of all in the new primary's epoch); `publish_as` checks again.
        let (role, epoch) = cluster.role();
        if !cluster.may_publish()
            || git_waiting
            || !matches!(role, node::Role::Primary | node::Role::Emergency)
        {
            // REQ: CLU-013 — a node that stopped publishing doesn't report a rollout.
            if sources.rollout.status().primary {
                sources.rollout.set_status(rollout::Status::default());
            }
            tokio::select! {
                r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
                () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
            }
            continue;
        }
        p.commands(epoch).await;
        match p.gather().await {
            Gather::Ready(g) => p.publish(epoch, &g),
            Gather::Skip => {}
            Gather::Stop => return,
        }
        p.tick(epoch).await;
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(PUBLISH_EVERY) => {}
        }
    }
}

/// REQ: CLU-008 — what this node reports in its heartbeats: queries per second and SERVFAIL
/// share over the last minute, upstream p90 this hour, readiness, uptime, and (T6.14) where it
/// runs in Kubernetes, when it started, and its cache. Every 5 s, off the query path (the
/// aggregator's data and the cache's counters).
async fn serving_loop(
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    mut stop: watch::Receiver<bool>,
) {
    use telltale_telemetry::agg::{HourSel, LatencyKey, Resolution};
    let (kube_node, pod) = kube_names(|k| std::env::var(k).ok());
    let started_ms =
        now_ms().saturating_sub(u64::try_from(sources.started.elapsed().as_millis()).unwrap_or(0));
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (total, servfail, cache, p90) = {
            let agg = sources.pipeline.telemetry.aggregates();
            let mut cache = CacheAnswers::default();
            let (t, s) = agg
                .series(Resolution::Second, now.saturating_sub(60), now)
                .iter()
                .fold((0u64, 0u64), |(t, s), (_, c)| {
                    cache.add(&c.status);
                    (t + u64::from(c.total), s + u64::from(c.rcode[2]))
                });
            (
                t,
                s,
                cache,
                agg.latency(LatencyKey::StageUpstream, HourSel::Current)
                    .map_or(0, |p| p.p90),
            )
        };
        // REQ: OPS-010 — heartbeats say whether it *serves* DNS: a node in maintenance does
        // (it only asks balancers to stop sending), and carries its window separately.
        let ready = sources.readiness.serving();
        let uptime = sources.started.elapsed().as_secs();
        let host = sources.host.latest();
        let cache_hit_permille = hit_permille(cache.hits, cache.misses);
        let cache_entries = u64::try_from(sources.cache.stats().entries).ok();
        // REQ: CLU-008 (ADR-340) — `[node] name` as it is now.
        cluster.set_name(&sources.config.load().node.name);
        cluster.set_local(|l| {
            l.qps = total / 60;
            l.queries_last_minute = total;
            l.servfail_permille =
                u32::try_from((servfail * 1000).checked_div(total).unwrap_or(0)).unwrap_or(1000);
            l.p90_us = p90;
            l.ready = ready;
            l.uptime_s = uptime;
            l.host = host;
            l.kube_node.clone_from(&kube_node);
            l.pod.clone_from(&pod);
            l.started_ms = started_ms;
            l.cache_entries = cache_entries;
            l.cache_hit_permille = cache_hit_permille;
        });
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
}

/// REQ: CLU-008 (T6.14) — the Kubernetes node and pod this process runs in: the chart passes
/// them through the downward API (`TELLTALE_KUBE_NODE`, `TELLTALE_POD`); in a pod without them,
/// the pod name is the host name. Both are empty outside Kubernetes.
fn kube_names(env: impl Fn(&str) -> Option<String>) -> (String, String) {
    let get = |k: &str| {
        env(k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let node = get("TELLTALE_KUBE_NODE").unwrap_or_default();
    let pod = get("TELLTALE_POD")
        .or_else(|| get("KUBERNETES_SERVICE_HOST").and_then(|_| get("HOSTNAME")))
        .unwrap_or_default();
    (node, pod)
}

/// Hits per thousand lookups; none without lookups.
/// REQ: CLU-008 — a node's answers that looked in the cache, as the dashboard counts them: fresh
/// hits and expired answers served (refreshed in the background, or stale because upstreams
/// failed) are hits; forwarded answers and SERVFAILs from the upstreams are misses. The cache's
/// own counters call every expired entry a miss, so the Cluster page disagreed with the
/// dashboard (2026-10-14 review: resolvers 0 %).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CacheAnswers {
    hits: u64,
    misses: u64,
}

impl CacheAnswers {
    fn add(&mut self, status: &[u32; telltale_telemetry::N_STATUS]) {
        use telltale_telemetry::Status;
        let n = |s: Status| u64::from(status[s as usize]);
        self.hits += n(Status::Cached) + n(Status::Refreshed) + n(Status::Stale);
        self.misses += n(Status::Forwarded) + n(Status::ServFail);
    }
}

fn hit_permille(hits: u64, misses: u64) -> Option<u32> {
    let looked = hits.checked_add(misses)?;
    (looked > 0).then(|| u32::try_from(hits.saturating_mul(1000) / looked).unwrap_or(1000))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// REQ: CLU-008 (T6.14) — node and pod names from the chart's variables, the pod name from
    /// HOSTNAME in other pods, nothing outside Kubernetes.
    #[test]
    fn clu_008_kube_names() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            kube_names(env(&[
                ("TELLTALE_KUBE_NODE", "k3s-1"),
                ("TELLTALE_POD", "telltale-0"),
                ("HOSTNAME", "x")
            ])),
            ("k3s-1".into(), "telltale-0".into())
        );
        assert_eq!(
            kube_names(env(&[
                ("KUBERNETES_SERVICE_HOST", "10.43.0.1"),
                ("HOSTNAME", "dns-7f9c")
            ])),
            (String::new(), "dns-7f9c".into())
        );
        assert_eq!(
            kube_names(env(&[("HOSTNAME", "pi")])),
            (String::new(), String::new())
        );
        assert_eq!(hit_permille(0, 0), None);
        assert_eq!(hit_permille(812, 188), Some(812));
        assert_eq!(hit_permille(5, 0), Some(1000));
    }

    // REQ: CLU-008 (2026-10-14 review) — refreshed and stale answers came from the cache, as on
    // the dashboard; blocked and local answers never looked.
    #[test]
    fn clu_008_cache_hits_count_refreshed_answers() {
        use telltale_telemetry::{N_STATUS, Status};
        let mut s = [0u32; N_STATUS];
        s[Status::Cached as usize] = 50;
        s[Status::Refreshed as usize] = 30;
        s[Status::Stale as usize] = 1;
        s[Status::Forwarded as usize] = 18;
        s[Status::ServFail as usize] = 1;
        s[Status::Blocked as usize] = 400;
        s[Status::Local as usize] = 9;
        let mut c = CacheAnswers::default();
        c.add(&s);
        c.add(&[0; N_STATUS]);
        assert_eq!(
            c,
            CacheAnswers {
                hits: 81,
                misses: 19
            }
        );
        assert_eq!(hit_permille(c.hits, c.misses), Some(810));
    }

    #[test]
    fn clu_003_blob_names_from_the_network_are_plain_file_names() {
        assert!(safe_name("subtree-0.fst") && safe_name("manifest.json"));
        assert!(!safe_name("../x") && !safe_name("a/b") && !safe_name(".hidden") && !safe_name(""));
    }

    /// What a test subscriber saw: each event's level and its fields, message included.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            use std::fmt::Write as _;
            #[derive(Default)]
            struct Text(String);
            impl tracing::field::Visit for Text {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    let _ = write!(self.0, " {}={value:?}", field.name());
                }
            }
            let mut t = Text::default();
            event.record(&mut t);
            if let Ok(mut v) = self.0.lock() {
                v.push((*event.metadata().level(), t.0));
            }
        }
    }

    // REQ: CLU-006 (ADR-051, ADR-205; GitHub issue #121) — a node that has been a replica carries
    // on from the cluster version it applied when it is the primary again, so the shared sections
    // of its own configuration file aren't used. That was silent: the reload now says so, with
    // the sections, once per version (every change made through the API is a reload).
    #[test]
    fn clu_006_a_primary_that_carries_on_from_the_cluster_version_says_so_once() {
        use telltale_cluster::node::Identity;
        use tracing_subscriber::layer::SubscriberExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mut id = Identity::init(
            dir.path(),
            "home",
            vec!["https://node.example.test:8443".into()],
            "home",
        )
        .unwrap();
        id.save_role(Role::Replica, 1).unwrap();
        id.save_role(Role::Primary, 2).unwrap();
        let toml = format!(
            "[node]\ndata_dir = '{}'\n[[record]]\nname = \"own.example.test\"\ntype = \"A\"\nvalue = \"10.0.0.7\"\n",
            dir.path().display()
        );
        let file = telltale_config::Loader::new()
            .toml_str("t.toml", &toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config;
        // The version it applied as a replica: the cluster's shared sections, without that name.
        let shared = serde_json::to_vec(&shared_part(&Config::default())).unwrap();
        let blob = blob_ref("config.json", &shared);
        BlobStore::open(dir.path())
            .unwrap()
            .put(&blob, &shared)
            .unwrap();
        let applied = |seq: u64| {
            let m = ClusterManifest {
                cluster_id: id.meta.cluster_id.clone(),
                epoch: 1,
                seq,
                primary: "the-node-it-followed".into(),
                config: blob.clone(),
                authority: "api".into(),
                schema: telltale_cluster::sync::SCHEMA,
                ..ClusterManifest::default()
            };
            std::fs::write(
                node::dir_of(dir.path()).join(APPLIED),
                serde_json::to_vec_pretty(&m).unwrap(),
            )
            .unwrap();
        };
        applied(4_205);
        let seen = Logged::default();
        let sub = tracing_subscriber::registry().with(seen.clone());
        crate::test_log::with_default(sub, || {
            // Two reloads on that version, then one on the next.
            let c = effective(&file);
            assert!(c.record.is_empty(), "the cluster's version is in effect");
            let _ = effective(&file);
            applied(4_206);
            let _ = effective(&file);
        });
        let lines: Vec<(tracing::Level, String)> = seen
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, t)| t.contains("carries on from the cluster version"))
            .cloned()
            .collect();
        assert_eq!(lines.len(), 2, "once per version: {lines:?}");
        assert_eq!(lines[0].0, tracing::Level::WARN, "{lines:?}");
        assert!(
            lines[0].1.contains("seq=4205") && lines[0].1.contains("\"record\""),
            "it names the version and the sections: {lines:?}"
        );
        assert!(lines[1].1.contains("seq=4206"), "{lines:?}");
    }

    // REQ: CLU-006 (ADR-051, ADR-205; GitHub issue #121) — what a node says about its file's
    // shared sections is said once per role, not once per node: a replica that warned, was
    // promoted and stepped down again warns again, though its sections didn't change; so does a
    // primary elected again on the version it noted. Each node (data directory) keeps its own.
    #[test]
    fn clu_006_a_role_change_says_it_again() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path(), other.path());
        // A replica with leftovers: said once, not at every replicated change.
        assert!(say_once(a, Said::Replica(s(&["record"]))));
        assert!(!say_once(a, Said::Replica(s(&["record"]))));
        // Promoted: the primary says it carries on; again only for a new version or set.
        assert!(say_once(a, Said::CarriedOn((1, 31), s(&["record"]))));
        assert!(!say_once(a, Said::CarriedOn((1, 31), s(&["record"]))));
        assert!(say_once(a, Said::CarriedOn((1, 32), s(&["record"]))));
        // Stepped down: the same sections, warned again (the old memory kept it quiet).
        assert!(say_once(a, Said::Replica(s(&["record"]))));
        // Elected again on the version it noted before: said again.
        assert!(say_once(a, Said::CarriedOn((1, 32), s(&["record"]))));
        // Another node keeps its own memory.
        assert!(say_once(b, Said::Replica(s(&["record"]))));
        assert!(!say_once(a, Said::CarriedOn((1, 32), s(&["record"]))));
    }

    // ---- ADR-251: the plugin upstreams of a version that came from another node ----

    /// A primary's configuration with a plain upstream and a plugin one, both in the default group.
    fn shared_with_plugin() -> Config {
        telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[upstream]]\nname = \"plain\"\nurl = \"udp://9.9.9.9\"\n[[upstream]]\nname = \"bridge\"\nurl = \"exec:///usr/local/bin/bridge\"\nargs = [\"--zone\", \"lab\"]\n[[upstream_group]]\nname = \"default\"\nmembers = [\"plain\", \"bridge\"]\n",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config
    }

    /// This node's own configuration, with its data directory at `dir`.
    pub(super) fn own_config(dir: &Path, toml: &str) -> Config {
        let mut c = telltale_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        c.node.data_dir = telltale_config::SafeString::new(dir.to_str().unwrap()).unwrap();
        c
    }

    /// Makes `dir` a cluster member that last applied, as a replica, a version whose shared
    /// sections are `shared`'s; with `primary`, it is the primary of epoch 2 since (a promotion).
    fn applied_version(dir: &Path, shared: &Config, primary: bool) {
        let mut id = node::Identity::init(
            dir,
            "home",
            vec!["https://node.example.test:8443".into()],
            "home",
        )
        .unwrap();
        id.save_role(Role::Replica, 1).unwrap();
        if primary {
            id.save_role(Role::Primary, 2).unwrap();
        }
        write_applied(dir, &id.meta.cluster_id, shared, 7);
    }

    /// Writes `shared`'s shared sections as the version the node at `dir` last applied.
    fn write_applied(dir: &Path, cluster_id: &str, shared: &Config, seq: u64) {
        write_applied_at(dir, cluster_id, shared, (1, seq));
    }

    pub(crate) fn write_applied_at(
        dir: &Path,
        cluster_id: &str,
        shared: &Config,
        (epoch, seq): (u64, u64),
    ) {
        let bytes = serde_json::to_vec(&shared_part(shared)).unwrap();
        let blob = blob_ref("config.json", &bytes);
        BlobStore::open(dir).unwrap().put(&blob, &bytes).unwrap();
        let m = ClusterManifest {
            cluster_id: cluster_id.to_owned(),
            epoch,
            seq,
            primary: "the-other-primary".into(),
            config: blob,
            authority: "api".into(),
            schema: telltale_cluster::sync::SCHEMA,
            ..ClusterManifest::default()
        };
        std::fs::write(
            node::dir_of(dir).join(APPLIED),
            serde_json::to_vec_pretty(&m).unwrap(),
        )
        .unwrap();
    }

    fn upstream_names(c: &Config) -> Vec<String> {
        c.upstream.iter().map(|u| u.name.to_string()).collect()
    }

    /// The line of a file that defines `bridge` as `shared_with_plugin` does.
    const OWN_BRIDGE: &str = "[[upstream]]\nname = \"bridge\"\nurl = \"exec:///usr/local/bin/bridge\"\nargs = [\"--zone\", \"lab\"]\n";

    // REQ: UPS-011, CLU-003 (ADR-251) — a replica that starts from the version it last applied
    // (`applied.json`, before it contacts the primary) runs the plain upstream and leaves the plugin
    // one out, and the group that named it keeps the plain one; with the key it runs both.
    #[test]
    fn ups_011_a_replica_starting_from_applied_json_leaves_out_shared_plugins() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &shared_with_plugin(), false);
        let cfg = effective(&own_config(dir.path(), ""));
        assert_eq!(upstream_names(&cfg), ["plain"]);
        assert_eq!(cfg.upstream_group[0].members.len(), 1);
        let cfg = effective(&own_config(
            dir.path(),
            "[cluster]\naccept_shared_plugins = true\n",
        ));
        assert_eq!(upstream_names(&cfg), ["plain", "bridge"]);
    }

    // REQ: UPS-011 (ADR-251) — a node whose own file defines the same plugin upstream runs the
    // cluster's (setups that keep one file on every node); the same name with other arguments is
    // left out.
    #[test]
    fn ups_011_a_replica_runs_a_shared_plugin_its_own_file_defines_identically() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &shared_with_plugin(), false);
        let same = effective(&own_config(dir.path(), OWN_BRIDGE));
        assert_eq!(upstream_names(&same), ["plain", "bridge"]);
        assert_eq!(same.upstream_group[0].members.len(), 2);
        let other = OWN_BRIDGE.replace("lab", "home");
        let other = effective(&own_config(dir.path(), &other));
        assert_eq!(upstream_names(&other), ["plain"]);
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — a primary promoted from a replica carries on from a version
    // that came from another node, so it runs it only as its own file allows; a primary that never
    // applied another node's version publishes its own files.
    #[test]
    fn ups_011_a_promoted_primary_is_held_to_its_key_and_a_first_primary_is_not() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &shared_with_plugin(), true);
        let own = own_config(dir.path(), "");
        assert!(!shared_is_own(&own));
        assert_eq!(upstream_names(&effective(&own)), ["plain"]);
        let allow = own_config(dir.path(), "[cluster]\naccept_shared_plugins = true\n");
        assert_eq!(upstream_names(&effective(&allow)), ["plain", "bridge"]);

        let first = tempfile::tempdir().unwrap();
        let mut id = node::Identity::init(
            first.path(),
            "home",
            vec!["https://node.example.test:8443".into()],
            "home",
        )
        .unwrap();
        id.save_role(Role::Primary, 1).unwrap();
        let file = {
            let mut c = shared_with_plugin();
            c.node.data_dir =
                telltale_config::SafeString::new(first.path().to_str().unwrap()).unwrap();
            c
        };
        assert!(shared_is_own(&file));
        assert_eq!(upstream_names(&effective(&file)), ["plain", "bridge"]);
        assert!(effective_and_received(&file).1.is_none());
    }

    /// The shared configuration of a primary with a plugin upstream, a group of only that upstream
    /// and a route to the group (what a promoted replica without the key leaves out of what it runs).
    fn shared_with_plugin_route() -> Config {
        let mut primary = shared_with_plugin();
        primary.upstream_group.push(
            serde_json::from_value(serde_json::json!({"name": "lab", "members": ["bridge"]}))
                .unwrap(),
        );
        primary.route.push(
            serde_json::from_value(
                serde_json::json!({"match_suffix": ["lab.test"], "upstream_group": "lab"}),
            )
            .unwrap(),
        );
        primary
    }

    /// The publisher of the node at `dir` (a member that is primary), on `src`, as the primary's
    /// loop opens it.
    pub(super) fn publisher(dir: &Path, src: &Arc<Sources>) -> Primary {
        let id = node::Identity::load(dir).unwrap().unwrap();
        Primary::open(Cluster::new(id, "0.1.0"), Arc::clone(src), false).unwrap()
    }

    /// What `p` publishes now: the shared configuration of its next version, from the real
    /// `gather`.
    pub(super) async fn gathered_shared(p: &mut Primary) -> Vec<u8> {
        match p.gather().await {
            Gather::Ready(g) => g.shared,
            _ => panic!("nothing to publish"),
        }
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — the gate decides what a node runs, never what it publishes:
    // a replica without the key receives a version with a plugin upstream (a group and a route to
    // it), is promoted, runs without the plugin, and the shared configuration it publishes has
    // the same content as the one it inherited. The node's state goes in as a reload stores it
    // (`Sources::set_running`), and the publication is the real `gather`'s.
    #[tokio::test]
    async fn clu_003_a_promoted_primary_publishes_the_version_it_inherited() {
        let primary = shared_with_plugin_route();
        let inherited = serde_json::to_vec(&shared_part(&primary)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &primary, true);
        let own = own_config(dir.path(), "");

        let (running, received) = effective_and_received(&own);
        // What it runs: no plugin, no group of only plugins, no route to it.
        assert_eq!(upstream_names(&running), ["plain"]);
        assert!(
            running
                .upstream_group
                .iter()
                .all(|g| g.name.as_str() != "lab")
        );
        assert_eq!(running.route, []);
        // What it publishes: everything it inherited.
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        src.set_running(Arc::new(running.clone()), received);
        let mut p = publisher(dir.path(), &src);
        assert_eq!(gathered_shared(&mut p).await, inherited);
        // Without something left out, the publication is the running configuration's.
        src.set_running(Arc::new(running.clone()), None);
        let plain = gathered_shared(&mut p).await;
        assert_ne!(plain, inherited);
        assert_eq!(plain, serde_json::to_vec(&shared_part(&running)).unwrap());
        // A node that runs the plugin publishes the same content as received.
        let allow = own_config(dir.path(), "[cluster]\naccept_shared_plugins = true\n");
        let (all, none) = effective_and_received(&allow);
        assert!(none.is_none());
        assert_eq!(serde_json::to_vec(&shared_part(&all)).unwrap(), inherited);
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — the node's configuration goes in with the shared part it
    // received as one value: across both transitions (the key turned on, then off again) every
    // publication of the real `gather` has the inherited content, never the configuration that
    // leaves the plugin upstream out.
    #[tokio::test]
    async fn clu_003_a_publication_across_a_change_of_the_key_is_the_inherited_version() {
        let primary = shared_with_plugin_route();
        let inherited = serde_json::to_vec(&shared_part(&primary)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &primary, true);
        let off = own_config(dir.path(), "");
        let on = own_config(dir.path(), "[cluster]\naccept_shared_plugins = true\n");
        let reload = |src: &Sources, file: &Config| {
            let (new, received) = effective_and_received(file);
            src.set_running(Arc::new(new), received);
        };
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        reload(&src, &off);
        let mut p = publisher(dir.path(), &src);
        assert_eq!(gathered_shared(&mut p).await, inherited, "key off");
        // Stripped -> full.
        reload(&src, &on);
        assert_eq!(upstream_names(&src.running().config), ["plain", "bridge"]);
        assert_eq!(gathered_shared(&mut p).await, inherited, "key turned on");
        // Full -> stripped.
        reload(&src, &off);
        assert_eq!(upstream_names(&src.running().config), ["plain"]);
        assert_eq!(gathered_shared(&mut p).await, inherited, "key turned off");
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — a reader of the node's state never sees the configuration
    // of one reload with the shared part of the other: while a thread stores the stripped and the
    // full configuration in turn (as the two transitions do), what the publisher reads is the
    // inherited content every time.
    #[test]
    fn clu_003_a_reader_never_sees_a_configuration_without_its_shared_part() {
        let primary = shared_with_plugin_route();
        let inherited = serde_json::to_vec(&shared_part(&primary)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &primary, true);
        let off = own_config(dir.path(), "");
        let on = own_config(dir.path(), "[cluster]\naccept_shared_plugins = true\n");
        let (stripped, received) = effective_and_received(&off);
        let (full, none) = effective_and_received(&on);
        assert!(none.is_none());
        let (stripped, full) = (Arc::new(stripped), Arc::new(full));
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        src.set_running(Arc::clone(&stripped), received.clone());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (src, stop) = (Arc::clone(&src), Arc::clone(&stop));
            let (stripped, full) = (Arc::clone(&stripped), Arc::clone(&full));
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    src.set_running(Arc::clone(&full), None);
                    src.set_running(Arc::clone(&stripped), received.clone());
                }
            })
        };
        for _ in 0..30_000 {
            let run = src.running();
            assert_eq!(published_shared(&run), inherited);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
    }

    const CLUSTER_PROXY: &str = "[outbound]\nproxy = \"http://cluster.example:3128\"\n";
    const SITE_PROXY: &str =
        "[outbound]\nproxy = \"http://site-b.example:3128\"\nnode_only = true\n";

    /// What the node at `dir` with the files `own` runs and publishes as primary, loaded as a
    /// start loads it (a new state from the same data directory), by the real `gather`.
    pub(super) async fn run_and_publish(dir: &Path, own: &Config) -> (Config, serde_json::Value) {
        let (run, received) = effective_and_received(own);
        let src = Arc::new(crate::http::tests::sources_in(dir));
        src.set_running(Arc::new(run.clone()), received);
        let mut p = publisher(dir, &src);
        let sent = serde_json::from_slice(&gathered_shared(&mut p).await).unwrap();
        (run, sent)
    }

    pub(crate) fn set_role(dir: &Path, role: Role, epoch: u64) {
        let mut id = node::Identity::load(dir).unwrap().unwrap();
        id.save_role(role, epoch).unwrap();
    }

    /// The proxy a node with no `[outbound]` of its own uses once it applies `sent`.
    fn another_node_uses(sent: &serde_json::Value) -> Option<String> {
        let other = tempfile::tempdir().unwrap();
        let merged =
            telltale_config::shared::with_shared(&own_config(other.path(), ""), sent).unwrap();
        merged.outbound.proxy.map(|p| p.to_string())
    }

    fn save_a_proxy_in_the_ui(dir: &Path) {
        telltale_store::state::State::open(&dir.join("state.db"))
            .unwrap()
            .put_managed(
                crate::managed::OUTBOUND_PROXY,
                "default",
                "{\"proxy\":\"http://saved.example:3128\"}",
                None,
                None,
                0,
                "earlier",
            )
            .unwrap();
    }

    // REQ: CLU-005, CLU-006 (ADR-317; GitHub issue #249) — a node with its own `[outbound]`,
    // promoted: it runs its own and publishes the cluster's as it last received it (not one
    // saved in its own store when it was primary before), and a restart publishes the same.
    #[tokio::test]
    async fn clu_005_a_promoted_node_only_primary_passes_on_the_clusters_proxy() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &own_config(dir.path(), CLUSTER_PROXY), true);
        save_a_proxy_in_the_ui(dir.path());
        for keep in ["", "keep_cluster_proxy = true\n"] {
            let own = own_config(dir.path(), &format!("{SITE_PROXY}{keep}"));
            for start in ["promotion", "restart"] {
                let (run, sent) = run_and_publish(dir.path(), &own).await;
                assert_eq!(
                    run.outbound.proxy.as_deref(),
                    Some("http://site-b.example:3128"),
                    "{start}: its own traffic"
                );
                assert_eq!(
                    sent["outbound"],
                    serde_json::json!({ "proxy": "http://cluster.example:3128" }),
                    "{start} {keep:?}"
                );
                assert_eq!(
                    another_node_uses(&sent).as_deref(),
                    Some("http://cluster.example:3128")
                );
            }
            assert_eq!(
                unpinned_shared(&own)["outbound"]["proxy"],
                "http://cluster.example:3128",
                "what a pin's diff compares with"
            );
        }
    }

    // REQ: CLU-005, OBS-015 (ADR-317) — with `keep_cluster_proxy = false` it publishes no
    // `[outbound]`, after a restart too, and a node without its own connects directly.
    #[tokio::test]
    async fn clu_005_keep_cluster_proxy_false_publishes_none() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &own_config(dir.path(), CLUSTER_PROXY), true);
        let own = own_config(
            dir.path(),
            &format!("{SITE_PROXY}keep_cluster_proxy = false\n"),
        );
        for start in ["promotion", "restart"] {
            let (run, sent) = run_and_publish(dir.path(), &own).await;
            assert!(run.outbound.drops_cluster_proxy(), "{start}");
            assert!(sent.get("outbound").is_none(), "{start}: {sent}");
            assert_eq!(another_node_uses(&sent), None);
        }
        assert!(unpinned_shared(&own).get("outbound").is_none());
    }

    // REQ: CLU-005, CLU-006 (ADR-317) — nothing to pass on: the version it builds on has no
    // proxy, or it never was a replica (a primary with the key from the start, a proxy it saved
    // in the UI before included).
    #[tokio::test]
    async fn clu_005_a_node_only_primary_that_never_received_a_proxy_publishes_none() {
        let promoted = tempfile::tempdir().unwrap();
        applied_version(promoted.path(), &own_config(promoted.path(), ""), true);
        let first = tempfile::tempdir().unwrap();
        let mut id = node::Identity::init(
            first.path(),
            "home",
            vec!["https://node.example.test:8443".into()],
            "home",
        )
        .unwrap();
        id.save_role(Role::Primary, 1).unwrap();
        save_a_proxy_in_the_ui(first.path());
        for dir in [promoted.path(), first.path()] {
            let own = own_config(dir, SITE_PROXY);
            let (run, sent) = run_and_publish(dir, &own).await;
            assert_eq!(
                run.outbound.proxy.as_deref(),
                Some("http://site-b.example:3128")
            );
            assert!(sent.get("outbound").is_none(), "{sent}");
            assert!(effective_and_received(&own).1.is_none());
        }
    }

    // REQ: CLU-005, CLU-003 (ADR-317) — demotion and failback. The original primary that applies
    // what the node published, and is promoted, runs the cluster's proxy again. Demoted, the
    // node follows the newer version: what it would pass on (made as a replica already, for a
    // publication before the promotion's reload) is that version's proxy, or none.
    #[tokio::test]
    async fn clu_005_demotion_and_failback_keep_the_clusters_proxy() {
        let b = tempfile::tempdir().unwrap();
        applied_version(b.path(), &own_config(b.path(), CLUSTER_PROXY), true);
        let own_b = own_config(b.path(), SITE_PROXY);
        let (_, sent_by_b) = run_and_publish(b.path(), &own_b).await;

        // Failback: the original primary (the proxy was its file's) applied that version.
        let a = tempfile::tempdir().unwrap();
        let file_a = own_config(a.path(), CLUSTER_PROXY);
        let applied_by_a = telltale_config::shared::with_shared(&file_a, &sent_by_b).unwrap();
        applied_version(a.path(), &applied_by_a, true);
        let (run_a, sent_by_a) = run_and_publish(a.path(), &file_a).await;
        assert_eq!(
            run_a.outbound.proxy.as_deref(),
            Some("http://cluster.example:3128")
        );
        assert_eq!(sent_by_a["outbound"], sent_by_b["outbound"]);

        // Demoted, with a newer version from the new primary.
        set_role(b.path(), Role::Replica, 3);
        let cluster_id = node::Identity::load(b.path())
            .unwrap()
            .unwrap()
            .meta
            .cluster_id;
        let newer = own_config(
            b.path(),
            "[outbound]\nproxy = \"http://newer.example:3128\"\n",
        );
        write_applied(b.path(), &cluster_id, &newer, 9);
        let (run, would_send) = effective_and_received(&own_b);
        assert_eq!(
            run.outbound.proxy.as_deref(),
            Some("http://site-b.example:3128")
        );
        assert_eq!(
            would_send.unwrap()["outbound"]["proxy"],
            "http://newer.example:3128"
        );
        set_role(b.path(), Role::Primary, 4);
        let (_, sent) = run_and_publish(b.path(), &own_b).await;
        assert_eq!(sent["outbound"]["proxy"], "http://newer.example:3128");

        // The cluster drops its proxy: nothing is kept from before.
        set_role(b.path(), Role::Replica, 5);
        write_applied(b.path(), &cluster_id, &own_config(b.path(), ""), 11);
        set_role(b.path(), Role::Primary, 6);
        let (_, sent) = run_and_publish(b.path(), &own_b).await;
        assert!(sent.get("outbound").is_none(), "{sent}");
    }

    // REQ: CLU-005, CLU-003 (ADR-049, ADR-317) — with a Git source the cluster's `[outbound]` is
    // the commit's: a node with its own passes that on, and before its first fetch the one of the
    // version it applied.
    #[test]
    fn clu_005_a_git_primary_with_its_own_proxy_passes_on_the_commits() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &own_config(dir.path(), CLUSTER_PROXY), true);
        let git =
            "[cluster.git]\nrepo = \"https://git.example.test/homelab\"\npath = \"shared.toml\"\n";
        let own = own_config(dir.path(), &format!("{git}{SITE_PROXY}"));
        let sent =
            |own: &Config| effective_and_received(own).1.unwrap()["outbound"]["proxy"].clone();
        assert_eq!(sent(&own), "http://cluster.example:3128");
        std::fs::write(
            node::dir_of(dir.path()).join("git-shared.toml"),
            "[outbound]\nproxy = \"http://commit.example:3128\"\n",
        )
        .unwrap();
        assert_eq!(sent(&own), "http://commit.example:3128");
        assert_eq!(
            effective(&own).outbound.proxy.as_deref(),
            Some("http://site-b.example:3128")
        );
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — a primary that reads a Git source, before its first fetch,
    // holds the last version the cluster published (another node's): it is held to the key as a
    // replica is. Once a commit is in use, its plugin upstreams run as the node's own.
    #[test]
    fn ups_011_a_git_primary_before_its_first_fetch_is_held_to_the_key() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &shared_with_plugin(), true);
        let git =
            "[cluster.git]\nrepo = \"https://git.example.test/homelab\"\npath = \"shared.toml\"\n";
        let own = own_config(dir.path(), git);
        let (run, received) = effective_and_received(&own);
        assert_eq!(upstream_names(&run), ["plain"], "before the first fetch");
        assert!(received.is_some());
        let allow = own_config(
            dir.path(),
            &format!("{git}[cluster]\naccept_shared_plugins = true\n"),
        );
        assert_eq!(upstream_names(&effective(&allow)), ["plain", "bridge"]);
        // A commit in use: the Git source is this primary's own.
        std::fs::write(
            node::dir_of(dir.path()).join("git-shared.toml"),
            "[[upstream]]\nname = \"plain\"\nurl = \"udp://9.9.9.9\"\n[[upstream]]\nname = \"bridge\"\nurl = \"exec:///usr/local/bin/bridge\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"plain\", \"bridge\"]\n",
        )
        .unwrap();
        let (run, received) = effective_and_received(&own);
        assert_eq!(upstream_names(&run), ["plain", "bridge"], "a commit in use");
        assert!(received.is_none());
    }

    // REQ: UPS-011, CLU-003, OBS-024 (ADR-251) — `POST /api/v1/simulate` replays the candidate as
    // this node would run it (no plugin upstream, on a promoted primary without the key) and sends
    // the peers the shared parts as the cluster holds them: the running configuration as received
    // and the candidate as received, plugin upstream included, as the dry-run path does.
    #[test]
    fn ups_011_a_post_simulation_sends_the_peers_the_shared_parts_as_received() {
        let primary = shared_with_plugin_route();
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &primary, true);
        let own = own_config(dir.path(), "");
        let src = crate::http::tests::sources_in(dir.path());
        src.file_config.store(Arc::new(own.clone()));
        let (run, received) = effective_and_received(&own);
        src.set_running(Arc::new(run), received);
        let posted = shared_part(&primary);
        let (current, candidate, peers) = crate::simulate::for_post(&src, &posted).unwrap();
        // What this node replays: no plugin upstream, in either.
        assert_eq!(upstream_names(&current), ["plain"]);
        assert_eq!(upstream_names(&candidate), ["plain"]);
        // What the peers get: both as the cluster holds them.
        let names = |v: &serde_json::Value| {
            v["upstream"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| u["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&peers.current), ["plain", "bridge"]);
        assert_eq!(names(&peers.candidate), ["plain", "bridge"]);
        assert_eq!(peers.candidate["route"].as_array().unwrap().len(), 1);
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — a candidate shared configuration is merged as the node
    // would run the version that comes after it: a standalone node keeps its plugins, a replica
    // leaves them out unless it accepts them.
    #[test]
    fn ups_011_a_candidate_is_merged_as_this_node_would_merge_it() {
        let shared = shared_part(&shared_with_plugin());
        let alone = tempfile::tempdir().unwrap();
        let c = with_shared_for_node(&own_config(alone.path(), ""), &shared).unwrap();
        assert_eq!(upstream_names(&c), ["plain", "bridge"]);
        let replica = tempfile::tempdir().unwrap();
        applied_version(replica.path(), &shared_with_plugin(), false);
        let c = with_shared_for_node(&own_config(replica.path(), ""), &shared).unwrap();
        assert_eq!(upstream_names(&c), ["plain"]);
        let allow = own_config(replica.path(), "[cluster]\naccept_shared_plugins = true\n");
        let c = with_shared_for_node(&allow, &shared).unwrap();
        assert_eq!(upstream_names(&c), ["plain", "bridge"]);
    }

    // REQ: UPS-011, CLU-003 (ADR-251) — what is left out is said once per version, again for the
    // next one that names it, and not at all when nothing is left out. Each node keeps its own
    // memory, and the last two versions are remembered (a pinned primary builds two in turn).
    #[test]
    fn ups_011_what_is_left_out_is_said_once_per_version() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let out = telltale_config::shared::PluginsLeftOut {
            upstreams: vec!["bridge".into()],
            ..Default::default()
        };
        assert!(plugins_news(a.path(), (1, 7), &out));
        assert!(
            !plugins_news(a.path(), (1, 7), &out),
            "a rebuild of the same version"
        );
        assert!(plugins_news(a.path(), (1, 8), &out), "the next version");
        assert!(
            !plugins_news(a.path(), (1, 7), &out),
            "the pinned version again after the one it would publish"
        );
        assert!(!plugins_news(a.path(), (1, 8), &out));
        assert!(plugins_news(b.path(), (1, 8), &out), "another node");
        let none = telltale_config::shared::PluginsLeftOut::default();
        assert!(!plugins_news(a.path(), (1, 9), &none));
        assert!(
            plugins_news(a.path(), (1, 10), &out),
            "named again after a version without"
        );
    }

    /// REQ: OBS-047, CLU-003 (ADR-305) — the replica says once, per set of keys, that the primary's
    /// `[telemetry.anomaly]` keys replaced values of its own file; the same set again, or none, says
    /// nothing.
    #[test]
    fn obs_047_a_replica_says_once_that_the_primary_replaced_its_keys() {
        let dir = tempfile::tempdir().unwrap();
        let said = |keys: &[&'static str]| {
            crate::test_log::said(|| warn_anomaly_replaced_once(dir.path(), keys)).1
        };
        let first = said(&["disabled_kinds"]);
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].0, tracing::Level::WARN);
        assert!(first[0].1.contains("disabled_kinds"), "{}", first[0].1);
        assert!(said(&["disabled_kinds"]).is_empty(), "the same set again");
        assert!(said(&[]).is_empty(), "none says nothing");
        assert_eq!(said(&["disabled_kinds", "volume_floor"]).len(), 1);
    }

    pub(crate) fn cluster_id(dir: &Path) -> String {
        node::Identity::load(dir).unwrap().unwrap().meta.cluster_id
    }

    /// Loads the node at `dir` with the files `own` and publishes it as the primary of epoch 2,
    /// by the real `gather` and `publish`. Returns what it sent.
    pub(super) async fn publish_as_primary(dir: &Path, own: &Config) -> serde_json::Value {
        let (run, received) = effective_and_received(own);
        let src = Arc::new(crate::http::tests::sources_in(dir));
        src.set_running(Arc::new(run), received);
        let mut p = publisher(dir, &src);
        let Gather::Ready(g) = p.gather().await else {
            panic!("nothing to publish");
        };
        p.publish(2, &g);
        assert!(
            !rollout::Versions::load(&node::dir_of(dir))
                .entries
                .is_empty(),
            "published"
        );
        serde_json::from_slice(&g.shared).unwrap()
    }

    const GITOPS: &str = "[cluster]\nconfig_source = \"gitops\"\n";

    /// A promoted primary in a cluster whose authority is `GitOps`.
    fn promoted_under_gitops(dir: &Path) {
        applied_version(dir, &own_config(dir, CLUSTER_PROXY), true);
        node::Identity::load(dir)
            .unwrap()
            .unwrap()
            .save_authority("gitops")
            .unwrap();
    }

    // REQ: CLU-005, CLU-006 (ADR-317) — under GitOps authority a promoted node's files are the
    // source, and its own `[outbound]` is still its own: it passes on the cluster's.
    #[tokio::test]
    async fn clu_005_a_promoted_node_only_primary_under_gitops_passes_on_the_clusters_proxy() {
        let dir = tempfile::tempdir().unwrap();
        promoted_under_gitops(dir.path());
        let own = own_config(dir.path(), &format!("{GITOPS}{SITE_PROXY}"));
        let (run, sent) = run_and_publish(dir.path(), &own).await;
        assert_eq!(
            run.outbound.proxy.as_deref(),
            Some("http://site-b.example:3128")
        );
        assert_eq!(
            another_node_uses(&sent).as_deref(),
            Some("http://cluster.example:3128")
        );
    }

    // REQ: CLU-005, CLU-006 (ADR-317) — what is passed on is the newest the node held, what it
    // published itself included: a proxy set after its promotion, not the one it applied before.
    #[tokio::test]
    async fn clu_005_a_primary_that_adds_node_only_passes_on_what_it_published() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &own_config(dir.path(), CLUSTER_PROXY), true);
        save_a_proxy_in_the_ui(dir.path());
        let sent = publish_as_primary(dir.path(), &own_config(dir.path(), "")).await;
        assert_eq!(sent["outbound"]["proxy"], "http://saved.example:3128");
        let own = own_config(dir.path(), SITE_PROXY);
        for _ in 0..2 {
            // And again from what it published with the key.
            let sent = publish_as_primary(dir.path(), &own).await;
            assert_eq!(sent["outbound"]["proxy"], "http://saved.example:3128");
        }
        // A newer version applied since (from a later primary) wins over it.
        let newer = own_config(
            dir.path(),
            "[outbound]\nproxy = \"http://newer.example:3128\"\n",
        );
        write_applied_at(dir.path(), &cluster_id(dir.path()), &newer, (3, 99));
        let (_, sent) = run_and_publish(dir.path(), &own).await;
        assert_eq!(sent["outbound"]["proxy"], "http://newer.example:3128");
    }

    // REQ: CLU-005 (ADR-317) — a proxy the cluster stopped using doesn't come back: the newest
    // version has none, so none is passed on, though an older applied one has one.
    #[tokio::test]
    async fn clu_005_a_retired_proxy_is_not_brought_back() {
        let dir = tempfile::tempdir().unwrap();
        promoted_under_gitops(dir.path());
        let sent = publish_as_primary(dir.path(), &own_config(dir.path(), GITOPS)).await;
        assert!(sent["outbound"]["proxy"].is_null(), "{sent}");
        let own = own_config(dir.path(), &format!("{GITOPS}{SITE_PROXY}"));
        let (_, sent) = run_and_publish(dir.path(), &own).await;
        assert!(sent.get("outbound").is_none(), "{sent}");
    }

    // REQ: CLU-005, CLU-013 (ADR-317) — while pinned it passes on the pinned version's; what it
    // would publish once unpinned is not the pinned one.
    #[test]
    fn clu_005_a_pinned_node_only_primary_passes_on_the_pins_proxy() {
        let dir = tempfile::tempdir().unwrap();
        applied_version(dir.path(), &own_config(dir.path(), CLUSTER_PROXY), true);
        let pinned = own_config(
            dir.path(),
            "[outbound]\nproxy = \"http://pinned.example:3128\"\n",
        );
        let newest = std::fs::read(node::dir_of(dir.path()).join(APPLIED)).unwrap();
        write_applied(dir.path(), &cluster_id(dir.path()), &pinned, 3);
        std::fs::copy(
            node::dir_of(dir.path()).join(APPLIED),
            node::dir_of(dir.path()).join(rollout::PINNED),
        )
        .unwrap();
        std::fs::write(node::dir_of(dir.path()).join(APPLIED), newest).unwrap();
        let own = own_config(dir.path(), SITE_PROXY);
        assert_eq!(
            effective_and_received(&own).1.unwrap()["outbound"]["proxy"],
            "http://pinned.example:3128"
        );
        assert_eq!(
            unpinned_shared(&own)["outbound"]["proxy"],
            "http://cluster.example:3128"
        );
    }

    // REQ: CLU-005, OBS-015 (ADR-317) — the running node's Health and log, with
    // `keep_cluster_proxy = false`: on a primary, and only where there was a proxy to leave out.
    #[test]
    fn clu_005_health_and_log_say_the_cluster_proxy_is_not_shared() {
        use telltale_api::Backend as _;
        let own = format!("{SITE_PROXY}keep_cluster_proxy = false\n");
        for (cluster, primary, expected) in [
            (CLUSTER_PROXY, true, true),
            (CLUSTER_PROXY, false, false),
            ("", true, false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            applied_version(dir.path(), &own_config(dir.path(), cluster), primary);
            let file = own_config(dir.path(), &own);
            let ((run, received), said) = crate::test_log::said(|| effective_and_received(&file));
            assert_eq!(
                said.iter()
                    .any(|(_, l)| l.contains("keep_cluster_proxy = false")),
                expected,
                "{said:?}"
            );
            let mut src = crate::http::tests::sources_in(dir.path());
            let id = node::Identity::load(dir.path()).unwrap().unwrap();
            src.cluster = Some(Cluster::new(id, "0.1.0"));
            let src = Arc::new(src);
            src.set_running(Arc::new(run), received);
            let health = crate::api_backend::ApiBackend { src }.health();
            assert_eq!(
                health
                    .reasons
                    .iter()
                    .any(|r| r.code == "cluster_proxy_not_shared"),
                expected,
                "primary {primary}, cluster {cluster:?}: {health:?}"
            );
        }
    }

    // REQ: CLU-006 (ADR-317) — a load says that a saved proxy isn't used.
    #[test]
    fn clu_006_a_load_says_a_saved_proxy_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        save_a_proxy_in_the_ui(dir.path());
        let own = own_config(dir.path(), SITE_PROXY);
        let (_, said) = crate::test_log::said(|| crate::managed::effective_checked(&own, false));
        assert!(
            said.iter()
                .any(|(_, l)| l.contains("the outbound proxy saved in the web UI")),
            "{said:?}"
        );
    }

    // ---- GitHub issue #271: what a node stored while it was primary before ----

    /// `app.lab.test`'s addresses in `c`.
    pub(super) fn app_addresses(c: &Config) -> Vec<String> {
        c.record
            .iter()
            .filter(|r| r.name.as_str() == "app.lab.test")
            .map(|r| r.value.to_string())
            .collect()
    }

    /// Saves `body` in the node's own store, as a change made through the API on a primary is.
    pub(crate) fn save(dir: &Path, kind: &str, name: &str, body: &str) {
        telltale_store::state::State::open(&dir.join("state.db"))
            .unwrap()
            .put_managed(kind, name, body, None, None, 1, "admin")
            .unwrap();
    }

    /// A first primary at `dir` and its own files (written too, for the real `apply` to read).
    pub(crate) fn first_primary(dir: &Path) -> (Config, Vec<PathBuf>) {
        node::Identity::init(
            dir,
            "home",
            vec!["https://node.example.test:8443".into()],
            "home",
        )
        .unwrap();
        // `publish_as_primary` publishes in epoch 2.
        set_role(dir, Role::Primary, 2);
        let text = format!("[node]\ndata_dir = '{}'\n", dir.display());
        let path = dir.join("telltale.toml");
        std::fs::write(&path, &text).unwrap();
        (own_config(dir, ""), vec![path])
    }

    /// Another node took over in `epoch` and published `shared`'s shared sections: the node at
    /// `dir` steps down and takes that version with the real [`apply`].
    pub(super) async fn follow_a_newer_primary(
        dir: &Path,
        files: &[PathBuf],
        shared: &Config,
        version: (u64, u64),
    ) {
        let bytes = serde_json::to_vec(&shared_part(shared)).unwrap();
        follow(dir, files, &bytes, version, |_| {}).await.unwrap();
    }

    /// [`follow_a_newer_primary`] with the shared configuration as bytes, the manifest as `edit`
    /// leaves it, and what [`apply`] answered.
    pub(crate) async fn follow(
        dir: &Path,
        files: &[PathBuf],
        shared: &[u8],
        version: (u64, u64),
        edit: impl FnOnce(&mut ClusterManifest),
    ) -> Result<(), String> {
        let src = crate::http::tests::sources_in(dir);
        follow_as(dir, files, &src, shared, version, edit).await
    }

    /// [`follow`] on a node with the sources `src`.
    pub(super) async fn follow_as(
        dir: &Path,
        files: &[PathBuf],
        src: &Sources,
        shared: &[u8],
        (epoch, seq): (u64, u64),
        edit: impl FnOnce(&mut ClusterManifest),
    ) -> Result<(), String> {
        set_role(dir, Role::Replica, epoch);
        let blob = blob_ref("config.json", shared);
        let store = BlobStore::open(dir).unwrap();
        store.put(&blob, shared).unwrap();
        let mut m = ClusterManifest {
            cluster_id: cluster_id(dir),
            epoch,
            seq,
            primary: "the-other-primary".into(),
            config: blob,
            authority: "api".into(),
            schema: telltale_cluster::sync::SCHEMA,
            ..ClusterManifest::default()
        };
        edit(&mut m);
        let cluster = Cluster::new(node::Identity::load(dir).unwrap().unwrap(), "0.1.0");
        let publisher = Publisher::new(Arc::clone(&src.pipeline));
        let (reload, mut reloads) = mpsc::channel::<oneshot::Sender<bool>>(1);
        let reloaded = tokio::spawn(async move {
            let mut n = 0;
            while let Some(done) = reloads.recv().await {
                n += 1;
                let _ = done.send(true);
            }
            n
        });
        let applied = apply(m, &cluster, &store, files, &reload, &publisher, false, src).await;
        drop(reload);
        // The version takes effect whatever the clean-up finds (DNS never waits on it), unless
        // the node became primary meanwhile.
        let left = applied
            .as_ref()
            .is_err_and(|e| e.contains("became the primary"));
        assert_eq!(
            reloaded.await.unwrap(),
            i32::from(!left),
            "reloads: {applied:?}"
        );
        applied
    }

    // REQ: CLU-005, CLU-003 (ADR-051; GitHub issue #271) — a node that is primary again builds on
    // the version it last applied: a local name deleted on the other primary stays deleted.
    #[tokio::test]
    async fn clu_005_a_node_primary_again_does_not_bring_back_a_deleted_record() {
        let dir = tempfile::tempdir().unwrap();
        let (own, files) = first_primary(dir.path());
        // First term: the name is added through the API and published.
        save(
            dir.path(),
            crate::managed::RECORD,
            "app.lab.test",
            r#"[{"type":"A","value":"10.0.0.1"}]"#,
        );
        let sent = publish_as_primary(dir.path(), &own).await;
        assert_eq!(sent["record"][0]["value"], "10.0.0.1", "{sent}");
        // Another node takes over and the name is deleted there.
        follow_a_newer_primary(dir.path(), &files, &own_config(dir.path(), ""), (3, 50)).await;
        assert!(app_addresses(&effective(&own)).is_empty(), "as a replica");
        // This node is primary again.
        set_role(dir.path(), Role::Primary, 4);
        let (run, sent) = run_and_publish(dir.path(), &own).await;
        assert_eq!(app_addresses(&run), Vec::<String>::new(), "what it answers");
        assert!(sent.get("record").is_none(), "what it publishes: {sent}");
    }

    // REQ: CLU-005, CLU-003 (ADR-051; GitHub issue #271) — the same for changes: a value and a
    // section changed on the other primary are not put back to what this node had stored.
    #[tokio::test]
    async fn clu_005_a_node_primary_again_does_not_undo_newer_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (own, files) = first_primary(dir.path());
        save(
            dir.path(),
            crate::managed::RECORD,
            "app.lab.test",
            r#"[{"type":"A","value":"10.0.0.1"}]"#,
        );
        let limit = telltale_config::RateLimitConfig {
            queries: 50,
            ..telltale_config::RateLimitConfig::default()
        };
        save(
            dir.path(),
            crate::managed::RATELIMIT,
            "default",
            &serde_json::to_string(&limit).unwrap(),
        );
        publish_as_primary(dir.path(), &own).await;
        let newer = own_config(
            dir.path(),
            "[[record]]\nname = \"app.lab.test\"\ntype = \"A\"\nvalue = \"10.0.0.2\"\n[ratelimit]\nqueries = 5000\n",
        );
        follow_a_newer_primary(dir.path(), &files, &newer, (3, 50)).await;
        set_role(dir.path(), Role::Primary, 4);
        let (run, _) = run_and_publish(dir.path(), &own).await;
        assert_eq!(app_addresses(&run), ["10.0.0.2"], "the newer address");
        assert_eq!(run.ratelimit.queries, 5000, "the newer section");
    }

    // REQ: CLU-013, CLU-005 (ADR-116; GitHub issue #271) — a pin this node held as primary and
    // that was removed on a later primary does not come back with it.
    #[tokio::test]
    async fn clu_013_a_removed_pin_does_not_come_back_with_a_former_primary() {
        let dir = tempfile::tempdir().unwrap();
        let (own, files) = first_primary(dir.path());
        publish_as_primary(dir.path(), &own).await;
        // This node was pinned while primary: what `rollout.json` and `pinned.json` then hold.
        let cdir = node::dir_of(dir.path());
        write_applied_at(
            dir.path(),
            &cluster_id(dir.path()),
            &Config::default(),
            (2, 1),
        );
        let held = last_applied(&own).unwrap();
        std::fs::write(
            cdir.join(rollout::PINNED),
            serde_json::to_vec(&held).unwrap(),
        )
        .unwrap();
        let mut state = rollout::State::load(&cdir);
        state.pinned = Some(
            serde_json::from_value(serde_json::json!({
                "to": [2, 1], "since_ms": 1, "by": "admin", "reason": "test"
            }))
            .unwrap(),
        );
        state.save(&cdir).unwrap();
        // The next primary's versions carry no pin.
        follow_a_newer_primary(dir.path(), &files, &own_config(dir.path(), ""), (3, 50)).await;
        set_role(dir.path(), Role::Primary, 4);
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        let p = publisher(dir.path(), &src);
        assert_eq!(
            p.ro.pinned, None,
            "still pinned to a version of its first term"
        );
    }
}

#[cfg(test)]
#[path = "superseded_tests.rs"]
mod superseded_tests;

#[cfg(test)]
#[path = "removals_tests.rs"]
mod removals_tests;
