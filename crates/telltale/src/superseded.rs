//! What a node stored while it was primary, once a newer primary's version replaces it
//! (REQ: CLU-005, CLU-003, CLU-013; ADR-338; GitHub issue #271).
//!
//! A change made through the API or UI is a row in the **primary's** `state.db`. A node that gives
//! up the role keeps its rows, and merged them again over the cluster's version when it became
//! primary next: an entry deleted elsewhere came back. So a node that *follows* a version of a
//! later term sets its rows aside (kept, never deleted) and drops its own pin. It never does so
//! while it is primary.

mod rows;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use telltale_cluster::net::Cluster;
use telltale_cluster::node::{self, Role};
use telltale_cluster::sync::{ClusterManifest, PinInfo};
use telltale_config::Config;
use telltale_store::state::{Managed, State};
use tracing::warn;

use crate::http::Sources;
use crate::managed;
use crate::rollout;

/// The primary's record of what it last published (`replication`'s `published.json`).
const PUBLISHED: &str = "published.json";

/// How many entries the log line and the cluster event name.
const NAMED: usize = 50;

/// The kinds with one entry per name.
const NAMED_KINDS: &[&str] = &[
    managed::CLIENT,
    managed::RECORD,
    managed::FORWARD,
    managed::RULE,
    managed::UPSTREAM,
    managed::UPSTREAM_GROUP,
    managed::LIST,
    managed::GROUP,
    managed::ALERT_DESTINATION,
    managed::TELEMETRY_SINK,
    managed::ALERT_RULE,
    managed::SCHEDULE,
    managed::SERVICE,
    managed::ANOMALY_MUTE,
    managed::KUBERNETES_MAP,
    managed::ROUTER,
    managed::ZONE,
];

/// The kinds that replace a whole section.
const ONE_OF_KINDS: &[&str] = &[
    managed::RATELIMIT,
    managed::EXCLUSIONS,
    managed::SIMULATE,
    managed::REVERSE_DNS,
    managed::ROLLOUT,
    managed::OUTBOUND_PROXY,
    managed::DNSSEC,
    managed::SPECIAL,
    managed::SLO,
    managed::UPSTREAM_CHECK,
    managed::LOCAL,
    managed::IDENTIFY,
    managed::ALERTS_SETTINGS,
    managed::ACCESS,
    managed::AGENTS,
    managed::UPDATES,
    managed::PROBE,
    managed::DRILL,
    managed::CLIENTS_SETTINGS,
    managed::FILTER_SETTINGS,
    managed::KUBERNETES_SETTINGS,
    managed::ANOMALY_SETTINGS,
];

/// What [`clean_up`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Cleared {
    /// The version followed.
    pub(crate) at: (u64, u64),
    /// `(kind, name)` of the entries set aside.
    pub(crate) rows: Vec<(String, String)>,
    /// This node's own pin was removed.
    pub(crate) pin: bool,
}

/// REQ: CLU-005 (ADR-338) — whether `m` is another node's version with content from a later term
/// than `own_term`, the latest this node (`me`) led. An emergency primary's version is as old as
/// the one it keeps (`base`), whatever its own epoch.
pub(crate) fn from_later_term(m: &ClusterManifest, me: &str, own_term: u64) -> bool {
    m.primary != me
        && if m.emergency {
            m.base.is_some_and(|(epoch, _)| epoch > own_term)
        } else {
            m.epoch >= own_term
        }
}

/// REQ: CLU-005, CLU-013 (ADR-338) — whether `m` replaces what this node stored: a later term's
/// version that isn't just this node's own pin carried over by the next primary.
fn supersedes(m: &ClusterManifest, me: &str, own_term: u64, own_pin: Option<&PinInfo>) -> bool {
    let carries_my_pin = own_pin.is_some_and(|mine| {
        m.pinned
            .as_ref()
            .is_some_and(|p| (p.to, p.since_ms) == (mine.to, mine.since_ms))
    });
    from_later_term(m, me, own_term) && !carries_my_pin
}

/// REQ: CLU-005 (ADR-338) — records in `state.db` that this node led `cluster_id` in `epoch`.
/// `Ok(false)`: there is no `state.db` (none is made: a node without one stored nothing).
pub(crate) fn record_term(data_dir: &Path, cluster_id: &str, epoch: u64) -> Result<bool, String> {
    let path = data_dir.join("state.db");
    if !path.exists() {
        return Ok(false);
    }
    State::open(&path)
        .and_then(|s| s.record_cluster_term(cluster_id, epoch))
        .map(|()| true)
        .map_err(|e| e.to_string())
}

/// REQ: CLU-005 (ADR-338) — the latest term this node led: the one recorded in `state.db`, or the
/// one it last published in, whichever is later. The latter is recorded before it is returned:
/// following a newer primary deletes `published.json`, so call this before that.
pub(crate) fn own_term(data_dir: &Path, cluster_id: &str) -> Result<u64, String> {
    let published = std::fs::read(node::dir_of(data_dir).join(PUBLISHED))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("epoch").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    let path = data_dir.join("state.db");
    if !path.exists() {
        return Ok(published);
    }
    let state = State::open(&path).map_err(|e| e.to_string())?;
    state
        .record_cluster_term(cluster_id, published)
        .map_err(|e| e.to_string())?;
    let recorded = state.cluster_term(cluster_id).map_err(|e| e.to_string())?;
    Ok(recorded.max(published))
}

/// REQ: CLU-005, CLU-003, CLU-013 (ADR-338) — if `m`, the version this node follows, replaces
/// what it stored while it led (`own_term`, from [`own_term`]): removes this node's own pin and
/// sets the stored entries aside. Nothing on a node that is primary, and nothing it can't finish:
/// an error leaves the rest for the next try. Blocking.
pub(crate) fn clean_up(
    file: &Config,
    m: &ClusterManifest,
    own_term: u64,
) -> Result<Cleared, String> {
    let data_dir = PathBuf::from(file.node.data_dir.as_str());
    let Some(id) = node::Identity::load(&data_dir)? else {
        return Ok(Cleared::default());
    };
    if matches!(id.meta.role, Some(Role::Primary | Role::Emergency)) {
        return Ok(Cleared::default());
    }
    let cdir = node::dir_of(&data_dir);
    let mut rollout_state = rollout::State::load(&cdir);
    if !supersedes(m, &id.meta.node_id, own_term, rollout_state.pinned.as_ref()) {
        return Ok(Cleared::default());
    }
    let mut done = Cleared {
        at: (m.epoch, m.seq),
        ..Cleared::default()
    };
    // REQ: CLU-013 — a pin this node made doesn't outlive a later primary that has none, or has
    // another (the one to take over would keep ours). The rest of `rollout.json` stays.
    if rollout_state.pinned.take().is_some() {
        rollout_state
            .save(&cdir)
            .map_err(|e| format!("rollout state: {e}"))?;
        done.pin = true;
    }
    match std::fs::remove_file(cdir.join(rollout::PINNED)) {
        Ok(()) => done.pin = true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", rollout::PINNED)),
    }
    let path = managed::state_path(file);
    if !path.exists() {
        return Ok(done);
    }
    let state = State::open(&path).map_err(|e| e.to_string())?;
    let rows = state.managed_all().map_err(|e| e.to_string())?;
    let aside = to_set_aside(file, m, &rows)?;
    let keys: Vec<(&str, &str)> = aside
        .iter()
        .map(|r| (r.kind.as_str(), r.name.as_str()))
        .collect();
    state.set_aside(&keys, done.at).map_err(|e| e.to_string())?;
    done.rows = aside
        .iter()
        .map(|r| (r.kind.clone(), r.name.clone()))
        .collect();
    Ok(done)
}

/// REQ: CLU-006 (ADR-338) — an entry that is this node's own, which no primary's version holds:
/// its listening interfaces, a `node_only` entry, and a proxy saved on a node whose file keeps its
/// own `[outbound]` (ADR-317).
fn node_local(file: &Config, row: &Managed) -> bool {
    row.kind == managed::LISTEN_INTERFACES
        || (row.kind == managed::OUTBOUND_PROXY && file.outbound.node_only)
        || is_node_only(row)
}

fn is_node_only(row: &Managed) -> bool {
    serde_json::from_str::<serde_json::Value>(&row.body)
        .ok()
        .and_then(|v| v.get("node_only").and_then(serde_json::Value::as_bool))
        == Some(true)
}

/// Whether this version knows `kind` as shared settings. A kind it doesn't know is left alone.
pub(crate) fn shared_kind(kind: &str) -> bool {
    NAMED_KINDS.contains(&kind) || ONE_OF_KINDS.contains(&kind)
}

/// The entries of `rows` that version `m` replaces: the ones that differ from it.
fn to_set_aside<'r>(
    file: &Config,
    m: &ClusterManifest,
    rows: &'r [Managed],
) -> Result<Vec<&'r Managed>, String> {
    if rows
        .iter()
        .all(|r| !shared_kind(&r.kind) || node_local(file, r))
    {
        return Ok(Vec::new());
    }
    let one_of: Vec<&Managed> = rows
        .iter()
        .filter(|r| ONE_OF_KINDS.contains(&r.kind.as_str()))
        .collect();
    let shared = rows::shared_of(file, m)?;
    let followed = rows::Followed::new(&shared, managed::entries(&scratch(&one_of)?));
    let (kept, mut aside): (Vec<&Managed>, Vec<&Managed>) = rows
        .iter()
        .partition(|r| !shared_kind(&r.kind) || node_local(file, r) || followed.agrees(r));
    aside.extend(refused_node_only(file, m, &kept)?);
    Ok(aside)
}

/// REQ: CLU-006 (ADR-338) — the `node_only` entries among `kept` that can't stay: with the version
/// followed, the merge would be refused because of them (a group of this node's own that names an
/// upstream the newer primary deleted), and a refused merge leaves out every stored entry.
fn refused_node_only<'r>(
    file: &Config,
    m: &ClusterManifest,
    kept: &[&'r Managed],
) -> Result<Vec<&'r Managed>, String> {
    let (mut own, mut rest): (Vec<&Managed>, Vec<&Managed>) =
        kept.iter().partition(|r| is_node_only(r));
    if own.is_empty() {
        return Ok(Vec::new());
    }
    let base = crate::replication::merged(file, m)?;
    let applies = |rows: &[&Managed]| -> Result<bool, String> {
        let entries = managed::entries(&scratch(rows)?);
        Ok(managed::merge_with(&base, &entries, true).is_ok())
    };
    if applies(kept)? || !applies(&rest)? {
        // Nothing refused, or refused for a reason that isn't one of these.
        return Ok(Vec::new());
    }
    // Back one at a time, what others name first.
    own.sort_by_key(|r| {
        (
            r.kind == managed::UPSTREAM_GROUP,
            r.kind != managed::UPSTREAM,
        )
    });
    let mut refused = Vec::new();
    for row in own {
        rest.push(row);
        if !applies(&rest)? {
            rest.pop();
            refused.push(row);
        }
    }
    Ok(refused)
}

/// `rows` in a store of their own, in memory, so they decode exactly as the stored ones do.
fn scratch(rows: &[&Managed]) -> Result<State, String> {
    let state = State::in_memory().map_err(|e| e.to_string())?;
    let batch: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.name.as_str(), r.body.as_str()))
        .collect();
    state
        .put_managed_batch(&batch, None, 0, "check")
        .map_err(|e| e.to_string())?;
    Ok(state)
}

/// REQ: CLU-005, CLU-003 (ADR-338) — says what was set aside, by kind and name, never a value: in
/// the log and as a cluster event.
pub(crate) fn report(done: &Cleared, cluster: &Cluster) {
    let (epoch, seq) = done.at;
    if done.pin {
        warn!(
            epoch,
            seq, "cluster: this node's own pin is removed: a newer primary's version replaced it"
        );
    }
    if done.rows.is_empty() {
        return;
    }
    let mut names: Vec<String> = done
        .rows
        .iter()
        .take(NAMED)
        .map(|(kind, name)| format!("{kind} {name}"))
        .collect();
    if done.rows.len() > NAMED {
        names.push(format!("and {} more", done.rows.len() - NAMED));
    }
    let names = names.join(", ");
    warn!(
        epoch,
        seq,
        count = done.rows.len(),
        entries = %names,
        "cluster: settings saved on this node while it was primary are set aside: a newer primary's version replaced them (`telltale cluster set-aside` lists them)"
    );
    cluster.event(
        "settings_set_aside",
        &cluster.identity.meta.node_id,
        format!(
            "version {epoch}.{seq} replaced {} setting(s) saved on this node: {names}",
            done.rows.len()
        ),
    );
}

/// REQ: CLU-005, CLU-003 (ADR-338, ADR-339) — what a follower does over the version it last
/// applied: what that version replaces is set aside and, from a later term, its users and tokens
/// are taken in. `sources` is the running server, `None` without one. `true` with it: admin
/// accounts were left as they are. Nothing on a node that is primary. Blocking; a running server
/// holds `config_writes`.
pub(crate) fn catch_up(
    file: &Config,
    sources: Option<&Sources>,
    ephemeral: bool,
) -> Result<(Cleared, bool), String> {
    let Some(m) = crate::replication::last_applied(file) else {
        return Ok((Cleared::default(), false));
    };
    let data_dir = PathBuf::from(file.node.data_dir.as_str());
    let Some(id) = node::Identity::load(&data_dir)? else {
        return Ok((Cleared::default(), false));
    };
    if id.is_primary() {
        return Ok((Cleared::default(), false));
    }
    let term = own_term(&data_dir, &id.meta.cluster_id)?;
    let done = clean_up(file, &m, term)?;
    let mut admins_kept = false;
    if !ephemeral && from_later_term(&m, &id.meta.node_id, term) {
        admins_kept = crate::replication::import_applied_identities(sources, file, &m)?;
    }
    Ok((done, admins_kept))
}

/// REQ: CLU-005, CLU-003 (ADR-338) — what a follower does when it starts: it covers an upgrade,
/// and a stop between applying a version and clearing up after it.
pub(crate) async fn at_follower_start(
    cluster: &Arc<Cluster>,
    files: &[PathBuf],
    sources: &Arc<Sources>,
) -> Result<(), String> {
    let file = crate::server::load_files_quiet(files)
        .ok_or("this node's own configuration files are invalid")?;
    let (done, _) = {
        let _one_at_a_time = sources.config_writes.lock().await;
        // REQ: CLU-003 (ADR-339) — changes to users and tokens are the primary's from the start.
        crate::replication::mark_identity_primary(sources, cluster);
        let (sources, ephemeral) = (Arc::clone(sources), cluster.is_ephemeral());
        tokio::task::spawn_blocking(move || catch_up(&file, Some(&sources), ephemeral))
            .await
            .map_err(|e| e.to_string())??
    };
    report(&done, cluster);
    Ok(())
}
