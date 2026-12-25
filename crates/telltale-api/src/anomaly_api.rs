//! REQ: OBS-014, AGT-004 (ADR-103) — acknowledging device anomalies: marking findings as seen,
//! so the badge and the default list stop counting them, on every node. Needs an operator
//! (agents: `ops:anomalies`); audit-logged as `anomaly.ack` / `anomaly.unack`. It isn't a
//! configuration change, so a GitOps-managed cluster takes it too.
//!
//! REQ: OBS-049, AGT-002, AGT-003, AGT-004, AGT-005 (ADR-318) — relearning a device's volume
//! baselines, after its usual traffic changed for good. Acknowledging doesn't do it: a relearn
//! is its own action, because it can hide a compromised device, so it needs what a mute needs
//! (operator; agents: `config:write:anomalies`). Sent to every node as a cache flush is, and
//! audit-logged as `anomaly.relearn`. Not a configuration change either.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use telltale_store::state::Replay;
use telltale_telemetry::anomaly::{
    RELEARN_DOMAIN_QUIET_HOURS, RELEARN_DRIFT_QUIET_DAYS, RELEARN_RATE_QUIET_HOURS,
};
use utoipa::IntoParams;

use crate::auth::Auth;
use crate::auth::routes::{body, principal, reason, remote};
use crate::config_api::{IDEMPOTENCY_KEY, claim_key, expected_version, idempotency_key};
use crate::model::{
    AnomalyAckRequest, AnomalyAckResult, AnomalyRelearnNode, AnomalyRelearnQuiet,
    AnomalyRelearnRequest, AnomalyRelearnResult, anomaly_id_window,
};
use crate::problem::{Code, Problem};
use crate::{AnomalyAckWrite, Shared};

/// The most findings one request may name.
pub const MAX_IDS: usize = 1000;
/// The longest note.
pub const MAX_NOTE: usize = 200;

/// The longest device name a relearn takes.
const MAX_CLIENT: usize = 256;

/// Acknowledge, unacknowledge, and relearn (operator).
pub(crate) fn routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/analytics/anomalies/acknowledge", post(acknowledge))
        .route(
            "/api/v1/analytics/anomalies/unacknowledge",
            post(unacknowledge),
        )
        .route("/api/v1/analytics/anomalies/relearn", post(relearn))
        .with_state((backend, auth))
}

/// Checks a request: IDs present, well-formed, not too many; a short note.
fn validate(req: &AnomalyAckRequest, ack: bool) -> Result<Vec<String>, Problem> {
    if req.ids.is_empty() || req.ids.len() > MAX_IDS {
        return Err(
            Problem::invalid(format!("`ids`: 1 to {MAX_IDS} finding IDs"))
                .hint("Take them from `id` in GET /api/v1/analytics/anomalies."),
        );
    }
    if let Some(bad) = req.ids.iter().find(|id| anomaly_id_window(id).is_none()) {
        return Err(Problem::invalid(format!("`ids`: `{bad}` isn't a finding ID"))
            .hint("A finding ID is 16 lowercase hex digits, from `id` in GET /api/v1/analytics/anomalies."));
    }
    if let Some(n) = &req.note {
        if !ack {
            return Err(Problem::invalid("`note` goes with acknowledging only"));
        }
        if n.chars().count() > MAX_NOTE || n.chars().any(char::is_control) {
            return Err(Problem::invalid(format!(
                "`note`: at most {MAX_NOTE} characters, on one line"
            )));
        }
    }
    let mut seen = HashSet::new();
    Ok(req
        .ids
        .iter()
        .filter(|id| seen.insert(id.as_str()))
        .cloned()
        .collect())
}

async fn change(
    backend: Shared,
    auth: Arc<Auth>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<AnomalyAckRequest>, JsonRejection>,
    ack: bool,
) -> Response {
    let req = match body(b) {
        Ok(r) => r,
        Err(p) => return p.into_response(),
    };
    let ids = match validate(&req, ack) {
        Ok(ids) => ids,
        Err(p) => return p.into_response(),
    };
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    // The findings every reachable node has now, to say which IDs match none.
    let b2 = Arc::clone(&backend);
    let known: HashSet<String> =
        tokio::task::spawn_blocking(move || b2.anomalies(0).into_iter().map(|f| f.id).collect())
            .await
            .unwrap_or_default();
    let unknown: Vec<String> = ids
        .iter()
        .filter(|id| !known.contains(*id))
        .cloned()
        .collect();
    let w = AnomalyAckWrite {
        ids: ids.clone(),
        note: req.note.clone().filter(|n| !n.trim().is_empty()),
        ack,
        by: actor.name.clone(),
    };
    match backend.anomaly_ack(w).await {
        Ok(mut r) => {
            let action = if ack { "anomaly.ack" } else { "anomaly.unack" };
            let target = if ids.len() == 1 {
                ids[0].clone()
            } else {
                format!("{} findings", ids.len())
            };
            auth.record(
                &actor,
                action,
                &target,
                &serde_json::json!({ "ids": ids, "note": req.note, "changed": r.changed }),
            );
            r.unknown = unknown;
            Json(r).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// Acknowledge device anomalies.
///
/// Marks findings as seen, by their `id` from `GET /analytics/anomalies`: the sidebar badge and
/// `acknowledged=false` stop counting them, and each shows who acknowledged it and when. In a
/// cluster the primary records it (any node forwards) and every node shows it within seconds,
/// including nodes that were down, when they reconnect. Acknowledging changes no configuration,
/// so it works in a GitOps-managed cluster too. Findings keep being reported as before.
/// Needs the operator role (agents: the `ops:anomalies` scope); audit-logged as `anomaly.ack`.
#[utoipa::path(post, path = "/api/v1/analytics/anomalies/acknowledge", tag = "stats",
    request_body = AnomalyAckRequest,
    responses(
        (status = 200, body = AnomalyAckResult, description = "How many were newly acknowledged."),
        (status = 400, body = Problem, description = "No IDs, too many, a malformed one, or a long note."),
        (status = 503, body = Problem, description = "A replica that can't reach the primary."),
    ))]
async fn acknowledge(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<AnomalyAckRequest>, JsonRejection>,
) -> Response {
    change(backend, auth, headers, ext, b, true).await
}

/// Take back acknowledgements of device anomalies.
///
/// The findings count in the badge again. Same rules as acknowledging; audit-logged as
/// `anomaly.unack`.
#[utoipa::path(post, path = "/api/v1/analytics/anomalies/unacknowledge", tag = "stats",
    request_body = AnomalyAckRequest,
    responses(
        (status = 200, body = AnomalyAckResult, description = "How many acknowledgements were taken back."),
        (status = 400, body = Problem, description = "No IDs, too many, or a malformed one."),
        (status = 503, body = Problem, description = "A replica that can't reach the primary."),
    ))]
async fn unacknowledge(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<AnomalyAckRequest>, JsonRejection>,
) -> Response {
    change(backend, auth, headers, ext, b, false).await
}

/// `?dryRun=` for a relearn.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RelearnParams {
    /// Say what would be reset on each node, and reset nothing.
    #[serde(rename = "dryRun", default)]
    pub dry_run: bool,
}

/// Checks a relearn request: a device named, a short one-line note.
fn validate_relearn(req: &AnomalyRelearnRequest) -> Result<(), Problem> {
    let c = req.client.trim();
    if c.is_empty() || c.chars().count() > MAX_CLIENT || c.chars().any(char::is_control) {
        return Err(Problem::invalid(format!(
            "`client`: an address or a device's name, at most {MAX_CLIENT} characters"
        ))
        .hint("Take it from `client` in GET /api/v1/analytics/anomalies."));
    }
    if let Some(n) = &req.note
        && (n.chars().count() > MAX_NOTE || n.chars().any(char::is_control))
    {
        return Err(Problem::invalid(format!(
            "`note`: at most {MAX_NOTE} characters, on one line"
        )));
    }
    Ok(())
}

/// The answer to send, from what each node said.
fn relearn_result(
    client: &str,
    dry_run: bool,
    nodes: Vec<AnomalyRelearnNode>,
    config_version: u64,
) -> AnomalyRelearnResult {
    let quiet = AnomalyRelearnQuiet {
        rate_spike_hours: RELEARN_RATE_QUIET_HOURS,
        domain_volume_hours: RELEARN_DOMAIN_QUIET_HOURS,
        drift_days: RELEARN_DRIFT_QUIET_DAYS,
    };
    let sum =
        |f: fn(&AnomalyRelearnNode) -> u32| nodes.iter().map(|n| u64::from(f(n))).sum::<u64>();
    let (hourly, domain, daily) = (
        sum(|n| n.hourly_baselines),
        sum(|n| n.domain_baselines),
        sum(|n| n.daily_baselines),
    );
    let some = hourly + domain + daily > 0;
    let mut warnings = Vec::new();
    if nodes.iter().any(|n| n.covers_network) {
        warnings.push(format!(
            "`{client}` is defined by a network: every address the resolver gives it is included, \
             not one device."
        ));
    }
    // Each node that did less than asked, by name.
    for n in &nodes {
        let who = n.node.as_deref().unwrap_or("this node");
        for said in [&n.error, &n.warning].into_iter().flatten() {
            warnings.push(format!("{who}: {said}"));
        }
    }
    let failed = nodes.iter().filter(|n| n.error.is_some()).count();
    if !some && failed < nodes.len() {
        warnings.push(
            "No node that answered has volume baselines with samples for this device: nothing to \
             relearn there."
                .to_owned(),
        );
    }
    let impact = format!(
        "{} {hourly} hourly, {domain} per-domain and {daily} daily baselines of this device. It \
         has no `rate_spike` findings for about {} hours, no `domain_volume` findings for about {} \
         hours and no `drift` findings for about {} days. Something that runs only now and then, or \
         a device that is idle on the first day, can be reported again. Beaconing, chatty loop, \
         failed-lookup burst, sweep and generated-name detection go on as before; findings already \
         recorded stay.",
        if dry_run { "Would reset" } else { "Reset" },
        quiet.rate_spike_hours,
        quiet.domain_volume_hours,
        quiet.drift_days,
    );
    AnomalyRelearnResult {
        client: client.to_owned(),
        dry_run,
        applied: !dry_run && some,
        impact,
        nodes,
        quiet,
        warnings,
        config_version,
    }
}

/// A relearn's task that didn't finish: the runtime's text stays in the log.
fn unfinished(e: &tokio::task::JoinError) -> Problem {
    tracing::error!(error = %e, "a relearn's task failed");
    Problem::internal("the relearn didn't finish; the server log says why")
}

/// Relearn a device's usual traffic.
///
/// For a device whose traffic changed for good (a new backup job, a new app): an hour, a domain
/// or a day that is reported is not learned, so a level that stays above the bar is reported
/// again and again. This resets the volume baselines of one device (`rate_spike`,
/// `domain_volume`, `drift`) on every node, or on `node` only, so they are learned afresh from
/// what the device does now. Until they have their samples those three can't be raised for it:
/// about 72 hours, 24 hours and 3 days. Beaconing, chatty loop, failed-lookup bursts, sweeps and
/// generated-looking names are not touched, and recorded findings stay. Acknowledging a finding
/// does not do this. Only do it when you know why the traffic changed: whatever the device does
/// now becomes its usual, also if it has been compromised. It is for a lasting, steady change:
/// something that runs only now and then, such as a nightly job, is still reported (mute it), and
/// a device that is idle on the first day is reported again (relearn while it is at work). A node
/// that can't be reached, has no link from the node asked (ask the primary), or runs a version
/// without this, is listed with an `error` and keeps its baselines. `?dryRun=true`
/// says what each node would reset. Needs the operator role (agents:
/// `config:write:anomalies`; the addresses are listed only to a token that may also read the
/// devices); audit-logged as `anomaly.relearn`.
#[utoipa::path(post, path = "/api/v1/analytics/anomalies/relearn", tag = "stats",
    params(RelearnParams),
    request_body = AnomalyRelearnRequest,
    responses(
        (status = 200, body = AnomalyRelearnResult, description = "What each node reset, or would."),
        (status = 400, body = Problem, description = "No device, an unknown node, or a long note."),
        (status = 404, body = Problem, description = "Neither an address, a configured device, nor a workload."),
        (status = 409, body = Problem, description = "The Idempotency-Key was used for another request, or its first request is still running."),
        (status = 412, body = Problem, description = "`If-Match`: the configuration changed."),
    ))]
pub(crate) async fn relearn(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Query(params): Query<RelearnParams>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<AnomalyRelearnRequest>, JsonRejection>,
) -> Response {
    let req = match body(b) {
        Ok(r) => r,
        Err(p) => return p.into_response(),
    };
    if let Err(p) = validate_relearn(&req) {
        return p.into_response();
    }
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let expect = match expected_version(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let dry_run = params.dry_run;
    let client = req.client.trim().to_owned();
    let node = req.node.clone().filter(|n| !n.trim().is_empty());
    // REQ: AGT-003 — a retried request gets the first answer.
    let request = format!(
        "POST /api/v1/analytics/anomalies/relearn client={client} node={} note={}",
        node.as_deref().unwrap_or_default(),
        req.note.as_deref().unwrap_or_default()
    );
    let key = headers
        .get(IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .and_then(|k| idempotency_key(&p, k))
        .filter(|k| !dry_run && k.len() > 2);
    let now = backend.now_unix_seconds();
    let held = match &key {
        Some(k) => match claim_key(&auth, k, &request, now) {
            Ok(h) => Some(h),
            Err(answer) => return *answer,
        },
        None => None,
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    // REQ: AGT-004 (ADR-183) — a device's addresses are its devices list: a caller that may not
    // read that gets the counts only.
    let may_list = crate::auth::agent::may_read_clients(&p);
    let work = async move {
        let _held = held;
        let b2 = Arc::clone(&backend);
        let (c2, n2) = (client.clone(), node.clone());
        // REQ: CLU-004 (ADR-174) — both reads can go to peers: off the runtime's workers.
        let done = tokio::task::spawn_blocking(move || {
            let version = b2.config_version();
            if expect.is_some_and(|e| e != version) {
                return Err(Problem::new(
                    Code::VersionConflict,
                    format!("the configuration is at version {version} now"),
                )
                .hint("Preview again (`dryRun=true`) and send its `configVersion`."));
            }
            let nodes = b2.anomaly_relearn(&c2, n2.as_deref(), dry_run)?;
            Ok((nodes, version))
        })
        .await
        .unwrap_or_else(|e| Err(unfinished(&e)));
        let (nodes, version) = done?;
        let mut out = relearn_result(&client, dry_run, nodes, version);
        if !dry_run {
            auth.record(
                &actor,
                "anomaly.relearn",
                &client,
                &serde_json::json!({ "note": req.note, "node": node, "nodes": out.nodes }),
            );
        }
        if !may_list {
            out.nodes.iter_mut().for_each(|n| n.devices.clear());
        }
        // Only an applied change is stored for its key: `key` is `None` for a dry run.
        if let Some(k) = &key {
            let r = Replay {
                request: request.into_bytes(),
                status: 200,
                response: serde_json::to_string(&out).unwrap_or_default(),
            };
            if let Err(e) = auth.state().remember_idempotent(k, &r, now) {
                tracing::warn!("idempotency key not stored: {e}");
            }
        }
        Ok::<_, Problem>(out)
    };
    // A relearn runs to its end with its audit entry, whether or not the client waits.
    let result = if dry_run {
        work.await
    } else {
        tokio::spawn(work)
            .await
            .unwrap_or_else(|e| Err(unfinished(&e)))
    };
    match result {
        Ok(out) => Json(out).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::anomaly_id;

    // REQ: OBS-049 (ADR-318) — the answer says what was reset, what was not, and for how long the
    // volume detectors are quiet.
    #[test]
    fn obs_049_the_answer_counts_and_warns() {
        let node = |name: &str, hourly: u32, error: Option<&str>| AnomalyRelearnNode {
            node: Some(name.into()),
            hourly_baselines: hourly,
            error: error.map(Into::into),
            ..AnomalyRelearnNode::default()
        };
        let out = relearn_result(
            "tv",
            false,
            vec![node("pi", 24, None), node("nas", 0, Some("not reachable"))],
            7,
        );
        assert!(out.applied);
        assert_eq!(
            (
                out.quiet.rate_spike_hours,
                out.quiet.domain_volume_hours,
                out.quiet.drift_days
            ),
            (72, 24, 3)
        );
        assert!(
            out.impact.starts_with("Reset 24 hourly, 0 per-domain"),
            "{}",
            out.impact
        );
        assert_eq!(out.warnings, ["nas: not reachable"]);
        // REQ: OBS-049 — a node's own caveat, and a name that means a network, are warnings.
        let caveat = AnomalyRelearnNode {
            node: Some("attic".into()),
            warning: Some("not saved".into()),
            covers_network: true,
            ..AnomalyRelearnNode::default()
        };
        let told = relearn_result("lan", false, vec![node("pi", 24, None), caveat], 7).warnings;
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].contains("defined by a network"), "{told:?}");
        assert_eq!(told[1], "attic: not saved");
        let dry = relearn_result("tv", true, vec![node("pi", 24, None)], 7);
        assert!(!dry.applied && dry.impact.starts_with("Would reset"));
        let empty = relearn_result("tv", false, vec![node("pi", 0, None)], 7);
        assert!(!empty.applied);
        assert!(
            empty.warnings[0].contains("nothing to relearn"),
            "{:?}",
            empty.warnings
        );
    }

    #[test]
    fn obs_049_relearn_requests_are_checked() {
        let req = |client: &str, note: Option<&str>| AnomalyRelearnRequest {
            client: client.into(),
            note: note.map(Into::into),
            node: None,
        };
        assert!(validate_relearn(&req(" ", None)).is_err());
        assert!(validate_relearn(&req("a\nb", None)).is_err());
        assert!(validate_relearn(&req(&"x".repeat(257), None)).is_err());
        assert!(validate_relearn(&req("tv", Some(&"n".repeat(201)))).is_err());
        assert!(validate_relearn(&req("tv", Some("new app"))).is_ok());
    }

    // REQ: OBS-014 — the same finding gets the same ID everywhere; the ID carries its window.
    #[test]
    fn obs_014_finding_ids_are_stable_and_carry_the_window() {
        let a = anomaly_id("rate_spike", "192.168.1.20", None, 1_790_000_000, 3600);
        assert_eq!(
            a,
            anomaly_id("rate_spike", "192.168.1.20", None, 1_790_000_000, 3600)
        );
        assert_eq!(a.len(), 16);
        assert_eq!(anomaly_id_window(&a), Some(1_790_000_000));
        assert_ne!(
            a,
            anomaly_id("rate_spike", "192.168.1.21", None, 1_790_000_000, 3600)
        );
        assert_ne!(
            anomaly_id(
                "domain_volume",
                "192.168.1.20",
                Some("a.example"),
                1_790_000_000,
                3600
            ),
            anomaly_id(
                "domain_volume",
                "192.168.1.20",
                Some("b.example"),
                1_790_000_000,
                3600
            )
        );
        assert_eq!(anomaly_id_window("not-an-id"), None);
        assert_eq!(
            anomaly_id_window("6AB0F18000000000"),
            None,
            "lowercase only"
        );
    }

    #[test]
    fn obs_014_requests_are_checked() {
        let id = anomaly_id("beacon", "10.0.0.5", Some("x.example"), 1_790_000_000, 3600);
        let req = |ids: Vec<String>, note: Option<&str>| AnomalyAckRequest {
            ids,
            note: note.map(Into::into),
        };
        assert!(validate(&req(vec![], None), true).is_err());
        assert!(validate(&req(vec!["nope".into()], None), true).is_err());
        assert!(
            validate(&req(vec![id.clone()], Some("x")), false).is_err(),
            "no note on undo"
        );
        assert!(validate(&req(vec![id.clone()], Some(&"n".repeat(201))), true).is_err());
        assert_eq!(
            validate(&req(vec![id.clone(), id.clone()], Some("seen it")), true).unwrap(),
            vec![id],
            "duplicates collapse"
        );
    }
}
