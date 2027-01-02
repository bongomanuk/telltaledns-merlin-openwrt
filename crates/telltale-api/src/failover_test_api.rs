//! REQ: UPS-014 (ADR-277) — the failover test of an upstream group: for 15 to 300 seconds a group
//! with backup upstreams asks its backups first and its regular upstreams only when a backup is
//! slow or fails, so the household sees what the backups would do while the regular ones are still
//! healthy. A test is the node's own state, not configuration (a `GitOps`-managed cluster takes it
//! too), sent to the node it's for, audited as `failover_test.start` / `failover_test.end`, and
//! needs an admin. Nothing is written to the configuration: a restart, a changed upstream or route
//! setting, or maintenance ends it.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::Auth;
use crate::auth::routes::{body, principal, reason, remote};
use crate::drill_api;
use crate::model::{FailoverTestRequest, FailoverTestResult, FailoverTestStart, FailoverTestState};
use crate::problem::{Code, Problem};
use crate::{FailoverTestWrite, Shared};

/// Failover tests aren't available (a backend without them).
pub fn no_failover_tests() -> Problem {
    Problem::unavailable("failover tests aren't available on this node")
}

/// Start and end (admin).
pub(crate) fn write_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/nodes/{id}/failover-test", post(start).delete(end))
        .with_state((backend, auth))
}

/// The running test and the last results (viewer).
pub(crate) fn read_routes(backend: Shared) -> Router {
    Router::new()
        .route("/api/v1/nodes/{id}/failover-test", get(status))
        .with_state(backend)
}

/// A test's length: 15 to 300 seconds (default 60), the same range as a drill's.
pub fn check_secs(v: Option<u32>) -> Result<u32, Problem> {
    drill_api::check_secs(v).map_err(|p| {
        Problem::new(Code::FailoverTestRequest, p.detail)
            .hint("A failover test runs for 15 to 300 seconds; it ends by itself.")
    })
}

/// A reason is optional here (the console asks for none); when given it is one line of at most 200
/// characters, like a drill's.
pub fn check_reason(v: Option<&str>) -> Result<String, Problem> {
    match v.map(str::trim) {
        None | Some("") => Ok(String::new()),
        Some(r) => drill_api::check_reason(Some(r)).map_err(|p| {
            Problem::new(Code::FailoverTestRequest, p.detail)
                .hint("Say why in a few words on one line, or leave `reason` out.")
        }),
    }
}

/// `?dryRun=true`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub(crate) struct DryRun {
    /// Only check the preconditions; nothing is started and nothing is asked.
    #[serde(default)]
    dry_run: bool,
}

/// Start a failover test of an upstream group on a node.
///
/// For `forSecs` (15 to 300, default 60) the `group` asks its backup upstreams first, in the
/// order they are listed, and its regular upstreams only when a backup is slow or fails. The
/// names this node looks up through that group go to its backups meanwhile, and the answers it
/// gives are cached as usual. Nothing is saved to the configuration; the test ends by itself,
/// when it is ended, when the node enters maintenance, or when the upstream, group, route, or
/// listener settings change, and a restart ends it. Refused (409 `failover_test_refused`, the
/// failing checks in the detail) while the node is in maintenance, a regular upstream of the group
/// has an open circuit breaker, or no backup has a closed one; 409 `failover_test_active` while
/// one runs on the node; 422 `failover_test_request` for an unknown group, a group without
/// backup upstreams, or a bad length or reason. `?dryRun=true` returns every check and the
/// preview without starting anything or asking anyone. Unless `probes` is false, the node also
/// asks each backup directly for lookups of made-up names under `example.com` (at most 3 per
/// backup and 6 in all, the first at the start and the rest spread over the time) and judges the
/// answers: NOERROR and NXDOMAIN pass; the `verdict` of the result comes from them alone.
/// `probesOnly` runs only those lookups: no group changes its order and no household name
/// moves, so maintenance doesn't refuse it; it ends when the last lookup is done. Not a
/// configuration change. Needs the admin role (agent tools: the permission `ops:failover_test`,
/// which no API token has by default); audit-logged as `failover_test.start`.
#[utoipa::path(post, path = "/api/v1/nodes/{id}/failover-test", tag = "system", operation_id = "failover_test_start",
    params(("id" = String, Path, description = "`local`, or a node's ID, label, site, pod, or `[node] name`. A name more than one node has is refused."), DryRun),
    request_body = FailoverTestRequest,
    responses(
        (status = 201, body = FailoverTestStart, description = "The test started."),
        (status = 200, body = FailoverTestStart, description = "A dry run: every check and the preview."),
        (status = 404, body = Problem, description = "No such node (`node_unknown`)."),
        (status = 409, body = Problem, description = "A precondition refuses it (`failover_test_refused`), or one is running (`failover_test_active`)."),
        (status = 422, body = Problem, description = "An unknown group, a group without backups, or a bad length or reason (`failover_test_request`)."),
        (status = 503, body = Problem, description = "The node isn't reachable over the cluster channel (`node_unreachable`)."),
    ))]
async fn start(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Path(id): Path<String>,
    Query(params): Query<DryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    payload: Result<Json<FailoverTestRequest>, JsonRejection>,
) -> Response {
    let req = match body(payload) {
        Ok(req) => req,
        Err(problem) => return problem.into_response(),
    };
    let who = match principal(&ext) {
        Ok(who) => who,
        Err(problem) => return problem.into_response(),
    };
    let group = req.group.trim().to_owned();
    if group.is_empty() {
        return Problem::new(
            Code::FailoverTestRequest,
            "`group`: an upstream group's name",
        )
        .hint("The groups are in GET /api/v1/upstreams.")
        .into_response();
    }
    let checked =
        check_reason(req.reason.as_deref()).and_then(|r| Ok((r, check_secs(req.for_secs)?)));
    let (reason_text, for_secs) = match checked {
        Ok(v) => v,
        Err(problem) => return problem.into_response(),
    };
    let (probes, probes_only) = match check_probes(req.probes, req.probes_only) {
        Ok(v) => v,
        Err(problem) => return problem.into_response(),
    };
    let actor = auth.actor(&who, remote(&auth, &ext, &headers), reason(&headers));
    let write = FailoverTestWrite {
        group,
        for_secs,
        reason: reason_text.clone(),
        by: actor.name.clone(),
        dry_run: params.dry_run,
        probes,
        probes_only,
    };
    match backend.failover_test_start(&id, write).await {
        Ok(mut r) => {
            // REQ: AGT-007 — the version a plan asks to be applied against.
            r.config_version = config_version(&backend).await;
            if r.dry_run {
                return Json(r).into_response();
            }
            auth.record(
                &actor,
                "failover_test.start",
                &r.node,
                &start_entry(&r, &reason_text, Some(&id)),
            );
            (axum::http::StatusCode::CREATED, Json(r)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// The configuration version now (a read: a replica may ask the primary, so off the runtime's
/// worker); 0 when it can't be read.
pub(crate) async fn config_version(backend: &Shared) -> u64 {
    let b = Arc::clone(backend);
    crate::blocking(move || Ok(b.config_version()))
        .await
        .unwrap_or(0)
}

/// `probes` and `probesOnly` as the request gave them: the probes are on unless turned off, and a
/// run of probes only can't have them off.
pub fn check_probes(probes: Option<bool>, only: Option<bool>) -> Result<(bool, bool), Problem> {
    let only = only.unwrap_or(false);
    if only && probes == Some(false) {
        return Err(Problem::new(
            Code::FailoverTestRequest,
            "`probesOnly` runs only the probes, so `probes` can't be false",
        )
        .hint("Leave `probes` out, or drop `probesOnly`."));
    }
    Ok((probes.unwrap_or(true) || only, only))
}

/// The audit entry's details of a start: what was asked, and what started.
pub fn start_entry(
    r: &FailoverTestStart,
    reason: &str,
    requested: Option<&str>,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "id": r.id,
        "group": r.group,
        "forSecs": r.for_secs,
        "until": r.until,
        "reason": reason,
        "probes": r.probes,
        "probesOnly": r.probes_only,
    });
    if let (Some(node), Some(o)) = (requested, v.as_object_mut()) {
        o.insert("requested".into(), node.into());
    }
    v
}

/// The audit entry's details of an end: how it ended and what the probes came to.
pub fn end_entry(r: &FailoverTestResult, requested: Option<&str>) -> serde_json::Value {
    let mut v = serde_json::json!({
        "id": r.id,
        "group": r.group,
        "endedBy": r.ended_by,
        "ranSecs": r.ran_secs,
        "verdict": r.verdict,
        "probesOnly": r.probes_only,
    });
    if let (Some(node), Some(o)) = (requested, v.as_object_mut()) {
        o.insert("requested".into(), node.into());
    }
    v
}

/// End a node's failover test early.
///
/// The group asks its upstreams in the usual order again at once, and the result is returned (and
/// kept with the last five on the node). 404 when no test runs there. Needs the admin role (agent
/// tools: the permission `ops:failover_test`); audit-logged as `failover_test.end`.
#[utoipa::path(delete, path = "/api/v1/nodes/{id}/failover-test", tag = "system", operation_id = "failover_test_end",
    params(("id" = String, Path, description = "`local`, or a node's ID, label, site, pod, or `[node] name`. A name more than one node has is refused.")),
    responses(
        (status = 200, body = FailoverTestResult, description = "The result of the test that ended."),
        (status = 404, body = Problem, description = "No such node, or no test running there."),
        (status = 503, body = Problem, description = "The node isn't reachable over the cluster channel (`node_unreachable`)."),
    ))]
async fn end(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    match backend.failover_test_end(&id, actor.name.clone()).await {
        Ok(r) => {
            auth.record(
                &actor,
                "failover_test.end",
                &r.node,
                &end_entry(&r, Some(&id)),
            );
            Json(r).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// The failover test running on a node, and the last results.
///
/// The running test (its group, the backups and regular upstreams, the seconds left, who started
/// it, how many names the backups have answered so far, and the probes that have come back with
/// what they come to), and the last five results the node kept in memory, newest first (a restart
/// clears them). Any signed-in user can read it (agent tools: `analytics:read`).
#[utoipa::path(get, path = "/api/v1/nodes/{id}/failover-test", tag = "system", operation_id = "failover_test_status",
    params(("id" = String, Path, description = "`local`, or a node's ID, label, site, pod, or `[node] name`. A name more than one node has is refused.")),
    responses(
        (status = 200, body = FailoverTestState, description = "The running test (if any) and the last results."),
        (status = 404, body = Problem, description = "No such node."),
        (status = 503, body = Problem, description = "The node isn't reachable over the cluster channel (`node_unreachable`)."),
    ))]
async fn status(State(backend): State<Shared>, Path(id): Path<String>) -> Response {
    match backend.failover_test_status(&id).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: UPS-014 (ADR-277) — a request is checked before it reaches the node: 15 to 300 seconds
    // (default 60), the reason optional and one line, both failures the failover test's own code.
    #[test]
    fn ups_014_requests_are_checked() {
        assert_eq!(check_secs(None).unwrap(), 60);
        assert_eq!(check_secs(Some(15)).unwrap(), 15);
        assert_eq!(check_secs(Some(300)).unwrap(), 300);
        for bad in [0, 14, 301, 3600] {
            let e = check_secs(Some(bad)).unwrap_err();
            assert_eq!(
                (e.code, e.status),
                (Code::FailoverTestRequest, 422),
                "{bad}"
            );
        }
        assert_eq!(check_reason(None).unwrap(), "");
        assert_eq!(check_reason(Some("   ")).unwrap(), "");
        assert_eq!(
            check_reason(Some(" do the backups answer? ")).unwrap(),
            "do the backups answer?"
        );
        for bad in ["a\nb".to_owned(), "x".repeat(201)] {
            let e = check_reason(Some(&bad)).unwrap_err();
            assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));
        }
        let e = check_secs(Some(301)).unwrap_err();
        assert!(!e.detail.contains("drill"), "{}", e.detail);
        assert!(!e.hint.clone().unwrap_or_default().contains("drill"));
    }

    // REQ: UPS-014 (ADR-277) — the probes are on unless turned off; a run of probes only has them on
    // by definition, so asking for it with `probes` false is a contradiction (422), not a guess.
    #[test]
    fn ups_014_the_probes_are_on_unless_off_and_probes_only_cannot_have_them_off() {
        assert_eq!(check_probes(None, None).unwrap(), (true, false));
        assert_eq!(check_probes(Some(true), None).unwrap(), (true, false));
        assert_eq!(check_probes(Some(false), None).unwrap(), (false, false));
        assert_eq!(
            check_probes(Some(true), Some(false)).unwrap(),
            (true, false)
        );
        assert_eq!(
            check_probes(Some(false), Some(false)).unwrap(),
            (false, false)
        );
        assert_eq!(check_probes(None, Some(true)).unwrap(), (true, true));
        assert_eq!(check_probes(Some(true), Some(true)).unwrap(), (true, true));
        let e = check_probes(Some(false), Some(true)).unwrap_err();
        assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));
        assert!(e.detail.contains("probesOnly"), "{}", e.detail);
    }

    // REQ: UPS-014 (ADR-277) — the audit entries: a start says whether probes run and whether only
    // they do, an end says how it ended and what the probes came to, and `requested` is there only
    // when a user named the node.
    #[test]
    fn ups_014_the_audit_entries_say_the_probes_and_the_verdict() {
        let start = FailoverTestStart {
            id: "ft1".into(),
            group: "default".into(),
            for_secs: 30,
            until: "2026-12-13T10:00:30Z".into(),
            probes: true,
            probes_only: true,
            ..FailoverTestStart::default()
        };
        let v = start_entry(&start, "why", Some("pi"));
        assert_eq!(
            v,
            serde_json::json!({"id": "ft1", "group": "default", "forSecs": 30,
                "until": "2026-12-13T10:00:30Z", "reason": "why", "probes": true,
                "probesOnly": true, "requested": "pi"})
        );
        assert!(start_entry(&start, "", None).get("requested").is_none());
        let end = FailoverTestResult {
            id: "ft1".into(),
            group: "default".into(),
            ended_by: "done".into(),
            ran_secs: 12,
            verdict: "partly".into(),
            probes_only: true,
            ..FailoverTestResult::default()
        };
        assert_eq!(
            end_entry(&end, None),
            serde_json::json!({"id": "ft1", "group": "default", "endedBy": "done",
                "ranSecs": 12, "verdict": "partly", "probesOnly": true})
        );
        assert_eq!(end_entry(&end, Some("pi"))["requested"], "pi");
    }
}
