// REQ: UPS-014 (ADR-277) — the failover test through the real routes, sign-in, backend and
// controller, with `local_access_tests`' harness: who may start and end it, what each refusal
// says, the audit entries of a start, an end, and a test nobody ended. The upstreams are TEST-NET-1
// addresses (RFC 5737): nothing is sent to them, so the bodies turn the probes off; the tests of the
// probes' audit fields use a backup on a local socket that answers.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use telltale_upstream::{Endpoint, Group, Router, Strategy, Upstream};

use super::local_access_tests::Node;
use super::*;

const URI: &str = "/api/v1/nodes/local/failover-test";

fn upstream(id: u16, name: &str) -> Arc<Upstream> {
    upstream_at(id, name, "192.0.2.1:53")
}

fn upstream_at(id: u16, name: &str, addr: &str) -> Arc<Upstream> {
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    Arc::new(Upstream::new(id, name, ep, Duration::from_millis(400), 1).unwrap())
}

/// A node whose router has `default` (member `quad9`, backup `cloudflare`) and `plain` (one member).
fn node() -> (Node, Arc<Group>, Arc<Upstream>, Arc<Upstream>) {
    node_with_backup("192.0.2.1:53")
}

/// [`node`] with the backup `cloudflare` at `backup`.
fn node_with_backup(backup: &str) -> (Node, Arc<Group>, Arc<Upstream>, Arc<Upstream>) {
    let n = Node::new(telltale_config::Config::default());
    let (quad9, cloudflare) = (upstream(1, "quad9"), upstream_at(2, "cloudflare", backup));
    let group = Arc::new(
        Group::new("default", vec![Arc::clone(&quad9)], Strategy::Failover)
            .with_backups(vec![Arc::clone(&cloudflare)]),
    );
    let plain = Arc::new(Group::new(
        "plain",
        vec![upstream(3, "google")],
        Strategy::Failover,
    ));
    n.src.pipeline.reload(
        Arc::new(Router::from_groups(vec![Arc::clone(&group), plain])),
        crate::pipeline::Policy::default(),
    );
    (n, group, quad9, cloudflare)
}

fn body(secs: u32) -> Value {
    json!({"group": "default", "forSecs": secs, "reason": "do the backups answer?", "probes": false})
}

/// A local socket that answers every query NOERROR, and how many it was asked.
async fn answering_backup() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use telltale_proto::{ResponseBuilder, parse_query, rcode};
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap().to_string();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Ok(q) = parse_query(&buf[..len]) else {
                continue;
            };
            let mut out = [0_u8; 512];
            let Ok(mut b) = ResponseBuilder::new(&q, &mut out, rcode::NOERROR) else {
                continue;
            };
            let _ = b.answer_a(300, std::net::Ipv4Addr::new(192, 0, 2, 7));
            if let Ok(l) = b.finish(None) {
                let _ = sock.send_to(&out[..l], peer).await;
            }
        }
    });
    (addr, asked)
}

/// The audit entries whose action starts with `failover_test.`, newest first, `detail` as JSON.
async fn audit(n: &Node) -> Vec<Value> {
    let (s, v) = n
        .send(
            "GET",
            "/api/v1/audit?limit=200&action=failover_test.",
            &n.admin,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|mut item| {
            if let Value::String(s) = &item["detail"]
                && let Ok(parsed) = serde_json::from_str::<Value>(s)
            {
                item["detail"] = parsed;
            }
            item
        })
        .collect()
}

fn code(v: &Value) -> &str {
    v["code"].as_str().unwrap_or_default()
}

/// REQ: UPS-014 (ADR-277) — an admin starts a test (201, the checks, the preview), a viewer reads it,
/// a second start is refused (409 `failover_test_active`), the admin ends it (the result, with who
/// started it), a second end finds nothing (404), and the results are read afterwards.
#[tokio::test]
async fn ups_014_the_failover_test_runs_over_http_from_start_to_end() {
    let (n, _, _, _) = node();
    let (s, v) = n.send("POST", URI, &n.admin, Some(body(15))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    assert_ne!(id, "");
    assert_eq!(
        (
            v["group"].as_str(),
            v["forSecs"].as_u64(),
            v["dryRun"].as_bool()
        ),
        (Some("default"), Some(15), Some(false))
    );
    assert_eq!(v["backups"], json!(["cloudflare"]));
    assert_eq!(v["members"], json!(["quad9"]));
    assert_eq!(v["checks"].as_array().unwrap().len(), 4, "{v}");
    assert!(
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["ok"] == true),
        "{v}"
    );
    assert!(
        v["preview"]
            .as_str()
            .unwrap()
            .starts_with("For 15 seconds the group `default`"),
        "{v}"
    );

    // A viewer reads it.
    let (s, v) = n.send("GET", URI, &n.viewer, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["active"]["id"], id.as_str(), "{v}");
    assert!(v["active"]["secondsLeft"].as_u64().unwrap() <= 15, "{v}");
    assert!(
        v["active"]["statusLine"]
            .as_str()
            .unwrap()
            .contains("default"),
        "{v}"
    );
    assert_eq!(v["recent"], json!([]));

    // One at a time.
    let (s, v) = n.send("POST", URI, &n.admin, Some(body(30))).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::CONFLICT, "failover_test_active"),
        "{v}"
    );

    // The audit log has the start, with what was asked and who asked.
    let entries = audit(&n).await;
    let start = entries
        .iter()
        .find(|e| e["action"] == "failover_test.start")
        .unwrap_or_else(|| panic!("no start entry: {entries:?}"));
    assert_eq!(start["detail"]["id"], id.as_str(), "{start}");
    assert_eq!(start["detail"]["group"], "default", "{start}");
    assert_eq!(start["detail"]["forSecs"], 15, "{start}");
    assert_eq!(
        start["detail"]["reason"], "do the backups answer?",
        "{start}"
    );
    assert_eq!(start["detail"]["probes"], false, "{start}");
    assert_eq!(start["detail"]["probesOnly"], false, "{start}");
    assert!(start["actor"].as_str().unwrap().contains("root"), "{start}");

    // The admin ends it.
    let (s, v) = n.send("DELETE", URI, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["id"].as_str(), v["endedBy"].as_str(), v["group"].as_str()),
        (Some(id.as_str()), Some("ended_early"), Some("default"))
    );
    let entries = audit(&n).await;
    let end = entries
        .iter()
        .find(|e| e["action"] == "failover_test.end")
        .unwrap_or_else(|| panic!("no end entry: {entries:?}"));
    assert_eq!(
        (
            end["detail"]["id"].as_str(),
            end["detail"]["endedBy"].as_str()
        ),
        (Some(id.as_str()), Some("ended_early")),
        "{end}"
    );
    assert_eq!(end["detail"]["verdict"], "no_probes", "{end}");
    assert_eq!(end["detail"]["probesOnly"], false, "{end}");
    assert!(end["actor"].as_str().unwrap().contains("root"), "{end}");
    let (s, v) = n.send("DELETE", URI, &n.admin, None).await;
    assert_eq!((s, code(&v)), (StatusCode::NOT_FOUND, "not_found"), "{v}");

    let (s, v) = n.send("GET", URI, &n.viewer, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["active"].is_null(), "{v}");
    assert_eq!(v["recent"][0]["id"], id.as_str(), "{v}");
}

/// An API token for agent tools that holds exactly `scopes`, owned by `owner` (`root` is the admin,
/// `olga` the operator).
fn agent_of(n: &Node, owner: &str, scopes: &str) -> super::local_access_tests::Creds {
    use telltale_api::auth::crypto::{random_id, random_secret, secret_hash};
    let user = n.auth.state().user_by_name(owner).unwrap().unwrap();
    let (id, secret) = (random_id(), random_secret());
    let state = n.auth.state();
    state
        .create_token(
            &id,
            user.id,
            "tests",
            &secret_hash(&secret),
            "write",
            None,
            super::local_access_tests::now(),
        )
        .unwrap();
    state.set_token_agent(&id, scopes, None, None).unwrap();
    vec![("authorization", format!("Bearer tt_{id}_{secret}"))]
}

/// REQ: UPS-014, AGT-004 (ADR-277) — starting and ending is the admin's; an operator and a viewer
/// are refused, a request without credentials is 401, anyone signed in reads the state. An API
/// token for agent tools needs the permission `ops:failover_test` for the start and the end (and
/// `analytics:read` for the read): without it all three are 403, with it an API token whose owner is an
/// admin starts and ends a test, and one whose owner is an operator is refused the start and the
/// end.
#[tokio::test]
async fn ups_014_only_an_admin_starts_or_ends_a_test_and_agent_tools_need_the_permission() {
    let (n, _, _, _) = node();
    for (who, creds) in [("operator", &n.operator), ("viewer", &n.viewer)] {
        let (s, v) = n.send("POST", URI, creds, Some(body(15))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        let (s, v) = n.send("DELETE", URI, creds, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        let (s, v) = n.send("GET", URI, creds, None).await;
        assert_eq!(s, StatusCode::OK, "{who} reads: {v}");
    }
    let none: super::local_access_tests::Creds = Vec::new();
    let (s, _) = n.send("POST", URI, &none, Some(body(15))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Without the permission (these API tokens hold other permissions): every one of the three is refused.
    for (who, creds) in [
        ("admin's tool token", &n.admin_agent),
        ("operator's tool token", &n.operator_agent),
    ] {
        let (s, v) = n.send("POST", URI, creds, Some(body(15))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        let (s, v) = n.send("DELETE", URI, creds, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        let (s, v) = n.send("GET", URI, creds, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
    }
    let (s, v) = n.send("GET", URI, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["active"].is_null(), "nothing started: {v}");
    assert!(audit(&n).await.is_empty(), "nothing was recorded");

    // With it: an operator's API token still can't start or end, and reads what `analytics:read` reads.
    let scopes = "ops:failover_test analytics:read";
    let operators = agent_of(&n, "olga", scopes);
    let (s, v) = n.send("POST", URI, &operators, Some(body(15))).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "operator's API token with it: {v}"
    );
    let (s, v) = n.send("DELETE", URI, &operators, None).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "operator's API token with it: {v}"
    );
    let (s, v) = n.send("GET", URI, &operators, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(audit(&n).await.is_empty(), "nothing was recorded");

    // An admin's API token with it starts and ends a test, and both are audited.
    let admins = agent_of(&n, "root", scopes);
    let (s, v) = n.send("POST", URI, &admins, Some(body(15))).await;
    assert_eq!(s, StatusCode::CREATED, "admin's API token with it: {v}");
    let (s, v) = n.send("DELETE", URI, &admins, None).await;
    assert_eq!(s, StatusCode::OK, "admin's API token with it: {v}");
    let actions: Vec<_> = audit(&n)
        .await
        .iter()
        .filter_map(|e| e["action"].as_str().map(str::to_owned))
        .collect();
    assert!(
        actions.iter().any(|a| a == "failover_test.start")
            && actions.iter().any(|a| a == "failover_test.end"),
        "{actions:?}"
    );
}

/// REQ: UPS-014, OBS-015 (ADR-277) — a running test is not a health condition and not an upstream
/// field: the health read has the same level and the same reasons as before the test, and neither
/// it nor the upstream list mentions a test.
#[tokio::test]
async fn ups_014_a_running_test_adds_no_health_reason_and_no_upstream_field() {
    let (n, _, _, _) = node();
    let health = || async {
        n.send("GET", "/api/v1/system/health", &n.viewer, None)
            .await
    };
    let upstreams = || async { n.send("GET", "/api/v1/upstreams", &n.viewer, None).await };
    let (s, before) = health().await;
    assert_eq!(s, StatusCode::OK, "{before}");
    let (s, v) = n.send("POST", URI, &n.admin, Some(body(15))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, during) = health().await;
    assert_eq!(s, StatusCode::OK, "{during}");
    assert_eq!(before["level"], during["level"], "{before} then {during}");
    assert_eq!(
        before["reasons"], during["reasons"],
        "{before} then {during}"
    );
    let (s, list) = upstreams().await;
    assert_eq!(s, StatusCode::OK, "{list}");
    for (what, doc) in [("health", &during), ("upstreams", &list)] {
        let text = doc.to_string().to_lowercase();
        assert!(
            !text.contains("failover test") && !text.contains("failover_test"),
            "{what} says nothing of the test: {text}"
        );
    }
    let (s, v) = n.send("DELETE", URI, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, after) = health().await;
    assert_eq!(s, StatusCode::OK, "{after}");
    assert_eq!(before["reasons"], after["reasons"], "{before} then {after}");
}

/// REQ: UPS-014 (ADR-277) — the request is checked: the length 15 to 300 (the API's range; the
/// engine caps at 300 too), the reason optional and one line, the group named and known and with
/// backups, a field the request does not have is refused, the node known; an unknown query
/// parameter changes nothing.
#[tokio::test]
async fn ups_014_requests_are_checked_over_http() {
    let (n, group, _, _) = node();
    for secs in [0, 14, 301, 100_000] {
        let (s, v) = n.send("POST", URI, &n.admin, Some(body(secs))).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::UNPROCESSABLE_ENTITY, "failover_test_request"),
            "{secs}: {v}"
        );
        assert!(v["detail"].as_str().unwrap().contains("15 to 300"), "{v}");
    }
    for (what, b) in [
        (
            "a reason on two lines",
            json!({"group": "default", "reason": "a\nb"}),
        ),
        (
            "a reason too long",
            json!({"group": "default", "reason": "x".repeat(201)}),
        ),
        ("a blank group", json!({"group": "  "})),
        ("an unknown group", json!({"group": "nope"})),
        ("a group without backups", json!({"group": "plain"})),
    ] {
        let (s, v) = n.send("POST", URI, &n.admin, Some(b)).await;
        assert_eq!(
            (s, code(&v)),
            (StatusCode::UNPROCESSABLE_ENTITY, "failover_test_request"),
            "{what}: {v}"
        );
    }
    for (what, b) in [
        (
            "a field the request doesn't have",
            json!({"group": "default", "raiseAlerts": true}),
        ),
        ("no group", json!({"forSecs": 30})),
        (
            "text for the length",
            json!({"group": "default", "forSecs": "long"}),
        ),
    ] {
        let (s, v) = n.send("POST", URI, &n.admin, Some(b)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {v}");
    }
    let (s, v) = n
        .send(
            "POST",
            "/api/v1/nodes/nope/failover-test",
            &n.admin,
            Some(body(15)),
        )
        .await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::NOT_FOUND, "node_unknown"),
        "{v}"
    );
    let (s, v) = n
        .send("GET", "/api/v1/nodes/nope/failover-test", &n.viewer, None)
        .await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::NOT_FOUND, "node_unknown"),
        "{v}"
    );
    assert!(
        group.failover_test_left(Instant::now()).is_none(),
        "no refusal started anything"
    );
    assert!(
        audit(&n).await.is_empty(),
        "no refusal was recorded as a start"
    );

    // The reason is optional; the default length is a minute; `simulate` is not a parameter here.
    let (s, v) = n
        .send(
            "POST",
            &format!("{URI}?simulate=true"),
            &n.admin,
            Some(json!({"group": "default", "probes": false})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["forSecs"], 60, "{v}");
    assert!(
        group.failover_test_left(Instant::now()).is_some(),
        "it started for real"
    );
}

/// REQ: UPS-014 (ADR-277) — each precondition that fails is 409 `failover_test_refused` with the
/// check's sentence, in both a start and a dry run's list; a dry run is 200, starts nothing and
/// records nothing.
#[tokio::test]
async fn ups_014_each_refusal_is_a_409_and_a_dry_run_lists_every_check() {
    let (n, group, quad9, _) = node();
    let now = Instant::now();
    let open = |u: &Arc<Upstream>| {
        for _ in 0..3 {
            u.health.record(false, Duration::from_millis(1), now);
        }
    };

    open(&quad9);
    let (s, v) = n.send("POST", URI, &n.admin, Some(body(15))).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::CONFLICT, "failover_test_refused"),
        "{v}"
    );
    assert!(v["detail"].as_str().unwrap().contains("quad9"), "{v}");
    let (s, v) = n
        .send(
            "POST",
            &format!("{URI}?dryRun=true"),
            &n.admin,
            Some(body(15)),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["dryRun"], true, "{v}");
    assert_eq!(v["id"], "", "{v}");
    let failing: Vec<_> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["ok"] == false)
        .map(|c| c["code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(failing, ["members_closed"], "{v}");
    assert!(group.failover_test_left(Instant::now()).is_none());

    // The backup instead.
    let (n2, group2, _, cloudflare2) = node();
    open(&cloudflare2);
    let (s, v) = n2.send("POST", URI, &n2.admin, Some(body(15))).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::CONFLICT, "failover_test_refused"),
        "{v}"
    );
    assert!(v["detail"].as_str().unwrap().contains("cloudflare"), "{v}");
    assert!(group2.failover_test_left(Instant::now()).is_none());

    // Maintenance.
    let (n3, group3, _, _) = node();
    n3.src
        .maintenance
        .start(crate::maintenance::Window {
            until_ms: crate::maintenance::now_ms() + 60_000,
            since_ms: crate::maintenance::now_ms(),
            reason: "disk swap".into(),
            by: "root".into(),
            handover: false,
            drill: None,
        })
        .unwrap();
    let (s, v) = n3.send("POST", URI, &n3.admin, Some(body(15))).await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::CONFLICT, "failover_test_refused"),
        "{v}"
    );
    assert!(v["detail"].as_str().unwrap().contains("maintenance"), "{v}");
    assert!(group3.failover_test_left(Instant::now()).is_none());
    for x in [&n, &n2, &n3] {
        assert!(
            audit(x).await.is_empty(),
            "a refusal and a dry run leave no entry"
        );
    }
}

/// REQ: UPS-014 (ADR-277) — a test nobody ended is recorded as the system's end: the audit entry
/// names the actor `failover test` of kind `system`, with how it ended (`expired`, or
/// `config_changed` when the router was rebuilt).
#[tokio::test]
async fn ups_014_a_test_nobody_ended_is_recorded_by_the_system() {
    let (n, _, _, _) = node();
    let (s, v) = n.send("POST", URI, &n.admin, Some(body(15))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let later = Instant::now() + Duration::from_secs(20);
    let at_ms = crate::maintenance::now_ms() + 20_000;
    assert!(!crate::failover_test::tick_for(&n.src, &id, later, at_ms).await);
    let entries = audit(&n).await;
    let end = entries
        .iter()
        .find(|e| e["action"] == "failover_test.end")
        .unwrap_or_else(|| panic!("no end entry: {entries:?}"));
    assert_eq!(end["actor"], "failover test", "{end}");
    assert_eq!(end["actorKind"], "system", "{end}");
    assert_eq!(end["detail"]["endedBy"], "expired", "{end}");
    assert_eq!(end["detail"]["verdict"], "no_probes", "{end}");
    assert_eq!(end["detail"]["ranSecs"], 15, "{end}");
    assert_eq!(end["detail"]["id"], id.as_str(), "{end}");

    // A rebuilt router.
    let (n, _, _, _) = node();
    let (_, v) = n.send("POST", URI, &n.admin, Some(body(15))).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let fresh = Arc::new(
        Group::new("default", vec![upstream(1, "quad9")], Strategy::Failover)
            .with_backups(vec![upstream(2, "cloudflare")]),
    );
    n.src.pipeline.reload(
        Arc::new(Router::from_groups(vec![fresh])),
        crate::pipeline::Policy::default(),
    );
    assert!(
        !crate::failover_test::tick_for(&n.src, &id, Instant::now(), crate::maintenance::now_ms())
            .await
    );
    let entries = audit(&n).await;
    let end = entries
        .iter()
        .find(|e| e["action"] == "failover_test.end")
        .unwrap_or_else(|| panic!("no end entry: {entries:?}"));
    assert_eq!(end["actor"], "failover test", "{end}");
    assert_eq!(end["detail"]["endedBy"], "config_changed", "{end}");
    assert_eq!(end["detail"]["verdict"], "no_probes", "{end}");
    let (s, v) = n.send("GET", URI, &n.viewer, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["recent"][0]["endedBy"], "config_changed", "{v}");
}

/// REQ: UPS-014, OBS-033 (ADR-277) — the change markers' kinds are known to the annotations API: a
/// read filtered by them is not a bad parameter.
#[tokio::test]
async fn ups_014_the_failover_test_markers_are_known_kinds() {
    let (n, _, _, _) = node();
    let (s, v) = n
        .send(
            "GET",
            "/api/v1/annotations?kinds=failover_test.started,failover_test.ended",
            &n.viewer,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// REQ: UPS-014 (ADR-277) — the request about the probes is checked: `probesOnly` with `probes`
/// false contradicts itself (422 `failover_test_request`, nothing started, nothing recorded); a dry
/// run says what would be sent (the probes are on unless turned off, `probesOnly` is a run of
/// probes only whose preview says that no household name moves and whose only check is that
/// nothing else runs) and starts nothing.
#[tokio::test]
async fn ups_014_the_probe_fields_are_checked_and_a_dry_run_says_what_would_be_sent() {
    let (n, group, _, _) = node();
    let (s, v) = n
        .send(
            "POST",
            URI,
            &n.admin,
            Some(json!({"group": "default", "probesOnly": true, "probes": false})),
        )
        .await;
    assert_eq!(
        (s, code(&v)),
        (StatusCode::UNPROCESSABLE_ENTITY, "failover_test_request"),
        "{v}"
    );
    assert!(v["detail"].as_str().unwrap().contains("probesOnly"), "{v}");

    let dry = format!("{URI}?dryRun=true");
    let (s, v) = n
        .send("POST", &dry, &n.admin, Some(json!({"group": "default"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["probes"].as_bool(),
            v["probesOnly"].as_bool(),
            v["probesPlanned"].as_u64()
        ),
        (Some(true), Some(false), Some(3)),
        "{v}"
    );
    assert!(
        v["preview"]
            .as_str()
            .unwrap()
            .contains("3 lookups of made-up names under example.com"),
        "{v}"
    );
    let (s, v) = n
        .send(
            "POST",
            &dry,
            &n.admin,
            Some(json!({"group": "default", "probes": false})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["probes"].as_bool(), v["probesPlanned"].as_u64()),
        (Some(false), Some(0)),
        "{v}"
    );
    let (s, v) = n
        .send(
            "POST",
            &dry,
            &n.admin,
            Some(json!({"group": "default", "probesOnly": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["probes"].as_bool(), v["probesOnly"].as_bool()),
        (Some(true), Some(true)),
        "{v}"
    );
    assert!(
        v["preview"]
            .as_str()
            .unwrap()
            .contains("No household name moves"),
        "{v}"
    );
    let checks: Vec<_> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(checks, ["no_test"], "{v}");
    assert!(group.failover_test_left(Instant::now()).is_none());
    assert!(
        audit(&n).await.is_empty(),
        "no refusal and no dry run is recorded"
    );
}

/// REQ: UPS-014 (ADR-277) — the audit entry of a start says whether probes run (`probes`) and
/// whether only they do (`probesOnly`), and every end entry has the `verdict`, whoever ended it
/// (`passed` here, once a probe has come back from the backup that answers); a run of probes only is
/// audited as a start and an end too.
#[tokio::test]
async fn ups_014_the_audit_entries_carry_the_probes_and_the_verdict() {
    let (addr, asked) = answering_backup().await;
    let (n, group, _, _) = node_with_backup(&addr);
    let (s, v) = n
        .send(
            "POST",
            URI,
            &n.admin,
            Some(json!({"group": "default", "forSecs": 15, "reason": "do the backups answer?"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["probes"].as_bool(), v["probesOnly"].as_bool()),
        (Some(true), Some(false))
    );
    let id = v["id"].as_str().unwrap().to_owned();
    let end_at = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, state) = n.send("GET", URI, &n.viewer, None).await;
        if state["active"]["probeResults"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
        {
            let first = &state["active"]["probeResults"][0];
            assert_eq!(state["active"]["verdict"], "passed", "{state}");
            assert_eq!(first["backup"], "cloudflare", "{state}");
            assert_eq!(first["result"], "ok", "{state}");
            break;
        }
        assert!(Instant::now() < end_at, "no probe came back: {state}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        group.failover_test_left(Instant::now()).is_some(),
        "a test with probes also moves the order"
    );
    let (s, v) = n.send("DELETE", URI, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["verdict"].as_str(), v["probesOnly"].as_bool()),
        (Some("passed"), Some(false)),
        "{v}"
    );
    assert!(asked.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    let entries = audit(&n).await;
    let start = entries
        .iter()
        .find(|e| e["action"] == "failover_test.start")
        .unwrap();
    assert_eq!(start["detail"]["id"], id.as_str(), "{start}");
    assert_eq!(start["detail"]["probes"], true, "{start}");
    assert_eq!(start["detail"]["probesOnly"], false, "{start}");
    let end = entries
        .iter()
        .find(|e| e["action"] == "failover_test.end")
        .unwrap();
    assert_eq!(end["detail"]["verdict"], "passed", "{end}");
    assert_eq!(end["detail"]["probesOnly"], false, "{end}");

    // A run of probes only: it moves nothing in the group, and is audited as a start and an end.
    let (s, v) = n
        .send(
            "POST",
            URI,
            &n.admin,
            Some(json!({"group": "default", "forSecs": 15, "probesOnly": true})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["probes"].as_bool(), v["probesOnly"].as_bool()),
        (Some(true), Some(true)),
        "{v}"
    );
    assert!(
        group.failover_test_left(Instant::now()).is_none(),
        "no deadline is stored"
    );
    let (s, v) = n.send("DELETE", URI, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["probesOnly"].as_bool(), v["endedBy"].as_str()),
        (Some(true), Some("ended_early")),
        "{v}"
    );
    let entries = audit(&n).await;
    let of = |what: &str| -> Vec<_> { entries.iter().filter(|e| e["action"] == what).collect() };
    let (starts, ends) = (of("failover_test.start"), of("failover_test.end"));
    assert_eq!((starts.len(), ends.len()), (2, 2), "{entries:?}");
    assert_eq!(starts[0]["detail"]["probesOnly"], true, "{:?}", starts[0]);
    assert_eq!(ends[0]["detail"]["probesOnly"], true, "{:?}", ends[0]);
    assert!(["passed", "no_probes"].contains(&ends[0]["detail"]["verdict"].as_str().unwrap()));
}
