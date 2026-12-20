// REQ: FLT-018, OBS-048 (ADR-308) — the quick rule writes the query log's Allow… form makes (a
// short rule, kept, ended) and what Explain says about the rule that decides. Driven through the
// real routes, sign-in and backend (the harness of `local_access_tests`); every name and address
// here is made up and nothing leaves the machine.

use axum::http::StatusCode;

use super::local_access_tests::Node;

const NAME: &str = "app.example.com";

fn body(minutes: Option<u32>) -> serde_json::Value {
    let mut b = serde_json::json!({
        "action": "allow",
        "domain": NAME,
        "devices": ["10.1.1.20"],
        "note": "from the form",
    });
    if let Some(m) = minutes {
        b["forMinutes"] = m.into();
    }
    b
}

fn rule_of<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no `{id}` in {v}"))
}

/// Puts the policy of the node's configuration in force, as a reload does (the harness's `apply`
/// stores the configuration only).
fn reload_policy(n: &Node) {
    let cfg = n.src.config.load_full();
    n.src.pipeline.reload(
        std::sync::Arc::new(telltale_upstream::Router::default()),
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default())
        },
    );
}

/// REQ: FLT-018 — a rule for 5 minutes gets an absolute end 300 s after the write (set by the node
/// that takes it, in RFC 3339), and the Quick rules list shows the time left.
#[tokio::test]
async fn flt_018_a_rule_for_five_minutes_gets_an_absolute_end() {
    let n = Node::new(telltale_config::Config::default());
    let (s, v) = n
        .put("/api/v1/rules/r-five", &n.operator, false, body(Some(5)))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = n.send("GET", "/api/v1/rules", &n.operator, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = rule_of(&v, "r-five");
    let left = r["expiresInSeconds"].as_u64().unwrap();
    assert!((295..=300).contains(&left), "about 300 s left, got {left}");
    let at = telltale_config::parse_rfc3339(r["expires"].as_str().unwrap()).unwrap();
    let now = super::unix_now_secs();
    assert!((at - now - 300).abs() <= 5, "an absolute end: {r}");
}

/// REQ: FLT-018 — a rule for 0 minutes is refused, for 1 is accepted (the form's presets start at
/// 5; the server's rule is the existing one).
#[tokio::test]
async fn flt_018_zero_minutes_is_refused_and_one_is_accepted() {
    let n = Node::new(telltale_config::Config::default());
    let (s, v) = n
        .put("/api/v1/rules/r-zero", &n.operator, false, body(Some(0)))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = n
        .put("/api/v1/rules/r-one", &n.operator, false, body(Some(1)))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The two ways to give an end are not given together.
    let mut both = body(Some(5));
    both["expires"] = "2999-01-01T00:00:00Z".into();
    let (s, v) = n
        .put("/api/v1/rules/r-both", &n.operator, false, both)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

/// REQ: FLT-018 — Keep and End now are the ordinary writes by id: a PUT of the same id replaces the
/// rule (keeping who made it and when, taking the new end or none), a DELETE ends it, and a second
/// DELETE answers 404 (which the form shows as "The rule has ended.").
#[tokio::test]
async fn flt_018_keep_and_end_now_are_writes_by_id() {
    let n = Node::new(telltale_config::Config::default());
    let id = "/api/v1/rules/r-keep";
    let (s, v) = n.put(id, &n.operator, false, body(Some(5))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = n.send("GET", "/api/v1/rules", &n.operator, None).await;
    let made = rule_of(&v, "r-keep").clone();
    assert!(made["expires"].is_string(), "{made}");

    // Keep for 1 hour: the same id, a new end counted from now.
    let (s, v) = n.put(id, &n.operator, false, body(Some(60))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = n.send("GET", "/api/v1/rules", &n.operator, None).await;
    let kept = rule_of(&v, "r-keep");
    assert_eq!(kept["created"], made["created"], "{kept}");
    assert_eq!(kept["createdBy"], made["createdBy"], "{kept}");
    assert!(
        kept["expiresInSeconds"].as_u64().unwrap() > 3000,
        "about an hour: {kept}"
    );
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "one rule: {v}");

    // Keep until I remove it: the same id with no end.
    let (s, v) = n.put(id, &n.operator, false, body(None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = n.send("GET", "/api/v1/rules", &n.operator, None).await;
    assert!(rule_of(&v, "r-keep")["expires"].is_null(), "{v}");

    // End now, twice.
    let (s, v) = n.send("DELETE", id, &n.operator, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = n.send("GET", "/api/v1/rules", &n.operator, None).await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
    let (s, v) = n.send("DELETE", id, &n.operator, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
}

/// REQ: FLT-018, CLU-002 — what a replica sends the primary is the person's write with the end as
/// asked (`forMinutes`), not an absolute time: the primary computes the end once, when it takes
/// the write, and every node compares it with its own clock.
#[test]
fn flt_018_a_replica_forwards_a_short_rule_and_the_end_is_set_once() {
    use crate::forward::Write;
    use telltale_api::{ManagedKind, ManagedWrite};
    let sent: Write = ManagedWrite {
        kind: ManagedKind::Rule,
        name: "r-five".into(),
        body: Some(body(Some(5))),
        dry_run: false,
        expect: None,
        by: "olga".into(),
        simulate: None,
        by_admin: false,
    }
    .into();
    let wire = serde_json::to_vec(&sent).unwrap();
    let back: Write = serde_json::from_slice(&wire).unwrap();
    let Write::Managed {
        kind, name, body, ..
    } = back
    else {
        panic!("expected a managed write")
    };
    assert_eq!((kind, name.as_str()), (ManagedKind::Rule, "r-five"));
    let body = body.expect("the rule travels");
    assert_eq!(
        body["forMinutes"], 5,
        "the end is still the person's: {body}"
    );
    assert!(
        body.get("expires").is_none_or(serde_json::Value::is_null),
        "{body}"
    );
}

/// REQ: FLT-018, CLU-002 — End now and Keep are rule writes like any other, so they forward the
/// same way: a delete carries no body, a keep carries the saved rule with only its end changed.
#[test]
fn flt_018_end_and_keep_forward_from_a_replica() {
    use crate::forward::Write;
    use telltale_api::{ManagedKind, ManagedWrite};
    for (what, b, want_minutes) in [
        ("keep for 1 hour", Some(body(Some(60))), Some(60)),
        ("keep until removed", Some(body(None)), None),
        ("end now", None, None),
    ] {
        let sent: Write = ManagedWrite {
            kind: ManagedKind::Rule,
            name: "r-keep".into(),
            body: b.clone(),
            dry_run: false,
            expect: None,
            by: "olga".into(),
            simulate: None,
            by_admin: false,
        }
        .into();
        let back: Write = serde_json::from_slice(&serde_json::to_vec(&sent).unwrap()).unwrap();
        let Write::Managed { body, name, .. } = back else {
            panic!("{what}: expected a managed write")
        };
        assert_eq!(name, "r-keep", "{what}");
        assert_eq!(body, b, "{what}");
        assert_eq!(
            body.as_ref().and_then(|b| b["forMinutes"].as_u64()),
            want_minutes,
            "{what}"
        );
    }
}

/// REQ: OBS-048 — through the real route, a quick allow is the deciding rule, with what the Quick
/// rules page shows of it (its end, `created`, where it is kept) and no `createdBy`; `decidedBy`
/// says so; a standalone node names no node; and a name no rule covers has none of the three.
#[tokio::test]
async fn obs_048_the_deciding_quick_rule_is_returned() {
    let n = Node::new(telltale_config::Config::default());
    let (s, v) = n
        .put("/api/v1/rules/r-five", &n.operator, false, body(Some(5)))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    reload_policy(&n);
    let ask = |name: &str| format!("/api/v1/explain?name={name}&client=10.1.1.20");
    let (s, v) = n.send("GET", &ask(NAME), &n.operator, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "allowed", "{v}");
    assert_eq!(v["decidedBy"], "quick_rule", "{v}");
    let q = &v["decidingRule"];
    assert_eq!(q["id"], "r-five", "{v}");
    assert_eq!(q["action"], "allow", "{v}");
    assert_eq!(q["domain"], NAME, "{v}");
    assert_eq!(q["targets"], serde_json::json!(["10.1.1.20"]), "{v}");
    assert_eq!(q["note"], "from the form", "{v}");
    assert_eq!(q["source"], "api", "{v}");
    assert!(q["created"].is_string(), "{v}");
    assert!(q["expires"].is_string(), "{v}");
    let left = q["expiresInSeconds"].as_u64().unwrap();
    assert!((295..=300).contains(&left), "{v}");
    assert!(q.get("createdBy").is_none(), "no author: {v}");
    // A standalone node worked it out: it names no node.
    assert!(v.get("evaluatedOn").is_none(), "{v}");

    // Another device, another name: no rule decides, so no deciding rule.
    let (_, v) = n
        .send(
            "GET",
            "/api/v1/explain?name=other.example.com&client=10.1.1.20",
            &n.operator,
            None,
        )
        .await;
    assert!(v.get("decidingRule").is_none(), "{v}");
    assert_eq!(v["decidedBy"], "none", "{v}");
    let (_, v) = n
        .send(
            "GET",
            &format!("/api/v1/explain?name={NAME}&client=10.1.1.21"),
            &n.operator,
            None,
        )
        .await;
    assert!(v.get("decidingRule").is_none(), "{v}");

    // The rule ended: the explanation no longer names it. A replica that has not applied the
    // delete yet is the case the page checks for by the saved id (a rule that is there or not).
    let (s, _) = n
        .send("DELETE", "/api/v1/rules/r-five", &n.operator, None)
        .await;
    assert_eq!(s, StatusCode::OK);
    reload_policy(&n);
    let (_, v) = n.send("GET", &ask(NAME), &n.operator, None).await;
    assert!(v.get("decidingRule").is_none(), "{v}");
}

/// REQ: OBS-048 — before a node has applied a saved rule its explanation has no deciding rule, which
/// is how the page tells that the answer is not yet current.
#[tokio::test]
async fn flt_018_explain_on_a_replica_before_apply_has_no_deciding_rule() {
    let n = Node::new(telltale_config::Config::default());
    let (s, v) = n
        .put("/api/v1/rules/r-wait", &n.operator, false, body(Some(5)))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Stored, not yet in force on the resolver (the policy is replaced on a reload).
    let (_, v) = n
        .send(
            "GET",
            &format!("/api/v1/explain?name={NAME}&client=10.1.1.20"),
            &n.operator,
            None,
        )
        .await;
    assert!(v.get("decidingRule").is_none(), "{v}");
    assert_ne!(v["decidedBy"], "quick_rule", "{v}");
    reload_policy(&n);
    let (_, v) = n
        .send(
            "GET",
            &format!("/api/v1/explain?name={NAME}&client=10.1.1.20"),
            &n.operator,
            None,
        )
        .await;
    assert_eq!(v["decidingRule"]["id"], "r-wait", "{v}");
}

/// REQ: OBS-048 — `evaluatedOn` names the node, and the site only when it has one.
#[test]
fn obs_048_evaluated_on_is_set_in_a_cluster_only() {
    let with_site = super::explain_node("n1", "home1");
    assert_eq!(
        serde_json::to_value(&with_site).unwrap(),
        serde_json::json!({"node": "n1", "site": "home1"})
    );
    let no_site = super::explain_node("n1", "");
    assert_eq!(
        serde_json::to_value(&no_site).unwrap(),
        serde_json::json!({"node": "n1"})
    );
}
