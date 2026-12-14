//! REQ: AGT-004, API-003, AGT-001 (ADR-279) — the permission catalogue behind the Settings page's
//! checklist: `GET /api/v1/tokens/scopes` and the consts it is built from. A child of `tests.rs`,
//! for its fake backend and helpers.

use std::collections::BTreeSet;

use axum::http::Method;

use super::*;
use crate::auth::agent::{
    DEFAULT_SCOPES, NOT_FOR_OAUTH, Need, SCOPES, ScopeGroup, required, scope_role,
};

const READ_GROUP: [&str; 3] = ["analytics:read", "config:read", "querylog:read"];
const WIDE_GROUP: [&str; 5] = [
    "cluster:admin",
    "cluster:upgrade",
    "dhcp:push",
    "ops:drill",
    "ops:failover_test",
];

fn ids_of(group: ScopeGroup) -> Vec<&'static str> {
    let mut v: Vec<&str> = SCOPES
        .iter()
        .filter(|(_, _, g)| *g == group)
        .map(|(n, ..)| *n)
        .collect();
    v.sort_unstable();
    v
}

fn group_word(g: ScopeGroup) -> &'static str {
    match g {
        ScopeGroup::Read => "read",
        ScopeGroup::Change => "change",
        ScopeGroup::Wide => "wide",
    }
}

fn get_as(bearer: &str, uri: &str) -> Request<Body> {
    Request::get(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap()
}

/// What the server answers to `GET /api/v1/tokens/scopes` with `bearer`.
async fn catalogue_as(app: &TestApp, bearer: &str) -> (StatusCode, serde_json::Value) {
    let (s, _, v) = send(app, get_as(bearer, "/api/v1/tokens/scopes")).await;
    (s, v)
}

/// The permission every documented route of the API asks of an API token with chosen
/// permissions: each is in the catalogue, and each catalogue entry is asked for by at least one
/// route (every path and every method of the OpenAPI document, with `{x}` filled in, as
/// `agt_004_the_dhcp_push_scope_allows_nothing_else` walks it). A permission nothing asks for, or a
/// route that asks for one that is not listed, fails here.
#[test]
fn agt_004_every_route_permission_is_listed_and_every_listed_one_is_asked_for() {
    use utoipa::OpenApi;
    let doc = serde_json::to_value(crate::ApiDoc::openapi()).unwrap();
    let listed: BTreeSet<&str> = SCOPES.iter().map(|(n, ..)| *n).collect();
    let (mut walked, mut asked, mut unknown) = (0, BTreeSet::new(), Vec::new());
    for (path, item) in doc["paths"].as_object().unwrap() {
        let concrete = path
            .split('/')
            .map(|seg| if seg.starts_with('{') { "x" } else { seg })
            .collect::<Vec<_>>()
            .join("/");
        for verb in item.as_object().unwrap().keys() {
            let method = match verb.as_str() {
                "get" => Method::GET,
                "head" => Method::HEAD,
                "post" => Method::POST,
                "put" => Method::PUT,
                "delete" => Method::DELETE,
                "patch" => Method::PATCH,
                _ => continue,
            };
            walked += 1;
            if let Need::Scope(s) = required(&method, &concrete) {
                asked.insert(s);
                if !listed.contains(s) {
                    unknown.push(format!("{method} {path} asks for `{s}`"));
                }
            }
        }
    }
    assert!(walked > 150, "the document lists the routes: {walked}");
    assert_eq!(unknown, Vec::<String>::new(), "asked for, but not listed");
    let unasked: Vec<&&str> = listed.iter().filter(|s| !asked.contains(**s)).collect();
    assert!(
        unasked.is_empty(),
        "listed, but no route asks for: {unasked:?}"
    );
    assert_eq!(
        SCOPES.len(),
        26,
        "a new permission is a change to look at in review: say so here"
    );
}

/// Every permission is in one group, chosen where it is added (the entry has a third field), and
/// the groups follow a rule that can be checked: `wide` is a permission that needs the admin role
/// or whose description says it is never a default, `read` is one a viewer may give. The exact
/// sets are pinned, so a change of group shows in review.
#[test]
fn agt_004_each_permission_has_one_group_and_the_groups_follow_their_rule() {
    use ScopeGroup::{Change, Read, Wide};
    let ids: Vec<&str> = SCOPES.iter().map(|(n, ..)| *n).collect();
    assert_eq!(
        ids.iter().collect::<BTreeSet<_>>().len(),
        ids.len(),
        "ids are unique: {ids:?}"
    );
    assert_eq!(ids_of(Read), READ_GROUP);
    assert_eq!(ids_of(Wide), WIDE_GROUP);
    // The 13 write areas and the five immediate operations, `ops:maintenance` among them.
    assert_eq!(ids_of(Change).len(), 18, "{:?}", ids_of(Change));
    assert!(ids_of(Change).contains(&"ops:maintenance"));
    assert_eq!(
        ids_of(Read).len() + ids_of(Change).len() + ids_of(Wide).len(),
        SCOPES.len()
    );
    for (id, description, group) in SCOPES {
        let needs = scope_role(id);
        let never = description.contains("never a default");
        assert_eq!(
            *group == Wide,
            needs == auth::Role::Admin || never,
            "{id}: wide is what needs the admin role or is never a default"
        );
        assert_eq!(
            *group == Read,
            needs == auth::Role::Viewer,
            "{id}: read is what a viewer may give"
        );
        assert!(
            !description.is_empty() && !description.contains('\n'),
            "{id}: one line"
        );
        if *group == Wide {
            assert!(
                !DEFAULT_SCOPES.contains(id),
                "{id}: a wide one is no default"
            );
        }
    }
    for id in DEFAULT_SCOPES {
        assert!(ids_of(Read).contains(id), "{id}: the default only reads");
    }
    assert_eq!(DEFAULT_SCOPES, ["analytics:read", "config:read"]);
    for id in NOT_FOR_OAUTH {
        assert!(
            ids_of(Wide).contains(id),
            "{id}: one an OAuth sign-in may not hold is wide"
        );
    }
    // The alias is an input only.
    assert!(!ids.contains(&"config:write:*"));
}

/// The descriptions are the labels of the checklist, so they say what the routes behind them show
/// or do: the two read permissions that open names per device, the cache and a device's evidence
/// say so; the ones that also delete, remove a node or change what balancers see say so. Each
/// phrase below is one area a permission opens (for `analytics:read`, the areas of the 38 routes
/// `required()` sends to it), so a phrase taken out of a label turns this red.
#[test]
fn agt_004_descriptions_say_what_the_routes_behind_them_show_or_do() {
    let text = |id: &str| SCOPES.iter().find(|(n, ..)| *n == id).unwrap().1;
    for (id, words) in [
        (
            "analytics:read",
            &[
                // statistics and the per-device views
                "top lists",
                "heatmaps and flows",
                "also per device",
                "names it asks most",
                "how its queries are spaced",
                "which nodes it asks",
                "service levels",
                "who spent the error budget",
                // health, the cluster and the node
                "health",
                "cluster status",
                "a comparison of the nodes",
                "staged rollout",
                "kept versions",
                "version and update state",
                "node information",
                "network interfaces and addresses",
                "probes of the DNS listeners",
                "whether blocking is paused",
                // the cache
                "cache's busiest names",
                "counters",
                "what it holds for any named domain",
                // findings and checks
                "anomalies",
                "new domains",
                "names that look wrongly blocked",
                "what the shadow lists would block",
                "upstream answer checks",
                "explain",
                // devices, drills, markers
                "what each device looks like",
                "identity evidence",
                "names and domains it looked up",
                "drill and failover test results, running and past",
                "change markers",
            ][..],
        ),
        (
            "querylog:read",
            &[
                "who asked for what",
                "live tail",
                "day timeline",
                "simulations",
            ][..],
        ),
        (
            "config:read",
            &[
                "quick rules",
                "settings export",
                "operator role",
                "no group restriction",
            ][..],
        ),
        ("config:write:clients", &["delete"][..]),
        ("config:write:groups", &["schedules"][..]),
        (
            "config:write:lists",
            &["check a list", "Refresh now is not included"][..],
        ),
        (
            "ops:maintenance",
            &[
                "not ready",
                "balancers",
                "keeps answering",
                "alerts and health conditions are left out",
                "does not stand in elections",
                "hands its role over first",
                "about 30 seconds",
            ][..],
        ),
        (
            "ops:drill",
            &[
                "stops answering",
                "all devices, the chosen devices or a group",
                "never a default",
            ][..],
        ),
        (
            "ops:failover_test",
            &[
                "asks its backups first",
                "slow or fails",
                "probes each backup",
                "only those probes",
                "admin only",
                "never a default",
            ][..],
        ),
        ("cluster:admin", &["remove a node", "promote a node"][..]),
    ] {
        for w in words {
            assert!(text(id).contains(w), "{id} should say `{w}`: {}", text(id));
        }
    }
}

/// The hand-written table of permissions in the running guide has one row for each permission the
/// server lists, in the server's order, and the role it needs, its group and its text are the
/// server's, the text word for word (the rows are read cell by cell, not searched for substrings;
/// the only thing taken off a cell is the space around it, and no description has a `|` that would
/// split a row).
#[test]
fn agt_004_the_running_guides_table_lists_every_permission() {
    let guide = include_str!("../../../docs/running/web-ui-api-and-agents.md");
    let mut rows = guide
        .lines()
        .skip_while(|l| !l.starts_with("| Permission | Needs | Group | Allows |"))
        .skip(2)
        .take_while(|l| l.starts_with('|'));
    for (id, description, group) in SCOPES {
        let row = rows
            .next()
            .unwrap_or_else(|| panic!("`{id}` has no row in the guide"));
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        assert_eq!(
            (cells[1], cells[2], cells[3]),
            (
                format!("`{id}`").as_str(),
                scope_role(id).as_str(),
                group_word(*group)
            ),
            "the guide's row for `{id}`: permission, the role it needs, and its group"
        );
        assert!(
            !description.contains('|'),
            "`{id}`: a bar in a description would split the guide's row"
        );
        assert_eq!(
            cells[4], *description,
            "the guide's text for `{id}` is the server's, word for word"
        );
    }
    assert_eq!(
        rows.next(),
        None,
        "a row for something that is not a permission"
    );
}

/// The answer is the consts: the same ids in the same order, `needs` from the role each asks of an
/// owner, `default` from the default set and `group` as classified, and nothing else (the alias is
/// not listed). The same for an API token with a role and a session.
#[tokio::test]
async fn agt_004_the_catalogue_endpoint_answers_what_the_consts_say() {
    let (app, _) = app();
    let (s, v) = catalogue_as(&app, &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["scopes"]
    );
    let want: Vec<serde_json::Value> = SCOPES
        .iter()
        .map(|(id, description, group)| {
            serde_json::json!({
                "id": id, "description": description, "needs": scope_role(id).as_str(),
                "default": DEFAULT_SCOPES.contains(id), "group": group_word(*group),
            })
        })
        .collect();
    assert_eq!(v["scopes"], serde_json::Value::Array(want), "{v}");
    let got = v["scopes"].as_array().unwrap();
    assert_eq!(got.len(), 26);
    assert!(got.iter().all(|e| e["id"] != "config:write:*"));
    // The three the default holds, and `needs` as the rule says (spot checks that don't read the consts).
    let find = |id: &str| got.iter().find(|e| e["id"] == id).unwrap();
    assert_eq!(find("config:read")["default"], true);
    assert_eq!(find("ops:cache")["default"], false);
    assert_eq!(find("ops:failover_test")["needs"], "admin");
    assert_eq!(find("ops:failover_test")["group"], "wide");
    assert_eq!(find("ops:maintenance")["group"], "change");
    assert_eq!(find("analytics:read")["needs"], "viewer");
    assert_eq!(find("config:write:records")["needs"], "operator");
    // A signed-in session gets the same.
    let (s, _, w) = send(
        &app,
        app.signed_in("GET", "/api/v1/tokens/scopes", serde_json::Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(w, v);
}

/// Any signed-in role gets the same answer; no sign-in is 401; an API token with chosen permissions
/// (even one holding every permission) and a wall display session are refused (a display session
/// can still read what the wall shows, the control).
#[tokio::test]
async fn agt_004_the_catalogue_endpoint_is_for_any_signed_in_person_and_nobody_else() {
    let (app, _) = app();
    let (_, admin) = catalogue_as(&app, &app.bearer).await;
    for (name, role, scope) in [
        ("vic", auth::Role::Viewer, "read"),
        ("olga", auth::Role::Operator, "write"),
    ] {
        let bearer = bearer_for(&app, name, role, scope);
        let (s, v) = catalogue_as(&app, &bearer).await;
        assert_eq!((s, &v), (StatusCode::OK, &admin), "{name}");
    }
    let nobody = Request::get("/api/v1/tokens/scopes")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, nobody).await.0, StatusCode::UNAUTHORIZED);

    // An API token with chosen permissions: refused whatever it holds.
    let every: Vec<&str> = SCOPES.iter().map(|(n, ..)| *n).collect();
    let all = agent_token(&app, "holds-all", &every).await;
    let narrow = agent_token(&app, "reads", &["analytics:read", "config:read"]).await;
    for (who, bearer) in [("holding every permission", &all), ("a reader", &narrow)] {
        let (s, v) = catalogue_as(&app, bearer).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("forbidden")),
            "{who}: {v}"
        );
    }
    // Their own sign-in is the control: the same API token reads what it holds.
    let (s, _, _) = send(&app, get_as(&narrow, "/api/v1/stats/summary")).await;
    assert_eq!(s, StatusCode::OK);

    // A wall display session (its code is an API token the owner marked as a display).
    let code = bearer_for(&app, "wall-owner", auth::Role::Admin, "read");
    app.auth
        .state()
        .set_token_display(&code[3..19], None)
        .unwrap();
    let (sess, _) = app
        .auth
        .open_display(&code, "127.0.0.1".parse().unwrap(), auth_now())
        .unwrap();
    let as_display = |uri: &str| {
        Request::get(uri)
            .header(
                "cookie",
                format!("{}={}", auth::routes::COOKIE, sess.cookie),
            )
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, as_display("/api/v1/auth/me")).await;
    assert_eq!(s, StatusCode::OK, "a display reads its own sign-in: {v}");
    let (s, _, v) = send(&app, as_display("/api/v1/tokens/scopes")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden")),
        "{v}"
    );
}

/// The static `scopes` path sits beside `DELETE /api/v1/tokens/{id}`: an API token is still revoked
/// by its id, the catalogue is still read, and `scopes` is not an id that can be revoked.
#[tokio::test]
async fn agt_004_the_catalogue_path_does_not_collide_with_revoking_a_token() {
    let (app, _) = app();
    let (s, _, made) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "to-revoke"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{made}");
    let id = made["info"]["id"].as_str().unwrap().to_owned();
    let (s, v) = catalogue_as(&app, &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "DELETE",
            &format!("/api/v1/tokens/{id}"),
            serde_json::Value::Null,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (s, _, v) = send(
        &app,
        app.signed_in("DELETE", "/api/v1/tokens/scopes", serde_json::Value::Null),
    )
    .await;
    assert!(
        s.is_client_error(),
        "scopes is no API token id to revoke: {s} {v}"
    );
    // The list of API tokens: the revoked one is gone and the admin's own is still there.
    let (s, _, v) = send(&app, get_as(&app.bearer, "/api/v1/tokens")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["tests"], "{v}");
}

/// The role the catalogue says a permission needs is the role the server asks for when an API token
/// is made: for each permission, a viewer, an operator and an admin each make an API token holding only
/// that one, and are refused (403, naming the role) exactly when their role is below `needs`. An
/// operator is refused `ops:failover_test`, the one the picker's failover-test use turns on.
#[tokio::test]
async fn api_003_a_token_is_refused_a_permission_above_its_makers_role() {
    let (app, _) = app();
    let (_, catalogue) = catalogue_as(&app, &app.bearer).await;
    let rank = |r: &str| match r {
        "viewer" => 0,
        "operator" => 1,
        _ => 2,
    };
    let mut made = 0;
    for (name, role, word) in [
        ("vic", auth::Role::Viewer, "viewer"),
        ("olga", auth::Role::Operator, "operator"),
        ("root2", auth::Role::Admin, "admin"),
    ] {
        let user = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (cookie, csrf) = app.session_for(&user);
        for e in catalogue["scopes"].as_array().unwrap() {
            let id = e["id"].as_str().unwrap();
            let body = serde_json::json!({"name": format!("{name}-{id}"), "kind": "agent", "scopes": [id]});
            let (s, _, v) = send(
                &app,
                with_session(&cookie, &csrf, "POST", "/api/v1/tokens", body),
            )
            .await;
            let allowed = rank(word) >= rank(e["needs"].as_str().unwrap());
            if allowed {
                assert_eq!(s, StatusCode::CREATED, "{word} makes {id}: {v}");
                made += 1;
            } else {
                assert_eq!(s, StatusCode::FORBIDDEN, "{word} is refused {id}: {v}");
                assert!(
                    v["detail"].as_str().unwrap().contains("role"),
                    "{word} {id}: {v}"
                );
            }
        }
    }
    assert!(made > 40, "{made}");
    // The case the picker was built for, said plainly.
    let olga = app.auth.state().user_by_name("olga").unwrap().unwrap();
    let (cookie, csrf) = app.session_for(&olga);
    let body = serde_json::json!({"name": "ft", "kind": "agent",
        "scopes": ["ops:failover_test", "analytics:read"]});
    let (s, _, v) = send(
        &app,
        with_session(&cookie, &csrf, "POST", "/api/v1/tokens", body),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("admin role"), "{v}");
}

/// A backend with a failover test that can be started, read and ended, the way the real node
/// answers each call.
struct FailoverFlow {
    inner: Fake,
    running: Mutex<Option<(String, String)>>,
    by: Mutex<Vec<String>>,
}

impl Backend for FailoverFlow {
    fake_reads!();
    fn config_version(&self) -> u64 {
        9
    }
    fn failover_test_start(
        &self,
        node: &str,
        w: crate::FailoverTestWrite,
    ) -> BoxFuture<Result<crate::model::FailoverTestStart, Problem>> {
        self.by.lock().unwrap().push(w.by.clone());
        if !w.dry_run {
            *self.running.lock().unwrap() = Some((node.to_owned(), w.group.clone()));
        }
        let out = crate::model::FailoverTestStart {
            id: if w.dry_run {
                String::new()
            } else {
                "ft1-aaaaaaaa".into()
            },
            node: node.to_owned(),
            group: w.group,
            dry_run: w.dry_run,
            for_secs: w.for_secs,
            preview: "For 30 seconds the group asks its backups first.".into(),
            ..Default::default()
        };
        Box::pin(async move { Ok(out) })
    }
    fn failover_test_end(
        &self,
        node: &str,
        by: String,
    ) -> BoxFuture<Result<crate::model::FailoverTestResult, Problem>> {
        self.by.lock().unwrap().push(by);
        let ended = self.running.lock().unwrap().take();
        let node = node.to_owned();
        Box::pin(async move {
            let (_, group) =
                ended.ok_or_else(|| Problem::not_found("no failover test runs here"))?;
            Ok(crate::model::FailoverTestResult {
                id: "ft1-aaaaaaaa".into(),
                node,
                group,
                ended_by: "ended_early".into(),
                verdict: "passed".into(),
                ..Default::default()
            })
        })
    }
    fn failover_test_status(
        &self,
        node: &str,
    ) -> BoxFuture<Result<crate::model::FailoverTestState, Problem>> {
        let active = self.running.lock().unwrap().clone().map(|(n, group)| {
            crate::model::ActiveFailoverTest {
                id: "ft1-aaaaaaaa".into(),
                node: n,
                group,
                status_line: "Failover test: default, 20 s left.".into(),
                ..Default::default()
            }
        });
        let out = crate::model::FailoverTestState {
            node: node.to_owned(),
            active,
            recent: Vec::new(),
        };
        Box::pin(async move { Ok(out) })
    }
}

/// The use the picker was made for: an API token holding only `ops:failover_test` and
/// `analytics:read`, made by an admin, completes a dry run, a start, a read and an end through the
/// real handlers (each change with a reason), is attributed as the API token in what the node was
/// told, and is refused everything else it was not given.
#[tokio::test]
async fn ups_014_a_token_with_only_the_failover_test_permission_runs_a_whole_test() {
    let backend = Arc::new(FailoverFlow {
        inner: Fake::default(),
        running: Mutex::new(None),
        by: Mutex::new(Vec::new()),
    });
    let app = app_over(Arc::clone(&backend) as Shared);
    let token = agent_token(&app, "ft-only", &["ops:failover_test", "analytics:read"]).await;
    let call = |method: &str, query: &str, reason: bool| {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("/api/v1/nodes/local/failover-test{query}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json");
        if reason {
            b = b.header("x-telltale-reason", "do the backups answer?");
        }
        let body = if method == "POST" {
            r#"{"group":"default","forSecs":30}"#
        } else {
            ""
        };
        b.body(Body::from(body.to_owned())).unwrap()
    };
    // Nothing runs yet.
    let (s, _, v) = send(&app, call("GET", "", false)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["active"].is_null(), "{v}");
    // A change without a reason is refused, a read needs none.
    let (s, _, v) = send(&app, call("POST", "?dryRun=true", false)).await;
    assert!(s.is_client_error(), "{s} {v}");
    assert!(v.to_string().contains("say why"), "{v}");
    // The dry run starts nothing.
    let (s, _, v) = send(&app, call("POST", "?dryRun=true", true)).await;
    assert_eq!(
        (s, &v["dryRun"]),
        (StatusCode::OK, &serde_json::json!(true)),
        "{v}"
    );
    let (s, _, v) = send(&app, call("GET", "", false)).await;
    assert!(s == StatusCode::OK && v["active"].is_null(), "{v}");
    // The start, the read and the end.
    let (s, _, v) = send(&app, call("POST", "", true)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["id"], "ft1-aaaaaaaa", "{v}");
    let (s, _, v) = send(&app, call("GET", "", false)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["active"]["group"], "default", "{v}");
    let (s, _, v) = send(&app, call("DELETE", "", true)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["endedBy"], "ended_early", "{v}");
    let (s, _, v) = send(&app, call("GET", "", false)).await;
    assert!(s == StatusCode::OK && v["active"].is_null(), "{v}");
    // The node was told who asked: the API token, with its owner.
    let by = backend.by.lock().unwrap().clone();
    assert_eq!(by.len(), 3, "{by:?}");
    assert!(
        by.iter()
            .all(|b| b.contains("ft-only") && b.contains("root")),
        "{by:?}"
    );
    // Both changes are in the audit log, as made by the API token.
    let (s, _, log) = get(&app, "/api/v1/audit?action=failover_test.&limit=10").await;
    assert_eq!(s, StatusCode::OK, "{log}");
    let rows: Vec<(&str, &str)> = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["action"].as_str().unwrap(),
                e["actorKind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("failover_test.end", "agent"),
            ("failover_test.start", "agent")
        ],
        "{log}"
    );
    // Everything it was not given is refused.
    for (method, uri) in [
        ("GET", "/api/v1/users"),
        ("GET", "/api/v1/tokens"),
        ("GET", "/api/v1/tokens/scopes"),
        ("GET", "/api/v1/queries"),
        ("GET", "/api/v1/clients"),
        ("POST", "/api/v1/cache/flush"),
        ("POST", "/api/v1/nodes/local/drill"),
        ("DELETE", "/api/v1/cluster/pin"),
    ] {
        let r = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("x-telltale-reason", "do the backups answer?")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (s, _, v) = send(&app, r).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }
}
