// REQ: OBS-001, OBS-003, API-010, AGT-004, AGT-006 (ADR-301, ADR-231) — `GET /api/v1/queries?client=<name>`
// of a device recognized by client ID returns exactly the rows this node's own log names as that device
// (its `clientName`, with `byClientId` true), found through the node's history of which `client_ref`
// was which device key (`client-refs.json`), never a row another node shipped here. Driven through
// the real routes, sign-in and backend (the harness of `local_access_tests`), with rows written to the
// node's `qlog` by a real `Builder` and the history recorded as the server records it. No host is
// contacted; every address and ID here is made up.

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use telltale_api::Backend as _;
use telltale_api::model::QueryParams;

use super::client_id_tests::{BASE, PHONE_A, PHONE_B, PROXY, device_key, logging_node, v4};
use super::client_rows_tests::{
    GROUPS, PHONE_B_ADDR, Row, S, mcp_as, raw, record, set_level, shown, t0, write_rows,
};
use super::local_access_tests::{Creds, Node};

type Shown = (String, Option<String>, bool, String);

/// A name that lives as long as the test (rows borrow their names).
fn keep(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// Every page of `GET /queries` for `query`, newest first, `limit` rows a page, as `(queried name,
/// clientName, byClientId, client)`; the answers' own JSON as well.
async fn pages(n: &Node, query: &str, limit: usize) -> (Vec<Shown>, Vec<serde_json::Value>) {
    let (mut rows, mut answers) = (Vec::new(), Vec::new());
    let mut cursor: Option<String> = None;
    for _ in 0..500 {
        let c = cursor
            .as_ref()
            .map_or_else(String::new, |c| format!("&cursor={c}"));
        let (s, v) = n
            .send(
                "GET",
                &format!("/api/v1/queries?from=-3h&limit={limit}{query}{c}"),
                &n.admin,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{query}: {v}");
        rows.extend(shown(&v));
        let next = v["nextCursor"].as_str().map(str::to_owned);
        answers.push(v);
        match next {
            Some(c) => cursor = Some(c),
            None => return (rows, answers),
        }
    }
    panic!("a search of {query} never ended");
}

/// The queried names of `rows`, in order.
fn names(rows: &[Shown]) -> Vec<String> {
    rows.iter().map(|r| r.0.clone()).collect()
}

/// One `GET /queries` for `client` (from three hours ago) with the answer's status, headers and text.
async fn ask(n: &Node, creds: &Creds, client: &str) -> (StatusCode, Vec<(String, String)>, String) {
    raw(
        n,
        &format!("/api/v1/queries?from=-3h&client={client}"),
        creds,
    )
    .await
}

/// What the log names as `device` by itself: every row of the unfiltered log whose `clientName` is the
/// device with `byClientId` true, newest first.
async fn named_as(n: &Node, device: &str) -> Vec<Shown> {
    pages(n, "", 1000)
        .await
        .0
        .into_iter()
        .filter(|r| r.1.as_deref() == Some(device) && r.2)
        .collect()
}

fn change(n: &Node, at_us: u64, refs: Vec<(u32, [u8; 16])>) {
    crate::client_ids::record_change(&n.src.client_history, Path::new(&n.data()), at_us, refs, 30);
}

/// A row of `name` at `t0 + secs` (fractions of a second in milliseconds) from the proxy.
fn at(t: u64, millis: u64, cr: u32, name: String) -> Row {
    (t + millis * 1_000, v4(PROXY), cr, 0, keep(name))
}

// REQ: OBS-001, OBS-003 (ADR-301) — a search by a device's name returns exactly the rows the log names
// as it: across list changes, a clean stop, rows before the history, and at every boundary of the
// one-second guard; the same set, in the same order, whatever the page size, and the same for the
// name written in another case and with spaces at its ends.
#[tokio::test]
async fn obs_001_a_search_by_device_returns_exactly_the_rows_named_as_it() {
    let n = logging_node(BASE);
    let t0 = t0();
    let (a, b) = (device_key("phone-a"), device_key("phone-b"));
    change(&n, t0, vec![(1, a), (2, b)]);
    change(&n, t0 + 100 * S, vec![(1, b), (2, a)]);
    change(&n, t0 + 300 * S, vec![(1, a), (2, b)]);
    crate::client_ids::record_stop(&n.src.client_history, Path::new(&n.data()), t0 + 400 * S);
    // Times at and around every boundary: before the history, a change, the second around it, the
    // clean stop, after it.
    let times: [(u64, u64); 18] = [
        (0, 10),
        (99, 200),
        (99, 900),
        (100, 0),
        (100, 900),
        (101, 0),
        (150, 0),
        (199, 500),
        (299, 500),
        (300, 0),
        (300, 200),
        (301, 0),
        (350, 0),
        (399, 0),
        (400, 0),
        (401, 0),
        (500, 0),
        (320, 0),
    ];
    let mut rows = Vec::new();
    for cr in 0..=3u32 {
        for (i, (secs, millis)) in times.iter().enumerate() {
            rows.push(at(
                t0 + secs * S,
                *millis,
                cr,
                format!("r{cr}-{i}.example.com"),
            ));
        }
    }
    // Before the history's first span.
    rows.push(at(t0 - 50 * S, 0, 1, "early.example.com".to_owned()));
    write_rows(&n, "qlog", &rows);
    let total = pages(&n, "", 1000).await.0.len();
    assert_eq!(total, 4 * 18 + 1);
    for device in ["phone-a", "phone-b"] {
        let expected = named_as(&n, device).await;
        assert!(
            !expected.is_empty() && expected.len() < total / 2,
            "{device}: {} of {total}",
            expected.len()
        );
        for limit in [1000, 7, 1] {
            let (got, _) = pages(&n, &format!("&client={device}"), limit).await;
            assert_eq!(got, expected, "{device}, {limit} a page");
        }
        // Another case, and spaces at the ends: the same device.
        for spelled in [device.to_uppercase(), format!("%20{device}%20")] {
            let (got, _) = pages(&n, &format!("&client={spelled}"), 1000).await;
            assert_eq!(got, expected, "{spelled}");
        }
    }
    // Both devices share no row; the one named by no device is found by neither.
    let (a_rows, b_rows) = (
        names(&named_as(&n, "phone-a").await),
        names(&named_as(&n, "phone-b").await),
    );
    assert!(a_rows.iter().all(|x| !b_rows.contains(x)));
    assert!(!a_rows.contains(&"early.example.com".to_owned()));
    // The rows say what they are.
    let (rows, answers) = pages(&n, "&client=phone-a", 1000).await;
    assert!(rows.iter().all(|r| r.3 == "10.0.0.1"), "{rows:?}");
    let body = answers[0].to_string();
    assert!(
        !body.contains("shippedNotSearched"),
        "no shipped log: {body}"
    );
}

// REQ: OBS-001, OBS-004 (ADR-301, ADR-231) — a device that moves from one `client_ref` to another when
// the list changes is found at both, and the second around the change (which the log names as nobody)
// is not returned: the reference it had before the change is not its own after.
#[tokio::test]
async fn obs_001_a_search_by_device_works_across_a_device_list_change() {
    let n = logging_node(BASE);
    let t0 = t0();
    let (a, b) = (device_key("phone-a"), device_key("phone-b"));
    change(&n, t0, vec![(1, a)]);
    change(&n, t0 + 100 * S, vec![(3, a), (1, b)]);
    write_rows(
        &n,
        "qlog",
        &[
            at(t0 + 50 * S, 0, 1, "a-before.example.com".to_owned()),
            at(t0 + 99 * S, 500, 1, "a-guard-before.example.com".to_owned()),
            at(t0 + 100 * S, 500, 3, "a-guard-after.example.com".to_owned()),
            at(t0 + 102 * S, 0, 3, "a-after.example.com".to_owned()),
            at(t0 + 60 * S, 0, 3, "a-ref-not-yet.example.com".to_owned()),
            at(t0 + 110 * S, 0, 1, "b-after.example.com".to_owned()),
        ],
    );
    let (got, _) = pages(&n, "&client=phone-a", 1000).await;
    assert_eq!(
        names(&got),
        ["a-after.example.com", "a-before.example.com"],
        "{got:?}"
    );
    assert_eq!(got, named_as(&n, "phone-a").await);
    let (got, _) = pages(&n, "&client=phone-b", 1000).await;
    assert_eq!(names(&got), ["b-after.example.com"], "{got:?}");
}

// REQ: OBS-001, OBS-004 (ADR-301, ADR-231) — a device removed from the list and added again is found in
// both of its stretches, and not in the gap between them (nor in the second around each change).
#[tokio::test]
async fn obs_001_a_device_removed_and_added_again_is_found_in_both_stretches_not_the_gap() {
    let n = logging_node(BASE);
    let t0 = t0();
    let (a, b) = (device_key("phone-a"), device_key("phone-b"));
    change(&n, t0, vec![(1, a)]);
    change(&n, t0 + 100 * S, vec![(2, b)]);
    change(&n, t0 + 200 * S, vec![(1, a)]);
    let mut rows = Vec::new();
    for (i, (secs, millis)) in [
        (50, 0),
        (99, 500),
        (150, 0),
        (199, 500),
        (200, 500),
        (201, 500),
        (250, 0),
    ]
    .into_iter()
    .enumerate()
    {
        rows.push(at(
            t0 + secs * S,
            millis,
            1,
            format!("r{i}-{secs}-{millis}.example.com"),
        ));
    }
    write_rows(&n, "qlog", &rows);
    let (got, _) = pages(&n, "&client=phone-a", 1000).await;
    assert_eq!(
        names(&got),
        [
            "r6-250-0.example.com",
            "r5-201-500.example.com",
            "r0-50-0.example.com"
        ],
        "{got:?}"
    );
    assert_eq!(got, named_as(&n, "phone-a").await);
}

// REQ: OBS-001, OBS-004 (ADR-301, ADR-231) — a device is its name: after a rename, the old name is a
// string that is no device (the 400 any such string gets) and finds nothing; the new name finds only
// the rows logged after the reload; the rows logged under the old name are found by nothing.
#[tokio::test]
async fn obs_001_a_renamed_or_removed_device_is_not_found_by_its_old_name() {
    let n = logging_node(BASE);
    let t0 = t0();
    record(&n, t0);
    write_rows(
        &n,
        "qlog",
        &[(t0 + 60 * S, v4(PROXY), PHONE_A, 0, "old.example.com")],
    );
    let (found, _) = pages(&n, "&client=phone-a", 1000).await;
    assert_eq!(names(&found), ["old.example.com"]);
    let cfg =
        super::client_id_tests::config(&BASE.replace("name = \"phone-a\"", "name = \"phone-a2\""));
    crate::client_ids::apply_reload(
        &n.src.pipeline,
        &n.src.client_history,
        Path::new(&n.data()),
        30,
        Arc::new(telltale_upstream::Router::default()),
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default())
        },
    );
    let mut renamed = (*n.src.config.load_full()).clone();
    renamed.client = cfg.client.clone();
    n.src.config.store(Arc::new(renamed));
    let after = crate::client_ids::now_us() + 5 * S;
    write_rows(
        &n,
        "qlog",
        &[(after, v4(PROXY), PHONE_A, 0, "new.example.com")],
    );
    let (s, v) = n
        .send("GET", "/api/v1/queries?client=phone-a", &n.admin, None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .is_some_and(|d| d.contains("is not an IP address")),
        "{v}"
    );
    let (found, _) = pages(&n, "&client=phone-a2", 1000).await;
    assert_eq!(names(&found), ["new.example.com"], "{found:?}");
}

// REQ: OBS-001 (ADR-301, ADR-231) — a row from before the history, and a node whose history file can't
// be read, are found by no name: the page is an empty 200, never the rows of the device's address.
#[tokio::test]
async fn obs_001_rows_before_the_history_are_not_found_by_name() {
    let n = logging_node(BASE);
    let t0 = t0();
    write_rows(
        &n,
        "qlog",
        &[(t0 + 11 * S, v4(PROXY), PHONE_A, 0, "early.example.com")],
    );
    // No history at all.
    let (s, v) = n
        .send("GET", "/api/v1/queries?client=phone-a", &n.admin, None)
        .await;
    assert_eq!((s, shown(&v).len()), (StatusCode::OK, 0), "{v}");
    assert!(v.get("clientUnresolved").is_none(), "{v}");
    // A history file that doesn't parse.
    std::fs::write(
        Path::new(&n.data()).join(crate::client_ids::FILE),
        "{not json",
    )
    .unwrap();
    let (s, v) = n
        .send("GET", "/api/v1/queries?client=phone-a", &n.admin, None)
        .await;
    assert_eq!((s, shown(&v).len()), (StatusCode::OK, 0), "{v}");
    // A history that starts later.
    record(&n, t0 + 100 * S);
    write_rows(
        &n,
        "qlog",
        &[(t0 + 150 * S, v4(PROXY), PHONE_A, 0, "late.example.com")],
    );
    let (found, _) = pages(&n, "&client=phone-a", 1000).await;
    assert_eq!(names(&found), ["late.example.com"], "{found:?}");
}

// REQ: OBS-001 (ADR-301, ADR-231) — a device that has an ID and an address is found by its name for every
// row the log names as it, however the query was recognized: the rows of its address that carry its
// `client_ref` are returned; the rows of that address with none (a query no ID was given for) are not.
#[tokio::test]
async fn obs_001_a_device_recognized_by_its_address_is_found_by_name_for_all_its_named_rows() {
    let n = logging_node(BASE);
    let t0 = t0();
    record(&n, t0);
    write_rows(
        &n,
        "qlog",
        &[
            (
                t0 + 60 * S,
                v4(PHONE_B_ADDR),
                PHONE_B,
                0,
                "by-address.example.com",
            ),
            (t0 + 61 * S, v4(PHONE_B_ADDR), 0, 0, "no-ref.example.com"),
            (t0 + 62 * S, v4(PROXY), PHONE_B, 0, "by-id.example.com"),
        ],
    );
    let (found, _) = pages(&n, "&client=phone-b", 1000).await;
    assert_eq!(
        names(&found),
        ["by-id.example.com", "by-address.example.com"],
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|r| r.1.as_deref() == Some("phone-b") && r.2)
    );
    let (all, _) = pages(&n, "", 1000).await;
    let none = all.iter().find(|r| r.0 == "no-ref.example.com").unwrap();
    assert_eq!(
        (none.1.as_deref(), none.2),
        (Some("phone-b"), false),
        "named by its address, not a row of this search"
    );
}

// REQ: OBS-001, OBS-003, CLU-007 (ADR-301, ADR-231) — a search by a device's name reads this node's own
// log only: the rows another node shipped here, with the same `client_ref` and time, are never found,
// whichever scope reads them, and the page says that shipped rows were not searched. Paged one row at
// a time it keeps the plain cursor and returns every own row once.
#[tokio::test]
async fn obs_001_a_search_by_device_reads_no_shipped_directory() {
    let n = logging_node(BASE);
    let t0 = t0();
    record(&n, t0);
    write_rows(
        &n,
        "qlog",
        &[
            (t0 + 62 * S, v4(PROXY), PHONE_A, 0, "own1.example.com"),
            (t0 + 60 * S, v4(PROXY), PHONE_A, 0, "own2.example.com"),
            (t0 + 58 * S, v4(PROXY), PHONE_A, 0, "own3.example.com"),
        ],
    );
    write_rows(
        &n,
        "qlog-nodes/ab12",
        &[
            (t0 + 61 * S, v4(PROXY), PHONE_A, 0, "shipped1.example.com"),
            (t0 + 59 * S, v4(PROXY), PHONE_A, 0, "shipped2.example.com"),
        ],
    );
    let own = ["own1.example.com", "own2.example.com", "own3.example.com"];
    for scope in ["", "&scope=node:local"] {
        let (found, answers) = pages(&n, &format!("&client=phone-a{scope}"), 1000).await;
        assert_eq!(names(&found), own, "{scope}");
        let flag = answers[0]["shippedNotSearched"].as_bool();
        assert_eq!(
            flag,
            (scope != "&scope=node:local").then_some(true),
            "{scope}: {}",
            answers[0]
        );
    }
    // One row a page: the plain cursor, every own row once.
    let (found, answers) = pages(&n, "&client=phone-a", 1).await;
    assert_eq!(names(&found), own);
    for a in &answers {
        if let Some(c) = a["nextCursor"].as_str() {
            assert!(!c.starts_with("fed:"), "a combined cursor: {c}");
        }
    }
    // What node ab12 shipped here, asked by the name: nothing is read, and the page says so.
    let api = super::ApiBackend {
        src: Arc::clone(&n.src),
    };
    let q = QueryParams {
        client: Some("phone-a".to_owned()),
        ..QueryParams::default()
    };
    let page = api.shipped_queries("ab12", &q, 0, 0, 100).unwrap();
    assert!(
        page.items.is_empty() && page.shipped_not_searched,
        "{page:?}"
    );
    // The same rows are named by nothing without the name.
    let (all, _) = pages(&n, "&scope=node:local", 1000).await;
    assert_eq!(all.len(), 3);
}

// REQ: OBS-003, OBS-009 (ADR-301, ADR-231) — at privacy levels 0 and 1 the name is searched; at 2 and
// above it is `privacy_level` (a page of no rows would read as "no queries"), as before.
#[tokio::test]
async fn obs_003_privacy_levels_and_a_search_by_device() {
    for level in [0u8, 1, 2, 3] {
        let n = logging_node(BASE);
        let t0 = t0();
        record(&n, t0);
        write_rows(
            &n,
            "qlog",
            &[(t0 + 60 * S, v4(PROXY), PHONE_A, 0, "p.example.com")],
        );
        set_level(&n, level);
        let (s, v) = n
            .send("GET", "/api/v1/queries?client=phone-a", &n.admin, None)
            .await;
        if level < 2 {
            assert_eq!(s, StatusCode::OK, "level {level}: {v}");
            assert_eq!(names(&shown(&v)), ["p.example.com"], "level {level}: {v}");
        } else {
            assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "level {level}: {v}");
            assert_eq!(v["code"], "privacy_level", "level {level}: {v}");
        }
    }
}

// REQ: AGT-004, OBS-003 (ADR-301, ADR-231) — an API token restricted to a group searches a device in its
// group by name, narrowed to the group's rows; a device it is not shown answers as a string that is no
// device does (the same status, headers and text but the value it wrote) and no segment of the log is
// read for either; `clientNot` with a hidden device is that same answer, with a shown one its refusal.
#[tokio::test]
async fn agt_004_a_restricted_api_token_in_the_group_searches_by_device_narrowed_to_its_group() {
    let n = logging_node(GROUPS);
    let t0 = t0();
    record(&n, t0);
    let (_, g) = n.send("GET", "/api/v1/groups", &n.admin, None).await;
    let index = |name: &str| {
        g["items"]
            .as_array()
            .unwrap()
            .iter()
            .position(|x| x["name"] == name)
            .and_then(|i| u16::try_from(i).ok())
            .unwrap()
    };
    let (adults, kids_group) = (index("adults"), index("kids"));
    write_rows(
        &n,
        "qlog",
        &[
            (t0 + 60 * S, v4(PROXY), 1, kids_group, "a-kids.example.com"),
            (t0 + 61 * S, v4(PROXY), 1, adults, "a-adults.example.com"),
            (t0 + 62 * S, v4(PROXY), 2, adults, "b-adults.example.com"),
            (t0 + 63 * S, v4(PROXY), 3, kids_group, "c-kids.example.com"),
        ],
    );
    let kids = n.agent("querylog:read config:read", Some("kids"));
    let rows_of = |body: &str| -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        names(&shown(&v))
    };
    let (s, _, b) = ask(&n, &kids, "dev-a").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(rows_of(&b), ["a-kids.example.com"], "narrowed to its group");
    let (s, _, b) = ask(&n, &kids, "dev-c").await;
    assert_eq!(
        (s, rows_of(&b)),
        (StatusCode::OK, vec!["c-kids.example.com".to_owned()])
    );
    let (s, _, b) = ask(&n, &n.admin, "dev-a").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(rows_of(&b), ["a-adults.example.com", "a-kids.example.com"]);
    // The device the API token is not shown, and a string that is no device: the same answer.
    let like = |(s, h, b): (StatusCode, Vec<(String, String)>, String), name: &str| {
        (s, h, b.replace(name, "<value>"))
    };
    let unknown = like(ask(&n, &kids, "no-such-device").await, "no-such-device");
    assert_eq!(unknown.0, StatusCode::BAD_REQUEST, "{}", unknown.2);
    assert_eq!(like(ask(&n, &kids, "dev-b").await, "dev-b"), unknown);
    // The backend reads no segment for either (so the time it takes says nothing either).
    let api = super::ApiBackend {
        src: Arc::clone(&n.src),
    };
    let query = |client: &str| QueryParams {
        client: Some(client.to_owned()),
        group: Some("kids".to_owned()),
        ..QueryParams::default()
    };
    super::SEARCH_DIR_CALLS.with(|c| c.set(0));
    let hidden = api.queries(&query("dev-b"), 0, 0, 10).unwrap_err();
    let nobody = api.queries(&query("no-such-device"), 0, 0, 10).unwrap_err();
    assert_eq!(hidden.status, nobody.status);
    assert_eq!(
        hidden.detail.replace("dev-b", "<value>"),
        nobody.detail.replace("no-such-device", "<value>")
    );
    assert_eq!(
        super::SEARCH_DIR_CALLS.with(Cell::get),
        0,
        "a segment was read"
    );
    assert!(api.queries(&query("dev-a"), 0, 0, 10).is_ok());
    assert_eq!(super::SEARCH_DIR_CALLS.with(Cell::get), 1);
    // `clientNot`: a shown device's own refusal, a hidden one's the unknown string's.
    let (s, _, b) = raw(
        &n,
        "/api/v1/queries?from=-3h&client=dev-a&clientNot=true",
        &kids,
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert!(b.contains("client_id_device_unsupported"), "{b}");
    let hidden = like(
        raw(&n, "/api/v1/queries?client=dev-b&clientNot=true", &kids).await,
        "dev-b",
    );
    let unknown = like(
        raw(
            &n,
            "/api/v1/queries?client=no-such-device&clientNot=true",
            &kids,
        )
        .await,
        "no-such-device",
    );
    assert_eq!(hidden, unknown);
    // The MCP tool and the profile tool: a hidden device's rows are never shown.
    let profile = mcp_as(
        &n,
        &kids,
        "get_client_profile",
        serde_json::json!({"client": "dev-b"}),
    )
    .await
    .to_string();
    assert!(!profile.contains("b-adults.example.com"), "{profile}");
}

// REQ: OBS-003 (ADR-301) — `clientNot` with a device recognized by client ID is refused with its own
// words (rows that did not come from it can't be searched by its name yet), 422
// `client_id_device_unsupported`; the other negations go with the name.
#[tokio::test]
async fn obs_003_client_not_with_a_keyed_device_is_refused() {
    let n = logging_node(BASE);
    let t0 = t0();
    record(&n, t0);
    write_rows(
        &n,
        "qlog",
        &[
            (t0 + 60 * S, v4(PROXY), PHONE_A, 0, "a.example.com"),
            (t0 + 61 * S, v4(PROXY), PHONE_A, 0, "ads.example.com"),
        ],
    );
    let (s, v) = n
        .send(
            "GET",
            "/api/v1/queries?client=phone-a&clientNot=true",
            &n.admin,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "client_id_device_unsupported", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .is_some_and(|d| !d.contains("phone-a") && d.contains("did not come from")),
        "{v}"
    );
    // The name can be negated: `nameNot` goes with the device's name.
    let (found, _) = pages(&n, "&client=phone-a&name=ads&nameNot=true", 1000).await;
    assert_eq!(names(&found), ["a.example.com"], "{found:?}");
    let (found, _) = pages(&n, "&client=phone-a&status=blocked&statusNot=true", 1000).await;
    assert_eq!(found.len(), 2, "{found:?}");
}

// REQ: OBS-003 (ADR-301) — a hand-made history that gives a device more pieces than one search carries
// (256 spans, nine device numbers each, the key changing every span: 1,152 pieces that do not touch)
// is refused whole, 422 `client_id_device_unsupported` with a fixed text and no segment read, never
// answered with the pieces cut; a shorter time range carries fewer pieces, and searches.
#[tokio::test]
#[allow(clippy::many_single_char_names)]
async fn obs_003_a_history_with_too_many_pieces_is_refused_whole_and_a_shorter_range_searches() {
    let n = logging_node(BASE);
    let t0 = t0();
    let (a, b) = (device_key("phone-a"), device_key("phone-b"));
    for i in 0..256u64 {
        let key = if i % 2 == 0 { a } else { b };
        change(&n, t0 + i * 10 * S, (1..=9).map(|r| (r, key)).collect());
    }
    // Span 6 starts a minute in and names number 1 as the device (past the guard second).
    write_rows(
        &n,
        "qlog",
        &[at(t0 + 65 * S, 0, 1, "x.example.com".to_owned())],
    );
    super::SEARCH_DIR_CALLS.with(|c| c.set(0));
    let (s, _, body) = ask(&n, &n.admin, "phone-a").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "client_id_device_unsupported", "{v}");
    assert_eq!(
        v["detail"], "the device's history is too long to search by name",
        "{v}"
    );
    assert!(
        v["hint"]
            .as_str()
            .is_some_and(|h| h.contains("shorter time range")),
        "{v}"
    );
    assert_eq!(
        super::SEARCH_DIR_CALLS.with(Cell::get),
        0,
        "a segment was read"
    );
    // Another device's name and an address are searched as ever.
    let (s, _, body) = ask(&n, &n.admin, "phone-b").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (s, _, body) = ask(&n, &n.admin, "10.0.0.7").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // A minute and a bit of the history: 27 pieces (three spans of nine device numbers), the row is found. The window is fixed from
    // `t0`, where the row was written, not counted back from the time of this request, so a slow
    // run (a loaded machine, many spans written above) does not move the row out of it.
    let window = format!(
        "from={}&to={}",
        telltale_api::time::format_us(t0 + 30 * S),
        telltale_api::time::format_us(t0 + 100 * S)
    );
    let (s, _, body) = raw(
        &n,
        &format!("/api/v1/queries?{window}&client=phone-a"),
        &n.admin,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(names(&shown(&v)), ["x.example.com"], "{v}");
}

// REQ: OBS-003, AGT-004 (ADR-301, ADR-229) — an unrestricted caller who gives `group` and the name of a
// keyed device that is not in it is answered as for a name nobody has (400): ADR-229's group rule
// narrows every device name; the refusal ADR-231 gave for it is gone with the refusal of the search.
#[tokio::test]
async fn obs_003_an_unrestricted_group_outside_the_device_answers_as_a_name_nobody_has() {
    let n = logging_node(GROUPS);
    let outside = raw(&n, "/api/v1/queries?client=dev-b&group=kids", &n.admin).await;
    let nobody = raw(
        &n,
        "/api/v1/queries?client=no-such-device&group=kids",
        &n.admin,
    )
    .await;
    assert_eq!(outside.0, StatusCode::BAD_REQUEST, "{}", outside.2);
    assert_eq!(
        (
            outside.0,
            outside.1.clone(),
            outside.2.replace("dev-b", "<value>")
        ),
        (
            nobody.0,
            nobody.1.clone(),
            nobody.2.replace("no-such-device", "<value>")
        )
    );
    // In the group, the same name is searched.
    let (s, _, b) = raw(&n, "/api/v1/queries?client=dev-a&group=kids", &n.admin).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// REQ: OBS-003 (ADR-301) — a history change between two pages adds a span: the rows still to come
// follow the new list, nothing older repeats or is skipped, and a device whose reference changed in
// the middle of the range is paged across the boundary of its pieces one row at a time.
#[tokio::test]
#[allow(clippy::many_single_char_names)]
async fn obs_003_paging_a_search_by_device_across_a_piece_boundary_keeps_every_row_once() {
    let n = logging_node(BASE);
    let t0 = t0();
    let (a, b) = (device_key("phone-a"), device_key("phone-b"));
    change(&n, t0, vec![(1, a)]);
    change(&n, t0 + 100 * S, vec![(3, a), (1, b)]);
    let mut rows = Vec::new();
    for i in 0..30u64 {
        let (cr, secs) = if i < 15 {
            (1, 10 + i * 5)
        } else {
            (3, 110 + i * 5)
        };
        rows.push(at(t0 + secs * S, 0, cr, format!("p{i}.example.com")));
    }
    write_rows(&n, "qlog", &rows);
    let expected = named_as(&n, "phone-a").await;
    assert_eq!(expected.len(), 30, "{expected:?}");
    // The first two pages, then the list changes (a new span after every row), then the rest.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..60 {
        if page == 2 {
            change(
                &n,
                crate::client_ids::now_us(),
                vec![(3, a), (5, device_key("tv"))],
            );
        }
        let c = cursor
            .as_ref()
            .map_or_else(String::new, |c| format!("&cursor={c}"));
        let (s, v) = n
            .send(
                "GET",
                &format!("/api/v1/queries?from=-3h&limit=2&client=phone-a{c}"),
                &n.admin,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        seen.extend(shown(&v));
        match v["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(seen, expected);
}

// REQ: OBS-003, AGT-006 (ADR-301) — the profile tool asks `/queries` by the device's name, so a device
// recognized by client ID shows its recent queries: the rows this node's log names as it.
#[tokio::test]
async fn obs_003_the_profile_tool_shows_a_client_id_devices_recent_queries() {
    let n = logging_node(BASE);
    let t0 = t0();
    record(&n, t0);
    write_rows(
        &n,
        "qlog",
        &[(t0 + 60 * S, v4(PROXY), PHONE_A, 0, "recent.example.com")],
    );
    let profile = mcp_as(
        &n,
        &n.admin,
        "get_client_profile",
        serde_json::json!({"client": "phone-a"}),
    )
    .await
    .to_string();
    assert!(profile.contains("recent.example.com"), "{profile}");
    assert!(
        !profile.contains("client_id_device_unsupported"),
        "{profile}"
    );
    super::client_id_tests::no_key_or_id(&profile);
}

// REQ: API-010, OBS-034 (ADR-301, ADR-218 condition 9) — the other reads from the query log still
// refuse a device recognized by client ID given by its name, with the reason: the live stream, vqlog
// (`where client` and `client in`), a device's flow, its day, explain, and a negated search.
#[tokio::test]
async fn api_010_the_other_reads_still_refuse_a_client_id_device() {
    let n = logging_node(BASE);
    for path in [
        "/api/v1/clients/phone-a/timeline",
        "/api/v1/queries?client=phone-a&clientNot=true",
        "/api/v1/queries/stream?client=phone-a",
        "/api/v1/analytics/vqlog?q=where%20client%20%3D%20phone-a",
        "/api/v1/analytics/vqlog?q=where%20status%20%3D%20blocked%20or%20client%20in%20(10.0.0.9%2C%20Phone-A)",
        "/api/v1/stats/flow?client=phone-a",
        "/api/v1/explain?name=example.com&client=phone-a",
    ] {
        let (s, v) = n.send("GET", path, &n.admin, None).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {v}");
        assert_eq!(v["code"], "client_id_device_unsupported", "{path}: {v}");
    }
    // And the search itself is not among them.
    let (s, v) = n
        .send("GET", "/api/v1/queries?client=phone-a", &n.admin, None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}
