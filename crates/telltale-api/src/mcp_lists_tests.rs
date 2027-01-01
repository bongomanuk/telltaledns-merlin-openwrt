//! REQ: AGT-009, OBS-009 (GitHub issue #254) — every list and every overlap can be read over MCP,
//! in answers that are never cut. A child of `tests.rs`, for its fake backend and helpers.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::*;
use crate::model::ListShare;

fn list(name: &str, entries: u64, overlap: Vec<ListShare>) -> ListInfo {
    ListInfo {
        name: name.into(),
        kind: "block".into(),
        enabled: true,
        mode: "enforce".into(),
        source: format!("https://lists.example/adblock/{name}.txt"),
        local: false,
        state: "ok".into(),
        error: None,
        bytes: 4_812_345,
        lines: entries + 12,
        entries,
        unique: entries / 10,
        regex_skipped: 0,
        hits: 1234,
        overlap,
        last_checked_unix_seconds: Some(NOW - 600),
        last_changed_unix_seconds: Some(NOW - 86_400),
        stale_days: None,
        mirrors: Vec::new(),
        mirrors_from: None,
        served_from: None,
        published_unix_seconds: None,
    }
}

fn name(i: usize) -> String {
    format!("hagezi-multi-pro-{i:04}")
}

/// `n` lists that each share names with every other and with a blocked service's own list, which
/// has no row. In the node's order, which is not by name.
fn all_overlapping(n: usize) -> Vec<ListInfo> {
    (0..n)
        .rev()
        .map(|i| {
            let mut overlap: Vec<ListShare> = (0..n)
                .filter(|j| *j != i)
                .map(|j| ListShare {
                    list: name(j),
                    names: (1000 + i + j) as u64,
                })
                .collect();
            overlap.push(ListShare {
                list: "svc-youtube".into(),
                names: 3,
            });
            overlap.sort_by(|a, b| b.names.cmp(&a.names).then(a.list.cmp(&b.list)));
            list(&name(i), 100_000 + i as u64, overlap)
        })
        .collect()
}

/// The `lists` of an answer that wasn't cut.
async fn call(app: &TestApp, args: Value) -> Value {
    let v = mcp_call(app, &app.bearer, "list_effectiveness", args.clone()).await;
    let r = &v["result"];
    assert_eq!(r["isError"], false, "{args}: {r}");
    assert_eq!(r["content"].as_array().unwrap().len(), 1, "{args}: cut");
    assert!(r["content"][0]["text"].as_str().unwrap().len() <= crate::mcp::MAX_BYTES);
    r["structuredContent"]["lists"].clone()
}

/// Every page, following `nextCursor`.
async fn pages(app: &TestApp, args: Value) -> Vec<Value> {
    let mut args = args;
    let mut out = Vec::new();
    loop {
        let page = call(app, args.clone()).await;
        let next = page.get("nextCursor").cloned();
        out.push(page);
        let Some(next) = next else { return out };
        assert!(out.len() < 200, "the cursor doesn't move on");
        args["cursor"] = next;
    }
}

fn rows(pages: &[Value]) -> Vec<Value> {
    pages
        .iter()
        .flat_map(|p| p["items"].as_array().unwrap().clone())
        .collect()
}

// 60 lists that all overlap are far past one answer: the pages hold every list once, by name, each
// with all its overlaps. `limit` makes them smaller.
#[tokio::test]
async fn agt_009_list_effectiveness_pages_over_every_list() {
    let (app, fake) = app();
    *fake.lists_now.lock().unwrap() = Some(all_overlapping(60));
    let (_, _, rest) = get(&app, "/api/v1/lists").await;
    assert!(rest.to_string().len() > 3 * crate::mcp::MAX_BYTES);
    assert!(rest.get("total").is_none(), "REST is as before");

    let got = pages(&app, json!({})).await;
    assert!(got.len() > 1);
    assert!(got.iter().all(|p| p["total"] == 60));
    let all = rows(&got);
    let names: Vec<&str> = all.iter().map(|l| l["name"].as_str().unwrap()).collect();
    assert_eq!(names, (0..60).map(name).collect::<Vec<_>>());
    for l in &all {
        let whole = rest["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == l["name"])
            .unwrap();
        let mut l = l.clone();
        for s in l["overlap"].as_array_mut().unwrap() {
            let s = s.as_object_mut().unwrap();
            // Every share says what the other list is (a blocked service's has no row).
            let (kind, mode) = (s.remove("kind"), s.remove("mode"));
            let row = s["list"] != "svc-youtube";
            assert_eq!(kind, row.then(|| json!("block")), "{s:?}");
            assert_eq!(mode, row.then(|| json!("enforce")), "{s:?}");
        }
        assert_eq!(&l, whole, "a row is otherwise as REST gives it");
    }

    let got = pages(&app, json!({"limit": 4})).await;
    assert_eq!(got[0]["items"].as_array().unwrap().len(), 4);
    assert_eq!(rows(&got).len(), 60);
}

// One named list, with all it overlaps: each share carries the other list's `entries`, so how much
// of either is inside the other reads from one call. A blocked service's list has no row, so no
// `entries`. `limit` and `cursor` page over the overlaps.
#[tokio::test]
async fn agt_009_list_effectiveness_names_one_list_with_every_overlap() {
    let (app, fake) = app();
    *fake.lists_now.lock().unwrap() = Some(all_overlapping(60));
    for args in [
        json!({"name": name(5)}),
        json!({"name": name(5), "limit": 9}),
    ] {
        let got = pages(&app, args.clone()).await;
        let mut shares = Vec::new();
        for p in &got {
            let items = p["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["name"], name(5));
            assert_eq!(items[0]["entries"], 100_005);
            assert_eq!(items[0]["overlapTotal"], 60);
            shares.extend(items[0]["overlap"].as_array().unwrap().clone());
        }
        assert_eq!(shares.len(), 60, "{args}");
        let seen: BTreeSet<&str> = shares.iter().map(|s| s["list"].as_str().unwrap()).collect();
        assert_eq!(seen.len(), 60);
        for s in &shares {
            if s["list"] == "svc-youtube" {
                assert!(s.get("entries").is_none(), "{s}");
                assert_eq!(s["names"], 3);
            } else {
                let j: u64 = s["list"].as_str().unwrap()[17..].parse().unwrap();
                assert_eq!(s["entries"], 100_000 + j, "{s}");
                assert_eq!(s["names"], 1005 + j, "{s}");
            }
        }
    }
}

// A list that overlaps a thousand others is past one answer by itself: its row in the listing says
// how many overlaps it left out, and naming it pages through every one.
#[tokio::test]
async fn agt_009_one_lists_overlaps_past_the_cap_are_paged() {
    let (app, fake) = app();
    let shares: Vec<ListShare> = (1..=1000)
        .map(|j| ListShare {
            list: name(j),
            names: (2000 - j) as u64,
        })
        .collect();
    let mut lists = vec![list(&name(0), 500_000, shares)];
    lists.extend((1..=1000).map(|j| {
        list(
            &name(j),
            2000,
            vec![ListShare {
                list: name(0),
                names: (2000 - j) as u64,
            }],
        )
    }));
    *fake.lists_now.lock().unwrap() = Some(lists);

    let first = call(&app, json!({})).await;
    let big = &first["items"][0];
    let kept = big["overlap"].as_array().unwrap().len() as u64;
    assert!(kept > 0 && kept < 1000);
    assert_eq!(big["overlapOmitted"], 1000 - kept);
    assert_eq!(big["overlap"][0]["list"], name(1), "most shared first");
    assert_eq!(first["nextCursor"], name(0));

    let got = pages(&app, json!({"name": name(0)})).await;
    assert!(got.len() > 1);
    let all: Vec<String> = got
        .iter()
        .flat_map(|p| p["items"][0]["overlap"].as_array().unwrap().clone())
        .map(|s| s["list"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(all, (1..=1000).map(name).collect::<Vec<_>>());
}

// A small setup answers in one page, with the rows as before; a name nobody has is an error that
// says what to do.
#[tokio::test]
async fn agt_009_list_effectiveness_of_two_lists_is_one_page() {
    let (app, _) = app();
    let page = call(&app, json!({})).await;
    assert_eq!(page["total"], 2);
    assert!(page.get("nextCursor").is_none());
    assert_eq!(page["items"][0]["name"], "ads");
    assert_eq!(page["items"][0]["hits"], 42);
    assert_eq!(page["items"][1]["name"], "quiet");
    assert!(page["items"][0].get("overlapOmitted").is_none());
    assert!(page["items"][0].get("overlapTotal").is_none());

    let v = mcp_call(
        &app,
        &app.bearer,
        "list_effectiveness",
        json!({"name": "nope"}),
    )
    .await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("nope") && text.contains("without `name`"),
        "{text}"
    );
}
