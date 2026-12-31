//! REQ: AGT-009, CLU-008 (GitHub issue #259) — the cluster view over MCP fits the answer's cap. A
//! child of `tests.rs`, for its fake backend and helpers.

use serde_json::{Value, json};

use super::*;
use crate::model::{ClusterCheck, ClusterConflict, ClusterEvent, HostInfo, HostPoint, HostReport};

/// An hour of samples, every 15 s, and a latest one with every value a Linux node reads.
fn host() -> HostReport {
    HostReport {
        latest: HostInfo {
            sampled_at: "2026-10-04T00:00:00.000Z".into(),
            os: Some("Debian GNU/Linux 12 (bookworm)".into()),
            kernel: Some("6.12.47+rpt-rpi-2712".into()),
            arch: "aarch64".into(),
            host_uptime_seconds: Some(1_234_567),
            cpus: Some(4),
            load1: Some(0.21),
            load5: Some(0.18),
            load15: Some(0.15),
            cpu_percent: Some(3.4),
            mem_total_bytes: Some(8_452_497_408),
            mem_available_bytes: Some(7_012_343_808),
            mem_used_percent: Some(17.0),
            disk_total_bytes: Some(62_725_623_808),
            disk_free_bytes: Some(51_234_123_776),
            disk_used_percent: Some(18.3),
            process_rss_bytes: Some(91_234_304),
            temperature_c: Some(48.7),
            warnings: vec!["running hot: 81 °C".into()],
            ..HostInfo::default()
        },
        history: (0..240)
            .map(|i| HostPoint {
                t: NOW - 3600 + i * 15,
                cpu_percent: Some(3.4),
                mem_used_percent: Some(17.0),
                load1: Some(0.21),
                disk_used_percent: Some(18.3),
                temperature_c: Some(48.7),
            })
            .collect(),
    }
}

fn node(id: &str, role: &str) -> ClusterNode {
    ClusterNode {
        node_id: id.into(),
        site: "home1".into(),
        role: role.into(),
        version: "0.15.0".into(),
        up: true,
        connected: true,
        ready: true,
        link: "inbound".into(),
        config_seq: 41,
        host: Some(host()),
        ..ClusterNode::default()
    }
}

/// A two-node cluster that has run for an hour, with a full event log (newest first).
fn view(nodes: Vec<ClusterNode>) -> ClusterView {
    ClusterView {
        enabled: true,
        cluster_id: Some("c-1".into()),
        name: Some("home".into()),
        this_node: Some("n-1".into()),
        newest_config_seq: 41,
        healthy: true,
        checks: vec![ClusterCheck {
            id: "peers_up".into(),
            ok: true,
            summary: "every node is up".into(),
            fix: None,
        }],
        nodes,
        events: (0..200)
            .map(|i| ClusterEvent {
                at: "2026-10-04T00:00:00.000Z".into(),
                kind: "applied".into(),
                node_id: "n-2".into(),
                detail: format!("configuration version {} applied", 200 - i),
            })
            .collect(),
        authority: Some("api".into()),
        conflicts: Vec::new(),
        failover: None,
        source: None,
        host: None,
        rollout: None,
    }
}

fn check(cluster: &Value) {
    let nodes = cluster["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    for n in nodes {
        assert!(n["host"].get("history").is_none(), "{n}");
        assert_eq!(n["host"]["latest"]["cpus"], 4, "{n}");
        assert_eq!(n["host"]["latest"]["warnings"][0], "running hot: 81 °C");
        assert_eq!(n["version"], "0.15.0");
        assert_eq!(n["ready"], true);
        assert_eq!(n["configSeq"], 41);
    }
    assert_eq!(nodes[1]["role"], "replica");
    let events = cluster["events"].as_array().unwrap();
    assert_eq!(events.len(), 20);
    assert_eq!(events[0]["detail"], "configuration version 200 applied");
    assert_eq!(events[19]["detail"], "configuration version 181 applied");
    assert_eq!(cluster["eventsOmitted"], 180);
}

/// One `resources/read` as the admin token; the result.
async fn read_resource(app: &TestApp, uri: &str) -> Value {
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                "params": {"uri": uri}})
            .to_string(),
        ))
        .unwrap();
    send(app, req).await.2["result"].clone()
}

// The tool and the resource answer whole for a two-node cluster with an hour of samples and a full
// event log; the REST route, which the web UI draws the trends from, is as before.
#[tokio::test]
async fn agt_009_cluster_status_of_two_nodes_fits_the_answer() {
    let (app, fake) = app();
    *fake.cluster.lock().unwrap() =
        Some(view(vec![node("n-1", "primary"), node("n-2", "replica")]));

    let (s, _, rest) = get(&app, "/api/v1/cluster").await;
    assert_eq!(s, StatusCode::OK);
    assert!(rest.to_string().len() > 2 * crate::mcp::MAX_BYTES);
    for n in rest["nodes"].as_array().unwrap() {
        assert_eq!(n["host"]["history"].as_array().unwrap().len(), 240);
    }
    assert_eq!(rest["events"].as_array().unwrap().len(), 200);
    assert!(rest.get("eventsOmitted").is_none());

    let v = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let r = &v["result"];
    assert_eq!(r["content"].as_array().unwrap().len(), 1, "not cut: {r}");
    assert!(r["content"][0]["text"].as_str().unwrap().len() <= crate::mcp::MAX_BYTES);
    check(&r["structuredContent"]["cluster"]);

    let r = read_resource(&app, "telltale://cluster/status").await;
    assert_eq!(r["contents"].as_array().unwrap().len(), 1, "not cut: {r}");
    let doc: Value = serde_json::from_str(r["contents"][0]["text"].as_str().unwrap()).unwrap();
    check(&doc["cluster"]);
    assert_eq!(doc["system"]["version"], "0.1.0", "{doc}");
}

// A standalone node's own machine loses its samples too; a short event log has no omitted count.
#[tokio::test]
async fn agt_009_a_standalone_nodes_status_leaves_the_samples_out() {
    let (app, fake) = app();
    let mut alone = view(Vec::new());
    alone.enabled = false;
    alone.events.truncate(3);
    alone.host = Some(host());
    *fake.cluster.lock().unwrap() = Some(alone);
    let v = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let c = &v["result"]["structuredContent"]["cluster"];
    assert!(c["host"].get("history").is_none(), "{v}");
    assert_eq!(c["host"]["latest"]["cpus"], 4);
    assert_eq!(c["events"].as_array().unwrap().len(), 3);
    assert!(c.get("eventsOmitted").is_none());
}

// A cluster too large even so is still cut, and the note doesn't send the caller to arguments the
// tool doesn't have.
#[tokio::test]
async fn agt_009_a_cut_answer_of_a_tool_without_arguments_offers_none() {
    let (app, fake) = app();
    let nodes = (0..100)
        .map(|i| node(&format!("n-{i}"), "replica"))
        .collect();
    *fake.cluster.lock().unwrap() = Some(view(nodes));
    let v = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let r = &v["result"];
    assert!(r.get("structuredContent").is_none(), "{v}");
    let note = r["content"][1]["text"].as_str().unwrap();
    assert!(note.starts_with("(truncated at 32 KiB"), "{note}");
    assert!(note.contains("no arguments"), "{note}");
    assert!(!note.contains("cursor"), "{note}");
}

// The failing checks send the reader to the node's `sync_failed` events: each node's newest one is
// kept however many newer events there are, at most 5 such.
#[tokio::test]
async fn agt_009_a_nodes_newest_sync_failure_stays_in_the_answer() {
    let (app, fake) = app();
    let mut v = view(vec![node("n-1", "primary"), node("n-2", "replica")]);
    for (at, id) in [
        (3, "n-1"),
        (50, "n-2"),
        (80, "n-2"),
        (120, "n-1"),
        (150, "n-3"),
    ] {
        v.events[at].kind = "sync_failed".into();
        v.events[at].node_id = id.into();
    }
    *fake.cluster.lock().unwrap() = Some(v.clone());
    let r = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let c = &r["result"]["structuredContent"]["cluster"];
    let details: Vec<String> = c["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["detail"].as_str().unwrap().to_owned())
        .collect();
    // The 20 newest (which hold n-1's newest failure), then n-2's and n-3's newest, in order.
    let want: Vec<String> = (0..20)
        .chain([50, 150])
        .map(|i| format!("configuration version {} applied", 200 - i))
        .collect();
    assert_eq!(details, want);
    assert_eq!(c["eventsOmitted"], 178);

    for (i, at) in (30..40).enumerate() {
        v.events[at].kind = "sync_failed".into();
        v.events[at].node_id = format!("pod-{i}");
    }
    *fake.cluster.lock().unwrap() = Some(v);
    let r = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let events = &r["result"]["structuredContent"]["cluster"]["events"];
    // n-1's is among the newest; of the older ones, the five nodes with the newest.
    let older: Vec<&str> = events.as_array().unwrap()[20..]
        .iter()
        .map(|e| e["nodeId"].as_str().unwrap())
        .collect();
    assert_eq!(older, ["pod-0", "pod-1", "pod-2", "pod-3", "pod-4"]);
}

// Versions the cluster moved on without sort before the nodes and have no bound of their own: the
// newest few are kept, each with its first changed settings, so the nodes' health is still there.
#[tokio::test]
async fn agt_009_many_conflicts_do_not_push_the_nodes_out() {
    let (app, fake) = app();
    let mut v = view(vec![node("n-1", "primary"), node("n-2", "replica")]);
    v.conflicts = (0..200)
        .map(|i| ClusterConflict {
            epoch: 3,
            seq: 200 - i,
            published_at: "2026-10-04T00:00:00.000Z".into(),
            detected_at: "2026-10-04T00:01:00.000Z".into(),
            new_primary: "n-1".into(),
            changed: (0..100).map(|j| format!("group.kids-{j}.lists")).collect(),
        })
        .collect();
    *fake.cluster.lock().unwrap() = Some(v);

    let (_, _, rest) = get(&app, "/api/v1/cluster").await;
    assert_eq!(rest["conflicts"].as_array().unwrap().len(), 200);
    assert_eq!(
        rest["conflicts"][0]["changed"].as_array().unwrap().len(),
        100
    );

    let r = mcp_call(&app, &app.bearer, "cluster_status", json!({})).await;
    let r = &r["result"];
    assert_eq!(r["content"].as_array().unwrap().len(), 1, "not cut: {r}");
    let c = &r["structuredContent"]["cluster"];
    check(c);
    let kept = c["conflicts"].as_array().unwrap();
    assert_eq!(kept.len(), 5);
    assert_eq!(kept[0]["seq"], 200, "newest first");
    assert_eq!(kept[0]["changed"].as_array().unwrap().len(), 20);
    assert_eq!(kept[0]["changedOmitted"], 80);
    assert_eq!(c["conflictsOmitted"], 195);

    let r = read_resource(&app, "telltale://cluster/status").await;
    assert_eq!(r["contents"].as_array().unwrap().len(), 1, "not cut: {r}");
}
