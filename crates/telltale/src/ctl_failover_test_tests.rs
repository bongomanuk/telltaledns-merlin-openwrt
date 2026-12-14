// REQ: UPS-014 (ADR-277) — `telltale ctl failover-test`: the flags it parses, the preview it says
// before it starts anything, the nodes it asks one after another, the node that fails without
// stopping the others (and the non-zero exit), a dry run that starts nothing, and the text of a
// node that can't drive the terminal. The node is a fake API that records every request.

use std::sync::{Arc, Mutex};

use clap::Parser as _;
use serde_json::{Value, json};

use super::super::{CtlCommand, client, run};
use super::*;

#[derive(clap::Parser, Debug)]
struct Cli {
    #[command(subcommand)]
    cmd: FailoverTestCmd,
}

#[derive(clap::Parser, Debug)]
struct Top {
    #[command(subcommand)]
    cmd: CtlCommand,
}

fn parse(args: &[&str]) -> Result<FailoverTestCmd, clap::Error> {
    Cli::try_parse_from(std::iter::once("ft").chain(args.iter().copied())).map(|c| c.cmd)
}

fn start_args(args: &[&str]) -> StartArgs {
    match parse(args).unwrap() {
        FailoverTestCmd::Start(a) => a,
        other => panic!("not a start: {other:?}"),
    }
}

/// REQ: UPS-014 (ADR-277) — the flags: the group is a positional argument, `--secs` takes `15s` to
/// `5m` or seconds (`--for` too), `--node` repeats, `--no-probes` and `--probes-only` can't be given
/// together, `stop` takes nodes and a reason, and `status` takes nodes only.
#[test]
fn ups_014_ctl_failover_test_parses_its_flags() {
    let a = start_args(&[
        "start",
        "default",
        "--secs",
        "30",
        "--reason",
        "why",
        "--node",
        "a",
        "--node",
        "b",
        "--dry-run",
        "--no-probes",
    ]);
    assert_eq!(a.group, "default");
    assert_eq!(a.secs, Some(30));
    assert_eq!(a.reason.as_deref(), Some("why"));
    assert_eq!(a.nodes, ["a", "b"]);
    assert!(a.dry_run && a.no_probes && !a.probes_only);
    let a = start_args(&["start", "g", "--for", "2m", "--probes-only"]);
    assert_eq!(
        (a.secs, a.probes_only, a.no_probes),
        (Some(120), true, false)
    );
    assert!(a.nodes.is_empty() && a.reason.is_none() && !a.dry_run);
    assert_eq!(start_args(&["start", "g"]).secs, None);
    assert_eq!(start_args(&["start", "g", "--secs", "5m"]).secs, Some(300));
    assert!(parse(&["start"]).is_err(), "a group is needed");
    assert!(parse(&["start", "g", "--secs", "soon"]).is_err());
    assert!(parse(&["start", "g", "--no-probes", "--probes-only"]).is_err());
    let FailoverTestCmd::Stop(a) = parse(&["stop", "--node", "pi"]).unwrap() else {
        panic!("a stop");
    };
    assert_eq!(a.nodes, ["pi"]);
    assert_eq!(a.reason, None);
    let FailoverTestCmd::Stop(a) = parse(&["stop", "--reason", "done"]).unwrap() else {
        panic!("a stop");
    };
    assert_eq!(a.reason.as_deref(), Some("done"));
    assert!(
        parse(&["status", "--reason", "why"]).is_err(),
        "a read gives no reason"
    );
    let FailoverTestCmd::Status(a) = parse(&["status"]).unwrap() else {
        panic!("a status");
    };
    assert_eq!(a.nodes, Vec::<String>::new());
    assert_eq!(nodes_of(Vec::new()), ["local"]);
    // It is a subcommand of `ctl`.
    let top = Top::try_parse_from(["ctl", "failover-test", "status"]).unwrap();
    assert!(matches!(
        top.cmd,
        CtlCommand::FailoverTest(FailoverTestCmd::Status(_))
    ));
}

/// A fake API for `/api/v1/nodes/{id}/failover-test`: it records every request, in order.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<String>>,
    bodies: Mutex<Vec<Value>>,
    reasons: Mutex<Vec<String>>,
    /// The reason header of each end (`DELETE`) and each read (`GET`), in order; `None` when none came.
    end_reasons: Mutex<Vec<Option<String>>>,
    read_reasons: Mutex<Vec<Option<String>>>,
    /// Nodes whose dry run shows a failing check and whose start is refused (409).
    refuse: Vec<String>,
    /// Nodes that can't be reached over the cluster channel (503).
    down: Vec<String>,
    /// Nodes with no test to end (404).
    idle: Vec<String>,
}

impl Fake {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn answer(
    status: http::StatusCode,
    ty: &'static str,
    body: &Value,
) -> (
    http::StatusCode,
    [(http::HeaderName, &'static str); 1],
    String,
) {
    (status, [(http::header::CONTENT_TYPE, ty)], body.to_string())
}

#[allow(clippy::too_many_lines)] // one fake API: its three methods and their answers
async fn serve(f: Arc<Fake>) -> String {
    use axum::extract::{Path as P, RawQuery, State};
    use axum::routing::post;
    let problem = |status: http::StatusCode, code: &str, detail: &str| {
        answer(
            status,
            "application/problem+json",
            &json!({"code": code, "detail": detail, "hint": "a hint"}),
        )
    };
    let start = move |State(f): State<Arc<Fake>>,
                      P(id): P<String>,
                      RawQuery(q): RawQuery,
                      headers: http::HeaderMap,
                      body: String| async move {
        let dry = q.as_deref().is_some_and(|q| q.contains("dryRun=true"));
        f.calls
            .lock()
            .unwrap()
            .push(format!("POST {id}{}", if dry { " dry" } else { "" }));
        let body: Value = serde_json::from_str(&body).unwrap();
        f.bodies.lock().unwrap().push(body.clone());
        f.reasons.lock().unwrap().push(
            headers
                .get("x-telltale-reason")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        );
        if f.down.contains(&id) {
            return problem(
                http::StatusCode::SERVICE_UNAVAILABLE,
                "node_unreachable",
                &format!("{id} isn't reachable over the cluster channel: timed out"),
            );
        }
        let refused = f.refuse.contains(&id);
        if !dry && refused {
            return problem(
                http::StatusCode::CONFLICT,
                "failover_test_refused",
                &format!("a regular upstream of `default` on {id} is not up"),
            );
        }
        let preview = if id == "esc" {
            "bad\u{1b}[2Jtext".to_owned()
        } else {
            format!("PREVIEW for {id}")
        };
        answer(
            if dry {
                http::StatusCode::OK
            } else {
                http::StatusCode::CREATED
            },
            "application/json",
            &json!({"id": if dry { String::new() } else { format!("ft1-{id}") },
                "node": id, "group": body["group"], "dryRun": dry,
                "until": "2026-12-13T10:01:00Z", "preview": preview,
                "probesOnly": body["probesOnly"].as_bool().unwrap_or(false),
                "checks": [{"code": "no_test", "ok": !refused,
                    "detail": if refused { "a regular upstream is not up" } else { "No failover test runs on this node." }}]}),
        )
    };
    let reason_of = |headers: &http::HeaderMap| {
        headers
            .get("x-telltale-reason")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let end = move |State(f): State<Arc<Fake>>, P(id): P<String>, headers: http::HeaderMap| async move {
        f.calls.lock().unwrap().push(format!("DELETE {id}"));
        f.end_reasons.lock().unwrap().push(reason_of(&headers));
        if f.idle.contains(&id) {
            return problem(
                http::StatusCode::NOT_FOUND,
                "not_found",
                &format!("no failover test runs on {id}"),
            );
        }
        answer(
            http::StatusCode::OK,
            "application/json",
            &json!({"id": format!("ft1-{id}"), "node": id, "endedBy": "ended_early",
                "verdict": "passed",
                "summary": format!("Group `default` on {id}: the failover test ran for 4 s (it was ended early).")}),
        )
    };
    let status = move |State(f): State<Arc<Fake>>, P(id): P<String>, headers: http::HeaderMap| async move {
        f.calls.lock().unwrap().push(format!("GET {id}"));
        f.read_reasons.lock().unwrap().push(reason_of(&headers));
        let active = (id == "busy").then(|| {
            json!({"statusLine": "Failover test on busy: default, 41 s left.",
                "probesPlanned": 3, "verdict": "passed",
                "probeResults": [{"backup": "cloudflare", "result": "ok", "ms": 12.5}]})
        });
        answer(
            http::StatusCode::OK,
            "application/json",
            &json!({"node": id, "active": active, "recent": [{
                "ended": "2026-12-13T09:00:00Z", "group": "default", "endedBy": "expired",
                "verdict": "partly", "summary": "Group `default` ran for 60 s."}]}),
        )
    };
    let app = axum::Router::new()
        .route(
            "/api/v1/nodes/{id}/failover-test",
            post(start).delete(end).get(status),
        )
        .with_state(f);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

/// Runs `cmd`: the result, and what was said with the number of requests the fake had seen when it
/// was said.
async fn ft(
    f: &Arc<Fake>,
    base: &str,
    cmd: FailoverTestCmd,
    json_out: bool,
) -> (Result<String, String>, Vec<(usize, String)>) {
    let api = Api {
        client: client(None).unwrap(),
        base: base.to_owned(),
        token: "t".into(),
        reason: None,
    };
    let mut said = Vec::new();
    let r = failover_test(&api, cmd, json_out, &mut |t| {
        said.push((f.calls.lock().unwrap().len(), t.to_owned()));
    })
    .await;
    (r, said)
}

/// REQ: UPS-014 (ADR-277) — `start` asks each node for its preview (a dry run), says it, and only
/// then starts the test; the nodes are asked one after another (a node's two requests come before
/// the next node's); the group, length, reason and probes are what was asked for and the reason is
/// sent as the reason header too.
#[tokio::test]
async fn ups_014_ctl_failover_test_start_says_the_preview_before_it_starts() {
    let f = Arc::new(Fake::default());
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&[
        "start",
        "default",
        "--secs",
        "30",
        "--reason",
        "do they answer",
        "--node",
        "a",
        "--node",
        "b",
        "--no-probes",
    ])
    .unwrap();
    let (r, said) = ft(&f, &base, cmd, false).await;
    assert_eq!(r, Ok(String::new()));
    assert_eq!(f.calls(), ["POST a dry", "POST a", "POST b dry", "POST b"]);
    // The preview was said when only the dry run had been asked, the start when it had been made.
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(said[0], (1, "PREVIEW for a\n".to_owned()));
    assert!(
        said[1].1.starts_with(
            "a: started the failover test ft1-a of group default until 2026-12-13T10:01:00Z"
        ),
        "{said:?}"
    );
    assert_eq!(said[1].0, 2);
    assert_eq!(said[2], (3, "PREVIEW for b\n".to_owned()));
    assert_eq!(said[3].0, 4);
    for body in f.bodies.lock().unwrap().iter() {
        assert_eq!(
            *body,
            json!({"group": "default", "forSecs": 30, "reason": "do they answer", "probes": false})
        );
    }
    assert!(
        f.reasons
            .lock()
            .unwrap()
            .iter()
            .all(|r| r == "do they answer")
    );

    // Probes only, no reason: the body names it, and a reason is still said in the header.
    let f = Arc::new(Fake::default());
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&["start", "g", "--probes-only"]).unwrap();
    let (r, said) = ft(&f, &base, cmd, false).await;
    assert_eq!(r, Ok(String::new()));
    assert_eq!(f.calls(), ["POST local dry", "POST local"]);
    assert_eq!(
        f.bodies.lock().unwrap()[1],
        json!({"group": "g", "probesOnly": true})
    );
    assert!(f.reasons.lock().unwrap()[1].contains("failover-test"));
    assert!(
        said[1].1.contains("started the failover probes"),
        "{said:?}"
    );
}

/// REQ: UPS-014 (ADR-277) — `--dry-run` prints the preview and every precondition (a failing one is
/// marked) and starts nothing: only dry runs reach the node, and the run is a success.
#[tokio::test]
async fn ups_014_ctl_failover_test_dry_run_starts_nothing() {
    let f = Arc::new(Fake {
        refuse: vec!["b".into()],
        ..Fake::default()
    });
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&[
        "start",
        "default",
        "--dry-run",
        "--node",
        "a",
        "--node",
        "b",
    ])
    .unwrap();
    let (r, said) = ft(&f, &base, cmd, false).await;
    assert_eq!(
        r,
        Ok(String::new()),
        "a dry run that shows a failing check is not a failure"
    );
    assert_eq!(f.calls(), ["POST a dry", "POST b dry"]);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said[0].1.starts_with("a: PREVIEW for a\n"), "{said:?}");
    assert!(
        said[0]
            .1
            .contains("ok   No failover test runs on this node."),
        "{said:?}"
    );
    assert!(said[0].1.contains("nothing was started"), "{said:?}");
    assert!(
        said[1].1.contains("FAIL a regular upstream is not up"),
        "{said:?}"
    );
}

/// REQ: UPS-014 (ADR-277) — a node that refuses, or can't be reached, is reported and the next node
/// goes on; the run is an error (a non-zero exit) that names the failed nodes and not the others,
/// and nothing of the failed node was started (its dry run, or its start, is the last it was asked).
#[tokio::test]
async fn ups_014_ctl_failover_test_a_failing_node_does_not_stop_the_others() {
    let f = Arc::new(Fake {
        refuse: vec!["b".into()],
        down: vec!["d".into()],
        ..Fake::default()
    });
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&[
        "start", "default", "--node", "a", "--node", "b", "--node", "c", "--node", "d",
    ])
    .unwrap();
    let (r, said) = ft(&f, &base, cmd, false).await;
    let e = r.unwrap_err();
    assert!(
        e.contains("b: HTTP 409 Conflict: a regular upstream of `default` on b is not up (a hint)"),
        "{e}"
    );
    assert!(e.contains("d: HTTP 503"), "{e}");
    assert!(
        e.contains("isn't reachable over the cluster channel"),
        "{e}"
    );
    assert!(
        e.lines()
            .all(|l| !l.starts_with("a:") && !l.starts_with("c:")),
        "{e}"
    );
    assert_eq!(
        f.calls(),
        [
            "POST a dry",
            "POST a",
            "POST b dry",
            "POST b",
            "POST c dry",
            "POST c",
            "POST d dry"
        ]
    );
    let said: Vec<&str> = said.iter().map(|(_, t)| t.as_str()).collect();
    assert!(said.iter().any(|t| t.starts_with("a: started")), "{said:?}");
    assert!(said.iter().any(|t| t.starts_with("c: started")), "{said:?}");
    assert!(
        !said
            .iter()
            .any(|t| t.starts_with("b: started") || t.starts_with("d: started"))
    );

    // Through `run`: the same is an error, the clean run is a success.
    let ok = Arc::new(Fake::default());
    let base_ok = serve(Arc::clone(&ok)).await;
    let cmd = || CtlCommand::FailoverTest(parse(&["start", "g", "--dry-run"]).unwrap());
    assert_eq!(
        run(&base_ok, None, "t", cmd(), false).await,
        Ok(String::new())
    );
    let bad = Arc::new(Fake {
        down: vec!["local".into()],
        ..Fake::default()
    });
    let base_bad = serve(Arc::clone(&bad)).await;
    assert!(run(&base_bad, None, "t", cmd(), false).await.is_err());
}

/// REQ: UPS-014 (ADR-277) — with `--json` nothing is said while it runs: one document at the end has
/// each node's answer (or its error), and a failed node still makes the run an error.
#[tokio::test]
async fn ups_014_ctl_failover_test_json_is_one_document() {
    let f = Arc::new(Fake {
        down: vec!["b".into()],
        ..Fake::default()
    });
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&["start", "g", "--dry-run", "--node", "a"]).unwrap();
    let (r, said) = ft(&f, &base, cmd, true).await;
    assert!(said.is_empty(), "{said:?}");
    let doc: Value = serde_json::from_str(&r.unwrap()).unwrap();
    assert_eq!(doc[0]["node"], "a");
    assert_eq!(doc[0]["result"]["preview"], "PREVIEW for a");
    let cmd = parse(&["start", "g", "--dry-run", "--node", "a", "--node", "b"]).unwrap();
    let (r, said) = ft(&f, &base, cmd, true).await;
    assert!(said.is_empty(), "{said:?}");
    let doc: Value = serde_json::from_str(&r.unwrap_err()).unwrap();
    assert_eq!(doc[0]["result"]["preview"], "PREVIEW for a");
    assert!(
        doc[1]["error"].as_str().unwrap().contains("HTTP 503"),
        "{doc}"
    );
}

/// REQ: UPS-014 (ADR-277) — `stop` ends each node's test and prints the result (a node with nothing
/// to end is a failure, the others go on); `status` prints the running test with its probes and the
/// last results.
#[tokio::test]
async fn ups_014_ctl_failover_test_stop_and_status() {
    let f = Arc::new(Fake {
        idle: vec!["b".into()],
        ..Fake::default()
    });
    let base = serve(Arc::clone(&f)).await;
    let (r, said) = ft(
        &f,
        &base,
        parse(&["stop", "--node", "a", "--node", "b", "--node", "c"]).unwrap(),
        false,
    )
    .await;
    assert_eq!(f.calls(), ["DELETE a", "DELETE b", "DELETE c"]);
    let e = r.unwrap_err();
    assert!(
        e.contains("b: HTTP 404") && e.contains("no failover test runs on b"),
        "{e}"
    );
    assert!(
        said[0]
            .1
            .starts_with("a: ended (ended_early): Group `default` on a:"),
        "{said:?}"
    );
    assert!(said[1].1.starts_with("c: ended"), "{said:?}");

    let f = Arc::new(Fake::default());
    let base = serve(Arc::clone(&f)).await;
    let (r, said) = ft(
        &f,
        &base,
        parse(&["status", "--node", "busy", "--node", "a"]).unwrap(),
        false,
    )
    .await;
    assert_eq!(r, Ok(String::new()));
    assert_eq!(f.calls(), ["GET busy", "GET a"]);
    let busy = &said[0].1;
    assert!(
        busy.starts_with("busy: Failover test on busy: default, 41 s left."),
        "{busy}"
    );
    assert!(
        busy.contains("probes: 1 of 3 came back, verdict so far: passed"),
        "{busy}"
    );
    assert!(busy.contains("cloudflare ok 12.5 ms"), "{busy}");
    assert!(
        busy.contains("verdict partly: Group `default` ran for 60 s."),
        "{busy}"
    );
    assert!(
        said[1].1.starts_with("a: no failover test runs"),
        "{said:?}"
    );
    // No node named: `local`.
    let (_, _) = ft(&f, &base, parse(&["status"]).unwrap(), false).await;
    assert_eq!(f.calls().last().map(String::as_str), Some("GET local"));
}

/// REQ: UPS-014, AGT-003 (ADR-277) — `stop` says why in the reason header, as `start` does (an
/// API token for agent tools is refused with 400 on a change that gives none): the default is the
/// command itself, `--reason` replaces it, every node gets it; a read (`status`) sends none.
#[tokio::test]
async fn ups_014_ctl_failover_test_stop_says_why_in_the_reason_header() {
    let f = Arc::new(Fake::default());
    let base = serve(Arc::clone(&f)).await;
    let (r, _) = ft(
        &f,
        &base,
        parse(&["stop", "--node", "a", "--node", "b"]).unwrap(),
        false,
    )
    .await;
    assert_eq!(r, Ok(String::new()));
    let said = Some("telltale ctl failover-test stop".to_owned());
    assert_eq!(*f.end_reasons.lock().unwrap(), [said.clone(), said.clone()]);

    f.end_reasons.lock().unwrap().clear();
    let (r, _) = ft(
        &f,
        &base,
        parse(&["stop", "--reason", "done testing", "--node", "c"]).unwrap(),
        false,
    )
    .await;
    assert_eq!(r, Ok(String::new()));
    assert_eq!(
        *f.end_reasons.lock().unwrap(),
        [Some("done testing".to_owned())]
    );

    // A read needs no reason, and sends none.
    let (r, _) = ft(&f, &base, parse(&["status", "--node", "a"]).unwrap(), false).await;
    assert_eq!(r, Ok(String::new()));
    assert_eq!(*f.read_reasons.lock().unwrap(), [None]);
}

/// REQ: UPS-014 (ADR-277) — what a node says can't drive the terminal: a control character in its
/// preview is replaced.
#[tokio::test]
async fn ups_014_ctl_failover_test_text_from_a_node_has_no_control_characters() {
    let f = Arc::new(Fake::default());
    let base = serve(Arc::clone(&f)).await;
    let cmd = parse(&["start", "g", "--dry-run", "--node", "esc"]).unwrap();
    let (r, said) = ft(&f, &base, cmd, false).await;
    assert_eq!(r, Ok(String::new()));
    assert!(said[0].1.contains("bad?[2Jtext"), "{said:?}");
    assert!(!said[0].1.contains('\u{1b}'), "{said:?}");
}
