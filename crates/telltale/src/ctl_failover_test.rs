//! REQ: UPS-014 (ADR-277) — `telltale ctl failover-test start|stop|status`: the failover test of an
//! upstream group, on one node or on several one after another.
//!
//! `start` asks each node for the preview first (a dry run: the preconditions and what the test
//! will do and send) and says it before it starts anything; with `--dry-run` it stops there. A node
//! that refuses, or can't be reached, is reported and the next node goes on; the exit is non-zero
//! when any node failed. The nodes are asked one after another, never together. It signs in like
//! every `telltale ctl` command (`TELLTALE_TOKEN` or `--token-file`): the call needs an
//! administrator's API token, or one for agent tools that holds the `ops:failover_test` permission.
//! `start` and `stop` say why in the reason header (`--reason`, or the command itself); `status`
//! changes nothing and sends none. What the node says is printed without control characters.

use std::fmt::Write as _;

use clap::Subcommand;
use serde_json::{Value, json};

use super::{Api, parse_duration, path_segment, printable, s};

/// REQ: UPS-014 (ADR-277) — `telltale ctl failover-test`.
#[derive(Debug, Subcommand)]
pub(crate) enum FailoverTestCmd {
    /// Start a failover test of an upstream group (it needs backup upstreams): for 15 s to 5 min
    /// the group asks its backups first and its regular upstreams only when a backup is slow or
    /// fails. The node also sends a few lookups of made-up names straight to the backups and says
    /// whether they answered. The preview is printed before anything starts.
    Start(StartArgs),
    /// End a node's failover test now (the result is printed).
    Stop(StopArgs),
    /// The failover test a node runs and its last results.
    Status(NodesArgs),
}

/// `telltale ctl failover-test start`.
#[derive(Debug, clap::Args)]
pub(crate) struct StartArgs {
    /// The upstream group to test.
    pub(crate) group: String,
    /// How long: `15s` to `5m`, or seconds (default 60).
    #[arg(long = "secs", alias = "for", value_parser = parse_duration)]
    pub(crate) secs: Option<u32>,
    /// Why (shown in the audit log).
    #[arg(long)]
    pub(crate) reason: Option<String>,
    /// A node: `local` (the one `--url` points at), or a node's ID, site, or pod name. Repeat for
    /// several: they are asked one after another. Default: `local`.
    #[arg(long = "node")]
    pub(crate) nodes: Vec<String>,
    /// Print the preview and the preconditions without starting anything.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Don't send the lookups of made-up names to the backups: the test then has no verdict.
    #[arg(long, conflicts_with = "probes_only")]
    pub(crate) no_probes: bool,
    /// Send only those lookups: no group changes its order and no household name moves.
    #[arg(long)]
    pub(crate) probes_only: bool,
}

/// The nodes `status` asks.
#[derive(Debug, clap::Args)]
pub(crate) struct NodesArgs {
    /// A node (repeat for several; default: `local`).
    #[arg(long = "node")]
    pub(crate) nodes: Vec<String>,
}

/// `telltale ctl failover-test stop`.
#[derive(Debug, clap::Args)]
pub(crate) struct StopArgs {
    /// A node (repeat for several; default: `local`).
    #[arg(long = "node")]
    pub(crate) nodes: Vec<String>,
    /// Why (shown in the audit log; sent as the reason header). Default: the command itself.
    #[arg(long)]
    pub(crate) reason: Option<String>,
}

/// The nodes asked: those named, or `local`.
fn nodes_of(named: Vec<String>) -> Vec<String> {
    if named.is_empty() {
        vec!["local".to_owned()]
    } else {
        named
    }
}

/// One node's outcome.
struct Outcome {
    node: String,
    /// What it answered, or what went wrong (the API's problem in a sentence).
    result: Result<Value, String>,
}

/// What a person reads about one node's answer.
type Render = fn(&Value) -> String;

/// Runs `cmd` on each node in turn. `say` gets the text that is ready to be read (a node's block as
/// soon as it is known, the preview before anything is started); it is not called in JSON mode,
/// which returns one document at the end. A failure on one node does not stop the others: it ends
/// the run with an error, which names every node that failed.
pub(crate) async fn failover_test(
    api: &Api,
    cmd: FailoverTestCmd,
    json_out: bool,
    say: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let mut out = Vec::new();
    match cmd {
        FailoverTestCmd::Start(a) => start(api, a, json_out, say, &mut out).await,
        FailoverTestCmd::Stop(a) => {
            // REQ: AGT-005 — an end is a change: an API token for agent tools is refused unless the
            // call says why in a header, as `start` does.
            let api = &api.with_reason(
                a.reason
                    .clone()
                    .unwrap_or_else(|| "telltale ctl failover-test stop".to_owned()),
            );
            for node in nodes_of(a.nodes) {
                let result = api
                    .call(
                        http::Method::DELETE,
                        &format!("nodes/{}/failover-test", path_segment(&node)),
                        None,
                    )
                    .await;
                finish(&node, result, stop_text, json_out, say, &mut out);
            }
        }
        FailoverTestCmd::Status(a) => {
            for node in nodes_of(a.nodes) {
                let result = api
                    .get(&format!("nodes/{}/failover-test", path_segment(&node)))
                    .await;
                finish(&node, result, status_text, json_out, say, &mut out);
            }
        }
    }
    report(&out, json_out)
}

/// `start`: for each node the preview (a dry run), then, unless `--dry-run`, the start.
async fn start(
    api: &Api,
    a: StartArgs,
    json_out: bool,
    say: &mut dyn FnMut(&str),
    out: &mut Vec<Outcome>,
) {
    let mut body = json!({"group": a.group});
    if let Some(secs) = a.secs {
        body["forSecs"] = secs.into();
    }
    if let Some(reason) = a.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        body["reason"] = reason.into();
    }
    if a.no_probes {
        body["probes"] = false.into();
    }
    if a.probes_only {
        body["probesOnly"] = true.into();
    }
    // REQ: AGT-003 — a call made with an API token for agent tools says why in a header.
    let api = &api.with_reason(
        a.reason
            .clone()
            .unwrap_or_else(|| "telltale ctl failover-test start".to_owned()),
    );
    for node in nodes_of(a.nodes) {
        let path = format!("nodes/{}/failover-test", path_segment(&node));
        let preview = api
            .call(
                http::Method::POST,
                &format!("{path}?dryRun=true"),
                Some(&body),
            )
            .await;
        let preview = match preview {
            Ok(v) => v,
            Err(e) => {
                finish(&node, Err(e), preview_text, json_out, say, out);
                continue;
            }
        };
        if a.dry_run {
            finish(&node, Ok(preview), dry_run_text, json_out, say, out);
            continue;
        }
        // The preview is said before the start is asked for.
        if !json_out {
            say(&format!("{}\n", preview_text(&preview)));
        }
        let started = api
            .call(http::Method::POST, &path, Some(&body))
            .await
            .map(|v| json!({"preview": preview, "started": v}));
        finish(&node, started, started_text, json_out, say, out);
    }
}

/// Records a node's outcome and says it (a failure is said in the final error instead).
fn finish(
    node: &str,
    result: Result<Value, String>,
    render: Render,
    json_out: bool,
    say: &mut dyn FnMut(&str),
    out: &mut Vec<Outcome>,
) {
    if !json_out && let Ok(v) = &result {
        say(&format!("{}: {}\n", printable(node), render(v)));
    }
    out.push(Outcome {
        node: node.to_owned(),
        result,
    });
}

/// The end of a run: the JSON document (JSON mode), or nothing more to print; an error naming every
/// node that failed.
fn report(out: &[Outcome], json_out: bool) -> Result<String, String> {
    let failed: Vec<String> = out
        .iter()
        .filter_map(|o| {
            o.result
                .as_ref()
                .err()
                .map(|e| format!("{}: {}", printable(&o.node), printable(e)))
        })
        .collect();
    if json_out {
        let doc: Vec<Value> = out
            .iter()
            .map(|o| match &o.result {
                Ok(v) => json!({"node": o.node, "result": v}),
                Err(e) => json!({"node": o.node, "error": e}),
            })
            .collect();
        let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
        return if failed.is_empty() {
            Ok(format!("{text}\n"))
        } else {
            Err(text)
        };
    }
    if failed.is_empty() {
        Ok(String::new())
    } else {
        Err(failed.join("\n"))
    }
}

/// The preview sentence (what the test does and sends).
fn preview_text(v: &Value) -> String {
    printable(&s(v, "preview"))
}

/// A dry run: the preview and every precondition.
fn dry_run_text(v: &Value) -> String {
    let mut out = preview_text(v);
    out.push('\n');
    for c in v["checks"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let ok = c["ok"].as_bool().unwrap_or(false);
        let _ = writeln!(
            out,
            "  {} {}",
            if ok { "ok  " } else { "FAIL" },
            printable(&s(c, "detail"))
        );
    }
    out.push_str("  (a dry run: nothing was started)");
    out
}

/// A start: what began, and where the result will be.
fn started_text(v: &Value) -> String {
    let st = &v["started"];
    let what = if st["probesOnly"].as_bool().unwrap_or(false) {
        "probes"
    } else {
        "test"
    };
    format!(
        "started the failover {what} {} of group {} until {}; its result: telltale ctl failover-test status --node {}",
        printable(&s(st, "id")),
        printable(&s(st, "group")),
        printable(&s(st, "until")),
        printable(&s(st, "node")),
    )
}

/// An end: the result in a sentence, and the verdict.
fn stop_text(v: &Value) -> String {
    format!(
        "ended ({}): {}",
        printable(&s(v, "endedBy")),
        printable(&s(v, "summary"))
    )
}

/// The running test and the last results.
fn status_text(v: &Value) -> String {
    let mut out = match v.get("active").filter(|a| !a.is_null()) {
        Some(a) => {
            let mut t = printable(&s(a, "statusLine"));
            let _ = write!(
                t,
                "\n  probes: {} of {} came back, verdict so far: {}",
                a["probeResults"].as_array().map_or(0, Vec::len),
                s(a, "probesPlanned"),
                printable(&s(a, "verdict"))
            );
            for p in a["probeResults"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                let _ = write!(
                    t,
                    "\n    {} {} {} ms",
                    printable(&s(p, "backup")),
                    printable(&s(p, "result")),
                    s(p, "ms")
                );
            }
            t
        }
        None => "no failover test runs".to_owned(),
    };
    let recent = v["recent"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if recent.is_empty() {
        out.push_str("\n  no result kept");
    }
    for r in recent {
        let _ = write!(
            out,
            "\n  {} {} ended by {}, verdict {}: {}",
            printable(&s(r, "ended")),
            printable(&s(r, "group")),
            printable(&s(r, "endedBy")),
            printable(&s(r, "verdict")),
            printable(&s(r, "summary")),
        );
    }
    out
}

#[cfg(test)]
#[path = "ctl_failover_test_tests.rs"]
mod tests;
