//! The MCP server (REQ: AGT-006, AGT-009; T6.6, ADR-010, ADR-065): `POST /mcp` speaks the
//! Model Context Protocol (JSON-RPC 2.0 over Streamable HTTP) so AI agents can read the
//! resolver with the same rights as the REST API.
//!
//! Every tool is a thin wrapper over REST routes, called in-process with the caller's own
//! credentials: scopes, group restrictions, rate limits, privacy levels, and the agent kill
//! switch apply exactly as they do to REST calls. Read-only tools (`spec/13` §3.1) are GETs.
//! Write tools (§3.2, AGT-007) make a plan with the REST dry run; `apply_plan` replays the
//! write with `If-Match` on the plan's config version (see `crate::plans`). A few low-risk
//! operations (flush the cache, pause or resume blocking) act at once, still audited.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// The protocol revision this server speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";
/// Older revisions clients may ask for; the answer is then in their terms.
const SUPPORTED: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Most rows a tool returns, and most bytes of text (AGT-009).
pub const MAX_ROWS: u64 = 200;
pub const MAX_BYTES: usize = 32 * 1024;
/// Most messages in one JSON-RPC batch: each runs in turn, with its REST calls (AGT-009).
pub const MAX_BATCH: usize = 16;
/// The newest cluster events `cluster_status` and its resource return (AGT-009).
const CLUSTER_EVENTS: usize = 20;
/// And, of the older ones, the newest `sync_failed` of this many nodes at most: what a failing
/// sync check sends the reader to.
const CLUSTER_SYNC_FAILURES: usize = 5;
/// The newest versions the cluster moved on without that they return, and the changed settings
/// named in each.
const CLUSTER_CONFLICTS: usize = 5;
const CLUSTER_CONFLICT_CHANGES: usize = 20;

/// A tool's REST calls for its arguments: `(result key, GET path with query)`, or why the
/// arguments are wrong.
pub type Calls = fn(&Value) -> Result<Vec<(String, String)>, String>;

/// One read-only tool and the REST call(s) behind it.
#[derive(Debug)]
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: fn() -> Value,
    /// The REST GET paths (with query) for the arguments; an error is the caller's mistake.
    pub calls: Calls,
}

fn s(args: &Value, k: &str) -> Option<String> {
    match args.get(k)? {
        Value::String(v) if !v.trim().is_empty() => Some(v.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn enc(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `path?k=v&...` from the arguments present.
fn query(path: &str, args: &Value, keys: &[(&str, &str)]) -> String {
    let mut q: Vec<String> = Vec::new();
    for (arg, param) in keys {
        if let Some(v) = s(args, arg) {
            q.push(format!("{param}={}", enc(&v)));
        }
    }
    if q.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", q.join("&"))
    }
}

fn limit(args: &Value, default: u64) -> String {
    args.get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(default)
        .clamp(1, MAX_ROWS)
        .to_string()
}

/// REQ: AGT-011 (T7.3) — which nodes an analytics tool reads.
fn scope_schema() -> Value {
    json!({"type": "string", "description": "Which nodes: cluster (default, every node), site:<name>, node:<name or ID>, or node:local (the node you're connected to). Nodes that don't answer within 2 s are listed in missingNodes."})
}

/// `&scope=...` when the arguments name one.
fn scope_q(args: &Value) -> String {
    s(args, "scope").map_or_else(String::new, |v| format!("&scope={}", enc(&v)))
}

fn window_schema() -> Value {
    json!({"type": "string", "description": "Start of the window: a relative offset like -1h, -24h, -7d, or an RFC 3339 time. Default -24h."})
}

/// The catalog (`spec/13` §3.1). Names, descriptions, and schemas are part of the contract:
/// `docs/api/mcp-tools.json` is the committed snapshot.
#[allow(clippy::too_many_lines)] // one entry per tool: the catalog
pub fn tools() -> Vec<Tool> {
    vec![
        Tool {
            name: "get_overview",
            description: "Read-only. Key numbers for a time window: queries, blocked %, cache hit %, NXDOMAIN, active clients, and latency percentiles (p50/p90/p99 in ms), plus `changes`: how many change markers fell in the window (configuration applied, restarts, list refreshes, rollouts, pauses, notes, ...) and the latest three, so 'what changed?' needs no second call (list_annotations has them all). Start here to see whether anything is off.",
            input_schema: || json!({"type": "object", "properties": {"window": window_schema(), "scope": scope_schema()}, "additionalProperties": false}),
            calls: |a| {
                let from = s(a, "window").unwrap_or_else(|| "-24h".into());
                Ok(vec![
                    (
                        "overview".into(),
                        format!("/api/v1/stats/summary?from={}{}", enc(&from), scope_q(a)),
                    ),
                    // REQ: OBS-033 — what changed in the window (digested in `call_tool`).
                    (
                        "changes".into(),
                        format!(
                            "/api/v1/annotations?from={}&limit=500{}",
                            enc(&from),
                            scope_q(a)
                        ),
                    ),
                ])
            },
        },
        Tool {
            name: "top_items",
            description: "Read-only. The heaviest items in the current or previous hour, or over a window of hours (`from`, such as -24h or -7d): most queried domains, most blocked domains, names answered NXDOMAIN, most active clients, or most queried internal names (the Kubernetes cluster domain and reverse lookups of private addresses, which the domains and NXDOMAIN lists leave out). For clients, also the last hour whatever the clock hour (hour=rolling: 60-65 minutes, exact counts). Optionally for one client (domains only) or one client group (current, previous, or rolling hour only). A device recognized by client ID (DoT/DoH) is one client row under its name (byClientId), whatever addresses its queries came from, and is given by that name as `client`; a client ID itself is never accepted.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "kind": {"type": "string", "enum": ["domains", "blocked", "nxdomain", "clients", "internal"], "description": "Which list."},
                "hour": {"type": "string", "enum": ["current", "previous", "rolling"], "description": "Which hour (default current). `rolling` is the last hour (60-65 minutes) whatever the clock hour, for kind=clients only."},
                "client": {"type": "string", "description": "A client IP, or the name of a device recognized by client ID: its top domains (kind=domains only)."},
                "group": {"type": "string", "description": "A client group's top items."},
                "from": {"type": "string", "description": "A window instead of one hour: relative (-24h, -7d) or RFC 3339. Every hour it overlaps counts whole. Not with hour, client, or group."},
                "to": {"type": "string", "description": "The window's end (default now). Only with from."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Items (default 10)."},
                "scope": scope_schema()
            }, "required": ["kind"], "additionalProperties": false})
            },
            calls: |a| {
                if s(a, "kind").is_none() {
                    return Err(
                        "`kind` is required: domains, blocked, nxdomain, clients, or internal"
                            .into(),
                    );
                }
                Ok(vec![(
                    "items".into(),
                    query(
                        "/api/v1/stats/top",
                        a,
                        &[
                            ("kind", "kind"),
                            ("hour", "hour"),
                            ("client", "client"),
                            ("group", "group"),
                            ("from", "from"),
                            ("to", "to"),
                            ("limit", "limit"),
                            ("scope", "scope"),
                        ],
                    ),
                )])
            },
        },
        Tool {
            name: "search_queries",
            description: "Read-only. Search the query log, newest first: who asked for what, the answer, and timings. Filter by client, group, name (substring), status (blocked, cached, forwarded, local, ...), qtype, rcode, minimum latency, and time, or find the one query a trace ID names (from an exemplar or an exported trace). Each of name, client, status, qtype, and rcode can be turned around with its Not flag (name with nameNot: every query whose name does not contain the text; on a long log give a time range too). Pages with `cursor` (from the previous result's nextCursor). With `scope` of `site:<name>` or `node:<id>` the rows are those of that site's or node's nodes, wherever kept: on the node, or delivered to another node (a site read takes up to two steps; missingNodes lists a node that did not answer). Needs the querylog:read scope; subject to the privacy level. A row of a device recognized by client ID (DoT/DoH) shows the device's name in clientName, with byClientId true, and the address in client (rows this node wrote only, and not at privacy level 2 and above: a row written at level 2 holds none). Such a device is found by its name too (`client`): the rows the log names as it, on this node's own rows through its history of the device list. Not found: rows another node shipped here (shippedNotSearched says so; a resolver pod's rows are found only until the pod delivers them, so the result shrinks as parts ship), rows from before this node's history, and a renamed or removed device's old rows: search the address, and give a time range on a long log. A node that cannot answer by name is in missingNodes. clientNot with such a name is refused (client_id_device_unsupported).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "Part of the queried name."},
                "client": {"type": "string", "description": "Client IP address, device name (searched at every address the device has, up to 64; `clientTruncated` in the answer says when more were left out), or Kubernetes workload (namespace/kind/name). With `group`, a device is found by its name only if it is in that group. A device with no address to search at (a network alone, or a MAC recognized nowhere now) is a 404 (not_found); at query-log privacy level 2 and above a device's name is refused (privacy_level). A device recognized by client ID is searched by its name too (this node's own rows); with clientNot it is refused (client_id_device_unsupported)."},
                "group": {"type": "string", "description": "Client group."},
                "status": {"type": "string", "description": "blocked, cached, forwarded, local, refused, error, ..."},
                "qtype": {"type": "string", "description": "A, AAAA, HTTPS, ..."},
                "rcode": {"type": "string", "description": "NOERROR, NXDOMAIN, SERVFAIL, ..."},
                "nameNot": {"type": "boolean", "description": "Keep the queries whose name does NOT contain `name`. Needs `name`."},
                "clientNot": {"type": "boolean", "description": "Keep the queries from every client except `client`. Needs `client`."},
                "statusNot": {"type": "boolean", "description": "Keep the queries whose status is none of `status`. Needs `status`."},
                "qtypeNot": {"type": "boolean", "description": "Keep the queries whose type is none of `qtype`. Needs `qtype`."},
                "rcodeNot": {"type": "boolean", "description": "Keep the queries whose response code is none of `rcode` (queries with no response code are kept). Needs `rcode`."},
                "minLatencyMs": {"type": "integer", "description": "Only queries slower than this."},
                "from": {"type": "string", "description": "Start (relative like -1h, or RFC 3339). Default: all retained."},
                "to": {"type": "string", "description": "End (default now)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Rows (default 50)."},
                "cursor": {"type": "string", "description": "From the previous page's nextCursor."},
                "trace": {"type": "string", "description": "A trace ID (32 hex digits) from an exemplar on /metrics or an exported trace: the query it names (replaces from/to)."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                let mut q = query(
                    "/api/v1/queries",
                    a,
                    &[
                        ("name", "name"),
                        ("client", "client"),
                        ("group", "group"),
                        ("status", "status"),
                        ("qtype", "qtype"),
                        ("rcode", "rcode"),
                        ("nameNot", "nameNot"),
                        ("clientNot", "clientNot"),
                        ("statusNot", "statusNot"),
                        ("qtypeNot", "qtypeNot"),
                        ("rcodeNot", "rcodeNot"),
                        ("minLatencyMs", "minLatencyMs"),
                        ("from", "from"),
                        ("to", "to"),
                        ("cursor", "cursor"),
                        ("trace", "trace"),
                        ("scope", "scope"),
                    ],
                );
                q.push(if q.contains('?') { '&' } else { '?' });
                let _ = write!(q, "limit={}", limit(a, 50));
                Ok(vec![("queries".into(), q)])
            },
        },
        Tool {
            name: "explain_decision",
            description: "Read-only. Why a name is (or isn't) blocked or routed for a client: the client's identity and groups, the rules that match, which one wins, and the upstream route. Answers 'why was X blocked for Y?'. `outcome` is about the name asked. `chain` lists the names this node's cached answer points to (its CNAME records, in answer order), each decided the way a CNAME target is decided (quick rules, then lists); a blocked one replaces the answer and leads `summary`, so a name can be allowed while the name it points to is blocked. Without a cached answer on this node (not asked yet) or only a stale one, or at a query-log privacy level that hides names, `chain` is absent and `chainNote` says why; ask for the name again, then explain it. `decidedBy` says what decided the filtering step (quick_rule, schedule, list_rewrite, list, paused, none); with a quick rule, `decidingRule` says which; `answerFilter` says what rebinding protection and block_answer_ips do with the answer (`outcome` refused, passes, unknown, paused, not_checked; `exemptBy` rebinding_allow or route), and a refused answer comes without `records`; a list rule marked `overridden` matches but a rule before it decides (`winner` still marks the list's own first match). In a cluster `evaluatedOn` names the node and site that worked the answer out: the cache, device recognition and site groups are per node. The verdict is for now, not for when a query was logged.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The domain name."},
                "client": {"type": "string", "description": "Client IP (default: as if from the API caller). A device recognized by client ID (DoT/DoH), given by its name, is refused with the reason (client_id_device_unsupported)."},
                "qtype": {"type": "string", "description": "Query type (default A)."},
                "site": {"type": "string", "description": "The site of the node that would answer (groups with `nodes` apply at their sites only: an address can be in another group at another site). Default: this node's own site; the answer names the site, and lists the groups of every site when they differ."}
            }, "required": ["name"], "additionalProperties": false})
            },
            calls: |a| {
                if s(a, "name").is_none() {
                    return Err("`name` is required".into());
                }
                Ok(vec![(
                    "explanation".into(),
                    query(
                        "/api/v1/explain",
                        a,
                        &[
                            ("name", "name"),
                            ("client", "client"),
                            ("qtype", "qtype"),
                            ("site", "site"),
                        ],
                    ),
                )])
            },
        },
        Tool {
            name: "get_client_profile",
            description: "Read-only. A device's profile: its identity, groups, top domains this hour, its rhythm (per tracked domain, how regularly it's queried: the dominant period such as 'every 2.5 s' and its share), and its most recent and slowest queries (with latency and status), from every address the device has (up to 64; for a device named only by its MAC, where that MAC is recognized now; `clientTruncated` says when more were left out). Give a device name or IP. The device object says when it last asked (`lastSeen`, the latest query a node counted within 30 days; when there is none, `lastSeenState` says why: none counted in 30 days, not known yet, nothing to count by); both need analytics:read as well as config:read, and are left out without it. Recent queries need the querylog:read scope; without it that part is reported as not allowed. A device recognized by client ID (DoT/DoH) is given by its name: its rhythm is its own, whatever addresses its queries came from; its recent queries are the rows the log names as it (this node's own rows, through its history of the device list), and its IDs are never shown.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "Device name (as in the device list) or IP."},
                "window": window_schema(),
                "scope": scope_schema()
            }, "required": ["client"], "additionalProperties": false})
            },
            calls: |a| {
                s(a, "client").ok_or("`client` is required")?;
                // The device's queries follow in `call_tool`, by its IP.
                Ok(vec![("devices".into(), "/api/v1/clients".into())])
            },
        },
        // REQ: FLT-017 (T15.1)
        Tool {
            name: "list_workloads",
            description: "Read-only. The Kubernetes workloads TelltaleDNS names as devices: namespace/kind/name (a Deployment's replicas are one device across rollouts), the group and where it came from (pod label, namespace label, map rule, or default group), the pods and their addresses, queries and blocked answers in the last 24 hours (every node's), and when it last asked. Filter by namespace or group (`none` for workloads without one). A workload's name works as `client` in search_queries, get_client_profile, device_timeline, and activity_heatmap. Errors with kubernetes_disabled when the feature is off. Needs analytics:read.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "namespace": {"type": "string", "description": "Only this namespace."},
                "group": {"type": "string", "description": "Only workloads in this group (none: without one)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Rows (default 200)."},
                "cursor": {"type": "string", "description": "From the previous page's nextCursor."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "workloads".into(),
                    query(
                        "/api/v1/kubernetes/workloads",
                        a,
                        &[
                            ("namespace", "namespace"),
                            ("group", "group"),
                            ("limit", "limit"),
                            ("cursor", "cursor"),
                            ("scope", "scope"),
                        ],
                    ),
                )])
            },
        },
        Tool {
            name: "get_workload",
            description: "Read-only. One Kubernetes workload's profile, by its name (namespace/kind/name, e.g. media/deploy/jellyfin): the workload (group and where it came from, pods, 24-hour counts), its identity (class workload, its pods and labels), its rhythm per domain, and its recent and slow queries across every pod address it held. Recent queries need the querylog:read scope. To change its group, use plan_assign_client with the workload's name as `client`.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "namespace/kind/name, or its analytics key (100::…)."},
                "window": window_schema(),
                "scope": scope_schema()
            }, "required": ["name"], "additionalProperties": false})
            },
            calls: |a| {
                s(a, "name").ok_or("`name` is required")?;
                Ok(vec![
                    ("devices".into(), "/api/v1/clients?lastSeen=false".into()),
                    ("workloads".into(), "/api/v1/kubernetes/workloads".into()),
                ])
            },
        },
        // REQ: CLU-014 (T15.2)
        Tool {
            name: "drill_report",
            description: "Read-only. Failover drills and their reports. Without an id: the newest drills from every node (when, which node, targets, status, coverage = followed / (followed + stuck), and counts). With an id: the full report: per device the verdict (followed: another node answered it after its first unanswered query; stuck: 3 or more unanswered and nothing elsewhere, so it has no working second DNS server; quiet: too little traffic to tell; elsewhere: not targeted), the unanswered queries, the time to failover, and whether it came back afterwards (returned) or stayed (sticky); plus queries per node and the median and p90 time to failover. Start a drill with plan_failover_drill. Needs analytics:read.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "id": {"type": "string", "description": "A drill's ID (default: list the newest)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Drills listed without an id (default 5)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(match s(a, "id") {
                    Some(id) => vec![("report".into(), format!("/api/v1/drills/{}", enc(&id)))],
                    None => vec![(
                        "drills".into(),
                        format!(
                            "/api/v1/drills?limit={}",
                            a.get("limit")
                                .and_then(Value::as_u64)
                                .unwrap_or(5)
                                .clamp(1, 50)
                        ),
                    )],
                })
            },
        },
        // REQ: UPS-014 (ADR-277)
        Tool {
            name: "failover_test_status",
            description: "Read-only. The failover test running on one node and the last five results that node kept in memory (newest first; a restart clears them). A running test has its group, the backups and the regular upstreams, the seconds left, who started it, how many names the backups have answered so far, and the probes that have come back with their verdict. A result has the verdict (passed: every probe passed; partly: some did; failed: none did; no_probes: probes were off or none came back), the probes (the backup, `ok` or the kind of failure: timeout, network, refused, servfail, bad_answer or other, and the milliseconds the node measured), and per upstream the change of its counters while the test ran. The verdict comes from the probes alone: a test the household's traffic did not reach has a verdict too. Start one with plan_failover_test. Needs analytics:read.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "node": {"type": "string", "description": "The node: local (default), or a node's ID, label, site, or pod name (cluster_status lists them)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                let node = s(a, "node").unwrap_or_else(|| "local".to_owned());
                Ok(vec![(
                    "failoverTest".into(),
                    format!("/api/v1/nodes/{}/failover-test", enc(&node)),
                )])
            },
        },
        // REQ: OBS-025 (T13.3)
        Tool {
            name: "identify_device",
            description: "Read-only. What kind of device an address is: a guess from its MAC vendor, the names it announces, and the domains it talks to, scored against TelltaleDNS's catalog (e.g. \"Roku player, likely\"), with the evidence (matched domains, vendor, name), a runner-up when close, and suggestedGroup when a group's device_classes asks for that kind. A device's configured kind wins (source override). Give an IP or a named device (one named only by its MAC is looked up where that MAC is recognized now; `client` says the address). For an IP it also says how that address is recognized now (`recognition`: the configured device and how, `identifiedBy`), and, with config:read (not restricted to a group), the MAC address a device there could be named by (`mac`, where it comes from in `macFrom`: neighbor, router or peer, `macShared` when the router reports it at several addresses and `macRandomized` for a made-up Wi-Fi address), or, when no MAC is offered though a router lists the address, why in `macWithheld`: router_stale, router_uncertain, unusable_mac, member_withheld or router_macs_off. Needs analytics:read.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "The device's IP, or its name."}
            }, "required": ["client"], "additionalProperties": false})
            },
            calls: |a| {
                let c = s(a, "client").ok_or("`client` is required")?;
                Ok(vec![(
                    "identity".into(),
                    format!("/api/v1/clients/{}/identity", enc(&c)),
                )])
            },
        },
        Tool {
            name: "latency_breakdown",
            description: "Read-only. Latency percentiles (p50/p90/p99/p99.9/max in ms) broken down by pipeline stage, upstream, client, or query type, for the current or previous hour. Find where time goes. With histogram: true, also the last hour's answers per latency bucket per minute (boundsUs, per path or per upstream when by is upstream), to see a tail's shape.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "by": {"type": "string", "enum": ["stage", "upstream", "client", "qtype"], "description": "Break down by."},
                "hour": {"type": "string", "enum": ["current", "previous"], "description": "Which hour (default current)."},
                "histogram": {"type": "boolean", "description": "Also the last hour's bucket counts per minute (OBS-030)."},
                "scope": scope_schema()
            }, "required": ["by"], "additionalProperties": false})
            },
            calls: |a| {
                if s(a, "by").is_none() {
                    return Err("`by` is required: stage, upstream, client, or qtype".into());
                }
                let mut calls = vec![(
                    "latency".into(),
                    query(
                        "/api/v1/stats/latency",
                        a,
                        &[("by", "by"), ("hour", "hour"), ("scope", "scope")],
                    ),
                )];
                // REQ: OBS-030 — the histogram over the last hour.
                if a.get("histogram").and_then(Value::as_bool) == Some(true) {
                    let by = if s(a, "by").as_deref() == Some("upstream") {
                        "upstream"
                    } else {
                        "path"
                    };
                    calls.push((
                        "histogram".into(),
                        format!(
                            "/api/v1/stats/latency/heatmap?from=-1h&step=minute&by={by}{}",
                            scope_q(a)
                        ),
                    ));
                }
                Ok(calls)
            },
        },
        Tool {
            name: "upstream_health",
            description: "Read-only. Every upstream resolver: health, circuit-breaker state, error counts, and latency percentiles. Answers 'is the upstream the problem?'.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("upstreams".into(), "/api/v1/upstreams".into())]),
        },
        Tool {
            name: "list_effectiveness",
            description: "Read-only. Filter lists: size, last update, errors, hits since start, unique names (only that list has them), and which lists overlap. Find dead, failing, or redundant lists. A list published in more than one place says `mirrors` and, once it has a copy, `servedFrom`: `role` primary or mirror, the `host`, and `fallback` when `url` didn't give it (`addressError` says why). Lists come by name, `total` of them; when an answer has `nextCursor`, call again with it as `cursor` until it has none. A list whose overlaps don't fit an answer says how many it left out (`overlapOmitted`). With `name`: that list alone with every overlap (`overlapTotal`, by the other list's name), each also with the other list's `entries`, so names / entries says how much of either is mentioned by the other; here `limit` and `cursor` page the overlaps. An overlap counts names that both lists mention at the same scope (exact, the name and its subdomains, or subdomains only), in block rules and @@ exceptions alike, whatever the lists' kind and mode: it is not what the other list blocks. Each share has the other list's `kind` and `mode`; a share with an allow or shadow list, or of names the other list excepts, is not coverage. A name the other list covers only through a parent domain isn't counted, so between block lists without exceptions it understates. Regex and modifier rules are never counted (they are in `entries`). Blocked services' own lists (svc-...) overlap too and have no row, so no `kind`, `mode` or `entries`. Which groups use a list is in get_config, so look before dropping one.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "One list, with all its overlaps."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Most lists (with name: most overlaps) in one answer (default 200; fewer when they don't fit)."},
                "cursor": {"type": "string", "description": "From the previous answer's nextCursor, with the same name."}
            }, "additionalProperties": false})
            },
            calls: |_| Ok(vec![("lists".into(), "/api/v1/lists".into())]),
        },
        // REQ: FLT-019, AGT-007 (ADR-331)
        Tool {
            name: "list_services",
            description: "Read-only. The services a group or schedule can block with one name (blocked_services): the built-in catalog and your own [[service]] definitions. Each row has `id`, `name`, `category`, `domainCount` and `source`: builtin, custom (your own), extended (a built-in with your domains added) or replaced (a built-in's ID that blocks your domains only, so catalog updates don't reach it). Rows come by `id`, `total` of them; when an answer has `nextCursor`, call again with it as `cursor`. With `id`: that service alone with its domains (each is blocked with everything under it), where `limit` and `cursor` page the domains. plan_set_service makes or changes a definition; get_config section groups shows which groups block a service.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "id": {"type": "string", "description": "One service, with its domains."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Most services (with id: most domains) in one answer (default 200)."},
                "cursor": {"type": "string", "description": "From the previous answer's nextCursor, with the same id."}
            }, "additionalProperties": false})
            },
            calls: |_| Ok(vec![("services".into(), "/api/v1/services".into())]),
        },
        Tool {
            name: "find_anomalies",
            description: "Read-only. Device anomalies with their evidence: rate spikes, heavy volume to one domain, behavior drift, beaconing (regular call-home patterns), NXDOMAIN storms, sweeps of private reverse names (reverse_sweep: a device looking up the names of many addresses on the local network), and machine-generated-looking (DGA) new domains, from every cluster node. Each has an id (for acknowledge_anomalies) and, once someone looked at it, who acknowledged it. A counted reverse_sweep may have stormMute: a mute of nxdomain_storm for that device, probably made for the sweep before it was its own kind, which doesn't cover it. A finding with kindDisabled: true is of a kind an administrator has since switched off on this node; it stays listed, and no new findings of that kind are raised. Alert-only; nothing is blocked automatically.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "since": {"type": "string", "description": "Findings since (relative like -7d, or RFC 3339). Default -7d."},
                "acknowledged": {"type": "boolean", "description": "false: only findings nobody acknowledged yet; true: only acknowledged ones. Default: both."},
                "muted": {"type": "boolean", "description": "true: include findings an anomaly mute matched (each has mutedBy, the mute's name). Default: left out, as they are from the badge and alerts."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                let mut path = query("/api/v1/analytics/anomalies", a, &[("since", "since")]);
                for key in ["acknowledged", "muted"] {
                    if let Some(v) = a.get(key).and_then(Value::as_bool) {
                        let sep = if path.contains('?') { '&' } else { '?' };
                        path = format!("{path}{sep}{key}={v}");
                    }
                }
                Ok(vec![("anomalies".into(), path)])
            },
        },
        // REQ: OBS-038 (ADR-161)
        Tool {
            name: "list_anomaly_mutes",
            description: "Read-only. The anomaly mutes: for which devices or groups which kinds of finding stop counting (still recorded and listed, with mutedBy), until when, and why. A mute is set with plan_set_anomaly_mute. Needs config:read.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| {
                Ok(vec![(
                    "anomalyMutes".into(),
                    "/api/v1/config/entries?kind=anomaly_mute".into(),
                )])
            },
        },
        // REQ: OBS-015 (ADR-104)
        Tool {
            name: "health",
            description: "Read-only. Is TelltaleDNS OK? One word for the whole cluster (healthy, degraded, or severe) and every reason, each with its node and where to look: upstreams down (severe when a whole upstream group is), nodes unreachable or not serving, replicas behind, lists failing, devices rate-limited, SERVFAIL rate, full disks. Start here when someone asks whether something is wrong.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("health".into(), "/api/v1/system/health".into())]),
        },
        // REQ: OBS-045 (ADR-225)
        Tool {
            name: "health_overview",
            description: "Read-only. Is everything OK, and if not, what and since when? The Service health overview in brief (at most 4 KB): the health level (healthy, degraded, or severe) and its reasons in one sentence, a problem that started and cleared within the range, five signals (resolution and latency over the last 5 minutes against the service-level objectives, nodes answering DNS by their own checks, upstreams serving, distinct clients), the nodes whose part of the read is missing and why, and the 10 newest changes (configuration applied, restarts, upstreams benched, ...), each as its kind, node, time, and English sentence. Every reason is a code with parameters and the same in English; upstreams are named, never addressed. Complements health (every reason), cluster_status, upstream_health, and compare_nodes.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "range": {"type": "string", "enum": ["1h", "6h", "24h", "7d"], "description": "Where an earlier problem and the changes are looked for (default 1h)."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                let range = s(a, "range").unwrap_or_else(|| "1h".into());
                if !["1h", "6h", "24h", "7d"].contains(&range.as_str()) {
                    return Err(format!("`range`: `{range}` isn't 1h, 6h, 24h, or 7d"));
                }
                Ok(vec![(
                    "overview".into(),
                    format!(
                        "/api/v1/health/overview?range={}&detail=summary{}",
                        enc(&range),
                        scope_q(a)
                    ),
                )])
            },
        },
        // REQ: OBS-018 (ADR-109)
        Tool {
            name: "shadow_lists",
            description: "Read-only. What would a list block if it were turned on? For each list in shadow mode (compiled and checked, never blocking): the queries it would have blocked since start, the devices, the names most often, and the last one. Use it to judge a new list before enforcing it (then plan_add_list or a config change to set mode = enforce).",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| {
                Ok(vec![(
                    "shadowLists".into(),
                    "/api/v1/analytics/shadow-lists".into(),
                )])
            },
        },
        Tool {
            name: "overblocking_suspects",
            description: "Read-only. Blocked names that look like over-blocking, best first: allowedAfterBlock counts devices that got the name answered within 10 minutes of a block (someone paused blocking or allowed it, the strongest sign); retryBursts counts devices asking 10+ times a minute while blocked (broken apps, but also ad libraries). With the lists that blocked them. Use it to find allowlist candidates or a list that's too aggressive.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "At most this many (default 50)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                let n = a.get("limit").and_then(Value::as_u64).unwrap_or(50);
                Ok(vec![(
                    "suspects".into(),
                    format!("/api/v1/analytics/overblocking?limit={n}"),
                )])
            },
        },
        // REQ: OBS-019 (ADR-108)
        Tool {
            name: "upstream_checks",
            description: "Read-only. Are the upstreams telling the truth? Per node and upstream: DNSSEC verdicts on its answers, the Extended DNS Error codes it returned (15 Blocked, 16 Censored, 17 Filtered mean it filters), and, when second opinions are on ([upstream_check] sample_every), how sampled answers compared with another upstream's: same, different addresses (CDNs do this; usually harmless), different response code, filtered (one side had addresses, the other none or 0.0.0.0), unanswered; plus the latest disagreements with both answers.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| {
                Ok(vec![(
                    "upstreamChecks".into(),
                    "/api/v1/analytics/upstream-checks".into(),
                )])
            },
        },
        // REQ: OBS-020 (ADR-107)
        Tool {
            name: "probe_status",
            description: "Read-only. Can clients actually reach DNS? Every node asks each of its own listeners a question through the listener's protocol (UDP, TCP, DoT, DoH, DoH3, DoQ), plus any extra targets such as a load balancer's address: per probe, whether the last one answered, how long it took, the error, failures in a row, and for TLS listeners the certificate's expiry (days left). Use it when devices say DNS is down but the server looks fine.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("probes".into(), "/api/v1/system/probes".into())]),
        },
        // REQ: OBS-010, API-016 (ADR-298, supersedes the "no MCP tool" sentence of ADR-292)
        Tool {
            name: "sink_status",
            description: "Read-only. Are the log and SIEM sinks delivering? Per sink and node: type, format, streams, whether it is on, events sent, dropped and failed since start, bytes waiting on disk, the last successful delivery (Unix time) and the last error (shown without addresses, URLs, file paths or credentials). Use it for 'is my collector getting events?'. Needs config:read and a permission that gives the operator role: config:read with ops:annotate is the least that works (an API token with config:read alone gets 403). Not for an API token restricted to a group.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("sinks".into(), "/api/v1/system/sinks".into())]),
        },
        // REQ: OPS-005, API-014, API-016 (ADR-298, supersedes the "No MCP tool yet" item of ADR-287;
        // named `settings_diff`, as the route, the CLI and the audit entry are, not `config_drift`)
        Tool {
            name: "settings_diff",
            description: "Read-only. How do the settings saved through the web UI or API differ from the config files? One row per stored setting that differs, by kind and name: added (the files have no such entry), override (the files have one and the stored one wins; `fields` names the fields that differ, never their values), hidden, stale_hidden or shadowed (the files win, so the stored row is not in effect); rows that are the same are left out unless includeSame (counts says how many there are). Also whether the node applies stored settings at all (`applied: false` means the comparison says nothing about what is in effect), reloadPending (the files changed since the node read them), notCompared and leftOut. At most 200 rows (entriesTruncated says when some were cut; counts is complete). Runs on a standalone node or the cluster's primary (a replica answers 409 naming the primary); one comparison at a time per node (503, try again). Needs config:read and a permission that gives the operator role: config:read with ops:annotate is the least that works. Not for an API token restricted to a group.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "kinds": {"type": "string", "description": "Only these kinds of setting, comma separated (client, record, forward, rule, upstream, upstream_group, list, service, group, schedule, ...); default all. A kind that can't be compared is a 400 that names the valid ones."},
                "includeSame": {"type": "boolean", "description": "Also list the rows that are the same as the files, after the differences (default false: counts has their number)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "comparison".into(),
                    query("/api/v1/settings/diff", a, &[("kinds", "kinds")]),
                )])
            },
        },
        // REQ: OBS-033 (ADR-133)
        Tool {
            name: "list_annotations",
            description: "Read-only. What changed, and when: change markers from every node, newest first. Configuration versions applied (seq, source: ui, api, agent, gitops, file, or cluster on a replica; actor when known), new builds, restarts (uncleanShutdown), list refreshes that changed the rules, rollout stages, maintenance, blocking paused or resumed, cache flushes, upstream circuit breakers, and the notes people and agents left (annotate). One change applied on four nodes is four markers with the same seq. Use it to line up a change with a graph ('did SERVFAILs start after the rollout?').",
            input_schema: || {
                json!({"type": "object", "properties": {
                "window": window_schema(),
                "kinds": {"type": "array", "items": {"type": "string", "enum": crate::annotations_api::KINDS}, "description": "Only these kinds (default all)."},
                "before": {"type": "string", "description": "Only markers before this time: nextBefore from the previous result, to page back."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "At most this many (default 50)."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                let from = s(a, "window").unwrap_or_else(|| "-24h".into());
                let mut path = format!(
                    "/api/v1/annotations?from={}&limit={}",
                    enc(&from),
                    limit(a, 50)
                );
                if let Some(kinds) = a.get("kinds").and_then(Value::as_array) {
                    let k: Vec<&str> = kinds.iter().filter_map(Value::as_str).collect();
                    if !k.is_empty() {
                        let _ = write!(path, "&kinds={}", enc(&k.join(",")));
                    }
                }
                if let Some(b) = s(a, "before") {
                    let _ = write!(path, "&before={}", enc(&b));
                }
                path.push_str(&scope_q(a));
                Ok(vec![("annotations".into(), path)])
            },
        },
        // REQ: OBS-021 (ADR-106)
        Tool {
            name: "cache_advice",
            description: "Read-only. Is each node's cache the right size? Per node: hit rate, memory used and its budget, the estimated extra hits a cache 25%, 50%, and 100% larger would have served (from a sample of evicted names), the peak memory used, and the advice: grow (with the max_bytes to try), shrink (it never filled), ok, or learning (too few lookups yet).",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("caches".into(), "/api/v1/cache/stats".into())]),
        },
        // REQ: OBS-016 (ADR-105)
        Tool {
            name: "slo_status",
            description: "Read-only. Is DNS meeting its service-level objectives? For availability (answers that aren't SERVFAIL) and latency (answers within the configured threshold): the target, the share of good answers and the error budget left over the window (30 days by default), burn rates over 5m, 30m, 1h, 6h, and 3d (1 = spending exactly the budget), and whether it burns fast enough to alert (fast, slow) or to look at soon (ticket). Covers every node.",
            input_schema: || json!({"type": "object", "properties": {"scope": scope_schema()}, "additionalProperties": false}),
            calls: |a| {
                Ok(vec![(
                    "slo".into(),
                    query("/api/v1/stats/slo", a, &[("scope", "scope")]),
                )])
            },
        },
        // REQ: OBS-027 (ADR-127)
        Tool {
            name: "slo_attribution",
            description: "Read-only. Shows who and what consumed the error budget of an objective (availability: SERVFAIL answers; latency: slow answers) over its window: the budget (allowed and spent), a timeline per node and hour or day, and the bad answers by client and by name (approximate top lists: each row's errorMax bounds the overcount), and by status, upstream (none: no upstream on the answer, such as one served from the cache), response code, and node (exact). coverage.partialNodes names nodes without client and name lists for part of the window. Use it after slo_status shows a budget burning.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "objective": {"type": "string", "enum": ["availability", "latency"], "description": "Which objective (default availability)."},
                "window": {"type": "string", "description": "Start of the window: relative like -7d or RFC 3339 (default: the objective's whole window, 30 days)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "description": "Rows per list (default 10)."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "attribution".into(),
                    query(
                        "/api/v1/stats/slo/attribution",
                        a,
                        &[
                            ("objective", "objective"),
                            ("window", "from"),
                            ("limit", "limit"),
                            ("scope", "scope"),
                        ],
                    ),
                )])
            },
        },
        // REQ: OBS-029 (ADR-129)
        Tool {
            name: "activity_heatmap",
            description: "Read-only. When things happen: queries per slot over a window, as parallel arrays (starts in Unix seconds UTC, values). kind network (the whole network, exact; grain hour back 400 days, or 15m or minute back 7 days), client (one device by IP address) or name (one domain name): hour grain, from each hour's top-100 list, so covered is false for hours where the key wasn't listed (unknown, not zero). measure blocked counts blocked queries (network and names). Use it to find bursts, polling devices, and daily rhythms. At most 10,080 values. A device recognized by client ID (DoT/DoH) is given by its name (kind client): its own hours, whatever addresses its queries came from.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "kind": {"type": "string", "enum": ["network", "client", "name"], "description": "What to count (default network)."},
                "key": {"type": "string", "description": "The device's IP address, or the name of a device recognized by client ID (client); or the domain name (name)."},
                "window": {"type": "string", "description": "Start: relative like -7d or RFC 3339 (default -7d)."},
                "grain": {"type": "string", "enum": ["hour", "15m", "minute"], "description": "Slot size (default hour; client and name: hour only)."},
                "measure": {"type": "string", "enum": ["queries", "blocked"], "description": "Default queries."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "heatmap".into(),
                    query(
                        "/api/v1/stats/heatmap",
                        a,
                        &[
                            ("kind", "kind"),
                            ("key", "key"),
                            ("window", "from"),
                            ("grain", "grain"),
                            ("measure", "measure"),
                            ("scope", "scope"),
                        ],
                    ),
                )])
            },
        },
        // REQ: OBS-032 (ADR-132)
        Tool {
            name: "query_flow",
            description: "Read-only. Where queries went: groups -> decision (status: cached, forwarded, blocked, ...) -> upstream -> response code, as nodes and links. Every link is an exact counter for that pair (no proportional split); a status whose count exceeds what leaves it has deadEnd answers (dropped queries get no response code). Network-wide from the time buckets (partial when some buckets predate the counts), or one device (client, its IP address) from the query log over at most the last 24 hours (truncated when the read stopped early; refused at privacy level 2+; a device recognized by client ID is refused with the reason, as the query log can't be read by such a name yet). Use it to see what share of a group's traffic is blocked, which upstream gives the SERVFAILs, or how one device's queries are answered.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "window": {"type": "string", "description": "Start: relative like -6h or RFC 3339 (default -1h; a device -24h)."},
                "client": {"type": "string", "description": "One device's IP address."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "flow".into(),
                    query(
                        "/api/v1/stats/flow",
                        a,
                        &[("window", "from"), ("client", "client"), ("scope", "scope")],
                    ),
                )])
            },
        },
        // REQ: OBS-034 (ADR-134)
        Tool {
            name: "device_timeline",
            description: "Read-only. One device's day (or any window up to 7 days) from the query log: a lane per registrable domain (the top lanes by queries, the rest in 'other') with queries, blocked, and slow answers per bin (24 bins by default here: hours over a day), every query and the p99 answer time (ms) per bin, and events: domains first contacted, anomaly findings, and blocked bursts (10+ blocked in a bin), plus the change markers. Use it to answer 'when did this start, and what else did the device do?'. Needs querylog:read; refused at privacy level 2, no domain names at level 1. A device recognized by client ID (DoT/DoH), given by its name, is refused with the reason (client_id_device_unsupported): the query log can't be read by such a name yet; its activity_heatmap and rhythm (get_client_profile) are its own.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "The device's IP address."},
                "window": {"type": "string", "description": "Start: relative like -24h or RFC 3339 (default -24h, at most 7 days)."},
                "lanes": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Domain lanes before 'other' (default 10 here)."},
                "bins": {"type": "integer", "minimum": 1, "maximum": 2016, "description": "Bins over the window (default 24)."}
            }, "required": ["client"], "additionalProperties": false})
            },
            calls: |a| {
                let c = s(a, "client").ok_or("`client` is required")?;
                let mut path = format!(
                    "/api/v1/clients/{}/timeline?bins={}&lanes={}",
                    enc(&c),
                    a.get("bins").and_then(Value::as_u64).unwrap_or(24),
                    a.get("lanes").and_then(Value::as_u64).unwrap_or(10)
                );
                if let Some(w) = s(a, "window") {
                    path = format!("{path}&from={}", enc(&w));
                }
                Ok(vec![("timeline".into(), path)])
            },
        },
        // REQ: OBS-028 (ADR-128)
        Tool {
            name: "compare_nodes",
            description: "Read-only. Every cluster node side by side over one window: answered count, q/s, SERVFAIL, slow, from-cache, and upstream-failure shares (percent, each with a Wilson 95 % interval), and p50/p99 from the latency histograms. findings names a node that deviates from the others (level odd: robust z >= 3 against the others' median and MAD, with three or more nodes), with oddSince when it started, and notes a node that only looks worse because it has the same bad count on a much smaller base (level note). level is odd | differs | note. With exactly two nodes that have a base for a metric, a difference by more than chance (non-overlapping intervals) is differs, with the same evidence and oddSince: differs is not a fault (clients pick their resolver, so two nodes see different clients); don't report it as a node problem. Use it to answer 'is something odd with that node?' before blaming one. Nodes only look alike when clients are split evenly between them, which a resolver can't control: a different mix of clients (a test page, one busy app) changes a node's shares while nothing is wrong with it. To see the answers behind a finding, search_queries with scope node:<nodeId> over the same window; for SERVFAIL and slow answers (slower than slowMs), slo_attribution with the same scope names the clients and names behind them. Nodes that didn't answer are in missingNodes; one node alone has nothing to compare.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "window": {"type": "string", "description": "Start: relative like -24h or RFC 3339 (default -24h; minute buckets up to 48 hours, hours beyond)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "compare".into(),
                    query("/api/v1/cluster/compare", a, &[("window", "from")]),
                )])
            },
        },
        Tool {
            name: "new_domains",
            description: "Read-only. Domains devices contacted for the first time, newest first, each with a DGA score (0 to 1: how machine-generated the name looks; 0.6 and up is suspicious). Optionally for one device.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "since": {"type": "string", "description": "First seen since (relative like -24h, or RFC 3339). Default -24h."},
                "client": {"type": "string", "description": "Only this device: its address, or the name of a device recognized by client ID (DoT/DoH). A client ID itself is refused (client_id_given)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "description": "At most this many (default 200)."}
            }, "additionalProperties": false})
            },
            calls: |a| {
                let mut path = query(
                    "/api/v1/analytics/new-domains",
                    a,
                    &[("since", "since"), ("client", "client")],
                );
                if let Some(n) = a.get("limit").and_then(Value::as_u64) {
                    let sep = if path.contains('?') { '&' } else { '?' };
                    path = format!("{path}{sep}limit={n}");
                }
                Ok(vec![("newDomains".into(), path)])
            },
        },
        Tool {
            name: "vqlog",
            description: "Read-only. Analytics over the query log in one query (a small, safe pipe language; never SQL). Examples: `from -24h | where status = blocked and group = kids | top 10 name`; `from -7d | where client = 192.168.1.20 | bucket 1h | stats count, p95(latency)`; `where name under roku.com | by client | stats count, distinct(name)`. Stages: from TIME [to TIME] (-24h, -7d, RFC 3339; default -24h); where FIELD OP VALUE [and ...] (fields name, client, group, status, qtype, rcode, upstream, proto, latency, upstream_latency; ops =, !=, in (a, b), not in (a, b); names also ~ glob, has, under; latencies >, >=, <, <= in ms); bucket 5m|1h|1d; by KEY, ... (name, domain, client, group, status, qtype, rcode, upstream, proto; at most 3); stats count, distinct(KEY), avg|min|max|p50|p90|p95|p99(latency|upstream_latency|answers|bytes); top N KEY; sort COLUMN [asc|desc]; limit N (<= 200). Returns a table, the query as understood, and its cost. Set estimateOnly to check the cost first. Needs the querylog:read scope; subject to the privacy level.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "query": {"type": "string", "description": "The vqlog query."},
                "estimateOnly": {"type": "boolean", "description": "Only parse and estimate how much it would read."}
            }, "required": ["query"], "additionalProperties": false})
            },
            calls: |a| {
                let q = s(a, "query").ok_or("`query` is required")?;
                let dry = a
                    .get("estimateOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok(vec![(
                    "result".into(),
                    format!("/api/v1/analytics/vqlog?q={}&dryRun={dry}", enc(&q)),
                )])
            },
        },
        // REQ: OBS-050 (ADR-320), AGT-004
        Tool {
            name: "traffic_changes",
            description: "Read-only. What caused a jump in traffic: for a stretch of 1 minute to 6 hours, the clients and names that added the most queries compared with the median of the four equal stretches just before, the answers by status (now and usual: tells a retry storm from real demand), and which earlier stretches could be used. Call it once, then again with client set to the client that rose most to get its names. usual and added are absent when there is nothing to compare with (the lists are then simply the busiest). Read the notes: nameCurrent (a name that is who holds the address now), truncated, coveredFromUnixSeconds, loggedPercent, missingNodes. For the changes made in the same window (configuration, restarts, list refreshes), use list_annotations. Needs querylog:read; at privacy level 1 there are no names, at 2 no clients (client is refused), at 3 or with the query log off it is unavailable.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "from": {"type": "string", "description": "Start of the stretch: relative like -2h or RFC 3339 (default: one hour before to)."},
                "to": {"type": "string", "description": "End of the stretch: relative or RFC 3339 (default now)."},
                "client": {"type": "string", "description": "Only this client's queries: a clients[].client value (an address, or namespace/kind/name)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Most clients and names (default 10)."},
                "scope": scope_schema()
            }, "additionalProperties": false})
            },
            calls: |a| {
                Ok(vec![(
                    "changes".into(),
                    query(
                        "/api/v1/analytics/changes",
                        a,
                        &[
                            ("from", "from"),
                            ("to", "to"),
                            ("client", "client"),
                            ("limit", "limit"),
                            ("scope", "scope"),
                        ],
                    ),
                )])
            },
        },
        Tool {
            name: "cluster_status",
            description: "Read-only. The cluster as this node sees it: members, roles, epochs, sync lag, versions, health checks, each node's machine (memory, CPU, disk, temperature: the latest sample and its warnings, not the hour of samples behind the web UI's trend lines), each node's maintenance window (until, reason, who), and the 20 newest events, plus, when older than those, a node's newest sync_failed (at most 5 such; eventsOmitted counts what is left out). Of `conflicts` (versions the cluster moved on without), the 5 newest, each naming at most 20 changed settings (conflictsOmitted, changedOmitted). On a standalone node it says so and still shows its machine.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| Ok(vec![("cluster".into(), "/api/v1/cluster".into())]),
        },
        // REQ: CLU-013 (T13.2)
        Tool {
            name: "rollout_status",
            description: "Read-only. Staged rollouts and pins: the stage (none, canary: a new version bakes on the canary nodes and the primary before everyone else gets it, waiting: no canary online, or pinned), the version baking and the time left, the canaries and what version each node runs, the guard's readings (SERVFAIL share before and during the bake, answers), whether the cluster is pinned (to which version, since when, by whom, why, and what the pin holds back), and the kept versions with what made each and its outcome. Pin or unpin with plan_pin_version and plan_unpin.",
            input_schema: || json!({"type": "object", "properties": {}, "additionalProperties": false}),
            calls: |_| {
                Ok(vec![
                    ("rollout".into(), "/api/v1/cluster/rollout".into()),
                    ("versions".into(), "/api/v1/cluster/versions".into()),
                ])
            },
        },
        Tool {
            name: "get_config",
            description: "Read-only. One section of the running configuration, as the API shows it (no secrets): groups, lists, devices (clients), upstreams, local names (records), authoritative zones (zones), or forwarded domains (forwards). Also returns system information. For groups, lists and upstreams it also returns `entries`: {kind, name, source} for each entry (at most 200; entriesTruncated and entriesTotal say when there are more), where source is file, added (made through the API or UI), override (replaces the file's entry) or hidden (a file entry left out, so not in the section's own list). Labels are the answering node's: after a failover they can differ from what a removal does, so read preview.after. They are not the items' own `source` (a list's URL, a forward's file or api). forwards shows plain suffix routes only, not their upstream group.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "section": {"type": "string", "enum": ["groups", "lists", "clients", "upstreams", "records", "zones", "forwards"], "description": "Which section."}
            }, "required": ["section"], "additionalProperties": false})
            },
            calls: |a| {
                let section = s(a, "section").ok_or("`section` is required")?;
                if ![
                    "groups",
                    "lists",
                    "clients",
                    "upstreams",
                    "records",
                    "zones",
                    "forwards",
                ]
                .contains(&section.as_str())
                {
                    return Err(format!("unknown section `{section}`"));
                }
                let mut calls = vec![(section.clone(), format!("/api/v1/{section}"))];
                // REQ: API-016 (ADR-271) — where each entry comes from: one read, folded in
                // `call_tool` (under the key `entries`).
                if let Some(path) = entries_path(&section) {
                    calls.push((ENTRIES_READ.into(), path));
                }
                calls.push(("system".into(), "/api/v1/system/info".into()));
                Ok(calls)
            },
        },
    ]
}

/// REQ: API-016 (ADR-271) — the label of `get_config`'s read of `config/entries`; the result
/// holds it as `entries`.
const ENTRIES_READ: &str = "configEntries";

/// The kinds of `config/entries` rows a `get_config` section shows, in the order they are listed.
fn entry_kinds(section: &str) -> &'static [&'static str] {
    match section {
        "groups" => &["group"],
        "lists" => &["list"],
        "upstreams" => &["upstream", "upstream_group"],
        _ => &[],
    }
}

/// The read of `config/entries` for a section: one kind asks for it, two take every row (one read,
/// one way to fail) and are cut to their kinds.
fn entries_path(section: &str) -> Option<String> {
    match entry_kinds(section) {
        [] => None,
        [one] => Some(format!("/api/v1/config/entries?kind={one}")),
        _ => Some("/api/v1/config/entries".to_owned()),
    }
}

/// REQ: API-016 (ADR-271) — `config/entries` rows cut to `{kind, name, source}` (no definition, no
/// credential), the section's kinds only, kinds in their listed order and each kind in the node's
/// own order.
fn fold_entries(kinds: &[&str], raw: &Value) -> Value {
    let rows = raw
        .get("items")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut slim: Vec<(usize, Value)> = rows
        .iter()
        .filter_map(|e| {
            let kind = e.get("kind").and_then(Value::as_str)?;
            let name = e.get("name").and_then(Value::as_str)?;
            let source = e.get("source").and_then(Value::as_str)?;
            let rank = kinds.iter().position(|k| *k == kind)?;
            Some((rank, json!({"kind": kind, "name": name, "source": source})))
        })
        .collect();
    slim.sort_by_key(|(rank, _)| *rank);
    Value::Array(slim.into_iter().map(|(_, row)| row).collect())
}

/// REQ: API-016, AGT-009 (ADR-271) — `entries` holds at most [`MAX_ROWS`] rows, as the rows of a
/// section do: without a bound, a large configuration filled the 32 KiB an answer holds with the
/// entries (they are read first) and the section and the system information fell off the end.
/// Returns the rows and, when some were left out, how many there were.
fn cap_entries(rows: Value) -> (Value, Option<usize>) {
    let cap = usize::try_from(MAX_ROWS).unwrap_or(usize::MAX);
    match rows {
        Value::Array(mut all) if all.len() > cap => {
            let total = all.len();
            all.truncate(cap);
            (Value::Array(all), Some(total))
        }
        other => (other, None),
    }
}

/// REQ: API-016, AGT-009 (ADR-298) — what `settings_diff` keeps free in the answer's 32 KiB for what
/// the fold adds around the comparison (the tool's key, `missingNodes`, `entriesTruncated`,
/// `entriesTotal`).
const DIFF_RESERVE: usize = 1024;

/// REQ: API-016, AGT-009 (ADR-298) — folds the comparison a `settings_diff` call read so that the
/// answer is never cut: the rows that are the same leave (unless `include_same`, when they come
/// after the differences), and rows are kept, in order, while the whole answer fits in
/// [`MAX_BYTES`] (and at most [`MAX_ROWS`]). The answer's JSON text is cut at [`MAX_BYTES`] by
/// [`capped`], and its keys are sorted, so what comes after `entries` (`truncated`, `reloadPending`,
/// `notCompared`, `leftOut`) is what a cut would lose first: the room is measured with those in,
/// and rows are left out instead (`entriesTruncated`, `entriesTotal`). A very long `leftOut` gives
/// way too (`leftOutTotal`), so the rest of the answer can't fill it. An answer without `entries`
/// (a refusal) is left as it is.
fn fold_settings_diff(comparison: &mut Value, include_same: bool) {
    let Some(map) = comparison.as_object_mut() else {
        return;
    };
    let Some(Value::Array(rows)) = map.remove("entries") else {
        return;
    };
    let (mut rows, same): (Vec<Value>, Vec<Value>) = rows
        .into_iter()
        .partition(|r| r.get("state").and_then(Value::as_str) != Some("same"));
    if include_same {
        rows.extend(same);
    }
    let total = rows.len();
    map.insert("entries".into(), Value::Array(Vec::new()));
    // What the answer says besides the rows is bounded too: `leftOut` (one row per stored entry the
    // merge leaves out) gives way, from its end, until the rest takes at most half the answer. One
    // pass: the answer without those rows is measured once, then each row once.
    let size = |v: &Value| serde_json::to_string(v).map_or(0, |t| t.len());
    let left_out = comparison
        .get_mut("leftOut")
        .and_then(Value::as_array_mut)
        .map(std::mem::take);
    let mut left_out_cut = None;
    if let Some(mut listed) = left_out {
        let mut used = size(comparison);
        let total = listed.len();
        let mut keep = 0;
        for r in &listed {
            // The row's text and the comma before it.
            let need = size(r).saturating_add(1);
            if used.saturating_add(need) > MAX_BYTES / 2 {
                break;
            }
            used += need;
            keep += 1;
        }
        listed.truncate(keep);
        if keep < total {
            left_out_cut = Some(total);
        }
        if let Some(Value::Array(l)) = comparison.get_mut("leftOut") {
            *l = listed;
        }
    }
    let mut room = MAX_BYTES
        .saturating_sub(DIFF_RESERVE)
        .saturating_sub(size(comparison));
    let cap = usize::try_from(MAX_ROWS).unwrap_or(usize::MAX);
    let mut kept = Vec::new();
    for row in rows {
        // The row's text and the comma before it.
        let need = serde_json::to_string(&row).map_or(usize::MAX, |t| t.len().saturating_add(1));
        if kept.len() >= cap || need > room {
            break;
        }
        room -= need;
        kept.push(row);
    }
    let cut = kept.len() < total;
    if let Some(map) = comparison.as_object_mut() {
        map.insert("entries".into(), Value::Array(kept));
        if cut {
            map.insert("entriesTruncated".into(), json!(true));
            map.insert("entriesTotal".into(), json!(total));
        }
        if let Some(n) = left_out_cut {
            map.insert("leftOutTotal".into(), json!(n));
        }
    }
}

/// REQ: AGT-007 (T7.1) — what a write tool does: one REST write.
#[derive(Debug, Clone)]
pub struct Write {
    /// `PUT`, `DELETE`, or `POST`.
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
    /// One sentence for the plan and the approver.
    pub summary: String,
    /// Fill in the fields the agent left out from what's there now: a `config/entries` kind
    /// (`group`, `upstream`, `upstream_group`, `list`) or `client`, with the name.
    pub merge: Option<(&'static str, String)>,
}

/// How a write tool takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Stores a plan (dry run); `apply_plan` makes the change.
    Plan,
    /// Changes at once (low-risk operations, still audited).
    Immediate,
}

/// One write tool and the REST write behind it.
#[derive(Debug)]
pub struct WriteTool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: fn() -> Value,
    pub effect: Effect,
    /// Whether applying it can take something away (MCP `destructiveHint`).
    pub destructive: bool,
    pub write: fn(&Value) -> Result<Write, String>,
}

fn reason_schema() -> Value {
    json!({"type": "string", "description": "Why (required): goes into the audit log and is shown to whoever approves the plan."})
}

fn need(args: &Value, k: &str) -> Result<String, String> {
    s(args, k).ok_or_else(|| format!("`{k}` is required"))
}

/// `forSecs` of a failover tool: 60 when left out, else a whole number of seconds (the route checks
/// the range). Anything else is refused by name, not quietly taken for 60.
fn for_secs(args: &Value) -> Result<u64, String> {
    match args.get("forSecs") {
        None | Some(Value::Null) => Ok(60),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "`forSecs`: a whole number of seconds, 15 to 300".to_owned()),
    }
}

fn strings(args: &Value, k: &str) -> Vec<String> {
    args.get(k)
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(Value::as_str)
                .map(|x| x.trim().to_owned())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The fields of `args` named in `keys`, as a JSON object (absent ones left out).
fn pick(args: &Value, keys: &[(&str, &str)]) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    for (arg, field) in keys {
        if let Some(v) = args.get(*arg).filter(|v| !v.is_null()) {
            m.insert((*field).to_owned(), v.clone());
        }
    }
    m
}

/// A quick rule's ID for an agent's block or allow: one per action and domain.
fn rule_id(action: &str, domain: &str) -> String {
    let d: String = domain
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let mut id = format!("agent-{action}-{d}");
    id.truncate(64);
    id
}

fn rule(action: &'static str, a: &Value) -> Result<Write, String> {
    let domain = need(a, "domain")?;
    let mut body = pick(
        a,
        &[
            ("devices", "devices"),
            ("groups", "groups"),
            ("forMinutes", "forMinutes"),
        ],
    );
    body.insert("action".into(), action.into());
    body.insert("domain".into(), domain.clone().into());
    if let Some(r) = s(a, "reason") {
        body.insert("note".into(), r.into());
    }
    let who = match (strings(a, "devices"), strings(a, "groups")) {
        (d, g) if d.is_empty() && g.is_empty() => "everyone".to_owned(),
        (d, g) => [d, g].concat().join(", "),
    };
    let until = a
        .get("forMinutes")
        .and_then(Value::as_u64)
        .map_or_else(String::new, |m| format!(" for {m} minutes"));
    Ok(Write {
        method: "PUT",
        path: format!("/api/v1/rules/{}", enc(&rule_id(action, &domain))),
        body: Some(Value::Object(body)),
        summary: format!(
            "{} {domain} (and its subdomains) for {who}{until}",
            if action == "block" { "Block" } else { "Allow" }
        ),
        merge: None,
    })
}

fn rule_schema(what: &str) -> Value {
    json!({"type": "object", "properties": {
        "domain": {"type": "string", "description": format!("The domain to {what}; its subdomains are included.")},
        "devices": {"type": "array", "items": {"type": "string"}, "description": "Only for these devices: names of configured devices, IPs, or CIDRs. A name from a query's clientName that no configured device has (what a router or mDNS calls an address) is refused: use the address. A clientName whose row has byClientId true is a configured device that has a client ID: it works here, and is the right choice for it (the row's client is then an address that many devices may share). A Kubernetes pod (`namespace/kind/name`) changes address with every restart: use `groups` with the group an operator placed it in instead."},
        "groups": {"type": "array", "items": {"type": "string"}, "description": "Only for these groups. With neither devices nor groups: everyone."},
        "forMinutes": {"type": "integer", "minimum": 1, "description": "Stop after this many minutes (default: until removed)."},
        "reason": reason_schema()
    }, "required": ["domain", "reason"], "additionalProperties": false})
}

/// REQ: API-016 (ADR-271) — one `DELETE` of one managed entry: its name stays in one path
/// segment, and the summary names it (never an address).
fn remove(a: &Value, segment: &str, arg: &str, what: &str) -> Result<Write, String> {
    let name = need(a, arg)?;
    Ok(Write {
        method: "DELETE",
        path: format!("/api/v1/{segment}/{}", enc(&name)),
        body: None,
        summary: format!("{what} {name}"),
        merge: None,
    })
}

fn remove_schema(arg: &str, described: &str) -> Value {
    let mut props = serde_json::Map::new();
    props.insert(
        arg.to_owned(),
        json!({"type": "string", "description": described}),
    );
    props.insert("reason".into(), reason_schema());
    json!({"type": "object", "properties": props, "required": [arg, "reason"], "additionalProperties": false})
}

/// REQ: API-016 (ADR-271) — what a removal does, by where the entry comes from: one text for the
/// five tools whose entries can be in a config file.
macro_rules! by_source {
    () => {
        "By source (get_config entries): added is deleted, override goes back to the file's entry, file is hidden (the file is not edited), hidden is brought back, so the same removal again undoes it. preview.after non-null: the entry stays."
    };
}

/// The write catalog (`spec/13` §3.2). Plans first, then the immediate operations.
#[allow(clippy::too_many_lines)] // one entry per tool: the catalog
pub fn write_tools() -> Vec<WriteTool> {
    vec![
        WriteTool {
            name: "plan_block_domain",
            description: "Plans a change (nothing changes until apply_plan). A quick rule that blocks a domain and its subdomains, for everyone or for some devices or groups, optionally for a while. Returns a planId and a preview (what changes, how many recent queries it affects). Needs the config:write:rules scope.",
            input_schema: || rule_schema("block"),
            effect: Effect::Plan,
            destructive: false,
            write: |a| rule("block", a),
        },
        WriteTool {
            name: "plan_allow_domain",
            description: "Plans a change (nothing changes until apply_plan). A quick rule that allows a domain and its subdomains (it wins over every list), for everyone or for some devices or groups, optionally for a while. Returns a planId and a preview. Needs the config:write:rules scope.",
            input_schema: || rule_schema("allow"),
            effect: Effect::Plan,
            destructive: false,
            write: |a| rule("allow", a),
        },
        WriteTool {
            name: "plan_rename_client",
            description: "Plans a change (nothing changes until apply_plan). Renames a named device; its addresses and groups stay. Past queries show the new name too. Needs the config:write:clients scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "The device's current name."},
                "newName": {"type": "string", "description": "The new name."},
                "reason": reason_schema()
            }, "required": ["client", "newName", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let client = need(a, "client")?;
                let new = need(a, "newName")?;
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/clients/{}", enc(&client)),
                    body: Some(json!({"name": new})),
                    summary: format!("Rename the device {client} to {new}"),
                    merge: Some(("client", client)),
                })
            },
        },
        WriteTool {
            name: "plan_assign_client",
            description: "Plans a change (nothing changes until apply_plan). Names a device and puts it in groups (highest priority first), or changes a named device's groups or addresses. For a new device give `match` (its IPs, CIDRs, MACs, or id:<client-id>); an IP as `client` is enough. A MAC in `match` keeps recognizing the device when its address changes (identify_device's recognition.mac, when macShared is false); give it without the IP, which would name whoever gets that address next. A Kubernetes workload (namespace/kind/name, from list_workloads) keeps its name: this puts it in the first group with a [[kubernetes.map]] rule (a pod or namespace label still wins). Needs the config:write:clients scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "The device's name (new or existing), an IP, or a Kubernetes workload (namespace/kind/name)."},
                "groups": {"type": "array", "items": {"type": "string"}, "description": "Its groups, highest priority first."},
                "match": {"type": "array", "items": {"type": "string"}, "description": "How to recognize it (default: what it has now, or the IP given as client)."},
                "kind": {"type": "string", "description": "What kind of device it is (camera, tv, streaming, plug, ... or unknown to stop guessing): wins over identify_device's guess."},
                "reason": reason_schema()
            }, "required": ["client", "groups", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let client = need(a, "client")?;
                let groups = strings(a, "groups");
                if groups.is_empty() {
                    return Err("`groups` is required (at least one)".into());
                }
                // REQ: FLT-017 — a workload's group is a map rule for exactly it.
                let parts: Vec<&str> = client.split('/').collect();
                if parts.len() == 3
                    && parts.iter().all(|p| {
                        !p.is_empty()
                            && p.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
                    })
                {
                    return Ok(Write {
                        method: "PUT",
                        path: format!("/api/v1/kubernetes/map/{client}"),
                        body: Some(json!({"group": groups[0]})),
                        summary: format!("Put the Kubernetes workload {client} in {}", groups[0]),
                        merge: None,
                    });
                }
                let body = pick(
                    a,
                    &[("groups", "groups"), ("match", "match"), ("kind", "kind")],
                );
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/clients/{}", enc(&client)),
                    body: Some(Value::Object(body)),
                    summary: format!("Put the device {client} in {}", groups.join(", ")),
                    merge: Some(("client", client)),
                })
            },
        },
        // REQ: CLU-014 (T15.2)
        WriteTool {
            name: "plan_failover_drill",
            description: "Plans a change (nothing changes until apply_plan). A failover drill: for 15 to 300 seconds (default 60) one node stops answering the targets (everyone, a group, or some devices) while the other nodes keep serving, so devices with a working second DNS server switch to it. About a minute after it ends, drill_report says who followed, how fast, and who was stuck. The preview lists every precondition (another node ready and answering, no drill in the last 10 minutes, no rollout baking or pin, health not severe), the baseline (devices that used the node in the last hour), and the devices it would stop answering. Devices without a working second server lose DNS for the drill's length: start with one device for 30 seconds. Needs the ops:drill scope, which no token has by default.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "node": {"type": "string", "description": "The node to drill: local (default), or a node's ID, label, site, or pod name (cluster_status lists them)."},
                "forSecs": {"type": "integer", "minimum": 15, "maximum": 300, "description": "How long (default 60)."},
                "group": {"type": "string", "description": "Drill one group's devices."},
                "clients": {"type": "array", "items": {"type": "string"}, "description": "Drill these devices (addresses, names, or Kubernetes workloads). With neither group nor clients: everyone."},
                "mode": {"type": "string", "enum": ["drop", "refused"], "description": "drop (default): no answer at all, like a dead server. refused: REFUSED at once, faster, but some devices don't try their next server on it."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let node = s(a, "node").unwrap_or_else(|| "local".to_owned());
                let reason = need(a, "reason")?;
                let clients = strings(a, "clients");
                let (targets, who) = match (s(a, "group"), clients.is_empty()) {
                    (Some(_), false) => return Err("give `group` or `clients`, not both".into()),
                    (Some(g), true) => (json!({"group": g}), format!("group {g}")),
                    (None, false) => (json!({"clients": clients}), clients.join(", ")),
                    (None, true) => (json!("all"), "everyone".to_owned()),
                };
                let secs = for_secs(a)?;
                let mut body = json!({"forSecs": secs, "targets": targets, "reason": reason});
                if let Some(m) = s(a, "mode") {
                    if m != "drop" && m != "refused" {
                        return Err("`mode`: drop or refused".into());
                    }
                    body["mode"] = m.into();
                }
                Ok(Write {
                    method: "POST",
                    path: format!("/api/v1/nodes/{}/drill", enc(&node)),
                    body: Some(body),
                    summary: format!("Failover drill on {node} for {secs} s: stop answering {who}"),
                    merge: None,
                })
            },
        },
        // REQ: UPS-014 (ADR-277)
        WriteTool {
            name: "plan_failover_test",
            description: "Plans a change (nothing changes until apply_plan). A failover test of one upstream group (it needs backup upstreams) on one node: for 15 to 300 seconds (default 60) the group asks its backups first and its regular upstreams only when a backup is slow or fails, so the names that node looks up through the group go to the backups meanwhile (the answers it gives are cached as usual). Unless `probes` is false, the node also sends up to 6 lookups of made-up names under example.com straight to the backups, the first at the start and the rest spread over the time, and judges the answers (NOERROR and NXDOMAIN pass); failover_test_status then says the verdict: passed, partly, failed, or no_probes. With `probesOnly` it sends only those lookups: no group changes its order and no household name moves, so it is also allowed while the node is in maintenance. The preview lists every precondition (the node is not in maintenance (unless `probesOnly`), no test runs on it, no regular upstream of the group has an open circuit breaker, a backup has a closed one) and says what will be sent. Nothing is saved to the configuration; the test ends by itself, when the node enters maintenance, or when upstream, group, route or listener settings change anywhere in the cluster. Needs the ops:failover_test permission, which no API token has by default and only an admin's API token can hold.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "node": {"type": "string", "description": "The node to test: local (default), or a node's ID, label, site, or pod name (cluster_status lists them)."},
                "group": {"type": "string", "description": "The upstream group (it needs backup upstreams)."},
                "forSecs": {"type": "integer", "minimum": 15, "maximum": 300, "description": "How long (default 60)."},
                "probes": {"type": "boolean", "description": "Send the lookups of made-up names straight to the backups and judge them (default true)."},
                "probesOnly": {"type": "boolean", "description": "Send only those lookups: no group changes its order and no household name moves (default false)."},
                "reason": reason_schema()
            }, "required": ["group", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let node = s(a, "node").unwrap_or_else(|| "local".to_owned());
                let group = need(a, "group")?;
                let reason = need(a, "reason")?;
                let secs = for_secs(a)?;
                let mut body = json!({"group": group, "forSecs": secs, "reason": reason});
                for key in ["probes", "probesOnly"] {
                    match a.get(key) {
                        None | Some(Value::Null) => {}
                        Some(Value::Bool(b)) => body[key] = (*b).into(),
                        Some(_) => return Err(format!("`{key}`: true or false")),
                    }
                }
                let only = body["probesOnly"] == true;
                let summary = if only {
                    format!(
                        "Failover probes of group {group} on {node}: lookups of made-up names go straight to its backups for up to {secs} s; no household name moves"
                    )
                } else {
                    format!(
                        "Failover test of group {group} on {node} for {secs} s: the group asks its backups first"
                    )
                };
                Ok(Write {
                    method: "POST",
                    path: format!("/api/v1/nodes/{}/failover-test", enc(&node)),
                    body: Some(body),
                    summary,
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_set_local_name",
            description: "Plans a change (nothing changes until apply_plan). Answers a name on the local network with your own records (A, AAAA, CNAME, TXT, ...), e.g. nas.home.arpa → 192.168.1.10. Replaces that name's records. Needs the config:write:records scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The full name, e.g. nas.home.arpa."},
                "records": {"type": "array", "items": {"type": "object", "properties": {
                    "type": {"type": "string", "description": "A, AAAA, CNAME, TXT, MX, SRV, PTR."},
                    "value": {"type": "string", "description": "The answer, e.g. 192.168.1.10."},
                    "ttl": {"type": "integer", "description": "Seconds (optional)."}
                }, "required": ["type", "value"]}, "description": "The records."},
                "reason": reason_schema()
            }, "required": ["name", "records", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let records = a
                    .get("records")
                    .cloned()
                    .filter(Value::is_array)
                    .ok_or("`records` is required")?;
                let n = records.as_array().map_or(0, Vec::len);
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/records/{}", enc(&name)),
                    body: Some(json!({"records": records})),
                    summary: format!("Answer {name} with {n} record(s) of your own"),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_remove_local_name",
            description: "Plans a change (nothing changes until apply_plan). Removes a local name made through the API or UI; the name is then resolved normally. Needs the config:write:records scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The full name."},
                "reason": reason_schema()
            }, "required": ["name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let name = need(a, "name")?;
                Ok(Write {
                    method: "DELETE",
                    path: format!("/api/v1/records/{}", enc(&name)),
                    body: None,
                    summary: format!("Stop answering {name} locally"),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_forward_domain",
            description: "Plans a change (nothing changes until apply_plan). Sends every question under a domain to other DNS servers (a work network, your router), e.g. corp.example → 10.0.0.53. Servers are IPs (plain DNS) or tls://, https:// addresses. With stub=true the servers are the zone's own authoritative servers (IPs): they're asked iteratively and the delegations they give to other servers are followed (a BIND stub zone). Needs the config:write:forwards scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "domain": {"type": "string", "description": "The domain, e.g. corp.example."},
                "servers": {"type": "array", "items": {"type": "string"}, "description": "The servers, tried in order."},
                "stub": {"type": "boolean", "description": "A stub zone: the servers are authoritative only (IPs), asked iteratively, delegations followed. Default false."},
                "reason": reason_schema()
            }, "required": ["domain", "servers", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let domain = need(a, "domain")?;
                let servers = strings(a, "servers");
                if servers.is_empty() {
                    return Err("`servers` is required (at least one)".into());
                }
                // REQ: DNS-022
                let stub = a.get("stub").and_then(Value::as_bool).unwrap_or(false);
                let how = if stub { " (stub zone)" } else { "" };
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/forwards/{}", enc(&domain)),
                    body: Some(json!({"servers": servers, "stub": stub})),
                    // REQ: API-002, FLT-004 (ADR-261) — the summary is shown to everyone who reads
                    // the plans: the servers' addresses without a token or a password in them.
                    summary: format!(
                        "Send questions under {domain} to {}{how}",
                        servers
                            .iter()
                            .map(|s| crate::secret_fields::hide_url_credentials(s))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_add_list",
            description: "Plans a change (nothing changes until apply_plan). Adds (or replaces) a filter list: a URL to download (hosts, domains, or Adblock syntax) or inline rules; block or allow. Every group that uses all lists picks it up. Needs the config:write:lists scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "An ID: lowercase letters, digits, - and _."},
                "url": {"type": "string", "description": "Where to download it (https)."},
                "mirrors": {"type": "array", "items": {"type": "string"}, "maxItems": 4, "description": "Other https addresses of the same list, tried when url fails. Leave out for TelltaleDNS's own mirrors (HaGeZi's lists); [] for none."},
                "rules": {"type": "array", "items": {"type": "string"}, "description": "Or inline rules, one per item."},
                "kind": {"type": "string", "enum": ["block", "allow"], "description": "Default block."},
                "enabled": {"type": "boolean", "description": "Default true."},
                "reason": reason_schema()
            }, "required": ["name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let body = pick(
                    a,
                    &[
                        ("url", "url"),
                        ("mirrors", "mirrors"),
                        ("rules", "rules"),
                        ("kind", "kind"),
                        ("enabled", "enabled"),
                    ],
                );
                if !body.contains_key("url") && !body.contains_key("rules") {
                    return Err("give `url` or `rules`".into());
                }
                // REQ: API-002, FLT-004 (ADR-261) — as the forward's summary, above.
                let mut from = s(a, "url").map_or_else(
                    || "inline rules".into(),
                    |u| crate::secret_fields::hide_url_credentials(&u),
                );
                // REQ: FLT-020 — a mirror changes what gets blocked as `url` does.
                if let Some(m) = a.get("mirrors").and_then(Value::as_array) {
                    let m: Vec<String> = m
                        .iter()
                        .filter_map(Value::as_str)
                        .map(crate::secret_fields::hide_url_credentials)
                        .collect();
                    let m = if m.is_empty() {
                        "none".to_owned()
                    } else {
                        m.join(", ")
                    };
                    from = format!("{from}; mirrors: {m}");
                }
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/lists/{}", enc(&name)),
                    body: Some(Value::Object(body)),
                    summary: format!(
                        "Add the {} list {name} ({from})",
                        s(a, "kind").unwrap_or_else(|| "block".into())
                    ),
                    merge: None,
                })
            },
        },
        // REQ: FLT-010, AGT-007 (T9.7) — schedules, as plans.
        WriteTool {
            name: "plan_set_schedule",
            description: "Plans a change (nothing changes until apply_plan). Makes or changes a weekly schedule: during its windows it blocks everything (block_all, a bedtime), applies extra lists (enable_lists), or blocks services (block_services). Groups follow a schedule once it's in their schedules (plan_update_group). Needs config:write:groups.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The schedule."},
                "action": {"type": "string", "enum": ["block_all", "enable_lists", "block_services"], "description": "What happens during the windows."},
                "windows": {"type": "array", "items": {"type": "object", "properties": {
                    "days": {"type": "array", "items": {"type": "string"}, "description": "mon..sun, or weekdays, weekends, daily."},
                    "start": {"type": "string", "description": "HH:MM, 24-hour, local time."},
                    "end": {"type": "string", "description": "HH:MM; at or before start runs past midnight."}
                }, "required": ["days", "start", "end"], "additionalProperties": false}, "description": "When it's on."},
                "lists": {"type": "array", "items": {"type": "string"}, "description": "enable_lists: the lists."},
                "services": {"type": "array", "items": {"type": "string"}, "description": "block_services: service IDs (list_services)."},
                "tz": {"type": "string", "description": "IANA time zone, e.g. America/New_York (default: the node's)."},
                "reason": reason_schema()
            }, "required": ["name", "action", "windows", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let mut body = pick(
                    a,
                    &[
                        ("action", "action"),
                        ("lists", "lists"),
                        ("services", "services"),
                        ("tz", "tz"),
                        ("windows", "window"),
                    ],
                );
                let action = body
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if body
                    .get("window")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
                {
                    return Err("`windows`: at least one".into());
                }
                body.retain(|_, v| !v.is_null());
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/schedules/{}", enc(&name)),
                    summary: format!("Set the schedule {name} ({action})"),
                    body: Some(Value::Object(body)),
                    merge: Some(("schedule", name)),
                })
            },
        },
        // REQ: FLT-019, AGT-007 (ADR-331) — blocked service definitions, as plans.
        WriteTool {
            name: "plan_set_service",
            description: "Plans a change (nothing changes until apply_plan). Makes or changes a blocked service: a named set of domains that groups and schedules block with its ID. A new ID is a service of your own; a built-in's ID (`tiktok`) adds these domains to it, or with `replace: true` blocks these only (narrowing what the built-in blocks, and missing its later updates). Each rule is a domain or `||domain^`, blocked with everything under it. `rules`, when given, is the whole list of your definition, not an addition to it (list_services shows the current domains); fields left out keep their current values. Block it with plan_update_group (blockedServices) or plan_set_schedule. Set the first one only once every node runs a version that has it: an older node refuses it (the plan's warnings name such nodes). Needs config:write:lists (and config:read to read the current definition).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "id": {"type": "string", "description": "1-32 lowercase letters, digits, `-` or `_`."},
                "name": {"type": "string", "description": "What it is called (up to 64 characters)."},
                "category": {"type": "string", "description": "social, video, gaming, ... (default other)."},
                "rules": {"type": "array", "items": {"type": "string"}, "description": "Domains: example.com or ||example.com^. The whole list."},
                "replace": {"type": "boolean", "description": "For a built-in's ID: block these domains only."},
                "reason": reason_schema()
            }, "required": ["id", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let id = need(a, "id")?;
                let body = pick(
                    a,
                    &[
                        ("name", "name"),
                        ("category", "category"),
                        ("rules", "rules"),
                        ("replace", "replace"),
                    ],
                );
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/services/{}", enc(&id)),
                    summary: format!("Set the blocked service {id}"),
                    body: Some(Value::Object(body)),
                    merge: Some(("service", id)),
                })
            },
        },
        WriteTool {
            name: "plan_remove_service",
            description: concat!(
                "Plans a change (nothing changes until apply_plan). Removes a service definition; a service of your own that a group or schedule still names is refused, and a built-in's ID then blocks what the catalog says again. ",
                by_source!(),
                " Needs config:write:lists."
            ),
            input_schema: || remove_schema("id", "The service's ID (list_services)."),
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "services", "id", "Remove the service definition"),
        },
        // REQ: OBS-038, AGT-007 (ADR-161) — anomaly mutes, as plans.
        WriteTool {
            name: "plan_set_anomaly_mute",
            description: "Plans a change (nothing changes until apply_plan). Mutes kinds of device anomaly finding for named devices and/or groups, for good or until a date: the finding is still recorded and listed (find_anomalies with muted=true shows it, with the mute's name), but no longer counts in the sidebar badge, the `anomaly` alert rule, the health level or telltale_anomalies_total (telltale_anomalies_muted_total counts it). The same kind still counts for every other device. Use it for a known harmless pattern (a TV's hourly reverse-DNS sweep: reverse_sweep), not to silence something unexplained: give `note` and prefer `expires`. Shared by the cluster. There is no mute for everyone, and a MAC address isn't accepted (use the device's name or IP). Needs config:write:anomalies.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The mute's name (1 to 64 characters)."},
                "devices": {"type": "array", "items": {"type": "string"}, "description": "Device names (from list_devices), IPs or CIDRs."},
                "groups": {"type": "array", "items": {"type": "string"}, "description": "Groups: their networks and the devices that name them."},
                "kinds": {"type": "array", "items": {"type": "string", "enum": ["rate_spike", "domain_volume", "drift", "beacon", "nxdomain_storm", "dga", "chatty_loop", "reverse_sweep"]}, "description": "The kinds of finding to mute (at least one). nxdomain_storm doesn't cover reverse_sweep."},
                "expires": {"type": "string", "description": "When it stops applying (RFC 3339, e.g. 2026-12-31T00:00:00Z). Default: never."},
                "note": {"type": "string", "description": "Why (up to 200 characters), shown with each muted finding."},
                "reason": reason_schema()
            }, "required": ["name", "kinds", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let mut body = pick(
                    a,
                    &[
                        ("devices", "devices"),
                        ("groups", "groups"),
                        ("kinds", "kinds"),
                        ("expires", "expires"),
                        ("note", "note"),
                    ],
                );
                let has = |k: &str| {
                    body.get(k)
                        .and_then(Value::as_array)
                        .is_some_and(|v| !v.is_empty())
                };
                if !has("devices") && !has("groups") {
                    return Err("give at least one of `devices` and `groups`".into());
                }
                if !has("kinds") {
                    return Err("`kinds`: at least one".into());
                }
                body.retain(|_, v| !v.is_null());
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/anomaly-mutes/{}", enc(&name)),
                    summary: format!("Mute anomaly findings: {name}"),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        // REQ: OBS-049, AGT-007 (ADR-318) — relearning a device's volume baselines, as a plan.
        WriteTool {
            name: "plan_relearn_device",
            description: "Plans a change (nothing changes until apply_plan). Makes one device learn its usual traffic again, after a lasting change of its query rate (a new backup job, a new app): a reported hour, domain or day is not learned, so such a change is reported again and again, and acknowledge_anomalies doesn't stop that. Resets the volume baselines behind rate_spike, domain_volume and drift on every node (or one). Those three are then quiet for this device for about 72 hours, 24 hours and 3 days. Beacon, chatty loop, NXDOMAIN storm, sweep and DGA detection are not touched; recorded findings stay. Only use it when the cause is known: whatever the device does now becomes its usual, also if it is compromised. Only for a lasting, steady change: something that runs only now and then (a nightly job) is still reported, so mute that instead, and a device idle on the first day is reported again. The preview lists what each node would reset, and in `warnings` what isn't reached. Needs config:write:anomalies.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "client": {"type": "string", "description": "The device: a finding's `client` (an address), the name of a configured device (all its addresses), or a workload."},
                "node": {"type": "string", "description": "Only this node (default: every node)."},
                "note": {"type": "string", "maxLength": 200, "description": "Why the traffic changed (audit log)."},
                "reason": reason_schema()
            }, "required": ["client", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let client = need(a, "client")?;
                let mut body = pick(a, &[("node", "node"), ("note", "note")]);
                body.insert("client".into(), client.clone().into());
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/analytics/anomalies/relearn".into(),
                    summary: format!("Relearn the usual traffic of {client}"),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_remove_anomaly_mute",
            description: "Plans a change (nothing changes until apply_plan). Removes an anomaly mute: findings created from now on count again; ones already muted stay muted. Needs config:write:anomalies.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The mute's name (list_anomaly_mutes)."},
                "reason": reason_schema()
            }, "required": ["name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let name = need(a, "name")?;
                Ok(Write {
                    method: "DELETE",
                    path: format!("/api/v1/anomaly-mutes/{}", enc(&name)),
                    body: None,
                    summary: format!("Stop muting anomaly findings: {name}"),
                    merge: None,
                })
            },
        },
        // REQ: DNS-014, AGT-007 (review 01 q1) — the per-client rate limit, as a plan.
        WriteTool {
            name: "plan_set_ratelimit",
            description: "Plans a change (nothing changes until apply_plan). Changes the per-client rate limit: how many queries one client may send per window before it is refused (or dropped), the clients that are never limited, and how clients are grouped (IPv4 per address, IPv6 per /64 by default). A router or proxy that forwards for a whole network looks like one client: exempt it or raise `queries`. Fields left out keep their current values. Applies at once; every client's count starts over. Needs config:write:ratelimit (and config:read to read the current limit).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "enabled": {"type": "boolean", "description": "Turn rate limiting on or off."},
                "queries": {"type": "integer", "minimum": 1, "description": "Queries allowed per client per window (bursts up to this)."},
                "windowSecs": {"type": "integer", "minimum": 1, "description": "The window, in seconds (default 60)."},
                "action": {"type": "string", "enum": ["refused", "drop"], "description": "What a limited query gets: REFUSED, or nothing."},
                "exempt": {"type": "array", "items": {"type": "string"}, "description": "CIDRs never limited (replaces the current list; include 127.0.0.0/8 and ::1/128 to keep loopback exempt)."},
                "ipv4Prefix": {"type": "integer", "minimum": 1, "maximum": 32, "description": "Count IPv4 clients per /N (32 = per address)."},
                "ipv6Prefix": {"type": "integer", "minimum": 1, "maximum": 128, "description": "Count IPv6 clients per /N (64 groups a device's rotating addresses)."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let body = pick(
                    a,
                    &[
                        ("enabled", "enabled"),
                        ("queries", "queries"),
                        ("windowSecs", "window_secs"),
                        ("action", "action"),
                        ("exempt", "exempt"),
                        ("ipv4Prefix", "ipv4_prefix"),
                        ("ipv6Prefix", "ipv6_prefix"),
                    ],
                );
                if body.is_empty() {
                    return Err("give at least one setting to change".into());
                }
                let mut what: Vec<String> = Vec::new();
                for (k, label) in [
                    ("enabled", "enabled"),
                    ("queries", "queries"),
                    ("window_secs", "window"),
                ] {
                    if let Some(v) = body.get(k) {
                        what.push(format!("{label} {v}"));
                    }
                }
                let summary = if what.is_empty() {
                    "Change the rate limit".to_owned()
                } else {
                    format!("Set the rate limit ({})", what.join(", "))
                };
                Ok(Write {
                    method: "PUT",
                    path: "/api/v1/ratelimit/default".to_owned(),
                    summary,
                    body: Some(Value::Object(body)),
                    merge: Some(("ratelimit", "default".to_owned())),
                })
            },
        },
        // REQ: OBS-022, AGT-007 (T12.1) — names and devices kept out of the log, as a plan.
        WriteTool {
            name: "plan_set_exclusions",
            description: "Plans a change (nothing changes until apply_plan). Changes which names and devices are kept out of the query log, the live view, the dashboard and top lists, anomalies, and exports (noise like connectivity checks or a monitoring probe). Their queries are still answered and still counted in /metrics. `names` covers each name and its subdomains; `clients` takes addresses or networks; both replace the current lists. `enabled` turns the exclusions off without losing the lists. Fields left out keep their current values. Applies to every node from the next query. Needs config:write:exclusions (and config:read to read the current ones).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "enabled": {"type": "boolean", "description": "Turn the exclusions on or off (the lists are kept)."},
                "names": {"type": "array", "items": {"type": "string"}, "description": "Names kept out, each with its subdomains (replaces the current list)."},
                "clients": {"type": "array", "items": {"type": "string"}, "description": "Addresses or networks kept out (replaces the current list)."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let body = pick(
                    a,
                    &[
                        ("enabled", "enabled"),
                        ("names", "names"),
                        ("clients", "clients"),
                    ],
                );
                if body.is_empty() {
                    return Err("give at least one setting to change".into());
                }
                let count = |k: &str| body.get(k).and_then(Value::as_array).map(Vec::len);
                let mut what: Vec<String> = Vec::new();
                if let Some(on) = body.get("enabled").and_then(Value::as_bool) {
                    what.push(if on { "on".into() } else { "off".into() });
                }
                if let Some(n) = count("names") {
                    what.push(format!("{n} names"));
                }
                if let Some(n) = count("clients") {
                    what.push(format!("{n} clients"));
                }
                Ok(Write {
                    method: "PUT",
                    path: "/api/v1/exclusions/default".to_owned(),
                    summary: format!("Set the query-log exclusions ({})", what.join(", ")),
                    body: Some(Value::Object(body)),
                    merge: Some(("exclusions", "default".to_owned())),
                })
            },
        },
        // REQ: API-015, AGT-007 (T48.1) — device names from reverse DNS, as a plan.
        WriteTool {
            name: "plan_set_reverse_dns",
            description: "Plans a change (nothing changes until apply_plan). Turns device names from reverse DNS on or off: a device with no other name (none given to it, none from its router or mDNS) is named by the PTR record of its address, looked up the way a client's PTR query is answered (local names and zones, then forwarded domains and stub zones, then the upstreams). Only addresses in `networks` are looked up (replaces the current list; empty: none; 0.0.0.0/0 and ::/0 cover every address), so other devices' addresses never reach the upstreams; ::, 0.0.0.0 and multicast addresses never are, and nothing is while the query log's privacy level hides clients (2 or higher). Fields left out keep their current values. Applies to every node; DNS answers don't change. Needs config:write:reverse_dns (and config:read to read the current settings).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "enabled": {"type": "boolean", "description": "Name devices from reverse DNS (on) or not (off; the networks are kept)."},
                "networks": {"type": "array", "items": {"type": "string"}, "description": "Addresses or networks looked up, e.g. 10.20.0.0/16 (replaces the current list; empty: none; 0.0.0.0/0 and ::/0: every address)."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let body = pick(a, &[("enabled", "enabled"), ("networks", "networks")]);
                if body.is_empty() {
                    return Err("give at least one setting to change".into());
                }
                let mut what: Vec<String> = Vec::new();
                if let Some(on) = body.get("enabled").and_then(Value::as_bool) {
                    what.push(if on { "on".into() } else { "off".into() });
                }
                if let Some(n) = body.get("networks").and_then(Value::as_array).map(Vec::len) {
                    what.push(format!("{n} networks"));
                }
                Ok(Write {
                    method: "PUT",
                    path: "/api/v1/reverse-dns/default".to_owned(),
                    summary: format!("Set device names from reverse DNS ({})", what.join(", ")),
                    body: Some(Value::Object(body)),
                    merge: Some(("reverse_dns", "default".to_owned())),
                })
            },
        },
        WriteTool {
            name: "plan_update_group",
            description: "Plans a change (nothing changes until apply_plan). Changes a group (or makes a new one): its networks, which lists apply, how blocked names are answered, its priority, its schedules, the services it blocks, whether it gets IPv6 addresses. Fields left out keep their current values. Needs config:write:groups (and config:read to read the current group).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The group."},
                "networks": {"type": "array", "items": {"type": "string"}, "description": "CIDRs whose devices belong to it."},
                "nodes": {"type": "array", "items": {"type": "string", "pattern": "^site:.+$"}, "description": "The sites it applies at, each as `site:<name>` (the site a node announced when it joined: see the Cluster page). With networks, only at those sites; with none, it is those sites' default group. Several sites may give one network a group each. Set it only once every node runs a version that has it: an older node refuses it (the plan's warnings name such nodes)."},
                "lists": {"type": "array", "items": {"type": "string"}, "description": "List names that apply (default: every enabled list)."},
                "blockMode": {"type": "string", "enum": ["null_ip", "nxdomain", "nodata", "refused", "custom_ip"], "description": "How blocked names are answered."},
                "priority": {"type": "integer", "description": "Higher wins when a device matches several groups."},
                "schedules": {"type": "array", "items": {"type": "string"}, "description": "Schedules (by name) the group follows (plan_set_schedule makes them)."},
                "blockedServices": {"type": "array", "items": {"type": "string"}, "description": "Service IDs the group blocks (list_services), the whole list."},
                "filterAaaa": {"type": "boolean", "description": "No IPv6 addresses: AAAA questions get no data, so the group's devices use IPv4 (a network with broken IPv6). Not with DNS64."},
                "reason": reason_schema()
            }, "required": ["name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let body = pick(
                    a,
                    &[
                        ("networks", "networks"),
                        ("nodes", "nodes"),
                        ("lists", "lists"),
                        ("blockMode", "block_mode"),
                        ("priority", "priority"),
                        ("schedules", "schedules"),
                        ("blockedServices", "blocked_services"),
                        ("filterAaaa", "filter_aaaa"),
                    ],
                );
                let what: Vec<&str> = body.keys().map(String::as_str).collect();
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/groups/{}", enc(&name)),
                    summary: format!(
                        "Change the group {name} ({})",
                        if what.is_empty() {
                            "no fields".into()
                        } else {
                            what.join(", ")
                        }
                    ),
                    body: Some(Value::Object(body)),
                    merge: Some(("group", name)),
                })
            },
        },
        WriteTool {
            name: "plan_update_upstreams",
            description: "Plans a change (nothing changes until apply_plan). Changes (or adds) an upstream server (`url`, `max_backoff_secs`) or an upstream group (`members`, `strategy`: failover, round_robin, weighted, fastest, parallel, and `backup`: upstreams asked only while every member is benched). Fields left out keep their current values. Needs config:write:upstreams (and config:read to read the current entry).",
            input_schema: || {
                json!({"type": "object", "properties": {
                "kind": {"type": "string", "enum": ["upstream", "upstream_group"], "description": "A server or a group."},
                "name": {"type": "string", "description": "Its name."},
                "url": {"type": "string", "description": "upstream: udp://, tcp://, tls://, https://, or quic:// address."},
                "max_backoff_secs": {"type": "integer", "minimum": 10, "maximum": 300, "description": "upstream: the longest, in seconds, that a benched upstream waits before it is checked again (default 300). The first wait is 10 seconds and doubles after each failed check, up to this. Set it only once every node runs a version that has it: an older node refuses it (the plan's warnings name such nodes)."},
                "members": {"type": "array", "items": {"type": "string"}, "description": "upstream_group: upstream names."},
                "strategy": {"type": "string", "enum": ["failover", "round_robin", "weighted", "fastest", "parallel"], "description": "upstream_group: how members are used."},
                "backup": {"type": "array", "items": {"type": "string"}, "description": "upstream_group: upstream names asked, in this order, only while no member has a closed circuit breaker (every member benched). No backup gets a name while a regular member's breaker is closed, except while an admin has this group ask its backups first for a failover test (ADR-277). Not members of the group, and not `ecs = \"client\"` upstreams. Set it only once every node runs a version that has it: an older node refuses it (the plan's warnings name such nodes)."},
                "reason": reason_schema()
            }, "required": ["kind", "name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: false,
            write: |a| {
                let name = need(a, "name")?;
                let (kind, path, body) = match s(a, "kind").as_deref() {
                    Some("upstream") => (
                        "upstream",
                        "upstreams",
                        pick(
                            a,
                            &[("url", "url"), ("max_backoff_secs", "max_backoff_secs")],
                        ),
                    ),
                    Some("upstream_group") => (
                        "upstream_group",
                        "upstream-groups",
                        pick(
                            a,
                            &[
                                ("members", "members"),
                                ("strategy", "strategy"),
                                ("backup", "backup"),
                            ],
                        ),
                    ),
                    _ => return Err("`kind` is upstream or upstream_group".into()),
                };
                let what: Vec<&str> = body.keys().map(String::as_str).collect();
                Ok(Write {
                    method: "PUT",
                    path: format!("/api/v1/{path}/{}", enc(&name)),
                    summary: format!(
                        "Change the {} {name} ({})",
                        kind.replace('_', " "),
                        what.join(", ")
                    ),
                    body: Some(Value::Object(body)),
                    merge: Some((kind, name)),
                })
            },
        },
        // REQ: API-016 (ADR-271) — removals: one DELETE of the REST route of the same name, with
        // that route's scope; what each does to an entry a config file defines is said in the plan.
        WriteTool {
            name: "plan_remove_upstream",
            description: concat!(
                "Plans a change (nothing changes until apply_plan). Removes an upstream; every upstream group that lists it changes too (an override of each is stored), and it is refused as a group's only member. ",
                by_source!(),
                " A brought-back upstream is not put back into the groups it was taken out of. Needs config:write:upstreams."
            ),
            input_schema: || remove_schema("name", "The upstream's name (see get_config entries)."),
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "upstreams", "name", "Remove the upstream"),
        },
        WriteTool {
            name: "plan_remove_upstream_group",
            description: concat!(
                "Plans a change (nothing changes until apply_plan). Removes an upstream group; refused while a client group or a route uses it. ",
                by_source!(),
                " Queries that match no route use the upstream group `default`, so its removal is planned only where an operator approves each plan ([agents] require_approval). Needs config:write:upstreams."
            ),
            input_schema: || {
                remove_schema(
                    "name",
                    "The upstream group's name (see get_config entries).",
                )
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "upstream-groups", "name", "Remove the upstream group"),
        },
        WriteTool {
            name: "plan_remove_list",
            description: concat!(
                "Plans a change (nothing changes until apply_plan). Removes a filter list; refused while a group's lists names it. ",
                by_source!(),
                " Needs config:write:lists."
            ),
            input_schema: || remove_schema("name", "The list's name (see get_config entries)."),
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "lists", "name", "Remove the list"),
        },
        WriteTool {
            name: "plan_remove_group",
            description: concat!(
                "Plans a change (nothing changes until apply_plan). Removes a client group; refused while the configuration still names it (the refusal says where). ",
                by_source!(),
                " Needs config:write:groups."
            ),
            input_schema: || {
                remove_schema("name", "The client group's name (see get_config entries).")
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "groups", "name", "Remove the client group"),
        },
        WriteTool {
            name: "plan_remove_forward",
            description: "Plans a change (nothing changes until apply_plan). Stops forwarding a domain made through the API or UI: its names use the normal upstreams again. A forward in this node's config file is refused; one a promoted primary inherited from the cluster is hidden, and removing it again does not bring it back (plan_forward_domain does). Needs config:write:forwards.",
            input_schema: || {
                remove_schema("domain", "The forwarded domain (see get_config forwards).")
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| remove(a, "forwards", "domain", "Stop forwarding"),
        },
        // REQ: CLU-013 (T13.2) — pins change what every node serves: plans that need a person's
        // approval (like cluster promotion, spec/13).
        WriteTool {
            name: "plan_pin_version",
            description: "Plans a change (nothing changes until apply_plan). An operator must approve it first. Pins the cluster to a kept version (\"roll back\"): every node serves that version's configuration and filter snapshot, published as a new version, until someone unpins; configuration changes are refused meanwhile. The preview lists what changes. The files, the UI's entries, and Git aren't rewritten. Only with [agents] require_approval on; needs the cluster:admin scope. Versions come from rollout_status.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "epoch": {"type": "integer", "minimum": 0, "description": "The version's epoch (the part before the dot in rollout_status)."},
                "seq": {"type": "integer", "minimum": 0, "description": "The version's number (after the dot)."},
                "reason": reason_schema()
            }, "required": ["epoch", "seq", "reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |a| {
                let epoch = a
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .ok_or("`epoch` is required")?;
                let seq = a
                    .get("seq")
                    .and_then(Value::as_u64)
                    .ok_or("`seq` is required")?;
                let why = need(a, "reason")?;
                Ok(Write {
                    method: "POST",
                    path: format!("/api/v1/cluster/versions/{epoch}.{seq}/pin"),
                    summary: format!("Pin the cluster to version {epoch}.{seq}"),
                    body: Some(json!({ "reason": why })),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "plan_unpin",
            description: "Plans a change (nothing changes until apply_plan). An operator must approve it first. Unpins the cluster: the primary publishes its current configuration again (through a staged rollout when canaries are set). The preview lists what changes. Only with [agents] require_approval on; needs the cluster:admin scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Plan,
            destructive: true,
            write: |_| {
                Ok(Write {
                    method: "DELETE",
                    path: "/api/v1/cluster/pin".into(),
                    summary: "Unpin the cluster".into(),
                    body: None,
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "flush_cache",
            description: "Changes at once (audited, no plan). Removes cached answers: one name (optionally everything under it), or the whole cache; on every node unless `node` names one. The next query is asked upstream again. Blocked answers are never cached. Needs the ops:cache scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "One name (default: everything)."},
                "subtree": {"type": "boolean", "description": "Also every name under it."},
                "node": {"type": "string", "description": "Only this node."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: true,
            write: |a| {
                let body = pick(
                    a,
                    &[("name", "name"), ("subtree", "subtree"), ("node", "node")],
                );
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/cache/flush".into(),
                    summary: s(a, "name").map_or_else(
                        || "Empty the cache".into(),
                        |n| format!("Flush {n} from the cache"),
                    ),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "pause_blocking",
            description: "Changes at once (audited, no plan). Turns blocking off for everyone (or one group) for 1 to 60 minutes, on every node; it comes back on by itself. Needs the ops:pause scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "minutes": {"type": "integer", "minimum": 1, "maximum": 60, "description": "How long."},
                "group": {"type": "string", "description": "Only this group."},
                "reason": reason_schema()
            }, "required": ["minutes", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: true,
            write: |a| {
                let minutes = a
                    .get("minutes")
                    .and_then(Value::as_u64)
                    .ok_or("`minutes` is required (1 to 60)")?;
                let body = pick(a, &[("minutes", "minutes"), ("group", "group")]);
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/blocking/pause".into(),
                    summary: format!(
                        "Pause blocking{} for {minutes} minutes",
                        s(a, "group")
                            .map(|g| format!(" for {g}"))
                            .unwrap_or_default()
                    ),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        // REQ: API-002 (T9.12) — pre-save checks: nothing changes, but they reach out from the
        // node, so they need the scope that saves the entry and are audited.
        WriteTool {
            name: "check_upstream",
            description: "Changes nothing (audited). Checks an upstream before you save it: this node builds it from the fields you'd save (url, tls_server_name, bootstrap, proxy, ...) and asks it for the root's NS records. Returns ok, the answer or the error (bad URL, TLS name mismatch, timeout), and the time. Use it before plan_update_upstreams. Needs the config:write:upstreams scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "upstream": {"type": "object", "description": "The upstream's fields, as when saving it (url required, e.g. {\"url\": \"tls://9.9.9.9\", \"tls_server_name\": \"dns.quad9.net\"})."},
                "reason": reason_schema()
            }, "required": ["upstream", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let u = a
                    .get("upstream")
                    .filter(|v| v.is_object())
                    .cloned()
                    .ok_or("`upstream` (an object with at least `url`) is required")?;
                let url = u
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_owned();
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/checks/upstream".into(),
                    // REQ: API-002, FLT-004 (ADR-261) — the summary is shown to every reader of the
                    // audit log and the plans: the address without a token or a password in it.
                    summary: format!(
                        "Check the upstream {}",
                        crate::secret_fields::hide_url_credentials(&url)
                    ),
                    body: Some(u),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "check_list",
            description: "Changes nothing (audited). Checks a filter list before you add it: this node downloads the URL (with the configured size limit and timeout), or takes inline rules, and parses it as the compiler would. Returns ok, how many rules it found, up to 10 lines it couldn't use and why, and the time. Use it before plan_add_list. Needs the config:write:lists scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "list": {"type": "object", "description": "The list's fields, as when saving it: url (or rules), and optionally kind (block|allow) and match."},
                "reason": reason_schema()
            }, "required": ["list", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let l = a
                    .get("list")
                    .filter(|v| v.is_object())
                    .cloned()
                    .ok_or("`list` (an object with `url` or `rules`) is required")?;
                let what = l.get("url").and_then(Value::as_str).map_or_else(
                    || "inline rules".to_owned(),
                    // REQ: API-002, FLT-004 (ADR-261) — as for an upstream, above.
                    crate::secret_fields::hide_url_credentials,
                );
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/checks/list".into(),
                    summary: format!("Check the list {what}"),
                    body: Some(l),
                    merge: None,
                })
            },
        },
        // REQ: FLT-004, API-002 (ADR-206) — Check now of a configured list: nothing changes, but
        // the node that downloads lists reaches out for it, so it needs the scope that saves a list
        // and is audited, as check_list. Refresh now has no tool: it is an operator's button, and
        // agent tokens are refused.
        WriteTool {
            name: "check_configured_list",
            description: "Changes nothing (audited). Checks a saved filter list now: the node that downloads lists (in a cluster, the primary) downloads its saved source once, with the configured size limit and timeout (or reads its file or rules), and says what a refresh would do with it: outcome updated (new content), unchanged, held (it shrank too much and waits for a second look) or failed (why it was refused or didn't arrive). Returns ok, the rules, how many lines it couldn't use and why (never their text), the size, the time, and the node that ran it. The list's stored copy and state stay as they were. At most one check of a list every 10 seconds (429 with Retry-After). Use it on a list list_effectiveness shows failing; refreshing a list is an operator's action in the UI. Needs the config:write:lists scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "name": {"type": "string", "description": "The configured list, as list_effectiveness names it."},
                "reason": reason_schema()
            }, "required": ["name", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let name = s(a, "name")
                    .ok_or("`name` (a configured list, from list_effectiveness) is required")?;
                Ok(Write {
                    method: "POST",
                    path: format!("/api/v1/lists/{}/check", enc(&name)),
                    summary: format!("Check the list {name} now"),
                    body: None,
                    merge: None,
                })
            },
        },
        // REQ: OBS-014 (ADR-103)
        WriteTool {
            name: "acknowledge_anomalies",
            description: "Changes at once (audited, no plan). Marks device anomalies as seen, by their id from find_anomalies, so they stop counting as new; on every cluster node. With undo, takes the acknowledgement back. Nothing is blocked or unblocked either way. Needs the ops:anomalies scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 1000, "description": "Finding ids from find_anomalies."},
                "note": {"type": "string", "maxLength": 200, "description": "Why they're fine (shown with each finding; not with undo)."},
                "undo": {"type": "boolean", "description": "Take the acknowledgements back instead."},
                "reason": reason_schema()
            }, "required": ["ids", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let n = a.get("ids").and_then(Value::as_array).map_or(0, Vec::len);
                if n == 0 {
                    return Err("`ids` is required: finding ids from find_anomalies".into());
                }
                let undo = a.get("undo").and_then(Value::as_bool).unwrap_or(false);
                let body = pick(a, &[("ids", "ids"), ("note", "note")]);
                Ok(Write {
                    method: "POST",
                    path: if undo {
                        "/api/v1/analytics/anomalies/unacknowledge".into()
                    } else {
                        "/api/v1/analytics/anomalies/acknowledge".into()
                    },
                    summary: format!(
                        "{} {n} anomal{}",
                        if undo { "Unacknowledge" } else { "Acknowledge" },
                        if n == 1 { "y" } else { "ies" }
                    ),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "resume_blocking",
            description: "Changes at once (audited, no plan). Ends a pause of blocking: one group's, or every pause. Needs the ops:pause scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "group": {"type": "string", "description": "Only this group's pause."},
                "reason": reason_schema()
            }, "required": ["reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/blocking/resume".into(),
                    summary: "Resume blocking".into(),
                    body: Some(Value::Object(pick(a, &[("group", "group")]))),
                    merge: None,
                })
            },
        },
        // REQ: OPS-010 (ADR-118)
        WriteTool {
            name: "start_maintenance",
            description: "Changes at once (audited, no plan). Puts a node in maintenance for up to 2 hours: it reports not ready, so load balancers and Kubernetes stop sending it new queries, but it keeps answering every query that still arrives; its alerts and health conditions are left out, and it isn't elected primary, until the window ends (or end_maintenance). The primary under automatic failover first hands its role to another eligible node; otherwise the result's note says to promote another node first. Your reason is shown with the window. Needs the ops:maintenance scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "node": {"type": "string", "description": "The node: its ID, label, site, or pod name from cluster_status, or local (the node you're connected to)."},
                "forSecs": {"type": "integer", "minimum": 60, "maximum": 7200, "description": "How long, in seconds (default 3600)."},
                "reason": reason_schema()
            }, "required": ["node", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: true,
            write: |a| {
                let node = need(a, "node")?;
                let why = need(a, "reason")?;
                let mut body = pick(a, &[("forSecs", "forSecs")]);
                body.insert("reason".into(), Value::String(why));
                Ok(Write {
                    method: "POST",
                    path: format!("/api/v1/nodes/{}/maintenance", enc(&node)),
                    summary: format!(
                        "Put {node} in maintenance{}",
                        a.get("forSecs")
                            .and_then(Value::as_u64)
                            .map(|s| format!(" for {} minutes", s.div_ceil(60)))
                            .unwrap_or_default()
                    ),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
        WriteTool {
            name: "end_maintenance",
            description: "Changes at once (audited, no plan). Ends a node's maintenance: it's ready for traffic again, and alerts and the health level cover it again. Needs the ops:maintenance scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "node": {"type": "string", "description": "The node: its ID, label, site, or pod name, or local."},
                "reason": reason_schema()
            }, "required": ["node", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let node = need(a, "node")?;
                Ok(Write {
                    method: "DELETE",
                    path: format!("/api/v1/nodes/{}/maintenance", enc(&node)),
                    summary: format!("End maintenance on {node}"),
                    body: None,
                    merge: None,
                })
            },
        },
        // REQ: OBS-033 (ADR-133)
        WriteTool {
            name: "annotate",
            description: "Changes at once (audited, no plan; nothing about DNS changes). Leaves a visible note on every time chart; use it to record why you changed something or what happened on the network (\"moved the AP\", \"ISP outage\"). text: 1 to 200 characters, one line; time: when it happened (default now, up to 7 days back). Notes can't be edited or deleted: add a correcting one. Needs the ops:annotate scope.",
            input_schema: || {
                json!({"type": "object", "properties": {
                "text": {"type": "string", "minLength": 1, "maxLength": 200, "description": "What happened, on one line."},
                "time": {"type": "string", "description": "When (RFC 3339 or relative like -2h); default now; at most 7 days back."},
                "reason": reason_schema()
            }, "required": ["text", "reason"], "additionalProperties": false})
            },
            effect: Effect::Immediate,
            destructive: false,
            write: |a| {
                let text = need(a, "text")?;
                let mut body = serde_json::Map::new();
                body.insert("text".into(), Value::String(text.clone()));
                if let Some(t) = s(a, "time") {
                    body.insert("time".into(), Value::String(t));
                }
                Ok(Write {
                    method: "POST",
                    path: "/api/v1/annotations".into(),
                    summary: format!("Note on the time charts: {text}"),
                    body: Some(Value::Object(body)),
                    merge: None,
                })
            },
        },
    ]
}

/// REQ: OBS-033 — a page of change markers as `get_overview` shows it: the count and the
/// latest three (time, node, kind, summary).
fn changes_digest(page: &Value) -> Value {
    if page.get("error").is_some() {
        return page.clone();
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let latest: Vec<Value> = items
        .iter()
        .take(3)
        .map(|a| {
            let mut o = serde_json::Map::new();
            for k in ["t", "node", "kind", "summary"] {
                if let Some(v) = a.get(k) {
                    o.insert(k.into(), v.clone());
                }
            }
            Value::Object(o)
        })
        .collect();
    let mut out = json!({"count": items.len(), "latest": latest});
    if page.get("truncated").and_then(Value::as_bool) == Some(true) {
        out["countIsAtLeast"] = json!(true);
    }
    if let Some(m) = page.get("missingNodes") {
        out["missingNodes"] = m.clone();
    }
    out
}

/// A string field of a row.
fn field<'a>(row: &'a Value, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// The length of a value's JSON text.
fn json_len(v: &Value) -> usize {
    serde_json::to_string(v).map_or(0, |t| t.len())
}

/// REQ: AGT-009 — the rows after `cursor`, in `rows`' order (ascending by `key`): at most
/// `limit`, while they and the cursor to the next page fit in `room` bytes of JSON; always at
/// least one, so that paging moves on. With the cursor when rows remain.
fn take_page(
    rows: Vec<Value>,
    key: &str,
    cursor: Option<&str>,
    limit: usize,
    room: usize,
) -> (Vec<Value>, Option<String>) {
    let mut rest = rows
        .into_iter()
        .filter(|r| cursor.is_none_or(|c| field(r, key) > c))
        .peekable();
    let mut page: Vec<Value> = Vec::new();
    let mut used = 0;
    while page.len() < limit
        && let Some(row) = rest.peek()
    {
        // The row and its comma, and the cursor if this row ends the page.
        let need = used + json_len(row) + 1;
        if !page.is_empty() && need + cursor_len(field(row, key)) > room {
            break;
        }
        used = need;
        page.extend(rest.next());
    }
    let next = match (rest.peek(), page.last()) {
        (Some(_), Some(last)) => Some(field(last, key).to_owned()),
        _ => None,
    };
    (page, next)
}

/// What `,"nextCursor":<name>` takes.
fn cursor_len(name: &str) -> usize {
    ",\"nextCursor\":".len() + json_len(&Value::from(name))
}

/// REQ: AGT-009 — a list's row that doesn't fit `room` by itself keeps the overlaps that do (most
/// shared first, as they come) and counts the others in `overlapOmitted`.
fn fit_row(row: &mut Value, room: usize) {
    if json_len(row) <= room {
        return;
    }
    let Some(Value::Array(all)) = row.get_mut("overlap").map(Value::take) else {
        return;
    };
    let total = all.len();
    row["overlap"] = json!([]);
    row["overlapOmitted"] = json!(total);
    let mut used = json_len(row);
    let kept: Vec<Value> = all
        .into_iter()
        .take_while(|share| {
            used += json_len(share) + 1;
            used <= room
        })
        .collect();
    row["overlapOmitted"] = json!(total - kept.len());
    row["overlap"] = Value::Array(kept);
}

/// What a share says of the other list, from its row: an overlap with an allow or a shadow list is
/// not coverage.
fn describe_shares(shares: &mut [Value], others: &HashMap<String, Value>, keys: &[&str]) {
    for share in shares {
        let Some(other) = others.get(field(share, "list")) else {
            continue;
        };
        for key in keys {
            if let Some(v) = other.get(key) {
                share[*key] = v.clone();
            }
        }
    }
}

/// REQ: AGT-009, OBS-009 (GitHub issue #254) — what `list_effectiveness` answers from the read of
/// `GET /api/v1/lists`, never cut mid-answer: a page of lists by name, or, with `name`, that list
/// with a page of its overlaps, each with the other list's `entries`. Every share has the other
/// list's `kind` and `mode`. A read that failed is left as it is; `Err` when there is no list of
/// that name.
fn page_lists(read: &mut Value, args: &Value) -> Result<(), String> {
    let missing = read.get("missingNodes").map_or(2, json_len);
    let Some(Value::Array(mut rows)) = read.get_mut("items").map(Value::take) else {
        return Ok(());
    };
    rows.sort_by(|a, b| field(a, "name").cmp(field(b, "name")));
    let cursor = s(args, "cursor");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(MAX_ROWS)
        .clamp(1, MAX_ROWS);
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let name = s(args, "name");
    read["items"] = json!([]);
    if name.is_none() {
        read["total"] = json!(rows.len());
    }
    // What the answer holds besides the rows: the read's other fields, the `lists` key, and the
    // `missingNodes` beside it.
    let around = json_len(read) + missing + r#"{"lists":,"missingNodes":}"#.len();
    let room = MAX_BYTES.saturating_sub(around);
    let others: HashMap<String, Value> = rows
        .iter()
        .map(|r| {
            let other =
                json!({"kind": r.get("kind"), "mode": r.get("mode"), "entries": r.get("entries")});
            (field(r, "name").to_owned(), other)
        })
        .collect();
    let (page, next) = if let Some(name) = name {
        let Some(at) = rows.iter().position(|r| field(r, "name") == name) else {
            return Err(format!(
                "no list `{name}`; call without `name` for the lists there are"
            ));
        };
        let mut row = rows.swap_remove(at);
        let mut shares = match row.get_mut("overlap").map(Value::take) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        describe_shares(&mut shares, &others, &["kind", "mode", "entries"]);
        // By name: a refresh between two pages changes the counts, not the order.
        shares.sort_by(|a, b| field(a, "list").cmp(field(b, "list")));
        row["overlap"] = json!([]);
        row["overlapTotal"] = json!(shares.len());
        let room = room.saturating_sub(json_len(&row));
        let (shares, next) = take_page(shares, "list", cursor.as_deref(), limit, room);
        row["overlap"] = Value::Array(shares);
        (vec![row], next)
    } else {
        for row in &mut rows {
            if let Some(Value::Array(shares)) = row.get_mut("overlap") {
                describe_shares(shares, &others, &["kind", "mode"]);
            }
            let own = cursor_len(field(row, "name")) + 1;
            fit_row(row, room.saturating_sub(own));
        }
        take_page(rows, "name", cursor.as_deref(), limit, room)
    };
    read["items"] = Value::Array(page);
    if let Some(next) = next {
        read["nextCursor"] = Value::String(next);
    }
    Ok(())
}

/// REQ: FLT-019, AGT-009 — what `list_services` answers from the read of `GET /api/v1/services`,
/// never cut mid-answer: a page of services by ID, each with how many domains it blocks, or, with
/// `id`, that service with a page of its domains. A read that failed is left as it is; `Err` when
/// there is no service of that ID.
fn page_services(read: &mut Value, args: &Value) -> Result<(), String> {
    let missing = read.get("missingNodes").map_or(2, json_len);
    let Some(Value::Array(mut rows)) = read.get_mut("items").map(Value::take) else {
        return Ok(());
    };
    rows.sort_by(|a, b| field(a, "id").cmp(field(b, "id")));
    let cursor = s(args, "cursor");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(MAX_ROWS)
        .clamp(1, MAX_ROWS);
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let id = s(args, "id");
    read["items"] = json!([]);
    if id.is_none() {
        read["total"] = json!(rows.len());
    }
    let around = json_len(read) + missing + r#"{"services":,"missingNodes":}"#.len();
    let room = MAX_BYTES.saturating_sub(around);
    let count = |row: &mut Value| {
        let domains = match row.as_object_mut().and_then(|r| r.remove("domains")) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        if let Some(r) = row.as_object_mut() {
            r.remove("builtinDomains");
        }
        row["domainCount"] = json!(domains.len());
        domains
    };
    let (page, next) = if let Some(id) = id {
        let Some(at) = rows.iter().position(|r| field(r, "id") == id) else {
            return Err(format!(
                "no service `{id}`; call without `id` for the services there are"
            ));
        };
        let mut row = rows.swap_remove(at);
        let mut domains = count(&mut row);
        domains.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        let domains = domains.into_iter().map(|d| json!({"d": d})).collect();
        let room = room.saturating_sub(json_len(&row) + r#","domains":[]"#.len());
        let (domains, next) = take_page(domains, "d", cursor.as_deref(), limit, room);
        row["domains"] = domains
            .into_iter()
            .map(|mut d| d["d"].take())
            .collect::<Vec<_>>()
            .into();
        (vec![row], next)
    } else {
        for row in &mut rows {
            count(row);
        }
        take_page(rows, "id", cursor.as_deref(), limit, room)
    };
    read["items"] = Value::Array(page);
    if let Some(next) = next {
        read["nextCursor"] = Value::String(next);
    }
    Ok(())
}

/// Bytes of a service definition's rules shown on each side of a plan's preview or a write's
/// answer.
const PREVIEW_RULE_BYTES: usize = 6 * 1024;

/// The same for each plan of `list_plans`, which holds several.
const LISTED_RULE_BYTES: usize = 512;

/// REQ: FLT-019, AGT-009 — a service definition's rule list cut to `room` bytes, with how many
/// there are (`rulesTotal`).
fn cut_service_rules(def: &mut Value, room: usize) {
    let Some(rules) = def.get_mut("rules").and_then(Value::as_array_mut) else {
        return;
    };
    let total = rules.len();
    let mut used = 0;
    let keep = rules
        .iter()
        .take_while(|r| {
            used += json_len(r) + 1;
            used <= room
        })
        .count();
    if keep < total {
        rules.truncate(keep);
        def["rulesTotal"] = json!(total);
    }
}

/// REQ: FLT-019, AGT-009 — a change of a service (a dry run's preview or a write's answer) as the
/// agent gets it, never cut mid-answer: the definitions' rule lists cut to `room` bytes, and the
/// TOML for Git left out when it is longer (part of it would be wrong). What is added and no
/// longer blocked is in `impact` and `warnings`.
fn compact_service_change(change: &mut Value, room: usize) {
    for side in ["before", "after"] {
        if let Some(def) = change.get_mut(side) {
            cut_service_rules(def, room);
        }
    }
    let long = change
        .get("keepInGit")
        .and_then(Value::as_str)
        .is_some_and(|toml| toml.len() > room);
    if long && let Some(map) = change.as_object_mut() {
        map.remove("keepInGit");
        map.insert(
            "keepInGitOmitted".into(),
            json!(
                "too long for this answer: the definition to keep in Git is the `[[service]]` with this ID (list_services with `id` gives its domains)"
            ),
        );
    }
}

/// REQ: FLT-019, AGT-009 — a service's plan in `list_plans`: its body, preview and result, each
/// kept short.
fn compact_listed_plan(plan: &mut Value) {
    if !field(plan, "path").starts_with("/api/v1/services/") {
        return;
    }
    if let Some(body) = plan.get_mut("body") {
        cut_service_rules(body, LISTED_RULE_BYTES);
    }
    for key in ["preview", "result"] {
        if let Some(change) = plan.get_mut(key) {
            compact_service_change(change, LISTED_RULE_BYTES);
        }
    }
}

/// REQ: AGT-009, CLU-008 (GitHub issue #259) — the cluster view as an agent reads it: no hour of
/// host samples (240 a node, which alone filled most of the 32 KiB; `latest` and its warnings
/// stay), and the event log and the conflicts, which have no useful bound and sort before the
/// nodes, cut to the newest ([`compact_events`], [`compact_conflicts`]). The REST route keeps it
/// all: the web UI draws it.
fn compact_cluster(view: &mut Value) {
    fn drop_history(host: Option<&mut Value>) {
        if let Some(h) = host.and_then(Value::as_object_mut) {
            h.remove("history");
        }
    }
    let Some(map) = view.as_object_mut() else {
        return;
    };
    // A standalone node's own machine, then each member's.
    drop_history(map.get_mut("host"));
    if let Some(Value::Array(nodes)) = map.get_mut("nodes") {
        for n in nodes {
            drop_history(n.get_mut("host"));
        }
    }
    compact_events(map);
    compact_conflicts(map);
}

/// The [`CLUSTER_EVENTS`] newest events (the list is newest first), and each node's newest
/// `sync_failed` when it is older than those ([`CLUSTER_SYNC_FAILURES`] at most); `eventsOmitted`
/// counts the others.
fn compact_events(map: &mut serde_json::Map<String, Value>) {
    let Some(Value::Array(events)) = map.get_mut("events") else {
        return;
    };
    let total = events.len();
    let mut failed: Vec<String> = Vec::new();
    let (mut at, mut older) = (0, 0);
    events.retain(|e| {
        let newest = at < CLUSTER_EVENTS;
        at += 1;
        let node = field(e, "nodeId");
        if field(e, "kind") != "sync_failed" || failed.iter().any(|n| n == node) {
            return newest;
        }
        failed.push(node.to_owned());
        if newest {
            return true;
        }
        older += 1;
        older <= CLUSTER_SYNC_FAILURES
    });
    let omitted = total - events.len();
    if omitted > 0 {
        map.insert("eventsOmitted".into(), json!(omitted));
    }
}

/// The [`CLUSTER_CONFLICTS`] newest conflicts (newest first too), each with its first
/// [`CLUSTER_CONFLICT_CHANGES`] changed settings; `conflictsOmitted` and `changedOmitted` count
/// the others.
fn compact_conflicts(map: &mut serde_json::Map<String, Value>) {
    let Some(Value::Array(conflicts)) = map.get_mut("conflicts") else {
        return;
    };
    let omitted = conflicts.len().saturating_sub(CLUSTER_CONFLICTS);
    conflicts.truncate(CLUSTER_CONFLICTS);
    for c in conflicts {
        let Some(Value::Array(changed)) = c.get_mut("changed") else {
            continue;
        };
        let more = changed.len().saturating_sub(CLUSTER_CONFLICT_CHANGES);
        changed.truncate(CLUSTER_CONFLICT_CHANGES);
        if more > 0 {
            c["changedOmitted"] = json!(more);
        }
    }
    if omitted > 0 {
        map.insert("conflictsOmitted".into(), json!(omitted));
    }
}

/// Plan management tools: `(name, description, schema, readOnly, destructive, idempotent)`.
fn plan_tools() -> Vec<(&'static str, &'static str, Value, bool, bool, bool)> {
    let id = || {
        json!({"type": "object", "properties": {
        "planId": {"type": "string", "description": "From a plan_* tool."}
    }, "required": ["planId"], "additionalProperties": false})
    };
    vec![
        (
            "apply_plan",
            "Changes the configuration: applies a plan made by a plan_* tool, on every node. Fails if the configuration changed since the plan was made (stale: plan again), if it expired (10 minutes), or if an operator must approve it first. Audited with your token, its owner, and the plan's reason.",
            id(),
            false,
            true,
            false,
        ),
        (
            "discard_plan",
            "Drops a plan you made; nothing in the configuration changes.",
            id(),
            false,
            false,
            true,
        ),
        (
            "list_plans",
            "Read-only. Your plans, newest first: what each does, its state (pending approval, ready, applied, stale, expired, ...), and when it expires.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            true,
            false,
            true,
        ),
    ]
}

/// REQ: AGT-010 (T7.2) — one MCP resource and the REST reads behind it.
#[derive(Debug)]
pub struct Resource {
    pub uri: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// `(key, GET path)`: each read becomes one key of the JSON document.
    pub reads: &'static [(&'static str, &'static str)],
}

/// The resources (`spec/13` AGT-010): read-only JSON documents built from REST reads, with the
/// caller's credentials (scopes apply; a read the token can't make shows as an error).
pub fn resources() -> Vec<Resource> {
    vec![
        Resource {
            uri: "telltale://cluster/status",
            name: "cluster-status",
            title: "Cluster status",
            description: "The cluster as this node sees it: members, roles, sync, versions, health checks, each node's machine (latest sample), the newest events, and the newest conflicts (or this node alone).",
            reads: &[
                ("cluster", "/api/v1/cluster"),
                ("system", "/api/v1/system/info"),
            ],
        },
        Resource {
            uri: "telltale://config",
            name: "config",
            title: "Configuration (redacted)",
            description: "The running configuration as the API shows it, without secrets (a header's value, a plugin's argument, and the password and query values in an address read `(hidden)`): upstreams, upstream groups, lists, and groups (with where each comes from), devices, local names, forwarded domains, and quick rules. The sections only an administrator changes (access, agent settings, updates, probe, drill, client identification) are not part of it.",
            reads: &[
                ("entries", "/api/v1/config/entries"),
                ("devices", "/api/v1/clients?lastSeen=false"),
                ("localNames", "/api/v1/records"),
                ("forwards", "/api/v1/forwards"),
                ("rules", "/api/v1/rules"),
                ("system", "/api/v1/system/info"),
            ],
        },
        Resource {
            uri: "telltale://reports/daily",
            name: "daily-summary",
            title: "Daily summary",
            description: "The last 24 hours: queries, blocked %, cache hits, latency, the top domains, blocked names, and clients, upstream health, and device anomalies.",
            reads: &[
                ("summary", "/api/v1/stats/summary?from=-24h"),
                ("topDomains", "/api/v1/stats/top?kind=domains&limit=10"),
                ("topBlocked", "/api/v1/stats/top?kind=blocked&limit=10"),
                ("topClients", "/api/v1/stats/top?kind=clients&limit=10"),
                ("upstreams", "/api/v1/upstreams"),
                ("anomalies", "/api/v1/analytics/anomalies?since=-1d"),
            ],
        },
    ]
}

/// REQ: AGT-010 (T7.2) — one MCP prompt: a playbook for a common question.
#[derive(Debug)]
pub struct Prompt {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// `(name, description, required)`.
    pub arguments: &'static [(&'static str, &'static str, bool)],
    /// The message, with `{argument}` placeholders.
    pub text: &'static str,
}

pub fn prompts() -> Vec<Prompt> {
    vec![
        Prompt {
            name: "investigate_device",
            title: "Investigate a device",
            description: "What a device has been doing, whether anything is off, and why.",
            arguments: &[
                ("client", "The device's name or IP address.", true),
                (
                    "window",
                    "How far back, like -6h or -7d (default -24h).",
                    false,
                ),
            ],
            text: "Investigate the device \"{client}\" on my network over {window}.\n\n1. get_client_profile (client \"{client}\", window \"{window}\"): who it is, its groups, top domains, recent and slow queries.\n2. find_anomalies: any findings for this device (rate spikes, beaconing, drift).\n3. For anything blocked or odd, explain_decision with the name and this client.\n4. If it's slow, latency_breakdown by upstream and upstream_health.\n\nReport in plain language: what the device is, what it talks to, anything unusual (with the evidence), and what you'd suggest. Don't change anything; if a change would help, say which plan_* tool would make it.",
        },
        Prompt {
            name: "weekly_network_report",
            title: "Weekly network report",
            description: "A short report on the last 7 days: traffic, blocking, devices, speed, and anything to look at.",
            arguments: &[],
            text: "Write a weekly report for my home network.\n\n1. get_overview with window -7d, and with -24h to compare with today.\n2. top_items: domains, blocked, nxdomain, and clients (current and previous hour), to see who and what dominates.\n3. find_anomalies since -7d.\n4. upstream_health and latency_breakdown by upstream.\n5. cluster_status: are all nodes healthy and in sync?\n\nKeep it short: the key numbers, the three things most worth attention (with evidence), and anything that needs no action said briefly. No changes.",
        },
        Prompt {
            name: "tune_blocklists",
            title: "Tune blocklists",
            description: "Which lists earn their place, which are dead weight, and what's blocked by mistake.",
            arguments: &[],
            text: "Help me tune my blocklists.\n\n1. list_effectiveness: each list's size, update state, errors, and how many names it adds (follow nextCursor to the end; name=<list> gives everything one list overlaps).\n2. top_items kind blocked (current and previous hour): what's blocked most.\n3. For blocked names that look like they break something (CDNs, login, payment, app APIs), explain_decision to see which list and rule blocks them.\n4. get_config section lists and groups: which groups use which lists.\n\nSuggest: lists to drop (dead, failing, or adding nothing), possible false positives to allow (and for whom), and gaps. Propose changes as plan_allow_domain, plan_block_domain, or plan_add_list plans with a reason; don't apply them.",
        },
        Prompt {
            name: "upstream_health_review",
            title: "Upstream health review",
            description: "Whether the upstream DNS servers are healthy and fast, and what to change if not.",
            arguments: &[(
                "window",
                "How far back, like -1h or -24h (default -24h).",
                false,
            )],
            text: "Review my upstream DNS servers over {window}.\n\n1. upstream_health: each upstream's health, circuit breaker, failures, and latency.\n2. latency_breakdown by upstream and by stage, for the current and the previous hour.\n3. get_overview (window \"{window}\"): SERVFAIL and latency overall.\n4. The telltale://config resource: each upstream group's members, backup and strategy (get_config section upstreams has each upstream's health and the groups it is in).\n\nSay which upstreams are healthy, which are slow or failing (with numbers), and whether the strategy fits. If a change would help, propose it with plan_update_upstreams (with a reason) and don't apply it.",
        },
    ]
}

/// A prompt's message with its arguments filled in (defaults for the optional ones).
fn render_prompt(p: &Prompt, args: &Value) -> Result<String, String> {
    let mut text = p.text.to_owned();
    for (name, _, required) in p.arguments {
        let v = args
            .get(*name)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let v = match (v, required) {
            (Some(v), _) => v.chars().filter(|c| !c.is_control()).take(200).collect(),
            (None, true) => return Err(format!("`{name}` is required")),
            (None, false) => "-24h".to_owned(),
        };
        text = text.replace(&format!("{{{name}}}"), &v);
    }
    Ok(text)
}

/// REQ: OBS-024 (T13.1) — the plan tools' `simulate` parameter.
const SIMULATE_PARAM: &str = "Optional: also replay the query log over this window (\"24h\", \"7d\"; at most 7 days) and show in preview.simulation what the change would have done to those queries: newly blocked, newly allowed, changed route, changed answer, by name, device, and group. Plans don't simulate unless you pass it (or an operator turned on plans_by_default). Takes seconds; needs the querylog:read scope.";

/// REQ: OBS-024 — the changes `simulate_change` can preview (each a `plan_<kind>` tool).
const SIMULATE_KINDS: &[&str] = &[
    "block_domain",
    "allow_domain",
    "add_list",
    "assign_client",
    "update_group",
];

/// REQ: CLU-013 — plans that need a person's approval: they change what every node serves.
const APPROVAL_ONLY: &[&str] = &["plan_pin_version", "plan_unpin"];

/// REQ: CLU-013, API-016 (ADR-271) — why a plan is for agents only where a person approves each
/// plan (`[agents] require_approval`), when it is: a pin, always, and the removal of the upstream
/// group `default`, which queries that match no route use. The one place that decides it, per
/// call.
fn approval_reason(tool: &str, args: &Value) -> Option<&'static str> {
    if APPROVAL_ONLY.contains(&tool) {
        return Some(
            "pins change what every node serves, so agents may plan them only when an operator approves each plan ([agents] require_approval = true); ask an operator to pin or unpin on the Cluster page",
        );
    }
    (tool == "plan_remove_upstream_group" && s(args, "name").as_deref() == Some("default"))
        .then_some(
            "queries that match no route use the upstream group `default`, so agents may plan its removal only when an operator approves each plan ([agents] require_approval = true)",
        )
}

/// A plan tool's schema with the `simulate` parameter.
fn with_simulate(mut schema: Value) -> Value {
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert(
            "simulate".into(),
            json!({"type": "string", "description": SIMULATE_PARAM}),
        );
    }
    schema
}

/// REQ: OBS-024 — `simulate_change`'s catalog entry: read-only, nothing is planned.
fn simulate_change_entry() -> Value {
    json!({
        "name": "simulate_change",
        "description": "Read-only. Nothing is planned or changed. What would a change have done to the queries already in the query log? Give kind (block_domain, allow_domain, add_list, assign_client, update_group), change (the same arguments as the matching plan_* tool, without reason), and window (\"24h\" default, at most \"7d\"). Every logged query in the window is decided again with and without the change; returns the differences: newly blocked, newly allowed, changed route, changed answer, with the top names (and the deciding list), devices, and groups. Busy (one simulation per node at a time): retry in a few seconds. Needs querylog:read and the write scope of that kind of change.",
        "inputSchema": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": SIMULATE_KINDS},
            "change": {"type": "object", "description": "The plan tool's arguments, e.g. {\"domain\": \"tiktok.com\", \"groups\": [\"kids\"]} for block_domain."},
            "window": {"type": "string", "description": "How far back: 30m, 24h, 7d (default: the configured window, usually 24h)."}
        }, "required": ["kind", "change"], "additionalProperties": false},
        "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
    })
}

/// The catalog as `tools/list` returns it. Annotations state each tool's side effects
/// (AGT-009): reads are read-only; plans change nothing until applied; `apply_plan` and the
/// immediate operations do.
pub fn catalog() -> Value {
    let ann = |read_only: bool, destructive: bool, idempotent: bool| json!({"readOnlyHint": read_only, "destructiveHint": destructive, "idempotentHint": idempotent, "openWorldHint": false});
    let mut out: Vec<Value> = tools()
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": (t.input_schema)(),
                "annotations": ann(true, false, true),
            })
        })
        .collect();
    out.push(simulate_change_entry());
    out.extend(write_tools().iter().map(|t| {
        let schema = (t.input_schema)();
        json!({
            "name": t.name,
            "description": t.description,
            "inputSchema": if t.effect == Effect::Plan && !APPROVAL_ONLY.contains(&t.name) { with_simulate(schema) } else { schema },
            // A plan stores a plan, nothing else; the change is apply_plan's.
            "annotations": match t.effect {
                Effect::Plan => ann(false, false, false),
                Effect::Immediate => ann(false, t.destructive, false),
            },
        })
    }));
    out.extend(plan_tools().into_iter().map(|(name, description, schema, ro, de, idem)| {
        json!({"name": name, "description": description, "inputSchema": schema, "annotations": ann(ro, de, idem)})
    }));
    Value::Array(out)
}

/// Most MCP sessions kept in memory at once (REQ: AGT-009).
const MAX_SESSIONS: usize = 1000;

#[derive(Debug, Default)]
struct SessionTable {
    entries: HashMap<String, (String, u64)>,
    seq: u64,
}

/// MCP sessions: the client software named at `initialize` (AGT-005 attribution).
#[derive(Debug, Default)]
pub struct Sessions(Mutex<SessionTable>);

impl Sessions {
    /// REQ: AGT-005, AGT-009 — registers a new session, evicting only the least-recently-used
    /// entry when at [`MAX_SESSIONS`] so repeated `initialize` calls never wipe active sessions.
    fn start(&self, client: String) -> String {
        let id = crate::auth::crypto::random_id();
        let mut t = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while t.entries.len() >= MAX_SESSIONS && !t.entries.contains_key(&id) {
            let Some(oldest) = t
                .entries
                .iter()
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            t.entries.remove(&oldest);
        }
        t.seq = t.seq.saturating_add(1);
        let seq = t.seq;
        t.entries.insert(id.clone(), (client, seq));
        id
    }
    fn client(&self, id: &str) -> Option<String> {
        let mut t = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        t.seq = t.seq.saturating_add(1);
        let seq = t.seq;
        let (client, seen) = t.entries.get_mut(id)?;
        *seen = seq;
        Some(client.clone())
    }
}

#[derive(Debug, Clone)]
pub struct Mcp {
    /// The REST routes, called in-process with the caller's credentials.
    pub api: Router,
    pub sessions: Arc<Sessions>,
    /// Plans and the approval policy (AGT-007).
    pub auth: Arc<crate::auth::Auth>,
    /// REQ: AGT-005 — the client address of the request being served (`post` sets it), put
    /// on every in-process REST call so lockouts and the audit log see the agent's address.
    pub on_behalf_of: Option<std::net::IpAddr>,
    /// REQ: API-003 (review 06-05) — the request being served came over HTTPS by the rules of
    /// `is_https`; its in-process REST calls say so (and only then).
    pub forwarded_https: bool,
}

/// Who called: their plans key and how the audit log names them.
#[derive(Debug, Clone)]
pub struct Caller {
    pub owner: String,
    pub name: String,
}

fn tool_error(text: impl Into<String>) -> Value {
    json!({"isError": true, "content": [{"type": "text", "text": text.into()}]})
}

/// A tool result: the value as text and as structured content (when it fits).
fn tool_result(v: Value, is_error: bool) -> Value {
    let (text, truncated) = capped(&v);
    let mut result = json!({"content": [{"type": "text", "text": text}], "isError": is_error});
    if !truncated {
        result["structuredContent"] = v;
    }
    result
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn rpc_ok(id: &Value, result: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// REQ: AGT-009 (review 06-07) — takes `n − 1` more requests from an agent token's bucket
/// for a batch of `n` messages (the request took one), so a batch can't multiply its rate.
fn charge_batch(
    auth: &crate::auth::Auth,
    ext: &axum::http::Extensions,
    n: usize,
) -> Result<(), crate::problem::Problem> {
    let Ok(p) = crate::auth::routes::principal(ext) else {
        return Ok(());
    };
    let (Some(grant), crate::auth::Via::Token { id }) = (&p.agent, &p.via) else {
        return Ok(());
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    for _ in 1..n {
        if let Err(wait) = auth.agents().take(id, grant.rate_per_minute, now_ms) {
            return Err(crate::problem::Problem::new(
                crate::problem::Code::RateLimited,
                format!("this agent token is over its request rate; try again in {wait} s"),
            )
            .retry_after(wait));
        }
    }
    Ok(())
}

/// Caps a value at [`MAX_BYTES`] of JSON text (AGT-009).
fn capped(v: &Value) -> (String, bool) {
    let text = serde_json::to_string(v).unwrap_or_default();
    if text.len() <= MAX_BYTES {
        return (text, false);
    }
    let mut cut = MAX_BYTES;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (text[..cut].to_owned(), true)
}

/// REQ: AGT-011 (T7.3) — `missingNodes` for a tool result: the nodes that didn't answer any of
/// its reads (empty when every node in scope did).
fn add_missing_nodes(out: &mut serde_json::Map<String, Value>) {
    let mut missing: Vec<String> = out
        .values()
        .filter_map(|v| v.get("missingNodes").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    missing.sort();
    missing.dedup();
    out.insert("missingNodes".into(), json!(missing));
}

/// `resources/list`.
fn resource_list() -> Value {
    json!({"resources": resources().iter().map(|r| json!({
        "uri": r.uri, "name": r.name, "title": r.title, "description": r.description, "mimeType": "application/json",
    })).collect::<Vec<_>>()})
}

/// `prompts/list`.
fn prompt_list() -> Value {
    json!({"prompts": prompts().iter().map(|p| json!({
        "name": p.name, "title": p.title, "description": p.description,
        "arguments": p.arguments.iter().map(|(n, d, r)| json!({"name": n, "description": d, "required": r})).collect::<Vec<_>>(),
    })).collect::<Vec<_>>()})
}

/// `prompts/get`: the prompt's message with its arguments filled in.
fn get_prompt(id: &Value, msg: &Value) -> Value {
    let p = msg.get("params").cloned().unwrap_or(Value::Null);
    let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
    let args = p.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let Some(pr) = prompts().into_iter().find(|x| x.name == name) else {
        return rpc_error(
            id,
            -32602,
            &format!("prompt `{name}` not found; see prompts/list"),
        );
    };
    match render_prompt(&pr, &args) {
        Err(e) => rpc_error(id, -32602, &format!("{name}: {e}")),
        Ok(text) => rpc_ok(
            id,
            &json!({
                "description": pr.description,
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }),
        ),
    }
}

impl Mcp {
    /// One REST GET as the caller; the body (JSON or problem+json) and whether it succeeded.
    async fn get(&self, path: &str, auth: &HeaderMap, client: Option<&str>) -> (bool, Value) {
        let (status, body) = self.send("GET", path, None, auth, client, &[]).await;
        (status.is_success(), body)
    }

    /// One REST request as the caller, with `extra` headers; the status and the body.
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        auth: &HeaderMap,
        client: Option<&str>,
        extra: &[(&str, String)],
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        for h in ["authorization", "cookie", "x-csrf-token", "x-forwarded-for"] {
            if let Some(v) = auth.get(h) {
                req = req.header(h, v);
            }
        }
        if let Some(c) = client.and_then(|c| HeaderValue::from_str(c).ok()) {
            req = req.header("x-telltale-client", c);
        }
        for (k, v) in extra {
            if let Ok(v) = HeaderValue::from_str(v) {
                req = req.header(*k, v);
            }
        }
        // REQ: AGT-005 — the in-process request has no peer; it acts for the agent's.
        if self.forwarded_https {
            req = req.header("x-forwarded-proto", "https");
        }
        if let Some(ip) = self.on_behalf_of {
            req = req.extension(crate::auth::routes::OnBehalfOf(ip));
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        let Ok(req) = req else {
            return (
                StatusCode::BAD_REQUEST,
                json!({"detail": "bad request path"}),
            );
        };
        let resp = match self.api.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"detail": e.to_string()}),
                );
            }
        };
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 8 << 20)
            .await
            .unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Fills in what a write left out from the entry as it is now (`Write::merge`).
    async fn merge(
        &self,
        w: &mut Write,
        auth: &HeaderMap,
        client: Option<&str>,
    ) -> Result<(), String> {
        let Some((kind, name)) = w.merge.clone() else {
            return Ok(());
        };
        let Some(Value::Object(body)) = w.body.as_mut() else {
            return Ok(());
        };
        if kind == "client" {
            let (ok, list) = self
                .get("/api/v1/clients?lastSeen=false", auth, client)
                .await;
            if !ok {
                return Err(format!("reading the devices failed: {list}"));
            }
            let found = list
                .get("items")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items.iter().find(|d| {
                        d.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.eq_ignore_ascii_case(&name))
                            && d.get("source").and_then(Value::as_str) != Some("seen")
                    })
                });
            match found {
                Some(d) => {
                    for k in ["match", "groups"] {
                        if !body.contains_key(k)
                            && let Some(v) = d.get(k)
                        {
                            body.insert(k.into(), v.clone());
                        }
                    }
                }
                None if body.contains_key("name") => {
                    return Err(format!(
                        "no named device `{name}` (plan_assign_client names a new one)"
                    ));
                }
                None if !body.contains_key("match") => {
                    if name.parse::<std::net::IpAddr>().is_ok() {
                        body.insert("match".into(), json!([name]));
                    } else {
                        return Err(format!(
                            "`{name}` is a new device: give `match` (its IPs, MACs, or id:<client-id>)"
                        ));
                    }
                }
                None => {}
            }
            return Ok(());
        }
        let (ok, list) = self
            .get(&format!("/api/v1/config/entries?kind={kind}"), auth, client)
            .await;
        if !ok {
            return Err(format!(
                "reading the current {kind} failed (needs config:read): {list}"
            ));
        }
        let current = list
            .get("items")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|e| e.get("name").and_then(Value::as_str) == Some(name.as_str()))
            });
        if let Some(Value::Object(def)) = current.and_then(|e| e.get("definition")) {
            for (k, v) in def {
                // REQ: FLT-019 — a service is keyed by `id`: its `name` is a field like any other.
                if (k != "name" || kind == "service") && !body.contains_key(k) {
                    body.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(())
    }

    /// REQ: AGT-007 — a write tool: a plan (dry run, stored), or an immediate operation.
    async fn call_write(
        &self,
        tool: &WriteTool,
        args: &Value,
        auth: &HeaderMap,
        client: Option<&str>,
        caller: Option<&Caller>,
    ) -> Value {
        let Some(caller) = caller else {
            return tool_error("sign in to use write tools");
        };
        let Some(reason) = s(args, "reason") else {
            return tool_error(format!(
                "{}: `reason` is required: say why (it goes into the audit log)",
                tool.name
            ));
        };
        let mut w = match (tool.write)(args) {
            Ok(w) => w,
            Err(e) => return tool_error(format!("{}: {e}", tool.name)),
        };
        if let Err(e) = self.merge(&mut w, auth, client).await {
            return tool_error(format!("{}: {e}", tool.name));
        }
        let why = [("x-telltale-reason", reason.clone())];
        // REQ: CLU-013, API-016 — like cluster promotion, pins (and the removal of the upstream
        // group `default`) are for agents only where a person approves each plan (spec/13).
        if let Some(why) = approval_reason(tool.name, args)
            && !self.auth.agents().require_approval()
        {
            return tool_error(format!("{}: {why}", tool.name));
        }
        if tool.effect == Effect::Immediate {
            let (status, body) = self
                .send(w.method, &w.path, w.body.as_ref(), auth, client, &why)
                .await;
            return tool_result(
                json!({"done": w.summary, "result": body}),
                !status.is_success(),
            );
        }
        let (status, preview, note) = self.plan_dry_run(&w, args, auth, client, &why).await;
        if !status.is_success() {
            return tool_result(json!({"error": preview, "planned": false}), true);
        }
        let Some(version) = preview.get("configVersion").and_then(Value::as_u64) else {
            return tool_error(format!(
                "{}: the dry run didn't report a config version",
                tool.name
            ));
        };
        let needs_approval = self.auth.agents().require_approval();
        let now = crate::plans::now();
        let plan = self.auth.plans().add(crate::plans::Plan {
            id: format!("plan_{}", crate::auth::crypto::random_id()),
            tool: tool.name.to_owned(),
            summary: w.summary,
            method: w.method.to_owned(),
            path: w.path,
            body: w.body,
            preview,
            config_version: version,
            reason,
            requested_by: caller.name.clone(),
            owner: caller.owner.clone(),
            created_unix_seconds: now,
            expires_unix_seconds: now + crate::plans::TTL_SECS,
            state: if needs_approval { "pending" } else { "ready" }.into(),
            needs_approval,
            decided_by: None,
            result: None,
        });
        let next = if needs_approval {
            "An operator has to approve this plan (Agent changes in the web UI) before apply_plan works. It expires in 10 minutes."
        } else {
            "Nothing has changed yet. Call apply_plan with the planId to make the change (within 10 minutes), or discard_plan."
        };
        let mut shown = plan.preview;
        if plan.path.starts_with("/api/v1/services/") {
            compact_service_change(&mut shown, PREVIEW_RULE_BYTES);
        }
        let mut out = json!({"planId": plan.id, "state": plan.state, "summary": plan.summary, "preview": shown, "expiresInSeconds": crate::plans::TTL_SECS, "next": next});
        if let (Some(n), Some(o)) = (note, out.as_object_mut()) {
            o.insert("note".into(), n.into());
        }
        tool_result(out, false)
    }

    /// A plan's dry run. REQ: OBS-024 — with `simulate` when asked, otherwise `auto` (only if
    /// an operator turned on `plans_by_default`); a busy node gives the plan without the
    /// estimate, and a note saying so.
    async fn plan_dry_run(
        &self,
        w: &Write,
        args: &Value,
        auth: &HeaderMap,
        client: Option<&str>,
        why: &[(&str, String)],
    ) -> (StatusCode, Value, Option<&'static str>) {
        let sep = if w.path.contains('?') { '&' } else { '?' };
        let simulate = s(args, "simulate").unwrap_or_else(|| "auto".to_owned());
        let dry = format!("{}{sep}dryRun=true&simulate={}", w.path, enc(&simulate));
        let (status, preview) = self
            .send(w.method, &dry, w.body.as_ref(), auth, client, why)
            .await;
        if status == StatusCode::CONFLICT
            && preview.get("code").and_then(Value::as_str) == Some("simulation_busy")
        {
            let plain = format!("{}{sep}dryRun=true", w.path);
            let (status, preview) = self
                .send(w.method, &plain, w.body.as_ref(), auth, client, why)
                .await;
            return (
                status,
                preview,
                Some(
                    "impact not estimated: the node was busy with another simulation (retry the plan with simulate to get it)",
                ),
            );
        }
        (status, preview, None)
    }

    /// REQ: OBS-024 (T13.1) — `simulate_change`: the matching plan tool's dry run with
    /// `simulate`, and only its simulation. Nothing is stored or audited.
    async fn call_simulate_change(
        &self,
        args: &Value,
        auth: &HeaderMap,
        client: Option<&str>,
        caller: Option<&Caller>,
    ) -> Value {
        if caller.is_none() {
            return tool_error("sign in to simulate changes");
        }
        let kind = s(args, "kind").unwrap_or_default();
        if !SIMULATE_KINDS.contains(&kind.as_str()) {
            return tool_error(format!(
                "simulate_change: `kind` must be one of {}",
                SIMULATE_KINDS.join(", ")
            ));
        }
        let name = format!("plan_{kind}");
        let Some(tool) = write_tools().into_iter().find(|t| t.name == name) else {
            return tool_error(format!("simulate_change: no tool {name}"));
        };
        let change = args.get("change").cloned().unwrap_or_else(|| json!({}));
        let mut w = match (tool.write)(&change) {
            Ok(w) => w,
            Err(e) => return tool_error(format!("simulate_change ({kind}): {e}")),
        };
        if let Err(e) = self.merge(&mut w, auth, client).await {
            return tool_error(format!("simulate_change ({kind}): {e}"));
        }
        let window = s(args, "window").unwrap_or_else(|| "true".to_owned());
        let sep = if w.path.contains('?') { '&' } else { '?' };
        let path = format!("{}{sep}dryRun=true&simulate={}", w.path, enc(&window));
        // A dry run changes nothing; agents still say why on every PUT.
        let why = [("x-telltale-reason", "simulate_change (dry run)".to_owned())];
        let (status, preview) = self
            .send(w.method, &path, w.body.as_ref(), auth, client, &why)
            .await;
        if !status.is_success() {
            return tool_result(json!({"error": preview}), true);
        }
        tool_result(
            json!({"change": w.summary, "simulation": preview.get("simulation").cloned().unwrap_or(Value::Null)}),
            false,
        )
    }

    /// REQ: AGT-007 — `apply_plan`, `discard_plan`, `list_plans`.
    async fn call_plan_tool(
        &self,
        name: &str,
        args: &Value,
        auth: &HeaderMap,
        client: Option<&str>,
        caller: Option<&Caller>,
    ) -> Value {
        let Some(caller) = caller else {
            return tool_error("sign in to use plans");
        };
        if name == "list_plans" {
            let (ok, mut body) = self.get("/api/v1/plans", auth, client).await;
            if let Some(plans) = body.get_mut("items").and_then(Value::as_array_mut) {
                plans.iter_mut().for_each(compact_listed_plan);
            }
            return tool_result(body, !ok);
        }
        let Some(id) = s(args, "planId") else {
            return tool_error(format!("{name}: `planId` is required"));
        };
        let plans = self.auth.plans();
        if name == "discard_plan" {
            return match plans.transition(
                &id,
                &["pending", "ready", "approved"],
                "discarded",
                Some(&caller.owner),
                None,
            ) {
                Ok(p) => tool_result(json!({"planId": p.id, "state": p.state}), false),
                Err(e) => tool_result(serde_json::to_value(&e).unwrap_or_default(), true),
            };
        }
        let was = plans.get(&id).map(|p| p.state);
        let plan = match plans.transition(
            &id,
            &["ready", "approved"],
            "applying",
            Some(&caller.owner),
            None,
        ) {
            Ok(p) => p,
            Err(e) => return tool_result(serde_json::to_value(&e).unwrap_or_default(), true),
        };
        // The write as planned: refused (412) if the configuration changed since; the plan ID
        // makes a retry return the first answer.
        let extra = [
            ("x-telltale-reason", plan.reason.clone()),
            ("if-match", format!("\"{}\"", plan.config_version)),
            ("idempotency-key", plan.id.clone()),
        ];
        let (status, body) = self
            .send(
                &plan.method,
                &plan.path,
                plan.body.as_ref(),
                auth,
                client,
                &extra,
            )
            .await;
        // REQ: AGT-007, AGT-003 (ADR-181) — review round 3 (F3): too many changes running at once
        // (503), or this plan's first apply still running (409 `change_in_progress`): the plan
        // isn't spent; it goes back to what it was, to be applied again.
        let busy = status == StatusCode::SERVICE_UNAVAILABLE
            || body.get("code").and_then(Value::as_str) == Some("change_in_progress");
        if busy
            && let Some(was) = was.filter(|w| w == "ready" || w == "approved")
            && plans
                .transition(&id, &["applying"], &was, Some(&caller.owner), None)
                .is_ok()
        {
            return tool_result(
                json!({"planId": id, "state": was, "summary": plan.summary, "result": body,
                    "hint": "The node is busy with other changes, or this plan's first apply is still running: call apply_plan again in a few seconds."}),
                true,
            );
        }
        let state = if status.is_success() {
            "applied"
        } else if status == StatusCode::PRECONDITION_FAILED {
            "stale"
        } else {
            "failed"
        };
        plans.finish(&id, state, body.clone());
        let mut shown = body;
        if plan.path.starts_with("/api/v1/services/") {
            compact_service_change(&mut shown, PREVIEW_RULE_BYTES);
        }
        let hint = match state {
            "stale" => {
                Some("The configuration changed since this plan was made: make the plan again.")
            }
            _ => None,
        };
        tool_result(
            json!({"planId": id, "state": state, "summary": plan.summary, "result": shown, "hint": hint}),
            state != "applied",
        )
    }

    #[allow(clippy::too_many_lines)] // the dispatch, then the read tools' shared path
    async fn call_tool(
        &self,
        params: &Value,
        auth: &HeaderMap,
        client: Option<&str>,
        caller: Option<&Caller>,
    ) -> Value {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if name == "simulate_change" {
            return self.call_simulate_change(&args, auth, client, caller).await;
        }
        if let Some(w) = write_tools().into_iter().find(|t| t.name == name) {
            return self.call_write(&w, &args, auth, client, caller).await;
        }
        if plan_tools().iter().any(|t| t.0 == name) {
            return self.call_plan_tool(name, &args, auth, client, caller).await;
        }
        let Some(tool) = tools().into_iter().find(|t| t.name == name) else {
            return json!({"isError": true, "content": [{"type": "text", "text": format!("unknown tool `{name}`; see tools/list")}]});
        };
        let calls = match (tool.calls)(&args) {
            Ok(c) => c,
            Err(e) => {
                return json!({"isError": true, "content": [{"type": "text", "text": format!("{name}: {e}")}]});
            }
        };
        let mut out = serde_json::Map::new();
        let mut all_failed = true;
        for (key, path) in calls {
            let (ok, body) = self.get(&path, auth, client).await;
            if ok {
                // REQ: API-016 — the entries are an addition to the answer: whether the call
                // failed is decided by the other reads, as before.
                all_failed &= key == ENTRIES_READ;
                out.insert(key, body);
            } else {
                out.insert(key, json!({"error": body}));
            }
        }
        // REQ: API-016 (ADR-271) — where each entry comes from: the rows cut to kind, name and
        // source in place of the read (their `missingNodes` goes with it); a read that failed
        // stays an error under `entries`, and the section stays.
        if let Some(raw) = out.remove(ENTRIES_READ) {
            let section = s(&args, "section").unwrap_or_default();
            if raw.get("error").is_some() {
                out.insert("entries".into(), raw);
            } else {
                // At most `MAX_ROWS` rows; the answer says when it left rows out, and how many.
                let (entries, total) = cap_entries(fold_entries(entry_kinds(&section), &raw));
                out.insert("entries".into(), entries);
                if let Some(total) = total {
                    out.insert("entriesTruncated".into(), json!(true));
                    out.insert("entriesTotal".into(), json!(total));
                }
            }
        }
        // REQ: API-016 (ADR-298) — the comparison's rows: differences first, never cut mid-answer.
        if name == "settings_diff"
            && let Some(c) = out.get_mut("comparison")
        {
            let include_same = s(&args, "includeSame").as_deref() == Some("true");
            fold_settings_diff(c, include_same);
        }
        // REQ: FLT-017 — a workload's profile: the workload out of the list.
        if name == "get_workload"
            && let Some(c) = s(&args, "name")
        {
            let found = out
                .get("workloads")
                .and_then(|w| w.get("items"))
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .find(|w| {
                            w.get("name").and_then(Value::as_str) == Some(c.as_str())
                                || w.get("key").and_then(Value::as_str) == Some(c.as_str())
                        })
                        .cloned()
                });
            out.remove("workloads");
            out.insert("workload".into(), found.unwrap_or(Value::Null));
        }
        // The device profile picks the device out of the list.
        if (name == "get_client_profile" || name == "get_workload")
            && let Some(c) = s(&args, "client").or_else(|| s(&args, "name"))
            && let Some(Value::Array(items)) =
                out.get("devices").and_then(|d| d.get("items")).cloned()
        {
            // REQ: API-010 (ADR-218, condition 2) — an ID never finds a device here.
            let by_id_value = crate::client_ids::is_id_value(&c);
            let mut found = items.into_iter().find(|d| {
                d.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case(&c))
                    || (!by_id_value
                        && d.get("match")
                            .and_then(Value::as_array)
                            .is_some_and(|m| m.iter().any(|x| x.as_str() == Some(c.as_str()))))
            });
            out.remove("devices");
            // REQ: OBS-001, API-010 (ADR-218, conditions 1 and 9) — a device recognized by client
            // ID: its IDs stay in the configuration views (never in a profile), and its queries are
            // asked for by its name, which the query log searches through the node's history
            // (ADR-301: the rows it names as the device, beside the addresses they came from).
            let mut by_client_id = false;
            if let Some(m) = found
                .as_mut()
                .and_then(|d| d.get_mut("match"))
                .and_then(Value::as_array_mut)
            {
                let before = m.len();
                m.retain(|x| !x.as_str().is_some_and(crate::client_ids::is_id_value));
                by_client_id = m.len() != before;
            }
            // The query log is searched by the IP given; a Kubernetes workload (`ns/kind/name`) by
            // its name (FLT-017); a device recognized by client ID by its name (which the query log
            // searches through the node's history: ADR-301); any other configured device by its name too (REQ: OBS-003,
            // OBS-025, AGT-005, ADR-229): the query log searches every address it is looked up at,
            // not the first of its keys alone. A device whose name reads as an address would be
            // searched as that address: it keeps the first of its address keys, as it had.
            let ip = if by_client_id
                || c.parse::<std::net::IpAddr>().is_ok()
                || c.split('/').count() == 3
            {
                Some(c.clone())
            } else {
                found
                    .as_ref()
                    .and_then(|d| d.get("name"))
                    .and_then(Value::as_str)
                    .filter(|n| n.parse::<std::net::IpAddr>().is_err())
                    .map(str::to_owned)
                    .or_else(|| {
                        found
                            .as_ref()
                            .and_then(|d| d.get("match"))
                            .and_then(Value::as_array)
                            .and_then(|m| {
                                m.iter()
                                    .filter_map(Value::as_str)
                                    // An address, or a single-host network (`/32`, `/128`).
                                    .map(|x| x.trim_end_matches("/32").trim_end_matches("/128"))
                                    .find(|x| x.parse::<std::net::IpAddr>().is_ok())
                                    .map(str::to_owned)
                            })
                    })
            };
            out.insert("device".into(), found.unwrap_or(Value::Null));
            // REQ: OBS-025 — what it looks like.
            let (ok, body) = self
                .get(
                    &format!("/api/v1/clients/{}/identity", enc(&c)),
                    auth,
                    client,
                )
                .await;
            out.insert(
                "identity".into(),
                if ok { body } else { json!({"error": body}) },
            );
            // REQ: OBS-031 — the dominant period and share per domain, without the bins.
            let (ok, body) = self
                .get(
                    &format!("/api/v1/clients/{}/rhythm?bins=false", enc(&c)),
                    auth,
                    client,
                )
                .await;
            out.insert(
                "rhythm".into(),
                if ok { body } else { json!({"error": body}) },
            );
            if let Some(ip) = ip {
                let from = s(&args, "window").unwrap_or_else(|| "-24h".into());
                for (key, extra) in [
                    ("recentQueries", "&limit=50"),
                    ("slowQueries", "&minLatencyMs=200&limit=20"),
                ] {
                    let path = format!(
                        "/api/v1/queries?client={}&from={}{extra}{}",
                        enc(&ip),
                        enc(&from),
                        scope_q(&args)
                    );
                    let (ok, body) = self.get(&path, auth, client).await;
                    out.insert(key.into(), if ok { body } else { json!({"error": body}) });
                }
            } else {
                out.insert(
                    "recentQueries".into(),
                    json!({"error": "no IP address known for this device"}),
                );
            }
        }
        // REQ: AGT-009 (GitHub issue #254)
        if name == "list_effectiveness"
            && let Some(read) = out.get_mut("lists")
            && let Err(e) = page_lists(read, &args)
        {
            return json!({"isError": true, "content": [{"type": "text", "text": format!("{name}: {e}")}]});
        }
        // REQ: FLT-019, AGT-009
        if name == "list_services"
            && let Some(read) = out.get_mut("services")
            && let Err(e) = page_services(read, &args)
        {
            return json!({"isError": true, "content": [{"type": "text", "text": format!("{name}: {e}")}]});
        }
        // REQ: AGT-009 (GitHub issue #259)
        if name == "cluster_status"
            && let Some(view) = out.get_mut("cluster")
        {
            compact_cluster(view);
        }
        // REQ: OBS-033 — the overview's changes: how many, and the latest three.
        if name == "get_overview"
            && let Some(page) = out.get("changes").cloned()
        {
            out.insert("changes".into(), changes_digest(&page));
        }
        add_missing_nodes(&mut out);
        let structured = Value::Object(out);
        let (text, truncated) = capped(&structured);
        let mut content = vec![json!({"type": "text", "text": text})];
        if truncated {
            // REQ: AGT-009 (GitHub issue #259) — only offer arguments to a tool that has some.
            let takes_none = (tool.input_schema)()["properties"]
                .as_object()
                .is_none_or(serde_json::Map::is_empty);
            let next = if takes_none {
                "the JSON above is incomplete, and this tool takes no arguments to narrow it"
            } else {
                "narrow the filters or page with `cursor`/`limit`"
            };
            content.push(json!({"type": "text", "text": format!("(truncated at {} KiB: {next})", MAX_BYTES / 1024)}));
        }
        let mut result = json!({"content": content, "isError": all_failed});
        if !truncated {
            result["structuredContent"] = structured;
        }
        result
    }

    /// `resources/read`: the resource's REST reads, as the caller, in one JSON document.
    async fn read_resource(
        &self,
        id: &Value,
        msg: &Value,
        headers: &HeaderMap,
        client: Option<&str>,
    ) -> Value {
        let uri = msg
            .get("params")
            .and_then(|p| p.get("uri"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(r) = resources().into_iter().find(|r| r.uri == uri) else {
            return rpc_error(
                id,
                -32002,
                &format!("resource `{uri}` not found; see resources/list"),
            );
        };
        let mut doc = serde_json::Map::new();
        for (key, path) in r.reads {
            let (ok, mut body) = self.get(path, headers, client).await;
            // REQ: AGT-009 (GitHub issue #259) — as the `cluster_status` tool.
            if ok && *key == "cluster" {
                compact_cluster(&mut body);
            }
            doc.insert(
                (*key).to_owned(),
                if ok { body } else { json!({"error": body}) },
            );
        }
        let (text, truncated) = capped(&Value::Object(doc));
        let mut contents =
            vec![json!({"uri": r.uri, "mimeType": "application/json", "text": text})];
        // REQ: AGT-009 (review 06-07) — a cut document says so, as tool results do.
        if truncated {
            contents.push(json!({"uri": r.uri, "mimeType": "text/plain", "text": format!("(truncated at {} KiB: the JSON above is incomplete; use the tools for narrower reads)", MAX_BYTES / 1024)}));
        }
        rpc_ok(id, &json!({"contents": contents}))
    }

    /// One JSON-RPC message; `None` for notifications.
    pub async fn handle(
        &self,
        msg: &Value,
        headers: &HeaderMap,
        session: Option<&str>,
        caller: Option<&Caller>,
    ) -> (Option<Value>, Option<String>) {
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let is_notification = msg.get("id").is_none();
        let client = session.and_then(|s| self.sessions.client(s));
        let reply = match method {
            "initialize" => {
                let p = msg.get("params").cloned().unwrap_or(Value::Null);
                let asked = p
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PROTOCOL_VERSION);
                let version = if SUPPORTED.contains(&asked) {
                    asked
                } else {
                    PROTOCOL_VERSION
                };
                let info = p.get("clientInfo").cloned().unwrap_or(Value::Null);
                let who = format!(
                    "{}/{}",
                    info.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("mcp-client"),
                    info.get("version").and_then(Value::as_str).unwrap_or("?")
                )
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect::<String>();
                let sid = self.sessions.start(who);
                let result = json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}, "resources": {"listChanged": false}, "prompts": {"listChanged": false}},
                    "serverInfo": {"name": "telltaledns", "title": "TelltaleDNS", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": "TelltaleDNS is a filtering DNS resolver. Start with get_overview, then narrow down with top_items, search_queries, get_client_profile, latency_breakdown, and upstream_health; explain_decision says why a name was blocked or routed. Times take relative offsets like -1h. To change something, a plan_* tool returns a planId and a preview without changing anything; apply_plan makes the change (an operator may have to approve it first). flush_cache, pause_blocking, and resume_blocking act at once. Every write needs a `reason`.",
                });
                return (Some(rpc_ok(&id, &result)), Some(sid));
            }
            "ping" => Some(rpc_ok(&id, &json!({}))),
            "tools/list" => Some(rpc_ok(&id, &json!({"tools": catalog()}))),
            // REQ: AGT-010 (T7.2) — resources and prompts.
            "resources/list" => Some(rpc_ok(&id, &resource_list())),
            "resources/templates/list" => Some(rpc_ok(&id, &json!({"resourceTemplates": []}))),
            "resources/read" => Some(
                self.read_resource(&id, msg, headers, client.as_deref())
                    .await,
            ),
            "prompts/list" => Some(rpc_ok(&id, &prompt_list())),
            "prompts/get" => Some(get_prompt(&id, msg)),
            "tools/call" => {
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                Some(rpc_ok(
                    &id,
                    &self
                        .call_tool(&params, headers, client.as_deref(), caller)
                        .await,
                ))
            }
            m if m.starts_with("notifications/") => None,
            _ if is_notification => None,
            other => Some(rpc_error(
                &id,
                -32601,
                &format!("method `{other}` not found"),
            )),
        };
        (reply, None)
    }
}

/// `POST /mcp`: one JSON-RPC message (or a batch) in, JSON out (Streamable HTTP, no SSE).
pub async fn post(
    State(mcp): State<Mcp>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: axum::body::Bytes,
) -> Response {
    // REQ: AGT-005 — every REST call made for this request carries its client address.
    let ip = crate::auth::routes::remote(&mcp.auth, &ext, &headers);
    let mcp = Mcp {
        on_behalf_of: Some(ip),
        forwarded_https: crate::auth::routes::is_https(&mcp.auth, &ext, &headers),
        ..mcp
    };
    // The caller, for plans (AGT-007): the session or token, and its audit name.
    let caller = crate::auth::routes::principal(&ext).ok().map(|p| Caller {
        owner: crate::plans::owner_key(&p),
        name: mcp.auth.actor(&p, ip, None).name,
    });
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        let e = rpc_error(&Value::Null, -32700, "parse error: the body isn't JSON");
        return (StatusCode::BAD_REQUEST, axum::Json(e)).into_response();
    };
    let session = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut new_session = None;
    let reply = if let Value::Array(batch) = &msg {
        // REQ: AGT-009 — one request can't queue up an unbounded amount of work.
        if batch.len() > MAX_BATCH {
            let e = rpc_error(
                &Value::Null,
                -32600,
                &format!("at most {MAX_BATCH} messages in a batch"),
            );
            return (StatusCode::BAD_REQUEST, axum::Json(e)).into_response();
        }
        // REQ: AGT-009 — each message counts against an agent's rate, as its own request
        // would (the request itself took one).
        if let Err(p) = charge_batch(&mcp.auth, &ext, batch.len()) {
            return p.into_response();
        }
        let mut out = Vec::new();
        for m in batch {
            let (r, sid) = mcp
                .handle(m, &headers, session.as_deref(), caller.as_ref())
                .await;
            new_session = new_session.or(sid);
            out.extend(r);
        }
        (!out.is_empty()).then_some(Value::Array(out))
    } else {
        let (r, sid) = mcp
            .handle(&msg, &headers, session.as_deref(), caller.as_ref())
            .await;
        new_session = sid;
        r
    };
    let mut resp = match reply {
        Some(v) => axum::Json(v).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    };
    if let Some(sid) = new_session.and_then(|s| HeaderValue::from_str(&s).ok()) {
        resp.headers_mut().insert("mcp-session-id", sid);
    }
    resp
}

/// `GET /mcp`: no server-initiated stream (every answer comes with its request).
pub async fn get() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [("allow", "POST")]).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: AGT-006 — the committed catalog is what the server lists (names, descriptions, and
    // schemas are a contract with agents).
    #[test]
    fn agt_006_committed_tool_catalog_matches() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/mcp-tools.json");
        let now = serde_json::to_string_pretty(&catalog()).unwrap() + "\n";
        if std::env::var_os("UPDATE_MCP").is_some() {
            std::fs::write(&path, &now).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == now,
            "docs/api/mcp-tools.json is out of date: run UPDATE_MCP=1 cargo test -p telltale-api agt_006_committed"
        );
    }

    // REQ: API-002, FLT-004 (ADR-261) — the summary of a plan, which every reader of the plans and
    // the audit log sees, names an address without a token or a password in it.
    #[test]
    fn api_002_a_plan_summary_names_no_credentials() {
        let secret = "https://u:SECRET4@dns.example/dns-query?token=SECRET5";
        let cases = [
            (
                "check_upstream",
                json!({"upstream": {"url": secret}, "reason": "r"}),
            ),
            (
                "check_list",
                json!({"list": {"url": secret}, "reason": "r"}),
            ),
            (
                "plan_add_list",
                json!({"name": "ads", "url": secret, "reason": "r"}),
            ),
            (
                "plan_forward_domain",
                json!({"domain": "corp.example", "servers": ["10.0.0.53", secret], "reason": "r"}),
            ),
        ];
        let tools = write_tools();
        for (name, a) in cases {
            let tool = tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("no tool {name}"));
            let w = (tool.write)(&a).unwrap();
            assert!(
                !w.summary.contains("SECRET") && w.summary.contains("(hidden)"),
                "{name}: {}",
                w.summary
            );
        }
    }

    // REQ: AGT-005, OBS-038 (ADR-186) — plan_set_anomaly_mute offers every kind of finding the
    // engine reports, in its order, so a new kind can't be left out of the tool.
    #[test]
    fn agt_005_the_mute_tool_offers_every_finding_kind() {
        let tools = write_tools();
        let tool = tools
            .iter()
            .find(|t| t.name == "plan_set_anomaly_mute")
            .unwrap();
        let offered = (tool.input_schema)()["properties"]["kinds"]["items"]["enum"].clone();
        let kinds: Vec<&str> = telltale_telemetry::anomaly::Kind::ALL
            .iter()
            .map(|k| k.label())
            .collect();
        assert_eq!(offered, json!(kinds));
    }

    // AGT-009 — every tool states its side effects (description and annotations agree);
    // results are capped.
    #[test]
    fn agt_009_tools_state_side_effects_and_results_are_capped() {
        for t in catalog().as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            let d = t["description"].as_str().unwrap();
            let ro = t["annotations"]["readOnlyHint"].as_bool().unwrap();
            assert_eq!(d.starts_with("Read-only."), ro, "{name}");
            if name.starts_with("plan_") {
                assert!(
                    d.starts_with("Plans a change (nothing changes until apply_plan)."),
                    "{name}"
                );
                assert!(
                    t["inputSchema"]["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("reason")),
                    "{name}"
                );
            }
            assert_eq!(t["inputSchema"]["type"], "object", "{name}");
        }
        let big = json!({"items": vec!["x".repeat(100); 1000]});
        let (text, cut) = capped(&big);
        assert!(cut && text.len() <= MAX_BYTES);
        assert!(!capped(&json!({"a": 1})).1);
    }

    // REQ: AGT-011, CLU-007 (ADR-303) — what `search_queries` and the REST parameter tell a caller a
    // site scope reads: the rows of the site's nodes, wherever kept, and no other site's.
    #[test]
    fn agt_011_search_queries_text_says_what_a_site_scope_reads() {
        let t = tools();
        let tool = t.iter().find(|x| x.name == "search_queries").unwrap();
        assert!(
            tool.description
                .contains("`scope` of `site:<name>` or `node:<id>`"),
            "{}",
            tool.description
        );
        assert!(
            tool.description.contains("delivered to another node"),
            "{}",
            tool.description
        );
    }

    // REQ: AGT-006, API-010, OBS-003 (ADR-229, ADR-231, ADR-301) — what `search_queries` tells a
    // caller about `client`: an address, the name of a configured device (searched at every address it
    // has, up to 64) or a workload; the name of a device recognized by client ID is searched through
    // this node's history (its rows carry that name, `clientName` and `byClientId`, beside the
    // address in `client`), with what such a search does not find, and the one refusal left.
    #[test]
    fn agt_006_search_queries_text_says_what_client_takes_including_a_client_id_device() {
        let t = tools();
        let tool = t.iter().find(|x| x.name == "search_queries").unwrap();
        for word in ["byClientId", "clientName"] {
            assert!(
                tool.description.contains(word),
                "{word}: {}",
                tool.description
            );
        }
        assert!(
            !tool.description.contains("until it names"),
            "{}",
            tool.description
        );
        // A row written at privacy level 2 holds no address: only a row read there shows one.
        assert!(
            tool.description
                .contains("a row written at level 2 holds none"),
            "{}",
            tool.description
        );
        let client = (tool.input_schema)()["properties"]["client"]["description"]
            .as_str()
            .unwrap()
            .to_owned();
        // A configured device is found by its name, at every address it has.
        assert!(client.contains("device name"), "{client}");
        assert!(client.contains("up to 64"), "{client}");
        assert!(client.contains("workload"), "{client}");
        assert!(client.contains("address"), "{client}");
        // The name of a device recognized by client ID is searched by (this node's own rows, by the
        // history); only a negated search is refused, with the reason, and a privacy level hides it.
        for word in [
            "recognized by client ID",
            "searched by its name",
            "client_id_device_unsupported",
            "privacy_level",
        ] {
            assert!(client.contains(word), "{word}: {client}");
        }
        assert!(
            !client.contains("can't be given by its name yet"),
            "the search is no longer refused: {client}"
        );
        // The tool text says what a search by the name does not find, in plain words: a pod's rows
        // are found only while the pod has not delivered them (the log shrinks as parts ship), and
        // `shippedNotSearched` says that rows shipped here were not searched.
        for word in [
            "found by its name too",
            "shippedNotSearched",
            "before this node's history",
            "until the pod delivers",
            "give a time range",
            "clientName",
            "byClientId",
        ] {
            assert!(
                tool.description.contains(word),
                "{word}: {}",
                tool.description
            );
        }
        assert!(
            !tool.description.contains("isn't available yet"),
            "{}",
            tool.description
        );
    }

    // REQ: AGT-006, OBS-003 (ADR-301) — the profile tool asks `/queries` by the device's name, so a
    // device recognized by client ID shows its recent and slow queries: this node's rows the log
    // names as it. The text says that, and no longer says they are "not available yet".
    #[test]
    fn agt_006_the_profile_text_says_a_client_id_devices_recent_queries_are_its_rows() {
        let t = tools();
        let tool = t.iter().find(|x| x.name == "get_client_profile").unwrap();
        assert!(
            !tool.description.contains("not available yet"),
            "{}",
            tool.description
        );
        for word in [
            "recognized by client ID",
            "rows the log names as it",
            "its IDs are never shown",
        ] {
            assert!(
                tool.description.contains(word),
                "{word}: {}",
                tool.description
            );
        }
    }

    #[test]
    fn agt_006_tool_arguments_become_rest_queries() {
        let t = tools();
        let find = |n: &str| t.iter().find(|x| x.name == n).unwrap();
        let q =
            (find("search_queries").calls)(&json!({"client": "tv room", "limit": 999})).unwrap();
        assert_eq!(q[0].1, "/api/v1/queries?client=tv%20room&limit=200");
        assert!((find("top_items").calls)(&json!({})).is_err());
        assert!((find("get_config").calls)(&json!({"section": "users"})).is_err());
        // AGT-011 — scope passes through to every analytics read.
        for (tool, args) in [
            ("get_overview", json!({"scope": "site:home pi"})),
            (
                "top_items",
                json!({"kind": "domains", "scope": "site:home pi"}),
            ),
            ("search_queries", json!({"scope": "site:home pi"})),
            (
                "latency_breakdown",
                json!({"by": "stage", "scope": "site:home pi"}),
            ),
        ] {
            let q = (find(tool).calls)(&args).unwrap();
            assert!(
                q[0].1.contains("scope=site:home%20pi"),
                "{tool}: {}",
                q[0].1
            );
            assert!(
                (find(tool).input_schema)()["properties"]["scope"].is_object(),
                "{tool}"
            );
        }
    }

    // AGT-010 — prompts name real tools, and fill in their arguments.
    #[test]
    fn agt_010_prompts_and_resources() {
        let names: Vec<String> = catalog()
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        for p in prompts() {
            // Every word that looks like a tool name is one.
            for w in p
                .text
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            {
                if w.contains('_')
                    && w.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    && !w.starts_with('_')
                {
                    assert!(
                        names.contains(&w.to_owned()) || w == "plan_",
                        "{}: unknown tool {w}",
                        p.name
                    );
                }
            }
        }
        let inv = prompts()
            .into_iter()
            .find(|p| p.name == "investigate_device")
            .unwrap();
        let t = render_prompt(&inv, &json!({"client": "tv"})).unwrap();
        assert!(
            t.contains("\"tv\"") && t.contains("-24h") && !t.contains('{'),
            "{t}"
        );
        assert!(render_prompt(&inv, &json!({})).is_err());
        for r in resources() {
            assert!(r.uri.starts_with("telltale://"));
            for (_, path) in r.reads {
                assert!(path.starts_with("/api/v1/"), "{path}");
            }
        }
    }

    // AGT-007 — write tools become REST writes.
    #[test]
    fn agt_007_write_tools_become_rest_writes() {
        let t = write_tools();
        let find = |n: &str| t.iter().find(|x| x.name == n).unwrap();
        let w = (find("plan_block_domain").write)(
            &json!({"domain": "Ads.Example.", "groups": ["kids"], "forMinutes": 60, "reason": "r"}),
        )
        .unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("PUT", "/api/v1/rules/agent-block-ads-example")
        );
        assert_eq!(w.body.as_ref().unwrap()["action"], "block");
        assert_eq!(w.body.as_ref().unwrap()["groups"], json!(["kids"]));
        assert!(
            w.summary.contains("for kids for 60 minutes"),
            "{}",
            w.summary
        );
        assert!((find("plan_add_list").write)(&json!({"name": "x"})).is_err());
        let g =
            (find("plan_update_group").write)(&json!({"name": "kids", "blockMode": "nxdomain"}))
                .unwrap();
        assert_eq!(g.body.unwrap()["block_mode"], "nxdomain");
        assert_eq!(g.merge, Some(("group", "kids".to_owned())));
        assert!((find("pause_blocking").write)(&json!({})).is_err());
    }

    // REQ: UPS-013, AGT-007 (ADR-264) — the upstream group tool carries `backup` into the group's
    // body (named in the summary), in the order given, and leaves it out when the agent didn't give
    // it; it is declared in the tool's input schema, which is closed to other keys.
    #[test]
    fn ups_013_plan_update_upstreams_carries_backup() {
        let t = write_tools();
        let tool = t
            .iter()
            .find(|x| x.name == "plan_update_upstreams")
            .unwrap();
        let w = (tool.write)(&json!({
            "kind": "upstream_group", "name": "default", "backup": ["pub", "pub2"], "reason": "r"
        }))
        .unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("PUT", "/api/v1/upstream-groups/default")
        );
        assert_eq!(w.body.as_ref().unwrap()["backup"], json!(["pub", "pub2"]));
        assert!(w.summary.contains("backup"), "{}", w.summary);
        let w = (tool.write)(&json!({
            "kind": "upstream_group", "name": "default", "members": ["a"], "reason": "r"
        }))
        .unwrap();
        assert!(w.body.as_ref().unwrap().get("backup").is_none());
        let schema = (tool.input_schema)();
        assert_eq!(schema["properties"]["backup"]["type"], "array", "{schema}");
        let doc = schema["properties"]["backup"]["description"]
            .as_str()
            .unwrap();
        assert!(
            doc.contains("No backup gets a name while a regular member's breaker is closed"),
            "{doc}"
        );
        // REQ: UPS-014 (ADR-277) — the one exception is appended at the end of that sentence.
        assert!(
            doc.contains(
                "is closed, except while an admin has this group ask its backups first for a failover test (ADR-277). Not members"
            ),
            "{doc}"
        );
    }

    // REQ: UPS-014, AGT-007 (ADR-277) — the failover test tools: the plan tool needs a group and a
    // reason, POSTs the test to the node (local by default) with the probes as given (left out when
    // not given: the node's default), says in its summary what happens (a run of probes only says
    // that no household name moves), and is not marked destructive; the read tool reads the node's
    // state.
    #[test]
    fn ups_014_failover_test_tools() {
        let t = write_tools()
            .into_iter()
            .find(|t| t.name == "plan_failover_test")
            .unwrap();
        assert!(matches!(t.effect, Effect::Plan) && !t.destructive);
        let w =
            (t.write)(&json!({"group": "default", "reason": "do the backups answer?"})).unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("POST", "/api/v1/nodes/local/failover-test")
        );
        assert_eq!(
            w.body,
            Some(json!({"group": "default", "forSecs": 60, "reason": "do the backups answer?"}))
        );
        assert!(
            w.summary.contains("asks its backups first"),
            "{}",
            w.summary
        );
        let w = (t.write)(
            &json!({"node": "pi", "group": "g", "forSecs": 30, "probes": false, "reason": "r"}),
        )
        .unwrap();
        assert_eq!(w.path, "/api/v1/nodes/pi/failover-test");
        assert_eq!(
            w.body,
            Some(json!({"group": "g", "forSecs": 30, "probes": false, "reason": "r"}))
        );
        let w = (t.write)(&json!({"group": "g", "probesOnly": true, "reason": "r"})).unwrap();
        assert_eq!(w.body.as_ref().unwrap()["probesOnly"], true);
        assert!(
            w.summary.contains("no household name moves"),
            "{}",
            w.summary
        );
        assert!(
            (t.write)(&json!({"reason": "r"})).is_err(),
            "a group is required"
        );
        assert!(
            (t.write)(&json!({"group": "g"})).is_err(),
            "a reason is required"
        );
        assert!(
            (t.write)(&json!({"group": "g", "probes": "yes", "reason": "r"})).is_err(),
            "probes is a boolean"
        );
        let schema = (t.input_schema)();
        assert_eq!(schema["required"], json!(["group", "reason"]));
        assert_eq!(schema["properties"]["forSecs"]["minimum"], 15);
        assert_eq!(schema["properties"]["forSecs"]["maximum"], 300);
        assert_eq!(schema["properties"]["probesOnly"]["type"], "boolean");
        assert!(
            t.description.contains("ops:failover_test"),
            "{}",
            t.description
        );
        let r = tools()
            .into_iter()
            .find(|t| t.name == "failover_test_status")
            .unwrap();
        assert_eq!(
            (r.calls)(&json!({})).unwrap()[0].1,
            "/api/v1/nodes/local/failover-test"
        );
        assert_eq!(
            (r.calls)(&json!({"node": "pi"})).unwrap()[0].1,
            "/api/v1/nodes/pi/failover-test"
        );
        assert!(r.description.contains("failover test"), "{}", r.description);
    }

    // REQ: UPS-014, CLU-014, AGT-001 (ADR-277) — the length of a failover test or drill from agent
    // tools: left out (or null) it is 60, a whole number goes to the route as it is (the route
    // checks the range), and anything else (a string, a fraction, a negative number, a boolean, a
    // list) is refused by name instead of quietly becoming 60.
    fn assert_for_secs_is_a_whole_number(name: &str) {
        let tools = write_tools();
        let t = tools.iter().find(|t| t.name == name).unwrap();
        let ask = |secs: Option<Value>| {
            let mut a = json!({"group": "g", "reason": "r"});
            if let Some(v) = secs {
                a["forSecs"] = v;
            }
            (t.write)(&a)
        };
        let secs = |r: Result<Write, String>| {
            r.ok()
                .and_then(|w| w.body)
                .map(|b| b["forSecs"].clone())
                .unwrap_or_default()
        };
        assert_eq!(secs(ask(None)), 60, "{name}: left out");
        assert_eq!(secs(ask(Some(Value::Null))), 60, "{name}: null");
        assert_eq!(secs(ask(Some(json!(30)))), 30, "{name}: 30");
        assert_eq!(secs(ask(Some(json!(300)))), 300, "{name}: 300");
        for bad in [
            json!("30"),
            json!(30.5),
            json!(-5),
            json!(true),
            json!([30]),
        ] {
            let e = ask(Some(bad.clone()))
                .err()
                .unwrap_or_else(|| panic!("{name}: {bad} was taken"));
            assert!(e.contains("forSecs"), "{name}: {bad}: {e}");
        }
    }

    #[test]
    fn ups_014_plan_failover_test_refuses_a_for_secs_that_is_not_a_whole_number() {
        assert_for_secs_is_a_whole_number("plan_failover_test");
    }

    #[test]
    fn clu_014_plan_failover_drill_refuses_a_for_secs_that_is_not_a_whole_number() {
        assert_for_secs_is_a_whole_number("plan_failover_drill");
    }

    // REQ: UPS-006, AGT-007 (ADR-276) — the upstream tool carries `max_backoff_secs` into the
    // upstream's body (named in the summary) as the number it was given, and leaves it out when it
    // wasn't given, so a plan that changes the address alone keeps the value (the plan merges into the
    // stored entry); the group kind doesn't take it; the input schema declares it with its range.
    #[test]
    fn ups_006_plan_update_upstreams_carries_max_backoff_secs() {
        let t = write_tools();
        let tool = t
            .iter()
            .find(|x| x.name == "plan_update_upstreams")
            .unwrap();
        let w = (tool.write)(&json!({
            "kind": "upstream", "name": "quad9", "max_backoff_secs": 30, "reason": "r"
        }))
        .unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("PUT", "/api/v1/upstreams/quad9")
        );
        assert_eq!(w.body.as_ref().unwrap()["max_backoff_secs"], json!(30));
        assert!(w.summary.contains("max_backoff_secs"), "{}", w.summary);
        assert_eq!(w.merge, Some(("upstream", "quad9".to_owned())));
        let w = (tool.write)(&json!({
            "kind": "upstream", "name": "quad9", "url": "udp://9.9.9.9", "reason": "r"
        }))
        .unwrap();
        assert!(w.body.as_ref().unwrap().get("max_backoff_secs").is_none());
        assert_eq!(w.body.as_ref().unwrap()["url"], "udp://9.9.9.9");
        let w = (tool.write)(&json!({
            "kind": "upstream_group", "name": "default", "max_backoff_secs": 30, "reason": "r"
        }))
        .unwrap();
        assert!(w.body.as_ref().unwrap().get("max_backoff_secs").is_none());
        let schema = (tool.input_schema)();
        let p = &schema["properties"]["max_backoff_secs"];
        assert_eq!(
            (&p["type"], &p["minimum"], &p["maximum"]),
            (&json!("integer"), &json!(10), &json!(300)),
            "{schema}"
        );
    }

    // REQ: FLT-004, API-002 (ADR-206) — Check now of a configured list is a tool that changes
    // nothing (a name and a reason); its name stays in its path segment. Refresh now is no tool.
    #[test]
    fn flt_004_check_now_is_a_tool_and_refresh_now_is_not() {
        let t = write_tools();
        let tool = t
            .iter()
            .find(|x| x.name == "check_configured_list")
            .unwrap();
        let w = (tool.write)(&json!({"name": "hagezi-pro", "reason": "it shows failed"})).unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("POST", "/api/v1/lists/hagezi-pro/check")
        );
        assert!(w.body.is_none());
        assert!((tool.write)(&json!({"reason": "r"})).is_err());
        let w = (tool.write)(&json!({"name": "../users", "reason": "r"})).unwrap();
        assert_eq!(w.path, "/api/v1/lists/..%2Fusers/check");
        assert!(!tool.destructive && matches!(tool.effect, Effect::Immediate));
        assert!(
            (tool.input_schema)()["required"] == json!(["name", "reason"]),
            "a reason is required"
        );
        assert!(
            t.iter().all(|x| !x.name.contains("refresh")),
            "Refresh now is an operator's button"
        );
    }

    /// The six remove tools: (tool, its name argument, the REST segment, the scope).
    const REMOVE: [(&str, &str, &str, &str); 6] = [
        (
            "plan_remove_upstream",
            "name",
            "upstreams",
            "config:write:upstreams",
        ),
        (
            "plan_remove_upstream_group",
            "name",
            "upstream-groups",
            "config:write:upstreams",
        ),
        ("plan_remove_list", "name", "lists", "config:write:lists"),
        ("plan_remove_group", "name", "groups", "config:write:groups"),
        // REQ: FLT-019
        (
            "plan_remove_service",
            "id",
            "services",
            "config:write:lists",
        ),
        (
            "plan_remove_forward",
            "domain",
            "forwards",
            "config:write:forwards",
        ),
    ];

    fn remove_args(arg: &str, name: &str) -> Value {
        let mut a = json!({"reason": "r"});
        a[arg] = json!(name);
        a
    }

    // REQ: API-016 (ADR-271) — each remove tool is one DELETE of the REST route of the same
    // name, with no body and no merge; the name stays in its one path segment, whatever it holds;
    // the summary names it and no address; a missing name is the caller's mistake.
    #[test]
    fn api_016_each_remove_tool_is_one_delete_of_its_own_resource() {
        let t = write_tools();
        for (tool, arg, segment, _) in REMOVE {
            let def = t
                .iter()
                .find(|x| x.name == tool)
                .unwrap_or_else(|| panic!("no tool {tool}"));
            let w = (def.write)(&remove_args(arg, "kids")).unwrap();
            assert_eq!(
                (w.method, w.path.as_str()),
                ("DELETE", format!("/api/v1/{segment}/kids").as_str()),
                "{tool}"
            );
            assert!(w.body.is_none() && w.merge.is_none(), "{tool}");
            assert!(
                w.summary.contains("kids") && !w.summary.contains("://"),
                "{tool}: {}",
                w.summary
            );
            let odd = (def.write)(&remove_args(arg, "a/../b c")).unwrap();
            assert_eq!(
                odd.path,
                format!("/api/v1/{segment}/a%2F..%2Fb%20c"),
                "{tool}"
            );
            let longer = (def.write)(&remove_args(arg, "kids2")).unwrap();
            assert_ne!(longer.path, w.path, "{tool}");
            assert!((def.write)(&json!({"reason": "r"})).is_err(), "{tool}");
        }
    }

    // REQ: API-016, AGT-009 (ADR-271) — a remove tool is a plan (nothing changes until apply_plan)
    // that needs a reason and names its scope; its schema is closed; the catalog entry adds the
    // `simulate` argument and nothing else. The text says the four things a removal can mean, that
    // planning the same removal again undoes a hiding (and, for an upstream, that it is not put back
    // into its groups), and to read `preview.after`; it stays short (every agent carries it). The
    // forward tool says what a config file's forward does instead.
    #[test]
    fn api_016_remove_tools_are_closed_plans_that_say_what_a_removal_means() {
        let t = write_tools();
        let cat = catalog();
        for (tool, arg, _, scope) in REMOVE {
            let def = t.iter().find(|x| x.name == tool).unwrap();
            assert!(
                matches!(def.effect, Effect::Plan) && def.destructive,
                "{tool}"
            );
            let schema = (def.input_schema)();
            assert_eq!(schema["additionalProperties"], false, "{tool}");
            assert_eq!(schema["required"], json!([arg, "reason"]), "{tool}");
            let d = def.description;
            assert!(
                d.starts_with("Plans a change (nothing changes until apply_plan)."),
                "{tool}"
            );
            assert!(d.contains(scope), "{tool}: {d}");
            assert!(d.split_whitespace().count() <= 90, "{tool}: too long: {d}");
            // An upstream that is brought back is not put back into the groups its removal took
            // it out of: said by that tool alone (the by-source text is in five tools).
            assert_eq!(
                d.contains("not put back into the groups"),
                tool == "plan_remove_upstream",
                "{tool}: {d}"
            );
            if tool == "plan_remove_forward" {
                for word in ["config file", "plan_forward_domain", "hidden"] {
                    assert!(d.contains(word), "{tool}: {word}: {d}");
                }
            } else {
                for word in [
                    "added",
                    "override",
                    "hidden",
                    "file is not edited",
                    "undoes it",
                    "preview.after",
                    "get_config",
                ] {
                    assert!(d.contains(word), "{tool}: {word}: {d}");
                }
            }
            let entry = cat
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == tool)
                .unwrap();
            let mut props: Vec<&str> = entry["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            props.sort_unstable();
            assert_eq!(props, [arg, "reason", "simulate"], "{tool}");
        }
        let find = |n: &str| t.iter().find(|x| x.name == n).unwrap().description;
        assert!(
            find("plan_remove_upstream").contains("override of each"),
            "an upstream's removal also changes the groups that list it"
        );
        // A client group is named by devices, schedules, routes, Kubernetes rules and drills: the
        // text does not list them, the refusal says where.
        assert!(
            find("plan_remove_group").contains("while the configuration still names it")
                && !find("plan_remove_group").contains("device or schedule"),
            "{}",
            find("plan_remove_group")
        );
        assert!(
            find("plan_remove_upstream_group").contains("`default`")
                && find("plan_remove_upstream_group").contains("require_approval"),
            "{}",
            find("plan_remove_upstream_group")
        );
        // The text gives the reason as the configuration's own rule and says how to allow it.
        assert!(
            find("plan_remove_upstream_group").contains(DEFAULT_GATE_REASON)
                && find("plan_remove_upstream_group").contains("an operator approves each plan"),
            "{}",
            find("plan_remove_upstream_group")
        );
    }

    /// Why the upstream group `default` is gated, as the configuration's documentation says it of
    /// the group: the one reason, in the words the tool's description and its error share.
    const DEFAULT_GATE_REASON: &str = "use the upstream group `default`";

    // REQ: API-016, CLU-013 (ADR-271) — the upstream group `default` is the one name a tool plans
    // only where a person approves each plan; the pins stay as they were; no other tool or name is
    // gated.
    #[test]
    fn api_016_one_name_of_one_tool_is_for_approved_plans_only() {
        let gated = |tool: &str, a: &Value| approval_reason(tool, a).is_some();
        assert!(gated(
            "plan_remove_upstream_group",
            &json!({"name": "default"})
        ));
        assert!(gated(
            "plan_remove_upstream_group",
            &json!({"name": "  default "})
        ));
        for (tool, a) in [
            ("plan_remove_upstream_group", json!({"name": "edge"})),
            ("plan_remove_upstream_group", json!({"name": "default2"})),
            ("plan_remove_upstream_group", json!({"name": "Default"})),
            ("plan_remove_upstream_group", json!({})),
            ("plan_remove_group", json!({"name": "default"})),
            ("plan_remove_upstream", json!({"name": "default"})),
            ("plan_update_upstreams", json!({"name": "default"})),
        ] {
            assert!(!gated(tool, &a), "{tool} {a}");
        }
        // The error an agent reads: the reason as the configuration says it, and how to allow it.
        assert_eq!(
            approval_reason("plan_remove_upstream_group", &json!({"name": "default"})),
            Some(
                "queries that match no route use the upstream group `default`, so agents may plan its removal only when an operator approves each plan ([agents] require_approval = true)"
            )
        );
        assert!(gated("plan_pin_version", &json!({})));
        assert!(gated("plan_unpin", &json!({})));
        assert!(
            approval_reason("plan_unpin", &json!({}))
                .is_some_and(|w| w.contains("pins change what every node serves")),
            "the pins' own text"
        );
    }

    // REQ: API-016 (ADR-271) — the rows of `get_config`'s `entries` are cut to kind, name and
    // source (no definition, no credential), hold only the section's kinds, come in the kinds'
    // order and each kind in the node's own order; a row without a name is dropped.
    #[test]
    fn api_016_the_entries_of_get_config_are_slim_and_in_a_fixed_order() {
        let raw = json!({"items": [
            {"kind": "upstream_group", "name": "zz", "source": "file", "definition": {"members": ["a"]}},
            {"kind": "router", "name": "r1", "source": "file", "definition": {}},
            {"kind": "upstream", "name": "b", "source": "added", "definition": {"url": "https://u:SECRET@x"}, "credentials": {"k": "saved"}},
            {"kind": "upstream", "name": "a", "source": "hidden", "definition": null},
            {"kind": "upstream", "source": "file"},
            {"kind": "upstream_group", "name": "aa", "source": "override", "definition": {}},
        ], "missingNodes": []});
        let slim = |kind: &str, name: &str, source: &str| json!({"kind": kind, "name": name, "source": source});
        assert_eq!(
            fold_entries(entry_kinds("upstreams"), &raw),
            json!([
                slim("upstream", "b", "added"),
                slim("upstream", "a", "hidden"),
                slim("upstream_group", "zz", "file"),
                slim("upstream_group", "aa", "override"),
            ])
        );
        assert_eq!(fold_entries(entry_kinds("groups"), &raw), json!([]));
        assert_eq!(fold_entries(entry_kinds("lists"), &json!({})), json!([]));
        for section in ["clients", "records", "zones", "forwards", "users"] {
            assert!(entry_kinds(section).is_empty(), "{section}");
            assert_eq!(entries_path(section), None, "{section}");
        }
        assert_eq!(
            entries_path("lists").as_deref(),
            Some("/api/v1/config/entries?kind=list")
        );
        assert_eq!(
            entries_path("upstreams").as_deref(),
            Some("/api/v1/config/entries"),
            "two kinds are one read"
        );
    }

    // REQ: API-016 (ADR-271) — `get_config` also reads the entries of the sections that have them,
    // with one call (one way to fail); the other sections read what they did.
    #[test]
    fn api_016_get_config_asks_for_the_entries_of_its_section() {
        let t = tools();
        let tool = t.iter().find(|x| x.name == "get_config").unwrap();
        for (section, entries) in [
            ("groups", true),
            ("lists", true),
            ("upstreams", true),
            ("clients", false),
            ("records", false),
            ("zones", false),
            ("forwards", false),
        ] {
            let q = (tool.calls)(&json!({ "section": section })).unwrap();
            let asked: Vec<&str> = q
                .iter()
                .filter(|(_, p)| p.starts_with("/api/v1/config/entries"))
                .map(|(_, p)| p.as_str())
                .collect();
            assert_eq!(asked.len(), usize::from(entries), "{section}: {q:?}");
            assert_eq!(q[0].1, format!("/api/v1/{section}"), "{section}");
            assert!(q.iter().any(|(k, _)| k == "system"), "{section}");
        }
        assert!((tool.calls)(&json!({"section": "users"})).is_err());
        assert!(
            tool.description.contains("entries")
                && tool.description.contains("hidden")
                && tool.description.contains("answering node")
                && tool.description.contains("entriesTruncated"),
            "{}",
            tool.description
        );
    }

    // REQ: API-016, OBS-010, OPS-005 (ADR-298) — the sink status and the settings comparison are
    // read tools over their routes; the comparison's `kinds` is encoded and `includeSame` is not
    // sent to the route (the fold uses it); both descriptions name the lowest way in.
    #[test]
    fn api_016_sink_status_and_settings_diff_are_read_tools() {
        let t = tools();
        let find = |n: &str| {
            t.iter()
                .find(|x| x.name == n)
                .unwrap_or_else(|| panic!("no {n}"))
        };
        let (sink, diff) = (find("sink_status"), find("settings_diff"));
        for tool in [sink, diff] {
            assert!(tool.description.starts_with("Read-only."), "{}", tool.name);
            assert!(
                tool.description.contains("config:read")
                    && tool.description.contains("ops:annotate")
                    && tool.description.contains("restricted to a group"),
                "{}: {}",
                tool.name,
                tool.description
            );
        }
        assert_eq!(
            (sink.calls)(&json!({})).unwrap(),
            vec![("sinks".to_owned(), "/api/v1/system/sinks".to_owned())]
        );
        let path = |a: Value| (diff.calls)(&a).unwrap()[0].1.clone();
        assert_eq!(path(json!({})), "/api/v1/settings/diff");
        assert_eq!(
            path(json!({"kinds": "client, record"})),
            "/api/v1/settings/diff?kinds=client%2C%20record"
        );
        assert_eq!(
            path(json!({"includeSame": true})),
            "/api/v1/settings/diff",
            "includeSame is the fold's, not the route's"
        );
        assert_eq!(
            (diff.input_schema)()["properties"]["includeSame"]["type"],
            "boolean"
        );
        assert!(
            diff.description.contains("409")
                && diff.description.contains("one comparison at a time")
        );
        for n in ["sink_status", "settings_diff"] {
            let c = catalog();
            let row = c
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["name"] == n)
                .unwrap();
            assert_eq!(row["annotations"]["readOnlyHint"], true, "{n}");
        }
    }

    /// A comparison as the route sends it (and the tool reads it: keys sorted), with `rows` entries.
    fn diff_body(rows: Vec<(&str, String, &str)>) -> Value {
        use crate::model::{SettingsDiff, SettingsDiffEntry, SettingsDiffLeftOut};
        serde_json::to_value(SettingsDiff {
            node: "n1".into(),
            against: "file".into(),
            applied: true,
            reload_pending: true,
            config_version: 9,
            counts: std::collections::BTreeMap::from([(
                "client".to_owned(),
                std::collections::BTreeMap::from([("added".to_owned(), 1), ("same".to_owned(), 2)]),
            )]),
            entries: rows
                .into_iter()
                .map(|(kind, name, state)| SettingsDiffEntry {
                    kind: kind.into(),
                    name,
                    state: state.into(),
                    against: None,
                    fields: vec!["servers".into(), "enabled".into(), "description".into()],
                    expired: false,
                    case_only: false,
                })
                .collect(),
            not_compared: vec![crate::model::SettingsDiffNotCompared {
                kind: "route".into(),
                reason: "a route has no name to compare by".into(),
            }],
            left_out: vec![SettingsDiffLeftOut {
                kind: "upstream".into(),
                name: "sock".into(),
                reason: "plugin".into(),
            }],
            truncated: true,
            ..SettingsDiff::default()
        })
        .unwrap()
    }

    fn names(body: &Value) -> Vec<String> {
        body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{}:{}",
                    r["state"].as_str().unwrap(),
                    r["name"].as_str().unwrap()
                )
            })
            .collect()
    }

    // REQ: API-016 (ADR-298) — the rows that are the same leave by default; asked for, they come
    // after the differences, so the 200-row cap never hides a difference behind rows that are the
    // same; counts and `applied` pass through untouched.
    #[test]
    fn api_016_settings_diff_fold_drops_same_rows_and_orders_differences_first() {
        let rows = |n_diff: usize, n_same: usize| {
            let mut v = Vec::new();
            for i in 0..n_same {
                v.push(("client", format!("a-same-{i:03}"), "same"));
            }
            for i in 0..n_diff {
                v.push(("client", format!("z-diff-{i:03}"), "override"));
            }
            v
        };
        // Few rows: by default the differences only; asked for, the same rows last.
        let mut few = diff_body(rows(3, 2));
        fold_settings_diff(&mut few, false);
        assert_eq!(
            names(&few),
            [
                "override:z-diff-000",
                "override:z-diff-001",
                "override:z-diff-002"
            ]
        );
        assert!(few.get("entriesTruncated").is_none(), "{few}");
        let mut few = diff_body(rows(3, 2));
        fold_settings_diff(&mut few, true);
        assert_eq!(
            names(&few),
            [
                "override:z-diff-000",
                "override:z-diff-001",
                "override:z-diff-002",
                "same:a-same-000",
                "same:a-same-001",
            ]
        );
        assert_eq!(few["applied"], true);
        assert_eq!(
            few["counts"]["client"]["same"], 2,
            "counts are the route's: {few}"
        );

        // Many: the cap is 200 rows, and the differences come first even when the same rows sort first.
        for include_same in [false, true] {
            let mut many = diff_body(rows(230, 40));
            fold_settings_diff(&mut many, include_same);
            let got = names(&many);
            assert_eq!(got.len(), 200, "{include_same}");
            assert!(
                got.iter().all(|r| r.starts_with("override:")),
                "{include_same}: {got:?}"
            );
            assert_eq!(many["entriesTruncated"], true);
            assert_eq!(many["entriesTotal"], if include_same { 270 } else { 230 });
        }
        // An answer without rows (a refusal) is left as it is.
        let mut refusal = json!({"error": {"code": "conflict"}});
        fold_settings_diff(&mut refusal, false);
        assert_eq!(refusal, json!({"error": {"code": "conflict"}}));
    }

    // REQ: API-016, AGT-009 (ADR-298, review condition 1) — 200 rows with long names are more than
    // the 32 KiB an answer holds, and the keys that sort after `entries` (`truncated`,
    // `reloadPending`, `notCompared`, `leftOut`) are what a cut would lose: the fold leaves rows out
    // instead, and says so, so the answer is whole (`structuredContent` stays).
    #[test]
    fn api_016_settings_diff_fold_keeps_the_answer_whole_when_the_names_are_long() {
        let long = |i: usize| format!("{i:03}-{}", "n".repeat(120));
        let rows = || {
            (0..200)
                .map(|i| ("record", long(i), "added"))
                .collect::<Vec<_>>()
        };
        let raw = diff_body(rows());
        assert!(
            capped(&raw).1,
            "the unfolded answer is cut: {}",
            serde_json::to_string(&raw).unwrap().len()
        );
        let mut out = serde_json::Map::new();
        let mut cmp = raw;
        fold_settings_diff(&mut cmp, false);
        out.insert("comparison".into(), cmp.clone());
        add_missing_nodes(&mut out);
        let (text, cut) = capped(&Value::Object(out));
        assert!(!cut, "{} bytes", text.len());
        assert!(text.len() <= MAX_BYTES);
        for key in [
            "truncated",
            "reloadPending",
            "notCompared",
            "leftOut",
            "node",
        ] {
            assert!(cmp.get(key).is_some(), "`{key}` is in the answer: {cmp}");
        }
        assert_eq!(cmp["entriesTruncated"], true);
        assert_eq!(cmp["entriesTotal"], 200);
        let kept = cmp["entries"].as_array().unwrap().len();
        assert!((1..200).contains(&kept), "{kept}");
        // The rows kept are the first ones, in order.
        assert_eq!(cmp["entries"][0]["name"], long(0));

        // A long list of rows left out by the merge gives way too, and its length is said.
        let mut big = diff_body(rows());
        let left_out: Vec<Value> = (0..400)
            .map(|i| json!({"kind": "upstream", "name": long(i), "reason": "plugin"}))
            .collect();
        big["leftOut"] = Value::Array(left_out);
        fold_settings_diff(&mut big, false);
        assert!(!capped(&json!({"comparison": big.clone(), "missingNodes": []})).1);
        assert_eq!(big["leftOutTotal"], 400);
        assert!(big["leftOut"].as_array().unwrap().len() < 400);
        assert!(big.get("truncated").is_some() && big.get("notCompared").is_some());
    }

    // REQ: API-016, AGT-009 (ADR-298, review condition 1) — the fold counts bytes of the text as
    // sent: a name of multibyte characters (more bytes than characters) and one of characters that
    // are escaped (a quote, a backslash, a newline: two bytes each) are cut by bytes, never inside
    // a row, and the trailing keys stay.
    #[test]
    fn api_016_settings_diff_fold_counts_multibyte_and_escaped_names_in_bytes() {
        let name = |i: usize| format!("{i:03}-{}", "é\"\\\n".repeat(30));
        let raw = diff_body(
            (0..200)
                .map(|i| ("record", name(i), "added"))
                .collect::<Vec<_>>(),
        );
        // Few characters, many bytes: 200 rows of 124 characters are over the answer's room.
        assert!(capped(&raw).1, "the unfolded answer is cut");
        let mut cmp = raw;
        fold_settings_diff(&mut cmp, false);
        let mut out = serde_json::Map::new();
        out.insert("comparison".into(), cmp.clone());
        add_missing_nodes(&mut out);
        let (text, cut) = capped(&Value::Object(out));
        assert!(!cut && text.len() <= MAX_BYTES, "{} bytes", text.len());
        for key in ["truncated", "reloadPending", "notCompared", "leftOut"] {
            assert!(cmp.get(key).is_some(), "`{key}` is in the answer");
        }
        assert_eq!(cmp["entriesTruncated"], true);
        assert_eq!(cmp["entriesTotal"], 200);
        let kept = cmp["entries"].as_array().unwrap();
        assert!((1..200).contains(&kept.len()), "{}", kept.len());
        // Whole rows, in order: each name is read back as it was written.
        for (i, row) in kept.iter().enumerate() {
            assert_eq!(row["name"], name(i));
        }
    }

    // REQ: API-016 (ADR-271) — the prompt that sent an agent to `get_config section upstreams` for
    // strategies points at the resource that has them; the other prompt, which was right, is as it
    // was.
    #[test]
    fn api_016_the_upstream_review_prompt_reads_strategies_where_they_are() {
        let p = prompts();
        let text = |n: &str| p.iter().find(|x| x.name == n).unwrap().text;
        let review = text("upstream_health_review");
        assert!(
            review.contains("telltale://config")
                && !review.contains("the groups and their strategies"),
            "{review}"
        );
        assert!(text("tune_blocklists").contains("get_config section lists and groups"));
    }
}

#[cfg(test)]
mod flt_017_tests {
    use super::*;

    // REQ: FLT-017 — assigning a workload plans a map rule for exactly it; a device stays a
    // device.
    #[test]
    fn flt_017_assigning_a_workload_plans_a_map_rule() {
        let t = write_tools()
            .into_iter()
            .find(|t| t.name == "plan_assign_client")
            .unwrap();
        let w = (t.write)(
            &json!({"client": "media/deploy/jellyfin", "groups": ["iot", "x"], "reason": "r"}),
        )
        .unwrap();
        assert_eq!(w.path, "/api/v1/kubernetes/map/media/deploy/jellyfin");
        assert_eq!(w.body, Some(json!({"group": "iot"})));
        let w = (t.write)(&json!({"client": "tv", "groups": ["iot"], "reason": "r"})).unwrap();
        assert_eq!(w.path, "/api/v1/clients/tv");
        assert!(tools().iter().any(|t| t.name == "list_workloads"));
        assert!(tools().iter().any(|t| t.name == "get_workload"));
    }
}

#[cfg(test)]
mod clu_014_tests {
    use super::*;

    // REQ: CLU-014 (T15.2) — a drill is a plan (destructive: devices without a second server
    // lose DNS for its length) that POSTs the drill; everyone by default, a group, or devices;
    // drill_report lists the newest or reads one.
    #[test]
    fn clu_014_drill_tools() {
        let t = write_tools()
            .into_iter()
            .find(|t| t.name == "plan_failover_drill")
            .unwrap();
        assert!(matches!(t.effect, Effect::Plan) && t.destructive);
        let w = (t.write)(&json!({"reason": "second server?"})).unwrap();
        assert_eq!(
            (w.method, w.path.as_str()),
            ("POST", "/api/v1/nodes/local/drill")
        );
        assert_eq!(
            w.body,
            Some(json!({"forSecs": 60, "targets": "all", "reason": "second server?"}))
        );
        let w = (t.write)(&json!({"node": "pi", "group": "iot", "forSecs": 30, "reason": "r"}))
            .unwrap();
        assert_eq!(w.path, "/api/v1/nodes/pi/drill");
        assert_eq!(w.body.unwrap()["targets"], json!({"group": "iot"}));
        assert!((t.write)(&json!({"group": "iot", "clients": ["tv"], "reason": "r"})).is_err());
        assert!((t.write)(&json!({})).is_err(), "a reason is required");
        let r = tools()
            .into_iter()
            .find(|t| t.name == "drill_report")
            .unwrap();
        assert_eq!(
            (r.calls)(&json!({})).unwrap()[0].1,
            "/api/v1/drills?limit=5"
        );
        assert_eq!(
            (r.calls)(&json!({"id": "d1-ab"})).unwrap()[0].1,
            "/api/v1/drills/d1-ab"
        );
    }
}

#[cfg(test)]
mod session_eviction_tests {
    use super::*;

    // REQ: AGT-005, AGT-009 — exceeding `MAX_SESSIONS` evicts only the oldest idle session(s)
    // instead of wiping the table; active sessions touched via `client()` and recent sessions are
    // preserved.
    #[test]
    fn agt_009_sessions_evict_bounded_lru_without_wiping_active() {
        let sessions = Sessions::default();
        let active = sessions.start("active-agent/1.0".into());
        let idle_first = sessions.start("idle-0/1.0".into());
        let mut others = Vec::with_capacity(MAX_SESSIONS - 2);
        for i in 2..MAX_SESSIONS {
            others.push(sessions.start(format!("client-{i}/1.0")));
        }
        assert_eq!(sessions.0.lock().unwrap().entries.len(), MAX_SESSIONS);

        // Touch `active` so its last-seen sequence is newer than `idle_first` and all `others`.
        assert_eq!(
            sessions.client(&active).as_deref(),
            Some("active-agent/1.0")
        );

        // Starting 50 more sessions evicts `idle_first` and the oldest 49 entries from `others`,
        // keeping `active` and all newer sessions intact.
        let mut newer = Vec::new();
        for i in 0..50 {
            newer.push(sessions.start(format!("burst-{i}/1.0")));
        }
        assert_eq!(sessions.0.lock().unwrap().entries.len(), MAX_SESSIONS);
        assert_eq!(
            sessions.client(&active).as_deref(),
            Some("active-agent/1.0"),
            "active session must survive burst eviction"
        );
        assert_eq!(
            sessions.client(&idle_first),
            None,
            "oldest idle session should be evicted"
        );
        for id in &others[..49] {
            assert_eq!(sessions.client(id), None, "older idle session evicted");
        }
        for id in &others[49..] {
            assert!(
                sessions.client(id).is_some(),
                "recent session must not be wiped"
            );
        }
        for id in &newer {
            assert!(
                sessions.client(id).is_some(),
                "newly created session must be retained"
            );
        }
    }

    // REQ: FLT-019, AGT-009 — the services come in pages by ID with their domain counts, one
    // service with its domains in pages, and a plan's preview keeps its rule lists short.
    #[test]
    fn flt_019_services_are_paged_and_plan_previews_stay_small() {
        let many: Vec<String> = (0..3000)
            .map(|i| format!("a-long-domain-{i:05}.example"))
            .collect();
        let read = json!({"items": [
            {"id": "zed", "name": "Zed", "category": "other", "source": "custom", "domains": many},
            {"id": "abc", "name": "Abc", "category": "other", "source": "extended",
             "domains": ["a.example"], "builtinDomains": ["b.example"]},
        ]});
        let mut all = read.clone();
        page_services(&mut all, &json!({})).unwrap();
        assert_eq!(all["total"], 2);
        assert_eq!(all["items"][0]["id"], "abc");
        assert_eq!(all["items"][1]["domainCount"], 3000);
        assert!(all["items"][1].get("domains").is_none());
        assert!(all["items"][0].get("builtinDomains").is_none());

        let (mut cursor, mut seen) = (None::<String>, Vec::new());
        loop {
            let mut one = read.clone();
            let mut args = json!({"id": "zed"});
            if let Some(c) = &cursor {
                args["cursor"] = json!(c);
            }
            page_services(&mut one, &args).unwrap();
            assert!(json_len(&one) < MAX_BYTES);
            let row = &one["items"][0];
            assert_eq!(row["domainCount"], 3000);
            seen.extend(row["domains"].as_array().unwrap().iter().cloned());
            match one["nextCursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        assert_eq!(seen.len(), 3000);
        assert!(page_services(&mut read.clone(), &json!({"id": "nope"})).is_err());

        let mut preview = json!({"before": null, "after": {"id": "zed", "rules": many}});
        compact_service_change(&mut preview, PREVIEW_RULE_BYTES);
        assert_eq!(preview["after"]["rulesTotal"], 3000);
        let shown = preview["after"]["rules"].as_array().unwrap().len();
        assert!(shown > 0 && shown < 3000, "{shown}");
        assert!(json_len(&preview) < MAX_BYTES);
        assert!(preview["before"].is_null());
    }
}
