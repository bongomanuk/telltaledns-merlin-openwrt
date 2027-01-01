//! REQ: OPS-011 (ADR-341) — who did something, and what a person typed. An account name or a
//! maintenance reason has no shape the redactor could know it by, and the configuration doesn't
//! hold it. The program writes them in a small number of places (named fields of what it reads,
//! and the wording of its own events and log lines), so they are found there:
//!
//! - [`learn_lines`] and [`learn_value`] give the names to the redactor's first pass, so each is
//!   replaced wherever else it appears, deleted accounts and departed nodes included;
//! - [`redact_lines`] and [`redact_value`] replace them where they were found, names too common
//!   to replace everywhere (`admin`) included, and leave typed text out at `strict`.
//!
//! At `none` nothing here changes anything. A place that writes a name or typed text into a log
//! line or an event must be listed in [`spans`].
//!
//! Account and token names that are ordinary words, all digits, or shorter than three characters
//! are replaced only where a line says they are a name.

use std::ops::Range;

use serde_json::Value;

use crate::Level;
use crate::pseudo::Category;
use crate::redact::{Known, Redactor, generic, shaped, split_label};

/// Account and token names that are ordinary words here, the product's own included: replaced only
/// where a line says it is a name, never everywhere (that would rewrite field names and prose, and
/// `admin` names nobody).
const COMMON: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "operator",
    "viewer",
    "api",
    "ui",
    "cli",
    "agent",
    "token",
    "read",
    "write",
    "metrics",
    "status",
    "name",
    "version",
    "user",
    "users",
    "account",
    "accounts",
    "manager",
    "test",
    "telltale",
    "cluster",
    "node",
    "nodes",
    "primary",
    "replica",
    "witness",
    "resolver",
    "controller",
    "member",
    "leader",
    "peer",
    "peers",
    "pod",
    "namespace",
    "site",
    "sites",
    "sync",
    "pinned",
    "rollout",
    "maintenance",
    "drill",
    "failover",
    "backup",
    "restore",
    "git",
    "source",
    "dns",
    "query",
    "queries",
    "answer",
    "answers",
    "cache",
    "upstream",
    "upstreams",
    "list",
    "lists",
    "group",
    "groups",
    "client",
    "clients",
    "device",
    "devices",
    "record",
    "records",
    "zone",
    "rule",
    "rules",
    "filter",
    "schedule",
    "service",
    "services",
    "router",
    "routers",
    "server",
    "listener",
    "sink",
    "sinks",
    "alert",
    "alerts",
    "config",
    "health",
    "summary",
    "detail",
    "message",
    "code",
    "level",
    "kind",
    "host",
    "mac",
    "block",
    "blocked",
    "allow",
    "allowed",
    "error",
    "errors",
    "warn",
    "info",
    "ready",
    "up",
    "down",
    "ok",
    "yes",
    "no",
    "self",
    "this",
    "id",
    "ip",
    "tcp",
    "udp",
    "tls",
    "http",
    "https",
    "doh",
    "dot",
    "doq",
    "dnssec",
];

/// Actors that are the program itself.
const SYSTEM: &[&str] = &[
    "the guard",
    "system",
    "git",
    "reload",
    "audit retention",
    "schedule",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// Text a person typed.
    Typed,
    /// Who did it: a user, a token or an agent, maybe `via` a node.
    Actor,
    Account,
    Node,
    Cluster,
    List,
    Device,
    Group,
    /// A stored setting's name, of this kind.
    Entry(Category),
    /// What an alert is about: a node, a device, a list, and the like.
    Subject,
    /// A node's short ID, as its label carries it.
    ShortId,
}

#[derive(Debug)]
struct Span {
    at: Range<usize>,
    what: What,
}

/// Gives `known` the account name `name`, unless it is an ordinary word.
pub fn learn_account(known: &mut Known, name: &str) {
    learn(known, Category::Account, name);
}

/// Gives `known` the token name `name`, unless it is an ordinary word.
pub fn learn_token(known: &mut Known, name: &str) {
    learn(known, Category::Token, name);
}

fn learn(known: &mut Known, cat: Category, name: &str) {
    let lower = name.trim().to_ascii_lowercase();
    let number = lower.bytes().all(|b| b.is_ascii_digit());
    if lower.chars().count() > 2
        && !number
        && !COMMON.contains(&lower.as_str())
        && !SYSTEM.contains(&lower.as_str())
    {
        known.add(cat, name);
    }
}

/// Where the next `key=value` field of a log line starts in `s` (or its length).
fn next_field(s: &str) -> usize {
    s.match_indices(' ')
        .find(|(i, _)| {
            let rest = &s[i + 1..];
            let key = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                .unwrap_or(rest.len());
            key > 0 && rest[key..].starts_with('=')
        })
        .map_or(s.len(), |(i, _)| i)
}

/// The value that starts at `from`: what is inside quotes, or up to the next field.
fn field_value(line: &str, from: usize) -> Range<usize> {
    let rest = &line[from..];
    match rest.strip_prefix('"') {
        Some(q) => from + 1..from + 1 + q.find('"').unwrap_or(q.len()),
        None => from..from + next_field(rest),
    }
}

/// Where each `key` in `line` ends, for a key that starts the line or follows a space.
fn after<'a>(line: &'a str, key: &'a str) -> impl Iterator<Item = usize> + 'a {
    line.match_indices(key)
        .filter(|(i, _)| *i == 0 || line[..*i].ends_with([' ', '{', ',']))
        .map(move |(i, _)| i + key.len())
}

/// Where the parenthesis already open at the start of `s` closes.
fn closing(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => return Some(i),
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// How far an actor reaches at the start of `s`, when text follows it (`alice: reason`,
/// `token:x (owner: alice) via pi)`). A name or a node's label may hold parentheses.
fn actor_len(s: &str) -> usize {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => return i,
            ')' => depth -= 1,
            _ if depth == 0 && (s[i..].starts_with(": ") || s[i..].starts_with("; ")) => return i,
            _ => {}
        }
    }
    // One left open: end at the first `: ` that isn't the owner's, so what follows counts as text.
    if depth > 0 {
        let from = s.find(" (owner: ").map_or(0, |i| i + 9);
        if let Some(i) = s[from..].find(": ") {
            return from + i;
        }
    }
    s.len()
}

/// `from` to the last `close` after it (the typed text may hold anything, `close` too), or to the
/// end of a line that was cut.
fn until(line: &str, from: usize, close: &str) -> Range<usize> {
    let end = line[from..].rfind(close).map_or(line.len(), |i| from + i);
    from..end
}

/// The text a person typed, in the wording the program wraps it in.
fn typed_spans(line: &str, out: &mut Vec<Span>) {
    let mut typed = |at: Range<usize>| {
        out.push(Span {
            at,
            what: What::Typed,
        });
    };
    // Log lines: `maintenance.rs`, `drill.rs`, `replication.rs`.
    if let Some(i) = line.find("maintenance started (") {
        typed(until(line, i + 21, "): /readyz answers 503"));
    }
    if let Some(i) = line.find("maintenance until ")
        && let Some(j) = line[i..].find(" (")
    {
        typed(until(line, i + j + 2, "): not ready until then"));
    }
    if let Some(i) = line.find("failover drill started (") {
        typed(until(line, i + 24, ") id="));
    }
    if (line.contains("maintenance") || line.contains("cluster: pinned"))
        && let Some(i) = line.find(" reason=")
    {
        typed(i + 8..line.len());
    }
}

/// An event's detail and a health reason's summary: `net.rs` (maintenance), `replication.rs`
/// (pinned), `health.rs` (`cluster_pinned`).
fn event_spans(line: &str, out: &mut Vec<Span>) {
    if let Some(rest) = line.strip_prefix("for ") {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits > 0 && rest[digits..].starts_with(" min (") {
            let from = 4 + digits + 6;
            let reason = until(line, from, "), by ");
            if reason.end < line.len() {
                out.push(Span {
                    at: reason.end + 6..line.len(),
                    what: What::Actor,
                });
            }
            out.push(Span {
                at: reason,
                what: What::Typed,
            });
        }
    }
    let pinned =
        line.starts_with("to version ") || line.starts_with("the cluster is pinned to version ");
    if pinned && let Some(i) = line.find(" by ") {
        let from = i + 4;
        let end = from + actor_len(&line[from..]);
        out.push(Span {
            at: from..end,
            what: What::Actor,
        });
        if let Some(colon) = line[end..].find(": ") {
            out.push(Span {
                at: until(line, end + colon + 2, "; configuration changes wait"),
                what: What::Typed,
            });
        }
    }
}

fn actor_spans(line: &str, out: &mut Vec<Span>) {
    let mut actor = |at: Range<usize>| {
        out.push(Span {
            at,
            what: What::Actor,
        });
    };
    for from in after(line, "by=") {
        actor(field_value(line, from));
    }
    // `gitsource.rs`: the last field, a person's name with spaces.
    for from in after(line, "author=") {
        actor(from..line.len());
    }
    if let Some(i) = line.find("removed from the cluster by ") {
        actor(until(line, i + 28, " while it was up"));
    }
    for key in ["promoted by ", "aborted by "] {
        for (i, _) in line.match_indices(key) {
            let from = i + key.len();
            actor(from..from + actor_len(&line[from..]));
        }
    }
    // The `unpinned` event's whole detail.
    if line.starts_with("by ") {
        actor(3..line.len());
    }
}

fn name_spans(line: &str, out: &mut Vec<Span>) {
    let mut span = |at: Range<usize>, what| out.push(Span { at, what });
    for from in after(line, "user=") {
        span(field_value(line, from), What::Account);
    }
    // `users=["a", "b"]`.
    for from in after(line, "users=[") {
        let list = &line[from..from + line[from..].find(']').unwrap_or(line.len() - from)];
        let mut open = None;
        for (i, _) in list.match_indices('"') {
            match open.take() {
                Some(a) => span(from + a..from + i, What::Account),
                None => open = Some(i + 1),
            }
        }
    }
    for key in ["bootstrap admin `", "the username `"] {
        if let Some(i) = line.find(key) {
            let from = i + key.len();
            let end = line[from..].find('`').map_or(line.len(), |j| from + j);
            span(from..end, What::Account);
        }
    }
    for from in after(line, "site=") {
        span(field_value(line, from), What::Node);
    }
    // The `connected` and `joined` events.
    if let Some(i) = line.find("at site ")
        && let Some(j) = line[i + 8..].find(", version ")
    {
        span(i + 8..i + 8 + j, What::Node);
    } else if line.starts_with("site ")
        && let Some(j) = line.find(", version ")
    {
        span(5..j, What::Node);
    }
    for from in after(line, "cluster=") {
        span(field_value(line, from), What::Cluster);
    }
    for from in after(line, "list=") {
        let at = field_value(line, from);
        let id = line[at.clone()]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        // `telltale_telemetry::export::blocked_label`'s words for what isn't a list.
        let word = matches!(
            &line[at.clone()],
            "" | "none" | "quick" | "schedule" | "answer_ip" | "unknown"
        );
        if id && !word {
            span(at, What::List);
        }
    }
    // `managed.rs`: a stored entry that was skipped, its name the last field.
    for (key, what) in [
        ("kind=client name=", What::Device),
        ("kind=group name=", What::Group),
    ] {
        if let Some(i) = line.find(key) {
            span(i + key.len()..line.len(), what);
        }
    }
    // The `handover` event's whole detail starts with the node that asked.
    if let Some(i) = line.find(" (Git-managed) asked this emergency primary")
        && ![" INFO ", " WARN ", " ERROR "]
            .iter()
            .any(|level| line[..i].contains(level))
    {
        span(0..i, What::Node);
    }
    // `alerts.rs`.
    if let Some(i) = line.find("alert rule=") {
        for from in after(&line[i..], "subject=") {
            span(field_value(line, i + from), What::Subject);
        }
    }
    // A label that tells two nodes apart (ADR-340).
    for (i, _) in line.match_indices(" (") {
        let from = i + 2;
        if line.get(from..from + 8).is_some_and(|id| {
            id.bytes().all(|b| b.is_ascii_hexdigit()) && id.bytes().any(|b| b.is_ascii_alphabetic())
        }) && line[from + 8..].starts_with(')')
        {
            span(from..from + 8, What::ShortId);
        }
    }
}

/// The kinds of stored settings (`managed.rs`).
const KINDS: &[&str] = &[
    "access",
    "agents",
    "alert_destination",
    "alert_rule",
    "alerts_settings",
    "anomaly_mute",
    "anomaly_settings",
    "client",
    "clients_settings",
    "dnssec",
    "drill",
    "exclusions",
    "filter_settings",
    "forward",
    "group",
    "identify",
    "kubernetes_map",
    "kubernetes_settings",
    "list",
    "listen_interfaces",
    "local",
    "outbound_proxy",
    "probe",
    "ratelimit",
    "record",
    "reverse_dns",
    "rollout",
    "router",
    "rule",
    "schedule",
    "service",
    "simulate",
    "slo",
    "special",
    "telemetry_sink",
    "updates",
    "upstream",
    "upstream_check",
    "upstream_group",
    "zone",
];

fn entry_category(kind: &str) -> Category {
    match kind {
        "client" => Category::Device,
        "group" => Category::Group,
        "list" => Category::List,
        _ => Category::Name,
    }
}

/// `kind name, kind name, and N more` at `line[from..]`: each name.
fn entry_list(line: &str, from: usize, out: &mut Vec<Span>) {
    let mut names: Vec<(Range<usize>, Category)> = Vec::new();
    let mut at = from;
    for piece in line[from..].split(", ") {
        let end = at + piece.len();
        let more = piece
            .strip_prefix("and ")
            .and_then(|p| p.strip_suffix(" more"))
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
        match piece.split_once(' ') {
            _ if more => {}
            Some((kind, _)) if KINDS.contains(&kind) => {
                names.push((at + kind.len() + 1..end, entry_category(kind)));
            }
            // A name with a comma in it.
            _ => {
                if let Some(last) = names.last_mut() {
                    last.0.end = end;
                }
            }
        }
        at = end + 2;
    }
    out.extend(names.into_iter().map(|(at, cat)| Span {
        at,
        what: What::Entry(cat),
    }));
}

/// `superseded.rs` (CLU-005): the settings a newer primary's version replaced, as its event, its
/// log line and `promote` on the command line name them.
fn set_aside_spans(line: &str, out: &mut Vec<Span>) {
    if let Some(i) = line.find("setting(s) saved on this node: ") {
        entry_list(line, i + 31, out);
    }
    if line.contains("are set aside")
        && let Some(i) = line.find(" entries=")
    {
        entry_list(line, i + 9, out);
    }
    if let Some(rest) = line.strip_prefix("Set aside ")
        && let Some((kind, named)) = rest.split_once(" `")
        && KINDS.contains(&kind)
        && let Some(j) = named.rfind("`, saved on this node")
    {
        let from = line.len() - named.len();
        out.push(Span {
            at: from..from + j,
            what: What::Entry(entry_category(kind)),
        });
    }
}

/// What in one line is a name or typed text, in order and without overlaps (typed text wins: it
/// may hold anything).
fn spans(line: &str) -> Vec<Span> {
    let mut found = Vec::new();
    typed_spans(line, &mut found);
    event_spans(line, &mut found);
    actor_spans(line, &mut found);
    name_spans(line, &mut found);
    set_aside_spans(line, &mut found);
    found.retain(|s| s.at.start < s.at.end && line.get(s.at.clone()).is_some());
    found.sort_by_key(|s| (s.what != What::Typed, s.at.start));
    let mut kept: Vec<Span> = Vec::new();
    for s in found {
        if kept
            .iter()
            .all(|k| s.at.end <= k.at.start || s.at.start >= k.at.end)
        {
            kept.push(s);
        }
    }
    kept.sort_by_key(|s| s.at.start);
    kept
}

/// The parts of an actor: `alice`, `alice via pi`, `token:x (owner: alice)`,
/// `agent:x (owner: alice) via claude`.
#[derive(Debug, Default)]
struct ActorParts {
    token: Option<Range<usize>>,
    account: Option<Range<usize>>,
    /// The node it was asked at.
    via: Option<Range<usize>>,
}

fn actor_parts(s: &str) -> ActorParts {
    let body = s.strip_suffix(" (unverified)").unwrap_or(s);
    let mut p = ActorParts::default();
    if (body.starts_with("token:") || body.starts_with("agent:"))
        && let Some(i) = body.find(" (owner: ")
    {
        p.token = Some(6..i);
        let from = i + 9;
        let end = closing(&body[from..]).map_or(body.len(), |j| from + j);
        p.account = Some(from..end);
        // An agent's `via` is its software, not a node.
        if body.starts_with("token:") && body[end..].starts_with(") via ") {
            p.via = Some(end + 6..body.len());
        }
        return p;
    }
    let end = body.find(" via ").unwrap_or(body.len());
    if end < body.len() {
        p.via = Some(end + 5..body.len());
    }
    let who = &body[..end];
    if !SYSTEM.contains(&who) && !who.starts_with('<') {
        p.account = Some(0..end);
    }
    p
}

fn learn_actor(known: &mut Known, s: &str) {
    let p = actor_parts(s);
    if let Some(t) = p.token {
        learn_token(known, &s[t]);
    }
    if let Some(a) = p.account {
        learn_account(known, &s[a]);
    }
    if let Some(v) = p.via {
        known.add_label(&s[v]);
    }
}

fn actor(red: &mut Redactor, s: &str) -> String {
    let p = actor_parts(s);
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for (range, cat) in [(p.token, Category::Token), (p.account, Category::Account)] {
        let Some(r) = range.filter(|r| r.start >= at && r.start < r.end) else {
            continue;
        };
        out.push_str(&s[at..r.start]);
        out.push_str(&red.name(cat, &s[r.clone()]));
        at = r.end;
    }
    out.push_str(&s[at..]);
    out
}

/// Names in one line (or one string of a view), for the first pass.
fn learn_line(known: &mut Known, line: &str) {
    for s in spans(line) {
        let text = &line[s.at];
        match s.what {
            What::Typed => {}
            What::Actor => learn_actor(known, text),
            What::Account => learn_account(known, text),
            // A node ID where a name would be is left to its shape.
            What::Node if shaped(text) => {}
            What::Node => known.add_label(text),
            What::ShortId => known.add(Category::Id, text),
            What::Subject => {}
            // A record's or a forward's name is ordinary text elsewhere.
            What::Entry(cat) => {
                if matches!(cat, Category::Device | Category::Group) && !shaped(text) {
                    known.add(cat, text);
                }
            }
            What::Cluster => known.add(Category::Cluster, text),
            What::Device => known.add(Category::Device, text),
            What::Group => known.add(Category::Group, text),
            What::List => {
                if !known.is_current_list(text) && !generic(text) {
                    known.add(Category::List, text);
                }
            }
        }
    }
}

/// The names in `text`'s lines, for the redactor's first pass. Tell `known` which lists are
/// configured first ([`Known::current_list`]).
pub fn learn_lines(known: &mut Known, text: &str) {
    text.lines().for_each(|l| learn_line(known, l));
}

/// [`learn_lines`] for what a collector read: the fields that name who, and every string.
pub fn learn_value(known: &mut Known, v: &Value) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                match child {
                    Value::String(s) if actor_key(k) => learn_actor(known, s),
                    _ => learn_value(known, child),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| learn_value(known, x)),
        Value::String(s) => learn_lines(known, s),
        _ => {}
    }
}

fn actor_key(k: &str) -> bool {
    matches!(k, "by" | "author" | "signedBy")
}

fn omit(red: &mut Redactor) -> Option<String> {
    // At `standard` typed text stays, redacted with the rest of the file.
    (red.level() == Level::Strict).then(|| red.free(""))
}

/// Words the program uses where a name would be.
const PROGRAM_WORDS: &[&str] = &[
    "this node",
    "servfail",
    "availability",
    "latency",
    "rate_spike",
    "domain_volume",
    "drift",
    "beacon",
    "nxdomain_storm",
    "dga",
    "chatty_loop",
    "reverse_sweep",
];

/// Whether a name in a subject or a stored setting stays as it is: a configured name the package
/// shows, a word of the program's, a number or a version, or what a later pass replaces.
fn stays(red: &Redactor, name: &str) -> bool {
    let number = name
        .trim_start_matches('v')
        .starts_with(|c: char| c.is_ascii_digit())
        && name.contains('.');
    generic(name)
        || KINDS.contains(&name)
        || PROGRAM_WORDS.contains(&name)
        || name.bytes().all(|b| b.is_ascii_digit())
        || number
        || red.is_shown(name)
        || red.is_known(name)
        || shaped(name)
}

/// An alert's subject (`list`, `node|upstream`, `kind|device|domain|time`): each part that is a
/// name the package doesn't know becomes a pseudonym.
fn subject(red: &mut Redactor, s: &str) -> String {
    s.split('|')
        .map(|part| {
            let (base, id) = split_label(part).map_or((part, None), |(b, i)| (b, Some(i)));
            let base = if stays(red, base) {
                base.to_owned()
            } else {
                red.name(Category::Name, base)
            };
            match id {
                Some(id) => format!("{base} ({})", red.name(Category::Id, id)),
                None => base,
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// `line` with its actors, accounts, unconfigured lists and (at `strict`) typed text replaced.
fn redact_line(red: &mut Redactor, line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for s in spans(line) {
        let text = &line[s.at.clone()];
        let new = match s.what {
            What::Typed => omit(red),
            What::Actor => Some(actor(red, text)),
            What::Account => Some(red.name(Category::Account, text)),
            What::List if !red.is_current_list(text) => Some(red.name(Category::List, text)),
            What::Entry(cat) => (!stays(red, text)).then(|| red.name(cat, text)),
            What::Subject => Some(subject(red, text)),
            What::List
            | What::Node
            | What::Cluster
            | What::Device
            | What::Group
            | What::ShortId => None,
        };
        if let Some(new) = new {
            out.push_str(&line[at..s.at.start]);
            out.push_str(&new);
            at = s.at.end;
        }
    }
    out.push_str(&line[at..]);
    out
}

/// `text`'s lines as the package shows them, before the redactor's own passes.
pub fn redact_lines(red: &mut Redactor, text: &str) -> String {
    if red.level() == Level::Off {
        return text.to_owned();
    }
    text.split_inclusive('\n')
        .map(|l| {
            let body = l.strip_suffix('\n').unwrap_or(l);
            let mut out = redact_line(red, body);
            out.push_str(&l[body.len()..]);
            out
        })
        .collect()
}

/// Which object a field is in, where that decides what the field is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    Other,
    /// A maintenance window.
    Maintenance,
    /// The cluster's pin (and the health reason's parameters for it).
    Pin,
    /// The Git source of the configuration.
    Source,
}

fn walk(red: &mut Redactor, v: &mut Value, within: In) {
    match v {
        Value::Object(m) => {
            let pin_reason = m.get("code").and_then(Value::as_str) == Some("cluster_pinned");
            for (k, child) in m.iter_mut() {
                match (within, k.as_str(), &mut *child) {
                    (_, key, Value::String(s)) if actor_key(key) => *s = actor(red, s),
                    (In::Maintenance | In::Pin, "reason", Value::String(s))
                    | (In::Source, "subject" | "gitRef" | "path", Value::String(s)) => {
                        if let Some(o) = omit(red) {
                            *s = o;
                        }
                    }
                    // What a pin holds back is the configuration itself.
                    (In::Pin, "diff" | "changes", Value::Array(a)) => {
                        if red.level() == Level::Strict {
                            a.clear();
                        }
                    }
                    (_, key, child) => {
                        let inside = match key {
                            "maintenance" => In::Maintenance,
                            "pinned" => In::Pin,
                            "params" if pin_reason => In::Pin,
                            "source" => In::Source,
                            _ => In::Other,
                        };
                        walk(red, child, inside);
                    }
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| walk(red, x, within)),
        Value::String(s) => *s = redact_line(red, s),
        _ => {}
    }
}

/// What a collector read, as the package shows it, before the redactor's own passes.
pub fn redact_value(red: &mut Redactor, v: &mut Value) {
    if red.level() != Level::Off {
        walk(red, v, In::Other);
    }
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
