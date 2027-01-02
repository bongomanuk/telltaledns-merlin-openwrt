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
//! are replaced only where a line says they are a name. So are such list names at `strict`, where
//! no list is named.
//!
//! Why something failed ([`CAUSES`]) isn't the program's own text: at `strict` what it quotes and
//! the files it names are left out.

use std::ops::Range;

use serde_json::Value;

use crate::Level;
use crate::pseudo::Category;
use crate::redact::{Known, Redactor, generic, shape_ranges, shaped, split_label};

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

/// More words a list is often called, and field names a list could share: at `strict`, such a
/// list's name is replaced only where a line says it is a list, as [`COMMON`] are.
const LIST_WORDS: &[&str] = &[
    "ad",
    "ads",
    "adblock",
    "adverts",
    "advertising",
    "adult",
    "analytics",
    "annoyances",
    "basic",
    "big",
    "blacklist",
    "blocklist",
    "allowlist",
    "whitelist",
    "denylist",
    "deny",
    "bytes",
    "crypto",
    "custom",
    "dating",
    "drugs",
    "enabled",
    "enforce",
    "entries",
    "exceptions",
    "extended",
    "extra",
    "failed",
    "family",
    "file",
    "fraud",
    "full",
    "gambling",
    "games",
    "gaming",
    "guest",
    "hits",
    "inline",
    "iot",
    "kids",
    "light",
    "lines",
    "main",
    "malware",
    "mine",
    "mode",
    "multi",
    "news",
    "normal",
    "other",
    "path",
    "pending",
    "personal",
    "phishing",
    "piracy",
    "porn",
    "privacy",
    "pro",
    "ransomware",
    "scam",
    "school",
    "security",
    "shadow",
    "shared",
    "shopping",
    "small",
    "smart",
    "social",
    "spam",
    "standard",
    "state",
    "streaming",
    "strict",
    "telemetry",
    "threats",
    "torrent",
    "total",
    "tracker",
    "trackers",
    "tracking",
    "ultimate",
    "unique",
    "url",
    "video",
    "work",
];

/// Whether a list's name is too ordinary to replace wherever it appears. One that looks like a
/// pseudonym (`list-2`) counts too.
pub(crate) fn everyday_list(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    lower.len() < 3
        || generic(&lower)
        || COMMON.contains(&lower.as_str())
        || LIST_WORDS.contains(&lower.as_str())
        || digits(&lower)
        || lower.strip_prefix("list-").is_some_and(digits)
}

/// What in a line says that list names follow.
const LIST_CUES: &[&str] = &[
    "list ",
    "list=",
    "list: ",
    "list name=",
    "lists ",
    "lists=",
    "lists: ",
    "copy of ",
    "regex rejected: ",
];

/// A character of a list's name.
fn list_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// The words `telltale_telemetry::export::blocked_label` has where a list would be named, and
/// the lists of blocked services (`svc-<id>`), which aren't the user's and stay.
fn not_a_list(name: &str) -> bool {
    matches!(
        name,
        "" | "none" | "quick" | "schedule" | "answer_ip" | "unknown" | "other"
    ) || name.starts_with("svc-")
}

/// Whether a field that holds a list's name holds one: not a rule's description, and not one of
/// the words for what isn't a list.
fn list_form(s: &str) -> bool {
    !not_a_list(s) && s.chars().all(list_char)
}

/// REQ: OPS-011 (ADR-341) — `line` at `strict` with every list's name replaced where something
/// says it is one (`list ads`, `list="ads"`, `lists=ads, kids and 2 more`).
fn list_places(red: &mut Redactor, line: &str) -> String {
    if red.level() != Level::Strict {
        return line.to_owned();
    }
    let lower = line.to_ascii_lowercase();
    let mut starts: Vec<usize> = LIST_CUES
        .iter()
        .flat_map(|cue| lower.match_indices(cue).map(|(i, c)| i + c.len()))
        .collect();
    starts.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for start in starts {
        if start < at {
            continue;
        }
        let mut from = start;
        loop {
            let rest = line[from..].trim_start_matches(['`', '"', '[', '\\', ' ']);
            from = line.len() - rest.len();
            let len = rest.find(|c| !list_char(c)).unwrap_or(rest.len());
            let token = from..from + len;
            // A name that is a piece of an address or the like goes with the whole of it.
            if !red.is_list(&rest[..len])
                || outside_shapes(line, token.clone(), &shape_ranges(line)) != token
            {
                break;
            }
            out.push_str(&line[at..from]);
            out.push_str(&red.list_name(&rest[..len]));
            at = from + len;
            // More of them: `a, b`, `["a", "b"]`.
            let tail = line[at..].trim_start_matches(['`', '"', '\\']);
            let Some(next) = tail.strip_prefix(", ") else {
                break;
            };
            from = line.len() - next.len();
        }
    }
    out.push_str(&line[at..]);
    out
}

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
    /// Why something failed: an error's own text.
    Cause,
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
        if id && !not_a_list(&line[at.clone()]) {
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

/// REQ: OPS-011 (ADR-341) — a configuration error (`validate.rs`) quotes names, some of which
/// the node doesn't have: what is before such a name, and what it names.
const NAMED_BEFORE: &[(&str, What)] = &[
    ("unknown list `", What::List),
    ("no list `", What::List),
    ("list name `", What::List),
    ("unknown group `", What::Entry(Category::Group)),
    ("no group `", What::Entry(Category::Group)),
    ("duplicate group `", What::Entry(Category::Group)),
    ("of group `", What::Entry(Category::Group)),
    ("by group `", What::Entry(Category::Group)),
    ("match_group = [\"", What::Entry(Category::Group)),
    ("duplicate client `", What::Entry(Category::Device)),
    ("client ID `", What::Entry(Category::Device)),
];

/// The same, where the words after the name say what it is.
const NAMED_AFTER: &[(&str, What)] = &[
    ("` isn't a named device", What::Entry(Category::Device)),
    ("` is not an IP, CIDR, MAC", What::Entry(Category::Device)),
    (
        "` already identifies client[",
        What::Entry(Category::Device),
    ),
    ("` is a site default", What::Entry(Category::Group)),
    ("` is already the default of group", What::Node),
    ("` isn't a selector", What::Node),
];

fn quoted_name_spans(line: &str, out: &mut Vec<Span>) {
    let mut name = |mut at: Range<usize>, what: What| {
        // `id:<client-id>` and `site:<name>` hold the name after the colon.
        for prefix in ["id:", "site:"] {
            if line[at.clone()].starts_with(prefix) {
                at.start += prefix.len();
            }
        }
        // An address where a name would be is left to its shape.
        if what != What::Entry(Category::Device) || !shaped(&line[at.clone()]) {
            out.push(Span { at, what });
        }
    };
    for (before, what) in NAMED_BEFORE {
        for (i, _) in line.match_indices(before) {
            let from = i + before.len();
            let close = if before.ends_with('"') { "\"]" } else { "`" };
            let end = line[from..].find(close).map_or(line.len(), |j| from + j);
            name(from..end, *what);
        }
    }
    for (after, what) in NAMED_AFTER {
        for (i, _) in line.match_indices(after) {
            if let Some(open) = line[..i].rfind('`') {
                name(open + 1..i, *what);
            }
        }
    }
    // A Kubernetes rule is named `namespace/kind/name`, `*` for what it leaves open.
    for (i, _) in line.match_indices("a second rule for `") {
        let from = i + 19;
        let end = line[from..].find('`').map_or(line.len(), |j| from + j);
        let mut at = from;
        for (n, part) in line[from..end].split('/').enumerate() {
            let cat = match n {
                0 => Some(Category::Namespace),
                2 => Some(Category::Pod),
                _ => None,
            };
            if let Some(cat) = cat.filter(|_| part != "*") {
                name(at..at + part.len(), What::Entry(cat));
            }
            at += part.len() + 1;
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

/// REQ: OPS-011, CLU-005 (ADR-341) — where an error's text follows, as (what is before it, what
/// may be after it; empty: the rest of the line). The text may quote a configuration value or name
/// a file: `replication.rs` and `net.rs` (a version not taken in or not finished), `cluster.rs` (a
/// promotion refused, a join), `health.rs` and `rollout.rs` (the same, quoted).
const CAUSES: &[(&str, &str)] = &[
    (
        "settings saved on this node couldn't be set aside: ",
        "; trying again in ",
    ),
    (
        "couldn't be checked against the version it follows (will retry): ",
        "",
    ),
    ("it last applied (", "). Make sure there is"),
    ("cluster configuration not applied (will retry): ", " seq="),
    ("removals recorded before joining couldn't be cleared: ", ""),
    ("can't record the term this node leads: ", ""),
    ("can't record orphaned versions: ", ""),
    ("couldn't apply the version: ", ""),
    ("configuration not applied: ", ""),
    ("Last sync failed: ", ""),
];

fn cause_spans(line: &str, out: &mut Vec<Span>) {
    let mut cause = |at: Range<usize>| {
        out.push(Span {
            at,
            what: What::Cause,
        });
    };
    for (before, after) in CAUSES {
        if let Some(i) = line.find(before) {
            let from = i + before.len();
            cause(if after.is_empty() {
                from..line.len()
            } else {
                until(line, from, after)
            });
        }
    }
    // The `sync_failed` event's whole detail: `version <seq>: <cause>`.
    if let Some((seq, rest)) = line
        .strip_prefix("version ")
        .and_then(|r| r.split_once(": "))
        && !seq.is_empty()
        && seq.bytes().all(|b| b.is_ascii_digit())
    {
        cause(line.len() - rest.len()..line.len());
    }
}

/// Where a quote opened before `s` closes (`\"` doesn't close a `"`).
fn quote_end(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if c == quote && !escaped {
            return Some(i);
        }
        escaped = quote == '"' && c == '\\' && !escaped;
    }
    None
}

/// Whether the quoted text after `before` is a setting's name, which says what is wrong without
/// holding anything of the configuration's.
fn field_name(before: &str) -> bool {
    ["unknown field ", "missing field ", "duplicate field "]
        .iter()
        .any(|w| before.ends_with(w))
}

/// REQ: OPS-011 (ADR-341) — `s`, why something failed, without what it quotes and the files it
/// names. A quote that a cut line left open takes the rest.
fn without_quotes_and_paths(red: &mut Redactor, s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    while let Some(c) = s[at..].chars().next() {
        let rest = &s[at + c.len_utf8()..];
        if c == '"' || c == '`' {
            let end = quote_end(rest, c);
            let inner = &rest[..end.unwrap_or(rest.len())];
            out.push(c);
            if end.is_some() && field_name(&s[..at]) {
                out.push_str(inner);
            } else if !inner.is_empty() && inner != "<omitted>" {
                out.push_str(&red.free(inner));
            }
            let Some(end) = end else { break };
            out.push(c);
            at += c.len_utf8() + end + c.len_utf8();
            continue;
        }
        let starts = s[..at]
            .chars()
            .next_back()
            .is_none_or(|p| p.is_whitespace() || matches!(p, '(' | '[' | '=' | ':' | ',' | '\''));
        if c == '/'
            && starts
            && rest.starts_with(|n: char| n.is_alphanumeric() || n == '.' || n == '_')
        {
            let len = s[at..]
                .find(|n: char| {
                    n.is_whitespace() || matches!(n, ':' | ';' | ',' | '(' | ')' | '"' | '\'' | '`')
                })
                .unwrap_or(s.len() - at);
            out.push_str(&red.free(&s[at..at + len]));
            at += len;
            continue;
        }
        out.push(c);
        at += c.len_utf8();
    }
    out
}

/// `at` without what a wording must not take: a part of a shape it doesn't hold all of (the
/// shape is redacted whole, later), and the marker of a PEM block that goes on to further lines,
/// without which the rest of the block isn't recognized.
fn outside_shapes(line: &str, mut at: Range<usize>, shapes: &[Range<usize>]) -> Range<usize> {
    for s in shapes {
        let block = &line[s.clone()];
        let open = block.starts_with("-----BEGIN ") && !block.contains("-----END ");
        let apart = s.end <= at.start || s.start >= at.end;
        if apart || !open && at.start <= s.start && s.end <= at.end {
            continue;
        }
        if at.start < s.start {
            at.end = s.start;
        } else if at.end > s.end {
            at.start = s.end;
        } else {
            at.end = at.start;
        }
    }
    at
}

/// What in one line is a name or typed text, in order and without overlaps (typed text wins: it
/// may hold anything).
fn spans(line: &str) -> Vec<Span> {
    let mut found = Vec::new();
    typed_spans(line, &mut found);
    event_spans(line, &mut found);
    actor_spans(line, &mut found);
    name_spans(line, &mut found);
    quoted_name_spans(line, &mut found);
    set_aside_spans(line, &mut found);
    cause_spans(line, &mut found);
    found.retain(|s| s.at.start < s.at.end && line.get(s.at.clone()).is_some());
    if !found.is_empty() {
        let shapes = shape_ranges(line);
        for s in &mut found {
            s.at = outside_shapes(line, s.at.clone(), &shapes);
        }
        found.retain(|s| s.at.start < s.at.end);
    }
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

/// A list's name a line or a field holds: one that isn't configured is hidden at every level.
pub(crate) fn learn_list(known: &mut Known, name: &str) {
    if !known.is_current_list(name) && !generic(name) && !not_a_list(name) {
        known.add(Category::List, name);
    }
}

/// Names in one line (or one string of a view), for the first pass.
fn learn_line(known: &mut Known, line: &str) {
    for s in spans(line) {
        let text = &line[s.at];
        match s.what {
            What::Typed | What::Subject => {}
            // An error names things too.
            What::Cause => learn_line(known, text),
            What::Actor => learn_actor(known, text),
            What::Account => learn_account(known, text),
            What::Node => {
                // A node ID where a name would be is left to its shape.
                if let Some(label) = (!shaped(text)).then_some(text) {
                    known.add_label(label);
                }
            }
            What::ShortId => known.add(Category::Id, text),
            // A record's or a forward's name is ordinary text elsewhere.
            What::Entry(cat) => {
                if matches!(
                    cat,
                    Category::Device | Category::Group | Category::Namespace | Category::Pod
                ) && !shaped(text)
                {
                    known.add(cat, text);
                }
            }
            What::Cluster => known.add(Category::Cluster, text),
            What::Device => known.add(Category::Device, text),
            What::Group => known.add(Category::Group, text),
            What::List => {
                learn_list(known, text);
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
                    Value::String(s) if matches!(k.as_str(), "list" | "lists") => {
                        for name in s.split(", ") {
                            if list_form(name) {
                                learn_list(known, name);
                            }
                        }
                        learn_lines(known, s);
                    }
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
            let base = if red.level() == Level::Strict && red.is_list(base) {
                red.list_name(base)
            } else if stays(red, base) {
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
            What::List if red.level() == Level::Strict || !red.is_current_list(text) => {
                Some(red.name(Category::List, text))
            }
            What::Entry(Category::List) if red.level() == Level::Strict => {
                Some(red.list_name(text))
            }
            What::Entry(cat) => (!stays(red, text)).then(|| red.name(cat, text)),
            What::Subject => Some(subject(red, text)),
            // Its names go like any others. At `strict` so does what else it quotes; at
            // `standard` that stays, redacted with the rest of the file.
            What::Cause => {
                let named = redact_line(red, text);
                Some(if red.level() == Level::Strict {
                    without_quotes_and_paths(red, &named)
                } else {
                    named
                })
            }
            What::List
            | What::Node
            | What::Cluster
            | What::Device
            | What::Group
            | What::ShortId => None,
        };
        if let Some(new) = new {
            out.push_str(&list_places(red, &line[at..s.at.start]));
            out.push_str(&new);
            at = s.at.end;
        }
    }
    out.push_str(&list_places(red, &line[at..]));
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
    /// The parameters of the health reason that quotes why a version wasn't taken in.
    SyncFailing,
}

fn walk(red: &mut Redactor, v: &mut Value, within: In) {
    match v {
        Value::Object(m) => {
            let code = m.get("code").and_then(Value::as_str);
            let pin_reason = code == Some("cluster_pinned");
            let sync_reason = code == Some("sync_failing");
            // A row of the lists view, by a field only it has.
            let list_row = m.contains_key("regexSkipped");
            let strict = red.level() == Level::Strict;
            for (k, child) in m.iter_mut() {
                match (within, k.as_str(), &mut *child) {
                    (_, key, Value::String(s)) if actor_key(key) => *s = actor(red, s),
                    // REQ: OPS-011 (ADR-341) — the fields that name a list.
                    (_, "list", Value::String(s)) if strict && list_form(s) => {
                        *s = red.list_name(s);
                    }
                    (_, "name", Value::String(s)) if strict && list_row => *s = red.list_name(s),
                    // A list's addresses, as the configuration view writes them.
                    (_, "source" | "error", Value::String(s)) if strict && list_row => {
                        *s = red.without_url_paths(s);
                        *s = redact_line(red, s);
                    }
                    (_, "addressError", Value::String(s)) if strict => {
                        *s = red.without_url_paths(s);
                        *s = redact_line(red, s);
                    }
                    (_, "mirrors", Value::Array(a)) if strict && list_row => {
                        for x in a {
                            if let Value::String(s) = x {
                                *s = red.without_url_paths(s);
                            }
                        }
                    }
                    (_, "lists", Value::String(s)) if strict => {
                        let named = list_places(red, &format!("lists: {s}"));
                        named.trim_start_matches("lists: ").clone_into(s);
                    }
                    (_, "lists", Value::Array(a)) if strict => {
                        for x in a {
                            match x {
                                Value::String(s) if list_form(s) => *s = red.list_name(s),
                                other => walk(red, other, In::Other),
                            }
                        }
                    }
                    // REQ: OPS-011, CLU-005 — an error's own text, without the words around it.
                    (_, "syncError", Value::String(s))
                    | (In::SyncFailing, "error", Value::String(s)) => {
                        if strict {
                            *s = without_quotes_and_paths(red, s);
                        }
                        *s = redact_line(red, s);
                    }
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
                            "params" if sync_reason => In::SyncFailing,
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
