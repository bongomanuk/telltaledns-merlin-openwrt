//! REQ: OPS-011 (ADR-156) — free text (log lines, error strings, the event timeline) goes through a
//! redactor in two passes. First, the values the configuration and the cluster registry name
//! (every device, group, node, pod, namespace, zone, host, e-mail address) and every secret held
//! inline are replaced exactly, longest first, with one multi-pattern search. Then hand-written
//! scanners catch the shapes: addresses, MACs, e-mail, URLs (credentials and queries), host names,
//! home paths, PEM blocks, and long token-looking runs. It is best effort, and the package says so.
//!
//! An address, a URL or another shape is redacted as a whole. The parts of it that stay readable
//! are searched for names.
//!
//! What a pass produces is never scanned again (a pseudonym `10.4.7.9` is not an address to move).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use regex_automata::Input;
use regex_automata::meta::Regex;

use crate::Level;
use crate::identity::everyday_list;
use crate::pseudo::{Category, Pseudonyms, mac_text};

/// What was replaced, by kind: counts only, never values.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts(pub BTreeMap<&'static str, u32>);

impl Counts {
    fn bump(&mut self, kind: &'static str) {
        *self.0.entry(kind).or_insert(0) += 1;
    }

    /// What was added since `before`.
    #[must_use]
    pub fn since(&self, before: &Self) -> BTreeMap<String, u32> {
        self.0
            .iter()
            .filter_map(|(k, v)| {
                let d = v - before.0.get(k).copied().unwrap_or(0);
                (d > 0).then(|| ((*k).to_owned(), d))
            })
            .collect()
    }
}

/// REQ: OPS-011 (ADR-341) — the most account and token names searched for everywhere. The search
/// grows slow, and then can't be built, with very many names; those past this are still hidden
/// where a log line or an event says one.
pub const MAX_ACCOUNT_NAMES: usize = 1_000;

/// The values to replace exactly.
#[derive(Debug, Default, Clone)]
pub struct Known {
    names: Vec<(String, Category)>,
    secrets: Vec<String>,
    /// REQ: OPS-011 (ADR-341) — the lists configured now: their names are shown.
    lists: BTreeSet<String>,
    /// Every configured name a package shows (lists, upstreams and the like), lowercase.
    shown: HashSet<String>,
    /// Account and token names taken, and those past [`MAX_ACCOUNT_NAMES`], lowercase.
    accounts: HashSet<String>,
    left_out: HashSet<String>,
    /// A node's short ID (lowercase) to its whole ID, so both get one pseudonym.
    short_ids: HashMap<String, String>,
}

/// Names too common to hide (they'd turn ordinary words into pseudonyms).
pub(crate) fn generic(name: &str) -> bool {
    name.chars().count() < 2
        || [
            "default",
            "all",
            "none",
            "any",
            "unknown",
            "local",
            "localhost",
            "true",
            "false",
            "telltale",
            "home",
            "site",
            "cluster",
            "node",
        ]
        .contains(&name.to_ascii_lowercase().as_str())
}

/// How many characters of a node ID a node's label carries (ADR-340).
const SHORT_ID: usize = 8;

fn hex_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// REQ: OPS-011 (ADR-340, ADR-341) — a node label that carries an ID (`attic (1a2b3c4d)`), as the
/// name and the ID.
pub(crate) fn split_label(label: &str) -> Option<(&str, &str)> {
    let (base, id) = label.strip_suffix(')')?.rsplit_once(" (")?;
    ((id.len() == SHORT_ID || id.len() == 16) && hex_digits(id)).then_some((base, id))
}

impl Known {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A name the package must not show as it is.
    pub fn add(&mut self, cat: Category, value: &str) {
        let v = value.trim();
        if generic(v) {
            return;
        }
        if matches!(cat, Category::Account | Category::Token) {
            let lower = v.to_lowercase();
            if !self.accounts.contains(&lower) {
                if self.accounts.len() >= MAX_ACCOUNT_NAMES {
                    self.left_out.insert(lower);
                    return;
                }
                self.accounts.insert(lower);
            }
        }
        if cat == Category::Id && v.len() == 16 && hex_digits(v) {
            let short = &v[..SHORT_ID];
            self.short_ids.insert(short.to_lowercase(), v.to_owned());
            self.names.push((short.to_owned(), cat));
        }
        self.names.push((v.to_owned(), cat));
    }

    /// REQ: OPS-011 (ADR-340, ADR-341) — a node's label: its name, and the ID it may carry.
    pub fn add_label(&mut self, label: &str) {
        match split_label(label.trim()) {
            Some((base, id)) => {
                self.add(Category::Node, base);
                self.add(Category::Id, id);
            }
            None => self.add(Category::Node, label),
        }
    }

    /// A configured name the package shows (an upstream, a group of upstreams, a sink).
    pub fn shown(&mut self, name: &str) {
        self.shown.insert(name.to_lowercase());
    }

    /// REQ: OPS-011 (ADR-341) — a list that is configured now. A package shows those names
    /// below `strict`; any other list's name in a log line becomes `list-N` there too.
    pub fn current_list(&mut self, name: &str) {
        self.lists.insert(name.to_owned());
    }

    pub(crate) fn is_current_list(&self, name: &str) -> bool {
        self.lists.contains(name)
    }

    /// A secret held inline (a client secret, a header value): removed wherever it appears.
    pub fn add_secret(&mut self, value: &str) {
        let v = value.trim();
        if v.chars().count() >= 6 {
            self.secrets.push(v.to_owned());
        }
    }
}

/// The names one search is made of.
#[derive(Debug)]
struct Matcher {
    re: Regex,
    targets: Vec<Category>,
}

/// A stretch the first pass replaces.
struct Cut {
    at: Range<usize>,
    /// A name: its kind and the whole name found (`at` may be a part of it). `None`: a secret.
    name: Option<(Category, Range<usize>)>,
}

/// A shape in the text, which the second pass gets whole.
struct Shape {
    at: Range<usize>,
    /// A known name is inside it: its readable parts are searched for names.
    named: bool,
}

/// The redactor and the pseudonyms it uses, for one package.
#[derive(Debug)]
pub struct Redactor {
    level: Level,
    pseudo: Pseudonyms,
    secrets: Option<Regex>,
    matcher: Option<Matcher>,
    counts: Counts,
    lists: BTreeSet<String>,
    /// Every list's name that is known, configured or not, lowercase.
    list_names: HashSet<String>,
    shown: HashSet<String>,
    /// The names searched for, lowercase.
    names: HashSet<String>,
    short_ids: HashMap<String, String>,
    left_out: usize,
    /// The shape being redacted holds a known name.
    named: bool,
}

/// `s` as a pattern that matches it literally.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Is `text[start..end]` a whole word (not the middle of a longer one)?
fn whole(text: &str, start: usize, end: usize) -> bool {
    let first = text[start..end].chars().next().is_some_and(word);
    let last = text[start..end].chars().next_back().is_some_and(word);
    let before = text[..start].chars().next_back().is_some_and(word);
    let after = text[end..].chars().next().is_some_and(word);
    !(first && before || last && after)
}

/// Where `re` finds its patterns, as (start, end, which). With `words`, only whole words count,
/// and a search goes on inside a match that wasn't one.
fn find_all(re: &Regex, text: &str, words: bool) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let Some(m) = re.search(&Input::new(text).span(at..text.len())) else {
            break;
        };
        if m.end() > m.start() && (!words || whole(text, m.start(), m.end())) {
            out.push((m.start(), m.end(), m.pattern().as_usize()));
            at = m.end();
        } else {
            at = m.start() + text[m.start()..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out
}

/// One search for any of `values`, whatever their case.
fn search_for<'a>(values: impl Iterator<Item = &'a str>) -> Result<Regex, String> {
    let patterns: Vec<String> = values.map(|v| format!("(?i:{})", escape(v))).collect();
    Regex::builder()
        .build_many(&patterns)
        .map_err(|e| e.to_string())
}

fn contains(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start <= b.start && b.end <= a.end
}

/// Whether `hit` is a host name or an IPv4 address, and `shape` adds only a port to it.
fn all_but_port(text: &str, hit: &Range<usize>, shape: &Range<usize>) -> bool {
    let host = &text[hit.clone()];
    (host_like(host).is_some() || host.parse::<Ipv4Addr>().is_ok())
        && text[hit.end..shape.end]
            .strip_prefix(':')
            .is_some_and(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '<' | '>' | '=' | '|' | '{' | '}'
        )
}

/// File extensions: `server.rs`, `telltale.log`, `state.db` are not host names.
const FILE_LABELS: &[&str] = &[
    "log", "toml", "json", "yaml", "yml", "rs", "db", "txt", "gz", "tar", "sh", "so", "md", "conf",
    "cfg", "lock", "tmp", "pem", "crt", "key", "html", "js", "ts", "css", "svg", "png", "jpg",
    "csv", "sql", "wal", "shm", "bin", "exe", "py", "service", "socket", "timer", "target", "fst",
    "idx", "seg", "dat", "old", "bak", "pid", "sock", "zst", "lz4", "xz", "zip", "rules", "list",
    "hosts", "wasm", "map", "ini", "env", "proto", "lib", "dll", "dylib", "a", "o", "d",
];

/// Domains that name this software or are reserved for examples: nothing to hide in them.
const KEEP_DOMAINS: &[&str] = &[
    "telltaledns.io",
    "telltaledns.dev",
    "github.com",
    "githubusercontent.com",
    "ghcr.io",
    "example",
    "example.com",
    "example.org",
    "example.net",
    "example.invalid",
    "localhost",
];

fn keep_domain(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    KEEP_DOMAINS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// A host name (`nas.lan`, `dns.quad9.net`), as `(name, ":port")`.
fn host_like(core: &str) -> Option<(&str, &str)> {
    let (name, port) = match core.rsplit_once(':') {
        Some((n, p)) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => {
            (n, &core[n.len()..])
        }
        _ => (core, ""),
    };
    let name = name.trim_end_matches('.');
    let labels: Vec<&str> = name.split('.').collect();
    let last = labels.last()?;
    let ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && name.bytes().any(|b| b.is_ascii_alphabetic());
    let file = FILE_LABELS.contains(&last.to_ascii_lowercase().as_str());
    (ok && !file && !keep_domain(name)).then_some((name, port))
}

/// REQ: OPS-011 (ADR-341) — the shape of a cluster or node ID: 16 lowercase hex digits with at
/// least one letter (16 digits alone are a time in microseconds).
fn id_like(piece: &str) -> bool {
    piece.len() == 16
        && piece
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && piece.bytes().any(|b| b.is_ascii_alphabetic())
}

/// A run that looks like a key or token: 24 or more of base64 or hex characters, with both letters
/// and digits (a long word or a plain number is left alone).
fn token_like(piece: &str) -> bool {
    piece.len() >= 24
        && piece
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'_' | b'=' | b'-'))
        && piece.bytes().any(|b| b.is_ascii_digit())
        && piece.bytes().any(|b| b.is_ascii_alphabetic())
}

fn credential_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "pass",
        "auth",
        "sig",
        "credential",
        "session",
        "code",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// `scheme://...` at the start of `s`: how many bytes the URL takes.
fn url_extent(s: &str) -> Option<usize> {
    // A scheme is at most 16 bytes: look no further, so reading a text stays linear.
    let scheme = s.as_bytes()[..s.len().min(19)]
        .windows(3)
        .position(|w| w == b"://")?;
    let head = &s[..scheme];
    let ok = (1..=16).contains(&head.len())
        && head.starts_with(|c: char| c.is_ascii_alphabetic())
        && head
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'));
    if !ok {
        return None;
    }
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')'))
        .unwrap_or(s.len());
    Some(end)
}

/// `core` without trailing sentence punctuation, and that punctuation.
fn split_tail(tok: &str) -> (&str, &str) {
    let mut end = tok.trim_end_matches(['.', ',', ';', '!', '?']).len();
    if tok[..end].ends_with(':') && !tok[..end].ends_with("::") {
        end -= 1;
    }
    (&tok[..end], &tok[end..])
}

/// The separators inside a token: a token-looking run ends at one.
fn run_sep(c: char) -> bool {
    matches!(c, '/' | '.' | ':' | '&' | '?' | '=' | '@' | '#')
}

/// An address with its port or prefix, as a token holds it.
enum IpShape<'a> {
    Bracketed(Ipv6Addr, &'a str),
    Bare(IpAddr, Option<u8>, &'a str),
}

fn ip_shape(core: &str) -> Option<IpShape<'_>> {
    if let Some(inner) = core.strip_prefix('[') {
        let (addr, tail) = inner.split_once(']')?;
        let ip: Ipv6Addr = addr.split('%').next()?.parse().ok()?;
        return Some(IpShape::Bracketed(ip, tail));
    }
    let (head, prefix) = match core.split_once('/') {
        Some((h, p)) if p.parse::<u8>().is_ok() => (h, Some(p.parse::<u8>().ok()?)),
        Some(_) => return None,
        None => (core, None),
    };
    let (addr, port) = match head.rsplit_once(':') {
        Some((a, p))
            if a.contains('.') && p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() =>
        {
            (a, &head[a.len()..])
        }
        _ => (head, ""),
    };
    let ip: IpAddr = if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        IpAddr::V4(v4)
    } else {
        let bare = addr.split('%').next()?;
        if !(bare.contains("::") || bare.matches(':').count() == 7) {
            return None;
        }
        IpAddr::V6(bare.parse().ok()?)
    };
    Some(IpShape::Bare(ip, prefix, port))
}

/// `aa:bb:cc:dd:ee:ff` (or with `-`), and its separator.
fn mac_shape(core: &str) -> Option<([u8; 6], u8)> {
    let b = core.as_bytes();
    if b.len() != 17 {
        return None;
    }
    let sep = b[2];
    if sep != b':' && sep != b'-' {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, slot) in mac.iter_mut().enumerate() {
        if i > 0 && b[i * 3 - 1] != sep {
            return None;
        }
        *slot = u8::from_str_radix(core.get(i * 3..i * 3 + 2)?, 16).ok()?;
    }
    Some((mac, sep))
}

fn email_shape(core: &str) -> bool {
    core.rsplit_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
            && host_like(domain).is_some()
    })
}

/// `/home/<user>/...` as (user, what follows).
fn home_shape(core: &str) -> Option<(&str, &str)> {
    let rest = core
        .strip_prefix("/home/")
        .or_else(|| core.strip_prefix("/Users/"))?;
    let (user, tail) = rest.split_once('/').unwrap_or((rest, ""));
    (!user.is_empty()).then_some((user, tail))
}

/// Whether the second pass may change `core`: it is then never cut by the first.
pub(crate) fn shaped(core: &str) -> bool {
    url_extent(core) == Some(core.len())
        || email_shape(core)
        || mac_shape(core).is_some()
        || ip_shape(core).is_some()
        || home_shape(core).is_some()
        || host_like(core).is_some()
        || core.split(run_sep).any(|r| id_like(r) || token_like(r))
}

/// How many bytes the token at the start of `rest` takes (0: `rest` starts with a delimiter).
fn token_extent(rest: &str) -> usize {
    match rest.chars().next() {
        Some(c) if !is_delim(c) => url_extent(rest)
            .unwrap_or_else(|| rest.find(is_delim).unwrap_or(rest.len()))
            .max(c.len_utf8()),
        _ => 0,
    }
}

/// How many bytes the PEM block at the start of `block` takes (all of a cut one).
fn pem_extent(block: &str) -> usize {
    block
        .find("-----END ")
        .and_then(|j| block[j + 9..].find("-----").map(|k| j + 9 + k + 5))
        .unwrap_or(block.len())
}

/// The shapes among the tokens of `text[within]`.
fn token_shapes(text: &str, within: Range<usize>, out: &mut Vec<Shape>) {
    let mut at = within.start;
    while at < within.end {
        let rest = &text[at..within.end];
        let len = token_extent(rest);
        if len == 0 {
            at += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let (core, _) = split_tail(&rest[..len]);
        if shaped(core) {
            out.push(Shape {
                at: at..at + core.len(),
                named: false,
            });
        }
        at += len;
    }
}

/// Every shape in `text`, in order.
fn shapes_in(text: &str) -> Vec<Shape> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = text[at..].find("-----BEGIN ") {
        let start = at + i;
        token_shapes(text, at..start, &mut out);
        at = start + pem_extent(&text[start..]);
        out.push(Shape {
            at: start..at,
            named: false,
        });
    }
    token_shapes(text, at..text.len(), &mut out);
    out
}

/// Where every shape in `text` is.
pub(crate) fn shape_ranges(text: &str) -> Vec<Range<usize>> {
    shapes_in(text).into_iter().map(|s| s.at).collect()
}

/// The shapes (in order, none overlapping) that `at` overlaps, by index.
fn reaching(shapes: &[Shape], at: &Range<usize>) -> Range<usize> {
    let from = shapes.partition_point(|x| x.at.end <= at.start);
    let to = shapes.partition_point(|x| x.at.start < at.end);
    from..to.max(from)
}

/// What the secrets take: each with the whole of any shape it is in.
fn secret_ranges(secrets: Vec<Range<usize>>, shapes: &[Shape]) -> Vec<Range<usize>> {
    let mut hidden: Vec<Range<usize>> = Vec::new();
    for mut s in secrets {
        for x in &shapes[reaching(shapes, &s)] {
            s = s.start.min(x.at.start)..s.end.max(x.at.end);
        }
        match hidden.last_mut() {
            Some(last) if s.start < last.end => last.end = last.end.max(s.end),
            _ => hidden.push(s),
        }
    }
    hidden
}

/// The parts of the name at `hit` to replace: all of it, unless it reaches into a shape or a
/// secret that it doesn't hold all of. Those are left to their own pass, and the shapes are
/// marked as holding a name. `hidden` starts at the first secret that ends after `hit` begins.
fn outside(
    text: &str,
    hit: &Range<usize>,
    hidden: &[Range<usize>],
    shapes: &mut [Shape],
    gone: &[bool],
) -> Vec<Range<usize>> {
    let mut blocked: Vec<Range<usize>> = Vec::new();
    for i in reaching(shapes, hit) {
        let x = &mut shapes[i];
        // `nas.lan:53`: a name that is all of it but the port takes the host.
        let all = contains(hit, &x.at)
            || x.at.start == hit.start && x.at.end > hit.end && all_but_port(text, hit, &x.at);
        if !gone[i] && !all {
            x.named = true;
            blocked.push(x.at.clone());
        }
    }
    blocked.extend(
        hidden
            .iter()
            .take_while(|x| x.start < hit.end)
            .filter(|x| !contains(hit, x))
            .cloned(),
    );
    if blocked.is_empty() {
        return vec![hit.clone()];
    }
    blocked.sort_by_key(|r| r.start);
    let mut gaps = Vec::new();
    let mut from = hit.start;
    for b in blocked {
        gaps.push(from..b.start.max(from));
        from = from.max(b.end);
    }
    gaps.push(from.min(hit.end)..hit.end);
    // A part of a name goes without its edges, and only if it says something.
    gaps.into_iter()
        .filter_map(|gap| {
            let part = text.get(gap.clone())?;
            let trimmed = part.trim();
            trimmed.chars().any(char::is_alphanumeric).then(|| {
                let start = gap.start + (part.len() - part.trim_start().len());
                start..start + trimmed.len()
            })
        })
        .collect()
}

impl Redactor {
    #[must_use]
    pub fn new(level: Level, pseudo: Pseudonyms) -> Self {
        Self {
            level,
            pseudo,
            secrets: None,
            matcher: None,
            counts: Counts::default(),
            lists: BTreeSet::new(),
            list_names: HashSet::new(),
            shown: HashSet::new(),
            names: HashSet::new(),
            short_ids: HashMap::new(),
            left_out: 0,
            named: false,
        }
    }

    #[must_use]
    pub fn level(&self) -> Level {
        self.level
    }

    #[must_use]
    pub fn counts(&self) -> &Counts {
        &self.counts
    }

    /// The pseudonym map (`pseudonym<TAB>original` lines).
    #[must_use]
    pub fn map(&self) -> String {
        self.pseudo.map()
    }

    /// Sets the values the first pass replaces. Fails (with a reason) only if the secrets can't
    /// be searched for. If there are too many names for one search, some are left out, account and
    /// token names first ([`Self::left_out`] says how many).
    pub fn set_known(&mut self, known: &Known) -> Result<(), String> {
        self.lists.clone_from(&known.lists);
        self.shown.clone_from(&known.shown);
        self.short_ids.clone_from(&known.short_ids);
        let longest_first = |a: &str, b: &str| b.len().cmp(&a.len()).then_with(|| a.cmp(b));
        let mut secrets: Vec<&str> = known.secrets.iter().map(String::as_str).collect();
        // Longest first: at one position the first pattern that matches wins.
        secrets.sort_by(|a, b| longest_first(a, b));
        secrets.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        self.secrets = if secrets.is_empty() {
            None
        } else {
            Some(
                search_for(secrets.into_iter())
                    .map_err(|e| format!("too many secrets to search for: {e}"))?,
            )
        };
        self.list_names = known
            .names
            .iter()
            .filter(|(_, c)| *c == Category::List)
            .map(|(n, _)| n)
            .chain(&known.lists)
            .map(|n| n.to_lowercase())
            .collect();
        let mut rows: Vec<(&str, Category)> = Vec::new();
        if self.level != Level::Off {
            rows.extend(known.names.iter().map(|(n, c)| (n.as_str(), *c)));
        }
        // REQ: OPS-011 (ADR-341) — at `strict` no list is named. A name that is also an everyday
        // word, or that the package shows for something else, is replaced only where a line says
        // it is a list.
        if self.level == Level::Strict {
            rows.retain(|(n, c)| *c != Category::List || !everyday_list(n));
            rows.extend(
                known
                    .lists
                    .iter()
                    .filter(|n| !everyday_list(n) && !known.shown.contains(&n.to_lowercase()))
                    .map(|n| (n.as_str(), Category::List)),
            );
        }
        rows.sort_by(|a, b| longest_first(a.0, b.0));
        rows.dedup_by(|a, b| a.0.eq_ignore_ascii_case(b.0));
        self.left_out = known.left_out.len();
        self.matcher = None;
        while !rows.is_empty() {
            if let Ok(re) = search_for(rows.iter().map(|(n, _)| *n)) {
                self.matcher = Some(Matcher {
                    re,
                    targets: rows.iter().map(|(_, c)| *c).collect(),
                });
                break;
            }
            let before = rows.len();
            rows.retain(|(_, c)| !matches!(c, Category::Account | Category::Token));
            if rows.len() == before {
                rows.truncate(before / 2);
            }
            self.left_out += before - rows.len();
        }
        self.names = rows.iter().map(|(n, _)| n.to_lowercase()).collect();
        Ok(())
    }

    /// How many names aren't searched for everywhere, because there are too many.
    #[must_use]
    pub fn left_out(&self) -> usize {
        self.left_out
    }

    pub(crate) fn is_current_list(&self, name: &str) -> bool {
        self.lists.contains(name)
    }

    pub(crate) fn is_shown(&self, name: &str) -> bool {
        self.shown.contains(&name.to_lowercase())
            || self.level != Level::Strict && self.lists.contains(name)
    }

    /// Whether `name` is a list this package knows of.
    pub(crate) fn is_list(&self, name: &str) -> bool {
        self.list_names.contains(&name.to_lowercase())
    }

    /// REQ: OPS-011 (ADR-341) — a list's name where something says it is one: `list-N` at
    /// `strict`, as it is otherwise.
    pub fn list_name(&mut self, name: &str) -> String {
        if self.level == Level::Strict {
            self.name(Category::List, name)
        } else {
            name.to_owned()
        }
    }

    /// Whether the first pass searches for `name` everywhere.
    pub(crate) fn is_known(&self, name: &str) -> bool {
        self.names.contains(&name.to_lowercase())
    }

    /// A counted pseudonym for a name in `cat` (`Off` keeps the name).
    pub fn name(&mut self, cat: Category, value: &str) -> String {
        if self.level == Level::Off || value.is_empty() {
            return value.to_owned();
        }
        self.counts.bump(cat.label());
        self.pseudonym(cat, value)
    }

    fn pseudonym(&mut self, cat: Category, value: &str) -> String {
        match self.short_ids.get(&value.to_lowercase()) {
            Some(whole) if cat == Category::Id => self.pseudo.name(cat, whole),
            _ => self.pseudo.name(cat, value),
        }
    }

    /// `text` redacted at this package's level.
    pub fn text(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let (cuts, shapes) = self.plan(text);
        let mut cuts = cuts.into_iter().peekable();
        let mut shapes = shapes.into_iter().peekable();
        let mut at = 0;
        loop {
            let cut_next = match (cuts.peek(), shapes.peek()) {
                (Some(c), Some(s)) => c.at.start <= s.at.start,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if cut_next {
                let Some(c) = cuts.next() else { break };
                self.shapes(&text[at..c.at.start], &mut out);
                if let Some((cat, found)) = c.name {
                    let shown = self.name(cat, &text[found]);
                    out.push_str(&shown);
                } else {
                    self.counts.bump("secret");
                    out.push_str("<secret>");
                }
                at = c.at.end;
            } else {
                let Some(shape) = shapes.next() else { break };
                self.shapes(&text[at..shape.at.start], &mut out);
                self.named = shape.named;
                self.shapes(&text[shape.at.clone()], &mut out);
                self.named = false;
                at = shape.at.end;
            }
        }
        self.shapes(&text[at..], &mut out);
        out
    }

    /// What the first pass replaces, and the shapes it must leave whole: both in order, and
    /// none overlapping another.
    fn plan(&self, text: &str) -> (Vec<Cut>, Vec<Shape>) {
        let secrets: Vec<Range<usize>> = self
            .secrets
            .as_ref()
            .map(|re| find_all(re, text, false))
            .unwrap_or_default()
            .into_iter()
            .map(|(s, e, _)| s..e)
            .collect();
        let names: Vec<(Range<usize>, Category)> = self
            .matcher
            .as_ref()
            .map(|m| {
                find_all(&m.re, text, true)
                    .into_iter()
                    .filter_map(|(s, e, which)| Some((s..e, *m.targets.get(which)?)))
                    .collect()
            })
            .unwrap_or_default();
        if secrets.is_empty() && names.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut shapes = if self.level == Level::Off {
            Vec::new()
        } else {
            shapes_in(text)
        };

        let hidden = secret_ranges(secrets, &shapes);
        let mut gone = vec![false; shapes.len()];
        for s in &hidden {
            for i in reaching(&shapes, s) {
                gone[i] = true;
            }
        }

        let mut cuts: Vec<Cut> = Vec::new();
        let mut swallowed = vec![false; hidden.len()];
        for (hit, cat) in names {
            let h0 = hidden.partition_point(|x| x.end <= hit.start);
            if hidden.get(h0).is_some_and(|x| contains(x, &hit)) {
                continue;
            }
            for piece in outside(text, &hit, &hidden[h0..], &mut shapes, &gone) {
                for i in reaching(&shapes, &piece) {
                    gone[i] = true;
                }
                for (i, x) in hidden.iter().enumerate().skip(h0) {
                    if x.start >= piece.end {
                        break;
                    }
                    swallowed[i] |= contains(&piece, x);
                }
                cuts.push(Cut {
                    at: piece,
                    name: Some((cat, hit.clone())),
                });
            }
        }
        cuts.extend(
            hidden
                .into_iter()
                .zip(swallowed)
                .filter(|(_, s)| !s)
                .map(|(at, _)| Cut { at, name: None }),
        );
        cuts.sort_by_key(|c| c.at.start);
        let shapes = shapes
            .into_iter()
            .zip(gone)
            .filter(|(_, g)| !g)
            .map(|(s, _)| s)
            .collect();
        (cuts, shapes)
    }

    /// `s`, a part of a shape that stays readable, with its known names replaced.
    fn readable(&mut self, s: &str) -> String {
        let found: Vec<(usize, usize, Category)> = match &self.matcher {
            Some(m) if self.named => find_all(&m.re, s, true)
                .into_iter()
                .filter_map(|(a, b, which)| Some((a, b, *m.targets.get(which)?)))
                .collect(),
            _ => return s.to_owned(),
        };
        let mut out = String::with_capacity(s.len());
        let mut at = 0;
        for (start, end, cat) in found {
            out.push_str(&s[at..start]);
            let shown = self.name(cat, &s[start..end]);
            out.push_str(&shown);
            at = end;
        }
        out.push_str(&s[at..]);
        out
    }

    /// The second pass over a stretch the first left alone: PEM blocks, then token by token.
    fn shapes(&mut self, text: &str, out: &mut String) {
        let mut rest = text;
        while let Some(i) = rest.find("-----BEGIN ") {
            self.tokens(&rest[..i], out);
            let block = &rest[i..];
            out.push_str("<pem-removed>");
            self.counts.bump("pem");
            rest = &block[pem_extent(block)..];
        }
        self.tokens(rest, out);
    }

    fn tokens(&mut self, text: &str, out: &mut String) {
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            let Some(c) = rest.chars().next() else { break };
            let len = token_extent(rest);
            if len == 0 {
                out.push(c);
                at += c.len_utf8();
                continue;
            }
            self.token(&rest[..len], out);
            at += len;
        }
    }

    fn token(&mut self, tok: &str, out: &mut String) {
        let (core, tail) = split_tail(tok);
        let done = if self.level == Level::Off {
            self.try_url(core).or_else(|| self.try_token(core))
        } else {
            self.try_url(core)
                .or_else(|| self.try_email(core))
                .or_else(|| self.try_mac(core))
                .or_else(|| self.try_ip(core))
                .or_else(|| self.try_path(core))
                .or_else(|| self.try_host(core))
                .or_else(|| self.try_token(core))
        };
        match done {
            Some(d) => out.push_str(&d),
            None => out.push_str(&self.readable(core)),
        }
        out.push_str(tail);
    }

    /// An address, counted when it moved.
    fn addr(&mut self, ip: IpAddr) -> IpAddr {
        let moved = self.pseudo.ip(ip);
        if moved != ip {
            self.counts.bump("address");
        }
        moved
    }

    fn try_ip(&mut self, core: &str) -> Option<String> {
        match ip_shape(core)? {
            IpShape::Bracketed(ip, tail) => {
                let moved = self.addr(IpAddr::V6(ip));
                let tail = self.readable(tail);
                Some(format!("[{moved}]{tail}"))
            }
            IpShape::Bare(ip, Some(p), port) => {
                let n = self.pseudo.network(ip, p);
                if n != ip {
                    self.counts.bump("address");
                }
                Some(format!("{n}/{p}{port}"))
            }
            IpShape::Bare(ip, None, port) => {
                let moved = self.addr(ip);
                Some(format!("{moved}{port}"))
            }
        }
    }

    fn try_mac(&mut self, core: &str) -> Option<String> {
        let (mac, sep) = mac_shape(core)?;
        self.counts.bump("mac");
        let text = mac_text(self.pseudo.mac(mac));
        Some(if sep == b'-' {
            text.replace(':', "-")
        } else {
            text
        })
    }

    fn try_email(&mut self, core: &str) -> Option<String> {
        if !email_shape(core) {
            return None;
        }
        self.counts.bump("email");
        Some(self.pseudo.email(core))
    }

    fn try_host(&mut self, core: &str) -> Option<String> {
        let (name, port) = host_like(core)?;
        self.counts.bump("host");
        Some(format!("{}{port}", self.pseudo.host(name)))
    }

    /// `/home/alice/...` and `/Users/alice/...`: the person's name goes.
    fn try_path(&mut self, core: &str) -> Option<String> {
        let (user, tail) = home_shape(core)?;
        let root = if core.starts_with("/home/") {
            "/home/"
        } else {
            "/Users/"
        };
        self.counts.bump("path");
        let user = self.pseudo.name(Category::User, user);
        let tail = if tail.is_empty() {
            String::new()
        } else {
            format!("/{}", self.pieces(tail))
        };
        Some(format!("{root}{user}{tail}"))
    }

    /// Long token-looking runs, piece by piece across `/`, `.`, and the like (a JWT's parts).
    fn try_token(&mut self, core: &str) -> Option<String> {
        let out = self.pieces(core);
        (out != core).then_some(out)
    }

    /// `s` with each long token-looking run between separators replaced.
    fn pieces(&mut self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        // What stays readable since the last replacement (a name may span several runs).
        let mut kept = String::new();
        let mut from = 0;
        for (i, c) in s.char_indices().chain(std::iter::once((s.len(), '/'))) {
            if !run_sep(c) {
                continue;
            }
            let run = &s[from..i];
            let replaced = if self.level != Level::Off && id_like(run) {
                // REQ: OPS-011 (ADR-341) — a node that has left is in old log lines only.
                Some(self.name(Category::Id, run))
            } else if token_like(run) {
                self.counts.bump("token");
                Some("<token>".to_owned())
            } else {
                kept.push_str(run);
                None
            };
            if let Some(r) = replaced {
                out.push_str(&self.readable(&kept));
                kept.clear();
                out.push_str(&r);
            }
            if i < s.len() {
                kept.push(c);
                from = i + c.len_utf8();
            }
        }
        out.push_str(&self.readable(&kept));
        out
    }

    /// A URL for the configuration view: credentials, path and query go (a webhook's or a DNS
    /// provider's profile ID sits in the path); the scheme, the host (a pseudonym), and the port
    /// stay. At `none` it's the text redactor's: credentials and secrets only.
    pub fn url(&mut self, s: &str) -> String {
        let Some((scheme, rest)) = s.split_once("://") else {
            return self.text(s);
        };
        if self.level == Level::Off {
            return self.text(s);
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, after) = rest.split_at(end);
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        if userinfo.is_some() {
            self.counts.bump("url-credentials");
        }
        let creds = if userinfo.is_some() {
            "<credentials>@"
        } else {
            ""
        };
        let host = self.url_host(hostport);
        let tail = if after.is_empty() || after == "/" {
            after.to_owned()
        } else {
            self.counts.bump("url-path");
            "/<path>".to_owned()
        };
        format!("{scheme}://{creds}{host}{tail}")
    }

    /// Free text (a note, a domain list): omitted at `strict`, redacted like a log line otherwise.
    pub fn free(&mut self, s: &str) -> String {
        if self.level == Level::Strict {
            self.counts.bump("free");
            "<omitted>".to_owned()
        } else {
            self.text(s)
        }
    }

    /// A URL: credentials always go; at `strict` and `standard` the host is replaced and the query
    /// is dropped; at `none` only credential-looking query values go.
    fn try_url(&mut self, core: &str) -> Option<String> {
        if url_extent(core)? != core.len() {
            return None;
        }
        let (scheme, rest) = core.split_once("://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, after) = rest.split_at(end);
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        if userinfo.is_some() {
            self.counts.bump("url-credentials");
        }
        let creds = if userinfo.is_some() {
            "<credentials>@"
        } else {
            ""
        };
        let hostport = if self.level == Level::Off {
            hostport.to_owned()
        } else {
            self.url_host(hostport)
        };
        let (path, query) = match after.find(['?', '#']) {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, ""),
        };
        let path = if self.level == Level::Off {
            self.pieces(path)
        } else {
            self.path_words(path)
        };
        Some(format!(
            "{scheme}://{creds}{hostport}{path}{}",
            self.url_query(query)
        ))
    }

    /// A URL path at `strict` and `standard`: words stay (`/dns-query`, `/api/v1`), and anything
    /// with a digit or a capital (an ID, a token, a profile, a user) becomes `<id>`.
    fn path_words(&mut self, path: &str) -> String {
        path.split('/')
            .map(|seg| {
                let word = seg.len() <= 32
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'_' | b'.'));
                let version = seg.len() <= 4
                    && seg
                        .strip_prefix('v')
                        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
                if seg.is_empty() || word || version {
                    self.readable(seg)
                } else {
                    self.counts.bump("url-path");
                    "<id>".to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    fn url_host(&mut self, hostport: &str) -> String {
        if let Some(inner) = hostport.strip_prefix('[') {
            if let Some((addr, tail)) = inner.split_once(']')
                && let Ok(ip) = addr.parse::<Ipv6Addr>()
            {
                return format!("[{}]{tail}", self.addr(IpAddr::V6(ip)));
            }
            return "<host>".to_owned();
        }
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, &hostport[h.len()..])
            }
            _ => (hostport, ""),
        };
        if host.is_empty() {
            return hostport.to_owned();
        }
        let shown = match host.parse::<IpAddr>() {
            Ok(ip) => self.addr(ip).to_string(),
            Err(_) if keep_domain(host) => self.readable(host),
            Err(_) => {
                self.counts.bump("host");
                self.pseudo.host(host)
            }
        };
        format!("{shown}{port}")
    }

    fn url_query(&mut self, query: &str) -> String {
        if query.is_empty() {
            return String::new();
        }
        if self.level != Level::Off {
            self.counts.bump("url-query");
            return format!("{}<query>", &query[..1]);
        }
        let Some(body) = query.strip_prefix('?') else {
            return query.to_owned();
        };
        let (params, fragment) = body.split_once('#').unwrap_or((body, ""));
        let kept: Vec<String> = params
            .split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, _)) if credential_key(k) => {
                    self.counts.bump("secret");
                    format!("{k}=<secret>")
                }
                _ => kv.to_owned(),
            })
            .collect();
        let frag = if fragment.is_empty() {
            String::new()
        } else {
            format!("#{fragment}")
        };
        format!("?{}{frag}", kept.join("&"))
    }
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
