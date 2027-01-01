//! Blocked services (REQ: FLT-012, `spec/05` §4; T7.9): one-click bundles of block rules
//! (a social network, a game, ...) shipped as data (`presets/services/*.toml`) and compiled into the
//! binary.
//!
//! A group lists the services it blocks (`blocked_services = ["tiktok"]`). [`expand`] adds
//! each service a group or schedule names as an inline block list named `svc-<id>`, which the
//! filter compiles like any list; only the groups that name it get it.
//!
//! REQ: FLT-019 (ADR-331) — a `[[service]]` defines the user's own service, or adds domains to a
//! built-in one (with `replace = true` it takes the built-in's place). [`effective`] is the one
//! place that says what a service ID stands for in a configuration. A definition only ever adds
//! blocks of the names it spells out: [`rule_domain`] accepts a domain and nothing else.

use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::schema::{Config, FilterList, ListKind, ListMatch, ServiceConfig};
use crate::types::SafeString;

/// List names beginning with this are blocked services (users' lists can't use it).
pub const PREFIX: &str = "svc-";

const FILES: &[&str] = &[
    include_str!("../../../presets/services/social.toml"),
    include_str!("../../../presets/services/video.toml"),
    include_str!("../../../presets/services/gaming.toml"),
    include_str!("../../../presets/services/messaging.toml"),
];

/// One service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Lowercase letters and digits, used in `blocked_services`.
    pub id: String,
    pub name: String,
    /// `social`, `video`, `music`, `gaming`, `messaging`, `dating`, `ai`, ...
    pub category: String,
    /// Adblock-style rules (`||domain^`).
    pub rules: Vec<String>,
}

#[derive(Deserialize)]
struct File {
    service: Vec<Service>,
}

/// Every service, in catalog order. A broken data file is a build-time mistake that the tests
/// catch, so it yields an empty catalog rather than a panic.
pub fn catalog() -> &'static [Service] {
    static CATALOG: OnceLock<Vec<Service>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        FILES
            .iter()
            .filter_map(|f| toml::from_str::<File>(f).ok())
            .flat_map(|f| f.service)
            .collect()
    })
}

/// The service with this ID.
pub fn find(id: &str) -> Option<&'static Service> {
    catalog().iter().find(|s| s.id == id)
}

/// The list a service compiles to.
pub fn list_name(id: &str) -> String {
    format!("{PREFIX}{id}")
}

/// REQ: FLT-019 — the most `[[service]]` definitions a configuration may hold.
pub const MAX_DEFINITIONS: usize = 256;
/// The most rules one definition may hold.
pub const MAX_RULES: usize = 1000;
/// The most rules over all definitions.
pub const MAX_RULES_TOTAL: usize = 10_000;
/// The most rule text over all definitions, so that a settings export of them stays well under
/// what an import accepts (2 MiB).
pub const MAX_RULE_BYTES: usize = 512 << 10;
/// Characters of a service's display name.
pub const MAX_NAME: usize = 64;
/// The category of a new service that names none.
pub const DEFAULT_CATEGORY: &str = "other";

/// REQ: FLT-019 — `[a-z0-9][a-z0-9_-]{0,31}`.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=32).contains(&b.len())
        && b[0] != b'-'
        && b[0] != b'_'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

/// REQ: FLT-019 — `[a-z0-9-]{1,32}`.
pub fn valid_category(c: &str) -> bool {
    (1..=32).contains(&c.len())
        && c.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// REQ: FLT-019 (ADR-331) — the domain a rule of a `[[service]]` blocks (with everything under
/// it), lowercased and without a trailing dot. A rule is `||domain^` or a plain domain of at
/// least two labels; every other form is refused, so that whatever is accepted here compiles to
/// exactly one block rule, and a definition can never allow, rewrite, or switch off a rule.
///
/// # Errors
/// What is wrong with the rule.
pub fn rule_domain(rule: &str) -> Result<String, &'static str> {
    const FORM: &str = "write a domain (`example.com` or `||example.com^`); exceptions, `$` \
                        options, wildcards, regular expressions and hosts lines belong in a \
                        `[[list]]`";
    let d = match rule.strip_prefix("||") {
        Some(rest) => rest.strip_suffix('^').ok_or(FORM)?,
        None => rule,
    };
    let d = d.strip_suffix('.').unwrap_or(d);
    if !d.is_ascii() {
        return Err("write an internationalized name in its `xn--` (punycode) form");
    }
    if d.is_empty()
        || !d
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(FORM);
    }
    if d.len() > 253 {
        return Err("a domain has at most 253 characters");
    }
    let mut labels = 0;
    let mut numeric = true;
    for label in d.split('.') {
        labels += 1;
        if label.is_empty() || label.len() > 63 {
            return Err("each part between the dots has 1 to 63 characters");
        }
        numeric &= label.bytes().all(|c| c.is_ascii_digit());
    }
    if labels < 2 {
        return Err("a domain needs a dot: a whole top-level domain can't be blocked here");
    }
    // The list compiler drops an IPv4 address: accepted, it would block nothing.
    if numeric && labels == 4 {
        return Err("an IP address is not a domain (see `block_answer_ips` in a group)");
    }
    Ok(d.to_ascii_lowercase())
}

/// Where a service's domains come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The built-in catalog, unchanged.
    Builtin,
    /// The user's own service.
    Custom,
    /// A built-in with domains of the user's added.
    Extended,
    /// A built-in replaced by the user's definition (`replace = true`).
    Replaced,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Custom => "custom",
            Self::Extended => "extended",
            Self::Replaced => "replaced",
        }
    }
}

/// REQ: FLT-019 — a service as a configuration has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub id: String,
    pub name: String,
    pub category: String,
    pub source: Source,
    /// The domains it blocks, each once, with everything under them.
    pub domains: Vec<String>,
}

/// The `[[service]]` of this ID.
pub fn definition<'a>(cfg: &'a Config, id: &str) -> Option<&'a ServiceConfig> {
    cfg.service.iter().find(|s| s.id.as_str() == id)
}

/// Whether a group or schedule may name this ID.
pub fn known(cfg: &Config, id: &str) -> bool {
    find(id).is_some() || definition(cfg, id).is_some()
}

/// The domains of a built-in service.
pub fn builtin_domains(s: &Service) -> impl Iterator<Item = String> + '_ {
    s.rules.iter().filter_map(|r| rule_domain(r).ok())
}

/// REQ: FLT-019 — what `id` stands for: the built-in, the definition, or the two together
/// (built-in domains first). `None` for an ID that is neither.
pub fn effective(cfg: &Config, id: &str) -> Option<Effective> {
    join(find(id), definition(cfg, id))
}

fn join(builtin: Option<&Service>, def: Option<&ServiceConfig>) -> Option<Effective> {
    let id = match (builtin, def) {
        (Some(b), _) => b.id.clone(),
        (None, Some(d)) => d.id.to_string(),
        (None, None) => return None,
    };
    let source = match (builtin, def) {
        (_, None) => Source::Builtin,
        (None, Some(_)) => Source::Custom,
        (Some(_), Some(d)) if d.replace => Source::Replaced,
        (Some(_), Some(_)) => Source::Extended,
    };
    let text = |own: Option<&SafeString>, built: Option<&String>, fallback: &str| {
        own.map(ToString::to_string)
            .or_else(|| built.cloned())
            .unwrap_or_else(|| fallback.to_owned())
    };
    let name = text(
        def.and_then(|d| d.name.as_ref()),
        builtin.map(|b| &b.name),
        &id,
    );
    let category = text(
        def.and_then(|d| d.category.as_ref()),
        builtin.map(|b| &b.category),
        DEFAULT_CATEGORY,
    );
    let mut seen = HashSet::new();
    let own = def
        .into_iter()
        .flat_map(|d| d.rules.iter())
        .filter_map(|r| rule_domain(r.as_str()).ok());
    let domains = builtin
        .filter(|_| source != Source::Replaced)
        .into_iter()
        .flat_map(builtin_domains)
        .chain(own)
        .filter(|d| seen.insert(d.clone()))
        .collect();
    Some(Effective {
        id,
        name,
        category,
        source,
        domains,
    })
}

/// The IDs a configuration has: the built-ins in catalog order, then the user's own sorted by ID
/// (not in file order, so that every node numbers the lists alike).
fn ids(cfg: &Config) -> impl Iterator<Item = &str> {
    let own: BTreeSet<&str> = cfg
        .service
        .iter()
        .map(|s| s.id.as_str())
        .filter(|id| find(id).is_none())
        .collect();
    catalog().iter().map(|s| s.id.as_str()).chain(own)
}

/// REQ: FLT-019 — every service of this configuration.
pub fn effective_catalog(cfg: &Config) -> Vec<Effective> {
    ids(cfg).filter_map(|id| effective(cfg, id)).collect()
}

/// The service IDs that a group or a schedule names.
pub fn used(cfg: &Config) -> BTreeSet<&str> {
    cfg.group
        .iter()
        .flat_map(|g| &g.blocked_services)
        .chain(cfg.schedule.iter().flat_map(|x| &x.services))
        .map(SafeString::as_str)
        .collect()
}

/// REQ: FLT-019 — the groups and the schedules that name `id`, by name.
pub fn users<'a>(cfg: &'a Config, id: &str) -> (Vec<&'a str>, Vec<&'a str>) {
    let names = |list: &[SafeString]| list.iter().any(|s| s.as_str() == id);
    (
        cfg.group
            .iter()
            .filter(|g| names(&g.blocked_services))
            .map(|g| g.name.as_str())
            .collect(),
        cfg.schedule
            .iter()
            .filter(|x| names(&x.services))
            .map(|x| x.name.as_str())
            .collect(),
    )
}

/// `cfg` with an inline block list for every service a group or schedule names (once each, in
/// the catalog's order so the compiled snapshot doesn't change with group order). A service
/// nothing names costs nothing.
pub fn expand(cfg: &Config) -> Config {
    let mut out = cfg.clone();
    let used = used(cfg);
    for id in ids(cfg).filter(|id| used.contains(id)) {
        let name = list_name(id);
        if cfg.list.iter().any(|l| l.name.as_str() == name) {
            continue;
        }
        let Some(s) = effective(cfg, id) else {
            continue;
        };
        let (Ok(name), Ok(rules)) = (
            SafeString::new(&name),
            s.domains
                .iter()
                .map(|d| SafeString::new(format!("||{d}^")))
                .collect::<Result<Vec<_>, _>>(),
        ) else {
            continue;
        };
        out.list.push(FilterList {
            name,
            url: None,
            path: None,
            rules,
            kind: ListKind::Block,
            match_mode: ListMatch::Subtree,
            enabled: true,
            mode: crate::schema::ListMode::Enforce,
            refresh_secs: None,
            max_bytes: None,
            stale_after_days: None,
            mirrors: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: FLT-012 — the catalog parses, IDs are unique and simple, every rule is `||domain^`.
    #[test]
    fn flt_012_catalog_is_well_formed() {
        assert_eq!(
            FILES
                .iter()
                .filter(|f| toml::from_str::<File>(f).is_err())
                .count(),
            0
        );
        let c = catalog();
        assert!(c.len() >= 25, "{} services", c.len());
        let mut ids: Vec<&str> = c.iter().map(|s| s.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), c.len(), "unique IDs");
        for s in c {
            assert!(
                s.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
                "{}",
                s.id
            );
            assert!(!s.rules.is_empty(), "{}", s.id);
            for r in &s.rules {
                let d = r.strip_prefix("||").and_then(|r| r.strip_suffix('^'));
                assert!(
                    d.is_some_and(|d| d.contains('.') && !d.contains(['/', '*', ' '])),
                    "{}: {r}",
                    s.id
                );
            }
        }
    }

    /// REQ: FLT-019 — the built-in data is what a definition may also write.
    #[test]
    fn flt_019_every_builtin_rule_is_an_accepted_rule() {
        for s in catalog() {
            assert!(valid_id(&s.id), "{}", s.id);
            assert!(valid_category(&s.category), "{}", s.id);
            assert_eq!(builtin_domains(s).count(), s.rules.len(), "{}", s.id);
        }
    }

    /// REQ: FLT-019 — a definition is a domain and nothing else.
    #[test]
    fn flt_019_rule_forms() {
        for (rule, want) in [
            ("example.com", "example.com"),
            ("||Example.COM.^", "example.com"),
            ("Video.Example.com.", "video.example.com"),
            (
                "||_srv.xn--bcher-kva.example^",
                "_srv.xn--bcher-kva.example",
            ),
            ("1.2.3.example", "1.2.3.example"),
            ("1.2.3", "1.2.3"),
        ] {
            assert_eq!(rule_domain(rule).as_deref(), Ok(want), "{rule}");
        }
        let long = format!("{}.com", "a".repeat(64));
        let wide = format!("{}.com", ["abcdefghi"; 26].join("."));
        for rule in [
            "",
            "com",
            "||com^",
            "@@||example.com^",
            "||example.com^$badfilter",
            "||example.com^$important",
            "example.com$dnsrewrite=1.2.3.4",
            "/ads[0-9]+/",
            "*.example.com",
            "||*.example.com^",
            "0.0.0.0 example.com",
            "example.com # why",
            " example.com",
            "||example.com",
            "|example.com^",
            "example.com^",
            "example..com",
            ".example.com",
            "bücher.example",
            "192.0.2.1",
            "||192.0.2.1^",
            "http://example.com",
            &long,
            &wide,
        ] {
            assert!(rule_domain(rule).is_err(), "{rule}");
        }
    }
}
