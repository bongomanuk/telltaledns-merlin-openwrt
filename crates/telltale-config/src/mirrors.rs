//! REQ: FLT-020 (ADR-337) — the addresses a URL list has besides its `url`: the `mirrors` the
//! operator wrote, or, without that key, the built-in table's (`presets/list-mirrors.toml`) for a
//! list whose author publishes it in more than one place. Each address is the author's primary one or
//! a mirror, which is what the Lists page says about the copy in use.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::{Config, FilterList, ListKind};

/// The built-in table, as compiled in.
const BUILT_IN: &str = include_str!("../../../presets/list-mirrors.toml");

/// What an address is to the list's author.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Origin {
    /// Where the author publishes first; also any address the table and `mirrors` say nothing about.
    #[default]
    Primary,
    Mirror,
}

impl Origin {
    /// `primary` or `mirror`, as the API, the metrics and the log say it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Mirror => "mirror",
        }
    }
}

/// An address tried when `url` fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fallback {
    pub url: String,
    pub origin: Origin,
    /// From the built-in table: its copy may hold only plain block rules.
    pub built_in: bool,
}

/// A URL list's addresses, besides `url` itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListAddresses {
    /// What the configured `url` is.
    pub url_origin: Origin,
    /// Tried in this order when `url` fails; empty for most lists.
    pub fallbacks: Vec<Fallback>,
    /// Every address the table knows this list at, `url` included; empty for a `url` it doesn't
    /// know. Whether or not any of them may be fetched, they are the same list.
    pub known: Vec<String>,
}

impl ListAddresses {
    /// REQ: FLT-020 — whether `address` is another address of the list at `url`.
    #[must_use]
    pub fn same_list(&self, address: &str) -> bool {
        self.known.iter().any(|a| a == address)
    }

    /// What `address` (the `url`, or one a copy came from) is.
    #[must_use]
    pub fn origin_of(&self, url: &str, address: &str, table: &MirrorTable) -> Origin {
        if address == url {
            return self.url_origin;
        }
        self.fallbacks
            .iter()
            .find(|f| f.url == address)
            .map_or_else(
                // An address that is gone from the list since it supplied the copy.
                || table.classify(address).map_or(Origin::Mirror, |m| m.origin),
                |f| f.origin,
            )
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Family {
    #[allow(dead_code)] // names the family in the data file
    name: String,
    primary: Vec<String>,
    mirrors: Vec<String>,
}

/// Lists published at more than one address.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MirrorTable {
    family: Vec<Family>,
}

/// Where an address falls in the table.
#[derive(Debug, Clone, Copy)]
struct Found<'a> {
    family: usize,
    origin: Origin,
    /// Which of the family's mirrors.
    mirror: Option<usize>,
    /// The path below the prefix: the same at every address of the family.
    path: &'a str,
}

impl MirrorTable {
    /// The table this binary was built with. A data file that doesn't parse (the tests refuse one)
    /// means no built-in mirrors, never a failure to start.
    #[must_use]
    pub fn built_in() -> &'static Self {
        static TABLE: LazyLock<MirrorTable> =
            LazyLock::new(|| MirrorTable::parse(BUILT_IN).unwrap_or_default());
        &TABLE
    }

    /// Parses a table in the data file's format.
    ///
    /// # Errors
    /// Why the text isn't such a table.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Every prefix, family by family (tests of the data file).
    #[must_use]
    pub fn prefixes(&self) -> Vec<&str> {
        self.family
            .iter()
            .flat_map(|f| f.primary.iter().chain(&f.mirrors))
            .map(String::as_str)
            .collect()
    }

    /// An address matches by exact prefix, with a path left over; one with a query or a fragment
    /// matches nothing (a prefix already rules out a user name).
    fn classify<'a>(&self, url: &'a str) -> Option<Found<'a>> {
        if url.contains(['?', '#']) {
            return None;
        }
        let rest = |prefix: &String| {
            url.strip_prefix(prefix.as_str())
                .filter(|p| !p.is_empty() && !p.ends_with('/'))
        };
        for (family, f) in self.family.iter().enumerate() {
            let primary = f.primary.iter().find_map(|p| Some((None, rest(p)?)));
            let mirror = || {
                f.mirrors
                    .iter()
                    .enumerate()
                    .find_map(|(i, p)| Some((Some(i), rest(p)?)))
            };
            if let Some((mirror, path)) = primary.or_else(mirror) {
                return Some(Found {
                    family,
                    origin: if mirror.is_some() {
                        Origin::Mirror
                    } else {
                        Origin::Primary
                    },
                    mirror,
                    path,
                });
            }
        }
        None
    }

    /// REQ: FLT-020 — the addresses of a list at `url`. `mirrors`: the list's own key, which, when
    /// present, is all there is (`[]`: none). Without it, and with `known` (`[filter]
    /// known_mirrors`), a block list in the table gets its family's other addresses: the author's
    /// mirrors, then, for a list configured on a mirror, the primary one.
    #[must_use]
    pub fn addresses(
        &self,
        url: &str,
        kind: ListKind,
        mirrors: Option<&[&str]>,
        known: bool,
    ) -> ListAddresses {
        let found = self.classify(url);
        let url_origin = found.map_or(Origin::Primary, |f| f.origin);
        let mut fallbacks: Vec<Fallback> = Vec::new();
        if let Some(own) = mirrors {
            for m in own {
                if *m != url && !fallbacks.iter().any(|f| f.url == *m) {
                    fallbacks.push(Fallback {
                        url: (*m).to_owned(),
                        origin: self.classify(m).map_or(Origin::Mirror, |f| f.origin),
                        built_in: false,
                    });
                }
            }
        } else if known
            && kind == ListKind::Block
            && let Some(found) = found
            && let Some(family) = self.family.get(found.family)
        {
            let at = |prefix: &str, origin| Fallback {
                url: format!("{prefix}{}", found.path),
                origin,
                built_in: true,
            };
            fallbacks.extend(
                family
                    .mirrors
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| found.mirror != Some(*i))
                    .map(|(_, p)| at(p, Origin::Mirror)),
            );
            if found.origin == Origin::Mirror
                && let Some(p) = family.primary.first()
            {
                fallbacks.push(at(p, Origin::Primary));
            }
        }
        let every = found
            .and_then(|found| Some((self.family.get(found.family)?, found.path)))
            .map_or_else(Vec::new, |(family, path)| {
                family
                    .primary
                    .iter()
                    .chain(&family.mirrors)
                    .map(|prefix| format!("{prefix}{path}"))
                    .collect()
            });
        ListAddresses {
            url_origin,
            fallbacks,
            known: every,
        }
    }

    /// [`MirrorTable::addresses`] of a configured list; none for a list without a `url`.
    #[must_use]
    pub fn of_list(&self, cfg: &Config, list: &FilterList) -> ListAddresses {
        let Some(url) = &list.url else {
            return ListAddresses::default();
        };
        let own: Option<Vec<&str>> = list
            .mirrors
            .as_ref()
            .map(|m| m.iter().map(crate::SafeString::as_str).collect());
        self.addresses(url, list.kind, own.as_deref(), cfg.filter.known_mirrors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB: &str = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/";
    const GITLAB: &str = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/";
    const CODEBERG: &str = "https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/";

    fn of(url: &str) -> ListAddresses {
        MirrorTable::built_in().addresses(url, ListKind::Block, None, true)
    }

    fn urls(a: &ListAddresses) -> Vec<(String, Origin)> {
        a.fallbacks
            .iter()
            .map(|f| (f.url.clone(), f.origin))
            .collect()
    }

    /// REQ: FLT-020 — the data file parses; it holds only https prefixes that end in `/`, on the
    /// author's accounts.
    #[test]
    fn flt_020_the_built_in_table_holds_only_https_prefixes_of_the_author_s_accounts() {
        let t = MirrorTable::parse(BUILT_IN).unwrap();
        assert_ne!(t.prefixes().len(), 0);
        for p in t.prefixes() {
            assert!(p.starts_with("https://") && p.ends_with('/'), "{p}");
            assert!(p.contains("/hagezi/"), "{p}");
            assert!(!p.contains(['?', '#', '@']) || p.contains("@latest") || p.contains("@main"));
        }
        for m in &t.family[0].mirrors {
            assert!(
                m.starts_with("https://gitlab.com/hagezi/")
                    || m.starts_with("https://codeberg.org/hagezi/"),
                "{m}"
            );
        }
    }

    /// REQ: FLT-020 — every address of the family is recognised and gets the others, the
    /// configured one left out: the mirrors first, the primary one last.
    #[test]
    fn flt_020_each_address_of_a_family_gets_the_others() {
        let file = "adblock/pro.txt";
        let a = of(&format!("{GITHUB}{file}"));
        assert_eq!(a.url_origin, Origin::Primary);
        assert_eq!(
            urls(&a),
            [
                (format!("{GITLAB}{file}"), Origin::Mirror),
                (format!("{CODEBERG}{file}"), Origin::Mirror),
            ]
        );
        let a = of(&format!("{GITLAB}{file}"));
        assert_eq!(a.url_origin, Origin::Mirror);
        assert_eq!(
            urls(&a),
            [
                (format!("{CODEBERG}{file}"), Origin::Mirror),
                (format!("{GITHUB}{file}"), Origin::Primary),
            ]
        );
        let a = of(&format!("{CODEBERG}{file}"));
        assert_eq!(
            urls(&a),
            [
                (format!("{GITLAB}{file}"), Origin::Mirror),
                (format!("{GITHUB}{file}"), Origin::Primary),
            ]
        );
        assert!(a.fallbacks.iter().all(|f| f.built_in));
        for spelling in [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/",
            "https://github.com/hagezi/dns-blocklists/raw/main/",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists/",
            "https://fastly.jsdelivr.net/gh/hagezi/dns-blocklists@latest/",
            "https://gcore.jsdelivr.net/gh/hagezi/dns-blocklists/",
        ] {
            let a = of(&format!("{spelling}{file}"));
            assert_eq!(a.url_origin, Origin::Primary, "{spelling}");
            assert_eq!(a.fallbacks.len(), 2, "{spelling}");
            assert_eq!(a.fallbacks[0].url, format!("{GITLAB}{file}"), "{spelling}");
        }
    }

    /// REQ: FLT-020 — nothing that only looks like a family's address, no allow list, and
    /// nothing with the table off.
    #[test]
    fn flt_020_look_alikes_allow_lists_and_the_off_switch_get_nothing() {
        let t = MirrorTable::built_in();
        for url in [
            "https://raw.githubusercontent.com.example/hagezi/dns-blocklists/main/adblock/pro.txt",
            "https://user@raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt?x=1",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt#a",
            "http://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/dev/adblock/pro.txt",
            "https://example.org/hosts.txt",
        ] {
            assert_eq!(of(url), ListAddresses::default(), "{url}");
        }
        let url = format!("{GITHUB}adblock/pro.txt");
        assert_eq!(t.addresses(&url, ListKind::Allow, None, true).fallbacks, []);
        assert_eq!(
            t.addresses(&url, ListKind::Block, None, false).fallbacks,
            []
        );
        assert_eq!(
            t.addresses(&url, ListKind::Block, Some(&[]), true)
                .fallbacks,
            []
        );
        // With the table off, an address is still known for what it is.
        let off = t.addresses(
            &format!("{GITLAB}adblock/pro.txt"),
            ListKind::Block,
            None,
            false,
        );
        assert_eq!(off.url_origin, Origin::Mirror);
    }

    /// REQ: FLT-020 — the operator's `mirrors` take the table's place, for any list, with the
    /// table on or off; `url` and repeats are left out.
    #[test]
    fn flt_020_configured_mirrors_replace_the_table() {
        let t = MirrorTable::built_in();
        let url = format!("{GITLAB}adblock/pro.txt");
        let github = format!("{GITHUB}adblock/pro.txt");
        let own = [
            "https://mirror.example/pro.txt",
            url.as_str(),
            github.as_str(),
            "https://mirror.example/pro.txt",
        ];
        for kind in [ListKind::Block, ListKind::Allow] {
            let a = t.addresses(&url, kind, Some(&own), false);
            assert_eq!(
                urls(&a),
                [
                    ("https://mirror.example/pro.txt".to_owned(), Origin::Mirror),
                    (github.clone(), Origin::Primary),
                ]
            );
            assert!(a.fallbacks.iter().all(|f| !f.built_in));
            assert_eq!(a.origin_of(&url, &url, t), Origin::Mirror);
            assert_eq!(a.origin_of(&url, &github, t), Origin::Primary);
            assert_eq!(
                a.origin_of(&url, "https://gone.example/l.txt", t),
                Origin::Mirror
            );
        }
    }

    /// REQ: FLT-020 — another table than the built-in one (tests).
    #[test]
    fn flt_020_a_table_can_be_given() {
        let t = MirrorTable::parse(
            "[[family]]\nname = \"t\"\nprimary = [\"https://a.test/x/\"]\nmirrors = [\"https://b.test/y/\"]\n",
        )
        .unwrap();
        let a = t.addresses("https://a.test/x/l.txt", ListKind::Block, None, true);
        assert_eq!(
            urls(&a),
            [("https://b.test/y/l.txt".to_owned(), Origin::Mirror)]
        );
        assert!(MirrorTable::parse("family = 1").is_err());
    }

    fn errors(toml: &str) -> String {
        match crate::Loader::new().toml_str("t", toml).load() {
            Ok(_) => String::new(),
            Err(e) => e
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    /// REQ: FLT-020 — `mirrors`: beside a `url`, at most four, `https`, each once, nothing secret
    /// in them; a message never repeats the address.
    #[test]
    fn flt_020_mirrors_are_validated() {
        let list = |mirrors: &str| {
            errors(&format!(
                "[[list]]\nname = \"l\"\nurl = \"https://a.example/l.txt\"\nmirrors = {mirrors}\n"
            ))
        };
        assert_eq!(list("[]"), "");
        assert_eq!(
            list("[\"https://b.example/l.txt\", \"https://c.example:8443/l.txt\"]"),
            ""
        );
        for (bad, why) in [
            ("[\"http://b.example/sekrit\"]", "https://"),
            ("[\"b.example/sekrit\"]", "https://"),
            ("[\"https:///sekrit\"]", "https://"),
            ("[\"https://u:p@b.example/sekrit\"]", "password"),
            ("[\"https://b.example/sekrit?k=1\"]", "query"),
            ("[\"https://b.example/sekrit#k\"]", "fragment"),
            ("[\"https://a.example/l.txt\"]", "is the list's `url`"),
            (
                "[\"https://b.example/sekrit\", \"https://b.example/sekrit\"]",
                "twice",
            ),
            (
                "[\"https://b.example/1\", \"https://b.example/2\", \"https://b.example/3\", \"https://b.example/4\", \"https://b.example/5\"]",
                "at most 4",
            ),
        ] {
            let e = list(bad);
            assert!(e.contains(why) && e.contains("list"), "{bad}: {e}");
            assert!(!e.contains("sekrit"), "{e}");
        }
        let e = errors(
            "[[list]]\nname = \"l\"\nrules = [\"a.example\"]\nmirrors = [\"https://b.example/l\"]\n",
        );
        assert!(e.contains("only on a list with a `url`"), "{e}");
    }

    /// REQ: FLT-020 — the new keys are not written at their defaults, so a file or a shared
    /// configuration that doesn't use them reads the same in an earlier version.
    #[test]
    fn flt_020_nothing_is_written_at_the_defaults() {
        let load = |t: &str| crate::Loader::new().toml_str("t", t).load().unwrap().config;
        let c = load("[[list]]\nname = \"l\"\nurl = \"https://a.example/l.txt\"\n");
        let v = serde_json::to_value(&c).unwrap();
        assert!(v["filter"].get("known_mirrors").is_none());
        assert!(v["list"][0].get("mirrors").is_none());
        let c = load(
            "[filter]\nknown_mirrors = false\n[[list]]\nname = \"l\"\nurl = \"https://a.example/l.txt\"\nmirrors = []\n",
        );
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["filter"]["known_mirrors"], false);
        assert_eq!(v["list"][0]["mirrors"], serde_json::json!([]));
    }
}
