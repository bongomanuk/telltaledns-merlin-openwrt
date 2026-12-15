//! Built-in upstream presets (REQ: UPS-004, `spec/04` §3).
//!
//! The catalog (`presets/upstreams.toml`) is compiled in. A preset is never referenced from
//! config: [`Preset::expand`] turns it into explicit `[[upstream]]` entries plus a group, so the
//! running config always shows exactly what's being used.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::endpoint::{Endpoint, Host, Protocol};

const CATALOG: &str = include_str!("../../../presets/upstreams.toml");

/// What a resolver filters on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Filtering {
    None,
    Malware,
    Family,
    Ads,
}

impl Filtering {
    /// The word the catalog and the API use (`none`, `malware`, `family`, `ads`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Malware => "malware",
            Self::Family => "family",
            Self::Ads => "ads",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetEndpoint {
    pub url: String,
    #[serde(default)]
    pub tls_server_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub homepage: String,
    /// Incumbents that offer this preset ("pihole", "technitium").
    pub sources: Vec<String>,
    pub filtering: Filtering,
    pub dnssec: bool,
    pub ecs: bool,
    /// Placeholders used in URLs as `{name}`.
    #[serde(default)]
    pub params: Vec<String>,
    pub endpoint: Vec<PresetEndpoint>,
}

/// REQ: UPS-004 (ADR-281) — one suggested set: a choice of the installer's upstream menu, written
/// out as the entries it creates (its names, URL text, TLS names and bootstrap servers exactly as
/// `deploy/systemd/install.sh` writes them; the test `ups_004_sets_equal_the_installer` holds the two
/// equal).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetSet {
    /// Unique, and never a provider's ID (`Preset::id`).
    pub id: String,
    /// The installer's English text for the choice.
    pub title: String,
    /// The number of the choice in the installer's menu (8, "your own", has no set).
    pub installer_choice: u8,
    /// What the installer writes: `failover` for one member, `fastest` for several.
    pub strategy: String,
    pub entry: Vec<ExpandedUpstream>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    set: Vec<PresetSet>,
    preset: Vec<Preset>,
}

/// The compiled-in catalog, parsed once. Errors only if the shipped file is malformed (caught by
/// tests).
fn parsed() -> Result<&'static Catalog, String> {
    static PARSED: OnceLock<Result<Catalog, String>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            toml::from_str::<Catalog>(CATALOG).map_err(|e| format!("presets/upstreams.toml: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// The compiled-in catalog. Errors only if the shipped file is malformed (caught by tests).
pub fn catalog() -> Result<&'static [Preset], String> {
    parsed().map(|c| c.preset.as_slice())
}

/// REQ: UPS-004 (ADR-281) — the suggested sets, in the installer's menu order.
pub fn sets() -> Result<&'static [PresetSet], String> {
    parsed().map(|c| c.set.as_slice())
}

/// Looks a preset up by ID.
pub fn find(id: &str) -> Option<&'static Preset> {
    catalog().ok()?.iter().find(|p| p.id == id)
}

/// One expanded `[[upstream]]` entry (also read from the catalog's `[[set]]` tables).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpandedUpstream {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<String>,
}

/// One expanded `[[upstream_group]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExpandedGroup {
    pub name: String,
    pub members: Vec<String>,
    pub strategy: String,
}

/// Result of expanding a preset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Expansion {
    pub upstream: Vec<ExpandedUpstream>,
    pub upstream_group: Vec<ExpandedGroup>,
    /// Endpoints left out, with the reason (unsupported protocol, IPv6 disabled, ...).
    #[serde(skip)]
    pub skipped: Vec<(String, String)>,
}

impl Expansion {
    /// Ready-to-paste `telltale.toml` snippet.
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string(self).map_err(|e| e.to_string())
    }
}

/// An endpoint after parameter substitution, with its parsed form or why it can't be used.
pub type ResolvedEndpoint = (PresetEndpoint, Result<Endpoint, String>);

/// Options for [`Preset::expand`].
#[derive(Clone, Debug, Default)]
pub struct ExpandOptions {
    /// Only these protocols (empty = every supported one).
    pub protocols: Vec<Protocol>,
    /// Values for the preset's `params`.
    pub params: BTreeMap<String, String>,
    /// Leave out IPv6 endpoints.
    pub no_ipv6: bool,
    /// Group name (default: the preset ID).
    pub group: Option<String>,
}

/// REQ: UPS-004 (ADR-281) — the protocols the web UI offers for a provider, in the order it shows
/// them: DNS over TLS, DNS over HTTPS, then plain DNS (QUIC is left out for now).
pub const SUGGESTED_PROTOCOLS: [Protocol; 3] = [Protocol::Tls, Protocol::Https, Protocol::Udp];

fn valid_param(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Preset {
    /// Endpoints after substituting parameters, paired with their parsed form (or why not).
    pub fn endpoints(
        &self,
        params: &BTreeMap<String, String>,
    ) -> Result<Vec<ResolvedEndpoint>, String> {
        let missing: Vec<_> = self
            .params
            .iter()
            .filter(|p| !params.contains_key(*p))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "preset `{}` needs: {}",
                self.id,
                missing
                    .iter()
                    .map(|p| format!("--param {p}=..."))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        let mut out = Vec::new();
        for ep in &self.endpoint {
            let mut url = ep.url.clone();
            for name in &self.params {
                let v = &params[name];
                if !valid_param(v) {
                    return Err(format!(
                        "parameter `{name}`: only letters, digits, `-`, `_` allowed"
                    ));
                }
                url = url.replace(&format!("{{{name}}}"), v);
            }
            let parsed = Endpoint::parse(&url);
            out.push((
                PresetEndpoint {
                    url,
                    tls_server_name: ep.tls_server_name.clone(),
                },
                parsed,
            ));
        }
        Ok(out)
    }

    /// Plain IPv4 addresses this provider publishes, used as bootstrap for its hostnames.
    fn own_bootstrap(&self) -> Vec<String> {
        self.endpoint
            .iter()
            .filter_map(|e| Endpoint::parse(&e.url).ok())
            .filter(|e| e.protocol == Protocol::Udp)
            .filter_map(|e| match e.host {
                Host::Ip(ip) if ip.is_ipv4() => Some(ip.to_string()),
                _ => None,
            })
            .take(2)
            .collect()
    }

    /// Expands into explicit upstreams and one `fastest` group.
    pub fn expand(&self, opts: &ExpandOptions) -> Result<Expansion, String> {
        let bootstrap = self.own_bootstrap();
        let group = opts.group.clone().unwrap_or_else(|| self.id.clone());
        let mut upstream = Vec::new();
        let mut skipped = Vec::new();
        let mut counters: BTreeMap<Protocol, usize> = BTreeMap::new();
        for (ep, parsed) in self.endpoints(&opts.params)? {
            let parsed = match parsed {
                Ok(p) => p,
                Err(e) => {
                    skipped.push((ep.url, e));
                    continue;
                }
            };
            if !opts.protocols.is_empty() && !opts.protocols.contains(&parsed.protocol) {
                continue;
            }
            if opts.no_ipv6 && matches!(parsed.host, Host::Ip(ip) if ip.is_ipv6()) {
                skipped.push((ep.url, "IPv6 disabled".into()));
                continue;
            }
            let n = counters.entry(parsed.protocol).or_insert(0);
            *n += 1;
            upstream.push(ExpandedUpstream {
                name: format!("{}-{}-{n}", self.id, parsed.protocol),
                url: ep.url,
                tls_server_name: ep.tls_server_name,
                bootstrap: if matches!(parsed.host, Host::Name(_)) {
                    bootstrap.clone()
                } else {
                    Vec::new()
                },
            });
        }
        if upstream.is_empty() {
            return Err(format!(
                "preset `{}`: no usable endpoints for the chosen options",
                self.id
            ));
        }
        let members = upstream.iter().map(|u| u.name.clone()).collect();
        Ok(Expansion {
            upstream,
            upstream_group: vec![ExpandedGroup {
                name: group,
                members,
                strategy: "fastest".into(),
            }],
            skipped,
        })
    }

    /// REQ: UPS-004 (ADR-281) — what the web UI offers of this provider: for each of
    /// [`SUGGESTED_PROTOCOLS`] the provider has endpoints in, those entries as [`Preset::expand`]
    /// writes them (so the names and bootstrap servers follow the same rules as `telltale presets
    /// show`), IPv4 addresses only in every protocol, as the installer writes them. A provider that
    /// needs an ID of the person's own (`params`) offers nothing.
    pub fn suggestions(&self) -> Vec<(Protocol, Vec<ExpandedUpstream>)> {
        if !self.params.is_empty() {
            return Vec::new();
        }
        SUGGESTED_PROTOCOLS
            .into_iter()
            .filter_map(|protocol| {
                let opts = ExpandOptions {
                    protocols: vec![protocol],
                    no_ipv6: true,
                    ..ExpandOptions::default()
                };
                let expansion = self.expand(&opts).ok()?;
                Some((protocol, expansion.upstream))
            })
            .collect()
    }

    /// Protocols this preset offers (whether or not TelltaleDNS supports them yet).
    pub fn protocols(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .endpoint
            .iter()
            .filter_map(|e| e.url.split_once("://").map(|(s, _)| s.to_string()))
            .collect();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ups_004_catalog_parses_and_ids_are_unique() {
        let c = catalog().unwrap();
        let mut ids: Vec<_> = c.iter().map(|p| p.id.as_str()).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate preset ids");
    }

    #[test]
    fn ups_004_every_pihole_preset_is_present() {
        // The Pi-hole web UI's upstream presets.
        for id in [
            "google",
            "opendns",
            "level3",
            "comodo",
            "quad9",
            "quad9-unfiltered",
            "quad9-ecs",
            "cloudflare",
        ] {
            let p = find(id).unwrap_or_else(|| panic!("missing Pi-hole preset {id}"));
            assert!(
                p.sources.iter().any(|s| s == "pihole"),
                "{id} should be tagged pihole"
            );
        }
    }

    #[test]
    fn ups_004_common_technitium_providers_are_present() {
        for id in [
            "cloudflare",
            "google",
            "quad9",
            "adguard",
            "nextdns",
            "controld",
        ] {
            assert!(find(id).is_some(), "missing {id}");
        }
    }

    #[test]
    fn ups_004_every_endpoint_parses_or_is_a_known_future_protocol() {
        for p in catalog().unwrap() {
            let params = p
                .params
                .iter()
                .map(|k| (k.clone(), "abc123".to_string()))
                .collect();
            for (ep, parsed) in p.endpoints(&params).unwrap() {
                match parsed {
                    Ok(e) => {
                        if e.protocol == Protocol::Tls && matches!(e.host, Host::Ip(_)) {
                            assert!(
                                ep.tls_server_name.is_some(),
                                "{}: IP DoT needs tls_server_name",
                                ep.url
                            );
                        }
                    }
                    Err(err) => assert!(ep.url.starts_with("quic://"), "{}: {err}", ep.url),
                }
            }
        }
    }

    #[test]
    fn ups_004_expansion_is_valid_config() {
        let exp = find("quad9")
            .unwrap()
            .expand(&ExpandOptions::default())
            .unwrap();
        assert!(exp.upstream.iter().any(|u| u.url.starts_with("tls://")));
        let doh = exp
            .upstream
            .iter()
            .find(|u| u.url.starts_with("https://"))
            .unwrap();
        assert_eq!(
            doh.bootstrap,
            vec!["9.9.9.9", "149.112.112.112"],
            "own IPs bootstrap own hostnames"
        );
        let text = exp.to_toml().unwrap();
        let loaded = telltale_config::Loader::new()
            .toml_str("preset.toml", text.clone())
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap_or_else(|e| panic!("{e:?}\n{text}"));
        assert_eq!(loaded.config.upstream_group[0].name.as_str(), "quad9");
    }

    #[test]
    fn ups_004_templated_presets_need_params_and_include_doq() {
        let p = find("nextdns").unwrap();
        assert!(
            p.expand(&ExpandOptions::default())
                .unwrap_err()
                .contains("--param profile=")
        );
        let mut opts = ExpandOptions::default();
        opts.params.insert("profile".into(), "a1b2c3".into());
        let exp = p.expand(&opts).unwrap();
        assert_eq!(exp.upstream[0].url, "tls://a1b2c3.dns.nextdns.io");
        // UPS-002 (T7.7) — DoQ endpoints expand like the rest.
        assert!(exp.skipped.is_empty(), "{:?}", exp.skipped);
        assert!(
            exp.upstream
                .iter()
                .any(|u| u.url == "quic://a1b2c3.dns.nextdns.io")
        );
        opts.params.insert("profile".into(), "bad/../x".into());
        assert!(p.expand(&opts).is_err(), "parameters are validated");
    }

    #[test]
    fn ups_004_protocol_filter_and_ipv6_toggle() {
        let opts = ExpandOptions {
            protocols: vec![Protocol::Udp],
            no_ipv6: true,
            ..ExpandOptions::default()
        };
        let exp = find("cloudflare").unwrap().expand(&opts).unwrap();
        assert_eq!(exp.upstream.len(), 2);
        assert!(exp.upstream.iter().all(|u| u.url.starts_with("udp://1.")));
    }

    #[test]
    fn ups_004_names_are_unique() {
        let c = catalog().unwrap();
        let mut names: Vec<_> = c.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        let n = names.len();
        names.dedup();
        assert_eq!(names.len(), n, "duplicate preset names");
    }

    fn urls(p: &Preset) -> Vec<&str> {
        p.endpoint.iter().map(|e| e.url.as_str()).collect()
    }

    #[test]
    fn ups_004_alidns_lists_the_documented_free_service_addresses() {
        let p = find("alidns").expect("missing alidns");
        // Plain DNS only: the addresses the provider documents for its free service.
        assert_eq!(
            urls(p),
            [
                "udp://223.5.5.5",
                "udp://223.6.6.6",
                "udp://[2400:3200::1]",
                "udp://[2400:3200:baba::1]",
            ]
        );
        assert_eq!(p.filtering, Filtering::None);
        assert_eq!(p.params, Vec::<String>::new());
        // The name states the operator only; the homepage is the provider's notice for the free
        // service.
        assert_eq!(p.name, "AliDNS (Alibaba Cloud)");
        assert_eq!(
            p.homepage,
            "https://www.alibabacloud.com/help/en/dns/free-service-disclaimer"
        );
        // Not stated in the documentation: neither claimed.
        assert!(!p.dnssec && !p.ecs);
    }

    #[test]
    fn ups_004_alidns_has_no_encrypted_endpoint() {
        let p = find("alidns").unwrap();
        assert_eq!(p.protocols(), ["udp"]);
        // Asking for encrypted endpoints only is an error, never a fall back to plain DNS.
        let encrypted = ExpandOptions {
            protocols: vec![Protocol::Tls, Protocol::Https],
            ..ExpandOptions::default()
        };
        assert_eq!(
            p.expand(&encrypted).unwrap_err(),
            "preset `alidns`: no usable endpoints for the chosen options"
        );
        // Plain DNS is what the preset offers.
        let plain = ExpandOptions {
            protocols: vec![Protocol::Udp],
            ..ExpandOptions::default()
        };
        assert_eq!(p.expand(&plain).unwrap().upstream.len(), 4);
    }

    #[test]
    fn ups_004_dnspod_lists_the_documented_public_dns_endpoints() {
        let p = find("dnspod").expect("missing dnspod");
        assert_eq!(
            urls(p),
            [
                "udp://119.29.29.29",
                "udp://[2402:4e00::]",
                "udp://[2402:4e00:1::]",
                "tls://dot.pub",
                "https://doh.pub/dns-query",
            ]
        );
        assert_eq!(p.filtering, Filtering::None);
        assert_eq!(p.params, Vec::<String>::new());
        assert!(p.name.contains("mainland China"), "{}", p.name);
        // The documentation says its resolvers support ECS; it says nothing about DNSSEC.
        assert!(p.ecs && !p.dnssec);
    }

    #[test]
    fn ups_004_dnspod_encrypted_only_gives_dot_and_doh() {
        let p = find("dnspod").unwrap();
        // Without a protocol choice the group holds the plain addresses next to the encrypted ones.
        let all = p.expand(&ExpandOptions::default()).unwrap();
        let all_urls: Vec<&str> = all.upstream.iter().map(|u| u.url.as_str()).collect();
        assert_eq!(
            all_urls,
            [
                "udp://119.29.29.29",
                "udp://[2402:4e00::]",
                "udp://[2402:4e00:1::]",
                "tls://dot.pub",
                "https://doh.pub/dns-query",
            ]
        );
        // `--proto tls,https` keeps the two encrypted endpoints, bootstrapped as before.
        let opts = ExpandOptions {
            protocols: vec![Protocol::Tls, Protocol::Https],
            ..ExpandOptions::default()
        };
        let enc = p.expand(&opts).unwrap();
        let enc_urls: Vec<&str> = enc.upstream.iter().map(|u| u.url.as_str()).collect();
        assert_eq!(enc_urls, ["tls://dot.pub", "https://doh.pub/dns-query"]);
        assert!(enc.upstream.iter().all(|u| u.bootstrap == ["119.29.29.29"]));
    }

    #[test]
    fn ups_004_alidns_and_dnspod_expand_to_valid_config() {
        // (preset, number of transports it offers, number of hostname endpoints)
        for (id, transports, hostnames) in [("alidns", 1, 0), ("dnspod", 3, 2)] {
            let p = find(id).unwrap();
            let exp = p.expand(&ExpandOptions::default()).unwrap();
            assert!(exp.skipped.is_empty(), "{id}: {:?}", exp.skipped);
            // One group named after the preset, every endpoint a member.
            assert_eq!(exp.upstream_group[0].name, id);
            assert_eq!(exp.upstream_group[0].members.len(), exp.upstream.len());
            // Only hostname endpoints are bootstrapped, from the provider's own IPv4 address.
            let bootstrapped: Vec<_> = exp
                .upstream
                .iter()
                .filter(|u| !u.bootstrap.is_empty())
                .collect();
            assert_eq!(bootstrapped.len(), hostnames, "{id}");
            if id == "dnspod" {
                assert!(bootstrapped.iter().all(|u| u.bootstrap == ["119.29.29.29"]));
                // Names on the certificate are the host names themselves: no pinned name.
                assert!(exp.upstream.iter().all(|u| u.tls_server_name.is_none()));
            }
            let text = exp.to_toml().unwrap();
            let loaded = telltale_config::Loader::new()
                .toml_str("preset.toml", text.clone())
                .env(Vec::<(String, String)>::new())
                .load()
                .unwrap_or_else(|e| panic!("{id}: {e:?}\n{text}"));
            assert_eq!(loaded.config.upstream_group[0].name.as_str(), id);
            // IPv6 off leaves the IPv4 and hostname endpoints.
            let opts = ExpandOptions {
                no_ipv6: true,
                ..ExpandOptions::default()
            };
            let v4 = p.expand(&opts).unwrap();
            assert_eq!(v4.upstream.len(), exp.upstream.len() - 2, "{id}");
            let schemes: std::collections::BTreeSet<_> = p.protocols().into_iter().collect();
            assert_eq!(schemes.len(), transports, "{id}: {schemes:?}");
        }
    }

    #[test]
    fn ups_004_dns4eu_presets_expand_to_documented_endpoints() {
        for (variant, first, second, filtering) in [
            ("protective", "1", "201", Filtering::Malware),
            ("child", "12", "212", Filtering::Family),
            ("noads", "13", "213", Filtering::Ads),
            ("child-noads", "11", "211", Filtering::Family),
            ("unfiltered", "100", "200", Filtering::None),
        ] {
            let id = format!("dns4eu-{variant}");
            let host = format!("{variant}.joindns4.eu");
            let p = find(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(p.filtering, filtering);
            assert!(p.dnssec && !p.ecs);
            assert_eq!(p.params, Vec::<String>::new());
            assert_eq!(p.homepage, "https://joindns4.eu/for-public");
            let expected = [
                format!("udp://86.54.11.{first}"),
                format!("udp://86.54.11.{second}"),
                format!("udp://[2a13:1001::86:54:11:{first}]"),
                format!("udp://[2a13:1001::86:54:11:{second}]"),
                format!("tls://{host}"),
                format!("https://{host}/dns-query"),
            ];
            let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
            assert_eq!(urls(p), expected_refs, "{id}");
            let all = p.expand(&ExpandOptions::default()).unwrap();
            assert!(all.skipped.is_empty(), "{id}: {:?}", all.skipped);
            // The names on the certificate are the host names themselves: no pinned server name.
            assert!(
                all.upstream.iter().all(|u| u.tls_server_name.is_none()),
                "{id}"
            );
            let config = all.to_toml().unwrap();
            let loaded = telltale_config::Loader::new()
                .toml_str("preset.toml", config.clone())
                .env(Vec::<(String, String)>::new())
                .load()
                .unwrap_or_else(|e| panic!("{id}: {e:?}\n{config}"));
            assert_eq!(loaded.config.upstream_group[0].name.as_str(), id.as_str());
            let encrypted = ExpandOptions {
                protocols: vec![Protocol::Tls, Protocol::Https],
                ..ExpandOptions::default()
            };
            let enc = p.expand(&encrypted).unwrap();
            let enc_urls: Vec<&str> = enc.upstream.iter().map(|u| u.url.as_str()).collect();
            assert_eq!(enc_urls, expected_refs[4..]);
            let bootstrap = [format!("86.54.11.{first}"), format!("86.54.11.{second}")];
            assert!(enc.upstream.iter().all(|u| u.bootstrap == bootstrap));
            let v4 = ExpandOptions {
                no_ipv6: true,
                ..ExpandOptions::default()
            };
            assert_eq!(p.expand(&v4).unwrap().upstream.len(), 4);
        }
    }

    // ---- REQ: UPS-004 (ADR-281) — the suggested sets and the providers the web UI lists

    const INSTALLER: &str = include_str!("../../../deploy/systemd/install.sh");

    /// The words of one installer command, as the shell reads them: double quotes group a word.
    fn shell_words(command: &str) -> Vec<String> {
        let (mut words, mut word) = (Vec::new(), String::new());
        let (mut quoted, mut started) = (false, false);
        for c in command.chars() {
            match c {
                '"' => {
                    quoted = !quoted;
                    started = true;
                }
                c if c.is_whitespace() && !quoted => {
                    if started {
                        words.push(std::mem::take(&mut word));
                        started = false;
                    }
                }
                c => {
                    word.push(c);
                    started = true;
                }
            }
        }
        if started {
            words.push(word);
        }
        words
    }

    /// What the installer's `write_config` writes for each choice of its upstream menu (but 8, "your
    /// own"): the entries of its `up name url [tls name] [bootstrap]` commands, and the strategy of
    /// the group, which it works out from `M` (the quoted member names).
    fn installer_choices() -> BTreeMap<u8, (Vec<ExpandedUpstream>, String)> {
        assert!(
            INSTALLER.contains(r#"case "$M" in *,*) S=fastest ;; *) S=failover ;; esac"#),
            "the installer's strategy rule moved: fastest for several members, else failover"
        );
        let mut out = BTreeMap::new();
        for line in INSTALLER.lines() {
            let Some((choice, commands)) = line.trim_start().split_once(") ") else {
                continue;
            };
            let (Ok(choice), true) = (choice.parse::<u8>(), commands.starts_with("up ")) else {
                continue;
            };
            if choice == 8 {
                continue;
            }
            let commands = commands.trim_end().trim_end_matches(";;");
            let (mut entries, mut members) = (Vec::new(), None);
            for command in commands.split(';').map(str::trim) {
                if let Some(args) = command.strip_prefix("up ") {
                    let words = shell_words(args);
                    assert!((2..=4).contains(&words.len()), "choice {choice}: {words:?}");
                    entries.push(ExpandedUpstream {
                        name: words[0].clone(),
                        url: words[1].clone(),
                        tls_server_name: words.get(2).filter(|w| !w.is_empty()).cloned(),
                        bootstrap: words
                            .get(3)
                            .map(|w| w.split_whitespace().map(str::to_owned).collect())
                            .unwrap_or_default(),
                    });
                } else if command.starts_with("M=") {
                    members = Some(command.to_owned());
                }
            }
            let names: Vec<String> = entries.iter().map(|e| format!("\"{}\"", e.name)).collect();
            let m = members.unwrap_or_else(|| panic!("choice {choice}: no members"));
            assert_eq!(m, format!("M='{}'", names.join(", ")), "choice {choice}");
            let strategy = if m.contains(',') {
                "fastest"
            } else {
                "failover"
            };
            out.insert(choice, (entries, strategy.to_owned()));
        }
        out
    }

    /// The English wording of the installer's menu line for `choice` (its first `upstream_N`
    /// message, in `msg_en`; the Chinese block comes after it).
    fn installer_title(choice: u8) -> String {
        let start = INSTALLER.find("\nmsg_en() {\n").expect("the English block");
        let block = &INSTALLER[start..start + INSTALLER[start..].find("\n}\n").expect("its end")];
        let key = format!("    upstream_{choice}) printf '%s' '");
        let line = block
            .lines()
            .find(|l| l.starts_with(&key))
            .unwrap_or_else(|| panic!("no English title for choice {choice}"));
        line[key.len()..]
            .strip_suffix("' ;;")
            .unwrap_or_else(|| panic!("choice {choice}: {line}"))
            .to_owned()
    }

    /// The catalog's sets are the installer's choices, as data: the same names, URL text, TLS names,
    /// bootstrap servers, strategy and English wording, compared as plain strings, in menu order, one
    /// set for each choice but "your own". The installer can't change without this saying so.
    #[test]
    fn ups_004_sets_equal_the_installer() {
        let installer = installer_choices();
        let all = sets().unwrap();
        let wanted: Vec<u8> = installer.keys().copied().collect();
        // 5 is retired and its number is not reused (ADR-282).
        assert_eq!(wanted, [1, 2, 3, 4, 6, 7, 9], "the installer's menu");
        let have: Vec<u8> = all.iter().map(|s| s.installer_choice).collect();
        assert_eq!(have, wanted, "one set for each choice, in menu order");
        for set in all {
            let (entries, strategy) = &installer[&set.installer_choice];
            let id = &set.id;
            assert_eq!(&set.entry, entries, "{id}: entries");
            assert_eq!(&set.strategy, strategy, "{id}: strategy");
            assert_eq!(
                set.title,
                installer_title(set.installer_choice),
                "{id}: title"
            );
        }
    }

    #[test]
    fn ups_004_set_ids_are_unique_and_never_a_preset_id() {
        let all = sets().unwrap();
        let mut ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate set ids");
        for s in all {
            assert!(find(&s.id).is_none(), "`{}` is also a preset id", s.id);
            // Each set names its upstreams once, and has a group's worth of them.
            let mut names: Vec<&str> = s.entry.iter().map(|e| e.name.as_str()).collect();
            names.sort_unstable();
            let n = names.len();
            names.dedup();
            assert_eq!(names.len(), n, "{}: duplicate entry names", s.id);
        }
    }

    /// `entries` as the config files would hold them (one group, `default`), through the loader the
    /// running config uses; the upstream names come back.
    fn loads_as_config(what: &str, entries: &[ExpandedUpstream], strategy: &str) {
        let exp = Expansion {
            upstream: entries.to_vec(),
            upstream_group: vec![ExpandedGroup {
                name: "default".into(),
                members: entries.iter().map(|e| e.name.clone()).collect(),
                strategy: strategy.into(),
            }],
            skipped: Vec::new(),
        };
        let text = exp.to_toml().unwrap();
        let loaded = telltale_config::Loader::new()
            .toml_str("suggested.toml", text.clone())
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap_or_else(|e| panic!("{what}: {e:?}\n{text}"));
        let names: Vec<&str> = loaded
            .config
            .upstream
            .iter()
            .map(|u| u.name.as_str())
            .collect();
        let want: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, want, "{what}");
        for e in entries {
            let parsed =
                Endpoint::parse(&e.url).unwrap_or_else(|err| panic!("{what}: {}: {err}", e.url));
            // A host name needs servers to look it up with: the installer writes them for
            // `dot.pub`, and `expand` for every provider's host names.
            if matches!(parsed.host, Host::Name(_)) {
                assert!(
                    !e.bootstrap.is_empty(),
                    "{what}: {} is a host name and has no bootstrap servers",
                    e.url
                );
            }
        }
    }

    #[test]
    fn ups_004_every_set_and_provider_entry_is_valid_config() {
        for s in sets().unwrap() {
            loads_as_config(&s.id, &s.entry, &s.strategy);
        }
        for p in catalog().unwrap() {
            for (protocol, entries) in p.suggestions() {
                loads_as_config(&format!("{} {protocol}", p.id), &entries, "fastest");
            }
        }
    }

    #[test]
    fn ups_004_providers_omit_the_presets_that_need_an_id() {
        let offered: Vec<&str> = catalog()
            .unwrap()
            .iter()
            .filter(|p| !p.suggestions().is_empty())
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(offered.len(), 21, "{offered:?}");
        for id in ["nextdns", "controld"] {
            assert!(
                !offered.contains(&id),
                "{id} needs an ID of the person's own"
            );
            let none: Vec<Protocol> = find(id)
                .unwrap()
                .suggestions()
                .into_iter()
                .map(|(pr, _)| pr)
                .collect();
            assert_eq!(none, Vec::<Protocol>::new(), "{id}");
        }
        // Every other preset offers at least one protocol, in the order the web UI shows them.
        for p in catalog().unwrap().iter().filter(|p| p.params.is_empty()) {
            let protocols: Vec<Protocol> = p.suggestions().into_iter().map(|(pr, _)| pr).collect();
            let order = |pr: &Protocol| SUGGESTED_PROTOCOLS.iter().position(|s| s == pr);
            assert!(!protocols.is_empty(), "{}", p.id);
            assert!(
                protocols.windows(2).all(|w| order(&w[0]) < order(&w[1])),
                "{}: {protocols:?}",
                p.id
            );
        }
    }

    #[test]
    fn ups_004_provider_entries_follow_expand() {
        let protocols = |id: &str| -> Vec<(Protocol, Vec<String>)> {
            find(id)
                .unwrap()
                .suggestions()
                .into_iter()
                .map(|(p, e)| (p, e.into_iter().map(|u| u.url).collect()))
                .collect()
        };
        // A provider offers the protocols it has: OpenDNS has no DNS over TLS, AliDNS only plain DNS.
        let kinds =
            |id: &str| -> Vec<Protocol> { protocols(id).into_iter().map(|(p, _)| p).collect() };
        assert_eq!(kinds("cloudflare"), SUGGESTED_PROTOCOLS);
        assert_eq!(kinds("opendns"), [Protocol::Https, Protocol::Udp]);
        assert_eq!(kinds("alidns"), [Protocol::Udp]);
        // Plain DNS is IPv4 only, as the installer writes it; the names are `expand`'s.
        let cloudflare = find("cloudflare").unwrap().suggestions();
        let (_, plain) = &cloudflare[2];
        assert_eq!(
            plain
                .iter()
                .map(|u| (u.name.as_str(), u.url.as_str()))
                .collect::<Vec<_>>(),
            [
                ("cloudflare-udp-1", "udp://1.1.1.1"),
                ("cloudflare-udp-2", "udp://1.0.0.1")
            ]
        );
        // A host name carries the provider's own IPv4 addresses as bootstrap servers.
        let (_, https) = &cloudflare[1];
        assert_eq!(https[0].url, "https://cloudflare-dns.com/dns-query");
        assert_eq!(https[0].bootstrap, ["1.1.1.1", "1.0.0.1"]);
        // AdGuard offers both of its encrypted addresses, like the installer's choice 6.
        assert_eq!(
            protocols("adguard")[0],
            (
                Protocol::Tls,
                vec!["tls://94.140.14.14".into(), "tls://94.140.15.15".into()]
            )
        );
    }

    /// Every protocol is IPv4 only, as the installer writes its choices: no endpoint of the
    /// catalog has an IPv6 address in DNS over TLS or HTTPS today, so a provider that gets one
    /// later is held to the same rule, shown here on a made-up provider.
    #[test]
    fn ups_004_suggestions_are_ipv4_only_in_every_protocol() {
        let endpoint = |url: &str| PresetEndpoint {
            url: url.to_owned(),
            tls_server_name: None,
        };
        let probe = Preset {
            id: "probe".into(),
            name: "Probe".into(),
            homepage: "https://example.com/".into(),
            sources: Vec::new(),
            filtering: Filtering::None,
            dnssec: false,
            ecs: false,
            params: Vec::new(),
            endpoint: [
                "udp://192.0.2.1",
                "udp://[2001:db8::1]",
                "tls://192.0.2.1",
                "tls://[2001:db8::1]",
                "https://dns.example.net/dns-query",
            ]
            .map(endpoint)
            .into(),
        };
        let urls: Vec<(Protocol, Vec<String>)> = probe
            .suggestions()
            .into_iter()
            .map(|(p, e)| (p, e.into_iter().map(|u| u.url).collect()))
            .collect();
        assert_eq!(
            urls,
            [
                (Protocol::Tls, vec!["tls://192.0.2.1".to_owned()]),
                (
                    Protocol::Https,
                    vec!["https://dns.example.net/dns-query".to_owned()]
                ),
                (Protocol::Udp, vec!["udp://192.0.2.1".to_owned()]),
            ]
        );
    }
}
