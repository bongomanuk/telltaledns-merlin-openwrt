//! REQ: FLT-019 (ADR-331) — `[[service]]`: what a definition does to the blocked services, what
//! it may hold, and how it travels to the other nodes of a cluster.

#![allow(clippy::panic)] // test helpers

use std::fmt::Write as _;

use telltale_config::services::{self, Source};
use telltale_config::{Config, ConfigError, Loader};

fn load(toml: &str) -> Result<Config, Vec<ConfigError>> {
    Loader::new()
        .toml_str("test.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map(|l| l.config)
}

fn said(errs: &[ConfigError]) -> String {
    errs.iter()
        .map(|e| format!("{}: {}", e.path, e.message))
        .collect::<Vec<_>>()
        .join("\n")
}

fn refused(toml: &str, path: &str, words: &str) {
    let errs = load(toml).err().unwrap_or_else(|| panic!("taken:\n{toml}"));
    let text = said(&errs);
    assert!(
        errs.iter().any(|e| e.path == path) && text.contains(words),
        "{path}, {words}:\n{text}"
    );
}

/// The domains service `id` blocks, and where they come from.
fn of(cfg: &Config, id: &str) -> (Source, Vec<String>) {
    let s = services::effective(cfg, id).unwrap_or_else(|| panic!("no {id}"));
    (s.source, s.domains)
}

const DEFINED: &str = r#"
[[service]]
id = "youtube"
rules = ["||video-extra.example^", "youtube.com"]

[[service]]
id = "tiktok"
replace = true
rules = ["only.example"]

[[service]]
id = "zoo"
rules = ["zoo.example"]

[[service]]
id = "homework"
name = "Homework distractions"
category = "school"
rules = ["||Example.COM^", "example.com.", "example.net"]

[[group]]
name = "kids"
blocked_services = ["youtube", "homework", "netflix"]
"#;

#[test]
fn flt_019_a_definition_adds_replaces_or_makes_a_service() {
    let plain = load("").unwrap();
    let cfg = load(DEFINED).unwrap();

    let builtin = of(&plain, "youtube");
    assert_eq!(builtin.0, Source::Builtin);
    let (source, domains) = of(&cfg, "youtube");
    assert_eq!(source, Source::Extended);
    assert_eq!(domains[..builtin.1.len()], builtin.1[..], "nothing is lost");
    assert_eq!(domains.len(), builtin.1.len() + 1, "no domain twice");
    assert_eq!(
        domains.last().map(String::as_str),
        Some("video-extra.example")
    );

    assert_eq!(
        of(&cfg, "tiktok"),
        (Source::Replaced, vec!["only.example".to_owned()])
    );
    let homework = services::effective(&cfg, "homework").unwrap();
    assert_eq!(homework.name, "Homework distractions");
    assert_eq!(homework.category, "school");
    assert_eq!(homework.domains, ["example.com", "example.net"]);
    assert_eq!(services::effective(&cfg, "zoo").unwrap().name, "zoo");

    // The built-ins in catalog order, then one's own by ID, whatever the file's order.
    let ids: Vec<String> = services::effective_catalog(&cfg)
        .into_iter()
        .map(|s| s.id)
        .collect();
    let builtins: Vec<&str> = services::catalog().iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids[..builtins.len()], builtins[..]);
    assert_eq!(ids[builtins.len()..], ["homework", "zoo"]);

    // Only the services in use become lists.
    let lists: Vec<String> = services::expand(&cfg)
        .list
        .iter()
        .map(|l| l.name.to_string())
        .collect();
    assert_eq!(lists.len(), 3, "{lists:?}");
    for want in ["svc-youtube", "svc-netflix", "svc-homework"] {
        assert!(lists.iter().any(|l| l == want), "{want}: {lists:?}");
    }
}

#[test]
fn flt_019_what_a_definition_may_not_hold() {
    for rule in [
        "@@||example.com^",
        "||example.com^$badfilter",
        "||example.com^$dnsrewrite=1.2.3.4",
        "/ads/",
        "*.example.com",
        "0.0.0.0 example.com",
        "com",
        "bücher.example",
        "192.0.2.1",
    ] {
        let toml = format!("[[service]]\nid = \"a\"\nrules = [{rule:?}]\n");
        refused(&toml, "service[0].rules[0]", rule);
    }
    let one = "[[service]]\nid = \"a\"\nrules = [\"a.example\"]\n";
    refused(&format!("{one}{one}"), "service[1].id", "a");
    refused(
        "[[service]]\nid = \"Not Ok\"\nrules = [\"a.example\"]\n",
        "service[0].id",
        "lowercase",
    );
    refused(
        "[[service]]\nid = \"a\"\nrules = []\n",
        "service[0].rules",
        "",
    );
    refused(
        "[[service]]\nid = \"a\"\nname = \"a\\u202Eb\"\nrules = [\"a.example\"]\n",
        "service[0].name",
        "",
    );
    refused(
        "[[service]]\nid = \"a\"\ncategory = \"No Spaces\"\nrules = [\"a.example\"]\n",
        "service[0].category",
        "",
    );
    // An ID nobody defines stays an error.
    refused(
        "[[group]]\nname = \"kids\"\nblocked_services = [\"nope\"]\n",
        "group[0].blocked_services[0]",
        "nope",
    );
}

#[test]
fn flt_019_the_limits() {
    let many = |services_n: usize, rules_n: usize| {
        let mut toml = String::new();
        for i in 0..services_n {
            let rules: Vec<String> = (0..rules_n)
                .map(|j| format!("\"d{j}.s{i}.example\""))
                .collect();
            writeln!(
                toml,
                "[[service]]\nid = \"s{i}\"\nrules = [{}]",
                rules.join(",")
            )
            .unwrap();
        }
        toml
    };
    assert!(load(&many(256, 1)).is_ok());
    refused(&many(257, 1), "service", "256");
    assert!(load(&many(1, 1000)).is_ok());
    refused(&many(1, 1001), "service[0].rules", "1000");
    assert!(load(&many(10, 1000)).is_ok());
    refused(&many(11, 1000), "service", "10000");
}

/// Enabled lists and the services in use are the snapshot's lists: together at most 1,024. A
/// disabled list isn't one.
#[test]
fn flt_019_lists_and_services_in_use_share_the_list_limit() {
    let toml = |enabled: usize, disabled: usize| {
        let mut t = String::new();
        for i in 0..enabled + disabled {
            writeln!(
                t,
                "[[list]]\nname = \"l{i}\"\nrules = [\"a.example\"]\nenabled = {}",
                i < enabled
            )
            .unwrap();
        }
        t.push_str("[[group]]\nname = \"g\"\nblocked_services = [\"tiktok\"]\n");
        t
    };
    assert!(load(&toml(1023, 1)).is_ok());
    refused(&toml(1024, 0), "list", "together");
}

/// REQ: CLU-003 — definitions are shared: nothing is sent while there are none (an earlier
/// version would refuse the key), and a replica drops its own when the primary has none.
#[test]
fn flt_019_definitions_travel_with_the_shared_configuration() {
    use telltale_config::shared::{shared_part, with_shared};
    let none = load("").unwrap();
    let defined = load(DEFINED).unwrap();
    assert!(shared_part(&none).get("service").is_none());
    let shared = shared_part(&defined);
    assert_eq!(shared["service"].as_array().map(Vec::len), Some(4));

    let replica = with_shared(&none, &shared).unwrap();
    assert_eq!(replica.service, defined.service);
    let own = load("[[service]]\nid = \"mine\"\nrules = [\"a.example\"]\n").unwrap();
    let replica = with_shared(&own, &shared_part(&none)).unwrap();
    assert!(replica.service.is_empty(), "{:?}", replica.service);
}
