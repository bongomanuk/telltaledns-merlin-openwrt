//! REQ: OPS-005, API-014 (ADR-287) — the settings comparison, as pure functions.

use super::*;
use crate::managed::{Forward, RecordValue};
use serde_json::json;
use telltale_api::ManagedKind;
use telltale_config::{ClientConfig, RuleConfig, SafeString, Upstream};

/// A configuration from TOML, not validated (the comparison never validates).
fn cfg(toml: &str) -> Config {
    toml::from_str(toml).unwrap()
}

/// A configuration from TOML as the loader reads files: validated, for what the merge is asked to
/// accept.
fn valid(toml: &str) -> Config {
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config
}

fn up(name: &str, url: &str) -> Upstream {
    serde_json::from_value(json!({"name": name, "url": url})).unwrap()
}

fn client(name: &str, ip: &str) -> ClientConfig {
    serde_json::from_value(json!({"name": name, "match": [ip]})).unwrap()
}

fn rule(id: &str, domain: &str) -> RuleConfig {
    serde_json::from_value(json!({"id": id, "action": "block", "domain": domain})).unwrap()
}

fn rv(t: &str, v: &str, ttl: Option<u32>) -> RecordValue {
    RecordValue {
        rtype: t.into(),
        value: v.into(),
        ttl,
    }
}

fn fwd(servers: &[&str]) -> Forward {
    Forward {
        servers: servers.iter().map(|s| (*s).to_owned()).collect(),
        stub: false,
    }
}

const NOW: i64 = 1_800_000_000;

fn run_with(e: &Entries, own: &Config, base: &Config, inherited: bool, admin: bool) -> Diff {
    build(&Input {
        entries: e,
        own,
        base,
        inherited,
        admin,
        kinds: &KINDS,
        now: NOW,
        raw: &[],
    })
}

fn run(e: &Entries, file: &Config) -> Diff {
    run_with(e, file, file, false, true)
}

fn row<'a>(d: &'a Diff, kind: &str, name: &str) -> &'a Row {
    d.rows
        .iter()
        .find(|r| r.kind == kind && r.name == name)
        .unwrap_or_else(|| panic!("no row {kind} {name}: {:?}", d.rows))
}

fn state(d: &Diff, kind: &str, name: &str) -> &'static str {
    row(d, kind, name).state.name()
}

/// The files for the shadowing tests: one of each kind that the files win over.
const FILE: &str = r#"
[[client]]
name = "tv"
match = ["192.168.1.5"]
[[record]]
name = "router.home.arpa"
type = "A"
value = "192.168.1.1"
[[rule]]
id = "r1"
action = "block"
domain = "ads.example"
[[route]]
match_suffix = ["corp.example"]
upstream_group = "default"
[[route]]
match_suffix = ["kids.example"]
match_group = ["kids"]
upstream_group = "default"
"#;

/// REQ: OPS-005 (ADR-287) — a stored row of a kind with one entry per name is `added`, `override`,
/// `same`, `hidden` or `stale_hidden`, by comparing it with the file's entry of that name; an entry
/// only the file has is counted, not listed.
#[test]
fn ops_005_a_named_row_is_added_override_same_hidden_or_stale_hidden() {
    let file = cfg(r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"
[[upstream]]
name = "b"
url = "udp://1.1.1.1"
[[upstream]]
name = "c"
url = "udp://8.8.8.8"
[[upstream]]
name = "z"
url = "udp://8.8.4.4"
"#);
    let e = Entries {
        upstreams: vec![
            ("a".into(), Ovr::Set(up("a", "udp://9.9.9.10"))),
            ("b".into(), Ovr::Set(up("b", "udp://1.1.1.1"))),
            ("c".into(), Ovr::Hidden),
            ("d".into(), Ovr::Set(up("d", "udp://4.4.4.4"))),
            ("e".into(), Ovr::Hidden),
        ],
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert_eq!(state(&d, "upstream", "a"), "override");
    assert_eq!(row(&d, "upstream", "a").fields, ["url"]);
    assert_eq!(state(&d, "upstream", "b"), "same");
    assert_eq!(row(&d, "upstream", "b").fields, Vec::<String>::new());
    assert_eq!(state(&d, "upstream", "c"), "hidden");
    assert_eq!(state(&d, "upstream", "d"), "added");
    assert_eq!(state(&d, "upstream", "e"), "stale_hidden");
    let counts = &d.counts["upstream"];
    assert_eq!(
        (counts["override"], counts["same"], counts["hidden"]),
        (1, 1, 1)
    );
    assert_eq!(
        d.file_only.get("upstream"),
        Some(&1),
        "z is only in the file"
    );
    assert!(!d.truncated);
}

/// REQ: OPS-005 (ADR-287) — on a node's own files the files win over a stored device, local name,
/// forwarded domain or quick rule of a name they define (a stored marker is inert too), by the key
/// the merge compares by; on an inherited cluster version the stored row overrides, and only a
/// forwarded domain behind a `[[route]]` with a group or type match is skipped. Names that differ
/// from a file's only by case are two entries.
#[test]
#[allow(clippy::too_many_lines)] // one table of cases
fn ops_005_the_files_win_by_the_merges_own_keys() {
    type Case = (
        &'static str,
        &'static str,
        Entries,
        &'static str,
        &'static str,
    );
    let file = cfg(FILE);
    let cases: Vec<Case> = vec![
        (
            "client",
            "tv",
            Entries {
                clients: vec![("tv".into(), Ovr::Set(client("tv", "192.168.1.6")))],
                ..Entries::default()
            },
            "shadowed",
            "override",
        ),
        (
            "client",
            "tv",
            Entries {
                clients: vec![("tv".into(), Ovr::Hidden)],
                ..Entries::default()
            },
            "shadowed",
            "hidden",
        ),
        (
            "client",
            "TV",
            Entries {
                clients: vec![("TV".into(), Ovr::Set(client("TV", "192.168.1.9")))],
                ..Entries::default()
            },
            "added",
            "added",
        ),
        (
            "client",
            "phone",
            Entries {
                clients: vec![("phone".into(), Ovr::Hidden)],
                ..Entries::default()
            },
            "stale_hidden",
            "stale_hidden",
        ),
        (
            "record",
            "ROUTER.home.arpa",
            Entries {
                records: vec![(
                    "ROUTER.home.arpa".into(),
                    Ovr::Set(vec![rv("A", "192.168.1.2", None)]),
                )],
                ..Entries::default()
            },
            "shadowed",
            "override",
        ),
        (
            "record",
            "router.home.arpa",
            Entries {
                records: vec![(
                    "router.home.arpa".into(),
                    Ovr::Set(vec![rv("A", "192.168.1.1", None)]),
                )],
                ..Entries::default()
            },
            "shadowed",
            "same",
        ),
        (
            "record",
            "router.home.arpa",
            Entries {
                records: vec![("router.home.arpa".into(), Ovr::Hidden)],
                ..Entries::default()
            },
            "shadowed",
            "hidden",
        ),
        (
            "rule",
            "r1",
            Entries {
                rules: vec![("r1".into(), Ovr::Set(rule("r1", "other.example")))],
                ..Entries::default()
            },
            "shadowed",
            "override",
        ),
        (
            "rule",
            "R1",
            Entries {
                rules: vec![("R1".into(), Ovr::Set(rule("R1", "ads.example")))],
                ..Entries::default()
            },
            "added",
            "override",
        ),
        (
            "forward",
            "corp.example",
            Entries {
                forwards: vec![("corp.example".into(), Ovr::Set(fwd(&["10.0.0.1"])))],
                ..Entries::default()
            },
            "shadowed",
            "override",
        ),
        (
            "forward",
            "CORP.example",
            Entries {
                forwards: vec![("CORP.example".into(), Ovr::Hidden)],
                ..Entries::default()
            },
            "shadowed",
            "hidden",
        ),
        (
            "forward",
            "kids.example",
            Entries {
                forwards: vec![("kids.example".into(), Ovr::Set(fwd(&["10.0.0.1"])))],
                ..Entries::default()
            },
            "shadowed",
            "shadowed",
        ),
        (
            "forward",
            "new.example",
            Entries {
                forwards: vec![("new.example".into(), Ovr::Set(fwd(&["10.0.0.1"])))],
                ..Entries::default()
            },
            "added",
            "added",
        ),
    ];
    for (kind, name, e, own, inherited) in cases {
        let d = run_with(&e, &file, &file, false, true);
        assert_eq!(
            state(&d, kind, name),
            own,
            "{kind} {name}, node's own files"
        );
        let d = run_with(&e, &file, &file, true, true);
        assert_eq!(
            state(&d, kind, name),
            inherited,
            "{kind} {name}, inherited cluster version"
        );
    }
    // The name that differs only by case is flagged, so an operator knows why a merge may refuse.
    let e = Entries {
        clients: vec![("TV".into(), Ovr::Set(client("TV", "192.168.1.9")))],
        rules: vec![("R1".into(), Ovr::Set(rule("R1", "x.example")))],
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert!(row(&d, "client", "TV").case_only);
    assert!(row(&d, "rule", "R1").case_only);
}

/// REQ: OPS-005, API-014 (ADR-287; review condition a) — the diff's states agree with what
/// `merge_with` makes of the same rows, for every kind with a file entry to win or lose, on a node's
/// own files and on an inherited cluster version.
#[test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one scenario over every kind
fn ops_005_the_states_agree_with_the_merge() {
    let file = valid(
        r#"
[[upstream]]
name = "up"
url = "udp://9.9.9.9"
[[upstream]]
name = "up2"
url = "udp://1.1.1.1"
[[upstream_group]]
name = "default"
members = ["up"]
[[upstream_group]]
name = "extra"
members = ["up2"]
[[group]]
name = "kids"
[[client]]
name = "tv"
match = ["192.168.1.5"]
[[record]]
name = "router.home.arpa"
type = "A"
value = "192.168.1.1"
[[rule]]
id = "r1"
action = "block"
domain = "ads.example"
[[route]]
match_suffix = ["corp.example"]
upstream_group = "default"
[[route]]
match_suffix = ["kids.example"]
match_group = ["kids"]
upstream_group = "default"
"#,
    );
    let e = Entries {
        clients: vec![
            ("tv".into(), Ovr::Set(client("tv", "192.168.1.6"))),
            ("phone".into(), Ovr::Set(client("phone", "192.168.1.7"))),
        ],
        records: vec![
            (
                "router.home.arpa".into(),
                Ovr::Set(vec![rv("A", "192.168.1.2", None)]),
            ),
            (
                "nas.home.arpa".into(),
                Ovr::Set(vec![rv("A", "192.168.1.10", None)]),
            ),
        ],
        rules: vec![
            ("r1".into(), Ovr::Set(rule("r1", "other.example"))),
            ("r2".into(), Ovr::Set(rule("r2", "more.example"))),
        ],
        forwards: vec![
            ("corp.example".into(), Ovr::Set(fwd(&["10.0.0.1"]))),
            ("kids.example".into(), Ovr::Set(fwd(&["10.0.0.2"]))),
            ("new.example".into(), Ovr::Set(fwd(&["10.0.0.3"]))),
        ],
        upstreams: vec![
            ("up".into(), Ovr::Set(up("up", "udp://9.9.9.10"))),
            ("up3".into(), Ovr::Set(up("up3", "udp://4.4.4.4"))),
        ],
        ..Entries::default()
    };
    for inherited in [false, true] {
        let d = run_with(&e, &file, &file, inherited, true);
        let merged = managed::merge_with(&file, &e, inherited).unwrap();
        let unvalidated = managed::merge_unvalidated(&file, &e, inherited);
        assert_eq!(
            merged, unvalidated.config,
            "the validation changes nothing here"
        );
        assert_eq!(unvalidated.errs, Vec::<String>::new());
        let stored = stored_rows(&e);
        for r in &d.rows {
            let m = Side::new(r.kind, &merged, inherited);
            let b = Side::new(r.kind, &file, inherited);
            let generated = format!("forward:{}", r.name);
            let merged_forward = merged
                .upstream_group
                .iter()
                .any(|g| g.name.eq_ignore_ascii_case(&generated));
            let at = format!(
                "{} {} ({}, inherited {inherited})",
                r.kind,
                r.name,
                r.state.name()
            );
            match r.state {
                State::Added | State::Override | State::Same => {
                    if r.kind == "forward" {
                        assert!(merged_forward, "{at}: the forwarded domain is in effect");
                    } else {
                        assert!(m.has(&r.name), "{at}: in the merged config");
                        // What is in effect is what is stored.
                        let want = stored
                            .iter()
                            .find(|s| s.kind == r.kind)
                            .and_then(|s| s.rows.iter().find(|(n, _)| *n == r.name))
                            .and_then(|(_, o)| match o {
                                Ovr::Set(v) => Some(v.clone()),
                                Ovr::Hidden => None,
                            });
                        let (mut a, mut w) = (m.value(&r.name).cloned(), want);
                        if let (Some(a), Some(w)) = (a.as_mut(), w.as_mut()) {
                            prepare(r.kind, a, true);
                            prepare(r.kind, w, true);
                            assert_eq!(a, w, "{at}: the merged entry is the stored one");
                        }
                    }
                }
                State::Hidden => {
                    if r.kind == "forward" {
                        assert!(!managed::route_takes(&merged, &r.name), "{at}");
                    } else {
                        assert!(!m.has(&r.name), "{at}: gone from the merged config");
                    }
                }
                State::StaleHidden => assert!(!m.has(&r.name) && !b.has(&r.name), "{at}"),
                State::Shadowed => {
                    assert!(!merged_forward, "{at}: no generated forward");
                    assert_eq!(
                        m.has(&r.name),
                        b.has(&r.name),
                        "{at}: the file's entry stays"
                    );
                    assert_eq!(m.value(&r.name), b.value(&r.name), "{at}: unchanged");
                }
            }
        }
        // And the states are what the cases above say they are.
        assert_eq!(
            state(&d, "client", "phone"),
            "added",
            "inherited {inherited}"
        );
        assert_eq!(state(&d, "upstream", "up3"), "added");
    }
}

/// REQ: OPS-005 (ADR-287; review condition d) — a one-section kind is compared by what the stored
/// row changes: `alerts_settings` is `interval_secs` only, and a `kubernetes_settings` row never
/// differs on the file's `enabled` or `map`. A section equal to the file's reads `same`.
#[test]
fn ops_005_a_section_is_compared_by_the_projection_its_row_changes() {
    let file = cfg(r#"
[alerts]
interval_secs = 30
[kubernetes]
enabled = true
namespaces = ["media"]
[[kubernetes.map]]
namespace = "media"
group = "default"
"#);
    let defaults = managed::KubernetesSettings::default();
    let same_ns = managed::KubernetesSettings {
        namespaces: file.kubernetes.namespaces.clone(),
        exclude_namespaces: file.kubernetes.exclude_namespaces.clone(),
        default_group: file.kubernetes.default_group.clone(),
        label: file.kubernetes.label.clone(),
    };
    let mut rl = file.ratelimit.clone();
    let e = Entries {
        alerts_settings: Some(managed::AlertsSettings { interval_secs: 60 }),
        kubernetes_settings: Some(same_ns),
        ratelimit: Some(rl.clone()),
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert_eq!(state(&d, "alerts_settings", "default"), "override");
    assert_eq!(
        row(&d, "alerts_settings", "default").fields,
        ["interval_secs"]
    );
    assert_eq!(
        state(&d, "kubernetes_settings", "default"),
        "same",
        "`enabled` and `map` belong to the files"
    );
    assert_eq!(state(&d, "ratelimit", "default"), "same");
    // A different namespace list is the only difference a Kubernetes settings row can make here.
    let e = Entries {
        kubernetes_settings: Some(defaults),
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert_eq!(state(&d, "kubernetes_settings", "default"), "override");
    assert_eq!(
        row(&d, "kubernetes_settings", "default").fields,
        ["namespaces"]
    );
    // A changed rate limit names its field.
    rl.queries += 1;
    let e = Entries {
        ratelimit: Some(rl),
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert_eq!(row(&d, "ratelimit", "default").fields, ["queries"]);
    // The kubernetes_map rows are rows of their own kind, not a settings difference.
    let rule: telltale_config::KubernetesMapRule =
        serde_json::from_value(json!({"namespace": "media", "group": "kids"})).unwrap();
    let e = Entries {
        kubernetes_map: vec![(rule.key(), Ovr::Set(rule))],
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert!(d.rows.iter().all(|r| r.kind == "kubernetes_map"));
}

/// REQ: OPS-005 (ADR-287; review condition c) — credentials are compared masked, so a changed
/// password reads `same` and a stored guess tells nothing about a file's secret; no row holds a
/// value; a caller below administrator never sees a router's sign-in name or an administrator-only
/// kind, in the rows or the counts; a zone's `file` path is not compared.
#[test]
fn ops_005_nothing_secret_is_compared_or_shown() {
    let file = cfg(r#"
[[upstream]]
name = "doh"
url = "https://user:file-secret@dns.example/dns-query"
[[router]]
name = "gw"
type = "unifi"
url = "https://192.168.1.1"
username = "file-user"
password_file = "/etc/file-pw"
[[zone]]
name = "lan.example"
file = "/etc/zones/lan.example"
[access]
allowed_networks = ["10.0.0.0/8"]
"#);
    let zone: telltale_config::ZoneConfig =
        serde_json::from_value(json!({"name": "lan.example"})).unwrap();
    let router: telltale_config::RouterConfig = serde_json::from_value(
        json!({"name": "gw", "type": "unifi", "url": "https://192.168.1.1", "username": "stored-user",
            "password_file": "/etc/stored-pw", "interval_secs": 99}),
    )
    .unwrap();
    let mut access = file.access.clone();
    access.allowed_networks = vec![telltale_config::Cidr::parse("192.168.0.0/16").unwrap()];
    let e = Entries {
        upstreams: vec![(
            "doh".into(),
            Ovr::Set(up("doh", "https://user:guess@dns.example/dns-query")),
        )],
        routers: vec![("gw".into(), Ovr::Set(router))],
        zones: vec![("lan.example".into(), Ovr::Set(zone))],
        access: Some(access),
        ..Entries::default()
    };
    let admin = run_with(&e, &file, &file, false, true);
    assert_eq!(
        state(&admin, "upstream", "doh"),
        "same",
        "credentials are not compared"
    );
    assert_eq!(
        state(&admin, "zone", "lan.example"),
        "same",
        "a path is not compared"
    );
    // The sign-in name and the key files are this host's: not compared for an administrator either;
    // another field still is.
    assert_eq!(state(&admin, "router", "gw"), "override");
    assert_eq!(row(&admin, "router", "gw").fields, ["interval_secs"]);
    assert_eq!(state(&admin, "access", "default"), "override");
    let text = format!("{admin:?}");
    for secret in [
        "file-secret",
        "guess",
        "file-user",
        "stored-user",
        "/etc/file-pw",
        "/etc/stored-pw",
        "/etc/zones",
    ] {
        assert!(!text.contains(secret), "{secret} is in the answer: {text}");
    }
    assert!(
        admin
            .not_compared
            .iter()
            .any(|n| n.kind == "credentials" && n.reason.contains("credentials are not compared"))
    );
    let other = run_with(&e, &file, &file, false, false);
    assert_eq!(
        row(&other, "router", "gw").fields,
        ["interval_secs"],
        "the sign-in name and key files are not shown, so a difference in them is not either"
    );
    assert!(
        !other.counts.contains_key("access"),
        "an administrator-only kind is left out of the counts: {:?}",
        other.counts
    );
    assert!(other.rows.iter().all(|r| r.kind != "access"));
    assert!(!format!("{other:?}").contains("allowed_networks"));
    // Every field name is a plain name.
    for r in admin.rows.iter().chain(&other.rows) {
        assert!(r.fields.iter().all(|f| safe_field(f)), "{:?}", r.fields);
    }
}

/// REQ: OPS-005 (ADR-287; review condition d) — a local name's records are compared as a multiset of
/// (type, value, TTL): the order and the spread over rows in the files do not matter.
#[test]
fn ops_005_records_are_a_multiset() {
    let file = cfg(r#"
[[record]]
name = "svc.home.arpa"
type = "A"
value = "192.168.1.2"
[[record]]
name = "svc.home.arpa"
type = "a"
value = "192.168.1.1"
"#);
    let mk = |recs: Vec<RecordValue>| Entries {
        records: vec![("svc.home.arpa".into(), Ovr::Set(recs))],
        ..Entries::default()
    };
    let same = mk(vec![
        rv("A", "192.168.1.1", None),
        rv("A", "192.168.1.2", None),
    ]);
    let d = run_with(&same, &file, &file, true, true);
    assert_eq!(state(&d, "record", "svc.home.arpa"), "same");
    let ttl = mk(vec![
        rv("A", "192.168.1.1", Some(60)),
        rv("A", "192.168.1.2", None),
    ]);
    let d = run_with(&ttl, &file, &file, true, true);
    assert_eq!(state(&d, "record", "svc.home.arpa"), "override");
    assert_eq!(row(&d, "record", "svc.home.arpa").fields, ["records"]);
    let fewer = mk(vec![rv("A", "192.168.1.1", None)]);
    let d = run_with(&fewer, &file, &file, true, true);
    assert_eq!(state(&d, "record", "svc.home.arpa"), "override");
    assert_eq!(
        d.file_only.get("record"),
        None,
        "the name is stored, so it is not file-only"
    );
}

/// REQ: OPS-005 (ADR-287; review condition e) — on a promoted primary a stored row says whether it
/// is against the node's own files or the inherited cluster version.
#[test]
fn ops_005_an_inherited_row_says_which_it_is_against() {
    let own = cfg(r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"
"#);
    let base = cfg(r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"
[[upstream]]
name = "b"
url = "udp://1.1.1.1"
"#);
    let e = Entries {
        upstreams: vec![
            ("a".into(), Ovr::Set(up("a", "udp://9.9.9.10"))),
            ("b".into(), Ovr::Set(up("b", "udp://1.1.1.2"))),
            ("c".into(), Ovr::Set(up("c", "udp://3.3.3.3"))),
        ],
        ..Entries::default()
    };
    let d = run_with(&e, &own, &base, true, true);
    assert_eq!(row(&d, "upstream", "a").against, Some("file"));
    assert_eq!(row(&d, "upstream", "b").against, Some("inherited"));
    assert_eq!(
        row(&d, "upstream", "c").against,
        None,
        "added: no entry to be against"
    );
    let d = run(&e, &own);
    assert!(d.rows.iter().all(|r| r.against.is_none()));
}

/// REQ: OPS-005 (ADR-287) — what cannot be compared is said: `[[route]]` has no name, credentials
/// are masked, the sections cannot tell defaults from none; the list is for the kinds asked about.
#[test]
fn ops_005_says_what_it_does_not_compare() {
    let file = cfg(FILE);
    let e = Entries {
        ratelimit: Some(file.ratelimit.clone()),
        ..Entries::default()
    };
    let d = run(&e, &file);
    let kinds: Vec<&str> = d.not_compared.iter().map(|n| n.kind).collect();
    for k in ["credentials", "route", "sections"] {
        assert!(kinds.contains(&k), "{k} in {kinds:?}");
    }
    let only_clients = build(&Input {
        entries: &e,
        own: &file,
        base: &file,
        inherited: false,
        admin: true,
        kinds: &["client"],
        now: NOW,
        raw: &[],
    });
    let kinds: Vec<&str> = only_clients.not_compared.iter().map(|n| n.kind).collect();
    assert_eq!(kinds, ["credentials"], "only what the kinds asked for need");
    assert!(
        only_clients.rows.is_empty(),
        "the rate limit was not asked for"
    );
    // The upstreams the node makes from forwarded domains are not rows and are said not to count.
    let base = cfg(r#"
[[upstream]]
name = "forward:corp.example#1"
url = "udp://10.0.0.1"
[[upstream_group]]
name = "forward:corp.example"
members = ["forward:corp.example#1"]
"#);
    let d = run_with(&Entries::default(), &base, &base, true, true);
    assert!(d.not_compared.iter().any(|n| n.kind == "forward_upstreams"));
    assert!(d.file_only.is_empty(), "{:?}", d.file_only);
}

/// REQ: OPS-005 (ADR-287) — the list is cut at 500 rows with `truncated`, differences first, and
/// the counts stay complete.
#[test]
fn ops_005_a_long_answer_is_cut_with_differences_first() {
    use std::fmt::Write as _;
    let mut file = String::new();
    for n in 0..100 {
        let _ = writeln!(
            file,
            "[[upstream]]\nname = \"s{n:03}\"\nurl = \"udp://10.0.{}.1\"",
            n % 250
        );
    }
    let file = cfg(&file);
    let mut e = Entries::default();
    for n in 0..100 {
        e.upstreams.push((
            format!("s{n:03}"),
            Ovr::Set(up(
                &format!("s{n:03}"),
                &format!("udp://10.0.{}.1", n % 250),
            )),
        ));
    }
    for n in 0..520 {
        e.upstreams.push((
            format!("x{n:03}"),
            Ovr::Set(up(&format!("x{n:03}"), "udp://4.4.4.4")),
        ));
    }
    let d = run(&e, &file);
    assert!(d.truncated);
    assert_eq!(d.rows.len(), MAX_ROWS);
    assert!(d.rows.iter().all(|r| r.state != State::Same));
    assert_eq!(d.counts["upstream"]["added"], 520);
    assert_eq!(d.counts["upstream"]["same"], 100);
}

/// REQ: OPS-005, UPS-011 (ADR-180, ADR-287) — the rows the merge leaves out (a program or a local
/// socket) or changes are listed, from the unvalidated merge.
#[test]
fn ops_005_says_what_the_merge_leaves_out() {
    let file = cfg(r#"
[[upstream]]
name = "up"
url = "udp://9.9.9.9"
"#);
    let e = Entries {
        upstreams: vec![("tool".into(), Ovr::Set(up("tool", "exec:///usr/bin/x")))],
        forwards: vec![
            (
                "both.example".into(),
                Ovr::Set(fwd(&["exec:///x", "10.0.0.1"])),
            ),
            ("only.example".into(), Ovr::Set(fwd(&["exec:///x"]))),
        ],
        ..Entries::default()
    };
    let d = run(&e, &file);
    let reasons: Vec<(&str, &str, &str)> = d
        .left_out
        .iter()
        .map(|l| (l.kind, l.name.as_str(), l.reason))
        .collect();
    assert!(
        reasons.contains(&("upstream", "tool", "plugin")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("forward", "only.example", "plugin")),
        "{reasons:?}"
    );
    // A forwarded domain that keeps a plain server is used as stored (the merge only drops the
    // program from the upstreams it derives), so it is not left out.
    assert!(reasons.iter().all(|r| r.1 != "both.example"), "{reasons:?}");
    // The rows themselves are still compared.
    assert_eq!(state(&d, "upstream", "tool"), "added");
}

/// REQ: OPS-005 (ADR-287; review condition c) — an expired rule or mute is flagged (the export
/// leaves it out); a live one is not.
#[test]
fn ops_005_an_expired_rule_is_flagged() {
    let file = cfg("");
    let mut old = rule("old", "a.example");
    old.expires = Some(SafeString::new("2000-01-01T00:00:00Z").unwrap());
    let mut later = rule("later", "b.example");
    later.expires = Some(SafeString::new("2100-01-01T00:00:00Z").unwrap());
    let mut odd = rule("odd", "c.example");
    odd.expires = Some(SafeString::new("sometime").unwrap());
    let e = Entries {
        rules: vec![
            ("old".into(), Ovr::Set(old)),
            ("later".into(), Ovr::Set(later)),
            ("odd".into(), Ovr::Set(odd)),
        ],
        ..Entries::default()
    };
    let d = run(&e, &file);
    assert!(row(&d, "rule", "old").expired);
    assert!(!row(&d, "rule", "later").expired);
    assert!(
        row(&d, "rule", "odd").expired,
        "a time nobody can read counts"
    );
}

/// REQ: OPS-005 (ADR-287) — a request names kinds from the list, in any order, and gets them in the
/// answer's order; a kind that is not there is refused with the kinds there are.
#[test]
fn ops_005_select_names_the_kinds_there_are() {
    assert_eq!(select(&[]).unwrap().len(), KINDS.len());
    assert_eq!(
        select(&["rule".into(), "client".into(), "rule".into()]).unwrap(),
        ["client", "rule"]
    );
    let e = select(&["telemetry".into()]).unwrap_err();
    assert!(
        e.contains("`telemetry`") && e.contains("client, record"),
        "{e}"
    );
    // Never an echo of a long or odd name.
    let e = select(&["x".repeat(500)]).unwrap_err();
    assert!(e.len() < 700, "{}", e.len());
}

/// REQ: OPS-005 (ADR-287; review condition d) — every kind of stored setting is compared: the
/// match in `kind_name` has no wildcard arm (a new `ManagedKind` does not compile until it is placed),
/// `build` names every field of the stored entries, and this lists every kind in the answer's order.
#[test]
fn ops_005_every_managed_kind_is_compared() {
    use ManagedKind::{
        Access, Agents, AlertDestination, AlertRule, AlertsSettings, AnomalyMute, AnomalySettings,
        ClientsSettings, Dnssec, Drill, Exclusions, FilterSettings, Forward, Group, Identify,
        KubernetesMap, KubernetesSettings, List, ListenInterfaces, Local, OutboundProxy, Probe,
        RateLimit, Record, ReverseDns, Rollout, Router, Rule, Schedule, Service, Simulate, Slo,
        Special, TelemetrySink, Updates, Upstream as Up, UpstreamCheck, UpstreamGroup, Zone,
    };
    let all = [
        Record,
        Forward,
        Rule,
        Up,
        UpstreamGroup,
        List,
        Group,
        AlertDestination,
        AlertRule,
        Schedule,
        Service,
        AnomalyMute,
        RateLimit,
        Exclusions,
        Simulate,
        ReverseDns,
        Rollout,
        KubernetesMap,
        Router,
        ListenInterfaces,
        OutboundProxy,
        Dnssec,
        Special,
        Slo,
        UpstreamCheck,
        Local,
        Identify,
        AlertsSettings,
        Zone,
        Access,
        Agents,
        Updates,
        Probe,
        Drill,
        ClientsSettings,
        FilterSettings,
        KubernetesSettings,
        AnomalySettings,
        TelemetrySink,
    ];
    for k in all {
        assert!(KINDS.contains(&kind_name(k)), "{k:?}");
    }
    // Devices are the one kind that is not a `ManagedKind`.
    assert_eq!(KINDS.len(), all.len() + 1);
    let mut seen = HashSet::new();
    assert!(KINDS.iter().all(|k| seen.insert(*k)), "a kind twice");
    // The administrator-only kinds are all kinds of the answer.
    assert!(ADMIN_ONLY_ENTRY_KINDS.iter().all(|k| KINDS.contains(k)));
}

/// REQ: OPS-005 (ADR-287) — a row the database holds and the node could not decode is said under
/// `left_out` as `undecodable` (a named kind by its name, a one-section kind by its row), is not
/// compared, and is not said for a kind that was not asked for or that only an administrator reads.
#[test]
fn ops_005_a_row_that_cannot_be_decoded_is_said() {
    let file = cfg(FILE);
    let e = Entries {
        clients: vec![("tablet".into(), Ovr::Set(client("tablet", "10.0.0.9")))],
        ..Entries::default()
    };
    let raw = vec![
        ("client", vec!["tablet".to_owned(), "broken".to_owned()]),
        ("ratelimit", vec!["default".to_owned()]),
        ("access", vec!["default".to_owned()]),
        ("list", Vec::new()),
    ];
    let input = |admin: bool, kinds: &'static [&'static str]| Input {
        entries: &e,
        own: &file,
        base: &file,
        inherited: false,
        admin,
        kinds,
        now: NOW,
        raw: &raw,
    };
    let d = build(&input(true, &KINDS));
    let said: Vec<(&str, &str, &str)> = d
        .left_out
        .iter()
        .map(|l| (l.kind, l.name.as_str(), l.reason))
        .collect();
    assert_eq!(
        said,
        [
            ("client", "broken", "undecodable"),
            ("ratelimit", "default", "undecodable"),
            ("access", "default", "undecodable"),
        ]
    );
    assert_eq!(state(&d, "client", "tablet"), "added");
    assert!(d.rows.iter().all(|r| r.name != "broken"));
    // An administrator-only kind is not said to anyone else, nor a kind that was not asked for.
    let other = build(&input(false, &KINDS));
    assert!(other.left_out.iter().all(|l| l.kind != "access"));
    let only = build(&input(true, &["list"]));
    assert_eq!(only.left_out.len(), 0);
}

/// REQ: OPS-005, API-010 (ADR-287, review condition 3) — a stored device can name `groups = ["default"]`
/// (releases up to 0.14.0 wrote it for one saved with no group, ADR-329), and a file leaves the field
/// out: the same device, unless a group places
/// devices by their network (ADR-050), when empty and `default` are not the same.
#[test]
fn ops_005_a_device_with_no_group_is_in_default() {
    let stored: ClientConfig = serde_json::from_value(
        json!({"name": "tv", "match": ["192.168.1.5"], "groups": ["default"]}),
    )
    .unwrap();
    let e = Entries {
        clients: vec![("tv".into(), Ovr::Set(stored))],
        ..Entries::default()
    };
    // On an inherited version a stored row overrides (the files win over it otherwise).
    let plain = valid(
        r#"
[[client]]
name = "tv"
match = ["192.168.1.5"]
"#,
    );
    let d = run_with(&e, &plain, &plain, true, true);
    assert_eq!(state(&d, "client", "tv"), "same", "{:?}", d.rows);
    let placed = valid(
        r#"
[[group]]
name = "kids"
networks = ["192.168.1.0/24"]
[[client]]
name = "tv"
match = ["192.168.1.5"]
"#,
    );
    let d = run_with(&e, &placed, &placed, true, true);
    assert_eq!(state(&d, "client", "tv"), "override");
    assert_eq!(row(&d, "client", "tv").fields, ["groups"]);
}

/// REQ: OPS-005 (ADR-287) — the rows come in the order of `KINDS` (the answer is not sorted again),
/// by name within a kind as the database lists them, and `select` answers in that order too.
#[test]
fn ops_005_the_rows_come_in_the_order_of_the_kinds() {
    let file = cfg(FILE);
    let router: telltale_config::RouterConfig = serde_json::from_value(
        json!({"name": "gw", "type": "unifi", "url": "https://192.168.1.1"}),
    )
    .unwrap();
    let zone: telltale_config::ZoneConfig =
        serde_json::from_value(json!({"name": "lan.example"})).unwrap();
    let e = Entries {
        clients: vec![("tablet".into(), Ovr::Set(client("tablet", "10.0.0.9")))],
        records: vec![("a.home.arpa".into(), Ovr::Hidden)],
        forwards: vec![("x.example".into(), Ovr::Set(fwd(&["10.0.0.53"])))],
        rules: vec![("r9".into(), Ovr::Set(rule("r9", "x.example")))],
        upstreams: vec![("u".into(), Ovr::Set(up("u", "udp://9.9.9.9")))],
        routers: vec![("gw".into(), Ovr::Set(router))],
        zones: vec![("lan.example".into(), Ovr::Set(zone))],
        access: Some(file.access.clone()),
        dnssec: Some(file.dnssec.clone()),
        ratelimit: Some(file.ratelimit.clone()),
        ..Entries::default()
    };
    let d = run(&e, &file);
    let at: Vec<usize> = d
        .rows
        .iter()
        .map(|r| KINDS.iter().position(|k| *k == r.kind).unwrap())
        .collect();
    assert!(at.len() >= 10, "{:?}", d.rows);
    assert!(at.windows(2).all(|w| w[0] <= w[1]), "{:?}", d.rows);
    let asked = [
        "access".to_owned(),
        "client".to_owned(),
        "client".to_owned(),
    ];
    assert_eq!(select(&asked).unwrap(), ["client", "access"]);
}
