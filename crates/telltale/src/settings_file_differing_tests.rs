// REQ: API-014, OPS-005 (ADR-313; GitHub issue #201, step B) — the file of what DIFFERS from the config
// files: which stored entries it writes for each state of the comparison, what it names and leaves
// out, the sentences for an override, and that an import refuses it. Nothing here touches a node:
// the fixture is entries, a base configuration and the comparison's rows, as the backend reads them.

use serde::Deserialize;
use serde_json::json;
use telltale_config::Config;

use super::tests::{NOW, base, input, set, stored, t};
use super::*;

fn classes(rows: &[(&str, &str, Class)]) -> Classes {
    let mut by: Vec<(String, String, Class)> = rows
        .iter()
        .map(|(k, n, c)| ((*k).to_owned(), (*n).to_owned(), c.clone()))
        .collect();
    by.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    Classes(by)
}

/// `c` with `kind`/`name` as `class` (a row that was there is replaced).
fn with(c: &Classes, kind: &str, name: &str, class: Class) -> Classes {
    let mut rows: Vec<(&str, &str, Class)> =
        c.0.iter()
            .filter(|(k, n, _)| !(k == kind && n == name))
            .map(|(k, n, c)| (k.as_str(), n.as_str(), c.clone()))
            .collect();
    rows.push((kind, name, class));
    classes(&rows)
}

/// The comparison's answer for the shared fixture: what each stored entry stands as against `base()`.
fn fixture_classes() -> Classes {
    let over = |f: &[&str]| Class::Override(f.iter().map(|s| (*s).to_owned()).collect());
    classes(&[
        ("upstream", "corp-dns", over(&["headers", "url"])),
        ("upstream", "quad", Class::Added),
        ("upstream", "with-ca", Class::Added),
        ("upstream", "program", Class::Added),
        ("upstream", "mine-only", Class::Added),
        ("upstream", "file-up", over(&["url"])),
        ("upstream", "file-hidden", Class::Hidden),
        ("upstream_group", "main", Class::Added),
        ("upstream_group", "file-group", Class::Same),
        ("list", "ads", Class::Added),
        ("list", "local-hosts", Class::Added),
        ("list", "inline", Class::Same),
        ("schedule", "bedtime", Class::Added),
        ("group", "kids", Class::Added),
        ("client", "living-room-tv", Class::Added),
        ("client", "file-tv", Class::Shadowed),
        ("record", "nas.home.arpa", Class::Added),
        ("record", "file.home.arpa", Class::Shadowed),
        ("forward", "corp.example", Class::Added),
        ("forward", "program.example", Class::Added),
        ("forward", "file.example", Class::Shadowed),
        ("rule", "r-active", Class::Added),
        ("rule", "r-forever", Class::Added),
        ("rule", "r-old", Class::Added),
        ("rule", "file-rule", Class::Shadowed),
        ("anomaly_mute", "tv-sweep", Class::Added),
        ("anomaly_mute", "old-mute", Class::Added),
    ])
}

fn differing_of(entries: &Entries, classes: &Classes) -> SettingsFile {
    build_in(
        &input(entries, &base(), &Kind::ALL),
        Mode::Differing(classes),
    )
}

fn differing() -> SettingsFile {
    differing_of(&stored(), &fixture_classes())
}

fn has_left(f: &SettingsFile, kind: &str, name: &str, reason: Reason) -> bool {
    f.telltale_settings
        .left_out
        .iter()
        .any(|l| l.kind == kind && l.name == name && l.reason == reason)
}

/// REQ: API-014, OPS-005 — an entry the files do not have is written; one that replaces the file's is
/// written and named as an override with the fields that differ; one equal to the file's is neither
/// written nor named.
#[test]
fn api_014_differing_writes_added_and_override_not_same() {
    let f = differing();
    let head = &f.telltale_settings;
    assert!(head.differing);
    let up: Vec<&str> = f.upstream.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(up, ["corp-dns", "file-up", "quad"], "{up:?}");
    // Equal to the file's: not written, not named anywhere.
    assert!(
        f.upstream_group
            .iter()
            .all(|g| g.name.as_str() != "file-group")
    );
    assert!(f.list.iter().all(|l| l.name.as_str() != "inline"));
    let named = |n: &str| head.left_out.iter().any(|l| l.name == n);
    assert!(!named("file-group") && !named("inline"), "{head:?}");
    // The overrides, with the field names that differ and nothing else.
    let o: Vec<(&str, &str, Vec<&str>)> = head
        .overrides
        .iter()
        .map(|o| {
            (
                o.kind.as_str(),
                o.name.as_str(),
                o.fields.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        o,
        [
            ("upstream", "corp-dns", vec!["headers", "url"]),
            ("upstream", "file-up", vec!["url"]),
        ]
    );
    // What the files do not have is written as in the plain export.
    assert_eq!(f.group.len(), 1);
    assert_eq!(f.client.len(), 1);
    assert_eq!(f.client[0].name.as_str(), "living-room-tv");
    assert_eq!(f.schedule.len(), 1);
    assert_eq!(f.record.len(), 2, "{:?}", f.record);
    assert_eq!(f.forward.len(), 1);
    assert_eq!(f.rule.len(), 2);
    assert_eq!(f.anomaly_mute.len(), 1);
}

/// REQ: API-014, OPS-005 — `hidden`, `shadowed` and `stale_hidden` are named with their own reason and
/// written nowhere; a device, a local name, a forward and a quick rule the files define are
/// `shadowed`, never overrides.
#[test]
fn api_014_differing_names_hidden_shadowed_and_stale_hidden() {
    let mut e = stored();
    e.upstreams.push(("ghost".into(), Ovr::Hidden));
    let c = with(&fixture_classes(), "upstream", "ghost", Class::StaleHidden);
    let f = differing_of(&e, &c);
    assert!(has_left(&f, "upstream", "file-hidden", Reason::Hidden));
    assert!(has_left(&f, "upstream", "ghost", Reason::StaleHidden));
    assert!(has_left(&f, "client", "file-tv", Reason::Shadowed));
    assert!(has_left(&f, "record", "file.home.arpa", Reason::Shadowed));
    assert!(has_left(&f, "forward", "file.example", Reason::Shadowed));
    assert!(has_left(&f, "rule", "file-rule", Reason::Shadowed));
    let written = render(&f).unwrap();
    for gone in [
        "file-tv",
        "file.home.arpa",
        "file.example",
        "file-rule",
        "ghost",
    ] {
        assert!(
            f.telltale_settings.overrides.iter().all(|o| o.name != gone),
            "{gone} is no override"
        );
        // Named in the header's `left_out`, never as a table of its own.
        assert!(f.client.iter().all(|c| c.name.as_str() != gone), "{gone}");
        assert!(f.upstream.iter().all(|u| u.name.as_str() != gone), "{gone}");
        assert!(f.record.iter().all(|r| r.name.as_str() != gone), "{gone}");
        assert!(
            f.forward.iter().all(|x| x.domain.as_str() != gone),
            "{gone}"
        );
        assert!(f.rule.iter().all(|r| r.id.as_str() != gone), "{gone}");
    }
    assert!(
        !written.contains("\n[[client]]\nname = \"file-tv\""),
        "{written}"
    );
}

/// REQ: API-014, OPS-005 — an entry that cannot be carried (a path, a program, this node alone, an
/// expired rule) is left out with the reason the plain export gives, and an override among them is
/// not named as one: it replaces nothing.
#[test]
fn api_014_differing_leaves_out_what_a_file_cannot_carry() {
    // An override that names a path: left out as `path`, so no replacement is promised.
    let c = with(
        &fixture_classes(),
        "upstream",
        "with-ca",
        Class::Override(vec!["tls_ca".into()]),
    );
    let f = differing_of(&stored(), &c);
    assert!(has_left(&f, "upstream", "with-ca", Reason::Path));
    assert!(has_left(&f, "upstream", "program", Reason::Plugin));
    assert!(has_left(&f, "upstream", "mine-only", Reason::NodeOnly));
    assert!(has_left(&f, "list", "local-hosts", Reason::Path));
    assert!(has_left(&f, "forward", "program.example", Reason::Plugin));
    assert!(has_left(&f, "rule", "r-old", Reason::Expired));
    assert!(has_left(&f, "anomaly_mute", "old-mute", Reason::Expired));
    assert!(
        f.telltale_settings
            .overrides
            .iter()
            .all(|o| o.name != "with-ca"),
        "{:?}",
        f.telltale_settings.overrides
    );
}

/// REQ: API-014, OPS-005 — credentials are never written (user part, header value, query value), the
/// marker is not either, and `values_removed` names the fields so each override's sentence can say
/// which of the file's values to keep.
#[test]
fn api_014_differing_never_holds_a_credential_and_says_what_to_keep() {
    let f = differing();
    let text = render(&f).unwrap();
    for secret in [
        "SECRET-QUERY",
        "SECRET-HEADER",
        "SECRET-PROXY",
        "SECRET-LIST",
        "SECRET-FWD",
        "SECRET-FWD2",
        "(hidden)",
    ] {
        assert!(!text.contains(secret), "{secret} is in the file:\n{text}");
    }
    let removed = &f.telltale_settings.values_removed;
    let corp = removed
        .iter()
        .find(|r| r.name == "corp-dns")
        .unwrap_or_else(|| panic!("{removed:?}"));
    assert!(corp.fields.iter().any(|x| x == "headers.Authorization"));
    // One sentence for each override, in the header's comments, naming what it replaces and what to keep.
    let said = override_sentences(&f);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said[0].contains("[[upstream]] name = \"corp-dns\" replaces your file's table"));
    assert!(said[0].contains("it differs in: headers, url"));
    assert!(
        said[0].contains("Keep YOUR values of") && said[0].contains("headers.Authorization"),
        "{}",
        said[0]
    );
    assert!(
        said[1].contains("No credential was taken out of it."),
        "{}",
        said[1]
    );
    for s in &said {
        assert!(
            text.contains(&format!("# - {s}\n")),
            "the sentence is in the file's comments: {s}"
        );
    }
}

/// REQ: API-014, OPS-005 — the file says what it is and what to do with it, and a name can't break out
/// of a comment or a sentence into a table.
#[test]
fn api_014_differing_text_is_safe_and_says_it_is_for_pasting() {
    let mut e = Entries::default();
    let evil = "x\n[[rule]]\nid = \"pwn\"\u{202e}";
    e.upstreams.push((evil.into(), Ovr::Hidden));
    e.upstreams.push((
        "quad".into(),
        Ovr::Set(t(json!({"name": "quad", "url": "tls://9.9.9.9"}))),
    ));
    let c = classes(&[
        ("upstream", evil, Class::Hidden),
        ("upstream", "quad", Class::Override(vec![evil.to_owned()])),
    ]);
    let f = differing_of(&e, &c);
    let text = render(&f).unwrap();
    assert!(text.starts_with("# TelltaleDNS: the settings stored on this node that DIFFER"));
    assert!(text.contains("PASTING INTO your config file"));
    assert!(text.contains("not a settings file to import"));
    assert!(text.contains("Delete the [telltale_settings] header"));
    assert!(text.contains("is not a table of telltale.toml"));
    // Every line before the first table is a comment; no table the name asked for exists.
    let table: toml::Table = text.parse().unwrap();
    assert!(!table.contains_key("rule"), "{text}");
    for line in text.lines().take_while(|l| !l.starts_with('[')) {
        assert!(line.starts_with('#'), "{line}");
    }
    let note = override_sentences(&f).join("\n");
    assert!(!note.contains('\n'), "{note}");
    assert!(!note.contains('\u{202e}'));
}

/// REQ: API-014, OPS-005 — an import refuses a `differing` file, whole; a plain file is not refused.
#[test]
fn api_014_importer_refuses_a_differing_file() {
    let text = render(&differing()).unwrap();
    let file = parse(&text).unwrap();
    assert!(file.telltale_settings.differing);
    let why = refuse_differing(&file).unwrap_err();
    assert!(why.contains("differing") && why.contains("not a settings file to import"));
    let plain = parse(&render(&build(&input(&stored(), &base(), &Kind::ALL))).unwrap()).unwrap();
    assert_eq!(refuse_differing(&plain), Ok(()));
}

/// The header an older reader has: without `differing` and `overrides`, and refusing a field it does
/// not know.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // read by the deserializer only
struct OldHeader {
    format: u32,
    created: String,
    from: String,
    kinds: Vec<String>,
    #[serde(default)]
    inherited_left_out: bool,
    #[serde(default)]
    left_out: Vec<LeftOut>,
    #[serde(default)]
    values_removed: Vec<ValuesRemoved>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct OldFile {
    telltale_settings: OldHeader,
}

/// REQ: API-014 — a reader that does not know `differing` fails closed on the file (the header keeps
/// `deny_unknown_fields`); the plain file is as before.
#[test]
fn api_014_an_older_reader_refuses_the_differing_header() {
    let text = render(&differing()).unwrap();
    let err = toml::from_str::<OldFile>(&text)
        .err()
        .map(|e| e.to_string());
    assert!(err.is_some_and(|e| e.contains("unknown field")), "{text}");
    let plain = render(&build(&input(&stored(), &base(), &Kind::ALL))).unwrap();
    assert!(toml::from_str::<OldFile>(&plain).is_ok());
    // The header's order: `differing` stays above every `[[telltale_settings.*]]` table, the line
    // reader of the web UI reads the header's own keys only.
    let at = |n: &str| text.find(n).unwrap_or(usize::MAX);
    assert!(
        at("\ndiffering = true") < at("\n[[telltale_settings."),
        "{text}"
    );
}

/// REQ: API-014 — an empty comparison writes a file with nothing in it, and a plain export is still
/// byte for byte what it was (the golden file stays as it is).
#[test]
fn api_014_differing_of_nothing_is_empty_and_plain_is_unchanged() {
    let none = Classes::default();
    let f = differing_of(&Entries::default(), &none);
    assert!(f.upstream.is_empty() && f.rule.is_empty());
    assert_eq!(f.telltale_settings.overrides.len(), 0);
    let plain = build(&input(&stored(), &Config::default(), &Kind::ALL));
    assert!(!plain.telltale_settings.differing);
    assert!(!render(&plain).unwrap().contains("differing"));
    let _ = NOW;
}

/// REQ: API-014, OPS-005 — the file of what differs is bounded as every settings file is: over the cap
/// it is an error that says to ask for fewer kinds, never a file cut short.
#[test]
fn api_014_differing_over_the_cap_is_an_error() {
    let mut e = Entries::default();
    let rules: Vec<String> = vec!["||a-rather-long-tracker.example^".repeat(30); 3000];
    e.lists.push((
        "big".into(),
        Ovr::Set(t(json!({"name": "big", "rules": rules}))),
    ));
    let c = classes(&[("list", "big", Class::Added)]);
    let f = build_in(&input(&e, &base(), &[Kind::List]), Mode::Differing(&c));
    let err = render(&f).unwrap_err();
    assert!(
        err.contains("more than") && err.contains("fewer kinds"),
        "{err}"
    );
}

/// REQ: API-014, OPS-005 — a stored entry the comparison has no row for is named as `invalid`, never
/// written on a guess.
#[test]
fn api_014_differing_names_an_entry_the_comparison_does_not_know() {
    let f = differing_of(&stored(), &Classes::default());
    assert_eq!(f.upstream.len(), 0);
    assert!(has_left(&f, "upstream", "quad", Reason::Invalid));
}

/// REQ: API-014, OPS-005 (ADR-313; review S1) — an entry the config file does not have is written
/// without the value and the person is told to SUPPLY it (there is nothing of the file's to keep);
/// "keep" is said only of an override of a file's table.
#[test]
fn api_014_differing_says_supply_for_an_added_entry_and_keep_for_an_override() {
    let f = differing();
    let text = render(&f).unwrap();
    let supply = supply_sentences(&f);
    assert_eq!(
        supply,
        [
            "[[list]] name = \"ads\" is new (your file has no such table) and was written without url: supply the value yourself.",
            "[[forward]] domain = \"corp.example\" is new (your file has no such table) and was written without servers[1]: supply the value yourself.",
        ]
    );
    for s in &supply {
        assert!(!s.contains("Keep") && !s.contains("keep"), "{s}");
        assert!(text.contains(&format!("# - {s}\n")), "{text}");
    }
    // The override of a file's table keeps the file's values, and is not asked to be supplied.
    let keep = override_sentences(&f);
    assert!(
        keep[0].contains("Keep YOUR values of") && !keep[0].contains("supply"),
        "{}",
        keep[0]
    );
    assert!(supply.iter().all(|s| !s.contains("corp-dns")));
    // The old wording, which told a person to keep values the file never had, is gone.
    assert!(!text.contains("keep your own values where the notes below say so"));
    // No entry without a removed value gets a sentence of either kind.
    assert!(supply.iter().all(|s| !s.contains("\"quad\"")));
}

/// REQ: API-014, OPS-005 (ADR-313; review S2, S4) — the file does not claim to hold no credential: it
/// says which values are left out, that a token in an address path and a DNS stamp are written (and
/// they are), that the file is to be reviewed before it goes into Git, and that a credential-only
/// difference reads as the same.
#[test]
fn api_014_differing_says_what_is_left_out_and_what_is_written() {
    let mut e = Entries::default();
    e.upstreams.push(set(
        "pathtok",
        json!({"name": "pathtok", "url": "https://dns.example/dns-query/PATH-TOKEN-77"}),
    ));
    e.upstreams.push(set(
        "stamp",
        json!({"name": "stamp", "url": "tls://10.0.0.8", "relay": "sdns://AgcAAAAAAAAABzEuMS4xLjE"}),
    ));
    let c = classes(&[
        ("upstream", "pathtok", Class::Added),
        ("upstream", "stamp", Class::Added),
    ]);
    let text = render(&differing_of(&e, &c)).unwrap();
    // What the file says it writes, it writes.
    assert!(text.contains("PATH-TOKEN-77"), "{text}");
    assert!(text.contains("sdns://AgcAAAAAAAAABzEuMS4xLjE"), "{text}");
    assert!(
        CREDENTIALS.contains("path")
            && CREDENTIALS.contains("sdns://")
            && CREDENTIALS.contains("ARE written"),
        "{CREDENTIALS}"
    );
    assert!(CREDENTIALS.contains("commit it to Git"));
    for words in [CREDENTIALS, SAME, HOW, FORWARD] {
        assert!(text.contains(&format!("# {words}\n")), "{words}");
    }
    assert!(SAME.contains("only in a credential") && SAME.contains("reads as the same"));
    // The over-claim of the first version is gone, in the file's notes and in the sentences.
    assert!(!text.contains("Credentials are never written"), "{text}");
    assert!(!text.contains("no credentials"), "{text}");
}

/// A stored upstream or list whose `carrier` field holds [`PROBE`], in the shapes the field takes.
const PROBE: &str = "PROBE-9f3c21";

fn carrier_row(kind: &str, carrier: &str) -> serde_json::Value {
    match (kind, carrier) {
        ("upstream", "url") => {
            json!({"name": "c", "url": format!("https://u:{PROBE}@h.example/p?k={PROBE}#{PROBE}")})
        }
        ("upstream", "proxy") => {
            json!({"name": "c", "url": "tls://10.0.0.9", "proxy": format!("socks5://u:{PROBE}@10.0.0.1:1080")})
        }
        ("upstream", "relay") => {
            json!({"name": "c", "url": "tls://10.0.0.9", "relay": format!("https://u:{PROBE}@relay.example:8443/x?k={PROBE}")})
        }
        ("upstream", "headers") => {
            json!({"name": "c", "url": "https://h.example/dns-query", "headers": {"X-Key": PROBE}})
        }
        ("upstream", "args") => json!({"name": "c", "url": "tls://10.0.0.9", "args": [PROBE]}),
        ("list", "url") => {
            json!({"name": "c", "url": format!("https://u:{PROBE}@lists.example/a.txt?t={PROBE}#{PROBE}")})
        }
        ("list", "mirrors") => {
            json!({"name": "c", "url": "https://lists.example/a.txt",
                "mirrors": [format!("https://u:{PROBE}@m.example/a.txt?t={PROBE}")]})
        }
        // A new field of an upstream or a list that holds a credential: the export has to take it out
        // (`strip_upstream`, `strip_list`) and a probe for it belongs here, or this fails.
        (kind, other) => panic!(
            "`{kind}.{other}` is a carrier of a credential (secret_fields) and the export of what differs has no probe for it: take it out in strip_upstream/strip_list and add it here"
        ),
    }
}

/// REQ: API-014, OPS-005, API-002 (ADR-313, ADR-261; review S5) — the export takes out every field
/// `secret_fields` calls a carrier of a credential, for an added entry and for an override alike
/// (proxy, relay and header values included). A field added to `UPSTREAM_CARRIERS` or
/// `LIST_CARRIERS` has no probe above and fails here until the export handles it.
#[test]
fn api_014_differing_takes_out_every_carrier_secret_fields_names() {
    let sets: [(&str, &[&str]); 2] = [
        ("upstream", &telltale_api::secret_fields::UPSTREAM_CARRIERS),
        ("list", &telltale_api::secret_fields::LIST_CARRIERS),
    ];
    for (kind, carriers) in sets {
        for carrier in carriers {
            for class in [Class::Added, Class::Override(vec![(*carrier).to_owned()])] {
                let mut e = Entries::default();
                let row = carrier_row(kind, carrier);
                if kind == "upstream" {
                    e.upstreams.push(set("c", row));
                } else {
                    e.lists.push(set("c", row));
                }
                let kind_enum = Kind::from_name(kind).unwrap();
                let c = classes(&[(kind, "c", class.clone())]);
                let f = build_in(
                    &input(&e, &Config::default(), &[kind_enum]),
                    Mode::Differing(&c),
                );
                let text = render(&f).unwrap();
                assert!(
                    !text.contains(PROBE),
                    "{kind}.{carrier} ({class:?}) is written with its credential:\n{text}"
                );
                if *carrier == "args" {
                    // Arguments of a program upstream: the entry is a plugin, written nowhere.
                    assert!(has_left(&f, "upstream", "c", Reason::Plugin), "{text}");
                } else {
                    // Written, and the field is named as one the credential was taken out of (the test
                    // is not vacuous: an entry left out whole would pass the check above).
                    assert_eq!(
                        f.upstream.len() + f.list.len(),
                        1,
                        "{kind}.{carrier}: {text}"
                    );
                    let said =
                        f.telltale_settings.values_removed.iter().any(|r| {
                            r.name == "c" && r.fields.iter().any(|x| x.starts_with(carrier))
                        });
                    assert!(said, "{kind}.{carrier} is not in values_removed: {text}");
                    // An override says to keep the file's value of that very field.
                    if matches!(class, Class::Override(_)) {
                        let keep = override_sentences(&f).join("\n");
                        assert!(
                            keep.contains("Keep YOUR values of") && keep.contains(*carrier),
                            "{keep}"
                        );
                    }
                }
            }
        }
    }
}
