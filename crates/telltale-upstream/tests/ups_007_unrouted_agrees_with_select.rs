//! REQ: UPS-007, OBS-015 (ADR-273) — `Router::unrouted_has_upstream` says what `Router::select`
//! does: over every set of up to three route kinds (suffix none, the root, one name, a name and
//! its parent, two names; query type none or A; client group none or `kids`; and a client group's
//! own upstream group), with and without `default`, "true" means a group answers every probe
//! (names, query types, client groups) and "false" means some probe has none. No clock, no random.

#![allow(clippy::unwrap_used)]

use telltale_proto::{NameBuf, rtype};
use telltale_upstream::{Question, Router};

/// One kind of route: a label for the failure message and its TOML (empty for the client group
/// `teens` that sends its queries to its own upstream group, which `router_of` adds).
struct Kind {
    label: String,
    toml: String,
}

fn kinds() -> Vec<Kind> {
    let suffixes: [(&str, &[&str]); 6] = [
        ("any", &[]),
        ("root", &["."]),
        ("corp", &["corp.example"]),
        ("example", &["example"]),
        ("root+corp", &[".", "corp.example"]),
        ("corp+example", &["corp.example", "example"]),
    ];
    let mut out = Vec::new();
    for (suffix, names) in suffixes {
        for qtype in [false, true] {
            for client in [false, true] {
                if names.is_empty() && !qtype && !client {
                    continue; // a route needs one of the three
                }
                let mut lines = vec!["[[route]]".to_owned()];
                if !names.is_empty() {
                    let list: Vec<String> = names.iter().map(|s| format!("\"{s}\"")).collect();
                    lines.push(format!("match_suffix = [{}]", list.join(", ")));
                }
                if qtype {
                    lines.push("match_qtype = [\"A\"]".to_owned());
                }
                if client {
                    lines.push("match_group = [\"kids\"]".to_owned());
                }
                lines.push("upstream_group = \"other\"".to_owned());
                let toml = lines.join("\n") + "\n";
                let label = format!("{suffix}/qtype={qtype}/client={client}");
                out.push(Kind { label, toml });
            }
        }
    }
    out.push(Kind {
        label: "teens-own-upstream-group".into(),
        toml: String::new(),
    });
    out
}

fn router_of(default: bool, picked: &[&Kind]) -> (Router, String) {
    let mut toml = String::from(
        "[[upstream]]\nname = \"a\"\nurl = \"udp://192.0.2.1:53\"\n\
         [[upstream_group]]\nname = \"other\"\nmembers = [\"a\"]\n\
         [[group]]\nname = \"kids\"\n[[group]]\nname = \"teens\"\n",
    );
    if picked.iter().any(|k| k.toml.is_empty()) {
        toml += "upstreams = \"other\"\n";
    }
    if default {
        toml += "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\n";
    }
    for k in picked {
        toml += &k.toml;
    }
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config;
    let labels: Vec<&str> = picked.iter().map(|k| k.label.as_str()).collect();
    let label = format!("default={default} {}", labels.join(" | "));
    (Router::from_config(&cfg).unwrap(), label)
}

fn question(name: &str, qtype: u16) -> Question {
    Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    }
}

#[test]
fn ups_007_unrouted_has_upstream_agrees_with_select() {
    let kinds = kinds();
    let names = ["a.b", "corp.example", "x.corp.example", "example", "."];
    let qtypes = [rtype::A, rtype::AAAA, rtype::TXT];
    let clients: [&[&str]; 5] = [&[], &["kids"], &["teens"], &["kids", "teens"], &["other"]];

    let mut sets: Vec<Vec<&Kind>> = vec![vec![]];
    for (i, a) in kinds.iter().enumerate() {
        sets.push(vec![a]);
        for (j, b) in kinds.iter().enumerate().skip(i + 1) {
            sets.push(vec![a, b]);
            sets.extend(kinds.iter().skip(j + 1).map(|c| vec![a, b, c]));
        }
    }

    let (mut said_true, mut said_false) = (0_usize, 0_usize);
    let mut disagreements: Vec<String> = Vec::new();
    for default in [false, true] {
        for set in &sets {
            let (router, label) = router_of(default, set);
            let (mut every_probe, mut some_probe_without) = (true, false);
            for name in names {
                for qtype in qtypes {
                    for groups in clients {
                        let found = router.select(&question(name, qtype), groups).is_some();
                        every_probe &= found;
                        some_probe_without |= !found;
                    }
                }
            }
            let says = router.unrouted_has_upstream();
            if says {
                said_true += 1;
            } else {
                said_false += 1;
            }
            if says && !every_probe {
                disagreements.push(format!("says true, a probe has no group: {label}"));
            }
            if !says && !some_probe_without {
                disagreements.push(format!("says false, every probe has a group: {label}"));
            }
        }
    }
    assert!(
        said_true > 0 && said_false > 0,
        "both answers occur ({said_true} true, {said_false} false)"
    );
    let shown: Vec<_> = disagreements.iter().take(10).collect();
    assert!(
        disagreements.is_empty(),
        "{} of {} route sets: {shown:?}",
        disagreements.len(),
        said_true + said_false
    );
}
