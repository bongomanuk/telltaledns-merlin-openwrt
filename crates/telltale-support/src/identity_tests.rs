// REQ: OPS-011 (ADR-341) — the places a name or typed text is written, one by one.

use serde_json::json;

use super::*;
use crate::pseudo::Pseudonyms;

fn red(level: Level, known: &Known) -> Redactor {
    let mut r = Redactor::new(level, Pseudonyms::new([3; 32]));
    r.set_known(known).unwrap();
    r
}

fn package(level: Level, line: &str) -> String {
    let mut known = Known::new();
    learn_lines(&mut known, line);
    let mut r = red(level, &known);
    let named = redact_lines(&mut r, line);
    r.text(&named)
}

#[test]
fn ops_011_each_wording_loses_its_names_and_typed_text() {
    for (line, want) in [
        (
            "for 5 min (new disk (the red one)), by olga via attic",
            "for 5 min (<omitted>), by account-1 via node-1",
        ),
        (
            "to version 2.3 by token:puller (owner: olga): undo (again): now",
            "to version 2.3 by token:token-1 (owner: account-1): <omitted>",
        ),
        (
            "the cluster is pinned to version 2.3 since t by olga: a: b; configuration changes wait until it's unpinned",
            "the cluster is pinned to version 2.3 since t by account-1: <omitted>; configuration changes wait until it's unpinned",
        ),
        (
            "to version 2.3 by the guard: SERVFAIL rose",
            "to version 2.3 by the guard: <omitted>",
        ),
        (
            "WARN cluster: pinned to=(2, 3) by=olga reason=see by=nobody",
            "WARN cluster: pinned to=(2, 3) by=account-1 reason=<omitted>",
        ),
        (
            "INFO maintenance window ended by itself reason=the red disk",
            "INFO maintenance window ended by itself reason=<omitted>",
        ),
        (
            "INFO failover drill started (monthly (olga's)) id=1 until_ms=2",
            "INFO failover drill started (<omitted>) id=1 until_ms=2",
        ),
        // A line cut at the log's longest.
        (
            "WARN maintenance started (the red",
            "WARN maintenance started (<omitted>",
        ),
        (
            "removed from the cluster by admin",
            "removed from the cluster by account-1",
        ),
        (
            "rollout: version 4 to every node as 5 (promoted by olga)",
            "rollout: version 4 to every node as 5 (promoted by account-1)",
        ),
        (
            "INFO promoted to cluster primary through the API by=agent:bot (owner: olga) via claude",
            "INFO promoted to cluster primary through the API by=agent:token-1 (owner: account-1) via claude",
        ),
        (
            "INFO cluster configuration from Git: new commit commit=abc author=Olga Fern",
            "INFO cluster configuration from Git: new commit commit=abc author=account-1",
        ),
        (
            r#"INFO users only on this node users=["olga", "pat"]"#,
            r#"INFO users only on this node users=["account-1", "account-2"]"#,
        ),
        (
            "ERROR bootstrap admin `olga` not created",
            "ERROR bootstrap admin `account-1` not created",
        ),
        (
            r#"telltale_list_x{list="old-one"} 1"#,
            r#"telltale_list_x{list="list-1"} 1"#,
        ),
        ("WARN refused list=quick", "WARN refused list=quick"),
    ] {
        assert_eq!(package(Level::Strict, line), want);
        assert_eq!(package(Level::Off, line), line, "none shows real values");
    }
    // At `standard`, names go and typed text stays.
    assert_eq!(
        package(Level::Standard, "for 5 min (new disk), by olga"),
        "for 5 min (new disk), by account-1"
    );
}

#[test]
fn ops_011_a_view_loses_who_and_what_was_typed() {
    let view = json!({
        "maintenance": { "by": "olga", "reason": "red disk" },
        "rollout": {
            "pinned": { "by": "olga", "reason": "undo", "diff": [{ "value": "nas.home" }], "changes": ["record"] },
            "lastFailure": { "reason": "SERVFAIL rose" },
        },
        "source": { "author": "Olga Fern", "subject": "move the nas", "signedBy": null, "gitRef": "olga-branch", "path": "sites/fern.toml" },
        "reasons": [{ "code": "cluster_pinned", "params": { "by": "olga", "reason": "undo" } }],
    });
    let mut known = Known::new();
    learn_value(&mut known, &view);
    let mut strict = view.clone();
    redact_value(&mut red(Level::Strict, &known), &mut strict);
    let text = strict.to_string();
    for gone in ["olga", "Olga", "red disk", "undo", "nas", "fern"] {
        assert!(!text.contains(gone), "{gone} survived: {text}");
    }
    assert!(
        text.contains("SERVFAIL rose"),
        "the program's own words stay: {text}"
    );
    let mut off = view.clone();
    redact_value(&mut red(Level::Off, &known), &mut off);
    assert_eq!(off, view);
}

#[test]
fn ops_011_an_id_is_known_by_its_shape() {
    let out = package(Level::Strict, "from=0123456789abcdef at 1798783002000000");
    assert_eq!(out, "from=id-1 at 1798783002000000");
    assert_eq!(
        package(Level::Off, "from=0123456789abcdef"),
        "from=0123456789abcdef"
    );
}

/// `line` through a redactor that knows `names`, each as `cat`.
fn with_names(level: Level, cat: Category, names: &[&str], line: &str) -> String {
    let mut known = Known::new();
    for n in names {
        known.add(cat, n);
    }
    red(level, &known).text(line)
}

const KINDS_OF_NAME: [Category; 4] = [
    Category::Account,
    Category::Device,
    Category::Group,
    Category::Node,
];

// REQ: OPS-011 (ADR-341) — an address, a URL, a host, an e-mail address or a MAC address is
// redacted whole, and names are replaced in what stays readable.
#[test]
fn ops_011_an_address_is_redacted_whole() {
    for (name, line, gone) in [
        (
            "marguerite-ops",
            "proxy https://marguerite-ops:Zq9!pw@10.1.2.3:3128/x refused",
            &["Zq9!pw", "10.1.2.3"][..],
        ),
        (
            "marguerite-ops",
            "fetch https://files.corp-eta.com/marguerite-ops/PathSecretY8?k=QuerySecretY8 failed",
            &["PathSecretY8", "QuerySecretY8", "corp-eta"],
        ),
        (
            "marguerite-ops",
            "fetch https://marguerite-ops@files.corp-zeta.com/u/PathSecretZ9 failed",
            &["PathSecretZ9", "corp-zeta"],
        ),
        (
            "john",
            "cannot resolve john-smithfamily.net: timed out",
            &["smithfamily"],
        ),
        (
            "john",
            "fetch http://john.router-kappa.org/api failed",
            &["router-kappa"],
        ),
        (
            "marguerite-ops",
            "mail to john.marguerite-ops@corp-theta.com bounced",
            &["corp-theta", "john."],
        ),
        ("12", "client 192.168.77.12 refused", &["192.168.77"]),
        ("12", "peer 12.34.56.78 refused", &[".34.56.78"]),
        ("12", "device aa:bb:cc:dd:ee:12 moved", &["aa:bb:cc"]),
        ("12", "peer fd77:3456:789a::12 down", &["3456:789a"]),
        (
            "marguerite-ops",
            "read /home/pat/marguerite-ops/state failed",
            &["/home/pat/"],
        ),
        (
            "marguerite-ops",
            "see https://github.com/marguerite-ops/lists now",
            &[],
        ),
        (
            "Marsh's iPhone",
            "asked by Marsh's iPhone.lan today",
            &["Marsh", "iPhone"],
        ),
    ] {
        for cat in KINDS_OF_NAME {
            for level in [Level::Strict, Level::Standard] {
                let out = with_names(level, cat, &[name], line);
                for g in gone.iter().chain(std::iter::once(&name)) {
                    // A short number may be part of a pseudonym.
                    assert!(
                        g.len() < 3 || !out.contains(g),
                        "{cat:?} {name}: {g} survived in {out}"
                    );
                }
            }
            assert_eq!(with_names(Level::Off, cat, &[name], line), {
                red(Level::Off, &Known::new()).text(line)
            });
        }
    }
    // A name that is a MAC address's start doesn't leave its last byte.
    let out = with_names(
        Level::Strict,
        Category::Device,
        &["aa:bb:cc:dd:ee"],
        "device aa:bb:cc:dd:ee:77 moved",
    );
    assert!(!out.contains(":77"), "{out}");
    // A name that is all of a host but its port stays one name.
    assert_eq!(
        with_names(
            Level::Strict,
            Category::Device,
            &["nas.lan"],
            "to nas.lan:53."
        ),
        "to device-1:53."
    );
}

// REQ: OPS-011 (ADR-341) — a configured secret inside an address takes all of it.
#[test]
fn ops_011_an_address_that_holds_a_secret_is_removed_whole() {
    let mut known = Known::new();
    known.add_secret("SecretValue-991");
    let line = "post https://bot:SecretValue-991@collector.corp-iota.com/p failed";
    for level in [Level::Strict, Level::Standard] {
        assert_eq!(red(level, &known).text(line), "post <secret> failed");
    }
    assert!(
        red(Level::Off, &known)
            .text(line)
            .contains("@collector.corp-iota.com/p")
    );
}

/// `out` with every pseudonym (`device-3`) blanked: its letters are the package's, not the
/// line's.
fn unnamed(out: &str) -> String {
    const STEMS: &[&str] = &[
        "account-", "device-", "group-", "node-", "name-", "token-", "id-", "list-", "host-",
        "site-", "user-",
    ];
    let mut s = out.to_owned();
    for stem in STEMS {
        let mut from = 0;
        while let Some(i) = s[from..].find(stem).map(|i| from + i) {
            let tail = &s[i + stem.len()..];
            let digits = tail.len() - tail.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if digits > 0 {
                s.replace_range(i..i + stem.len() + digits, "~");
            }
            from = i + 1;
        }
    }
    s
}

// REQ: OPS-011 (ADR-341) — random lines, with and without known names.
#[test]
fn ops_011_random_lines_with_and_without_known_names() {
    const PARTS: &[&str] = &[
        "https://",
        "http://",
        "marguerite-ops",
        "Zq9!pw",
        "@",
        ":",
        "10.1.2.3",
        ":3128",
        "/",
        "files.corp-eta.com",
        "?k=",
        "QuerySecretY8",
        "john",
        "-smithfamily",
        ".net",
        "192.168.77.",
        "12",
        ".34.56.78",
        "aa:bb:cc:dd:ee:",
        "fd77:3456::",
        "/home/",
        " ",
        " ",
        " ",
        "=",
        ",",
        "(",
        ")",
        "\"",
        "'",
        "-----BEGIN KEY-----",
        "-----END KEY-----",
        "0123456789abcdef",
        "abcdefgh0123456789ABCDEFGH",
        "nas.lan",
        ".log",
        "github.com",
        ".",
        "-",
        "_",
        "[",
        "]",
        "Olga Marsh",
        "kappa",
        "router-",
        " by=",
        " reason=",
        " user=",
        "alert rule=r subject=",
        "|",
    ];
    const NAMES: &[&str] = &[
        "marguerite-ops",
        "marguerite",
        "ops",
        "john",
        "12",
        "nas",
        "nas.lan",
        "kappa",
        "Olga Marsh",
        "Marsh",
        "corp-eta",
        "files",
        "com",
        "net",
        "lan",
        "smithfamily",
        "eta.com",
        "10.1",
        "168",
        "bb:cc",
        "john-smith",
        "github",
        "KEY",
        "0123456789abcdef",
        "log",
        "pw@10",
        "ops:Zq9",
        "Marsh https",
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x % n as u64).unwrap_or(0)
    };
    let count = |hay: &str, needle: &str| {
        (0..hay.len())
            .filter(|i| hay.is_char_boundary(*i) && hay[*i..].starts_with(needle))
            .count()
    };
    for round in 0..30_000 {
        let n = 2 + next(10);
        let line: String = (0..n).map(|_| PARTS[next(PARTS.len())]).collect();
        let names: Vec<(&str, Category)> = (0..1 + next(4))
            .map(|_| (NAMES[next(NAMES.len())], KINDS_OF_NAME[next(4)]))
            .collect();
        let level = [Level::Strict, Level::Standard][round % 2];
        let mut known = Known::new();
        names.iter().for_each(|(n, c)| known.add(*c, n));
        let without = unnamed(&red(level, &Known::new()).text(&line));
        let with = unnamed(&red(level, &known).text(&line));
        // And through the wording rules first, as a log line goes.
        learn_lines(&mut known, &line);
        let mut r = red(level, &known);
        let named = redact_lines(&mut r, &line);
        let piped = unnamed(&r.text(&named));
        let chars: Vec<char> = line.chars().collect();
        for w in chars.windows(6) {
            let w: String = w.iter().collect();
            let was = count(&without, &w);
            for out in [&with, &piped] {
                assert!(
                    count(out, &w) <= was,
                    "{w:?} is left more often with names {names:?}\n line {line:?}\n none {without:?}\n with {out:?}"
                );
            }
        }
    }
}

// REQ: OPS-011 (ADR-341) — who did something is read whole, parentheses included.
#[test]
fn ops_011_an_actor_may_hold_parentheses() {
    for line in [
        "to version 2.3 by Olga Marsh (IT): SECRETREASON",
        "to version 2.3 by olga via default (1a2b3c4d): SECRETREASON because of the Fernsbys",
        "the cluster is pinned to version 2.3 since t by Olga Marsh (IT): SECRETREASON; configuration changes wait until it's unpinned",
        "the cluster is pinned to version 2.3 since t by olga via default (1a2b3c4d): SECRETREASON; configuration changes wait until it's unpinned",
        "to version 2.3 by token:puller (owner: Olga Marsh (IT)) via attic (1a2b3c4d): SECRETREASON",
        "to version 2.3 by Olga Marsh (IT: SECRETREASON",
        "to version 2.3 by Olga Marsh) IT: SECRETREASON",
        "for 5 min (SECRETREASON), by olga via default (1a2b3c4d)",
        "version 3 to every node as 4 (promoted by olga via default (1a2b3c4d))",
    ] {
        let out = package(Level::Strict, line);
        for gone in [
            "SECRETREASON",
            "Fernsby",
            "Marsh",
            "olga",
            "1a2b3c4d",
            "puller",
        ] {
            assert!(!out.contains(gone), "{gone} survived in {out} from {line}");
        }
    }
}

// REQ: OPS-011 (ADR-341) — an alert's subject and the node that asked for a handover.
#[test]
fn ops_011_an_alert_subject_and_a_handover_lose_their_names() {
    let t = "2026-11-16T04:56:32.000Z  INFO alert rule=stale subject=";
    for (subject, gone) in [
        ("removed-list-rv", "removed-list-rv"),
        ("bobs-old-phone", "bobs-old-phone"),
        ("removed-node-rv|udp://127.0.0.1:53", "removed-node-rv"),
        ("removed-node-rv (9f3a1c7d)", "removed-node-rv"),
        (
            "rate_spike|bobs-old-phone|wpad|1798783002",
            "bobs-old-phone",
        ),
    ] {
        let line = format!("{t}{subject} firing=false");
        let out = package(Level::Strict, &line);
        assert!(!out.contains(gone), "{gone} survived in {out}");
        assert!(out.ends_with(" firing=false"), "{out}");
        assert_eq!(package(Level::Off, &line), line);
    }
    // A configured list, and the program's own words, stay.
    let mut known = Known::new();
    known.current_list("kept-list");
    for subject in ["kept-list", "this node", "cluster", "servfail", "0.16.0"] {
        let line = format!("{t}{subject} firing=true");
        learn_lines(&mut known, &line);
        let mut r = red(Level::Strict, &known);
        let named = redact_lines(&mut r, &line);
        assert_eq!(r.text(&named), line);
    }
    let line = "cellar-gone-rv (Git-managed) asked this emergency primary to hand over: it stops renewing its lease so that node is elected";
    let out = package(Level::Strict, line);
    assert!(!out.contains("cellar-gone-rv"), "{out}");
}

// REQ: OPS-011 (CLU-005, ADR-341) — stored settings a newer primary replaced are named in an
// event, a log line and the command's answer; a device or record that is gone is named nowhere.
#[test]
fn ops_011_set_aside_settings_lose_their_names() {
    let gone = [
        "bobs-old-phone",
        "Bobs Phone, upstairs",
        "old-printer",
        "kids-gone",
    ];
    let lines = [
        "version 3.50 replaced 4 setting(s) saved on this node: client bobs-old-phone, client Bobs Phone, upstairs, record old-printer, group kids-gone",
        "2026-11-16T04:56:32.000Z  WARN cluster: settings saved on this node while it was primary are set aside: a newer primary's version replaced them (`telltale cluster set-aside` lists them) epoch=3 seq=50 count=2 entries=client bobs-old-phone, record old-printer, and 3 more",
        "Set aside client `bobs-old-phone`, saved on this node and replaced by version 3.50 (see `telltale cluster set-aside`).",
        "Set aside record `old-printer`, saved on this node and replaced by version 3.50 (see `telltale cluster set-aside`).",
    ];
    for line in lines {
        let out = package(Level::Strict, line);
        for g in gone {
            assert!(!out.contains(g), "{g} survived in {out}");
        }
        assert_eq!(package(Level::Off, line), line);
    }
    // A removed device is known from then on, wherever else it is written.
    let out = package(
        Level::Strict,
        &format!("{}\nWARN bobs-old-phone asked again", lines[2]),
    );
    assert!(!out.contains("bobs-old-phone"), "{out}");
}

// REQ: OPS-011 (ADR-341) — an account named like a word of the product's doesn't rewrite its
// text, and a number or a two-letter sign-in subject isn't searched for everywhere.
#[test]
fn ops_011_an_account_named_like_a_product_word_rewrites_nothing() {
    let mut known = Known::new();
    for n in [
        "cluster", "queries", "primary", "replica", "witness", "cache", "upstream", "health",
        "error", "kind", "ready", "12", "7001", "qx",
    ] {
        learn_account(&mut known, n);
        learn_token(&mut known, n);
    }
    let text = "the cluster's primary and replica: queries, cache, upstream and health ready; kind error at 12:00, 7001 qx witness";
    assert_eq!(red(Level::Strict, &known).text(text), text);
    // Where a line says it is a name, it still goes.
    let out = package(Level::Strict, "WARN denied user=primary");
    assert_eq!(out, "WARN denied user=account-1");
}
