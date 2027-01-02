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

/// What the random lines are made of, and the names tried on them.
const PARTS: &[&str] = &[
    "list ",
    "list=",
    "lists=",
    ", ",
    "aa",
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
    "10",
    "aa",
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

// REQ: OPS-011 (ADR-341) — random lines, with and without known names. The seed is fixed, and
// CI runs 5,000 rounds (about 20 s in a debug build). For more, after a change to the redactor's
// passes, say how many: `RANDOM_LINES_ROUNDS=30000 cargo test -p telltale-support random_lines`.
#[test]
fn ops_011_random_lines_with_and_without_known_names() {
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
    let rounds = std::env::var("RANDOM_LINES_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);
    for round in 0..rounds {
        let n = 2 + next(10);
        let line: String = (0..n).map(|_| PARTS[next(PARTS.len())]).collect();
        let names: Vec<(&str, Category)> = (0..=next(4))
            .map(|_| (NAMES[next(NAMES.len())], KINDS_OF_NAME[next(4)]))
            .collect();
        let level = [Level::Strict, Level::Standard][round % 2];
        let mut known = Known::new();
        // Some of them as configured lists, which the list wordings look for.
        for (n, c) in &names {
            if next(4) == 0 {
                known.current_list(n);
            } else {
                known.add(*c, n);
            }
        }
        let without = unnamed(&red(level, &Known::new()).text(&line));
        let with = unnamed(&red(level, &known).text(&line));
        // And through the wording rules first, as a log line goes.
        learn_lines(&mut known, &line);
        let mut r = red(level, &known);
        let lined = redact_lines(&mut r, &line);
        let piped = unnamed(&r.text(&lined));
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
    // A configured list (below `strict`), and the program's own words, stay.
    let mut known = Known::new();
    known.current_list("kept-list");
    let line = format!("{t}kept-list firing=true");
    let mut r = red(Level::Standard, &known);
    assert_eq!(redact_lines(&mut r, &line), line);
    let mut r = red(Level::Strict, &known);
    assert_eq!(
        redact_lines(&mut r, &line),
        format!("{t}list-1 firing=true")
    );
    for subject in ["this node", "cluster", "servfail", "0.16.0"] {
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

// REQ: OPS-011 (ADR-341) — the fields and wordings that name a list, as health reasons, the lists
// view, and the metrics have them. `standard` names the configured ones.
#[test]
fn ops_011_fields_and_metrics_name_no_list_at_strict() {
    let mut known = Known::new();
    for list in ["zorblat-deny", "ads", "doh", "list-7"] {
        known.current_list(list);
    }
    known.shown("doh");
    let view = serde_json::json!({
        "rows": [
            { "name": "zorblat-deny", "regexSkipped": 0, "source": "inline" },
            { "name": "ads", "regexSkipped": 0, "overlap": [{ "list": "zorblat-deny" }] },
            { "name": "doh", "regexSkipped": 0 },
        ],
        "reasons": [
            { "code": "list_failing", "summary": "list ads fails to update: gone",
              "params": { "list": "ads" } },
            { "code": "filter_waiting_for_lists", "params": { "lists": "ads, doh and 2 more" } },
        ],
        "groups": [{ "name": "corner", "lists": ["ads", "list-7"] }],
        "upstreams": [{ "name": "doh" }],
    });
    let metrics = "telltale_list_entries{list=\"ads\"} 1\ntelltale_blocked_total{group=\"g\",list=\"doh\"} 2\ntelltale_blocked_total{group=\"g\",list=\"quick\"} 3\n";

    learn_value(&mut known, &view);
    let mut r = red(Level::Strict, &known);
    let mut strict = view.clone();
    redact_value(&mut r, &mut strict);
    let text = r.text(&strict.to_string());
    let lines = redact_lines(&mut r, metrics);
    let lines = r.text(&lines);
    let all = format!("{text}\n{lines}");
    for gone in ["zorblat", "\"ads\"", "ads fails", "list-7\"]"] {
        assert!(!all.contains(gone), "{gone} survived:\n{all}");
    }
    let rows: Value = serde_json::from_str(&text).unwrap();
    let ads = rows["rows"][1]["name"].as_str().unwrap();
    assert!(ads.starts_with("list-"), "{all}");
    assert_eq!(rows["reasons"][0]["params"]["list"], ads);
    assert_eq!(rows["groups"][0]["lists"][0], ads);
    assert!(all.contains(&format!("list {ads} fails")), "{all}");
    assert!(
        all.contains(&format!("list_entries{{list=\"{ads}\"}}")),
        "{all}"
    );
    // An upstream of the same name as a list is shown as an upstream, and not as the list.
    assert_eq!(rows["upstreams"][0]["name"], "doh");
    let doh = rows["rows"][2]["name"].as_str().unwrap();
    assert!(doh.starts_with("list-"), "{all}");
    assert!(all.contains(&format!("list=\"{doh}\"}} 2")), "{all}");
    assert!(all.contains("list=\"quick\"} 3"), "{all}");

    let mut r = red(Level::Standard, &known);
    let mut standard = view.clone();
    redact_value(&mut r, &mut standard);
    assert_eq!(r.text(&standard.to_string()), view.to_string());
    assert_eq!(redact_lines(&mut r, metrics), metrics);
}

// REQ: OPS-011 (ADR-341) — a wording takes a whole shape, or leaves it to the shape's own pass.
#[test]
fn ops_011_a_wording_takes_no_part_of_a_shape() {
    for line in [
        "WARN user=.34.56.78-----BEGIN KEY-----/home/ MIIEbodyrv",
        "WARN reason=-----BEGIN KEY----- MIIEbodyrv",
        "WARN user=x-----BEGIN KEY-----\nMIIEbodyrv\n-----END KEY----- done",
        "WARN maintenance started reason=-----BEGIN KEY-----\nMIIEbodyrv",
    ] {
        for level in [Level::Strict, Level::Standard] {
            let out = package(level, line);
            assert!(!out.contains("MIIEbodyrv"), "{level:?} {line:?}: {out}");
        }
    }
    // A list named like the start of an address leaves the address whole.
    let mut known = Known::new();
    known.current_list("10");
    known.current_list("aa");
    let mut r = red(Level::Strict, &known);
    for (line, gone) in [
        ("list 10.1.2.3 refused", ".1.2.3"),
        ("list aa:bb:cc:dd:ee:ff seen", ":dd:ee:ff"),
    ] {
        let lined = redact_lines(&mut r, line);
        let out = r.text(&lined);
        assert!(!out.contains(gone), "{out}");
    }
}

// REQ: OPS-011 (ADR-341) — a replaced name leaves the rest of the text as it was.
#[test]
fn ops_011_a_replaced_name_leaves_the_rest_as_it_was() {
    for (line, name, never) in [
        (
            "aa:bb:cc:dd:ee:aa'files.corp-eta.com.: github.com",
            "eta.com",
            ".com.:",
        ),
        ("NASgithub.com ssh://_.:'kappa, ", "com", ".:'kap"),
    ] {
        for level in [Level::Strict, Level::Standard] {
            let out = with_names(level, Category::Device, &[name], line);
            assert!(!out.contains(never), "{level:?}: {out}");
        }
    }
}

// REQ: OPS-011, CLU-005 (ADR-341) — why something failed: at `strict` what it quotes and the
// files it names go, the program's words around it and a setting's name stay.
#[test]
fn ops_011_a_cause_loses_what_it_quotes_and_the_files_it_names() {
    for (line, want) in [
        (
            r#"WARN cluster: version 7: the new version is in use, but settings saved on this node couldn't be set aside: invalid type: string "zed \" value", expected u32; trying again in 4 s seq=7"#,
            r#"WARN cluster: version 7: the new version is in use, but settings saved on this node couldn't be set aside: invalid type: string "<omitted>", expected u32; trying again in 4 s seq=7"#,
        ),
        (
            "WARN cluster configuration not applied (will retry): group `zed`: unknown field `newer_key` seq=7",
            "WARN cluster configuration not applied (will retry): group `<omitted>`: unknown field `newer_key` seq=7",
        ),
        (
            "WARN cluster: removals recorded before joining couldn't be cleared: unable to open database file: /srv/zed/state.db",
            "WARN cluster: removals recorded before joining couldn't be cleared: unable to open database file: <omitted>",
        ),
        (
            "WARN cluster: couldn't take over from the emergency primary: not promoted: what this node stored couldn't be checked against the version it last applied (/srv/zed: denied). Make sure there is free disk space, then `telltale backup restore`",
            "WARN cluster: couldn't take over from the emergency primary: not promoted: what this node stored couldn't be checked against the version it last applied (<omitted>: denied). Make sure there is free disk space, then `telltale backup restore`",
        ),
        (
            "version 7: shared configuration: invalid value: \"zed\"",
            "version 7: shared configuration: invalid value: \"<omitted>\"",
        ),
        // A quote a cut line left open.
        (
            "Last sync failed: rollout state: path=/srv/zed/x (os error 2) for `zed",
            "Last sync failed: rollout state: path=<omitted> (os error 2) for `<omitted>",
        ),
        // A URL is left to its own pass.
        (
            "Last sync failed: error sending request for url (https://192.0.2.1/x)",
            "Last sync failed: error sending request for url (https://192.0.2.1/x)",
        ),
    ] {
        let known = Known::new();
        let mut r = red(Level::Strict, &known);
        assert_eq!(redact_lines(&mut r, line), want);
        for level in [Level::Standard, Level::Off] {
            let mut r = red(level, &known);
            assert_eq!(redact_lines(&mut r, line), line);
        }
    }
}

// REQ: OPS-011, CLU-005, CLU-008 (ADR-341) — the same where a view holds the error alone.
#[test]
fn ops_011_a_view_of_a_sync_error_loses_what_it_quotes() {
    let mut v = json!({
        "syncError": "invalid type: string \"zed\", expected u32",
        "sync": {
            "code": "sync_failing",
            "summary": "configuration not applied: no such file: /srv/zed/x",
            "params": { "error": "no such file: /srv/zed/x" }
        }
    });
    let mut r = red(Level::Strict, &Known::new());
    redact_value(&mut r, &mut v);
    assert_eq!(
        v["syncError"],
        "invalid type: string \"<omitted>\", expected u32"
    );
    assert_eq!(v["sync"]["params"]["error"], "no such file: <omitted>");
    assert_eq!(
        v["sync"]["summary"],
        "configuration not applied: no such file: <omitted>"
    );
}

// REQ: OPS-011, CLU-005 (ADR-338, ADR-341) — what a stored entry that is no longer in effect
// names is searched for; ordinary words, and names that are configured and shown, are not.
#[test]
fn ops_011_a_stored_entry_names_what_the_configuration_would() {
    let mut known = Known::new();
    known.current_list("kept-list");
    known.shown("kept-upstream");
    for (kind, name, body) in [
        (
            "client",
            "Vx-Tablet",
            json!({"match": ["192.0.2.7", "id:vx-pocket"]}),
        ),
        ("group", "vx-grandkids", json!({"hidden": true})),
        ("list", "vx-old-list", json!({"hidden": true})),
        ("list", "kept-list", json!({"name": "kept-list"})),
        (
            "upstream",
            "vx-old-resolver",
            json!({"headers": {"x-key": "vx-header-secret"}}),
        ),
        (
            "upstream",
            "kept-upstream",
            json!({"name": "kept-upstream"}),
        ),
        (
            "record",
            "vx-attic-box",
            json!([{"type": "A", "value": "192.0.2.8"}]),
        ),
        ("forward", "lan", json!({"servers": ["192.0.2.9"]})),
        ("schedule", "status", json!({"name": "status"})),
        ("rule", "vx-rule-id", json!({"devices": ["vx-phone"]})),
        (
            "kubernetes_map",
            "vx-media/deploy/vx-player",
            json!({"hidden": true}),
        ),
        ("ratelimit", "default", json!({"queries": 5})),
        ("drill", "default", json!({"clients": ["vx-drill-probe"]})),
    ] {
        crate::classify::learn_stored(&mut known, kind, name, &body);
    }
    let line = "Vx-Tablet vx-pocket vx-grandkids vx-old-list vx-old-resolver vx-header-secret \
                vx-attic-box vx-phone vx-media vx-player vx-drill-probe";
    let stays = "kept-list kept-upstream lan status default vx-rule-id queries";
    let mut r = red(Level::Standard, &known);
    let out = r.text(&format!("{line} | {stays}"));
    let (hidden, shown) = out.split_once(" | ").unwrap();
    assert!(!hidden.to_lowercase().contains("vx-"), "{hidden}");
    assert_eq!(shown, stays);
}

/// What a configuration that doesn't load says, as the program logs it.
fn config_errors(toml: &str) -> Vec<String> {
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .expect_err("the configuration is refused")
        .iter()
        .map(|e| format!("ERROR config: {e}"))
        .collect()
}

// REQ: OPS-011 (ADR-341) — a configuration error names what the node may not have: a list, a
// group, a device, a network rule. The real messages, at `strict`.
#[test]
fn ops_011_the_names_a_configuration_error_quotes_are_hidden() {
    let errors = config_errors(
        r#"
[[list]]
name = "vx-twice-list"
rules = ["a.example.com"]
[[list]]
name = "vx-twice-list"
rules = ["b.example.com"]
[[group]]
name = "default"
lists = ["vx-gone-list"]
[[group]]
name = "vx-twice-group"
[[group]]
name = "vx-twice-group"
[[schedule]]
name = "bedtime"
action = "enable_lists"
lists = ["vx-night-list"]
[[schedule.window]]
days = ["mon"]
start = "21:00"
end = "07:00"
[[client]]
name = "vx-twice-device"
match = ["192.0.2.7", "vx-not-an-address", "id:vx_bad_id"]
groups = ["vx-gone-group"]
[[client]]
name = "vx-twice-device"
match = ["192.0.2.8"]
[[rule]]
id = "r1"
action = "block"
domain = "a.example.com"
devices = ["vx-gone-device"]
"#,
    );
    let all = errors.join("\n");
    let names = [
        "vx-twice-list",
        "vx-gone-list",
        "vx-night-list",
        "vx-twice-group",
        "vx-gone-group",
        "vx-twice-device",
        "vx-not-an-address",
        "vx_bad_id",
        "vx-gone-device",
    ];
    for name in names {
        assert!(all.contains(name), "{name} is in no error:\n{all}");
    }
    let mut known = Known::new();
    learn_lines(&mut known, &all);
    let mut r = red(Level::Strict, &known);
    let lines = redact_lines(&mut r, &all);
    let out = r.text(&lines);
    for name in names {
        assert!(!out.contains(name), "{name} is shown:\n{out}");
    }
    assert!(out.contains("unknown list `list-"), "{out}");
    assert!(out.contains("no list `list-"), "{out}");
    assert!(out.contains("unknown group `group-"), "{out}");
}

// REQ: OPS-011 (ADR-341) — the wordings those messages don't come out of above.
#[test]
fn ops_011_each_wording_that_quotes_a_name_hides_it() {
    for (line, name) in [
        ("ERROR config: x: no group `vx-one` is configured", "vx-one"),
        (
            "ERROR config: group[1].networks[0]: 192.0.2.0/24 is already a network of group `vx-two`",
            "vx-two",
        ),
        (
            "ERROR config: site `vx-attic` is already the default of group `vx-three`",
            "vx-attic",
        ),
        (
            "ERROR config: group[1]: `vx-four` is a site default, a `[[client]]` is named",
            "vx-four",
        ),
        (
            "ERROR config: x: `tablet` is claimed by group `vx-five` too",
            "vx-five",
        ),
        (
            "ERROR config: client[1].match[0]: `id:vx-six` already identifies client[0]",
            "vx-six",
        ),
        (
            "ERROR config: group[1].nodes[0]: `site:vx-seven` isn't a selector: use `site:<name>`",
            "vx-seven",
        ),
        (
            "ERROR config: kubernetes.map[1]: a second rule for `vx-media/deploy/vx-player`",
            "vx-media",
        ),
        (
            "WARN config: add a [[route]] with match_group = [\"vx eight\"], match_qtype = [\"PTR\"]",
            "vx eight",
        ),
    ] {
        let mut known = Known::new();
        learn_lines(&mut known, line);
        let mut r = red(Level::Strict, &known);
        let lines = redact_lines(&mut r, line);
        let out = r.text(&lines);
        assert!(!out.contains(name), "{name} is shown: {out}");
        assert!(!out.contains("vx-player"), "{out}");
    }
}

// REQ: OPS-011 (ADR-341) — the same where a rollout or a sync says why it failed, and a list
// named there is hidden wherever else it is written, at `standard` too.
#[test]
fn ops_011_a_list_a_failure_names_is_hidden_everywhere() {
    let view = json!({
        "lastFailure": { "reason": "canary couldn't apply the version: group[0].lists[1]: unknown list `vx-gone-list`" },
        "note": "vx-gone-list again",
    });
    for level in [Level::Strict, Level::Standard] {
        let mut known = Known::new();
        learn_value(&mut known, &view);
        let mut r = red(level, &known);
        let mut v = view.clone();
        redact_value(&mut r, &mut v);
        let out = r.text(&v.to_string());
        assert!(!out.contains("vx-gone-list"), "{out}");
        assert!(out.contains("unknown list `"), "{out}");
    }
}

// REQ: OPS-011 (ADR-341) — a list's addresses in the lists view, as in the configuration view.
#[test]
fn ops_011_the_lists_view_writes_no_path_of_an_address() {
    let view = json!([{
        "name": "vx-list", "regexSkipped": 0,
        "source": "https://lists.invalid/users/smithfamily/kids.txt",
        "mirrors": ["https://mirror.invalid/smithfamily/dns/kids.txt", "http://192.0.2.9:8080/smithfamily"],
        "error": "error sending request for url (https://lists.invalid/users/smithfamily/kids.txt): timed out",
        "servedFrom": { "addressError": "GET https://lists.invalid/smithfamily/kids.txt?key=smithfamily: 404" },
    }]);
    let mut known = Known::new();
    known.current_list("vx-list");
    let mut r = red(Level::Strict, &known);
    let mut strict = view.clone();
    redact_value(&mut r, &mut strict);
    let out = r.text(&strict.to_string());
    for gone in ["smithfamily", "kids", "lists.invalid", "mirror.invalid"] {
        assert!(!out.contains(gone), "{gone} is shown: {out}");
    }
    assert!(out.contains("/<path>"), "{out}");
    assert!(out.contains("timed out") && out.contains(": 404"), "{out}");
    // At `standard` the words of a path stay, as elsewhere.
    let mut r = red(Level::Standard, &known);
    let mut standard = view.clone();
    redact_value(&mut r, &mut standard);
    assert!(r.text(&standard.to_string()).contains("smithfamily"));
}

// REQ: OPS-011 (ADR-341) — a blocked service's list, and the label for past the pair cap, are
// not the user's lists.
#[test]
fn ops_011_a_service_id_and_the_overflow_label_are_not_lists() {
    let metrics = "telltale_blocked_total{group=\"g\",list=\"svc-youtube\"} 3\ntelltale_blocked_total{group=\"other\",list=\"other\"} 1\n";
    let view = json!({ "rows": [{ "list": "svc-youtube" }], "params": { "lists": "other" } });
    let mut known = Known::new();
    learn_lines(&mut known, metrics);
    learn_value(&mut known, &view);
    let mut r = red(Level::Strict, &known);
    let lines = redact_lines(&mut r, metrics);
    assert_eq!(r.text(&lines), metrics);
    let mut v = view.clone();
    redact_value(&mut r, &mut v);
    assert_eq!(v["rows"][0]["list"], "svc-youtube");
    let text = "svc-youtube and other things";
    assert_eq!(r.text(text), text);
}
