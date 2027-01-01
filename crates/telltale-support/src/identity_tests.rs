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
