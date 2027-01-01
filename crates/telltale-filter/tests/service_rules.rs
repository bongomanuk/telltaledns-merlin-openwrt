//! REQ: FLT-019 (ADR-331) — a `[[service]]` rule that the configuration takes blocks something:
//! the configuration's check and the list parser must not drift apart, or a rule would be
//! accepted and then silently dropped.

use telltale_config::services::{catalog, rule_domain};
use telltale_filter::parse::{Action, LineKind, ListOptions, Pattern, Scope, parse_line};

/// The one block rule `line` compiles to, as `(name, scope)`.
fn block_rule(line: &str) -> Result<(String, Scope), String> {
    let mut out = Vec::new();
    match parse_line(line, ListOptions::default(), &mut out) {
        LineKind::Rules(1) => {}
        other => return Err(format!("{other:?}")),
    }
    match out.as_slice() {
        [rule] if rule.action == Action::Block => match &rule.pattern {
            Pattern::Domain { name, scope } => Ok((name.clone(), *scope)),
            Pattern::Regex { .. } => Err("a regex".into()),
        },
        other => Err(format!("{other:?}")),
    }
}

#[test]
fn flt_019_every_accepted_rule_compiles_to_one_block_rule() {
    let longest = format!("{}.{}.com", ["a"; 60].join(""), ["b"; 63].join(""));
    let mut forms: Vec<String> = [
        "example.com",
        "Example.COM.",
        "||example.com^",
        "||Video.Example.com.^",
        "_srv._tcp.example.com",
        "-a.example.com",
        "a-.example.com",
        "--.example.com",
        "__.example",
        "a_.b_",
        "xn--bcher-kva.example",
        "xn--.example",
        "1.2.3",
        "1.2.3.example",
        "123.456",
        "0.0.0.0.0",
        "localhost.localdomain",
        "||ip6-localhost.example^",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    forms.push(longest);
    forms.extend(catalog().iter().flat_map(|s| s.rules.clone()));
    let mut taken = 0;
    for rule in &forms {
        let Ok(domain) = rule_domain(rule) else {
            continue;
        };
        taken += 1;
        // The form the service's list is written in.
        let emitted = format!("||{domain}^");
        assert_eq!(
            block_rule(&emitted),
            Ok((domain.clone(), Scope::Subtree)),
            "{rule}: {emitted}"
        );
        // The form as the user wrote it.
        assert_eq!(
            block_rule(rule),
            Ok((domain.clone(), Scope::Subtree)),
            "{rule}"
        );
    }
    assert!(taken > forms.len() / 2, "the check takes most of these");
}

#[test]
fn flt_019_what_the_compiler_would_drop_is_refused() {
    for rule in ["192.0.2.1", "||192.0.2.1^", "10.0.0.1.", "example.com/path"] {
        assert!(rule_domain(rule).is_err(), "{rule}");
        assert!(block_rule(rule).is_err(), "{rule}");
    }
}
