use super::*;
use crate::clients::Neighbors;

fn cfg(toml: &str) -> Config {
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

/// `game.example.com` → wire format.
fn q(name: &str) -> Vec<u8> {
    wire(name).unwrap().into_vec()
}

const BASE: &str = r#"
[[group]]
name = "kids"
[[client]]
name = "Mom phone"
match = ["192.168.1.20"]
[[client]]
name = "Kid tablet"
match = ["192.168.1.30"]
groups = ["kids"]
"#;

struct Setup {
    table: ClientTable,
    rules: QuickRules,
    neighbors: Neighbors,
}

fn setup(rules: &str) -> Setup {
    let c = cfg(&format!("{BASE}{rules}"));
    let table = ClientTable::from_config(&c);
    let rules = QuickRules::from_config(&c, &table);
    Setup {
        table,
        rules,
        neighbors: Neighbors::default(),
    }
}

impl Setup {
    /// The decision for `name` asked from `ip` at `now`: Some(allow) or None (lists decide).
    fn ask(&self, ip: &str, name: &str, now: i64) -> Option<bool> {
        let peer: IpAddr = ip.parse().unwrap();
        let who = self
            .table
            .identify(peer, None, None, &self.neighbors, crate::Workloads::none());
        let groups = self.table.group_ids(who);
        self.rules
            .decide(&q(name), who, peer, groups, now)
            .map(|m| m.allow)
    }
}

const MOM: &str = "192.168.1.20";
const KID: &str = "192.168.1.30";
const GUEST: &str = "192.168.1.99";

#[test]
fn flt_005_device_rules_apply_to_that_device_only_with_subdomains_and_any_case() {
    let s = setup(
        r#"
[[rule]]
id = "mom-game"
action = "allow"
domain = "game.example.com"
devices = ["Mom phone"]
"#,
    );
    assert_eq!(s.ask(MOM, "game.example.com", 0), Some(true));
    assert_eq!(
        s.ask(MOM, "API.Game.Example.COM", 0),
        Some(true),
        "subdomains, any case"
    );
    assert_eq!(
        s.ask(KID, "game.example.com", 0),
        None,
        "other devices: the lists decide"
    );
    assert_eq!(s.ask(MOM, "example.com", 0), None, "a parent isn't covered");
    assert_eq!(s.ask(MOM, "notgame.example.com", 0), None);
}

#[test]
fn flt_005_device_beats_group_beats_everyone() {
    let s = setup(
        r#"
[[rule]]
id = "everyone-block"
action = "block"
domain = "videos.example"
[[rule]]
id = "kids-allow"
action = "allow"
domain = "videos.example"
groups = ["kids"]
[[rule]]
id = "tablet-block"
action = "block"
domain = "videos.example"
devices = ["Kid tablet"]
"#,
    );
    assert_eq!(s.ask(GUEST, "videos.example", 0), Some(false), "everyone");
    assert_eq!(
        s.ask(KID, "videos.example", 0),
        Some(false),
        "the device rule beats its group's allow"
    );
    // Without the device rule, the group's allow beats the everyone block.
    let s = setup(
        r#"
[[rule]]
id = "everyone-block"
action = "block"
domain = "videos.example"
[[rule]]
id = "kids-allow"
action = "allow"
domain = "videos.example"
groups = ["kids"]
"#,
    );
    assert_eq!(s.ask(KID, "videos.example", 0), Some(true));
}

#[test]
fn flt_005_within_a_scope_the_longer_domain_wins_then_allow() {
    let s = setup(
        r#"
[[rule]]
id = "block-all"
action = "block"
domain = "example.org"
devices = ["Mom phone"]
[[rule]]
id = "allow-docs"
action = "allow"
domain = "docs.example.org"
devices = ["Mom phone"]
[[rule]]
id = "both-block"
action = "block"
domain = "same.example.net"
devices = ["Mom phone"]
[[rule]]
id = "both-allow"
action = "allow"
domain = "same.example.net"
devices = ["Mom phone"]
"#,
    );
    assert_eq!(s.ask(MOM, "www.example.org", 0), Some(false));
    assert_eq!(
        s.ask(MOM, "docs.example.org", 0),
        Some(true),
        "more specific"
    );
    assert_eq!(
        s.ask(MOM, "same.example.net", 0),
        Some(true),
        "a tie: allow"
    );
}

#[test]
fn flt_005_expired_rules_stop_applying() {
    let s = setup(
        r#"
[[rule]]
id = "two-hours"
action = "allow"
domain = "game.example.com"
devices = ["Mom phone"]
expires = "2026-10-05T21:30:00Z"
"#,
    );
    let expiry = 1_791_235_800;
    assert_eq!(s.ask(MOM, "game.example.com", expiry - 1), Some(true));
    assert_eq!(s.ask(MOM, "game.example.com", expiry), None);
    assert_eq!(s.rules.expired(expiry - 1), Vec::<Box<str>>::new());
    assert_eq!(s.rules.expired(expiry), vec![Box::<str>::from("two-hours")]);
}

/// The table of the rules in `rules`, built from a configuration whose rule `id` has its `expires`
/// set to `text` after it was loaded: what a stored rule (a row of the state database, a version a
/// cluster sent) can be, whatever the config files are allowed to say.
fn setup_stored(rules: &str, id: &str, text: &str) -> Setup {
    let mut c = cfg(&format!("{BASE}{rules}"));
    for r in c.rule.iter_mut().filter(|r| r.id.as_str() == id) {
        r.expires = Some(telltale_config::SafeString::new(text).unwrap());
    }
    let table = ClientTable::from_config(&c);
    let rules = QuickRules::from_config(&c, &table);
    Setup {
        table,
        rules,
        neighbors: Neighbors::default(),
    }
}

const TWO_RULES: &str = r#"
[[rule]]
id = "stored"
action = "block"
domain = "game.example.com"
devices = ["Mom phone"]
expires = "2099-01-01T00:00:00Z"
[[rule]]
id = "kept"
action = "allow"
domain = "other.example.com"
devices = ["Mom phone"]
expires = "2099-01-01T00:00:00Z"
[[rule]]
id = "forever"
action = "block"
domain = "forever.example.com"
devices = ["Mom phone"]
"#;

/// REQ: FLT-005 (GitHub issue #200) — a rule whose stored `expires` is not a time that exists (it
/// was accepted before the calendar was checked) has ended: it never matches, whatever `now` is, and
/// it is not read as a rule without an end, nor as a date in the next month. The others are as
/// before: a rule with a later end matches until then, a rule with none always matches.
#[test]
fn flt_005_a_rule_whose_stored_expiry_does_not_exist_has_ended() {
    // 2026-02-02: before the 3 March that 2026-02-31 used to be read as.
    let now = 1_770_000_000;
    for text in [
        "2026-02-31T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2026-10-05T21:30:00+99:99",
        // Not a time at all: not "no end" either.
        "tomorrow",
        "",
    ] {
        let s = setup_stored(TWO_RULES, "stored", text);
        assert_eq!(s.ask(MOM, "game.example.com", now), None, "{text:?}");
        assert_eq!(
            s.ask(MOM, "game.example.com", 0),
            None,
            "{text:?}: not even at the epoch"
        );
        assert_eq!(s.ask(MOM, "other.example.com", now), Some(true), "{text:?}");
        assert_eq!(
            s.ask(MOM, "forever.example.com", now),
            Some(false),
            "{text:?}"
        );
        assert_eq!(
            s.rules.expired(now),
            vec![Box::<str>::from("stored")],
            "{text:?}: the table lists it as ended"
        );
        // The one warning when the table is built names the rule and the value as it was written.
        assert_eq!(
            s.rules.unreadable_expiries(),
            [(Box::<str>::from("stored"), Box::<str>::from(text))],
            "{text:?}"
        );
    }
    // Nothing to say about a table whose end times are all times that exist (or none at all).
    assert_eq!(setup(TWO_RULES).rules.unreadable_expiries(), []);
}

#[test]
fn flt_005_devices_by_address_and_no_rules_cost_nothing() {
    let s = setup(
        r#"
[[rule]]
id = "lan-block"
action = "block"
domain = "ads.example.net"
devices = ["192.168.1.0/28"]
"#,
    );
    assert_eq!(s.ask("192.168.1.5", "ads.example.net", 0), Some(false));
    assert_eq!(s.ask(MOM, "ads.example.net", 0), None, ".20 is outside /28");
    let none = setup("");
    assert!(none.rules.is_empty());
    assert_eq!(none.ask(MOM, "anything.example", 0), None);
}

/// REQ: FLT-005 (ADR-067) — the hot-path cost of quick rules: nanoseconds per decision with
/// 1,000 rules that don't match (every suffix probed) against none. Run on demand:
/// `cargo test --release -p telltale-policy quick_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a timing measurement, not a check"]
#[allow(clippy::cast_precision_loss)] // nanoseconds, for display
fn flt_005_quick_cost() {
    use std::fmt::Write as _;
    let mut rules = String::new();
    for i in 0..1000 {
        let scope = match i % 3 {
            0 => format!("devices = [\"192.0.2.{}\"]", i % 250 + 1),
            1 => "groups = [\"kids\"]".to_owned(),
            _ => String::new(),
        };
        let _ = writeln!(
            rules,
            "[[rule]]\nid = \"r{i}\"\naction = \"block\"\ndomain = \"r{i}.bench.invalid\"\n{scope}"
        );
    }
    let names: Vec<Vec<u8>> = [
        "www.example.com",
        "a.b.cdn.example.net",
        "api.service.region.cloud.example.org",
        "x.com",
    ]
    .iter()
    .map(|n| q(n))
    .collect();
    for (label, s) in [("none", setup("")), ("1000", setup(&rules))] {
        let peer: IpAddr = KID.parse().unwrap();
        let who = s
            .table
            .identify(peer, None, None, &s.neighbors, crate::Workloads::none());
        let groups = s.table.group_ids(who).to_vec();
        let n = 2_000_000u32;
        let t = std::time::Instant::now();
        let mut hits = 0u32;
        for i in 0..n {
            let name = &names[(i as usize) % names.len()];
            if s.rules
                .decide(std::hint::black_box(name), who, peer, &groups, 0)
                .is_some()
            {
                hits += 1;
            }
        }
        let ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        println!("quick rules {label:>4}: {ns:6.1} ns per decision ({hits} hits)");
    }
}
