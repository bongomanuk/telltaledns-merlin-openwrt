//! UPS-013 (ADR-264): `[[upstream_group]] backup` in configuration: validation, and what a cluster
//! shares and withholds.
#![allow(clippy::unwrap_used)]

use telltale_config::{Config, ConfigError, Loader, SafeString};

fn load_str(toml: &str) -> Result<telltale_config::Loaded, Vec<ConfigError>> {
    Loader::new()
        .toml_str("test.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
}

/// Three upstreams and a `default` group over `a` and `b`, plus what `extra` adds.
fn with(extra: &str) -> String {
    format!(
        "[[upstream]]\nname = \"a\"\nurl = \"udp://192.0.2.1\"\n\
         [[upstream]]\nname = \"b\"\nurl = \"udp://192.0.2.2\"\n\
         [[upstream]]\nname = \"pub\"\nurl = \"tls://192.0.2.3\"\n\
         [[upstream]]\nname = \"mine\"\nurl = \"udp://10.0.0.1\"\nnode_only = true\n\
         [[upstream]]\nname = \"sub\"\nurl = \"udp://192.0.2.4\"\necs = \"client\"\n\
         {extra}"
    )
}

fn errors(toml: &str) -> Vec<(String, String)> {
    load_str(toml)
        .unwrap_err()
        .into_iter()
        .map(|e| (e.path, e.message))
        .collect()
}

/// REQ: UPS-013 (ADR-264) — the key reads, keeps its order, and is not written while empty.
#[test]
fn ups_013_backup_is_read_in_order_and_not_written_when_empty() {
    let cfg = load_str(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nbackup = [\"pub\"]\n",
    ))
    .unwrap()
    .config;
    let g = &cfg.upstream_group[0];
    assert_eq!(
        g.backup.iter().map(SafeString::as_str).collect::<Vec<_>>(),
        ["pub"]
    );
    let json = serde_json::to_value(g).unwrap();
    assert_eq!(json["backup"], serde_json::json!(["pub"]));

    let plain = load_str(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\n",
    ))
    .unwrap()
    .config;
    let json = serde_json::to_value(&plain.upstream_group[0]).unwrap();
    assert!(json.get("backup").is_none(), "{json}");
}

/// REQ: UPS-013 (ADR-264) — every name must be an upstream.
#[test]
fn ups_013_backup_names_must_exist() {
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"pub\", \"ghost\"]\n",
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, "upstream_group[0].backup[1]");
    assert!(errs[0].1.contains("unknown upstream `ghost`"), "{errs:?}");
}

/// REQ: UPS-013 (ADR-264) — a name is listed once.
#[test]
fn ups_013_backup_names_must_not_repeat() {
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"pub\", \"b\", \"pub\"]\n",
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, "upstream_group[0].backup[2]");
    assert!(errs[0].1.contains("listed twice"), "{errs:?}");
}

/// REQ: UPS-013 (ADR-264) — a member of the group can't be its backup (it would be asked as a member),
/// but a member of another group can, and a backup may serve several groups.
#[test]
fn ups_013_a_backup_is_not_a_member_of_the_same_group() {
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nbackup = [\"b\"]\n",
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, "upstream_group[0].backup[0]");
    assert!(
        errs[0].1.contains("already a member of this group"),
        "{errs:?}"
    );

    let ok = with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"b\", \"pub\"]\n\
         [[upstream_group]]\nname = \"other\"\nmembers = [\"b\"]\nbackup = [\"pub\"]\n",
    );
    assert!(load_str(&ok).is_ok());
}

/// REQ: UPS-013, CLU-006 (ADR-264) — a shared group can't name a `node_only` backup (other nodes
/// don't have it); a node-only group can; the members' own rules (`parallel_fanout` counts members
/// only, a group still needs one) are as before.
#[test]
fn ups_013_backup_node_only_rules() {
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"mine\"]\n",
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, "upstream_group[0].backup[0]");
    assert!(errs[0].1.contains("node_only"), "{errs:?}");

    assert!(
        load_str(&with(
            "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"mine\"]\nnode_only = true\n",
        ))
        .is_ok()
    );

    // A backup is not a member: two members and a fanout of 2 is fine, a fanout of 3 is not, even
    // with backups to make three.
    let ok = with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nstrategy = \"parallel\"\nparallel_fanout = 2\nbackup = [\"pub\"]\n",
    );
    assert!(load_str(&ok).is_ok());
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nstrategy = \"parallel\"\nparallel_fanout = 3\nbackup = [\"pub\"]\n",
    ));
    assert_eq!(errs[0].0, "upstream_group[0].parallel_fanout", "{errs:?}");
}

/// REQ: UPS-013, DNS-015 (ADR-264) — an upstream that sends clients' subnets can't be a backup (it
/// would send them to a resolver that is asked only while the members are benched, and put the
/// whole group's answers on per-subnet cache keys for good); it is fine as a member.
#[test]
fn ups_013_ecs_client_is_refused_on_a_backup() {
    let errs = errors(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"sub\"]\n",
    ));
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, "upstream_group[0].backup[0]");
    assert!(errs[0].1.contains("ecs = \"client\""), "{errs:?}");
    assert!(
        load_str(&with(
            "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"sub\"]\n"
        ))
        .is_ok()
    );
}

/// REQ: UPS-013, CLU-010 (ADR-264) — a node that doesn't know the key refuses it, and a group
/// without backups is written as before, so a rolling upgrade is safe until the key is set: the
/// shared part of a configuration with no backup carries no `backup` anywhere.
#[test]
fn clu_010_backup_empty_is_not_shared() {
    let cfg = load_str(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\n",
    ))
    .unwrap()
    .config;
    let shared = serde_json::to_string(&telltale_config::shared::shared_part(&cfg)).unwrap();
    assert!(!shared.contains("backup"), "{shared}");
    let with_backup = load_str(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nbackup = [\"pub\"]\n",
    ))
    .unwrap()
    .config;
    let shared = telltale_config::shared::shared_part(&with_backup);
    assert_eq!(
        shared["upstream_group"][0]["backup"],
        serde_json::json!(["pub"]),
        "a group that sets it shares it"
    );
}

/// REQ: UPS-013, CLU-010 (ADR-264) — a version of the shared configuration that carries `backup` is
/// read by a node that has the key, and refused, whole, by a node that doesn't: this stands in for
/// the older node with the key's own rule (`deny_unknown_fields` on `[[upstream_group]]`): an
/// unknown field in a group is an error, so the old node keeps its last version.
#[test]
fn clu_010_an_older_node_refuses_a_shared_backup() {
    let own = load_str(&with("")).unwrap().config;
    let primary = load_str(&with(
        "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\", \"b\"]\nbackup = [\"pub\"]\n",
    ))
    .unwrap()
    .config;
    let shared = telltale_config::shared::shared_part(&primary);
    let merged = telltale_config::shared::with_shared(&own, &shared).unwrap();
    assert_eq!(merged.upstream_group[0].backup.len(), 1);

    // What an older node's group type does with the same text: a key it doesn't know is an error.
    let mut text = shared["upstream_group"][0].clone();
    text["not_a_key_of_an_older_version"] = serde_json::json!(1);
    assert!(
        serde_json::from_value::<telltale_config::UpstreamGroup>(text).is_err(),
        "an unknown key in a group is refused (deny_unknown_fields)"
    );
}

/// REQ: UPS-011, UPS-013 (ADR-251, ADR-264) — withholding a plugin upstream takes it out of `backup`
/// too, and never promotes a backup to a member: a group whose members are all left out is left
/// out with its backups.
#[test]
fn ups_011_withholding_a_plugin_removes_it_from_backup_and_never_promotes_a_backup() {
    let toml = "[[upstream]]\nname = \"a\"\nurl = \"udp://192.0.2.1\"\n\
                [[upstream]]\nname = \"pub\"\nurl = \"tls://192.0.2.3\"\n\
                [[upstream]]\nname = \"p\"\nurl = \"exec:///bin/p\"\n\
                [[upstream]]\nname = \"q\"\nurl = \"exec:///bin/q\"\n\
                [[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\nbackup = [\"pub\", \"p\"]\n\
                [[upstream_group]]\nname = \"plug\"\nmembers = [\"q\"]\nbackup = [\"pub\"]\n\
                [[upstream_group]]\nname = \"onlyplug\"\nmembers = [\"a\"]\nbackup = [\"p\"]\n";
    let cfg = load_str(toml).unwrap().config;
    let (out, left): (Config, _) =
        telltale_config::shared::withhold_plugins(&cfg, &Config::default()).unwrap();
    assert_eq!(left.upstreams.len(), 2, "{left:?}");
    let default = out
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    assert_eq!(
        default
            .backup
            .iter()
            .map(SafeString::as_str)
            .collect::<Vec<_>>(),
        ["pub"],
        "the plugin is taken out of the backups"
    );
    assert_eq!(default.members.len(), 1);
    assert!(
        out.upstream_group.iter().all(|g| g.name.as_str() != "plug"),
        "a group with no member left is left out: its backup is not promoted"
    );
    let onlyplug = out
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "onlyplug")
        .unwrap();
    assert!(onlyplug.backup.is_empty(), "{onlyplug:?}");
    let json = serde_json::to_value(onlyplug).unwrap();
    assert!(json.get("backup").is_none(), "an empty list isn't written");
}

// ---- `[[upstream]] max_backoff_secs` (UPS-006, ADR-276): the longest a benched upstream waits
// before it is checked again.

/// An upstream `x` with `max_backoff_secs = value` (as TOML text), alone in a configuration.
fn one_upstream(extra: &str) -> String {
    format!("[[upstream]]\nname = \"x\"\nurl = \"udp://192.0.2.9\"\n{extra}")
}

/// REQ: UPS-006 (ADR-276) — it is 300 when the key is left out, reads as written, and is not written
/// while it is 300 (so a node that doesn't know the key reads what this one writes).
#[test]
fn ups_006_max_backoff_secs_defaults_to_300_and_is_not_written_while_300() {
    let plain = load_str(&one_upstream("")).unwrap().config;
    assert_eq!(plain.upstream[0].max_backoff_secs, 300);
    let json = serde_json::to_value(&plain.upstream[0]).unwrap();
    assert!(json.get("max_backoff_secs").is_none(), "{json}");

    let said = load_str(&one_upstream("max_backoff_secs = 300\n"))
        .unwrap()
        .config;
    let json = serde_json::to_value(&said.upstream[0]).unwrap();
    assert!(json.get("max_backoff_secs").is_none(), "{json}");

    let cfg = load_str(&one_upstream("max_backoff_secs = 30\n"))
        .unwrap()
        .config;
    assert_eq!(cfg.upstream[0].max_backoff_secs, 30);
    let json = serde_json::to_value(&cfg.upstream[0]).unwrap();
    assert_eq!(json["max_backoff_secs"], serde_json::json!(30));
    // The key reads again as it was written.
    let back: telltale_config::Upstream = serde_json::from_value(json).unwrap();
    assert_eq!(back.max_backoff_secs, 30);
}

/// REQ: UPS-006 (ADR-276) — 10 and 300 are in; everything else is refused with the key's path and
/// what the key is, and nothing else in the configuration is said to be wrong.
#[test]
fn ups_006_max_backoff_secs_is_between_10_and_300() {
    for ok in [10, 11, 60, 299, 300] {
        let cfg = load_str(&one_upstream(&format!("max_backoff_secs = {ok}\n")));
        assert_eq!(cfg.unwrap().config.upstream[0].max_backoff_secs, ok);
    }
    for bad in [0, 1, 9, 301, 3600, 4_000_000] {
        let errs = errors(&one_upstream(&format!("max_backoff_secs = {bad}\n")));
        assert_eq!(
            errs,
            [(
                "upstream[0].max_backoff_secs".to_owned(),
                "must be between 10 and 300 (seconds): the longest a benched upstream waits before it is checked again"
                    .to_owned()
            )],
            "{bad}"
        );
    }
    // A number that is not a whole number of seconds in range is not read at all.
    for bad in ["-1", "30.5", "\"30\""] {
        assert!(
            load_str(&one_upstream(&format!("max_backoff_secs = {bad}\n"))).is_err(),
            "{bad}"
        );
    }
}

/// REQ: UPS-006, CLU-010 (ADR-276) — an upstream with the default is shared exactly as before (no key
/// in the shared part), so a rolling upgrade is safe until the key is set; one that sets it shares it,
/// and a node-only upstream never leaves the node.
#[test]
fn clu_010_max_backoff_secs_300_is_not_shared() {
    let cfg = load_str(&one_upstream("")).unwrap().config;
    let shared = serde_json::to_string(&telltale_config::shared::shared_part(&cfg)).unwrap();
    assert!(!shared.contains("max_backoff_secs"), "{shared}");
    let cfg = load_str(&one_upstream("max_backoff_secs = 300\n"))
        .unwrap()
        .config;
    let shared = serde_json::to_string(&telltale_config::shared::shared_part(&cfg)).unwrap();
    assert!(!shared.contains("max_backoff_secs"), "{shared}");

    let cfg = load_str(&one_upstream("max_backoff_secs = 30\n"))
        .unwrap()
        .config;
    let shared = telltale_config::shared::shared_part(&cfg);
    assert_eq!(
        shared["upstream"][0]["max_backoff_secs"],
        serde_json::json!(30),
        "an upstream that sets it shares it"
    );
    let local = load_str(&one_upstream("max_backoff_secs = 30\nnode_only = true\n"))
        .unwrap()
        .config;
    let shared = serde_json::to_string(&telltale_config::shared::shared_part(&local)).unwrap();
    assert!(
        !shared.contains("max_backoff_secs"),
        "a node-only upstream stays on its node: {shared}"
    );
}

/// REQ: UPS-006, CLU-010 (ADR-276) — a version of the shared configuration that carries
/// `max_backoff_secs` is read by a node that has the key, and refused by a node that doesn't: this
/// stands in for the older node with the key's own rule (`deny_unknown_fields` on `[[upstream]]`).
/// For an upstream stored through the web UI or the API that is worse than for a group: such a node
/// skips the stored upstream (and every stored entry that names it fails), see the docs.
#[test]
fn clu_010_an_older_node_refuses_a_shared_max_backoff_secs() {
    let own = load_str(&one_upstream("")).unwrap().config;
    let primary = load_str(&one_upstream("max_backoff_secs = 30\n"))
        .unwrap()
        .config;
    let shared = telltale_config::shared::shared_part(&primary);
    let merged = telltale_config::shared::with_shared(&own, &shared).unwrap();
    assert_eq!(merged.upstream[0].max_backoff_secs, 30);

    // What an older node's upstream type does with the same text: a key it doesn't know is an error.
    let mut text = shared["upstream"][0].clone();
    text["not_a_key_of_an_older_version"] = serde_json::json!(1);
    assert!(
        serde_json::from_value::<telltale_config::Upstream>(text).is_err(),
        "an unknown key in an upstream is refused (deny_unknown_fields)"
    );
    // And the same text is read by this version as it is.
    assert_eq!(
        serde_json::from_value::<telltale_config::Upstream>(shared["upstream"][0].clone())
            .unwrap()
            .max_backoff_secs,
        30
    );
}
