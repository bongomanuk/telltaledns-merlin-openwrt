// REQ: FLT-005, FLT-006, API-010, API-014 (ADR-050, ADR-329) — how a written device is stored: the
// real backend, state database, planners and reload of the settings import's tests (the module
// above). What this pins: no group is stored as none; a new write names the network it means; and
// what was stored before still loads, unchanged, with a warning.

use serde_json::json;
use telltale_api::model::{ClientChange, ClientInput, ExplainParams};
use telltale_api::problem::{Code, Problem};
use telltale_api::{Backend as _, ClientWrite};
use telltale_policy::{ClientTable, Workloads};

use super::{Node, file, outcome, reload};

const OWN: &str = r#"
[[group]]
name = "iot"
networks = ["192.168.2.0/24"]
"#;

impl Node {
    /// `PUT /api/v1/clients/{name}`, or with `matches` empty its `DELETE`.
    async fn write_device(
        &self,
        name: &str,
        matches: &[&str],
        groups: &[&str],
        dry_run: bool,
    ) -> Result<ClientChange, Problem> {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        self.api
            .write_client(ClientWrite {
                name: name.to_owned(),
                input: (!matches.is_empty()).then(|| ClientInput {
                    name: None,
                    matches: owned(matches),
                    groups: owned(groups),
                    kind: None,
                }),
                dry_run,
                expect: None,
                by: "tester".to_owned(),
                simulate: None,
            })
            .await
    }

    /// Who `ip` is and its groups, as [`Node::identified`] says for the CSV's tests.
    fn who(&self, ip: &str) -> (Option<String>, Vec<String>) {
        let table = ClientTable::from_config(&self.src.config.load());
        let id = table.identify(
            ip.parse().unwrap(),
            None,
            None,
            &self.src.pipeline.neighbors,
            Workloads::none(),
        );
        (
            table.client(id).map(|c| c.name.to_string()),
            table
                .group_names(id)
                .iter()
                .map(ToString::to_string)
                .collect(),
        )
    }

    fn stored_body(&self, name: &str) -> serde_json::Value {
        let rows = self.auth.state().managed("client").unwrap();
        let row = rows.into_iter().find(|m| m.name == name);
        serde_json::from_str(&row.unwrap_or_else(|| panic!("no device {name}")).body).unwrap()
    }
}

fn named(name: &str, group: &str) -> (Option<String>, Vec<String>) {
    (Some(name.to_owned()), vec![group.to_owned()])
}

#[tokio::test]
async fn flt_005_a_device_saved_with_no_group_stores_none_and_keeps_its_networks_group() {
    let n = Node::standalone(OWN);
    for dry_run in [true, false] {
        let done = n
            .write_device("camera", &["192.168.2.40"], &[], dry_run)
            .await
            .unwrap();
        let after = done.after.unwrap();
        assert_eq!(after.groups, Vec::<String>::new(), "{after:?}");
        assert_eq!(
            (after.effective_groups, after.groups_from.as_str()),
            (vec!["iot".to_owned()], "network")
        );
        assert!(
            done.impact.contains("its network's group"),
            "{}",
            done.impact
        );
    }
    assert_eq!(
        n.stored_body("camera"),
        json!({"name": "camera", "match": ["192.168.2.40"]})
    );
    assert_eq!(n.who("192.168.2.40"), named("camera", "iot"));
    // Saving it again, as an editor does, moves it nowhere.
    let again = n
        .write_device("camera", &["192.168.2.40"], &[], false)
        .await
        .unwrap();
    assert_eq!(again.before.unwrap().effective_groups, ["iot"]);
    assert_eq!(n.who("192.168.2.40"), named("camera", "iot"));
    // `default` asked for is `default`.
    n.write_device("camera", &["192.168.2.40"], &["default"], false)
        .await
        .unwrap();
    assert_eq!(n.who("192.168.2.40"), named("camera", "default"));
}

#[tokio::test]
async fn flt_005_a_stored_default_group_stays_until_the_device_is_saved_without_it() {
    let n = Node::standalone(OWN);
    let stored = json!({"name": "cam", "match": ["192.168.2.41"], "groups": ["default"]});
    n.store("client", "cam", &stored);
    assert_eq!(n.stored_body("cam"), stored, "nothing rewrites it");
    assert_eq!(n.who("192.168.2.41"), named("cam", "default"));
    n.write_device("cam", &["192.168.2.41"], &[], false)
        .await
        .unwrap();
    assert_eq!(n.who("192.168.2.41"), named("cam", "iot"));
}

#[tokio::test]
async fn api_014_an_imported_device_with_no_group_is_stored_with_none() {
    let n = Node::standalone(OWN);
    let text = file("[[client]]\nname = \"cam\"\nmatch = [\"192.168.2.42\"]\n");
    let done = n.apply(&text, &[]).await.unwrap();
    assert!(done.applied, "{done:?}");
    assert_eq!(
        n.stored_body("cam"),
        json!({"name": "cam", "match": ["192.168.2.42"]})
    );
    assert_eq!(n.who("192.168.2.42"), named("cam", "iot"));
    assert_eq!(
        outcome(&n.preview(&text).await, "client", "cam").outcome,
        "unchanged"
    );
    // `default` and no group are not the same device.
    let default =
        file("[[client]]\nname = \"cam\"\nmatch = [\"192.168.2.42\"]\ngroups = [\"default\"]\n");
    assert_eq!(
        outcome(&n.preview(&default).await, "client", "cam").outcome,
        "conflict"
    );
}

#[tokio::test]
async fn flt_006_a_new_write_names_the_network_a_cidr_with_host_bits_means() {
    let n = Node::standalone(OWN);
    for (key, meant) in [
        ("10.0.9.5/24", "`10.0.9.0/24`"),
        ("fd00:9::5/64", "`fd00:9::/64`"),
        ("::ffff:10.0.9.0/120", "`10.0.9.0/24`"),
        ("::ffff:10.0.9.5/128", "`10.0.9.5`"),
    ] {
        for dry_run in [true, false] {
            let e = n
                .write_device("lan", &[key], &[], dry_run)
                .await
                .unwrap_err();
            assert_eq!(e.code, Code::InvalidConfig, "{e:?}");
            assert!(e.detail.contains(key) && e.detail.contains(meant), "{e:?}");
        }
        let text = file(&format!(
            "[[client]]\nname = \"lan\"\nmatch = [\"{key}\"]\n"
        ));
        let seen = n.preview(&text).await;
        let entry = outcome(&seen, "client", "lan");
        assert_eq!(entry.outcome, "refused", "{entry:?}");
        assert!(
            entry.reason.as_deref().unwrap_or_default().contains(meant),
            "{entry:?}"
        );
        assert!(n.apply(&text, &[]).await.is_err());
    }
    assert_eq!((n.stored("client"), n.version()), (Vec::new(), 0));
    // The network itself, and one address as a network of one, are taken.
    n.write_device("lan", &["10.0.9.0/24", "10.0.8.5/32"], &[], false)
        .await
        .unwrap();
}

#[tokio::test]
async fn flt_006_a_stored_or_filed_cidr_with_host_bits_still_loads_and_is_warned_about() {
    let own = format!("{OWN}\n[[client]]\nname = \"filed\"\nmatch = [\"10.8.0.7/16\"]\n");
    let n = Node::standalone(&own);
    n.store(
        "client",
        "old",
        &json!({"name": "old", "match": ["10.9.0.7/16"]}),
    );
    assert_eq!(n.who("10.8.3.3"), named("filed", "default"));
    assert_eq!(n.who("10.9.3.3"), named("old", "default"));
    let ((), said) = crate::test_log::said(|| reload(&n.src));
    let warned = |what: &str| {
        said.iter()
            .any(|(level, line)| *level == tracing::Level::WARN && line.contains(what))
    };
    assert!(
        warned("device `old`: `10.9.0.7/16` has bits set past /16") && warned("`10.9.0.0/16`"),
        "{said:?}"
    );
    // Another device is written as ever, the stored one is refused as it is, and can be fixed or
    // deleted.
    n.write_device("other", &["10.1.0.1"], &[], false)
        .await
        .unwrap();
    assert!(
        n.write_device("old", &["10.9.0.7/16"], &[], false)
            .await
            .is_err()
    );
    n.write_device("old", &["10.9.0.0/16"], &[], false)
        .await
        .unwrap();
    n.write_device("old", &[], &[], false).await.unwrap();
    assert_eq!(n.stored("client"), ["other"]);
}

/// REQ: FLT-005, FLT-013 (ADR-329) — the device list can't say which groups a device known only by
/// its MAC has once a group has networks; `explain` can, and the name dialog's "Add to group…" asks it.
#[tokio::test]
async fn flt_005_explain_names_the_groups_of_a_device_known_only_by_its_mac() {
    let n = Node::standalone(OWN);
    let done = n
        .write_device("phone", &["02:00:00:00:00:0a"], &[], false)
        .await
        .unwrap();
    assert_eq!(done.after.unwrap().effective_groups, Vec::<String>::new());
    let config = n.src.config.load();
    n.src.pipeline.reload(
        std::sync::Arc::default(),
        crate::pipeline::Policy::from_config(&config, telltale_policy::LocalData::default()),
    );
    for (ip, group) in [("192.168.2.50", "iot"), ("192.168.3.50", "default")] {
        n.src
            .pipeline
            .neighbors
            .replace([(ip.parse().unwrap(), [2, 0, 0, 0, 0, 0x0a])]);
        let said = n
            .api
            .explain(&ExplainParams {
                name: "example.com".to_owned(),
                client: Some(ip.to_owned()),
                qtype: None,
                mac: None,
                site: None,
            })
            .unwrap()
            .client;
        assert_eq!(
            (said.device.as_deref(), said.groups),
            (Some("phone"), vec![group.to_owned()])
        );
    }
}

#[test]
fn flt_006_a_loaded_config_is_warned_about_and_not_refused() {
    let loaded = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[client]]\nname = \"a\"\nmatch = [\"10.0.0.1\", \"10.2.0.9/24\"]\n\n\
             [[client]]\nname = \"b\"\nmatch = [\"::ffff:10.3.0.0/120\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap();
    let said = |what: &str| loaded.warnings.iter().any(|w| w.contains(what));
    assert!(
        said("client[0].match[1]: `10.2.0.9/24` has bits set past /24"),
        "{:?}",
        loaded.warnings
    );
    assert!(said("client[1].match[0]: `::ffff:10.3.0.0/120`") && said("`10.3.0.0/24`"));
    assert!(!said("`10.0.0.1` "), "{:?}", loaded.warnings);
}
