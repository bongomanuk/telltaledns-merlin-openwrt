// REQ: API-018, FLT-005, FLT-006, API-014 (ADR-324; GitHub issue #235) — a CSV of devices on a
// node: the real backend, state database, planners and reload of the settings import's tests (the
// module above). What this pins: it only adds; nothing is replaced; a missing group stores nothing;
// a device with no group keeps its network's; a new entry never takes a device out of its network
// device's groups; the preview says what will be stored, and an apply stores that or nothing.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use telltale_api::Backend as _;
use telltale_api::model::{SettingsImport, SettingsImportEntry, SettingsImportRequest};
use telltale_api::problem::{Code, Problem};
use telltale_policy::{ClientTable, MacTable, Workloads};

use super::{INHERITED, Node, reload, settings_import};

const OWN: &str = r#"
[[group]]
name = "kids"
priority = 10

[[group]]
name = "Lab"

[[group]]
name = "iot"
networks = ["192.168.2.0/24"]

[[client]]
name = "homeassistant"
match = ["192.168.0.5", "aa:bb:cc:00:00:05"]

[[client]]
name = "kids-net"
match = ["10.0.5.0/24"]
groups = ["kids"]

[[rule]]
id = "r1"
action = "block"
domain = "games.example"
devices = ["kids-net"]
"#;

fn request(
    text: &str,
    apply: bool,
    expect: Option<u64>,
    plan: Option<String>,
) -> SettingsImportRequest {
    SettingsImportRequest {
        text: text.to_owned(),
        csv: true,
        apply,
        expect,
        plan_hash: plan,
        by: "tester".to_owned(),
        ..SettingsImportRequest::default()
    }
}

impl Node {
    async fn csv(&self, text: &str) -> SettingsImport {
        self.api
            .settings_import(request(text, false, None, None))
            .await
            .unwrap()
    }

    /// An apply of what `seen` previewed.
    async fn csv_apply_of(
        &self,
        text: &str,
        seen: &SettingsImport,
    ) -> Result<SettingsImport, Problem> {
        self.api
            .settings_import(request(
                text,
                true,
                Some(seen.config_version),
                seen.plan_hash.clone(),
            ))
            .await
    }

    async fn csv_apply(&self, text: &str) -> Result<SettingsImport, Problem> {
        let seen = self.csv(text).await;
        self.csv_apply_of(text, &seen).await
    }

    fn neighbors(&self, entries: &[(&str, [u8; 6])]) {
        self.src
            .pipeline
            .neighbors
            .replace(entries.iter().map(|(ip, m)| (ip.parse().unwrap(), *m)));
    }

    /// Who `ip` is, and the groups it gets, under the configuration in effect.
    fn identified(&self, ip: &str) -> (Option<String>, Vec<String>) {
        let table = ClientTable::from_config(&self.src.config.load());
        let ip: IpAddr = ip.parse().unwrap();
        let id = table.identify(
            ip,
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

    fn body(&self, name: &str) -> serde_json::Value {
        let row = self
            .auth
            .state()
            .managed("client")
            .unwrap()
            .into_iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("no device {name}"));
        serde_json::from_str(&row.body).unwrap()
    }
}

fn mac(last: u8) -> [u8; 6] {
    [0xaa, 0xbb, 0xcc, 0, 0, last]
}

fn entry<'a>(out: &'a SettingsImport, name: &str) -> &'a SettingsImportEntry {
    out.entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("no {name} in {:#?}", out.entries))
}

fn reason(e: &SettingsImportEntry) -> &str {
    e.reason.as_deref().unwrap_or("")
}

fn said(e: &SettingsImportEntry) -> String {
    e.warnings.join("\n")
}

#[tokio::test]
async fn api_018_csv_preview_says_what_will_be_stored_and_an_apply_stores_it_in_one_change() {
    let n = Node::standalone(OWN);
    let text = "name,ip,mac,group,kind\ntv,192.168.0.20,,kids,TV\nnas,::ffff:192.168.0.21,AA-BB-CC-00-00-21,,\n";
    let seen = n.csv(text).await;
    assert!(seen.dry_run && !seen.applied, "{seen:?}");
    assert_eq!(
        (seen.from.as_str(), seen.kinds.clone()),
        ("csv", vec!["client".to_owned()])
    );
    assert_eq!(seen.summary["add"], 2);
    assert!(seen.plan_hash.as_deref().is_some_and(|h| h.len() == 64));
    assert!(
        seen.impact.starts_with("Would add 2 devices"),
        "{}",
        seen.impact
    );
    let tv = said(entry(&seen, "tv"));
    assert!(
        tv.contains("match: 192.168.0.20")
            && tv.contains("groups: kids")
            && tv.contains("kind: tv"),
        "{tv}"
    );
    let nas = said(entry(&seen, "nas"));
    assert!(
        nas.contains("match: 192.168.0.21, aa:bb:cc:00:00:21") && nas.contains("no group"),
        "{nas}"
    );
    assert_eq!(
        n.stored("client"),
        Vec::<String>::new(),
        "a preview stores nothing"
    );
    assert_eq!(n.version(), 0);

    let done = n.csv_apply_of(text, &seen).await.unwrap();
    assert!(
        done.applied && done.impact.starts_with("Added 2 devices"),
        "{done:?}"
    );
    assert_eq!(n.version(), 1, "one change");
    assert_eq!(n.reloads.load(Ordering::SeqCst), 1);
    assert_eq!(n.stored("client"), ["nas", "tv"]);
    assert_eq!(
        n.body("nas"),
        json!({"name": "nas", "match": ["192.168.0.21", "aa:bb:cc:00:00:21"]})
    );
    assert_eq!(
        n.identified("192.168.0.20"),
        (Some("tv".to_owned()), vec!["kids".to_owned()])
    );

    // Again: nothing to add, nothing replaced, nothing stored.
    let again = n.csv(text).await;
    assert_eq!(
        (again.summary["add"], again.summary["unchanged"]),
        (0, 2),
        "{again:?}"
    );
    let done = n.csv_apply_of(text, &again).await.unwrap();
    assert!(!done.applied && n.version() == 1, "{done:?}");
}

#[tokio::test]
async fn api_018_csv_never_replaces_a_device_and_leaves_every_earlier_row_as_it_was() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "phone",
        &json!({"name": "phone", "match": ["10.1.0.1/32"], "groups": ["default"]}),
    );
    n.store(
        "client",
        "printer",
        &json!({"name": "printer", "match": ["::ffff:10.1.0.2"]}),
    );
    n.store(
        "client",
        "lan",
        &json!({"name": "lan", "match": ["10.9.0.7/16"]}),
    );
    let before = n.rows();
    let same = n
        .csv("name,ip,group\nHomeassistant.,192.168.0.5,\nphone,10.1.0.1,default\nprinter,10.1.0.2,\nkids-net,10.0.5.0/24,kids\n")
        .await;
    for name in ["Homeassistant.", "phone", "printer", "kids-net"] {
        assert_eq!(entry(&same, name).outcome, "unchanged", "{name}: {same:#?}");
    }
    assert_eq!(
        entry(&same, "Homeassistant.").origin.as_deref(),
        Some("file")
    );
    assert_eq!(entry(&same, "phone").origin.as_deref(), Some("stored"));
    // Other names on the same addresses.
    let text = "name,ip\na,10.1.0.1\nb,10.1.0.2\nc,192.168.0.5\nd,10.9.0.0/16\nfresh,10.2.0.1\n";
    let out = n.csv(text).await;
    for (name, holder) in [
        ("a", "phone"),
        ("b", "printer"),
        ("c", "homeassistant"),
        ("d", "lan"),
    ] {
        let e = entry(&out, name);
        assert_eq!(e.outcome, "conflict", "{e:?}");
        assert!(
            reason(e).contains(&format!("already identifies `{holder}`")),
            "{e:?}"
        );
    }
    let done = n.csv_apply(text).await.unwrap();
    assert!(done.applied, "{done:?}");
    let after = n.rows();
    for row in &before {
        assert!(after.contains(row), "{row:?} changed");
    }
    assert_eq!(after.len(), before.len() + 1);

    // Anything that differs is a conflict, and says what.
    let out = n
        .csv("name,ip,group,kind\nhomeassistant,192.168.0.5|192.168.0.6,,\nphone,10.1.0.1,kids,\nprinter,10.1.0.2,,printer\n")
        .await;
    for (name, what) in [
        ("homeassistant", "`192.168.0.6` is not one of its addresses"),
        ("phone", "its groups here are default"),
        ("printer", "its kind differs"),
    ] {
        let e = entry(&out, name);
        assert_eq!(e.outcome, "conflict", "{e:?}");
        assert!(reason(e).contains(what), "{e:?}");
    }
}

#[tokio::test]
async fn api_018_csv_inherited_and_removed_names_are_taken() {
    let inherited = format!(
        "{INHERITED}\n[[client]]\nname = \"tv\"\nmatch = [\"10.3.0.1\"]\n\n[[client]]\nname = \"gone\"\nmatch = [\"10.3.0.2\"]\n"
    );
    let n = Node::promoted("", &inherited);
    n.auth
        .state()
        .put_managed(
            "client",
            "gone",
            r#"{"hidden":true}"#,
            None,
            None,
            0,
            "earlier",
        )
        .unwrap();
    reload(&n.src);
    let out = n.csv("name,ip\ntv,10.3.0.1\ngone,10.3.0.9\n").await;
    assert_eq!(entry(&out, "tv").outcome, "unchanged", "{out:#?}");
    assert_eq!(entry(&out, "tv").origin.as_deref(), Some("inherited"));
    assert_eq!(entry(&out, "gone").outcome, "conflict", "{out:#?}");
    assert_eq!(out.summary["add"], 0);
    let out = n.csv("name,ip\nother,10.3.0.1\n").await;
    assert_eq!(entry(&out, "other").outcome, "conflict", "{out:#?}");
    assert!(reason(entry(&out, "other")).contains("`tv`"), "{out:#?}");
}

#[tokio::test]
async fn api_018_csv_a_missing_group_stores_nothing() {
    let n = Node::standalone(OWN);
    for (rows, hint) in [
        ("x,10.2.0.1,lab\ny,10.2.0.2,", "case sensitive: `Lab`"),
        ("x,10.2.0.1,nope\ny,10.2.0.2,", "create it first"),
        // Even on a name that is taken: nothing is half done.
        (
            "homeassistant,192.168.0.5,nope\ny,10.2.0.2,",
            "create it first",
        ),
    ] {
        let text = format!("name,ip,group\n{rows}\n");
        let out = n.csv(&text).await;
        assert_eq!(
            (out.summary["refused"], out.summary["add"]),
            (1, 1),
            "{out:#?}"
        );
        let refused = out.entries.iter().find(|e| e.outcome == "refused").unwrap();
        assert!(
            reason(refused).starts_with("row 2:") && reason(refused).contains(hint),
            "{refused:?}"
        );
        let e = n.csv_apply(&text).await.unwrap_err();
        assert_eq!(e.code, Code::InvalidConfig, "{e:?}");
        assert!(e.hint.unwrap_or_default().contains("CSV"));
    }
    assert_eq!(n.stored("client"), Vec::<String>::new());
    assert_eq!((n.version(), n.reloads.load(Ordering::SeqCst)), (0, 0));
    // `default` is always there.
    let done = n
        .csv_apply("name,ip,group\nx,10.2.0.1,default\n")
        .await
        .unwrap();
    assert!(done.applied);
    assert_eq!(n.body("x")["groups"], json!(["default"]));
}

#[tokio::test]
async fn api_018_csv_a_device_with_no_group_keeps_its_networks_group() {
    let n = Node::standalone(OWN);
    assert_eq!(n.identified("192.168.2.40"), (None, vec!["iot".to_owned()]));
    n.csv_apply("name,ip\ncamera,192.168.2.40\n").await.unwrap();
    assert_eq!(
        n.identified("192.168.2.40"),
        (Some("camera".to_owned()), vec!["iot".to_owned()])
    );
    assert_eq!(
        n.body("camera"),
        json!({"name": "camera", "match": ["192.168.2.40"]})
    );
}

#[tokio::test]
async fn api_018_csv_a_new_entry_never_takes_a_device_out_of_its_networks_groups() {
    let n = Node::standalone(OWN);
    n.neighbors(&[("10.0.5.30", mac(0x30))]);
    let kids = (Some("kids-net".to_owned()), vec!["kids".to_owned()]);
    let text = "name,ip,mac,group\n\
        no-group,10.0.5.7,,\n\
        other-group,10.0.5.8,,Lab\n\
        narrow,10.0.5.64/26,,\n\
        by-mac,,aa:bb:cc:00:00:30,\n\
        same-group,10.0.5.9,,kids\n";
    let out = n.csv(text).await;
    for name in ["no-group", "other-group", "narrow", "by-mac"] {
        let e = entry(&out, name);
        assert_eq!(e.outcome, "conflict", "{e:?}");
        assert!(reason(e).contains("network of `kids-net`"), "{e:?}");
    }
    let same = entry(&out, "same-group");
    assert_eq!(same.outcome, "add", "{same:?}");
    let note = said(same);
    assert!(
        note.contains("takes `10.0.5.9` from `kids-net`") && note.contains("1 quick rule stop"),
        "{note}"
    );
    n.csv_apply(text).await.unwrap();
    assert_eq!(n.stored("client"), ["same-group"]);
    for ip in ["10.0.5.7", "10.0.5.8", "10.0.5.70", "10.0.5.30"] {
        assert_eq!(n.identified(ip), kids, "{ip}");
    }

    // A MAC this node doesn't see now can't be checked: it is said.
    let out = n.csv("name,mac\nnew,aa:bb:cc:00:00:31\n").await;
    let e = entry(&out, "new");
    assert_eq!(e.outcome, "add");
    assert!(
        said(e).contains("is not seen at an IPv4 address now") && said(e).contains("`kids-net`"),
        "{e:?}"
    );
    assert!(
        out.warnings[0].contains("only checked against what this node sees now"),
        "{out:?}"
    );
}

#[tokio::test]
async fn api_018_csv_a_network_device_the_file_adds_counts_too() {
    let n = Node::standalone(OWN);
    // The wide network comes last in the file.
    let out = n
        .csv("name,ip,group\ninside,10.7.1.5,\nnarrow,10.7.1.0/24,\nwide,10.7.0.0/16,kids\nfine,10.7.2.5,kids\n")
        .await;
    for name in ["inside", "narrow"] {
        let e = entry(&out, name);
        assert_eq!(e.outcome, "conflict", "{e:?}");
        assert!(reason(e).contains("network of `wide`"), "{e:?}");
    }
    assert_eq!(entry(&out, "wide").outcome, "add");
    assert_eq!(entry(&out, "fine").outcome, "add");
}

#[tokio::test]
async fn api_018_csv_a_network_without_explicit_groups_warns_and_one_that_differs_in_parts_conflicts()
 {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "plain",
        &json!({"name": "plain", "match": ["10.4.0.0/16"]}),
    );
    n.store(
        "client",
        "dflt",
        &json!({"name": "dflt", "match": ["10.5.0.0/16"], "groups": ["default"]}),
    );
    n.store(
        "client",
        "half",
        &json!({"name": "half", "match": ["192.168.0.0/16"], "groups": ["default"]}),
    );
    let out = n
        .csv("name,ip\na,10.4.0.1\nb,10.5.0.1\nc,192.168.2.9\nd,192.168.3.9\ne,192.168.0.0/22\n")
        .await;
    assert_eq!(entry(&out, "a").outcome, "add");
    assert!(
        said(entry(&out, "a")).contains("from `plain`: its name stops applying there"),
        "{out:#?}"
    );
    // Made in the UI with `default`, and `default` is what the new one gets there.
    assert_eq!(entry(&out, "b").outcome, "add");
    // In the iot network the new one would be `iot`, not `default`.
    assert_eq!(entry(&out, "c").outcome, "conflict", "{out:#?}");
    assert_eq!(entry(&out, "d").outcome, "add", "{out:#?}");
    // A network whose first address is `default` and part of which is the iot network.
    assert_eq!(entry(&out, "e").outcome, "conflict", "{out:#?}");
}

#[tokio::test]
async fn api_018_csv_the_mac_table_is_read_as_identification_reads_it() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "v6",
        &json!({"name": "v6", "match": ["2001:db8::6"]}),
    );
    n.neighbors(&[
        ("192.168.0.5", mac(0x40)),
        ("2001:db8::6", mac(0x41)),
        ("10.6.0.1", mac(5)),
        ("10.6.0.2", mac(0x42)),
    ]);
    let text = "name,ip,mac\nx,,aa:bb:cc:00:00:40\ny,,aa:bb:cc:00:00:41\nz,10.6.0.1,\nw,10.6.0.2,\nv,,aa:bb:cc:00:00:42\n";
    let out = n.csv(text).await;
    for (name, holder) in [("x", "homeassistant"), ("y", "v6")] {
        let e = entry(&out, name);
        assert_eq!(e.outcome, "conflict", "{e:?}");
        assert!(
            reason(e).contains(&format!("identifies `{holder}`")),
            "{e:?}"
        );
    }
    let z = entry(&out, "z");
    assert_eq!(z.outcome, "add");
    assert!(
        said(z).contains("identifies `homeassistant`, which wins"),
        "{z:?}"
    );
    // The MAC of one new row is at the address of another.
    assert_eq!(entry(&out, "w").outcome, "add");
    let v = entry(&out, "v");
    assert!(
        v.outcome == "conflict" && reason(v).contains("gives to another name"),
        "{v:?}"
    );
}

#[tokio::test]
async fn api_018_csv_a_routers_mac_counts_only_while_router_macs_is_on() {
    for on in [true, false] {
        let own = format!("{OWN}\n[clients]\nrouter_macs = {on}\n");
        let n = Node::standalone(&own);
        n.src.pipeline.neighbors.swap(MacTable::from_sources(
            [],
            [("192.168.0.5".parse().unwrap(), mac(0x50))],
            [],
            0,
        ));
        let out = n.csv("name,mac\nx,aa:bb:cc:00:00:50\n").await;
        let expected = if on { "conflict" } else { "add" };
        assert_eq!(
            entry(&out, "x").outcome,
            expected,
            "router_macs = {on}: {out:#?}"
        );
    }
}

#[tokio::test]
async fn api_018_csv_an_apply_stores_what_the_preview_showed_or_nothing() {
    let n = Node::standalone(OWN);
    let text = "name,ip,mac\nx,,aa:bb:cc:00:00:60\ny,10.2.0.2,\n";
    let seen = n.csv(text).await;
    assert_eq!(seen.summary["add"], 2);
    // The MAC is now seen at a device's address: the version did not change, the outcome did.
    n.neighbors(&[("192.168.0.5", mac(0x60))]);
    let e = n.csv_apply_of(text, &seen).await.unwrap_err();
    assert_eq!(e.code, Code::VersionConflict, "{e:?}");
    assert!(e.detail.contains("preview"), "{e:?}");
    // And the other way round: what was a conflict is now an add the preview didn't show.
    let narrowed = n.csv(text).await;
    assert_eq!(narrowed.summary["add"], 1);
    n.neighbors(&[]);
    let e = n.csv_apply_of(text, &narrowed).await.unwrap_err();
    assert_eq!(e.code, Code::VersionConflict, "{e:?}");
    // Another file, or no hash at all.
    let seen = n.csv(text).await;
    for (text, plan) in [
        ("name,ip\nq,10.2.0.3\n", seen.plan_hash.clone()),
        (text, None),
    ] {
        let e = n
            .api
            .settings_import(request(text, true, Some(seen.config_version), plan))
            .await
            .unwrap_err();
        assert_eq!(e.code, Code::VersionConflict, "{e:?}");
    }
    assert_eq!(n.stored("client"), Vec::<String>::new());
    assert_eq!((n.version(), n.reloads.load(Ordering::SeqCst)), (0, 0));
    // A change made since the preview is the version's own refusal.
    n.store(
        "client",
        "tv",
        &json!({"name": "tv", "match": ["10.0.0.9"]}),
    );
    let e = n.csv_apply_of(text, &seen).await.unwrap_err();
    assert_eq!(e.code, Code::VersionConflict, "{e:?}");
    assert!(e.detail.contains("version"), "{e:?}");
    assert!(n.csv_apply(text).await.unwrap().applied);
}

#[tokio::test]
async fn api_018_csv_a_client_id_is_warned_and_rows_without_a_name_are_left_out_and_counted() {
    let n = Node::standalone(OWN);
    let out = n
        .csv("name,match,gruop\npad,id:pad,x\n,10.2.0.1,\n,10.2.0.2,\nbad,nonsense,\n")
        .await;
    assert!(
        said(entry(&out, "pad")).contains("`id:pad` count as this device"),
        "{out:#?}"
    );
    let left = entry(&out, "2 rows without a name");
    assert_eq!(
        (left.outcome.as_str(), reason(left)),
        ("left_out", "rows 3, 4: no name")
    );
    assert_eq!((out.summary["left_out"], out.summary["refused"]), (1, 1));
    assert!(
        out.warnings.iter().any(|w| w == "ignored columns: gruop"),
        "{out:?}"
    );
    assert!(reason(entry(&out, "bad")).starts_with("row 5:"), "{out:#?}");
}

#[tokio::test]
async fn api_018_csv_what_an_entry_says_is_never_cut() {
    let n = Node::standalone(OWN);
    let list: Vec<String> = (1..=32)
        .map(|i| format!("2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:x}"))
        .collect();
    let out = n.csv(&format!("name,ip\nmany,{}\n", list.join("|"))).await;
    let text = said(entry(&out, "many"));
    assert!(!text.contains('~'), "{text}");
    for ip in &list {
        assert!(text.contains(ip.as_str()), "{ip} is not in {text}");
    }
}

#[tokio::test]
async fn api_018_csv_a_git_nodes_block_has_no_groups_line_for_a_device_without_one() {
    let mut c = super::config(OWN);
    c.cluster.config_source = telltale_config::SafeString::from("gitops");
    let n = Node::new(c, None, true);
    let done = n
        .csv_apply("name,ip,group\na,10.2.0.1,\nb,10.2.0.2,kids\n")
        .await
        .unwrap();
    let git = done.keep_in_git.unwrap();
    assert_eq!(git.matches("groups = ").count(), 1, "{git}");
    assert!(git.contains("groups = [\"kids\"]"), "{git}");
}

#[tokio::test]
async fn api_018_csv_refusals_bounds_and_who_may() {
    let n = Node::standalone(OWN);
    let ask = |mut r: SettingsImportRequest, kinds: &[&str]| {
        r.kinds = kinds.iter().map(|k| (*k).to_owned()).collect();
        n.api.settings_import(r)
    };
    let one = "name,ip\nx,10.2.0.1\n";
    // The page sends its default kinds.
    let out = ask(request(one, false, None, None), &["group", "client"])
        .await
        .unwrap();
    assert_eq!(out.summary["add"], 1);
    let e = ask(request(one, false, None, None), &["group"])
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "{e:?}");
    let e = ask(request("ip,group\n", false, None, None), &[])
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "{e:?}");
    assert!(e.detail.contains("CSV"), "{e:?}");
    let mut many = String::from("name,ip\n");
    for i in 0..501 {
        let _ = writeln!(many, "d{i},10.8.{}.{}", i / 250, i % 250 + 1);
    }
    let e = ask(request(&many, false, None, None), &[])
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::InvalidConfig, "{e:?}");
    assert!(e.hint.unwrap_or_default().contains("Split"));
    // No time left.
    let e = settings_import::run(
        Arc::clone(&n.src),
        request(one, false, None, None),
        1_800_000_000,
        Duration::ZERO,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, Code::Unavailable, "{e:?}");
    assert!(e.hint.unwrap_or_default().contains("Split"));
    assert_eq!(n.rows(), Vec::new());

    let replica = Node::promoted(OWN, INHERITED);
    replica.save_role(telltale_cluster::node::Role::Replica, 3);
    reload(&replica.src);
    for apply in [false, true] {
        let e = replica
            .api
            .settings_import(request(one, apply, Some(0), Some("h".to_owned())))
            .await
            .unwrap_err();
        assert_eq!(e.code, Code::Conflict, "{e:?}");
    }
    let pinned = Node::pinned(OWN);
    let seen = pinned.csv(one).await;
    let e = pinned.csv_apply_of(one, &seen).await.unwrap_err();
    assert_eq!(e.code, Code::ClusterPinned, "{e:?}");
    assert_eq!(pinned.rows(), Vec::new());
}

/// REQ: API-018, NFR-005 — the largest CSV an import takes, within the node's own time budget.
#[tokio::test]
async fn api_018_csv_five_hundred_devices_within_the_budget() {
    let n = Node::standalone(OWN);
    let mut text = String::from("name,ip,mac\n");
    for i in 0..500u32 {
        let _ = writeln!(
            text,
            "d{i},10.8.{}.{},aa:bb:cc:01:{:02x}:{:02x}",
            i / 250,
            i % 250 + 1,
            i / 256,
            i % 256
        );
    }
    let started = std::time::Instant::now();
    let seen = n.csv(&text).await;
    let preview = started.elapsed();
    assert_eq!(seen.summary["add"], 500);
    let done = n.csv_apply_of(&text, &seen).await.unwrap();
    assert!(done.applied);
    println!(
        "500 devices: preview {preview:?}, preview and apply {:?}",
        started.elapsed()
    );
}

/// A device with a group and a quick rule, named by an address only (no network device).
const BY_ADDRESS: &str = r#"
[[group]]
name = "kids"
priority = 10

[[client]]
name = "tablet"
match = ["192.168.0.30"]
groups = ["kids"]

[[rule]]
id = "r1"
action = "block"
domain = "games.example"
devices = ["tablet"]
"#;

const UNSEEN: &str = "is not seen at an IPv4 address now";

#[tokio::test]
async fn api_018_csv_an_unseen_mac_is_said_beside_any_device_with_groups_or_rules() {
    let text = "name,mac\nx,aa:bb:cc:00:00:30\n";
    let n = Node::standalone(BY_ADDRESS);
    let out = n.csv(text).await;
    let note = said(entry(&out, "x"));
    assert!(note.contains(UNSEEN) && note.contains("`tablet`"), "{note}");
    // A device this file gives a group counts too; with nobody to take from, nothing is said.
    let n = Node::standalone("");
    let out = n
        .csv("name,ip,mac,group\nx,,aa:bb:cc:00:00:30,\nnew,10.1.0.1,,default\n")
        .await;
    assert!(said(entry(&out, "x")).contains("`new`"), "{out:#?}");
    let out = n.csv(text).await;
    assert!(!said(entry(&out, "x")).contains(UNSEEN), "{out:#?}");
}

#[tokio::test]
async fn api_018_csv_a_mac_seen_over_ipv6_only_is_not_checked() {
    let n = Node::standalone(OWN);
    let text = "name,mac\nx,aa:bb:cc:00:00:30\n";
    n.neighbors(&[("fe80::1234", mac(0x30))]);
    let out = n.csv(text).await;
    assert!(said(entry(&out, "x")).contains(UNSEEN), "{out:#?}");
    n.neighbors(&[("fe80::1234", mac(0x30)), ("10.9.0.30", mac(0x30))]);
    let out = n.csv(text).await;
    assert!(!said(entry(&out, "x")).contains(UNSEEN), "{out:#?}");
}

#[tokio::test]
async fn api_018_csv_a_network_the_file_adds_counts_for_a_device_with_a_wider_one() {
    let n = Node::standalone(OWN);
    let out = n
        .csv("name,ip,group\nlab-net,10.7.0.0/24,kids\nother,10.7.0.5|172.16.0.0/16,\n")
        .await;
    let e = entry(&out, "other");
    assert_eq!(e.outcome, "conflict", "{out:#?}");
    assert!(reason(e).contains("network of `lab-net`"), "{e:?}");
    assert_eq!(entry(&out, "lab-net").outcome, "add");
    // A device's own network is not one it takes an address from.
    let out = n.csv("name,ip\nself,10.8.0.0/24|10.8.0.5\n").await;
    let e = entry(&out, "self");
    assert_eq!(e.outcome, "add", "{e:?}");
    assert!(!said(e).contains("from `self`"), "{e:?}");
}

#[tokio::test]
async fn api_018_csv_a_network_that_is_left_out_is_not_named_to_the_others() {
    let n = Node::standalone(OWN);
    // `early` has the wider network, so it is decided before `gone`, which is left out: its
    // second address is taken.
    let out = n
        .csv("name,ip\nearly,10.7.0.5|172.20.0.0/16\ngone,10.7.0.0/24|192.168.0.5\n")
        .await;
    assert_eq!(entry(&out, "gone").outcome, "conflict", "{out:#?}");
    let e = entry(&out, "early");
    assert_eq!(e.outcome, "add", "{out:#?}");
    assert!(!said(e).contains("`gone`"), "{e:?}");
}

#[tokio::test]
async fn api_018_csv_a_name_that_reads_as_an_address_is_said() {
    let own = format!(
        "{OWN}\n[[rule]]\nid = \"r2\"\naction = \"block\"\ndomain = \"x.example\"\ndevices = [\"10.6.0.50\"]\n"
    );
    let n = Node::standalone(&own);
    let out = n
        .csv("name,ip\n10.6.0.50,10.6.0.99\n10.6.0.60,10.6.0.60\nplain,10.6.0.61\n")
        .await;
    assert!(
        said(entry(&out, "10.6.0.50")).contains("that 1 quick rule(s) list"),
        "{out:#?}"
    );
    assert!(
        said(entry(&out, "10.6.0.60")).contains("reads as an address"),
        "{out:#?}"
    );
    assert!(
        !said(entry(&out, "plain")).contains("reads as an address"),
        "{out:#?}"
    );
}

#[tokio::test]
async fn api_018_csv_why_a_device_is_left_out_is_not_cut() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "a-device-with-a-rather-long-name-in-the-hall-cupboard",
        &json!({"name": "a-device-with-a-rather-long-name-in-the-hall-cupboard", "match": ["10.1.0.1"], "groups": ["kids", "Lab"]}),
    );
    let out = n
        .csv("name,ip,group,kind\na-device-with-a-rather-long-name-in-the-hall-cupboard,2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff,default,printer\n")
        .await;
    let why = reason(&out.entries[0]);
    assert!(
        why.chars().count() > 160 && why.ends_with("its kind differs"),
        "{why}"
    );
}
