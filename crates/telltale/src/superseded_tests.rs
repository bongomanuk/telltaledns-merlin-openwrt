// REQ: CLU-005, CLU-003, CLU-013 (ADR-338; GitHub issue #271) — what a node stored while it was
// primary, once it follows a newer primary's version. Built on the replication tests' helpers and
// the real `apply`, follower start, offline promote, `gather` and `publish`.

use serde_json::Value;

use super::tests::*;
use super::*;
use crate::managed;

/// One entry of every kind an override replaces or hides by name, and every one-of section, as
/// the merge reads them. Some sections differ from their defaults, the rest are stored as they are.
const EVERYTHING: &str = r#"
[[upstream]]
name = "u1"
url = "udp://192.0.2.9"

[[upstream_group]]
name = "default"
members = ["u1"]

[[list]]
name = "l1"
url = "https://lists.example.test/l.txt"

[[service]]
id = "myapp"
rules = ["example.org"]

[[schedule]]
name = "bedtime"
action = "block_all"

[[schedule.window]]
days = ["daily"]
start = "21:00"
end = "07:00"

[[group]]
name = "kids"
lists = ["l1"]
schedules = ["bedtime"]

[[client]]
name = "tv"
match = ["192.168.1.9"]
groups = ["kids"]

[[record]]
name = "nas.home.arpa"
type = "A"
value = "192.168.1.5"
ttl = 300

[[record]]
name = "nas.home.arpa"
type = "AAAA"
value = "fd00::5"

[[rule]]
id = "r1"
action = "block"
domain = "example.org"

[[anomaly_mute]]
name = "m1"
devices = ["tv"]
kinds = ["rate_spike"]

[[alerts.destination]]
name = "hook"
type = "webhook"
url = "https://hooks.example.test/a"

[[alerts.rule]]
name = "down"
when = "upstream_down"
to = ["hook"]

[[telemetry.sink]]
name = "siem"
type = "syslog"
address = "udp://192.0.2.5:514"

[[zone]]
name = "lab.zone.test"

[[zone.record]]
name = "a.lab.zone.test"
type = "A"
value = "192.0.2.1"

[[kubernetes.map]]
namespace = "kid*"
group = "kids"

[ratelimit]
queries = 50

[outbound]
proxy = "http://proxy.example.test:3128"

[telemetry.anomaly]
volume_floor = 7
"#;

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap()
}

fn hidden() -> String {
    managed::HIDDEN.to_owned()
}

/// `(kind, name, body)` rows for everything in [`EVERYTHING`].
#[allow(clippy::too_many_lines)] // one row for every kind
fn every_row() -> Vec<(&'static str, String, String)> {
    let c: Config = toml::from_str(EVERYTHING).unwrap();
    let mut rows = vec![
        (managed::UPSTREAM, "u1".to_owned(), json(&c.upstream[0])),
        (
            managed::UPSTREAM_GROUP,
            "default".to_owned(),
            json(&c.upstream_group[0]),
        ),
        (managed::LIST, "l1".to_owned(), json(&c.list[0])),
        (managed::SERVICE, "myapp".to_owned(), json(&c.service[0])),
        (
            managed::SCHEDULE,
            "bedtime".to_owned(),
            json(&c.schedule[0]),
        ),
        (managed::GROUP, "kids".to_owned(), json(&c.group[0])),
        (managed::CLIENT, "tv".to_owned(), json(&c.client[0])),
        (
            managed::RECORD,
            "nas.home.arpa".to_owned(),
            r#"[{"type":"a","value":"192.168.1.5","ttl":300},{"type":"AAAA","value":"fd00::5"}]"#
                .to_owned(),
        ),
        (
            managed::FORWARD,
            "corp.example".to_owned(),
            r#"{"servers":["192.0.2.53","udp://192.0.2.54"]}"#.to_owned(),
        ),
        (
            managed::FORWARD,
            "stub.example".to_owned(),
            r#"{"servers":["192.0.2.55"],"stub":true}"#.to_owned(),
        ),
        (managed::RULE, "r1".to_owned(), json(&c.rule[0])),
        (
            managed::ANOMALY_MUTE,
            "m1".to_owned(),
            json(&c.anomaly_mute[0]),
        ),
        (
            managed::ALERT_DESTINATION,
            "hook".to_owned(),
            json(&c.alerts.destination[0]),
        ),
        (
            managed::ALERT_RULE,
            "down".to_owned(),
            json(&c.alerts.rule[0]),
        ),
        (
            managed::TELEMETRY_SINK,
            "siem".to_owned(),
            json(&c.telemetry.sink[0]),
        ),
        (managed::ZONE, "lab.zone.test".to_owned(), json(&c.zone[0])),
        (
            managed::KUBERNETES_MAP,
            c.kubernetes.map[0].key(),
            json(&c.kubernetes.map[0]),
        ),
        (managed::UPSTREAM, "gone".to_owned(), hidden()),
        (managed::RECORD, "old.home.arpa".to_owned(), hidden()),
        (managed::FORWARD, "old.example".to_owned(), hidden()),
    ];
    let one_of = [
        (managed::RATELIMIT, json(&c.ratelimit)),
        (managed::EXCLUSIONS, json(&c.exclusions)),
        (managed::SIMULATE, json(&c.simulate)),
        (managed::REVERSE_DNS, json(&c.reverse_dns)),
        (managed::ROLLOUT, json(&c.cluster.rollout)),
        (managed::OUTBOUND_PROXY, json(&c.outbound)),
        (managed::DNSSEC, json(&c.dnssec)),
        (managed::SPECIAL, json(&c.special)),
        (managed::SLO, json(&c.slo)),
        (managed::UPSTREAM_CHECK, json(&c.upstream_check)),
        (managed::LOCAL, json(&c.local)),
        (managed::IDENTIFY, json(&c.identify)),
        (
            managed::ALERTS_SETTINGS,
            r#"{"interval_secs":30}"#.to_owned(),
        ),
        (managed::ACCESS, json(&c.access)),
        (managed::AGENTS, json(&c.agents)),
        (managed::UPDATES, json(&c.updates)),
        (managed::PROBE, json(&c.probe)),
        (managed::DRILL, json(&c.drill)),
        (managed::CLIENTS_SETTINGS, json(&c.clients)),
        (managed::FILTER_SETTINGS, json(&c.filter)),
        (
            managed::KUBERNETES_SETTINGS,
            json(&managed::KubernetesSettings::default()),
        ),
        (
            managed::ANOMALY_SETTINGS,
            r#"{"disabled_kinds":[],"volume_floor":7}"#.to_owned(),
        ),
    ];
    rows.extend(
        one_of
            .into_iter()
            .map(|(kind, body)| (kind, "default".to_owned(), body)),
    );
    rows
}

fn state(dir: &Path) -> telltale_store::state::State {
    telltale_store::state::State::open(&dir.join("state.db")).unwrap()
}

/// `kind name` of every set-aside entry of the node at `dir`, sorted.
fn set_aside(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = state(dir)
        .set_aside_rows()
        .unwrap()
        .into_iter()
        .map(|s| format!("{} {}", s.entry.kind, s.entry.name))
        .collect();
    v.sort();
    v
}

/// Arrays sorted at every depth: the same content whatever the order.
fn unordered(v: &Value) -> Value {
    match v {
        Value::Array(a) => {
            let mut a: Vec<Value> = a.iter().map(unordered).collect();
            a.sort_by_key(Value::to_string);
            Value::Array(a)
        }
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| (k.clone(), unordered(v))).collect())
        }
        other => other.clone(),
    }
}

/// The same shared content, order aside; names the section that differs.
fn assert_same(got: &Value, want: &Value) {
    let (got, want) = (unordered(got), unordered(want));
    let keys = |v: &Value| -> std::collections::BTreeSet<String> {
        v.as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default()
    };
    for k in keys(&got).union(&keys(&want)) {
        assert_eq!(got.get(k), want.get(k), "section `{k}`");
    }
}

/// The node at `dir` as first primary with every kind of entry stored, and what it published.
async fn primary_with_everything(dir: &Path) -> (Config, Vec<PathBuf>, Value) {
    let (own, files) = first_primary(dir);
    let s = state(dir);
    for (kind, name, body) in every_row() {
        s.put_managed(kind, &name, &body, None, None, 1, "admin")
            .unwrap();
    }
    drop(s);
    let refused = effective_received_checked(&own).1.into_parts().1;
    assert_eq!(refused, None, "the stored entries apply");
    let sent = publish_as_primary(dir, &own).await;
    (own, files, sent)
}

// REQ: CLU-005, CLU-003 (ADR-338) — a handover and back with nothing changed in between sets
// nothing aside, whatever the kind of entry, and the node publishes the same shared content.
#[tokio::test]
async fn clu_005_a_handover_with_no_change_keeps_every_stored_entry() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files, sent) = primary_with_everything(dir.path()).await;
    let bytes = serde_json::to_vec(&sent).unwrap();
    follow(dir.path(), &files, &bytes, (3, 50), |m| {
        m.base = Some((2, 1));
    })
    .await
    .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
    set_role(dir.path(), Role::Primary, 4);
    let (_, again) = run_and_publish(dir.path(), &own).await;
    assert_same(&again, &sent);
}

// REQ: CLU-005, CLU-003 (ADR-338) — only what the other primary changed or deleted is set aside,
// readable with its body, and the node that takes over again publishes that primary's content.
#[tokio::test]
async fn clu_005_only_entries_that_differ_are_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files, sent) = primary_with_everything(dir.path()).await;
    let mut newer = sent.clone();
    for r in newer["record"].as_array_mut().unwrap() {
        if r["type"] == "AAAA" {
            r["value"] = "fd00::6".into();
        }
    }
    // A version without rules says nothing of them.
    newer.as_object_mut().unwrap().remove("rule");
    newer["ratelimit"]["queries"] = 5000.into();
    let bytes = serde_json::to_vec(&newer).unwrap();
    follow(dir.path(), &files, &bytes, (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(
        set_aside(dir.path()),
        ["ratelimit default", "record nas.home.arpa", "rule r1"]
    );
    let kept = state(dir.path()).set_aside_rows().unwrap();
    assert!(
        kept.iter()
            .any(|k| k.entry.body.contains("fd00::5") && (k.epoch, k.seq) == (3, 50)),
        "{kept:?}"
    );
    set_role(dir.path(), Role::Primary, 4);
    let (_, again) = run_and_publish(dir.path(), &own).await;
    assert_same(&again, &newer);
}

/// A first primary with one stored name, published.
async fn primary_with_a_name(dir: &Path) -> (Config, Vec<PathBuf>, Vec<u8>) {
    let (own, files) = first_primary(dir);
    save(
        dir,
        managed::RECORD,
        "app.lab.test",
        r#"[{"type":"A","value":"10.0.0.1"}]"#,
    );
    let sent = publish_as_primary(dir, &own).await;
    (own, files, serde_json::to_vec(&sent).unwrap())
}

/// A version's shared configuration without any local name.
fn nothing() -> Vec<u8> {
    b"{}".to_vec()
}

// REQ: CLU-005 (ADR-338, ADR-048) — an emergency primary that keeps a version of this node's own
// term changes nothing: what this node stored since stays, and it publishes it when it takes over.
#[tokio::test]
async fn clu_005_an_emergency_version_of_the_own_term_sets_nothing_aside() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files, _) = primary_with_a_name(dir.path()).await;
    follow(dir.path(), &files, &nothing(), (3, 50), |m| {
        m.emergency = true;
        m.base = Some((2, 1));
    })
    .await
    .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
    set_role(dir.path(), Role::Primary, 4);
    let (run, sent) = run_and_publish(dir.path(), &own).await;
    assert_eq!(app_addresses(&run), ["10.0.0.1"]);
    assert_eq!(sent["record"][0]["value"], "10.0.0.1");
}

// REQ: CLU-005 (ADR-338, ADR-048) — an emergency primary that keeps a later primary's version
// carries that version's content, and it counts.
#[tokio::test]
async fn clu_005_an_emergency_version_of_a_later_term_sets_entries_aside() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, _) = primary_with_a_name(dir.path()).await;
    follow(dir.path(), &files, &nothing(), (4, 60), |m| {
        m.emergency = true;
        m.base = Some((3, 50));
    })
    .await
    .unwrap();
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005 (ADR-338) — which versions count, with and without `base`.
#[test]
fn clu_005_which_versions_replace_stored_entries() {
    use crate::superseded::from_later_term;
    let mut m = ClusterManifest {
        epoch: 3,
        primary: "b".into(),
        ..ClusterManifest::default()
    };
    assert!(from_later_term(&m, "a", 2), "no base: an older primary's");
    assert!(from_later_term(&m, "a", 3), "two primaries of one epoch");
    assert!(!from_later_term(&m, "a", 4), "older than this node's term");
    assert!(!from_later_term(&m, "b", 0), "its own version");
    m.emergency = true;
    assert!(!from_later_term(&m, "a", 0), "an emergency with no base");
    m.base = Some((2, 9));
    assert!(from_later_term(&m, "a", 1));
    assert!(!from_later_term(&m, "a", 2));
}

/// This node's pin state as a primary that pinned holds it, with a rollout in progress.
fn pin(dir: &Path) -> telltale_cluster::sync::PinInfo {
    let cdir = node::dir_of(dir);
    let pin = telltale_cluster::sync::PinInfo {
        to: (2, 1),
        since_ms: 1,
        by: "admin".into(),
        reason: "test".into(),
    };
    let mut state = rollout::State::load(&cdir);
    state.pinned = Some(pin.clone());
    state.active = Some(rollout::Active {
        version: (2, 2),
        stable: (2, 1),
        started_ms: 1,
        bake_secs: 60,
        canaries: Vec::new(),
        before_pct: None,
    });
    state.save(&cdir).unwrap();
    std::fs::write(cdir.join(rollout::PINNED), b"{}").unwrap();
    pin
}

// REQ: CLU-013, CLU-005 (ADR-338, ADR-116) — this node's pin carried over by the next primary
// keeps the pin and what is stored; once it is removed there, both go, and the rest of the
// rollout state stays.
#[tokio::test]
async fn clu_013_a_pin_carried_over_keeps_stored_entries_until_it_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files, _) = primary_with_a_name(dir.path()).await;
    let mine = pin(dir.path());
    let cdir = node::dir_of(dir.path());
    follow(dir.path(), &files, &nothing(), (3, 50), |m| {
        m.pinned = Some(mine.clone());
    })
    .await
    .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
    assert_eq!(rollout::State::load(&cdir).pinned, Some(mine));
    assert!(cdir.join(rollout::PINNED).exists());
    // Unpinning here, as its primary again, gives back what it stored.
    set_role(dir.path(), Role::Primary, 4);
    assert_eq!(app_addresses(&unpinned(&own)), ["10.0.0.1"]);
    // Unpinned on the other primary instead: a version with no pin.
    follow(dir.path(), &files, &nothing(), (5, 70), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
    let after = rollout::State::load(&cdir);
    assert_eq!(after.pinned, None);
    assert!(after.active.is_some(), "the rest of rollout.json stays");
    assert!(!cdir.join(rollout::PINNED).exists());
}

// REQ: CLU-013 (ADR-338) — a newer primary pinned to something else replaces this node's pin.
#[tokio::test]
async fn clu_013_another_pin_replaces_this_nodes_own() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, _) = primary_with_a_name(dir.path()).await;
    let mine = pin(dir.path());
    let cdir = node::dir_of(dir.path());
    follow(dir.path(), &files, &nothing(), (3, 50), |m| {
        m.pinned = Some(telltale_cluster::sync::PinInfo {
            to: (3, 40),
            since_ms: 9,
            ..mine.clone()
        });
    })
    .await
    .unwrap();
    assert_eq!(rollout::State::load(&cdir).pinned, None);
    assert!(!cdir.join(rollout::PINNED).exists());
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005 (ADR-338, ADR-051) — a change made here that was never published is set aside and
// can be read; what was published and is unchanged stays.
#[tokio::test]
async fn clu_005_a_change_no_other_node_saw_is_set_aside_and_readable() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, sent) = primary_with_a_name(dir.path()).await;
    save(
        dir.path(),
        managed::RECORD,
        "late.lab.test",
        r#"[{"type":"A","value":"10.0.0.9"}]"#,
    );
    follow(dir.path(), &files, &sent, (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), ["record late.lab.test"]);
    let mut own = Config::default();
    own.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let list = |json: bool| {
        let mut out = Vec::new();
        crate::cluster::set_aside(&own, &mut out, json);
        String::from_utf8(out).unwrap()
    };
    let table = list(false);
    assert!(
        table.contains("3.50  record  late.lab.test  admin"),
        "{table}"
    );
    assert!(
        !table.contains("10.0.0.9"),
        "no contents in the table: {table}"
    );
    let full: Value = serde_json::from_str(&list(true)).unwrap();
    assert_eq!(full[0]["body"][0]["value"], "10.0.0.9", "{full}");
}

/// [`at_follower_start`](crate::superseded::at_follower_start) on the node at `dir`.
async fn start_as_follower(dir: &Path, files: &[PathBuf]) {
    let cluster = Cluster::new(node::Identity::load(dir).unwrap().unwrap(), "0.1.0");
    let src = Arc::new(crate::http::tests::sources_in(dir));
    crate::superseded::at_follower_start(&cluster, files, &src)
        .await
        .unwrap();
}

// REQ: CLU-005 (ADR-338) — a node demoted but not yet given a newer version keeps what it stored:
// it is all it has if the new primary goes away first.
#[tokio::test]
async fn clu_005_a_demoted_node_keeps_entries_until_a_newer_version() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, _) = primary_with_a_name(dir.path()).await;
    set_role(dir.path(), Role::Replica, 3);
    write_applied_at(
        dir.path(),
        &cluster_id(dir.path()),
        &Config::default(),
        (1, 5),
    );
    start_as_follower(dir.path(), &files).await;
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
}

// REQ: CLU-005 (ADR-338) — a follower that already has the newer version (an upgrade, or a stop
// after applying it) sets aside when it starts; a node that is primary never does.
#[tokio::test]
async fn clu_005_a_follower_start_sets_aside_and_a_primary_start_does_not() {
    for (role, expected) in [
        (Role::Replica, vec!["record app.lab.test".to_owned()]),
        (Role::Primary, Vec::new()),
        (Role::Emergency, Vec::new()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (_, files) = first_primary(dir.path());
        save(
            dir.path(),
            managed::RECORD,
            "app.lab.test",
            r#"[{"type":"A","value":"10.0.0.1"}]"#,
        );
        set_role(dir.path(), role, 3);
        write_applied_at(
            dir.path(),
            &cluster_id(dir.path()),
            &Config::default(),
            (3, 50),
        );
        start_as_follower(dir.path(), &files).await;
        assert_eq!(set_aside(dir.path()), expected, "{role:?}");
    }
}

// REQ: CLU-005 (ADR-338) — `telltale cluster promote` on a node that never started as a follower
// sets aside first.
#[tokio::test]
async fn clu_005_an_offline_promotion_sets_aside_first() {
    let dir = tempfile::tempdir().unwrap();
    let (own, _) = first_primary(dir.path());
    save(
        dir.path(),
        managed::RECORD,
        "app.lab.test",
        r#"[{"type":"A","value":"10.0.0.1"}]"#,
    );
    set_role(dir.path(), Role::Replica, 3);
    write_applied_at(
        dir.path(),
        &cluster_id(dir.path()),
        &Config::default(),
        (3, 50),
    );
    let mut out = Vec::new();
    let code = crate::cluster::promote_offline(&own, &mut out, false);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS),
        "{out}"
    );
    assert!(out.contains("Set aside record `app.lab.test`"), "{out}");
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005, CLU-004 (ADR-338) — when the stored entries can't be opened, the version still
// takes effect (`follow` checks the reload), `apply` says so, and the next try finishes.
#[tokio::test]
async fn clu_005_a_failure_to_set_aside_is_reported_and_tried_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, _) = primary_with_a_name(dir.path()).await;
    let (db, aside) = (dir.path().join("state.db"), dir.path().join("state.real"));
    std::fs::rename(&db, &aside).unwrap();
    std::fs::create_dir(&db).unwrap();
    let e = follow(dir.path(), &files, &nothing(), (3, 50), |_| {})
        .await
        .unwrap_err();
    assert!(e.starts_with(telltale_cluster::net::IN_USE_BUT), "{e}");
    assert!(e.contains("couldn't be set aside"), "{e}");
    std::fs::remove_dir(&db).unwrap();
    std::fs::rename(&aside, &db).unwrap();
    follow(dir.path(), &files, &nothing(), (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-006 (ADR-338) — what is this node's own stays: its listening interfaces, `node_only`
// upstreams, groups and sinks, and a proxy saved on a node that keeps its own `[outbound]`.
#[tokio::test]
async fn clu_006_entries_of_this_node_only_stay() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files) = first_primary(dir.path());
    let text = std::fs::read_to_string(&files[0]).unwrap();
    std::fs::write(&files[0], format!("{text}[outbound]\nnode_only = true\n")).unwrap();
    for (kind, name, body) in [
        (
            managed::UPSTREAM,
            "here",
            r#"{"name":"here","url":"udp://192.0.2.1","node_only":true}"#,
        ),
        (
            managed::UPSTREAM_GROUP,
            "here-g",
            r#"{"name":"here-g","members":["here"],"node_only":true}"#,
        ),
        (
            managed::TELEMETRY_SINK,
            "here-s",
            r#"{"name":"here-s","type":"stdout","node_only":true}"#,
        ),
        (
            managed::LISTEN_INTERFACES,
            "default",
            r#"{"interfaces":["lo"]}"#,
        ),
        (
            managed::OUTBOUND_PROXY,
            "default",
            r#"{"proxy":"http://here.example:3128"}"#,
        ),
    ] {
        save(dir.path(), kind, name, body);
    }
    follow(dir.path(), &files, &nothing(), (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
}

// REQ: CLU-006 (ADR-338) — a `node_only` group that names an upstream the newer primary deleted
// goes too: kept, it would have the whole merge refused.
#[tokio::test]
async fn clu_006_a_node_only_group_that_would_have_the_merge_refused_is_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files) = first_primary(dir.path());
    save(
        dir.path(),
        managed::UPSTREAM,
        "shared-up",
        r#"{"name":"shared-up","url":"udp://192.0.2.1"}"#,
    );
    save(
        dir.path(),
        managed::UPSTREAM,
        "here",
        r#"{"name":"here","url":"udp://192.0.2.2","node_only":true}"#,
    );
    save(
        dir.path(),
        managed::UPSTREAM_GROUP,
        "broken",
        r#"{"name":"broken","members":["shared-up"],"node_only":true}"#,
    );
    save(
        dir.path(),
        managed::UPSTREAM_GROUP,
        "fine",
        r#"{"name":"fine","members":["here"],"node_only":true}"#,
    );
    follow(dir.path(), &files, &nothing(), (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(
        set_aside(dir.path()),
        ["upstream shared-up", "upstream_group broken"]
    );
    set_role(dir.path(), Role::Primary, 4);
    assert_eq!(effective_received_checked(&own).1.into_parts().1, None);
}

// REQ: CLU-005, OBS-010, OBS-047 (ADR-338) — an entry that holds back what this node's own file
// defines (a removed event sink, anomaly keys set back to their defaults) agrees with a version
// that sends none, stays, and so the file's value doesn't return to the cluster.
#[tokio::test]
async fn clu_005_entries_that_hold_back_the_nodes_own_file_stay() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files) = first_primary(dir.path());
    let text = std::fs::read_to_string(&files[0]).unwrap();
    let text = format!(
        "{text}[[telemetry.sink]]\nname = \"filed\"\ntype = \"stdout\"\n[telemetry.anomaly]\nvolume_floor = 5\n"
    );
    std::fs::write(&files[0], &text).unwrap();
    let own: Config = toml::from_str(&text).unwrap();
    save(
        dir.path(),
        managed::TELEMETRY_SINK,
        "filed",
        managed::HIDDEN,
    );
    save(
        dir.path(),
        managed::ANOMALY_SETTINGS,
        "default",
        r#"{"disabled_kinds":[],"volume_floor":0}"#,
    );
    let sent = publish_as_primary(dir.path(), &own).await;
    assert!(sent.get("telemetry").is_none(), "{sent}");
    let bytes = serde_json::to_vec(&sent).unwrap();
    follow(dir.path(), &files, &bytes, (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
    set_role(dir.path(), Role::Primary, 4);
    let (_, again) = run_and_publish(dir.path(), &own).await;
    assert!(again.get("telemetry").is_none(), "{again}");
}

// REQ: CLU-005 (ADR-338) — a term recorded for another cluster counts for nothing.
#[tokio::test]
async fn clu_005_another_clusters_term_counts_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files) = first_primary(dir.path());
    save(
        dir.path(),
        managed::RECORD,
        "app.lab.test",
        r#"[{"type":"A","value":"10.0.0.1"}]"#,
    );
    state(dir.path())
        .record_cluster_term("another-cluster", 99)
        .unwrap();
    follow(dir.path(), &files, &nothing(), (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005 (ADR-338) — every kind of stored entry is either this node's own or compared with
// the followed version: a new kind has to say which here.
#[test]
fn clu_005_every_stored_kind_is_compared_or_node_local() {
    let mut kinds = 0;
    for line in include_str!("managed.rs").lines() {
        let Some(rest) = line.strip_prefix("pub(crate) const ") else {
            continue;
        };
        let Some((_, value)) = rest.split_once(": &str = \"") else {
            continue;
        };
        let kind = value.trim_end_matches("\";");
        kinds += 1;
        assert!(
            kind == managed::LISTEN_INTERFACES || crate::superseded::shared_kind(kind),
            "the stored kind `{kind}` is neither compared nor node-local"
        );
    }
    assert!(kinds >= 40, "the scan found {kinds} kinds");
}

/// `(name, address)` of every local name in `c`, sorted.
fn names_in(c: &Config) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = c
        .record
        .iter()
        .map(|r| (r.name.to_string(), r.value.to_string()))
        .collect();
    v.sort();
    v
}

/// The shared sections of a version with these local names.
fn version_with(names: &[(&str, &str)]) -> Vec<u8> {
    let records: Vec<Value> = names
        .iter()
        .map(|(n, v)| serde_json::json!({ "name": n, "type": "A", "value": v }))
        .collect();
    serde_json::to_vec(&serde_json::json!({ "record": records })).unwrap()
}

// REQ: CLU-005, CLU-003 (ADR-338; GitHub issue #271) — an entry that says the same as the first
// version followed (a hidden name that version doesn't have, a value it does) is kept then, and
// compared again with every version after it: one that no longer agrees is set aside, so it hides,
// changes or brings back nothing when this node takes over.
#[tokio::test]
async fn clu_005_an_entry_that_agrees_at_first_is_set_aside_once_a_later_version_differs() {
    let dir = tempfile::tempdir().unwrap();
    let (own, files) = first_primary(dir.path());
    for (name, body) in [
        ("again.lab.test", hidden()),
        (
            "moved.lab.test",
            r#"[{"type":"A","value":"10.0.0.1"}]"#.to_owned(),
        ),
        (
            "gone.lab.test",
            r#"[{"type":"A","value":"10.0.0.2"}]"#.to_owned(),
        ),
    ] {
        save(dir.path(), managed::RECORD, name, &body);
    }
    publish_as_primary(dir.path(), &own).await;
    let same = version_with(&[
        ("moved.lab.test", "10.0.0.1"),
        ("gone.lab.test", "10.0.0.2"),
    ]);
    follow(dir.path(), &files, &same, (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new(), "all agree");
    // The same primary then creates the hidden name, changes one value and deletes the other.
    let later = version_with(&[
        ("again.lab.test", "10.0.0.3"),
        ("moved.lab.test", "10.0.0.4"),
    ]);
    follow(dir.path(), &files, &later, (3, 51), |_| {})
        .await
        .unwrap();
    assert_eq!(
        set_aside(dir.path()),
        [
            "record again.lab.test",
            "record gone.lab.test",
            "record moved.lab.test"
        ]
    );
    set_role(dir.path(), Role::Primary, 4);
    let (run, _) = run_and_publish(dir.path(), &own).await;
    assert_eq!(
        names_in(&run),
        [
            ("again.lab.test".to_owned(), "10.0.0.3".to_owned()),
            ("moved.lab.test".to_owned(), "10.0.0.4".to_owned()),
        ]
    );
}

// REQ: CLU-005, CLU-010 (ADR-338) — keys of `telemetry` and `cluster` that a newer primary added
// don't stop the comparison, as they don't stop the version being applied.
#[tokio::test]
async fn clu_005_keys_a_newer_primary_added_dont_stop_the_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, sent) = primary_with_a_name(dir.path()).await;
    let mut newer: Value = serde_json::from_slice(&sent).unwrap();
    newer["telemetry"] = serde_json::json!({ "added_later": 1, "anomaly": { "added_later": 2 } });
    newer["cluster"] = serde_json::json!({ "added_later": true });
    let bytes = serde_json::to_vec(&newer).unwrap();
    follow(dir.path(), &files, &bytes, (3, 50), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
    follow(dir.path(), &files, &nothing(), (3, 51), |_| {})
        .await
        .unwrap();
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005 (ADR-338) — a node that has become primary while a version arrived leaves it: the
// version isn't written as the one to carry on from, and nothing stored is set aside.
#[tokio::test]
async fn clu_005_a_node_that_became_primary_leaves_the_version() {
    let dir = tempfile::tempdir().unwrap();
    let (_, files, _) = primary_with_a_name(dir.path()).await;
    let e = follow(dir.path(), &files, &nothing(), (3, 50), |_| {
        set_role(dir.path(), Role::Primary, 4);
    })
    .await
    .unwrap_err();
    assert!(e.contains("became the primary"), "{e}");
    assert!(!node::dir_of(dir.path()).join("applied.json").exists());
    assert_eq!(set_aside(dir.path()), Vec::<String>::new());
}

/// A replica at `dir` that stored a name as primary, and applied a later version without it.
fn replica_with_a_replaced_name(dir: &Path) -> (Vec<PathBuf>, Sources, Arc<Cluster>) {
    let (_, files) = first_primary(dir);
    save(
        dir,
        managed::RECORD,
        "app.lab.test",
        r#"[{"type":"A","value":"10.0.0.1"}]"#,
    );
    set_role(dir, Role::Replica, 3);
    write_applied_at(dir, &cluster_id(dir), &Config::default(), (3, 50));
    let mut src = crate::http::tests::sources_in(dir);
    src.config_files.clone_from(&files);
    let cluster = Cluster::new(node::Identity::load(dir).unwrap().unwrap(), "0.1.0");
    (files, src, cluster)
}

// REQ: CLU-005 (ADR-338) — promoting a running node (API, takeover) sets aside before the role
// changes.
#[test]
fn clu_005_a_promotion_sets_aside_before_the_role_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (_, src, cluster) = replica_with_a_replaced_name(dir.path());
    crate::cluster::promote(&cluster, &src, false, false).unwrap();
    assert!(cluster.is_primary());
    assert_eq!(set_aside(dir.path()), ["record app.lab.test"]);
}

// REQ: CLU-005 (ADR-338) — when what is stored can't be checked, the promotion is refused, the
// role stays, and the refusal says what to do.
#[test]
fn clu_005_a_refused_promotion_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let (_, src, cluster) = replica_with_a_replaced_name(dir.path());
    let db = dir.path().join("state.db");
    std::fs::rename(&db, dir.path().join("state.real")).unwrap();
    std::fs::create_dir(&db).unwrap();
    let e = crate::cluster::promote(&cluster, &src, false, false).unwrap_err();
    assert!(e.starts_with("not promoted:"), "{e}");
    assert!(e.contains("telltale backup restore"), "{e}");
    assert!(!cluster.is_primary());
}
