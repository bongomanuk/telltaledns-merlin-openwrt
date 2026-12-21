// REQ: OBS-005, OPS-005 (ADR-311; GitHub issue #201) — the gauge `telltale_config_file_differences{kind,state}`
// and `telltale_config_file_compared`: what `/metrics` says of the settings saved from the web UI or API
// against the config files the node holds. The node here is a real `Sources` over a real state database;
// the rules of each state are `settings_diff`'s own tests, so these hold the gauge to: counts per kind and
// state, nothing on a replica or a witness, `compared 0` where the node applies none of the saved settings,
// an answer kept until a reload or a new file set changes what it was made from, one that never reads a
// file, and no kind only an administrator reads.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use telltale_api::auth::{self, Auth};
use telltale_cluster::node::{Identity, Role};
use telltale_config::Config;
use telltale_store::state::State;

use super::*;

/// A configuration from TOML, as the loader reads the files.
fn config(toml: &str) -> Config {
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config
}

/// A reload as the main loop runs one, without listeners and lists.
fn reload(src: &Sources) {
    let file = (*src.file_config.load_full()).clone();
    let (new, notes) = crate::replication::effective_received_checked(&file);
    src.store_files(file);
    src.set_running_checked(Arc::new(new), notes);
}

/// The config file of the node: a device, three lists.
const OWN: &str = r#"
[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[list]]
name = "file-list"
url = "https://lists.example/file.txt"

[[list]]
name = "same-list"
url = "https://lists.example/same.txt"

[[list]]
name = "hidden-list"
url = "https://lists.example/hidden.txt"
"#;

/// The version the other primary published, which a promoted node last applied as a replica.
const INHERITED: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"

[[upstream_group]]
name = "default"
members = ["cloudflare"]

[[client]]
name = "Newt"
match = ["192.168.0.55"]
"#;

struct Node {
    src: Arc<Sources>,
    auth: Arc<Auth>,
    dir: tempfile::TempDir,
}

impl Node {
    /// A node outside any cluster, with config files `own`.
    fn standalone(own: &str) -> Self {
        Self::build(own, None, None)
    }

    /// A cluster member with the role `role` and config files `own`.
    fn member(own: &str, role: Role) -> Self {
        Self::build(own, Some(role), None)
    }

    /// A primary promoted from a replica that last applied `inherited`.
    fn promoted(own: &str, inherited: &str) -> Self {
        Self::build(own, Some(Role::Primary), Some(inherited))
    }

    fn build(own: &str, role: Option<Role>, inherited: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut own = config(own);
        own.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        if let Some(inherited) = inherited {
            promote(dir.path(), &config(inherited));
        }
        let mut s = crate::http::tests::sources_in(dir.path());
        if inherited.is_none()
            && let Some(role) = role
        {
            let id = Identity::init(
                dir.path(),
                "home",
                vec!["https://node.example.test:8443".into()],
                "home",
            )
            .unwrap();
            let cluster = telltale_cluster::net::Cluster::new(id, "0.1.0");
            cluster.set_role(role, 1).unwrap();
            s.cluster = Some(cluster);
        }
        let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(state, auth::Settings::default()));
        let src = Arc::new(s);
        let _ = src.auth.set(Arc::clone(&auth));
        src.store_files(own);
        reload(&src);
        Self { src, auth, dir }
    }

    /// Stores a row as the UI did earlier, and reloads.
    fn store(&self, kind: &str, name: &str, body: &serde_json::Value) {
        self.auth
            .state()
            .put_managed(kind, name, &body.to_string(), None, None, 0, "earlier")
            .unwrap();
        reload(&self.src);
    }

    fn text(&self) -> String {
        crate::http::render(&self.src)
    }

    /// The scrape once a comparison for what the node holds now has ended: the text that satisfies
    /// `done`, or a failure with the last text.
    async fn until(&self, done: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let text = self.text();
            if done(&text) {
                return text;
            }
            assert!(
                Instant::now() < end,
                "no comparison ended; the scrape says:\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The first scrape that carries `telltale_config_file_compared`.
    async fn settled(&self) -> String {
        self.until(|t| value(t, "telltale_config_file_compared").is_some())
            .await
    }
}

/// The lines of the two gauges in `text` (the rest of a scrape moves from one to the next).
fn gauges(text: &str) -> String {
    text.lines()
        .filter(|l| l.starts_with("telltale_config_file_"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Makes `dir` a primary promoted from a replica that last applied a version whose shared sections
/// are `inherited`'s.
fn promote(dir: &std::path::Path, inherited: &Config) {
    use telltale_cluster::sync::{BlobStore, ClusterManifest, SCHEMA, blob_ref};
    let mut id = Identity::init(
        dir,
        "home",
        vec!["https://node.example.test:8443".into()],
        "home",
    )
    .unwrap();
    id.save_role(Role::Replica, 1).unwrap();
    id.save_role(Role::Primary, 2).unwrap();
    let bytes = serde_json::to_vec(&telltale_config::shared::shared_part(inherited)).unwrap();
    let blob = blob_ref("config.json", &bytes);
    BlobStore::open(dir).unwrap().put(&blob, &bytes).unwrap();
    let applied = ClusterManifest {
        cluster_id: id.meta.cluster_id.clone(),
        epoch: 1,
        seq: 26,
        primary: "the-other-primary".into(),
        config: blob,
        authority: "api".into(),
        schema: SCHEMA,
        ..ClusterManifest::default()
    };
    std::fs::write(
        telltale_cluster::node::dir_of(dir).join("applied.json"),
        serde_json::to_vec_pretty(&applied).unwrap(),
    )
    .unwrap();
}

/// The value of `series` (its name and labels as `/metrics` writes them) in `text`.
fn value(text: &str, series: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// The series of the differences gauge in `text`.
fn differences(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| l.starts_with("telltale_config_file_differences{"))
        .collect()
}

fn diff(kind: &str, state: &str) -> String {
    format!("telltale_config_file_differences{{kind=\"{kind}\",state=\"{state}\"}}")
}

/// Rows of every state the gauge counts, on a node outside any cluster.
fn with_one_of_each_state(n: &Node) {
    // `added`: the files have no device of that name.
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    // `shadowed`: the files define the device, so the file wins.
    n.store(
        "client",
        "homeassistant",
        &json!({"name": "homeassistant", "match": ["192.168.0.99"]}),
    );
    // `override`: the list is in the files with another url.
    n.store(
        "list",
        "file-list",
        &json!({"name": "file-list", "url": "https://lists.example/other.txt"}),
    );
    // Not a difference: the same definition as the file's.
    n.store(
        "list",
        "same-list",
        &json!({"name": "same-list", "url": "https://lists.example/same.txt"}),
    );
    // `hidden`: a marker over a list the files define; `stale_hidden`: over one they do not.
    n.store("list", "hidden-list", &json!({"hidden": true}));
    n.store("list", "ghost", &json!({"hidden": true}));
}

/// REQ: OBS-005, OPS-005 (ADR-311) — each state of a saved row is counted under its kind, `same` is not
/// a difference, a state with no row has no series, and the gauge says it compared.
#[tokio::test]
async fn obs_005_config_drift_counts_each_kind_and_state() {
    let n = Node::standalone(OWN);
    with_one_of_each_state(&n);
    let text = n.settled().await;
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(1),
        "{text}"
    );
    for (kind, state) in [
        ("client", "added"),
        ("client", "shadowed"),
        ("list", "override"),
        ("list", "hidden"),
        ("list", "stale_hidden"),
    ] {
        assert_eq!(
            value(&text, &diff(kind, state)),
            Some(1),
            "{kind} {state}\n{text}"
        );
    }
    assert_eq!(
        differences(&text).len(),
        5,
        "only the series that are not zero, and not `same`:\n{text}"
    );
    assert!(
        text.contains("# TYPE telltale_config_file_differences gauge\n")
            && text.contains("# TYPE telltale_config_file_compared gauge\n"),
        "{text}"
    );
}

/// REQ: OBS-005, OPS-005, CLU-003 (ADR-311) — on a primary promoted from a replica the rows are counted
/// against the files and the version it builds on: the held `managed_base` is the base, not a read of the
/// disk.
#[tokio::test]
async fn obs_005_config_drift_on_a_promoted_primary_counts_against_the_inherited_version() {
    let n = Node::promoted(OWN, INHERITED);
    n.store(
        "client",
        "Newt",
        &json!({"name": "Newt", "match": ["192.168.0.77"]}),
    );
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    let text = n.settled().await;
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(1),
        "{text}"
    );
    assert_eq!(value(&text, &diff("client", "override")), Some(1), "{text}");
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
}

/// REQ: OBS-005, CLU-003 (ADR-311) — a cluster replica applies the primary's version, and a witness has
/// no settings database: neither says anything (not a 0), and neither starts a comparison.
#[tokio::test]
async fn obs_005_config_drift_is_absent_on_a_replica_and_a_witness() {
    let replica = Node::member(OWN, Role::Replica);
    with_one_of_each_state(&replica);
    // Absent at once, not "pending": a replica never starts a comparison that a first answer would end.
    assert!(matches!(
        replica.src.drift.sample(&replica.src),
        Sample::Absent
    ));
    let text = replica.text();
    assert!(!text.contains("telltale_config_file_"), "{text}");
    // An emergency primary follows the manifest it last applied as a replica does.
    let emergency = Node::member(OWN, Role::Emergency);
    assert!(matches!(
        emergency.src.drift.sample(&emergency.src),
        Sample::Absent
    ));
    assert!(!emergency.text().contains("telltale_config_file_"));
    // A witness: no state.db behind `auth`.
    let witness = {
        let dir = tempfile::tempdir().unwrap();
        crate::http::tests::sources_in(dir.path())
    };
    assert!(witness.auth.get().is_none());
    assert!(matches!(witness.drift.sample(&witness), Sample::Absent));
    assert!(!crate::http::render(&witness).contains("telltale_config_file_"));
    // Nothing was started, so nothing runs after a moment either.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(replica.src.drift.computes(), 0);
    assert_eq!(emergency.src.drift.computes(), 0);
    assert!(!replica.text().contains("telltale_config_file_"));
    // The primary of the same cluster does.
    let primary = Node::member(OWN, Role::Primary);
    assert!(
        primary
            .settled()
            .await
            .contains("telltale_config_file_compared 1")
    );
}

/// REQ: OBS-005, OPS-005, OBS-015 (ADR-311, ADR-280) — where the node applies none of the saved settings the
/// gauge says `compared 0` and no differences, so a quiet gauge is never read from a node that ignores the
/// rows: a refused merge, files that could not be read at start-up, a primary whose configuration comes from
/// Git, and a primary serving a pinned cluster version.
#[tokio::test]
async fn obs_005_config_drift_compared_is_zero_when_the_saved_settings_are_not_applied() {
    let zero = |n: &Node| {
        let text = n.text();
        assert_eq!(
            value(&text, "telltale_config_file_compared"),
            Some(0),
            "{text}"
        );
        assert!(differences(&text).is_empty(), "{text}");
        assert_eq!(n.src.drift.computes(), 0, "nothing was compared");
    };
    // A refused merge: the device names a group that does not exist.
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "kids-tv",
        &json!({"name": "kids-tv", "match": ["192.0.2.99"], "groups": ["no-such-group"]}),
    );
    assert!(n.src.stored_refused().is_some());
    zero(&n);
    // Files unread at start-up.
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    n.src
        .files_unread
        .store(true, std::sync::atomic::Ordering::Release);
    zero(&n);
    // A primary with a Git source.
    let n = Node::member(OWN, Role::Primary);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    let mut f = (*n.src.file_config.load_full()).clone();
    f.cluster.git = Some(
        serde_json::from_value(
            json!({ "repo": "https://git.example.test/homelab", "path": "telltale/shared.toml" }),
        )
        .unwrap(),
    );
    n.src.store_files(f);
    zero(&n);
    // A primary pinned to a version (what the publish loop reports).
    let n = Node::member(OWN, Role::Primary);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    assert!(
        n.settled()
            .await
            .contains("telltale_config_file_compared 1")
    );
    let before = n.src.drift.computes();
    n.src.rollout.set_status(crate::rollout::Status {
        primary: true,
        pinned: Some(telltale_cluster::sync::PinInfo {
            to: (1, 1),
            since_ms: 1_700_000_000_000,
            by: "ops".to_owned(),
            reason: "freeze".to_owned(),
        }),
        ..crate::rollout::Status::default()
    });
    let text = n.text();
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(0),
        "{text}"
    );
    assert!(differences(&text).is_empty(), "{text}");
    assert_eq!(n.src.drift.computes(), before);
}

/// REQ: OBS-005, OPS-005 (ADR-311) — the answer is kept while what it was made from is the same, and made
/// again when the node reloads (its saved rows or its files changed) or holds another file set: a scrape
/// that finds nothing new compares nothing.
#[tokio::test]
async fn obs_005_config_drift_compares_again_only_when_the_config_version_or_the_files_change() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    let text = n.settled().await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
    let first = n.src.drift.computes();
    assert!(first >= 1);
    for _ in 0..5 {
        assert_eq!(
            gauges(&n.text()),
            gauges(&text),
            "the same answer while nothing changed"
        );
    }
    assert_eq!(
        n.src.drift.computes(),
        first,
        "five scrapes compared nothing"
    );
    // A saved row changes: the node reloads, and the answer follows.
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let text = n.until(|t| t.contains(&diff("list", "added"))).await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
    assert!(n.src.drift.computes() > first);
    // The files the node holds change: the device the UI added is now in the files, so it is not a
    // difference any more.
    let mut f = (*n.src.file_config.load_full()).clone();
    f.client
        .push(serde_json::from_value(json!({"name": "tablet", "match": ["id:tablet"]})).unwrap());
    n.src.file_config.store(Arc::new(f));
    let text = n
        .until(|t| t.contains(&diff("client", "shadowed")) && !t.contains(&diff("client", "added")))
        .await;
    assert_eq!(value(&text, &diff("list", "added")), Some(1), "{text}");
}

/// REQ: OBS-005, OPS-005, NFR-001 (ADR-311) — a scrape never waits for the comparison: when what the answer
/// was made from has changed it serves the last good answer and starts the next on a blocking thread; before
/// the first answer it says nothing, and a failed or overdue comparison says `compared 0`, never an old
/// count with `compared 1`.
#[tokio::test]
async fn obs_005_config_drift_serves_the_last_good_value_while_it_compares_again() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    // Before the first answer: nothing to say yet.
    let drift = Arc::clone(&n.src.drift);
    assert!(matches!(
        drift.sample(&n.src),
        Sample::Pending | Sample::Compared(_)
    ));
    n.settled().await;
    let before = n.src.drift.computes();
    // What the node holds changes: this very scrape still has the old answer, whole.
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let Sample::Compared(old) = drift.sample(&n.src) else {
        panic!("the last good answer is served while the next is made");
    };
    assert_eq!(*old, vec![("client".to_owned(), "added".to_owned(), 1)]);
    n.until(|t| t.contains(&diff("list", "added"))).await;
    assert!(n.src.drift.computes() > before);
    // A comparison that failed: `compared 0` and no counts, whatever came before.
    let key = Key {
        running: n.src.config.load_full(),
        files: n.src.file_config.load_full(),
        base: n.src.managed_base.load_full(),
        seq: 0,
    };
    drift.store(key, Outcome::Failed);
    let text = n.text();
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(0),
        "{text}"
    );
    assert!(differences(&text).is_empty(), "{text}");
    // One that does not end in time is a failure too, though its start is all there is.
    let n = Node::standalone(OWN);
    n.settled().await;
    let late = Instant::now().checked_sub(COMPUTE_TIMEOUT + Duration::from_secs(1));
    assert!(late.is_some());
    n.src.drift.slot().running = late;
    let text = n.text();
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(0),
        "{text}"
    );
}

/// REQ: OBS-005 (ADR-311) — outside a runtime a scrape cannot run the comparison: it says nothing and does
/// not panic (the next scrape, in a runtime, starts it).
#[test]
fn obs_005_config_drift_without_a_runtime_says_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let s = crate::http::tests::sources_in(dir.path());
    let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
    let _ = s
        .auth
        .set(Arc::new(Auth::new(state, auth::Settings::default())));
    let text = crate::http::render(&s);
    assert!(!text.contains("telltale_config_file_"), "{text}");
    assert!(s.drift.slot().running.is_none(), "nothing is left running");
}

/// REQ: OBS-005, OPS-005, NFR-001 (ADR-311, review condition A1) — a scrape reads no file and no database
/// for the comparison's inputs: the node's role, the files and the base it builds on come from memory. With
/// the cluster's identity, the version it last applied and the config files gone from the disk, the
/// answer is the same, and so is one made again for a new file set.
#[tokio::test]
async fn obs_005_config_drift_reads_nothing_from_disk_on_a_scrape() {
    let n = Node::promoted(OWN, INHERITED);
    n.store(
        "client",
        "Newt",
        &json!({"name": "Newt", "match": ["192.168.0.77"]}),
    );
    let text = n.settled().await;
    assert_eq!(value(&text, &diff("client", "override")), Some(1), "{text}");
    // What the cluster keeps on disk is gone: the identity, the version last applied, the blobs.
    let cluster = telltale_cluster::node::dir_of(n.dir.path());
    std::fs::remove_dir_all(&cluster).unwrap();
    assert!(!cluster.exists());
    assert_eq!(
        gauges(&n.text()),
        gauges(&text),
        "the same answer without the files"
    );
    // A new set of files: compared again from what is held (the base is the held one: with the identity
    // gone, a read of the disk would find no inherited version and call the device `added`).
    let held = (*n.src.file_config.load_full()).clone();
    n.src.file_config.store(Arc::new(held));
    let before = n.src.drift.computes();
    n.until(|_| n.src.drift.computes() > before).await;
    let after = n
        .until(|t| t.contains("telltale_config_file_compared 1"))
        .await;
    assert_eq!(
        value(&after, &diff("client", "override")),
        Some(1),
        "{after}"
    );
    assert_eq!(value(&after, &diff("client", "added")), None, "{after}");
}

/// REQ: OBS-005, API-002 (ADR-311, ADR-287) — the plain `/metrics` listener has no sign-in, so the gauge is
/// the view of a caller below administrator: the kinds only an administrator reads are not counted, and
/// what a reader can see is.
#[tokio::test]
async fn obs_005_config_drift_leaves_out_the_kinds_only_an_administrator_reads() {
    let n = Node::standalone(OWN);
    n.store(
        "access",
        "default",
        &json!({"allowed_networks": ["10.0.0.0/8"]}),
    );
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let text = n.until(|t| t.contains(&diff("list", "added"))).await;
    for kind in telltale_api::ADMIN_ONLY_ENTRY_KINDS {
        assert!(
            !text.contains(&format!("kind=\"{kind}\"")),
            "{kind} is only for an administrator:\n{text}"
        );
    }
    assert_eq!(differences(&text).len(), 1, "{text}");
}

/// REQ: OBS-005 (ADR-311) — the series are bounded: a kind from the fixed list, one of five states, at most
/// 39 x 5 = 195, whatever the names of the rows; and no name of a row, a device or a list is ever a label.
#[tokio::test]
async fn obs_005_config_drift_series_are_bounded() {
    assert!(KINDS.len() * 5 <= 195, "{} kinds", KINDS.len());
    let n = Node::standalone(OWN);
    with_one_of_each_state(&n);
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let text = n.until(|t| t.contains(&diff("list", "added"))).await;
    let states = ["added", "override", "hidden", "stale_hidden", "shadowed"];
    for line in differences(&text) {
        let kind = line
            .split("kind=\"")
            .nth(1)
            .and_then(|s| s.split('"').next());
        let state = line
            .split("state=\"")
            .nth(1)
            .and_then(|s| s.split('"').next());
        assert!(kind.is_some_and(|k| KINDS.contains(&k)), "{line}");
        assert!(state.is_some_and(|s| states.contains(&s)), "{line}");
        for name in ["tablet", "homeassistant", "ghost", "mine", "file-list"] {
            assert!(!line.contains(name), "{name} in {line}");
        }
    }
    assert!(differences(&text).len() <= KINDS.len() * states.len());
}

/// REQ: OBS-005, OPS-005 (ADR-311) — the help text says what the numbers are made from: the files the node
/// HOLDS, so a file edited and not yet reloaded is not in them, and where to read the files again.
#[tokio::test]
async fn obs_005_config_drift_help_says_the_files_are_the_held_ones() {
    let n = Node::standalone(OWN);
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
    let text = n.until(|t| t.contains(&diff("client", "added"))).await;
    let help = text
        .lines()
        .find(|l| l.starts_with("# HELP telltale_config_file_differences "))
        .unwrap();
    assert!(
        help.contains("HOLDS") && help.contains("not yet reloaded"),
        "{help}"
    );
    assert!(help.contains("telltale ctl config-diff"), "{help}");
    assert!(help.contains("replicas and witnesses"), "{help}");
}
