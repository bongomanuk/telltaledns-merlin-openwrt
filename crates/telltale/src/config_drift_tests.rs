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
    // Nothing was handed to a thread (counted by the scrape itself, so there is nothing to wait for).
    assert_eq!(replica.src.drift.hooks.spawned.load(Acquire), 0);
    assert_eq!(emergency.src.drift.hooks.spawned.load(Acquire), 0);
    assert_eq!(witness.drift.hooks.spawned.load(Acquire), 0);
    assert!(!replica.text().contains("telltale_config_file_"));
    assert_eq!(replica.src.drift.hooks.spawned.load(Acquire), 0);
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
/// 40 x 5 = 200, whatever the names of the rows; and no name of a row, a device or a list is ever a label.
#[tokio::test]
async fn obs_005_config_drift_series_are_bounded() {
    // 40 kinds x 5 states = 200 is the number the docs and the spec state (ADR-331 added `service` to
    // ADR-311's 39): a new kind must change them (and this) on purpose.
    assert_eq!(KINDS.len(), 40);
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
    let help = text
        .lines()
        .find(|l| l.starts_with("# HELP telltale_config_file_compared "))
        .unwrap();
    assert!(
        help.contains("cannot be decoded") && help.contains("emergency primaries"),
        "{help}"
    );
}

// ---- the fix round after the independent review (single flight, failures, clock, retention) ----

use std::sync::atomic::Ordering::{Acquire, Release};

/// The key of what `n` holds now.
fn key_of(n: &Node) -> Key {
    Key {
        running: n.src.config.load_full(),
        files: n.src.file_config.load_full(),
        base: n.src.managed_base.load_full(),
        seq: n
            .src
            .cluster
            .as_ref()
            .map_or(0, |c| c.local_state().applied_seq),
    }
}

/// Waits (at most 20 s) until `done()`.
async fn wait_for(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A device saved from the web UI, which the files do not have (`added`).
fn tablet(n: &Node) {
    n.store(
        "client",
        "tablet",
        &json!({"name": "tablet", "match": ["id:tablet"]}),
    );
}

/// REQ: OBS-005, NFR-001 (ADR-311, review S2) — many scrapes at once start ONE comparison: the others find
/// it running and say nothing yet.
#[tokio::test]
async fn obs_005_config_drift_concurrent_scrapes_start_one_comparison() {
    let n = Node::standalone(OWN);
    tablet(&n);
    let drift = Arc::clone(&n.src.drift);
    drift.hooks.stall.store(true, Release);
    let rt = tokio::runtime::Handle::current();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (rt, src) = (rt.clone(), Arc::clone(&n.src));
            std::thread::spawn(move || {
                let _in = rt.enter();
                src.drift.sample(&src)
            })
        })
        .collect();
    for t in threads {
        let s = t.join().unwrap();
        assert!(matches!(s, Sample::Pending), "{s:?}");
    }
    // The scrapes themselves hand the comparison to a thread, so by now it is known, with no waiting,
    // that exactly one was.
    assert_eq!(drift.hooks.spawned.load(Acquire), 1, "one comparison");
    wait_for("the comparison started", || {
        drift.hooks.started.load(Acquire) >= 1
    })
    .await;
    assert_eq!(drift.hooks.started.load(Acquire), 1, "one comparison");
    // Nor does a scrape that comes while it runs start another.
    assert!(matches!(drift.sample(&n.src), Sample::Pending));
    assert_eq!(drift.hooks.spawned.load(Acquire), 1);
    drift.hooks.stall.store(false, Release);
    n.settled().await;
    assert_eq!(drift.computes(), 1);
    assert_eq!(drift.hooks.spawned.load(Acquire), 1);
    assert_eq!(drift.hooks.started.load(Acquire), 1);
}

/// REQ: OBS-005, NFR-001 (ADR-311, review S2) — a comparison that has stored its answer does not clear the
/// running flag of the NEXT one when it ends: with a reload while the first is still winding down, the
/// second runs alone and a scrape does not start a third.
#[tokio::test]
async fn obs_005_config_drift_an_ended_comparison_leaves_the_next_ones_flag_alone() {
    let n = Node::standalone(OWN);
    tablet(&n);
    let drift = Arc::clone(&n.src.drift);
    drift.hooks.stall_after_store.store(true, Release);
    assert!(matches!(drift.sample(&n.src), Sample::Pending));
    // The first has stored its answer and has not ended.
    wait_for("the first comparison stored", || {
        drift.hooks.parked.load(Acquire) == 1
    })
    .await;
    // What the node holds changes; the second comparison starts and waits at its start.
    drift.hooks.stall.store(true, Release);
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    assert!(matches!(drift.sample(&n.src), Sample::Compared(_)));
    wait_for("the second comparison started", || {
        drift.hooks.started.load(Acquire) == 2
    })
    .await;
    // Now the first ends, and it is waited for (not guessed at with a sleep).
    assert_eq!(drift.hooks.ended.load(Acquire), 0);
    drift.hooks.stall_after_store.store(false, Release);
    wait_for("the first comparison ended", || {
        drift.hooks.ended.load(Acquire) == 1
    })
    .await;
    assert!(
        drift.slot().running.is_some(),
        "the second comparison is still the one running"
    );
    // A scrape that came after the first ended would start a third at once, in the scrape itself: the
    // count of comparisons handed to a thread is exact.
    assert!(matches!(drift.sample(&n.src), Sample::Compared(_)));
    assert_eq!(drift.hooks.spawned.load(Acquire), 2, "no third comparison");
    assert_eq!(drift.hooks.started.load(Acquire), 2, "no third comparison");
    drift.hooks.stall.store(false, Release);
    n.until(|t| t.contains(&diff("list", "added"))).await;
    assert_eq!(drift.computes(), 2);
}

/// REQ: OBS-005, NFR-001 (ADR-311, review S1) — a comparison that ends without an answer says `compared 0`
/// and no counts (never the older answer with `compared 1`), is not started again by every scrape, and the
/// next reload compares again. The way it ends here is a panic, so this proves the guard in a build that
/// UNWINDS (tests): the release profile aborts on a panic, where the guard is not reached (nothing in the
/// comparison panics, ADR-311); an early return reaches it in both.
#[tokio::test]
async fn obs_005_config_drift_a_panic_in_the_comparison_says_compared_0() {
    let n = Node::standalone(OWN);
    tablet(&n);
    let text = n.settled().await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
    let drift = Arc::clone(&n.src.drift);
    drift.hooks.panic.store(true, Release);
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let spawned = drift.hooks.spawned.load(Acquire);
    let text = n
        .until(|t| value(t, "telltale_config_file_compared") == Some(0))
        .await;
    assert!(differences(&text).is_empty(), "{text}");
    // Not started again by each scrape (a scrape that starts one counts it itself), and nothing is
    // left running.
    for _ in 0..5 {
        let text = n.text();
        assert_eq!(
            value(&text, "telltale_config_file_compared"),
            Some(0),
            "{text}"
        );
    }
    assert_eq!(drift.hooks.spawned.load(Acquire), spawned + 1);
    assert!(drift.slot().running.is_none());
    // The next change compares again, and the gauge recovers.
    n.store(
        "list",
        "second",
        &json!({"name": "second", "url": "https://lists.example/second.txt"}),
    );
    let text = n.until(|t| t.contains(&diff("list", "added"))).await;
    assert_eq!(value(&text, "telltale_config_file_compared"), Some(1));
}

/// REQ: OBS-005, OPS-005 (ADR-311, review S3) — a database that cannot be read is not "no difference": the
/// comparison really runs against it, fails, and the scrape says `compared 0` and no counts, with a reason that
/// names no entry.
#[tokio::test]
async fn obs_005_config_drift_a_database_that_cannot_be_read_says_compared_0() {
    let n = Node::standalone(OWN);
    tablet(&n);
    let text = n.settled().await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
    rusqlite::Connection::open(n.dir.path().join("state.db"))
        .unwrap()
        .execute_batch("DROP TABLE managed")
        .unwrap();
    let before = n.src.drift.computes();
    // A new file set: the comparison is made again, and runs into the missing table.
    let held = (*n.src.file_config.load_full()).clone();
    n.src.file_config.store(Arc::new(held));
    let text = n
        .until(|t| value(t, "telltale_config_file_compared") == Some(0))
        .await;
    assert!(differences(&text).is_empty(), "{text}");
    assert!(
        n.src.drift.computes() > before,
        "a comparison ran and failed"
    );
    let job = Job {
        key: key_of(&n),
        auth: Arc::clone(&n.auth),
    };
    let why = compute(&job).unwrap_err();
    assert!(
        !why.contains("tablet"),
        "no entry name in the reason: {why}"
    );
}

/// REQ: OBS-005, OPS-005 (ADR-311, review S4) — a stored row this node cannot decode (the merge skips it with
/// a log line, `config-diff` lists it as `undecodable`) is not "no difference": the gauge says `compared 0`
/// while one is there, and compares again once it is gone.
#[tokio::test]
async fn obs_005_config_drift_a_row_that_cannot_be_decoded_says_compared_0() {
    let n = Node::standalone(OWN);
    tablet(&n);
    let text = n.settled().await;
    assert_eq!(
        value(&text, "telltale_config_file_compared"),
        Some(1),
        "{text}"
    );
    n.auth
        .state()
        .put_managed("client", "broken", "{ not json", None, None, 0, "earlier")
        .unwrap();
    reload(&n.src);
    let text = n
        .until(|t| value(t, "telltale_config_file_compared") == Some(0))
        .await;
    assert!(differences(&text).is_empty(), "{text}");
    let job = Job {
        key: key_of(&n),
        auth: Arc::clone(&n.auth),
    };
    let why = compute(&job).unwrap_err();
    assert!(
        why.contains("cannot be decoded") && !why.contains("broken"),
        "{why}"
    );
    n.auth
        .state()
        .delete_managed("client", "broken", None)
        .unwrap();
    reload(&n.src);
    let text = n
        .until(|t| value(t, "telltale_config_file_compared") == Some(1))
        .await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
}

/// REQ: OBS-005 (ADR-311) — a change of the cluster's applied version alone (the running and file values are
/// the same ones) makes the answer again.
#[tokio::test]
async fn obs_005_config_drift_a_change_of_the_applied_seq_alone_compares_again() {
    let n = Node::member(OWN, Role::Primary);
    tablet(&n);
    n.settled().await;
    let first = n.src.drift.computes();
    for _ in 0..3 {
        n.text();
    }
    assert_eq!(
        n.src.drift.computes(),
        first,
        "nothing changed, nothing compared"
    );
    let cluster = n.src.cluster.as_ref().unwrap();
    let seq = cluster.local_state().applied_seq;
    cluster.set_local(|l| l.applied_seq = seq + 7);
    n.until(|_| n.src.drift.computes() > first).await;
    assert_eq!(n.src.drift.computes(), first + 1);
}

/// REQ: OBS-005 (ADR-311) — the safety refresh: an answer is made again after `MAX_AGE` whatever its key says,
/// and not before (the clock is moved, nothing sleeps for five minutes).
#[tokio::test]
async fn obs_005_config_drift_compares_again_after_max_age() {
    let n = Node::standalone(OWN);
    tablet(&n);
    n.settled().await;
    let first = n.src.drift.computes();
    let drift = Arc::clone(&n.src.drift);
    let spawned = drift.hooks.spawned.load(Acquire);
    let now = Instant::now();
    // Well before the limit (30 s of margin for the time that passed since the answer was stored, on
    // a slow machine): the answer is kept, and nothing was handed to a thread.
    let kept = drift.sample_at(
        &n.src,
        now + MAX_AGE.saturating_sub(Duration::from_secs(30)),
    );
    assert!(matches!(kept, Sample::Compared(_)));
    assert_eq!(drift.hooks.spawned.load(Acquire), spawned);
    // Past it: this scrape still serves the answer it has, and the next one is started.
    let old = drift.sample_at(&n.src, now + MAX_AGE + Duration::from_secs(1));
    assert!(matches!(old, Sample::Compared(_)));
    assert_eq!(drift.hooks.spawned.load(Acquire), spawned + 1);
    wait_for("the refresh", || drift.computes() > first).await;
    assert_eq!(drift.computes(), first + 1);
    // The refresh stored a new time: a scrape now is fresh again.
    assert!(matches!(drift.sample(&n.src), Sample::Compared(_)));
    assert_eq!(drift.hooks.spawned.load(Acquire), spawned + 1);
}

/// REQ: OBS-005 (ADR-311) — a failure that says the same as the one before it is logged below `warn` (a
/// saved row that stays undecodable is one fact, not one warning every five minutes); a new reason, or one
/// after a comparison that worked, is a `warn` again.
#[test]
fn obs_005_config_drift_a_repeated_failure_reason_is_noted_as_a_repeat() {
    let drift = Drift::default();
    assert!(
        !drift.note_failure(Some("1 saved row(s) cannot be decoded")),
        "the first"
    );
    assert!(
        drift.note_failure(Some("1 saved row(s) cannot be decoded")),
        "the same again"
    );
    assert!(
        drift.note_failure(Some("1 saved row(s) cannot be decoded")),
        "and again"
    );
    assert!(
        !drift.note_failure(Some("2 saved row(s) cannot be decoded")),
        "another reason"
    );
    assert!(
        !drift.note_failure(None),
        "a comparison that worked is no failure"
    );
    assert!(
        !drift.note_failure(Some("2 saved row(s) cannot be decoded")),
        "the same reason after a good comparison is new"
    );
}

/// REQ: OBS-005 (ADR-311, point 4) — the cached key keeps the three values it was made from alive, so a
/// freed one can never be mistaken (by its address) for a new one; and when the cache moves on, the old
/// ones are let go (it holds one generation).
#[tokio::test]
async fn obs_005_config_drift_the_cached_key_keeps_what_it_was_made_from_alive() {
    let n = Node::standalone(OWN);
    tablet(&n);
    n.settled().await;
    let weak = Arc::downgrade(&n.src.file_config.load_full());
    let held = (*n.src.file_config.load_full()).clone();
    n.src.file_config.store(Arc::new(held));
    assert!(
        weak.upgrade().is_some(),
        "the node dropped the old files, the cache still has them"
    );
    n.until(|_| weak.upgrade().is_none()).await;
}

/// REQ: OBS-005, OPS-005, NFR-001 (ADR-311, review S5) — on a cluster member (the role, the applied version,
/// the pin status and the held `[cluster] git` are read) a scrape reads nothing from the disk either: with
/// the cluster's directory gone, the answer is the same and no comparison is made.
#[tokio::test]
async fn obs_005_config_drift_a_member_primary_reads_nothing_from_disk_on_a_scrape() {
    let n = Node::member(OWN, Role::Primary);
    tablet(&n);
    let text = n.settled().await;
    assert_eq!(value(&text, &diff("client", "added")), Some(1), "{text}");
    assert!(n.src.cluster.is_some());
    let cluster = telltale_cluster::node::dir_of(n.dir.path());
    assert!(cluster.exists());
    std::fs::remove_dir_all(&cluster).unwrap();
    let spawned = n.src.drift.hooks.spawned.load(Acquire);
    for _ in 0..5 {
        assert_eq!(
            gauges(&n.text()),
            gauges(&text),
            "the same without the files"
        );
    }
    assert_eq!(
        n.src.drift.hooks.spawned.load(Acquire),
        spawned,
        "no comparison was started"
    );
    // The `compared 0` reasons come from memory too, with the disk gone.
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
    assert_eq!(
        value(&n.text(), "telltale_config_file_compared"),
        Some(0),
        "pinned"
    );
}
