// REQ: OPS-005, API-014, CLU-003 (ADR-287, ADR-268; GitHub issue #201, slice B) — the settings
// comparison reads the rows this node stored and its config files (as they are on disk now, and, on a
// primary promoted from a replica, the cluster version it builds on) and says what the rows change; a
// replica refuses; it is read-only and takes no configuration lock. The node here is the real
// backend over a real state database; the rules of each state are `settings_diff`'s own tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use telltale_api::Backend as _;
use telltale_api::auth::{self, Auth};
use telltale_api::model::ClientInput;
use telltale_api::problem::Code;
use telltale_api::{ClientWrite, ManagedKind, ManagedWrite};
use telltale_config::Config;
use telltale_store::state::State;

use super::{ApiBackend, Sources};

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

/// A reload as the main loop runs one, without listeners and lists: the files kept, and the
/// configuration in effect with whether the stored settings were refused.
fn reload(src: &Sources) {
    let file = (*src.file_config.load_full()).clone();
    let (new, notes) = crate::replication::effective_received_checked(&file);
    src.store_files(file);
    src.set_running_checked(Arc::new(new), notes);
}

/// Makes `dir` a primary promoted from a replica that last applied a version whose shared sections
/// are `inherited`'s (as the export tests do).
fn promote(dir: &Path, inherited: &Config) {
    use telltale_cluster::node::{Identity, Role};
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

struct Node {
    src: Arc<Sources>,
    api: ApiBackend,
    auth: Arc<Auth>,
    dir: tempfile::TempDir,
    /// The config file on disk, when the node reads one.
    file: Option<PathBuf>,
}

impl Node {
    /// A node outside any cluster, with config files `own` (not on disk).
    fn standalone(own: Config) -> Self {
        Self::new(own, None, None)
    }

    /// A primary promoted from a replica that last applied `inherited`.
    fn promoted(own: Config, inherited: &Config) -> Self {
        Self::new(own, Some(inherited), None)
    }

    /// A standalone node that reads its config file `toml` from disk.
    fn on_disk(toml: &str) -> Self {
        Self::new(Config::default(), None, Some(toml))
    }

    fn new(mut own: Config, inherited: Option<&Config>, toml: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let dir_text = dir.path().to_str().unwrap().to_owned();
        let mut file = None;
        if let Some(text) = toml {
            let path = dir.path().join("telltale.toml");
            std::fs::write(&path, with_data_dir(text, &dir_text)).unwrap();
            own = crate::server::load_files_quiet(std::slice::from_ref(&path)).unwrap();
            file = Some(path);
        } else {
            own.node.data_dir = telltale_config::SafeString::new(&dir_text).unwrap();
        }
        if let Some(inherited) = inherited {
            promote(dir.path(), inherited);
        }
        let mut s = crate::http::tests::sources_in(dir.path());
        if let Some(path) = &file {
            s.config_files = vec![path.clone()];
        }
        // A change made through the API asks for a reload: one is run, as the main loop does.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<bool>>(4);
        s.reload = tx;
        let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(state, auth::Settings::default()));
        let src = Arc::new(s);
        let _ = src.auth.set(Arc::clone(&auth));
        src.store_files(own);
        reload(&src);
        let applier = Arc::clone(&src);
        tokio::spawn(async move {
            while let Some(done) = rx.recv().await {
                reload(&applier);
                let _ = done.send(true);
            }
        });
        Self {
            api: ApiBackend {
                src: Arc::clone(&src),
            },
            src,
            auth,
            dir,
            file,
        }
    }

    /// Stores an entry as the UI did earlier, and reloads.
    fn store(&self, kind: &str, name: &str, body: &serde_json::Value) {
        self.auth
            .state()
            .put_managed(kind, name, &body.to_string(), None, None, 0, "earlier")
            .unwrap();
        reload(&self.src);
    }

    fn save_role(&self, role: telltale_cluster::node::Role, epoch: u64) {
        let mut id = telltale_cluster::node::Identity::load(self.dir.path())
            .unwrap()
            .unwrap();
        id.save_role(role, epoch).unwrap();
    }

    fn diff(&self, kinds: &[&str], admin: bool) -> telltale_api::model::SettingsDiff {
        let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
        self.api.settings_diff(&kinds, admin).unwrap()
    }

    /// Rewrites the config file on disk, as an operator editing it does (no reload).
    fn write_file(&self, toml: &str) {
        let dir = self.dir.path().to_str().unwrap();
        std::fs::write(self.file.as_ref().unwrap(), with_data_dir(toml, dir)).unwrap();
    }
}

/// `toml` with this node's data directory in it, as a real node's file has.
fn with_data_dir(toml: &str, dir: &str) -> String {
    format!("{toml}\n[node]\ndata_dir = \"{dir}\"\n")
}

/// The config file of the node.
const OWN: &str = r#"
[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[list]]
name = "file-list"
url = "https://lists.example/file.txt"
"#;

/// The version the other primary published, which this node last applied as a replica.
const INHERITED: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"

[[upstream_group]]
name = "default"
members = ["cloudflare"]

[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[client]]
name = "Newt"
match = ["192.168.0.55"]

[[record]]
name = "printer.lan"
type = "A"
value = "192.168.0.7"

[[list]]
name = "inherited-list"
url = "https://lists.example/inherited.txt"

[[route]]
match_suffix = ["corp.example"]
upstream_group = "default"
"#;

fn device(name: &str, matches: &[&str]) -> serde_json::Value {
    json!({ "name": name, "match": matches })
}

fn entry<'a>(
    d: &'a telltale_api::model::SettingsDiff,
    kind: &str,
    name: &str,
) -> &'a telltale_api::model::SettingsDiffEntry {
    d.entries
        .iter()
        .find(|e| e.kind == kind && e.name == name)
        .unwrap_or_else(|| panic!("no {kind} {name} in {:?}", d.entries))
}

/// REQ: OPS-005 (ADR-287) — a standalone node says how each stored row stands against its config
/// files: a name a file defines wins over a stored device, a changed list is an override with the
/// names of its fields, a new device is added, and what only the file has is counted. It is a read:
/// nothing is stored, and the answer says it is against the files.
#[tokio::test]
async fn ops_005_a_standalone_node_compares_what_is_stored() {
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.store(
        "client",
        "homeassistant",
        &device("homeassistant", &["192.168.0.99"]),
    );
    n.store(
        "list",
        "file-list",
        &json!({"name": "file-list", "url": "https://lists.example/other.txt"}),
    );
    let before = n.auth.state().config_version().unwrap();
    let d = n.diff(&[], true);
    assert_eq!(d.against, "file");
    assert!(d.applied && d.reason.is_none() && !d.inherited);
    assert!(!d.reload_pending && d.files_error.is_none());
    assert!(d.files_as_of.as_deref().is_some_and(|t| t.ends_with('Z')));
    assert_eq!(d.config_version, before);
    assert_eq!(entry(&d, "client", "tablet").state, "added");
    assert_eq!(entry(&d, "client", "homeassistant").state, "shadowed");
    assert_eq!(entry(&d, "list", "file-list").state, "override");
    assert_eq!(entry(&d, "list", "file-list").fields, ["url"]);
    assert_eq!(d.counts["client"]["added"], 1);
    assert!(d.not_compared.iter().any(|n| n.kind == "route"));
    assert!(!d.truncated);
    // A kind asked for alone is all there is.
    let d = n.diff(&["list"], true);
    assert!(
        d.entries.iter().all(|e| e.kind == "list"),
        "{:?}",
        d.entries
    );
    // Nothing was stored, and no reload started.
    assert_eq!(n.auth.state().config_version().unwrap(), before);
}

/// REQ: OPS-005, CLU-003 (ADR-287, ADR-243) — on a primary promoted from a replica the rows are
/// compared with the files plus the cluster version it builds on, and an override says which of the
/// two it is against; on that base a stored row replaces the entry.
#[tokio::test]
async fn ops_005_a_promoted_primary_compares_with_the_inherited_version() {
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "Newt", &device("Newt", &["192.168.0.77"]));
    n.store(
        "client",
        "homeassistant",
        &device("homeassistant", &["192.168.0.99"]),
    );
    n.store(
        "record",
        "printer.lan",
        &json!([{"type": "A", "value": "192.168.0.8"}]),
    );
    n.store(
        "forward",
        "corp.example",
        &json!({"servers": ["udp://10.0.0.53"]}),
    );
    n.store(
        "list",
        "inherited-list",
        &json!({"name": "inherited-list", "url": "https://lists.example/mine.txt"}),
    );
    n.store(
        "list",
        "mine",
        &json!({"name": "mine", "url": "https://lists.example/mine.txt"}),
    );
    let d = n.diff(&[], true);
    assert_eq!(d.against, "file_and_inherited");
    assert!(d.inherited && d.applied);
    let newt = entry(&d, "client", "Newt");
    assert_eq!(
        (newt.state.as_str(), newt.against.as_deref()),
        ("override", Some("inherited"))
    );
    let home = entry(&d, "client", "homeassistant");
    assert_eq!(
        (home.state.as_str(), home.against.as_deref()),
        ("override", Some("file")),
        "a device both the files and the version define is against the node's files"
    );
    assert_eq!(entry(&d, "record", "printer.lan").state, "override");
    assert_eq!(entry(&d, "record", "printer.lan").fields, ["records"]);
    assert_eq!(entry(&d, "forward", "corp.example").state, "override");
    assert_eq!(
        entry(&d, "list", "inherited-list").against.as_deref(),
        Some("inherited")
    );
    let mine = entry(&d, "list", "mine");
    assert_eq!(
        (mine.state.as_str(), mine.against.as_deref()),
        ("added", None)
    );
    assert_eq!(
        d.file_only.get("upstream"),
        Some(&1),
        "the inherited upstream is only the version's"
    );
}

/// REQ: OPS-005, CLU-003 (ADR-287) — a cluster replica refuses: its configuration comes from the
/// primary, and what it stores is not applied there. A conflict that says it is a replica and names
/// where the primary is; the same node answers once it is the primary again.
#[tokio::test]
async fn ops_005_a_replica_refuses_and_names_the_primary() {
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.save_role(telltale_cluster::node::Role::Replica, 3);
    reload(&n.src);
    let e = n.api.settings_diff(&[], true).unwrap_err();
    assert_eq!(e.code, Code::Conflict, "{e:?}");
    assert!(e.detail.contains("replica"), "{}", e.detail);
    let hint = e.hint.clone().unwrap_or_default();
    assert!(
        hint.contains("primary") && hint.contains("compare"),
        "{hint}"
    );
    n.save_role(telltale_cluster::node::Role::Primary, 4);
    reload(&n.src);
    assert_eq!(entry(&n.diff(&[], true), "client", "tablet").state, "added");
}

/// REQ: OPS-005 (ADR-287) — a kind that cannot be compared is an invalid parameter naming the kinds
/// there are, before anything is read; a node with no settings database says so.
#[tokio::test]
async fn ops_005_an_unknown_kind_is_refused() {
    let n = Node::standalone(config(OWN));
    let e = n
        .api
        .settings_diff(&["telemetry".to_owned()], true)
        .unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "{e:?}");
    assert!(e.detail.contains("client, record"), "{}", e.detail);
}

/// REQ: OPS-005 (ADR-287) — a comparison reads and writes nothing under the configuration lock: it
/// answers while a configuration change holds it, and starts no reload.
#[tokio::test]
async fn ops_005_the_diff_does_not_wait_for_the_configuration_lock() {
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    let guard = n.src.config_writes.lock().await;
    let api = ApiBackend {
        src: Arc::clone(&n.src),
    };
    let done = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || api.settings_diff(&[], true)),
    )
    .await;
    drop(guard);
    let out = done
        .expect("the comparison waited for the configuration lock")
        .unwrap()
        .unwrap();
    assert_eq!(entry(&out, "client", "tablet").state, "added");
}

/// REQ: OPS-005, API-002 (ADR-261, ADR-287) — a credential is never in the answer and is never
/// compared (a stored guess at a file's secret reads the same as the secret); a caller below
/// administrator gets none of the administrator-only kinds, in the rows or the counts.
#[tokio::test]
async fn ops_005_credentials_are_neither_compared_nor_shown() {
    let own = format!(
        "{OWN}\n[[upstream]]\nname = \"corp\"\nurl = \"https://dns.example/q?key=FILE-KEY\"\n[[upstream]]\nname = \"plain\"\nurl = \"https://u:FILE-PASS@dns.example/dq\"\n"
    );
    let n = Node::standalone(config(&own));
    n.store(
        "upstream",
        "corp",
        &json!({"name": "corp", "url": "https://dns.example/q?key=GUESS-KEY",
            "headers": {"Authorization": "Bearer GUESS-HEADER"}}),
    );
    n.store(
        "upstream",
        "plain",
        &json!({"name": "plain", "url": "https://u:GUESS-PASS@dns.example/dq"}),
    );
    n.store(
        "access",
        "default",
        &json!({"allowed_networks": ["10.0.0.0/8"]}),
    );
    let admin = n.diff(&[], true);
    assert_eq!(entry(&admin, "upstream", "plain").state, "same");
    assert_eq!(entry(&admin, "upstream", "corp").fields, ["headers"]);
    assert_eq!(entry(&admin, "access", "default").state, "override");
    let text = serde_json::to_string(&admin).unwrap();
    for secret in [
        "FILE-KEY",
        "GUESS-KEY",
        "FILE-PASS",
        "GUESS-PASS",
        "GUESS-HEADER",
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(admin.not_compared.iter().any(|n| n.kind == "credentials"));
    let other = n.diff(&[], false);
    assert!(
        other.entries.iter().all(|e| e.kind != "access"),
        "{:?}",
        other.entries
    );
    assert!(!other.counts.contains_key("access"), "{:?}", other.counts);
    assert_eq!(entry(&other, "upstream", "plain").state, "same");
}

/// REQ: OPS-005 (ADR-287, review condition e) — the files are read when asked: a change on disk is
/// compared against and the answer says a reload is pending; a file that cannot be read is said, and
/// the files the node last read are compared instead.
#[tokio::test]
async fn ops_005_the_files_are_read_when_asked() {
    let n = Node::on_disk(OWN);
    let list = json!({"name": "new-list", "url": "https://lists.example/new.txt"});
    n.store("list", "new-list", &list);
    let d = n.diff(&[], true);
    assert!(!d.reload_pending);
    assert_eq!(entry(&d, "list", "new-list").state, "added");
    // The operator adds the list to the file by hand (no reload yet).
    n.write_file(&format!(
        "{OWN}\n[[list]]\nname = \"new-list\"\nurl = \"https://lists.example/new.txt\"\n"
    ));
    let d = n.diff(&[], true);
    assert!(
        d.reload_pending,
        "the files on disk differ from the ones last read"
    );
    assert_eq!(
        entry(&d, "list", "new-list").state,
        "same",
        "compared with the file as it is now"
    );
    assert!(d.files_error.is_none());
    // A file that does not load: said, and the last read files are used.
    n.write_file("this is [not toml");
    let d = n.diff(&[], true);
    assert!(d.files_error.is_some(), "{d:?}");
    assert!(!d.reload_pending);
    assert_eq!(entry(&d, "list", "new-list").state, "added");
    assert!(
        !d.files_error
            .clone()
            .unwrap_or_default()
            .contains("not toml"),
        "the file's text is never echoed"
    );
}

/// REQ: OPS-005, OBS-015, CLU-003 (ADR-280, ADR-287, review condition e) — where the node does not
/// apply the stored settings the answer says `applied: false` and why, so "no difference" is never
/// read from a node that ignores them: a refused merge (the rows are still compared: they are why),
/// files that could not be read at start-up, a primary whose configuration comes from Git, and a
/// primary serving a pinned cluster version.
#[tokio::test]
async fn ops_005_says_when_the_node_does_not_apply_the_stored_settings() {
    // A refused merge.
    let n = Node::standalone(config(OWN));
    n.store(
        "client",
        "kids-tv",
        &json!({"name": "kids-tv", "match": ["192.0.2.99"], "groups": ["no-such-group"]}),
    );
    let d = n.diff(&[], true);
    assert!(!d.applied);
    assert_eq!(d.reason.as_deref(), Some("stored_refused"));
    assert_eq!(
        entry(&d, "client", "kids-tv").state,
        "added",
        "still compared"
    );
    // Files unread at start-up: the running configuration stands in for them.
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.src
        .files_unread
        .store(true, std::sync::atomic::Ordering::Release);
    let d = n.diff(&[], true);
    assert_eq!(
        (d.applied, d.reason.as_deref()),
        (false, Some("files_unread"))
    );
    assert!(d.entries.is_empty() && d.counts.is_empty());
    // A primary with a Git source.
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    let mut f = (*n.src.file_config.load_full()).clone();
    f.cluster.git = Some(
        serde_json::from_value(
            json!({ "repo": "https://git.example.test/homelab", "path": "telltale/shared.toml" }),
        )
        .unwrap(),
    );
    n.src.store_files(f);
    let d = n.diff(&[], true);
    assert_eq!(
        (d.applied, d.reason.as_deref()),
        (false, Some("git_source"))
    );
    assert_eq!(d.entries, Vec::new());
    // A primary pinned to a version.
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    assert!(n.diff(&[], true).applied);
    let cluster = telltale_cluster::node::dir_of(n.dir.path());
    std::fs::copy(
        cluster.join("applied.json"),
        cluster.join(crate::rollout::PINNED),
    )
    .unwrap();
    let d = n.diff(&[], true);
    assert_eq!((d.applied, d.reason.as_deref()), (false, Some("pinned")));
}

/// What the version a promoted primary last applied defines, for the tests that write through the
/// API: one entry of each kind the API writes by name.
const SAME: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"

[[upstream_group]]
name = "default"
members = ["cloudflare"]

[[client]]
name = "Newt"
match = ["192.168.0.55"]

[[record]]
name = "printer.lan"
type = "A"
value = "192.168.0.7"

[[list]]
name = "shared-list"
url = "https://lists.example/shared.txt"

[[rule]]
id = "ads-r"
action = "block"
domain = "ads.example"
"#;

impl Node {
    async fn write(&self, kind: ManagedKind, name: &str, body: serde_json::Value) {
        let by = "tests".to_owned();
        self.api
            .write_managed(ManagedWrite {
                kind,
                name: name.to_owned(),
                body: Some(body),
                dry_run: false,
                expect: None,
                by,
                simulate: None,
                by_admin: true,
            })
            .await
            .unwrap_or_else(|p| panic!("the write of {name}: {p:?}"));
    }
}

/// REQ: OPS-005, API-010 (ADR-287, review condition 3) — a row written through the real write path
/// (the one the REST route calls) for the same definition the files have is `same`, not `override`
/// or `added`: the comparison normalises what the writer and the loader each fill in (a rule's
/// maker and time, defaults, the order of records). A device, a local name and a quick rule are
/// written on a primary promoted from a replica (a stored row overrides there); an upstream and a
/// list are written on a standalone node as well, where they override the file's entry.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: five writes, then the standalone node
async fn ops_005_a_row_written_through_the_api_equals_the_same_definition_in_a_file() {
    let n = Node::promoted(config(OWN), &config(SAME));
    n.api
        .write_client(ClientWrite {
            name: "Newt".to_owned(),
            input: Some(ClientInput {
                name: None,
                matches: vec!["192.168.0.55".to_owned()],
                groups: Vec::new(),
                kind: None,
            }),
            dry_run: false,
            expect: None,
            by: "tests".to_owned(),
            simulate: None,
        })
        .await
        .unwrap_or_else(|p| panic!("the write of the device: {p:?}"));
    n.write(
        ManagedKind::Record,
        "printer.lan",
        json!({"records": [{"type": "A", "value": "192.168.0.7"}]}),
    )
    .await;
    n.write(
        ManagedKind::List,
        "shared-list",
        json!({"name": "shared-list", "url": "https://lists.example/shared.txt"}),
    )
    .await;
    n.write(
        ManagedKind::Upstream,
        "cloudflare",
        json!({"name": "cloudflare", "url": "udp://192.0.2.53:53"}),
    )
    .await;
    n.write(
        ManagedKind::Rule,
        "ads-r",
        json!({"action": "block", "domain": "ads.example"}),
    )
    .await;
    let d = n.diff(&[], true);
    let seen: Vec<(String, String, String, Vec<String>)> = d
        .entries
        .iter()
        .map(|e| {
            (
                e.kind.clone(),
                e.name.clone(),
                e.state.clone(),
                e.fields.clone(),
            )
        })
        .collect();
    for (kind, name) in [
        ("client", "Newt"),
        ("record", "printer.lan"),
        ("list", "shared-list"),
        ("upstream", "cloudflare"),
        ("rule", "ads-r"),
    ] {
        let found = d.entries.iter().find(|e| e.kind == kind && e.name == name);
        let found = found.unwrap_or_else(|| panic!("no {kind} {name} in {seen:?}"));
        assert_eq!(found.state, "same", "{kind} {name}: {seen:?}");
    }
    // The same on a standalone node whose file has the list and the upstream.
    let own = config(
        r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"
[[list]]
name = "shared-list"
url = "https://lists.example/shared.txt"
"#,
    );
    let n = Node::standalone(own);
    n.write(
        ManagedKind::List,
        "shared-list",
        json!({"name": "shared-list", "url": "https://lists.example/shared.txt"}),
    )
    .await;
    n.write(
        ManagedKind::Upstream,
        "cloudflare",
        json!({"name": "cloudflare", "url": "udp://192.0.2.53:53"}),
    )
    .await;
    let d = n.diff(&[], true);
    let seen: Vec<(String, String, String, Vec<String>)> = d
        .entries
        .iter()
        .map(|e| {
            (
                e.kind.clone(),
                e.name.clone(),
                e.state.clone(),
                e.fields.clone(),
            )
        })
        .collect();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|r| r.2 == "same"), "{seen:?}");
}

/// REQ: OPS-005 (ADR-287, review condition 1) — a settings database that cannot be read is not "no
/// difference": the answer says `applied: false` with the reason `store_unreadable` and lists
/// nothing, so a script that stops on a difference does not pass on it.
#[tokio::test]
async fn ops_005_a_database_that_cannot_be_read_is_not_no_difference() {
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    assert_eq!(n.diff(&[], true).entries.len(), 1);
    rusqlite::Connection::open(n.dir.path().join("state.db"))
        .unwrap()
        .execute_batch("DROP TABLE managed")
        .unwrap();
    let d = n.diff(&[], true);
    assert!(!d.applied, "{d:?}");
    assert_eq!(d.reason.as_deref(), Some("store_unreadable"));
    assert!(d.entries.is_empty() && d.counts.is_empty(), "{d:?}");
}

/// REQ: OPS-005 (ADR-287, review condition 1) — a stored row the node cannot decode (the merge
/// skips it with a log line) is listed under `leftOut` as `undecodable`, whatever its kind, and the
/// rows that can be read are still compared.
#[tokio::test]
async fn ops_005_a_row_that_cannot_be_decoded_is_left_out_and_said() {
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.auth
        .state()
        .put_managed("client", "broken", "{ not json", None, None, 0, "earlier")
        .unwrap();
    n.auth
        .state()
        .put_managed("ratelimit", "default", "[1, 2]", None, None, 0, "earlier")
        .unwrap();
    reload(&n.src);
    let d = n.diff(&[], true);
    assert!(d.applied, "{d:?}");
    let mut said: Vec<(String, String, String)> = d
        .left_out
        .iter()
        .map(|l| (l.kind.clone(), l.name.clone(), l.reason.clone()))
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            (
                "client".to_owned(),
                "broken".to_owned(),
                "undecodable".to_owned()
            ),
            (
                "ratelimit".to_owned(),
                "default".to_owned(),
                "undecodable".to_owned()
            ),
        ]
    );
    assert_eq!(entry(&d, "client", "tablet").state, "added");
    assert!(d.entries.iter().all(|e| e.name != "broken"));
}

// ---------------------------------------------------------------------------------------------
// REQ: API-014, OPS-005 (ADR-312; GitHub issue #201, step B) — the export of what DIFFERS from the
// config files: classified by the comparison's own rows, the files read as the comparison reads them,
// refused where the comparison says the stored settings are not applied, and never a credential.
// ---------------------------------------------------------------------------------------------

/// What the config file of the node defines for the export-of-differences tests.
const FILES: &str = r#"
[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[list]]
name = "file-list"
url = "https://lists.example/file.txt"

[[list]]
name = "twin"
url = "https://lists.example/twin.txt"

[[upstream]]
name = "file-gone"
url = "udp://192.0.2.9:53"

[[upstream]]
name = "corp"
url = "https://dns.example/dns-query?key=FILE-KEY"

[[upstream]]
name = "plain-up"
url = "udp://192.0.2.10:53"
"#;

impl Node {
    fn differing(
        &self,
        kinds: &[&str],
    ) -> Result<telltale_api::model::SettingsExport, telltale_api::problem::Problem> {
        let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
        self.api.settings_export_differing(&kinds)
    }

    /// What each state of the comparison has: one entry of each, as a person made them.
    fn store_one_of_each(&self) {
        // added: the files do not have it.
        self.store("client", "tablet", &device("tablet", &["id:tablet"]));
        self.store(
            "list",
            "new-list",
            &json!({"name": "new-list", "url": "https://lists.example/new.txt"}),
        );
        // shadowed: a file defines the name, which wins.
        self.store(
            "client",
            "homeassistant",
            &device("homeassistant", &["192.168.0.99"]),
        );
        // override: a list the file defines, with another address.
        self.store(
            "list",
            "file-list",
            &json!({"name": "file-list", "url": "https://lists.example/other.txt"}),
        );
        // same: equal to the file's.
        self.store(
            "list",
            "twin",
            &json!({"name": "twin", "url": "https://lists.example/twin.txt"}),
        );
        // hidden: the node hides what the file defines; stale_hidden: nothing to hide.
        self.store("upstream", "file-gone", &json!({"hidden": true}));
        self.store("upstream", "ghost", &json!({"hidden": true}));
    }
}

fn left_reason(f: &crate::settings_file::SettingsFile, kind: &str, name: &str) -> Option<String> {
    f.telltale_settings
        .left_out
        .iter()
        .find(|l| l.kind == kind && l.name == name)
        .and_then(|l| serde_json::to_value(l.reason).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
}

/// REQ: API-014, OPS-005 (ADR-312) — each state of the comparison has its place in the file: `added`
/// and `override` are written, an override is named with its fields, `same` is neither written nor
/// named, `hidden`, `stale_hidden` and `shadowed` are named under their own reason and written
/// nowhere. It is a read: nothing is stored and no reload starts.
#[tokio::test]
async fn api_014_export_differing_each_state_has_its_place() {
    let n = Node::on_disk(FILES);
    n.store_one_of_each();
    let before = n.auth.state().config_version().unwrap();
    let out = n.differing(&[]).unwrap();
    assert!(out.differing);
    assert_eq!(out.overrides, 1);
    assert_eq!(n.auth.state().config_version().unwrap(), before);
    let f = crate::settings_file::parse(&out.text).unwrap();
    assert!(f.telltale_settings.differing);
    let names = |v: Vec<&str>| v.into_iter().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        names(f.list.iter().map(|l| l.name.as_str()).collect()),
        ["file-list", "new-list"],
        "{}",
        out.text
    );
    assert_eq!(
        names(f.client.iter().map(|c| c.name.as_str()).collect()),
        ["tablet"]
    );
    let o: Vec<_> = f
        .telltale_settings
        .overrides
        .iter()
        .map(|o| (o.kind.as_str(), o.name.as_str(), o.fields.clone()))
        .collect();
    assert_eq!(o, [("list", "file-list", vec!["url".to_owned()])]);
    assert_eq!(
        left_reason(&f, "client", "homeassistant").as_deref(),
        Some("shadowed")
    );
    assert_eq!(
        left_reason(&f, "upstream", "file-gone").as_deref(),
        Some("hidden")
    );
    assert_eq!(
        left_reason(&f, "upstream", "ghost").as_deref(),
        Some("stale_hidden")
    );
    assert_eq!(left_reason(&f, "list", "twin"), None, "same is not named");
    assert!(f.list.iter().all(|l| l.name.as_str() != "twin"));
    assert_eq!(out.left_out["shadowed"], 1);
    assert_eq!(out.left_out["hidden"], 1);
    assert_eq!(out.left_out["stale_hidden"], 1);
    // The plain export is the settings the files do not define, as before: no override in it.
    let plain = n.api.settings_export(&[]).unwrap();
    assert!(!plain.differing && plain.overrides == 0);
    assert!(!plain.text.contains("differing"));
}

/// REQ: API-014, OPS-005 (ADR-312, review condition) — the files are read when the export is asked,
/// as the comparison reads them: a list an operator has just added to the file by hand reads `same`
/// and is no longer a difference, with no reload in between.
#[tokio::test]
async fn api_014_export_differing_reads_the_files_when_asked() {
    let n = Node::on_disk(FILES);
    n.store_one_of_each();
    let out = n.differing(&["list"]).unwrap();
    assert!(out.text.contains("new-list"));
    n.write_file(&format!(
        "{FILES}\n[[list]]\nname = \"new-list\"\nurl = \"https://lists.example/new.txt\"\n"
    ));
    let out = n.differing(&["list"]).unwrap();
    assert!(!out.text.contains("new-list"), "{}", out.text);
    assert!(out.text.contains("file-list"));
}

/// REQ: API-014, OPS-005 (ADR-312) — what is written is what the files get when pasted: replace the
/// override's table, add the rest, and the node loads the result (`config check` passes) and compares
/// it as `same` for every name that was written.
#[tokio::test]
async fn api_014_export_differing_round_trips_through_the_config_files() {
    let n = Node::on_disk(FILES);
    n.store_one_of_each();
    n.store(
        "schedule",
        "bedtime",
        &json!({"name": "bedtime", "action": "block_all",
            "window": [{"days": ["daily"], "start": "21:00", "end": "07:00"}]}),
    );
    n.store(
        "group",
        "kids",
        &json!({"name": "kids", "lists": ["new-list"], "schedules": ["bedtime"]}),
    );
    let out = n.differing(&[]).unwrap();
    // The person's part: delete the header, then add the tables, replacing the override's.
    let mut snippet: toml::Table = out.text.parse().unwrap();
    snippet.remove("telltale_settings");
    let mut merged: toml::Table = FILES.parse().unwrap();
    for (key, tables) in &snippet {
        let toml::Value::Array(add) = tables else {
            panic!("{key}")
        };
        let mine = merged
            .entry(key.clone())
            .or_insert_with(|| toml::Value::Array(Vec::new()))
            .as_array_mut()
            .unwrap();
        for t in add {
            let name = t
                .get("name")
                .and_then(toml::Value::as_str)
                .unwrap_or_default();
            match mine
                .iter_mut()
                .find(|m| m.get("name").and_then(toml::Value::as_str) == Some(name))
            {
                Some(slot) => *slot = t.clone(),
                None => mine.push(t.clone()),
            }
        }
    }
    let merged_text = toml::to_string(&merged).unwrap();
    // It loads (the loader checks it as `config check` does)...
    let loaded = telltale_config::Loader::new()
        .toml_str("merged.toml", &merged_text)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap_or_else(|e| panic!("{e}\n{merged_text}"));
    assert!(
        loaded
            .config
            .list
            .iter()
            .any(|l| l.name.as_str() == "file-list"
                && l.url.as_ref().map(telltale_config::SafeString::as_str)
                    == Some("https://lists.example/other.txt"))
    );
    // ... and the node, given those files, says `same` for each name that was written.
    n.write_file(&merged_text);
    let d = n.diff(&[], true);
    for (kind, name) in [
        ("list", "file-list"),
        ("list", "new-list"),
        ("client", "tablet"),
        ("schedule", "bedtime"),
        ("group", "kids"),
    ] {
        // A device whose name a file defines is `shadowed` (the file wins), not `same`: the name is
        // defined there now, which is what pasting is for.
        let want = if kind == "client" { "shadowed" } else { "same" };
        assert_eq!(entry(&d, kind, name).state, want, "{kind} {name}");
    }
}

/// REQ: API-014, OPS-005, API-002 (ADR-312, ADR-261) — no credential is in the file (user part, query
/// value, header value, URL userinfo), the marker is not either, an override says which of the file's
/// values to keep, in the header's comments and in `values_removed`.
#[tokio::test]
async fn api_014_export_differing_never_holds_a_credential() {
    let n = Node::on_disk(FILES);
    n.store(
        "upstream",
        "corp",
        &json!({"name": "corp", "url": "https://u:SECRET-USER@dns.example/other-query?key=SECRET-KEY",
            "headers": {"Authorization": "Bearer SECRET-HEADER"},
            "proxy": "socks5://pu:SECRET-PROXY@10.0.0.1:1080"}),
    );
    n.store(
        "list",
        "ads",
        &json!({"name": "ads", "url": "https://u:SECRET-LIST@lists.example/ads.txt?token=SECRET-TOKEN"}),
    );
    n.store(
        "forward",
        "corp.example",
        &json!({"servers": ["https://dns.corp.example/q?t=SECRET-FWD"]}),
    );
    let out = n.differing(&[]).unwrap();
    assert!(!out.text.contains("SECRET"), "{}", out.text);
    assert!(!out.text.contains("(hidden)"), "{}", out.text);
    assert!(
        !out.text.contains("FILE-KEY"),
        "the file's own value is not copied either"
    );
    let f = crate::settings_file::parse(&out.text).unwrap();
    let removed = &f.telltale_settings.values_removed;
    assert!(
        removed
            .iter()
            .any(|r| r.name == "corp" && r.fields.iter().any(|x| x == "headers.Authorization")),
        "{removed:?}"
    );
    assert!(removed.iter().any(|r| r.name == "ads"));
    assert!(removed.iter().any(|r| r.name == "corp.example"));
    let said = crate::settings_file::override_sentences(&f);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].contains("[[upstream]] name = \"corp\" replaces your file's table"),
        "{}",
        said[0]
    );
    assert!(said[0].contains("Keep YOUR values of"), "{}", said[0]);
    assert!(said[0].contains("proxy"), "{}", said[0]);
    assert!(out.text.contains(&format!("# - {}", said[0])));
    // The entries the files do not have are told to be supplied, not kept (the file has no value).
    let supply = crate::settings_file::supply_sentences(&f);
    assert_eq!(supply.len(), 2, "{supply:?}");
    assert!(
        supply
            .iter()
            .all(|s| s.contains("supply the value yourself") && !s.contains("Keep"))
    );
    assert!(supply.iter().any(|s| s.contains("[[list]] name = \"ads\"")));
    // A forward is written as the settings file writes it, and the file says what it is for a config file.
    assert_eq!(f.forward.len(), 1);
    assert!(out.text.contains("is not a table of telltale.toml"));
}

/// REQ: API-014, OPS-005, API-002 (ADR-312; review S5) — a credentialed override, pasted the way the
/// file says (header deleted, the table replacing the file's), goes through the real loader: the
/// credential is not in the snippet, the table loads, and what the loader makes of it is what the
/// docs say (a header whose value was taken out is an EMPTY header, which loads: the person keeps the
/// file's value, as the override's sentence says). A `[[forward]]` table is refused by the loader.
#[tokio::test]
async fn api_014_export_differing_credentialed_override_goes_through_the_loader() {
    let n = Node::on_disk(FILES);
    n.store(
        "upstream",
        "corp",
        &json!({"name": "corp", "url": "https://u:SECRET-USER@dns.example/other-query?key=SECRET-KEY",
            "headers": {"Authorization": "Bearer SECRET-HEADER"},
            "proxy": "socks5://pu:SECRET-PROXY@10.0.0.1:1080"}),
    );
    let out = n.differing(&["upstream"]).unwrap();
    assert_eq!(out.overrides, 1, "{}", out.text);
    assert!(!out.text.contains("SECRET"), "{}", out.text);
    let mut snippet: toml::Table = out.text.parse().unwrap();
    snippet.remove("telltale_settings");
    let corp = snippet["upstream"][0].clone();
    assert_eq!(
        corp["headers"]["Authorization"].as_str(),
        Some(""),
        "{corp}"
    );
    // Replace the file's table of that name.
    let mut merged: toml::Table = FILES.parse().unwrap();
    let mine = merged["upstream"].as_array_mut().unwrap();
    let slot = mine
        .iter_mut()
        .find(|m| m.get("name").and_then(toml::Value::as_str) == Some("corp"))
        .unwrap();
    *slot = corp;
    let merged_text = toml::to_string(&merged).unwrap();
    let loaded = telltale_config::Loader::new()
        .toml_str("merged.toml", &merged_text)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap_or_else(|e| panic!("the pasted table does not load: {e}\n{merged_text}"));
    let up = loaded
        .config
        .upstream
        .iter()
        .find(|u| u.name.as_str() == "corp")
        .unwrap();
    assert_eq!(up.url.as_str(), "https://dns.example/other-query?key=");
    assert!(up.headers.values().all(|v| v.as_str().is_empty()));
    assert!(!merged_text.contains("SECRET"));
    // A pasted `[[forward]]` is refused by the loader, loudly: it is not a table of telltale.toml.
    let refused = telltale_config::Loader::new()
        .toml_str(
            "forward.toml",
            "[[forward]]\ndomain = \"corp.example\"\nservers = [\"udp://10.0.0.53\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load();
    assert!(refused.is_err());
}

/// REQ: API-014, OPS-005 (ADR-312, ADR-287) — where the node does not apply its stored settings the
/// export of what differs is refused with the reason and nothing is exported: a comparison of settings
/// that do not run says nothing about what runs.
#[tokio::test]
async fn api_014_export_differing_is_refused_where_the_stored_settings_do_not_apply() {
    use telltale_api::problem::Code;
    // A refused merge.
    let n = Node::standalone(config(OWN));
    n.store(
        "client",
        "kids-tv",
        &json!({"name": "kids-tv", "match": ["192.0.2.99"], "groups": ["no-such-group"]}),
    );
    let e = n.differing(&[]).unwrap_err();
    assert_eq!(e.code, Code::Conflict, "{e:?}");
    assert!(e.detail.contains("stored_refused"), "{}", e.detail);
    // Files unread.
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.src
        .files_unread
        .store(true, std::sync::atomic::Ordering::Release);
    let e = n.differing(&[]).unwrap_err();
    assert_eq!(e.code, Code::Conflict);
    assert!(e.detail.contains("files_unread"), "{}", e.detail);
    // A Git source.
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    let mut f = (*n.src.file_config.load_full()).clone();
    f.cluster.git = Some(
        serde_json::from_value(
            json!({ "repo": "https://git.example.test/homelab", "path": "telltale/shared.toml" }),
        )
        .unwrap(),
    );
    n.src.store_files(f);
    let e = n.differing(&[]).unwrap_err();
    assert!(e.detail.contains("git_source"), "{}", e.detail);
    // A pinned version.
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    let cluster = telltale_cluster::node::dir_of(n.dir.path());
    std::fs::copy(
        cluster.join("applied.json"),
        cluster.join(crate::rollout::PINNED),
    )
    .unwrap();
    let e = n.differing(&[]).unwrap_err();
    assert!(e.detail.contains("pinned"), "{}", e.detail);
    // The same node, applying its settings, answers.
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    assert!(n.differing(&[]).unwrap().text.contains("tablet"));
}

/// REQ: API-014, OPS-005, CLU-003 (ADR-312, ADR-243) — on a primary promoted from a replica, an
/// entry that replaces one of the INHERITED cluster version is refused (a snippet for it can't be
/// pasted into a file) and its name is not in the answer; asking for kinds without such entries works.
#[tokio::test]
async fn api_014_export_differing_refuses_what_replaces_an_inherited_entry() {
    use telltale_api::problem::Code;
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.store(
        "list",
        "inherited-list",
        &json!({"name": "inherited-list", "url": "https://lists.example/mine.txt"}),
    );
    let d = n.diff(&[], true);
    assert_eq!(
        entry(&d, "list", "inherited-list").against.as_deref(),
        Some("inherited")
    );
    let e = n.differing(&[]).unwrap_err();
    assert_eq!(e.code, Code::Conflict, "{e:?}");
    assert!(e.detail.contains("inherited"), "{}", e.detail);
    assert!(
        !e.detail.contains("inherited-list"),
        "a count, not a name: {}",
        e.detail
    );
    // Kinds without such an entry are exported.
    let out = n.differing(&["client"]).unwrap();
    assert!(out.text.contains("tablet"));
    assert!(!out.text.contains("inherited-list"));
}

/// REQ: API-014, OPS-005 (ADR-312) — a replica refuses and says where the primary is.
#[tokio::test]
async fn api_014_export_differing_on_a_replica_is_refused() {
    use telltale_api::problem::Code;
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    n.save_role(telltale_cluster::node::Role::Replica, 3);
    reload(&n.src);
    let e = n.differing(&[]).unwrap_err();
    assert_eq!(e.code, Code::Conflict, "{e:?}");
    assert!(e.detail.contains("replica") || e.hint.clone().unwrap_or_default().contains("primary"));
}

/// REQ: API-014, OPS-005 (ADR-312) — an unknown kind is refused before anything is read.
#[tokio::test]
async fn api_014_export_differing_refuses_kinds_the_file_does_not_have() {
    use telltale_api::problem::Code;
    let n = Node::standalone(config(OWN));
    let e = n.differing(&["router"]).unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "{e:?}");
}

/// REQ: API-014, OPS-005, NFR-005 (ADR-312) — it takes no configuration lock and starts no reload: it
/// answers while a configuration change holds the lock.
#[tokio::test]
async fn api_014_export_differing_does_not_wait_for_the_configuration_lock() {
    let n = Node::standalone(config(OWN));
    n.store("client", "tablet", &device("tablet", &["id:tablet"]));
    let guard = n.src.config_writes.lock().await;
    let api = ApiBackend {
        src: Arc::clone(&n.src),
    };
    let done = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || api.settings_export_differing(&[])),
    )
    .await;
    drop(guard);
    let out = done
        .expect("the export waited for the configuration lock")
        .unwrap()
        .unwrap();
    assert!(out.text.contains("tablet"));
}

/// REQ: API-014, OPS-005 (ADR-312) — the file is complete however many entries differ: the comparison
/// a reader sees stops at 500 rows (`truncated`), the file that is carried into a config file does not.
#[tokio::test]
async fn api_014_export_differing_is_not_cut_at_the_comparisons_row_limit() {
    let n = Node::standalone(config(OWN));
    for i in 0..620 {
        let name = format!("l{i:04}");
        n.auth
            .state()
            .put_managed(
                "list",
                &name,
                &json!({"name": name, "url": format!("https://lists.example/{i}.txt")}).to_string(),
                None,
                None,
                0,
                "earlier",
            )
            .unwrap();
    }
    reload(&n.src);
    assert!(
        n.diff(&["list"], true).truncated,
        "the comparison itself is cut"
    );
    let out = n.differing(&["list"]).unwrap();
    let f = crate::settings_file::parse(&out.text).unwrap();
    assert_eq!(f.list.len(), 620);
    assert_eq!(out.exported["list"], 620);
}
