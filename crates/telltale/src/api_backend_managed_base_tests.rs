// REQ: API-002, API-010, CLU-003 (ADR-040, ADR-051; GitHub issue #113) — a configuration change
// made through the API is checked against the configuration the node applies: every stored entry
// with the change, merged onto what a reload merges them onto (this node's config files, or, on a
// primary promoted from replica, the files plus the cluster version it last applied as a replica).
// A change the reload would set aside, or leave out, is refused before anything is stored; a change
// it applies is accepted as before. The node here runs the real backend, and each reload runs the
// real `replication::effective`; whether a reload sets the stored entries aside is worked out with
// the reload's own merge onto a base the test builds from what it wrote, not with the code under
// test. Nothing here leaves the machine.

use std::path::Path;
use std::sync::Arc;

use serde_json::json;
use telltale_api::Backend as _;
use telltale_api::auth::{self, Auth};
use telltale_api::model::{ClientChange, ClientInput, ConfigChange};
use telltale_api::problem::Problem;
use telltale_api::{ClientWrite, ManagedKind, ManagedWrite};
use telltale_config::Config;
use telltale_store::state::State;

use super::{ApiBackend, Sources};

/// What a person is shown of a refusal: its detail and its hint, the fuller one included (the
/// node that answers a person gives that one in `hint`, `sanitize_problem`).
fn said(p: &Problem) -> String {
    format!(
        "{} | {} | {}",
        p.detail,
        p.hint.as_deref().unwrap_or(""),
        p.fuller_hint.as_deref().map_or("", |h| h.as_str())
    )
}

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

/// What a reload keeps of the config files it read (`server::reload`).
fn store_files(src: &Sources, file: Config) {
    src.store_files(file);
}

/// A reload as the main loop runs one (`server::reload`), without listeners and lists: the files
/// (here, the ones kept), and the configuration in effect for this node's role
/// (`replication::effective_received_checked`), stored as the reload stores them
/// (`Sources::set_running_checked`: the configuration, what it received, and whether the stored
/// settings were refused). The scan `obs_015_the_start_up_and_the_reload_put_their_configuration_
/// in_force_through_one_function` pins that `server::reload` makes these two calls and no other.
fn reload(src: &Sources) {
    let file = (*src.file_config.load_full()).clone();
    let (new, notes) = crate::replication::effective_received_checked(&file);
    store_files(src, file);
    src.set_running_checked(Arc::new(new), notes);
}

/// Makes `dir` a primary promoted from replica: a cluster member that was a replica in epoch 1 and
/// is primary in epoch 2, and that last applied, as a replica, a version whose shared sections are
/// `inherited`'s (`cluster/applied.json`, its configuration in the blob store). Returns that
/// version's shared configuration.
fn promote(dir: &Path, inherited: &Config) -> serde_json::Value {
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
    let shared = telltale_config::shared::shared_part(inherited);
    let bytes = serde_json::to_vec(&shared).unwrap();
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
    shared
}

/// A second cluster member that runs another version than the node it joined, connected to that
/// node's cluster port over the real protocol (in this process, on the loopback address): what
/// the node learns of its version is what its Hello says, as in a cluster.
struct OlderMember {
    node_id: String,
    version: String,
    /// The node's own side of the cluster, which `Sources::cluster` holds.
    primary: Arc<telltale_cluster::net::Cluster>,
    _replica: Arc<telltale_cluster::net::Cluster>,
    /// Dropping it stops both ends.
    _stop: tokio::sync::watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

impl OlderMember {
    fn start(
        primary: telltale_cluster::node::Identity,
        version: &str,
        addr: std::net::SocketAddr,
    ) -> Self {
        use telltale_cluster::node::{Identity, JoinRequest, TokenGrants};
        let grants = TokenGrants {
            eligible: true,
            witness: false,
        };
        let token = primary.create_token_for(60, None, grants).unwrap();
        let key = telltale_cluster::pki::new_node_key().unwrap();
        let answer = primary
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral: false,
                    secret: token.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: "pi".into(),
                    eligible: true,
                    version: version.into(),
                },
                None,
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let joined =
            Identity::save_joined(dir.path(), &key.key_pem, &answer, "pi", true, vec![]).unwrap();
        let node_id = joined.meta.node_id.clone();
        let primary = telltale_cluster::net::Cluster::new(primary, crate::build_info::VERSION);
        let replica = telltale_cluster::net::Cluster::new(joined, version);
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        drop(tokio::spawn(telltale_cluster::net::serve(
            Arc::clone(&primary),
            addr,
            stop.clone(),
        )));
        drop(tokio::spawn(telltale_cluster::net::dial(
            Arc::clone(&replica),
            stop,
        )));
        Self {
            node_id,
            version: version.to_owned(),
            primary,
            _replica: replica,
            _stop: stop_tx,
            _dir: dir,
        }
    }

    /// Waits until the node lists this member with the version it announced (its Hello arrived).
    async fn seen(&self) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self
            .primary
            .members()
            .iter()
            .any(|m| m.node_id == self.node_id && m.version == self.version)
        {
            assert!(
                std::time::Instant::now() < until,
                "the member on {} never reached the node",
                self.version
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
}

/// One node with a state database, the real backend, and a reload that runs the real
/// `replication::effective`.
struct Node {
    src: Arc<Sources>,
    api: ApiBackend,
    auth: Arc<Auth>,
    /// What a reload merges the stored entries onto, built here from what the test wrote: the
    /// files, or the files with the inherited version's shared sections in place of theirs.
    base: Config,
    /// Whether `base` is an inherited cluster version carried on by a promoted primary (ADR-243).
    inherited: bool,
    _dir: tempfile::TempDir,
}

impl Node {
    /// A node outside any cluster, with config files `own`.
    fn standalone(own: Config) -> Self {
        Self::new(own, None, false)
    }

    /// A cluster's first primary, never a replica: it builds on its own files.
    fn first_primary(own: Config) -> Self {
        Self::new(own, None, true)
    }

    /// A primary promoted from replica: config files `own`, and the version it last applied as a
    /// replica has `inherited`'s shared sections.
    fn promoted(own: Config, inherited: &Config) -> Self {
        Self::new(own, Some(inherited), true)
    }

    /// A cluster's first primary (this build) that has joined by a second member, which runs
    /// `version` and is connected to its cluster port: what the planning step of a write reads of
    /// the cluster (`Sources::cluster`) names that member. Wait for [`OlderMember::seen`] first.
    fn first_primary_with_member_on(own: Config, version: &str) -> (Self, OlderMember) {
        let (node, member) = Self::build(own, None, true, Some(version));
        (node, member.unwrap())
    }

    fn new(own: Config, inherited: Option<&Config>, member: bool) -> Self {
        Self::build(own, inherited, member, None).0
    }

    /// [`Node::promoted`] with a config file on disk, the one `Sources::config_files` names: what
    /// the cluster's pin reads to work out its diff (`rollout::surface::pin_diff`). The file only
    /// says where the node keeps its data.
    fn promoted_with_file(own: Config, inherited: &Config) -> Self {
        Self::build_with(own, Some(inherited), true, None, true).0
    }

    fn build(
        own: Config,
        inherited: Option<&Config>,
        member: bool,
        other_member_on: Option<&str>,
    ) -> (Self, Option<OlderMember>) {
        Self::build_with(own, inherited, member, other_member_on, false)
    }

    fn build_with(
        mut own: Config,
        inherited: Option<&Config>,
        member: bool,
        other_member_on: Option<&str>,
        with_file: bool,
    ) -> (Self, Option<OlderMember>) {
        let dir = tempfile::tempdir().unwrap();
        own.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let is_inherited = inherited.is_some();
        let mut clustered = None;
        let base = if let Some(inherited) = inherited {
            let shared = promote(dir.path(), inherited);
            telltale_config::shared::with_shared(&own, &shared).unwrap()
        } else {
            if member {
                // A member that dials this node needs the address it can reach (a free local port).
                let addr = std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap();
                let advertise = match other_member_on {
                    Some(_) => format!("https://{addr}"),
                    None => "https://node.example.test:8443".to_owned(),
                };
                let id = telltale_cluster::node::Identity::init(
                    dir.path(),
                    "home",
                    vec![advertise],
                    "home",
                )
                .unwrap();
                clustered = other_member_on.map(|version| (id, version, addr));
            }
            own.clone()
        };
        let mut s = crate::http::tests::sources_in(dir.path());
        if with_file {
            let path = dir.path().join("t.toml");
            std::fs::write(
                &path,
                format!("[node]\ndata_dir = \"{}\"\n", dir.path().display()),
            )
            .unwrap();
            s.config_files = vec![path];
        }
        let other = clustered.map(|(id, version, addr)| {
            let other = OlderMember::start(id, version, addr);
            s.cluster = Some(Arc::clone(&other.primary));
            other
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<bool>>(4);
        s.reload = tx;
        let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(state, auth::Settings::default()));
        let src = Arc::new(s);
        let _ = src.auth.set(Arc::clone(&auth));
        store_files(&src, own);
        reload(&src);
        let applier = Arc::clone(&src);
        tokio::spawn(async move {
            while let Some(done) = rx.recv().await {
                reload(&applier);
                let _ = done.send(true);
            }
        });
        let node = Self {
            api: ApiBackend {
                src: Arc::clone(&src),
            },
            src,
            auth,
            base,
            inherited: is_inherited,
            _dir: dir,
        };
        (node, other)
    }

    /// Stores an entry as the UI did earlier (or a backup, or an older version), and reloads.
    fn store(&self, kind: &str, name: &str, body: &serde_json::Value) {
        self.auth
            .state()
            .put_managed(kind, name, &body.to_string(), None, None, 0, "earlier")
            .unwrap();
        reload(&self.src);
    }

    /// Removes a stored entry as a hand edit would, and reloads.
    fn unstore(&self, kind: &str, name: &str) {
        self.auth.state().delete_managed(kind, name, None).unwrap();
        reload(&self.src);
    }

    fn version(&self) -> u64 {
        self.auth.state().config_version().unwrap()
    }

    /// The names stored for `kind`.
    fn stored(&self, kind: &str) -> Vec<String> {
        self.auth
            .state()
            .managed(kind)
            .unwrap()
            .into_iter()
            .map(|m| m.name)
            .collect()
    }

    /// Whether a reload sets the stored entries aside now: the reload's merge, over everything
    /// `state.db` holds, onto [`Node::base`].
    fn falls_back(&self) -> bool {
        crate::managed::merge_with(
            &self.base,
            &crate::managed::entries(self.auth.state()),
            self.inherited,
        )
        .is_err()
    }

    /// The configuration in effect, as the last reload made it.
    fn running(&self) -> Arc<Config> {
        self.src.config.load_full()
    }

    fn has_device(&self, name: &str) -> bool {
        self.running()
            .client
            .iter()
            .any(|c| c.name.as_str() == name)
    }

    /// Whether storing `body` as `kind`/`name` (as the API would have) would leave it out of what
    /// the reload applies: the reload would set the stored entries aside, or `in_effect` doesn't
    /// find it in what it makes. What was stored under that name is put back.
    fn left_out_if_stored(
        &self,
        kind: &str,
        name: &str,
        body: &serde_json::Value,
        in_effect: fn(&Config) -> bool,
    ) -> bool {
        let state = self.auth.state();
        let had = state
            .managed(kind)
            .unwrap()
            .into_iter()
            .find(|m| m.name == name);
        state
            .put_managed(kind, name, &body.to_string(), None, None, 0, "oracle")
            .unwrap();
        let out = match crate::managed::merge_with(
            &self.base,
            &crate::managed::entries(state),
            self.inherited,
        ) {
            Err(_) => true,
            Ok(c) => !in_effect(&c),
        };
        match had {
            Some(m) => {
                state
                    .put_managed(kind, name, &m.body, None, None, 0, "oracle")
                    .unwrap();
            }
            None => {
                state.delete_managed(kind, name, None).unwrap();
            }
        }
        out
    }

    async fn device(
        &self,
        name: &str,
        input: Option<ClientInput>,
        dry_run: bool,
    ) -> Result<ClientChange, Problem> {
        self.api
            .write_client(ClientWrite {
                name: name.to_owned(),
                input,
                dry_run,
                expect: None,
                by: "tests".to_owned(),
                simulate: None,
            })
            .await
    }

    async fn write(
        &self,
        kind: ManagedKind,
        name: &str,
        body: Option<serde_json::Value>,
    ) -> Result<ConfigChange, Problem> {
        self.api
            .write_managed(ManagedWrite {
                kind,
                name: name.to_owned(),
                body,
                dry_run: false,
                expect: None,
                by: "tests".to_owned(),
                simulate: None,
                by_admin: true,
            })
            .await
    }
}

/// A device's body: its new name (to rename), its match keys, the default group.
fn input(name: Option<&str>, matches: &[&str]) -> ClientInput {
    ClientInput {
        name: name.map(str::to_owned),
        matches: matches.iter().map(|m| (*m).to_owned()).collect(),
        groups: Vec::new(),
        kind: None,
    }
}

/// A stored device's body, as the API stores one.
fn device_row(name: &str, matches: &[&str]) -> serde_json::Value {
    json!({ "name": name, "match": matches, "groups": ["default"] })
}

/// The config file of the node in issue #113 (its shared sections are replaced by the cluster's
/// once it follows a primary, and stay so when it is promoted).
const OWN: &str = r#"
[[client]]
name = "homeassistant"
match = ["192.168.0.5"]
"#;

/// The version the other primary published, which this node last applied as a replica: `Newt`
/// came from this node, made in the UI while it was primary before.
const INHERITED: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"

[[upstream_group]]
name = "default"
members = ["cloudflare"]

[[group]]
name = "kids"

[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[client]]
name = "Newt"
match = ["192.168.0.55"]
groups = ["default"]

[[client]]
name = "tv"
match = ["192.168.0.70"]
groups = ["kids"]

[[record]]
name = "printer.lan"
type = "A"
value = "192.168.0.7"

[[route]]
match_suffix = ["corp.example"]
upstream_group = "default"
"#;

/// The primary of issue #113: promoted from replica, it builds on [`INHERITED`]. `Newt` is still
/// stored (it was made in the UI here, before), and `tablet`, a DoH client ID, was made in the UI
/// since the promotion, so it is stored only.
fn newt_primary() -> Node {
    let n = Node::promoted(config(OWN), &config(INHERITED));
    n.store(
        crate::managed::CLIENT,
        "Newt",
        &device_row("Newt", &["192.168.0.55"]),
    );
    n.store(
        crate::managed::CLIENT,
        "tablet",
        &device_row("tablet", &["id:tablet"]),
    );
    assert!(!n.falls_back(), "the stored devices apply");
    assert!(n.has_device("tablet") && n.has_device("Newt"));
    n
}

/// What a refused or accepted write says, for a failure message.
fn outcome<T>(r: &Result<T, Problem>, n: &Node) -> String {
    match r {
        Ok(_) => format!(
            "accepted; a reload now {}",
            if n.falls_back() {
                "sets every stored entry aside"
            } else {
                "applies the stored entries"
            }
        ),
        Err(p) => format!("refused: {} {}", p.status, p.detail),
    }
}

/// REQ: API-010, CLU-003 (ADR-040, ADR-051, ADR-191, ADR-243; issues #113, #164) — on a primary
/// promoted from replica, creating a *new* device on an address that an active inherited device
/// (`Newt`) still holds is refused, saved or dry run, naming `Newt` and where it comes from; while
/// renaming `Newt` itself to `Newt-pve1` with the same address succeeds (hiding `Newt` and keeping
/// `tablet` in effect without falling back).
#[tokio::test]
async fn api_010_rename_onto_an_address_the_base_still_holds_is_refused() {
    let n = newt_primary();
    let version = n.version();
    for (what, name, ip, holder, want_base_phrase) in [
        (
            "new device on stored Newt's IP",
            "Newt-pve1",
            "192.168.0.55",
            "`Newt`",
            false,
        ),
        (
            "new device on inherited tv's IP",
            "tv-2",
            "192.168.0.70",
            "`tv`",
            true,
        ),
    ] {
        for dry_run in [false, true] {
            let r = n.device(name, Some(input(None, &[ip])), dry_run).await;
            match &r {
                Err(p) => {
                    assert!(
                        (400..500).contains(&p.status),
                        "{what}, dry run {dry_run}: {p:?}"
                    );
                    assert!(
                        said(p).contains(holder)
                            && (!want_base_phrase
                                || said(p).contains("the cluster version this node builds on")),
                        "{what}: names the device that holds the address: {p:?}"
                    );
                }
                Ok(_) => panic!("{what}, dry run {dry_run}: {}", outcome(&r, &n)),
            }
        }
    }
    assert_eq!(
        n.stored(crate::managed::CLIENT),
        ["Newt", "tablet"],
        "nothing was stored"
    );
    assert_eq!(
        n.version(),
        version,
        "the configuration version didn't move"
    );
    assert!(!n.falls_back());
    assert!(n.has_device("tablet"), "the devices made in the UI apply");

    // Renaming the inherited device `Newt` itself succeeds (ADR-243, #164): hides `Newt`, creates
    // `Newt-pve1` on `192.168.0.55`, and keeps `tablet` in effect.
    let renamed = n
        .device(
            "Newt",
            Some(input(Some("Newt-pve1"), &["192.168.0.55"])),
            false,
        )
        .await
        .unwrap_or_else(|p| panic!("renaming inherited Newt: {p:?}"));
    assert!(renamed.applied);
    assert!(!n.falls_back());
    assert!(!n.has_device("Newt"));
    assert!(n.has_device("Newt-pve1") && n.has_device("tablet"));
}

/// REQ: API-010 (ADR-040; issue #113) — the same on a standalone node, with the files: `nas` is
/// stored (made in the UI before the config file gained a `[[client]]` of that name), and the
/// files' `nas` is the one in effect. Renaming the stored copy with the files' address, changing
/// the files' device in place, and giving a stored device the files' name are all refused, saved
/// or dry run, and what a person is shown names `nas`; nothing is stored and the stored devices
/// stay in effect. (A rename of the stored copy to a free name and address is accepted, as it was:
/// `api_010_renaming_a_hidden_stored_device_to_a_free_name_applies_as_before`.)
#[tokio::test]
async fn api_010_rename_shadowed_by_a_file_device_is_refused() {
    let n = Node::standalone(config(
        r#"
[[client]]
name = "nas"
match = ["192.168.1.10"]
"#,
    ));
    n.store(
        crate::managed::CLIENT,
        "nas",
        &device_row("nas", &["192.168.1.10"]),
    );
    n.store(
        crate::managed::CLIENT,
        "tv",
        &device_row("tv", &["192.168.1.20"]),
    );
    assert!(!n.falls_back() && n.has_device("tv"));
    let version = n.version();
    for (what, name, body) in [
        (
            "renaming the stored copy, same address",
            "nas",
            input(Some("nas-2"), &["192.168.1.10"]),
        ),
        (
            "changing the files' device in place",
            "nas",
            input(None, &["192.168.1.11"]),
        ),
        (
            "giving a stored device the files' name",
            "tv",
            input(Some("nas"), &["192.168.1.20"]),
        ),
    ] {
        for dry_run in [false, true] {
            let r = n.device(name, Some(body.clone()), dry_run).await;
            match &r {
                Err(p) => {
                    assert!((400..500).contains(&p.status), "{what}: {p:?}");
                    assert!(said(p).contains("`nas`"), "{what}: {p:?}");
                }
                Ok(_) => panic!("{what} (dry run {dry_run}): {}", outcome(&r, &n)),
            }
        }
    }
    assert_eq!(n.stored(crate::managed::CLIENT), ["nas", "tv"]);
    assert_eq!(n.version(), version);
    assert!(!n.falls_back() && n.has_device("tv"));
}

/// A write of one API-written kind, and where its result shows in the configuration in effect.
struct Case {
    what: &'static str,
    write: Write,
    in_effect: fn(&Config) -> bool,
}

enum Write {
    Device(&'static str, ClientInput),
    Managed(ManagedKind, &'static str, serde_json::Value),
}

impl Node {
    async fn send(&self, w: &Write) -> Result<(), Problem> {
        match w {
            Write::Device(name, body) => self
                .device(name, Some(body.clone()), false)
                .await
                .map(|_| ()),
            Write::Managed(kind, name, body) => self
                .write(*kind, name, Some(body.clone()))
                .await
                .map(|_| ()),
        }
    }
}

/// One write per kind written through the API, in an order that lets each name what an earlier
/// one made.
#[allow(clippy::too_many_lines)] // one case per kind
fn every_kind() -> Vec<Case> {
    fn has<T>(items: &[T], name: impl Fn(&T) -> &str, want: &str) -> bool {
        items.iter().any(|i| name(i) == want)
    }
    vec![
        Case {
            what: "device",
            write: Write::Device("speaker", input(None, &["192.168.0.80"])),
            in_effect: |c| has(&c.client, |x| x.name.as_str(), "speaker"),
        },
        Case {
            what: "local name",
            write: Write::Managed(
                ManagedKind::Record,
                "nas2.lan",
                json!({ "records": [{ "type": "A", "value": "192.168.0.60" }] }),
            ),
            in_effect: |c| has(&c.record, |x| x.name.as_str(), "nas2.lan"),
        },
        Case {
            what: "forwarded domain",
            write: Write::Managed(
                ManagedKind::Forward,
                "lab.example",
                json!({ "servers": ["192.0.2.1"] }),
            ),
            in_effect: |c| {
                c.route
                    .iter()
                    .any(|r| r.match_suffix.iter().any(|s| s.as_str() == "lab.example"))
            },
        },
        Case {
            what: "quick rule",
            write: Write::Managed(
                ManagedKind::Rule,
                "r-ads",
                json!({ "action": "block", "domain": "ads.example.com" }),
            ),
            in_effect: |c| has(&c.rule, |x| x.id.as_str(), "r-ads"),
        },
        Case {
            what: "upstream",
            write: Write::Managed(
                ManagedKind::Upstream,
                "quad9",
                json!({ "url": "udp://192.0.2.9:53" }),
            ),
            in_effect: |c| has(&c.upstream, |x| x.name.as_str(), "quad9"),
        },
        Case {
            what: "upstream group",
            write: Write::Managed(
                ManagedKind::UpstreamGroup,
                "fast",
                json!({ "members": ["quad9"] }),
            ),
            in_effect: |c| has(&c.upstream_group, |x| x.name.as_str(), "fast"),
        },
        Case {
            what: "list",
            write: Write::Managed(
                ManagedKind::List,
                "extra",
                json!({ "rules": ["tracker.example.com"] }),
            ),
            in_effect: |c| has(&c.list, |x| x.name.as_str(), "extra"),
        },
        Case {
            what: "group",
            write: Write::Managed(ManagedKind::Group, "media", json!({})),
            in_effect: |c| has(&c.group, |x| x.name.as_str(), "media"),
        },
        Case {
            what: "alert destination",
            write: Write::Managed(
                ManagedKind::AlertDestination,
                "hook",
                json!({ "type": "webhook", "url": "https://hooks.example.test/x" }),
            ),
            in_effect: |c| has(&c.alerts.destination, |x| x.name.as_str(), "hook"),
        },
        Case {
            what: "alert rule",
            write: Write::Managed(
                ManagedKind::AlertRule,
                "nodes",
                json!({ "when": "node_down", "to": ["hook"] }),
            ),
            in_effect: |c| has(&c.alerts.rule, |x| x.name.as_str(), "nodes"),
        },
        Case {
            what: "schedule",
            write: Write::Managed(
                ManagedKind::Schedule,
                "bedtime",
                json!({ "action": "block_all",
                    "window": [{ "days": ["daily"], "start": "21:00", "end": "07:00" }] }),
            ),
            in_effect: |c| has(&c.schedule, |x| x.name.as_str(), "bedtime"),
        },
        Case {
            what: "service",
            write: Write::Managed(
                ManagedKind::Service,
                "homework",
                json!({ "name": "Homework", "rules": ["example.com"] }),
            ),
            in_effect: |c| has(&c.service, |x| x.id.as_str(), "homework"),
        },
        Case {
            what: "anomaly mute",
            write: Write::Managed(
                ManagedKind::AnomalyMute,
                "quiet",
                json!({ "devices": ["192.168.0.80"], "kinds": ["beacon"] }),
            ),
            in_effect: |c| has(&c.anomaly_mute, |x| x.name.as_str(), "quiet"),
        },
        Case {
            what: "kubernetes map rule",
            write: Write::Managed(
                ManagedKind::KubernetesMap,
                "media/*/*",
                json!({ "group": "media" }),
            ),
            in_effect: |c| c.kubernetes.map.iter().any(|r| r.key() == "media/*/*"),
        },
        Case {
            what: "router",
            write: Write::Managed(
                ManagedKind::Router,
                "udm",
                json!({ "type": "unifi", "url": "http://127.0.0.1:1", "api_key": "pasted",
                    "offline_days": 0 }),
            ),
            in_effect: |c| has(&c.router, |x| x.name.as_str(), "udm"),
        },
        Case {
            what: "rate limit",
            write: Write::Managed(ManagedKind::RateLimit, "default", json!({ "queries": 500 })),
            in_effect: |c| c.ratelimit.queries == 500,
        },
        Case {
            what: "exclusions",
            write: Write::Managed(
                ManagedKind::Exclusions,
                "default",
                json!({ "names": ["ntp.org"] }),
            ),
            in_effect: |c| c.exclusions.names.iter().any(|n| n.as_str() == "ntp.org"),
        },
        Case {
            what: "simulation settings",
            write: Write::Managed(ManagedKind::Simulate, "default", json!({ "max_secs": 30 })),
            in_effect: |c| c.simulate.max_secs == 30,
        },
        Case {
            what: "reverse-DNS settings",
            write: Write::Managed(
                ManagedKind::ReverseDns,
                "default",
                json!({ "enabled": true, "networks": ["192.168.0.0/24"] }),
            ),
            in_effect: |c| c.reverse_dns.enabled && c.reverse_dns.networks.len() == 1,
        },
        Case {
            what: "rollout settings",
            write: Write::Managed(ManagedKind::Rollout, "default", json!({ "bake_secs": 120 })),
            in_effect: |c| c.cluster.rollout.bake_secs == 120,
        },
    ]
}

/// Every case of [`every_kind`] on `n`, which applies its stored entries: each is accepted and in
/// effect after its reload, and no reload sets the stored entries aside. Returns what went wrong.
async fn all_accepted(n: &Node, node: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for c in every_kind() {
        let r = n.send(&c.write).await;
        if r.is_err() || n.falls_back() || !(c.in_effect)(&n.running()) {
            wrong.push(format!(
                "{node}, {}: {} (in effect: {})",
                c.what,
                outcome(&r, n),
                (c.in_effect)(&n.running())
            ));
        }
    }
    wrong
}

/// REQ: API-002, API-010, CLU-003 (ADR-040; issue #113) — a write is accepted only if the reload
/// that follows applies it, for every kind the API writes. While the stored devices of a promoted
/// primary don't apply on the version it builds on (`Newt-pve1`, stored by the rename of the
/// issue, has `Newt`'s address), every reload sets the stored entries aside, so every write is
/// refused and nothing is stored (each write leaves `Newt-pve1` in place, so with it stored too
/// the reload would still set everything aside). Once that row is gone, the same writes are all
/// accepted and in effect, and none makes the reload set anything aside; and so on a standalone
/// node and on a primary that was never a replica (they check writes as before).
#[tokio::test]
async fn api_002_an_accepted_plan_never_falls_back() {
    let n = newt_primary();
    // The state the rename of the issue left: the row moved to `Newt-pve1`, same address.
    n.unstore(crate::managed::CLIENT, "Newt");
    n.store(
        crate::managed::CLIENT,
        "Newt-pve1",
        &device_row("Newt-pve1", &["192.168.0.55"]),
    );
    assert!(n.falls_back(), "the stored devices don't apply");
    let mut wrong = Vec::new();
    for c in every_kind() {
        let kinds = [
            crate::managed::CLIENT,
            crate::managed::RECORD,
            crate::managed::FORWARD,
            crate::managed::RULE,
            crate::managed::UPSTREAM,
            crate::managed::UPSTREAM_GROUP,
            crate::managed::LIST,
            crate::managed::GROUP,
            crate::managed::ALERT_DESTINATION,
            crate::managed::ALERT_RULE,
            crate::managed::SCHEDULE,
            crate::managed::ANOMALY_MUTE,
            crate::managed::KUBERNETES_MAP,
            crate::managed::ROUTER,
            crate::managed::RATELIMIT,
            crate::managed::EXCLUSIONS,
            crate::managed::SIMULATE,
            crate::managed::REVERSE_DNS,
            crate::managed::ROLLOUT,
        ];
        let before: Vec<Vec<String>> = kinds.iter().map(|k| n.stored(k)).collect();
        let version = n.version();
        let r = n.send(&c.write).await;
        let after: Vec<Vec<String>> = kinds.iter().map(|k| n.stored(k)).collect();
        if r.is_ok() || after != before || n.version() != version {
            wrong.push(format!(
                "promoted, stored devices not applying, {}: {}",
                c.what,
                outcome(&r, &n)
            ));
        }
        if let Err(p) = &r
            && !(400..500).contains(&p.status)
        {
            wrong.push(format!("{}: not a 4xx: {p:?}", c.what));
        }
    }
    // The row the rename stored, removed by hand: the stored devices apply again.
    n.unstore(crate::managed::CLIENT, "Newt-pve1");
    assert!(!n.falls_back() && n.has_device("tablet"));
    wrong.extend(all_accepted(&n, "promoted").await);
    wrong.extend(all_accepted(&Node::standalone(config(OWN)), "standalone").await);
    wrong.extend(all_accepted(&Node::first_primary(config(OWN)), "first primary").await);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The config file of a node whose own shared sections differ from the cluster's: on a promoted
/// primary they are replaced by those of the version it builds on (CLU-006), so what only they
/// define isn't in effect there.
const OWN_DIFFERENT: &str = r#"
[[upstream]]
name = "own-up"
url = "udp://192.0.2.99:53"

[[upstream_group]]
name = "default"
members = ["own-up"]

[[client]]
name = "own-dev"
match = ["192.168.0.90"]

[[record]]
name = "nas.lan"
type = "A"
value = "192.168.0.10"
"#;

/// One write to a promoted primary, what the reload makes of it, and what the API would have
/// stored (for [`Node::left_out_if_stored`]).
struct Inherited {
    what: &'static str,
    kind: ManagedKind,
    name: &'static str,
    body: Option<serde_json::Value>,
    row: (&'static str, serde_json::Value),
    in_effect: fn(&Config) -> bool,
    accepted: bool,
}

/// REQ: CLU-003, API-002 (ADR-051, ADR-040; issue #113) — a primary promoted from replica builds
/// on the version it last applied, in place of its own files' shared sections, and checks a write
/// against that: a rule may name a device, and an upstream group an upstream, that only that
/// version has, and a local name its own file defines is free here; a rule naming a device, or a
/// group naming an upstream, that only its own file has is refused (the reload would set every
/// stored entry aside), and so are a local name and a forwarded domain the version already has
/// (the reload would leave them out), and hiding a group a device of that version is in. What is
/// accepted is in effect after its reload; what is refused stores nothing, and, stored anyway,
/// would be left out.
#[allow(clippy::too_many_lines)] // one case per kind of check
#[tokio::test]
async fn clu_003_promoted_primary_checks_writes_on_its_inherited_base() {
    let n = Node::promoted(config(OWN_DIFFERENT), &config(INHERITED));
    assert!(!n.falls_back());
    let rule = |id: &str, device: &str| {
        let body = json!({ "action": "block", "domain": "games.example.com", "devices": [device] });
        let row = super::rule_of(&body, id, "tests", None).unwrap();
        (body, serde_json::to_value(row).unwrap())
    };
    let (tv_rule, tv_row) = rule("r-tv", "tv");
    let (own_rule, own_row) = rule("r-own", "own-dev");
    let cases = [
        Inherited {
            what: "a rule naming a device of the version this node builds on",
            kind: ManagedKind::Rule,
            name: "r-tv",
            body: Some(tv_rule),
            row: (crate::managed::RULE, tv_row),
            in_effect: |c| c.rule.iter().any(|r| r.id.as_str() == "r-tv"),
            accepted: true,
        },
        Inherited {
            what: "a rule naming a device only this node's file has",
            kind: ManagedKind::Rule,
            name: "r-own",
            body: Some(own_rule),
            row: (crate::managed::RULE, own_row),
            in_effect: |c| c.rule.iter().any(|r| r.id.as_str() == "r-own"),
            accepted: false,
        },
        Inherited {
            what: "an upstream group of an upstream of that version",
            kind: ManagedKind::UpstreamGroup,
            name: "fast",
            body: Some(json!({ "members": ["cloudflare"] })),
            row: (
                crate::managed::UPSTREAM_GROUP,
                json!({ "name": "fast", "members": ["cloudflare"] }),
            ),
            in_effect: |c| c.upstream_group.iter().any(|g| g.name.as_str() == "fast"),
            accepted: true,
        },
        Inherited {
            what: "an upstream group of an upstream only this node's file has",
            kind: ManagedKind::UpstreamGroup,
            name: "slow",
            body: Some(json!({ "members": ["own-up"] })),
            row: (
                crate::managed::UPSTREAM_GROUP,
                json!({ "name": "slow", "members": ["own-up"] }),
            ),
            in_effect: |c| c.upstream_group.iter().any(|g| g.name.as_str() == "slow"),
            accepted: false,
        },
        Inherited {
            what: "a local name only this node's file defines",
            kind: ManagedKind::Record,
            name: "nas.lan",
            body: Some(json!({ "records": [{ "type": "A", "value": "192.168.0.11" }] })),
            row: (
                crate::managed::RECORD,
                json!([{ "type": "A", "value": "192.168.0.11" }]),
            ),
            in_effect: |c| {
                c.record
                    .iter()
                    .any(|r| r.name.as_str() == "nas.lan" && r.value.as_str() == "192.168.0.11")
            },
            accepted: true,
        },
        Inherited {
            what: "a local name the version already has (editable on a promoted primary, ADR-243)",
            kind: ManagedKind::Record,
            name: "printer.lan",
            body: Some(json!({ "records": [{ "type": "A", "value": "192.168.0.8" }] })),
            row: (
                crate::managed::RECORD,
                json!([{ "type": "A", "value": "192.168.0.8" }]),
            ),
            in_effect: |c| {
                c.record
                    .iter()
                    .any(|r| r.name.as_str() == "printer.lan" && r.value.as_str() == "192.168.0.8")
            },
            accepted: true,
        },
        Inherited {
            what: "a plain forwarded domain the version already routes (editable on a promoted primary, ADR-243)",
            kind: ManagedKind::Forward,
            name: "corp.example",
            body: Some(json!({ "servers": ["192.0.2.1"] })),
            row: (crate::managed::FORWARD, json!({ "servers": ["192.0.2.1"] })),
            in_effect: |c| {
                c.upstream_group
                    .iter()
                    .any(|g| g.name.as_str() == "forward:corp.example")
            },
            accepted: true,
        },
        Inherited {
            what: "hiding a group a device of that version is in",
            kind: ManagedKind::Group,
            name: "kids",
            body: None,
            row: (crate::managed::GROUP, json!({ "hidden": true })),
            in_effect: |c| !c.group.iter().any(|g| g.name.as_str() == "kids"),
            accepted: false,
        },
    ];
    let mut wrong = Vec::new();
    for c in cases {
        let (kind, row) = &c.row;
        let stored = n.stored(kind);
        let version = n.version();
        let r = n.write(c.kind, c.name, c.body.clone()).await;
        if c.accepted {
            if r.is_err() || n.falls_back() || !(c.in_effect)(&n.running()) {
                wrong.push(format!("{}: {}", c.what, outcome(&r, &n)));
            }
            continue;
        }
        if r.is_ok() || n.stored(kind) != stored || n.version() != version {
            wrong.push(format!("{}: {}", c.what, outcome(&r, &n)));
            continue;
        }
        // Refused: stored anyway, the reload wouldn't apply it.
        if !n.left_out_if_stored(kind, c.name, row, c.in_effect) {
            wrong.push(format!(
                "{}: refused, but the reload would apply it: {}",
                c.what,
                outcome(&r, &n)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The configuration a device write was checked against before this change, rebuilt here: the
/// running configuration without the device (by its old and new name), with the new one at the
/// end, validated alone. Clients are compared by name, since their order doesn't matter.
fn plan_as_before(
    running: &Config,
    w: &ClientWrite,
    after: Option<&telltale_config::ClientConfig>,
) -> Result<(Config, Vec<String>), u16> {
    let mut c = running.clone();
    let new_name = after.map(|a| a.name.to_string());
    c.client
        .retain(|x| x.name.as_str() != w.name && Some(x.name.as_str()) != new_name.as_deref());
    if let Some(a) = after {
        c.client.push(a.clone());
    }
    match telltale_config::validate_config(&c) {
        Ok(warnings) => Ok((by_name(c), warnings)),
        Err(_) => Err(422),
    }
}

/// `c` with its clients in name order.
fn by_name(mut c: Config) -> Config {
    c.client
        .sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    c
}

/// REQ: API-010, API-002 (ADR-040; issue #113) — on a standalone node and on a primary that was
/// never a replica, a device write is planned as before: an accepted write gets the same
/// configuration to simulate (its devices in any order) and the same warnings (here: no upstream
/// is configured), and a write refused for an invalid configuration still is.
#[tokio::test]
async fn api_010_a_device_write_on_a_node_without_an_inherited_version_is_planned_as_before() {
    let files = r#"
[[group]]
name = "kids"

[[client]]
name = "nas"
match = ["192.168.1.10"]
"#;
    for (node, n) in [
        ("standalone", Node::standalone(config(files))),
        ("first primary", Node::first_primary(config(files))),
    ] {
        n.store(
            crate::managed::CLIENT,
            "phone",
            &device_row("phone", &["192.168.1.30"]),
        );
        n.store(
            crate::managed::CLIENT,
            "tv",
            &device_row("tv", &["192.168.1.20"]),
        );
        let kids = |name: Option<&str>, m: &[&str]| ClientInput {
            groups: vec!["kids".to_owned()],
            ..input(name, m)
        };
        let writes = [
            (
                "a new device",
                "speaker",
                Some(input(None, &["192.168.1.40"])),
            ),
            (
                "a change of groups",
                "tv",
                Some(kids(None, &["192.168.1.20"])),
            ),
            (
                "a rename",
                "tv",
                Some(input(Some("tv-2"), &["192.168.1.21"])),
            ),
            ("a delete", "phone", None),
            (
                "an address another device has",
                "speaker",
                Some(input(None, &["192.168.1.10"])),
            ),
            (
                "an unknown group",
                "speaker",
                Some(ClientInput {
                    groups: vec!["nope".to_owned()],
                    ..input(None, &["192.168.1.41"])
                }),
            ),
        ];
        for (what, name, body) in writes {
            let w = ClientWrite {
                name: name.to_owned(),
                input: body,
                dry_run: true,
                expect: None,
                by: "tests".to_owned(),
                simulate: None,
            };
            let plan = super::plan_client(&n.src, n.auth.state(), &w);
            let after = w.input.as_ref().map(|i| {
                let name = i.name.clone().unwrap_or_else(|| w.name.clone());
                // REQ: ADR-329 — no group is stored as none.
                serde_json::from_value::<telltale_config::ClientConfig>(
                    json!({ "name": name, "match": i.matches, "groups": i.groups }),
                )
                .unwrap()
            });
            match (plan, plan_as_before(&n.running(), &w, after.as_ref())) {
                (Ok(p), Ok((candidate, warnings))) => {
                    assert_eq!(by_name((*p.candidate).clone()), candidate, "{node}, {what}");
                    assert!(!warnings.is_empty(), "{node}, {what}: a warning to compare");
                    assert_eq!(p.warnings, warnings, "{node}, {what}");
                }
                (Err(p), Err(status)) => assert_eq!(p.status, status, "{node}, {what}: {p:?}"),
                (p, before) => panic!(
                    "{node}, {what}: now {:?}, before {:?}",
                    p.map(|p| p.impact),
                    before.map(|_| ())
                ),
            }
        }
    }
}

/// REQ: API-010, CLU-003 (ADR-040; issue #113) — the way back through the API: a stored device
/// the configuration in effect doesn't use can be deleted. After the rename of the issue
/// (`Newt-pve1` stored with `Newt`'s address), the stored devices don't apply, and `Newt-pve1` is
/// in effect nowhere. Deleting it (a dry run first, which stores nothing) says what it was and that
/// it isn't in effect, removes the row, and the stored devices apply again. A stored copy of a
/// device the base has can be deleted too, and the base's device stays; so on a standalone node
/// with the files' device. With two rows that keep the stored devices from applying, each delete
/// is accepted: after the first they still don't apply, and its warnings say why; after the
/// second they do. A name with no stored row and no device is still not found.
#[tokio::test]
async fn api_010_delete_removes_a_stored_device_not_in_effect() {
    let client = crate::managed::CLIENT;
    let n = newt_primary();
    n.unstore(client, "Newt");
    n.store(
        client,
        "Newt-pve1",
        &device_row("Newt-pve1", &["192.168.0.55"]),
    );
    assert!(n.falls_back() && !n.has_device("tablet") && !n.has_device("Newt-pve1"));
    let version = n.version();
    let dry = n.device("Newt-pve1", None, true).await;
    let dry = dry.unwrap_or_else(|p| panic!("the dry run of the delete: {p:?}"));
    assert!(!dry.applied, "{dry:?}");
    assert_eq!(
        n.stored(client),
        ["Newt-pve1", "tablet"],
        "a dry run stores nothing"
    );
    assert_eq!(n.version(), version);
    assert_eq!(
        dry.before.as_ref().map(|b| b.name.as_str()),
        Some("Newt-pve1"),
        "{dry:?}"
    );
    assert!(dry.impact.contains("isn't in effect"), "{dry:?}");
    let done = n.device("Newt-pve1", None, false).await;
    let done = done.unwrap_or_else(|p| panic!("the delete: {p:?}"));
    assert!(done.applied && done.config_version > version, "{done:?}");
    assert_eq!(n.stored(client), ["tablet"]);
    assert!(
        !n.falls_back() && n.has_device("tablet") && n.has_device("Newt"),
        "the stored devices apply again"
    );

    // Deleting an inherited device on a promoted primary hides it (ADR-243, #164).
    n.store(client, "Newt", &device_row("Newt", &["192.168.0.55"]));
    let del = n.device("Newt", None, false).await;
    let del = del.unwrap_or_else(|p| panic!("deleting inherited Newt: {p:?}"));
    assert!(del.applied && !n.has_device("Newt") && n.has_device("tablet") && !n.falls_back());
    // Restore `Newt` so the fallback test below conflicts with `Newt`'s IP.
    n.unstore(client, "Newt");
    assert!(n.has_device("Newt"));

    // Two rows that keep the stored devices from applying (`Newt`'s and `homeassistant`'s addresses).
    n.store(client, "a", &device_row("a", &["192.168.0.55"]));
    n.store(client, "b", &device_row("b", &["192.168.0.5"]));
    assert!(n.falls_back());
    let first = n.device("a", None, false).await;
    let first = first.unwrap_or_else(|p| panic!("the first delete: {p:?}"));
    assert!(
        first.warnings.iter().any(|w| w.contains("`192.168.0.5`")),
        "says what still keeps them from applying: {first:?}"
    );
    assert!(n.falls_back() && n.stored(client) == ["b", "tablet"]);
    if let Err(p) = n.device("b", None, false).await {
        panic!("the second delete: {p:?}");
    }
    assert_eq!(n.stored(client), ["tablet"]);
    assert!(!n.falls_back() && n.has_device("tablet"));

    let missing = n.device("nobody", None, false).await;
    assert_eq!(missing.map(|_| ()).unwrap_err().status, 404);

    // A standalone node: the files' `nas` hides the stored one.
    let s = Node::standalone(config(
        r#"
[[client]]
name = "nas"
match = ["192.168.1.10"]
"#,
    ));
    s.store(client, "nas", &device_row("nas", &["192.168.1.10"]));
    let r = s.device("nas", None, false).await;
    let r = r.unwrap_or_else(|p| panic!("deleting the stored nas: {p:?}"));
    assert!(r.impact.contains("isn't in effect"), "{r:?}");
    assert!(s.stored(client).is_empty() && s.has_device("nas") && !s.falls_back());
}

/// REQ: API-010, CLU-003 (ADR-040, ADR-243) — on a standalone node, a stored device that a device
/// of the config files hides can be renamed to a free name with an address no other device has,
/// leaving both in effect. On a promoted primary, renaming an inherited device hides the old name
/// and replaces it with the new one.
#[tokio::test]
async fn api_010_renaming_a_hidden_stored_device_to_a_free_name_applies_as_before() {
    let client = crate::managed::CLIENT;
    let standalone = Node::standalone(config(
        r#"
[[client]]
name = "nas"
match = ["192.168.1.10"]
"#,
    ));
    standalone.store(client, "nas", &device_row("nas", &["192.168.1.12"]));
    assert!(!standalone.falls_back());
    let version = standalone.version();
    let done = standalone
        .device(
            "nas",
            Some(input(Some("nas-old"), &["192.168.1.12"])),
            false,
        )
        .await
        .unwrap_or_else(|p| panic!("standalone: the rename was refused: {p:?}"));
    assert!(done.applied && done.config_version > version);
    assert!(standalone.stored(client).iter().any(|s| s == "nas-old"));
    assert!(!standalone.stored(client).iter().any(|s| s == "nas"));
    assert!(!standalone.falls_back());
    let running = standalone.running();
    let has = |cfg: &Config, name: &str, key: &str| {
        cfg.client
            .iter()
            .any(|c| c.name.as_str() == name && c.match_keys.iter().any(|k| k.as_str() == key))
    };
    assert!(
        has(&running, "nas-old", "192.168.1.12") && has(&running, "nas", "192.168.1.10"),
        "standalone: both in effect: {:?}",
        running.client
    );

    let promoted = newt_primary();
    promoted.store(client, "Newt", &device_row("Newt", &["192.168.0.56"]));
    assert!(!promoted.falls_back());
    let version = promoted.version();
    let done = promoted
        .device(
            "Newt",
            Some(input(Some("Newt-old"), &["192.168.0.56"])),
            false,
        )
        .await
        .unwrap_or_else(|p| panic!("promoted: the rename was refused: {p:?}"));
    assert!(done.applied && done.config_version > version);
    assert!(!promoted.falls_back());
    let running = promoted.running();
    assert!(
        has(&running, "Newt-old", "192.168.0.56") && !promoted.has_device("Newt"),
        "promoted: renamed cleanly: {:?}",
        running.client
    );
}

/// An API token for `user`, with `scope`, and, for an agent, its scopes and group.
fn token(auth: &Auth, user: i64, scope: &str, agent: Option<(&str, Option<&str>)>) -> String {
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let now = super::local_access_tests::now();
    auth.state()
        .create_token(
            &id,
            user,
            "tests",
            &auth::crypto::secret_hash(&secret),
            scope,
            None,
            now,
        )
        .unwrap();
    if let Some((scopes, group)) = agent {
        auth.state()
            .set_token_agent(&id, scopes, group, None)
            .unwrap();
    }
    format!("Bearer tt_{id}_{secret}")
}

/// REQ: AGT-004, API-010 (ADR-064, ADR-191; issue #113) — an agent token limited to a group may add
/// a device in its group, and a dry run stores nothing; a refusal for a match key that a device
/// outside its view holds doesn't name that device to it (its detail doesn't give the merge's
/// reasons, which can name devices it can't read, and its hint stays plain), even with
/// `querylog:read`. A person (here an operator) gets the reasons, and is told which device holds
/// the key, and where it is defined.
#[tokio::test]
async fn agt_004_a_group_agent_is_not_told_which_device_holds_a_key() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let n = Node::standalone(config(
        r#"
[[group]]
name = "kids"

[[client]]
name = "nas"
match = ["192.168.1.10"]
"#,
    ));
    let app = telltale_api::router(
        Arc::new(ApiBackend {
            src: Arc::clone(&n.src),
        }),
        Arc::clone(&n.auth),
    );
    let olga = n
        .auth
        .create_user(
            "olga",
            "an operator password",
            auth::Role::Operator,
            false,
            super::local_access_tests::now(),
        )
        .unwrap();
    let operator = token(&n.auth, olga.id, "write", None);
    let group_agent = token(
        &n.auth,
        olga.id,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    for (who, creds, told) in [
        ("operator", &operator, true),
        ("agent limited to kids", &group_agent, false),
    ] {
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/clients/probe?dryRun=true")
            .header("authorization", creds.as_str())
            .header("x-telltale-reason", "managed base tests")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "match": ["192.168.1.10"], "groups": ["kids"] }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(status.as_u16(), 422, "{who}: {v}");
        assert_eq!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("`192.168.1.10`")),
            told,
            "{who}: the reason: {v}"
        );
        assert_eq!(v.to_string().contains("`nas`"), told, "{who}: {v}");
        if told {
            assert!(
                v["hint"]
                    .as_str()
                    .is_some_and(|h| h.contains("in the config files")),
                "{who}: {v}"
            );
        }
    }
    assert_eq!(
        n.stored(crate::managed::CLIENT),
        Vec::<String>::new(),
        "a dry run stores nothing"
    );
}

/// REQ: CLU-003, FLT-005 (ADR-051, ADR-067; issue #113) — on a primary promoted from replica, the
/// quick rules of the version it builds on are that version's, not this node's API's: listed with
/// REQ: CLU-003, FLT-005 (ADR-243; issue #164) — on a primary promoted from replica, quick rules
/// inherited from the cluster version are listed with `source` `api`, so the UI offers them for
/// editing/deletion and the expiry sweep removes expired inherited rules cleanly (via tombstones).
/// On a standalone node, config-file quick rules remain `source = "file"`, are left alone by the
/// sweep, and return `409` on API edits.
#[tokio::test]
async fn clu_003_promoted_primary_sweeps_expired_inherited_quick_rules() {
    let rules_toml = format!(
        r#"{INHERITED}
[[rule]]
id = "r-old"
action = "block"
domain = "old.example.com"
expires = "2026-01-01T00:00:00Z"

[[rule]]
id = "r-inh"
action = "block"
domain = "games.example.com"
"#
    );
    let inherited = config(&rules_toml);
    let n = Node::promoted(config(OWN), &inherited);
    n.store(
        crate::managed::RULE,
        "r-mine",
        &json!({ "id": "r-mine", "action": "block", "domain": "mine.example.com",
            "expires": "2026-01-01T00:00:00Z" }),
    );
    assert!(!n.falls_back());
    let rules = n.api.rules();
    let source = |id: &str| {
        rules
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.source.clone())
            .unwrap_or_default()
    };
    assert_eq!(
        (source("r-old"), source("r-inh"), source("r-mine")),
        ("api".to_owned(), "api".to_owned(), "api".to_owned()),
        "{rules:?}"
    );
    // Both expired rules (inherited `r-old` and locally added `r-mine`) are picked up by the sweep.
    let mut swept: Vec<&str> = rules
        .iter()
        .filter(|r| r.source == "api" && r.expires_in_seconds == Some(0))
        .map(|r| r.id.as_str())
        .collect();
    swept.sort_unstable();
    assert_eq!(swept, ["r-mine", "r-old"]);
    // Deleting the expired inherited rule succeeds and removes it from effect.
    n.write(ManagedKind::Rule, "r-old", None)
        .await
        .unwrap_or_else(|p| panic!("deleting expired inherited rule: {p:?}"));
    assert!(
        !n.running().rule.iter().any(|r| r.id.as_str() == "r-old"),
        "expired inherited rule removed"
    );
    // Editing `r-inh` succeeds and updates it in effect.
    n.write(
        ManagedKind::Rule,
        "r-inh",
        Some(json!({ "action": "allow", "domain": "games.example.com" })),
    )
    .await
    .unwrap_or_else(|p| panic!("editing inherited rule: {p:?}"));
    assert_eq!(
        n.running()
            .rule
            .iter()
            .find(|r| r.id.as_str() == "r-inh")
            .map(|r| r.action),
        Some(telltale_config::RuleAction::Allow)
    );

    // On a standalone node, config-file rules stay `file`, are not swept, and return 409.
    let s = Node::standalone(config(&rules_toml));
    let s_rules = s.api.rules();
    assert_eq!(
        s_rules
            .iter()
            .find(|r| r.id == "r-old")
            .map(|r| r.source.as_str()),
        Some("file")
    );
    let p = s
        .write(
            ManagedKind::Rule,
            "r-inh",
            Some(json!({ "action": "allow", "domain": "games.example.com" })),
        )
        .await
        .map(|_| ())
        .unwrap_err();
    assert_eq!(p.status, 409, "{p:?}");
}

/// Runs `test` on a runtime of its own while no other test that may take the node's one simulation
/// slot runs (the slot is a static, one per test binary, and `simulate::tests` need it free).
fn holding_the_slot(test: impl std::future::Future<Output = ()>) {
    let _one = crate::simulate::slot_tests();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test);
}

/// REQ: OBS-024, API-002 (ADR-115; issue #113) — a dry run's simulation compares the change with
/// what the stored entries make on the base now (the base alone while they don't apply), for a
/// device change as for any other kind. A device change's comparison includes a device stored but
/// not yet in the running configuration (its reload hadn't run); a quick rule's delete that makes
/// the stored entries apply again is simulated, not answered with an error.
#[test]
fn api_002_a_dry_run_compares_with_what_the_stored_entries_make_now() {
    holding_the_slot(a_dry_run_compares_with_what_the_stored_entries_make_now());
}

async fn a_dry_run_compares_with_what_the_stored_entries_make_now() {
    let n = newt_primary();
    n.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "quiet",
            &device_row("quiet", &["192.168.0.81"]).to_string(),
            None,
            None,
            0,
            "a write whose reload hasn't run",
        )
        .unwrap();
    assert!(
        !n.has_device("quiet"),
        "not in the running configuration yet"
    );
    let w = ClientWrite {
        name: "speaker".to_owned(),
        input: Some(input(None, &["192.168.0.80"])),
        dry_run: true,
        expect: None,
        by: "tests".to_owned(),
        simulate: Some(telltale_api::SimulateOpts::default()),
    };
    let plan = super::plan_client(&n.src, n.auth.state(), &w)
        .unwrap_or_else(|p| panic!("the plan: {p:?}"));
    let names = |c: &Config| {
        let mut v: Vec<String> = c.client.iter().map(|c| c.name.to_string()).collect();
        v.sort();
        v
    };
    let mut expected = names(&plan.candidate);
    expected.retain(|x| x != "speaker");
    assert_eq!(
        names(&plan.baseline),
        expected,
        "the comparison is the candidate without the change"
    );

    // A stored rule that names a device the base doesn't have: the stored entries don't apply.
    let m = newt_primary();
    m.store(
        crate::managed::RULE,
        "r-gone",
        &json!({ "id": "r-gone", "action": "block", "domain": "x.example.com", "devices": ["gone"] }),
    );
    assert!(m.falls_back());
    let r = m
        .api
        .write_managed(ManagedWrite {
            kind: ManagedKind::Rule,
            name: "r-gone".to_owned(),
            body: None,
            dry_run: true,
            expect: None,
            by: "tests".to_owned(),
            simulate: Some(telltale_api::SimulateOpts::default()),
            by_admin: true,
        })
        .await;
    let r = r.unwrap_or_else(|p| panic!("the dry run of the repair: {p:?}"));
    assert!(!r.applied && r.simulation.is_some(), "{r:?}");
}

/// The data folder of `n`.
fn data_dir(n: &Node) -> std::path::PathBuf {
    std::path::PathBuf::from(n.src.file_config.load().node.data_dir.as_str())
}

/// Saves this node's role and epoch on disk, as a promotion or a step-down does; no reload runs.
fn save_role(n: &Node, role: telltale_cluster::node::Role, epoch: u64) {
    let mut id = telltale_cluster::node::Identity::load(&data_dir(n))
        .unwrap()
        .unwrap();
    id.save_role(role, epoch).unwrap();
}

/// REQ: API-010 (ADR-040, ADR-191; issue #113) — deleting a stored device that a device of the
/// base hides (the files' `nas`, or `Newt` of the version a promoted primary builds on) removes the
/// stored row, and the answer's `before`, which the audit entry records, is that row (its address,
/// `source` `api`), not the base's device, which stays. So for a dry run and a saved delete, and
/// through the API the audit entry has the row's address.
#[tokio::test]
async fn api_010_delete_of_a_hidden_stored_device_reports_the_row() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let client = crate::managed::CLIENT;
    let nas = r#"
[[client]]
name = "nas"
match = ["192.168.1.10"]
"#;
    let standalone = Node::standalone(config(nas));
    standalone.store(client, "nas", &device_row("nas", &["192.168.1.12"]));
    assert!(!standalone.falls_back());
    for dry_run in [true, false] {
        let r = standalone.device("nas", None, dry_run).await;
        let r = r.unwrap_or_else(|p| panic!("standalone, dry run {dry_run}: {p:?}"));
        assert_eq!(
            r.before
                .as_ref()
                .map(|b| (b.name.as_str(), b.matches.clone(), b.source.as_str())),
            Some(("nas", vec!["192.168.1.12".to_owned()], "api")),
            "standalone, dry run {dry_run}: `before` is the stored row"
        );
    }
    assert!(!standalone.stored(client).iter().any(|s| s == "nas"));
    let running = standalone.running();
    assert!(
        running.client.iter().any(|c| c.name.as_str() == "nas"
            && c.match_keys.iter().any(|k| k.as_str() == "192.168.1.10")),
        "standalone: the files' device stays: {:?}",
        running.client
    );

    // On a promoted primary, the stored row overrides the inherited device and deleting removes it.
    let promoted = newt_primary();
    promoted.store(client, "Newt", &device_row("Newt", &["192.168.0.56"]));
    assert!(!promoted.falls_back());
    for dry_run in [true, false] {
        let r = promoted.device("Newt", None, dry_run).await;
        let r = r.unwrap_or_else(|p| panic!("promoted, dry run {dry_run}: {p:?}"));
        assert_eq!(
            r.before
                .as_ref()
                .map(|b| (b.name.as_str(), b.matches.clone(), b.source.as_str())),
            Some(("Newt", vec!["192.168.0.56".to_owned()], "api")),
            "promoted, dry run {dry_run}: `before` is the effective override"
        );
    }
    assert!(!promoted.has_device("Newt"), "promoted: Newt is removed");

    // Through the API: the audit entry of the delete records the row as `before`.
    standalone.store(client, "nas", &device_row("nas", &["192.168.1.12"]));
    let app = telltale_api::router(
        Arc::new(ApiBackend {
            src: Arc::clone(&standalone.src),
        }),
        Arc::clone(&standalone.auth),
    );
    let olga = standalone
        .auth
        .create_user(
            "olga",
            "an operator password",
            auth::Role::Operator,
            false,
            super::local_access_tests::now(),
        )
        .unwrap();
    let operator = token(&standalone.auth, olga.id, "write", None);
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/v1/clients/nas")
        .header("authorization", operator.as_str())
        .header("x-telltale-reason", "managed base tests")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let entries = standalone
        .auth
        .state()
        .audit_page(None, 10, Some("client.delete"), None)
        .unwrap();
    let detail: serde_json::Value = entries
        .first()
        .map(|e| serde_json::from_str(&e.detail).unwrap())
        .unwrap_or_default();
    assert_eq!(
        detail["before"]["match"],
        json!(["192.168.1.12"]),
        "the audit entry: {entries:?}"
    );
}

/// A primary promoted from replica a moment ago, before the reload that follows its promotion: it
/// was a replica that last applied [`INHERITED`] (a replica's reloads keep no base to merge the
/// stored entries onto), `Newt` and `tablet` are stored (made in the UI here, earlier), and its role
/// on disk is now primary.
fn just_promoted() -> Node {
    just_promoted_on(&config(INHERITED))
}

/// [`just_promoted`], with the version it last applied made from `inherited`.
fn just_promoted_on(inherited: &Config) -> Node {
    use telltale_cluster::node::Role;
    let n = Node::promoted(config(OWN), inherited);
    save_role(&n, Role::Replica, 1);
    reload(&n.src);
    n.store(
        crate::managed::CLIENT,
        "Newt",
        &device_row("Newt", &["192.168.0.55"]),
    );
    n.store(
        crate::managed::CLIENT,
        "tablet",
        &device_row("tablet", &["id:tablet"]),
    );
    assert!(
        n.src.managed_base.load().is_none(),
        "a replica keeps no base"
    );
    save_role(&n, Role::Primary, 2);
    n
}

/// REQ: CLU-003, API-010, API-002 (ADR-051, ADR-191; issue #113) — a write in the moment after a
/// promotion, before the reload that follows it has run, is checked on the version the node now
/// builds on, as that reload merges it: the node's role and that version are read when the write
/// is planned, not taken from what the last reload (as a replica) kept. The rename of the issue
/// (`Newt` to `Newt-pve1`, same address) is refused and names `Newt` and where it is; a local name
/// that version has is refused (409) with words that say where it comes from. Nothing is stored,
/// the configuration version doesn't move, and after the reload the stored devices apply. So for
/// every planner: an upstream group of an upstream only that version has is accepted and in
/// effect after its reload, and a change of the rate limit starts from that version's.
#[allow(clippy::too_many_lines)] // one case per planner
#[tokio::test]
async fn clu_003_a_write_right_after_promotion_is_checked_on_the_inherited_base() {
    let client = crate::managed::CLIENT;
    let mut wrong = Vec::new();

    let n = just_promoted();
    let version = n.version();
    // Creating a *separate* device on an inherited device's IP right after promotion is still
    // refused against the inherited base read from disk (`tv` is only in the inherited version).
    let r = n
        .device("tv-2", Some(input(None, &["192.168.0.70"])), false)
        .await;
    match &r {
        Err(p)
            if (400..500).contains(&p.status)
                && said(p).contains("`tv`")
                && said(p).contains("the cluster version this node builds on") => {}
        _ => wrong.push(format!("new device on tv's IP: {}", outcome(&r, &n))),
    }
    if n.stored(client) != ["Newt", "tablet"] || n.version() != version {
        wrong.push(format!(
            "after the refused write: stored {:?}, version {} (was {version})",
            n.stored(client),
            n.version()
        ));
    }
    // Renaming `Newt` itself right after promotion succeeds and applies cleanly on reload.
    let r = n
        .device(
            "Newt",
            Some(input(Some("Newt-pve1"), &["192.168.0.55"])),
            false,
        )
        .await;
    if r.is_err() || n.falls_back() || n.has_device("Newt") || !n.has_device("Newt-pve1") {
        wrong.push(format!(
            "renaming Newt right after promotion: {}",
            outcome(&r, &n)
        ));
    }
    reload(&n.src);
    if n.falls_back() || !n.has_device("tablet") || !n.has_device("Newt-pve1") {
        wrong.push("after the reload, the stored devices don't apply".to_owned());
    }

    // Editing an inherited local name right after promotion succeeds with the inherited `before`.
    let n = just_promoted();
    let r = n
        .write(
            ManagedKind::Record,
            "printer.lan",
            Some(json!({ "records": [{ "type": "A", "value": "192.168.0.8" }] })),
        )
        .await;
    match &r {
        Ok(c)
            if c.applied
                && c.before
                    .as_ref()
                    .and_then(|b| b["records"][0]["value"].as_str())
                    == Some("192.168.0.7")
                && n.running().record.iter().any(|rec| {
                    rec.name.as_str() == "printer.lan" && rec.value.as_str() == "192.168.0.8"
                }) => {}
        _ => wrong.push(format!("editing inherited local name: {}", outcome(&r, &n))),
    }

    // `plan_override`: `cloudflare` is that version's upstream, not this node's files'.
    let n = just_promoted();
    let r = n
        .write(
            ManagedKind::UpstreamGroup,
            "fast",
            Some(json!({ "members": ["cloudflare"] })),
        )
        .await;
    let fast = |c: &Config| c.upstream_group.iter().any(|g| g.name.as_str() == "fast");
    if r.is_err() || n.falls_back() || !fast(&n.running()) {
        wrong.push(format!(
            "an upstream group of that version's upstream: {}",
            outcome(&r, &n)
        ));
    }

    // `plan_singleton`: the rate limit before the change is that version's.
    let n = just_promoted_on(&config(&format!(
        "{INHERITED}\n[ratelimit]\nqueries = 300\n"
    )));
    let r = n
        .write(
            ManagedKind::RateLimit,
            "default",
            Some(json!({ "queries": 500 })),
        )
        .await;
    match &r {
        Ok(c) if c.before.as_ref().and_then(|b| b["queries"].as_u64()) == Some(300) => {}
        Ok(c) => wrong.push(format!("the rate limit before the change: {:?}", c.before)),
        Err(p) => wrong.push(format!("the rate limit: refused: {p:?}")),
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: CLU-003, API-010, API-002 (ADR-051, ADR-191; issue #113) — the base a write is checked on
/// (`replication::managed_base`) is what `replication::unpinned` merges the stored entries onto,
/// role by role. On a node that applies them, the configuration in effect is the stored entries
/// merged onto that base, or onto the files when there is none; on one that doesn't (a replica, a
/// primary with a `[cluster.git]` source) there is no base, and no stored entry is in effect. A
/// promoted primary and an emergency primary under a Git authority build on the version they last
/// applied; a standalone node, a first primary, a Git-managed primary under a Git authority, and a
/// promoted primary whose applied version can't be read (no `applied.json`, a damaged one, a missing
/// blob) build on their files.
#[allow(clippy::too_many_lines)] // one case per role
#[tokio::test]
async fn clu_003_the_write_base_is_what_unpinned_merges_onto_for_every_role() {
    use telltale_cluster::node::{Identity, Role};
    use telltale_cluster::sync::{ClusterManifest, blob_ref};
    let with_tablet = |n: Node| {
        n.store(
            crate::managed::CLIENT,
            "tablet",
            &device_row("tablet", &["id:tablet"]),
        );
        n
    };
    let promoted = || with_tablet(Node::promoted(config(OWN), &config(INHERITED)));
    let files = |n: &Node| (*n.src.file_config.load_full()).clone();
    let applied = |n: &Node| telltale_cluster::node::dir_of(&data_dir(n)).join("applied.json");
    let authority = |n: &Node| {
        Identity::load(&data_dir(n))
            .unwrap()
            .unwrap()
            .save_authority("gitops")
            .unwrap();
    };
    // (role, its config files, the node, whether it has a base, whether it applies stored entries)
    let mut cases: Vec<(&str, Config, Node, bool, bool)> = Vec::new();
    let n = with_tablet(Node::standalone(config(OWN)));
    cases.push(("standalone", files(&n), n, false, true));
    let n = with_tablet(Node::first_primary(config(OWN)));
    cases.push(("first primary, never a replica", files(&n), n, false, true));
    let n = promoted();
    cases.push(("promoted from replica", files(&n), n, true, true));
    let n = promoted();
    authority(&n);
    cases.push((
        "emergency primary under a Git authority",
        files(&n),
        n,
        true,
        true,
    ));
    let n = promoted();
    authority(&n);
    let mut f = files(&n);
    f.cluster.config_source = telltale_config::SafeString::from("gitops");
    cases.push((
        "Git-managed primary under a Git authority",
        f,
        n,
        false,
        true,
    ));
    let n = promoted();
    let mut f = files(&n);
    f.cluster.git = Some(
        serde_json::from_value(
            json!({ "repo": "https://git.example.test/homelab", "path": "telltale/shared.toml" }),
        )
        .unwrap(),
    );
    cases.push(("primary with a [cluster.git] source", f, n, false, false));
    let n = promoted();
    save_role(&n, Role::Replica, 1);
    cases.push(("replica", files(&n), n, false, false));
    let n = promoted();
    std::fs::remove_file(applied(&n)).unwrap();
    cases.push(("promoted, no applied.json", files(&n), n, false, true));
    let n = promoted();
    std::fs::write(applied(&n), b"{").unwrap();
    cases.push((
        "promoted, a damaged applied.json",
        files(&n),
        n,
        false,
        true,
    ));
    let n = promoted();
    let mut m: ClusterManifest =
        serde_json::from_slice(&std::fs::read(applied(&n)).unwrap()).unwrap();
    m.config = blob_ref("config.json", b"never stored");
    std::fs::write(applied(&n), serde_json::to_vec(&m).unwrap()).unwrap();
    cases.push((
        "promoted, its version's blob missing",
        files(&n),
        n,
        false,
        true,
    ));

    let mut wrong = Vec::new();
    // Each node stays in `cases`, so its data folder (what these read) is there throughout.
    for (role, file, _node, has_base, applies) in &cases {
        let base = crate::replication::managed_base(file);
        let unpinned = crate::replication::unpinned(file);
        let in_effect = unpinned.client.iter().any(|c| c.name.as_str() == "tablet");
        if base.is_some() != *has_base || in_effect != *applies {
            wrong.push(format!(
                "{role}: a base {}, the stored device in effect {in_effect}",
                base.is_some()
            ));
            continue;
        }
        if *applies {
            let onto = base.as_ref().unwrap_or(file);
            if unpinned != crate::managed::effective_with(onto, *has_base) {
                wrong.push(format!(
                    "{role}: the configuration in effect isn't the stored entries merged onto the base"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: API-010, CLU-003 (ADR-040, ADR-191; issue #113) — while the stored devices don't apply, the
/// way back names itself. The fallback's log line names the stored device the reasons point at
/// (`Newt-pve1`, the row to delete) by its name, not only by its place in a list, with the request
/// that removes it, and not the stored device that has nothing to do with it (`tablet`). A device
/// change refused meanwhile says, to whoever may read every device, which stored device that is;
/// its plain hint names none, says the stored entries don't apply now, and doesn't point at the
/// groups. A delete refused because something else stored names the device says so, not where the
/// groups are.
#[tokio::test]
async fn api_010_a_fallback_names_the_stored_rows_to_delete() {
    let client = crate::managed::CLIENT;
    let mut wrong = Vec::new();
    let n = newt_primary();
    n.unstore(client, "Newt");
    n.store(
        client,
        "Newt-pve1",
        &device_row("Newt-pve1", &["192.168.0.55"]),
    );
    assert!(n.falls_back());
    // The line the fallback logs (`managed::effective` logs `managed::fallback_line`), for the merge
    // the reload runs: the stored entries onto the version this node builds on. Read from the
    // function itself, as a test subscriber scoped to this thread doesn't see every event while
    // other tests log in parallel.
    let base = crate::replication::managed_base(&n.src.file_config.load()).unwrap();
    let entries = crate::managed::entries(n.auth.state());
    let Err(errs) = crate::managed::merge(&base, &entries) else {
        panic!("the stored entries apply");
    };
    let line = crate::managed::fallback_line(&base, &entries, &errs);
    if !line.contains("`Newt-pve1`")
        || !line.contains("DELETE /api/v1/clients/")
        || line.contains("tablet")
    {
        wrong.push(format!(
            "the fallback's log line: {line} (the reasons: {errs:?})"
        ));
    }
    let r = n
        .device("speaker", Some(input(None, &["192.168.0.80"])), false)
        .await;
    match &r {
        Err(p) => {
            let plain = p.hint.as_deref().unwrap_or("");
            if !said(p).contains("`Newt-pve1`")
                || plain.contains("Newt-pve1")
                || !plain.contains("don't apply")
                || plain.contains("GET /api/v1/groups")
            {
                wrong.push(format!("a device change meanwhile: {p:?}"));
            }
        }
        Ok(_) => wrong.push(format!("a device change meanwhile: {}", outcome(&r, &n))),
    }

    // A delete of a device that a stored quick rule names.
    let s = Node::standalone(config(OWN));
    s.store(client, "tv", &device_row("tv", &["192.168.1.20"]));
    let body = json!({ "action": "block", "domain": "games.example.com", "devices": ["tv"] });
    let row = super::rule_of(&body, "r-tv", "tests", None).unwrap();
    s.store(
        crate::managed::RULE,
        "r-tv",
        &serde_json::to_value(row).unwrap(),
    );
    assert!(!s.falls_back() && s.has_device("tv"));
    let r = s.device("tv", None, false).await;
    match &r {
        Err(p) => {
            let plain = p.hint.as_deref().unwrap_or("");
            if plain.contains("GET /api/v1/groups") || !plain.contains("names this device") {
                wrong.push(format!("the delete of a device a rule names: {p:?}"));
            }
        }
        Ok(_) => wrong.push(format!(
            "the delete of a device a rule names: {}",
            outcome(&r, &s)
        )),
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Records `count` queries from `ip` in `n`'s telemetry, all in one hour (what `recentQueries`
/// counts).
fn queries_from(n: &Node, ip: [u8; 4], count: u64) {
    use telltale_telemetry::event::{Name, Record};
    let mut agg = n.src.pipeline.telemetry.aggregates();
    for i in 0..count {
        agg.record(&Record::Query(
            telltale_telemetry::QueryEvent {
                ts_us: (1_700_000_000 + i) * 1_000_000,
                client_ip: std::net::Ipv4Addr::from(ip).to_ipv6_mapped().octets(),
                client_ref: 0,
                group: 0,
                qtype: 1,
                qclass: 1,
                rcode: Some(0),
                status: telltale_telemetry::Status::Forwarded,
                proto: telltale_telemetry::Proto::Udp,
                flags: 0x8180,
                rule: None,
                upstream: 0,
                attempts: 0,
                t_total_us: 100,
                t_dnssec_us: 0,
                t_upstream_us: 0,
                resp_size: 64,
                answers: 1,
            },
            Name::from_wire(b"\x07example\x03com\x00"),
        ));
    }
}

/// REQ: AGT-002, API-010 (ADR-191; issue #113) — deleting a stored device that a device of the
/// base hides changes nothing in effect, so its answer counts no recent queries: not the traffic of
/// the row's address, nor that of the base device, whose label stays. A delete of a device in
/// effect still counts the queries of its address.
#[tokio::test]
async fn api_010_a_hidden_row_delete_counts_no_recent_queries() {
    let client = crate::managed::CLIENT;
    let n = Node::standalone(config(
        r#"
[[client]]
name = "nas"
match = ["192.168.1.10"]
"#,
    ));
    n.store(client, "nas", &device_row("nas", &["192.168.1.12"]));
    n.store(client, "tv", &device_row("tv", &["192.168.1.20"]));
    queries_from(&n, [192, 168, 1, 12], 5);
    queries_from(&n, [192, 168, 1, 10], 3);
    queries_from(&n, [192, 168, 1, 20], 4);
    let hidden = n.device("nas", None, true).await;
    let hidden = hidden.unwrap_or_else(|p| panic!("the hidden row's delete: {p:?}"));
    let tv = n.device("tv", None, true).await;
    let tv = tv.unwrap_or_else(|p| panic!("the delete of a device in effect: {p:?}"));
    assert_eq!(
        (hidden.recent_queries, tv.recent_queries),
        (0, 4),
        "the hidden row's delete: {hidden:?}; a device in effect: {tv:?}"
    );
}

/// A standalone node whose config file names `nas` (in group `kids`), and a stored `nas` that the
/// file's device hides, with match keys (an address and a MAC) and a group of its own that no list
/// shows; 5 recent queries came from the row's address. The API on it, and an operator who owns
/// the tokens.
fn hidden_nas() -> (Node, axum::Router, i64) {
    let n = Node::standalone(config(
        r#"
[[group]]
name = "kids"

[[client]]
name = "nas"
match = ["192.168.1.10"]
groups = ["kids"]
"#,
    ));
    n.store(
        crate::managed::CLIENT,
        "nas",
        &json!({ "name": "nas", "match": ["192.168.1.12", "02:00:00:00:00:12"], "groups": ["guests"] }),
    );
    assert!(!n.falls_back() && n.has_device("nas"));
    queries_from(&n, [192, 168, 1, 12], 5);
    let app = telltale_api::router(
        Arc::new(ApiBackend {
            src: Arc::clone(&n.src),
        }),
        Arc::clone(&n.auth),
    );
    let olga = n
        .auth
        .create_user(
            "olga",
            "an operator password",
            auth::Role::Operator,
            false,
            super::local_access_tests::now(),
        )
        .unwrap();
    (n, app, olga.id)
}

/// `DELETE /api/v1/clients/{name}` as `creds` (with a reason): the status, and the answer as
/// JSON and as text.
async fn api_delete(
    app: &axum::Router,
    creds: &str,
    name: &str,
    dry_run: bool,
) -> (u16, serde_json::Value, String) {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let uri = format!(
        "/api/v1/clients/{name}{}",
        if dry_run { "?dryRun=true" } else { "" }
    );
    let req = Request::builder()
        .method("DELETE")
        .uri(uri)
        .header("authorization", creds)
        .header("x-telltale-reason", "managed base tests")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or_default(),
        text,
    )
}

/// The detail of the newest `client.delete` audit entry.
fn last_delete_audit(n: &Node) -> serde_json::Value {
    n.auth
        .state()
        .audit_page(None, 10, Some("client.delete"), None)
        .unwrap()
        .first()
        .map(|e| serde_json::from_str(&e.detail).unwrap())
        .unwrap_or_default()
}

/// REQ: AGT-004, API-010 (ADR-064, ADR-191; issue #113) — deleting a stored device that a device
/// of the config files hides answers, as `before`, the stored row it removes, which no list shows.
/// An agent token limited to a group may delete it (the device in effect of that name is in its
/// group), and is shown that row by its name and `source` only: no match keys, no groups, no
/// recent queries, for a dry run and a saved delete alike. The audit entry of the saved delete
/// keeps the whole row.
#[tokio::test]
async fn agt_004_a_group_agent_is_shown_a_hidden_stored_row_by_its_name_only() {
    let (n, app, owner) = hidden_nas();
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let mut wrong = Vec::new();
    for dry_run in [true, false] {
        let (status, v, text) = api_delete(&app, &agent, "nas", dry_run).await;
        let hidden = ["192.168.1.12", "02:00:00:00:00:12", "guests"];
        if status != 200
            || hidden.iter().any(|h| text.contains(h))
            || v["before"]["name"] != "nas"
            || v["before"]["source"] != "api"
            || v["recentQueries"] != 0
        {
            wrong.push(format!("dry run {dry_run}: {status} {text}"));
        }
    }
    let audit = last_delete_audit(&n);
    if audit["before"]["match"] != json!(["192.168.1.12", "02:00:00:00:00:12"])
        || audit["before"]["groups"] != json!(["guests"])
    {
        wrong.push(format!("the audit entry: {audit}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(n.stored(crate::managed::CLIENT).is_empty() && n.has_device("nas"));
}

/// REQ: AGT-004, API-010 (ADR-191; issue #113) — whoever may read every device (a person, here an
/// operator; an agent token without a group that may read the query log) is shown that row whole
/// as `before`, and the audit entry of the saved delete has it.
#[tokio::test]
async fn agt_004_a_caller_that_may_read_every_device_is_shown_the_hidden_row() {
    let (n, app, owner) = hidden_nas();
    let operator = token(&n.auth, owner, "write", None);
    let unrestricted = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", None)),
    );
    let row = json!(["192.168.1.12", "02:00:00:00:00:12"]);
    let mut wrong = Vec::new();
    for (who, creds, dry_run) in [
        ("an agent without a group", &unrestricted, true),
        ("an operator", &operator, true),
        ("an operator", &operator, false),
    ] {
        let (status, v, text) = api_delete(&app, creds, "nas", dry_run).await;
        if status != 200
            || v["before"]["match"] != row
            || v["before"]["groups"] != json!(["guests"])
        {
            wrong.push(format!("{who}, dry run {dry_run}: {status} {text}"));
        }
    }
    let audit = last_delete_audit(&n);
    if audit["before"]["match"] != row || audit["before"]["groups"] != json!(["guests"]) {
        wrong.push(format!("the audit entry: {audit}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: AGT-004, AGT-002, API-010 (ADR-064, ADR-191; issue #113) — a group agent deleting a device
/// in effect in its group (a stored device that nothing hides) is shown it whole as `before`, with
/// the recent queries of its address, for a dry run and a saved delete through the API alike: the
/// device in effect is looked up before the write, so the reload of a saved delete doesn't make it
/// look like a row that isn't in effect.
#[tokio::test]
async fn agt_004_a_group_agent_deleting_a_device_in_effect_is_shown_it_whole() {
    let (n, app, owner) = hidden_nas();
    n.store(
        crate::managed::CLIENT,
        "tv",
        &json!({ "name": "tv", "match": ["192.168.1.20"], "groups": ["kids"] }),
    );
    assert!(!n.falls_back() && n.has_device("tv"));
    queries_from(&n, [192, 168, 1, 20], 4);
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let mut wrong = Vec::new();
    for dry_run in [true, false] {
        let (status, v, text) = api_delete(&app, &agent, "tv", dry_run).await;
        if status != 200
            || v["before"]["match"] != json!(["192.168.1.20"])
            || v["before"]["groups"] != json!(["kids"])
            || v["recentQueries"] != 4
        {
            wrong.push(format!("dry run {dry_run}: {status} {text}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(!n.has_device("tv"), "the saved delete removed it");
}

/// REQ: AGT-004, API-010 (ADR-191; issue #113) — an agent token without `querylog:read` (and with
/// no group) may not read every device either: it is shown the hidden stored row by its name and
/// `source` only, dry run and saved, and the audit entry keeps the whole row.
#[tokio::test]
async fn agt_004_an_agent_without_querylog_read_is_shown_a_hidden_row_by_its_name_only() {
    let (n, app, owner) = hidden_nas();
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients", None)),
    );
    let mut wrong = Vec::new();
    for dry_run in [true, false] {
        let (status, v, text) = api_delete(&app, &agent, "nas", dry_run).await;
        let hidden = ["192.168.1.12", "02:00:00:00:00:12", "guests"];
        if status != 200
            || hidden.iter().any(|h| text.contains(h))
            || v["before"]["name"] != "nas"
            || v["before"]["source"] != "api"
            || v["recentQueries"] != 0
        {
            wrong.push(format!("dry run {dry_run}: {status} {text}"));
        }
    }
    let audit = last_delete_audit(&n);
    if audit["before"]["match"] != json!(["192.168.1.12", "02:00:00:00:00:12"]) {
        wrong.push(format!("the audit entry: {audit}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A saved `DELETE /api/v1/clients/{name}` as `creds` (with a reason), with an Idempotency-Key:
/// the status and the answer as text.
async fn api_delete_keyed(app: &axum::Router, creds: &str, name: &str, key: &str) -> (u16, String) {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/clients/{name}"))
        .header("authorization", creds)
        .header("x-telltale-reason", "managed base tests")
        .header("idempotency-key", key)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// REQ: AGT-003, AGT-004 (ADR-181, ADR-191) — an agent token's Idempotency-Keys are its own: with
/// the key its owner used for the same request, it gets an answer of its own, and the owner's retry
/// gets the owner's first answer.
#[tokio::test]
async fn agt_003_an_agent_token_gets_its_own_stored_answer() {
    let (n, app, owner) = hidden_nas();
    let operator = token(&n.auth, owner, "write", None);
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let (status, first) = api_delete_keyed(&app, &operator, "nas", "k-113").await;
    assert!(
        status == 200 && first.contains("192.168.1.12"),
        "{status} {first}"
    );
    let mut wrong = Vec::new();
    let (status, again) = api_delete_keyed(&app, &operator, "nas", "k-113").await;
    if status != 200 || again != first {
        wrong.push(format!("the owner's retry: {status} {again}"));
    }
    let (status, agents) = api_delete_keyed(&app, &agent, "nas", "k-113").await;
    if agents == first || agents.contains("192.168.1.12") {
        wrong.push(format!("the agent with its owner's key: {status} {agents}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A dry-run `PUT /api/v1/clients/{name}` of `body` as `creds` (with a reason): the status and the
/// answer as text.
async fn api_put_dry(
    app: &axum::Router,
    creds: &str,
    name: &str,
    body: &serde_json::Value,
) -> (u16, String) {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/clients/{name}?dryRun=true"))
        .header("authorization", creds)
        .header("x-telltale-reason", "managed base tests")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// REQ: AGT-004, API-010 (ADR-191; issue #113) — while the stored entries don't apply (a stored quick
/// rule names `secret-laptop`, which no device is), their reasons can name devices that a caller
/// that may not read every device can't read. Such a caller's refused device change gets a
/// `detail` without them, and a delete it may make gets the warning without them. An operator gets
/// the reasons in both, as before.
#[tokio::test]
async fn agt_004_a_restricted_caller_is_not_given_the_reasons_of_rows_it_cant_read() {
    let (n, app, owner) = hidden_nas();
    let body =
        json!({ "action": "block", "domain": "games.example.com", "devices": ["secret-laptop"] });
    let row = super::rule_of(&body, "r-x", "tests", None).unwrap();
    n.store(
        crate::managed::RULE,
        "r-x",
        &serde_json::to_value(row).unwrap(),
    );
    assert!(n.falls_back(), "the stored entries don't apply");
    let operator = token(&n.auth, owner, "write", None);
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let mut wrong = Vec::new();
    for (who, creds, told) in [
        ("an operator", &operator, true),
        ("a group agent", &agent, false),
    ] {
        let speaker = json!({ "match": ["192.168.1.80"], "groups": ["kids"] });
        let (status, text) = api_put_dry(&app, creds, "speaker", &speaker).await;
        if status != 422 || text.contains("secret-laptop") != told {
            wrong.push(format!("{who}, a device change: {status} {text}"));
        }
        let (status, _, text) = api_delete(&app, creds, "nas", true).await;
        if status != 200
            || text.contains("secret-laptop") != told
            || !text.contains("still don't apply")
        {
            wrong.push(format!(
                "{who}, the delete of the hidden row: {status} {text}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A `GET` of `uri` as `creds`: the status and the answer as text.
async fn api_get(app: &axum::Router, creds: &str, uri: &str) -> (u16, String) {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", creds)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// REQ: AGT-004, API-010 (ADR-191; issue #113) — in place of reasons that can name devices it can't
/// read, a restricted agent is told what is true. For a match key a device of the config files
/// holds (nothing is wrong now): that the change conflicts with another device, which the answer
/// doesn't name, and the hint says what to do; that is true also for these agents, which may list
/// that device (`config:read`; the group agent's own group). While the stored entries don't apply:
/// that they don't apply now and that an operator sees why when making the change in the UI, with a
/// hint that doesn't point at the reasons; and a delete then accepted says they still don't apply
/// without pointing at warnings it doesn't get. An operator gets the reasons, the hint and the
/// impact as they are.
#[tokio::test]
async fn agt_004_a_restricted_agent_is_told_what_is_true_in_place_of_the_reasons() {
    let conflict = "this change conflicts with another device, which this answer doesn't name; the hint says what to do";
    let key_hint =
        "A match key identifies one device: give this one a key the other device doesn't use.";
    let dont_apply = "the devices and settings made through the API don't apply now, before this change; an operator sees why when making the change in the UI";
    let withheld_hint = "The devices and settings made through the API don't apply now, before this change: that has to be fixed first. A device made through the API that isn't in effect can be deleted (DELETE /api/v1/clients/{name}).";
    let dont_apply_hint = telltale_api::config_api::STORED_ENTRIES_DONT_APPLY_HINT;
    let (n, app, owner) = hidden_nas();
    let operator = token(&n.auth, owner, "write", None);
    let group_agent = token(
        &n.auth,
        owner,
        "write",
        Some((
            "config:read config:write:clients querylog:read",
            Some("kids"),
        )),
    );
    let no_log_agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:read config:write:clients", None)),
    );
    let parse = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or_default();
    let mut wrong = Vec::new();

    // The files' `nas` (in `kids`) holds the match key; both agents may list it.
    let probe = json!({ "match": ["192.168.1.10"], "groups": ["kids"] });
    for (who, creds) in [
        ("a group agent", &group_agent),
        ("an agent without querylog:read", &no_log_agent),
    ] {
        let (status, listed) = api_get(&app, creds, "/api/v1/clients").await;
        if status != 200 || !listed.contains("\"nas\"") {
            wrong.push(format!("{who} lists the devices: {status} {listed}"));
        }
        let (status, text) = api_put_dry(&app, creds, "probe", &probe).await;
        let v = parse(&text);
        if status != 422 || v["detail"] != conflict || v["hint"] != key_hint {
            wrong.push(format!("{who}, the conflict: {status} {text}"));
        }
    }

    // The stored entries don't apply (a stored rule names a device no one is); `tv` is stored, and so
    // not in effect either.
    let body =
        json!({ "action": "block", "domain": "games.example.com", "devices": ["secret-laptop"] });
    let row = super::rule_of(&body, "r-x", "tests", None).unwrap();
    n.store(
        crate::managed::RULE,
        "r-x",
        &serde_json::to_value(row).unwrap(),
    );
    n.store(
        crate::managed::CLIENT,
        "tv",
        &device_row("tv", &["192.168.1.20"]),
    );
    assert!(n.falls_back(), "the stored entries don't apply");
    let speaker = json!({ "match": ["192.168.1.80"], "groups": ["kids"] });
    for (who, creds, told) in [
        ("an operator", &operator, true),
        ("a group agent", &group_agent, false),
        ("an agent without querylog:read", &no_log_agent, false),
    ] {
        let (status, text) = api_put_dry(&app, creds, "speaker", &speaker).await;
        let v = parse(&text);
        let right = if told {
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("secret-laptop"))
                && v["hint"] == dont_apply_hint
        } else {
            v["detail"] == dont_apply && v["hint"] == withheld_hint
        };
        if status != 422 || !right {
            wrong.push(format!("{who}, a device change: {status} {text}"));
        }
    }
    for (who, creds, told) in [
        ("an operator", &operator, true),
        ("an agent without querylog:read", &no_log_agent, false),
    ] {
        let (status, v, text) = api_delete(&app, creds, "tv", true).await;
        let impact = v["impact"].as_str().unwrap_or_default();
        if status != 200
            || impact.contains("(the warnings say why)") != told
            || !impact.contains("still don't apply after it")
        {
            wrong.push(format!("{who}, the delete of `tv`: {status} {text}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: AGT-004, API-010 (ADR-191) — a refusal whose reasons are about the caller's own input (here
/// a group that doesn't exist) keeps them in `detail`, for a caller that may not read every device
/// too.
#[tokio::test]
async fn agt_004_a_refusal_about_the_callers_own_input_keeps_its_reasons() {
    let (n, app, owner) = hidden_nas();
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients", None)),
    );
    let body = json!({ "match": ["192.168.1.80"], "groups": ["nope"] });
    let (status, text) = api_put_dry(&app, &agent, "speaker", &body).await;
    assert!(
        status == 422 && text.contains("unknown group `nope`"),
        "{status} {text}"
    );
}

/// REQ: AGT-004, AGT-002, API-010 (ADR-191; issue #113) — an agent token without `querylog:read` (and
/// with no group) deleting a device in effect is shown it whole as `before`, with the recent queries
/// of its address, for a dry run and a saved delete alike, as a group agent is.
#[tokio::test]
async fn agt_004_an_agent_without_querylog_read_deleting_a_device_in_effect_is_shown_it_whole() {
    let (n, app, owner) = hidden_nas();
    n.store(
        crate::managed::CLIENT,
        "tv",
        &json!({ "name": "tv", "match": ["192.168.1.20"], "groups": ["kids"] }),
    );
    assert!(!n.falls_back() && n.has_device("tv"));
    queries_from(&n, [192, 168, 1, 20], 4);
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients", None)),
    );
    let mut wrong = Vec::new();
    for dry_run in [true, false] {
        let (status, v, text) = api_delete(&app, &agent, "tv", dry_run).await;
        if status != 200
            || v["before"]["match"] != json!(["192.168.1.20"])
            || v["before"]["groups"] != json!(["kids"])
            || v["recentQueries"] != 4
        {
            wrong.push(format!("dry run {dry_run}: {status} {text}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(!n.has_device("tv"), "the saved delete removed it");
}

/// REQ: AGT-003 (ADR-181, ADR-191) — an agent token's retry with its own key gets its own first
/// answer again; another agent token of the same owner sending that key gets an answer of its own.
#[tokio::test]
async fn agt_003_an_agent_tokens_retry_replays_its_own_answer_only() {
    let (n, app, owner) = hidden_nas();
    let one = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let two = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let (status, first) = api_delete_keyed(&app, &one, "nas", "k-a").await;
    assert_eq!(status, 200, "{first}");
    let mut wrong = Vec::new();
    let (status, again) = api_delete_keyed(&app, &one, "nas", "k-a").await;
    if status != 200 || again != first {
        wrong.push(format!("the token's own retry: {status} {again}"));
    }
    let (status, other) = api_delete_keyed(&app, &two, "nas", "k-a").await;
    if other == first {
        wrong.push(format!("the other token with that key: {status} {other}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: API-010, AGT-004 (ADR-191; issue #113) — a device change whose match key another stored device
/// (`tv`) holds says what to do: give the device a name and match keys no other device uses. A
/// person gets that in the fuller hint, which also names `tv` and the request that removes it; a
/// caller that may not read every device gets the sentence alone.
#[tokio::test]
async fn api_010_a_conflict_with_another_stored_device_says_to_use_free_keys() {
    let sentence = "This change conflicts with another device made through the API: give this one a name and match keys no other device uses.";
    let (n, app, owner) = hidden_nas();
    n.store(
        crate::managed::CLIENT,
        "tv",
        &json!({ "name": "tv", "match": ["192.168.1.20"], "groups": ["kids"] }),
    );
    assert!(!n.falls_back() && n.has_device("tv"));
    let operator = token(&n.auth, owner, "write", None);
    let agent = token(
        &n.auth,
        owner,
        "write",
        Some(("config:write:clients querylog:read", Some("kids"))),
    );
    let speaker = json!({ "match": ["192.168.1.20"], "groups": ["kids"] });
    let parse = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or_default();
    let mut wrong = Vec::new();
    let (status, text) = api_put_dry(&app, &operator, "speaker", &speaker).await;
    let hint = parse(&text)["hint"].as_str().unwrap_or_default().to_owned();
    if status != 422 || !hint.starts_with(sentence) || !hint.contains("`tv`") {
        wrong.push(format!("an operator: {status} {text}"));
    }
    let (status, text) = api_put_dry(&app, &agent, "speaker", &speaker).await;
    if status != 422 || parse(&text)["hint"] != sentence {
        wrong.push(format!("a group agent: {status} {text}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: API-002, API-010, API-011, FLT-005, CLU-003 (ADR-243; issue #164) — on a primary promoted
/// from replica, inherited devices, local names, plain forwarded domains (including generated
/// `forward:<domain>` upstreams), and quick rules are listed with `source = "api"` and can be
/// edited, renamed, deleted, and re-created without 409 or dropping other configuration. Deleting
/// a device still referenced by an inherited quick rule is still refused (422) until the rule is
/// updated or removed.
#[allow(clippy::too_many_lines)] // exercises all 4 inherited entry kinds end to end
#[tokio::test]
async fn clu_003_promoted_primary_can_edit_rename_and_delete_inherited_entries() {
    let inherited = config(&format!(
        r#"{INHERITED}
[[upstream]]
name = "forward:lab.internal#1"
url = "udp://192.0.2.54:53"

[[upstream_group]]
name = "forward:lab.internal"
members = ["forward:lab.internal#1"]

[[route]]
match_suffix = ["lab.internal"]
upstream_group = "forward:lab.internal"

[[rule]]
id = "r-tv"
action = "block"
domain = "ads.example.com"
devices = ["tv"]
created_by = "alice"
created = "2026-06-01T12:00:00Z"
"#
    ));
    let n = Node::promoted(config(OWN), &inherited);
    assert!(!n.falls_back());

    // All four inherited kinds report `source = "api"` on the promoted primary.
    assert!(n.api.clients().iter().all(|c| c.source == "api"));
    assert!(n.api.local_names().iter().all(|r| r.source == "api"));
    assert!(n.api.forwards().iter().all(|f| f.source == "api"));
    assert!(n.api.rules().iter().all(|r| r.source == "api"));

    // Deleting `tv` while inherited rule `r-tv` still names it is refused (422).
    let blocked = n.device("tv", None, false).await.unwrap_err();
    assert_eq!(blocked.status, 422, "{blocked:?}");
    assert!(n.has_device("tv"));

    // Edit inherited rule `r-tv` (preserves created_by/created) and then delete it.
    let edited_rule = n
        .write(
            ManagedKind::Rule,
            "r-tv",
            Some(json!({ "action": "allow", "domain": "ads.example.com", "devices": ["tv"] })),
        )
        .await
        .unwrap();
    assert!(edited_rule.applied);
    let r = n
        .running()
        .rule
        .iter()
        .find(|r| r.id.as_str() == "r-tv")
        .unwrap()
        .clone();
    assert_eq!(r.action, telltale_config::RuleAction::Allow);
    assert_eq!(r.created_by.as_deref(), Some("alice"));
    assert_eq!(r.created.as_deref(), Some("2026-06-01T12:00:00Z"));
    n.write(ManagedKind::Rule, "r-tv", None).await.unwrap();
    assert!(!n.running().rule.iter().any(|r| r.id.as_str() == "r-tv"));
    assert_eq!(
        n.write(ManagedKind::Rule, "r-tv", None)
            .await
            .unwrap_err()
            .status,
        404
    );

    // Now `tv` can be edited in place, renamed, and deleted cleanly.
    n.device("tv", Some(input(None, &["192.168.0.71"])), false)
        .await
        .unwrap();
    assert!(
        n.running().client.iter().any(|c| c.name.as_str() == "tv"
            && c.match_keys.iter().any(|k| k.as_str() == "192.168.0.71"))
    );
    n.device(
        "tv",
        Some(input(Some("living-tv"), &["192.168.0.71"])),
        false,
    )
    .await
    .unwrap();
    assert!(!n.has_device("tv") && n.has_device("living-tv"));
    n.device("living-tv", None, false).await.unwrap();
    assert!(!n.has_device("living-tv"));
    assert_eq!(n.device("tv", None, false).await.unwrap_err().status, 404);

    // Edit, delete, and re-create inherited local name `printer.lan`.
    n.write(
        ManagedKind::Record,
        "printer.lan",
        Some(json!({ "records": [{ "type": "A", "value": "192.168.0.99" }] })),
    )
    .await
    .unwrap();
    assert!(
        n.running()
            .record
            .iter()
            .any(|r| r.name.as_str() == "printer.lan" && r.value.as_str() == "192.168.0.99")
    );
    n.write(ManagedKind::Record, "printer.lan", None)
        .await
        .unwrap();
    assert!(
        !n.running()
            .record
            .iter()
            .any(|r| r.name.as_str() == "printer.lan")
    );
    assert_eq!(
        n.write(ManagedKind::Record, "printer.lan", None)
            .await
            .unwrap_err()
            .status,
        404
    );
    n.write(
        ManagedKind::Record,
        "printer.lan",
        Some(json!({ "records": [{ "type": "A", "value": "192.168.0.100" }] })),
    )
    .await
    .unwrap();
    assert!(
        n.running()
            .record
            .iter()
            .any(|r| r.name.as_str() == "printer.lan" && r.value.as_str() == "192.168.0.100")
    );

    // Edit and delete inherited forward `lab.internal` (cleans up generated upstream & group).
    n.write(
        ManagedKind::Forward,
        "lab.internal",
        Some(json!({ "servers": ["192.0.2.55"] })),
    )
    .await
    .unwrap();
    assert!(n.running().upstream.iter().any(
        |u| u.name.as_str() == "forward:lab.internal#1" && u.url.as_str() == "udp://192.0.2.55"
    ));
    n.write(ManagedKind::Forward, "lab.internal", None)
        .await
        .unwrap();
    let cfg = n.running();
    assert!(
        !cfg.route
            .iter()
            .any(|r| r.match_suffix.iter().any(|s| s.as_str() == "lab.internal"))
    );
    assert!(
        !cfg.upstream_group
            .iter()
            .any(|g| g.name.as_str() == "forward:lab.internal")
    );
    assert!(
        !cfg.upstream
            .iter()
            .any(|u| u.name.as_str() == "forward:lab.internal#1")
    );
    assert!(!n.falls_back());
}

/// REQ: API-011, CLU-003 (ADR-243; issue #164) — an inherited per-group or per-type `[[route]]`
/// cannot be overwritten or deleted through `/api/v1/forwards/{domain}` (returns 409).
#[tokio::test]
async fn clu_003_promoted_primary_refuses_non_plain_inherited_route_forward() {
    let inherited = config(&format!(
        r#"{INHERITED}
[[route]]
match_suffix = ["scoped.example"]
match_group = ["kids"]
upstream_group = "default"
"#
    ));
    let n = Node::promoted(config(OWN), &inherited);
    assert!(!n.falls_back());
    let err = n
        .write(
            ManagedKind::Forward,
            "scoped.example",
            Some(json!({ "servers": ["192.0.2.9"] })),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 409, "{err:?}");
    let del = n
        .write(ManagedKind::Forward, "scoped.example", None)
        .await
        .unwrap_err();
    assert_eq!(del.status, 409, "{del:?}");
}

/// A version a promoted primary builds on that has a plugin upstream next to a plain one, a group
/// of both, and a route to a group of the plugin alone.
const WITH_PLUGIN: &str = r#"
[[upstream]]
name = "plain"
url = "udp://9.9.9.9"

[[upstream]]
name = "bridge"
url = "exec:///usr/local/bin/bridge"
args = ["--zone", "lab"]

[[upstream_group]]
name = "default"
members = ["plain", "bridge"]

[[upstream_group]]
name = "lab"
members = ["bridge"]

[[route]]
match_suffix = ["lab.test"]
upstream_group = "lab"
"#;

/// REQ: UPS-011, API-002, CLU-003 (ADR-251; ADR-051) — the entries stored through the API on a
/// primary promoted from replica that doesn't run a plugin upstream of the version it builds on are
/// adjusted with the rest of the configuration: a stored upstream group that named the plugin loses
/// it as a member, one that named only the plugin and a route to it are left out, and the other
/// stored entries stay in effect (they are not set aside as a whole). A write that names the
/// plugin upstream is checked against the version as received, so it is accepted as before.
#[tokio::test]
async fn ups_011_stored_entries_naming_a_left_out_plugin_upstream_are_adjusted() {
    let n = Node::promoted(config(""), &config(WITH_PLUGIN));
    assert!(!n.falls_back());
    n.store(
        crate::managed::UPSTREAM_GROUP,
        "mixed",
        &json!({ "name": "mixed", "members": ["plain", "bridge"] }),
    );
    n.store(
        crate::managed::UPSTREAM_GROUP,
        "only",
        &json!({ "name": "only", "members": ["bridge"] }),
    );
    n.store(
        crate::managed::CLIENT,
        "tablet",
        &device_row("tablet", &["192.168.0.77"]),
    );
    let run = n.running();
    let members = |name: &str| {
        run.upstream_group
            .iter()
            .find(|g| g.name.as_str() == name)
            .map(|g| {
                g.members
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
    };
    assert!(run.upstream.iter().all(|u| u.name.as_str() != "bridge"));
    assert_eq!(members("default"), Some(vec!["plain".to_owned()]));
    assert_eq!(members("mixed"), Some(vec!["plain".to_owned()]));
    assert_eq!(members("only"), None, "left out, nothing else is set aside");
    assert_eq!(members("lab"), None);
    assert_eq!(run.route, []);
    assert!(n.has_device("tablet"), "the stored entries still apply");
    // The write is planned on what the reload merges onto: the version as received.
    n.write(
        ManagedKind::UpstreamGroup,
        "again",
        Some(json!({ "members": ["plain", "bridge"] })),
    )
    .await
    .unwrap();
    assert!(n.has_device("tablet"));
    assert_eq!(
        n.running()
            .upstream_group
            .iter()
            .find(|g| g.name.as_str() == "again")
            .map(|g| g.members.len()),
        Some(1)
    );
}

/// REQ: UPS-011, UPS-013 (ADR-251, ADR-264) — a stored upstream group that names a left-out plugin
/// upstream as a backup loses it from `backup` and keeps its members; one whose members are all
/// left out is left out with its backups: a backup is never promoted to a member.
#[tokio::test]
async fn ups_011_a_stored_group_loses_a_left_out_plugin_from_backup_and_never_promotes_one() {
    let n = Node::promoted(config(""), &config(WITH_PLUGIN));
    assert!(!n.falls_back());
    n.store(
        crate::managed::UPSTREAM_GROUP,
        "mixed",
        &json!({ "name": "mixed", "members": ["plain"], "backup": ["bridge"] }),
    );
    n.store(
        crate::managed::UPSTREAM_GROUP,
        "only",
        &json!({ "name": "only", "members": ["bridge"], "backup": ["plain"] }),
    );
    let run = n.running();
    let group = |name: &str| run.upstream_group.iter().find(|g| g.name.as_str() == name);
    let mixed = group("mixed").expect("the group stays, without the plugin");
    assert_eq!(mixed.members.len(), 1);
    assert!(mixed.backup.is_empty(), "{:?}", mixed.backup);
    assert!(
        group("only").is_none(),
        "left out with its backups, not run on them alone"
    );
    assert!(run.upstream.iter().all(|u| u.name.as_str() != "bridge"));
}

/// Upstreams `a`, `b`, `pub`; the default group over `a` and `b` with `pub` as its backup; a
/// group `edge` over `a` with the same backup; and `solo`, over `b` alone, with `pub` as backup.
const WITH_BACKUP: &str = r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"

[[upstream]]
name = "b"
url = "udp://1.1.1.1"

[[upstream]]
name = "pub"
url = "udp://8.8.8.8"

[[upstream_group]]
name = "default"
members = ["a", "b"]
backup = ["pub"]

[[upstream_group]]
name = "edge"
members = ["a"]
backup = ["pub"]

[[upstream_group]]
name = "solo"
members = ["b"]
backup = ["pub"]
"#;

/// The `backup` of the group `name` in the configuration in effect.
fn backup_of(run: &Config, name: &str) -> Option<Vec<String>> {
    run.upstream_group
        .iter()
        .find(|g| g.name.as_str() == name)
        .map(|g| g.backup.iter().map(ToString::to_string).collect())
}

/// REQ: UPS-013, API-002 (ADR-264) — a group is written through the API with `backup`, in the order
/// given, and the whole configuration is checked first: a backup that isn't an upstream, one that
/// is a member of the group, and one listed twice are refused with the key's path, nothing stored.
#[tokio::test]
async fn api_002_a_group_with_backup_is_written_through_the_api() {
    let n = Node::standalone(config(WITH_BACKUP));
    n.write(
        ManagedKind::UpstreamGroup,
        "fresh",
        Some(json!({ "members": ["a"], "backup": ["pub", "b"] })),
    )
    .await
    .unwrap();
    assert_eq!(
        backup_of(&n.running(), "fresh"),
        Some(vec!["pub".to_owned(), "b".to_owned()])
    );
    let before = n.version();
    for (body, says) in [
        (
            json!({ "members": ["a"], "backup": ["ghost"] }),
            "unknown upstream",
        ),
        (
            json!({ "members": ["a"], "backup": ["a"] }),
            "already a member",
        ),
        (
            json!({ "members": ["a"], "backup": ["pub", "pub"] }),
            "listed twice",
        ),
    ] {
        let e = n
            .write(ManagedKind::UpstreamGroup, "bad", Some(body))
            .await
            .unwrap_err();
        let text = said(&e);
        assert!(
            text.contains("backup[") && text.contains(says),
            "{says}: {text}"
        );
    }
    assert_eq!(n.version(), before, "nothing was stored");
    assert_eq!(backup_of(&n.running(), "bad"), None);
}

/// REQ: UPS-013, API-002 (ADR-264) — the upstream list names, for each upstream, the groups that
/// have it as a member and, apart, the groups that have it as a backup.
#[tokio::test]
async fn ups_013_the_upstream_list_names_the_groups_that_back_up_with_it() {
    let n = Node::standalone(config(WITH_BACKUP));
    // The harness builds its pipeline from the default configuration: build the router the
    // configuration in effect makes.
    let router = telltale_upstream::Router::from_config(&n.running()).unwrap();
    n.src
        .pipeline
        .reload(Arc::new(router), crate::pipeline::Policy::default());
    let list = n.api.upstreams();
    let one = |name: &str| list.iter().find(|u| u.name == name).cloned().unwrap();
    let mut backs = one("pub").backup_groups;
    backs.sort();
    assert_eq!(backs, ["default", "edge", "solo"]);
    assert!(one("pub").groups.is_empty(), "a backup is no member");
    assert_eq!(one("a").groups, ["default", "edge"]);
    assert_eq!(one("a").backup_groups, Vec::<String>::new());
}

/// REQ: UPS-011, UPS-013 (ADR-180, ADR-264) — a group written through the API that names a left-out
/// plugin upstream as a backup is refused, naming the key, as one that names it as a member is;
/// nothing is stored.
#[tokio::test]
async fn ups_013_a_write_naming_a_left_out_plugin_as_a_backup_is_refused() {
    let n = Node::standalone(config(
        "[[upstream]]\nname = \"plain\"\nurl = \"udp://9.9.9.9\"\n",
    ));
    n.store(
        crate::managed::UPSTREAM,
        "magic",
        &json!({ "name": "magic", "url": "exec:///nonexistent/telltale-test-plugin" }),
    );
    let before = n.version();
    for (body, key) in [
        (
            json!({ "members": ["plain"], "backup": ["magic"] }),
            "`backup`",
        ),
        (
            json!({ "members": ["magic"], "backup": ["plain"] }),
            "`members`",
        ),
    ] {
        let e = n
            .write(ManagedKind::UpstreamGroup, "tiered", Some(body))
            .await
            .unwrap_err();
        let text = said(&e);
        assert!(
            text.contains(&format!("{key}: upstream `magic` isn't used")),
            "{key}: {text}"
        );
    }
    assert_eq!(n.version(), before, "nothing was stored");
}

/// REQ: UPS-013, CLU-010 (ADR-264) — the write plan of a group warns about the members on an earlier
/// version only when the written group goes to the other nodes with a `backup`: one without, and a
/// node-only group with one (it never leaves this node), say nothing. Every way of writing a group
/// (the web UI, the API, an agent's plan and its dry run) is planned by the one function that asks.
#[test]
fn clu_010_only_a_shared_backup_warns() {
    let cfg = config(&format!(
        "{WITH_BACKUP}\n[[upstream_group]]\nname = \"mine\"\nmembers = [\"a\"]\nbackup = [\"pub\"]\nnode_only = true\n\n[[upstream_group]]\nname = \"plain\"\nmembers = [\"a\"]\n"
    ));
    let groups = &cfg.upstream_group;
    assert!(super::shares_backup(groups, "edge"));
    assert!(!super::shares_backup(groups, "mine"), "node-only");
    assert!(!super::shares_backup(groups, "plain"), "no backup");
    assert!(!super::shares_backup(groups, "ghost"), "no such group");
}

/// REQ: UPS-013, CLU-010 (ADR-264) — the dry run of a write that sets `backup` on a shared group
/// carries the warning when a member of the cluster runs an earlier version, and names that member.
/// The planning step reads the cluster this node holds (`Sources::cluster`), so the pieces that
/// work out whether a group is shared and which members refuse the key are not enough on their own:
/// a write that leaves the key out, or a node-only group (it never leaves the node), is not warned,
/// and the dry run stores nothing. The member is a real one, connected over the cluster protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_010_a_write_that_sets_backup_warns_while_a_member_runs_an_earlier_version() {
    let (n, member) = Node::first_primary_with_member_on(config(WITH_BACKUP), "0.1.0");
    member.seen().await;
    let dry = |name: &str, body: serde_json::Value| ManagedWrite {
        kind: ManagedKind::UpstreamGroup,
        name: name.to_owned(),
        body: Some(body),
        dry_run: true,
        expect: None,
        by: "tests".to_owned(),
        simulate: None,
        by_admin: true,
    };
    let warned = |c: &ConfigChange| -> Vec<String> {
        c.warnings
            .iter()
            .filter(|w| w.starts_with("`backup` isn't known to"))
            .cloned()
            .collect()
    };
    let before = n.version();

    // A shared group with `backup`: warned, once, naming the member, its version and the way back.
    let c = n
        .api
        .write_managed(dry("fresh", json!({ "members": ["a"], "backup": ["pub"] })))
        .await
        .unwrap();
    assert!(!c.applied, "a dry run");
    let said = warned(&c);
    assert_eq!(said.len(), 1, "{:?}", c.warnings);
    assert!(
        said[0].contains(&member.node_id) && said[0].contains("(version 0.1.0)"),
        "{}",
        said[0]
    );
    assert!(said[0].contains("remove it before a node is rolled back"));

    // The same group written without the key, and a node-only group with it: nothing to warn about.
    for (name, body) in [
        ("plain", json!({ "members": ["a"] })),
        (
            "mine",
            json!({ "members": ["a"], "backup": ["pub"], "node_only": true }),
        ),
    ] {
        let c = n.api.write_managed(dry(name, body)).await.unwrap();
        assert!(warned(&c).is_empty(), "{name}: {:?}", c.warnings);
    }
    assert_eq!(n.version(), before, "nothing was stored");
}

/// REQ: UPS-006, API-002 (ADR-276) — `max_backoff_secs` is written through the API and read back as
/// written (in the response, in what the API stored, in `config/entries` and in the configuration in
/// effect); a write that leaves it at 300 stores no key; and a value outside 10 to 300 is refused with
/// the key's path and what it is, nothing stored.
#[tokio::test]
async fn ups_006_max_backoff_secs_is_written_and_read_back_through_the_api() {
    let n = Node::standalone(config(WITH_BACKUP));
    let cap = |n: &Node, name: &str| {
        n.running()
            .upstream
            .iter()
            .find(|u| u.name.as_str() == name)
            .map(|u| u.max_backoff_secs)
    };
    assert_eq!(cap(&n, "a"), Some(300), "the default");
    let entry = |n: &Node, name: &str| {
        n.api
            .config_entries(Some("upstream"))
            .into_iter()
            .find(|e| e.name == name)
            .and_then(|e| e.definition)
    };

    let c = n
        .write(
            ManagedKind::Upstream,
            "slow",
            Some(json!({ "url": "udp://9.9.9.10", "max_backoff_secs": 30 })),
        )
        .await
        .unwrap();
    assert_eq!(c.after.as_ref().unwrap()["max_backoff_secs"], json!(30));
    assert_eq!(cap(&n, "slow"), Some(30));
    let rows = n.auth.state().managed("upstream").unwrap();
    let stored: serde_json::Value = serde_json::from_str(&rows[0].body).unwrap();
    assert_eq!(stored["max_backoff_secs"], json!(30), "{}", rows[0].body);
    assert_eq!(
        entry(&n, "slow").unwrap()["max_backoff_secs"],
        json!(30),
        "config/entries reads it back"
    );

    // Back at the default: the key is not written, so a node that doesn't know it reads the same.
    let c = n
        .write(
            ManagedKind::Upstream,
            "slow",
            Some(json!({ "url": "udp://9.9.9.10", "max_backoff_secs": 300 })),
        )
        .await
        .unwrap();
    assert!(c.after.as_ref().unwrap().get("max_backoff_secs").is_none());
    let rows = n.auth.state().managed("upstream").unwrap();
    assert!(
        !rows[0].body.contains("max_backoff_secs"),
        "{}",
        rows[0].body
    );
    assert!(entry(&n, "slow").unwrap().get("max_backoff_secs").is_none());
    assert_eq!(cap(&n, "slow"), Some(300));

    let before = n.version();
    for bad in [json!(0), json!(9), json!(301), json!(4_000_000)] {
        let e = n
            .write(
                ManagedKind::Upstream,
                "bad",
                Some(json!({ "url": "udp://9.9.9.11", "max_backoff_secs": bad })),
            )
            .await
            .unwrap_err();
        let text = said(&e);
        assert!(
            text.contains("upstream[") && text.contains("].max_backoff_secs: must be between 10 and 300 (seconds): the longest a benched upstream waits before it is checked again"),
            "{bad}: {text}"
        );
    }
    assert_eq!(n.version(), before, "nothing was stored");
    assert_eq!(cap(&n, "bad"), None);
}

/// REQ: UPS-006, CLU-010 (ADR-276) — the write plan of an upstream warns about the members on an
/// earlier version only when the written upstream goes to the other nodes with a `max_backoff_secs`
/// that isn't 300 (at 300 the key is not written): a node-only upstream, one without the key and one
/// that isn't there say nothing.
#[test]
fn clu_010_only_a_shared_max_backoff_secs_warns() {
    let cfg = config(
        "[[upstream]]\nname = \"slow\"\nurl = \"udp://9.9.9.9\"\nmax_backoff_secs = 30\n\n[[upstream]]\nname = \"mine\"\nurl = \"udp://9.9.9.10\"\nmax_backoff_secs = 30\nnode_only = true\n\n[[upstream]]\nname = \"plain\"\nurl = \"udp://9.9.9.11\"\n\n[[upstream]]\nname = \"full\"\nurl = \"udp://9.9.9.12\"\nmax_backoff_secs = 300\n",
    );
    let ups = &cfg.upstream;
    assert!(super::shares_max_backoff(ups, "slow"));
    assert!(!super::shares_max_backoff(ups, "mine"), "node-only");
    assert!(!super::shares_max_backoff(ups, "plain"), "no key");
    assert!(
        !super::shares_max_backoff(ups, "full"),
        "300 is not written"
    );
    assert!(!super::shares_max_backoff(ups, "ghost"), "no such upstream");
}

/// REQ: UPS-006, CLU-010 (ADR-276) — the dry run of a write that sets `max_backoff_secs` on a shared
/// upstream carries the warning when a member of the cluster runs an earlier version, naming the key
/// and that member (the member is a real one, connected over the cluster protocol); a write that
/// leaves the key out, one that sets 300, a node-only upstream and a group (it has no such key) are
/// not warned, and a dry run stores nothing. The `backup` warning is the same step and stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_010_a_write_that_sets_max_backoff_secs_warns_while_a_member_runs_an_earlier_version() {
    let (n, member) = Node::first_primary_with_member_on(config(WITH_BACKUP), "0.1.0");
    member.seen().await;
    let dry = |kind: ManagedKind, name: &str, body: serde_json::Value| ManagedWrite {
        kind,
        name: name.to_owned(),
        body: Some(body),
        dry_run: true,
        expect: None,
        by: "tests".to_owned(),
        simulate: None,
        by_admin: true,
    };
    let warned = |c: &ConfigChange| -> Vec<String> {
        c.warnings
            .iter()
            .filter(|w| w.starts_with("`max_backoff_secs` isn't known to"))
            .cloned()
            .collect()
    };
    let before = n.version();

    let c = n
        .api
        .write_managed(dry(
            ManagedKind::Upstream,
            "fresh",
            json!({ "url": "udp://9.9.9.10", "max_backoff_secs": 30 }),
        ))
        .await
        .unwrap();
    assert!(!c.applied, "a dry run");
    let said = warned(&c);
    assert_eq!(said.len(), 1, "{:?}", c.warnings);
    assert!(
        said[0].contains(&member.node_id) && said[0].contains("(version 0.1.0)"),
        "{}",
        said[0]
    );
    assert!(said[0].contains("remove it before a node is rolled back"));
    assert!(
        c.warnings.iter().all(|w| !w.starts_with("`backup`")),
        "{:?}",
        c.warnings
    );

    for (kind, name, body) in [
        (
            ManagedKind::Upstream,
            "plain",
            json!({ "url": "udp://9.9.9.10" }),
        ),
        (
            ManagedKind::Upstream,
            "full",
            json!({ "url": "udp://9.9.9.10", "max_backoff_secs": 300 }),
        ),
        (
            ManagedKind::Upstream,
            "mine",
            json!({ "url": "udp://9.9.9.10", "max_backoff_secs": 30, "node_only": true }),
        ),
        (
            ManagedKind::UpstreamGroup,
            "pool",
            json!({ "members": ["a"], "backup": ["pub"] }),
        ),
    ] {
        let c = n.api.write_managed(dry(kind, name, body)).await.unwrap();
        assert!(warned(&c).is_empty(), "{name}: {:?}", c.warnings);
    }
    // The group above is the `backup` warning's, as before.
    let c = n
        .api
        .write_managed(dry(
            ManagedKind::UpstreamGroup,
            "pool",
            json!({ "members": ["a"], "backup": ["pub"] }),
        ))
        .await
        .unwrap();
    assert!(
        c.warnings
            .iter()
            .any(|w| w.starts_with("`backup` isn't known to")),
        "{:?}",
        c.warnings
    );
    assert_eq!(n.version(), before, "nothing was stored");
}

/// REQ: FLT-019, CLU-010 — the dry run of a service definition names the members on an earlier
/// version, which would refuse the shared `service` key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flt_019_a_service_write_warns_while_a_member_runs_an_earlier_version() {
    let (n, member) = Node::first_primary_with_member_on(config(WITH_BACKUP), "0.1.0");
    member.seen().await;
    let c = n
        .api
        .write_managed(ManagedWrite {
            kind: ManagedKind::Service,
            name: "games".to_owned(),
            body: Some(json!({ "rules": ["a.example"] })),
            dry_run: true,
            expect: None,
            by: "tests".to_owned(),
            simulate: None,
            by_admin: true,
        })
        .await
        .unwrap();
    let said: Vec<&String> = c
        .warnings
        .iter()
        .filter(|w| w.starts_with("`service` isn't known to"))
        .collect();
    assert_eq!(said.len(), 1, "{:?}", c.warnings);
    assert!(
        said[0].contains(&member.node_id) && said[0].contains("(version 0.1.0)"),
        "{}",
        said[0]
    );
}

/// A config file with one alert destination, `hook`, for the rules the tests below write.
const WITH_HOOK: &str = "[[alerts.destination]]\nname = \"hook\"\ntype = \"webhook\"\nurl = \"https://hooks.example.test/x\"\n";

/// The dry run of the write of the alert rule `name` that watches `when`.
fn dry_rule(name: &str, when: &str) -> ManagedWrite {
    ManagedWrite {
        kind: ManagedKind::AlertRule,
        name: name.to_owned(),
        body: Some(json!({ "when": when, "for_secs": 120, "to": ["hook"] })),
        dry_run: true,
        expect: None,
        by: "tests".to_owned(),
        simulate: None,
        by_admin: true,
    }
}

/// The warnings of `c` that say a kind of alert rule isn't known to a member.
fn kind_warnings(c: &ConfigChange) -> Vec<String> {
    c.warnings
        .iter()
        .filter(|w| w.contains("isn't known to"))
        .cloned()
        .collect()
}

/// REQ: OBS-010, CLU-010 (ADR-278) — the dry run of a write of an alert rule that watches
/// `group_on_backup` or `upstream_group_down` carries a warning while a member of the cluster runs
/// an earlier version, which refuses a shared configuration with a kind it doesn't know and keeps
/// serving its last: it names that member and the kind, and says to remove the rule before a node is
/// rolled back. The planning step reads the cluster this node holds, with a real member connected
/// over the cluster protocol; the dry run stores nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_010_a_write_of_a_group_alert_rule_names_the_members_on_an_earlier_version() {
    let (n, member) = Node::first_primary_with_member_on(config(WITH_HOOK), "0.1.0");
    member.seen().await;
    let before = n.version();
    for kind in ["group_on_backup", "upstream_group_down"] {
        let c = n
            .api
            .write_managed(dry_rule("backup-in-use", kind))
            .await
            .unwrap();
        assert!(!c.applied, "a dry run");
        let said = kind_warnings(&c);
        assert_eq!(said.len(), 1, "{kind}: {:?}", c.warnings);
        assert!(
            said[0].starts_with(&format!("`{kind}` isn't known to")),
            "{}",
            said[0]
        );
        assert!(
            said[0].contains(&member.node_id) && said[0].contains("(version 0.1.0)"),
            "{}",
            said[0]
        );
        assert!(
            said[0].contains(
                "remove the rule, and let the removal replicate, before a node is rolled back"
            ),
            "{}",
            said[0]
        );
    }
    assert_eq!(n.version(), before, "nothing was stored");
}

/// REQ: OBS-010, CLU-010 (ADR-278) — only the two group kinds warn: a rule of any other kind, a
/// removal of a rule, and a write on a node that is in no cluster say nothing about versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_010_only_a_group_alert_kind_warns() {
    let file = format!(
        "{WITH_HOOK}\n[[alerts.rule]]\nname = \"gone\"\nwhen = \"group_on_backup\"\nto = [\"hook\"]\n"
    );
    let (n, member) = Node::first_primary_with_member_on(config(&file), "0.1.0");
    member.seen().await;
    for kind in [
        "upstream_down",
        "node_down",
        "list_failing",
        "list_stale",
        "anomaly",
        "servfail_rate",
        "update_available",
        "sync_lag",
        "new_device",
        "disk_full",
        "plan_pending",
        "slo_burn",
        "probe_failing",
        "cert_expiring",
        "maintenance",
        "rollout_failed",
        "cluster_pinned",
        "chatty_loop",
        "drill_report",
    ] {
        let c = n.api.write_managed(dry_rule("other", kind)).await.unwrap();
        assert!(kind_warnings(&c).is_empty(), "{kind}: {:?}", c.warnings);
    }
    // Taking a rule of a group kind away (one of the file's) is not a write of a kind.
    let mut remove = dry_rule("gone", "group_on_backup");
    remove.body = None;
    let c = n.api.write_managed(remove).await.unwrap();
    assert!(kind_warnings(&c).is_empty(), "{:?}", c.warnings);
    // The same write does warn, so the checks above could have failed.
    let c = n
        .api
        .write_managed(dry_rule("group", "group_on_backup"))
        .await
        .unwrap();
    assert_eq!(kind_warnings(&c).len(), 1, "{:?}", c.warnings);

    // A node in no cluster has no member to name.
    let alone = Node::standalone(config(WITH_HOOK));
    let c = alone
        .api
        .write_managed(dry_rule("group", "upstream_group_down"))
        .await
        .unwrap();
    assert!(kind_warnings(&c).is_empty(), "{:?}", c.warnings);
}

/// REQ: UPS-013, API-002 (ADR-264) — removing an upstream takes it out of every group's `backup`
/// (stored first, like the members), and the members stay; a group it is the only member of still
/// has to change first, whatever backups it has: a backup is never promoted to a member.
#[tokio::test]
async fn api_002_deleting_an_upstream_removes_it_from_backups() {
    let n = Node::standalone(config(WITH_BACKUP));
    let e = n.write(ManagedKind::Upstream, "b", None).await.unwrap_err();
    assert!(
        said(&e).contains("only upstream in upstream group `solo`"),
        "{}",
        said(&e)
    );
    assert!(n.running().upstream.iter().any(|u| u.name.as_str() == "b"));

    n.write(ManagedKind::Upstream, "pub", None).await.unwrap();
    let run = n.running();
    assert!(run.upstream.iter().all(|u| u.name.as_str() != "pub"));
    for g in ["default", "edge", "solo"] {
        assert_eq!(backup_of(&run, g), Some(Vec::new()), "{g}");
    }
    let members = |name: &str| {
        run.upstream_group
            .iter()
            .find(|g| g.name.as_str() == name)
            .map(|g| {
                g.members
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
    };
    assert_eq!(
        members("default"),
        Some(vec!["a".to_owned(), "b".to_owned()])
    );
    assert_eq!(members("edge"), Some(vec!["a".to_owned()]));
}

/// A list, an upstream group and a client group the config file defines, to be removed.
const REMOVABLE: &str = r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"

[[upstream]]
name = "b"
url = "udp://1.1.1.1"

[[upstream_group]]
name = "default"
members = ["a"]

[[upstream_group]]
name = "edge"
members = ["a"]

[[list]]
name = "filelist"
rules = ["ads.example"]

[[group]]
name = "kids"
networks = ["10.1.0.0/24"]
"#;

/// A dry run of a write, as an agent's plan makes one.
async fn dry(
    n: &Node,
    kind: ManagedKind,
    name: &str,
    body: Option<serde_json::Value>,
) -> Result<ConfigChange, Problem> {
    n.api
        .write_managed(ManagedWrite {
            kind,
            name: name.to_owned(),
            body,
            dry_run: true,
            expect: None,
            by: "tests".to_owned(),
            simulate: None,
            by_admin: true,
        })
        .await
}

/// Where `config/entries` says `name` of `kind` comes from now.
fn source_of(n: &Node, kind: &str, name: &str) -> Option<String> {
    n.api
        .config_entries(Some(kind))
        .into_iter()
        .find(|e| e.name == name)
        .map(|e| e.source)
}

/// The sentence a DELETE adds when what the API or UI stored under the name is removed and nothing
/// takes its place (REQ: API-016).
const STORED_IS_REMOVED: &str = "What was stored through the API or UI under this name is removed.";

/// REQ: API-016, API-002 (ADR-271, ADR-069) — a DELETE does one of four things, and the plan's
/// impact says which, so whoever approves it (or an agent that did not read `source`) is told:
/// what the API or UI stored is deleted, an override goes back to the config file's entry, an
/// entry only the file defines is hidden (the file is not edited), and a hidden entry is brought
/// back by removing it again. Each is planned with a dry run, applied, and `config/entries` then
/// reads the source the sentence promised. A list's sentence follows the result: it says the
/// blocks stop only when the list really is gone.
#[tokio::test]
async fn api_016_a_remove_says_which_of_the_four_things_it_did() {
    // (kind, `config/entries` kind, the file's entry, an override of it, a new entry)
    let cases = [
        (
            ManagedKind::List,
            "list",
            "filelist",
            json!({ "rules": ["other.example"] }),
            json!({ "rules": ["x.example"] }),
        ),
        (
            ManagedKind::UpstreamGroup,
            "upstream_group",
            "edge",
            json!({ "members": ["a", "b"] }),
            json!({ "members": ["b"] }),
        ),
        (
            ManagedKind::Group,
            "group",
            "kids",
            json!({ "networks": ["10.1.0.0/24"], "priority": 5 }),
            json!({ "networks": ["10.2.0.0/24"] }),
        ),
    ];
    for (kind, label, file_name, over, fresh) in cases {
        let n = Node::standalone(config(REMOVABLE));
        let in_effect = |n: &Node, name: &str| -> bool {
            let run = n.running();
            match kind {
                ManagedKind::List => run.list.iter().any(|x| x.name.as_str() == name),
                ManagedKind::UpstreamGroup => {
                    run.upstream_group.iter().any(|x| x.name.as_str() == name)
                }
                _ => run.group.iter().any(|x| x.name.as_str() == name),
            }
        };

        // A write (PUT) of a new name says none of the removal sentences.
        let c = dry(&n, kind, "mine", Some(fresh.clone())).await.unwrap();
        assert!(c.before.is_none() && c.after.is_some(), "{label}: {c:?}");
        assert!(
            !c.impact.contains(STORED_IS_REMOVED) && !c.impact.contains("hidden"),
            "{label} put: {}",
            c.impact
        );

        // Added through the API: deleted.
        n.write(kind, "mine", Some(fresh)).await.unwrap();
        assert_eq!(source_of(&n, label, "mine").as_deref(), Some("added"));
        let c = dry(&n, kind, "mine", None).await.unwrap();
        assert!(c.before.is_some() && c.after.is_none(), "{label}: {c:?}");
        assert!(
            c.impact.contains(STORED_IS_REMOVED),
            "{label} added: {}",
            c.impact
        );
        n.write(kind, "mine", None).await.unwrap();
        assert_eq!(source_of(&n, label, "mine"), None, "{label}");

        // An override of the file's entry: it goes back to the file's entry.
        n.write(kind, file_name, Some(over)).await.unwrap();
        assert_eq!(source_of(&n, label, file_name).as_deref(), Some("override"));
        let c = dry(&n, kind, file_name, None).await.unwrap();
        assert!(c.before.is_some() && c.after.is_some(), "{label}: {c:?}");
        assert!(
            c.impact.contains("removed") && c.impact.contains("applies again"),
            "{label} override: {}",
            c.impact
        );
        n.write(kind, file_name, None).await.unwrap();
        assert_eq!(source_of(&n, label, file_name).as_deref(), Some("file"));

        // An entry only the file defines: hidden, the file is not edited.
        let c = dry(&n, kind, file_name, None).await.unwrap();
        assert!(c.before.is_some() && c.after.is_none(), "{label}: {c:?}");
        assert!(
            c.impact.contains("hidden") && c.impact.contains("not changed"),
            "{label} file: {}",
            c.impact
        );
        n.write(kind, file_name, None).await.unwrap();
        assert_eq!(source_of(&n, label, file_name).as_deref(), Some("hidden"));
        assert!(!in_effect(&n, file_name), "{label}: hidden");

        // The same removal again undoes it: the file's entry is back.
        let c = dry(&n, kind, file_name, None).await.unwrap();
        assert!(c.before.is_none() && c.after.is_some(), "{label}: {c:?}");
        assert!(
            c.impact.contains("was hidden") && c.impact.contains("applies again"),
            "{label} hidden: {}",
            c.impact
        );
        n.write(kind, file_name, None).await.unwrap();
        assert_eq!(source_of(&n, label, file_name).as_deref(), Some("file"));
        assert!(in_effect(&n, file_name), "{label}: brought back");

        // A name nobody defines is not found, and says nothing of hiding.
        let e = dry(&n, kind, "ghost", None).await.unwrap_err();
        assert!(said(&e).contains("no `ghost`"), "{label}: {}", said(&e));
    }
}

/// REQ: API-016, API-002 (ADR-271, ADR-069) — a marker that hides a name no config file defines
/// any more (the file's entry was edited out after it was hidden) is not an entry anybody made:
/// removing it removes what the API or UI stored, and the plan does not say an entry was made
/// through the API or UI, nor that nothing of the name is left.
#[tokio::test]
async fn api_016_removing_a_leftover_hiding_does_not_say_an_entry_was_made() {
    let n = Node::standalone(config(REMOVABLE));
    n.store("upstream_group", "gone", &json!({ "hidden": true }));
    assert_eq!(n.stored("upstream_group"), vec!["gone".to_owned()]);
    let c = dry(&n, ManagedKind::UpstreamGroup, "gone", None)
        .await
        .unwrap();
    assert!(c.before.is_none() && c.after.is_none(), "{c:?}");
    assert!(c.impact.contains(STORED_IS_REMOVED), "{}", c.impact);
    for claim in ["made through the API or UI", "nothing of that name is left"] {
        assert!(
            !c.impact.contains(claim),
            "{claim}: a leftover marker was not made by anyone: {}",
            c.impact
        );
    }
    let done = n
        .write(ManagedKind::UpstreamGroup, "gone", None)
        .await
        .unwrap();
    assert!(done.applied, "{done:?}");
    assert_eq!(
        n.stored("upstream_group"),
        Vec::<String>::new(),
        "the marker is removed"
    );
}

/// REQ: API-016, API-002 (ADR-271) — the list sentence follows what the removal does: when the
/// DELETE of an override, or of a hidden list, puts the file's list back, blocking by it goes on
/// (or starts): the impact does not say its blocks stop. When the list really is gone it does.
#[tokio::test]
async fn api_016_a_list_remove_says_its_blocks_stop_only_when_they_do() {
    let n = Node::standalone(config(REMOVABLE));
    let stops = "Its blocks stop";
    let compiled = "downloaded and compiled";

    // The file's list, hidden: gone, the blocks stop.
    let c = dry(&n, ManagedKind::List, "filelist", None).await.unwrap();
    assert!(c.impact.contains(stops), "{}", c.impact);
    n.write(ManagedKind::List, "filelist", None).await.unwrap();

    // Removed again: the file's list is back, so the blocks do not stop.
    let c = dry(&n, ManagedKind::List, "filelist", None).await.unwrap();
    assert!(!c.impact.contains(stops), "{}", c.impact);
    assert!(c.impact.contains(compiled), "{}", c.impact);
    n.write(ManagedKind::List, "filelist", None).await.unwrap();

    // An override reverted: the file's list applies again, the blocks do not stop either.
    n.write(
        ManagedKind::List,
        "filelist",
        Some(json!({ "rules": ["other.example"] })),
    )
    .await
    .unwrap();
    let c = dry(&n, ManagedKind::List, "filelist", None).await.unwrap();
    assert!(!c.impact.contains(stops), "{}", c.impact);
    assert!(c.impact.contains(compiled), "{}", c.impact);

    // A list made through the API and removed: it is gone, the blocks stop.
    n.write(
        ManagedKind::List,
        "mine",
        Some(json!({ "rules": ["x.example"] })),
    )
    .await
    .unwrap();
    let c = dry(&n, ManagedKind::List, "mine", None).await.unwrap();
    assert!(c.impact.contains(stops), "{}", c.impact);

    // A write (PUT) says nothing of removal.
    let c = dry(
        &n,
        ManagedKind::List,
        "mine",
        Some(json!({ "rules": ["y.example"] })),
    )
    .await
    .unwrap();
    assert!(
        !c.impact.contains("applies again") && !c.impact.contains("hidden"),
        "{}",
        c.impact
    );
}

/// REQ: FLT-005, OBS-038, API-010 (GitHub issue #200) — a rule and a mute stored while an `expires`
/// that names a day the calendar does not have was accepted are not a reason to set the stored
/// configuration aside when the calendar is checked: the node still builds on the stored devices,
/// and the rule is listed as ended (never as a rule with no end, never as a date in the next month;
/// the expiry sweep leaves it for a person to remove, see
/// `flt_005_the_expiry_sweep_keeps_a_rule_whose_stored_end_it_cannot_read`); the mute does not
/// mute. A valid rule beside them is as before.
#[tokio::test]
async fn flt_005_stored_expiries_that_do_not_exist_end_the_entry_and_nothing_else() {
    let n = Node::standalone(config(OWN));
    n.store(
        crate::managed::CLIENT,
        "tv",
        &device_row("tv", &["192.168.0.77"]),
    );
    n.store(
        crate::managed::RULE,
        "r-bad",
        &json!({ "id": "r-bad", "action": "block", "domain": "bad.example.com",
            "expires": "2099-02-31T00:00:00Z" }),
    );
    n.store(
        crate::managed::RULE,
        "r-good",
        &json!({ "id": "r-good", "action": "block", "domain": "good.example.com",
            "expires": "2099-03-01T00:00:00Z" }),
    );
    n.store(
        crate::managed::ANOMALY_MUTE,
        "m-bad",
        &json!({ "name": "m-bad", "devices": ["192.168.0.77"], "kinds": ["dga"],
            "expires": "2099-02-31T00:00:00Z" }),
    );
    assert!(!n.falls_back(), "the stored entries are not set aside");
    assert!(n.has_device("tv"), "the stored device is in effect");
    let rules = n.api.rules();
    let left = |id: &str| {
        rules
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.expires_in_seconds)
    };
    assert_eq!(left("r-bad"), Some(Some(0)), "ended: {rules:?}");
    assert!(
        matches!(left("r-good"), Some(Some(s)) if s > 0),
        "a real date is kept: {rules:?}"
    );
    let run = n.running();
    let clients = telltale_policy::ClientTable::from_config(&run);
    let table = telltale_policy::QuickRules::from_config(&run, &clients);
    let ended: Vec<String> = table
        .expired(1_800_000_000)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(ended, ["r-bad"]);
    let mutes = telltale_config::mute::resolve(&run);
    assert_eq!(
        mutes
            .iter()
            .map(|m| (m.name.as_str(), m.expires_unix))
            .collect::<Vec<_>>(),
        [("m-bad", Some(0))]
    );
}

/// REQ: FLT-005 (GitHub issue #200) — the sweep that deletes quick rules made through the API takes
/// the rules whose end has PASSED, never one whose stored end it cannot read: that rule is listed as
/// ended (the operator sees it, and the Remove button), is inactive, and stays in the stored
/// configuration until a person removes it; a rule with no end is not taken either.
#[tokio::test]
async fn flt_005_the_expiry_sweep_keeps_a_rule_whose_stored_end_it_cannot_read() {
    let n = Node::standalone(config(OWN));
    for (id, expires) in [
        ("r-unreadable", Some("2099-02-31T00:00:00Z")),
        ("r-offset", Some("2099-03-01T00:00:00+99:99")),
        ("r-passed", Some("2026-01-01T00:00:00Z")),
        ("r-future", Some("2099-03-01T00:00:00Z")),
        ("r-open", None),
    ] {
        let mut body =
            json!({ "id": id, "action": "block", "domain": format!("{id}.example.com") });
        if let Some(at) = expires {
            body["expires"] = json!(at);
        }
        n.store(crate::managed::RULE, id, &body);
    }
    assert!(!n.falls_back(), "the stored rules are not set aside");
    let rules = n.api.rules();
    let ids = |keep: &dyn Fn(&telltale_api::model::RuleInfo) -> bool| {
        rules
            .iter()
            .filter(|r| keep(r))
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&super::due_for_sweep),
        ["r-passed"],
        "only the rule whose end passed is taken: {rules:?}"
    );
    // The two that cannot be read are still listed, as ended, with the text that is stored.
    assert_eq!(
        ids(&|r| r.expires_in_seconds == Some(0)),
        ["r-offset", "r-passed", "r-unreadable"]
    );
    let shown = |id: &str| {
        rules
            .iter()
            .find(|r| r.id == id)
            .and_then(|r| r.expires.clone())
    };
    assert_eq!(
        shown("r-unreadable").as_deref(),
        Some("2099-02-31T00:00:00Z")
    );
    assert_eq!(
        shown("r-offset").as_deref(),
        Some("2099-03-01T00:00:00+99:99")
    );
    let open = rules
        .iter()
        .find(|r| r.id == "r-open")
        .map(|r| r.expires_in_seconds);
    assert_eq!(open, Some(None), "no end is listed with no end");
}

/// REQ: OBS-038, FLT-005 (GitHub issue #200) — a mute made now with an `expires` that is not a time
/// that exists is refused, with the reason and nothing stored (the merged configuration only warns
/// about one stored earlier); a real date, and no date, are stored as before.
#[tokio::test]
async fn obs_038_a_mute_written_with_an_expiry_that_does_not_exist_is_refused() {
    let n = Node::standalone(config(OWN));
    let body = |at: Option<&str>| {
        let mut b = json!({ "devices": ["192.168.0.5"], "kinds": ["dga"] });
        if let Some(at) = at {
            b["expires"] = json!(at);
        }
        b
    };
    for (bad, said) in [
        ("2099-02-31T00:00:00Z", "exist"),
        ("2099-04-31T00:00:00Z", "exist"),
        ("2099-10-05T21:30:00+99:99", "offset"),
        ("next week", "RFC 3339"),
    ] {
        let version = n.version();
        let e = n
            .write(ManagedKind::AnomalyMute, "m", Some(body(Some(bad))))
            .await
            .unwrap_err();
        assert!(
            e.detail.contains(bad) && e.detail.contains(said),
            "{bad}: {}",
            e.detail
        );
        assert_eq!(n.version(), version, "{bad}: nothing is stored");
        assert!(n.stored(crate::managed::ANOMALY_MUTE).is_empty(), "{bad}");
    }
    n.write(
        ManagedKind::AnomalyMute,
        "leap",
        Some(body(Some("2096-02-29T00:00:00Z"))),
    )
    .await
    .unwrap();
    n.write(ManagedKind::AnomalyMute, "open", Some(body(None)))
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ANOMALY_MUTE), ["leap", "open"]);
}

/// An upstream group `default` that only a config file defines, an `edge` group, and no route
/// that names either.
const PLAIN_DEFAULT: &str = r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"

[[upstream]]
name = "b"
url = "udp://1.1.1.1"

[[upstream_group]]
name = "default"
members = ["a"]

[[upstream_group]]
name = "edge"
members = ["b"]
"#;

/// The same, with no `default` in the files.
const WITHOUT_DEFAULT: &str = r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"

[[upstream]]
name = "b"
url = "udp://1.1.1.1"

[[upstream_group]]
name = "edge"
members = ["b"]
"#;

/// A version a promoted primary inherits, with a `default` and nothing that names it.
const INHERITED_PLAIN: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://192.0.2.53:53"

[[upstream_group]]
name = "default"
members = ["cloudflare"]
"#;

/// The sentence the refusal gives (REQ: UPS-007, API-002, ADR-273), which names what to do.
fn is_the_default_refusal(e: &Problem) -> bool {
    let s = said(e);
    e.status == 422
        && s.contains("upstream group `default` takes the queries no route matches")
        && s.contains("can't be removed")
        && s.contains("change its members instead")
        && s.contains("Edit the group's members")
}

/// REQ: UPS-007, API-002 (ADR-273, ADR-069) — the upstream group `default` takes the queries no
/// route matches, so a DELETE of it is refused, a dry run (a plan) as much as the write, whether
/// it would hide the config file's group or remove one the API made, and nothing is stored.
/// Reverting an override of the file's `default` is not a removal and works (the file's group
/// stays); another group is removed as before; editing the members works.
#[tokio::test]
async fn ups_007_the_default_upstream_group_cannot_be_removed() {
    let n = Node::standalone(config(PLAIN_DEFAULT));
    let version = n.version();
    let in_effect = |n: &Node| {
        n.running()
            .upstream_group
            .iter()
            .any(|g| g.name.as_str() == "default")
    };

    // The file's group: the dry run and the write are refused, nothing is stored.
    let e = dry(&n, ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "dry run: {e:?}");
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "write: {e:?}");
    assert_eq!(n.version(), version, "nothing is stored");
    assert_eq!(n.stored("upstream_group"), Vec::<String>::new());
    assert!(in_effect(&n));
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("file")
    );

    // An override of it: removing the override is not removing the group.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a", "b"] })),
    )
    .await
    .unwrap();
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("override")
    );
    let c = dry(&n, ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap();
    assert!(c.before.is_some() && c.after.is_some(), "{c:?}");
    n.write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap();
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("file"),
        "the file's group is back"
    );
    assert!(in_effect(&n));
    // ... and once it is the file's again, it is refused again.
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "after the revert: {e:?}");

    // Another group of the file is removed (hidden) as before, and a name nobody defines is not found.
    let c = dry(&n, ManagedKind::UpstreamGroup, "edge", None)
        .await
        .unwrap();
    assert!(c.before.is_some() && c.after.is_none(), "{c:?}");
    let e = dry(&n, ManagedKind::UpstreamGroup, "ghost", None)
        .await
        .unwrap_err();
    assert!(said(&e).contains("no `ghost`"), "{}", said(&e));

    // Its members are changed with a write, as before.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["b"] })),
    )
    .await
    .unwrap();
    let members: Vec<String> = n
        .running()
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .map(|g| g.members.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    assert_eq!(members, ["b"]);
}

/// REQ: UPS-007, API-002 (ADR-273) — a `default` the API made (the files have none) is refused the
/// same way, dry run and write; a hiding left over for a `default` nothing defines any more is not
/// a group and goes as it did (the removal of the marker).
#[tokio::test]
async fn ups_007_a_default_group_made_through_the_api_cannot_be_removed() {
    let n = Node::standalone(config(WITHOUT_DEFAULT));
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a"] })),
    )
    .await
    .unwrap();
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("added")
    );
    let version = n.version();
    let e = dry(&n, ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "dry run: {e:?}");
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "write: {e:?}");
    assert_eq!(n.version(), version, "nothing is stored");
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("added")
    );

    // A group made through the API with another name is deleted, as before.
    n.write(
        ManagedKind::UpstreamGroup,
        "mine",
        Some(json!({ "members": ["a"] })),
    )
    .await
    .unwrap();
    n.write(ManagedKind::UpstreamGroup, "mine", None)
        .await
        .unwrap();
    assert_eq!(source_of(&n, "upstream_group", "mine"), None);

    // A marker that hides a `default` no file defines: nothing to keep, it is removed.
    let n = Node::standalone(config(WITHOUT_DEFAULT));
    n.store("upstream_group", "default", &json!({ "hidden": true }));
    assert_eq!(n.stored("upstream_group"), ["default"]);
    n.write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap();
    assert!(n.stored("upstream_group").is_empty(), "the marker is gone");
}

/// REQ: UPS-007, API-002, CLU-003 (ADR-273, ADR-243) — on a primary promoted from replica, the
/// `default` of the version it inherited is refused the same way (a DELETE would hide it), dry run
/// and write, and nothing is stored.
#[tokio::test]
async fn ups_007_the_default_group_a_promoted_primary_inherits_cannot_be_removed() {
    let n = Node::promoted(config(OWN), &config(INHERITED_PLAIN));
    assert!(
        n.running()
            .upstream_group
            .iter()
            .any(|g| g.name.as_str() == "default"),
        "the inherited group is in effect"
    );
    let version = n.version();
    let e = dry(&n, ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "dry run: {e:?}");
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap_err();
    assert!(is_the_default_refusal(&e), "write: {e:?}");
    assert_eq!(n.version(), version, "nothing is stored");
    assert_eq!(n.stored("upstream_group"), Vec::<String>::new());
}

/// REQ: UPS-007, API-002 (ADR-273) — what the rule leaves as it was: the members of `default` are
/// edited with a write, a write that would leave it with no member is refused by the merged
/// configuration, and so is removing the upstream that is its only member (the existing rule of
/// every group).
#[tokio::test]
async fn ups_007_default_can_be_changed_but_never_left_without_a_member() {
    let n = Node::standalone(config(PLAIN_DEFAULT));
    let version = n.version();
    let e = n
        .write(
            ManagedKind::UpstreamGroup,
            "default",
            Some(json!({ "members": [] })),
        )
        .await
        .unwrap_err();
    assert!(
        said(&e).contains("at least one upstream"),
        "no member: {}",
        said(&e)
    );
    let e = n.write(ManagedKind::Upstream, "a", None).await.unwrap_err();
    assert!(
        said(&e).contains("only upstream in upstream group `default`"),
        "{}",
        said(&e)
    );
    assert_eq!(n.version(), version, "nothing was stored");
    // Its strategy is changed like any group's.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a", "b"], "strategy": "fastest" })),
    )
    .await
    .unwrap();
    let run = n.running();
    let g = run
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    assert_eq!(g.members.len(), 2);
}

/// An upstream group `default` that its config file keeps on this node only.
const NODE_ONLY_DEFAULT: &str = r#"
[[upstream]]
name = "a"
url = "udp://9.9.9.9"

[[upstream_group]]
name = "default"
members = ["a"]
node_only = true
"#;

/// The sentence the node-only refusal gives (REQ: UPS-007, API-002, ADR-273), with its hint.
fn is_the_node_only_refusal(e: &Problem) -> bool {
    let s = said(e);
    e.status == 422
        && s.contains("upstream group `default` takes the queries no route matches on every node")
        && s.contains("can't be kept on one node only")
        && s.contains("Leave `node_only` off for `default`.")
}

/// REQ: UPS-007, API-002 (ADR-273, CLU-006) — a shared `default` is not kept on one node only: a
/// write of it with `node_only` is refused, a dry run as much as the write, and nothing is stored.
/// Editing its members, writing another group with `node_only` and a `default` the config file
/// itself keeps on one node all work as before.
#[tokio::test]
async fn ups_007_a_shared_default_is_not_kept_on_one_node_only() {
    let n = Node::standalone(config(PLAIN_DEFAULT));
    let version = n.version();
    let node_only = || Some(json!({ "members": ["a"], "node_only": true }));
    let e = dry(&n, ManagedKind::UpstreamGroup, "default", node_only())
        .await
        .unwrap_err();
    assert!(is_the_node_only_refusal(&e), "dry run: {e:?}");
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", node_only())
        .await
        .unwrap_err();
    assert!(is_the_node_only_refusal(&e), "write: {e:?}");
    assert_eq!(n.version(), version, "nothing is stored");
    assert_eq!(n.stored("upstream_group"), Vec::<String>::new());

    // The same after an override of it, and for a `default` the API made.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a", "b"] })),
    )
    .await
    .unwrap();
    let e = n
        .write(ManagedKind::UpstreamGroup, "default", node_only())
        .await
        .unwrap_err();
    assert!(is_the_node_only_refusal(&e), "override: {e:?}");
    let m = Node::standalone(config(WITHOUT_DEFAULT));
    m.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a"] })),
    )
    .await
    .unwrap();
    let e = m
        .write(ManagedKind::UpstreamGroup, "default", node_only())
        .await
        .unwrap_err();
    assert!(is_the_node_only_refusal(&e), "made through the API: {e:?}");

    // What stays as it was: a plain edit of the members, `node_only: false`, and another group
    // kept on one node.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["b"], "node_only": false })),
    )
    .await
    .unwrap();
    n.write(
        ManagedKind::UpstreamGroup,
        "edge",
        Some(json!({ "members": ["b"], "node_only": true })),
    )
    .await
    .unwrap();
    let run = n.running();
    let by_name = |name: &str| run.upstream_group.iter().find(|g| g.name.as_str() == name);
    assert_eq!(by_name("default").map(|g| g.node_only), Some(false));
    assert_eq!(by_name("edge").map(|g| g.node_only), Some(true));
}

/// REQ: UPS-007, API-002 (ADR-273, CLU-006) — a `default` the config file itself keeps on one node
/// (no shared one before the write) is edited as before, with `node_only` or without, and an
/// override of it is reverted as before.
#[tokio::test]
async fn ups_007_a_default_the_file_keeps_on_one_node_is_edited_as_before() {
    let n = Node::standalone(config(NODE_ONLY_DEFAULT));
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a"], "node_only": true })),
    )
    .await
    .unwrap();
    n.write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap();
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("file")
    );
    // Shared by an override, then back to the file's node-only group.
    n.write(
        ManagedKind::UpstreamGroup,
        "default",
        Some(json!({ "members": ["a"] })),
    )
    .await
    .unwrap();
    n.write(ManagedKind::UpstreamGroup, "default", None)
        .await
        .unwrap();
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("file")
    );
    let run = n.running();
    let default = run
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default");
    assert_eq!(default.map(|g| g.node_only), Some(true));
}

// ---- OBS-015 (ADR-280): the Health reason `stored_settings_not_applied`

/// A group no node here has: a stored device that names it makes the merge refuse.
const NO_SUCH_GROUP: &str = "leak-marker-77";

/// An address of no device here.
const NO_SUCH_ADDRESS: &str = "192.0.2.99";

/// A stored device the merge refuses: it names a group nobody defined, and an address.
fn refused_device() -> serde_json::Value {
    json!({ "name": "kids-tv", "match": [NO_SUCH_ADDRESS], "groups": [NO_SUCH_GROUP] })
}

/// The reasons of the node's Health that say its stored settings are not applied.
fn not_applied(n: &Node) -> Vec<telltale_api::model::HealthReason> {
    n.api
        .health()
        .reasons
        .into_iter()
        .filter(|r| r.code == "stored_settings_not_applied")
        .collect()
}

/// Pins the cluster on this primary to the version it last applied (`pinned.json` next to
/// `applied.json`), as the pin command leaves the node's folder.
fn pin(n: &Node) {
    let cluster = telltale_cluster::node::dir_of(&data_dir(n));
    std::fs::copy(
        cluster.join("applied.json"),
        cluster.join(crate::rollout::PINNED),
    )
    .unwrap();
}

fn unpin(n: &Node) {
    let cluster = telltale_cluster::node::dir_of(&data_dir(n));
    std::fs::remove_file(cluster.join(crate::rollout::PINNED)).unwrap();
}

/// REQ: OBS-015 (ADR-280) — a reload whose merge of the stored settings is refused sets the Health
/// reason `stored_settings_not_applied` (degraded, the key path of the first error), and the node
/// keeps serving what the config files say: the configuration it runs is the files', the stored
/// device is not in it, and a device of the files still is.
#[tokio::test]
async fn obs_015_a_refused_merge_on_the_live_path_sets_the_reason_and_the_node_serves_its_files() {
    let n = Node::standalone(config(OWN));
    assert!(
        not_applied(&n).is_empty(),
        "nothing stored, nothing refused"
    );
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert!(
        n.falls_back(),
        "the merge is refused (the oracle's own merge)"
    );
    let found = not_applied(&n);
    assert_eq!(found.len(), 1, "once: {found:?}");
    assert_eq!(found[0].level, "degraded");
    assert_eq!(found[0].link.as_deref(), Some("#/settings?tab=system"));
    // The files have one device; the stored one would have been the second.
    assert_eq!(
        found[0].params.get("path"),
        Some(&telltale_api::health_overview::CodedParam::from(
            "client[1].groups[0]"
        )),
        "{found:?}"
    );
    assert!(!n.has_device("kids-tv"), "the stored device is not applied");
    assert!(n.has_device("homeassistant"), "the files' device is");
    assert_eq!(n.api.health().level, "degraded", "degraded and no worse");
    // The reason is the node's own and says so once, whatever the number of refused entries.
    n.store(
        crate::managed::CLIENT,
        "other",
        &json!({ "name": "other", "match": ["192.0.2.98"], "groups": [NO_SUCH_GROUP] }),
    );
    assert_eq!(not_applied(&n).len(), 1);
}

/// REQ: OBS-015 (ADR-280) — the next load or reload that is not refused clears the reason: the
/// stored settings are applied again and the Health page says nothing of it. A reload that is
/// refused again keeps it.
#[tokio::test]
async fn obs_015_the_next_reload_that_is_not_refused_clears_the_reason() {
    let n = Node::standalone(config(OWN));
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert_eq!(not_applied(&n).len(), 1);
    reload(&n.src);
    assert_eq!(not_applied(&n).len(), 1, "refused again: still there");
    // The way back, as the log line says it: remove the stored device.
    n.unstore(crate::managed::CLIENT, "kids-tv");
    assert!(!n.falls_back());
    assert!(not_applied(&n).is_empty(), "cleared by the reload");
    // A good stored device is applied, and nothing is said.
    n.store(
        crate::managed::CLIENT,
        "kids-tv",
        &device_row("kids-tv", &[NO_SUCH_ADDRESS]),
    );
    assert_eq!(not_applied(&n), vec![]);
    assert!(n.has_device("kids-tv"), "applied now");
}

/// REQ: OBS-015, CLU-013 (ADR-280) — a read of the pin's diff (`rollout::surface::pin_diff`, which
/// merges the stored settings onto the files to show what an unpin would publish) neither sets nor
/// clears the reason: only the load and the reload of the running node do.
#[tokio::test]
async fn obs_015_a_read_of_the_pins_diff_neither_sets_nor_clears_the_reason() {
    // Does not set: nothing refused when the node last loaded, a stored entry the merge refuses
    // saved since (no reload), and the cluster pinned: the read runs the refused merge.
    let n = Node::promoted_with_file(config(OWN), &config(INHERITED));
    assert_eq!(not_applied(&n), vec![]);
    pin(&n);
    n.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "kids-tv",
            &refused_device().to_string(),
            None,
            None,
            0,
            "earlier",
        )
        .unwrap();
    assert!(n.falls_back(), "the merge the read makes is refused");
    assert!(
        crate::rollout::surface::pin_diff(&n.src).is_some(),
        "the read ran"
    );
    assert!(
        not_applied(&n).is_empty(),
        "a read of the diff doesn't say the node runs without its stored settings"
    );
    assert!(n.src.stored_refused().is_none());

    // Does not clear: the reason is set (the load before the pin), the store is fixed by hand
    // (no reload) and the cluster is pinned; the read runs a merge that is not refused.
    let m = Node::promoted_with_file(config(OWN), &config(INHERITED));
    m.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert_eq!(not_applied(&m).len(), 1);
    m.auth
        .state()
        .delete_managed(crate::managed::CLIENT, "kids-tv", None)
        .unwrap();
    assert!(!m.falls_back());
    pin(&m);
    assert!(
        crate::rollout::surface::pin_diff(&m.src).is_some(),
        "the read ran"
    );
    assert_eq!(
        not_applied(&m).len(),
        1,
        "a read of the diff doesn't clear it"
    );
    // The reload does (here unpinned, so that it merges the stored settings and is not refused).
    unpin(&m);
    reload(&m.src);
    assert_eq!(not_applied(&m), vec![]);
}

/// REQ: OBS-015 (ADR-280) — the reason holds the key path of the first error and nothing else: not
/// the stored device's name, address or group, not the error's text, and no other parameter.
#[tokio::test]
async fn obs_015_the_reason_holds_no_value_and_no_address() {
    let n = Node::standalone(config(OWN));
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    let found = not_applied(&n);
    assert_eq!(found.len(), 1);
    let said = serde_json::to_string(&found).unwrap();
    for leak in [NO_SUCH_GROUP, NO_SUCH_ADDRESS, "kids-tv", "unknown group"] {
        assert!(!said.contains(leak), "`{leak}` in {said}");
    }
    assert_eq!(
        found[0].params.len(),
        1,
        "the path and nothing else: {said}"
    );
    // An address in a key path of its own is not carried: a stored entry whose error names no
    // plain key path says no path.
    let refused = crate::managed::Refused::of(&[format!("{NO_SUCH_ADDRESS}/24 value: no")]);
    assert_eq!(refused.path, None, "an address is not a key path");
    let refused = crate::managed::Refused::of(&[format!("record `{NO_SUCH_GROUP}`: bad")]);
    assert_eq!(refused.path, None, "a name in quotes is not a key path");
}

/// REQ: OBS-015, CLU-003 (ADR-051, ADR-243, ADR-280) — a primary promoted from replica, carrying on
/// from the version it last applied, runs that version with the files when the merge of the stored
/// settings is refused (what it keeps publishing, the shared sections it inherited, stays), and says
/// so; a reload that is not refused clears it.
#[tokio::test]
async fn obs_015_a_promoted_primary_that_carries_on_says_it_runs_without_its_stored_settings() {
    let n = Node::promoted(config(OWN), &config(INHERITED));
    assert_eq!(not_applied(&n), vec![]);
    assert!(n.has_device("tv"), "the inherited version is in use");
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert!(n.falls_back());
    let found = not_applied(&n);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].level, "degraded");
    assert!(!n.has_device("kids-tv"), "the stored device is not applied");
    assert!(n.has_device("tv"), "the inherited version still is");
    assert!(n.has_device("homeassistant"), "and the files' device");
    n.unstore(crate::managed::CLIENT, "kids-tv");
    assert_eq!(not_applied(&n), vec![]);
}

/// REQ: OBS-015, CLU-003 (ADR-047, ADR-280) — a replica that has applied a cluster version applies
/// no stored settings (its configuration is the files' node-only sections and the cluster's shared
/// ones), so nothing is refused and it says nothing, whatever the store holds; a primary that is
/// not promoted (its own files and entries) says it as a standalone node does.
#[tokio::test]
async fn obs_015_a_replica_that_applies_a_cluster_version_applies_no_stored_settings_so_it_refuses_none()
 {
    use telltale_cluster::node::Role;
    let n = Node::promoted(config(OWN), &config(INHERITED));
    save_role(&n, Role::Replica, 1);
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert!(
        not_applied(&n).is_empty(),
        "a replica that applies a cluster version doesn't merge what is stored"
    );
    assert!(!n.has_device("kids-tv"));
    let first = Node::first_primary(config(OWN));
    first.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert_eq!(not_applied(&first).len(), 1, "a primary on its own files");
}

/// REQ: OBS-015, CLU-003 (ADR-047, ADR-280) — a replica that has applied no cluster version yet, and
/// a node whose cluster version is not usable (it goes on with its own files), merge the stored
/// settings as a standalone node does, so a refusal of them is said there too.
#[tokio::test]
async fn obs_015_a_replica_without_a_usable_cluster_version_merges_the_stored_settings_and_can_say_so()
 {
    use telltale_cluster::node::Role;
    use telltale_cluster::sync::{ClusterManifest, blob_ref};
    // No version applied yet: nothing in `applied.json`.
    let none = Node::first_primary(config(OWN));
    save_role(&none, Role::Replica, 1);
    none.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert_eq!(not_applied(&none).len(), 1, "no applied version");
    none.unstore(crate::managed::CLIENT, "kids-tv");
    assert_eq!(not_applied(&none), vec![]);

    // A version applied, and the blob it names is not in the store: unusable.
    let n = Node::promoted(config(OWN), &config(INHERITED));
    save_role(&n, Role::Replica, 1);
    let path = telltale_cluster::node::dir_of(&data_dir(&n)).join("applied.json");
    let mut applied: ClusterManifest =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    applied.config = blob_ref("config.json", b"a version that was never stored");
    std::fs::write(&path, serde_json::to_vec_pretty(&applied).unwrap()).unwrap();
    n.store(crate::managed::CLIENT, "kids-tv", &refused_device());
    assert_eq!(not_applied(&n).len(), 1, "an unusable cluster version");
    assert!(!n.has_device("kids-tv"), "the files stand");
}

/// REQ: OBS-015 (ADR-280) — the load at start-up says what a reload says: the same read of the
/// files, stored by the same function. A node that starts with a stored setting the merge refuses
/// lists the reason from the start; with the files unread nothing was merged, so nothing is said;
/// a store the merge accepts says nothing.
#[tokio::test]
async fn obs_015_the_start_up_load_says_when_the_stored_settings_are_refused() {
    let n = Node::standalone(config(OWN));
    // Stored since the last load, with no reload: the flag is as that load left it.
    n.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "kids-tv",
            &refused_device().to_string(),
            None,
            None,
            0,
            "earlier",
        )
        .unwrap();
    assert_eq!(not_applied(&n), vec![]);
    let file = (*n.src.file_config.load_full()).clone();
    let start = |files_unread: bool| {
        n.src.set_running_checked(
            n.src.config.load_full(),
            crate::replication::notes_at_start(&file, files_unread),
        );
    };
    start(false);
    let found = not_applied(&n);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].level, "degraded");
    assert_eq!(
        found[0].params.get("path"),
        Some(&telltale_api::health_overview::CodedParam::from(
            "client[1].groups[0]"
        )),
        "{found:?}"
    );
    start(true);
    assert_eq!(not_applied(&n), vec![], "files unread: nothing was merged");
    start(false);
    assert_eq!(not_applied(&n).len(), 1);
    n.auth
        .state()
        .delete_managed(crate::managed::CLIENT, "kids-tv", None)
        .unwrap();
    start(false);
    assert_eq!(not_applied(&n), vec![], "a store the merge accepts");
}

/// REQ: OBS-015, UPS-011, CLU-003 (ADR-251, ADR-280) — the start-up and the reload put the running
/// configuration in force through one function, `Sources::set_running_checked`, with the value the
/// read of the files made (`LoadNotes`, which holds the refusal): the tests above run that function
/// and the reads; this scan holds the two production call sites to them. It reads the text of
/// `server.rs` (white space left out): in `serve`, the notes come from `notes_at_start` over the
/// node's own files and the `Sources` is built with `running` and `stored_refused` empty, then
/// `set_running_checked` fills them; in `reload`, the notes come from the same read as the
/// configuration and go into `set_running_checked` as they are. Neither names `LoadNotes` (a value
/// made there could leave the refusal out) or calls `set_running`, which takes no refusal. A site
/// rewritten in another shape fails this on purpose: change the scan with it.
#[test]
fn obs_015_the_start_up_and_the_reload_put_their_configuration_in_force_through_one_function() {
    let server = include_str!("server.rs");
    // One function's text, white space left out: from its signature to the closing brace at the margin.
    let text = |signature: &str| -> String {
        let from = server
            .find(signature)
            .unwrap_or_else(|| panic!("`{signature}` is not in server.rs"));
        let rest = &server[from..];
        let end = rest.find("\n}\n").map_or(rest.len(), |i| i + 3);
        rest[..end].split_whitespace().collect()
    };
    let serve = text("pub(crate) async fn serve(");
    let reload = text("async fn reload(");
    let once = |site: &str, text: &str, what: &str| {
        assert_eq!(
            text.matches(what).count(),
            1,
            "`{what}` must be in {site} exactly once"
        );
    };
    once(
        "serve",
        &serve,
        "letload_notes=crate::replication::notes_at_start(&own_files,files_unread);",
    );
    once("serve", &serve, "running:ArcSwapOption::empty(),");
    once("serve", &serve, "stored_refused:ArcSwapOption::empty(),");
    once(
        "serve",
        &serve,
        "sources.set_running_checked(running_config,load_notes);",
    );
    once(
        "reload",
        &reload,
        "let(new,notes)=crate::replication::effective_received_checked(&file);",
    );
    once(
        "reload",
        &reload,
        "sources.set_running_checked(Arc::new(new.clone()),notes);",
    );
    for (site, text) in [("serve", &serve), ("reload", &reload)] {
        once(site, text, "set_running_checked(");
        assert!(!text.contains(".set_running("), "{site} stores no refusal");
        assert!(
            !text.contains("LoadNotes"),
            "{site} makes no notes of its own"
        );
        assert!(
            !text.contains("stored_refused.store"),
            "{site}: only the one function stores it"
        );
    }
}

/// REQ: UPS-004 (ADR-281) — a `PUT /upstreams/{name}` or `PUT /upstream-groups/{name}` as the web UI
/// makes it: `body` stored under `name`, with `If-Match` set to the version `expect`.
fn ups_write(kind: ManagedKind, name: &str, body: serde_json::Value, expect: u64) -> ManagedWrite {
    ManagedWrite {
        kind,
        name: name.to_owned(),
        body: Some(body),
        dry_run: false,
        expect: Some(expect),
        by: "tests".to_owned(),
        simulate: None,
        by_admin: true,
    }
}

/// The body of `PUT /upstreams/{name}` for a suggested entry: the entry without its name.
fn ups_body(e: &telltale_api::model::UpstreamPresetEntry) -> serde_json::Value {
    let mut b = serde_json::to_value(e).unwrap();
    b.as_object_mut().unwrap().remove("name");
    b
}

/// What the node has stored for `kind` (`upstream`, `upstream_group`): each name and its body.
fn ups_rows(n: &Node, kind: &str) -> Vec<(String, String)> {
    n.auth
        .state()
        .managed(kind)
        .unwrap()
        .into_iter()
        .map(|m| (m.name, m.body))
        .collect()
}

/// REQ: UPS-004, API-002 (ADR-281) — a suggested set is saved by the calls the web UI makes, one
/// after the other, each with `If-Match` set to the version the last answer gave: each upstream of
/// the set (`PUT /upstreams/{name}`), then the group as it is now, read again from `config/entries`,
/// with the new members (`PUT /upstream-groups/{name}`). What results is explicit entries (the set's
/// ID is stored nowhere) and a group that keeps its other keys; repeating the upstream calls changes
/// nothing; a stale `If-Match` is refused with 412 and stores nothing.
// One story: upstreams, group, repeat, stale write.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ups_004_a_suggested_set_is_saved_by_the_calls_the_web_ui_makes() {
    use telltale_api::problem::Code;

    let n = Node::standalone(config(WITH_BACKUP));
    let presets = n.api.upstream_presets().unwrap();
    let set = presets
        .sets
        .iter()
        .find(|s| s.id == "cloudflare-tls")
        .unwrap();
    let names: Vec<&str> = set.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["cloudflare", "cloudflare-2"]);
    let put = ups_write;
    let body = ups_body;
    let rows = |kind: &str| ups_rows(&n, kind);

    // 1. Each upstream, with the version the last answer gave.
    let start = n.version();
    let mut version = start;
    for e in &set.entries {
        let c = n
            .api
            .write_managed(put(ManagedKind::Upstream, &e.name, body(e), version))
            .await
            .unwrap();
        assert!(c.applied && c.before.is_none(), "{} is new: {c:?}", e.name);
        assert!(c.config_version > version, "{} moves the version", e.name);
        version = c.config_version;
    }

    // 2. The group as it is now, with the new members after the old ones.
    let mut group = n
        .api
        .config_entries(Some("upstream_group"))
        .into_iter()
        .find(|g| g.name == "default")
        .and_then(|g| g.definition)
        .unwrap();
    assert_eq!(group["backup"], json!(["pub"]));
    let members = json!(["a", "b", "cloudflare", "cloudflare-2"]);
    let mut expected = group.clone();
    expected["members"] = members.clone();
    group["members"] = members;
    let c = n
        .api
        .write_managed(put(ManagedKind::UpstreamGroup, "default", group, version))
        .await
        .unwrap();
    assert!(c.applied, "{c:?}");
    version = c.config_version;
    assert_eq!(n.version(), version);

    // The configuration in effect: the entries as the set says, the group with its other keys.
    let run = n.running();
    let default = run
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    assert_eq!(serde_json::to_value(default).unwrap(), expected);
    for e in &set.entries {
        let u = run
            .upstream
            .iter()
            .find(|u| u.name.as_str() == e.name)
            .unwrap();
        assert_eq!(u.url.as_str(), e.url);
        assert_eq!(
            u.tls_server_name
                .as_ref()
                .map(telltale_config::SafeString::as_str),
            e.tls_server_name.as_deref()
        );
    }
    // Explicit entries: nothing stored says which set they came from.
    for (name, stored) in rows("upstream").into_iter().chain(rows("upstream_group")) {
        assert!(!stored.contains(&set.id), "{name}: {stored}");
    }

    // 3. The same upstream calls again, with the current version, leave everything as it was.
    let (stored, in_effect) = (
        rows("upstream"),
        serde_json::to_value(&run.upstream).unwrap(),
    );
    for e in &set.entries {
        let c = n
            .api
            .write_managed(put(ManagedKind::Upstream, &e.name, body(e), n.version()))
            .await
            .unwrap();
        assert!(c.applied, "{c:?}");
        assert_eq!(c.before, c.after, "{} is as it was", e.name);
    }
    assert_eq!(rows("upstream"), stored);
    let again = n.running();
    assert_eq!(serde_json::to_value(&again.upstream).unwrap(), in_effect);
    let default = again
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    assert_eq!(serde_json::to_value(default).unwrap(), expected);

    // 4. A stale `If-Match`, on an upstream and on the group: 412, nothing stored.
    let (now, stored) = (n.version(), (rows("upstream"), rows("upstream_group")));
    for (kind, name, definition) in [
        (ManagedKind::Upstream, "cloudflare", body(&set.entries[0])),
        (ManagedKind::UpstreamGroup, "default", expected.clone()),
    ] {
        let e = n
            .api
            .write_managed(put(kind, name, definition, start))
            .await
            .unwrap_err();
        assert_eq!((e.code, e.status), (Code::VersionConflict, 412), "{e:?}");
    }
    assert_eq!(n.version(), now);
    assert_eq!((rows("upstream"), rows("upstream_group")), stored);
}

/// REQ: UPS-004 (ADR-281, ADR-282) — the real backend answers with the catalog: the installer's seven
/// sets in menu order, as written; and the providers that need no ID of the person's own (21 of the
/// 23 presets), each with the protocols it offers (TLS, HTTPS, plain DNS) and the entries
/// `Preset::expand` makes, as JSON of the shape the web UI reads.
#[tokio::test]
async fn ups_004_the_backend_answers_with_the_catalog() {
    let n = Node::standalone(config(WITH_BACKUP));
    let presets = n.api.upstream_presets().unwrap();
    let ids: Vec<&str> = presets.sets.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "cloudflare-quad9-tls",
            "cloudflare-tls",
            "quad9-tls",
            "google-tls",
            "adguard-tls",
            "cloudflare-quad9-plain",
            "alidns-dnspod"
        ]
    );
    let choices: Vec<u8> = presets.sets.iter().map(|s| s.installer_choice).collect();
    assert_eq!(choices, [1, 2, 3, 4, 6, 7, 9]);
    let json_of = serde_json::to_value(&presets).unwrap();
    assert_eq!(
        json_of["sets"][0],
        json!({
            "id": "cloudflare-quad9-tls",
            "title": "Cloudflare and Quad9, encrypted (DNS over TLS), whichever is faster",
            "installerChoice": 1,
            "strategy": "fastest",
            "entries": [
                {"name": "cloudflare", "url": "tls://1.1.1.1:853",
                 "tls_server_name": "cloudflare-dns.com"},
                {"name": "quad9", "url": "tls://9.9.9.9:853",
                 "tls_server_name": "dns.quad9.net"}
            ]
        })
    );
    // A set with a host name has its bootstrap servers.
    assert_eq!(
        json_of["sets"][6]["entries"][2],
        json!({"name": "tencent", "url": "tls://dot.pub:853", "bootstrap": ["119.29.29.29"]})
    );

    assert_eq!(presets.providers.len(), 21);
    let provider = |id: &str| presets.providers.iter().find(|p| p.id == id);
    assert!(provider("nextdns").is_none() && provider("controld").is_none());
    assert_eq!(
        serde_json::to_value(provider("quad9").unwrap()).unwrap(),
        json!({
            "id": "quad9",
            "name": "Quad9 (filtered, DNSSEC)",
            "homepage": "https://quad9.net/",
            "filtering": "malware",
            "dnssec": true,
            "ecs": false,
            "protocols": [
                {"protocol": "tls", "entries": [
                    {"name": "quad9-tls-1", "url": "tls://9.9.9.9",
                     "tls_server_name": "dns.quad9.net"},
                    {"name": "quad9-tls-2", "url": "tls://149.112.112.112",
                     "tls_server_name": "dns.quad9.net"}]},
                {"protocol": "https", "entries": [
                    {"name": "quad9-https-1", "url": "https://dns.quad9.net/dns-query",
                     "bootstrap": ["9.9.9.9", "149.112.112.112"]}]},
                {"protocol": "udp", "entries": [
                    {"name": "quad9-udp-1", "url": "udp://9.9.9.9"},
                    {"name": "quad9-udp-2", "url": "udp://149.112.112.112"}]}
            ]
        })
    );
    // A provider with plain DNS only offers that; one without DNS over TLS offers the others.
    let protocols = |id: &str| -> Vec<String> {
        provider(id)
            .unwrap()
            .protocols
            .iter()
            .map(|p| p.protocol.clone())
            .collect()
    };
    assert_eq!(protocols("alidns"), ["udp"]);
    assert_eq!(protocols("opendns"), ["https", "udp"]);
}

/// The members of the group `name` that the node runs with now.
fn ups_members(n: &Node, name: &str) -> Vec<String> {
    n.running()
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == name)
        .map(|g| g.members.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}

/// The upstream `name` as the node runs it now, as JSON.
fn ups_running(n: &Node, name: &str) -> serde_json::Value {
    let run = n.running();
    let found = run.upstream.iter().find(|u| u.name.as_str() == name);
    serde_json::to_value(found.unwrap_or_else(|| panic!("no upstream `{name}` in effect"))).unwrap()
}

/// REQ: UPS-004, API-002 (ADR-281) — a suggested entry whose name an upstream already has replaces
/// it whole (`PUT /upstreams/{name}` is not a merge): `cloudflare` saved as DNS over TLS, put in the
/// group `default`, then saved again as plain DNS, changes the stored row and what runs (the
/// certificate name is gone) while the group still lists it and is not written.
#[tokio::test]
async fn ups_004_saving_an_entry_of_an_existing_name_replaces_that_upstream() {
    let n = Node::standalone(config(WITH_BACKUP));
    let tls = json!({"url": "tls://1.1.1.1:853", "tls_server_name": "cloudflare-dns.com"});
    let plain = json!({"url": "udp://1.1.1.1"});

    // `cloudflare` as DNS over TLS, and listed in the group `default` as the page lists it.
    let c = n
        .api
        .write_managed(ups_write(
            ManagedKind::Upstream,
            "cloudflare",
            tls,
            n.version(),
        ))
        .await
        .unwrap();
    assert!(c.applied && c.before.is_none(), "{c:?}");
    let mut group = n
        .api
        .config_entries(Some("upstream_group"))
        .into_iter()
        .find(|g| g.name == "default")
        .and_then(|g| g.definition)
        .unwrap();
    group["members"] = json!(["a", "b", "cloudflare"]);
    n.api
        .write_managed(ups_write(
            ManagedKind::UpstreamGroup,
            "default",
            group,
            c.config_version,
        ))
        .await
        .unwrap();
    assert_eq!(ups_members(&n, "default"), ["a", "b", "cloudflare"]);
    let shown = ups_running(&n, "cloudflare");
    assert_eq!(shown["url"], "tls://1.1.1.1:853");
    assert_eq!(shown["tls_server_name"], "cloudflare-dns.com");
    let (stored, group_rows) = (ups_rows(&n, "upstream"), ups_rows(&n, "upstream_group"));

    // The same name as plain DNS: one row, replaced; nothing of the first body is kept.
    let c = n
        .api
        .write_managed(ups_write(
            ManagedKind::Upstream,
            "cloudflare",
            plain,
            n.version(),
        ))
        .await
        .unwrap();
    assert!(c.applied && c.before.is_some(), "{c:?}");
    assert_ne!(c.before, c.after, "{c:?}");
    let rows = ups_rows(&n, "upstream");
    assert_ne!(rows, stored, "the stored row changed");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (name, body) = &rows[0];
    assert_eq!(name, "cloudflare");
    // (The stored body is the whole upstream, so other keys are there; the first body's are not.)
    assert!(
        body.contains(r#""url":"udp://1.1.1.1""#)
            && !body.contains("tls://")
            && !body.contains("tls_server_name")
            && !body.contains("cloudflare-dns.com"),
        "{body}"
    );
    let shown = ups_running(&n, "cloudflare");
    assert_eq!(shown["url"], "udp://1.1.1.1");
    assert!(shown["tls_server_name"].is_null(), "{shown}");
    let run = n.running();
    assert_eq!(
        run.upstream
            .iter()
            .filter(|u| u.name.as_str() == "cloudflare")
            .count(),
        1,
        "one upstream of that name"
    );
    assert_eq!(ups_members(&n, "default"), ["a", "b", "cloudflare"]);
    assert_eq!(
        ups_rows(&n, "upstream_group"),
        group_rows,
        "the group is not written"
    );
}

/// REQ: UPS-004, API-002 (ADR-281, ADR-069) — an entry named like an upstream a config file defines
/// (`a`, plain DNS there) replaces it: it is saved as an override, what runs is the new entry, and
/// the group that lists the name still does.
#[tokio::test]
async fn ups_004_saving_an_entry_of_a_config_file_upstreams_name_overrides_it() {
    let n = Node::standalone(config(WITH_BACKUP));
    assert_eq!(
        source_of(&n, "upstream", "a").as_deref(),
        Some("file"),
        "the file's own upstream"
    );
    n.api
        .write_managed(ups_write(
            ManagedKind::Upstream,
            "a",
            json!({"url": "tls://9.9.9.9:853", "tls_server_name": "dns.quad9.net"}),
            n.version(),
        ))
        .await
        .unwrap();
    assert_eq!(source_of(&n, "upstream", "a").as_deref(), Some("override"));
    let shown = ups_running(&n, "a");
    assert_eq!(shown["url"], "tls://9.9.9.9:853");
    assert_eq!(shown["tls_server_name"], "dns.quad9.net");
    assert_eq!(ups_members(&n, "default"), ["a", "b"]);
}

/// REQ: UPS-004, API-002 (ADR-281) — an entry whose URL holds a host name is saved with its bootstrap
/// servers, as the page sends it: the installer's choice 9 (`tencent`, `tls://dot.pub:853` with
/// `119.29.29.29`) and a provider's DNS over HTTPS entry (Cloudflare's, with its two addresses) go
/// through `PUT /upstreams/{name}` and are read back, in what runs and in `config/entries`.
#[tokio::test]
async fn ups_004_a_host_name_entry_is_saved_with_its_bootstrap_servers() {
    let n = Node::standalone(config(WITH_BACKUP));
    let presets = n.api.upstream_presets().unwrap();
    let tencent = presets
        .sets
        .iter()
        .find(|s| s.installer_choice == 9)
        .and_then(|s| s.entries.iter().find(|e| e.name == "tencent"))
        .unwrap();
    let doh = presets
        .providers
        .iter()
        .find(|p| p.id == "cloudflare")
        .and_then(|p| p.protocols.iter().find(|p| p.protocol == "https"))
        .map(|p| &p.entries[0])
        .unwrap();
    for (entry, url, bootstrap) in [
        (tencent, "tls://dot.pub:853", vec!["119.29.29.29"]),
        (
            doh,
            "https://cloudflare-dns.com/dns-query",
            vec!["1.1.1.1", "1.0.0.1"],
        ),
    ] {
        assert_eq!(entry.url, url);
        assert_eq!(entry.bootstrap, bootstrap, "{}", entry.name);
        let c = n
            .api
            .write_managed(ups_write(
                ManagedKind::Upstream,
                &entry.name,
                ups_body(entry),
                n.version(),
            ))
            .await
            .unwrap();
        assert!(c.applied && c.before.is_none(), "{}: {c:?}", entry.name);
        // What runs.
        let running = ups_running(&n, &entry.name);
        assert_eq!(running["url"], url, "{}", entry.name);
        assert_eq!(running["bootstrap"], json!(bootstrap), "{}", entry.name);
        // What `config/entries` shows for it.
        let shown = n
            .api
            .config_entries(Some("upstream"))
            .into_iter()
            .find(|e| e.name == entry.name)
            .and_then(|e| e.definition)
            .unwrap();
        assert_eq!(shown["url"], url, "{}", entry.name);
        assert_eq!(shown["bootstrap"], json!(bootstrap), "{}", entry.name);
    }
}

/// REQ: UPS-004, API-002 (ADR-281) — saving a set on a node that has no group `default` creates it:
/// the page sends the set's strategy and the names of its entries after the entries themselves, and
/// the group is added (not an override of a file's), runs with those members, and leaves the files'
/// other group as it was.
#[tokio::test]
async fn ups_004_saving_a_set_creates_the_default_group_when_there_is_none() {
    let n = Node::standalone(config(WITHOUT_DEFAULT));
    assert!(
        n.api
            .config_entries(Some("upstream_group"))
            .iter()
            .all(|g| g.name != "default"),
        "the node starts without a `default`"
    );
    let presets = n.api.upstream_presets().unwrap();
    let set = presets
        .sets
        .iter()
        .find(|s| s.id == "cloudflare-quad9-tls")
        .unwrap();
    let mut version = n.version();
    for e in &set.entries {
        let c = n
            .api
            .write_managed(ups_write(
                ManagedKind::Upstream,
                &e.name,
                ups_body(e),
                version,
            ))
            .await
            .unwrap();
        assert!(c.applied && c.before.is_none(), "{}: {c:?}", e.name);
        version = c.config_version;
    }
    let members: Vec<&str> = set.entries.iter().map(|e| e.name.as_str()).collect();
    let c = n
        .api
        .write_managed(ups_write(
            ManagedKind::UpstreamGroup,
            "default",
            json!({"members": members, "strategy": set.strategy}),
            version,
        ))
        .await
        .unwrap();
    assert!(c.applied && c.before.is_none(), "{c:?}");
    assert_eq!(
        source_of(&n, "upstream_group", "default").as_deref(),
        Some("added")
    );
    let run = n.running();
    let default = run
        .upstream_group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    let shown = serde_json::to_value(default).unwrap();
    assert_eq!(shown["members"], json!(["cloudflare", "quad9"]));
    assert_eq!(shown["strategy"], "fastest");
    assert_eq!(
        ups_members(&n, "edge"),
        ["b"],
        "the files' group is as it was"
    );
}

// ---- API-002, DNS-018, OPS-004 (ADR-284): the cluster-shared configuration sections.

/// A node whose config files define the zone `lab.example.com` with one inline record.
const WITH_A_ZONE: &str = r#"
[[client]]
name = "homeassistant"
match = ["192.168.0.5"]

[[zone]]
name = "lab.example.com"

[[zone.record]]
name = "nas.lab.example.com"
type = "A"
value = "192.0.2.5"
"#;

/// REQ: DNS-018, API-002 (ADR-284) — an inline zone's records are read as the reload reads them
/// before anything is stored: a value that is not of its type, a CNAME next to another record, and
/// a zone `file` are each refused (422) with nothing stored and nothing replicated; a good zone is
/// stored, and the configuration still applies afterwards.
#[tokio::test]
async fn dns_018_a_zone_record_that_would_not_load_is_refused_before_it_is_stored() {
    let n = Node::standalone(config(OWN));
    let version = n.version();
    let bad = [
        (
            "a value that is not an address",
            json!({ "record": [
                { "name": "a.home.example.com", "type": "A", "value": "nope" }
            ] }),
        ),
        (
            "a CNAME next to another record",
            json!({ "record": [
                { "name": "www.home.example.com", "type": "A", "value": "192.0.2.1" },
                { "name": "www.home.example.com", "type": "CNAME", "value": "a.home.example.com" }
            ] }),
        ),
        ("a zone file", json!({ "file": "/data/example.zone" })),
    ];
    for (what, body) in bad {
        let e = n
            .write(ManagedKind::Zone, "home.example.com", Some(body.clone()))
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{what}: {e:?}");
        assert_eq!(n.version(), version, "{what}: nothing is stored");
        assert!(n.stored(crate::managed::ZONE).is_empty(), "{what}");
        // The same refusal on a dry run.
        let dry = n
            .api
            .write_managed(ManagedWrite {
                kind: ManagedKind::Zone,
                name: "home.example.com".into(),
                body: Some(body),
                dry_run: true,
                expect: None,
                by: "tests".into(),
                simulate: None,
                by_admin: true,
            })
            .await
            .unwrap_err();
        assert_eq!(dry.status, 422, "{what}: dry run: {dry:?}");
    }
    let bad_a = n
        .write(
            ManagedKind::Zone,
            "home.example.com",
            Some(json!({ "record": [
                { "name": "a.home.example.com", "type": "A", "value": "nope" }
            ] })),
        )
        .await
        .unwrap_err();
    assert!(
        bad_a.detail.contains("nope") || bad_a.detail.contains("a.home.example.com"),
        "the refusal names the record: {}",
        bad_a.detail
    );
    let good = json!({ "record": [
        { "name": "nas.home.example.com", "type": "A", "value": "192.0.2.10" }
    ] });
    let c = n
        .write(ManagedKind::Zone, "home.example.com", Some(good))
        .await
        .unwrap();
    assert!(c.applied, "{c:?}");
    assert_eq!(n.stored(crate::managed::ZONE), ["home.example.com"]);
    assert!(!n.falls_back(), "the stored zone applies");
}

/// REQ: DNS-018, API-002 (ADR-284) — a zone's name is matched without regard to case: a write under
/// another spelling replaces the zone (a zone the files define keeps the files' spelling, and its
/// write replaces the whole zone), a DELETE under another spelling finds it, and a DELETE of a name
/// no zone has is a 404.
#[tokio::test]
async fn dns_018_zone_names_match_without_regard_to_case() {
    let n = Node::standalone(config(WITH_A_ZONE));
    let new_records = json!({ "record": [
        { "name": "printer.lab.example.com", "type": "A", "value": "192.0.2.77" }
    ] });
    n.write(
        ManagedKind::Zone,
        "LAB.Example.COM",
        Some(new_records.clone()),
    )
    .await
    .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), ["lab.example.com"]);
    let run = n.running();
    let zone = run
        .zone
        .iter()
        .find(|z| z.name.as_str() == "lab.example.com")
        .unwrap();
    assert_eq!(zone.record.len(), 1, "the write replaced the whole zone");
    assert_eq!(zone.record[0].name.as_str(), "printer.lab.example.com");
    // A DELETE under another spelling reverts it to the files' zone.
    n.write(ManagedKind::Zone, "Lab.Example.Com", None)
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), Vec::<String>::new());
    assert_eq!(
        n.running()
            .zone
            .iter()
            .find(|z| z.name.as_str() == "lab.example.com")
            .map(|z| z.record[0].name.as_str().to_owned())
            .as_deref(),
        Some("nas.lab.example.com")
    );
    // A new zone is stored in lower case.
    let refused = n
        .write(ManagedKind::Zone, "Other.Example.COM", Some(new_records))
        .await
        .unwrap_err();
    assert_eq!(refused.status, 422, "{refused:?}");
    assert!(
        refused.detail.contains("not under other.example.com"),
        "its record is not under the zone: {refused:?}"
    );
    let ok = json!({ "record": [
        { "name": "x.other.example.com", "type": "A", "value": "192.0.2.78" }
    ] });
    n.write(ManagedKind::Zone, "Other.Example.COM", Some(ok))
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), ["other.example.com"]);
    // A name no zone has.
    let e = n
        .write(ManagedKind::Zone, "nothing.example.com", None)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404, "{e:?}");
}

/// REQ: DNS-018, API-002 (ADR-284) — a trailing dot (the root label) is the same zone: a write
/// under `lab.example.com.` finds the zone the files define as `lab.example.com` (and keeps its
/// spelling), a DELETE under it reverts the write, and a new zone is stored without the dot.
#[tokio::test]
async fn dns_018_a_trailing_dot_names_the_same_zone() {
    let n = Node::standalone(config(WITH_A_ZONE));
    let body = json!({ "record": [
        { "name": "printer.lab.example.com", "type": "A", "value": "192.0.2.77" }
    ] });
    n.write(ManagedKind::Zone, "lab.example.com.", Some(body))
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), ["lab.example.com"]);
    n.write(ManagedKind::Zone, "LAB.example.com.", None)
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), Vec::<String>::new());
    let new = json!({ "record": [
        { "name": "x.other.example.com", "type": "A", "value": "192.0.2.78" }
    ] });
    n.write(ManagedKind::Zone, "Other.Example.COM.", Some(new))
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), ["other.example.com"]);
    n.write(ManagedKind::Zone, "other.example.com", None)
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), Vec::<String>::new());
}

/// REQ: DNS-018, API-002 (ADR-284) — a write that replaces a zone the configuration loads from a
/// zone file says so in its warnings (a dry run too), because the file's records are not shown by
/// the editors and are no longer answered; a zone with inline records only, a new zone, and a write
/// over a zone that is already replaced carry no such warning.
#[tokio::test]
async fn dns_018_a_write_over_a_zone_loaded_from_a_file_warns_that_it_replaces_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let zone_file = dir.path().join("lab.zone");
    std::fs::write(
        &zone_file,
        "$ORIGIN lab.example.com.\n$TTL 300\nnas IN A 192.0.2.5\n",
    )
    .unwrap();
    let toml = format!(
        "[[zone]]\nname = \"lab.example.com\"\nfile = \"{}\"\n\n{}",
        zone_file.display(),
        r#"
[[zone]]
name = "inline.example.com"

[[zone.record]]
name = "a.inline.example.com"
type = "A"
value = "192.0.2.6"
"#
    );
    let n = Node::standalone(config(&toml));
    let body =
        |name: &str| json!({ "record": [{ "name": name, "type": "A", "value": "192.0.2.9" }] });
    let said = |c: &ConfigChange| {
        c.warnings
            .iter()
            .any(|w| w.contains("loaded from a zone file") && w.contains("lab.example.com"))
    };
    let version = n.version();
    let dry = n
        .api
        .write_managed(ManagedWrite {
            kind: ManagedKind::Zone,
            name: "Lab.Example.Com".into(),
            body: Some(body("printer.lab.example.com")),
            dry_run: true,
            expect: None,
            by: "tests".into(),
            simulate: None,
            by_admin: false,
        })
        .await
        .unwrap();
    assert!(!dry.applied && said(&dry), "{:?}", dry.warnings);
    assert_eq!(n.version(), version, "a dry run stores nothing");
    // Applied: warned. The zone is the inline one now, so a second write is not.
    let first = n
        .write(
            ManagedKind::Zone,
            "lab.example.com",
            Some(body("printer.lab.example.com")),
        )
        .await
        .unwrap();
    assert!(first.applied && said(&first), "{:?}", first.warnings);
    let second = n
        .write(
            ManagedKind::Zone,
            "lab.example.com",
            Some(body("scanner.lab.example.com")),
        )
        .await
        .unwrap();
    assert!(!said(&second), "{:?}", second.warnings);
    // An inline zone of the files, and a new zone.
    for (name, record) in [
        ("inline.example.com", "b.inline.example.com"),
        ("new.example.com", "c.new.example.com"),
    ] {
        let c = n
            .write(ManagedKind::Zone, name, Some(body(record)))
            .await
            .unwrap();
        assert!(
            !c.warnings.iter().any(|w| w.contains("zone file")),
            "{name}: {:?}",
            c.warnings
        );
    }
    // A DELETE brings the file's zone back: nothing is replaced, nothing is said.
    let back = n
        .write(ManagedKind::Zone, "lab.example.com", None)
        .await
        .unwrap();
    assert!(!said(&back), "{:?}", back.warnings);
}

/// REQ: OPS-005, API-002 (ADR-284, ADR-048) — on a node of a cluster whose configuration comes from
/// Git, the real backend refuses the new settings and zone writes with `409 gitops_managed` before
/// anything is planned: `[access]` (an administrator's), `[special]` (an operator's) and a zone,
/// each written, dry-run and removed, with nothing stored and the version unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_005_the_new_settings_and_zones_answer_409_gitops_managed_on_the_real_backend() {
    let (n, member) = Node::first_primary_with_member_on(config(OWN), "0.1.0");
    member.seen().await;
    let version = n.version();
    let write = |kind: ManagedKind, name: &str, body: Option<serde_json::Value>, dry: bool| {
        n.api.write_managed(ManagedWrite {
            kind,
            name: name.to_owned(),
            body,
            dry_run: dry,
            expect: None,
            by: "tests".to_owned(),
            simulate: None,
            by_admin: true,
        })
    };
    let cases = [
        (
            ManagedKind::Access,
            "default",
            json!({ "allowed_networks": ["10.0.0.0/8"] }),
        ),
        (
            ManagedKind::Special,
            "default",
            json!({ "block_firefox_canary": false }),
        ),
        (
            ManagedKind::Zone,
            "home.example.com",
            json!({ "record": [
                { "name": "nas.home.example.com", "type": "A", "value": "192.0.2.10" }
            ] }),
        ),
    ];
    // The control: before the cluster says its configuration comes from Git, a dry run is planned.
    for (kind, name, body) in &cases {
        let c = write(*kind, name, Some(body.clone()), true).await.unwrap();
        assert!(!c.applied, "{kind:?}: {c:?}");
    }
    telltale_cluster::node::Identity::load(&data_dir(&n))
        .unwrap()
        .unwrap()
        .save_authority("gitops")
        .unwrap();
    for (kind, name, body) in &cases {
        for (what, body, dry) in [
            ("write", Some(body.clone()), false),
            ("dry run", Some(body.clone()), true),
            ("removal", None, false),
        ] {
            let e = write(*kind, name, body, dry).await.unwrap_err();
            assert_eq!(e.status, 409, "{kind:?} {what}: {e:?}");
            assert_eq!(
                e.code,
                telltale_api::problem::Code::GitopsManaged,
                "{kind:?} {what}: {e:?}"
            );
        }
    }
    assert_eq!(n.version(), version, "nothing is stored");
    for kind in [
        crate::managed::ACCESS,
        crate::managed::SPECIAL,
        crate::managed::ZONE,
    ] {
        assert!(n.stored(kind).is_empty(), "{kind}");
    }
}

/// REQ: OPS-004, API-002 (ADR-284) — `[updates] index_url` is an http:// or https:// address with
/// no user name or password: another scheme, no scheme, and an address with a login are refused
/// (422, and the refusal does not repeat the login); a plain address is stored and shown as given.
#[tokio::test]
async fn ops_004_the_update_index_address_has_no_login_and_is_http_or_https() {
    let n = Node::standalone(config(OWN));
    let version = n.version();
    for bad in [
        "https://user:pw-1234@mirror.example/index.json",
        "https://key-5678@mirror.example/index.json",
        "http://user:pw-1234@10.0.0.9:8080/index.json",
        "ftp://mirror.example/index.json",
        "file:///data/index.json",
        "mirror.example/index.json",
    ] {
        let e = n
            .write(
                ManagedKind::Updates,
                "default",
                Some(json!({ "check": true, "index_url": bad })),
            )
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{bad}: {e:?}");
        let text = said(&e);
        assert!(
            !text.contains("pw-1234") && !text.contains("key-5678"),
            "{bad}: the refusal repeats no login: {text}"
        );
        assert_eq!(n.version(), version, "{bad}: nothing is stored");
    }
    let c = n
        .write(
            ManagedKind::Updates,
            "default",
            Some(json!({ "check": true, "index_url": "https://mirror.example/index.json" })),
        )
        .await
        .unwrap();
    assert_eq!(
        c.after.as_ref().unwrap()["index_url"],
        "https://mirror.example/index.json"
    );
    // An empty address is the same as none.
    let c = n
        .write(
            ManagedKind::Updates,
            "default",
            Some(json!({ "check": true, "index_url": "" })),
        )
        .await
        .unwrap();
    assert!(c.after.as_ref().unwrap().get("index_url").is_none());
}

/// REQ: OBS-010, API-002 (ADR-284) — `[alerts] interval_secs` is 5 seconds to 24 hours: a longer or
/// shorter interval is refused (422), the limits themselves are stored.
#[tokio::test]
async fn obs_010_the_alert_interval_is_at_most_a_day() {
    let n = Node::standalone(config(OWN));
    for secs in [4_u32, 86_401, 4_000_000] {
        let e = n
            .write(
                ManagedKind::AlertsSettings,
                "default",
                Some(json!({ "interval_secs": secs })),
            )
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{secs}: {e:?}");
    }
    let e = n
        .write(
            ManagedKind::AlertsSettings,
            "default",
            Some(json!({ "interval_secs": 86_401 })),
        )
        .await
        .unwrap_err();
    assert!(e.detail.contains("86400"), "{}", e.detail);
    for secs in [5_u32, 86_400] {
        n.write(
            ManagedKind::AlertsSettings,
            "default",
            Some(json!({ "interval_secs": secs })),
        )
        .await
        .unwrap();
        assert_eq!(n.running().alerts.interval_secs, secs);
    }
}

/// REQ: FLT-017, API-002 (ADR-284) — the file-only fields of `[kubernetes]` (`enabled`, `map`) get
/// the same "configuration file only" refusal as every other file-only field, not a parser's
/// "unknown field"; the settings the API owns are stored.
#[tokio::test]
async fn flt_017_the_kubernetes_file_only_fields_say_so() {
    let n = Node::standalone(config(OWN));
    for body in [
        json!({ "enabled": true }),
        json!({ "namespaces": ["media"], "map": [{ "namespace": "media", "group": "kids" }] }),
    ] {
        let e = n
            .write(ManagedKind::KubernetesSettings, "default", Some(body))
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{e:?}");
        assert!(
            e.detail.contains("configuration file") && !e.detail.contains("unknown field"),
            "{}",
            e.detail
        );
    }
    n.write(
        ManagedKind::KubernetesSettings,
        "default",
        Some(json!({ "namespaces": ["media"] })),
    )
    .await
    .unwrap();
}

/// A write to the anomaly detector settings, dry or not, as an administrator.
async fn anomaly_write(
    n: &Node,
    body: Option<serde_json::Value>,
    dry_run: bool,
) -> Result<ConfigChange, Problem> {
    n.api
        .write_managed(ManagedWrite {
            kind: ManagedKind::AnomalySettings,
            name: "default".into(),
            body,
            dry_run,
            expect: None,
            by: "tests".into(),
            simulate: None,
            by_admin: true,
        })
        .await
}

/// REQ: OBS-047, API-002 (ADR-305) — a write to the anomaly detector settings is checked: a floor
/// above the engine's count, a kind listed twice, a kind that does not exist and a key that does
/// not belong are refused with the key named, and a dry run stores nothing; the warnings say when
/// every kind is off (and that `enabled = false` is the way to turn detection off), and when the
/// engine does not run on this node.
#[tokio::test]
async fn obs_047_put_anomaly_settings_validates_and_plans() {
    let n = Node::standalone(config(OWN));
    let version = n.version();
    for (body, key) in [
        (json!({ "volume_floor": 65_536 }), "volume_floor"),
        (json!({ "disabled_kinds": ["drift", "drift"] }), "drift"),
        (
            json!({ "disabled_kinds": ["no_such_kind"] }),
            "no_such_kind",
        ),
        (json!({ "sensitivity": "high" }), "sensitivity"),
    ] {
        let e = anomaly_write(&n, Some(body.clone()), true)
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{body}: {e:?}");
        assert!(e.detail.contains(key), "{body}: {}", e.detail);
    }
    // A negative, fractional or text floor is refused too (the body is typed).
    for body in [
        json!({ "volume_floor": -1 }),
        json!({ "volume_floor": 2.5 }),
        json!({ "volume_floor": "500" }),
    ] {
        let e = anomaly_write(&n, Some(body.clone()), true)
            .await
            .unwrap_err();
        assert_eq!(e.status, 422, "{body}: {e:?}");
    }
    let ok = anomaly_write(
        &n,
        Some(json!({ "disabled_kinds": ["drift"], "volume_floor": 500 })),
        true,
    )
    .await
    .unwrap();
    assert!(!ok.applied, "{ok:?}");
    // Nothing to warn of about the anomaly settings themselves (the upstream warning is the
    // fixture's).
    assert!(
        ok.warnings
            .iter()
            .all(|w| !w.contains("anomaly") && !w.contains("switched off")),
        "{:?}",
        ok.warnings
    );
    assert_eq!(ok.after.unwrap()["volume_floor"], 500);
    assert_eq!(
        n.stored(crate::managed::ANOMALY_SETTINGS),
        Vec::<String>::new()
    );
    assert_eq!(n.version(), version);
    // The boundary itself is accepted.
    anomaly_write(&n, Some(json!({ "volume_floor": 65_535 })), true)
        .await
        .unwrap();
    // Every kind off: the warning points at `enabled = false`.
    let all = anomaly_write(
        &n,
        Some(json!({ "disabled_kinds": [
            "rate_spike", "domain_volume", "drift", "beacon",
            "nxdomain_storm", "dga", "chatty_loop", "reverse_sweep"
        ] })),
        true,
    )
    .await
    .unwrap();
    assert!(
        all.warnings.iter().any(|w| w.contains("enabled = false")),
        "{:?}",
        all.warnings
    );
    // A node whose query log hides names runs no engine: the write is stored, and the warning says
    // it has no effect there yet.
    let mut hidden = config(OWN);
    hidden.telemetry.qlog.privacy_level = 1;
    let h = Node::standalone(hidden);
    let w = anomaly_write(&h, Some(json!({ "volume_floor": 500 })), true)
        .await
        .unwrap();
    assert!(
        w.warnings.iter().any(|w| w.contains("isn't running")),
        "{:?}",
        w.warnings
    );
}

/// REQ: OBS-047, API-002 (ADR-305) — a write replaces both keys (a key left out takes its default,
/// so a body with only `volume_floor` shadows the file's `disabled_kinds`), the file's other keys
/// stay, a removal gives both back to the file, and a removal with nothing stored is a 404.
#[tokio::test]
async fn obs_047_a_put_replaces_both_keys() {
    let mut own = config(OWN);
    own.telemetry.anomaly.disabled_kinds = vec![telltale_config::AnomalyKind::Drift];
    own.telemetry.anomaly.volume_floor = 300;
    own.telemetry.anomaly.learning_days = 3;
    let n = Node::standalone(own);
    let a = |n: &Node| n.running().telemetry.anomaly.clone();
    n.write(
        ManagedKind::AnomalySettings,
        "default",
        Some(json!({ "volume_floor": 600 })),
    )
    .await
    .unwrap();
    let now = a(&n);
    assert!(now.disabled_kinds.is_empty(), "{:?}", now.disabled_kinds);
    assert_eq!((now.volume_floor, now.learning_days), (600, 3));
    n.write(
        ManagedKind::AnomalySettings,
        "default",
        Some(json!({ "disabled_kinds": ["dga"] })),
    )
    .await
    .unwrap();
    let now = a(&n);
    assert_eq!(now.disabled_kinds, [telltale_config::AnomalyKind::Dga]);
    assert_eq!((now.volume_floor, now.learning_days), (0, 3));
    let gone = n
        .write(ManagedKind::AnomalySettings, "default", None)
        .await
        .unwrap();
    assert!(gone.applied, "{gone:?}");
    let now = a(&n);
    assert_eq!(now.disabled_kinds, [telltale_config::AnomalyKind::Drift]);
    assert_eq!((now.volume_floor, now.learning_days), (300, 3));
    let e = n
        .write(ManagedKind::AnomalySettings, "default", None)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404, "{e:?}");
    // Only the one name exists.
    let e = n
        .write(ManagedKind::AnomalySettings, "other", Some(json!({})))
        .await
        .unwrap_err();
    assert_eq!(e.status, 404, "{e:?}");
}

/// REQ: OBS-047, API-002 (ADR-305) — the settings are one entry of `config/entries`
/// (`kind=anomaly_settings`): `file` while nothing is stored, `override` after a write, with the
/// two keys as the definition.
#[tokio::test]
async fn obs_047_the_entry_is_listed_with_its_source() {
    let mut own = config(OWN);
    own.telemetry.anomaly.volume_floor = 300;
    let n = Node::standalone(own);
    let entry = |n: &Node| {
        let e = n.api.config_entries(Some("anomaly_settings"));
        assert_eq!(e.len(), 1, "{e:?}");
        e.into_iter().next().unwrap()
    };
    let e = entry(&n);
    assert_eq!((e.name.as_str(), e.source.as_str()), ("default", "file"));
    assert_eq!(e.definition.unwrap()["volume_floor"], 300);
    n.write(
        ManagedKind::AnomalySettings,
        "default",
        Some(json!({ "disabled_kinds": ["beacon"], "volume_floor": 800 })),
    )
    .await
    .unwrap();
    let e = entry(&n);
    assert_eq!(e.source, "override");
    let def = e.definition.unwrap();
    assert_eq!(def["volume_floor"], 800);
    assert_eq!(def["disabled_kinds"], json!(["beacon"]));
    // It is not among the kinds only an administrator reads: an operator's list has it too.
    assert!(!telltale_api::ADMIN_ONLY_ENTRY_KINDS.contains(&"anomaly_settings"));
}

/// REQ: OBS-047, API-002 (ADR-305, ADR-048) — on a node of a cluster whose configuration comes from
/// Git the write, its dry run and its removal answer `409 gitops_managed` with nothing stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obs_047_a_gitops_cluster_refuses_it() {
    let (n, member) = Node::first_primary_with_member_on(config(OWN), "0.1.0");
    member.seen().await;
    let version = n.version();
    // The control: before the cluster says its configuration comes from Git, a dry run is planned.
    let c = anomaly_write(&n, Some(json!({ "volume_floor": 500 })), true)
        .await
        .unwrap();
    assert!(!c.applied, "{c:?}");
    telltale_cluster::node::Identity::load(&data_dir(&n))
        .unwrap()
        .unwrap()
        .save_authority("gitops")
        .unwrap();
    for (what, body, dry) in [
        ("write", Some(json!({ "volume_floor": 500 })), false),
        ("dry run", Some(json!({ "volume_floor": 500 })), true),
        ("removal", None, false),
    ] {
        let e = anomaly_write(&n, body, dry).await.unwrap_err();
        assert_eq!(e.status, 409, "{what}: {e:?}");
        assert_eq!(
            e.code,
            telltale_api::problem::Code::GitopsManaged,
            "{what}: {e:?}"
        );
    }
    assert_eq!(
        n.stored(crate::managed::ANOMALY_SETTINGS),
        Vec::<String>::new()
    );
    assert_eq!(n.version(), version);
}

/// A node whose config files define a zone that takes its names from Kubernetes.
const WITH_A_KUBERNETES_ZONE: &str = r#"
[kubernetes.gateway_api]
enabled = true

[[zone]]
name = "home.example"

[zone.kubernetes]
gateway_classes = ["lan"]
"#;

/// REQ: DNS-023, API-002 (ADR-284) — the zone write API refuses to carry a `kubernetes` table and
/// to replace or hide a configuration-file zone that has one (422, a dry run too); a plain zone is
/// still written.
#[tokio::test]
async fn dns_023_the_api_refuses_to_replace_a_zone_with_a_kubernetes_table() {
    let n = Node::standalone(config(WITH_A_KUBERNETES_ZONE));
    let version = n.version();
    let table = json!({ "kubernetes": { "gateway_classes": ["lan"] } });
    let record = json!({ "record": [
        { "name": "nas.home.example", "type": "A", "value": "192.0.2.10" }
    ] });
    for (what, name, body) in [
        (
            "a body with the table",
            "other.example",
            Some(table.clone()),
        ),
        (
            "a replacement of the file's zone",
            "home.example",
            Some(record.clone()),
        ),
        ("a hide of the file's zone", "home.example", None),
    ] {
        let e = n.write(ManagedKind::Zone, name, body).await.unwrap_err();
        assert_eq!(e.status, 422, "{what}: {e:?}");
        assert!(e.detail.contains("Kubernetes"), "{what}: {}", e.detail);
        assert_eq!(n.version(), version, "{what}: nothing is stored");
    }
    let other = json!({ "record": [
        { "name": "nas.other.example", "type": "A", "value": "192.0.2.10" }
    ] });
    n.write(ManagedKind::Zone, "other.example", Some(other))
        .await
        .unwrap();
    assert_eq!(n.stored(crate::managed::ZONE), ["other.example"]);
}

/// REQ: DNS-023, API-002 (ADR-284) — a managed write of `[kubernetes]` keeps the file-only
/// `gateway_api` table.
#[tokio::test]
async fn dns_023_a_managed_kubernetes_write_keeps_gateway_api() {
    let n = Node::standalone(config(WITH_A_KUBERNETES_ZONE));
    n.write(
        ManagedKind::KubernetesSettings,
        "default",
        Some(json!({ "namespaces": ["media"] })),
    )
    .await
    .unwrap();
    let run = n.running();
    assert_eq!(run.kubernetes.namespaces.len(), 1);
    assert!(run.kubernetes.gateway_api.enabled);
    assert!(run.zone[0].kubernetes.is_some());
}

/// REQ: API-002, OPS-005 (ADR-284) — a dry run of a settings write reports and stores nothing, and
/// a DELETE of a section nothing was written for is a 404; `configSource` (`file` or `gitops`) is
/// what the node's own configuration says.
#[tokio::test]
async fn api_002_a_settings_dry_run_stores_nothing_and_config_source_is_reported() {
    let n = Node::standalone(config(OWN));
    let version = n.version();
    let dry = n
        .api
        .write_managed(ManagedWrite {
            kind: ManagedKind::Special,
            name: "default".into(),
            body: Some(json!({ "block_firefox_canary": false })),
            dry_run: true,
            expect: None,
            by: "tests".into(),
            simulate: None,
            by_admin: false,
        })
        .await
        .unwrap();
    assert!(!dry.applied, "{dry:?}");
    assert_eq!(n.version(), version);
    assert_eq!(n.stored(crate::managed::SPECIAL), Vec::<String>::new());
    let e = n
        .write(ManagedKind::Special, "default", None)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404, "{e:?}");
    assert_eq!(n.api.system_info().config_source.as_deref(), Some("file"));

    let mut f = config(OWN);
    f.cluster.config_source = telltale_config::SafeString::from("gitops");
    let git = Node::standalone(f);
    assert_eq!(
        git.api.system_info().config_source.as_deref(),
        Some("gitops")
    );
}

/// REQ: DNS-023, API-002 — the zone list says which zones take names from Gateway API routes and
/// what they hold (counts only, never an object's name), and the Kubernetes status carries the
/// reader's counts while `[kubernetes.gateway_api]` is on and nothing when it is off.
#[tokio::test]
async fn dns_023_the_zone_list_and_the_status_show_the_gateway_api_reader() {
    let n = Node::standalone(config(WITH_A_KUBERNETES_ZONE));
    // The harness builds its pipeline from the default configuration: load the zones of the
    // configuration in effect, into a registry of their own.
    let names = telltale_policy::ClusterNames::new();
    let router = telltale_upstream::Router::from_config(&n.running()).unwrap();
    n.src.pipeline.reload(
        Arc::new(router),
        crate::pipeline::Policy {
            zones: Arc::new(crate::server::load_zones_in(&n.running(), &names).unwrap()),
            ..crate::pipeline::Policy::default()
        },
    );
    let zones = n.api.zones();
    let z = zones
        .iter()
        .find(|z| z.name == "home.example")
        .expect("the zone is listed");
    let info = z.kubernetes.as_ref().expect("the zone takes names");
    assert_eq!(info.hidden, 0);
    let shown = serde_json::to_value(z).unwrap();
    assert!(shown["kubernetes"]["names"].is_u64(), "{shown}");
    let status = n.api.kubernetes_status();
    let g = status.gateway_api.expect("the reader is on");
    assert!(!g.crds_missing);
    assert_eq!(
        g.skipped.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "address_held",
            "cname_at_apex",
            "dropped",
            "matches_every_name",
            "no_address",
            "not_accepted",
            "outside_zone"
        ]
    );
    assert!(g.skipped.values().all(|v| *v == 0));

    let off = Node::standalone(config(OWN));
    assert!(off.api.zones().iter().all(|z| z.kubernetes.is_none()));
    assert!(off.api.kubernetes_status().gateway_api.is_none());
}

/// REQ: CLU-006, CLU-003, OPS-004 (ADR-317; GitHub issue #249) — a node with a node-only
/// `[outbound]` that is promoted to primary keeps its own proxy over the inherited version's and
/// over a saved one, lists it as its file's, refuses a new one, and goes on publishing the
/// inherited one. Without the key the saved one applies, as before.
#[tokio::test]
async fn clu_006_promoted_primary_keeps_its_node_only_proxy() {
    let saved = json!({ "proxy": "http://saved.example:3128" });
    let inherited = config("[outbound]\nproxy = \"http://inherited.example:3128\"\n");

    let plain = Node::promoted(config(""), &inherited);
    plain.store(crate::managed::OUTBOUND_PROXY, "default", &saved);
    assert_eq!(
        plain.running().outbound.proxy.as_deref(),
        Some("http://saved.example:3128")
    );

    let own = config("[outbound]\nproxy = \"http://own.example:3128\"\nnode_only = true\n");
    let n = Node::promoted(own.clone(), &inherited);
    n.store(crate::managed::OUTBOUND_PROXY, "default", &saved);
    assert!(
        !n.falls_back(),
        "the saved proxy doesn't set the others aside"
    );
    assert_eq!(n.running().outbound, own.outbound);
    let listed = n.api.config_entries(Some("outbound_proxy"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].source, "file");
    assert_eq!(
        listed[0].definition,
        Some(json!({ "proxy": "http://own.example:3128", "node_only": true }))
    );
    let refused = n
        .write(
            ManagedKind::OutboundProxy,
            "default",
            Some(json!({ "proxy": "http://new.example:3128" })),
        )
        .await
        .unwrap_err();
    assert!(said(&refused).contains("node_only"), "{}", said(&refused));
    // What it publishes keeps the cluster's proxy, as it last received it.
    let published = n.src.running().received_shared.clone().unwrap();
    assert_eq!(
        published["outbound"],
        json!({ "proxy": "http://inherited.example:3128" })
    );
}

// ---- FLT-019 (ADR-331): services of one's own

/// A service's definition in the configuration in effect.
fn service(n: &Node, id: &str) -> Option<telltale_config::ServiceConfig> {
    n.running()
        .service
        .iter()
        .find(|s| s.id.as_str() == id)
        .cloned()
}

/// Whether a change warns that names stop being blocked (the node's other warnings aside).
fn says_unblocked(warnings: &[String]) -> bool {
    warnings.iter().any(|w| w.contains("no longer blocked"))
}

/// REQ: FLT-019, AGT-002 — a write keeps the display name (the entry's key is its ID), a change
/// says what stops being blocked, and a built-in's ID keeps the built-in's domains unless told to
/// replace them.
#[tokio::test]
async fn flt_019_a_write_keeps_the_name_and_says_what_stops_being_blocked() {
    let n = Node::standalone(config(OWN));
    let body = json!({ "name": "School games", "rules": ["a.example", "b.example"] });
    let out = n
        .write(ManagedKind::Service, "games", Some(body))
        .await
        .unwrap();
    assert_eq!(out.after.as_ref().unwrap()["name"], "School games");
    assert_eq!(out.after.as_ref().unwrap()["id"], "games");
    assert!(out.impact.contains("a.example"), "{}", out.impact);
    assert!(!says_unblocked(&out.warnings), "{:?}", out.warnings);
    assert_eq!(
        service(&n, "games").unwrap().name.unwrap().as_str(),
        "School games"
    );
    assert_eq!(n.stored(crate::managed::SERVICE), ["games"]);

    let out = n
        .write(
            ManagedKind::Service,
            "games",
            Some(json!({ "rules": ["a.example"] })),
        )
        .await
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.contains("b.example")),
        "{:?}",
        out.warnings
    );

    // A built-in: added to, then replaced.
    let out = n
        .write(
            ManagedKind::Service,
            "tiktok",
            Some(json!({ "rules": ["tok.example"] })),
        )
        .await
        .unwrap();
    assert!(!says_unblocked(&out.warnings), "{:?}", out.warnings);
    let out = n
        .write(
            ManagedKind::Service,
            "tiktok",
            Some(json!({ "rules": ["tok.example"], "replace": true })),
        )
        .await
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.contains("tiktok.com")),
        "{:?}",
        out.warnings
    );
    assert!(
        out.warnings.iter().any(|w| w.contains("later updates")),
        "{:?}",
        out.warnings
    );

    // Another `id` in the body, and a rule that is no domain, are refused and nothing changes.
    let before = n.version();
    for body in [
        json!({ "id": "other", "rules": ["a.example"] }),
        json!({ "rules": ["@@||a.example^"] }),
        json!({ "rules": [] }),
    ] {
        assert!(
            n.write(ManagedKind::Service, "games", Some(body.clone()))
                .await
                .is_err(),
            "{body}"
        );
    }
    assert_eq!(n.version(), before);
}

/// REQ: FLT-019 — a service of one's own that a group or schedule names can't be removed, and
/// the refusal names them; a built-in's definition can, and the built-in is what's left.
#[tokio::test]
async fn flt_019_a_named_service_is_not_removed() {
    let n = Node::standalone(config(OWN));
    for (id, body) in [
        ("games", json!({ "rules": ["a.example"] })),
        ("tiktok", json!({ "rules": ["tok.example"] })),
    ] {
        n.write(ManagedKind::Service, id, Some(body)).await.unwrap();
    }
    n.write(
        ManagedKind::Group,
        "kids",
        Some(json!({ "blocked_services": ["games", "tiktok"] })),
    )
    .await
    .unwrap();
    n.write(
        ManagedKind::Schedule,
        "night",
        Some(json!({ "action": "block_services", "services": ["games"],
            "window": [{ "days": ["daily"], "start": "21:00", "end": "07:00" }] })),
    )
    .await
    .unwrap();
    let refused = n
        .write(ManagedKind::Service, "games", None)
        .await
        .unwrap_err();
    assert!(
        refused.detail.contains("group `kids`") && refused.detail.contains("schedule `night`"),
        "{}",
        refused.detail
    );
    assert!(service(&n, "games").is_some());

    let out = n.write(ManagedKind::Service, "tiktok", None).await.unwrap();
    assert!(out.after.is_none());
    assert!(
        out.warnings.iter().any(|w| w.contains("tok.example")),
        "{:?}",
        out.warnings
    );
    assert!(service(&n, "tiktok").is_none());
    let missing = n
        .write(ManagedKind::Service, "tiktok", None)
        .await
        .unwrap_err();
    assert_eq!(missing.code, telltale_api::problem::Code::NotFound);
}

/// REQ: FLT-019 — a stored definition replaces a file's, DELETE brings the file's back, and
/// DELETE with nothing stored hides it.
#[tokio::test]
async fn flt_019_a_files_definition_is_overridden_hidden_and_brought_back() {
    let own = format!("{OWN}\n[[service]]\nid = \"games\"\nrules = [\"file.example\"]\n");
    let n = Node::standalone(config(&own));
    let rules = |n: &Node| -> Vec<String> {
        service(n, "games")
            .map(|s| s.rules.iter().map(ToString::to_string).collect())
            .unwrap_or_default()
    };
    n.write(
        ManagedKind::Service,
        "games",
        Some(json!({ "rules": ["ui.example"] })),
    )
    .await
    .unwrap();
    assert_eq!(rules(&n), ["ui.example"]);
    n.write(ManagedKind::Service, "games", None).await.unwrap();
    assert_eq!(rules(&n), ["file.example"]);
    n.write(ManagedKind::Service, "games", None).await.unwrap();
    assert!(service(&n, "games").is_none());
    n.write(ManagedKind::Service, "games", None).await.unwrap();
    assert_eq!(rules(&n), ["file.example"], "brought back");
}

/// REQ: FLT-019, OBS-015 (ADR-280) — a file's definition removed while a group made in the UI
/// names it: the stored settings are all set aside, and Health says so.
#[tokio::test]
async fn flt_019_a_files_definition_removed_under_a_ui_group_sets_the_stored_settings_aside() {
    let own = format!("{OWN}\n[[service]]\nid = \"games\"\nrules = [\"file.example\"]\n");
    let n = Node::standalone(config(&own));
    n.write(
        ManagedKind::Group,
        "kids",
        Some(json!({ "blocked_services": ["games"] })),
    )
    .await
    .unwrap();
    assert_eq!(not_applied(&n), vec![]);
    let mut without = config(OWN);
    without.node.data_dir = n.src.file_config.load_full().node.data_dir.clone();
    store_files(&n.src, without);
    reload(&n.src);
    assert_eq!(not_applied(&n).len(), 1);
    assert!(n.running().group.iter().all(|g| g.name.as_str() != "kids"));
}

/// REQ: FLT-019, CLU-010 (ADR-264) — a write while a member runs an earlier version says which.
#[tokio::test]
async fn flt_019_a_write_warns_about_a_member_on_an_earlier_version() {
    let (n, member) = Node::first_primary_with_member_on(config(OWN), "0.14.0");
    member.seen().await;
    let out = n
        .write(
            ManagedKind::Service,
            "games",
            Some(json!({ "rules": ["a.example"] })),
        )
        .await
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.contains("0.14.0")),
        "{:?}",
        out.warnings
    );
}

/// REQ: FLT-019, API-002 — on a node whose configuration comes from Git, the change says what to
/// add: the definition by its ID, and the group that names it.
#[tokio::test]
async fn flt_019_a_git_node_is_told_what_to_keep() {
    let mut c = config(OWN);
    c.cluster.config_source = telltale_config::SafeString::from("gitops");
    let n = Node::standalone(c);
    let out = n
        .write(
            ManagedKind::Service,
            "games",
            Some(json!({ "name": "School games", "rules": ["a.example"] })),
        )
        .await
        .unwrap();
    let service = out.keep_in_git.unwrap();
    let out = n
        .write(
            ManagedKind::Group,
            "kids",
            Some(json!({ "blocked_services": ["games"] })),
        )
        .await
        .unwrap();
    let both = format!("{OWN}\n{service}\n{}", out.keep_in_git.unwrap());
    let loaded = config(&both);
    assert_eq!(loaded.service[0].id.as_str(), "games", "{both}");
    assert_eq!(
        loaded.service[0]
            .name
            .as_ref()
            .map(telltale_config::SafeString::as_str),
        Some("School games")
    );
    assert_eq!(loaded.group[0].blocked_services[0].as_str(), "games");
}

/// REQ: FLT-020, API-002 — a `mirrors` edit changes what can be downloaded and blocked, so a
/// change shows it before and after, as a `url` edit does (the audit log stores the same two).
#[tokio::test]
async fn flt_020_a_mirrors_edit_shows_in_the_change() {
    let n = Node::standalone(config(REMOVABLE));
    let url = "https://lists.example/a.txt";
    n.write(ManagedKind::List, "mine", Some(json!({ "url": url })))
        .await
        .unwrap();
    let mirrors = json!(["https://mirror.example/a.txt"]);
    let c = dry(
        &n,
        ManagedKind::List,
        "mine",
        Some(json!({ "url": url, "mirrors": mirrors })),
    )
    .await
    .unwrap();
    let (before, after) = (c.before.unwrap(), c.after.unwrap());
    assert_eq!(before.get("mirrors"), None, "{before}");
    assert_eq!(after.get("mirrors"), Some(&mirrors), "{after}");
}
