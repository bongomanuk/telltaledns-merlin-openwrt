// REQ: CLU-006, CLU-002, API-002 (ADR-317; GitHub issue #249) — which `[outbound]` a replica's
// configuration entries show. A replica lists the primary's entries, except `outbound_proxy` when
// `[outbound]` is not the same on every node. Both nodes here run the real backend, the primary
// answers as a node does (`answer`), and the read crosses a real cluster stream. Every address is
// made up.

use std::path::Path;
use std::sync::Arc;

use telltale_api::auth::{self, Auth};
use telltale_api::model::ConfigEntry;
use telltale_config::Config;
use telltale_store::state::State;

use super::bridge_tests::{Nodes, two_nodes_answering};
use super::*;
use crate::api_backend::ApiBackend;

fn config(toml: &str) -> Config {
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .map_err(|e| format!("{e:?}"))
        .unwrap()
        .config
}

/// A node's real backend: config files `own`, in `dir`, with `saved` stored in its own `state.db`
/// as a proxy saved in the UI. `inherited`: the shared configuration a replica follows (merged as
/// a replica merges it, saved settings not applied); `None`: a primary, which applies them.
fn node(
    dir: &Path,
    own: &str,
    inherited: Option<&serde_json::Value>,
    saved: Option<&str>,
) -> (Arc<ApiBackend>, Config) {
    let mut own = config(own);
    own.node.data_dir = telltale_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    let state = Arc::new(State::open(&dir.join("state.db")).unwrap());
    if let Some(proxy) = saved {
        let body = serde_json::json!({ "proxy": proxy }).to_string();
        state
            .put_managed(
                crate::managed::OUTBOUND_PROXY,
                "default",
                &body,
                None,
                None,
                0,
                "earlier",
            )
            .unwrap();
    }
    let running = match inherited {
        Some(shared) => telltale_config::shared::with_shared(&own, shared).unwrap(),
        None => crate::managed::effective_checked(&own, false).0,
    };
    let src = Arc::new(crate::http::tests::sources_in(dir));
    let _ = src
        .auth
        .set(Arc::new(Auth::new(state, auth::Settings::default())));
    src.store_files(own);
    src.set_running(Arc::new(running.clone()), None);
    (Arc::new(ApiBackend { src }), running)
}

/// A primary and a replica that asks it, and what the replica's API lists.
struct Pair {
    n: Nodes,
    replica: Federated,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

/// The primary runs `primary` with `primary_saved`; the replica's files are `replica`, with
/// `replica_saved` left in its store (from when it was primary).
fn pair(
    primary: &str,
    primary_saved: Option<&str>,
    replica: &str,
    replica_saved: Option<&str>,
) -> Pair {
    pair_passing(primary, primary_saved, replica, replica_saved, None)
}

/// [`pair`], where the primary shares `passed_on` as the cluster's proxy in place of its own
/// (a promoted node with `node_only`).
fn pair_passing(
    primary: &str,
    primary_saved: Option<&str>,
    replica: &str,
    replica_saved: Option<&str>,
    passed_on: Option<&str>,
) -> Pair {
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (primary, published) = node(dirs.0.path(), primary, None, primary_saved);
    let mut shared = telltale_config::shared::shared_part(&published);
    if let Some(proxy) = passed_on {
        shared["outbound"] = serde_json::json!({ "proxy": proxy });
    }
    let (replica, _) = node(dirs.1.path(), replica, Some(&shared), replica_saved);
    let n = two_nodes_answering(Arc::new(move |_peer, _kind, body| {
        let primary = Arc::clone(&primary);
        Box::pin(async move {
            let r = serde_json::from_slice::<Read>(&body).map_err(|e| e.to_string())?;
            answer(&*primary, r)
        })
    }));
    let replica = Federated::new(replica, Arc::clone(&n.fed.cluster));
    Pair {
        n,
        replica,
        _dirs: dirs,
    }
}

/// The `outbound_proxy` row of a read of `kind`: there is exactly one.
fn row(p: &Pair, kind: Option<&str>) -> ConfigEntry {
    assert_eq!(
        p.n.fed.cluster.reachable_primary().as_deref(),
        Some(p.n.primary.as_str()),
        "the read below is the primary's"
    );
    // The call to the primary runs on the nodes' runtime: without it the replica shows its own.
    let _in = p.n.rt.enter();
    let mut rows = p.replica.config_entries(kind);
    rows.retain(|e| e.kind == "outbound_proxy");
    assert_eq!(rows.len(), 1, "{kind:?}: {rows:?}");
    rows.remove(0)
}

/// Both ways the row is read: asked for by kind, and in the list of everything.
fn shows(p: &Pair, source: &str, definition: &serde_json::Value) {
    for kind in [Some("outbound_proxy"), None] {
        let r = row(p, kind);
        assert_eq!(r.source, source, "{kind:?}");
        assert_eq!(r.definition.as_ref(), Some(definition), "{kind:?}");
    }
}

const PRIMARY: &str = "[outbound]\nproxy = \"http://primary.example:3128\"\n";
const OWN: &str = "[outbound]\nproxy = \"http://site-b.example:3128\"\nnode_only = true\n";
const SAVED: &str = "http://saved.example:3128";

// REQ: CLU-006, CLU-002 (ADR-317) — the issue's own case: a replica that keeps its own proxy shows
// that one, not the primary's, whether the primary's comes from its file or was saved in the UI.
#[test]
fn clu_006_a_node_only_replica_lists_its_own_proxy() {
    let own = serde_json::json!({ "proxy": "http://site-b.example:3128", "node_only": true });
    for saved in [None, Some(SAVED)] {
        shows(&pair(PRIMARY, saved, OWN, None), "file", &own);
    }
    shows(
        &pair(PRIMARY, None, "[outbound]\nnode_only = true\n", None),
        "file",
        &serde_json::json!({ "node_only": true }),
    );
}

// REQ: CLU-006, CLU-002 (ADR-317) — the primary keeps `[outbound]` to itself: a replica shows what
// it runs itself (nothing without its own section, also with a proxy left in its store from when
// it was primary), not the primary's proxy and its `node_only`.
#[test]
fn clu_006_a_replica_of_a_node_only_primary_lists_what_it_runs() {
    let primary = "[outbound]\nproxy = \"http://site-a.example:3128\"\nnode_only = true\n";
    for stale in [None, Some(SAVED)] {
        let replaced = "[outbound]\nproxy = \"http://old.example:3128\"\n";
        shows(
            &pair(primary, None, replaced, stale),
            "file",
            &serde_json::json!({}),
        );
    }
    shows(
        &pair(primary, None, OWN, None),
        "file",
        &serde_json::json!({ "proxy": "http://site-b.example:3128", "node_only": true }),
    );
}

// REQ: CLU-002, API-002 (ADR-069, ADR-317) — with the key on neither node a replica lists the
// primary's row as before, what was saved in the primary's UI included.
#[test]
fn clu_002_a_replica_lists_the_primarys_proxy_without_node_only() {
    shows(
        &pair(PRIMARY, None, "", None),
        "file",
        &serde_json::json!({ "proxy": "http://primary.example:3128" }),
    );
    shows(
        &pair(PRIMARY, Some(SAVED), "", None),
        "override",
        &serde_json::json!({ "proxy": SAVED }),
    );
}

// REQ: CLU-006, CLU-005 (ADR-317) — a replica of a promoted node with `node_only`: it runs the
// cluster's proxy that primary passes on, and shows that, not the primary's own.
#[test]
fn clu_006_a_replica_of_a_promoted_node_only_primary_shows_the_proxy_it_runs() {
    let passed = "http://cluster.example:3128";
    shows(
        &pair_passing(OWN, None, "", None, Some(passed)),
        "file",
        &serde_json::json!({ "proxy": passed }),
    );
}
