// REQ: CLU-003, API-003 (ADR-339) — removals of users and tokens reach every node. The real
// `apply` takes in another primary's document, and the API of the node answers with it.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use telltale_api::auth::{self, Auth, Role as UserRole};
use telltale_store::state::{Identities, State};
use tower::ServiceExt;

use super::tests::*;
use super::*;

/// A first primary's node with the API's accounts open.
struct NodeA {
    dir: tempfile::TempDir,
    files: Vec<PathBuf>,
    src: Arc<Sources>,
    auth: Arc<Auth>,
}

impl NodeA {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (_, files) = first_primary(dir.path());
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(state, auth::Settings::default()));
        let _ = src.auth.set(Arc::clone(&auth));
        Self {
            dir,
            files,
            src,
            auth,
        }
    }

    /// `(id, bearer value)` of a new admin-scope token of `user`.
    fn token(&self, user: i64) -> (String, String) {
        let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
        self.auth
            .state()
            .create_token(
                &id,
                user,
                "tests",
                &auth::crypto::secret_hash(&secret),
                "admin",
                None,
                10,
            )
            .unwrap();
        let bearer = format!("Bearer tt_{id}_{secret}");
        (id, bearer)
    }

    async fn status(&self, bearer: &str) -> StatusCode {
        let app = telltale_api::router(
            Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&self.src),
            }),
            Arc::clone(&self.auth),
        );
        let req = Request::get("/api/v1/users")
            .header("authorization", bearer)
            .body(Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    /// Makes the node a replica whose last applied version is another primary's and carries
    /// `doc`, without taking it in.
    fn holds_as_follower(&self, doc: &Identities) {
        let dir = self.dir.path();
        let bytes = serde_json::to_vec(doc).unwrap();
        let blob = blob_ref("identities.json", &bytes);
        BlobStore::open(dir).unwrap().put(&blob, &bytes).unwrap();
        set_role(dir, Role::Replica, 3);
        write_applied_at(dir, &cluster_id(dir), &Config::default(), (3, 50));
        let path = node::dir_of(dir).join("applied.json");
        let mut applied: ClusterManifest =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        applied.identities = Some(blob);
        applied.primary = "the-other-primary".into();
        std::fs::write(&path, serde_json::to_vec(&applied).unwrap()).unwrap();
    }

    /// Follows another primary's version that carries `doc`.
    async fn follows(&self, doc: &Identities, version: (u64, u64)) {
        let bytes = serde_json::to_vec(doc).unwrap();
        let blob = blob_ref("identities.json", &bytes);
        BlobStore::open(self.dir.path())
            .unwrap()
            .put(&blob, &bytes)
            .unwrap();
        follow_as(
            self.dir.path(),
            &self.files,
            &self.src,
            b"{}",
            version,
            |m| m.identities = Some(blob),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn clu_003_a_removal_made_on_another_primary_takes_effect_here() {
    let a = NodeA::new();
    let user = |name: &str, role| {
        a.auth
            .create_user(name, "a long enough password", role, true, 10)
            .unwrap()
    };
    let root = user("root", UserRole::Admin);
    let second = user("second", UserRole::Admin);
    let ana = user("ana", UserRole::Admin);
    let (_, kept) = a.token(root.id);
    let (revoked, revoked_bearer) = a.token(second.id);
    let (_, anas) = a.token(ana.id);
    assert_eq!(a.status(&anas).await, StatusCode::OK);
    assert_eq!(a.status(&revoked_bearer).await, StatusCode::OK);

    // The next primary took everything in, then removed a user and a token.
    let b = State::in_memory().unwrap();
    b.import_identities(&a.auth.state().export_identities().unwrap())
        .unwrap();
    let on_b = |name: &str| b.user_by_name(name).unwrap().unwrap().id;
    assert!(b.delete_user(on_b("ana"), 20).unwrap());
    assert!(b.delete_token(&revoked, on_b("second")).unwrap());
    a.follows(&b.export_identities().unwrap(), (3, 50)).await;

    assert!(a.auth.state().user_by_name("ana").unwrap().is_none());
    assert_eq!(a.status(&anas).await, StatusCode::UNAUTHORIZED);
    assert_eq!(a.status(&revoked_bearer).await, StatusCode::UNAUTHORIZED);
    assert_eq!(a.status(&kept).await, StatusCode::OK);
    // What this node publishes as primary carries the removals too.
    let mine = a.auth.state().export_identities().unwrap();
    assert!(mine.users.iter().all(|u| u.username != "ana"));
    assert!(mine.tokens.iter().all(|t| t.id != revoked));
    assert_eq!(mine.removed, b.export_identities().unwrap().removed);
}

// REQ: CLU-003, API-003 (ADR-339) — a token the later primary's document lacks goes, with no
// record of a removal; an emergency copy of this node's own term changes nothing.
#[tokio::test]
async fn clu_003_the_later_primarys_document_decides_the_tokens() {
    let a = NodeA::new();
    let root = a
        .auth
        .create_user("root", "a long enough password", UserRole::Admin, true, 10)
        .unwrap();
    // This node led in epoch 2.
    a.auth
        .state()
        .record_cluster_term(&cluster_id(a.dir.path()), 2)
        .unwrap();
    // What the next primary took in, before this token was made here.
    let b = State::in_memory().unwrap();
    b.import_identities(&a.auth.state().export_identities().unwrap())
        .unwrap();
    let (_, later) = a.token(root.id);
    let doc = b.export_identities().unwrap();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let blob = blob_ref("identities.json", &bytes);
    BlobStore::open(a.dir.path())
        .unwrap()
        .put(&blob, &bytes)
        .unwrap();
    follow_as(a.dir.path(), &a.files, &a.src, b"{}", (3, 50), |m| {
        m.emergency = true;
        m.base = Some((2, 1));
        m.identities = Some(blob.clone());
    })
    .await
    .unwrap();
    assert_eq!(a.status(&later).await, StatusCode::OK);
    a.follows(&doc, (4, 60)).await;
    assert_eq!(a.status(&later).await, StatusCode::UNAUTHORIZED);
}

// REQ: CLU-003 (ADR-339) — a follower takes in the users and tokens of the version it already
// has when it starts.
#[tokio::test]
async fn clu_003_a_follower_start_takes_the_applied_users_in_again() {
    let a = NodeA::new();
    let root = a
        .auth
        .create_user("root", "a long enough password", UserRole::Admin, true, 10)
        .unwrap();
    let b = State::in_memory().unwrap();
    b.import_identities(&a.auth.state().export_identities().unwrap())
        .unwrap();
    // The account came from the cluster; the token was made on this node.
    a.auth
        .state()
        .import_identities(&b.export_identities().unwrap())
        .unwrap();
    let (_, old) = a.token(root.id);
    a.holds_as_follower(&b.export_identities().unwrap());
    let cluster = Cluster::new(
        node::Identity::load(a.dir.path()).unwrap().unwrap(),
        "0.1.0",
    );
    crate::superseded::at_follower_start(&cluster, &a.files, &a.src)
        .await
        .unwrap();
    assert_eq!(a.status(&old).await, StatusCode::UNAUTHORIZED);
}

// REQ: CLU-003 (ADR-339) — a follower that already has another primary's version leaves changes
// to users and tokens to the primary from its start; a primary doesn't.
#[tokio::test]
async fn clu_003_a_follower_start_leaves_accounts_to_the_primary() {
    let a = NodeA::new();
    a.auth
        .create_user("root", "a long enough password", UserRole::Admin, true, 10)
        .unwrap();
    let doc = a.auth.state().export_identities().unwrap();
    a.holds_as_follower(&doc);
    assert!(a.auth.identity_writable().is_ok(), "nothing has run yet");
    let cluster = Cluster::new(
        node::Identity::load(a.dir.path()).unwrap().unwrap(),
        "0.1.0",
    );
    crate::superseded::at_follower_start(&cluster, &a.files, &a.src)
        .await
        .unwrap();
    assert!(a.auth.identity_writable().is_err());

    a.auth.set_identity_primary(None);
    set_role(a.dir.path(), Role::Primary, 4);
    let cluster = Cluster::new(
        node::Identity::load(a.dir.path()).unwrap().unwrap(),
        "0.1.0",
    );
    mark_identity_primary(&a.src, &cluster);
    assert!(a.auth.identity_writable().is_ok());
}

// REQ: CLU-003 (ADR-339) — `telltale cluster promote` on a node that never ran as a follower with
// its last version takes that version's users and tokens in before the role changes.
#[tokio::test]
async fn clu_003_an_offline_promotion_takes_the_applied_users_in() {
    let a = NodeA::new();
    let user = |name: &str| {
        a.auth
            .create_user(name, "a long enough password", UserRole::Admin, true, 10)
            .unwrap()
    };
    user("root");
    let ana = user("ana");
    let (_, anas) = a.token(ana.id);
    let b = State::in_memory().unwrap();
    b.import_identities(&a.auth.state().export_identities().unwrap())
        .unwrap();
    let on_b = b.user_by_name("ana").unwrap().unwrap().id;
    assert!(b.delete_user(on_b, 20).unwrap());
    a.holds_as_follower(&b.export_identities().unwrap());

    let own = own_config(a.dir.path(), "");
    let mut out = Vec::new();
    let code = crate::cluster::promote_offline(&own, &mut out, false);
    assert_eq!(
        format!("{code:?}"),
        format!("{:?}", std::process::ExitCode::SUCCESS),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(a.auth.state().user_by_name("ana").unwrap().is_none());
    assert_eq!(a.status(&anas).await, StatusCode::UNAUTHORIZED);
}
