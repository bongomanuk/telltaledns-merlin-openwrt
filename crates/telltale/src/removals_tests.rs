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
