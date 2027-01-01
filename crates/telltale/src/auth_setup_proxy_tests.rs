// REQ: API-004, AGT-008, OPS-004 (ADR-332) — sign-in providers through the outbound proxy
// (`use_proxy`), against HTTPS issuers in the test process.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use telltale_api::auth::oidc::{Identity, Oidc};
use telltale_api::problem::Problem;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::test_proxy::{self, Kind, TestProxy};

const CLIENT_SECRET: &str = "client-S3CRET";
const CODE: &str = "c0de-S3CRET";
const TOKEN: &str = "access-token-S3CRET";

/// What the token endpoint answers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum TokenAnswer {
    #[default]
    Tokens,
    /// Tokens signed with a key the provider doesn't publish.
    WrongKey,
    /// An OAuth error.
    Refused,
    /// JSON that isn't a token response, quoting a token.
    Unparsable,
    /// Something that isn't JSON, quoting a token.
    NotJson,
}

#[derive(Default)]
struct Behaviour {
    token: TokenAnswer,
    /// The nonce of the sign-in in progress.
    nonce: String,
    /// Endpoints named over `http://` instead of the issuer's scheme.
    plain_token_endpoint: bool,
    plain_jwks: bool,
}

struct Issuer {
    url: String,
    /// `host:port` as a client asks for it.
    target: String,
    address: std::net::SocketAddr,
    root: CertificateDer<'static>,
    behaviour: Arc<Mutex<Behaviour>>,
    key: Arc<EcdsaKeyPair>,
    requests: Arc<AtomicUsize>,
}

fn key_pair() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
}

fn jwt(key: &EcdsaKeyPair, claims: &Value) -> String {
    let head = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"k1"}"#);
    let body = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signed = format!("{head}.{body}");
    let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

impl Issuer {
    /// An issuer at `https://<host>:<port>`, listening on loopback.
    async fn start(host: &str) -> Self {
        let (acceptor, root) = test_proxy::tls_acceptor(host);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = format!("{host}:{}", address.port());
        let url = format!("https://{target}");
        let behaviour = Arc::new(Mutex::new(Behaviour::default()));
        let key = Arc::new(key_pair());
        let requests = Arc::new(AtomicUsize::new(0));
        let (b, k, r, iss) = (
            Arc::clone(&behaviour),
            Arc::clone(&key),
            Arc::clone(&requests),
            url.clone(),
        );
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, b, k, r, iss) = (
                    acceptor.clone(),
                    Arc::clone(&b),
                    Arc::clone(&k),
                    Arc::clone(&r),
                    iss.clone(),
                );
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = tls.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; length];
                    if tls.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    r.fetch_add(1, Ordering::SeqCst);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, kind, answer) = respond(&path, &iss, &b.lock().unwrap(), &k);
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        answer.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(answer.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            url,
            target,
            address,
            root,
            behaviour,
            key,
            requests,
        }
    }

    fn forward(&self) -> (String, std::net::SocketAddr) {
        (self.target.clone(), self.address)
    }

    fn set(&self, change: impl FnOnce(&mut Behaviour)) {
        change(&mut self.behaviour.lock().unwrap());
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn now_secs() -> u64 {
    super::now()
}

fn respond(
    path: &str,
    issuer: &str,
    behaviour: &Behaviour,
    key: &EcdsaKeyPair,
) -> (&'static str, &'static str, String) {
    const JSON: &str = "application/json";
    let plain = issuer.replacen("https://", "http://", 1);
    match path {
        "/.well-known/openid-configuration" => {
            let tokens = if behaviour.plain_token_endpoint {
                &plain
            } else {
                issuer
            };
            let keys = if behaviour.plain_jwks { &plain } else { issuer };
            let doc = json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{tokens}/token"),
                "jwks_uri": format!("{keys}/jwks"),
                "end_session_endpoint": format!("{issuer}/logout"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["ES256"],
            });
            ("200 OK", JSON, doc.to_string())
        }
        "/jwks" => {
            let point = key.public_key().as_ref();
            let doc = json!({ "keys": [{
                "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k1",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            }]});
            ("200 OK", JSON, doc.to_string())
        }
        "/token" => match behaviour.token {
            TokenAnswer::Refused => (
                "400 Bad Request",
                JSON,
                json!({ "error": "invalid_grant" }).to_string(),
            ),
            TokenAnswer::Unparsable => (
                "200 OK",
                JSON,
                json!({ "access_token": [TOKEN], "token_type": 5 }).to_string(),
            ),
            TokenAnswer::NotJson => ("200 OK", "text/html", format!("<p>{TOKEN}</p>")),
            answer => {
                let now = now_secs();
                let claims = json!({
                    "iss": issuer, "aud": "telltale", "sub": "u1", "exp": now + 300, "iat": now,
                    "nonce": behaviour.nonce, "preferred_username": "alice", "groups": ["admins"],
                });
                let id_token = if answer == TokenAnswer::WrongKey {
                    jwt(&key_pair(), &claims)
                } else {
                    jwt(key, &claims)
                };
                let doc = json!({
                    "access_token": TOKEN, "token_type": "Bearer", "expires_in": 300,
                    "id_token": id_token,
                });
                ("200 OK", JSON, doc.to_string())
            }
        },
        _ => ("404 Not Found", JSON, String::new()),
    }
}

/// The running configuration of a test: its `[outbound] proxy` can be changed.
#[derive(Clone, Default)]
struct Live(Arc<Mutex<Option<String>>>);

impl Live {
    fn set(&self, proxy: Option<String>) {
        *self.0.lock().unwrap() = proxy;
    }

    fn running(&self) -> Running {
        let proxy = Arc::clone(&self.0);
        Arc::new(move || {
            let mut c = Config::default();
            c.outbound.proxy = proxy
                .lock()
                .unwrap()
                .as_deref()
                .map(|p| telltale_config::SafeString::new(p).unwrap());
            Arc::new(c)
        })
    }
}

/// The configuration of the providers `(id, issuer, use_proxy)`.
fn providers(list: &[(&str, &Issuer, bool)]) -> Config {
    let s = |v: &str| telltale_config::SafeString::new(v).unwrap();
    let mut c = Config::default();
    c.auth.oidc.public_url = s("https://dns.example.com");
    c.auth.oidc.provider = list
        .iter()
        .map(|(id, issuer, use_proxy)| telltale_config::OidcProvider {
            id: s(id),
            name: s(id),
            issuer: s(&issuer.url),
            client_id: s("telltale"),
            client_secret: Some(s(CLIENT_SECRET)),
            client_secret_file: None,
            scopes: vec![s("openid")],
            username_claim: s("preferred_username"),
            groups_claim: s("groups"),
            role: Vec::new(),
            default_role: Some(UserRole::Viewer),
            require_verified_email: false,
            use_proxy: *use_proxy,
        })
        .collect();
    c
}

fn service(c: &Config, live: &Live, issuers: &[&Issuer]) -> Oidc {
    let roots: Vec<_> = issuers.iter().map(|i| i.root.clone()).collect();
    oidc(c, live.running(), &roots).unwrap().unwrap()
}

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&'])
        .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
        .to_owned()
}

/// A started sign-in, the issuer told its nonce.
struct Begun {
    state: String,
    browser: String,
}

async fn begin(oidc: &Oidc, id: &str, issuer: &Issuer) -> Result<Begun, Problem> {
    let started = oidc.start(id, "/#/", IpAddr::from([127, 0, 0, 1])).await?;
    issuer.set(|b| b.nonce = param(&started.redirect, "nonce"));
    Ok(Begun {
        state: param(&started.redirect, "state"),
        browser: started.browser,
    })
}

async fn finish(oidc: &Oidc, id: &str, begun: &Begun) -> Result<Identity, Problem> {
    oidc.finish(id, CODE, &begun.state, Some(&begun.browser))
        .await
        .map(|(who, _)| who)
}

async fn sign_in(oidc: &Oidc, id: &str, issuer: &Issuer) -> Result<Identity, Problem> {
    let begun = begin(oidc, id, issuer).await?;
    finish(oidc, id, &begun).await
}

/// REQ: API-004 (ADR-332) — with `use_proxy`, discovery, the keys, the end-session read and the
/// token exchange all go through the proxy (the issuer's name exists nowhere but there), over
/// HTTP `CONNECT` and SOCKS5 with credentials.
#[tokio::test]
async fn api_004_a_provider_with_use_proxy_is_reached_through_the_proxy() {
    for kind in [Kind::Http, Kind::Socks5] {
        let issuer = Issuer::start("idp.test").await;
        let proxy = TestProxy::start(kind, true, vec![issuer.forward()]).await;
        let live = Live::default();
        live.set(Some(proxy.url()));
        let oidc = service(&providers(&[("a", &issuer, true)]), &live, &[&issuer]);
        let who = sign_in(&oidc, "a", &issuer).await.unwrap();
        assert_eq!(who.username, "alice");
        assert!(oidc.logout_url("a").unwrap().starts_with(&issuer.url));
        // Discovery, keys, the end-session read, the token request.
        assert_eq!(proxy.targets(), vec![issuer.target.clone(); 4], "{kind:?}");
        assert_eq!(issuer.requests(), 4);
    }
}

/// REQ: AGT-008 (ADR-332) — the check of an MCP client's token asks its provider the same way.
#[tokio::test]
async fn agt_008_the_mcp_token_check_uses_the_providers_proxy() {
    let issuer = Issuer::start("idp.test").await;
    let proxy = TestProxy::start(Kind::Http, false, vec![issuer.forward()]).await;
    let live = Live::default();
    live.set(Some(proxy.url()));
    let mut c = providers(&[("a", &issuer, true)]);
    c.auth.oidc.mcp_provider = telltale_config::SafeString::new("a").unwrap();
    let oidc = service(&c, &live, &[&issuer]);
    let token = jwt(
        &issuer.key,
        &json!({
            "iss": issuer.url, "aud": "https://dns.example.com/mcp", "sub": "u1",
            "exp": now_secs() + 300,
        }),
    );
    let claims = oidc.verify_access_token(&token, now_secs()).await.unwrap();
    assert_eq!(claims["sub"], "u1");
    assert_eq!(proxy.targets(), vec![issuer.target.clone(); 3]);
}

/// REQ: API-004 (ADR-332) — by default a provider is reached directly, whatever the proxy is.
#[tokio::test]
async fn api_004_by_default_the_proxy_sees_nothing_of_a_provider() {
    let issuer = Issuer::start("localhost").await;
    let proxy = TestProxy::start(Kind::Http, false, vec![issuer.forward()]).await;
    let live = Live::default();
    live.set(Some(proxy.url()));
    let oidc = service(&providers(&[("a", &issuer, false)]), &live, &[&issuer]);
    sign_in(&oidc, "a", &issuer).await.unwrap();
    assert!(proxy.targets().is_empty(), "{:?}", proxy.targets());
}

/// REQ: API-004 (ADR-332) — two providers, one each way: after the proxied one has signed in, the
/// other one's requests still go directly.
#[tokio::test]
async fn api_004_one_providers_proxy_is_not_the_others() {
    let behind = Issuer::start("localhost").await;
    let near = Issuer::start("localhost").await;
    let proxy = TestProxy::start(Kind::Http, false, vec![behind.forward(), near.forward()]).await;
    let live = Live::default();
    live.set(Some(proxy.url()));
    let c = providers(&[("behind", &behind, true), ("near", &near, false)]);
    let oidc = service(&c, &live, &[&behind, &near]);
    sign_in(&oidc, "behind", &behind).await.unwrap();
    sign_in(&oidc, "near", &near).await.unwrap();
    assert_eq!(proxy.targets(), vec![behind.target.clone(); 4]);
    assert_eq!(near.requests(), 4);
}

/// REQ: API-004 (ADR-332, ADR-240) — the proxy in force is read for each request: a change needs
/// no restart, a proxy that is down or unusable is never gone around, and with none the provider
/// is reached directly. The transport error is logged with its cause; the page gets neither an
/// address nor a secret.
#[tokio::test]
async fn api_004_a_changed_proxy_applies_at_once_and_is_never_bypassed() {
    let issuer = Issuer::start("localhost").await;
    let proxy = TestProxy::start(Kind::Http, false, vec![issuer.forward()]).await;
    let live = Live::default();
    live.set(Some(proxy.url()));
    let oidc = service(&providers(&[("a", &issuer, true)]), &live, &[&issuer]);
    let dead = test_proxy::dead_address();
    for (bad, logged) in [
        (
            format!("http://u:proxy-S3CRET@{dead}"),
            format!("proxy {dead}: connect {dead}"),
        ),
        (
            "ftp://u:proxy-S3CRET@10.0.0.2:21".to_owned(),
            "[outbound] proxy isn't a proxy URL: not sent".to_owned(),
        ),
    ] {
        live.set(Some(proxy.url()));
        let begun = begin(&oidc, "a", &issuer).await.unwrap();
        let before = issuer.requests();
        live.set(Some(bad));
        let log = crate::test_log::capture();
        let e = finish(&oidc, "a", &begun).await.unwrap_err();
        let said = log.text();
        assert_eq!(e.status, 503, "{e:?}");
        assert!(
            e.detail
                .contains("can't reach the `a` sign-in provider: the provider did not answer"),
            "{}",
            e.detail
        );
        assert!(
            !e.detail.contains("127.0.0.1") && !e.detail.contains("10.0.0.2"),
            "{}",
            e.detail
        );
        assert!(
            said.contains("the token request to sign-in provider `a` failed: Request failed")
                && said.contains(&logged),
            "{said}"
        );
        for secret in ["proxy-S3CRET", CODE, CLIENT_SECRET, TOKEN] {
            assert!(!said.contains(secret), "{secret}: {said}");
        }
        assert_eq!(issuer.requests(), before, "nothing went directly");
    }
    live.set(None);
    let seen = proxy.targets().len();
    sign_in(&oidc, "a", &issuer).await.unwrap();
    assert_eq!(proxy.targets().len(), seen, "no proxy: direct");
}

/// REQ: API-004 (ADR-332) — a provider whose proxy is down from the start isn't reached directly
/// either, although it could be.
#[tokio::test]
async fn api_004_discovery_does_not_bypass_a_dead_proxy() {
    let issuer = Issuer::start("localhost").await;
    let live = Live::default();
    live.set(Some(format!("http://{}", test_proxy::dead_address())));
    let oidc = service(&providers(&[("a", &issuer, true)]), &live, &[&issuer]);
    let e = begin(&oidc, "a", &issuer).await.map(|_| ()).unwrap_err();
    assert_eq!(e.status, 503, "{e:?}");
    assert_eq!(issuer.requests(), 0);
}

/// REQ: API-004 (ADR-332) — only `https://` goes to the proxy, whatever the discovery document
/// names: the token request (with the client secret) and the key set are not sent in clear.
#[tokio::test]
async fn api_004_no_http_endpoint_is_asked_through_the_proxy() {
    for plain_jwks in [false, true] {
        let issuer = Issuer::start("localhost").await;
        issuer.set(|b| {
            b.plain_jwks = plain_jwks;
            b.plain_token_endpoint = !plain_jwks;
        });
        let proxy = TestProxy::start(Kind::Http, false, vec![issuer.forward()]).await;
        let live = Live::default();
        live.set(Some(proxy.url()));
        let oidc = service(&providers(&[("a", &issuer, true)]), &live, &[&issuer]);
        let log = crate::test_log::capture();
        let e = sign_in(&oidc, "a", &issuer).await.unwrap_err();
        let said = log.text();
        assert_eq!(e.status, 503, "{e:?}");
        assert!(
            said.contains("endpoint is http:// and use_proxy is on: not sent"),
            "{said}"
        );
        // Discovery and, for the token case, the keys and the end-session read: all over TLS.
        let asked = if plain_jwks { 1 } else { 3 };
        assert_eq!(issuer.requests(), asked, "plain_jwks {plain_jwks}");
        assert_eq!(proxy.targets().len(), asked);
    }
}

/// REQ: API-004 (ADR-332) — a token signed by a key the provider doesn't publish is refused through
/// the proxy as directly; an error of the provider's is a refusal in its words; an answer that
/// can't be read is logged by its kind only, so nothing a token response holds reaches the log.
#[tokio::test]
async fn api_004_a_bad_token_answer_is_refused_and_quoted_nowhere() {
    let issuer = Issuer::start("localhost").await;
    let proxy = TestProxy::start(Kind::Http, false, vec![issuer.forward()]).await;
    let live = Live::default();
    live.set(Some(proxy.url()));
    let oidc = service(&providers(&[("a", &issuer, true)]), &live, &[&issuer]);
    for (answer, detail, logged) in [
        (TokenAnswer::WrongKey, "signature doesn't verify", None),
        (TokenAnswer::Refused, "invalid_grant", None),
        (
            TokenAnswer::Unparsable,
            "the provider's answer was not understood",
            Some("it couldn't be parsed"),
        ),
        (
            TokenAnswer::NotJson,
            "the provider's answer was not understood",
            Some("it wasn't a token response"),
        ),
    ] {
        issuer.set(|b| b.token = answer);
        let log = crate::test_log::capture();
        let e = sign_in(&oidc, "a", &issuer).await.unwrap_err();
        let said = log.text();
        assert_eq!(e.status, 401, "{answer:?}: {e:?}");
        assert!(e.detail.contains(detail), "{answer:?}: {}", e.detail);
        if let Some(line) = logged {
            assert!(said.contains(line), "{answer:?}: {said}");
        }
        for secret in [TOKEN, CODE, CLIENT_SECRET] {
            assert!(!said.contains(secret), "{answer:?}: {secret}: {said}");
            assert!(!e.detail.contains(secret), "{answer:?}: {}", e.detail);
        }
    }
}

/// REQ: API-004 (ADR-332) — start-up says when a provider with `use_proxy` has no proxy; a
/// provider without the key says nothing.
#[tokio::test]
async fn api_004_use_proxy_without_a_proxy_is_said_at_start() {
    let issuer = Issuer::start("localhost").await;
    for (use_proxy, proxy, said_it) in [
        (true, None, true),
        (true, Some("http://10.0.0.2:3128"), false),
        (false, None, false),
    ] {
        let live = Live::default();
        live.set(proxy.map(str::to_owned));
        let log = crate::test_log::capture();
        let _ = service(&providers(&[("a", &issuer, use_proxy)]), &live, &[]);
        let said = log.text();
        assert_eq!(
            said.contains(
                "sign-in provider a has use_proxy = true and no [outbound] proxy is in force"
            ),
            said_it,
            "{use_proxy} {proxy:?}: {said}"
        );
    }
}

/// REQ: API-004 (ADR-332) — a change that takes the proxy away says so; one that leaves it, or
/// finds none to take, says nothing.
#[tokio::test]
async fn api_004_taking_the_proxy_away_is_said_once() {
    let issuer = Issuer::start("localhost").await;
    let proxy = |set: bool| {
        let mut c = providers(&[("a", &issuer, true)]);
        c.outbound.proxy =
            set.then(|| telltale_config::SafeString::new("http://10.0.0.2:3128").unwrap());
        c
    };
    let line = oidc_proxy_taken_away(&proxy(true), &proxy(false)).unwrap();
    assert!(line.contains("sign-in provider a"), "{line}");
    for (current, new) in [(true, true), (false, false), (false, true)] {
        assert!(oidc_proxy_taken_away(&proxy(current), &proxy(new)).is_none());
    }
}

/// REQ: API-004 (ADR-332) — `use_proxy` needs an `https://` issuer, and `config check` says when
/// these files set no proxy. A file without the key loads as before, and it isn't written out.
#[test]
fn api_004_use_proxy_is_checked_with_the_configuration() {
    let load = |issuer: &str, extra: &str| {
        let text = format!(
            "{extra}[auth.oidc]\npublic_url = \"https://dns.example.com\"\n[[auth.oidc.provider]]\n\
             id = \"a\"\nissuer = \"{issuer}\"\nclient_id = \"t\"\ndefault_role = \"viewer\"\n\
             use_proxy = true\n"
        );
        telltale_config::Loader::new()
            .toml_str("t.toml", text)
            .env(Vec::<(String, String)>::new())
            .load()
    };
    let e = load("http://idp.example.com", "").map(|_| ()).unwrap_err();
    assert!(
        e.iter().any(|e| e
            .to_string()
            .contains("must be an https:// URL with use_proxy = true")),
        "{e:?}"
    );
    let warned = |w: &[String]| {
        w.iter()
            .any(|w| w.contains("use_proxy: no proxy in these files"))
    };
    let loaded = load("https://idp.example.com", "").unwrap();
    assert!(warned(&loaded.warnings), "{:?}", loaded.warnings);
    let loaded = load(
        "https://idp.example.com",
        "[outbound]\nproxy = \"http://10.0.0.2:3128\"\n",
    )
    .unwrap();
    assert!(!warned(&loaded.warnings), "{:?}", loaded.warnings);
    let mut off = loaded.config.auth.oidc.provider[0].clone();
    assert!(off.use_proxy);
    off.use_proxy = false;
    assert!(!serde_json::to_string(&off).unwrap().contains("use_proxy"));
}
