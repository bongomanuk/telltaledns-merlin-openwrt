//! REQ: API-003 (ADR-149) — HTTPS on the API listener (`[api] tls`).
//!
//! The certificate is the operator's PEM files, re-read within 10 s of a change like the DNS
//! listeners', or a self-signed one made on first start and kept in `<data_dir>/api-tls/`, for
//! this host's name and addresses. The listener tells TLS from plain HTTP by a connection's
//! first byte: plain requests are redirected to `https://`, except the health probes, which
//! keep answering health checks that speak plain HTTP.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router as HttpRouter;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::Incoming;
use hyper::service::Service as _;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use telltale_api::auth::routes::TlsConnection;
use telltale_config::{ApiTls, Config};
use telltale_net::CertStore;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

/// How long a connection may take to send its first byte, and then to finish the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// How long a request's headers may take to arrive.
const HEADERS: Duration = Duration::from_secs(30);

/// REQ: NFR-001, API-003 — maximum concurrent accepted TCP connections on the HTTPS API listener.
const MAX_HTTP_CONNS: usize = crate::http::MAX_HTTP_CONNS;

/// A TLS `ClientHello` starts with this record type; HTTP starts with a method's letter.
const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// Paths a plain HTTP request is still answered on: the health probes (`telltale health`, the
/// Compose healthcheck), which say nothing worth protecting.
const PLAIN_PATHS: [&str; 3] = ["/livez", "/healthz", "/readyz"];

/// Per-listener state shared with every connection task.
#[derive(Clone)]
struct ConnCfg {
    app: HttpRouter,
    acceptor: tokio_rustls::TlsAcceptor,
    hsts: bool,
    header_timeout: Duration,
    allowed: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    trusted_hosts: Arc<[String]>,
    stop: watch::Receiver<bool>,
}

/// Serves `app` on `addr` over TLS (and the redirect for plain HTTP) until `shutdown`.
pub(crate) async fn serve(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<SocketAddr> {
    serve_with_limits(addr, app, tls, MAX_HTTP_CONNS, HEADERS, shutdown).await
}

/// Serves `app` over TLS (and plain-HTTP redirect) with an explicit connection cap and header
/// read timeout.
pub(crate) async fn serve_with_limits(
    addr: SocketAddr,
    app: HttpRouter,
    tls: &ApiTlsSetup,
    max_conns: usize,
    header_timeout: Duration,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.store.server_config(&[b"http/1.1"])?);
    if !tls.self_signed {
        crate::server::watch_cert(Arc::clone(&tls.store));
    }
    let slots = Arc::new(Semaphore::new(max_conns.max(1)));
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    let base = ConnCfg {
        app,
        acceptor,
        hsts: tls.hsts,
        header_timeout,
        allowed: Arc::clone(&tls.allowed),
        trusted_hosts: Arc::clone(&tls.trusted_hosts),
        stop: stop.clone(),
    };
    tokio::spawn(async move {
        let mut stopping = stop;
        loop {
            let accepted = tokio::select! {
                r = listener.accept() => r,
                () = stopped(&mut stopping) => return,
            };
            let Ok((tcp, peer)) = accepted else {
                // Out of file descriptors and the like: don't spin.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                tracing::debug!(%peer, max_conns, "api_tls: connection limit reached; closing");
                drop(tcp);
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let local_ip = tcp.local_addr().map_or_else(|_| bound.ip(), |a| a.ip());
            let cfg = base.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = connection(tcp, peer, local_ip, cfg).await;
            });
        }
    });
    Ok(bound)
}

/// One connection: TLS if its first byte says so, else plain HTTP for the redirect.
async fn connection(
    tcp: TcpStream,
    peer: SocketAddr,
    local_ip: IpAddr,
    cfg: ConnCfg,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    let peek_timeout = HANDSHAKE.min(cfg.header_timeout);
    let n = tokio::time::timeout(peek_timeout, tcp.peek(&mut first))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    if n == 0 {
        return Ok(());
    }
    if first[0] == TLS_HANDSHAKE_RECORD {
        let s = tokio::time::timeout(HANDSHAKE, cfg.acceptor.accept(tcp))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        http1(TokioIo::new(s), peer, local_ip, true, cfg).await;
    } else {
        http1(TokioIo::new(tcp), peer, local_ip, false, cfg).await;
    }
    Ok(())
}

/// Serves HTTP/1.1 on `io`, with the peer's address (and, over TLS, the [`TlsConnection`]
/// marker) on every request, as `axum::serve` would.
async fn http1<I>(io: I, peer: SocketAddr, local_ip: IpAddr, tls: bool, mut cfg: ConnCfg)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let hsts = tls && cfg.hsts;
    let header_timeout = cfg.header_timeout;
    let app = cfg.app;
    let allowed = cfg.allowed;
    let trusted_hosts = cfg.trusted_hosts;
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let app = TowerToHyperService::new(app.clone());
        let allowed = Arc::clone(&allowed);
        let trusted_hosts = Arc::clone(&trusted_hosts);
        async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            if tls {
                req.extensions_mut().insert(TlsConnection);
            } else if !PLAIN_PATHS.contains(&req.uri().path()) {
                // REQ: API-003, OPS-009 (ADR-029) — enforce `allowed_networks` before issuing any
                // plain-HTTP redirect so disallowed peers receive 403, never a redirect.
                if !allowed(peer.ip()) {
                    let mut resp = StatusCode::FORBIDDEN.into_response();
                    telltale_api::apply_security_headers(&mut resp, false);
                    return Ok::<_, Infallible>(resp);
                }
                return Ok::<_, Infallible>(redirect(&req, local_ip, &trusted_hosts));
            }
            let mut resp = app.call(req.map(Body::new)).await?;
            if hsts {
                resp.headers_mut().insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=31536000"),
                );
            }
            Ok(resp)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = stopped(&mut cfg.stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

/// Resolves once `stop` turns true (without holding its guard across an await).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// Parsed, syntax-validated host component from an HTTP `Host` header.
enum HostKind {
    Ip(IpAddr),
    Dns(String),
}

/// Validates a plain-HTTP `Host` header as a strict `host[:port]` authority (no userinfo, path,
/// query, fragment, whitespace, or duplicate headers) and verifies the host against loopback, the
/// accepted socket's local IP, the TLS certificate SANs, and any configured `public_url` host.
fn validated_host(
    headers: &HeaderMap,
    local_ip: IpAddr,
    trusted_hosts: &[String],
) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let raw = hosts.next()?.to_str().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['@', '/', '\\', '?', '#'])
    {
        return None;
    }
    let auth: http::uri::Authority = raw.parse().ok()?;
    let host = auth.host();
    if host.is_empty() {
        return None;
    }
    let port = match auth.port_u16() {
        Some(0) => return None,
        p => p,
    };
    let reconstructed = match port {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    // Reject trailing `:`, leading-zero ports (`:08053`), userinfo, or any form `Authority`
    // normalized differently from strict `host[:port]`.
    if !reconstructed.eq_ignore_ascii_case(raw) {
        return None;
    }
    let kind = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip: Ipv6Addr = inner.parse().ok()?;
        HostKind::Ip(IpAddr::V6(ip).to_canonical())
    } else if host.contains(['[', ']', ':']) {
        return None;
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        HostKind::Ip(IpAddr::V4(ip))
    } else if is_valid_hostname(host) {
        HostKind::Dns(host.trim_end_matches('.').to_ascii_lowercase())
    } else {
        return None;
    };
    if !is_trusted_host(&kind, local_ip, trusted_hosts) {
        return None;
    }
    let clean_host = match kind {
        HostKind::Ip(IpAddr::V4(v4)) => v4.to_string(),
        HostKind::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
        HostKind::Dns(dns) => dns,
    };
    Some(match port {
        Some(p) => format!("{clean_host}:{p}"),
        None => clean_host,
    })
}

/// Whether `host` is a syntactically valid ASCII DNS hostname (RFC 1123).
fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

/// Whether `host` is a trusted redirect target: loopback, the socket's own local IP, a TLS
/// certificate SAN (including single-label wildcards), or the configured OIDC `public_url` host.
fn is_trusted_host(host: &HostKind, local_ip: IpAddr, trusted_hosts: &[String]) -> bool {
    let local_canonical = local_ip.to_canonical();
    match host {
        HostKind::Ip(ip) => {
            if ip.is_loopback() || (!local_canonical.is_unspecified() && *ip == local_canonical) {
                return true;
            }
            trusted_hosts.iter().any(|entry| {
                entry
                    .parse::<IpAddr>()
                    .is_ok_and(|t| t.to_canonical() == *ip)
            })
        }
        HostKind::Dns(name) => {
            if name == "localhost" {
                return true;
            }
            trusted_hosts
                .iter()
                .any(|entry| dns_san_matches(entry, name))
        }
    }
}

/// Matches a DNS SAN (exact or single-label wildcard `*.example.com`) against lowercase `host`.
fn dns_san_matches(san: &str, host: &str) -> bool {
    let san = san.trim_end_matches('.').to_ascii_lowercase();
    if san == host {
        return true;
    }
    if let Some(suffix) = san.strip_prefix("*.")
        && let Some(prefix) = host.strip_suffix(suffix).and_then(|p| p.strip_suffix('.'))
    {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    false
}

/// REQ: API-003 (ADR-149) — `307` to the same URL over `https://` for safe `GET`/`HEAD` requests
/// with a strictly validated, trusted `Host` header (temporary: turning TLS off again mustn't
/// leave browsers stuck on a cached redirect). Non-`GET`/`HEAD` requests receive `426 Upgrade
/// Required` so mutating bodies/credentials are never re-posted via redirect.
fn redirect<B>(req: &Request<B>, local_ip: IpAddr, trusted_hosts: &[String]) -> Response {
    let mut resp = if req.method() != Method::GET && req.method() != Method::HEAD {
        (
            StatusCode::UPGRADE_REQUIRED,
            [(header::UPGRADE, HeaderValue::from_static("TLS/1.2"))],
            "use https://\n",
        )
            .into_response()
    } else if let Some(authority) = validated_host(req.headers(), local_ip, trusted_hosts) {
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
        if path.starts_with('/') {
            let to = format!("https://{authority}{path}");
            match HeaderValue::from_str(&to) {
                Ok(v) => (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, v)],
                    "use https://\n",
                )
                    .into_response(),
                Err(_) => (StatusCode::BAD_REQUEST, "use https://\n").into_response(),
            }
        } else {
            (StatusCode::BAD_REQUEST, "use https://\n").into_response()
        }
    } else {
        (StatusCode::BAD_REQUEST, "use https://\n").into_response()
    };
    telltale_api::apply_security_headers(&mut resp, false);
    resp
}

/// The API listener's TLS: the certificate, whether to send HSTS, the `allowed_networks` gate,
/// and trusted redirect hostnames/IPs from the certificate SANs and `public_url`.
#[derive(Clone)]
pub(crate) struct ApiTlsSetup {
    pub store: Arc<CertStore>,
    /// Only with the operator's own certificate: HSTS tells a browser to refuse plain HTTP
    /// and certificate warnings for the name, and a self-signed certificate is one long
    /// warning until it's trusted, so the browser would leave no way in.
    pub hsts: bool,
    /// The certificate is ours (self-signed), not the operator's.
    pub self_signed: bool,
    /// REQ: API-003, OPS-009 — checked before any plain-HTTP redirect; dynamically follows
    /// `[access] allowed_networks` reloads when wired with [`ApiTlsSetup::with_sources`].
    pub allowed: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    /// Certificate SANs (DNS names and IPs) plus any configured OIDC `public_url` host.
    pub trusted_hosts: Arc<[String]>,
}

impl ApiTlsSetup {
    /// Wires `allowed` to read the running `[access] allowed_networks` from `src` on every
    /// request, so SIGHUP/API reloads take effect immediately on plain-HTTP requests too.
    pub(crate) fn with_sources(mut self, src: Arc<crate::http::Sources>) -> Self {
        self.allowed = Arc::new(move |ip| {
            telltale_policy::is_allowed(&src.config.load().access.allowed_networks, ip)
        });
        self
    }
}

/// Extracts trusted redirect hostnames/IPs from the certificate's SANs and `[auth.oidc]
/// public_url`.
fn collect_trusted_hosts(cert_path: &Path, cfg: &Config) -> Arc<[String]> {
    let mut hosts = Vec::new();
    if let Ok(pem) = std::fs::read_to_string(cert_path)
        && let Ok(names) = telltale_cluster::pki::names(&pem)
    {
        for name in names {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && !hosts
                    .iter()
                    .any(|h: &String| h.eq_ignore_ascii_case(trimmed))
            {
                hosts.push(trimmed.to_owned());
            }
        }
    }
    let public_url = cfg.auth.oidc.public_url.as_str().trim();
    if !public_url.is_empty()
        && let Ok(uri) = public_url.parse::<http::Uri>()
        && let Some(host) = uri.host()
    {
        let clean = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if !clean.is_empty() && !hosts.iter().any(|h: &String| h.eq_ignore_ascii_case(clean)) {
            hosts.push(clean.to_owned());
        }
    }
    hosts.into()
}

/// Where the self-signed certificate and key are kept.
pub(crate) fn self_signed_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = data_dir.join("api-tls");
    (dir.join("cert.pem"), dir.join("key.pem"))
}

/// Loads the configured certificate, making the self-signed one first if it doesn't exist.
pub(crate) fn setup(cfg: &Config, tls: &ApiTls) -> io::Result<ApiTlsSetup> {
    let nets = cfg.access.allowed_networks.clone();
    let allowed: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> =
        Arc::new(move |ip| telltale_policy::is_allowed(&nets, ip));
    if let (Some(cert), Some(key)) = (&tls.cert, &tls.key) {
        let store = CertStore::load(cert.as_str(), key.as_str())?;
        let trusted_hosts = collect_trusted_hosts(Path::new(cert.as_str()), cfg);
        return Ok(ApiTlsSetup {
            store,
            hsts: true,
            self_signed: false,
            allowed,
            trusted_hosts,
        });
    }
    let (cert, key) = self_signed_paths(Path::new(cfg.node.data_dir.as_str()));
    if !cert.exists() || !key.exists() {
        let names = names(cfg.api.listen);
        make_self_signed(&cert, &key, &names)?;
        tracing::info!(
            cert = %cert.display(),
            names = %names.join(", "),
            "made a self-signed certificate for the API (browsers warn until it's trusted)"
        );
    }
    let store = CertStore::load(&cert, &key)?;
    let trusted_hosts = collect_trusted_hosts(&cert, cfg);
    Ok(ApiTlsSetup {
        store,
        hsts: false,
        self_signed: true,
        allowed,
        trusted_hosts,
    })
}

/// The names a self-signed certificate covers: localhost and loopback, this host's name (and
/// `<name>.local` for mDNS), the listen address if it's a specific one, and the addresses this
/// host reaches the network from.
fn names(listen: SocketAddr) -> Vec<String> {
    let mut v: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Some(h) = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h != "localhost")
    {
        if !h.contains('.') {
            v.push(format!("{h}.local"));
        }
        v.push(h);
    }
    let mut ips = vec![listen.ip()];
    // The address a socket would send from toward a public address (nothing is sent).
    for probe in [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ] {
        let local = if probe.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        if let Ok(s) = UdpSocket::bind(local)
            && s.connect((probe, 53)).is_ok()
            && let Ok(a) = s.local_addr()
        {
            ips.push(a.ip());
        }
    }
    for ip in ips {
        let s = ip.to_string();
        if !ip.is_unspecified() && !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// Writes a new self-signed certificate (ECDSA P-256, which every browser accepts) for `names`.
fn make_self_signed(cert: &Path, key: &Path, names: &[String]) -> io::Result<()> {
    let other = |e: rcgen::Error| io::Error::other(format!("self-signed certificate: {e}"));
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(other)?;
    let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(other)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "TelltaleDNS (self-signed)");
    let c = params.self_signed(&pair).map_err(other)?;
    if let Some(dir) = cert.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_private(key, pair.serialize_pem().as_bytes())?;
    std::fs::write(cert, c.pem())
}

/// Writes `bytes` readable by this user only.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: API-003 (ADR-149) — the self-signed certificate is made once, covers loopback
    /// and the listen address, and loads; its key is private to the user.
    #[test]
    fn api_003_self_signed_certificate_is_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "192.0.2.53:8053".parse().unwrap();
        let tls = ApiTls {
            self_signed: true,
            ..ApiTls::default()
        };
        let s = setup(&cfg, &tls).unwrap();
        assert!(s.self_signed && !s.hsts);
        let (cert, key) = self_signed_paths(dir.path());
        let pem = std::fs::read_to_string(&cert).unwrap();
        let first = std::fs::metadata(&cert).unwrap().modified().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the key is private");
        }
        let names = names(cfg.api.listen);
        assert!(names.iter().any(|n| n == "127.0.0.1"));
        assert!(names.iter().any(|n| n == "192.0.2.53"));
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        // A second start keeps it.
        setup(&cfg, &tls).unwrap();
        assert_eq!(std::fs::metadata(&cert).unwrap().modified().unwrap(), first);
    }

    /// The first DER element of `der`: its tag, its content, and what follows it.
    fn tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
        let (tag, first) = (der[0], der[1]);
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            let len = der[2..2 + n]
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            (len, 2 + n)
        };
        (tag, &der[header..header + len], &der[header + len..])
    }

    /// REQ: API-003, NFR-005 (ADR-247) — the self-signed certificate's key has the layout the
    /// earlier build wrote for an ECDSA P-256 key, so a node that goes back to the earlier version
    /// reads it: PKCS#8 version 0 holding an `ECPrivateKey` of version 1, with the public key in
    /// `[1]` and no parameters in `[0]` (the curve is in the algorithm identifier).
    #[test]
    fn api_003_the_self_signed_key_keeps_the_layout_an_earlier_build_reads() {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject as _;
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        make_self_signed(&cert, &key, &["api.example".to_owned()]).unwrap();
        let pem = std::fs::read(&key).unwrap();
        let key = PrivateKeyDer::from_pem_slice(&pem).unwrap();
        assert!(matches!(key, PrivateKeyDer::Pkcs8(_)), "a PKCS#8 key");
        let der = key.secret_der();

        // PrivateKeyInfo ::= SEQUENCE { version, algorithm, privateKey }, nothing after it.
        let (tag, info, rest) = tlv(der);
        assert_eq!((tag, rest.len()), (0x30, 0), "one SEQUENCE");
        let (tag, version, info) = tlv(info);
        assert_eq!((tag, version), (0x02, &[0u8][..]), "PKCS#8 version 0");
        // The algorithm is id-ecPublicKey with the named curve prime256v1.
        let (tag, algorithm, info) = tlv(info);
        assert_eq!(tag, 0x30);
        assert_eq!(
            algorithm,
            [
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                0xce, 0x3d, 0x03, 0x01, 0x07
            ]
        );
        // The private key is an OCTET STRING and nothing follows it (no attributes).
        let (tag, private_key, rest) = tlv(info);
        assert_eq!(
            (tag, rest.len()),
            (0x04, 0),
            "the private key, then nothing"
        );

        // ECPrivateKey ::= SEQUENCE { version 1, privateKey, [0] parameters OPTIONAL, [1] publicKey }
        let (tag, ec, rest) = tlv(private_key);
        assert_eq!((tag, rest.len()), (0x30, 0), "one SEQUENCE");
        let (tag, version, ec) = tlv(ec);
        assert_eq!((tag, version), (0x02, &[1u8][..]), "ECPrivateKey version 1");
        let (tag, scalar, ec) = tlv(ec);
        assert_eq!(
            (tag, scalar.len()),
            (0x04, 32),
            "the 32-byte private scalar"
        );
        // The next element is [1], so there is no [0] (0xa0) with the parameters.
        let (tag, public, rest) = tlv(ec);
        assert_eq!(tag, 0xa1, "the public key is in [1], with no [0] before it");
        assert_eq!(rest.len(), 0, "nothing after [1]");
        let (tag, bits, _) = tlv(public);
        assert_eq!(tag, 0x03, "a BIT STRING");
        assert_eq!(bits.len(), 66, "no unused bits, then a 65-byte point");
        assert_eq!(bits[..2], [0x00, 0x04], "an uncompressed point");
    }

    /// REQ: API-003 (ADR-149) — over TLS a request is marked HTTPS and carries the peer's
    /// address (`telltale ctl`'s client, trusting the self-signed certificate, gets through);
    /// plain HTTP on the same port is redirected to https://, except the probes; HSTS only
    /// with the operator's own certificate.
    #[tokio::test]
    async fn api_003_https_listener_and_the_plain_http_redirect() {
        use axum::routing::get;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "127.0.0.1:0".parse().unwrap();
        let tls = setup(
            &cfg,
            &ApiTls {
                self_signed: true,
                ..ApiTls::default()
            },
        )
        .unwrap();
        let app =
            HttpRouter::new()
                .route(
                    "/who",
                    get(
                        |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                         ext: axum::http::Extensions| async move {
                            format!("{} tls={}", peer.ip(), ext.get::<TlsConnection>().is_some())
                        },
                    ),
                )
                .route("/livez", get(|| async { "ok\n" }));
        let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let addr = serve(cfg.api.listen, app, &tls, async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();

        let (cert, _) = self_signed_paths(dir.path());
        let client = crate::ctl::client(Some(&cert)).unwrap();
        let get = |url: String| http::Request::get(url).body(Vec::new()).unwrap();
        let r = client
            .request(
                get(format!("https://127.0.0.1:{}/who", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(String::from_utf8_lossy(r.body()), "127.0.0.1 tls=true");
        assert!(
            r.headers().get("strict-transport-security").is_none(),
            "no HSTS when self-signed"
        );

        // Without trusting the certificate, the handshake fails.
        let plain_client = crate::ctl::client(None).unwrap();
        assert!(
            plain_client
                .request(
                    get(format!("https://127.0.0.1:{}/who", addr.port())),
                    1 << 16
                )
                .await
                .is_err()
        );

        // Plain HTTP: a redirect to the same URL over https://; the probes still answer.
        let r = plain_client
            .request(
                get(format!("http://127.0.0.1:{}/who?x=1", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 307);
        assert_eq!(
            r.headers()["location"],
            format!("https://127.0.0.1:{}/who?x=1", addr.port()).as_str()
        );
        let r = plain_client
            .request(
                get(format!("http://127.0.0.1:{}/livez", addr.port())),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(
            (r.status().as_u16(), r.body().as_slice()),
            (200, &b"ok\n"[..])
        );
    }

    /// REQ: API-003, OPS-009 (F-01) — plain-HTTP requests from peers outside `allowed_networks`
    /// receive `403 Forbidden` BEFORE any redirect or `426` is issued, and reloading
    /// `[access] allowed_networks` via `with_sources` takes effect on the next request.
    #[tokio::test]
    async fn api_003_f01_plain_http_enforces_allowed_networks_before_redirect() {
        use axum::routing::get;
        let dir = tempfile::tempdir().unwrap();
        let src = Arc::new(crate::http::tests::sources_in(dir.path()));
        let mut cfg = Config::clone(&src.config.load());
        cfg.api.listen = "127.0.0.1:0".parse().unwrap();
        cfg.access.allowed_networks = vec![telltale_config::Cidr::parse("10.0.0.0/8").unwrap()];
        src.config.store(Arc::new(cfg.clone()));

        let tls = setup(
            &cfg,
            &ApiTls {
                self_signed: true,
                ..ApiTls::default()
            },
        )
        .unwrap()
        .with_sources(Arc::clone(&src));

        let app = HttpRouter::new().route("/who", get(|| async { "ok\n" }));
        let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let addr = serve(cfg.api.listen, app, &tls, async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();

        let client = crate::ctl::client(None).unwrap();
        // Disallowed loopback peer gets 403, never 307 or Location.
        let r = client
            .request(
                http::Request::get(format!("http://127.0.0.1:{}/who", addr.port()))
                    .body(Vec::new())
                    .unwrap(),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        assert!(r.headers().get("location").is_none());
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(r.headers()["x-frame-options"], "DENY");

        // Non-GET from disallowed peer also gets 403 before 426.
        let r = client
            .request(
                http::Request::post(format!("http://127.0.0.1:{}/who", addr.port()))
                    .body(b"secret=1".to_vec())
                    .unwrap(),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        assert!(r.headers().get("location").is_none());

        // Reload `[access] allowed_networks` to allow loopback: redirect now succeeds.
        let mut updated = Config::clone(&src.config.load());
        updated.access.allowed_networks =
            vec![telltale_config::Cidr::parse("127.0.0.0/8").unwrap()];
        src.config.store(Arc::new(updated));

        let r = client
            .request(
                http::Request::get(format!("http://127.0.0.1:{}/who", addr.port()))
                    .body(Vec::new())
                    .unwrap(),
                1 << 16,
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 307);
        assert_eq!(
            r.headers()["location"],
            format!("https://127.0.0.1:{}/who", addr.port()).as_str()
        );
    }

    /// REQ: API-003 (F-01) — `redirect()` strictly validates `Host` as a trusted `host[:port]`
    /// authority (rejecting `@`, `/`, `\`, `?`, `#`, whitespace, duplicates, malformed ports, and
    /// untrusted external hosts).
    #[test]
    fn api_003_f01_redirect_rejects_crafted_and_untrusted_hosts() {
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 53));
        let trusted = vec![
            "dns.example.com".to_owned(),
            "*.wild.example".to_owned(),
            "10.0.0.5".to_owned(),
        ];

        // Malformed / injection / untrusted Host headers -> 400 Bad Request, no Location.
        for bad_host in [
            "",
            "127.0.0.1@evil.com",
            "user@dns.example.com",
            "dns.example.com/evil",
            "dns.example.com\\evil",
            "dns.example.com?x=1",
            "dns.example.com#frag",
            "dns.example.com evil.com",
            "dns.example.com:",
            "dns.example.com:0",
            "dns.example.com:08053",
            "evil.com",
            "evil.com:8053",
            "203.0.113.99:8053",
            "a.b.wild.example",
            "wild.example",
        ] {
            let mut builder = Request::builder().method(Method::GET).uri("/api/v1/status");
            if let Ok(hv) = HeaderValue::from_str(bad_host) {
                builder = builder.header(header::HOST, hv);
            }
            let req = builder.body(()).unwrap();
            let resp = redirect(&req, local_ip, &trusted);
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "bad host `{bad_host}` must be rejected"
            );
            assert!(
                resp.headers().get(header::LOCATION).is_none(),
                "bad host `{bad_host}` must not emit Location"
            );
        }

        // Duplicate Host headers -> 400 Bad Request.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/who")
            .header(header::HOST, "dns.example.com")
            .header(header::HOST, "evil.com")
            .body(())
            .unwrap();
        assert_eq!(
            redirect(&req, local_ip, &trusted).status(),
            StatusCode::BAD_REQUEST
        );

        // Missing Host header -> 400 Bad Request.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/who")
            .body(())
            .unwrap();
        assert_eq!(
            redirect(&req, local_ip, &trusted).status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// REQ: API-003 (F-01) — `redirect()` issues `307` for safe `GET`/`HEAD` requests to trusted
    /// hosts and returns `426 Upgrade Required` for non-GET/HEAD methods.
    #[test]
    fn api_003_f01_redirect_allows_trusted_hosts_and_rejects_unsafe_methods() {
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 53));
        let trusted = vec![
            "dns.example.com".to_owned(),
            "*.wild.example".to_owned(),
            "10.0.0.5".to_owned(),
        ];

        // Valid trusted Host headers (loopback, local_ip, exact SAN, wildcard SAN, IPv6) -> 307.
        for (host, want) in [
            ("127.0.0.1:8053", "https://127.0.0.1:8053/who?x=1"),
            ("localhost:8053", "https://localhost:8053/who?x=1"),
            ("[::1]:8053", "https://[::1]:8053/who?x=1"),
            ("192.168.1.53:8053", "https://192.168.1.53:8053/who?x=1"),
            (
                "DNS.Example.COM:8443",
                "https://dns.example.com:8443/who?x=1",
            ),
            ("sub.wild.example", "https://sub.wild.example/who?x=1"),
            ("10.0.0.5:8053", "https://10.0.0.5:8053/who?x=1"),
        ] {
            for method in [Method::GET, Method::HEAD] {
                let req = Request::builder()
                    .method(method.clone())
                    .uri("/who?x=1")
                    .header(header::HOST, host)
                    .body(())
                    .unwrap();
                let resp = redirect(&req, local_ip, &trusted);
                assert_eq!(
                    resp.status(),
                    StatusCode::TEMPORARY_REDIRECT,
                    "{method} {host}"
                );
                assert_eq!(resp.headers()[header::LOCATION], want, "{method} {host}");
                assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            }
        }

        // Unsafe methods over plain HTTP -> 426 Upgrade Required (never 307).
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            let req = Request::builder()
                .method(method.clone())
                .uri("/api/v1/auth/login")
                .header(header::HOST, "dns.example.com:8053")
                .body(())
                .unwrap();
            let resp = redirect(&req, local_ip, &trusted);
            assert_eq!(
                resp.status(),
                StatusCode::UPGRADE_REQUIRED,
                "{method} must not 307-redirect"
            );
            assert!(resp.headers().get(header::LOCATION).is_none());
            assert_eq!(resp.headers()[header::UPGRADE], "TLS/1.2");
        }
    }

    /// REQ: API-003, NFR-001 (F-03) — `api_tls::serve_with_limits` caps concurrent TCP
    /// connections, releases permits on close, and closes slow-header connections.
    #[tokio::test]
    async fn api_003_f03_tls_listener_caps_connections_and_times_out_slow_headers() {
        use axum::routing::get;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        cfg.api.listen = "127.0.0.1:0".parse().unwrap();
        let tls = setup(
            &cfg,
            &ApiTls {
                self_signed: true,
                ..ApiTls::default()
            },
        )
        .unwrap();
        let app = HttpRouter::new().route("/livez", get(|| async { "ok\n" }));
        let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let addr = serve_with_limits(
            cfg.api.listen,
            app.clone(),
            &tls,
            2,
            Duration::from_secs(5),
            async {
                let _ = stop_rx.await;
            },
        )
        .await
        .unwrap();

        // Hold 2 connections open by sending an incomplete HTTP request line.
        let mut h1 = TcpStream::connect(addr).await.unwrap();
        h1.write_all(b"GET /livez HTTP/1.1\r\n").await.unwrap();
        let mut h2 = TcpStream::connect(addr).await.unwrap();
        h2.write_all(b"GET /livez HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3rd connection exceeds max_conns = 2 and is dropped without a 200 response.
        let mut over = TcpStream::connect(addr).await.unwrap();
        let _ = over
            .write_all(b"GET /livez HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), over.read_to_end(&mut buf)).await;
        assert!(
            !String::from_utf8_lossy(&buf).contains("200 OK"),
            "connection past cap must not be served: {:?}",
            String::from_utf8_lossy(&buf)
        );

        // Closing one held connection releases its permit; a new request now succeeds.
        drop(h1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut ok_conn = TcpStream::connect(addr).await.unwrap();
        ok_conn
            .write_all(b"GET /livez HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), ok_conn.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("200 OK"),
            "slot released after close: {:?}",
            String::from_utf8_lossy(&resp)
        );
        drop(h2);

        // Slow-header connection is closed once header_timeout elapses.
        let (_stop_tx2, stop_rx2) = tokio::sync::oneshot::channel::<()>();
        let slow_addr = serve_with_limits(
            cfg.api.listen,
            app,
            &tls,
            8,
            Duration::from_millis(150),
            async {
                let _ = stop_rx2.await;
            },
        )
        .await
        .unwrap();
        let mut slow = TcpStream::connect(slow_addr).await.unwrap();
        slow.write_all(b"GET /livez HTTP/1.1\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
            .await
            .expect("slow header connection timed out cleanly");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "expected EOF/reset: {closed:?}"
        );
    }
}
