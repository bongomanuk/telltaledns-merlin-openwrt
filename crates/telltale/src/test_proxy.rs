//! REQ: OPS-004, API-004 (ADR-332) — an outbound proxy inside the test process: HTTP `CONNECT`
//! and SOCKS5, with or without credentials. It records every target it is asked for, and forwards
//! the names it is given (names that resolve nowhere, such as `releases.test`) to local servers.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Http,
    Socks5,
}

/// The credentials a test proxy asks for.
pub(crate) const USER: &str = "tt-proxy-user";
pub(crate) const PASSWORD: &str = "tt-proxy-S3CRET";

pub(crate) struct TestProxy {
    pub(crate) addr: SocketAddr,
    kind: Kind,
    auth: bool,
    seen: Arc<Mutex<Vec<String>>>,
}

impl TestProxy {
    /// `forward`: `host:port` as asked, and where it goes. Anything else is refused.
    pub(crate) async fn start(kind: Kind, auth: bool, forward: Vec<(String, SocketAddr)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let forward = Arc::new(forward);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    return;
                };
                let (log, forward) = (Arc::clone(&log), Arc::clone(&forward));
                tokio::spawn(async move {
                    let _ = match kind {
                        Kind::Http => http(s, auth, &forward, &log).await,
                        Kind::Socks5 => socks5(s, auth, &forward, &log).await,
                    };
                });
            }
        });
        Self {
            addr,
            kind,
            auth,
            seen,
        }
    }

    /// The `[outbound] proxy` value that reaches it.
    pub(crate) fn url(&self) -> String {
        let scheme = match self.kind {
            Kind::Http => "http",
            Kind::Socks5 => "socks5",
        };
        if self.auth {
            format!("{scheme}://{USER}:{PASSWORD}@{}", self.addr)
        } else {
            format!("{scheme}://{}", self.addr)
        }
    }

    /// Every `host:port` asked for, in order.
    pub(crate) fn targets(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A port nothing listens on.
pub(crate) fn dead_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn destination(forward: &[(String, SocketAddr)], target: &str) -> Option<SocketAddr> {
    forward.iter().find(|(t, _)| t == target).map(|(_, a)| *a)
}

async fn http(
    mut s: TcpStream,
    auth: bool,
    forward: &[(String, SocketAddr)],
    seen: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await?);
    }
    let head = String::from_utf8_lossy(&head);
    let target = head.split_whitespace().nth(1).unwrap_or_default();
    let wanted = format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode(format!("{USER}:{PASSWORD}"))
    );
    if auth && !head.contains(&wanted) {
        return s
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await;
    }
    seen.lock().unwrap().push(target.to_owned());
    let Some(to) = destination(forward, target) else {
        return s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
    };
    let mut up = TcpStream::connect(to).await?;
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut s, &mut up).await?;
    Ok(())
}

async fn socks5(
    mut s: TcpStream,
    auth: bool,
    forward: &[(String, SocketAddr)],
    seen: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).await?;
    let mut methods = vec![0u8; usize::from(hello[1])];
    s.read_exact(&mut methods).await?;
    let method = u8::from(auth) * 2;
    if !methods.contains(&method) {
        return s.write_all(&[5, 0xff]).await;
    }
    s.write_all(&[5, method]).await?;
    if auth {
        let _version = s.read_u8().await?;
        let mut user = vec![0u8; usize::from(s.read_u8().await?)];
        s.read_exact(&mut user).await?;
        let mut password = vec![0u8; usize::from(s.read_u8().await?)];
        s.read_exact(&mut password).await?;
        let ok = user == USER.as_bytes() && password == PASSWORD.as_bytes();
        s.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            return Ok(());
        }
    }
    let mut request = [0u8; 4];
    s.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut name = vec![0u8; usize::from(s.read_u8().await?)];
            s.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Ok(()),
    };
    let target = format!("{host}:{}", s.read_u16().await?);
    seen.lock().unwrap().push(target.clone());
    let Some(to) = destination(forward, &target) else {
        return s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    let mut up = TcpStream::connect(to).await?;
    s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut s, &mut up).await?;
    Ok(())
}

/// A TLS acceptor with a self-signed certificate for `name`, and that certificate: trusted by a
/// client only when it is given as an extra root.
pub(crate) fn tls_acceptor(
    name: &str,
) -> (
    tokio_rustls::TlsAcceptor,
    rustls::pki_types::CertificateDer<'static>,
) {
    let made = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let cert = made.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(telltale_net::tls::process_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    (tokio_rustls::TlsAcceptor::from(Arc::new(config)), cert)
}
