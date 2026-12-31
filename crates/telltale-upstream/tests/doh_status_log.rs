//! UPS-006, OBS-011 — what the log says when a DoH upstream, over HTTP/2 or HTTP/3, answers
//! with another HTTP status than 200: one line naming the upstream and the status, without the
//! URL; and none for a self-probe (OBS-020), which builds a new upstream every round. Against
//! TelltaleDNS's own listeners, which answer 404 off their path.

#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use telltale_net::{
    CertStore, Doh3Config, Doh3Server, DohConfig, DohServer, RequestMeta, Response,
};
use telltale_proto::{NameBuf, ResponseBuilder, parse_query, rcode, rtype};
use telltale_upstream::{Endpoint, Question, TlsOptions, Upstream, UpstreamOptions};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};

/// The warnings this crate logged, each as its whole text (message and fields).
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() == tracing::Level::WARN && m.target().starts_with("telltale_upstream")
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl Visit for Text {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../telltale-net/testdata")
        .join(name)
}

/// Two queries to `url`, which no listener path matches: both fail.
async fn ask_twice(url: &str, name: &str, self_probe: bool) {
    let trusted = TlsOptions {
        extra_roots: vec![CertificateDer::from_pem_file(fixture("ca.crt")).unwrap()],
    };
    let opts = UpstreamOptions {
        timeout: Duration::from_secs(2),
        tls_server_name: Some("dns.test".into()),
        self_probe,
        ..UpstreamOptions::default()
    };
    let ep = Endpoint::parse(url).unwrap();
    let up = Upstream::build(1, name, ep, &opts, &trusted).unwrap();
    let q = Question {
        name: NameBuf::from_presentation("asked-name.example").unwrap(),
        qtype: rtype::A,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    };
    for _ in 0..2 {
        assert!(up.exchange(&q, Duration::from_secs(2)).await.is_err());
    }
}

/// REQ: UPS-006, OBS-011, OBS-020 — a status other than 200 is logged once per upstream in a
/// minute, naming the upstream and the status and nothing of the URL or the query; a self-probe
/// logs none.
#[tokio::test]
async fn obs_011_a_doh_status_line_names_the_upstream_and_not_its_url() {
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());

    let handler = Arc::new(|req: &[u8], _: &RequestMeta, out: &mut [u8]| {
        let q = parse_query(req).unwrap();
        let mut b = ResponseBuilder::new(&q, out, rcode::NOERROR).unwrap();
        b.answer_a(60, Ipv4Addr::new(192, 0, 2, 33)).unwrap();
        Response::Ready(b.finish(None).unwrap())
    });
    let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    let h2 = DohServer::bind(
        DohConfig::new(local, Arc::clone(&store)),
        Arc::clone(&handler),
    )
    .unwrap();
    let h3 = Doh3Server::bind(&Doh3Config::new(local, store), handler).unwrap();
    let rest = "/SECRET-PATH?token=SECRET-TOKEN";
    let urls = [
        (
            "over-h2",
            format!("https://{}{rest}", h2.socket_addr().unwrap()),
        ),
        ("over-h3", format!("h3://{}{rest}", h3.local_addr())),
    ];

    for (name, url) in &urls {
        ask_twice(url, name, true).await;
    }
    let said = warnings.0.lock().unwrap().clone();
    assert_eq!(said, [] as [&str; 0], "a self-probe logs no status");

    for (name, url) in &urls {
        ask_twice(url, name, false).await;
    }
    let said = warnings.0.lock().unwrap().clone();
    assert_eq!(said.len(), 2, "one line for each upstream: {said:?}");
    for ((name, _), line) in urls.iter().zip(&said) {
        assert!(line.contains(&format!("upstream={name}")), "{line}");
        assert!(line.contains("status=404"), "{line}");
        for hidden in ["SECRET", "://", "127.0.0.1", "asked-name", "dns.test"] {
            assert!(!line.contains(hidden), "{hidden}: {line}");
        }
    }
}
