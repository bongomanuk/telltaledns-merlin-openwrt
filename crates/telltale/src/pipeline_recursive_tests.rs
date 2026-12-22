//! REQ: UPS-006, DNS-012, DNS-007, DNS-013 (ADR-265) — what a client is told when a name's
//! authoritative servers answer lame to a `recursive://` member. A lame name is a failed lookup,
//! as it always was: with an expired answer in the cache the client is served that, stale (EDE 3);
//! with nothing cached the client gets SERVFAIL with Extended DNS Error 22 (No Reachable
//! Authority), and the SERVFAIL is not cached. The member's health accounting (a lame name counts
//! like a forwarder's SERVFAIL) is checked in `telltale-upstream`'s tests; these are the
//! pipeline's side, which the accounting must not change. Through the pipeline, against a root
//! (127.0.0.2) that refers `example` to a server (127.0.0.3) that answers SERVFAIL to everything.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use telltale_cache::{Cache, CachePolicy};
use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
use telltale_policy::ClientTable;
use telltale_proto::{
    EdnsOut, HEADER_LEN, NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype,
    summarize,
};
use telltale_telemetry::Status;
use telltale_telemetry::event::Record;
use telltale_upstream::{
    Endpoint, Group, Question, Router, Strategy, TlsOptions, Upstream, UpstreamOptions,
};
use tokio::net::UdpSocket;

use super::{Handler, Pipeline, Policy, Settings};

/// How long a test waits for something that should happen well within it.
const PATIENCE: Duration = Duration::from_secs(10);

/// EDE (option 15), two bytes long: info code 3 (Stale Answer), no text.
const EDE_STALE: [u8; 6] = [0, 15, 0, 2, 0, 3];

fn contains(msg: &[u8], needle: &[u8]) -> bool {
    msg.windows(needle.len()).any(|w| w == needle)
}

fn wire(name: &str) -> Vec<u8> {
    NameBuf::from_presentation(name).unwrap().as_wire().to_vec()
}

/// The root's referral of `example` to `ns.example` at 127.0.0.3, as a response to `query`.
fn referral(query: &[u8]) -> Option<Vec<u8>> {
    let mut name = NameBuf::default();
    let end = telltale_proto::read_name_uncompressed(query, HEADER_LEN, &mut name).ok()?;
    let mut out = query.get(..2)?.to_vec();
    out.extend(0x8000u16.to_be_bytes()); // QR, NOERROR, not authoritative
    out.extend([0, 1, 0, 0, 0, 1, 0, 1]); // one question, no answer, one NS, one glue
    out.extend(query.get(HEADER_LEN..end + 4)?);
    let mut rr = |name: &str, t: u16, rdata: &[u8]| {
        out.extend(wire(name));
        out.extend(t.to_be_bytes());
        out.extend(1u16.to_be_bytes());
        out.extend(3600u32.to_be_bytes());
        out.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend(rdata);
    };
    rr("example", rtype::NS, &wire("ns.example"));
    rr("ns.example", rtype::A, &[127, 0, 0, 3]);
    Some(out)
}

/// A server on 127.0.0.`ip`:`port` that answers every question with `reply` and counts them.
async fn server(
    ip: u8,
    port: u16,
    reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, ip)),
        port,
    ))
    .await
    .unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            seen.fetch_add(1, Ordering::Relaxed);
            if let Some(r) = reply(&buf[..n]) {
                let _ = sock.send_to(&r, from).await;
            }
        }
    });
    (addr, hits)
}

/// The tree, and a pipeline over one `recursive://` member in the default group (the default
/// stale wait, the default cache). With the number of questions the lame server got.
async fn pipeline() -> (Arc<Pipeline>, Arc<AtomicUsize>) {
    let (root, _) = server(2, 0, referral).await;
    let port = root.port();
    let (_, lame_hits) = server(3, port, |q| {
        let q = parse_query(q).ok()?;
        let mut out = [0u8; 512];
        let len = ResponseBuilder::new(&q, &mut out, rcode::SERVFAIL)
            .ok()?
            .finish(None)
            .ok()?;
        Some(out[..len].to_vec())
    })
    .await;
    (pipeline_over(port, true), lame_hits)
}

/// A pipeline over one `recursive://` member in the default group whose root is 127.0.0.2 at
/// `port`, with QNAME minimization as given.
fn pipeline_over(port: u16, qname_minimization: bool) -> Arc<Pipeline> {
    let mut opts = UpstreamOptions::default();
    opts.recursive.roots = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
    opts.recursive.port = port;
    opts.recursive.prime = false;
    opts.recursive.qname_minimization = qname_minimization;
    // At least 250 ms: the recursor clamps a server's timeout between that and this.
    opts.recursive.server_timeout = Duration::from_millis(300);
    let member = Arc::new(
        Upstream::build(
            1,
            "rec",
            Endpoint::parse("recursive://").unwrap(),
            &opts,
            &TlsOptions::default(),
        )
        .unwrap(),
    );
    let router = Router::from_groups(vec![Arc::new(Group::new(
        "default",
        vec![member],
        Strategy::Failover,
    ))]);
    let cfg: telltale_config::Config = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[upstream]]\nname = \"u\"\nurl = \"udp://127.0.0.1:9\"\n\
             [[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(router),
        Policy {
            clients: Arc::new(ClientTable::from_config(&cfg)),
            ..Policy::open()
        },
    )
}

fn meta() -> RequestMeta {
    RequestMeta {
        peer: "10.0.0.9:1000".parse().unwrap(),
        local: None,
        transport: Transport::Udp,
        client_id: None,
    }
}

/// An A query for `name` with EDNS (no DO).
fn query(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, Some(EdnsOut::new(1232))).unwrap();
    buf[..len].to_vec()
}

/// What the pipeline answers for `req`, and whether it came at once (a cache answer) rather than
/// after a wait upstream.
async fn ask(p: &Arc<Pipeline>, req: &[u8]) -> (Vec<u8>, bool) {
    let mut out = [0u8; 4096];
    match Handler(Arc::clone(p)).handle(req, &meta(), &mut out) {
        Response::Ready(len) => (out[..len].to_vec(), true),
        Response::Deferred(later) => {
            let bytes = tokio::time::timeout(PATIENCE, later)
                .await
                .expect("answered within its wait")
                .expect("an answer");
            (bytes, false)
        }
        _ => panic!("a query is answered"),
    }
}

/// The statuses of the query events since the last call.
fn statuses(p: &Arc<Pipeline>) -> Vec<Status> {
    let mut v = Vec::new();
    p.telemetry.drainer().drain(|r| {
        if let Record::Query(e, _) = r {
            v.push(e.status);
        }
    });
    v
}

/// REQ: UPS-006, DNS-007 (ADR-265) — a lame name with an expired answer in the cache is served
/// that answer, stale with EDE 3, as before lame names were counted as answers: the lookup failed,
/// the pipeline's fallback takes over. (A SERVFAIL taken for an upstream's answer would be
/// forwarded instead, and the stale one left unused.)
#[tokio::test]
async fn ups_006_a_lame_name_with_an_expired_answer_is_served_stale() {
    let (p, lame_hits) = pipeline().await;
    // An answer for www.lame.example that expired 100 s ago (TTL 300, cached 400 s ago).
    let req = query("www.lame.example");
    let q = parse_query(&req).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    b.answer_a(300, Ipv4Addr::new(198, 51, 100, 1)).unwrap();
    let len = b.finish(None).unwrap();
    let view = p
        .current()
        .router
        .select(&Question::from_query(&q), &["default"])
        .unwrap()
        .view;
    let then = Instant::now()
        .checked_sub(Duration::from_secs(400))
        .unwrap();
    p.cache
        .insert(&p.key(&q, view), &q, &out[..len], then)
        .unwrap();

    let (resp, ready) = ask(&p, &req).await;
    assert!(!ready, "the lame name was looked up first");
    assert!(
        lame_hits.load(Ordering::Relaxed) >= 1,
        "the lame server was asked, and failed"
    );
    assert_eq!(summarize(&resp).unwrap().rcode, rcode::NOERROR);
    assert!(contains(&resp, &[198, 51, 100, 1]), "the expired answer");
    assert!(contains(&resp, &EDE_STALE), "EDE 3 (Stale Answer)");
    assert_eq!(statuses(&p), vec![Status::Stale]);
}

/// REQ: UPS-006, DNS-013 (ADR-265) — a lame name with nothing cached is SERVFAIL with EDE 22 (No
/// Reachable Authority), as before lame names were counted as answers, and the SERVFAIL is not
/// cached: the next question looks the name up again.
#[tokio::test]
async fn ups_006_a_lame_name_with_nothing_cached_is_servfail_with_ede_22_and_not_cached() {
    let (p, lame_hits) = pipeline().await;
    let req = query("www.lame.example");

    let (first, ready) = ask(&p, &req).await;
    assert!(!ready, "a miss");
    assert_eq!(summarize(&first).unwrap().rcode, rcode::SERVFAIL);
    assert_eq!(
        telltale_proto::first_ede(&first),
        Some(telltale_proto::ede::NO_REACHABLE_AUTHORITY),
        "EDE 22"
    );
    let asked = lame_hits.load(Ordering::Relaxed);
    assert!(asked >= 1, "the lame server was asked");

    let (second, ready) = ask(&p, &req).await;
    assert!(!ready, "not answered from the cache");
    assert_eq!(summarize(&second).unwrap().rcode, rcode::SERVFAIL);
    assert_eq!(
        telltale_proto::first_ede(&second),
        Some(telltale_proto::ede::NO_REACHABLE_AUTHORITY),
        "EDE 22"
    );
    assert!(
        lame_hits.load(Ordering::Relaxed) > asked,
        "the name was looked up again"
    );
    assert_eq!(statuses(&p), vec![Status::ServFail, Status::ServFail]);
}

/// An A query for `name` with EDNS and DO.
fn query_do(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let mut edns = EdnsOut::new(1232);
    edns.dnssec_ok = true;
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, Some(edns)).unwrap();
    buf[..len].to_vec()
}

/// The NSEC3 owner of the proof the fake zone sends (a direct child of its signer, `example`).
const PROOF_OWNER: &str = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example";

/// A root (and the only server) that answers every A question authoritatively as a signed
/// wildcard would: `10.0.0.1` with a signature whose labels field (1) is below the owner's label
/// count (2), and in the authority section an NSEC3 record and its signature (made up: the
/// recursor reads none of the signature, the validator above would).
fn wildcard_answer(query: &[u8]) -> Option<Vec<u8>> {
    let mut name = NameBuf::default();
    let end = telltale_proto::read_name_uncompressed(query, HEADER_LEN, &mut name).ok()?;
    let mut out = query.get(..2)?.to_vec();
    out.extend(0x8400u16.to_be_bytes()); // QR, AA, NOERROR
    out.extend([0, 1, 0, 2, 0, 2, 0, 0]); // one question, two answers, two authority records
    out.extend(query.get(HEADER_LEN..end + 4)?);
    let mut rr = |owner: &[u8], t: u16, rdata: &[u8]| {
        out.extend(owner);
        out.extend(t.to_be_bytes());
        out.extend(1u16.to_be_bytes());
        out.extend(300u32.to_be_bytes());
        out.extend(u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend(rdata);
    };
    let sig = |covered: u16, labels: u8| {
        let mut d = covered.to_be_bytes().to_vec();
        d.extend([15, labels]); // algorithm, labels
        d.extend(300u32.to_be_bytes());
        d.extend(0xffff_ffffu32.to_be_bytes());
        d.extend(0u32.to_be_bytes());
        d.extend(1u16.to_be_bytes());
        d.extend(wire("example"));
        d.extend([0xab; 8]);
        d
    };
    rr(name.as_wire(), rtype::A, &[10, 0, 0, 1]);
    rr(name.as_wire(), rtype::RRSIG, &sig(rtype::A, 1));
    rr(&wire(PROOF_OWNER), rtype::NSEC3, &[1, 0, 0, 0, 0, 1, 0xaa]);
    rr(&wire(PROOF_OWNER), rtype::RRSIG, &sig(rtype::NSEC3, 2));
    Some(out)
}

/// REQ: DNS-011, DNS-012, UPS-012, DNS-006 (ADR-311, review nit N6) — a wildcard-expanded answer
/// that a DO client got through a `recursive://` member comes with the zone's proof (the NSEC3
/// record and its signature, in the authority section), and the same question asked again is
/// answered at once from the cache, with the same address and the same proof, without a second
/// question to the zone's server: the proof the validator needs on a miss is not lost on a hit.
/// (What this does not show: that the validator calls it secure. The offline signed zone of
/// `telltale-upstream` is not reachable from the pipeline's tests and the pipeline here has
/// `[dnssec] mode = "off"`; the verdict, and AD in the cached copy, are not asserted.)
#[tokio::test]
async fn dns_012_a_cached_wildcard_answer_keeps_its_proof() {
    let (root, hits) = server(2, 0, wildcard_answer).await;
    let p = pipeline_over(root.port(), false);
    let req = query_do("www.example");

    let (first, ready) = ask(&p, &req).await;
    assert!(!ready, "a miss: the zone's server is asked");
    let asked = hits.load(Ordering::Relaxed);
    assert!(asked >= 1, "the zone's server was asked");
    let has_proof = |m: &[u8]| {
        let h = telltale_proto::Header::parse(m).unwrap();
        (h.ancount, h.nscount, contains(m, &wire(PROOF_OWNER)))
    };
    assert!(contains(&first, &[10, 0, 0, 1]), "the address");
    assert_eq!(has_proof(&first), (2, 2, true), "the proof came with it");

    let (second, ready) = ask(&p, &req).await;
    assert!(ready, "answered from the cache");
    assert_eq!(
        hits.load(Ordering::Relaxed),
        asked,
        "the zone's server was not asked again"
    );
    assert!(contains(&second, &[10, 0, 0, 1]), "the same address");
    assert_eq!(has_proof(&second), (2, 2, true), "and the same proof");
    assert_eq!(statuses(&p), vec![Status::Forwarded, Status::Cached]);
}
