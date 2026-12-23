//! REQ: DNS-011, DNS-012 (issue #247) — a deep `ip6.arpa` name under validation, through the
//! built-in recursor, against three loopback authoritative servers laid out like the public
//! reverse tree of `2001:4860:4860::8888` (names, label depths and record shapes; no network):
//!
//! - 127.0.0.2: the signed root (its key is the trust anchor). It delegates
//!   `8.4.1.0.0.2.ip6.arpa.` with a DS.
//! - 127.0.0.3: `8.4.1.0.0.2.ip6.arpa.`, signed. It delegates `0.6.8.4.1.0.0.2.ip6.arpa.`
//!   without a DS (the signed NSEC lists NS and no DS).
//! - 127.0.0.4: unsigned, both `0.6.8.4.1.0.0.2.ip6.arpa.` and, below it on the same server,
//!   `4.0.6.8.4.1.0.0.2.ip6.arpa.`, which holds the PTR. The upper of the two answers NS for
//!   its own apex with NODATA ([`Tree::apex_ns`] false), as observed in public DNS on
//!   2026-12-22.
//!
//! The tests marked `ignore` either fail on the current code or only print measurements:
//! `cargo test -p telltale-upstream --test dnssec_deep_reverse -- --include-ignored --nocapture`.

#![allow(clippy::unwrap_used, clippy::too_many_lines, clippy::print_stdout)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_net::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_net::proto::dnssec::rdata::{DNSSECRData, DS, NSEC, RRSIG};
use hickory_net::proto::dnssec::{
    DigestType, DnssecSigner, PublicKey as _, SigningKey as _, rdata::DNSKEY,
};
use hickory_net::proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_net::proto::rr::rdata::{A, NS, PTR, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use telltale_proto::NameBuf;
use telltale_upstream::dnssec::{Stats, Validator, Verdict};
use telltale_upstream::{
    DEFAULT_BUDGET, Endpoint, Group, Question, Strategy, TlsOptions, Upstream, UpstreamOptions,
};
use tokio::net::UdpSocket;

const ARIN: &str = "8.4.1.0.0.2.ip6.arpa.";
const OUTER: &str = "0.6.8.4.1.0.0.2.ip6.arpa.";
const INNER: &str = "4.0.6.8.4.1.0.0.2.ip6.arpa.";
const PTR_TYPE: u16 = 12;

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

/// The reverse name of `ip`: 32 nibbles and `ip6.arpa.` (34 labels).
fn reverse(ip: Ipv6Addr) -> String {
    let mut s = String::new();
    for b in ip.octets().iter().rev() {
        let _ = write!(s, "{:x}.{:x}.", b & 0xf, b >> 4);
    }
    s.push_str("ip6.arpa.");
    s
}

fn target() -> String {
    reverse("2001:4860:4860::8888".parse().unwrap())
}

type Sets = BTreeMap<(Name, RecordType), Vec<Record>>;

struct Cut {
    child: Name,
    server: Name,
    glue: Ipv4Addr,
    /// The parent's signed DS set, or its signed NSEC showing there is none.
    proof: Vec<Record>,
}

struct Zone {
    origin: Name,
    sets: Sets,
    cuts: Vec<Cut>,
}

fn records(name: &Name, data: Vec<RData>) -> Vec<Record> {
    data.into_iter()
        .map(|d| Record::from_rdata(name.clone(), 3600, d))
        .collect()
}

/// `set` with its signature by `signer`, when there is one.
fn sign(set: &mut Vec<Record>, signer: Option<&DnssecSigner>) {
    let Some(signer) = signer else { return };
    let (name, rtype) = (set[0].name.clone(), set[0].record_type());
    let mut rs = RecordSet::new(name.clone(), rtype, 0);
    for r in set.iter() {
        rs.insert(r.clone(), 0);
    }
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let sig = RRSIG::from_rrset(&rs, DNSClass::IN, inception, signer).unwrap();
    set.push(Record::from_rdata(
        name,
        3600,
        RData::DNSSEC(DNSSECRData::RRSIG(sig)),
    ));
}

fn key(origin: &Name) -> (DnssecSigner, DNSKEY) {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let dnskey = DNSKEY::new(true, true, false, key.to_public_key().unwrap());
    let signer = DnssecSigner::new(
        dnskey.clone(),
        Box::new(key),
        origin.clone(),
        Duration::from_hours(24),
    );
    (signer, dnskey)
}

fn zone(
    origin: &str,
    signer: Option<&(DnssecSigner, DNSKEY)>,
    ns: Option<&str>,
    extra: Vec<(Name, RData)>,
    cuts: Vec<Cut>,
) -> Zone {
    let origin = n(origin);
    let soa = SOA::new(n("ns.invalid."), n("admin.invalid."), 1, 900, 900, 1800, 60);
    let mut all: Vec<(Name, RData)> = vec![(origin.clone(), RData::SOA(soa))];
    if let Some(ns) = ns {
        all.push((origin.clone(), RData::NS(NS(n(ns)))));
    }
    if let Some((_, dnskey)) = signer {
        all.push((
            origin.clone(),
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
        ));
    }
    all.extend(extra);
    let mut sets: Sets = BTreeMap::new();
    for (name, data) in all {
        sets.entry((name.clone(), data.record_type()))
            .or_default()
            .extend(records(&name, vec![data]));
    }
    for set in sets.values_mut() {
        sign(set, signer.map(|s| &s.0));
    }
    Zone { origin, sets, cuts }
}

/// What the fake servers are made of, and how they behave.
#[derive(Clone, Copy)]
struct Tree {
    /// Whether [`OUTER`] has NS records at its own apex.
    apex_ns: bool,
    qname_minimization: bool,
    /// Ask through a forwarder (a resolver in front of the same tree, as a public one is)
    /// instead of `recursive://`.
    forwarder: bool,
}

const REAL: Tree = Tree {
    apex_ns: false,
    qname_minimization: true,
    forwarder: false,
};

const WITH_APEX_NS: Tree = Tree {
    apex_ns: true,
    ..REAL
};

#[derive(Default)]
struct Net {
    /// (server, name, type) of every question the authoritative servers got.
    log: Mutex<Vec<(u8, String, RecordType)>>,
    /// Milliseconds each authoritative reply is held back.
    delay_ms: AtomicU64,
    /// The question (counted from 1 since the log was last cleared) that gets no reply.
    lose: AtomicUsize,
    /// A question that gets no reply, the first time it is asked.
    lose_once: Mutex<Option<(String, RecordType)>>,
}

impl Net {
    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }

    fn asked(&self) -> Vec<(u8, String, RecordType)> {
        self.log.lock().unwrap().clone()
    }
}

fn respond(zones: &[Zone], q: &Message) -> Option<Message> {
    let question = q.queries.first()?.clone();
    let (qn, qt) = (question.name().to_lowercase(), question.query_type());
    let dnssec_ok = q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let covering = || zones.iter().filter(|z| z.origin.zone_of(&qn));
    // A DS lives in the parent, when this server has it.
    let zone = covering()
        .filter(|z| !(qt == RecordType::DS && z.origin == qn))
        .max_by_key(|z| z.origin.num_labels())
        .or_else(|| covering().max_by_key(|z| z.origin.num_labels()))?;
    let mut m = Message::response(q.metadata.id, OpCode::Query);
    m.metadata.recursion_desired = q.metadata.recursion_desired;
    m.add_query(question);
    let strip = |set: &[Record]| -> Vec<Record> {
        set.iter()
            .filter(|r| dnssec_ok || r.record_type() != RecordType::RRSIG)
            .cloned()
            .collect()
    };
    let cut = zone
        .cuts
        .iter()
        .find(|c| c.child.zone_of(&qn) && !(qt == RecordType::DS && qn == c.child));
    if let Some(c) = cut {
        m.add_authorities(records(&c.child, vec![RData::NS(NS(c.server.clone()))]));
        if dnssec_ok {
            m.add_authorities(c.proof.clone());
        }
        let glue = A(c.glue);
        m.add_additionals(records(&c.server, vec![RData::A(glue)]));
    } else {
        m.metadata.authoritative = true;
        let at_cut = zone.cuts.iter().find(|c| c.child == qn);
        let ds_at_cut = at_cut
            .filter(|_| qt == RecordType::DS)
            .filter(|c| c.proof[0].record_type() == RecordType::DS);
        if let Some(c) = ds_at_cut {
            m.add_answers(strip(&c.proof));
        } else if let Some(set) = zone.sets.get(&(qn.clone(), qt)) {
            m.add_answers(strip(set));
        } else {
            let exists = zone.sets.keys().any(|(o, _)| qn.zone_of(o))
                || zone.cuts.iter().any(|c| qn.zone_of(&c.child));
            if !exists {
                m.metadata.response_code = ResponseCode::NXDomain;
            }
            m.add_authorities(strip(&zone.sets[&(zone.origin.clone(), RecordType::SOA)]));
            if let Some(c) = at_cut.filter(|_| qt == RecordType::DS && dnssec_ok) {
                m.add_authorities(c.proof.clone());
            }
        }
    }
    if q.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(dnssec_ok);
        edns.set_max_payload(4096);
        m.set_edns(edns);
    }
    Some(m)
}

fn serve(server: u8, socket: UdpSocket, zones: Vec<Zone>, net: Arc<Net>) {
    let socket = Arc::new(socket);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(q) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(question) = q.queries.first() else {
                continue;
            };
            let nth = {
                let mut log = net.log.lock().unwrap();
                log.push((
                    server,
                    question.name().to_lowercase().to_ascii(),
                    question.query_type(),
                ));
                log.len()
            };
            if net.lose.load(Ordering::Relaxed) == nth {
                continue;
            }
            let this = (
                question.name().to_lowercase().to_ascii(),
                question.query_type(),
            );
            if net
                .lose_once
                .lock()
                .unwrap()
                .take_if(|l| *l == this)
                .is_some()
            {
                continue;
            }
            let Some(out) = respond(&zones, &q).and_then(|m| m.to_vec().ok()) else {
                continue;
            };
            let delay = net.delay_ms.load(Ordering::Relaxed);
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
}

/// One UDP socket on each of 127.0.0.2, .3 and .4, all on one port.
async fn sockets() -> (u16, [UdpSocket; 3]) {
    loop {
        let root = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let port = root.local_addr().unwrap().port();
        let (Ok(a), Ok(b)) = (
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 3], port))).await,
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 4], port))).await,
        ) else {
            continue;
        };
        return (port, [root, a, b]);
    }
}

struct Setup {
    validator: Validator,
    group: Arc<Group>,
    net: Arc<Net>,
    _dir: tempfile::TempDir,
}

async fn setup(tree: Tree) -> Setup {
    let (root_key, arin_key) = (key(&n(".")), key(&n(ARIN)));

    let google_ns = "ns-google.8.4.1.0.0.2.ip6.arpa.";
    let mut nsec = records(
        &n(OUTER),
        vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
            n("8.6.8.4.1.0.0.2.ip6.arpa."),
            [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
        )))],
    );
    sign(&mut nsec, Some(&arin_key.0));
    let arin = zone(
        ARIN,
        Some(&arin_key),
        Some("ns.arin."),
        vec![(n(google_ns), RData::A(A::new(127, 0, 0, 4)))],
        vec![Cut {
            child: n(OUTER),
            server: n(google_ns),
            glue: Ipv4Addr::new(127, 0, 0, 4),
            proof: nsec,
        }],
    );

    let ds = DS::from_key(arin_key.1.public_key(), &n(ARIN), DigestType::SHA256).unwrap();
    let mut ds = records(&n(ARIN), vec![RData::DNSSEC(DNSSECRData::DS(ds))]);
    sign(&mut ds, Some(&root_key.0));
    let root = zone(
        ".",
        Some(&root_key),
        Some("ns.root."),
        vec![
            (n("ns.root."), RData::A(A::new(127, 0, 0, 2))),
            (n("ns.arin."), RData::A(A::new(127, 0, 0, 3))),
        ],
        vec![Cut {
            child: n(ARIN),
            server: n("ns.arin."),
            glue: Ipv4Addr::new(127, 0, 0, 3),
            proof: ds,
        }],
    );

    let outer = zone(
        OUTER,
        None,
        tree.apex_ns.then_some(google_ns),
        vec![],
        vec![],
    );
    let inner = zone(
        INNER,
        None,
        Some(google_ns),
        vec![(n(&target()), RData::PTR(PTR(n("dns.google."))))],
        vec![],
    );

    // The root's public key, as an anchors file.
    let public = root_key.1.clone();
    let mut b64 = String::new();
    base64(public.public_key().public_bytes(), &mut b64);
    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("root.key");
    std::fs::write(&anchors, format!(". 3600 IN DNSKEY 257 3 15 {b64}\n")).unwrap();

    let net = Arc::new(Net::default());
    let (port, [s2, s3, s4]) = sockets().await;
    serve(2, s2, vec![root], Arc::clone(&net));
    serve(3, s3, vec![arin], Arc::clone(&net));
    serve(4, s4, vec![outer, inner], Arc::clone(&net));

    // The product's defaults, but for where the root is and priming (it would only add one
    // question to the root).
    let recursive = telltale_recursor::Settings {
        qname_minimization: tree.qname_minimization,
        roots: vec![Ipv4Addr::new(127, 0, 0, 2).into()],
        port,
        prime: false,
        ..telltale_recursor::Settings::default()
    };
    let (endpoint, options) = if tree.forwarder {
        let addr = forwarder(recursive).await;
        (
            Endpoint::parse(&format!("udp://{addr}")).unwrap(),
            UpstreamOptions::default(),
        )
    } else {
        (
            Endpoint::parse("recursive://").unwrap(),
            UpstreamOptions {
                recursive,
                ..UpstreamOptions::default()
            },
        )
    };
    let upstream = Upstream::build(1, "root", endpoint, &options, &TlsOptions::default()).unwrap();
    let group = Arc::new(Group::new(
        "default",
        vec![Arc::new(upstream)],
        Strategy::Failover,
    ));
    let validator = Validator::new(&[], Arc::new(Stats::default()))
        .with_prefetch(true)
        .with_anchors_file(Some(anchors.to_str().unwrap()));
    Setup {
        validator,
        group,
        net,
        _dir: dir,
    }
}

fn base64(data: &[u8], out: &mut String) {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for c in data.chunks(3) {
        let v = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                char::from(T[usize::try_from((v >> (18 - 6 * i)) & 63).unwrap()])
            } else {
                '='
            });
        }
    }
}

/// A resolver in front of the same tree, asked as a forwarder is.
async fn forwarder(mut settings: telltale_recursor::Settings) -> SocketAddr {
    settings.qname_minimization = false;
    let recursor = Arc::new(telltale_recursor::Recursor::new(settings));
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let query = buf[..len].to_vec();
            let (recursor, socket) = (Arc::clone(&recursor), Arc::clone(&socket));
            tokio::spawn(async move {
                if let Ok(out) = recursor.answer(&query).await {
                    let _ = socket.send_to(&out, from).await;
                }
            });
        }
    });
    addr
}

/// What one lookup came to.
#[derive(Debug)]
struct Looked {
    /// `None`: no verdict (SERVFAIL without "bogus").
    verdict: Option<Verdict>,
    answers: u16,
    took: Duration,
    /// Questions the authoritative servers got.
    asked: Vec<(u8, String, RecordType)>,
}

impl Looked {
    fn served(&self) -> bool {
        self.verdict == Some(Verdict::Insecure) && self.answers == 1
    }

    fn line(&self) -> String {
        let at = |s: u8| self.asked.iter().filter(|q| q.0 == s).count();
        let distinct: BTreeSet<String> = self
            .asked
            .iter()
            .map(|q| format!("{} {} {}", q.0, q.1, q.2))
            .collect();
        format!(
            "verdict {:?}, answers {}, {} ms, questions {} (root {}, signed {}, unsigned {}), \
             repeats {}",
            self.verdict,
            self.answers,
            self.took.as_millis(),
            self.asked.len(),
            at(2),
            at(3),
            at(4),
            self.asked.len() - distinct.len()
        )
    }
}

/// One validated PTR lookup of the target, as the pipeline makes it.
async fn lookup(s: &Setup) -> Looked {
    s.net.clear();
    let q = Question {
        name: NameBuf::from_presentation(&target()).unwrap(),
        qtype: PTR_TYPE,
        qclass: 1,
        dnssec_ok: true,
        checking_disabled: false,
        client_subnet: 0,
    };
    let start = Instant::now();
    let r = s
        .validator
        .resolve(&s.group, q, DEFAULT_BUDGET, true, false)
        .await;
    let took = start.elapsed();
    assert!(
        s.validator
            .wait_prefetch_idle(Duration::from_secs(10))
            .await
    );
    let (verdict, answers) = match r {
        Ok(v) => (
            Some(v.verdict),
            telltale_proto::Header::parse(&v.bytes).map_or(0, |h| h.ancount),
        ),
        Err(_) => (None, 0),
    };
    Looked {
        verdict,
        answers,
        took,
        asked: s.net.asked(),
    }
}

#[test]
fn dns_011_reverse_name_of_the_report() {
    assert_eq!(
        target(),
        "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa."
    );
    assert_eq!(n(&target()).num_labels(), 34);
}

/// REQ: DNS-011, DNS-012 — the control: the same tree and depth, with NS records at the outer
/// unsigned zone's apex, is proven insecure and served, on the first lookup and on a repeat.
#[tokio::test]
async fn dns_011_012_deep_reverse_name_in_an_unsigned_zone_is_served() {
    let s = setup(WITH_APEX_NS).await;
    for pass in ["first", "repeat"] {
        let r = lookup(&s).await;
        println!("{pass}: {}", r.line());
        assert!(r.served(), "{pass}: {r:#?}");
    }
}

/// REQ: DNS-011, DNS-012 — issue #247: the outer zone's apex answers NS with NODATA. The
/// delegation is in the signed parent and there is no DS, so the answer is insecure, as
/// validating resolvers that follow referrals say.
#[tokio::test]
#[ignore = "issue #247: fails on current code (bogus, on every lookup)"]
async fn dns_011_012_unsigned_delegation_without_apex_ns_is_insecure() {
    let s = setup(REAL).await;
    let first = lookup(&s).await;
    println!("first: {}", first.line());
    let repeat = lookup(&s).await;
    println!("repeat: {}", repeat.line());
    assert!(first.served() && repeat.served(), "{first:#?}\n{repeat:#?}");
}

/// REQ: DNS-011, UPS-012 — the same through a forwarder: the cause is not the recursor's.
#[tokio::test]
#[ignore = "issue #247: fails on current code (bogus through a forwarder too)"]
async fn dns_011_unsigned_delegation_without_apex_ns_is_insecure_when_forwarded() {
    let s = setup(Tree {
        forwarder: true,
        ..REAL
    })
    .await;
    let r = lookup(&s).await;
    println!("forwarded: {}", r.line());
    assert!(r.served(), "{r:#?}");
}

/// REQ: DNS-012 — a minimised step that found no zone cut is not asked again within one
/// validation (the recursor has no memory of names that are not cuts).
#[tokio::test]
#[ignore = "issue #247: fails on current code (minimised steps are repeated per NS question)"]
async fn dns_012_a_minimised_step_is_not_asked_twice() {
    let s = setup(WITH_APEX_NS).await;
    let r = lookup(&s).await;
    println!("{}", r.line());
    let steps: Vec<String> = r
        .asked
        .iter()
        .filter(|q| q.0 == 4 && q.2 == RecordType::A)
        .map(|q| q.1.clone())
        .collect();
    let distinct: BTreeSet<&String> = steps.iter().collect();
    assert_eq!(
        steps.len(),
        distinct.len(),
        "{} minimised A questions for {} names",
        steps.len(),
        distinct.len()
    );
}

/// REQ: DNS-011, DNS-012 — the second way to "bogus first, fine on repeat": the zone has one
/// server address, the recursor asks it once, and the one reply to one of the validator's NS
/// questions is lost. Here the tree is the one that is otherwise served.
#[tokio::test]
#[ignore = "issue #247: fails on current code (one lost reply is bogus, the repeat is served)"]
async fn dns_011_012_one_lost_reply_does_not_make_the_answer_bogus() {
    let s = setup(WITH_APEX_NS).await;
    // The NS question the walk asks at an ancestor of 20 labels.
    let labels: Vec<String> = target().split_terminator('.').map(str::to_owned).collect();
    let ancestor = format!("{}.", labels[labels.len() - 20..].join("."));
    *s.net.lose_once.lock().unwrap() = Some((ancestor, RecordType::NS));
    let first = lookup(&s).await;
    println!("first: {}", first.line());
    assert!(
        s.net.lose_once.lock().unwrap().is_none(),
        "nothing was lost"
    );
    let repeat = lookup(&s).await;
    println!("repeat: {}", repeat.line());
    assert!(repeat.served(), "{repeat:#?}");
    assert!(first.served(), "first: {}", first.line());
}

/// Questions per lookup, with and without QNAME minimisation, in both layouts.
#[tokio::test]
#[ignore = "issue #247: measurement, prints"]
async fn dns_012_issue_247_question_counts() {
    for apex_ns in [true, false] {
        for qname_minimization in [true, false] {
            let s = setup(Tree {
                apex_ns,
                qname_minimization,
                forwarder: false,
            })
            .await;
            for pass in ["first", "repeat"] {
                let r = lookup(&s).await;
                println!(
                    "apex NS {apex_ns}, minimisation {qname_minimization}, {pass}: {}",
                    r.line()
                );
                let mut by: BTreeMap<(u8, String), usize> = BTreeMap::new();
                for q in &r.asked {
                    *by.entry((q.0, q.2.to_string())).or_default() += 1;
                }
                println!("    by (server, type): {by:?}");
            }
        }
    }
}

/// Whether slow servers alone give "fails first, fine on repeat": each reply held back.
#[tokio::test]
#[ignore = "issue #247: measurement, prints"]
async fn dns_012_issue_247_round_trip_sweep() {
    for qname_minimization in [true, false] {
        for delay in [5, 10, 15, 20, 30, 40, 60, 100] {
            let s = setup(Tree {
                qname_minimization,
                ..WITH_APEX_NS
            })
            .await;
            s.net.delay_ms.store(delay, Ordering::Relaxed);
            for pass in 1..=3 {
                let r = lookup(&s).await;
                println!(
                    "minimisation {qname_minimization}, {delay} ms, lookup {pass}: {}",
                    r.line()
                );
            }
        }
    }
}

/// Whether one lost reply gives "fails first, fine on repeat": the n-th question of a cold
/// lookup gets none, for every n.
#[tokio::test]
#[ignore = "issue #247: measurement, prints"]
async fn dns_012_issue_247_lost_reply_sweep() {
    for qname_minimization in [true, false] {
        let tree = Tree {
            qname_minimization,
            ..WITH_APEX_NS
        };
        let cold = lookup(&setup(tree).await).await;
        let total = cold.asked.len();
        let mut failed = Vec::new();
        for nth in 1..=total {
            let s = setup(tree).await;
            s.net.lose.store(nth, Ordering::Relaxed);
            let first = lookup(&s).await;
            if first.served() {
                continue;
            }
            s.net.lose.store(0, Ordering::Relaxed);
            let repeat = lookup(&s).await;
            let lost = first.asked.get(nth - 1).map(|q| (q.0, q.1.len(), q.2));
            failed.push((nth, lost, first.verdict, repeat.served()));
        }
        println!(
            "minimisation {qname_minimization}: {} of {total} single lost replies fail the lookup",
            failed.len()
        );
        for (nth, lost, verdict, repeat_ok) in failed {
            println!(
                "    #{nth} (server, name length, type) {lost:?}: {verdict:?}, repeat served {repeat_ok}"
            );
        }
    }
}
