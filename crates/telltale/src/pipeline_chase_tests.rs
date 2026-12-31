//! REQ: DNS-010, DNS-018, FLT-007, FLT-010, FLT-014, FLT-016, OBS-001 (ADR-293) — a local CNAME
//! whose target is not local data is resolved: the answer is the chain and the target's records,
//! the target meets the schedule and the group's blocks as a direct query does, the query log has
//! one row for the name that was asked, and Explain and the change simulation agree.
//!
//! The upstreams are scripted UDP servers on loopback: each answers by name and counts what it
//! was asked.

#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use telltale_cache::{Cache, CachePolicy};
use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
use telltale_policy::LocalData;
use telltale_proto::{
    EdnsOut, NameBuf, ResponseBuilder, Section, build_query, first_ede, parse_query, rcode,
    read_name, records, rtype, summarize,
};
use telltale_telemetry::event::{Name, Record};
use telltale_telemetry::{QueryEvent, RuleKind, Status};
use telltale_upstream::{Question, Router};
use tokio::net::UdpSocket;

use super::tests::install_lists;
use super::{Handler, Pipeline, Policy, ScheduleNow, Settings};

/// What a scripted upstream answers for a name.
#[derive(Clone)]
pub(super) enum Reply {
    /// NOERROR with these addresses.
    A(Vec<Ipv4Addr>),
    /// NOERROR with `n` addresses, 10.0.0.1 up.
    Many(u8),
    /// NOERROR with this address for A, and no data for any other type.
    A4Only(Ipv4Addr),
    /// NOERROR with this address and the AD bit set (as a validating upstream does).
    Authenticated(Ipv4Addr),
    /// NOERROR with one record of this type (RDATA as given).
    Data(u16, Vec<u8>),
    /// NOERROR with a CNAME to this name (and nothing else).
    Cname(&'static str),
    /// NOERROR, no records, and a SOA.
    Nodata,
    /// NXDOMAIN and a SOA.
    Nxdomain,
    /// This RCODE and nothing else.
    Rcode(u16),
    /// No answer at all.
    Silent,
}

/// What an upstream was asked: the name (lower case, no final dot) and the type.
pub(super) type Asked = Arc<Mutex<Vec<(String, u16)>>>;

fn asked_of(a: &Asked) -> Vec<(String, u16)> {
    a.lock().unwrap().clone()
}

/// The flags each question carried: DO (EDNS) and CD (header).
type Flags = Arc<Mutex<Vec<(bool, bool)>>>;

/// A scripted upstream on loopback. A name that is not in the script is NXDOMAIN.
pub(super) async fn upstream(script: Vec<(&'static str, Reply)>) -> (SocketAddr, Asked) {
    let (addr, asked, _) = upstream_flags(script).await;
    (addr, asked)
}

/// [`upstream`], and the flags of what it was asked.
async fn upstream_flags(script: Vec<(&'static str, Reply)>) -> (SocketAddr, Asked, Flags) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let asked: Asked = Arc::default();
    let seen = Arc::clone(&asked);
    let flags: Flags = Arc::default();
    let flags_seen = Arc::clone(&flags);
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let Ok(q) = parse_query(&buf[..n]) else {
                continue;
            };
            let name = Name::from_wire(q.qname.as_wire()).dotted();
            seen.lock().unwrap().push((name.clone(), q.qtype));
            flags_seen.lock().unwrap().push((
                q.edns.as_ref().is_some_and(|e| e.dnssec_ok),
                q.header.flags.cd(),
            ));
            let reply = script
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(Reply::Nxdomain, |(_, r)| r.clone());
            let mut out = [0u8; 2048];
            let rc = match reply {
                Reply::Nxdomain => rcode::NXDOMAIN,
                Reply::Rcode(rc) => rc,
                Reply::Silent => continue,
                _ => rcode::NOERROR,
            };
            let Ok(mut b) = ResponseBuilder::new(&q, &mut out, rc) else {
                continue;
            };
            let _ = match &reply {
                Reply::A(ips) => ips
                    .iter()
                    .try_for_each(|ip| b.answer_a(60, *ip).map(|_| ())),
                Reply::Authenticated(ip) => b.answer_a(60, *ip).map(|_| ()),
                Reply::A4Only(ip) if q.qtype == rtype::A => b.answer_a(60, *ip).map(|_| ()),
                Reply::A4Only(_) => b.authority_soa(60).map(|_| ()),
                Reply::Many(k) => (1..=*k)
                    .try_for_each(|i| b.answer_a(60, Ipv4Addr::new(10, 0, 0, i)).map(|_| ())),
                Reply::Data(t, d) => b.answer_rdata(None, *t, 60, d).map(|_| ()),
                Reply::Cname(to) => {
                    let to = NameBuf::from_presentation(to).unwrap();
                    b.answer_rdata(None, rtype::CNAME, 60, to.as_wire())
                        .map(|_| ())
                }
                Reply::Nodata | Reply::Nxdomain => b.authority_soa(60).map(|_| ()),
                Reply::Rcode(_) | Reply::Silent => Ok(()),
            };
            let Ok(len) = b.finish(None) else { continue };
            if matches!(reply, Reply::Authenticated(_)) {
                out[3] |= 0x20; // the AD bit
            }
            let _ = sock.send_to(&out[..len], from).await;
        }
    });
    (addr, asked, flags)
}

/// A node: the pipeline and the configuration it was made from.
pub(super) struct Node {
    p: Arc<Pipeline>,
    cfg: telltale_config::Config,
    /// The one consumer of the pipeline's query log rows (a second would not see the rings the
    /// first took).
    rows: Mutex<telltale_telemetry::ring::Drainer>,
    cache: Arc<Cache>,
}

/// A node over a default upstream at `default` and, when given, an upstream group `vpn` at `vpn`
/// that routes `corp.example`, with `extra` added to the configuration.
pub(super) fn node(default: Option<SocketAddr>, vpn: Option<SocketAddr>, extra: &str) -> Node {
    node_in(default, vpn, extra, telltale_policy::cluster_names())
}

/// [`node`], its zones that take names from Kubernetes registered in `names`.
fn node_in(
    default: Option<SocketAddr>,
    vpn: Option<SocketAddr>,
    extra: &str,
    names: &telltale_policy::ClusterNames,
) -> Node {
    let mut toml = String::new();
    if let Some(a) = default {
        write!(
            toml,
            "[[upstream]]\nname = \"d\"\nurl = \"udp://{a}\"\ntimeout_ms = 300\n\
             [[upstream_group]]\nname = \"default\"\nmembers = [\"d\"]\n"
        )
        .unwrap();
    }
    if let Some(a) = vpn {
        write!(
            toml,
            "[[upstream]]\nname = \"v\"\nurl = \"udp://{a}\"\ntimeout_ms = 300\n\
             [[upstream_group]]\nname = \"vpn\"\nmembers = [\"v\"]\n\
             [[route]]\nmatch_suffix = [\"corp.example\"]\nupstream_group = \"vpn\"\n"
        )
        .unwrap();
    }
    toml += extra;
    let cfg: telltale_config::Config = telltale_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (local, _) = LocalData::from_config(&cfg);
    let cache = Arc::new(Cache::new(CachePolicy::default()));
    let p = Pipeline::new(
        Settings::default(),
        Arc::clone(&cache),
        Arc::new(Router::from_config(&cfg).unwrap()),
        Policy {
            allowed: Policy::open().allowed,
            zones: Arc::new(crate::server::load_zones_in(&cfg, names).unwrap()),
            ..Policy::from_config(&cfg, local)
        },
    );
    let rows = Mutex::new(p.telemetry.drainer());
    Node {
        p,
        cfg,
        rows,
        cache,
    }
}

/// A query for `name`/`qtype` (ID 9, RD), with EDNS 1232 or without.
fn query(name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let e = edns.then(|| EdnsOut::new(1232));
    let len = build_query(&mut buf, 9, &n, qtype, 1, true, e).unwrap();
    buf[..len].to_vec()
}

/// What one client query got: the answer (empty: none), whether it came at once, and the query
/// log's rows (the event and the name it names).
pub(super) struct Got {
    pub(super) answer: Vec<u8>,
    at_once: bool,
    rows: Vec<(QueryEvent, String)>,
}

impl Got {
    pub(super) fn row(&self) -> &QueryEvent {
        assert_eq!(self.rows.len(), 1, "one query, one row: {:?}", self.rows);
        &self.rows[0].0
    }
}

async fn ask_with(n: &Node, peer: &str, name: &str, qtype: u16, edns: bool) -> Got {
    ask_raw(n, Transport::Udp, peer, &query(name, qtype, edns)).await
}

/// A query message sent over `transport` from `peer`.
async fn ask_raw(n: &Node, transport: Transport, peer: &str, req: &[u8]) -> Got {
    let meta = RequestMeta {
        peer: format!("{peer}:1000").parse().unwrap(),
        local: None,
        transport,
        client_id: None,
    };
    // What a UDP worker has, and what a stream has.
    let mut out = vec![
        0u8;
        if transport == Transport::Udp {
            4096
        } else {
            65535
        }
    ];
    let (answer, at_once) = match Handler(Arc::clone(&n.p)).handle(req, &meta, &mut out) {
        Response::Ready(len) => (out[..len].to_vec(), true),
        Response::Deferred(f) => (f.await.unwrap_or_default(), false),
        _ => (Vec::new(), true),
    };
    let mut rows = Vec::new();
    n.rows.lock().unwrap().drain(|r| {
        if let Record::Query(e, name) = r {
            rows.push((e, name.dotted()));
        }
    });
    Got {
        answer,
        at_once,
        rows,
    }
}

pub(super) async fn ask(n: &Node, name: &str, qtype: u16) -> Got {
    ask_with(n, "10.0.0.5", name, qtype, true).await
}

/// The types of the records of `section`, in order.
fn types(msg: &[u8], section: Section) -> Vec<u16> {
    records(msg)
        .unwrap()
        .flatten()
        .filter(|r| r.section == section)
        .map(|r| r.rtype)
        .collect()
}

/// The owner names (presentation form) of the answer records, in order.
fn owners(msg: &[u8]) -> Vec<String> {
    records(msg)
        .unwrap()
        .flatten()
        .filter(|r| r.section == Section::Answer)
        .map(|r| {
            let mut n = NameBuf::default();
            read_name(msg, r.name_off, &mut n).unwrap();
            Name::from_wire(n.as_wire()).dotted()
        })
        .collect()
}

pub(super) fn contains(msg: &[u8], needle: &[u8]) -> bool {
    msg.windows(needle.len()).any(|w| w == needle)
}

/// The `default` group with rebinding protection.
const PROTECTED: &str = "[[group]]\nname = \"default\"\nrebinding_protection = true\n";

const RECORD: &str =
    "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"t.corp.example\"\n";

/// The upstream script of most tests: `t.corp.example` is one address.
fn corp() -> Vec<(&'static str, Reply)> {
    vec![("t.corp.example", Reply::A(vec![Ipv4Addr::new(10, 8, 0, 5)]))]
}

/// REQ: DNS-010 (ADR-293) — a local CNAME to a name behind a route is resolved through that
/// route: the chain and the target's address, no AA, one row for the name asked; the second
/// query is a cache hit with the same answer.
#[tokio::test]
async fn dns_010_a_cname_to_a_routed_target_is_resolved_on_a_miss_and_a_hit() {
    let (d, d_seen) = upstream(vec![]).await;
    let (v, v_seen) = upstream(corp()).await;
    let n = node(Some(d), Some(v), RECORD);
    let miss = ask(&n, "app.home.arpa", rtype::A).await;
    assert!(!miss.at_once, "the miss goes to the upstream");
    let s = summarize(&miss.answer).unwrap();
    assert_eq!(
        (s.rcode, s.answers),
        (rcode::NOERROR, 2),
        "{:?}",
        miss.answer
    );
    assert!(!s.header.flags.aa(), "the target's answer is not ours");
    assert!(s.header.flags.ra());
    assert_eq!(
        types(&miss.answer, Section::Answer),
        [rtype::CNAME, rtype::A]
    );
    assert_eq!(owners(&miss.answer), ["app.home.arpa", "t.corp.example"]);
    assert!(contains(&miss.answer, &[10, 8, 0, 5]));
    assert_eq!(
        asked_of(&v_seen),
        [("t.corp.example".to_string(), rtype::A)]
    );
    assert!(asked_of(&d_seen).is_empty(), "the route decides");
    let e = miss.row();
    assert_eq!(miss.rows[0].1, "app.home.arpa", "the name that was asked");
    assert_eq!(
        (e.status, e.rcode, e.answers),
        (Status::Forwarded, Some(0), 2)
    );
    assert_eq!(usize::from(e.resp_size), miss.answer.len());
    assert_ne!(e.upstream, 0, "the upstream that answered");
    // The second query: the target is cached.
    let hit = ask(&n, "app.home.arpa", rtype::A).await;
    assert!(hit.at_once, "the cache answers");
    assert_eq!(
        types(&hit.answer, Section::Answer),
        [rtype::CNAME, rtype::A]
    );
    assert_eq!(hit.row().status, Status::Cached);
    assert_eq!(hit.rows[0].1, "app.home.arpa");
    assert_eq!(asked_of(&v_seen).len(), 1, "one question upstream in all");
}

/// REQ: DNS-018 (ADR-293) — the same for a record of a managed zone.
#[tokio::test]
async fn dns_018_a_zone_cname_to_a_routed_target_is_resolved() {
    let (d, _) = upstream(vec![]).await;
    let (v, v_seen) = upstream(corp()).await;
    let n = node(
        Some(d),
        Some(v),
        "[[zone]]\nname = \"lab.example\"\n[[zone.record]]\nname = \"www.lab.example\"\ntype = \"CNAME\"\nvalue = \"t.corp.example\"\n",
    );
    let r = ask(&n, "www.lab.example", rtype::A).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    assert_eq!(owners(&r.answer), ["www.lab.example", "t.corp.example"]);
    assert_eq!(r.rows[0].1, "www.lab.example");
    assert_eq!(asked_of(&v_seen).len(), 1);
}

/// REQ: DNS-010 (ADR-293) — a chain that stays in local data is answered as before: complete,
/// authoritative, logged as local, and nothing is asked of an upstream.
#[tokio::test]
async fn dns_010_a_cname_to_local_data_is_unchanged() {
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(
        Some(d),
        None,
        "[[record]]\nname = \"nas.home.arpa\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n\
         [[record]]\nname = \"files.home.arpa\"\ntype = \"CNAME\"\nvalue = \"nas.home.arpa\"\n",
    );
    let r = ask(&n, "files.home.arpa", rtype::A).await;
    assert!(r.at_once);
    let s = summarize(&r.answer).unwrap();
    assert!(s.header.flags.aa());
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    assert_eq!(r.row().status, Status::Local);
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010 (ADR-293) — a target that is a local record in another source is local data
/// too: a zone's record for a `[[record]]` CNAME, and no question goes upstream.
#[tokio::test]
async fn dns_010_a_target_in_a_zone_is_answered_from_the_zone() {
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(
        Some(d),
        None,
        "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"www.lab.example\"\n\
         [[zone]]\nname = \"lab.example\"\n[[zone.record]]\nname = \"www.lab.example\"\ntype = \"A\"\nvalue = \"192.0.2.44\"\n",
    );
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    assert!(contains(&r.answer, &[192, 0, 2, 44]));
    assert_eq!(r.row().status, Status::Local);
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010 (ADR-293) — what the target's answer was is what the client gets, with the
/// chain in front when there is an answer: NODATA and NXDOMAIN keep the CNAME and carry the
/// SOA; another error is that error and no records (never the bare CNAME); a target that does
/// not answer is SERVFAIL.
#[tokio::test]
async fn dns_010_the_targets_failure_is_the_answer() {
    let (v, _) = upstream(vec![
        ("nodata.corp.example", Reply::Nodata),
        ("gone.corp.example", Reply::Nxdomain),
        ("broken.corp.example", Reply::Rcode(rcode::SERVFAIL)),
        ("refused.corp.example", Reply::Rcode(rcode::REFUSED)),
        ("silent.corp.example", Reply::Silent),
    ])
    .await;
    let (d, _) = upstream(vec![]).await;
    let mut cfg = String::new();
    for l in ["nodata", "gone", "broken", "refused", "silent"] {
        write!(
            cfg,
            "[[record]]\nname = \"{l}.home.arpa\"\ntype = \"CNAME\"\nvalue = \"{l}.corp.example\"\n"
        )
        .unwrap();
    }
    let n = node(Some(d), Some(v), &cfg);
    for (l, rc, answers, authority, status) in [
        ("nodata", rcode::NOERROR, 1, 1, Status::Forwarded),
        ("gone", rcode::NXDOMAIN, 1, 1, Status::Forwarded),
        ("broken", rcode::SERVFAIL, 0, 0, Status::Forwarded),
        ("refused", rcode::REFUSED, 0, 0, Status::Forwarded),
        ("silent", rcode::SERVFAIL, 0, 0, Status::ServFail),
    ] {
        let r = ask(&n, &format!("{l}.home.arpa"), rtype::A).await;
        let s = summarize(&r.answer).unwrap();
        assert_eq!((s.rcode, s.answers), (rc, answers), "{l}");
        assert_eq!(types(&r.answer, Section::Authority).len(), authority, "{l}");
        assert_eq!(r.row().status, status, "{l}");
        assert_eq!(r.rows[0].1, format!("{l}.home.arpa"), "{l}");
        if answers == 1 {
            assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME], "{l}");
            assert_eq!(types(&r.answer, Section::Authority), [rtype::SOA], "{l}");
        }
    }
}

/// REQ: DNS-010 (ADR-293) — the types that do not follow a CNAME keep the bare local answer, and
/// nothing is asked of an upstream: CNAME itself, DS, RRSIG, NSEC and NSEC3 (RFC 4035 §2.4).
#[tokio::test]
async fn dns_010_types_that_do_not_follow_a_cname_stay_local() {
    let (v, v_seen) = upstream(corp()).await;
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    for qtype in [
        rtype::CNAME,
        rtype::DS,
        rtype::RRSIG,
        rtype::NSEC,
        rtype::NSEC3,
    ] {
        let r = ask(&n, "app.home.arpa", qtype).await;
        assert!(r.at_once, "type {qtype}");
        assert_eq!(
            types(&r.answer, Section::Answer),
            [rtype::CNAME],
            "type {qtype}"
        );
        assert_eq!(r.row().status, Status::Local, "type {qtype}");
    }
    assert!(asked_of(&v_seen).is_empty() && asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010 (ADR-293) — other types follow the CNAME: the target's records of the type asked.
#[tokio::test]
async fn dns_010_other_types_follow_the_cname() {
    let mut mx = 10u16.to_be_bytes().to_vec();
    // The exchange as a pointer to the question name (offset 12 of the upstream's answer).
    mx.extend_from_slice(&[0xC0, 0x0C]);
    let (v, v_seen) = upstream(vec![("t.corp.example", Reply::Data(rtype::MX, mx))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask(&n, "app.home.arpa", rtype::MX).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME, rtype::MX]);
    // The name in the exchange is written out: the copy has no pointer into another message.
    let target = NameBuf::from_presentation("t.corp.example").unwrap();
    let mx_rec = records(&r.answer)
        .unwrap()
        .flatten()
        .find(|r| r.rtype == rtype::MX)
        .unwrap();
    assert_eq!(&mx_rec.rdata(&r.answer)[2..], target.as_wire());
    assert_eq!(
        asked_of(&v_seen),
        [("t.corp.example".to_string(), rtype::MX)]
    );
}

/// REQ: FLT-016 (ADR-293) — a group that filters AAAA gets the bare answer for AAAA, as before.
#[tokio::test]
async fn flt_016_filter_aaaa_keeps_the_bare_answer_for_aaaa() {
    let (v, v_seen) = upstream(corp()).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(
        Some(d),
        Some(v),
        &format!("{RECORD}[[group]]\nname = \"default\"\nfilter_aaaa = true\n"),
    );
    let r = ask(&n, "app.home.arpa", rtype::AAAA).await;
    assert!(r.at_once);
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME]);
    assert!(asked_of(&v_seen).is_empty());
}

/// REQ: DNS-010 (ADR-293) — a target that is a special-use name, and a node with no upstream
/// group to ask, keep the bare answer.
#[tokio::test]
async fn dns_010_special_use_targets_and_no_upstream_keep_the_bare_answer() {
    let (d, d_seen) = upstream(vec![]).await;
    let local = "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"x.localhost\"\n";
    let n = node(Some(d), None, local);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME]);
    assert!(asked_of(&d_seen).is_empty());
    let n = node(None, None, RECORD);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME]);
    assert_eq!(r.row().status, Status::Local);
}

/// REQ: DNS-010 (ADR-293) — a target whose answer leads back into the chain, and a chain of
/// more than eight links, are SERVFAIL, never an endless chase.
#[tokio::test]
async fn dns_010_a_loop_and_a_long_chain_are_servfail() {
    let (v, _) = upstream(vec![("t.corp.example", Reply::Cname("app.home.arpa"))]).await;
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!((s.rcode, s.answers), (rcode::SERVFAIL, 0));
    assert_eq!(r.row().status, Status::ServFail);
    assert_eq!(r.rows[0].1, "app.home.arpa");
    // Nine links in local data, the last to a name elsewhere: more than the eight a chase follows.
    let mut long = String::new();
    for i in 0..9 {
        let to = if i == 8 {
            "t.corp.example".to_string()
        } else {
            format!("h{}.home.arpa", i + 1)
        };
        writeln!(
            long,
            "[[record]]\nname = \"h{i}.home.arpa\"\ntype = \"CNAME\"\nvalue = \"{to}\""
        )
        .unwrap();
    }
    let n = node(Some(d), None, &long);
    let r = ask(&n, "h0.home.arpa", rtype::A).await;
    assert_eq!(summarize(&r.answer).unwrap().rcode, rcode::SERVFAIL);
    assert_eq!(first_ede(&r.answer), Some(telltale_proto::ede::OTHER));
    assert_eq!(r.row().status, Status::ServFail);
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010, DNS-003 (ADR-293) — a target with many records fits the answer (the chain
/// and thirty addresses), and a client that cannot take them all over UDP gets the truncated
/// answer with the TC bit set, not a bare CNAME.
#[tokio::test]
async fn dns_010_a_large_target_answer_and_truncation() {
    let (v, _) = upstream(vec![("t.corp.example", Reply::Many(30))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!((s.rcode, s.answers), (rcode::NOERROR, 31));
    assert!(!s.header.flags.tc());
    // No EDNS: 512 bytes. Cached by now; the composed answer is built anew for this client.
    let small = ask_with(&n, "10.0.0.5", "app.home.arpa", rtype::A, false).await;
    let s = summarize(&small.answer).unwrap();
    assert!(small.answer.len() <= 512, "{}", small.answer.len());
    assert!(
        s.header.flags.tc(),
        "the client is told to ask again over TCP"
    );
    assert_eq!(small.row().rcode, Some(0));
}

/// REQ: FLT-007, FLT-003 (ADR-293) — the target meets the group's lists: a listed target is a
/// blocked answer on the name that was asked (group block mode), logged as blocked by a CNAME
/// target, and nothing goes upstream. The asked name is local data and is never filtered, even
/// when a list names it; a record to an unlisted target resolves.
#[tokio::test]
async fn flt_007_a_listed_target_is_blocked_and_the_asked_name_is_not_filtered() {
    let (d, d_seen) = upstream(vec![(
        "ok.example",
        Reply::A(vec![Ipv4Addr::new(192, 0, 2, 9)]),
    )])
    .await;
    let n = node(
        Some(d),
        None,
        "[[list]]\nname = \"ads\"\nrules = [\"||tracker.example^\"]\n\
         [[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"tracker.example\"\n\
         [[record]]\nname = \"fine.home.arpa\"\ntype = \"CNAME\"\nvalue = \"ok.example\"\n",
    );
    install_lists(
        &n.p,
        &[(
            "ads",
            "||tracker.example^\n||app.home.arpa^\n||fine.home.arpa^\n",
        )],
    );
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!(
        (s.rcode, s.answers),
        (rcode::NOERROR, 1),
        "the default block answer"
    );
    assert!(contains(&r.answer, &[0, 0, 0, 0]));
    assert_eq!(owners(&r.answer), ["app.home.arpa"]);
    let e = r.row();
    assert_eq!(e.status, Status::Blocked);
    assert_eq!(e.rule.map(|x| x.kind), Some(RuleKind::Cname));
    assert!(asked_of(&d_seen).is_empty(), "the target is not asked");
    let ok = ask(&n, "fine.home.arpa", rtype::A).await;
    assert_eq!(types(&ok.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    assert_eq!(ok.row().status, Status::Forwarded);
}

/// REQ: FLT-007, FLT-013 (ADR-293) — a quick allow rule for the target resolves it though a
/// list names it, and a quick block rule blocks it though no list does.
#[tokio::test]
async fn flt_007_quick_rules_decide_the_target_first() {
    let (d, _) = upstream(vec![
        (
            "tracker.example",
            Reply::A(vec![Ipv4Addr::new(192, 0, 2, 1)]),
        ),
        ("other.example", Reply::A(vec![Ipv4Addr::new(192, 0, 2, 2)])),
    ])
    .await;
    let n = node(
        Some(d),
        None,
        "[[list]]\nname = \"ads\"\nrules = [\"||tracker.example^\"]\n\
         [[rule]]\nid = \"ok\"\naction = \"allow\"\ndomain = \"tracker.example\"\n\
         [[rule]]\nid = \"no\"\naction = \"block\"\ndomain = \"other.example\"\n\
         [[record]]\nname = \"a.home.arpa\"\ntype = \"CNAME\"\nvalue = \"tracker.example\"\n\
         [[record]]\nname = \"b.home.arpa\"\ntype = \"CNAME\"\nvalue = \"other.example\"\n",
    );
    install_lists(&n.p, &[("ads", "||tracker.example^\n")]);
    let allowed = ask(&n, "a.home.arpa", rtype::A).await;
    assert_eq!(
        types(&allowed.answer, Section::Answer),
        [rtype::CNAME, rtype::A]
    );
    let blocked = ask(&n, "b.home.arpa", rtype::A).await;
    assert_eq!(types(&blocked.answer, Section::Answer), [rtype::A]);
    assert!(contains(&blocked.answer, &[0, 0, 0, 0]));
    assert_eq!(blocked.row().status, Status::Blocked);
    assert_eq!(blocked.row().rule.map(|x| x.kind), Some(RuleKind::Quick));
}

/// REQ: FLT-010, FLT-007 (ADR-293) — a block-everything schedule blocks the target (the answer
/// names the schedule) while the group has it on, and the local names themselves still answer;
/// outside the window the target resolves.
#[tokio::test]
async fn flt_010_a_block_all_schedule_blocks_the_chased_target_only() {
    let (d, d_seen) = upstream(vec![
        ("t.example", Reply::A(vec![Ipv4Addr::new(192, 0, 2, 7)])),
        (
            "homework.example",
            Reply::A(vec![Ipv4Addr::new(192, 0, 2, 8)]),
        ),
    ])
    .await;
    let n = node(
        Some(d),
        None,
        "[[group]]\nname = \"default\"\nschedules = [\"bedtime\"]\n\
         [[schedule]]\nname = \"bedtime\"\naction = \"block_all\"\ntz = \"UTC\"\n\
         window = [{ days = [\"daily\"], start = \"21:00\", end = \"07:00\" }]\n\
         [[record]]\nname = \"nas.home.arpa\"\ntype = \"A\"\nvalue = \"192.168.1.10\"\n\
         [[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"t.example\"\n\
         [[record]]\nname = \"hw.home.arpa\"\ntype = \"CNAME\"\nvalue = \"homework.example\"\n\
         [[rule]]\nid = \"homework\"\naction = \"allow\"\ndomain = \"homework.example\"\n",
    );
    let compiled = telltale_config::schedule::compile(&n.cfg);
    let at = |now: i64| {
        let clients = Arc::clone(&n.p.current().policy.clients);
        n.p.schedules.store(Arc::new(ScheduleNow::compute(
            &n.cfg,
            &compiled,
            clients.groups(),
            now,
        )));
    };
    let monday_2200: i64 = 1_791_237_600;
    at(monday_2200);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(
        types(&r.answer, Section::Answer),
        [rtype::A],
        "the block answer"
    );
    assert!(contains(&r.answer, b"blocked by schedule bedtime"));
    assert_eq!(r.row().status, Status::Blocked);
    assert_eq!(r.row().rule.map(|x| x.kind), Some(RuleKind::Schedule));
    assert!(asked_of(&d_seen).is_empty());
    // A quick allow rule for the target wins over the schedule, as for a direct query.
    let hw = ask(&n, "hw.home.arpa", rtype::A).await;
    assert_eq!(types(&hw.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    let nas = ask(&n, "nas.home.arpa", rtype::A).await;
    assert_eq!(
        nas.row().status,
        Status::Local,
        "local data is never scheduled away"
    );
    at(monday_2200 - 10 * 3600);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME, rtype::A]);
    assert_eq!(r.row().status, Status::Forwarded);
}

/// REQ: FLT-014 (ADR-293) — a rewrite to a name copies the name's records with correct names:
/// a name inside the data of a copied record is written out in full.
#[tokio::test]
async fn flt_014_a_rewrite_to_a_name_copies_names_in_the_data_correctly() {
    let mut mx = 10u16.to_be_bytes().to_vec();
    mx.extend_from_slice(&[0xC0, 0x0C]);
    let (d, _) = upstream(vec![("cdn.example", Reply::Data(rtype::MX, mx))]).await;
    let n = node(
        Some(d),
        None,
        "[[group]]\nname = \"default\"\n[[group.rewrite]]\ndomain = \"tv.example\"\nanswer = \"cdn.example\"\n",
    );
    let r = ask(&n, "tv.example", rtype::MX).await;
    let target = NameBuf::from_presentation("cdn.example").unwrap();
    let mx_rec = records(&r.answer)
        .unwrap()
        .flatten()
        .find(|r| r.rtype == rtype::MX)
        .expect("the copied MX record");
    assert_eq!(&mx_rec.rdata(&r.answer)[2..], target.as_wire());
    // One row, for the name the client asked (not the rewrite's target).
    assert_eq!(r.rows.len(), 1, "{:?}", r.rows);
    assert_eq!(r.rows[0].1, "tv.example");
}

/// The record of `rtype` in the answer section of `msg`, with its data.
fn answer_data(msg: &[u8], rt: u16) -> Option<Vec<u8>> {
    records(msg)
        .ok()?
        .flatten()
        .find(|r| r.section == Section::Answer && r.rtype == rt)
        .map(|r| r.rdata(msg).to_vec())
}

/// REQ: DNS-018 (ADR-293) — a zone answers for every name under it, so a CNAME to a name under
/// a zone that has no such name is NXDOMAIN from the zone, authoritative, with the chain in front
/// and nothing asked of an upstream (the zone trap the guide describes).
#[tokio::test]
async fn dns_018_zone_nxdomain_applies_to_a_target_under_the_zone() {
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(
        Some(d),
        None,
        "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"gone.lab.example\"\n\
         [[zone]]\nname = \"lab.example\"\n[[zone.record]]\nname = \"www.lab.example\"\ntype = \"A\"\nvalue = \"192.0.2.44\"\n",
    );
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!((s.rcode, s.answers), (rcode::NXDOMAIN, 1));
    assert!(s.header.flags.aa());
    assert_eq!(types(&r.answer, Section::Answer), [rtype::CNAME]);
    assert_eq!(types(&r.answer, Section::Authority), [rtype::SOA]);
    assert_eq!(r.row().status, Status::Local);
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010, DNS-018 (ADR-293) — a chain that goes back and forth between two local sources
/// (a `[[record]]` and a zone) and never ends is SERVFAIL, from either end, with nothing asked of
/// an upstream.
#[tokio::test]
async fn dns_010_a_loop_between_local_sources_is_servfail() {
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(
        Some(d),
        None,
        "[[record]]\nname = \"a.home.arpa\"\ntype = \"CNAME\"\nvalue = \"b.lab.example\"\n\
         [[zone]]\nname = \"lab.example\"\n[[zone.record]]\nname = \"b.lab.example\"\ntype = \"CNAME\"\nvalue = \"a.home.arpa\"\n",
    );
    for name in ["a.home.arpa", "b.lab.example"] {
        let r = ask(&n, name, rtype::A).await;
        assert_eq!(
            summarize(&r.answer).unwrap().rcode,
            rcode::SERVFAIL,
            "{name}"
        );
        assert_eq!(r.row().status, Status::ServFail, "{name}");
        assert_eq!(r.rows[0].1, name);
    }
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-010, DNS-003 (ADR-293) — a client without EDNS that asks a name whose target has many
/// records, on a cache miss (the answer is made when the upstream has answered), gets the
/// truncated answer too, with one row.
#[tokio::test]
async fn dns_010_truncation_on_the_miss_path() {
    let (v, _) = upstream(vec![("t.corp.example", Reply::Many(30))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask_with(&n, "10.0.0.5", "app.home.arpa", rtype::A, false).await;
    assert!(!r.at_once, "a miss");
    let s = summarize(&r.answer).unwrap();
    assert!(r.answer.len() <= 512, "{}", r.answer.len());
    assert!(s.header.flags.tc());
    assert_eq!(r.row().status, Status::Forwarded);
    assert_eq!(r.rows[0].1, "app.home.arpa");
}

/// REQ: DNS-010 (ADR-293) — a CNAME in the target's answer whose data points into the upstream's
/// message (a compressed name) is copied with the name written out.
#[tokio::test]
async fn dns_010_a_compressed_cname_in_the_targets_answer_is_written_out() {
    // `cdn` and a pointer to `corp.example` in the question name (offset 14).
    let cname = b"\x03cdn\xC0\x0E".to_vec();
    let (v, _) = upstream(vec![("t.corp.example", Reply::Data(rtype::CNAME, cname))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(
        types(&r.answer, Section::Answer),
        [rtype::CNAME, rtype::CNAME]
    );
    assert_eq!(owners(&r.answer), ["app.home.arpa", "t.corp.example"]);
    let want = NameBuf::from_presentation("cdn.corp.example").unwrap();
    let got = records(&r.answer)
        .unwrap()
        .flatten()
        .filter(|x| x.rtype == rtype::CNAME)
        .nth(1)
        .map(|x| x.rdata(&r.answer).to_vec());
    assert_eq!(got.as_deref(), Some(want.as_wire()));
}

/// A query with the DO flag and, when `cd`, the CD flag.
fn query_dnssec(name: &str, qtype: u16, cd: bool) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let e = EdnsOut {
        dnssec_ok: true,
        ..EdnsOut::new(1232)
    };
    let len = build_query(&mut buf, 9, &n, qtype, 1, true, Some(e)).unwrap();
    if cd {
        buf[3] |= 0x10;
    }
    buf[..len].to_vec()
}

/// REQ: DNS-010, DNS-011 (ADR-293) — the target is asked with the client's DO and CD flags, and the
/// answer made here is never marked authenticated, whatever the upstream's bit was.
#[tokio::test]
async fn dns_010_dnssec_flags_go_to_the_target_and_ad_is_never_set() {
    let ip = Ipv4Addr::new(10, 8, 0, 5);
    let (v, _, flags) = upstream_flags(vec![("t.corp.example", Reply::Authenticated(ip))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask_raw(
        &n,
        Transport::Udp,
        "10.0.0.5",
        &query_dnssec("app.home.arpa", rtype::A, true),
    )
    .await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!((s.rcode, s.answers), (rcode::NOERROR, 2));
    assert!(!s.header.flags.ad(), "the answer is not authenticated");
    assert!(!s.header.flags.aa());
    assert_eq!(flags.lock().unwrap().clone(), [(true, true)]);
    // Without CD the flag is not sent (a different cache entry, so asked again).
    let (v, _, flags) = upstream_flags(vec![("t.corp.example", Reply::Authenticated(ip))]).await;
    let (d, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), RECORD);
    let r = ask_raw(
        &n,
        Transport::Udp,
        "10.0.0.5",
        &query_dnssec("app.home.arpa", rtype::A, false),
    )
    .await;
    assert!(!summarize(&r.answer).unwrap().header.flags.ad());
    assert_eq!(flags.lock().unwrap().clone(), [(true, false)]);
}

/// REQ: OBS-001, OBS-002 (ADR-293) — one client query is one count in the metrics, however it was
/// answered: a miss, a hit, a blocked target, a loop, a failed target.
#[tokio::test]
async fn obs_002_a_chased_query_is_counted_once() {
    let (v, _) = upstream(vec![
        ("t.corp.example", Reply::A(vec![Ipv4Addr::new(10, 8, 0, 5)])),
        ("lp.corp.example", Reply::Cname("lp.home.arpa")),
        ("silent.corp.example", Reply::Silent),
    ])
    .await;
    let (d, _) = upstream(vec![]).await;
    let mut extra = String::from(RECORD);
    for (l, to) in [
        ("lp", "lp.corp.example"),
        ("silent", "silent.corp.example"),
        ("blk", "tracker.example"),
    ] {
        write!(
            extra,
            "[[record]]\nname = \"{l}.home.arpa\"\ntype = \"CNAME\"\nvalue = \"{to}\"\n"
        )
        .unwrap();
    }
    extra += "[[list]]\nname = \"ads\"\nrules = [\"||tracker.example^\"]\n";
    let n = node(Some(d), Some(v), &extra);
    install_lists(&n.p, &[("ads", "||tracker.example^\n")]);
    let total = || n.p.metrics.snapshot().total_queries();
    let before = total();
    let names = [
        "app.home.arpa", // a miss
        "app.home.arpa", // a hit
        "blk.home.arpa", // blocked
        "lp.home.arpa",  // a loop
        "silent.home.arpa",
    ];
    for (i, name) in names.into_iter().enumerate() {
        let r = ask(&n, name, rtype::A).await;
        assert_eq!(r.rows.len(), 1, "{name}");
        let counted = before + u64::try_from(i + 1).unwrap();
        assert_eq!(total(), counted, "{name}: one query, one count");
    }
}

/// REQ: DNS-005, DNS-010 (ADR-293) — a target whose cached answer is larger than a UDP answer
/// gets a stream client the whole answer, the chain and every record; a UDP client is told to ask
/// again over a stream (truncated), as it is for any name.
#[tokio::test]
async fn dns_005_a_large_cached_target_answer_reaches_a_stream_client_whole() {
    let (d, d_seen) = upstream(vec![]).await;
    let n = node(Some(d), None, RECORD);
    // 300 addresses of `t.corp.example`: more than 4 KiB, put in the cache as an upstream's answer.
    let tq = query("t.corp.example", rtype::A, true);
    let q = parse_query(&tq).unwrap();
    let mut buf = vec![0u8; 8192];
    let mut b = ResponseBuilder::new(&q, &mut buf, rcode::NOERROR).unwrap();
    for i in 0..300u16 {
        let [hi, lo] = i.to_be_bytes();
        b.answer_a(60, Ipv4Addr::new(10, 9, hi, lo)).unwrap();
    }
    let len = b.finish(None).unwrap();
    assert!(len > 4096, "{len}");
    let view =
        n.p.current()
            .router
            .select(&Question::from_query(&q), &["default"])
            .unwrap()
            .view;
    let key = n.p.key(&q, view);
    n.cache
        .insert(&key, &q, &buf[..len], std::time::Instant::now())
        .unwrap();
    let r = ask_raw(
        &n,
        Transport::Tcp,
        "10.0.0.5",
        &query("app.home.arpa", rtype::A, true),
    )
    .await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!((s.rcode, s.answers), (rcode::NOERROR, 301));
    assert!(!s.header.flags.tc());
    assert_eq!(r.row().status, Status::Cached);
    assert!(asked_of(&d_seen).is_empty());
    // The same name over UDP: truncated, so the client asks again over a stream.
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert!(summarize(&r.answer).unwrap().header.flags.tc());
}

/// REQ: FLT-015, DNS-010 (ADR-293) — the group's answer filter applies to the target's addresses:
/// a private address for a public name is refused, unless `rebinding_allow` covers the target (a
/// forwarded domain is covered by the filter itself).
#[tokio::test]
async fn flt_015_the_answer_filter_applies_to_the_chased_target() {
    let private = Ipv4Addr::new(10, 8, 0, 5);
    let record =
        "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"t.public.example\"\n";
    for (allow, refused) in [
        ("", true),
        ("rebinding_allow = [\"public.example\"]\n", false),
    ] {
        let (d, _) = upstream(vec![("t.public.example", Reply::A(vec![private]))]).await;
        let n = node(
            Some(d),
            None,
            &format!("{record}[[group]]\nname = \"default\"\nrebinding_protection = true\n{allow}"),
        );
        let r = ask(&n, "app.home.arpa", rtype::A).await;
        assert_eq!(
            !contains(&r.answer, &private.octets()),
            refused,
            "allow: {allow:?}"
        );
        assert_eq!(
            r.row().status,
            if refused {
                Status::Blocked
            } else {
                Status::Forwarded
            },
            "allow: {allow:?}"
        );
        assert_eq!(r.rows[0].1, "app.home.arpa");
    }
}

/// REQ: DNS-016, DNS-010 (ADR-293) — a DNS64 client that asks AAAA for a name whose target has only
/// an A record gets the chain and the synthesized address, as one query with one row.
#[tokio::test]
async fn dns_016_dns64_applies_to_a_chased_target() {
    let (v, _) = upstream(vec![(
        "t.corp.example",
        Reply::A4Only(Ipv4Addr::new(10, 8, 0, 5)),
    )])
    .await;
    let (d, _) = upstream(vec![]).await;
    let n = node(
        Some(d),
        Some(v),
        &format!("{RECORD}[[group]]\nname = \"default\"\ndns64 = true\n"),
    );
    let r = ask(&n, "app.home.arpa", rtype::AAAA).await;
    assert_eq!(
        types(&r.answer, Section::Answer),
        [rtype::CNAME, rtype::AAAA]
    );
    let want: std::net::Ipv6Addr = "64:ff9b::a08:5".parse().unwrap();
    assert_eq!(
        answer_data(&r.answer, rtype::AAAA),
        Some(want.octets().to_vec())
    );
    assert_eq!(r.rows.len(), 1, "{:?}", r.rows);
    assert_eq!(r.rows[0].1, "app.home.arpa");
    assert_eq!(n.p.metrics.snapshot().total_queries(), 1);
}

// ---- DNS-023 (ADR-306): zones that take names from Kubernetes routes.

const K_ZONE: &str = "[kubernetes.gateway_api]\nenabled = true\n\
    [[zone]]\nname = \"k.example\"\n[zone.kubernetes]\ngateway_classes = [\"lan\"]\n\
    [[zone.record]]\nname = \"static.k.example\"\ntype = \"A\"\nvalue = \"192.0.2.99\"\n";

fn cname(name: &str, ip: &str) -> telltale_policy::ClusterName {
    telltale_policy::ClusterName {
        name: name.into(),
        target: telltale_policy::ClusterTarget::Addrs(vec![ip.parse().unwrap()]),
    }
}

fn key(apex: &str, groups: &[&str]) -> telltale_policy::ZoneKey {
    telltale_policy::ZoneKey::new(apex, groups.iter().copied())
}

/// REQ: DNS-023 — in a zone that has its table: a cluster name and a static record answer, a
/// cluster wildcard answers below its parent, the apex and a missing name are as in any zone
/// (NXDOMAIN with the zone's SOA, authoritative, nothing asked of an upstream).
#[tokio::test]
async fn dns_023_a_missing_name_is_nxdomain() {
    let (d, d_seen) = upstream(vec![]).await;
    let reg = telltale_policy::ClusterNames::new();
    let n = node_in(Some(d), None, K_ZONE, &reg);
    reg.set(
        vec![(
            key("k.example", &[]),
            vec![
                cname("app.k.example", "192.0.2.10"),
                cname("*.wild.k.example", "192.0.2.11"),
            ],
        )],
        true,
    );
    for (name, want) in [
        ("app.k.example", [192, 0, 2, 10]),
        ("static.k.example", [192, 0, 2, 99]),
        ("x.wild.k.example", [192, 0, 2, 11]),
    ] {
        let r = ask(&n, name, rtype::A).await;
        let s = summarize(&r.answer).unwrap();
        assert!(
            s.header.flags.aa() && s.rcode == rcode::NOERROR && contains(&r.answer, &want),
            "{name}"
        );
        assert_eq!(r.row().status, Status::Local, "{name}");
    }
    let nx = ask(&n, "nope.k.example", rtype::A).await;
    let s = summarize(&nx.answer).unwrap();
    assert_eq!((s.rcode, s.header.flags.aa()), (rcode::NXDOMAIN, true));
    assert_eq!(types(&nx.answer, Section::Authority), [rtype::SOA]);
    let apex = summarize(&ask(&n, "k.example", rtype::A).await.answer).unwrap();
    assert_eq!((apex.rcode, apex.answers), (rcode::NOERROR, 0));
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-023 (ADR-306) — before the zone key has its first table, a static name and the apex's
/// SOA answer, and any other name under the zone is SERVFAIL with extended error 14: not NXDOMAIN,
/// not handed on to an upstream, and logged as a local answer. The first table changes it.
#[tokio::test]
async fn dns_023_before_the_first_table_a_missing_name_is_servfail() {
    let (d, d_seen) = upstream(vec![]).await;
    let reg = telltale_policy::ClusterNames::new();
    let n = node_in(Some(d), None, K_ZONE, &reg);
    let ok = ask(&n, "static.k.example", rtype::A).await;
    assert!(contains(&ok.answer, &[192, 0, 2, 99]));
    let soa = summarize(&ask(&n, "k.example", rtype::SOA).await.answer).unwrap();
    assert_eq!((soa.rcode, soa.answers), (rcode::NOERROR, 1));
    let r = ask(&n, "app.k.example", rtype::A).await;
    let s = summarize(&r.answer).unwrap();
    assert_eq!(s.rcode, rcode::SERVFAIL);
    assert_eq!(first_ede(&r.answer), Some(14), "extended error 14");
    assert_eq!(r.row().status, Status::Local);
    assert!(asked_of(&d_seen).is_empty(), "never handed on");
    // A table from an incomplete list leaves it so; the first complete one ends it.
    reg.set(
        vec![(
            key("k.example", &[]),
            vec![cname("app.k.example", "192.0.2.10")],
        )],
        false,
    );
    assert_eq!(
        summarize(&ask(&n, "nope.k.example", rtype::A).await.answer)
            .unwrap()
            .rcode,
        rcode::SERVFAIL
    );
    reg.set(
        vec![(
            key("k.example", &[]),
            vec![cname("app.k.example", "192.0.2.10")],
        )],
        true,
    );
    assert_eq!(
        summarize(&ask(&n, "nope.k.example", rtype::A).await.answer)
            .unwrap()
            .rcode,
        rcode::NXDOMAIN
    );
    assert!(contains(
        &ask(&n, "app.k.example", rtype::A).await.answer,
        &[192, 0, 2, 10]
    ));
}

/// REQ: DNS-023 (ADR-306) — a CNAME of another local source that points into a zone that has not
/// received its table ends in SERVFAIL, with nothing asked of an upstream.
#[tokio::test]
async fn dns_023_a_chain_into_a_zone_without_its_table_is_servfail() {
    let (d, d_seen) = upstream(vec![]).await;
    let reg = telltale_policy::ClusterNames::new();
    let extra = format!(
        "{K_ZONE}[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"gone.k.example\"\n"
    );
    let n = node_in(Some(d), None, &extra, &reg);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(summarize(&r.answer).unwrap().rcode, rcode::SERVFAIL);
    assert!(asked_of(&d_seen).is_empty());
    reg.set(vec![(key("k.example", &[]), vec![])], true);
    let r = ask(&n, "app.home.arpa", rtype::A).await;
    assert_eq!(summarize(&r.answer).unwrap().rcode, rcode::NXDOMAIN);
    assert!(asked_of(&d_seen).is_empty());
}

/// REQ: DNS-023 — three zones of one apex for three views: a client of each group gets its own
/// Gateway's address for the same name; a client of no group is not under any of them.
#[tokio::test]
async fn dns_023_each_group_gets_its_own_gateways_address() {
    let (d, d_seen) = upstream(vec![]).await;
    let reg = telltale_policy::ClusterNames::new();
    let extra = "[kubernetes.gateway_api]\nenabled = true\n\
        [[group]]\nname = \"a\"\nnetworks = [\"10.0.1.0/24\"]\n\
        [[group]]\nname = \"b\"\nnetworks = [\"10.0.2.0/24\"]\n\
        [[zone]]\nname = \"g.example\"\ngroups = [\"a\"]\n[zone.kubernetes]\ngateway_classes = [\"a\"]\n\
        [[zone]]\nname = \"g.example\"\ngroups = [\"b\"]\n[zone.kubernetes]\ngateway_classes = [\"b\"]\n";
    let n = node_in(Some(d), None, extra, &reg);
    reg.set(
        vec![
            (
                key("g.example", &["a"]),
                vec![cname("app.g.example", "192.0.2.1")],
            ),
            (
                key("g.example", &["b"]),
                vec![cname("app.g.example", "192.0.2.2")],
            ),
        ],
        true,
    );
    let a = ask_with(&n, "10.0.1.5", "app.g.example", rtype::A, true).await;
    assert!(contains(&a.answer, &[192, 0, 2, 1]) && !contains(&a.answer, &[192, 0, 2, 2]));
    let b = ask_with(&n, "10.0.2.5", "app.g.example", rtype::A, true).await;
    assert!(contains(&b.answer, &[192, 0, 2, 2]) && !contains(&b.answer, &[192, 0, 2, 1]));
    assert!(asked_of(&d_seen).is_empty());
    let other = ask_with(&n, "10.0.3.5", "app.g.example", rtype::A, true).await;
    assert_eq!(
        summarize(&other.answer).unwrap().rcode,
        rcode::NXDOMAIN,
        "no zone for this client: the upstream's answer"
    );
    assert_eq!(asked_of(&d_seen).len(), 1);
}

/// REQ: DNS-023 (ADR-306) — a reload that loads the zones again keeps the last names and the
/// ready state: the new zone answers its names at once and a missing name is NXDOMAIN, not
/// SERVFAIL.
#[tokio::test]
async fn dns_023_a_reload_keeps_the_last_names() {
    let reg = telltale_policy::ClusterNames::new();
    let first = node_in(None, None, K_ZONE, &reg);
    reg.set(
        vec![(
            key("k.example", &[]),
            vec![cname("app.k.example", "192.0.2.10")],
        )],
        true,
    );
    assert!(contains(
        &ask(&first, "app.k.example", rtype::A).await.answer,
        &[192, 0, 2, 10]
    ));
    // The zones are loaded again from the same configuration.
    let second = node_in(None, None, K_ZONE, &reg);
    assert!(contains(
        &ask(&second, "app.k.example", rtype::A).await.answer,
        &[192, 0, 2, 10]
    ));
    assert_eq!(
        summarize(&ask(&second, "nope.k.example", rtype::A).await.answer)
            .unwrap()
            .rcode,
        rcode::NXDOMAIN
    );
}

/// REQ: FLT-015 (T7.20) — a forwarded answer with a private address for a public name is refused
/// on the miss that fetches it and on the cache hit after it; a route for another domain changes
/// nothing.
#[tokio::test]
async fn flt_015_a_forwarded_miss_is_refused() {
    let private = Ipv4Addr::new(10, 0, 0, 123);
    let (d, asked) = upstream(vec![("www.public.example", Reply::A(vec![private]))]).await;
    let (v, _) = upstream(vec![]).await;
    let n = node(Some(d), Some(v), PROTECTED);
    for miss in [true, false] {
        let r = ask(&n, "www.public.example", rtype::A).await;
        assert!(!contains(&r.answer, &private.octets()), "miss: {miss}");
        assert_eq!(r.row().status, Status::Blocked, "miss: {miss}");
        assert_eq!(r.at_once, !miss);
    }
    assert_eq!(asked_of(&asked).len(), 1);
}

/// REQ: FLT-015 (ADR-328) — a name under a `[[route]]`'s domain (conditional forwarding) may
/// answer private addresses, fetched and from the cache.
#[tokio::test]
async fn flt_015_a_routed_domain_is_exempt() {
    let private = Ipv4Addr::new(10, 0, 0, 123);
    let (d, _) = upstream(vec![]).await;
    let (v, _) = upstream(vec![("printer.corp.example", Reply::A(vec![private]))]).await;
    let n = node(Some(d), Some(v), PROTECTED);
    for miss in [true, false] {
        let r = ask(&n, "printer.corp.example", rtype::A).await;
        assert!(contains(&r.answer, &private.octets()), "miss: {miss}");
    }
}
