//! REQ: DNS-011 (ADR-330; GitHub issue #265) — a signed parent delegates a name without a DS to
//! servers that serve no zone of that name, so the name shows no SOA of its own. Offline: a fake
//! upstream answers as a resolver would, with a signed test root (the trust anchor) that has
//! `par.test.`, signed, and `cdn.test.`, unsigned:
//!
//! - `www.par.test.` is a delegation without a DS; [`Child`] is what its servers answer, and
//!   [`Denial`] what the parent's answer to its DS question carries.
//! - `sec.par.test.` is a delegation with a DS, whose servers answer the same unsigned way.
//! - `mail.par.test.` is an ordinary name of the signed zone, and `alias.par.test.` a signed CNAME
//!   to `www.par.test.`.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_net::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_net::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_net::proto::dnssec::{
    DigestType, DnssecSigner, Nsec3HashAlgorithm, PublicKey as _, SigningKey as _,
};
use hickory_net::proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_net::proto::rr::rdata::{A, CNAME, NS, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use telltale_proto::{NameBuf, rtype};
use telltale_upstream::dnssec::{Stats, Validator, Verdict};
use telltale_upstream::{
    DEFAULT_BUDGET, Endpoint, Group, Question, Strategy, TlsOptions, Upstream, UpstreamOptions,
};
use tokio::net::UdpSocket;

const CUT: &str = "www.par.test.";
const SIGNED_CUT: &str = "sec.par.test.";
const PLAIN_NAME: &str = "mail.par.test.";
const ALIAS: &str = "alias.par.test.";
const TARGET: &str = "t.cdn.test.";

/// What the parent's answer to `www.par.test. DS` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Denial {
    /// The NSEC at the name: NS, neither SOA nor DS.
    Nsec,
    /// The NSEC3 matching the name, the same types.
    Nsec3,
    /// As `Nsec3`, with the record's Opt-Out flag set (as in an Opt-Out zone that has a record of
    /// the delegation).
    Nsec3OptOutFlag,
    /// No record of the name: the apex's NSEC3 and an Opt-Out span covering the name.
    OptOutSpan,
    /// The SOA alone: no proof.
    Missing,
    /// The NSEC without a signature.
    Unsigned,
    /// The NSEC signed with a key that isn't the zone's.
    Forged,
    /// A signed NSEC at the name that lists no NS: an ordinary name, not a delegation.
    NotADelegation,
}

/// What the servers of the delegated name answer, for every type but DS (the parent's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Child {
    /// A CNAME, whatever is asked (they hold no zone of the name): the report's shape.
    Cname,
    /// An address; every other type NODATA with the parent's name in an unsigned SOA.
    ParentSoa,
    /// NXDOMAIN with the parent's name in an unsigned SOA.
    NxDomain,
    /// An ordinary zone of the name: its own SOA and an address.
    Zone,
    /// An address; the SOA question SERVFAIL.
    SoaServFail,
    /// An address; the SOA question REFUSED.
    SoaRefused,
    /// An address; every other type SERVFAIL, NS and SOA included.
    OnlyAServFail,
}

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn record(owner: &str, data: RData) -> Record {
    Record::from_rdata(n(owner), 300, data)
}

fn soa(owner: &str) -> Record {
    let soa = SOA::new(n("ns.invalid."), n("admin.invalid."), 1, 900, 900, 1800, 60);
    record(owner, RData::SOA(soa))
}

fn key(origin: &str) -> (DnssecSigner, DNSKEY) {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let dnskey = DNSKEY::new(true, true, false, key.to_public_key().unwrap());
    let signer = DnssecSigner::new(
        dnskey.clone(),
        Box::new(key),
        n(origin),
        Duration::from_hours(24),
    );
    (signer, dnskey)
}

/// `record` and its signature by `signer`.
fn signed(record: Record, signer: &DnssecSigner) -> Vec<Record> {
    let mut set = RecordSet::new(record.name.clone(), record.record_type(), 0);
    set.insert(record.clone(), 0);
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let sig = RRSIG::from_rrset(&set, DNSClass::IN, inception, signer).unwrap();
    let sig = Record::from_rdata(
        record.name.clone(),
        record.ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(sig)),
    );
    vec![record, sig]
}

fn nsec(owner: &str, types: &[RecordType]) -> Record {
    let next = n(&format!("0.{owner}"));
    let nsec = NSEC::new(next, types.iter().copied());
    record(owner, RData::DNSSEC(DNSSECRData::NSEC(nsec)))
}

fn hash(name: &str) -> Vec<u8> {
    let hash = Nsec3HashAlgorithm::SHA1.hash(&[], &n(name), 0).unwrap();
    hash.as_ref().to_vec()
}

/// An NSEC3 of `par.test.` owned by `hash`, up to `next` (SHA-1, no salt, no extra iterations).
fn nsec3(hash: &[u8], next: Vec<u8>, opt_out: bool, types: &[RecordType]) -> Record {
    const T: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    // Base32hex: 20 bytes are 32 characters, five bits each.
    let label: String = (0..32)
        .map(|i| {
            let at = i * 5;
            let two = u16::from_be_bytes([hash[at / 8], *hash.get(at / 8 + 1).unwrap_or(&0)]);
            char::from(T[usize::from((two >> (11 - at % 8)) & 31)])
        })
        .collect();
    let rdata = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        opt_out,
        0,
        Vec::new(),
        next,
        types.iter().copied(),
    )
    .unwrap();
    record(
        &format!("{label}.par.test."),
        RData::DNSSEC(DNSSECRData::NSEC3(rdata)),
    )
}

/// `hash` one step up or down (the ends of a range that covers only it).
fn beside(hash: &[u8], up: bool) -> Vec<u8> {
    let mut v = hash.to_vec();
    for b in v.iter_mut().rev() {
        let (next, carry) = if up {
            b.overflowing_add(1)
        } else {
            b.overflowing_sub(1)
        };
        *b = next;
        if !carry {
            break;
        }
    }
    v
}

struct Zones {
    root: DnssecSigner,
    root_key: DNSKEY,
    par: DnssecSigner,
    par_key: DNSKEY,
    /// Not in any key set.
    other: DnssecSigner,
    denial: Denial,
    child: Child,
    /// Someone else answers `mail.par.test.` and names below it, unsigned.
    forge: AtomicBool,
    /// Every question the upstream got.
    log: Mutex<Vec<(String, RecordType)>>,
}

impl Zones {
    /// The authority section of the parent's answer to `name. DS` for a name without one.
    fn ds_denial(&self, name: &str) -> Vec<Record> {
        use RecordType::{A as ADDR, DNSKEY, NS, NSEC, NSEC3PARAM, RRSIG, SOA};
        let hashed = matches!(
            self.denial,
            Denial::Nsec3 | Denial::Nsec3OptOutFlag | Denial::OptOutSpan
        );
        let mut out = signed(soa("par.test."), &self.par);
        // A name of the zone that isn't a delegation; so is one that doesn't exist, for these
        // tests (its NSEC lists no NS either).
        let ordinary = name != CUT || self.denial == Denial::NotADelegation;
        if ordinary {
            let proof = if hashed {
                let h = hash(name);
                nsec3(&h, beside(&h, true), false, &[ADDR, RRSIG])
            } else {
                nsec(name, &[ADDR, RRSIG, NSEC])
            };
            out.extend(signed(proof, &self.par));
            return out;
        }
        let at_name = || nsec(name, &[NS, RRSIG, NSEC]);
        match self.denial {
            Denial::Nsec => out.extend(signed(at_name(), &self.par)),
            Denial::Nsec3 | Denial::Nsec3OptOutFlag => {
                let h = hash(name);
                let opt_out = self.denial == Denial::Nsec3OptOutFlag;
                let proof = nsec3(&h, beside(&h, true), opt_out, &[NS]);
                out.extend(signed(proof, &self.par));
            }
            Denial::OptOutSpan => {
                let apex = hash("par.test.");
                let types = [NS, SOA, DNSKEY, NSEC3PARAM, RRSIG];
                let apex = nsec3(&apex, beside(&apex, true), true, &types);
                out.extend(signed(apex, &self.par));
                let h = hash(name);
                let span = nsec3(&beside(&h, false), beside(&h, true), true, &[NS]);
                out.extend(signed(span, &self.par));
            }
            Denial::Missing => {}
            Denial::Unsigned => out.push(at_name()),
            Denial::Forged => out.extend(signed(at_name(), &self.other)),
            Denial::NotADelegation => unreachable!(),
        }
        out
    }

    /// What the delegated servers answer at their name.
    fn child_answer(&self, m: &mut Message, name: &str, qtype: RecordType) {
        match self.child {
            Child::Cname => {
                m.add_answer(record(name, RData::CNAME(CNAME(n(TARGET)))));
                Self::target(m, qtype);
            }
            Child::ParentSoa if qtype == RecordType::A => {
                m.add_answer(record(name, RData::A(A::new(192, 0, 2, 8))));
            }
            Child::ParentSoa => {
                m.add_authority(soa("par.test."));
            }
            Child::NxDomain => {
                m.metadata.response_code = ResponseCode::NXDomain;
                m.add_authority(soa("par.test."));
            }
            Child::SoaServFail | Child::SoaRefused => match qtype {
                RecordType::A => {
                    m.add_answer(record(name, RData::A(A::new(192, 0, 2, 8))));
                }
                RecordType::SOA => {
                    m.metadata.response_code = if self.child == Child::SoaRefused {
                        ResponseCode::Refused
                    } else {
                        ResponseCode::ServFail
                    };
                }
                _ => {
                    m.add_authority(soa("par.test."));
                }
            },
            Child::OnlyAServFail => {
                if qtype == RecordType::A {
                    m.add_answer(record(name, RData::A(A::new(192, 0, 2, 8))));
                } else {
                    m.metadata.response_code = ResponseCode::ServFail;
                }
            }
            Child::Zone => match qtype {
                RecordType::A => {
                    m.add_answer(record(name, RData::A(A::new(192, 0, 2, 8))));
                }
                RecordType::SOA => {
                    m.add_answer(soa(name));
                }
                _ => {
                    m.add_authority(soa(name));
                }
            },
        }
    }

    /// `t.cdn.test.`, in the unsigned zone.
    fn target(m: &mut Message, qtype: RecordType) {
        match qtype {
            RecordType::A => {
                m.add_answer(record(TARGET, RData::A(A::new(192, 0, 2, 7))));
            }
            RecordType::CNAME => {}
            _ => {
                m.add_authority(soa("cdn.test."));
            }
        }
    }

    fn answer(&self, m: &mut Message, qn: &Name, qtype: RecordType) {
        let name = qn.to_lowercase().to_ascii();
        let under = |zone: &str| n(zone).zone_of(qn);
        match (name.as_str(), qtype) {
            (".", RecordType::DNSKEY) => {
                let rdata = RData::DNSSEC(DNSSECRData::DNSKEY(self.root_key.clone()));
                m.add_answers(signed(record(".", rdata), &self.root));
            }
            (".", RecordType::SOA) => {
                m.add_answers(signed(soa("."), &self.root));
            }
            (".", RecordType::NS) => {
                let ns = record(".", RData::NS(NS(n("ns.par.test."))));
                m.add_answers(signed(ns, &self.root));
            }
            ("par.test.", RecordType::DS) => {
                let ds = DS::from_key(
                    self.par_key.public_key(),
                    &n("par.test."),
                    DigestType::SHA256,
                )
                .unwrap();
                let ds = record("par.test.", RData::DNSSEC(DNSSECRData::DS(ds)));
                m.add_answers(signed(ds, &self.root));
            }
            ("cdn.test.", RecordType::DS) => {
                let types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
                m.add_authorities(signed(soa("."), &self.root));
                m.add_authorities(signed(nsec("cdn.test.", &types), &self.root));
            }
            (TARGET, RecordType::DS) => {
                m.add_authority(soa("cdn.test."));
            }
            (TARGET, _) => Self::target(m, qtype),
            _ if under("cdn.test.") => {
                if name == "cdn.test." && qtype == RecordType::SOA {
                    m.add_answer(soa("cdn.test."));
                } else {
                    m.add_authority(soa("cdn.test."));
                }
            }
            (SIGNED_CUT, RecordType::DS) => {
                let (_, gone) = key(SIGNED_CUT);
                let ds = DS::from_key(gone.public_key(), &n(SIGNED_CUT), DigestType::SHA256);
                let ds = record(SIGNED_CUT, RData::DNSSEC(DNSSECRData::DS(ds.unwrap())));
                m.add_answers(signed(ds, &self.par));
            }
            (CUT | SIGNED_CUT, _) if qtype != RecordType::DS => {
                self.child_answer(m, &name, qtype);
            }
            _ if self.forge.load(Ordering::Relaxed)
                && under("par.test.")
                && qtype != RecordType::DS
                && name != "par.test."
                && name != ALIAS =>
            {
                m.add_answer(record(&name, RData::CNAME(CNAME(n(TARGET)))));
                Self::target(m, qtype);
            }
            (_, RecordType::DS) if under("par.test.") && name != "par.test." => {
                m.add_authorities(self.ds_denial(&name));
            }
            ("par.test.", RecordType::DNSKEY) => {
                let rdata = RData::DNSSEC(DNSSECRData::DNSKEY(self.par_key.clone()));
                m.add_answers(signed(record("par.test.", rdata), &self.par));
            }
            ("par.test.", RecordType::SOA) => {
                m.add_answers(signed(soa("par.test."), &self.par));
            }
            ("par.test.", RecordType::NS) => {
                let ns = record("par.test.", RData::NS(NS(n("ns.par.test."))));
                m.add_answers(signed(ns, &self.par));
            }
            (PLAIN_NAME, RecordType::A) => {
                let a = record(PLAIN_NAME, RData::A(A::new(192, 0, 2, 25)));
                m.add_answers(signed(a, &self.par));
            }
            (ALIAS, _) => {
                let cname = record(ALIAS, RData::CNAME(CNAME(n(CUT))));
                m.add_answers(signed(cname, &self.par));
                if qtype != RecordType::CNAME {
                    self.child_answer(m, CUT, qtype);
                }
            }
            _ if under("par.test.") => {
                m.add_authorities(signed(soa("par.test."), &self.par));
            }
            _ => {
                m.add_authorities(signed(soa("."), &self.root));
            }
        }
    }
}

async fn serve(z: Arc<Zones>) -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Ok(q) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(question) = q.queries.first().cloned() else {
                continue;
            };
            let (qn, qt) = (question.name().clone(), question.query_type());
            z.log
                .lock()
                .unwrap()
                .push((qn.to_lowercase().to_ascii(), qt));
            let mut m = Message::response(q.metadata.id, OpCode::Query);
            m.metadata.recursion_desired = true;
            m.metadata.recursion_available = true;
            m.add_query(question);
            z.answer(&mut m, &qn, qt);
            let mut edns = Edns::new();
            edns.set_dnssec_ok(true);
            edns.set_max_payload(4096);
            m.set_edns(edns);
            if let Ok(out) = m.to_vec() {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    addr
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let v = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() {
                char::from(T[usize::try_from((v >> (18 - 6 * i)) & 63).unwrap()])
            } else {
                '='
            });
        }
    }
    s
}

struct Setup {
    validator: Validator,
    group: Arc<Group>,
    zones: Arc<Zones>,
    stats: Arc<Stats>,
    _dir: tempfile::TempDir,
}

/// A validator anchored at the test root, asking the fake as a forwarder or, with `recursive`,
/// through `recursive://` with the fake as its only root.
async fn setup(denial: Denial, child: Child, recursive: bool) -> Setup {
    let ((root, root_key), (par, par_key)) = (key("."), key("par.test."));
    let public = root_key.public_key().public_bytes().to_vec();
    let zones = Arc::new(Zones {
        root,
        root_key,
        par,
        par_key,
        other: key("par.test.").0,
        denial,
        child,
        forge: AtomicBool::new(false),
        log: Mutex::default(),
    });
    let addr = serve(Arc::clone(&zones)).await;
    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("root.key");
    std::fs::write(
        &anchors,
        format!(". 3600 IN DNSKEY 257 3 15 {}\n", base64(&public)),
    )
    .unwrap();
    let (endpoint, options) = if recursive {
        let options = UpstreamOptions {
            recursive: telltale_recursor::Settings {
                qname_minimization: false,
                roots: vec![addr.ip()],
                port: addr.port(),
                prime: false,
                ..telltale_recursor::Settings::default()
            },
            ..UpstreamOptions::default()
        };
        (Endpoint::parse("recursive://").unwrap(), options)
    } else {
        (
            Endpoint::parse(&format!("udp://{addr}")).unwrap(),
            UpstreamOptions::default(),
        )
    };
    let upstream = Upstream::build(1, "root", endpoint, &options, &TlsOptions::default()).unwrap();
    let group = Arc::new(Group::new(
        "default",
        vec![Arc::new(upstream)],
        Strategy::Failover,
    ));
    let stats = Arc::new(Stats::default());
    let validator = Validator::new(&[], Arc::clone(&stats))
        .with_prefetch(true)
        .with_anchors_file(Some(anchors.to_str().unwrap()));
    Setup {
        validator,
        group,
        zones,
        stats,
        _dir: dir,
    }
}

/// One validated lookup: the verdict (`None`: no answer) and whether the answer carries AD.
async fn lookup(s: &Setup, name: &str, qtype: u16) -> (Option<Verdict>, bool) {
    let q = Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype,
        qclass: 1,
        dnssec_ok: true,
        checking_disabled: false,
        client_subnet: 0,
    };
    let r = s
        .validator
        .resolve(&s.group, q, DEFAULT_BUDGET, true, true)
        .await;
    assert!(s.validator.wait_prefetch_idle(Duration::from_secs(5)).await);
    match r {
        Ok(v) => {
            let ad = Message::from_vec(&v.bytes).is_ok_and(|m| m.metadata.authentic_data);
            (Some(v.verdict), ad)
        }
        Err(_) => (None, false),
    }
}

fn asked(s: &Setup, name: &str, qtype: RecordType) -> usize {
    let log = s.zones.log.lock().unwrap();
    log.iter().filter(|(n, t)| n == name && *t == qtype).count()
}

const BOGUS: (Option<Verdict>, bool) = (Some(Verdict::Bogus), false);
const INSECURE: (Option<Verdict>, bool) = (Some(Verdict::Insecure), false);
const SECURE: (Option<Verdict>, bool) = (Some(Verdict::Secure), true);

const SHAPES: [Child; 3] = [Child::Cname, Child::ParentSoa, Child::NxDomain];

/// Every way of showing no SOA: [`SHAPES`], and an SOA question that fails.
const NO_SOA: [Child; 6] = [
    Child::Cname,
    Child::ParentSoa,
    Child::NxDomain,
    Child::SoaServFail,
    Child::SoaRefused,
    Child::OnlyAServFail,
];

/// REQ: DNS-011 (ADR-330) — the parent's signed NSEC or NSEC3 at the name lists NS and no DS:
/// the answers of the delegated servers are unsigned, though the name shows no SOA. Forwarded and
/// through `recursive://`.
#[tokio::test]
async fn dns_011_delegation_without_ds_or_soa_is_insecure() {
    let mut wrong = Vec::new();
    for recursive in [false, true] {
        for denial in [Denial::Nsec, Denial::Nsec3, Denial::Nsec3OptOutFlag] {
            for child in NO_SOA {
                for (name, qtype) in [(CUT, rtype::A), (CUT, rtype::CNAME), (ALIAS, rtype::A)] {
                    // Only the child that answers with a CNAME has one to be asked for.
                    if qtype == rtype::CNAME && child != Child::Cname {
                        continue;
                    }
                    // A signed CNAME to a name that doesn't exist, in a zone proven unsigned:
                    // the chain's denial isn't verified, so indeterminate (ADR-195), as before.
                    let want = if name == ALIAS && child == Child::NxDomain {
                        (Some(Verdict::Indeterminate), false)
                    } else {
                        INSECURE
                    };
                    let s = setup(denial, child, recursive).await;
                    for pass in ["first", "repeat"] {
                        let got = lookup(&s, name, qtype).await;
                        if got != want {
                            wrong.push(format!(
                                "recursive {recursive}, {denial:?}, {child:?}, {name} {qtype}, {pass}: {got:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: DNS-011 (ADR-330) — without an SOA at the name, only the parent's signed record at the
/// name counts: no Opt-Out span, no unsigned or forged denial, no denial that shows no
/// delegation, and no answer without any.
#[tokio::test]
async fn dns_011_delegation_without_soa_needs_the_parents_record_at_the_name() {
    let mut wrong = Vec::new();
    for recursive in [false, true] {
        for denial in [
            Denial::OptOutSpan,
            Denial::Missing,
            Denial::Unsigned,
            Denial::Forged,
            Denial::NotADelegation,
        ] {
            for child in NO_SOA {
                for name in [CUT, ALIAS] {
                    // A signed CNAME followed by an NXDOMAIN nobody can verify is served as
                    // indeterminate whatever the parent says (ADR-195): not this proof's.
                    if name == ALIAS && child == Child::NxDomain {
                        continue;
                    }
                    let s = setup(denial, child, recursive).await;
                    let got = lookup(&s, name, rtype::A).await;
                    // Refused: bogus, or no answer at all.
                    if !matches!(got.0, None | Some(Verdict::Bogus)) || got.1 {
                        wrong.push(format!(
                            "recursive {recursive}, {denial:?}, {child:?}, {name}: {got:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: DNS-011 (ADR-184, ADR-330) — an Opt-Out span still proves a name that shows an SOA, as
/// before.
#[tokio::test]
async fn dns_011_opt_out_span_still_proves_a_zone_with_an_soa() {
    let s = setup(Denial::OptOutSpan, Child::Zone, false).await;
    assert_eq!(lookup(&s, CUT, rtype::A).await, INSECURE);
}

/// REQ: DNS-011 (ADR-330) — where signatures are owed they still are: a delegation with a DS, a
/// name of the signed zone that isn't a delegation, and a name it doesn't have, each answered
/// unsigned. Beside them, the signed records of the same zone stay secure.
#[tokio::test]
async fn dns_011_unsigned_answers_where_signatures_are_owed_stay_bogus() {
    for recursive in [false, true] {
        for denial in [Denial::Nsec, Denial::Nsec3] {
            for child in SHAPES {
                let s = setup(denial, child, recursive).await;
                assert_eq!(
                    lookup(&s, SIGNED_CUT, rtype::A).await,
                    BOGUS,
                    "a delegation with a DS: {denial:?}, {child:?}, recursive {recursive}"
                );
                assert_eq!(lookup(&s, PLAIN_NAME, rtype::A).await, SECURE);
            }
            let s = setup(denial, Child::Cname, recursive).await;
            s.zones.forge.store(true, Ordering::Relaxed);
            for name in [PLAIN_NAME, "nope.par.test.", "a.b.mail.par.test."] {
                assert_eq!(
                    lookup(&s, name, rtype::A).await,
                    BOGUS,
                    "{name}: {denial:?}, recursive {recursive}"
                );
            }
        }
    }
}

/// REQ: DNS-011, NFR-004 (ADR-325, ADR-330) — what the walk adds: one DS question for each name
/// whose SOA answer shows neither an SOA nor a signature, at most the walk's six levels, each
/// asked once; none for a name of a signed zone.
#[tokio::test]
async fn dns_011_names_without_soa_add_one_ds_question_each() {
    // The delegation itself: its DS once. The signed CNAME to it: none.
    let s = setup(Denial::Nsec, Child::Cname, false).await;
    assert_eq!(lookup(&s, ALIAS, rtype::A).await, INSECURE);
    assert_eq!(asked(&s, CUT, RecordType::DS), 1);
    assert_eq!(asked(&s, ALIAS, RecordType::DS), 0);
    // A forged answer ten labels deep: the walk goes no deeper than its six levels, the top one
    // being the zone's apex.
    let s = setup(Denial::Nsec, Child::Cname, false).await;
    s.zones.forge.store(true, Ordering::Relaxed);
    let deep = "a.b.c.d.e.f.g.h.par.test.";
    assert_eq!(lookup(&s, deep, rtype::A).await, BOGUS);
    let walked: Vec<String> = s
        .zones
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, t)| *t == RecordType::DS && name.ends_with(".h.par.test."))
        .map(|(name, _)| name.clone())
        .collect();
    let distinct: std::collections::BTreeSet<&String> = walked.iter().collect();
    assert_eq!(walked.len(), distinct.len(), "each asked once: {walked:?}");
    assert!(walked.len() <= 6, "{walked:?}");
    assert_eq!(s.stats.validations_capped.load(Ordering::Relaxed), 0);
}
