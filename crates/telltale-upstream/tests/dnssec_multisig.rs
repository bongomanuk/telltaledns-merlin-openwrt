//! REQ: DNS-011 (RFC 6840 §5.4 and §5.11; ADR-334; GitHub issue #265) — zones that sign every
//! record set with more than one key, as during a rollover or with two algorithms side by side.
//! The validation library marks only the signature it used; the others must neither weaken the
//! verdict of a proven record set nor lend anything to one that isn't proven. Offline: a fake
//! upstream, asked as a forwarder and through `recursive://`, answers as a resolver would (the
//! whole CNAME chain with the last name's denial) from:
//!
//! - a signed test root (the trust anchor), one signature per set;
//! - `test.`, signed by three keys (two Ed25519, one ECDSA P-256), with NSEC or NSEC3;
//! - `u.test.`, delegated from `test.` without a DS: unsigned.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hickory_net::proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
use hickory_net::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_net::proto::dnssec::{
    Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm, PublicKey as _, SigningKey,
};
use hickory_net::proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_net::proto::rr::rdata::{A, CNAME, NS, PTR, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use telltale_proto::{NameBuf, rtype};
use telltale_upstream::dnssec::{Stats, Validator, Verdict};
use telltale_upstream::{
    DEFAULT_BUDGET, Endpoint, Group, Question, Strategy, TlsOptions, Upstream, UpstreamOptions,
};
use tokio::net::UdpSocket;

/// ADR-336 — answers changed on their way from the fake upstream, in the same signed zone.
#[path = "dnssec_multisig/ad_flag.rs"]
mod ad_flag;
use ad_flag::Forge;

/// What the signatures of the sets a test picks ([`Sets`]) are like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sigs {
    /// All three verify.
    Good,
    /// The first of the three doesn't.
    FirstBroken,
    /// Only the last of the three verifies.
    LastOnly,
    /// A signature by a key that isn't the zone's comes before the three.
    UnknownFirst,
    /// None of the three verifies.
    Broken,
    /// Only the signature by a key that isn't the zone's.
    UnknownOnly,
    /// All three have expired.
    Expired,
    /// No signature at all.
    Stripped,
    /// Signed, then the data was changed.
    Changed,
    /// Signed, then a record was added to the set.
    Added,
    /// Good, plus a signature of a type that has no record there.
    OfAbsentType,
    /// Good, plus a signature owned by a name that has no record of its type.
    OfAbsentOwner,
}

/// Which of `test.`'s record sets [`Sigs`] applies to (never its keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sets {
    Every,
    /// CNAME sets.
    Aliases,
    /// Address sets.
    Addresses,
    /// SOA, NSEC and NSEC3 sets: what denials are made of.
    Denials,
}

impl Sets {
    fn holds(self, t: RecordType) -> bool {
        match self {
            Self::Every => true,
            Self::Aliases => t == RecordType::CNAME,
            Self::Addresses => t == RecordType::A,
            Self::Denials => {
                matches!(t, RecordType::SOA | RecordType::NSEC | RecordType::NSEC3)
            }
        }
    }
}

/// How one test's zone is made and asked.
#[derive(Clone, Copy, Debug)]
struct Shape {
    nsec3: bool,
    recursive: bool,
    /// Signatures per set of `test.`: 3, or 1 (the control).
    keys: usize,
    sigs: Sigs,
    sets: Sets,
    /// What is changed in an answer after the zone made it.
    forge: Forge,
}

const SHAPE: Shape = Shape {
    nsec3: false,
    recursive: false,
    keys: 3,
    sigs: Sigs::Good,
    sets: Sets::Every,
    forge: Forge::None,
};

/// Both kinds of denial, forwarded and recursive.
fn transports() -> impl Iterator<Item = Shape> {
    [(false, false), (false, true), (true, false), (true, true)]
        .into_iter()
        .map(|(nsec3, recursive)| Shape {
            nsec3,
            recursive,
            ..SHAPE
        })
}

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn record(owner: &Name, data: RData) -> Record {
    Record::from_rdata(owner.clone(), 300, data)
}

fn soa(serial: u32) -> RData {
    let soa = SOA::new(
        n("ns.invalid."),
        n("admin.invalid."),
        serial,
        900,
        900,
        1800,
        60,
    );
    RData::SOA(soa)
}

fn address(last: u8) -> RData {
    RData::A(A::new(192, 0, 2, last))
}

fn cname(target: &str) -> RData {
    RData::CNAME(CNAME(n(target)))
}

fn signer(key: Box<dyn SigningKey>, origin: &str) -> (DnssecSigner, DNSKEY) {
    let dnskey = DNSKEY::new(true, true, false, key.to_public_key().unwrap());
    let signer = DnssecSigner::new(dnskey.clone(), key, n(origin), Duration::from_hours(24));
    (signer, dnskey)
}

fn ed25519(origin: &str) -> (DnssecSigner, DNSKEY) {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    signer(
        Box::new(Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap()),
        origin,
    )
}

fn p256(origin: &str) -> (DnssecSigner, DNSKEY) {
    let alg = Algorithm::ECDSAP256SHA256;
    let pkcs8 = EcdsaSigningKey::generate_pkcs8(alg).unwrap();
    let key = EcdsaSigningKey::from_pkcs8(&pkcs8, alg).unwrap();
    signer(Box::new(key), origin)
}

fn nsec3_hash(name: &Name) -> Vec<u8> {
    let hash = Nsec3HashAlgorithm::SHA1.hash(&[], name, 0).unwrap();
    hash.as_ref().to_vec()
}

/// Base32hex: 20 bytes are 32 characters, five bits each.
fn label_of(hash: &[u8]) -> String {
    const T: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    (0..32)
        .map(|i| {
            let at = i * 5;
            let two = u16::from_be_bytes([hash[at / 8], *hash.get(at / 8 + 1).unwrap_or(&0)]);
            char::from(T[usize::from((two >> (11 - at % 8)) & 31)])
        })
        .collect()
}

struct Zones {
    shape: Shape,
    root: DnssecSigner,
    root_key: DNSKEY,
    keys: Vec<(DnssecSigner, DNSKEY)>,
    unknown: DnssecSigner,
    /// `test.`'s names with their record sets (`u.test.` and `w.test.` hold none of their own).
    names: BTreeMap<Name, Vec<(RecordType, RData)>>,
}

/// `records` (one set) and its signature by `signer`, begun `age` ago and good for a day.
fn signature(records: &[Record], signer: &DnssecSigner, age: time::Duration) -> Record {
    let first = &records[0];
    let mut set = RecordSet::new(first.name.clone(), first.record_type(), 0);
    for r in records {
        set.insert(r.clone(), 0);
    }
    let inception = time::OffsetDateTime::now_utc() - age;
    let sig = RRSIG::from_rrset(&set, DNSClass::IN, inception, signer).unwrap();
    record(&first.name, RData::DNSSEC(DNSSECRData::RRSIG(sig)))
}

fn broken(sig: &mut Record) {
    let RData::DNSSEC(DNSSECRData::RRSIG(s)) = &sig.data else {
        return;
    };
    let mut bytes = s.sig().to_vec();
    bytes[7] ^= 0xff;
    let data = RRSIG::from_sig(s.input().clone(), bytes);
    sig.data = RData::DNSSEC(DNSSECRData::RRSIG(data));
}

/// `data` as someone who can't sign would change it.
fn changed(data: &RData) -> RData {
    let with_txt = |types: Vec<RecordType>| {
        let mut types = types;
        types.push(RecordType::TXT);
        types
    };
    match data {
        RData::A(_) => address(66),
        RData::CNAME(c) if c.0 == n("host.test.") => cname("www.test."),
        RData::CNAME(_) => cname("host.test."),
        RData::SOA(_) => soa(2),
        RData::DNSSEC(DNSSECRData::NSEC(x)) => RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
            x.next_domain_name().clone(),
            with_txt(x.type_bit_maps().collect()),
        ))),
        RData::DNSSEC(DNSSECRData::NSEC3(x)) => RData::DNSSEC(DNSSECRData::NSEC3(
            NSEC3::try_new(
                x.hash_algorithm(),
                x.opt_out(),
                x.iterations(),
                x.salt().to_vec(),
                x.next_hashed_owner_name().to_vec(),
                with_txt(x.type_bit_maps().collect()),
            )
            .unwrap(),
        )),
        other => other.clone(),
    }
}

impl Zones {
    fn new(shape: Shape) -> Self {
        let (root, root_key) = ed25519(".");
        let mut keys = vec![ed25519("test."), ed25519("test."), p256("test.")];
        keys.truncate(shape.keys);
        let names = [
            (
                "test.",
                vec![
                    (RecordType::SOA, soa(1)),
                    (RecordType::NS, RData::NS(NS(n("ns.invalid.")))),
                ],
            ),
            (
                "alias.test.",
                vec![(RecordType::CNAME, cname("host.test."))],
            ),
            (
                "dangling.test.",
                vec![(RecordType::CNAME, cname("nope.test."))],
            ),
            ("host.test.", vec![(RecordType::A, address(7))]),
            ("into.test.", vec![(RecordType::CNAME, cname("x.u.test."))]),
            ("u.test.", vec![]),
            ("*.w.test.", vec![(RecordType::A, address(8))]),
            (
                "wild.test.",
                vec![(RecordType::CNAME, cname("any.w.test."))],
            ),
            // As www.evd.nl: a CNAME to the apex, which has no address.
            ("www.test.", vec![(RecordType::CNAME, cname("test."))]),
        ];
        Self {
            shape,
            root,
            root_key,
            keys,
            unknown: ed25519("test.").0,
            names: names.into_iter().map(|(o, s)| (n(o), s)).collect(),
        }
    }

    /// `records`, one set of `test.`, and its signatures, as the shape says.
    fn signed(&self, records: Vec<Record>) -> Vec<Record> {
        let rtype = records[0].record_type();
        let touched = rtype != RecordType::DNSKEY && self.shape.sets.holds(rtype);
        let how = if touched { self.shape.sigs } else { Sigs::Good };
        let hour = time::Duration::hours(1);
        let age = if how == Sigs::Expired {
            time::Duration::days(3)
        } else {
            hour
        };
        let mut sigs: Vec<Record> = self
            .keys
            .iter()
            .map(|(k, _)| signature(&records, k, age))
            .collect();
        match how {
            Sigs::FirstBroken => broken(&mut sigs[0]),
            Sigs::LastOnly => sigs.iter_mut().take(self.keys.len() - 1).for_each(broken),
            Sigs::Broken => sigs.iter_mut().for_each(broken),
            Sigs::UnknownFirst => sigs.insert(0, signature(&records, &self.unknown, hour)),
            Sigs::UnknownOnly => sigs = vec![signature(&records, &self.unknown, hour)],
            Sigs::Stripped => sigs.clear(),
            Sigs::OfAbsentType => {
                let ptr = RData::PTR(PTR(n("x.test.")));
                let absent = [record(&records[0].name, ptr)];
                sigs.push(signature(&absent, &self.keys[0].0, hour));
            }
            Sigs::OfAbsentOwner => {
                let absent = [record(&n("moved.test."), records[0].data.clone())];
                sigs.push(signature(&absent, &self.keys[0].0, hour));
            }
            Sigs::Good | Sigs::Expired | Sigs::Changed | Sigs::Added => {}
        }
        let mut out = records;
        if how == Sigs::Changed {
            for r in &mut out {
                r.data = changed(&r.data);
            }
        }
        if how == Sigs::Added {
            let other = record(&out[0].name, changed(&out[0].data));
            out.push(other);
        }
        out.extend(sigs);
        out
    }

    /// The types at a name of `test.`, as a denial record lists them.
    fn types(&self, name: &Name) -> Vec<RecordType> {
        let mut types: Vec<RecordType> = match self.names.get(name) {
            Some(sets) => sets.iter().map(|(t, _)| *t).collect(),
            None => Vec::new(),
        };
        if *name == n("u.test.") {
            types.push(RecordType::NS);
        } else if !types.is_empty() {
            types.push(RecordType::RRSIG);
        }
        if *name == n("test.") {
            types.push(RecordType::DNSKEY);
        }
        types
    }

    /// The names of the NSEC chain, in canonical order (`w.test.`, an empty non-terminal, has
    /// none).
    fn nsec_owners(&self) -> Vec<Name> {
        self.names.keys().cloned().collect()
    }

    /// The NSEC3 chain: each name's hash, `w.test.` included, in hash order.
    fn nsec3_owners(&self) -> Vec<(Vec<u8>, Name)> {
        let mut chain: Vec<(Vec<u8>, Name)> = self
            .names
            .keys()
            .cloned()
            .chain([n("w.test.")])
            .map(|name| (nsec3_hash(&name), name))
            .collect();
        chain.sort();
        chain
    }

    /// The denial record at `name`, or, when the chain has none there, the one covering it.
    fn denial(&self, name: &Name, covering: bool) -> Vec<Record> {
        if !self.shape.nsec3 {
            let owners = self.nsec_owners();
            let found = owners.iter().position(|o| o == name);
            let at = match found {
                Some(at) if !covering => at,
                _ => owners.iter().rposition(|o| o < name).unwrap(),
            };
            let next = owners[(at + 1) % owners.len()].clone();
            let mut types = self.types(&owners[at]);
            types.push(RecordType::NSEC);
            if owners[at] == n("u.test.") {
                types.push(RecordType::RRSIG);
            }
            let data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, types)));
            return self.signed(vec![record(&owners[at], data)]);
        }
        let chain = self.nsec3_owners();
        let hash = nsec3_hash(name);
        let found = chain.iter().position(|(h, _)| *h == hash);
        let at = match found {
            Some(at) if !covering => at,
            _ => chain
                .iter()
                .rposition(|(h, _)| *h < hash)
                .unwrap_or(chain.len() - 1),
        };
        let next = chain[(at + 1) % chain.len()].0.clone();
        let rdata = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            false,
            0,
            Vec::new(),
            next,
            self.types(&chain[at].1),
        )
        .unwrap();
        let owner = n(&format!("{}.test.", label_of(&chain[at].0)));
        self.signed(vec![record(
            &owner,
            RData::DNSSEC(DNSSECRData::NSEC3(rdata)),
        )])
    }

    /// Adds each set of `proofs` to the authority section, once.
    fn add_authority(m: &mut Message, proofs: Vec<Record>) {
        let has = m
            .authorities
            .iter()
            .any(|r| r.name == proofs[0].name && r.record_type() == proofs[0].record_type());
        if !has {
            m.add_authorities(proofs);
        }
    }

    fn add_soa(&self, m: &mut Message) {
        let set = self.signed(vec![record(&n("test."), soa(1))]);
        Self::add_authority(m, set);
    }

    fn keys_set(&self) -> Vec<Record> {
        let records: Vec<Record> = self
            .keys
            .iter()
            .map(|(_, k)| record(&n("test."), RData::DNSSEC(DNSSECRData::DNSKEY(k.clone()))))
            .collect();
        self.signed(records)
    }

    /// `records`, one set of the root's, and its signature.
    fn by_root(&self, records: Vec<Record>) -> Vec<Record> {
        let sig = signature(&records, &self.root, time::Duration::hours(1));
        let mut out = records;
        out.push(sig);
        out
    }

    /// `u.test.` and below: unsigned.
    fn child(m: &mut Message, name: &Name, qtype: RecordType) {
        let apex = n("u.test.");
        let soa = record(&apex, soa(1));
        if *name == apex && qtype == RecordType::SOA {
            m.add_answer(soa);
        } else if *name == apex && qtype == RecordType::NS {
            m.add_answer(record(&apex, RData::NS(NS(n("ns.invalid.")))));
        } else if *name == n("x.u.test.") && qtype == RecordType::A {
            m.add_answer(record(name, address(9)));
        } else {
            m.add_authority(soa);
        }
    }

    fn answer(&self, m: &mut Message, qn: &Name, qtype: RecordType) {
        let test = n("test.");
        let mut name = qn.to_lowercase();
        if name.is_root() {
            let root = Name::root();
            match qtype {
                RecordType::DNSKEY => {
                    let key = RData::DNSSEC(DNSSECRData::DNSKEY(self.root_key.clone()));
                    m.add_answers(self.by_root(vec![record(&root, key)]));
                }
                RecordType::NS => {
                    let ns = RData::NS(NS(n("ns.invalid.")));
                    m.add_answers(self.by_root(vec![record(&root, ns)]));
                }
                _ => {
                    m.add_authorities(self.by_root(vec![record(&root, soa(1))]));
                }
            }
            return;
        }
        if name == test && qtype == RecordType::DS {
            let records: Vec<Record> = self
                .keys
                .iter()
                .map(|(_, k)| {
                    let key = k.public_key();
                    let ds = DS::from_key(key, &test, DigestType::SHA256).unwrap();
                    record(&test, RData::DNSSEC(DNSSECRData::DS(ds)))
                })
                .collect();
            m.add_answers(self.by_root(records));
            return;
        }
        if name == test && qtype == RecordType::DNSKEY {
            m.add_answers(self.keys_set());
            return;
        }
        for _ in 0..8 {
            if n("u.test.").zone_of(&name) {
                if name == n("u.test.") && qtype == RecordType::DS {
                    self.add_soa(m);
                    Self::add_authority(m, self.denial(&name, false));
                } else {
                    Self::child(m, &name, qtype);
                }
                return;
            }
            let wildcard = n("w.test.").zone_of(&name) && name != n("w.test.");
            let owner = if wildcard {
                n("*.w.test.")
            } else {
                name.clone()
            };
            let Some(sets) = self.names.get(&owner) else {
                m.metadata.response_code = ResponseCode::NXDomain;
                self.add_soa(m);
                if self.shape.nsec3 {
                    Self::add_authority(m, self.denial(&test, false));
                }
                Self::add_authority(m, self.denial(&name, true));
                Self::add_authority(m, self.denial(&n("*.test."), true));
                return;
            };
            if qtype == RecordType::ANY {
                for (_, data) in sets {
                    m.add_answers(self.signed(vec![record(&name, data.clone())]));
                }
                return;
            }
            let asked = sets
                .iter()
                .find(|(t, _)| *t == qtype)
                .or_else(|| sets.iter().find(|(t, _)| *t == RecordType::CNAME));
            let Some((t, data)) = asked else {
                self.add_soa(m);
                Self::add_authority(m, self.denial(&name, false));
                return;
            };
            // Signed at the set's own owner, then renamed to the name a wildcard serves.
            let mut set = self.signed(vec![record(&owner, data.clone())]);
            for r in &mut set {
                if r.name == owner {
                    r.name = name.clone();
                }
            }
            let target = set.iter().find_map(|r| match &r.data {
                RData::CNAME(c) => Some(c.0.clone()),
                _ => None,
            });
            m.add_answers(set);
            if wildcard {
                Self::add_authority(m, self.denial(&name, true));
            }
            match target {
                Some(target) if *t != qtype => name = target,
                _ => return,
            }
        }
    }
}

/// The fake upstream and its task, which the caller ends.
async fn serve(z: Arc<Zones>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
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
            let mut m = Message::response(q.metadata.id, OpCode::Query);
            m.metadata.recursion_desired = true;
            m.metadata.recursion_available = true;
            m.add_query(question);
            z.answer(&mut m, &qn, qt);
            z.shape.forge.apply(&z, &mut m, &qn, qt);
            let mut edns = Edns::new();
            edns.set_dnssec_ok(true);
            edns.set_max_payload(4096);
            m.set_edns(edns);
            if let Ok(out) = m.to_vec() {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    (addr, task)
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

/// The served answer's verdict (`None`: no answer), its AD bit, and its rcode.
type Got = (Option<Verdict>, bool, u16);

/// One validated lookup of a fresh zone, validator and group.
async fn lookup(shape: Shape, name: &str, qtype: u16) -> Got {
    match served(shape, name, qtype, (true, true)).await {
        Some((v, m)) => (
            Some(v),
            m.as_ref().is_some_and(|m| m.metadata.authentic_data),
            m.map_or(0, |m| u16::from(m.metadata.response_code)),
        ),
        None => (None, false, 0),
    }
}

/// The verdict and the answer as served to a client that set DO and AD as `client` says (`None`:
/// no answer; an answer without bytes has no message).
async fn served(
    shape: Shape,
    name: &str,
    qtype: u16,
    client: (bool, bool),
) -> Option<(Verdict, Option<Message>)> {
    let zones = Arc::new(Zones::new(shape));
    let public = zones.root_key.public_key().public_bytes().to_vec();
    let (addr, server) = serve(Arc::clone(&zones)).await;
    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("root.key");
    std::fs::write(
        &anchors,
        format!(". 3600 IN DNSKEY 257 3 15 {}\n", base64(&public)),
    )
    .unwrap();
    let (endpoint, options) = if shape.recursive {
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
    let validator = Validator::new(&[], Arc::new(Stats::default()))
        .with_prefetch(true)
        .with_anchors_file(Some(anchors.to_str().unwrap()));
    let q = Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype,
        qclass: 1,
        dnssec_ok: true,
        checking_disabled: false,
        client_subnet: 0,
    };
    let r = validator
        .resolve(&group, q, DEFAULT_BUDGET, client.0, client.1)
        .await;
    assert!(validator.wait_prefetch_idle(Duration::from_secs(5)).await);
    server.abort();
    r.ok()
        .map(|v| (v.verdict, Message::from_vec(&v.bytes).ok()))
}

/// One question, what it is when nothing is wrong, and the sets its answer is made of.
struct Case {
    name: &'static str,
    qtype: u16,
    rcode: u16,
    verdict: Verdict,
    uses: &'static [RecordType],
}

const fn case(name: &'static str, qtype: u16, rcode: u16, uses: &'static [RecordType]) -> Case {
    Case {
        name,
        qtype,
        rcode,
        verdict: Verdict::Secure,
        uses,
    }
}

const NX: u16 = 3;

/// Answers, NODATA and NXDOMAIN, at a name and behind a CNAME, and a wildcard's.
fn cases() -> Vec<Case> {
    use RecordType::{A, CNAME, NSEC, SOA};
    vec![
        case("host.test", rtype::A, 0, &[A]),
        case("test", rtype::SOA, 0, &[SOA]),
        case("host.test", rtype::AAAA, 0, &[SOA, NSEC]),
        case("test", rtype::A, 0, &[SOA, NSEC]),
        case("nope.test", rtype::A, NX, &[SOA, NSEC]),
        case("www.test", rtype::CNAME, 0, &[CNAME]),
        case("alias.test", rtype::A, 0, &[CNAME, A]),
        case("www.test", rtype::A, 0, &[CNAME, SOA, NSEC]),
        case("alias.test", rtype::AAAA, 0, &[CNAME, SOA, NSEC]),
        case("dangling.test", rtype::A, NX, &[CNAME, SOA, NSEC]),
        case("any.w.test", rtype::A, 0, &[A, NSEC]),
        case("wild.test", rtype::A, 0, &[CNAME, A, NSEC]),
        // Into the unsigned zone: the address is insecure, which takes the signed proof that
        // `u.test.` has no DS; an answer without one doesn't reach its question (ADR-195).
        Case {
            verdict: Verdict::Insecure,
            ..case("into.test", rtype::A, 0, &[CNAME, NSEC])
        },
        Case {
            verdict: Verdict::Indeterminate,
            ..case("into.test", rtype::AAAA, 0, &[CNAME])
        },
    ]
}

/// A wildcard's answer through `recursive://` isn't covered here: the recursor doesn't hand on
/// its proof yet (T67.1).
fn asked(shape: Shape, c: &Case) -> bool {
    !(shape.recursive && matches!(c.name, "any.w.test" | "wild.test"))
}

fn sound(c: &Case) -> Got {
    (Some(c.verdict), c.verdict == Verdict::Secure, c.rcode)
}

/// Asks every case of every shape; each answer is what [`sound`] says.
async fn all_sound(shapes: Vec<Shape>) {
    let mut wrong = Vec::new();
    for shape in shapes {
        for c in cases().iter().filter(|c| asked(shape, c)) {
            let got = lookup(shape, c.name, c.qtype).await;
            let want = sound(c);
            if got != want {
                wrong.push(format!(
                    "{shape:?} {} {}: got {got:?}, want {want:?}",
                    c.name, c.qtype
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// REQ: DNS-011 (ADR-334) — with three signatures on every set of `test.`, two of them unused, the
/// answers are what they are with one: secure with AD (a CNAME to a name without the type, evd.nl's
/// shape, included), and insecure where the chain ends in the unsigned zone.
#[tokio::test]
async fn dns_011_multisig_answers_are_secure() {
    all_sound(
        transports()
            .flat_map(|s| [Shape { keys: 1, ..s }, s])
            .collect(),
    )
    .await;
}

/// REQ: DNS-011 (RFC 6840 §5.4 and §5.11; ADR-334) — one signature that verifies is enough: beside
/// ones that don't, by its own keys or by another, wherever it stands.
#[tokio::test]
async fn dns_011_multisig_one_verified_signature_is_enough() {
    all_sound(
        transports()
            .flat_map(|s| {
                [Sigs::FirstBroken, Sigs::LastOnly, Sigs::UnknownFirst]
                    .map(|sigs| Shape { sigs, ..s })
            })
            .collect(),
    )
    .await;
}

/// REQ: DNS-011 (ADR-334) — a set with no verified signature, or changed or added data under good ones,
/// makes every answer that needs it bogus, with three signatures as with one; the other answers
/// stay as they are. For a denial behind a CNAME, whose verdict ADR-195 decides, this checks only
/// that it is never secure and has no AD.
#[tokio::test]
async fn dns_011_multisig_unproven_sets_stay_bogus() {
    let hows = [
        Sigs::Broken,
        Sigs::UnknownOnly,
        Sigs::Expired,
        Sigs::Stripped,
        Sigs::Changed,
        Sigs::Added,
    ];
    let which = [Sets::Every, Sets::Aliases, Sets::Addresses, Sets::Denials];
    let mut shapes = Vec::new();
    for transport in transports() {
        for sigs in hows {
            for sets in which {
                let shape = Shape {
                    sigs,
                    sets,
                    ..transport
                };
                shapes.extend([Shape { keys: 1, ..shape }, shape]);
            }
        }
    }
    let mut wrong = Vec::new();
    for shape in shapes {
        for c in cases().iter().filter(|c| asked(shape, c)) {
            let got = lookup(shape, c.name, c.qtype).await;
            let hit = c.uses.iter().any(|t| shape.sets.holds(*t));
            let behind_cname = shape.sets == Sets::Denials
                && c.uses.contains(&RecordType::CNAME)
                && c.uses.contains(&RecordType::SOA);
            let ok = if behind_cname {
                got.0 != Some(Verdict::Secure) && !got.1
            } else if hit {
                (got.0, got.1) == (Some(Verdict::Bogus), false)
            } else {
                got == sound(c)
            };
            if !ok {
                wrong.push(format!(
                    "{shape:?} {} {}: uses a broken set: {hit}, got {got:?}",
                    c.name, c.qtype
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// REQ: DNS-011 (ADR-334) — a signature of a record set that isn't there, by type or by owner,
/// isn't left out: no answer that carries one is secure or has AD.
#[tokio::test]
async fn dns_011_multisig_a_signature_of_no_record_set_gets_no_ad() {
    let mut wrong = Vec::new();
    for transport in transports().filter(|s| !s.recursive) {
        for sigs in [Sigs::OfAbsentType, Sigs::OfAbsentOwner] {
            let shape = Shape { sigs, ..transport };
            for c in &cases() {
                let got = lookup(shape, c.name, c.qtype).await;
                if got.1 || got.0 == Some(Verdict::Secure) {
                    wrong.push(format!("{shape:?} {} {}: got {got:?}", c.name, c.qtype));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
