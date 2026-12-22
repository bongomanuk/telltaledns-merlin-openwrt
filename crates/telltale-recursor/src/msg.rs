//! Reading authoritative responses and writing the final one (REQ: DNS-012).
//!
//! Records are copied out of each server's response with their names (and the names inside
//! RFC 1035 RDATA: CNAME, NS, PTR, MX, SOA, plus DNAME and SRV) written uncompressed, so
//! records from several servers can go into one message.

use telltale_proto::{
    HEADER_LEN, Header, NameBuf, Section, rcode, read_name, read_name_uncompressed, records, rtype,
    summarize,
};

/// One resource record, names uncompressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rr {
    pub name: NameBuf,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Rr {
    /// The name in a CNAME, DNAME, or NS record's RDATA.
    pub fn target(&self) -> Option<NameBuf> {
        if !matches!(self.rtype, rtype::CNAME | rtype::DNAME | rtype::NS) {
            return None;
        }
        let mut n = NameBuf::default();
        read_name(&self.rdata, 0, &mut n).ok()?;
        Some(n)
    }

    /// The address in an A or AAAA record.
    pub fn addr(&self) -> Option<std::net::IpAddr> {
        match (self.rtype, self.rdata.len()) {
            (rtype::A, 4) => {
                let b: [u8; 4] = self.rdata[..4].try_into().ok()?;
                Some(std::net::IpAddr::from(b))
            }
            (rtype::AAAA, 16) => {
                let b: [u8; 16] = self.rdata[..16].try_into().ok()?;
                Some(std::net::IpAddr::from(b))
            }
            _ => None,
        }
    }

    /// The type an RRSIG covers.
    pub fn covered(&self) -> Option<u16> {
        (self.rtype == rtype::RRSIG && self.rdata.len() >= 2)
            .then(|| u16::from_be_bytes([self.rdata[0], self.rdata[1]]))
    }

    /// An RRSIG's labels field (RFC 4034 section 3.1.3): the owner's label count, without a
    /// leading `*`, when the record set was signed.
    fn rrsig_labels(&self) -> Option<usize> {
        (self.rtype == rtype::RRSIG)
            .then(|| self.rdata.get(3).copied().map(usize::from))
            .flatten()
    }

    /// An RRSIG's signer name (never compressed, RFC 4034 section 3.1.7), lowercased.
    fn rrsig_signer(&self) -> Option<NameBuf> {
        if self.rtype != rtype::RRSIG {
            return None;
        }
        let mut n = NameBuf::default();
        read_name_uncompressed(&self.rdata, RRSIG_FIXED, &mut n).ok()?;
        Some(n)
    }

    /// Whether this is an RRSIG made for a wildcard's record set: its labels field is below the
    /// owner's label count (a leading `*` doesn't count, RFC 4035 section 5.3.2), so the owner
    /// was made from a wildcard (RFC 4592) and the answer needs the proof that the name itself
    /// doesn't exist (RFC 4035 section 5.3.4, RFC 5155 section 8.8).
    fn is_wildcard_signature(&self) -> bool {
        let Some(labels) = self.rrsig_labels() else {
            return false;
        };
        let literal_star = self.name.as_wire().starts_with(&[1, b'*']);
        let owner = self
            .name
            .label_count()
            .saturating_sub(usize::from(literal_star));
        labels < owner
    }
}

/// The fixed part of RRSIG RDATA: type covered, algorithm, labels, original TTL, expiration,
/// inception, key tag (RFC 4034 section 3.1); the signer's name follows.
const RRSIG_FIXED: usize = 18;

/// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — the most proof records kept from one server's answer.
/// A wildcard's proof is one or two NSEC or NSEC3 records and their signatures; more is a server
/// sending what it shouldn't, and what is left out makes the answer fail the validator's check
/// (bogus), not pass it. Counted in records: a signature is one, so a rollover that signs each of
/// three NSEC3 records twice (nine records) loses one signature.
pub const MAX_PROOF_PER_ANSWER: usize = 8;

/// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — the most proof records kept for one client question,
/// over all the answers of a CNAME chain.
pub const MAX_PROOF: usize = 32;

/// The signatures over proof records looked at in one answer; more are not read.
const MAX_PROOF_SIGNATURES: usize = 32;

/// The signers of wildcard signatures looked at in one answer.
const MAX_SIGNERS: usize = 4;

/// Appends `name` (possibly compressed in `msg` at `pos`) uncompressed to `out`.
fn copy_name(msg: &[u8], pos: usize, out: &mut Vec<u8>) -> Option<usize> {
    let mut n = NameBuf::default();
    let end = read_name(msg, pos, &mut n).ok()?;
    out.extend_from_slice(n.as_wire());
    Some(end)
}

/// The RDATA at `off..off + len`, with compressed names expanded.
fn rdata(msg: &[u8], rt: u16, off: usize, len: usize) -> Option<Vec<u8>> {
    let raw = msg.get(off..off + len)?;
    let mut out = Vec::with_capacity(len + 16);
    match rt {
        rtype::CNAME | rtype::NS | rtype::PTR | rtype::DNAME => {
            copy_name(msg, off, &mut out)?;
        }
        rtype::MX => {
            out.extend_from_slice(raw.get(..2)?);
            copy_name(msg, off + 2, &mut out)?;
        }
        rtype::SRV => {
            out.extend_from_slice(raw.get(..6)?);
            copy_name(msg, off + 6, &mut out)?;
        }
        rtype::SOA => {
            let p = copy_name(msg, off, &mut out)?;
            let p = copy_name(msg, p, &mut out)?;
            out.extend_from_slice(msg.get(p..p + 20)?);
        }
        _ => out.extend_from_slice(raw),
    }
    Some(out)
}

/// A parsed response: its RCODE, AA bit, and sections.
#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub rcode: u16,
    pub aa: bool,
    pub answer: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

/// Parses `msg` (framing already checked by the network layer).
pub fn parse(msg: &[u8]) -> Option<Parsed> {
    let s = summarize(msg).ok()?;
    let mut p = Parsed {
        rcode: s.rcode,
        aa: s.header.flags.aa(),
        ..Parsed::default()
    };
    for r in records(msg).ok()?.flatten() {
        if r.is_opt() {
            continue;
        }
        let mut name = NameBuf::default();
        read_name(msg, r.name_off, &mut name).ok()?;
        let rr = Rr {
            name,
            rtype: r.rtype,
            class: r.rclass,
            ttl: r.ttl,
            rdata: rdata(msg, r.rtype, r.rdata_off, usize::from(r.rdlen))?,
        };
        match r.section {
            Section::Answer => p.answer.push(rr),
            Section::Authority => p.authority.push(rr),
            Section::Additional => p.additional.push(rr),
        }
    }
    Some(p)
}

/// What an authoritative server's response means for a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Records for the name (the CNAME chain from it and the final `RRset` with signatures);
    /// `next` is a CNAME target the response didn't answer, to resolve from scratch. `proof`
    /// (REQ: DNS-011, DNS-012, UPS-012; ADR-312): when `records` hold a record set made from a
    /// wildcard and the query had DO set, the zone's NSEC or NSEC3 records that prove the name
    /// itself doesn't exist, and their signatures; otherwise empty.
    Answer {
        records: Vec<Rr>,
        next: Option<NameBuf>,
        proof: Vec<Rr>,
    },
    /// The name exists without that type (authority: SOA, NSEC*, signatures).
    NoData { chain: Vec<Rr>, authority: Vec<Rr> },
    /// The name doesn't exist.
    NxDomain { chain: Vec<Rr>, authority: Vec<Rr> },
    /// A delegation to `child`'s servers (names, and glue the referring zone may vouch for).
    Referral {
        child: NameBuf,
        ns: Vec<NameBuf>,
        glue: Vec<(NameBuf, std::net::IpAddr)>,
        ttl: u32,
        /// The DS set (and its signatures) for a signed delegation, when DO was set.
        ds: Vec<Rr>,
    },
    /// Not usable from this server (lame, refused, out of bailiwick, garbled): ask another.
    Lame,
}

/// The CNAME chain from `qname` in `answer`, the final `RRset` of `qtype` (plus covering
/// signatures), and the unanswered target if the chain leaves the response.
fn chain(answer: &[Rr], qname: &NameBuf, qtype: u16, zone: &NameBuf) -> (Vec<Rr>, NameBuf, bool) {
    let mut out = Vec::new();
    let mut at = *qname;
    let mut done = false;
    for _ in 0..16 {
        // In bailiwick only: the server speaks for `zone` and below.
        if !at.is_subdomain_of(zone) {
            break;
        }
        let finals: Vec<&Rr> = answer
            .iter()
            .filter(|r| r.name == at && (r.rtype == qtype || r.covered() == Some(qtype)))
            .collect();
        if finals.iter().any(|r| r.rtype == qtype) && qtype != rtype::CNAME {
            out.extend(finals.into_iter().cloned());
            done = true;
            break;
        }
        // DNAMEs that rewrite this name come along with the synthesized CNAME.
        let dnames: Vec<Rr> = answer
            .iter()
            .filter(|r| {
                (r.rtype == rtype::DNAME || r.covered() == Some(rtype::DNAME))
                    && at.is_subdomain_of(&r.name)
                    && at != r.name
                    && !out.contains(r)
            })
            .cloned()
            .collect();
        out.extend(dnames);
        let Some(c) = answer
            .iter()
            .find(|r| r.name == at && r.rtype == rtype::CNAME)
        else {
            break;
        };
        out.extend(
            answer
                .iter()
                .filter(|r| {
                    r.name == at && (r.rtype == rtype::CNAME || r.covered() == Some(rtype::CNAME))
                })
                .cloned(),
        );
        if qtype == rtype::CNAME {
            done = true;
            break;
        }
        match c.target() {
            Some(t) => at = t,
            None => break,
        }
    }
    (out, at, done)
}

/// Negative-answer evidence: SOA, NSEC, NSEC3, and their signatures.
fn negative(authority: &[Rr], zone: &NameBuf) -> Vec<Rr> {
    authority
        .iter()
        .filter(|r| {
            r.name.is_subdomain_of(zone)
                && (matches!(r.rtype, rtype::SOA | rtype::NSEC | rtype::NSEC3)
                    || matches!(r.covered(), Some(rtype::SOA | rtype::NSEC | rtype::NSEC3)))
        })
        .cloned()
        .collect()
}

/// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — the proof that goes with a wildcard-made answer.
///
/// A signature whose labels field is below its owner's label count (RFC 4035 section 5.3.2) says
/// the record set was made from a wildcard; the validator then needs the NSEC or NSEC3 record in
/// the answer's authority section that shows the name itself doesn't exist (RFC 4035 section 5.3.4,
/// RFC 5155 section 8.8), and refuses the answer without it. Returns those records and their
/// signatures from `authority`, or nothing when no record of `records` was made from a wildcard.
///
/// What is kept is only what that check reads, so that an answer which validates today still does:
/// an NSEC3 record owned directly below the signer of a wildcard signature, an NSEC record owned at
/// or below it, and the signatures over those made by that signer, which each kept record needs.
/// No SOA, no NS, nothing of another zone or outside the answering server's `zone`. A record is
/// kept with its own signatures, and when the cap of [`MAX_PROOF_PER_ANSWER`] cuts, with at least
/// one of them or not at all. Nothing is trusted: the validator verifies every record kept, so
/// this can add records to an answer but never make a bogus one secure.
fn wildcard_proof(authority: &[Rr], records: &[Rr], zone: &NameBuf) -> Vec<Rr> {
    // The signer of a signature is the zone of the record set, so a name above or at its owner.
    let signers: Vec<NameBuf> = records
        .iter()
        .filter(|r| r.is_wildcard_signature())
        .filter_map(|r| r.rrsig_signer().filter(|s| r.name.is_subdomain_of(s)))
        .take(MAX_SIGNERS)
        .collect();
    if signers.is_empty() {
        return Vec::new();
    }
    // The signatures, in the authority section, over an NSEC or NSEC3 record of a signer's zone.
    let signatures: Vec<usize> = authority
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            let Some(signer) = r.rrsig_signer() else {
                return false;
            };
            // In bailiwick: the server speaks for `zone` and below.
            r.name.is_subdomain_of(zone)
                && signers.contains(&signer)
                && match r.covered() {
                    Some(rtype::NSEC3) => {
                        r.name.label_count() == signer.label_count() + 1
                            && r.name.is_subdomain_of(&signer)
                    }
                    Some(rtype::NSEC) => r.name.is_subdomain_of(&signer),
                    _ => false,
                }
        })
        .map(|(i, _)| i)
        .take(MAX_PROOF_SIGNATURES)
        .collect();
    // Each NSEC or NSEC3 record set (the records of one owner and type) that has a signature
    // among `signatures`, with those signatures: (first record, all records, signatures).
    let mut sets: Vec<(&Rr, Vec<&Rr>, Vec<&Rr>)> = Vec::new();
    for r in authority
        .iter()
        .filter(|r| matches!(r.rtype, rtype::NSEC | rtype::NSEC3))
    {
        if sets
            .iter()
            .any(|(head, _, _)| head.name == r.name && head.rtype == r.rtype)
        {
            continue;
        }
        let sigs: Vec<&Rr> = signatures
            .iter()
            .map(|&i| &authority[i])
            .filter(|s| s.name == r.name && s.covered() == Some(r.rtype))
            .collect();
        if sigs.is_empty() {
            continue; // unsigned: not passed on
        }
        let records = authority
            .iter()
            .filter(|x| x.name == r.name && x.rtype == r.rtype)
            .collect();
        sets.push((r, records, sigs));
    }
    // When the cap cuts, a record is kept with a signature of its own or not at all: first each
    // set with its first signature, in the order of the section, then more signatures while
    // there is room (ADR-312).
    let mut room = MAX_PROOF_PER_ANSWER;
    let mut kept: Vec<(usize, usize)> = Vec::new(); // (set, signatures kept)
    for (k, (_, records, _)) in sets.iter().enumerate() {
        let need = records.len() + 1;
        if need <= room {
            room -= need;
            kept.push((k, 1));
        }
    }
    for (k, n) in &mut kept {
        let spare = sets[*k].2.len().saturating_sub(1).min(room);
        *n += spare;
        room -= spare;
    }
    kept.iter()
        .flat_map(|&(k, n)| sets[k].1.iter().chain(sets[k].2.iter().take(n)))
        .map(|r| (*r).clone())
        .collect()
}

/// [`wildcard_proof`] for a query with DO set; nothing otherwise.
fn proof_of(p: &Parsed, records: &[Rr], zone: &NameBuf, dnssec_ok: bool) -> Vec<Rr> {
    if dnssec_ok {
        wildcard_proof(&p.authority, records, zone)
    } else {
        Vec::new()
    }
}

/// Classifies `p`, the answer of a server for `zone` to `qname`/`qtype`; `dnssec_ok` is whether
/// the question carried DO (the proof of a wildcard's answer is kept only then).
pub fn classify(
    p: &Parsed,
    qname: &NameBuf,
    qtype: u16,
    zone: &NameBuf,
    dnssec_ok: bool,
) -> Outcome {
    if p.rcode != rcode::NOERROR && p.rcode != rcode::NXDOMAIN {
        return Outcome::Lame;
    }
    let (records, last, done) = chain(&p.answer, qname, qtype, zone);
    if p.rcode == rcode::NXDOMAIN {
        return Outcome::NxDomain {
            chain: records,
            authority: negative(&p.authority, zone),
        };
    }
    if done {
        let proof = proof_of(p, &records, zone, dnssec_ok);
        return Outcome::Answer {
            records,
            next: None,
            proof,
        };
    }
    if !records.is_empty() {
        // The chain went on to `last`, which this response doesn't answer.
        return if last.is_subdomain_of(zone)
            && p.aa
            && p.authority.iter().any(|r| r.rtype == rtype::SOA)
        {
            Outcome::NoData {
                chain: records,
                authority: negative(&p.authority, zone),
            }
        } else {
            let proof = proof_of(p, &records, zone, dnssec_ok);
            Outcome::Answer {
                records,
                next: Some(last),
                proof,
            }
        };
    }
    // A referral: NS for a zone strictly below `zone` that contains the name.
    let ns: Vec<&Rr> = p
        .authority
        .iter()
        .filter(|r| r.rtype == rtype::NS)
        .collect();
    if !p.aa
        && let Some(first) = ns.first()
    {
        let child = first.name;
        let ok = child != *zone && child.is_subdomain_of(zone) && qname.is_subdomain_of(&child);
        if !ok {
            return Outcome::Lame; // upward or sideways: not this server's to give
        }
        let names: Vec<NameBuf> = ns
            .iter()
            .filter(|r| r.name == child)
            .filter_map(|r| r.target())
            .collect();
        // Glue only for server names the referring zone is authoritative for.
        let glue = p
            .additional
            .iter()
            .filter(|r| names.contains(&r.name) && r.name.is_subdomain_of(zone))
            .filter_map(|r| r.addr().map(|a| (r.name, a)))
            .collect();
        let ttl = ns.iter().map(|r| r.ttl).min().unwrap_or(3600);
        let ds = p
            .authority
            .iter()
            .filter(|r| r.name == child && (r.rtype == rtype::DS || r.covered() == Some(rtype::DS)))
            .cloned()
            .collect();
        return Outcome::Referral {
            child,
            ns: names,
            glue,
            ttl,
            ds,
        };
    }
    if p.aa || p.authority.iter().any(|r| r.rtype == rtype::SOA) {
        return Outcome::NoData {
            chain: Vec::new(),
            authority: negative(&p.authority, zone),
        };
    }
    Outcome::Lame
}

/// The response to the client's `query`: its ID and question, RA set, `rc`, the records,
/// and an OPT record when the query had one.
pub fn encode(query: &[u8], rc: u16, answer: &[Rr], authority: &[Rr]) -> Option<Vec<u8>> {
    let qh = Header::parse(query)?;
    // The question as asked (name, type, class), and whether it carried OPT.
    let mut pos = HEADER_LEN;
    let mut name = NameBuf::default();
    let end = telltale_proto::read_name_uncompressed(query, pos, &mut name).ok()?;
    let qend = end + 4;
    let question = query.get(pos..qend)?;
    pos = qend;
    let (mut opt, mut dnssec_ok) = (false, false);
    if qh.arcount > 0
        && query.get(pos) == Some(&0)
        && query.get(pos + 1..pos + 3) == Some(&rtype::OPT.to_be_bytes())
    {
        opt = true;
        dnssec_ok = query.get(pos + 7).is_some_and(|b| b & 0x80 != 0);
    }
    let rd = qh.flags.rd();
    let mut flags: u16 = 0x8000 | 0x0080 | (rc & 0x0f); // QR, RA, RCODE
    if rd {
        flags |= 0x0100;
    }
    if qh.flags.cd() {
        flags |= 0x0010;
    }
    let count = |n: usize| u16::try_from(n).ok();
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&qh.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&count(answer.len())?.to_be_bytes());
    out.extend_from_slice(&count(authority.len())?.to_be_bytes());
    out.extend_from_slice(&u16::from(opt).to_be_bytes());
    out.extend_from_slice(question);
    for r in answer.iter().chain(authority) {
        out.extend_from_slice(r.name.as_wire());
        out.extend_from_slice(&r.rtype.to_be_bytes());
        out.extend_from_slice(&r.class.to_be_bytes());
        out.extend_from_slice(&r.ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(r.rdata.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&r.rdata);
    }
    if opt {
        out.push(0);
        out.extend_from_slice(&rtype::OPT.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(if dnssec_ok { 0x8000u16 } else { 0 }).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> NameBuf {
        NameBuf::from_presentation(s).unwrap()
    }

    fn rr(owner: &str, t: u16, rdata: Vec<u8>) -> Rr {
        Rr {
            name: n(owner),
            rtype: t,
            class: 1,
            ttl: 300,
            rdata,
        }
    }

    fn rrsig(owner: &str, covered: u16, labels: u8, signer: &str) -> Rr {
        let mut d = covered.to_be_bytes().to_vec();
        d.extend([15, labels]);
        d.extend([0; 14]);
        d.extend(n(signer).as_wire());
        d.extend([1; 4]);
        rr(owner, rtype::RRSIG, d)
    }

    /// An answer for `owner` A with a signature of `labels` labels, and a signed NSEC3 record of
    /// `example.com` in the authority section.
    fn answer(owner: &str, labels: u8) -> Parsed {
        Parsed {
            rcode: rcode::NOERROR,
            aa: true,
            answer: vec![
                rr(owner, rtype::A, vec![10, 0, 0, 1]),
                rrsig(owner, rtype::A, labels, "example.com"),
            ],
            authority: vec![
                rr("abc.example.com", rtype::NSEC3, vec![1]),
                rrsig("abc.example.com", rtype::NSEC3, 3, "example.com"),
            ],
            additional: Vec::new(),
        }
    }

    fn none() -> Vec<Rr> {
        Vec::new()
    }

    fn proof_in(p: &Parsed, qname: &str, zone: &NameBuf, dnssec_ok: bool) -> Vec<Rr> {
        match classify(p, &n(qname), rtype::A, zone, dnssec_ok) {
            Outcome::Answer { proof, .. } => proof,
            o => panic!("not an answer: {o:?}"),
        }
    }

    fn proof(p: &Parsed, qname: &str, dnssec_ok: bool) -> Vec<Rr> {
        proof_in(p, qname, &n("example.com"), dnssec_ok)
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312, RFC 4035 section 5.3.2) — a signature's labels
    /// field is the owner's label count without a leading `*`: three labels (or a literal
    /// wildcard owner of three labels with a field of two) is not a wildcard's answer; two for
    /// three labels is.
    #[test]
    fn dns_012_wildcard_signature_counts_labels_without_a_leading_star() {
        let wild = answer("www.example.com", 2);
        assert_eq!(proof(&wild, "www.example.com", true).len(), 2);
        assert_eq!(proof(&wild, "www.example.com", false), none(), "no DO");
        let own = answer("www.example.com", 3);
        assert_eq!(proof(&own, "www.example.com", true), none());
        let literal = answer("*.example.com", 2);
        assert_eq!(
            proof(&literal, "*.example.com", true),
            none(),
            "the wildcard's own record set, queried by its name"
        );
        // Two labels below the wildcard's parent: an expansion too.
        let deeper = answer("a.b.example.com", 2);
        assert_eq!(proof(&deeper, "a.b.example.com", true).len(), 2);
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — the proof is kept only in the answering server's
    /// bailiwick, and only for a signer that is the owner's own zone (a name at or above it).
    #[test]
    fn dns_012_wildcard_proof_stays_in_bailiwick_and_with_the_owners_zone() {
        // The signer is above the zone this server answers for: the NSEC3 record is outside it.
        let p = answer("www.sub.example.com", 3);
        let name = "www.sub.example.com";
        assert_eq!(proof_in(&p, name, &n("sub.example.com"), true), none());
        assert_eq!(
            proof_in(&p, name, &n("example.com"), true).len(),
            2,
            "the same proof, in bailiwick"
        );
        // A signer that is not above the owner is no zone of it: nothing is kept.
        let mut other = answer("www.example.com", 2);
        other.answer[1] = rrsig("www.example.com", rtype::A, 2, "other.org");
        other.authority = vec![
            rr("abc.other.org", rtype::NSEC3, vec![1]),
            rrsig("abc.other.org", rtype::NSEC3, 3, "other.org"),
        ];
        let root = NameBuf::default();
        assert_eq!(proof_in(&other, "www.example.com", &root, true), none());
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — a signature that is damaged (too short to hold a
    /// signer, or a signer name that doesn't parse) is no reason to keep anything.
    #[test]
    fn dns_012_damaged_signature_keeps_no_proof() {
        let mut p = answer("www.example.com", 2);
        p.answer[1].rdata.truncate(10);
        assert_eq!(proof(&p, "www.example.com", true), none());
        let mut p = answer("www.example.com", 2);
        let len = p.answer[1].rdata.len();
        p.answer[1].rdata.truncate(len - 5);
        p.answer[1].rdata.extend([0xc0, 0x00]);
        assert_eq!(proof(&p, "www.example.com", true), none());
    }

    /// `owner`'s signature over its record set of type `covered`, made with algorithm `alg` (a
    /// zone in the middle of an algorithm rollover signs with two).
    fn rrsig_alg(owner: &str, covered: u16, alg: u8) -> Rr {
        let mut r = rrsig(owner, covered, 3, "example.com");
        r.rdata[2] = alg;
        r
    }

    /// The three NSEC3 owners of a closest-encloser proof, as direct children of `example.com`.
    const HASHES: [&str; 3] = ["h1.example.com", "h2.example.com", "h3.example.com"];

    /// For each NSEC3 record in `proof`, how many signatures over it are there too.
    fn signatures_per_nsec3(proof: &[Rr]) -> Vec<usize> {
        proof
            .iter()
            .filter(|r| r.rtype == rtype::NSEC3)
            .map(|nsec| {
                proof
                    .iter()
                    .filter(|s| s.name == nsec.name && s.covered() == Some(rtype::NSEC3))
                    .count()
            })
            .collect()
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — when the cap of eight cuts a proof (three NSEC3
    /// records, each signed with two algorithms during a rollover: nine records), what is kept is
    /// each NSEC3 record with at least one of its own signatures, not whatever comes first in the
    /// section: here a server sends the signatures first and the records last, and the third record
    /// must not be the one that is lost.
    #[test]
    fn dns_012_wildcard_proof_cap_keeps_each_record_with_a_signature_of_its_own() {
        let mut p = answer("www.example.com", 2);
        p.authority = HASHES
            .iter()
            .flat_map(|h| {
                [
                    rrsig_alg(h, rtype::NSEC3, 13),
                    rrsig_alg(h, rtype::NSEC3, 15),
                ]
            })
            .collect();
        p.authority
            .extend(HASHES.iter().map(|h| rr(h, rtype::NSEC3, vec![1])));
        let kept = proof(&p, "www.example.com", true);
        assert_eq!(kept.len(), 8, "{kept:?}");
        let found = signatures_per_nsec3(&kept);
        assert_eq!(found.len(), 3, "all three NSEC3 records: {kept:?}");
        assert!(
            found.iter().all(|&sigs| sigs >= 1),
            "each with a signature: {kept:?}"
        );
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — the same cut, with the records first and then
    /// their signatures (the usual order): eight records, all three NSEC3 records, each with a
    /// signature of its own (the last signature is the one that goes).
    #[test]
    fn dns_012_wildcard_proof_cap_cuts_the_spare_signature_not_a_record() {
        let mut p = answer("www.example.com", 2);
        p.authority = HASHES
            .iter()
            .map(|h| rr(h, rtype::NSEC3, vec![1]))
            .collect();
        p.authority.extend(HASHES.iter().flat_map(|h| {
            [
                rrsig_alg(h, rtype::NSEC3, 13),
                rrsig_alg(h, rtype::NSEC3, 15),
            ]
        }));
        let kept = proof(&p, "www.example.com", true);
        assert_eq!(kept.len(), 8, "{kept:?}");
        let found = signatures_per_nsec3(&kept);
        assert_eq!(found.len(), 3, "{kept:?}");
        assert!(found.iter().all(|&sigs| sigs >= 1), "{kept:?}");
        assert_eq!(
            found.iter().sum::<usize>(),
            5,
            "three records, five of the six signatures: {kept:?}"
        );
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — only the first four signers of the wildcard
    /// signatures of an answer are looked at: the proof signed by the fifth is not kept (a
    /// legitimate answer has one signer, or two while a zone's keys roll over).
    #[test]
    fn dns_012_wildcard_proof_looks_at_four_signers_only() {
        let owner = "a.b.c.d.example.com";
        let signers = [
            owner,
            "b.c.d.example.com",
            "c.d.example.com",
            "d.example.com",
            "example.com",
        ];
        let mut p = answer(owner, 2);
        p.answer = vec![rr(owner, rtype::A, vec![10, 0, 0, 1])];
        p.answer
            .extend(signers.iter().map(|s| rrsig(owner, rtype::A, 2, s)));
        // A proof signed by the fourth signer (a direct child of it), and one by the fifth.
        p.authority = vec![
            rr("h.d.example.com", rtype::NSEC3, vec![1]),
            rrsig("h.d.example.com", rtype::NSEC3, 3, "d.example.com"),
            rr("h.example.com", rtype::NSEC3, vec![1]),
            rrsig("h.example.com", rtype::NSEC3, 3, "example.com"),
        ];
        let kept = proof(&p, owner, true);
        assert_eq!(
            kept.iter().map(|r| r.name).collect::<Vec<_>>(),
            vec![n("h.d.example.com"); 2],
            "{kept:?}"
        );
    }

    /// REQ: DNS-011, DNS-012, UPS-012 (ADR-312) — only the first 32 signatures of the authority
    /// section that could belong to a proof are read: an NSEC3 record whose signature comes after
    /// thirty-two others is unsigned as far as the recursor goes, and is left out; the same record
    /// with its signature at the front is kept.
    #[test]
    fn dns_012_wildcard_proof_reads_at_most_32_signatures() {
        let others = || {
            (0..MAX_PROOF_SIGNATURES)
                .map(|i| rrsig(&format!("o{i}.example.com"), rtype::NSEC3, 3, "example.com"))
        };
        let late = [
            rr("late.example.com", rtype::NSEC3, vec![1]),
            rrsig("late.example.com", rtype::NSEC3, 3, "example.com"),
        ];
        let mut p = answer("www.example.com", 2);
        p.authority = others().chain(late.clone()).collect();
        assert_eq!(proof(&p, "www.example.com", true), none());
        p.authority = late.into_iter().chain(others()).collect();
        let kept = proof(&p, "www.example.com", true);
        assert_eq!(kept.len(), 2, "{kept:?}");
    }
}
