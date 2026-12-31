//! A local CNAME whose target is not local data is resolved like any name, and the chain and the
//! target's records answer (REQ: DNS-010, DNS-018, FLT-007, FLT-014, ADR-293, GitHub issue #231).
//!
//! Local data (a `[[record]]`, a hosts file, a zone's records) answers a CNAME with the chain it
//! holds. When the chain ends at a name that this data does not hold, [`Pipeline::local_chase`]
//! (the only new work on the query path, reached from `handle_sync` through [`Hit::External`])
//! does what a direct query for that name would meet, from local data on: other local data and
//! the zones the client sees first, then the client's block-everything schedule and the group's
//! blocks for the target, then the routes, upstream group, cache and coalescing of
//! `Pipeline::resolve_stage`. The answer is the chain followed by the target's records. A query
//! that does not end this way pays nothing for any of it.

use telltale_policy::MAX_CHASE;
use telltale_proto::{class, first_ede, header, read_name, read_name_uncompressed};

#[allow(clippy::wildcard_imports)] // the pipeline's own names, as its test modules use them
use super::*;

/// Bytes of the chain's answer records kept: eight CNAMEs of ordinary names, with room to spare.
const CHAIN_BYTES: usize = 1536;
/// Bytes of the authority records kept (the SOA of the last local source).
const AUTH_BYTES: usize = 384;
/// The room for the data of one record whose names are written out (an SOA is the longest).
pub(super) const RDATA_BYTES: usize = 560;
/// The room for the target's answer when the client asks over UDP. A cached answer that does not
/// fit comes back truncated (the client asks again over a stream); the other transports get a
/// buffer of the largest message instead.
const INNER_BYTES: usize = 4096;

/// Wire-form records of one section: each owned by a full name or by a pointer to the question
/// name, with its data written out in full, so they can be copied into any message that has the
/// same question.
struct Rrs<const N: usize> {
    buf: [u8; N],
    len: usize,
    count: u16,
}

impl<const N: usize> Rrs<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
            count: 0,
        }
    }

    fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    fn clear(&mut self) {
        self.len = 0;
        self.count = 0;
    }

    /// Adds a record of class IN. `owner`: `None` is the question name.
    fn push(&mut self, owner: Option<&NameBuf>, rt: u16, ttl: u32, rdata: &[u8]) -> Option<()> {
        let name: &[u8] = match owner {
            Some(n) => n.as_wire(),
            None => &[0xC0, 0x0C],
        };
        let rdlen = u16::try_from(rdata.len()).ok()?;
        let mut at = self.len;
        let (t, c, l, d) = (
            rt.to_be_bytes(),
            class::IN.to_be_bytes(),
            ttl.to_be_bytes(),
            rdlen.to_be_bytes(),
        );
        for part in [name, &t[..], &c[..], &l[..], &d[..], rdata] {
            self.buf
                .get_mut(at..at.checked_add(part.len())?)?
                .copy_from_slice(part);
            at += part.len();
        }
        self.len = at;
        self.count = self.count.checked_add(1)?;
        Some(())
    }
}

/// What the local sources gave for a chased name.
pub(super) struct Chain {
    answer: Rrs<CHAIN_BYTES>,
    auth: Rrs<AUTH_BYTES>,
    /// The RCODE of the last local source: NOERROR, or a zone's NXDOMAIN.
    rcode: u16,
    /// CNAME records in `answer`.
    hops: usize,
    /// The target of the last CNAME taken.
    last: Option<NameBuf>,
    /// Where the chain leaves local data (when it does).
    target: NameBuf,
}

/// A borrowed look at a [`Chain`] (or its owned copy, for an answer sent later).
#[derive(Clone, Copy)]
struct ChainRef<'a> {
    answer: &'a [u8],
    answer_n: u16,
    auth: &'a [u8],
    auth_n: u16,
    rcode: u16,
}

/// What the answer to a client's query is made of, besides the answer to the target: the local
/// chain of a CNAME to a name that is not local data (ADR-293), or the one name of a rewrite or
/// safe search (FLT-014, FLT-011), which is `CNAME name` and the name's records.
pub(super) enum Wrap {
    Chain(OwnedChain),
    Name(NameBuf),
}

/// A [`Chain`] that an answer sent later owns.
pub(super) struct OwnedChain {
    answer: Vec<u8>,
    answer_n: u16,
    auth: Vec<u8>,
    auth_n: u16,
    rcode: u16,
}

impl OwnedChain {
    fn view(&self) -> ChainRef<'_> {
        ChainRef {
            answer: &self.answer,
            answer_n: self.answer_n,
            auth: &self.auth,
            auth_n: self.auth_n,
            rcode: self.rcode,
        }
    }
}

impl Chain {
    fn new() -> Self {
        Self {
            answer: Rrs::new(),
            auth: Rrs::new(),
            rcode: rcode::NOERROR,
            hops: 0,
            last: None,
            target: NameBuf::default(),
        }
    }

    fn view(&self) -> ChainRef<'_> {
        ChainRef {
            answer: self.answer.bytes(),
            answer_n: self.answer.count,
            auth: self.auth.bytes(),
            auth_n: self.auth.count,
            rcode: self.rcode,
        }
    }

    fn owned(&self) -> OwnedChain {
        let v = self.view();
        OwnedChain {
            answer: v.answer.to_vec(),
            answer_n: v.answer_n,
            auth: v.auth.to_vec(),
            auth_n: v.auth_n,
            rcode: v.rcode,
        }
    }

    /// Takes the records of `msg`, one local source's answer for `asked`: the answer section
    /// into the chain, the authority section (the last source's) beside it. Names that are not
    /// `asked` are written in full. `None`: more than the chain holds.
    fn take(&mut self, msg: &[u8], asked: &NameBuf) -> Option<()> {
        self.auth.clear();
        self.rcode = response_rcode(msg);
        let mut tmp = [0u8; RDATA_BYTES];
        for r in records(msg).ok()? {
            let r = r.ok()?;
            if r.rclass != class::IN {
                continue;
            }
            match r.section {
                Section::Answer => {
                    let (owner, data) = copied(msg, &r, asked, &mut tmp)?;
                    self.answer.push(owner.as_ref(), r.rtype, r.ttl, data)?;
                    if r.rtype == rtype::CNAME {
                        self.hops += 1;
                        let mut t = NameBuf::default();
                        read_name(msg, r.rdata_off, &mut t).ok()?;
                        self.last = Some(t);
                    }
                }
                Section::Authority => {
                    let (owner, data) = copied(msg, &r, asked, &mut tmp)?;
                    // An authority record is always owned by a full name.
                    let mut n = NameBuf::default();
                    read_name(msg, r.name_off, &mut n).ok()?;
                    self.auth
                        .push(owner.as_ref().or(Some(&n)), r.rtype, r.ttl, data)?;
                }
                Section::Additional => {}
            }
        }
        Some(())
    }
}

/// Writes the names that `msg` holds in the data of `r` in full, into `tmp` after `w` bytes.
/// Returns where the next field starts in `msg`.
fn put_name(msg: &[u8], pos: usize, tmp: &mut [u8], w: &mut usize) -> Option<usize> {
    let mut n = NameBuf::default();
    let next = read_name(msg, pos, &mut n).ok()?;
    let wire = n.as_wire();
    tmp.get_mut(*w..w.checked_add(wire.len())?)?
        .copy_from_slice(wire);
    *w += wire.len();
    Some(next)
}

/// REQ: DNS-010, FLT-014 (ADR-293) — one record of `msg` made for another message: its owner
/// (`None`: `asked`, the question name) and its data with every name in it written out in full,
/// since a pointer in the data of a CNAME, NS, PTR, MX, SRV, SOA or DNAME record means nothing
/// outside the message it came from.
pub(super) fn copied<'a>(
    msg: &'a [u8],
    r: &telltale_proto::Record,
    asked: &NameBuf,
    tmp: &'a mut [u8; RDATA_BYTES],
) -> Option<(Option<NameBuf>, &'a [u8])> {
    let mut owner = NameBuf::default();
    read_name(msg, r.name_off, &mut owner).ok()?;
    let at = r.rdata_off;
    let mut w = 0;
    let data: &[u8] = match r.rtype {
        rtype::CNAME | rtype::NS | rtype::PTR | rtype::DNAME => {
            put_name(msg, at, tmp, &mut w)?;
            tmp.get(..w)?
        }
        rtype::MX => {
            tmp.get_mut(..2)?.copy_from_slice(msg.get(at..at + 2)?);
            w = 2;
            put_name(msg, at + 2, tmp, &mut w)?;
            tmp.get(..w)?
        }
        rtype::SRV => {
            tmp.get_mut(..6)?.copy_from_slice(msg.get(at..at + 6)?);
            w = 6;
            put_name(msg, at + 6, tmp, &mut w)?;
            tmp.get(..w)?
        }
        rtype::SOA => {
            let next = put_name(msg, at, tmp, &mut w)?;
            let next = put_name(msg, next, tmp, &mut w)?;
            tmp.get_mut(w..w + 20)?
                .copy_from_slice(msg.get(next..next + 20)?);
            w += 20;
            tmp.get(..w)?
        }
        _ => msg.get(r.rdata_off..r.rdata_off + usize::from(r.rdlen))?,
    };
    Some(((owner != *asked).then_some(owner), data))
}

/// REQ: DNS-010 — local data's answer, then (DNS-018, T7.22) the authoritative zones the client's
/// groups see (`groups`), before any filtering.
pub(super) fn local_hit(
    policy: &Policy,
    payload: u16,
    q: &Query<'_>,
    groups: &[Box<str>],
    out: &mut [u8],
) -> Option<Hit> {
    if let Some(hit) = policy
        .local
        .answer_chase(q, out, response_edns(q, payload, None))
    {
        return Some(hit);
    }
    if policy.zones.is_empty() {
        return None;
    }
    zone_hit(policy, payload, q, groups, out)
}

/// REQ: DNS-018 (T7.22) — the answer from the most specific zone this client sees: its
/// records, no data for the apex and empty non-terminals, else NXDOMAIN (authoritative,
/// with an SOA).
fn zone_hit(
    policy: &Policy,
    payload: u16,
    q: &Query<'_>,
    groups: &[Box<str>],
    out: &mut [u8],
) -> Option<Hit> {
    // REQ: DNS-023 — the one helper the pipeline, Explain and the simulation pick a zone with.
    let z = policy.zone_for(&q.qname, groups)?;
    let edns = response_edns(q, payload, None);
    // REQ: DNS-018 (T9.18) — the apex's SOA and NS.
    if q.qname == z.apex && matches!(q.qtype, rtype::SOA | rtype::NS) {
        let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
        b.authoritative(true);
        if q.qtype == rtype::SOA {
            b.answer_rdata(None, rtype::SOA, z.ttl, &z.soa).ok()?;
        } else {
            for ns in &z.ns {
                b.answer_rdata(None, rtype::NS, z.ttl, ns.as_wire()).ok()?;
            }
        }
        return b.finish(edns).ok().map(Hit::Done);
    }
    if let Some(hit) = z.answer(q, out, edns) {
        return Some(hit);
    }
    let rc = match z.miss(&q.qname) {
        ZoneState::Holds => rcode::NOERROR,
        ZoneState::Missing => rcode::NXDOMAIN,
        // REQ: DNS-023 (ADR-306) — a zone that takes names from Kubernetes has not received its
        // first table: a name it does not hold is not NXDOMAIN (clients keep that) and not handed
        // on (a zone's names never leave it): SERVFAIL, extended error 14 (not ready).
        ZoneState::NotReady => {
            let edns = response_edns(
                q,
                payload,
                Some((
                    ede::NOT_READY,
                    "the zone's Kubernetes names have not arrived",
                )),
            );
            return ResponseBuilder::new(q, out, rcode::SERVFAIL)
                .ok()
                .and_then(|b| b.finish(edns).ok())
                .map(Hit::Done);
        }
    };
    let mut b = ResponseBuilder::new(q, out, rc).ok()?;
    // The zone's own SOA, owned by the apex (RFC 2308), with the negative TTL.
    b.authoritative(true)
        .authority_rdata(&z.apex, rtype::SOA, z.negative_ttl, &z.soa)
        .ok()?;
    b.finish(response_edns(q, payload, None))
        .ok()
        .map(Hit::Done)
}

/// What a local answer that ends in a CNAME to a name outside its source becomes (ADR-293).
pub(super) enum Chase {
    /// Today's answer, the chain alone: a query that is not chased (the exceptions of the ADR).
    Bare,
    /// More CNAMEs than [`MAX_CHASE`] allows, or more than the chain holds.
    TooLong,
    /// Local data answers it whole: the chain, and the records of another source or a zone's
    /// negative answer, are in the [`Chain`].
    Local,
    /// The chain leaves local data at `Chain::target`: it is resolved like any name. `Special`:
    /// its class, for the names that stay local (a private reverse name, `resolver.arpa`).
    Resolve(Option<Special>),
}

/// REQ: DNS-010, DNS-018 (ADR-293) — follows the chain of the local answer in `scratch[..len]`
/// (an [`Hit::External`] for `q`) through the other local sources until it ends in local data,
/// or at a name that is to be resolved. `scratch` is used for those sources' answers. One
/// function for the query path, Explain and the change simulation.
#[allow(clippy::too_many_arguments)] // what a decision needs: the data, the question, the client
pub(super) fn chase_chain(
    policy: &Policy,
    router: &Router,
    payload: u16,
    q: &Query<'_>,
    groups: &[Box<str>],
    group: &Group,
    scratch: &mut [u8],
    len: usize,
    chain: &mut Chain,
) -> Chase {
    // The exceptions that keep today's answer: another class; AAAA for a group that is given no
    // IPv6 addresses (FLT-016).
    if q.qclass != class::IN || (q.qtype == rtype::AAAA && group.filter_aaaa) {
        return Chase::Bare;
    }
    *chain = Chain::new();
    let mut hit = Hit::External(len);
    loop {
        let Some(msg) = scratch.get(..hit.len()) else {
            return Chase::TooLong;
        };
        if chain.take(msg, &q.qname).is_none() || chain.hops > MAX_CHASE {
            return Chase::TooLong;
        }
        let Hit::External(_) = hit else {
            return Chase::Local;
        };
        let Some(target) = chain.last else {
            return Chase::TooLong;
        };
        // Is the target local data of another source?
        let mut buf = [0u8; 300];
        let Ok(n) = build_query(&mut buf, 0, &target, q.qtype, class::IN, true, None) else {
            return Chase::TooLong;
        };
        let Some(Ok(tq)) = buf.get(..n).map(parse_query) else {
            return Chase::TooLong;
        };
        if let Some(next) = local_hit(policy, payload, &tq, groups, scratch) {
            hit = next;
            continue;
        }
        // No: it is resolved, unless it is a name that is not asked of an upstream, or there is
        // no upstream group to ask.
        let special = telltale_policy::classify(&tq, &policy.special);
        if matches!(
            special,
            Some(Special::Refused | Special::Nxdomain | Special::Localhost)
        ) || router.select(&Question::from_query(&tq), groups).is_none()
        {
            return Chase::Bare;
        }
        chain.target = target;
        return Chase::Resolve(
            special.filter(|s| matches!(s, Special::PrivatePtr | Special::LocallyServed)),
        );
    }
}

/// What [`local_chase_target`] found.
// Built once per chased query, then matched: boxing the name would allocate for nothing.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Chased {
    /// Not chased: local data answers as it holds it.
    No,
    /// The chain ends in local data of another source (or a zone's NXDOMAIN): answered locally.
    Local,
    /// A chain too long (SERVFAIL).
    TooLong,
    /// The chain leaves local data at `target`, which is resolved like any name.
    Resolve {
        target: NameBuf,
        special: Option<Special>,
    },
}

/// REQ: DNS-010, DNS-018, FLT-013, OBS-024 (ADR-293) — whether `q`, answered by local data (or a
/// zone `groups` see), is chased, and where the chain leaves local data. The same decision the
/// query path takes, for Explain and the change simulation to take too.
pub(crate) fn local_chase_target(
    policy: &Policy,
    router: &Router,
    q: &Query<'_>,
    groups: &[Box<str>],
    group: &Group,
) -> Chased {
    let mut scratch = [0u8; INNER_BYTES];
    let payload = telltale_proto::DEFAULT_EDNS_PAYLOAD;
    let Some(Hit::External(len)) = local_hit(policy, payload, q, groups, &mut scratch) else {
        return Chased::No;
    };
    let mut chain = Chain::new();
    match chase_chain(
        policy,
        router,
        payload,
        q,
        groups,
        group,
        &mut scratch,
        len,
        &mut chain,
    ) {
        Chase::Bare => Chased::No,
        Chase::Local => Chased::Local,
        Chase::TooLong => Chased::TooLong,
        Chase::Resolve(special) => Chased::Resolve {
            target: chain.target,
            special,
        },
    }
}

/// Whether `t` is a name the chain already has as an owner (or the asked name): a target answer
/// that points back to one is a loop.
fn in_chain(c: &ChainRef<'_>, asked: &NameBuf, t: &NameBuf) -> bool {
    if t == asked {
        return true;
    }
    let mut pos = 0;
    let mut name = NameBuf::default();
    while pos < c.answer.len() {
        pos = match c.answer.get(pos) {
            Some(b) if b & 0xC0 == 0xC0 => pos + 2,
            Some(_) => match read_name_uncompressed(c.answer, pos, &mut name) {
                Ok(next) => {
                    if name == *t {
                        return true;
                    }
                    next
                }
                Err(_) => return false,
            },
            None => return false,
        };
        let Some(rdlen) = c
            .answer
            .get(pos + 8..pos + 10)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
        else {
            return false;
        };
        pos += 10 + usize::from(u16::from_be_bytes(rdlen));
    }
    false
}

impl Pipeline {
    /// REQ: DNS-010, DNS-018, FLT-007, FLT-014 (ADR-293) — the answer to `q`, whose local answer
    /// (`out[..len]`, an [`Hit::External`]) ends in a CNAME to a name that is not local data.
    /// Out of line: only such a query comes here.
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // handle_sync's own state; one decision
    pub(super) fn local_chase(
        self: &Arc<Self>,
        req: &[u8],
        q: &Query<'_>,
        len: usize,
        ident: Identity,
        who: Who,
        meta: &RequestMeta,
        out: &mut [u8],
        start: Instant,
        oc: &mut Outcome,
    ) -> Response {
        let st = self.state.load();
        let groups = st.policy.clients.group_names(ident);
        let group = st.policy.clients.primary_group(ident);
        let mut chain = Chain::new();
        let special = match chase_chain(
            &st.policy,
            &st.router,
            self.settings.edns_payload,
            q,
            groups,
            group,
            out,
            len,
            &mut chain,
        ) {
            Chase::Bare => {
                // Today's answer: the chain alone (the buffer held the other sources').
                oc.status = Status::Local;
                let len = self.local_answer(q, &st.policy, ident, out).map(Hit::len);
                return ready(len.map(|l| self.finish(q, out, l, meta.transport)));
            }
            Chase::TooLong => return self.chase_failed(q, meta, out, oc, "CNAME chain too long"),
            Chase::Local => {
                oc.status = Status::Local;
                let len = self.compose_local(q, &chain.view(), out);
                return ready(len.map(|l| self.finish(q, out, l, meta.transport)));
            }
            Chase::Resolve(special) => special,
        };
        // REQ: FLT-010, FLT-005, FLT-003, FLT-007 (ADR-293) — the target is a name the local data
        // did not hold: it meets what a direct query for it would meet from this client's group, a
        // block-everything schedule and the quick rules and lists. The name that was asked is
        // local data and stays unfiltered.
        // A quick rule for the target decides before the schedule, as it does for a direct query.
        let quick = self
            .quick_decision(&st.policy, chain.target.as_wire(), ident, who)
            .is_some();
        if !quick
            && let Some(l) = self.schedule_block(q, out, &st.policy, ident, oc, meta.transport)
        {
            return Response::Ready(self.finish(q, out, l, meta.transport));
        }
        let filter = self.filter.load();
        if let TargetBlock::Block(rule, reason, group) =
            self.target_block(&st, filter.as_deref(), who, chain.target.as_wire(), q.qtype)
        {
            oc.status = Status::Blocked;
            oc.rule = Some(rule);
            let l = self.block_answer(q, out, group, reason, meta.transport);
            return Response::Ready(self.finish(q, out, l, meta.transport));
        }
        // Resolve the target: a query for it with the client's type, flags and EDNS.
        let edns = q.edns.as_ref().map(|e| EdnsOut {
            udp_payload: e.udp_payload,
            dnssec_ok: e.dnssec_ok,
            ede: None,
        });
        let mut buf = [0u8; 512];
        let Ok(n) = build_query(
            &mut buf,
            q.header.id,
            &chain.target,
            q.qtype,
            q.qclass,
            true,
            edns,
        ) else {
            return self.chase_failed(q, meta, out, oc, "CNAME target too long");
        };
        if q.header.flags.cd() {
            buf[3] |= 0x10; // the checking-disabled bit
        }
        let treq = buf.get(..n).unwrap_or_default();
        let Ok(tq) = parse_query(treq) else {
            return self.chase_failed(q, meta, out, oc, "CNAME target not usable");
        };
        // A UDP client gets what fits a UDP answer (a larger cached one comes back truncated, and
        // so does ours); a stream client gets the target's whole answer.
        let (transport, peer) = (meta.transport, meta.peer.ip());
        let mut small = [0u8; INNER_BYTES];
        let mut large = Vec::new();
        let inner: &mut [u8] = if transport == Transport::Udp {
            &mut small
        } else {
            large.resize(MAX_RESPONSE, 0);
            &mut large
        };
        match self.resolve_stage(
            treq, &tq, special, groups, who, meta, inner, start, oc, true,
        ) {
            Staged::Now(Response::Ready(n)) => {
                let resp = inner.get(..n).unwrap_or_default();
                let (len, failed) = self.answer_chased(q, &chain.view(), resp, out);
                if failed {
                    oc.status = Status::ServFail;
                }
                ready(len.map(|l| self.finish(q, out, l, transport)))
            }
            // A DNS64 answer made later: the caller's query records and logs it, once.
            Staged::Now(Response::Deferred(f)) => {
                let this = Arc::clone(self);
                let (wrap, orig, oc) = (Wrap::Chain(chain.owned()), req.to_vec(), *oc);
                Response::Deferred(Box::pin(async move {
                    let resp = f.await;
                    this.settle(
                        &orig,
                        peer,
                        transport,
                        start,
                        &wrap,
                        resp,
                        oc,
                        start.elapsed(),
                    )
                }))
            }
            Staged::Now(r) => r,
            Staged::Later(miss) => {
                let this = Arc::clone(self);
                let (wrap, orig, treq, oc) =
                    (Wrap::Chain(chain.owned()), req.to_vec(), treq.to_vec(), *oc);
                Response::Deferred(Box::pin(async move {
                    let settled = this.deferred_answer(&treq, *miss, transport, who, oc).await;
                    this.settle(
                        &orig,
                        peer,
                        transport,
                        start,
                        &wrap,
                        settled.answer,
                        settled.oc,
                        settled.t_upstream,
                    )
                }))
            }
        }
    }

    /// The answer for a client's query sent later (a chased name, a rewrite, safe search), with
    /// its metrics and its one query event: `resp` is the target's answer (none: dropped, as any
    /// query waiting for nothing).
    #[allow(clippy::too_many_arguments)] // what the deferred stage ends with
    pub(super) fn settle(
        &self,
        orig: &[u8],
        peer: IpAddr,
        transport: Transport,
        start: Instant,
        wrap: &Wrap,
        resp: Option<Vec<u8>>,
        mut oc: Outcome,
        t_upstream: Duration,
    ) -> Option<Vec<u8>> {
        let q = parse_query(orig).ok()?;
        let mut bytes = None;
        if let Some(resp) = resp {
            let mut o = vec![0u8; MAX_RESPONSE];
            let (len, failed) = match wrap {
                Wrap::Chain(own) => self.answer_chased(&q, &own.view(), &resp, &mut o),
                Wrap::Name(target) => match self.safe_search_answer(orig, target, &resp, &mut o) {
                    Some(len) => (Some(len), false),
                    None => (self.servfail_into(&q, &mut o, "answer does not fit"), true),
                },
            };
            if failed {
                oc.status = Status::ServFail;
            }
            if let Some(l) = len {
                let l = self.finish(&q, &mut o, l, transport);
                o.truncate(l);
                bytes = Some(o);
            }
        } else {
            oc.status = Status::Dropped;
        }
        // REQ: OBS-001, OBS-002 (ADR-293) — one row and one count for the client's query, as it was
        // answered: the name that was asked, with what the target's resolution was.
        self.metrics.record(
            proto(transport),
            oc.status,
            bytes.as_deref().map(response_rcode),
            oc.qtype,
            start.elapsed(),
        );
        self.emit(
            peer,
            transport,
            orig,
            bytes.as_deref(),
            &oc,
            start,
            t_upstream,
        );
        bytes
    }

    /// SERVFAIL with an extended error, for an answer that cannot be made.
    fn servfail_into(&self, q: &Query<'_>, out: &mut [u8], text: &str) -> Option<usize> {
        let edns = response_edns(q, self.settings.edns_payload, Some((ede::OTHER, text)));
        ResponseBuilder::new(q, out, rcode::SERVFAIL)
            .ok()
            .and_then(|b| b.finish(edns).ok())
    }

    /// SERVFAIL for a chase that cannot be answered (a chain too long, a loop): the status says so.
    fn chase_failed(
        &self,
        q: &Query<'_>,
        meta: &RequestMeta,
        out: &mut [u8],
        oc: &mut Outcome,
        text: &str,
    ) -> Response {
        oc.status = Status::ServFail;
        self.simple(q, out, rcode::SERVFAIL, Some((ede::OTHER, text)), meta)
    }

    /// The answer when the chain ends in local data: its records, authoritative.
    fn compose_local(&self, q: &Query<'_>, c: &ChainRef<'_>, out: &mut [u8]) -> Option<usize> {
        let mut b = ResponseBuilder::new(q, out, c.rcode).ok()?;
        b.authoritative(true);
        b.answer_wire(c.answer, c.answer_n).ok()?;
        b.authority_wire(c.auth, c.auth_n).ok()?;
        b.finish(response_edns(q, self.settings.edns_payload, None))
            .ok()
    }

    /// The answer to `q`: the local chain `c` and then the target's answer `resp`; the second
    /// value says it is a SERVFAIL made here (a loop).
    ///
    /// - NOERROR: the chain, the target's CNAMEs and records of the type asked, each with its own
    ///   TTL and its names written out in full; with none of that type (no data), its SOA;
    /// - NXDOMAIN: the chain and the SOA (RFC 6604);
    /// - any other RCODE (SERVFAIL, REFUSED...): that RCODE and no records, with the EDE code;
    /// - truncated for UDP: truncated too (the client asks again over TCP).
    ///
    /// Not authoritative, and never AD: the target's data is not this node's own.
    #[allow(clippy::many_single_char_names)] // the query, the chain, the builder, the records
    fn answer_chased(
        &self,
        q: &Query<'_>,
        c: &ChainRef<'_>,
        resp: &[u8],
        out: &mut [u8],
    ) -> (Option<usize>, bool) {
        let rc = response_rcode(resp);
        let forwarded = first_ede(resp).map(|code| (code, ""));
        let edns = response_edns(q, self.settings.edns_payload, forwarded);
        let truncated = header::flags(resp).tc();
        if truncated || (rc != rcode::NOERROR && rc != rcode::NXDOMAIN) {
            let len = ResponseBuilder::new(q, out, if truncated { rcode::NOERROR } else { rc })
                .ok()
                .and_then(|b| b.finish(edns).ok());
            if truncated && let Some(len) = len {
                let f = header::flags(out).with(telltale_proto::FlagBit::Tc, true);
                header::set_flags(out, f);
                return (Some(len), false);
            }
            return (len, false);
        }
        let built = (|| {
            let mut b = ResponseBuilder::new(q, out, rc).ok()?;
            b.answer_wire(c.answer, c.answer_n).ok()?;
            let mut tmp = [0u8; RDATA_BYTES];
            let mut asked_type = false;
            for r in records(resp).ok()? {
                let r = r.ok()?;
                if r.section != Section::Answer || r.rclass != class::IN {
                    continue;
                }
                if r.rtype == rtype::CNAME {
                    let mut t = NameBuf::default();
                    read_name(resp, r.rdata_off, &mut t).ok()?;
                    if in_chain(c, &q.qname, &t) {
                        return Some(None); // a loop
                    }
                } else if r.rtype != q.qtype {
                    continue;
                }
                let (owner, data) = copied(resp, &r, &q.qname, &mut tmp)?;
                b.answer_rdata(owner.as_ref(), r.rtype, r.ttl, data).ok()?;
                asked_type |= r.rtype == q.qtype;
            }
            if !asked_type {
                // No data, or NXDOMAIN: the target's SOA, so the answer can be cached (RFC 2308).
                for r in records(resp).ok()? {
                    let r = r.ok()?;
                    if r.section == Section::Authority
                        && r.rtype == rtype::SOA
                        && r.rclass == class::IN
                    {
                        let (_, data) = copied(resp, &r, &q.qname, &mut tmp)?;
                        let mut owner = NameBuf::default();
                        read_name(resp, r.name_off, &mut owner).ok()?;
                        b.authority_rdata(&owner, rtype::SOA, r.ttl, data).ok()?;
                    }
                }
            }
            Some(Some(b.finish(edns).ok()?))
        })();
        match built {
            Some(Some(len)) => (Some(len), false),
            Some(None) => (self.servfail_into(q, out, "CNAME loop"), true),
            None => (self.servfail_into(q, out, "answer does not fit"), true),
        }
    }
}
