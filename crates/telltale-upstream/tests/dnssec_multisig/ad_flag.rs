//! REQ: DNS-011 (RFC 4035 §3.2.3, RFC 6604; ADR-336) — what AD speaks for. Signatures are over
//! record sets: not over the response code, nor over what stands beside them in a message. The zone
//! of the parent module, its answers changed on the way to the validator.

use super::*;

/// What is changed in an answer between the zone and the validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Forge {
    None,
    /// The response code of the answer to one question.
    Rcode(&'static str, u16, u16),
    /// The response code of every answer with records, the key lookups' apart.
    EveryRcode(u16),
    /// Unsigned records in the authority section of every answer with records.
    Authority,
    /// The zone apex's NS set, signed as the zone signs, in the authority section of the answer to
    /// one question.
    SignedAuthority(&'static str, u16),
}

fn response_code(code: u16) -> ResponseCode {
    match code {
        0 => ResponseCode::NoError,
        1 => ResponseCode::FormErr,
        2 => ResponseCode::ServFail,
        3 => ResponseCode::NXDomain,
        4 => ResponseCode::NotImp,
        5 => ResponseCode::Refused,
        6 => ResponseCode::YXDomain,
        _ => ResponseCode::NotAuth,
    }
}

fn server(owner: &str) -> Record {
    record(&n(owner), RData::NS(NS(n("ns.elsewhere."))))
}

impl Forge {
    pub(super) fn apply(self, z: &Zones, m: &mut Message, qn: &Name, qt: RecordType) {
        let answered = !m.answers.is_empty();
        match self {
            Self::Rcode(name, qtype, code) => {
                if qn.to_lowercase() == n(name) && u16::from(qt) == qtype {
                    m.metadata.response_code = response_code(code);
                }
            }
            Self::EveryRcode(code) => {
                if answered && !matches!(qt, RecordType::DS | RecordType::DNSKEY) {
                    m.metadata.response_code = response_code(code);
                }
            }
            Self::Authority if answered => {
                // At the zone's apex, at the unsigned delegation, at a name of no zone here, and
                // beside them an address and a SOA, none signed; and a set with a broken
                // signature.
                m.add_authority(server("test."));
                m.add_authority(server("u.test."));
                m.add_authority(server("elsewhere.test."));
                m.add_authority(record(&n("ns.test."), address(66)));
                m.add_authority(record(&n("u.test."), soa(9)));
                let set = vec![record(&n("host.test."), RData::NS(NS(n("ns.elsewhere."))))];
                let mut signed = z.signed(set);
                signed.iter_mut().skip(1).for_each(broken);
                m.add_authorities(signed);
            }
            Self::None | Self::Authority => {}
            Self::SignedAuthority(name, qtype) => {
                if qn.to_lowercase() == n(name) && u16::from(qt) == qtype {
                    let ns = RData::NS(NS(n("ns.invalid.")));
                    m.add_authorities(z.signed(vec![record(&n("test."), ns)]));
                }
            }
        }
    }
}

/// The cases whose answer has records at the name its response code is about, as `name`, the
/// question, and the question's type.
fn with_data() -> Vec<(&'static str, &'static str, u16)> {
    vec![
        ("host.test", "host.test.", rtype::A),
        ("test", "test.", rtype::SOA),
        ("test", "test.", u16::from(RecordType::DS)),
        ("www.test", "www.test.", rtype::CNAME),
        ("alias.test", "alias.test.", rtype::A),
        ("any.w.test", "any.w.test.", rtype::A),
        ("wild.test", "wild.test.", rtype::A),
    ]
}

/// A wildcard's answer through `recursive://` isn't covered here (T67.1, as in [`asked`]).
fn reachable(shape: Shape, name: &str) -> bool {
    !(shape.recursive && matches!(name, "any.w.test" | "wild.test"))
}

/// The verdict, AD and the response code served to a client that set AD but not DO, then to one
/// that set neither.
async fn code_served(shape: Shape, name: &str, qtype: u16) -> Vec<Option<(Verdict, bool, u16)>> {
    let mut out = Vec::new();
    for client in [(false, true), (false, false)] {
        out.push(served(shape, name, qtype, client).await.map(|(v, m)| {
            let ad = m.as_ref().is_some_and(|m| m.metadata.authentic_data);
            (v, ad, m.map_or(0, |m| u16::from(m.metadata.response_code)))
        }));
    }
    out
}

/// REQ: DNS-011 (RFC 6604; ADR-336) — NXDOMAIN beside records of the name it is about is bogus,
/// without AD: in validate mode no answer of it is served, and in permissive mode it has no AD.
#[tokio::test]
async fn dns_011_nxdomain_beside_records_of_its_name_is_bogus() {
    let mut wrong = Vec::new();
    for transport in transports() {
        for (name, fq, qtype) in with_data() {
            if !reachable(transport, name) {
                continue;
            }
            // A DS answer's code alone: the validator asks DS itself on its way.
            let forge = if qtype == u16::from(RecordType::DS) {
                Forge::Rcode(fq, qtype, NX)
            } else {
                Forge::EveryRcode(NX)
            };
            let shape = Shape { forge, ..transport };
            for got in code_served(shape, name, qtype).await {
                if !matches!(got, Some((Verdict::Bogus, false, _))) {
                    wrong.push(format!("{shape:?} {name} {qtype}: got {got:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// REQ: DNS-011 (ADR-188, ADR-336) — where only the answer to a chain's first question has such a
/// code, the chain is validated link by link and served as its links answer: NOERROR, secure.
#[tokio::test]
async fn dns_011_a_chain_answer_with_an_unfitting_code_is_validated_link_by_link() {
    let mut wrong = Vec::new();
    for transport in transports() {
        for (name, fq) in [("alias.test", "alias.test."), ("wild.test", "wild.test.")] {
            if !reachable(transport, name) {
                continue;
            }
            let shape = Shape {
                forge: Forge::Rcode(fq, rtype::A, NX),
                ..transport
            };
            let got = lookup(shape, name, rtype::A).await;
            if got != (Some(Verdict::Secure), true, 0) {
                wrong.push(format!("{shape:?} {name}: got {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// REQ: DNS-011 (ADR-336) — signed records under an error code are served without AD, as
/// indeterminate. Forwarded: the recursor takes no answer from such a reply.
#[tokio::test]
async fn dns_011_an_error_response_code_gets_no_ad() {
    let mut wrong = Vec::new();
    // FORMERR, SERVFAIL, NOTIMP, REFUSED, YXDOMAIN, NOTAUTH.
    for code in [1, 2, 4, 5, 6, 9] {
        for (name, qtype) in [("host.test", rtype::A), ("alias.test", rtype::A)] {
            let shape = Shape {
                forge: Forge::EveryRcode(code),
                ..SHAPE
            };
            let got = lookup(shape, name, qtype).await;
            if got != (Some(Verdict::Indeterminate), false, code) {
                wrong.push(format!("{name} rcode {code}: got {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The owner and type of every record of the authority section.
fn authority(m: &Message) -> Vec<(String, RecordType)> {
    m.authorities
        .iter()
        .map(|r| (r.name.to_ascii(), r.record_type()))
        .collect()
}

/// REQ: DNS-011 (RFC 4035 §3.2.3; ADR-336) — records in the authority section that the validator
/// didn't prove secure are left out of a secure answer: the answer stays secure, with AD, and
/// carries what it carries without them (a wildcard answer its proof). Forwarded, and, where the
/// answer is validated link by link (`www.test`, a CNAME to a name without the type), from the last
/// link's answer. `recursive://` hands on no such records.
#[tokio::test]
async fn dns_011_unproven_authority_records_are_left_out_of_a_secure_answer() {
    let mut wrong = Vec::new();
    let mut questions = with_data();
    questions.extend([
        ("www.test", "www.test.", rtype::A),
        ("alias.test", "alias.test.", rtype::AAAA),
        ("dangling.test", "dangling.test.", rtype::A),
    ]);
    // A DS answer is left out: the library itself asks DS while it checks such records.
    questions.retain(|q| q.2 != u16::from(RecordType::DS));
    for transport in transports() {
        for &(name, _, qtype) in &questions {
            if !reachable(transport, name) {
                continue;
            }
            for client in [(true, true), (false, true)] {
                let plain = served(transport, name, qtype, client).await;
                let shape = Shape {
                    forge: Forge::Authority,
                    ..transport
                };
                let forged = served(shape, name, qtype, client).await;
                let seen = |r: &Option<(Verdict, Option<Message>)>| {
                    r.as_ref().and_then(|(v, m)| {
                        let m = m.as_ref()?;
                        let mut a = authority(m);
                        a.sort();
                        a.dedup();
                        Some((*v, m.metadata.authentic_data, m.answers.len(), a))
                    })
                };
                let (want, got) = (seen(&plain), seen(&forged));
                if !matches!(want, Some((Verdict::Secure, true, ..))) || got != want {
                    wrong.push(format!(
                        "{shape:?} {name} {qtype} {client:?}: got {got:?}, want {want:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// REQ: DNS-011 (RFC 4035 §3.2.3, RFC 6840 §5.11; ADR-334, ADR-336) — proven records stay in the
/// authority section, every signature of their sets with them for a DO client.
#[tokio::test]
async fn dns_011_proven_authority_records_stay_in_a_secure_answer() {
    let shape = Shape {
        forge: Forge::SignedAuthority("host.test.", rtype::A),
        ..SHAPE
    };
    for (client_do, sigs) in [(true, 3), (false, 0)] {
        let (v, m) = served(shape, "host.test", rtype::A, (client_do, true))
            .await
            .unwrap();
        let m = m.unwrap();
        assert_eq!((v, m.metadata.authentic_data), (Verdict::Secure, true));
        let count = |t| {
            m.authorities
                .iter()
                .filter(|r| r.record_type() == t)
                .count()
        };
        assert_eq!(
            (count(RecordType::NS), count(RecordType::RRSIG)),
            (1, sigs),
            "DO {client_do}: {:?}",
            authority(&m)
        );
    }
}

/// REQ: DNS-011 (RFC 6604; ADR-195, ADR-336) — a DS question at a name that is a CNAME: its
/// NOERROR answer is secure, and the same answer under NXDOMAIN is indeterminate, without AD.
#[tokio::test]
async fn dns_011_a_ds_question_at_an_alias_gets_no_ad_under_nxdomain() {
    let ds = u16::from(RecordType::DS);
    let mut wrong = Vec::new();
    for transport in transports() {
        for (forge, want) in [
            (Forge::None, (Some(Verdict::Secure), true, 0)),
            (
                Forge::Rcode("into.test.", ds, NX),
                (Some(Verdict::Indeterminate), false, NX),
            ),
        ] {
            let shape = Shape { forge, ..transport };
            let got = lookup(shape, "into.test", ds).await;
            if got != want {
                wrong.push(format!("{shape:?}: got {got:?}, want {want:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
