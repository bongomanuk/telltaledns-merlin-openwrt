//! REQ: FLT-015 (T7.20, ADR-328) — what the answer filter reads of an answer: the addresses a
//! record gives a client, and why a query is exempt from rebinding protection. One set of
//! functions for the query path and Explain, so the two agree. Nothing here allocates.

use std::net::IpAddr;

use telltale_policy::AnswerFilter;
use telltale_proto::{NameBuf, Query, Record, rtype, skip_name};
use telltale_upstream::{Question, Router};

/// The `SvcParamKeys` that carry addresses (RFC 9460 §14.3.2).
const IPV4HINT: u16 = 4;
const IPV6HINT: u16 = 6;

/// Calls `f` with each address record `r` of `msg` gives a client, until one returns `Some`: an
/// A or AAAA record's address, or those in the `ipv4hint` and `ipv6hint` of an HTTPS or SVCB
/// record.
pub(crate) fn find_address<T>(
    msg: &[u8],
    r: &Record,
    mut f: impl FnMut(IpAddr) -> Option<T>,
) -> Option<T> {
    match r.rtype {
        rtype::A | rtype::AAAA => super::answer_ip(r.rtype, r.rdata(msg)).and_then(f),
        rtype::HTTPS | rtype::SVCB => {
            let end = r.rdata_off + usize::from(r.rdlen);
            // SvcPriority, TargetName, then the parameters: key, length, value.
            let after = skip_name(msg, r.rdata_off + 2).ok()?;
            let mut params = msg.get(after..end)?;
            while let [k0, k1, l0, l1, rest @ ..] = params {
                let len = usize::from(u16::from_be_bytes([*l0, *l1]));
                // A value cut short is read as far as it goes.
                let value = rest.get(..len).unwrap_or(rest);
                let found = match u16::from_be_bytes([*k0, *k1]) {
                    IPV4HINT => value
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .find_map(|a| super::answer_ip(rtype::A, a).and_then(&mut f)),
                    IPV6HINT => value
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .find_map(|a| super::answer_ip(rtype::AAAA, a).and_then(&mut f)),
                    _ => None,
                };
                if found.is_some() {
                    return found;
                }
                params = rest.get(len..).unwrap_or_default();
            }
            None
        }
        _ => None,
    }
}

/// Why a query is exempt from rebinding protection.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Exemption<'a> {
    /// A `rebinding_allow` entry that covers the asked name.
    Allow(&'a NameBuf),
    /// A `[[route]]` forwards this query by a domain the asked name is under: the domain is the
    /// name's last `labels` labels.
    Route { labels: usize },
}

/// REQ: FLT-015 (ADR-328) — whether `q`, asked by a client in `groups` whose answer filter is
/// `filter`, is exempt from rebinding protection. It is judged by the name asked, not by the
/// names in the answer. A route exempts the queries it forwards: those of its groups and types,
/// under one of its domains. The root (`.`) is not a domain of one's own, and a route without
/// `match_suffix` names none.
pub(crate) fn exemption<'a, G: AsRef<str>>(
    filter: &'a AnswerFilter,
    router: &Router,
    q: &Query<'_>,
    groups: &[G],
) -> Option<Exemption<'a>> {
    if let Some(entry) = filter.allowed_by(&q.qname) {
        return Some(Exemption::Allow(entry));
    }
    router
        .select(&Question::from_query(q), groups)
        // Only a `[[route]]` with a domain has a suffix that matched (the root counts none).
        .filter(|s| s.suffix_labels > 0)
        .map(|s| Exemption::Route {
            labels: s.suffix_labels,
        })
}
