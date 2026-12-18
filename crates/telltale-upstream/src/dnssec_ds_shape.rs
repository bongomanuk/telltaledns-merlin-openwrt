//! What a DS answer looked like when it gave no usable proof of "no DS" (issue #217).
//!
//! The unsigned-zone proof ([`crate::dnssec`]) needs the parent zone's signed denial of a DS record
//! to call a delegation unsigned. When the answer shows none, the proof fails and the validator
//! stays fail-closed; this module only says, once in a while, what that answer was made of, so a
//! report can tell an upstream that strips the proof from one that sends a proof we can't use.
//!
//! It is on the failure path only: nothing here runs for an answer that proves something, and the
//! line is built only when debug logging is on and the zone is due.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use hickory_net::proto::op::Message;
use hickory_net::proto::rr::{Name, RecordType};
use parking_lot::Mutex;

/// REQ: DNS-011 (ADR-184) — how long a zone's line isn't said again.
pub(crate) const SAID_FOR: Duration = Duration::from_mins(10);
/// Zones remembered as said. The table never grows beyond it: when it is full, the zone whose
/// wait ends first makes room, so a flood of zone names can't starve a zone that matters (it only
/// shortens the wait of the earliest one), and can't flood the log either.
pub(crate) const MAX_SAID: usize = 256;

/// Why the answer gave no proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// A response whose authority section holds no NSEC or NSEC3 record: nothing shows that the
    /// zone has no DS.
    NoDenialProof,
    /// A response with NSEC or NSEC3 records that don't show an unsigned delegation of the zone.
    DenialNotAccepted,
    /// The validation library refused the denial it was given (its proof wasn't secure).
    DenialNotSecure,
}

impl Why {
    /// The fixed word the line carries.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Why::NoDenialProof => "no_denial_proof",
            Why::DenialNotAccepted => "denial_not_accepted",
            Why::DenialNotSecure => "denial_not_secure",
        }
    }
}

/// The zones whose line was said lately, each with when it may be said again.
#[derive(Debug, Default)]
pub(crate) struct Said {
    zones: Mutex<HashMap<String, Instant>>,
}

impl Said {
    /// `zone`'s line is due at `now`, and is counted as said. Bounded by [`MAX_SAID`]: when the table
    /// is full, the zones whose wait is over go first, then the one whose wait ends earliest (the same
    /// scan as the `retain`, at most `MAX_SAID` entries).
    pub(crate) fn due(&self, zone: &str, now: Instant) -> bool {
        let mut zones = self.zones.lock();
        if zones.get(zone).is_some_and(|until| *until > now) {
            return false;
        }
        if zones.len() >= MAX_SAID {
            zones.retain(|_, until| *until > now);
            if zones.len() >= MAX_SAID {
                let earliest = zones
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(zone, _)| zone.clone());
                if let Some(earliest) = earliest {
                    zones.remove(&earliest);
                }
            }
        }
        zones.insert(zone.to_owned(), now + SAID_FOR);
        true
    }
}

static SAID: LazyLock<Said> = LazyLock::new(Said::default);

/// The record types of the authority section with how many of each, in the order first seen:
/// `SOA=1 RRSIG=1`, or `none`. Types only, no names and no data.
pub(crate) fn authority_types(m: &Message) -> String {
    let mut counts: Vec<(RecordType, usize)> = Vec::new();
    for r in &m.authorities {
        let t = r.record_type();
        match counts.iter_mut().find(|(seen, _)| *seen == t) {
            Some((_, n)) => *n += 1,
            None => counts.push((t, 1)),
        }
    }
    if counts.is_empty() {
        return "none".to_owned();
    }
    let mut out = String::new();
    for (t, n) in counts {
        if !out.is_empty() {
            out.push(' ');
        }
        let _ = write!(out, "{t}={n}");
    }
    out
}

/// The authority section holds an NSEC or NSEC3 record.
fn has_denial_record(m: &Message) -> bool {
    m.authorities
        .iter()
        .any(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3))
}

/// What to call a response that gave no proof of an absent DS.
///
/// The validation library keeps every record of an answer and only marks the ones it can't verify
/// (hickory-net 0.26.4, `verify_rrsets`), so an empty authority section is what the upstream sent:
/// an answer stripped of its proof shows `authority=none`, and one with a bad signature still lists
/// its NSEC3 and RRSIG records.
pub(crate) fn why_of_response(m: &Message) -> Why {
    if has_denial_record(m) {
        Why::DenialNotAccepted
    } else {
        Why::NoDenialProof
    }
}

/// What to call a denial the validation library refused (`DnsError::Nsec`): it refuses a response
/// with no NSEC or NSEC3 record too, when the parent isn't provably insecure, so an answer without
/// any is told from one whose records weren't verified.
pub(crate) fn why_of_refusal(m: &Message) -> Why {
    if has_denial_record(m) {
        Why::DenialNotSecure
    } else {
        Why::NoDenialProof
    }
}

/// REQ: DNS-011 (ADR-184) — says what the DS answer for `zone` was made of: the zone and
/// its parent, why it proves nothing, the response code, how many records the answer section holds,
/// the authority section's types with their counts, and the AA and AD flags as the validator handed
/// the answer back. At most once per zone per [`SAID_FOR`], at debug, never with a name that is
/// not the zone, a client address or record data.
pub(crate) fn log_missing_proof(zone: &Name, m: &Message, why: Why) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    say_if_due(&SAID, zone, m, why, Instant::now());
}

/// [`log_missing_proof`] with its own memory and clock (tests).
pub(crate) fn say_if_due(said: &Said, zone: &Name, m: &Message, why: Why, now: Instant) {
    if !said.due(&zone.to_ascii(), now) {
        return;
    }
    // `parent` is the zone's label parent; the zone cut that holds its DS can be higher up.
    tracing::debug!(
        %zone,
        parent = %zone.base_name(),
        reason = %why.word(),
        rcode = ?m.metadata.response_code,
        answers = m.answers.len(),
        authority = %authority_types(m),
        aa = m.metadata.authoritative,
        ad = m.metadata.authentic_data,
        "DNSSEC: the DS answer shows no proof that the zone has no DS record"
    );
}
