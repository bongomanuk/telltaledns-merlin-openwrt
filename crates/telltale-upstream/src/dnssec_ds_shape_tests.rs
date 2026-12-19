// REQ: DNS-011 (ADR-184) — the line about a DS answer that shows no proof of "no DS" (#217).

use super::*;
use crate::dnssec_ds_shape::{MAX_SAID, SAID_FOR, Said, Why, authority_types, say_if_due};
use hickory_net::proto::dnssec::Nsec3HashAlgorithm;
use hickory_net::proto::dnssec::rdata::NSEC3;
use std::sync::Arc;
use std::time::Instant;

fn zone(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

/// Where the events of this thread go while `said_at` runs: the level it listens at, and the lines
/// (each an event's message, then its fields).
type Sink = (tracing::Level, Arc<std::sync::Mutex<Vec<String>>>);

thread_local! {
    static SINK: std::cell::RefCell<Option<Sink>> = const { std::cell::RefCell::new(None) };
}

/// The one subscriber of the test process, set once. Tracing keeps a single cached answer per call
/// site for the whole process, and a call site first reached by a thread that has no subscriber
/// while another test's scoped one is the only one live is cached as "never": the line is then lost
/// to whichever test asks next. A single process-wide subscriber that answers per event from the
/// calling thread's `SINK` gives every thread the same view of every call site.
struct Lines;

fn install() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Lines);
    });
}

impl tracing::Subscriber for Lines {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("telltale_upstream")
            && SINK.with(|s| {
                s.borrow()
                    .as_ref()
                    .is_some_and(|(max, _)| *meta.level() <= *max)
            })
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = if field.name() == "message" {
                    write!(self.0, "{value:?}")
                } else {
                    write!(self.0, " {}={value:?}", field.name())
                };
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        SINK.with(|s| {
            if let Some((_, seen)) = s.borrow().as_ref()
                && let Ok(mut v) = seen.lock()
            {
                v.push(text.0);
            }
        });
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// What `body` logged on this thread at `max` and above.
fn said_at<T>(max: tracing::Level, body: impl FnOnce() -> T) -> (T, Vec<String>) {
    /// Empties the thread's sink however `body` ends.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SINK.with(|s| *s.borrow_mut() = None);
        }
    }
    install();
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    SINK.with(|s| *s.borrow_mut() = Some((max, seen.clone())));
    let reset = Reset;
    let out = body();
    drop(reset);
    let seen = seen.lock().map(|v| v.clone()).unwrap_or_default();
    (out, seen)
}

fn soa_record(owner: &str) -> Record {
    let data = RData::SOA(hickory_net::proto::rr::rdata::SOA::new(
        zone("ns.secret-host.example."),
        zone("admin.secret-host.example."),
        1,
        1800,
        900,
        604_800,
        300,
    ));
    let mut r = Record::from_rdata(zone(owner), 300, data);
    r.proof = Proof::Secure;
    r
}

/// An NSEC3 in `parent` that matches nothing the proof looks for (a made-up hash).
fn stray_nsec3(parent: &str) -> Record {
    let n = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        false,
        0,
        Vec::new(),
        vec![9; 20],
        [RecordType::A],
    )
    .unwrap();
    let owner = zone(&format!("{}.{parent}", base32hex(&[1; 20])));
    let mut r = Record::from_rdata(owner, 300, RData::DNSSEC(DNSSECRData::NSEC3(n)));
    r.proof = Proof::Secure;
    r
}

/// A NOERROR answer to a DS question with nothing in the answer section.
fn nodata(authorities: Vec<Record>) -> Message {
    let mut m = Message::response(1, OpCode::Query);
    m.authorities = authorities;
    m
}

fn one(lines: &[String]) -> &str {
    assert_eq!(lines.len(), 1, "one line, got {lines:?}");
    &lines[0]
}

/// The report's shape: a NOERROR DS answer with an empty authority section. The result is the same
/// as without the line (nothing proven), and the line names the zone and its parent, the reason, the
/// code, the empty sections and the flags.
#[test]
fn dns_011_a_ds_answer_with_an_empty_authority_is_described() {
    let m = nodata(Vec::new());
    let (verdict, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(
            DsAnswer::Response(&m),
            &zone("empty-authority.example.org."),
        )
    });
    assert_eq!(verdict, None, "still not proven unsigned");
    let line = one(&lines
        .iter()
        .filter(|l| l.contains("shows no proof"))
        .cloned()
        .collect::<Vec<_>>())
    .to_owned();
    for part in [
        "zone=empty-authority.example.org.",
        "parent=example.org.",
        "reason=no_denial_proof",
        "rcode=NoError",
        "answers=0",
        "authority=none",
        "aa=false",
        "ad=false",
    ] {
        assert!(line.contains(part), "{part} in {line}");
    }
}

/// An SOA but no NSEC or NSEC3: the types are counted, and the SOA's data isn't in the line.
#[test]
fn dns_011_a_ds_answer_with_an_soa_only_is_described_by_type_without_data() {
    let m = nodata(vec![soa_record("soa-only.example.org.")]);
    let (verdict, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(DsAnswer::Response(&m), &zone("soa-only.example.org."))
    });
    assert_eq!(verdict, None);
    let line = one(&lines);
    assert!(line.contains("reason=no_denial_proof"), "{line}");
    assert!(line.contains("authority=SOA=1"), "{line}");
    assert!(!line.contains("secret-host"), "no record data: {line}");
}

/// An NSEC3 that shows nothing about the zone: said apart from the missing proof.
#[test]
fn dns_011_a_denial_that_proves_nothing_is_told_from_a_missing_one() {
    let m = nodata(vec![
        soa_record("stray.example.org."),
        stray_nsec3("example.org."),
        stray_nsec3("example.org."),
    ]);
    let (verdict, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(DsAnswer::Response(&m), &zone("stray.example.org."))
    });
    assert_eq!(verdict, None);
    let line = one(&lines);
    assert!(line.contains("reason=denial_not_accepted"), "{line}");
    assert!(line.contains("authority=SOA=1 NSEC3=2"), "{line}");
    assert_eq!(authority_types(&m), "SOA=1 NSEC3=2");
    assert!(
        !line.contains(&base32hex(&[1; 20])),
        "no record owner names: {line}"
    );
}

/// What the line of a denial the library refused says, from the lines of one run.
fn denial_line(response: &Message, zone_name: &str) -> String {
    let (verdict, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(
            DsAnswer::Denial {
                proof: Proof::Bogus,
                response,
            },
            &zone(zone_name),
        )
    });
    assert_eq!(verdict, None, "a refused denial proves nothing");
    let ours: Vec<String> = lines
        .into_iter()
        .filter(|l| l.contains("shows no proof"))
        .collect();
    one(&ours).to_owned()
}

/// The report's case as the validation library hands it over: a NOERROR answer with an empty
/// authority section comes back as a refused denial (`Proof::Bogus`), and the line says the proof
/// is missing, not that it wasn't secure.
#[test]
fn dns_011_a_refused_denial_without_records_says_no_denial_proof() {
    let line = denial_line(&nodata(Vec::new()), "refused-empty.example.org.");
    assert!(line.contains("reason=no_denial_proof"), "{line}");
    assert!(line.contains("authority=none"), "{line}");
    assert!(line.contains("answers=0"), "{line}");
    let line = denial_line(
        &nodata(vec![soa_record("refused-soa.example.org.")]),
        "refused-soa.example.org.",
    );
    assert!(line.contains("reason=no_denial_proof"), "{line}");
    assert!(line.contains("authority=SOA=1"), "{line}");
}

/// A refused denial that holds an NSEC3 (one whose proof wasn't verified, say) is told from a
/// stripped one.
#[test]
fn dns_011_a_refused_denial_with_an_nsec3_says_denial_not_secure() {
    let line = denial_line(
        &nodata(vec![stray_nsec3("example.org.")]),
        "refused-nsec3.example.org.",
    );
    assert!(line.contains("reason=denial_not_secure"), "{line}");
    assert!(line.contains("authority=NSEC3=1"), "{line}");
}

/// A zone's line comes once per `SAID_FOR`, however many answers of it are read.
#[test]
fn dns_011_the_ds_answer_line_is_said_once_per_zone_for_a_while() {
    let m = nodata(Vec::new());
    let ((), lines) = said_at(tracing::Level::DEBUG, || {
        for _ in 0..50 {
            let _ = ds_denial_verdict(DsAnswer::Response(&m), &zone("repeats.example.org."));
        }
        let _ = ds_denial_verdict(DsAnswer::Response(&m), &zone("other.example.org."));
    });
    let lines: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("shows no proof"))
        .collect();
    assert_eq!(lines.len(), 2, "one per zone: {lines:?}");
}

/// The memory is bounded, forgets a zone after `SAID_FOR`, and a full table drops the entry whose
/// wait ends first.
#[test]
fn dns_011_the_ds_answer_line_memory_is_bounded() {
    let said = Said::default();
    let t0 = Instant::now();
    assert!(said.due("a.", t0));
    assert!(!said.due("a.", t0 + SAID_FOR / 2));
    assert!(
        said.due("a.", t0 + SAID_FOR + Duration::from_secs(1)),
        "due again"
    );
    let full = Said::default();
    for (i, ms) in (0..MAX_SAID).zip(0_u64..) {
        // The earlier the zone, the earlier its wait ends.
        assert!(full.due(&format!("z{i}."), t0 + Duration::from_millis(ms)));
    }
    // Full of zones still waiting: the one whose wait ends first makes room, so a new zone is
    // never starved by the others (and the table stays at `MAX_SAID`).
    assert!(
        full.due("one-more.", t0 + Duration::from_secs(1)),
        "a full table makes room for the new zone"
    );
    assert!(
        !full.due("one-more.", t0 + Duration::from_secs(2)),
        "now waiting"
    );
    assert!(
        !full.due(&format!("z{}.", MAX_SAID - 1), t0 + Duration::from_secs(2)),
        "a later one is still waiting"
    );
    assert!(
        full.due("z0.", t0 + Duration::from_secs(2)),
        "the earliest one was the one to go"
    );
    assert!(
        full.due("z1.", t0 + SAID_FOR + Duration::from_secs(5)),
        "expired ones are due"
    );
}

/// Nothing is said, and nothing is remembered, unless debug lines are on.
#[test]
fn dns_011_the_ds_answer_line_needs_debug_logging() {
    let m = nodata(Vec::new());
    let (verdict, lines) = said_at(tracing::Level::INFO, || {
        ds_denial_verdict(DsAnswer::Response(&m), &zone("quiet.example.org."))
    });
    assert_eq!(verdict, None);
    assert!(lines.is_empty(), "{lines:?}");
    let (_, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(DsAnswer::Response(&m), &zone("quiet.example.org."))
    });
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("shows no proof"))
            .count(),
        1
    );
}

/// An answer that proves something says nothing: a DS that is there, and an unsigned delegation
/// shown by a signed denial that shows the cut.
#[test]
fn dns_011_an_answer_with_a_proof_is_not_described() {
    let mut ds = Message::response(1, OpCode::Query);
    let data = RData::DNSSEC(DNSSECRData::DS(hickory_net::proto::dnssec::rdata::DS::new(
        1,
        hickory_net::proto::dnssec::Algorithm::RSASHA256,
        hickory_net::proto::dnssec::DigestType::SHA256,
        vec![0; 32],
    )));
    let mut r = Record::from_rdata(zone("signed.example.org."), 300, data);
    r.proof = Proof::Secure;
    ds.answers.push(r);
    let (verdict, lines) = said_at(tracing::Level::DEBUG, || {
        ds_denial_verdict(DsAnswer::Response(&ds), &zone("signed.example.org."))
    });
    assert_eq!(verdict, Some(true));
    assert!(
        lines.iter().all(|l| !l.contains("shows no proof")),
        "{lines:?}"
    );
}

/// The line builder alone: the flags and the code are read from the answer; the reason words are
/// fixed ones.
#[test]
fn dns_011_the_ds_answer_line_carries_the_flags_and_the_code() {
    let mut m = nodata(Vec::new());
    m.metadata.authoritative = true;
    m.metadata.authentic_data = true;
    m.metadata.response_code = ResponseCode::NXDomain;
    let said = Said::default();
    let ((), lines) = said_at(tracing::Level::DEBUG, || {
        say_if_due(
            &said,
            &zone("flags.example.org."),
            &m,
            Why::DenialNotSecure,
            Instant::now(),
        );
    });
    let line = one(&lines);
    for part in [
        "reason=denial_not_secure",
        "rcode=NXDomain",
        "aa=true",
        "ad=true",
    ] {
        assert!(line.contains(part), "{part} in {line}");
    }
    assert_eq!(Why::NoDenialProof.word(), "no_denial_proof");
    assert_eq!(Why::DenialNotAccepted.word(), "denial_not_accepted");
}
