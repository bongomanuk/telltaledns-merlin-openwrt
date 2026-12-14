// REQ: UPS-014 (ADR-277) — the probes of a failover test: each backup is asked directly (never
// through the group) for lookups of made-up names under `example.com`, an answer passes when its
// code is NOERROR or NXDOMAIN, a failure is one of a fixed set of words (never an error's text),
// the verdict comes from the probes alone, and a run of probes only moves no household name.
// The fake backups are in-process UDP sockets that count and record what they are asked; the
// regular member is a socket nobody answers on, and the tests read it to prove it was not asked.
// The probes are spread over a short pace the tests give (`start_inner`), so no test waits for the
// length of a real test; a wait is a bounded poll for a condition, never a fixed sleep (the two
// short sleeps that prove that nothing was sent say so).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;

use telltale_proto::{ResponseBuilder, parse_query};
use telltale_upstream::{Endpoint, Router, Strategy};
use tokio::net::UdpSocket;

use super::*;

/// What a fake backup does with a query.
#[derive(Clone, Copy)]
enum Mode {
    /// Answers with this code, after this long.
    Answer(u16, Duration),
    /// Never answers.
    Silent,
}

const NOW: Duration = Duration::ZERO;

/// A fake backup and what it was asked.
struct Stub {
    addr: SocketAddr,
    asked: Arc<AtomicUsize>,
    names: Arc<Mutex<Vec<String>>>,
    /// The type, the class and the DO bit of each query, in the order they came.
    shapes: Arc<Mutex<Vec<(u16, u16, bool)>>>,
}

impl Stub {
    fn count(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

fn reply(req: &[u8], rc: u16) -> Option<Vec<u8>> {
    let q = parse_query(req).ok()?;
    let mut out = [0_u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rc).ok()?;
    if rc == rcode::NOERROR {
        b.answer_a(300, Ipv4Addr::new(192, 0, 2, 7)).ok()?;
    }
    let len = b.finish(None).ok()?;
    Some(out[..len].to_vec())
}

async fn stub(mode: Mode) -> Stub {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let names = Arc::new(Mutex::new(Vec::new()));
    let shapes = Arc::new(Mutex::new(Vec::new()));
    let (n, log, shape_log) = (Arc::clone(&asked), Arc::clone(&names), Arc::clone(&shapes));
    tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            let req = buf[..len].to_vec();
            if let Ok(q) = parse_query(&req) {
                log.lock().unwrap().push(q.qname.display().to_string());
                shape_log.lock().unwrap().push((
                    q.qtype,
                    q.qclass,
                    q.edns.as_ref().is_some_and(|e| e.dnssec_ok),
                ));
            }
            n.fetch_add(1, Ordering::SeqCst);
            let sock = Arc::clone(&sock);
            tokio::spawn(async move {
                if let Mode::Answer(rc, delay) = mode {
                    tokio::time::sleep(delay).await;
                    if let Some(r) = reply(&req, rc) {
                        let _ = sock.send_to(&r, peer).await;
                    }
                }
            });
        }
    });
    Stub {
        addr,
        asked,
        names,
        shapes,
    }
}

fn up(id: u16, name: &str, addr: SocketAddr) -> Arc<Upstream> {
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    Arc::new(Upstream::new(id, name, ep, Duration::from_millis(2000), 1).unwrap())
}

/// A node with the group `default` (member `quad9`, the backups `backup1`, `backup2`, ... that
/// answer as the modes say) and the group `plain` (one member, no backup).
struct Rig {
    src: Arc<Sources>,
    group: Arc<Group>,
    member: Arc<Upstream>,
    backups: Vec<Arc<Upstream>>,
    stubs: Vec<Stub>,
    /// Where the regular member sends: a datagram that arrives here is a query it was asked.
    member_socket: std::net::UdpSocket,
    _dir: tempfile::TempDir,
}

async fn rig(modes: &[Mode]) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let member_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    member_socket.set_nonblocking(true).unwrap();
    let at = member_socket.local_addr().unwrap();
    let member = up(1, "quad9", at);
    let (mut stubs, mut backups) = (Vec::new(), Vec::new());
    for (i, mode) in modes.iter().enumerate() {
        let s = stub(*mode).await;
        backups.push(up(
            u16::try_from(i + 2).unwrap(),
            &format!("backup{}", i + 1),
            s.addr,
        ));
        stubs.push(s);
    }
    let group = Arc::new(
        Group::new("default", vec![Arc::clone(&member)], Strategy::Failover)
            .with_backups(backups.clone()),
    );
    let plain = Arc::new(Group::new(
        "plain",
        vec![up(99, "google", at)],
        Strategy::Failover,
    ));
    let src = Arc::new(crate::http::tests::sources_in(dir.path()));
    src.pipeline.reload(
        Arc::new(Router::from_groups(vec![Arc::clone(&group), plain])),
        crate::pipeline::Policy::default(),
    );
    Rig {
        src,
        group,
        member,
        backups,
        stubs,
        member_socket,
        _dir: dir,
    }
}

/// Nothing was asked of the regular member.
fn assert_member_not_asked(r: &Rig) {
    let mut buf = [0_u8; 512];
    assert_eq!(
        r.member_socket.recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "the regular member was asked something"
    );
}

fn request(group: &str, probes: bool, only: bool, dry_run: bool) -> FailoverTestWrite {
    FailoverTestWrite {
        group: group.into(),
        for_secs: 15,
        reason: "do the backups answer?".into(),
        by: "olga".into(),
        dry_run,
        probes,
        probes_only: only,
    }
}

/// Starts a test the way the node does, with the probes spread over `pace`.
async fn start(r: &Rig, probes: bool, only: bool, pace: Duration) -> FailoverTestStart {
    start_inner(
        Arc::clone(&r.src),
        request("default", probes, only, false),
        Some(pace),
    )
    .await
    .unwrap()
}

/// The probes that have come back for the test that runs.
fn rows(src: &Sources) -> Vec<FailoverTestProbe> {
    lock(&src.failover_tests.running)
        .as_ref()
        .map(|r| r.probes.clone())
        .unwrap_or_default()
}

fn is_running(src: &Sources) -> bool {
    lock(&src.failover_tests.running).is_some()
}

/// Waits (at most 10 s) until `ok` holds.
async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn counter(src: &Sources, result: &str) -> u64 {
    let mut w = telltale_telemetry::prom::PromWriter::new();
    render(src, &mut w);
    let series = format!("telltale_failover_tests_total{{result=\"{result}\"}} ");
    w.finish()
        .lines()
        .find_map(|l| l.strip_prefix(&series)?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no series {series}"))
}

fn ok_answer() -> Mode {
    Mode::Answer(rcode::NOERROR, Duration::ZERO)
}

/// A header-only response with this code.
fn header(rc: u8) -> Vec<u8> {
    vec![0, 1, 0x80, rc, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// REQ: UPS-014 (ADR-277) — an answer passes when its code is NOERROR or NXDOMAIN; REFUSED and
/// SERVFAIL fail with their own words, any other code is `other`, an answer that is not a message is
/// `bad_answer`; a failure is one of a fixed set of words and never carries an error's text (an
/// error's text can carry an address).
#[test]
fn ups_014_a_probe_is_judged_by_the_answer_code_and_the_failure_kind() {
    assert_eq!(probe_result(&Ok(header(0))), "ok", "NOERROR");
    assert_eq!(probe_result(&Ok(header(3))), "ok", "NXDOMAIN");
    assert_eq!(probe_result(&Ok(header(5))), "refused");
    assert_eq!(probe_result(&Ok(header(2))), "servfail");
    for rc in [1, 4, 9] {
        assert_eq!(probe_result(&Ok(header(rc))), "other", "rcode {rc}");
    }
    assert_eq!(probe_result(&Ok(vec![1, 2, 3])), "bad_answer");
    assert_eq!(probe_result(&Ok(Vec::new())), "bad_answer");
    assert_eq!(probe_result(&Err(ExchangeError::Timeout)), "timeout");
    let io = std::io::Error::other("connect to 192.0.2.7:53 refused");
    assert_eq!(probe_result(&Err(ExchangeError::Io(io))), "network");
    assert_eq!(probe_result(&Err(ExchangeError::Unresolved)), "network");
    assert_eq!(probe_result(&Err(ExchangeError::BadResponse)), "bad_answer");
    assert_eq!(probe_result(&Err(ExchangeError::Lame)), "servfail");
}

/// REQ: UPS-014 (ADR-277) — a probe goes straight to the backup it is for: NOERROR and NXDOMAIN
/// pass, REFUSED and SERVFAIL fail with their words, a silent backup fails with `timeout`; the row
/// names the backup and holds the milliseconds the node measured; the backup was asked once, for a
/// made-up name under `example.com`, and the regular member was not asked.
#[tokio::test]
async fn ups_014_a_probe_asks_the_backup_directly_and_judges_the_answer() {
    let r = rig(&[
        ok_answer(),
        Mode::Answer(rcode::NXDOMAIN, Duration::ZERO),
        Mode::Answer(rcode::REFUSED, Duration::ZERO),
        Mode::Answer(rcode::SERVFAIL, Duration::ZERO),
        Mode::Silent,
    ])
    .await;
    let want = ["ok", "ok", "refused", "servfail", "timeout"];
    for (i, up) in r.backups.iter().enumerate() {
        let row = probe(up, Duration::from_millis(300)).await;
        assert_eq!(row.backup, format!("backup{}", i + 1));
        assert_eq!(row.result, want[i], "{}", row.backup);
        assert!(row.ms.is_finite() && row.ms >= 0.0, "{row:?}");
        assert_eq!(r.stubs[i].count(), 1, "{}", row.backup);
        let names = r.stubs[i].names.lock().unwrap().clone();
        let name = names[0].trim_end_matches('.');
        let label = name.strip_suffix(".example.com").unwrap_or_else(|| {
            panic!("a name under example.com expected, got {name}");
        });
        assert!(label.len() >= 12, "{label}");
        // A plain lookup: type A (1), class IN (1), the DO bit off.
        let shapes = r.stubs[i].shapes.lock().unwrap().clone();
        assert_eq!(shapes, [(1, 1, false)], "{}", row.backup);
    }
    let silent = probe(&r.backups[4], Duration::from_millis(100)).await;
    assert!(
        silent.ms >= 90.0,
        "a silent backup is waited for: {silent:?}"
    );
    assert_member_not_asked(&r);
}

/// REQ: UPS-014 (ADR-277) — a backup that answers slowly (300 ms here, where a client's own query
/// hedges at a second) still passes: the probe waits for the backup's own time, at most five
/// seconds.
#[tokio::test]
async fn ups_014_a_slow_backup_still_passes_its_probe() {
    let r = rig(&[Mode::Answer(rcode::NOERROR, Duration::from_millis(300))]).await;
    let row = probe(&r.backups[0], probe_timeout(&r.backups[0])).await;
    assert_eq!(row.result, "ok", "{row:?}");
    assert!(row.ms >= 290.0, "{row:?}");
    assert!(probe_timeout(&r.backups[0]) <= PROBE_LIMIT);
}

/// REQ: UPS-014 (ADR-277) — a failure's row names the failure by a word: a refused connection is
/// `network`, and nothing of the address or the error's text is in the row or in a result that holds
/// it.
#[tokio::test]
async fn ups_014_a_probe_failure_carries_no_address_text() {
    let ep = Endpoint::parse("tcp://127.0.0.1:1").unwrap();
    let dead = Arc::new(Upstream::new(7, "dead", ep, Duration::from_millis(400), 1).unwrap());
    let row = probe(&dead, Duration::from_millis(400)).await;
    assert!(
        ["network", "timeout"].contains(&row.result.as_str()),
        "{row:?}"
    );
    let json = serde_json::to_string(&row).unwrap();
    for text in ["127.0.0.1", "refused", "os error", "connect"] {
        assert!(!json.contains(text), "{text} in {json}");
    }
    assert!(json.starts_with(r#"{"backup":"dead","result":""#), "{json}");
}

/// REQ: UPS-014 (ADR-277) — a made-up name has a random label of at least 12 letters and digits
/// under `example.com`, and it parses.
#[test]
fn ups_014_a_probe_name_is_made_up_under_example_com() {
    let (a, b) = (probe_name(), probe_name());
    assert_ne!(a, b);
    for n in [&a, &b] {
        let label = n.strip_suffix(".example.com").expect("under example.com");
        assert!(label.len() >= 12, "{n}");
        assert!(
            label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "{n}"
        );
        assert!(NameBuf::from_presentation(n).is_ok(), "{n}");
    }
}

/// REQ: UPS-014 (ADR-277) — at most 3 probes to a backup and 6 in all: one backup gets 3, two get 3
/// each, three get 2 each, four get 1 each (4 in all), seven get 1 each for the first six; the first
/// probe is at the start, the others spread over the time, in order, and every probed backup is
/// asked at least once.
#[test]
fn ups_014_the_probes_are_at_most_six_and_each_backup_gets_at_least_one() {
    let span = Duration::from_secs(60);
    let planned: Vec<usize> = (0..=7).map(probes_planned).collect();
    assert_eq!(planned, [0, 3, 6, 6, 4, 5, 6, 6]);
    for n in 0..=40_usize {
        let slots = schedule(n, span);
        assert_eq!(slots.len(), probes_planned(n), "{n} backups");
        assert!(slots.len() <= 6, "{n} backups: {}", slots.len());
        let probed = n.min(6);
        for b in 0..probed {
            let mine = slots.iter().filter(|s| s.backup == b).count();
            assert!((1..=3).contains(&mine), "{n} backups, backup {b}: {mine}");
        }
        assert!(slots.iter().all(|s| s.backup < probed), "{n} backups");
        assert!(
            slots.windows(2).all(|w| w[0].at <= w[1].at),
            "{n} backups: in order"
        );
        assert!(slots.iter().all(|s| s.at < span), "{n} backups: in time");
        if let Some(first) = slots.first() {
            assert_eq!(first.at, NOW, "{n} backups: the first is at the start");
        }
    }
    let one = schedule(1, span);
    assert_eq!(
        one.iter().map(|s| s.at.as_secs()).collect::<Vec<_>>(),
        [0, 20, 40]
    );
    let two = schedule(2, span);
    assert_eq!(
        two.iter().map(|s| s.backup).collect::<Vec<_>>(),
        [0, 1, 0, 1, 0, 1],
        "every round asks each backup once"
    );
}

/// REQ: UPS-014 (ADR-277) — the verdict comes from the probes alone: all passed, some, none, or no
/// probes; the same per backup.
#[test]
fn ups_014_the_verdict_comes_from_the_probes_alone() {
    let p = |backup: &str, result: &str| FailoverTestProbe {
        backup: backup.into(),
        result: result.into(),
        ms: 1.0,
    };
    assert_eq!(verdict_of(&[], None), "no_probes");
    assert_eq!(verdict_of(&[], Some("a")), "no_probes");
    let all = [p("a", "ok"), p("a", "ok"), p("b", "ok")];
    assert_eq!(verdict_of(&all, None), "passed");
    let none = [p("a", "timeout"), p("b", "refused")];
    assert_eq!(verdict_of(&none, None), "failed");
    let some = [p("a", "ok"), p("a", "ok"), p("b", "servfail")];
    assert_eq!(verdict_of(&some, None), "partly");
    assert_eq!(verdict_of(&some, Some("a")), "passed");
    assert_eq!(verdict_of(&some, Some("b")), "failed");
    assert_eq!(verdict_of(&some, Some("c")), "no_probes");
    let mixed = [p("a", "ok"), p("a", "timeout")];
    assert_eq!(verdict_of(&mixed, Some("a")), "partly");
    assert_eq!(verdict_word(0, 0), "no_probes");
    assert_eq!(verdict_word(3, 3), "passed");
    assert_eq!(verdict_word(0, 3), "failed");
    assert_eq!(verdict_word(1, 3), "partly");
}

/// REQ: UPS-014 (ADR-277) — a test with two backups probes each one (the second too), 3 times each,
/// asks the group's regular member nothing, and its result has every probe's row, the verdict per
/// backup and overall, and a sentence that says what the probes came to.
#[tokio::test]
async fn ups_014_every_backup_is_probed_and_the_result_holds_the_rows() {
    let r = rig(&[ok_answer(), ok_answer()]).await;
    let start = start(&r, true, false, Duration::from_millis(60)).await;
    assert!(start.probes && !start.probes_only);
    assert_eq!(start.probes_planned, 6);
    until("six probes", || rows(&r.src).len() == 6).await;
    let live = status(&r.src).await.active.expect("a test runs");
    assert_eq!(live.probe_results.len(), 6);
    assert_eq!((live.probes_planned, live.verdict.as_str()), (6, "passed"));
    let res = end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(res.probe_results.len(), 6);
    for b in ["backup1", "backup2"] {
        assert_eq!(
            res.probe_results.iter().filter(|p| p.backup == b).count(),
            3,
            "{b}"
        );
    }
    assert!(res.probe_results.iter().all(|p| p.result == "ok"));
    assert_eq!(res.verdict, "passed");
    assert!(!res.probes_only);
    let verdicts: Vec<_> = res
        .upstreams
        .iter()
        .map(|u| (u.name.as_str(), u.verdict.as_deref()))
        .collect();
    assert_eq!(
        verdicts,
        [
            ("backup1", Some("passed")),
            ("backup2", Some("passed")),
            ("quad9", None)
        ]
    );
    assert!(
        res.summary
            .contains("Probes (direct lookups of made-up names): 6 of 6 passed (passed)"),
        "{}",
        res.summary
    );
    assert!(
        res.summary.contains("backup1 3 of 3; backup2 3 of 3"),
        "{}",
        res.summary
    );
    for s in &r.stubs {
        assert_eq!(s.count(), 3);
    }
    assert_member_not_asked(&r);
}

/// REQ: UPS-014 (ADR-277) — a backup that fails its probes fails its own verdict, the other
/// backup's passes, the overall verdict is `partly`, the kinds of failure are named, and nothing of
/// an address is in the result.
#[tokio::test]
async fn ups_014_a_failing_backup_makes_the_verdict_partly() {
    let r = rig(&[ok_answer(), Mode::Answer(rcode::REFUSED, Duration::ZERO)]).await;
    start(&r, true, false, Duration::from_millis(60)).await;
    until("six probes", || rows(&r.src).len() == 6).await;
    let res = end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(res.verdict, "partly");
    let by = |n: &str| {
        res.upstreams
            .iter()
            .find(|u| u.name == n)
            .and_then(|u| u.verdict.clone())
    };
    assert_eq!(by("backup1").as_deref(), Some("passed"));
    assert_eq!(by("backup2").as_deref(), Some("failed"));
    assert!(
        res.summary.contains("backup2 0 of 3 (refused)"),
        "{}",
        res.summary
    );
    let json = serde_json::to_string(&res).unwrap();
    assert!(!json.contains("127.0.0.1"), "{json}");
}

/// REQ: UPS-014 (ADR-277) — no probe is sent in a dry run (which starts nothing: no test, no task)
/// or when probes are off (the test runs, the verdict is `no_probes`). The two short sleeps give a
/// probe that wrongly started time to arrive: the first would be at once.
#[tokio::test]
async fn ups_014_no_probe_is_sent_in_a_dry_run_or_with_probes_off() {
    let r = rig(&[ok_answer()]).await;
    for only in [false, true] {
        let dry = start_inner(
            Arc::clone(&r.src),
            request("default", true, only, true),
            Some(Duration::from_millis(20)),
        )
        .await
        .unwrap();
        assert!(dry.dry_run && dry.probes, "{dry:?}");
        assert!(dry.probes_planned > 0, "a dry run says what it would send");
        assert!(!is_running(&r.src), "a dry run starts nothing");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.stubs[0].count(), 0, "a dry run sent a probe");
    assert!(r.group.failover_test_left(Instant::now()).is_none());

    let off = start(&r, false, false, Duration::from_millis(20)).await;
    assert!(!off.probes);
    assert_eq!(off.probes_planned, 0);
    assert!(
        !off.preview.contains("lookups of made-up names"),
        "{}",
        off.preview
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(r.stubs[0].count(), 0, "probes off sent a probe");
    let res = end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(res.verdict, "no_probes");
    assert_eq!(res.probe_results, Vec::<FailoverTestProbe>::new());
    assert_eq!(res.upstreams[0].verdict.as_deref(), Some("no_probes"));
    assert!(res.summary.contains("Probes were off."), "{}", res.summary);
}

/// REQ: UPS-014 (ADR-277) — a test ended early queues no more probes: its task is aborted (the
/// handle is finished once the runtime has run it) and no row is added afterwards; the probes that
/// came back are in the result.
#[tokio::test]
async fn ups_014_ending_a_test_early_stops_the_probes_still_to_come() {
    let r = rig(&[ok_answer()]).await;
    // The real pace: the first probe at the start, the others 5 and 10 seconds later.
    apply(
        Arc::clone(&r.src),
        request("default", true, false, false),
        None,
    )
    .await
    .unwrap();
    until("the first probe", || rows(&r.src).len() == 1).await;
    let prober = lock(&r.src.failover_tests.running)
        .as_ref()
        .and_then(|t| t.prober.clone())
        .expect("a prober");
    assert!(!prober.is_finished());
    let res = end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(res.probe_results.len(), 1);
    assert_eq!(res.ended_by, "ended_early");
    let end = Instant::now() + Duration::from_secs(5);
    while !prober.is_finished() {
        assert!(Instant::now() < end, "the prober was not stopped");
        tokio::task::yield_now().await;
    }
    assert_eq!(r.stubs[0].count(), 1);
    assert!(
        !push_probe(
            &r.src,
            &res.id,
            FailoverTestProbe {
                backup: "backup1".into(),
                result: "ok".into(),
                ms: 1.0
            }
        ),
        "a probe that comes back after the end is dropped"
    );
}

/// REQ: UPS-014 (ADR-277) — a run of probes only: no deadline is stored in the group and no member
/// moves, it is allowed in maintenance and with a regular upstream whose breaker is open, it ends by
/// itself when the last probe is back (`done`), it is counted like a test (started and completed),
/// its result says that no household name moved, and its summary and markers say probes.
#[tokio::test]
async fn ups_014_probes_only_moves_nothing_and_ends_when_the_probes_are_done() {
    let r = rig(&[ok_answer()]).await;
    open_member(&r);
    let window = crate::maintenance::Window {
        until_ms: now_ms() + 60_000,
        since_ms: now_ms(),
        reason: "disk swap".into(),
        by: "olga".into(),
        handover: false,
        drill: None,
    };
    r.src.maintenance.start(window).unwrap();
    let start = start(&r, true, true, Duration::from_secs(1)).await;
    assert!(start.probes && start.probes_only, "{start:?}");
    assert_eq!(start.probes_planned, 3);
    assert_eq!(
        start
            .checks
            .iter()
            .map(|c| c.code.as_str())
            .collect::<Vec<_>>(),
        ["no_test"],
        "only one run at a time is checked"
    );
    assert!(
        start.preview.contains("No household name moves"),
        "{}",
        start.preview
    );
    assert!(
        r.group.failover_test_left(Instant::now()).is_none(),
        "no deadline is stored in the group"
    );
    // Maintenance doesn't end it: its look finds it still running.
    let id = lock(&r.src.failover_tests.running)
        .as_ref()
        .map(|t| t.id.clone())
        .unwrap();
    assert!(tick_for(&r.src, &id, Instant::now(), now_ms()).await);
    let live = status(&r.src).await.active.expect("it runs");
    assert!(live.probes_only);
    assert!(
        live.status_line.starts_with("Failover probes on"),
        "{}",
        live.status_line
    );
    assert!(live.seconds_left > 0 && live.seconds_left <= 15);
    until("it ends by itself", || !is_running(&r.src)).await;
    let res = status(&r.src).await.recent.remove(0);
    assert_eq!(res.ended_by, "done");
    assert!(res.probes_only);
    assert_eq!(res.probe_results.len(), 3);
    assert_eq!(res.verdict, "passed");
    assert_eq!(
        res.household,
        "No household name moved: only the probes ran."
    );
    assert!(
        res.summary.contains("the probes ran for")
            && res.summary.contains("the last probe came back"),
        "{}",
        res.summary
    );
    assert!(r.group.failover_test_left(Instant::now()).is_none());
    assert_eq!(
        [
            counter(&r.src, "started"),
            counter(&r.src, "completed"),
            counter(&r.src, "ended_early"),
            counter(&r.src, "interrupted")
        ],
        [1, 1, 0, 0]
    );
    assert_member_not_asked(&r);
    assert_eq!(r.stubs[0].count(), 3);
}

/// Opens the breaker of the regular member.
fn open_member(r: &Rig) {
    let now = Instant::now();
    for _ in 0..3 {
        r.member.health.record(false, Duration::from_millis(1), now);
    }
    assert_eq!(r.member.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-014 (ADR-277) — a run of probes only is refused for an unknown group and for a group
/// without backups (422), and while a test or probes already run on the node (409, the words say
/// which); a dry run lists only that check. Ending it early returns its result.
#[tokio::test]
async fn ups_014_probes_only_is_refused_only_for_what_cannot_run() {
    let r = rig(&[ok_answer()]).await;
    for (group, what) in [("nope", "unknown"), ("plain", "no backups")] {
        let e = start_inner(Arc::clone(&r.src), request(group, true, true, false), None)
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.status),
            (Code::FailoverTestRequest, 422),
            "{what}"
        );
    }
    assert!(!is_running(&r.src));
    start(&r, true, true, Duration::from_secs(5)).await;
    let e = start_inner(
        Arc::clone(&r.src),
        request("default", false, false, false),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestActive, 409));
    assert!(e.detail.contains("failover probes"), "{}", e.detail);
    let e = start_inner(
        Arc::clone(&r.src),
        request("default", true, true, false),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestActive, 409));
    let dry = start_inner(
        Arc::clone(&r.src),
        request("default", true, true, true),
        None,
    )
    .await
    .unwrap();
    let failing: Vec<_> = dry
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.code.as_str())
        .collect();
    assert_eq!(failing, ["no_test"]);
    let res = end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(
        (res.ended_by.as_str(), res.probes_only),
        ("ended_early", true)
    );
    assert_eq!(counter(&r.src, "ended_early"), 1);
    // A test that runs refuses probes too, and says so.
    let full = start(&r, false, false, Duration::from_secs(5)).await;
    assert!(!full.probes_only);
    let e = start_inner(
        Arc::clone(&r.src),
        request("default", true, true, false),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestActive, 409));
    assert!(e.detail.contains("a failover test"), "{}", e.detail);
    end_now(Arc::clone(&r.src), "vic".into(), None)
        .await
        .unwrap();
}

/// REQ: UPS-014 (ADR-277) — the preview says what is sent: a test with probes adds a sentence
/// naming the number and the backups (the test without them says what part 1 pinned), and a run of
/// probes only says in a sentence that no household name moves.
#[test]
fn ups_014_the_preview_says_what_the_probes_send() {
    let backups = ["cloudflare".to_owned()];
    let members = ["quad9".to_owned()];
    let plain = preview(15, "pi", "default", &backups, &members, 0, false);
    let with = preview(15, "pi", "default", &backups, &members, 3, false);
    assert!(with.starts_with(&plain), "{with}");
    assert!(
        with.ends_with("It also sends 3 lookups of made-up names under example.com straight to cloudflare, spread over the test: the verdict comes from them, so a node with little traffic still gets one."),
        "{with}"
    );
    let only = preview(15, "pi", "default", &backups, &members, 3, true);
    assert_eq!(
        only,
        "For up to 15 seconds pi sends 3 lookups of made-up names under example.com straight to cloudflare, the backup of the group `default`, and says whether they answered. No household name moves: the group keeps asking its upstreams in the usual order. Nothing is saved to the configuration."
    );
    assert_eq!(
        started_text("pi", "default", 15, true),
        "failover probes of group default on pi for up to 15 s"
    );
    assert_eq!(
        ended_text("pi", "default", 9, Why::Done, true),
        "failover probes of group default on pi ended after 9 s: the last probe came back"
    );
}
