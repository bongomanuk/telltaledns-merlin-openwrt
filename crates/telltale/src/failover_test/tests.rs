// REQ: UPS-014 (ADR-277) — the failover test's controller: the one test a node runs, its checks, its
// end (by its time, by someone, by a rebuilt router, by maintenance), the exact figures, the
// counters, and the peer call's errors. The steps take the time they are given, so no test
// sleeps. A test sends nothing to an upstream: every upstream of the fixture is a UDP port nobody
// answers on, and the test reads that port to prove it.

use std::net::UdpSocket;

use telltale_upstream::{Endpoint, Router, Strategy};

use super::*;

const MS: Duration = Duration::from_millis(1);

struct Fixture {
    src: Arc<Sources>,
    group: Arc<Group>,
    /// A second group that has a backup of its own.
    other: Arc<Group>,
    quad9: Arc<Upstream>,
    cloudflare: Arc<Upstream>,
    /// Where every upstream sends: a datagram that arrives here is a query that was sent.
    socket: UdpSocket,
    _dir: tempfile::TempDir,
}

fn upstream(id: u16, name: &str, port: u16) -> Arc<Upstream> {
    let ep = Endpoint::parse(&format!("udp://127.0.0.1:{port}")).unwrap();
    Arc::new(Upstream::new(id, name, ep, Duration::from_millis(400), 1).unwrap())
}

fn install(src: &Sources, groups: Vec<Arc<Group>>) {
    src.pipeline.reload(
        Arc::new(Router::from_groups(groups)),
        crate::pipeline::Policy::default(),
    );
}

/// A node with the group `default` (member `quad9`, backup `cloudflare`), the group `other` (member
/// `adguard`, backup `dns4`), the group `plain` (one member, no backup) and, with `sharing`, the
/// group `kids`, which uses `quad9` too.
fn fixture(sharing: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let port = socket.local_addr().unwrap().port();
    let (quad9, cloudflare, google) = (
        upstream(1, "quad9", port),
        upstream(2, "cloudflare", port),
        upstream(3, "google", port),
    );
    let group = Arc::new(
        Group::new("default", vec![Arc::clone(&quad9)], Strategy::Failover)
            .with_backups(vec![Arc::clone(&cloudflare)]),
    );
    let other = Arc::new(
        Group::new(
            "other",
            vec![upstream(4, "adguard", port)],
            Strategy::Failover,
        )
        .with_backups(vec![upstream(5, "dns4", port)]),
    );
    let mut groups = vec![
        Arc::clone(&group),
        Arc::clone(&other),
        Arc::new(Group::new("plain", vec![google], Strategy::Failover)),
    ];
    if sharing {
        groups.push(Arc::new(Group::new(
            "kids",
            vec![Arc::clone(&quad9)],
            Strategy::Failover,
        )));
    }
    let src = Arc::new(crate::http::tests::sources_in(dir.path()));
    install(&src, groups);
    Fixture {
        src,
        group,
        other,
        quad9,
        cloudflare,
        socket,
        _dir: dir,
    }
}

fn write(group: &str, secs: u32, dry_run: bool) -> FailoverTestWrite {
    FailoverTestWrite {
        group: group.into(),
        for_secs: secs,
        reason: "do the backups answer?".into(),
        by: "olga".into(),
        dry_run,
        // The part-1 tests send nothing to an upstream; the probe tests turn the probes on.
        probes: false,
        probes_only: false,
    }
}

/// The running test's ID, deadline, and end (Unix ms).
fn running(src: &Sources) -> Option<(String, Instant, u64)> {
    lock(&src.failover_tests.running)
        .as_ref()
        .map(|r| (r.id.clone(), r.deadline, r.until_ms))
}

/// No query reached an upstream.
fn assert_no_query(f: &Fixture) {
    let mut buf = [0_u8; 512];
    assert_eq!(
        f.socket.recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a query was sent to an upstream"
    );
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

fn open_breaker(up: &Upstream) {
    let now = Instant::now();
    for _ in 0..3 {
        up.health.record(false, MS, now);
    }
    assert_eq!(up.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-014 (ADR-277) — a test runs for its time and ends by itself: the group asks its
/// backups first meanwhile, a second test is refused while it runs, the task's look one tick before
/// the deadline leaves it, the look at the deadline ends it with `expired`, the result is kept, and
/// the group's own deadline is cleared (the check is the real clock's: still 15 s ahead when the
/// controller ended it).
#[tokio::test]
async fn ups_014_a_started_test_runs_its_time_and_ends_by_itself() {
    let f = fixture(false);
    let start = apply(Arc::clone(&f.src), write("default", 15, false), None)
        .await
        .unwrap();
    assert!(!start.id.is_empty() && !start.dry_run);
    assert_eq!((start.group.as_str(), start.for_secs), ("default", 15));
    assert_eq!(start.backups, ["cloudflare"]);
    assert_eq!(start.members, ["quad9"]);
    let codes: Vec<_> = start
        .checks
        .iter()
        .map(|c| (c.code.as_str(), c.ok))
        .collect();
    assert_eq!(
        codes,
        [
            ("maintenance", true),
            ("no_test", true),
            ("members_closed", true),
            ("backup_closed", true)
        ]
    );
    assert!(f.group.failover_test_left(Instant::now()).is_some());

    let state = status(&f.src).await;
    let a = state.active.expect("a test runs");
    assert_eq!(
        (a.id.as_str(), a.group.as_str(), a.by.as_str()),
        (start.id.as_str(), "default", "olga")
    );
    assert!((14..=15).contains(&a.seconds_left), "{}", a.seconds_left);
    assert_eq!(
        a.status_line,
        format!(
            "Failover test on {}: default, {} s left.",
            a.node, a.seconds_left
        )
    );
    assert_eq!(state.recent.len(), 0, "a dry run leaves no result");

    let second = apply(Arc::clone(&f.src), write("default", 30, false), None)
        .await
        .unwrap_err();
    assert_eq!(
        (second.code, second.status),
        (Code::FailoverTestActive, 409)
    );

    let (id, deadline, until_ms) = running(&f.src).unwrap();
    let just_before = deadline.checked_sub(MS).unwrap();
    assert!(
        tick_for(&f.src, &id, just_before, now_ms()).await,
        "a millisecond before its time it runs"
    );
    assert!(f.group.failover_test_left(Instant::now()).is_some());
    assert!(
        !tick_for(&f.src, &id, deadline, until_ms).await,
        "at its time it ends"
    );
    assert!(running(&f.src).is_none());
    assert!(
        f.group.failover_test_left(Instant::now()).is_none(),
        "the group asks in its usual order again"
    );
    let state = status(&f.src).await;
    assert!(state.active.is_none());
    let r = &state.recent[0];
    assert_eq!(
        (
            r.id.as_str(),
            r.ended_by.as_str(),
            r.ran_secs,
            r.for_secs,
            r.by.as_str()
        ),
        (start.id.as_str(), "expired", 15, 15, "olga")
    );
    assert_eq!(
        (counter(&f.src, "started"), counter(&f.src, "completed")),
        (1, 1)
    );
    // A new test can start.
    apply(Arc::clone(&f.src), write("default", 15, false), None)
        .await
        .unwrap();
    assert_no_query(&f);
}

/// REQ: UPS-014 (ADR-277) — ending early returns the result at once (`ended_early`, the one who
/// ended it is not the one who started it), the group's order is the usual one from that moment,
/// and a second end finds nothing.
#[tokio::test]
async fn ups_014_ending_early_returns_the_result_and_a_second_end_finds_nothing() {
    let f = fixture(false);
    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    let r = end_now(Arc::clone(&f.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(
        (
            r.id.as_str(),
            r.ended_by.as_str(),
            r.group.as_str(),
            r.by.as_str()
        ),
        (start.id.as_str(), "ended_early", "default", "olga")
    );
    assert!(r.ran_secs <= 1, "{}", r.ran_secs);
    assert!(f.group.failover_test_left(Instant::now()).is_none());
    let e = end_now(Arc::clone(&f.src), "vic".into(), None)
        .await
        .unwrap_err();
    assert_eq!(e.status, 404, "{e:?}");
    assert_eq!(counter(&f.src, "ended_early"), 1);
    assert_eq!(status(&f.src).await.recent.len(), 1);
}

/// REQ: UPS-014 (ADR-277) — the test is bound to the group it started on: a router rebuilt over new
/// groups (an upstream, a group, a route or a listener changed) ends it as `config_changed`, and
/// the old group's own deadline with it; routes built again over the same groups
/// (`with_routes_from`: a client group's upstreams changed) keep it.
#[tokio::test]
async fn ups_014_a_rebuilt_router_ends_the_test_and_a_route_only_reload_keeps_it() {
    let f = fixture(false);
    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    let kept = f
        .src
        .pipeline
        .current()
        .router
        .with_routes_from(&telltale_config::Config::default())
        .unwrap();
    f.src
        .pipeline
        .reload(Arc::new(kept), crate::pipeline::Policy::default());
    assert!(
        tick_for(&f.src, &start.id, Instant::now(), now_ms()).await,
        "the same groups under new routes: it goes on"
    );
    assert!(running(&f.src).is_some());

    // A rebuilt router has groups of its own, with the same names.
    let rebuilt = Arc::new(
        Group::new("default", vec![Arc::clone(&f.quad9)], Strategy::Failover)
            .with_backups(vec![Arc::clone(&f.cloudflare)]),
    );
    install(&f.src, vec![Arc::clone(&rebuilt)]);
    assert!(!tick_for(&f.src, &start.id, Instant::now(), now_ms()).await);
    assert!(running(&f.src).is_none());
    assert!(
        f.group.failover_test_left(Instant::now()).is_none(),
        "the group that ran it is released"
    );
    let r = &status(&f.src).await.recent[0];
    assert_eq!(r.ended_by, "config_changed");
    assert_eq!(counter(&f.src, "interrupted"), 1);
    // The new group is untouched, and can be tested.
    assert!(rebuilt.failover_test_left(Instant::now()).is_none());
    apply(Arc::clone(&f.src), write("default", 15, false), None)
        .await
        .unwrap();
}

/// REQ: UPS-014, OPS-010 (ADR-277) — a node in maintenance is refused a test (409, the detail says
/// why, a dry run lists the check), and a test running when maintenance starts ends as
/// `maintenance`, the window being the node's own.
#[tokio::test]
async fn ups_014_maintenance_refuses_a_start_and_ends_a_running_test() {
    let f = fixture(false);
    let window = || crate::maintenance::Window {
        until_ms: now_ms() + 60_000,
        since_ms: now_ms(),
        reason: "disk swap".into(),
        by: "olga".into(),
        handover: false,
        drill: None,
    };
    f.src.maintenance.start(window()).unwrap();
    let e = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRefused, 409));
    assert!(e.detail.contains("maintenance"), "{}", e.detail);
    assert!(e.hint.as_deref().unwrap().contains("dryRun=true"), "{e:?}");
    let dry = apply(Arc::clone(&f.src), write("default", 60, true), None)
        .await
        .unwrap();
    let failing: Vec<_> = dry
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.code.as_str())
        .collect();
    assert_eq!(failing, ["maintenance"]);
    f.src.maintenance.end().unwrap();

    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    assert!(tick_for(&f.src, &start.id, Instant::now(), now_ms()).await);
    f.src.maintenance.start(window()).unwrap();
    assert!(!tick_for(&f.src, &start.id, Instant::now(), now_ms()).await);
    assert!(f.group.failover_test_left(Instant::now()).is_none());
    assert_eq!(status(&f.src).await.recent[0].ended_by, "maintenance");
    assert_eq!(counter(&f.src, "interrupted"), 1);
}

/// REQ: UPS-014 (ADR-277) — what the node cannot run is refused with the failover test's own
/// codes: an unknown group and a group without backups are 422, a regular upstream that is not up
/// and no backup that is up are 409 naming the upstreams (the group already fails over, or nothing
/// would answer), a length outside 15 to 300 is 422; none leaves a trace.
#[tokio::test]
async fn ups_014_a_request_the_node_cannot_run_is_refused_with_its_own_code() {
    let f = fixture(false);
    let ask = |g: &str, secs: u32| apply(Arc::clone(&f.src), write(g, secs, false), None);

    let e = ask("nope", 60).await.unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));
    assert!(e.hint.as_deref().unwrap().contains("default"), "{e:?}");
    let e = ask("plain", 60).await.unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));
    assert!(e.detail.contains("no backup upstreams"), "{}", e.detail);
    let e = ask("default", 14).await.unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));
    let e = ask("default", 301).await.unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRequest, 422));

    open_breaker(&f.quad9);
    let e = ask("default", 60).await.unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRefused, 409));
    assert!(e.detail.contains("quad9"), "{}", e.detail);
    assert!(
        e.hint.as_deref().unwrap().contains("members_closed"),
        "{e:?}"
    );
    let dry = apply(Arc::clone(&f.src), write("default", 60, true), None)
        .await
        .unwrap();
    let down: Vec<_> = dry
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.code.as_str())
        .collect();
    assert_eq!(down, ["members_closed"]);

    // A second node, where the backup is the one that is down.
    let f2 = fixture(false);
    open_breaker(&f2.cloudflare);
    let e = apply(Arc::clone(&f2.src), write("default", 60, false), None)
        .await
        .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestRefused, 409));
    assert!(e.detail.contains("cloudflare"), "{}", e.detail);
    assert!(
        e.hint.as_deref().unwrap().contains("backup_closed"),
        "{e:?}"
    );

    for g in [&f, &f2] {
        assert!(running(&g.src).is_none(), "a refusal starts nothing");
        assert!(g.group.failover_test_left(Instant::now()).is_none());
        assert_eq!(counter(&g.src, "started"), 0);
        assert_eq!(status(&g.src).await.recent.len(), 0);
        assert_no_query(g);
    }
}

/// REQ: UPS-014 (ADR-277) — a dry run is a pure read: every check, the preview, no ID; nothing is
/// stored, nothing is counted, no upstream is asked, and a test already running is not touched (its
/// check says so).
#[tokio::test]
async fn ups_014_a_dry_run_is_a_pure_read() {
    let f = fixture(false);
    let dry = apply(Arc::clone(&f.src), write("default", 60, true), None)
        .await
        .unwrap();
    assert!(dry.dry_run && dry.id.is_empty());
    assert_eq!(dry.checks.len(), 4);
    assert!(dry.checks.iter().all(|c| c.ok), "{:?}", dry.checks);
    assert!(
        dry.preview
            .starts_with("For 60 seconds the group `default`"),
        "{}",
        dry.preview
    );
    assert!(running(&f.src).is_none());
    assert!(f.group.failover_test_left(Instant::now()).is_none());
    assert_eq!(counter(&f.src, "started"), 0);
    assert_eq!(status(&f.src).await.recent.len(), 0);
    assert_eq!(f.quad9.health.snapshot().requests, 0);
    assert_eq!(f.cloudflare.health.snapshot().requests, 0);
    assert_no_query(&f);

    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    let (_, deadline, _) = running(&f.src).unwrap();
    let dry = apply(Arc::clone(&f.src), write("default", 15, true), None)
        .await
        .unwrap();
    let down: Vec<_> = dry
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| (c.code.as_str(), c.detail.as_str()))
        .collect();
    assert_eq!(down.len(), 1);
    assert_eq!(down[0].0, "no_test");
    assert!(down[0].1.contains("default"), "{down:?}");
    let (id, still, _) = running(&f.src).unwrap();
    assert_eq!(
        (id, still),
        (start.id, deadline),
        "the running test is untouched"
    );
    assert_no_query(&f);
}

/// REQ: UPS-014, OBS-011 (ADR-277) — the result is the change of the counters between the start
/// and the end, not their totals: what the upstreams did before the start is left out; the
/// backups come first; failures are counted by kind (SERVFAIL is a failure of the answer, not of the
/// upstream: ADR-266, no breaker opens), and the household's line says how many of the names that
/// reached the group a regular upstream answered.
#[tokio::test]
async fn ups_014_the_result_is_the_change_of_the_counters_between_the_start_and_the_end() {
    let f = fixture(false);
    // Before the test: a regular upstream won 5, the backup 4 (and the group counted them).
    for _ in 0..5 {
        f.quad9.health.record_win();
    }
    for _ in 0..4 {
        f.cloudflare.health.record_win();
        f.group.note_answer(2);
    }
    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    for _ in 0..3 {
        f.quad9.health.record_win();
    }
    for _ in 0..7 {
        f.cloudflare.health.record_win();
        f.group.note_answer(2);
    }
    f.cloudflare
        .health
        .record_outcome(Outcome::Timeout, 400 * MS, Instant::now());
    for _ in 0..3 {
        f.cloudflare
            .health
            .record_outcome(Outcome::ServFail, 5 * MS, Instant::now());
    }
    let r = end_now(Arc::clone(&f.src), "olga".into(), None)
        .await
        .unwrap();
    assert_eq!(r.id, start.id);
    assert_eq!(r.backup_answers, 7);
    let names: Vec<_> = r
        .upstreams
        .iter()
        .map(|u| (u.name.as_str(), u.role.as_str()))
        .collect();
    assert_eq!(
        names,
        [("cloudflare", "backup"), ("quad9", "member")],
        "backups first"
    );
    let (cf, q9) = (&r.upstreams[0], &r.upstreams[1]);
    assert_eq!(
        (cf.won, cf.failures, cf.opens, cf.breaker_opened),
        (7, 4, 0, false)
    );
    assert_eq!(
        cf.failures_by_kind,
        BTreeMap::from([("servfail".to_owned(), 3), ("timeout".to_owned(), 1)])
    );
    assert!(cf.ewma_ms.is_some());
    assert_eq!((q9.won, q9.failures, q9.opens), (3, 0, 0));
    assert!(q9.failures_by_kind.is_empty() && q9.shared_with.is_empty());
    assert_eq!(
        r.household,
        "A regular upstream answered 3 of the 10 names that reached the group while the backup was asked first."
    );
    assert!(!r.backup_breaker_opened);
    assert!(
        r.summary.contains("Its backups answered 7 names."),
        "{}",
        r.summary
    );
    assert!(
        r.summary.contains("No backup's circuit breaker opened."),
        "{}",
        r.summary
    );
    assert!(r.summary.contains("(it was ended early)"), "{}", r.summary);
    assert_eq!(f.cloudflare.health.snapshot().breaker, Breaker::Closed);
}

/// REQ: UPS-014 (ADR-277) — a backup whose circuit breaker opens during the test is said so (the
/// controller does not close it, and does not hide it): the row counts the opening and the summary
/// names the backup.
#[tokio::test]
async fn ups_014_a_backup_whose_breaker_opens_during_the_test_is_said_so() {
    let f = fixture(false);
    apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    open_breaker(&f.cloudflare);
    let r = end_now(Arc::clone(&f.src), "olga".into(), None)
        .await
        .unwrap();
    let cf = &r.upstreams[0];
    assert_eq!(
        (cf.name.as_str(), cf.opens, cf.breaker_opened),
        ("cloudflare", 1, true)
    );
    assert!(r.backup_breaker_opened);
    assert!(
        r.summary
            .contains("A backup's circuit breaker opened during the test: cloudflare."),
        "{}",
        r.summary
    );
}

/// REQ: UPS-014, OBS-011 (ADR-277) — an upstream that another group uses too counts that group's
/// names in its figures: the row names the other groups and the household's line says so.
#[tokio::test]
async fn ups_014_an_upstream_shared_with_another_group_says_so() {
    let f = fixture(true);
    apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    f.quad9.health.record_win();
    let r = end_now(Arc::clone(&f.src), "olga".into(), None)
        .await
        .unwrap();
    let q9 = r.upstreams.iter().find(|u| u.name == "quad9").unwrap();
    assert_eq!(q9.shared_with, ["kids"]);
    assert!(
        r.household.contains("also used by another group"),
        "{}",
        r.household
    );
    let cf = r.upstreams.iter().find(|u| u.name == "cloudflare").unwrap();
    assert_eq!(cf.shared_with.len(), 0);
}

/// REQ: UPS-014 (ADR-277) — a test no name reached says so instead of a ratio.
#[tokio::test]
async fn ups_014_a_test_no_name_reached_says_so() {
    let f = fixture(false);
    apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    let r = end_now(Arc::clone(&f.src), "olga".into(), None)
        .await
        .unwrap();
    assert_eq!(r.backup_answers, 0);
    assert_eq!(r.household, "No name reached the group while the test ran.");
}

/// REQ: UPS-014 (ADR-277) — the node keeps the last five results, newest first, and the counters
/// by result add up: started, completed, ended early and interrupted.
#[tokio::test]
async fn ups_014_the_node_keeps_the_last_five_results_and_counts_them_by_result() {
    let f = fixture(false);
    let mut ids = Vec::new();
    for _ in 0..6 {
        let s = apply(Arc::clone(&f.src), write("default", 15, false), None)
            .await
            .unwrap();
        ids.push(s.id);
        end_now(Arc::clone(&f.src), "olga".into(), None)
            .await
            .unwrap();
    }
    let s = apply(Arc::clone(&f.src), write("default", 15, false), None)
        .await
        .unwrap();
    let (_, deadline, until_ms) = running(&f.src).unwrap();
    assert!(!tick_for(&f.src, &s.id, deadline, until_ms).await);
    let recent = status(&f.src).await.recent;
    assert_eq!(recent.len(), 5);
    assert_eq!(recent[0].id, s.id, "newest first");
    assert_eq!(recent[1].id, ids[5]);
    assert_eq!(recent[4].id, ids[2], "the oldest of the five");
    assert_eq!(
        [
            counter(&f.src, "started"),
            counter(&f.src, "completed"),
            counter(&f.src, "ended_early"),
            counter(&f.src, "interrupted")
        ],
        [7, 1, 6, 0]
    );
}

/// REQ: UPS-014 (ADR-277) — the preview says what the test does in the draft's words (one backup,
/// one regular upstream), says "in that order" for several backups, and the change markers carry
/// the group, the node and the seconds only.
#[test]
fn ups_014_the_texts_say_what_the_test_does() {
    assert_eq!(
        preview(
            60,
            "pi",
            "default",
            &["cloudflare".into()],
            &["quad9".into()],
            0,
            false
        ),
        "For 60 seconds the group `default` on pi asks its backup (cloudflare) first, and its regular upstream (quad9) only when the backup is slow or fails. The names this node looks up through `default` go to cloudflare meanwhile, and the answers it gives are cached as usual. Nothing is saved to the configuration. The test ends by itself, or when you end it."
    );
    let many = preview(
        30,
        "pi",
        "g",
        &["a".into(), "b".into()],
        &["m1".into(), "m2".into(), "m3".into()],
        0,
        false,
    );
    assert!(
        many.contains("asks its backups (a and b) first, in that order"),
        "{many}"
    );
    assert!(
        many.contains("its regular upstreams (m1, m2 and m3) only when a backup is slow or fails"),
        "{many}"
    );
    assert_eq!(
        started_text("pi", "default", 60, false),
        "failover test of group default on pi for 60 s"
    );
    assert_eq!(
        ended_text("pi", "default", 42, Why::ConfigChanged, false),
        "failover test of group default on pi ended after 42 s: the upstream settings changed"
    );
    assert_eq!(list_text(&[]), "");
    assert_eq!(list_text(&["a".into()]), "a");
    assert_eq!(
        list_text(&["a".into(), "b".into(), "c".into()]),
        "a, b and c"
    );
}

/// REQ: UPS-014, CLU-001 (ADR-277) — a peer that does not know the call (an older version, in a
/// rolling upgrade) is named and asked to upgrade; any other failure is the channel's.
#[test]
fn ups_014_an_older_peer_is_named_and_asked_to_upgrade() {
    let p = unreachable("pi", "unknown call `failover_test`");
    assert_eq!(p.code, Code::NodeUnreachable);
    assert_eq!(p.detail, "pi runs a version without the failover test");
    assert_eq!(p.hint.as_deref(), Some("Upgrade it first."));
    let p = unreachable("pi", "timed out");
    assert_eq!(
        p.detail,
        "pi isn't reachable over the cluster channel: timed out"
    );
    assert!(p.hint.as_deref().unwrap().contains("Cluster page"));
}

/// REQ: UPS-014 (ADR-277) — what a peer's failed call says is cut: a long error text goes into the
/// `node_unreachable` detail as its first 200 characters.
#[test]
fn ups_014_a_peers_error_text_is_cut_in_the_detail() {
    let p = unreachable("pi", &"y".repeat(500));
    assert_eq!(p.code, Code::NodeUnreachable);
    assert_eq!(
        p.detail,
        format!(
            "pi isn't reachable over the cluster channel: {}",
            "y".repeat(200)
        )
    );
    let whole = "z".repeat(200);
    assert_eq!(
        unreachable("pi", &whole).detail,
        format!("pi isn't reachable over the cluster channel: {whole}"),
        "a text of 200 characters is kept whole"
    );
}

/// REQ: UPS-014 (ADR-277) — one test per node: a start on another group that has backups is refused
/// with `failover_test_active` while one runs, and that group's order is not touched.
#[tokio::test]
async fn ups_014_a_second_test_on_another_backup_group_is_refused() {
    let f = fixture(false);
    apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    let e = apply(Arc::clone(&f.src), write("other", 60, false), None)
        .await
        .unwrap_err();
    assert_eq!((e.code, e.status), (Code::FailoverTestActive, 409), "{e:?}");
    assert!(
        f.other.failover_test_left(Instant::now()).is_none(),
        "the second group was held"
    );
    assert!(
        f.group.failover_test_left(Instant::now()).is_some(),
        "the first one still runs"
    );
    assert_eq!(counter(&f.src, "started"), 1);
    assert_no_query(&f);
}

/// REQ: UPS-014 (ADR-277) — a read settles a test whose time has run out: with the task that looks
/// once a second stopped, `status` still shows no running test, the result is kept as `expired`, and
/// the group asks in its usual order again.
#[tokio::test]
async fn ups_014_a_status_read_settles_a_test_whose_time_ran_out() {
    let f = fixture(false);
    let start = apply(Arc::clone(&f.src), write("default", 60, false), None)
        .await
        .unwrap();
    {
        let mut slot = lock(&f.src.failover_tests.running);
        let r = slot.as_mut().expect("a test runs");
        r.watch.take().expect("the task that looks").abort();
        // Its time is up (the group's own deadline is the engine's, and is cleared when it ends).
        r.deadline = Instant::now();
    }
    assert!(running(&f.src).is_some(), "nothing has settled it yet");
    let state = status(&f.src).await;
    assert!(state.active.is_none(), "{:?}", state.active);
    assert_eq!(state.recent.len(), 1);
    assert_eq!(
        (
            state.recent[0].id.as_str(),
            state.recent[0].ended_by.as_str()
        ),
        (start.id.as_str(), "expired")
    );
    assert!(running(&f.src).is_none(), "the slot is free");
    assert!(f.group.failover_test_left(Instant::now()).is_none());
    assert_eq!(
        (counter(&f.src, "started"), counter(&f.src, "completed")),
        (1, 1)
    );
    apply(Arc::clone(&f.src), write("default", 15, false), None)
        .await
        .expect("a new test can start");
}

// ---- What a peer's call may carry ----

/// A cluster whose registry lists the member `replica-1`.
fn cluster_with_a_replica() -> (Arc<Cluster>, tempfile::TempDir) {
    use telltale_cluster::node::{Identity, NodeRecord};
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let mut registry = id.registry();
    registry.push(NodeRecord {
        node_id: "replica-1".into(),
        site: "replica-1".into(),
        eligible: false,
        advertise: Vec::new(),
        joined: 1,
        witness: false,
        ephemeral: false,
        name: String::new(),
    });
    id.save_registry(&registry).unwrap();
    (Cluster::new(id, "0.1.0"), dir)
}

/// What the node answers the member `replica-1` when it sends `op`.
async fn from_replica(f: &Fixture, cluster: &Arc<Cluster>, op: &Op) -> Result<Vec<u8>, String> {
    handle(
        Arc::clone(&f.src),
        Arc::clone(cluster),
        "replica-1".into(),
        serde_json::to_vec(op).unwrap(),
        false,
    )
    .await
}

fn start_op(w: FailoverTestWrite, sent_ms: u64) -> Op {
    Op::Start { write: w, sent_ms }
}

/// REQ: UPS-014 (ADR-277) — the reason a peer sends is checked like the API's: one line of at most
/// 200 characters, and a bad one is refused with the failover test's own code, starting nothing.
/// A good one (200 characters, or with spaces around it) goes through.
#[tokio::test]
async fn ups_014_the_reason_a_peer_sends_is_checked_like_the_apis() {
    let f = fixture(false);
    let (cluster, _dir) = cluster_with_a_replica();
    for bad in [
        "x".repeat(300),
        "x".repeat(201),
        "do the backups\nanswer?".to_owned(),
        "tab\there".to_owned(),
    ] {
        let mut w = write("default", 60, false);
        w.reason = bad.clone();
        let r = from_replica(&f, &cluster, &start_op(w, now_ms()))
            .await
            .unwrap_or_else(|e| panic!("{bad:?}: a call error {e}"));
        let p = crate::forward::decode_answer::<FailoverTestStart>(&r)
            .expect_err(&format!("{bad:?} was accepted"));
        assert_eq!(
            (p.code, p.status),
            (Code::FailoverTestRequest, 422),
            "{p:?}"
        );
        assert!(running(&f.src).is_none(), "a refusal starts nothing");
        assert_eq!(counter(&f.src, "started"), 0);
    }
    // The longest allowed, as a dry run, and one with spaces around it, as a start.
    let mut w = write("default", 60, true);
    w.reason = "x".repeat(200);
    let r = from_replica(&f, &cluster, &start_op(w, now_ms()))
        .await
        .unwrap();
    assert!(
        crate::forward::decode_answer::<FailoverTestStart>(&r)
            .unwrap()
            .dry_run
    );
    let mut w = write("default", 60, false);
    w.reason = "  do the backups answer?  ".into();
    let r = from_replica(&f, &cluster, &start_op(w, now_ms()))
        .await
        .unwrap();
    let s = crate::forward::decode_answer::<FailoverTestStart>(&r).unwrap();
    assert!(!s.id.is_empty(), "a good reason starts the test");
    assert!(running(&f.src).is_some());
}

/// REQ: UPS-014 (ADR-277) — the actor's name a peer sends has no control characters and is cut to
/// 250 characters (the longest the API builds) before it is stored in a test or its result; a
/// short one is kept whole.
#[tokio::test]
async fn ups_014_the_actor_text_a_peer_sends_is_cut_before_it_is_stored() {
    let f = fixture(false);
    let (cluster, _dir) = cluster_with_a_replica();
    let via = via_label(&cluster, "replica-1");
    let mut w = write("default", 60, false);
    w.by = format!("{}\n\u{1b}[2J{}", "x".repeat(300), "y".repeat(300));
    let r = from_replica(&f, &cluster, &start_op(w, now_ms()))
        .await
        .unwrap();
    crate::forward::decode_answer::<FailoverTestStart>(&r).unwrap();
    let stored = status(&f.src).await.active.expect("a test runs").by;
    assert_eq!(stored, format!("{} via {via}", "x".repeat(250)));
    assert!(!stored.chars().any(char::is_control), "{stored:?}");
    let ended = end_now(Arc::clone(&f.src), "vic".into(), None)
        .await
        .unwrap();
    assert_eq!(ended.by, stored, "the result keeps what was stored");

    let mut w = write("default", 60, false);
    w.by = "olga".into();
    let r = from_replica(&f, &cluster, &start_op(w, now_ms()))
        .await
        .unwrap();
    crate::forward::decode_answer::<FailoverTestStart>(&r).unwrap();
    assert_eq!(
        status(&f.src).await.active.expect("a test runs").by,
        format!("olga via {via}")
    );
    // An end from a peer with a name of that size is taken as well.
    let end = Op::End {
        by: "q".repeat(500),
        sent_ms: now_ms(),
    };
    let r = from_replica(&f, &cluster, &end).await.unwrap();
    let ended = crate::forward::decode_answer::<FailoverTestResult>(&r).unwrap();
    assert_eq!(ended.ended_by, "ended_early");
}

/// REQ: UPS-014 (ADR-277) — a call stamped more than 5 seconds ahead of the node's clock is refused
/// like a stale one (a start and an end), and one stamped a second ahead is taken.
#[tokio::test]
async fn ups_014_a_call_stamped_in_the_future_is_refused_like_a_stale_one() {
    let f = fixture(false);
    let (cluster, _dir) = cluster_with_a_replica();
    let hour = 3_600_000;
    for op in [
        start_op(write("default", 60, false), now_ms() + hour),
        start_op(write("default", 60, true), now_ms() + hour),
        Op::End {
            by: "olga".into(),
            sent_ms: now_ms() + hour,
        },
        Op::End {
            by: "olga".into(),
            sent_ms: u64::MAX,
        },
    ] {
        let e = from_replica(&f, &cluster, &op)
            .await
            .expect_err("a call from the future was answered");
        assert!(e.contains("future"), "{e}");
    }
    assert!(running(&f.src).is_none(), "a refusal starts nothing");
    // A clock a little ahead is no reason to refuse.
    let r = from_replica(
        &f,
        &cluster,
        &start_op(write("default", 60, false), now_ms() + 1_000),
    )
    .await
    .unwrap();
    crate::forward::decode_answer::<FailoverTestStart>(&r).unwrap();
    assert!(running(&f.src).is_some());
    // A stale call is still refused as before.
    let e = from_replica(
        &f,
        &cluster,
        &Op::End {
            by: "olga".into(),
            sent_ms: now_ms() - 31_000,
        },
    )
    .await
    .unwrap_err();
    assert!(e.contains("too old"), "{e}");
}
