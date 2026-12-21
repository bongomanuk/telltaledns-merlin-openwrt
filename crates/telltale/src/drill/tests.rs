use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use telltale_telemetry::seen::{Window, WindowEntry};

use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
}

fn key(last: u8) -> [u8; 16] {
    mapped(ip(last))
}

// REQ: CLU-014 (AC 1) — the gate: targets by address, name, workload, or group are dropped;
// loopback, infrastructure, cluster nodes, and excluded devices never are, even under `all`.
#[test]
fn clu_014_targets_drop_and_spare() {
    let t = Targets {
        ips: HashSet::from([ip(14)]),
        names: HashSet::from(["kids-tablet".into()]),
        workloads: HashSet::from(["media/deploy/jellyfin".into()]),
        group: Some("iot".into()),
        spared_ips: HashSet::from([ip(2)]),
        ..Targets::default()
    };
    let none: &[Box<str>] = &[];
    assert!(t.drops(ip(14), None, None, none));
    assert!(t.drops(ip(15), Some("kids-tablet"), None, none));
    assert!(t.drops(ip(16), None, Some("media/deploy/jellyfin"), none));
    assert!(t.drops(ip(17), None, None, &["iot".into()]));
    assert!(
        !t.drops(ip(18), None, None, &["home".into()]),
        "not a target"
    );
    let all = Targets {
        all: true,
        spared_ips: HashSet::from([ip(2)]),
        spared_nets: vec![telltale_config::Cidr::parse("10.42.0.0/16").unwrap()],
        excluded: Some(Arc::new(telltale_telemetry::exclude::Exclusions::new(
            Vec::<Vec<u8>>::new(),
            &[(ip(99), 32)],
        ))),
        ..Targets::default()
    };
    assert!(all.drops(ip(18), None, None, none));
    assert!(
        !all.drops(IpAddr::V4(Ipv4Addr::LOCALHOST), None, None, none),
        "loopback"
    );
    assert!(!all.drops(ip(2), None, None, none), "a cluster node");
    assert!(
        !all.drops("10.42.3.4".parse().unwrap(), None, None, none),
        "infrastructure"
    );
    assert!(!all.drops(ip(99), None, None, none), "excluded");
    // The gate: nothing while no drill runs; the targets until the end.
    let g = Gate::default();
    assert!(g.active().is_none());
    g.set(all, now_ms() + 60_000);
    assert!(g.active().is_some_and(|t| t.all));
    g.clear();
    assert!(g.active().is_none());
    g.set(Targets::default(), now_ms().saturating_sub(1));
    assert!(g.active().is_none(), "past its end");
}

// REQ: CLU-014 (AC 1) — in the pipeline: a target's query gets no answer (`Close`) and is
// logged as `drilled`; another device is answered.
#[test]
fn clu_014_pipeline_drops_targets() {
    use telltale_telemetry::event::Record;
    let p = crate::pipeline::tests_support::pipeline_from(&telltale_config::Config::default());
    let mut drain = p.telemetry.drainer();
    assert!(crate::pipeline::tests_support::answer(
        &p,
        "localhost",
        "192.168.1.14"
    ));
    p.drill.set(
        Targets {
            ips: HashSet::from([ip(14)]),
            ..Targets::default()
        },
        now_ms() + 60_000,
    );
    assert!(!crate::pipeline::tests_support::answer(
        &p,
        "localhost",
        "192.168.1.14"
    ));
    assert!(crate::pipeline::tests_support::answer(
        &p,
        "localhost",
        "192.168.1.15"
    ));
    let mut statuses = Vec::new();
    drain.drain(|r| {
        if let Record::Query(e, _) = r {
            statuses.push((key_text(&e.client_ip), e.status));
        }
    });
    assert!(statuses.contains(&("192.168.1.14".into(), telltale_telemetry::Status::Drilled)));
    assert!(
        statuses
            .iter()
            .any(|(c, s)| c == "192.168.1.15" && *s != telltale_telemetry::Status::Drilled)
    );
    assert_eq!(p.drill.dropped.load(Ordering::Relaxed), 1);
}

fn entry(
    first: u64,
    last: u64,
    queries: u32,
    drilled: u32,
    first_d: u64,
    last_d: u64,
) -> WindowEntry {
    WindowEntry {
        first_ms: first,
        last_ms: last,
        queries,
        drilled,
        first_drilled_ms: first_d,
        last_drilled_ms: last_d,
    }
}

// REQ: CLU-014 (AC 4) — the verdicts: a device another node answered after its first dropped
// query and by 5 s after the end `followed` (time to failover from the two), one with 3+
// dropped and no such answer `stuck`, a target with nothing dropped or too little to tell
// `quiet`, a non-target seen elsewhere `elsewhere`; coverage = followed / (followed + stuck).
// The first live drill (2026-10-19) showed the two cases a looser rule got wrong: an answer
// elsewhere after the drill was over, and a target that only asked elsewhere.
#[test]
fn clu_014_verdicts() {
    let mut pi = Window::new("d1", 1_000);
    pi.clients
        .insert(key(10), entry(1_000, 1_000, 1, 1, 1_000, 1_000)); // laptop: one drop
    pi.clients
        .insert(key(11), entry(1_100, 9_000, 6, 6, 1_100, 9_000)); // tv: stuck
    pi.clients
        .insert(key(12), entry(1_200, 1_200, 1, 1, 1_200, 1_200)); // quiet-ish
    pi.clients
        .insert(key(14), entry(1_400, 1_400, 1, 1, 1_400, 1_400)); // hub: one drop
    pi.clients
        .insert(key(15), entry(1_500, 2_000, 3, 3, 1_500, 2_000)); // three drops
    pi.clients
        .insert(key(17), entry(3_000, 3_000, 1, 1, 3_000, 3_000)); // asks both
    let mut k8s = Window::new("d1", 1_000);
    k8s.clients.insert(key(10), entry(2_250, 8_000, 9, 0, 0, 0)); // laptop followed
    k8s.clients.insert(key(20), entry(1_500, 3_000, 4, 0, 0, 0)); // not a target
    k8s.clients
        .insert(key(14), entry(40_000, 40_000, 1, 0, 0, 0)); // after the end + 5 s
    k8s.clients
        .insert(key(15), entry(50_000, 50_000, 1, 0, 0, 0)); // likewise
    k8s.clients.insert(key(16), entry(5_000, 6_000, 2, 0, 0, 0)); // nothing dropped
    k8s.clients
        .insert(key(17), entry(1_000, 20_000, 5, 0, 0, 0)); // before and after
    let parts = vec![("pi".to_owned(), pi), ("k8s".to_owned(), k8s)];
    let targets: HashSet<[u8; 16]> = (10..=17).map(key).collect();
    let names = HashMap::from([(
        key(10),
        (Some("laptop".to_owned()), Some("home".to_owned())),
    )]);
    let c = compute(&Input {
        drilled: "pi",
        parts: &parts,
        targets: &targets,
        since_ms: 1_000,
        ended_ms: 31_000,
        names: &names,
    });
    let v: HashMap<String, (&str, Option<u64>)> = c
        .devices
        .iter()
        .map(|d| {
            (
                d.client.clone(),
                (d.verdict.as_str(), d.time_to_failover_ms),
            )
        })
        .collect();
    assert_eq!(v["192.168.1.10"], ("followed", Some(1_250)));
    assert_eq!(v["192.168.1.11"], ("stuck", None));
    assert_eq!(
        v["192.168.1.12"].0, "quiet",
        "one dropped query tells nothing"
    );
    assert_eq!(v["192.168.1.13"].0, "quiet", "a target that never asked");
    assert_eq!(
        v["192.168.1.14"].0, "quiet",
        "asked elsewhere only after the drill was over"
    );
    assert_eq!(
        v["192.168.1.15"],
        ("stuck", None),
        "3 dropped; the answer elsewhere came too late"
    );
    assert_eq!(
        v["192.168.1.16"].0, "quiet",
        "nothing dropped: no evidence either way"
    );
    assert_eq!(
        v["192.168.1.17"],
        ("followed", None),
        "it asked the other node before and after: time unknown"
    );
    assert_eq!(v["192.168.1.20"].0, "elsewhere");
    assert_eq!((c.followed, c.stuck, c.quiet, c.elsewhere), (2, 2, 4, 1));
    assert_eq!(c.coverage_percent, Some(50.0));
    assert_eq!((c.median_ms, c.p90_ms), (Some(1_250), Some(1_250)));
    assert_eq!(c.devices[0].verdict, "stuck", "stuck first");
    let laptop = c
        .devices
        .iter()
        .find(|d| d.client == "192.168.1.10")
        .unwrap();
    assert_eq!(laptop.name.as_deref(), Some("laptop"));
    assert_eq!(laptop.nodes, vec!["k8s".to_owned()]);
    assert_eq!(c.last_dropped_ms, Some(9_000));
    let nodes: HashMap<&str, u64> = c
        .nodes
        .iter()
        .map(|n| (n.node.as_str(), n.queries))
        .collect();
    assert_eq!((nodes["pi"], nodes["k8s"]), (13, 22));
}

// REQ: CLU-014 (AC 2, 3) — on a single node a drill is refused ("no other node", 409
// `drill_refused`); a dry run lists every check without dropping anything; an unknown group
// is 422 `drill_targets`.
#[tokio::test]
async fn clu_014_preconditions() {
    let src = Arc::new(crate::http::tests::sources_in(&tmp()));
    let all = || DrillTargets::All(telltale_api::model::DrillAll::All);
    let req = |spec: DrillTargets, dry_run: bool, mode: DrillMode| Request {
        for_secs: 60,
        spec,
        reason: "test".into(),
        handover: true,
        by: "alice".into(),
        dry_run,
        mode,
    };
    let dry = start_here(Arc::clone(&src), req(all(), true, DrillMode::Drop))
        .await
        .unwrap();
    assert!(dry.dry_run && dry.id.is_empty());
    let other = dry.checks.iter().find(|c| c.name == "other_node").unwrap();
    assert!(!other.ok, "{other:?}");
    assert!(dry.checks.iter().any(|c| c.name == "health"));
    assert!(dry.preview.contains("will not answer"), "{}", dry.preview);
    assert!(
        src.pipeline.drill.active().is_none(),
        "a dry run drops nothing"
    );
    let refused = start_here(Arc::clone(&src), req(all(), true, DrillMode::Refused))
        .await
        .unwrap();
    assert!(refused.preview.contains("REFUSED"), "{}", refused.preview);
    let e = start_here(Arc::clone(&src), req(all(), false, DrillMode::Drop))
        .await
        .unwrap_err();
    assert_eq!((e.code, e.status), (Code::DrillRefused, 409));
    assert!(e.detail.contains("No other node"), "{}", e.detail);
    let nope = DrillTargets::Group {
        group: "nope".into(),
    };
    let e = start_here(Arc::clone(&src), req(nope, true, DrillMode::Drop))
        .await
        .unwrap_err();
    assert_eq!((e.code, e.status), (Code::DrillTargets, 422));
}

// REQ: CLU-014 — the relay through the primary (the first live drill on a resolver pod,
// 2026-10-19, reached only the primary): a pod knows only the primary and the Pi knows no pod,
// so notices and reads go on through it. Only reads and window notices are relayed, never a
// start or end or another relay; never back to the caller or to peers it reached itself; the
// request decodes on the primary as sent, and an older peer's notice (no `node`) still does.
#[test]
fn clu_014_relay_wire() {
    let window = Op::Window {
        id: "d1-abcdef01".into(),
        since_ms: 1,
        until_ms: 2,
        node: None,
    };
    assert!(relayable(&window) && relayable(&Op::List) && relayable(&Op::Seen { days: 7 }));
    let write = Op::Write {
        write: DrillWrite::End { by: "alice".into() },
        sent_ms: 1,
    };
    assert!(!relayable(&write), "a start or end is never relayed");
    let body = relay_body(&window, &["pi".to_owned(), "pod-a".to_owned()]).unwrap();
    let Op::Relay { call, skip } = serde_json::from_slice::<Op>(&body).unwrap() else {
        panic!("not a relay");
    };
    assert!(matches!(*call, Op::Window { ref node, .. } if node.is_none()));
    assert!(
        !relayable(&Op::Relay {
            call,
            skip: skip.clone()
        }),
        "no relay of a relay"
    );
    assert!(
        relays_to("pod-b", "pod-a", &skip),
        "a peer the caller can't reach"
    );
    assert!(
        !relays_to("pod-a", "pod-a", &skip),
        "never back to the caller"
    );
    assert!(
        !relays_to("pi", "pod-a", &skip),
        "the caller reached it itself"
    );
    let older: Op =
        serde_json::from_str(r#"{"op":"window","id":"d1-abcdef01","since_ms":1,"until_ms":2}"#)
            .unwrap();
    assert!(matches!(older, Op::Window { node: None, .. }));
    let r: Relayed = serde_json::from_slice(
        &serde_json::to_vec(&Relayed {
            answers: vec![("pod-b".into(), serde_json::json!({"state": "recording"}))],
            missing: vec!["pod-c".into()],
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (r.answers.len(), r.missing.as_slice()),
        (1, &["pod-c".to_owned()][..])
    );
}

// REQ: CLU-014 — a window the primary relayed (its node isn't a peer here, so no heartbeat
// tells its end) holds the one-drill-at-a-time rule here until its end plus the gap.
#[tokio::test]
async fn clu_014_relayed_window_holds_the_gap() {
    let src = Arc::new(crate::http::tests::sources_in(&tmp()));
    let now = now_ms();
    record_window(&src, "d1-abcdef01", now, now + 30_000, false);
    assert!(matches!(part(&src, "d1-abcdef01"), PartAnswer::Recording));
    let dry = start_here(
        Arc::clone(&src),
        Request {
            for_secs: 30,
            spec: DrillTargets::All(telltale_api::model::DrillAll::All),
            reason: "test".into(),
            handover: true,
            by: "alice".into(),
            dry_run: true,
            mode: DrillMode::Drop,
        },
    )
    .await
    .unwrap();
    let gap = dry
        .checks
        .iter()
        .find(|c| c.name == "recent_drill")
        .unwrap();
    assert!(!gap.ok, "{gap:?}");
    assert!(
        gap.detail.contains("Another node is running a drill"),
        "{}",
        gap.detail
    );
}

// REQ: CLU-014 (owner 2026-10-19) — the REFUSED mode: a target gets REFUSED (EDE 14, "failover
// drill") at once, logged as `drilled`.
#[test]
fn clu_014_refused_mode_answers_refused() {
    use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
    let p = crate::pipeline::tests_support::pipeline_from(&telltale_config::Config::default());
    p.drill.set(
        Targets {
            ips: HashSet::from([ip(14)]),
            refused: true,
            ..Targets::default()
        },
        now_ms() + 60_000,
    );
    let qname = telltale_proto::NameBuf::from_presentation("localhost").unwrap();
    let mut query = [0u8; 512];
    let len = telltale_proto::build_query(
        &mut query,
        7,
        &qname,
        telltale_proto::rtype::A,
        1,
        true,
        None,
    )
    .unwrap();
    let meta = RequestMeta {
        peer: "192.168.1.14:1000".parse().unwrap(),
        local: None,
        transport: Transport::Udp,
        client_id: None,
    };
    let mut out = [0u8; 4096];
    let Response::Ready(answered) =
        crate::pipeline::Handler(Arc::clone(&p)).handle(&query[..len], &meta, &mut out)
    else {
        panic!("REFUSED is an answer");
    };
    let summary = telltale_proto::summarize(&out[..answered]).unwrap();
    assert_eq!(summary.rcode, telltale_proto::rcode::REFUSED);
    assert_eq!(p.drill.dropped.load(Ordering::Relaxed), 1);
}

// REQ: CLU-014 (AC 2) — a restart during a drill cancels it: the window file is removed, the
// node is ready at once, nothing is dropped, and the report says `cancelled`.
#[test]
fn clu_014_restart_cancels() {
    let src = crate::http::tests::sources_in(&tmp());
    let now = now_ms();
    let id = "d1-abcdef01";
    let s = Stored {
        report: DrillReport {
            summary: DrillSummary {
                id: id.into(),
                status: "running".into(),
                ..DrillSummary::default()
            },
            ..DrillReport::default()
        },
        since_ms: now,
        until_ms: now + 60_000,
        ended_ms: None,
        baseline: Vec::new(),
        targets: Vec::new(),
        first_try_ms: None,
        waiting: Vec::new(),
    };
    save(&src, &s);
    src.maintenance
        .start(crate::maintenance::Window {
            until_ms: now + 60_000,
            since_ms: now,
            reason: "failover drill: test".into(),
            by: "alice".into(),
            handover: false,
            drill: Some(id.into()),
        })
        .unwrap();
    assert!(!src.readiness.ready());
    // The process restarts: the maintenance file is read again.
    let dir = std::path::PathBuf::from(src.config.load().node.data_dir.as_str());
    let readiness = Arc::new(crate::readiness::Readiness::ready_now());
    let m = crate::maintenance::Maintenance::open(&dir, Arc::clone(&readiness), None, now + 1_000);
    assert!(readiness.ready(), "ready at once");
    assert!(m.current(now + 1_000).is_none(), "not resumed");
    assert!(!dir.join(crate::maintenance::FILE).exists());
    let src = crate::http::Sources {
        maintenance: Arc::new(m),
        ..crate::http::tests::sources_in(&dir)
    };
    cancelled_at_start(&src);
    assert_eq!(load(&src, id).unwrap().report.summary.status, "cancelled");
    assert_eq!(src.drills.cancelled.load(Ordering::Relaxed), 1);
    let mut w = telltale_telemetry::prom::PromWriter::new();
    render(&src, &mut w);
    let m = w.finish();
    assert!(
        m.contains("telltale_drills_total{result=\"cancelled\"} 1"),
        "{m}"
    );
}

// REQ: CLU-014 (AC 6) — the seen table survives a restart (saved, then folded into a fresh
// one) and honours exclusions (excluded queries never reach the analytics).
#[test]
fn clu_014_seen_table_persists() {
    let src = crate::http::tests::sources_in(&tmp());
    let now_s = now_ms() / 1000;
    src.pipeline
        .telemetry
        .aggregates()
        .seen_mut()
        .add(key(14), now_s);
    save_seen(&src);
    let dir = std::path::PathBuf::from(src.config.load().node.data_dir.as_str());
    let again = crate::http::tests::sources_in(&dir);
    load_seen(&again);
    let rows = seen_rows(&again, 7);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (key_text(&rows[0].key), rows[0].queries),
        ("192.168.1.14".into(), 1)
    );
    let page = affinity_page(
        7,
        vec![
            ("pi".into(), rows),
            (
                "k8s".into(),
                vec![SeenRow {
                    key: key(14),
                    queries: 9,
                    name: Some("laptop".into()),
                }],
            ),
        ],
        Vec::new(),
    );
    let r = &page.items[0];
    assert_eq!(
        (r.queries, r.top_node.as_str(), r.top_share_percent),
        (10, "k8s", 90.0)
    );
    assert_eq!(r.label, "mostly k8s");
    assert_eq!(r.name.as_deref(), Some("laptop"));
    assert!(page.caveat.contains("Run a drill"));
}

/// The data directory of `src`, and the seen file in it.
fn seen_file(src: &crate::http::Sources) -> std::path::PathBuf {
    std::path::Path::new(src.config.load().node.data_dir.as_str()).join(SEEN_FILE)
}

// REQ: OBS-046 (ADR-300, AC 1; review must 1 and 2) — the saved per-device times: they are saved
// and read back whatever the configured devices are now (nothing prunes them against the device
// list: a list that is short for an hour must not lose them), the start of counting is stamped
// when the file has none (a missing, unreadable, or older file) and then only moved by a step
// of the clock until the first save, and a start read from the file stays.
#[test]
fn obs_046_load_seen_sets_the_start_once_and_keeps_the_times() {
    let now_s = now_ms() / 1000;
    let dev = |n: &str| telltale_telemetry::client_id::key(n);
    // A first start: no file.
    let src = crate::http::tests::sources_in(&tmp());
    load_seen(&src);
    {
        let agg = src.pipeline.telemetry.aggregates();
        let s = agg.seen();
        assert!(
            s.since_s >= now_s && s.since_s <= now_s + 5,
            "{}",
            s.since_s
        );
        assert!(
            s.since_provisional,
            "stamped from a clock that may be unset"
        );
    }
    // Times are saved whatever the configuration lists (this one lists no device), and the first
    // save makes the start final.
    {
        let mut agg = src.pipeline.telemetry.aggregates();
        let s = agg.seen_mut();
        s.touch_device(dev("kitchen"), now_s - 30 * 86_400 + 600);
        s.touch_device(dev("stale"), now_s - 31 * 86_400);
        s.touch_device(dev("gone-for-now"), now_s - 3_600);
        s.since_s = now_s - 40 * 86_400;
    }
    assert_eq!(
        src.config.load().client.len(),
        0,
        "this configuration lists no device"
    );
    save_seen(&src);
    assert!(!src.pipeline.telemetry.aggregates().seen().since_provisional);
    let dir = std::path::PathBuf::from(src.config.load().node.data_dir.as_str());
    let again = crate::http::tests::sources_in(&dir);
    load_seen(&again);
    {
        let agg = again.pipeline.telemetry.aggregates();
        let s = agg.seen();
        assert_eq!(s.since_s, now_s - 40 * 86_400, "read from the file: kept");
        assert!(!s.since_provisional);
        assert_eq!(s.devices.get(&dev("gone-for-now")), Some(&(now_s - 3_600)));
        assert!(s.devices.contains_key(&dev("kitchen")), "30 days not over");
        assert!(
            !s.devices.contains_key(&dev("stale")),
            "31 days: expired at the save"
        );
    }
    // A file from before this change: no `devices`, no `since_s`.
    let old = crate::http::tests::sources_in(&tmp());
    let old_dir = std::path::PathBuf::from(old.config.load().node.data_dir.as_str());
    std::fs::create_dir_all(&old_dir).unwrap();
    std::fs::write(seen_file(&old), br#"{"clients":[],"overflow":2}"#).unwrap();
    load_seen(&old);
    {
        let agg = old.pipeline.telemetry.aggregates();
        let s = agg.seen();
        assert!(s.since_s >= now_s && s.since_s <= now_s + 5);
        assert!(s.since_provisional);
        assert_eq!(s.overflow, 2, "the rest of the file is read");
    }
    // An unreadable file (a power cut on an SD card): the same, and nothing else.
    let bad = crate::http::tests::sources_in(&tmp());
    std::fs::create_dir_all(std::path::Path::new(
        bad.config.load().node.data_dir.as_str(),
    ))
    .unwrap();
    std::fs::write(seen_file(&bad), b"").unwrap();
    load_seen(&bad);
    let agg = bad.pipeline.telemetry.aggregates();
    assert!(agg.seen().since_s >= now_s && agg.seen().since_provisional);
    assert!(agg.seen().devices.is_empty());
}

// REQ: OBS-046 (ADR-300; review must 1) — a node that starts with its clock behind the saved data
// (a Pi without a clock reads 1970 plus its uptime) keeps the saved device times and the start of
// counting through the load and through the save, so that when the clock is right the devices
// read as last seen when they were. The file's times are in the future of this test's clock, which
// is what a clock that is behind looks like.
#[test]
fn obs_046_a_clock_behind_the_saved_file_loses_nothing_at_load_or_save() {
    let now_s = now_ms() / 1000;
    let dev = |n: &str| telltale_telemetry::client_id::key(n);
    let (since, tv, phone) = (now_s + 20 * 86_400, now_s + 86_400, now_s + 2 * 86_400);
    let src = crate::http::tests::sources_in(&tmp());
    std::fs::create_dir_all(std::path::Path::new(
        src.config.load().node.data_dir.as_str(),
    ))
    .unwrap();
    let mut saved = telltale_telemetry::seen::Seen::default();
    saved.touch_device(dev("tv"), tv);
    saved.touch_device(dev("phone"), phone);
    saved.since_s = since;
    std::fs::write(seen_file(&src), serde_json::to_vec(&saved).unwrap()).unwrap();
    load_seen(&src);
    {
        let agg = src.pipeline.telemetry.aggregates();
        let s = agg.seen();
        assert_eq!(
            s.devices.get(&dev("tv")),
            Some(&tv),
            "not pulled back to now"
        );
        assert_eq!(s.devices.get(&dev("phone")), Some(&phone));
        assert_eq!(s.since_s, since, "the start of counting stays");
        assert!(!s.since_provisional, "it came from the file");
    }
    // The next save writes what was read, not the clock.
    save_seen(&src);
    let back: telltale_telemetry::seen::Seen =
        serde_json::from_slice(&std::fs::read(seen_file(&src)).unwrap()).unwrap();
    assert_eq!(back.devices.get(&dev("tv")), Some(&tv));
    assert_eq!(back.devices.get(&dev("phone")), Some(&phone));
    assert_eq!(back.since_s, since);
}

// REQ: OBS-046 (ADR-300; review should 4) — the start stays provisional until a save has worked: a
// first save that fails (here the file's place is a directory) leaves it, so a step of the clock
// still moves it; the save that works makes it final.
#[test]
fn obs_046_the_start_is_final_only_after_a_save_that_worked() {
    let src = crate::http::tests::sources_in(&tmp());
    load_seen(&src);
    assert!(src.pipeline.telemetry.aggregates().seen().since_provisional);
    let path = seen_file(&src);
    std::fs::create_dir_all(&path).unwrap();
    save_seen(&src);
    assert!(
        src.pipeline.telemetry.aggregates().seen().since_provisional,
        "the write failed: still provisional"
    );
    std::fs::remove_dir_all(&path).unwrap();
    save_seen(&src);
    assert!(path.is_file());
    assert!(!src.pipeline.telemetry.aggregates().seen().since_provisional);
}

// REQ: CLU-014 — reports page newest first with a cursor; IDs are checked before they name a
// file.
#[test]
fn clu_014_pages_and_ids() {
    let s = |id: &str, since: &str| DrillSummary {
        id: id.into(),
        since: since.into(),
        ..DrillSummary::default()
    };
    let p = page(
        vec![
            s("a", "2026-10-19T01:00:00Z"),
            s("b", "2026-10-19T02:00:00Z"),
            s("c", "2026-10-19T03:00:00Z"),
        ],
        2,
        0,
        vec!["pod-1".into()],
    );
    assert_eq!(
        p.items.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
        ["c", "b"]
    );
    assert_eq!(p.next_cursor.as_deref(), Some("2"));
    assert_eq!(p.missing_nodes, ["pod-1"]);
    assert!(valid_id("d1792386720727-0a1b2c3d"));
    assert!(!valid_id("../etc/passwd") && !valid_id("") && !valid_id("a/b"));
    assert_eq!(
        host_ip("https://192.168.3.2:8443"),
        Some("192.168.3.2".parse().unwrap())
    );
    assert_eq!(
        host_ip("https://[fd00::2]:8443/x"),
        Some("fd00::2".parse().unwrap())
    );
}

/// A fresh data directory.
fn tmp() -> std::path::PathBuf {
    let r: u32 = rand::random();
    std::env::temp_dir().join(format!("telltale-drill-{}-{r:08x}", std::process::id()))
}

// REQ: CLU-014, OBS-001 (ADR-218, condition 8) — a client-ID device's key and the forged-source
// value are never a drill's targets, even under `all`: a drill holds queries back by the address
// they come from. A device recognized by client ID can't be named as a target (refused with the
// reason), and an ID names no device (the same refusal whether or not it is configured).
#[test]
fn clu_014_client_id_key_is_never_a_drill_target() {
    let cfg: telltale_config::Config = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[client]]\nname = \"phone-a\"\nmatch = [\"id:fake-alpha-1\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let src = crate::http::tests::sources();
    src.config.store(Arc::new(cfg.clone()));
    src.pipeline.reload(
        Arc::new(telltale_upstream::Router::default()),
        crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default()),
    );
    let device = telltale_telemetry::client_id::key("phone-a");
    let now_s = now_ms() / 1000;
    {
        let mut agg = src.pipeline.telemetry.aggregates();
        let seen = agg.seen_mut();
        seen.add(device, now_s - 10);
        seen.add(telltale_telemetry::client_id::FORGED, now_s - 10);
        seen.add(key(20), now_s - 10);
    }
    let all = Targets {
        all: true,
        ..Targets::default()
    };
    let (base, hit) = baseline(&src, &all, now_ms());
    assert_eq!(base.len(), 3, "{base:?}");
    assert_eq!(hit, vec![key(20)]);
    let named = |c: &str| {
        build_targets(
            &src,
            &DrillTargets::Clients {
                clients: vec![c.to_owned()],
            },
        )
    };
    let e = named("Phone-A").unwrap_err();
    assert_eq!(e.code, Code::DrillTargets, "{e:?}");
    assert!(e.detail.contains("client ID"), "{e:?}");
    for id in ["id:fake-alpha-1", "id:not-configured"] {
        let e = named(id).unwrap_err();
        assert_eq!(e.code, Code::ClientIdGiven, "{id}: {e:?}");
        assert!(!e.detail.contains("fake") && !e.detail.contains("not-configured"));
    }
}

// REQ: OBS-033, OBS-040 — the link on the marker that says a drill's report is ready opens the
// web UI's own Cluster page, with the drill's ID (the only links the Service health overview
// keeps).
#[test]
fn obs_033_a_drills_report_link_opens_the_apps_own_page() {
    let link = report_link(&new_id(1_764_700_000_000));
    assert!(link.starts_with("#/cluster?drill=d"), "{link}");
    assert!(
        telltale_api::health_overview::links::is_app_link(&link),
        "{link}"
    );
}
