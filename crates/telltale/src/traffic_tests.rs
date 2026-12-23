//! REQ: OBS-050 (ADR-320) — the count over real query-log files. Every address and name is made up.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use telltale_api::problem::Code;
use telltale_api::traffic::{TrafficKey, TrafficPart, TrafficQuery};
use telltale_store::qlog::{Builder, Settings};
use telltale_telemetry::{Proto, QueryEvent, Status};

use super::*;

const M: u64 = 60_000_000;

/// Midnight UTC two days ago, in µs (the writer's retention runs against the real clock).
fn base() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        (now / 86_400 - 2) * 86_400 * 1_000_000
    })
}

fn ip(last: u8) -> [u8; 16] {
    std::net::Ipv4Addr::new(10, 1, 0, last)
        .to_ipv6_mapped()
        .octets()
}

/// Rows as `(minute, client, name, status)`, written to `dir`.
fn write(dir: &Path, rows: &[(u64, u8, &str, Status)]) {
    let mut b = Builder::spawn(Settings {
        dir: dir.to_owned(),
        node: 1,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
    })
    .unwrap();
    for (i, (minute, client, name, status)) in rows.iter().enumerate() {
        let mut wire = Vec::new();
        for l in name.split('.') {
            wire.push(u8::try_from(l.len()).unwrap());
            wire.extend_from_slice(l.as_bytes());
        }
        wire.push(0);
        b.push(
            &QueryEvent {
                ts_us: base() + minute * M + i as u64,
                client_ip: ip(*client),
                client_ref: 0,
                group: 0,
                qtype: 1,
                qclass: 1,
                rcode: Some(0),
                status: *status,
                proto: Proto::Udp,
                flags: 0x8180,
                rule: None,
                upstream: 0,
                attempts: 1,
                t_total_us: 1,
                t_dnssec_us: 0,
                t_upstream_us: 1,
                resp_size: 40,
                answers: 1,
            },
            &wire,
        );
    }
    drop(b);
}

/// Three bins of one minute from `base()`.
fn query(client: Option<&str>) -> TrafficQuery {
    TrafficQuery {
        from_us: base(),
        bin_us: M,
        bins: 3,
        names: true,
        client: client.map(str::to_owned),
        rise: true,
        top: 10,
    }
}

fn sorted(mut v: Vec<TrafficKey>) -> Vec<(String, Option<String>, Vec<u64>)> {
    v.sort_by(|a, b| a.key.cmp(&b.key));
    v.into_iter()
        .map(|k| (k.key, k.holder_now, k.counts))
        .collect()
}

fn run(
    dirs: &[std::path::PathBuf],
    q: &TrafficQuery,
    holders: &Holders,
    privacy: u8,
) -> TrafficPart {
    count(dirs, q, holders, privacy, Bounds::default()).unwrap()
}

fn row(key: &str, holder: Option<&str>, counts: [u64; 3]) -> (String, Option<String>, Vec<u64>) {
    (key.to_owned(), holder.map(str::to_owned), counts.to_vec())
}

/// Address .5 belonged to `apps/deploy/old` until minute 2 (of the history), then to
/// `apps/deploy/new`; .9 is a pod the history does not cover before minute 2.
fn holders() -> Holders {
    let at = |minute: u64| (base() + minute * M) / 1_000_000;
    Holders::with(
        &[
            (ip(5), at(0), at(1), "apps/deploy/old"),
            (ip(5), at(1), u64::MAX, "apps/deploy/new"),
            (ip(9), at(2), u64::MAX, "apps/deploy/late"),
        ],
        &[(ip(5), "apps/deploy/new"), (ip(9), "apps/deploy/late")],
    )
}

fn logs() -> (tempfile::TempDir, tempfile::TempDir) {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write(
        a.path(),
        &[
            (0, 5, "a.example", Status::Cached),
            (1, 5, "b.example", Status::Blocked),
            (2, 5, "b.example", Status::Blocked),
            (0, 9, "c.example", Status::Forwarded),
            (2, 9, "c.example", Status::Forwarded),
        ],
    );
    write(
        b.path(),
        &[
            (2, 7, "b.example", Status::Forwarded),
            (2, 7, "d.example", Status::Forwarded),
        ],
    );
    (a, b)
}

#[test]
fn obs_050_the_count_is_by_who_held_the_address_at_the_time() {
    let (a, b) = logs();
    let dirs = [a.path().to_owned(), b.path().to_owned()];
    let p = run(&dirs, &query(None), &holders(), 0);
    assert_eq!(p.all, [2, 1, 4]);
    assert_eq!(p.totals, [2, 1, 4]);
    assert_eq!(
        sorted(p.clients),
        [
            // Before the history covers .9, its queries are the address's; the workload that
            // holds it now is only said, not counted as it.
            row("10.1.0.7", None, [0, 0, 2]),
            row("10.1.0.9", Some("apps/deploy/late"), [1, 0, 0]),
            row("apps/deploy/late", None, [0, 0, 1]),
            // The same address, by the workload that held it then.
            row("apps/deploy/new", None, [0, 1, 1]),
            row("apps/deploy/old", None, [1, 0, 0]),
        ]
    );
    assert_eq!(
        sorted(p.names),
        [
            row("a.example", None, [1, 0, 0]),
            row("b.example", None, [0, 1, 2]),
            row("c.example", None, [1, 0, 1]),
            row("d.example", None, [0, 0, 1]),
        ]
    );
    let status = |s: &str| p.statuses.iter().find(|x| x.0 == s).map(|x| x.1.clone());
    assert_eq!(status("blocked"), Some(vec![0, 1, 1]));
    assert_eq!(status("forwarded"), Some(vec![1, 0, 3]));
    assert_eq!(status("refused"), None);
    assert_eq!(p.log_from_us, Some(base()));
    assert_eq!(p.complete_from_us, base());
    assert!(p.stopped.is_none() && !p.keys_capped);
}

#[test]
fn obs_050_one_clients_count_holds_its_names_and_the_whole_log_beside_it() {
    let (a, b) = logs();
    let dirs = [a.path().to_owned(), b.path().to_owned()];
    let p = run(&dirs, &query(Some("apps/deploy/new")), &holders(), 0);
    assert_eq!(p.totals, [0, 1, 1]);
    assert_eq!(
        p.all,
        [2, 1, 4],
        "what the log holds, to compare with the counters"
    );
    assert_eq!(sorted(p.names), [row("b.example", None, [0, 1, 1])]);
    // An address is the queries no workload held it for.
    let p = run(&dirs, &query(Some("10.1.0.9")), &holders(), 0);
    assert_eq!(p.totals, [1, 0, 0]);
    assert_eq!(sorted(p.names), [row("c.example", None, [1, 0, 0])]);
}

#[test]
fn obs_050_privacy_levels_leave_out_names_then_clients() {
    let (a, b) = logs();
    let dirs = [a.path().to_owned(), b.path().to_owned()];
    let p = run(&dirs, &query(None), &Holders::default(), 1);
    assert!(p.names.is_empty() && p.names_hidden && !p.clients_hidden);
    assert_eq!(p.clients.len(), 3);
    let p = run(&dirs, &query(None), &Holders::default(), 2);
    assert!(p.names.is_empty() && p.clients.is_empty() && p.clients_hidden);
    assert_eq!(p.totals, [2, 1, 4]);
    let refused = count(
        &dirs,
        &query(Some("10.1.0.7")),
        &Holders::default(),
        2,
        Bounds::default(),
    )
    .unwrap_err();
    assert_eq!(refused.code, telltale_api::problem::Code::PrivacyLevel);
}

#[test]
fn obs_050_a_count_over_its_bounds_says_what_it_left_out() {
    let (a, b) = logs();
    let dirs = [a.path().to_owned(), b.path().to_owned()];
    let bounds = Bounds {
        clients: 1,
        names: 1,
        ..Bounds::default()
    };
    let p = count(&dirs, &query(None), &Holders::default(), 0, bounds).unwrap();
    assert!(p.keys_capped);
    assert_eq!((p.clients.len(), p.names.len()), (1, 1));
    assert_eq!(p.totals, [2, 1, 4], "every row is still in the totals");
    let bounds = Bounds {
        time: Duration::ZERO,
        ..Bounds::default()
    };
    let p = count(&dirs, &query(None), &Holders::default(), 0, bounds).unwrap();
    assert!(p.stopped.is_some_and(|s| s.contains("oldest")));
    assert!(p.complete_from_us > base() + 2 * M);
}

#[test]
fn obs_050_a_node_returns_the_largest_and_the_most_risen() {
    let dir = tempfile::tempdir().unwrap();
    let mut rows = Vec::new();
    // .1 asks a lot all the time; .2 only now; .3 a little before.
    for m in 0..3 {
        rows.extend(std::iter::repeat_n((m, 1, "a.example", Status::Cached), 9));
    }
    rows.extend(std::iter::repeat_n((2, 2, "b.example", Status::Cached), 5));
    rows.push((0, 3, "c.example", Status::Cached));
    rows.sort_by_key(|r| r.0);
    write(dir.path(), &rows);
    let dirs = [dir.path().to_owned()];
    let q = TrafficQuery {
        top: 1,
        ..query(None)
    };
    let p = run(&dirs, &q, &Holders::default(), 0);
    let keys: Vec<_> = sorted(p.clients).into_iter().map(|c| c.0).collect();
    assert_eq!(keys, ["10.1.0.1", "10.1.0.2"]);
}

#[test]
fn obs_050_one_count_at_a_time_and_few_may_wait_for_it() {
    let _tests = test_turn();
    let turn = slot().unwrap();
    // Two wait (and give up after the wait); a third is refused at once.
    let waiting: Vec<_> = (0..2)
        .map(|_| std::thread::spawn(|| slot().map(drop).unwrap_err().code))
        .collect();
    while WAITING.load(Ordering::Acquire) < 2 {
        std::thread::yield_now();
    }
    let started = Instant::now();
    assert_eq!(slot().map(drop).unwrap_err().code, Code::Conflict);
    assert!(started.elapsed() < SLOT_WAIT);
    for w in waiting {
        assert_eq!(w.join().unwrap(), Code::Conflict);
    }
    drop(turn);
    assert!(slot().is_ok());
}

// REQ: OBS-050 — each lasting node's directory says how far its log reaches; a resolver pod's and
// an empty one say nothing.
#[test]
fn obs_050_a_lasting_nodes_log_says_how_far_it_reaches() {
    let (dir, empty) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write(
        dir.path(),
        &[
            (0, 1, "a.example", Status::Cached),
            (2, 1, "a.example", Status::Cached),
        ],
    );
    let source = |d: &Path, node: Option<&str>| Source {
        dir: d.to_owned(),
        node: node.map(|n| (n.to_owned(), format!("{n}-site"))),
    };
    let got = reaches(&[
        source(dir.path(), Some("n1")),
        source(dir.path(), None),
        source(empty.path(), Some("n2")),
    ]);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0].node.as_str(), got[0].label.as_str()),
        ("n1", "n1-site")
    );
    assert_eq!(got[0].oldest_us, base());
    assert!(got[0].newest_us >= base() + 2 * M);
}
