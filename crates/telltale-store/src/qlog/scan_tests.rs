use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use telltale_telemetry::{Proto, QueryEvent, Status};

use super::reader::Dictionary;
use super::scan::{Cut, RowRef, ScanRange, Tally, scan};
use super::*;

const HOUR_US: u64 = 3_600_000_000;

/// Midnight UTC two days ago (the writer's retention runs against the real clock).
fn base_hour() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / 3_600);
        (now / 24 - 2) * 24
    })
}

fn wire(name: &str) -> Vec<u8> {
    let mut w = Vec::new();
    for l in name.split('.') {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

fn ip(last: u8) -> [u8; 16] {
    std::net::Ipv4Addr::new(192, 168, 1, last)
        .to_ipv6_mapped()
        .octets()
}

fn ev(ts_us: u64, client: u8, status: Status) -> QueryEvent {
    QueryEvent {
        ts_us,
        client_ip: ip(client),
        client_ref: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status,
        proto: Proto::Udp,
        flags: 0x8180,
        rule: None,
        upstream: 0,
        attempts: 1,
        t_total_us: 10,
        t_dnssec_us: 0,
        t_upstream_us: 5,
        resp_size: 99,
        answers: 1,
    }
}

/// `n` rows an hour for `hours` hours from [`base_hour`], `clients` devices and 7 names.
fn populate(dir: &Path, node: u16, hours: u64, n: u64, clients: u64) {
    let mut b = Builder::spawn(Settings {
        dir: dir.to_owned(),
        node,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
    })
    .unwrap();
    for h in 0..hours {
        for i in 0..n {
            let ts = (base_hour() + h) * HOUR_US + i * (HOUR_US / n);
            let status = if i % 4 == 0 {
                Status::Blocked
            } else {
                Status::Forwarded
            };
            let client = u8::try_from(i % clients).unwrap() + 1;
            b.push(
                &ev(ts, client, status),
                &wire(&format!("n{}.example", i % 7)),
            );
        }
    }
    drop(b);
}

#[derive(Default)]
struct Sum {
    rows: u64,
    clients: BTreeMap<[u8; 16], u64>,
    names: BTreeMap<Vec<u8>, u64>,
    statuses: BTreeMap<u8, u64>,
    times: Vec<u64>,
}

impl Tally for Sum {
    fn segment(&mut self, _: &Dictionary) {}
    fn row(&mut self, d: &Dictionary, r: RowRef) {
        self.rows += 1;
        *self.clients.entry(d.clients[r.client_id]).or_default() += 1;
        if let Some(n) = d.name(r.name_id) {
            *self.names.entry(n.to_vec()).or_default() += 1;
        }
        *self.statuses.entry(r.status).or_default() += 1;
        self.times.push(r.ts_us);
    }
}

fn range(from_us: u64, to_us: u64, names: bool, max_rows: u64) -> ScanRange {
    ScanRange {
        from_us,
        to_us,
        names,
        max_rows,
        deadline: Instant::now() + Duration::from_secs(30),
    }
}

/// Every row the search finds in `[from, to)` of each directory.
fn searched(dirs: &[PathBuf], from_us: u64, to_us: u64) -> Vec<Row> {
    let mut rows = Vec::new();
    for d in dirs {
        let f = Filter {
            from_us,
            to_us,
            ..Filter::default()
        };
        rows.extend(search(d, &f, 100_000, None).unwrap().rows);
    }
    rows
}

#[test]
fn obs_050_the_scan_counts_what_the_search_finds_over_several_logs() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    populate(a.path(), 1, 3, 200, 9);
    populate(b.path(), 2, 2, 90, 4);
    let dirs = vec![a.path().to_owned(), b.path().to_owned()];
    // Half of the first hour to half of the third: blocks straddle both ends.
    let from = base_hour() * HOUR_US + HOUR_US / 2;
    let to = (base_hour() + 2) * HOUR_US + HOUR_US / 2;
    for names in [true, false] {
        let mut sum = Sum::default();
        let done = scan(&dirs, &range(from, to, names, u64::MAX), &mut sum).unwrap();
        let rows = searched(&dirs, from, to);
        assert_eq!(done.cut, None);
        assert_eq!(done.complete_from_us, from);
        assert_eq!(done.skipped, 0);
        assert_eq!(done.log_from_us, Some(base_hour() * HOUR_US));
        assert_eq!(done.rows, rows.len() as u64);
        assert_eq!(sum.rows, done.rows);
        let mut clients = BTreeMap::<[u8; 16], u64>::new();
        let mut statuses = BTreeMap::<u8, u64>::new();
        for r in &rows {
            *clients.entry(r.client_ip).or_default() += 1;
            *statuses.entry(r.status as u8).or_default() += 1;
        }
        assert_eq!(sum.clients, clients);
        assert_eq!(sum.statuses, statuses);
        if names {
            let mut want = BTreeMap::<Vec<u8>, u64>::new();
            for r in &rows {
                *want.entry(wire(&r.name)).or_default() += 1;
            }
            assert_eq!(sum.names, want);
        } else {
            assert!(sum.names.is_empty(), "no name was read");
        }
    }
}

#[test]
fn obs_050_a_row_bound_leaves_out_the_oldest_and_says_from_where_it_is_complete() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 1, 3, 100, 5);
    let dirs = vec![tmp.path().to_owned()];
    let (from, to) = (base_hour() * HOUR_US, (base_hour() + 3) * HOUR_US);
    let mut sum = Sum::default();
    let done = scan(&dirs, &range(from, to, false, 150), &mut sum).unwrap();
    assert_eq!(done.cut, Some(Cut::Rows));
    assert_eq!(done.rows, 200, "the bound is checked between blocks");
    assert!(done.complete_from_us > from && done.complete_from_us <= (base_hour() + 1) * HOUR_US);
    // Everything from there on was handed over, and nothing of the newest two hours is missing.
    let newer = searched(&dirs, done.complete_from_us, to).len();
    assert_eq!(
        sum.times
            .iter()
            .filter(|&&t| t >= done.complete_from_us)
            .count(),
        newer
    );
}

#[test]
fn obs_050_a_passed_deadline_reads_no_block_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    populate(tmp.path(), 1, 2, 50, 5);
    let dirs = vec![tmp.path().to_owned()];
    let (from, to) = (base_hour() * HOUR_US, (base_hour() + 2) * HOUR_US);
    let mut sum = Sum::default();
    let mut r = range(from, to, true, u64::MAX);
    r.deadline = Instant::now();
    let done = scan(&dirs, &r, &mut sum).unwrap();
    assert_eq!((done.cut, done.rows), (Some(Cut::Deadline), 0));
    // The newest row is unread: nothing at or before it counts as complete.
    assert!(done.complete_from_us > (base_hour() + 1) * HOUR_US);
}

#[test]
fn obs_050_an_empty_or_missing_log_holds_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = vec![tmp.path().join("none")];
    let mut sum = Sum::default();
    let done = scan(&dirs, &range(0, HOUR_US, true, 10), &mut sum).unwrap();
    assert_eq!((done.rows, done.log_from_us, done.cut), (0, None, None));
}
