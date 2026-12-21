// REQ: OBS-003 (ADR-301) — the span filter of a search by the name of a device recognized by client ID:
// a list of `(client_ref, time range)` pieces a row must be in, applied after the time range has
// chosen segments and blocks. It matches exactly its pieces, costs nothing when unused, reads no
// segment for no piece, skips blocks by their headers, and never changes cursors or paging.

use std::path::Path;
use std::time::Duration;

use telltale_telemetry::{Proto, QueryEvent, Status};

use super::search::{SPAN_CALLS, predicate_columns};
use super::*;

const HOUR_US: u64 = 3_600_000_000;

/// The base hour of the tests that write through the store: midnight UTC two to three days ago (the
/// writer enforces its retention against the real clock).
fn base_hour() -> u64 {
    static BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        let now_hour = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / 3_600);
        (now_hour / 24 - 2) * 24
    })
}

fn piece(client_ref: u32, from_us: u64, to_us: u64) -> ClientPiece {
    ClientPiece {
        client_ref,
        from_us,
        to_us,
    }
}

fn spans(pieces: Vec<ClientPiece>) -> ClientSpans {
    ClientSpans::new(pieces).expect("within the bound")
}

/// A small deterministic generator (no dependency): the next value of `x`.
fn next(x: &mut u64) -> u64 {
    *x = x
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *x >> 33
}

// REQ: OBS-003 (ADR-301) — the filter matches exactly its pieces: both ends inclusive, input in any
// order, overlapping and touching pieces of one `client_ref` merged, no row of `client_ref` 0, the
// largest time, and (on random pieces) what a linear scan over the pieces says.
#[test]
fn obs_003_a_span_filter_matches_exactly_its_pieces() {
    let s = spans(vec![
        piece(2, 50, 60),
        piece(1, 10, 20),
        piece(1, 21, 30),
        piece(1, 25, 40),
        piece(1, 42, 45),
        piece(0, 0, 100),
        piece(3, 9, 5),
        piece(4, 5, u64::MAX),
    ]);
    assert_eq!(
        s.pieces(),
        [
            piece(1, 10, 40),
            piece(1, 42, 45),
            piece(2, 50, 60),
            piece(4, 5, u64::MAX)
        ]
    );
    assert_eq!(s.hull(), Some((5, u64::MAX)));
    for (cr, ts, want) in [
        (1, 9, false),
        (1, 10, true),
        (1, 40, true),
        (1, 41, false),
        (1, 42, true),
        (1, 45, true),
        (1, 46, false),
        (2, 49, false),
        (2, 50, true),
        (2, 60, true),
        (2, 61, false),
        (0, 50, false),
        (3, 7, false),
        (4, 4, false),
        (4, 5, true),
        (4, u64::MAX, true),
        (5, 50, false),
    ] {
        assert_eq!(s.contains(cr, ts), want, "client_ref {cr} at {ts}");
    }
    assert!(s.meets(0, 5) && s.meets(40, 41) && !s.meets(0, 4));
    assert!(spans(Vec::new()).is_empty() && spans(vec![piece(0, 1, 2)]).is_empty());
    assert_eq!(spans(Vec::new()).hull(), None);
    assert!(!spans(Vec::new()).contains(1, 1) && !spans(Vec::new()).meets(0, u64::MAX));
    // Random pieces: the binary search says what a scan over the (unmerged) pieces says.
    let mut x = 7;
    for _ in 0..300 {
        let raw: Vec<ClientPiece> = (0..next(&mut x) % 12)
            .map(|_| {
                let from = next(&mut x) % 100;
                piece(
                    u32::try_from(next(&mut x) % 5).unwrap(),
                    from,
                    from + next(&mut x) % 30,
                )
            })
            .collect();
        let s = spans(raw.clone());
        for cr in 0..6u32 {
            for ts in 0..140u64 {
                let scan = raw
                    .iter()
                    .any(|p| p.client_ref == cr && cr != 0 && p.from_us <= ts && ts <= p.to_us);
                assert_eq!(s.contains(cr, ts), scan, "{raw:?}: {cr} at {ts}");
            }
        }
        for (a, b) in [(0u64, 10u64), (20, 21), (95, 200), (139, 139)] {
            let scan = raw
                .iter()
                .any(|p| p.client_ref != 0 && p.from_us <= b && a <= p.to_us);
            assert_eq!(s.meets(a, b), scan, "{raw:?}: {a}..{b}");
        }
    }
}

// REQ: OBS-003 (ADR-301) — more than 1,024 pieces (after merging) is an error, never a cut list: a
// cut list would return fewer rows than the log names as the device. 1,024 are fine, and pieces that
// touch merge before they are counted.
#[test]
fn obs_003_more_pieces_than_the_bound_are_refused_not_cut() {
    let apart =
        |n: u64| -> Vec<ClientPiece> { (0..n).map(|i| piece(1, 3 * i, 3 * i + 1)).collect() };
    assert_eq!(
        ClientSpans::new(apart(1_024)).unwrap().pieces().len(),
        1_024
    );
    assert_eq!(
        ClientSpans::new(apart(1_025)).unwrap_err(),
        TooManyPieces(1_025)
    );
    assert_eq!(MAX_PIECES, 1_024);
    // Two thousand pieces that touch are one.
    let touching: Vec<ClientPiece> = (0..2_000).map(|i| piece(1, 2 * i, 2 * i + 1)).collect();
    assert_eq!(ClientSpans::new(touching).unwrap().pieces().len(), 1);
    // The same count over many references is counted the same.
    let refs: Vec<ClientPiece> = (1..=1_025u32).map(|r| piece(r, 0, 1)).collect();
    assert!(ClientSpans::new(refs).is_err());
}

fn settings(dir: &Path) -> Settings {
    Settings {
        dir: dir.to_owned(),
        node: 7,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
    }
}

fn wire(name: &str) -> Vec<u8> {
    let mut w = Vec::new();
    for l in name.split('.').filter(|l| !l.is_empty()) {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

fn event(ts_us: u64, client_ref: u32, status: Status) -> QueryEvent {
    QueryEvent {
        ts_us,
        client_ip: std::net::Ipv4Addr::new(10, 0, 0, 1)
            .to_ipv6_mapped()
            .octets(),
        client_ref,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status,
        proto: Proto::Doh,
        flags: 0x8180,
        rule: None,
        upstream: 1,
        attempts: 1,
        t_total_us: 900,
        t_dnssec_us: 0,
        t_upstream_us: 800,
        resp_size: 60,
        answers: 1,
    }
}

const PER_HOUR: u64 = 20_000;
const HOURS: u64 = 3;

/// Three hours of 20,000 rows each (three blocks of up to 8,192 an hour): `client_ref` cycles 1 to
/// 20, every 10th row is blocked, names cycle through 50.
fn log(dir: &Path) {
    let mut b = Builder::spawn(settings(dir)).unwrap();
    for h in 0..HOURS {
        for i in 0..PER_HOUR {
            let ts = (base_hour() + h) * HOUR_US + i * (HOUR_US / PER_HOUR);
            let status = if i % 10 == 0 {
                Status::Blocked
            } else {
                Status::Forwarded
            };
            let client_ref = u32::try_from(i % 20).unwrap() + 1;
            b.push(
                &event(ts, client_ref, status),
                &wire(&format!("www.site{}.example", i % 50)),
            );
        }
    }
    drop(b);
}

fn rows(dir: &Path, f: &Filter, limit: usize, threads: usize) -> Vec<Row> {
    let opts = Options {
        threads,
        on_thread_start: None,
    };
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = search_with(dir, f, limit, cursor, &opts).unwrap();
        out.extend(page.rows);
        match page.next {
            Some(c) => cursor = Some(c),
            None => return out,
        }
    }
}

fn at(hour: u64, minute: u64) -> u64 {
    (base_hour() + hour) * HOUR_US + minute * 60_000_000
}

// REQ: OBS-003 (ADR-301) — a filter with no piece matches no row and opens no segment: not the whole
// log, which is what "no filter" would be (a device the history never gave a key in the range).
// The estimate reads nothing either, and pieces no row falls in return nothing.
#[test]
fn obs_003_an_empty_span_filter_matches_no_row_and_opens_no_segment() {
    let tmp = tempfile::tempdir().unwrap();
    log(tmp.path());
    let none = Filter {
        client_spans: Some(spans(Vec::new())),
        ..Filter::default()
    };
    let page = search(tmp.path(), &none, 100, None).unwrap();
    assert!(page.rows.is_empty() && page.next.is_none());
    assert_eq!(page.stats, SearchStats::default(), "no segment was opened");
    assert_eq!(estimate(tmp.path(), &none).unwrap(), Estimate::default());
    // Pieces of a reference no row has, and pieces before the log.
    for p in [piece(99, 0, u64::MAX), piece(5, 0, at(0, 0) - 1)] {
        let f = Filter {
            client_spans: Some(spans(vec![p])),
            ..Filter::default()
        };
        assert!(rows(tmp.path(), &f, 100, 1).is_empty(), "{p:?}");
    }
    // The same log without the filter has every row.
    assert_eq!(
        rows(tmp.path(), &Filter::default(), 1000, 1).len() as u64,
        HOURS * PER_HOUR
    );
}

// REQ: OBS-003 (ADR-301) — the rows a span filter returns are exactly the rows of the log whose
// `client_ref` and time are in a piece, in the same order, whatever the page size and the number of
// search threads, and every row once: the cursors are those of any search.
#[test]
fn obs_003_paging_with_a_span_filter_covers_every_matching_row_once() {
    let tmp = tempfile::tempdir().unwrap();
    log(tmp.path());
    let pieces = vec![
        piece(5, at(0, 10), at(0, 40)),
        piece(5, at(2, 5), at(2, 50)),
        piece(7, at(1, 0), at(1, 59)),
        piece(7, at(1, 30), at(2, 10)),
        piece(12, at(0, 0), u64::MAX),
    ];
    let s = spans(pieces);
    let all = rows(tmp.path(), &Filter::default(), 1000, 1);
    let want: Vec<&Row> = all
        .iter()
        .filter(|r| s.contains(r.client_ref, r.ts_us))
        .collect();
    assert!(
        want.len() > 1_000 && want.len() < all.len() / 4,
        "{}",
        want.len()
    );
    let f = Filter {
        client_spans: Some(s.clone()),
        ..Filter::default()
    };
    for (limit, threads) in [(1000, 1), (3, 1), (7, 2), (1000, 3)] {
        let got = rows(tmp.path(), &f, limit, threads);
        assert_eq!(got.len(), want.len(), "limit {limit}, {threads} threads");
        assert!(
            got.iter().zip(&want).all(|(a, b)| a == *b),
            "limit {limit}, {threads} threads"
        );
    }
    // With another filter beside it: both must hold.
    let both = Filter {
        status: vec![Status::Blocked],
        client_spans: Some(s.clone()),
        ..Filter::default()
    };
    let want_blocked: Vec<&Row> = want
        .iter()
        .copied()
        .filter(|r| r.status == Status::Blocked)
        .collect();
    let got = rows(tmp.path(), &both, 10, 1);
    assert_eq!(got.len(), want_blocked.len());
    assert!(got.iter().zip(&want_blocked).all(|(a, b)| a == *b));
    // And a time range beside it: the range chooses, the pieces keep.
    let ranged = Filter {
        from_us: at(1, 0),
        to_us: at(1, 45),
        client_spans: Some(s),
        ..Filter::default()
    };
    let got = rows(tmp.path(), &ranged, 1000, 1);
    let expect: Vec<&Row> = want
        .iter()
        .copied()
        .filter(|r| r.ts_us >= at(1, 0) && r.ts_us < at(1, 45))
        .collect();
    assert_eq!(got.len(), expect.len());
    assert!(got.iter().zip(&expect).all(|(a, b)| a == *b));
}

// REQ: OBS-003 (ADR-301) — a block is skipped by its header when its time range meets no piece, after
// the time range has chosen the candidates: the blocks a search with pieces reads are the blocks the
// same time range alone leaves that meet a piece, and a block that no piece meets is never read. The
// estimate counts the same blocks.
#[test]
fn obs_003_the_span_filter_skips_blocks_by_header_after_the_time_range() {
    let tmp = tempfile::tempdir().unwrap();
    log(tmp.path());
    // A piece of 10 minutes inside the middle hour.
    let (a, b) = (at(1, 20), at(1, 30));
    let f = Filter {
        client_spans: Some(spans(vec![piece(5, a, b)])),
        ..Filter::default()
    };
    // The same range and reference by the filters of the store as they were: its blocks are the ones
    // the pieces may also read (the limit stops neither: far fewer rows than it).
    let by_range = Filter {
        from_us: a,
        to_us: b + 1,
        client_ref: Some(5),
        ..Filter::default()
    };
    let with = search(tmp.path(), &f, 1000, None).unwrap();
    let range_only = search(tmp.path(), &by_range, 1000, None).unwrap();
    assert!(with.stats.blocks_read >= 1);
    assert_eq!(
        with.stats.blocks_read, range_only.stats.blocks_read,
        "the blocks the range alone leaves that meet the piece: {with:?} {range_only:?}"
    );
    assert!(
        with.stats.blocks_read < with.stats.blocks_total,
        "a block outside the piece was read: {:?}",
        with.stats
    );
    assert_eq!(
        estimate(tmp.path(), &f).unwrap().blocks,
        estimate(tmp.path(), &by_range).unwrap().blocks
    );
    // The rows are the piece's, and only that reference's.
    assert_ne!(with.rows.len(), 0);
    assert!(
        with.rows
            .iter()
            .all(|r| r.client_ref == 5 && r.ts_us >= a && r.ts_us <= b)
    );
}

// REQ: OBS-003 (ADR-301) — the segments are cut to the hull of the pieces: a piece in the last hour
// opens that hour's segment, not the other two, while a search with the time range alone opens them
// all.
#[test]
fn obs_003_the_hull_narrows_the_segments_opened() {
    let tmp = tempfile::tempdir().unwrap();
    log(tmp.path());
    let f = Filter {
        client_spans: Some(spans(vec![piece(5, at(2, 10), at(2, 20))])),
        ..Filter::default()
    };
    let narrowed = search(tmp.path(), &f, 1000, None).unwrap();
    // A search for a reference no row has visits every segment the time range leaves.
    let open = search(
        tmp.path(),
        &Filter {
            client_ref: Some(99),
            ..Filter::default()
        },
        1000,
        None,
    )
    .unwrap();
    assert_eq!(narrowed.stats.segments, 1, "{:?}", narrowed.stats);
    assert_eq!(open.stats.segments, usize::try_from(HOURS).unwrap());
    let wide = Filter {
        client_spans: Some(spans(vec![
            piece(5, at(0, 10), at(0, 20)),
            piece(5, at(2, 10), at(2, 20)),
        ])),
        ..Filter::default()
    };
    let wide = search(tmp.path(), &wide, 1000, None).unwrap();
    assert!(
        wide.stats.segments > narrowed.stats.segments,
        "{:?}",
        wide.stats
    );
    assert_eq!(
        estimate(tmp.path(), &f).unwrap().segments,
        1,
        "the estimate cuts the segments the same way"
    );
}

// REQ: OBS-003 (ADR-301) — a search without the filter costs nothing for it: no row or block is
// tested (a counter on the filter's two tests stays at 0 over a battery of searches), no column is
// added to what a search reads (`predicate_columns` of a filter without it is what it was, and
// with it adds none: the columns are read where the rows are tested), and a search with it does count.
#[test]
#[allow(clippy::too_many_lines)]
fn obs_003_an_unused_span_filter_costs_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    log(tmp.path());
    SPAN_CALLS.with(|n| n.set(0));
    let battery = [
        Filter::default(),
        Filter {
            name: Some(NameMatch::Substring("site1".into())),
            ..Filter::default()
        },
        Filter {
            name: Some(NameMatch::Exact("www.site3.example".into())),
            not: Not {
                name: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        Filter {
            client_ip: Some(
                std::net::Ipv4Addr::new(10, 0, 0, 1)
                    .to_ipv6_mapped()
                    .octets(),
            ),
            ..Filter::default()
        },
        Filter {
            status: vec![Status::Blocked],
            qtype: vec![1],
            ..Filter::default()
        },
        Filter {
            status: vec![Status::Blocked],
            not: Not {
                status: true,
                ..Not::default()
            },
            ..Filter::default()
        },
        Filter {
            from_us: at(1, 0),
            to_us: at(1, 30),
            client_ref: Some(3),
            ..Filter::default()
        },
        Filter {
            min_total_us: Some(500),
            group: Some(0),
            ..Filter::default()
        },
    ];
    let mut seen = Vec::new();
    for f in &battery {
        let p = search(tmp.path(), f, 50, None).unwrap();
        seen.push((p.rows.len(), p.stats));
        let _ = estimate(tmp.path(), f).unwrap();
        // The counter is the test thread's own, so only a search that runs here can show a call:
        // the worker threads of a parallel search are checked by the rows they return (the same).
        let threaded = search_with(
            tmp.path(),
            f,
            50,
            None,
            &Options {
                threads: 2,
                on_thread_start: None,
            },
        )
        .unwrap();
        let times = |p: &Page| p.rows.iter().map(|r| r.ts_us).collect::<Vec<_>>();
        assert_eq!(
            times(&threaded),
            times(&search(tmp.path(), f, 50, None).unwrap())
        );
    }
    assert!(seen.iter().all(|(n, _)| *n > 0), "{seen:?}");
    assert_eq!(
        SPAN_CALLS.with(std::cell::Cell::get),
        0,
        "a filter that is not used was tested"
    );
    // The columns a search reads: unchanged by the new field, and none added by it.
    assert_eq!(predicate_columns(&Filter::default()).len(), 0);
    let busy = Filter {
        status: vec![Status::Blocked],
        qtype: vec![1],
        client_ref: Some(1),
        ..Filter::default()
    };
    let columns = predicate_columns(&busy);
    assert_eq!(
        columns,
        [
            super::format::Col::ClientRef,
            super::format::Col::Qtype,
            super::format::Col::Status
        ]
    );
    let with = Filter {
        client_spans: Some(spans(vec![piece(1, 0, u64::MAX)])),
        ..busy
    };
    assert_eq!(predicate_columns(&with), columns);
    // The same search with a filter that keeps every row of the device does test rows.
    let kept = search(tmp.path(), &with, 50, None).unwrap();
    assert!(kept.rows.iter().all(|r| r.client_ref == 1));
    assert!(SPAN_CALLS.with(std::cell::Cell::get) > 0);
}
