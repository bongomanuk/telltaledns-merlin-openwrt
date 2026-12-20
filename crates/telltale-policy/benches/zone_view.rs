//! REQ: DNS-023 (ADR-306) — the zone lookup on the query path: 1,000 hits and 1,000 misses (names
//! the zone does not hold, and names that exist only because something is below them) against
//! plain `LocalData` (a zone's own records: a hit is a lookup, the existence test of a miss scans
//! every key, `has_below`), and through the swapped `ZoneView` of a zone that takes cluster names
//! (the same hit; the existence test of a miss is one set lookup), at 250 and at 2,000 names.
//! Only the public API is used.

// Made-up names from small counters; a bench's set-up may unwrap.
#![allow(clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use telltale_policy::{ClusterName, ClusterNames, ClusterTarget, LocalData, ZoneKey};
use telltale_proto::{NameBuf, Query, build_query, parse_query, rtype};

fn nb(s: &str) -> NameBuf {
    NameBuf::from_presentation(s).unwrap()
}

fn queries(names: &[String]) -> Vec<Vec<u8>> {
    names
        .iter()
        .map(|n| {
            let mut buf = [0u8; 512];
            let len = build_query(&mut buf, 7, &nb(n), rtype::A, 1, false, None).unwrap();
            buf[..len].to_vec()
        })
        .collect()
}

fn names(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("app{i}.ns{}.home.example", i % 25))
        .collect()
}

fn static_zone(names: &[String]) -> LocalData {
    let mut d = LocalData::default();
    for n in names {
        d.add(n, "A", "192.0.2.1", 60).unwrap();
    }
    d
}

fn lookups(c: &mut Criterion) {
    for size in [250usize, 2000] {
        let held = names(size);
        // 1,000 misses: names that are under the zone and not in it, a quarter of them with a
        // name below them (`ns3.home.example`), which exist without records.
        let missing: Vec<String> = (0..1000)
            .map(|i| match i % 4 {
                0 => format!("ns{}.home.example", i % 25),
                _ => format!("nothing{i}.ns{}.home.example", i % 25),
            })
            .collect();
        let hit_q = queries(&held[..held.len().min(1000)]);
        let miss_names: Vec<NameBuf> = missing.iter().map(|n| nb(n)).collect();

        let plain = static_zone(&held);
        let reg = ClusterNames::new();
        let key = ZoneKey::new("home.example", Vec::<String>::new());
        let slot = reg.register(key.clone(), 60, LocalData::default());
        reg.set(
            vec![(
                key,
                held.iter()
                    .map(|n| ClusterName {
                        name: n.clone(),
                        target: ClusterTarget::Addrs(vec!["192.0.2.1".parse().unwrap()]),
                    })
                    .collect(),
            )],
            true,
        );

        let mut g = c.benchmark_group(format!("zone {size} names"));
        let mut out = [0u8; 1500];
        g.bench_function("hits, plain LocalData", |b| {
            b.iter(|| {
                for raw in &hit_q {
                    let q: Query<'_> = parse_query(raw).unwrap();
                    black_box(plain.answer(&q, &mut out, None));
                }
            });
        });
        g.bench_function("hits, swapped view", |b| {
            b.iter(|| {
                for raw in &hit_q {
                    let q: Query<'_> = parse_query(raw).unwrap();
                    let v = slot.view();
                    black_box(v.data.answer(&q, &mut out, None));
                }
            });
        });
        g.bench_function("misses, plain has_below scan", |b| {
            b.iter(|| {
                for n in &miss_names {
                    black_box(plain.has_below(n));
                }
            });
        });
        g.bench_function("misses, swapped view set", |b| {
            b.iter(|| {
                for n in &miss_names {
                    let v = slot.view();
                    black_box(v.has_below(n));
                }
            });
        });
        g.finish();
    }
}

criterion_group!(benches, lookups);
criterion_main!(benches);
