//! The MAC vendor table (REQ: OBS-025, NFR-001, ADR-289): the embedded table's content digest,
//! its lookups against a model of the old table's rules, golden full-MAC cases, a table that
//! does not parse, and the builder.

#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use super::{BLOB, Table, lookup, parse, parse_mac, stats, table, u32_at};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn leb(s: &[u8], p: &mut usize) -> u32 {
    let (mut v, mut shift) = (0u32, 0);
    loop {
        let b = s[*p];
        *p += 1;
        v |= u32::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

/// Every vendor name, decoded front to back (a different path from `Table::name`).
fn all_names(t: &Table) -> Vec<String> {
    let per = 1usize << t.name_log2;
    let mut out: Vec<String> = Vec::new();
    for b in 0..t.anchors.len() / 4 {
        let mut p = usize::try_from(u32_at(t.anchors, b).unwrap()).unwrap();
        let mut prev: Vec<u8> = Vec::new();
        while out.len() < ((b + 1) * per).min(t.vendors) {
            let shared = usize::from(t.names[p]);
            p += 1;
            let len = t.names[p..].iter().position(|&c| c == 0).unwrap();
            let mut cur = prev[..shared].to_vec();
            cur.extend_from_slice(&t.names[p..p + len]);
            p += len + 1;
            out.push(String::from_utf8(cur.clone()).unwrap());
            prev = cur;
        }
    }
    assert_eq!(out.len(), t.vendors);
    out
}

/// Every (prefix, vendor index) of one registry, decoded front to back.
fn all_prefixes(ix: &super::Index, log2: u8) -> Vec<(u32, u16)> {
    let per = 1usize << log2;
    let mut out = Vec::new();
    for b in 0..ix.keys.len() / 4 {
        let mut key = u32_at(ix.keys, b).unwrap();
        let mut p = usize::try_from(u32_at(ix.offs, b).unwrap()).unwrap();
        for i in 0..per.min(ix.n - b * per) {
            if i > 0 {
                key += leb(ix.stream, &mut p);
            }
            let at = (b * per + i) * 2;
            out.push((
                key,
                u16::from_le_bytes([ix.vendors[at], ix.vendors[at + 1]]),
            ));
        }
        let end = if b + 1 < ix.keys.len() / 4 {
            usize::try_from(u32_at(ix.offs, b + 1).unwrap()).unwrap()
        } else {
            ix.stream.len()
        };
        assert_eq!(p, end, "block {b}: the stream ends where the block ends");
    }
    assert_eq!(out.len(), ix.n);
    out
}

type Entries = Vec<(u32, String)>;

/// (MA-M entries, MA-L entries) in prefix order with their vendor names.
fn entries(t: &Table) -> (Entries, Entries) {
    let names = all_names(t);
    let with_names = |v: Vec<(u32, u16)>| -> Entries {
        v.into_iter()
            .map(|(k, i)| (k, names[usize::from(i)].clone()))
            .collect()
    };
    (
        with_names(all_prefixes(&t.mam, t.entry_log2)),
        with_names(all_prefixes(&t.mal, t.entry_log2)),
    )
}

/// The canonical dump (`presets/build-oui.py --dump`): MA-M lines, then MA-L lines.
fn dump(t: &Table) -> Vec<u8> {
    use std::fmt::Write;
    let (mam, mal) = entries(t);
    let mut s = String::new();
    for (k, n) in &mam {
        writeln!(s, "M {k:07X} {n}").unwrap();
    }
    for (k, n) in &mal {
        writeln!(s, "L {k:06X} {n}").unwrap();
    }
    s.into_bytes()
}

struct Model {
    mam: BTreeMap<u32, String>,
    mal: BTreeMap<u32, String>,
}

impl Model {
    fn of(t: &Table) -> Self {
        let (mam, mal) = entries(t);
        Model {
            mam: mam.into_iter().collect(),
            mal: mal.into_iter().collect(),
        }
    }

    /// The lookup rules of the old table, written out: private addresses have no vendor, then
    /// the MA-M entry for the 28-bit prefix, then the MA-L entry for the 24-bit one.
    fn get(&self, mac: [u8; 6]) -> Option<String> {
        if mac[0] & 2 != 0 {
            return None;
        }
        let v28 = (u32::from(mac[0]) << 20)
            | (u32::from(mac[1]) << 12)
            | (u32::from(mac[2]) << 4)
            | (u32::from(mac[3]) >> 4);
        let v24 = (u32::from(mac[0]) << 16) | (u32::from(mac[1]) << 8) | u32::from(mac[2]);
        self.mam.get(&v28).or_else(|| self.mal.get(&v24)).cloned()
    }
}

fn mac_m(k: u32, low: u8, tail: [u8; 2]) -> [u8; 6] {
    let b = k.to_be_bytes();
    [
        (b[0] << 4) | (b[1] >> 4),
        (b[1] << 4) | (b[2] >> 4),
        (b[2] << 4) | (b[3] >> 4),
        (b[3] << 4) | (low & 0xF),
        tail[0],
        tail[1],
    ]
}

fn mac_l(k: u32, tail: [u8; 3]) -> [u8; 6] {
    let b = k.to_be_bytes();
    [b[1], b[2], b[3], tail[0], tail[1], tail[2]]
}

fn embedded() -> &'static Table<'static> {
    table().expect("the embedded table parses")
}

// REQ: OBS-025, NFR-001 (ADR-289) — the new layout holds exactly the old table's entries: the
// canonical dump of every entry (MA-M in prefix order, then MA-L; 46,944 lines) has the digest
// recorded from the TTOUI1 table of 2026-10-09. The 18 MA-L entries with the private bit set
// are in it, though no lookup reaches them.
#[test]
fn obs_025_oui_content_digest_is_unchanged() {
    let t = embedded();
    let d = dump(t);
    assert_eq!(d.split(|b| *b == b'\n').count(), 46_944 + 1);
    assert_eq!(d.len(), 1_137_023);
    let want = std::fs::read_to_string(root().join("presets/testdata/oui-golden.digest")).unwrap();
    let blake = want
        .lines()
        .find_map(|l| l.strip_prefix("blake3 "))
        .expect("a blake3 line");
    assert_eq!(blake3::hash(&d).to_hex().as_str(), blake.trim());
    // The builder's own reader gives the same dump, so its sha256 line can be cross-checked
    // with `python3 presets/build-oui.py --dump | sha256sum`.
    if let Some(out) = python(&[OsStr::new("--dump")]) {
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, d, "the builder's reader and this one agree");
    }
}

// REQ: OBS-025, NFR-001 — the header's counts and the directory: every block's first prefix is
// the entry it names, so the walk starts where the table says.
#[test]
fn obs_025_oui_stats_and_directory_match_the_entries() {
    let t = embedded();
    let (vendors, mam, mal, bytes) = stats();
    assert_eq!((vendors, mam, mal), (25_439, 6_628, 40_316));
    assert_eq!(bytes, BLOB.len());
    let (em, el) = entries(t);
    assert_eq!((em.len(), el.len()), (mam, mal));
    let per = 1usize << t.entry_log2;
    for (ix, e) in [(&t.mam, &em), (&t.mal, &el)] {
        for b in 0..ix.keys.len() / 4 {
            assert_eq!(u32_at(ix.keys, b).unwrap(), e[b * per].0, "block {b}");
        }
    }
    assert!(em.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(el.windows(2).all(|w| w[0].0 < w[1].0));
    let names = all_names(t);
    assert!(names.windows(2).all(|w| w[0] < w[1]), "sorted, unique");
    assert!(names.iter().all(|n| !n.is_empty() && n.len() <= 32));
}

// REQ: OBS-025, NFR-001 — every vendor name resolves through the lookup path's own decoder
// (up to 63 names from an anchor): the first and last name of every name block, and all the
// names between. An index past the vendors is no vendor.
#[test]
fn obs_025_oui_every_name_resolves_from_its_anchor() {
    let t = embedded();
    let names = all_names(t);
    for (i, want) in names.iter().enumerate() {
        let got = t.name(u16::try_from(i).unwrap());
        assert_eq!(got.as_deref(), Some(want.as_str()), "name {i}");
    }
    assert_eq!(t.name(u16::try_from(names.len()).unwrap()), None);
    assert_eq!(t.name(u16::MAX), None);
}

// REQ: OBS-025, NFR-001 — the decoder's lookup agrees with the old table's rules for every
// entry: a full MAC under each prefix (the low bits vary), the neighbours prefix-1 and
// prefix+1, and so every first and last entry of every block. MA-M first, then MA-L; the
// private bit decides before any lookup.
#[test]
fn obs_025_oui_lookup_matches_the_model_on_every_entry() {
    let t = embedded();
    let m = Model::of(t);
    let check = |mac: [u8; 6]| {
        assert_eq!(t.lookup(mac), m.get(mac), "{mac:02X?}");
    };
    let mut reachable = 0usize;
    // The entries a lookup can reach: not the ones whose first byte has the private bit.
    let expected = m.mam.keys().filter(|k| (**k >> 20) & 2 == 0).count()
        + m.mal.keys().filter(|k| (**k >> 16) & 2 == 0).count();
    for (i, k) in m.mam.keys().copied().enumerate() {
        let (low, tail) = if i % 2 == 0 {
            (0x0, [0x00, 0x00])
        } else {
            (0xF, [0xAB, 0xCD])
        };
        check(mac_m(k, low, tail));
        reachable += usize::from(m.get(mac_m(k, low, tail)).is_some());
        check(mac_m(k, 0xF - low, tail));
        if let Some(prev) = k.checked_sub(1) {
            check(mac_m(prev, low, tail));
        }
        if k + 1 < 1 << 28 {
            check(mac_m(k + 1, low, tail));
        }
    }
    for (i, k) in m.mal.keys().copied().enumerate() {
        let tail = if i % 2 == 0 {
            [0x00, 0x00, 0x00]
        } else {
            [0xAB, 0xCD, 0xEF]
        };
        check(mac_l(k, tail));
        reachable += usize::from(m.get(mac_l(k, tail)).is_some());
        if let Some(prev) = k.checked_sub(1) {
            check(mac_l(prev, tail));
        }
        if k + 1 < 1 << 24 {
            check(mac_l(k + 1, tail));
        }
    }
    // 18 MA-L prefixes carry the private bit; nothing else is unreachable.
    assert_eq!(reachable, expected);
    assert_eq!(m.mal.keys().filter(|k| (**k >> 16) & 2 != 0).count(), 18);
    // The module's own entry point reads the same table.
    assert_eq!(
        lookup(mac_l(0x00D0_4D2C, [1, 2, 3])).as_deref(),
        m.get(mac_l(0x00D0_4D2C, [1, 2, 3])).as_deref()
    );
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

// REQ: OBS-025, NFR-001 — 200,000 pseudo-random MACs (half unrelated to the table, half near
// a random entry) give the model's answer.
#[test]
fn obs_025_oui_random_macs_match_the_model() {
    let t = embedded();
    let m = Model::of(t);
    let keys_m: Vec<u32> = m.mam.keys().copied().collect();
    let keys_l: Vec<u32> = m.mal.keys().copied().collect();
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..200_000u32 {
        let r = xorshift(&mut s).to_be_bytes();
        let mac = if i % 2 == 0 {
            let mut x = [r[0], r[1], r[2], r[3], r[4], r[5]];
            x[0] &= if i % 4 == 0 { !2 } else { 0xFF };
            x
        } else if r[7] & 1 == 0 {
            let k = keys_m[usize::try_from(u32::from_be_bytes([r[0], r[1], r[2], r[3]])).unwrap()
                % keys_m.len()];
            mac_m(k, r[4], [r[5], r[6]])
        } else {
            let k = keys_l[usize::try_from(u32::from_be_bytes([r[0], r[1], r[2], r[3]])).unwrap()
                % keys_l.len()];
            mac_l(k, [r[4], r[5], r[6]])
        };
        assert_eq!(t.lookup(mac), m.get(mac), "{mac:02X?}");
    }
}

// REQ: OBS-025, NFR-001 — golden full-MAC cases written from the old table: the first and last
// entries, every 400th, every non-ASCII name, 32-byte names, all 432 MA-L parents of MA-M
// blocks (an unlisted block falls to the parent), MA-M blocks with no parent, private
// addresses. Each goes through `lookup(mac)`.
#[test]
fn obs_025_oui_golden_cases() {
    let text = std::fs::read_to_string(root().join("presets/testdata/oui-golden.tsv")).unwrap();
    let mut n = 0;
    let mut none = 0;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (mac, want) = line.split_once('\t').unwrap();
        let got = lookup(parse_mac(mac).unwrap());
        if want == "-" {
            none += 1;
            assert_eq!(got, None, "{mac}");
        } else {
            assert_eq!(got.as_deref(), Some(want), "{mac}");
        }
        n += 1;
    }
    assert!(n >= 700 && none >= 25, "{n} cases, {none} without a vendor");
    // Two worked examples of the lookup rules: an MA-M block that is not listed falls to the
    // MA-L parent; a private address has no vendor.
    assert_eq!(
        lookup(parse_mac("C8:5C:E2:F9:44:55").unwrap()).as_deref(),
        Some("IEEE Registration Authority")
    );
    assert_eq!(lookup(parse_mac("3A:11:22:33:44:55").unwrap()), None);
}

// REQ: OBS-025, NFR-001 — what the reader does not understand is "no vendor", not an error and
// not a panic: another magic (the old TTOUI1 too), every cut of the table, a table with a byte
// added, and bytes changed anywhere (all of the header, then random places). Whenever a
// damaged table still parses, its lookups also finish with some answer.
#[test]
fn obs_025_oui_a_table_that_does_not_parse_means_no_vendor() {
    assert!(parse(b"").is_none());
    assert!(parse(b"TTOUI1\0\0").is_none());
    let mut old = b"TTOUI1\0\0".to_vec();
    old.extend_from_slice(&[0; 64]);
    assert!(parse(&old).is_none(), "TTOUI1 is not read");
    assert!(parse(&BLOB[..BLOB.len() - 1]).is_none());
    let mut longer = BLOB.to_vec();
    longer.push(0);
    assert!(parse(&longer).is_none());
    for cut in (0..80).chain((80..BLOB.len()).step_by(7_919)) {
        assert!(parse(&BLOB[..cut]).is_none(), "cut at {cut}");
    }
    let probes: Vec<[u8; 6]> = (0..64u8)
        .map(|i| [i.wrapping_mul(7) & !2, i, 0x4D, i << 2, 0x10, 0x20])
        .chain([[0xC8, 0x5C, 0xE2, 0x70, 0, 1], [0xF0, 0xEE, 0x7A, 0, 0, 1]])
        .collect();
    let mut damaged = BLOB.to_vec();
    let mut parsed = 0;
    let mut s = 0xD1B5_4A32_D192_ED03u64;
    let mut cases: Vec<(usize, u8)> = (0..40)
        .flat_map(|at| [0u8, 1, 0x7F, 0x80, 0xFF].map(|v| (at, v)))
        .collect();
    for _ in 0..1_500 {
        let r = xorshift(&mut s);
        let at = usize::try_from(r >> 8).unwrap() % BLOB.len();
        cases.push((at, r.to_le_bytes()[0]));
    }
    // Places that matter most: the directories and the first names.
    for _ in 0..1_500 {
        let r = xorshift(&mut s);
        let at = 36 + usize::try_from(r >> 8).unwrap() % 4_000;
        cases.push((at, r.to_le_bytes()[0]));
    }
    for (at, v) in cases {
        let was = damaged[at];
        damaged[at] = v;
        if let Some(t) = parse(&damaged) {
            parsed += 1;
            for mac in &probes {
                let _ = t.lookup(*mac);
            }
            for i in (0..t.vendors).step_by(997) {
                let _ = t.name(u16::try_from(i).unwrap());
            }
        }
        damaged[at] = was;
    }
    println!("{parsed} damaged tables still parsed; none panicked");
    // A damaged table that parses is not the shipped one, but the shipped one stays readable.
    assert!(parse(&damaged).is_some());
}

fn python(args: &[&OsStr]) -> Option<Output> {
    Command::new("python3")
        .arg("-I")
        .arg(root().join("presets/build-oui.py"))
        .args(args)
        .output()
        .ok()
}

// REQ: OBS-025, NFR-001 — the lookup costs about a microsecond: a quick timing, in the style of
// the 1,024-device pass (the budget there is 50 ms for 1,024 devices).
#[test]
fn obs_025_oui_lookup_time() {
    let t = embedded();
    let m = Model::of(t);
    let macs: Vec<[u8; 6]> = m
        .mam
        .keys()
        .step_by(7)
        .map(|k| mac_m(*k, 3, [1, 2]))
        .chain(m.mal.keys().step_by(31).map(|k| mac_l(*k, [4, 5, 6])))
        .collect();
    let rounds = 20usize;
    let start = Instant::now();
    let mut hits = 0usize;
    for _ in 0..rounds {
        for mac in &macs {
            hits += usize::from(t.lookup(*mac).is_some());
        }
    }
    let took = start.elapsed();
    let per = took.as_nanos() / u128::try_from(rounds * macs.len()).unwrap();
    println!(
        "oui lookup: {per} ns each over {} lookups ({hits} hits)",
        rounds * macs.len()
    );
    if !cfg!(debug_assertions) {
        assert!(per < 20_000, "{per} ns per lookup");
    }
}

// REQ: OBS-025, NFR-001 — AC (5): the builder is reproducible (same CSV, same bytes) and what it
// writes reads back through the Rust reader: normalised names (company forms dropped, a name
// cut at a UTF-8 boundary, non-ASCII names kept), a vendor shared by MA-L and MA-M, an MA-M
// block under an MA-L parent, a prefix with the private bit that no lookup reaches. The same
// entries come out of one block of 128 and of blocks of two entries and two names.
#[test]
fn obs_025_oui_builder_is_reproducible() {
    let r = root();
    let (ma_l, ma_m) = (
        r.join("presets/testdata/oui-sample.csv"),
        r.join("presets/testdata/mam-sample.csv"),
    );
    let tmp = tempfile::tempdir().unwrap();
    let build = |out: &Path, extra: &[&str]| {
        let mut args: Vec<&OsStr> = vec![ma_l.as_os_str(), ma_m.as_os_str()];
        args.push(OsStr::new("-o"));
        args.push(out.as_os_str());
        args.extend(extra.iter().map(OsStr::new));
        python(&args)
    };
    let want = "\
M 001125A Acme Alpha Labs
M 70B3D55 Standalone Widgets
M 70B3D56 Standalone Gadgets
M 70B3D57 Müller Elektronik
M 70B3D5F Standalone Gadgets
M C85CE27 SYNERGY SYSTEMS AND SOLUTIONS
M C85CE28 Synergy Systems Two
M C85CE2F Apple
L 001122 Acme Alpha Networks
L 001123 Acme Beta Networks
L 001124 Acme Beta Networks
L 001125 Acme Alpha Labs
L 001126 Acme Alpine
L 0011FF Müller Elektronik
L 00AA00 Zäéééééééééééééé
L 00AA01 Abcdefghij Klmnopqrst Uvwxyzabcd
L 020000 Locally Flagged
L 0C0001 Bare Prefix Only
L 3C0001 株式会社 サンプル
L C85CE2 IEEE Registration Authority
L D04D2C Roku
L F0EE7A Apple
";
    let configs: [(&[&str], u8, u8); 3] = [
        (&[], 7, 6),
        (&["--block", "2", "--name-block", "2"], 1, 1),
        (&["--block", "1", "--name-block", "1"], 0, 0),
    ];
    let mut sizes = Vec::new();
    for (i, (extra, elog, nlog)) in configs.iter().enumerate() {
        let (a, b) = (
            tmp.path().join(format!("a{i}.bin")),
            tmp.path().join(format!("b{i}.bin")),
        );
        let Some(first) = build(&a, extra) else {
            eprintln!("no python3: builder check skipped");
            return;
        };
        assert!(first.status.success(), "{first:?}");
        assert!(build(&b, extra).unwrap().status.success());
        let (x, y) = (std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
        assert_eq!(x, y, "same CSV, same bytes ({extra:?})");
        assert_eq!(&x[..8], b"TTOUI2\0\0");
        assert_eq!((x[20], x[21]), (*elog, *nlog), "block sizes in the header");
        let t = parse(&x).expect("the builder's table parses");
        assert_eq!(String::from_utf8(dump(&t)).unwrap(), want, "{extra:?}");
        // The builder's own reader gives the same dump.
        let out = python(&[OsStr::new("--dump"), a.as_os_str()]).unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, want.as_bytes());
        // Lookups through the decoder's path.
        let get = |s: &str| t.lookup(parse_mac(s).unwrap());
        assert_eq!(
            get("C8:5C:E2:70:00:01").as_deref(),
            Some("SYNERGY SYSTEMS AND SOLUTIONS")
        );
        assert_eq!(
            get("C8:5C:E2:A0:00:01").as_deref(),
            Some("IEEE Registration Authority"),
            "an MA-M miss falls to the MA-L parent"
        );
        assert_eq!(get("C8:5C:E2:F0:00:01").as_deref(), Some("Apple"));
        assert_eq!(
            get("F0:EE:7A:00:00:01").as_deref(),
            Some("Apple"),
            "shared by MA-L and MA-M"
        );
        assert_eq!(
            get("70:B3:D5:50:00:00").as_deref(),
            Some("Standalone Widgets")
        );
        assert_eq!(get("70:B3:D5:00:00:00"), None, "MA-M without a parent");
        assert_eq!(get("00:11:25:A0:00:00").as_deref(), Some("Acme Alpha Labs"));
        assert_eq!(
            get("00:11:FF:00:00:00").as_deref(),
            Some("Müller Elektronik")
        );
        assert_eq!(
            get("70:B3:D5:70:00:00").as_deref(),
            Some("Müller Elektronik")
        );
        assert_eq!(
            get("3C:00:01:00:00:00").as_deref(),
            Some("株式会社 サンプル")
        );
        assert_eq!(
            get("00:AA:00:00:00:00").as_deref(),
            Some("Zäéééééééééééééé")
        );
        assert_eq!(
            get("00:AA:01:00:00:00").as_deref(),
            Some("Abcdefghij Klmnopqrst Uvwxyzabcd")
        );
        assert_eq!(get("02:00:00:00:00:00"), None, "private address");
        assert_eq!(
            get("0C:00:01:00:00:00").as_deref(),
            Some("Bare Prefix Only")
        );
        assert_eq!(get("0C:00:02:00:00:00"), None);
        assert_eq!(
            get("00:11:99:00:00:00"),
            None,
            "the wrong registry is not read"
        );
        sizes.push(x.len());
    }
    assert!(sizes[0] < sizes[1] && sizes[1] < sizes[2], "{sizes:?}");
}

// REQ: OBS-025, NFR-001 — the builder refuses what the reader would not read: block sizes that
// are not a power of two, a NUL or an empty or a long name, more than 65,535 vendors, a prefix
// wider than its registry.
#[test]
fn obs_025_oui_builder_refuses_bad_input() {
    let r = root();
    let tmp = tempfile::tempdir().unwrap();
    let (ma_l, ma_m, out) = (
        r.join("presets/testdata/oui-sample.csv"),
        r.join("presets/testdata/mam-sample.csv"),
        tmp.path().join("x.bin"),
    );
    for bad in [
        ["--block", "3"],
        ["--block", "0"],
        ["--name-block", "6"],
        ["--name-block", "131072"],
    ] {
        let args: Vec<&OsStr> = [
            ma_l.as_os_str(),
            ma_m.as_os_str(),
            OsStr::new("-o"),
            out.as_os_str(),
        ]
        .into_iter()
        .chain(bad.iter().map(OsStr::new))
        .collect();
        let Some(res) = python(&args) else {
            eprintln!("no python3: builder check skipped");
            return;
        };
        assert!(!res.status.success(), "{bad:?}: {res:?}");
        assert!(!out.exists(), "{bad:?}: nothing written");
    }
    let check = tmp.path().join("check.py");
    let script = format!(
        r#"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("b", {path:?})
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)

def refuses(ma_l, ma_m, why, **kw):
    try:
        b.build(ma_l, ma_m, **kw)
    except b.BuildError:
        return
    sys.exit("accepted: " + why)

b.build({{1: "ok"}}, {{2: "ok"}})
refuses({{1: ""}}, {{}}, "an empty name")
refuses({{1: "a\0b"}}, {{}}, "a NUL")
refuses({{1: "x" * 33}}, {{}}, "a name over 32 bytes")
refuses({{1: "é" * 17}}, {{}}, "a name over 32 bytes in UTF-8")
refuses({{1 << 24: "x"}}, {{}}, "an MA-L prefix over 24 bits")
refuses({{}}, {{1 << 28: "x"}}, "an MA-M prefix over 28 bits")
refuses({{-1: "x"}}, {{}}, "a negative prefix")
refuses({{i: "v%d" % i for i in range(65536)}}, {{}}, "65,536 vendors")
refuses({{1: "x"}}, {{}}, "a block of 3", entry_block=3)
refuses({{1: "x"}}, {{}}, "a name block of 0", name_block=0)
b.build({{i: "v%d" % i for i in range(65535)}}, {{}})
"#,
        path = r.join("presets/build-oui.py").to_string_lossy()
    );
    std::fs::write(&check, script).unwrap();
    let res = Command::new("python3")
        .arg("-I")
        .arg(&check)
        .output()
        .unwrap();
    assert!(res.status.success(), "{res:?}");
}
