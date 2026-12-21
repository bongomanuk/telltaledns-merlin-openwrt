//! Tests of the sweep across the logs other nodes shipped here (OBS-003, CLU-007, ADR-299).

use std::io;
use std::path::{Path, PathBuf};

use super::*;

/// Writes a file of `len` bytes where the segment `(hour, node, part)` of `dir` belongs.
fn put(dir: &Path, hour: u64, node: u16, part: u32, len: usize) -> PathBuf {
    let p = segment_path(dir, hour, node, part);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, vec![b'x'; len]).unwrap();
    p
}

/// The hour these tests call now: far from the real clock, so nothing here depends on it.
const NOW: u64 = 500_000;

fn plan(days: u32, max_bytes: u64) -> retention::Plan {
    retention::Plan {
        wall_hour: NOW,
        stepped: false,
        days,
        max_bytes,
    }
}

fn sweep(dirs: &[PathBuf], plan: &retention::Plan) -> retention::Report {
    retention::scan(dirs, plan, retention::Pace::NONE, &|| false).execute(
        retention::Pace::NONE,
        &|| false,
        &|p| std::fs::remove_file(p),
    )
}

/// Every segment file under the sender directories of `root`, sorted, relative to `root`.
fn left(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for d in std::fs::read_dir(root).unwrap().flatten() {
        for (_, p) in list_segments(&d.path()).unwrap() {
            out.push(
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    out.sort();
    out
}

/// The path of a segment below its sender's directory.
fn rel(dir: &Path, hour: u64) -> String {
    segment_path(dir, hour, 0, 0)
        .strip_prefix(dir)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

// REQ: OBS-003, CLU-007 — a retired sender's expired files go without a delivery from it; the
// date directories they leave, and a sender directory left with nothing, go too; an unfinished
// transfer keeps its sender directory.
#[test]
fn obs_003_sweep_expires_a_retired_senders_files() {
    let tmp = tempfile::tempdir().unwrap();
    let live = tmp.path().join("aa");
    let retired = tmp.path().join("bb");
    let stuck = tmp.path().join("cc");
    let empty = tmp.path().join("dd");
    let day = 24;
    for h in [45 * day, 40 * day, 31 * day, 2 * day] {
        put(&retired, NOW - h, 0, 0, 10);
    }
    put(&live, NOW - 1, 0, 0, 10);
    put(&live, NOW - 31 * day, 0, 1, 10);
    put(&stuck, NOW - 45 * day, 0, 0, 10);
    std::fs::create_dir_all(stuck.join(".incoming")).unwrap();
    std::fs::write(stuck.join(".incoming/1-0-0.seg.part"), b"half").unwrap();
    put(&empty, NOW - 45 * day, 0, 0, 10);
    std::fs::create_dir_all(empty.join(".incoming")).unwrap();

    let dirs = [live.clone(), retired.clone(), stuck.clone(), empty.clone()];
    let r = sweep(&dirs, &plan(30, u64::MAX));
    assert_eq!(
        r.expired,
        retention::Tally {
            files: 6,
            bytes: 60
        }
    );
    assert_eq!(r.over_budget, retention::Tally::default());
    assert_eq!(
        r.kept,
        retention::Tally {
            files: 2,
            bytes: 20
        }
    );
    assert_eq!(r.failed, 0);
    assert_eq!(r.reference_hour, NOW);
    assert_eq!(
        left(tmp.path()),
        [
            format!("aa/{}", rel(&live, NOW - 1)),
            format!("bb/{}", rel(&retired, NOW - 2 * day)),
        ]
    );
    assert!(!empty.exists(), "a sender with nothing left is removed");
    assert!(
        stuck.join(".incoming/1-0-0.seg.part").exists(),
        "an unfinished transfer stays"
    );
    assert!(
        std::fs::read_dir(&stuck)
            .unwrap()
            .flatten()
            .all(|e| e.file_name() == ".incoming"),
        "the date directories of the expired part are gone"
    );
    let years = std::fs::read_dir(&retired).unwrap().flatten().count();
    assert_eq!(years, 1, "one year left, with the one part in it");
}

// REQ: OBS-003 — with every sender gone (the fleet scaled to zero) and a steady clock, history
// past retention still expires: the sweep does not wait for a sender to deliver again.
#[test]
fn obs_003_sweep_expires_when_every_sender_is_retired() {
    let tmp = tempfile::tempdir().unwrap();
    for (i, d) in ["aa", "bb"].iter().enumerate() {
        let dir = tmp.path().join(d);
        put(&dir, NOW - 40 * 24 - i as u64, 0, 0, 10);
        put(&dir, NOW - 33 * 24, 0, 1, 10);
    }
    let dirs = [tmp.path().join("aa"), tmp.path().join("bb")];
    let r = sweep(&dirs, &plan(30, u64::MAX));
    assert_eq!(r.expired.files, 4);
    assert_eq!(r.kept.files, 0);
    assert_eq!(
        std::fs::read_dir(tmp.path()).unwrap().count(),
        0,
        "the senders are removed"
    );
}

// REQ: OBS-003 — the age reference: the wall clock when it is steady; in a pass after a step of
// the clock (either way), no further than an hour past the newest segment held.
#[test]
fn obs_003_sweep_reference_follows_the_newest_segment_after_a_step() {
    let years = 5 * 8760;
    let build = || {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("aa");
        for h in [40 * 24, 20 * 24, 1] {
            put(&d, NOW - h, 0, 0, 10);
        }
        (tmp, d)
    };
    // Steady: what is past 30 days expires.
    let (_t, d) = build();
    let r = sweep(&[d], &plan(30, u64::MAX));
    assert_eq!(
        (r.expired.files, r.kept.files, r.reference_hour),
        (1, 2, NOW)
    );
    // A step forward, wall five years ahead: as if now were an hour past the newest part.
    let (_t, d) = build();
    let mut p = plan(30, u64::MAX);
    p.wall_hour += years;
    p.stepped = true;
    let r = sweep(&[d], &p);
    assert_eq!(r.reference_hour, NOW);
    assert_eq!((r.expired.files, r.kept.files), (1, 2));
    // The same wall clock with no step noticed: age is measured from it.
    let (_t, d) = build();
    let mut p = plan(30, u64::MAX);
    p.wall_hour += years;
    assert_eq!(sweep(&[d], &p).expired.files, 3);
    // A step backward, wall five years behind: nothing is old enough.
    let (_t, d) = build();
    let mut p = plan(30, u64::MAX);
    p.wall_hour -= years;
    p.stepped = true;
    let r = sweep(&[d], &p);
    assert_eq!((r.expired.files, r.kept.files), (0, 3));
    assert_eq!(r.reference_hour, NOW - years);
    // A step with nothing held: nothing to do.
    let tmp = tempfile::tempdir().unwrap();
    let mut p = plan(30, u64::MAX);
    p.stepped = true;
    assert_eq!(sweep(&[tmp.path().join("none")], &p).kept.files, 0);
}

// REQ: OBS-003 — the clock watch: wall and monotonic time move together unless the clock steps.
#[test]
fn obs_003_clock_watch_notices_a_step_not_drift() {
    use std::time::{Duration, Instant};
    let t0 = Instant::now();
    let h = |n: u64| Duration::from_secs(n * 3600);
    let mut w = retention::ClockWatch::new(1_000_000, t0);
    // Steady: an hour passes on both, with seconds of slewing.
    assert_eq!(w.check(1_000_000 + 3600 + 4, t0 + h(1)), None);
    // Half an hour of difference is under the threshold.
    let before = 1_000_000 + 2 * 3600 + 1800;
    assert_eq!(w.check(before, t0 + h(2)), None);
    // Forward step: the wall clock jumps five days.
    assert_eq!(
        w.check(before + 5 * 86_400 + 3600, t0 + h(3)),
        Some(5 * 86_400)
    );
    // It starts over from there: the next hour is steady again.
    let at = before + 5 * 86_400 + 2 * 3600;
    assert_eq!(w.check(at, t0 + h(4)), None);
    // Backward step.
    assert_eq!(w.check(at - 86_400, t0 + h(5)), Some(-86_400 - 3600));
    // A resume: the monotonic clock stood still while the wall clock ran.
    assert_eq!(w.check(at - 86_400 + 3 * 3600, t0 + h(6)), Some(2 * 3600));
}

// REQ: OBS-003, CLU-007 — one byte limit over every sender, oldest first across them, down to 90%.
#[test]
fn obs_003_sweep_budget_is_one_total_oldest_first() {
    let tmp = tempfile::tempdir().unwrap();
    let mut dirs = Vec::new();
    for s in 0..5u64 {
        let d = tmp.path().join(format!("{s:02x}"));
        for k in 0..3u64 {
            // Fifteen different ages, interleaved over the senders.
            put(&d, NOW - (14 - (k * 5 + s)), 0, 0, 100);
        }
        dirs.push(d);
    }
    // 1,500 bytes against a limit of 1,000: down to 900 exactly, not 800.
    let r = sweep(&dirs, &plan(30, 1000));
    assert_eq!(
        r.over_budget,
        retention::Tally {
            files: 6,
            bytes: 600
        }
    );
    assert_eq!(r.expired.files, 0);
    assert_eq!(r.kept.bytes, 900);
    let mut ages: Vec<u64> = dirs
        .iter()
        .flat_map(|d| list_segments(d).unwrap())
        .map(|(id, _)| NOW - id.hour)
        .collect();
    ages.sort_unstable();
    assert_eq!(ages, [0, 1, 2, 3, 4, 5, 6, 7, 8], "the six oldest went");
    // At the limit: nothing more.
    assert_eq!(sweep(&dirs, &plan(30, 900)).over_budget.files, 0);
}

// REQ: OBS-003 — oldest first by delivery-clamped hour: a part stamped ahead of the reference
// sorts at the reference.
#[test]
fn obs_003_sweep_budget_sort_key_is_clamped_to_the_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("aa"), tmp.path().join("bb"));
    let ahead = put(&a, NOW + 20, 0, 0, 100);
    let now = put(&b, NOW, 1, 0, 100);
    // 200 bytes against a limit of 150: one goes. Both sort as `NOW`: node 0 first.
    let r = sweep(&[a, b], &plan(30, 150));
    assert_eq!(r.over_budget.files, 1);
    assert!(
        !ahead.exists(),
        "the part stamped ahead went first, not last"
    );
    assert!(now.exists());
}

// REQ: OBS-003 — `retention_bytes = 0` is no byte limit in the sweep (the node would otherwise
// lose everything shipped to it), and only age expires.
#[test]
fn obs_003_zero_budget_is_not_a_wipe() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("aa");
    put(&d, NOW - 1, 0, 0, 100);
    put(&d, NOW - 40 * 24, 0, 0, 100);
    let r = sweep(&[d], &plan(30, 0));
    assert_eq!(
        (r.expired.files, r.over_budget.files, r.kept.files),
        (1, 0, 1)
    );
}

// REQ: OBS-003 — the sweep touches segment files only: unfinished transfers, unknown files, a
// directory or link named like a segment, a name that isn't the canonical one; links are not
// followed (a linked sender folder).
#[test]
fn obs_003_sweep_leaves_unfinished_and_unknown_files() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("aa");
    let old = NOW - 40 * 24;
    let real = put(&d, old, 0, 0, 10);
    let day = real.parent().unwrap().to_owned();
    std::fs::create_dir_all(d.join(".incoming")).unwrap();
    let part = d.join(".incoming/1-0-0.seg.part");
    std::fs::write(&part, b"half").unwrap();
    let note = day.join("notes.txt");
    std::fs::write(&note, b"x").unwrap();
    let as_dir = day.join("00-0-9.seg");
    std::fs::create_dir(&as_dir).unwrap();
    let odd = day.join("00-0-07.seg");
    std::fs::write(&odd, b"x").unwrap();
    #[cfg(unix)]
    let (link, linked) = {
        let target = tmp.path().join("target-file");
        std::fs::write(&target, b"keep").unwrap();
        let link = day.join("00-0-8.seg");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        put(&tmp.path().join("elsewhere"), old, 0, 0, 10);
        let linked = tmp.path().join("bb");
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &linked).unwrap();
        (link, linked)
    };
    let r = sweep(&[d, tmp.path().join("bb")], &plan(30, u64::MAX));
    assert_eq!(r.expired.files, 1, "only the real segment");
    assert!(!real.exists());
    assert!(part.exists() && note.exists() && as_dir.exists() && odd.exists());
    #[cfg(unix)]
    {
        assert!(link.symlink_metadata().is_ok());
        assert!(linked.symlink_metadata().is_ok());
        assert_eq!(
            list_segments(&tmp.path().join("elsewhere")).unwrap().len(),
            1
        );
    }
    assert!(day.exists(), "a directory with other files in it stays");
}

// REQ: OBS-003 — a delete that fails is counted and doesn't stop the others (the sweep).
#[test]
fn obs_003_sweep_continues_past_a_failed_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("aa");
    let first = put(&dir, NOW - 50 * 24, 0, 0, 10);
    let stuck = put(&dir, NOW - 49 * 24, 0, 0, 10);
    let third = put(&dir, NOW - 48 * 24, 0, 0, 10);
    let report = retention::scan(&[dir], &plan(30, u64::MAX), retention::Pace::NONE, &|| {
        false
    })
    .execute(retention::Pace::NONE, &|| false, &|p| {
        if p == stuck {
            Err(io::Error::other("busy"))
        } else {
            std::fs::remove_file(p)
        }
    });
    assert_eq!((report.expired.files, report.failed), (2, 1));
    assert_eq!(report.first_error.as_deref(), Some("busy"));
    assert_eq!(
        report.kept.files, 1,
        "the file that stayed is counted as kept"
    );
    assert!(!first.exists() && stuck.exists() && !third.exists());
}

// REQ: OBS-003 — the same for the node's own log: one file that can't be deleted doesn't freeze
// retention; the error is returned after the others were removed.
#[test]
fn obs_003_enforce_continues_past_a_failed_delete() {
    let tmp = tempfile::tempdir().unwrap();
    // A directory named like the oldest segment: `remove_file` on it fails.
    let stuck = segment_path(tmp.path(), NOW - 60 * 24, 0, 0);
    std::fs::create_dir_all(&stuck).unwrap();
    let a = put(tmp.path(), NOW - 50 * 24, 0, 0, 10);
    let b = put(tmp.path(), NOW - 49 * 24, 0, 0, 10);
    let kept = put(tmp.path(), NOW - 1, 0, 0, 10);
    retention::enforce(tmp.path(), NOW, 30, u64::MAX, None).unwrap_err();
    assert!(!a.exists() && !b.exists(), "the others went");
    assert!(stuck.exists() && kept.exists());
}

// REQ: OBS-003 — a pass cut short (the process is stopping) leaves a valid tree, and the next
// full pass ends where one full pass would have.
#[test]
fn obs_003_interrupted_sweep_then_full_sweep_converges() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let build = || {
        let tmp = tempfile::tempdir().unwrap();
        let mut dirs = Vec::new();
        for s in 0..4u64 {
            let d = tmp.path().join(format!("{s:02x}"));
            for k in 0..10u64 {
                put(&d, NOW - (s * 7 + k * 31), 0, 0, 50);
            }
            dirs.push(d);
        }
        (tmp, dirs)
    };
    let p = plan(10, 600);
    let (whole, dirs) = build();
    sweep(&dirs, &p);
    let expected = left(whole.path());
    assert_ne!(expected.len(), 0);

    let (cut, dirs) = build();
    let removed = AtomicU32::new(0);
    let r = retention::scan(&dirs, &p, retention::Pace::NONE, &|| false).execute(
        retention::Pace::NONE,
        &|| removed.load(Ordering::Relaxed) >= 5,
        &|p| {
            removed.fetch_add(1, Ordering::Relaxed);
            std::fs::remove_file(p)
        },
    );
    assert!(r.interrupted);
    assert_eq!(removed.load(Ordering::Relaxed), 5);
    for d in &dirs {
        for (_, f) in list_segments(d).unwrap() {
            assert!(f.is_file(), "what is left is whole files");
        }
    }
    // Stopped before it began: nothing is decided and nothing removed.
    let before = left(cut.path());
    let s = retention::scan(&dirs, &p, retention::Pace::NONE, &|| true);
    assert!(s.interrupted);
    let r = s.execute(retention::Pace::NONE, &|| false, &|f| {
        std::fs::remove_file(f)
    });
    assert!(r.interrupted && r.expired.files == 0 && r.over_budget.files == 0);
    assert_eq!(left(cut.path()), before);
    sweep(&dirs, &p);
    assert_eq!(left(cut.path()), expected, "converges");
}

// REQ: OBS-003 — empty directories are removed only when wholly before the cutoff day, and never
// while anything is in them.
#[test]
fn obs_003_prune_empty_keeps_what_the_writer_may_use() {
    let tmp = tempfile::tempdir().unwrap();
    let day = |y: u32, m: u32, d: u32| {
        let p = tmp.path().join(format!("{y:04}/{m:02}/{d:02}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    };
    let today = u64::try_from(days_from_civil(2026, 12, 18)).unwrap();
    let yesterday = day(2026, 12, 17);
    let this_day = day(2026, 12, 18);
    let old_month = day(2026, 11, 30);
    let old_year = day(2025, 12, 31);
    let busy = day(2026, 12, 1);
    std::fs::write(busy.join("00-0-0.seg"), b"x").unwrap();
    // The cutoff is the day of an hour ago: today. Yesterday and older empty days go.
    let n = retention::prune_empty(tmp.path(), today);
    assert!(!yesterday.exists() && !old_month.exists() && !old_year.exists());
    assert!(this_day.exists(), "today's directory stays");
    assert!(busy.exists(), "one with a file in it stays");
    assert!(
        tmp.path().join("2026/12").exists(),
        "a month with children stays"
    );
    assert!(
        !tmp.path().join("2026/11").exists(),
        "a month wholly before goes"
    );
    assert!(
        !tmp.path().join("2025").exists(),
        "a year wholly before goes"
    );
    assert_eq!(n, 6, "three days, two months and a year");
    // The current month and year are never removed by a cutoff inside them.
    std::fs::remove_dir(&this_day).unwrap();
    std::fs::remove_file(busy.join("00-0-0.seg")).unwrap();
    retention::prune_empty(tmp.path(), today);
    assert!(!busy.exists());
    assert!(
        tmp.path().join("2026/12").exists() && tmp.path().join("2026").exists(),
        "this month and year stay"
    );
}

// REQ: OBS-003 (ADR-299) — the count-based check of a pass: one `symlink_metadata` per segment
// file, none for anything else, however the files are spread over senders.
#[test]
fn obs_003_sweep_makes_one_stat_per_segment() {
    let tmp = tempfile::tempdir().unwrap();
    let mut dirs = Vec::new();
    for s in 0..3u64 {
        let d = tmp.path().join(format!("{s:02x}"));
        for h in 0..400u64 {
            put(&d, NOW - h, 0, 0, 1);
        }
        std::fs::create_dir_all(d.join(".incoming")).unwrap();
        std::fs::write(d.join(".incoming/1-0-0.seg.part"), b"x").unwrap();
        dirs.push(d);
    }
    let s = retention::scan(&dirs, &plan(30, u64::MAX), retention::Pace::NONE, &|| false);
    assert_eq!(s.stats, 1200);
    assert_eq!(s.keep.files + s.expire.files, 1200);
}

// REQ: OBS-003 (ADR-299) — links are not followed in the year, month and day folders: a segment
// behind a linked folder is neither listed nor deleted, and no folder behind one is removed. The
// same files, not behind a link, are swept.
#[cfg(unix)]
#[test]
fn obs_003_sweep_does_not_follow_linked_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    let old = NOW - 40 * 24;
    let behind = put(&outside, old, 0, 0, 10);
    // An empty day beside it (the same month: `NOW` is mid-month).
    let empty = segment_path(&outside, old - 24, 0, 0)
        .parent()
        .unwrap()
        .to_owned();
    std::fs::create_dir_all(&empty).unwrap();
    let day = behind.parent().unwrap().strip_prefix(&outside).unwrap();
    let month = day.parent().unwrap();
    let year = month.parent().unwrap();
    // A sender whose year, whose month, and whose day is a link to the folder it stands for.
    for (n, link) in [year, month, day].into_iter().enumerate() {
        let sender = tmp.path().join(format!("{n:02x}"));
        let at = sender.join(link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.join(link), &at).unwrap();
        let r = sweep(std::slice::from_ref(&sender), &plan(30, u64::MAX));
        assert_eq!(
            (r.expired.files, r.kept.files, r.stats),
            (0, 0, 0),
            "nothing behind a linked {link:?} is listed"
        );
        assert_eq!(retention::prune_empty(&sender, u64::MAX), 0);
        assert!(behind.exists() && empty.exists(), "linked {link:?}");
    }
    let r = sweep(&[outside], &plan(30, u64::MAX));
    assert_eq!(r.expired.files, 1);
    assert!(!behind.exists() && !empty.exists());
}

// REQ: OBS-003 — a sender folder that can't be read is counted and left alone, and the others
// are swept (skipped when the user can read it anyway).
#[cfg(unix)]
#[test]
fn obs_003_sweep_counts_an_unreadable_folder() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let (shut, open) = (tmp.path().join("aa"), tmp.path().join("bb"));
    let kept = put(&shut, NOW - 40 * 24, 0, 0, 10);
    let gone = put(&open, NOW - 40 * 24, 0, 0, 10);
    let year = kept.ancestors().nth(3).unwrap().to_owned();
    std::fs::set_permissions(&year, std::fs::Permissions::from_mode(0o000)).unwrap();
    let blocked = std::fs::read_dir(&year).is_err();
    let s = retention::scan(
        &[shut, open],
        &plan(30, u64::MAX),
        retention::Pace::NONE,
        &|| false,
    );
    let unreadable = s.unreadable;
    let r = s.execute(retention::Pace::NONE, &|| false, &|p| {
        std::fs::remove_file(p)
    });
    std::fs::set_permissions(&year, std::fs::Permissions::from_mode(0o755)).unwrap();
    if blocked {
        assert_eq!(unreadable, 1);
        assert_eq!((r.expired.files, r.failed), (1, 0));
        assert!(kept.exists() && !gone.exists());
    }
}

// REQ: OBS-003 — a file name that isn't text is ignored, and its folder stays.
#[cfg(unix)]
#[test]
fn obs_003_sweep_ignores_a_name_that_is_not_text() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("aa");
    let real = put(&dir, NOW - 40 * 24, 0, 0, 10);
    let odd = real
        .parent()
        .unwrap()
        .join(std::ffi::OsStr::from_bytes(b"00-0-\xff.seg"));
    std::fs::write(&odd, b"x").unwrap();
    let r = sweep(&[dir], &plan(30, u64::MAX));
    assert_eq!((r.expired.files, r.failed), (1, 0));
    assert!(odd.exists() && odd.parent().unwrap().exists());
}

// REQ: CLU-007 (ADR-303) — the file that says which site a sender belonged to goes with the sender's
// directory: once the last part has expired, a directory left with nothing but that file (or the
// temporary file of a write that was cut short) is taken away whole; one that still holds a part
// keeps its file, and so does one with an unfinished transfer.
#[test]
fn clu_007_a_sender_directory_with_only_the_site_marker_goes_with_its_last_part() {
    let tmp = tempfile::tempdir().unwrap();
    let (gone, cut, live, stuck) = (
        tmp.path().join("aa"),
        tmp.path().join("bb"),
        tmp.path().join("cc"),
        tmp.path().join("dd"),
    );
    for d in [&gone, &cut, &live, &stuck] {
        put(d, NOW - 40 * 24, 0, 0, 10);
        std::fs::write(d.join(SITE_MARKER), b"r").unwrap();
    }
    put(&live, NOW - 1, 0, 0, 10);
    std::fs::write(cut.join(".site.4242.tmp"), b"r").unwrap();
    std::fs::create_dir_all(stuck.join(".incoming")).unwrap();
    std::fs::write(stuck.join(".incoming/1-0-0.seg.part"), b"half").unwrap();
    let dirs = [gone.clone(), cut.clone(), live.clone(), stuck.clone()];
    let r = sweep(&dirs, &plan(30, u64::MAX));
    assert_eq!((r.expired.files, r.failed), (4, 0));
    assert!(!gone.exists(), "the directory goes with its marker");
    assert!(!cut.exists(), "and with a marker's temporary file");
    assert_eq!(std::fs::read(live.join(SITE_MARKER)).unwrap(), b"r");
    assert_eq!(std::fs::read(stuck.join(SITE_MARKER)).unwrap(), b"r");
}
