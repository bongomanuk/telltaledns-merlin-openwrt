//! Retention (OBS-003): by age and by total size, oldest segments first.
//!
//! [`enforce`] serves one directory (the node's own log). [`scan`] and [`Scan::execute`] serve
//! the logs other nodes shipped here (`qlog-nodes/*`) as one set: expire by age, then keep the
//! total within one byte limit, oldest first across every sender. Both only ever delete files
//! `list_segments` recognizes; unfinished transfers and other files are never touched, except a
//! sender's site marker (ADR-303), which goes with the sender's directory once nothing else is in it.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{YEARS, days_from_civil, list_segments, list_segments_unlinked, segment_path};

/// Deletes segments older than `days` (by hour) and then the oldest ones until the total is
/// within `max_bytes`. Never deletes `current` (the part being written). Empty date
/// directories left behind are removed. Returns the number of segments deleted. A file that
/// can't be deleted doesn't stop the others; the first such error is returned after the pass.
pub fn enforce(
    dir: &Path,
    now_hour: u64,
    days: u32,
    max_bytes: u64,
    current: Option<&Path>,
) -> io::Result<usize> {
    let mut segs: Vec<_> = list_segments(dir)?
        .into_iter()
        .filter(|(_, p)| Some(p.as_path()) != current)
        .filter_map(|(id, p)| Some((id, std::fs::metadata(&p).ok()?.len(), p)))
        .collect();
    segs.sort_by_key(|(id, _, _)| *id);
    let oldest_kept = now_hour.saturating_sub(u64::from(days) * 24);
    let current_len = current
        .and_then(|p| std::fs::metadata(p).ok())
        .map_or(0, |m| m.len());
    let mut total: u64 = segs.iter().map(|(_, len, _)| len).sum::<u64>() + current_len;
    let mut removed = 0;
    let mut first_err = None;
    for (id, len, path) in &segs {
        if id.hour >= oldest_kept && total <= max_bytes {
            break;
        }
        match std::fs::remove_file(path) {
            Ok(()) => {
                removed += 1;
                total = total.saturating_sub(*len);
                // Remove DD, MM, YYYY directories once empty (errors mean "not empty").
                let mut d = path.parent();
                for _ in 0..3 {
                    let Some(p) = d else { break };
                    if p == dir || std::fs::remove_dir(p).is_err() {
                        break;
                    }
                    d = p.parent();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    first_err.map_or(Ok(removed), Err)
}

/// REQ: OBS-003 — what one pass over the shipped logs may do.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// The wall clock, in hours since the epoch.
    pub wall_hour: u64,
    /// The clock stepped since the last pass ([`ClockWatch`]): age is then measured from the
    /// newest segment held (at most the wall clock).
    pub stepped: bool,
    /// Keep this many days (at least one).
    pub days: u32,
    /// One limit for everything scanned; 0 is no byte limit.
    pub max_bytes: u64,
}

/// How a pass spares the disk: a pause after every `every` file operations.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    pub every: u32,
    pub pause: Duration,
}

impl Pace {
    /// No pauses (tests).
    pub const NONE: Self = Self {
        every: 0,
        pause: Duration::ZERO,
    };
}

struct Pacer {
    pace: Pace,
    n: u32,
}

impl Pacer {
    fn tick(&mut self) {
        self.n += 1;
        if self.pace.every > 0 && self.n >= self.pace.every {
            self.n = 0;
            if !self.pace.pause.is_zero() {
                std::thread::sleep(self.pace.pause);
            }
        }
    }
}

/// A count of segment files and their bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub files: u64,
    pub bytes: u64,
}

impl Tally {
    fn add(&mut self, len: u64) {
        self.files += 1;
        self.bytes += len;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Keep,
    Expire,
    Budget,
    Gone,
}

/// One segment file: the hour, node and part from its name, its size, its directory.
#[derive(Debug, Clone, Copy)]
struct Entry {
    hour: u64,
    node: u16,
    part: u32,
    len: u64,
    dir: u32,
    fate: Fate,
}

/// A pass: what [`scan`] found and decided. Nothing is deleted until [`Scan::execute`].
#[derive(Debug, Default)]
pub struct Scan {
    dirs: Vec<PathBuf>,
    entries: Vec<Entry>,
    /// Indexes into `entries`, in deletion order.
    order: Vec<usize>,
    /// The hour age was measured from.
    pub reference_hour: u64,
    pub newest_hour: Option<u64>,
    pub expire: Tally,
    pub over_budget: Tally,
    /// What stays if every planned delete works.
    pub keep: Tally,
    /// Directories that couldn't be listed (left alone).
    pub unreadable: u64,
    /// `symlink_metadata` calls made, one per file found.
    pub stats: u64,
    /// The pass was asked to stop before it had looked at every directory: it decides nothing.
    pub interrupted: bool,
}

/// What a pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub expired: Tally,
    pub over_budget: Tally,
    pub kept: Tally,
    pub oldest_kept_hour: Option<u64>,
    pub newest_hour: Option<u64>,
    pub reference_hour: u64,
    pub failed: u64,
    pub first_error: Option<String>,
    pub removed_dirs: u64,
    pub senders: usize,
    pub stats: u64,
    pub interrupted: bool,
}

/// REQ: OBS-003, CLU-007 — looks at every directory in `dirs` (one per sender) and plans the
/// pass: segments older than the plan's days expire, then, if what is left is over the byte
/// limit, the oldest go until the total is at 90% of it (oldest by delivery-clamped hour, across
/// all senders). One `symlink_metadata` per file, paced; deletes nothing. Links are not followed:
/// a linked sender folder, year, month or day folder, or file is not looked into or listed.
/// `stop` is asked before each directory and file.
pub fn scan(dirs: &[PathBuf], plan: &Plan, pace: Pace, stop: &dyn Fn() -> bool) -> Scan {
    let mut s = Scan::default();
    let mut pacer = Pacer { pace, n: 0 };
    'dirs: for dir in dirs {
        if stop() {
            s.interrupted = true;
            return s;
        }
        if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let Ok(list) = list_segments_unlinked(dir) else {
            s.unreadable += 1;
            continue;
        };
        let at = u32::try_from(s.dirs.len()).unwrap_or(u32::MAX);
        s.dirs.push(dir.clone());
        for (id, path) in list {
            if stop() {
                s.interrupted = true;
                break 'dirs;
            }
            // A name that isn't the canonical one (`07` for `7`) isn't ours to delete.
            if segment_path(dir, id.hour, id.node, id.part) != path {
                continue;
            }
            pacer.tick();
            s.stats += 1;
            let Ok(m) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if m.is_file() {
                s.entries.push(Entry {
                    hour: id.hour,
                    node: id.node,
                    part: id.part,
                    len: m.len(),
                    dir: at,
                    fate: Fate::Keep,
                });
            }
        }
    }
    if s.interrupted {
        return s;
    }
    s.decide(plan);
    s
}

impl Scan {
    fn decide(&mut self, plan: &Plan) {
        self.newest_hour = self.entries.iter().map(|e| e.hour).max();
        // REQ: OBS-003 — the age reference is the wall hour; in a pass after a clock step, the
        // wall hour or the hour after the newest segment held, whichever is less.
        self.reference_hour = match self.newest_hour {
            Some(n) if plan.stepped => plan.wall_hour.min(n + 1),
            _ => plan.wall_hour,
        };
        let cutoff = self
            .reference_hour
            .saturating_sub(u64::from(plan.days.max(1)) * 24);
        for (i, e) in self.entries.iter_mut().enumerate() {
            if e.hour < cutoff {
                e.fate = Fate::Expire;
                self.order.push(i);
            }
        }
        let mut total: u64 = self
            .entries
            .iter()
            .filter(|e| e.fate == Fate::Keep)
            .map(|e| e.len)
            .sum();
        if plan.max_bytes > 0 && total > plan.max_bytes {
            let low_water = plan.max_bytes - plan.max_bytes / 10;
            // Oldest first by delivery-clamped hour: an hour past the reference counts as it.
            let reference = self.reference_hour;
            let mut by_age: Vec<usize> = (0..self.entries.len())
                .filter(|i| self.entries[*i].fate == Fate::Keep)
                .collect();
            by_age.sort_by_key(|i| {
                let e = &self.entries[*i];
                (e.hour.min(reference), e.node, e.part, e.dir)
            });
            for i in by_age {
                if total <= low_water {
                    break;
                }
                total -= self.entries[i].len;
                self.entries[i].fate = Fate::Budget;
                self.order.push(i);
            }
        }
        for e in &self.entries {
            match e.fate {
                Fate::Expire => self.expire.add(e.len),
                Fate::Budget => self.over_budget.add(e.len),
                Fate::Keep => self.keep.add(e.len),
                Fate::Gone => {}
            }
        }
    }

    /// Carries the plan out with `remove` (`remove_file` in production): expired files first,
    /// then the oldest over the budget. A file that can't be removed is counted, kept, and
    /// doesn't stop the rest; one already gone counts as nothing. Afterwards removes the empty
    /// day, month and year directories and every sender directory left with nothing in it
    /// (an empty `.incoming` goes first; one with an unfinished transfer in it stays).
    pub fn execute(
        mut self,
        pace: Pace,
        stop: &dyn Fn() -> bool,
        remove: &dyn Fn(&Path) -> io::Result<()>,
    ) -> Report {
        let mut r = Report {
            reference_hour: self.reference_hour,
            newest_hour: self.newest_hour,
            senders: self.dirs.len(),
            stats: self.stats,
            interrupted: self.interrupted,
            ..Report::default()
        };
        if self.interrupted {
            return r;
        }
        let mut pacer = Pacer { pace, n: 0 };
        for i in std::mem::take(&mut self.order) {
            if stop() {
                r.interrupted = true;
                break;
            }
            pacer.tick();
            let e = self.entries[i];
            let path = segment_path(&self.dirs[e.dir as usize], e.hour, e.node, e.part);
            match remove(&path) {
                Ok(()) => {
                    match e.fate {
                        Fate::Expire => r.expired.add(e.len),
                        _ => r.over_budget.add(e.len),
                    }
                    self.entries[i].fate = Fate::Gone;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.entries[i].fate = Fate::Gone;
                }
                Err(err) => {
                    r.failed += 1;
                    r.first_error.get_or_insert_with(|| err.to_string());
                }
            }
        }
        let mut live = vec![0u64; self.dirs.len()];
        for e in self.entries.iter().filter(|e| e.fate != Fate::Gone) {
            r.kept.add(e.len);
            r.oldest_kept_hour = Some(r.oldest_kept_hour.map_or(e.hour, |h| h.min(e.hour)));
            live[e.dir as usize] += 1;
        }
        if !r.interrupted {
            for (dir, live) in self.dirs.iter().zip(live) {
                r.removed_dirs += prune_empty(dir, u64::MAX);
                if live == 0 {
                    // An unfinished transfer keeps `.incoming`, and so the sender directory.
                    let _ = std::fs::remove_dir(dir.join(".incoming"));
                    remove_site_marker_if_alone(dir);
                    r.removed_dirs += u64::from(std::fs::remove_dir(dir).is_ok());
                }
            }
        }
        r
    }
}

/// REQ: CLU-007 (ADR-303) — takes the site marker (and the temporary file of a write of it that was
/// cut short) out of a sender directory in which there is nothing else, so that the directory is empty
/// and goes with its last part. A directory with anything else in it is left as it is.
fn remove_site_marker_if_alone(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let names: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| n == super::SITE_MARKER || n.starts_with(".site."))
        })
        .map(|e| e.path())
        .collect();
    let all = std::fs::read_dir(dir).map_or(0, |d| d.flatten().count());
    if !names.is_empty() && names.len() == all {
        for p in names {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// REQ: OBS-003, CLU-007 — removes the empty day, month and year directories under `dir` that
/// lie wholly before day `before_day` (days since the epoch; `u64::MAX`: all). A directory that
/// isn't empty is never removed (`remove_dir`). Returns how many went. The writer creates its
/// directories at the current hour, so a caller that shares `dir` with a writer passes the day
/// of an hour ago: nothing the writer is about to create in is ever removed.
pub fn prune_empty(dir: &Path, before_day: u64) -> u64 {
    let before = i64::try_from(before_day).unwrap_or(i64::MAX);
    // Real folders only: a link is not followed (`DirEntry::file_type` doesn't look through one).
    let names = |p: &Path| -> Vec<(i64, PathBuf)> {
        std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
            .collect()
    };
    let mut removed = 0;
    for (y, yp) in names(dir).into_iter().filter(|(y, _)| YEARS.contains(y)) {
        for (m, mp) in names(&yp) {
            if !(1..=12).contains(&m) {
                continue;
            }
            for (d, dp) in names(&mp) {
                let ok = (1..=31).contains(&d)
                    && days_from_civil(
                        y,
                        u32::try_from(m).unwrap_or(1),
                        u32::try_from(d).unwrap_or(1),
                    ) < before;
                removed += u64::from(ok && std::fs::remove_dir(&dp).is_ok());
            }
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            let last = days_from_civil(ny, u32::try_from(nm).unwrap_or(1), 1) - 1;
            removed += u64::from(last < before && std::fs::remove_dir(&mp).is_ok());
        }
        removed +=
            u64::from(days_from_civil(y, 12, 31) < before && std::fs::remove_dir(&yp).is_ok());
    }
    removed
}

/// REQ: OBS-003 — notices a step of the wall clock by comparing it with the monotonic clock:
/// over any stretch they move the same, so a difference of an hour or more is a step (a Pi
/// setting its clock after start, a resumed VM, an operator), not drift. The monotonic clock
/// doesn't count time suspended, so a resume reads as a step, which only makes a pass careful.
#[derive(Debug, Clone, Copy)]
pub struct ClockWatch {
    wall_s: u64,
    mono: Instant,
}

impl ClockWatch {
    /// The smallest difference that counts as a step.
    pub const STEP_S: i64 = 3600;

    pub fn new(wall_s: u64, mono: Instant) -> Self {
        Self { wall_s, mono }
    }

    /// The step since the last call (or `new`), in seconds, if it is a step; the watch then
    /// starts over from this reading either way.
    pub fn check(&mut self, wall_s: u64, mono: Instant) -> Option<i64> {
        let wall =
            i64::try_from(wall_s).unwrap_or(i64::MAX) - i64::try_from(self.wall_s).unwrap_or(0);
        let kept = i64::try_from(mono.saturating_duration_since(self.mono).as_secs()).unwrap_or(0);
        *self = Self::new(wall_s, mono);
        let step = wall.saturating_sub(kept);
        (step.abs() >= Self::STEP_S).then_some(step)
    }
}
