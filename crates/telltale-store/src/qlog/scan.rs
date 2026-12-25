//! REQ: OBS-050 (ADR-320) — a counting scan over one or more query-log directories: each row's
//! time, client, status and (when asked) name, without building rows or strings, newest first.
//! Only those columns are read; segments of every directory are taken together, hour by hour.
//!
//! Bounded by rows and a deadline. A scan that stops early leaves out the **oldest** rows and says
//! from which time on it is complete, so a caller never counts a partly read stretch as a quiet one.

use std::cmp::Reverse;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::format::{BlockHeader, Col};
use super::reader::{Columns, Dictionary, Segment};
use super::{SegmentId, list_segments};

const HOUR_US: u64 = 3_600_000_000;

/// What to read.
#[derive(Debug, Clone, Copy)]
pub struct ScanRange {
    /// `[from_us, to_us)`.
    pub from_us: u64,
    pub to_us: u64,
    /// Whether the name dictionaries (and each row's name) are read.
    pub names: bool,
    /// Stop (between two blocks) once this many rows in range have been handed over.
    pub max_rows: u64,
    /// Stop (between two blocks) once this time has passed.
    pub deadline: Instant,
}

/// Why a scan stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Rows,
    Deadline,
}

/// What a scan did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scanned {
    /// Rows in range handed over.
    pub rows: u64,
    /// Every row at or after this time was handed over (`from_us` when nothing was cut).
    pub complete_from_us: u64,
    pub cut: Option<Cut>,
    /// The oldest query the directories hold at all (in or out of range); `None`: they hold none.
    pub log_from_us: Option<u64>,
    /// Segments or blocks that could not be read (damaged, or removed while scanning).
    pub skipped: usize,
}

/// One row. The IDs are positions in the dictionary given to [`Tally::segment`].
#[derive(Debug, Clone, Copy)]
pub struct RowRef {
    pub ts_us: u64,
    pub client_id: usize,
    pub status: u8,
    /// 0 when names were not asked for.
    pub name_id: usize,
}

/// What a scan hands its rows to.
pub trait Tally {
    /// The rows that follow are one segment's: IDs seen before mean nothing from here on.
    fn segment(&mut self, dict: &Dictionary);
    fn row(&mut self, dict: &Dictionary, row: RowRef);
}

fn in_range(h: &BlockHeader, r: &ScanRange) -> bool {
    h.rows > 0 && h.max_ts >= r.from_us && h.min_ts < r.to_us
}

/// The oldest row of the oldest hour listed (the hour itself when it can't be read).
fn oldest(all: &[(SegmentId, PathBuf)]) -> Option<u64> {
    let hour = all.iter().map(|(id, _)| id.hour).min()?;
    all.iter()
        .filter(|(id, _)| id.hour == hour)
        .filter_map(|(_, path)| Segment::open(path).ok())
        .filter_map(|s| s.blocks.iter().map(|(_, h)| h.min_ts).min())
        .min()
        .or_else(|| Some(hour.saturating_mul(HOUR_US)))
}

/// The times of the oldest and the newest query one directory holds; `None`: it holds none.
pub fn span(dir: &Path) -> io::Result<Option<(u64, u64)>> {
    let all = list_segments(dir)?;
    let Some(oldest) = oldest(&all) else {
        return Ok(None);
    };
    let hour = all.iter().map(|(id, _)| id.hour).max();
    let newest = all
        .iter()
        .filter(|(id, _)| Some(id.hour) == hour)
        .filter_map(|(_, path)| Segment::open(path).ok())
        .filter_map(|s| s.blocks.iter().map(|(_, h)| h.max_ts).max())
        .max();
    Ok(Some((oldest, newest.unwrap_or(oldest).max(oldest))))
}

/// Reads every row of `dirs` in `r`, newest first (by hour, then by part), into `tally`.
pub fn scan(dirs: &[PathBuf], r: &ScanRange, tally: &mut dyn Tally) -> io::Result<Scanned> {
    let mut all: Vec<(SegmentId, PathBuf)> = Vec::new();
    for d in dirs {
        all.extend(list_segments(d)?);
    }
    let mut out = Scanned {
        rows: 0,
        complete_from_us: r.from_us,
        cut: None,
        log_from_us: oldest(&all),
        skipped: 0,
    };
    // Rows can be up to an hour older than their segment's hour (late events).
    all.retain(|(id, _)| {
        (id.hour + 1).saturating_mul(HOUR_US) > r.from_us
            && id.hour.saturating_sub(1).saturating_mul(HOUR_US) < r.to_us
    });
    all.sort_by_key(|(id, _)| Reverse(*id));
    for group in all.chunk_by(|a, b| a.0.hour == b.0.hour) {
        let hour = group[0].0.hour;
        // The parts of this hour with rows in range, the one holding the newest first.
        let mut parts: Vec<(u64, &PathBuf)> = Vec::new();
        for (_, path) in group {
            let Ok(seg) = Segment::open(path) else {
                out.skipped += 1;
                continue;
            };
            let newest = seg
                .blocks
                .iter()
                .filter(|(_, h)| in_range(h, r))
                .map(|(_, h)| h.max_ts)
                .max();
            if let Some(newest) = newest {
                parts.push((newest, path));
            }
        }
        parts.sort_by_key(|p| Reverse(p.0));
        for (n, (_, path)) in parts.iter().enumerate() {
            let Ok(mut seg) = Segment::open(path) else {
                out.skipped += 1;
                continue;
            };
            let dict = if r.names {
                seg.dictionary()
            } else {
                seg.client_dictionary()
            };
            let Ok(dict) = dict else {
                out.skipped += 1;
                continue;
            };
            let mut order: Vec<usize> = (0..seg.blocks.len())
                .filter(|&b| in_range(&seg.blocks[b].1, r))
                .collect();
            order.sort_by_key(|&b| Reverse(seg.blocks[b].1.max_ts));
            tally.segment(&dict);
            for (k, &b) in order.iter().enumerate() {
                let cut = if out.rows >= r.max_rows {
                    Some(Cut::Rows)
                } else if Instant::now() >= r.deadline {
                    Some(Cut::Deadline)
                } else {
                    None
                };
                if let Some(cut) = cut {
                    // Everything newer than the newest row left unread was handed over; older
                    // hours hold nothing at or past this hour's start.
                    let unread = order[k..]
                        .iter()
                        .map(|&b| seg.blocks[b].1.max_ts)
                        .chain(parts[n + 1..].iter().map(|p| p.0))
                        .max()
                        .unwrap_or(0);
                    out.complete_from_us = unread
                        .saturating_add(1)
                        .max(hour.saturating_mul(HOUR_US))
                        .clamp(r.from_us, r.to_us.max(r.from_us));
                    out.cut = Some(cut);
                    return Ok(out);
                }
                if !block(&mut seg, b, r, &dict, tally, &mut out.rows) {
                    out.skipped += 1;
                }
            }
        }
    }
    Ok(out)
}

/// Hands one block's rows in range to `tally`; `false` if it could not be read.
fn block(
    seg: &mut Segment,
    b: usize,
    r: &ScanRange,
    dict: &Dictionary,
    tally: &mut dyn Tally,
    rows: &mut u64,
) -> bool {
    let (n, min_ts) = {
        let h = &seg.blocks[b].1;
        (h.rows as usize, h.min_ts)
    };
    let mut cols = Columns::new(n);
    let want: &[Col] = if r.names {
        &[Col::Ts, Col::NameId, Col::ClientId, Col::Status]
    } else {
        &[Col::Ts, Col::ClientId, Col::Status]
    };
    if seg.load(b, &mut cols, want).is_err() {
        return false;
    }
    for row in (0..n).rev() {
        let ts_us = min_ts.saturating_add(cols.get(Col::Ts, row));
        if ts_us < r.from_us || ts_us >= r.to_us {
            continue;
        }
        *rows += 1;
        tally.row(
            dict,
            RowRef {
                ts_us,
                client_id: usize::try_from(cols.get(Col::ClientId, row)).unwrap_or(usize::MAX),
                status: u8::try_from(cols.get(Col::Status, row)).unwrap_or(u8::MAX),
                name_id: usize::try_from(cols.get(Col::NameId, row)).unwrap_or(usize::MAX),
            },
        );
    }
    true
}
