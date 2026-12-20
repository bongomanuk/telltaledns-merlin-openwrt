//! REQ: OBS-003, OBS-015 (ADR-297) — what the query-log writer knows about its own failures: why
//! a block couldn't be written, when the node calls its query log "failing", and how often the
//! writer says so in the log.
//!
//! The writer thread is the only one that records a failure or a success; the health reason, the
//! gauge and the overview read the state. Nothing here is on the query path: the writer takes
//! the lock once per block, and a reader takes it for a copy of four numbers.
//!
//! The query log counts as failing (`Failing`) when two blocks failed in a row, or two failed
//! within [`WINDOW_MS`] (a volume that fails every other block still drops half the rows). It
//! stops counting once a block has been written again and [`CLEAR_AFTER_MS`] have passed since
//! the last failure, so a volume that flaps doesn't clear on every success. A node that gets no
//! queries writes no block, so a failing log stays failing until the next block shows whether the
//! volume works again.

use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Failed blocks in a row that make the query log "failing".
pub const FAILING_AFTER_BLOCKS: u32 = 2;
/// Two failed blocks within this long make it failing too (Unix ms).
pub const WINDOW_MS: u64 = 5 * 60_000;
/// A failing query log is clear again this long after its last failure, once a block has been
/// written since (Unix ms).
pub const CLEAR_AFTER_MS: u64 = 60_000;
/// The writer logs a failed block at most this often (the first one at once).
pub const LOG_EVERY: Duration = Duration::from_secs(60);

/// Why a block couldn't be written: the part of the OS error that tells an operator what to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cause {
    /// The volume or its quota is full.
    Full,
    /// The volume is mounted read-only.
    ReadOnly,
    /// The process may not write there.
    Permission,
    /// Anything else (an I/O error, a missing directory).
    #[default]
    Other,
}

impl Cause {
    /// The cause of `e`.
    pub fn of(e: &io::Error) -> Self {
        if crate::is_storage_full(e) {
            return Self::Full;
        }
        match e.kind() {
            io::ErrorKind::ReadOnlyFilesystem => Self::ReadOnly,
            io::ErrorKind::PermissionDenied => Self::Permission,
            _ => Self::Other,
        }
    }

    /// The word the health reason, the log line and the docs use: a closed set.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::ReadOnly => "read_only",
            Self::Permission => "permission",
            Self::Other => "other",
        }
    }
}

/// A failing query log, as the health reason and the gauge see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failing {
    /// The cause of the latest failure.
    pub cause: Cause,
    /// Blocks that failed since the writer last worked for a while.
    pub failures: u64,
}

/// The writer's failure history (see the module's text for the rules).
#[derive(Debug, Default)]
pub struct FailState {
    /// Blocks that failed in a row.
    streak: u32,
    /// Blocks that failed since the last clear.
    failures: u32,
    /// Unix ms of the last two failures, newest first (0: none).
    recent: [u64; 2],
    raised: bool,
    /// A block has been written since the last failure.
    ok_since: bool,
    /// The "works again" line was written for the failures so far.
    said_ok: bool,
    cause: Cause,
}

impl FailState {
    fn cleared(&self, now_ms: u64) -> bool {
        self.ok_since && now_ms.saturating_sub(self.recent[0]) >= CLEAR_AFTER_MS
    }

    /// A block failed at `now_ms`. Returns the blocks that failed in a row, with this one.
    pub(crate) fn failed(&mut self, now_ms: u64, cause: Cause) -> u32 {
        if self.cleared(now_ms) {
            // A new episode: the old one ended before this failure.
            self.raised = false;
            self.failures = 0;
        }
        self.streak = self.streak.saturating_add(1);
        self.failures = self.failures.saturating_add(1);
        self.recent = [now_ms, self.recent[0]];
        self.ok_since = false;
        self.said_ok = false;
        self.cause = cause;
        if self.streak >= FAILING_AFTER_BLOCKS
            || (self.recent[1] != 0 && now_ms.saturating_sub(self.recent[1]) <= WINDOW_MS)
        {
            self.raised = true;
        }
        self.streak
    }

    /// A block was written at `now_ms`. Returns how many blocks had failed when this is the
    /// moment to say so in the log (the first write after failures, or the one that clears the
    /// state), once per run of failures.
    pub(crate) fn succeeded(&mut self, now_ms: u64) -> Option<u32> {
        self.streak = 0;
        self.ok_since = true;
        let n = self.failures;
        let say = n > 0 && !self.said_ok && (!self.raised || self.cleared(now_ms));
        if say {
            self.said_ok = true;
        }
        if self.cleared(now_ms) {
            self.raised = false;
            self.failures = 0;
        }
        say.then_some(n)
    }

    /// The query log's failing state at `now_ms`.
    pub(crate) fn failing(&self, now_ms: u64) -> Option<Failing> {
        (self.raised && !self.cleared(now_ms)).then(|| Failing {
            cause: self.cause,
            failures: u64::from(self.failures),
        })
    }
}

/// Lets the first failure through at once and then one line a minute, counting what it held back.
#[derive(Debug, Default)]
pub(crate) struct LogLimit {
    last: Option<Instant>,
    held_back: u32,
}

impl LogLimit {
    /// `Some(n)` when a line may be written now (`n` lines were held back since the last one),
    /// `None` when it must wait.
    pub(crate) fn due(&mut self, now: Instant) -> Option<u32> {
        match self.last {
            Some(t) if now.saturating_duration_since(t) < LOG_EVERY => {
                self.held_back = self.held_back.saturating_add(1);
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.held_back))
            }
        }
    }
}

/// Unix milliseconds now (0 before the epoch).
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The failure state, shared between the writer and the readers.
pub(crate) type Shared = Mutex<FailState>;
