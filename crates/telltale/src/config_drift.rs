//! REQ: OBS-005, OPS-005 (ADR-311; GitHub issue #201) — how many of the settings saved from the web UI or
//! the API differ from the config files, as two gauges on `/metrics`:
//!
//! - `telltale_config_file_differences{kind,state}`: the saved rows by kind and state (`added`,
//!   `override`, `hidden`, `stale_hidden`, `shadowed`; `same` is not a difference), only the series that
//!   are not zero, and none of the kinds only an administrator reads (the plain `/metrics` listener has no
//!   sign-in, so this is the view of a caller below administrator);
//! - `telltale_config_file_compared`: 1 when the node compared, 0 when it does not apply its saved
//!   settings (the files could not be read, the merge was refused, the cluster is pinned, or the
//!   configuration comes from Git) or the comparison failed (the database could not be read, a saved row
//!   cannot be decoded), so a missing difference is never read from a node that ignores or cannot read
//!   the rows.
//!
//! Neither exists on a cluster replica, an emergency primary or a witness (a replica does not apply
//! what is saved there).
//!
//! A scrape never reads a file or the database and never waits for the comparison. What it looks at is in
//! memory already: the node's role, the files as the last reload held them (`file_config`, and
//! `managed_base` on a primary promoted from a replica), and the flags a reload sets. The comparison
//! ([`settings_diff::build`], the one `GET /api/v1/settings/diff` runs) is made on a blocking thread, one
//! at a time, when what it was made from has changed: a reload replaces those values, so the key of the
//! cached answer is their identity (not a read of the stored version, which would be a database read per
//! scrape), and while it runs the scrape serves the last answer. The comparison starts at the first
//! scrape after a reload, and the next scrape serves it. A comparison that fails or does not end in
//! [`COMPUTE_TIMEOUT`] says `compared 0`, never an old count with `compared 1`; the answer is also made
//! again after [`MAX_AGE`], whatever the key says.
//!
//! A panic is not one of the ways it fails: the release profile is `panic = "abort"`, so a panic in the
//! comparison would end the whole process (DNS included), not give `compared 0`. What keeps the gauge
//! from ever doing that (CLU-004) is that the comparison cannot panic: it returns an error for every
//! failure it knows (the audit of it and of what it calls is in ADR-311), and the workspace denies
//! `unwrap` and `expect`. The guard in [`Drift::run`] covers a comparison that ends without an answer
//! (an early return) and, in a build that unwinds (the tests), a panic.
//!
//! The files are the ones the node HOLDS: a change on disk is not seen until the node reloads it, while
//! `telltale ctl config-diff` reads them again. Nothing here runs on the DNS path.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use telltale_api::auth::Auth;
use telltale_cluster::node::Role;
use telltale_config::Config;
use telltale_telemetry::prom::PromWriter;

use crate::http::Sources;
use crate::settings_diff::{self, KINDS};

/// How long a comparison may take before a scrape says `compared 0` for it.
const COMPUTE_TIMEOUT: Duration = Duration::from_secs(30);

/// How old an answer may get before it is made again though its key is the same (a safety net: the
/// key follows every reload, which every change to the saved rows makes).
const MAX_AGE: Duration = Duration::from_secs(300);

const DIFFERENCES: &str = "telltale_config_file_differences";
const COMPARED: &str = "telltale_config_file_compared";

/// The saved rows that are not the same as the files', as (kind, state, how many).
pub(crate) type Counts = Vec<(String, String, u32)>;

/// What a scrape says.
#[derive(Debug, Clone)]
pub(crate) enum Sample {
    /// Nothing: a replica, a witness, or a node with no settings database.
    Absent,
    /// The first comparison has not ended: nothing yet.
    Pending,
    /// `compared 0`.
    NotCompared,
    /// `compared 1` and these differences (maybe none).
    Compared(Arc<Counts>),
}

/// What the answer was made from. A reload replaces `running` and `files`, so a change of either is a
/// reload; `seq` is the cluster's applied version.
#[derive(Debug, Clone)]
struct Key {
    running: Arc<Config>,
    files: Arc<Config>,
    base: Option<Arc<Config>>,
    seq: u64,
}

impl Key {
    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.running, &other.running)
            && Arc::ptr_eq(&self.files, &other.files)
            && match (&self.base, &other.base) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
            && self.seq == other.seq
    }
}

#[derive(Debug, Clone)]
enum Outcome {
    Counts(Arc<Counts>),
    Failed,
}

#[derive(Debug, Default)]
struct Slot {
    /// What `outcome` was made from, and when.
    key: Option<Key>,
    at: Option<Instant>,
    outcome: Option<Outcome>,
    /// Since when a comparison runs.
    running: Option<Instant>,
    /// Why the last comparison failed, while it is the last one: a failure that says the same again is
    /// logged below `warn` (one line a reload or five minutes is enough).
    last_failure: Option<String>,
}

/// The cached comparison. The lock is held for a few field reads and writes only, never across the
/// comparison and never by a task that waits.
#[derive(Debug, Default)]
pub(crate) struct Drift {
    slot: Mutex<Slot>,
    /// How many comparisons ran (tests count them).
    #[cfg(test)]
    computes: std::sync::atomic::AtomicU64,
    /// Test seams: where a comparison waits or fails on purpose.
    #[cfg(test)]
    pub(crate) hooks: Hooks,
}

/// Test seams of a comparison (the real one runs on a blocking thread and is over in milliseconds).
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Hooks {
    /// A comparison waits at its start while this is set.
    pub(crate) stall: std::sync::atomic::AtomicBool,
    /// A comparison waits after it stored its answer, before it ends, while this is set.
    pub(crate) stall_after_store: std::sync::atomic::AtomicBool,
    /// The next comparison panics.
    pub(crate) panic: std::sync::atomic::AtomicBool,
    /// How many comparisons began to run on their blocking thread.
    pub(crate) started: std::sync::atomic::AtomicU64,
    /// How many comparisons reached the `stall_after_store` wait.
    pub(crate) parked: std::sync::atomic::AtomicU64,
    /// How many comparisons a scrape handed to a blocking thread (counted by the scrape, before the
    /// thread runs it: "no second comparison" is then decided at once, with no waiting).
    pub(crate) spawned: std::sync::atomic::AtomicU64,
    /// How many comparisons ran to their very end.
    pub(crate) ended: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl Hooks {
    /// Waits while `flag` is set (at most 20 s, so a failed test cannot hang the runtime's shutdown).
    fn wait_while(flag: &std::sync::atomic::AtomicBool) {
        let end = Instant::now() + Duration::from_secs(20);
        while flag.load(Ordering::Acquire) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// A comparison to run.
struct Job {
    key: Key,
    auth: Arc<Auth>,
}

impl Drift {
    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What a scrape of `src` says. It reads memory only, and starts the comparison (on a blocking
    /// thread, if a runtime is there to run it) when the answer it holds is not for what the node holds
    /// now.
    pub(crate) fn sample(self: &Arc<Self>, src: &Sources) -> Sample {
        self.sample_at(src, Instant::now())
    }

    /// [`Self::sample`] at the time `now` (tests move the clock instead of waiting for the safety
    /// refresh).
    fn sample_at(self: &Arc<Self>, src: &Sources, now: Instant) -> Sample {
        // A witness has no settings database; a replica takes the primary's version and applies none
        // of what is saved here.
        let Some(auth) = src.auth.get() else {
            return Sample::Absent;
        };
        if let Some(c) = &src.cluster
            && !matches!(c.role().0, Role::Primary)
        {
            return Sample::Absent;
        }
        let files = src.file_config.load_full();
        // The reasons this node applies none of its saved settings, in memory: a primary that serves a
        // pinned version or takes its configuration from Git, files that were never read, a refused
        // merge.
        let not_applied = src.files_unread.load(Ordering::Acquire)
            || src.stored_refused().is_some()
            || (src.cluster.is_some() && (files.cluster.git.is_some() || src.rollout.is_pinned()));
        if not_applied {
            return Sample::NotCompared;
        }
        let key = Key {
            running: src.config.load_full(),
            files,
            base: src.managed_base.load_full(),
            seq: src
                .cluster
                .as_ref()
                .map_or(0, |c| c.local_state().applied_seq),
        };
        let (outcome, start) = {
            let mut slot = self.slot();
            let overdue = slot
                .running
                .is_some_and(|since| now.duration_since(since) > COMPUTE_TIMEOUT);
            let fresh = slot.key.as_ref().is_some_and(|k| k.is(&key))
                && slot.at.is_some_and(|at| now.duration_since(at) < MAX_AGE);
            let start = !fresh && slot.running.is_none();
            if start {
                slot.running = Some(now);
            }
            (
                if overdue {
                    Some(Outcome::Failed)
                } else {
                    slot.outcome.clone()
                },
                start,
            )
        };
        if start {
            self.start(Job {
                key,
                auth: Arc::clone(auth),
            });
        }
        match outcome {
            None => Sample::Pending,
            Some(Outcome::Failed) => Sample::NotCompared,
            Some(Outcome::Counts(c)) => Sample::Compared(c),
        }
    }

    /// Runs `job` on a blocking thread. With no runtime to run it on (a scrape outside one), the
    /// comparison is not started and the next scrape tries again.
    fn start(self: &Arc<Self>, job: Job) {
        let me = Arc::clone(self);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                #[cfg(test)]
                self.hooks.spawned.fetch_add(1, Ordering::AcqRel);
                drop(rt.spawn_blocking(move || me.run(&job)));
            }
            Err(_) => me.slot().running = None,
        }
    }

    fn run(&self, job: &Job) {
        // However this ends without an answer stored (an early return; in a build that unwinds, a
        // panic: the release profile aborts instead, see the module doc), the answer for this key is a
        // failure: a scrape must not go on serving an older count with `compared 1`, and must not start
        // the same comparison again either. The guard clears the running flag only by storing: after
        // this comparison stored its answer, the flag may be a newer comparison's.
        struct Unfinished<'a> {
            drift: &'a Drift,
            key: Option<Key>,
        }
        impl Drop for Unfinished<'_> {
            fn drop(&mut self) {
                if let Some(key) = self.key.take() {
                    self.drift.store(key, Outcome::Failed);
                }
            }
        }
        let mut unfinished = Unfinished {
            drift: self,
            key: Some(job.key.clone()),
        };
        #[cfg(test)]
        {
            self.hooks.started.fetch_add(1, Ordering::AcqRel);
            Hooks::wait_while(&self.hooks.stall);
            assert!(
                !self.hooks.panic.swap(false, Ordering::AcqRel),
                "a comparison that panics (a test)"
            );
        }
        let outcome = match compute(job) {
            Ok(c) => {
                self.note_failure(None);
                Outcome::Counts(Arc::new(c))
            }
            Err(why) => {
                // One line per comparison (a reload, or every five minutes): no value, no name. The
                // same reason as the last comparison's is said at `debug` (a row that stays
                // undecodable is one fact, not one every five minutes).
                if self.note_failure(Some(&why)) {
                    tracing::debug!(
                        "the saved settings still could not be compared with the config files: {why}"
                    );
                } else {
                    tracing::warn!(
                        "the saved settings could not be compared with the config files, so telltale_config_file_compared is 0: {why}"
                    );
                }
                Outcome::Failed
            }
        };
        #[cfg(test)]
        self.computes.fetch_add(1, Ordering::AcqRel);
        if let Some(key) = unfinished.key.take() {
            self.store(key, outcome);
        }
        #[cfg(test)]
        {
            self.hooks.parked.fetch_add(1, Ordering::AcqRel);
            Hooks::wait_while(&self.hooks.stall_after_store);
            self.hooks.ended.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Records why the comparison that just ended failed (`None`: it did not) and says whether that is
    /// the reason the comparison before it failed with.
    fn note_failure(&self, why: Option<&str>) -> bool {
        let mut slot = self.slot();
        let repeat = why.is_some() && slot.last_failure.as_deref() == why;
        slot.last_failure = why.map(str::to_owned);
        repeat
    }

    fn store(&self, key: Key, outcome: Outcome) {
        let mut slot = self.slot();
        slot.key = Some(key);
        slot.at = Some(Instant::now());
        slot.outcome = Some(outcome);
        slot.running = None;
    }

    /// How many comparisons ran.
    #[cfg(test)]
    pub(crate) fn computes(&self) -> u64 {
        self.computes.load(Ordering::Acquire)
    }
}

/// The comparison: the saved rows against the files `job` was keyed on, as a caller below
/// administrator sees it. An error (a reason that names no entry) when the rows could not be read: a
/// database that cannot be read must not read as "no difference".
fn compute(job: &Job) -> Result<Counts, String> {
    let state = job.auth.state();
    state
        .config_version()
        .map_err(|e| format!("the stored version could not be read: {e}"))?;
    let mut raw: Vec<(&'static str, Vec<String>)> = Vec::with_capacity(KINDS.len());
    for kind in &KINDS {
        let rows = state
            .managed(kind)
            .map_err(|e| format!("the stored rows of kind {kind} could not be read: {e}"))?;
        raw.push((*kind, rows.into_iter().map(|m| m.name).collect()));
    }
    let entries = crate::managed::entries(state);
    let own = &job.key.files;
    let base = job.key.base.as_ref().unwrap_or(own);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let diff = settings_diff::build(&settings_diff::Input {
        entries: &entries,
        own,
        base,
        inherited: job.key.base.is_some(),
        admin: false,
        kinds: &KINDS,
        now,
        raw: &raw,
    });
    // A saved row this node cannot decode is in no count (the merge skips it with a log line): the
    // route lists it, and the gauge must not read as "no difference" with it left out.
    let undecodable = diff
        .left_out
        .iter()
        .filter(|l| l.reason == "undecodable")
        .count();
    if undecodable > 0 {
        return Err(format!(
            "{undecodable} saved row(s) cannot be decoded by this node (telltale ctl config-diff lists them)"
        ));
    }
    let mut out = Counts::new();
    for (kind, states) in diff.counts {
        if !KINDS.contains(&kind.as_str()) {
            continue;
        }
        for (state, n) in states {
            if state != "same" && n > 0 {
                out.push((kind.clone(), state, n));
            }
        }
    }
    Ok(out)
}

/// REQ: OBS-005, OPS-005 (ADR-311) — the two gauges, for a node that has them.
pub(crate) fn render(w: &mut PromWriter, src: &Sources) {
    let (compared, counts) = match src.drift.sample(src) {
        Sample::Absent | Sample::Pending => return,
        Sample::NotCompared => (0, None),
        Sample::Compared(c) => (1, Some(c)),
    };
    w.family(
        COMPARED,
        "gauge",
        "1 when this node compared the settings saved from the web UI or API with its config files; 0 when it applies none of them (files unread, merge refused, cluster pinned, configuration from Git) or the comparison failed (the settings database could not be read, or a saved row cannot be decoded). Absent on replicas, emergency primaries and witnesses.",
    )
    .sample(COMPARED, &[], compared);
    let Some(counts) = counts.filter(|c| !c.is_empty()) else {
        return;
    };
    let f = w.family(
        DIFFERENCES,
        "gauge",
        "Settings saved from the web UI or API that differ from the config files THIS NODE HOLDS (as last loaded: a file edited and not yet reloaded is not seen; telltale ctl config-diff reads the files again), by kind and state (added, override, hidden, stale_hidden, shadowed). Only series that are not zero; kinds only an administrator reads are left out; absent on replicas and witnesses.",
    );
    for (kind, state, n) in counts.iter() {
        f.sample(
            DIFFERENCES,
            &[("kind", kind.as_str()), ("state", state.as_str())],
            n,
        );
    }
}

#[cfg(test)]
#[path = "config_drift_tests.rs"]
mod tests;
