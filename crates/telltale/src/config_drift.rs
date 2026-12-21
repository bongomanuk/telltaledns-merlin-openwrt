//! REQ: OBS-005, OPS-005 (ADR-311; GitHub issue #201) — how many of the settings saved from the web UI or
//! the API differ from the config files, as two gauges on `/metrics`:
//!
//! - `telltale_config_file_differences{kind,state}`: the saved rows by kind and state (`added`,
//!   `override`, `hidden`, `stale_hidden`, `shadowed`; `same` is not a difference), only the series that
//!   are not zero, and none of the kinds only an administrator reads (the plain `/metrics` listener has no
//!   sign-in, so this is the view of a caller below administrator);
//! - `telltale_config_file_compared`: 1 when the node compared, 0 when it does not apply its saved
//!   settings (the files could not be read, the merge was refused, the cluster is pinned, or the
//!   configuration comes from Git) or the comparison failed, so a missing difference is never read from a
//!   node that ignores the rows.
//!
//! Neither exists on a cluster replica or a witness (a replica does not apply what is saved there).
//!
//! A scrape never reads a file or the database and never waits for the comparison. What it looks at is in
//! memory already: the node's role, the files as the last reload held them (`file_config`, and
//! `managed_base` on a primary promoted from a replica), and the flags a reload sets. The comparison
//! ([`settings_diff::build`], the one `GET /api/v1/settings/diff` runs) is made on a blocking thread, one
//! at a time, when what it was made from has changed: a reload replaces those values, so the key of the
//! cached answer is their identity (not a read of the stored version, which would be a database read per
//! scrape), and while it runs the scrape serves the last answer. A comparison that fails or does not end
//! in [`COMPUTE_TIMEOUT`] says `compared 0`, never an old count with `compared 1`; the answer is also made
//! again after [`MAX_AGE`], whatever the key says.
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
#[derive(Debug)]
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
}

/// The cached comparison. The lock is held for a few field reads and writes only, never across the
/// comparison and never by a task that waits.
#[derive(Debug, Default)]
pub(crate) struct Drift {
    slot: Mutex<Slot>,
    /// How many comparisons ran (tests count them).
    #[cfg(test)]
    computes: std::sync::atomic::AtomicU64,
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
            || (src.cluster.is_some()
                && (files.cluster.git.is_some() || src.rollout.status().pinned.is_some()));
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
        let now = Instant::now();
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
            Ok(rt) => drop(rt.spawn_blocking(move || me.run(job))),
            Err(_) => me.slot().running = None,
        }
    }

    fn run(&self, job: Job) {
        // However this ends (a panic included), the next scrape may start another.
        struct Done<'a>(&'a Drift);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.slot().running = None;
            }
        }
        let _done = Done(self);
        let outcome = compute(&job).map_or(Outcome::Failed, |c| Outcome::Counts(Arc::new(c)));
        #[cfg(test)]
        self.computes.fetch_add(1, Ordering::AcqRel);
        self.store(job.key, outcome);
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
/// administrator sees it. `None` when the rows could not be read: a database that cannot be read must
/// not read as "no difference".
fn compute(job: &Job) -> Option<Counts> {
    let state = job.auth.state();
    if state.config_version().is_err() || KINDS.iter().any(|k| state.managed(k).is_err()) {
        return None;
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
        raw: &[],
    });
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
    Some(out)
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
        "1 when this node compared the settings saved from the web UI or API with its config files; 0 when it applies none of them (files unread, merge refused, cluster pinned, configuration from Git) or the comparison failed. Absent on replicas and witnesses.",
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
