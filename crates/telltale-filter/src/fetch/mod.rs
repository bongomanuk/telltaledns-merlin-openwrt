//! Background list fetcher (`spec/05` §3.4 step 1).
//!
//! REQ: FLT-004 — concurrent downloads (default 4) with `ETag` / `Last-Modified` conditional GETs,
//! size caps, timeouts, and per-list retries. Sources are stored as `lists/<name>.src.zst`.
//! A list that fails keeps its last good copy; the compiler (T2.3) is told only when content
//! actually changed. Nothing here touches the query path.

mod http;
mod mirror;
mod proxy;
mod store;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use telltale_config::Config;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use self::http::{
    BodyStream, Client, Conditional, FailedAt, HttpError, Resolve, Response, SystemResolver,
    is_link_local_or_metadata,
};
pub use self::mirror::{
    Fallback, LAG_SECS, ListAddresses, MirrorTable, Origin, Served, check_built_in_copy, host_of,
    served,
};
use self::mirror::{judge_copy, publication};
pub use self::proxy::{Proxy, ProxyFailure};
pub use self::store::{
    ListMeta, PassedOver, SizeRefused, Store, Verdict, content_hash, count_lines,
};

/// Where a list's rules come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSource {
    Url(String),
    Path(PathBuf),
    Inline(Vec<String>),
}

impl ListSource {
    /// Identifies the source in stored metadata; a change invalidates the stored copy's
    /// validators. Inline rules are identified by their hash, so editing them re-stores.
    fn key(&self) -> String {
        match self {
            Self::Url(u) => u.clone(),
            Self::Path(p) => format!("file:{}", p.display()),
            Self::Inline(rules) => {
                format!(
                    "{}{}",
                    store::INLINE_SOURCE_PREFIX,
                    &content_hash(rules.join("\n").as_bytes())[..16]
                )
            }
        }
    }
}

/// One list to keep fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSpec {
    pub name: String,
    pub source: ListSource,
    pub refresh: Duration,
    pub max_bytes: u64,
    /// Disabled in the configuration: its stored files are kept (so re-enabling it needs no
    /// download, ADR-016), but it is never refreshed.
    pub enabled: bool,
    /// REQ: FLT-020 — what a URL list's `url` is, and the addresses tried when it fails
    /// (`mirrors`, or the built-in table's). Part of the spec, so a change of either applies on a
    /// reload.
    pub addresses: ListAddresses,
}

impl ListSpec {
    /// The configured lists, disabled ones included (marked), with `[filter]` defaults
    /// applied.
    pub fn from_config(cfg: &Config) -> Vec<Self> {
        Self::from_config_with(cfg, MirrorTable::built_in())
    }

    /// [`ListSpec::from_config`] with another mirror table than the built-in one (tests).
    pub fn from_config_with(cfg: &Config, table: &MirrorTable) -> Vec<Self> {
        let f = &cfg.filter;
        cfg.list
            .iter()
            .filter_map(|l| {
                let source = if let Some(u) = &l.url {
                    ListSource::Url(u.to_string())
                } else if let Some(p) = &l.path {
                    ListSource::Path(PathBuf::from(p.as_str()))
                } else if !l.rules.is_empty() {
                    ListSource::Inline(l.rules.iter().map(ToString::to_string).collect())
                } else {
                    return None;
                };
                Some(Self {
                    name: l.name.to_string(),
                    source,
                    refresh: Duration::from_secs(u64::from(
                        l.refresh_secs.unwrap_or(f.refresh_secs),
                    )),
                    max_bytes: l.max_bytes.unwrap_or(f.max_list_bytes).bytes(),
                    enabled: l.enabled,
                    addresses: table.of_list(cfg, l),
                })
            })
            .collect()
    }
}

/// Download behavior.
#[derive(Debug, Clone)]
pub struct FetchSettings {
    pub concurrency: usize,
    /// Per attempt, including the body.
    pub timeout: Duration,
    /// Extra attempts after a retryable failure.
    pub retries: u8,
    /// First retry delay; each later one is 4× longer (±25% jitter, capped at 60 s).
    pub backoff: Duration,
    /// How long a finished update waits for the rest of a refresh round before the compiler
    /// is told: lists that arrive together compile once, and a slow or dead source delays
    /// the others by at most this much (ADR-061).
    pub settle: Duration,
    /// `[filter] max_invalid_percent`: a body with a larger share of invalid lines is refused.
    pub max_invalid_percent: u8,
    /// `[filter] max_shrink_percent`: a URL list that lost a larger share of its lines is held
    /// until the source serves the same content again (100 = never held).
    pub max_shrink_percent: u8,
}

impl FetchSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            max_invalid_percent: cfg.filter.max_invalid_percent,
            max_shrink_percent: cfg.filter.max_shrink_percent,
            concurrency: usize::from(cfg.filter.fetch_concurrency.max(1)),
            timeout: Duration::from_secs(u64::from(cfg.filter.fetch_timeout_secs)),
            retries: cfg.filter.fetch_retries,
            backoff: Duration::from_secs(2),
            settle: Duration::from_secs(10),
        }
    }
}

/// Result of refreshing one list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// New content stored.
    Updated,
    /// The stored copy is current (304, or identical content).
    Unchanged,
    /// Nothing stored; the previous copy (if any) stays in use.
    Failed(String),
    /// REQ: FLT-004 (ADR-147) — the download lost more of the stored copy's lines than
    /// `max_shrink_percent` allows: not stored yet. The previous copy stays in use until a
    /// later refresh (the next scheduled one, or a manual one) brings the same content.
    Held(String),
}

/// How many times one refresh may ask a URL list's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempts {
    /// One, then `[filter] fetch_retries` more after a retryable failure, with backoff (the
    /// schedule and `SIGUSR1`: nobody waits for the answer).
    Configured,
    /// REQ: FLT-004 (ADR-206) — one (Check now and Refresh now: someone waits for the answer,
    /// and can ask again).
    One,
}

/// What started a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    /// The schedule or `SIGUSR1`: retries with backoff, and every outcome recorded.
    Schedule,
    /// REQ: FLT-004 (ADR-206) — Refresh now: one attempt; only a success moves the schedule.
    Press,
}

/// What a refresh that waited for another refresh of the same list gets when that one was
/// stopped before it ended (the fetcher shutting down).
const FLIGHT_STOPPED: &str = "the refresh of this list that was under way was stopped";

/// Retry a failing URL or file list after 5 min, doubling up to 1 h (but never later than its
/// normal refresh), instead of waiting a whole refresh interval. (Inline rules that were
/// refused are different: see [`Hold`].)
const FAIL_RETRY_BASE: u64 = 300;
const FAIL_RETRY_MAX: u64 = 3600;
/// REQ: FLT-004 (ADR-206) — how soon the schedule refreshes a healthy list again after a Refresh
/// now that failed there ([`ListMeta::recheck_at`]): the ladder's first step.
const PRESS_RECHECK_SECS: u64 = FAIL_RETRY_BASE;

/// The wait after the `failures`-th failure in a row: 5 min, doubling to 1 h, never past the
/// list's normal refresh.
fn retry_after(failures: u32, refresh: u64) -> u64 {
    let shift = failures.saturating_sub(1).min(10);
    (FAIL_RETRY_BASE << shift).min(FAIL_RETRY_MAX).min(refresh)
}

/// REQ: FLT-004 — how long an inline list whose attempt failed waits before `due` offers it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// The rules themselves were refused (blank, mostly invalid): the same rules are refused
    /// again, so nothing but a change brings the list back (an edit, off and on, a restart).
    UntilChange,
    /// Something other than the rules failed (storing the list: a full or read-only disk): on
    /// the retry ladder, at this unix time.
    Until(u64),
}

/// Why `accept_body` didn't store a body.
enum Rejected {
    /// The content was refused (`sanity_check`, `mirror::inspect`): the same body fails again.
    Content(String),
    /// The content was fine but could not be stored: it may work later.
    Storage(String),
}

/// Stored copies smaller than this many lines aren't held for shrinking: a short list's size
/// swings a lot from a few edits.
const SHRINK_MIN_LINES: u64 = 1_000;

/// REQ: FLT-004 (ADR-147) — whether a list that went from `before` lines (or rules) to `now` lost
/// more than `max_shrink_percent` allows. Short lists never do.
pub fn shrank_too_much(before: u64, now: u64, max_shrink_percent: u8) -> bool {
    before >= SHRINK_MIN_LINES
        && now.saturating_mul(100)
            < before.saturating_mul(100 - u64::from(max_shrink_percent.min(100)))
}

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetcher")
            .field("dir", &self.store.dir())
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

pub struct Fetcher {
    store: Store,
    client: Client,
    settings: FetchSettings,
    metas: Mutex<HashMap<String, ListMeta>>,
    /// REQ: FLT-004 — the inline lists this process tried and failed to load, by list name, each
    /// with the source key of the rules that failed and how long it waits ([`Hold`]). Memory
    /// only: a restart tries again, because `[filter]` settings (what counts as usable) and the
    /// parser can have changed since.
    refused: Mutex<HashMap<String, (String, Hold)>>,
    refresh_now: Notify,
    /// REQ: FLT-004, CLU-005 (ADR-335) — lists to refresh now whatever their schedule says, until
    /// their refresh starts ([`Fetcher::refresh_soon`]).
    asked: Mutex<HashSet<String>>,
    /// When this fetcher was made (unix seconds): what it has attempted since isn't asked for.
    started: u64,
    /// REQ: FLT-004 (ADR-206) — a list's next refresh moved earlier (a recheck after a press):
    /// `run` works out when to wake again.
    rescheduled: Notify,
    /// REQ: FLT-004 (ADR-206) — the refreshes under way, by list name, each with the outcome it
    /// will send when it ends: another refresh of a list that is refreshing (the schedule's,
    /// `SIGUSR1`'s, or Refresh now) waits for that one instead of downloading the list again.
    flights: Mutex<HashMap<String, watch::Receiver<Option<Outcome>>>>,
}

/// Takes a list's refresh off [`Fetcher::flights`] when it ends, or when it is stopped half way
/// (its future dropped): a refresh that waited for it then gets [`FLIGHT_STOPPED`].
struct Landing<'a> {
    flights: &'a Mutex<HashMap<String, watch::Receiver<Option<Outcome>>>>,
    name: &'a str,
}

impl Drop for Landing<'_> {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.name);
    }
}

impl Fetcher {
    pub fn new(store: Store, client: Client, settings: FetchSettings) -> Self {
        Self {
            store,
            client,
            settings,
            metas: Mutex::new(HashMap::new()),
            refused: Mutex::new(HashMap::new()),
            refresh_now: Notify::new(),
            asked: Mutex::new(HashSet::new()),
            started: unix_now(),
            rescheduled: Notify::new(),
            flights: Mutex::new(HashMap::new()),
        }
    }

    /// REQ: OPS-004, FLT-004 (ADR-240) — updates the outbound proxy used by future downloads.
    pub fn set_proxy(&self, proxy: Option<Proxy>) {
        self.client.set_proxy(proxy);
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Current metadata for each list seen so far, sorted by name (metrics, API, CLI).
    pub fn status(&self) -> Vec<(String, ListMeta)> {
        let metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<_> = metas.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Makes `run` refresh every list now, regardless of schedule (`SIGUSR1`). One list is
    /// refreshed now with [`Fetcher::refresh_now`] (Refresh now, ADR-206).
    pub fn request_refresh(&self) {
        self.refresh_now.notify_one();
    }

    /// REQ: FLT-004, CLU-005 (ADR-335) — has `run` refresh `names` now, whatever their schedule
    /// says: the schedule's own refresh (retries, and recorded as any other), only earlier. One
    /// that is refreshing, or that this fetcher has attempted already, isn't asked again (two
    /// downloads in a row would count as the source serving the same content twice: ADR-147).
    pub fn refresh_soon(&self, names: &[String]) {
        {
            let flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            let wanted: Vec<String> = names
                .iter()
                .filter(|n| {
                    !flights.contains_key(*n)
                        && self.meta(n).last_attempt.is_none_or(|t| t < self.started)
                })
                .cloned()
                .collect();
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(wanted);
        }
        self.rescheduled.notify_one();
    }

    fn meta(&self, name: &str) -> ListMeta {
        let mut metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        metas
            .entry(name.to_owned())
            .or_insert_with(|| self.store.load_meta(name))
            .clone()
    }

    fn put_meta(&self, name: &str, meta: ListMeta) {
        if let Err(e) = self.store.save_meta(name, &meta) {
            warn!(list = name, "cannot save list metadata: {e}");
        }
        self.metas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), meta);
    }

    /// REQ: FLT-004 — remembers how long an inline list's rules (identified by `key`) wait after
    /// a failed attempt (`Some`), or forgets the list once it loads (`None`).
    fn note_inline_outcome(&self, spec: &ListSpec, key: &str, hold: Option<Hold>) {
        if !matches!(spec.source, ListSource::Inline(_)) {
            return;
        }
        let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        match hold {
            Some(hold) => {
                refused.insert(spec.name.clone(), (key.to_owned(), hold));
            }
            None => {
                refused.remove(&spec.name);
            }
        }
    }

    /// REQ: FLT-004 — when `spec`, an inline list this process already tried and failed to load,
    /// may be tried again (`u64::MAX`: only after a change); `None` if nothing here holds it.
    /// Rules that were refused give the same answer again, and `run` asks `due` straight after a
    /// round, so offering them as due would make it refresh them in a loop (a synced metadata
    /// write and a warning per pass, dozens a second): they wait for a change (their key, off
    /// and on, a restart). A failure the rules didn't cause (a full or read-only disk) can pass,
    /// so that one waits on the retry ladder instead ([`Hold::Until`]).
    fn hold_until(&self, spec: &ListSpec, meta: &ListMeta) -> Option<u64> {
        if !matches!(spec.source, ListSource::Inline(_)) {
            return None;
        }
        let key = spec.source.key();
        if meta.source != key {
            return None;
        }
        match self
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&spec.name)
        {
            Some((k, Hold::UntilChange)) if *k == key => Some(u64::MAX),
            Some((k, Hold::Until(at))) if *k == key => Some(*at),
            _ => None,
        }
    }

    fn spawn_refreshes(self: &Arc<Self>, specs: &[ListSpec]) -> JoinSet<(String, Outcome)> {
        let sem = Arc::new(Semaphore::new(self.settings.concurrency.max(1)));
        let mut set = JoinSet::new();
        // A disabled list is kept in the specs (its files stay) but never fetched.
        for spec in specs.iter().filter(|s| s.enabled).cloned() {
            let (this, sem) = (Arc::clone(self), Arc::clone(&sem));
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let outcome = this.refresh_one(&spec).await;
                (spec.name, outcome)
            });
        }
        set
    }

    /// Refreshes `specs` concurrently (at most `concurrency` at a time).
    pub async fn refresh(self: &Arc<Self>, specs: &[ListSpec]) -> Vec<(String, Outcome)> {
        let mut set = self.spawn_refreshes(specs);
        let mut out = Vec::with_capacity(specs.len());
        while let Some(res) = set.join_next().await {
            match res {
                Ok(r) => out.push(r),
                Err(e) => warn!("list fetch task failed: {e}"),
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Refreshes `specs` like [`Self::refresh`], bumping `changed` once stored content changed:
    /// at the end of the round, or `settle` after the first update if other lists are still
    /// downloading, so one unreachable source (retrying with backoff) doesn't hold back
    /// blocking from the lists that did arrive.
    async fn refresh_and_signal(
        self: &Arc<Self>,
        specs: &[ListSpec],
        changed: &watch::Sender<u64>,
    ) {
        let mut set = self.spawn_refreshes(specs);
        let mut pending: Option<tokio::time::Instant> = None;
        loop {
            let deadline = pending.map(|t| t + self.settings.settle);
            let settled = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                next = set.join_next() => match next {
                    None => break,
                    Some(Ok((_, Outcome::Updated))) => {
                        pending.get_or_insert_with(tokio::time::Instant::now);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => warn!("list fetch task failed: {e}"),
                },
                () = settled => {
                    debug!("lists updated; compiling without waiting for the rest of the round");
                    changed.send_modify(|g| *g += 1);
                    pending = None;
                }
            }
        }
        if pending.is_some() {
            changed.send_modify(|g| *g += 1);
        }
    }

    /// Fetches one list and records the result. Never removes a good stored copy. REQ: FLT-004
    /// (ADR-206) — a refresh of a list that is already refreshing waits for that refresh and
    /// returns its outcome: the list is downloaded once.
    pub async fn refresh_one(&self, spec: &ListSpec) -> Outcome {
        self.refresh_flight(spec, Trigger::Schedule).await
    }

    /// REQ: FLT-004 (ADR-206) — Refresh now: refreshes the one list `spec` at once, the way the
    /// schedule does (a conditional request; stored, and `Updated`, only when the content
    /// changed), with a single attempt. A success is recorded as a scheduled one is: it clears
    /// the list's error, its failure count and its retry backoff. A failure or a held download
    /// records only why (the list shows it at once): not a failure, not an attempt, so the
    /// failure count and the ladder are as they were, and pressing the button can never push the
    /// next automatic refresh or retry out. A failure on a list that was healthy brings the
    /// schedule's next refresh forward to [`PRESS_RECHECK_SECS`] from now, which counts if it
    /// fails and clears the error if it works; a held download's second look stays the next
    /// scheduled refresh, or another press. Other lists are left alone, and a disabled list is
    /// refreshed too (its stored copy is kept for when it's switched on). A refresh of the same
    /// list already under way is waited for instead of starting another. The caller tells the
    /// compiler about an `Updated`.
    pub async fn refresh_now(&self, spec: &ListSpec) -> Outcome {
        self.refresh_flight(spec, Trigger::Press).await
    }

    /// One refresh of `spec` at a time: the first leads (and records), the others wait for its
    /// outcome.
    async fn refresh_flight(&self, spec: &ListSpec, trigger: Trigger) -> Outcome {
        let lead = {
            let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(rx) = flights.get(&spec.name) {
                Err(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                flights.insert(spec.name.clone(), rx);
                Ok(tx)
            }
        };
        match lead {
            Ok(tx) => {
                let _landing = Landing {
                    flights: &self.flights,
                    name: &spec.name,
                };
                let outcome = self.fetch_and_record(spec, trigger).await;
                tx.send_replace(Some(outcome.clone()));
                outcome
            }
            Err(mut rx) => {
                let seen: Option<Outcome> = match rx.wait_for(Option::is_some).await {
                    Ok(o) => (*o).clone(),
                    Err(_) => None,
                };
                seen.unwrap_or_else(|| Outcome::Failed(FLIGHT_STOPPED.to_owned()))
            }
        }
    }

    /// REQ: FLT-004, API-002 (ADR-206) — Check now: `spec`'s source as a refresh would get it now
    /// (this fetcher's client, size limit and timeout; one attempt, without validators, so the
    /// whole body comes back), a file read, or the inline rules. Stores nothing and records
    /// nothing: the list's state is as it was.
    pub async fn read_now(&self, spec: &ListSpec) -> Result<Vec<u8>, String> {
        match self
            .read_source(spec, &Conditional::default(), Attempts::One)
            .await?
        {
            Response::Body { data, .. } => Ok(data),
            Response::NotModified => {
                Err("the server answered 304 to a request without validators".to_owned())
            }
        }
    }

    /// REQ: FLT-004 (ADR-206) — what a refresh would do with `data` now, by the checks a refresh
    /// makes against the stored copy: `Updated` (new content it would store, including a held
    /// download seen again), `Unchanged`, `Held` (why: ADR-147), or `Failed` (why it would be
    /// refused). Reads only; changes nothing. Blocking: it parses `data`.
    pub fn judge(&self, spec: &ListSpec, data: &[u8]) -> Outcome {
        let meta = self.meta(&spec.name);
        let same_source = is_copy_of_list(spec, &meta, &spec.source.key());
        let now = unix_now();
        // REQ: FLT-020 — as a refresh: a copy at `url` that was rolled back doesn't replace a
        // newer one that came from another address.
        if same_source
            && meta.served_by.is_some()
            && let Some((new, stored)) = older_than_stored(&meta, data, now)
            && !url_is_current(&meta, new, spec.refresh, now)
        {
            return if stored - new <= LAG_SECS {
                Outcome::Unchanged
            } else {
                Outcome::Held(older_at_url(new, stored))
            };
        }
        match judge_body(&meta, same_source, data, self.checks(spec)) {
            Ok(Judged::Unchanged) => Outcome::Unchanged,
            Ok(Judged::Held { why, .. }) => Outcome::Held(why),
            Ok(Judged::Store { .. }) => Outcome::Updated,
            Err(e) => Outcome::Failed(e),
        }
    }

    /// The source of `spec`: a download of its `url` (with `cond` and up to `attempts`), a file
    /// read, or the inline rules.
    async fn read_source(
        &self,
        spec: &ListSpec,
        cond: &Conditional,
        attempts: Attempts,
    ) -> Result<Response, String> {
        match &spec.source {
            ListSource::Url(url) => {
                let tries = 0..self.tries(attempts);
                self.download(&spec.name, url, cond, spec.max_bytes, tries)
                    .await
                    .map_err(|m| m.message)
            }
            ListSource::Path(path) => read_file(path, spec.max_bytes).await,
            ListSource::Inline(rules) => {
                let mut text = rules.join("\n");
                text.push('\n');
                Ok(Response::Body {
                    data: text.into_bytes(),
                    etag: None,
                    last_modified: None,
                })
            }
        }
    }

    /// How many requests `attempts` allows.
    fn tries(&self, attempts: Attempts) -> u32 {
        match attempts {
            Attempts::Configured => u32::from(self.settings.retries) + 1,
            Attempts::One => 1,
        }
    }

    /// Fetches one list and records the result (the body of [`Fetcher::refresh_one`] and
    /// [`Fetcher::refresh_now`]).
    async fn fetch_and_record(&self, spec: &ListSpec, trigger: Trigger) -> Outcome {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&spec.name);
        let key = spec.source.key();
        let mut meta = self.meta(&spec.name);
        let before = meta.clone();
        let same_source = meta.source == key && meta.has_content();
        let now = unix_now();
        meta.last_attempt = Some(now);

        let got = match &spec.source {
            ListSource::Url(url) => self.fetch_url(spec, url, &mut meta, trigger, now).await,
            ListSource::Path(_) | ListSource::Inline(_) => {
                self.fetch_local(spec, &mut meta, now).await
            }
        };
        let Got {
            outcome,
            storage_failed,
            kept,
        } = got;

        if trigger == Trigger::Press
            && self.record_press_miss(spec, before.clone(), &meta, &outcome)
        {
            return outcome;
        }

        record_outcome(
            spec,
            &key,
            same_source,
            now,
            &outcome,
            kept,
            &before,
            &mut meta,
        );
        // REQ: FLT-004 — an inline list that failed waits: for a change if its rules were
        // refused, on the retry ladder if only storing it failed.
        let hold = match &outcome {
            Outcome::Failed(_) if storage_failed => Some(Hold::Until(now.saturating_add(
                retry_after(meta.consecutive_failures, spec.refresh.as_secs()),
            ))),
            Outcome::Failed(_) => Some(Hold::UntilChange),
            _ => None,
        };
        self.put_meta(&spec.name, meta);
        self.note_inline_outcome(spec, &key, hold);
        outcome
    }

    /// A file or inline list: read it and take what passes the checks.
    async fn fetch_local(&self, spec: &ListSpec, meta: &mut ListMeta, now: u64) -> Got {
        let key = spec.source.key();
        let same_source = meta.source == key && meta.has_content();
        match self
            .read_source(spec, &Conditional::default(), Attempts::One)
            .await
        {
            Ok(Response::Body { data, .. }) => {
                match self.accept(spec, meta, same_source, data, now).await {
                    Ok(outcome) => {
                        if !matches!(outcome, Outcome::Held(_)) {
                            meta.source.clone_from(&key);
                            meta.etag = None;
                            meta.last_modified = None;
                        }
                        Got::done(outcome)
                    }
                    Err(e) => Got::rejected(e),
                }
            }
            Ok(Response::NotModified) => Got::failed("nothing was read".to_owned()),
            Err(e) => Got::failed(e),
        }
    }

    /// [`accept_body`] off the runtime: hashing, checking, and zstd-compressing a large list takes
    /// hundreds of ms, never on a worker, which also carries upstream answers (T2.7).
    async fn accept(
        &self,
        spec: &ListSpec,
        meta: &mut ListMeta,
        same_source: bool,
        data: Vec<u8>,
        now: u64,
    ) -> Result<Outcome, Rejected> {
        let (store, name, mut m) = (self.store.clone(), spec.name.clone(), meta.clone());
        let checks = self.checks(spec);
        let processed = tokio::task::spawn_blocking(move || {
            let r = accept_body(&store, &name, &mut m, same_source, &data, now, checks);
            (r, m)
        })
        .await;
        match processed {
            Ok((r, m)) => {
                *meta = m;
                r
            }
            Err(e) => Err(Rejected::Content(format!(
                "processing the list failed: {e}"
            ))),
        }
    }

    /// A URL list: its `url` first, always; then, if that didn't give a usable copy, each other
    /// address once (REQ: FLT-020, ADR-337).
    async fn fetch_url(
        &self,
        spec: &ListSpec,
        url: &str,
        meta: &mut ListMeta,
        trigger: Trigger,
        now: u64,
    ) -> Got {
        let others = &spec.addresses.fallbacks;
        let same = meta.is_copy_of(url);
        // What the list's error shows a Refresh now would take; set again below if it still does.
        let shown = meta.size_refused.take();
        if !is_copy_of_list(spec, meta, url) {
            meta.url_published = None;
        }
        // Validators belong to the address the stored copy came from.
        let cond = if same && meta.served_by.is_none() {
            Conditional {
                etag: meta.etag.clone(),
                last_modified: meta.last_modified.clone(),
            }
        } else {
            Conditional::default()
        };
        let all = match trigger {
            Trigger::Schedule => self.tries(Attempts::Configured),
            Trigger::Press => self.tries(Attempts::One),
        };
        // One request before the other addresses, when `url` didn't work last time or there is no
        // copy to keep blocking with; its usual retries otherwise.
        let first = if !others.is_empty() && (meta.served_by.is_some() || !meta.has_content()) {
            1
        } else {
            all
        };
        let answer = self
            .download(&spec.name, url, &cond, spec.max_bytes, 0..first)
            .await;
        let own = self
            .take_own(spec, url, meta, &cond, answer, trigger, now)
            .await;
        let own = match own {
            Ok(got) => return got,
            Err(own) => own,
        };
        if others.is_empty() && own.older.is_none() {
            return Got::failed(own.why);
        }
        let tried = match self
            .try_others(spec, url, meta, &own, trigger, shown, now)
            .await
        {
            Ok(got) => return got,
            Err(tried) => tried,
        };
        // A list with no copy yet: `url` gets the rest of its retries too.
        if !meta.has_content() && own.retryable && first < all {
            let answer = self
                .download(&spec.name, url, &cond, spec.max_bytes, first..all)
                .await;
            if let Ok(got) = self
                .take_own(spec, url, meta, &cond, answer, trigger, now)
                .await
            {
                return got;
            }
        }
        Got::failed(if tried.is_empty() {
            own.why
        } else {
            format!("{}; other addresses tried: {}", own.why, tried.join(", "))
        })
    }

    /// Each other address once, after `url` didn't give a usable copy (REQ: FLT-020). `shown`:
    /// the copy the list's error says a Refresh now takes. `Err`: nothing settled the refresh,
    /// and why each address didn't.
    #[allow(clippy::too_many_arguments)]
    async fn try_others(
        &self,
        spec: &ListSpec,
        url: &str,
        meta: &mut ListMeta,
        own: &Own,
        trigger: Trigger,
        shown: Option<SizeRefused>,
        now: u64,
    ) -> Result<Got, Vec<String>> {
        let mut tried = Vec::new();
        let mut kept = false;
        let mut sized = Vec::new();
        for f in &spec.addresses.fallbacks {
            // A press downloads every copy: it may take one.
            let cached = trigger == Trigger::Schedule;
            match self
                .try_other(spec, url, meta, f, &own.why, cached, now)
                .await
            {
                Tried::Got(got) => return Ok(got),
                Tried::Kept => kept = true,
                Tried::OtherSize(other) => sized.push(other),
                Tried::Missed(why) => tried.push(format!("{} ({why})", host_of(&f.url))),
            }
        }
        // REQ: FLT-020 — a press takes the copy the list's error names (give or take a day's
        // changes), never one it is the first to see, and none while another address has the list
        // nearly as new as the stored copy.
        if !kept
            && trigger == Trigger::Press
            && let Some(shown) = shown
            && let Some(i) = sized.iter().position(|o: &OtherSize| {
                o.url == shown.url && about_the_same(o.rules, shown.rules) && o.copy.is_some()
            })
            && let OtherSize {
                why,
                copy: Some(copy),
                ..
            } = sized.swap_remove(i)
        {
            warn!(
                list = %spec.name,
                host = host_of(&copy.from),
                "taking a mirror copy that the schedule would refuse: {why}"
            );
            return Ok(self
                .store_copy(spec, url, meta, *copy, &own.why, true, now)
                .await);
        }
        let refused = refusals(spec, meta, sized, kept, &mut tried);
        // REQ: FLT-020 — `url` answered, with a copy that doesn't replace the stored one: the list
        // is not failing when that is mirror lag, or another address has something as new.
        if let Some((new, stored)) = own.older {
            if !kept && stored - new > LAG_SECS {
                meta.primary_error = Some(own.why.clone());
                return Ok(Got::done(Outcome::Held(own.why.clone())));
            }
            info!(
                list = %spec.name,
                "keeping the stored copy of the list, which is newer: {}",
                own.why
            );
            url.clone_into(&mut meta.source);
            meta.primary_error = Some(own.why.clone());
            return Ok(Got {
                outcome: Outcome::Unchanged,
                storage_failed: false,
                kept: true,
            });
        }
        // REQ: FLT-020, FLT-004 — `url` failed. Keeping the stored copy doesn't make that less of a
        // failure: it counts, and alerts.
        if kept {
            let mut why = format!(
                "{}; the stored copy is newer than what another address serves, and stays in use",
                own.why
            );
            if !tried.is_empty() {
                why = format!("{why}; other addresses tried: {}", tried.join(", "));
            }
            return Ok(Got::failed(why));
        }
        // Only here does the list's error list what each address had.
        meta.size_refused = refused;
        Err(tried)
    }

    /// What `url`'s answer makes of the list; `Err`: the other addresses are to be tried.
    #[allow(clippy::too_many_arguments)]
    async fn take_own(
        &self,
        spec: &ListSpec,
        url: &str,
        meta: &mut ListMeta,
        cond: &Conditional,
        answer: Result<Response, Missed>,
        trigger: Trigger,
        now: u64,
    ) -> Result<Got, Own> {
        let same = meta.is_copy_of(url);
        let same_list = is_copy_of_list(spec, meta, url);
        let others = !spec.addresses.fallbacks.is_empty();
        let why = match answer {
            Ok(Response::NotModified) if same && !cond.is_empty() => {
                url.clone_into(&mut meta.source);
                meta.content_url = Some(url.to_owned());
                came_from_url(meta);
                return Ok(Got::done(Outcome::Unchanged));
            }
            Ok(Response::NotModified) => "server answered 304 but no copy is stored".to_owned(),
            Ok(Response::Body {
                data,
                etag,
                last_modified,
            }) => {
                // REQ: FLT-020 — a `url` that is back doesn't roll the list back by itself: while
                // the stored copy came from another address, one here that was rolled back waits
                // for a Refresh now. What `url` is now wins, whatever date the other claimed.
                let published = publication(&data, now);
                if same_list && meta.served_by.is_some() && trigger == Trigger::Schedule {
                    self.fill_in(spec, meta, now).await;
                    if let Some((new, stored)) = older_than_stored(meta, &data, now)
                        && !url_is_current(meta, new, spec.refresh, now)
                    {
                        meta.url_published = meta.url_published.max(Some(new));
                        return Err(Own {
                            why: older_at_url(new, stored),
                            older: Some((new, stored)),
                            retryable: false,
                        });
                    }
                }
                meta.url_published = meta.url_published.max(published);
                match self.accept(spec, meta, same_list, data, now).await {
                    Ok(outcome) => {
                        // A held body keeps the stored copy's validators, so the next conditional
                        // GET fetches it again rather than answering 304.
                        if !matches!(outcome, Outcome::Held(_)) {
                            url.clone_into(&mut meta.source);
                            meta.content_url = Some(url.to_owned());
                            meta.etag = etag;
                            meta.last_modified = last_modified;
                            came_from_url(meta);
                        }
                        return Ok(Got::done(outcome));
                    }
                    Err(Rejected::Storage(e)) => return Ok(Got::rejected(Rejected::Storage(e))),
                    Err(Rejected::Content(e)) => e,
                }
            }
            Err(m) => {
                if !m.switch || !others {
                    return Ok(Got::failed(m.message));
                }
                return Err(Own {
                    why: m.message,
                    older: None,
                    retryable: m.retryable,
                });
            }
        };
        if others {
            Err(Own {
                why,
                older: None,
                retryable: false,
            })
        } else {
            Ok(Got::failed(why))
        }
    }

    /// One request to another address than `url`, and what its answer makes of the list.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // one answer after the other
    async fn try_other(
        &self,
        spec: &ListSpec,
        url: &str,
        meta: &mut ListMeta,
        f: &Fallback,
        own_error: &str,
        cached: bool,
        now: u64,
    ) -> Tried {
        // Validators are per address; the comparisons are per list, whatever its address.
        let same = meta.is_copy_of(url);
        let same_list = is_copy_of_list(spec, meta, url);
        let supplied = same && meta.served_by.as_deref() == Some(f.url.as_str());
        self.fill_in(spec, meta, now).await;
        // REQ: FLT-020 — what was made of this address's copy last time, while it still applies.
        let against = same_list.then(|| self.judged_against(meta, f.built_in));
        let Question {
            seen,
            about_seen,
            cond,
        } = question(meta, f, against.as_deref(), supplied, cached);
        let answer = self
            .download(&spec.name, &f.url, &cond, spec.max_bytes, 0..1)
            .await;
        let (data, etag, last_modified) = match answer {
            Ok(Response::NotModified) if !cond.is_empty() => {
                let Some(seen) = seen.filter(|_| about_seen) else {
                    came_from_other(meta, url, &f.url, own_error, now);
                    return Tried::Got(Got::done(Outcome::Unchanged));
                };
                let verdict = seen.verdict.clone();
                meta.passed_over.push(seen);
                return as_before(&f.url, verdict);
            }
            Ok(Response::NotModified) => {
                return Tried::Missed("304 to a request without validators".to_owned());
            }
            Ok(Response::Body {
                data,
                etag,
                last_modified,
            }) => (data, etag, last_modified),
            Err(m) => {
                meta.passed_over.extend(seen);
                return Tried::Missed(m.message);
            }
        };
        if same_list && meta.served_by.is_none() {
            // The stored copy is `url`'s: its date is what `url` last served.
            meta.url_published = meta.url_published.max(meta.published);
        }
        let (m, built_in) = (meta.clone(), f.built_in);
        let (invalid, shrink) = (
            self.settings.max_invalid_percent,
            self.settings.max_shrink_percent,
        );
        let judged = tokio::task::spawn_blocking(move || {
            let verdict = judge_copy(&m, same_list, &data, built_in, invalid, shrink, now);
            (verdict, data)
        })
        .await;
        let Ok((verdict, data)) = judged else {
            return Tried::Missed("processing the list failed".to_owned());
        };
        let copy = |facts| OtherCopy {
            from: f.url.clone(),
            data,
            facts,
            etag: etag.clone(),
            last_modified: last_modified.clone(),
        };
        // Remembered for the next refresh, when it can be asked about.
        let mut entry = PassedOver {
            url: f.url.clone(),
            etag: etag.clone(),
            last_modified: last_modified.clone(),
            against: String::new(),
            verdict: Verdict::Behind,
        };
        let pass_over = |meta: &mut ListMeta, verdict| {
            if let Some(against) = against
                && (entry.etag.is_some() || entry.last_modified.is_some())
            {
                entry.against = against;
                entry.verdict = verdict;
                meta.passed_over.push(entry);
            }
        };
        match verdict {
            mirror::Copy::Same => {
                came_from_other(meta, url, &f.url, own_error, now);
                meta.mirror_etag = etag;
                meta.mirror_last_modified = last_modified;
                Tried::Got(Got::done(Outcome::Unchanged))
            }
            mirror::Copy::KeepStored => {
                pass_over(meta, Verdict::Behind);
                Tried::Kept
            }
            mirror::Copy::Take(facts) => Tried::Got(
                self.store_copy(spec, url, meta, copy(facts), own_error, false, now)
                    .await,
            ),
            mirror::Copy::OtherSize(facts, why) => {
                let rules = facts.rules;
                let verdict = Verdict::OtherSize {
                    rules,
                    why: why.clone(),
                };
                pass_over(meta, verdict);
                Tried::OtherSize(OtherSize {
                    url: f.url.clone(),
                    rules,
                    why,
                    copy: Some(Box::new(copy(facts))),
                })
            }
            mirror::Copy::Refused(why) => {
                warn!(list = %spec.name, host = host_of(&f.url), "mirror copy refused: {why}");
                pass_over(meta, Verdict::Refused { why: why.clone() });
                Tried::Missed(why)
            }
        }
    }

    /// REQ: FLT-020 — what a copy from another address is judged against: a verdict holds while
    /// this is the same.
    fn judged_against(&self, meta: &ListMeta, built_in: bool) -> String {
        format!(
            "{} {} {} {} {} {built_in}",
            env!("CARGO_PKG_VERSION"),
            meta.content_hash.as_deref().unwrap_or(""),
            meta.base_rules.or(meta.rules).unwrap_or_default(),
            self.settings.max_shrink_percent,
            self.settings.max_invalid_percent,
        )
    }

    /// Stores a copy from another address than `url`. `accepted`: a Refresh now took it although
    /// its size is far from the copies before.
    #[allow(clippy::too_many_arguments)]
    async fn store_copy(
        &self,
        spec: &ListSpec,
        url: &str,
        meta: &mut ListMeta,
        copy: OtherCopy,
        own_error: &str,
        accepted: bool,
        now: u64,
    ) -> Got {
        let same_list = is_copy_of_list(spec, meta, url);
        let OtherCopy {
            from,
            data,
            facts,
            etag,
            last_modified,
        } = copy;
        let (store, name) = (self.store.clone(), spec.name.clone());
        let bytes = data.len() as u64;
        let saved = tokio::task::spawn_blocking(move || store.save_source(&name, &data)).await;
        match saved {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Got::rejected(Rejected::Storage(format!("cannot store source: {e}")));
            }
            Err(e) => {
                return Got::rejected(Rejected::Storage(format!("cannot store source: {e}")));
            }
        }
        let base = if same_list && !accepted {
            meta.base_rules.or(meta.rules)
        } else {
            None
        };
        meta.base_rules = Some(base.unwrap_or(facts.rules));
        meta.content_hash = Some(facts.hash);
        meta.bytes = bytes;
        meta.lines = facts.lines;
        meta.rules = Some(facts.rules);
        meta.published = facts.published;
        meta.last_changed = Some(now);
        came_from_other(meta, url, &from, own_error, now);
        meta.mirror_etag = etag;
        meta.mirror_last_modified = last_modified;
        Got::done(Outcome::Updated)
    }

    /// REQ: FLT-020 — the rule count and publication date of a copy stored by a version that didn't
    /// record them, read from the stored file.
    async fn fill_in(&self, spec: &ListSpec, meta: &mut ListMeta, now: u64) {
        if !meta.has_content() || meta.rules.is_some() {
            return;
        }
        let (store, name) = (self.store.clone(), spec.name.clone());
        let read = tokio::task::spawn_blocking(move || {
            let data = store.read_source(&name).ok()?;
            let rules = mirror::inspect(&data, 100).ok()?.rules;
            Some((rules, publication(&data, now)))
        })
        .await;
        if let Ok(Some((rules, published))) = read {
            meta.rules = Some(rules);
            meta.published = published;
        }
    }

    /// REQ: FLT-004 (ADR-206) — a press that didn't make the list current (`outcome` failed or
    /// held) records why and nothing else: `before` (the list's state before the press) stays,
    /// not the attempt, not a failure, not a new source or its validators, so the retry ladder is
    /// as it was. A held download keeps its hash (from `after`), for the second look, schedules
    /// nothing, and drops a recheck an earlier failed press set, so the second look stays the
    /// next scheduled refresh or another press. After a failure, a list the schedule found
    /// healthy and that isn't held gets a refresh of the schedule's own within
    /// [`PRESS_RECHECK_SECS`], so the press's error doesn't outlive the fault by a whole refresh
    /// interval: it counts if it fails and clears the error if it works; only ever earlier than
    /// the schedule. A failing list keeps its ladder, and a held one its second look. Returns
    /// false (nothing recorded) for a press that worked, which is recorded as any refresh is.
    fn record_press_miss(
        &self,
        spec: &ListSpec,
        before: ListMeta,
        after: &ListMeta,
        outcome: &Outcome,
    ) -> bool {
        let (Outcome::Failed(why) | Outcome::Held(why)) = outcome else {
            return false;
        };
        let held = matches!(outcome, Outcome::Held(_));
        // A hold protects against a source that shrank: its second look stays deliberate (the
        // next scheduled refresh, or another press), so only a failure on a list that isn't
        // held (by the schedule or an earlier press) gets the recheck.
        let recheck = !held
            && before.consecutive_failures == 0
            && before.has_content()
            && before.held_hash.is_none();
        let mut kept = before;
        // REQ: FLT-020 — the error shows this press's refusal, so the next press may take it.
        kept.size_refused.clone_from(&after.size_refused);
        kept.passed_over.clone_from(&after.passed_over);
        if held {
            kept.held_hash.clone_from(&after.held_hash);
            // An earlier failed press's recheck goes too: the source answered, so there is no
            // fault left for it to clear, and it would bring the second look forward.
            kept.recheck_at = None;
        }
        if recheck {
            let at = unix_now().saturating_add(PRESS_RECHECK_SECS);
            kept.recheck_at = Some(kept.recheck_at.map_or(at, |t| t.min(at)));
        }
        warn!(
            list = %spec.name,
            "list refresh on request {}: {why}",
            if held { "held" } else { "failed" }
        );
        kept.last_error = Some(why.clone());
        self.put_meta(&spec.name, kept);
        if recheck {
            // The loop may be asleep until a later refresh: it works the schedule out again.
            self.rescheduled.notify_one();
        }
        true
    }

    /// The checks a download of `spec` must pass.
    fn checks(&self, spec: &ListSpec) -> Checks {
        Checks {
            max_invalid_percent: self.settings.max_invalid_percent,
            require_rules: !spec.addresses.fallbacks.is_empty(),
            // A file or inline list shrinks because someone edited it.
            max_shrink_percent: if matches!(spec.source, ListSource::Url(_)) {
                self.settings.max_shrink_percent
            } else {
                100
            },
        }
    }

    /// One address's download: the requests numbered in `tries` (each after the first of all with
    /// backoff), ending early at a failure that asking again can't change.
    async fn download(
        &self,
        name: &str,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
        tries: std::ops::Range<u32>,
    ) -> Result<Response, Missed> {
        let mut last = Missed::default();
        for attempt in tries {
            if attempt > 0 {
                let delay = backoff(self.settings.backoff, attempt);
                debug!(
                    list = name,
                    attempt,
                    ?delay,
                    "retrying list download: {}",
                    last.message
                );
                tokio::time::sleep(delay).await;
            }
            match tokio::time::timeout(self.settings.timeout, self.client.get(url, cond, max_bytes))
                .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(HttpError {
                    message,
                    retryable,
                    failed,
                })) => {
                    last = Missed {
                        message,
                        retryable,
                        switch: may_try_another(failed),
                    };
                    if !retryable {
                        break;
                    }
                }
                Err(_) => {
                    last = Missed {
                        message: format!("timed out after {:?}", self.settings.timeout),
                        retryable: true,
                        switch: true,
                    };
                }
            }
        }
        Err(last)
    }

    /// Lists due for a refresh at `now` (unix seconds), and how long until the next one is.
    pub fn due(&self, specs: &[ListSpec], now: u64) -> (Vec<ListSpec>, Option<Duration>) {
        let mut due = Vec::new();
        let mut next: Option<u64> = None;
        for spec in specs {
            if !spec.enabled {
                // Switching a list off forgets that its rules were refused, so switching it
                // on again is a retry.
                self.refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&spec.name);
                continue;
            }
            let meta = self.meta(&spec.name);
            let asked = self
                .asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&spec.name);
            let at = if asked {
                0
            } else {
                self.hold_until(spec, &meta)
                    .unwrap_or_else(|| next_attempt(spec, &meta))
            };
            if at <= now {
                due.push(spec.clone());
            } else {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
        }
        (due, next.map(|n| Duration::from_secs(n - now)))
    }

    /// Keeps `specs` fresh until `specs` is closed. Bumps `changed` whenever stored content
    /// changes (new list, new content, list removed), so the compiler can rebuild.
    pub async fn run(
        self: Arc<Self>,
        mut specs: watch::Receiver<Arc<Vec<ListSpec>>>,
        changed: watch::Sender<u64>,
    ) {
        let mut pruned_for: Option<Arc<Vec<ListSpec>>> = None;
        loop {
            let list = Arc::clone(&specs.borrow_and_update());
            if pruned_for.as_ref().is_none_or(|p| !Arc::ptr_eq(p, &list)) {
                if self.prune(&list) {
                    changed.send_modify(|g| *g += 1);
                }
                match &pruned_for {
                    None => self.say_mirrored(&list),
                    Some(old) => self.ask_where_an_address_was_added(old, &list),
                }
                pruned_for = Some(Arc::clone(&list));
            }

            let (due, next) = self.due(&list, unix_now());
            if !due.is_empty() {
                self.refresh_and_signal(&due, &changed).await;
                continue;
            }
            // Wake at the next due time (re-checked at least hourly, in case the clock jumped).
            let wait = next
                .unwrap_or(Duration::from_secs(3600))
                .min(Duration::from_secs(3600));
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.refresh_now.notified() => self.refresh_and_signal(&list, &changed).await,
                () = self.rescheduled.notified() => {}
                r = specs.changed() => if r.is_err() { return },
            }
        }
    }

    /// REQ: FLT-020 — at start, one line for each list whose stored copy came from a mirror.
    fn say_mirrored(&self, specs: &[ListSpec]) {
        for spec in specs.iter().filter(|s| s.enabled) {
            if let Some(s) = served(spec, &self.meta(&spec.name))
                && s.origin == Origin::Mirror
            {
                info!(
                    list = %spec.name,
                    from = s.origin.label(),
                    host = host_of(&s.address),
                    "the stored copy of the list came from a mirror"
                );
            }
        }
    }

    /// REQ: FLT-020 — a list that is failing, or has no copy, and got another address to try is
    /// refreshed now instead of at its next retry.
    fn ask_where_an_address_was_added(&self, old: &[ListSpec], new: &[ListSpec]) {
        for spec in new.iter().filter(|s| s.enabled) {
            let added = old.iter().find(|o| o.name == spec.name).is_some_and(|o| {
                spec.addresses
                    .fallbacks
                    .iter()
                    .any(|f| !o.addresses.fallbacks.contains(f))
            });
            if !added {
                continue;
            }
            let meta = self.meta(&spec.name);
            if meta.consecutive_failures > 0 || !meta.has_content() || meta.last_error.is_some() {
                self.asked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(spec.name.clone());
            }
        }
    }

    /// Drops stored files and metadata for lists no longer configured (disabled lists keep
    /// theirs, so re-enabling one doesn't need a download). Returns true if anything went.
    fn prune(&self, specs: &[ListSpec]) -> bool {
        let keep: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        let removed = self.store.prune(&keep);
        let mut metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        metas.retain(|name, _| keep.contains(&name.as_str()));
        drop(metas);
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, _| keep.contains(&name.as_str()));
        for name in &removed {
            info!(list = %name, "removed stored list (no longer configured)");
        }
        !removed.is_empty()
    }
}

/// What fetching a list came to.
struct Got {
    outcome: Outcome,
    /// The content was fine but could not be stored (see `Hold`).
    storage_failed: bool,
    /// REQ: FLT-020 — the stored copy stayed because what answered is older: the list is not
    /// failing, and its content wasn't served again (`last_success` stays).
    kept: bool,
}

impl Got {
    fn done(outcome: Outcome) -> Self {
        Self {
            outcome,
            storage_failed: false,
            kept: false,
        }
    }

    fn failed(why: String) -> Self {
        Self::done(Outcome::Failed(why))
    }

    fn rejected(why: Rejected) -> Self {
        match why {
            Rejected::Content(e) => Self::failed(e),
            Rejected::Storage(e) => Self {
                storage_failed: true,
                ..Self::failed(e)
            },
        }
    }
}

/// One download that didn't bring a body.
#[derive(Default)]
struct Missed {
    message: String,
    retryable: bool,
    /// REQ: FLT-020 — whether another address could do better.
    switch: bool,
}

/// REQ: FLT-020 — not for a body over the size limit (every address has the same list), and not
/// for a proxy that can't be reached or refuses this node (every address goes through it). A proxy
/// that fails for one server (no tunnel, no answer in time, a status other than 407) may not for
/// another.
fn may_try_another(failed: FailedAt) -> bool {
    !matches!(
        failed,
        FailedAt::TooLarge
            | FailedAt::Proxy(
                ProxyFailure::Unreachable
                    | ProxyFailure::Unexpected
                    | ProxyFailure::Credentials
                    | ProxyFailure::Status(407)
            )
    )
}

/// Why `url` didn't settle a refresh, when the other addresses are to be tried.
struct Own {
    why: String,
    /// It answered with a copy older than the stored one: `(its date, the stored one's)`.
    older: Option<(u64, u64)>,
    retryable: bool,
}

/// A copy from another address, ready to store.
struct OtherCopy {
    from: String,
    data: Vec<u8>,
    facts: mirror::Facts,
    etag: Option<String>,
    last_modified: Option<String>,
}

/// What one other address came to.
enum Tried {
    /// It settles the refresh.
    Got(Got),
    /// An older copy than the stored one, by no more than mirror lag.
    Kept,
    OtherSize(OtherSize),
    Missed(String),
}

/// What another address is asked: whether the copy passed over last time is still what it has,
/// if that verdict still applies, else whether the copy it supplied is.
struct Question {
    /// The passed over copy whose verdict applies, taken out of the metadata.
    seen: Option<PassedOver>,
    /// `cond` are its validators: an unchanged answer means that copy.
    about_seen: bool,
    cond: Conditional,
}

/// REQ: FLT-020. `against`: what a verdict has to have been made against to apply; `supplied`:
/// the stored copy came from this address; `cached`: not a press, which downloads every copy.
fn question(
    meta: &mut ListMeta,
    f: &Fallback,
    against: Option<&str>,
    supplied: bool,
    cached: bool,
) -> Question {
    let seen = meta
        .passed_over
        .iter()
        .position(|p| p.url == f.url)
        .map(|i| meta.passed_over.remove(i))
        .filter(|p| against == Some(p.against.as_str()));
    let about = seen.as_ref().filter(|_| cached);
    let cond = match about {
        Some(p) => Conditional {
            etag: p.etag.clone(),
            last_modified: p.last_modified.clone(),
        },
        None if supplied => Conditional {
            etag: meta.mirror_etag.clone(),
            last_modified: meta.mirror_last_modified.clone(),
        },
        None => Conditional::default(),
    };
    Question {
        about_seen: about.is_some(),
        seen,
        cond,
    }
}

/// What a passed over copy that hasn't changed still is.
fn as_before(url: &str, verdict: Verdict) -> Tried {
    match verdict {
        Verdict::Behind => Tried::Kept,
        Verdict::OtherSize { rules, why } => Tried::OtherSize(OtherSize {
            url: url.to_owned(),
            rules,
            why,
            copy: None,
        }),
        Verdict::Refused { why } => Tried::Missed(why),
    }
}

/// A copy refused for its size. `copy`: absent when the address said it hasn't changed.
struct OtherSize {
    url: String,
    rules: u64,
    why: String,
    copy: Option<Box<OtherCopy>>,
}

/// REQ: FLT-020 — adds the copies refused for their size to `tried`, and returns the one the text
/// says a Refresh now takes: the nearest in size to what the list had. None while another address
/// has the list nearly as new as the stored copy (`kept`): a press wouldn't take it then, and the
/// text says what does.
fn refusals(
    spec: &ListSpec,
    meta: &ListMeta,
    sized: Vec<OtherSize>,
    kept: bool,
    tried: &mut Vec<String>,
) -> Option<SizeRefused> {
    let had = meta.base_rules.or(meta.rules).unwrap_or_default().max(1);
    // How many times larger or smaller.
    let far = |rules: u64| {
        let (a, b) = (u128::from(rules.max(1)), u128::from(had));
        a.max(b) * 1_000_000 / a.min(b)
    };
    let nearest = (0..sized.len()).min_by_key(|&i| far(sized[i].rules));
    let mut promised = None;
    for (i, other) in sized.into_iter().enumerate() {
        let host = host_of(&other.url).to_owned();
        let mut why = other.why;
        if Some(i) == nearest {
            if kept {
                why = format!(
                    "{why}; Refresh now doesn't take it while another address has a copy nearly as new as yours: to use it, set the list's url to its address at {host}"
                );
            } else {
                why = format!("{why}; Refresh now takes it");
                promised = Some(SizeRefused {
                    url: other.url,
                    rules: other.rules,
                });
            }
        }
        warn!(list = %spec.name, host = host.as_str(), "mirror copy refused: {why}");
        tried.push(format!("{host} ({why})"));
    }
    promised
}

/// REQ: FLT-020 — whether the stored content is this list's: from its `url`, or from another
/// address the table knows the same list at (a `url` changed between the two).
fn is_copy_of_list(spec: &ListSpec, meta: &ListMeta, url: &str) -> bool {
    meta.is_copy_of(url)
        || meta.has_content()
            && spec
                .addresses
                .same_list(meta.content_url.as_deref().unwrap_or(&meta.source))
}

/// REQ: FLT-020 — whether `url`'s copy, published `new` and older than the stored one from another
/// address, is `url` as it is now and not one it was rolled back to. Never one older than `url`
/// served before. One newer than that means `url` is publishing. The same one counts after a
/// short absence (48 hours, or two refresh intervals), not after a long one.
fn url_is_current(meta: &ListMeta, new: u64, refresh: Duration, now: u64) -> bool {
    let away = now.saturating_sub(meta.mirror_since.unwrap_or(now));
    let briefly = away <= LAG_SECS.max(refresh.as_secs().saturating_mul(2));
    match meta.url_published {
        Some(before) => new > before || new == before && briefly,
        None => briefly,
    }
}

/// Rule counts within a tenth of each other: the same copy, a day's changes apart.
fn about_the_same(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= a.max(b) / 10
}

/// The stored copy came from `url` itself.
fn came_from_url(meta: &mut ListMeta) {
    meta.base_rules = None;
    meta.passed_over.clear();
    meta.served_by = None;
    meta.mirror_etag = None;
    meta.mirror_last_modified = None;
    meta.mirror_since = None;
    meta.primary_error = None;
}

/// The stored copy of the list at `url` came from `from`.
fn came_from_other(meta: &mut ListMeta, url: &str, from: &str, own_error: &str, now: u64) {
    if meta.served_by.as_deref() != Some(from) {
        meta.mirror_etag = None;
        meta.mirror_last_modified = None;
    }
    url.clone_into(&mut meta.source);
    meta.content_url = Some(url.to_owned());
    meta.etag = None;
    meta.last_modified = None;
    meta.served_by = Some(from.to_owned());
    meta.mirror_since.get_or_insert(now);
    meta.primary_error = Some(own_error.to_owned());
}

/// `(new, stored)` publication dates, when `data` is another content than the stored copy and says
/// it is older.
fn older_than_stored(meta: &ListMeta, data: &[u8], now: u64) -> Option<(u64, u64)> {
    let stored = meta.published?;
    let new = publication(data, now)?;
    (new < stored && meta.content_hash.as_deref() != Some(content_hash(data).as_str()))
        .then_some((new, stored))
}

fn older_at_url(new: u64, stored: u64) -> String {
    format!(
        "its own address serves an older copy (published {}, stored {}); Refresh now takes the older one",
        mirror::utc(new),
        mirror::utc(stored)
    )
}

/// Updates `meta` for the result of refreshing `spec` (whose source key is `key`; `same_source`:
/// a stored copy of that source existed; `before`: the state before; `kept`: see [`Got`]) and logs
/// it.
#[allow(clippy::too_many_arguments)]
fn record_outcome(
    spec: &ListSpec,
    key: &str,
    same_source: bool,
    now: u64,
    outcome: &Outcome,
    kept: bool,
    before: &ListMeta,
    meta: &mut ListMeta,
) {
    // REQ: FLT-004 (ADR-206) — this is the refresh a recheck waited for (or a later one).
    meta.recheck_at = None;
    if !same_source && matches!(outcome, Outcome::Failed(_) | Outcome::Held(_)) {
        // The stored content stays the old source's.
        if meta.content_url.is_none() && meta.has_content() && meta.source.starts_with("http") {
            meta.content_url = Some(meta.source.clone());
        }
        // Schedule retries for the new source with backoff (a stale `source` would make it due
        // again immediately). Its validators don't apply to the previous content, which keeps
        // serving until a download succeeds.
        key.clone_into(&mut meta.source);
        meta.etag = None;
        meta.last_modified = None;
    }
    match outcome {
        Outcome::Updated | Outcome::Unchanged => {
            if !kept {
                meta.last_success = Some(now);
            }
            meta.last_error = None;
            meta.consecutive_failures = 0;
            meta.held_hash = None;
            meta.size_refused = None;
            say_success(spec, outcome, before, meta);
        }
        Outcome::Failed(e) => {
            meta.last_error = Some(e.clone());
            meta.consecutive_failures = meta.consecutive_failures.saturating_add(1);
            let kept = if meta.has_content() {
                "keeping the previous copy"
            } else {
                "no copy available yet"
            };
            warn!(list = %spec.name, "list refresh failed ({kept}): {e}");
        }
        // Not a failure: no early retry, and the list's status says why it waits.
        Outcome::Held(why) => {
            meta.last_error = Some(why.clone());
            warn!(list = %spec.name, "list update held: {why}");
        }
    }
}

/// REQ: FLT-020 — the log of a refresh that left the list current: which address the copy came
/// from, for a list that has more than one, and a warning when it stops being `url`.
fn say_success(spec: &ListSpec, outcome: &Outcome, before: &ListMeta, meta: &ListMeta) {
    let name = spec.name.as_str();
    let Some(s) = served(spec, meta) else {
        if *outcome == Outcome::Updated {
            info!(
                list = name,
                bytes = meta.bytes,
                lines = meta.lines,
                "list updated"
            );
        } else {
            debug!(list = name, "list unchanged");
        }
        return;
    };
    let (from, host) = (s.origin.label(), host_of(&s.address));
    let what = match s.origin {
        Origin::Mirror => "a mirror",
        Origin::Primary => "its primary address",
    };
    if s.fallback && before.served_by.is_none() {
        warn!(
            list = name,
            from,
            host,
            "list is using {what}: its own address failed: {}",
            s.address_error.as_deref().unwrap_or("no reason recorded")
        );
    } else if !s.fallback && before.served_by.is_some() {
        info!(list = name, from, host, "list is back on its own address");
    }
    if *outcome == Outcome::Updated {
        info!(
            list = name,
            from,
            host,
            bytes = meta.bytes,
            lines = meta.lines,
            "list updated"
        );
    } else if s.fallback {
        info!(list = name, from, host, "list unchanged at {what}");
    } else {
        debug!(list = name, from, host, "list unchanged");
    }
}

/// The `[filter]` checks a downloaded body must pass.
#[derive(Debug, Clone, Copy)]
struct Checks {
    require_rules: bool,
    max_invalid_percent: u8,
    max_shrink_percent: u8,
}

/// What the checks of a refresh make of a body, against the stored copy ([`judge_body`]).
enum Judged {
    /// The stored copy has this content.
    Unchanged,
    /// REQ: FLT-004 (ADR-147) — it shrank too much: held for a second look, with why.
    Held { hash: String, why: String },
    /// New content to store; `second_look`: the download held before, served again.
    Store {
        hash: String,
        lines: u64,
        rules: u64,
        second_look: bool,
    },
}

/// The checks a downloaded body must pass, and what a refresh does with it, against `meta` (the
/// stored copy's; `same_source`: it came from the same source). Reads only: Check now asks it
/// too ([`Fetcher::judge`]). `Err` is why the content is refused. Blocking (it parses `data`).
fn judge_body(
    meta: &ListMeta,
    same_source: bool,
    data: &[u8],
    checks: Checks,
) -> Result<Judged, String> {
    sanity_check(data)?;
    let rules = mirror::inspect(data, checks.max_invalid_percent)?.rules;
    if checks.require_rules && rules == 0 {
        return Err("it has no rules".to_owned());
    }
    let hash = content_hash(data);
    if same_source && meta.content_hash.as_deref() == Some(hash.as_str()) {
        return Ok(Judged::Unchanged);
    }
    let lines = count_lines(data);
    let second_look = meta.held_hash.as_deref() == Some(hash.as_str());
    // REQ: FLT-004 (ADR-147) — a list that suddenly lost most of its lines (a truncated
    // mirror, a source mid-rewrite) waits for the source to serve the same content again.
    if same_source && shrank_too_much(meta.lines, lines, checks.max_shrink_percent) && !second_look
    {
        let why = shrink_message(meta.lines, lines, checks.max_shrink_percent);
        return Ok(Judged::Held { hash, why });
    }
    Ok(Judged::Store {
        hash,
        lines,
        rules,
        second_look,
    })
}

/// REQ: FLT-004 (ADR-147, ADR-206) — why a download that shrank is held, and what takes it at
/// once: a manual refresh of the list, while the source still serves the same content.
fn shrink_message(from: u64, to: u64, max_shrink_percent: u8) -> String {
    format!(
        "it shrank from {from} to {to} lines, more than [filter] max_shrink_percent \
         ({max_shrink_percent} %) allows; the previous copy stays in use until a later refresh \
         brings the same content (Refresh now on the Lists page, or SIGUSR1, takes it at once \
         while the source still serves it)"
    )
}

/// Checks a downloaded body and stores it if it differs from the stored copy. Updates the
/// content fields of `meta`; the caller sets source and validators on success. Blocking.
fn accept_body(
    store: &Store,
    name: &str,
    meta: &mut ListMeta,
    same_source: bool,
    data: &[u8],
    now: u64,
    checks: Checks,
) -> Result<Outcome, Rejected> {
    let (hash, lines, rules) =
        match judge_body(meta, same_source, data, checks).map_err(Rejected::Content)? {
            Judged::Unchanged => return Ok(Outcome::Unchanged),
            Judged::Held { hash, why } => {
                meta.held_hash = Some(hash);
                return Ok(Outcome::Held(why));
            }
            Judged::Store {
                hash,
                lines,
                rules,
                second_look,
            } => {
                if second_look {
                    info!(
                        list = name,
                        from = meta.lines,
                        to = lines,
                        "list shrank; the source served the same content again, so it's accepted"
                    );
                }
                (hash, lines, rules)
            }
        };
    store
        .save_source(name, data)
        .map_err(|e| Rejected::Storage(format!("cannot store source: {e}")))?;
    meta.content_hash = Some(hash);
    meta.bytes = data.len() as u64;
    meta.lines = lines;
    meta.rules = Some(rules);
    meta.published = publication(data, now);
    meta.last_changed = Some(now);
    Ok(Outcome::Updated)
}

/// When a list should next be refreshed (unix seconds): when its schedule says, or a recheck
/// after a press if that comes first (REQ: FLT-004, ADR-206: never later).
fn next_attempt(spec: &ListSpec, meta: &ListMeta) -> u64 {
    let at = scheduled_attempt(spec, meta);
    meta.recheck_at.map_or(at, |t| at.min(t))
}

/// When the schedule refreshes a list next (unix seconds): a refresh interval after the last
/// attempt, or the retry ladder after a failure.
fn scheduled_attempt(spec: &ListSpec, meta: &ListMeta) -> u64 {
    let Some(last) = meta.last_attempt else {
        return 0;
    };
    if meta.source != spec.source.key() || !meta.has_content() && meta.consecutive_failures == 0 {
        return 0;
    }
    if let ListSource::Inline(_) = spec.source {
        // Inline rules only change with the config, which changes the key. A copy of these
        // rules is current. With no copy, or after a failed attempt (earlier rules that were
        // edited to ones that failed: the old copy keeps serving), this is the first try
        // since a restart or an off and on; `Fetcher::hold_until`, which `due` asks first,
        // holds back what this process already tried.
        return if meta.has_content() && meta.consecutive_failures == 0 {
            u64::MAX
        } else {
            0
        };
    }
    let refresh = spec.refresh.as_secs();
    if meta.consecutive_failures > 0 {
        return last.saturating_add(retry_after(meta.consecutive_failures, refresh));
    }
    last.saturating_add(refresh)
}

fn backoff(base: Duration, attempt: u32) -> Duration {
    let exp = base.saturating_mul(4u32.saturating_pow(attempt - 1));
    let capped = exp.min(Duration::from_secs(60));
    // ±25% jitter so lists sharing a host don't retry in lockstep.
    let jitter = 0.75 + rand::random::<f64>() * 0.5;
    capped.mul_f64(jitter)
}

/// Rejects responses that can't be a list: empty bodies and HTML pages (captive portals,
/// error pages served with 200).
fn sanity_check(data: &[u8]) -> Result<(), String> {
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &data[i..]);
    if start.is_empty() {
        return Err("empty response".to_owned());
    }
    let head: Vec<u8> = start.iter().take(15).map(u8::to_ascii_lowercase).collect();
    if head.starts_with(b"<!doctype html") || head.starts_with(b"<html") {
        return Err("got an HTML page, not a list".to_owned());
    }
    Ok(())
}

async fn read_file(path: &std::path::Path, max_bytes: u64) -> Result<Response, String> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "{}: larger than the {max_bytes}-byte limit",
            path.display()
        ));
    }
    let data = tokio::fs::read(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Response::Body {
        data,
        etag: None,
        last_modified: None,
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(source: ListSource) -> ListSpec {
        ListSpec {
            name: "l".into(),
            source,
            refresh: Duration::from_hours(24),
            max_bytes: 1 << 20,
            enabled: true,
            addresses: ListAddresses::default(),
        }
    }

    /// REQ: FLT-004 (ADR-016) — a disabled list keeps its stored files (re-enabling it
    /// needs no download), so it stays in the spec set, marked, and is never due.
    #[test]
    fn flt_004_disabled_lists_stay_known_but_never_due() {
        let cfg: Config = telltale_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[list]]\nname = \"on\"\nurl = \"https://example.com/on.txt\"\n\
                 [[list]]\nname = \"off\"\nurl = \"https://example.com/off.txt\"\nenabled = false\n",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let specs = ListSpec::from_config(&cfg);
        let flags: Vec<(&str, bool)> = specs.iter().map(|s| (s.name.as_str(), s.enabled)).collect();
        assert_eq!(flags, [("on", true), ("off", false)]);
        let tmp = tempfile::tempdir().unwrap();
        let f = Fetcher::new(
            Store::open(tmp.path()).unwrap(),
            Client::new(Arc::new(SystemResolver), &[]).unwrap(),
            FetchSettings::from_config(&cfg),
        );
        let (due, _) = f.due(&specs, unix_now());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].name, "on"); // The prune keep-set is the whole spec set: `off`'s files survive.
        f.store().save_source("off", b"x.com\n").unwrap();
        assert!(!f.prune(&specs));
        assert!(f.store().read_source("off").is_ok());
    }

    /// REQ: FLT-004, CLU-005 (ADR-335) — a list asked for is due whatever its schedule says, and
    /// once: its refresh clears the request.
    #[tokio::test]
    async fn flt_004_a_list_asked_for_is_refreshed_once_ahead_of_its_schedule() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("l.txt");
        std::fs::write(&file, "||a.example^\n").unwrap();
        let f = Fetcher::new(
            Store::open(tmp.path()).unwrap(),
            Client::new(Arc::new(SystemResolver), &[]).unwrap(),
            FetchSettings::from_config(&Config::default()),
        );
        let specs = [spec(ListSource::Path(file))];
        assert_eq!(f.refresh_one(&specs[0]).await, Outcome::Updated);
        assert_eq!(f.due(&specs, unix_now()).0, [], "not for a day");
        // Attempted by this fetcher: not asked again.
        f.refresh_soon(&["l".into()]);
        assert_eq!(f.due(&specs, unix_now()).0, []);
        // A copy from before this fetcher started, as on a node promoted again.
        let mut old = f.meta("l");
        old.last_attempt = Some(unix_now() - 60);
        f.put_meta("l", old);
        assert_eq!(f.due(&specs, unix_now()).0, [], "still not for a day");
        f.refresh_soon(&["l".into()]);
        assert_eq!(f.due(&specs, unix_now()).0.len(), 1);
        assert_eq!(f.refresh_one(&specs[0]).await, Outcome::Unchanged);
        assert_eq!(f.due(&specs, unix_now()).0, []);
    }

    #[test]
    fn flt_004_schedule() {
        let s = spec(ListSource::Url("https://example.com/l.txt".into()));
        let mut m = ListMeta::default();
        assert_eq!(next_attempt(&s, &m), 0, "never fetched → now");

        m.source = s.source.key();
        m.content_hash = Some("h".into());
        m.last_attempt = Some(1000);
        assert_eq!(next_attempt(&s, &m), 1000 + 86_400);

        m.consecutive_failures = 1;
        assert_eq!(next_attempt(&s, &m), 1000 + 300, "failing → retry sooner");
        m.consecutive_failures = 3;
        assert_eq!(next_attempt(&s, &m), 1000 + 1200);
        m.consecutive_failures = 30;
        assert_eq!(next_attempt(&s, &m), 1000 + 3600, "capped at an hour");

        m.consecutive_failures = 0;
        m.source = "https://example.com/other.txt".into();
        assert_eq!(next_attempt(&s, &m), 0, "source changed → now");

        let inline = spec(ListSource::Inline(vec!["||a.com^".into()]));
        let mut m = ListMeta {
            source: inline.source.key(),
            content_hash: Some("h".into()),
            last_attempt: Some(5),
            ..ListMeta::default()
        };
        assert_eq!(
            next_attempt(&inline, &m),
            u64::MAX,
            "inline: only on config change"
        );
        // A failed attempt behind a copy (earlier rules edited to ones that failed): offered
        // again, and `Fetcher::hold_until` keeps it from looping.
        m.consecutive_failures = 1;
        assert_eq!(next_attempt(&inline, &m), 0, "inline: a failed edit");
        m.consecutive_failures = 0;
        m.source = spec(ListSource::Inline(vec!["||b.com^".into()]))
            .source
            .key();
        assert_eq!(next_attempt(&inline, &m), 0);
    }

    /// REQ: FLT-004 — only inline rules count as inline: their metadata has no download to age.
    #[test]
    fn flt_004_inline_sources_are_recognised() {
        let meta = |source: ListSource| ListMeta {
            source: spec(source).source.key(),
            ..ListMeta::default()
        };
        assert!(meta(ListSource::Inline(vec!["||a.com^".into()])).is_inline());
        assert!(!meta(ListSource::Url("https://example.com/inline.txt".into())).is_inline());
        assert!(!meta(ListSource::Path("inline:a.txt".into())).is_inline());
        assert!(!ListMeta::default().is_inline());
    }

    #[test]
    fn flt_004_backoff_grows_and_caps() {
        let b = Duration::from_secs(2);
        for (attempt, nominal) in [(1, 2.0), (2, 8.0), (3, 32.0), (4, 60.0), (9, 60.0)] {
            let d = backoff(b, attempt).as_secs_f64();
            assert!(
                (nominal * 0.75..=nominal * 1.25).contains(&d),
                "attempt {attempt}: {d}"
            );
        }
    }

    /// REQ: FLT-004 (ADR-147, ADR-206) — the reason a held list shows names what takes it at
    /// once: Refresh now on the Lists page, or `SIGUSR1` (there was no "Refresh now" before).
    #[test]
    fn flt_004_the_shrink_message_names_refresh_now_and_sigusr1() {
        let meta = ListMeta {
            source: "https://example.com/l.txt".into(),
            content_hash: Some("an older copy".into()),
            lines: 2000,
            ..ListMeta::default()
        };
        // 600 lines of one name: only the line count matters here.
        let data = "b.example.com\n".repeat(600);
        let checks = Checks {
            require_rules: false,
            max_invalid_percent: 50,
            max_shrink_percent: 50,
        };
        let Ok(Judged::Held { why, .. }) = judge_body(&meta, true, data.as_bytes(), checks) else {
            panic!("a 70 % shrink wasn't held");
        };
        assert_eq!(
            why,
            "it shrank from 2000 to 600 lines, more than [filter] max_shrink_percent (50 %) \
             allows; the previous copy stays in use until a later refresh brings the same \
             content (Refresh now on the Lists page, or SIGUSR1, takes it at once while the \
             source still serves it)"
        );
        // The same body seen again is taken (the second look), and nothing above stored it.
        let held = ListMeta {
            held_hash: Some(content_hash(data.as_bytes())),
            ..meta
        };
        assert!(matches!(
            judge_body(&held, true, data.as_bytes(), checks),
            Ok(Judged::Store {
                second_look: true,
                lines: 600,
                ..
            })
        ));
    }

    #[test]
    fn flt_004_sanity() {
        assert!(sanity_check(b"ads.example.com\n").is_ok());
        assert!(sanity_check(b"").is_err());
        assert!(sanity_check(b" \n\t").is_err());
        assert!(sanity_check(b"\n<!DOCTYPE html><html>").is_err());
        assert!(sanity_check(b"<HTML><body>").is_err());
        assert!(sanity_check(b"! Title: <html> in a comment\n").is_ok());
    }

    /// REQ: FLT-020 — which failures another address could answer: not a list over the size
    /// limit, and not a proxy that can't be reached or refuses this node.
    #[test]
    fn flt_020_which_failures_try_another_address() {
        use ProxyFailure::{Credentials, Status, TimedOut, Tls, Tunnel, Unexpected, Unreachable};
        for yes in [
            FailedAt::Connect,
            FailedAt::Other,
            FailedAt::Proxy(Tunnel),
            FailedAt::Proxy(TimedOut),
            FailedAt::Proxy(Tls),
            FailedAt::Proxy(Status(502)),
        ] {
            assert!(may_try_another(yes), "{yes:?}");
        }
        for no in [
            FailedAt::TooLarge,
            FailedAt::Proxy(Unreachable),
            FailedAt::Proxy(Unexpected),
            FailedAt::Proxy(Credentials),
            FailedAt::Proxy(Status(407)),
        ] {
            assert!(!may_try_another(no), "{no:?}");
        }
    }
}
