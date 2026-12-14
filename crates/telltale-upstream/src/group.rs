//! Upstream groups: selection strategies, retries within a time budget, and hedging.
//!
//! REQ: UPS-005 (`failover`, `round_robin`, `weighted`, `fastest`, `parallel`), UPS-006 (failover within
//! one query, never SERVFAIL without at least one attempt). ADR-013 (hedged attempts).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use telltale_proto::{rcode, summarize};
use tokio::task::JoinSet;

use crate::health::Admission;
use crate::upstream::{ExchangeError, Question, Upstream};

/// Selection strategy (`spec/04` §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Failover,
    RoundRobin,
    Weighted,
    Fastest,
    Parallel { fanout: usize },
}

/// Probability that `fastest` explores another member (`spec/04` §4: ε = 5%).
const EPSILON: f64 = 0.05;

/// REQ: UPS-014 (ADR-277) — the longest a failover test holds a group on its backups, whoever
/// asked: the engine clamps to it, so the API's range (15 to 300 seconds) is not the only bound.
pub const FAILOVER_TEST_MAX: Duration = Duration::from_secs(300);

/// REQ: UPS-014 (ADR-277) — why a failover test can't begin on a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestRefusal {
    /// The group has no backup upstreams.
    NoBackups,
    /// A test is running on the group (its deadline is still ahead).
    AlreadyRunning,
    /// A regular member's breaker isn't closed (open or half-open): the group isn't in its normal
    /// state. The names of those members.
    MemberNotClosed(Vec<String>),
    /// No backup has a closed breaker: nothing would answer first. The names of the backups.
    NoBackupClosed(Vec<String>),
}

/// A successful resolution.
#[derive(Clone, Debug)]
pub struct Answer {
    pub bytes: Vec<u8>,
    /// Upstream that answered.
    pub upstream_id: u16,
    pub attempts: u8,
}

/// Why resolution failed entirely.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("all upstreams failed ({attempts} attempts); last error: {last}")]
    AllFailed { attempts: u8, last: String },
    #[error("time budget exhausted after {attempts} attempts")]
    Budget { attempts: u8 },
    #[error("group has no members")]
    Empty,
}

/// One position of a query's attempt order.
#[derive(Clone, Debug)]
struct Attempt {
    up: Arc<Upstream>,
    /// Start the next attempt at once rather than after this one's hedge delay: a probe, an
    /// exploratory pick, a last resort, or a member whose last attempt failed.
    hedge_now: bool,
    /// REQ: UPS-006 (ADR-165) — no member to hand over to: the attempt may use the rest of the
    /// query's budget ([`Upstream::timeout_for`]).
    patient: bool,
}

/// A named set of upstreams with a strategy.
#[derive(Debug)]
pub struct Group {
    pub name: String,
    members: Vec<Arc<Upstream>>,
    /// REQ: UPS-013 (ADR-264) — upstreams asked only while no member has a closed breaker, in
    /// the order they are asked. Empty for almost every group.
    backups: Vec<Arc<Upstream>>,
    strategy: Strategy,
    rr: AtomicUsize,
    /// Smooth weighted round-robin state (current weights), one per member (never per backup).
    wrr: Mutex<Vec<i64>>,
    /// REQ: DNS-015 (T9.9) — a member sends clients' subnets, so answers are cached per subnet.
    ecs_client: bool,
    /// REQ: UPS-013, OBS-011 (ADR-264) — queries a backup of this group answered
    /// (`telltale_upstream_group_backup_answers_total`).
    backup_answers: AtomicU64,
    /// REQ: UPS-014 (ADR-277) — when the group was built: `forced_until` counts from here.
    born: Instant,
    /// REQ: UPS-014 (ADR-277) — a failover test's deadline, in nanoseconds after `born` (0: no
    /// test). Read by the attempt order of a group with backups, one relaxed load, and by nothing
    /// else on a query's path.
    forced_until: AtomicU64,
}

/// A query's attempt order: the attempts, and how many of its first entries start together.
struct Order {
    attempts: Vec<Attempt>,
    /// REQ: UPS-005 — how many of the first attempts `parallel` starts at once (0 for the other
    /// strategies): its racing members. REQ: UPS-013 (ADR-264) — never a backup: a backup is
    /// started behind a probe (which is hedged at once) or by a member's hedge, one at a time.
    racing: usize,
}

impl Group {
    pub fn new(name: impl Into<String>, members: Vec<Arc<Upstream>>, strategy: Strategy) -> Self {
        let n = members.len();
        let ecs_client = members.iter().any(|u| u.ecs_client);
        Self {
            ecs_client,
            name: name.into(),
            members,
            backups: Vec::new(),
            strategy,
            rr: AtomicUsize::new(0),
            wrr: Mutex::new(vec![0; n]),
            backup_answers: AtomicU64::new(0),
            born: Instant::now(),
            forced_until: AtomicU64::new(0),
        }
    }

    /// REQ: UPS-013 (ADR-264) — this group with `backups`, asked only while no member has a closed
    /// breaker. Configuration refuses `ecs = "client"` on a backup; if one sends clients' subnets
    /// all the same, the group's answers are cached per subnet, as they are for a member that does.
    #[must_use]
    pub fn with_backups(mut self, backups: Vec<Arc<Upstream>>) -> Self {
        self.ecs_client = self.ecs_client || backups.iter().any(|u| u.ecs_client);
        self.backups = backups;
        self
    }

    /// REQ: DNS-015 (T9.9) — true if answers depend on the client's subnet.
    pub fn ecs_client(&self) -> bool {
        self.ecs_client
    }

    pub fn members(&self) -> &[Arc<Upstream>] {
        &self.members
    }

    /// REQ: UPS-013 (ADR-264) — the backups, in the order they are asked.
    pub fn backups(&self) -> &[Arc<Upstream>] {
        &self.backups
    }

    /// REQ: UPS-013, OBS-011 (ADR-264) — whether the group has backups and runs on them: no member
    /// has a closed breaker (half-open counts as benched), so a query's order carries the backups.
    /// Reads breaker snapshots (one lock per member): for a scrape or a health read, never a query.
    pub fn on_backup(&self) -> bool {
        !self.backups.is_empty()
            && !self
                .members
                .iter()
                .any(|m| m.health.snapshot().breaker == crate::health::Breaker::Closed)
    }

    /// REQ: UPS-013, OBS-011 (ADR-264) — how many queries a backup of this group has answered.
    pub fn backup_answers(&self) -> u64 {
        self.backup_answers.load(Ordering::Relaxed)
    }

    /// REQ: UPS-013, OBS-011 (ADR-264) — a query's winning answer came from upstream `id`:
    /// counted when it is one of this group's backups. Lock-free, and one comparison per backup
    /// (none for a group without), so every caller that learns the winner may call it.
    pub fn note_answer(&self, id: u16) {
        if self.backups.iter().any(|b| b.id == id) {
            self.backup_answers.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// REQ: UPS-014 (ADR-277) — whether a deadline stored as `until` (nanoseconds after `born`; 0
    /// is none) is still ahead after `elapsed`.
    fn ahead(until: u64, elapsed: Duration) -> bool {
        until != 0 && elapsed < Duration::from_nanos(until)
    }

    /// REQ: UPS-014 (ADR-277) — whether a failover test holds this group on its backups at `now`:
    /// one relaxed load and a comparison, no clock read of its own (`now` is the query's).
    fn failover_test_on(&self, now: Instant) -> bool {
        Self::ahead(
            self.forced_until.load(Ordering::Relaxed),
            now.saturating_duration_since(self.born),
        )
    }

    /// REQ: UPS-014 (ADR-277) — begins a failover test: for `dur` (at least 1 ns, at most
    /// [`FAILOVER_TEST_MAX`] whatever the caller asked) a query's attempt order puts this group's
    /// backups first and its regular members after them, as last resorts. Nothing is written
    /// anywhere, no breaker is touched, and the clock ends it: no timer is needed. Returns the
    /// deadline.
    ///
    /// Refused ([`TestRefusal`]): a group without backups; a test still running (an expired
    /// deadline is replaced); a regular member whose breaker isn't closed; no backup whose breaker
    /// is closed. The members' and backups' breakers are read once (one lock each), here, never by
    /// a query.
    ///
    /// # Errors
    /// The reasons above.
    pub fn begin_failover_test(&self, now: Instant, dur: Duration) -> Result<Instant, TestRefusal> {
        if self.backups.is_empty() {
            return Err(TestRefusal::NoBackups);
        }
        let elapsed = now.saturating_duration_since(self.born);
        let mut seen = self.forced_until.load(Ordering::Acquire);
        if Self::ahead(seen, elapsed) {
            return Err(TestRefusal::AlreadyRunning);
        }
        let not_closed =
            |u: &Arc<Upstream>| u.health.snapshot().breaker != crate::health::Breaker::Closed;
        let benched: Vec<String> = self
            .members
            .iter()
            .filter(|m| not_closed(m))
            .map(|m| m.name.clone())
            .collect();
        if !benched.is_empty() {
            return Err(TestRefusal::MemberNotClosed(benched));
        }
        if self.backups.iter().all(not_closed) {
            return Err(TestRefusal::NoBackupClosed(
                self.backups.iter().map(|b| b.name.clone()).collect(),
            ));
        }
        let until = elapsed.saturating_add(dur.clamp(Duration::from_nanos(1), FAILOVER_TEST_MAX));
        let until = u64::try_from(until.as_nanos()).unwrap_or(u64::MAX).max(1);
        loop {
            match self.forced_until.compare_exchange(
                seen,
                until,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(self
                        .born
                        .checked_add(Duration::from_nanos(until))
                        .unwrap_or(now));
                }
                // Another caller got in between: a live deadline refuses, a stale one is replaced.
                Err(cur) if Self::ahead(cur, elapsed) => return Err(TestRefusal::AlreadyRunning),
                Err(cur) => seen = cur,
            }
        }
    }

    /// REQ: UPS-014 (ADR-277) — ends a failover test at once (the order is the usual one again for
    /// the next query). Harmless when none runs.
    pub fn end_failover_test(&self) {
        self.forced_until.store(0, Ordering::Release);
    }

    /// REQ: UPS-014 (ADR-277) — how long a failover test still holds this group on its backups at
    /// `now`, or `None` when none does (also at the deadline itself).
    pub fn failover_test_left(&self, now: Instant) -> Option<Duration> {
        let until = self.forced_until.load(Ordering::Relaxed);
        if until == 0 {
            return None;
        }
        Duration::from_nanos(until)
            .checked_sub(now.saturating_duration_since(self.born))
            .filter(|left| !left.is_zero())
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// REQ: UPS-005 — how many members `parallel` starts at once; none for the strategies that
    /// try one member at a time.
    fn racing(&self) -> usize {
        match self.strategy {
            Strategy::Parallel { fanout } => fanout.max(1),
            _ => 0,
        }
    }

    /// The upstream at `i` of the order's index space: the members, then the backups.
    fn at(&self, i: usize) -> &Arc<Upstream> {
        match self.members.get(i) {
            Some(m) => m,
            None => &self.backups[i - self.members.len()],
        }
    }

    /// REQ: UPS-013 (ADR-264) — whether the member `without`, which the query leaves out (a
    /// bogus answer's retry), has a closed breaker: it counts by its own breaker, read without
    /// asking it for admission. It just answered, so it is closed unless something opened its
    /// breaker since, and then the query may use the backups. Read only when a backup is in
    /// question (a member the query asks isn't closed).
    fn left_out_closed(&self, without: Option<u16>) -> bool {
        without.is_some_and(|id| {
            self.members.iter().any(|m| {
                m.id == id && m.health.snapshot().breaker == crate::health::Breaker::Closed
            })
        })
    }

    /// Attempt order: admitted members in strategy order (probes marked), then the rest
    /// least-recently-failed first as a last resort. An attempt is patient
    /// ([`Upstream::timeout_for`], ADR-165) when its member's breaker is closed and it has no
    /// member to hand over to: the last such member, and for `parallel` each one among the
    /// first `fanout`, which start together. None is patient when every breaker is open or
    /// probing.
    ///
    /// REQ: UPS-006, DNS-011 (ADR-201) — the member `without` gets no attempt, not even as a last
    /// resort, and isn't asked for admission (a half-open breaker keeps its probe).
    ///
    /// REQ: UPS-013 (ADR-264) — the backups are in the order only when no member has a closed
    /// breaker (the member `without` counts by its own breaker): the admitted backups come after
    /// the admitted members, in their listed order (the strategy applies to the members only, and
    /// `parallel` never races a backup), and the benched ones join the last resorts. While a
    /// member has a closed breaker the backups are not asked for admission (it isn't read-only: it
    /// takes a half-open probe): the check is one `is_empty` on a local, and a group without
    /// backups does nothing more than before.
    ///
    /// REQ: UPS-014 (ADR-277) — while a failover test runs ([`Self::begin_failover_test`]) the
    /// group is held on its backups: the members with a closed breaker are asked after them, as
    /// last resorts (a member that is not admitted joins them as before, and a half-open probe
    /// keeps its place ahead), the backups are in the order whatever the members' breakers say
    /// (the member `without` included), `parallel` races nothing, and a benched backup joins the
    /// last resorts. After the test's time the order is the one above again, with nothing to
    /// undo: the test is one deadline the group reads.
    fn attempt_order(&self, now: Instant, without: Option<u16>) -> Order {
        // Sized to the members only: the same allocations as for a group without backups.
        let mut ready = Vec::with_capacity(self.members.len());
        let mut rest = Vec::new();
        let mut closed = Vec::with_capacity(self.members.len());
        for (i, m) in self.members.iter().enumerate() {
            if Some(m.id) == without {
                continue;
            }
            match m.health.admit(now) {
                // Hedge right away behind a member whose last attempt failed.
                Admission::Yes => {
                    closed.push(i);
                    ready.push((i, m.health.hedges_now(now)));
                }
                Admission::Probe => ready.push((i, true)),
                Admission::No => rest.push(i),
            }
        }
        // REQ: UPS-014 (ADR-277) — a failover test holds the group on its backups: the members
        // with a closed breaker leave the ordered list for the last resorts (a half-open probe
        // keeps its place ahead), and `closed` is emptied, so the backups below are eligible.
        // This is before the strategy, so the round-robin and weighted counters don't move for
        // members that are not asked first. The check is one `is_empty` on a local when the group
        // has no backups, and one relaxed load otherwise.
        let held = !self.backups.is_empty() && self.failover_test_on(now);
        if held {
            ready.retain(|&(i, _)| {
                if closed.contains(&i) {
                    rest.push(i);
                    false
                } else {
                    true
                }
            });
            closed.clear();
        }
        match self.strategy {
            Strategy::RoundRobin if !ready.is_empty() => {
                let k = self.rr.fetch_add(1, Ordering::Relaxed) % ready.len();
                ready.rotate_left(k);
            }
            Strategy::Weighted if !ready.is_empty() => {
                let first = self.pick_weighted(&ready);
                ready.retain(|&(i, _)| i != first.0);
                ready.sort_by_key(|&(i, _)| std::cmp::Reverse(self.members[i].weight));
                ready.insert(0, first);
            }
            Strategy::Fastest | Strategy::Parallel { .. } => {
                // Unknown latency sorts first so new members get measured (hedged anyway).
                ready
                    .sort_by_key(|&(i, _)| self.members[i].health.ewma().unwrap_or(Duration::ZERO));
                if ready.len() > 1 && rand::random::<f64>() < EPSILON {
                    let j = 1 + rand::random_range(0..ready.len() - 1);
                    ready.swap(0, j);
                    // An exploratory pick must not cost the client latency.
                    ready[0].1 = true;
                }
            }
            Strategy::Failover | Strategy::RoundRobin | Strategy::Weighted => {}
        }
        // REQ: UPS-005, UPS-006 (ADR-165) — the adaptive timeout is there to give up on one
        // member and hand over to the next. `parallel` starts its first `fanout` members at
        // once, so none of them has anyone to hand over to: cutting one off only throws away
        // its answer (a name it had to resolve itself) while the other is still waiting.
        let mut racing = self.racing();
        // REQ: UPS-013 (ADR-264) — the backups, only while no member has a closed breaker (no
        // backup gets a name while a regular member's breaker is closed, except while an admin
        // has this group ask its backups first for a failover test (ADR-277)), and the member the
        // query leaves out counts by its own breaker.
        // REQ: UPS-014 (ADR-277) — a test holds the group on its backups whatever the members'
        // breakers say.
        let eligible = !self.backups.is_empty()
            && closed.is_empty()
            && (held || !self.left_out_closed(without));
        if eligible {
            racing = racing.min(ready.len());
            let n = self.members.len();
            for (b, m) in self.backups.iter().enumerate() {
                if Some(m.id) == without {
                    continue;
                }
                match m.health.admit(now) {
                    Admission::Yes => {
                        closed.push(n + b);
                        ready.push((n + b, m.health.hedges_now(now)));
                    }
                    Admission::Probe => ready.push((n + b, true)),
                    Admission::No => rest.push(n + b),
                }
            }
        }
        rest.sort_by_key(|&i| self.at(i).health.last_failure());
        let last_closed = ready.iter().rposition(|(i, _)| closed.contains(i));
        let attempts = ready
            .into_iter()
            .enumerate()
            .map(|(pos, (i, hedge_now))| Attempt {
                up: Arc::clone(self.at(i)),
                hedge_now,
                patient: closed.contains(&i) && (pos < racing || Some(pos) == last_closed),
            })
            .chain(rest.into_iter().map(|i| Attempt {
                up: Arc::clone(self.at(i)),
                hedge_now: true,
                patient: false,
            }))
            .collect();
        Order { attempts, racing }
    }

    /// Smooth weighted round robin (nginx algorithm) over the admitted members.
    fn pick_weighted(&self, ready: &[(usize, bool)]) -> (usize, bool) {
        let mut cur = self.wrr.lock();
        let total: i64 = ready
            .iter()
            .map(|&(i, _)| i64::from(self.members[i].weight))
            .sum();
        let mut best = ready[0];
        let mut best_w = i64::MIN;
        for &(i, h) in ready {
            cur[i] += i64::from(self.members[i].weight);
            if cur[i] > best_w {
                best_w = cur[i];
                best = (i, h);
            }
        }
        cur[best.0] -= total;
        best
    }

    /// Resolves `q` within `budget`.
    ///
    /// Attempts run in strategy order. If an attempt hasn't answered within its upstream's
    /// hedge delay, the next one starts in parallel; the first good answer wins and the rest
    /// are cancelled. Probes and exploration are always hedged immediately behind a known-good
    /// member, so they never add client latency. SERVFAIL/REFUSED answers are kept as a
    /// fallback while other members are tried.
    pub async fn resolve(&self, q: Question, budget: Duration) -> Result<Answer, ResolveError> {
        self.resolve_without(q, budget, None, false).await
    }

    /// REQ: UPS-006, DNS-011 (ADR-201) — whether a member other than `id` has a closed breaker
    /// (one that a query would ask as a healthy member, not as a probe or a last resort).
    /// REQ: UPS-013 (ADR-264) — the members only: a bogus answer's retry never goes to a backup
    /// (and the order of that retry reads the breakers again, [`Self::left_out_closed`]).
    pub(crate) fn another_closed(&self, id: u16) -> bool {
        self.members
            .iter()
            .any(|m| m.id != id && m.health.snapshot().breaker == crate::health::Breaker::Closed)
    }

    /// REQ: UPS-006, DNS-011 (ADR-201) — [`Self::resolve`], leaving out the member `without`:
    /// it gets no attempt (a bogus answer's retry asks every lookup of the other members only).
    /// Without any other member: [`ResolveError::Empty`].
    ///
    /// REQ: NFR-001 — `q` by value, as `resolve` takes it, moved in from there:
    /// the path that doesn't validate copies the question no more than it did before.
    ///
    /// REQ: UPS-006, DNS-011 (ADR-230) — `speculative`: a question asked ahead of the one that needs
    /// it (a validation's plan): what its attempts come to is told to each member's health
    /// without their failures counting against the member (`Health::record_speculative`).
    #[allow(clippy::too_many_lines)] // the attempt loop of `resolve`, unchanged
    #[allow(clippy::large_types_passed_by_value)] // see above: a reference would add a copy
    pub(crate) async fn resolve_without(
        &self,
        q: Question,
        budget: Duration,
        without: Option<u16>,
        speculative: bool,
    ) -> Result<Answer, ResolveError> {
        let start = Instant::now();
        let Order {
            attempts: order,
            racing,
        } = self.attempt_order(start, without);
        if order.is_empty() {
            return Err(ResolveError::Empty);
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut set: JoinSet<(u16, Result<Vec<u8>, ExchangeError>)> = JoinSet::new();
        let mut next = 0usize;
        let mut attempts = 0u8;
        let mut fallback: Option<Answer> = None;
        let mut last_err = String::new();
        let mut next_hedge = tokio::time::Instant::now();

        let launch = |set: &mut JoinSet<_>,
                      next: &mut usize,
                      attempts: &mut u8|
         -> Option<(Duration, bool)> {
            let Attempt {
                up,
                hedge_now,
                patient,
            } = order.get(*next)?.clone();
            // REQ: UPS-006 (ADR-165) — the last healthy member, and `parallel`'s racing ones,
            // have nobody to hand over to.
            let timeout = up.timeout_for(patient);
            *next += 1;
            *attempts = attempts.saturating_add(1);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let timeout = timeout.min(remaining);
            let delay = if hedge_now {
                Duration::ZERO
            } else {
                up.hedge_delay()
            };
            set.spawn(async move { (up.id, up.exchange_as(&q, timeout, speculative).await) });
            Some((delay, hedge_now))
        };

        // Initial launches: `parallel`'s racing members, else one (plus whatever follows a
        // must-hedge probe immediately).
        let initial = racing.max(1);
        for _ in 0..initial {
            if let Some((d, _)) = launch(&mut set, &mut next, &mut attempts) {
                next_hedge = tokio::time::Instant::now() + d;
            }
        }

        loop {
            // A zero hedge delay means "start the next one right away".
            while next_hedge <= tokio::time::Instant::now() && next < order.len() {
                match launch(&mut set, &mut next, &mut attempts) {
                    Some((d, _)) => next_hedge = tokio::time::Instant::now() + d,
                    None => break,
                }
            }
            if set.is_empty() {
                if next >= order.len() {
                    break;
                }
                next_hedge = tokio::time::Instant::now();
                continue;
            }
            let hedge_sleep = if next < order.len() {
                next_hedge
            } else {
                deadline
            };
            tokio::select! {
                joined = set.join_next() => {
                    let Some(Ok((upstream_id, res))) = joined else { continue };
                    match res {
                        Ok(bytes) => {
                            let rc = summarize(&bytes).map_or(rcode::SERVFAIL, |s| s.rcode);
                            let answer = Answer { bytes, upstream_id, attempts };
                            if rc == rcode::NOERROR || rc == rcode::NXDOMAIN {
                                // Let losing attempts finish in the background so their real
                                // outcome (often a timeout) reaches the health tracker. Aborting
                                // them would hide a dead upstream forever.
                                set.detach_all();
                                return Ok(answer);
                            }
                            fallback.get_or_insert(answer);
                            last_err = format!("rcode {rc}");
                        }
                        Err(e) => last_err = e.to_string(),
                    }
                    // A failure ends the wait for this attempt: start the next one now.
                    next_hedge = tokio::time::Instant::now();
                }
                () = tokio::time::sleep_until(hedge_sleep) => {
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                }
            }
        }
        // REQ: UPS-006 (ADR-165) — attempts still running when the query ends (at its deadline,
        // or with only a SERVFAIL, REFUSED or other error code in hand) finish in the background, as the losers
        // above do, so their outcome reaches the health tracker: dropping the set would abort
        // them, and a silent member would never be benched. Each still ends at its own timeout,
        // set from what was left of the budget when it started (a retry after a truncated
        // answer has some time of its own).
        set.detach_all();
        match fallback {
            Some(mut a) => {
                a.attempts = attempts;
                Ok(a)
            }
            None if tokio::time::Instant::now() >= deadline => {
                // REQ: UPS-006, DNS-011 (ADR-230) — a question asked ahead that ran out of its budget
                // with attempts still out marks the members it asked as it returns, not when their
                // timeouts fire (the question's waiter goes on at once, and its next question orders
                // its attempts by the marks).
                if speculative {
                    let now = Instant::now();
                    for a in order.iter().take(next) {
                        a.up.health.note_speculative_failure(now);
                    }
                }
                Err(ResolveError::Budget { attempts })
            }
            None => Err(ResolveError::AllFailed {
                attempts,
                last: last_err,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::Endpoint;
    use crate::health::Breaker;

    const MS: Duration = Duration::from_millis(1);

    /// A member these tests never ask: they only compute the attempt order.
    fn member(id: u16) -> Arc<Upstream> {
        // TEST-NET-1 (RFC 5737): nothing is sent to it.
        let ep = Endpoint::parse("udp://192.0.2.1:53").unwrap();
        Arc::new(Upstream::new(id, format!("u{id}"), ep, 400 * MS, 1).unwrap())
    }

    /// Members 1..=n with measured latencies of 10, 20, 30 ms, so `fastest` and `parallel`
    /// sort them in that order (apart from the 5% exploration).
    fn members(n: u16, t: Instant) -> Vec<Arc<Upstream>> {
        (1..=n)
            .zip([10, 20, 30])
            .map(|(id, latency)| {
                let m = member(id);
                m.health.record(true, latency * MS, t);
                m
            })
            .collect()
    }

    /// Opens a member's breaker with three failures in a row, for 10 s from `t`.
    fn open(m: &Upstream, t: Instant) {
        for _ in 0..3 {
            m.health.record(false, MS, t);
        }
        assert_eq!(m.health.snapshot().breaker, Breaker::Open);
    }

    /// `(member id, patient)` at each position of the attempt order.
    fn patience(g: &Group, now: Instant) -> Vec<(u16, bool)> {
        patience_without(g, now, None)
    }

    /// [`patience`] with the member `without` left out.
    fn patience_without(g: &Group, now: Instant, without: Option<u16>) -> Vec<(u16, bool)> {
        g.attempt_order(now, without)
            .attempts
            .iter()
            .map(|a| (a.up.id, a.patient))
            .collect()
    }

    /// REQ: UPS-006, DNS-011 (ADR-230) — a question asked ahead that runs out of its budget with its
    /// attempt still out marks its member as it returns: the next attempt on the member hands over at
    /// once, before the attempt's own timeout has fired.
    #[tokio::test]
    async fn ups_006_a_question_asked_ahead_that_runs_out_of_budget_marks_its_member_as_it_returns()
    {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ep = Endpoint::parse(&format!("udp://{}", silent.local_addr().unwrap())).unwrap();
        let up = Arc::new(Upstream::new(1, "u1".to_owned(), ep, 400 * MS, 1).unwrap());
        let g = Group::new("g", vec![Arc::clone(&up)], Strategy::Failover);
        let q = Question {
            name: telltale_proto::NameBuf::from_presentation("x.example").unwrap(),
            qtype: 1,
            qclass: 1,
            dnssec_ok: true,
            checking_disabled: false,
            client_subnet: 0,
        };
        let r = g.resolve_without(q, 60 * MS, None, true).await;
        assert!(matches!(r, Err(ResolveError::Budget { .. })), "{r:?}");
        assert!(up.health.hedges_now(Instant::now()));
        assert_eq!(up.health.consecutive_failures(), 0);
        drop(silent);
    }

    /// REQ: UPS-005, UPS-006 (ADR-165) — `parallel` starts its first `parallel_fanout` members
    /// together, so none of them has another to hand over to: every racing member with a closed
    /// breaker is patient, in whatever order the EWMA (and its 5% exploration) put them. With
    /// three members and a fanout of 2, the third is patient too, as the last healthy member.
    #[test]
    fn ups_005_parallel_racing_members_are_patient() {
        let t = Instant::now();
        for n in [2, 3] {
            let g = Group::new("p", members(n, t), Strategy::Parallel { fanout: 2 });
            // 200 orders: the exploration swap (5% each) happens in almost every run.
            for _ in 0..200 {
                let p = patience(&g, t);
                assert_eq!(p.len(), usize::from(n));
                assert!(p.iter().all(|&(_, patient)| patient), "{n} members: {p:?}");
            }
        }
    }

    /// REQ: UPS-006 (ADR-165) — a member whose breaker is open (a last resort) or half-open
    /// (the probe) is never patient, also in one of `parallel`'s racing slots (with two members
    /// and a fanout of 2 both slots race, and the initial wave starts both); the members with a
    /// closed breaker are.
    #[test]
    fn ups_006_probe_and_last_resort_never_patient() {
        let t = Instant::now();
        for n in [2, 3] {
            let ups = members(n, t);
            open(&ups[0], t);
            let g = Group::new("p", ups, Strategy::Parallel { fanout: 2 });
            for _ in 0..50 {
                let p = patience(&g, t);
                assert_eq!(p.len(), usize::from(n));
                assert!(
                    p.iter().all(|&(id, patient)| patient == (id != 1)),
                    "{n} members, member 1 open: {p:?}"
                );
            }
            // After the 10 s backoff the breaker is half-open: member 1 is admitted once, as
            // the probe (its 1 ms failures sort it first), then is a last resort again while
            // that probe is out.
            let later = t + Duration::from_secs(11);
            for round in ["the probe", "probe in flight"] {
                let p = patience(&g, later);
                assert_eq!(p.len(), usize::from(n));
                assert!(
                    p.iter().all(|&(id, patient)| patient == (id != 1)),
                    "{n} members, member 1 {round}: {p:?}"
                );
            }
        }
    }

    /// REQ: UPS-006 (ADR-165) — the strategies that try one member at a time keep ADR-165 as it
    /// was: only the last member with a closed breaker is patient. `failover` exactly; `fastest`
    /// (which explores), `round_robin` and `weighted` reorder, so for them: exactly one patient
    /// member, and it is the last one whose breaker is closed.
    #[test]
    fn ups_006_one_at_a_time_strategies_patient_only_last_closed() {
        let t = Instant::now();
        let ups = members(3, t);
        let g = Group::new("f", ups.clone(), Strategy::Failover);
        assert_eq!(patience(&g, t), [(1, false), (2, false), (3, true)]);
        open(&ups[2], t);
        assert_eq!(patience(&g, t), [(1, false), (2, true), (3, false)]);

        for strategy in [Strategy::Fastest, Strategy::RoundRobin, Strategy::Weighted] {
            let ups = members(3, t);
            open(&ups[1], t);
            let g = Group::new("o", ups, strategy);
            for _ in 0..200 {
                let p = patience(&g, t);
                let patient: Vec<usize> = p
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| entry.1)
                    .map(|(pos, _)| pos)
                    .collect();
                let last_closed = p.iter().rposition(|&(id, _)| id != 2);
                assert_eq!(patient.len(), 1, "{strategy:?}: {p:?}");
                assert_eq!(patient.first().copied(), last_closed, "{strategy:?}: {p:?}");
            }
        }
    }

    /// REQ: UPS-006, DNS-011 (ADR-201) — a member left out of a query (a bogus answer's retry)
    /// gets no attempt in any strategy, not even as a last resort, and the others keep a patient
    /// attempt; `another_closed` tells whether a member other than one has a closed breaker.
    #[test]
    fn ups_006_a_member_left_out_gets_no_attempt() {
        let t = Instant::now();
        for strategy in [
            Strategy::Failover,
            Strategy::RoundRobin,
            Strategy::Weighted,
            Strategy::Fastest,
            Strategy::Parallel { fanout: 2 },
        ] {
            let g = Group::new("x", members(3, t), strategy);
            for _ in 0..50 {
                let p = patience_without(&g, t, Some(2));
                let mut ids: Vec<u16> = p.iter().map(|&(id, _)| id).collect();
                ids.sort_unstable();
                assert_eq!(ids, [1, 3], "{strategy:?}: {p:?}");
                assert!(p.iter().any(|&(_, patient)| patient), "{strategy:?}: {p:?}");
            }
        }
        // A benched member left out isn't a last resort either; the one left is then patient.
        let ups = members(2, t);
        open(&ups[1], t);
        let g = Group::new("f", ups, Strategy::Failover);
        assert_eq!(patience(&g, t), [(1, true), (2, false)]);
        assert_eq!(patience_without(&g, t, Some(2)), [(1, true)]);
        assert_eq!(patience_without(&g, t, Some(1)), [(2, false)]);
        assert!(!g.another_closed(1), "the other member is benched");
        assert!(g.another_closed(2));
        let single = Group::new("one", members(1, t), Strategy::Failover);
        assert!(
            !single.another_closed(1),
            "a group of one has no other member"
        );
        assert_eq!(
            patience_without(&single, t, Some(1)),
            Vec::<(u16, bool)>::new(),
            "no attempt at all"
        );
    }

    const ALL_STRATEGIES: [Strategy; 5] = [
        Strategy::Failover,
        Strategy::RoundRobin,
        Strategy::Weighted,
        Strategy::Fastest,
        Strategy::Parallel { fanout: 2 },
    ];

    /// Backups with ids 11, 12, ... (`n` of them), with no health record.
    fn backups(n: u16) -> Vec<Arc<Upstream>> {
        (11..11 + n).map(member).collect()
    }

    /// The member ids of `g`'s order at `now`, in order.
    fn ids(g: &Group, now: Instant, without: Option<u16>) -> Vec<u16> {
        g.attempt_order(now, without)
            .attempts
            .iter()
            .map(|a| a.up.id)
            .collect()
    }

    /// REQ: UPS-013 (ADR-264) — while a member has a closed breaker no backup is in a query's order,
    /// whatever the strategy: nothing a member does short of its breaker (a slow answer, an error
    /// that isn't enough to open it) puts one there. A half-open member beside a closed one, and
    /// an open one, change nothing.
    #[test]
    fn ups_013_backups_are_not_in_the_attempt_order_while_a_regular_member_is_closed() {
        let t = Instant::now();
        for strategy in ALL_STRATEGIES {
            // Every member closed.
            let g = Group::new("g", members(3, t), strategy).with_backups(backups(2));
            for _ in 0..200 {
                let order = ids(&g, t, None);
                assert!(order.iter().all(|id| *id < 11), "{strategy:?}: {order:?}");
                assert_eq!(order.len(), 3, "{strategy:?}: {order:?}");
            }
            // One benched, one half-open (the probe), one closed.
            let ups = members(3, t);
            open(&ups[0], t);
            open(&ups[1], t);
            let g = Group::new("g", ups, strategy).with_backups(backups(2));
            for round in 0..200 {
                let later = t + Duration::from_secs(11);
                let order = ids(&g, if round % 2 == 0 { t } else { later }, None);
                assert!(
                    order.iter().all(|id| *id < 11),
                    "{strategy:?} round {round}: {order:?}"
                );
            }
        }
    }

    /// REQ: UPS-013 (ADR-264) — a backup that is benched is not asked for admission while a member
    /// has a closed breaker: `admit` is not read-only (it turns an open breaker half-open and takes
    /// its probe), so no query may touch it. After its backoff it is still open.
    #[test]
    fn ups_013_a_backup_keeps_its_open_breaker_while_a_regular_member_is_closed() {
        let t = Instant::now();
        let bs = backups(1);
        open(&bs[0], t);
        let before = bs[0].health.snapshot();
        let g = Group::new("g", members(2, t), Strategy::Failover).with_backups(bs.clone());
        let later = t + Duration::from_secs(11);
        for _ in 0..10_000 {
            let _ = g.attempt_order(later, None);
        }
        let after = bs[0].health.snapshot();
        assert_eq!(after.breaker, Breaker::Open, "no query took its probe");
        assert_eq!(after.requests, before.requests);
        // Once every member is benched, the same call takes it: the probe goes to the backup.
        let benched = members(2, t);
        for m in &benched {
            open(m, t + Duration::from_secs(5));
        }
        let g = Group::new("g", benched, Strategy::Failover).with_backups(bs.clone());
        let order = g.attempt_order(later, None);
        assert_eq!(order.attempts[0].up.id, 11);
        assert!(order.attempts[0].hedge_now, "a probe is hedged at once");
        assert_eq!(bs[0].health.snapshot().breaker, Breaker::HalfOpen);
    }

    /// REQ: UPS-013 (ADR-264) — with no member closed, the backups come after the members' probes
    /// and before the benched members, in their listed order, whatever the strategy (and `wrr`'s
    /// state, sized to the members, is never indexed by a backup).
    #[test]
    fn ups_013_every_regular_member_benched_the_backups_come_next_in_listed_order() {
        let t = Instant::now();
        for strategy in ALL_STRATEGIES {
            // Every member open: the backups lead, then the members as last resorts.
            let ups = members(3, t);
            for m in &ups {
                open(m, t);
            }
            let g = Group::new("g", ups, strategy).with_backups(backups(2));
            for _ in 0..50 {
                assert_eq!(ids(&g, t, None), [11, 12, 1, 2, 3], "{strategy:?}");
            }
            // A probe leads, then the backups, then the benched member (member 2 is open longer).
            let ups = members(2, t);
            open(&ups[0], t);
            open(&ups[1], t + Duration::from_secs(5));
            let g = Group::new("g", ups, strategy).with_backups(backups(2));
            let later = t + Duration::from_secs(11);
            let order = g.attempt_order(later, None);
            let got: Vec<(u16, bool)> = order
                .attempts
                .iter()
                .map(|a| (a.up.id, a.hedge_now))
                .collect();
            assert_eq!(
                got,
                [(1, true), (11, false), (12, false), (2, true)],
                "{strategy:?}"
            );
        }
        // A benched backup is a last resort among the backups: the closed one leads.
        let ups = members(2, t);
        for m in &ups {
            open(m, t);
        }
        let bs = backups(2);
        open(&bs[0], t);
        let g = Group::new("g", ups, Strategy::Failover).with_backups(bs);
        let order = ids(&g, t, None);
        assert_eq!(order[0], 12, "{order:?}");
        assert_eq!(order.len(), 4);
    }

    /// REQ: UPS-013 (ADR-264) — the member a bogus answer's retry leaves out counts by its own
    /// breaker: it just answered, so it is closed, and the retry never reaches a backup, also when
    /// the other members' breakers opened between `another_closed` and the order. One whose breaker
    /// opened since is benched: the backups are eligible, and the left-out member is not asked.
    #[test]
    fn ups_013_a_left_out_member_is_never_replaced_by_a_backup() {
        let t = Instant::now();
        let make = || Group::new("g", members(2, t), Strategy::Failover).with_backups(backups(1));
        // The retry as `another_closed` saw it: member 2 is closed.
        let g = make();
        assert!(g.another_closed(1));
        assert_eq!(ids(&g, t, Some(1)), [2]);
        // The race: member 2's breaker opens before the order is built. Member 1, left out,
        // is closed: no backup, the benched member is the last resort, as before.
        let g = make();
        assert!(g.another_closed(1));
        open(&g.members()[1], t);
        assert_eq!(ids(&g, t, Some(1)), [2]);
        // The left-out member is itself benched now (and so is the other): the backup is eligible.
        let g = make();
        open(&g.members()[0], t);
        open(&g.members()[1], t);
        assert_eq!(ids(&g, t, Some(1)), [11, 2]);
        // The left-out member is benched and the other is closed: that member answers alone.
        let g = make();
        open(&g.members()[0], t);
        assert_eq!(ids(&g, t, Some(1)), [2]);
        // A backup left out is not asked, nor is it a reason to ask the others.
        let g = make();
        open(&g.members()[0], t);
        open(&g.members()[1], t);
        assert_eq!(ids(&g, t, Some(11)), [1, 2]);
    }

    /// REQ: UPS-013, UPS-006 (ADR-165, ADR-264) — the last member with a closed breaker of the whole
    /// order is patient: a regular one while a member is closed (a backup is not in the order),
    /// else the last closed backup; a benched backup, a probe and a last resort are never.
    #[test]
    fn ups_013_the_last_closed_member_of_the_whole_order_is_patient() {
        let t = Instant::now();
        let g = Group::new("f", members(3, t), Strategy::Failover).with_backups(backups(2));
        assert_eq!(patience(&g, t), [(1, false), (2, false), (3, true)]);
        let ups = members(3, t);
        for m in &ups {
            open(m, t);
        }
        let g = Group::new("f", ups.clone(), Strategy::Failover).with_backups(backups(2));
        assert_eq!(
            patience(&g, t),
            [(11, false), (12, true), (1, false), (2, false), (3, false)]
        );
        let bs = backups(2);
        open(&bs[1], t);
        let g = Group::new("f", ups, Strategy::Failover).with_backups(bs);
        let p = patience(&g, t);
        assert_eq!(p[0], (11, true), "{p:?}");
        assert!(p[1..].iter().all(|&(_, patient)| !patient), "{p:?}");
    }

    /// REQ: UPS-013, UPS-005 (ADR-264) — `parallel_fanout` counts members: backups never race. With
    /// a member closed the order has no backup and races its `fanout` members as before; with the
    /// members benched, a probe is raced alone, and the backups follow it one at a time.
    #[test]
    fn ups_013_parallel_fanout_counts_regular_members_only() {
        let t = Instant::now();
        let g = Group::new("p", members(3, t), Strategy::Parallel { fanout: 2 })
            .with_backups(backups(2));
        assert_eq!(g.attempt_order(t, None).racing, 2);
        // Members 1 and 2 are probes at t + 11 s (the first order takes the probes) and 3 is benched.
        let ups = members(3, t);
        open(&ups[0], t);
        open(&ups[1], t);
        open(&ups[2], t + Duration::from_secs(5));
        let g = Group::new("p", ups, Strategy::Parallel { fanout: 2 }).with_backups(backups(2));
        let later = t + Duration::from_secs(11);
        let order = g.attempt_order(later, None);
        let got: Vec<u16> = order.attempts.iter().map(|a| a.up.id).collect();
        assert_eq!(got.len(), 5, "{got:?}");
        assert_eq!(
            order.racing, 2,
            "the two probes race, not a backup: {got:?}"
        );
        assert!(got[..2].iter().all(|id| *id < 11), "{got:?}");
        // One probe only: it is raced alone, and the first backup is not part of the race.
        let ups = members(2, t);
        open(&ups[0], t);
        open(&ups[1], t + Duration::from_secs(5));
        let g = Group::new("p", ups, Strategy::Parallel { fanout: 2 }).with_backups(backups(2));
        let order = g.attempt_order(later, None);
        assert_eq!(order.racing, 1);
        assert_eq!(order.attempts[1].up.id, 11);
        // Nothing is ready: no race, the first backup starts alone.
        let ups = members(2, t);
        for m in &ups {
            open(m, t);
        }
        let g = Group::new("p", ups, Strategy::Parallel { fanout: 2 }).with_backups(backups(2));
        let order = g.attempt_order(t, None);
        assert_eq!(order.racing, 0);
        assert_eq!(order.attempts[0].up.id, 11);
    }

    /// REQ: UPS-013 (ADR-264) — with every member and every backup benched, all are asked at once
    /// (the last resort that `spec/04` §5 has for a group with no member left): a benched backup
    /// is asked too.
    #[test]
    fn ups_013_every_member_and_backup_benched_all_are_tried_at_once() {
        let t = Instant::now();
        let ups = members(2, t);
        let bs = backups(2);
        for m in ups.iter().chain(&bs) {
            open(m, t);
        }
        let g = Group::new("g", ups, Strategy::Failover).with_backups(bs);
        let order = g.attempt_order(t, None);
        assert_eq!(order.attempts.len(), 4);
        assert!(order.attempts.iter().all(|a| a.hedge_now && !a.patient));
    }

    /// REQ: UPS-013, DNS-015 (ADR-264) — a backup that sends clients' subnets makes the group's
    /// answers cached per subnet, as a member that does (configuration refuses it all the same).
    #[test]
    fn ups_013_ecs_client_covers_the_backups() {
        let ep = Endpoint::parse("udp://192.0.2.9:53").unwrap();
        let opts = crate::upstream::UpstreamOptions {
            ecs_client: true,
            ..crate::upstream::UpstreamOptions::default()
        };
        let sends = Arc::new(
            Upstream::build(20, "s", ep, &opts, &crate::tls::TlsOptions::default()).unwrap(),
        );
        let t = Instant::now();
        let g = Group::new("g", members(1, t), Strategy::Failover);
        assert!(!g.ecs_client());
        assert!(!g.with_backups(backups(1)).ecs_client());
        let g = Group::new("g", members(1, t), Strategy::Failover).with_backups(vec![sends]);
        assert!(g.ecs_client());
    }

    /// REQ: UPS-013, OBS-011 (ADR-264) — the gauge: a group runs on its backup while it has backups
    /// and no member has a closed breaker (half-open is benched); a group without backups never does.
    /// The counter: only a backup's win is counted, for this group.
    #[test]
    fn obs_011_a_group_is_on_its_backup_only_while_every_member_is_benched() {
        let t = Instant::now();
        let ups = members(2, t);
        let g = Group::new("g", ups.clone(), Strategy::Failover).with_backups(backups(1));
        assert!(!g.on_backup());
        open(&ups[0], t);
        assert!(!g.on_backup(), "one member is still closed");
        open(&ups[1], t);
        assert!(g.on_backup());
        // After the backoff the first order makes member 1's breaker half-open: still benched.
        let _ = g.attempt_order(t + Duration::from_secs(11), None);
        assert_eq!(ups[0].health.snapshot().breaker, Breaker::HalfOpen);
        assert!(g.on_backup());
        let none = Group::new("n", members(1, t), Strategy::Failover);
        open(&none.members()[0], t);
        assert!(!none.on_backup(), "no backups");

        assert_eq!(g.backup_answers(), 0);
        g.note_answer(1);
        g.note_answer(2);
        g.note_answer(0);
        assert_eq!(g.backup_answers(), 0, "a member's win is not a backup's");
        g.note_answer(11);
        g.note_answer(11);
        assert_eq!(g.backup_answers(), 2);
        none.note_answer(11);
        assert_eq!(none.backup_answers(), 0);
    }

    /// REQ: UPS-013, NFR-001 (ADR-264) — a group's attempt order costs the same number of
    /// allocations with a backup configured as without, while a member is closed (every query that
    /// matters): the backup is not looked at beyond an `is_empty` on a local.
    #[test]
    fn ups_013_attempt_order_allocates_no_more_with_a_backup_than_without() {
        let t = Instant::now();
        let plain = Group::new("a", members(3, t), Strategy::Failover);
        let with = Group::new("b", members(3, t), Strategy::Failover).with_backups(backups(2));
        // Warm up: the first call may set up thread-local state.
        for g in [&plain, &with] {
            let _ = g.attempt_order(t, None);
        }
        let count = |g: &Group| {
            allocation_counter::measure(|| {
                for _ in 0..1000 {
                    let order = g.attempt_order(t, None);
                    std::hint::black_box(&order);
                    drop(order);
                }
            })
        };
        let (a, b) = (count(&plain), count(&with));
        assert!(a.count_total > 0, "the counter works: {a:?}");
        assert_eq!(a.count_total, b.count_total, "{a:?} vs {b:?}");
        assert_eq!(a.bytes_total, b.bytes_total, "{a:?} vs {b:?}");
    }

    const SEC: Duration = Duration::from_secs(1);

    /// A group of `n` members and `b` backups (ids 11, 12, ...), and a `now` taken after it was
    /// built: the group's clock starts at its construction, so an instant read before it is
    /// before the start of every deadline (and a deadline "to the nanosecond" would be off by
    /// the time the build took).
    fn tested(n: u16, b: u16, strategy: Strategy) -> (Group, Instant) {
        let t = Instant::now();
        let g = Group::new("g", members(n, t), strategy).with_backups(backups(b));
        (g, Instant::now())
    }

    /// `(id, hedge_now)` at each position of the attempt order.
    fn hedging(g: &Group, now: Instant, without: Option<u16>) -> Vec<(u16, bool)> {
        g.attempt_order(now, without)
            .attempts
            .iter()
            .map(|a| (a.up.id, a.hedge_now))
            .collect()
    }

    /// REQ: UPS-014 (ADR-277) — during a failover test the backups come first, in their listed
    /// order, and the regular members after them as last resorts (asked together once the order
    /// reaches the first of them), whatever the strategy; the last backup is the patient one; the
    /// strategy's counters (`rr`, `wrr`) don't move while no half-open probe is in the order; and
    /// `parallel` races nothing.
    #[test]
    fn ups_014_a_test_asks_backups_first_and_members_as_last_resorts_for_every_strategy() {
        for strategy in ALL_STRATEGIES {
            let (g, now) = tested(3, 2, strategy);
            g.begin_failover_test(now, 60 * SEC).unwrap();
            for _ in 0..50 {
                assert_eq!(ids(&g, now, None), [11, 12, 1, 2, 3], "{strategy:?}");
            }
            assert_eq!(g.rr.load(Ordering::Relaxed), 0, "{strategy:?}: rr moved");
            assert!(
                g.wrr.lock().iter().all(|w| *w == 0),
                "{strategy:?}: wrr moved"
            );
            assert_eq!(g.attempt_order(now, None).racing, 0, "{strategy:?}");
            assert_eq!(
                hedging(&g, now, None),
                [(11, false), (12, false), (1, true), (2, true), (3, true)],
                "{strategy:?}: members are last resorts"
            );
            assert_eq!(
                patience(&g, now),
                [(11, false), (12, true), (1, false), (2, false), (3, false)],
                "{strategy:?}: the last closed backup is the patient one"
            );
        }
    }

    /// REQ: UPS-014 (ADR-277) — a half-open probe stays first, ahead of the backups, during a
    /// test (a member whose breaker opens after the test began is benched like in any group); the
    /// strategy counters then move exactly as they do for a group whose members are all benched.
    #[test]
    fn ups_014_a_half_open_probe_stays_ahead_of_the_backups_during_a_test() {
        for strategy in ALL_STRATEGIES {
            let (g, now) = tested(2, 2, strategy);
            g.begin_failover_test(now, 300 * SEC).unwrap();
            open(&g.members()[0], now);
            let later = now + 11 * SEC;
            assert_eq!(
                hedging(&g, later, None),
                [(1, true), (11, false), (12, false), (2, true)],
                "{strategy:?}"
            );
            // The control: the same two members benched, no test: the same order, the same counter.
            let t = Instant::now();
            let ups = members(2, t);
            open(&ups[0], t);
            open(&ups[1], t + 5 * SEC);
            let control = Group::new("c", ups, strategy).with_backups(backups(2));
            assert_eq!(
                hedging(&control, t + 11 * SEC, None),
                [(1, true), (11, false), (12, false), (2, true)],
                "{strategy:?}: control"
            );
            assert_eq!(
                g.rr.load(Ordering::Relaxed),
                control.rr.load(Ordering::Relaxed),
                "{strategy:?}: as for a group whose members are all benched"
            );
        }
    }

    /// REQ: UPS-014 (ADR-277) — a backup that is benched joins the last resorts with the members:
    /// the closed backup leads, and the benched one is the last of the order (it failed most
    /// recently).
    #[test]
    fn ups_014_a_benched_backup_joins_the_last_resorts() {
        let (g, now) = tested(3, 2, Strategy::Failover);
        g.begin_failover_test(now, 60 * SEC).unwrap();
        open(&g.backups()[0], now);
        assert_eq!(ids(&g, now, None), [12, 1, 2, 3, 11]);
        assert_eq!(
            hedging(&g, now, None),
            [(12, false), (1, true), (2, true), (3, true), (11, true)]
        );
    }

    /// REQ: UPS-014, UPS-013 (ADR-277, ADR-264) — a member the query leaves out (a bogus answer's
    /// retry) gets no attempt, not even as a last resort, during a test either; the others are last
    /// resorts behind the backups. In a group of one the left-out member leaves `closed` empty, and
    /// the backups are in the order only because the test is.
    #[test]
    fn ups_014_a_left_out_member_gets_no_attempt_during_a_test() {
        let (g, now) = tested(3, 2, Strategy::Failover);
        assert_eq!(ids(&g, now, Some(2)), [1, 3], "no test: members only");
        g.begin_failover_test(now, 60 * SEC).unwrap();
        assert_eq!(ids(&g, now, Some(2)), [11, 12, 1, 3]);
        // A group of one: the left-out member is closed, so without a test no backup is eligible
        // (the pin of `ups_013_a_left_out_member_is_never_replaced_by_a_backup`).
        let (one, now) = tested(1, 2, Strategy::Failover);
        assert_eq!(ids(&one, now, Some(1)), Vec::<u16>::new());
        one.begin_failover_test(now, 60 * SEC).unwrap();
        assert_eq!(ids(&one, now, Some(1)), [11, 12]);
    }

    /// REQ: UPS-014, DNS-011 (ADR-277, ADR-201) — the retry of a bogus answer that came from a
    /// backup (the usual answerer during a test) leaves that backup out: the other backups come
    /// first, then the members as last resorts; with one backup, the members alone.
    #[test]
    fn ups_014_the_backup_a_retry_leaves_out_gets_no_attempt() {
        let (g, now) = tested(2, 2, Strategy::Failover);
        g.begin_failover_test(now, 60 * SEC).unwrap();
        assert_eq!(ids(&g, now, Some(11)), [12, 1, 2]);
        let (g, now) = tested(2, 1, Strategy::Failover);
        g.begin_failover_test(now, 60 * SEC).unwrap();
        assert_eq!(ids(&g, now, Some(11)), [1, 2]);
        assert!(
            g.attempt_order(now, Some(11))
                .attempts
                .iter()
                .all(|a| a.hedge_now)
        );
    }

    /// REQ: UPS-014 (ADR-277) — a test ends at its deadline to the nanosecond: the instant before
    /// it the backups lead and the time left is 1 ns; at the deadline the order is the usual one.
    #[test]
    fn ups_014_the_test_ends_at_its_deadline_to_the_nanosecond() {
        let (g, now) = tested(3, 2, Strategy::Failover);
        let deadline = g.begin_failover_test(now, 60 * SEC).unwrap();
        assert_eq!(deadline.saturating_duration_since(now), 60 * SEC);
        assert_eq!(g.failover_test_left(now), Some(60 * SEC));
        let last = deadline.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(ids(&g, last, None), [11, 12, 1, 2, 3]);
        assert_eq!(g.failover_test_left(last), Some(Duration::from_nanos(1)));
        assert_eq!(ids(&g, deadline, None), [1, 2, 3]);
        assert_eq!(g.failover_test_left(deadline), None);
        // Ended by hand: the order is the usual one at once, and a second end is harmless.
        let (g, now) = tested(3, 2, Strategy::Failover);
        g.begin_failover_test(now, 60 * SEC).unwrap();
        g.end_failover_test();
        assert_eq!(ids(&g, now, None), [1, 2, 3]);
        assert_eq!(g.failover_test_left(now), None);
        g.end_failover_test();
    }

    /// REQ: UPS-014 (ADR-277) — a deadline that has run out never blocks a new test (it is
    /// replaced), a running one does; ending lets another begin.
    #[test]
    fn ups_014_a_stale_deadline_does_not_block_a_new_test() {
        let (g, now) = tested(2, 1, Strategy::Failover);
        let first = g.begin_failover_test(now, 15 * SEC).unwrap();
        let just_before = first.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(
            g.begin_failover_test(now + 14 * SEC, 15 * SEC),
            Err(TestRefusal::AlreadyRunning)
        );
        assert_eq!(
            g.begin_failover_test(just_before, SEC),
            Err(TestRefusal::AlreadyRunning),
            "a nanosecond before the deadline it still runs"
        );
        let second = g.begin_failover_test(first, 20 * SEC).unwrap();
        assert_eq!(second, first + 20 * SEC, "replaced at the deadline");
        let before_second = second.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(ids(&g, before_second, None), [11, 1, 2]);
        assert_eq!(
            g.begin_failover_test(first, 20 * SEC),
            Err(TestRefusal::AlreadyRunning)
        );
        g.end_failover_test();
        assert!(g.begin_failover_test(first, 20 * SEC).is_ok());
    }

    /// REQ: UPS-014 (ADR-277) — the engine caps a test at 300 seconds whatever the caller asked
    /// (the API's range is not the only bound), and holds it for at least a nanosecond.
    #[test]
    fn ups_014_the_engine_caps_a_test_at_300_seconds() {
        assert_eq!(FAILOVER_TEST_MAX, Duration::from_secs(300));
        for asked in [
            Duration::from_secs(301),
            Duration::from_secs(3600),
            Duration::MAX,
        ] {
            let (g, now) = tested(2, 1, Strategy::Failover);
            let deadline = g.begin_failover_test(now, asked).unwrap();
            assert_eq!(deadline, now + FAILOVER_TEST_MAX, "{asked:?}");
            assert_eq!(g.failover_test_left(now), Some(FAILOVER_TEST_MAX));
            assert_eq!(ids(&g, deadline, None), [1, 2], "{asked:?}: over at 300 s");
        }
        let (g, now) = tested(2, 1, Strategy::Failover);
        let deadline = g.begin_failover_test(now, Duration::ZERO).unwrap();
        assert_eq!(deadline, now + Duration::from_nanos(1));
        assert_eq!(g.failover_test_left(now), Some(Duration::from_nanos(1)));
        assert_eq!(
            ids(&g, now, None),
            [11, 1, 2],
            "a zero-length test still holds an instant"
        );
        assert_eq!(ids(&g, deadline, None), [1, 2]);
    }

    /// REQ: UPS-014 (ADR-277) — without a test the order is what it was: no backup, the members in
    /// their strategy's order, and the counters of the strategy move (the control of the counter
    /// assertions above); after a test it is the same again.
    #[test]
    fn ups_014_without_a_test_the_order_is_unchanged() {
        for strategy in ALL_STRATEGIES {
            let (g, now) = tested(3, 2, strategy);
            for _ in 0..50 {
                let mut order = ids(&g, now, None);
                order.sort_unstable();
                assert_eq!(order, [1, 2, 3], "{strategy:?}");
            }
            if strategy == Strategy::RoundRobin {
                assert_eq!(g.rr.load(Ordering::Relaxed), 50, "rr moves without a test");
            }
            g.begin_failover_test(now, 60 * SEC).unwrap();
            g.end_failover_test();
            let mut order = ids(&g, now, None);
            order.sort_unstable();
            assert_eq!(order, [1, 2, 3], "{strategy:?}: after a test");
        }
        let (g, now) = tested(3, 2, Strategy::Failover);
        assert_eq!(ids(&g, now, None), [1, 2, 3]);
        assert_eq!(g.failover_test_left(now), None);
    }

    /// REQ: UPS-014 (ADR-277) — a test is refused for a group without backups, with a regular
    /// member whose breaker is open or half-open (naming it), and with no backup whose breaker is
    /// closed (naming them); a refusal stores nothing.
    #[test]
    fn ups_014_begin_refuses_without_backups_with_a_benched_member_and_without_a_closed_backup() {
        let t = Instant::now();
        let plain = Group::new("p", members(2, t), Strategy::Failover);
        let now = Instant::now();
        assert_eq!(
            plain.begin_failover_test(now, 60 * SEC),
            Err(TestRefusal::NoBackups)
        );
        assert_eq!(plain.failover_test_left(now), None);

        let (g, now) = tested(2, 1, Strategy::Failover);
        open(&g.members()[1], now);
        assert_eq!(
            g.begin_failover_test(now, 60 * SEC),
            Err(TestRefusal::MemberNotClosed(vec!["u2".to_owned()]))
        );
        // After its backoff the next order makes it half-open (the probe): still not closed.
        let later = now + 11 * SEC;
        let _ = g.attempt_order(later, None);
        assert_eq!(g.members()[1].health.snapshot().breaker, Breaker::HalfOpen);
        assert_eq!(
            g.begin_failover_test(later, 60 * SEC),
            Err(TestRefusal::MemberNotClosed(vec!["u2".to_owned()]))
        );
        assert_eq!(g.failover_test_left(later), None, "nothing stored");

        let (g, now) = tested(2, 2, Strategy::Failover);
        for b in g.backups() {
            open(b, now);
        }
        assert_eq!(
            g.begin_failover_test(now, 60 * SEC),
            Err(TestRefusal::NoBackupClosed(vec![
                "u11".to_owned(),
                "u12".to_owned()
            ]))
        );
        assert_eq!(g.failover_test_left(now), None);
        assert_eq!(ids(&g, now, None), [1, 2]);
        // One closed backup is enough.
        let (g, now) = tested(2, 2, Strategy::Failover);
        open(&g.backups()[0], now);
        assert!(g.begin_failover_test(now, 60 * SEC).is_ok());
    }

    /// REQ: UPS-014, NFR-001 (ADR-277) — a group's attempt order costs the same number of
    /// allocations whether or not a test deadline is stored in it (one that has run out, here: the
    /// state of every group with backups after its first test), and exactly one more per query, a
    /// vector for the last resorts, while a test holds it: 1000 orders, 3 regular members and 2
    /// backups. A group without backups never reads the deadline at all (the `is_empty` of
    /// `ups_013_attempt_order_allocates_no_more_with_a_backup_than_without`).
    #[test]
    fn ups_014_attempt_order_allocates_no_more_with_a_test_deadline_stored_than_without() {
        let t = Instant::now();
        let make = || Group::new("a", members(3, t), Strategy::Failover).with_backups(backups(2));
        let (plain, stored, during) = (make(), make(), make());
        let now = Instant::now();
        stored
            .begin_failover_test(now, Duration::from_nanos(1))
            .unwrap();
        during.begin_failover_test(now, 60 * SEC).unwrap();
        let later = now + SEC;
        // Warm up: the first call may set up thread-local state.
        for g in [&plain, &stored, &during] {
            let _ = g.attempt_order(later, None);
        }
        let count = |g: &Group, at: Instant| {
            allocation_counter::measure(|| {
                for _ in 0..1000 {
                    let order = g.attempt_order(at, None);
                    std::hint::black_box(&order);
                    drop(order);
                }
            })
        };
        let (a, b) = (count(&plain, later), count(&stored, later));
        assert!(a.count_total > 0, "the counter works: {a:?}");
        assert_eq!(a.count_total, b.count_total, "{a:?} vs {b:?}");
        assert_eq!(a.bytes_total, b.bytes_total, "{a:?} vs {b:?}");
        // During a test: the closed members move to a vector of last resorts (one allocation, 32
        // bytes for up to four entries), and the order has five attempts (80 bytes) not three (48).
        let c = count(&during, now);
        eprintln!(
            "ups_014 allocation counts per 1000 orders: without a test {} allocations {} bytes, \
             deadline stored {} allocations {} bytes, during a test {} allocations {} bytes",
            a.count_total,
            a.bytes_total,
            b.count_total,
            b.bytes_total,
            c.count_total,
            c.bytes_total
        );
        assert_eq!(c.count_total, a.count_total + 1000, "{a:?} vs {c:?}");
        assert_eq!(
            c.bytes_total,
            a.bytes_total + 1000 * (32 + 32),
            "{a:?} vs {c:?}"
        );
    }
}
