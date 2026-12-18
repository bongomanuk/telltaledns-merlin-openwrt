//! Upstream transports, pools, strategies, health checks, and breakers.
//!
//! Part of TelltaleDNS. See `spec/02-architecture.md` §2 and `spec/04`.
//!
//! - [`Upstream`]: one server and its [`health::Health`] (EWMA, rolling window, breaker).
//! - [`Group`]: members + a strategy; [`Group::resolve`] retries within a time budget and
//!   hedges slow attempts (ADR-013).
//! - [`Router`]: picks a group per query (suffix / client group / qtype routes).

// REQ: NFR-003 — no unsafe outside telltale-net.
#![forbid(unsafe_code)]

mod bootstrap;
mod conn;
pub mod dnscrypt;
pub mod dnssec;
/// REQ: DNS-011 (ADR-184)
mod dnssec_ds_shape;
/// REQ: DNS-011, NFR-001, NFR-004 (ADR-230)
mod dnssec_prefetch;
/// REQ: DNS-011, NFR-001 (ADR-217)
mod dnssec_questions;
mod doh;
mod doh3;
mod doq;
mod endpoint;
mod group;
pub mod health;
mod nsec;
/// REQ: UPS-011 (T7.16)
mod plugin;
pub mod presets;
/// REQ: UPS-010 (T7.16)
pub mod proxy;
mod router;
mod tls;
mod upstream;

use std::sync::Arc;
use std::time::{Duration, Instant};

pub use bootstrap::Bootstrap;
pub use conn::{Close, ConnSnapshot, ConnStats};
pub use endpoint::{Endpoint, Host, Protocol};
pub use group::{Answer, FAILOVER_TEST_MAX, Group, ResolveError, Strategy, TestRefusal};
pub use router::{Router, Selection, parse_qtype};
pub use tls::{TlsOptions, UpstreamTls, spki_pin, tbs_hash};
pub use upstream::{
    Exchange, ExchangeError, ExchangeObserver, Question, Upstream, UpstreamOptions, client_subnet,
    encode_query, is_own_loop_tag, matches_query, set_exchange_observer, set_node_tag,
};

/// Total time budget per client query (`spec/02` §8.3).
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(2);

/// Interval for active health checks (`spec/04` §5).
pub const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// REQ: UPS-006 (ADR-232) — how often [`active_health_checks`] looks at the upstreams whose
/// breaker isn't closed: the check that probes one starts within this of its backoff running
/// out (a query used to take the probe at once, so a recovery is at most this much later).
pub const BENCH_CHECK_TICK: Duration = Duration::from_millis(250);

/// REQ: UPS-006 (ADR-232) — an active check loop's claim on the upstreams it looks after
/// ([`health::Health::watch`]), ended when the loop is dropped, as when it is aborted.
struct Watching(Vec<Arc<Upstream>>);

impl Watching {
    fn new(upstreams: Vec<Arc<Upstream>>) -> Self {
        for up in &upstreams {
            up.health.watch();
        }
        Self(upstreams)
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        for up in &self.0 {
            up.health.unwatch();
        }
    }
}

/// Periodically probes upstreams that haven't been used recently ([`Upstream::health_check`]:
/// the root's NS, or whether a stub zone's servers answer), so a recovered or idle upstream's
/// health stays current. Runs until the task is aborted.
///
/// REQ: UPS-006 (ADR-198, ADR-232) — an upstream whose breaker is open or half-open is also
/// checked, whether or not queries reach it, as soon as its backoff has run out (the loop looks
/// every [`BENCH_CHECK_TICK`], or every `interval` if that is shorter): the check is its
/// half-open probe, and a query isn't admitted to it as one meanwhile. The other upstreams are
/// still checked every `interval` when idle.
pub async fn active_health_checks(upstreams: Vec<Arc<Upstream>>, interval: Duration) {
    let step = interval.min(BENCH_CHECK_TICK);
    let mut tick = tokio::time::interval(step);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // How many ticks make an `interval` (rounded up): the idle check runs on every such tick.
    let per_sweep = interval
        .as_millis()
        .div_ceil(step.as_millis().max(1))
        .max(1);
    let watching = Watching::new(upstreams);
    let mut n: u128 = 0;
    loop {
        tick.tick().await;
        let now = Instant::now();
        let sweep = n.is_multiple_of(per_sweep);
        n = n.wrapping_add(1);
        for up in &watching.0 {
            let idle = sweep
                && up
                    .health
                    .last_used()
                    .is_none_or(|t| now.duration_since(t) >= interval);
            if idle || up.health.check_due(now) {
                let up = Arc::clone(up);
                tokio::spawn(async move { up.health_check().await });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{Breaker, Finished, Health, Outcome};

    const MS: Duration = Duration::from_millis(1);
    /// What a check that gets no answer takes: the attempt's timeout.
    const SILENT_CHECK: Duration = Duration::from_millis(400);

    /// How long after it answered again a benched upstream is noticed, when the check loop looks
    /// on every [`BENCH_CHECK_TICK`] (the loop's rule, in synthetic time: a check starts at the first
    /// tick at which [`Health::check_due`] says so, takes [`SILENT_CHECK`] while the upstream is
    /// still down and 5 ms once it is up). The upstream stopped answering at `t`, which three failures
    /// there opened its breaker with, and answers again from `back` after it.
    fn noticed_after(cap: Option<Duration>, t: Instant, back: Duration) -> Duration {
        let h = cap.map_or_else(Health::default, |c| Health::default().with_max_backoff(c));
        for _ in 0..3 {
            h.record_outcome(Outcome::Timeout, SILENT_CHECK, t);
        }
        assert_eq!(h.snapshot().breaker, Breaker::Open);
        let up_at = t + back;
        let mut busy_until = t;
        let mut n = 0u32;
        loop {
            n += 1;
            let now = t + BENCH_CHECK_TICK * n;
            assert!(now < up_at + Duration::from_secs(1000), "never noticed");
            if now < busy_until || !h.check_due(now) {
                continue;
            }
            let probe = h.begin_check(now);
            let (outcome, took) = if now >= up_at {
                (Outcome::Ok, 5 * MS)
            } else {
                (Outcome::Timeout, SILENT_CHECK)
            };
            busy_until = now + took;
            h.record_attempt(Finished {
                outcome,
                started: now,
                ended: busy_until,
                latency: took,
                probe,
            });
            if h.snapshot().breaker == Breaker::Closed {
                return busy_until.saturating_duration_since(up_at);
            }
        }
    }

    /// The most `noticed_after` gives for an upstream that answers again at any of 11 s, 18 s, ...
    /// 700 s after it went down.
    fn slowest(cap: Option<Duration>) -> Duration {
        let t = Instant::now();
        (0..99)
            .map(|k| noticed_after(cap, t, Duration::from_secs(11 + 7 * k)))
            .max()
            .unwrap_or_default()
    }

    /// REQ: UPS-006 (ADR-276) — `max_backoff_secs`: a benched upstream that answers again is closed
    /// by its check within the cap, one tick and the check's own time of the moment it did, whatever
    /// the length of the outage; at the default cap the same outages are noticed up to about 5 minutes
    /// late (the control: the sweep is not a vacuous one).
    #[test]
    fn ups_006_a_capped_upstream_is_noticed_within_its_cap_whatever_the_outage_length() {
        for secs in [10, 30, 60] {
            let cap = Duration::from_secs(secs);
            let slowest = slowest(Some(cap));
            assert!(
                slowest <= cap + BENCH_CHECK_TICK + SILENT_CHECK + 5 * MS,
                "cap {secs} s: noticed {slowest:?} after it answered"
            );
        }
        let by_default = slowest(None);
        assert!(
            by_default > Duration::from_secs(250),
            "without a cap the same outages wait up to 5 minutes: {by_default:?}"
        );
        assert!(by_default <= Duration::from_secs(300) + BENCH_CHECK_TICK + SILENT_CHECK + 5 * MS);
    }
}
