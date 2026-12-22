//! Client identification, groups, schedules, rate limiting, rewrites, and local data.
//!
//! Part of TelltaleDNS. See `spec/02-architecture.md` §2 and `spec/03` §3.

// REQ: NFR-003 — no unsafe outside telltale-net.
#![forbid(unsafe_code)]

pub mod clients;
pub mod cluster;
pub mod local;
pub mod quick;
pub mod ratelimit;
pub mod special;
pub mod workloads;

use std::net::IpAddr;

use telltale_config::Cidr;

pub use clients::{
    AnswerFilter, BlockPolicy, Client, ClientTable, Group, IdSource, Identity, Lockdown, MacEntry,
    MacFrom, MacTable, Neighbors, Pause, Rewrite, RewriteTarget,
};
pub use cluster::{
    ClusterName, ClusterNames, ClusterTarget, MAX_ADDRESSES, ZoneKey, ZoneSlot, ZoneView,
    cluster_names,
};
pub use local::{Hit, LoadReport, LocalData, MAX_CHASE, chases, reverse_name};
pub use quick::{QuickMatch, QuickRule, QuickRules, RuleScope, quick_ref};
pub use ratelimit::RateLimiter;
pub use special::{Special, classify};
pub use workloads::{GroupOrigin, Interval, Pod, Workload, WorkloadTable, Workloads};

/// True if `ip` may use the resolver (`spec/08` §6: refuse everyone outside these networks).
pub fn is_allowed(networks: &[Cidr], ip: IpAddr) -> bool {
    networks.iter().any(|n| n.contains(ip))
}
