//! Columnar query-log segment store and SQLite state.
//!
//! Part of TelltaleDNS. See `spec/02-architecture.md` §2 and `spec/06` §3–4.

// REQ: NFR-003 — no unsafe outside telltale-net.
#![forbid(unsafe_code)]

pub mod qlog;
pub mod rollup;
pub mod state;

/// Whether `e` says the volume (or its quota) is full: the one write failure an operator can fix
/// by freeing space. REQ: OBS-015 (ADR-297) — the query-log writer's `cause` is built from it, and
/// an API that stores something can use it to say so.
pub fn is_storage_full(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}
