//! REQ: API-002, OBS-010, OPS-011 (T59.3, ADR-292, ADR-261, ADR-179, ADR-156) — the one declared
//! list of what each field of a [`SinkConfig`] is, wherever credentials, host paths, or support
//! bundles touch it.
//!
//! [`SINK_FIELDS`] mirrors [`crate::alert_fields::ALERT_FIELDS`]. A test (`tests/sink_fields.rs`)
//! walks the JSON Schema of [`SinkConfig`] and fails when any field is missing or stale.

pub use crate::alert_fields::{Placement, Support};
use crate::schema::{SinkConfig, SinkKind};
use crate::types::SafeString;

/// Accessor returning the path of a credential file field on [`SinkConfig`].
pub type SinkFileOf = fn(&SinkConfig) -> Option<&SafeString>;

/// One field of [`SinkConfig`] and its security / redaction placement.
#[derive(Debug, Clone, Copy)]
pub struct SinkField {
    /// Field name as serialized in TOML and JSON.
    pub name: &'static str,
    /// How the API compares edits beside hidden credentials (ADR-261).
    pub placement: Placement,
    /// Support-package handling (ADR-156).
    pub support: Support,
    /// Whether this field is a list of values.
    pub list: bool,
    /// Set for fields naming a credential file (ADR-179).
    pub file: Option<SinkFileOf>,
}

fn token_file_of(s: &SinkConfig) -> Option<&SafeString> {
    s.token_file.as_ref()
}

fn headers_file_of(s: &SinkConfig) -> Option<&SafeString> {
    s.headers_file.as_ref()
}

fn tls_cert_file_of(s: &SinkConfig) -> Option<&SafeString> {
    s.tls_cert_file.as_ref()
}

fn tls_key_file_of(s: &SinkConfig) -> Option<&SafeString> {
    s.tls_key_file.as_ref()
}

use Placement::{Carrier, Routing, Tuning};
use Support::{Plain, Scan, Secret, Url, Word};

const FIELDS: [SinkField; 39] = [
    SinkField {
        name: "name",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "type",
        placement: Routing,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "enabled",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "node_only",
        placement: Routing,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "streams",
        placement: Tuning,
        support: Word,
        list: true,
        file: None,
    },
    SinkField {
        name: "path",
        placement: Routing,
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "max_bytes",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "keep",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "address",
        placement: Routing,
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "tls_ca",
        placement: Routing,
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "tls_ca_pem",
        placement: Routing,
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "tls_cert_file",
        placement: Routing,
        support: Scan,
        list: false,
        file: Some(tls_cert_file_of),
    },
    SinkField {
        name: "tls_key_file",
        placement: Routing,
        support: Scan,
        list: false,
        file: Some(tls_key_file_of),
    },
    SinkField {
        name: "tls_cert_pem",
        placement: Routing,
        // Scan, as `telltale-support`'s `classify.rs` has it: a certificate names hosts (its
        // SANs) and a server name is a host, so a support package scans both.
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "tls_key_pem",
        placement: Carrier,
        support: Secret,
        list: false,
        file: None,
    },
    SinkField {
        name: "tls_server_name",
        placement: Routing,
        // Scan, as `telltale-support`'s `classify.rs` has it: a certificate names hosts (its
        // SANs) and a server name is a host, so a support package scans both.
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "facility",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "url",
        placement: Carrier,
        support: Url,
        list: false,
        file: None,
    },
    SinkField {
        name: "format",
        placement: Routing,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "token",
        placement: Carrier,
        support: Secret,
        list: false,
        file: None,
    },
    SinkField {
        name: "token_file",
        placement: Routing,
        support: Scan,
        list: false,
        file: Some(token_file_of),
    },
    SinkField {
        name: "token_scheme",
        placement: Routing,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "headers",
        placement: Carrier,
        support: Secret,
        list: false,
        file: None,
    },
    SinkField {
        name: "headers_file",
        placement: Routing,
        support: Scan,
        list: false,
        file: Some(headers_file_of),
    },
    SinkField {
        name: "compression",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "use_proxy",
        placement: Routing,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "index",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "source",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "sourcetype",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "labels",
        placement: Tuning,
        support: Scan,
        list: false,
        file: None,
    },
    SinkField {
        name: "batch",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "flush_secs",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "max_buffer",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "spill_max_bytes",
        placement: Tuning,
        support: Plain,
        list: false,
        file: None,
    },
    SinkField {
        name: "statuses",
        placement: Tuning,
        support: Plain,
        list: true,
        file: None,
    },
    SinkField {
        name: "rcodes",
        placement: Tuning,
        support: Plain,
        list: true,
        file: None,
    },
    SinkField {
        name: "groups",
        placement: Tuning,
        support: Plain,
        list: true,
        file: None,
    },
    SinkField {
        name: "min_latency_ms",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
    SinkField {
        name: "sample_every",
        placement: Tuning,
        support: Word,
        list: false,
        file: None,
    },
];

/// Every field of [`SinkConfig`], in declaration order.
pub static SINK_FIELDS: &[SinkField] = &FIELDS;

const fn same(a: Placement, b: Placement) -> bool {
    a as u8 == b as u8
}

/// How many fields [`SINK_FIELDS`] places as `placement`.
#[must_use]
pub const fn count_placed(placement: Placement) -> usize {
    let mut found = 0;
    let mut i = 0;
    while i < FIELDS.len() {
        if same(FIELDS[i].placement, placement) {
            found += 1;
        }
        i += 1;
    }
    found
}

/// The names of the fields [`SINK_FIELDS`] places as `placement`, in declaration order.
#[must_use]
pub const fn names_placed<const N: usize>(placement: Placement) -> [&'static str; N] {
    let mut out = [""; N];
    let mut found = 0;
    let mut i = 0;
    while i < FIELDS.len() {
        if same(FIELDS[i].placement, placement) {
            out[found] = FIELDS[i].name;
            found += 1;
        }
        i += 1;
    }
    assert!(found == N, "N is not the number of fields placed there");
    out
}

/// The names of the fields on [`SinkConfig`] that name a credential file (ADR-179).
pub fn credential_file_names() -> impl Iterator<Item = &'static str> {
    SINK_FIELDS
        .iter()
        .filter(|f| f.file.is_some())
        .map(|f| f.name)
}

/// Whether `address` is a local Unix socket address (`unix://`, case-insensitive).
#[must_use]
pub fn is_unix_syslog_address(address: &str) -> bool {
    address
        .trim_start()
        .split_once("://")
        .is_some_and(|(s, _)| s.eq_ignore_ascii_case("unix"))
}

impl SinkConfig {
    /// Credential files named by this sink (`token_file`, `headers_file`), in declaration order.
    pub fn credential_files(&self) -> impl Iterator<Item = (&'static str, &SafeString)> + '_ {
        SINK_FIELDS.iter().filter_map(move |f| {
            f.file
                .and_then(|file_of| file_of(self))
                .map(|path| (f.name, path))
        })
    }

    /// REQ: API-002, OBS-010 (T59.3, ADR-180, ADR-284, ADR-292) — returns the field name that
    /// binds this sink to a host filesystem path (`type = "file"`, `path`, `unix://` syslog
    /// `address`, or `tls_ca` file path), which can only be configured in the config file.
    #[must_use]
    pub fn host_path_field(&self) -> Option<&'static str> {
        if self.kind == SinkKind::File {
            return Some("type");
        }
        if self.path.is_some() {
            return Some("path");
        }
        if self.address.as_deref().is_some_and(is_unix_syslog_address) {
            return Some("address");
        }
        if self.tls_ca.is_some() {
            return Some("tls_ca");
        }
        None
    }
}
