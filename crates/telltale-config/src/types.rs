//! Validated scalar types shared by the config schema.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A string that contains no control characters (newlines, tabs, NUL, DEL, ...).
///
/// REQ: 08 §6 — config values with newlines/control characters are rejected at the schema
/// layer, which closes the newline-injection class of bugs at the source.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SafeString(String);

impl SafeString {
    /// Validates and wraps `s`.
    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        if let Some(c) = s.chars().find(|c| c.is_control()) {
            return Err(format!(
                "control character U+{:04X} is not allowed",
                u32::from(c)
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SafeString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SafeString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SafeString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for SafeString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&'static str> for SafeString {
    /// For compile-time constants only; panics in debug builds on control characters.
    fn from(s: &'static str) -> Self {
        debug_assert!(!s.chars().any(char::is_control));
        Self(s.to_owned())
    }
}

impl Serialize for SafeString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SafeString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        SafeString::new(s).map_err(de::Error::custom)
    }
}

impl JsonSchema for SafeString {
    fn schema_name() -> Cow<'static, str> {
        "SafeString".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[^\\u0000-\\u001F\\u007F-\\u009F]*$"
        })
    }
}

/// REQ: OBS-010 (T59.6, ADR-292) — a multi-line PEM block string that permits LF/CR line breaks
/// (`\n`, `\r`) while rejecting all other control characters (NUL, tab, ESC, C1, ...).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PemString(String);

impl PemString {
    /// Validates and wraps `s`, allowing `\n` and `\r` for PEM line breaks.
    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        if let Some(c) = s
            .chars()
            .find(|c| c.is_control() && !matches!(c, '\n' | '\r'))
        {
            return Err(format!(
                "control character U+{:04X} is not allowed",
                u32::from(c)
            ));
        }
        Ok(Self(normalize_pem_text(&s)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// REQ: OBS-010, API-002 (T59.6, ADR-292) — PEM text in the one form it is kept in: text that
/// holds a `-----BEGIN ` marker has CRLF read as LF, no space or line break before or after it, and
/// one line break at the end; one that arrived on one line is first reflowed into lines
/// ([`reflow_one_line_pem`]). Anything else is returned as it was written. The same text is the
/// same however it was pasted or read back, so a value written back as it was read is the value
/// stored.
#[must_use]
pub fn normalize_pem_text(s: &str) -> String {
    if let Some(lines) = reflow_one_line_pem(s) {
        return lines;
    }
    if s.contains("-----BEGIN ") && s.contains("-----END ") {
        return format!("{}\n", s.replace("\r\n", "\n").trim());
    }
    s.to_owned()
}

/// REQ: OBS-010 (T59.6, ADR-292) — PEM text that arrived on one line (a single-line input drops
/// the line breaks of what is pasted into it) as the usual lines: the `-----BEGIN x-----` and
/// `-----END x-----` lines with the base64 between them in lines of 64 characters. `None` when
/// the text already has line breaks, or doesn't hold complete BEGIN/END pairs, so it is kept as
/// it was written and fails later, where a PEM is parsed.
fn reflow_one_line_pem(s: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const DASHES: &str = "-----";
    if s.contains(['\n', '\r']) || !s.contains(BEGIN) {
        return None;
    }
    let mut out = String::with_capacity(s.len() + s.len() / 32);
    let mut rest = s.trim();
    while !rest.is_empty() {
        let after = rest.strip_prefix(BEGIN)?;
        let (label, after) = after.split_once(DASHES)?;
        let (body, after) = after.split_once(END)?;
        let after = after.strip_prefix(label)?.strip_prefix(DASHES)?;
        let body: Vec<char> = body.chars().filter(|c| !c.is_whitespace()).collect();
        out.push_str(BEGIN);
        out.push_str(label);
        out.push_str(DASHES);
        out.push('\n');
        for line in body.chunks(64) {
            out.extend(line);
            out.push('\n');
        }
        out.push_str(END);
        out.push_str(label);
        out.push_str(DASHES);
        out.push('\n');
        rest = after.trim_start();
    }
    Some(out)
}

impl Deref for PemString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PemString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// REQ: OBS-010, API-005 (ADR-292) — `Debug` prints the length only: a `PemString` can be a
/// private key, and `SinkConfig` (which derives `Debug`) holds one.
impl fmt::Debug for PemString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PemString({} bytes)", self.0.len())
    }
}

impl fmt::Display for PemString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PemString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PemString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PemString::new(s).map_err(de::Error::custom)
    }
}

impl JsonSchema for PemString {
    fn schema_name() -> Cow<'static, str> {
        "PemString".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[^\\u0000-\\u0009\\u000B-\\u000C\\u000E-\\u001F\\u007F-\\u009F]*$"
        })
    }
}

/// A byte count, written either as an integer (`33554432`) or with a unit
/// (`"32MiB"`, `"2 GiB"`, `"500MB"`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ByteSize(pub u64);

const KIB: u64 = 1024;
const MIB: u64 = KIB * 1024;
const GIB: u64 = MIB * 1024;
const TIB: u64 = GIB * 1024;

impl ByteSize {
    pub const fn mib(n: u64) -> Self {
        Self(n * MIB)
    }
    pub const fn gib(n: u64) -> Self {
        Self(n * GIB)
    }
    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// Parses `"123"`, `"64KiB"`, `"32 MiB"`, `"2GiB"`, `"500MB"` (decimal units are powers of 1000).
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = s.split_at(split);
        if num.is_empty() {
            return Err(format!(
                "invalid size `{s}`: expected a number with optional unit"
            ));
        }
        let n: u64 = num
            .parse()
            .map_err(|e| format!("invalid size `{s}`: {e}"))?;
        let mult = match unit.trim() {
            "" | "B" => 1,
            "KiB" | "K" | "k" => KIB,
            "MiB" | "M" => MIB,
            "GiB" | "G" => GIB,
            "TiB" | "T" => TIB,
            "KB" | "kB" => 1_000,
            "MB" => 1_000_000,
            "GB" => 1_000_000_000,
            "TB" => 1_000_000_000_000,
            other => {
                return Err(format!(
                    "invalid size unit `{other}` (use B, KiB, MiB, GiB, TiB, KB, MB, GB, TB)"
                ));
            }
        };
        n.checked_mul(mult)
            .map(Self)
            .ok_or_else(|| format!("size `{s}` overflows u64"))
    }
}

impl fmt::Debug for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        for (unit, size) in [("TiB", TIB), ("GiB", GIB), ("MiB", MIB), ("KiB", KIB)] {
            if n != 0 && n.is_multiple_of(size) {
                return write!(f, "{}{unit}", n / size);
            }
        }
        write!(f, "{n}B")
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ByteSize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte count (integer) or a size string like \"32MiB\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<ByteSize, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<ByteSize, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom("size must not be negative"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<ByteSize, E> {
                ByteSize::parse(v).map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

impl JsonSchema for ByteSize {
    fn schema_name() -> Cow<'static, str> {
        "ByteSize".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Byte count: an integer, or a string with a unit such as \"32MiB\".",
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                { "type": "string", "pattern": "^\\s*[0-9]+\\s*(B|K|k|KiB|M|MiB|G|GiB|T|TiB|KB|kB|MB|GB|TB)?\\s*$" }
            ]
        })
    }
}

/// An IP network (`192.168.0.0/16`, `fd00::/8`, or a bare address = host route).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: std::net::IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: std::net::IpAddr = a
            .parse()
            .map_err(|_| format!("`{s}` is not an IP network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|v| *v <= max)
                .ok_or_else(|| format!("`{s}`: prefix must be 0–{max}"))?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }

    /// True if `ip` is inside this network (IPv4-mapped IPv6 addresses count as IPv4).
    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        use std::net::IpAddr;
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Debug for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Cidr::parse(&s).map_err(de::Error::custom)
    }
}

impl JsonSchema for Cidr {
    fn schema_name() -> Cow<'static, str> {
        "Cidr".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "IP network, e.g. \"192.168.0.0/16\" or \"fd00::/8\" (a bare address means a single host)."
        })
    }
}

/// REQ: DNS-003 (ADR-194) — where a `[[listen]]` entry binds: an `ip:port` socket address, or
/// (for a `plain_http` DoH listener only) a `unix:/absolute/path` Unix domain socket.
///
/// An `ip:port` serializes identically to `std::net::SocketAddr`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum ListenAddr {
    Socket(std::net::SocketAddr),
    Unix(std::path::PathBuf),
}

impl ListenAddr {
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some(rest) = s.strip_prefix("unix:") {
            if let Some(c) = rest.chars().find(|c| c.is_control()) {
                return Err(format!(
                    "control character U+{:04X} is not allowed",
                    u32::from(c)
                ));
            }
            return Ok(Self::Unix(std::path::PathBuf::from(rest)));
        }
        s.parse::<std::net::SocketAddr>()
            .map(Self::Socket)
            .map_err(|_| {
                format!(
                    "`{s}` is not a socket address (e.g. 127.0.0.1:8053) or unix:/absolute/path"
                )
            })
    }

    /// The `ip:port` address, or `None` for a Unix socket.
    pub const fn socket(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Socket(a) => Some(*a),
            Self::Unix(_) => None,
        }
    }

    /// The Unix socket path, or `None` for an `ip:port` address.
    pub fn unix_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Unix(p) => Some(p.as_path()),
            Self::Socket(_) => None,
        }
    }

    pub const fn is_unix(&self) -> bool {
        matches!(self, Self::Unix(_))
    }

    /// True if this is a loopback IP address (`127.0.0.0/8` or `::1`, including IPv4-mapped).
    pub fn is_loopback(&self) -> bool {
        matches!(self, Self::Socket(a) if a.ip().to_canonical().is_loopback())
    }
}

impl From<std::net::SocketAddr> for ListenAddr {
    fn from(a: std::net::SocketAddr) -> Self {
        Self::Socket(a)
    }
}

impl fmt::Debug for ListenAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for ListenAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(a) => fmt::Display::fmt(a, f),
            Self::Unix(p) => write!(f, "unix:{}", p.display()),
        }
    }
}

impl Serialize for ListenAddr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ListenAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

impl JsonSchema for ListenAddr {
    fn schema_name() -> Cow<'static, str> {
        "ListenAddr".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "Address and port to bind (e.g. \"0.0.0.0:53\", \"[::1]:8053\"), or a Unix socket path for a plain_http DoH listener (\"unix:/run/telltale/doh.sock\")."
        })
    }
}

/// REQ: DNS-003 (ADR-194) — parses an octal Unix file permission mode such as `"0660"` or `"660"`
/// (permission bits `0000`–`0777` only; no special bits).
pub fn parse_octal_mode(s: &str) -> Option<u32> {
    let s = s.trim();
    if !(3..=4).contains(&s.len()) || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    if s.len() == 4 && !s.starts_with('0') {
        return None;
    }
    u32::from_str_radix(s, 8).ok().filter(|&m| m <= 0o777)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_014_cidr_parse_and_contains() {
        let n = Cidr::parse("192.168.0.0/16").unwrap();
        assert!(n.contains("192.168.44.1".parse().unwrap()));
        assert!(!n.contains("192.169.0.1".parse().unwrap()));
        assert!(
            n.contains("::ffff:192.168.1.1".parse().unwrap()),
            "v4-mapped counts"
        );
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert_eq!(Cidr::parse("10.1.2.3").unwrap().prefix, 32);
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope/8").is_err());
    }

    #[test]
    fn ops_005_safe_string_rejects_control_chars() {
        assert!(SafeString::new("ok value").is_ok());
        assert!(SafeString::new("bad\nvalue").is_err());
        assert!(SafeString::new("bad\u{7f}").is_err());
        assert!(SafeString::new("tab\there").is_err());
    }

    #[test]
    fn ops_005_byte_size_parse_and_display() {
        assert_eq!(ByteSize::parse("32MiB").unwrap(), ByteSize::mib(32));
        assert_eq!(ByteSize::parse("2 GiB").unwrap(), ByteSize::gib(2));
        assert_eq!(ByteSize::parse("1024").unwrap(), ByteSize(1024));
        assert_eq!(ByteSize::parse("5MB").unwrap(), ByteSize(5_000_000));
        assert!(ByteSize::parse("MiB").is_err());
        assert!(ByteSize::parse("3 parsecs").is_err());
        assert!(ByteSize::parse("99999999999999999999").is_err());
        assert_eq!(ByteSize::mib(32).to_string(), "32MiB");
        assert_eq!(ByteSize(1000).to_string(), "1000B");
    }
}

/// REQ: FLT-005, OBS-033 (GitHub issue #200) — why a text is not an RFC 3339 time. Its [`Display`]
/// reads after "is": ``"`2026-02-31T00:00:00Z` is not a date that exists (…)"``.
///
/// [`Display`]: fmt::Display
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rfc3339Error {
    /// Not `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`, or an hour, minute or second out of range.
    Form,
    /// The month is not 1 to 12, or the day is not in its month (the Gregorian leap rule).
    Date,
    /// The UTC offset's hours are past 23 or its minutes past 59, or it has a sign or a blank where a
    /// digit goes (`+-1:00`).
    Offset,
}

impl fmt::Display for Rfc3339Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Form => "not an RFC 3339 time",
            Self::Date => {
                "not a date that exists (the day is not in its month, or the month is not 1 to 12)"
            }
            Self::Offset => "not a UTC offset that exists (hours go up to 23, minutes up to 59)",
        })
    }
}

/// REQ: FLT-005 (T6.12) — an RFC 3339 time (`2026-10-05T21:30:00Z`, `…+02:00`, fractional
/// seconds allowed) as Unix seconds. `None` if it isn't one (or is not a time that exists).
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    parse_rfc3339_parts(text).ok().map(|(secs, _)| secs)
}

/// REQ: FLT-005, OBS-033 (GitHub issue #200) — the one reader of RFC 3339 times, for the
/// configuration and the API: Unix seconds, and the milliseconds of the fraction (the digits past
/// the third are dropped). A time has to exist: the day is in its month (Gregorian leap years: 2024
/// and 2000 have a 29 February, 2025, 2100 and 1900 do not), the hour is up to 23 (a leap second,
/// `:60`, is let through, as it was), and the UTC offset is up to 23:59. A `T`, `t` or space may
/// separate the date and the time, and `Z` may be `z`.
pub fn parse_rfc3339_parts(text: &str) -> Result<(i64, u32), Rfc3339Error> {
    use Rfc3339Error::{Date, Form, Offset};
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(Form);
    }
    let num = |range: std::ops::Range<usize>| -> Result<i64, Rfc3339Error> {
        let digits = text.get(range).ok_or(Form)?;
        if digits.bytes().all(|c| c.is_ascii_digit()) {
            digits.parse().map_err(|_| Form)
        } else {
            Err(Form)
        }
    };
    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let minute = num(14..16)?;
    let second = num(17..19)?;
    if hour > 23 || minute > 59 || second > 60 {
        return Err(Form);
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(Date),
    };
    if !(1..=last).contains(&day) {
        return Err(Date);
    }
    let mut rest = &text[19..];
    let mut millis = 0;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(Form);
        }
        for (d, scale) in frac.bytes().take(digits.min(3)).zip([100, 10, 1]) {
            millis += u32::from(d - b'0') * scale;
        }
        rest = &frac[digits..];
    }
    let offset = match rest.as_bytes() {
        b"Z" | b"z" => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let digits = [h1, h2, m1, m2];
            if !digits.iter().all(|b| b.is_ascii_digit()) {
                // A sign or a blank where a digit goes (`+-1:00`) is an offset that does not exist:
                // the reader before the calendar was checked took the sign (it parsed the pair as a
                // number), so a rule made through the API may hold one, and a merged configuration
                // only warns about an offset. Anything else is text that is no offset at all.
                let typo = digits
                    .iter()
                    .any(|b| matches!(**b, b'+' | b'-') || b.is_ascii_whitespace());
                return Err(if typo { Offset } else { Form });
            }
            let two = |a: &u8, b: &u8| i64::from(a - b'0') * 10 + i64::from(b - b'0');
            let (hours, minutes) = (two(h1, h2), two(m1, m2));
            if hours > 23 || minutes > 59 {
                return Err(Offset);
            }
            let total = hours * 3600 + minutes * 60;
            if *sign == b'-' { -total } else { total }
        }
        _ => return Err(Form),
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Ok((
        days * 86_400 + hour * 3600 + minute * 60 + second - offset,
        millis,
    ))
}

#[cfg(test)]
mod rfc3339_tests {
    use super::{parse_rfc3339, parse_rfc3339_parts};

    #[test]
    fn flt_005_rfc3339_times() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-10-05T21:30:00Z"), Some(1_791_235_800));
        assert_eq!(
            parse_rfc3339("2026-10-05T23:30:00+02:00"),
            Some(1_791_235_800)
        );
        assert_eq!(
            parse_rfc3339("2026-10-05T21:30:00.123Z"),
            Some(1_791_235_800)
        );
        assert_eq!(parse_rfc3339("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        for bad in [
            "",
            "2026-10-05",
            "2026-13-05T00:00:00Z",
            "2026-10-05T21:30:00",
            "tomorrow",
            "2026-10-05T21:30:00+0200",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    /// Times that do not exist (issue #200): a day past the end of its month, Gregorian leap
    /// years only, a month or day of 0, a month past 12, a day past 31, a UTC offset past 23:59,
    /// and an offset that is not two digits, a colon, two digits.
    const NOT_A_TIME: &[&str] = &[
        "2026-02-30T00:00:00Z",
        "2026-02-31T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "2024-02-31T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-06-31T00:00:00Z",
        "2026-09-31T00:00:00Z",
        "2026-11-31T00:00:00Z",
        "2026-00-10T00:00:00Z",
        "2026-13-10T00:00:00Z",
        "2026-10-00T00:00:00Z",
        "2026-10-32T00:00:00Z",
        "2026-02-31t00:00:00z",
        "2026-02-31 00:00:00Z",
        "2026-02-31T00:00:00.5+01:00",
        "2026-10-05T21:30:00+24:00",
        "2026-10-05T21:30:00-24:00",
        "2026-10-05T21:30:00+00:60",
        "2026-10-05T21:30:00-00:60",
        "2026-10-05T21:30:00+99:99",
        "2026-10-05T21:30:00+-1:00",
        "2026-10-05T21:30:00++1:00",
    ];

    #[test]
    fn flt_005_rfc3339_refuses_times_that_do_not_exist() {
        for bad in NOT_A_TIME {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    /// REQ: FLT-005 (GitHub issue #200) — a sign or a blank where an offset digit goes is an OFFSET
    /// that does not exist, not text that is no time at all: the reader before the calendar was
    /// checked took `+-1:00` (a sign is what `i64` parses), so an API-made rule may hold one, and
    /// a merged configuration only warns about an offset (it errors on a text that is no time).
    #[test]
    fn flt_005_rfc3339_a_sign_inside_an_offset_is_an_offset_that_does_not_exist() {
        use super::Rfc3339Error::{Form, Offset};
        for bad in [
            "+-1:00", "++1:00", "-+1:30", "+01:+5", "+01:-5", "+ 1:00", "+01: 5", "+1 :00",
        ] {
            let text = format!("2026-10-05T21:30:00{bad}");
            assert_eq!(parse_rfc3339_parts(&text), Err(Offset), "{text}");
        }
        // What is no offset at all stays text that is no time.
        for bad in [
            "+ab:cd", "+01-00", "+0100", "+1:00", "+01:000", "01:00", "UTC",
        ] {
            let text = format!("2026-10-05T21:30:00{bad}");
            assert_eq!(parse_rfc3339_parts(&text), Err(Form), "{text}");
        }
        // And the two that exist.
        assert_eq!(
            parse_rfc3339_parts("2026-10-05T21:30:00+02:00"),
            Ok((1_791_228_600, 0))
        );
        assert_eq!(
            parse_rfc3339_parts("2026-10-05T21:30:00z"),
            Ok((1_791_235_800, 0))
        );
    }

    /// REQ: FLT-005 (GitHub issue #200) — what is said of a date that does not exist fits every way a
    /// date can fail to exist: day 0 and a month past 12 are not "past the end" of anything.
    #[test]
    fn flt_005_rfc3339_a_date_that_does_not_exist_is_said_to_not_exist() {
        use super::Rfc3339Error::Date;
        for bad in [
            "2026-10-00",
            "2026-00-10",
            "2026-13-10",
            "2026-02-30",
            "2025-02-29",
            "2026-10-32",
        ] {
            let text = format!("{bad}T00:00:00Z");
            assert_eq!(parse_rfc3339_parts(&text), Err(Date), "{text}");
        }
        let said = Date.to_string();
        assert!(
            said.starts_with("not a date that exists")
                && said.contains("the day is not in its month")
                && said.contains("the month is not 1 to 12"),
            "{said}"
        );
        assert!(!said.contains("past the end"), "{said}");
    }

    fn is_leap(y: i64) -> bool {
        y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
    }

    /// Days from 1970-01-01 to `y-m-d`, counted year by year and month by month: another way than
    /// the code under test (which is a closed formula).
    fn counted_days(y: i64, m: usize, d: i64) -> i64 {
        let mut days = 0;
        for year in 1970..y {
            days += if is_leap(year) { 366 } else { 365 };
        }
        for year in y..1970 {
            days -= if is_leap(year) { 366 } else { 365 };
        }
        for month in 1..m {
            days += month_days(y, month);
        }
        days + d - 1
    }

    fn month_days(y: i64, m: usize) -> i64 {
        match m {
            2 if is_leap(y) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    /// Every time that existed before the calendar check still means the same instant, and the
    /// check refuses none of them: the first and last day of every month of years of every kind of
    /// leap rule, at several times of day, in several spellings.
    #[test]
    fn flt_005_rfc3339_every_valid_time_keeps_its_instant() {
        let mut checked = 0u32;
        for year in [
            1900, 1969, 1970, 1971, 1972, 1999, 2000, 2001, 2004, 2023, 2024, 2025, 2026, 2038,
            2099, 2100, 2399, 2400, 9999,
        ] {
            for month in 1..=12usize {
                for day in [
                    1,
                    2,
                    15,
                    month_days(year, month) - 1,
                    month_days(year, month),
                ] {
                    let date = format!("{year:04}-{month:02}-{day:02}");
                    let base = counted_days(year, month, day) * 86_400;
                    for (clock, secs) in [
                        ("00:00:00", 0),
                        ("12:34:56", 12 * 3600 + 34 * 60 + 56),
                        ("23:59:59", 86_399),
                        ("23:59:60", 86_400),
                    ] {
                        for (zone, offset) in [
                            ("Z", 0),
                            ("z", 0),
                            ("+00:00", 0),
                            ("-00:00", 0),
                            ("+01:00", 3600),
                            ("-05:30", -(5 * 3600 + 1800)),
                            ("+23:59", 23 * 3600 + 59 * 60),
                            ("-23:59", -(23 * 3600 + 59 * 60)),
                        ] {
                            let want = base + secs - offset;
                            for sep in ["T", "t", " "] {
                                for frac in ["", ".0", ".123", ".123456789"] {
                                    let text = format!("{date}{sep}{clock}{frac}{zone}");
                                    assert_eq!(parse_rfc3339(&text), Some(want), "{text}");
                                    checked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 100_000, "{checked}");
        // The leap days, by name, and around them.
        for (text, want) in [
            ("2024-02-29T00:00:00Z", 1_709_164_800),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("1972-02-29T00:00:00Z", 68_169_600),
            ("2026-12-31T23:59:59Z", 1_798_761_599),
            ("2026-01-31T00:00:00Z", 1_769_817_600),
            ("2026-04-30T00:00:00Z", 1_777_507_200),
            ("2026-10-05T21:30:00-23:59", 1_791_322_140),
            ("2026-10-05T21:30:00+23:59", 1_791_149_460),
            ("  2026-10-05T21:30:00Z  ", 1_791_235_800),
        ] {
            assert_eq!(parse_rfc3339(text), Some(want), "{text}");
        }
    }
}

#[cfg(test)]
mod pem_tests {
    use super::PemString;

    const BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDKEYTEXTMARKERab\
                        cdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ=";

    /// REQ: OBS-010 (T59.6, ADR-292) — a PEM pasted into a single-line input arrives on one line,
    /// with or without spaces where the line breaks were; it is read as the usual lines.
    #[test]
    fn obs_010_a_one_line_pem_is_read_as_lines() {
        let want = {
            let mut s = String::from("-----BEGIN PRIVATE KEY-----\n");
            let chars: Vec<char> = BODY.chars().collect();
            for line in chars.chunks(64) {
                s.extend(line);
                s.push('\n');
            }
            s.push_str("-----END PRIVATE KEY-----\n");
            s
        };
        for one_line in [
            format!("-----BEGIN PRIVATE KEY-----{BODY}-----END PRIVATE KEY-----"),
            format!("-----BEGIN PRIVATE KEY----- {BODY} -----END PRIVATE KEY-----"),
            format!("  -----BEGIN PRIVATE KEY----- {BODY} -----END PRIVATE KEY-----  "),
        ] {
            assert_eq!(PemString::new(one_line).unwrap().as_str(), want);
        }
        // Already in lines: kept as written.
        assert_eq!(PemString::new(want.clone()).unwrap().as_str(), want);
        // Not a complete pair, or not PEM at all: kept as written.
        for odd in ["-----BEGIN PRIVATE KEY----- abc", "(hidden)", ""] {
            assert_eq!(PemString::new(odd).unwrap().as_str(), odd);
        }
        // Two blocks on one line stay two blocks.
        let two = "-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE----- -----BEGIN CERTIFICATE-----BBBB-----END CERTIFICATE-----";
        assert_eq!(
            PemString::new(two).unwrap().as_str(),
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
        );
    }

    /// REQ: OBS-010, API-005 (ADR-292) — `Debug` shows a length, never the text.
    #[test]
    fn obs_010_pem_string_debug_is_the_length_only() {
        let p =
            PemString::new("-----BEGIN PRIVATE KEY-----\nSECRETTEXT\n-----END PRIVATE KEY-----\n")
                .unwrap();
        let d = format!("{p:?}");
        assert!(!d.contains("SECRETTEXT"), "{d}");
        assert!(d.contains("bytes"), "{d}");
    }

    /// REQ: OBS-010, API-002 (T59.6, ADR-292) — PEM text has one form: the same text with or
    /// without a line break at its end, with CRLF, or with spaces around it is the same value, so
    /// a certificate written back as it was read is the one stored.
    #[test]
    fn obs_010_pem_text_is_kept_in_one_form() {
        let want = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for text in [
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\n\n",
            "\n  -----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----\r\n  ",
        ] {
            assert_eq!(PemString::new(text).unwrap().as_str(), want, "{text:?}");
            assert_eq!(super::normalize_pem_text(text), want, "{text:?}");
            // Once normalised, it stays as it is.
            assert_eq!(super::normalize_pem_text(want), want);
        }
    }
}
