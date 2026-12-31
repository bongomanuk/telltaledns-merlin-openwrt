//! REQ: API-018, FLT-006 (ADR-324; GitHub issue #235) — reading a CSV of devices (a spreadsheet, a
//! DHCP or IPAM export) into device candidates. Pure: text in, candidates and reasons out; nothing
//! is evaluated, no path or address is opened, and nothing here knows what a node has stored (the
//! import classifies the candidates against that).
//!
//! What it decides: the delimiter and the columns (from a required header row), RFC 4180 quoting,
//! one spelling for every address ([`normalized`]), which rows are one device, and everything
//! that is wrong inside the file itself (a bad value, one address under two names, a merge that
//! would join two machines).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Cidr, ClientConfig, DeviceClass, MatchKey};

/// The largest CSV, checked before it is read.
pub const MAX_BYTES: usize = 256 << 10;
/// Data rows (not counting the header, blank rows and comments).
pub const MAX_ROWS: usize = 2000;
/// Devices after rows of one name are joined.
pub const MAX_DEVICES: usize = 500;
/// Columns of the header.
pub const MAX_COLUMNS: usize = 64;
/// Characters of a name.
pub const MAX_NAME: usize = 128;
/// Bytes of a cell that is read (not a cell of an ignored column).
pub const MAX_CELL: usize = 2048;
/// Addresses of one device.
pub const MAX_ADDRESSES: usize = 32;
/// Groups of one device.
pub const MAX_GROUPS: usize = 8;

/// The rows a message names before it says how many more there are.
const ROWS_SHOWN: usize = 5;

/// What the caller knows and the text does not.
pub struct Rules<'a> {
    /// A character a name may not hold although it is no control character (invisible, or one that
    /// reorders the text around it).
    pub hidden: &'a dyn Fn(char) -> bool,
    /// Whether this is the name of an existing group: a `group` cell that is exactly one is that
    /// group, whatever separators its name holds.
    pub is_group: &'a dyn Fn(&str) -> bool,
}

impl std::fmt::Debug for Rules<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules").finish_non_exhaustive()
    }
}

/// Why a file is refused as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsvError {
    /// It cannot be read (size, header, quoting).
    Unreadable(String),
    /// It is over a bound: split it.
    TooMany(String),
}

/// One device of the file.
#[derive(Debug, Clone, Default)]
pub struct Device {
    /// The first spelling of its name, or `row N` when the name cannot be used.
    pub name: String,
    /// The rows (lines of the file, 1-based) it was read from.
    pub rows: Vec<usize>,
    /// Its addresses, each in its one spelling, each once, in file order.
    pub keys: Vec<MatchKey>,
    /// Empty: none given (the device keeps its network's group, ADR-050).
    pub groups: Vec<String>,
    pub kind: Option<DeviceClass>,
    /// Why it cannot be imported (each starts with its rows); empty when it can.
    pub errors: Vec<String>,
    /// What a person should know about it (each starts with its rows).
    pub warnings: Vec<String>,
}

/// What the file holds.
#[derive(Debug, Clone, Default)]
pub struct Devices {
    pub devices: Vec<Device>,
    /// Rows with no name: left out.
    pub nameless: Vec<usize>,
    /// Header cells no column was read from, as written.
    pub ignored: Vec<String>,
}

/// `row 3`, `rows 3, 7`, or `rows 3, 7, 9, 12, 14 and 6 more`.
#[must_use]
pub fn rows_text(rows: &[usize]) -> String {
    let shown: Vec<String> = rows
        .iter()
        .take(ROWS_SHOWN)
        .map(ToString::to_string)
        .collect();
    let more = rows.len().saturating_sub(ROWS_SHOWN);
    format!(
        "row{} {}{}",
        if rows.len() == 1 { "" } else { "s" },
        shown.join(", "),
        if more == 0 {
            String::new()
        } else {
            format!(" and {more} more")
        }
    )
}

/// The one spelling an address is compared in: an IPv4-mapped IPv6 address is the IPv4 one, a
/// network of one address is that address, and a network has no bits set past its prefix.
#[must_use]
pub fn normalized(key: MatchKey) -> MatchKey {
    match key {
        MatchKey::Ip(ip) => MatchKey::Ip(ip.to_canonical()),
        MatchKey::Cidr(n) => {
            let (addr, prefix) = match (n.addr, n.prefix) {
                (IpAddr::V6(a), p) if p >= 96 => a
                    .to_ipv4_mapped()
                    .map_or((n.addr, p), |v4| (IpAddr::V4(v4), p - 96)),
                _ => (n.addr, n.prefix),
            };
            if prefix >= width(addr) {
                MatchKey::Ip(addr.to_canonical())
            } else {
                MatchKey::Cidr(Cidr {
                    addr: masked(addr, prefix),
                    prefix,
                })
            }
        }
        other @ (MatchKey::Mac(_) | MatchKey::ClientId(_)) => other,
    }
}

/// How a key is stored and shown.
#[must_use]
pub fn key_text(key: &MatchKey) -> String {
    match key {
        MatchKey::Ip(ip) => ip.to_string(),
        MatchKey::Cidr(n) => n.to_string(),
        MatchKey::Mac(m) => m
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        MatchKey::ClientId(id) => format!("id:{id}"),
    }
}

/// A device's `match` text as the CSV import compares it ([`normalized`], ADR-324). A text that
/// is no key, or a network that matches nothing (IPv4 in IPv6 form), stays as it is.
#[must_use]
pub fn compared_text(text: &str) -> String {
    match MatchKey::parse(text) {
        Ok(k) if !matches!(miswritten(&k), Some(Miswritten::Mapped(_))) => key_text(&normalized(k)),
        _ => text.to_owned(),
    }
}

/// A network key that doesn't say what it is taken for.
enum Miswritten {
    /// Bits are set past the prefix: it names one address and stands for the whole network.
    HostBits(Cidr, IpAddr),
    /// An IPv4 network written in IPv6 form, which no query matches: the IPv4 one meant.
    Mapped(Option<String>),
}

fn miswritten(key: &MatchKey) -> Option<Miswritten> {
    let MatchKey::Cidr(net) = key else {
        return None;
    };
    if matches!(net.addr, IpAddr::V6(a) if a.to_ipv4_mapped().is_some()) {
        let meant = normalized(key.clone());
        let ipv4 = match &meant {
            MatchKey::Ip(ip) => ip.is_ipv4(),
            MatchKey::Cidr(n) => n.addr.is_ipv4(),
            MatchKey::Mac(_) | MatchKey::ClientId(_) => false,
        };
        return Some(Miswritten::Mapped(ipv4.then(|| key_text(&meant))));
    }
    let network = masked(net.addr, net.prefix);
    (network != net.addr).then_some(Miswritten::HostBits(
        Cidr {
            addr: network,
            prefix: net.prefix,
        },
        net.addr,
    ))
}

/// REQ: FLT-006, API-010 (ADR-329) — why a new write does not take the key `text`, naming what to
/// write instead. `None`: it takes it. A config file or stored state that already holds such a key
/// still loads, with [`address_warnings`].
#[must_use]
pub fn refused_network(text: &str) -> Option<String> {
    Some(match miswritten(&MatchKey::parse(text).ok()?)? {
        Miswritten::HostBits(network, address) => format!(
            "`{text}` has bits set past /{}: write `{network}` for the network, or `{address}` for that one address",
            network.prefix
        ),
        Miswritten::Mapped(meant) => format!(
            "`{text}` is an IPv4 network written in IPv6 form, which matches no query: write {}",
            meant.map_or_else(|| "the IPv4 network".to_owned(), |m| format!("`{m}`"))
        ),
    })
}

/// REQ: FLT-006 (ADR-329) — what loading a list of devices says of its addresses, each with the
/// places of its device and key: a network a new write would not take, and an address that two
/// devices have, compared as the CSV import does (ADR-324). Warnings only: the list loads and
/// identifies as before.
#[must_use]
pub fn address_warnings(clients: &[ClientConfig]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut first: HashMap<MatchKey, (usize, MatchKey)> = HashMap::new();
    for (i, c) in clients.iter().enumerate() {
        for (j, text) in c.match_keys.iter().enumerate() {
            let Ok(key) = MatchKey::parse(text) else {
                continue;
            };
            match miswritten(&key) {
                Some(Miswritten::HostBits(network, address)) => out.push((
                    i,
                    j,
                    format!(
                        "`{text}` has bits set past /{}: it is taken as the whole network `{network}` (write that, or `{address}` for one address; the API and an import refuse it as it is)",
                        network.prefix
                    ),
                )),
                Some(Miswritten::Mapped(_)) => {
                    out.extend(refused_network(text).map(|w| (i, j, w)));
                    // It matches nothing, so no other device has its address through it.
                    continue;
                }
                None => {}
            }
            // What the validator refuses itself isn't said again.
            let (other, as_written) = first
                .entry(normalized(key.clone()))
                .or_insert_with(|| (i, key.clone()));
            if *other != i && *as_written != key {
                let name = clients.get(*other).map_or("", |o| o.name.as_str());
                out.push((
                    i,
                    j,
                    format!(
                        "`{text}` is also an address of device `{name}`: an address identifies one device, leave it on one"
                    ),
                ));
            }
        }
    }
    out
}

/// A name as two rows (and a stored device) are compared: without case, spaces at its ends or a
/// trailing dot.
#[must_use]
pub fn fold_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

const fn width(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn masked(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

// ---- the text

/// One record: the line it starts on, and its cells (trimmed).
struct Record {
    line: usize,
    cells: Vec<String>,
}

/// Splits `text` into records (RFC 4180; LF, CRLF or CR), from line `line` on. A cell may be
/// quoted, with a quote inside doubled and line breaks kept; spaces before the opening quote and
/// after the closing one are dropped, and anything else after it is an error. A quote inside an
/// unquoted cell is an ordinary character. Rows with nothing in any cell are not returned.
fn records(text: &str, delimiter: char, line: usize, max: usize) -> Result<Vec<Record>, CsvError> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    let mut line = line;
    let space = |c: char| (c == ' ' || c == '\t') && c != delimiter;
    while chars.peek().is_some() {
        let start = line;
        let mut cells = Vec::new();
        loop {
            while chars.peek().is_some_and(|&c| space(c)) {
                chars.next();
            }
            let mut cell = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                let opened = line;
                loop {
                    let Some(c) = chars.next() else {
                        return Err(CsvError::Unreadable(format!(
                            "line {opened} of the CSV: a quoted cell is never closed"
                        )));
                    };
                    match c {
                        '"' if chars.peek() == Some(&'"') => {
                            chars.next();
                            cell.push('"');
                        }
                        '"' => break,
                        '\r' => {
                            if chars.peek() != Some(&'\n') {
                                line += 1;
                            }
                            cell.push(c);
                        }
                        '\n' => {
                            line += 1;
                            cell.push(c);
                        }
                        _ => cell.push(c),
                    }
                }
                while chars.peek().is_some_and(|&c| space(c)) {
                    chars.next();
                }
                if chars
                    .peek()
                    .is_some_and(|&c| c != delimiter && c != '\r' && c != '\n')
                {
                    return Err(CsvError::Unreadable(format!(
                        "line {line} of the CSV: text after the closing quote of a cell"
                    )));
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c == delimiter || c == '\r' || c == '\n' {
                        break;
                    }
                    cell.push(c);
                    chars.next();
                }
            }
            cells.push(cell.trim().to_owned());
            match chars.next() {
                Some(c) if c == delimiter => {}
                Some('\r') => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    line += 1;
                    break;
                }
                Some(_) => {
                    line += 1;
                    break;
                }
                None => break,
            }
        }
        if cells.iter().any(|c| !c.is_empty()) {
            if out.len() >= max {
                return Err(CsvError::TooMany(format!(
                    "the CSV has more than {MAX_ROWS} rows"
                )));
            }
            out.push(Record { line: start, cells });
        }
    }
    Ok(out)
}

/// The header onwards, the line it is on, and whether a `#` line was skipped on the way: blank
/// lines, lines of delimiters only and lines that start with `#` are skipped BEFORE the header only
/// (after it, a `#` is data like any other).
fn from_header(text: &str) -> (&str, usize, bool) {
    let mut rest = text;
    let mut line = 1;
    let mut commented = false;
    loop {
        let end = rest.find(['\r', '\n']);
        let first = end.map_or(rest, |e| &rest[..e]);
        let comment = first.trim_start().starts_with('#');
        let skip = comment || first.chars().all(|c| matches!(c, ' ' | '\t' | ',' | ';'));
        commented |= comment;
        let Some(e) = end.filter(|_| skip) else {
            return (rest, line, commented);
        };
        let step = if rest[e..].starts_with("\r\n") { 2 } else { 1 };
        rest = &rest[e + step..];
        line += 1;
    }
}

/// The delimiter of the header line: comma, semicolon or tab, whichever it holds outside quotes.
fn delimiter_of(header: &str) -> Result<char, CsvError> {
    let mut quoted = false;
    let mut seen = [false; 3];
    for c in header.chars() {
        match c {
            '"' => quoted = !quoted,
            '\r' | '\n' if !quoted => break,
            ',' if !quoted => seen[0] = true,
            ';' if !quoted => seen[1] = true,
            '\t' if !quoted => seen[2] = true,
            _ => {}
        }
    }
    let found: Vec<char> = [',', ';', '\t']
        .into_iter()
        .zip(seen)
        .filter_map(|(c, s)| s.then_some(c))
        .collect();
    match found.as_slice() {
        [] => Ok(','),
        [one] => Ok(*one),
        _ => Err(CsvError::Unreadable(
            "the header row of the CSV mixes delimiters: use one of comma, semicolon or tab"
                .to_owned(),
        )),
    }
}

// ---- the columns

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Address {
    Ip,
    Mac,
    Any,
}

struct Columns {
    name: usize,
    addresses: Vec<(usize, Address)>,
    group: Option<usize>,
    kind: Option<usize>,
    ignored: Vec<String>,
}

const NEEDS: &str =
    "the CSV needs a header row with a `name` column and at least one of `ip`, `mac` or `match`";

fn columns(header: &[String]) -> Result<Columns, CsvError> {
    let folded: Vec<String> = header
        .iter()
        .map(|h| {
            h.chars()
                .filter(|c| !matches!(c, ' ' | '_' | '-'))
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .collect();
    let all = |names: &[&str]| -> Vec<usize> {
        folded
            .iter()
            .enumerate()
            .filter(|(_, h)| names.contains(&h.as_str()))
            .map(|(i, _)| i)
            .collect()
    };
    let one = |names: &[&str], what: &str| -> Result<Option<usize>, CsvError> {
        match all(names).as_slice() {
            [] => Ok(None),
            [i] => Ok(Some(*i)),
            _ => Err(CsvError::Unreadable(format!(
                "the CSV has two `{what}` columns: keep one"
            ))),
        }
    };
    // `name` wins over its other spellings, which are then ignored.
    let name = match one(&["name"], "name")? {
        Some(i) => Some(i),
        None => match one(&["hostname"], "hostname")? {
            Some(i) => Some(i),
            None => one(&["device"], "device")?,
        },
    };
    let mut ips = all(&["ip", "ipaddress", "ipv4", "ipv6"]);
    // `address` is read only when no column says `ip`: exports use it for other things too.
    if ips.is_empty() {
        ips = all(&["address"]);
    }
    let mut addresses: Vec<(usize, Address)> = ips.into_iter().map(|i| (i, Address::Ip)).collect();
    addresses.extend(
        all(&["mac", "macaddress", "hwaddr"])
            .into_iter()
            .map(|i| (i, Address::Mac)),
    );
    addresses.extend(all(&["match"]).into_iter().map(|i| (i, Address::Any)));
    addresses.sort_by_key(|(i, _)| *i);
    let group = one(&["group", "groups"], "group")?;
    let kind = one(&["kind"], "kind")?;
    let Some(name) = name.filter(|_| !addresses.is_empty()) else {
        return Err(CsvError::Unreadable(NEEDS.to_owned()));
    };
    let used: BTreeSet<usize> = addresses
        .iter()
        .map(|(i, _)| *i)
        .chain([Some(name), group, kind].into_iter().flatten())
        .collect();
    let ignored = header
        .iter()
        .enumerate()
        .filter(|(i, h)| !used.contains(i) && !h.is_empty())
        .map(|(_, h)| h.clone())
        .collect();
    Ok(Columns {
        name,
        addresses,
        group,
        kind,
        ignored,
    })
}

// ---- the addresses

/// `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` or 12 hex digits.
fn mac_of(s: &str) -> Option<[u8; 6]> {
    let hex =
        |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit());
    let digits: String =
        if s.len() == 17 && (s.matches(':').count() == 5 || s.matches('-').count() == 5) {
            let parts: Vec<&str> = s.split([':', '-']).collect();
            if parts.len() != 6 || !parts.iter().all(|p| hex(p, 2)) {
                return None;
            }
            parts.concat()
        } else if s.len() == 14 && s.matches('.').count() == 2 {
            let parts: Vec<&str> = s.split('.').collect();
            if !parts.iter().all(|p| hex(p, 4)) {
                return None;
            }
            parts.concat()
        } else if hex(s, 12) {
            s.to_owned()
        } else {
            return None;
        };
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = u8::from_str_radix(digits.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(mac)
}

fn mac_key(mac: [u8; 6], text: &str, warnings: &mut Vec<String>) -> Result<MatchKey, String> {
    if mac == [0; 6] || mac[0] & 0x01 != 0 {
        return Err(format!("`{text}` is not a device's MAC address"));
    }
    if mac[0] & 0x02 != 0 {
        warnings.push(format!(
            "`{text}` looks like a randomised MAC address: the device may use another one later"
        ));
    }
    Ok(MatchKey::Mac(mac))
}

/// Why `ip` names no single device.
fn not_a_device(ip: IpAddr) -> Option<&'static str> {
    if ip.is_unspecified() {
        Some("the unspecified address")
    } else if ip.is_loopback() {
        Some("a loopback address")
    } else if ip.is_multicast() {
        Some("a multicast address")
    } else if ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        Some("the broadcast address")
    } else {
        None
    }
}

fn ip_key(text: &str, warnings: &mut Vec<String>) -> Result<MatchKey, String> {
    if text.contains('%') {
        return Err(format!(
            "`{text}`: an address with a zone (`%`) can't be used"
        ));
    }
    let not_an_address = || format!("`{text}` is not an IP address (no leading zeros)");
    let Some((addr, prefix)) = text.split_once('/') else {
        let ip = text
            .parse::<IpAddr>()
            .map_err(|_| not_an_address())?
            .to_canonical();
        return match not_a_device(ip) {
            Some(why) => Err(format!("`{text}` is {why}")),
            None => Ok(MatchKey::Ip(ip)),
        };
    };
    let addr: IpAddr = addr.parse().map_err(|_| not_an_address())?;
    let prefix: u8 = prefix
        .parse()
        .ok()
        .filter(|p| *p <= width(addr))
        .ok_or_else(|| format!("`{text}`: the prefix must be 1 to {}", width(addr)))?;
    if matches!(addr, IpAddr::V6(a) if a.to_ipv4_mapped().is_some()) {
        return Err(format!(
            "`{text}`: write an IPv4 network as one (a mapped network matches nothing)"
        ));
    }
    if prefix == 0 {
        return Err(format!("`{text}` is every address"));
    }
    if masked(addr, prefix) != addr {
        return Err(format!(
            "`{text}` has bits set past /{prefix}: for this host write `{addr}`"
        ));
    }
    if let Some(why) = not_a_device(addr) {
        return Err(format!("`{text}` is {why}"));
    }
    if prefix == width(addr) {
        return Ok(MatchKey::Ip(addr));
    }
    if prefix < if addr.is_ipv4() { 16 } else { 48 } {
        warnings.push(format!("`{text}` is a very wide network"));
    }
    Ok(MatchKey::Cidr(Cidr { addr, prefix }))
}

fn address_key(
    text: &str,
    column: Address,
    warnings: &mut Vec<String>,
) -> Result<MatchKey, String> {
    match column {
        Address::Ip => ip_key(text, warnings),
        Address::Mac => match mac_of(text) {
            Some(m) => mac_key(m, text, warnings),
            None => Err(format!("`{text}` is not a MAC address")),
        },
        Address::Any => {
            if text.starts_with("id:") {
                MatchKey::parse(text)
            } else if let Some(m) = mac_of(text) {
                mac_key(m, text, warnings)
            } else if text.contains('/') || text.parse::<IpAddr>().is_ok() || text.contains('%') {
                ip_key(text, warnings)
            } else {
                Err(format!(
                    "`{text}` is not an IP, CIDR, MAC or id:<client-id>"
                ))
            }
        }
    }
}

// ---- the rows

/// One row read by its columns.
struct Row {
    line: usize,
    name: String,
    usable: bool,
    keys: Vec<MatchKey>,
    groups: Vec<String>,
    kind: Option<DeviceClass>,
    errors: Vec<String>,
    warnings: Vec<String>,
}

fn split_values(cell: &str) -> impl Iterator<Item = &str> {
    cell.split(['|', ';'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn name_error(name: &str, rules: &Rules<'_>) -> Option<String> {
    if name.chars().count() > MAX_NAME {
        Some(format!("the name is longer than {MAX_NAME} characters"))
    } else if name.chars().any(|c| c.is_control() || (rules.hidden)(c)) {
        Some("the name holds a control or invisible character".to_owned())
    } else if name == "." || name == ".." || fold_name(name).is_empty() {
        Some("`.` and `..` can't be names".to_owned())
    } else {
        None
    }
}

/// `record` by its columns: `None` when it has no name (the row is left out).
fn row(record: &Record, width: usize, cols: &Columns, rules: &Rules<'_>) -> Option<Row> {
    let cell = |i: usize| record.cells.get(i).map_or("", String::as_str);
    let name = cell(cols.name);
    let count = record.cells.len();
    let short = count < width;
    // Empty cells past the header's last one are a trailing delimiter, nothing more.
    let long = record.cells.iter().skip(width).any(|c| !c.is_empty());
    if name.is_empty() && !short && !long {
        return None;
    }
    let mut out = Row {
        line: record.line,
        name: name.to_owned(),
        usable: true,
        keys: Vec::new(),
        groups: Vec::new(),
        kind: None,
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let bad_name = if name.is_empty() {
        Some("there is no name".to_owned())
    } else {
        name_error(name, rules)
    };
    if let Some(why) = bad_name {
        out.errors.push(why);
        out.usable = false;
        out.name = format!("row {}", record.line);
    }
    if short || long {
        out.errors.push(format!(
            "the row's cell count is {count}, the header's is {width}"
        ));
        return Some(out);
    }
    let used = cols
        .addresses
        .iter()
        .map(|(i, _)| *i)
        .chain([cols.group, cols.kind].into_iter().flatten());
    if let Some(i) = used.into_iter().find(|&i| cell(i).len() > MAX_CELL) {
        out.errors.push(format!(
            "the cell in column {} is longer than {MAX_CELL} bytes",
            i + 1
        ));
        return Some(out);
    }
    for &(i, column) in &cols.addresses {
        for value in split_values(cell(i)) {
            match address_key(value, column, &mut out.warnings) {
                Ok(key) => {
                    if !out.keys.contains(&key) {
                        out.keys.push(key);
                    }
                }
                Err(why) => out.errors.push(why),
            }
            if out.keys.len() > MAX_ADDRESSES || out.errors.len() > MAX_ADDRESSES {
                break;
            }
        }
    }
    if let Some(value) = cols.group.map(cell).filter(|v| !v.is_empty()) {
        if (rules.is_group)(value) {
            out.groups.push(value.to_owned());
        } else {
            for g in split_values(value) {
                if !out.groups.iter().any(|x| x == g) {
                    out.groups.push(g.to_owned());
                }
                if out.groups.len() > MAX_GROUPS {
                    break;
                }
            }
        }
    }
    if let Some(value) = cols.kind.map(cell).filter(|v| !v.is_empty()) {
        let wanted = value.to_ascii_lowercase();
        out.kind = DeviceClass::ALL.into_iter().find(|k| k.as_str() == wanted);
        if out.kind.is_none() {
            out.errors
                .push(format!("`{value}` is not a kind of device"));
        }
    }
    if name.starts_with(['=', '+', '-', '@']) {
        out.warnings
            .push("the name starts like a spreadsheet formula; it is stored as written".to_owned());
    }
    Some(out)
}

/// Whether the rows of one device bring two different sets of the addresses `of` picks, none of
/// which one row lists itself: then nothing says the rows are one machine.
fn joins_machines(rows: &[&Row], of: impl Fn(&MatchKey) -> bool) -> bool {
    let sets: Vec<BTreeSet<String>> = rows
        .iter()
        .map(|r| r.keys.iter().filter(|k| of(k)).map(key_text).collect())
        .collect();
    let union: BTreeSet<&String> = sets.iter().flatten().collect();
    union.len() > 1 && !sets.iter().any(|s| s.len() == union.len())
}

fn is_ipv4(key: &MatchKey) -> bool {
    matches!(key, MatchKey::Ip(IpAddr::V4(_)))
        || matches!(key, MatchKey::Cidr(n) if n.addr.is_ipv4())
}

/// The rows of one name, as one device.
fn device(rows: &[&Row]) -> Device {
    let lines: Vec<usize> = rows.iter().map(|r| r.line).collect();
    let mut d = Device {
        name: rows.first().map_or_else(String::new, |r| r.name.clone()),
        rows: lines.clone(),
        ..Device::default()
    };
    let at = |line: usize, text: &str| format!("row {line}: {text}");
    for r in rows {
        d.errors.extend(r.errors.iter().map(|e| at(r.line, e)));
        d.warnings.extend(r.warnings.iter().map(|w| at(r.line, w)));
        for key in &r.keys {
            if !d.keys.contains(key) {
                d.keys.push(key.clone());
            }
        }
    }
    let all = rows_text(&lines);
    let groups: Vec<&Vec<String>> = rows
        .iter()
        .map(|r| &r.groups)
        .filter(|g| !g.is_empty())
        .collect();
    if let Some(first) = groups.first() {
        if groups.iter().any(|g| g != first) {
            d.errors.push(format!(
                "{all}: the rows of this name give different groups (or another order)"
            ));
        }
        d.groups.clone_from(first);
    }
    let kinds: Vec<DeviceClass> = rows.iter().filter_map(|r| r.kind).collect();
    if let Some(first) = kinds.first() {
        if kinds.iter().any(|k| k != first) {
            d.errors
                .push(format!("{all}: the rows of this name give different kinds"));
        }
        d.kind = Some(*first);
    }
    if rows.len() > 1 {
        if joins_machines(rows, |k| matches!(k, MatchKey::Mac(_))) || joins_machines(rows, is_ipv4)
        {
            d.errors.push(format!(
                "{all}: one name with different MAC or IPv4 addresses. Two machines need two names; for one machine, list them in one row with `|`"
            ));
        } else {
            d.warnings
                .push(format!("{all}: one device (the same name)"));
        }
        if rows.iter().any(|r| r.name != d.name) {
            d.warnings.push(format!(
                "{all}: the name is spelled differently; the first spelling is kept"
            ));
        }
    }
    if d.keys.len() > MAX_ADDRESSES {
        d.errors
            .push(format!("{all}: more than {MAX_ADDRESSES} addresses"));
        d.keys.truncate(MAX_ADDRESSES);
    }
    if d.groups.len() > MAX_GROUPS {
        d.errors
            .push(format!("{all}: more than {MAX_GROUPS} groups"));
        d.groups.truncate(MAX_GROUPS);
    }
    if d.keys.is_empty() && d.errors.is_empty() {
        d.errors
            .push(format!("{all}: no address: give an ip, mac or match"));
    }
    d
}

/// One address under two names refuses both, each naming the other's rows.
fn shared_addresses(devices: &mut [Device]) {
    let mut holder: HashMap<MatchKey, usize> = HashMap::new();
    let mut clashes: Vec<(usize, usize, MatchKey)> = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        for key in &d.keys {
            match holder.get(key) {
                Some(&j) if j != i => clashes.push((j, i, key.clone())),
                Some(_) => {}
                None => {
                    holder.insert(key.clone(), i);
                }
            }
        }
    }
    for (a, b, key) in clashes {
        for (mine, other) in [(a, b), (b, a)] {
            let Some(there) = devices.get(other).map(|d| rows_text(&d.rows)) else {
                continue;
            };
            if let Some(d) = devices.get_mut(mine) {
                let why = format!(
                    "{}: `{}` is also given to another name ({there})",
                    rows_text(&d.rows),
                    key_text(&key)
                );
                if !d.errors.contains(&why) {
                    d.errors.push(why);
                }
            }
        }
    }
}

/// Reads a CSV of devices.
///
/// # Errors
/// The file is refused as a whole: it cannot be read, or it is over a bound. What is wrong with one
/// device is in that device's `errors`.
pub fn parse(text: &str, rules: &Rules<'_>) -> Result<Devices, CsvError> {
    if text.len() > MAX_BYTES {
        return Err(CsvError::Unreadable(format!(
            "the CSV is {} bytes; at most {MAX_BYTES} are read: split it",
            text.len()
        )));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (body, line, commented) = from_header(text);
    // A header such as `#,name,ip` (an index column) is skipped as a comment: the message about the
    // header that was then not found says so.
    let header_error = |e: CsvError| match e {
        CsvError::Unreadable(why) if commented && why == NEEDS => CsvError::Unreadable(format!(
            "{why} (lines that start with `#` above it are skipped)"
        )),
        other => other,
    };
    let delimiter = delimiter_of(body)?;
    let mut all = records(body, delimiter, line, MAX_ROWS + 1)?.into_iter();
    let Some(header) = all.next() else {
        return Err(header_error(CsvError::Unreadable(NEEDS.to_owned())));
    };
    let width = header.cells.len();
    if width > MAX_COLUMNS {
        return Err(CsvError::TooMany(format!(
            "the CSV has {width} columns; at most {MAX_COLUMNS}"
        )));
    }
    let cols = columns(&header.cells).map_err(header_error)?;
    let mut out = Devices {
        ignored: cols.ignored.clone(),
        ..Devices::default()
    };
    let mut rows = Vec::new();
    for record in all {
        match row(&record, width, &cols, rules) {
            Some(r) => rows.push(r),
            None => out.nameless.push(record.line),
        }
    }
    let mut place: HashMap<String, usize> = HashMap::new();
    let mut named: Vec<Vec<&Row>> = Vec::new();
    for r in &rows {
        let at = if r.usable {
            *place.entry(fold_name(&r.name)).or_insert(named.len())
        } else {
            named.len()
        };
        match named.get_mut(at) {
            Some(group) => group.push(r),
            None => named.push(vec![r]),
        }
    }
    if named.len() > MAX_DEVICES {
        return Err(CsvError::TooMany(format!(
            "the CSV has {} devices; an import takes at most {MAX_DEVICES}",
            named.len()
        )));
    }
    out.devices = named.iter().map(|rows| device(rows)).collect();
    shared_addresses(&mut out.devices);
    Ok(out)
}

#[cfg(test)]
#[path = "devices_csv_tests.rs"]
mod tests;
