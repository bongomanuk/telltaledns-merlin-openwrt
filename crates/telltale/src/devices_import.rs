//! REQ: API-018, FLT-005, FLT-006 (ADR-324; GitHub issue #235) — what a CSV of devices would do on
//! this node. The text is read by [`telltale_config::devices_csv`]; each device then gets one
//! outcome, and the new ones go through the same planner, on the same scratch copy of the stored
//! rows, as a device of a settings file (the module above).
//!
//! It only adds. A name that is taken is `unchanged` or `conflict`; so is nothing else replaced.
//! Adding can still change what a query is taken for (a client ID, a MAC or one address inside a
//! network wins over what matched before), so a new entry that would take an address out of a
//! device's network AND out of its groups is a `conflict`, and every other take-over that can be
//! seen is said in the preview. What depends on the MAC table is only as good as what this node
//! sees at that moment.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use telltale_api::model::ClientInput;
use telltale_api::problem::{Code, Problem};
use telltale_config::devices_csv::{
    self, CsvError, Device, fold_name, key_text, normalized, rows_text,
};
use telltale_config::{Cidr, ClientConfig, Config, DeviceClass, MatchKey};
use telltale_policy::{ClientTable, MacFrom, MacTable};
use telltale_store::state::State;

use super::super::mac_addresses;
use super::{Entry, Origin, Outcome, Plan, Run, Sources, WriteBase, shown, write_base};
use crate::routers::pushed::hides_text_shown;
use crate::settings_file::{self, Kind};

/// The longest line of what an entry says, so that no answer cuts it (`shown`).
const LINE: usize = 150;

const TOO_SLOW: &str = "checking the CSV took longer than this node allows (20 seconds)";

fn refusal(e: CsvError) -> Problem {
    match e {
        CsvError::Unreadable(why) => Problem::invalid(shown(&why)).hint(
            "A CSV needs a header row (`name`, and `ip`, `mac` or `match`), UTF-8 text and at most 256 KiB.",
        ),
        CsvError::TooMany(why) => Problem::new(Code::InvalidConfig, why)
            .hint("Split the file and import the parts."),
    }
}

/// A device that is in effect here, its addresses in the spelling they are compared in.
struct Known {
    name: String,
    keys: Vec<MatchKey>,
    groups: Vec<String>,
    kind: Option<DeviceClass>,
}

/// A network that names a device: one in effect here, or one this file adds.
struct Net {
    cidr: Cidr,
    name: String,
    groups: Vec<String>,
    /// Quick rules that name the device.
    rules: usize,
    /// The device of this file that adds it; `None` for a network that is here already.
    from: Option<usize>,
}

/// The most specific of `nets` that holds `addr`, of those shorter than `prefix` and not added by
/// the file's device `me`; of networks that are as long, the first, as identification keeps it.
fn most_specific(nets: &[Net], addr: IpAddr, prefix: u8, me: usize) -> Option<&Net> {
    nets.iter()
        .rev()
        .filter(|n| n.from != Some(me))
        .filter(|n| n.cidr.prefix < prefix && n.cidr.contains(addr))
        .max_by_key(|n| n.cidr.prefix)
}

/// What is defined and in effect on this node.
struct Here {
    devices: Vec<Known>,
    by_name: HashMap<String, usize>,
    /// Each address and the device that holds it (the first, as identification keeps it).
    owner: HashMap<MatchKey, usize>,
    nets: Vec<Net>,
    /// Every name that is taken, and where (hidden and shadowed rows too).
    names: HashMap<String, Origin>,
    groups: HashSet<String>,
    /// For what a network gives a device (ADR-050, ADR-220).
    table: ClientTable,
    macs: Arc<MacTable>,
    router_macs: bool,
    /// Quick rules naming each device.
    rules: HashMap<String, usize>,
}

/// What a reload would make of the stored rows; where they don't apply, the base and each stored
/// device whose name the base has not.
fn in_effect(wb: &WriteBase, stored: &crate::managed::Entries) -> Config {
    crate::managed::merge_with(&wb.base, stored, wb.inherited).unwrap_or_else(|_| {
        let mut cfg = (*wb.base).clone();
        for (name, row) in &stored.clients {
            if let crate::managed::Ovr::Set(c) = row
                && !cfg.client.iter().any(|x| x.name.as_str() == name)
            {
                cfg.client.push(c.clone());
            }
        }
        cfg
    })
}

fn keys_of(c: &ClientConfig) -> Vec<MatchKey> {
    c.match_keys
        .iter()
        .filter_map(|k| MatchKey::parse(k).ok())
        .map(normalized)
        .collect()
}

/// The networks of `keys` that queries are matched against, in their one spelling: what another
/// entry can take an address from.
fn matched_networks<'a>(keys: impl IntoIterator<Item = &'a str>) -> Vec<Cidr> {
    keys.into_iter()
        .filter_map(|k| MatchKey::parse(k).ok())
        .filter(|k| {
            !matches!(k, MatchKey::Cidr(n) if n.addr.is_ipv6() && n.addr.to_canonical().is_ipv4())
        })
        .filter_map(|k| match normalized(k) {
            MatchKey::Cidr(net) => Some(net),
            _ => None,
        })
        .collect()
}

impl Here {
    fn new(src: &Sources, wb: &WriteBase, stored: &crate::managed::Entries) -> Self {
        let cfg = in_effect(wb, stored);
        let mut names = HashMap::new();
        for (name, _) in &stored.clients {
            names.insert(fold_name(name), Origin::Stored);
        }
        if wb.inherited {
            for c in &wb.base.client {
                names.insert(fold_name(&c.name), Origin::Inherited);
            }
        }
        for c in &wb.own.client {
            names.insert(fold_name(&c.name), Origin::File);
        }
        let mut rules: HashMap<String, usize> = HashMap::new();
        for r in &cfg.rule {
            let listed: BTreeSet<String> =
                r.devices.iter().map(|d| d.to_ascii_lowercase()).collect();
            for d in listed {
                *rules.entry(d).or_default() += 1;
            }
        }
        let mut here = Self {
            devices: Vec::new(),
            by_name: HashMap::new(),
            owner: HashMap::new(),
            nets: Vec::new(),
            names,
            groups: cfg
                .group
                .iter()
                .map(|g| g.name.to_string())
                .chain(["default".to_owned()])
                .collect(),
            table: ClientTable::from_config(&cfg),
            macs: src.pipeline.neighbors.table(),
            router_macs: cfg.clients.router_macs,
            rules,
        };
        for c in &cfg.client {
            let at = here.devices.len();
            let known = Known {
                name: c.name.to_string(),
                keys: keys_of(c),
                groups: c.groups.iter().map(ToString::to_string).collect(),
                kind: c.kind,
            };
            here.by_name.entry(fold_name(&known.name)).or_insert(at);
            for key in &known.keys {
                here.owner.entry(key.clone()).or_insert(at);
            }
            for cidr in matched_networks(c.match_keys.iter().map(|k| &**k)) {
                let rules = here.rules_naming(&known.name);
                here.nets.push(Net {
                    cidr,
                    name: known.name.clone(),
                    groups: known.groups.clone(),
                    rules,
                    from: None,
                });
            }
            here.devices.push(known);
        }
        here
    }

    fn rules_naming(&self, name: &str) -> usize {
        self.rules
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
    }

    fn holder(&self, key: &MatchKey) -> Option<&Known> {
        self.owner.get(key).and_then(|&i| self.devices.get(i))
    }

    /// The networks the file's device `me` adds.
    fn add_networks(&mut self, d: &Device, me: usize) {
        for key in &d.keys {
            if let MatchKey::Cidr(net) = key {
                self.nets.push(Net {
                    cidr: *net,
                    name: d.name.clone(),
                    groups: d.groups.clone(),
                    rules: 0,
                    from: Some(me),
                });
            }
        }
    }

    /// Takes the networks of the file's device `me` out again; whether it had any.
    fn drop_networks(&mut self, me: usize) -> bool {
        let before = self.nets.len();
        self.nets.retain(|n| n.from != Some(me));
        self.nets.len() != before
    }

    /// A device whose queries a new entry could take away: one that has groups or quick rules, a
    /// network device first (those of this file included, `grouped` being its other devices with
    /// groups).
    fn guarded<'a>(&'a self, me: usize, grouped: &[(usize, &'a str)]) -> Option<&'a str> {
        let net = self
            .nets
            .iter()
            .find(|n| n.from != Some(me) && (!n.groups.is_empty() || n.rules > 0));
        net.map(|n| n.name.as_str())
            .or_else(|| {
                self.devices
                    .iter()
                    .find(|d| !d.groups.is_empty() || self.rules_naming(&d.name) > 0)
                    .map(|d| d.name.as_str())
            })
            .or_else(|| grouped.iter().find(|(i, _)| *i != me).map(|(_, n)| *n))
    }

    /// The addresses this node sees for each of `macs` now, a router's only while `router_macs` is
    /// on (as identification reads them).
    fn addresses(&self, src: &Sources, macs: &[[u8; 6]]) -> HashMap<[u8; 6], Vec<IpAddr>> {
        // The one reader of the MAC table by MAC (FLT-006, ADR-229).
        let mut out = mac_addresses(src, macs);
        for list in out.values_mut() {
            list.retain(|&ip| self.mac_at(ip).is_some());
        }
        out
    }

    /// The MAC this node sees at `ip` now, as identification would use it.
    fn mac_at(&self, ip: IpAddr) -> Option<[u8; 6]> {
        self.macs
            .get(ip.to_canonical())
            .filter(|e| self.router_macs || e.from == MacFrom::Kernel)
            .map(|e| e.mac)
    }

    /// Whether a device with `groups` (none: its network's) at `addr` (with `nested`: anywhere in
    /// that network) gets the groups `theirs`, at every site.
    fn same_groups(
        &self,
        groups: &[String],
        addr: IpAddr,
        nested: Option<Cidr>,
        theirs: &[String],
    ) -> bool {
        let theirs: BTreeSet<&str> = theirs.iter().map(String::as_str).collect();
        if !groups.is_empty() {
            return groups.iter().map(String::as_str).collect::<BTreeSet<_>>() == theirs;
        }
        // A network with a narrower group network inside it gives different groups in parts.
        if let Some(net) = nested
            && self.table.groups().iter().any(|g| {
                g.networks
                    .iter()
                    .any(|n| n.prefix > net.prefix && net.contains(n.addr))
            })
        {
            return false;
        }
        self.table
            .address_groups_by_site(addr)
            .into_iter()
            .all(|(_, id)| {
                self.table
                    .groups()
                    .get(usize::from(id))
                    .is_some_and(|g| theirs.len() == 1 && theirs.contains(&*g.name))
            })
    }
}

/// What a new device takes from a network's device at `addr`: a reason to leave it out
/// (`Err`), or a sentence for the preview.
fn take_over(
    here: &Here,
    (me, d): (usize, &Device),
    addr: IpAddr,
    prefix: u8,
    nested: Option<Cidr>,
    what: &str,
) -> Result<Option<String>, String> {
    let Some(around) = most_specific(&here.nets, addr, prefix, me) else {
        return Ok(None);
    };
    if !around.groups.is_empty() && !here.same_groups(&d.groups, addr, nested, &around.groups) {
        return Err(format!(
            "`{what}` is in the network of `{}`, whose groups this device would not have",
            around.name
        ));
    }
    let stops = match around.rules {
        0 => "its name stops".to_owned(),
        1 => "its name, 1 quick rule stop".to_owned(),
        n => format!("its name, {n} quick rules stop"),
    };
    Ok(Some(format!(
        "takes `{what}` from `{}`: {stops} applying there",
        around.name
    )))
}

/// The outcome of a device whose name is taken: nothing is stored either way.
fn taken(here: &Here, d: &Device, origin: Origin) -> (Outcome, Option<String>) {
    let known = here
        .by_name
        .get(&fold_name(&d.name))
        .and_then(|&i| here.devices.get(i));
    let Some(known) = known else {
        return (
            Outcome::Conflict,
            Some(match origin {
                Origin::Stored => {
                    "this name is stored here and not in use (a removed or overridden entry)"
                        .to_owned()
                }
                _ => "this name is defined here".to_owned(),
            }),
        );
    };
    let mut differs = Vec::new();
    if let Some(key) = d.keys.iter().find(|k| !known.keys.contains(k)) {
        differs.push(format!("`{}` is not one of its addresses", key_text(key)));
    }
    if !d.groups.is_empty() && d.groups != known.groups {
        differs.push(if known.groups.is_empty() {
            "it has no group here".to_owned()
        } else {
            format!("its groups here are {}", known.groups.join(", "))
        });
    }
    if d.kind.is_some() && d.kind != known.kind {
        differs.push("its kind differs".to_owned());
    }
    if differs.is_empty() {
        (Outcome::Unchanged, None)
    } else {
        (
            Outcome::Conflict,
            Some(format!(
                "an import never changes a device, and this one differs: {}",
                differs.join("; ")
            )),
        )
    }
}

/// The outcome of a new name against the devices here (and the networks and addresses this file
/// adds before it): `Err` is why it is left out, `Ok` what the preview says about it.
fn take_overs(
    here: &Here,
    d: &Device,
    mac_addresses: &HashMap<[u8; 6], Vec<IpAddr>>,
    file_ips: &HashMap<IpAddr, usize>,
    grouped: &[(usize, &str)],
    me: usize,
) -> Result<Vec<String>, String> {
    for key in &d.keys {
        if let Some(other) = here.holder(key) {
            return Err(format!(
                "`{}` already identifies `{}`",
                key_text(key),
                other.name
            ));
        }
    }
    let mut notes = Vec::new();
    // A quick rule's entry is read as a device's name before it is read as an address.
    if matches!(
        MatchKey::parse(&d.name),
        Ok(MatchKey::Ip(_) | MatchKey::Cidr(_))
    ) {
        notes.push(match here.rules_naming(&d.name) {
            0 => "this name reads as an address: a quick rule that lists it would mean this device"
                .to_owned(),
            n => format!(
                "this name reads as an address that {n} quick rule(s) list: they would apply to this device instead"
            ),
        });
    }
    for key in &d.keys {
        match key {
            MatchKey::Ip(ip) => {
                let width = if ip.is_ipv4() { 32 } else { 128 };
                notes.extend(take_over(here, (me, d), *ip, width, None, &key_text(key))?);
                // REQ: FLT-006 — the MAC is matched before the address.
                if let Some(other) = here
                    .mac_at(*ip)
                    .and_then(|m| here.holder(&MatchKey::Mac(m)))
                {
                    notes.push(format!(
                        "the MAC seen at `{ip}` identifies `{}`, which wins for it",
                        other.name
                    ));
                }
            }
            MatchKey::Cidr(net) => {
                notes.extend(take_over(
                    here,
                    (me, d),
                    net.addr,
                    net.prefix,
                    Some(*net),
                    &key_text(key),
                )?);
            }
            MatchKey::Mac(mac) => {
                let seen = mac_addresses.get(mac).map_or(&[][..], Vec::as_slice);
                for &ip in seen {
                    // REQ: FLT-006 — the MAC is matched before the address: this entry would take
                    // that device's queries.
                    if let Some(other) = here.holder(&MatchKey::Ip(ip)) {
                        return Err(format!(
                            "`{}` is at `{ip}` now, which identifies `{}`",
                            key_text(key),
                            other.name
                        ));
                    }
                    if file_ips.get(&ip).is_some_and(|&i| i != me) {
                        return Err(format!(
                            "`{}` is at `{ip}` now, which this CSV gives to another name",
                            key_text(key)
                        ));
                    }
                    let width = if ip.is_ipv4() { 32 } else { 128 };
                    notes.extend(take_over(here, (me, d), ip, width, None, &ip.to_string())?);
                }
                // Seen over IPv6 only (a link-local entry, the IPv4 one aged out) says nothing of
                // the addresses devices and networks are mostly named by.
                if !seen.iter().any(|ip| ip.to_canonical().is_ipv4())
                    && let Some(other) = here.guarded(me, grouped)
                {
                    notes.push(format!(
                        "`{}` is not seen at an IPv4 address now: a MAC wins over an address or network, so it could take queries from `{other}` (or another)",
                        key_text(key)
                    ));
                }
            }
            MatchKey::ClientId(_) => notes.push(format!(
                "queries with `{}` count as this device from any address, one another device holds too",
                key_text(key)
            )),
        }
    }
    notes.sort();
    notes.dedup();
    Ok(notes)
}

/// `label a, b, c` in lines no answer cuts.
fn lines(label: &str, items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    for item in items {
        if !line.is_empty() && line.chars().count() + item.chars().count() + 2 > LINE {
            out.push(std::mem::take(&mut line));
        }
        if line.is_empty() {
            line = format!("{label} {item}");
        } else {
            line.push_str(", ");
            line.push_str(item);
        }
    }
    out.extend((!line.is_empty()).then_some(line));
    out
}

/// What will be stored, for the preview.
fn stored_as(c: &ClientConfig) -> Vec<String> {
    let texts = |v: &[telltale_config::SafeString]| -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    };
    let mut out = lines("match:", &texts(&c.match_keys));
    if c.groups.is_empty() {
        out.push("no group: it keeps its network's group, else `default`".to_owned());
    } else {
        out.extend(lines("groups:", &texts(&c.groups)));
    }
    if let Some(kind) = c.kind {
        out.push(format!("kind: {}", kind.as_str()));
    }
    out
}

/// What an apply would store, as one value: the preview gives it, the apply sends it back, and
/// anything else is refused (the MAC table may have changed in between, which no version says).
fn hash_of(rows: &[(String, String, String)]) -> String {
    let mut h = blake3::Hasher::new();
    for part in rows.iter().flat_map(|(a, b, c)| [a, b, c]) {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn entry(name: &str, outcome: Outcome) -> Entry {
    Entry {
        kind: Kind::Client,
        name: name.to_owned(),
        outcome,
        origin: None,
        reason: None,
        fields: Vec::new(),
        warnings: Vec::new(),
    }
}

/// The first of a device's problems, and how many more there are.
fn first_of(errors: &[String]) -> String {
    let first = errors.first().cloned().unwrap_or_default();
    match errors.len() {
        0 | 1 => first,
        n => format!("(and {} more) {first}", n - 1),
    }
}

/// The groups a device names that no group here has, each with the one that differs only in case.
fn missing_groups(here: &Here, d: &Device) -> Option<String> {
    let group = d.groups.iter().find(|g| !here.groups.contains(*g))?;
    let near = here.groups.iter().find(|g| g.eq_ignore_ascii_case(group));
    Some(match near {
        Some(near) => format!("there is no group `{group}` (names are case sensitive: `{near}`)"),
        None => format!("there is no group `{group}`: create it first"),
    })
}

/// Checks a CSV of devices against this node and says what an import would do. Stores nothing; the
/// arguments are [`super::plan`]'s.
#[allow(clippy::too_many_lines)] // one pass: read, classify in order, plan the new ones
pub(super) fn plan(
    src: &Sources,
    state: &State,
    text: &str,
    by: &str,
    now: u64,
    budget: Duration,
) -> Result<Plan, Problem> {
    let started = Instant::now();
    let in_time = || {
        if started.elapsed() > budget {
            Err(Problem::unavailable(TOO_SLOW).hint("Split the file and import the parts."))
        } else {
            Ok(())
        }
    };
    let (scratch, version) = state.scratch_copy().map_err(Problem::from)?;
    let stored = crate::managed::entries(&scratch);
    let mut here = Here::new(src, &write_base(src), &stored);
    let read = devices_csv::parse(
        text,
        &devices_csv::Rules {
            hidden: &hides_text_shown,
            is_group: &|g| here.groups.contains(g),
        },
    )
    .map_err(refusal)?;

    // Each device's outcome, decided against what is here, before anything is planned.
    let mut entries: Vec<Entry> = Vec::with_capacity(read.devices.len() + 1);
    let mut new = Vec::new();
    for (i, d) in read.devices.iter().enumerate() {
        let at = |why: String| format!("{}: {why}", rows_text(&d.rows));
        let mut e = entry(&d.name, Outcome::Add);
        if !d.errors.is_empty() {
            e.outcome = Outcome::Refused;
            e.reason = Some(first_of(&d.errors));
        } else if let Some(why) = missing_groups(&here, d) {
            // Before the name is looked at: a missing group refuses the whole apply.
            e.outcome = Outcome::Refused;
            e.reason = Some(at(why));
        } else if let Some(&origin) = here.names.get(&fold_name(&d.name)) {
            let (outcome, why) = taken(&here, d, origin);
            e.outcome = outcome;
            e.origin = Some(origin);
            e.reason = why.map(at);
        } else {
            new.push(i);
        }
        entries.push(e);
    }
    let file_ips: HashMap<IpAddr, usize> = new
        .iter()
        .filter_map(|&i| read.devices.get(i).map(|d| (i, d)))
        .flat_map(|(i, d)| {
            d.keys.iter().filter_map(move |k| match k {
                MatchKey::Ip(ip) => Some((*ip, i)),
                _ => None,
            })
        })
        .collect();
    let macs: Vec<[u8; 6]> = new
        .iter()
        .filter_map(|&i| read.devices.get(i))
        .flat_map(|d| d.keys.iter())
        .filter_map(|k| match k {
            MatchKey::Mac(m) => Some(*m),
            _ => None,
        })
        .collect();
    let mac_addresses = here.addresses(src, &macs);
    // Every network this file adds counts for each other device of it, wherever it stands in the
    // file: all of them are in place before any device is decided, and a device that is left out
    // takes its own back. Widest network first, devices without one last.
    let widest = |i: usize| {
        read.devices
            .get(i)
            .and_then(|d| {
                d.keys
                    .iter()
                    .filter_map(|k| match k {
                        MatchKey::Cidr(n) => Some(n.prefix),
                        _ => None,
                    })
                    .min()
            })
            .unwrap_or(u8::MAX)
    };
    let mut order = new.clone();
    order.sort_by_key(|&i| widest(i));
    let grouped: Vec<(usize, &str)> = new
        .iter()
        .filter_map(|&i| read.devices.get(i).map(|d| (i, d)))
        .filter(|(_, d)| !d.groups.is_empty())
        .map(|(i, d)| (i, d.name.as_str()))
        .collect();
    for &i in &order {
        if let Some(d) = read.devices.get(i) {
            here.add_networks(d, i);
        }
    }
    let mut notes: HashMap<usize, Vec<String>> = HashMap::new();
    let mut left_out: HashSet<usize> = HashSet::new();
    let mut again = true;
    // Once more when a network was taken back: what was said of the others may have named it.
    while std::mem::take(&mut again) {
        for &i in &order {
            in_time()?;
            let (Some(d), Some(e)) = (read.devices.get(i), entries.get_mut(i)) else {
                continue;
            };
            if left_out.contains(&i) {
                continue;
            }
            match take_overs(&here, d, &mac_addresses, &file_ips, &grouped, i) {
                Ok(said) => {
                    let rows = rows_text(&d.rows);
                    notes.insert(
                        i,
                        said.into_iter().map(|s| format!("{rows}: {s}")).collect(),
                    );
                }
                Err(why) => {
                    e.outcome = Outcome::Conflict;
                    e.reason = Some(format!("{}: {why}", rows_text(&d.rows)));
                    notes.remove(&i);
                    left_out.insert(i);
                    again |= here.drop_networks(i);
                }
            }
        }
    }

    // The new ones, in the file's order, through the planner every change goes through.
    let run = Run {
        src,
        scratch,
        by,
        now,
    };
    let mut plan = Plan {
        entries: Vec::new(),
        rows: Vec::new(),
        git: Vec::new(),
        recent_queries: 0,
        warnings: Vec::new(),
        version,
        not_selected: 0,
        format: settings_file::FORMAT,
        from: "csv".to_owned(),
        kinds: vec![Kind::Client],
        hash: None,
    };
    // Ahead of the planner's own warnings, which are cut at 20.
    plan.warnings
        .extend(lines("ignored columns:", &read.ignored));
    if !macs.is_empty() {
        plan.warnings.push(
            "MAC addresses are only checked against what this node sees now, not other nodes or later"
                .to_owned(),
        );
    }
    for (i, mut e) in entries.into_iter().enumerate() {
        if e.outcome == Outcome::Add
            && let Some(d) = read.devices.get(i)
        {
            in_time()?;
            let input = ClientInput {
                name: Some(d.name.clone()),
                matches: d.keys.iter().map(key_text).collect(),
                groups: d.groups.clone(),
                kind: d.kind.map(|k| k.as_str().to_owned()),
            };
            match run.plan_device(input, true) {
                Ok(p) => {
                    let body = p.rows.first().map(|r| r.2.as_str()).unwrap_or_default();
                    let after: ClientConfig = serde_json::from_str(body)
                        .map_err(|_| Problem::internal("the planned device can't be read back"))?;
                    e.warnings = stored_as(&after);
                    e.warnings.extend(notes.remove(&i).unwrap_or_default());
                    e.warnings.extend(d.warnings.iter().cloned());
                    plan.rows.extend(p.rows);
                    plan.git.push(p.git);
                    plan.recent_queries = plan.recent_queries.saturating_add(p.recent_queries);
                    for w in p.warnings {
                        if !plan.warnings.contains(&w) && plan.warnings.len() < 20 {
                            plan.warnings.push(w);
                        }
                    }
                }
                Err(problem) => {
                    e.outcome = Outcome::Refused;
                    e.reason = Some(format!("{}: {}", rows_text(&d.rows), problem.detail));
                }
            }
        }
        plan.entries.push(e);
    }
    if !read.nameless.is_empty() {
        let n = read.nameless.len();
        let mut e = entry(
            &if n == 1 {
                "1 row without a name".to_owned()
            } else {
                format!("{n} rows without a name")
            },
            Outcome::LeftOut,
        );
        e.reason = Some(format!("{}: no name", rows_text(&read.nameless)));
        plan.entries.push(e);
    }
    plan.hash = Some(hash_of(&plan.rows));
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_018_csv_only_a_network_queries_are_matched_against_is_taken_from() {
        let nets = matched_networks([
            "::ffff:10.7.0.0/120",
            "10.8.0.0/24",
            "fd00::/64",
            "10.9.0.1",
        ]);
        let shown: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["10.8.0.0/24", "fd00::/64"]);
    }

    #[test]
    fn api_018_csv_of_equally_long_networks_the_first_is_compared_as_identification_keeps_it() {
        let net = |name: &str| Net {
            cidr: Cidr {
                addr: IpAddr::from([10, 7, 0, 0]),
                prefix: 24,
            },
            name: name.to_owned(),
            groups: Vec::new(),
            rules: 0,
            from: None,
        };
        let nets = [net("one"), net("two")];
        let found = most_specific(&nets, IpAddr::from([10, 7, 0, 9]), 32, 0);
        assert_eq!(found.map(|n| n.name.as_str()), Some("one"));
    }
}
