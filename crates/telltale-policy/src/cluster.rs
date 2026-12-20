//! REQ: DNS-023 (ADR-306) — names a zone takes from Kubernetes Gateway API routes, merged with the
//! zone's own records away from the query path.
//!
//! The controller's table of finished names reaches [`ClusterNames::set`] (on a watcher thread or a
//! cluster task, never a query thread). Each zone that takes names holds a [`ZoneSlot`]; `set` and
//! [`ClusterNames::register`] merge the zone's static records with the names into one immutable
//! [`ZoneView`] and swap it in whole. A query does one [`ArcSwap`] load and reads the view: the
//! records, a precomputed set of the names that have something below them, and whether the zone
//! has received its first table.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, Weak};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use telltale_proto::NameBuf;

use crate::local::LocalData;

/// Most addresses one cluster name answers with.
pub const MAX_ADDRESSES: usize = 8;

/// What a cluster name answers with: addresses (A and AAAA), or one CNAME target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterTarget {
    Addrs(Vec<IpAddr>),
    Cname(String),
}

/// One finished name: lowercase text, `*.` first for a wildcard, no source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterName {
    pub name: String,
    pub target: ClusterTarget,
}

/// A zone as the table names it: the apex (lowercase, no final dot) and the groups that see it
/// (sorted), which is how the configuration tells two zones of one apex apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ZoneKey {
    apex: String,
    groups: Vec<String>,
}

impl ZoneKey {
    #[must_use]
    pub fn new<I, S>(apex: &str, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut groups: Vec<String> = groups.into_iter().map(|g| g.as_ref().to_owned()).collect();
        groups.sort();
        Self {
            apex: apex.trim_end_matches('.').to_ascii_lowercase(),
            groups,
        }
    }

    #[must_use]
    pub fn apex(&self) -> &str {
        &self.apex
    }

    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

/// The zone's records as a query sees them: swapped in whole, never changed in place.
#[derive(Debug, Default)]
pub struct ZoneView {
    /// The zone's own records and the cluster names that no record of it hides.
    pub data: LocalData,
    /// Every proper label-boundary suffix of every owner in `data`: the names that have something
    /// below them (what `LocalData::has_below` answers by scanning).
    ancestors: HashSet<Box<[u8]>>,
    /// The zone has received its first table.
    pub ready: bool,
    /// Cluster names merged in.
    pub names: usize,
    /// Cluster names left out because the zone's own records hide them (ADR-306).
    pub hidden: usize,
}

impl ZoneView {
    /// Some name below `name` has records (the names that exist without records of their own).
    #[must_use]
    pub fn has_below(&self, name: &NameBuf) -> bool {
        self.ancestors.contains(name.as_wire())
    }
}

/// One zone that takes names: its static records, and the view that answers.
#[derive(Debug)]
pub struct ZoneSlot {
    key: ZoneKey,
    ttl: u32,
    base: LocalData,
    view: ArcSwap<ZoneView>,
}

impl ZoneSlot {
    /// The view to answer from: one atomic load, no allocation, no lock.
    #[must_use]
    pub fn view(&self) -> arc_swap::Guard<Arc<ZoneView>> {
        self.view.load()
    }

    #[must_use]
    pub fn key(&self) -> &ZoneKey {
        &self.key
    }

    /// `name` is answered from a cluster name, not from the zone's own records.
    #[must_use]
    pub fn is_cluster_name(&self, name: &NameBuf) -> bool {
        !self.base.holds(name) && self.view.load().data.holds(name)
    }

    fn rebuild(&self, names: &[ClusterName], ready: bool) {
        self.view
            .store(Arc::new(merge(&self.base, self.ttl, names, ready)));
    }
}

/// The merge: the static records, then each cluster name unless a static record hides it.
fn merge(base: &LocalData, ttl: u32, names: &[ClusterName], ready: bool) -> ZoneView {
    let mut data = base.clone();
    let (mut hidden, mut merged) = (0, 0);
    for n in names {
        let (wild, owner) = match n.name.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, n.name.as_str()),
        };
        let Ok(owner) = NameBuf::from_presentation(owner) else {
            continue;
        };
        if base.hides(wild, &owner) {
            hidden += 1;
            continue;
        }
        let ok = match &n.target {
            ClusterTarget::Addrs(ips) => ips.iter().take(MAX_ADDRESSES).fold(false, |ok, ip| {
                let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
                data.add(&n.name, rt, &ip.to_string(), ttl).is_ok() || ok
            }),
            ClusterTarget::Cname(t) => data.add(&n.name, "CNAME", t, ttl).is_ok(),
        };
        merged += usize::from(ok);
    }
    let ancestors = data.ancestors();
    ZoneView {
        data,
        ancestors,
        ready,
        names: merged,
        hidden,
    }
}

#[derive(Default)]
struct Inner {
    /// The last table's names, by zone key (also keys no zone is registered for yet).
    names: HashMap<ZoneKey, Vec<ClusterName>>,
    /// Keys that have received a table; once in, a key stays.
    ready: HashSet<ZoneKey>,
    slots: Vec<Weak<ZoneSlot>>,
}

/// The names of every zone that takes them, and the slots they are merged into.
#[derive(Default)]
pub struct ClusterNames {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for ClusterNames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock();
        f.debug_struct("ClusterNames")
            .field("keys", &g.names.len())
            .field("ready", &g.ready.len())
            .finish_non_exhaustive()
    }
}

impl ClusterNames {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A slot for the zone `key` over its static records, merged with the names and the state the
    /// registry holds (a reload keeps the last names). The registry keeps a weak reference: a
    /// slot of a configuration that is no longer in use goes away with it.
    pub fn register(&self, key: ZoneKey, ttl: u32, base: LocalData) -> Arc<ZoneSlot> {
        let mut g = self.inner.lock();
        let view = merge(
            &base,
            ttl,
            g.names.get(&key).map_or(&[][..], Vec::as_slice),
            g.ready.contains(&key),
        );
        let slot = Arc::new(ZoneSlot {
            key,
            ttl,
            base,
            view: ArcSwap::from_pointee(view),
        });
        g.slots.retain(|w| w.strong_count() > 0);
        g.slots.push(Arc::downgrade(&slot));
        slot
    }

    /// A table arrived: `tables` replaces every name held. With `complete` (the table was built
    /// from complete lists, at a time after the controller's first), each key in it is ready from
    /// now on. Every live slot is merged again and swapped.
    pub fn set(&self, tables: Vec<(ZoneKey, Vec<ClusterName>)>, complete: bool) {
        let mut g = self.inner.lock();
        if complete {
            g.ready.extend(tables.iter().map(|(k, _)| k.clone()));
        }
        g.names = tables.into_iter().collect();
        g.slots.retain(|w| w.strong_count() > 0);
        let Inner {
            names,
            ready,
            slots,
        } = &*g;
        for slot in slots.iter().filter_map(Weak::upgrade) {
            slot.rebuild(
                names.get(&slot.key).map_or(&[][..], Vec::as_slice),
                ready.contains(&slot.key),
            );
        }
    }

    /// Whether `key` has received its first table.
    #[must_use]
    pub fn is_ready(&self, key: &ZoneKey) -> bool {
        self.inner.lock().ready.contains(key)
    }

    /// The names held for `key` (before any hiding).
    #[must_use]
    pub fn names_for(&self, key: &ZoneKey) -> usize {
        self.inner.lock().names.get(key).map_or(0, Vec::len)
    }

    /// Forgets every name and every ready flag (a test's start, or a node leaving the feature).
    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.names.clear();
        g.ready.clear();
        g.slots.retain(|w| w.strong_count() > 0);
        for slot in g.slots.iter().filter_map(Weak::upgrade) {
            slot.rebuild(&[], false);
        }
    }
}

/// The registry of this process: the one table the node has, the one the zones read.
#[must_use]
pub fn cluster_names() -> &'static ClusterNames {
    static NAMES: OnceLock<ClusterNames> = OnceLock::new();
    NAMES.get_or_init(ClusterNames::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: &str, ip: &str) -> ClusterName {
        ClusterName {
            name: n.into(),
            target: ClusterTarget::Addrs(vec![ip.parse().unwrap()]),
        }
    }

    fn static_data(records: &[(&str, &str, &str)]) -> LocalData {
        let mut d = LocalData::default();
        for (n, t, v) in records {
            d.add(n, t, v, 60).unwrap();
        }
        d
    }

    fn nb(s: &str) -> NameBuf {
        NameBuf::from_presentation(s).unwrap()
    }

    // REQ: DNS-023 (RFC 4592, RFC 8020) — the parent of a wildcard is an empty non-terminal: it
    // exists with no data (NODATA, not NXDOMAIN), in the scan and in the precomputed set alike.
    #[test]
    fn dns_023_the_parent_of_a_wildcard_is_an_empty_non_terminal() {
        let mut d = LocalData::default();
        d.add("*.apps.home.example", "A", "192.0.2.1", 60).unwrap();
        let set = d.ancestors();
        for exists in ["apps.home.example", "home.example", "example"] {
            let q = nb(exists);
            assert!(d.has_below(&q), "{exists} exists");
            assert!(set.contains(q.as_wire()), "{exists} is in the set");
        }
        for absent in ["other.home.example", "x.apps.home.example"] {
            let q = nb(absent);
            assert!(!d.has_below(&q), "{absent} does not");
            assert!(!set.contains(q.as_wire()), "{absent} is not in the set");
        }
    }

    // REQ: DNS-023 — the set of ancestors answers exactly what `has_below` finds by scanning.
    #[test]
    fn dns_023_ancestors_equal_has_below() {
        let mut d = LocalData::default();
        let mut state = 0x9e37_79b9_u32;
        let mut next = |m: u32| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 8) % m
        };
        let labels = ["a", "b", "c", "www", "x1"];
        for _ in 0..80 {
            let depth = 1 + next(4);
            let mut parts: Vec<&str> = (0..depth).map(|_| labels[next(5) as usize]).collect();
            parts.push(if next(2) == 0 {
                "home.example"
            } else {
                "lab.example"
            });
            let n = parts.join(".");
            let n = if next(4) == 0 { format!("*.{n}") } else { n };
            let _ = d.add(&n, "A", "192.0.2.1", 60);
        }
        let set = d.ancestors();
        let mut probes = vec![
            "home.example".to_owned(),
            "example".to_owned(),
            "lab.example".to_owned(),
            "nothing.example".to_owned(),
        ];
        for a in labels {
            for b in labels {
                probes.push(format!("{a}.{b}.home.example"));
                probes.push(format!("{a}.home.example"));
                probes.push(format!("{a}.{b}.lab.example"));
            }
        }
        for p in probes {
            let q = nb(&p);
            assert_eq!(
                set.contains(q.as_wire()),
                d.has_below(&q),
                "ancestors and has_below differ for {p}"
            );
        }
    }

    // REQ: DNS-023 — a static record or a static wildcard hides cluster names, and each is counted.
    #[test]
    fn dns_023_a_static_wildcard_hides_cluster_names_and_counts_them() {
        let base = static_data(&[
            ("app.home.example", "TXT", "kept"),
            ("*.wild.home.example", "A", "192.0.2.9"),
        ]);
        let names = vec![
            name("app.home.example", "192.0.2.1"),
            name("x.wild.home.example", "192.0.2.2"),
            name("a.b.wild.home.example", "192.0.2.3"),
            name("*.sub.wild.home.example", "192.0.2.4"),
            name("*.wild.home.example", "192.0.2.5"),
            name("wild.home.example", "192.0.2.6"),
            name("free.home.example", "192.0.2.7"),
            name("*.free.home.example", "192.0.2.8"),
        ];
        let v = merge(&base, 60, &names, true);
        assert_eq!(v.hidden, 5, "a record, three under the wildcard, its twin");
        assert_eq!(v.names, 3, "the apex of the wildcard and two free names");
        let held = |s: &str| v.data.holds(&nb(s));
        assert!(held("free.home.example") && held("wild.home.example"));
        assert!(held("deep.free.home.example"), "a cluster wildcard answers");
        assert!(held("app.home.example"), "the static record stays");
        // The cluster A of `app` is not there: the static TXT is all the name has.
        let mut out = [0u8; 512];
        let mut buf = [0u8; 512];
        let n = telltale_proto::build_query(
            &mut buf,
            1,
            &nb("app.home.example"),
            telltale_proto::rtype::A,
            1,
            false,
            None,
        )
        .unwrap();
        let q = telltale_proto::parse_query(&buf[..n]).unwrap();
        let len = v.data.answer(&q, &mut out, None).unwrap();
        assert_eq!(
            u16::from_be_bytes([out[6], out[7]]),
            0,
            "no A answer: NODATA ({len} bytes)"
        );
    }

    // REQ: DNS-023 — a static record wins by name: a cluster name the zone's own records already
    // hold (of any type) is not used and is counted; the names beside it stay.
    #[test]
    fn dns_023_a_static_record_wins_by_name() {
        let base = static_data(&[("nas.home.example", "TXT", "mine")]);
        let names = vec![
            name("nas.home.example", "192.0.2.1"),
            name("app.home.example", "192.0.2.2"),
        ];
        let v = merge(&base, 60, &names, true);
        assert_eq!((v.hidden, v.names), (1, 1));
        let mut buf = [0u8; 512];
        let n = telltale_proto::build_query(
            &mut buf,
            1,
            &nb("nas.home.example"),
            telltale_proto::rtype::A,
            1,
            false,
            None,
        )
        .unwrap();
        let q = telltale_proto::parse_query(&buf[..n]).unwrap();
        let mut out = [0u8; 512];
        v.data.answer(&q, &mut out, None).unwrap();
        assert_eq!(
            u16::from_be_bytes([out[6], out[7]]),
            0,
            "NODATA, not the cluster A"
        );
        assert!(v.data.holds(&nb("app.home.example")));
    }

    // REQ: DNS-023 — a zone key is ready only by a complete table that carries it, and stays so;
    // names that arrive before the zone registers are applied at registration.
    #[test]
    fn dns_023_first_table_is_seen_per_zone_key() {
        let reg = ClusterNames::new();
        let a = ZoneKey::new("a.example", ["g1"]);
        let b = ZoneKey::new("b.example", Vec::<String>::new());
        let base = static_data(&[("static.a.example", "A", "192.0.2.1")]);
        let slot_a = reg.register(a.clone(), 60, base.clone());
        let slot_b = reg.register(b.clone(), 60, LocalData::default());
        assert!(!slot_a.view().ready && !slot_b.view().ready);
        // An incomplete table (built before the first lists) sets nothing ready, but its names
        // are held.
        reg.set(
            vec![(a.clone(), vec![name("x.a.example", "192.0.2.2")])],
            false,
        );
        assert!(!slot_a.view().ready);
        assert!(slot_a.view().data.holds(&nb("x.a.example")));
        // A complete table that has no entry for `b` leaves `b` not ready.
        reg.set(vec![(a.clone(), vec![])], true);
        assert!(slot_a.view().ready && !slot_b.view().ready);
        assert!(!reg.is_ready(&b));
        assert!(
            !slot_a.view().data.holds(&nb("x.a.example")),
            "the next table replaces the names"
        );
        // An empty entry makes `b` ready; once ready, a table without it keeps it ready.
        reg.set(vec![(b.clone(), vec![])], true);
        assert!(slot_b.view().ready && reg.is_ready(&a));
        // Names for a key no zone has registered yet are applied when it registers.
        let c = ZoneKey::new("C.example.", Vec::<String>::new());
        assert_eq!(c.apex(), "c.example");
        reg.set(
            vec![(c.clone(), vec![name("y.c.example", "192.0.2.3")])],
            true,
        );
        let slot_c = reg.register(c, 60, LocalData::default());
        assert!(slot_c.view().ready && slot_c.view().data.holds(&nb("y.c.example")));
        // A slot that is dropped is forgotten by the registry.
        drop(slot_c);
        reg.set(vec![], false);
        assert_eq!(reg.inner.lock().slots.len(), 2);
    }

    // REQ: DNS-023 — a swap leaves a guard taken before it intact, and a new load sees the new view.
    #[test]
    fn dns_023_a_swap_leaves_an_old_guard_intact() {
        let reg = ClusterNames::new();
        let k = ZoneKey::new("s.example", Vec::<String>::new());
        let slot = reg.register(k.clone(), 60, LocalData::default());
        reg.set(
            vec![(k.clone(), vec![name("one.s.example", "192.0.2.1")])],
            true,
        );
        let old = slot.view();
        reg.set(vec![(k, vec![name("two.s.example", "192.0.2.2")])], true);
        assert!(old.data.holds(&nb("one.s.example")) && !old.data.holds(&nb("two.s.example")));
        let new = slot.view();
        assert!(new.data.holds(&nb("two.s.example")) && !new.data.holds(&nb("one.s.example")));
    }

    // REQ: DNS-023 — a CNAME and addresses merge as the zone's own records do: one CNAME alone at
    // its name, equal records once, at most eight addresses.
    #[test]
    fn dns_023_records_merge_like_zone_records() {
        let many: Vec<IpAddr> = (1..=12)
            .map(|n| format!("192.0.2.{n}").parse().unwrap())
            .collect();
        let names = vec![
            ClusterName {
                name: "many.s.example".into(),
                target: ClusterTarget::Addrs(many),
            },
            ClusterName {
                name: "alias.s.example".into(),
                target: ClusterTarget::Cname("lb.provider.example".into()),
            },
            name("two.s.example", "2001:db8::1"),
        ];
        let v = merge(&LocalData::default(), 30, &names, true);
        assert_eq!(v.data.len(), MAX_ADDRESSES + 2);
        assert!(v.has_below(&nb("s.example")) && v.has_below(&nb("example")));
        assert!(!v.has_below(&nb("many.s.example")));
    }
}
