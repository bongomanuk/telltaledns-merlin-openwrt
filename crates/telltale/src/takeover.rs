//! REQ: CLU-005, CLU-004, FLT-004 (ADR-335) — what a node that took over as cluster primary waits
//! for before it compiles a filter of its own.
//!
//! A replica holds the primary's compiled snapshot and none of its list sources; a node that was
//! primary before holds the sources as it last downloaded them. So a node that takes over keeps
//! serving and publishing the snapshot it took over (the inherited one) until it has a current
//! copy of every list in that snapshot that is still enabled: the content the snapshot was compiled
//! from, or content this node confirmed with the list's source since it took over. There is no
//! time limit. Disabling or removing a list ends the wait for it.
//!
//! A download with no rules, or far fewer than the list had in the inherited snapshot, counts only
//! once the source has served the same content again, as a list that shrank does anywhere else
//! (ADR-147): this node may have no copy of its own to compare it with. A copy from another address
//! than the list's `url` that is that short, or was published more than 48 hours before the
//! snapshot, doesn't count however often it is confirmed (FLT-020).
//!
//! A node that follows a primary compiles nothing at all ([`follows`]).
//!
//! Nothing here is on the query path.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use telltale_cluster::node::{self, Role};
use telltale_filter::fetch::{LAG_SECS, ListMeta, Store, shrank_too_much};
use telltale_filter::parse::{ListOptions, parse_list};
use tracing::warn;

use crate::lists::{read_manifest, snapshot_versions};

/// Beside `applied.json`: which snapshot this node took over, and what it had confirmed then.
const MARK: &str = "takeover.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// The last version applied as a replica, `(epoch, seq)`: another one is another takeover.
    applied: (u64, u64),
    /// The newest snapshot on disk when this node took over (0: there was none).
    snapshot: u64,
    /// When each of that snapshot's lists had last been confirmed with its source, as this node's
    /// stored copies say (lists never confirmed have no entry). A later confirmation is one since
    /// the takeover: no clock is compared, so a clock that was wrong or has been set since (a
    /// board without a battery clock) changes nothing.
    confirmed: BTreeMap<String, u64>,
    /// The content counted for each list that has other content than the snapshot's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    counted: BTreeMap<String, Sighting>,
    /// The downloads the fetcher held for shrinking against this node's own copy (ADR-147).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    held: BTreeMap<String, Sighting>,
}

/// Content seen once: its hash and the list's last confirmation at that moment. A later
/// confirmation of the same content is the source serving it again (of a mirror's copy, it is only
/// the rules already counted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Sighting {
    hash: String,
    at: Option<u64>,
    /// Its rules (not counted for a held download, which isn't stored).
    #[serde(default)]
    rules: u64,
    /// The copy counted came from another address than the list's `url`.
    #[serde(default)]
    mirrored: bool,
}

impl Sighting {
    fn served_again(&self, meta: &ListMeta) -> bool {
        meta.content_hash.as_deref() == Some(self.hash.as_str()) && meta.last_success != self.at
    }
}

/// Why a list is awaited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Why {
    /// No current copy. `ask`: the fetcher may be asked for one now (not while it holds a
    /// download for shrinking, whose second look waits for the schedule or the operator).
    Missing { ask: bool },
    /// What the source serves has `rules` rules where the inherited snapshot has `entries`
    /// entries: it waits for the source to serve the same content again.
    Short { rules: u64, entries: u64 },
    /// REQ: FLT-020 — the copy came from another address than the list's `url`, and is far smaller
    /// than the inherited list or published well before the snapshot: it doesn't count.
    Mirrored { rules: u64, entries: u64 },
}

/// A list a compile waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Awaited {
    pub(crate) name: String,
    pub(crate) why: Why,
}

/// REQ: CLU-005, CLU-003 (ADR-335) — whether this node takes its lists from a primary, and so
/// compiles nothing: a cluster member that has applied a version and isn't the primary. Read from
/// disk each time, so it holds also when the reload that stops the list tasks failed.
pub(crate) fn follows(data_dir: &Path) -> bool {
    node::Identity::load(data_dir)
        .ok()
        .flatten()
        .is_some_and(|id| {
            id.meta.role != Some(Role::Primary)
                && crate::replication::last_applied_in(data_dir).is_some()
        })
}

/// Records the takeover, if this node is a primary that has applied a version as a replica. Call
/// it before the list fetcher starts, so that every confirmation the fetcher records is told apart
/// from those this node had already.
pub(crate) fn note(data_dir: &Path) {
    mark(data_dir);
}

/// This node's takeover, recorded on the first call after it: `None` for a standalone node, a
/// replica, an emergency primary, and a primary that never followed another.
fn mark(data_dir: &Path) -> Option<Mark> {
    let id = node::Identity::load(data_dir).ok().flatten()?;
    if id.meta.role != Some(Role::Primary) {
        return None;
    }
    let applied = crate::replication::last_applied_in(data_dir)?;
    let applied = (applied.epoch, applied.seq);
    let path = node::dir_of(data_dir).join(MARK);
    if let Some(m) = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Mark>(&b).ok())
        .filter(|m| m.applied == applied)
    {
        return Some(m);
    }
    let newest = snapshot_versions(&data_dir.join("snapshots")).pop();
    let confirmed = newest
        .as_ref()
        .and_then(|(_, dir)| read_manifest(dir))
        .zip(Store::open(data_dir).ok())
        .map(|(manifest, store)| {
            manifest
                .lists
                .into_iter()
                .filter_map(|l| Some((l.name.clone(), store.load_meta(&l.name).last_success?)))
                .collect()
        })
        .unwrap_or_default();
    let m = Mark {
        applied,
        snapshot: newest.map_or(0, |(v, _)| v),
        confirmed,
        counted: BTreeMap::new(),
        held: BTreeMap::new(),
    };
    save(data_dir, &m);
    Some(m)
}

fn save(data_dir: &Path, m: &Mark) {
    let path = node::dir_of(data_dir).join(MARK);
    let tmp = path.with_extension("tmp");
    let saved = serde_json::to_vec(m)
        .map_err(std::io::Error::other)
        .and_then(|b| std::fs::write(&tmp, b))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = saved {
        warn!(
            "cluster: can't record the takeover in {}: {e}",
            path.display()
        );
    }
}

/// The lists a compile waits for, in the inherited snapshot's order: empty when it may go ahead.
/// `enabled` names the lists the configuration compiles now; `max_shrink_percent` is `[filter]`'s.
/// Blocking: it may parse a stored list (once per content).
pub(crate) fn awaited(
    data_dir: &Path,
    store: &Store,
    enabled: &HashSet<&str>,
    max_shrink_percent: u8,
) -> Vec<Awaited> {
    let Some(mut m) = mark(data_dir) else {
        return Vec::new();
    };
    // Once this node has compiled its own snapshot, the newest one is no longer the inherited one.
    let Some((_, dir)) = snapshot_versions(&data_dir.join("snapshots"))
        .pop()
        .filter(|(v, _)| *v == m.snapshot)
    else {
        return Vec::new();
    };
    let Some(manifest) = read_manifest(&dir) else {
        return Vec::new();
    };
    let before = m.clone();
    let mut out = Vec::new();
    for l in &manifest.lists {
        if !enabled.contains(l.name.as_str()) {
            continue;
        }
        let meta = store.load_meta(&l.name);
        if meta.content_hash.as_deref() == Some(l.source_hash.as_str()) {
            continue;
        }
        let entries = manifest
            .stats
            .per_list
            .iter()
            .find(|s| s.id == l.id)
            .map_or(0, |s| s.entries);
        let inherited = Inherited {
            entries,
            created: manifest.created,
        };
        if let Some(why) = why_awaited(&mut m, store, &l.name, &meta, inherited, max_shrink_percent)
        {
            out.push(Awaited {
                name: l.name.clone(),
                why,
            });
        }
    }
    if m != before {
        save(data_dir, &m);
    }
    out
}

/// What the inherited snapshot has of a list.
#[derive(Debug, Clone, Copy)]
struct Inherited {
    entries: u64,
    /// When the snapshot was compiled (unix seconds).
    created: u64,
}

/// Why the list `name`, whose stored copy (`meta`) has other content than the inherited
/// snapshot's, is still awaited (`None`: its copy is current).
fn why_awaited(
    m: &mut Mark,
    store: &Store,
    name: &str,
    meta: &ListMeta,
    inherited: Inherited,
    max_shrink_percent: u8,
) -> Option<Why> {
    let entries = inherited.entries;
    if let Some(hash) = &meta.held_hash
        && m.held.get(name).is_none_or(|h| h.hash != *hash)
    {
        m.held.insert(
            name.to_owned(),
            Sighting {
                hash: hash.clone(),
                at: meta.last_success,
                rules: 0,
                mirrored: false,
            },
        );
    }
    let confirmed = meta.has_content()
        && meta.last_success.is_some()
        && meta.last_success != m.confirmed.get(name).copied();
    if !confirmed {
        return Some(Why::Missing {
            ask: meta.held_hash.is_none(),
        });
    }
    // A file or inline list is short because someone edited it (ADR-147).
    let url = meta.source.starts_with("http://") || meta.source.starts_with("https://");
    // REQ: FLT-020 — serving it again is `url`'s to do: a mirror's 304 doesn't count.
    let mirrored = meta.served_by.is_some();
    if !url || !mirrored && m.held.get(name).is_some_and(|h| h.served_again(meta)) {
        return None;
    }
    let seen = m.counted.get(name).filter(|s| {
        meta.content_hash.as_deref() == Some(s.hash.as_str()) && s.mirrored == mirrored
    });
    if !mirrored && seen.is_some_and(|s| s.served_again(meta)) {
        return None;
    }
    let rules = if let Some(s) = seen {
        s.rules
    } else {
        // An unreadable copy is no copy.
        let Ok(data) = store.read_source(name) else {
            return Some(Why::Missing { ask: true });
        };
        let rules = parse_list(&data, ListOptions::default(), |_, _| {}).rules;
        m.counted.insert(
            name.to_owned(),
            Sighting {
                hash: meta.content_hash.clone().unwrap_or_default(),
                at: meta.last_success,
                rules,
                mirrored,
            },
        );
        rules
    };
    let short = (rules == 0 && entries > 0) || shrank_too_much(entries, rules, max_shrink_percent);
    if mirrored {
        let old = meta
            .published
            .is_some_and(|p| p.saturating_add(LAG_SECS) < inherited.created);
        return (short || old).then_some(Why::Mirrored { rules, entries });
    }
    short.then_some(Why::Short { rules, entries })
}

/// At most this many list names in the log's and the health reason's sentences.
const NAMED: usize = 5;

/// `a, b, c` for up to five lists, then `and 2 more`.
pub(crate) fn names(lists: &[String]) -> String {
    let mut out = lists[..lists.len().min(NAMED)].join(", ");
    if lists.len() > NAMED {
        let _ = write!(out, " and {} more", lists.len() - NAMED);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use telltale_cluster::sync::ClusterManifest;
    use telltale_filter::compile::{CompileOptions, ListData, ListInput, compile};
    use telltale_filter::fetch::{ListMeta, content_hash};
    use telltale_filter::parse::ListOptions;

    /// A data directory of a cluster node whose snapshot `version` holds `lists` (name, rules).
    struct Node {
        dir: tempfile::TempDir,
        store: Store,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path()).unwrap();
            node::Identity::init(dir.path(), "t", vec!["https://127.0.0.1:1".into()], "a").unwrap();
            Self { dir, store }
        }

        fn role(&self, role: Role) {
            let mut id = node::Identity::load(self.dir.path()).unwrap().unwrap();
            id.save_role(role, 2).unwrap();
        }

        fn applied(&self, epoch: u64, seq: u64) {
            let m = ClusterManifest {
                epoch,
                seq,
                ..ClusterManifest::default()
            };
            std::fs::write(
                node::dir_of(self.dir.path()).join("applied.json"),
                serde_json::to_vec(&m).unwrap(),
            )
            .unwrap();
        }

        fn snapshot(&self, version: u64, lists: &[(&str, &str)]) {
            let inputs = lists
                .iter()
                .map(|(name, text)| ListInput {
                    name: (*name).into(),
                    options: ListOptions::default(),
                    data: ListData::Bytes(text.as_bytes().to_vec()),
                    source_hash: content_hash(text.as_bytes()),
                    size: text.len() as u64,
                })
                .collect();
            compile(
                inputs,
                &self.dir.path().join("snapshots").join(version.to_string()),
                &CompileOptions {
                    version,
                    ..CompileOptions::default()
                },
            )
            .unwrap();
        }

        /// The stored copy of `name`, last confirmed with its source at `confirmed`.
        fn copy(&self, name: &str, text: &str, confirmed: u64) {
            self.store.save_source(name, text.as_bytes()).unwrap();
            let meta = ListMeta {
                source: format!("https://lists.example/{name}"),
                content_hash: Some(content_hash(text.as_bytes())),
                last_success: Some(confirmed),
                ..ListMeta::default()
            };
            self.store.save_meta(name, &meta).unwrap();
        }

        fn awaited(&self, enabled: &[&str]) -> Vec<String> {
            self.why(enabled).into_iter().map(|a| a.name).collect()
        }

        fn why(&self, enabled: &[&str]) -> Vec<Awaited> {
            awaited(
                self.dir.path(),
                &self.store,
                &enabled.iter().copied().collect(),
                50,
            )
        }
    }

    const LISTS: [(&str, &str); 3] = [
        ("ads", "||ads.example^\n"),
        ("allow", "@@||fine.example^\n"),
        ("svc-video", "||video.example^\n"),
    ];
    const NAMES: [&str; 3] = ["ads", "allow", "svc-video"];
    const NONE: [&str; 0] = [];

    /// A primary that took over snapshot 4 of `LISTS`.
    fn took_over() -> Node {
        let n = Node::new();
        n.applied(1, 7);
        n.snapshot(4, &LISTS);
        n.role(Role::Primary);
        n
    }

    // REQ: CLU-005 — a first primary (it applied nothing), a replica and an emergency primary wait
    // for nothing.
    #[test]
    fn clu_005_only_a_primary_that_followed_another_waits() {
        let first = Node::new();
        first.snapshot(4, &LISTS);
        assert_eq!(first.awaited(&NAMES), NONE, "never a replica");
        assert!(!node::dir_of(first.dir.path()).join(MARK).exists());
        for role in [Role::Replica, Role::Emergency] {
            let n = took_over();
            n.role(role);
            assert_eq!(n.awaited(&NAMES), NONE, "{role:?}");
        }
        assert_eq!(took_over().awaited(&NAMES), NAMES);
    }

    // REQ: CLU-005, FLT-004 (ADR-335) — the inherited content, or content confirmed since the
    // takeover, is a current copy; a copy this node had already, with other content, isn't.
    #[test]
    fn flt_004_a_current_copy_is_the_inherited_content_or_one_confirmed_since() {
        let n = took_over();
        // What it had stored from the last time it was primary.
        n.copy("ads", LISTS[0].1, 100);
        n.copy("allow", "@@||old.example^\n", 100);
        n.copy("svc-video", "||old.example^\n", 100);
        // The content the snapshot was compiled from counts; the older copies don't.
        assert_eq!(n.awaited(&NAMES), ["allow", "svc-video"]);
        // Other content the source has confirmed since (a download, or a 304): current, whatever
        // the node's clock did in between.
        n.copy("allow", "@@||new.example^\n", 101);
        n.copy("svc-video", "||video2.example^\n", 50);
        assert_eq!(n.awaited(&NAMES), NONE);
        // A copy whose file is gone is no copy.
        std::fs::remove_file(n.store.dir().join("svc-video.src.zst")).unwrap();
        assert_eq!(n.awaited(&NAMES), ["svc-video"]);
    }

    // REQ: CLU-005, FLT-004 (ADR-335) — a list that is disabled or removed is not waited for, and a
    // list added after the snapshot never is.
    #[test]
    fn flt_004_disabling_removing_and_adding_lists() {
        let n = took_over();
        assert_eq!(
            n.awaited(&["ads", "svc-video", "added"]),
            ["ads", "svc-video"]
        );
        assert_eq!(n.awaited(&["added"]), NONE);
    }

    // REQ: CLU-004, CLU-005 (ADR-335) — the takeover is remembered across a restart, ends once
    // this node has its own snapshot, and starts afresh after it followed another primary.
    #[test]
    fn clu_005_the_takeover_survives_a_restart_and_ends_with_an_own_snapshot() {
        let n = took_over();
        n.copy("ads", "||old.example^\n", 100);
        note(n.dir.path());
        assert!(node::dir_of(n.dir.path()).join(MARK).is_file());
        // Confirmed after the takeover, then read again from disk, as after a restart.
        n.copy("ads", "||ads2.example^\n", 200);
        note(n.dir.path());
        assert_eq!(n.awaited(&NAMES), ["allow", "svc-video"]);
        // This node's own snapshot: nothing is inherited any more.
        n.snapshot(5, &LISTS);
        assert_eq!(n.awaited(&NAMES), NONE);
        // It followed another primary since (a newer version) and is promoted again: the copy it
        // confirmed the time before, with other content, is not current now.
        n.role(Role::Replica);
        n.applied(3, 12);
        n.role(Role::Primary);
        std::fs::remove_dir_all(n.dir.path().join("snapshots/5")).unwrap();
        assert_eq!(n.awaited(&NAMES), NAMES);
        let m = mark(n.dir.path()).unwrap();
        assert_eq!((m.applied, m.snapshot), ((3, 12), 4));
        assert_eq!(m.confirmed.get("ads"), Some(&200));
    }

    /// `n` block rules.
    fn rules(n: usize) -> String {
        let mut out = String::new();
        for i in 0..n {
            let _ = writeln!(out, "||n{i}.example^");
        }
        out
    }

    // REQ: CLU-005, FLT-004 (ADR-335, ADR-147) — a download with no rules, or far fewer than the
    // inherited snapshot has of the list, counts only once the source has served it again.
    #[test]
    fn flt_004_a_download_with_far_fewer_rules_counts_when_served_again() {
        let n = Node::new();
        n.applied(1, 7);
        let big = rules(3000);
        n.snapshot(
            4,
            &[("big", &big), ("small", "||a.example^\n||b.example^\n")],
        );
        n.role(Role::Primary);
        note(n.dir.path());
        let both = ["big", "small"];
        let short = |name: &str, rules, entries| Awaited {
            name: name.into(),
            why: Why::Short { rules, entries },
        };
        // No rules at all, whatever the list's size.
        n.copy("big", "# temporarily unavailable\n", 100);
        n.copy("small", "# temporarily unavailable\n", 100);
        assert_eq!(n.why(&both), [short("big", 0, 3000), short("small", 0, 2)]);
        // Looking again changes nothing: only the source serving it again does.
        assert_eq!(n.why(&both).len(), 2);
        // A list under 1,000 entries that lost rules but not all of them is taken.
        n.copy("small", "||a.example^\n", 101);
        // More than half of a long list gone.
        n.copy("big", &rules(100), 101);
        assert_eq!(n.why(&both), [short("big", 100, 3000)]);
        // Other short content starts over, and half or more of the list is enough.
        n.copy("big", &rules(99), 102);
        assert_eq!(n.why(&both), [short("big", 99, 3000)]);
        n.copy("big", &rules(1500), 103);
        assert_eq!(n.awaited(&both), NONE);
        n.copy("big", &rules(100), 104);
        assert_eq!(n.why(&both), [short("big", 100, 3000)]);
        // The same content confirmed again (a press or the next refresh): taken.
        n.copy("big", &rules(100), 105);
        assert_eq!(n.awaited(&both), NONE);
    }

    // REQ: CLU-005, FLT-004 (ADR-335) — a path or inline list is short because someone edited it,
    // and a download the fetcher holds for shrinking isn't asked for again at once: the fetcher's
    // second look counts as the source serving it twice.
    #[test]
    fn flt_004_edited_lists_and_held_downloads() {
        let n = Node::new();
        n.applied(1, 7);
        let big = rules(3000);
        n.snapshot(4, &[("big", &big)]);
        n.role(Role::Primary);
        // This node's own older copy, from when it was primary before.
        n.copy("big", &rules(2000), 100);
        note(n.dir.path());
        assert_eq!(n.why(&["big"])[0].why, Why::Missing { ask: true });
        let mut meta = n.store.load_meta("big");
        meta.held_hash = Some(content_hash(rules(100).as_bytes()));
        n.store.save_meta("big", &meta).unwrap();
        assert_eq!(n.why(&["big"])[0].why, Why::Missing { ask: false });
        // The second look: the fetcher stores it.
        n.copy("big", &rules(100), 101);
        assert_eq!(n.awaited(&["big"]), NONE);
        for source in ["file:/etc/lists/big.txt", "inline:0123456789abcdef"] {
            n.copy("big", &rules(3), 102);
            let mut meta = n.store.load_meta("big");
            meta.source = source.into();
            n.store.save_meta("big", &meta).unwrap();
            assert_eq!(n.awaited(&["big"]), NONE, "{source}");
        }
    }

    // REQ: CLU-005, CLU-003 (ADR-335) — every member that has applied a version and isn't the
    // primary follows; a primary and a node outside a cluster don't.
    #[test]
    fn clu_005_a_follower_compiles_nothing() {
        let n = Node::new();
        assert!(!follows(n.dir.path()), "outside a cluster");
        n.applied(1, 7);
        for role in [Role::Replica, Role::Emergency] {
            n.role(role);
            assert!(follows(n.dir.path()), "{role:?}");
        }
        n.role(Role::Primary);
        assert!(!follows(n.dir.path()));
    }

    // REQ: CLU-005, FLT-020 (ADR-335, ADR-337) — a mirror's copy counts when it was confirmed
    // since the takeover and is neither far smaller than the inherited list nor published well
    // before the snapshot; such a one doesn't count however often it is confirmed.
    #[test]
    fn flt_020_a_copy_from_a_mirror_counts_like_any_other() {
        let n = Node::new();
        n.applied(1, 7);
        let big = rules(3000);
        n.snapshot(4, &[("big", &big)]);
        n.role(Role::Primary);
        note(n.dir.path());
        let mirrored = |text: &str, at, published: Option<u64>| {
            n.copy("big", text, at);
            let mut meta = n.store.load_meta("big");
            meta.published = published;
            meta.served_by = Some("https://mirror.example/big".into());
            meta.content_url = Some("https://mirror.example/big".into());
            n.store.save_meta("big", &meta).unwrap();
        };
        mirrored(&rules(2900), 100, None);
        assert_eq!(n.awaited(&["big"]), NONE);
        mirrored(&rules(100), 101, None);
        assert_eq!(n.awaited(&["big"]), ["big"]);
        mirrored(&rules(100), 102, None);
        assert_eq!(n.awaited(&["big"]), ["big"]);
        // Large enough, and published in 2020.
        mirrored(&rules(2800), 103, Some(1_577_836_800));
        assert_eq!(n.awaited(&["big"]), ["big"]);
        // The list's own address serving the short content is a first sighting of it.
        n.copy("big", &rules(100), 104);
        assert_eq!(n.awaited(&["big"]), ["big"]);
        n.copy("big", &rules(100), 105);
        assert_eq!(n.awaited(&["big"]), NONE);
    }

    // REQ: CLU-005, FLT-020 (ADR-335) — the fetcher and the takeover together: `url` is down and
    // a mirror answers with one rule, then with 304; the inherited list stays.
    #[tokio::test]
    async fn flt_020_a_mirrors_stub_does_not_end_the_wait() {
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;
        use std::time::Duration;
        use telltale_filter::fetch::{
            Client, Fallback, FetchSettings, Fetcher, ListAddresses, ListSource, ListSpec, Origin,
            SystemResolver,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 4096];
                let read = stream.read(&mut buf).unwrap_or(0);
                let asked = String::from_utf8_lossy(&buf[..read]).to_lowercase();
                let body = "! Last modified: 1 Jan 2020 00:00 UTC\n||only.example^\n";
                let reply = if asked.contains("if-none-match") {
                    "HTTP/1.1 304 Not Modified\r\nETag: \"m\"\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                        .to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"m\"\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        let n = Node::new();
        n.applied(1, 7);
        n.snapshot(4, &[("big", &rules(3000))]);
        n.role(Role::Primary);
        note(n.dir.path());
        let fetcher = Arc::new(Fetcher::new(
            Store::open(n.dir.path()).unwrap(),
            Client::new(Arc::new(SystemResolver), &[]).unwrap(),
            FetchSettings {
                concurrency: 1,
                timeout: Duration::from_secs(5),
                retries: 0,
                backoff: Duration::from_millis(1),
                settle: Duration::from_secs(1),
                max_invalid_percent: 50,
                max_shrink_percent: 50,
            },
        ));
        let spec = ListSpec {
            name: "big".into(),
            source: ListSource::Url("http://127.0.0.1:1/big".into()),
            refresh: Duration::from_hours(24),
            max_bytes: 1 << 20,
            enabled: true,
            addresses: ListAddresses {
                url_origin: Origin::Primary,
                fallbacks: vec![Fallback {
                    url: format!("http://127.0.0.1:{port}/big"),
                    origin: Origin::Mirror,
                    built_in: true,
                }],
                ..ListAddresses::default()
            },
        };
        for _ in 0..3 {
            fetcher.refresh_one(&spec).await;
            assert_eq!(n.awaited(&["big"]), ["big"]);
            // The takeover tells confirmations apart by their second.
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
    }

    #[test]
    fn flt_004_long_waits_name_five_lists() {
        let l: Vec<String> = (1..=7).map(|i| format!("l{i}")).collect();
        assert_eq!(names(&l[..2]), "l1, l2");
        assert_eq!(names(&l), "l1, l2, l3, l4, l5 and 2 more");
    }
}
