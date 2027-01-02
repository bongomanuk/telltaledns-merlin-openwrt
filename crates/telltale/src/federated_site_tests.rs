// REQ: CLU-007, CLU-002, AGT-011, OBS-028 (ADR-303) — a query-log read scoped to a site: the site's
// nodes answer their own rows, then each node that keeps delivered logs answers what the site delivered,
// the second only after the first answered; each keeper has its own place in the cursor, and a part
// delivered between two pages is neither listed twice nor lost. Every ID and address here is made up.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use telltale_api::model::{QueryRow, ScanStats};
use telltale_cluster::node::{Identity, JoinRequest, TokenGrants};
use telltale_cluster::pki;

use super::bridge_tests::{
    Nodes, Seen, backend_in, by, device_backend_in, device_peer, reads, two_nodes_answering,
    write_log, write_log_ref,
};
use super::*;

type Events = Arc<Mutex<Vec<String>>>;

fn note(events: &Events, what: impl Into<String>) {
    events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(what.into());
}

fn events_of(events: &Events) -> Vec<String> {
    events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// A row at `ts` named by its time, so two sources that hold the same time hold equal rows.
fn qrow(ts: u64) -> QueryRow {
    QueryRow {
        time: String::new(),
        ts_unix_micros: ts,
        client: "10.0.0.7".into(),
        client_name: None,
        by_client_id: false,
        group: None,
        name: format!("r{ts}.example.com"),
        qtype: "A".into(),
        status: "forwarded".into(),
        rcode: None,
        proto: "udp".into(),
        list: None,
        rule: None,
        upstream: None,
        total_ms: 1.0,
        upstream_ms: 0.5,
        response_bytes: 40,
        answers: 1,
        node: None,
    }
}

/// The rows a source holds (their times, newest first): it answers as a node does, at most `limit`
/// rows older than `to_us` (0 = no end).
#[derive(Default)]
struct Canned(Mutex<Vec<u64>>);

impl Canned {
    fn of(times: &[u64]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(times.to_vec())))
    }

    fn set(&self, times: &[u64]) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = times.to_vec();
    }

    fn page(&self, to_us: u64, limit: usize) -> QueryPage {
        let items = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .filter(|t| to_us == 0 || *t < to_us)
            .take(limit)
            .map(qrow)
            .collect();
        QueryPage {
            items,
            scanned: ScanStats::default(),
            ..QueryPage::default()
        }
    }
}

/// This node's backend: its own rows and the rows delivered to it, each call noted.
struct SiteLocal {
    own: Arc<Canned>,
    held: Arc<Canned>,
    events: Events,
}

impl Backend for SiteLocal {
    fn system_info(&self) -> SystemInfo {
        unreachable!("not read here")
    }
    fn timeseries(&self, _: Step, _: u64, _: u64) -> Vec<TimeBucket> {
        Vec::new()
    }
    fn top(&self, _: TopKind, _: Hour, _: usize, _: Option<IpAddr>) -> Vec<TopItem> {
        Vec::new()
    }
    fn latency(&self, _: LatencyBy, _: Hour) -> Vec<LatencyRow> {
        Vec::new()
    }
    fn queries(
        &self,
        q: &QueryParams,
        _: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        note(
            &self.events,
            format!("local:queries:{}", q.scope.clone().unwrap_or_default()),
        );
        Ok(self.own.page(to_us, limit))
    }
    fn shipped_site_queries(
        &self,
        site: &str,
        _: &QueryParams,
        _: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        note(&self.events, format!("local:held:{site}"));
        Ok(self.held.page(to_us, limit))
    }
    fn explain(&self, _: &ExplainParams) -> Result<Explanation, Problem> {
        Err(Problem::unavailable("stub"))
    }
    fn lists(&self) -> Vec<ListInfo> {
        Vec::new()
    }
    fn groups(&self) -> Vec<GroupInfo> {
        Vec::new()
    }
    fn clients(&self) -> Vec<ClientInfo> {
        Vec::new()
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        Vec::new()
    }
    fn config_version(&self) -> u64 {
        7
    }
}

/// The peer (the primary, site `k8s`): answers a read of its own rows (`Queries`) and of what a
/// site delivered to it (`QueriesShippedSite`), and notes each; an older peer (`held_fails`) does not
/// know the second.
fn keeper(own: Arc<Canned>, held: Arc<Canned>, events: Events, held_fails: bool) -> RpcHandler {
    Arc::new(move |_peer, _kind, body| {
        let (own, held, events) = (Arc::clone(&own), Arc::clone(&held), Arc::clone(&events));
        Box::pin(async move {
            let r = serde_json::from_slice::<Read>(&body).map_err(|e| e.to_string())?;
            match r {
                Read::Queries {
                    params,
                    to_us,
                    limit,
                    ..
                } => {
                    note(
                        &events,
                        format!("peer:queries:{}", params.scope.unwrap_or_default()),
                    );
                    serde_json::to_vec(&own.page(to_us, limit)).map_err(|e| e.to_string())
                }
                Read::QueriesShippedSite {
                    site, to_us, limit, ..
                } => {
                    note(&events, format!("peer:held:{site}"));
                    if held_fails {
                        return Err("bad read: unknown variant `QueriesShippedSite`".to_owned());
                    }
                    serde_json::to_vec(&held.page(to_us, limit)).map_err(|e| e.to_string())
                }
                _ => Err("a read this test doesn't ask".to_owned()),
            }
        })
    })
}

/// This node (site `pi`) and the primary (site `k8s`), each holding some rows of its own and some
/// that were delivered to it (times; the rows of a site's nodes).
struct Site {
    n: Nodes,
    fed: Federated,
    events: Events,
    own: Arc<Canned>,
    held: Arc<Canned>,
}

fn site(own: &[u64], held: &[u64], peer_own: &[u64], peer_held: &[u64], older: bool) -> Site {
    let events = Events::default();
    let (own, held) = (Canned::of(own), Canned::of(held));
    let n = two_nodes_answering(keeper(
        Canned::of(peer_own),
        Canned::of(peer_held),
        Arc::clone(&events),
        older,
    ));
    let local = Arc::new(SiteLocal {
        own: Arc::clone(&own),
        held: Arc::clone(&held),
        events: Arc::clone(&events),
    });
    let fed = Federated::new(local, Arc::clone(&n.fed.cluster));
    Site {
        n,
        fed,
        events,
        own,
        held,
    }
}

/// One page of a read scoped to `scope`, and the nodes it listed as missing.
fn page_of(
    s: &Site,
    scope: &str,
    limit: usize,
    cursor: Option<String>,
) -> (QueryPage, Vec<String>) {
    let b = s.fed.scoped(scope).expect("the scope names a site");
    let q = QueryParams {
        scope: Some(scope.to_owned()),
        cursor,
        ..QueryParams::default()
    };
    let page = b.queries(&q, 0, 0, limit).expect("the read answers");
    (page, b.missing_nodes())
}

fn times(page: &QueryPage) -> Vec<u64> {
    page.items.iter().map(|r| r.ts_unix_micros).collect()
}

/// The times of every row of a walk, `limit` rows a page: each page is at most `limit` rows and the
/// walk ends. `between` runs after each page (what changes while a reader pages).
fn walk(s: &Site, scope: &str, limit: usize, mut between: impl FnMut(usize)) -> Vec<u64> {
    let (mut seen, mut cursor) = (Vec::new(), None::<String>);
    for i in 0..100 {
        let (page, _) = page_of(s, scope, limit, cursor.take());
        assert!(page.items.len() <= limit, "{} rows", page.items.len());
        seen.extend(times(&page));
        between(i);
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => return seen,
        }
    }
    panic!("the walk doesn't end: {seen:?}");
}

// REQ: CLU-007, CLU-002 (ADR-303) — the keepers are asked after the site's nodes answered: in a read
// of the site this node is in, and in a read of the primary's site, every record of the first step
// precedes every record of the second, and the nodes were asked with `node:local`.
#[test]
fn clu_007_the_delivered_read_is_sent_after_the_live_read_answered() {
    for (scope, first, then) in [
        (
            "site:pi",
            vec!["local:queries:node:local"],
            vec!["local:held:pi", "peer:held:pi"],
        ),
        (
            "site:k8s",
            vec!["peer:queries:node:local"],
            vec!["local:held:k8s", "peer:held:k8s"],
        ),
    ] {
        let s = site(&[100, 90], &[95], &[99, 89], &[94], false);
        let _in = s.n.rt.enter();
        let _ = page_of(&s, scope, 10, None);
        let seen = events_of(&s.events);
        let at = |what: &str| seen.iter().position(|e| e == what);
        for f in &first {
            for t in &then {
                let (a, b) = (at(f), at(t));
                assert!(
                    a.is_some() && b.is_some() && a < b,
                    "{scope}: {f} before {t}: {seen:?}"
                );
            }
        }
        assert_eq!(seen.len(), first.len() + then.len(), "{scope}: {seen:?}");
    }
}

// REQ: AGT-011, CLU-007 (ADR-303) — a site that does not contain the node that keeps the delivered
// logs lists them: this node's own rows (it is in the site) and what the site delivered to this node
// and to the primary, and the primary's own rows are not asked for.
#[test]
fn agt_011_a_site_read_of_a_site_without_the_primary_lists_its_delivered_rows() {
    let s = site(&[100, 70], &[90, 60], &[95, 85], &[80, 50], false);
    let _in = s.n.rt.enter();
    let (page, missing) = page_of(&s, "site:pi", 10, None);
    assert_eq!(times(&page), [100, 90, 80, 70, 60, 50]);
    assert!(page.next_cursor.is_none());
    assert!(missing.is_empty(), "{missing:?}");
    assert!(
        !events_of(&s.events)
            .iter()
            .any(|e| e.starts_with("peer:queries")),
        "the primary's own rows are another site's: {:?}",
        events_of(&s.events)
    );
}

// REQ: AGT-011, CLU-007 (ADR-303) — the primary's own site lists the primary's own rows and what that
// site delivered to each keeper, and not this node's own rows, which are another site's.
#[test]
fn agt_011_a_site_read_of_the_primarys_site_lists_no_other_sites_rows() {
    let s = site(&[100, 70], &[90, 60], &[95, 85], &[80, 50], false);
    let _in = s.n.rt.enter();
    let (page, missing) = page_of(&s, "site:k8s", 10, None);
    // The primary's own rows (95, 85) and the rows the site k8s delivered to each keeper; this node's
    // own rows (100, 70) belong to the site pi and are not read.
    assert_eq!(times(&page), [95, 90, 85, 80, 60, 50]);
    assert!(missing.is_empty(), "{missing:?}");
    assert!(
        !events_of(&s.events)
            .iter()
            .any(|e| e.starts_with("local:queries")),
        "{:?}",
        events_of(&s.events)
    );
}

// REQ: CLU-007, CLU-002 (ADR-303) — the acceptance criterion: a site of three nodes (one live here, two
// that delivered parts) whose parts are held on two nodes pages every row once, newest first, with a
// stable cursor, whatever the page size.
#[test]
fn clu_007_a_site_of_three_nodes_held_on_two_nodes_pages_every_row_once_with_a_stable_cursor() {
    let live: Vec<u64> = (0..7).map(|k| 1_000 - 3 * k).collect();
    let here: Vec<u64> = (0..7).map(|k| 999 - 3 * k).collect();
    let there: Vec<u64> = (0..7).map(|k| 998 - 3 * k).collect();
    let mut every: Vec<u64> = [&live, &here, &there]
        .into_iter()
        .flatten()
        .copied()
        .collect();
    every.sort_unstable_by(|a, b| b.cmp(a));
    let s = site(&live, &here, &[], &there, false);
    let _in = s.n.rt.enter();
    for limit in [1, 2, 3, 5, 8, 21, 40] {
        assert_eq!(
            walk(&s, "site:pi", limit, |_| {}),
            every,
            "{limit} rows a page"
        );
    }
}

// REQ: CLU-007, CLU-002 (ADR-303) — a part delivered between two pages (its rows leave the node and
// are on the keeper) is neither listed twice nor lost, and both copies at once are one row.
#[test]
fn clu_007_a_part_delivered_between_two_pages_is_listed_once_and_nothing_is_lost() {
    let s = site(&[100, 90, 80, 70], &[], &[], &[], false);
    let _in = s.n.rt.enter();
    let every = [100, 90, 80, 70];
    // The part (80, 70) is delivered here after the first page: the node no longer has it.
    let got = walk(&s, "site:pi", 2, |i| {
        if i == 0 {
            s.own.set(&[100, 90]);
            s.held.set(&[80, 70]);
        }
    });
    assert_eq!(got, every);
    // Both copies for a page (the keeper has stored it, the node has not yet removed it).
    s.own.set(&[100, 90, 80, 70]);
    s.held.set(&[]);
    let got = walk(&s, "site:pi", 2, |i| {
        if i == 0 {
            s.held.set(&[90, 80]);
        }
        if i == 1 {
            s.held.set(&[90, 80, 70]);
            s.own.set(&[100, 90]);
        }
    });
    assert_eq!(got, every);
}

// REQ: CLU-007 (ADR-303) — a row the node still has and its keeper already has is one row.
#[test]
fn clu_007_equal_rows_in_the_node_and_its_keeper_are_listed_once() {
    let s = site(&[100, 90], &[90, 80], &[], &[], false);
    let _in = s.n.rt.enter();
    let (page, _) = page_of(&s, "site:pi", 10, None);
    assert_eq!(times(&page), [100, 90, 80]);
}

// REQ: CLU-002 (ADR-303) — a keeper that did not answer, or does not know the read (an older build), is
// listed in `missingNodes`, and the rows that did arrive are listed.
#[test]
fn clu_002_a_holder_that_did_not_answer_is_in_missing_nodes() {
    let s = site(&[100, 70], &[90], &[], &[80], true);
    let _in = s.n.rt.enter();
    let (page, missing) = page_of(&s, "site:pi", 10, None);
    assert_eq!(
        times(&page),
        [100, 90, 70],
        "this node's rows, and its own keeper's"
    );
    assert_eq!(missing, [s.fed.label_of(&s.n.primary)]);
}

// REQ: CLU-009 (ADR-252) — a resolver pod is answered only the reads it needs: the shipped site read is
// not one of them.
#[test]
fn clu_009_a_resolver_pod_may_not_send_the_shipped_site_read() {
    let r = Read::QueriesShippedSite {
        site: "k8s".into(),
        params: Box::new(QueryParams::default()),
        from_us: 0,
        to_us: 0,
        limit: 10,
    };
    assert!(!pod_may_read(&r));
}

// ---- the node that keeps delivered logs ----

/// A cluster node whose registry lists one node of each of `sites`, and their IDs.
fn registry_of(dir: &Path, sites: &[&str]) -> (Arc<Cluster>, Vec<String>) {
    let id = Identity::init(dir, "home", vec!["https://127.0.0.1:1".into()], "k8s").unwrap();
    let ids = sites
        .iter()
        .map(|site| {
            let invite = id
                .create_token_for(
                    60,
                    None,
                    TokenGrants {
                        eligible: true,
                        witness: false,
                    },
                )
                .unwrap();
            let key = pki::new_node_key().unwrap();
            id.accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral: *site == "pod",
                    secret: invite.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: (*site).into(),
                    eligible: *site != "pod",
                    version: "0.1.0".into(),
                },
                None,
            )
            .unwrap()
            .node_id
        })
        .collect();
    (Cluster::new(id, "0.1.0"), ids)
}

/// A keeper over `dir` in the cluster `cluster`, the query log on.
fn keeper_backend(dir: &Path, cluster: Arc<Cluster>) -> crate::api_backend::ApiBackend {
    device_backend_in(dir, true, 0, true, Some(cluster))
}

fn names(page: &QueryPage) -> Vec<String> {
    page.items.iter().map(|r| r.name.clone()).collect()
}

// REQ: CLU-007, OBS-028 (ADR-303) — the keeper reads the directories of the nodes of the site and no
// other: from the cluster's registry, and each row is labelled with the sender's site and is not named
// by this node's history.
#[test]
fn clu_007_a_shipped_site_read_returns_only_directories_of_the_site() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r", "r", "x"]);
    let at = |i: usize| dir.path().join("qlog-nodes").join(&ids[i]);
    write_log(&at(0), "ra", 2, 0);
    write_log(&at(1), "rb", 2, 1);
    write_log(&at(2), "xx", 2, 2);
    // A directory of a node the cluster does not know is in no site.
    write_log(&dir.path().join("qlog-nodes").join("0f0f"), "gone", 2, 0);
    // REQ: CLU-008 (ADR-340) — each row by its node's label: two nodes of the site are told apart.
    let labels = [0, 1].map(|i| crate::node_names::label(&cluster, &ids[i]));
    assert_ne!(labels[0], labels[1]);
    let b = keeper_backend(dir.path(), cluster);
    let q = QueryParams::default();
    let page = b.shipped_site_queries("r", &q, 0, 0, 100).unwrap();
    let mut got = names(&page);
    got.sort();
    assert_eq!(
        got,
        [
            "ra0.example.com",
            "ra1.example.com",
            "rb0.example.com",
            "rb1.example.com"
        ]
    );
    assert!(
        page.items.iter().all(|r| {
            let of = usize::from(r.name.starts_with("rb"));
            r.node.as_deref() == Some(labels[of].as_str())
        }),
        "{:?}",
        page.items
    );
    assert!(
        page.items
            .iter()
            .all(|r| !r.by_client_id && r.client_name.is_none()),
        "never named by this node's history"
    );
    let times: Vec<u64> = page.items.iter().map(|r| r.ts_unix_micros).collect();
    assert!(times.windows(2).all(|w| w[0] >= w[1]), "newest first");
    let other = b.shipped_site_queries("x", &q, 0, 0, 100).unwrap();
    assert_eq!(names(&other), ["xx1.example.com", "xx0.example.com"]);
    for none in ["nowhere", ""] {
        let page = b.shipped_site_queries(none, &q, 0, 0, 100).unwrap();
        assert!(
            page.items.is_empty() && !page.shipped_not_searched,
            "{none}"
        );
    }
}

// REQ: CLU-007 (ADR-303) — a node the cluster no longer lists is read in the site its marker names, and
// in no other; a node the cluster lists follows the cluster, whatever its marker says (it moved to
// another site, or the site was renamed); a marker that is empty, too long or not one line names no
// site.
#[test]
fn clu_007_a_departed_nodes_directory_follows_its_marker_and_a_member_follows_the_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r"]);
    let root = dir.path().join("qlog-nodes");
    let put = |id: &str, prefix: &str, marker: Option<&[u8]>| {
        write_log(&root.join(id), prefix, 1, 0);
        if let Some(m) = marker {
            std::fs::write(root.join(id).join(".site"), m).unwrap();
        }
    };
    put("0f01", "gonea", Some(b"r\n"));
    put("0f02", "goneb", Some(b"x"));
    put("0f03", "nomark", None);
    put("0f04", "long", Some(&[b'r'; 300]));
    put("0f05", "lines", Some(b"r\nx"));
    // A member of the site r whose marker says x (it was noted in another site's time).
    put(&ids[0], "member", Some(b"x"));
    let b = keeper_backend(dir.path(), cluster);
    let q = QueryParams::default();
    let read = |site: &str| {
        let mut n: Vec<String> = names(&b.shipped_site_queries(site, &q, 0, 0, 100).unwrap())
            .into_iter()
            .map(|n| n.split('0').next().unwrap_or_default().to_owned())
            .collect();
        n.sort();
        n
    };
    assert_eq!(read("r"), ["gonea", "member"]);
    assert_eq!(read("x"), ["goneb"]);
}

// REQ: OBS-003, CLU-007 (ADR-303) — the directories are folded into one page of `limit` rows: the
// newest of all of them, however many directories there are.
#[test]
fn obs_003_a_shipped_site_read_folds_directories_into_one_page() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r", "r", "r"]);
    for (i, id) in ids.iter().enumerate() {
        write_log(
            &dir.path().join("qlog-nodes").join(id),
            &format!("d{i}_"),
            4,
            u64::try_from(i).unwrap(),
        );
    }
    let b = keeper_backend(dir.path(), cluster);
    let q = QueryParams::default();
    let all = b.shipped_site_queries("r", &q, 0, 0, 100).unwrap();
    assert_eq!(all.items.len(), 12);
    for limit in [1, 5, 11] {
        let page = b.shipped_site_queries("r", &q, 0, 0, limit).unwrap();
        assert_eq!(names(&page), names(&all)[..limit], "{limit} rows");
    }
    // The end of the read: older rows only.
    let at = all.items[3].ts_unix_micros;
    let page = b.shipped_site_queries("r", &q, 0, at, 100).unwrap();
    assert_eq!(names(&page), names(&all)[4..]);
}

// REQ: CLU-007, CLU-004 (ADR-303) — the member list and the registry are read once for a read of the
// delivered logs, not once for every directory: the work before the time budget starts does not grow
// with the number of directories (nodes that left the cluster, whose directories are only filtered).
#[test]
fn clu_007_a_shipped_site_read_reads_the_registry_once_however_many_directories() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r"]);
    let root = dir.path().join("qlog-nodes");
    write_log(&root.join(&ids[0]), "member", 1, 0);
    for i in 0..40 {
        let gone = root.join(format!("0f{i:02x}"));
        write_log(&gone, "gone", 1, 0);
        std::fs::write(gone.join(".site"), "r").unwrap();
    }
    let b = keeper_backend(dir.path(), cluster);
    let q = QueryParams::default();
    crate::api_backend::SITE_MAPS_BUILT.with(|n| n.set(0));
    let page = b.shipped_site_queries("r", &q, 0, 0, 100).unwrap();
    assert_eq!(page.items.len(), 41, "every directory of the site is read");
    assert_eq!(
        crate::api_backend::SITE_MAPS_BUILT.with(std::cell::Cell::get),
        1
    );
}

// REQ: AGT-004, CLU-007 (ADR-303) — the filters of the read reach the keeper's search of the delivered
// rows: a group the keeper does not have is an error (the asker lists the keeper as missing), a group it
// has narrows the rows to that group's, and a range of time with no row gives an empty page.
#[test]
fn agt_004_the_filters_of_a_site_read_reach_the_keeper() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r"]);
    write_log(&dir.path().join("qlog-nodes").join(&ids[0]), "g", 3, 0);
    let b = keeper_backend(dir.path(), cluster);
    let ask = |q: QueryParams, from_us: u64| b.shipped_site_queries("r", &q, from_us, 0, 100);
    let group = |g: &str| QueryParams {
        group: Some(g.to_owned()),
        ..QueryParams::default()
    };
    assert!(ask(group("nogroup"), 0).is_err());
    assert_eq!(ask(group("default"), 0).unwrap().items.len(), 3);
    assert_eq!(ask(group("kids"), 0).unwrap().items.len(), 0);
    let name = QueryParams {
        name: Some("g1.".to_owned()),
        ..QueryParams::default()
    };
    assert_eq!(names(&ask(name, 0).unwrap()), ["g1.example.com"]);
    let later = log_start_us_after_rows();
    assert!(ask(QueryParams::default(), later).unwrap().items.is_empty());
}

/// A time after every row `write_log` wrote (two days ago, 3 s apart), in microseconds.
fn log_start_us_after_rows() -> u64 {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    (now_s / 86_400 - 1) * 86_400 * 1_000_000
}

// REQ: CLU-004, CLU-007 (ADR-303) — the keeper stops at its budget with an error (so the asker lists it
// as missing) instead of answering a page that leaves directories out; one directory is always read.
#[test]
fn clu_004_a_shipped_site_read_stops_at_its_budget_with_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r", "r"]);
    let dirs: Vec<(String, std::path::PathBuf)> = ids
        .iter()
        .map(|id| {
            let d = dir.path().join("qlog-nodes").join(id);
            write_log(&d, "q", 2, 0);
            (id.clone(), d)
        })
        .collect();
    let b = keeper_backend(dir.path(), cluster);
    let filter = telltale_store::qlog::Filter::default();
    let sites = b.known_sites();
    let over = b.search_site_dirs(&filter, 10, dirs.clone(), &sites, Duration::ZERO);
    assert!(over.is_err(), "the second directory is past the budget");
    let one = b.search_site_dirs(&filter, 10, dirs[..1].to_vec(), &sites, Duration::ZERO);
    assert_eq!(one.unwrap().items.len(), 2);
    let ok = b.search_site_dirs(&filter, 10, dirs, &sites, Duration::from_secs(60));
    assert_eq!(ok.unwrap().items.len(), 4);
}

// REQ: AGT-011, CLU-007 (ADR-303) — a node answers a `site:` scope with its own rows only: what other
// nodes delivered to it is read by the read made for that, so a site's read never lists another site's
// delivered rows (the node that keeps them may be in the site).
#[test]
fn agt_011_a_site_scope_read_on_a_node_is_its_own_rows_only() {
    let dir = tempfile::tempdir().unwrap();
    write_log(&dir.path().join("qlog"), "own", 2, 0);
    write_log(&dir.path().join("qlog-nodes").join("ab12"), "other", 2, 1);
    let b = backend_in(dir.path());
    let ask = |scope: Option<&str>| {
        let q = QueryParams {
            scope: scope.map(str::to_owned),
            ..QueryParams::default()
        };
        names(&b.queries(&q, 0, 0, 100).unwrap()).len()
    };
    assert_eq!(
        ask(None),
        4,
        "no scope: this node's rows and what was delivered"
    );
    assert_eq!(ask(Some("cluster")), 4);
    assert_eq!(ask(Some("node:local")), 2);
    assert_eq!(ask(Some("site:any")), 2, "a site's own rows only");
}

// REQ: OBS-003, AGT-006, CLU-007 (ADR-301, ADR-303) — a search by the name of a device recognized by
// client ID is still asked of the keepers (the entry node does not skip the second step): a keeper that
// has delivered logs of the site reads none of them and says so, so the page says that delivered rows
// were not searched; a keeper without any answers an empty page. Without a name the delivered rows are
// listed.
#[test]
fn obs_003_a_site_read_by_device_still_asks_the_keepers_and_says_shipped_rows_were_not_searched() {
    let (mine, theirs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_log_ref(&mine.path().join("qlog"), "mine", 5, 0, 1);
    let (cluster, ids) = registry_of(theirs.path(), &["pi"]);
    write_log_ref(
        &theirs.path().join("qlog-nodes").join(&ids[0]),
        "shipped",
        3,
        1,
        1,
    );
    let peer = Arc::new(keeper_backend(theirs.path(), cluster));
    let seen = Seen::default();
    let n = two_nodes_answering(device_peer(peer, Arc::clone(&seen), false));
    let fed = Federated::new(
        Arc::new(device_backend_in(mine.path(), true, 0, true, None)),
        Arc::clone(&n.fed.cluster),
    );
    let _in = n.rt.enter();
    let scoped = fed.scoped("site:pi").unwrap();
    let ask = |q: QueryParams| {
        scoped
            .queries(
                &QueryParams {
                    scope: Some("site:pi".to_owned()),
                    ..q
                },
                0,
                0,
                100,
            )
            .unwrap()
    };
    let page = ask(by("phone-a"));
    assert!(page.shipped_not_searched, "{page:?}");
    assert_eq!(
        page.items
            .iter()
            .filter(|r| r.name.starts_with("mine"))
            .count(),
        5,
        "this node's own rows, by the device"
    );
    assert!(page.items.iter().all(|r| !r.name.starts_with("shipped")));
    assert_eq!(reads(&seen), ["queries_shipped_site"]);
    // No name: the delivered rows are listed, labelled with the sender's site.
    let page = ask(QueryParams::default());
    assert!(!page.shipped_not_searched);
    let delivered: Vec<&QueryRow> = page
        .items
        .iter()
        .filter(|r| r.name.starts_with("shipped"))
        .collect();
    assert_eq!(delivered.len(), 3, "{:?}", page.items);
    assert!(delivered.iter().all(|r| r.node.as_deref() == Some("pi")));
}

// REQ: OBS-050, CLU-002, CLU-007 (ADR-320) — a count reads the logs its scope names: its own and
// every delivered one, its own only, one node's delivered log, or a site's.
#[test]
fn obs_050_a_count_reads_the_logs_its_scope_names() {
    use telltale_api::traffic::TrafficQuery;
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["r", "r", "x"]);
    let at = |i: usize| dir.path().join("qlog-nodes").join(&ids[i]);
    write_log(&dir.path().join("qlog"), "own", 1, 0);
    write_log(&at(0), "ra", 2, 10);
    write_log(&at(1), "rb", 4, 20);
    write_log(&at(2), "xx", 8, 40);
    let b = keeper_backend(dir.path(), Arc::clone(&cluster));
    let q = TrafficQuery {
        // The day `write_log` writes into starts a day before the time after its rows.
        from_us: log_start_us_after_rows() - 86_400_000_000,
        bin_us: 3_600_000_000,
        bins: 1,
        names: true,
        client: None,
        rise: false,
        top: 100,
    };
    let _tests = crate::traffic::test_turn();
    let total = |logs: &TrafficLogs| b.traffic_own(&q, logs).unwrap().totals[0];
    assert_eq!(total(&TrafficLogs::All), 15);
    assert_eq!(total(&TrafficLogs::Own), 1);
    assert_eq!(total(&TrafficLogs::ShippedFrom(ids[1].clone())), 4);
    assert_eq!(total(&TrafficLogs::ShippedSite("r".into())), 6);
    assert_eq!(total(&TrafficLogs::ShippedSite("nowhere".into())), 0);
    assert_eq!(total(&TrafficLogs::OwnAndShippedSite("r".into())), 7);
    // Its own node and the three that delivered, each with how far its log reaches.
    let all = b.traffic_own(&q, &TrafficLogs::All).unwrap();
    assert_eq!(all.nodes.len(), 4, "{:?}", all.nodes);
    // The cluster read over the same node, with no other node heard from: its own logs and the
    // delivered ones, and `node:local` its own rows alone.
    let fed = Federated::new(Arc::new(b), cluster);
    let (part, _) = fed.traffic_window(None, &q).unwrap();
    assert_eq!(part.totals, [15]);
    let (part, _) = fed.traffic_window(Some("node:local"), &q).unwrap();
    assert_eq!(part.totals, [1]);
    assert!(fed.traffic_window(Some("node:nobody"), &q).is_err());
}

// REQ: CLU-009 (ADR-252, ADR-320) — a resolver pod may not ask a node for a count.
#[test]
fn clu_009_a_resolver_pod_may_not_send_the_count_read() {
    let read = Read::Traffic {
        q: Box::new(telltale_api::traffic::TrafficQuery {
            from_us: 0,
            bin_us: 60_000_000,
            bins: 1,
            names: false,
            client: None,
            rise: false,
            top: 1,
        }),
        logs: TrafficLogs::All,
    };
    assert!(!pod_may_read(&read));
    assert!(!changes_state(&read));
}

/// A count of the day `write_log` writes into.
fn day_count() -> telltale_api::traffic::TrafficQuery {
    telltale_api::traffic::TrafficQuery {
        from_us: log_start_us_after_rows() - 86_400_000_000,
        bin_us: 3_600_000_000,
        bins: 1,
        names: false,
        client: None,
        rise: false,
        top: 10,
    }
}

// REQ: OBS-050 — a resolver pod's delivered log is counted and limits no comparison.
#[test]
fn obs_050_a_pods_log_is_counted_but_says_no_reach() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, ids) = registry_of(dir.path(), &["pod"]);
    write_log(&dir.path().join("qlog-nodes").join(&ids[0]), "p", 3, 0);
    let b = keeper_backend(dir.path(), cluster);
    let _tests = crate::traffic::test_turn();
    let part = b
        .traffic_own(&day_count(), &TrafficLogs::ShippedFrom(ids[0].clone()))
        .unwrap();
    assert_eq!(part.totals, [3]);
    assert!(part.nodes.is_empty(), "{:?}", part.nodes);
}

// REQ: OBS-050 — a node with nothing delivered for the read has nothing to be missing, log or no log.
#[test]
fn obs_050_nothing_delivered_is_an_empty_count_even_with_the_log_off() {
    let dir = tempfile::tempdir().unwrap();
    let b = device_backend_in(dir.path(), true, 3, true, None);
    let got = b.traffic_own(&day_count(), &TrafficLogs::ShippedSite("r".into()));
    assert_eq!(got.unwrap().totals, [0]);
    assert!(b.traffic_own(&day_count(), &TrafficLogs::Own).is_err());
}

// REQ: OBS-050, CLU-007 (ADR-320) — a node that is in the site and keeps its delivered logs is asked
// once: two reads would wait for each other's turn there.
#[test]
fn obs_050_a_site_count_asks_each_node_once() {
    let n = two_nodes_answering(device_peer(
        Arc::new(backend_in(tempfile::tempdir().unwrap().path())),
        Seen::default(),
        false,
    ));
    let site = n
        .fed
        .cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == n.primary)
        .unwrap()
        .site;
    let (peers, _) = n.fed.count_plan(Some(&format!("site:{site}"))).unwrap();
    assert_eq!(
        peers,
        [(n.primary.clone(), TrafficLogs::OwnAndShippedSite(site))]
    );
    let (_, mine) = n.fed.count_plan(Some("site:pi")).unwrap();
    assert_eq!(mine, [TrafficLogs::OwnAndShippedSite("pi".to_owned())]);
}

/// A peer that answers every count with `answer`, and says when it was asked.
fn counting_peer(
    answer: Result<Vec<u8>, String>,
    asked: Events,
) -> telltale_cluster::net::RpcHandler {
    Arc::new(move |_peer, _kind, _body| {
        note(&asked, "asked");
        let answer = answer.clone();
        Box::pin(async move { answer })
    })
}

fn over(n: &Nodes, dir: &Path) -> Federated {
    write_log(&dir.join("qlog"), "own", 1, 0);
    Federated::new(Arc::new(backend_in(dir)), Arc::clone(&n.fed.cluster))
}

// REQ: CLU-004, OBS-050 — the nodes missing from a count are that count's own: a gather made by
// another request while this node still counts doesn't replace them.
#[test]
fn clu_004_a_counts_missing_nodes_are_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let asked = Events::default();
    let n = two_nodes_answering(counting_peer(Err("down".to_owned()), Arc::clone(&asked)));
    let fed = over(&n, dir.path());
    let _tests = crate::traffic::test_turn();
    let turn = crate::traffic::hold_slot().unwrap();
    let missing = std::thread::scope(|s| {
        let read = s.spawn(|| {
            let _in = n.rt.enter();
            fed.traffic_window(None, &day_count()).unwrap().1
        });
        while events_of(&asked).is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        // Another request's gather, every node answering.
        fed.record_missing(Vec::new());
        drop(turn);
        read.join().unwrap()
    });
    assert_eq!(missing.len(), 1, "{missing:?}");
}

// REQ: OBS-050 — a busy node is not silently left out: the read is refused as busy, whether it is
// this node or a peer.
#[test]
fn obs_050_a_busy_node_makes_the_count_busy_not_partial() {
    use telltale_api::problem::Code;
    let empty = serde_json::to_vec(&telltale_api::traffic::TrafficPart::default()).unwrap();
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _tests = crate::traffic::test_turn();
    let n = two_nodes_answering(counting_peer(Ok(empty), Events::default()));
    let fed = over(&n, a.path());
    {
        let _turn = crate::traffic::hold_slot().unwrap();
        let _in = n.rt.enter();
        let got = fed.traffic_window(None, &day_count()).unwrap_err();
        assert_eq!(got.code, Code::Conflict);
    }
    let busy = Err(crate::traffic::BUSY.to_owned());
    let n = two_nodes_answering(counting_peer(busy, Events::default()));
    let fed = over(&n, b.path());
    let _in = n.rt.enter();
    let got = fed.traffic_window(None, &day_count()).unwrap_err();
    assert_eq!(got.code, Code::Conflict);
    assert!(got.detail.starts_with("node `"), "{}", got.detail);
}
