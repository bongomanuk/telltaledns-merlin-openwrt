// REQ: OPS-011 (ADR-156) — the whole package, through a real backend over test sources: the files
// each level has, a planted secret and a planted name gone from every file, a dry run with no
// archive, the map held for one download, and one package at a time.

use super::*;
use telltale_support::archive::read_tar_gz;

/// Packages share the process's log and its busy flag: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn backend(toml: &str) -> ApiBackend {
    let src = crate::http::tests::sources();
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    src.config.store(Arc::new(cfg));
    ApiBackend { src: Arc::new(src) }
}

fn req(level: &str, sample: u32, keep_map: bool) -> SupportPackageRequest {
    SupportPackageRequest {
        level: Some(level.to_owned()),
        reveal: Vec::new(),
        query_sample: sample,
        keep_map,
        cluster: false,
    }
}

fn paths(out: &SupportPackageOutput) -> Vec<String> {
    read_tar_gz(&out.archive)
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect()
}

fn everything(out: &SupportPackageOutput) -> String {
    read_tar_gz(&out.archive)
        .unwrap()
        .into_iter()
        .map(|e| format!("== {}\n{}", e.path, String::from_utf8_lossy(&e.data)))
        .collect::<Vec<_>>()
        .join("\n")
}

const TOML: &str = r#"
[node]
name = "home-pi"
[[client]]
name = "Living-TV"
match = ["192.168.1.20"]
[[upstream]]
name = "doh"
url = "https://dns.acme-dns.net/dns-query/abc123secretprofile"
headers = { Authorization = "Bearer hunter2hunter2" }
"#;

#[test]
fn ops_011_a_strict_package_has_its_files_and_nothing_it_shouldnt() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global().push("2026-11-16T04:56:32.000Z  WARN upstream failed for 192.168.1.20 (Living-TV): Bearer hunter2hunter2".to_owned());
    support_log::global().push(
        "2026-11-16T04:56:33.000Z  INFO chatter from home-pi that strict leaves out".to_owned(),
    );
    let out = build(&b, &req("strict", 0, false), false).unwrap();
    assert!(
        out.file_name.starts_with("telltale-support-") && out.file_name.ends_with(".tar.gz"),
        "{}",
        out.file_name
    );
    assert!(
        !out.file_name.contains("home-pi"),
        "a strict file name has no node name: {}",
        out.file_name
    );
    let p = paths(&out);
    for want in [
        "MANIFEST.json",
        "README.txt",
        "config/effective.json",
        "node/host.json",
        "node/info.json",
        "logs/node.log",
        "metrics/metrics.txt",
    ] {
        assert!(p.iter().any(|x| x == want), "{want} missing in {p:?}");
    }
    for no in ["stats/top.json", "queries/sample.json"] {
        assert!(
            !p.iter().any(|x| x == no),
            "{no} must not be in a strict package"
        );
    }
    let all = everything(&out);
    for gone in [
        "hunter2hunter2",
        "abc123secretprofile",
        "192.168.1.20",
        "Living-TV",
        "home-pi",
        "acme-dns",
        "chatter",
    ] {
        assert!(!all.contains(gone), "{gone} survived at strict:\n{all}");
    }
    assert!(
        all.contains("upstream failed"),
        "the warning stays, redacted:\n{all}"
    );
    assert_eq!(out.manifest["level"], "strict");
    assert!(out.id.is_none());
}

#[test]
fn ops_011_standard_adds_info_lines_the_top_lists_and_the_query_sample() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global()
        .push("2026-11-16T04:56:33.000Z  INFO standard keeps this line".to_owned());
    let out = build(&b, &req("standard", 5, false), false).unwrap();
    let all = everything(&out);
    assert!(all.contains("standard keeps this line"), "{all}");
    let listed: Vec<&str> = out.manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .collect();
    for want in ["stats/top.json", "queries/sample.json"] {
        assert!(
            listed.contains(&want),
            "{want} not in the manifest: {listed:?}"
        );
    }
    for gone in ["hunter2hunter2", "Living-TV"] {
        assert!(!all.contains(gone), "{gone} survived at standard");
    }
}

// REQ: OPS-011 — the query sample takes in the newest second: issue #69's slip, a range cut at
// the start of the second the request arrived in. One query is logged half a second into the
// wall-clock second the package is about to be made in. The package reads the real clock, so
// if the second turns over in between, the row is inside either way: the test can only pass
// when it should not (a rare tick), never fail when it should pass.
#[test]
fn ops_011_the_query_sample_includes_the_current_second() {
    use telltale_store::qlog::{Builder, Settings};
    let _s = serial();
    let dir = tempfile::tempdir().unwrap();
    let mut src = crate::http::tests::sources_in(dir.path());
    src.qlog = Some(Arc::new(telltale_store::qlog::Stats::default()));
    let b = ApiBackend { src: Arc::new(src) };
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut w = Builder::spawn(Settings {
        dir: dir.path().join("qlog"),
        node: 1,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 30,
        retention_bytes: u64::MAX,
        rotate_after: None,
    })
    .unwrap();
    let event = telltale_telemetry::QueryEvent {
        ts_us: now_s * 1_000_000 + 500_000,
        client_ip: std::net::Ipv4Addr::new(10, 0, 0, 7)
            .to_ipv6_mapped()
            .octets(),
        client_ref: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status: telltale_telemetry::Status::Forwarded,
        proto: telltale_telemetry::Proto::Udp,
        flags: 0x8180,
        rule: None,
        upstream: 0,
        attempts: 1,
        t_total_us: 100,
        t_dnssec_us: 0,
        t_upstream_us: 50,
        resp_size: 64,
        answers: 1,
    };
    w.push(&event, b"\x07example\x03com\x00");
    drop(w);

    let out = build(&b, &req("standard", 5, false), false).unwrap();
    let sample = read_tar_gz(&out.archive)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "queries/sample.json")
        .expect("a standard package with a sample asked for has one");
    let page: Value = serde_json::from_slice(&sample.data).unwrap();
    assert_eq!(
        page["items"].as_array().map(Vec::len),
        Some(1),
        "the row of the current second is in the sample: {page}"
    );
}

#[test]
fn ops_011_none_keeps_real_values_but_never_secrets() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global().push("2026-11-16T04:56:34.000Z  WARN none keeps Living-TV at 192.168.1.20 and drops hunter2hunter2".to_owned());
    let out = build(&b, &req("none", 0, false), false).unwrap();
    let all = everything(&out);
    assert!(
        all.contains("Living-TV") && all.contains("192.168.1.20"),
        "{all}"
    );
    assert!(!all.contains("hunter2hunter2"), "{all}");
    assert!(out.file_name.contains("home-pi"), "{}", out.file_name);
}

#[test]
fn ops_011_a_dry_run_has_the_manifest_and_no_archive() {
    let _s = serial();
    let out = build(&backend(TOML), &req("strict", 0, true), true).unwrap();
    assert_eq!(out.archive, Vec::<u8>::new());
    assert!(out.id.is_none(), "a dry run holds no map");
    assert!(
        out.manifest["files"]
            .as_array()
            .is_some_and(|f| f.len() >= 6),
        "{}",
        out.manifest
    );
}

#[test]
fn ops_011_the_map_is_held_for_one_download_of_that_package() {
    let _s = serial();
    let out = build(&backend(TOML), &req("strict", 0, true), false).unwrap();
    let id = out.id.clone().expect("keepMap holds a map");
    assert_eq!(take_map("not-the-id"), None, "a wrong ID takes nothing");
    let map = take_map(&id).expect("the right ID gets it");
    assert!(
        map.contains("\tLiving-TV\n") && map.contains("\t192.168.1.20\n"),
        "{map}"
    );
    assert_eq!(take_map(&id), None, "once");
    // A newer package replaces the map.
    let first = build(&backend(TOML), &req("strict", 0, true), false)
        .unwrap()
        .id
        .unwrap();
    let second = build(&backend(TOML), &req("strict", 0, true), false)
        .unwrap()
        .id
        .unwrap();
    assert_eq!(take_map(&first), None);
    assert!(take_map(&second).is_some());
}

#[test]
fn ops_011_one_package_at_a_time() {
    let _s = serial();
    let _hold = BusyGuard::take().expect("nothing else is running");
    let e = build(&backend(TOML), &req("strict", 0, false), false).unwrap_err();
    assert_eq!(e.code, Code::Conflict);
    assert!(e.hint.is_some());
}

#[test]
fn ops_011_a_map_expires_after_ten_minutes() {
    let _s = serial();
    *held() = Some(Held {
        id: "x".to_owned(),
        text: "device-1\tpi\n".to_owned(),
        made: Instant::now(),
    });
    let later = Instant::now() + MAP_TTL + Duration::from_secs(1);
    assert_eq!(take_map_at("x", later), None, "expired");
    assert_eq!(take_map("x"), None, "and gone");
    *held() = Some(Held {
        id: "x".to_owned(),
        text: "t".to_owned(),
        made: Instant::now(),
    });
    let soon = Instant::now() + Duration::from_secs(60);
    assert_eq!(
        take_map_at("x", soon).as_deref(),
        Some("t"),
        "still good after a minute"
    );
}

#[test]
fn ops_011_a_slow_collector_is_left_behind_and_the_rest_carry_on() {
    let _s = serial();
    let me = Arc::new(backend(TOML));
    let started = Instant::now();
    let slow = gather_for(Duration::from_millis(60), &me, started, |_| {
        std::thread::sleep(Duration::from_millis(600));
        Value::Null
    });
    let why = slow.unwrap_err();
    assert!(why.starts_with("timed out"), "{why}");
    // The next one still runs.
    let fast = gather_for(
        Duration::from_secs(2),
        &me,
        started,
        |_| json!({ "ok": true }),
    );
    assert_eq!(fast.unwrap()["ok"], true);
    // And a package whose collector timed out names it as missing instead of failing.
    let mut known = Known::new();
    known.add(Category::Device, "pi-box");
    let mut pkg = telltale_support::package::Package::new(
        telltale_support::package::Options {
            level: Level::Strict,
            key: [1; 32],
            reveal: Vec::new(),
            created_unix: 0,
            created: "t".to_owned(),
            max_bytes: MAX_BYTES,
            keyed_labels: false,
        },
        &known,
    )
    .unwrap();
    file(
        &mut pkg,
        "x.json",
        "slow",
        Err("timed out after 5 s".to_owned()),
    );
    let done = pkg.finish();
    assert_eq!(
        done.manifest.files[0].note.as_deref(),
        Some("timed out after 5 s")
    );
}

#[test]
fn ops_012_the_newest_watchdog_dump_is_in_the_package_and_its_log_waits_for_standard() {
    let _s = serial();
    let dir = tempfile::tempdir().unwrap();
    let toml = format!(
        "[node]\nname = \"home-pi\"\ndata_dir = \"{}\"\n",
        dir.path().display()
    );
    let wd = dir.path().join("watchdog");
    crate::watchdog::write_dump(&wd, 1_800_000_000, "old dump\n== log, last 0 lines\n").unwrap();
    let report = crate::watchdog::Report {
        time: "2026-11-16T13:37:00.000Z".to_owned(),
        reason: vec!["runtime: the runtime did not run a task for 61 s (limit 60 s)".to_owned()],
        threads: vec![crate::watchdog::ThreadRow {
            tid: 7,
            name: "telltale-rt".to_owned(),
            state: 'S',
            wchan: "futex_wait_queue".to_owned(),
            syscall: "202".to_owned(),
            utime: 1,
            stime: 1,
        }],
        log: vec!["2026-11-16T13:36:00.000Z  INFO client 192.168.1.20 asked".to_owned()],
        ..crate::watchdog::Report::default()
    };
    crate::watchdog::write_dump(&wd, 1_800_000_600, &crate::watchdog::render_report(&report))
        .unwrap();
    let b = backend(&toml);

    let strict = build(&b, &req("strict", 0, false), false).unwrap();
    let text = read_tar_gz(&strict.archive)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "watchdog/latest-dump.txt")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .expect("the dump is in a strict package");
    assert!(text.contains("did not run a task for 61 s"), "{text}");
    assert!(text.contains("telltale-rt"), "{text}");
    assert!(!text.contains("old dump"), "only the newest: {text}");
    assert!(
        !text.contains("192.168.1.20") && !text.contains("asked"),
        "no log at strict: {text}"
    );
    assert!(text.contains("left out at the strict level"), "{text}");

    let standard = build(&b, &req("standard", 0, false), false).unwrap();
    let text = read_tar_gz(&standard.archive)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "watchdog/latest-dump.txt")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .unwrap();
    assert!(
        text.contains("asked"),
        "standard keeps the log lines: {text}"
    );
    assert!(
        !text.contains("192.168.1.20"),
        "redacted like the log: {text}"
    );

    // A node that never wrote one has no such file.
    let plain = build(&backend(TOML), &req("strict", 0, false), false).unwrap();
    assert!(!paths(&plain).iter().any(|p| p.starts_with("watchdog/")));
}

// REQ: OBS-009 — `lists()` carries this node's own hits, by list name. The package reads `lists()`
// directly (`GET /api/v1/lists` swaps in the cluster's totals), so without this every list in a
// package would say it had no hits.
#[test]
fn obs_009_lists_carry_this_nodes_hits_by_name() {
    let b = backend(
        "[[list]]\nname = \"ads\"\nrules = [\"ads.example.com\"]\n\
         [[list]]\nname = \"quiet\"\nrules = [\"quiet.example.com\"]\n",
    );
    b.src.shadow.note_decided("ads");
    b.src.shadow.note_decided("ads");
    let hits: Vec<(String, u64)> = telltale_api::Backend::lists(&b)
        .into_iter()
        .map(|l| (l.name, l.hits))
        .collect();
    assert_eq!(hits, [("ads".to_owned(), 2), ("quiet".to_owned(), 0)]);
}

// REQ: OPS-011 (ADR-341; GitHub issue #271) — one node of a cluster with one of each kind of
// name and typed text, in the places the program writes them: the accounts and tokens in its
// database and ones that are gone, the events, the log, the cluster's name and IDs, a node that
// has left, and a list that was removed. Every file, path and manifest is searched.
mod identities {
    use super::*;
    use telltale_api::auth::{Auth, Settings};
    use telltale_cluster::net::{Cluster, MaintenanceWindow};
    use telltale_cluster::node::Identity;
    use telltale_store::state::State;

    const ACCOUNT: &str = "marguerite-ops";
    const SSO_ACCOUNT: &str = "zelda@corp-mail-271.com";
    const SSO_SUBJECT: &str = "auth0-subject-zelda-55012";
    const TOKEN: &str = "kitchen-puller";
    const DELETED: &str = "quentin-gone";
    const REASON: &str = "replacing the attic SSD (Dr. Oyelaran's advice)";
    const PIN_REASON: &str = "rolling back the Fernsby change";
    const CLUSTER: &str = "fernsby-home-lab";
    const SITE: &str = "attic-site-271";
    const GONE_ID: &str = "9f3a1c7d2b4e6f80";
    const GONE_SITE: &str = "cellar-site-271";
    const OLD_LIST: &str = "grandma-blocklist";

    const LISTS: &str = "[node]\nname = \"attic-node-271\"\n[[list]]\nname = \"kept-list\"\nrules = [\"ads.example.com\"]\n";

    struct Seeded {
        backend: ApiBackend,
        /// Never in a package below `none`.
        names: Vec<String>,
        /// Never in a `strict` package.
        typed: Vec<&'static str>,
        _dir: tempfile::TempDir,
    }

    fn seed() -> Seeded {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(State::in_memory().unwrap());
        let user = state.create_user(ACCOUNT, "x", "admin", false, 1).unwrap();
        state
            .create_oidc_user(SSO_ACCOUNT, "viewer", "corp", SSO_SUBJECT, 1)
            .unwrap();
        state
            .create_token("t1", user.id, TOKEN, b"hash", "read", None, 1)
            .unwrap();

        let id = Identity::init(
            dir.path(),
            CLUSTER,
            vec!["https://127.0.0.1:1".into()],
            SITE,
        )
        .unwrap();
        let (cluster_id, node_id) = (id.meta.cluster_id.clone(), id.meta.node_id.clone());
        let cluster = Cluster::new(id, "0.1.0");
        seed_events(&cluster, &node_id);

        let mut src = crate::http::tests::sources_in(&dir.path().join("data"));
        let cfg = telltale_config::Loader::new()
            .toml_str("t.toml", LISTS)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        src.config.store(Arc::new(cfg));
        src.cluster = Some(cluster);
        let _ = src
            .auth
            .set(Arc::new(Auth::new(state, Settings::default())));
        seed_log(&cluster_id, &node_id);

        let names = [
            ACCOUNT,
            SSO_ACCOUNT,
            SSO_SUBJECT,
            TOKEN,
            DELETED,
            CLUSTER,
            SITE,
            GONE_ID,
            GONE_SITE,
            OLD_LIST,
            &cluster_id,
            &node_id,
            "attic-node-271",
        ]
        .map(str::to_owned)
        .to_vec();
        Seeded {
            backend: ApiBackend { src: Arc::new(src) },
            names,
            typed: vec![
                REASON,
                "Oyelaran",
                PIN_REASON,
                "Fernsby change",
                "kept-list",
            ],
            _dir: dir,
        }
    }

    /// The window and the events, as the program writes them.
    fn seed_events(cluster: &Cluster, node_id: &str) {
        let now = crate::maintenance::now_ms();
        cluster.set_maintenance(
            Some(MaintenanceWindow {
                until_ms: now + 300_000,
                since_ms: now,
                reason: REASON.to_owned(),
                by: format!("{ACCOUNT} via {SITE}"),
            }),
            false,
        );
        cluster.event(
            "pinned",
            node_id,
            format!("to version 2.3 by token:{TOKEN} (owner: {ACCOUNT}): {PIN_REASON}"),
        );
        cluster.event("unpinned", node_id, format!("by {DELETED}"));
        cluster.event(
            "removed",
            GONE_ID,
            format!("removed from the cluster by {DELETED} while it was up"),
        );
        cluster.event(
            "joined",
            GONE_ID,
            format!("site {GONE_SITE}, version 0.1.0"),
        );
    }

    fn seed_log(cluster_id: &str, node_id: &str) {
        for (level, line) in [
            (
                "WARN",
                format!(
                    "cluster: users made on this node now use the primary's account of the same name users=[\"{ACCOUNT}\", \"{DELETED}\"]"
                ),
            ),
            (
                "WARN",
                format!("cluster: pinned to=(2, 3) by={DELETED} reason={PIN_REASON}"),
            ),
            (
                "WARN",
                format!(
                    "a warning about {SSO_ACCOUNT}, subject {SSO_SUBJECT}, token {TOKEN} and {ACCOUNT}"
                ),
            ),
            (
                "WARN",
                format!(
                    "list refresh failed (keeping the previous copy): HTTP 503 list={OLD_LIST}"
                ),
            ),
            (
                "WARN",
                "list refresh failed (keeping the previous copy): HTTP 503 list=kept-list"
                    .to_owned(),
            ),
            (
                "WARN",
                format!(
                    "cluster: ignoring a cluster key from a node that isn't the primary from={GONE_ID}"
                ),
            ),
            (
                "WARN",
                format!("cluster {CLUSTER} ({cluster_id}): node {node_id} at {SITE}"),
            ),
            (
                "WARN",
                format!(
                    "maintenance started ({REASON}): /readyz answers 503; DNS keeps answering until_ms=1 by={DELETED}"
                ),
            ),
            (
                "INFO",
                format!(
                    "maintenance until 2026-11-16T05:00:00Z ({REASON}): not ready until then; DNS keeps answering until_ms=1 reason={REASON}"
                ),
            ),
            (
                "INFO",
                format!("maintenance window ended by itself reason={REASON}"),
            ),
            (
                "INFO",
                format!("cluster member cluster={CLUSTER} node={node_id} primary=true"),
            ),
            (
                "INFO",
                format!("a node joined the cluster node={GONE_ID} site={GONE_SITE}"),
            ),
        ] {
            support_log::global().push(format!("2026-11-16T04:56:32.000Z  {level} {line}"));
        }
    }

    fn survivors<'a>(all: &str, values: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let all = all.to_lowercase();
        values
            .into_iter()
            .filter(|v| all.contains(&v.to_lowercase()))
            .map(|v| {
                let at = all.find(&v.to_lowercase()).unwrap_or(0);
                let from = all[..at].rfind('\n').map_or(0, |i| i + 1);
                let to = all[at..].find('\n').map_or(all.len(), |i| at + i);
                format!("{v}: {}", &all[from..to])
            })
            .collect()
    }

    fn whole_package(out: &SupportPackageOutput) -> String {
        format!("{}\n{}\n{}", out.file_name, out.manifest, everything(out))
    }

    #[test]
    fn ops_011_a_strict_package_has_no_account_reason_cluster_id_or_old_list_name() {
        let _s = serial();
        let s = seed();
        let out = build(&s.backend, &req("strict", 0, false), false).unwrap();
        let all = whole_package(&out);
        let left = survivors(
            &all,
            s.names
                .iter()
                .map(String::as_str)
                .chain(s.typed.iter().copied()),
        );
        assert!(left.is_empty(), "survived at strict:\n{}", left.join("\n"));
        // Still useful: the same value has the same pseudonym in the view and the log.
        for want in [
            "account-1",
            "list=list-1",
            "list=list-2",
            "for 5 min (<omitted>), by account-",
        ] {
            assert!(all.contains(want), "{want} missing:\n{all}");
        }
    }

    #[test]
    fn ops_011_a_standard_package_hides_the_same_names_and_none_keeps_them() {
        let _s = serial();
        let s = seed();
        let out = build(&s.backend, &req("standard", 5, false), false).unwrap();
        let all = whole_package(&out);
        let left = survivors(&all, s.names.iter().map(String::as_str));
        assert!(
            left.is_empty(),
            "survived at standard:\n{}",
            left.join("\n")
        );
        // Typed text stays at `standard`, as a note in the settings does, and so does the name of
        // a list that is configured.
        assert!(all.contains("attic SSD"), "{all}");
        assert!(all.contains("list=kept-list"), "{all}");

        let out = build(&s.backend, &req("none", 0, false), false).unwrap();
        let all = whole_package(&out);
        for kept in [ACCOUNT, DELETED, TOKEN, CLUSTER, GONE_ID, OLD_LIST, REASON] {
            assert!(all.contains(kept), "{kept} is a real value at none:\n{all}");
        }
    }

    #[test]
    fn ops_011_a_part_of_a_cluster_package_hides_them_too() {
        let _s = serial();
        let s = seed();
        let wire = part(
            &s.backend,
            &telltale_api::model::SupportCollectRequest {
                level: Some("strict".to_owned()),
                reveal: Vec::new(),
                query_sample: 0,
                key: "07".repeat(32),
                max_bytes: MAX_BYTES,
            },
        )
        .unwrap();
        let p = telltale_support::cluster::Part::from_wire(&wire).unwrap();
        let files: Vec<String> = p
            .files
            .iter()
            .map(|f| format!("== {}\n{}", f.path, f.text))
            .collect();
        let all = format!("{}\n{}\n{}", p.node, p.manifest, files.join("\n"));
        let left = survivors(
            &all,
            s.names
                .iter()
                .map(String::as_str)
                .chain(s.typed.iter().copied()),
        );
        assert!(
            left.is_empty(),
            "survived in the part:\n{}",
            left.join("\n")
        );
    }

    // Without the running node there is no database to ask: the log's own wording is what names.
    #[test]
    fn ops_011_an_offline_package_hides_the_names_its_log_files_say() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("logs")).unwrap();
        let t = "2026-11-16T04:56:32.000Z  WARN";
        std::fs::write(
            dir.path().join("logs/telltale.log"),
            format!(
                "{t} users=[\"{ACCOUNT}\"]\n\
                 {t} cluster: pinned to=(2, 3) by={DELETED} reason={PIN_REASON}\n\
                 {t} bare mention of {ACCOUNT} and {DELETED}\n\
                 {t} stepping down from={GONE_ID}\n\
                 {t} list refresh failed list={OLD_LIST}\n"
            ),
        )
        .unwrap();
        let mut cfg = telltale_config::Config::default();
        cfg.node.data_dir = telltale_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let (out, _) = offline(&cfg, &req("strict", 0, false)).unwrap();
        let left = survivors(
            &whole_package(&out),
            [ACCOUNT, DELETED, PIN_REASON, GONE_ID, OLD_LIST],
        );
        assert!(left.is_empty(), "survived offline:\n{}", left.join("\n"));
    }

    fn record(id: &str, name: &str, site: &str) -> telltale_cluster::node::NodeRecord {
        telltale_cluster::node::NodeRecord {
            node_id: id.into(),
            site: site.into(),
            eligible: false,
            advertise: vec![],
            joined: 1,
            witness: false,
            ephemeral: false,
            name: name.into(),
        }
    }

    // REQ: OPS-011 (ADR-340, ADR-341) — what a peer is called, its label and its short ID: a
    // named one and two with no name at one site, in the view, the health and what quotes them.
    #[test]
    fn ops_011_peers_names_labels_and_short_ids_are_hidden() {
        let _s = serial();
        let s = seed();
        let c = s.backend.src.cluster.as_ref().unwrap();
        let mut reg = c.identity.registry();
        reg.push(record("abcdef0123456789", "Johns-Basement-Pi", SITE));
        reg.push(record("1234abcd5678ef90", "", "shared-site-271"));
        reg.push(record("fedc4321ba987650", "", "shared-site-271"));
        c.identity.save_registry(&reg).unwrap();
        let me = c.identity.meta.node_id.clone();
        c.event(
            "handover",
            &me,
            "cellar-gone-271 (Git-managed) asked this emergency primary to hand over: it stops renewing its lease so that node is elected",
        );
        c.event(
            "pinned",
            &me,
            format!("to version 2.4 by {ACCOUNT} via shared-site-271 (1234abcd): {PIN_REASON}"),
        );
        support_log::global().push(
            "2026-11-16T04:56:32.000Z  WARN alert rule=down subject=Johns-Basement-Pi firing=true; \
             shared-site-271 (fedc4321) and 1234abcd are behind"
                .to_owned(),
        );
        let peers = [
            "Johns-Basement",
            "shared-site-271",
            "1234abcd",
            "fedc4321",
            "cellar-gone-271",
        ];
        for level in ["strict", "standard"] {
            let out = build(&s.backend, &req(level, 5, false), false).unwrap();
            let all = whole_package(&out);
            assert!(all.contains("\"label\": \"node-"), "{all}");
            let left = survivors(&all, peers.into_iter().chain([ACCOUNT]));
            assert!(left.is_empty(), "survived at {level}:\n{}", left.join("\n"));
        }
        let all = whole_package(&build(&s.backend, &req("none", 0, false), false).unwrap());
        for kept in ["Johns-Basement-Pi", "shared-site-271 (1234abcd)"] {
            assert!(all.contains(kept), "{kept} is a real value at none:\n{all}");
        }
    }

    // REQ: OPS-011 (ADR-341) — a whole package: addresses and URLs whole, and an alert about a
    // list or a device that is gone.
    #[test]
    fn ops_011_a_package_redacts_whole_addresses_and_alert_subjects() {
        let _s = serial();
        let s = seed();
        let t = "2026-11-16T04:56:33.000Z  WARN";
        for line in [
            format!("proxy https://{ACCOUNT}:Zq9!pw@10.1.2.3:3128/x refused"),
            format!("fetch https://{TOKEN}@files.corp-zeta.com/u/PathSecretZ9 failed"),
            format!(
                "fetch https://files.corp-eta.com/{ACCOUNT}/PathSecretY8?k=QuerySecretY8 failed"
            ),
            format!("mail to john.{ACCOUNT}@corp-theta.com bounced"),
            "alert rule=stale subject=removed-list-271 firing=false".to_owned(),
            "alert rule=new-device subject=bobs-old-phone firing=true".to_owned(),
        ] {
            support_log::global().push(format!("{t} {line}"));
        }
        let all = whole_package(&build(&s.backend, &req("strict", 0, false), false).unwrap());
        let left = survivors(
            &all,
            [
                "Zq9!pw",
                "PathSecretZ9",
                "corp-zeta",
                "PathSecretY8",
                "QuerySecretY8",
                "corp-eta",
                "corp-theta",
                "removed-list-271",
                "bobs-old-phone",
                ACCOUNT,
                TOKEN,
            ],
        );
        assert!(left.is_empty(), "survived:\n{}", left.join("\n"));
    }

    // REQ: OPS-011 (ADR-341) — with thousands of accounts the package is still made, says that
    // not every name is searched for everywhere, and hides those the log says are names.
    #[test]
    fn ops_011_a_package_is_made_with_thousands_of_accounts() {
        let _s = serial();
        let s = seed();
        let st = s.backend.src.auth.get().unwrap().state();
        for i in 0..3_200 {
            st.create_oidc_user(
                &format!("person{i}.surname{i}@corp-{i}.example.net"),
                "viewer",
                "corp",
                &format!("subject-{i:032}"),
                1,
            )
            .unwrap();
        }
        support_log::global().push(
            "2026-11-16T04:56:32.000Z  WARN denied user=person3199.surname3199@corp-3199.example.net"
                .to_owned(),
        );
        for level in ["strict", "standard"] {
            let started = std::time::Instant::now();
            let out = build(&s.backend, &req(level, 0, false), false).unwrap();
            println!("{level}: 3,200 accounts in {:?}", started.elapsed());
            let all = whole_package(&out);
            assert!(all.contains("too many names"), "{}", out.manifest);
            let left = survivors(&all, ["person3199", "surname3199", ACCOUNT]);
            assert!(left.is_empty(), "survived:\n{}", left.join("\n"));
        }
    }

    /// Lists with made-up names, one with an everyday word for a name, and what names them.
    fn listed(data_dir: &std::path::Path) -> String {
        format!(
            r#"
[node]
name = "attic-node-272"
data_dir = "{}"
[[list]]
name = "zorblat-deny"
rules = ["one.example.com"]
[[list]]
name = "quuxmere_allow"
kind = "allow"
rules = ["two.example.com"]
[[list]]
name = "ads"
rules = ["three.example.com"]
[[schedule]]
name = "night"
action = "enable_lists"
lists = ["quuxmere_allow"]
tz = "UTC"
window = [{{ days = ["weekdays"], start = "21:00", end = "07:00" }}]
[[group]]
name = "corner"
lists = ["zorblat-deny", "ads"]
schedules = ["night"]
"#,
            data_dir.display()
        )
    }

    const MADE_UP: [&str; 2] = ["zorblat", "quuxmere"];
    /// How a line or a field says `ads` is a list.
    const ADS_AS_A_LIST: [&str; 7] = [
        "\"ads\"",
        "list=ads",
        "list ads",
        "list `ads`",
        "lists=zorblat-deny, ads",
        "subject=ads",
        "rejected: ads",
    ];

    fn list_lines() {
        let t = "2026-11-16T04:56:34.000Z  WARN";
        for line in [
            "list refresh failed (keeping the previous copy): HTTP 503 list=zorblat-deny",
            "list quuxmere_allow fails to update: HTTP 404",
            "blocked by list ads for group",
            "the list `ads` is held",
            "list compile waits lists=zorblat-deny, ads, quuxmere_allow count=3",
            "it has no current copy of ads, zorblat-deny and 2 more, so changes wait",
            "alert rule=failing subject=ads firing=true",
            "alert rule=failing subject=zorblat-deny firing=true",
            "regex rejected: ads line 3: too large",
            "a bare mention of zorblat-deny and quuxmere_allow",
            "ads were counted today",
        ] {
            support_log::global().push(format!("{t} {line}"));
        }
    }

    fn file(out: &SupportPackageOutput, path: &str) -> String {
        read_tar_gz(&out.archive)
            .unwrap()
            .into_iter()
            .find(|e| e.path == path)
            .map_or_else(
                || panic!("no {path}"),
                |e| String::from_utf8_lossy(&e.data).into_owned(),
            )
    }

    fn names_of(json: &str, pointer: &str) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        v.pointer(pointer)
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| panic!("{pointer} in {json}"))
            .iter()
            .map(|x| {
                x.get("name")
                    .unwrap_or(x)
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }

    // REQ: OPS-011 (ADR-341) — at `strict` no list is named, in any file; each list is one
    // `list-N` throughout. `standard` names the configured ones.
    #[test]
    #[allow(clippy::too_many_lines)] // One package, searched at both levels.
    fn ops_011_a_strict_package_names_no_list() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("watchdog")).unwrap();
        std::fs::write(
            dir.path().join("watchdog/hang-20261116T045632Z.txt"),
            "check: runtime\nnote: list zorblat-deny was compiling\n== log\n2026-11-16T04:56:32.000Z  WARN refused list=quuxmere_allow\n",
        )
        .unwrap();
        let toml = listed(dir.path());
        let mut src = crate::http::tests::sources_in(&dir.path().join("data"));
        let cfg = telltale_config::Loader::new()
            .toml_str("t.toml", &toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        src.config.store(Arc::new(cfg.clone()));
        let id = Identity::init(
            &dir.path().join("cluster-data"),
            "c",
            vec!["https://127.0.0.1:1".into()],
            "s",
        )
        .unwrap();
        let node_id = id.meta.node_id.clone();
        let cluster = Cluster::new(id, "0.1.0");
        cluster.event(
            "superseded",
            &node_id,
            "version 1.2 replaced 2 setting(s) saved on this node: list zorblat-deny, list ads"
                .to_owned(),
        );
        src.cluster = Some(cluster);
        let b = ApiBackend { src: Arc::new(src) };
        list_lines();

        let out = build(&b, &req("strict", 0, false), false).unwrap();
        let all = whole_package(&out);
        let left = survivors(&all, MADE_UP.into_iter().chain(ADS_AS_A_LIST));
        assert!(left.is_empty(), "survived at strict:\n{}", left.join("\n"));
        assert!(all.contains("ads were counted today"), "{all}");
        // One list, one pseudonym: the settings, the lists view, and the log agree.
        let config = file(&out, "config/effective.json");
        let named = names_of(&config, "/list");
        assert!(named.iter().all(|n| n.starts_with("list-")), "{named:?}");
        assert_eq!(names_of(&file(&out, "lists/lists.json"), ""), named);
        let [zorblat, quuxmere, ads] = &named[..] else {
            panic!("{named:?}")
        };
        assert_eq!(
            names_of(&config, "/group/0/lists"),
            [zorblat.clone(), ads.clone()]
        );
        assert_eq!(
            names_of(&config, "/schedule/0/lists"),
            std::slice::from_ref(quuxmere)
        );
        let log = file(&out, "logs/node.log");
        for want in [
            format!("list={zorblat}"),
            format!("list {quuxmere} fails"),
            format!("by list {ads} for"),
            format!("lists={zorblat}, {ads}, {quuxmere} count=3"),
            format!("copy of {ads}, {zorblat} and 2 more"),
            format!("subject={ads} "),
            format!("rejected: {ads} line"),
        ] {
            assert!(log.contains(&want), "{want} missing:\n{log}");
        }

        // A part of a cluster package.
        let wire = part(
            &b,
            &telltale_api::model::SupportCollectRequest {
                level: Some("strict".to_owned()),
                reveal: Vec::new(),
                query_sample: 0,
                key: "07".repeat(32),
                max_bytes: MAX_BYTES,
            },
        )
        .unwrap();
        let p = telltale_support::cluster::Part::from_wire(&wire).unwrap();
        let files: Vec<String> = p
            .files
            .iter()
            .map(|f| format!("== {}\n{}", f.path, f.text))
            .collect();
        let all = format!("{}\n{}\n{}", p.node, p.manifest, files.join("\n"));
        let left = survivors(&all, MADE_UP.into_iter().chain(ADS_AS_A_LIST));
        assert!(
            left.is_empty(),
            "survived in the part:\n{}",
            left.join("\n")
        );

        // And one made without the running node.
        std::fs::create_dir_all(dir.path().join("logs")).unwrap();
        std::fs::write(
            dir.path().join("logs/telltale.log"),
            "2026-11-16T04:56:32.000Z  WARN list refresh failed list=zorblat-deny\n2026-11-16T04:56:32.000Z  WARN blocked by list ads\n",
        )
        .unwrap();
        let (off, _) = offline(&cfg, &req("strict", 0, false)).unwrap();
        let left = survivors(
            &whole_package(&off),
            MADE_UP.into_iter().chain(ADS_AS_A_LIST),
        );
        assert!(left.is_empty(), "survived offline:\n{}", left.join("\n"));

        let out = build(&b, &req("standard", 0, false), false).unwrap();
        let named = names_of(&file(&out, "lists/lists.json"), "");
        assert_eq!(named, ["zorblat-deny", "quuxmere_allow", "ads"]);
        assert_eq!(
            names_of(&file(&out, "config/effective.json"), "/list"),
            named
        );
        let log = file(&out, "logs/node.log");
        assert!(log.contains("list=zorblat-deny"), "{log}");
        assert!(
            log.contains("lists=zorblat-deny, ads, quuxmere_allow"),
            "{log}"
        );
    }

    // REQ: OPS-011, CLU-005, CLU-003 (ADR-338, ADR-339, ADR-341) — what a node says when it sets
    // stored settings aside, keeps its admins, or can't finish: the lines and events are made by
    // the code that makes them on a node, and every file of every package is searched.
    mod set_aside {
        use super::*;
        use crate::replication::tests::{
            cluster_id, first_primary, follow, save, set_role, write_applied_at,
        };
        use telltale_cluster::node::Role;
        use telltale_cluster::sync::{BlobStore, ClusterManifest, blob_ref};
        use telltale_store::state::{Identities, RemovedUser};
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        const ADMIN: &str = "vera-keeper-338";
        const GONE: &str = "olivia-former-338";
        /// Names only the stored settings hold: `(kind, name, body)`.
        const STORED: &[(&str, &str, &str)] = &[
            (
                "client",
                "wren-tablet-338",
                r#"{"name":"wren-tablet-338","match":["192.0.2.77","id:wren-pocket-338"]}"#,
            ),
            ("group", "grandkids-338", r#"{"name":"grandkids-338"}"#),
            (
                "list",
                "zorblat-338",
                r#"{"name":"zorblat-338","rules":["ads.example.com"]}"#,
            ),
            (
                "list",
                "quillfeather-338",
                r#"{"name":"quillfeather-338","rules":["two.example.com"]}"#,
            ),
            (
                "record",
                "larder-nas-338",
                r#"[{"type":"A","value":"192.0.2.8"}]"#,
            ),
            ("forward", "pantrynet-338", r#"{"servers":["192.0.2.9"]}"#),
            (
                "upstream",
                "loft-resolver-338",
                r#"{"name":"loft-resolver-338","url":"https://192.0.2.10/q","headers":{"x-api-key":"plum-secret-338"}}"#,
            ),
            (
                "schedule",
                "owlhours-338",
                r#"{"name":"owlhours-338","action":"block_all"}"#,
            ),
            (
                "kubernetes_map",
                "orchard-338/deploy/medlar-338",
                r#"{"namespace":"orchard-338","kind":"deploy","name":"medlar-338","group":"grandkids-338"}"#,
            ),
        ];
        /// A value and a directory an error quotes: gone at `strict`.
        const QUOTED: &str = "quoted-value-338";
        const DIR: &str = "fernsbyvault-338";
        const LISTS: &str = "[node]\nname = \"attic-node-338\"\n[[list]]\nname = \"quillfeather-338\"\nrules = [\"ads.example.com\"]\n";

        /// What none of the packages below `none` may hold.
        const NAMES: &[&str] = &[
            "wren-tablet",
            "wren-pocket",
            "grandkids-338",
            "zorblat",
            "quillfeather",
            "larder-nas",
            "pantrynet",
            "loft-resolver",
            "plum-secret",
            "owlhours",
            "orchard-338",
            "medlar",
            ADMIN,
        ];

        /// A manifest the node at `dir` has applied, as `edit` leaves it.
        fn applied(dir: &std::path::Path, edit: impl FnOnce(&mut ClusterManifest)) {
            write_applied_at(
                dir,
                &cluster_id(dir),
                &telltale_config::Config::default(),
                (3, 50),
            );
            let path = telltale_cluster::node::dir_of(dir).join("applied.json");
            let mut m: ClusterManifest =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            edit(&mut m);
            std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
        }

        fn blob(
            dir: &std::path::Path,
            name: &str,
            bytes: &[u8],
        ) -> telltale_cluster::sync::BlobRef {
            let b = blob_ref(name, bytes);
            BlobStore::open(dir).unwrap().put(&b, bytes).unwrap();
            b
        }

        struct Node {
            backend: ApiBackend,
            cluster: Arc<Cluster>,
            dir: tempfile::TempDir,
        }

        /// A former primary, now a replica, with stored settings and accounts, that has gone
        /// through every way of saying something about them.
        #[allow(clippy::too_many_lines)] // one node's history, in order
        async fn node() -> Node {
            let dir = tempfile::Builder::new().prefix(DIR).tempdir().unwrap();
            let path = dir.path();
            let (_, files) = first_primary(path);
            for (kind, name, body) in STORED {
                save(path, kind, name, body);
            }
            let state = Arc::new(State::open(&path.join("state.db")).unwrap());
            let admin = state.create_user(ADMIN, "x", "admin", false, 1).unwrap();
            let gone = state.create_user(GONE, "x", "viewer", false, 1).unwrap();
            assert!(state.delete_user(gone.id, 2).unwrap());
            set_role(path, Role::Replica, 3);

            let mut src = crate::http::tests::sources_in(&path.join("data"));
            src.config_files.clone_from(&files);
            let cfg = telltale_config::Loader::new()
                .toml_str("t.toml", LISTS)
                .env(Vec::<(String, String)>::new())
                .load()
                .unwrap()
                .config;
            src.config.store(Arc::new(cfg));
            let cluster = Cluster::new(Identity::load(path).unwrap().unwrap(), "0.1.0");
            src.cluster = Some(Arc::clone(&cluster));
            let _ = src
                .auth
                .set(Arc::new(Auth::new(state, Settings::default())));
            let file = crate::server::load_files_quiet(&files).unwrap();

            let _log = crate::test_log::set_default(tracing_subscriber::registry().with(
                crate::support_log::layer().with_filter(crate::support_log::filter(
                    tracing::level_filters::LevelFilter::OFF,
                )),
            ));
            // A version whose shared settings can't be read: the start of a follower, and a
            // promotion (the takeover logs the refusal).
            let bad = format!(r#"{{"ratelimit":{{"queries":"{QUOTED}"}}}}"#);
            let bad = blob(path, "config.json", bad.as_bytes());
            applied(path, |m| m.config = bad);
            let e = crate::superseded::catch_up(&file, Some(&src), false).unwrap_err();
            assert!(e.contains(QUOTED), "{e}");
            tracing::warn!(
                "cluster: settings saved on this node couldn't be checked against the version it follows (will retry): {e}"
            );
            // On a thread of its own, as the server runs it: a promotion waits for its turn.
            let e = std::thread::scope(|s| {
                s.spawn(|| crate::cluster::promote(&cluster, &src, false, false))
                    .join()
                    .unwrap()
            })
            .unwrap_err();
            assert!(e.starts_with("not promoted:") && e.contains(QUOTED), "{e}");
            tracing::warn!("cluster: couldn't take over from the emergency primary: {e}");

            // A state database that can't be opened: a version in use and unfinished (the follow
            // loop's line, event, and status), and a join.
            let (db, real) = (path.join("state.db"), path.join("state.real"));
            std::fs::rename(&db, &real).unwrap();
            std::fs::create_dir(&db).unwrap();
            let e = follow(path, &files, b"{}", (3, 50), |_| {})
                .await
                .unwrap_err();
            assert!(e.starts_with(telltale_cluster::net::IN_USE_BUT), "{e}");
            assert!(e.contains(DIR), "{e}");
            tracing::warn!(seq = 50, "cluster: version 50: {e}; trying again in 4 s");
            cluster.event(
                "sync_failed",
                &cluster.identity.meta.node_id,
                format!("version 50: {e}"),
            );
            cluster.set_sync_status(|s| s.error = Some(e));
            let e = crate::cluster::forget_removals(path).unwrap_err();
            tracing::warn!("cluster: {e}");
            std::fs::remove_dir(&db).unwrap();
            std::fs::rename(&real, &db).unwrap();

            // A version that drops all of it, and would leave the node without an admin.
            let doc = Identities {
                removed: telltale_store::state::Removed {
                    users: [RemovedUser {
                        name: ADMIN.to_owned(),
                        created: admin.created,
                        at: 40,
                        oidc_provider: None,
                        oidc_subject: None,
                    }]
                    .into(),
                    ..Default::default()
                },
                ..Identities::default()
            };
            let doc = blob(path, "identities.json", &serde_json::to_vec(&doc).unwrap());
            set_role(path, Role::Replica, 3);
            applied(path, |m| m.identities = Some(doc));
            let (done, admins_kept) =
                crate::superseded::catch_up(&file, Some(&src), false).unwrap();
            assert_eq!(done.rows.len(), STORED.len(), "{done:?}");
            assert!(admins_kept);
            crate::superseded::report(&done, &cluster);

            // Said in no wording the redactor knows: only the database can tell.
            tracing::warn!(
                "bare mention of wren-tablet-338, wren-pocket-338, grandkids-338, zorblat-338, \
                 quillfeather-338, larder-nas-338, pantrynet-338, loft-resolver-338, \
                 plum-secret-338, owlhours-338, orchard-338 and medlar-338"
            );
            tracing::warn!("and of {GONE}, whose account is gone");

            Node {
                backend: ApiBackend { src: Arc::new(src) },
                cluster,
                dir,
            }
        }

        fn lines_with<'a>(all: &'a str, what: &str) -> Vec<&'a str> {
            all.lines().filter(|l| l.contains(what)).collect()
        }

        #[test]
        fn ops_011_set_aside_names_and_causes_are_in_no_package_file() {
            let _s = serial();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let n = rt.block_on(node());
            // What the node wrote itself, before redaction.
            let written = support_log::global().snapshot().lines.join("\n");
            for want in [
                "are set aside",
                "entries=",
                "these admin accounts are left as they are here",
                "couldn't be set aside",
                "couldn't take over from the emergency primary: not promoted",
                "removals recorded before joining",
            ] {
                assert!(written.contains(want), "{want} not logged");
            }
            assert!(
                n.cluster
                    .events()
                    .iter()
                    .any(|e| e.kind == "settings_set_aside")
            );

            for level in ["strict", "standard"] {
                let out = build(&n.backend, &req(level, 5, false), false).unwrap();
                let all = whole_package(&out);
                let left = survivors(&all, NAMES.iter().copied().chain([GONE]));
                // The list that is still configured is named below `strict`.
                let left: Vec<String> = left
                    .into_iter()
                    .filter(|l| level == "strict" || !l.starts_with("quillfeather"))
                    .collect();
                assert!(left.is_empty(), "survived at {level}:\n{}", left.join("\n"));
                // Still useful.
                assert!(all.contains("are set aside"), "{all}");
                assert!(all.contains("settings_set_aside"), "{all}");
                assert!(all.contains("invalid type: string"), "{all}");
                if level == "strict" {
                    let left = survivors(&all, [QUOTED, DIR]);
                    assert!(left.is_empty(), "survived:\n{}", left.join("\n"));
                    let line = lines_with(&all, "entries=");
                    assert!(line[0].contains("list list-"), "{line:?}");
                } else {
                    assert!(all.contains(QUOTED), "a cause stays at standard:\n{all}");
                }
            }

            // This node's part of a cluster package.
            let wire = part(
                &n.backend,
                &telltale_api::model::SupportCollectRequest {
                    level: Some("strict".to_owned()),
                    reveal: Vec::new(),
                    query_sample: 0,
                    key: "07".repeat(32),
                    max_bytes: MAX_BYTES,
                },
            )
            .unwrap();
            let p = telltale_support::cluster::Part::from_wire(&wire).unwrap();
            let files: Vec<String> = p
                .files
                .iter()
                .map(|f| format!("== {}\n{}", f.path, f.text))
                .collect();
            let all = format!("{}\n{}\n{}", p.node, p.manifest, files.join("\n"));
            let left = survivors(&all, NAMES.iter().copied().chain([GONE, QUOTED, DIR]));
            assert!(
                left.is_empty(),
                "survived in the part:\n{}",
                left.join("\n")
            );

            // Without the running node: the log files, and `state.db` for what was set aside
            // (not for accounts: a line that only mentions one is left).
            let data = n.dir.path();
            std::fs::create_dir_all(data.join("logs")).unwrap();
            let lines: Vec<&str> = written.lines().filter(|l| !l.contains(GONE)).collect();
            std::fs::write(data.join("logs/telltale.log"), lines.join("\n")).unwrap();
            let mut cfg = telltale_config::Config::default();
            cfg.node.data_dir = telltale_config::SafeString::new(data.to_str().unwrap()).unwrap();
            let (out, _) = offline(&cfg, &req("strict", 0, false)).unwrap();
            // The data directory is in the settings, which show paths; the log is searched for it.
            let all = whole_package(&out);
            let left = survivors(&all, NAMES.iter().copied().chain([QUOTED]));
            assert!(left.is_empty(), "survived offline:\n{}", left.join("\n"));
            let log = file(&out, "logs/node.log");
            let left = survivors(&log, [DIR]);
            assert!(left.is_empty(), "survived offline:\n{}", left.join("\n"));

            // `none` keeps real values, and no secret.
            let all = whole_package(&build(&n.backend, &req("none", 0, false), false).unwrap());
            for kept in ["wren-tablet-338", "zorblat-338", ADMIN, QUOTED] {
                assert!(all.contains(kept), "{kept} is a real value at none:\n{all}");
            }
            assert!(!all.contains("plum-secret"), "a secret at none:\n{all}");
        }
    }
}
