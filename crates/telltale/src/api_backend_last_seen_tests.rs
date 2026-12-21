// REQ: OBS-046 (ADR-300) — what a node says of when each configured device last asked: a device
// with a client-ID key by the counter under the key of its name, a device with single addresses by
// the seen table's time for them (the latest of the two when it has both), a device named only by
// a MAC by the addresses where that MAC is recognized now, a device matched by a network only has
// nothing to count by; a time older than 30 days is no time, one after now reads as now; and at
// query-log privacy level 2 and above the node says nothing. No host is contacted; every address
// and MAC here is made up.

use std::net::Ipv4Addr;

use telltale_api::Backend as _;
use telltale_api::model::CountBasis;

/// `tablet` is named by this MAC alone, and `ghost` by one no address recognizes.
const TABLET: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

const DAY: u64 = 86_400;

const BASE: &str = r#"
[[group]]
name = "default"
lists = []

[[client]]
name = "phone-a"
match = ["id:fake-alpha-1"]
groups = ["default"]

[[client]]
name = "phone-b"
match = ["id:fake-beta-2", "10.0.0.66"]
groups = ["default"]

[[client]]
name = "tv"
match = ["10.0.0.20"]
groups = ["default"]

[[client]]
name = "old-cam"
match = ["10.0.0.30"]
groups = ["default"]

[[client]]
name = "skewed"
match = ["10.0.0.31"]
groups = ["default"]

[[client]]
name = "lan"
match = ["10.9.0.0/16"]
groups = ["default"]

[[client]]
name = "tablet"
match = ["00:11:22:33:44:55"]
groups = ["default"]

[[client]]
name = "ghost"
match = ["00:11:22:33:44:66"]
groups = ["default"]
"#;

fn node(toml: &str) -> (tempfile::TempDir, std::sync::Arc<crate::http::Sources>) {
    let dir = tempfile::tempdir().unwrap();
    let toml = format!("[node]\ndata_dir = {:?}\n{toml}", dir.path());
    let cfg: telltale_config::Config = telltale_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let mut s = crate::http::tests::sources_in(dir.path());
    s.file_config = arc_swap::ArcSwap::from_pointee(cfg.clone());
    s.config = arc_swap::ArcSwap::from_pointee(cfg.clone());
    let src = std::sync::Arc::new(s);
    src.pipeline.reload(
        std::sync::Arc::new(telltale_upstream::Router::default()),
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(&cfg, telltale_policy::LocalData::default())
        },
    );
    (dir, src)
}

fn v4(a: [u8; 4]) -> [u8; 16] {
    Ipv4Addr::from(a).to_ipv6_mapped().octets()
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// REQ: OBS-046 (ADR-300, AC 4) — the node's read, by kind of device.
#[test]
fn obs_046_device_activity_by_kind() {
    let (_dir, src) = node(BASE);
    let now = now_s();
    src.pipeline
        .neighbors
        .replace([(Ipv4Addr::new(10, 0, 0, 77).into(), TABLET)]);
    {
        let mut agg = src.pipeline.telemetry.aggregates();
        let s = agg.seen_mut();
        s.since_s = now - 40 * DAY;
        // phone-a: the counter alone. phone-b: the counter, and its address a little later.
        s.touch_device(telltale_telemetry::client_id::key("phone-a"), now - 100);
        s.touch_device(telltale_telemetry::client_id::key("phone-b"), now - 5_000);
        s.add(v4([10, 0, 0, 66]), now - 200);
        s.add(v4([10, 0, 0, 20]), now - 300);
        s.add(v4([10, 0, 0, 30]), now - 31 * DAY);
        s.add(v4([10, 0, 0, 31]), now + 7_200);
        s.add(v4([10, 0, 0, 77]), now - 400);
        // A client-ID key of a device that is no longer configured stays in the counter.
        s.touch_device(telltale_telemetry::client_id::key("removed"), now - 50);
    }
    let b = super::ApiBackend {
        src: std::sync::Arc::clone(&src),
    };
    let a = b.device_activity().expect("level 0 says what it counted");
    assert_eq!(a.since_unix_seconds, now - 40 * DAY);
    assert_eq!(
        a.devices.len(),
        8,
        "one per configured device, none for `removed`"
    );
    let get = |n: &str| {
        a.devices
            .iter()
            .find(|d| d.name == n)
            .unwrap_or_else(|| panic!("no {n}"))
    };
    let near = |t: u64, want: u64| t.abs_diff(want) <= 2;
    assert_eq!(get("phone-a").last_seen_unix_seconds, now - 100);
    assert_eq!(get("phone-a").basis, CountBasis::Counted);
    assert_eq!(
        get("phone-b").last_seen_unix_seconds,
        now - 200,
        "the later of the two sources"
    );
    assert_eq!(get("tv").last_seen_unix_seconds, now - 300);
    assert_eq!(
        get("old-cam").last_seen_unix_seconds,
        0,
        "31 days old is no time"
    );
    assert_eq!(get("old-cam").basis, CountBasis::Counted);
    assert!(
        near(get("skewed").last_seen_unix_seconds, now_s()),
        "after now reads as now"
    );
    assert_eq!(
        get("tablet").last_seen_unix_seconds,
        now - 400,
        "where its MAC is recognized"
    );
    assert_eq!(get("tablet").basis, CountBasis::Counted);
    assert_eq!(get("ghost").last_seen_unix_seconds, 0);
    assert_eq!(get("ghost").basis, CountBasis::MacNotRecognized);
    assert_eq!(get("lan").last_seen_unix_seconds, 0);
    assert_eq!(get("lan").basis, CountBasis::NotApplicable);
    // The ID of a device and its key are never part of the answer.
    let text = serde_json::to_string(&a).unwrap();
    assert!(
        !text.contains("fake-alpha") && !text.contains("0100"),
        "{text}"
    );

    // The device list is short for a while (a failed merge, a replica without its list yet): the
    // counter keeps the times of the devices not listed, and they are there when the list is back.
    let mut cfg = (*src.config.load_full()).clone();
    let full = cfg.client.clone();
    cfg.client.retain(|c| c.name.as_str() == "tv");
    src.config.store(std::sync::Arc::new(cfg.clone()));
    let short = b.device_activity().unwrap();
    assert_eq!(short.devices.len(), 1);
    crate::drill::save_seen(&src);
    cfg.client = full;
    src.config.store(std::sync::Arc::new(cfg));
    let back = b.device_activity().unwrap();
    assert_eq!(
        back.devices
            .iter()
            .find(|d| d.name == "phone-a")
            .unwrap()
            .last_seen_unix_seconds,
        now - 100
    );
    let saved = std::fs::read_to_string(
        std::path::Path::new(src.config.load().node.data_dir.as_str()).join("clients-seen.json"),
    )
    .unwrap();
    let on_disk: telltale_telemetry::seen::Seen = serde_json::from_str(&saved).unwrap();
    assert!(
        on_disk
            .devices
            .contains_key(&telltale_telemetry::client_id::key("phone-a")),
        "an hourly save while the list was short did not prune"
    );

    // Query-log privacy level 2 and above: the node says nothing (it counted no client).
    src.pipeline.telemetry.set_privacy(2);
    assert!(b.device_activity().is_none());
}
