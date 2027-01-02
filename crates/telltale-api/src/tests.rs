use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use super::*;

/// Records what it was asked for; returns fixed data.
#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<String>>,
    /// REQ: OBS-014 — acknowledged finding IDs.
    acks: Mutex<Vec<String>>,
    /// REQ: OBS-033 — markers written.
    notes: Mutex<Vec<crate::model::Annotation>>,
    /// REQ: OPS-011 — the fake's one pseudonym map has been handed out.
    map_taken: std::sync::atomic::AtomicBool,
    /// REQ: OBS-010 (ADR-179) — each managed write's name and whether an admin made it.
    by_admin: Mutex<Vec<(String, bool)>>,
    /// REQ: AGT-004, FLT-005 (ADR-220, ADR-231) — the configured devices `GET /api/v1/clients` lists
    /// (one with an `id:` key is a device recognized by client ID), and how many times the list was
    /// read.
    devices: Mutex<Vec<ClientInfo>>,
    client_reads: std::sync::atomic::AtomicUsize,
    /// REQ: API-014 — the next import does blocking work that ends when the test says so: it says
    /// on the first channel that it has started, and waits for the second.
    import_work: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
    /// REQ: API-016 — the read of the lists fails (the handler panics, the route answers an error).
    lists_down: std::sync::atomic::AtomicBool,
    /// REQ: OPS-005 (ADR-284) — what `system_info` says of where the configuration comes from:
    /// `(false, _)` is the default (`file`); `(true, x)` says `x` (`None`: nothing).
    config_source: Mutex<(bool, Option<String>)>,
    /// REQ: API-005, CLU-002 — the cluster nodes the fake says it couldn't read (`missingNodes`).
    missing: Mutex<Vec<String>>,
    /// REQ: OBS-046 — what the fake says of the devices' last queries (`None`: it cannot say), and
    /// how many times that was asked.
    activity: Mutex<Option<crate::model::DeviceActivity>>,
    activity_reads: std::sync::atomic::AtomicUsize,
    /// REQ: API-001 (GitHub issue #260) — the series also holds SERVFAIL answers: some the node
    /// made itself, more passed on from an upstream or the cache.
    servfails: std::sync::atomic::AtomicBool,
    /// REQ: AGT-009 (GitHub issue #259) — the cluster view (`None`: a standalone node).
    cluster: Mutex<Option<ClusterView>>,
    /// REQ: AGT-009 (GitHub issue #254) — the lists (`None`: the two small ones).
    lists_now: Mutex<Option<Vec<ListInfo>>>,
}

/// The one finding the fake reports.
fn fake_finding_id() -> String {
    crate::model::anomaly_id("rate_spike", "192.168.1.20", None, NOW - 3600, 3600)
}

const NOW: u64 = 1_791_072_000;

/// REQ: UPS-004 (ADR-281) — the suggested upstreams the fake answers with: one set and one provider,
/// in the shape of the real catalog (a TLS address with its certificate name, a host name with its
/// bootstrap servers, plain DNS with none).
fn fake_upstream_presets() -> crate::model::UpstreamPresets {
    use crate::model::{
        UpstreamPresetEntry as Entry, UpstreamPresetProtocol as Protocol, UpstreamPresetProvider,
        UpstreamPresetSet,
    };
    let entry = |name: &str, url: &str, tls: Option<&str>, bootstrap: &[&str]| Entry {
        name: name.to_owned(),
        url: url.to_owned(),
        tls_server_name: tls.map(str::to_owned),
        bootstrap: bootstrap.iter().map(|b| (*b).to_owned()).collect(),
    };
    crate::model::UpstreamPresets {
        sets: vec![UpstreamPresetSet {
            id: "cloudflare-quad9-tls".into(),
            title: "Cloudflare and Quad9, encrypted (DNS over TLS), whichever is faster".into(),
            installer_choice: 1,
            strategy: "fastest".into(),
            entries: vec![
                entry(
                    "cloudflare",
                    "tls://1.1.1.1:853",
                    Some("cloudflare-dns.com"),
                    &[],
                ),
                entry("quad9", "tls://9.9.9.9:853", Some("dns.quad9.net"), &[]),
            ],
        }],
        providers: vec![UpstreamPresetProvider {
            id: "quad9".into(),
            name: "Quad9 (filtered, DNSSEC)".into(),
            homepage: "https://quad9.net/".into(),
            filtering: "malware".into(),
            dnssec: true,
            ecs: false,
            protocols: vec![
                Protocol {
                    protocol: "tls".into(),
                    entries: vec![entry(
                        "quad9-tls-1",
                        "tls://9.9.9.9",
                        Some("dns.quad9.net"),
                        &[],
                    )],
                },
                Protocol {
                    protocol: "https".into(),
                    entries: vec![entry(
                        "quad9-https-1",
                        "https://dns.quad9.net/dns-query",
                        None,
                        &["9.9.9.9", "149.112.112.112"],
                    )],
                },
                Protocol {
                    protocol: "udp".into(),
                    entries: vec![entry("quad9-udp-1", "udp://9.9.9.9", None, &[])],
                },
            ],
        }],
    }
}

impl Backend for Fake {
    fn now_unix_seconds(&self) -> u64 {
        NOW
    }
    fn upstream_presets(&self) -> Result<crate::model::UpstreamPresets, Problem> {
        Ok(fake_upstream_presets())
    }
    fn dhcp_leases_push(
        &self,
        push: crate::model::DhcpLeasePush,
    ) -> Result<crate::model::DhcpLeasePushed, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("dhcp_push {}", push.source));
        Ok(crate::model::DhcpLeasePushed {
            accepted: push.leases.len(),
            source: push.source,
            skipped_expired: 0,
            skipped_unusable: 0,
            identifies: false,
            // The first push of a source differs from nothing; a repeat does not.
            changed: !push.leases.is_empty(),
        })
    }
    // REQ: FLT-017 — the map rule writes reach the backend as managed writes.
    fn write_managed(
        &self,
        w: crate::ManagedWrite,
    ) -> crate::BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        self.by_admin
            .lock()
            .unwrap()
            .push((w.name.clone(), w.by_admin));
        self.seen.lock().unwrap().push(format!(
            "managed {:?} {} {}",
            w.kind,
            w.name,
            w.body.map(|b| b.to_string()).unwrap_or_default()
        ));
        Box::pin(async { Err(Problem::unavailable("recorded")) })
    }
    fn annotations(&self, f: &crate::model::AnnotationFilter) -> Vec<crate::model::Annotation> {
        let mut v: Vec<_> = self
            .notes
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.t_unix_ms >= f.from_ms && a.t_unix_ms < f.to_ms)
            .cloned()
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.t_unix_ms));
        v.truncate(f.limit);
        v
    }
    fn annotate(&self, a: crate::model::Annotation) -> Result<crate::model::Annotation, Problem> {
        self.notes.lock().unwrap().push(a.clone());
        Ok(a)
    }
    fn system_info(&self) -> SystemInfo {
        SystemInfo {
            version: "0.1.0".into(),
            node: "test".into(),
            role: "all".into(),
            uptime_seconds: 5,
            started_at: "2026-10-04T00:00:00.000Z".into(),
            starts: 1,
            unclean_starts: 0,
            listeners: vec!["udp://0.0.0.0:53".into()],
            query_log: true,
            filter_snapshot: Some(3),
            filter_names: 42,
            client_ips_masked: None,
            cluster: None,
            build: crate::model::BuildInfo {
                version: "0.1.0-edge.60".into(),
                commit: "abc1234".into(),
                date: "2026-10-05T12:00:00Z".into(),
                channel: "edge".into(),
                target: "x86_64-unknown-linux-musl".into(),
                install: "native".into(),
            },
            update: crate::model::UpdateStatus {
                state: "up_to_date".into(),
                latest: Some("0.1.0-edge.60".into()),
                latest_commit: None,
                latest_date: None,
                notes_url: None,
                checked_unix_seconds: None,
                error: None,
                how: "Run: sudo telltale self-update --channel edge --restart.".into(),
            },
            maintenance: None,
            config_source: {
                let (set, said) = self.config_source.lock().unwrap().clone();
                if set { said } else { Some("file".into()) }
            },
        }
    }
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("timeseries {step:?} {from_s} {to_s}"));
        let mut by_status = BTreeMap::new();
        by_status.insert("blocked".to_owned(), 25);
        by_status.insert("cached".to_owned(), 50);
        by_status.insert("forwarded".to_owned(), 25);
        let mut by_rcode = BTreeMap::new();
        by_rcode.insert("NXDOMAIN".to_owned(), 3);
        if self.servfails.load(std::sync::atomic::Ordering::SeqCst) {
            // 2 made here (status `servfail`); 7 answered SERVFAIL in all.
            by_status.insert("servfail".to_owned(), 2);
            by_rcode.insert("SERVFAIL".to_owned(), 7);
        }
        vec![
            TimeBucket {
                start_unix_seconds: from_s,
                total: 100,
                by_status: by_status.clone(),
                by_rcode: by_rcode.clone(),
                ..TimeBucket::default()
            };
            2
        ]
    }
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top {kind:?} {hour:?} {limit} {client:?}"));
        vec![TopItem {
            groups: Vec::new(),
            by_status: None,
            key: "a.example".into(),
            name: None,
            count: 7,
            error_bound: 0,
            by_client_id: false,
        }]
    }
    fn top_clients_rolling(
        &self,
        limit: usize,
        group: Option<&str>,
    ) -> Result<Vec<TopItem>, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top_clients_rolling {limit} {group:?}"));
        Ok(vec![TopItem {
            groups: Vec::new(),
            key: "10.0.0.9".into(),
            name: None,
            count: 3,
            error_bound: 0,
            by_status: None,
            by_client_id: false,
        }])
    }
    fn top_range(&self, kind: TopKind, from_s: u64, to_s: u64, limit: usize) -> Vec<TopItem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top_range {kind:?} {from_s} {to_s} {limit}"));
        vec![TopItem {
            groups: Vec::new(),
            key: "10.0.0.1".into(),
            name: None,
            count: 9,
            error_bound: 0,
            by_status: None,
            by_client_id: false,
        }]
    }
    fn latency(&self, by: LatencyBy, _: Hour) -> Vec<LatencyRow> {
        vec![LatencyRow {
            key: format!("{by:?}"),
            count: 1,
            p50_ms: 0.03,
            p90_ms: 0.05,
            p99_ms: 0.1,
            p999_ms: 0.2,
            max_ms: 0.2,
        }]
    }
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        self.seen.lock().unwrap().push(format!(
            "queries {:?} {:?} {from_us} {to_us} {limit}",
            q.name, q.name_match
        ));
        // OBS-017 — two queries logged in the microsecond a trace ID names.
        let row = |name: &str| QueryRow {
            time: "2026-10-04T12:00:00.000Z".into(),
            ts_unix_micros: from_us,
            client: "192.168.1.20".into(),
            client_name: None,
            by_client_id: false,
            group: None,
            name: name.into(),
            qtype: "A".into(),
            status: "forwarded".into(),
            rcode: Some("NOERROR".into()),
            proto: "udp".into(),
            list: None,
            rule: None,
            upstream: None,
            total_ms: 30.0,
            upstream_ms: 29.0,
            response_bytes: 60,
            answers: 1,
            node: None,
        };
        let items = if q.trace.is_some() {
            vec![row("ads.example.com"), row("cdn.example.com")]
        } else {
            Vec::new()
        };
        Ok(QueryPage {
            next_cursor: q.trace.is_some().then(|| "more".into()),
            items,
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            // REQ: OBS-003 (ADR-229) — a device no node has an address for.
            client_unresolved: q.client.as_deref() == Some("ghost"),
            shipped_not_searched: false,
        })
    }
    fn tail(
        &self,
        p: &crate::model::TailParams,
    ) -> Result<tokio::sync::mpsc::Receiver<crate::model::TailItem>, Problem> {
        if p.status.as_deref() == Some("off") {
            return Err(Problem::unavailable("the live tail is off"));
        }
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.try_send(crate::model::TailItem::Query(Box::new(QueryRow {
            time: "2026-10-04T12:00:00.000Z".into(),
            ts_unix_micros: 1_791_072_000_000_000,
            client: "192.168.1.20".into(),
            client_name: Some("tablet".into()),
            by_client_id: false,
            group: Some("kids".into()),
            name: "ads.example.com".into(),
            qtype: "A".into(),
            status: "blocked".into(),
            rcode: Some("NOERROR".into()),
            proto: "udp".into(),
            list: Some("ads".into()),
            rule: Some("domain".into()),
            upstream: None,
            total_ms: 0.1,
            upstream_ms: 0.0,
            response_bytes: 60,
            answers: 1,
            node: None,
        })))
        .unwrap();
        tx.try_send(crate::model::TailItem::Dropped(crate::model::TailDropped {
            dropped: 7,
            reason: "rate".into(),
        }))
        .unwrap();
        Ok(rx) // the sender drops here, so the stream ends after these two
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        if p.name.is_empty() {
            return Err(Problem::invalid("`name` is empty"));
        }
        Ok(Explanation {
            name: p.name.clone(),
            qtype: "A".into(),
            client: ExplainClient {
                ip: "127.0.0.1".into(),
                mac: None,
                mac_from: None,
                device: None,
                identified_by: "default".into(),
                groups: vec!["default".into()],
                site: None,
                groups_by_site: Vec::new(),
                workload: None,
            },
            outcome: "resolved".into(),
            summary: "no rule applies; resolved normally".into(),
            block: None,
            paused_until_unix_seconds: None,
            filter: None,
            route: None,
            records: Vec::new(),
            chain: Vec::new(),
            chain_note: None,
            answer_filter: None,
            decided_by: None,
            deciding_rule: None,
            evaluated_on: None,
            notes: Vec::new(),
        })
    }
    fn lists(&self) -> Vec<ListInfo> {
        assert!(
            !self.lists_down.load(std::sync::atomic::Ordering::SeqCst),
            "a test read of the lists that fails"
        );
        if let Some(lists) = self.lists_now.lock().unwrap().clone() {
            return lists;
        }
        // This node's own hits: 1 (the cluster's, from `list_hits`, are what the API shows).
        let list = |name: &str| ListInfo {
            name: name.into(),
            kind: "block".into(),
            enabled: true,
            mode: "enforce".into(),
            source: "inline".into(),
            local: false,
            state: "ok".into(),
            error: None,
            bytes: 0,
            lines: 1,
            entries: 1,
            unique: 1,
            regex_skipped: 0,
            hits: 1,
            overlap: Vec::new(),
            last_checked_unix_seconds: None,
            last_changed_unix_seconds: None,
            stale_days: None,
            mirrors: Vec::new(),
            mirrors_from: None,
            served_from: None,
            published_unix_seconds: None,
        };
        vec![list("ads"), list("quiet")]
    }
    fn cluster(&self) -> ClusterView {
        self.cluster
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| ClusterView {
                enabled: false,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 0,
                healthy: true,
                checks: Vec::new(),
                nodes: Vec::new(),
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                host: None,
                rollout: None,
            })
    }
    fn list_hits(&self) -> BTreeMap<String, u64> {
        BTreeMap::from([("ads".to_owned(), 42)])
    }
    fn groups(&self) -> Vec<GroupInfo> {
        let group = |name: &str| GroupInfo {
            name: name.into(),
            priority: 0,
            lists: None,
            block_mode: "null_ip".into(),
            block_ttl_seconds: 60,
            paused_until_unix_seconds: None,
            networks: Vec::new(),
            nodes: Vec::new(),
            color: "#4c9ffe".into(),
            // This node's own counts (the cluster's, from `group_counts`, are what the API shows).
            queries_24h: 1,
            blocked_24h: 1,
            devices_this_hour: 1,
            blocked_services: Vec::new(),
            schedules: Vec::new(),
            schedules_on: Vec::new(),
            safe_search: false,
            youtube_restrict: None,
            rebinding_protection: false,
            block_answer_ips: Vec::new(),
            rewrites: Vec::new(),
            dns64: false,
            dns64_prefix: None,
            filter_aaaa: false,
            upstreams: None,
        };
        vec![group("home"), group("default")]
    }
    fn missing_nodes(&self) -> Vec<String> {
        self.missing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn group_counts(&self) -> BTreeMap<String, crate::model::GroupCount> {
        BTreeMap::from([(
            "home".to_owned(),
            crate::model::GroupCount {
                queries_24h: 900,
                blocked_24h: 90,
                devices_this_hour: ["192.168.1.2", "192.168.1.3"].map(str::to_owned).into(),
            },
        )])
    }
    fn clients(&self) -> Vec<ClientInfo> {
        self.client_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.devices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn device_activity(&self) -> Option<crate::model::DeviceActivity> {
        self.activity_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn client_id_device(&self, client: &str) -> Option<(IpAddr, String)> {
        self.devices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|d| {
                d.name.eq_ignore_ascii_case(client.trim())
                    && d.matches.iter().any(|m| m.starts_with("id:"))
            })
            .map(|d| (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), d.name.clone()))
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        Vec::new()
    }
    fn backup(&self) -> Result<(String, Vec<u8>), Problem> {
        Ok((
            "telltale-node-1-20261208T000000Z.ttbk".into(),
            b"TTBK".to_vec(),
        ))
    }
    /// REQ: API-014 — what the route passes on: the kinds, as one line the tests read back.
    fn settings_export(&self, kinds: &[String]) -> Result<crate::model::SettingsExport, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("settings_export {}", kinds.join("|")));
        if kinds.iter().any(|k| k == "bad") {
            return Err(Problem::invalid("`bad` isn't a kind of setting"));
        }
        if kinds.iter().any(|k| k == "replica") {
            return Err(Problem::new(
                crate::problem::Code::Conflict,
                "this node is a cluster replica",
            )
            .hint("export the settings on the primary"));
        }
        let kinds = if kinds.is_empty() {
            vec!["client".to_owned(), "record".to_owned()]
        } else {
            kinds.to_vec()
        };
        Ok(crate::model::SettingsExport {
            text: "# fake settings file
[telltale_settings]
format = 1
"
            .into(),
            kinds,
            exported: BTreeMap::from([("client".to_owned(), 2), ("record".to_owned(), 1)]),
            left_out: BTreeMap::from([("file".to_owned(), 1)]),
            differing: false,
            overrides: 0,
        })
    }
    /// REQ: API-014, OPS-005 (ADR-313) — what the route passes on for `differing=true`: the kinds, as
    /// one line the tests read back (a different one from the plain export's, so a test can tell which
    /// the route called), and a canned answer whose header says `differing = true`.
    fn settings_export_differing(
        &self,
        kinds: &[String],
    ) -> Result<crate::model::SettingsExport, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("settings_export_differing {}", kinds.join("|")));
        if kinds.iter().any(|k| k == "bad") {
            return Err(Problem::invalid("`bad` isn't a kind of setting"));
        }
        if kinds.iter().any(|k| k == "replica") {
            return Err(Problem::new(
                crate::problem::Code::Conflict,
                "this node is a cluster replica",
            )
            .hint("export what differs on the primary"));
        }
        Ok(crate::model::SettingsExport {
            text: "# fake differing file
[telltale_settings]
format = 1
differing = true
"
            .into(),
            kinds: vec!["list".to_owned()],
            exported: BTreeMap::from([("list".to_owned(), 2)]),
            left_out: BTreeMap::from([("shadowed".to_owned(), 1)]),
            differing: true,
            overrides: 1,
        })
    }
    /// REQ: OPS-005, API-014 — what the comparison route passes on (the kinds and whether the caller
    /// is an administrator), as one line the tests read back, and a canned answer: the kind `bad` is
    /// refused as an unknown kind, `replica` as a replica refuses.
    fn settings_diff(
        &self,
        kinds: &[String],
        admin: bool,
    ) -> Result<crate::model::SettingsDiff, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("settings_diff {} admin={admin}", kinds.join("|")));
        if kinds.iter().any(|k| k == "bad") {
            return Err(Problem::invalid("`bad` isn't a kind of setting"));
        }
        if kinds.iter().any(|k| k == "replica") {
            return Err(Problem::new(
                crate::problem::Code::Conflict,
                "this node is a cluster replica",
            )
            .hint("compare the settings on the primary (node n1)"));
        }
        Ok(crate::model::SettingsDiff {
            node: "n1".into(),
            against: "file".into(),
            applied: true,
            config_version: 7,
            counts: BTreeMap::from([(
                "client".to_owned(),
                BTreeMap::from([("added".to_owned(), 1), ("same".to_owned(), 2)]),
            )]),
            entries: vec![crate::model::SettingsDiffEntry {
                kind: "client".into(),
                name: "tv".into(),
                state: "added".into(),
                against: None,
                fields: Vec::new(),
                expired: false,
                case_only: false,
            }],
            file_only: BTreeMap::from([("client".to_owned(), 3)]),
            ..crate::model::SettingsDiff::default()
        })
    }
    /// REQ: API-014 — what the import route passes on, as one line the tests read back, and a canned
    /// answer: a text with `REPLICA` in it is refused as a replica refuses, one with
    /// `SAVED-NOT-APPLIED` is stored and not applied.
    fn settings_import(
        &self,
        req: crate::model::SettingsImportRequest,
    ) -> BoxFuture<Result<crate::model::SettingsImport, Problem>> {
        let csv = if req.csv {
            format!(" csv plan={}", req.plan_hash.as_deref().unwrap_or("-"))
        } else {
            String::new()
        };
        self.seen.lock().unwrap().push(format!(
            "settings_import apply={} expect={:?} kinds={} by={}{csv}",
            req.apply,
            req.expect,
            req.kinds.join("|"),
            req.by
        ));
        let saved = req.text.contains("SAVED-NOT-APPLIED");
        let replica = req.text.contains("REPLICA");
        let work = self.import_work.lock().unwrap().take();
        Box::pin(async move {
            if let Some((started, finish)) = work {
                // As the node reads a file: on a blocking thread, which ends in its own time.
                tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = finish.recv();
                })
                .await
                .unwrap();
            }
            if replica {
                return Err(Problem::new(
                    crate::problem::Code::Conflict,
                    "this node is a cluster replica: its configuration comes from the primary",
                )
                .hint("make this change on the primary"));
            }
            let entry = |kind: &str, name: &str, outcome: &str| crate::model::SettingsImportEntry {
                kind: kind.to_owned(),
                name: name.to_owned(),
                outcome: outcome.to_owned(),
                origin: None,
                reason: None,
                fields: Vec::new(),
                warnings: Vec::new(),
            };
            Ok(crate::model::SettingsImport {
                dry_run: !req.apply,
                applied: req.apply && !saved,
                saved: req.apply && saved,
                config_version: if req.apply { 8 } else { 7 },
                format: 1,
                from: "0.11.0".to_owned(),
                kinds: vec!["client".to_owned(), "group".to_owned()],
                summary: BTreeMap::from([("add".to_owned(), 2), ("conflict".to_owned(), 1)]),
                entries: vec![
                    entry("group", "kids", "add"),
                    entry("client", "tv", "add"),
                    entry("client", "old", "conflict"),
                ],
                impact: "Would add 2 entries".to_owned(),
                recent_queries: 0,
                warnings: Vec::new(),
                keep_in_git: None,
                plan_hash: None,
            })
        })
    }
    fn support_package(
        &self,
        req: &crate::model::SupportPackageRequest,
        dry_run: bool,
    ) -> Result<crate::SupportPackageOutput, Problem> {
        Ok(crate::SupportPackageOutput {
            file_name: "telltale-support-node-1-20261016T000000Z.tar.gz".into(),
            id: (req.keep_map && !dry_run).then(|| "abc123".to_owned()),
            manifest: serde_json::json!({ "level": req.level.clone().unwrap_or_else(|| "strict".into()), "dryRun": dry_run }),
            archive: if dry_run {
                Vec::new()
            } else {
                vec![0x1f, 0x8b, 8, 0]
            },
        })
    }
    fn support_map(&self, id: &str) -> Option<String> {
        (id == "abc123"
            && !self
                .map_taken
                .swap(true, std::sync::atomic::Ordering::SeqCst))
        .then(|| "device-1\tlg-tv\n".to_owned())
    }
    fn anomalies(&self, _: u64) -> Vec<AnomalyFinding> {
        let mut v = vec![AnomalyFinding {
            id: fake_finding_id(),
            kind: "rate_spike".into(),
            client: "192.168.1.20".into(),
            client_name: Some("tablet".into()),
            domain: None,
            window_start: "2026-10-04T11:00:00.000Z".into(),
            window_seconds: 3600,
            observed: 4100.0,
            baseline: 119.0,
            spread: 30.0,
            threshold: 400.0,
            detail: "4100 queries in an hour; usually 119 ± 30".into(),
            nodes: Vec::new(),
            acknowledged: None,
            informational: false,
            muted_by: None,
            storm_mute: None,
            kind_disabled: false,
            rhythm: None,
        }];
        // REQ: OBS-038 — one a mute matched: listed only with `muted=true`.
        v.push(AnomalyFinding {
            id: crate::model::anomaly_id("nxdomain_storm", "192.168.1.30", None, NOW - 7200, 60),
            kind: "nxdomain_storm".into(),
            client: "192.168.1.30".into(),
            client_name: Some("lg-tv".into()),
            domain: None,
            window_start: "2026-10-04T10:00:00.000Z".into(),
            window_seconds: 60,
            observed: 225.0,
            baseline: 260.0,
            spread: 0.0,
            threshold: 30.0,
            detail: "225 NXDOMAIN answers in a minute".into(),
            nodes: Vec::new(),
            acknowledged: None,
            informational: false,
            muted_by: Some("tv-sweep".into()),
            storm_mute: None,
            kind_disabled: false,
            rhythm: None,
        });
        self.annotate_acks(&mut v);
        v
    }
    fn annotate_acks(&self, items: &mut [AnomalyFinding]) {
        let acks = self.acks.lock().unwrap();
        for f in items {
            f.acknowledged = acks.contains(&f.id).then(|| crate::model::AnomalyAckInfo {
                by: "root".into(),
                at: "2026-10-04T12:00:00.000Z".into(),
                note: None,
            });
        }
    }
    fn anomaly_ack(
        &self,
        w: AnomalyAckWrite,
    ) -> BoxFuture<Result<crate::model::AnomalyAckResult, Problem>> {
        let mut acks = self.acks.lock().unwrap();
        let mut changed = 0;
        for id in w.ids {
            let had = acks.contains(&id);
            if w.ack && !had {
                acks.push(id);
                changed += 1;
            } else if !w.ack && had {
                acks.retain(|a| *a != id);
                changed += 1;
            }
        }
        Box::pin(async move {
            Ok(crate::model::AnomalyAckResult {
                changed,
                unknown: Vec::new(),
            })
        })
    }
    // REQ: OBS-049 — one node that knows one device.
    fn anomaly_relearn(
        &self,
        client: &str,
        node: Option<&str>,
        dry_run: bool,
    ) -> Result<Vec<crate::model::AnomalyRelearnNode>, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("relearn {client} node={node:?} dry={dry_run}"));
        if client != "192.168.1.20" {
            return Err(Problem::not_found(format!("`{client}` is no device")));
        }
        Ok(vec![crate::model::AnomalyRelearnNode {
            node: Some("pi".into()),
            devices: vec![client.to_owned()],
            device_count: 1,
            hourly_baselines: 24,
            domain_baselines: 3,
            daily_baselines: 1,
            ..crate::model::AnomalyRelearnNode::default()
        }])
    }
    fn promote(&self, _: PromoteRequest, _: String) -> Result<ClusterView, Problem> {
        panic!("a dry run must not promote")
    }
    // REQ: OPS-014 — `pod` is upgraded by its image; every other node takes a request.
    fn node_update(
        &self,
        node: &str,
        call: crate::NodeUpdateCall,
    ) -> BoxFuture<Result<crate::model::NodeUpdate, Problem>> {
        let state = match &call {
            crate::NodeUpdateCall::Request { to, by } => {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("update {node} to={to} by={by}"));
                Some("requested".to_owned())
            }
            crate::NodeUpdateCall::Status => None,
            // REQ: OPS-014, AGT-002 — the node's checks, nothing written.
            crate::NodeUpdateCall::DryRun { to } => {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("dry-run {node} to={to}"));
                Some("would_request".to_owned())
            }
        };
        let r = if node == "pod" && state.is_some() {
            Err(Problem::new(
                crate::problem::Code::UpdateUnsupported,
                "pod runs in a Kubernetes pod",
            ))
        } else {
            Ok(crate::model::NodeUpdate {
                node: node.to_owned(),
                version: "0.7.0".into(),
                install: "native".into(),
                channel: Some("stable".into()),
                enabled: true,
                held: None,
                state,
                pending: None,
                last: None,
            })
        };
        Box::pin(async move { r })
    }
    // REQ: CLU-001 (ADR-155) — `stale` can be removed, `up` only with force, `primary` never.
    fn remove_node(
        &self,
        w: crate::NodeRemoveWrite,
    ) -> BoxFuture<Result<crate::model::NodeRemoval, Problem>> {
        self.seen.lock().unwrap().push(format!(
            "remove {} force={} dry={} by={}",
            w.node, w.force, w.dry_run, w.by
        ));
        let r = match w.node.as_str() {
            "primary" => Err(Problem::new(
                crate::problem::Code::NodeIsPrimary,
                "it is the primary",
            )),
            "up" if !w.force => Err(Problem::new(crate::problem::Code::NodeIsUp, "it is up")),
            "stale" | "up" => Ok(crate::model::NodeRemoval {
                node_id: w.node.clone(),
                site: "pi".into(),
                up: w.node == "up",
                eligible: true,
                witness: false,
                ephemeral: false,
                held_cluster_key: true,
                voters_after: 2,
                automatic_failover_after: false,
                removed: !w.dry_run,
                notes: vec!["rotate the cluster CA".into()],
            }),
            other => Err(crate::cluster_nodes_api::unknown(other)),
        };
        Box::pin(async move { r })
    }
    fn promote_plan(&self, req: &PromoteRequest) -> Result<crate::model::PromotePlan, Problem> {
        Ok(crate::model::PromotePlan {
            applied: false,
            epoch: 4,
            emergency: req.emergency,
            impact: "would promote".into(),
        })
    }
    // REQ: FLT-004 (ADR-206) — `missing` isn't configured, `busy` was checked a moment ago, and
    // any other list's download failed with a page of a secret in it.
    fn list_now(
        &self,
        w: crate::ListNowWrite,
    ) -> BoxFuture<Result<crate::model::ListNowResult, Problem>> {
        self.seen.lock().unwrap().push(format!(
            "list_now {} refresh={} by={} admin={}",
            w.name, w.refresh, w.by, w.by_admin
        ));
        let r = match w.name.as_str() {
            "missing" => Err(Problem::not_found("no list `missing` is configured")),
            "busy" => Err(Problem::new(
                crate::problem::Code::RateLimited,
                "`busy` was checked or refreshed 3 s ago",
            )
            .retry_after(7)),
            _ => Ok(crate::model::ListNowResult {
                list: w.name.clone(),
                node: "test".into(),
                op: if w.refresh { "refresh" } else { "check" }.into(),
                outcome: "failed".into(),
                detail: "not downloaded".into(),
                error: Some("connection refused (127.0.0.1:9)".into()),
                warnings: vec!["line 2: token=hunter2 (not a rule)".into()],
                enabled: true,
                ..crate::model::ListNowResult::default()
            }),
        };
        Box::pin(async move { r })
    }
    fn check_list(
        &self,
        _: serde_json::Value,
    ) -> BoxFuture<Result<crate::model::CheckResult, Problem>> {
        // What a page that isn't a list looks like to the parser.
        Box::pin(async {
            Ok(crate::model::CheckResult {
                ok: false,
                detail: "0 rules from 2 lines (2 invalid, 0 unsupported)".into(),
                rules: Some(0),
                warnings: vec![
                    "line 1: <title>internal dashboard</title> (not a rule)".into(),
                    "line 2: token=hunter2 (not a rule)".into(),
                ],
                ..crate::model::CheckResult::default()
            })
        })
    }
}

/// A router plus an admin token for authenticated requests, and the admin's signed-in
/// session for account changes (T10.7, ADR-142: tokens can't create or revoke tokens).
struct TestApp {
    router: Router,
    bearer: String,
    cookie: String,
    csrf: String,
    auth: Arc<auth::Auth>,
}

impl TestApp {
    /// A signed-in session for `user` (cookie header, CSRF token), on the real clock.
    fn session_for(&self, user: &telltale_store::state::User) -> (String, String) {
        let s = self
            .auth
            .start_session(user, "127.0.0.1".parse().unwrap(), auth_now())
            .unwrap();
        (format!("{}={}", auth::routes::COOKIE, s.cookie), s.csrf)
    }

    /// A request from the admin's signed-in session.
    fn signed_in(&self, method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
        with_session(&self.cookie, &self.csrf, method, uri, body)
    }
}

#[allow(clippy::needless_pass_by_value)] // called with `json!(..)` like the other helpers
fn with_session(
    cookie: &str,
    csrf: &str,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .header("x-csrf-token", csrf)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Sessions are checked against the real clock, not [`NOW`].
fn auth_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(NOW, |d| d.as_secs())
}

async fn send(
    app: &TestApp,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let resp = app.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or_default(),
    )
}

/// GET with the admin token.
async fn get(app: &TestApp, uri: &str) -> (StatusCode, String, serde_json::Value) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let (status, headers, v) = send(app, req).await;
    let ctype = headers
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (status, ctype, v)
}

fn app() -> (TestApp, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    (app_over(Arc::clone(&fake) as Shared), fake)
}

/// [`app`] over another backend.
fn app_over(backend: Shared) -> TestApp {
    let state = Arc::new(telltale_store::state::State::in_memory().unwrap());
    let auth = Arc::new(auth::Auth::new(state, auth::Settings::default()));
    let admin = auth
        .create_user(
            "root",
            "correct horse battery",
            auth::Role::Admin,
            false,
            NOW,
        )
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    auth.state()
        .create_token(
            &id,
            admin.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            "admin",
            None,
            NOW,
        )
        .unwrap();
    let sess = auth
        .start_session(&admin, "127.0.0.1".parse().unwrap(), auth_now())
        .unwrap();
    let router = router(backend, Arc::clone(&auth));
    TestApp {
        router,
        bearer: format!("tt_{id}_{secret}"),
        cookie: format!("{}={}", auth::routes::COOKIE, sess.cookie),
        csrf: sess.csrf,
        auth,
    }
}
// REQ: OBS-014, OBS-015 — acknowledging anomalies over HTTP: an operator's change, audited,
// reflected in the list and its filter; a viewer can't; health is a plain read.
/// REQ: OPS-011 (ADR-156) — a support package is an admin's: a viewer is refused; an admin gets the
/// archive as an attachment (and the map's ID), a dry run gets the manifest, the map comes once, a
/// wrong request is refused with a hint, and each is in the audit log without its content.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: viewer, admin, dry run, map, errors, audit
async fn ops_011_a_support_package_is_an_admins() {
    let (app, _) = app();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let make = |bearer: &str, uri: &str, body: serde_json::Value| {
        Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let url = "/api/v1/system/support-package";
    let (s, _, _) = send(&app, make(&viewer, url, serde_json::json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a viewer can't");
    let req = Request::get("/api/v1/system/support-package/abc123/map")
        .header("authorization", format!("Bearer {viewer}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::FORBIDDEN);

    // An admin: the archive as an attachment, with the map's ID when asked.
    let (s, h, _) = send(
        &app,
        make(
            &app.bearer,
            url,
            serde_json::json!({"level": "standard", "keepMap": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/gzip");
    assert!(
        h["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"telltale-support-")
    );
    assert_eq!(h["x-support-package-id"], "abc123");
    assert_eq!(h["cache-control"], "no-store");
    // No body at all is a strict package.
    let empty = Request::post(url)
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let (s, h, _) = send(&app, empty).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("x-support-package-id").is_none());
    // A dry run answers with the manifest.
    let (s, _, v) = send(
        &app,
        make(
            &app.bearer,
            &format!("{url}?dryRun=true"),
            serde_json::json!({}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["dryRun"].as_bool(), v["level"].as_str()),
        (StatusCode::OK, Some(true), Some("strict"))
    );
    // The map: once.
    let map = |bearer: &str| {
        Request::get("/api/v1/system/support-package/abc123/map")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let (s, h, _) = send(&app, map(&app.bearer)).await;
    assert_eq!(
        (s, h["content-type"].to_str().unwrap()),
        (StatusCode::OK, "text/plain; charset=utf-8")
    );
    assert_eq!(
        send(&app, map(&app.bearer)).await.0,
        StatusCode::NOT_FOUND,
        "once"
    );
    // A wrong request names the field and says what to do.
    let (s, _, v) = send(
        &app,
        make(&app.bearer, url, serde_json::json!({"level": "loose"})),
    )
    .await;
    assert!(s.is_client_error(), "{s}");
    assert!(v["detail"].as_str().unwrap().contains("level"), "{v}");
    let (s, _, _) = send(
        &app,
        make(&app.bearer, url, serde_json::json!({"querySample": 5})),
    )
    .await;
    assert!(s.is_client_error(), "no query names at strict");
    // The audit log has the package and the map, with counts and no content.
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("support.package"), None)
        .unwrap();
    assert_eq!(audit.len(), 3, "{audit:?}");
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("support.package.map"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
}

/// REQ: OBS-038 (ADR-161) — a finding a mute matched is left out of the list unless `muted=true`,
/// and then says which mute.
#[tokio::test]
async fn obs_038_muted_findings_are_listed_only_when_asked_for() {
    let (app, _) = app();
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies").await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert!(items[0].get("mutedBy").is_none());
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?muted=true").await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{v}");
    let muted: Vec<&serde_json::Value> = items
        .iter()
        .filter(|f| f.get("mutedBy").is_some())
        .collect();
    assert_eq!(muted.len(), 1);
    assert_eq!(muted[0]["mutedBy"], "tv-sweep");
    assert_eq!(muted[0]["kind"], "nxdomain_storm");
}

#[tokio::test]
async fn obs_014_acknowledging_anomalies_over_http() {
    let (app, fake) = app();
    let id = fake_finding_id();
    let post = |uri: &str, bearer: &str, body: serde_json::Value| {
        Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let other = crate::model::anomaly_id("beacon", "10.0.0.9", Some("x.example"), NOW, 3600);
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/acknowledge",
            &app.bearer,
            serde_json::json!({"ids": [id, other], "note": "the tablet's update"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["changed"], 2);
    assert_eq!(
        v["unknown"],
        serde_json::json!([other]),
        "not a current finding"
    );
    assert_eq!(fake.acks.lock().unwrap().len(), 2);

    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies").await;
    assert_eq!(v["items"][0]["id"], id);
    assert_eq!(v["items"][0]["acknowledged"]["by"], "root");
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?acknowledged=false").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 0);

    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("anomaly.ack"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].target, "2 findings");

    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/acknowledge",
            &app.bearer,
            serde_json::json!({"ids": ["not-an-id"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // A viewer reads, but can't acknowledge.
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let (s, _, _) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/unacknowledge",
            &viewer,
            serde_json::json!({"ids": [id]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/unacknowledge",
            &app.bearer,
            serde_json::json!({"ids": [id]}),
        ),
    )
    .await;
    assert_eq!((s, v["changed"].as_u64()), (StatusCode::OK, Some(1)));
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?acknowledged=false").await;
    assert_eq!(v["items"][0]["id"], id, "counts again");

    let (s, _, v) = get(&app, "/api/v1/system/health").await;
    assert_eq!((s, v["level"].as_str()), (StatusCode::OK, Some("healthy")));
}

// REQ: OBS-009 (T7.14, regression 2026-11-15) — a list's hits are the cluster's (the backend's
// `list_hits`), not the API node's own: on a cluster whose replicas answer the queries, the
// primary serving the UI showed 0 for every list.
#[tokio::test]
async fn obs_009_list_hits_are_the_clusters() {
    let (app, _) = app();
    let (s, _, v) = get(&app, "/api/v1/lists").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["name"], "ads");
    assert_eq!(v["items"][0]["hits"], 42);
    assert_eq!(v["items"][1]["name"], "quiet");
    assert_eq!(v["items"][1]["hits"], 0, "no node used it");
}

// REQ: API-005, CLU-002 — a group's counts are the cluster's (the backend's `group_counts`), not
// the API node's own: with the resolvers answering every query, the controller serving the UI
// showed 0 for every group.
#[tokio::test]
async fn api_005_group_counts_are_the_clusters() {
    let (app, _) = app();
    let (s, _, v) = get(&app, "/api/v1/groups").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["name"], "home");
    assert_eq!(v["items"][0]["queries24h"], 900);
    assert_eq!(v["items"][0]["blocked24h"], 90);
    assert_eq!(v["items"][0]["devicesThisHour"], 2);
    assert_eq!(v["items"][1]["queries24h"], 1, "no node sent counts for it");
    // Nobody is missing: the field is left out.
    assert!(v.get("missingNodes").is_none(), "{v}");
}

// REQ: API-005, CLU-002 — a node that didn't answer is named in `missingNodes`, and the numbers
// are still those of the nodes that did (the backend's `group_counts`), not an error.
#[tokio::test]
async fn api_005_group_counts_name_the_node_that_did_not_answer() {
    let (app, fake) = app();
    fake.missing
        .lock()
        .unwrap()
        .extend(["replica-2".to_owned(), "pi".to_owned()]);
    let (s, _, v) = get(&app, "/api/v1/groups").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["missingNodes"],
        serde_json::json!(["replica-2", "pi"]),
        "{v}"
    );
    assert_eq!(v["items"][0]["name"], "home");
    assert_eq!(v["items"][0]["queries24h"], 900);
    assert_eq!(v["items"][0]["blocked24h"], 90);
    assert_eq!(v["items"][0]["devicesThisHour"], 2);
}

// REQ: OBS-016 — the objectives over HTTP: worked out from the last 6 hours' minutes and the
// window's hours of the (federated) time buckets.
#[tokio::test]
async fn obs_016_slo_over_http() {
    let (app, fake) = app();
    let (s, _, v) = get(&app, "/api/v1/stats/slo").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], true);
    assert_eq!(v["windowDays"], 30);
    let o = &v["objectives"];
    assert_eq!(o[0]["name"], "availability");
    assert_eq!(o[0]["targetPercent"], 99.9);
    assert_eq!(o[0]["sliPercent"], 100.0);
    assert_eq!(o[0]["budgetRemainingPercent"], 100.0);
    assert_eq!(o[1]["name"], "latency");
    assert_eq!(o[1]["latencyMs"], 250);
    assert_eq!(o[1]["burnRates"][2]["window"], "1h");
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&format!("timeseries Minute {} {}", NOW - 6 * 3600, NOW + 1)),
        "{seen:?}"
    );
    assert!(
        seen.contains(&format!(
            "timeseries Hour {} {}",
            NOW - 30 * 86_400,
            NOW + 1
        )),
        "{seen:?}"
    );
    let (s, _, _) = get(&app, "/api/v1/stats/slo?scope=bogus").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// A configured device recognized by client ID (`id:` key), in `groups` and, when it has none of
/// its own, in the `effective` ones.
fn id_device(name: &str, groups: &[&str], effective: &[&str]) -> ClientInfo {
    ClientInfo {
        name: name.to_owned(),
        matches: vec![format!("id:fake-{name}")],
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        source: "file".to_owned(),
        effective_groups: effective.iter().map(|g| (*g).to_owned()).collect(),
        groups_from: "device".to_owned(),
        groups_by_site: Vec::new(),
        kind: None,
        identity: None,
        last_seen: None,
        last_seen_state: None,
        last_seen_since: None,
    }
}

// REQ: AGT-004, API-010 (ADR-231) — what a group-restricted token's `client` costs doesn't say
// whether it names a device: the device list (a read of every node in a cluster) is read once for a
// device in its group, a device outside it and a string that is no device alike, and not at all
// for an address or a client ID (refused first); an unrestricted token never reads it. The status
// of a device outside the group is the status of a string that is no device, on `/queries` and on
// `/stats/top`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agt_004_a_restricted_tokens_client_costs_one_device_list_read_whatever_it_names() {
    let (app, fake) = app();
    fake.devices.lock().unwrap().extend([
        id_device("dev-a", &["adults", "kids"], &["adults", "kids"]),
        id_device("dev-b", &["adults"], &["adults"]),
        id_device("dev-c", &[], &["kids"]),
    ]);
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent",
                "scopes": ["querylog:read", "analytics:read"], "group": "kids"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let kids = v["token"].as_str().unwrap().to_owned();
    let reads = || fake.client_reads.load(std::sync::atomic::Ordering::SeqCst);
    let ask = |uri: String, bearer: String| {
        let req = Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        send(&app, req)
    };
    for route in [
        "/api/v1/queries?client=",
        "/api/v1/stats/top?kind=domains&client=",
    ] {
        let mut statuses = std::collections::BTreeMap::new();
        for (name, expect) in [
            ("dev-a", 1),
            ("dev-b", 1),
            ("dev-c", 1),
            ("no-such-device", 1),
            ("10.0.0.1", 0),
            ("id:fake-dev-a", 0),
        ] {
            let before = reads();
            let (s, _, _) = ask(format!("{route}{name}"), kids.clone()).await;
            assert_eq!(
                reads() - before,
                expect,
                "{route}{name}: reads of the device list"
            );
            statuses.insert(name, s);
        }
        assert_eq!(
            statuses["dev-b"], statuses["no-such-device"],
            "{route}: a device outside the group answers as a string that is no device"
        );
        if route.contains("queries") {
            // REQ: OBS-003, API-010 (ADR-301) — a device the API token is shown is searched by its name.
            for visible in ["dev-a", "dev-c"] {
                assert_eq!(statuses[visible], StatusCode::OK, "{visible}");
            }
            assert_eq!(statuses["dev-b"], StatusCode::OK);
        }
        assert_eq!(statuses["id:fake-dev-a"], StatusCode::UNPROCESSABLE_ENTITY);
        // An unrestricted token (the admin's) never reads the list for this.
        let before = reads();
        let (_, _, _) = ask(format!("{route}dev-b"), app.bearer.clone()).await;
        assert_eq!(reads() - before, 0, "{route}: an unrestricted token");
    }
}

// REQ: API-010, OBS-003 (ADR-301) — `GET /queries?client=<name>` takes the name of a device
// recognized by client ID (the backend searches the log by it); a client ID is refused as ever, and
// `clientNot` with such a name is refused with its own words. Every other negation passes with it
// (`statusNot`, `nameNot`, `qtypeNot`, `rcodeNot` are the backend's, and the cluster read does not
// depend on them: `Federated::queries`).
#[tokio::test]
async fn api_010_the_queries_route_passes_a_keyed_device_and_refuses_the_negated_one() {
    let (app, fake) = app();
    fake.devices
        .lock()
        .unwrap()
        .push(id_device("dev-a", &["kids"], &["kids"]));
    let get = |uri: &str| {
        send(
            &app,
            Request::get(uri.to_owned())
                .header("authorization", format!("Bearer {}", app.bearer))
                .body(Body::empty())
                .unwrap(),
        )
    };
    let (s, _, v) = get("/api/v1/queries?client=dev-a").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for other in [
        "&statusNot=true&status=blocked",
        "&nameNot=true&name=ads",
        "&qtypeNot=true&qtype=A",
        "&rcodeNot=true&rcode=NXDOMAIN",
    ] {
        let (s, _, v) = get(&format!("/api/v1/queries?client=dev-a{other}")).await;
        assert_eq!(s, StatusCode::OK, "{other}: {v}");
    }
    let (s, _, v) = get("/api/v1/queries?client=dev-a&clientNot=true").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "client_id_device_unsupported", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .is_some_and(|d| !d.contains("dev-a") && d.contains("did not come from")),
        "{v}"
    );
    // Not a keyed device: a negated address search is as it was.
    let (s, _, v) = get("/api/v1/queries?client=10.0.0.1&clientNot=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = get("/api/v1/queries?client=id:fake-dev-a").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "client_id_given", "{v}");
}

// REQ: OBS-003, AGT-006 (ADR-301) — the route's description says what `client` takes now: the name
// of a device recognized by client ID too (this node's own rows, through its history), with the
// refusal that is left (`clientNot`), and the page's `shippedNotSearched` flag.
#[test]
fn obs_003_the_queries_route_documents_its_422() {
    use utoipa::OpenApi as _;
    let doc = serde_json::to_value(crate::ApiDoc::openapi()).unwrap();
    let op = &doc["paths"]["/api/v1/queries"]["get"];
    let text = op["description"].as_str().unwrap_or_default();
    assert!(
        !text.contains("isn't available yet"),
        "the description still says the search is not available: {text}"
    );
    for word in ["recognized by client ID", "history", "shippedNotSearched"] {
        assert!(text.contains(word), "{word}: {text}");
    }
    let unprocessable = op["responses"]["422"]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        unprocessable.contains("`clientNot`") && !unprocessable.contains("can't be read by such"),
        "{unprocessable}"
    );
    assert!(unprocessable.contains("privacy_level"), "{unprocessable}");
    let page = &doc["components"]["schemas"]["QueryPage"]["properties"];
    assert!(page["shippedNotSearched"].is_object(), "{page}");
}

// REQ: AGT-004, AGT-005, AGT-009 — an agent token over HTTP: its scopes and nothing else,
// a reason on every change, the kill switch, and `agent:` attribution.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: create, use, refuse, attribute, switch off
async fn agt_004_agent_tokens_over_http() {
    let (app, _) = app();
    let call =
        |method: &str, uri: &str, bearer: &str, body: serde_json::Value, reason: Option<&str>| {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .header("x-telltale-client", "test-agent/1.0");
            if let Some(r) = reason {
                b = b.header("x-telltale-reason", r);
            }
            b.body(Body::from(body.to_string())).unwrap()
        };
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["analytics:read", "config:write:clients"], "ratePerMinute": 600}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["info"]["kind"], "agent");
    assert_eq!(
        v["info"]["scopes"],
        serde_json::json!(["analytics:read", "config:write:clients"])
    );
    let agent = v["token"].as_str().unwrap().to_owned();
    let null = serde_json::Value::Null;
    let status = |r: Request<Body>| async { send(&app, r).await.0 };

    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &agent,
            null.clone(),
            None
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(
        status(call("GET", "/api/v1/queries", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN,
        "no querylog:read"
    );
    assert_eq!(
        status(call("GET", "/api/v1/users", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN,
        "people only"
    );
    assert_eq!(
        status(call("GET", "/api/v1/tokens", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN
    );
    let put = serde_json::json!({"match": ["192.168.1.40"]});
    assert_eq!(
        status(call("PUT", "/api/v1/clients/tv", &agent, put.clone(), None)).await,
        StatusCode::BAD_REQUEST,
        "agents must give a reason"
    );
    let s = status(call(
        "PUT",
        "/api/v1/clients/tv",
        &agent,
        put,
        Some("name the TV"),
    ))
    .await;
    assert!(
        s != StatusCode::BAD_REQUEST && s != StatusCode::FORBIDDEN,
        "{s}"
    );

    // Attribution: the token, its owner, and the agent software.
    let p = app
        .auth
        .authenticate(
            &auth::Presented {
                bearer: Some(&agent),
                ..auth::Presented::default()
            },
            NOW,
        )
        .unwrap()
        .unwrap();
    let mut p2 = p.clone();
    if let Some(g) = p2.agent.as_mut() {
        g.client = Some("test-agent/1.0".into());
    }
    let actor = app
        .auth
        .actor(&p2, "127.0.0.1".parse().unwrap(), Some("why".into()));
    assert_eq!(actor.name, "agent:helper (owner: root) via test-agent/1.0");
    assert_eq!(actor.kind, "agent");

    // The kill switch refuses agents, not people.
    app.auth.agents().set(false, 120);
    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &agent,
            null.clone(),
            None
        ))
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &app.bearer,
            null,
            None
        ))
        .await,
        StatusCode::OK
    );
}

// REQ: AGT-004 — a token restricted to a group: its group's devices only, other views
// refused.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: create, use, refuse
async fn agt_004_group_restricted_agent() {
    let (app, _) = app();
    let call = |method: &str, uri: &str, bearer: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "test")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                "scopes": ["querylog:read", "analytics:read", "config:read", "config:write:clients"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["info"]["group"], "kids");
    let t = v["token"].as_str().unwrap().to_owned();
    let null = serde_json::Value::Null;
    let st = |r| async { send(&app, r).await.0 };
    assert_eq!(
        st(call("GET", "/api/v1/stats/summary", &t, null.clone())).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        st(call("GET", "/api/v1/clients", &t, null.clone())).await,
        StatusCode::OK
    );
    assert_eq!(
        st(call(
            "PUT",
            "/api/v1/clients/tv",
            &t,
            serde_json::json!({"match": ["192.168.1.9"], "groups": ["default"]})
        ))
        .await,
        StatusCode::FORBIDDEN,
        "only into its own group"
    );
    let s = st(call(
        "PUT",
        "/api/v1/clients/tablet",
        &t,
        serde_json::json!({"match": ["192.168.1.9"], "groups": ["kids"]}),
    ))
    .await;
    assert!(
        s != StatusCode::FORBIDDEN && s != StatusCode::BAD_REQUEST,
        "{s}"
    );
    assert_eq!(
        st(call(
            "DELETE",
            "/api/v1/clients/someone-else",
            &t,
            null.clone()
        ))
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        st(call("PUT", "/api/v1/records/x.lan", &t, null)).await,
        StatusCode::FORBIDDEN
    );
    // A viewer can't mint a token that writes.
    let viewer = app
        .auth
        .create_user(
            "kid",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (cookie, csrf) = app.session_for(&viewer);
    let (s, _, v) = send(
        &app,
        with_session(
            &cookie,
            &csrf,
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "x", "kind": "agent", "scopes": ["config:write:*"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("role"), "{v}");
}

// REQ: AGT-002 — promotion has a dry run: the checks and what would happen, no change.
#[tokio::test]
async fn agt_002_promote_dry_run() {
    let (app, _) = app();
    let req = Request::post("/api/v1/cluster/promote?dryRun=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"emergency": true}"#))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], false);
    assert_eq!(v["epoch"], 4);
    assert_eq!(v["emergency"], true);
}

// REQ: CLU-001 (ADR-155, GitHub issue #5) — removing a node: admin only, `force` and `dryRun`
// reach the backend with the actor, and the refusals carry stable codes.
#[tokio::test]
async fn clu_001_removing_a_node_over_the_api() {
    let (app, fake) = app();
    let del = |path: &str| {
        Request::delete(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/stale")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["nodeId"], "stale");
    assert_eq!(v["removed"], true);
    assert_eq!(v["heldClusterKey"], true);
    assert_eq!(v["votersAfter"], 2);
    assert_eq!(v["automaticFailoverAfter"], false);
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/stale?dryRun=true")).await;
    assert_eq!(
        (s, &v["removed"]),
        (StatusCode::OK, &serde_json::json!(false))
    );
    // Up needs force.
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/up")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["type"].as_str().unwrap().ends_with("node_is_up"), "{v}");
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/up?force=true")).await;
    assert_eq!((s, &v["up"]), (StatusCode::OK, &serde_json::json!(true)));
    // The primary, and a node nobody knows.
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/primary")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["type"].as_str().unwrap().ends_with("node_is_primary"),
        "{v}"
    );
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/nobody")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let seen = fake.seen.lock().unwrap().join("\n");
    assert!(
        seen.contains("remove stale force=false dry=false by="),
        "{seen}"
    );
    assert!(seen.contains("remove stale force=false dry=true"), "{seen}");
    assert!(seen.contains("remove up force=true dry=false"), "{seen}");
    // A viewer can't.
    let viewer = app
        .auth
        .create_user(
            "kid",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (cookie, csrf) = app.session_for(&viewer);
    let req = with_session(
        &cookie,
        &csrf,
        "DELETE",
        "/api/v1/cluster/nodes/stale",
        serde_json::Value::Null,
    );
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
}

// REQ: AGT-006 — MCP over HTTP: initialize, list tools, call one; a tool needing a scope the
// agent lacks reports an error, not data (the REST checks apply inside).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one MCP session
async fn agt_006_mcp_over_http() {
    let (app, _) = app();
    let rpc = |bearer: &str, session: Option<&str>, body: serde_json::Value| {
        let mut b = Request::post("/mcp")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(sid) = session {
            b = b.header("mcp-session-id", sid);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let (s, h, v) = send(
        &app,
        rpc(&app.bearer, None, serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test-agent", "version": "1.0"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["serverInfo"]["name"], "telltaledns");
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let sid = h
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (s, _, _) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (_, _, v) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ),
    )
    .await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"get_overview") && names.contains(&"search_queries"),
        "{names:?}"
    );

    let (_, _, v) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "get_overview", "arguments": {"window": "-1h"}}}),
        ),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(v["result"]["structuredContent"]["overview"]["queries"], 200);

    // An agent without querylog:read gets an error from search_queries.
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"mcp-agent","kind":"agent","scopes":["analytics:read"]}"#,
        ))
        .unwrap();
    let (_, _, v) = send(&app, req).await;
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "search_queries", "arguments": {}}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("querylog:read"),
        "{v}"
    );
    let (_, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "get_overview", "arguments": {}}}),
        ),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    // Unknown methods are JSON-RPC errors; bad JSON is a parse error.
    let (_, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage"}),
        ),
    )
    .await;
    assert_eq!(v["error"]["code"], -32601);
    // Without credentials, nothing.
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_001_summary_is_derived_from_the_series() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/summary?from=-1h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["queries"], 200);
    assert_eq!(v["blocked"], 50);
    assert_eq!(v["blockedPercent"], 25.0);
    assert_eq!(v["cacheHitPercent"], 66.7);
    assert_eq!(v["nxdomain"], 6);
    assert_eq!(v["activeClients"], 1);
    assert_eq!(v["latency"][0]["p50Ms"], 0.03);
    assert!(fake.seen.lock().unwrap()[0].starts_with(&format!("timeseries Minute {}", NOW - 3600)));
}

// REQ: API-001, OBS-004 (GitHub issue #260) — SERVFAIL is counted by the response code, as
// NXDOMAIN is: an upstream's SERVFAIL passed on (`forwarded`) or from the cache (`cached`) is one
// too, not only those the node made itself (status `servfail`). Both series steps, and the MCP
// overview that reads the route.
#[tokio::test]
async fn api_001_summary_counts_every_servfail_answer() {
    let (app, fake) = app();
    fake.servfails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for (from, step) in [("-1h", "Minute"), ("-72h", "Hour")] {
        fake.seen.lock().unwrap().clear();
        let (status, _, v) = get(&app, &format!("/api/v1/stats/summary?from={from}")).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert!(
            fake.seen.lock().unwrap()[0].starts_with(&format!("timeseries {step} ")),
            "{from}"
        );
        assert_eq!(v["servfail"], 14, "{from}: {v}");
    }
    let v = mcp_call(
        &app,
        &app.bearer,
        "get_overview",
        serde_json::json!({"window": "-1h"}),
    )
    .await;
    assert_eq!(
        v["result"]["structuredContent"]["overview"]["servfail"], 14,
        "{v}"
    );
}

#[tokio::test]
async fn api_001_errors_are_problem_json_with_codes_and_hints() {
    let (app, _) = app();
    let (status, ctype, v) = get(&app, "/api/v1/stats/summary?from=yesterday").await;
    assert_eq!(
        (status, ctype.as_str()),
        (StatusCode::BAD_REQUEST, "application/problem+json")
    );
    assert_eq!(v["code"], "invalid_parameter");
    assert!(v["hint"].as_str().unwrap().contains("-24h"));

    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=domains&scope=node:pi").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_scope"))
    );

    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&client=10.0.0.1").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );

    let (status, _, v) = get(&app, "/api/v1/nope").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );

    let (status, _, _) = get(&app, "/api/v1/stats/top?kind=sideways").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown enum values are rejected"
    );
}

// REQ: OBS-033, API-001 (GitHub issue #200) — a time parameter that names a day the calendar does
// not have, or a UTC offset past 23:59, is a 400 `invalid_parameter` that names the parameter and
// says what is wrong with the time; it is not read as another date.
#[tokio::test]
async fn obs_033_a_time_parameter_that_names_no_day_is_a_400_that_says_so() {
    let (app, _) = app();
    for (path, param, at, said) in [
        ("summary", "from", "2026-02-31T00:00:00Z", "exist"),
        ("summary", "from", "2025-02-29T00:00:00Z", "exist"),
        ("summary", "from", "2026-10-05T21:30:00%2B99:99", "offset"),
        ("timeseries", "to", "2026-04-31T00:00:00Z", "exist"),
    ] {
        let (status, ctype, v) = get(&app, &format!("/api/v1/stats/{path}?{param}={at}")).await;
        assert_eq!(
            (status, ctype.as_str()),
            (StatusCode::BAD_REQUEST, "application/problem+json"),
            "{param}={at}: {v}"
        );
        assert_eq!(v["code"], "invalid_parameter", "{v}");
        let detail = v["detail"].as_str().unwrap();
        assert!(
            detail.contains(&format!("`{param}`")) && detail.contains(said),
            "{detail}"
        );
    }
}

// REQ: API-005 (ADR-158) — `hour=rolling` reads the last 60 minutes, for clients only.
#[tokio::test]
async fn api_005_top_clients_over_the_rolling_hour() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&hour=rolling&limit=50").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"][0]["key"], "10.0.0.9");
    assert_eq!(v["items"][0]["errorBound"], 0);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top_clients_rolling 50 None")
    );
    // With a group (as AGT-004 forces for a group-restricted agent), narrowed to it.
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=clients&hour=rolling&group=kids",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top_clients_rolling 10 Some(\"kids\")")
    );
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=domains&hour=rolling").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
    // The clock hours still read the hourly lists.
    let (status, _, _) = get(&app, "/api/v1/stats/top?kind=clients&hour=previous").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top Clients Previous 10 None")
    );
}

/// REQ: OBS-004 (ADR-160) — `from` (and `to`) read a top list over a window, and the summary's
/// active clients count the window's devices; `from` doesn't mix with one hour, one client, or
/// one group.
#[tokio::test]
async fn obs_004_top_lists_take_a_window() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&from=-24h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"][0]["count"], 9);
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=blocked&from=-7d&to=-1d&limit=5",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, v) = get(&app, "/api/v1/stats/summary?from=-48h&to=-24h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["activeClients"], 1);
    let seen = fake.seen.lock().unwrap().clone();
    for want in [
        format!("top_range Clients {} {} 10", NOW - 86_400, NOW + 1),
        format!("top_range Blocked {} {} 5", NOW - 7 * 86_400, NOW - 86_400),
        format!(
            "top_range Clients {} {} 1000",
            NOW - 2 * 86_400,
            NOW - 86_400
        ),
    ] {
        assert!(seen.contains(&want), "{want} not in {seen:?}");
    }
    for bad in [
        "/api/v1/stats/top?kind=clients&to=-1h",
        "/api/v1/stats/top?kind=clients&from=-1h&hour=previous",
        "/api/v1/stats/top?kind=clients&from=-1h&group=iot",
        "/api/v1/stats/top?kind=domains&from=-1h&client=10.0.0.1",
        "/api/v1/stats/top?kind=clients&from=-1h&to=-2h",
        "/api/v1/stats/top?kind=clients&from=yesterday",
    ] {
        let (status, _, v) = get(&app, bad).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn api_001_parameters_reach_the_backend() {
    let (app, fake) = app();
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=domains&limit=500&client=192.168.1.5",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, v) = get(
        &app,
        "/api/v1/queries?name=ads&match=suffix&from=-15m&limit=5000",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"], serde_json::json!([]));
    let (status, _, _) = get(&app, "/api/v1/queries?match=regex").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "match without name");
    let (status, _, v) = get(&app, "/api/v1/explain?name=x.example").await;
    assert_eq!(
        (status, v["outcome"].as_str()),
        (StatusCode::OK, Some("resolved"))
    );
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen[0], "top Domains Current 100 Some(192.168.1.5)",
        "limit clamped to 100"
    );
    assert_eq!(
        seen[1],
        format!(
            "queries Some(\"ads\") Some(Suffix) {} 0 1000",
            (NOW - 900) * 1_000_000
        )
    );
}

// REQ: OBS-017 (ADR-110) — `trace` searches the microsecond its ID names (whatever `from`
// says) and keeps only the row whose fields give that ID; anything but 32 hex digits is
// refused.
#[tokio::test]
async fn obs_017_queries_by_trace_id() {
    let (app, fake) = app();
    let ts = 1_791_072_000_123_456;
    let id = telltale_telemetry::event::trace_id(ts, "192.168.1.20", "A", "ads.example.com");
    let hex = telltale_telemetry::event::trace_hex(&id);
    let (status, _, v) = get(&app, &format!("/api/v1/queries?trace={hex}&from=-15m")).await;
    assert_eq!(status, StatusCode::OK);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["name"], "ads.example.com");
    assert!(v.get("nextCursor").is_none(), "one query: no more pages");
    assert_eq!(
        fake.seen.lock().unwrap().last().unwrap(),
        &format!("queries None None {ts} {} 100", ts + 1)
    );
    for bad in ["xyz", "00", &"0".repeat(32)] {
        let (status, _, v) = get(&app, &format!("/api/v1/queries?trace={bad}")).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
            "{bad}"
        );
    }
}

// REQ: OBS-003, CLU-002 (ADR-229) — a search by the name of a device that no node answering had an
// address for is a 404 raised here, by the route, from the flag the nodes' pages merge to; the words
// are the same for every way a device is named (no key type is given away). A page whose nodes did
// have one is the page, without the flag.
#[tokio::test]
async fn obs_003_a_name_search_no_node_could_resolve_is_a_404() {
    let (app, _) = app();
    let (status, _, v) = get(&app, "/api/v1/queries?client=ghost").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["code"], "not_found", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("`ghost`"), "{v}");
    assert!(
        !v.to_string().to_lowercase().contains("mac"),
        "nothing about how the device is named: {v}"
    );
    let (status, _, v) = get(&app, "/api/v1/queries?client=192.168.1.20").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v.get("clientUnresolved").is_none(), "{v}");
}

#[tokio::test]
async fn api_002_suggested_lists_cover_the_installer_and_oisd_big() {
    let (app, _) = app();
    let (status, _, catalog) = get(&app, "/api/v1/presets/lists").await;
    assert_eq!(status, StatusCode::OK);
    let rows = catalog.as_array().unwrap();
    let mut names = std::collections::BTreeSet::new();
    let mut urls = std::collections::BTreeSet::new();
    for row in rows {
        assert!(names.insert(row["name"].as_str().unwrap()));
        let url = row["url"].as_str().unwrap();
        assert!(url.starts_with("https://") && urls.insert(url));
        assert_ne!(row["title"].as_str().unwrap(), "");
        assert_ne!(row["description"].as_str().unwrap(), "");
    }
    assert_eq!(
        names,
        [
            "hagezi-light",
            "hagezi-pro",
            "hagezi-pro-plus",
            "hagezi-tif",
            "stevenblack",
            "oisd-small",
            "oisd-big"
        ]
        .into_iter()
        .collect()
    );
}

/// REQ: UPS-004, API-002 (ADR-281) — the suggested upstreams: a viewer reads them, nobody signed out
/// does, and the answer has the shape the web UI codes against: a set's keys in camelCase (its
/// `installerChoice`), an entry's keys as the body of `PUT /api/v1/upstreams/{name}` writes them
/// (`tls_server_name`, `bootstrap` only when there is one), the providers' protocols in order.
#[tokio::test]
async fn ups_004_the_suggested_upstreams_are_a_viewers_read_and_have_the_ui_shape() {
    let (app, _) = app();
    let url = "/api/v1/presets/upstreams";
    let viewer = user_token(&app, "vic", auth::Role::Viewer);
    let (status, _, text) = text_get(&app, url, &viewer).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["sets"][0],
        serde_json::json!({
            "id": "cloudflare-quad9-tls",
            "title": "Cloudflare and Quad9, encrypted (DNS over TLS), whichever is faster",
            "installerChoice": 1,
            "strategy": "fastest",
            "entries": [
                {"name": "cloudflare", "url": "tls://1.1.1.1:853",
                 "tls_server_name": "cloudflare-dns.com"},
                {"name": "quad9", "url": "tls://9.9.9.9:853",
                 "tls_server_name": "dns.quad9.net"}
            ]
        }),
        "{v}"
    );
    assert_eq!(
        v["providers"][0],
        serde_json::json!({
            "id": "quad9",
            "name": "Quad9 (filtered, DNSSEC)",
            "homepage": "https://quad9.net/",
            "filtering": "malware",
            "dnssec": true,
            "ecs": false,
            "protocols": [
                {"protocol": "tls", "entries": [
                    {"name": "quad9-tls-1", "url": "tls://9.9.9.9",
                     "tls_server_name": "dns.quad9.net"}]},
                {"protocol": "https", "entries": [
                    {"name": "quad9-https-1", "url": "https://dns.quad9.net/dns-query",
                     "bootstrap": ["9.9.9.9", "149.112.112.112"]}]},
                {"protocol": "udp", "entries": [
                    {"name": "quad9-udp-1", "url": "udp://9.9.9.9"}]}
            ]
        }),
        "{v}"
    );
    // What a client parses is what the route wrote, to the last key.
    let parsed: crate::model::UpstreamPresets = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(parsed, fake_upstream_presets());
    assert_eq!(serde_json::to_value(&parsed).unwrap(), v);
    // The administrator's own API token reads it too; signed out, nobody does.
    assert_eq!(get(&app, url).await.0, StatusCode::OK);
    let anonymous = Request::get(url).body(Body::empty()).unwrap();
    assert_eq!(send(&app, anonymous).await.0, StatusCode::UNAUTHORIZED);
}

/// REQ: UPS-004, AGT-004 (ADR-281) — an API token with chosen permissions reads the suggested
/// upstreams with `config:read` and with no other permission.
#[tokio::test]
async fn ups_004_an_agent_reads_the_suggested_upstreams_with_config_read() {
    let (app, _) = app();
    let url = "/api/v1/presets/upstreams";
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    let (status, _, text) = text_get(&app, url, &reader).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("cloudflare-quad9-tls"), "{text}");
    for (i, scopes) in [
        &["analytics:read"][..],
        &["querylog:read", "analytics:read"],
        &["config:write:clients"],
    ]
    .into_iter()
    .enumerate()
    {
        let blind = agent_token(&app, &format!("blind-{i}"), scopes).await;
        let (status, _, text) = text_get(&app, url, &blind).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{scopes:?}: {text}");
        assert!(text.contains("config:read"), "{scopes:?}: {text}");
    }
}

/// REQ: UPS-004, API-002 (ADR-281) — the web UI saves a suggested set with `If-Match` on every call:
/// on `PUT /api/v1/upstreams/{name}` and `PUT /api/v1/upstream-groups/{name}` the version in the
/// header (quoted, weak or bare) reaches the backend as the version to expect, no header and `*` ask
/// for no check, a value that is not a version is refused before the backend is asked, and a
/// configuration that changed since is a 412 on both routes.
#[tokio::test]
async fn ups_004_if_match_reaches_the_backend_and_a_changed_configuration_is_a_412() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let put = |uri: &str, if_match: Option<&str>, body: &serde_json::Value| {
        let mut request = Request::put(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json");
        if let Some(version) = if_match {
            request = request.header("if-match", version);
        }
        request.body(Body::from(body.to_string())).unwrap()
    };
    let upstream = serde_json::json!({
        "url": "tls://1.1.1.1:853", "tls_server_name": "cloudflare-dns.com"
    });
    let group = serde_json::json!({"members": ["cloudflare"], "strategy": "fastest"});
    let routes = [
        (
            "/api/v1/upstreams/cloudflare",
            ManagedKind::Upstream,
            &upstream,
        ),
        (
            "/api/v1/upstream-groups/default",
            ManagedKind::UpstreamGroup,
            &group,
        ),
    ];
    for (uri, kind, body) in routes {
        for (header, want) in [
            (Some("\"7\""), Some(7)),
            (Some("W/\"8\""), Some(8)),
            (Some("9"), Some(9)),
            (Some("*"), None),
            (None, None),
        ] {
            let (status, _, v) = send(&app, put(uri, header, body)).await;
            assert_eq!(status, StatusCode::OK, "{uri} {header:?}: {v}");
            let seen = backend.writes().pop().unwrap();
            assert_eq!(
                (seen.kind, seen.expect, seen.dry_run, seen.body.as_ref()),
                (kind, want, false, Some(body)),
                "{uri} If-Match {header:?}"
            );
        }
        // Not a version: refused, and the backend is not asked.
        let asked = backend.writes().len();
        let (status, _, v) = send(&app, put(uri, Some("latest"), body)).await;
        assert!(
            status.is_client_error() && status != StatusCode::PRECONDITION_FAILED,
            "{uri}: {status} {v}"
        );
        assert_eq!(
            backend.writes().len(),
            asked,
            "{uri}: the backend was asked"
        );
    }
    // The configuration changed since the version the page read: 412, on both routes.
    backend
        .stale
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for (uri, _, body) in routes {
        let (status, _, v) = send(&app, put(uri, Some("\"5\""), body)).await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{uri}: {v}");
    }
}

#[test]
fn ops_004_outbound_proxy_url_and_diff_redaction() {
    assert_eq!(
        crate::redact_proxy_url("http://alice:s3cret@proxy.example:3128"),
        "http://***@proxy.example:3128"
    );
    assert_eq!(
        crate::redact_proxy_url("socks5://u:p@ss@[::1]:1080"),
        "socks5://***@[::1]:1080"
    );
    assert_eq!(
        crate::redact_proxy_url("http://proxy.example:3128"),
        "http://proxy.example:3128"
    );
    let mut ops = vec![
        serde_json::json!({ "op": "replace", "path": "/outbound/proxy", "value": "http://alice:s3cret@proxy.example:3128" }),
        serde_json::json!({ "op": "add", "path": "/outbound", "value": { "proxy": "socks5://bob:pw@127.0.0.1:1080" } }),
    ];
    crate::mask_outbound_diff(&mut ops);
    assert_eq!(ops[0]["value"], "http://***@proxy.example:3128");
    assert_eq!(ops[1]["value"]["proxy"], "socks5://***@127.0.0.1:1080");
}

// REQ: OBS-003, API-001 (ADR-229) — the route's documentation lists the 404 that its `client` text
// says, and the page says (`clientUnresolved`) what the 404 is made from.
#[tokio::test]
async fn obs_003_the_queries_route_documents_its_404() {
    let (app, _) = app();
    let (_, _, v) = get(&app, "/api/v1/openapi.json").await;
    let responses = &v["paths"]["/api/v1/queries"]["get"]["responses"];
    for code in ["200", "400", "404", "422", "503"] {
        assert!(responses.get(code).is_some(), "{code} in {responses}");
    }
    assert!(
        v["components"]["schemas"]["QueryPage"]["properties"]
            .get("clientUnresolved")
            .is_some(),
        "{}",
        v["components"]["schemas"]["QueryPage"]
    );
}

// REQ: CLU-008 — a standalone node says so (the binary fills in a cluster's view).
#[tokio::test]
async fn clu_008_cluster_view_on_a_standalone_node() {
    let (app, _) = app();
    let (status, _, v) = get(&app, "/api/v1/cluster").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["enabled"], false);
    assert_eq!(v["healthy"], true);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 0);
    let anonymous = Request::get("/api/v1/cluster").body(Body::empty()).unwrap();
    assert_eq!(send(&app, anonymous).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_001_openapi_is_served_and_documents_every_route() {
    let (app, _) = app();
    let (status, _, v) = get(&app, "/api/v1/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["openapi"], "3.1.0");
    let paths = v["paths"].as_object().unwrap();
    // 86 with OPS-010's /nodes/{id}/maintenance, OBS-024's /simulate and
    // /simulate-settings/default, and OBS-025's /clients/identities and /clients/{id}/identity;
    // 93 with CLU-013's /cluster/rollout-settings/default, /cluster/rollout, …/promote, …/abort,
    // /cluster/versions, /cluster/versions/{version}/pin, and /cluster/pin; 94 with OBS-033's
    // /annotations; 95 with OBS-027's /stats/slo/attribution; 96 with OBS-029's
    // /stats/heatmap; 98 with OBS-030's /stats/latency/heatmap and /exemplars; 99 with
    // OBS-032's /stats/flow.
    // 100 with OBS-028's /cluster/compare; 101 with OBS-031's /clients/{id}/rhythm; 102 with
    // OBS-034's /clients/{id}/timeline.
    // 105 with OBS-035's /auth/display, /displays and /displays/{id}.
    // 108 with FLT-017's /kubernetes/workloads, /kubernetes/status and /kubernetes/map/{key}.
    // 112 with CLU-014's /nodes/{id}/drill, /drills, /drills/{id} and /clients/affinity.
    // 113 with CLU-001's /cluster/nodes/{id}.
    // 114 with OBS-038's /anomaly-mutes/{name}; 116 with OPS-011's /system/support-package and
    // /system/support-package/{id}/map; 117 with T8.2's router routes; 118 with OPS-014's
    // /nodes/{id}/update; 120 with FLT-004's /lists/{name}/check and /lists/{name}/refresh.
    // 121 with OBS-045's /health/overview; 123 with DNS-001 (ADR-236)'s /system/interfaces and
    // /listen-interfaces/default.
    // 124 with API-002's /presets/lists; 125 with OPS-004 (ADR-240)'s /outbound-proxy/default;
    // 126 with API-014 (ADR-268)'s /settings/export; 127 with its /settings/import; 128 with
    // API-015's /reverse-dns/default; 129 with UPS-014's /nodes/{id}/failover-test; 130 with
    // AGT-004's /tokens/scopes (ADR-279); 131 with UPS-004's /presets/upstreams (ADR-281);
    // 147 with API-002's 16 cluster-shared configuration endpoints (dnssec, special, slo,
    // upstream_check, local, identify, alerts_settings, zones, access, agents, updates, probe,
    // drill, clients_settings, filter_settings, kubernetes_settings); 148 with OPS-005's
    // /settings/diff (ADR-287); 151 with OBS-010's /telemetry/sinks/{name},
    // /telemetry/sinks/{name}/test, and /system/sinks (T59.3, ADR-292); 152 with OBS-047's
    // /anomaly-settings/default (ADR-305); 153 with OBS-049's /analytics/anomalies/relearn;
    // 154 with OBS-050's /analytics/changes (ADR-320); 155 with OBS-051's
    // /analytics/breakdown (ADR-321); 156 with FLT-019's /services/{id}.
    assert_eq!(paths.len(), 156);
    for (path, ops) in paths {
        for (method, op) in ops.as_object().unwrap() {
            // AGT-001: every operation has a summary and a description for agents.
            assert!(
                op["summary"].as_str().is_some_and(|s| !s.is_empty()),
                "{method} {path} summary"
            );
            assert!(
                op["description"].as_str().is_some_and(|s| s.len() > 20),
                "{method} {path} description"
            );
        }
    }
}

/// REQ: FLT-006, CLU-002 (ADR-183) — a backend that doesn't override `identity_for_peer` answers a
/// peer's identity read with nothing (not with its own `identity`, which on a federating backend
/// asks every node): it cannot start a fan-out on a peer's behalf.
#[test]
fn clu_002_the_default_peer_identity_read_answers_nothing() {
    let fake = Fake::default();
    assert!(fake.identity_for_peer("192.168.1.20").is_err());
}

/// `spec/07` §1: the committed OpenAPI document must match the code. Regenerate with
/// `UPDATE_OPENAPI=1 cargo test -p telltale-api api_001_committed_openapi`.
#[test]
fn api_001_committed_openapi_matches_the_code() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    let doc = generated_openapi_document() + "\n";
    if std::env::var_os("UPDATE_OPENAPI").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &doc).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == doc,
        "docs/api/openapi.json is out of date: run UPDATE_OPENAPI=1 cargo test -p telltale-api api_001_committed_openapi"
    );
}

/// The committed document, as the file holds it.
fn committed_openapi() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    std::fs::read_to_string(path).unwrap()
}

/// REQ: API-001, NFR-001 (ADR-168, ADR-290) — `GET /api/v1/openapi.json` serves the committed file
/// byte for byte (the document is compiled in, compressed, from it, not generated while running).
/// This also proves that `build.rs` compressed the current file.
#[test]
fn api_001_the_served_openapi_is_the_committed_file() {
    let committed = committed_openapi();
    let doc = openapi_document().unwrap();
    assert_eq!(doc.as_ref().as_ref(), committed.trim_end().as_bytes());
    assert!(committed.ends_with("}\n"), "the file ends with one newline");
}

/// REQ: API-001, NFR-001 (ADR-290) — over HTTP the body is the committed file without its final
/// newline, with the same type as before and a known length (so the connection sends
/// `Content-Length`).
#[tokio::test]
async fn api_001_the_openapi_route_serves_the_committed_bytes() {
    use axum::body::HttpBody;
    let (app, _) = app();
    let req = Request::get("/api/v1/openapi.json")
        .body(Body::empty())
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    let committed = committed_openapi();
    let expected = committed.trim_end().as_bytes();
    assert_eq!(resp.body().size_hint().exact(), Some(expected.len() as u64));
    let body = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), expected);
}

/// REQ: API-001, NFR-001 (ADR-290) — requests that overlap all get the whole document.
#[tokio::test]
async fn api_001_overlapping_openapi_requests_all_succeed() {
    let (app, _) = app();
    let one = || async {
        let req = Request::get("/api/v1/openapi.json")
            .body(Body::empty())
            .unwrap();
        let resp = app.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 4 << 20)
            .await
            .unwrap();
        (status, body)
    };
    let (a, b, c) = tokio::join!(one(), one(), one());
    let committed = committed_openapi();
    for (status, body) in [a, b, c] {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), committed.trim_end().as_bytes());
    }
}

/// REQ: NFR-001 (ADR-290) — the embedded blob is a small fraction of the file and records the
/// file's length; a flipped byte is refused (the frame carries a checksum).
#[test]
fn api_001_the_embedded_openapi_is_small_and_records_its_size() {
    let raw = committed_openapi().len();
    assert!(
        OPENAPI_ZST.len() * 5 < raw,
        "the embedded blob is {} B for a {raw} B document: it should stay under 20 %",
        OPENAPI_ZST.len()
    );
    assert_eq!(
        zstd::zstd_safe::get_frame_content_size(OPENAPI_ZST).unwrap(),
        Some(raw as u64)
    );
    assert!(
        raw <= OPENAPI_MAX_BYTES,
        "the document outgrew the decoder's limit"
    );
    let mut flipped = OPENAPI_ZST.to_vec();
    let at = flipped.len() / 2;
    flipped[at] ^= 0x55;
    assert!(decode_openapi(&flipped).is_none());
}

/// REQ: NFR-001 (ADR-290) — a frame that cannot be decoded gives `None`, never a panic or a
/// partial document.
#[test]
fn api_001_a_bad_openapi_frame_decodes_to_nothing() {
    assert!(decode_openapi(b"").is_none());
    assert!(decode_openapi(b"this is not a zstd frame").is_none());
    // The header is fine; the data is cut short.
    assert!(decode_openapi(&OPENAPI_ZST[..OPENAPI_ZST.len() / 2]).is_none());
    // A frame that claims more than the limit is refused (this one is 5 MiB of zeros, a few bytes).
    let big = zstd::bulk::compress(&vec![0u8; OPENAPI_MAX_BYTES + (1 << 20)], 3).unwrap();
    assert!(decode_openapi(&big).is_none());
    // A frame that does not say how long its content is.
    // (an empty frame whose header leaves the size out: magic, flags, window, one empty last block)
    let streamed = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00, 0x01, 0x00, 0x00];
    assert_eq!(
        zstd::zstd_safe::get_frame_content_size(&streamed).unwrap(),
        None
    );
    assert!(decode_openapi(&streamed).is_none());
    // Text that is not UTF-8.
    let binary = zstd::bulk::compress(&[0xff, 0xfe, 0x00], 3).unwrap();
    assert!(decode_openapi(&binary).is_none());
}

/// REQ: API-001 (ADR-290) — the decoder drops trailing whitespace as `trim_end` did.
#[test]
fn api_001_the_decoded_openapi_drops_trailing_whitespace() {
    let frame = zstd::bulk::compress(b"{\"a\": 1}\n \t\r\n", 3).unwrap();
    let doc = decode_openapi(&frame).unwrap();
    assert_eq!(doc.as_ref(), b"{\"a\": 1}");
}

/// REQ: NFR-001 (ADR-290) — overlapping users share one copy; once the last one drops it, the
/// text is freed and the next request decodes again; a failed decode leaves nothing behind; a
/// poisoned lock does not stop the route.
#[test]
fn api_001_the_decoded_openapi_is_shared_and_freed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let slot = Mutex::new(Weak::new());
    let decodes = AtomicUsize::new(0);
    let decode = || {
        decodes.fetch_add(1, Ordering::SeqCst);
        Some(OpenapiDoc(b"{}".to_vec()))
    };
    let first = shared_openapi(&slot, decode).unwrap();
    let second = shared_openapi(&slot, decode).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(decodes.load(Ordering::SeqCst), 1);
    let weak = Arc::downgrade(&first);
    drop((first, second));
    assert_eq!(weak.strong_count(), 0, "nothing keeps the decoded text");
    let third = shared_openapi(&slot, decode).unwrap();
    assert_eq!(decodes.load(Ordering::SeqCst), 2);
    drop(third);

    let failing = Mutex::new(Weak::new());
    assert!(shared_openapi(&failing, || None).is_none());
    assert!(shared_openapi(&failing, decode).is_some());

    let poisoned = std::sync::Arc::new(Mutex::new(Weak::new()));
    let p2 = Arc::clone(&poisoned);
    let _ = std::thread::spawn(move || {
        let _held = p2.lock().unwrap();
        std::panic::resume_unwind(Box::new("poison the lock"));
    })
    .join();
    assert!(poisoned.is_poisoned());
    assert!(shared_openapi(&poisoned, decode).is_some());
}

/// REQ: API-001, NFR-001 (ADR-290) — when the document cannot be loaded the route answers 500
/// with a problem document, not an empty 200.
#[tokio::test]
async fn api_001_an_unusable_openapi_is_a_500_problem() {
    let resp = openapi_response(|| None).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/problem+json"
    );
}

/// API-003 over HTTP: setup, sign-in with cookie + CSRF, tokens, roles, sign-out.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one end-to-end story: sign in, CSRF, tokens, roles, sign out
async fn api_003_http_sign_in_csrf_tokens_and_roles() {
    let (app, _) = app();
    let json = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Unauthenticated: data is closed, status and the OpenAPI document are open.
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/stats/summary")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/auth/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (
            s,
            v["setupRequired"].as_bool(),
            v["authenticated"].as_bool()
        ),
        (StatusCode::OK, Some(false), Some(false))
    );
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/openapi.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // A viewer signs in: cookie + CSRF token.
    app.auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (s, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "ana", "password": "nope nope nope"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    assert!(h.get("set-cookie").is_none());
    let (s, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "ANA", "password": "another long password"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let set = h.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict") && !set.contains("Secure"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_owned();
    let csrf = v["csrfToken"].as_str().unwrap().to_owned();
    assert_eq!(v["user"]["role"], "viewer");

    let with_cookie = |method: &str, uri: &str, csrf: Option<&str>, body: serde_json::Value| {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", &cookie)
            .header("content-type", "application/json");
        if let Some(c) = csrf {
            b = b.header("x-csrf-token", c);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let (s, _, v) = send(
        &app,
        with_cookie(
            "GET",
            "/api/v1/stats/summary",
            None,
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(
        &app,
        with_cookie("GET", "/api/v1/auth/status", None, serde_json::json!(null)),
    )
    .await;
    assert_eq!(
        (v["user"]["username"].as_str(), v["csrfToken"].as_str()),
        (Some("ana"), Some(csrf.as_str()))
    );
    assert_eq!(s, StatusCode::OK);

    // Changes with the cookie need the CSRF header.
    let body = serde_json::json!({"name": "grafana"});
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", None, body.clone()),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf_rejected"))
    );
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", Some("wrong"), body.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", Some(&csrf), body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("tt_"));
    assert_eq!(v["info"]["scope"], "read");
    // A viewer can't mint a write token, and can't manage users.
    let (s, _, _) = send(
        &app,
        with_cookie(
            "POST",
            "/api/v1/tokens",
            Some(&csrf),
            serde_json::json!({"name": "x", "scope": "write"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, v) = send(
        &app,
        with_cookie("GET", "/api/v1/users", None, serde_json::json!(null)),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );

    // The new token works without cookies or CSRF.
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, v["via"].as_str(), v["role"].as_str()),
        (StatusCode::OK, Some("token"), Some("viewer"))
    );

    // Admin user management; the last admin is protected.
    let admin = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(&app, admin("GET", "/api/v1/users", serde_json::json!(null))).await;
    assert_eq!(
        (s, v["items"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(2))
    );
    // REQ: API-003 (T38.4, ADR-254) — changes to users come from the admin's signed-in session
    // (the token is refused: `api_003_user_management_requires_a_signed_in_session`).
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/users/1",
            serde_json::json!({"role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict"))
    );
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/users", serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}))).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict"))
    );
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "bob"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
        "bad body is problem+json"
    );
    // Disabling ana ends her session.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/users/2",
            serde_json::json!({"disabled": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        with_cookie(
            "GET",
            "/api/v1/stats/summary",
            None,
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Sign-out clears the cookie (an admin session this time).
    let (_, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "root", "password": "correct horse battery"}),
        ),
    )
    .await;
    let cookie = h
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = v["csrfToken"].as_str().unwrap().to_owned();
    let out = Request::post("/api/v1/auth/logout")
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .body(Body::empty())
        .unwrap();
    let (s, h, _) = send(&app, out).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        h.get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// API-005: the UI is served at `/` without sign-in, with a strict CSP; `/api` misses stay
/// problem+json. Passes with or without a built `ui/dist`.
#[tokio::test]
async fn api_005_ui_is_served_with_security_headers() {
    let (app, _) = app();
    let get = |uri: &str| {
        Request::get(uri)
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap()
    };
    let (s, h, _) = send(&app, get("/")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
        "{csp}"
    );
    // The router's web UI embeds the dashboard, so framing is limited by CSP to
    // that origin instead of X-Frame-Options: DENY.
    assert!(h.get("x-frame-options").is_none());
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors")
    );
    assert_eq!(h["cache-control"], "no-cache");
    let (s, h, v) = send(&app, get("/api/v1/nope")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    assert_eq!(h["content-type"], "application/problem+json");
    for bad in ["/assets/nope.js", "/assets/../Cargo.toml", "/index.html.gz"] {
        let (s, _, _) = send(&app, get(bad)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }
    let (s, _, _) = send(&app, Request::post("/").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
}

/// OBS-008: the live tail is Server-Sent Events with `query` and `dropped` events, signed in.
#[tokio::test]
async fn obs_008_live_tail_streams_server_sent_events() {
    let (app, _) = app();
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/queries/stream")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let req = Request::get("/api/v1/queries/stream?status=blocked")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    // Firefox needs a byte before it reports the stream open; the first event is that hello.
    assert!(text.starts_with(": connected\n\n"), "{text}");
    assert!(text.contains("event: query\n"), "{text}");
    assert!(text.contains("id: 1791072000000000\n"), "{text}");
    assert!(text.contains("\"name\":\"ads.example.com\""), "{text}");
    assert!(
        text.contains("event: dropped\ndata: {\"dropped\":7,\"reason\":\"rate\"}"),
        "{text}"
    );
    let (s, _, v) = get(&app, "/api/v1/queries/stream?rate=0").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
    let (s, _, v) = get(&app, "/api/v1/queries/stream?status=off").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable"))
    );
}

/// API-006, AGT-005: changes are audited with who, from where, why, and what changed (this test
/// makes its user changes from a signed-in session; the token and agent actor formats are asserted
/// in other tests); the chain verifies; only admins read it.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: changes, reading, verifying, paging, access
async fn api_006_changes_are_audited_and_the_chain_verifies() {
    let (app, _) = app();
    // REQ: API-003 (T38.4, ADR-254) — user changes come from the admin's signed-in session.
    let mut create = app.signed_in("POST", "/api/v1/users", serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}));
    create
        .headers_mut()
        .insert("x-telltale-reason", "new family member".parse().unwrap());
    let (s, _, v) = send(&app, create).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{id}"),
            serde_json::json!({"role": "operator", "password": "a different password"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "ci", "scope": "read"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let token_id = v["info"]["id"].as_str().unwrap().to_owned();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "DELETE",
            &format!("/api/v1/tokens/{token_id}"),
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let (s, _, v) = get(&app, "/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["token.revoke", "token.create", "user.update", "user.create"]
    );
    let create = &items[3];
    assert_eq!(create["actor"], "root");
    assert_eq!(
        (create["actorKind"].as_str(), create["target"].as_str()),
        (Some("session"), Some("ana"))
    );
    assert_eq!(create["reason"], "new family member");
    assert_eq!(create["detail"]["role"], "viewer");
    let update = &items[2]["detail"];
    assert_eq!(
        update["role"],
        serde_json::json!({"from": "viewer", "to": "operator"})
    );
    assert_eq!(update["password"], "changed", "never the password itself");
    assert!(!v.to_string().contains("a different password"));
    assert_eq!(items[1]["detail"]["name"], "ci");

    let (s, _, v) = get(&app, "/api/v1/audit/verify").await;
    assert_eq!(
        (s, v["ok"].as_bool(), v["entries"].as_u64()),
        (StatusCode::OK, Some(true), Some(4))
    );
    assert_eq!(v["headHash"], items[0]["hash"]);

    let (_, _, v) = get(&app, "/api/v1/audit?action=user.&limit=1").await;
    assert_eq!(v["items"][0]["action"], "user.update");
    let cursor = v["nextCursor"].as_str().unwrap().to_owned();
    let (_, _, v) = get(
        &app,
        &format!("/api/v1/audit?action=user.&limit=1&cursor={cursor}"),
    )
    .await;
    assert_eq!(v["items"][0]["action"], "user.create");

    // A viewer can't read the audit log.
    app.auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (_, h, v) = send(
        &app,
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"username": "vic", "password": "a viewer password"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    let cookie = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(v["csrfToken"].is_string());
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/audit")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // ... and the sign-in itself was recorded.
    let (_, _, v) = get(&app, "/api/v1/audit?action=auth.login").await;
    assert_eq!(v["items"][0]["actor"], "vic");
}

/// API-003: behind a trusted proxy, lockouts and audit entries use the forwarded client
/// address, so one client's failures don't lock everyone out through the proxy.
#[tokio::test]
async fn api_003_trusted_proxy_forwards_the_client_address() {
    let state = Arc::new(telltale_store::state::State::in_memory().unwrap());
    let settings = auth::Settings {
        // Test requests carry no peer address, which reads as 0.0.0.0: make that the proxy.
        trusted_proxies: vec![
            ("0.0.0.0".parse().unwrap(), 32),
            ("10.0.0.0".parse().unwrap(), 8),
        ],
        ..auth::Settings::default()
    };
    let a = Arc::new(auth::Auth::new(state, settings));
    a.create_user(
        "ana",
        "correct horse battery",
        auth::Role::Viewer,
        false,
        NOW,
    )
    .unwrap();
    let router = router(Arc::new(Fake::default()) as Shared, Arc::clone(&a));
    let login = |xff: &str, pw: &str| {
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .header("x-forwarded-for", xff)
            .body(Body::from(
                serde_json::json!({"username": "nobody", "password": pw}).to_string(),
            ))
            .unwrap()
    };
    // Six failures from 192.168.1.66 (forged left-hand entry ignored; 10.x is another proxy).
    for _ in 0..6 {
        let r = router
            .clone()
            .oneshot(login("6.6.6.6, 192.168.1.66, 10.1.2.3", "wrong password!"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = router
        .clone()
        .oneshot(login("192.168.1.66", "wrong password!"))
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "that client is locked"
    );
    // Another client through the same proxy is not.
    let ok = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "192.168.1.20")
        .body(Body::from(
            serde_json::json!({"username": "ana", "password": "correct horse battery"}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(ok).await.unwrap().status(),
        StatusCode::OK
    );
    let lock = a
        .state()
        .audit_page(None, 10, Some("auth.lockout"), None)
        .unwrap();
    assert!(lock.iter().any(|e| e.target == "192.168.1.66"), "{lock:?}");
    let login = a
        .state()
        .audit_page(None, 10, Some("auth.login"), None)
        .unwrap();
    assert_eq!(login[0].remote.as_deref(), Some("192.168.1.20"));
}

// REQ: AGT-009 — a pre-save list check shows the fetched sample lines to operators; an
// agent learns how many lines were unusable and why, not what they said.
#[tokio::test]
async fn agt_009_list_check_samples_are_for_operators() {
    let (app, _) = app();
    let call = |bearer: &str| {
        Request::post("/api/v1/checks/list")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "checking a list")
            .body(Body::from(r#"{"url":"http://127.0.0.1:9/x"}"#))
            .unwrap()
    };
    let (s, _, v) = send(&app, call(&app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["warnings"][1].as_str().unwrap().contains("hunter2"),
        "{v}"
    );
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"lists","kind":"agent","scopes":["config:write:lists"]}"#,
        ))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, call(&agent)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v["warnings"].to_string();
    assert!(
        !text.contains("hunter2") && text.contains("2 line(s)") && text.contains("not a rule"),
        "{v}"
    );
}

/// A user of `role` and an API token of theirs (`read` for a viewer, `write` for an operator).
fn user_token(app: &TestApp, name: &str, role: auth::Role) -> String {
    let u = app
        .auth
        .create_user(name, "a long enough password", role, false, NOW)
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let scope = if role == auth::Role::Viewer {
        "read"
    } else {
        "write"
    };
    app.auth
        .state()
        .create_token(
            &id,
            u.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            scope,
            None,
            NOW,
        )
        .unwrap();
    format!("tt_{id}_{secret}")
}

// REQ: FLT-019, API-002, AGT-004 — who may change a blocked service: an operator, and an agent
// with `config:write:lists`; not a viewer, not an agent without it, and no token restricted to a
// group.
#[tokio::test]
async fn flt_019_who_may_change_a_blocked_service() {
    let (app, fake) = app();
    let operator = user_token(&app, "olga", auth::Role::Operator);
    let viewer = user_token(&app, "vic", auth::Role::Viewer);
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    let lister = agent_token(&app, "lister", &["config:write:lists"]).await;
    // It has the scope: only its group can refuse it.
    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": ["config:read", "config:write:clients", "config:write:lists"]});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let kids = v["token"].as_str().unwrap().to_owned();
    let call = |method: &str, bearer: &str| {
        Request::builder()
            .method(method)
            .uri("/api/v1/services/games")
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "test")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"rules":["a.example"]}"#))
            .unwrap()
    };
    let writes = || {
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("managed Service games"))
            .count()
    };
    for method in ["PUT", "DELETE"] {
        for token in [&viewer, &reader, &kids] {
            let (s, _, v) = send(&app, call(method, token)).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{method}: {v}");
        }
        let (_, _, v) = send(&app, call(method, &kids)).await;
        assert!(
            v.to_string().contains("restricted to group"),
            "{method}: {v}"
        );
        assert_eq!(writes(), if method == "PUT" { 0 } else { 2 });
        for token in [&operator, &lister] {
            // The fake backend records the write and answers 503.
            let (s, _, v) = send(&app, call(method, token)).await;
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{method}: {v}");
        }
    }
    assert_eq!(writes(), 4);
}

// REQ: FLT-004, API-002, AGT-004, AGT-009 (ADR-206) — Check now and Refresh now of a configured list
// over HTTP: an operator's, audited, with who asked; an unknown list is 404; the per-list limit's
// 429 keeps its Retry-After; a viewer and an agent without `config:write:lists` get 403; an agent
// with it gets how many lines couldn't be used and why, not their text, and for a check no reason
// why the download failed.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: operator, viewer, admin, the limit, agents, MCP
async fn flt_004_check_now_and_refresh_now_over_http() {
    let (app, fake) = app();
    let operator = user_token(&app, "olga", auth::Role::Operator);
    let viewer = user_token(&app, "vic", auth::Role::Viewer);
    let call = |bearer: &str, uri: &str| {
        Request::post(uri.to_owned())
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "the list shows failed")
            .body(Body::empty())
            .unwrap()
    };
    for op in ["check", "refresh"] {
        let uri = format!("/api/v1/lists/ads/{op}");
        let (s, _, v) = send(&app, call(&operator, &uri)).await;
        assert_eq!(s, StatusCode::OK, "{op}: {v}");
        assert_eq!(
            (v["op"].as_str(), v["node"].as_str()),
            (Some(op), Some("test"))
        );
        assert!(
            v["warnings"].to_string().contains("hunter2"),
            "an operator sees the lines: {v}"
        );
        assert!(
            v["error"].as_str().unwrap().contains("connection refused"),
            "{v}"
        );
        let audit = app
            .auth
            .state()
            .audit_page(None, 10, Some(&format!("list.{op}")), None)
            .unwrap();
        assert_eq!(audit.len(), 1, "{op}: {audit:?}");
        assert_eq!(audit[0].target, "ads");
        assert_eq!(audit[0].reason.as_deref(), Some("the list shows failed"));
        let (s, _, _) = send(&app, call(&viewer, &uri)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{op}: a viewer can't");
    }
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "list_now ads refresh=true by=token:tests (owner: olga) admin=false"),
        "{:?}",
        fake.seen.lock().unwrap()
    );
    // An administrator's token: the node is told (ADR-180: a local file's lines and errors).
    let (s, _, _) = send(&app, call(&app.bearer, "/api/v1/lists/ads/check")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("list_now ads refresh=false") && l.ends_with("admin=true")),
        "{:?}",
        fake.seen.lock().unwrap()
    );
    let (s, _, v) = send(&app, call(&operator, "/api/v1/lists/missing/check")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "{v}"
    );
    let (s, h, v) = send(&app, call(&operator, "/api/v1/lists/busy/refresh")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "{v}"
    );
    assert_eq!(h["retry-after"], "7");

    // Agents: `config:write:lists`, as the pre-save check of a list.
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    let (s, _, v) = send(&app, call(&reader, "/api/v1/lists/ads/check")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let lister = agent_token(&app, "lister", &["config:write:lists"]).await;
    let (s, _, v) = send(&app, call(&lister, "/api/v1/lists/ads/check")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        !text.contains("hunter2") && text.contains("1 line(s)") && text.contains("not a rule"),
        "counts and why, not the lines: {v}"
    );
    assert!(
        !text.contains("connection refused")
            && v["error"].as_str().unwrap().contains("unreachable"),
        "{v}"
    );
    // Refresh now is an operator's button: an agent token is refused, whatever it holds.
    let all = agent_token(&app, "all-scopes", &["config:write:*", "ops:cache"]).await;
    let refreshes = || {
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("list_now ads refresh=true"))
            .count()
    };
    let before = refreshes();
    for token in [&lister, &all] {
        let (s, _, v) = send(&app, call(token, "/api/v1/lists/ads/refresh")).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("forbidden")),
            "{v}"
        );
    }
    assert_eq!(refreshes(), before, "the node wasn't asked");
    // The audit log keeps why the download failed.
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("list.check"), None)
        .unwrap();
    assert!(audit[0].detail.contains("connection refused"), "{audit:?}");

    // The MCP tool: the agent's call reaches the same route.
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {lister}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "check_configured_list", "arguments": {"name": "ads", "reason": "it shows failed"}}})
            .to_string(),
        ))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        text.contains("unreachable") && !text.contains("hunter2"),
        "{v}"
    );
}

// REQ: OPS-010, AGT-004 — maintenance requests over HTTP: a day at most and a reason required
// (422 each), agents (`ops:maintenance`) at most two hours, with the cap in the hint.
#[tokio::test]
async fn ops_010_maintenance_requests_over_http() {
    let (app, _) = app();
    let post = |token: &str, body: &str| {
        Request::post("/api/v1/nodes/local/maintenance")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "SD card swap")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"forSecs":86401,"reason":"x"}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("maintenance_too_long")
        ),
        "{v}"
    );
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"forSecs":600}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("maintenance_invalid")
        ),
        "{v}"
    );
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"maint","kind":"agent","scopes":["ops:maintenance"]}"#,
        ))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(&agent, r#"{"forSecs":10800,"reason":"kernel upgrade"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("2 hours"), "{v}");
    // Within the cap the request reaches the backend (this test backend has no maintenance).
    let (s, _, v) = send(
        &app,
        post(&agent, r#"{"forSecs":3600,"reason":"kernel upgrade"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: OPS-014 (ADR-182) — a refused update request is audited too (`node.update.refused`, with
// the node's problem code and the node asked); a dry run isn't audited.
#[tokio::test]
async fn ops_014_a_refused_update_request_is_audited() {
    let (app, _) = app();
    let post = |path: &str| {
        Request::post(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "release day")
            .body(Body::from(r#"{"to":"0.8.0"}"#))
            .unwrap()
    };
    let (s, _, v) = send(&app, post("/api/v1/nodes/pod/update")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, _, _) = send(&app, post("/api/v1/nodes/dns-02/update?dryRun=true")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, v) = get(&app, "/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    let refused: Vec<&serde_json::Value> = items
        .iter()
        .filter(|e| e["action"] == "node.update.refused")
        .collect();
    assert_eq!(refused.len(), 1, "{v}");
    assert!(
        refused[0].to_string().contains("update_unsupported"),
        "{}",
        refused[0]
    );
    assert!(
        !items.iter().any(|e| e["action"] == "node.update.request"),
        "a dry run isn't audited: {v}"
    );
}

// REQ: OPS-014, AGT-002 (ADR-182) — `?dryRun=true` asks the node to make its checks only: the
// call is a dry run, never a request.
#[tokio::test]
async fn ops_014_a_dry_run_reaches_the_node_as_one() {
    let (app, fake) = app();
    let (s, _, v) = send(
        &app,
        Request::post("/api/v1/nodes/dns-02/update?dryRun=true")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"to":"0.8.0"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("would_request")),
        "{v}"
    );
    {
        let seen = fake.seen.lock().unwrap();
        assert!(
            seen.iter().any(|l| l == "dry-run dns-02 to=0.8.0")
                && !seen.iter().any(|l| l.starts_with("update ")),
            "a dry run reaches the node as one, never as a request: {seen:?}"
        );
    }
}

// REQ: OPS-014, AGT-004 — update requests over HTTP: the version is checked (422), the request
// reaches the node's backend with the actor, a pod says it's upgraded by its image (409), the
// read is for any agent with `analytics:read`, and the request only for `cluster:upgrade`.
#[tokio::test]
async fn ops_014_update_requests_over_http() {
    let (app, fake) = app();
    let post = |token: &str, node: &str, body: &str| {
        Request::post(format!("/api/v1/nodes/{node}/update"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "release day")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let get = |token: &str| {
        Request::get("/api/v1/nodes/dns-02/update")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, post(&app.bearer, "dns-02", r#"{"to":"0.8"}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("update_invalid")),
        "{v}"
    );
    let (s, _, v) = send(
        &app,
        post(&app.bearer, "dns-02", r#"{"to":"0.8.0","force":true}"#),
    )
    .await;
    assert!(s.is_client_error(), "unknown fields are refused: {s} {v}");
    let (s, _, v) = send(
        &app,
        post(&app.bearer, "dns-02", r#"{"to":"0.8.0-edge.393"}"#),
    )
    .await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("requested")),
        "{v}"
    );
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("update dns-02 to=0.8.0-edge.393 by=")),
        "{:?}",
        fake.seen.lock().unwrap()
    );
    let (s, _, v) = send(&app, post(&app.bearer, "pod", r#"{"to":"0.8.0"}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("update_unsupported")),
        "{v}"
    );
    let token = |scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"up-{}","kind":"agent","scopes":[{scopes}]}}"#,
                scopes.len()
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token(r#""analytics:read""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let reader = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, token(r#""analytics:read","cluster:upgrade""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let upgrader = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, get(&reader)).await;
    assert_eq!(
        (s, v["version"].as_str()),
        (StatusCode::OK, Some("0.7.0")),
        "{v}"
    );
    let (s, _, v) = send(&app, post(&reader, "dns-02", r#"{"to":"0.8.0"}"#)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, post(&upgrader, "dns-02", r#"{"to":"0.8.0"}"#)).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("requested")),
        "{v}"
    );
}

// REQ: OBS-024, AGT-004 — simulations over HTTP: `simulate` needs a dry run; agents need
// `querylog:read` (and `config:read` for a whole configuration), never a group restriction;
// `POST /simulate` needs no reason header (it changes nothing).
#[tokio::test]
async fn obs_024_simulation_requests_over_http() {
    let (app, _) = app();
    let put = |token: &str, query: &str| {
        Request::put(format!("/api/v1/rules/r1{query}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "trying it")
            .body(Body::from(r#"{"action":"block","domain":"x.example"}"#))
            .unwrap()
    };
    let sim = |token: &str| {
        Request::post("/api/v1/simulate")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"config":{},"window":"24h"}"#))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(&app, put(&app.bearer, "?simulate=24h")).await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
        "{v}"
    );
    let (s, _, v) = send(&app, put(&app.bearer, "?dryRun=true&simulateUntil=-1h")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // With a dry run the request reaches the backend (this one makes no changes: 503).
    let (s, _, v) = send(&app, put(&app.bearer, "?dryRun=true&simulate=24h")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, sim(&app.bearer)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");

    let token = |scopes: &str, group: Option<&str>| {
        let body = serde_json::json!({"name": format!("t-{scopes}-{group:?}"), "kind": "agent",
            "scopes": scopes.split(',').collect::<Vec<_>>(), "group": group});
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let agent = |scopes: &'static str, group: Option<&'static str>| {
        let req = token(scopes, group);
        let app = &app;
        async move {
            let (s, _, v) = send(app, req).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["token"].as_str().unwrap().to_owned()
        }
    };
    let writer = agent("config:write:rules", None).await;
    let (s, _, v) = send(&app, put(&writer, "?dryRun=true&simulate=24h")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("querylog:read"),
        "{v}"
    );
    // `auto` (what plan tools send) is skipped for it, not refused.
    let (s, _, v) = send(&app, put(&writer, "?dryRun=true&simulate=auto")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let reader = agent("querylog:read", None).await;
    let (s, _, v) = send(&app, sim(&reader)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("config:read"), "{v}");
    let both = agent("querylog:read,config:read", None).await;
    let (s, _, v) = send(&app, sim(&both)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "no reason needed: {v}");
}

// REQ: OBS-025 — the identity routes answer (this backend identifies nothing).
#[tokio::test]
async fn obs_025_identity_routes() {
    let (app, _) = app();
    let get = |path: &str| {
        Request::get(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, get("/api/v1/clients/identities")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"], serde_json::json!([]));
    let (s, _, v) = send(&app, get("/api/v1/clients/192.168.1.20/identity")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: OBS-024 — `simulate` and `simulateUntil` as the backend takes them.
#[test]
fn obs_024_simulate_parameters() {
    use crate::config_api::{WriteOpts, simulate_opts};
    let opts = |dry_run: bool, simulate: Option<&str>, until: Option<&str>| WriteOpts {
        dry_run,
        simulate: simulate.map(str::to_owned),
        simulate_until: until.map(str::to_owned),
    };
    assert_eq!(simulate_opts(&opts(true, None, None), NOW).unwrap(), None);
    assert_eq!(
        simulate_opts(&opts(false, Some("auto"), None), NOW).unwrap(),
        None
    );
    assert!(simulate_opts(&opts(false, Some("24h"), None), NOW).is_err());
    let s = simulate_opts(&opts(true, Some("true"), None), NOW)
        .unwrap()
        .unwrap();
    assert_eq!((s.window, s.auto, s.until_s), (None, false, None));
    let s = simulate_opts(&opts(true, Some("auto"), None), NOW)
        .unwrap()
        .unwrap();
    assert!(s.auto);
    let s = simulate_opts(&opts(true, Some("7d"), Some("-1h")), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(
        (s.window.as_deref(), s.until_s),
        (Some("7d"), Some(NOW - 3600))
    );
    assert!(simulate_opts(&opts(true, Some("24h"), Some("soon")), NOW).is_err());
}

// REQ: OBS-024 (T13.1) — issue #69: an end of `now` (or an empty one) is no end at all, so the
// backend's default applies: the end of the request's own second. Read as the whole second
// `now`, it ended at the start of that second and left out what had just been logged. Any other
// end stays exactly what it says.
#[test]
fn obs_024_until_now_is_the_default() {
    use crate::config_api::{WriteOpts, simulate_opts};
    let until_of = |until: Option<&str>| {
        simulate_opts(
            &WriteOpts {
                dry_run: true,
                simulate: Some("24h".to_owned()),
                simulate_until: until.map(str::to_owned),
            },
            NOW,
        )
        .unwrap()
        .unwrap()
        .until_s
    };
    for given in [None, Some("now"), Some(" now "), Some("")] {
        assert_eq!(until_of(given), None, "{given:?}");
    }
    assert_eq!(until_of(Some("-1h")), Some(NOW - 3600));
    let at = "2026-10-03T12:00:00Z";
    assert_eq!(
        until_of(Some(at)),
        Some(crate::time::parse_time(at, NOW).unwrap())
    );
}

// REQ: AGT-005 — a change made through MCP is audited with the agent's address: the REST
// call behind the tool runs in-process and has no peer address of its own.
#[tokio::test]
async fn agt_005_mcp_changes_keep_the_client_address() {
    let (app, _) = app();
    let mut req = Request::post("/mcp")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "flush_cache", "arguments": {"reason": "stale answers"}}})
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [192, 168, 1, 77],
            40_000,
        ))));
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["isError"], false, "{v}");
    let flush = app
        .auth
        .state()
        .audit_page(None, 10, Some("cache.flush"), None)
        .unwrap();
    assert_eq!(flush.len(), 1, "{flush:?}");
    assert_eq!(flush[0].remote.as_deref(), Some("192.168.1.77"));
    assert_eq!(flush[0].reason.as_deref(), Some("stale answers"));
}

// REQ: AGT-009 (review 06-04) — an agent's rate limit counts tool calls: the REST read behind
// `get_overview` doesn't take a second request from the bucket.
#[tokio::test]
async fn agt_009_a_tool_call_costs_one_request() {
    let (app, _) = app();
    let (s, _, v) = send(
        &app,
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": "slow", "kind": "agent",
                    "scopes": ["analytics:read"], "ratePerMinute": 2})
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let overview = || {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "get_overview", "arguments": {}}})
                .to_string(),
            ))
            .unwrap()
    };
    for n in 1..=2 {
        let (s, _, v) = send(&app, overview()).await;
        assert_eq!(s, StatusCode::OK, "call {n}: {v}");
        assert_eq!(v["result"]["isError"], false, "call {n}: {v}");
    }
    let (s, _, v) = send(&app, overview()).await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "the third in a minute: {v}"
    );
}

// REQ: AGT-009 — a JSON-RPC batch is bounded: every message in it runs in turn.
#[tokio::test]
async fn agt_009_mcp_batches_are_bounded() {
    let (app, _) = app();
    let rpc = |n: usize| {
        let msgs: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        Request::post("/mcp")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::Value::Array(msgs).to_string()))
            .unwrap()
    };
    // 16 is `mcp::MAX_BATCH` (spelled out so the test also runs against older code).
    let (s, _, v) = send(&app, rpc(16)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v.as_array().map(Vec::len), Some(16));
    let (s, _, v) = send(&app, rpc(17)).await;
    assert_eq!(
        (s, v["error"]["code"].as_i64()),
        (StatusCode::BAD_REQUEST, Some(-32600)),
        "{v}"
    );
}

// REQ: AGT-009 (review 06-07) — every message in a batch counts against an agent's rate, so a
// batch can't multiply it.
#[tokio::test]
async fn agt_009_a_batch_counts_each_message() {
    let (app, _) = app();
    let token = |name: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": name, "kind": "agent",
                    "scopes": ["analytics:read"], "ratePerMinute": 3})
                .to_string(),
            ))
            .unwrap()
    };
    let batch = |agent: &str, n: usize| {
        let msgs: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::Value::Array(msgs).to_string()))
            .unwrap()
    };
    let (_, _, v) = send(&app, token("three")).await;
    let three = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, batch(&three, 3)).await;
    assert_eq!(s, StatusCode::OK, "three messages fit a rate of 3: {v}");
    let (_, _, v) = send(&app, token("four")).await;
    let four = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, batch(&four, 4)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "four don't: {v}");
}

// REQ: AGT-007 (review 06-09) — a plan holds the write and its reason: the operators who decide
// on plans see every one, a viewer only their own.
#[tokio::test]
async fn agt_007_viewers_see_only_their_own_plans() {
    let (app, _) = app();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.auth.plans().add(crate::plans::Plan {
        id: "p1".into(),
        tool: "plan_block_domain".into(),
        summary: "block ads.example".into(),
        method: "PUT".into(),
        path: "/api/v1/rules/x".into(),
        body: None,
        preview: serde_json::json!({}),
        config_version: 1,
        reason: "too many ads".into(),
        requested_by: "agent:helper (owner: admin)".into(),
        owner: "token:someone-else".into(),
        created_unix_seconds: now,
        expires_unix_seconds: now + 600,
        state: "pending".into(),
        needs_approval: true,
        decided_by: None,
        result: None,
    });
    let (s, _, v) = get(&app, "/api/v1/plans").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["items"].as_array().map(Vec::len),
        Some(1),
        "an admin sees it"
    );
    app.auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (_, h, _) = send(
        &app,
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"username": "vic", "password": "a viewer password"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    let cookie = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/plans")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["items"].as_array().map(Vec::len),
        Some(0),
        "a viewer doesn't: {v}"
    );
}

// REQ: API-003 (ADR-029, review 06-05) — `X-Forwarded-Proto: https` counts only from a trusted
// proxy or loopback: a client on plain HTTP can't claim HTTPS to use HTTP Basic.
#[tokio::test]
async fn api_003_forwarded_proto_counts_only_from_trusted_peers() {
    let (app, _) = app();
    app.auth
        .create_user(
            "prom",
            "correct horse battery",
            auth::Role::Viewer,
            true,
            NOW,
        )
        .unwrap();
    let from = |peer: [u8; 4]| {
        let mut req = Request::get("/api/v1/stats/summary")
            .header(
                "authorization",
                "Basic cHJvbTpjb3JyZWN0IGhvcnNlIGJhdHRlcnk=",
            )
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                peer, 40_000,
            ))));
        req
    };
    let (s, _, v) = send(&app, from([192, 168, 1, 50])).await;
    assert_ne!(
        s,
        StatusCode::OK,
        "a LAN client's own header doesn't count: {v}"
    );
    let (s, _, v) = send(&app, from([127, 0, 0, 1])).await;
    assert_eq!(s, StatusCode::OK, "a TLS terminator on this host: {v}");
    // REQ: API-003 (ADR-149) — the listener's own TLS counts from anywhere, with no header.
    let mut req = from([192, 168, 1, 50]);
    req.headers_mut().remove("x-forwarded-proto");
    req.extensions_mut().insert(auth::routes::TlsConnection);
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "over the API listener's TLS: {v}");
}

// REQ: API-003, API-006 (review 06-06) — an admin lists another user's API tokens and revokes
// one without touching the user; the revocation is audited with the owner.
#[tokio::test]
async fn api_003_admins_revoke_other_users_tokens() {
    let (app, _) = app();
    let ana = app
        .auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Operator,
            false,
            NOW,
        )
        .unwrap();
    app.auth
        .state()
        .create_token("tk1", ana.id, "laptop script", b"hash", "write", None, NOW)
        .unwrap();
    let (s, _, v) = get(&app, &format!("/api/v1/users/{}/tokens", ana.id)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["id"], "tk1", "{v}");
    let delete = |path: String| {
        Request::delete(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let path = format!("/api/v1/users/{}/tokens/tk1", ana.id);
    let (s, _, v) = send(&app, delete(path.clone())).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (_, _, v) = get(&app, &format!("/api/v1/users/{}/tokens", ana.id)).await;
    assert_eq!(v["items"].as_array().map(Vec::len), Some(0), "{v}");
    let (s, _, _) = send(&app, delete(path)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "already gone");
    let revoked = app
        .auth
        .state()
        .audit_page(None, 10, Some("token.revoke"), None)
        .unwrap();
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert!(
        revoked[0].detail.contains("\"owner\":\"ana\""),
        "{revoked:?}"
    );
    assert!(
        app.auth
            .state()
            .user(ana.id)
            .unwrap()
            .is_some_and(|u| !u.disabled)
    );
}

// REQ: OBS-033, AGT-004, AGT-005 — notes over HTTP: 201 with the line as written; 422
// `annotation_text` past 200 characters and `annotation_time` ahead of now; PUT and DELETE 405;
// an agent token needs `ops:annotate` (403 without), and its note and audit entry name its
// owner; a viewer reads but can't write; the read pages with `truncated` and `nextBefore`.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: write, refuse, scope, audit, read
async fn obs_033_notes_over_http() {
    let (app, fake) = app();
    let post = |token: &str, body: serde_json::Value| {
        Request::post("/api/v1/annotations")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "recording why")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(
        &app,
        post(&app.bearer, serde_json::json!({"text": " moved the AP "})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["kind"].as_str(), v["text"].as_str(), v["actor"].as_str()),
        (
            Some("note"),
            Some("moved the AP"),
            Some("token:tests (owner: root)")
        )
    );
    assert_eq!(v["tUnixMs"], NOW * 1000);
    let (s, _, v) = send(
        &app,
        post(&app.bearer, serde_json::json!({"text": "x".repeat(201)})),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("annotation_text")),
        "{v}"
    );
    let (s, _, v) = send(
        &app,
        post(
            &app.bearer,
            serde_json::json!({"text": "later", "time": "2026-10-04T01:00:00Z"}),
        ),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("annotation_time")),
        "{v}"
    );
    for m in ["PUT", "DELETE"] {
        let req = Request::builder()
            .method(m)
            .uri("/api/v1/annotations")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, code(&v).as_deref()),
            (StatusCode::METHOD_NOT_ALLOWED, Some("method_not_allowed")),
            "{m}: {v}"
        );
    }
    // Agents: the scope, and their owner in the note and the audit log.
    let token = |name: &str, scopes: &[&str]| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": name, "kind": "agent", "scopes": scopes}).to_string(),
            ))
            .unwrap()
    };
    let (s, _, v) = send(&app, token("reader", &["analytics:read"])).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let reader = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(&reader, serde_json::json!({"text": "not allowed"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, token("noter", &["ops:annotate"])).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let noter = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(
            &noter,
            serde_json::json!({"text": "ISP outage", "time": "-2h"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["actor"], "agent:noter (owner: root)");
    assert_eq!(v["tUnixMs"], (NOW - 7200) * 1000);
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("annotation.note"), None)
        .unwrap();
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert!(
        audit.iter().any(|a| a.actor == "agent:noter (owner: root)"),
        "{audit:?}"
    );
    assert_eq!(
        fake.notes.lock().unwrap().len(),
        2,
        "refused notes never reach the backend"
    );
    // The read: newest first, one more than asked says there are more.
    let (s, _, v) = get(&app, "/api/v1/annotations?limit=1").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["text"], "moved the AP");
    assert_eq!(v["truncated"], true);
    let before = v["nextBefore"].as_str().unwrap().to_owned();
    let (_, _, v) = get(
        &app,
        &format!("/api/v1/annotations?limit=1&before={before}"),
    )
    .await;
    assert_eq!(v["items"][0]["text"], "ISP outage");
    assert_eq!(v["truncated"], false);
    let (s, _, v) = get(&app, "/api/v1/annotations?kinds=reboot").await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
}

// REQ: API-003 (T10.7, ADR-142) — account changes need a signed-in session: an API token
// (even an admin's) can't create or revoke tokens, change the password, or touch two-factor
// sign-in. A wrong current password counts toward the sign-in lockout.
#[tokio::test]
async fn api_003_account_changes_need_a_signed_in_session() {
    let (app, _) = app();
    let bearer = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let null = serde_json::Value::Null;
    for (method, uri, body) in [
        (
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "more"}),
        ),
        ("DELETE", "/api/v1/tokens/whatever", null.clone()),
        (
            "POST",
            "/api/v1/displays",
            serde_json::json!({"name": "hall"}),
        ),
        (
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "correct horse battery",
                "newPassword": "a brand new password"}),
        ),
        ("POST", "/api/v1/auth/totp/setup", null.clone()),
        (
            "POST",
            "/api/v1/auth/totp/enable",
            serde_json::json!({"code": "123456"}),
        ),
        (
            "POST",
            "/api/v1/auth/totp/disable",
            serde_json::json!({"password": "correct horse battery"}),
        ),
    ] {
        let (s, _, v) = send(&app, bearer(method, uri, body)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
        assert!(
            v["detail"].as_str().unwrap().contains("signed-in session"),
            "{method} {uri}: {v}"
        );
    }
    // The signed-in session can.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "more"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // Guessing the current password through a session locks the account like sign-in does.
    let wrong = serde_json::json!({"currentPassword": "not the password",
        "newPassword": "a brand new password"});
    for n in 1..=5 {
        let (s, _, v) = send(
            &app,
            app.signed_in("POST", "/api/v1/auth/password", wrong.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {n}: {v}");
    }
    let (s, _, _) = send(&app, app.signed_in("POST", "/api/v1/auth/password", wrong)).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the sixth is counted and locks"
    );
    let right = serde_json::json!({"currentPassword": "correct horse battery",
        "newPassword": "a brand new password"});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/auth/password", right)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "locked, even with the right password: {v}"
    );
}

// REQ: API-003 (T38.4, ADR-254) — adding, changing and removing a user needs a signed-in
// session, like the other account changes: an API token (even an admin's) and HTTP Basic get
// the same 403, nothing changes, and reading the list stays open to an admin token.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: token, Basic, session
async fn api_003_user_management_requires_a_signed_in_session() {
    type Make<'a> = &'a dyn Fn(&str, &str, serde_json::Value) -> Request<Body>;
    let (app, _) = app();
    let ana = app
        .auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    app.auth
        .create_user(
            "basic",
            "correct horse battery",
            auth::Role::Admin,
            true,
            NOW,
        )
        .unwrap();
    let bearer = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // HTTP Basic from a TLS terminator on this host (the way the forwarded-proto test reaches
    // the Basic path): `basic:correct horse battery`.
    let basic = |method: &str, uri: &str, body: serde_json::Value| {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(
                "authorization",
                "Basic YmFzaWM6Y29ycmVjdCBob3JzZSBiYXR0ZXJ5",
            )
            .header("x-forwarded-proto", "https")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40_000,
            ))));
        req
    };
    let one = format!("/api/v1/users/{}", ana.id);
    let writes = [
        (
            "POST",
            "/api/v1/users".to_owned(),
            serde_json::json!({"username": "eve", "password": "another long password",
                "role": "admin"}),
        ),
        (
            "PATCH",
            one.clone(),
            serde_json::json!({"role": "admin", "password": "a brand new password",
                "resetTotp": true}),
        ),
        ("DELETE", one, serde_json::Value::Null),
    ];
    for (who, make) in [("token", &bearer as Make), ("basic", &basic as Make)] {
        for (method, uri, body) in &writes {
            let (s, _, v) = send(&app, make(method, uri, body.clone())).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {method} {uri}: {v}");
            assert!(
                v["detail"].as_str().unwrap().contains("signed-in session"),
                "{who} {method} {uri}: {v}"
            );
        }
    }
    // Nothing changed.
    assert_eq!(
        app.auth.state().users().unwrap().len(),
        3,
        "no user was added or removed"
    );
    let after = app.auth.state().user(ana.id).unwrap().unwrap();
    assert_eq!(
        (after.role.as_str(), after.password_hash.as_str()),
        ("viewer", ana.password_hash.as_str())
    );

    // Reading the list is still open to an admin token.
    let (s, _, v) = send(
        &app,
        bearer("GET", "/api/v1/users", serde_json::Value::Null),
    )
    .await;
    assert_eq!(
        (s, v["items"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(3)),
        "{v}"
    );

    // The signed-in session can add, change and remove.
    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/users", writes[0].2.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let eve = v["id"].as_i64().unwrap();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{eve}"),
            serde_json::json!({"role": "operator"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["role"].as_str()),
        (StatusCode::OK, Some("operator")),
        "{v}"
    );
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "DELETE",
            &format!("/api/v1/users/{eve}"),
            serde_json::Value::Null,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
}

// REQ: API-003, API-007 (T38.7, ADR-256) — a backup holds the user database, so downloading one
// needs a signed-in session, like the other account changes: an API token (even an admin's) and
// HTTP Basic get a 403 and no body, a signed-in admin gets the file (a plain GET, as the web UI
// link sends it, with no CSRF header), and a signed-in viewer is refused as before. Nothing is
// recorded for a refused request.
#[tokio::test]
async fn api_003_a_backup_download_requires_a_signed_in_session() {
    let (app, _) = app();
    app.auth
        .create_user(
            "basic",
            "correct horse battery",
            auth::Role::Admin,
            true,
            NOW,
        )
        .unwrap();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let uri = "/api/v1/backup";
    let audited = |app: &TestApp| {
        app.auth
            .state()
            .audit_page(None, 20, Some("backup.create"), None)
            .unwrap()
            .len()
    };

    // An admin API token.
    let (s, _, v) = send(
        &app,
        Request::get(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "token: {v}");
    assert!(
        v["detail"].as_str().unwrap().contains("signed-in session"),
        "{v}"
    );
    assert!(
        v["hint"]
            .as_str()
            .unwrap()
            .contains("telltale backup create")
    );

    // HTTP Basic from a TLS terminator on this host (`basic:correct horse battery`).
    let mut req = Request::get(uri)
        .header(
            "authorization",
            "Basic YmFzaWM6Y29ycmVjdCBob3JzZSBiYXR0ZXJ5",
        )
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40_000,
        ))));
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "basic: {v}");
    assert!(
        v["detail"].as_str().unwrap().contains("signed-in session"),
        "{v}"
    );
    assert_eq!(audited(&app), 0, "a refused request makes no backup");

    // A viewer's session: refused as before (the role).
    let (cookie, _) = app.session_for(&vic);
    let (s, _, v) = send(
        &app,
        Request::get(uri)
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "viewer session: {v}");
    assert_eq!(audited(&app), 0);

    // The admin's session: the file, as an attachment.
    let resp = app
        .router
        .clone()
        .oneshot(
            Request::get(uri)
                .header("cookie", &app.cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"telltale-node-1-")
    );
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(&body[..], b"TTBK");
    assert_eq!(audited(&app), 1, "the download is audited");
}

// REQ: FLT-017 — the workload routes: off by default (409 with a hint), the status, and a map
// rule's key with its slashes reaching the backend whole.
#[tokio::test]
async fn flt_017_kubernetes_routes() {
    let (app, fake) = app();
    let (s, ctype, v) = get(&app, "/api/v1/kubernetes/workloads").await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(ctype, "application/problem+json");
    assert_eq!(v["code"], "kubernetes_disabled");
    assert!(v["hint"].as_str().unwrap().contains("kubernetes.enabled"));
    let (s, _, v) = get(&app, "/api/v1/kubernetes/status").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], false);
    let req = Request::put("/api/v1/kubernetes/map/media/deploy/jellyfin?dryRun=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"group":"iot"}"#))
        .unwrap();
    let _ = send(&app, req).await;
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|x| x == r#"managed KubernetesMap media/deploy/jellyfin {"group":"iot"}"#),
        "{seen:?}"
    );
}

// REQ: CLU-014, AGT-004 (AC 2) — drill requests over HTTP: 15 to 300 seconds (301 is 422
// `drill_targets`), a reason required, agents need `ops:drill` (403 without it, even with
// `ops:maintenance`); reads are routed; a window outside 1d to 7d is 400.
#[tokio::test]
async fn clu_014_drill_requests_over_http() {
    let (app, _) = app();
    let post = |token: &str, body: &str| {
        Request::post("/api/v1/nodes/local/drill")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "second server?")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(
        &app,
        post(
            &app.bearer,
            r#"{"forSecs":301,"targets":"all","reason":"x"}"#,
        ),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("drill_targets")),
        "{v}"
    );
    assert!(v["hint"].as_str().unwrap().contains("5 minutes"), "{v}");
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"targets":"all"}"#)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, _, v) = send(
        &app,
        post(&app.bearer, r#"{"targets":{"clients":[]},"reason":"x"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let token = |scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"drill-{}","kind":"agent","scopes":[{scopes}]}}"#,
                scopes.len()
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token(r#""ops:maintenance""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let maint = v["token"].as_str().unwrap().to_owned();
    let body = r#"{"forSecs":30,"targets":{"group":"iot"},"reason":"second server?"}"#;
    let (s, _, v) = send(&app, post(&maint, body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, token(r#""ops:drill""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let drill = v["token"].as_str().unwrap().to_owned();
    // With the scope the request reaches the backend (this test backend has no drills).
    let (s, _, v) = send(&app, post(&drill, body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let get = |path: &str| {
        Request::get(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, get("/api/v1/drills")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/drills?limit=51")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/clients/affinity?window=9d")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/nodes/local/drill")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: UPS-014 (ADR-277) — the failover test's requests are checked before the backend sees them
// (a length outside 15 to 300, a reason on two lines, a field the request doesn't have, a blank group
// are refused with the failover test's own codes and wording: nothing of a drill's), starting and
// ending are the admin's (an operator and a viewer are 403, no credentials 401), reading is any
// signed-in user's, and a valid request reaches the backend (this test backend has no failover
// tests: 503). What an API token for agent tools needs is the next test's.
#[tokio::test]
async fn ups_014_failover_test_requests_over_http() {
    let (app, _) = app();
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let call = |method: &str, token: Option<&str>, body: Option<&str>| {
        let mut req = Request::builder()
            .method(method)
            .uri("/api/v1/nodes/local/failover-test");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_owned()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        }
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    for (body, what) in [
        (r#"{"group":"default","forSecs":301}"#, "301 s"),
        (r#"{"group":"default","forSecs":14}"#, "14 s"),
        (r#"{"group":"default","reason":"a\nb"}"#, "two lines"),
        (r#"{"group":"  "}"#, "a blank group"),
    ] {
        let (s, _, v) = send(&app, call("POST", Some(&app.bearer), Some(body))).await;
        assert_eq!(
            (s, code(&v).as_deref()),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("failover_test_request")
            ),
            "{what}: {v}"
        );
        let text = v.to_string();
        assert!(!text.contains("drill"), "{what}: {text}");
    }
    let (_, _, v) = send(
        &app,
        call(
            "POST",
            Some(&app.bearer),
            Some(r#"{"group":"default","forSecs":301}"#),
        ),
    )
    .await;
    assert!(v["hint"].as_str().unwrap().contains("15 to 300"), "{v}");
    for body in [
        r#"{"group":"default","raiseAlerts":true}"#,
        r#"{"forSecs":30}"#,
    ] {
        let (s, _, v) = send(&app, call("POST", Some(&app.bearer), Some(body))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    let ok = r#"{"group":"default","forSecs":30,"reason":"do the backups answer?"}"#;
    for (who, token) in [("operator", &operator), ("viewer", &viewer)] {
        let (s, _, v) = send(&app, call("POST", Some(token), Some(ok))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        let (s, _, v) = send(&app, call("DELETE", Some(token), None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
    }
    let (s, _, _) = send(&app, call("POST", None, Some(ok))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The admin's valid request reaches the backend, which has none.
    let (s, _, v) = send(&app, call("POST", Some(&app.bearer), Some(ok))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, call("DELETE", Some(&app.bearer), None)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, call("GET", Some(&viewer), None)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

/// REQ: UPS-014, AGT-004 (ADR-277) — a dry run, an end and the read ask for the same role and
/// permission as the start they belong to: an operator and a viewer are 403 on a dry run and on an
/// end, no credentials are 401 (also on the read), the admin reaches the backend; an API token for
/// agent tools needs `ops:failover_test` for the dry run, `analytics:read` for the read, and an
/// owner who is an admin; and a change made with agent tools says why (400 without the reason).
#[tokio::test]
async fn ups_014_a_dry_run_and_the_read_ask_for_the_same_role_and_permission() {
    let (app, _) = app();
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let req = |method: &str, token: Option<&str>, query: &str, reason: bool| {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("/api/v1/nodes/local/failover-test{query}"))
            .header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if reason {
            b = b.header("x-telltale-reason", "do the backups answer?");
        }
        b.body(Body::from(r#"{"group":"default","forSecs":30}"#.to_owned()))
            .unwrap()
    };
    for (who, token) in [
        ("operator", Some(operator.as_str())),
        ("viewer", Some(viewer.as_str())),
        ("nobody", None),
    ] {
        let want = if token.is_none() {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        let (s, _, v) = send(&app, req("POST", token, "?dryRun=true", false)).await;
        assert_eq!(s, want, "dry run POST by {who}: {v}");
        let (s, _, v) = send(&app, req("DELETE", token, "", false)).await;
        assert_eq!(s, want, "DELETE by {who}: {v}");
    }
    let (s, _, v) = send(&app, req("GET", None, "", false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "unauthenticated GET: {v}");
    let (s, _, v) = send(
        &app,
        req("POST", Some(app.bearer.as_str()), "?dryRun=true", false),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "admin dry run: {v}");
    // An API token for agent tools: the dry run is the same route and the same permission.
    let bare = agent_token(&app, "ft-bare", &["ops:drill", "analytics:read"]).await;
    let (s, _, v) = send(&app, req("POST", Some(bare.as_str()), "?dryRun=true", true)).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "API token without the permission: {v}"
    );
    let with = agent_token(&app, "ft-with", &["ops:failover_test", "analytics:read"]).await;
    let (s, _, v) = send(&app, req("POST", Some(with.as_str()), "?dryRun=true", true)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "API token with it: {v}");
    // A change made with agent tools says why, a dry run and a start alike.
    for query in ["?dryRun=true", ""] {
        let (s, _, v) = send(&app, req("POST", Some(with.as_str()), query, false)).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
            "API token with it, no reason{query}: {v}"
        );
    }
    let only = agent_token(&app, "ft-only", &["ops:failover_test"]).await;
    let (s, _, v) = send(&app, req("GET", Some(only.as_str()), "", true)).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "the read needs analytics:read: {v}"
    );
    // An operator's API token with the permission is an operator's: the dry run is refused too.
    let olga = app.auth.state().user_by_name("olga").unwrap().unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &id,
            olga.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            "write",
            None,
            auth_now(),
        )
        .unwrap();
    app.auth
        .state()
        .set_token_agent(&id, "ops:failover_test analytics:read", None, None)
        .unwrap();
    let operators = format!("tt_{id}_{secret}");
    let (s, _, v) = send(
        &app,
        req("POST", Some(operators.as_str()), "?dryRun=true", true),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "an operator's API token, dry run: {v}"
    );
}

/// REQ: UPS-014, AGT-004 (ADR-277) — an API token for agent tools starts and ends a failover test
/// only with the permission `ops:failover_test` (and says why, as an API token for agent tools must
/// with every change): without it the start and the end are 403; with it, an API token whose owner is an
/// admin reaches the backend, and one whose owner is an operator does not.
#[tokio::test]
async fn ups_014_agent_tools_need_a_permission_of_their_own_to_start_or_end_a_failover_test() {
    let (app, _) = app();
    let _ = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let call = |method: &str, token: &str, body: Option<&str>| {
        let req = Request::builder()
            .method(method)
            .uri("/api/v1/nodes/local/failover-test")
            .header("authorization", format!("Bearer {token}"))
            .header("x-telltale-reason", "do the backups answer?");
        match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_owned()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        }
    };
    let ok = r#"{"group":"default","forSecs":30,"reason":"do the backups answer?"}"#;
    let agent = agent_token(
        &app,
        "ft-without",
        &["ops:drill", "ops:maintenance", "analytics:read"],
    )
    .await;
    for method in ["POST", "DELETE"] {
        let (s, _, v) = send(&app, call(method, &agent, Some(ok))).await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "without the permission {method}: {v}"
        );
    }
    let (s, _, v) = send(&app, call("GET", &agent, None)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "the read: {v}");
    let admins = agent_token(&app, "ft-with", &["ops:failover_test", "analytics:read"]).await;
    for method in ["POST", "DELETE", "GET"] {
        let (s, _, v) = send(&app, call(method, &admins, Some(ok))).await;
        assert_eq!(
            s,
            StatusCode::SERVICE_UNAVAILABLE,
            "an admin's {method}: {v}"
        );
    }
    // An API token whose owner is an operator (an admin when it was made, say) can't use it: an API token
    // never exceeds its owner's role.
    let olga = app.auth.state().user_by_name("olga").unwrap().unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &id,
            olga.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            "write",
            None,
            auth_now(),
        )
        .unwrap();
    app.auth
        .state()
        .set_token_agent(&id, "ops:failover_test analytics:read", None, None)
        .unwrap();
    let operators = format!("tt_{id}_{secret}");
    for method in ["POST", "DELETE"] {
        let (s, _, v) = send(&app, call(method, &operators, Some(ok))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "an operator's {method}: {v}");
    }
}

/// REQ: CLU-004, CLU-002 (ADR-174) — a backend whose federated reads wait on a gate, the way a
/// replica's read waits for the primary's answer (which needs the runtime, as the gate's opening
/// does here). Everything else is [`Fake`]'s.
struct ParkingBackend {
    inner: Fake,
    /// Federated reads that started.
    reads: std::sync::atomic::AtomicUsize,
    /// Told whenever a federated read starts: the handler is inside the backend.
    entered: Mutex<std::sync::mpsc::Sender<()>>,
    /// True once the test's probe task has run on the runtime.
    open: (Mutex<bool>, std::sync::Condvar),
}

impl ParkingBackend {
    fn new() -> (Arc<Self>, std::sync::mpsc::Receiver<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let me = Self {
            inner: Fake::default(),
            reads: std::sync::atomic::AtomicUsize::new(0),
            entered: Mutex::new(tx),
            open: (Mutex::new(false), std::sync::Condvar::new()),
        };
        (Arc::new(me), rx)
    }

    fn open_gate(&self) {
        *self.open.0.lock().unwrap() = true;
        self.open.1.notify_all();
    }

    /// One federated read: true when the gate opened. It gives up after 30 s, so a failing test
    /// doesn't leave a thread behind for long.
    fn federated_read(&self) -> bool {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self.entered.lock().unwrap().send(());
        let guard = self.open.0.lock().unwrap();
        let (guard, _) = self
            .open
            .1
            .wait_timeout_while(guard, std::time::Duration::from_secs(30), |open| !*open)
            .unwrap();
        *guard
    }
}

impl Backend for ParkingBackend {
    fn now_unix_seconds(&self) -> u64 {
        NOW
    }
    fn system_info(&self) -> SystemInfo {
        self.inner.system_info()
    }
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        self.inner.timeseries(step, from_s, to_s)
    }
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        self.inner.top(kind, hour, limit, client)
    }
    fn latency(&self, by: LatencyBy, hour: Hour) -> Vec<LatencyRow> {
        self.inner.latency(by, hour)
    }
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        self.inner.queries(q, from_us, to_us, limit)
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        self.inner.explain(p)
    }
    fn lists(&self) -> Vec<ListInfo> {
        self.inner.lists()
    }
    fn groups(&self) -> Vec<GroupInfo> {
        self.inner.groups()
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        self.inner.upstreams()
    }
    // The reads a replica federates (or forwards to the primary): each waits for the gate.
    fn clients(&self) -> Vec<ClientInfo> {
        self.federated_read();
        Vec::new()
    }
    fn local_names(&self) -> Vec<LocalName> {
        self.federated_read();
        Vec::new()
    }
    fn forwards(&self) -> Vec<ForwardInfo> {
        self.federated_read();
        Vec::new()
    }
    fn rules(&self) -> Vec<crate::model::RuleInfo> {
        self.federated_read();
        Vec::new()
    }
    fn config_entries(&self, kind: Option<&str>) -> Vec<ConfigEntry> {
        let _ = kind;
        self.federated_read();
        vec![ConfigEntry {
            kind: "list".into(),
            name: "from-the-gate".into(),
            source: "added".into(),
            definition: None,
            credentials: None,
        }]
    }
    /// 4242 when the gate opened (the primary's version), 0 otherwise (a replica's own).
    fn config_version(&self) -> u64 {
        if self.federated_read() { 4242 } else { 0 }
    }
    fn write_client(
        &self,
        w: ClientWrite,
    ) -> BoxFuture<Result<crate::model::ClientChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Ok(serde_json::from_value(serde_json::json!({
                "applied": true, "configVersion": 1, "before": null, "after": null,
                "recentQueries": 0, "impact": "", "warnings": []
            }))
            .unwrap())
        })
    }
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Ok(serde_json::from_value(serde_json::json!({
                "applied": true, "configVersion": 1, "before": null, "after": null,
                "warnings": []
            }))
            .unwrap())
        })
    }
}

/// One request of `clu_004_direct_handlers_never_park_a_runtime_worker`.
struct Route {
    name: &'static str,
    method: &'static str,
    uri: &'static str,
    body: &'static str,
    /// Made with a token restricted to the group `kids` (AGT-004), not the admin's.
    agent: bool,
    /// The federated reads the handler makes in all (the fake was reached the way a replica is).
    reads: usize,
    /// The answer carries the backend's version in the `ETag` (else: its one entry).
    etag: bool,
}

/// Sends `route` through the router on a runtime with one worker, from a thread that is not a
/// worker. The backend's reads wait for a gate that only a task on that runtime opens: a handler
/// that waits on its own worker never lets the task run (the production wedge: a replica's wait
/// for the primary needs a worker too). The guard is a `std` timeout on this thread; a timer on
/// the wedged runtime could never fire.
fn route_never_parks(route: &Route) -> Result<(), String> {
    const GUARD: std::time::Duration = std::time::Duration::from_secs(10);
    let fail = |what: &str| Err(format!("{}: {what}", route.name));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(rt.metrics().num_workers(), 1, "the shape of the test");
    let (backend, entered) = ParkingBackend::new();
    let app = app_over(Arc::clone(&backend) as Shared);
    let bearer = if route.agent {
        let (s, _, v) = rt.block_on(send(
            &app,
            app.signed_in(
                "POST",
                "/api/v1/tokens",
                serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                    "scopes": ["querylog:read", "analytics:read", "config:read", "config:write:clients"]}),
            ),
        ));
        assert_eq!(s, StatusCode::CREATED, "{v}");
        v["token"].as_str().unwrap().to_owned()
    } else {
        app.bearer.clone()
    };
    let req = Request::builder()
        .method(route.method)
        .uri(route.uri)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .header("x-telltale-reason", "test")
        .body(Body::from(route.body))
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let router = app.router.clone();
    drop(rt.spawn(async move {
        let resp = router.oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let _ = tx.send((status, headers, bytes));
    }));
    // Only once the handler is inside the backend does the probe run: a handler that had not
    // started yet could not tell the two cases apart.
    if entered.recv_timeout(GUARD).is_err() {
        backend.open_gate();
        rt.shutdown_background();
        return fail("never reached the backend");
    }
    let opener = Arc::clone(&backend);
    drop(rt.spawn(async move { opener.open_gate() }));
    let Ok((status, headers, bytes)) = rx.recv_timeout(GUARD) else {
        // Dropping a runtime whose worker is parked would hang the test run.
        backend.open_gate();
        rt.shutdown_background();
        return fail("the handler waited on the runtime's only worker (the probe task never ran)");
    };
    drop(rt);
    let reads = backend.reads.load(std::sync::atomic::Ordering::SeqCst);
    if reads != route.reads {
        return fail(&format!(
            "{reads} federated reads, expected {}",
            route.reads
        ));
    }
    if status != StatusCode::OK {
        return fail(&format!(
            "status {status}: {}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    if route.etag {
        if headers.get("etag").and_then(|v| v.to_str().ok()) != Some("\"4242\"") {
            return fail(&format!(
                "ETag {:?}, not the backend's version",
                headers.get("etag")
            ));
        }
    } else {
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if v["items"][0]["name"] != "from-the-gate" {
            return fail(&format!("the entries are {v}"));
        }
    }
    Ok(())
}

// REQ: CLU-004, CLU-002 (ADR-174, GitHub issue #7) — a handler whose backend call federates (a
// replica asks the primary, and the answer needs a runtime worker) must not run that call on a
// worker: with every worker parked nothing can answer it, nothing can time it out, and the API,
// the metrics and the cluster stream all stop. On a runtime of one worker a single request
// shows it. The rows are the direct handlers' routes (the ones that read the config version for
// the `ETag`, or federate their list), including a config write and a group-restricted agent's.
#[test]
fn clu_004_direct_handlers_never_park_a_runtime_worker() {
    let client = r#"{"match": ["192.168.1.9"], "groups": ["default"]}"#;
    let kids = r#"{"match": ["192.168.1.9"], "groups": ["kids"]}"#;
    let route = |name, method, uri, body, agent, reads, etag| Route {
        name,
        method,
        uri,
        body,
        agent,
        reads,
        etag,
    };
    let routes = [
        route("GET clients", "GET", "/api/v1/clients", "", false, 2, true),
        route(
            "GET clients (agent)",
            "GET",
            "/api/v1/clients",
            "",
            true,
            2,
            true,
        ),
        route("GET records", "GET", "/api/v1/records", "", false, 2, true),
        route(
            "GET forwards",
            "GET",
            "/api/v1/forwards",
            "",
            false,
            2,
            true,
        ),
        route("GET rules", "GET", "/api/v1/rules", "", false, 2, true),
        route(
            "GET config/entries",
            "GET",
            "/api/v1/config/entries?kind=list",
            "",
            false,
            1,
            false,
        ),
        route(
            "PUT clients",
            "PUT",
            "/api/v1/clients/tablet",
            client,
            false,
            1,
            true,
        ),
        route(
            "PUT clients (agent)",
            "PUT",
            "/api/v1/clients/tablet",
            kids,
            true,
            2,
            true,
        ),
        route(
            "DELETE records",
            "DELETE",
            "/api/v1/records/x.lan",
            "",
            false,
            1,
            true,
        ),
    ];
    let failed: Vec<String> = routes
        .iter()
        .filter_map(|r| route_never_parks(r).err())
        .collect();
    assert!(
        failed.is_empty(),
        "these requests did not complete on a runtime of one worker:\n{}",
        failed.join("\n")
    );
}

/// REQ: OBS-010, API-002 (ADR-179) — a configuration write tells the backend whether an
/// administrator made it: an admin's session or admin-scoped token is; an operator, an admin's
/// token capped below admin, and any agent token (an admin's, even with `cluster:admin`) aren't.
#[tokio::test]
async fn obs_010_a_write_says_whether_an_administrator_made_it() {
    let (app, fake) = app();
    let olga = app
        .auth
        .create_user(
            "olga",
            "an operator password",
            auth::Role::Operator,
            false,
            NOW,
        )
        .unwrap();
    let root = app.auth.state().user_by_name("root").unwrap().unwrap();
    let token = |user: i64, scope: &str, agent: Option<&str>| {
        let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
        app.auth
            .state()
            .create_token(
                &id,
                user,
                "t",
                &auth::crypto::secret_hash(&secret),
                scope,
                None,
                NOW,
            )
            .unwrap();
        if let Some(s) = agent {
            app.auth
                .state()
                .set_token_agent(&id, s, None, None)
                .unwrap();
        }
        format!("tt_{id}_{secret}")
    };
    let body = serde_json::json!({ "type": "webhook", "url": "https://hooks.example.com/x" });
    let put = |bearer: String, name: &str| {
        Request::put(format!("/api/v1/alerts/destinations/{name}"))
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "tests")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    for (name, req) in [
        ("admin-token", put(app.bearer.clone(), "admin-token")),
        (
            "admin-session",
            app.signed_in(
                "PUT",
                "/api/v1/alerts/destinations/admin-session",
                body.clone(),
            ),
        ),
        ("operator", put(token(olga.id, "write", None), "operator")),
        (
            "admin-write-scope",
            put(token(root.id, "write", None), "admin-write-scope"),
        ),
        (
            "admin-agent",
            put(
                token(root.id, "write", Some("config:write:alerts cluster:admin")),
                "admin-agent",
            ),
        ),
        (
            "operator-agent",
            put(
                token(olga.id, "write", Some("config:write:alerts")),
                "operator-agent",
            ),
        ),
    ] {
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            s,
            StatusCode::SERVICE_UNAVAILABLE,
            "{name}: reached the backend: {v}"
        );
    }
    let seen = fake.by_admin.lock().unwrap().clone();
    let admin: Vec<(&str, bool)> = seen.iter().map(|(n, a)| (n.as_str(), *a)).collect();
    assert_eq!(
        admin,
        [
            ("admin-token", true),
            ("admin-session", true),
            ("operator", false),
            ("admin-write-scope", false),
            ("admin-agent", false),
            ("operator-agent", false),
        ]
    );
}

/// REQ: API-002, T8.2 (ADR-181) — security F3: a pinned primary whose routers differ from the
/// pinned version. The rollout status and a write's `409 cluster_pinned` carry the diff the pin
/// holds back. Everything else is [`Fake`]'s.
struct PinnedBackend {
    inner: Fake,
}

/// A pin's diff that touches routers (key files, a username) and an upstream.
fn pin_ops() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({"op": "replace", "path": "/router/0/api_key_file",
            "value": "/data/secrets/router-udm.api_key.0123456789abcdef"}),
        serde_json::json!({"op": "add", "path": "/router/1", "value": {
            "name": "fw", "type": "opnsense", "url": "https://fw.example.test",
            "api_key_file": "/data/secrets/router-fw.api_key.fedcba9876543210",
            "api_secret_file": "/data/secrets/router-fw.api_secret.fedcba9876543210",
            "username": "reader-one"}}),
        serde_json::json!({"op": "add", "path": "/router", "value": [
            {"name": "ctl", "type": "unifi", "url": "https://ctl.example.test",
             "username": "reader-two", "password_file": "/data/secrets/router-ctl.password.0"}]}),
        serde_json::json!({"op": "replace", "path": "/router/2/username", "value": "reader-three"}),
        serde_json::json!({"op": "replace", "path": "/upstream/0/url", "value": "tls://9.9.9.9"}),
        // The sections only an administrator reads (ADR-284).
        serde_json::json!({"op": "replace", "path": "/access/allowed_networks",
            "value": ["198.51.100.0/24"]}),
        serde_json::json!({"op": "replace", "path": "/updates/index_url",
            "value": "https://mirror.example/index.json"}),
        serde_json::json!({"op": "add", "path": "/probe", "value": {"targets": ["10.9.8.7:853"]}}),
        serde_json::json!({"op": "replace", "path": "/clients/infrastructure",
            "value": ["10.20.0.0/16"]}),
        serde_json::json!({"op": "replace", "path": "/drill/schedule", "value": "monthly"}),
        serde_json::json!({"op": "replace", "path": "/agents/rate_per_minute", "value": 17}),
        serde_json::json!({"op": "remove", "path": "/probe/enabled"}),
    ]
}

/// The required [`Backend`] methods, answered by the backend's `inner` [`Fake`].
macro_rules! fake_reads {
    () => {
        fn now_unix_seconds(&self) -> u64 {
            NOW
        }
        fn system_info(&self) -> SystemInfo {
            self.inner.system_info()
        }
        fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
            self.inner.timeseries(step, from_s, to_s)
        }
        fn top(
            &self,
            kind: TopKind,
            hour: Hour,
            limit: usize,
            client: Option<IpAddr>,
        ) -> Vec<TopItem> {
            self.inner.top(kind, hour, limit, client)
        }
        fn latency(&self, by: LatencyBy, hour: Hour) -> Vec<LatencyRow> {
            self.inner.latency(by, hour)
        }
        fn queries(
            &self,
            q: &QueryParams,
            from_us: u64,
            to_us: u64,
            limit: usize,
        ) -> Result<QueryPage, Problem> {
            self.inner.queries(q, from_us, to_us, limit)
        }
        fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
            self.inner.explain(p)
        }
        fn lists(&self) -> Vec<ListInfo> {
            self.inner.lists()
        }
        fn groups(&self) -> Vec<GroupInfo> {
            self.inner.groups()
        }
        fn clients(&self) -> Vec<ClientInfo> {
            self.inner.clients()
        }
        fn upstreams(&self) -> Vec<UpstreamInfo> {
            self.inner.upstreams()
        }
    };
}

impl Backend for PinnedBackend {
    fake_reads!();
    fn rollout_command(
        &self,
        w: crate::RolloutWrite,
    ) -> BoxFuture<Result<crate::model::RolloutAction, Problem>> {
        let dry_run = w.dry_run();
        Box::pin(async move {
            Ok(crate::model::RolloutAction {
                done: "would pin".into(),
                dry_run,
                diff: pin_ops(),
                changes: vec!["router: changed".into()],
                config_version: 7,
            })
        })
    }
    fn rollout_status(&self) -> BoxFuture<Result<crate::model::RolloutStatus, Problem>> {
        Box::pin(async {
            Ok(crate::model::RolloutStatus {
                stage: "pinned".into(),
                pinned: Some(crate::model::ClusterPin {
                    to: "3.124".into(),
                    diff: pin_ops(),
                    ..Default::default()
                }),
                ..Default::default()
            })
        })
    }
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(
                Problem::new(crate::problem::Code::ClusterPinned, "the cluster is pinned")
                    .hint("Unpin to publish changes (Cluster page, or DELETE /api/v1/cluster/pin). Held back since the pin: router: changed.")
                    .diff(serde_json::Value::Array(pin_ops())),
            )
        })
    }
    fn write_client(
        &self,
        w: crate::ClientWrite,
    ) -> BoxFuture<Result<crate::model::ClientChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(
                Problem::new(crate::problem::Code::ClusterPinned, "the cluster is pinned")
                    .hint("Unpin to publish changes (Cluster page, or DELETE /api/v1/cluster/pin). Held back since the pin: router: changed.")
                    .diff(serde_json::Value::Array(pin_ops())),
            )
        })
    }
}

/// A bearer token for a new user of `role`.
fn bearer_for(app: &TestApp, name: &str, role: auth::Role, scope: &str) -> String {
    let user = app
        .auth
        .create_user(name, "a long enough password", role, false, NOW)
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &id,
            user.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            scope,
            None,
            auth_now(),
        )
        .unwrap();
    format!("tt_{id}_{secret}")
}

/// REQ: API-002, T8.2 (ADR-181) — security F3: the diff a pin holds back names no router key
/// file or username to a caller below admin (the rollout status, which viewers read, and the
/// `409 cluster_pinned` an operator's write gets); the operations on the sections only an
/// administrator reads (`access`, `agents`, `updates`, `probe`, `drill`, `clients`) keep their
/// paths and read "(hidden)" (ADR-284); the rest of the diff is as it was, and an administrator sees
/// all of it.
#[tokio::test]
async fn api_002_a_pin_diff_names_no_router_key_file() {
    let app = app_over(Arc::new(PinnedBackend {
        inner: Fake::default(),
    }));
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let hidden = [
        "router-udm.api_key",
        "router-fw.api_key",
        "router-fw.api_secret",
        "router-ctl.password",
        "reader-one",
        "reader-two",
        "reader-three",
    ];
    // The sections only an administrator reads (ADR-284): the paths stay, the values do not.
    let admin_only = [
        "198.51.100.0/24",
        "mirror.example",
        "10.9.8.7:853",
        "10.20.0.0/16",
        "monthly",
    ];
    let call = |bearer: &str, method: &str, uri: &str| {
        let mut r = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
        let body = if method == "PUT" {
            r = r.header("content-type", "application/json");
            Body::from(serde_json::json!({"url": "udp://9.9.9.9"}).to_string())
        } else {
            Body::empty()
        };
        r.body(body).unwrap()
    };
    for (who, bearer) in [("viewer", &viewer), ("operator", &operator)] {
        let (s, _, v) = send(&app, call(bearer, "GET", "/api/v1/cluster/rollout")).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        let text = v.to_string();
        for h in hidden {
            assert!(!text.contains(h), "{who} sees {h}: {text}");
        }
        assert!(
            text.contains("tls://9.9.9.9"),
            "{who}: the rest stays: {text}"
        );
        assert!(text.contains("https://fw.example.test"), "{who}: {text}");
        for h in admin_only {
            assert!(!text.contains(h), "{who} sees {h}: {text}");
        }
        for path in [
            "/access/allowed_networks",
            "/updates/index_url",
            "/probe/enabled",
        ] {
            assert!(text.contains(path), "{who}: the path {path} stays: {text}");
        }
    }
    let (s, _, v) = send(&app, call(&operator, "PUT", "/api/v1/upstreams/up")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let text = v.to_string();
    for h in hidden {
        assert!(!text.contains(h), "the operator's 409 shows {h}: {text}");
    }
    for h in admin_only {
        assert!(!text.contains(h), "the operator's 409 shows {h}: {text}");
    }
    assert!(text.contains("tls://9.9.9.9"), "{text}");
    // An administrator sees the whole diff.
    let (s, _, v) = send(&app, call(&app.bearer, "GET", "/api/v1/cluster/rollout")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    for h in hidden.iter().chain(admin_only.iter()) {
        assert!(text.contains(h), "the admin sees {h}: {text}");
    }
}

/// REQ: CLU-013, AGT-004 (ADR-191) — the `409 cluster_pinned` a write gets on a pinned primary carries
/// the diff of the shared configuration the pin holds back (every device in it) only to a caller
/// that may read every device: a person gets it, for a device and for any other kind; an agent
/// limited to a group, or one without `querylog:read`, gets the 409 with its detail and hint, and no
/// diff.
#[tokio::test]
async fn agt_004_a_pinned_refusal_carries_its_diff_only_to_whoever_may_read_every_device() {
    let app = app_over(Arc::new(PinnedBackend {
        inner: Fake::default(),
    }));
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                "scopes": ["querylog:read", "config:write:clients"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let group_agent = v["token"].as_str().unwrap().to_owned();
    let no_log_agent = agent_token(
        &app,
        "upstreams-helper",
        &["config:write:clients", "config:write:upstreams"],
    )
    .await;
    let put = |bearer: &str, uri: &str, body: &serde_json::Value| {
        Request::builder()
            .method("PUT")
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "a write on a pinned cluster")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let device = serde_json::json!({"match": ["192.168.1.9"], "groups": ["kids"]});
    let upstream = serde_json::json!({"url": "udp://9.9.9.9"});
    let mut wrong = Vec::new();
    for (who, bearer, uri, body, with_diff) in [
        (
            "an operator, a device",
            &operator,
            "/api/v1/clients/tablet",
            &device,
            true,
        ),
        (
            "an operator, an upstream",
            &operator,
            "/api/v1/upstreams/up",
            &upstream,
            true,
        ),
        (
            "a group agent, a device",
            &group_agent,
            "/api/v1/clients/tablet",
            &device,
            false,
        ),
        (
            "an agent without querylog:read, a device",
            &no_log_agent,
            "/api/v1/clients/tablet",
            &device,
            false,
        ),
        (
            "an agent without querylog:read, an upstream",
            &no_log_agent,
            "/api/v1/upstreams/up",
            &upstream,
            false,
        ),
    ] {
        let (s, _, v) = send(&app, put(bearer, uri, body)).await;
        let has_diff = v.get("diff").is_some_and(|d| !d.is_null());
        let detail = v["detail"].as_str().is_some_and(|d| d.contains("pinned"));
        let hint = v["hint"]
            .as_str()
            .is_some_and(|h| h.contains("Held back since the pin"));
        if s != StatusCode::CONFLICT || has_diff != with_diff || !detail || !hint {
            wrong.push(format!("{who}: {s} {v}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ---- Review round 2.

/// A token of `kind` (`agent`, with `scopes`) made by the admin's session; its bearer.
async fn agent_token(app: &TestApp, name: &str, scopes: &[&str]) -> String {
    let body = serde_json::json!({"name": name, "kind": "agent", "scopes": scopes});
    let (s, _, v) = send(app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_owned()
}

/// One MCP `tools/call` as `bearer`; the result.
async fn mcp_call(
    app: &TestApp,
    bearer: &str,
    tool: &str,
    args: serde_json::Value,
) -> serde_json::Value {
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": tool, "arguments": args}})
            .to_string(),
        ))
        .unwrap();
    send(app, req).await.2
}

/// REQ: API-002, T8.2, AGT-007 (ADR-181) — security N1: the diff a pin or an unpin command
/// answers with names no router key file or username below admin: an agent's dry run (an agent
/// is never an administrator), and so the MCP plans made from those dry runs, which every operator
/// reads through `GET /api/v1/plans` (a viewer sees only its own). An administrator's own dry run
/// shows them.
#[tokio::test]
async fn api_002_a_pin_command_diff_names_no_router_key_file_below_admin() {
    let app = app_over(Arc::new(PinnedBackend {
        inner: Fake::default(),
    }));
    app.auth.agents().set_require_approval(true);
    let agent = agent_token(&app, "pinner", &["cluster:admin"]).await;
    let hidden = [
        "router-udm.api_key",
        "router-fw.api_key",
        "router-ctl.password",
        "reader-one",
        "reader-two",
        "reader-three",
    ];
    let pin = |bearer: &str, uri: &str, method: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "a test of the pin preview")
            .body(Body::from(
                serde_json::json!({"reason": "a test of the pin preview"}).to_string(),
            ))
            .unwrap()
    };
    // The agent's own dry runs.
    for (method, uri) in [
        ("POST", "/api/v1/cluster/versions/3.124/pin?dryRun=true"),
        ("DELETE", "/api/v1/cluster/pin?dryRun=true"),
    ] {
        let (s, _, v) = send(&app, pin(&agent, uri, method)).await;
        assert_eq!(s, StatusCode::OK, "{method} {uri}: {v}");
        let text = v.to_string();
        for h in hidden {
            assert!(
                !text.contains(h),
                "the agent's {method} answer shows {h}: {text}"
            );
        }
        assert!(text.contains("tls://9.9.9.9"), "the rest stays: {text}");
    }
    // Plans made through MCP, read by an operator and a viewer.
    for (tool, args) in [
        (
            "plan_pin_version",
            serde_json::json!({"epoch": 3, "seq": 124, "reason": "a test of the pin preview"}),
        ),
        (
            "plan_unpin",
            serde_json::json!({"reason": "a test of the pin preview"}),
        ),
    ] {
        let v = mcp_call(&app, &agent, tool, args).await;
        assert_eq!(v["result"]["isError"], false, "{tool}: {v}");
    }
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    for (who, bearer) in [("operator", &operator), ("viewer", &viewer)] {
        let req = Request::get("/api/v1/plans")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        let text = v.to_string();
        // Operators see every plan (they approve them); a viewer sees only its own.
        let listed = text.contains("plan_pin_version") && text.contains("plan_unpin");
        assert_eq!(listed, who == "operator", "{who}: {text}");
        for h in hidden {
            assert!(!text.contains(h), "the {who} sees {h} in a plan: {text}");
        }
    }
    // An administrator's own dry run shows the whole diff.
    let (s, _, v) = send(
        &app,
        pin(
            &app.bearer,
            "/api/v1/cluster/versions/3.124/pin?dryRun=true",
            "POST",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    for h in hidden {
        assert!(text.contains(h), "the admin sees {h}: {text}");
    }
}

/// A backend whose configuration writes wait for `gate` (a dry run, or a body with `"fail"`,
/// answers at once), or panic; it counts the writes waiting.
struct GatedBackend {
    inner: Fake,
    gate: Arc<tokio::sync::Semaphore>,
    waiting: Arc<std::sync::atomic::AtomicUsize>,
    panics: bool,
}

impl GatedBackend {
    fn new(panics: bool) -> Self {
        Self {
            inner: Fake::default(),
            gate: Arc::new(tokio::sync::Semaphore::new(0)),
            waiting: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            panics,
        }
    }
}

impl Backend for GatedBackend {
    fake_reads!();
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let (gate, waiting, panics) = (
            Arc::clone(&self.gate),
            Arc::clone(&self.waiting),
            self.panics,
        );
        Box::pin(async move {
            let change = crate::model::ConfigChange {
                applied: !w.dry_run,
                config_version: 2,
                before: None,
                after: w.body.clone(),
                recent_queries: 0,
                impact: String::new(),
                warnings: Vec::new(),
                keep_in_git: None,
                simulation: None,
            };
            if w.dry_run {
                return Ok(change);
            }
            assert!(
                !panics,
                "a test write that panics with an internal detail: /secret/path"
            );
            if w.body.as_ref().is_some_and(|b| b.get("fail").is_some()) {
                return Err(Problem::new(crate::problem::Code::InvalidConfig, "refused"));
            }
            waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Ok(p) = gate.acquire().await {
                p.forget();
            }
            waiting.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(change)
        })
    }
}

/// An admin's `PUT /api/v1/upstreams/{name}` with `body`, a dry run or not.
#[allow(clippy::needless_pass_by_value)] // called with `json!(..)` like the other helpers
fn put_upstream(app: &TestApp, name: &str, dry: bool, body: serde_json::Value) -> Request<Body> {
    let uri = format!(
        "/api/v1/upstreams/{name}{}",
        if dry { "?dryRun=true" } else { "" }
    );
    Request::put(uri)
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// REQ: API-002, NFR-005 (ADR-181) — security N3: at most 32 configuration changes run at once
/// (each in a task of its own, which a client that goes away no longer cancels); one more gets
/// 503 with `Retry-After`. Dry runs aren't counted. A change that fails, or finishes, gives its
/// place back.
#[tokio::test]
async fn api_002_configuration_changes_running_at_once_are_bounded() {
    let backend = Arc::new(GatedBackend::new(false));
    let app = app_over(Arc::clone(&backend) as Shared);
    let up = serde_json::json!({"url": "udp://192.0.2.53"});
    // Changes that fail give their place back: more of them than there are places, one by one.
    for i in 0..40 {
        let (s, _, v) = send(
            &app,
            put_upstream(
                &app,
                &format!("f{i}"),
                false,
                serde_json::json!({"fail": true}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{i}: {v}");
    }
    // 32 changes waiting.
    let mut running = Vec::new();
    for i in 0..32 {
        let router = app.router.clone();
        let req = put_upstream(&app, &format!("u{i}"), false, up.clone());
        running.push(tokio::spawn(async move {
            router.oneshot(req).await.unwrap().status()
        }));
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while backend.waiting.load(std::sync::atomic::Ordering::SeqCst) < 32 {
        assert!(
            std::time::Instant::now() < deadline,
            "the 32 changes didn't start"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // One more: refused, not queued.
    let (s, h, v) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        send(&app, put_upstream(&app, "one-more", false, up.clone())),
    )
    .await
    .expect("refused at once, not queued");
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(h.get("retry-after").is_some(), "{h:?}");
    // A dry run isn't counted.
    let (s, _, v) = send(&app, put_upstream(&app, "dry", true, up.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // They finish, and give their places back.
    backend.gate.add_permits(32);
    for r in running {
        assert_eq!(r.await.unwrap(), StatusCode::OK);
    }
    backend.gate.add_permits(1);
    let (s, _, v) = send(&app, put_upstream(&app, "after", false, up)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// REQ: API-002 (ADR-181) — correctness R6: a change whose task fails (a panic) answers a fixed
/// 500, never the runtime's text about the task or the panic's message.
#[tokio::test]
async fn api_002_a_change_whose_task_fails_answers_a_fixed_500() {
    let app = app_over(Arc::new(GatedBackend::new(true)));
    let (s, _, v) = send(
        &app,
        put_upstream(
            &app,
            "up",
            false,
            serde_json::json!({"url": "udp://192.0.2.53"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    let text = v.to_string();
    for leak in ["panicked", "task", "/secret/path", "JoinError"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
    assert!(
        v["detail"]
            .as_str()
            .is_some_and(|d| d.contains("server log")),
        "{v}"
    );
}

/// A backend whose device writes are refused as a delete is when something else made through the
/// API names the device, with a fuller hint that names another device.
struct NamesItBackend {
    inner: Fake,
}

impl Backend for NamesItBackend {
    fake_reads!();
    fn write_client(
        &self,
        w: crate::ClientWrite,
    ) -> BoxFuture<Result<crate::model::ClientChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::new(
                crate::problem::Code::InvalidConfig,
                "rule[0].devices[0]: `tv` isn't a named device (`[[client]]`), an IP, or a CIDR",
            )
            .hint("Something else made through the API names this device (the reasons say what): change or remove that first.")
            .fuller_hint("Something else made through the API names this device (the reasons say what): change or remove that first. The devices made through the API that the reasons name: `other-tv`."))
        })
    }
}

/// REQ: AGT-004, API-010 (ADR-191) — a caller that may not read every device, whose refused delete's
/// `detail` doesn't give the reasons, isn't pointed at them by the hint either: it gets the hint
/// that something else made through the API names the device, without "(the reasons say what)". A
/// person gets the reasons and the fuller hint as they are.
#[tokio::test]
async fn agt_004_a_restricted_caller_is_not_pointed_at_reasons_it_does_not_get() {
    let app = app_over(Arc::new(NamesItBackend {
        inner: Fake::default(),
    }));
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let agent = agent_token(&app, "clients-helper", &["config:write:clients"]).await;
    let delete = |bearer: &str| {
        Request::builder()
            .method("DELETE")
            .uri("/api/v1/clients/tv")
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "a delete that something else needs")
            .body(Body::empty())
            .unwrap()
    };
    let mut wrong = Vec::new();
    let (s, _, v) = send(&app, delete(&agent)).await;
    if s != StatusCode::UNPROCESSABLE_ENTITY
        || v["detail"]
            != "this change conflicts with another device, which this answer doesn't name; the hint says what to do"
        || v["hint"]
            != "Something else made through the API names this device: change or remove that first."
    {
        wrong.push(format!("the agent: {s} {v}"));
    }
    let (s, _, v) = send(&app, delete(&operator)).await;
    if s != StatusCode::UNPROCESSABLE_ENTITY
        || !v["detail"].as_str().is_some_and(|d| d.contains("rule[0]"))
        || !v["hint"].as_str().is_some_and(|h| h.contains("`other-tv`"))
    {
        wrong.push(format!("the operator: {s} {v}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// REQ: AGT-003 (ADR-181, ADR-191) — the stored form of an Idempotency-Key is whose it is, then the
/// key: a person's `{user_id}:{key}` from any session or token (trimmed; an empty key is left to
/// `write`, which drops it while it is too short), an agent token's `token:{id}:{key}`, an MCP OAuth
/// agent's under its OAuth identity, and an agent's empty key is no key.
#[test]
fn agt_003_an_idempotency_key_is_stored_per_caller() {
    use crate::auth::{AgentGrant, Principal, Role, Via};
    let person = |via| Principal {
        user_id: 12,
        username: "olga".into(),
        role: Role::Operator,
        via,
        agent: None,
        display: None,
    };
    let agent = |id: &str| Principal {
        agent: Some(AgentGrant {
            token_name: "helper".into(),
            scopes: std::collections::BTreeSet::new(),
            group: None,
            rate_per_minute: None,
            client: None,
        }),
        ..person(Via::Token { id: id.into() })
    };
    let key = crate::config_api::idempotency_key;
    let session = Via::Session {
        id_hash: vec![1, 2, 3],
        csrf: "c".into(),
    };
    assert_eq!(key(&person(session), " k-1 ").as_deref(), Some("12:k-1"));
    assert_eq!(key(&person(Via::Basic), "k-1").as_deref(), Some("12:k-1"));
    assert_eq!(
        key(
            &person(Via::Token {
                id: "AbCd_EfGh-IjKlMn".into()
            }),
            "k-1"
        )
        .as_deref(),
        Some("12:k-1")
    );
    assert_eq!(key(&person(Via::Basic), "").as_deref(), Some("12:"));
    assert_eq!(
        key(&agent("AbCd_EfGh-IjKlMn"), " k-1 ").as_deref(),
        Some("token:AbCd_EfGh-IjKlMn:k-1")
    );
    assert_eq!(
        key(&agent("oauth:mcp-client:sub-7"), "k-1").as_deref(),
        Some("token:oauth:mcp-client:sub-7:k-1")
    );
    assert_eq!(key(&agent("AbCd_EfGh-IjKlMn"), "  "), None);
}

// ---- Review round 3.

/// REQ: AGT-007, AGT-003 (ADR-181) — review round 3 (F3): an MCP `apply_plan` that finds the node
/// busy (every place for a change taken: 503) or the plan's first apply still running (409
/// `change_in_progress`) doesn't spend the plan: it is `ready` again and the agent is told to
/// apply it again. Once the node is free, the plan is applied. Each call has 30 s to answer, so a
/// held key that no longer holds the apply fails the test instead of leaving it waiting.
#[tokio::test]
async fn agt_007_a_busy_apply_leaves_the_plan_to_apply_again() {
    let within = std::time::Duration::from_secs(30);
    let backend = Arc::new(GatedBackend::new(false));
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "planner", &["config:write:records"]).await;
    let made = tokio::time::timeout(
        within,
        mcp_call(
            &app,
            &agent,
            "plan_set_local_name",
            serde_json::json!({"name": "nas.home.arpa", "records": [{"type": "A", "value": "192.168.1.10"}],
                "reason": "a test of a busy apply"}),
        ),
    )
    .await
    .expect("the plan is made within 30 s");
    assert_eq!(made["result"]["isError"], false, "{made}");
    let id = made["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    let apply = || {
        mcp_call(
            &app,
            &agent,
            "apply_plan",
            serde_json::json!({"planId": id}),
        )
    };
    let busy = |v: &serde_json::Value, why: &str| {
        assert_eq!(v["result"]["isError"], true, "{why}: {v}");
        assert_eq!(
            v["result"]["structuredContent"]["state"], "ready",
            "{why}: {v}"
        );
        assert!(
            v["result"]["structuredContent"]["hint"]
                .as_str()
                .is_some_and(|h| h.contains("again")),
            "{why}: {v}"
        );
    };
    // Every place taken.
    let all = app.auth.write_gate().take_every_place().unwrap();
    let v = tokio::time::timeout(within, apply())
        .await
        .expect("the busy apply answers within 30 s");
    busy(&v, "503");
    drop(all);
    // The plan's first apply still running: its Idempotency-Key is the plan's ID, stored as the
    // write path stores the agent's keys (`config_api::idempotency_key`, from its principal).
    let principal = app
        .auth
        .authenticate(
            &auth::Presented {
                session: None,
                bearer: Some(&agent),
                basic: None,
                https: false,
                remote: None,
            },
            auth_now(),
        )
        .unwrap()
        .unwrap();
    let key = crate::config_api::idempotency_key(&principal, &id).unwrap();
    app.auth.write_gate().hold_key(&key, true);
    let v = tokio::time::timeout(within, apply())
        .await
        .expect("the held apply answers within 30 s");
    busy(&v, "409");
    app.auth.write_gate().hold_key(&key, false);
    // Free: applied.
    backend.gate.add_permits(1);
    let v = tokio::time::timeout(within, apply())
        .await
        .expect("the free apply answers within 30 s");
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(v["result"]["structuredContent"]["state"], "applied", "{v}");
}

// REQ: API-010, OBS-001 (ADR-231) — a query row's `byClientId` is in the JSON only when true, and a
// row from a node that doesn't know the field reads as false.
#[test]
fn api_001_a_query_row_names_by_client_id_only_when_true() {
    use crate::model::QueryRow;
    let row = |by_client_id: bool| QueryRow {
        time: "2026-10-04T12:00:00.000Z".into(),
        ts_unix_micros: 1_791_072_000_000_000,
        client: "10.0.0.1".into(),
        client_name: Some("phone-a".into()),
        by_client_id,
        group: None,
        name: "example.com".into(),
        qtype: "A".into(),
        status: "forwarded".into(),
        rcode: Some("NOERROR".into()),
        proto: "doh".into(),
        list: None,
        rule: None,
        upstream: None,
        total_ms: 1.0,
        upstream_ms: 0.5,
        response_bytes: 60,
        answers: 1,
        node: None,
    };
    let off = serde_json::to_value(row(false)).unwrap();
    assert!(off.get("byClientId").is_none(), "absent when false: {off}");
    let on = serde_json::to_value(row(true)).unwrap();
    assert_eq!(on["byClientId"], true, "{on}");
    let older: QueryRow = serde_json::from_value(off).unwrap();
    assert!(!older.by_client_id, "a peer's row without the field");
    let newer: QueryRow = serde_json::from_value(on).unwrap();
    assert!(newer.by_client_id);
}

// REQ: OBS-001, OBS-003 (ADR-244) — `upstream` is omitted when absent and roundtrips across nodes.
#[test]
fn obs_003_query_row_upstream_is_omitted_when_none_and_roundtrips() {
    use crate::model::QueryRow;
    let mut row = QueryRow {
        time: "2026-10-04T12:00:00.000Z".into(),
        ts_unix_micros: 1_791_072_000_000_000,
        client: "10.0.0.1".into(),
        client_name: None,
        by_client_id: false,
        group: None,
        name: "example.com".into(),
        qtype: "A".into(),
        status: "forwarded".into(),
        rcode: Some("NOERROR".into()),
        proto: "udp".into(),
        list: None,
        rule: None,
        upstream: None,
        total_ms: 1.0,
        upstream_ms: 0.5,
        response_bytes: 60,
        answers: 1,
        node: None,
    };
    let absent = serde_json::to_value(&row).unwrap();
    assert!(absent.get("upstream").is_none(), "{absent}");
    let back: QueryRow = serde_json::from_value(absent).unwrap();
    assert_eq!(back.upstream, None);

    row.upstream = Some("cloudflare".into());
    let present = serde_json::to_value(&row).unwrap();
    assert_eq!(present["upstream"], "cloudflare", "{present}");
    let back: QueryRow = serde_json::from_value(present).unwrap();
    assert_eq!(back.upstream.as_deref(), Some("cloudflare"));
}

// REQ: OBS-040, OBS-045 (ADR-225) — the Service health overview's tests, in their own file.
#[cfg(test)]
#[path = "health_overview_tests.rs"]
mod health_overview_tests;

// REQ: AGT-004, API-003 (ADR-279) — the permission catalogue and what it says, in its own file.
#[cfg(test)]
#[path = "token_scopes_tests.rs"]
mod token_scopes_tests;

// REQ: AGT-009 (GitHub issue #259) — `cluster_status` within the answer's cap, in its own file.
#[cfg(test)]
#[path = "mcp_cluster_tests.rs"]
mod mcp_cluster_tests;

// REQ: AGT-009 (GitHub issue #254) — `list_effectiveness` in pages, in its own file.
#[cfg(test)]
#[path = "mcp_lists_tests.rs"]
mod mcp_lists_tests;

fn device(
    name: &str,
    groups: &[&str],
    from: &str,
    by_site: &[(Option<&str>, &[&str])],
) -> ClientInfo {
    ClientInfo {
        name: name.to_owned(),
        matches: vec!["192.168.1.20".to_owned()],
        groups: Vec::new(),
        source: "api".to_owned(),
        effective_groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        groups_from: from.to_owned(),
        groups_by_site: by_site
            .iter()
            .map(|(site, g)| crate::model::SiteGroups {
                site: site.map(str::to_owned),
                groups: g.iter().map(|x| (*x).to_owned()).collect(),
            })
            .collect(),
        kind: None,
        identity: None,
        last_seen: None,
        last_seen_state: None,
        last_seen_since: None,
    }
}

/// A GET as the holder of the API token `token`.
async fn get_with(app: &TestApp, token: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (s, _, v) = send(app, req).await;
    (s, v)
}

/// Two devices recognized by client ID, `phone` (group `kids`) asked an hour ago and `tv` (group
/// `guests`) never, and a node that has counted for 40 days.
fn seed_activity(fake: &Fake) {
    *fake.devices.lock().unwrap() = vec![
        id_device("phone", &["kids"], &["kids"]),
        id_device("tv", &["guests"], &["guests"]),
    ];
    *fake.activity.lock().unwrap() = Some(crate::model::DeviceActivity {
        since_unix_seconds: NOW - 40 * 86_400,
        incomplete: false,
        devices: vec![
            crate::model::DeviceTime {
                name: "phone".into(),
                last_seen_unix_seconds: NOW - 3_600,
                basis: crate::model::CountBasis::Counted,
            },
            crate::model::DeviceTime {
                name: "tv".into(),
                last_seen_unix_seconds: 0,
                basis: crate::model::CountBasis::Counted,
            },
        ],
    });
}

// REQ: OBS-046 (ADR-300, AC 3) — `GET /api/v1/clients` gives `lastSeen` to whoever may read the
// Last hour list: a signed-in person or an API token of any role, an agent token with
// `analytics:read` (and `config:read` to read the devices at all), on the devices the caller
// already sees; an agent token without `analytics:read` gets none of the three fields and the
// backend is not asked; `?lastSeen=false` is the opt-out; the activity is read once.
#[tokio::test]
async fn obs_046_clients_route_shows_last_seen_to_who_may_read_analytics() {
    let (app, fake) = app();
    seed_activity(&fake);
    let reads = || {
        fake.activity_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let by_name = |v: &serde_json::Value, name: &str| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("no {name} in {v}"))
    };
    // An administrator: both devices, the time and the state.
    let (s, _, v) = get(&app, "/api/v1/clients").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        by_name(&v, "phone")["lastSeen"],
        crate::time::format_us((NOW - 3_600) * 1_000_000),
        "{v}"
    );
    assert!(by_name(&v, "phone").get("lastSeenState").is_none(), "{v}");
    assert_eq!(by_name(&v, "tv")["lastSeenState"], "none_in_30_days", "{v}");
    assert!(by_name(&v, "tv").get("lastSeen").is_none(), "{v}");
    assert_eq!(reads(), 1);
    // A viewer: the same rule as the Last hour list.
    let viewer = user_token(&app, "vic", auth::Role::Viewer);
    let (s, v) = get_with(&app, &viewer, "/api/v1/clients").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(by_name(&v, "phone").get("lastSeen").is_some(), "{v}");
    assert_eq!(reads(), 2);
    // An agent token that reads the devices but not the statistics: none of the fields, no read.
    let config_only = agent_token(&app, "config-reader", &["config:read"]).await;
    let (s, v) = get_with(&app, &config_only, "/api/v1/clients").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for d in v["items"].as_array().unwrap() {
        for f in ["lastSeen", "lastSeenState", "lastSeenSince"] {
            assert!(d.get(f).is_none(), "{f} in {d}");
        }
    }
    assert_eq!(
        reads(),
        2,
        "the activity is not read for a caller who may not see it"
    );
    // Both permissions: the fields.
    let both = agent_token(&app, "both", &["config:read", "analytics:read"]).await;
    let (_, v) = get_with(&app, &both, "/api/v1/clients").await;
    assert!(by_name(&v, "phone").get("lastSeen").is_some(), "{v}");
    assert_eq!(reads(), 3);
    // The opt-out: no fields, no read, for anyone.
    let (_, _, v) = get(&app, "/api/v1/clients?lastSeen=false").await;
    assert!(by_name(&v, "phone").get("lastSeen").is_none(), "{v}");
    assert!(by_name(&v, "tv").get("lastSeenState").is_none(), "{v}");
    assert_eq!(reads(), 3, "opted out: not read");
    // An API token restricted to a group: only its devices, and their times.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                "scopes": ["config:read", "analytics:read"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let kids = v["token"].as_str().unwrap().to_owned();
    let (_, v) = get_with(&app, &kids, "/api/v1/clients").await;
    let names: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["phone"], "{v}");
    assert!(by_name(&v, "phone").get("lastSeen").is_some(), "{v}");
    // A backend that cannot say (privacy level 2 and above): hidden, not "never seen".
    *fake.activity.lock().unwrap() = None;
    let (_, _, v) = get(&app, "/api/v1/clients").await;
    for d in v["items"].as_array().unwrap() {
        for f in ["lastSeen", "lastSeenState", "lastSeenSince"] {
            assert!(d.get(f).is_none(), "{f} in {d}");
        }
    }
}

// REQ: OBS-046, CLU-002 (ADR-300, AC 5) — `GET /api/v1/clients` names the nodes that did not
// answer (it always said none), and a device with no time is then `incomplete`, not "none in 30
// days".
#[tokio::test]
async fn obs_046_clients_fills_missing_nodes() {
    let (app, fake) = app();
    seed_activity(&fake);
    let (_, _, v) = get(&app, "/api/v1/clients").await;
    assert!(v.get("missingNodes").is_none(), "{v}");
    *fake.missing.lock().unwrap() = vec!["pi".into()];
    let (_, _, v) = get(&app, "/api/v1/clients").await;
    assert_eq!(v["missingNodes"], serde_json::json!(["pi"]), "{v}");
    let tv = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "tv")
        .unwrap();
    assert_eq!(tv["lastSeenState"], "incomplete", "{v}");
    assert!(tv.get("lastSeenSince").is_none(), "{v}");
}

// REQ: OBS-046 (ADR-300; review should 5) — `lastSeen` is a boolean like the other query
// parameters: `true` and `false` are read (the default is true), and anything else is a 400 that
// names the parameter, with no read of the activity.
#[tokio::test]
async fn obs_046_last_seen_is_a_boolean_parameter() {
    let (app, fake) = app();
    seed_activity(&fake);
    let reads = || {
        fake.activity_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let (s, _, v) = get(&app, "/api/v1/clients?lastSeen=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["items"][0].get("lastSeen").is_some() || v["items"][1].get("lastSeen").is_some());
    assert_eq!(reads(), 1);
    let (s, _, _) = get(&app, "/api/v1/clients?lastSeen=false").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(reads(), 1, "false: not read");
    for bad in ["False", "0", "no", "", "%66alse"] {
        let (s, _, v) = get(&app, &format!("/api/v1/clients?lastSeen={bad}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "lastSeen={bad}: {v}");
        assert!(v["detail"].to_string().contains("lastSeen"), "{v}");
    }
    assert_eq!(reads(), 1, "a refused value reads nothing");
    let (s, _, _) = get(&app, "/api/v1/clients?other=1&lastSeen=false").await;
    assert_eq!(s, StatusCode::OK, "beside another parameter");
    assert_eq!(reads(), 1);
}

// REQ: OBS-046 (ADR-300) — who may see the times: a display session never, an agent token with the
// permission the Last hour list needs (`analytics:read`), whatever its group; a signed-in person or an
// API token of any role.
#[test]
fn obs_046_may_read_activity_follows_the_last_hour_list() {
    use crate::auth::{AgentGrant, Principal, Role, Via};
    let person = Principal {
        user_id: 1,
        username: "olga".into(),
        role: Role::Viewer,
        via: Via::Basic,
        agent: None,
        display: None,
    };
    let agent = |scopes: &[&str], group: Option<&str>| Principal {
        agent: Some(AgentGrant {
            token_name: "helper".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            group: group.map(str::to_owned),
            rate_per_minute: None,
            client: None,
        }),
        ..person.clone()
    };
    let may = crate::auth::agent::may_read_activity;
    assert!(may(&person));
    assert!(!may(&Principal {
        display: Some("wall".into()),
        ..person.clone()
    }));
    assert!(!may(&agent(&["config:read"], None)));
    assert!(may(&agent(&["config:read", "analytics:read"], None)));
    assert!(may(&agent(&["analytics:read"], Some("kids"))));
    assert!(!may(&agent(&[], None)));
}

// REQ: AGT-004, FLT-005 (ADR-220) — a token restricted to a group sees a device whose group
// depends on the site of the node that answers only when every site gives it that group (the
// device is the token's at every node), never because one site does. A device with one group
// at every site is read as before.
#[tokio::test]
async fn agt_004_restricted_token_site_dependent_device_hidden() {
    let (app, fake) = app();
    *fake.devices.lock().unwrap() = vec![
        // the same address in `kids` at home1 and in `guests` at home2 (and in `default` elsewhere)
        device(
            "tv-a",
            &[],
            "site",
            &[
                (Some("home1"), &["kids"]),
                (Some("home2"), &["guests"]),
                (None, &["default"]),
            ],
        ),
        // `kids` at every site
        device(
            "tv-b",
            &[],
            "site",
            &[
                (Some("home1"), &["kids"]),
                (Some("home2"), &["kids"]),
                (None, &["kids"]),
            ],
        ),
        // one group at every site
        device("tv-c", &["kids"], "network", &[]),
        device("tv-d", &["guests"], "network", &[]),
    ];
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                "scopes": ["config:read"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let t = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/v1/clients")
            .header("authorization", format!("Bearer {t}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["tv-b", "tv-c"], "{v}");
    // An administrator reads every device, and the groups of every site.
    let (s, _, v) = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/v1/clients")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 4, "{v}");
    assert_eq!(v["items"][0]["groupsBySite"][1]["site"], "home2", "{v}");
    assert_eq!(
        v["items"][0]["groupsBySite"][1]["groups"][0], "guests",
        "{v}"
    );
    assert!(
        v["items"][0]["groupsBySite"][2].get("site").is_none(),
        "{v}"
    );
}

// REQ: AGT-001, FLT-005 (ADR-220) — `plan_update_group` takes `nodes` (site selectors), and so does
// the group's write; `explain_decision` takes a `site`.
#[test]
fn agt_001_plan_update_group_takes_nodes_and_explain_a_site() {
    let writes = crate::mcp::write_tools();
    let group = writes
        .iter()
        .find(|t| t.name == "plan_update_group")
        .unwrap();
    let schema = (group.input_schema)();
    assert_eq!(schema["properties"]["nodes"]["type"], "array");
    assert_eq!(
        schema["properties"]["nodes"]["items"]["pattern"],
        "^site:.+$"
    );
    let write = (group.write)(&serde_json::json!({
        "name": "pop1", "nodes": ["site:home1"], "networks": ["192.168.1.0/24"], "reason": "x"
    }))
    .unwrap();
    assert_eq!(write.path, "/api/v1/groups/pop1");
    assert_eq!(
        write.body.as_ref().unwrap()["nodes"],
        serde_json::json!(["site:home1"])
    );
    let tools = crate::mcp::tools();
    let explain = tools.iter().find(|t| t.name == "explain_decision").unwrap();
    assert!(
        (explain.input_schema)()["properties"]["site"]["type"] == "string",
        "the tool takes a site"
    );
    let calls = (explain.calls)(
        &serde_json::json!({"name": "a.example", "client": "192.168.1.20", "site": "home2"}),
    )
    .unwrap();
    assert!(calls[0].1.contains("site=home2"), "{calls:?}");
}

/// `POST /api/v1/dhcp/leases` with `bearer` (none: unauthenticated) and a raw body.
fn dhcp_push(bearer: Option<&str>, body: &str) -> Request<Body> {
    let mut r = Request::post("/api/v1/dhcp/leases").header("content-type", "application/json");
    if let Some(b) = bearer {
        r = r.header("authorization", format!("Bearer {b}"));
    }
    r.body(Body::from(body.to_owned())).unwrap()
}

// REQ: T8.2, API-010 (ADR-248) — pushing leases needs the operator role (a viewer, an agent
// without the `dhcp:push` scope and a caller with no credentials are refused), reaches the
// backend, is audited as `dhcp.push` only when it changed the set, and a body that isn't valid
// JSON, names an unknown field or is over the limit is a 400.
#[tokio::test]
async fn api_010_dhcp_lease_push_is_for_operators_and_audited() {
    let (app, fake) = app();
    let good =
        r#"{"source":"dnsmasq-main","leases":[{"mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.20"}]}"#;
    let viewer = user_token(&app, "vic", auth::Role::Viewer);
    let operator = user_token(&app, "olga", auth::Role::Operator);
    let agent = agent_token(
        &app,
        "pusher",
        &["config:write:*", "ops:cache", "config:read"],
    )
    .await;

    let (s, _, _) = send(&app, dhcp_push(None, good)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, dhcp_push(Some(&viewer), good)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a viewer can't");
    let (s, _, _) = send(&app, dhcp_push(Some(&agent), good)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no agent scope names the path");
    assert!(
        fake.seen.lock().unwrap().is_empty(),
        "refused calls never reach the backend"
    );

    for bad in [
        "{not json",
        r#"{"source":"x","leases":[],"extra":1}"#,
        r#"{"source":"x","leases":[{"mac":"aa:bb:cc:dd:ee:ff","ip":"1.2.3.4","bogus":1}]}"#,
        r#"{"leases":[]}"#,
    ] {
        let (s, _, v) = send(&app, dhcp_push(Some(&operator), bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    assert!(fake.seen.lock().unwrap().is_empty());

    let (s, _, v) = send(&app, dhcp_push(Some(&operator), good)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (
            v["source"].as_str(),
            v["accepted"].as_u64(),
            v["skippedExpired"].as_u64()
        ),
        (Some("dnsmasq-main"), Some(1), Some(0))
    );
    assert_eq!(*fake.seen.lock().unwrap(), ["dhcp_push dnsmasq-main"]);
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("dhcp.push"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].target, "dnsmasq-main");
    assert!(audit[0].detail.contains("\"accepted\":1"), "{audit:?}");
    assert!(
        audit[0].detail.contains("\"identifies\":false"),
        "{audit:?}"
    );

    // One byte over the body limit is a 400 and never reaches the backend.
    let before = fake.seen.lock().unwrap().len();
    let pad = " ".repeat(crate::dhcp_api::MAX_PUSH_BODY);
    let (s, _, v) = send(&app, dhcp_push(Some(&operator), &format!("{good}{pad}"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(fake.seen.lock().unwrap().len(), before);
}

// REQ: T8.2, API-010, AGT-004 (ADR-248) — a token that holds only `dhcp:push` pushes (with a reason),
// is attributed as `agent:<name>` in the audit log, a push that does not change the set is not
// audited, and the same token is refused on every other route it tries, a push with no reason, and
// when agents are switched off. A user's `write` token or an operator's session still pushes.
#[tokio::test]
async fn agt_004_the_dhcp_push_scope_pushes_and_nothing_else() {
    let (app, fake) = app();
    let good =
        r#"{"source":"dnsmasq-main","leases":[{"mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.20"}]}"#;
    let pusher = agent_token(&app, "dhcp-host", &["dhcp:push"]).await;
    let with_reason = |bearer: &str, why: Option<&str>| {
        let mut r = Request::post("/api/v1/dhcp/leases")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {bearer}"));
        if let Some(w) = why {
            r = r.header("x-telltale-reason", w);
        }
        r.body(Body::from(good.to_owned())).unwrap()
    };
    let (s, _, v) = send(&app, with_reason(&pusher, None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "an agent says why: {v}");
    assert!(fake.seen.lock().unwrap().is_empty());
    let (s, _, v) = send(&app, with_reason(&pusher, Some("lease event"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(*fake.seen.lock().unwrap(), ["dhcp_push dnsmasq-main"]);
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("dhcp.push"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert!(
        audit[0].actor.starts_with("agent:dhcp-host (owner: "),
        "{audit:?}"
    );
    assert_eq!(audit[0].actor_kind, "agent");
    assert_eq!(audit[0].reason.as_deref(), Some("lease event"));
    assert_eq!(audit[0].target, "dnsmasq-main");
    // An empty push of a source that holds nothing changes nothing: no audit row.
    let empty = |bearer: &str| {
        Request::post("/api/v1/dhcp/leases")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-telltale-reason", "lease event")
            .body(Body::from(r#"{"source":"gone","leases":[]}"#.to_owned()))
            .unwrap()
    };
    let (s, _, v) = send(&app, empty(&pusher)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("dhcp.push"), None)
        .unwrap();
    assert_eq!(
        audit.len(),
        1,
        "an unchanged push is not audited: {audit:?}"
    );

    // Everything else is refused for this token, whatever its method.
    for (method, uri) in [
        ("GET", "/api/v1/stats/summary"),
        ("GET", "/api/v1/queries"),
        ("GET", "/api/v1/clients"),
        ("GET", "/api/v1/dhcp/leases"),
        ("GET", "/api/v1/config/entries"),
        ("PUT", "/api/v1/clients/tv"),
        ("PUT", "/api/v1/records/nas.lan"),
        ("DELETE", "/api/v1/clients/tv"),
        ("POST", "/api/v1/cache/flush"),
        ("POST", "/api/v1/blocking/pause"),
        ("POST", "/api/v1/cluster/promote"),
        ("POST", "/api/v1/tokens"),
        ("GET", "/api/v1/users"),
    ] {
        let r = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {pusher}"))
            .header("content-type", "application/json")
            .header("x-telltale-reason", "lease event")
            .body(Body::from("{}"))
            .unwrap();
        let (s, _, v) = send(&app, r).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }

    // Switched off with the agents.
    app.auth.agents().set(false, 120);
    let (s, _, v) = send(&app, with_reason(&pusher, Some("lease event"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    app.auth.agents().set(true, 120);
}

// REQ: AGT-001, T8.2 (ADR-248) — no MCP tool takes a lease push, and a token that holds only
// `dhcp:push` runs none of the tools: each one is refused by the REST call behind it.
#[tokio::test]
async fn agt_001_no_mcp_tool_pushes_leases() {
    let (app, _) = app();
    let pusher = agent_token(&app, "dhcp-host", &["dhcp:push"]).await;
    let req = |method: &str, params: serde_json::Value| {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {pusher}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                    .to_string(),
            ))
            .unwrap()
    };
    let (_, _, v) = send(&app, req("tools/list", serde_json::json!({}))).await;
    let tools = v["result"]["tools"].as_array().unwrap();
    assert!(tools.len() > 20, "{v}");
    for t in tools {
        let text = format!("{} {}", t["name"], t["description"]).to_lowercase();
        assert!(
            !text.contains("dhcp") && !text.contains("lease"),
            "a tool that names the push: {}",
            t["name"]
        );
    }
    for t in tools {
        let name = t["name"].as_str().unwrap();
        let (_, _, v) = send(
            &app,
            req(
                "tools/call",
                serde_json::json!({"name": name, "arguments": {}}),
            ),
        )
        .await;
        // `list_plans` reads `GET /api/v1/plans`, which every agent may call (and shows it only
        // its own plans); it is the one tool a token with any scope runs.
        if name == "list_plans" {
            continue;
        }
        assert!(
            v["error"].is_object() || v["result"]["isError"] == true,
            "{name} ran with only dhcp:push: {v}"
        );
    }
}

// ---- ADR-261: credentials in an upstream, list or forwarded-domain definition are not shown back.

/// The secrets the readers below are planted with; none may reach a caller.
const PLANTED: [&str; 9] = [
    "SECRET1", "SECRET2", "SECRET3", "SECRET4", "SECRET5", "SECRET6", "SECRET7", "SECRET8",
    "SECRET9",
];

fn planted_upstream() -> serde_json::Value {
    serde_json::json!({
        "name": "doh",
        "url": "https://u:SECRET4@dns.example/dns-query?token=SECRET5",
        "headers": {"Authorization": "Bearer SECRET1", "X-Other": "SECRET9"},
        "args": ["--key=SECRET2"],
        "proxy": "socks5://u:SECRET3@h.example:1080",
        "timeout_ms": 2500,
    })
}

fn planted_list() -> serde_json::Value {
    serde_json::json!({
        "name": "ads",
        "url": "https://u:SECRET6@lists.example/x.txt?key=SECRET7",
        "kind": "block",
    })
}

fn planted_forward() -> serde_json::Value {
    serde_json::json!({
        "domain": "corp.example",
        "servers": ["10.0.0.53", "https://dns.corp.example/dns-query?token=SECRET8"],
    })
}

/// A pin's diff that touches an upstream, a list and a router-free section, with the secrets in
/// every shape the diff builder makes.
fn planted_diff() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({"op": "replace", "path": "/upstream", "value": [planted_upstream()]}),
        serde_json::json!({"op": "replace", "path": "/upstream/0/url",
            "value": "https://dns.example/dns-query?token=SECRET5"}),
        serde_json::json!({"op": "add", "path": "/upstream/0/headers/Authorization",
            "value": "Bearer SECRET1"}),
        serde_json::json!({"op": "replace", "path": "/list/0", "value": planted_list()}),
        serde_json::json!({"op": "replace", "path": "/upstream/0/timeout_ms", "value": 2500}),
    ]
}

/// A backend whose definitions carry the planted secrets, in every reader the API has for them.
struct CredBackend {
    inner: Fake,
}

impl Backend for CredBackend {
    fn now_unix_seconds(&self) -> u64 {
        NOW
    }
    fn system_info(&self) -> SystemInfo {
        self.inner.system_info()
    }
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        self.inner.timeseries(step, from_s, to_s)
    }
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        self.inner.top(kind, hour, limit, client)
    }
    fn latency(&self, by: LatencyBy, hour: Hour) -> Vec<LatencyRow> {
        self.inner.latency(by, hour)
    }
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        self.inner.queries(q, from_us, to_us, limit)
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        self.inner.explain(p)
    }
    fn groups(&self) -> Vec<GroupInfo> {
        Vec::new()
    }
    fn clients(&self) -> Vec<ClientInfo> {
        Vec::new()
    }
    fn lists(&self) -> Vec<ListInfo> {
        let mut l = self.inner.lists();
        l.truncate(1);
        l[0].name = "ads".into();
        l[0].source = "https://u:SECRET6@lists.example/x.txt?key=SECRET7".into();
        l
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        vec![UpstreamInfo {
            id: 1,
            name: "doh".into(),
            endpoint: "https://dns.example:443/dns-query?token=SECRET5".into(),
            groups: vec!["default".into()],
            backup_groups: Vec::new(),
            breaker: "closed".into(),
            requests: 3,
            failures: 0,
            failures_by_kind: crate::model::FailureKinds::default(),
            latency_ewma_ms: 4.5,
        }]
    }
    fn forwards(&self) -> Vec<ForwardInfo> {
        vec![ForwardInfo {
            domain: "corp.example".into(),
            servers: vec![
                "10.0.0.53".into(),
                "https://dns.corp.example/dns-query?token=SECRET8".into(),
            ],
            stub: false,
            source: "api".into(),
        }]
    }
    fn config_entries(&self, kind: Option<&str>) -> Vec<ConfigEntry> {
        let entry = |kind: &str, name: &str, definition: serde_json::Value| ConfigEntry {
            kind: kind.into(),
            name: name.into(),
            source: "added".into(),
            definition: Some(definition),
            credentials: None,
        };
        [
            entry("upstream", "doh", planted_upstream()),
            entry("list", "ads", planted_list()),
            entry(
                "group",
                "kids",
                serde_json::json!({"name": "kids", "priority": 5}),
            ),
        ]
        .into_iter()
        .filter(|e| kind.is_none_or(|k| k == e.kind))
        .collect()
    }
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        if w.name == "pinned" {
            return Box::pin(async {
                Err(
                    Problem::new(crate::problem::Code::ClusterPinned, "the cluster is pinned")
                        .diff(serde_json::Value::Array(planted_diff())),
                )
            });
        }
        let (before, after) = match w.kind {
            ManagedKind::Upstream => (planted_upstream(), planted_upstream()),
            ManagedKind::List => (planted_list(), planted_list()),
            ManagedKind::Forward => (planted_forward(), planted_forward()),
            _ => (serde_json::Value::Null, serde_json::Value::Null),
        };
        let applied = !w.dry_run;
        Box::pin(async move {
            Ok(serde_json::from_value(serde_json::json!({
                "applied": applied, "configVersion": 5, "before": before, "after": after,
                "warnings": []
            }))
            .unwrap())
        })
    }
    fn rollout_status(&self) -> BoxFuture<Result<crate::model::RolloutStatus, Problem>> {
        Box::pin(async {
            Ok(crate::model::RolloutStatus {
                stage: "pinned".into(),
                pinned: Some(crate::model::ClusterPin {
                    to: "3.124".into(),
                    diff: planted_diff(),
                    ..Default::default()
                }),
                ..Default::default()
            })
        })
    }
    fn rollout_command(
        &self,
        w: crate::RolloutWrite,
    ) -> BoxFuture<Result<crate::model::RolloutAction, Problem>> {
        let dry_run = w.dry_run();
        Box::pin(async move {
            Ok(crate::model::RolloutAction {
                done: "would pin".into(),
                dry_run,
                diff: planted_diff(),
                changes: vec!["upstream: changed".into()],
                config_version: 7,
            })
        })
    }
}

/// Asserts that no planted secret is in `text`, with who read what.
fn assert_no_secret(what: &str, text: &str) {
    for s in PLANTED {
        assert!(!text.contains(s), "{what} shows {s}: {text}");
    }
}

/// REQ: API-002, FLT-004 (ADR-261) — a credential in an upstream's, a list's or a forwarded
/// domain's definition (a header value, a plugin argument, a password or token in a URL) is read
/// by nobody: not an administrator, not a viewer, not an agent token with `config:read`, on every
/// route that returns such a definition, in the MCP resources, in the diff a pin holds back and in
/// a refused write's diff; names, hosts, paths and numbers stay.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one planted backend, every reader
async fn api_002_no_reader_shows_a_credential_in_a_definition() {
    let app = app_over(Arc::new(CredBackend {
        inner: Fake::default(),
    }));
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let agent = agent_token(&app, "reader", &["config:read", "querylog:read"]).await;
    let get_as = |bearer: &str, uri: &str| {
        Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let readers = [
        ("/api/v1/config/entries", "dns.example"),
        ("/api/v1/config/entries?kind=upstream", "dns.example"),
        ("/api/v1/config/entries?kind=list", "lists.example"),
        ("/api/v1/lists", "lists.example"),
        ("/api/v1/forwards", "dns.corp.example"),
        ("/api/v1/upstreams", "dns.example"),
    ];
    for (who, bearer) in [
        ("admin", app.bearer.clone()),
        ("viewer", viewer.clone()),
        ("agent", agent.clone()),
    ] {
        for (uri, kept) in readers {
            let (s, _, v) = send(&app, get_as(&bearer, uri)).await;
            assert_eq!(s, StatusCode::OK, "{who} {uri}: {v}");
            let text = v.to_string();
            assert_no_secret(&format!("{who} {uri}"), &text);
            assert!(text.contains(kept), "{who} {uri}: the host stays: {text}");
        }
        // What is not a credential stays, in the definition itself.
        let (_, _, v) = send(
            &app,
            get_as(&bearer, "/api/v1/config/entries?kind=upstream"),
        )
        .await;
        let def = &v["items"][0]["definition"];
        assert_eq!(def["name"], "doh", "{who}: {v}");
        assert_eq!(def["timeout_ms"], 2500, "{who}: {v}");
        assert_eq!(def["headers"]["Authorization"], "(hidden)", "{who}: {v}");
        assert_eq!(def["args"], serde_json::json!(["(hidden)"]), "{who}: {v}");
        assert!(
            def["url"].as_str().is_some_and(
                |u| u.starts_with("https://u:(hidden)@dns.example/dns-query?token=(hidden)")
            ),
            "{who}: {v}"
        );
        // A kind this doesn't cover is as it was.
        let (_, _, v) = send(&app, get_as(&bearer, "/api/v1/config/entries?kind=group")).await;
        assert_eq!(v["items"][0]["definition"]["priority"], 5, "{who}: {v}");
    }
    // The MCP resources read the same routes.
    for uri in ["telltale://config", "telltale://reports/daily"] {
        let req = Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                    "params": {"uri": uri}})
                .to_string(),
            ))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        assert_no_secret(uri, &v.to_string());
        assert!(v.to_string().contains("dns.example"), "{uri}: {v}");
    }
    // The diff a pin holds back, for an administrator too.
    for (who, bearer) in [("admin", app.bearer.clone()), ("viewer", viewer.clone())] {
        let (s, _, v) = send(&app, get_as(&bearer, "/api/v1/cluster/rollout")).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_no_secret(&format!("{who} rollout"), &v.to_string());
        assert!(v.to_string().contains("2500"), "{who}: the rest stays: {v}");
    }
    let pin = Request::builder()
        .method("DELETE")
        .uri("/api/v1/cluster/pin?dryRun=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("x-telltale-reason", "a test")
        .body(Body::empty())
        .unwrap();
    let (s, _, v) = send(&app, pin).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_no_secret("an unpin's dry run", &v.to_string());
    // A write: its answer (dry run or not), the answer of a refused one, the replay, the audit log.
    for (path, body) in [
        ("/api/v1/upstreams/doh", planted_upstream()),
        ("/api/v1/lists/ads", planted_list()),
        (
            "/api/v1/forwards/corp.example",
            serde_json::json!({"servers": planted_forward()["servers"]}),
        ),
    ] {
        for dry in ["?dryRun=true", ""] {
            let req = Request::builder()
                .method("PUT")
                .uri(format!("{path}{dry}"))
                .header("authorization", format!("Bearer {}", app.bearer))
                .header("content-type", "application/json")
                .header("x-telltale-reason", "a test")
                .header(
                    "idempotency-key",
                    format!("key-{}-{}", path.len(), dry.len()),
                )
                .body(Body::from(body.to_string()))
                .unwrap();
            let (s, _, v) = send(&app, req).await;
            assert_eq!(s, StatusCode::OK, "{path}{dry}: {v}");
            assert_no_secret(&format!("PUT {path}{dry}"), &v.to_string());
            assert!(v["before"].is_object() && v["after"].is_object(), "{v}");
        }
    }
    let refused = Request::builder()
        .method("PUT")
        .uri("/api/v1/upstreams/pinned")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .header("x-telltale-reason", "a test")
        .body(Body::from(planted_upstream().to_string()))
        .unwrap();
    let (s, _, v) = send(&app, refused).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["diff"].is_array(), "{v}");
    assert_no_secret("a refused write", &v.to_string());
    let (_, _, v) = send(&app, get_as(&app.bearer, "/api/v1/audit?limit=50")).await;
    let log = v.to_string();
    assert!(
        log.contains("upstream.put") && log.contains("forward.put"),
        "{log}"
    );
    assert_no_secret("the audit log", &log);
}

/// REQ: API-002, FLT-004 (ADR-261) — what the audit log already holds (written before this
/// change, with the values in it) is read without them, and the hash chain of such an entry still
/// verifies: the entry on disk is not changed.
#[tokio::test]
async fn api_002_an_audit_entry_written_earlier_is_read_without_the_credentials() {
    let app = app_over(Arc::new(CredBackend {
        inner: Fake::default(),
    }));
    // Entries as an earlier version wrote them: straight to the store, with the values.
    let state = app.auth.state();
    for (action, target, detail) in [
        (
            "upstream.put",
            "doh",
            serde_json::json!({"before": planted_upstream(), "after": planted_upstream(), "configVersion": 3}),
        ),
        (
            "check.upstream",
            "https://u:SECRET4@dns.example/dns-query?token=SECRET5",
            serde_json::json!({"ok": true}),
        ),
    ] {
        let detail = detail.to_string();
        state
            .audit_append(&telltale_store::state::NewAudit {
                ts: NOW,
                actor: "root",
                actor_kind: "session",
                remote: None,
                action,
                target,
                detail: &detail,
                reason: None,
            })
            .unwrap();
    }
    let (_, _, v) = send(
        &app,
        Request::get("/api/v1/audit?limit=50")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let log = v.to_string();
    assert!(log.contains("dns.example"), "{log}");
    assert_no_secret("an audit entry written earlier", &log);
    let (_, _, v) = send(
        &app,
        Request::get("/api/v1/audit/verify")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(v["ok"], true, "the entries on disk are as they were: {v}");
}

/// REQ: API-002, AGT-007 (ADR-261) — a plan keeps the write as it was planned (the agent's body is
/// replayed when it is applied), and shows it without the credentials: `GET /api/v1/plans`, as
/// whoever approves plans.
#[tokio::test]
async fn api_002_a_plan_shows_its_write_without_the_credentials() {
    let app = app_over(Arc::new(CredBackend {
        inner: Fake::default(),
    }));
    for (path, body) in [
        ("/api/v1/upstreams/doh", planted_upstream()),
        ("/api/v1/lists/ads?dryRun=false", planted_list()),
        ("/api/v1/forwards/corp.example", planted_forward()),
    ] {
        app.auth.plans().add(crate::plans::Plan {
            id: format!("plan_{}", path.len()),
            tool: "plan_update_upstreams".into(),
            summary: "a change".into(),
            method: "PUT".into(),
            path: path.into(),
            body: Some(body.clone()),
            preview: serde_json::json!({"before": body, "after": body, "configVersion": 5}),
            config_version: 5,
            reason: "a test".into(),
            requested_by: "agent".into(),
            owner: "token:x".into(),
            created_unix_seconds: crate::plans::now(),
            expires_unix_seconds: crate::plans::now() + 600,
            state: "ready".into(),
            needs_approval: false,
            decided_by: None,
            result: Some(serde_json::json!({"before": body, "after": body})),
        });
    }
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/plans")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().map(Vec::len), Some(3), "{v}");
    assert_no_secret("the plans", &v.to_string());
    // The plan in memory is what was planned.
    let kept = app
        .auth
        .plans()
        .get(&format!("plan_{}", "/api/v1/upstreams/doh".len()));
    assert!(
        kept.is_some_and(|p| p.body.is_some_and(|b| b.to_string().contains("SECRET1"))),
        "the stored plan is not changed"
    );
}

// ---- API-014 (ADR-268; GitHub issue #196): the settings export route.

/// A bearer token of a new user of `role`; `scope` is the token's scope word (`read`, `write`,
/// `admin`).
fn user_bearer(app: &TestApp, name: &str, role: auth::Role, scope: &str) -> String {
    let u = app
        .auth
        .create_user(name, "a long enough password", role, false, NOW)
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &id,
            u.id,
            name,
            &auth::crypto::secret_hash(&secret),
            scope,
            None,
            NOW,
        )
        .unwrap();
    format!("tt_{id}_{secret}")
}

/// A GET as `bearer`, with the body as text (the export is TOML, not JSON).
async fn text_get(
    app: &TestApp,
    uri: &str,
    bearer: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// REQ: API-014 (review condition 3) — the export names every device with its MAC address and
/// client ID in one call, so it needs the operator role: a viewer is refused, an operator and an
/// administrator get the file as an attachment that is not cached or sniffed.
#[tokio::test]
async fn api_014_export_needs_the_operator_role() {
    let (app, fake) = app();
    let url = "/api/v1/settings/export";
    let viewer = user_bearer(&app, "vic", auth::Role::Viewer, "read");
    let (s, _, body) = text_get(&app, url, &viewer).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("operator"), "{body}");
    let req = Request::get(url).body(Body::empty()).unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("settings_export")),
        "a refused request never reaches the backend"
    );

    let operator = user_bearer(&app, "olga", auth::Role::Operator, "write");
    for bearer in [operator.as_str(), app.bearer.as_str()] {
        let (s, h, body) = text_get(&app, url, bearer).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert!(body.contains("[telltale_settings]"), "{body}");
        let header = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert_eq!(header("content-type"), "application/toml");
        assert_eq!(header("cache-control"), "no-store");
        assert_eq!(header("x-content-type-options"), "nosniff");
        let disposition = header("content-disposition");
        assert!(
            disposition.starts_with("attachment; filename=\"telltale-settings-2026-")
                && disposition.ends_with(".toml\""),
            "{disposition}"
        );
    }
}

/// REQ: API-014, AGT-004 (review condition 3) — a new GET is forbidden to agent tokens until the
/// scope table says otherwise: it says `config:read`. The route stays behind the operator role, so
/// the token must also hold a write scope (its role is what its scopes need), and a token restricted
/// to a group is refused, since the file names every device.
#[tokio::test]
async fn api_014_agents_need_config_read_an_operator_role_and_no_group_restriction() {
    let (app, fake) = app();
    let url = "/api/v1/settings/export";
    let analytics = agent_token(&app, "a-analytics", &["analytics:read"]).await;
    let reader = agent_token(&app, "a-reader", &["config:read"]).await;
    let writer_only = agent_token(&app, "a-writer", &["config:write:rules"]).await;
    let both = agent_token(&app, "a-both", &["config:read", "config:write:rules"]).await;
    let (s, _, v) = text_get(&app, url, &analytics).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no config:read: {v}");
    assert!(v.contains("config:read"), "{v}");
    let (s, _, v) = text_get(&app, url, &writer_only).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no config:read: {v}");
    let (s, _, v) = text_get(&app, url, &reader).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "a read-only token has the viewer role: {v}"
    );
    assert!(v.contains("operator"), "{v}");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("settings_export")),
        "none of those reached the backend"
    );
    let (s, _, v) = text_get(&app, url, &both).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": ["config:read", "config:write:clients"]});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let restricted = v["token"].as_str().unwrap().to_owned();
    let before = fake.seen.lock().unwrap().len();
    let (s, _, v) = text_get(&app, url, &restricted).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v.contains("restricted to group"), "{v}");
    assert_eq!(
        fake.seen.lock().unwrap().len(),
        before,
        "a group-restricted token never reaches the backend"
    );
    // Switched off with the agents.
    app.auth.agents().set(false, 120);
    let (s, _, v) = text_get(&app, url, &both).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    app.auth.agents().set(true, 120);
}

/// REQ: API-014, API-006 — an export is audited as `settings.export` with the kinds and counts, and
/// never the file; the kinds the request names reach the backend as a list; what the backend
/// refuses (a kind the file hasn't, a replica) is the answer.
#[tokio::test]
async fn api_014_export_is_audited_with_counts_and_passes_kinds_and_refusals_through() {
    let (app, fake) = app();
    let url = "/api/v1/settings/export";
    let (s, _, body) = text_get(
        &app,
        &format!("{url}?kinds=client,%20record,,rule"),
        &app.bearer,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        fake.seen.lock().unwrap().last().map(String::as_str),
        Some("settings_export client|record|rule")
    );
    let (s, _, _) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        fake.seen.lock().unwrap().last().map(String::as_str),
        Some("settings_export "),
        "no kinds: the backend's default"
    );
    let audit = |app: &TestApp| {
        app.auth
            .state()
            .audit_page(None, 10, Some("settings.export"), None)
            .unwrap()
    };
    let rows = audit(&app);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let mut targets: Vec<&str> = rows.iter().map(|r| r.target.as_str()).collect();
    targets.sort_unstable();
    assert_eq!(targets, ["client,record", "client,record,rule"]);
    let row = rows.iter().find(|r| r.target == "client,record").unwrap();
    let detail: serde_json::Value = serde_json::from_str(&row.detail).unwrap();
    assert_eq!(detail["exported"]["client"], 2, "{detail}");
    assert_eq!(detail["leftOut"]["file"], 1, "{detail}");
    assert!(detail["bytes"].as_u64().unwrap() > 0, "{detail}");
    assert!(
        rows.iter()
            .all(|r| !r.detail.contains("fake settings file")),
        "the file is never in the audit log: {rows:?}"
    );

    let (s, _, body) = text_get(&app, &format!("{url}?kinds=bad"), &app.bearer).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("invalid_parameter"), "{body}");
    let (s, _, body) = text_get(&app, &format!("{url}?kinds=replica"), &app.bearer).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        audit(&app).len(),
        2,
        "a refused export is not audited as one"
    );
    let many = vec!["client"; 40].join(",");
    let (s, _, _) = text_get(&app, &format!("{url}?kinds={many}"), &app.bearer).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// REQ: API-014, OPS-005 (ADR-313) — `differing=true` asks for the export of what differs from the
/// config files: it reaches the backend as its own call (never the plain export), keeps the roles and
/// the group restriction of the export, is named in the attachment's file name and in the audit entry
/// (counts, never the file), and what the backend refuses is the answer.
#[tokio::test]
async fn api_014_export_differing_is_its_own_call_with_the_exports_gates() {
    let (app, fake) = app();
    let url = "/api/v1/settings/export?differing=true";
    let viewer = user_bearer(&app, "vic", auth::Role::Viewer, "read");
    let (s, _, body) = text_get(&app, url, &viewer).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let analytics = agent_token(&app, "a-analytics", &["analytics:read"]).await;
    let (s, _, _) = text_get(&app, url, &analytics).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("settings_export")),
        "a refused request never reaches the backend"
    );
    let operator = user_bearer(&app, "olga", auth::Role::Operator, "write");
    let (s, h, body) = text_get(&app, &format!("{url}&kinds=list,%20rule"), &operator).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("differing = true"), "{body}");
    assert_eq!(
        fake.seen.lock().unwrap().last().map(String::as_str),
        Some("settings_export_differing list|rule")
    );
    let disposition = h
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        disposition.starts_with("attachment; filename=\"telltale-settings-differing-2026-"),
        "{disposition}"
    );
    assert_eq!(
        h.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    // `differing=false` is the plain export.
    let (s, _, body) = text_get(&app, "/api/v1/settings/export?differing=false", &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        fake.seen.lock().unwrap().last().map(String::as_str),
        Some("settings_export ")
    );
    // The audit entry says what it was, in counts.
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.export"), None)
        .unwrap();
    let row = rows
        .iter()
        .find(|r| r.detail.contains("\"differing\":true"))
        .unwrap_or_else(|| panic!("{rows:?}"));
    let detail: serde_json::Value = serde_json::from_str(&row.detail).unwrap();
    assert_eq!(detail["overrides"], 1, "{detail}");
    assert_eq!(detail["leftOut"]["shadowed"], 1, "{detail}");
    assert!(rows.iter().all(|r| !r.detail.contains("fake differing")));
    // What the backend refuses is the answer, and is not audited as an export.
    let before = rows.len();
    let (s, _, body) = text_get(&app, &format!("{url}&kinds=bad"), &app.bearer).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, _, body) = text_get(&app, &format!("{url}&kinds=replica"), &app.bearer).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    let after = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.export"), None)
        .unwrap();
    assert_eq!(after.len(), before);
    // A group-restricted token is refused here as it is for the plain export.
    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": ["config:read", "config:write:clients"]});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let restricted = v["token"].as_str().unwrap().to_owned();
    let calls = fake.seen.lock().unwrap().len();
    let (s, _, v) = text_get(&app, url, &restricted).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(fake.seen.lock().unwrap().len(), calls);
}

/// REQ: API-014, OPS-005, NFR-005 (ADR-313) — the export of what differs takes the comparison's one
/// place on the node (it reads the files and every stored row): while another holds it the answer is
/// `503` with `Retry-After` and the backend is not called; the plain export does not wait for it; the
/// place is given back afterwards.
#[tokio::test]
async fn api_014_export_differing_runs_one_at_a_time_with_the_comparison() {
    let (app, fake) = app();
    let url = "/api/v1/settings/export?differing=true";
    let held = app
        .auth
        .write_gate()
        .take_diff_slot()
        .expect("the place is free");
    let (s, headers, body) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(headers.contains_key("retry-after"), "{headers:?}");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.starts_with("settings_export_differing")),
        "not passed on"
    );
    // The plain export is not held back by it.
    let (s, _, body) = text_get(&app, "/api/v1/settings/export", &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    drop(held);
    let (s, _, body) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while app.auth.write_gate().take_diff_slot().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the place is given back");
}

/// A POST of `text` as `bearer` to the import route (`query` is the part after `?`).
async fn import_post(
    app: &TestApp,
    query: &str,
    bearer: &str,
    text: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut req = Request::post(format!("/api/v1/settings/import?{query}"))
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "text/plain");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = app
        .router
        .clone()
        .oneshot(req.body(Body::from(text.to_owned())).unwrap())
        .await
        .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn import_calls(fake: &Fake) -> Vec<String> {
    fake.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("settings_import"))
        .cloned()
        .collect()
}

/// REQ: API-014 (ADR-268, review condition 3) — an import changes the configuration, so it needs the
/// operator role: a viewer and a stranger are refused before the backend is asked; and with no
/// parameter it is a preview, which says so, names the version to send back, and stores nothing.
#[tokio::test]
async fn api_014_import_needs_the_operator_role_and_is_a_preview_by_default() {
    let (app, fake) = app();
    let viewer = user_bearer(&app, "vic", auth::Role::Viewer, "read");
    let (s, _, body) = import_post(&app, "", &viewer, "x", &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let req = Request::post("/api/v1/settings/import")
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
    assert!(
        import_calls(&fake).is_empty(),
        "a refused request never reaches the backend"
    );

    let operator = user_bearer(&app, "olga", auth::Role::Operator, "write");
    let (s, h, body) = import_post(&app, "", &operator, "# a file\n", &[]).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["dryRun"], true, "{v}");
    assert_eq!(v["applied"], false, "{v}");
    assert_eq!(v["configVersion"], 7);
    assert_eq!(v["entries"][0]["outcome"], "add");
    assert_eq!(h.get("etag").and_then(|v| v.to_str().ok()), Some("\"7\""));
    assert_eq!(
        import_calls(&fake),
        ["settings_import apply=false expect=None kinds= by=token:olga (owner: olga)"]
    );
    // `dryRun=true` spelled out, kinds passed on as a list.
    let (s, _, _) = import_post(
        &app,
        "dryRun=true&kinds=client,%20group,,rule",
        &operator,
        "x",
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        import_calls(&fake).last().map(String::as_str),
        Some(
            "settings_import apply=false expect=None kinds=client|group|rule by=token:olga (owner: olga)"
        )
    );
    assert!(
        app.auth
            .state()
            .audit_page(None, 10, Some("settings.import"), None)
            .unwrap()
            .is_empty(),
        "a preview changes nothing and is not audited as an import"
    );
}

/// REQ: API-014 (ADR-268, review condition 9) — an apply is `dryRun=false` AND the preview's
/// version as `If-Match`: without it, or with `*`, nothing is asked of the backend and the answer
/// says to preview first; with it, the backend is asked to apply at that version.
#[tokio::test]
async fn api_014_import_an_apply_needs_the_previews_version() {
    let (app, fake) = app();
    let url_query = "dryRun=false";
    for header in [None, Some("*"), Some("not-a-version")] {
        let h: Vec<(&str, &str)> = header.map(|v| ("if-match", v)).into_iter().collect();
        let (s, _, body) = import_post(&app, url_query, &app.bearer, "x", &h).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{header:?}: {body}");
        assert!(body.contains("invalid_parameter"), "{body}");
    }
    let (s, _, body) = import_post(&app, url_query, &app.bearer, "x", &[("if-match", "")]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(import_calls(&fake), Vec::<String>::new());
    let (s, h, body) =
        import_post(&app, url_query, &app.bearer, "x", &[("if-match", "\"7\"")]).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (v["applied"].clone(), v["dryRun"].clone()),
        (true.into(), false.into()),
        "{v}"
    );
    assert_eq!(h.get("etag").and_then(|v| v.to_str().ok()), Some("\"8\""));
    assert_eq!(import_calls(&fake).len(), 1);
    assert!(import_calls(&fake)[0].starts_with("settings_import apply=true expect=Some(7)"));
}

/// REQ: API-014, AGT-004 (ADR-268, owner decision) — an agent never imports: no token of kind agent
/// gets the route, with any scopes (all of them, and the operator-level ones that let it export),
/// for a preview or an apply, and the backend is never asked. The MCP catalog has no tool for it.
#[tokio::test]
async fn api_014_agents_never_import() {
    let (app, fake) = app();
    let all = [
        "config:read",
        "config:write:rules",
        "config:write:clients",
        "config:write:lists",
        "config:write:upstreams",
        "config:write:groups",
        "ops:anomalies",
        "dhcp:push",
        "cluster:admin",
        "cluster:upgrade",
        "analytics:read",
    ];
    let everything = agent_token(&app, "a-everything", &all).await;
    let exporter = agent_token(&app, "a-exporter", &["config:read", "config:write:rules"]).await;
    for (name, token) in [("everything", &everything), ("exporter", &exporter)] {
        for query in ["", "dryRun=false"] {
            // With the reason an agent must give for any change, so that the handler's own refusal is
            // what answers, not the check of the reason before it.
            let (s, _, body) = import_post(
                &app,
                query,
                token,
                "x",
                &[
                    ("if-match", "7"),
                    ("x-telltale-reason", "a settings import"),
                ],
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{name} {query}: {body}");
        }
    }
    assert!(
        import_calls(&fake).is_empty(),
        "no agent request reached the backend"
    );
    // The same token still exports: the refusal is the import's own.
    let (s, _, v) = text_get(&app, "/api/v1/settings/export", &exporter).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Nothing in the MCP catalog reads or writes settings files.
    let req = Request::post("/mcp")
        .header("authorization", format!("Bearer {everything}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        ))
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).to_lowercase();
    assert!(text.contains("tools"), "the catalog answered: {text}");
    assert!(
        !text.contains("settings/import") && !text.contains("import_settings"),
        "{text}"
    );
    assert!(
        !text.contains("settings_import") && !text.contains("settings/export"),
        "{text}"
    );
}

/// The comparison's lines the fake backend saw.
fn diff_calls(fake: &Fake) -> Vec<String> {
    fake.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("settings_diff"))
        .cloned()
        .collect()
}

/// REQ: OPS-005, API-014 (ADR-287) — the comparison names every device and local name, so it needs
/// the operator role like the export: a viewer is refused before the backend is asked, an operator and
/// an administrator get JSON in camelCase (and the backend is told whether the caller is an
/// administrator, which decides the sections it may name).
#[tokio::test]
async fn ops_005_the_diff_needs_the_operator_role() {
    let (app, fake) = app();
    let url = "/api/v1/settings/diff";
    let viewer = user_bearer(&app, "vic", auth::Role::Viewer, "read");
    let (s, _, body) = text_get(&app, url, &viewer).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("operator"), "{body}");
    let req = Request::get(url).body(Body::empty()).unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        diff_calls(&fake),
        Vec::<String>::new(),
        "a refused request never reaches the backend"
    );
    let operator = user_bearer(&app, "olga", auth::Role::Operator, "write");
    let (s, h, body) = text_get(&app, url, &operator).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        h.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["configVersion"], 7);
    assert_eq!(v["applied"], true);
    assert_eq!(v["reloadPending"], false);
    assert_eq!(v["entries"][0]["state"], "added");
    assert_eq!(v["fileOnly"]["client"], 3);
    assert_eq!(v["counts"]["client"]["same"], 2);
    let (s, _, _) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        diff_calls(&fake),
        ["settings_diff  admin=false", "settings_diff  admin=true"],
        "an operator is not an administrator, an administrator is"
    );
}

/// REQ: OPS-005, API-014, AGT-004 (ADR-287) — an agent token reaches the comparison with
/// `config:read` plus a permission that gives the operator role, never alone, never restricted to a group,
/// and never as an administrator (it is told so).
#[tokio::test]
async fn ops_005_agents_need_config_read_an_operator_role_and_no_group_restriction() {
    let (app, fake) = app();
    let url = "/api/v1/settings/diff";
    let analytics = agent_token(&app, "a-analytics", &["analytics:read"]).await;
    let reader = agent_token(&app, "a-reader", &["config:read"]).await;
    let writer_only = agent_token(&app, "a-writer", &["config:write:rules"]).await;
    let both = agent_token(&app, "a-both", &["config:read", "config:write:rules"]).await;
    for (name, t) in [
        ("analytics", &analytics),
        ("writer", &writer_only),
        ("reader", &reader),
    ] {
        let (s, _, v) = text_get(&app, url, t).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{name}: {v}");
    }
    assert_eq!(
        diff_calls(&fake),
        Vec::<String>::new(),
        "none of those reached the backend"
    );
    let (s, _, v) = text_get(&app, url, &both).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(diff_calls(&fake), ["settings_diff  admin=false"]);
    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": ["config:read", "config:write:clients"]});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let restricted = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = text_get(&app, url, &restricted).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(
        diff_calls(&fake).len(),
        1,
        "a group-restricted token never reaches the backend"
    );
    // Switched off with the agents.
    app.auth.agents().set(false, 120);
    let (s, _, v) = text_get(&app, url, &both).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    app.auth.agents().set(true, 120);
}

/// REQ: OPS-005, API-014, API-006 (ADR-287) — the kinds reach the backend as a list, what it refuses
/// (a kind that cannot be compared, a replica) is the answer, and each comparison is audited as
/// `settings.diff` with counts only: no name, no field.
#[tokio::test]
async fn ops_005_the_diff_passes_kinds_and_refusals_through_and_is_audited_with_counts() {
    let (app, fake) = app();
    let url = "/api/v1/settings/diff";
    let (s, _, body) = text_get(
        &app,
        &format!("{url}?kinds=client,%20record,,rule"),
        &app.bearer,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        diff_calls(&fake).last().map(String::as_str),
        Some("settings_diff client|record|rule admin=true")
    );
    let (s, _, body) = text_get(&app, &format!("{url}?kinds=bad"), &app.bearer).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, _, body) = text_get(&app, &format!("{url}?kinds=replica"), &app.bearer).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("primary"), "{body}");
    let many = vec!["client"; 40].join(",");
    let (s, _, _) = text_get(&app, &format!("{url}?kinds={many}"), &app.bearer).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.diff"), None)
        .unwrap();
    assert_eq!(
        rows.len(),
        1,
        "only the answered request is audited: {rows:?}"
    );
    let row = &rows[0];
    assert_eq!(row.target, "client");
    for needle in [
        "\"rows\":3",
        "\"differences\":1",
        "\"fileOnly\":3",
        "\"applied\":true",
    ] {
        assert!(row.detail.contains(needle), "{needle} in {}", row.detail);
    }
    assert!(
        !row.detail.contains("tv"),
        "no name in the audit entry: {}",
        row.detail
    );
}

/// REQ: OPS-005, NFR-005 (ADR-287) — one comparison at a time on a node: while one holds the place a
/// second gets `503` with `Retry-After` and is not passed on; the place is given back afterwards.
#[tokio::test]
async fn ops_005_the_diff_runs_one_at_a_time() {
    let (app, fake) = app();
    let url = "/api/v1/settings/diff";
    let held = app
        .auth
        .write_gate()
        .take_diff_slot()
        .expect("the place is free");
    let (s, headers, body) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(headers.contains_key("retry-after"), "{headers:?}");
    assert_eq!(diff_calls(&fake), Vec::<String>::new());
    drop(held);
    let (s, _, body) = text_get(&app, url, &app.bearer).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while app.auth.write_gate().take_diff_slot().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the place is given back");
}

/// REQ: API-014 (ADR-268, review condition 6) — one import is checked at a time on a node: a second
/// request while one holds the place gets `503` with `Retry-After`, and is not passed on; a preview
/// counts too (it plans up to 500 entries).
#[tokio::test]
async fn api_014_import_one_plan_at_a_time() {
    let (app, fake) = app();
    let held = app
        .auth
        .write_gate()
        .take_import_slot()
        .expect("the place is free");
    for query in ["", "dryRun=false"] {
        let h: Vec<(&str, &str)> = vec![("if-match", "7")];
        let (s, headers, body) = import_post(&app, query, &app.bearer, "x", &h).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{query}: {body}");
        assert!(headers.contains_key("retry-after"), "{headers:?}");
        assert!(body.contains("unavailable"), "{body}");
    }
    assert_eq!(import_calls(&fake), Vec::<String>::new());
    drop(held);
    let (s, _, body) = import_post(&app, "", &app.bearer, "x", &[]).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // The place is given back when the request is over.
    assert!(app.auth.write_gate().take_import_slot().is_some());
}

/// REQ: API-014 (ADR-268, review condition 6) — the place is held until the work has ended, also
/// when the client has stopped waiting: while its file is still being read, no second one is.
#[tokio::test]
async fn api_014_import_the_place_is_held_until_the_work_ends() {
    for apply in [false, true] {
        let (app, fake) = app();
        let query = if apply { "dryRun=false" } else { "" };
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (finish, may_finish) = std::sync::mpsc::channel();
        *fake.import_work.lock().unwrap() = Some((started, may_finish));
        {
            let first = import_post(&app, query, &app.bearer, "x", &[("if-match", "7")]);
            tokio::pin!(first);
            tokio::select! {
                (s, _, body) = &mut first => panic!("answered before its work ended: {s} {body}"),
                started = has_started => started.unwrap(),
            }
            // The client goes away here: its request is dropped.
        }
        let (s, _, body) = import_post(&app, "", &app.bearer, "x", &[]).await;
        finish.send(()).unwrap();
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "apply={apply}: {body}");
        // And it is given back once the work has ended.
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while app.auth.write_gate().take_import_slot().is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the place is given back");
    }
}

/// REQ: API-014, AGT-003 (ADR-268, review condition 6) — a retried apply with the same
/// Idempotency-Key and the same body gets the first answer (the backend is asked once); the same key
/// for a different body, or another version, is refused; a preview ignores the key.
#[tokio::test]
async fn api_014_import_idempotency_is_keyed_by_the_body_hash() {
    let (app, fake) = app();
    let h = |key: &'static str| vec![("if-match", "7"), ("idempotency-key", key)];
    let (s, _, first) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        "the file A",
        &h("import-key-1"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let (s, headers, again) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        "the file A",
        &h("import-key-1"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert_eq!(
        headers
            .get("idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(again, first);
    assert_eq!(
        import_calls(&fake).len(),
        1,
        "the retry was answered from the record"
    );
    let (s, _, body) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        "the file B",
        &h("import-key-1"),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "another body, the same key: {body}"
    );
    let (s, _, body) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        "the file A",
        &[("if-match", "6"), ("idempotency-key", "import-key-1")],
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "another version, the same key: {body}"
    );
    assert_eq!(import_calls(&fake).len(), 1);
    // A preview with a key is a preview: asked every time.
    for _ in 0..2 {
        let (s, _, _) = import_post(
            &app,
            "",
            &app.bearer,
            "the file A",
            &[("idempotency-key", "import-key-2")],
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(import_calls(&fake).len(), 3);
}

/// REQ: API-014, API-006 (ADR-268, review condition 9) — an applied import is audited as
/// `settings.import` with the counts and the names by kind and the hash of the body, and never the
/// file; a refusal is not audited as an import.
#[tokio::test]
async fn api_014_import_is_audited_with_counts_and_names_never_the_file() {
    let (app, _fake) = app();
    let secret = "UNIQUE-TEXT-OF-THE-FILE-9d41";
    let (s, _, _) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        &format!("# {secret}\n"),
        &[("if-match", "7")],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = import_post(
        &app,
        "dryRun=false",
        &app.bearer,
        "REPLICA",
        &[("if-match", "7")],
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.import"), None)
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].target, "client,group");
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["summary"]["add"], 2, "{d}");
    assert_eq!(d["added"]["client"][0], "tv", "{d}");
    assert_eq!(d["added"]["group"][0], "kids", "{d}");
    assert_eq!(d["configVersion"], 8);
    assert_eq!(
        (d["applied"].clone(), d["saved"].clone()),
        (true.into(), false.into()),
        "{d}"
    );
    assert!(
        d["bodyHash"].as_str().unwrap().starts_with("blake3:"),
        "{d}"
    );
    assert!(d["bytes"].as_u64().unwrap() > 0);
    assert!(
        !rows[0].detail.contains(secret),
        "the file is never in the audit log"
    );
    assert!(
        !rows[0].detail.contains("old"),
        "an entry that was not added is not named as added: {d}"
    );
}

/// REQ: API-014 (ADR-268, review condition 9) — a reload that failed after the change was stored is
/// a `500` whose detail names the saved entries and says it cannot be undone through the API; the
/// audit entry says `saved`, not `applied`; and the answer is not kept for the key.
#[tokio::test]
async fn api_014_import_saved_but_not_applied_is_a_500_that_names_the_entries() {
    let (app, _fake) = app();
    let h = [("if-match", "7"), ("idempotency-key", "import-key-9")];
    let (s, _, body) =
        import_post(&app, "dryRun=false", &app.bearer, "SAVED-NOT-APPLIED", &h).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.contains("saved but couldn't be applied"), "{body}");
    assert!(
        body.contains("group kids") && body.contains("client tv"),
        "{body}"
    );
    assert!(body.contains("can't be undone"), "{body}");
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.import"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(
        (d["applied"].clone(), d["saved"].clone()),
        (false.into(), true.into()),
        "{d}"
    );
    assert!(app.auth.state().idempotent("x", 0).unwrap().is_none());
}

/// REQ: API-014 (ADR-268; review of T47.2, finding 5) — the import route carries its own body limit,
/// `MAX_IMPORT_BODY`, whatever the framework's default is or an outer layer says. The test puts a
/// much lower limit around the whole router, as a changed default would be, and the route still takes
/// a body over it (the innermost limit is the one that counts); a route with no limit of its own is
/// held to the outer one (the control: the test would otherwise pass for any route).
#[tokio::test]
async fn api_014_import_route_carries_its_own_body_limit() {
    use axum::extract::DefaultBodyLimit;
    // The control: how the two layers combine in this version of the framework.
    let plain = Router::new().route(
        "/p",
        axum::routing::post(|body: String| async move { body.len().to_string() }),
    );
    let own = Router::new().route(
        "/p",
        axum::routing::post(|body: String| async move { body.len().to_string() })
            .layer(DefaultBodyLimit::max(10_000)),
    );
    let post = |router: Router, size: usize| async move {
        let req = Request::post("/p")
            .body(Body::from("x".repeat(size)))
            .unwrap();
        router.oneshot(req).await.unwrap().status()
    };
    let outer = || DefaultBodyLimit::max(64);
    assert_eq!(
        post(plain.layer(outer()), 4096).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "the outer limit holds a route that has none of its own"
    );
    assert_eq!(
        post(own.layer(outer()), 4096).await,
        StatusCode::OK,
        "a route's own limit is the one that counts"
    );
    // The import route, under the same outer limit.
    let (app, fake) = app();
    let body = format!("# {}\n", "x".repeat(4096));
    let req = Request::post("/api/v1/settings/import")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "text/plain")
        .body(Body::from(body))
        .unwrap();
    let resp = app
        .router
        .clone()
        .layer(outer())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{resp:?}");
    assert_eq!(import_calls(&fake).len(), 1);
    // And its own limit is MAX_IMPORT_BODY: a body of exactly that size passes the limit (the
    // backend is asked), one byte more does not.
    let at_the_cap = "#".repeat(crate::settings_api::MAX_IMPORT_BODY);
    let (s, _, _) = import_post(&app, "", &app.bearer, &at_the_cap, &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(import_calls(&fake).len(), 2);
    let over = "#".repeat(crate::settings_api::MAX_IMPORT_BODY + 1);
    let (s, _, _) = import_post(&app, "", &app.bearer, &over, &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(import_calls(&fake).len(), 2, "never reaches the backend");
}

/// REQ: API-014, CLU-003 (ADR-268) — what the backend refuses is the answer, as it says it: a
/// replica's conflict with its hint.
#[tokio::test]
async fn api_014_import_passes_the_backends_refusal_through() {
    let (app, _fake) = app();
    for query in ["", "dryRun=false"] {
        let (s, _, body) =
            import_post(&app, query, &app.bearer, "REPLICA", &[("if-match", "7")]).await;
        assert_eq!(s, StatusCode::CONFLICT, "{body}");
        assert!(
            body.contains("replica") && body.contains("primary"),
            "{body}"
        );
    }
}

/// REQ: API-014 (ADR-268, review condition 6) — the body is capped at 2 MiB before anything reads it,
/// and a body that is not UTF-8 is refused: neither reaches the backend.
#[tokio::test]
async fn api_014_import_caps_and_checks_the_body() {
    let (app, fake) = app();
    let big = "x".repeat(crate::settings_api::MAX_IMPORT_BODY + 1);
    let req = Request::post("/api/v1/settings/import")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::from(big))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert!(
        s == StatusCode::BAD_REQUEST || s == StatusCode::PAYLOAD_TOO_LARGE,
        "{s}: {v}"
    );
    let req = Request::post("/api/v1/settings/import")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::from(vec![0xff_u8, 0xfe, b'x']))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(import_calls(&fake), Vec::<String>::new());
}

// ---- API-016 (ADR-271): the remove tools, and where each entry comes from in `get_config`.

/// One managed write a [`RemoveBackend`] was asked for.
#[derive(Debug, Clone, PartialEq)]
struct SeenWrite {
    kind: ManagedKind,
    name: String,
    body: Option<serde_json::Value>,
    dry_run: bool,
    expect: Option<u64>,
}

/// A backend that records every managed write and answers a DELETE the way the real one does
/// (before: the entry, after: nothing, version 5), refuses a dry run when told to, answers an
/// apply with 412 when told the configuration changed, and holds the entries `config/entries`
/// returns (in the order given: a node's own order).
struct RemoveBackend {
    inner: Fake,
    writes: Mutex<Vec<SeenWrite>>,
    refuse: Mutex<Option<(crate::problem::Code, String)>>,
    stale: std::sync::atomic::AtomicBool,
    entries: Mutex<Vec<ConfigEntry>>,
    entries_fail: std::sync::atomic::AtomicBool,
    /// The `kind` of each read of the entries, in order (`None`: every kind).
    asked: Mutex<Vec<Option<String>>>,
    /// The `simulate` options of each managed write, in order.
    simulated: Mutex<Vec<Option<crate::SimulateOpts>>>,
    /// The zones `GET /api/v1/zones` lists.
    zones: Mutex<Vec<crate::model::ZoneInfo>>,
    /// `[access]` as the configuration files make it (what a revert goes back to), when known.
    file_access: Mutex<Option<telltale_config::AccessConfig>>,
    /// The rows `GET /api/v1/system/sinks` lists.
    sinks: Mutex<Vec<crate::model::SystemSinkRow>>,
    /// What an apply (not a dry run) is refused with, when set (a full data volume, say).
    apply_refuse: Mutex<Option<Problem>>,
}

impl RemoveBackend {
    fn new() -> Self {
        Self {
            inner: Fake::default(),
            writes: Mutex::new(Vec::new()),
            refuse: Mutex::new(None),
            stale: std::sync::atomic::AtomicBool::new(false),
            entries: Mutex::new(Vec::new()),
            entries_fail: std::sync::atomic::AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
            simulated: Mutex::new(Vec::new()),
            zones: Mutex::new(Vec::new()),
            file_access: Mutex::new(None),
            sinks: Mutex::new(Vec::new()),
            apply_refuse: Mutex::new(None),
        }
    }

    fn writes(&self) -> Vec<SeenWrite> {
        self.writes.lock().unwrap().clone()
    }

    fn refusing(&self, code: crate::problem::Code, detail: &str) {
        *self.refuse.lock().unwrap() = Some((code, detail.to_owned()));
    }
}

impl Backend for RemoveBackend {
    fake_reads!();
    fn config_entries(&self, kind: Option<&str>) -> Vec<ConfigEntry> {
        self.asked.lock().unwrap().push(kind.map(str::to_owned));
        assert!(
            !self.entries_fail.load(std::sync::atomic::Ordering::SeqCst),
            "a test read of the entries that fails"
        );
        self.entries
            .lock()
            .unwrap()
            .iter()
            .filter(|e| kind.is_none_or(|k| k == e.kind))
            .cloned()
            .collect()
    }
    fn config_version(&self) -> u64 {
        5
    }
    fn system_sinks(&self) -> crate::model::SystemSinksView {
        crate::model::SystemSinksView {
            items: self.sinks.lock().unwrap().clone(),
            missing_nodes: Vec::new(),
        }
    }
    fn zones(&self) -> Vec<crate::model::ZoneInfo> {
        self.zones.lock().unwrap().clone()
    }
    fn access_in_files(&self) -> Option<telltale_config::AccessConfig> {
        self.file_access.lock().unwrap().clone()
    }
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        self.writes.lock().unwrap().push(SeenWrite {
            kind: w.kind,
            name: w.name.clone(),
            body: w.body.clone(),
            dry_run: w.dry_run,
            expect: w.expect,
        });
        self.simulated.lock().unwrap().push(w.simulate.clone());
        let refusal = self
            .refuse
            .lock()
            .unwrap()
            .clone()
            .filter(|_| w.dry_run)
            .map(|(code, detail)| Problem::new(code, detail))
            .or_else(|| {
                (!w.dry_run)
                    .then(|| self.apply_refuse.lock().unwrap().clone())
                    .flatten()
            });
        let stale = !w.dry_run && self.stale.load(std::sync::atomic::Ordering::SeqCst);
        let applied = !w.dry_run;
        let name = w.name;
        Box::pin(async move {
            if let Some(p) = refusal {
                return Err(p);
            }
            if stale {
                return Err(Problem::new(
                    crate::problem::Code::VersionConflict,
                    "the configuration changed since the plan",
                ));
            }
            Ok(serde_json::from_value(serde_json::json!({
                "applied": applied, "configVersion": 5,
                "before": {"name": name}, "after": null,
                "impact": "What was stored through the API or UI under this name is removed.",
                "warnings": []
            }))
            .unwrap())
        })
    }
}

/// The five remove tools: (tool, its name argument, the scope it needs, the write it is).
const REMOVE_TOOLS: [(&str, &str, &str, ManagedKind); 5] = [
    (
        "plan_remove_upstream",
        "name",
        "config:write:upstreams",
        ManagedKind::Upstream,
    ),
    (
        "plan_remove_upstream_group",
        "name",
        "config:write:upstreams",
        ManagedKind::UpstreamGroup,
    ),
    (
        "plan_remove_list",
        "name",
        "config:write:lists",
        ManagedKind::List,
    ),
    (
        "plan_remove_group",
        "name",
        "config:write:groups",
        ManagedKind::Group,
    ),
    (
        "plan_remove_forward",
        "domain",
        "config:write:forwards",
        ManagedKind::Forward,
    ),
];

/// The arguments of a remove tool for `name`.
fn remove_args(arg: &str, name: &str) -> serde_json::Value {
    let mut a = serde_json::json!({ "reason": "an API-016 test" });
    a[arg] = serde_json::json!(name);
    a
}

/// The plans `list_plans` shows `bearer`.
async fn plans_of(app: &TestApp, bearer: &str) -> Vec<serde_json::Value> {
    let v = mcp_call(app, bearer, "list_plans", serde_json::json!({})).await;
    v["result"]["structuredContent"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// REQ: API-016, AGT-007 (ADR-271) — a remove plan is made with the dry run of the REST DELETE and
/// applied with the version it was made at, with the agent's own scope and nothing else: the agent
/// that may change lists plans a list's removal and not a group's (the answer names the scope, and
/// the backend is not asked); applying twice writes once; the applied change is audited with the
/// reason.
#[tokio::test]
async fn api_016_a_remove_plan_is_made_and_applied_with_the_agents_own_scope() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tidy", &["config:write:lists"]).await;
    let made = mcp_call(&app, &agent, "plan_remove_list", remove_args("name", "ads")).await;
    assert_eq!(made["result"]["isError"], false, "{made}");
    let plan = &made["result"]["structuredContent"];
    assert_eq!(plan["state"], "ready", "{made}");
    assert!(
        plan["summary"].as_str().is_some_and(|s| s.contains("ads")),
        "{made}"
    );
    assert_eq!(plan["preview"]["before"]["name"], "ads", "{made}");
    assert!(plan["preview"]["after"].is_null(), "{made}");
    let id = plan["planId"].as_str().unwrap().to_owned();
    assert_eq!(
        backend.writes(),
        vec![SeenWrite {
            kind: ManagedKind::List,
            name: "ads".into(),
            body: None,
            dry_run: true,
            expect: None,
        }],
        "the dry run of a DELETE, nothing else"
    );

    // Another kind of entry is another scope: refused by the route, the backend not asked.
    let denied = mcp_call(
        &app,
        &agent,
        "plan_remove_group",
        remove_args("name", "kids"),
    )
    .await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert!(
        denied.to_string().contains("config:write:groups"),
        "the answer names the scope: {denied}"
    );
    assert_eq!(backend.writes().len(), 1, "{denied}");

    // Applied at the version the plan was made at.
    let apply = || {
        mcp_call(
            &app,
            &agent,
            "apply_plan",
            serde_json::json!({ "planId": id }),
        )
    };
    let v = apply().await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(v["result"]["structuredContent"]["state"], "applied", "{v}");
    let writes = backend.writes();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(
        (writes[1].dry_run, writes[1].expect, writes[1].body.as_ref()),
        (false, Some(5), None),
        "{writes:?}"
    );
    // The same plan applied again writes nothing more.
    let v = apply().await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(backend.writes().len(), 2, "{v}");

    // The audit log has it, with the reason.
    let (s, _, v) = get(&app, "/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let row = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "list.delete")
        .unwrap_or_else(|| panic!("no list.delete in the audit log: {v}"));
    assert_eq!(row["target"], "ads", "{row}");
    assert_eq!(row["reason"], "an API-016 test", "{row}");
}

/// REQ: API-016, AGT-007 (ADR-271) — what the REST DELETE refuses comes back as no plan, with the
/// backend's own text: the only member of a group, a group still in use, a forward a config file
/// defines, a cluster whose configuration comes from Git. Nothing is stored (`list_plans` is
/// empty), for every one of the five tools.
#[tokio::test]
async fn api_016_a_refusal_of_the_backend_comes_back_as_no_plan() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let scopes: Vec<&str> = REMOVE_TOOLS.iter().map(|t| t.2).collect();
    let agent = agent_token(&app, "tidy", &scopes).await;
    let refusals = [
        (
            crate::problem::Code::InvalidConfig,
            "`ucg` is the only upstream in upstream group `lab`",
        ),
        (
            crate::problem::Code::Conflict,
            "`corp.example` is defined in the config files",
        ),
        (
            crate::problem::Code::GitopsManaged,
            "this cluster's configuration comes from Git",
        ),
    ];
    for (code, detail) in refusals {
        backend.refusing(code, detail);
        for (tool, arg, _, _) in REMOVE_TOOLS {
            let v = mcp_call(&app, &agent, tool, remove_args(arg, "x")).await;
            assert_eq!(v["result"]["isError"], true, "{tool}: {v}");
            let said = &v["result"]["structuredContent"];
            assert_eq!(said["planned"], false, "{tool}: {v}");
            assert!(
                said["error"]["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains(detail)),
                "{tool}: the backend's text: {v}"
            );
        }
    }
    assert!(
        plans_of(&app, &agent).await.is_empty(),
        "a refused dry run stores no plan"
    );
}

/// REQ: API-016, AGT-004 (ADR-271) — a token restricted to a group runs none of the five tools:
/// the route refuses it (these routes are not for a group's token), and the backend is not asked.
#[tokio::test]
async fn api_016_a_group_restricted_token_runs_no_remove_tool() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let scopes: Vec<&str> = REMOVE_TOOLS.iter().map(|t| t.2).collect();
    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": scopes});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let restricted = v["token"].as_str().unwrap().to_owned();
    for (tool, arg, _, _) in REMOVE_TOOLS {
        let v = mcp_call(&app, &restricted, tool, remove_args(arg, "x")).await;
        assert_eq!(v["result"]["isError"], true, "{tool}: {v}");
        assert!(
            v.to_string().contains("restricted"),
            "{tool}: the refusal says why: {v}"
        );
    }
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
}

/// REQ: API-016, AGT-007 (ADR-271) — with `[agents] require_approval` a remove plan waits for an
/// operator: it is `pending`, applying it is refused and writes nothing, and once an operator
/// approves it, it is applied.
#[tokio::test]
async fn api_016_require_approval_makes_a_remove_plan_pending() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    app.auth.agents().set_require_approval(true);
    let agent = agent_token(&app, "tidy", &["config:write:groups"]).await;
    let made = mcp_call(
        &app,
        &agent,
        "plan_remove_group",
        remove_args("name", "kids"),
    )
    .await;
    assert_eq!(made["result"]["isError"], false, "{made}");
    assert_eq!(made["result"]["structuredContent"]["state"], "pending");
    let id = made["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    let apply = || {
        mcp_call(
            &app,
            &agent,
            "apply_plan",
            serde_json::json!({ "planId": id }),
        )
    };
    let v = apply().await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(backend.writes().len(), 1, "only the dry run: {v}");
    let req = Request::post(format!("/api/v1/plans/{id}/approve"))
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("x-telltale-reason", "looked at the preview")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = apply().await;
    assert_eq!(v["result"]["structuredContent"]["state"], "applied", "{v}");
    assert_eq!(backend.writes().len(), 2);
}

/// REQ: API-016, CLU-013 (ADR-271) — an agent plans the removal of the upstream group `default`
/// only where a person approves each plan: without `require_approval` the tool says so and stores
/// no plan (the backend is not asked, not even a dry run); with it the plan is `pending`. The gate
/// is for that one name of that one tool: another group, another kind of entry named `default`
/// and a name that only looks like it are planned as any removal is, and the name with spaces
/// around it is the same name.
#[tokio::test]
async fn api_016_the_default_upstream_group_needs_an_approved_plan() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(
        &app,
        "tidy",
        &["config:write:upstreams", "config:write:groups"],
    )
    .await;
    for name in ["default", "  default  "] {
        let v = mcp_call(
            &app,
            &agent,
            "plan_remove_upstream_group",
            remove_args("name", name),
        )
        .await;
        assert_eq!(v["result"]["isError"], true, "{name:?}: {v}");
        let said = v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert_eq!(
            said,
            "plan_remove_upstream_group: queries that match no route use the upstream group `default`, so agents may plan its removal only when an operator approves each plan ([agents] require_approval = true)",
            "{name:?}: the reason and how to allow it, nothing more: {v}"
        );
    }
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
    assert!(
        plans_of(&app, &agent).await.is_empty(),
        "the gate stored a plan"
    );

    // Any other name, and the client group called `default`, are planned as usual.
    for (tool, name) in [
        ("plan_remove_upstream_group", "edge"),
        ("plan_remove_upstream_group", "default2"),
        ("plan_remove_group", "default"),
    ] {
        let v = mcp_call(&app, &agent, tool, remove_args("name", name)).await;
        assert_eq!(v["result"]["isError"], false, "{tool} {name}: {v}");
        assert_eq!(v["result"]["structuredContent"]["state"], "ready", "{v}");
    }
    assert_eq!(backend.writes().len(), 3);

    // With approval on, the plan is made, and waits for a person.
    app.auth.agents().set_require_approval(true);
    let v = mcp_call(
        &app,
        &agent,
        "plan_remove_upstream_group",
        remove_args("name", "default"),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(v["result"]["structuredContent"]["state"], "pending", "{v}");
    assert_eq!(backend.writes().len(), 4);
}

/// REQ: UPS-007, API-016 (ADR-273, ADR-271) — the REST DELETE of the upstream group `default` is
/// refused, a dry run too, so the tool `plan_remove_upstream_group` comes back as no plan with the
/// backend's own sentence and nothing is stored, for the name with spaces around it as well. The
/// backend here is the one that refuses; the request reaches it when the tool's own rule for that
/// name (ADR-271) lets it through, as for any name.
#[tokio::test]
async fn ups_007_a_removal_plan_for_default_is_no_plan_with_the_backends_text() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let who = agent_token(&app, "tidy", &["config:write:upstreams"]).await;
    let sentence = "the upstream group `default` takes the queries no route matches, so it can't be removed: change its members instead";
    backend.refusing(crate::problem::Code::InvalidConfig, sentence);
    // Without the tool's own rule satisfied, it answers first (the backend isn't asked): no plan either.
    let v = mcp_call(
        &app,
        &who,
        "plan_remove_upstream_group",
        remove_args("name", "default"),
    )
    .await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(
        plans_of(&app, &who).await.is_empty(),
        "the tool's own answer stores no plan"
    );
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
    // Where the tool's own rule lets the request through, the backend's sentence is the answer.
    app.auth.agents().set_require_approval(true);
    for name in ["default", "  default  "] {
        let v = mcp_call(
            &app,
            &who,
            "plan_remove_upstream_group",
            remove_args("name", name),
        )
        .await;
        assert_eq!(v["result"]["isError"], true, "{name:?}: {v}");
        let said = &v["result"]["structuredContent"];
        assert_eq!(said["planned"], false, "{name:?}: {v}");
        assert_eq!(said["error"]["detail"], sentence, "{name:?}: {v}");
    }
    assert!(
        plans_of(&app, &who).await.is_empty(),
        "a refused dry run stores no plan"
    );
    assert!(
        backend.writes().iter().all(|w| w.dry_run),
        "{:?}",
        backend.writes()
    );
}

/// REQ: API-016, AGT-007 (ADR-271) — a remove plan made before the configuration changed is
/// refused at apply (412), the plan is `stale` and the answer says to make it again.
#[tokio::test]
async fn api_016_a_remove_plan_goes_stale_when_the_configuration_changed() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tidy", &["config:write:upstreams"]).await;
    let made = mcp_call(
        &app,
        &agent,
        "plan_remove_upstream",
        remove_args("name", "ucg"),
    )
    .await;
    assert_eq!(made["result"]["isError"], false, "{made}");
    let id = made["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    backend
        .stale
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let v = mcp_call(
        &app,
        &agent,
        "apply_plan",
        serde_json::json!({ "planId": id }),
    )
    .await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    let said = &v["result"]["structuredContent"];
    assert_eq!(said["state"], "stale", "{v}");
    assert!(
        said["hint"].as_str().is_some_and(|h| h.contains("again")),
        "{v}"
    );
}

/// An entry as `config/entries` returns it.
fn entry(kind: &str, name: &str, source: &str) -> ConfigEntry {
    ConfigEntry {
        kind: kind.into(),
        name: name.into(),
        source: source.into(),
        definition: (source != "hidden")
            .then(|| serde_json::json!({"name": name, "members": ["secret-member"]})),
        credentials: None,
    }
}

/// REQ: API-016, API-002 (ADR-271) — `get_config` for groups, lists and upstreams also says where
/// each entry comes from: `entries`, one `{kind, name, source}` per entry (no definition), kinds
/// in a fixed order (the upstreams of an `upstreams` read before its upstream groups) and each
/// kind in the node's own order; an entry the files define and a hidden one are there with their
/// source, a hidden one though the section's own list lacks it; the section's own result is as it
/// was (`lists.items[].source` is still where the list comes from). Sections without entries have
/// none. A token with `config:read` alone reads it.
#[tokio::test]
async fn api_016_get_config_says_where_each_entry_comes_from() {
    let backend = Arc::new(RemoveBackend::new());
    *backend.entries.lock().unwrap() = vec![
        entry("upstream_group", "zeta", "file"),
        entry("list", "quiet", "hidden"),
        entry("upstream", "ucg", "added"),
        entry("group", "kids", "override"),
        entry("router", "udm", "file"),
        entry("upstream", "dns9", "file"),
        entry("list", "ads", "file"),
        entry("upstream_group", "alpha", "hidden"),
    ];
    let app = app_over(Arc::clone(&backend) as Shared);
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    let slim = |kind: &str, name: &str, source: &str| serde_json::json!({"kind": kind, "name": name, "source": source});
    let read = |section: &str| {
        mcp_call(
            &app,
            &reader,
            "get_config",
            serde_json::json!({ "section": section }),
        )
    };
    let v = read("upstreams").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let got = &v["result"]["structuredContent"];
    assert_eq!(
        got["entries"],
        serde_json::json!([
            slim("upstream", "ucg", "added"),
            slim("upstream", "dns9", "file"),
            slim("upstream_group", "zeta", "file"),
            slim("upstream_group", "alpha", "hidden"),
        ]),
        "{v}"
    );
    assert!(
        !v.to_string().contains("secret-member"),
        "no definition: {v}"
    );
    assert!(got["upstreams"]["items"].is_array(), "{v}");
    assert!(got["system"].is_object(), "{v}");
    assert_eq!(got["missingNodes"], serde_json::json!([]), "{v}");

    let v = read("lists").await;
    let got = &v["result"]["structuredContent"];
    assert_eq!(
        got["entries"],
        serde_json::json!([slim("list", "quiet", "hidden"), slim("list", "ads", "file")]),
        "{v}"
    );
    assert_eq!(
        got["lists"]["items"][0]["source"], "inline",
        "the list's own source is what it was: {v}"
    );
    let v = read("groups").await;
    assert_eq!(
        v["result"]["structuredContent"]["entries"],
        serde_json::json!([slim("group", "kids", "override")]),
        "{v}"
    );
    for section in ["clients", "records", "zones", "forwards"] {
        let v = read(section).await;
        assert!(
            v["result"]["structuredContent"].get("entries").is_none(),
            "{section}: {v}"
        );
    }
    // What the backend was asked: one read for each section that has entries, filtered to its
    // one kind (lists, groups) or taking every row for two kinds (upstreams); none for the rest.
    assert_eq!(
        *backend.asked.lock().unwrap(),
        [None, Some("list".to_owned()), Some("group".to_owned())],
        "the reads of the entries, in the order the sections were read"
    );

    // A token without `config:read` reads neither the section nor the entries.
    let blind = agent_token(&app, "blind", &["analytics:read"]).await;
    let v = mcp_call(
        &app,
        &blind,
        "get_config",
        serde_json::json!({"section": "lists"}),
    )
    .await;
    let got = &v["result"]["structuredContent"];
    assert!(got["lists"]["error"].is_object(), "{v}");
    assert!(got["entries"]["error"].is_object(), "{v}");
}

/// REQ: API-016, API-002, FLT-004 (ADR-271, ADR-261) — no credential of an upstream, a list or a
/// group reaches `get_config` through `entries`, whatever the definitions hold, and a row has no
/// other key than its kind, name and source.
#[tokio::test]
async fn api_016_get_config_entries_show_no_credentials() {
    let app = app_over(Arc::new(CredBackend {
        inner: Fake::default(),
    }));
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    for section in ["upstreams", "lists", "groups"] {
        let v = mcp_call(
            &app,
            &reader,
            "get_config",
            serde_json::json!({ "section": section }),
        )
        .await;
        assert_eq!(v["result"]["isError"], false, "{section}: {v}");
        assert_no_secret(section, &v.to_string());
        let rows = v["result"]["structuredContent"]["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("{section}: no entries: {v}"));
        assert!(!rows.is_empty(), "{section}: {v}");
        for row in rows {
            let mut keys: Vec<&str> = row
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, ["kind", "name", "source"], "{section}: {row}");
        }
    }
}

/// REQ: API-016, CLU-004 (ADR-271) — when the read of the entries fails, `get_config` keeps its
/// section and says so under `entries`; it is not an error of the call, and `missingNodes` is
/// there as before.
#[tokio::test]
async fn api_016_get_config_keeps_the_section_when_the_entries_call_fails() {
    let backend = Arc::new(RemoveBackend::new());
    backend
        .entries_fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let app = app_over(Arc::clone(&backend) as Shared);
    let reader = agent_token(&app, "reader", &["config:read"]).await;
    for section in ["lists", "upstreams"] {
        let v = mcp_call(
            &app,
            &reader,
            "get_config",
            serde_json::json!({ "section": section }),
        )
        .await;
        let got = &v["result"]["structuredContent"];
        assert_eq!(v["result"]["isError"], false, "{section}: {v}");
        assert!(got[section]["items"].is_array(), "{section}: {v}");
        assert!(got["entries"]["error"].is_object(), "{section}: {v}");
        assert_eq!(got["missingNodes"], serde_json::json!([]), "{section}: {v}");
    }
}

/// REQ: API-016, AGT-009 (ADR-271) — `entries` is bounded like the section's own rows: at most
/// `MAX_ROWS` rows, kinds in their order, and when rows are left out the answer says how many
/// there are (`entriesTruncated`, `entriesTotal`). Without the bound a large configuration filled
/// the 32 KiB an answer holds with `entries` (it is read first), and the section and the system
/// information fell off the end with no way to page. At the cap exactly nothing is said.
#[tokio::test]
async fn api_016_get_config_entries_stop_at_the_row_cap_and_the_section_stays() {
    let cap = usize::try_from(crate::mcp::MAX_ROWS).unwrap_or(usize::MAX);
    let brief = |v: &serde_json::Value| v.to_string().chars().take(600).collect::<String>();
    let backend = Arc::new(RemoveBackend::new());
    // Far more rows than 32 KiB holds, and a row of a kind the section does not show.
    let mut rows: Vec<ConfigEntry> = (0..3000)
        .map(|i| entry("list", &format!("list-{i:04}"), "file"))
        .collect();
    rows.push(entry("router", "udm", "file"));
    *backend.entries.lock().unwrap() = rows;
    let app = app_over(Arc::clone(&backend) as Shared);
    let reader = agent_token(&app, "reader", &["config:read", "analytics:read"]).await;
    let read = |section: &str| {
        mcp_call(
            &app,
            &reader,
            "get_config",
            serde_json::json!({ "section": section }),
        )
    };

    let v = read("lists").await;
    assert_eq!(v["result"]["isError"], false, "{}", brief(&v));
    assert_eq!(
        v["result"]["content"].as_array().map(Vec::len),
        Some(1),
        "the answer was cut: {}",
        brief(&v)
    );
    let got = &v["result"]["structuredContent"];
    let rows = got["entries"].as_array().unwrap();
    assert_eq!(rows.len(), cap, "{}", brief(&v));
    assert_eq!(
        rows[0],
        serde_json::json!({"kind": "list", "name": "list-0000", "source": "file"})
    );
    assert_eq!(rows[cap - 1]["name"], format!("list-{:04}", cap - 1));
    assert_eq!(got["entriesTruncated"], true, "{}", brief(&v));
    assert_eq!(got["entriesTotal"], 3000, "{}", brief(&v));
    assert!(got["lists"]["items"].is_array(), "{}", brief(&v));
    assert!(
        got["system"].is_object() && got["system"].get("error").is_none(),
        "{}",
        brief(&v)
    );

    // Exactly at the cap: all the rows, and nothing said.
    *backend.entries.lock().unwrap() = (0..cap)
        .map(|i| entry("list", &format!("list-{i:04}"), "file"))
        .collect();
    let v = read("lists").await;
    let got = &v["result"]["structuredContent"];
    assert_eq!(got["entries"].as_array().map(Vec::len), Some(cap));
    assert!(
        got.get("entriesTruncated").is_none() && got.get("entriesTotal").is_none(),
        "{}",
        brief(&v)
    );

    // Two kinds: the cut falls after the sort, so the upstreams come before the groups.
    let ups = cap - 50;
    let mut rows: Vec<ConfigEntry> = (0..100)
        .map(|i| entry("upstream_group", &format!("grp-{i:03}"), "override"))
        .collect();
    rows.extend((0..ups).map(|i| entry("upstream", &format!("up-{i:03}"), "added")));
    *backend.entries.lock().unwrap() = rows;
    let v = read("upstreams").await;
    let got = &v["result"]["structuredContent"];
    let rows = got["entries"].as_array().unwrap();
    assert_eq!(rows.len(), cap, "{}", brief(&v));
    assert!(
        rows[..ups].iter().all(|r| r["kind"] == "upstream")
            && rows[ups..].iter().all(|r| r["kind"] == "upstream_group"),
        "{}",
        brief(&v)
    );
    assert_eq!(got["entriesTotal"], ups + 100, "{}", brief(&v));
    assert_eq!(got["entriesTruncated"], true, "{}", brief(&v));
}

/// REQ: API-016, CLU-004 (ADR-271) — whether a `get_config` call failed is decided by its own reads
/// alone, as before `entries` existed: the entries are an addition, and a read of them that
/// answered does not turn a call whose section and system information both failed into a success.
/// With the system information readable (`analytics:read`) the call is no error.
#[tokio::test]
async fn api_016_get_config_is_an_error_when_only_its_entries_were_read() {
    let backend = Arc::new(RemoveBackend::new());
    *backend.entries.lock().unwrap() = vec![entry("list", "ads", "file")];
    backend
        .inner
        .lists_down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let app = app_over(Arc::clone(&backend) as Shared);
    let args = serde_json::json!({ "section": "lists" });

    // `config:read` alone: the section read fails, the system read is refused, the entries answer.
    let narrow = agent_token(&app, "narrow", &["config:read"]).await;
    let v = mcp_call(&app, &narrow, "get_config", args.clone()).await;
    let got = &v["result"]["structuredContent"];
    assert!(got["lists"]["error"].is_object(), "{v}");
    assert!(got["system"]["error"].is_object(), "{v}");
    assert_eq!(got["entries"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(
        v["result"]["isError"], true,
        "the entries alone are no success: {v}"
    );

    // With `analytics:read` the system information answers: the call is no error.
    let wide = agent_token(&app, "wide", &["config:read", "analytics:read"]).await;
    let v = mcp_call(&app, &wide, "get_config", args).await;
    let got = &v["result"]["structuredContent"];
    assert!(got["lists"]["error"].is_object(), "{v}");
    assert!(got["system"].get("error").is_none(), "{v}");
    assert_eq!(v["result"]["isError"], false, "{v}");
}

/// REQ: API-016, OBS-024 (ADR-271) — the remove plan tools pass `simulate` on to the dry run of the
/// DELETE as the other plan tools do: a window asked for is the window of the dry run (and not
/// an automatic one), and with none asked the plan asks for the automatic one.
#[tokio::test]
async fn api_016_a_remove_plan_passes_simulate_to_the_dry_run() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tidy", &["config:write:lists", "querylog:read"]).await;
    let mut asked = remove_args("name", "ads");
    asked["simulate"] = serde_json::json!("24h");
    let v = mcp_call(&app, &agent, "plan_remove_list", asked).await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let v = mcp_call(&app, &agent, "plan_remove_list", remove_args("name", "ads")).await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let seen = backend.simulated.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let first = seen[0].clone().expect("a window was asked for");
    assert_eq!(
        (first.window.as_deref(), first.auto),
        (Some("24h"), false),
        "{seen:?}"
    );
    let second = seen[1].clone().expect("the automatic one is asked for");
    assert_eq!((second.window, second.auto), (None, true), "{seen:?}");
}

/// REQ: UPS-014, AGT-007 (ADR-277) — a backend that records the failover tests it was asked to
/// start and answers the way the real one does: a start says the configuration version it was
/// checked against, and a dry run starts nothing.
struct FailoverBackend {
    inner: Fake,
    starts: Mutex<Vec<crate::FailoverTestWrite>>,
}

impl Backend for FailoverBackend {
    fake_reads!();
    fn config_version(&self) -> u64 {
        9
    }
    fn failover_test_start(
        &self,
        node: &str,
        w: crate::FailoverTestWrite,
    ) -> BoxFuture<Result<crate::model::FailoverTestStart, Problem>> {
        self.starts.lock().unwrap().push(w.clone());
        let out = crate::model::FailoverTestStart {
            id: if w.dry_run {
                String::new()
            } else {
                "ft1-aaaaaaaa".into()
            },
            node: node.to_owned(),
            group: w.group,
            dry_run: w.dry_run,
            for_secs: w.for_secs,
            preview: "For 30 seconds the group asks its backups first.".into(),
            probes: w.probes,
            probes_only: w.probes_only,
            ..Default::default()
        };
        Box::pin(async move { Ok(out) })
    }
}

/// REQ: UPS-014, AGT-001, AGT-007 (ADR-277) — `plan_failover_test` makes a plan: its dry run is the
/// REST start with `dryRun`, it keeps the configuration version the dry run reports (a plan
/// without one is refused), and applying it starts the test once, with the reason.
#[tokio::test]
async fn ups_014_a_failover_test_plan_is_made_and_applied() {
    let backend = Arc::new(FailoverBackend {
        inner: Fake::default(),
        starts: Mutex::new(Vec::new()),
    });
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tester", &["ops:failover_test", "analytics:read"]).await;
    let args = serde_json::json!({
        "node": "local", "group": "default", "forSecs": 30, "probesOnly": true,
        "reason": "do the backups answer?"
    });
    let made = mcp_call(&app, &agent, "plan_failover_test", args.clone()).await;
    assert_eq!(made["result"]["isError"], false, "{made}");
    let plan = &made["result"]["structuredContent"];
    assert_eq!(plan["state"], "ready", "{made}");
    assert_eq!(plan["preview"]["configVersion"], 9, "{made}");
    assert_eq!(plan["preview"]["probesOnly"], true, "{made}");
    let id = plan["planId"].as_str().unwrap().to_owned();
    let seen = backend.starts.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].dry_run && seen[0].probes_only && seen[0].for_secs == 30);
    // Agent tools without the permission can't plan one: the dry run is the same route.
    let bare = agent_token(&app, "bare", &["analytics:read", "ops:drill"]).await;
    let denied = mcp_call(&app, &bare, "plan_failover_test", args).await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert_eq!(backend.starts.lock().unwrap().len(), 1, "{denied}");
    // The plan's apply starts it, once.
    let applied = mcp_call(
        &app,
        &agent,
        "apply_plan",
        serde_json::json!({ "planId": id }),
    )
    .await;
    assert_eq!(applied["result"]["isError"], false, "{applied}");
    let seen = backend.starts.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(!seen[1].dry_run && seen[1].probes_only, "{seen:?}");
    assert_eq!(seen[1].reason, "do the backups answer?", "{seen:?}");
}

/// REQ: CLU-014, AGT-007 — a backend whose drill answers a dry run the way the real node does: it
/// says what it would do, and the configuration version is the backend's own.
struct DrillBackend {
    inner: Fake,
}

impl Backend for DrillBackend {
    fake_reads!();
    fn config_version(&self) -> u64 {
        9
    }
    fn drill(
        &self,
        node: &str,
        w: crate::DrillWrite,
    ) -> BoxFuture<Result<crate::model::DrillStart, Problem>> {
        let out = crate::model::DrillStart {
            node: node.to_owned(),
            dry_run: matches!(w, crate::DrillWrite::Start { dry_run: true, .. }),
            preview: "For 30 seconds the node stops answering the group iot.".into(),
            ..Default::default()
        };
        Box::pin(async move { Ok(out) })
    }
}

/// REQ: CLU-014, AGT-001, AGT-007 — `plan_failover_drill` makes a plan: its dry run is the REST
/// start with `dryRun`, it keeps the configuration version the dry run reports (a plan without one
/// is refused), and a drill's answer to the REST start says that version too.
#[tokio::test]
async fn clu_014_a_failover_drill_plan_is_made_and_keeps_the_config_version() {
    let backend = Arc::new(DrillBackend {
        inner: Fake::default(),
    });
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tester", &["ops:drill", "analytics:read"]).await;
    let made = mcp_call(
        &app,
        &agent,
        "plan_failover_drill",
        serde_json::json!({"group": "iot", "forSecs": 30, "reason": "does the second server work?"}),
    )
    .await;
    assert_eq!(made["result"]["isError"], false, "{made}");
    let plan = &made["result"]["structuredContent"];
    assert_eq!(plan["state"], "ready", "{made}");
    assert_eq!(plan["preview"]["configVersion"], 9, "{made}");
    // The REST start says the version too, on a dry run and on a start.
    let body =
        r#"{"targets":{"group":"iot"},"forSecs":30,"reason":"does the second server work?"}"#;
    for (query, status) in [("?dryRun=true", StatusCode::OK), ("", StatusCode::CREATED)] {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/nodes/local/drill{query}"))
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, status, "{query}: {v}");
        assert_eq!(v["configVersion"], 9, "{query}: {v}");
    }
}

// ---- API-002, OPS-005, AGT-009 (ADR-284): the cluster-shared configuration endpoints.

/// The settings only an administrator writes.
const ADMIN_SETTINGS_PATHS: [&str; 10] = [
    "/api/v1/dnssec/default",
    "/api/v1/access/default",
    "/api/v1/agents-settings/default",
    "/api/v1/updates-settings/default",
    "/api/v1/probe-settings/default",
    "/api/v1/drill-settings/default",
    "/api/v1/clients-settings/default",
    "/api/v1/filter-settings/default",
    "/api/v1/kubernetes-settings/default",
    "/api/v1/anomaly-settings/default",
];

/// The settings and zones an operator writes.
const OPERATOR_SETTINGS_PATHS: [&str; 7] = [
    "/api/v1/special/default",
    "/api/v1/slo-settings/default",
    "/api/v1/upstream-check/default",
    "/api/v1/local-settings/default",
    "/api/v1/identify-settings/default",
    "/api/v1/alerts/settings/default",
    "/api/v1/zones/home.example.com",
];

/// A write request as `bearer`.
fn write_as(bearer: &str, method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .body(Body::from(if method == "PUT" { "{}" } else { "" }))
        .unwrap()
}

/// `req` as if it came over a connection from `ip`.
fn from_peer(mut req: Request<Body>, ip: [u8; 4]) -> Request<Body> {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            ip, 40000,
        ))));
    req
}

/// REQ: API-002, AGT-009, OBS-047 (ADR-284, ADR-305) — the ten settings an administrator alone writes
/// (`[dnssec]`, `[access]`, `[agents]`, `[updates]`, `[probe]`, `[drill]`, `[clients]`, `[filter]`,
/// `[kubernetes]`, and the switches of `[telemetry.anomaly]`) are refused to a viewer, an operator
/// and an agent token (PUT and DELETE, 403, and the backend is never asked); an administrator's
/// write reaches the backend. The settings an
/// operator writes are refused to a viewer and an agent token, and reach the backend from an
/// operator.
#[tokio::test]
async fn api_002_the_admin_only_settings_are_refused_below_admin() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let agent = agent_token(&app, "bot", &["config:read", "config:write:upstreams"]).await;
    for path in ADMIN_SETTINGS_PATHS {
        for method in ["PUT", "DELETE"] {
            for (who, bearer) in [
                ("viewer", &viewer),
                ("operator", &operator),
                ("agent", &agent),
            ] {
                let (s, _, v) = send(&app, write_as(bearer, method, path)).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "{who} {method} {path}: {v}");
            }
        }
    }
    for path in OPERATOR_SETTINGS_PATHS {
        for method in ["PUT", "DELETE"] {
            for (who, bearer) in [("viewer", &viewer), ("agent", &agent)] {
                let (s, _, v) = send(&app, write_as(bearer, method, path)).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "{who} {method} {path}: {v}");
            }
        }
    }
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
    // The administrator reaches the backend on every route.
    for path in ADMIN_SETTINGS_PATHS {
        for method in ["PUT", "DELETE"] {
            let (s, _, v) = send(&app, write_as(&app.bearer, method, path)).await;
            assert_eq!(s, StatusCode::OK, "admin {method} {path}: {v}");
        }
    }
    assert_eq!(backend.writes().len(), 2 * ADMIN_SETTINGS_PATHS.len());
    // An operator reaches the backend on its own.
    for path in OPERATOR_SETTINGS_PATHS {
        for method in ["PUT", "DELETE"] {
            let (s, _, v) = send(&app, write_as(&operator, method, path)).await;
            assert_eq!(s, StatusCode::OK, "operator {method} {path}: {v}");
        }
    }
    assert_eq!(
        backend.writes().len(),
        2 * (ADMIN_SETTINGS_PATHS.len() + OPERATOR_SETTINGS_PATHS.len())
    );
}

/// REQ: OBS-047, API-006 (ADR-305) — an administrator's write and removal of the anomaly detector
/// settings are in the audit log, by what they change (`anomaly_settings.put` and
/// `anomaly_settings.delete`), on the target `default`, with the answer's before and after (as for
/// every other setting) in the detail.
#[tokio::test]
async fn obs_047_the_write_is_audited() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let path = "/api/v1/anomaly-settings/default";
    for (method, action) in [
        ("PUT", "anomaly_settings.put"),
        ("DELETE", "anomaly_settings.delete"),
    ] {
        let (s, _, v) = send(&app, write_as(&app.bearer, method, path)).await;
        assert_eq!(s, StatusCode::OK, "{method}: {v}");
        let audit = app
            .auth
            .state()
            .audit_page(None, 10, Some(action), None)
            .unwrap();
        assert_eq!(audit.len(), 1, "{action}: {audit:?}");
        assert_eq!(audit[0].target, "default", "{action}: {audit:?}");
        assert!(
            audit[0].detail.contains("\"before\"") && audit[0].detail.contains("\"after\""),
            "{action}: {audit:?}"
        );
    }
}

/// A backend that answers every managed write the way a cluster whose configuration comes from Git
/// does.
struct GitopsBackend {
    inner: Fake,
}

impl Backend for GitopsBackend {
    fake_reads!();
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::new(
                crate::problem::Code::GitopsManaged,
                "this cluster's configuration comes from Git",
            )
            .hint("change it in the Git repository"))
        })
    }
}

/// REQ: API-002, OPS-005 (ADR-048, ADR-284) — a write to one of the new settings answers 409
/// `gitops_managed` when the cluster's configuration comes from Git, for an operator's kind and an
/// administrator's, a PUT, a DELETE, and a dry run.
#[tokio::test]
async fn ops_005_the_new_settings_answer_409_gitops_managed_under_git() {
    let app = app_over(Arc::new(GitopsBackend {
        inner: Fake::default(),
    }));
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let cases = [
        ("operator", &operator, "PUT", "/api/v1/special/default"),
        (
            "operator",
            &operator,
            "DELETE",
            "/api/v1/zones/home.example.com",
        ),
        (
            "operator",
            &operator,
            "PUT",
            "/api/v1/slo-settings/default?dryRun=true",
        ),
        ("admin", &app.bearer, "PUT", "/api/v1/access/default"),
        ("admin", &app.bearer, "DELETE", "/api/v1/dnssec/default"),
        (
            "admin",
            &app.bearer,
            "PUT",
            "/api/v1/updates-settings/default?dryRun=true",
        ),
    ];
    for (who, bearer, method, uri) in cases {
        let (s, _, v) = send(&app, write_as(bearer, method, uri)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{who} {method} {uri}: {v}");
        assert!(
            v.to_string().contains("gitops_managed"),
            "{who} {method} {uri}: {v}"
        );
    }
}

/// REQ: API-002 (ADR-284) — `GET /api/v1/system/info` says where the configuration comes from:
/// `file`, `gitops`, or nothing (an older node).
#[tokio::test]
async fn api_002_system_info_says_where_the_configuration_comes_from() {
    let (app, fake) = app();
    let (s, _, v) = get(&app, "/api/v1/system/info").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["configSource"], "file", "{v}");
    *fake.config_source.lock().unwrap() = (true, Some("gitops".into()));
    let (_, _, v) = get(&app, "/api/v1/system/info").await;
    assert_eq!(v["configSource"], "gitops", "{v}");
    *fake.config_source.lock().unwrap() = (true, None);
    let (_, _, v) = get(&app, "/api/v1/system/info").await;
    assert!(v.get("configSource").is_none(), "{v}");
}

/// The entries `config/entries` returns in the tests of the tiers.
fn tiered_entries() -> Vec<ConfigEntry> {
    let entry = |kind: &str, name: &str, definition: serde_json::Value| ConfigEntry {
        kind: kind.into(),
        name: name.into(),
        source: "override".into(),
        definition: Some(definition),
        credentials: None,
    };
    vec![
        entry(
            "access",
            "default",
            serde_json::json!({ "allowed_networks": ["10.0.0.0/8"] }),
        ),
        entry(
            "agents",
            "default",
            serde_json::json!({ "enabled": true, "rate_per_minute": 30 }),
        ),
        entry(
            "updates",
            "default",
            serde_json::json!({ "check": true, "index_url": "https://mirror.example/index.json" }),
        ),
        entry(
            "probe",
            "default",
            serde_json::json!({ "enabled": true, "targets": ["10.9.8.7:853"] }),
        ),
        entry(
            "drill",
            "default",
            serde_json::json!({ "schedule": "monthly", "nodes": ["site:lab"] }),
        ),
        entry(
            "clients_settings",
            "default",
            serde_json::json!({ "infrastructure": ["10.20.0.0/16"] }),
        ),
        entry(
            "dnssec",
            "default",
            serde_json::json!({ "mode": "validate" }),
        ),
        entry(
            "special",
            "default",
            serde_json::json!({ "block_firefox_canary": true }),
        ),
        entry(
            "zone",
            "lab.example.com",
            serde_json::json!({ "name": "lab.example.com", "file": "/data/example.zone",
                "record": [] }),
        ),
        entry(
            "kubernetes_map",
            "media/deploy/jellyfin",
            serde_json::json!({ "namespace": "media", "group": "kids" }),
        ),
    ]
}

/// The kinds of the entries of an answer.
fn kinds_of(v: &serde_json::Value) -> Vec<String> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect()
}

/// REQ: API-002, AGT-004 (ADR-284) — `GET /api/v1/config/entries` leaves out the sections an
/// administrator alone changes (`access`, `agents`, `updates`, `probe`, `drill`,
/// `clients_settings`) for a viewer, an operator and an agent token, and a zone's `file` path too;
/// the MCP resource `telltale://config` reads through the same route; an administrator sees it all;
/// the other kinds, `kind=kubernetes_map` among them, are as before.
#[tokio::test]
async fn api_002_config_entries_show_the_admin_only_sections_to_admins_only() {
    let backend = Arc::new(RemoveBackend::new());
    *backend.entries.lock().unwrap() = tiered_entries();
    let app = app_over(Arc::clone(&backend) as Shared);
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let agent = agent_token(&app, "reader", &["config:read"]).await;
    let get_as = |bearer: &str, uri: &str| {
        Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let admin_only = [
        "access",
        "agents",
        "updates",
        "probe",
        "drill",
        "clients_settings",
    ];
    for (who, bearer) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("agent", &agent),
    ] {
        let (s, _, v) = send(&app, get_as(bearer, "/api/v1/config/entries")).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        let kinds = kinds_of(&v);
        for k in admin_only {
            assert!(!kinds.iter().any(|x| x == k), "{who} sees {k}: {v}");
        }
        for k in ["dnssec", "special", "zone", "kubernetes_map"] {
            assert!(kinds.iter().any(|x| x == k), "{who} misses {k}: {v}");
        }
        let text = v.to_string();
        for secret in [
            "mirror.example",
            "10.9.8.7",
            "10.20.0.0",
            "/data/example.zone",
        ] {
            assert!(!text.contains(secret), "{who} sees {secret}: {v}");
        }
        let zone = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "zone")
            .unwrap();
        assert_eq!(zone["definition"]["name"], "lab.example.com", "{who}: {v}");
        assert!(zone["definition"].get("file").is_none(), "{who}: {v}");
        // A kind asked for by name.
        let (_, _, v) = send(&app, get_as(bearer, "/api/v1/config/entries?kind=access")).await;
        assert!(kinds_of(&v).is_empty(), "{who}: {v}");
        let (s, _, v) = send(
            &app,
            get_as(bearer, "/api/v1/config/entries?kind=kubernetes_map"),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_eq!(kinds_of(&v), ["kubernetes_map"], "{who}: {v}");
    }
    // The administrator sees everything, a zone's file included.
    let (_, _, v) = get(&app, "/api/v1/config/entries").await;
    let kinds = kinds_of(&v);
    for k in admin_only {
        assert!(kinds.iter().any(|x| x == k), "admin misses {k}: {v}");
    }
    let text = v.to_string();
    assert!(
        text.contains("/data/example.zone") && text.contains("mirror.example"),
        "{v}"
    );
    // The MCP resource reads the same route: an agent token gets none of it.
    let read_resource = |bearer: &str| {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                    "params": {"uri": "telltale://config"}})
                .to_string(),
            ))
            .unwrap()
    };
    let (s, _, v) = send(&app, read_resource(&agent)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        text.contains("jellyfin"),
        "the resource has the other entries: {v}"
    );
    for secret in [
        "mirror.example",
        "10.9.8.7",
        "10.20.0.0",
        "/data/example.zone",
    ] {
        assert!(!text.contains(secret), "the resource shows {secret}: {v}");
    }
}

/// A backend whose service writes answer with 1,000 rules before and after, and the TOML for Git.
struct LargeServiceBackend {
    inner: Fake,
}

impl Backend for LargeServiceBackend {
    fake_reads!();
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let applied = !w.dry_run;
        let rules: Vec<String> = (0..1000)
            .map(|i| format!("a-long-domain-{i:05}.example"))
            .collect();
        Box::pin(async move {
            Ok(serde_json::from_value(serde_json::json!({
                "applied": applied, "configVersion": 3,
                "before": { "rules": rules },
                "after": { "rules": rules },
                "keepInGit": format!("[[service]]\nid = \"games\"\nrules = {rules:?}\n"),
                "warnings": []
            }))
            .unwrap())
        })
    }
}

// REQ: FLT-019, AGT-007, AGT-009 — planning, applying and listing a large service change each
// answer whole: within the cap, with the plan's state.
#[tokio::test]
async fn flt_019_a_large_service_change_answers_an_agent_whole() {
    let app = app_over(Arc::new(LargeServiceBackend {
        inner: Fake::default(),
    }));
    let agent = agent_token(&app, "lister", &["config:read", "config:write:lists"]).await;
    let args = serde_json::json!({"id": "games", "rules": ["a.example"], "reason": "test"});
    let made = mcp_call(&app, &agent, "plan_set_service", args).await;
    let plan = &made["result"]["structuredContent"];
    assert_eq!(plan["state"], "ready", "{made}");
    assert_eq!(plan["preview"]["after"]["rulesTotal"], 1000);
    assert!(plan["preview"].get("keepInGit").is_none());
    let id = plan["planId"].as_str().unwrap().to_owned();
    let args = serde_json::json!({ "planId": id });
    let done = mcp_call(&app, &agent, "apply_plan", args).await;
    let out = &done["result"]["structuredContent"];
    assert_eq!(out["state"], "applied", "{done}");
    assert_eq!(out["result"]["before"]["rulesTotal"], 1000);
    assert_eq!(out["result"]["after"]["rulesTotal"], 1000);
    assert!(out["result"]["keepInGit"].is_null());
    assert!(out["result"]["keepInGitOmitted"].is_string());
    let listed = mcp_call(&app, &agent, "list_plans", serde_json::json!({})).await;
    let item = &listed["result"]["structuredContent"]["items"][0];
    assert_eq!(item["state"], "applied", "{listed}");
    assert_eq!(item["result"]["after"]["rulesTotal"], 1000);
}

/// A backend whose settings writes answer with a mirror address that carries a login, as a
/// configuration file's section can.
struct MirrorBackend {
    inner: Fake,
}

impl Backend for MirrorBackend {
    fake_reads!();
    fn write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        let applied = !w.dry_run;
        Box::pin(async move {
            Ok(serde_json::from_value(serde_json::json!({
                "applied": applied, "configVersion": 3,
                "before": { "check": true, "index_url": "https://user:pw-9999@mirror.example/index.json" },
                "after": { "check": false, "index_url": "https://user:pw-9999@mirror.example/index.json" },
                "warnings": []
            }))
            .unwrap())
        })
    }
}

/// REQ: API-002, OPS-004 (ADR-284) — a login in the update mirror's address (one a configuration
/// file holds) is not echoed: not in the answer to a write, a dry run, the replay of its
/// Idempotency-Key, or the audit entry; the host stays.
#[tokio::test]
async fn api_002_the_update_mirror_login_is_not_echoed() {
    let app = app_over(Arc::new(MirrorBackend {
        inner: Fake::default(),
    }));
    let put = |dry: &str| {
        Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/updates-settings/default{dry}"))
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .header("idempotency-key", "mirror-key-1")
            .body(Body::from(r#"{"check": false}"#))
            .unwrap()
    };
    let (s, _, v) = send(&app, put("?dryRun=true")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!v.to_string().contains("pw-9999"), "{v}");
    let (s, _, first) = send(&app, put("")).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let (s, h, replay) = send(&app, put("")).await;
    assert_eq!(s, StatusCode::OK, "{replay}");
    assert_eq!(h["idempotency-replayed"], "true");
    for (what, v) in [("write", &first), ("replay", &replay)] {
        let text = v.to_string();
        assert!(!text.contains("pw-9999"), "{what}: {v}");
        assert!(
            text.contains("mirror.example"),
            "{what}: the host stays: {v}"
        );
    }
    let (s, _, audit) = get(&app, "/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{audit}");
    let text = audit.to_string();
    assert!(text.contains("updates.put"), "{audit}");
    assert!(!text.contains("pw-9999"), "{audit}");
}

/// REQ: API-002, OPS-004 (ADR-284) — the password of a mirror address's user part reads `(hidden)`,
/// its host, path and query stay; an address without a login is as it was.
#[test]
fn api_002_the_update_mirror_address_hides_a_login() {
    let hide = |url: &str| {
        let mut v = serde_json::json!({ "check": true, "index_url": url });
        crate::secret_fields::hide_credentials("updates", &mut v);
        v["index_url"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        hide("https://user:pw-9999@mirror.example/i.json?c=stable"),
        "https://user:(hidden)@mirror.example/i.json?c=stable"
    );
    assert_eq!(
        hide("https://key-1234@mirror.example/i.json"),
        "https://(hidden)@mirror.example/i.json"
    );
    for plain in [
        "https://mirror.example/i.json?c=stable",
        "mirror.example/i.json",
    ] {
        assert_eq!(hide(plain), plain);
    }
}

/// REQ: API-002, OPS-009 (ADR-284) — `[access] allowed_networks` also limits who reaches the API
/// and the web interface, so a list that leaves out the address of the request itself is refused
/// (422, naming the address; a dry run too) and nothing reaches the backend; a list that holds the
/// caller's address, `0.0.0.0/0` (which only warns), an empty list (the configuration's own check
/// refuses it), and a caller whose address isn't known are left to the backend.
#[tokio::test]
async fn api_002_an_access_list_that_leaves_the_caller_out_is_refused() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let put = |ip: Option<[u8; 4]>, networks: &str, dry: &str| {
        let req = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/access/default{dry}"))
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"allowed_networks": {networks}}}"#)))
            .unwrap();
        match ip {
            Some(ip) => from_peer(req, ip),
            None => req,
        }
    };
    let caller = Some([192, 168, 1, 5]);
    for dry in ["", "?dryRun=true"] {
        let (s, _, v) = send(&app, put(caller, r#"["10.0.0.0/8"]"#, dry)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{dry}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("192.168.1.5")),
            "{dry}: names the address: {v}"
        );
        assert!(
            v["hint"]
                .as_str()
                .is_some_and(|d| d.contains("192.168.1.5/32")),
            "{dry}: says what to change: {v}"
        );
    }
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
    // What reaches the backend.
    for (ip, networks) in [
        (caller, r#"["192.168.1.0/24"]"#),
        (caller, r#"["10.0.0.0/8", "192.168.1.5/32"]"#),
        (Some([10, 1, 2, 3]), r#"["10.0.0.0/8"]"#),
        (caller, r#"["0.0.0.0/0"]"#),
        (caller, "[]"),
        (None, r#"["10.0.0.0/8"]"#),
    ] {
        let (s, _, v) = send(&app, put(ip, networks, "")).await;
        assert_eq!(s, StatusCode::OK, "{ip:?} {networks}: {v}");
    }
    assert_eq!(backend.writes().len(), 6);
}

/// REQ: API-002, OPS-009 (ADR-284) — a DELETE of the stored `[access]` puts the configuration
/// file's list back, so it is refused (422, naming the address; a dry run too) when that list
/// leaves out the address of the request itself, and nothing reaches the backend; a file list that
/// holds the caller, an empty one, a caller whose address isn't known, and a backend that doesn't
/// say what the files hold are left to the backend.
#[tokio::test]
async fn api_002_reverting_the_access_list_to_one_that_leaves_the_caller_out_is_refused() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let files = |networks: &[&str]| {
        Some(telltale_config::AccessConfig {
            allowed_networks: networks
                .iter()
                .map(|n| telltale_config::Cidr::parse(n).unwrap())
                .collect(),
        })
    };
    let delete = |ip: Option<[u8; 4]>, dry: &str| {
        let req = Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/access/default{dry}"))
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap();
        match ip {
            Some(ip) => from_peer(req, ip),
            None => req,
        }
    };
    let caller = Some([192, 168, 1, 5]);
    // The file's list is 10.0.0.0/8: a caller at 192.168.1.5 would be locked out.
    *backend.file_access.lock().unwrap() = files(&["10.0.0.0/8"]);
    for dry in ["", "?dryRun=true"] {
        let (s, _, v) = send(&app, delete(caller, dry)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{dry}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("192.168.1.5")),
            "{dry}: names the address: {v}"
        );
        assert!(
            v["hint"]
                .as_str()
                .is_some_and(|d| d.contains("192.168.1.5/32")),
            "{dry}: says what to change: {v}"
        );
    }
    assert!(backend.writes().is_empty(), "{:?}", backend.writes());
    // What reaches the backend.
    let cases: [(Option<[u8; 4]>, Option<telltale_config::AccessConfig>); 5] = [
        (caller, files(&["10.0.0.0/8", "192.168.1.0/24"])),
        (Some([10, 1, 2, 3]), files(&["10.0.0.0/8"])),
        (caller, files(&[])),
        (None, files(&["10.0.0.0/8"])),
        (caller, None),
    ];
    for (ip, list) in &cases {
        *backend.file_access.lock().unwrap() = list.clone();
        let (s, _, v) = send(&app, delete(*ip, "")).await;
        assert_eq!(s, StatusCode::OK, "{ip:?} {list:?}: {v}");
    }
    assert_eq!(backend.writes().len(), cases.len());
}

/// REQ: API-002, AGT-004 (ADR-284) — `GET /api/v1/zones` shows the path of a zone's `file` to an
/// administrator only (as `GET /api/v1/config/entries` does); a viewer, an operator and an agent
/// token get the zone without it, and the rest of the zone as it was.
#[tokio::test]
async fn api_002_the_zone_list_shows_a_files_path_to_admins_only() {
    let backend = Arc::new(RemoveBackend::new());
    *backend.zones.lock().unwrap() = vec![crate::model::ZoneInfo {
        name: "lab.example.com".into(),
        groups: Vec::new(),
        records: 12,
        file: Some("/data/example.zone".into()),
        negative_ttl_seconds: 300,
        kubernetes: None,
    }];
    let app = app_over(Arc::clone(&backend) as Shared);
    let viewer = bearer_for(&app, "vic", auth::Role::Viewer, "read");
    let operator = bearer_for(&app, "olga", auth::Role::Operator, "write");
    let agent = agent_token(&app, "reader", &["config:read"]).await;
    for (who, bearer) in [
        ("viewer", &viewer),
        ("operator", &operator),
        ("agent", &agent),
    ] {
        let req = Request::get("/api/v1/zones")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_eq!(v["items"][0]["name"], "lab.example.com", "{who}: {v}");
        assert_eq!(v["items"][0]["records"], 12, "{who}: {v}");
        assert!(v["items"][0].get("file").is_none(), "{who}: {v}");
        assert!(!v.to_string().contains("/data/example.zone"), "{who}: {v}");
    }
    let (s, _, v) = get(&app, "/api/v1/zones").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["file"], "/data/example.zone", "admin: {v}");
}

// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — `chain` and `chainNote` are added to the
// explanation without changing what a client that doesn't know them reads: an explanation without
// a chain has neither field (its JSON is what it was); a hop's optional fields are left out when
// they are empty, and a hop with only its required fields reads back.
#[tokio::test]
async fn flt_013_explain_chain_is_an_additive_field() {
    let backend = Arc::new(Fake::default());
    let app = app_over(Arc::clone(&backend) as Shared);
    let (s, _, v) = get(&app, "/api/v1/explain?name=ads.example.com").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v.get("chain").is_none() && v.get("chainNote").is_none(),
        "{v}"
    );

    let hop = crate::model::ExplainChainHop {
        name: "wl.spotify.com".into(),
        target: "thirdparty.bnc.lt".into(),
        outcome: "blocked".into(),
        list: Some("ads".into()),
        rule: Some("domain".into()),
        note: None,
    };
    let v = serde_json::to_value(&hop).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "name": "wl.spotify.com",
            "target": "thirdparty.bnc.lt",
            "outcome": "blocked",
            "list": "ads",
            "rule": "domain"
        })
    );
    // A hop with only the required fields (what a smaller answer has) reads back.
    let min: crate::model::ExplainChainHop = serde_json::from_value(serde_json::json!({
        "name": "a.example",
        "target": "b.example",
        "outcome": "not_checked"
    }))
    .unwrap();
    assert_eq!((min.list, min.rule, min.note), (None, None, None));
    assert_eq!(
        serde_json::from_value::<crate::model::ExplainChainHop>(v).unwrap(),
        hop
    );
}

/// REQ: OBS-010, API-005, AGT-004 (ADR-292) — `GET /api/v1/system/sinks` needs the operator role (a
/// viewer is refused), and an agent token needs `config:read` with a role of operator or more; an
/// error text in the answer names no address, URL, or file path.
#[tokio::test]
async fn obs_010_the_sink_status_needs_the_operator_role_and_shows_no_places() {
    let backend = Arc::new(RemoveBackend::new());
    backend.sinks.lock().unwrap().push(crate::model::SystemSinkRow {
        name: "splunk".into(),
        kind: "webhook".into(),
        last_error: Some(
            "connect 10.1.2.3:6514 failed; tls_ca /run/secrets/ca.pem: bad (https://u:pw@siem.internal/x?tok=abc)"
                .into(),
        ),
        ..Default::default()
    });
    let app = app_over(Arc::clone(&backend) as Shared);
    let op_tok = bearer_for(&app, "op", auth::Role::Operator, "write");
    let viewer_tok = bearer_for(&app, "vw", auth::Role::Viewer, "read");
    let agent_tok = agent_token(&app, "ag", &["analytics:read", "config:read"]).await;
    let agent_op = agent_token(&app, "ag-op", &["config:read", "config:write:rules"]).await;
    let analytics_op = agent_token(&app, "an-op", &["analytics:read", "config:write:rules"]).await;
    // Not a viewer, not an agent with a viewer's role or without `config:read`; an operator and an
    // agent with both are let in, and none of them sees the places the error names.
    let sys = |tok: &str| {
        Request::get("/api/v1/system/sinks")
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(send(&app, sys(&viewer_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, sys(&agent_tok)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, sys(&analytics_op)).await.0,
        StatusCode::FORBIDDEN
    );
    for tok in [&op_tok, &agent_op] {
        let (s, _, v) = send(&app, sys(tok)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let e = v["items"][0]["lastError"].as_str().unwrap();
        for place in [
            "10.1.2.3",
            "6514",
            "/run/secrets",
            "siem.internal",
            "pw",
            "abc",
        ] {
            assert!(!e.contains(place), "{place}: {e}");
        }
        assert!(e.contains("failed"), "{e}");
    }
    let (s, _, v) = get(&app, "/api/v1/system/sinks").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// An API token restricted to the group `kids`, with these permissions; its bearer.
async fn group_restricted_token(app: &TestApp, scopes: &[&str]) -> String {
    let body = serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
        "scopes": scopes});
    let (s, _, v) = send(app, app.signed_in("POST", "/api/v1/tokens", body)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_owned()
}

/// REQ: API-016, AGT-004, OBS-010, OPS-005 (ADR-298) — the `sink_status` and `settings_diff` tools
/// call their routes as the caller, so the routes' rules stand: an API token with `config:read`
/// alone has the viewer role and gets 403 (the answer says so), `config:read` with `ops:annotate`
/// (the least that gives the operator role) is let in, an API token restricted to a group is refused, the
/// kill switch refuses both, and what the routes refuse comes back as the error of the tool.
#[tokio::test]
async fn api_016_the_two_tools_follow_the_routes_roles() {
    // The sink status (its own app: the comparison's fake backend is the next one).
    sink_status_roles().await;
    comparison_roles().await;
}

async fn sink_status_roles() {
    let backend = Arc::new(RemoveBackend::new());
    backend.sinks.lock().unwrap().push(crate::model::SystemSinkRow {
        name: "splunk".into(),
        kind: "webhook".into(),
        last_error: Some(
            "connect 10.1.2.3:6514 failed; tls_ca /run/secrets/ca.pem: bad (https://u:pw@siem.internal/x?tok=abc)"
                .into(),
        ),
        ..Default::default()
    });
    let app = app_over(Arc::clone(&backend) as Shared);
    let default_tok = agent_token(&app, "ag", &["analytics:read", "config:read"]).await;
    let recipe = agent_token(&app, "ag-op", &["config:read", "ops:annotate"]).await;
    let restricted = group_restricted_token(&app, &["config:read", "ops:annotate"]).await;
    let v = mcp_call(&app, &default_tok, "sink_status", serde_json::json!({})).await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(
        v["result"]["structuredContent"]["sinks"]["error"]["status"], 403,
        "{v}"
    );
    assert!(
        v.to_string().contains("operator"),
        "the answer says why: {v}"
    );
    let v = mcp_call(&app, &restricted, "sink_status", serde_json::json!({})).await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(
        v["result"]["structuredContent"]["sinks"]["error"]["status"], 403,
        "{v}"
    );
    let v = mcp_call(&app, &recipe, "sink_status", serde_json::json!({})).await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let sinks = &v["result"]["structuredContent"]["sinks"];
    assert_eq!(sinks["items"][0]["name"], "splunk", "{v}");
    let text = v.to_string();
    for place in [
        "10.1.2.3",
        "6514",
        "/run/secrets",
        "siem.internal",
        "pw",
        "abc",
    ] {
        assert!(!text.contains(place), "{place}: {text}");
    }
    assert!(text.contains("failed"), "{text}");
    app.auth.agents().set(false, 120);
    let v = mcp_call(&app, &recipe, "sink_status", serde_json::json!({})).await;
    assert!(
        v["result"]["structuredContent"]["sinks"]["items"].is_null(),
        "the kill switch refuses it: {v}"
    );
    app.auth.agents().set(true, 120);
}

async fn comparison_roles() {
    let (app, fake) = app();
    let default_tok = agent_token(&app, "ag", &["analytics:read", "config:read"]).await;
    let recipe = agent_token(&app, "ag-op", &["config:read", "ops:annotate"]).await;
    let restricted = group_restricted_token(&app, &["config:read", "ops:annotate"]).await;
    for tok in [&default_tok, &restricted] {
        let v = mcp_call(&app, tok, "settings_diff", serde_json::json!({})).await;
        assert_eq!(v["result"]["isError"], true, "{v}");
        assert_eq!(
            v["result"]["structuredContent"]["comparison"]["error"]["status"], 403,
            "{v}"
        );
    }
    assert!(
        diff_calls(&fake).is_empty(),
        "a refused call never reaches the backend"
    );
    let v = mcp_call(&app, &recipe, "settings_diff", serde_json::json!({})).await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let cmp = &v["result"]["structuredContent"]["comparison"];
    assert_eq!(cmp["applied"], true, "{v}");
    assert_eq!(cmp["entries"][0]["name"], "tv", "{v}");
    assert_eq!(cmp["counts"]["client"]["same"], 2, "{v}");
    assert_eq!(diff_calls(&fake).len(), 1);
    // `kinds` reaches the route (and so the backend) as a list; `includeSame` does not.
    let v = mcp_call(
        &app,
        &recipe,
        "settings_diff",
        serde_json::json!({"kinds": "client, record", "includeSame": true}),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(
        diff_calls(&fake).last().map(String::as_str),
        Some("settings_diff client|record admin=false")
    );
    // What the route refuses is the tool's error: a replica names the primary, a bad kind is a 400.
    let v = mcp_call(
        &app,
        &recipe,
        "settings_diff",
        serde_json::json!({"kinds": "replica"}),
    )
    .await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    let err = &v["result"]["structuredContent"]["comparison"]["error"];
    assert_eq!(
        (err["status"].as_u64(), err["code"].as_str()),
        (Some(409), Some("conflict")),
        "{v}"
    );
    assert!(
        err["hint"].as_str().is_some_and(|h| h.contains("primary")),
        "{v}"
    );
    let v = mcp_call(
        &app,
        &recipe,
        "settings_diff",
        serde_json::json!({"kinds": "bad"}),
    )
    .await;
    assert_eq!(
        v["result"]["structuredContent"]["comparison"]["error"]["status"], 400,
        "{v}"
    );
    let before = diff_calls(&fake).len();
    app.auth.agents().set(false, 120);
    let v = mcp_call(&app, &recipe, "settings_diff", serde_json::json!({})).await;
    assert!(
        v["result"]["structuredContent"]["comparison"]["applied"].is_null(),
        "the kill switch refuses it: {v}"
    );
    assert_eq!(diff_calls(&fake).len(), before);
    app.auth.agents().set(true, 120);
}

/// REQ: AGT-001, AGT-007 (ADR-298) — a plan applied while the data volume is full ends `failed`
/// with the 507 `storage_unwritable` problem and its hint in its result: `apply_plan` puts a plan
/// back to `ready` only for "busy" answers (503, `change_in_progress`), and a full volume is not
/// that, so the same plan isn't applied again (a new plan is needed once there is room).
#[tokio::test]
async fn agt_001_a_plan_that_meets_a_full_volume_ends_failed_with_the_507_and_is_not_retried() {
    let backend = Arc::new(RemoveBackend::new());
    let app = app_over(Arc::clone(&backend) as Shared);
    let agent = agent_token(&app, "tidy", &["config:write:lists"]).await;
    let made = mcp_call(&app, &agent, "plan_remove_list", remove_args("name", "ads")).await;
    assert_eq!(
        made["result"]["structuredContent"]["state"], "ready",
        "{made}"
    );
    let id = made["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap()
        .to_owned();
    *backend.apply_refuse.lock().unwrap() =
        Some(Problem::storage(telltale_store::state::StorageFault::Full));
    let apply = || {
        mcp_call(
            &app,
            &agent,
            "apply_plan",
            serde_json::json!({ "planId": id }),
        )
    };
    let v = apply().await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    let r = &v["result"]["structuredContent"];
    assert_eq!(r["state"], "failed", "{v}");
    assert_eq!(r["result"]["code"], "storage_unwritable", "{v}");
    assert_eq!(r["result"]["status"], 507, "{v}");
    assert!(
        r["result"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("Free space")),
        "{v}"
    );
    let writes = backend.writes().len();
    // The plan is spent: asked again, it is refused and the backend isn't written to.
    let v = apply().await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert_eq!(backend.writes().len(), writes, "{v}");
}

/// REQ: OBS-010, API-002, OPS-005 (T59.3, ADR-292) — `/api/v1/telemetry/sinks/{name}` (PUT/DELETE)
/// and `/test` (POST) are admin-only (never operators, viewers, or agents); `GET /config/entries`
/// hides `telemetry_sink` from non-admins and redacts secrets for admins; under `GitOps` authority,
/// writes return 409 `gitops_managed` while `/test` remains allowed.
#[tokio::test]
async fn obs_010_telemetry_sink_routes_enforce_admin_redaction_and_gitops() {
    let backend = Arc::new(RemoveBackend::new());
    backend
        .entries
        .lock()
        .unwrap()
        .push(crate::model::ConfigEntry {
            kind: "telemetry_sink".into(),
            name: "splunk".into(),
            source: "override".into(),
            definition: Some(serde_json::json!({
                "name": "splunk",
                "type": "webhook",
                "format": "splunk_hec",
                "url": "https://u:pw@splunk.internal:8088/services/collector?tok=xyz",
                "token": "hec-secret",
                "headers": { "X-Api": "hdr-secret" }
            })),
            credentials: None,
        });
    let app = app_over(Arc::clone(&backend) as Shared);

    let op_tok = bearer_for(&app, "op", auth::Role::Operator, "write");
    let agent_tok = agent_token(&app, "ag", &["analytics:read", "config:read"]).await;

    // Operator cannot PUT, DELETE, or POST /test on telemetry sinks.
    let put_op = Request::put("/api/v1/telemetry/sinks/splunk")
        .header("authorization", format!("Bearer {op_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"type":"stdout"}"#))
        .unwrap();
    assert_eq!(send(&app, put_op).await.0, StatusCode::FORBIDDEN);

    let test_op = Request::post("/api/v1/telemetry/sinks/splunk/test")
        .header("authorization", format!("Bearer {op_tok}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, test_op).await.0, StatusCode::FORBIDDEN);

    // Agent cannot write or test telemetry sinks.
    let put_ag = Request::put("/api/v1/telemetry/sinks/splunk")
        .header("authorization", format!("Bearer {agent_tok}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"type":"stdout"}"#))
        .unwrap();
    assert_eq!(send(&app, put_ag).await.0, StatusCode::FORBIDDEN);

    // Non-admin does not see `telemetry_sink` in /api/v1/config/entries.
    let entries_op = Request::get("/api/v1/config/entries?kind=telemetry_sink")
        .header("authorization", format!("Bearer {op_tok}"))
        .body(Body::empty())
        .unwrap();
    let (s, _, v) = send(&app, entries_op).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["items"].as_array().unwrap().len(), 0);

    // Admin sees `telemetry_sink` with `token`, `headers`, and URL credentials redacted.
    let (s, _, v) = get(&app, "/api/v1/config/entries?kind=telemetry_sink").await;
    assert_eq!(s, StatusCode::OK);
    let def = &v["items"][0]["definition"];
    assert_eq!(def["token"], crate::secret_fields::HIDDEN);
    assert_eq!(def["headers"]["X-Api"], crate::secret_fields::HIDDEN);
    assert!(!def["url"].as_str().unwrap().contains("pw"));
    assert!(!def["url"].as_str().unwrap().contains("xyz"));

    // Under GitOps authority, PUT returns 409 gitops_managed while POST /test reaches the backend.
    let git_app = app_over(Arc::new(GitopsBackend {
        inner: Fake::default(),
    }));
    let put_git = Request::put("/api/v1/telemetry/sinks/splunk")
        .header("authorization", format!("Bearer {}", git_app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"type":"stdout"}"#))
        .unwrap();
    let (s, _, v) = send(&git_app, put_git).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "gitops_managed");

    let test_git = Request::post("/api/v1/telemetry/sinks/splunk/test")
        .header("authorization", format!("Bearer {}", git_app.bearer))
        .body(Body::empty())
        .unwrap();
    let (s, _, _) = send(&git_app, test_git).await;
    // Fake backend returns 503 unavailable (proving it was NOT blocked by 403 or 409 gitops_managed).
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

/// REQ: OBS-048 (ADR-308) — the new explanation fields are additive: a rule that is not overridden,
/// and an explanation with no deciding rule, deciding step or node, serialize as they did; the new
/// fields show up (camelCase) only when set.
#[test]
fn obs_048_the_new_explain_fields_are_additive() {
    use crate::model::{ExplainNode, ExplainQuickRule, ExplainRule};
    let rule = |overridden| ExplainRule {
        list: "ads".into(),
        tier: "block".into(),
        kind: "domain".into(),
        scope: None,
        name: None,
        enabled: true,
        shadow: false,
        winner: true,
        overridden,
        lines: Vec::new(),
    };
    let plain = serde_json::to_value(rule(false)).unwrap();
    assert!(plain.get("overridden").is_none(), "{plain}");
    assert_eq!(plain["winner"], true, "{plain}");
    let marked = serde_json::to_value(rule(true)).unwrap();
    assert_eq!(marked["overridden"], true, "{marked}");
    assert_eq!(marked["winner"], true, "winner is not cleared: {marked}");

    let node = serde_json::to_value(ExplainNode {
        node: "n1".into(),
        site: None,
        label: None,
    })
    .unwrap();
    assert_eq!(node, serde_json::json!({"node": "n1"}));
    let q = serde_json::to_value(ExplainQuickRule {
        id: "r-1".into(),
        action: "allow".into(),
        domain: "example.com".into(),
        targets: vec!["tv".into()],
        note: None,
        expires: Some("2030-01-01T00:00:00Z".into()),
        expires_in_seconds: Some(300),
        created: None,
        source: "api".into(),
    })
    .unwrap();
    assert_eq!(q["expiresInSeconds"], 300, "{q}");
    assert!(q.get("createdBy").is_none(), "{q}");
}

// ---- REQ: OBS-049 (ADR-318) — relearning a device (GitHub issue #251) ----

const RELEARN: &str = "/api/v1/analytics/anomalies/relearn";

fn relearn_post(
    uri: &str,
    bearer: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut r = Request::post(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json");
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.body(Body::from(body.to_string())).unwrap()
}

fn relearn_calls(fake: &Fake) -> Vec<String> {
    fake.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("relearn "))
        .cloned()
        .collect()
}

/// REQ: OBS-049, AGT-002, AGT-003, AGT-005 — preview, then apply: audited once, replayed for its
/// Idempotency-Key, refused for a changed configuration, an unknown device, and a viewer.
#[tokio::test]
async fn obs_049_relearning_over_http() {
    let (app, fake) = app();
    let body = serde_json::json!({"client": "192.168.1.20", "note": "a new backup job"});
    let audits = || {
        app.auth
            .state()
            .audit_page(None, 10, Some("anomaly.relearn"), None)
            .unwrap()
    };

    let dry = format!("{RELEARN}?dryRun=true");
    let (s, _, v) = send(&app, relearn_post(&dry, &app.bearer, &body, &[])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["dryRun"].as_bool(), v["applied"].as_bool()),
        (Some(true), Some(false))
    );
    assert_eq!(v["nodes"][0]["hourlyBaselines"], 24);
    assert_eq!(
        v["quiet"],
        serde_json::json!({"rateSpikeHours": 72, "domainVolumeHours": 24, "driftDays": 3})
    );
    let version = v["configVersion"].as_u64().unwrap();
    assert!(audits().is_empty(), "a preview changes nothing");

    let key = [("idempotency-key", "relearn-1")];
    let (s, _, first) = send(&app, relearn_post(RELEARN, &app.bearer, &body, &key)).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert_eq!(first["applied"], true);
    let (s, h, again) = send(&app, relearn_post(RELEARN, &app.bearer, &body, &key)).await;
    assert_eq!((s, &again), (StatusCode::OK, &first));
    assert_eq!(h["idempotency-replayed"], "true");
    assert_eq!(
        relearn_calls(&fake),
        [
            "relearn 192.168.1.20 node=None dry=true",
            "relearn 192.168.1.20 node=None dry=false"
        ],
        "the retry was not run again"
    );
    let audit = audits();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].target, "192.168.1.20");
    let other = serde_json::json!({"client": "192.168.1.21"});
    let (s, _, v) = send(&app, relearn_post(RELEARN, &app.bearer, &other, &key)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    let stale = (version + 1).to_string();
    let (s, _, v) = send(
        &app,
        relearn_post(RELEARN, &app.bearer, &body, &[("if-match", &stale)]),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{v}");
    let (s, _, v) = send(&app, relearn_post(RELEARN, &app.bearer, &other, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    for bad in [serde_json::json!({}), serde_json::json!({"client": " "})] {
        let (s, _, v) = send(&app, relearn_post(RELEARN, &app.bearer, &bad, &[])).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    assert_eq!(audits().len(), 1, "only the relearn that ran");

    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let calls = relearn_calls(&fake).len();
    let (s, _, _) = send(&app, relearn_post(&dry, &viewer, &body, &[])).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(relearn_calls(&fake).len(), calls);
}

/// REQ: OBS-049, AGT-004, AGT-007 — an agent needs the mute's scope, not the acknowledge one,
/// and says why; its MCP tool plans (a preview) and applies.
#[tokio::test]
async fn obs_049_agents_need_the_mutes_scope_to_relearn() {
    let (app, fake) = app();
    let body = serde_json::json!({"client": "192.168.1.20"});
    let why = [("x-telltale-reason", "new backup job")];
    let acks = agent_token(&app, "acks", &["ops:anomalies", "analytics:read"]).await;
    for uri in [RELEARN.to_owned(), format!("{RELEARN}?dryRun=true")] {
        let (s, _, v) = send(&app, relearn_post(&uri, &acks, &body, &why)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert!(v.to_string().contains("config:write:anomalies"), "{v}");
    }
    let args = serde_json::json!({"client": "192.168.1.20", "reason": "new backup job"});
    let refused = mcp_call(&app, &acks, "plan_relearn_device", args.clone()).await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    assert_eq!(relearn_calls(&fake), Vec::<String>::new());

    let muter = agent_token(&app, "muter", &["config:write:anomalies", "config:read"]).await;
    // Without `config:read` a token may not list devices: it gets the counts, not the addresses.
    let blind = agent_token(&app, "blind", &["config:write:anomalies"]).await;
    let dry = format!("{RELEARN}?dryRun=true");
    let (s, _, v) = send(&app, relearn_post(&dry, &blind, &body, &why)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["nodes"][0]["devices"], serde_json::json!([]), "{v}");
    assert_eq!(v["nodes"][0]["hourlyBaselines"], 24);
    let (_, _, v) = send(&app, relearn_post(&dry, &muter, &body, &why)).await;
    assert_eq!(v["nodes"][0]["devices"][0], "192.168.1.20", "{v}");
    fake.seen.lock().unwrap().clear();
    let (s, _, v) = send(&app, relearn_post(RELEARN, &muter, &body, &[])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no reason: {v}");
    let planned = mcp_call(&app, &muter, "plan_relearn_device", args).await;
    let out = &planned["result"]["structuredContent"];
    assert_eq!(out["state"], "ready", "{planned}");
    assert_eq!(out["preview"]["dryRun"], true);
    assert_eq!(out["preview"]["nodes"][0]["hourlyBaselines"], 24);
    assert_eq!(
        relearn_calls(&fake),
        ["relearn 192.168.1.20 node=None dry=true"]
    );
    let applied = mcp_call(
        &app,
        &muter,
        "apply_plan",
        serde_json::json!({"planId": out["planId"]}),
    )
    .await;
    let done = &applied["result"]["structuredContent"];
    assert_eq!(done["state"], "applied", "{applied}");
    assert_eq!(done["result"]["applied"], true);
    assert_eq!(relearn_calls(&fake).len(), 2);
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("anomaly.relearn"), None)
        .unwrap();
    assert_eq!(audit.len(), 1);
    assert!(audit[0].actor.starts_with("agent:muter"), "{audit:?}");
}

/// REQ: API-018 (ADR-324) — `format` is `toml` (the default) or `csv`; `planHash` goes to the
/// backend only with a CSV, a CSV apply needs it, and a text body that isn't UTF-8 says how to save
/// a CSV.
#[tokio::test]
async fn api_018_import_format_and_plan_hash() {
    let (app, fake) = app();
    let h = [("if-match", "7")];
    for (query, why) in [
        ("format=xml", "`toml` or `csv`"),
        ("format=CSV", "`toml` or `csv`"),
        ("format=csv&dryRun=false", "planHash"),
        ("format=csv&dryRun=false&planHash=", "planHash"),
    ] {
        let (s, _, body) = import_post(&app, query, &app.bearer, "x", &h).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body.contains(why), "{query}: {body}");
    }
    let long = format!("format=csv&planHash={}", "a".repeat(129));
    let (s, _, body) = import_post(&app, &long, &app.bearer, "x", &h).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(import_calls(&fake), Vec::<String>::new());

    for (query, tail) in [
        ("format=toml&planHash=abc", ""),
        ("format=csv", " csv plan=-"),
        ("format=csv&planHash=abc", " csv plan=abc"),
        ("format=csv&dryRun=false&planHash=abc", " csv plan=abc"),
    ] {
        let (s, _, body) = import_post(&app, query, &app.bearer, "x", &h).await;
        assert_eq!(s, StatusCode::OK, "{query}: {body}");
        let last = import_calls(&fake).pop().unwrap_or_default();
        assert_eq!(
            last.contains(" csv plan="),
            query.starts_with("format=csv"),
            "{query}: {last}"
        );
        if query.starts_with("format=csv") {
            assert!(last.ends_with(tail), "{query}: {last}");
        }
    }

    let req = Request::post("/api/v1/settings/import?format=csv")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::from(vec![b'n', 0xff]))
        .unwrap();
    let (s, _, body) = send(&app, req).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("CSV UTF-8"), "{body}");
}

/// REQ: API-018, AGT-004 (ADR-324) — the route's gates hold for a CSV: a viewer and an agent with
/// every scope never reach the backend; an apply is audited with `"input": "csv"`; the same
/// Idempotency-Key for another preview's plan is another request.
#[tokio::test]
async fn api_018_import_csv_keeps_the_gates_and_is_audited() {
    let (app, fake) = app();
    let viewer = user_bearer(&app, "vic", auth::Role::Viewer, "read");
    let agent = agent_token(
        &app,
        "a-everything",
        &["config:read", "config:write:clients", "cluster:admin"],
    )
    .await;
    for token in [&viewer, &agent] {
        for query in ["format=csv", "format=csv&dryRun=false&planHash=abc"] {
            let (s, _, body) = import_post(
                &app,
                query,
                token,
                "x",
                &[("if-match", "7"), ("x-telltale-reason", "a CSV import")],
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{query}: {body}");
        }
    }
    assert_eq!(import_calls(&fake), Vec::<String>::new());

    let h = [("if-match", "7"), ("idempotency-key", "csv-key-1")];
    let apply = "format=csv&dryRun=false&planHash=abc";
    let (s, _, body) = import_post(&app, apply, &app.bearer, "the CSV", &h).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    for other in ["format=csv&dryRun=false&planHash=def", "dryRun=false"] {
        let (s, _, body) = import_post(&app, other, &app.bearer, "the CSV", &h).await;
        assert_eq!(s, StatusCode::CONFLICT, "{other}: {body}");
    }
    assert_eq!(import_calls(&fake).len(), 1);
    let rows = app
        .auth
        .state()
        .audit_page(None, 10, Some("settings.import"), None)
        .unwrap();
    let d: serde_json::Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["input"], "csv", "{d}");
}
