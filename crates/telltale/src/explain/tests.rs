use std::collections::HashMap;
use std::sync::Arc;

use telltale_cache::{Cache, CachePolicy};
use telltale_filter::compile::{CompileOptions, ListData, ListInput, compile};
use telltale_filter::matcher::{Lookup, Matcher};
use telltale_filter::parse::ListOptions;
use telltale_filter::snapshot::Snapshot;
use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
use telltale_policy::LocalData;
use telltale_proto::{EdnsOut, rcode, rtype, summarize};
use telltale_upstream::Router;

use super::*;
use crate::pipeline::{Handler, Pipeline, Policy, Settings};

const CONFIG: &str = r#"
[access]
allowed_networks = ["10.0.0.0/8", "127.0.0.0/8"]

[[upstream]]
name = "u"
url = "udp://127.0.0.1:9"
[[upstream]]
name = "lan-dns"
url = "udp://127.0.0.1:10"
[[upstream_group]]
name = "default"
members = ["u"]
[[upstream_group]]
name = "lan"
members = ["lan-dns"]
[[route]]
match_suffix = ["corp.example"]
upstream_group = "lan"

[[record]]
name = "nas.home.arpa"
type = "A"
value = "10.0.0.10"

[[list]]
name = "ads"
rules = ["||ads.example.com^", "||tracker.example.net^", "||corp.example^"]
[[list]]
name = "ok"
kind = "allow"
rules = ["ok.tracker.example.net"]
[[list]]
name = "strict"
rules = ["||social.example^"]

[[group]]
name = "default"
lists = ["ads", "ok"]

[[group]]
name = "kids"
lists = ["ads", "ok", "strict"]
block_mode = "nxdomain"
priority = 10

[[client]]
name = "tablet"
match = ["10.0.0.5", "aa:bb:cc:dd:ee:01"]
groups = ["kids"]
"#;

/// A pipeline over `CONFIG` with every list compiled, plus the list sources.
fn setup() -> (Arc<Pipeline>, HashMap<String, Vec<u8>>) {
    setup_with("")
}

/// The same, with `extra` appended to `CONFIG`.
fn setup_with(extra: &str) -> (Arc<Pipeline>, HashMap<String, Vec<u8>>) {
    let (p, sources, _) = setup_cached(&format!("{CONFIG}{extra}"));
    (p, sources)
}

/// A pipeline over the configuration `text`, with every list compiled, the list sources, and the
/// pipeline's cache (REQ: FLT-007, ADR-291: the tests put answers in it).
fn setup_cached(text: &str) -> (Arc<Pipeline>, HashMap<String, Vec<u8>>, Arc<Cache>) {
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", text)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (local, report) = LocalData::from_config(&cfg);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let cache = Arc::new(Cache::new(CachePolicy::default()));
    let p = Pipeline::new(
        Settings::default(),
        Arc::clone(&cache),
        Arc::new(Router::from_config(&cfg).unwrap()),
        Policy::from_config(&cfg, local),
    );
    let mut sources = HashMap::new();
    let inputs = cfg
        .list
        .iter()
        .map(|l| {
            let text: String = l.rules.iter().flat_map(|r| [r.as_str(), "\n"]).collect();
            sources.insert(l.name.to_string(), text.clone().into_bytes());
            ListInput {
                name: l.name.to_string(),
                options: ListOptions {
                    kind: l.kind,
                    match_mode: l.match_mode,
                },
                source_hash: telltale_filter::fetch::content_hash(text.as_bytes()),
                size: text.len() as u64,
                data: ListData::Bytes(text.into_bytes()),
            }
        })
        .collect();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("snap");
    compile(inputs, &out, &CompileOptions::default()).unwrap();
    let snap = Arc::new(Snapshot::open(&out).unwrap());
    let m = Matcher::with_lookup(Some(snap), Lookup::Indexed).unwrap();
    p.set_filter(Some(Arc::new(m)));
    (p, sources, cache)
}

fn ask(p: &Pipeline, sources: &HashMap<String, Vec<u8>>, name: &str, client: &str) -> Explanation {
    let req = Request {
        name,
        qtype: rtype::A,
        client: client.parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    p.explain(&req, |n| sources.get(n).cloned()).unwrap()
}

/// What the real pipeline does with the same query: answered now (with the response), or
/// deferred to an upstream.
fn served(p: &Arc<Pipeline>, name: &str, client: &str) -> Option<Vec<u8>> {
    served_type(p, name, rtype::A, client)
}

/// [`served`] for the type `qtype`.
fn served_type(p: &Arc<Pipeline>, name: &str, qtype: u16, client: &str) -> Option<Vec<u8>> {
    let n = NameBuf::from_presentation(name).unwrap();
    let mut q = [0u8; 512];
    let len = build_query(&mut q, 7, &n, qtype, 1, true, Some(EdnsOut::new(1232))).unwrap();
    let meta = RequestMeta {
        peer: format!("{client}:1000").parse().unwrap(),
        local: None,
        transport: Transport::Udp,
        client_id: None,
    };
    let mut out = [0u8; 4096];
    match Handler(Arc::clone(p)).handle(&q[..len], &meta, &mut out) {
        Response::Ready(len) => Some(out[..len].to_vec()),
        _ => None,
    }
}

fn contains(msg: &[u8], needle: &[u8]) -> bool {
    msg.windows(needle.len()).any(|w| w == needle)
}

/// REQ: DNS-019, UPS-007 (ADR-187) — routes of every kind, added to `CONFIG`: none; a group's own
/// upstreams (for the device at 10.0.0.7); routes without a suffix (`match_group`, `match_qtype`,
/// `.`), which match every name; routes for `resolver.arpa` and a name below it; and a route for
/// `arpa`, which covers `resolver.arpa` from above.
const ROUTES: [(&str, &str); 9] = [
    ("no route", ""),
    (
        "the group's own upstreams",
        "[[group]]\nname = \"tv\"\nupstreams = \"lan\"\n\
         [[client]]\nname = \"tv\"\nmatch = [\"10.0.0.7\"]\ngroups = [\"tv\"]\n",
    ),
    (
        "a match_group route",
        "[[route]]\nmatch_group = [\"kids\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a match_qtype route",
        "[[route]]\nmatch_qtype = [\"A\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a route for `.`",
        "[[route]]\nmatch_suffix = [\".\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a route for resolver.arpa",
        "[[route]]\nmatch_suffix = [\"Resolver.ARPA.\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a route for _dns.resolver.arpa",
        "[[route]]\nmatch_suffix = [\"_dns.resolver.arpa\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a route for arpa",
        "[[route]]\nmatch_suffix = [\"arpa\"]\nupstream_group = \"lan\"\n",
    ),
    (
        "a route for resolver.arpa and the group kids",
        "[[route]]\nmatch_suffix = [\"resolver.arpa\"]\nmatch_group = [\"kids\"]\nupstream_group = \"lan\"\n",
    ),
];

#[test]
fn flt_013_explain_agrees_with_the_pipeline() {
    let names = [
        "ads.example.com",
        "x.tracker.example.net",
        "ok.tracker.example.net",
        "social.example",
        "www.example.org",
        "nas.home.arpa",
        "host.corp.example",
        "localhost",
        // REQ: DNS-019 (ADR-187) — answered here, not forwarded, unless a route for it or a name
        // below it covers it.
        "_dns.resolver.arpa",
        "resolver.arpa",
        "8.8.8.8.in-addr.arpa",
        // REQ: DNS-019 (ADR-014, ADR-199) — answered here unless an explicit `[[route]]` covers
        // it; a group's own upstreams don't.
        "20.1.168.192.in-addr.arpa",
    ];
    // REQ: DNS-019, UPS-007 (ADR-187) — with routes of every kind.
    for (routes, extra) in ROUTES {
        let (p, sources) = setup_with(extra);
        for client in ["10.0.0.5", "10.0.0.7", "10.0.0.9", "192.0.2.1"] {
            for name in names {
                let e = ask(&p, &sources, name, client);
                let answer = served(&p, name, client);
                let label = format!(
                    "{routes}: {name} from {client}: {:?} ({})",
                    e.outcome, e.summary
                );
                match e.outcome {
                    Outcome::Resolved | Outcome::Allowed => {
                        assert!(
                            answer.is_none(),
                            "{label}: pipeline answered without forwarding"
                        );
                    }
                    Outcome::Blocked => {
                        let a = answer.unwrap_or_else(|| panic!("{label}: pipeline forwarded"));
                        let list = &e.block.as_ref().unwrap().list;
                        assert!(
                            contains(&a, format!("blocked by list {list}").as_bytes()),
                            "{label}"
                        );
                    }
                    Outcome::Local | Outcome::Special | Outcome::Refused => {
                        assert!(answer.is_some(), "{label}: pipeline forwarded");
                    }
                }
            }
        }
    }
}

// REQ: DNS-019, UPS-007, FLT-013 (ADR-187) — explain says what the pipeline does with
// `_dns.resolver.arpa` for routes of every kind: forwarded only by a route for `resolver.arpa`
// (in any case) or a name below it; any other route (a group's own upstreams, `match_group`,
// `match_qtype`, `.`, `arpa`) sends the device's other names to its upstream group and leaves
// this one answered here.
#[test]
fn dns_019_explain_forwards_resolver_arpa_only_by_a_route_for_it_or_below() {
    const HERE: Option<&str> = None;
    const LAN: Option<&str> = Some("lan");
    const CLIENTS: [&str; 3] = ["10.0.0.5", "10.0.0.7", "10.0.0.9"];
    // By `ROUTES`: the upstream group `_dns.resolver.arpa` goes to from each of `CLIENTS` (`HERE`:
    // answered here), and a (client, name) the routes do send to `lan`.
    let want = [
        ([HERE; 3], None),
        ([HERE; 3], Some(("10.0.0.7", "www.example.org"))),
        ([HERE; 3], Some(("10.0.0.5", "www.example.org"))),
        ([HERE; 3], Some(("10.0.0.9", "www.example.org"))),
        ([HERE; 3], Some(("10.0.0.9", "www.example.org"))),
        ([LAN; 3], None),
        ([LAN; 3], None),
        ([HERE; 3], Some(("10.0.0.9", "8.8.8.8.in-addr.arpa"))),
        ([LAN, HERE, HERE], None),
    ];
    let mut wrong = Vec::new();
    for ((routes, extra), (ddr, routed)) in ROUTES.into_iter().zip(want) {
        let (p, sources) = setup_with(extra);
        for (client, want) in CLIENTS.into_iter().zip(ddr) {
            let e = ask(&p, &sources, "_dns.resolver.arpa", client);
            let got = match e.outcome {
                Outcome::Special if e.route.is_none() && e.summary.contains("RFC 9462") => HERE,
                Outcome::Resolved => e.route.as_ref().map(|r| r.group.as_str()),
                _ => Some("another outcome"),
            };
            if got != want {
                wrong.push(format!(
                    "{routes}: _dns.resolver.arpa from {client}: {:?} ({}), expected {want:?}",
                    e.outcome, e.summary
                ));
            }
        }
        if let Some((client, name)) = routed {
            let e = ask(&p, &sources, name, client);
            let group = e.route.as_ref().map(|r| r.group.as_str());
            if group != LAN {
                wrong.push(format!(
                    "{routes}: {name} from {client}: {group:?}, expected the route's lan"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// REQ: DNS-019, FLT-013 (ADR-187) — explain says what the pipeline does with `resolver.arpa`:
// answered here with no records, and forwarded when a route covers it.
#[test]
fn dns_019_explain_says_resolver_arpa_is_answered_here() {
    let (p, sources) = setup();
    let e = ask(&p, &sources, "_dns.resolver.arpa", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Special, "{}", e.summary);
    assert!(e.summary.contains("RFC 9462"), "{}", e.summary);
    assert!(e.route.is_none(), "not forwarded");
    let (p, sources) =
        setup_with("[[route]]\nmatch_suffix = [\"resolver.arpa\"]\nupstream_group = \"lan\"\n");
    let e = ask(&p, &sources, "_dns.resolver.arpa", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Resolved, "{}", e.summary);
    assert_eq!(e.route.as_ref().unwrap().group, "lan");
}

/// REQ: API-011, FLT-013, UPS-007, DNS-019 (ADR-199, GitHub issue #114) — explain says what chose
/// the upstream group: the client group's own upstreams, a `[[route]]`, or the default group, in
/// the text of `telltale explain` and in the field the API and the web UI read. A private reverse
/// lookup from a device whose group has its own upstreams is answered here, and the summary says
/// that those upstreams don't get it.
#[test]
fn api_011_explain_names_a_groups_own_upstreams() {
    let text = |e: &Explanation| {
        let mut out = Vec::new();
        render(e, "A", &[], &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    // The tv (10.0.0.7) is in `tv`, whose own upstreams are `lan`.
    let (p, sources) = setup_with(ROUTES[1].1);
    let e = ask(&p, &sources, "www.example.org", "10.0.0.7");
    assert_eq!(e.outcome, Outcome::Resolved, "{}", e.summary);
    let route = |e: &Explanation| {
        e.route
            .as_ref()
            .map(|r| (r.group.clone(), r.routed, r.source))
    };
    assert_eq!(route(&e), Some(("lan".into(), true, "group_upstreams")));
    // The JSON of `telltale explain --json` (the API copies the field as it is).
    let json = serde_json::to_value(&e).unwrap();
    assert_eq!(json["route"]["source"], "group_upstreams", "{json}");
    let t = text(&e);
    assert!(
        t.contains("route    upstream group lan (the client group's own upstreams)"),
        "{t}"
    );
    assert!(!t.contains("[[route]]"), "{t}");
    // The tablet's group `kids`, by a `match_group` route; and a device in no group, by default.
    let (p, sources) = setup_with(ROUTES[2].1);
    let e = ask(&p, &sources, "www.example.org", "10.0.0.5");
    assert_eq!(route(&e), Some(("lan".into(), true, "route")));
    let t = text(&e);
    assert!(
        t.contains("route    upstream group lan (by [[route]])"),
        "{t}"
    );
    let e = ask(&p, &sources, "www.example.org", "10.0.0.9");
    assert_eq!(route(&e), Some(("default".into(), false, "default")));
    let t = text(&e);
    assert!(
        t.contains("route    upstream group default (default)"),
        "{t}"
    );
    // A private reverse lookup from the tv: answered here, and the summary says why.
    let (p, sources) = setup_with(ROUTES[1].1);
    let req = Request {
        name: "20.1.168.192.in-addr.arpa",
        qtype: rtype::PTR,
        client: "10.0.0.7".parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    let e = p.explain(&req, |n| sources.get(n).cloned()).unwrap();
    assert_eq!(e.outcome, Outcome::Special, "{}", e.summary);
    assert!(e.route.is_none(), "not forwarded");
    assert!(
        e.summary.contains("RFC 6303") && e.summary.contains("own upstreams (lan)"),
        "{}",
        e.summary
    );
}

#[test]
fn flt_013_explain_names_client_groups_rules_and_route() {
    let (p, sources) = setup();
    // The tablet (kids group) is blocked by `ads`, which also matches for the default group.
    let e = ask(&p, &sources, "x.ads.example.com", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Blocked);
    assert_eq!(e.client.device.as_deref(), Some("tablet"));
    assert_eq!(e.client.identified_by, "ip");
    assert_eq!(e.client.groups, ["kids"]);
    let block = e.block.as_ref().unwrap();
    assert_eq!(
        (block.list.as_str(), block.mode),
        ("ads", BlockMode::Nxdomain)
    );
    let rule = &e.filter.as_ref().unwrap().rules[0];
    assert!(rule.winner && rule.enabled);
    assert_eq!(rule.name.as_deref(), Some("ads.example.com"));
    assert_eq!(rule.lines[0].line, 1);
    assert_eq!(rule.lines[0].text, "||ads.example.com^");
    assert!(e.route.is_none(), "blocked queries aren't forwarded");

    // The allowlist wins for the tablet; the block rule is listed below it.
    let e = ask(&p, &sources, "ok.tracker.example.net", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Allowed);
    let rules = &e.filter.as_ref().unwrap().rules;
    assert_eq!((rules[0].list.as_str(), rules[0].winner), ("ok", true));
    assert_eq!((rules[1].list.as_str(), rules[1].winner), ("ads", false));
    assert_eq!(e.route.as_ref().unwrap().group, "default");

    // A name routed to the LAN group, blocked for nobody... except `ads` covers corp.example.
    let e = ask(&p, &sources, "host.corp.example", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Blocked);
    let e = ask(&p, &sources, "www.example.org", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Resolved);
    assert_eq!(e.client.identified_by, "default");
    assert_eq!(e.filter.as_ref().unwrap().rules.len(), 0);

    // Recognized by MAC at another address.
    let req = Request {
        name: "social.example",
        qtype: rtype::A,
        client: "10.0.0.77".parse().unwrap(),
        mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        client_id: None,
        site: None,
    };
    let e = p.explain(&req, |n| sources.get(n).cloned()).unwrap();
    assert_eq!(e.client.identified_by, "neighbor_mac");
    assert_eq!(e.client.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(e.outcome, Outcome::Blocked);

    // Outside allowed_networks.
    assert_eq!(
        ask(&p, &sources, "ads.example.com", "192.0.2.1").outcome,
        Outcome::Refused
    );
    assert_eq!(
        ask(&p, &sources, "nas.home.arpa", "10.0.0.9").outcome,
        Outcome::Local
    );
}

/// REQ: FLT-013, FLT-006 (ADR-238) — a client outside `allowed_networks` is answered through a
/// listed forwarder that may ask, and the explanation says it is refused directly.
#[test]
fn flt_006_explain_answers_a_forwarders_client() {
    let direct = |e: &Explanation| e.notes.iter().any(|n| n.contains("asking directly"));
    let trust = |nets: &str| setup_with(&format!("[clients]\ntrust_edns_ecs_from = {nets}\n"));
    let (p, sources) = trust(r#"["10.0.0.53"]"#);
    let e = ask(&p, &sources, "ads.example.com", "192.0.2.1");
    assert_eq!(e.outcome, Outcome::Blocked, "{}", e.summary);
    assert!(direct(&e), "{:?}", e.notes);
    let e = ask(&p, &sources, "nas.home.arpa", "192.0.2.1");
    assert_eq!(e.outcome, Outcome::Local);
    // Nothing to say for a client that may ask; and no forwarder can name this one.
    assert!(!direct(&ask(&p, &sources, "ads.example.com", "10.0.0.9")));
    let e = ask(&p, &sources, "ads.example.com", "224.0.0.251");
    assert_eq!(e.outcome, Outcome::Refused);
    // A forwarder that may not ask; a network with one that may.
    let (p, sources) = trust(r#"["192.0.2.53"]"#);
    let e = ask(&p, &sources, "ads.example.com", "192.0.2.1");
    assert_eq!((e.outcome, direct(&e)), (Outcome::Refused, false));
    let (p, sources) = trust(r#"["8.0.0.0/5"]"#);
    let e = ask(&p, &sources, "ads.example.com", "192.0.2.1");
    assert_eq!(e.outcome, Outcome::Blocked);
}

#[test]
fn flt_013_routes_and_pause_are_explained() {
    let (p, sources) = setup();
    // `strict` is only in the kids group: the default group doesn't use it.
    let e = ask(&p, &sources, "social.example", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Resolved);
    let r = &e.filter.as_ref().unwrap().rules[0];
    assert_eq!((r.list.as_str(), r.enabled), ("strict", false));
    // Pausing the kids group lets the tablet through, and says so.
    let until = unix_now() + 600;
    p.pause.pause_group("kids", until);
    let e = ask(&p, &sources, "social.example", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Resolved);
    assert_eq!(e.paused_until, Some(until));
    assert!(e.summary.contains("paused"), "{}", e.summary);
    assert!(served(&p, "social.example", "10.0.0.5").is_none());
}

#[test]
fn flt_013_explain_serializes_for_the_api() {
    let (p, sources) = setup();
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.5");
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["outcome"], "blocked");
    assert_eq!(v["block"]["mode"], "nxdomain");
    assert_eq!(v["filter"]["rules"][0]["tier"], "block");
    assert_eq!(v["filter"]["rules"][0]["kind"], "domain");
    assert_eq!(v["filter"]["rules"][0]["scope"], "subtree");
    assert_eq!(v["client"]["groups"][0], "kids");
}

#[test]
fn flt_013_bad_names_are_errors() {
    let (p, sources) = setup();
    let req = Request {
        name: &"a".repeat(300),
        qtype: rtype::A,
        client: "10.0.0.5".parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    assert!(p.explain(&req, |n| sources.get(n).cloned()).is_err());
}

/// REQ: FLT-005, FLT-013 (T6.12, ADR-067) — explain names the quick rule that decides, before
/// the lists, and agrees with the pipeline.
#[test]
fn flt_005_explain_shows_quick_rules_first() {
    let (p, sources) = setup_with(
        r#"
[[rule]]
id = "tablet-ads"
action = "allow"
domain = "ads.example.com"
devices = ["tablet"]
note = "tablet game"

[[rule]]
id = "kids-org"
action = "block"
domain = "example.org"
groups = ["kids"]
"#,
    );
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Allowed, "{}", e.summary);
    assert!(
        e.summary.contains("quick rule (tablet game, for tablet)"),
        "{}",
        e.summary
    );
    assert!(
        served(&p, "ads.example.com", "10.0.0.5").is_none(),
        "the pipeline forwards it too"
    );
    // Another device: the list still blocks.
    assert_eq!(
        ask(&p, &sources, "ads.example.com", "10.0.0.9").outcome,
        Outcome::Blocked
    );

    let e = ask(&p, &sources, "www.example.org", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Blocked, "{}", e.summary);
    assert!(
        e.block
            .as_ref()
            .unwrap()
            .list
            .starts_with("quick rule: example.org, for kids")
    );
    let answer = served(&p, "www.example.org", "10.0.0.5").expect("the pipeline answers it");
    assert!(contains(&answer, b"quick rule"));
    assert_eq!(
        ask(&p, &sources, "www.example.org", "10.0.0.9").outcome,
        Outcome::Resolved
    );
}

/// REQ: FLT-010, FLT-013 — a block-everything schedule that's on shows up in the
/// explanation, as the pipeline applies it.
#[test]
fn flt_013_schedules_are_explained() {
    let extra = r#"
[[group]]
name = "night"
networks = ["10.0.3.0/24"]
schedules = ["always"]

[[schedule]]
name = "always"
action = "block_all"
tz = "UTC"
window = [{ days = ["daily"], start = "00:00", end = "23:59" }]
"#;
    let (p, sources) = setup_with(extra);
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let compiled = telltale_config::schedule::compile(&cfg);
    let clients = telltale_policy::ClientTable::from_config(&cfg);
    p.schedules
        .store(Arc::new(crate::pipeline::ScheduleNow::compute(
            &cfg,
            &compiled,
            clients.groups(),
            1_791_237_600, // Monday 2026-10-05 22:00 UTC: inside the window
        )));
    p.set_filter(None);
    let answer = served(&p, "www.example.org", "10.0.3.5").expect("the pipeline blocks it");
    assert!(contains(&answer, b"blocked by schedule always"));
    let e = ask(&p, &sources, "www.example.org", "10.0.3.5");
    assert_eq!(e.outcome, Outcome::Blocked, "{}", e.summary);
    assert!(e.summary.contains("schedule always"), "{}", e.summary);
    // Other groups are unaffected, in both.
    assert!(served(&p, "www.example.org", "10.0.0.9").is_none());
    assert_eq!(
        ask(&p, &sources, "www.example.org", "10.0.0.9").outcome,
        Outcome::Resolved
    );
}

/// REQ: DNS-018, FLT-013 — a name in an authoritative zone is local data in the
/// explanation too, for the groups that see the zone.
#[test]
fn flt_013_zones_are_explained() {
    let extra = r#"
[[group]]
name = "office"
networks = ["10.0.4.0/24"]

[[zone]]
name = "corp.example"
groups = ["office"]
[[zone.record]]
name = "intranet.corp.example"
type = "A"
value = "10.10.0.5"
"#;
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (local, _) = LocalData::from_config(&cfg);
    let mut policy = Policy::from_config(&cfg, local);
    policy.zones = Arc::new(crate::server::load_zones(&cfg).unwrap());
    let p = Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(Router::from_config(&cfg).unwrap()),
        policy,
    );
    let sources = HashMap::new();
    let answer = served(&p, "intranet.corp.example", "10.0.4.5").expect("answered locally");
    assert!(contains(&answer, &[10, 10, 0, 5]));
    let e = ask(&p, &sources, "intranet.corp.example", "10.0.4.5");
    assert_eq!(e.outcome, Outcome::Local, "{}", e.summary);
    // Outside the office the zone isn't visible.
    assert_eq!(
        ask(&p, &sources, "intranet.corp.example", "10.0.0.9").outcome,
        Outcome::Resolved
    );
}

/// REQ: DNS-023 (ADR-306) — Explain says what the pipeline does with a zone that takes names from
/// Kubernetes: before its first table a name it does not hold is SERVFAIL (a fixed sentence),
/// after it a cluster name is answered from Kubernetes routes and a missing name is NXDOMAIN, and
/// the pipeline's answer is the one Explain describes each time.
#[test]
fn dns_023_explain_and_the_pipeline_agree() {
    let extra = "[kubernetes.gateway_api]\nenabled = true\n\
        [[zone]]\nname = \"k.example\"\n[zone.kubernetes]\ngateway_classes = [\"lan\"]\n\
        [[zone.record]]\nname = \"static.k.example\"\ntype = \"A\"\nvalue = \"192.0.2.99\"\n";
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let reg = telltale_policy::ClusterNames::new();
    let (local, _) = LocalData::from_config(&cfg);
    let mut policy = Policy::from_config(&cfg, local);
    policy.zones = Arc::new(crate::server::load_zones_in(&cfg, &reg).unwrap());
    let p = Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(Router::from_config(&cfg).unwrap()),
        policy,
    );
    let sources = HashMap::new();
    let client = "10.0.4.5";
    let rcode_of = |name: &str| {
        summarize(&served(&p, name, client).expect("answered at once"))
            .unwrap()
            .rcode
    };
    // Before the first table.
    let e = ask(&p, &sources, "app.k.example", client);
    assert_eq!(e.outcome, Outcome::Local, "{}", e.summary);
    assert!(
        e.summary.contains("has not received its Kubernetes names"),
        "{}",
        e.summary
    );
    assert!(e.summary.contains("SERVFAIL"), "{}", e.summary);
    assert_eq!(rcode_of("app.k.example"), rcode::SERVFAIL);
    let e = ask(&p, &sources, "static.k.example", client);
    assert!(!e.summary.contains("Kubernetes"), "{}", e.summary);
    assert_eq!(rcode_of("static.k.example"), rcode::NOERROR);
    // After it.
    reg.set(
        vec![(
            telltale_policy::ZoneKey::new("k.example", Vec::<String>::new()),
            vec![telltale_policy::ClusterName {
                name: "app.k.example".into(),
                target: telltale_policy::ClusterTarget::Addrs(vec!["192.0.2.10".parse().unwrap()]),
            }],
        )],
        true,
    );
    let e = ask(&p, &sources, "app.k.example", client);
    assert!(
        e.summary.contains("taken from Kubernetes routes"),
        "{}",
        e.summary
    );
    assert!(contains(
        &served(&p, "app.k.example", client).unwrap(),
        &[192, 0, 2, 10]
    ));
    let e = ask(&p, &sources, "static.k.example", client);
    assert!(
        !e.summary.contains("taken from Kubernetes"),
        "{}",
        e.summary
    );
    let e = ask(&p, &sources, "nope.k.example", client);
    assert_eq!(e.outcome, Outcome::Local, "{}", e.summary);
    assert_eq!(rcode_of("nope.k.example"), rcode::NXDOMAIN);
    // No fixed sentence carries a name from the cluster.
    for name in ["app.k.example", "nope.k.example"] {
        assert!(
            !ask(&p, &sources, name, client)
                .summary
                .contains("192.0.2.10"),
            "{name}"
        );
    }
}

/// REQ: FLT-013, FLT-014, FLT-011 — list `$dnsrewrite` rules (which win over blocking), the
/// group's own rewrites, and safe search are in the explanation, and each outcome agrees with
/// what the pipeline does with the same query: answered locally, or sent on with a CNAME.
#[test]
fn flt_013_rewrites_and_safe_search_are_explained() {
    let extra = r#"
[[list]]
name = "rw"
rules = [
  "||rw.example^$dnsrewrite=192.0.2.55",
  "||both.example^",
  "||both.example^$dnsrewrite=NOERROR;A;192.0.2.66",
  "||nx.example^$dnsrewrite=NXDOMAIN",
  "||cn.example^$dnsrewrite=target.example",
]

[[group]]
name = "home"
networks = ["10.0.6.0/24"]
lists = ["rw"]
safe_search = true
[[group.rewrite]]
domain = "nas.lan.example"
answer = "192.168.1.10"
[[group.rewrite]]
domain = "tv.example"
answer = "cdn.example"
"#;
    let (p, sources) = setup_with(extra);
    let home = "10.0.6.5";
    // (name, outcome, text in the summary, bytes in the pipeline's local answer or None when
    // the query goes on to an upstream with a CNAME)
    let cases: [(&str, Outcome, &str, Option<&[u8]>); 7] = [
        (
            "www.rw.example",
            Outcome::Local,
            "192.0.2.55",
            Some(&[192, 0, 2, 55]),
        ),
        (
            "both.example",
            Outcome::Local,
            "192.0.2.66",
            Some(&[192, 0, 2, 66]),
        ),
        ("nx.example", Outcome::Local, "NXDOMAIN", Some(&[])),
        (
            "cn.example",
            Outcome::Resolved,
            "CNAME target.example",
            None,
        ),
        (
            "nas.lan.example",
            Outcome::Local,
            "192.168.1.10",
            Some(&[192, 168, 1, 10]),
        ),
        ("tv.example", Outcome::Resolved, "CNAME cdn.example", None),
        (
            "www.google.com",
            Outcome::Resolved,
            "forcesafesearch.google.com",
            None,
        ),
    ];
    for (name, outcome, text, local) in cases {
        let e = ask(&p, &sources, name, home);
        assert_eq!(e.outcome, outcome, "{name}: {}", e.summary);
        assert!(e.summary.contains(text), "{name}: {}", e.summary);
        let answer = served(&p, name, home);
        match (local, answer) {
            (Some(bytes), Some(a)) => assert!(
                bytes.is_empty() || contains(&a, bytes),
                "{name}: the pipeline's answer"
            ),
            (None, None) => {}
            (l, a) => panic!(
                "{name}: explain says {outcome:?} but the pipeline gave {a:?} (expected local: {l:?})"
            ),
        }
    }
    // The rcode answer really is NXDOMAIN in the pipeline.
    assert_eq!(served(&p, "nx.example", home).unwrap()[3] & 0x0F, 3);
    // A group without these lists, rewrites, or safe search sees none of it, in both.
    for name in ["www.rw.example", "nas.lan.example", "www.google.com"] {
        let e = ask(&p, &sources, name, "10.0.0.9");
        assert_eq!(e.outcome, Outcome::Resolved, "{name}: {}", e.summary);
        assert!(served(&p, name, "10.0.0.9").is_none(), "{name}");
    }
}

// REQ: FLT-013, FLT-006 (ADR-183) — the MAC a router (this node's, or another full member's)
// reported for the client identifies it as the device named by that MAC, and the explanation says
// so (`router_mac`) and where the MAC comes from: `router`, `peer`, or `neighbor` for the kernel's.
#[test]
fn flt_013_explain_says_a_router_mac_identified_the_client() {
    use telltale_policy::MacTable;
    let (p, sources) = setup();
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let ip: IpAddr = "10.0.0.78".parse().unwrap();
    let e = ask(&p, &sources, "social.example", "10.0.0.78");
    assert_eq!(e.client.identified_by, "default");
    assert_eq!((e.client.mac.as_deref(), e.client.mac_from), (None, None));
    for (table, by, from) in [
        (
            MacTable::from_sources([], [(ip, mac)], [], 0),
            "router_mac",
            "router",
        ),
        (
            MacTable::from_sources([], [], [(ip, mac)], 0),
            "router_mac",
            "peer",
        ),
        (
            MacTable::from_sources([(ip, mac)], [], [], 0),
            "neighbor_mac",
            "neighbor",
        ),
    ] {
        p.neighbors.swap(table);
        let e = ask(&p, &sources, "social.example", "10.0.0.78");
        assert_eq!(e.client.identified_by, by, "{from}");
        assert_eq!(e.client.mac_from, Some(from), "{by}");
        assert_eq!(e.client.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"), "{from}");
        assert_eq!(e.client.device.as_deref(), Some("tablet"), "{from}");
        assert_eq!(
            e.outcome,
            Outcome::Blocked,
            "the tablet's group applies: {from}"
        );
    }
    // The command line's JSON names the source too.
    let e = ask(&p, &sources, "social.example", "10.0.0.78");
    assert_eq!(
        serde_json::to_value(&e.client).unwrap()["mac_from"],
        "neighbor"
    );
}

// REQ: FLT-013 (ADR-183) — a MAC the caller gives is `given`: it identifies the client as before
// (`neighbor_mac`, the table that explain makes for it), even where the node's own table holds
// another MAC for the address.
#[test]
fn flt_013_a_given_mac_is_reported_as_given() {
    use telltale_policy::MacTable;
    let (p, sources) = setup();
    let ip: IpAddr = "10.0.0.78".parse().unwrap();
    p.neighbors.swap(MacTable::from_sources(
        [],
        [(ip, [0x02, 0, 0, 0, 0, 0x99])],
        [],
        0,
    ));
    let req = Request {
        name: "social.example",
        qtype: rtype::A,
        client: ip,
        mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        client_id: None,
        site: None,
    };
    let e = p.explain(&req, |n| sources.get(n).cloned()).unwrap();
    assert_eq!(e.client.identified_by, "neighbor_mac");
    assert_eq!(e.client.mac_from, Some("given"));
    assert_eq!(e.client.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(e.client.device.as_deref(), Some("tablet"));
}

// ---- REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — the names a cached answer points to ----

/// The address every cached chain here ends in: a blocked answer doesn't carry it.
const CHAIN_IP: [u8; 4] = [203, 0, 113, 9];

/// Puts `name` (type `qtype`) in `cache` as an upstream answered it: through the CNAME records
/// `via` (the name points to the first, each to the next), ending in an address for the last.
fn cache_chain(p: &Pipeline, cache: &Cache, name: &str, qtype: u16, via: &[&str]) {
    let mut owner = name;
    let pairs: Vec<(&str, &str)> = via
        .iter()
        .map(|t| {
            let pair = (owner, *t);
            owner = t;
            pair
        })
        .collect();
    cache_pairs(p, cache, name, qtype, &pairs, owner);
}

/// The answer to `name` (type `qtype`) put in `cache`: the CNAME records `pairs` (owner, target) in
/// that order, wherever their owners are, then an address for `last`.
fn cache_pairs(
    p: &Pipeline,
    cache: &Cache,
    name: &str,
    qtype: u16,
    pairs: &[(&str, &str)],
    last: &str,
) {
    let qn = NameBuf::from_presentation(name).unwrap();
    let mut qb = [0u8; 512];
    let qlen = build_query(&mut qb, 7, &qn, qtype, 1, true, Some(EdnsOut::new(1232))).unwrap();
    let q = parse_query(&qb[..qlen]).unwrap();
    let mut out = [0u8; 8192];
    let mut b = telltale_proto::ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    for (owner, target) in pairs {
        let owner = NameBuf::from_presentation(owner).unwrap();
        let target = NameBuf::from_presentation(target).unwrap();
        b.answer_rdata(Some(&owner), rtype::CNAME, 300, target.as_wire())
            .unwrap();
    }
    let address: Vec<u8> = if qtype == rtype::AAAA {
        let mut v = vec![0u8; 12];
        v.extend_from_slice(&CHAIN_IP);
        v
    } else {
        CHAIN_IP.to_vec()
    };
    let last = NameBuf::from_presentation(last).unwrap();
    b.answer_rdata(Some(&last), qtype, 300, &address).unwrap();
    let len = b.finish(None).unwrap();
    let view = p
        .current()
        .router
        .select(&Question::from_query(&q), &["default"])
        .unwrap()
        .view;
    let key = telltale_cache::CacheKey::new(&q, p.name_hash(qn.as_wire()).unwrap(), view);
    cache
        .insert(&key, &q, &out[..len], std::time::Instant::now())
        .unwrap();
}

/// What the API reads: the cached wire answer of `name` and `qtype`, as the node's cache has it.
fn cached_wire(cache: &Cache, name: &str, qtype: u16) -> CachedAnswer {
    let n = NameBuf::from_presentation(name).unwrap();
    cache
        .inspect_with_wire(&n, std::time::Instant::now())
        .into_iter()
        .find(|(e, _)| e.qtype == qtype)
        .map_or_else(
            || CachedAnswer::Unavailable("not cached".into()),
            |(_, wire)| CachedAnswer::Wire(wire),
        )
}

/// Explains `name` (type `qtype`) for `client`, reading the names its cached answer points to from
/// `cache`.
fn ask_chain(
    p: &Pipeline,
    sources: &HashMap<String, Vec<u8>>,
    cache: &Cache,
    name: &str,
    qtype: u16,
    client: &str,
) -> Explanation {
    let req = Request {
        name,
        qtype,
        client: client.parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    explain_pipeline(p, &req, |n| sources.get(n).cloned(), &|_| {
        cached_wire(cache, name, qtype)
    })
    .unwrap()
}

/// `CONFIG` with a rule that only AAAA queries match, in the list only the kids group uses.
fn chain_config(extra: &str) -> String {
    let with_typed = CONFIG.replace(
        "rules = [\"||social.example^\"]",
        "rules = [\"||social.example^\", \"||typed.example^$dnstype=AAAA\"]",
    );
    assert_ne!(with_typed, CONFIG);
    format!("{with_typed}{extra}")
}

/// The name asked, no list or rule names it.
const ASKED: &str = "app.example.org";
/// A name the list `ads` blocks, one the list `ok` allows, and one no list has.
const LISTED: &str = "x.tracker.example.net";
const ALLOWED: &str = "ok.tracker.example.net";
const PLAIN: &str = "cdn.example.net";

/// One case of `flt_007_explain_chain_agrees_with_cname_block`.
struct Case {
    label: &'static str,
    /// Appended to the configuration: quick rules.
    extra: &'static str,
    /// The group to pause, if any.
    pause: Option<&'static str>,
    client: &'static str,
    qtype: u16,
    via: &'static [&'static str],
    /// The CNAME target that blocks the answer, as an index into `via`; `None`: none does.
    blocked: Option<usize>,
}

const CASES: &[Case] = &[
    Case {
        label: "a list blocks the target",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: Some(0),
    },
    Case {
        label: "a list allows the target",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[ALLOWED],
        blocked: None,
    },
    Case {
        label: "no rule names the target",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[PLAIN],
        blocked: None,
    },
    Case {
        label: "a quick allow on the target beats the list that blocks it",
        extra: "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"x.tracker.example.net\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: None,
    },
    Case {
        label: "a quick block on the target",
        extra: "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"cdn.example.net\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[PLAIN],
        blocked: Some(0),
    },
    Case {
        label: "a quick block beats the list that allows the target",
        extra: "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"ok.tracker.example.net\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[ALLOWED],
        blocked: Some(0),
    },
    Case {
        label: "a quick allow on the asked name does not cover its target",
        extra: "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"app.example.org\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: Some(0),
    },
    Case {
        label: "an expired quick allow does not apply",
        extra: "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"x.tracker.example.net\"\nexpires = \"2020-01-01T00:00:00Z\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: Some(0),
    },
    Case {
        label: "an expired quick block does not apply",
        extra: "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"cdn.example.net\"\nexpires = \"2020-01-01T00:00:00Z\"\n",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[PLAIN],
        blocked: None,
    },
    Case {
        label: "a paused group: no list decides",
        extra: "",
        pause: Some("default"),
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: None,
    },
    Case {
        label: "a paused group: a quick block does not apply",
        extra: "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"cdn.example.net\"\n",
        pause: Some("default"),
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[PLAIN],
        blocked: None,
    },
    Case {
        label: "a paused group: a quick allow still applies",
        extra: "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"x.tracker.example.net\"\n",
        pause: Some("default"),
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[LISTED],
        blocked: None,
    },
    Case {
        label: "a rule for AAAA blocks an AAAA answer",
        extra: "",
        pause: None,
        client: "10.0.0.5",
        qtype: rtype::AAAA,
        via: &["typed.example"],
        blocked: Some(0),
    },
    Case {
        label: "a rule for AAAA leaves an A answer",
        extra: "",
        pause: None,
        client: "10.0.0.5",
        qtype: rtype::A,
        via: &["typed.example"],
        blocked: None,
    },
    Case {
        label: "a list only the kids group uses: the kids",
        extra: "",
        pause: None,
        client: "10.0.0.5",
        qtype: rtype::A,
        via: &["social.example"],
        blocked: Some(0),
    },
    Case {
        label: "a list only the kids group uses: another group",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &["social.example"],
        blocked: None,
    },
    Case {
        label: "the first block wins, the names after it are not decided",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[PLAIN, LISTED, "y.tracker.example.net"],
        blocked: Some(1),
    },
    Case {
        label: "an allowed name before a blocked one",
        extra: "",
        pause: None,
        client: "10.0.0.9",
        qtype: rtype::A,
        via: &[ALLOWED, LISTED],
        blocked: Some(1),
    },
];

// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — the names Explain says an answer points to
// are decided as the pipeline decides them: one crafted answer goes to the pipeline's own CNAME
// inspection (a cache hit, which runs `cname_block`) and to the explanation's chain, and both reach
// the same verdict, for the cases that decide it: lists, a quick allow or block on the target, one
// that has ended, a paused group, a rule for one type, a list only some groups use, and the order
// quick rules, lists, and answer order.
#[test]
fn flt_007_explain_chain_agrees_with_cname_block() {
    for case in CASES {
        let (p, sources, cache) = setup_cached(&chain_config(case.extra));
        if let Some(group) = case.pause {
            p.pause.pause_group(group, unix_now() + 600);
        }
        cache_chain(&p, &cache, ASKED, case.qtype, case.via);
        let label = case.label;
        // The pipeline: a cache hit, answered at once; the address is gone when it blocks.
        let answer = served_type(&p, ASKED, case.qtype, case.client)
            .unwrap_or_else(|| panic!("{label}: the pipeline didn't serve the cached answer"));
        let pipeline_blocks = !contains(&answer, &CHAIN_IP);
        // The explanation.
        let e = ask_chain(&p, &sources, &cache, ASKED, case.qtype, case.client);
        let blocking: Vec<usize> = e
            .chain
            .iter()
            .enumerate()
            .filter(|(_, h)| h.outcome == HopOutcome::Blocked)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            e.chain.len(),
            case.via.len(),
            "{label}: one hop per CNAME: {:?}",
            e.chain
        );
        assert_eq!(
            pipeline_blocks,
            !blocking.is_empty(),
            "{label}: the pipeline and the chain disagree: {:?} / {}",
            e.chain,
            e.summary
        );
        assert_eq!(
            blocking.first().copied(),
            case.blocked,
            "{label}: the blocking hop: {:?}",
            e.chain
        );
        assert!(blocking.len() <= 1, "{label}: one block at most");
        // The names in answer order, each from the one before.
        let mut owner = ASKED;
        for (hop, via) in e.chain.iter().zip(case.via) {
            assert_eq!(
                (hop.name.as_str(), hop.target.as_str()),
                (owner, *via),
                "{label}"
            );
            owner = via;
        }
        // The names after the block are not decided.
        if let Some(b) = case.blocked {
            assert!(
                e.chain[b + 1..]
                    .iter()
                    .all(|h| h.outcome == HopOutcome::NotChecked),
                "{label}: {:?}",
                e.chain
            );
        }
    }
}

// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — the issue's case: the asked name is allowed
// by a quick rule, the name its cached answer points to is blocked by a list. `outcome` stays about
// the asked name; the summary leads with the blocked name; the hop names the list, the kind of
// rule and the line.
#[test]
fn flt_007_explain_follows_cached_cname_chain() {
    let (p, sources, cache) = setup_cached(&chain_config(
        "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"app.example.org\"\n",
    ));
    cache_chain(&p, &cache, ASKED, rtype::A, &[LISTED]);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Allowed, "{}", e.summary);
    assert!(
        e.summary.starts_with(
            "the name is allowed, but the name it points to, x.tracker.example.net, is blocked by list ads"
        ),
        "{}",
        e.summary
    );
    assert!(e.chain_note.is_none(), "{:?}", e.chain_note);
    let hop = &e.chain[0];
    assert_eq!(hop.name, ASKED);
    assert_eq!(hop.target, LISTED);
    assert_eq!(hop.outcome, HopOutcome::Blocked);
    assert_eq!(hop.list.as_deref(), Some("ads"));
    assert_eq!(hop.rule, Some("domain"));
    let note = hop.note.as_deref().unwrap_or("");
    assert!(
        note.contains("tracker.example.net") && note.contains("||tracker.example.net^"),
        "the listed name and its line: {note}"
    );
    // The answer the pipeline gives agrees.
    let answer = served(&p, ASKED, "10.0.0.9").expect("a cache hit");
    assert!(contains(&answer, b"CNAME target blocked by list ads"));
    // For the API: `outcome` is as before, the chain is an additional field.
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["outcome"], "allowed");
    assert_eq!(v["chain"][0]["outcome"], "blocked");
    assert_eq!(v["chain"][0]["rule"], "domain");
    assert!(v.get("view").is_none(), "the view is not part of the text");
    // A name no rule blocks, asked from the same client, has the hop and no block.
    let cdn = "www.example.org";
    cache_chain(&p, &cache, cdn, rtype::A, &[PLAIN]);
    let e = ask_chain(&p, &sources, &cache, cdn, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 1);
    assert_eq!(e.chain[0].outcome, HopOutcome::Resolved);
    assert_eq!(e.summary, "no rule applies; resolved normally");
}

// REQ: FLT-007, FLT-013 (ADR-291) — a blocking quick rule is a hop with the quick rule as its list
// and `quick` as its kind; a quick allow and a list allow are `allowed`; a paused group is
// `not_checked` with the reason.
#[test]
fn flt_007_explain_chain_names_the_deciding_rule() {
    let rules = "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"cdn.example.net\"\nnote = \"cdn\"\n\
                 [[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"x.tracker.example.net\"\n";
    let (p, sources, cache) = setup_cached(&chain_config(rules));
    cache_chain(&p, &cache, ASKED, rtype::A, &[LISTED, ALLOWED, PLAIN]);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    let got: Vec<(HopOutcome, Option<&str>, Option<&str>)> = e
        .chain
        .iter()
        .map(|h| (h.outcome, h.list.as_deref(), h.rule))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                HopOutcome::Allowed,
                Some("quick rule: x.tracker.example.net"),
                Some("quick")
            ),
            (HopOutcome::Allowed, Some("ok"), Some("domain")),
            (HopOutcome::Blocked, Some("quick rule: cdn"), Some("quick")),
        ]
    );
    assert!(
        e.summary.contains("blocked by a quick rule (cdn)"),
        "{}",
        e.summary
    );
    // Paused: nothing is decided by a list, and the hops say why.
    p.pause.pause_group("default", unix_now() + 600);
    cache_chain(&p, &cache, "www.example.org", rtype::A, &[ALLOWED, LISTED]);
    let e = ask_chain(
        &p,
        &sources,
        &cache,
        "www.example.org",
        rtype::A,
        "10.0.0.9",
    );
    // The pipeline stops at the first name a paused group would send to a list: no later name
    // is looked at, a quick allow on it included.
    assert_eq!(
        e.chain.iter().map(|h| h.outcome).collect::<Vec<_>>(),
        vec![HopOutcome::NotChecked, HopOutcome::NotChecked]
    );
    assert!(
        e.chain[0].note.as_deref().unwrap_or("").contains("paused"),
        "{:?}",
        e.chain[0]
    );
}

// REQ: FLT-007, FLT-013 (ADR-291) — a name with no cached answer, an offline explanation, and an
// answer with no CNAME say why there is no chain; so do the outcomes that read no answer.
#[test]
fn flt_007_explain_chain_says_why_it_is_empty() {
    let (p, sources, cache) = setup_cached(&chain_config(""));
    // No answer cached for the name.
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert!(e.chain.is_empty());
    assert_eq!(e.chain_note.as_deref(), Some("not cached"));
    // The offline explanation (no cache to read, as the command line runs it) is what it was:
    // no `chain_note`, and its notes do not point to a `chain` it cannot have.
    let e = ask(&p, &sources, ASKED, "10.0.0.9");
    assert!(e.chain.is_empty());
    assert!(e.chain_note.is_none(), "{:?}", e.chain_note);
    assert!(
        e.notes.iter().all(|n| !n.contains("`chain`")),
        "{:?}",
        e.notes
    );
    assert!(
        e.notes.iter().any(|n| n.contains("CNAME targets")),
        "{:?}",
        e.notes
    );
    // A cached answer with no CNAME.
    cache_chain(&p, &cache, ASKED, rtype::A, &[]);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert!(e.chain.is_empty());
    assert!(
        e.chain_note.as_deref().unwrap_or("").contains("no CNAME"),
        "{:?}",
        e.chain_note
    );
    // The asked name is blocked itself, or is refused: no answer is read.
    cache_chain(&p, &cache, "ads.example.com", rtype::A, &[PLAIN]);
    let e = ask_chain(
        &p,
        &sources,
        &cache,
        "ads.example.com",
        rtype::A,
        "10.0.0.9",
    );
    assert_eq!(e.outcome, Outcome::Blocked);
    assert!(e.chain.is_empty());
    assert!(
        e.chain_note.as_deref().unwrap_or("").contains("blocked"),
        "{:?}",
        e.chain_note
    );
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "192.0.2.1");
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(e.chain_note.is_some());
    // The JSON has the note and no empty chain.
    let v = serde_json::to_value(&e).unwrap();
    assert!(
        v.get("chain").is_none() && v["chain_note"].is_string(),
        "{v}"
    );
}

// REQ: FLT-007, FLT-013 (ADR-291) — an answer with many CNAMEs lists the first eight names and
// always the blocking one, even past the cut, and says that names were left out.
#[test]
fn flt_007_explain_chain_cap_keeps_the_blocking_hop() {
    let names: Vec<String> = (1..=12).map(|i| format!("n{i}.example.net")).collect();
    let via: Vec<&str> = names.iter().map(String::as_str).collect();
    // The eleventh name is blocked (a quick rule): past the cut.
    let late = "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"n11.example.net\"\n";
    let (p, sources, cache) = setup_cached(&chain_config(late));
    cache_chain(&p, &cache, ASKED, rtype::A, &via);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 9, "{:?}", e.chain);
    assert_eq!(e.chain[8].target, "n11.example.net");
    assert_eq!(e.chain[8].outcome, HopOutcome::Blocked);
    assert!(
        e.chain[7]
            .note
            .as_deref()
            .unwrap_or("")
            .contains("2 more names before the blocked one"),
        "{:?}",
        e.chain[7]
    );
    assert!(
        e.chain[..8]
            .iter()
            .all(|h| h.outcome == HopOutcome::Resolved)
    );
    assert!(e.summary.contains("n11.example.net"), "{}", e.summary);
    // Both cuts are said, as the early one below is: how many names, and how many are listed.
    let said = e.chain_note.as_deref().unwrap_or("");
    assert!(
        said.contains("12 names") && said.contains("9 are listed"),
        "{said}"
    );
    // The same answer, blocked early: the first eight are listed, with the note.
    let early = "[[rule]]\nid = \"qb\"\naction = \"block\"\ndomain = \"n3.example.net\"\n";
    let (p, sources, cache) = setup_cached(&chain_config(early));
    cache_chain(&p, &cache, ASKED, rtype::A, &via);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 8);
    assert_eq!(e.chain[2].outcome, HopOutcome::Blocked);
    assert!(
        e.chain[3..]
            .iter()
            .all(|h| h.outcome == HopOutcome::NotChecked)
    );
    assert!(
        e.chain_note.as_deref().unwrap_or("").contains("12 names"),
        "{:?}",
        e.chain_note
    );
    // And without a block: the cut is only said.
    let (p, sources, cache) = setup_cached(&chain_config(""));
    cache_chain(&p, &cache, ASKED, rtype::A, &via);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 8);
    assert!(e.chain_note.is_some());
}

// REQ: FLT-007 (ADR-291) — `cname_block` reads every CNAME record of the answer section, wherever
// its owner is; so does the walk. A CNAME for a name that is not on the asked name's path still
// blocks the answer in the pipeline, and is listed (and decided) in the chain.
#[test]
fn flt_007_explain_chain_reads_a_cname_off_the_names_path() {
    let (p, sources, cache) = setup_cached(&chain_config(""));
    let off_path = "elsewhere.example.net";
    cache_pairs(
        &p,
        &cache,
        ASKED,
        rtype::A,
        &[(ASKED, PLAIN), (off_path, LISTED)],
        PLAIN,
    );
    let answer = served_type(&p, ASKED, rtype::A, "10.0.0.9").unwrap();
    assert!(!contains(&answer, &CHAIN_IP), "the pipeline blocks it");
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 2, "{:?}", e.chain);
    assert_eq!(
        (e.chain[1].name.as_str(), e.chain[1].target.as_str()),
        (off_path, LISTED)
    );
    assert_eq!(e.chain[1].outcome, HopOutcome::Blocked);
    assert!(e.summary.contains(LISTED), "{}", e.summary);
}

// REQ: FLT-007 (ADR-291) — a CNAME to its own name and two names pointing at each other are
// listed once each: the walk reads the records, it never follows them.
#[test]
fn flt_007_explain_chain_lists_a_self_cname_and_a_loop() {
    let (p, sources, cache) = setup_cached(&chain_config(""));
    cache_pairs(&p, &cache, ASKED, rtype::A, &[(ASKED, ASKED)], ASKED);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 1, "{:?}", e.chain);
    assert_eq!(e.chain[0].name, e.chain[0].target);
    assert_eq!(e.chain[0].outcome, HopOutcome::Resolved);

    let (p, sources, cache) = setup_cached(&chain_config(""));
    cache_pairs(
        &p,
        &cache,
        ASKED,
        rtype::A,
        &[(ASKED, PLAIN), (PLAIN, ASKED)],
        ASKED,
    );
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 2, "{:?}", e.chain);
    assert!(e.chain.iter().all(|h| h.outcome == HopOutcome::Resolved));
}

/// A resource record of class IN, TTL 300, as bytes: `owner` is already encoded (a name or a pointer).
fn raw_record(owner: &[u8], qtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut v = owner.to_vec();
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&[0, 1, 0, 0, 1, 0x2c]);
    v.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    v.extend_from_slice(rdata);
    v
}

/// A response for `app.example.org A` claiming `answers` records, then `body` (its records, which
/// start at offset 33; `app.example.org` is at 12 and `example.org` at 16).
fn raw_wire(answers: u16, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0, 7, 0x81, 0x80, 0, 1];
    v.extend_from_slice(&answers.to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(b"\x03app\x07example\x03org\x00");
    v.extend_from_slice(&[0, 1, 0, 1]);
    v.extend_from_slice(body);
    v
}

/// Explains `ASKED` with the answer `wire` as the cached one.
fn ask_wire(p: &Pipeline, sources: &HashMap<String, Vec<u8>>, wire: &[u8]) -> Explanation {
    let req = Request {
        name: ASKED,
        qtype: rtype::A,
        client: "10.0.0.9".parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    explain_pipeline(p, &req, |n| sources.get(n).cloned(), &|_| {
        CachedAnswer::Wire(wire.to_vec())
    })
    .unwrap()
}

// REQ: FLT-007 (ADR-291) — names in compressed form (the owner a pointer to the question, a
// target that ends in a pointer, an owner that points into an earlier record) are read as the
// pipeline reads them.
#[test]
fn flt_007_explain_chain_reads_compressed_names() {
    let block = "[[rule]]\nid = \"qe\"\naction = \"block\"\ndomain = \"edge.example.org\"\n";
    let (p, sources, _cache) = setup_cached(&chain_config(block));
    // Record 1 at 33: app.example.org -> cdn.<example.org>, its rdata at 45.
    let first = raw_record(&[0xC0, 0x0C], rtype::CNAME, b"\x03cdn\xC0\x10");
    assert_eq!(33 + first.len() - 6, 45);
    // Record 2: <cdn.example.org> (a pointer to the rdata above) -> edge.<example.org>.
    let second = raw_record(&[0xC0, 0x2D], rtype::CNAME, b"\x04edge\xC0\x10");
    let wire = raw_wire(2, &[first, second].concat());
    let e = ask_wire(&p, &sources, &wire);
    assert_eq!(e.chain.len(), 2, "{:?}", e.chain);
    assert_eq!(
        (e.chain[0].name.as_str(), e.chain[0].target.as_str()),
        (ASKED, "cdn.example.org")
    );
    assert_eq!(
        (e.chain[1].name.as_str(), e.chain[1].target.as_str()),
        ("cdn.example.org", "edge.example.org")
    );
    assert_eq!(e.chain[1].outcome, HopOutcome::Blocked, "{:?}", e.chain);
}

// REQ: FLT-007 (ADR-291) — a cached answer that is cut short, or whose names are broken, never
// panics or hangs: a short one can't be read (and says so, apart from "no CNAME"), a cut one lists
// the names before the cut and says it was cut, a name that points to itself is left out.
#[test]
fn flt_007_explain_chain_survives_a_malformed_answer() {
    let (p, sources, _cache) = setup_cached(&chain_config(""));
    // Shorter than a header: not an answer.
    for wire in [&[][..], &[1, 2, 3][..]] {
        let e = ask_wire(&p, &sources, wire);
        assert!(e.chain.is_empty(), "{:?}", e.chain);
        let note = e.chain_note.as_deref().unwrap_or("");
        assert!(note.contains("can't be read"), "{note}");
    }
    // A header that counts records the message doesn't have, after a question that is cut.
    let header_only = raw_wire(3, &[]);
    let e = ask_wire(&p, &sources, &header_only[..20]);
    assert!(e.chain.is_empty());
    assert!(
        e.chain_note
            .as_deref()
            .unwrap_or("")
            .contains("can't be read")
    );
    // One whole record, then half of a second.
    let first = raw_record(&[0xC0, 0x0C], rtype::CNAME, b"\x03cdn\xC0\x10");
    let second = raw_record(&[0xC0, 0x0C], rtype::CNAME, b"\x04edge\xC0\x10");
    let wire = raw_wire(2, &[first.clone(), second[..7].to_vec()].concat());
    let e = ask_wire(&p, &sources, &wire);
    assert_eq!(e.chain.len(), 1, "{:?}", e.chain);
    assert!(
        e.chain_note.as_deref().unwrap_or("").contains("cut short"),
        "{:?}",
        e.chain_note
    );
    // A target that is a pointer to itself (offset 45): not a name; the record is left out.
    let looped = raw_record(&[0xC0, 0x0C], rtype::CNAME, &[0xC0, 0x2D]);
    let e = ask_wire(&p, &sources, &raw_wire(1, &looped));
    assert!(e.chain.is_empty(), "{:?}", e.chain);
    assert!(
        e.chain_note.as_deref().unwrap_or("").contains("no CNAME"),
        "{:?}",
        e.chain_note
    );
}

// REQ: FLT-007 (ADR-291) — more CNAME records than the pipeline-sized cap are decided up to the
// cap and the note says so; the first eight are listed.
#[test]
fn flt_007_explain_chain_stops_at_the_record_cap() {
    let names: Vec<String> = (1..=70).map(|i| format!("n{i}.example.net")).collect();
    let via: Vec<&str> = names.iter().map(String::as_str).collect();
    let (p, sources, cache) = setup_cached(&chain_config(""));
    cache_chain(&p, &cache, ASKED, rtype::A, &via);
    let e = ask_chain(&p, &sources, &cache, ASKED, rtype::A, "10.0.0.9");
    assert_eq!(e.chain.len(), 8, "{:?}", e.chain);
    let note = e.chain_note.as_deref().unwrap_or("");
    assert!(note.contains("64 names"), "{note}");
    assert!(note.contains("more than 64 CNAME records"), "{note}");
}

// REQ: FLT-007, FLT-013 (ADR-291) — the explanation asks for the cached answer of the route that
// would answer the client (its view), not of any route: a name routed to another upstream group
// has another view than one that is not.
#[test]
fn flt_007_explain_asks_for_the_answer_of_the_clients_route() {
    let routed = "[[route]]\nmatch_suffix = [\"lan.example.org\"]\nupstream_group = \"lan\"\n";
    let (p, sources, _cache) = setup_cached(&chain_config(routed));
    let seen = std::cell::Cell::new(None);
    let ask = |name: &str| {
        seen.set(None);
        let req = Request {
            name,
            qtype: rtype::A,
            client: "10.0.0.9".parse().unwrap(),
            mac: None,
            client_id: None,
            site: None,
        };
        explain_pipeline(&p, &req, |n| sources.get(n).cloned(), &|view| {
            seen.set(Some(view));
            CachedAnswer::Unavailable("not here".into())
        })
        .unwrap();
        seen.get()
    };
    let default = ask(ASKED);
    let lan = ask("app.lan.example.org");
    assert_eq!(default, Some(Some(0)));
    assert!(matches!(lan, Some(Some(v)) if v != 0), "{lan:?}");
}

/// REQ: DNS-010, FLT-013, FLT-007 (ADR-293) — a local CNAME to a name that is not local data: the
/// explanation says what the pipeline does with the target (blocked by the group, or resolved by
/// a route), and the name asked stays local data. A chain that stays in local data is as before.
#[test]
fn dns_010_explain_agrees_with_the_pipeline_on_a_chased_cname() {
    let extra = r#"
[[record]]
name = "web.home.arpa"
type = "CNAME"
value = "www.example.org"
[[record]]
name = "blk.home.arpa"
type = "CNAME"
value = "ads.example.com"
[[record]]
name = "soc.home.arpa"
type = "CNAME"
value = "social.example"
[[record]]
name = "loc.home.arpa"
type = "CNAME"
value = "nas.home.arpa"
"#;
    let (p, sources) = setup_with(extra);
    // The default group: the ads list. The kids (10.0.0.5): the ads and social lists.
    for (name, client, blocked_by) in [
        ("web.home.arpa", "10.0.0.9", None),
        ("web.home.arpa", "10.0.0.5", None),
        ("blk.home.arpa", "10.0.0.9", Some("ads")),
        ("blk.home.arpa", "10.0.0.5", Some("ads")),
        ("soc.home.arpa", "10.0.0.9", None),
        ("soc.home.arpa", "10.0.0.5", Some("strict")),
    ] {
        let e = ask(&p, &sources, name, client);
        let answer = served(&p, name, client);
        let label = format!("{name} from {client}: {}", e.summary);
        assert_eq!(
            e.outcome,
            Outcome::Local,
            "the name asked is local data: {label}"
        );
        assert!(e.summary.contains("not local data"), "{label}");
        if let Some(list) = blocked_by {
            let a = answer.unwrap_or_else(|| panic!("{label}: the pipeline forwarded"));
            assert!(
                contains(&a, format!("blocked by list {list}").as_bytes()),
                "{label}"
            );
            assert!(
                e.summary.contains(&format!("blocked by list {list}")),
                "{label}"
            );
            assert!(e.route.is_none(), "{label}");
        } else {
            assert!(
                answer.is_none(),
                "{label}: the pipeline answered without forwarding"
            );
            assert!(e.summary.contains("resolved like any name"), "{label}");
            assert_eq!(
                e.route.as_ref().map(|r| &*r.group),
                Some("default"),
                "{label}"
            );
        }
    }
    let e = ask(&p, &sources, "loc.home.arpa", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Local);
    assert!(!e.summary.contains("not local data"), "{}", e.summary);
    assert!(served(&p, "loc.home.arpa", "10.0.0.9").is_some());
}

/// REQ: DNS-010, FLT-010, FLT-013, FLT-005 (ADR-293) — the explanation of a chased target takes the
/// decisions the pipeline takes, in its order: a quick rule decides before a block-everything
/// schedule and the lists, the schedule before the lists, and a paused group's lists do not apply.
#[test]
fn dns_010_explain_agrees_with_the_pipeline_on_quick_rules_schedules_and_pause() {
    let extra = r#"
[[group]]
name = "night"
networks = ["10.0.3.0/24"]
schedules = ["always"]
[[schedule]]
name = "always"
action = "block_all"
tz = "UTC"
window = [{ days = ["daily"], start = "00:00", end = "23:59" }]
[[rule]]
id = "qa"
action = "allow"
domain = "ads.example.com"
[[rule]]
id = "qb"
action = "block"
domain = "www.example.org"
[[record]]
name = "allow.home.arpa"
type = "CNAME"
value = "ads.example.com"
[[record]]
name = "block.home.arpa"
type = "CNAME"
value = "www.example.org"
[[record]]
name = "plain.home.arpa"
type = "CNAME"
value = "plain.example.org"
[[record]]
name = "listed.home.arpa"
type = "CNAME"
value = "tracker.example.net"
"#;
    let (p, sources) = setup_with(extra);
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let compiled = telltale_config::schedule::compile(&cfg);
    let clients = telltale_policy::ClientTable::from_config(&cfg);
    p.schedules
        .store(Arc::new(crate::pipeline::ScheduleNow::compute(
            &cfg,
            &compiled,
            clients.groups(),
            1_791_237_600, // Monday 2026-10-05 22:00 UTC: inside the window
        )));
    // (name, client, what the target meets: None is nothing, so it is resolved)
    let check = |p: &Arc<Pipeline>, cases: &[(&str, &str, Option<&str>)]| {
        for (name, client, blocked_by) in cases {
            let e = ask(p, &sources, name, client);
            let answer = served(p, name, client);
            let label = format!("{name} from {client}: {}", e.summary);
            assert_eq!(e.outcome, Outcome::Local, "{label}");
            if let Some(by) = blocked_by {
                assert!(answer.is_some(), "{label}: the pipeline forwarded");
                assert!(e.summary.contains(by), "{label}");
            } else {
                assert!(answer.is_none(), "{label}: the pipeline answered");
                assert!(e.summary.contains("resolved like any name"), "{label}");
            }
        }
    };
    check(
        &p,
        &[
            // A quick allow beats the list, and beats the schedule.
            ("allow.home.arpa", "10.0.0.9", None),
            ("allow.home.arpa", "10.0.3.5", None),
            // A quick block, and a schedule that blocks every target of its group.
            (
                "block.home.arpa",
                "10.0.0.9",
                Some("blocked by a quick rule"),
            ),
            (
                "plain.home.arpa",
                "10.0.3.5",
                Some("blocked by schedule always"),
            ),
            ("plain.home.arpa", "10.0.0.9", None),
            ("listed.home.arpa", "10.0.0.9", Some("blocked by list ads")),
        ],
    );
    // Paused: the group's lists do not apply to the target.
    p.pause.pause_group("default", unix_now() + 600);
    check(&p, &[("listed.home.arpa", "10.0.0.9", None)]);
}

/// REQ: DNS-010, FLT-013 (ADR-293) — a chain of local CNAMEs longer than the chase follows, that
/// leaves local data at its end, is SERVFAIL in the pipeline, and the explanation says so.
#[test]
fn dns_010_explain_says_a_too_long_chain_is_servfail() {
    let mut extra = String::new();
    for i in 0..9 {
        let to = if i == 8 {
            "far.example.org".to_owned()
        } else {
            format!("h{}.home.arpa", i + 1)
        };
        std::fmt::Write::write_fmt(
            &mut extra,
            format_args!(
                "[[record]]\nname = \"h{i}.home.arpa\"\ntype = \"CNAME\"\nvalue = \"{to}\"\n"
            ),
        )
        .unwrap();
    }
    let (p, sources) = setup_with(&extra);
    let e = ask(&p, &sources, "h0.home.arpa", "10.0.0.9");
    assert_eq!(e.outcome, Outcome::Local, "{}", e.summary);
    assert!(e.summary.contains("longer than 8"), "{}", e.summary);
    let answer = served(&p, "h0.home.arpa", "10.0.0.9").expect("answered at once");
    assert_eq!(
        telltale_proto::summarize(&answer).unwrap().rcode,
        rcode::SERVFAIL
    );
}

/// What the filter marks as the winner, and whether Explain calls it overridden.
fn winner_of(e: &Explanation) -> Option<(&telltale_filter::explain::ExplainedRule, bool)> {
    e.filter
        .as_ref()?
        .rules
        .iter()
        .find(|r| r.winner)
        .map(|r| (r, overridden(e.decided_by, r)))
}

/// REQ: OBS-048 (ADR-308) — `decided_by` names the step that decided the filtering, for each step,
/// and is absent for a query answered before filtering.
#[test]
fn obs_048_decided_by_names_the_step_that_decided() {
    let extra = r#"
[[rule]]
id = "tablet-ads"
action = "allow"
domain = "ads.example.com"
devices = ["tablet"]
note = "tablet game"
[[rule]]
id = "kids-org"
action = "block"
domain = "example.org"
groups = ["kids"]

[[list]]
name = "rw"
rules = ["||rw.example^$dnsrewrite=192.0.2.55"]
[[group]]
name = "home"
networks = ["10.0.6.0/24"]
lists = ["rw"]

[[group]]
name = "night"
networks = ["10.0.3.0/24"]
schedules = ["always"]
[[schedule]]
name = "always"
action = "block_all"
tz = "UTC"
window = [{ days = ["daily"], start = "00:00", end = "23:59" }]
"#;
    let (p, sources) = setup_with(extra);
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let compiled = telltale_config::schedule::compile(&cfg);
    let clients = telltale_policy::ClientTable::from_config(&cfg);
    p.schedules
        .store(Arc::new(crate::pipeline::ScheduleNow::compute(
            &cfg,
            &compiled,
            clients.groups(),
            1_791_237_600, // inside the window
        )));
    let by = |name: &str, client: &str| ask(&p, &sources, name, client).decided_by;
    // A quick allow and a quick block, before any list.
    assert_eq!(
        by("ads.example.com", "10.0.0.5"),
        Some(DecidedBy::QuickRule)
    );
    assert_eq!(
        by("www.example.org", "10.0.0.5"),
        Some(DecidedBy::QuickRule)
    );
    // A block-everything schedule.
    assert_eq!(by("www.example.net", "10.0.3.5"), Some(DecidedBy::Schedule));
    // A list's `$dnsrewrite`.
    assert_eq!(
        by("www.rw.example", "10.0.6.5"),
        Some(DecidedBy::ListRewrite)
    );
    // A list that blocks, and a list that allows.
    assert_eq!(by("ads.example.com", "10.0.0.9"), Some(DecidedBy::List));
    assert_eq!(
        by("ok.tracker.example.net", "10.0.0.9"),
        Some(DecidedBy::List)
    );
    // A match with blocking paused: nothing decides.
    p.pause.pause_group("kids", unix_now() + 600);
    assert_eq!(by("social.example", "10.0.0.5"), Some(DecidedBy::Paused));
    // No rule applies.
    assert_eq!(by("www.example.net", "10.0.0.9"), Some(DecidedBy::NoRule));
    // Answered before filtering: refused, special, local.
    assert_eq!(by("example.com", "203.0.113.9"), None);
    assert_eq!(by("localhost", "10.0.0.9"), None);
    assert_eq!(by("nas.home.arpa", "10.0.0.9"), None);
    // The quick rule is named, with what the policy holds.
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.5");
    let q = e.deciding_rule.expect("the deciding rule");
    assert_eq!(
        (q.id.as_str(), q.allow, q.domain.as_str(), q.note.as_deref()),
        ("tablet-ads", true, "ads.example.com", Some("tablet game"))
    );
    assert_eq!(q.targets, ["tablet"]);
    assert_eq!(q.expires, None);
    assert!(
        ask(&p, &sources, "ads.example.com", "10.0.0.9")
            .deciding_rule
            .is_none()
    );
}

/// REQ: OBS-048 (ADR-308) — a quick rule, a schedule or a pause supersedes the list's winner, which
/// stays the winner (`winner` keeps its meaning) and is marked overridden; where the list decides,
/// nothing is marked; a winning `$dnsrewrite` modifier rule is not marked, a winning plain rule of
/// a list that also rewrites is.
#[test]
fn obs_048_a_quick_rule_overrides_the_list_winner_and_winner_is_kept() {
    let extra = r#"
[[rule]]
id = "tablet-ads"
action = "allow"
domain = "ads.example.com"
devices = ["tablet"]

[[list]]
name = "rw"
rules = ["||both.example^", "||both.example^$dnsrewrite=NOERROR;A;192.0.2.66", "||rw.example^$dnsrewrite=192.0.2.55"]
[[group]]
name = "home"
networks = ["10.0.6.0/24"]
lists = ["rw"]

[[group]]
name = "night"
networks = ["10.0.3.0/24"]
schedules = ["always"]
[[schedule]]
name = "always"
action = "block_all"
tz = "UTC"
window = [{ days = ["daily"], start = "00:00", end = "23:59" }]
"#;
    let (p, sources) = setup_with(extra);
    let cfg = telltale_config::Loader::new()
        .toml_str("t.toml", format!("{CONFIG}{extra}"))
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let compiled = telltale_config::schedule::compile(&cfg);
    let clients = telltale_policy::ClientTable::from_config(&cfg);
    p.schedules
        .store(Arc::new(crate::pipeline::ScheduleNow::compute(
            &cfg,
            &compiled,
            clients.groups(),
            1_791_237_600, // inside the window
        )));
    // The tablet's list still matches, and still wins among the lists; the quick rule decides.
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.5");
    assert_eq!(e.outcome, Outcome::Allowed);
    let (rule, over) = winner_of(&e).expect("the list's winner is kept");
    assert_eq!(rule.list, "ads");
    assert!(over, "a quick rule decides before the lists");
    // Another device: the list decides; nothing is overridden.
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.9");
    let (rule, over) = winner_of(&e).expect("a winner");
    assert_eq!(rule.list, "ads");
    assert!(!over, "the list decides");
    assert!(
        e.filter
            .as_ref()
            .unwrap()
            .rules
            .iter()
            .all(|r| !overridden(e.decided_by, r))
    );
    // A block-everything schedule decides for a name no list matches, and nothing is marked overridden.
    let e = ask(&p, &sources, "www.example.net", "10.0.3.5");
    assert_eq!(e.decided_by, Some(DecidedBy::Schedule));
    assert!(
        e.filter
            .iter()
            .flat_map(|f| f.rules.iter())
            .all(|r| overridden(e.decided_by, r) == r.winner),
        "{:?}",
        e.filter
    );
    // Paused: the match is there, nothing decides, and the winner is marked.
    p.pause.pause_group("kids", unix_now() + 600);
    let e = ask(&p, &sources, "social.example", "10.0.0.5");
    let (_, over) = winner_of(&e).expect("a winner");
    assert!(over, "blocking is paused: the match is not applied");
    // A list that rewrites: the winner is the first enabled match; a plain rule is overridden by
    // the rewrite, a modifier rule (the rewriting one, as far as the explanation can tell) is not.
    let e = ask(&p, &sources, "both.example", "10.0.6.5");
    assert_eq!(e.decided_by, Some(DecidedBy::ListRewrite));
    let rows = &e.filter.as_ref().expect("the filter's rules").rules;
    assert_eq!(
        rows.iter().filter(|r| r.winner).count(),
        1,
        "one winner: {rows:?}"
    );
    for r in rows {
        // Only the winning row can be marked, and not when it is the rewriting (modifier) rule.
        let want = r.winner && r.kind != telltale_filter::explain::RuleKind::Modifier;
        assert_eq!(overridden(e.decided_by, r), want, "{r:?}");
    }
    // A name only a modifier rule matches: whatever the explanation lists, none of it is marked.
    let e = ask(&p, &sources, "www.rw.example", "10.0.6.5");
    assert_eq!(e.decided_by, Some(DecidedBy::ListRewrite));
    assert!(
        e.filter
            .as_ref()
            .is_none_or(|f| f.rules.iter().all(|r| !overridden(e.decided_by, r))),
        "a rule that rewrites is what decides, not overridden"
    );
}

/// REQ: OBS-048 (ADR-308) — the internal explanation keeps every field it had (the CLI's `--json`
/// is this), and adds `decided_by` and `deciding_rule` only when there is one; the text a person
/// reads is unchanged.
#[test]
fn obs_048_explain_json_keeps_every_existing_field() {
    let (p, sources) = setup_with(
        r#"
[[rule]]
id = "tablet-ads"
action = "allow"
domain = "ads.example.com"
devices = ["tablet"]
note = "tablet game"
"#,
    );
    let v = serde_json::to_value(ask(&p, &sources, "ads.example.com", "10.0.0.5")).unwrap();
    for k in [
        "name", "qtype", "client", "outcome", "summary", "filter", "notes",
    ] {
        assert!(v.get(k).is_some(), "`{k}` is still there: {v}");
    }
    assert_eq!(v["outcome"], "allowed");
    assert_eq!(
        v["summary"],
        "allowed by a quick rule (tablet game, for tablet), before any list; resolved normally"
    );
    assert_eq!(v["filter"]["rules"][0]["winner"], true, "winner is kept");
    assert_eq!(v["decided_by"], "quick_rule");
    assert_eq!(v["deciding_rule"]["id"], "tablet-ads");
    // Answered before filtering: neither field.
    let v = serde_json::to_value(ask(&p, &sources, "example.com", "203.0.113.9")).unwrap();
    assert!(
        v.get("decided_by").is_none() && v.get("deciding_rule").is_none(),
        "{v}"
    );
    // The CLI's text marks the quick rule and the overridden list rule.
    let e = ask(&p, &sources, "ads.example.com", "10.0.0.5");
    let mut out = Vec::new();
    render(&e, "a", &[], &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("quick    * allow ads.example.com for tablet"),
        "{text}"
    );
    assert!(
        text.contains("  = block"),
        "the list rule is overridden: {text}"
    );
    assert!(
        !text.contains("  * block"),
        "no star on a list rule: {text}"
    );
}

// ---- REQ: FLT-013, FLT-015 (ADR-328) — Explain and the answer filter.

/// `CONFIG` with rebinding protection, one allowed domain and one blocked range for `default`, and a
/// route for `lan.example`.
fn filtered_config(extra: &str) -> String {
    let group = "name = \"default\"\nlists = [\"ads\", \"ok\"]\n";
    assert!(CONFIG.contains(group));
    let with = format!(
        "{group}rebinding_protection = true\nrebinding_allow = [\"home.example\"]\nblock_answer_ips = [\"203.0.113.0/24\"]\n"
    );
    format!(
        "{}[[route]]\nmatch_suffix = [\"lan.example\"]\nupstream_group = \"lan\"\n{extra}",
        CONFIG.replace(group, &with)
    )
}

/// The answer to `name` (type `qtype`) put in `cache` as the upstream group that client `default`
/// is routed to gave it: one address.
fn cache_address(p: &Pipeline, cache: &Cache, name: &str, ip: std::net::IpAddr) {
    let qtype = if ip.is_ipv4() { rtype::A } else { rtype::AAAA };
    let qn = NameBuf::from_presentation(name).unwrap();
    let mut qb = [0u8; 512];
    let qlen = build_query(&mut qb, 7, &qn, qtype, 1, true, Some(EdnsOut::new(1232))).unwrap();
    let q = parse_query(&qb[..qlen]).unwrap();
    let mut out = [0u8; 512];
    let mut b = telltale_proto::ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    let data = match ip {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };
    b.answer_rdata(None, qtype, 300, &data).unwrap();
    let len = b.finish(None).unwrap();
    let view = p
        .current()
        .router
        .select(&Question::from_query(&q), &["default"])
        .unwrap()
        .view;
    let key = telltale_cache::CacheKey::new(&q, p.name_hash(qn.as_wire()).unwrap(), view);
    cache
        .insert(&key, &q, &out[..len], std::time::Instant::now())
        .unwrap();
}

/// A device of the `default` group of [`filtered_config`].
const DEFAULT_DEVICE: &str = "10.0.0.9";

fn filtered(e: &Explanation) -> &AnswerFilterInfo {
    e.answer_filter
        .as_ref()
        .unwrap_or_else(|| panic!("no answer filter: {e:?}"))
}

#[test]
#[allow(clippy::too_many_lines)] // one node, each case of the report
fn flt_013_explain_names_the_answer_filter() {
    let (p, sources, cache) = setup_cached(&filtered_config(
        "[[rule]]\nid = \"qa\"\naction = \"allow\"\ndomain = \"allowed.example.org\"\n",
    ));
    let explain = |name: &str| ask_chain(&p, &sources, &cache, name, rtype::A, DEFAULT_DEVICE);
    for (name, ip) in [
        ("evil.example.org", [10, 0, 0, 1]),
        ("allowed.example.org", [10, 0, 0, 2]),
        ("nas.home.example", [192, 168, 1, 2]),
        ("printer.lan.example", [192, 168, 1, 3]),
        ("www.example.org", [198, 51, 100, 1]),
        ("far.example.org", [203, 0, 113, 5]),
    ] {
        cache_address(&p, &cache, name, ip.into());
    }

    // A private answer for a public name: refused, and which address.
    let e = explain("evil.example.org");
    let f = filtered(&e);
    assert_eq!(f.outcome, AnswerOutcome::Refused, "{}", e.summary);
    assert_eq!(f.address.as_deref(), Some("10.0.0.1"));
    assert!(f.exempt_by.is_none() && f.rebinding_protection);
    assert!(
        e.summary
            .starts_with("no rule blocks the name, but rebinding protection refuses"),
        "{}",
        e.summary
    );
    assert_eq!(e.outcome, Outcome::Resolved, "the name's own outcome");

    // An allow rule says nothing of the answer.
    let e = explain("allowed.example.org");
    assert_eq!(
        filtered(&e).outcome,
        AnswerOutcome::Refused,
        "{}",
        e.summary
    );
    assert!(
        e.summary.starts_with("the name is allowed, but"),
        "{}",
        e.summary
    );

    // Exempt, and by what.
    let e = explain("nas.home.example");
    let f = filtered(&e);
    assert_eq!(
        (f.outcome, f.exempt_by, f.exempt_domain.as_deref()),
        (
            AnswerOutcome::Passes,
            Some("rebinding_allow"),
            Some("home.example")
        ),
        "{}",
        e.summary
    );
    assert!(
        e.summary.contains("rebinding_allow `home.example`"),
        "{}",
        e.summary
    );
    let e = explain("printer.lan.example");
    let f = filtered(&e);
    assert_eq!(
        (f.outcome, f.exempt_by, f.exempt_domain.as_deref()),
        (AnswerOutcome::Passes, Some("route"), Some("lan.example")),
        "{}",
        e.summary
    );
    assert!(
        e.summary.contains("a [[route]] for `lan.example`"),
        "{}",
        e.summary
    );

    // Neither refused nor exempt, and a blocked range.
    let e = explain("www.example.org");
    assert_eq!(filtered(&e).outcome, AnswerOutcome::Passes, "{}", e.summary);
    let e = explain("far.example.org");
    assert_eq!(
        filtered(&e).outcome,
        AnswerOutcome::Refused,
        "{}",
        e.summary
    );
    assert!(
        e.summary.contains("block_answer_ips refuses"),
        "{}",
        e.summary
    );

    // No cached answer: the addresses are not known yet, and the summary says so.
    let e = explain("new.example.org");
    assert_eq!(filtered(&e).outcome, AnswerOutcome::Unknown);
    assert!(
        e.summary
            .contains("rebinding protection checks the addresses")
            && e.summary.contains("not known before the lookup"),
        "{}",
        e.summary
    );

    // A group that filters no addresses, and a type that carries none.
    assert!(
        ask_chain(
            &p,
            &sources,
            &cache,
            "evil.example.org",
            rtype::A,
            "10.0.0.5"
        )
        .answer_filter
        .is_none()
    );
    assert!(
        ask_chain(
            &p,
            &sources,
            &cache,
            "evil.example.org",
            rtype::TXT,
            DEFAULT_DEVICE
        )
        .answer_filter
        .is_none()
    );

    // Paused: nothing is checked.
    p.pause.pause_group("default", unix_now() + 600);
    let e = explain("evil.example.org");
    assert_eq!(filtered(&e).outcome, AnswerOutcome::Paused, "{}", e.summary);
}

#[test]
fn flt_013_explain_reads_no_address_from_another_views_answer() {
    let (p, sources, cache) = setup_cached(&filtered_config(""));
    cache_address(&p, &cache, "evil.example.org", [10, 0, 0, 1].into());
    let req = Request {
        name: "evil.example.org",
        qtype: rtype::A,
        client: DEFAULT_DEVICE.parse().unwrap(),
        mac: None,
        client_id: None,
        site: None,
    };
    let CachedAnswer::Wire(wire) = cached_wire(&cache, "evil.example.org", rtype::A) else {
        panic!("cached");
    };
    let e = explain_pipeline(&p, &req, |n| sources.get(n).cloned(), &|_| {
        CachedAnswer::OtherView(wire.clone())
    })
    .unwrap();
    assert_eq!(
        filtered(&e).outcome,
        AnswerOutcome::Unknown,
        "{}",
        e.summary
    );
}

// REQ: FLT-013, FLT-015 (ADR-328) — a local CNAME's target is looked up, and filtered, by its own
// name.
#[test]
fn flt_013_explain_names_the_answer_filter_of_a_chased_target() {
    let (p, sources) = {
        let (p, sources, _) = setup_cached(&filtered_config(
            "[[record]]\nname = \"app.home.arpa\"\ntype = \"CNAME\"\nvalue = \"t.home.example\"\n",
        ));
        (p, sources)
    };
    let e = ask(&p, &sources, "app.home.arpa", DEFAULT_DEVICE);
    let f = filtered(&e);
    assert_eq!(
        (f.exempt_by, f.exempt_domain.as_deref()),
        (Some("rebinding_allow"), Some("home.example")),
        "{}",
        e.summary
    );
}

// REQ: FLT-013, FLT-015 (ADR-328) — Explain and the pipeline give one verdict on a cached answer.
#[test]
fn flt_015_explain_agrees_with_the_answer_filter() {
    let cases: [(&str, std::net::IpAddr, bool); 8] = [
        ("evil.example.org", [10, 0, 0, 1].into(), true),
        ("evil.example.org", [127, 0, 0, 1].into(), true),
        ("evil.example.org", "fd00::1".parse().unwrap(), true),
        ("evil.example.org", [198, 51, 100, 1].into(), false),
        ("evil.example.org", [203, 0, 113, 5].into(), true),
        ("nas.home.example", [192, 168, 1, 2].into(), false),
        ("printer.lan.example", [192, 168, 1, 3].into(), false),
        ("lan.example.org", [192, 168, 1, 3].into(), true),
    ];
    for (name, ip, refused) in cases {
        let (p, sources, cache) = setup_cached(&filtered_config(""));
        cache_address(&p, &cache, name, ip);
        let qtype = if ip.is_ipv4() { rtype::A } else { rtype::AAAA };
        let answer = served_type(&p, name, qtype, DEFAULT_DEVICE).expect("a cache hit");
        let octets = match ip {
            std::net::IpAddr::V4(a) => a.octets().to_vec(),
            std::net::IpAddr::V6(a) => a.octets().to_vec(),
        };
        assert_eq!(
            !contains(&answer, &octets),
            refused,
            "pipeline: {name} {ip}"
        );
        let e = ask_chain(&p, &sources, &cache, name, qtype, DEFAULT_DEVICE);
        assert_eq!(
            filtered(&e).outcome == AnswerOutcome::Refused,
            refused,
            "explain: {name} {ip}: {}",
            e.summary
        );
    }
}

// REQ: FLT-013, FLT-015 (ADR-328) — Explain claims no address check where the query path makes
// none: a name the answer points to blocks it first, or a rewritten name's HTTPS question is not
// looked up.
#[test]
fn flt_013_explain_claims_no_address_check_that_is_not_made() {
    let rewriting = "[[group]]\nname = \"rw\"\nnetworks = [\"10.0.7.0/24\"]\nrebinding_protection = true\nrewrite = [{ domain = \"printer.example\", answer = \"t.example.org\" }]\n";
    let (p, sources, cache) = setup_cached(&filtered_config(rewriting));
    cache_chain(
        &p,
        &cache,
        "www.example.org",
        rtype::A,
        &["ads.example.com"],
    );
    let e = ask_chain(
        &p,
        &sources,
        &cache,
        "www.example.org",
        rtype::A,
        DEFAULT_DEVICE,
    );
    assert_eq!(
        filtered(&e).outcome,
        AnswerOutcome::NotChecked,
        "{}",
        e.summary
    );
    assert!(!e.summary.contains("passes"), "{}", e.summary);

    let rewritten = |qtype| ask_chain(&p, &sources, &cache, "printer.example", qtype, "10.0.7.5");
    assert!(rewritten(rtype::A).answer_filter.is_some());
    for qtype in [rtype::HTTPS, rtype::SVCB] {
        let e = rewritten(qtype);
        assert!(e.answer_filter.is_none(), "{}", e.summary);
        assert!(!e.summary.contains("checks the addresses"), "{}", e.summary);
    }
}
