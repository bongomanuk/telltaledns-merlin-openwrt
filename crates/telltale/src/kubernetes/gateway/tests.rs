use super::object::{Address, Condition, ParentStatus};
use super::*;

/// A Gateway: listeners as (name, hostname or "", port), addresses as (type or "", value).
fn gw(
    ns: &str,
    name: &str,
    class: &str,
    listeners: &[(&str, &str, u16)],
    addrs: &[(&str, &str)],
) -> Object {
    let mut o = Object::default();
    o.metadata.namespace = ns.into();
    o.metadata.name = name.into();
    o.spec.gateway_class_name = class.into();
    o.spec.listeners = listeners
        .iter()
        .map(|(n, h, port)| Listener {
            name: (*n).into(),
            hostname: (*h).into(),
            port: *port,
        })
        .collect();
    o.status.addresses = addrs
        .iter()
        .map(|(k, v)| Address {
            kind: (*k).into(),
            value: (*v).into(),
        })
        .collect();
    o
}

fn parent(ns: &str, name: &str, section: &str) -> Parent {
    Parent {
        namespace: ns.into(),
        name: name.into(),
        section_name: section.into(),
        ..Parent::default()
    }
}

/// A route in namespace `apps`; `accepted` become `Accepted=True` status entries.
fn route(name: &str, hosts: &[&str], parents: Vec<Parent>, accepted: Vec<Parent>) -> Object {
    let mut o = Object::default();
    o.metadata.namespace = "apps".into();
    o.metadata.name = name.into();
    o.spec.hostnames = hosts.iter().map(|h| (*h).into()).collect();
    o.spec.parent_refs = parents;
    o.status.parents = accepted
        .into_iter()
        .map(|parent_ref| ParentStatus {
            parent_ref,
            conditions: vec![Condition {
                kind: "Accepted".into(),
                status: "True".into(),
            }],
        })
        .collect();
    o
}

fn model(gws: Vec<Object>, routes: Vec<Object>) -> Model {
    let mut m = Model::default();
    for g in gws {
        m.apply(Kind::Gateway, g, false);
    }
    for r in routes {
        m.apply(Kind::Http, r, false);
    }
    m
}

/// The reporter's LAN Gateway: `http` (no hostname), `https`, `https-apex`.
fn lan(addrs: &[(&str, &str)]) -> Object {
    gw(
        "gateways",
        "lan",
        "lan-a",
        &[
            ("http", "", 80),
            ("https", "*.home.example", 443),
            ("https-apex", "home.example", 443),
        ],
        addrs,
    )
}

fn ips(t: &Target) -> Vec<String> {
    match t {
        Target::Addrs(v) => v.iter().map(ToString::to_string).collect(),
        Target::Cname(c) => vec![format!("CNAME {c}")],
    }
}

fn names_of(b: &Built) -> Vec<&str> {
    b.names.keys().map(String::as_str).collect()
}

fn skipped(b: &Built, why: Skip) -> u64 {
    b.skipped[why as usize]
}

fn all(_: &Object) -> bool {
    true
}

// REQ: DNS-023 — every row of the hostname intersection of the Gateway API.
#[test]
fn dns_023_hostname_intersection_follows_the_gateway_api_rules() {
    let cases = [
        // (listener, route, name)
        ("a.example", "a.example", Some("a.example")),
        ("a.example", "b.example", None),
        ("*.example", "a.example", Some("a.example")),
        ("*.example", "a.b.example", Some("a.b.example")),
        ("*.example", "other.test", None),
        ("a.example", "*.example", Some("a.example")),
        ("a.other", "*.example", None),
        ("*.example", "*.example", Some("*.example")),
        ("*.b.example", "*.example", Some("*.b.example")),
        ("*.example", "*.b.example", Some("*.b.example")),
        ("*.a.example", "*.b.example", None),
    ];
    for (l, r, want) in cases {
        assert_eq!(intersect(l, r).as_deref(), want, "{l} with {r}");
        // Which side is the listener doesn't change the name.
        assert_eq!(intersect(r, l), intersect(l, r), "{r} with {l}");
    }
}

// REQ: DNS-023 — a wildcard never matches the parent name; a label boundary is required.
#[test]
fn dns_023_hostname_edge_cases() {
    assert_eq!(intersect("*.home.example", "home.example"), None);
    assert_eq!(intersect("home.example", "*.home.example"), None);
    assert_eq!(intersect("*.example", "badexample"), None);
    assert_eq!(intersect("*.home.example", "xhome.example"), None);
    assert!(under("a.b.example", "example") && !under("example", "example"));
    assert!(in_zone("home.example", "home.example"));
    assert!(in_zone("*.app.home.example", "home.example"));
    assert!(in_zone("*.home.example", "home.example"));
    assert!(!in_zone("xhome.example", "home.example"));
    assert!(!in_zone("home.example.test", "home.example"));
    assert!(valid("*.a.example") && valid("a-1.example"));
    assert!(!valid("a.*.example") && !valid("a..example") && !valid("a b.example") && !valid(""));
    assert!(!valid(&format!("{}.example", "a".repeat(64))));
}

// REQ: DNS-023 — the reporter's shape: the `https` listener gives the wildcard's names, the
// `https-apex` one the apex, and the `http` one (no hostname) the route's own names again.
#[test]
fn dns_023_two_routes_for_one_name_give_one_record_set() {
    let on = |s: &str| parent("gateways", "lan", s);
    let m = model(
        vec![lan(&[("", "192.0.2.10")])],
        vec![
            route(
                "app-redirect",
                &["app.home.example"],
                vec![on("http")],
                vec![on("http")],
            ),
            route(
                "app",
                &["app.home.example"],
                vec![on("https")],
                vec![on("https")],
            ),
            route(
                "apex",
                &["home.example"],
                vec![on("https-apex")],
                vec![on("https-apex")],
            ),
        ],
    );
    let b = build(&m, &all, Some("home.example"));
    assert_eq!(names_of(&b), ["app.home.example", "home.example"]);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.10"]);
    assert_eq!(ips(&b.names["home.example"]), ["192.0.2.10"]);
    // A route on `https-apex` with a name the listener doesn't have gives nothing.
    let m = model(
        vec![lan(&[("", "192.0.2.10")])],
        vec![route(
            "x",
            &["app.home.example"],
            vec![on("https-apex")],
            vec![on("https-apex")],
        )],
    );
    assert!(build(&m, &all, None).names.is_empty());
}

// REQ: DNS-023 — acceptance is read per Gateway and per parent reference.
#[test]
fn dns_023_acceptance_is_read_per_gateway_and_per_parent_ref() {
    let listener = [("https", "*.home.example", 443)];
    let lan_a = gw("gateways", "lan-a", "lan", &listener, &[("", "192.0.2.1")]);
    let vpn = gw("gateways", "vpn", "vpn", &listener, &[("", "198.51.100.1")]);
    let on = |n: &str| parent("gateways", n, "https");
    let m = model(
        vec![lan_a, vpn],
        vec![
            // Two parents; accepted on `lan-a` only (and an entry of another controller for
            // a Gateway the route doesn't name).
            route(
                "app",
                &["app.home.example"],
                vec![on("lan-a"), on("vpn")],
                vec![on("lan-a"), on("public")],
            ),
            // In the status, not in the spec: nothing.
            route("ghost", &["ghost.home.example"], vec![], vec![on("lan-a")]),
            // In the spec, not in the status: nothing.
            route("late", &["late.home.example"], vec![on("lan-a")], vec![]),
        ],
    );
    let only = |n: &'static str| move |g: &Object| g.metadata.name == n;
    let b = build(&m, &only("lan-a"), None);
    assert_eq!(names_of(&b), ["app.home.example"]);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.1"]);
    assert_eq!(skipped(&b, Skip::NotAccepted), 1, "the `late` route");
    let b = build(&m, &only("vpn"), None);
    assert!(b.names.is_empty(), "vpn never accepted the route");
    assert_eq!(skipped(&b, Skip::NotAccepted), 1);
    // Both selected: the name has the address of the Gateway that accepted it.
    let b = build(&m, &all, None);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.1"]);
    // A status entry that isn't `Accepted=True` is not an acceptance.
    let o: Object = serde_json::from_str(
        r#"{"metadata":{"name":"r","namespace":"apps"},"spec":{"hostnames":["a.example"],"parentRefs":[{"name":"lan-a","namespace":"gateways"}]},
        "status":{"parents":[{"parentRef":{"name":"lan-a","namespace":"gateways"},"conditions":[{"type":"Accepted","status":"False"}]}]}}"#,
    )
    .unwrap();
    assert!(!o.status.parents[0].accepted());
    let m = model(vec![gw("gateways", "lan-a", "c", &listener, &[])], vec![o]);
    assert_eq!(skipped(&build(&m, &all, None), Skip::NotAccepted), 1);
}

// REQ: DNS-023 — a controller that writes no `sectionName` (or one the spec lacks) still
// counts; a different one does not.
#[test]
fn dns_023_status_matching_tolerates_a_missing_section_name() {
    let lan_gw = || {
        gw(
            "gateways",
            "lan",
            "lan",
            &[("http", "", 80), ("https", "*.home.example", 443)],
            &[("", "192.0.2.1")],
        )
    };
    let spec = |s: &str| vec![parent("gateways", "lan", s)];
    let one = |parents: Vec<Parent>, accepted: Vec<Parent>| {
        let m = model(
            vec![lan_gw()],
            vec![route("r", &["a.home.example"], parents, accepted)],
        );
        build(&m, &all, None).names.len()
    };
    // Spec with a section, status without it.
    assert_eq!(one(spec("https"), spec("")), 1);
    // Spec without a section, status with one: that listener only.
    assert_eq!(one(spec(""), spec("https")), 1);
    assert_eq!(one(spec(""), spec("http")), 1, "http: the route's own name");
    // Different sections: not accepted on that listener.
    assert_eq!(one(spec("https"), spec("http")), 0);
    // Another Gateway's entry.
    assert_eq!(one(spec("https"), vec![parent("gateways", "x", "")]), 0);
    // A `port` on the spec entry picks the listeners with that port.
    let mut p = parent("gateways", "lan", "");
    p.port = 443;
    let m = model(
        vec![lan_gw()],
        vec![route("r", &["a.home.example"], vec![p], spec(""))],
    );
    assert_eq!(build(&m, &all, None).names.len(), 1);
}

// REQ: DNS-023 — Gateways are picked by the caller (class, or namespace and name).
#[test]
fn dns_023_gateways_are_selected_by_class_or_by_namespace_and_name() {
    let listener = [("h", "a.example", 443)];
    let a = gw("gw", "a", "lan-a", &listener, &[("", "192.0.2.1")]);
    let b = gw("gw", "b", "lan-b", &listener, &[("", "192.0.2.2")]);
    let on = |n: &str| parent("gw", n, "");
    let m = model(
        vec![a, b],
        vec![route(
            "r",
            &["a.example"],
            vec![on("a"), on("b")],
            vec![on("a"), on("b")],
        )],
    );
    let by_class = |g: &Object| g.spec.gateway_class_name == "lan-a";
    assert_eq!(
        ips(&build(&m, &by_class, None).names["a.example"]),
        ["192.0.2.1"]
    );
    let by_name = |g: &Object| format!("{}/{}", g.metadata.namespace, g.metadata.name) == "gw/b";
    assert_eq!(
        ips(&build(&m, &by_name, None).names["a.example"]),
        ["192.0.2.2"]
    );
    // The union: both addresses, sorted by text.
    assert_eq!(
        ips(&build(&m, &all, None).names["a.example"]),
        ["192.0.2.1", "192.0.2.2"]
    );
}

fn one_route(g: Object, apex: Option<&str>, host: &str) -> Built {
    // The apex is on listener `a`, everything else on `h`.
    let section = if host == "home.example" { "a" } else { "h" };
    let p = || vec![parent("gw", "g", section)];
    build(
        &model(vec![g], vec![route("r", &[host], p(), p())]),
        &all,
        apex,
    )
}

fn single(addrs: &[(&str, &str)]) -> Object {
    gw(
        "gw",
        "g",
        "c",
        &[("h", "*.home.example", 443), ("a", "home.example", 443)],
        addrs,
    )
}

// REQ: DNS-023 — an IP wins over a hostname, whatever the order.
#[test]
fn dns_023_an_address_wins_over_a_hostname_in_any_order() {
    for addrs in [
        [("Hostname", "lb.cloud.example"), ("IPAddress", "192.0.2.7")],
        [("IPAddress", "192.0.2.7"), ("Hostname", "lb.cloud.example")],
    ] {
        let b = one_route(single(&addrs), None, "x.home.example");
        assert_eq!(ips(&b.names["x.home.example"]), ["192.0.2.7"]);
    }
    let b = one_route(
        single(&[("", "2001:db8::1"), ("", "192.0.2.7")]),
        None,
        "x.home.example",
    );
    assert_eq!(
        ips(&b.names["x.home.example"]),
        ["192.0.2.7", "2001:db8::1"]
    );
}

// REQ: DNS-023 — only a Hostname gives one CNAME, the smallest; none gives no name.
#[test]
fn dns_023_a_hostname_only_gateway_gives_one_cname() {
    let b = one_route(
        single(&[
            ("Hostname", "b.cloud.example"),
            ("Hostname", "a.cloud.example"),
        ]),
        None,
        "x.home.example",
    );
    assert_eq!(ips(&b.names["x.home.example"]), ["CNAME a.cloud.example"]);
    let b = one_route(single(&[("NamedAddress", "x")]), None, "x.home.example");
    assert!(b.names.is_empty());
    assert_eq!(skipped(&b, Skip::NoAddress), 1);
}

// REQ: DNS-023 — a CNAME at the zone's apex is not allowed (RFC 1034): skipped and counted.
#[test]
fn dns_023_a_cname_at_the_apex_is_skipped() {
    let b = one_route(
        single(&[("Hostname", "lb.cloud.example")]),
        Some("home.example"),
        "home.example",
    );
    assert!(b.names.is_empty());
    assert_eq!(skipped(&b, Skip::CnameAtApex), 1);
    // An address at the apex answers.
    let b = one_route(
        single(&[("", "192.0.2.7")]),
        Some("home.example"),
        "home.example",
    );
    assert_eq!(ips(&b.names["home.example"]), ["192.0.2.7"]);
}

// REQ: DNS-023 — at most eight addresses per name, the smallest by text.
#[test]
fn dns_023_addresses_are_capped_at_eight() {
    let list: Vec<String> = (1..=12).map(|i| format!("192.0.2.{i}")).collect();
    let addrs: Vec<(&str, &str)> = list.iter().map(|a| ("", a.as_str())).collect();
    let b = one_route(single(&addrs), None, "x.home.example");
    let got = ips(&b.names["x.home.example"]);
    assert_eq!(got.len(), MAX_ADDRESSES);
    let mut sorted = got.clone();
    sorted.sort();
    assert_eq!(got, sorted);
    assert_eq!(got[0], "192.0.2.1");
    assert_eq!(got[7], "192.0.2.5", "text order: 1, 10, 11, 12, 2, 3, 4, 5");
}

// REQ: DNS-023 — names outside the zone, a route that lists no name on a listener with none,
// and a bad hostname are skipped and counted.
#[test]
fn dns_023_names_outside_the_zone_and_bad_names_are_skipped() {
    let g = gw("gw", "g", "c", &[("h", "", 80)], &[("", "192.0.2.1")]);
    let p = || vec![parent("gw", "g", "h")];
    let m = model(
        vec![g],
        vec![
            route("in", &["a.home.example"], p(), p()),
            route("out", &["a.other.example"], p(), p()),
            route("every", &[], p(), p()),
            route("bad", &["a.*.home.example"], p(), p()),
        ],
    );
    let b = build(&m, &all, Some("home.example"));
    assert_eq!(names_of(&b), ["a.home.example"]);
    assert_eq!(skipped(&b, Skip::OutsideZone), 1);
    assert_eq!(skipped(&b, Skip::MatchesEveryName), 1);
    assert_eq!(skipped(&b, Skip::Dropped), 1);
}

// REQ: DNS-023 — the reader keeps what the model needs of the objects the reporter's cluster
// sends (a defaulted parent reference, `managedFields`, `NamedAddress`) and nothing else.
#[test]
fn dns_023_the_reader_parses_the_api_servers_objects() {
    let g: Object = serde_json::from_str(
        r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway",
        "metadata":{"name":"lan","namespace":"gateways","managedFields":[{"manager":"x","fieldsV1":{"f:spec":{}}}]},
        "spec":{"gatewayClassName":"lan-a","listeners":[{"name":"https","hostname":"*.home.example","port":443,"protocol":"HTTPS"},{"name":"http","port":80,"protocol":"HTTP"}]},
        "status":{"addresses":[{"type":"NamedAddress","value":"x"},{"type":"Hostname","value":"lb.cloud.example"},{"value":"192.0.2.10"}]}}"#,
    )
    .unwrap();
    assert_eq!(g.metadata.namespace, "gateways");
    assert_eq!(g.spec.gateway_class_name, "lan-a");
    assert_eq!(g.spec.listeners[0].hostname, "*.home.example");
    assert_eq!(g.spec.listeners[1].hostname, "");
    assert_eq!(g.status.addresses.len(), 3);
    let r: Object = serde_json::from_str(
        r#"{"metadata":{"name":"app","namespace":"apps"},
        "spec":{"hostnames":["app.home.example"],"parentRefs":[{"name":"lan","namespace":"gateways","sectionName":"https"},{"kind":"Service","name":"svc"},{"name":"lan"}]},
        "status":{"parents":[
          {"parentRef":{"name":"lan","namespace":"gateways","sectionName":"https"},"controllerName":"io.cilium/gateway-controller","conditions":[{"type":"Accepted","status":"True"},{"type":"ResolvedRefs","status":"True"}]},
          {"parentRef":{"name":"public","namespace":"gateways"},"conditions":[{"type":"Accepted","status":"False"}]}]}}"#,
    )
    .unwrap();
    let p = &r.spec.parent_refs;
    // Namespace, group and kind default; a Service is not a Gateway.
    assert!(p[0].names("apps", &g));
    assert!(!p[1].names("apps", &g));
    assert!(
        !p[2].names("apps", &g),
        "`lan` in the route's own namespace"
    );
    assert!(p[2].names("gateways", &g));
    assert!(r.status.parents[0].accepted());
    assert!(!r.status.parents[1].accepted());
    // The untyped IP counts; the Hostname and the named address do not while an IP exists.
    let b = build(&model(vec![g], vec![r]), &all, None);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.10"]);
}

fn event(kind: &str, name: &str, rv: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","object":{{"metadata":{{"name":"{name}","namespace":"apps","resourceVersion":"{rv}"}},"spec":{{"hostnames":["{name}.home.example"]}}}}}}"#
    )
    .into_bytes()
}

// REQ: DNS-023 — watch lines apply to the model; a bookmark and a 410 are handled; a bad
// object is an error that does not echo the line.
#[test]
fn dns_023_watch_lines_update_the_model() {
    let m = Mutex::new(Model::default());
    let on = |l: &[u8]| watch_line(&m, Kind::Http, l);
    let routes = || m.lock().unwrap().items[Kind::Http as usize].len();
    assert_eq!(on(&event("ADDED", "a", "5")).unwrap().as_deref(), Some("5"));
    assert_eq!(on(&event("ADDED", "b", "6")).unwrap().as_deref(), Some("6"));
    assert_eq!(routes(), 2);
    assert_eq!(
        on(&event("DELETED", "a", "7")).unwrap().as_deref(),
        Some("7")
    );
    assert_eq!(routes(), 1);
    let before = m.lock().unwrap().changes;
    let bm = br#"{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9"}}}"#;
    assert_eq!(on(bm).unwrap().as_deref(), Some("9"));
    assert_eq!(
        m.lock().unwrap().changes,
        before,
        "a bookmark changes nothing"
    );
    assert_eq!(on(b"  ").unwrap(), None);
    let gone = br#"{"type":"ERROR","object":{"code":410}}"#;
    assert!(matches!(on(gone), Err(ApiError::Gone)));
    // The Status object a server really sends: its `status` is the text `Failure`.
    let gone = br#"{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version: 5 (9)","reason":"Expired","code":410}}"#;
    assert!(matches!(on(gone), Err(ApiError::Gone)));
    let other = br#"{"type":"ERROR","object":{"kind":"Status","status":"Failure","message":"private-text","code":500}}"#;
    let e = on(other).unwrap_err();
    assert!(
        e.to_string().contains("500") && !e.to_string().contains("private-text"),
        "{e}"
    );
    // A route's own `status` is a map and still read.
    let with_status = br#"{"type":"MODIFIED","object":{"metadata":{"name":"c","namespace":"apps","resourceVersion":"11"},"status":{"parents":[]}}}"#;
    assert_eq!(on(with_status).unwrap().as_deref(), Some("11"));
    let e = on(br#"{"type":"ADDED","object":{"spec":{"hostnames":"secret-text"}}}"#).unwrap_err();
    assert!(!e.to_string().contains("secret-text"), "{e}");
}

// REQ: DNS-023 — items past the caps are dropped and counted.
#[test]
fn dns_023_caps_drop_and_count() {
    let http = Kind::Http as usize;
    let mut held = Model::default();
    for n in 0..CAPS[http] + 5 {
        held.apply(
            Kind::Http,
            route(&format!("r{n}"), &[], vec![], vec![]),
            false,
        );
    }
    assert_eq!(held.items[http].len(), CAPS[http]);
    assert_eq!(held.dropped_total(), 5);
    // An existing route is still updated at the cap.
    held.apply(
        Kind::Http,
        route("r0", &["x.example"], vec![], vec![]),
        false,
    );
    assert_eq!(held.dropped_total(), 5);
    // A list replaces what the kind held, and the count of what was left out starts again.
    held.replace(Kind::Http, vec![route("only", &[], vec![], vec![])]);
    assert_eq!(held.items[http].len(), 1);
    assert_eq!(held.dropped_total(), 0);
}

// REQ: DNS-023 — 200 routes with 16 hostnames each on 64 listeners reach the work cap of a
// rebuild, which stops and counts it.
#[test]
fn dns_023_the_rebuild_work_is_bounded() {
    let specs: Vec<(String, String)> = (0..64)
        .map(|n| (format!("l{n}"), format!("*.z{n}.example")))
        .collect();
    let listeners: Vec<(&str, &str, u16)> = specs
        .iter()
        .map(|(name, host)| (name.as_str(), host.as_str(), 443))
        .collect();
    let big = gw("gw", "g", "c", &listeners, &[("", "192.0.2.1")]);
    let hosts: Vec<String> = (0..16).map(|n| format!("h{n}.z1.example")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let routes: Vec<Object> = (0..200)
        .map(|n| {
            let one = || vec![parent("gw", "g", "")];
            route(&format!("r{n}"), &hosts, one(), one())
        })
        .collect();
    let built = build(&model(vec![big], routes), &all, None);
    assert_eq!(skipped(&built, Skip::Dropped), 1);
    assert_eq!(built.names.len(), 16);
}

// REQ: DNS-023 — a Gateway that reports no address keeps answering with its last addresses for ten
// minutes (counted), then its names go (counted as no address); a Gateway that has addresses
// again, or is deleted, holds nothing.
#[test]
fn dns_023_a_gateway_that_reports_no_address_holds_its_names_for_ten_minutes() {
    let t0 = 1_000_000;
    let host = [("h", "*.home.example", 443)];
    let on = || vec![parent("gw", "g", "h")];
    let mut m = Model::default();
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[("", "192.0.2.7")]),
        false,
        t0,
    );
    m.apply_at(
        Kind::Http,
        route("r", &["x.home.example"], on(), on()),
        false,
        t0,
    );
    // The address list is emptied at t0 + 100.
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[]),
        false,
        t0 + 100,
    );
    let at = |t: u64| build_at(&m, &all, None, t);
    let held = at(t0 + 200);
    assert_eq!(ips(&held.names["x.home.example"]), ["192.0.2.7"]);
    assert_eq!(skipped(&held, Skip::AddressHeld), 1);
    assert_eq!(
        skipped(&at(t0 + 700), Skip::AddressHeld),
        1,
        "ten minutes in"
    );
    let gone = at(t0 + 701);
    assert!(gone.names.is_empty());
    assert_eq!(skipped(&gone, Skip::NoAddress), 1);
    assert_eq!(skipped(&gone, Skip::AddressHeld), 0);
    // The hold is dropped by the watcher's pass, which says names must be built again.
    assert!(m.expire(t0 + 701));
    assert!(!m.expire(t0 + 702));
    // Addresses again: the new ones, nothing held.
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[("", "192.0.2.8")]),
        false,
        t0 + 800,
    );
    let back = build_at(&m, &all, None, t0 + 801);
    assert_eq!(ips(&back.names["x.home.example"]), ["192.0.2.8"]);
    assert_eq!(skipped(&back, Skip::AddressHeld), 0);
    // A deleted Gateway holds nothing, and a new one with no address starts with nothing.
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[]),
        false,
        t0 + 900,
    );
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[]),
        true,
        t0 + 901,
    );
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[]),
        false,
        t0 + 902,
    );
    assert!(build_at(&m, &all, None, t0 + 903).names.is_empty());
    // A list replaces the Gateways and the holds of those it no longer has.
    m.apply_at(
        Kind::Gateway,
        gw("gw", "g", "c", &host, &[("", "192.0.2.9")]),
        false,
        t0 + 910,
    );
    m.replace_at(Kind::Gateway, vec![], t0 + 920);
    assert!(m.held.is_empty());
}

fn json_object(text: &str) -> Object {
    serde_json::from_str(text).unwrap()
}

/// The reporter's shape: a LAN Gateway with one `IPAddress`, the VPN Gateway with a `Hostname`
/// first and then an `IPAddress` (the IP has to win), and another controller's public Gateway.
fn reporter_gateways() -> Vec<Object> {
    let listeners = |extra: &str| {
        format!(
            r#""listeners":[{{"name":"http","port":80}},{{"name":"https","hostname":"*.home.example","port":443}},
            {{"name":"https-apex","hostname":"home.example","port":443}}{extra}]"#
        )
    };
    vec![
        json_object(&format!(
            r#"{{"metadata":{{"name":"lan-site-a","namespace":"gateways"}},"spec":{{"gatewayClassName":"lan-site-a",{}}},
            "status":{{"addresses":[{{"type":"IPAddress","value":"192.168.1.10"}}]}}}}"#,
            listeners("")
        )),
        json_object(&format!(
            r#"{{"metadata":{{"name":"vpn","namespace":"gateways"}},"spec":{{"gatewayClassName":"vpn",{}}},
            "status":{{"addresses":[{{"type":"Hostname","value":"vpn-gateway.tailnet.example"}},{{"type":"IPAddress","value":"100.64.0.10"}}]}}}}"#,
            listeners(r#",{"name":"https-other-domain","hostname":"*.other.example","port":443}"#)
        )),
        json_object(&format!(
            r#"{{"metadata":{{"name":"public","namespace":"gateways"}},"spec":{{"gatewayClassName":"public",{}}},
            "status":{{"addresses":[{{"type":"IPAddress","value":"203.0.113.9"}}]}}}}"#,
            listeners("")
        )),
    ]
}

/// A route attached to the three Gateways at `section`, each accepted by its own controller (the
/// status entries as the reporter's cluster writes them, `controllerName` and all).
fn reporter_route(name: &str, host: &str, section: &str) -> Object {
    let refs = ["lan-site-a", "vpn", "public"];
    let spec: Vec<String> = refs
        .iter()
        .map(|g| {
            format!(
                r#"{{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"{g}","namespace":"gateways","sectionName":"{section}"}}"#
            )
        })
        .collect();
    let status: Vec<String> = refs
        .iter()
        .map(|g| {
            let controller = if *g == "public" {
                "gateway.envoyproxy.io/gatewayclass-controller"
            } else {
                "io.cilium/gateway-controller"
            };
            format!(
                r#"{{"controllerName":"{controller}","parentRef":{{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"{g}","namespace":"gateways","sectionName":"{section}"}},
                "conditions":[{{"type":"Accepted","status":"True","reason":"Accepted"}},{{"type":"ResolvedRefs","status":"True"}}]}}"#
            )
        })
        .collect();
    json_object(&format!(
        r#"{{"metadata":{{"name":"{name}","namespace":"apps"}},"spec":{{"hostnames":["{host}"],"parentRefs":[{}]}},"status":{{"parents":[{}]}}}}"#,
        spec.join(","),
        status.join(",")
    ))
}

fn sel(apex: &str, groups: &[&str], classes: &[&str], gateways: &[&str]) -> ZoneSel {
    ZoneSel {
        key: telltale_policy::ZoneKey::new(apex, groups.iter().copied()),
        classes: classes.iter().map(|s| (*s).to_owned()).collect(),
        gateways: gateways.iter().map(|s| (*s).to_owned()).collect(),
    }
}

// REQ: DNS-023 — one table per zone from the reporter's shapes: the same name answers with each
// zone's own Gateway (the VPN's IP wins over its hostname), the apex answers beside the zone's
// SOA and NS, the `http` redirect route adds nothing new, another controller's Gateway is not
// read for a zone that does not select it, and a zone with nothing still has an (empty) entry.
#[test]
fn dns_023_each_zone_gets_its_own_gateways_names() {
    let mut m = Model::default();
    for g in reporter_gateways() {
        m.apply(Kind::Gateway, g, false);
    }
    for r in [
        reporter_route("app-https", "app.home.example", "https"),
        reporter_route("app-redirect", "app.home.example", "http"),
        reporter_route("apex", "home.example", "https-apex"),
    ] {
        m.apply(Kind::Http, r, false);
    }
    let zones = [
        sel("home.example", &["lan"], &["lan-site-a"], &[]),
        sel("home.example", &["vpn"], &[], &["gateways/vpn"]),
        sel("other.example", &[], &["lan-site-a"], &[]),
    ];
    let t = zone_tables(&m, &zones, 1);
    assert_eq!(t.tables.len(), 3);
    let table = |i: usize| -> BTreeMap<String, Vec<String>> {
        t.tables[i]
            .1
            .iter()
            .map(|n| (n.name.clone(), ips(&n.target)))
            .collect()
    };
    let lan = table(0);
    assert_eq!(lan["app.home.example"], ["192.168.1.10"]);
    assert_eq!(lan["home.example"], ["192.168.1.10"], "the apex answers");
    assert_eq!(lan.len(), 2, "{lan:?}");
    let vpn = table(1);
    assert_eq!(vpn["app.home.example"], ["100.64.0.10"], "the IP wins");
    assert_eq!(vpn["home.example"], ["100.64.0.10"]);
    assert!(table(2).is_empty(), "nothing is under other.example");
    assert!(t.skipped[Skip::OutsideZone as usize] > 0);
    assert_eq!(t.skipped[Skip::NotAccepted as usize], 0);
    // The `public` Gateway is accepted but never selected: its address is nowhere.
    assert!(
        t.tables
            .iter()
            .flat_map(|(_, v)| v)
            .all(|n| !ips(&n.target).contains(&"203.0.113.9".to_owned()))
    );
}

// REQ: DNS-023 — all zones together keep at most 2,000 names; the rest are dropped and counted.
#[test]
fn dns_023_names_in_all_zones_are_capped() {
    let g = gw(
        "gw",
        "g",
        "c",
        &[("h", "*.z.example", 443)],
        &[("", "192.0.2.1")],
    );
    let mut m = Model::default();
    m.apply(Kind::Gateway, g, false);
    for n in 0..150 {
        let hosts: Vec<String> = (0..16).map(|k| format!("h{n}-{k}.z.example")).collect();
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let one = || vec![parent("gw", "g", "h")];
        m.apply(
            Kind::Http,
            route(&format!("r{n}"), &hosts, one(), one()),
            false,
        );
    }
    let zones = [
        sel("z.example", &[], &["c"], &[]),
        sel("y.example", &[], &["c"], &[]),
    ];
    let t = zone_tables(&m, &zones, 1);
    assert_eq!(t.tables[0].1.len(), MAX_NAMES);
    assert_eq!(t.tables[1].1.len(), 0);
    assert_eq!(t.skipped[Skip::Dropped as usize], 2_400 - MAX_NAMES as u64);
}

// REQ: DNS-023 — the Gateway API's own limits: a route lists at most 16 hostnames and 32 parent
// references, a reference listed twice counts once; the rest are dropped and counted.
#[test]
fn dns_023_the_gateway_api_limits_are_kept() {
    let g = gw(
        "gw",
        "g",
        "c",
        &[("h", "*.z.example", 443)],
        &[("", "192.0.2.1")],
    );
    let hosts: Vec<String> = (0..20).map(|k| format!("h{k}.z.example")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let one = || vec![parent("gw", "g", "h")];
    let mut twice = one();
    twice.extend(one());
    let m = model(
        vec![g.clone()],
        vec![route("r", &hosts, twice.clone(), twice)],
    );
    let b = build(&m, &all, None);
    assert_eq!(b.names.len(), 16);
    assert_eq!(
        skipped(&b, Skip::Dropped),
        1,
        "one route with too many hostnames"
    );
    // 40 parent references that differ in their section name: the first 32 count.
    let many: Vec<Parent> = (0..40)
        .map(|n| parent("gw", "g", &format!("s{n}")))
        .collect();
    let m = model(
        vec![gw(
            "gw",
            "g",
            "c",
            &[("s0", "a.z.example", 443)],
            &[("", "192.0.2.1")],
        )],
        vec![route("r", &["a.z.example"], many.clone(), many)],
    );
    let b = build(&m, &all, None);
    assert_eq!(skipped(&b, Skip::Dropped), 1);
}

// ---- The passes of the watcher ----

fn zone_a() -> ZoneSel {
    sel("home.example", &[], &["lan-a"], &[])
}

fn lan_model(listed: &[Kind]) -> Model {
    let mut m = Model::default();
    m.apply(
        Kind::Gateway,
        gw(
            "gateways",
            "lan",
            "lan-a",
            &[("https", "*.home.example", 443)],
            &[("IPAddress", "192.168.1.10")],
        ),
        false,
    );
    m.apply(
        Kind::Http,
        route(
            "app",
            &["app.home.example"],
            vec![parent("gateways", "lan", "https")],
            vec![parent("gateways", "lan", "https")],
        ),
        false,
    );
    for k in listed {
        m.listed[*k as usize] = true;
    }
    m
}

// REQ: DNS-023 — a pass puts a table in use only once every kind asked for has been listed (a
// 404 counts: the CRD is not installed), is skipped while nothing changed, follows a change of
// the zones, and turns a held address list into a rebuild when its time is up.
#[test]
fn dns_023_a_pass_applies_a_table_only_from_complete_lists() {
    let names = telltale_policy::ClusterNames::new();
    let kube = Kube::default();
    let zone = zone_a();
    let slot = names.register(zone.key.clone(), 60, telltale_policy::LocalData::default());
    let kinds = [Kind::Gateway, Kind::Http, Kind::Grpc];
    let zones = [zone.clone()];
    let mut applied = Applied::default();
    // Gateways and HTTP routes listed, the gRPC list not yet: counted, nothing in use.
    let model = Mutex::new(lan_model(&[Kind::Gateway, Kind::Http]));
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 100);
    assert!(!names.is_ready(&zone.key));
    assert!(!slot.view().ready);
    let st = kube.gateway.lock().unwrap().clone();
    assert!(st.enabled);
    assert_eq!((st.gateways, st.routes, st.names), (1, 1, 1));
    // The 404 of the gRPC kind completes it.
    model
        .lock()
        .unwrap()
        .replace_at(Kind::Grpc, Vec::new(), 101);
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 101);
    assert!(names.is_ready(&zone.key));
    let v = slot.view();
    assert!(v.ready);
    assert_eq!(v.names, 1);
    drop(v);
    // Nothing changed: the pass does not build (a changed table would show in the registry).
    names.clear();
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 102);
    assert!(!names.is_ready(&zone.key), "skipped, not built again");
    // A zone that selects other classes is a change.
    let other = [sel("home.example", &[], &["vpn"], &[])];
    refresh(&model, &kube, &names, &other, &kinds, &mut applied, 103);
    assert_eq!(names.names_for(&other[0].key), 0);
    assert!(names.is_ready(&other[0].key));
    // A Gateway that lost its addresses is held, and its hold running out is a change.
    {
        let mut m = model.lock().unwrap();
        let g = gw(
            "gateways",
            "lan",
            "lan-a",
            &[("https", "*.home.example", 443)],
            &[],
        );
        m.apply_at(Kind::Gateway, g, false, 200);
    }
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 201);
    assert_eq!(names.names_for(&zone.key), 1, "held");
    assert_eq!(
        kube.gateway.lock().unwrap().skipped[Skip::AddressHeld as usize],
        1
    );
    refresh(
        &model,
        &kube,
        &names,
        &zones,
        &kinds,
        &mut applied,
        200 + HOLD_S + 1,
    );
    assert_eq!(names.names_for(&zone.key), 0, "the hold ran out");
}

// REQ: DNS-023 — a change of the kinds read forgets what a kind no longer read held, and the
// feature turned off forgets everything, including the names in use.
#[test]
fn dns_023_narrowing_and_turning_off_forget_what_was_read() {
    let names = telltale_policy::ClusterNames::new();
    let kube = Kube::default();
    let zone = zone_a();
    let kinds = [Kind::Gateway, Kind::Http];
    let mut applied = Applied::default();
    let model = Mutex::new(lan_model(&kinds));
    refresh(
        &model,
        &kube,
        &names,
        std::slice::from_ref(&zone),
        &kinds,
        &mut applied,
        100,
    );
    assert_eq!(names.names_for(&zone.key), 1);
    // The routes are no longer read: the route kind's items go; the Gateways stay.
    narrow(&model, &[Kind::Gateway]);
    {
        let m = model.lock().unwrap();
        assert_eq!(m.routes().count(), 0);
        assert_eq!(m.items[Kind::Gateway as usize].len(), 1);
        assert!(!m.listed[Kind::Http as usize]);
    }
    reset(&model, &kube, &names, &mut applied);
    assert!(!names.is_ready(&zone.key));
    assert_eq!(names.names_for(&zone.key), 0);
    assert!(!kube.gateway.lock().unwrap().enabled);
    assert_eq!(model.lock().unwrap().items[Kind::Gateway as usize].len(), 0);
}

// REQ: DNS-023 — each switch alone: `[kubernetes.gateway_api]` makes a node watch (or take the
// names from its peers) without `[kubernetes]`, and without a workload table; `[kubernetes]`
// alone is the pod watcher it was.
#[test]
fn dns_023_the_two_switches_are_independent() {
    use super::super::{Role, decide, wanted};
    let mut cfg = telltale_config::Config::default();
    assert_eq!(decide(&cfg), Role::Off);
    assert!(!wanted(&cfg));
    cfg.kubernetes.gateway_api.enabled = true;
    assert_ne!(decide(&cfg), Role::Off, "the reader needs a watcher");
    assert!(!wanted(&cfg), "and no workload table");
    cfg.kubernetes.enabled = true;
    assert!(wanted(&cfg));
    cfg.kubernetes.gateway_api.enabled = false;
    assert_ne!(decide(&cfg), Role::Off);
    assert!(wanted(&cfg));
}

// ---- Against a fake API server ----

/// Serves the three Gateway API lists from `answers` (resource name → status, body) and holds
/// every watch open.
async fn fake_gateway_api(
    answers: Arc<Mutex<BTreeMap<&'static str, (u16, String)>>>,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let answers = Arc::clone(&answers);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                if path.contains("watch=1") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n")
                        .await;
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    return;
                }
                let found = answers
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(res, _)| path.contains(&format!("/v1/{res}")))
                    .map(|(_, a)| a.clone());
                let (code, body) = found.unwrap_or((404, String::new()));
                let reason = match code {
                    200 => "OK",
                    403 => "Forbidden",
                    _ => "Not Found",
                };
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 {code} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

fn list_of(items: &[&str]) -> (u16, String) {
    (
        200,
        format!(
            r#"{{"metadata":{{"resourceVersion":"7"}},"items":[{}]}}"#,
            items.join(",")
        ),
    )
}

const LAN_JSON: &str = r#"{"metadata":{"name":"lan","namespace":"gateways"},"spec":{"gatewayClassName":"lan-a","listeners":[{"name":"https","hostname":"*.home.example","port":443}]},"status":{"addresses":[{"type":"IPAddress","value":"192.168.1.10"}]}}"#;
const APP_JSON: &str = r#"{"metadata":{"name":"app","namespace":"apps"},"spec":{"hostnames":["app.home.example"],"parentRefs":[{"name":"lan","namespace":"gateways","sectionName":"https"}]},"status":{"parents":[{"parentRef":{"name":"lan","namespace":"gateways","sectionName":"https"},"conditions":[{"type":"Accepted","status":"True"}]}]}}"#;

fn api_at(addr: std::net::SocketAddr) -> (Arc<Api>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "t\n").unwrap();
    let client =
        telltale_filter::fetch::Client::new(Arc::new(telltale_filter::fetch::SystemResolver), &[])
            .unwrap();
    let api = Arc::new(Api::new(
        format!("http://{addr}"),
        token,
        Duration::ZERO,
        client,
    ));
    (api, dir)
}

async fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

// REQ: DNS-023, CLU-004 — against a fake API server: the lists arrive, a route kind whose CRD is
// not installed (404) counts as listed, and the zone's table is in use and ready.
#[tokio::test]
async fn dns_023_the_reader_lists_and_a_missing_crd_counts_as_listed() {
    let answers = Arc::new(Mutex::new(BTreeMap::from([
        ("gateways", list_of(&[LAN_JSON])),
        ("httproutes", list_of(&[APP_JSON])),
    ])));
    let addr = fake_gateway_api(Arc::clone(&answers)).await;
    let (api, _dir) = api_at(addr);
    let shared = Shared {
        model: Arc::new(Mutex::new(Model::default())),
        kube: Arc::new(Kube::default()),
        changed: Arc::new(tokio::sync::Notify::new()),
    };
    let kinds = kinds_of(&["HTTPRoute".to_owned(), "GRPCRoute".to_owned()]);
    let tasks = spawn(&api, &kinds, &shared);
    wait_for("the lists", || {
        shared.model.lock().unwrap().complete(&kinds)
    })
    .await;
    assert!(shared.model.lock().unwrap().missing[Kind::Grpc as usize]);
    let names = telltale_policy::ClusterNames::new();
    let zone = zone_a();
    let slot = names.register(zone.key.clone(), 60, telltale_policy::LocalData::default());
    let mut applied = Applied::default();
    refresh(
        &shared.model,
        &shared.kube,
        &names,
        std::slice::from_ref(&zone),
        &kinds,
        &mut applied,
        now_s(),
    );
    assert!(slot.view().ready);
    assert_eq!(slot.view().names, 1);
    let st = shared.kube.gateway.lock().unwrap().clone();
    assert!(st.crds_missing);
    assert_eq!((st.gateways, st.routes, st.names), (1, 1, 1));
    for t in tasks {
        t.abort();
    }
}

// REQ: DNS-023, CLU-004 — a refused list (the service account lacks the role) is an error with
// what the account needs, counted, and no zone turns ready from it.
#[tokio::test]
async fn dns_023_a_refused_list_leaves_the_zone_unready() {
    let answers = Arc::new(Mutex::new(BTreeMap::from([
        ("gateways", (403, String::new())),
        ("httproutes", list_of(&[APP_JSON])),
    ])));
    let addr = fake_gateway_api(answers).await;
    let (api, _dir) = api_at(addr);
    let shared = Shared {
        model: Arc::new(Mutex::new(Model::default())),
        kube: Arc::new(Kube::default()),
        changed: Arc::new(tokio::sync::Notify::new()),
    };
    let kinds = kinds_of(&["HTTPRoute".to_owned()]);
    let tasks = spawn(&api, &kinds, &shared);
    wait_for("the refusal", || {
        shared.kube.sync_failed.load(Ordering::Relaxed) >= 1
    })
    .await;
    wait_for("the route list", || {
        shared.model.lock().unwrap().listed[Kind::Http as usize]
    })
    .await;
    assert!(shared.kube.watch_errors.load(Ordering::Relaxed) >= 1);
    // What the loop set for the refused kind: what the service account needs, under its kind.
    wait_for("the kind's error", || {
        shared.model.lock().unwrap().errors[Kind::Gateway as usize].is_some()
    })
    .await;
    let text = shared.model.lock().unwrap().errors[Kind::Gateway as usize]
        .clone()
        .unwrap();
    assert!(
        text.contains("not allowed") && text.contains("gateways"),
        "{text}"
    );
    assert!(shared.model.lock().unwrap().errors[Kind::Http as usize].is_none());
    let names = telltale_policy::ClusterNames::new();
    let zone = zone_a();
    let mut applied = Applied::default();
    refresh(
        &shared.model,
        &shared.kube,
        &names,
        std::slice::from_ref(&zone),
        &kinds,
        &mut applied,
        now_s(),
    );
    assert!(!names.is_ready(&zone.key), "the Gateways were never listed");
    for t in tasks {
        t.abort();
    }
}

// REQ: DNS-023 (ADR-306) — the metrics count names per zone and what was left out by reason, and
// carry no Gateway, route or namespace name; with the reader off nothing is written.
#[test]
fn dns_023_the_metrics_count_names_and_name_no_object() {
    let names = telltale_policy::ClusterNames::new();
    let kube = Kube::default();
    let render = |kube: &Kube| {
        let mut w = telltale_telemetry::prom::PromWriter::new();
        kube.render_gateway(&mut w);
        w.finish()
    };
    assert!(
        !render(&kube).contains("telltale_kubernetes_route_names"),
        "off: nothing"
    );
    let zone = zone_a();
    let model = Mutex::new(lan_model(&[Kind::Gateway, Kind::Http, Kind::Grpc]));
    let kinds = [Kind::Gateway, Kind::Http, Kind::Grpc];
    refresh(
        &model,
        &kube,
        &names,
        &[zone],
        &kinds,
        &mut Applied::default(),
        100,
    );
    let text = render(&kube);
    assert!(
        text.contains("telltale_kubernetes_route_names{zone=\"home.example\",groups=\"\"} 1"),
        "{text}"
    );
    for why in Skip::ALL {
        assert!(
            text.contains(&format!(
                "telltale_kubernetes_routes_skipped{{reason=\"{}\"}}",
                why.label()
            )),
            "{text}"
        );
    }
    assert!(text.contains("telltale_kubernetes_gateways 1"), "{text}");
    for object in ["lan-a", "lan", "app", "gateways"] {
        assert!(
            !text.contains(&format!("\"{object}\"")),
            "{object} in the metrics: {text}"
        );
    }
}

// REQ: DNS-023, CLU-004 (ADR-306) — a 404 that follows a list does not empty the names: the kind
// keeps its objects (the status says the CRD is missing) until the 404 has lasted, and a kind that
// was never listed counts as listed with nothing, so the first table can be built.
#[test]
fn dns_023_a_short_404_keeps_the_names_and_a_kind_never_listed_counts_as_listed() {
    let names = telltale_policy::ClusterNames::new();
    let kube = Kube::default();
    let zone = zone_a();
    let kinds = [Kind::Gateway, Kind::Http, Kind::Grpc];
    let zones = [zone.clone()];
    let model = Mutex::new(lan_model(&kinds));
    let mut applied = Applied::default();
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 100);
    assert_eq!(names.names_for(&zone.key), 1);
    // The API server answers 404 for the route kind once: the name stays.
    model
        .lock()
        .unwrap()
        .not_found(Kind::Http, Duration::ZERO, 101);
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 101);
    assert_eq!(names.names_for(&zone.key), 1, "kept through a 404");
    assert!(kube.gateway.lock().unwrap().crds_missing);
    // Asked again a minute later, still 404: still kept.
    model
        .lock()
        .unwrap()
        .not_found(Kind::Http, Duration::from_secs(60), 161);
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 161);
    assert_eq!(names.names_for(&zone.key), 1);
    // The list works again: nothing is missing.
    model.lock().unwrap().replace_at(
        Kind::Http,
        vec![route(
            "app",
            &["app.home.example"],
            vec![parent("gateways", "lan", "https")],
            vec![parent("gateways", "lan", "https")],
        )],
        200,
    );
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 200);
    assert!(!kube.gateway.lock().unwrap().crds_missing);
    // A 404 that lasts (the CRD was removed) empties the kind.
    model
        .lock()
        .unwrap()
        .not_found(Kind::Http, KEEP_ON_404, 900);
    refresh(&model, &kube, &names, &zones, &kinds, &mut applied, 900);
    assert_eq!(names.names_for(&zone.key), 0);
    // A kind that never listed and answers 404 is listed, with nothing.
    let mut fresh = Model::default();
    assert!(!fresh.complete(&[Kind::Grpc]));
    fresh.not_found(Kind::Grpc, Duration::ZERO, 1);
    assert!(fresh.complete(&[Kind::Grpc]));
    assert!(fresh.missing[Kind::Grpc as usize]);
}

// REQ: DNS-023 — the scan of every route and parent reference by each selected Gateway counts as
// work, so a rebuild over many routes stops at the cap and says so.
#[test]
fn dns_023_the_scan_of_routes_counts_as_work() {
    let gateways: Vec<Object> = (0..2)
        .map(|n| {
            gw(
                "g",
                &format!("gw{n}"),
                "c",
                &[("l", "*.z.example", 443)],
                &[],
            )
        })
        .collect();
    let other: Vec<Parent> = (0..MAX_PARENTS)
        .map(|n| parent("g", &format!("other{n}"), ""))
        .collect();
    let routes: Vec<Object> = (0..CAPS[Kind::Http as usize])
        .map(|n| route(&format!("r{n}"), &["a.z.example"], other.clone(), vec![]))
        .collect();
    let built = build(&model(gateways, routes), &all, None);
    assert_eq!(skipped(&built, Skip::Dropped), 1, "stopped at the cap");
    assert!(built.names.is_empty());
}

// REQ: DNS-023 — a list that cannot be read is an error of its kind with a fixed text that never
// quotes the object, and the error stays while the other kinds read well (it is not cleared by
// their success): the status says which kind fails and the zone is not ready.
#[tokio::test]
async fn dns_023_a_failing_kind_keeps_its_own_error_and_the_text_never_quotes_objects() {
    let broken = r#"{"metadata":{"resourceVersion":"7"},"items":[{"metadata":{"name":"x","namespace":"secret-ns"},"spec":{"listeners":[{"name":"l","port":"secret-port"}]}}]}"#;
    let answers = Arc::new(Mutex::new(BTreeMap::from([
        ("gateways", list_of(&[LAN_JSON])),
        ("httproutes", (200, broken.to_owned())),
    ])));
    let addr = fake_gateway_api(answers).await;
    let (api, _dir) = api_at(addr);
    let shared = Shared {
        model: Arc::new(Mutex::new(Model::default())),
        kube: Arc::new(Kube::default()),
        changed: Arc::new(tokio::sync::Notify::new()),
    };
    let kinds = kinds_of(&["HTTPRoute".to_owned()]);
    let tasks = spawn(&api, &kinds, &shared);
    wait_for("the failing kind's error", || {
        shared.model.lock().unwrap().errors[Kind::Http as usize].is_some()
    })
    .await;
    // The Gateways list works and its watch confirms the data; the route kind's error stays.
    wait_for("the gateways", || {
        shared.model.lock().unwrap().listed[Kind::Gateway as usize]
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let text = shared.model.lock().unwrap().errors[Kind::Http as usize]
        .clone()
        .unwrap();
    assert!(text.contains("not a valid list"), "{text}");
    assert!(
        !text.contains("secret"),
        "the text quotes the object: {text}"
    );
    assert!(shared.model.lock().unwrap().errors[Kind::Gateway as usize].is_none());
    assert!(shared.kube.state().last_error.is_none());
    let names = telltale_policy::ClusterNames::new();
    let zone = zone_a();
    refresh(
        &shared.model,
        &shared.kube,
        &names,
        std::slice::from_ref(&zone),
        &kinds,
        &mut Applied::default(),
        now_s(),
    );
    assert!(!names.is_ready(&zone.key), "a failing kind: no table");
    let st = shared.kube.gateway.lock().unwrap().clone();
    assert_eq!(st.errors.len(), 1);
    assert_eq!(st.errors[0].0, "httproutes");
    for t in tasks {
        t.abort();
    }
}

// REQ: DNS-023 — names a peer sends that are not under their zone's apex are ignored (and the
// ones under it, in any letter case, are kept).
#[test]
fn dns_023_a_name_outside_its_zone_is_ignored() {
    let wire = |name: &str| WireName {
        name: name.into(),
        addrs: vec!["192.0.2.1".parse().unwrap()],
        cname: None,
    };
    let zones = vec![WireZone {
        apex: "Home.Example.".into(),
        groups: vec![],
        names: vec![
            wire("app.home.example"),
            wire("*.wild.home.example"),
            wire("home.example"),
            wire("app.other.example"),
            wire("nothome.example"),
            wire("APP2.home.example"),
        ],
    }];
    let t = from_wire_names(&zones).unwrap();
    let mut got: Vec<String> = t[0].1.iter().map(|n| n.name.to_ascii_lowercase()).collect();
    got.sort();
    assert_eq!(
        got,
        [
            "*.wild.home.example",
            "app.home.example",
            "app2.home.example",
            "home.example"
        ]
    );
}
