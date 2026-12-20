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
        Target::Ips(v) => v.iter().map(ToString::to_string).collect(),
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
    assert_eq!(held.dropped, 5);
    // An existing route is still updated at the cap.
    held.apply(
        Kind::Http,
        route("r0", &["x.example"], vec![], vec![]),
        false,
    );
    assert_eq!(held.dropped, 5);
    // A list replaces what the kind held.
    held.replace(Kind::Http, vec![route("only", &[], vec![], vec![])]);
    assert_eq!(held.items[http].len(), 1);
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
