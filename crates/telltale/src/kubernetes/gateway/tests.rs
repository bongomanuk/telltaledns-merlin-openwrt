use super::*;

fn gw(
    ns: &str,
    name: &str,
    class: &str,
    listeners: &[(&str, Option<&str>, u16)],
    addrs: &[(bool, &str)],
) -> Gateway {
    Gateway {
        namespace: ns.into(),
        name: name.into(),
        class: class.into(),
        listeners: listeners
            .iter()
            .map(|(n, h, port)| Listener {
                name: (*n).into(),
                hostname: h.map(Into::into),
                port: *port,
            })
            .collect(),
        addresses: addrs
            .iter()
            .map(|(host, v)| Address {
                host: *host,
                value: (*v).into(),
            })
            .collect(),
    }
}

fn parent(ns: &str, name: &str, section: Option<&str>) -> Parent {
    Parent {
        namespace: ns.into(),
        name: name.into(),
        section: section.map(Into::into),
        port: None,
    }
}

fn route(name: &str, hosts: &[&str], parents: Vec<Parent>, accepted: Vec<Parent>) -> Route {
    Route {
        namespace: "apps".into(),
        name: name.into(),
        hostnames: hosts.iter().map(|h| (*h).into()).collect(),
        parents,
        accepted,
    }
}

fn model(gws: Vec<Gateway>, routes: Vec<Route>) -> Model {
    let mut m = Model::default();
    for g in gws {
        m.gateways.insert((g.namespace.clone(), g.name.clone()), g);
    }
    for r in routes {
        m.routes
            .insert((Kind::Http, r.namespace.clone(), r.name.clone()), r);
    }
    m
}

/// The reporter's LAN Gateway: `http` (no hostname), `https`, `https-apex`.
fn lan(addrs: &[(bool, &str)]) -> Gateway {
    gw(
        "gateways",
        "lan",
        "lan-a",
        &[
            ("http", None, 80),
            ("https", Some("*.home.example"), 443),
            ("https-apex", Some("home.example"), 443),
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

fn all(_: &Gateway) -> bool {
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
    let g = lan(&[(false, "192.0.2.10")]);
    let on = |s: &str| parent("gateways", "lan", Some(s));
    let m = model(
        vec![g],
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
        vec![lan(&[(false, "192.0.2.10")])],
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
    let lan_a = gw(
        "gateways",
        "lan-a",
        "lan",
        &[("https", Some("*.home.example"), 443)],
        &[(false, "192.0.2.1")],
    );
    let vpn = gw(
        "gateways",
        "vpn",
        "vpn",
        &[("https", Some("*.home.example"), 443)],
        &[(false, "198.51.100.1")],
    );
    let on = |n: &str| parent("gateways", n, Some("https"));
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
    let only = |n: &'static str| move |g: &Gateway| g.name == n;
    let b = build(&m, &only("lan-a"), None);
    assert_eq!(names_of(&b), ["app.home.example"]);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.1"]);
    assert_eq!(skipped(&b, Skip::NotAccepted), 1, "the `late` route");
    let b = build(&m, &only("vpn"), None);
    assert!(b.names.is_empty(), "vpn never accepted the route");
    assert_eq!(skipped(&b, Skip::NotAccepted), 1);
    // Both selected: the name carries both addresses.
    let b = build(&m, &all, None);
    assert_eq!(ips(&b.names["app.home.example"]), ["192.0.2.1"]);
    // A status entry that isn't `Accepted=True` never reaches the model (the reader drops it).
    let o: RouteObject = serde_json::from_str(
        r#"{"metadata":{"name":"r","namespace":"apps"},"spec":{"hostnames":["a.example"],"parentRefs":[{"name":"lan-a","namespace":"gateways"}]},
        "status":{"parents":[{"parentRef":{"name":"lan-a","namespace":"gateways"},"conditions":[{"type":"Accepted","status":"False"}]}]}}"#,
    )
    .unwrap();
    assert_eq!(route_of(&o).accepted, Vec::<Parent>::new());
}

// REQ: DNS-023 — a controller that writes no `sectionName` (or one the spec lacks) still
// counts; a different one does not.
#[test]
fn dns_023_status_matching_tolerates_a_missing_section_name() {
    let g = gw(
        "gateways",
        "lan",
        "lan",
        &[("http", None, 80), ("https", Some("*.home.example"), 443)],
        &[(false, "192.0.2.1")],
    );
    let spec = |s: Option<&str>| vec![parent("gateways", "lan", s)];
    let one = |parents: Vec<Parent>, accepted: Vec<Parent>| {
        let m = model(
            vec![g.clone()],
            vec![route("r", &["a.home.example"], parents, accepted)],
        );
        build(&m, &all, None).names.len()
    };
    // Spec with a section, status without it.
    assert_eq!(one(spec(Some("https")), spec(None)), 1);
    // Spec without a section, status with one: that listener only.
    assert_eq!(one(spec(None), spec(Some("https"))), 1);
    assert_eq!(
        one(spec(None), spec(Some("http"))),
        1,
        "http: the route's own name"
    );
    // Different sections: not accepted on that listener.
    assert_eq!(one(spec(Some("https")), spec(Some("http"))), 0);
    // Another Gateway's entry.
    assert_eq!(
        one(spec(Some("https")), vec![parent("gateways", "x", None)]),
        0
    );
    // A `port` on the spec entry picks the listeners with that port.
    let mut p = parent("gateways", "lan", None);
    p.port = Some(443);
    let m = model(
        vec![g],
        vec![route(
            "r",
            &["a.home.example"],
            vec![p],
            vec![parent("gateways", "lan", None)],
        )],
    );
    assert_eq!(build(&m, &all, None).names.len(), 1);
}

// REQ: DNS-023 — Gateways are picked by the caller (class, or namespace and name).
#[test]
fn dns_023_gateways_are_selected_by_class_or_by_namespace_and_name() {
    let a = gw(
        "gw",
        "a",
        "lan-a",
        &[("h", Some("a.example"), 443)],
        &[(false, "192.0.2.1")],
    );
    let b = gw(
        "gw",
        "b",
        "lan-b",
        &[("h", Some("a.example"), 443)],
        &[(false, "192.0.2.2")],
    );
    let on = |n: &str| parent("gw", n, None);
    let m = model(
        vec![a, b],
        vec![route(
            "r",
            &["a.example"],
            vec![on("a"), on("b")],
            vec![on("a"), on("b")],
        )],
    );
    let by_class = |g: &Gateway| g.class == "lan-a";
    assert_eq!(
        ips(&build(&m, &by_class, None).names["a.example"]),
        ["192.0.2.1"]
    );
    let by_name = |g: &Gateway| format!("{}/{}", g.namespace, g.name) == "gw/b";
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

fn one_route(g: Gateway, apex: Option<&str>, host: &str) -> Built {
    // The apex is on listener `a`, everything else on `h`.
    let section = if host == "home.example" { "a" } else { "h" };
    let p = || vec![parent("gw", "g", Some(section))];
    build(
        &model(vec![g], vec![route("r", &[host], p(), p())]),
        &all,
        apex,
    )
}

fn single(addrs: &[(bool, &str)]) -> Gateway {
    gw(
        "gw",
        "g",
        "c",
        &[
            ("h", Some("*.home.example"), 443),
            ("a", Some("home.example"), 443),
        ],
        addrs,
    )
}

// REQ: DNS-023 — an IP wins over a hostname, whatever the order.
#[test]
fn dns_023_an_address_wins_over_a_hostname_in_any_order() {
    for addrs in [
        [(true, "lb.cloud.example"), (false, "192.0.2.7")],
        [(false, "192.0.2.7"), (true, "lb.cloud.example")],
    ] {
        let b = one_route(single(&addrs), None, "x.home.example");
        assert_eq!(ips(&b.names["x.home.example"]), ["192.0.2.7"]);
    }
    let b = one_route(
        single(&[(false, "2001:db8::1"), (false, "192.0.2.7")]),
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
        single(&[(true, "b.cloud.example"), (true, "a.cloud.example")]),
        None,
        "x.home.example",
    );
    assert_eq!(ips(&b.names["x.home.example"]), ["CNAME a.cloud.example"]);
    let b = one_route(single(&[]), None, "x.home.example");
    assert!(b.names.is_empty());
    assert_eq!(skipped(&b, Skip::NoAddress), 1);
}

// REQ: DNS-023 — a CNAME at the zone's apex is not allowed (RFC 1034): skipped and counted.
#[test]
fn dns_023_a_cname_at_the_apex_is_skipped() {
    let b = one_route(
        single(&[(true, "lb.cloud.example")]),
        Some("home.example"),
        "home.example",
    );
    assert!(b.names.is_empty());
    assert_eq!(skipped(&b, Skip::CnameAtApex), 1);
    // An address at the apex answers.
    let b = one_route(
        single(&[(false, "192.0.2.7")]),
        Some("home.example"),
        "home.example",
    );
    assert_eq!(ips(&b.names["home.example"]), ["192.0.2.7"]);
}

// REQ: DNS-023 — at most eight addresses per name, the smallest by text.
#[test]
fn dns_023_addresses_are_capped_at_eight() {
    let list: Vec<String> = (1..=12).map(|i| format!("192.0.2.{i}")).collect();
    let addrs: Vec<(bool, &str)> = list.iter().map(|a| (false, a.as_str())).collect();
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
    let g = gw("gw", "g", "c", &[("h", None, 80)], &[(false, "192.0.2.1")]);
    let p = || vec![parent("gw", "g", Some("h"))];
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
    let g: GatewayObject = serde_json::from_str(
        r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway",
        "metadata":{"name":"lan","namespace":"gateways","managedFields":[{"manager":"x","fieldsV1":{"f:spec":{}}}]},
        "spec":{"gatewayClassName":"lan-a","listeners":[{"name":"https","hostname":"*.Home.Example","port":443,"protocol":"HTTPS"},{"name":"http","port":80,"protocol":"HTTP"}]},
        "status":{"addresses":[{"type":"NamedAddress","value":"x"},{"type":"Hostname","value":"LB.cloud.example"},{"value":"192.0.2.10"}]}}"#,
    )
    .unwrap();
    let g = gateway_of(&g);
    assert_eq!(
        (g.namespace.as_str(), g.name.as_str(), g.class.as_str()),
        ("gateways", "lan", "lan-a")
    );
    assert_eq!(g.listeners[0].hostname.as_deref(), Some("*.home.example"));
    assert_eq!(g.listeners[1].hostname, None);
    assert_eq!(
        g.addresses,
        [
            Address {
                host: true,
                value: "lb.cloud.example".into()
            },
            Address {
                host: false,
                value: "192.0.2.10".into()
            },
        ]
    );
    let r: RouteObject = serde_json::from_str(
        r#"{"metadata":{"name":"app","namespace":"apps"},
        "spec":{"hostnames":["App.Home.Example"],"parentRefs":[{"name":"lan","namespace":"gateways","sectionName":"https"},{"kind":"Service","name":"svc"},{"name":"local"}]},
        "status":{"parents":[
          {"parentRef":{"name":"lan","namespace":"gateways","sectionName":"https"},"controllerName":"io.cilium/gateway-controller","conditions":[{"type":"Accepted","status":"True"},{"type":"ResolvedRefs","status":"True"}]},
          {"parentRef":{"name":"public","namespace":"gateways"},"conditions":[{"type":"Accepted","status":"False"}]}]}}"#,
    )
    .unwrap();
    let r = route_of(&r);
    assert_eq!(r.hostnames, ["app.home.example"]);
    assert_eq!(
        r.parents,
        [
            parent("gateways", "lan", Some("https")),
            parent("apps", "local", None)
        ]
    );
    assert_eq!(r.accepted, [parent("gateways", "lan", Some("https"))]);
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
    let on = |l: &[u8]| {
        watch_line::<RouteObject>(&m, Kind::Http, l, |m, k, o, deleted| {
            m.route_event(k, &o, deleted);
        })
    };
    assert_eq!(on(&event("ADDED", "a", "5")).unwrap().as_deref(), Some("5"));
    assert_eq!(on(&event("ADDED", "b", "6")).unwrap().as_deref(), Some("6"));
    assert_eq!(m.lock().unwrap().routes.len(), 2);
    assert_eq!(
        on(&event("DELETED", "a", "7")).unwrap().as_deref(),
        Some("7")
    );
    assert_eq!(m.lock().unwrap().routes.len(), 1);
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
    let e = on(br#"{"type":"ADDED","object":{"spec":{"hostnames":"secret-text"}}}"#).unwrap_err();
    assert!(!e.to_string().contains("secret-text"), "{e}");
}

// REQ: DNS-023 — items past the caps are dropped and counted.
#[test]
fn dns_023_caps_drop_and_count() {
    let mut held = Model::default();
    for n in 0..MAX_ROUTES + 5 {
        let obj: RouteObject = serde_json::from_str(&format!(
            r#"{{"metadata":{{"name":"r{n}","namespace":"apps"}}}}"#
        ))
        .unwrap();
        held.route_event(Kind::Http, &obj, false);
    }
    assert_eq!(held.routes.len(), MAX_ROUTES);
    assert_eq!(held.dropped, 5);
    // An existing route is still updated at the cap.
    let obj: RouteObject = serde_json::from_str(
        r#"{"metadata":{"name":"r0","namespace":"apps"},"spec":{"hostnames":["x.example"]}}"#,
    )
    .unwrap();
    held.route_event(Kind::Http, &obj, false);
    assert_eq!(held.dropped, 5);
}

// REQ: DNS-023 — 200 routes with 16 hostnames each on 64 listeners reach the work cap of a
// rebuild, which stops and counts it.
#[test]
fn dns_023_the_rebuild_work_is_bounded() {
    let specs: Vec<(String, Option<String>, u16)> = (0..64)
        .map(|n| (format!("l{n}"), Some(format!("*.z{n}.example")), 443))
        .collect();
    let listeners: Vec<(&str, Option<&str>, u16)> = specs
        .iter()
        .map(|(name, host, port)| (name.as_str(), host.as_deref(), *port))
        .collect();
    let big = gw("gw", "g", "c", &listeners, &[(false, "192.0.2.1")]);
    let hosts: Vec<String> = (0..16).map(|n| format!("h{n}.z1.example")).collect();
    let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let routes: Vec<Route> = (0..200)
        .map(|n| {
            let one = || vec![parent("gw", "g", None)];
            route(&format!("r{n}"), &hosts, one(), one())
        })
        .collect();
    let built = build(&model(vec![big], routes), &all, None);
    assert_eq!(skipped(&built, Skip::Dropped), 1);
    assert_eq!(built.names.len(), 16);
}
