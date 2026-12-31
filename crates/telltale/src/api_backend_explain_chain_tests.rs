// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — `GET /api/v1/explain` lists the names the
// answer cached on this node points to (`chain`) and says why it can't (`chainNote`): no cached
// answer, a stale one, and a query-log privacy level that hashes names. Driven through the real
// routes, sign-in and backend (the harness of `local_access_tests`); the answer is put in the node's
// cache as an upstream would have answered. No list is loaded, so no name here is blocked: that is
// decided and tested in `explain/tests.rs`, against the pipeline.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use telltale_proto::{EdnsOut, NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype};

use super::local_access_tests::Node;

const EXPLAIN: &str = "/api/v1/explain?name=app.example.org&client=127.0.0.1";

/// A node whose query log hides names from `privacy_level` on.
fn node(privacy_level: u8) -> Node {
    let mut cfg = telltale_config::Config::default();
    cfg.telemetry.qlog.privacy_level = privacy_level;
    node_with(&cfg, telltale_policy::LocalData::default())
}

/// [`node`] with the configuration `cfg` and local data.
fn node_with(cfg: &telltale_config::Config, local: telltale_policy::LocalData) -> Node {
    let n = Node::new(cfg.clone());
    // Any client may ask (the harness's own policy allows no network).
    n.src.pipeline.reload(
        std::sync::Arc::new(telltale_upstream::Router::from_config(cfg).unwrap_or_default()),
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..crate::pipeline::Policy::from_config(cfg, local)
        },
    );
    n
}

/// Caches `app.example.org A` answered through the CNAME records `via`, as an upstream did `age`
/// ago, with a TTL of 300 seconds.
fn cache_chain(n: &Node, via: &[&str], age: Duration) {
    cache_answer(n, via, [203, 0, 113, 9], 0, false, age);
}

/// [`cache_chain`] for the routing view `view`, as asked with the DO flag when `dnssec_ok`, ending
/// in the address `ip`.
fn cache_answer(n: &Node, via: &[&str], ip: [u8; 4], view: u16, dnssec_ok: bool, age: Duration) {
    let qn = NameBuf::from_presentation("app.example.org").unwrap();
    let mut qb = [0u8; 512];
    let edns = EdnsOut {
        dnssec_ok,
        ..EdnsOut::new(1232)
    };
    let qlen = build_query(&mut qb, 7, &qn, rtype::A, 1, true, Some(edns)).unwrap();
    let q = parse_query(&qb[..qlen]).unwrap();
    let mut out = [0u8; 2048];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    let mut owner: Option<NameBuf> = None;
    for t in via {
        let target = NameBuf::from_presentation(t).unwrap();
        b.answer_rdata(owner.as_ref(), rtype::CNAME, 300, target.as_wire())
            .unwrap();
        owner = Some(target);
    }
    b.answer_rdata(owner.as_ref(), rtype::A, 300, &ip).unwrap();
    let len = b.finish(None).unwrap();
    let key =
        telltale_cache::CacheKey::new(&q, n.src.pipeline.name_hash(qn.as_wire()).unwrap(), view);
    let at = Instant::now().checked_sub(age).unwrap();
    n.src.cache.insert(&key, &q, &out[..len], at).unwrap();
}

/// REQ: FLT-007, FLT-013 — the chain of a cached answer, in answer order, in the camelCase the API
/// uses; `outcome` is the asked name's, as before; nothing is added to a name without a chain.
#[tokio::test]
async fn flt_007_explain_api_lists_the_cached_chain() {
    let n = node(0);
    // Nothing cached: no chain, and the note says why.
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("chain").is_none(), "{v}");
    let note = v["chainNote"].as_str().unwrap_or("");
    assert!(note.contains("no cached answer"), "{v}");
    assert_eq!(v["outcome"], "resolved", "{v}");

    cache_chain(&n, &["cdn.example.net", "edge.example.net"], Duration::ZERO);
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "resolved", "{v}");
    assert!(v.get("chainNote").is_none(), "{v}");
    let chain = v["chain"].as_array().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(chain.len(), 2, "{v}");
    assert_eq!(chain[0]["name"], "app.example.org");
    assert_eq!(chain[0]["target"], "cdn.example.net");
    assert_eq!(chain[0]["outcome"], "resolved");
    assert_eq!(chain[1]["name"], "cdn.example.net");
    assert_eq!(chain[1]["target"], "edge.example.net");
    // The records the page shows come from the same entry.
    assert_eq!(v["records"].as_array().map(Vec::len), Some(3), "{v}");
}

/// REQ: FLT-007, FLT-013 — a cached answer that is no longer fresh is not read (the pipeline may still serve it stale): the note says so and to ask again.
#[tokio::test]
async fn flt_007_explain_api_does_not_read_an_expired_answer() {
    let n = node(0);
    cache_chain(&n, &["cdn.example.net"], Duration::from_secs(600));
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("chain").is_none(), "{v}");
    assert!(
        v["chainNote"]
            .as_str()
            .unwrap_or("")
            .contains("no longer fresh"),
        "{v}"
    );
}

/// REQ: FLT-007, FLT-013 — at query-log privacy level 1 and above, which hash names, no chain is
/// shown, and the note says why.
#[tokio::test]
async fn flt_007_explain_api_chain_is_hidden_where_names_are_hashed() {
    for (level, shown) in [(0, true), (1, false), (2, false), (3, false)] {
        let n = node(level);
        cache_chain(&n, &["cdn.example.net"], Duration::ZERO);
        let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
        assert_eq!(s, StatusCode::OK, "level {level}: {v}");
        assert_eq!(v.get("chain").is_some(), shown, "level {level}: {v}");
        if !shown {
            let note = v["chainNote"].as_str().unwrap_or("");
            assert!(
                note.contains(&format!("privacy level {level}")),
                "level {level}: {v}"
            );
        }
    }
}

/// REQ: FLT-013, DNS-010 (ADR-293) — a local CNAME to a name that is not local data: Explain says
/// what the target meets, and at a query-log privacy level that hashes names it does not name the
/// target in its summary, its notes or its route (the same switch that hides a cached answer's
/// chain).
#[tokio::test]
async fn flt_013_explain_names_a_chased_target_only_where_names_are_shown() {
    let toml = "[[upstream]]\nname = \"u\"\nurl = \"udp://127.0.0.1:9\"\n\
                [[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n";
    for (level, shown) in [(0, true), (1, false), (2, false), (3, false)] {
        let mut cfg = telltale_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        cfg.telemetry.qlog.privacy_level = level;
        let mut local = telltale_policy::LocalData::default();
        local
            .add("web.home.arpa", "CNAME", "www.target-example.org", 300)
            .unwrap();
        let n = node_with(&cfg, local);
        let url = "/api/v1/explain?name=web.home.arpa&client=127.0.0.1";
        let (s, v) = n.send("GET", url, &n.admin, None).await;
        assert_eq!(s, StatusCode::OK, "level {level}: {v}");
        assert_eq!(v["outcome"], "local", "level {level}: {v}");
        let summary = v["summary"].as_str().unwrap_or("");
        assert!(summary.contains("not local data"), "level {level}: {v}");
        assert!(
            summary.contains("resolved like any name"),
            "level {level}: {v}"
        );
        // The explanation's own text: the summary, the notes and the route.
        let text = format!("{summary} {} {}", v["notes"], v["route"]);
        assert_eq!(
            text.contains("target-example.org"),
            shown,
            "level {level}: {v}"
        );
        if !shown {
            assert!(
                summary.contains(&format!("privacy level {level}")),
                "level {level}: {v}"
            );
        }
    }
}

/// A backend over the node's own sources.
fn backend(n: &Node) -> super::ApiBackend {
    super::ApiBackend {
        src: std::sync::Arc::clone(&n.src),
    }
}

// REQ: FLT-007, FLT-013 (ADR-291) — of the answers cached for one name and type, the explanation
// reads the one for the client's routing view without DO or CD, else any one without them, else
// any: for its answer records (`explain_records`) and for the names it points to.
#[tokio::test]
async fn flt_007_explain_reads_the_cache_entry_of_the_clients_view() {
    use crate::explain::Outcome;
    let n = node(0);
    cache_answer(&n, &[], [203, 0, 113, 10], 0, false, Duration::ZERO);
    cache_answer(&n, &[], [203, 0, 113, 11], 1, false, Duration::ZERO);
    cache_answer(&n, &[], [203, 0, 113, 12], 0, true, Duration::ZERO);
    let b = backend(&n);
    let name = NameBuf::from_presentation("app.example.org").unwrap();
    let pick = |view: Option<u16>| {
        let (e, _) = b.explain_cached(&name, rtype::A, view).unwrap();
        (e.view, e.dnssec_ok)
    };
    // The client's view first (never the DO one), another view's plain entry before a DO one.
    assert_eq!(pick(Some(1)), (1, false));
    assert_eq!(pick(Some(0)), (0, false));
    assert!(!pick(None).1);
    assert!(
        !pick(Some(9)).1,
        "a view nothing is cached for: a plain entry"
    );
    // The answer records follow the same entry.
    let address = |view: Option<u16>| {
        let records = b.explain_records("app.example.org", rtype::A, Outcome::Resolved, &[], view);
        records
            .iter()
            .find(|r| r.rtype == "A")
            .map(|r| r.value.clone())
            .unwrap_or_default()
    };
    assert_eq!(address(Some(1)), "203.0.113.11");
    assert_eq!(address(Some(0)), "203.0.113.10");

    // Only an answer cached for DO: still read, for want of another.
    let only_do = node(0);
    cache_answer(&only_do, &[], [203, 0, 113, 12], 0, true, Duration::ZERO);
    let (e, _) = backend(&only_do)
        .explain_cached(&name, rtype::A, Some(0))
        .unwrap();
    assert!(e.dnssec_ok);
    // The wrong type is never read.
    assert!(
        backend(&only_do)
            .explain_cached(&name, rtype::AAAA, Some(0))
            .is_none()
    );
}

/// REQ: FLT-013, FLT-015 (ADR-328) — rebinding protection set on `default` through the API, over
/// configuration files that do not set it: the running pipeline refuses a private answer for a
/// public name, and Explain says so.
#[tokio::test]
async fn flt_015_protection_set_through_the_api_refuses_and_explain_says_so() {
    use telltale_net::{QueryHandler, RequestMeta, Response, Transport};

    // Files with an upstream, so the node has somewhere to send a query, and no protection.
    let files = telltale_config::Loader::new()
        .toml_str(
            "t.toml",
            "[[upstream]]\nname = \"u\"\nurl = \"udp://127.0.0.1:9\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n",
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let n = node_with(&files, telltale_policy::LocalData::default());
    let private = [10, 0, 0, 7];
    cache_answer(&n, &[], private, 0, false, Duration::ZERO);
    let served = |n: &Node| {
        let name = NameBuf::from_presentation("app.example.org").unwrap();
        let mut qb = [0u8; 512];
        let len = build_query(
            &mut qb,
            7,
            &name,
            rtype::A,
            1,
            true,
            Some(EdnsOut::new(1232)),
        )
        .unwrap();
        let meta = RequestMeta {
            peer: "127.0.0.1:1000".parse().unwrap(),
            local: None,
            transport: Transport::Udp,
            client_id: None,
        };
        let mut out = [0u8; 4096];
        let handler = crate::pipeline::Handler(std::sync::Arc::clone(&n.src.pipeline));
        match handler.handle(&qb[..len], &meta, &mut out) {
            Response::Ready(len) => out[..len].windows(4).any(|w| w == private),
            _ => panic!("a cache hit is answered at once"),
        }
    };
    assert!(served(&n), "no protection yet");
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["records"].as_array().map(Vec::len), Some(1), "{v}");

    let body = serde_json::json!({ "rebinding_protection": true });
    let (s, v) = n.put("/api/v1/groups/default", &n.admin, false, body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // What a reload does with the stored override.
    super::local_access_tests::apply(&n.src);
    let cfg = n.src.config.load_full();
    let (router, policy) = crate::server::build_dynamic(&cfg, None).unwrap();
    n.src.pipeline.reload(
        router,
        crate::pipeline::Policy {
            allowed: crate::pipeline::Policy::open().allowed,
            ..policy
        },
    );
    cache_answer(&n, &[], private, 0, false, Duration::ZERO);

    assert!(!served(&n), "refused");
    let (s, v) = n.send("GET", EXPLAIN, &n.admin, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["answerFilter"]["outcome"], "refused", "{v}");
    assert_eq!(v["answerFilter"]["address"], "10.0.0.7", "{v}");
    assert_eq!(v["answerFilter"]["rebindingProtection"], true, "{v}");
    // What is refused is not listed as the answer.
    assert!(v.get("records").is_none(), "{v}");
}
