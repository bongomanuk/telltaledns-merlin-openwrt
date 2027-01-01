// REQ: OPS-004, OPS-014 (ADR-332) — the root update service's downloads go the way the node's file
// says, or not at all.

use super::*;
use crate::node_update::Host as _;

fn host(route: Result<selfupdate::Route, String>) -> RootHost {
    RootHost {
        // Root's, in folders that are root's, so that only the route decides.
        exe: std::fs::canonicalize("/usr/bin/true").ok(),
        channel: None,
        gate: Ok(node_update::HealthGate::Check(
            "http://127.0.0.1:1/readyz".to_owned(),
        )),
        route,
    }
}

#[test]
fn ops_004_the_update_service_uses_the_files_proxy() {
    let proxy = telltale_filter::fetch::Proxy::parse("http://10.0.0.2:3128").unwrap();
    let said = format!("{proxy:?}");
    let file = PathBuf::from("/etc/telltale/telltale.toml");
    let mut host = host(Ok(selfupdate::Route {
        proxy: Some((proxy, file.clone())),
        direct_hint: None,
    }));
    host.ready().unwrap();
    let options = host.options("0.9.0").unwrap();
    let (proxy, from) = options.route.proxy.unwrap();
    assert_eq!((format!("{proxy:?}"), from), (said, file));
    assert_eq!(options.to.as_deref(), Some("0.9.0"));
}

#[test]
fn ops_004_the_update_service_fetches_nothing_when_the_file_is_refused() {
    const WHY: &str = "proxy not used and nothing fetched: the file can be written by others";
    let mut host = host(Err(WHY.to_owned()));
    assert_eq!(host.ready().unwrap_err(), WHY);
    assert_eq!(host.options("0.9.0").unwrap_err().detail, WHY);
}
