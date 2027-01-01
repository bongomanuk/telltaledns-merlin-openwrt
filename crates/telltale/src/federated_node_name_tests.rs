//! REQ: CLU-008, CLU-002, OPS-010, OBS-010 (ADR-340, GitHub issue #266) — two nodes at one site
//! with no name of their own, over a real stream: each is told apart wherever a node is named or
//! asked for.

use telltale_api::Backend as _;
use telltale_api::model::NodeMaintenance;

use super::bridge_tests::{Nodes, two_nodes_at_one_site};

/// The replica's cluster view with this node in maintenance.
fn view_with_this_node_in_maintenance(n: &Nodes) -> telltale_api::model::ClusterView {
    let mut view = crate::cluster::view(&n.replica, &crate::host::HostMonitor::default());
    for node in &mut view.nodes {
        if node.this_node {
            node.maintenance = Some(NodeMaintenance {
                until: "2099-01-01T00:00:00Z".into(),
                reason: "SD card swap".into(),
                by: "alice".into(),
                seconds_left: 600,
                ..NodeMaintenance::default()
            });
        }
    }
    view
}

/// The label the federated rows carry for each of the two nodes: (this node, the peer).
fn row_labels(n: &Nodes) -> (String, String) {
    let rows = n.fed.probes();
    assert_eq!(rows.len(), 2, "one probe of each node: {rows:?}");
    let node = |i: usize| rows[i].node.clone().unwrap_or_default();
    (node(0), node(1))
}

#[test]
fn clu_008_two_nodes_at_one_site_get_different_labels() {
    let n = two_nodes_at_one_site();
    let _in = n.rt.enter();
    let (mine, theirs) = row_labels(&n);
    assert_ne!(mine, theirs, "each row names its own node");
}

/// Asking for the other node by the label its rows carry must not act here, and a name both nodes
/// answer to is refused: never silently this node.
#[test]
fn clu_002_an_ambiguous_node_name_is_refused_not_taken_as_this_node() {
    let n = two_nodes_at_one_site();
    let _in = n.rt.enter();
    assert!(
        n.fed.resolve_node("default").is_err(),
        "two nodes are at the site `default`: {:?}",
        n.fed.resolve_node("default")
    );
    let (mine, theirs) = row_labels(&n);
    assert_eq!(
        n.fed.resolve_node(&theirs).unwrap(),
        Some(n.primary.clone())
    );
    assert_eq!(n.fed.resolve_node(&mine).unwrap(), None);
    // The cache page flushes and reads by that label, the drill panel watches and ends by it.
    assert_eq!(
        n.fed.drill_node(&theirs).unwrap(),
        Some(n.primary.clone()),
        "a drill on the peer is reached by its label"
    );
    assert!(n.fed.drill_node("default").is_err());
}

#[test]
fn ops_010_one_nodes_maintenance_does_not_hide_the_other_nodes_health() {
    let n = two_nodes_at_one_site();
    let _in = n.rt.enter();
    let (_, theirs) = row_labels(&n);
    let view = view_with_this_node_in_maintenance(&n);
    let mut probe = crate::health::reason("degraded", "probe_failing", "x".into(), "#/");
    probe.node = Some(theirs.clone());
    let mut reasons = vec![probe];
    let mut missing = vec![theirs.clone()];
    let windows = crate::health::exclude_maintenance(&mut reasons, &mut missing, &view);
    assert_eq!(windows.len(), 1);
    assert_eq!(reasons.len(), 1, "the peer still reports: {windows:?}");
    assert_eq!(missing, [theirs]);
}
