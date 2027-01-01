//! REQ: CLU-008, CLU-002 (ADR-340, GitHub issue #266) — the label of each node this one knows
//! ([`telltale_api::node_label`] has the rule), and which node a request's text names. Nothing
//! here is on the DNS path: a label reads the member table and the registry file.

use std::collections::BTreeMap;

use telltale_api::node_label::{NodeNames, labels};
use telltale_cluster::net::Cluster;

/// Every node this one knows: itself, its peers, and the lasting members only its registry lists
/// (a resolver pod that isn't a peer has no pod name to go by, and is listed nowhere).
pub(crate) fn known(c: &Cluster) -> Vec<NodeNames> {
    let me = &c.identity.meta;
    let local = c.local_state();
    let mut all = vec![NodeNames {
        id: me.node_id.clone(),
        pod: local.pod,
        name: local.name,
        site: me.site.clone(),
    }];
    all.extend(
        c.members()
            .into_iter()
            .filter(|m| m.node_id != me.node_id)
            .map(|m| NodeNames {
                id: m.node_id,
                pod: m.pod,
                name: m.name,
                site: m.site,
            }),
    );
    for r in c.identity.registry() {
        if !r.ephemeral && !all.iter().any(|n| n.id == r.node_id) {
            all.push(NodeNames {
                id: r.node_id,
                pod: String::new(),
                name: r.name,
                site: r.site,
            });
        }
    }
    all
}

/// The label of every node this one knows, by node ID.
pub(crate) fn all(c: &Cluster) -> BTreeMap<String, String> {
    labels(&known(c))
}

/// The label of node `id`; the ID itself for one this node doesn't know.
pub(crate) fn label(c: &Cluster, id: &str) -> String {
    all(c).remove(id).unwrap_or_else(|| id.to_owned())
}

/// This node's own label.
pub(crate) fn own(c: &Cluster) -> String {
    label(c, &c.identity.meta.node_id)
}

/// The node among `known` that `asked` names: by its ID, else its label, else its `[node] name`,
/// pod, or site. `Ok(None)`: none. A text that more than one node goes by is an error with their
/// labels, never one of them picked (`witnesses` answer no requests, so a site that has one node
/// and a witness names the node).
pub(crate) fn find(
    known: &[NodeNames],
    witnesses: &[String],
    asked: &str,
) -> Result<Option<String>, Vec<String>> {
    if let Some(n) = known.iter().find(|n| n.id == asked) {
        return Ok(Some(n.id.clone()));
    }
    let labels = labels(known);
    if let Some((id, _)) = labels.iter().find(|(_, l)| *l == asked) {
        return Ok(Some(id.clone()));
    }
    if asked.is_empty() {
        return Ok(None);
    }
    let mut matches: Vec<&str> = known
        .iter()
        .filter(|n| [&n.name, &n.pod, &n.site].into_iter().any(|x| x == asked))
        .map(|n| n.id.as_str())
        .collect();
    if matches.iter().any(|id| !witnesses.iter().any(|w| w == id)) {
        matches.retain(|id| !witnesses.iter().any(|w| w == id));
    }
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some((*one).to_owned())),
        more => Err(more
            .iter()
            .filter_map(|id| labels.get(*id).cloned())
            .collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, name: &str, site: &str) -> NodeNames {
        NodeNames {
            id: id.into(),
            pod: String::new(),
            name: name.into(),
            site: site.into(),
        }
    }

    // REQ: CLU-002 (ADR-340) — a node is asked for by ID, label, name, or site; a text two nodes
    // go by is refused.
    #[test]
    fn clu_002_a_node_is_found_by_id_label_name_or_site() {
        let known = [
            node("1a2b3c4d00", "", "default"),
            node("9f8e7d6c00", "", "default"),
            node("5555555500", "hallway", "attic"),
            node("7777777700", "", "cellar"),
            node("8888888800", "", "cellar"),
        ];
        let witnesses = ["8888888800".to_owned()];
        let find = |t: &str| find(&known, &witnesses, t);
        let is = |t: &str, id: &str| assert_eq!(find(t), Ok(Some(id.to_owned())), "{t}");
        is("9f8e7d6c00", "9f8e7d6c00");
        is("default (1a2b3c4d)", "1a2b3c4d00");
        is("hallway", "5555555500");
        is("attic", "5555555500");
        // The witness at the site takes no requests; its own label still finds it.
        is("cellar", "7777777700");
        is("cellar (88888888)", "8888888800");
        assert_eq!(
            find("default"),
            Err(vec![
                "default (1a2b3c4d)".to_owned(),
                "default (9f8e7d6c)".to_owned()
            ])
        );
        assert_eq!(find("nowhere"), Ok(None));
        assert_eq!(find(""), Ok(None));
    }

    // REQ: CLU-002 (ADR-340) — a text that is one node's name and another's site, or one node's
    // site and another's name, is refused; each is still asked for by its label.
    #[test]
    fn clu_002_a_name_that_is_another_nodes_site_is_refused() {
        let known = [
            node("aaaaaaaa00", "main", "home"),
            node("bbbbbbbb00", "home", "attic"),
            node("cccccccc00", "", "shed"),
            node("dddddddd00", "kitchen", "shed"),
        ];
        let find = |t: &str| find(&known, &[], t);
        assert_eq!(
            find("home"),
            Err(vec!["main".to_owned(), "home (bbbbbbbb)".to_owned()])
        );
        assert_eq!(
            find("shed"),
            Err(vec!["shed (cccccccc)".to_owned(), "kitchen".to_owned()])
        );
        for (text, id) in [
            ("main", "aaaaaaaa00"),
            ("home (bbbbbbbb)", "bbbbbbbb00"),
            ("shed (cccccccc)", "cccccccc00"),
            ("kitchen", "dddddddd00"),
        ] {
            assert_eq!(find(text), Ok(Some(id.to_owned())), "{text}");
        }
    }
}
