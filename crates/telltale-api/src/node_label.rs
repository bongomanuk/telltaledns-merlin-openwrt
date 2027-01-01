//! REQ: CLU-008, CLU-002 (ADR-340, GitHub issue #266) — what a cluster node is called.
//!
//! Every view, answer, alert, and lookup names a node the same way: its Kubernetes pod name,
//! else the `[node] name` set on it, else its site, else its ID. Two nodes that would get the
//! same name get their short ID after it, and so does one whose name is another node's pod, name,
//! or site, so a label names one node.

use std::collections::{BTreeMap, BTreeSet};

/// How many characters of a node ID tell two nodes with one name apart.
const SHORT_ID: usize = 8;

/// Words that mean something else where a node is asked for, or stand for a node in answers: a
/// node called one of these always carries its short ID.
const RESERVED: [&str; 2] = ["local", "this node"];

/// What a node is known by. `pod`, `name`, and `site` are empty when it has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeNames {
    pub id: String,
    pub pod: String,
    /// `[node] name`, when it is set (never the host name).
    pub name: String,
    pub site: String,
}

impl NodeNames {
    /// The name before two nodes with the same one are told apart: pod, name, site, or ID.
    pub fn base(&self) -> &str {
        [&self.pod, &self.name, &self.site]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or(&self.id)
    }
}

/// `base` with the first `len` characters of `id`.
fn with_id(base: &str, id: &str, len: usize) -> String {
    let short: String = id.chars().take(len).collect();
    format!("{base} ({short})")
}

/// The label of each of `nodes`, by node ID: all different. Of two entries with one ID, the
/// first counts.
pub fn labels<'a>(nodes: impl IntoIterator<Item = &'a NodeNames>) -> BTreeMap<String, String> {
    let mut by_id: BTreeMap<&str, &NodeNames> = BTreeMap::new();
    for n in nodes {
        by_id.entry(&n.id).or_insert(n);
    }
    let ids: BTreeSet<&str> = by_id.keys().copied().collect();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    // Every text a node goes by, and how many nodes go by it.
    let mut used: BTreeMap<&str, usize> = BTreeMap::new();
    for n in by_id.values() {
        *count.entry(n.base()).or_default() += 1;
        let goes_by: BTreeSet<&str> = [&n.pod, &n.name, &n.site]
            .into_iter()
            .map(String::as_str)
            .filter(|x| !x.is_empty())
            .collect();
        for x in goes_by {
            *used.entry(x).or_default() += 1;
        }
    }
    let mut out: BTreeMap<String, String> = by_id
        .iter()
        .map(|(id, n)| {
            let base = n.base();
            // Its own pod, name, or site counts once; any more is another node's.
            let own = [&n.pod, &n.name, &n.site].into_iter().any(|x| x == base);
            // A name that is another node's ID would be read as that node.
            let shared = count.get(base).is_some_and(|c| *c > 1)
                || used.get(base).is_some_and(|u| *u > usize::from(own))
                || RESERVED.contains(&base)
                || (base != *id && ids.contains(base));
            let label = if shared && base != *id {
                with_id(base, id, SHORT_ID)
            } else {
                base.to_owned()
            };
            ((*id).to_owned(), label)
        })
        .collect();
    // Short IDs that start alike, or a name written like a suffixed label: the whole ID, and at
    // worst the ID alone (IDs are all different).
    for last in [false, true] {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for label in out.values() {
            *seen.entry(label.clone()).or_default() += 1;
        }
        for (id, label) in &mut out {
            if seen.get(label.as_str()).is_some_and(|c| *c > 1) {
                *label = match by_id.get(id.as_str()) {
                    Some(n) if !last && n.base() != id => with_id(n.base(), id, usize::MAX),
                    _ => id.clone(),
                };
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, pod: &str, name: &str, site: &str) -> NodeNames {
        NodeNames {
            id: id.into(),
            pod: pod.into(),
            name: name.into(),
            site: site.into(),
        }
    }

    fn of(nodes: &[NodeNames]) -> Vec<String> {
        let all = labels(nodes);
        nodes.iter().map(|n| all[&n.id].clone()).collect()
    }

    #[test]
    fn clu_008_a_node_is_called_by_pod_then_name_then_site_then_id() {
        assert_eq!(
            of(&[
                node("a1", "resolver-7d9f", "shared-config-name", "k8s"),
                node("b2", "", "pi-hallway", "default"),
                node("c3", "", "", "attic"),
                node("d4", "", "", ""),
            ]),
            ["resolver-7d9f", "pi-hallway", "attic", "d4"]
        );
    }

    #[test]
    fn clu_008_two_nodes_with_one_name_carry_their_short_id() {
        let (a, b) = ("1a2b3c4d5e6f7081", "9f8e7d6c5b4a3920");
        // At one site with no name of their own (`cluster init` without `--site`).
        assert_eq!(
            of(&[node(a, "", "", "default"), node(b, "", "", "default")]),
            ["default (1a2b3c4d)", "default (9f8e7d6c)"]
        );
        // A name equal to another node's site collides too.
        assert_eq!(
            of(&[node(a, "", "pi", "x"), node(b, "", "", "pi")]),
            ["pi (1a2b3c4d)", "pi (9f8e7d6c)"]
        );
        // Names tell them apart, so neither carries an ID.
        assert_eq!(
            of(&[node(a, "", "one", "default"), node(b, "", "two", "default")]),
            ["one", "two"]
        );
    }

    #[test]
    fn clu_008_labels_stay_apart_whatever_the_names_say() {
        let (a, b) = ("1a2b3c4d00000001", "1a2b3c4d00000002");
        // Short IDs that start alike: the whole ID.
        assert_eq!(
            of(&[node(a, "", "x", ""), node(b, "", "x", "")]),
            [format!("x ({a})"), format!("x ({b})")]
        );
        // A third node named like another's suffixed label.
        let c = "cccccccc00000003";
        let all = of(&[
            node("aaaaaaaa1", "", "x", ""),
            node("bbbbbbbb2", "", "x", ""),
            node(c, "", "x (aaaaaaaa)", ""),
        ]);
        let different: BTreeSet<&String> = all.iter().collect();
        assert_eq!(different.len(), 3, "{all:?}");
        // A name that reads as another node, as this one, or as whichever answers.
        assert_eq!(
            of(&[
                node(a, "", b, ""),
                node(b, "", "kitchen", ""),
                node("e5", "", "local", ""),
                node("f6", "", "this node", ""),
            ]),
            [
                format!("{b} (1a2b3c4d)"),
                "kitchen".into(),
                "local (e5)".into(),
                "this node (f6)".into()
            ]
        );
    }
}
