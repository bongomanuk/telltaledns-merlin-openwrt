//! REQ: DNS-023 — one set of typed structs for the three kinds read (`Gateway`, `HTTPRoute`,
//! `GRPCRoute`): the union of the fields the design uses, so one list/watch instantiation
//! serves all three. Plain strings and numbers, with `""` and `0` for "absent"; everything
//! else in an object (`managedFields` and the rest) is skipped by the parser and never kept.

use serde::Deserialize;

/// The group of a parent reference that names a Gateway (its default).
const GROUP: &str = "gateway.networking.k8s.io";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Object {
    pub(super) metadata: Meta,
    pub(super) spec: Spec,
    pub(super) status: Status,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Meta {
    pub(super) name: String,
    pub(super) namespace: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Spec {
    /// Gateway: `spec.gatewayClassName`, what a zone selects by.
    #[allow(dead_code)] // REQ: DNS-023 — read by the zone selection, a later commit
    pub(super) gateway_class_name: String,
    pub(super) listeners: Vec<Listener>,
    /// Routes: `spec.hostnames` and `spec.parentRefs`.
    pub(super) hostnames: Vec<String>,
    pub(super) parent_refs: Vec<Parent>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Listener {
    pub(super) name: String,
    /// `""`: the listener has no hostname.
    pub(super) hostname: String,
    pub(super) port: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Status {
    /// Gateway: `status.addresses`.
    pub(super) addresses: Vec<Address>,
    /// Routes: `status.parents`.
    pub(super) parents: Vec<ParentStatus>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Address {
    /// `""` or `IPAddress`, `Hostname`, `NamedAddress`.
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) value: String,
}

/// A reference to a Gateway: a route's `spec.parentRefs` entry, or the `parentRef` of a
/// `status.parents` entry.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Parent {
    pub(super) group: String,
    pub(super) kind: String,
    pub(super) namespace: String,
    pub(super) name: String,
    /// `""`: no `sectionName`.
    pub(super) section_name: String,
    /// `0`: no `port`.
    pub(super) port: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct ParentStatus {
    pub(super) parent_ref: Parent,
    pub(super) conditions: Vec<Condition>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Condition {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) status: String,
}

impl Parent {
    /// Whether this reference names Gateway `g` (group, kind and namespace default to the
    /// Gateway API group, `Gateway`, and the route's namespace `route_ns`).
    pub(super) fn names(&self, route_ns: &str, g: &Object) -> bool {
        let ns = if self.namespace.is_empty() {
            route_ns
        } else {
            &self.namespace
        };
        (self.group.is_empty() || self.group == GROUP)
            && (self.kind.is_empty() || self.kind == "Gateway")
            && self.name == g.metadata.name
            && ns == g.metadata.namespace
    }
}

impl ParentStatus {
    /// A controller marked the route `Accepted=True` for this parent.
    pub(super) fn accepted(&self) -> bool {
        self.conditions
            .iter()
            .any(|c| c.kind == "Accepted" && c.status == "True")
    }
}
