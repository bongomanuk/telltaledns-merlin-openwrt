//! REQ: DNS-023 — one set of typed structs for the three kinds read (`Gateway`, `HTTPRoute`,
//! `GRPCRoute`): the union of the fields the design uses, so one list/watch instantiation
//! serves all three. Plain strings and numbers, with `""` and `0` for "absent"; everything
//! else in an object (`managedFields` and the rest) is skipped by the parser and never kept.

use serde::Deserialize;

/// The group of a parent reference that names a Gateway (its default).
const GROUP: &str = "gateway.networking.k8s.io";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Object {
    pub(super) metadata: Meta,
    pub(super) spec: Spec,
    #[serde(deserialize_with = "status_or_text")]
    pub(super) status: Status,
    /// Only in the `Status` object of a watch `ERROR` event: its HTTP-like `code` (410: the
    /// resource version is too old).
    pub(super) code: u16,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Meta {
    pub(super) name: String,
    pub(super) namespace: String,
    pub(super) resource_version: String,
}

/// `status` is a map in a Gateway or a route and the text `Failure` in the `Status` object
/// of an `ERROR` watch event: the text reads as no status.
fn status_or_text<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Status, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Status;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a status map or text")
        }
        fn visit_str<E>(self, _: &str) -> Result<Status, E> {
            Ok(Status::default())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, m: A) -> Result<Status, A::Error> {
            Status::deserialize(serde::de::value::MapAccessDeserializer::new(m))
        }
    }
    d.deserialize_any(V)
}

/// One line of a watch: the event type and its object.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Event {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) object: Object,
}

#[derive(Debug, Clone, Default, Deserialize)]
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Listener {
    pub(super) name: String,
    /// `""`: the listener has no hostname.
    pub(super) hostname: String,
    pub(super) port: u16,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Status {
    /// Gateway: `status.addresses`.
    pub(super) addresses: Vec<Address>,
    /// Routes: `status.parents`.
    pub(super) parents: Vec<ParentStatus>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Address {
    /// `""` or `IPAddress`, `Hostname`, `NamedAddress`.
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) value: String,
}

/// A reference to a Gateway: a route's `spec.parentRefs` entry, or the `parentRef` of a
/// `status.parents` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct ParentStatus {
    pub(super) parent_ref: Parent,
    pub(super) conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, Deserialize)]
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
