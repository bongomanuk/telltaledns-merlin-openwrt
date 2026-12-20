//! REQ: DNS-023 — the Gateway API objects as the API server sends them (only the fields used),
//! and what the model keeps of each. Typed reader; `managedFields` and the rest of an object are
//! skipped by the parser and never kept.

use serde::Deserialize;

use super::{Address, Gateway, Listener, Parent, Route};

/// The group of a parent reference that names a Gateway (its default).
const GROUP: &str = "gateway.networking.k8s.io";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Meta {
    name: String,
    namespace: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct GatewayObject {
    metadata: Meta,
    spec: GatewaySpec,
    status: GatewayStatus,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct GatewaySpec {
    gateway_class_name: String,
    listeners: Vec<ListenerObject>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ListenerObject {
    name: String,
    hostname: Option<String>,
    port: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GatewayStatus {
    addresses: Vec<AddressObject>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AddressObject {
    #[serde(rename = "type")]
    kind: Option<String>,
    value: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct RouteObject {
    metadata: Meta,
    spec: RouteSpec,
    status: RouteStatus,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RouteSpec {
    hostnames: Vec<String>,
    parent_refs: Vec<ParentObject>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ParentObject {
    group: Option<String>,
    kind: Option<String>,
    namespace: Option<String>,
    name: String,
    section_name: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RouteStatus {
    parents: Vec<ParentStatusObject>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ParentStatusObject {
    parent_ref: ParentObject,
    conditions: Vec<Condition>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Condition {
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

impl ParentObject {
    /// The reference when it names a Gateway (group and kind default to it; the namespace
    /// defaults to the route's).
    fn gateway(&self, route_ns: &str) -> Option<Parent> {
        (self.group.as_deref().unwrap_or(GROUP) == GROUP
            && self.kind.as_deref().unwrap_or("Gateway") == "Gateway")
            .then(|| Parent {
                namespace: self.namespace.as_deref().unwrap_or(route_ns).to_owned(),
                name: self.name.clone(),
                section: self.section_name.clone(),
                port: self.port,
            })
    }
}

pub(super) fn gateway_of(o: &GatewayObject) -> Gateway {
    Gateway {
        namespace: o.metadata.namespace.clone(),
        name: o.metadata.name.clone(),
        class: o.spec.gateway_class_name.clone(),
        listeners: o
            .spec
            .listeners
            .iter()
            .map(|l| Listener {
                name: l.name.clone(),
                hostname: l.hostname.as_ref().map(|h| h.to_ascii_lowercase()),
                port: l.port,
            })
            .collect(),
        // `IPAddress` is the default type; `NamedAddress` and other types are ignored.
        addresses: o
            .status
            .addresses
            .iter()
            .filter_map(|a| match a.kind.as_deref().unwrap_or("IPAddress") {
                "IPAddress" => Some(Address {
                    host: false,
                    value: a.value.clone(),
                }),
                "Hostname" => Some(Address {
                    host: true,
                    value: a.value.to_ascii_lowercase(),
                }),
                _ => None,
            })
            .collect(),
    }
}

pub(super) fn route_of(o: &RouteObject) -> Route {
    let ns = o.metadata.namespace.as_str();
    Route {
        namespace: o.metadata.namespace.clone(),
        name: o.metadata.name.clone(),
        hostnames: o
            .spec
            .hostnames
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        parents: o
            .spec
            .parent_refs
            .iter()
            .filter_map(|p| p.gateway(ns))
            .collect(),
        // Only the entries a controller marked `Accepted=True`.
        accepted: o
            .status
            .parents
            .iter()
            .filter(|s| {
                s.conditions
                    .iter()
                    .any(|c| c.kind == "Accepted" && c.status == "True")
            })
            .filter_map(|s| s.parent_ref.gateway(ns))
            .collect(),
    }
}
