//! REQ: API-002, OBS-010, OPS-011 (T59.3, ADR-292) — holds `telltale_config::sink_fields::SINK_FIELDS`
//! 1:1 to `SinkConfig`'s generated JSON Schema so every field added later is classified in one place.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;
use telltale_config::SinkConfig;
use telltale_config::sink_fields::{
    Placement, SINK_FIELDS, Support, count_placed, credential_file_names, names_placed,
};

fn schema_properties() -> Vec<String> {
    let schema = serde_json::to_value(telltale_config::json_schema()).unwrap();
    let defs = schema
        .get("$defs")
        .or_else(|| schema.get("definitions"))
        .expect("the schema has definitions");
    let mut props: Vec<String> = defs["SinkConfig"]["properties"]
        .as_object()
        .expect("SinkConfig has properties")
        .keys()
        .cloned()
        .collect();
    props.sort();
    props
}

fn declared() -> Vec<String> {
    let mut names: Vec<String> = SINK_FIELDS.iter().map(|f| f.name.to_owned()).collect();
    names.sort();
    names
}

#[test]
fn api_002_every_field_of_a_telemetry_sink_is_classified() {
    let in_type = schema_properties();
    let in_list = declared();
    let unclassified: Vec<&String> = in_type.iter().filter(|p| !in_list.contains(p)).collect();
    let stale: Vec<&String> = in_list.iter().filter(|n| !in_type.contains(n)).collect();
    assert!(
        unclassified.is_empty() && stale.is_empty(),
        "SINK_FIELDS must match SinkConfig JSON Schema 1:1; unclassified={unclassified:?}, stale={stale:?}"
    );
    let mut once = in_list.clone();
    once.dedup();
    assert_eq!(once, in_list, "a field is listed twice");
}

#[test]
fn api_002_sink_placements_partition_the_fields() {
    let names = |p: Placement| -> Vec<&str> {
        SINK_FIELDS
            .iter()
            .filter(|f| f.placement == p)
            .map(|f| f.name)
            .collect()
    };
    let (tuning, carriers, routing) = (
        names(Placement::Tuning),
        names(Placement::Carrier),
        names(Placement::Routing),
    );
    assert_eq!(
        tuning.len() + carriers.len() + routing.len(),
        SINK_FIELDS.len()
    );
    assert_eq!(carriers, ["tls_key_pem", "url", "token", "headers"]);
    assert_eq!(count_placed(Placement::Tuning), tuning.len());
    assert_eq!(count_placed(Placement::Carrier), carriers.len());
    assert_eq!(count_placed(Placement::Routing), routing.len());
    let built: [&str; 4] = names_placed(Placement::Carrier);
    assert_eq!(built.as_slice(), carriers.as_slice());
}

#[test]
fn obs_010_sink_credential_files_and_host_paths_are_detected() {
    let files: Vec<&str> = credential_file_names().collect();
    assert_eq!(
        files,
        [
            "tls_cert_file",
            "tls_key_file",
            "token_file",
            "headers_file"
        ]
    );

    let file_sink: SinkConfig = serde_json::from_value(json!({
        "name": "f", "type": "file", "path": "/var/log/tt.jsonl"
    }))
    .unwrap();
    assert_eq!(file_sink.host_path_field(), Some("type"));

    let unix_sink: SinkConfig = serde_json::from_value(json!({
        "name": "u", "type": "syslog", "address": "UNIX:///dev/log"
    }))
    .unwrap();
    assert_eq!(unix_sink.host_path_field(), Some("address"));

    let ca_sink: SinkConfig = serde_json::from_value(json!({
        "name": "c", "type": "webhook", "url": "https://siem.test/v1", "tls_ca": "/etc/ca.pem"
    }))
    .unwrap();
    assert_eq!(ca_sink.host_path_field(), Some("tls_ca"));

    let net_sink: SinkConfig = serde_json::from_value(json!({
        "name": "w", "type": "webhook", "url": "https://siem.test/v1", "token": "s", "tls_ca_pem": "PEM"
    }))
    .unwrap();
    assert_eq!(net_sink.host_path_field(), None);

    for f in SINK_FIELDS {
        if f.file.is_some() {
            assert!(matches!(f.support, Support::Scan | Support::Secret));
        }
        if matches!(f.name, "token" | "headers" | "tls_key_pem") {
            assert_eq!(f.support, Support::Secret);
        }
    }
}
