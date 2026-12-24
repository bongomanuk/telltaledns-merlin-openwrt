//! REQ: API-018, NFR-004 (ADR-324) — arbitrary text through the reader of a CSV of devices: it must
//! never panic, keep to its bounds, and give an address the same spelling a second time.
#![no_main]

use libfuzzer_sys::fuzz_target;
use telltale_config::devices_csv::{
    MAX_ADDRESSES, MAX_DEVICES, Rules, key_text, normalized, parse,
};
use telltale_config::MatchKey;

fuzz_target!(|data: &[u8]| {
    let mut text = String::from_utf8_lossy(data).into_owned();
    // Half of the inputs get a header, so the rows are reached without the fuzzer having to find one.
    if data.first().is_some_and(|b| b % 2 == 0) {
        text.insert_str(0, "name,ip,mac,match,group,kind\n");
    }
    let rules = Rules {
        hidden: &|c| c == '\u{202e}',
        is_group: &|g| g == "kids",
    };
    let Ok(out) = parse(&text, &rules) else {
        return;
    };
    assert!(out.devices.len() <= MAX_DEVICES);
    for d in &out.devices {
        assert!(d.keys.len() <= MAX_ADDRESSES);
        if d.errors.is_empty() {
            assert!(!d.keys.is_empty());
        }
        for key in &d.keys {
            let again = MatchKey::parse(&key_text(key)).expect("a stored address reads back");
            assert_eq!(normalized(again), *key);
        }
    }
});
