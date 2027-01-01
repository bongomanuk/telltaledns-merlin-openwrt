//! REQ: OPS-004, OPS-014 (ADR-332) — the real binary takes `self-update`'s proxy from the
//! configuration file and from nowhere else: not `TELLTALE_OUTBOUND_PROXY`, not `HTTPS_PROXY` or
//! `ALL_PROXY`. No network is used: the proxy of the file hangs up on every connection.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt as _;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A listener that counts connections and closes each one after reading from it.
fn listener() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = s.read(&mut [0u8; 1024]);
        }
    });
    (addr, count)
}

#[test]
fn ops_004_self_update_takes_its_proxy_from_the_file_only() {
    let dir = tempfile::tempdir().unwrap();
    // As root the file would have to be in folders only root can write, which this isn't.
    if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
        eprintln!("skipped: run as root");
        return;
    }
    let (from_file, file_hits) = listener();
    let (from_env, env_hits) = listener();
    let config = dir.path().join("telltale.toml");
    std::fs::write(
        &config,
        format!("[outbound]\nproxy = \"http://{from_file}\"\n"),
    )
    .unwrap();
    let other = format!("http://{from_env}");
    let out = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args(["self-update", "--check"])
        .env_clear()
        .env("TELLTALE_CONFIG", &config)
        .env("TELLTALE_OUTBOUND_PROXY", &other)
        .env("HTTPS_PROXY", &other)
        .env("https_proxy", &other)
        .env("ALL_PROXY", &other)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    if said.contains("running in a container") {
        eprintln!("skipped: in a container");
        return;
    }
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains(&format!("proxy {from_file}: "))
            && said.contains(&format!("(proxy from {})", config.display())),
        "{said}"
    );
    assert!(file_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(env_hits.load(Ordering::SeqCst), 0, "{said}");
}
