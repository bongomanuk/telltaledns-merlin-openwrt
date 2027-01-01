// REQ: OPS-004 — self-update: signature, checksum, up-to-date detection, atomic swap.

use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const TEST_KEY: &str = "RWTneV9LVAQJrjA/SfPCf+XrSUZd+K+8weGanksjMDJn6FQlPL4Gfwwp";
const ASSET: &str = "telltale-x86_64-linux";

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/selfupdate")
        .join(name);
    std::fs::read(p).unwrap()
}

/// Serves `files` (path → body) over plain HTTP; everything else is 404.
async fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
    serve_stalling(files, "").await
}

/// [`serve`], except that a request for `stall` is never answered.
async fn serve_stalling(files: Vec<(&'static str, Vec<u8>)>, stall: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let files = files.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
                if path == stall {
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                    return;
                }
                let (status, body) = files
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map_or(("404 Not Found", Vec::new()), |(_, b)| {
                        ("200 OK", b.clone())
                    });
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    format!("http://{addr}/r")
}

fn release() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("/r/SHA256SUMS", fixture("SHA256SUMS")),
        ("/r/SHA256SUMS.minisig", fixture("SHA256SUMS.minisig")),
        ("/r/telltale-x86_64-linux", fixture("release-binary")),
    ]
}

fn options(base: String, check: bool) -> Options {
    Options {
        channel: Channel::Stable,
        check,
        restart: false,
        to: None,
        base_url: Some(base),
        exe: None,
        route: Route::default(),
    }
}

fn old_binary(dir: &Path) -> PathBuf {
    let exe = dir.join("telltale");
    std::fs::write(&exe, b"#!/bin/sh\necho old\n").unwrap();
    set_executable(&exe).unwrap();
    exe
}

#[test]
fn ops_004_signature_and_checksums() {
    let sums = fixture("SHA256SUMS");
    let sig = fixture("SHA256SUMS.minisig");
    verify_signature(TEST_KEY, &sums, &sig).unwrap();
    // The release key didn't sign the fixtures, and a tampered file fails too.
    assert!(verify_signature(RELEASE_KEY, &sums, &sig).is_err());
    let mut tampered = sums.clone();
    tampered[0] ^= 1;
    assert!(verify_signature(TEST_KEY, &tampered, &sig).is_err());

    let want = sha256_hex(&fixture("release-binary"));
    assert_eq!(expected_sha256(&sums, ASSET).unwrap(), want);
    assert_eq!(
        expected_sha256(format!("{want} *{ASSET}\n").as_bytes(), ASSET).unwrap(),
        want
    );
    assert!(expected_sha256(&sums, "telltale-riscv-linux").is_err());
    assert!(expected_sha256(b"nothex  telltale-x86_64-linux\n", ASSET).is_err());
    assert!(asset_name().is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn ops_004_update_check_and_swap() {
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve(release()).await;

    // --check reports the update and changes nothing.
    let out = update(&options(base.clone(), true), &exe, ASSET, TEST_KEY)
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Available { .. }));
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");

    // The update swaps the binary in and keeps the old one.
    let out = update(&options(base.clone(), false), &exe, ASSET, TEST_KEY)
        .await
        .unwrap();
    let Outcome::Updated { previous } = out else {
        panic!("{out:?}")
    };
    assert_eq!(std::fs::read(&exe).unwrap(), fixture("release-binary"));
    assert_eq!(std::fs::read(previous).unwrap(), b"#!/bin/sh\necho old\n");
    assert!(!dir.path().join(".telltale.new").exists());

    // Now it matches the release.
    let out = update(&options(base, false), &exe, ASSET, TEST_KEY)
        .await
        .unwrap();
    assert_eq!(out, Outcome::UpToDate);
}

/// REQ: OPS-014 (ADR-182) — one deadline for all the downloads of an update: a download that
/// stalls past it fails the update, and the installed binary stays as it was (nothing staged,
/// nothing set aside), so the root update service records `failed` with the old build in place.
#[cfg(unix)]
#[tokio::test]
async fn ops_014_downloads_that_take_too_long_install_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve_stalling(release(), "/r/telltale-x86_64-linux").await;
    let e = update_within(
        &options(base, false),
        &exe,
        ASSET,
        TEST_KEY,
        std::time::Duration::from_secs(2),
    )
    .await
    .unwrap_err()
    .detail;
    assert!(
        e.contains("didn't finish within 2 s") && e.contains("nothing installed"),
        "{e}"
    );
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
    assert!(!dir.path().join(".telltale.new").exists());
    assert!(!dir.path().join("telltale.old").exists());
    assert_eq!(FETCH_DEADLINE.as_secs(), 480);
}

#[cfg(unix)]
#[tokio::test]
async fn ops_004_refuses_bad_signature_or_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());

    // Wrong key: nothing is downloaded or changed.
    let base = serve(release()).await;
    let err = update(&options(base, false), &exe, ASSET, RELEASE_KEY)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("signature"), "{err}");

    // Signed checksums, but the binary was swapped on the server.
    let mut files = release();
    files[2].1 = b"#!/bin/sh\necho evil\n".to_vec();
    let base = serve(files).await;
    let err = update(&options(base, false), &exe, ASSET, TEST_KEY)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("checksum mismatch"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");

    // Missing signature file.
    let mut files = release();
    files.remove(1);
    let base = serve(files).await;
    assert!(
        update(&options(base, false), &exe, ASSET, TEST_KEY)
            .await
            .is_err()
    );
}

// ---- REQ: OPS-014 — pinned installs (`--to`) ----

fn pinned(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pinned")
        .join(name);
    std::fs::read(p).unwrap()
}

fn pinned_key() -> String {
    String::from_utf8(pinned("test.pub"))
        .unwrap()
        .trim()
        .to_owned()
}

/// A release page whose `releases.json` is `index`.
fn pinned_release(index: &str) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("/r/SHA256SUMS", pinned("SHA256SUMS")),
        ("/r/SHA256SUMS.minisig", pinned("SHA256SUMS.minisig")),
        ("/r/telltale-x86_64-linux", pinned("release-binary")),
        ("/r/releases.json", pinned(index)),
        (
            "/r/releases.json.minisig",
            pinned(&format!("{index}.minisig")),
        ),
    ]
}

fn pinned_options(base: String, to: &str) -> Options {
    Options {
        channel: crate::node_update::channel_for(to),
        check: false,
        restart: false,
        to: Some(to.into()),
        base_url: Some(base),
        exe: None,
        route: Route::default(),
    }
}

#[test]
fn ops_014_a_pinned_release_is_downloaded_from_its_own_page() {
    let o = |channel, to: Option<&str>| Options {
        channel,
        check: false,
        restart: false,
        to: to.map(str::to_owned),
        base_url: None,
        exe: None,
        route: Route::default(),
    };
    assert_eq!(
        base_url(&o(Channel::Stable, Some("0.8.0"))),
        format!("{RELEASES}/download/v0.8.0")
    );
    assert_eq!(
        base_url(&o(Channel::Stable, None)),
        format!("{RELEASES}/latest/download")
    );
    assert_eq!(
        base_url(&o(Channel::Edge, Some("0.8.0-edge.393"))),
        format!("{RELEASES}/download/edge")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ops_014_a_pinned_install_takes_only_the_version_its_signed_index_names() {
    let key = pinned_key();
    // The release: installed.
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve(pinned_release("releases.json")).await;
    let out = update(&pinned_options(base.clone(), "9.9.9"), &exe, ASSET, &key)
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Updated { .. }), "{out:?}");
    assert_eq!(std::fs::read(&exe).unwrap(), pinned("release-binary"));

    // Another version under that release's index: nothing is installed.
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let err = update(&pinned_options(base, "9.9.8"), &exe, ASSET, &key)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("names 9.9.9: not trusted"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");

    // An index that lists another SHA-256 than SHA256SUMS: refused.
    let base = serve(pinned_release("releases-mismatch.json")).await;
    let err = update(&pinned_options(base, "9.9.9"), &exe, ASSET, &key)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("disagree"), "{err}");

    // An index signed by another key: refused.
    let base = serve(pinned_release("releases.json")).await;
    let err = update(&pinned_options(base, "9.9.9"), &exe, ASSET, TEST_KEY)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("signature"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
}

#[cfg(unix)]
#[tokio::test]
async fn ops_014_an_edge_build_installs_only_while_it_is_the_newest() {
    let key = pinned_key();
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve(pinned_release("releases-edge.json")).await;
    let out = update(
        &pinned_options(base.clone(), "9.9.9-edge.6"),
        &exe,
        ASSET,
        &key,
    )
    .await
    .unwrap();
    // REQ: OPS-014 (ADR-182) — its own outcome, so the update service can say `unavailable`.
    assert_eq!(
        out,
        Outcome::Unavailable {
            serves: "9.9.9-edge.7".into(),
            commit: "abc1234".into()
        }
    );
    let err = unavailable_text("9.9.9-edge.6", "9.9.9-edge.7", "abc1234");
    assert!(
        err.contains("now serves 9.9.9-edge.7") && err.contains("only the newest edge build"),
        "{err}"
    );
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
    let out = update(&pinned_options(base, "9.9.9-edge.7"), &exe, ASSET, &key)
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Updated { .. }), "{out:?}");
}

/// REQ: OPS-014 (ADR-182) — the signed index must be of the version's own channel: an index of
/// the edge channel that names a release version installs nothing (part of "a request never
/// moves a stable node to edge": the build a stable node takes is a release's).
#[cfg(unix)]
#[tokio::test]
async fn ops_014_a_pinned_install_takes_only_an_index_of_the_versions_channel() {
    let key = pinned_key();
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve(pinned_release("releases-channel.json")).await;
    let err = update(&pinned_options(base, "9.9.9"), &exe, ASSET, &key)
        .await
        .unwrap_err()
        .detail;
    assert!(err.contains("channel"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
}

/// REQ: OPS-004, OPS-014 — the smoke run (`--version`) of a binary that was just written can meet
/// "text file busy" (ETXTBSY): Linux refuses to exec a file some process still has open for
/// writing, and a parallel fork can hold a copy of that descriptor for a moment (it made
/// `ops_004_update_check_and_swap` fail now and then). A binary that is busy only for a moment still
/// runs: the exec is tried again. Here the file is written and kept open, the first try is made, and
/// the file is closed right after it, inside the same closure that starts the program: the second try
/// finds it free, whatever the clock does. On a kernel that runs a file open for writing there is
/// nothing to retry, and the test says so and ends.
#[cfg(unix)]
#[test]
fn ops_004_a_binary_busy_for_a_moment_still_runs() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy");
    let mut open = Some(std::fs::File::create(&path).unwrap());
    open.as_mut()
        .unwrap()
        .write_all(b"#!/bin/sh\nexit 0\n")
        .unwrap();
    set_executable(&path).unwrap();

    let (mut starts, mut first_was_busy) = (0, false);
    let status = run_bounded_via(
        std::process::Command::new(&path).arg("--version"),
        VERSION_WAIT,
        |cmd| {
            starts += 1;
            let started = cmd.spawn();
            if starts == 1 {
                first_was_busy = started.as_ref().err().is_some_and(text_file_busy);
                drop(open.take()); // closed: the next try can run it
            }
            started
        },
    )
    .unwrap();
    assert!(status.success(), "{status}");
    if !first_was_busy {
        eprintln!("skipped (nothing to retry): this kernel runs a file that is open for writing");
        return;
    }
    assert_eq!(starts, 2, "busy once, then it ran");
}

/// REQ: OPS-004, OPS-014 — only "text file busy" is tried again, up to five times in all: busy
/// twice and then it runs; any other error is returned at once, untried again; busy every time is
/// five tries and then the same error, in the same words, as one try would have given.
#[test]
fn ops_004_only_text_file_busy_is_tried_again() {
    use std::io::{Error, ErrorKind};
    assert_eq!((EXEC_TRIES, EXEC_PAUSE), (5, Duration::from_millis(100)));
    let busy = || Error::from_raw_os_error(26);

    let mut calls = 0;
    let ran = retry_text_busy(EXEC_TRIES, Duration::ZERO, || {
        calls += 1;
        if calls <= 2 { Err(busy()) } else { Ok(calls) }
    });
    assert_eq!(ran.unwrap(), 3, "busy twice, then it runs");

    let mut calls = 0;
    let e = retry_text_busy::<()>(EXEC_TRIES, Duration::ZERO, || {
        calls += 1;
        Err(Error::from(ErrorKind::NotFound))
    })
    .unwrap_err();
    assert_eq!(
        (calls, e.kind()),
        (1, ErrorKind::NotFound),
        "another error is not tried again"
    );
    let mut calls = 0;
    let e = retry_text_busy::<()>(EXEC_TRIES, Duration::ZERO, || {
        calls += 1;
        Err(Error::from(ErrorKind::PermissionDenied))
    })
    .unwrap_err();
    assert_eq!((calls, e.kind()), (1, ErrorKind::PermissionDenied));

    let mut calls = 0;
    let e = retry_text_busy::<()>(EXEC_TRIES, Duration::ZERO, || {
        calls += 1;
        Err(busy())
    })
    .unwrap_err();
    assert_eq!(calls, 5, "busy every time: five tries");
    assert_eq!(
        e.to_string(),
        busy().to_string(),
        "and the error is the one a single try gives"
    );

    // The kind alone counts as busy too (not only the raw OS error).
    let mut calls = 0;
    let _ = retry_text_busy::<()>(3, Duration::ZERO, || {
        calls += 1;
        Err(Error::from(ErrorKind::ExecutableFileBusy))
    });
    assert_eq!(calls, 3);
}

/// REQ: OPS-004, NFR-005 — known answers for the checksum a downloaded binary is compared with
/// (FIPS 180 test inputs, so no build's own hash is the reference).
#[test]
fn ops_004_sha256_known_answers() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

// ---- REQ: OPS-004, OPS-014 — through an outbound proxy (ADR-332) ----

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::TcpListener;

use crate::test_proxy::{self, Kind, PASSWORD, TestProxy};

/// The file a proxy was "read from", as messages name it.
const FROM: &str = "/etc/telltale/telltale.toml";

fn through(proxy: &str) -> Route {
    Route {
        proxy: Some((
            telltale_filter::fetch::Proxy::parse(proxy).unwrap(),
            PathBuf::from(FROM),
        )),
        direct_hint: None,
    }
}

/// The address of a [`serve`] base URL.
fn address(base: &str) -> std::net::SocketAddr {
    base.strip_prefix("http://")
        .and_then(|r| r.split('/').next())
        .unwrap()
        .parse()
        .unwrap()
}

/// Answers every request by sending it on to the same path at `to`, and counts them.
async fn redirecting(to: &'static str) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&count);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let head = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {to}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(head.as_bytes()).await;
            });
        }
    });
    (addr, count)
}

/// REQ: OPS-004, OPS-014 (ADR-332) — every download of an update (the checksums, their signature,
/// the signed index and its signature, the binary), redirects included, goes through the proxy,
/// over HTTP `CONNECT` and SOCKS5, with and without credentials. The names exist nowhere but at
/// the proxy.
#[cfg(unix)]
#[tokio::test]
async fn ops_014_every_download_goes_through_the_proxy() {
    for kind in [Kind::Http, Kind::Socks5] {
        for auth in [false, true] {
            let files = address(&serve(pinned_release("releases.json")).await);
            let (moved, _) = redirecting("http://assets.test").await;
            let proxy = TestProxy::start(
                kind,
                auth,
                vec![
                    ("releases.test:80".into(), moved),
                    ("assets.test:80".into(), files),
                ],
            )
            .await;
            let dir = tempfile::tempdir().unwrap();
            let exe = old_binary(dir.path());
            let mut o = pinned_options("http://releases.test/r".into(), "9.9.9");
            o.route = through(&proxy.url());
            let out = update(&o, &exe, ASSET, &pinned_key()).await;
            assert!(
                matches!(out, Ok(Outcome::Updated { .. })),
                "{kind:?} {auth}: {out:?}"
            );
            assert_eq!(std::fs::read(&exe).unwrap(), pinned("release-binary"));
            let hop = ["releases.test:80", "assets.test:80"];
            assert_eq!(proxy.targets(), hop.repeat(5), "{kind:?} {auth}");
        }
    }
}

/// REQ: OPS-004 (ADR-332, ADR-240) — a proxy is never bypassed: with a proxy that is down, an
/// update fails although the release is reachable directly, and nothing reaches it.
#[cfg(unix)]
#[tokio::test]
async fn ops_004_a_dead_proxy_fails_although_the_release_is_reachable() {
    let (server, hits) = redirecting("http://unused.test").await;
    let dead = test_proxy::dead_address();
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let mut o = options(format!("http://{server}/r"), false);
    o.route = through(&format!("http://{dead}"));
    let e = update(&o, &exe, ASSET, TEST_KEY).await.unwrap_err();
    assert!(
        e.detail.contains(&format!("proxy {dead}: connect {dead}:"))
            && e.detail.ends_with(&format!("(proxy from {FROM})")),
        "{e:?}"
    );
    assert_eq!(
        e.recorded,
        format!("http://{server}/r/SHA256SUMS: could not connect to the proxy set in {FROM}")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing went directly");
}

/// REQ: OPS-004 (ADR-332) — the checks are the same through a proxy: checksums or a binary changed
/// on the way are refused.
#[cfg(unix)]
#[tokio::test]
async fn ops_004_tampered_downloads_through_the_proxy_are_refused() {
    let mut swapped = release();
    swapped[2].1 = b"#!/bin/sh\necho evil\n".to_vec();
    let mut edited = release();
    edited[0].1.push(b'\n');
    for (files, why) in [(swapped, "checksum mismatch"), (edited, "signature")] {
        let server = address(&serve(files).await);
        let proxy =
            TestProxy::start(Kind::Http, false, vec![("releases.test:80".into(), server)]).await;
        let dir = tempfile::tempdir().unwrap();
        let exe = old_binary(dir.path());
        let mut o = options("http://releases.test/r".into(), false);
        o.route = through(&proxy.url());
        let e = update(&o, &exe, ASSET, TEST_KEY).await.unwrap_err();
        assert!(e.detail.contains(why), "{e:?}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
    }
}

/// REQ: OPS-004 (ADR-332) — TLS is end to end: a proxy that answers with a certificate of its own
/// is refused, and nothing is downloaded from it.
#[tokio::test]
async fn ops_004_a_proxy_that_replaces_the_certificate_is_refused() {
    let (acceptor, _) = test_proxy::tls_acceptor("releases.test");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let impostor = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let _ = acceptor.accept(s).await;
        }
    });
    let proxy = TestProxy::start(
        Kind::Http,
        false,
        vec![("releases.test:443".into(), impostor)],
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let mut o = options("https://releases.test/r".into(), false);
    o.route = through(&proxy.url());
    let e = update(&o, &exe, ASSET, TEST_KEY).await.unwrap_err();
    assert!(e.detail.contains("TLS with releases.test"), "{e:?}");
    assert!(
        e.recorded.contains(&format!(
            "TLS through the proxy set in {FROM} failed (a proxy that intercepts TLS"
        )),
        "{e:?}"
    );
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
}

/// A proxy that answers `CONNECT` with words of its own.
async fn hostile(line: fn(&str) -> String) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let Ok(b) = s.read_u8().await else { break };
                head.push(b);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let sent = head
                .lines()
                .find_map(|l| l.strip_prefix("Proxy-Authorization: Basic "))
                .unwrap_or_default();
            let _ = s.write_all(line(sent).as_bytes()).await;
        }
    });
    addr
}

/// The root update service's host, with the downloads of `base` sent along `route`.
struct Downloads {
    runtime: tokio::runtime::Runtime,
    base: String,
    route: Route,
    exe: PathBuf,
}

impl crate::node_update::Host for Downloads {
    fn install(&mut self, to: &str) -> Result<Outcome, Failed> {
        let mut o = pinned_options(self.base.clone(), to);
        o.route = self.route.clone();
        self.runtime
            .block_on(update(&o, &self.exe, ASSET, &pinned_key()))
    }
    fn restart(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn healthy(&mut self) -> Result<String, String> {
        Ok(String::new())
    }
    fn restore(&mut self, _: &Path) -> Result<(), String> {
        Ok(())
    }
}

/// One run of the update service whose downloads go through `proxy`: the text of `result.json`,
/// and the journal.
fn service_run(runtime: tokio::runtime::Runtime, route: Route, base: &str) -> (String, String) {
    let data = tempfile::tempdir().unwrap();
    let request = data.path().join("update/request.json");
    std::fs::create_dir_all(request.parent().unwrap()).unwrap();
    let now = 1_795_000_000_000_u64;
    std::fs::write(
        &request,
        format!(r#"{{"id":"1a-2b","to":"9.9.9","by":"t","requestedMs":{now}}}"#),
    )
    .unwrap();
    let result = data.path().join("service/result.json");
    let exe = old_binary(data.path());
    let mut host = Downloads {
        runtime,
        base: base.to_owned(),
        route,
        exe,
    };
    let log = crate::test_log::capture();
    let served =
        crate::node_update::serve_request(&request, &result, "0.7.0", now, true, &mut host);
    assert_eq!(
        served,
        crate::node_update::Served::Done {
            state: "failed".into()
        }
    );
    (std::fs::read_to_string(&result).unwrap(), log.text())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// What a proxy in the case below does.
#[derive(Debug, Clone, Copy)]
enum Broken {
    /// Nothing listens at the address.
    Down,
    /// Nothing listens, and the proxy is named `localhost`.
    Named,
    /// The proxy's name doesn't resolve.
    NoSuchName,
    /// `407`, and a SOCKS5 refusal: the password is not the proxy's.
    Refuses(Kind),
    /// The answer to `CONNECT` has words where its status belongs.
    HostileStatus,
    /// The answer to `CONNECT` isn't HTTP.
    Junk,
}

/// The `[outbound] proxy` value for `case` and the proxy's `host:port`, its server started on
/// `rt`.
fn broken(case: Broken, rt: &tokio::runtime::Runtime) -> (String, String) {
    let http = |at: String| (format!("http://u:{PASSWORD}@{at}"), at);
    match case {
        Broken::Down => http(test_proxy::dead_address().to_string()),
        Broken::Named => http(format!("localhost:{}", test_proxy::dead_address().port())),
        Broken::NoSuchName => http("no-such-proxy.invalid:3128".to_owned()),
        Broken::Refuses(kind) => {
            let at = rt
                .block_on(TestProxy::start(kind, true, Vec::new()))
                .addr
                .to_string();
            let scheme = if kind == Kind::Http { "http" } else { "socks5" };
            (format!("{scheme}://u:{PASSWORD}@{at}"), at)
        }
        Broken::HostileStatus => http(
            rt.block_on(hostile(|sent| format!("HTTP/1.1 {sent} go away\r\n\r\n")))
                .to_string(),
        ),
        Broken::Junk => http(
            rt.block_on(hostile(|sent| {
                format!("Proxy-Authorization: Basic {sent} go away\r\n\r\n")
            }))
            .to_string(),
        ),
    }
}

/// REQ: OPS-004, OPS-014 (ADR-332) — `result.json` (anyone on the host reads it, the API serves it)
/// gets a fixed sentence: never the proxy's name, address or port, its credentials, or a word it
/// sent. The journal names the proxy's host and port, and no credential either.
#[cfg(unix)]
#[test]
fn ops_014_the_result_file_says_nothing_of_the_proxy() {
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("u:{PASSWORD}"));
    let unreachable = "could not connect to the proxy set in";
    for (case, said) in [
        (Broken::Down, unreachable),
        (Broken::Named, unreachable),
        (Broken::NoSuchName, unreachable),
        (
            Broken::Refuses(Kind::Http),
            "refused the tunnel (407): check its user and password",
        ),
        (Broken::Refuses(Kind::Socks5), "refused the sign-in"),
        (Broken::HostileStatus, "gave an unexpected answer"),
        (Broken::Junk, "gave an unexpected answer"),
    ] {
        let rt = runtime();
        let (url, at) = broken(case, &rt);
        let (result, journal) = service_run(rt, through(&url), "http://releases.test/r");
        assert!(
            result.contains(said) && result.contains(FROM),
            "{case:?}: {result}"
        );
        let (host, port) = at.rsplit_once(':').unwrap();
        for hidden in [PASSWORD, &basic, host, &format!(":{port}"), "go away"] {
            assert!(!result.contains(hidden), "{case:?}: {hidden}: {result}");
        }
        for hidden in [PASSWORD, &basic, "go away"] {
            assert!(!journal.contains(hidden), "{case:?}: {hidden}: {journal}");
        }
        assert!(
            journal.contains(&format!("proxy {at}:")),
            "{case:?}: the journal names the proxy: {journal}"
        );
    }
}

/// REQ: OPS-014 (ADR-332) — the update service that connects directly and can't says where it
/// looked for a proxy; a run by hand, which has no such hint, doesn't.
#[tokio::test]
async fn ops_014_a_direct_failure_of_the_service_says_where_it_looked_for_a_proxy() {
    let dead = test_proxy::dead_address();
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let mut o = options(format!("http://{dead}/r"), false);
    o.route.direct_hint = Some(". The update service uses only the file".into());
    let e = update(&o, &exe, ASSET, TEST_KEY).await.unwrap_err();
    assert!(
        e.detail
            .ends_with(". The update service uses only the file")
            && e.detail == e.recorded,
        "{e:?}"
    );
    o.route.direct_hint = None;
    let e = update(&o, &exe, ASSET, TEST_KEY).await.unwrap_err();
    assert!(!e.detail.contains("update service"), "{e:?}");
}
