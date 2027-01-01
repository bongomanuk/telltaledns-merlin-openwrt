// REQ: OPS-004, OPS-014 (ADR-332) — where `self-update` takes its proxy from, and what it refuses.

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::*;

const PROXY: &str = "[outbound]\nproxy = \"http://u:tt-S3CRET@10.0.0.2:3128\"\n";

/// A folder that stands in for `/`, holding `etc/telltale/telltale.toml`.
struct Root {
    dir: tempfile::TempDir,
    uid: u32,
}

impl Root {
    fn new(text: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        std::fs::create_dir_all(dir.path().join("etc/telltale")).unwrap();
        for folder in ["", "etc", "etc/telltale"] {
            mode(&dir.path().join(folder), 0o755);
        }
        let root = Self { dir, uid };
        std::fs::write(root.file(), text).unwrap();
        mode(&root.file(), 0o640);
        root
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("etc/telltale/telltale.toml")
    }

    fn owner(&self) -> Owner<'_> {
        Owner {
            uid: self.uid,
            top: self.dir.path(),
        }
    }

    /// The root update service's read of the default file.
    fn service(&self) -> Result<Found, String> {
        read(None, &self.file(), Who::Service, Some(self.owner()))
    }

    /// `sudo telltale self-update`'s read.
    fn sudo(&self) -> Result<Found, String> {
        read(None, &self.file(), Who::Hand, Some(self.owner()))
    }

    /// A run by hand without root.
    fn hand(&self) -> Result<Found, String> {
        read(None, &self.file(), Who::Hand, None)
    }
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn proxy_of_found(found: &Found) -> Option<String> {
    found
        .route
        .proxy
        .as_ref()
        .map(|(p, file)| format!("{p:?} from {}", file.display()))
}

/// Whether this test can't see permissions refused (it runs as root).
fn as_root() -> bool {
    is_root()
}

#[test]
fn ops_014_the_service_and_a_run_by_hand_take_the_files_proxy() {
    let root = Root::new(PROXY);
    let said = format!("http://***@10.0.0.2:3128 from {}", root.file().display());
    for found in [root.service(), root.sudo(), root.hand()] {
        let found = found.unwrap();
        assert_eq!(proxy_of_found(&found), Some(said.clone()));
        assert_eq!(found.text, PROXY);
        assert!(found.note.is_none() && found.route.direct_hint.is_none());
        assert!(!format!("{found:?}").contains("tt-S3CRET@"), "Debug");
    }
    // `TELLTALE_CONFIG` names another file: that one is read.
    let other = root.dir.path().join("etc/telltale/other.toml");
    std::fs::write(&other, "[outbound]\nproxy = \"socks5://10.0.0.3:1080\"\n").unwrap();
    mode(&other, 0o600);
    let found = read(Some(other), &root.file(), Who::Service, Some(root.owner())).unwrap();
    assert!(
        proxy_of_found(&found)
            .unwrap()
            .starts_with("socks5://10.0.0.3:1080 from"),
        "{found:?}"
    );
}

/// REQ: OPS-014 (ADR-332) — only the `proxy` key is read: another section, or a key of a newer
/// version, never stands in the way of the upgrade that understands it.
#[test]
fn ops_014_only_the_proxy_key_is_read() {
    for text in [
        "[from_a_newer_version]\nx = 1\n[cache]\nmax_ttl = \"not a number\"\n",
        "[outbound]\nfrom_a_newer_version = true\nnode_only = 7\n",
    ] {
        let found = Root::new(text).service().unwrap();
        assert!(found.route.proxy.is_none(), "{text}");
    }
    let found = Root::new(&format!("{PROXY}from_a_newer_version = true\n[x]\ny = 1\n"))
        .service()
        .unwrap();
    assert!(found.route.proxy.is_some());
}

#[test]
fn ops_014_without_a_proxy_nothing_about_the_files_owner_is_asked() {
    let root = Root::new("[outbound]\nnode_only = true\n");
    mode(&root.file(), 0o666);
    mode(&root.dir.path().join("etc"), 0o777);
    let found = root.service().unwrap();
    assert!(found.route.proxy.is_none());
    let hint = found.route.direct_hint.unwrap();
    assert!(
        hint.contains("uses only [outbound] proxy from")
            && hint.contains(&root.file().display().to_string())
            && hint.contains("saved in the web UI or sent by the primary is not used"),
        "{hint}"
    );
    // By hand there is no such hint.
    assert!(root.sudo().unwrap().route.direct_hint.is_none());
}

/// REQ: OPS-014 (ADR-332) — as root, a proxy is taken only from a file, and folders above it, that
/// root alone can write: `0640 root:telltale` is, `0660` and the node's own are not. Without root
/// nothing is checked.
#[test]
fn ops_014_root_takes_a_proxy_only_from_what_it_alone_can_write() {
    let refused = |root: &Root, path: &Path, what: &str| {
        for (found, by_hand) in [(root.service(), false), (root.sudo(), true)] {
            let e = found.unwrap_err();
            assert!(
                e.starts_with(&format!(
                    "proxy not used and nothing fetched: {} {what}",
                    path.display()
                )),
                "{e}"
            );
            assert!(!e.contains("tt-S3CRET") && !e.contains("10.0.0.2"), "{e}");
            assert_eq!(e.contains("TELLTALE_CONFIG=/dev/null"), by_hand, "{e}");
        }
        assert!(root.hand().unwrap().route.proxy.is_some(), "not as root");
    };
    let root = Root::new(PROXY);
    mode(&root.file(), 0o660);
    refused(&root, &root.file(), "can be written by its group or others");
    let e = root.service().unwrap_err();
    assert!(
        e.contains(&format!(
            "sudo chown root:telltale {f} && sudo chmod 0640 {f}",
            f = root.file().display()
        )),
        "{e}"
    );

    let root = Root::new(PROXY);
    let folder = root.dir.path().join("etc/telltale");
    mode(&folder, 0o770);
    refused(&root, &folder, "can be written by its group or others");
    let e = root.service().unwrap_err();
    assert!(
        e.contains(&format!("sudo chmod go-w {}", folder.display())),
        "{e}"
    );

    // The top of the walk (`/`) counts too.
    let root = Root::new(PROXY);
    mode(root.dir.path(), 0o757);
    refused(
        &root,
        root.dir.path(),
        "can be written by its group or others",
    );

    // The node's file: its owner isn't the one asked for.
    let root = Root::new(PROXY);
    let owner = Owner {
        uid: root.uid + 1,
        top: root.dir.path(),
    };
    let e = read(None, &root.file(), Who::Service, Some(owner)).unwrap_err();
    assert!(e.contains(&format!("belongs to uid {}", root.uid)), "{e}");
}

/// REQ: OPS-014 (ADR-332) — as root, no proxy is taken through a link, whether it is the file or a
/// folder above it; without a proxy a linked file or folder is read as any other. The advice is to
/// name the real path: a change of owner or mode wouldn't help.
#[test]
fn ops_014_root_takes_no_proxy_through_a_link() {
    let named_for_real = |e: &str| {
        assert!(
            e.contains("by its full, real path") && !e.contains("chown") && !e.contains("chmod"),
            "{e}"
        );
    };
    for text in [PROXY, ""] {
        let root = Root::new(text);
        let real = root.dir.path().join("etc/telltale/real.toml");
        std::fs::rename(root.file(), &real).unwrap();
        symlink(&real, root.file()).unwrap();
        for found in [root.service(), root.sudo()] {
            match found {
                Err(e) => {
                    assert!(
                        !text.is_empty()
                            && e.starts_with(&format!(
                                "proxy not used and nothing fetched: {} is a link.",
                                root.file().display()
                            )),
                        "{e}"
                    );
                    named_for_real(&e);
                }
                Ok(found) => {
                    assert!(text.is_empty() && found.route.proxy.is_none(), "{found:?}");
                }
            }
        }
        assert_eq!(root.hand().unwrap().route.proxy.is_some(), !text.is_empty());
    }
    // What a link leads to is still only read if it is a small regular file.
    let root = Root::new("");
    let pipe = root.dir.path().join("etc/telltale/pipe");
    rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, rustix::fs::Mode::RUSR).unwrap();
    std::fs::remove_file(root.file()).unwrap();
    symlink(&pipe, root.file()).unwrap();
    for found in [root.service(), root.sudo()] {
        let e = found.unwrap_err();
        assert!(e.contains("it isn't a regular file"), "{e}");
    }

    for text in [PROXY, ""] {
        let root = Root::new(text);
        let folder = root.dir.path().join("etc/telltale");
        let moved = root.dir.path().join("etc/elsewhere");
        std::fs::rename(&folder, &moved).unwrap();
        symlink(&moved, &folder).unwrap();
        match root.service() {
            Err(e) => {
                assert!(
                    !text.is_empty() && e.contains(&format!("{} is a link", folder.display())),
                    "{e}"
                );
                named_for_real(&e);
            }
            Ok(found) => assert!(text.is_empty() && found.route.proxy.is_none()),
        }
    }

    let root = Root::new(PROXY);
    let around = root
        .dir
        .path()
        .join("etc/telltale/../telltale/telltale.toml");
    let e = read(Some(around), &root.file(), Who::Service, Some(root.owner())).unwrap_err();
    assert!(e.contains("goes back up with `..`"), "{e}");
    named_for_real(&e);
    let relative = PathBuf::from("Cargo.toml");
    let found = read(
        Some(relative),
        &root.file(),
        Who::Service,
        Some(root.owner()),
    )
    .unwrap();
    assert!(found.route.proxy.is_none(), "no proxy: nothing to refuse");
}

/// REQ: OPS-014 (ADR-332) — only a regular file of a bounded size is read, whether or not it sets a
/// proxy, so nothing can make a root run wait or fill memory.
#[test]
fn ops_014_only_a_small_regular_file_is_read() {
    let why = |root: &Root| {
        let all = [root.service(), root.sudo(), root.hand()];
        let said: Vec<String> = all.into_iter().map(|r| r.unwrap_err()).collect();
        assert!(
            said.iter().all(|e| e.starts_with("nothing fetched:")),
            "{said:?}"
        );
        said[0].clone()
    };
    let root = Root::new("");
    std::fs::remove_file(root.file()).unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, root.file(), rustix::fs::Mode::RUSR).unwrap();
    assert!(why(&root).ends_with("it isn't a regular file"));
    std::fs::remove_file(root.file()).unwrap();
    std::fs::create_dir(root.file()).unwrap();
    assert!(why(&root).ends_with("it isn't a regular file"));
    // A character device that never ends, by hand (as root the walk refuses its folder first).
    let e = read(Some("/dev/zero".into()), &root.file(), Who::Hand, None).unwrap_err();
    assert!(e.contains("it isn't a regular file"), "{e}");

    let root = Root::new(&"#".repeat(1024 * 1024));
    assert!(root.service().is_ok(), "1 MiB is read");
    let root = Root::new(&"#".repeat(1024 * 1024 + 1));
    assert!(why(&root).ends_with("it is larger than 1 MiB"));
}

/// REQ: OPS-004 (ADR-332) — a missing default file means a direct connection; a file named with
/// `TELLTALE_CONFIG` that isn't there is refused; `/dev/null` is the way past a broken file.
#[test]
fn ops_004_a_missing_file_and_the_way_past_a_broken_one() {
    let root = Root::new("[outbound\n");
    let gone = root.dir.path().join("etc/telltale/gone.toml");
    for (who, owner) in [
        (Who::Service, Some(root.owner())),
        (Who::Hand, Some(root.owner())),
        (Who::Hand, None),
    ] {
        let found = read(None, &gone, who, owner).unwrap();
        assert!(found.route.proxy.is_none() && found.text.is_empty());
        let e = read(Some(gone.clone()), &root.file(), who, owner).unwrap_err();
        assert!(
            e.contains("TELLTALE_CONFIG names") && e.contains("isn't there"),
            "{e}"
        );
        let found = read(Some("/dev/null".into()), &root.file(), who, owner).unwrap();
        assert!(found.route.proxy.is_none() && found.text.is_empty());
    }
    let e = root.sudo().unwrap_err();
    assert!(
        e.ends_with(
            "To upgrade without the proxy: sudo TELLTALE_CONFIG=/dev/null telltale self-update"
        ),
        "{e}"
    );
    assert!(!root.service().unwrap_err().contains("/dev/null"));
}

/// REQ: OPS-004 (ADR-332) — a file that can't be read: a run by hand without root says so and
/// connects directly; the update service fetches nothing.
#[test]
fn ops_004_an_unreadable_file() {
    if as_root() {
        eprintln!("skipped: root reads every file");
        return;
    }
    for locked in ["etc/telltale/telltale.toml", "etc/telltale"] {
        let root = Root::new(PROXY);
        let path = root.dir.path().join(locked);
        mode(&path, 0o000);
        let found = root.hand().unwrap();
        let note = found.note.unwrap();
        assert!(
            found.route.proxy.is_none()
                && note.contains("can't read")
                && note.contains("connecting directly; run with sudo"),
            "{locked}: {note}"
        );
        let e = root.service().unwrap_err();
        assert!(e.contains("permission denied"), "{e}");
        mode(&path, 0o755);
    }
}

/// REQ: OPS-004 (ADR-332) — every refusal is a sentence of our own: nothing a parser says about
/// the file (it quotes the line or the value), and no part of a proxy URL.
#[test]
fn ops_004_a_broken_file_is_refused_without_quoting_it() {
    const URL: &str = "http://u:tt-S3CRET@10.0.0.2:3128";
    for (text, said) in [
        (
            format!("# one\n[outbound]\nproxy = \"{URL}\n"),
            "not valid TOML at line 3",
        ),
        (
            format!("outbound = \"{URL}\"\n"),
            "is not valid; run `telltale config check`",
        ),
        (
            format!("[outbound]\nproxy = [\"{URL}\"]\n"),
            "is not valid; run `telltale config check`",
        ),
        (
            "[outbound]\nproxy = 987654321\n".to_owned(),
            "is not valid; run `telltale config check`",
        ),
        (
            "[outbound]\nproxy = \"ftp://u:tt-S3CRET@10.0.0.2:3128\"\n".to_owned(),
            "isn't a proxy URL",
        ),
        ("[outbound]\nproxy = \"\"\n".to_owned(), "isn't a proxy URL"),
        (
            format!("x = {}1{}\n", "[".repeat(500), "]".repeat(500)),
            "nests more deeply",
        ),
    ] {
        let root = Root::new(&text);
        for found in [root.service(), root.sudo(), root.hand()] {
            let e = found.unwrap_err();
            assert!(
                e.starts_with("nothing fetched:") && e.contains(said),
                "{said}: {e}"
            );
            for hidden in ["tt-S3CRET", "10.0.0.2", "987654321", "ftp"] {
                assert!(!e.contains(hidden), "{hidden}: {e}");
            }
        }
    }
    let root = Root::new("");
    std::fs::write(root.file(), b"\xff\xfe").unwrap();
    assert!(root.service().unwrap_err().ends_with("it isn't UTF-8 text"));
}
