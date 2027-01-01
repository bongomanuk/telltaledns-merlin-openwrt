//! REQ: OPS-004, OPS-014 (ADR-332) — where `telltale self-update`, by hand and as the root update
//! service, takes its proxy from: `[outbound] proxy` of the node's configuration file
//! (`TELLTALE_CONFIG`, else /etc/telltale/telltale.toml), and nothing else: not the environment,
//! not the request file, not `state.db` or what a cluster primary sent.
//!
//! The file is read from one handle, only if it is a regular file of at most [`MAX_CONFIG`]
//! bytes. As root, a proxy is used only from a file that root alone can write, in folders that
//! root alone can write, with no link on the way: the walk goes down from `/`, one handle at a
//! time, and what is checked is what is read. A link is followed to see whether there is a proxy,
//! so a linked file without one reads as any other.
//!
//! Only the `proxy` key is read, so that another section, or a key of a newer version, never
//! stands in the way of the upgrade that understands it. Nothing a parser says about the file is
//! printed: its messages quote the line or the value, which may hold a password.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use telltale_filter::fetch::Proxy;

use crate::selfupdate::Route;

/// The most of a configuration file that is read.
const MAX_CONFIG: u64 = 1024 * 1024;

/// Who is updating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who {
    /// The root update service.
    Service,
    /// A person who typed the command.
    Hand,
}

/// Who must own what a proxy is read from, when the run is root's: `uid` 0 and everything up to
/// `top` `/` outside tests.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Owner<'a> {
    pub(crate) uid: u32,
    pub(crate) top: &'a Path,
}

/// What was read.
pub(crate) struct Found {
    pub(crate) route: Route,
    /// The file that was looked at.
    pub(crate) file: PathBuf,
    /// Its text (empty when there is none), so that the other settings the command takes from it
    /// come from the same read.
    pub(crate) text: String,
    /// A line for the person running the command.
    pub(crate) note: Option<String>,
}

// Not the file's text: it holds passwords.
impl std::fmt::Debug for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Found")
            .field("route", &self.route)
            .field("file", &self.file)
            .field("note", &self.note)
            .finish_non_exhaustive()
    }
}

/// Why the file wasn't read.
#[derive(Debug)]
enum Unread {
    Missing,
    Denied,
    /// Not a file to read; fixed words that finish "it ...".
    Unusable(String),
}

/// What is wrong with the way to the file, or with who can write it or a folder above it.
#[derive(Debug)]
struct Violation {
    path: PathBuf,
    what: String,
    wrong: Wrong,
}

/// What a [`Violation`] is about, which decides what is advised.
#[derive(Debug, Clone, Copy)]
enum Wrong {
    /// How the file is named: a link, `..`, or not from `/`. No change of owner or mode helps.
    Name,
    /// The owner or mode of the file.
    File,
    /// The owner or mode of a folder above it.
    Folder,
}

/// [`read`] as this process runs: `TELLTALE_CONFIG`, else `default`, with the ownership rule
/// when the process is root's.
pub(crate) fn from_process(who: Who, default: &Path) -> Result<Found, String> {
    let named = std::env::var_os("TELLTALE_CONFIG").map(PathBuf::from);
    let owner = is_root().then_some(Owner {
        uid: 0,
        top: Path::new("/"),
    });
    read(named, default, who, owner)
}

#[cfg(unix)]
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

/// The proxy of the file `named` (`TELLTALE_CONFIG`), else of `default`. `Err` is why nothing may
/// be fetched: a proxy is set, or may be set, and can't be used (ADR-240: a proxy is never
/// silently bypassed).
pub(crate) fn read(
    named: Option<PathBuf>,
    default: &Path,
    who: Who,
    owner: Option<Owner<'_>>,
) -> Result<Found, String> {
    let explicit = named.is_some();
    let file = named.unwrap_or_else(|| default.to_path_buf());
    // The way past a broken file, by hand: `TELLTALE_CONFIG=/dev/null`. Not opened at all.
    let null = file == Path::new("/dev/null");
    // What follows a refusal, for a person: an update is what one runs when the configuration is
    // broken.
    let way_out = match who {
        Who::Hand => {
            ". To upgrade without the proxy: sudo TELLTALE_CONFIG=/dev/null telltale self-update"
        }
        Who::Service => "",
    };
    let refuse = |why: String| Err(format!("{why}{way_out}"));
    let unreadable = |why: &str| {
        Err(format!(
            "nothing fetched: can't read [outbound] from {}: {why}{way_out}",
            file.display()
        ))
    };
    let found = |route: Route, text: String, note: Option<String>| {
        Ok(Found {
            route,
            file: file.clone(),
            text,
            note,
        })
    };
    let direct = || Route {
        proxy: None,
        direct_hint: (who == Who::Service).then(|| {
            format!(
                ". The update service uses only [outbound] proxy from {}, which sets none: a proxy \
                 saved in the web UI or sent by the primary is not used",
                file.display()
            )
        }),
    };
    if null {
        return found(direct(), String::new(), None);
    }
    let (bytes, violation) = match load(&file, owner) {
        Ok(read) => read,
        Err(Unread::Missing) if !explicit => return found(direct(), String::new(), None),
        Err(Unread::Missing) => {
            return refuse(format!(
                "nothing fetched: TELLTALE_CONFIG names {}, which isn't there",
                file.display()
            ));
        }
        Err(Unread::Denied) if who == Who::Hand && owner.is_none() => {
            let note = format!(
                "note: can't read {}: connecting directly; run with sudo to use its proxy",
                file.display()
            );
            return found(direct(), String::new(), Some(note));
        }
        Err(Unread::Denied) => return unreadable("permission denied"),
        Err(Unread::Unusable(why)) => return unreadable(&why),
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return unreadable("it isn't UTF-8 text");
    };
    let proxy = match proxy_of(&text, &file) {
        Ok(p) => p,
        Err(why) => return unreadable(&why),
    };
    let Some(proxy) = proxy else {
        return found(direct(), text, None);
    };
    if let Some(v) = violation {
        return refuse(format!(
            "proxy not used and nothing fetched: {} {}. {}",
            v.path.display(),
            v.what,
            fix(&v)
        ));
    }
    let route = Route {
        proxy: Some((proxy, file.clone())),
        direct_hint: None,
    };
    found(route, text, None)
}

/// What the operator does about `v`.
fn fix(v: &Violation) -> String {
    let path = v.path.display();
    match v.wrong {
        Wrong::Name => {
            "Name the file a proxy is read from by its full, real path, with no link and no \
             `..` (TELLTALE_CONFIG; for the update service, in a drop-in), or put a real file and \
             real folders there"
                .to_owned()
        }
        Wrong::File => format!(
            "The file a proxy is read from, and every folder above it, must be writable by root \
             alone: sudo chown root:telltale {path} && sudo chmod 0640 {path}"
        ),
        Wrong::Folder => format!(
            "Every folder above the file a proxy is read from must be owned by root and writable \
             by nobody else: sudo chown root {path} && sudo chmod go-w {path}"
        ),
    }
}

/// `[outbound] proxy` of the text of `file`: that key only. `Err` is one of this function's own
/// sentences, never a parser's.
fn proxy_of(text: &str, file: &Path) -> Result<Option<Proxy>, String> {
    let invalid = || {
        format!(
            "[outbound] in {} is not valid; run `telltale config check`",
            file.display()
        )
    };
    telltale_config::check_depth(text).map_err(|too_deep| {
        use telltale_config::TooDeep;
        let (TooDeep::Name { line } | TooDeep::Value { line } | TooDeep::Tables { line }) =
            too_deep;
        format!("line {line} nests more deeply than a configuration does")
    })?;
    let table: toml::Table = toml::from_str(text).map_err(|e| {
        let at = e.span().map_or(0, |s| s.start);
        let line = 1 + text.bytes().take(at).filter(|b| *b == b'\n').count();
        format!("not valid TOML at line {line}")
    })?;
    let Some(outbound) = table.get("outbound") else {
        return Ok(None);
    };
    let Some(proxy) = outbound.as_table().ok_or_else(invalid)?.get("proxy") else {
        return Ok(None);
    };
    let url = proxy.as_str().ok_or_else(invalid)?;
    Proxy::parse(url).map(Some).map_err(|_| {
        format!(
            "outbound.proxy in {} isn't a proxy URL (http://host:port or socks5://host:port); run \
             `telltale config check`",
            file.display()
        )
    })
}

/// The whole of a regular file of at most [`MAX_CONFIG`] bytes.
fn contents(file: File) -> Result<Vec<u8>, Unread> {
    let meta = file.metadata().map_err(|e| failed_read(&e))?;
    if !meta.is_file() {
        return Err(Unread::Unusable("it isn't a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed_read(&e))?;
    if !u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_CONFIG) {
        return Err(Unread::Unusable("it is larger than 1 MiB".into()));
    }
    Ok(bytes)
}

fn failed_read(e: &std::io::Error) -> Unread {
    match e.kind() {
        std::io::ErrorKind::NotFound => Unread::Missing,
        std::io::ErrorKind::PermissionDenied => Unread::Denied,
        kind => Unread::Unusable(format!("reading it failed ({kind})")),
    }
}

/// Opens and reads `path`, and says what breaks the ownership rule of `owner`, if anything.
#[cfg(unix)]
fn load(path: &Path, owner: Option<Owner<'_>>) -> Result<(Vec<u8>, Option<Violation>), Unread> {
    use rustix::fs::{CWD, Mode, OFlags};
    use rustix::io::Errno;
    let failed = |e: Errno| failed_read(&std::io::Error::from(e));
    // Never waits (a FIFO opens at once and is refused) and takes no terminal.
    let leaf = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let Some(owner) = owner else {
        let fd = rustix::fs::openat(CWD, path, leaf, Mode::empty()).map_err(failed)?;
        return Ok((contents(File::from(fd))?, None));
    };
    let (dir, name, mut violation) = walk(path, owner)?;
    let at = dir.as_ref().map_or(CWD, std::os::fd::AsFd::as_fd);
    let fd = match rustix::fs::openat(at, name, leaf | OFlags::NOFOLLOW, Mode::empty()) {
        Ok(fd) => fd,
        // Followed, like a linked folder: a breach only if the file sets a proxy.
        Err(Errno::LOOP) => {
            violation.get_or_insert_with(|| Violation {
                path: path.to_path_buf(),
                what: "is a link".to_owned(),
                wrong: Wrong::Name,
            });
            rustix::fs::openat(at, name, leaf, Mode::empty()).map_err(failed)?
        }
        Err(e) => return Err(failed(e)),
    };
    if violation.is_none() {
        violation = writable_by_others(&fd, path, owner.uid, Wrong::File).map_err(failed)?;
    }
    Ok((contents(File::from(fd))?, violation))
}

/// The folder that holds `path`, reached one handle at a time from `owner.top`, the name to open in
/// it (no folder: `path` itself, from here), and the first thing on the way that breaks the rule. A
/// link on the way is followed so that the file's text can say whether there is a proxy at all: it
/// is a breach of the rule all the same.
#[cfg(unix)]
fn walk<'p>(
    path: &'p Path,
    owner: Owner<'_>,
) -> Result<(Option<std::os::fd::OwnedFd>, &'p Path, Option<Violation>), Unread> {
    use std::path::Component;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    let failed = |e: Errno| failed_read(&std::io::Error::from(e));
    let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let breach = |at: &Path, what: &str| Violation {
        path: at.to_path_buf(),
        what: what.to_owned(),
        wrong: Wrong::Name,
    };
    let under = path.strip_prefix(owner.top).ok();
    let (Some(rest), Some(name)) = (under.filter(|_| path.is_absolute()), path.file_name()) else {
        return Ok((
            None,
            path,
            Some(breach(path, "isn't an absolute path to a file")),
        ));
    };
    let mut dir =
        rustix::fs::open(owner.top, folder | OFlags::NOFOLLOW, Mode::empty()).map_err(failed)?;
    let mut here = owner.top.to_path_buf();
    let mut violation =
        writable_by_others(&dir, &here, owner.uid, Wrong::Folder).map_err(failed)?;
    let mut parts = rest.components().peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        here.push(part);
        if part == Component::ParentDir && violation.is_none() {
            violation = Some(breach(&here, "goes back up with `..`"));
        }
        let next = match rustix::fs::openat(
            &dir,
            part.as_os_str(),
            folder | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOTDIR | Errno::LOOP) => {
                violation.get_or_insert_with(|| breach(&here, "is a link"));
                rustix::fs::openat(&dir, part.as_os_str(), folder, Mode::empty()).map_err(failed)?
            }
            Err(e) => return Err(failed(e)),
        };
        dir = next;
        if violation.is_none() {
            violation =
                writable_by_others(&dir, &here, owner.uid, Wrong::Folder).map_err(failed)?;
        }
    }
    Ok((Some(dir), Path::new(name), violation))
}

/// What lets someone else than `uid` change the open file or folder at `path`.
#[cfg(unix)]
fn writable_by_others(
    fd: &std::os::fd::OwnedFd,
    path: &Path,
    uid: u32,
    wrong: Wrong,
) -> Result<Option<Violation>, rustix::io::Errno> {
    let st = rustix::fs::fstat(fd)?;
    let what = if st.st_uid != uid {
        format!("belongs to uid {}", st.st_uid)
    } else if st.st_mode & 0o022 != 0 {
        "can be written by its group or others".to_owned()
    } else {
        return Ok(None);
    };
    Ok(Some(Violation {
        path: path.to_path_buf(),
        what,
        wrong,
    }))
}

/// Only Unix has a root to guard against.
#[cfg(not(unix))]
fn load(path: &Path, _: Option<Owner<'_>>) -> Result<(Vec<u8>, Option<Violation>), Unread> {
    let file = File::open(path).map_err(|e| failed_read(&e))?;
    Ok((contents(file)?, None))
}

#[cfg(test)]
#[path = "update_proxy_tests.rs"]
mod tests;
