//! REQ: AGT-001, API-002 (ADR-298) — a write to the state database that SQLite refuses for want of
//! room or rights is answered as `storage_unwritable` (507) with a hint, not as an opaque 500; and
//! every place a state-database error becomes a problem goes through that one conversion.
//!
//! The real SQLite errors are made in `telltale-store`'s own tests (a page limit, `query_only`);
//! here the error values are built by hand, since this crate sits above the database.

use std::path::{Path, PathBuf};

use rusqlite::ffi;
use telltale_api::problem::{Code, Problem};
use telltale_store::state::{ManagedError, StateError};

fn sqlite(code: i32) -> StateError {
    StateError::Db(rusqlite::Error::SqliteFailure(
        ffi::Error::new(code),
        // SQLite's own text, which carries no path; the problem must not repeat it either way.
        Some("database or disk is full".into()),
    ))
}

#[test]
fn agt_001_a_full_volume_is_507_with_a_hint_and_no_path() {
    let p = Problem::from(&sqlite(ffi::SQLITE_FULL));
    assert_eq!(p.code, Code::StorageUnwritable);
    assert_eq!(p.code_status().as_u16(), 507);
    assert_eq!(p.status, 507);
    assert!(p.detail.contains("nothing was changed"), "{}", p.detail);
    assert!(p.detail.contains("is full"), "{}", p.detail);
    let hint = p.hint.as_deref().unwrap_or_default();
    for want in [
        "Free space",
        "persistent volume claim",
        "DNS keeps answering",
    ] {
        assert!(hint.contains(want), "no `{want}` in: {hint}");
    }
    // No path, no SQLite text.
    for text in [p.detail.as_str(), hint] {
        assert!(!text.contains('/'), "{text}");
        assert!(!text.contains("state database"), "{text}");
        assert!(!text.contains("SQLITE"), "{text}");
    }
}

#[test]
fn agt_001_a_data_directory_that_cant_be_written_is_507_too() {
    for code in [ffi::SQLITE_READONLY, ffi::SQLITE_PERM, ffi::SQLITE_CANTOPEN] {
        let p = Problem::from(sqlite(code));
        assert_eq!(p.code, Code::StorageUnwritable, "code {code}");
        assert_eq!(p.status, 507);
        // Not "can't write" as fact for a failure to open (it can be a temporary file).
        assert!(p.detail.contains("can't open or write"), "{}", p.detail);
        let hint = p.hint.as_deref().unwrap_or_default();
        assert!(hint.contains("writable by the user"), "{hint}");
        assert!(hint.contains("read-only"), "{hint}");
    }
}

#[test]
fn agt_001_any_other_state_error_stays_an_internal_500() {
    // A plain I/O error (what a volume remounted read-only under a running node gives) is not
    // recognised: it stays what it was.
    for e in [
        sqlite(ffi::SQLITE_IOERR),
        sqlite(ffi::SQLITE_CONSTRAINT),
        StateError::Db(rusqlite::Error::QueryReturnedNoRows),
        StateError::Duplicate("kim".into()),
    ] {
        let p = Problem::from(e);
        assert_eq!(p.code, Code::Internal);
        assert_eq!(p.status, 500);
        assert!(p.hint.is_none());
    }
}

/// A managed write's database error converts through the same function (the arms in the API
/// backend and the settings import call `Problem::from` on the inner `StateError`).
#[test]
fn agt_001_a_managed_writes_database_error_converts_the_same_way() {
    let ManagedError::State(inner) = ManagedError::State(sqlite(ffi::SQLITE_FULL)) else {
        unreachable!("built just above");
    };
    assert_eq!(Problem::from(inner).code, Code::StorageUnwritable);
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// How many of the lines of `text` hold `needle`, not counting comment lines.
fn lines_with(text: &str, needle: &str) -> usize {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//") && l.contains(needle))
        .count()
}

/// `src` as one line: comment lines gone, every run of white space one space, and no space just
/// inside a bracket pair or before a closing one, so a call that rustfmt wrapped over several lines
/// reads as it would on one.
fn flatten(src: &str) -> String {
    let code: Vec<&str> = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let mut t = code
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for (from, to) in [("( ", "("), (" )", ")"), (",)", ")")] {
        t = t.replace(from, to);
    }
    t
}

/// The text of a call's argument: from just after its opening parenthesis to the closing one
/// (string literals skipped).
fn call_argument(after: &str) -> &str {
    let (mut depth, mut in_str, mut escaped) = (0_usize, false, false);
    for (i, c) in after.char_indices() {
        if in_str {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '(' => depth += 1,
            ')' if depth == 0 => return &after[..i],
            ')' => depth -= 1,
            _ => {}
        }
    }
    after
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_')
}

/// Whether a `Problem::internal` argument is the text of some error: `<name>.to_string()`, or a
/// `format!` that puts a plain name in, inline (`{e}`, `{err:?}`) or as an argument (`, e)`).
fn is_error_text(arg: &str) -> bool {
    if let Some(name) = arg.strip_suffix(".to_string()") {
        return is_ident(name);
    }
    let Some(body) = arg.strip_prefix("format!(") else {
        return false;
    };
    let body = body.strip_suffix(')').unwrap_or(body);
    let mut rest = body;
    while let Some(i) = rest.find('{') {
        let after = &rest[i + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let end = after.find(['}', ':']).unwrap_or(after.len());
        if is_ident(&after[..end]) {
            return true;
        }
        rest = after;
    }
    // The arguments after the first string literal.
    let Some(open) = body.find('"') else {
        return false;
    };
    let (mut escaped, mut close) = (false, body.len());
    for (i, c) in body[open + 1..].char_indices() {
        match (escaped, c) {
            (true, _) => escaped = false,
            (false, '\\') => escaped = true,
            (false, '"') => {
                close = open + 1 + i;
                break;
            }
            _ => {}
        }
    }
    body[(close + 1).min(body.len())..]
        .split(',')
        .any(|piece| is_ident(piece.trim()))
}

/// How many `Problem::internal(..)` calls in `src` are given the text of an error, however the call
/// is spelled: `e.to_string()`, `err.to_string()`, `format!("saving: {e}")`, `format!("{}", e)`, or
/// wrapped over lines by rustfmt. A string that is written out is not one.
fn error_text_sites(src: &str) -> usize {
    const CALL: &str = "Problem::internal(";
    let flat = flatten(src);
    let (mut n, mut rest) = (0, flat.as_str());
    while let Some(i) = rest.find(CALL) {
        let after = &rest[i + CALL.len()..];
        if is_error_text(call_argument(after)) {
            n += 1;
        }
        rest = after;
    }
    n
}

/// REQ: AGT-001, API-002 (ADR-298) — the guard finds the spellings it is meant to: a planted
/// violation of each kind is counted, and a written-out text is not.
#[test]
fn api_002_the_guard_counts_every_spelling_of_an_error_text() {
    let planted = [
        "Problem::internal(e.to_string())",
        "x.map_err(|err| Problem::internal(err.to_string()))",
        "Problem::internal(format!(\"saving: {e}\"))",
        "Problem::internal(format!(\"saving: {err:?}\"))",
        "Problem::internal(format!(\"saving: {}\", e))",
        "x.map_err(|e| {\n        Problem::internal(\n            format!(\"saving the thing: {e}\"),\n        )\n    })",
        "Problem::internal(\n    e.to_string(),\n)",
    ];
    for p in planted {
        assert_eq!(error_text_sites(p), 1, "not found: {p}");
    }
    for fine in [
        "Problem::internal(\"a fixed text\")",
        "Problem::internal(\"a fixed text\".to_owned())",
        "Problem::internal(format!(\"{{braces}} and a, b, c\"))",
        "// Problem::internal(e.to_string())",
        "Problem::internal(format!(\"the file {}\", path.display()))",
    ] {
        assert_eq!(error_text_sites(fine), 0, "counted: {fine}");
    }
    assert_eq!(error_text_sites(&planted.join("\n")), planted.len());
}

// (file under crates/, how many `Problem::internal` calls are given an error's text, why). Every
// one is the error of something other than the state database.
const OTHER_ERRORS: &[(&str, usize, &str)] = &[
    (
        "telltale-api/src/auth/oidc.rs",
        2,
        "a redirect URL that doesn't parse",
    ),
    (
        "telltale-api/src/auth/routes.rs",
        1,
        "a request worker that failed",
    ),
    (
        "telltale-api/src/blocking_api.rs",
        3,
        "the blocking state's own errors",
    ),
    ("telltale-api/src/cache_api.rs", 4, "the cache's own errors"),
    (
        "telltale-api/src/config_api.rs",
        4,
        "a request worker that failed",
    ),
    ("telltale-api/src/dhcp_api.rs", 1, "a push to a router"),
    (
        "telltale-api/src/health_overview.rs",
        1,
        "JSON that can't be written",
    ),
    (
        "telltale-api/src/identify_api.rs",
        1,
        "a request worker that failed",
    ),
    (
        "telltale-api/src/kubernetes_api.rs",
        1,
        "a request worker that failed",
    ),
    (
        "telltale-api/src/lib.rs",
        4,
        "request workers that failed; the built-in list catalog",
    ),
    (
        "telltale-api/src/rhythm_api.rs",
        1,
        "a request worker that failed",
    ),
    (
        "telltale-api/src/support_api.rs",
        1,
        "a request worker that failed",
    ),
    (
        "telltale/src/api_backend.rs",
        14,
        "request workers that failed; the query log; the rollup read; the backup file; a built-in \
         catalog; a value that can't become JSON; the acknowledgement write's other errors",
    ),
    (
        "telltale/src/checks.rs",
        2,
        "an HTTP client that can't be built",
    ),
    (
        "telltale/src/drill.rs",
        4,
        "a cluster message that can't be encoded; the drill's own errors",
    ),
    (
        "telltale/src/failover_test.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/federated.rs",
        2,
        "a cluster message that can't be encoded or read",
    ),
    (
        "telltale/src/federated_health.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/federated_support.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    (
        "telltale/src/forward.rs",
        5,
        "a cluster message that can't be encoded or read",
    ),
    (
        "telltale/src/list_now.rs",
        2,
        "a cluster message that can't be encoded; a worker",
    ),
    (
        "telltale/src/maintenance.rs",
        4,
        "the window's file; a cluster message",
    ),
    (
        "telltale/src/node_removal.rs",
        3,
        "the member list's file; a cluster message",
    ),
    (
        "telltale/src/node_update.rs",
        3,
        "the update's own errors; a cluster message",
    ),
    (
        "telltale/src/rollout/surface.rs",
        1,
        "a cluster message that can't be encoded",
    ),
    ("telltale/src/router_secrets.rs", 3, "a router key file"),
    (
        "telltale/src/settings_import.rs",
        6,
        "the in-memory scratch copy; a body that can't become JSON; a request worker; the \
         managed write's other errors",
    ),
    (
        "telltale/src/simulate.rs",
        3,
        "an HTTP client; the query log; a thread",
    ),
    (
        "telltale/src/support.rs",
        4,
        "JSON that can't be written; the package's start",
    ),
    ("telltale/src/traffic.rs", 1, "the query log"),
    ("telltale/src/vqlog.rs", 1, "the query log"),
];

/// REQ: AGT-001, API-002 (ADR-298, review condition 3) — the guard. A state-database error becomes a
/// problem in one place, `Problem::from(StateError)`; a new hand-made `Problem::internal` of one
/// would put the opaque 500 back. Every call of `Problem::internal` that is given an error's text
/// is counted per file, whatever the name of the error or the shape of the call (see
/// `error_text_sites`), and each is of an error that is not a state database's, listed above with
/// its reason. If this fails for a new call: an error of the state database goes through
/// `Problem::from(e)`; any other is added to the list with its reason. The limit: it reads text,
/// so a state error that was first turned into a `String` elsewhere is not seen.
#[test]
fn api_002_no_state_error_becomes_a_problem_by_hand() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&crates.join("telltale-api/src"), &mut files);
    sources(&crates.join("telltale/src"), &mut files);
    assert!(files.len() > 40, "found {} sources", files.len());
    let mut wrong = Vec::new();
    let mut converted = 0;
    for f in &files {
        let rel = f
            .strip_prefix(&crates)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = rel.trim_start_matches("./").to_owned();
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let by_hand = error_text_sites(&text);
        let allowed = OTHER_ERRORS
            .iter()
            .find(|(p, _, _)| *p == rel)
            .map_or(0, |(_, n, _)| *n);
        if by_hand != allowed {
            wrong.push(format!(
                "{rel}: {by_hand} call(s) of Problem::internal are given an error's text, {allowed} allowed"
            ));
        }
        // The two helpers that each turned a StateError into a problem are gone.
        if rel.starts_with("telltale-api/src/auth/") && text.contains("fn db(") {
            wrong.push(format!("{rel}: a `fn db(` helper: use `Problem::from`"));
        }
        converted += lines_with(&text, "ManagedError::State(e) => Problem::from(e)");
        if text.contains("ManagedError::State(e) => Problem::internal") {
            wrong.push(format!(
                "{rel}: ManagedError::State becomes Problem::internal"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The acknowledgement write keeps its own text for other errors, and classifies the rest.
    let backend =
        std::fs::read_to_string(crates.join("telltale/src/api_backend.rs")).unwrap_or_default();
    assert!(
        backend.contains("if e.storage_fault().is_some()")
            && backend.contains("acknowledgements not saved"),
        "the acknowledgement write classifies a storage fault"
    );
    // The two managed-write arms of the API backend and the settings import's.
    assert_eq!(
        converted, 3,
        "the managed-write arms go through Problem::from"
    );
}
