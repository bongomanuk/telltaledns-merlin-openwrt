//! REQ: OPS-005, CLU-003 — reading a configuration has a bounded depth and a bounded number of
//! tables, whatever its shape.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;
use std::path::Path;

use telltale_config::{
    Loader, MAX_LEVELS, MAX_NAME_PARTS, MAX_NESTING, MAX_TABLES, TooDeep, check_depth, table_count,
};
use toml::de::{DeTable, DeValue};

/// A dotted name of `parts` parts.
fn name(part: &str, parts: usize) -> String {
    vec![part; parts].join(".")
}

/// The deepest text the limits allow: arrays of tables named by headers of up to the most parts,
/// then, under a name of the most parts, the most inline tables inside one another, each under a
/// name of the most parts.
fn deepest() -> String {
    let mut text = String::new();
    for parts in 1..=MAX_NAME_PARTS {
        let _ = writeln!(text, "[[{}]]", name("h", parts));
    }
    let open = format!("{{{}=", name("c", MAX_NAME_PARTS));
    let _ = writeln!(
        text,
        "{} = {}1{}",
        name("b", MAX_NAME_PARTS),
        open.repeat(MAX_NESTING),
        "}".repeat(MAX_NESTING)
    );
    text
}

/// How many tables and arrays deep a value goes.
fn levels(value: &DeValue<'_>) -> usize {
    match value {
        DeValue::Table(t) => 1 + levels_of(t),
        DeValue::Array(a) => 1 + a.iter().map(|v| levels(v.get_ref())).max().unwrap_or(0),
        _ => 0,
    }
}

fn levels_of(table: &DeTable<'_>) -> usize {
    table
        .iter()
        .map(|(_, v)| levels(v.get_ref()))
        .max()
        .unwrap_or(0)
}

/// The tables the parser's tree holds for `text` (the file's own table not counted), also when the
/// text has syntax errors: the parser builds a tree from it before it reports them.
fn tree_tables(text: &str) -> usize {
    fn in_value(value: &DeValue<'_>) -> usize {
        match value {
            DeValue::Table(t) => 1 + in_table(t),
            DeValue::Array(a) => a.iter().map(|v| in_value(v.get_ref())).sum(),
            _ => 0,
        }
    }
    fn in_table(table: &DeTable<'_>) -> usize {
        table.iter().map(|(_, v)| in_value(v.get_ref())).sum()
    }
    let (tree, _) = DeTable::parse_recoverable(text);
    in_table(tree.get_ref())
}

/// `count` texts made of `pieces`, a fixed sequence of choices (xorshift) so a failure repeats.
fn random_texts(pieces: &[String], count: usize) -> Vec<String> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % below as u64).unwrap()
    };
    (0..count)
        .map(|_| {
            let mut text = String::new();
            for _ in 0..next(60) {
                text.push_str(&pieces[next(pieces.len())]);
            }
            text
        })
        .collect()
}

/// REQ: OPS-005 — a name and a value at the limits are read; one more is refused, with the line.
#[test]
fn ops_005_the_limits_on_depth_are_exact() {
    let at = MAX_NAME_PARTS;
    for (text, over) in [
        (
            format!("{} = 1\n", name("a", at)),
            format!("{} = 1\n", name("a", at + 1)),
        ),
        (
            format!("[{}]\n", name("a", at)),
            format!("[{}]\n", name("a", at + 1)),
        ),
        (
            format!("[[{}]]\n", name("a", at)),
            format!("[[{}]]\n", name("a", at + 1)),
        ),
        (
            format!("x = {{ {} = 1 }}\n", name("a", at)),
            format!("x = {{ {} = 1 }}\n", name("a", at + 1)),
        ),
    ] {
        assert_eq!(check_depth(&text), Ok(()), "{text}");
        assert_eq!(check_depth(&over), Err(TooDeep::Name { line: 1 }), "{over}");
    }
    let arrays = |n: usize| format!("a = 1\nx = {}{}\n", "[".repeat(n), "]".repeat(n));
    let tables = |n: usize| format!("a = 1\nx = {}1{}\n", "{y=".repeat(n), "}".repeat(n));
    for nested in [arrays, tables] {
        assert_eq!(check_depth(&nested(MAX_NESTING)), Ok(()));
        assert_eq!(
            check_depth(&nested(MAX_NESTING + 1)),
            Err(TooDeep::Value { line: 2 })
        );
        // However far past the limit, closed or not: an answer, not a deeper reading.
        assert!(check_depth(&nested(200_000)).is_err());
    }
    assert!(check_depth(&"x = [".repeat(200_000)).is_err());
}

/// REQ: OPS-005 — only what the parser reads as structure counts: brackets and dots in strings,
/// comments and quoted names do not, nor do dots in numbers and times, or things side by side.
#[test]
fn ops_005_strings_comments_and_quoted_names_add_no_depth() {
    let dots = "a.".repeat(200);
    let open = "[{".repeat(200);
    for text in [
        format!("x = \"{open} {dots}\"\n"),
        format!("x = '{open} {dots}'\n"),
        format!("x = \"\"\"\n{open}\n[{dots}a]\n\"\"\"\n"),
        format!("x = '''\n{open}\n[{dots}a]\n'''\n"),
        format!("x = \"a \\\" {open}\"\ny = 1\n"),
        format!("# {open}\n# [{dots}a]\nx = 1 # {open} {dots}\n"),
        format!("\"{dots}a\" = 1\n'{dots}a'.b = 2\n[\"{dots}a\".c]\n"),
        format!("x = [{}]\n", vec!["1.5"; 500].join(", ")),
        format!("x = [{}]\n", vec!["[{ a.b = 1.5 }]"; 500].join(", ")),
        "x = 1979-05-27T07:32:00.999999-07:00\ny = -1.5e-3\n".repeat(50),
        (0..500).fold(String::new(), |mut all, i| {
            let _ = writeln!(all, "[[t{i}.u.v]]\nk.l.m = 1");
            all
        }),
    ] {
        let start: String = text.chars().take(60).collect();
        assert_eq!(check_depth(&text), Ok(()), "{start}");
    }
}

/// REQ: OPS-005 — anything the configuration's schema describes can be written within the limits,
/// as one dotted name or as one inline value, with room to spare.
#[test]
fn ops_005_the_limits_are_above_what_the_schema_can_hold() {
    /// The longest chain of key names, and the most tables and arrays inside one another.
    fn walk<'a>(
        node: &'a serde_json::Value,
        defs: &'a serde_json::Map<String, serde_json::Value>,
        seen: &mut Vec<&'a str>,
        (names, nesting): (usize, usize),
        most: &mut (usize, usize),
    ) {
        *most = (most.0.max(names), most.1.max(nesting));
        if let Some(to) = node["$ref"].as_str().and_then(|r| r.rsplit('/').next())
            && !seen.contains(&to)
        {
            seen.push(to);
            walk(&defs[to], defs, seen, (names, nesting), most);
            seen.pop();
        }
        for any in ["anyOf", "oneOf", "allOf"] {
            for sub in node[any].as_array().into_iter().flatten() {
                walk(sub, defs, seen, (names, nesting), most);
            }
        }
        let under = node["properties"]
            .as_object()
            .into_iter()
            .flat_map(serde_json::Map::values)
            .chain(Some(&node["additionalProperties"]).filter(|v| v.is_object()));
        for sub in under {
            walk(sub, defs, seen, (names + 1, nesting + 1), most);
        }
        if node["items"].is_object() {
            walk(&node["items"], defs, seen, (names, nesting + 1), most);
        }
    }
    let schema = serde_json::to_value(telltale_config::json_schema()).unwrap();
    let defs = schema["$defs"].as_object().unwrap();
    let mut most = (0, 0);
    walk(&schema, defs, &mut Vec::new(), (0, 0), &mut most);
    let (names, nesting) = most;
    assert!(
        names >= 4 && nesting >= 5,
        "the schema was not read: {most:?}"
    );
    assert!(names + 2 <= MAX_NAME_PARTS, "{names} names");
    assert!(nesting + 4 <= MAX_NESTING, "{nesting} deep");
}

/// REQ: OPS-005 — every TOML file that comes with the project is far inside the limits.
#[test]
fn ops_005_the_shipped_files_are_within_the_limits() {
    fn walk(dir: &Path, seen: &mut usize, most_tables: &mut usize) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, seen, most_tables);
            } else if path.extension().is_some_and(|e| e == "toml") {
                let text = std::fs::read_to_string(&path).unwrap();
                assert_eq!(check_depth(&text), Ok(()), "{}", path.display());
                let (tree, _) = DeTable::parse_recoverable(&text);
                // A sixth of what is allowed, at least.
                assert!(
                    levels_of(tree.get_ref()) < MAX_LEVELS / 6,
                    "{}",
                    path.display()
                );
                *most_tables = (*most_tables).max(table_count(&text));
                *seen += 1;
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut seen, mut most_tables) = (0, 0);
    for dir in ["presets", "deploy", "docs", "bench", "crates"] {
        walk(&root.join(dir), &mut seen, &mut most_tables);
    }
    assert!(seen > 10, "only {seen} files found");
    // A hundredth of what is allowed, at least.
    assert!(
        most_tables * 100 <= MAX_TABLES,
        "a shipped file makes {most_tables} tables"
    );
}

/// REQ: OPS-005 — whatever a text holds, TOML or not, one that is accepted gives a tree of at most
/// `MAX_LEVELS` levels under its own table (the parser builds a tree from a text with errors too,
/// before it reports them).
#[test]
fn ops_005_an_accepted_text_gives_no_deeper_tree_than_the_limit() {
    let long = name("k", MAX_NAME_PARTS);
    let half = name("m", MAX_NAME_PARTS / 2);
    let pieces: Vec<String> = [
        format!("{{{long}="),
        format!("{{ {half} = "),
        format!("{long} = "),
        format!(" {half} "),
        format!("[{long}]\n"),
        format!("[[{long}]]\n"),
        format!("[[{half}]]\n"),
        format!("[{half}"),
    ]
    .into_iter()
    .chain(
        [
            "{", "{", "{", "}", "}", "[", "[", "]", "[[", "]]", "=", "==", ",", ".", "a", " ",
            "\n", "\"s\"", "\"", "'", "#", "1",
        ]
        .map(str::to_owned),
    )
    .collect();
    let (mut accepted, mut most) = (0, 0);
    for text in random_texts(&pieces, 6_000) {
        if check_depth(&text).is_err() {
            continue;
        }
        accepted += 1;
        let (tree, _) = DeTable::parse_recoverable(&text);
        let deep = levels_of(tree.get_ref());
        assert!(deep <= MAX_LEVELS, "{deep} levels from {text:?}");
        most = most.max(deep);
    }
    assert!(accepted > 1_000, "only {accepted} accepted");
    assert!(most > 2 * MAX_NAME_PARTS, "the deepest tried was {most}");
    // And the deepest that can be written on purpose.
    let text = deepest();
    assert_eq!(check_depth(&text), Ok(()));
    let (tree, errors) = DeTable::parse_recoverable(&text);
    assert!(errors.is_empty(), "{errors:?}");
    let deep = levels_of(tree.get_ref());
    assert!(
        (MAX_LEVELS - 2 * MAX_NAME_PARTS..=MAX_LEVELS).contains(&deep),
        "{deep}"
    );
}

/// REQ: OPS-005 — the deepest text the limits allow is read on half the stack a worker thread has:
/// parsed, merged, read by serde, written out as JSON and freed.
#[test]
fn ops_005_the_deepest_accepted_text_fits_half_a_worker_stack() {
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            let text = deepest();
            // A second shape: tables only, so that two layers of it merge all the way down.
            let open = format!("{{{}=", name("c", MAX_NAME_PARTS));
            let tables = format!(
                "[{}]\n{} = {}1{}\n",
                name("h", MAX_NAME_PARTS),
                name("b", MAX_NAME_PARTS),
                open.repeat(MAX_NESTING),
                "}".repeat(MAX_NESTING)
            );
            for text in [text, tables] {
                // Not a configuration: the loader reads and merges all of it, then says so.
                let loaded = Loader::new()
                    .toml_str("one", text.clone())
                    .toml_str("two", text.clone())
                    .env(Vec::<(String, String)>::new())
                    .load();
                assert!(loaded.is_err());
                let table: toml::Table = text.parse().unwrap();
                let again: toml::Table = telltale_config::deserialize_table(table.clone()).unwrap();
                assert_eq!(table, again);
                let json = serde_json::to_value(&table).unwrap();
                drop(json.to_string());
                drop(toml::to_string(&again).unwrap());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// `levels` inline tables, each opened under a key of `parts` dotted names, as the value of `x`.
fn nested(levels: usize, parts: usize) -> String {
    let open = format!("{{{}=", vec!["a"; parts].join("."));
    format!("{}1{}", open.repeat(levels), "}".repeat(levels))
}

/// What loading says, on a thread with the stack a worker thread has.
fn refusal(loader: impl FnOnce() -> Loader + Send + 'static) -> String {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let errors = loader().load().expect_err("refused");
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap()
        .join()
        .expect("the load ends with an answer")
}

/// REQ: OPS-005, CLU-003 — a file whose tables are nested beyond the limit is an ordinary error.
#[test]
fn ops_005_a_file_nested_beyond_the_limit_is_an_error() {
    for (levels, parts) in [(40, 78), (79, 79)] {
        let said = refusal(move || {
            Loader::new()
                .toml_str("t.toml", format!("x={}\n", nested(levels, parts)))
                .env(Vec::<(String, String)>::new())
        });
        assert!(said.contains("t.toml") && said.contains("nested"), "{said}");
    }
}

/// REQ: OPS-005 — the same for a list given in an environment variable.
#[test]
fn ops_005_an_environment_list_nested_beyond_the_limit_is_an_error() {
    let value = format!("[{}]", nested(40, 78));
    let said = refusal(move || Loader::new().env([("TELLTALE_ACCESS_ALLOWED_NETWORKS", value)]));
    assert!(
        said.contains("TELLTALE_ACCESS_ALLOWED_NETWORKS") && said.contains("nested"),
        "{said}"
    );
}

/// `n` tables, each made by an array-of-tables header.
fn headers(n: usize) -> String {
    "[[a]]\n".repeat(n)
}

/// `n` tables, each an inline table in one array.
fn inline_tables(n: usize) -> String {
    format!("x = [{}]\n", vec!["{}"; n].join(","))
}

/// `lines` lines, each a name of eight parts under a name of its own: seven tables a line.
fn dotted(lines: usize) -> String {
    (0..lines).fold(String::new(), |mut all, i| {
        let _ = writeln!(all, "k{i}.a.b.c.d.e.f.g = 1");
        all
    })
}

/// REQ: OPS-005, API-014 — a text that makes more tables than the limit is refused, whatever makes
/// them and however small the text, with the line of the table past the limit; a text at the limit
/// is read.
#[test]
fn ops_005_a_text_with_more_tables_than_the_limit_is_refused() {
    let max = MAX_TABLES;
    assert_eq!(check_depth(&headers(max)), Ok(()));
    assert_eq!(
        check_depth(&headers(max + 1)),
        Err(TooDeep::Tables { line: max + 1 })
    );
    assert_eq!(check_depth(&inline_tables(max)), Ok(()));
    assert_eq!(
        check_depth(&inline_tables(max + 1)),
        Err(TooDeep::Tables { line: 1 })
    );
    // A header counts a table for each of its parts, a dotted name one for each part but the last.
    let parts = |n: usize| "[a.b.c]\n".repeat(n);
    assert_eq!(check_depth(&parts(max / 3)), Ok(()));
    assert_eq!(
        check_depth(&parts(max / 3 + 1)),
        Err(TooDeep::Tables { line: max / 3 + 1 })
    );
    assert_eq!(check_depth(&dotted(max / 7)), Ok(()));
    assert_eq!(
        check_depth(&dotted(max / 7 + 1)),
        Err(TooDeep::Tables { line: max / 7 + 1 })
    );
    // The refusal says what the limit is and what to do, in words that fit every place a text can
    // come from (a configuration file, a Git file, a list in the environment, a settings file): the
    // advice that only fits one of them is added where that one is read.
    let said = check_depth(&headers(max + 1)).unwrap_err().to_string();
    assert!(
        said.contains("more than 150,000 tables")
            && said.contains("split it into smaller files or fewer entries"),
        "{said}"
    );
    assert!(!said.contains("--kind"), "{said}");
}

/// REQ: OPS-005, API-014 — the limit is written the same way wherever a person reads it: the
/// refusal, the user docs, the site page and the decision say "150,000 tables", and the number is
/// the constant's. (Change the constant and these texts together.)
#[test]
fn ops_005_the_limit_is_written_the_same_way_in_the_message_and_the_docs() {
    assert_eq!(MAX_TABLES, 150_000, "the message and the docs say 150,000");
    let said = check_depth(&headers(MAX_TABLES + 1))
        .unwrap_err()
        .to_string();
    assert!(said.contains("more than 150,000 tables"), "{said}");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in [
        "docs/running/install-and-operate.md",
        "site/guide-upgrades.html",
        "spec/11-decisions.md",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        assert!(text.contains("150,000 tables"), "{file} does not say it");
        assert!(
            !text.contains("150000 tables"),
            "{file} writes it without the comma"
        );
    }
}

/// REQ: OPS-005 — a table is counted for each part of a table header, each part of a dotted name but
/// the last, and each inline table: as many as the parser's tree holds when no table is named twice,
/// and never fewer than it holds, also for a text with syntax errors.
#[test]
fn ops_005_tables_are_counted_as_the_parser_makes_them() {
    for (text, tables) in [
        ("", 0),
        ("a = 1\n", 0),
        ("[a]\n", 1),
        ("[a.b.c]\n", 3),
        ("[[a]]\n[[a]]\n", 2),
        ("[[a.b]]\n", 2),
        ("a.b.c = 1\n", 2),
        ("[t]\na.b.c = 1\nd.e = 2\n", 4),
        ("x = {}\n", 1),
        ("x = [{}, {}]\n", 2),
        ("x = { a.b = 1, c = {} }\n", 3),
        ("\"a.b\".c = 1\n'd.e' = 2\n", 1),
        ("a = [[1], [2]]\n", 0),
    ] {
        assert_eq!(table_count(text), tables, "{text:?}");
        assert_eq!(tree_tables(text), tables, "{text:?}");
    }
    // A table named again is counted again: more than the tree holds, never fewer.
    for (text, counted, held) in [
        ("[a]\n[a.b]\n", 3, 2),
        ("a.b = 1\na.c = 2\n", 2, 1),
        ("[a.b]\n[a.c]\n[a.b.d]\n", 7, 4),
    ] {
        assert_eq!(table_count(text), counted, "{text:?}");
        assert_eq!(tree_tables(text), held, "{text:?}");
    }
    let pieces: Vec<String> = [
        "[a]\n",
        "[a.b]\n",
        "[[a]]\n",
        "[[a.b]]\n",
        "[a.b.c]\n",
        "a.b.c = 1\n",
        "a.b = 1\n",
        "c.d = {e.f = 1}\n",
        "x = {}\n",
        "x = [{}, {a.b = {}}]\n",
        "[",
        "]",
        "[[",
        "]]",
        "{",
        "}",
        "=",
        ".",
        "a",
        " ",
        "\n",
        "\"q\"",
        "'",
        "1",
        ",",
        "#",
    ]
    .map(str::to_owned)
    .into();
    let (mut accepted, mut with_tables) = (0, 0);
    for text in random_texts(&pieces, 20_000) {
        if check_depth(&text).is_err() {
            continue;
        }
        accepted += 1;
        let (counted, held) = (table_count(&text), tree_tables(&text));
        assert!(counted >= held, "{counted} counted, {held} held: {text:?}");
        with_tables += usize::from(held > 0);
    }
    assert!(accepted > 1_000, "only {accepted} accepted");
    assert!(with_tables > 500, "only {with_tables} made tables");
}

/// REQ: OPS-005, CLU-003 — a file that makes more tables than the limit is an ordinary error, before
/// anything is built from it.
#[test]
fn ops_005_a_file_with_more_tables_than_the_limit_is_an_error() {
    let said = refusal(|| {
        Loader::new()
            .toml_str("t.toml", headers(MAX_TABLES + 1))
            .env(Vec::<(String, String)>::new())
    });
    assert!(
        said.contains("t.toml") && said.contains("more than") && said.contains("tables"),
        "{said}"
    );
    // A configuration file cannot be exported a few kinds at a time: no advice about `--kind`.
    assert!(
        said.contains("split it into smaller files or fewer entries") && !said.contains("--kind"),
        "{said}"
    );
}

/// A large install written as a configuration file within the schema's own limits (63 groups, at
/// most 1,024 lists, at most 1,000 rules). `scale` times 1,000 clients and 2,000 local records; up
/// to 1,000 lists and 1,000 rules.
fn deployment(scale: usize) -> String {
    let (groups, rules, lists) = (63, 500 * scale.min(2), 100 * scale.min(10));
    let mut s = String::from(
        "[node]\nname = \"big\"\n[api]\nlisten = \"0.0.0.0:8080\"\n[telemetry.metrics]\nlisten = \"0.0.0.0:9153\"\n",
    );
    for i in 0..4 {
        let _ = write!(
            s,
            "[[listen]]\nproto = \"udp\"\naddr = \"0.0.0.0:{}\"\n",
            5300 + i
        );
    }
    for i in 0..50 {
        let _ = write!(
            s,
            "[[upstream]]\nname = \"up{i}\"\nurl = \"tls://10.0.0.{}\"\n",
            i + 1
        );
    }
    s.push_str("[[upstream_group]]\nname = \"default\"\nmembers = [\"up0\", \"up1\"]\n");
    for i in 0..20 {
        let _ = write!(
            s,
            "[[upstream_group]]\nname = \"ug{i}\"\nmembers = [\"up{i}\", \"up{}\"]\n",
            i + 1
        );
    }
    for i in 0..300 {
        let _ = write!(
            s,
            "[[route]]\nmatch_suffix = [\"site{i}.corp.example\"]\nupstream_group = \"ug{}\"\n",
            i % 20
        );
    }
    for i in 0..lists {
        let _ = write!(
            s,
            "[[list]]\nname = \"list{i}\"\nurl = \"https://lists.example/{i}.txt\"\n"
        );
    }
    for i in 0..30 {
        let _ = write!(
            s,
            "[[schedule]]\nname = \"sched{i}\"\naction = \"block_all\"\n\
             [[schedule.window]]\ndays = [\"daily\"]\nstart = \"21:00\"\nend = \"07:00\"\n\
             [[schedule.window]]\ndays = [\"sat\"]\nstart = \"13:00\"\nend = \"14:00\"\n"
        );
    }
    s.push_str("[[group]]\nname = \"default\"\n");
    for i in 0..groups - 1 {
        let _ = write!(
            s,
            "[[group]]\nname = \"group{i}\"\nlists = [\"list{}\"]\nschedules = [\"sched{}\"]\n\
             [[group.rewrite]]\ndomain = \"nas{i}.example\"\nanswer = \"10.0.0.{}\"\n\
             [[group.rewrite]]\ndomain = \"cam{i}.example\"\nanswer = \"10.0.1.{}\"\n",
            i % lists,
            i % 30,
            i % 250 + 1,
            i % 250 + 1
        );
    }
    for i in 0..1000 * scale {
        let _ = write!(
            s,
            "[[client]]\nname = \"dev{i}\"\nmatch = [\"10.1.{}.{}\"]\ngroups = [\"group{}\"]\n",
            (i / 250) % 250,
            i % 250 + 1,
            i % (groups - 1)
        );
    }
    for i in 0..2000 * scale {
        let _ = write!(
            s,
            "[[record]]\nname = \"h{i}.home.arpa\"\ntype = \"A\"\nvalue = \"10.2.{}.{}\"\n",
            (i / 250) % 250,
            i % 250 + 1
        );
    }
    for i in 0..rules {
        let _ = write!(
            s,
            "[[rule]]\nid = \"r{i}\"\naction = \"block\"\ndomain = \"x{i}.example\"\ndevices = [\"dev{}\"]\n",
            i % (1000 * scale)
        );
    }
    s
}

/// Rows `row(0)`, `row(1)`, ... as many as fit in `max_bytes`.
fn rows(max_bytes: usize, row: impl Fn(usize) -> String) -> String {
    let mut text = String::new();
    for i in 0.. {
        let next = row(i);
        if text.len() + next.len() > max_bytes {
            break;
        }
        text.push_str(&next);
    }
    text
}

/// REQ: OPS-005, API-014 — the limit on tables is at least four times what the largest file a person
/// can have makes: a configuration of a large install (that loads), 2 MiB of device rows and 2 MiB
/// of local record rows; every shipped file is far below it
/// (`ops_005_the_shipped_files_are_within_the_limits`). The settings export of a large install, and
/// the densest 2 MiB of rows that each repeat their parent table (the limit is more than twice
/// that count), are counted in the settings file's own tests.
#[test]
fn ops_005_the_limit_on_tables_is_above_what_real_files_hold() {
    // The generator makes configurations that load: the smallest is read for real.
    let loaded = Loader::new()
        .toml_str("deployment", deployment(1))
        .env(Vec::<(String, String)>::new())
        .load();
    let why = loaded
        .as_ref()
        .err()
        .map(|errors| {
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();
    assert!(loaded.is_ok(), "{why}");
    let mac = |i: usize| {
        format!(
            "{:02x}:{:02x}:{:02x}",
            (i >> 16) & 255,
            (i >> 8) & 255,
            i & 255
        )
    };
    let files = [
        ("a large configuration", deployment(10)),
        (
            "2 MiB of device rows",
            rows(2 << 20, |i| {
                format!(
                    "[[client]]\nname = \"dev-{i}\"\nmatch = [\"aa:bb:cc:{}\"]\n",
                    mac(i)
                )
            }),
        ),
        (
            "2 MiB of local record rows",
            rows(2 << 20, |i| {
                format!(
                    "[[record]]\nname = \"n{i}.home.arpa\"\ntype = \"A\"\nvalue = \"10.0.{}.{}\"\n",
                    (i >> 8) & 255,
                    i & 255
                )
            }),
        ),
    ];
    let mut most = 0;
    for (what, text) in &files {
        let (counted, held) = (table_count(text), tree_tables(text));
        eprintln!(
            "{what}: {} bytes, {counted} tables counted, {held} in the tree",
            text.len()
        );
        // These files name a table again only for the parent a nested header repeats
        // (`[[group.rewrite]]` names `group`): the count is the tree's within a tenth. A file of
        // rows that each repeat their parent counts up to twice the tree, which the settings file's
        // own tests measure.
        assert!(
            counted >= held && counted * 10 <= held * 11,
            "{what}: {counted} counted, {held} held"
        );
        most = most.max(counted);
    }
    assert!(most >= 30_000, "the files were not built: {most}");
    assert!(
        most * 4 <= MAX_TABLES,
        "the most tables of a real file is {most}; the limit {MAX_TABLES} is less than four times that"
    );
}
