//! REQ: OPS-005, CLU-003, API-014 — TOML text is read to a bounded depth and with a bounded number
//! of tables.
//!
//! A tree of tables and arrays is built, read and freed one level inside another, so its depth is
//! bounded before it is built: [`check_depth`] looks at a text through the parser's own events, so
//! that strings, comments and quoted names are read as the parser reads them. Call it before every
//! parse of a text that was not built into the program.
//!
//! With names of at most [`MAX_NAME_PARTS`] parts, and at most [`MAX_NESTING`] arrays and inline
//! tables inside one another, a tree has at most `(MAX_NESTING + 4) * MAX_NAME_PARTS` levels
//! ([`MAX_LEVELS`]): a table header gives at most two levels a part (a part can name an array of
//! tables), so does the name in front of a value under that header, and each array or inline table
//! inside gives at most one level a part of the name in it. This holds for a text with syntax
//! errors too, which the parser builds a tree from before it reports them.
//!
//! The same pass counts the tables the text makes ([`MAX_TABLES`]). Every part of a table header,
//! every dotted part of a key and every inline table is a table of its own in the parser's tree,
//! and reading a text takes memory in proportion to the tables it makes: about 2 KB for a table
//! that holds one key, and more for each key it holds. A table is counted for each part of a
//! `[table]` or `[[array of tables]]` header, each part of a dotted key in front of a value except
//! the last, and each inline table. A table named again is counted again: a header that opens a
//! table an earlier header opened, a dotted key that shares its first parts with an earlier one,
//! and the parent that a nested header repeats (`[[group.rewrite]]` names `group` again, and each
//! `[[telltale_settings.left_out]]` row of a settings file names `telltale_settings` again). So the
//! count is never below the number of tables the parser's tree holds, also for a text with syntax
//! errors; it is that number for a text that names no table twice, and up to about twice it for a
//! file made of rows that each repeat their parent.
//!
//! The limit bounds the number of tables. It does not bound the memory reading a text takes: that
//! follows the size of the text and what each table holds. For a text of at most 2 MiB, which is
//! what a settings file is, it is up to a few hundred MiB; for a larger text no such figure holds.
//!
//! `tests/bounds.rs` handles the deepest tree the limits allow in half of the 2 MiB of stack a
//! worker thread has, in an unoptimized build; an optimized one needs much less.

use toml_parser::decoder::Encoding;
use toml_parser::parser::{EventReceiver, parse_document};
use toml_parser::{ErrorSink, Source, Span};

/// The most parts a dotted name may have (`a.b.c` has three), in a table header or in front of a
/// value. The longest the configuration has is five (`auth.oidc.provider.role.group`).
pub const MAX_NAME_PARTS: usize = 8;

/// The most arrays and inline tables that may sit inside one another. The configuration needs
/// seven at most, when the whole of it is written as one inline value.
pub const MAX_NESTING: usize = 12;

/// The most levels a tree built from a text that [`check_depth`] accepts can have.
pub const MAX_LEVELS: usize = (MAX_NESTING + 4) * MAX_NAME_PARTS;

/// The most tables one text may make (see the module's documentation for what is counted). A
/// configuration of 10,000 devices and 20,000 local records makes about 37,000: the limit is four
/// times that. Rows that each name their parent table again count two where the parser's tree
/// holds one: 2 MiB of the densest rows an export writes (`left_out`) makes about 55,000 tables,
/// and 2 MiB of the densest rows of any kind about 90,000, so the limit is 2.7 and 1.7 times
/// those. The margin tests in `settings_file_tests.rs` keep it above them.
pub const MAX_TABLES: usize = 150_000;

/// `150000` as `150,000`: the way the limit is written in the messages and the docs.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Why [`check_depth`] refuses a text (nested too deeply, or too many tables), and the line it
/// stopped at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TooDeep {
    #[error(
        "line {line}: tables are nested too deeply: a dotted name has more than {MAX_NAME_PARTS} parts"
    )]
    Name { line: usize },
    #[error("line {line}: arrays and inline tables are nested more than {MAX_NESTING} deep")]
    Value { line: usize },
    #[error(
        "line {line}: the text holds more than {} tables, the most one text can hold: split it into smaller files or fewer entries",
        grouped(MAX_TABLES)
    )]
    Tables { line: usize },
}

/// Checks that `text` nests no deeper than a tree can safely be built, read and freed, and makes no
/// more tables than [`MAX_TABLES`]: names of at most [`MAX_NAME_PARTS`] parts, at most
/// [`MAX_NESTING`] arrays and inline tables inside one another. Says nothing about whether the text
/// is TOML: the parser says that.
///
/// Takes time and memory in proportion to the text.
pub fn check_depth(text: &str) -> Result<(), TooDeep> {
    let depth = scan(text);
    let Some((at, why)) = depth.refused else {
        return Ok(());
    };
    let line = 1 + text
        .as_bytes()
        .iter()
        .take(at)
        .fold(0, |n, b| n + usize::from(*b == b'\n'));
    Err(match why {
        Why::Name => TooDeep::Name { line },
        Why::Value => TooDeep::Value { line },
        Why::Tables => TooDeep::Tables { line },
    })
}

/// How many tables `text` makes, as [`check_depth`] counts them.
#[must_use]
pub fn table_count(text: &str) -> usize {
    scan(text).tables
}

fn scan(text: &str) -> Depth {
    let tokens = Source::new(text).lex().into_vec();
    let mut depth = Depth::default();
    parse_document(&tokens, &mut depth, &mut ());
    depth
}

/// Which limit a text passed first.
#[derive(Clone, Copy)]
enum Why {
    Name,
    Value,
    Tables,
}

/// What the parser's events say about depth and tables so far.
#[derive(Default)]
struct Depth {
    /// Arrays and inline tables open here.
    open: usize,
    /// Parts of the dotted name being read.
    parts: usize,
    /// A dot has been read: the next key is another part of the same name.
    dot: bool,
    /// A table header is being read (its parts are all tables).
    in_header: bool,
    /// Tables made so far.
    tables: usize,
    /// Where a limit was first passed, and which.
    refused: Option<(usize, Why)>,
}

impl Depth {
    /// An array or an inline table opens. `false` past the limit: the parser then steps over what is
    /// in it without going deeper itself.
    fn enter(&mut self, at: Span) -> bool {
        self.open += 1;
        if self.open <= MAX_NESTING {
            return true;
        }
        self.refused.get_or_insert((at.start(), Why::Value));
        false
    }

    fn leave(&mut self) {
        self.open = self.open.saturating_sub(1);
    }

    /// One more table.
    fn table(&mut self, at: Span) {
        self.tables += 1;
        if self.tables > MAX_TABLES {
            self.refused.get_or_insert((at.start(), Why::Tables));
        }
    }
}

impl EventReceiver for Depth {
    fn std_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.in_header = true;
    }

    fn std_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.in_header = false;
    }

    fn array_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.in_header = true;
    }

    fn array_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.in_header = false;
    }

    fn newline(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.in_header = false;
    }

    fn inline_table_open(&mut self, at: Span, _: &mut dyn ErrorSink) -> bool {
        self.table(at);
        self.enter(at)
    }

    fn inline_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.leave();
    }

    fn array_open(&mut self, at: Span, _: &mut dyn ErrorSink) -> bool {
        self.enter(at)
    }

    fn array_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.leave();
    }

    fn simple_key(&mut self, at: Span, _: Option<Encoding>, _: &mut dyn ErrorSink) {
        self.parts = if std::mem::take(&mut self.dot) {
            self.parts + 1
        } else {
            1
        };
        if self.parts > MAX_NAME_PARTS {
            self.refused.get_or_insert((at.start(), Why::Name));
        }
        // Every part of a header is a table; in front of a value, every part but the last (the one
        // that has no dot after it, found below).
        if self.in_header {
            self.table(at);
        }
    }

    fn key_sep(&mut self, at: Span, _: &mut dyn ErrorSink) {
        self.dot = true;
        if !self.in_header {
            self.table(at);
        }
    }
}
