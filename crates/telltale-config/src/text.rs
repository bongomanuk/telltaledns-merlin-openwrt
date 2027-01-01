//! Characters a name that is shown to people may not hold (REQ: API-010, FLT-006, FLT-019).

/// REQ: API-010, FLT-006 (ADR-248) — whether `c` hides or reorders text, so that a name that is
/// pushed may not hold it. The rule for a pushed host name; the places that show or keep a name use
/// [`hides_text_shown`], which is this rule without the zero-width joiner and non-joiner. It
/// refuses:
///
/// - the control characters (C0, DEL and C1);
/// - the soft hyphen, the combining grapheme joiner, the Arabic letter mark, the Hangul and
///   halfwidth Hangul fillers, the Khmer inherent vowels, the Mongolian variation selectors and
///   vowel separator (U+180B to U+180F);
/// - the zero-width, joiner and direction marks (U+200B to U+200F), the line and paragraph
///   separators and the embeddings, overrides and isolates (U+2028 to U+202E), and the other format
///   characters up to U+206F (U+2060 to U+206F, with the reserved U+2065 between them);
/// - the variation selectors U+FE00 to U+FE0D, the byte order mark, the interlinear annotation
///   marks (U+FFF9 to U+FFFB), the shorthand format letters (U+1BCA0 to U+1BCA3), the musical beam,
///   tie, slur and phrase marks (U+1D173 to U+1D17A), the tag characters (U+E0000 to U+E007F) and
///   the private use areas.
///
/// The emoji text and presentation selectors (U+FE0E and U+FE0F) are NOT refused, so a name such as
/// "Dad's phone ❤️" stays a name; nor are letters written right to left (only the characters that
/// set a direction are). The variation selectors supplement (U+E0100 to U+E01EF) is not refused
/// either: Japanese names use it in ideographic variation sequences. The check runs when a name is
/// read, never per query, and builds nothing.
#[must_use]
pub fn hides_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0d}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e000}'..='\u{f8ff}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{f0000}'..='\u{ffffd}'
                | '\u{100000}'..='\u{10fffd}'
        )
}

/// REQ: API-010, FLT-006, API-014, T8.2 (ADR-224, ADR-248, ADR-268) — [`hides_text`] for the places
/// that show or keep a name (the UI, `telltale ctl`, the answers of a settings import, a MikroTik
/// lease's name), where the zero-width joiner and non-joiner (U+200C and U+200D) carry meaning in
/// Persian, Indic scripts and emoji sequences: only these two characters are allowed here, every
/// other character `hides_text` refuses is refused here too.
#[must_use]
pub fn hides_text_shown(c: char) -> bool {
    hides_text(c) && !matches!(c, '\u{200c}' | '\u{200d}')
}
