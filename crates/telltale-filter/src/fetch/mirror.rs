//! REQ: FLT-020 (ADR-337) — what a copy from another address than a list's `url` has to pass, what a
//! list's header says about when it was published, and which address the copy in use came from.
//! Pure functions; the fetcher does the downloading. Nothing here is on the query path.

use telltale_config::ListKind;
pub use telltale_config::mirrors::{Fallback, ListAddresses, MirrorTable, Origin};

use super::store::{ListMeta, content_hash, count_lines};
use super::{ListSource, ListSpec};
use crate::parse::{Action, ListOptions, Pattern, Rule, parse_list};

/// A `url` or mirror copy this much older than the stored one is ordinary mirror lag, not a copy
/// rolled back: the newer copy stays.
pub const LAG_SECS: u64 = 48 * 3600;
/// A publication date further ahead of the clock than this is ignored.
const FUTURE_SECS: u64 = 86_400;
/// Stored copies with fewer rules than this may grow past twice their size.
const GROWTH_MIN_RULES: u64 = 1_000;
/// How far into a list its header is read.
const HEADER_LINES: usize = 100;
/// Names a built-in mirror's copy may not block with everything below them.
const PROTECTED_SUFFIXES: [&str; 4] = ["com", "net", "org", "arpa"];

/// The address that supplied the copy of a list in use (only for lists that have other addresses,
/// or whose copy came from one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub address: String,
    /// Whether that address is the author's primary one or a mirror.
    pub origin: Origin,
    /// It isn't the list's `url`: the copy was fetched because `url` didn't give it.
    pub fallback: bool,
    /// Since when (unix seconds) the copy has come from other addresses than `url`.
    pub since: Option<u64>,
    /// Why `url` didn't give it, the last time another address answered.
    pub address_error: Option<String>,
}

/// REQ: FLT-020 — which address the stored copy of `spec` came from; `None` without a copy, for a
/// list that isn't downloaded, and for one the table doesn't know that has no other address and
/// whose copy came from its `url`.
pub fn served(spec: &ListSpec, meta: &ListMeta) -> Option<Served> {
    let ListSource::Url(url) = &spec.source else {
        return None;
    };
    let one_address = spec.addresses.fallbacks.is_empty() && spec.addresses.known.is_empty();
    if !meta.has_content() || one_address && meta.served_by.is_none() {
        return None;
    }
    let address = meta
        .served_by
        .clone()
        .or_else(|| meta.content_url.clone())
        .unwrap_or_else(|| url.clone());
    let fallback = meta.served_by.as_ref().is_some_and(|s| s != url);
    let table = MirrorTable::built_in();
    let origin = if address == *url || meta.served_by.is_some() {
        spec.addresses.origin_of(url, &address, table)
    } else {
        // The copy of an earlier `url`, until the new one answers.
        table
            .addresses(&address, ListKind::Block, Some(&[]), false)
            .url_origin
    };
    Some(Served {
        address,
        origin,
        fallback,
        since: meta.mirror_since.filter(|_| fallback),
        address_error: meta.primary_error.clone(),
    })
}

/// The host (and port) of an address, without anything that may be a secret: what the log and the
/// pages name.
#[must_use]
pub fn host_of(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.rsplit_once('@').map_or(authority, |(_, h)| h)
}

/// What parsing a downloaded body once tells.
pub(super) struct Inspected {
    pub(super) rules: u64,
    /// The first thing that is more than a plain block rule: its line, and what it is.
    not_plain: Option<(u32, &'static str)>,
}

/// REQ: FLT-004 — refuses a body in which more than `max_invalid_percent` of the rule-bearing
/// lines (rules plus invalid lines) are invalid, which includes one that parses to no rules at all:
/// a JSON error, a compressed blob, or an HTML page without the doctype prefix passes the HTML
/// check and would otherwise replace a good list with nothing. At the default (50) that means more
/// invalid lines than rules.
pub(super) fn inspect(data: &[u8], max_invalid_percent: u8) -> Result<Inspected, String> {
    let mut not_plain = None;
    let opts = ListOptions {
        kind: ListKind::Block,
        ..ListOptions::default()
    };
    let s = parse_list(data, opts, |line, rule| {
        if not_plain.is_none() {
            not_plain = beyond_plain_block(&rule).map(|what| (line, what));
        }
    });
    let (rules, invalid) = (s.rules, s.invalid);
    if invalid > 0 && invalid * 100 > (rules + invalid) * u64::from(max_invalid_percent) {
        let first = s
            .samples
            .iter()
            .find(|x| !x.unsupported)
            .map_or("", |x| x.reason.as_str());
        return Err(format!(
            "not a usable list: {} rules, {} invalid lines (first: {first})",
            s.rules, s.invalid
        ));
    }
    Ok(Inspected { rules, not_plain })
}

/// REQ: FLT-020 — why `rule` is more than a mirror from the built-in table may say: it can only
/// block names, spelled out (`$denyallow` and `$dnstype` only narrow a block), and not a whole one
/// of the largest top-level domains.
fn beyond_plain_block(rule: &Rule) -> Option<&'static str> {
    let m = &rule.modifiers;
    if rule.action != Action::Block {
        return Some("an exception rule");
    }
    let Pattern::Domain { name, .. } = &rule.pattern else {
        return Some("a regex rule");
    };
    if m.important || m.badfilter || !m.client.is_empty() || m.dnsrewrite.is_some() {
        return Some("a rule with a modifier other than $denyallow and $dnstype");
    }
    PROTECTED_SUFFIXES
        .contains(&name.as_str())
        .then_some("a rule for a whole top-level domain")
}

/// REQ: FLT-020 — the checks a copy from a built-in mirror passes on its own, without a stored copy
/// to compare with (the nightly test of the table).
///
/// # Errors
/// Why the copy would be refused.
pub fn check_built_in_copy(data: &[u8], max_invalid_percent: u8) -> Result<u64, String> {
    super::sanity_check(data)?;
    let found = inspect(data, max_invalid_percent)?;
    if found.rules == 0 {
        return Err("it has no rules".to_owned());
    }
    plain(&found)?;
    Ok(found.rules)
}

fn plain(found: &Inspected) -> Result<(), String> {
    match found.not_plain {
        Some((line, what)) => Err(format!(
            "it holds more than plain block rules (line {line}: {what})"
        )),
        None => Ok(()),
    }
}

/// What the checks make of a copy from another address than `url`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Copy {
    /// The stored content.
    Same,
    /// Up to 48 hours older than the stored copy, which stays.
    KeepStored,
    /// To store.
    Take(Facts),
    /// Much smaller or larger than the stored copy: only a Refresh now takes it.
    OtherSize(Facts, String),
    Refused(String),
}

/// What a copy is, for the metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Facts {
    pub(super) hash: String,
    pub(super) lines: u64,
    pub(super) rules: u64,
    pub(super) published: Option<u64>,
}

/// REQ: FLT-020 (ADR-337) — judges `data`, a copy from another address than the list's `url`,
/// against the stored copy (`meta`; `compare`: it is a copy of this list). `built_in`: the address
/// is from the built-in table. Blocking (it parses `data`).
pub(super) fn judge_copy(
    meta: &ListMeta,
    compare: bool,
    data: &[u8],
    built_in: bool,
    max_invalid_percent: u8,
    max_shrink_percent: u8,
    now: u64,
) -> Copy {
    if let Err(e) = super::sanity_check(data) {
        return Copy::Refused(e);
    }
    let found = match inspect(data, max_invalid_percent) {
        Ok(f) => f,
        Err(e) => return Copy::Refused(e),
    };
    if found.rules == 0 {
        return Copy::Refused("it has no rules".to_owned());
    }
    if built_in && let Err(e) = plain(&found) {
        return Copy::Refused(e);
    }
    let facts = Facts {
        hash: content_hash(data),
        lines: count_lines(data),
        rules: found.rules,
        published: publication(data, now),
    };
    if !compare {
        return Copy::Take(facts);
    }
    if meta.content_hash.as_deref() == Some(facts.hash.as_str()) {
        return Copy::Same;
    }
    if let Some(stored) = meta.published.filter(|p| *p <= now + FUTURE_SECS) {
        match facts.published {
            None => {
                return Copy::Refused(
                    "it has no publication date, and the stored copy has one".to_owned(),
                );
            }
            Some(new) if new < stored && stored - new <= LAG_SECS => return Copy::KeepStored,
            Some(new) if new < stored => return Copy::Refused(older_than(new, stored)),
            Some(_) => {}
        }
    }
    match meta.base_rules.or(meta.rules) {
        Some(stored) if other_size(stored, facts.rules, max_shrink_percent).is_some() => {
            let why = other_size(stored, facts.rules, max_shrink_percent).unwrap_or_default();
            Copy::OtherSize(facts, why)
        }
        _ => Copy::Take(facts),
    }
}

/// Why `new` rules against `stored` is too different for a copy that isn't from the list's `url`.
fn other_size(stored: u64, new: u64, max_shrink_percent: u8) -> Option<String> {
    let keep = 100 - u64::from(max_shrink_percent.min(100));
    if new.saturating_mul(100) < stored.saturating_mul(keep) {
        return Some(format!(
            "it has far fewer rules than the stored copy ({new} against {stored})"
        ));
    }
    (stored >= GROWTH_MIN_RULES && new > stored.saturating_mul(2)).then(|| {
        format!("it has more than twice the rules of the stored copy ({new} against {stored})")
    })
}

/// "its copy is older", with both dates.
pub(super) fn older_than(new: u64, stored: u64) -> String {
    format!(
        "its copy is older than the stored one (published {}, stored {})",
        utc(new),
        utc(stored)
    )
}

/// REQ: FLT-020 — when the list says it was published (unix seconds): a `Last modified:` line, else
/// a `Version:` line that is a date, among its header comments. A date more than a day ahead of
/// `now` is ignored; one less than that ahead counts as `now`, so no copy is ever newer than the
/// moment it was seen.
pub(super) fn publication(data: &[u8], now: u64) -> Option<u64> {
    let mut version = None;
    for line in data.split(|&b| b == b'\n').take(HEADER_LINES) {
        let line = String::from_utf8_lossy(line);
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some(comment) = line.strip_prefix('!').or_else(|| line.strip_prefix('#')) else {
            break;
        };
        let Some((key, value)) = comment.trim_start_matches(['!', '#']).split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("last modified") {
            if let Some(t) = date_time(value.trim()) {
                return ahead(t, now);
            }
        } else if key.eq_ignore_ascii_case("version") && version.is_none() {
            let value = value.trim();
            version = date_time(value).or_else(|| version_date(value));
        }
    }
    version.and_then(|t| ahead(t, now))
}

fn ahead(t: u64, now: u64) -> Option<u64> {
    (t <= now.saturating_add(FUTURE_SECS)).then(|| t.min(now))
}

/// `31 Dec 2026 07:54 UTC`, or `2026-12-31T07:54:00Z` and its variants (a space, no seconds, an
/// offset).
#[allow(clippy::many_single_char_names)] // the parts of a date, by their usual letters
fn date_time(s: &str) -> Option<u64> {
    let mut words = s.split_ascii_whitespace();
    let mut first = words.next()?;
    let mut joined_time = None;
    if first.contains('-')
        && let Some((date, time)) = first.split_once('T')
    {
        first = date;
        joined_time = Some(time);
    }
    let (y, m, d) = if let Some((y, rest)) = first.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)
    } else {
        let d = first.parse().ok()?;
        let name = words.next()?.get(..3)?.to_ascii_lowercase();
        let m = 1 + [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ]
        .iter()
        .position(|n| *n == name)?;
        (words.next()?.parse().ok()?, u32::try_from(m).ok()?, d)
    };
    let time = joined_time.or_else(|| words.next()).unwrap_or("00:00");
    let (time, mut zone) = match time.find(['Z', '+', '-']) {
        Some(i) => time.split_at(i),
        None => (time, ""),
    };
    if zone.is_empty() {
        zone = words.next().unwrap_or("");
    }
    let mut parts = time.split(':');
    let h: u64 = parts.next()?.parse().ok()?;
    let min: u64 = parts.next()?.parse().ok()?;
    let secs: u64 = parts
        .next()
        .map_or(Some(0), |s| s.split('.').next()?.parse().ok())?;
    if h > 23 || min > 59 || secs > 60 {
        return None;
    }
    let local = days_since_epoch(y, m, d)? * 86_400 + h * 3600 + min * 60 + secs;
    match zone {
        "" | "Z" | "UTC" | "GMT" => Some(local),
        other => {
            let (sign, rest) = other.split_at_checked(1)?;
            let (oh, om) = rest.split_once(':').or_else(|| rest.split_at_checked(2))?;
            let off = oh.parse::<u64>().ok()?.min(14) * 3600 + om.parse::<u64>().ok()?.min(59) * 60;
            match sign {
                "+" => local.checked_sub(off),
                "-" => local.checked_add(off),
                _ => None,
            }
        }
    }
}

/// `2026.1231.0754.10` (year, month and day, time) or `202612310754`.
fn version_date(s: &str) -> Option<u64> {
    let mut parts = s.split('.');
    let first = parts.next()?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (y, md, hm) = if first.len() == 4 {
        (first, parts.next()?, parts.next()?)
    } else if first.len() == 12 || first.len() == 14 {
        (first.get(..4)?, first.get(4..8)?, first.get(8..12)?)
    } else {
        return None;
    };
    if md.len() != 4 || hm.len() != 4 || ![y, md, hm].iter().all(|p| digits(p)) {
        return None;
    }
    let (h, min): (u64, u64) = (hm.get(..2)?.parse().ok()?, hm.get(2..)?.parse().ok()?);
    let days = days_since_epoch(
        y.parse().ok()?,
        md.get(..2)?.parse().ok()?,
        md.get(2..)?.parse().ok()?,
    )?;
    (h < 24 && min < 60).then_some(days * 86_400 + h * 3600 + min * 60)
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar, 2000 to 2200.
fn days_since_epoch(y: u64, m: u32, d: u32) -> Option<u64> {
    if !(2000..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// `2026-12-31 07:54 UTC`.
#[allow(clippy::many_single_char_names)] // the calendar arithmetic's usual letters
pub(super) fn utc(t: u64) -> String {
    let z = t / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let (h, min) = (t % 86_400 / 3600, t % 3600 / 60);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 31 Dec 2026 07:54 UTC.
    const T: u64 = 1_798_703_640;
    const NOW: u64 = T + 7 * 3600;

    /// REQ: FLT-020 — the header lines lists use, the date a day ahead or more ignored, and nothing
    /// read past the header.
    #[test]
    fn flt_020_publication_dates() {
        for header in [
            "! Title: x\n! Last modified: 31 Dec 2026 07:54 UTC\n! Version: 2026.1230.0000.01\n",
            "[Adblock Plus]\r\n! Last modified: 31 Dec 2026 07:54 UTC\r\n",
            "# Last modified: 31 December 2026 07:54 UTC\n0.0.0.0 a.example\n",
            "! Version: 2026.1231.0754.10\n||a.example^\n",
            "! Version: 202612310754\n",
            "! Last modified: 2026-12-31T07:54:00Z\n",
            "! Last modified: 2026-12-31 07:54 UTC\n",
            "! Last modified: 2026-12-31T08:54:00+01:00\n",
            "! Last modified: today\n! Version: 2026.1231.0754.10\n",
        ] {
            assert_eq!(publication(header.as_bytes(), NOW), Some(T), "{header:?}");
        }
        for header in [
            "",
            "||a.example^\n! Last modified: 31 Dec 2026 07:54 UTC\n",
            "! Version: 1.2.3\n",
            "! Version: 2026.1331.0754\n",
            "! Last modified: 31 Dec 2026 07:54 CET\n",
            "! Last modified: 1 Jan 2099 00:00 UTC\n",
        ] {
            assert_eq!(publication(header.as_bytes(), NOW), None, "{header:?}");
        }
        // Less than a day ahead (a clock a little behind): counts as now.
        let soon = b"! Last modified: 31 Dec 2026 07:54 UTC\n";
        assert_eq!(publication(soon, T - 3600), Some(T - 3600));
        assert_eq!(utc(T), "2026-12-31 07:54 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
    }

    /// REQ: FLT-020 — a built-in mirror's copy holds block rules only; `$denyallow` and `$dnstype`
    /// narrow one and are fine, and so is a small top-level domain.
    #[test]
    fn flt_020_built_in_copies_hold_plain_block_rules_only() {
        for ok in [
            "||ads.example^\n",
            "0.0.0.0 ads.example\n",
            "*.ads.example\n",
            "||zip^\n",
            "||top^$denyallow=good.top\n",
            "||ads.example^$dnstype=AAAA\n",
            "||ads.example^\n##.banner\n",
        ] {
            assert!(check_built_in_copy(ok.as_bytes(), 50).is_ok(), "{ok:?}");
        }
        for (bad, why) in [
            ("@@||ok.example^", "an exception rule"),
            ("/./", "a regex rule"),
            ("^ads[0-9]+$", "a regex rule"),
            ("||a.example^$important", "a modifier"),
            ("||a.example^$badfilter", "a modifier"),
            ("||a.example^$client=10.0.0.1", "a modifier"),
            ("||a.example^$dnsrewrite=192.0.2.1", "a modifier"),
            ("||com^", "top-level domain"),
            ("||net^$denyallow=a.net", "top-level domain"),
            ("*.org", "top-level domain"),
            ("0.0.0.0 arpa", "top-level domain"),
            ("com", "top-level domain"),
        ] {
            let text = format!("||x.example^\n{bad}\n");
            let e = check_built_in_copy(text.as_bytes(), 50).unwrap_err();
            assert!(e.contains(why) && e.contains("line 2"), "{bad}: {e}");
            assert!(!e.contains("example"), "no text of the line: {e}");
        }
        assert_eq!(
            check_built_in_copy(b"# nothing here\n", 50).unwrap_err(),
            "it has no rules"
        );
        assert!(check_built_in_copy(b"<html>", 50).is_err());
    }

    fn rules(n: usize) -> String {
        let mut s = String::new();
        for i in 0..n {
            s.push_str("||n");
            s.push_str(&i.to_string());
            s.push_str(".example^\n");
        }
        s
    }

    fn stored(rules: u64, published: Option<u64>) -> ListMeta {
        ListMeta {
            content_hash: Some("stored".into()),
            rules: Some(rules),
            published,
            ..ListMeta::default()
        }
    }

    fn judged(meta: &ListMeta, text: &str) -> Copy {
        judge_copy(meta, true, text.as_bytes(), true, 50, 50, NOW)
    }

    /// REQ: FLT-020 — never older, never much smaller or larger; nothing is compared with a copy of
    /// another list.
    #[test]
    fn flt_020_a_copy_is_compared_with_the_stored_one() {
        let dated = |when: &str, n| format!("! Last modified: {when}\n{}", rules(n));
        let take = |c: Copy| matches!(c, Copy::Take(_));
        let meta = stored(2000, Some(T));
        assert!(take(judged(&meta, &dated("31 Dec 2026 07:54 UTC", 2000))));
        assert!(take(judged(&meta, &dated("31 Dec 2026 09:00 UTC", 1000))));
        assert!(take(judged(&meta, &dated("31 Dec 2026 09:00 UTC", 4000))));
        assert_eq!(
            judged(&meta, &dated("30 Dec 2026 07:54 UTC", 10)),
            Copy::KeepStored
        );
        assert_eq!(
            judged(&meta, &dated("29 Dec 2026 07:54 UTC", 2000)),
            Copy::KeepStored,
            "48 hours is lag"
        );
        let Copy::Refused(e) = judged(&meta, &dated("28 Dec 2026 07:54 UTC", 2000)) else {
            panic!("three days older");
        };
        assert!(e.contains("older than the stored one"), "{e}");
        for undated in [
            rules(2000),
            format!("! Last modified: 1 Jan 2099 00:00 UTC\n{}", rules(2000)),
        ] {
            let Copy::Refused(e) = judged(&meta, &undated) else {
                panic!("undated against a dated copy");
            };
            assert!(e.contains("no publication date"), "{e}");
        }
        assert!(take(judged(&stored(2000, None), &rules(2000))));
        for (n, word) in [(999, "far fewer"), (4001, "more than twice")] {
            let Copy::OtherSize(_, e) = judged(&meta, &dated("31 Dec 2026 09:00 UTC", n)) else {
                panic!("{n}");
            };
            assert!(e.contains(word), "{e}");
        }
        // A short list may grow, and may not lose most of its rules either.
        assert!(take(judged(&stored(10, None), &rules(100))));
        assert!(matches!(
            judged(&stored(10, None), &rules(4)),
            Copy::OtherSize(..)
        ));
        // Another list's copy (the url was changed): nothing to compare with.
        assert!(take(judge_copy(
            &meta,
            false,
            rules(3).as_bytes(),
            true,
            50,
            50,
            NOW
        )));
        // The stored content itself.
        let text = dated("1 Dec 2026 07:54 UTC", 5);
        let same = ListMeta {
            content_hash: Some(content_hash(text.as_bytes())),
            ..meta
        };
        assert_eq!(judged(&same, &text), Copy::Same);
    }

    #[test]
    fn flt_020_hosts_are_named_without_credentials() {
        assert_eq!(host_of("https://u:p@h.example:8/x?y"), "h.example:8");
        assert_eq!(host_of("https://gitlab.com/a/b"), "gitlab.com");
    }
}
