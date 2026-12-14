//! `from` / `to` parameters (`spec/07` §1): RFC 3339 (`2026-10-03T12:00:00Z`, offsets
//! allowed) or relative to now (`-24h`, `-15m`, `-30s`, `-7d`, `now`). An RFC 3339 time is read
//! by the configuration's reader, so a day the calendar does not have is refused, not moved.

use telltale_config::Rfc3339Error;

/// Seconds since the Unix epoch for a time parameter, relative to `now_s`.
pub fn parse_time(text: &str, now_s: u64) -> Result<u64, String> {
    let t = text.trim();
    if t.is_empty() || t == "now" {
        return Ok(now_s);
    }
    if let Some(rel) = t.strip_prefix('-') {
        let (num, unit) =
            rel.split_at(rel.find(|c: char| !c.is_ascii_digit()).unwrap_or(rel.len()));
        let n: u64 = num
            .parse()
            .map_err(|_| format!("`{t}`: expected a number before the unit"))?;
        let secs = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => return Err(format!("`{t}`: unit must be s, m, h, or d")),
        };
        return Ok(now_s.saturating_sub(n.saturating_mul(secs)));
    }
    rfc3339(t)
        .map(|(secs, _)| secs)
        .map_err(|why| refused(t, why))
}

/// REQ: OBS-024 (T13.1) — an end time the request may leave to the endpoint's default: `None`
/// for no text, an empty one, or `now`, since whole-second `now` ([`parse_time`]) ends at the
/// start of the second the request is in and leaves out what was logged in it (issue #69).
/// Anything else is an exact end, as [`parse_time`] reads it.
pub fn parse_until(text: Option<&str>, now_s: u64) -> Result<Option<u64>, String> {
    match text.map(str::trim) {
        None | Some("" | "now") => Ok(None),
        Some(t) => parse_time(t, now_s).map(Some),
    }
}

/// REQ: OBS-033 — like [`parse_time`], in Unix milliseconds: an RFC 3339 time keeps its
/// milliseconds (a page cursor must not round to the second).
pub fn parse_time_ms(text: &str, now_ms: u64) -> Result<u64, String> {
    let t = text.trim();
    if let Ok((secs, ms)) = rfc3339(t) {
        return Ok(secs.saturating_mul(1000) + ms);
    }
    parse_time(t, now_ms / 1000).map(|s| {
        if s == now_ms / 1000 {
            now_ms
        } else {
            s.saturating_mul(1000)
        }
    })
}

/// REQ: OBS-033, FLT-005 (GitHub issue #200) — Unix seconds and the fraction's milliseconds of an
/// RFC 3339 time, read by the one reader the configuration uses
/// ([`telltale_config::parse_rfc3339_parts`]): a time has to exist. The API has no time before 1970.
fn rfc3339(text: &str) -> Result<(u64, u64), Rfc3339Error> {
    let (secs, ms) = telltale_config::parse_rfc3339_parts(text)?;
    u64::try_from(secs)
        .map(|secs| (secs, u64::from(ms)))
        .map_err(|_| Rfc3339Error::Form)
}

/// What a time parameter that is not a time says: the form that is expected, or what is wrong with
/// a time that has the form (a day the calendar does not have, a UTC offset past 23:59).
fn refused(t: &str, why: Rfc3339Error) -> String {
    match why {
        Rfc3339Error::Form => format!(
            "`{t}`: expected RFC 3339 time (2026-10-03T12:00:00Z) or a relative offset (-24h)"
        ),
        _ => format!("`{t}`: {why}"),
    }
}

/// RFC 3339 UTC with milliseconds for Unix microseconds.
pub fn format_us(us: u64) -> String {
    let secs = i64::try_from(us / 1_000_000).unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3600,
        sod / 60 % 60,
        sod % 60,
        us / 1000 % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_001_time_parameters() {
        let now = 1_791_072_000; // 2026-10-04T00:00:00Z
        assert_eq!(parse_time("now", now), Ok(now));
        assert_eq!(parse_time("-24h", now), Ok(now - 86_400));
        assert_eq!(parse_time("-15m", now), Ok(now - 900));
        assert_eq!(parse_time("-7d", now), Ok(now - 7 * 86_400));
        assert_eq!(parse_time("2026-10-04T00:00:00Z", now), Ok(now));
        assert_eq!(parse_time("2026-10-04T02:00:00+02:00", now), Ok(now));
        assert_eq!(parse_time("2026-10-03T23:00:00.123-01:00", now), Ok(now));
        for bad in [
            "-24x",
            "yesterday",
            "2026-13-01T00:00:00Z",
            "2026-10-04T00:00:00",
            "-h",
        ] {
            assert!(parse_time(bad, now).is_err(), "{bad}");
        }
        assert_eq!(format_us(1_791_072_000_123_456), "2026-10-04T00:00:00.123Z");
    }

    // REQ: OBS-024 (T13.1, issue #69) — an end time the endpoint may leave to its default: no text,
    // an empty or blank one, or `now` (spaces around it too) is `None`, so the simulation ends its
    // window at its own default (the request's second included); anything else is exact, read as
    // `parse_time` reads it, and a bad one is an error that names it. Both doors (`config_api`'s
    // `simulate_opts` and `POST /simulate`) go through this function.
    #[test]
    fn obs_024_parse_until_leaves_now_to_the_default() {
        let now = 1_791_072_000; // 2026-10-04T00:00:00Z
        for default in [
            None,
            Some(""),
            Some("  "),
            Some("now"),
            Some(" now "),
            Some("\tnow\n"),
        ] {
            assert_eq!(parse_until(default, now), Ok(None), "{default:?}");
        }
        assert_eq!(parse_until(Some("-1h"), now), Ok(Some(now - 3600)));
        assert_eq!(parse_until(Some(" -1h "), now), Ok(Some(now - 3600)));
        assert_eq!(parse_until(Some("-90s"), now), Ok(Some(now - 90)));
        assert_eq!(
            parse_until(Some("2026-10-04T00:00:00Z"), now),
            Ok(Some(now))
        );
        assert_eq!(
            parse_until(Some("2026-10-03T23:00:00-01:00"), now),
            Ok(Some(now))
        );
        for bad in ["yesterday", "-24x", "2026-13-01T00:00:00Z", "-h", "nowish"] {
            assert!(parse_until(Some(bad), now).is_err(), "{bad}");
        }
    }

    // REQ: OBS-033 — a page cursor keeps its milliseconds.
    #[test]
    fn obs_033_millisecond_times() {
        let now_ms = 1_791_072_000_500;
        assert_eq!(
            parse_time_ms("2026-10-04T00:00:00.123Z", now_ms),
            Ok(1_791_072_000_123)
        );
        assert_eq!(
            parse_time_ms("2026-10-04T00:00:00.1Z", now_ms),
            Ok(1_791_072_000_100)
        );
        assert_eq!(
            parse_time_ms("2026-10-04T00:00:00Z", now_ms),
            Ok(1_791_072_000_000)
        );
        assert_eq!(parse_time_ms("now", now_ms), Ok(now_ms));
        assert_eq!(parse_time_ms("-1h", now_ms), Ok(1_791_068_400_000));
        assert!(parse_time_ms("yesterday", now_ms).is_err());
    }

    /// Times that do not exist (issue #200), and a word of what the answer says of each.
    const NOT_A_TIME: &[(&str, &str)] = &[
        ("2026-02-30T00:00:00Z", "exist"),
        ("2026-02-31T00:00:00Z", "exist"),
        ("2024-02-30T00:00:00Z", "exist"),
        ("2025-02-29T00:00:00Z", "exist"),
        ("2100-02-29T00:00:00Z", "exist"),
        ("1900-02-29T00:00:00Z", "exist"),
        ("2026-04-31T00:00:00Z", "exist"),
        ("2026-06-31T00:00:00Z", "exist"),
        ("2026-09-31T00:00:00Z", "exist"),
        ("2026-11-31T00:00:00Z", "exist"),
        ("2026-00-10T00:00:00Z", "exist"),
        ("2026-13-10T00:00:00Z", "exist"),
        ("2026-10-00T00:00:00Z", "exist"),
        ("2026-10-32T00:00:00Z", "exist"),
        ("2026-02-31t00:00:00z", "exist"),
        ("2026-02-31 00:00:00Z", "exist"),
        ("2026-02-31T00:00:00.5+01:00", "exist"),
        ("2026-10-05T21:30:00+24:00", "offset"),
        ("2026-10-05T21:30:00-24:00", "offset"),
        ("2026-10-05T21:30:00+00:60", "offset"),
        ("2026-10-05T21:30:00+99:99", "offset"),
    ];

    /// REQ: OBS-033 (GitHub issue #200) — a time parameter that names a day the calendar does not
    /// have, or a UTC offset past 23:59, is a `400`-worthy error that says so, not another date.
    /// Every door that reads a time parameter says it: the plain one, the one with milliseconds (a
    /// page cursor) and the optional end.
    #[test]
    fn obs_033_time_parameters_refuse_times_that_do_not_exist() {
        let now = 1_791_072_000;
        for (bad, said) in NOT_A_TIME {
            for e in [
                parse_time(bad, now).unwrap_err(),
                parse_time_ms(bad, now * 1000).unwrap_err(),
                parse_until(Some(bad), now).unwrap_err(),
            ] {
                assert!(e.contains(bad) && e.contains(said), "{bad}: {e}");
            }
        }
        // A text that is no time at all keeps the old sentence.
        let e = parse_time("2026-10-04T00x00x00Z", now).unwrap_err();
        assert!(e.contains("expected RFC 3339"), "{e}");
    }

    fn is_leap(y: i64) -> bool {
        y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
    }

    fn month_days(y: i64, m: usize) -> i64 {
        match m {
            2 if is_leap(y) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    /// Days from 1970-01-01 to a date counted year by year and month by month (not the code's formula).
    fn counted_days(y: i64, m: usize, d: i64) -> i64 {
        let mut days = 0;
        for year in 1970..y {
            days += if is_leap(year) { 366 } else { 365 };
        }
        for month in 1..m {
            days += month_days(y, month);
        }
        days + d - 1
    }

    /// REQ: OBS-033 — everything that was a time stays the same instant (seconds, and the
    /// milliseconds of the fraction), in every spelling: the calendar check only refuses.
    #[test]
    fn obs_033_every_valid_time_keeps_its_instant() {
        let now = 1_791_072_000;
        let mut checked = 0u32;
        for year in [
            1971, 1972, 1999, 2000, 2001, 2004, 2024, 2025, 2026, 2038, 2100, 2399,
        ] {
            for month in 1..=12usize {
                for day in [1, 15, month_days(year, month) - 1, month_days(year, month)] {
                    let base = counted_days(year, month, day) * 86_400;
                    for (clock, secs) in [
                        ("00:00:00", 0),
                        ("12:34:56", 12 * 3600 + 34 * 60 + 56),
                        ("23:59:59", 86_399),
                        ("23:59:60", 86_400),
                    ] {
                        for (zone, offset) in [
                            ("Z", 0),
                            ("z", 0),
                            ("-00:00", 0),
                            ("+01:00", 3600),
                            ("-05:30", -(5 * 3600 + 1800)),
                            ("+23:59", 23 * 3600 + 59 * 60),
                            ("-23:59", -(23 * 3600 + 59 * 60)),
                        ] {
                            let want = u64::try_from(base + secs - offset).unwrap();
                            for sep in ["T", "t", " "] {
                                for (frac, ms) in
                                    [("", 0), (".5", 500), (".123", 123), (".9876", 987)]
                                {
                                    let text = format!(
                                        "{year:04}-{month:02}-{day:02}{sep}{clock}{frac}{zone}"
                                    );
                                    assert_eq!(parse_time(&text, now), Ok(want), "{text}");
                                    assert_eq!(
                                        parse_time_ms(&text, now * 1000),
                                        Ok(want * 1000 + ms),
                                        "{text}"
                                    );
                                    checked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 50_000, "{checked}");
        // The leap days, by name; the epoch; and a time before it, which the API has no number for.
        assert_eq!(parse_time("1970-01-01T00:00:00Z", now), Ok(0));
        assert!(parse_time("1969-12-31T23:59:59Z", now).is_err());
        for (text, want) in [
            ("2024-02-29T00:00:00Z", 1_709_164_800),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("2026-12-31T23:59:59Z", 1_798_761_599),
            (" 2026-10-05T21:30:00Z ", 1_791_235_800),
        ] {
            assert_eq!(parse_time(text, now), Ok(want), "{text}");
        }
    }

    /// REQ: OBS-033, FLT-005 — the API and the configuration read RFC 3339 times with one
    /// implementation: over a corpus of good and bad texts they agree on whether it is a time and on
    /// which instant (the API has no time before 1970).
    #[test]
    fn obs_033_the_api_and_the_configuration_read_the_same_times() {
        let mut corpus: Vec<String> = NOT_A_TIME.iter().map(|(t, _)| (*t).to_owned()).collect();
        corpus.extend(
            [
                "2024-02-29T00:00:00Z",
                "2000-02-29T00:00:00.25Z",
                "2026-12-31T23:59:60Z",
                "2026-10-05T21:30:00-23:59",
                "2026-10-05T21:30:00+23:59",
                "2026-10-05T21:30:00+0200",
                "2026-10-05T21:30:00",
                "2026-10-05T21x30x00Z",
                "2026-10-05T21:30x00Z",
                "2026-10-05T21:30:00+-1:00",
                "2026-10-05T21:30:00+1:00",
                "2026-10-05T21:30:00.Z",
                "2026-10-05T25:30:00Z",
                "2026-10-05T21:60:00Z",
                "2026-10-05T21:30:61Z",
                "2026-10-05",
                "tomorrow",
                "1969-12-31T23:59:59Z",
            ]
            .map(str::to_owned),
        );
        for text in &corpus {
            let api = parse_time(text, 0).ok();
            let config = telltale_config::parse_rfc3339(text).and_then(|s| u64::try_from(s).ok());
            assert_eq!(api, config, "{text}");
        }
    }
}
