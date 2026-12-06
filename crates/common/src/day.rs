//! Calendar days for configuration values: a deadline written as `YYYY-MM-DD`, and a unix
//! time shown as one. UTC, proleptic Gregorian, no dependency.

/// A deadline: `YYYY-MM-DD` (00:00 UTC of that day) or unix seconds. `None` for anything
/// else, including a day that does not exist.
pub fn parse_deadline(raw: &str) -> Option<u64> {
    if !raw.is_empty() && raw.len() <= 12 && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse().ok();
    }
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |s: &str| s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse::<i64>().ok()).flatten();
    let (y, m, d) = (number(&raw[..4])?, number(&raw[5..7])?, number(&raw[8..])?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(m - 1) as usize];
    if d > days_in_month {
        return None;
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u64::try_from((era * 146_097 + doe - 719_468) * 86_400).ok()
}

/// `YYYY-MM-DD` (UTC) of a unix time.
pub fn format_day(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_convert_both_ways() {
        for (day, unix) in [("1970-01-01", 0u64), ("2000-02-29", 951_782_400), ("2026-12-06", 1_796_515_200), ("2100-03-01", 4_107_542_400)] {
            assert_eq!(parse_deadline(day), Some(unix), "{day}");
            assert_eq!(format_day(unix), day);
            assert_eq!(format_day(unix + 86_399), day);
        }
        assert_eq!(parse_deadline("1801440000"), Some(1_801_440_000));
        for junk in ["", "soon", "2027-02-30", "2100-02-29", "2027-13-01", "27-02-01", "2027/02/01", "2027-02-01T00:00", "-5", "99999999999999", "1969-12-31"] {
            assert_eq!(parse_deadline(junk), None, "{junk:?}");
        }
    }
}
