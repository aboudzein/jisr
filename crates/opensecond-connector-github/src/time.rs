//! UTC ISO-8601 timestamp parsing and pluggable clock abstractions.

use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};

use opensecond_connector_core::Timestamp;

/// Time source used by [`GitHubConnector`](crate::GitHubConnector) for `received_at_utc`,
/// cursor checkpoints, and `Retry-After` / `X-RateLimit-Reset` arithmetic.
pub trait GitHubClock: Send + Sync + fmt::Debug {
    /// Returns the current UTC [`Timestamp`].
    fn now(&self) -> Timestamp;
}

/// Production wall-clock implementation backed by [`Timestamp::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemGitHubClock;

impl GitHubClock for SystemGitHubClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Thread-safe deterministic clock for offline unit and integration tests.
#[derive(Debug)]
pub struct ManualGitHubClock {
    unix_secs: AtomicI64,
}

impl ManualGitHubClock {
    /// Creates a manual clock initialized to `initial`.
    pub const fn new(initial: Timestamp) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.unix_secs()),
        }
    }

    /// Sets the clock to an exact UTC [`Timestamp`].
    pub fn set(&self, ts: Timestamp) {
        self.unix_secs.store(ts.unix_secs(), Ordering::SeqCst);
    }

    /// Advances (or rewinds) the clock by `secs` seconds and returns the updated timestamp.
    pub fn advance_secs(&self, secs: i64) -> Timestamp {
        let prev = self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        Timestamp::from_unix_secs(prev.saturating_add(secs))
    }
}

impl GitHubClock for ManualGitHubClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}

/// Parses an RFC 3339 / ISO-8601 timestamp (e.g., `"2026-12-06T12:34:56Z"`,
/// optional fractional seconds, or `±HH:MM` UTC offsets) into a UTC [`Timestamp`].
pub fn parse_iso8601_utc(input: &str) -> Option<Timestamp> {
    let trimmed = input.trim();
    if trimmed.len() < 20 {
        return None;
    }

    let bytes = trimmed.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i32 = trimmed[0..4].parse().ok()?;
    let month: u8 = trimmed[5..7].parse().ok()?;
    let day: u8 = trimmed[8..10].parse().ok()?;
    let hour: u8 = trimmed[11..13].parse().ok()?;
    let minute: u8 = trimmed[14..16].parse().ok()?;
    let second: u8 = trimmed[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs = parse_utc_offset_secs(rest)?;
    let base = Timestamp::from_ymdhms(year, month, day, hour, minute, second);
    Some(base.plus_secs(-offset_secs))
}

fn parse_utc_offset_secs(suffix: &str) -> Option<i64> {
    if suffix == "Z" || suffix == "z" {
        return Some(0);
    }
    let sign = if suffix.starts_with('+') {
        1_i64
    } else if suffix.starts_with('-') {
        -1_i64
    } else {
        return None;
    };

    let digits = &suffix[1..];
    if digits.len() != 5 || digits.as_bytes()[2] != b':' {
        return None;
    }
    let off_hour: i64 = digits[0..2].parse().ok()?;
    let off_min: i64 = digits[3..5].parse().ok()?;
    if !(0..=23).contains(&off_hour) || !(0..=59).contains(&off_min) {
        return None;
    }
    Some(sign * (off_hour * 3600 + off_min * 60))
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zulu_fractional_and_offsets() {
        let expected = Timestamp::from_ymdhms(2026, 12, 6, 14, 30, 5);
        assert_eq!(parse_iso8601_utc("2026-12-06T14:30:05Z"), Some(expected));
        assert_eq!(
            parse_iso8601_utc("2026-12-06T14:30:05.123456Z"),
            Some(expected)
        );
        assert_eq!(
            parse_iso8601_utc("2026-12-06T17:30:05+03:00"),
            Some(expected)
        );
        assert_eq!(
            parse_iso8601_utc("2026-12-06T09:30:05-05:00"),
            Some(expected)
        );
    }

    #[test]
    fn rejects_invalid_calendar_dates() {
        assert_eq!(parse_iso8601_utc("2025-02-29T00:00:00Z"), None);
        assert!(parse_iso8601_utc("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_iso8601_utc("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("2026-12-06T24:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("2026-12-06T12:00:00."), None);
        assert_eq!(parse_iso8601_utc("not-a-timestamp"), None);
    }

    #[test]
    fn manual_clock_tracks_time_deterministically() {
        let t0 = Timestamp::from_ymdhms(2026, 12, 6, 9, 0, 0);
        let clock = ManualGitHubClock::new(t0);
        assert_eq!(clock.now(), t0);
        let t1 = clock.advance_secs(45);
        assert_eq!(t1, t0.plus_secs(45));
        assert_eq!(clock.now(), t1);
        clock.set(t0);
        assert_eq!(clock.now(), t0);
    }
}
