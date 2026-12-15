//! Minimal dependency-free UTC timestamp primitive.
//!
//! Keeping time representation inside `opensecond-connector-core` as signed Unix epoch seconds
//! avoids pulling `chrono`, `time`, or `jiff` into the zero-I/O contract layer
//! while still giving deterministic tests, SQLite persistence, and Postgres
//! persistence one unambiguous, monotonic UTC integer representation.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Number of seconds in one canonical 24-hour UTC day.
pub const SECONDS_PER_DAY: i64 = 86_400;

/// UTC timestamp stored as signed Unix epoch seconds (`1970-01-01T00:00:00Z = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(i64);

impl Timestamp {
    /// Creates a timestamp from signed Unix epoch seconds.
    pub const fn from_unix_secs(secs: i64) -> Self {
        Self(secs)
    }

    /// Returns the underlying signed Unix epoch seconds.
    pub const fn unix_secs(self) -> i64 {
        self.0
    }

    /// Returns the current wall-clock UTC timestamp rounded down to whole seconds.
    pub fn now() -> Self {
        let secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
        };
        Self(secs)
    }

    /// Constructs a UTC midnight (`00:00:00Z`) timestamp from a proleptic Gregorian date.
    ///
    /// Uses Howard Hinnant's `days_from_civil` algorithm so callers and deterministic
    /// simulations can construct readable UTC dates with zero external dependencies.
    pub fn from_ymd(year: i32, month: u8, day: u8) -> Self {
        Self::from_ymdhms(year, month, day, 0, 0, 0)
    }

    /// Constructs a UTC timestamp from proleptic Gregorian calendar components.
    ///
    /// Out-of-range component fields are clamped to calendar bounds (`month` to
    /// `1..=12`, `day` to `1..=31`, `hour` to `0..=23`, `minute`/`second` to `0..=59`).
    pub fn from_ymdhms(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Self {
        let m = i64::from(month.clamp(1, 12));
        let d = i64::from(day.clamp(1, 31));
        let y = i64::from(year) - i64::from(m <= 2);
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;

        let h = i64::from(hour.min(23));
        let min = i64::from(minute.min(59));
        let sec = i64::from(second.min(59));

        Self(days * SECONDS_PER_DAY + h * 3600 + min * 60 + sec)
    }

    /// Returns a new timestamp shifted by `secs` seconds using saturating arithmetic.
    #[must_use]
    pub const fn plus_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Returns the signed elapsed seconds between `earlier` and `self` (`self - earlier`).
    pub const fn secs_since(self, earlier: Self) -> i64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Returns `true` if a deadline represented by `self` has expired at `now` (`self <= now`).
    pub const fn is_expired_at(self, now: Self) -> bool {
        self.0 <= now.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Howard Hinnant's civil_from_days algorithm (inverse of days_from_civil).
        let days = self.0.div_euclid(SECONDS_PER_DAY);
        let secs_of_day = self.0.rem_euclid(SECONDS_PER_DAY);
        let shifted_days = days + 719_468;
        let era = if shifted_days >= 0 {
            shifted_days
        } else {
            shifted_days - 146_096
        } / 146_097;
        let doe = shifted_days - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let base_year = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let month_prime = (5 * doy + 2) / 153;
        let day = doy - (153 * month_prime + 2) / 5 + 1;
        let month = month_prime + if month_prime < 10 { 3 } else { -9 };
        let year = base_year + i64::from(month <= 2);

        let hour = secs_of_day / 3600;
        let minute = (secs_of_day % 3600) / 60;
        let second = secs_of_day % 60;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        )
    }
}
