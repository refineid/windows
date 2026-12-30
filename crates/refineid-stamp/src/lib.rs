// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The build stamp: calendar version `YY.M.D.HHMM`, where `HHMM` is the
//! UTC time of day of the stamp as one number, `hour * 100 + minute`, 0 to
//! 2359.
//!
//! The build environment passes the stamp in `REFINEID_VERSION` so every
//! artifact of one build carries the same instant; without it the stamp is
//! the UTC clock when the build script runs, which Cargo reruns only when an
//! input changes, so a plain incremental build keeps its first stamp. Build
//! scripts call [`Stamp::from_build_environment`].

use std::env::VarError;
use std::error::Error;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// The environment variable the build environment passes the stamp in.
pub const ENV: &str = "REFINEID_VERSION";

/// Gregorian month lengths in a common year.
const MONTHS_PER_YEAR: usize = 12;
const MONTH_LENGTHS: [u8; MONTHS_PER_YEAR] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const FEBRUARY: u8 = 2;
const LEAP_PERIOD: u16 = 4;
const CENTURY: u16 = 100;
const GREGORIAN_CYCLE: u16 = 400;
const YEAR_BASE: u16 = 2000;

fn days_in_month(year: u8, month: u8) -> Option<u8> {
    let days = *MONTH_LENGTHS.get(usize::from(month.checked_sub(1)?))?;
    let year = YEAR_BASE + u16::from(year);
    let leap = year.is_multiple_of(LEAP_PERIOD)
        && (!year.is_multiple_of(CENTURY) || year.is_multiple_of(GREGORIAN_CYCLE));
    Some(days + u8::from(month == FEBRUARY && leap))
}

/// Failure to obtain or parse a build [`Stamp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StampError {
    /// `REFINEID_VERSION` was set to a string that is not `YY.M.D.HHMM`.
    InvalidFormat(String),
    /// `REFINEID_VERSION` was set to non-Unicode bytes.
    NonUnicodeEnv,
    /// The system clock fell outside the representable calendar range (2000..=2255).
    ClockOutOfRange,
}

impl fmt::Display for StampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(text) => write!(f, "{ENV} must be YY.M.D.HHMM, found {text:?}"),
            Self::NonUnicodeEnv => write!(f, "{ENV} must be valid UTF-8"),
            Self::ClockOutOfRange => {
                write!(f, "system clock is outside the 2000..=2255 stamp range")
            }
        }
    }
}

impl Error for StampError {}

/// One build instant as calendar version components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    /// Years since 2000.
    year: u8,
    /// Month of the year, 1 to 12.
    month: u8,
    /// Day of the month, 1 to 31.
    day: u8,
    /// Hour of the UTC day, 0 to 23.
    hour: u8,
    /// Minute of the hour, 0 to 59.
    minute: u8,
}

/// UTC day length for Unix timestamps.
const SECONDS_PER_MINUTE: u64 = 60;

const SECONDS_PER_DAY: u64 = 86_400;
/// Minutes in an hour.
const MINUTES_PER_HOUR: u16 = 60;
/// Minutes in a day.
const MINUTES_PER_DAY: u16 = 24 * MINUTES_PER_HOUR;
/// Minutes in one step of the byte-sized time of day.
const MINUTES_PER_TIME_BYTE_STEP: u16 = 6;
/// The factor that places the hour before the minute in `HHMM`.
const HOUR_PLACE: u16 = 100;

impl Stamp {
    /// The stamp from `REFINEID_VERSION`, or the UTC clock when the
    /// variable is absent. Tells Cargo to rerun the build script when the
    /// variable changes.
    ///
    /// # Errors
    ///
    /// Returns [`StampError::InvalidFormat`] when `REFINEID_VERSION` is set
    /// to a string that is not `YY.M.D.HHMM`, [`StampError::NonUnicodeEnv`]
    /// when it is not valid UTF-8, or [`StampError::ClockOutOfRange`] when
    /// the fallback UTC clock is outside 2000..=2255.
    pub fn from_build_environment() -> Result<Self, StampError> {
        println!("cargo:rerun-if-env-changed={ENV}");
        match std::env::var(ENV) {
            Ok(text) => Self::parse(&text).ok_or(StampError::InvalidFormat(text)),
            Err(VarError::NotPresent) => Self::now(),
            Err(VarError::NotUnicode(_)) => Err(StampError::NonUnicodeEnv),
        }
    }

    /// Parses `YY.M.D.HHMM`; the time may be written with or without its
    /// leading zero.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().split('.');
        let year = parts.next()?.parse::<u8>().ok()?;
        let month = parts.next()?.parse::<u8>().ok()?;
        let day = parts.next()?.parse::<u8>().ok()?;
        let time = parts.next()?.parse::<u16>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let hour = u8::try_from(time / HOUR_PLACE).ok()?;
        let minute = u8::try_from(time % HOUR_PLACE).ok()?;
        ((1..=days_in_month(year, month)?).contains(&day)
            && u16::from(hour) < MINUTES_PER_DAY / MINUTES_PER_HOUR
            && u16::from(minute) < MINUTES_PER_HOUR)
            .then_some(Self {
                year,
                month,
                day,
                hour,
                minute,
            })
    }

    /// Calendar fields as used by the package, resource and INF.
    #[must_use]
    pub const fn date(self) -> (u8, u8, u8) {
        (self.year, self.month, self.day)
    }

    /// The time of day as one number, `hour * 100 + minute`.
    #[must_use]
    pub fn time_of_day(&self) -> u16 {
        u16::from(self.hour) * HOUR_PLACE + u16::from(self.minute)
    }

    /// The time of day in minutes since midnight, 0 to 1439.
    #[must_use]
    pub fn minute_of_day(&self) -> u16 {
        u16::from(self.hour) * MINUTES_PER_HOUR + u16::from(self.minute)
    }

    /// The time of day truncated to a byte for a field that holds no more:
    /// six-minute steps since midnight, 0 to 239.
    #[must_use]
    pub fn time_byte(&self) -> u8 {
        u8::try_from(self.minute_of_day() / MINUTES_PER_TIME_BYTE_STEP).unwrap_or(u8::MAX)
    }

    /// The stamp of the UTC clock now.
    ///
    /// # Errors
    ///
    /// Returns [`StampError::ClockOutOfRange`] when the system clock is
    /// before 2000 or after 2255.
    pub fn now() -> Result<Self, StampError> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StampError::ClockOutOfRange)?
            .as_secs();
        Self::from_unix_seconds(seconds)
    }

    fn from_unix_seconds(seconds: u64) -> Result<Self, StampError> {
        let (year, month, day) =
            civil_from_days(seconds / SECONDS_PER_DAY).ok_or(StampError::ClockOutOfRange)?;
        let second_of_day = seconds % SECONDS_PER_DAY;
        let minute_of_day = second_of_day / SECONDS_PER_MINUTE;
        Ok(Self {
            year,
            month,
            day,
            hour: u8::try_from(minute_of_day / u64::from(MINUTES_PER_HOUR))
                .map_err(|_| StampError::ClockOutOfRange)?,
            minute: u8::try_from(minute_of_day % u64::from(MINUTES_PER_HOUR))
                .map_err(|_| StampError::ClockOutOfRange)?,
        })
    }
}

impl fmt::Display for Stamp {
    /// `YY.M.D.HHMM`, the time as one number without a leading zero, as
    /// every version field that carries it reads a plain integer.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.year,
            self.month,
            self.day,
            self.time_of_day()
        )
    }
}

/// Walk only the representable years using the same month lengths as the parser.
fn civil_from_days(days: u64) -> Option<(u8, u8, u8)> {
    // UTC days from the Unix epoch to January 1 of YEAR_BASE.
    const BASE_DAY: u64 = 10_957;
    let mut remaining = days.checked_sub(BASE_DAY)?;
    for year in 0..=u8::MAX {
        for month in 1..=u8::try_from(MONTHS_PER_YEAR).ok()? {
            let days = u64::from(days_in_month(year, month)?);
            if remaining < days {
                return Some((year, month, u8::try_from(remaining + 1).ok()?));
            }
            remaining -= days;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Stamp, StampError};

    #[test]
    fn unix_seconds_give_calver_components() {
        const LEAP_DAY_2000: u64 = 951_782_400;
        const OCTOBER_SAMPLE_2026: u64 = 1_791_672_678;
        const LAST_SECOND_2099: u64 = 4_102_444_799;
        assert_eq!(
            Stamp::from_unix_seconds(LEAP_DAY_2000)
                .expect("2000-02-29")
                .to_string(),
            "0.2.29.0"
        );
        assert_eq!(
            Stamp::from_unix_seconds(OCTOBER_SAMPLE_2026)
                .expect("2026-10-10")
                .to_string(),
            "26.10.10.2251"
        );
        assert_eq!(
            Stamp::from_unix_seconds(LAST_SECOND_2099)
                .expect("2099-12-31")
                .to_string(),
            "99.12.31.2359"
        );
        assert_eq!(
            Stamp::from_unix_seconds(0),
            Err(StampError::ClockOutOfRange)
        );
        assert_eq!(
            Stamp::from_unix_seconds(u64::MAX),
            Err(StampError::ClockOutOfRange)
        );
    }

    #[test]
    fn parse_accepts_four_components_with_a_time_of_day_only() {
        const LAST_MINUTE_HHMM: u16 = 2359;
        const STAMP: Stamp = Stamp {
            year: 26,
            month: 10,
            day: 10,
            hour: 9,
            minute: 5,
        };
        assert_eq!(Stamp::parse(" 26.10.10.905\n"), Some(STAMP));
        assert_eq!(Stamp::parse("26.10.10.0905"), Some(STAMP));
        assert_eq!(
            Stamp::parse("26.10.10.2359").map(|s| s.time_of_day()),
            Some(LAST_MINUTE_HHMM)
        );
        assert_eq!(Stamp::parse("26.10.10"), None);
        assert_eq!(Stamp::parse("26.10.10.905.1"), None);
        assert_eq!(Stamp::parse("26.10.10.2400"), None);
        assert_eq!(Stamp::parse("26.10.10.1260"), None);
        assert_eq!(Stamp::parse("26.0.10.905"), None);
        assert_eq!(Stamp::parse("26.13.10.905"), None);
        assert_eq!(Stamp::parse("26.10.0.905"), None);
        assert_eq!(Stamp::parse("26.10.32.905"), None);
        assert_eq!(Stamp::parse("1.0.0.0-beta"), None);
    }

    #[test]
    fn only_real_calendar_days_can_be_stamped() {
        assert!(Stamp::parse("24.2.29.0").is_some());
        assert!(Stamp::parse("100.2.29.0").is_none());
        assert!(Stamp::parse("26.2.29.0").is_none());
        assert!(Stamp::parse("26.4.31.0").is_none());
    }

    #[test]
    fn the_time_byte_counts_six_minute_steps() {
        const NOON_STEP: u8 = 120;
        const LAST_STEP: u8 = 239;
        const LAST_MINUTE_INDEX: u16 = 1439;
        let midnight = Stamp::parse("26.10.18.0").expect("parses");
        let late = Stamp::parse("26.10.18.2359").expect("parses");
        let noon = Stamp::parse("26.10.18.1200").expect("parses");
        assert_eq!(midnight.time_byte(), 0);
        assert_eq!(noon.time_byte(), NOON_STEP);
        assert_eq!(late.time_byte(), LAST_STEP);
        assert_eq!(late.minute_of_day(), LAST_MINUTE_INDEX);
    }
}
