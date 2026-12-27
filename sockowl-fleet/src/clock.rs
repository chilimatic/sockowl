//! The wall clock of fleet code.
//!
//! Without the cargo feature `test-clock`, [`now`] is exactly
//! `SystemTime::now()`. With it, [`now`] adds a signed offset in
//! milliseconds, read once from the environment variable
//! [`OFFSET_ENV`]. The multi-node harness sets it per node to test clock
//! skew: time namespaces do not move the wall clock.
//!
//! A bad value stops the process with a panic: a test that asks for skew
//! and silently runs without it proves nothing.

use std::time::{Duration, SystemTime};

/// The environment variable with the offset in milliseconds, for example
/// `-1500` or `90000`.
pub const OFFSET_ENV: &str = "SOCKOWL_TEST_CLOCK_OFFSET_MS";

/// The current wall clock time, with the test offset if the feature
/// `test-clock` is on.
pub fn now() -> SystemTime {
    #[cfg(feature = "test-clock")]
    {
        static OFFSET: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        let ms = *OFFSET.get_or_init(|| {
            let v = std::env::var(OFFSET_ENV).ok();
            parse_offset(v.as_deref()).unwrap_or_else(|e| panic!("{OFFSET_ENV}: {e}"))
        });
        shift(SystemTime::now(), ms)
    }
    #[cfg(not(feature = "test-clock"))]
    {
        SystemTime::now()
    }
}

/// The offset from the value of [`OFFSET_ENV`]: no value is 0.
pub fn parse_offset(value: Option<&str>) -> Result<i64, String> {
    match value {
        None => Ok(0),
        Some(v) => v
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("not a whole number of milliseconds: {v:?}")),
    }
}

/// `t` moved by `ms` milliseconds; positive is later.
pub fn shift(t: SystemTime, ms: i64) -> SystemTime {
    let d = Duration::from_millis(ms.unsigned_abs());
    if ms >= 0 { t + d } else { t - d }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        assert_eq!(parse_offset(None), Ok(0));
        assert_eq!(parse_offset(Some("0")), Ok(0));
        assert_eq!(parse_offset(Some("1500")), Ok(1500));
        assert_eq!(parse_offset(Some("-90000")), Ok(-90_000));
        assert_eq!(parse_offset(Some(" 7 ")), Ok(7));
        assert!(parse_offset(Some("")).is_err());
        assert!(parse_offset(Some("1.5")).is_err());
        assert!(parse_offset(Some("10s")).is_err());
        assert!(parse_offset(Some("99999999999999999999")).is_err());
    }

    #[test]
    fn shift_both_ways() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        assert_eq!(shift(t, 1500), t + Duration::from_millis(1500));
        assert_eq!(shift(t, -1500), t - Duration::from_millis(1500));
        assert_eq!(shift(t, 0), t);
    }

    #[cfg(not(feature = "test-clock"))]
    #[test]
    fn no_offset_without_feature() {
        let a = SystemTime::now();
        let n = now();
        assert!(n >= a && n.duration_since(a).unwrap() < Duration::from_secs(5));
    }
}
