//! Unix time, as the files, the API and the metrics have it: a time before
//! 1970 is 0.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const HOUR_MS: u64 = 3600 * 1000;
pub const DAY_MS: u64 = 24 * HOUR_MS;

/// How long after 1970 `t` is.
pub fn unix(t: SystemTime) -> Duration {
    t.duration_since(UNIX_EPOCH).unwrap_or_default()
}

pub fn unix_ms(t: SystemTime) -> u64 {
    unix(t).as_millis() as u64
}

pub fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

/// A time in a JSON file, in milliseconds (`#[serde(with = "ms")]`).
pub mod ms {
    use super::*;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &SystemTime, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(unix_ms(*t))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SystemTime, D::Error> {
        Ok(UNIX_EPOCH + Duration::from_millis(u64::deserialize(d)?))
    }
}
