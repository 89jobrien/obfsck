//! UTC timestamp helpers shared by the analyzer, log clients, API, and logging.
//!
//! Wraps the `time` crate so call sites do not repeat format descriptions or
//! fallible conversions.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

/// Current time in UTC.
pub(crate) fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Formats a timestamp as RFC 3339. Formatting a valid timestamp cannot fail,
/// so the empty-string fallback is never reached in practice.
pub(crate) fn to_rfc3339(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339).unwrap_or_default()
}

/// Formats a timestamp as `YYYY-MM-DDTHH:MM:SSZ` in UTC, the form VictoriaLogs
/// accepts for query bounds.
pub(crate) fn to_utc_query_timestamp(ts: OffsetDateTime) -> String {
    ts.to_offset(UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .unwrap_or_default()
}

/// Formats the current UTC time as `YYYY-MM-DD HH:MM:SS`, the form used in
/// cached alert and report timestamps.
pub(crate) fn display_utc_now() -> String {
    now_utc()
        .format(format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second]"
        ))
        .unwrap_or_default()
}

/// Current local time formatted for log file names, falling back to UTC when
/// the local offset cannot be determined.
pub(crate) fn local_file_stamp() -> String {
    OffsetDateTime::now_local()
        .unwrap_or_else(|_| now_utc())
        .format(format_description!(
            "[year]-[month]-[day]-[hour]-[minute]-[second]"
        ))
        .unwrap_or_default()
}

/// Parses an RFC 3339 string and normalizes it to UTC.
pub(crate) fn parse_rfc3339_utc(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .map(|ts| ts.to_offset(UtcOffset::UTC))
}

/// Builds a UTC timestamp from Unix nanoseconds. Returns `None` when the value
/// is outside the representable range.
pub(crate) fn from_unix_nanos(nanos: i128) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}
