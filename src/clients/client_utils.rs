//! Normalizes backend log entries, labels, and timestamps into analyzer alerts.

use crate::json_utils::extract_json_object;
use crate::timeutil::{from_unix_nanos, now_utc, parse_rfc3339_utc, to_rfc3339};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

pub(super) fn parse_alert_value(raw: &str) -> Value {
    if let Ok(value) = serde_json::from_str::<Value>(raw) {
        return value;
    }

    if let Some(candidate) = extract_json_object(raw)
        && let Ok(value) = serde_json::from_str::<Value>(candidate)
    {
        return value;
    }

    json!({ "output": raw })
}

pub(super) fn with_metadata(
    mut alert: Value,
    labels: Map<String, Value>,
    ts: OffsetDateTime,
) -> Value {
    if let Some(obj) = alert.as_object_mut() {
        obj.insert("_labels".to_string(), Value::Object(labels));
        obj.insert("_timestamp".to_string(), Value::String(to_rfc3339(ts)));
    }
    alert
}

pub(super) fn from_loki_timestamp_ns(nanos_str: &str) -> OffsetDateTime {
    let timestamp_ns = nanos_str.parse::<i64>().unwrap_or(0);
    from_unix_nanos(i128::from(timestamp_ns)).unwrap_or_else(now_utc)
}

pub(super) fn from_rfc3339_or_now(value: Option<&str>) -> OffsetDateTime {
    value.and_then(parse_rfc3339_utc).unwrap_or_else(now_utc)
}
