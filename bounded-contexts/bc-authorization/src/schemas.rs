//! The schemas of the events, which the store registers with `EventSourcingDB`: the data schemas of the events of the
//! model, by event type, in `schemas.json`. A test keeps the file equal to the model. The values in the events (the
//! authorization details and code challenge methods of `OpenID4VCI`, URLs) belong to other crates, whose types cannot
//! implement [`architecturekit::Schema`] here, so the schemas are written down rather than derived.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::LazyLock;

static SCHEMAS: LazyLock<HashMap<String, Value>> =
    LazyLock::new(|| serde_json::from_str(include_str!("schemas.json")).expect("`schemas.json` is a map of schemas"));

/// The schema of the data of `event_type`.
///
/// # Panics
///
/// If `schemas.json` has none, which a test rules out.
pub(crate) fn of(event_type: &str) -> Value {
    SCHEMAS
        .get(event_type)
        .cloned()
        .unwrap_or_else(|| panic!("`schemas.json` has no schema for `{event_type}`"))
}

/// Implements `Event` and `Schema` for an event struct, with its type and the schema of the model.
macro_rules! event {
    ($name:ident, $event_type:literal) => {
        impl architecturekit::Event for $name {
            const EVENT_TYPE: &'static str = $event_type;
        }

        impl architecturekit::Schema for $name {
            fn schema() -> serde_json::Value {
                crate::schemas::of($event_type)
            }
        }
    };
}

pub(crate) use event;

#[cfg(test)]
pub(crate) fn all() -> &'static HashMap<String, Value> {
    &SCHEMAS
}
