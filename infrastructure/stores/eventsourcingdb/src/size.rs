//! The size limit of an event in `EventSourcingDB`: at most 64 KiB as the database stores it, including its hash.
//! The limit is fixed; a larger event is refused with `event-too-large` and none of the events of its write is
//! stored. The deciders that write values of unbounded size, a credential or a presentation, check with
//! [`EventSize`] before they decide, so that a value that cannot be kept is refused with an error of its own instead
//! of failing the write.
//!
//! The same check refuses an event nested deeper than `serde_json` parses, or with a member name it reserves. The database would store it, but the client
//! could never read it back: the projections would stop at it and the context would not start again.

use architecturekit::{Event, Events, Subject};
use serde::Serialize;

/// The most an event may take as `EventSourcingDB` stores it, including its hash.
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// What the database adds to an event besides its data, source, subject and type: its ID, time, hashes and the
/// names of its fields. Measured as 348 bytes with `EventSourcingDB` 1.3.0 for an event ID of one digit; the rest
/// covers longer IDs.
const ADDED_BYTES: usize = 512;

/// Whether an event fits into the database, for events written with one source.
#[derive(Clone, Debug)]
pub struct EventSize {
    source_bytes: usize,
}

impl EventSize {
    /// For the events of a store that writes them with `source`.
    #[must_use]
    pub fn new(source: &str) -> Self {
        Self {
            source_bytes: source.len(),
        }
    }

    /// Whether `event` on `subject` fits into the database and can be read back from it.
    #[must_use]
    pub fn fits<E: Event + Serialize>(&self, subject: &Subject, event: &E) -> bool {
        self.bytes(subject, event) <= MAX_EVENT_BYTES && can_be_read_back(event)
    }

    /// How many bytes `event` on `subject` takes as stored, at most.
    #[must_use]
    pub fn bytes<E: Event + Serialize>(&self, subject: &Subject, event: &E) -> usize {
        stored_json_bytes(event) + self.source_bytes + subject.as_str().len() + E::EVENT_TYPE.len() + ADDED_BYTES
    }

    /// Whether every one of `events`, variants of an enum of events, fits into the database on `subject` and can be
    /// read back from it.
    #[must_use]
    pub fn all_fit<E: Events>(&self, subject: &Subject, events: &[E]) -> bool {
        events.iter().all(|event| {
            // Encoding the data cannot fail: the store encodes it the same way when it writes it.
            let data = event.to_data().unwrap_or_default();
            stored_json_bytes(&data)
                + self.source_bytes
                + subject.as_str().len()
                + event.event_type().len()
                + ADDED_BYTES
                <= MAX_EVENT_BYTES
                && can_be_read_back(&data)
        })
    }
}

/// How the names begin with which `serde_json` marks values of its own. Parsing an object whose first member has such a
/// name fails or replaces the object, and the database returns the members of an object sorted by name.
const RESERVED_NAME: &str = r#""$serde_json::private::"#;

/// Whether `serde_json` parses what it writes for `value`. It writes any depth, but parses at most 127 levels. A string
/// that quotes a reserved name is refused as well, which spares looking at every member.
fn can_be_read_back(value: &impl Serialize) -> bool {
    serde_json::to_string(value)
        .is_ok_and(|json| !json.contains(RESERVED_NAME) && serde_json::from_str::<serde_json::Value>(&json).is_ok())
}

/// The length of `value` as JSON the way the database stores it: as `serde_json` writes it, but with `<`, `>` and `&`
/// written as escapes of six bytes, as Go's `encoding/json` does, and likewise U+2028 and U+2029.
fn stored_json_bytes(value: &impl Serialize) -> usize {
    // Serializing the data of an event cannot fail: the store serializes it the same way when it writes it.
    let json = serde_json::to_string(value).unwrap_or_default();
    let escaped: usize = json
        .chars()
        .map(|character| match character {
            '<' | '>' | '&' => 5,
            '\u{2028}' | '\u{2029}' => 3,
            _ => 0,
        })
        .sum();
    json.len() + escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn counts_the_escapes_of_go() {
        assert_eq!(stored_json_bytes(&json!({ "x": "a" })), 9);
        assert_eq!(stored_json_bytes(&json!({ "x": "<" })), 14);
        assert_eq!(stored_json_bytes(&json!({ "x": "\u{2028}" })), 14);
        assert_eq!(stored_json_bytes(&json!({ "x": "é" })), 10);
    }

    #[test]
    fn refuses_what_is_nested_too_deep_to_be_read_back() {
        let nested = |levels: usize| (0..levels).fold(json!(1), |inner, _| json!([inner]));
        assert!(can_be_read_back(&nested(127)));
        assert!(!can_be_read_back(&nested(128)));
    }

    #[test]
    fn refuses_members_named_as_those_of_serde_json() {
        assert!(can_be_read_back(&json!({ "a": 1, "$serde_json": 5 })));
        assert!(!can_be_read_back(
            &json!({ "a": 1, "$serde_json::private::RawValue": 5 })
        ));
    }
}
