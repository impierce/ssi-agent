use crate::key::aggregate::KeyReference;
use cqrs_es::DomainEvent;
use serde::{Deserialize, Serialize};
use strum::Display;

/// What happened to a key. A key's events are one of `KeyCreated` and `KeyImported`, then at most one
/// `KeyDeletionStarted`, then at most one `KeyDeleted`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Display)]
pub enum KeyEvent {
    /// This instance created the key in its provider.
    KeyCreated { reference: KeyReference },
    /// The key already existed in its provider, and this instance recorded it. Stored as `KeyAdopted` before the
    /// operation was renamed.
    #[serde(alias = "KeyAdopted")]
    KeyImported { reference: KeyReference },
    /// The key is being deleted: it is no longer published, and stays recorded until its provider deleted it.
    KeyDeletionStarted,
    /// The key was deleted from its provider, and its label freed.
    KeyDeleted,
}

impl KeyEvent {
    /// The key this event records, or `None` when it records something else about the key.
    #[must_use]
    pub fn recorded(&self) -> Option<&KeyReference> {
        match self {
            Self::KeyCreated { reference } | Self::KeyImported { reference } => Some(reference),
            Self::KeyDeletionStarted | Self::KeyDeleted => None,
        }
    }
}

impl DomainEvent for KeyEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_import_stored_under_its_former_name_is_still_read() {
        let imported = KeyEvent::KeyImported {
            reference: crate::key::aggregate::tests::reference(),
        };
        let mut stored = serde_json::to_value(&imported).unwrap();
        let payload = stored.as_object_mut().unwrap().remove("KeyImported").unwrap();

        let read: KeyEvent = serde_json::from_value(json!({ "KeyAdopted": payload })).unwrap();

        assert_eq!(read, imported);
    }
}
