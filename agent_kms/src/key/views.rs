use crate::key::aggregate::{Key, KeyReference};
use crate::key::event::KeyEvent;
use cqrs_es::{EventEnvelope, View};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::QueryOperation;

/// One key, by its id. `reference` is `None` when there is no such key or it has been deleted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyView {
    pub reference: Option<KeyReference>,
}

impl View<Key> for KeyView {
    fn update(&mut self, event: &EventEnvelope<Key>) {
        match &event.payload {
            KeyEvent::KeyCreated { reference } | KeyEvent::KeyImported { reference } => {
                self.reference = Some(reference.clone());
            }
            KeyEvent::KeyDeletionStarted => {}
            KeyEvent::KeyDeleted => self.reference = None,
        }
    }
}

/// Every key that is recorded and not deleted, by id, in the order they were recorded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllKeysView {
    pub keys: IndexMap<String, KeyReference>,
    /// The keys among them that are being deleted: their provider has yet to delete them, and they aren't published
    /// again.
    #[serde(default)]
    pub deleting: IndexSet<String>,
}

impl AllKeysView {
    /// The id of the one view of all keys, as the CQRS component builders name it.
    pub const ID: &'static str = "all_keys";
}

impl View<Key> for AllKeysView {
    fn update(&mut self, event: &EventEnvelope<Key>) {
        match &event.payload {
            KeyEvent::KeyCreated { reference } | KeyEvent::KeyImported { reference } => {
                self.keys.insert(event.aggregate_id.clone(), reference.clone());
            }
            KeyEvent::KeyDeletionStarted => {
                self.deleting.insert(event.aggregate_id.clone());
            }
            KeyEvent::KeyDeleted => {
                self.keys.shift_remove(&event.aggregate_id);
                self.deleting.shift_remove(&event.aggregate_id);
            }
        }
    }
}

impl QueryOperation for AllKeysView {
    const OPERATION_NAME: &'static str = "kms.keys.list";
}
