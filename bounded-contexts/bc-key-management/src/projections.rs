//! The read models of the key management context (`model/key-management/read-models.esdm.yaml`), in memory, rebuilt
//! from the first event on every start. Each projection reads the subjects of one aggregate; a key takes its ID from
//! the subject of its event, and an event on any other subject below the same root is skipped.

use crate::key::KeyEvent;
use crate::key_providers::KeyProvidersEvent;
use crate::subjects::{KEYS, KEY_PROVIDERS};
use crate::values::{KeyProviderSettings, KeyProviderType, KeyReference};
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};

/// An item of `key-providers`: an added provider, with the event that added it, by which they are ordered.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyProviderItem {
    pub provider_type: KeyProviderType,
    pub name: String,
    pub settings: Option<KeyProviderSettings>,
    pub added_at: Revision,
}

/// `key-providers`: every added provider, by type. Development providers added under the `development` profile stay
/// in it under any other profile; the query leaves them out there.
#[derive(Debug)]
pub struct KeyProviders {
    pub(crate) view: InMemoryView<KeyProviderType, KeyProviderItem>,
}

impl Default for KeyProviders {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &KeyProviderItem| item.provider_type),
        }
    }
}

impl Projection for KeyProviders {
    type Event = KeyProvidersEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<KeyProvidersEvent>) -> Result<(), ViewError> {
        if event.subject != *KEY_PROVIDERS {
            return Ok(());
        }
        match &event.data {
            KeyProvidersEvent::Added(added) => {
                self.view.insert(
                    &event,
                    KeyProviderItem {
                        provider_type: added.provider_type,
                        name: added.name.clone(),
                        settings: added.settings.clone(),
                        added_at: event.id,
                    },
                )?;
            }
            KeyProvidersEvent::Removed(removed) => {
                self.view.delete(&removed.provider_type, &event);
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `keys`: a recorded key that is not deleted, with the event that recorded it, by which they are ordered.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyItem {
    pub id: String,
    pub reference: KeyReference,
    pub recorded_at: Revision,
}

/// `keys`: every recorded key that is not deleted, by ID.
#[derive(Debug)]
pub struct Keys {
    pub(crate) view: InMemoryView<String, KeyItem>,
}

impl Default for Keys {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &KeyItem| item.id.clone()),
        }
    }
}

impl Projection for Keys {
    type Event = KeyEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<KeyEvent>) -> Result<(), ViewError> {
        let Some(id) = KEYS.value(&event.subject, "key_id") else {
            return Ok(());
        };
        match event.data.recorded() {
            Some(reference) => {
                self.view.insert(
                    &event,
                    KeyItem {
                        id: id.to_string(),
                        reference: reference.clone(),
                        recorded_at: event.id,
                    },
                )?;
            }
            None => {
                self.view.delete(id, &event);
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
