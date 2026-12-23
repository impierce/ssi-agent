//! The read models of the identity context (`model/identity/read-models.esdm.yaml`), in memory, rebuilt from the first
//! event on every start. Each projection reads the subjects of one aggregate.

use crate::connection::ConnectionEvent;
use crate::document::{DocumentEvent, DocumentState};
use crate::profile::{Profile, ProfileEvent};
use crate::service::{ServiceEvent, ServiceState};
use crate::subjects::{CONNECTIONS, DOCUMENTS, PROFILE, SERVICES};
use crate::values::connection::{ConnectionDisplayProperties, PendingChanges, Validation};
use crate::PROFILE_ID;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};
use chrono::{DateTime, Utc};
use identity_kit::did::Did;

/// An item of `profiles`: the profile under its ID, with every field of its events.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileItem {
    pub id: String,
    pub profile: Profile,
}

/// `profiles`: the one profile, under `PROFILE-001`. An update before a creation, which this context does not write,
/// makes a profile with the updated field.
#[derive(Debug)]
pub struct Profiles {
    pub(crate) view: InMemoryView<String, ProfileItem>,
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &ProfileItem| item.id.clone()),
        }
    }
}

impl Projection for Profiles {
    type Event = ProfileEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ProfileEvent>) -> Result<(), ViewError> {
        if event.subject != *PROFILE {
            return Ok(());
        }
        self.view.upsert(PROFILE_ID, &event, |item| {
            item.id = PROFILE_ID.to_string();
            item.profile.apply(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `connections`: a connection with every field of its events, as the view by ID of the context before keeps
/// it, and as its view of all lists it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnectionItem {
    /// The ID of the subject.
    pub id: String,
    /// The ID the last event carried, which the query shows.
    pub connection_id: String,
    pub url: String,
    pub dids: Vec<Did>,
    pub validations: Vec<Validation>,
    pub display: Option<ConnectionDisplayProperties>,
    pub pending_changes: Option<PendingChanges>,
    pub first_interacted_at: Option<DateTime<Utc>>,
    pub last_interacted_at: Option<DateTime<Utc>>,
    /// Removed: the query by ID does not find it. An event after the removal does not clear it.
    pub deleted: bool,
    /// Listed by `get-all-connections`: since any event but `removed`, until `removed`.
    pub listed: bool,
    /// The event that listed the connection last, by which the list is ordered.
    pub listed_at: Option<Revision>,
}

/// `connections`: every connection that has an event, by the ID of its subject.
#[derive(Debug)]
pub struct Connections {
    pub(crate) view: InMemoryView<String, ConnectionItem>,
}

impl Default for Connections {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &ConnectionItem| item.id.clone()),
        }
    }
}

impl Projection for Connections {
    type Event = ConnectionEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ConnectionEvent>) -> Result<(), ViewError> {
        let Some(id) = CONNECTIONS.value(&event.subject, "connection_id") else {
            return Ok(());
        };
        let event_id = event.id;
        self.view.upsert(id, &event, |item| {
            item.id = id.to_string();
            if !matches!(event.data, ConnectionEvent::Removed(_)) && !item.listed {
                item.listed = true;
                item.listed_at = Some(event_id);
            }
            match &event.data {
                ConnectionEvent::Added(added) => {
                    item.connection_id.clone_from(&added.connection_id);
                    item.display.clone_from(&added.display);
                    item.url = added.url.to_string();
                    item.dids.clone_from(&added.dids);
                    item.validations.clone_from(&added.validations);
                    item.first_interacted_at = added.first_interacted_at;
                    item.last_interacted_at = added.last_interacted_at;
                }
                ConnectionEvent::Synced(synced) => {
                    item.connection_id.clone_from(&synced.connection_id);
                    item.pending_changes.clone_from(&synced.pending_changes);
                    item.last_interacted_at = synced.last_interacted_at;
                    item.validations.clone_from(&synced.validations);
                }
                ConnectionEvent::ChangesAccepted(accepted) => {
                    item.connection_id.clone_from(&accepted.connection_id);
                    item.display.clone_from(&accepted.display);
                    item.dids.clone_from(&accepted.dids);
                    item.last_interacted_at = accepted.last_interacted_at;
                    item.pending_changes.clone_from(&accepted.pending_changes);
                }
                ConnectionEvent::Removed(_) => {
                    item.deleted = true;
                    item.listed = false;
                }
            }
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `documents`: a document as the context before keeps it, with the event that created its item, by which
/// they are ordered.
#[derive(Clone, Debug, Default)]
pub struct DocumentItem {
    /// The ID of the subject.
    pub id: String,
    pub state: DocumentState,
    pub first_event: Option<Revision>,
}

/// `documents`: every document that has an event, by the ID of its subject.
#[derive(Debug)]
pub struct Documents {
    pub(crate) view: InMemoryView<String, DocumentItem>,
    /// Held by a test to keep the read model from catching up: an event waits for it before it is applied.
    #[cfg(test)]
    pub(crate) hold: tokio::sync::Mutex<()>,
}

impl Default for Documents {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &DocumentItem| item.id.clone()),
            #[cfg(test)]
            hold: tokio::sync::Mutex::default(),
        }
    }
}

impl Projection for Documents {
    type Event = DocumentEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<DocumentEvent>) -> Result<(), ViewError> {
        #[cfg(test)]
        let _held = self.hold.lock().await;
        let Some(id) = DOCUMENTS.value(&event.subject, "document_id") else {
            return Ok(());
        };
        let event_id = event.id;
        self.view.upsert(id, &event, |item| {
            item.id = id.to_string();
            item.first_event.get_or_insert(event_id);
            item.state.apply(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `services`: a service as the context before keeps it, deleted ones included, since a later event revives
/// them, with the event that created its item, by which they are ordered.
#[derive(Clone, Debug, Default)]
pub struct ServiceItem {
    pub id: String,
    pub state: ServiceState,
    pub first_event: Option<Revision>,
}

/// `services`: every service that has an event, by the ID of its subject.
#[derive(Debug)]
pub struct Services {
    pub(crate) view: InMemoryView<String, ServiceItem>,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &ServiceItem| item.id.clone()),
        }
    }
}

impl Projection for Services {
    type Event = ServiceEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ServiceEvent>) -> Result<(), ViewError> {
        let Some(id) = SERVICES.value(&event.subject, "service_id") else {
            return Ok(());
        };
        let event_id = event.id;
        self.view.upsert(id, &event, |item| {
            item.id = id.to_string();
            item.first_event.get_or_insert(event_id);
            item.state.apply(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
