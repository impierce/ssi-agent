use crate::connection::aggregate::{ConnectionDisplayProperties, PendingChanges, Validation};
use chrono::{DateTime, Utc};
use cqrs_es::DomainEvent;
use identity_kit::did::Did;
use serde::{Deserialize, Serialize};
use strum::Display;
use url::Url;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Display, strum::VariantNames)]
pub enum ConnectionEvent {
    ConnectionAdded {
        connection_id: String,
        display: Option<ConnectionDisplayProperties>,
        url: Url,
        dids: Vec<Did>,
        first_interacted_at: Option<DateTime<Utc>>,
        last_interacted_at: Option<DateTime<Utc>>,
        validations: Vec<Validation>,
    },
    ConnectionRemoved {
        connection_id: String,
    },
    ConnectionSynced {
        connection_id: String,
        validations: Vec<Validation>,
        pending_changes: Option<PendingChanges>,
        last_interacted_at: Option<DateTime<Utc>>,
    },
    ConnectionChangesAccepted {
        connection_id: String,
        display: Option<ConnectionDisplayProperties>,
        dids: Vec<Did>,
        last_interacted_at: Option<DateTime<Utc>>,
        pending_changes: Option<PendingChanges>,
    },
}

impl DomainEvent for ConnectionEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
