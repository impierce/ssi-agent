//! The integration events of connections, with the types and payloads `docs/integration-events.md` documents, from
//! the stored connection events of this crate. The integration event stream of the application turns each stored
//! connection event into its integration event through [`INTEGRATION_EVENTS`], with the ID and time of the stored
//! event. [`cloud_event`], which numbers them per connection as the event bus did, is no longer used by the
//! application.

use crate::connection::ConnectionEvent;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent;

/// Integration events emitted by the Connection / Identity bounded context (`/services/connection`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/connection")]
pub enum ConnectionIntegrationEvent {
    /// Invitation created for peer connection.
    #[serde(rename = "com.impierce.unicore.connection.invitation.created")]
    InvitationCreated {
        /// Unique identifier of the connection record.
        #[integration_event(subject)]
        connection_id: String,
        /// Optional endpoint URL of the peer connection.
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
    },
    /// Peer connection synced or accepted.
    #[serde(rename = "com.impierce.unicore.connection.established")]
    ConnectionEstablished {
        /// Unique identifier of the established connection record.
        #[integration_event(subject)]
        connection_id: String,
    },
}

/// The aggregate type in the ID of a connection's integration event, `connection:<connection ID>:<sequence>`, as
/// the context before names its events.
pub const AGGREGATE_TYPE: &str = "connection";

/// The integration event of `event`, if it has one: `added` is `connection.invitation.created`, `synced` and
/// `changes-accepted` are `connection.established`, `removed` has none.
#[must_use]
pub fn integration_event(event: &ConnectionEvent) -> Option<ConnectionIntegrationEvent> {
    match event {
        ConnectionEvent::Added(added) => Some(ConnectionIntegrationEvent::InvitationCreated {
            connection_id: added.connection_id.clone(),
            url: Some(added.url.to_string()),
        }),
        ConnectionEvent::Synced(synced) => Some(ConnectionIntegrationEvent::ConnectionEstablished {
            connection_id: synced.connection_id.clone(),
        }),
        ConnectionEvent::ChangesAccepted(accepted) => Some(ConnectionIntegrationEvent::ConnectionEstablished {
            connection_id: accepted.connection_id.clone(),
        }),
        ConnectionEvent::Removed(_) => None,
    }
}

/// The integration event of `event`, the `sequence`-th event of the connection `aggregate_id`, counted from 1, stored
/// at `time`, as a [`CloudEvent`] with the ID `connection:<aggregate ID>:<sequence>` that the context before gives it. It
/// carries no caller: the events of this crate record none.
#[must_use]
pub fn cloud_event(
    event: &ConnectionEvent,
    aggregate_id: &str,
    sequence: usize,
    time: DateTime<Utc>,
) -> Option<CloudEvent> {
    let mut cloud_event = integration_event(event)?.into_cloud_event(None, None).ok()?;
    cloud_event.id = format!("{AGGREGATE_TYPE}:{aggregate_id}:{sequence}");
    cloud_event.time = Some(time);
    Some(cloud_event)
}

/// The integration events of the identity context (its connections), for the integration event stream of the
/// application.
pub const INTEGRATION_EVENTS: shared_kernel::ContextIntegrationEvents = shared_kernel::ContextIntegrationEvents {
    docs: <ConnectionIntegrationEvent as shared_kernel::IntegrationEvent>::DOCS,
    stored_event_types: &[<ConnectionEvent as architecturekit::Events>::EVENT_TYPES],
    integration_event: stored_integration_event,
};

/// The integration event of a stored connection event, by its type and data, with the payload, type and subject of
/// [`integration_event`]; the stream sets its ID and time. `Ok(None)` for an event of another aggregate or context, or
/// of a type without integration event.
///
/// # Errors
///
/// If the data of a connection event does not decode.
pub fn stored_integration_event(
    event_type: &str,
    data: &serde_json::Value,
) -> Result<Option<CloudEvent>, serde_json::Error> {
    use architecturekit::Events as _;
    let Some(event) = ConnectionEvent::from_data(event_type, data.clone()) else {
        return Ok(None);
    };
    integration_event(&event?)
        .map(|integration_event| integration_event.into_cloud_event(None, None))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{ConnectionAdded, ConnectionRemoved, ConnectionSynced};
    use serde_json::json;

    fn added() -> ConnectionEvent {
        ConnectionEvent::Added(ConnectionAdded {
            connection_id: "conn-1".to_string(),
            display: None,
            url: "https://example.com/invite".parse().unwrap(),
            dids: vec![],
            first_interacted_at: None,
            last_interacted_at: None,
            validations: vec![],
        })
    }

    /// An added connection is `connection.invitation.created`, with the URL, under the ID the event store of
    /// `cqrs-es` gave it, at the time of the event, without a caller.
    #[test]
    fn an_added_connection_is_an_invitation() {
        assert_eq!(
            integration_event(&added()),
            Some(ConnectionIntegrationEvent::InvitationCreated {
                connection_id: "conn-1".to_string(),
                url: Some("https://example.com/invite".to_string()),
            })
        );

        let time = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().to_utc();
        let projected = cloud_event(&added(), "conn-1", 1, time).unwrap();
        assert_eq!(projected.id, "connection:conn-1:1");
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.connection.invitation.created"
        );
        assert_eq!(projected.source, "/services/connection");
        assert_eq!(projected.subject.as_deref(), Some("conn-1"));
        assert_eq!(
            projected.data,
            Some(json!({ "connection_id": "conn-1", "url": "https://example.com/invite" }))
        );
        assert_eq!(projected.time, Some(time));
        assert_eq!(projected.extension.callerid, None);
    }

    /// A sync is `connection.established`, as an acceptance is; a removal has no integration event.
    #[test]
    fn a_synced_connection_is_established_and_a_removed_one_is_not_published() {
        let synced = ConnectionEvent::Synced(ConnectionSynced {
            connection_id: "conn-2".to_string(),
            validations: vec![],
            pending_changes: None,
            last_interacted_at: None,
        });
        assert_eq!(
            integration_event(&synced),
            Some(ConnectionIntegrationEvent::ConnectionEstablished {
                connection_id: "conn-2".to_string(),
            })
        );
        let removed = ConnectionEvent::Removed(ConnectionRemoved {
            connection_id: "conn-2".to_string(),
        });
        assert_eq!(integration_event(&removed), None);
    }

    /// The pure function of the stream gives the integration event of a stored connection event, and none for a removal
    /// or an event of another aggregate.
    #[test]
    fn the_integration_event_of_a_stored_event_is_that_of_its_typed_event() {
        use architecturekit::Events as _;
        let projected = stored_integration_event(added().event_type(), &added().to_data().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.connection.invitation.created"
        );
        assert_eq!(projected.subject.as_deref(), Some("conn-1"));
        assert_eq!(
            projected.data,
            Some(json!({ "connection_id": "conn-1", "url": "https://example.com/invite" }))
        );
        let removed = ConnectionEvent::Removed(ConnectionRemoved {
            connection_id: "conn-1".to_string(),
        });
        assert_eq!(
            stored_integration_event(removed.event_type(), &removed.to_data().unwrap()).unwrap(),
            None
        );
        assert_eq!(
            stored_integration_event("com.impierce.unicore.identity.profile.created", &json!({})).unwrap(),
            None
        );
        assert!(stored_integration_event(added().event_type(), &json!({ "connection_id": 1 })).is_err());
    }
}
