//! The integration events of connections, with the types, payloads and IDs `docs/integration-events.md` documents,
//! from the stored connection events of this crate. The application publishes them to its event bus with a projection
//! of the connection events (`Identity::start_connection_projection`).

use crate::connection::ConnectionEvent;
pub use agent_identity::integration_events::ConnectionIntegrationEvent;
use chrono::{DateTime, Utc};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent as _;

/// The aggregate type in the ID of a connection's integration event, `connection:<connection ID>:<sequence>`, as
/// `agent_identity` names its events.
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
/// at `time`, as a [`CloudEvent`] with the ID `connection:<aggregate ID>:<sequence>` that `agent_identity` gives it. It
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{ConnectionAdded, ConnectionSynced};
    use agent_identity::connection::{aggregate::Connection, event::ConnectionEvent as AgentConnectionEvent};
    use cqrs_es::EventEnvelope;
    use shared_kernel::ProjectIntegrationEvent as _;
    use std::collections::HashMap;

    /// The same event, in `agent_identity` and here, projects to the same integration event with the same ID.
    #[test]
    fn projects_as_agent_identity() {
        let url: url::Url = "https://example.com/invite".parse().unwrap();
        let time = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().to_utc();
        let ours = [
            ConnectionEvent::Added(ConnectionAdded {
                connection_id: "conn-1".to_string(),
                display: None,
                url: url.clone(),
                dids: vec![],
                first_interacted_at: None,
                last_interacted_at: None,
                validations: vec![],
            }),
            ConnectionEvent::Synced(ConnectionSynced {
                connection_id: "conn-1".to_string(),
                validations: vec![],
                pending_changes: None,
                last_interacted_at: None,
            }),
        ];
        let theirs = [
            AgentConnectionEvent::ConnectionAdded {
                connection_id: "conn-1".to_string(),
                display: None,
                url,
                dids: vec![],
                first_interacted_at: None,
                last_interacted_at: None,
                validations: vec![],
            },
            AgentConnectionEvent::ConnectionSynced {
                connection_id: "conn-1".to_string(),
                validations: vec![],
                pending_changes: None,
                last_interacted_at: None,
            },
        ];
        for (index, (ours, theirs)) in ours.iter().zip(theirs).enumerate() {
            let envelope = EventEnvelope::<Connection> {
                aggregate_id: "conn-1".to_string(),
                sequence: index + 1,
                payload: theirs,
                metadata: HashMap::from([("timestamp".to_string(), time.to_rfc3339())]),
            };
            let expected = Connection::project_integration_event(&envelope).unwrap();
            let projected = cloud_event(ours, "conn-1", index + 1, time).unwrap();
            assert_eq!(projected.id, expected.id);
            assert_eq!(projected.event_type, expected.event_type);
            assert_eq!(projected.source, expected.source);
            assert_eq!(projected.subject, expected.subject);
            assert_eq!(projected.data, expected.data);
            assert_eq!(projected.time, expected.time);
        }
    }
}
