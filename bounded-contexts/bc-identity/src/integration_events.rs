//! The integration events of connections, `ConnectionIntegrationEvent` of `agent_identity`, with the types, payloads
//! and IDs it publishes (`docs/integration-events.md`), from the stored connection events of this crate. Nothing
//! publishes them yet: [`ConnectionIntegrationEvents`] is a projection that hands each to an
//! [`IntegrationEventSink`], for the application to start at the cut-over.

use crate::connection::ConnectionEvent;
use crate::subjects::CONNECTIONS;
use agent_identity::integration_events::ConnectionIntegrationEvent;
use architecturekit::{Envelope, Projection};
use chrono::{DateTime, Utc};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent as _;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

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

/// Where the integration events of connections go.
pub trait IntegrationEventSink: Send + Sync {
    fn publish(&self, event: CloudEvent);
}

/// A projection of the connection events that hands the integration event of each to a sink, in the order of the
/// events, counting the events of each connection for its sequence. It keeps the counts in memory, so a run from the
/// first event hands out every integration event again.
pub struct ConnectionIntegrationEvents {
    sink: Arc<dyn IntegrationEventSink>,
    sequences: Mutex<HashMap<String, usize>>,
}

impl ConnectionIntegrationEvents {
    #[must_use]
    pub fn new(sink: Arc<dyn IntegrationEventSink>) -> Self {
        Self {
            sink,
            sequences: Mutex::default(),
        }
    }
}

impl Projection for ConnectionIntegrationEvents {
    type Event = ConnectionEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<ConnectionEvent>) -> Result<(), Infallible> {
        let Some(id) = CONNECTIONS.value(&event.subject, "connection_id") else {
            return Ok(());
        };
        let sequence = {
            let mut sequences = self.sequences.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let sequence = sequences.entry(id.to_string()).or_default();
            *sequence += 1;
            *sequence
        };
        if let Some(cloud_event) = cloud_event(&event.data, id, sequence, event.time) {
            self.sink.publish(cloud_event);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{ConnectionAdded, ConnectionSynced};
    use agent_identity::connection::{aggregate::Connection, event::ConnectionEvent as AgentConnectionEvent};
    use cqrs_es::EventEnvelope;
    use shared_kernel::ProjectIntegrationEvent as _;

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
