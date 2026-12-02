//! The verification context on EventSourcingDB, and the bridge of its integration events to the event bus of the
//! application.
//!
//! The bridge is a projection of `ArchitectureKit` on the tree of the authorization requests
//! (`Verification::start_request_projection`): it reads the request events from the first one on, numbers the events of
//! each request and learns its ID from its `created` event (`IntegrationEvents`), and publishes the integration events
//! of the events after `start`, the ID of the last request event when the verification context had started, as the event
//! bus of a new process held nothing older. The kit reconnects it after a failure that may pass and ends its run after
//! one that will not, which [`Supervision`] logs once and `/readyz` shows.

use architecturekit::{wait_caught_up, CancellationToken, Envelope, Projection, ProjectionRun, Revision};
use bc_verification::facade::{Settings, Verification};
use bc_verification::integration_events::IntegrationEvents;
use bc_verification::ports::RelyingParty;
use bc_verification::request::AuthorizationRequestEvent;
use eventsourcingdb::{error_chain, Connection, Supervision};
use shared_kernel::event_bus::EventBusHandle;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

/// How long the application waits, before it serves, for the bridge to have caught up with the request events. A start
/// that takes longer serves all the same, and logs it.
const BRIDGE_START_TIMEOUT: Duration = Duration::from_secs(30);

/// The name of the projection of the bridge, as `/readyz` and the log name it.
const BRIDGE_NAME: &str = "event-bus-verification-bridge";

/// Starts the verification context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires,
/// with `relying_party`, the instance.
pub(crate) async fn start_verification(relying_party: Arc<dyn RelyingParty>) -> io::Result<Arc<Verification>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the verification context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Verification context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let verification = tokio::time::timeout(
        start_timeout,
        Verification::start(client, source, Settings { relying_party }),
    )
    .await
    .map_err(|_| {
        io::Error::other(format!(
            "Failed to start the verification context on EventSourcingDB: its read model did not catch up within \
             {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
        ))
    })?
    .map_err(|error| {
        io::Error::other(format!(
            "Failed to start the verification context on EventSourcingDB: {}",
            error_chain(&error)
        ))
    })?;
    Ok(Arc::new(verification))
}

/// The bridge of the verification context to the event bus. It stops with [`VerificationTasks::stop`], or when the
/// last handle of it is dropped.
pub struct VerificationTasks {
    verification: Arc<Verification>,
    token: CancellationToken,
    supervision: Supervision,
}

impl VerificationTasks {
    /// Starts the bridge to `event_bus`, which publishes the integration events of the request events after the last
    /// one the verification context had read when it started. Waits, up to [`BRIDGE_START_TIMEOUT`], until it has
    /// caught up; one that takes longer, or stops before, is logged and the start goes on.
    pub(crate) async fn start(verification: Arc<Verification>, event_bus: EventBusHandle) -> Self {
        let start = verification.revision().await;
        let token = verification.child_token();
        let bridge_run = verification.start_request_projection(
            Arc::new(VerificationBridge::new(event_bus, start)),
            BRIDGE_NAME,
            token.clone(),
        );
        wait_for_the_bridge(&bridge_run, BRIDGE_START_TIMEOUT).await;
        Self {
            verification,
            token,
            supervision: Supervision::start("verification-consumers", vec![bridge_run]),
        }
    }

    /// The projection of the bridge, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the bridge and the projection of the verification context, and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
        self.verification.stop().await;
    }
}

impl Drop for VerificationTasks {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Waits up to `timeout` until `run` has caught up. A run that ends before, or takes longer, is logged at `warn`: the
/// application serves all the same, and `/readyz` answers `503` until it has.
async fn wait_for_the_bridge(run: &ProjectionRun, timeout: Duration) {
    match tokio::time::timeout(timeout, wait_caught_up(&[run])).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(
            error = error_chain(&error),
            "Bridge of verification events stopped before it caught up; serving all the same"
        ),
        Err(_) => warn!(
            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            "Bridge of verification events has not caught up; serving all the same"
        ),
    }
}

/// BRIDGE to the event bus, which goes away when the event bus does (once issuance and event publishing are on
/// EventSourcingDB): publishes the integration event of every request event after `start` to the event bus, with the
/// ID `authorization_request:<state>:<sequence>`, the sequence counted from the first event of the request, as the
/// event store of `cqrs-es` numbered it. Server-sent events and the event publishers read the bus as before.
struct VerificationBridge {
    event_bus: EventBusHandle,
    start: Option<Revision>,
    numbering: Mutex<IntegrationEvents>,
}

impl VerificationBridge {
    fn new(event_bus: EventBusHandle, start: Option<Revision>) -> Self {
        Self {
            event_bus,
            start,
            numbering: Mutex::new(IntegrationEvents::default()),
        }
    }
}

impl Projection for VerificationBridge {
    type Event = AuthorizationRequestEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<AuthorizationRequestEvent>) -> Result<(), Infallible> {
        let cloud_event = self
            .numbering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next(event.subject.as_str(), &event.data, event.time);
        if self.start.is_none_or(|start| event.id > start) {
            if let Some(cloud_event) = cloud_event {
                self.event_bus.publish(cloud_event);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::{project, StoredEvent};
    use architecturekit::Subject;
    use futures::{FutureExt as _, StreamExt as _};
    use serde_json::json;
    use shared_kernel::event_bus::{BusEventStream, CloudEvent, EventBus as _, EventFilter};

    fn created(id: u32, state: &str) -> StoredEvent {
        StoredEvent::raw(
            bc_verification::subjects::of(state),
            id,
            "com.impierce.unicore.verification.authorization-request.created",
            json!({ "authorization_request": {
                "client_id": "did:example:verifier",
                "redirect_uri": "https://my-domain.example.org/redirect",
                "state": state,
                "response_type": "id_token",
                "scope": "openid",
                "response_mode": "direct_post",
                "nonce": "example-nonce",
                "client_metadata": { "subject_syntax_types_supported": ["did:key"] }
            } }),
        )
    }

    fn verified(id: u32, state: &str) -> StoredEvent {
        StoredEvent::raw(
            bc_verification::subjects::of(state),
            id,
            "com.impierce.unicore.verification.authorization-request.siopv2-authorization-response-verified",
            json!({ "id_token": "example-id-token", "state": state, "validated": true }),
        )
    }

    /// The bridge numbers the events of each request from its first one, also those up to `start`, and publishes only
    /// those after it; an event on a subject that names no request is skipped.
    #[tokio::test]
    async fn the_bridge_publishes_the_events_after_its_start_numbered_per_request() {
        let event_bus = EventBusHandle::default();
        let mut published = event_bus.subscribe(EventFilter::default());
        let bridge = VerificationBridge::new(event_bus.clone(), Some(Revision::from(1)));

        project(
            &bridge,
            [
                created(0, "a"),
                created(1, "b"),
                verified(2, "a"),
                StoredEvent::raw(
                    Subject::new("/verification/authorization-request"),
                    3u32,
                    "com.impierce.unicore.verification.authorization-request.siopv2-authorization-response-verified",
                    json!({ "id_token": "example-id-token", "state": "c", "validated": true }),
                ),
                verified(4, "b"),
            ],
        )
        .await
        .unwrap();

        let ids: Vec<(String, String)> = published_now(&mut published)
            .into_iter()
            .map(|event| (event.id, event.event_type))
            .collect();
        assert_eq!(
            ids,
            [
                (
                    "authorization_request:a:2".to_string(),
                    "com.impierce.unicore.verification.presentation.verified".to_string()
                ),
                (
                    "authorization_request:b:2".to_string(),
                    "com.impierce.unicore.verification.presentation.verified".to_string()
                ),
            ]
        );
    }

    fn form_url_encoded_created(id: u32, state: &str) -> StoredEvent {
        StoredEvent::raw(
            bc_verification::subjects::of(state),
            id,
            "com.impierce.unicore.verification.authorization-request.form-url-encoded-created",
            json!({ "form_url_encoded_authorization_request": "openid://" }),
        )
    }

    fn object_signed(id: u32, state: &str) -> StoredEvent {
        StoredEvent::raw(
            bc_verification::subjects::of(state),
            id,
            "com.impierce.unicore.verification.authorization-request.object-signed",
            json!({ "signed_authorization_request_object": "example-object" }),
        )
    }

    /// Every event published so far and not yet taken. Publishing happens within `project`, so the events are queued
    /// when it returns.
    fn published_now(published: &mut BusEventStream) -> Vec<CloudEvent> {
        let mut events = Vec::new();
        while let Some(Some(event)) = published.next().now_or_never() {
            events.push(event.unwrap());
        }
        events
    }

    /// A request created again after a verified response, as the route creates it, continues the numbering of its
    /// subject, as the event store of `cqrs-es` numbered the events of an aggregate.
    #[tokio::test]
    async fn the_numbering_continues_after_a_request_is_created_again() {
        let event_bus = EventBusHandle::default();
        let mut published = event_bus.subscribe(EventFilter::default());
        let bridge = VerificationBridge::new(event_bus.clone(), None);

        project(
            &bridge,
            [
                created(0, "a"),
                form_url_encoded_created(1, "a"),
                object_signed(2, "a"),
                verified(3, "a"),
                created(4, "a"),
                form_url_encoded_created(5, "a"),
                verified(6, "a"),
            ],
        )
        .await
        .unwrap();

        let ids: Vec<String> = published_now(&mut published)
            .into_iter()
            .map(|event| event.id)
            .collect();
        assert_eq!(
            ids,
            [
                "authorization_request:a:1",
                "authorization_request:a:4",
                "authorization_request:a:5",
                "authorization_request:a:7",
            ]
        );
    }
}
