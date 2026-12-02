//! The issuance context on EventSourcingDB, and the bridge of its integration events to the event bus of the
//! application.
//!
//! The bridge is three projections of `ArchitectureKit`, on the trees of the offers, the credentials and the
//! reissuances (`Issuance::start_projection_of`): each reads the events from the first one on, numbers the events of
//! each subject (`IntegrationEvents`), and publishes the integration events of the events after `start`, the ID of the
//! last event its read model had seen when the issuance context had started, as the event bus of a new process held
//! nothing older. The kit reconnects them after a failure that may pass and ends their run after one that will not,
//! which [`Supervision`] logs once and `/readyz` shows.

use agent_secret_manager::subject::Subject;
use architecturekit::{wait_caught_up, CancellationToken, Envelope, Projected, Projection, ProjectionRun, Revision};
use bc_issuance::access::Access;
use bc_issuance::credential::CredentialEvent;
use bc_issuance::facade::{Issuance, Settings};
use bc_issuance::integration_events::{IntegrationEvents, WithIntegrationEvent};
use bc_issuance::offer::OfferEvent;
use bc_issuance::reissuance::ReissuanceEvent;
use bc_issuance::services::Services;
use bc_issuance::signing::InstanceSigner;
use bc_issuance::subjects::Aggregate;
use bc_issuance::templates::{NoOpReissuancePolicy, SignOnRedemption, Templates};
use eventsourcingdb::{error_chain, Connection, Supervision};
use shared_kernel::event_bus::EventBusHandle;
use std::convert::Infallible;
use std::io;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

/// How long the application waits, before it serves, for the bridge to have caught up with the events of offers,
/// credentials and reissuances. A start that takes longer serves all the same, and logs it.
const BRIDGE_START_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the issuance context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires,
/// with `subject`, the instance, reading the templates of the library context through `templates`, and prepares its
/// server config: initializes it, or moves it to the configuration.
pub(crate) async fn start_issuance(subject: Arc<Subject>, templates: Arc<dyn Templates>) -> io::Result<Arc<Issuance>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the issuance context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Issuance context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let settings = Settings {
        services: Services::system(),
        status_list_signer: Arc::new(InstanceSigner::new(Arc::clone(&subject))),
        issuer: subject,
        templates,
        signing_at_creation: Arc::new(SignOnRedemption),
        reissuance_policy: Arc::new(NoOpReissuancePolicy),
    };
    let issuance = tokio::time::timeout(start_timeout, Issuance::start(client, source, settings))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the issuance context on EventSourcingDB: its read models did not catch up within \
                 {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the issuance context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    issuance
        .prepare_server_config(&Access::internal())
        .await
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to prepare the server config of the issuance context: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(issuance))
}

/// The bridge of the issuance context to the event bus. It stops with [`IssuanceTasks::stop`], or when the last handle
/// of it is dropped.
pub struct IssuanceTasks {
    issuance: Arc<Issuance>,
    token: CancellationToken,
    supervision: Supervision,
}

impl IssuanceTasks {
    /// Starts the bridge to `event_bus`, which publishes the integration events of the events of offers, credentials
    /// and reissuances after the last ones the issuance context had read when it started. Waits, up to
    /// [`BRIDGE_START_TIMEOUT`], until it has caught up; one that takes longer, or stops before, is logged and the
    /// start goes on.
    pub(crate) async fn start(issuance: Arc<Issuance>, event_bus: EventBusHandle) -> Self {
        let token = issuance.child_token();
        let runs = vec![
            bridge::<OfferEvent>(&issuance, Aggregate::Offer, &event_bus, &token).await,
            bridge::<CredentialEvent>(&issuance, Aggregate::Credential, &event_bus, &token).await,
            bridge::<ReissuanceEvent>(&issuance, Aggregate::Reissuance, &event_bus, &token).await,
        ];
        wait_for_the_bridge(&runs.iter().collect::<Vec<_>>(), BRIDGE_START_TIMEOUT).await;
        Self {
            issuance,
            token,
            supervision: Supervision::start("issuance-consumers", runs),
        }
    }

    /// The projections of the bridge, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the bridge and the projections of the issuance context, and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
        self.issuance.stop().await;
    }
}

impl Drop for IssuanceTasks {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Starts the bridge of the events of `aggregate` to `event_bus`, from after the last event the read model of
/// `aggregate` has seen now.
async fn bridge<E>(
    issuance: &Issuance,
    aggregate: Aggregate,
    event_bus: &EventBusHandle,
    token: &CancellationToken,
) -> ProjectionRun
where
    E: Projected + WithIntegrationEvent + Send + Sync + 'static,
{
    let start = issuance.revision_of(aggregate).await;
    issuance.start_projection_of(
        aggregate,
        Arc::new(IssuanceBridge::<E>::new(event_bus.clone(), start)),
        &format!("event-bus-issuance-{}-bridge", aggregate.name()),
        token.clone(),
    )
}

/// Waits up to `timeout` until `runs` have caught up. A run that ends before, or takes longer, is logged at `warn`: the
/// application serves all the same, and `/readyz` answers `503` until they have.
async fn wait_for_the_bridge(runs: &[&ProjectionRun], timeout: Duration) {
    match tokio::time::timeout(timeout, wait_caught_up(runs)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(
            error = error_chain(&error),
            "Bridge of issuance events stopped before it caught up; serving all the same"
        ),
        Err(_) => warn!(
            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            "Bridge of issuance events has not caught up; serving all the same"
        ),
    }
}

/// BRIDGE to the event bus, which goes away when the event bus does (once event publishing is on EventSourcingDB):
/// publishes the integration event of every event of an offer, credential or reissuance after `start` to the event
/// bus, with the ID `<aggregate type>:<ID>:<sequence>`, the sequence counted from the first event of the subject, as
/// the event store of `cqrs-es` numbered it. Server-sent events and the event publishers read the bus as before.
struct IssuanceBridge<E> {
    event_bus: EventBusHandle,
    start: Option<Revision>,
    numbering: Mutex<IntegrationEvents>,
    events: PhantomData<fn(E)>,
}

impl<E> IssuanceBridge<E> {
    fn new(event_bus: EventBusHandle, start: Option<Revision>) -> Self {
        Self {
            event_bus,
            start,
            numbering: Mutex::new(IntegrationEvents::default()),
            events: PhantomData,
        }
    }
}

impl<E> Projection for IssuanceBridge<E>
where
    E: Projected + WithIntegrationEvent + Send + Sync + 'static,
{
    type Event = E;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<E>) -> Result<(), Infallible> {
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
    use futures::StreamExt as _;
    use serde_json::json;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    fn request_verified(id: u32, offer_id: &str) -> StoredEvent {
        StoredEvent::raw(
            bc_issuance::subjects::offer(offer_id),
            id,
            "com.impierce.unicore.issuance.offer.credential-request-verified",
            json!({ "offer_id": offer_id, "subject_id": "did:example:holder" }),
        )
    }

    /// The bridge numbers the events of each offer from its first one, also those up to `start`, and publishes only
    /// those after it.
    #[tokio::test]
    async fn the_bridge_publishes_the_events_after_its_start_numbered_per_offer() {
        let event_bus = EventBusHandle::default();
        let mut published = event_bus.subscribe(EventFilter::default());
        let bridge = IssuanceBridge::<OfferEvent>::new(event_bus.clone(), Some(Revision::from(1)));

        project(
            &bridge,
            [
                request_verified(0, "a"),
                request_verified(1, "a"),
                request_verified(2, "b"),
                request_verified(3, "a"),
            ],
        )
        .await
        .unwrap();

        let mut ids = Vec::new();
        for _ in 0..2 {
            let event = tokio::time::timeout(Duration::from_secs(1), published.next())
                .await
                .expect("an event is published")
                .unwrap()
                .unwrap();
            ids.push((event.id, event.event_type, event.subject));
        }
        assert_eq!(
            ids,
            [
                (
                    "offer:b:1".to_string(),
                    "com.impierce.unicore.issuance.credential.request_verified".to_string(),
                    Some("b".to_string())
                ),
                (
                    "offer:a:3".to_string(),
                    "com.impierce.unicore.issuance.credential.request_verified".to_string(),
                    Some("a".to_string())
                ),
            ]
        );
    }
}
