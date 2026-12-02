//! The identity context on EventSourcingDB, and what the application runs on it: the start, which brings the profile,
//! the documents and the services in line with the configuration, the hourly maintenance of the services, the retry
//! of signing keys that cannot be had, and the bridge that publishes the connection integration events to the event
//! bus.
//!
//! The tasks and the bridge stop with the token of [`IdentityTasks`], a child of the context's own: when the tasks are
//! dropped or stopped, or the context stops.

use agent_shared::config::{config, ApplicationConfiguration};
use architecturekit::{
    wait_caught_up, CancellationToken, Envelope, Projection, ProjectionRun, Revision, Revisioned as _,
};
use bc_identity::connection::ConnectionEvent;
use bc_identity::facade::{Identity, IdentityError, Settings};
use bc_identity::integration_events::cloud_event;
use bc_identity::key_source::KeySource;
use bc_identity::services::IdentityServices;
use bc_identity::subjects::CONNECTIONS;
use eventsourcingdb::{error_chain, Connection, Supervision};
use shared_kernel::event_bus::EventBusHandle;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// How often the services are maintained: the credentials of the linked domains renewed when they near their expiry,
/// and the documents brought in line with the services.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(3600);

/// How long the retry of signing keys waits before it asks a second time. Every further wait is twice as long, up to
/// [`MAX_RETRY_DELAY`].
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);

/// The longest the retry of signing keys waits between two attempts.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(300);

/// How long the application waits, before it serves, for the bridge to have caught up with the connection events. A
/// start that takes longer serves all the same, and logs it.
const BRIDGE_START_TIMEOUT: Duration = Duration::from_secs(30);

/// The name of the projection of the bridge, as `/readyz` and the log name it.
const BRIDGE_NAME: &str = "event-bus-connection-bridge";

/// Starts the identity context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires,
/// with `services`. It keeps the copy of the profile in the display of the global configuration and the signing cache
/// of the secret manager of `services`, which the other contexts read ([`Settings::new`]).
pub(crate) async fn start_identity(services: Arc<IdentityServices>) -> io::Result<Arc<Identity>> {
    let (eventsourcingdb, public_url) = {
        let config = config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the identity context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Identity context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let identity = tokio::time::timeout(start_timeout, Identity::start(client, source, Settings::new(services)))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the identity context on EventSourcingDB: its read models did not catch up within \
                 {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the identity context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(identity))
}

/// Brings the identity context in line with `configuration` at start, deciding from its events, so that a start
/// changes nothing when nothing differs: the profile with the first display, the documents with the DID methods and
/// signing algorithms (refusing a public URL that would change the `did:web` unless `overwrite_previous_did_web` names
/// it), the keys added to the `did:web` document loaded from `keys`, the credentials of the linked domains renewed
/// after the `did:web` was overwritten, and the services maintained. A renewal or maintenance that fails is logged and
/// does not end the start.
pub(crate) async fn ensure(
    identity: &Identity,
    keys: &dyn KeySource,
    configuration: &ApplicationConfiguration,
) -> io::Result<()> {
    info!("Initializing the identity state ...");
    let failed = |error: bc_identity::facade::IdentityError| {
        io::Error::other(format!(
            "Failed to initialize the identity context: {}",
            error_chain(&error)
        ))
    };
    // TODO: allow for multiple displays in the future with different locales.
    identity
        .ensure_profile(configuration.display.first(), configuration.is_display_provisioned())
        .await
        .map_err(failed)?;
    let ensured = identity.ensure_documents(configuration, keys).await.map_err(failed)?;
    if ensured.did_web_overwritten {
        if let Err(error) = identity.renew_existing_linked_domains_credentials().await {
            warn!(
                error = error_chain(&error),
                "Renewing the linked domains for the overwritten DID failed"
            );
        }
    }
    // The services are maintained again within the hour, and a document that cannot take a service entry is put right
    // through the HTTP API, which the start must not hold up.
    if let Err(error) = identity.maintain_services().await {
        warn!(
            error = error_chain(&error),
            "Maintaining the identity services at start failed; the hourly maintenance tries again"
        );
    }
    Ok(())
}

/// What the application runs on the identity context: the hourly maintenance, the retry of signing keys and the
/// bridge of the connection integration events. They stop with [`IdentityTasks::stop`], or when the last handle of
/// them is dropped.
pub struct IdentityTasks {
    identity: Arc<Identity>,
    token: CancellationToken,
    supervision: Supervision,
    tasks: Vec<JoinHandle<()>>,
}

impl IdentityTasks {
    /// Starts the hourly maintenance, the retry of the signing keys of `keys` and the bridge to `event_bus`, which
    /// publishes the integration events of the connection events after the last one the identity context had read when
    /// it started. Waits, up to [`BRIDGE_START_TIMEOUT`], until the bridge has caught up; one that takes longer, or
    /// stops before, is logged and the start goes on.
    pub(crate) async fn start(identity: Arc<Identity>, keys: Arc<dyn KeySource>, event_bus: EventBusHandle) -> Self {
        let Ok(start) = identity.connections_view().revision().await;
        let token = identity.child_token();
        let bridge_run = identity.start_connection_projection(
            Arc::new(ConnectionBridge::new(event_bus, start)),
            BRIDGE_NAME,
            token.clone(),
        );
        wait_for_the_bridge(&bridge_run, BRIDGE_START_TIMEOUT).await;
        let tasks = vec![
            tokio::spawn(maintain_hourly(Arc::clone(&identity), token.clone())),
            tokio::spawn(retry_keys(
                Arc::new(KeyRetry {
                    identity: Arc::clone(&identity),
                    keys,
                }),
                token.clone(),
            )),
        ];
        Self {
            identity,
            token,
            supervision: Supervision::start("identity-consumers", vec![bridge_run]),
            tasks,
        }
    }

    /// The projection of the bridge, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the maintenance, the retry, the bridge and the projections of the identity context, and waits until they
    /// have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
        for task in &self.tasks {
            task.abort();
        }
        self.identity.stop().await;
    }
}

impl Drop for IdentityTasks {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// What the hourly maintenance maintains: the services of the identity context.
trait Maintained: Send + Sync + 'static {
    fn maintain(&self) -> impl std::future::Future<Output = Result<(), IdentityError>> + Send;
}

impl Maintained for Identity {
    async fn maintain(&self) -> Result<(), IdentityError> {
        self.maintain_services().await
    }
}

/// What the retry of signing keys retries: the keys of the `did:web` document that cannot be had.
trait Retried: Send + Sync + 'static {
    /// Asks again for the keys that cannot be had, and tells whether any still cannot.
    fn retry(&self) -> impl std::future::Future<Output = bool> + Send;
    /// Notified whenever a key that could sign fails to sign.
    fn key_failures(&self) -> Arc<Notify>;
}

/// The keys of the identity context's `did:web` document, from `keys`.
struct KeyRetry {
    identity: Arc<Identity>,
    keys: Arc<dyn KeySource>,
}

impl Retried for KeyRetry {
    async fn retry(&self) -> bool {
        self.identity.retry_unavailable_keys(self.keys.as_ref()).await
    }

    fn key_failures(&self) -> Arc<Notify> {
        self.identity.key_failures()
    }
}

/// Maintains `target` every hour, the first time an hour after the start, which maintained it already. A maintenance
/// that fails is logged and tried again an hour later. Stops when `token` is cancelled.
async fn maintain_hourly<M: Maintained>(target: Arc<M>, token: CancellationToken) {
    let mut interval = tokio::time::interval(MAINTENANCE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        tokio::select! {
            () = token.cancelled() => return,
            _ = interval.tick() => {}
        }
        if let Err(error) = target.maintain().await {
            warn!(
                error = error_chain(&error),
                "Identity service maintenance failed; retrying in one hour"
            );
        }
    }
}

/// Retries the signing keys of `target` that cannot be had right away, then after waits that double from one second
/// up to five minutes, until none is left. It starts again whenever a key fails to sign. Keys that can sign are never
/// asked for. Stops when `token` is cancelled.
async fn retry_keys<R: Retried>(target: Arc<R>, token: CancellationToken) {
    let key_failures = target.key_failures();
    loop {
        let mut delay = FIRST_RETRY_DELAY;
        while target.retry().await {
            tokio::select! {
                () = token.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(MAX_RETRY_DELAY);
        }
        tokio::select! {
            () = token.cancelled() => return,
            () = key_failures.notified() => {}
        }
    }
}

/// Waits up to `timeout` until `run` has caught up. A run that ends before, or takes longer, is logged at `warn`: the
/// application serves all the same, and `/readyz` answers `503` until it has.
async fn wait_for_the_bridge(run: &ProjectionRun, timeout: Duration) {
    match tokio::time::timeout(timeout, wait_caught_up(&[run])).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(
            error = error_chain(&error),
            "Bridge of connection events stopped before it caught up; serving all the same"
        ),
        Err(_) => warn!(
            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            "Bridge of connection events has not caught up; serving all the same"
        ),
    }
}

/// BRIDGE to the event bus, which goes away when the event bus does (once event publishing is on EventSourcingDB):
/// publishes the integration event of every connection event after `start` to the event bus, with the ID
/// `connection:<connection ID>:<sequence>`, the sequence counted from the first event of the connection, as the event
/// store of `cqrs-es` numbered it. Server-sent events and the event publishers read the bus as before. It keeps its
/// position in memory, so an event committed but not yet published when the process stops is published by no
/// instance.
struct ConnectionBridge {
    event_bus: EventBusHandle,
    start: Option<Revision>,
    sequences: Mutex<HashMap<String, usize>>,
}

impl ConnectionBridge {
    fn new(event_bus: EventBusHandle, start: Option<Revision>) -> Self {
        Self {
            event_bus,
            start,
            sequences: Mutex::new(HashMap::new()),
        }
    }
}

impl Projection for ConnectionBridge {
    type Event = ConnectionEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<ConnectionEvent>) -> Result<(), Infallible> {
        let Some(connection_id) = CONNECTIONS.value(&event.subject, "connection_id") else {
            return Ok(());
        };
        let sequence = {
            let mut sequences = self.sequences.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let sequence = sequences.entry(connection_id.to_string()).or_default();
            *sequence += 1;
            *sequence
        };
        if self.start.is_none_or(|start| event.id > start) {
            if let Some(cloud_event) = cloud_event(&event.data, connection_id, sequence, event.time) {
                self.event_bus.publish(cloud_event);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    /// Records the time of every maintenance, signals each, and fails every one.
    #[derive(Default)]
    struct FailingMaintenance {
        times: Mutex<Vec<Instant>>,
        maintained: Notify,
    }

    impl Maintained for FailingMaintenance {
        async fn maintain(&self) -> Result<(), IdentityError> {
            self.times.lock().unwrap().push(Instant::now());
            self.maintained.notify_one();
            Err(IdentityError::NoDidWebDocument)
        }
    }

    /// A document that cannot take the entry of the linked domains fails the maintenance, and the start goes on:
    /// the remedy needs the HTTP API.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failing_maintenance_does_not_end_the_start() {
        use agent_shared::config::{SupportedDidMethod, ToggleOptions};
        use bc_identity::key_source::NoKeys;
        use bc_identity::test_fakes::documents_that_cannot_take_the_linked_domains;

        let database = bc_identity::test_database::Database::start().await;
        let identity = Identity::start(
            database.client(),
            "https://unicore.test",
            Settings::isolated(IdentityServices::default()),
        )
        .await
        .unwrap();
        let mut configuration = config().clone();
        configuration.did_methods.insert(
            SupportedDidMethod::Web,
            ToggleOptions {
                enabled: true,
                preferred: None,
            },
        );
        ensure(&identity, &NoKeys, &configuration).await.unwrap();
        documents_that_cannot_take_the_linked_domains(&identity).await;
        assert!(identity.maintain_services().await.is_err());

        ensure(&identity, &NoKeys, &configuration).await.unwrap();
    }

    /// The maintenance runs an hour after the start and every hour after; a failure is logged and does not end it,
    /// and it stops with its token. The clock of the runtime is paused, so the hours pass as soon as nothing else runs.
    #[tokio::test(start_paused = true)]
    #[tracing_test::traced_test]
    async fn maintains_every_hour_and_logs_a_failure() {
        let target = Arc::new(FailingMaintenance::default());
        let token = CancellationToken::new();
        let started = Instant::now();
        let task = tokio::spawn(maintain_hourly(Arc::clone(&target), token.clone()));

        target.maintained.notified().await;
        target.maintained.notified().await;
        token.cancel();
        task.await.unwrap();

        let times = target.times.lock().unwrap().clone();
        assert_eq!(
            times.iter().map(|time| *time - started).collect::<Vec<_>>(),
            [MAINTENANCE_INTERVAL, MAINTENANCE_INTERVAL * 2]
        );
        assert!(logs_contain(
            "Identity service maintenance failed; retrying in one hour"
        ));
    }

    /// Answers `true`, keys left to retry, as often as `left` says, and records the time of every retry.
    #[derive(Default)]
    struct Keys {
        left: Mutex<usize>,
        times: Mutex<Vec<Instant>>,
        retried: Notify,
        key_failures: Arc<Notify>,
    }

    impl Retried for Keys {
        async fn retry(&self) -> bool {
            self.times.lock().unwrap().push(Instant::now());
            self.retried.notify_one();
            let mut left = self.left.lock().unwrap();
            let any = *left > 0;
            *left = left.saturating_sub(1);
            any
        }

        fn key_failures(&self) -> Arc<Notify> {
            Arc::clone(&self.key_failures)
        }
    }

    /// The keys are retried right away, then after waits that double, until none is left; a key that fails to sign
    /// starts the retries again; the retry stops with its token.
    #[tokio::test(start_paused = true)]
    async fn retries_keys_after_doubling_waits_and_again_after_a_failure() {
        let target = Arc::new(Keys {
            left: Mutex::new(2),
            ..Keys::default()
        });
        let token = CancellationToken::new();
        let started = Instant::now();
        let task = tokio::spawn(retry_keys(Arc::clone(&target), token.clone()));
        for _ in 0..3 {
            target.retried.notified().await;
        }

        target.key_failures.notify_one();
        target.retried.notified().await;
        token.cancel();
        task.await.unwrap();

        let times: Vec<Duration> = target
            .times
            .lock()
            .unwrap()
            .iter()
            .map(|time| *time - started)
            .collect();
        assert_eq!(times[..3], [Duration::ZERO, FIRST_RETRY_DELAY, FIRST_RETRY_DELAY * 3]);
        assert_eq!(times.len(), 4);
    }
    use architecturekit::testing::{project, StoredEvent};
    use architecturekit::Subject;
    use futures::{FutureExt as _, StreamExt as _};
    use serde_json::json;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    fn added(id: u32, connection_id: &str) -> StoredEvent {
        StoredEvent::raw(
            Subject::new(&format!("/identity/connection/{connection_id}")),
            id,
            "com.impierce.unicore.identity.connection.added",
            json!({
                "connection_id": connection_id,
                "display": null,
                "url": "https://issuer.example/",
                "dids": [],
                "first_interacted_at": null,
                "last_interacted_at": null,
                "validations": [],
            }),
        )
    }

    fn removed(id: u32, connection_id: &str) -> StoredEvent {
        StoredEvent::raw(
            Subject::new(&format!("/identity/connection/{connection_id}")),
            id,
            "com.impierce.unicore.identity.connection.removed",
            json!({ "connection_id": connection_id }),
        )
    }

    /// The bridge numbers the events of each connection from its first one, also those up to `start`, and publishes
    /// only the integration events after it, with the types and IDs of the event store before; a removal has none, and
    /// an event on a subject that names no connection is skipped.
    #[tokio::test]
    async fn the_bridge_publishes_the_events_after_its_start_numbered_per_connection() {
        let event_bus = EventBusHandle::default();
        let mut published = event_bus.subscribe(EventFilter::default());
        let bridge = ConnectionBridge::new(event_bus.clone(), Some(Revision::from(1)));

        project(
            &bridge,
            [
                added(0, "a"),
                removed(1, "a"),
                added(2, "b"),
                StoredEvent::raw(
                    Subject::new("/identity/connection"),
                    3u32,
                    "com.impierce.unicore.identity.connection.removed",
                    json!({ "connection_id": "c" }),
                ),
                removed(4, "b"),
                added(5, "c"),
            ],
        )
        .await
        .unwrap();

        // The bus has every event the bridge published once the projection has applied them.
        let mut events = Vec::new();
        while let Some(Some(event)) = published.next().now_or_never() {
            let event = event.unwrap();
            events.push((event.id, event.event_type));
        }
        assert_eq!(
            events,
            [
                (
                    "connection:b:1".to_string(),
                    "com.impierce.unicore.connection.invitation.created".to_string()
                ),
                (
                    "connection:c:1".to_string(),
                    "com.impierce.unicore.connection.invitation.created".to_string()
                ),
            ]
        );
    }
}
