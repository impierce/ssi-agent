//! The application facade of the event publishing context on `ArchitectureKit`: executes the commands of the event
//! publishers through a [`Store`], keeps the read model `event-publishers` up to date with a projection, and offers one
//! method per use case of the routes.
//!
//! - **Order:** a use case asks the checker first, then executes its command.
//! - **Answers:** creating answers from the event written; updating with the state the command was decided on, with
//!   the events it wrote, if any; the other commands answer with the ID. No answer comes from the read model, and none
//!   needs a second read.
//! - **Read your writes:** a use case then waits until the read model shows the events it wrote, and, once
//!   [`EventPublishing::wait_for_workers`] named them, until the workers of this instance have followed them, both
//!   within one deadline of [`READ_YOUR_WRITES`]: a query after it sees the change, and the worker of the publisher on
//!   this instance has started, been replaced or stopped. A read model or workers that do not catch up in time are
//!   logged, and the use case answers as carried out, which it was. The workers of other instances follow the events
//!   by themselves, later.
//! - **Conflicts:** two commands at the same time on one publisher meet a conflict; the store decides the later one
//!   again on the state the earlier one left, up to [`CONFLICT_RETRIES`] times, as the lock of the implementation on
//!   `cqrs-es` serialized them.

use crate::access::{Access, READ_OPERATION};
use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use crate::domain::event_publisher::error::EventPublisherError;
use crate::domain::event_publisher::services::KnownEventTypes;
use crate::publisher::{
    activate_event_publisher, create_event_publisher, deactivate_event_publisher, delete_event_publisher,
    update_event_publisher, ActivateEventPublisher, Clock, CreateEventPublisher, Created, DeactivateEventPublisher,
    DeleteEventPublisher, Publisher, PublisherDecider, PublisherEvent, PublisherId, Rules, UpdateEventPublisher,
};
use crate::read_model::{self, EventPublishers, PublisherItem};
use crate::workers::PublisherWorkers;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError, Phase,
    ProjectionOptions, ProjectionRun, Reconnect, RegisterSchemasError, Revision, Revisioned, State, Store, Subjects,
};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, Progress, StoreFailure, Supervision};
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use tracing::warn;

/// The client of the database the context runs on.
pub use architecturekit::eventsourcingdb::Client as DatabaseClient;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The name of the projection of the read model, as `/readyz` and the log name it.
const PROJECTION_NAME: &str = "event-publishing-event-publishers";

/// How often the store decides a command again after a conflict.
pub const CONFLICT_RETRIES: usize = 3;

/// The schemas of every event type of the event publishing context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    PublisherEvent::schemas()
}

/// Why the context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the event publishing event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("the read model of the event publishing context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the context failed.
#[derive(Debug, thiserror::Error)]
pub enum EventPublishingError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// A decider refused the command, or the ID names no publisher.
    #[error(transparent)]
    Refused(EventPublisherError),
    #[error(transparent)]
    Store(StoreFailure),
}

impl From<ExecuteError<EventPublisherError>> for EventPublishingError {
    fn from(error: ExecuteError<EventPublisherError>) -> Self {
        match classify(error) {
            Ok(refusal) => Self::Refused(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

/// A new ID, a UUID.
pub type IdSource = Arc<dyn Fn() -> uuid::Uuid + Send + Sync>;

/// What the context runs with besides its database.
pub struct Settings {
    /// The integration event types a filter may name.
    pub known_event_types: KnownEventTypes,
    /// Whether targets on the local network are allowed.
    pub allow_local_network_targets: bool,
    /// The time of the events.
    pub clock: Clock,
    /// The IDs of new publishers.
    pub ids: IdSource,
}

impl Settings {
    /// The clock and UUIDs v4 of the machine, with local network targets allowed as the build feature
    /// `allow-localhost` says.
    #[must_use]
    pub fn system(known_event_types: KnownEventTypes) -> Self {
        Self {
            known_event_types,
            allow_local_network_targets: cfg!(feature = "allow-localhost"),
            clock: Arc::new(chrono::Utc::now),
            ids: Arc::new(uuid::Uuid::new_v4),
        }
    }
}

/// A publisher to create.
#[derive(Clone, Debug)]
pub struct NewPublisher {
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
}

/// What to change of a publisher: left out keeps a value, a `description` of `Some(None)` removes it.
#[derive(Clone, Debug, Default)]
#[allow(
    clippy::option_option,
    reason = "left out keeps the description, `null` removes it, as the route reads it"
)]
pub struct PublisherChanges {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub filter: Option<EventPublisherFilter>,
    pub config: Option<EventPublisherConfig>,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Event publishing projection reconnects"
    );
}

struct Deciders {
    create: PublisherDecider<CreateEventPublisher>,
    update: PublisherDecider<UpdateEventPublisher>,
    activate: PublisherDecider<ActivateEventPublisher>,
    deactivate: PublisherDecider<DeactivateEventPublisher>,
    delete: PublisherDecider<DeleteEventPublisher>,
}

/// How far the workers of this instance have followed the publisher events, and the run of their projection.
struct Workers {
    progress: Progress,
    run: ProjectionRun,
}

/// What the use cases share.
struct Inner {
    store: Store,
    deciders: Deciders,
    publishers: Arc<EventPublishers>,
    /// The run of the projection of `publishers`.
    projection: ProjectionRun,
    /// The workers a command waits for, once named.
    workers: OnceLock<Workers>,
    ids: IdSource,
}

impl Inner {
    async fn execute<C>(
        &self,
        decider: &PublisherDecider<C>,
        command: C,
    ) -> Result<Vec<StoredEvent>, EventPublishingError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written =
            eventsourcingdb::execute_with_detail(&self.store, decider, command, EventPublisherError::detail).await?;
        self.read_your_writes(&written).await;
        Ok(written)
    }

    /// Waits until the read model shows `written`, and then until the workers have followed it, both within one
    /// deadline of [`READ_YOUR_WRITES`]; not at all, or no longer, for one whose projection has stopped, which its
    /// supervision logs.
    async fn read_your_writes(&self, written: &[StoredEvent]) {
        let Some(revision) = architecturekit::revision_of(written) else {
            return;
        };
        let deadline = tokio::time::Instant::now() + READ_YOUR_WRITES;
        wait_until(
            &self.publishers.view,
            &self.projection,
            revision,
            deadline,
            PROJECTION_NAME,
        )
        .await;
        if let Some(workers) = self.workers.get() {
            wait_until(
                &workers.progress,
                &workers.run,
                revision,
                deadline,
                crate::workers::PROJECTION_NAME,
            )
            .await;
        }
    }
}

/// Waits until `followed` has handled `revision`, until `deadline` at the latest, and not at all, or no longer, once
/// `run`, its projection, named `projection`, has stopped. Not in time is logged.
async fn wait_until<V: Revisioned<Error = Infallible>>(
    followed: &V,
    run: &ProjectionRun,
    revision: Revision,
    deadline: tokio::time::Instant,
    projection: &'static str,
) {
    if run.status().phase == Phase::Stopped {
        return;
    }
    tokio::select! {
        waited = eventsourcingdb::read_your_writes::wait_until(followed, Some(revision), deadline) => {
            if let Err(error) = waited {
                warn!(projection, error = %error, "Event publishing projection behind a command");
            }
        }
        () = run.done() => {}
    }
}

/// The ID `id` names, or the refusal that no publisher exists under it.
fn publisher_id(id: &str) -> Result<PublisherId, EventPublishingError> {
    PublisherId::new(id).ok_or(EventPublishingError::Refused(
        EventPublisherError::EventPublisherNotFound,
    ))
}

/// The event publishing context, running.
pub struct EventPublishing {
    inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for EventPublishing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventPublishing")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl EventPublishing {
    /// Starts the context on the database of `client`: registers the schemas of the events, starts the projection,
    /// which rebuilds the read model from the first event on, and returns once it has caught up. Every event is written
    /// with `source`.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or the projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(
        client: DatabaseClient,
        source: impl Into<String>,
        settings: Settings,
    ) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        let store = Store::builder(client, source)
            .reconnect_observer(log_reconnect)
            .conflict_retries(CONFLICT_RETRIES)
            .build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let rules = Rules {
            known_event_types: settings.known_event_types,
            allow_local_network_targets: settings.allow_local_network_targets,
            clock: settings.clock,
            size,
        };
        let token = CancellationToken::new();
        let publishers = Arc::new(EventPublishers::default());
        let projection = store.start_projection(
            Subjects::tree(crate::publisher::subjects::root()),
            Arc::clone(&publishers),
            token.child_token(),
            ProjectionOptions::named(PROJECTION_NAME),
        );
        wait_caught_up(&[&projection]).await.map_err(StartError::CaughtUp)?;
        let supervision = Supervision::start("event-publishing", vec![projection.clone()]);
        Ok(Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders {
                    create: create_event_publisher(rules.clone()),
                    update: update_event_publisher(rules.clone()),
                    activate: activate_event_publisher(rules.clone()),
                    deactivate: deactivate_event_publisher(rules.clone()),
                    delete: delete_event_publisher(rules),
                },
                publishers,
                projection,
                workers: OnceLock::new(),
                ids: settings.ids,
            }),
            token,
            supervision,
        })
    }

    /// The projection of the read model, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// A token cancelled when the context stops, for tasks that run on it.
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }

    /// Makes every command that writes wait, within its deadline, until `workers`, the workers of the publishers on
    /// this instance, have followed what it wrote, so that it answers after their worker of the publisher has started,
    /// been replaced or stopped. Only the first workers named are waited for.
    pub fn wait_for_workers(&self, workers: &PublisherWorkers) {
        let _ = self.inner.workers.set(Workers {
            progress: workers.progress().clone(),
            run: workers.supervision().runs()[0].clone(),
        });
    }

    /// The store of the context, for the tasks that observe its events.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Stops the projection and waits until it has stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        self.inner.projection.done().await;
    }

    /// Creates a publisher under a new ID, and answers with it as created, its header values redacted.
    ///
    /// # Errors
    ///
    /// If the caller may not, a rule refuses it, or the store fails.
    pub async fn create_event_publisher(
        &self,
        access: &Access,
        publisher: NewPublisher,
    ) -> Result<PublisherItem, EventPublishingError> {
        let id = (self.inner.ids)().to_string();
        access
            .authorize_command(&id, CreateEventPublisher::OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let command = CreateEventPublisher {
            id: publisher_id(&id)?,
            name: publisher.name,
            description: publisher.description,
            enabled: publisher.enabled,
            filter: publisher.filter,
            config: publisher.config,
        };
        let written = self.inner.execute(&self.inner.deciders.create, command).await?;
        let created = written_event::<Created>(&written)
            .map_err(|error| EventPublishingError::Store(StoreFailure::Unexpected(Box::new(error))))?
            .ok_or_else(|| {
                EventPublishingError::Store(StoreFailure::OutcomeUnknown(
                    "no event `created` was written".to_string(),
                ))
            })?
            .data;
        Ok(PublisherItem {
            id: created.id,
            name: created.name,
            description: created.description,
            enabled: created.enabled,
            filter: created.filter,
            config: Some(created.config),
            created_at: created.occurred_at,
            last_modified_at: created.occurred_at,
        }
        .redacted())
    }

    /// Changes the publisher `id`, and answers with it as it is afterwards, its header values redacted.
    ///
    /// # Errors
    ///
    /// If the caller may not, no publisher exists under `id`, a rule refuses it, or the store fails.
    pub async fn update_event_publisher(
        &self,
        access: &Access,
        id: &str,
        changes: PublisherChanges,
    ) -> Result<PublisherItem, EventPublishingError> {
        access
            .authorize_command(id, UpdateEventPublisher::OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let id = publisher_id(id)?;
        // The state after this command: the state the decider decided on, with the events it decided, of its last
        // attempt, which is the one written.
        let after = Arc::new(Mutex::new(Publisher::default()));
        let decider = {
            let inner = Arc::clone(&self.inner);
            let after = Arc::clone(&after);
            PublisherDecider::new(move |command: UpdateEventPublisher, publisher: Publisher| {
                let inner = Arc::clone(&inner);
                let after = Arc::clone(&after);
                async move {
                    let decided = inner.deciders.update.decide(command, publisher.clone()).await;
                    if let Ok(events) = &decided {
                        *after.lock().unwrap_or_else(PoisonError::into_inner) =
                            events.iter().fold(publisher, State::evolve);
                    }
                    decided
                }
            })
        };
        self.inner
            .execute(
                &decider,
                UpdateEventPublisher {
                    id,
                    name: changes.name,
                    description: changes.description,
                    filter: changes.filter,
                    config: changes.config,
                },
            )
            .await?;
        let Publisher(publisher) = std::mem::take(&mut *after.lock().unwrap_or_else(PoisonError::into_inner));
        let publisher = publisher.ok_or(EventPublishingError::Refused(
            EventPublisherError::EventPublisherNotFound,
        ))?;
        Ok(PublisherItem {
            id: publisher.id,
            name: publisher.name,
            description: publisher.description,
            enabled: publisher.enabled,
            filter: publisher.filter,
            config: Some(publisher.config),
            created_at: publisher.created_at,
            last_modified_at: publisher.last_modified_at,
        }
        .redacted())
    }

    /// Enables the publisher `id`, and answers with its ID.
    ///
    /// # Errors
    ///
    /// If the caller may not, no publisher exists under `id`, or the store fails.
    pub async fn activate_event_publisher(&self, access: &Access, id: &str) -> Result<String, EventPublishingError> {
        access
            .authorize_command(id, ActivateEventPublisher::OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let command = ActivateEventPublisher { id: publisher_id(id)? };
        self.inner.execute(&self.inner.deciders.activate, command).await?;
        Ok(id.to_string())
    }

    /// Disables the publisher `id`, and answers with its ID.
    ///
    /// # Errors
    ///
    /// If the caller may not, no publisher exists under `id`, or the store fails.
    pub async fn deactivate_event_publisher(&self, access: &Access, id: &str) -> Result<String, EventPublishingError> {
        access
            .authorize_command(id, DeactivateEventPublisher::OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let command = DeactivateEventPublisher { id: publisher_id(id)? };
        self.inner.execute(&self.inner.deciders.deactivate, command).await?;
        Ok(id.to_string())
    }

    /// Deletes the publisher `id`, and answers with its ID.
    ///
    /// # Errors
    ///
    /// If the caller may not, no publisher exists under `id`, or the store fails.
    pub async fn delete_event_publisher(&self, access: &Access, id: &str) -> Result<String, EventPublishingError> {
        access
            .authorize_command(id, DeleteEventPublisher::OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let command = DeleteEventPublisher { id: publisher_id(id)? };
        self.inner.execute(&self.inner.deciders.delete, command).await?;
        Ok(id.to_string())
    }

    /// The publisher `id`, its header values redacted, from the read model.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn event_publisher(
        &self,
        access: &Access,
        id: &str,
    ) -> Result<Option<PublisherItem>, EventPublishingError> {
        access
            .authorize_query(Some(id), READ_OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let Ok(item) = read_model::event_publisher(&self.inner.publishers.view, id).await;
        Ok(item)
    }

    /// Every publisher, by creation and then ID, its header values redacted, from the read model.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn event_publishers(&self, access: &Access) -> Result<Vec<PublisherItem>, EventPublishingError> {
        access
            .authorize_query(None, READ_OPERATION)
            .await
            .map_err(EventPublishingError::Authorization)?;
        let Ok(items) = read_model::event_publishers(&self.inner.publishers.view).await;
        Ok(items)
    }
}

impl Drop for EventPublishing {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
