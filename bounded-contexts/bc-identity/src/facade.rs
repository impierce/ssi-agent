//! The application facade of the identity context: executes its commands through an `ArchitectureKit` [`Store`],
//! keeps the read models up to date with projections, and offers one method per use case of the HTTP routes, of the
//! start of the application and of the other contexts.
//!
//! - **Order:** a use case asks every authorization question first, the read of its answer included, then calls
//!   what it calls outside, then executes its commands.
//! - **Answers:** a command answers from what it wrote, or from the events of its subject, never from a read model.
//! - **Reads of state:** what a use case decides on before its commands is read from the events of the subject,
//!   which do not lag as a read model may.
//! - **Read your writes:** a command then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in time is logged,
//!   and the command answers as carried out, which it was.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.

use crate::access::queries::{ConnectionQuery, ConnectionsQuery, ProfileQuery};
use crate::access::Access;
use crate::configuration::{NoProfileObserver, ProfileObserver};
use crate::connection::{
    self, accept_connection_changes, add_connection, remove_connection, sync_connection, url_to_sync,
    AcceptConnectionChanges, AddConnection, Connection, ConnectionAdded, ConnectionEvent, Fetched, RemoveConnection,
    SyncConnection,
};
use crate::error::{ConnectionError, ProfileError};
use crate::integration_events::{ConnectionIntegrationEvents, IntegrationEventSink};
use crate::profile::{
    create_profile, update_country, update_description, update_display_name, update_logo, update_source, CreateProfile,
    Profile, ProfileDecider, ProfileEvent, Source, UpdateCountry, UpdateDescription, UpdateDisplayName, UpdateLogo,
    UpdateSource,
};
use crate::projections::{self, ConnectionItem, ProfileItem};
use crate::queries;
use crate::responses::{ConnectionDto, ProfileDto};
use crate::subjects::{CONNECTIONS, PROFILE};
use crate::{Id, PROFILE_ID};
use agent_identity::services::IdentityServices;
use agent_shared::config::{Display, Logo};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    step_stored, wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError,
    InMemoryView, Permanent, ProjectionOptions, ProjectionRun, ReadError, ReadOptions, Reconnect, RegisterSchemasError,
    Revisioned, State, Store, Subject, Subjects,
};
use chrono::{DateTime, Utc};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::StreamExt as _;
use identity_kit::did::Did;
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::warn;

/// The client of the database the identity context runs on.
pub use architecturekit::eventsourcingdb::Client;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The schemas of every event type of the identity context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [ProfileEvent::schemas(), ConnectionEvent::schemas()].concat()
}

/// Why the identity context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the identity event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the identity context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the identity context failed.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// The profile refused a command.
    #[error(transparent)]
    Profile(ProfileError),
    /// A connection refused a command.
    #[error(transparent)]
    Connection(ConnectionError),
    #[error(transparent)]
    Store(StoreFailure),
}

impl IdentityError {
    fn store<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> Self) -> Self
    where
        D: std::error::Error + 'static,
    {
        match classify(error) {
            Ok(refusal) => decider(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

/// The failure of the store a failed read is.
fn read_failure(error: ReadError) -> StoreFailure {
    match error {
        ReadError::Transient(error) => StoreFailure::Unavailable(error),
        ReadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        ReadError::Permanent(error) => StoreFailure::Unexpected(error),
        ReadError::EmptyRange(range) => StoreFailure::OutcomeUnknown(range.to_string()),
    }
}

/// The time of a use case.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// What the context runs with besides its database.
pub struct Settings {
    /// What reaches outside: the HTTP client and the resolver of DIDs that fetch from other organisations, the secret
    /// manager, the public URL.
    pub services: Arc<IdentityServices>,
    /// The time of the use cases, recorded in their events.
    pub clock: Clock,
    /// Told the profile after each use case that may have changed it, such as
    /// [`ConfigurationDisplay`](crate::configuration::ConfigurationDisplay).
    pub profile_observer: Arc<dyn ProfileObserver>,
}

impl Settings {
    /// With `services`, the system clock, and no profile observer.
    #[must_use]
    pub fn new(services: Arc<IdentityServices>) -> Self {
        Self {
            services,
            clock: Arc::new(Utc::now),
            profile_observer: Arc::new(NoProfileObserver),
        }
    }
}

/// The changes of `PATCH /v0/profile`: a field that is `None` is not changed; `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct ProfileChanges {
    pub display_name: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub logo: Option<Option<Logo>>,
    pub country: Option<Option<String>>,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Identity projection reconnects"
    );
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does not show it in
/// time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_for(view, written).await {
        warn!(read_model, error = %error, "Identity read model behind a command");
    }
}

pub(crate) struct Deciders {
    create_profile: ProfileDecider<CreateProfile>,
    update_display_name: ProfileDecider<UpdateDisplayName>,
    update_description: ProfileDecider<UpdateDescription>,
    update_logo: ProfileDecider<UpdateLogo>,
    update_country: ProfileDecider<UpdateCountry>,
    update_source: ProfileDecider<UpdateSource>,
}

impl Deciders {
    fn new(size: &EventSize) -> Self {
        Self {
            create_profile: create_profile(size.clone()),
            update_display_name: update_display_name(size.clone()),
            update_description: update_description(size.clone()),
            update_logo: update_logo(size.clone()),
            update_country: update_country(size.clone()),
            update_source: update_source(size.clone()),
        }
    }
}

/// What the use cases share.
pub(crate) struct Inner {
    store: Store,
    pub(crate) size: EventSize,
    deciders: Deciders,
    profiles: Arc<projections::Profiles>,
    connections: Arc<projections::Connections>,
    services: Arc<IdentityServices>,
    clock: Clock,
    profile_observer: Arc<dyn ProfileObserver>,
}

impl Inner {
    async fn execute<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, ExecuteError<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        eventsourcingdb::execute(&self.store, decider, command).await
    }

    /// The state of `subject` as its events say.
    pub(crate) async fn load<S: State>(&self, subject: &Subject) -> Result<S, StoreFailure> {
        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions::default();
        let events = self.store.read(&subjects, &options).await.map_err(read_failure)?;
        let mut events = std::pin::pin!(events);
        let mut state = S::default();
        while let Some(stored) = events.next().await {
            let stored = stored.map_err(read_failure)?;
            state = step_stored(&state, &stored).map_err(|error| read_failure(error.into()))?;
        }
        Ok(state)
    }

    /// Executes a command of the profile and waits for its read model.
    async fn execute_on_profile<C>(&self, decider: &ProfileDecider<C>, command: C) -> Result<(), IdentityError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| IdentityError::store(error, IdentityError::Profile))?;
        read_your_writes(&self.profiles.view, &written, "profiles").await;
        Ok(())
    }

    /// Brings a created `profile` in line with `display` of `source`, if either is provisioned.
    async fn align_with_display(
        &self,
        profile: &Profile,
        display: &Display,
        source: Source,
    ) -> Result<(), IdentityError> {
        let inner = self;
        if source == Source::Provisioned || profile.source == Source::Provisioned {
            // Every update sets the source too.
            let mut current_source = profile.source;
            if profile.display_name.as_ref() != Some(&display.name) {
                let command = UpdateDisplayName {
                    display_name: display.name.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_display_name, command)
                    .await?;
                current_source = source;
            }
            if profile.logo != display.logo {
                let command = UpdateLogo {
                    logo: display.logo.clone(),
                    source,
                };
                inner.execute_on_profile(&inner.deciders.update_logo, command).await?;
                current_source = source;
            }
            if profile.description != display.description {
                let command = UpdateDescription {
                    description: display.description.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_description, command)
                    .await?;
                current_source = source;
            }
            if profile.country != display.country {
                let command = UpdateCountry {
                    country: display.country.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_country, command)
                    .await?;
                current_source = source;
            }
            if current_source != source {
                inner
                    .execute_on_profile(&inner.deciders.update_source, UpdateSource { source })
                    .await?;
            }
        }
        Ok(())
    }

    /// Executes a command of a connection and waits for its read model.
    pub(crate) async fn execute_on_connection<C>(
        &self,
        decider: &connection::ConnectionDecider<C>,
        command: C,
    ) -> Result<Vec<StoredEvent>, IdentityError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| IdentityError::store(error, IdentityError::Connection))?;
        read_your_writes(&self.connections.view, &written, "connections").await;
        Ok(written)
    }

    /// Tells the observer the profile as its events say. A profile that cannot be read is logged and not told: the
    /// commands before were carried out.
    async fn tell_profile(&self) {
        match self.load::<Profile>(&PROFILE).await {
            Ok(profile) => self.profile_observer.profile_changed(&profile),
            Err(error) => warn!(error = error_chain(&error), "Profile not told after a change"),
        }
    }
}

/// The identity context, running.
pub struct Identity {
    pub(crate) inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Starts the identity context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict
    /// retries, as the stores of the other contexts on `EventSourcingDB`.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or a projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(client: Client, source: impl Into<String>, settings: Settings) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let profiles = Arc::new(projections::Profiles::default());
        let connections = Arc::new(projections::Connections::default());
        let runs: Vec<ProjectionRun> = vec![
            store.start_projection(
                Subjects::tree(PROFILE.clone()),
                Arc::clone(&profiles),
                token.clone(),
                ProjectionOptions::named("identity-profiles"),
            ),
            store.start_projection(
                Subjects::tree(CONNECTIONS.root()),
                Arc::clone(&connections),
                token.clone(),
                ProjectionOptions::named("identity-connections"),
            ),
        ];
        let Settings {
            services,
            clock,
            profile_observer,
        } = settings;
        let identity = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders::new(&size),
                size,
                profiles,
                connections,
                services,
                clock,
                profile_observer,
            }),
            token,
            supervision: Supervision::start("identity", runs),
        };
        wait_caught_up(&identity.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(identity)
    }

    /// The view of `profiles`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn profiles_view(&self) -> &InMemoryView<String, ProfileItem> {
        &self.inner.profiles.view
    }

    /// The view of `connections`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn connections_view(&self) -> &InMemoryView<String, ConnectionItem> {
        &self.inner.connections.view
    }

    /// Starts a projection of the connection events from the first on that hands the integration event of each to
    /// `sink`, with the types, payloads and IDs of `agent_identity`, until the context is stopped. Nothing starts it
    /// yet; the application does at the cut-over.
    #[must_use]
    pub fn start_connection_integration_events(&self, sink: Arc<dyn IntegrationEventSink>) -> ProjectionRun {
        self.inner.store.start_projection(
            Subjects::tree(CONNECTIONS.root()),
            Arc::new(ConnectionIntegrationEvents::new(sink)),
            self.token.clone(),
            ProjectionOptions::named("identity-connection-integration-events"),
        )
    }

    /// The projections of the read models, watched since the start: a run that ends with a failure has been logged at
    /// `error`, and [`Supervision::is_ready`] tells the readiness probe whether the read models can be relied on.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the projections and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
    }

    // Profile.

    /// `GET /v0/profile`: the profile, `None` without one.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn profile(&self, access: &Access) -> Result<Option<ProfileDto>, IdentityError> {
        access.authorize_query::<ProfileQuery>(Some(PROFILE_ID)).await?;
        let Ok(profile) = queries::profile(&self.inner.profiles.view).await;
        Ok(profile.map(ProfileDto::from))
    }

    /// `PATCH /v0/profile`: one update per field the changes name, with the source `Runtime`, in the order display
    /// name, description, logo, country; a cleared display name becomes the empty string. Every command is
    /// authorized before the first is executed. The first refusal ends the use case; the commands before it stay
    /// written. Then the profile is told to the observer, if every command was carried out.
    ///
    /// # Errors
    ///
    /// If the caller may not, a command is refused, or the store fails.
    pub async fn update_profile(&self, access: &Access, changes: ProfileChanges) -> Result<(), IdentityError> {
        let ProfileChanges {
            display_name,
            description,
            logo,
            country,
        } = changes;
        let operations = [
            display_name.as_ref().map(|_| UpdateDisplayName::OPERATION),
            description.as_ref().map(|_| UpdateDescription::OPERATION),
            logo.as_ref().map(|_| UpdateLogo::OPERATION),
            country.as_ref().map(|_| UpdateCountry::OPERATION),
        ];
        for operation in operations.into_iter().flatten() {
            access.authorize_command(PROFILE_ID, operation).await?;
        }
        let inner = &self.inner;
        let source = Source::Runtime;
        if let Some(display_name) = display_name {
            let command = UpdateDisplayName {
                display_name: display_name.unwrap_or_default(),
                source,
            };
            inner
                .execute_on_profile(&inner.deciders.update_display_name, command)
                .await?;
        }
        if let Some(description) = description {
            let command = UpdateDescription { description, source };
            inner
                .execute_on_profile(&inner.deciders.update_description, command)
                .await?;
        }
        if let Some(logo) = logo {
            inner
                .execute_on_profile(&inner.deciders.update_logo, UpdateLogo { logo, source })
                .await?;
        }
        if let Some(country) = country {
            inner
                .execute_on_profile(&inner.deciders.update_country, UpdateCountry { country, source })
                .await?;
        }
        inner.tell_profile().await;
        Ok(())
    }

    /// The start of the application: brings the profile in line with the first display of the configuration,
    /// `display`, which is `provisioned` or the default. Decided from the events of the profile, so that a start
    /// changes nothing when nothing differs:
    ///
    /// - without a profile, creates it from `display`, or with every field `null` without one;
    /// - with a profile, if `display` is provisioned or the profile is: updates each field that differs, in the order
    ///   display name, logo, description, country, then the source, if it differs;
    /// - without `display`, clears display name (to the empty string), logo and country of a provisioned profile,
    ///   with the source `Default`, those that are not cleared already.
    ///
    /// Then the profile is told to the observer.
    ///
    /// # Errors
    ///
    /// If a command is refused or the store fails.
    pub async fn ensure_profile(&self, display: Option<&Display>, provisioned: bool) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let profile = inner.load::<Profile>(&PROFILE).await.map_err(IdentityError::Store)?;
        let source = if provisioned {
            Source::Provisioned
        } else {
            Source::Default
        };
        if !profile.created {
            let command = match display {
                Some(display) => CreateProfile {
                    profile_id: PROFILE_ID.to_string(),
                    display_name: Some(display.name.clone()),
                    description: display.description.clone(),
                    logo: display.logo.clone(),
                    country: display.country.clone(),
                    source,
                },
                None => CreateProfile {
                    profile_id: PROFILE_ID.to_string(),
                    display_name: None,
                    description: None,
                    logo: None,
                    country: None,
                    source,
                },
            };
            inner
                .execute_on_profile(&inner.deciders.create_profile, command)
                .await?;
        } else if let Some(display) = display {
            inner.align_with_display(&profile, display, source).await?;
        } else if profile.source == Source::Provisioned {
            if profile.display_name.is_some() {
                let command = UpdateDisplayName {
                    display_name: String::new(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_display_name, command)
                    .await?;
            }
            if profile.logo.is_some() {
                let command = UpdateLogo { logo: None, source };
                inner.execute_on_profile(&inner.deciders.update_logo, command).await?;
            }
            if profile.country.is_some() {
                let command = UpdateCountry { country: None, source };
                inner
                    .execute_on_profile(&inner.deciders.update_country, command)
                    .await?;
            }
        }
        inner.tell_profile().await;
        Ok(())
    }
}

/// The ID of the connection a caller names, or [`ConnectionError::ConnectionNotFound`] if it can name none.
fn connection_id(id: &str) -> Result<Id, IdentityError> {
    Id::new(id).map_err(|_| IdentityError::Connection(ConnectionError::ConnectionNotFound))
}

impl Identity {
    // Connections.

    /// `POST /v0/connections`: adds the connection `connection_id`, which the caller generated, of the credential
    /// issuer at `url`, which the caller normalized. The connection is read from its events first: one that has an
    /// event refuses it before anything is fetched. Then the issuer is fetched and the decision made. Answers with the
    /// connection as written.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn add_connection(
        &self,
        access: &Access,
        connection_id: Id,
        url: url::Url,
    ) -> Result<ConnectionDto, IdentityError> {
        access
            .authorize_command(connection_id.as_str(), AddConnection::OPERATION)
            .await?;
        access
            .authorize_internal_query::<ConnectionQuery>(Some(connection_id.as_str()))
            .await?;
        let inner = &self.inner;
        let known = inner
            .load::<Connection>(&connection::subject(&connection_id))
            .await
            .map_err(IdentityError::Store)?;
        if known.known {
            return Err(IdentityError::Connection(ConnectionError::AlreadyExists));
        }
        let fetched = Arc::new(Box::pin(Fetched::from(&inner.services, &url, (inner.clock)())).await);
        let written = inner
            .execute_on_connection(
                &add_connection(inner.size.clone(), fetched),
                AddConnection { connection_id, url },
            )
            .await?;
        written_event::<ConnectionAdded>(&written)
            .map_err(|error| IdentityError::Store(StoreFailure::Unexpected(error)))?
            .map(|added| ConnectionDto::from(added.data))
            .ok_or_else(|| IdentityError::Store(StoreFailure::OutcomeUnknown("no connection was written".to_string())))
    }

    /// `POST /v0/connections/sync-connection`: syncs the connection `id`. The connection is read from its events
    /// first: one that does not exist or has no URL refuses it before anything is fetched.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn sync_connection(&self, access: &Access, id: &str) -> Result<(), IdentityError> {
        access.authorize_command(id, SyncConnection::OPERATION).await?;
        let connection_id = connection_id(id)?;
        let inner = &self.inner;
        let connection = inner
            .load::<Connection>(&connection::subject(&connection_id))
            .await
            .map_err(IdentityError::Store)?;
        let url = url_to_sync(&connection, &connection_id).map_err(IdentityError::Connection)?;
        let fetched = Arc::new(Box::pin(Fetched::from(&inner.services, &url, (inner.clock)())).await);
        inner
            .execute_on_connection(
                &sync_connection(inner.size.clone(), fetched),
                SyncConnection { connection_id },
            )
            .await?;
        Ok(())
    }

    /// `POST /v0/connections/accept-pending-changes`: accepts the pending changes of the connection `id`.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn accept_connection_changes(&self, access: &Access, id: &str) -> Result<(), IdentityError> {
        access.authorize_command(id, AcceptConnectionChanges::OPERATION).await?;
        let connection_id = connection_id(id)?;
        let inner = &self.inner;
        inner
            .execute_on_connection(
                &accept_connection_changes((inner.clock)()),
                AcceptConnectionChanges { connection_id },
            )
            .await?;
        Ok(())
    }

    /// `POST /v0/connections/remove-connection`: removes the connection `id`.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn remove_connection(&self, access: &Access, id: &str) -> Result<(), IdentityError> {
        access.authorize_command(id, RemoveConnection::OPERATION).await?;
        let connection_id = connection_id(id)?;
        let inner = &self.inner;
        inner
            .execute_on_connection(&remove_connection(), RemoveConnection { connection_id })
            .await?;
        Ok(())
    }

    /// `GET /v0/connections/{id}`: the connection, `None` if there is none or it was removed.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn connection(&self, access: &Access, id: &str) -> Result<Option<ConnectionDto>, IdentityError> {
        access.authorize_query::<ConnectionQuery>(Some(id)).await?;
        let Ok(connection) = queries::connection(&self.inner.connections.view, id).await;
        Ok(connection.map(ConnectionDto::from))
    }

    /// `GET /v0/connections`: the connections, newest first, those of `url` and with `did` only, if given.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn connections(
        &self,
        access: &Access,
        url: Option<&url::Url>,
        did: Option<&Did>,
    ) -> Result<Vec<ConnectionDto>, IdentityError> {
        access.authorize_query::<ConnectionsQuery>(None).await?;
        let Ok(connections) = queries::connections(&self.inner.connections.view, url, did).await;
        Ok(connections.into_iter().map(ConnectionDto::from).collect())
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
