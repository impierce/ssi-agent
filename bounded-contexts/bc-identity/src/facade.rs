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

use crate::access::queries::{
    ConnectionQuery, ConnectionsQuery, DocumentQuery, DocumentsQuery, LinkedDomainsVerificationQuery, ProfileQuery,
    ServiceQuery, ServicesQuery,
};
use crate::access::Access;
use crate::configuration::{ConfigurationDisplay, ProfileObserver};
use crate::configuration::{SigningCache, SubjectSigningCache};
use crate::connection::{
    self, accept_connection_changes, add_connection, remove_connection, sync_connection, url_to_sync,
    AcceptConnectionChanges, AddConnection, Connection, ConnectionAdded, ConnectionEvent, Fetched, RemoveConnection,
    SyncConnection,
};
use crate::document::{
    add_public_key, add_service, create_document, deselect_signing_key, overwrite_previous_did_web, remove_public_key,
    remove_service, select_signing_key, update_document_status, update_public_keys, AddPublicKey, AddService,
    CreateDocument, DeselectSigningKey, DocumentDecider, DocumentEvent, DocumentState, OverwritePreviousDidWeb,
    RemovePublicKey, RemoveService, SelectSigningKey, UpdateDocumentStatus, UpdatePublicKeys,
};
use crate::error::ServiceError;
use crate::error::{ConnectionError, DocumentError, ProfileError};
use crate::key_source::{KeySource, KeySourceError};
use crate::keys::{load_key, signing_key, signing_keys_of};
use crate::profile::{
    create_profile, update_country, update_description, update_display_name, update_logo, update_source, CreateProfile,
    Profile, ProfileDecider, ProfileEvent, Source, UpdateCountry, UpdateDescription, UpdateDisplayName, UpdateLogo,
    UpdateSource,
};
use crate::projections::{self, ConnectionItem, DocumentItem, ProfileItem};
use crate::queries;
use crate::responses::ServiceDto;
use crate::responses::{ConnectionDto, ProfileDto, SigningKeyDto};
use crate::service::{
    add_linked_domains, add_linked_verifiable_presentations, remove_linked_domains,
    remove_linked_verifiable_presentations, renew_linked_domains_credentials, AddLinkedDomains,
    AddLinkedVerifiablePresentations, RemoveLinkedDomains, RemoveLinkedVerifiablePresentations,
    RenewLinkedDomainsCredentials, ServiceDecider, ServiceEvent, ServiceState,
};
use crate::services::document_can_link;
use crate::services::IdentityServices;
use crate::subjects::{CONNECTIONS, DOCUMENTS, PROFILE, SERVICES};
use crate::values::document::{Document, Status};
use crate::values::service::{linked_verifiable_presentation_service, Service};
use crate::verification::LinkedDomainsVerification;
use crate::{Id, PROFILE_ID};
use crate::{LINKED_DOMAINS_SERVICE_ID, LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID};
use agent_shared::config::{ApplicationConfiguration, SupportedDidMethod, ToggleOptions};
use agent_shared::config::{Display, Logo};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    step_stored, wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError,
    InMemoryView, Permanent, Projection, ProjectionOptions, ProjectionRun, ReadError, ReadOptions, Reconnect,
    RegisterSchemasError, Revisioned, State, Store, Subject, Subjects,
};
use chrono::{DateTime, Utc};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::StreamExt as _;
use identity_kit::did::Did;
use identity_kit::did::{DidDocument, DidUrl};
use identity_kit::domain_linkage::DomainLinkageConfiguration;
use identity_kit::jose::Signer as _;
use identity_kit::vc::Jwt;
use indexmap::IndexMap;
use jsonwebtoken::Algorithm;
use sha2::{Digest as _, Sha256};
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
    [
        ProfileEvent::schemas(),
        ConnectionEvent::schemas(),
        DocumentEvent::schemas(),
        ServiceEvent::schemas(),
    ]
    .concat()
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
    /// A document refused a command.
    #[error(transparent)]
    Document(DocumentError),
    /// A service refused a command.
    #[error(transparent)]
    Service(ServiceError),
    /// The holder context could not give a presentation.
    #[error("The holder could not give the presentation: {0}")]
    Holder(String),
    /// There is no enabled `did:web` document.
    #[error("There is no enabled `did:web` document")]
    NoDidWebDocument,
    /// No DID document has the DID of a verification method.
    #[error("No DID document has the DID `{0}`")]
    UnknownDid(String),
    /// The key of an added verification method cannot sign now.
    #[error("The key of `{method}` is not available to sign with: {reason}")]
    KeyNotAvailable { method: String, reason: String },
    /// The key source cannot give a key.
    #[error(transparent)]
    Key(KeySourceError),
    /// The start refuses the configuration, such as a public URL that would change the `did:web` of the instance.
    #[error("{0}")]
    Start(String),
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
        ReadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
        ReadError::EmptyRange(range) => StoreFailure::OutcomeUnknown(range.to_string()),
    }
}

/// The time of a use case.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// What the context runs with besides its database. Built with [`Settings::new`], which keeps the process-local state
/// other contexts read: there is no `Default`, and the settings that keep none exist for tests only.
pub struct Settings {
    /// What reaches outside: the HTTP client and the resolver of DIDs that fetch from other organisations, the secret
    /// manager, the public URL.
    pub services: Arc<IdentityServices>,
    /// The time of the use cases, recorded in their events.
    pub clock: Clock,
    /// Told the profile after each use case that may have changed it: [`ConfigurationDisplay`].
    pub profile_observer: Arc<dyn ProfileObserver>,
    /// The signing cache of the secret manager, kept in step with the documents: [`SubjectSigningCache`].
    pub signing_cache: Arc<dyn SigningCache>,
    /// How long a command waits for its read model to show what it wrote: [`READ_YOUR_WRITES`]. Positive.
    pub read_your_writes: std::time::Duration,
}

impl Settings {
    /// With `services` and the system clock; the profile is copied into the display of the global configuration
    /// ([`ConfigurationDisplay`]), and the signing cache of the secret manager of `services` follows the documents
    /// ([`SubjectSigningCache`]), which issuance, verification, authorization and the holder sign through.
    #[must_use]
    pub fn new(services: Arc<IdentityServices>) -> Self {
        Self {
            signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
            services,
            clock: Arc::new(Utc::now),
            profile_observer: Arc::new(ConfigurationDisplay),
            read_your_writes: READ_YOUR_WRITES,
        }
    }

    /// With `services` and the system clock, keeping no process-local state: no profile is copied and no signing
    /// cache kept, every key can sign. For tests of the context on its own, which must not change the global
    /// configuration other tests read.
    #[cfg(any(test, feature = "test_utils"))]
    #[must_use]
    pub fn isolated(services: Arc<IdentityServices>) -> Self {
        Self {
            services,
            clock: Arc::new(Utc::now),
            profile_observer: Arc::new(crate::configuration::NoProfileObserver),
            signing_cache: Arc::new(crate::configuration::NoSigningCache),
            read_your_writes: READ_YOUR_WRITES,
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

/// Waits until `view` shows `written`, up to `timeout`, so that a query after the command sees it. A view that does
/// not show it in time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(
    view: &V,
    written: &[StoredEvent],
    timeout: std::time::Duration,
    read_model: &str,
) {
    if let Err(error) = architecturekit::wait_for_written(view, written, timeout).await {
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
    pub(crate) documents: Arc<projections::Documents>,
    service_items: Arc<projections::Services>,
    /// Held while a use case on services runs, from filling in its command to synchronizing the documents, as
    /// the context before holds its service lifecycle lock.
    service_lifecycle: tokio::sync::Mutex<()>,
    /// The lock of the documents' keys: held by a use case on keys from its check of a key through its command until
    /// the signing cache is told, and by the start and the retry of keys while they tell the cache, so that none undoes
    /// the change of another.
    document_keys: tokio::sync::Mutex<()>,
    services: Arc<IdentityServices>,
    clock: Clock,
    profile_observer: Arc<dyn ProfileObserver>,
    signing_cache: Arc<dyn SigningCache>,
    read_your_writes: std::time::Duration,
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
        read_your_writes(&self.profiles.view, &written, self.read_your_writes, "profiles").await;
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
        read_your_writes(&self.connections.view, &written, self.read_your_writes, "connections").await;
        Ok(written)
    }

    /// Executes a command of a document and waits for its read model.
    pub(crate) async fn execute_on_document<C>(
        &self,
        decider: &DocumentDecider<C>,
        command: C,
    ) -> Result<Vec<StoredEvent>, IdentityError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| IdentityError::store(error, IdentityError::Document))?;
        read_your_writes(&self.documents.view, &written, self.read_your_writes, "documents").await;
        Ok(written)
    }

    /// Executes a command of a service and waits for its read model.
    pub(crate) async fn execute_on_service<C>(
        &self,
        decider: &ServiceDecider<C>,
        command: C,
    ) -> Result<Vec<StoredEvent>, IdentityError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| IdentityError::store(error, IdentityError::Service))?;
        read_your_writes(&self.service_items.view, &written, self.read_your_writes, "services").await;
        Ok(written)
    }

    /// The DID documents of the documents that can publish services.
    async fn linkable_documents(&self) -> Vec<DidDocument> {
        self.all_documents()
            .await
            .into_values()
            .filter(document_can_link)
            .filter_map(|document| document.document)
            .collect()
    }

    /// Every document, by ID, as the read model shows them after the last command waited for it.
    async fn all_documents(&self) -> IndexMap<String, Document> {
        let Ok(documents) = queries::all_documents(&self.documents.view).await;
        documents
    }

    /// The enabled `did:web` document that has a DID document, as the read model shows it.
    async fn did_web_document(&self) -> Option<Document> {
        self.all_documents().await.into_values().find(|document| {
            document.did_method == Some(SupportedDidMethod::Web)
                && document.status != Status::Disabled
                && document.document.is_some()
        })
    }

    /// Every document, by ID, as its events say, which do not lag as the read model may. If they cannot be read, as
    /// the read model shows them, which is logged.
    async fn documents_as_written(&self) -> IndexMap<String, Document> {
        match self.read_documents().await {
            Ok(documents) => documents,
            Err(error) => {
                warn!(
                    error = error_chain(&error),
                    "Documents not read for the signing cache; it follows the read model"
                );
                self.all_documents().await
            }
        }
    }

    /// Every document, by ID, folded from the events below the root of the documents, in the order of their first
    /// events.
    async fn read_documents(&self) -> Result<IndexMap<String, Document>, StoreFailure> {
        let subjects = Subjects::tree(DOCUMENTS.root());
        let options = ReadOptions::default();
        let events = self.store.read(&subjects, &options).await.map_err(read_failure)?;
        let mut events = std::pin::pin!(events);
        let mut states: IndexMap<String, DocumentState> = IndexMap::new();
        while let Some(stored) = events.next().await {
            let stored = stored.map_err(read_failure)?;
            let state = states.entry(stored.subject().to_string()).or_default();
            *state = step_stored(state, &stored).map_err(|error| read_failure(error.into()))?;
        }
        Ok(states
            .into_values()
            .map(|state| (state.document.document_id.clone(), state.document))
            .collect())
    }

    /// Tells the signing cache every document as its events say. The caller holds the lock of the documents' keys.
    async fn tell_documents(&self, _keys_locked: &tokio::sync::MutexGuard<'_, ()>) {
        self.signing_cache
            .documents_changed(&self.documents_as_written().await)
            .await;
    }

    /// Gives the signing cache `keys` as a key source gave them, then every document as its events say. The caller
    /// holds the lock of the documents' keys.
    async fn tell_keys_and_documents(
        &self,
        keys_locked: &tokio::sync::MutexGuard<'_, ()>,
        keys: Vec<(DidUrl, agent_secret_manager::subject::MethodKey)>,
    ) {
        self.signing_cache.keys_loaded(keys).await;
        self.tell_documents(keys_locked).await;
    }

    /// The added verification methods of the enabled `did:web` document, with the ID of their key.
    async fn added_keys(&self) -> IndexMap<DidUrl, String> {
        self.did_web_document()
            .await
            .map(|document| document.added_keys)
            .unwrap_or_default()
    }

    /// The added verification methods of the enabled `did:web` document whose key the signing cache holds as
    /// retriable, with the ID of their key.
    async fn unavailable_keys(&self) -> Vec<(DidUrl, String)> {
        let mut unavailable = Vec::new();
        for (method, key_id) in self.added_keys().await {
            if self.signing_cache.retriable(&method).await {
                unavailable.push((method, key_id));
            }
        }
        unavailable
    }

    /// Tells the observer the profile as its events say. A profile that cannot be read is not told, and fails the use
    /// case, although its commands were carried out, as the copy of the context before failed the request; the next
    /// change of the profile or the next start tells it.
    async fn tell_profile(&self) -> Result<(), IdentityError> {
        let profile = self.load::<Profile>(&PROFILE).await.map_err(IdentityError::Store)?;
        self.profile_observer.profile_changed(&profile);
        Ok(())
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
        let documents = Arc::new(projections::Documents::default());
        let service_items = Arc::new(projections::Services::default());
        let runs: Vec<ProjectionRun> = vec![
            store.start_projection(
                Subjects::tree(SERVICES.root()),
                Arc::clone(&service_items),
                token.clone(),
                ProjectionOptions::named("identity-services"),
            ),
            store.start_projection(
                Subjects::tree(DOCUMENTS.root()),
                Arc::clone(&documents),
                token.clone(),
                ProjectionOptions::named("identity-documents"),
            ),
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
            signing_cache,
            read_your_writes,
        } = settings;
        let identity = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders::new(&size),
                size,
                profiles,
                connections,
                documents,
                service_items,
                service_lifecycle: tokio::sync::Mutex::default(),
                document_keys: tokio::sync::Mutex::default(),
                services,
                clock,
                profile_observer,
                signing_cache,
                read_your_writes,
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

    /// The view of `documents`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn documents_view(&self) -> &InMemoryView<String, DocumentItem> {
        &self.inner.documents.view
    }

    /// The view of `services`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn services_view(&self) -> &InMemoryView<String, projections::ServiceItem> {
        &self.inner.service_items.view
    }

    /// The view of `connections`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn connections_view(&self) -> &InMemoryView<String, ConnectionItem> {
        &self.inner.connections.view
    }

    /// Starts `projection` on the connection events of the context, from the first one on, as a projection of the
    /// store of the context named `name`: the kit verifies every event, reconnects after a failure that may pass, from
    /// the last event applied, and ends the run after one that will not. It stops when `token` is cancelled; take it
    /// from [`Identity::child_token`] to stop it with the context too. The bridge of the connection integration events
    /// to the event bus was such a projection, until the integration event stream replaced the event bus.
    pub fn start_connection_projection<P: Projection>(
        &self,
        projection: Arc<P>,
        name: &str,
        token: CancellationToken,
    ) -> ProjectionRun {
        self.inner.store.start_projection(
            Subjects::tree(CONNECTIONS.root()),
            projection,
            token,
            ProjectionOptions::named(name),
        )
    }

    /// A token that is cancelled when the context stops, for what runs on the context, such as the projections of
    /// [`Identity::start_connection_projection`] and the tasks of the application.
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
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
    /// If the caller may not, a command is refused, or the store fails, also when the profile cannot be read to be
    /// told after its commands were written.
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
        inner.tell_profile().await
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
        inner.tell_profile().await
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
            .map_err(|error| IdentityError::Store(StoreFailure::Unexpected(Box::new(error))))?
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

/// The ID of a document the read model names, which is always one.
fn document_id(id: &str) -> Result<Id, IdentityError> {
    Id::new(id).map_err(|_| IdentityError::Document(DocumentError::MissingDocumentError))
}

/// What [`Identity::ensure_documents`] did beyond bringing the documents in line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnsuredDocuments {
    /// The `did:web` was overwritten as the configuration authorizes; the linked domains are to be renewed.
    pub did_web_overwritten: bool,
}

/// The configured DID methods with their options, each with the fixed algorithm of its documents: every enabled
/// signing algorithm for a method that does not support updates (`did:key`, `did:jwk`), none for one that does
/// (`did:web`), as the context before pairs them.
fn did_methods_with_algorithms(
    configuration: &ApplicationConfiguration,
) -> Vec<((SupportedDidMethod, ToggleOptions), Option<Algorithm>)> {
    let algorithms: Vec<Algorithm> = configuration
        .signing_algorithms_supported
        .iter()
        .filter(|(_, options)| options.enabled)
        .map(|(algorithm, _)| *algorithm)
        .collect();
    let (updating, fixed): (Vec<_>, Vec<_>) = configuration
        .did_methods
        .clone()
        .into_iter()
        .partition(|(did_method, _)| did_method.supports_update());
    let mut pairs = Vec::new();
    for method in fixed {
        for algorithm in &algorithms {
            pairs.push((method.clone(), Some(*algorithm)));
        }
    }
    pairs.extend(updating.into_iter().map(|method| (method, None)));
    pairs
}

/// Overwrites the `did:web` of documents whose DID the public URL of `configuration` would change, as its
/// `overwrite_previous_did_web` authorizes, and tells whether it did.
async fn overwrite_drifted_did_web(
    inner: &Inner,
    configuration: &ApplicationConfiguration,
) -> Result<bool, IdentityError> {
    let documents = inner.all_documents().await;
    let persisted: Vec<(String, identity_kit::did::Did)> = documents
        .values()
        .filter(|document| document.did_method == Some(SupportedDidMethod::Web))
        .filter_map(|document| Some((document.document_id.clone(), document.document.as_ref()?.id.clone())))
        .collect();
    if !persisted.is_empty() {
        let expected = crate::web::did_web(&configuration.public_url).map_err(IdentityError::Document)?;
        let drifted: Vec<_> = persisted.into_iter().filter(|(_, did)| *did != expected).collect();
        if !drifted.is_empty() {
            let persisted_dids = drifted
                .iter()
                .map(|(_, did)| did.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let configured_origin = configuration.public_url.origin().ascii_serialization();
            let previous_did = configuration.overwrite_previous_did_web.as_deref().ok_or_else(|| {
                IdentityError::Start(format!(
                    "Configured public origin '{configured_origin}' would change persisted deployment DID(s) \
                     [{persisted_dids}] to '{expected}'. Refusing to start without explicit overwrite \
                     authorization; set `overwrite_previous_did_web` to the persisted DID"
                ))
            })?;
            let authorized: identity_kit::did::Did = previous_did.parse().map_err(|error| {
                IdentityError::Start(format!(
                    "Invalid `overwrite_previous_did_web` value '{previous_did}': {error}"
                ))
            })?;
            if drifted.iter().any(|(_, did)| *did != authorized) {
                return Err(IdentityError::Start(format!(
                    "Overwrite authorization '{authorized}' does not match persisted deployment DID(s) \
                     [{persisted_dids}]; refusing to change identity for configured origin '{configured_origin}'"
                )));
            }
            warn!(
                persisted_did = %authorized,
                configured_did = %expected,
                configured_origin,
                "Explicitly overwriting the deployment did:web; existing credentials are not migrated"
            );
            for (id, did) in drifted {
                let command = OverwritePreviousDidWeb {
                    document_id: document_id(&id)?,
                    previous_did: did,
                    public_url: configuration.public_url.clone(),
                };
                inner
                    .execute_on_document(&overwrite_previous_did_web(inner.size.clone()), command)
                    .await?;
            }
            return Ok(true);
        } else if let Some(previous_did) = &configuration.overwrite_previous_did_web {
            warn!(
                overwrite_previous_did_web = previous_did,
                current_did = %expected,
                "DID overwrite authorization is no longer needed and should be removed from configuration"
            );
        }
    }

    Ok(false)
}

/// How often a document is looked at again at a start because another instance changed it meanwhile.
const DOCUMENT_ATTEMPTS: usize = 5;

/// Brings the document of `did_method` and `with_fixed_algorithm` in line with whether the method is `enabled`. If
/// another instance that starts at the same time changes the document meanwhile, it is looked at again.
async fn ensure_document(
    inner: &Inner,
    did_method: SupportedDidMethod,
    enabled: bool,
    with_fixed_algorithm: Option<Algorithm>,
) -> Result<(), IdentityError> {
    let mut attempt = 1;
    loop {
        match ensure_document_once(inner, did_method, enabled, with_fixed_algorithm).await {
            Err(
                IdentityError::Document(DocumentError::AlreadyCreated) | IdentityError::Store(StoreFailure::Conflict),
            ) if attempt < DOCUMENT_ATTEMPTS => attempt += 1,
            ensured => return ensured,
        }
    }
}

/// The ID of the document of `did_method` and `with_fixed_algorithm`: a name-based UUID (version 8, from SHA-256, as
/// RFC 9562 describes it). Instances that start at the same time on an empty database thus create the same document,
/// and the database lets only one of them.
fn new_document_id(did_method: SupportedDidMethod, with_fixed_algorithm: Option<Algorithm>) -> Id {
    let algorithm = with_fixed_algorithm.map(|algorithm| format!("{algorithm:?}"));
    let name = format!(
        "com.impierce.unicore.identity.document {did_method} {}",
        algorithm.as_deref().unwrap_or("any")
    );
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&Sha256::digest(name.as_bytes())[..16]);
    Id::new(uuid::Builder::from_custom_bytes(bytes).into_uuid().to_string()).expect("a UUID is an ID")
}

/// One attempt of [`ensure_document`], on the documents as their events say.
async fn ensure_document_once(
    inner: &Inner,
    did_method: SupportedDidMethod,
    enabled: bool,
    with_fixed_algorithm: Option<Algorithm>,
) -> Result<(), IdentityError> {
    let documents = inner.read_documents().await.map_err(IdentityError::Store)?;
    let existing = documents.into_values().find(|document| {
        document.did_method == Some(did_method) && document.with_fixed_algorithm == with_fixed_algorithm
    });
    match existing {
        None if enabled => {
            let id = new_document_id(did_method, with_fixed_algorithm);
            let command = CreateDocument {
                document_id: id.clone(),
                did_method,
                with_fixed_algorithm,
            };
            inner
                .execute_on_document(
                    &create_document(inner.size.clone(), Arc::clone(&inner.services)),
                    command,
                )
                .await?;
            let command = UpdatePublicKeys {
                document_id: id,
                public_key_jwks: vec![],
            };
            inner
                .execute_on_document(
                    &update_public_keys(inner.size.clone(), Arc::clone(&inner.services)),
                    command,
                )
                .await?;
        }
        Some(document) => {
            let id = document_id(&document.document_id)?;
            let target = if enabled {
                Status::SignAndValidate
            } else {
                Status::Disabled
            };
            if document.status != target {
                let command = UpdateDocumentStatus {
                    document_id: id.clone(),
                    status: target,
                };
                inner.execute_on_document(&update_document_status(), command).await?;
            }
            let without_configured_keys = document.document.as_ref().is_some_and(|did_document| {
                did_document
                    .methods(None)
                    .all(|method| document.added_keys.contains_key(&method.id))
            });
            if enabled && document.document.is_some() && (!did_method.supports_update() || without_configured_keys) {
                let command = UpdatePublicKeys {
                    document_id: id,
                    public_key_jwks: vec![],
                };
                inner
                    .execute_on_document(
                        &update_public_keys(inner.size.clone(), Arc::clone(&inner.services)),
                        command,
                    )
                    .await?;
            }
        }
        None => {}
    }
    Ok(())
}

impl Identity {
    // Documents.

    /// `GET /v0/documents`: the documents, newest first, those of `did_method` only, if given.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn documents(
        &self,
        access: &Access,
        did_method: Option<SupportedDidMethod>,
    ) -> Result<Vec<Document>, IdentityError> {
        access.authorize_query::<DocumentsQuery>(None).await?;
        let Ok(documents) = queries::documents(&self.inner.documents.view, did_method).await;
        Ok(documents)
    }

    /// `GET /v0/documents/{id}`: the document, `None` if there is none.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn document(&self, access: &Access, id: &str) -> Result<Option<Document>, IdentityError> {
        access.authorize_query::<DocumentQuery>(Some(id)).await?;
        let Ok(document) = queries::document(&self.inner.documents.view, id).await;
        Ok(document)
    }

    /// `GET /.well-known/did.json`: the DID document of the enabled `did:web` document, for anyone.
    pub async fn did_web_document(&self) -> Option<DidDocument> {
        let Ok(document) = queries::did_web_document(&self.inner.documents.view).await;
        document
    }

    /// `GET /v0/get-signing-keys`: the key each algorithm of the enabled `did:web` document signs with, as the
    /// secret manager of the services holds it. Authorized as `identity.documents.list`, as before.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn signing_keys(&self, access: &Access) -> Result<Vec<SigningKeyDto>, IdentityError> {
        access.authorize_query::<DocumentsQuery>(None).await?;
        let keys = signing_keys_of(&self.inner.all_documents().await, &self.inner.services.subject).await;
        Ok(keys.into_iter().map(SigningKeyDto::from).collect())
    }

    /// What the key management context asks before it deletes a key: the verification method the key `key_id` was
    /// added as, in any document. The composition root adapts it to `bc_key_management::usage::KeyUsage`. It is read
    /// from the events, since a read model that lags or has stopped would let a key in use be deleted.
    ///
    /// # Errors
    ///
    /// If the events cannot be read.
    pub async fn verification_method_of_key(&self, key_id: &str) -> Result<Option<DidUrl>, StoreFailure> {
        let documents = self.inner.read_documents().await?;
        Ok(queries::method_of_key(documents.into_values(), key_id))
    }

    /// `POST /v0/add-key-to-document`: adds the key `keys` names `key_id` to the enabled `did:web` document, as a
    /// verification method named by the thumbprint of its public key, which can sign right away; then the signing
    /// cache is told. The key is asked for only once the caller may add it.
    ///
    /// # Errors
    ///
    /// If there is no enabled `did:web` document, the caller may not, `keys` cannot give the key, the command is
    /// refused, or the store fails.
    pub async fn add_key_to_document(
        &self,
        access: &Access,
        keys: &dyn KeySource,
        key_id: &str,
    ) -> Result<DidUrl, IdentityError> {
        let inner = &self.inner;
        let document = inner.did_web_document().await.ok_or(IdentityError::NoDidWebDocument)?;
        access
            .authorize_command(&document.document_id, AddPublicKey::OPERATION)
            .await?;
        let id = document_id(&document.document_id)?;
        let signer = keys.key(key_id).await.map_err(IdentityError::Key)?;
        let public_key = signer.public_jwk().clone().with_alg(signer.alg().as_str());
        let method = document
            .added_verification_method(public_key.clone())
            .map_err(IdentityError::Document)?
            .id;
        let keys_locked = inner.document_keys.lock().await;
        inner
            .execute_on_document(
                &add_public_key(inner.size.clone()),
                AddPublicKey {
                    document_id: id,
                    public_key: Box::new(public_key),
                    key_id: key_id.to_string(),
                },
            )
            .await?;
        inner
            .tell_keys_and_documents(
                &keys_locked,
                vec![(
                    method.clone(),
                    agent_secret_manager::subject::MethodKey::Available(Box::new(signer)),
                )],
            )
            .await;
        Ok(method)
    }

    /// `POST /v0/remove-key-from-document`: removes the verification method of an added key from the enabled
    /// `did:web` document; then the signing cache is told.
    ///
    /// # Errors
    ///
    /// If there is no enabled `did:web` document, the caller may not, the command is refused, or the store fails.
    pub async fn remove_key_from_document(&self, access: &Access, method: &DidUrl) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let document = inner.did_web_document().await.ok_or(IdentityError::NoDidWebDocument)?;
        access
            .authorize_command(&document.document_id, RemovePublicKey::OPERATION)
            .await?;
        let command = RemovePublicKey {
            document_id: document_id(&document.document_id)?,
            verification_method_id: method.clone(),
        };
        let keys_locked = inner.document_keys.lock().await;
        inner
            .execute_on_document(&remove_public_key(inner.size.clone()), command)
            .await?;
        inner.tell_documents(&keys_locked).await;
        Ok(())
    }

    /// `POST /v0/deselect-signing-key`: signs with the configured issuer key of `algorithm` again in the enabled
    /// `did:web` document; then the signing cache is told.
    ///
    /// # Errors
    ///
    /// If there is no enabled `did:web` document, the caller may not, the command is refused, or the store fails.
    pub async fn deselect_signing_key(&self, access: &Access, algorithm: Algorithm) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let document = inner.did_web_document().await.ok_or(IdentityError::NoDidWebDocument)?;
        access
            .authorize_command(&document.document_id, DeselectSigningKey::OPERATION)
            .await?;
        let command = DeselectSigningKey {
            document_id: document_id(&document.document_id)?,
            algorithm,
        };
        let keys_locked = inner.document_keys.lock().await;
        inner.execute_on_document(&deselect_signing_key(), command).await?;
        inner.tell_documents(&keys_locked).await;
        Ok(())
    }

    /// `POST /v0/select-signing-key`: signs with `method` from now on, for the algorithm of its key, in the document
    /// whose DID it names, of any status; the method of an added key only while its key can sign. Then the signing
    /// cache is told.
    ///
    /// # Errors
    ///
    /// If no document has the DID, the caller may not, the key cannot sign, the command is refused, or the store
    /// fails.
    pub async fn select_signing_key(&self, access: &Access, method: &DidUrl) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let document = inner
            .all_documents()
            .await
            .into_values()
            .find(|document| {
                document
                    .document
                    .as_ref()
                    .is_some_and(|did_document| did_document.id == *method.did())
            })
            .ok_or_else(|| IdentityError::UnknownDid(method.did().to_string()))?;
        access
            .authorize_command(&document.document_id, SelectSigningKey::OPERATION)
            .await?;
        let keys_locked = inner.document_keys.lock().await;
        if document.added_keys.contains_key(method) {
            if let Some(reason) = inner.signing_cache.unavailability(method).await {
                return Err(IdentityError::KeyNotAvailable {
                    method: method.to_string(),
                    reason,
                });
            }
        }
        let command = SelectSigningKey {
            document_id: document_id(&document.document_id)?,
            verification_method_id: method.clone(),
        };
        inner.execute_on_document(&select_signing_key(), command).await?;
        inner.tell_documents(&keys_locked).await;
        Ok(())
    }

    /// The start of the application: brings the documents in line with `configuration`, decided from their events,
    /// so that a start changes nothing when nothing differs, then loads the keys added to the enabled `did:web`
    /// document from `keys` and tells the signing cache.
    ///
    /// - A persisted `did:web` that the public URL would change refuses the start, unless `overwrite_previous_did_web`
    ///   names it: then it is overwritten.
    /// - For each configured DID method, and fixed algorithm for `did:key` and `did:jwk`: a document that is missing
    ///   is created and its keys updated, if the method is enabled; an enabled one is disabled if the method is not; a
    ///   disabled one is enabled if it is. An existing document is never created again, so the keys and services
    ///   added to it stay.
    /// - The keys of an enabled `did:key` or `did:jwk` document are updated at every start, and the decision writes
    ///   nothing when the configured key is the document's: a changed configured key gives the document the DID of
    ///   the new key, and deselects what was selected under the earlier DID.
    /// - The keys of an enabled `did:web` document are updated only if it has no verification method of a configured
    ///   key, such as after a start that stopped between creating it and updating its keys. Otherwise they stay as
    ///   they are, also when the enabled signing algorithms changed.
    ///
    /// # Errors
    ///
    /// If the configuration is refused, a command is refused, or the store fails.
    pub async fn ensure_documents(
        &self,
        configuration: &ApplicationConfiguration,
        keys: &dyn KeySource,
    ) -> Result<EnsuredDocuments, IdentityError> {
        let inner = &self.inner;
        let ensured = EnsuredDocuments {
            did_web_overwritten: overwrite_drifted_did_web(inner, configuration).await?,
        };
        for ((did_method, ToggleOptions { enabled, .. }), with_fixed_algorithm) in
            did_methods_with_algorithms(configuration)
        {
            ensure_document(inner, did_method, enabled, with_fixed_algorithm).await?;
        }
        self.load_signing_keys(keys).await;
        Ok(ensured)
    }

    /// Loads the key of every verification method added to the enabled `did:web` document from `keys` into the
    /// signing cache, then tells it every document, as `load_signing_keys` of the context before did. The keys are
    /// asked for without the lock of the documents' keys, so a slow provider holds up no change of the documents; a key
    /// the cache holds available meanwhile is kept.
    pub async fn load_signing_keys(&self, keys: &dyn KeySource) {
        let inner = &self.inner;
        let loaded = futures::future::join_all(
            inner
                .added_keys()
                .await
                .into_iter()
                .map(|(method, key_id)| async move { (method, load_key(keys, &key_id).await) }),
        )
        .await;
        let keys_locked = inner.document_keys.lock().await;
        inner.tell_keys_and_documents(&keys_locked, loaded).await;
    }

    /// Asks `keys` again for every key of the enabled `did:web` document that cannot sign now but may again (see
    /// [`SigningCache::retriable`]), and tells whether any still cannot. A key counts as available again only once it
    /// signs. Before it asks, the signing cache is brought in line with the documents, so that every method whose key
    /// failed to sign gives way to the configured key. Keys are asked for without the lock of the documents' keys; a
    /// key added or removed meanwhile keeps that change.
    pub async fn retry_unavailable_keys(&self, keys: &dyn KeySource) -> bool {
        let inner = &self.inner;
        inner.tell_documents(&inner.document_keys.lock().await).await;
        let unavailable = inner.unavailable_keys().await;
        if unavailable.is_empty() {
            return false;
        }
        let retried = futures::future::join_all(
            unavailable
                .into_iter()
                .map(|(method, key_id)| async move { (method, signing_key(keys, &key_id).await) }),
        )
        .await;
        let keys_locked = inner.document_keys.lock().await;
        inner.tell_keys_and_documents(&keys_locked, retried).await;
        drop(keys_locked);
        !inner.unavailable_keys().await.is_empty()
    }

    /// Notified whenever a key of the signing cache that could sign fails to sign.
    #[must_use]
    pub fn key_failures(&self) -> Arc<tokio::sync::Notify> {
        self.inner.signing_cache.key_failures()
    }

    /// Adds or replaces the service `service_id` of the document `id`, as the synchronization of services does. For
    /// tests, which bring documents into states the use cases do not.
    ///
    /// # Errors
    ///
    /// If the command is refused or the store fails.
    #[cfg(any(test, feature = "test_utils"))]
    pub async fn add_service_to_document(
        &self,
        id: &str,
        service_id: &str,
        service: identity_kit::did::Service,
    ) -> Result<(), IdentityError> {
        self.inner.add_service(id, service_id, service).await
    }

    /// Removes the service `service_id` of the document `id`, as the synchronization of services does. For tests,
    /// which bring documents into states the use cases do not.
    ///
    /// # Errors
    ///
    /// If the command is refused or the store fails.
    #[cfg(any(test, feature = "test_utils"))]
    pub async fn remove_service_of_document(&self, id: &str, service_id: &str) -> Result<(), IdentityError> {
        self.inner.remove_service(id, service_id).await
    }
}

/// What a use case on services did after its command was written: the command is carried out either way, and the
/// documents were synchronized with the services, or not.
#[derive(Debug)]
pub struct ServiceChange {
    /// Why the documents could not be synchronized after the command was written, if they could not; the next use
    /// case on services or the next maintenance tries again.
    pub documents_not_synchronized: Option<IdentityError>,
}

impl Identity {
    // Services.

    /// `GET /v0/services`: the services that are not deleted, newest first.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn services(&self, access: &Access) -> Result<Vec<ServiceDto>, IdentityError> {
        access.authorize_query::<ServicesQuery>(None).await?;
        let Ok(services) = queries::services(&self.inner.service_items.view).await;
        Ok(services.into_iter().map(ServiceDto::from).collect())
    }

    /// `GET /v0/services/{id}`: the service, `None` if there is none or it is deleted.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn service(&self, access: &Access, id: &str) -> Result<Option<ServiceDto>, IdentityError> {
        access.authorize_query::<ServiceQuery>(Some(id)).await?;
        let Ok(service) = queries::service(&self.inner.service_items.view, id).await;
        Ok(service.map(ServiceDto::from))
    }

    /// `GET /.well-known/did-configuration.json`: the DID configuration of the linked domains, for anyone.
    pub async fn did_configuration(&self) -> Option<DomainLinkageConfiguration> {
        let Ok(configuration) = queries::did_configuration(&self.inner.service_items.view).await;
        configuration
    }

    /// `GET /linked-verifiable-presentations/{id}`: the signed presentation of a published presentation, read from
    /// the holder each time, for anyone; `None` if it is not published or the holder no longer has it.
    ///
    /// # Errors
    ///
    /// If the holder cannot be asked.
    pub async fn published_linked_verifiable_presentation(
        &self,
        presentation_id: &str,
    ) -> Result<Option<Jwt>, IdentityError> {
        let Ok(published) = queries::is_published(&self.inner.service_items.view, presentation_id).await;
        if !published {
            return Ok(None);
        }
        self.inner
            .services
            .linked_verifiable_presentations
            .signed_presentation(presentation_id)
            .await
            .map_err(|error| IdentityError::Holder(error.to_string()))
    }

    /// `GET /v0/verify-linked-domains`: verifies every linked domain the way an external verifier would, over the
    /// network and DNS (the domain service `linked-domains-verification` of the model). Writes nothing.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn verify_linked_domains(&self, access: &Access) -> Result<LinkedDomainsVerification, IdentityError> {
        access
            .authorize_query::<LinkedDomainsVerificationQuery>(Some(LINKED_DOMAINS_SERVICE_ID))
            .await?;
        let Ok(linked_domains) = queries::service(&self.inner.service_items.view, LINKED_DOMAINS_SERVICE_ID).await;
        Ok(crate::verification::verify(&self.inner.services, linked_domains).await)
    }

    /// `POST /v0/add-linked-domains`: links `origins`, signing their credentials for every verification method of the
    /// documents that can publish, then synchronizes the documents. A change after which a document could not take
    /// the service entry is refused before anything is written (see `with_fitting_documents`).
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn add_linked_domains(
        &self,
        access: &Access,
        origins: Vec<url::Url>,
    ) -> Result<ServiceChange, IdentityError> {
        access
            .authorize_command_on_resource(LINKED_DOMAINS_SERVICE_ID, AddLinkedDomains::OPERATION)
            .await?;
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        let command = AddLinkedDomains {
            service_id: service_id(LINKED_DOMAINS_SERVICE_ID),
            verification_methods: inner.verification_methods().await,
            origins,
        };
        let decider = with_fitting_documents(
            add_linked_domains(inner.size.clone(), Arc::clone(&inner.services)),
            inner.all_documents().await,
            inner.size.clone(),
        );
        inner.execute_on_service(&decider, command).await?;
        Ok(inner.synchronized().await)
    }

    /// `POST /v0/remove-linked-domains`: unlinks `origins`, then synchronizes the documents.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn remove_linked_domains(
        &self,
        access: &Access,
        origins: Vec<url::Url>,
    ) -> Result<ServiceChange, IdentityError> {
        access
            .authorize_command_on_resource(LINKED_DOMAINS_SERVICE_ID, RemoveLinkedDomains::OPERATION)
            .await?;
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        let command = RemoveLinkedDomains {
            service_id: service_id(LINKED_DOMAINS_SERVICE_ID),
            origins,
        };
        inner
            .execute_on_service(&remove_linked_domains(inner.size.clone()), command)
            .await?;
        Ok(inner.synchronized().await)
    }

    /// `POST /v0/add-linked-verifiable-presentations`: publishes the presentations of the holder, then synchronizes
    /// the documents. A change after which a document could not take the service entry is refused before anything is
    /// written (see `with_fitting_documents`).
    ///
    /// # Errors
    ///
    /// If the caller may not, the holder cannot be asked, the command is refused, or the store fails.
    pub async fn add_linked_verifiable_presentations(
        &self,
        access: &Access,
        presentation_ids: Vec<String>,
    ) -> Result<ServiceChange, IdentityError> {
        access
            .authorize_command_on_resource(
                LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID,
                AddLinkedVerifiablePresentations::OPERATION,
            )
            .await?;
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        let mut signed_presentations = std::collections::HashMap::new();
        for presentation_id in &presentation_ids {
            if let Some(presentation) = inner
                .services
                .linked_verifiable_presentations
                .signed_presentation(presentation_id)
                .await
                .map_err(|error| IdentityError::Holder(error.to_string()))?
            {
                signed_presentations.insert(presentation_id.clone(), presentation);
            }
        }
        let command = AddLinkedVerifiablePresentations {
            presentation_ids,
            signed_presentations,
            linkable_documents: inner.linkable_documents().await,
        };
        let decider = with_fitting_documents(
            add_linked_verifiable_presentations(inner.size.clone(), inner.services.public_url.clone()),
            inner.all_documents().await,
            inner.size.clone(),
        );
        inner.execute_on_service(&decider, command).await?;
        Ok(inner.synchronized().await)
    }

    /// `POST /v0/remove-linked-verifiable-presentations`: withdraws published presentations, then synchronizes the
    /// documents.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn remove_linked_verifiable_presentations(
        &self,
        access: &Access,
        presentation_ids: Vec<String>,
    ) -> Result<ServiceChange, IdentityError> {
        access
            .authorize_command_on_resource(
                LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID,
                RemoveLinkedVerifiablePresentations::OPERATION,
            )
            .await?;
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        inner
            .execute_on_service(
                &remove_linked_verifiable_presentations(inner.size.clone()),
                RemoveLinkedVerifiablePresentations { presentation_ids },
            )
            .await?;
        Ok(inner.synchronized().await)
    }

    /// The maintenance of the instance, at start and hourly: renews the credentials of the linked domains if one
    /// expires within the renewal window, while a document can sign them, then synchronizes the documents. A renewal
    /// that fails keeps the published credentials and is logged; it is tried again next time.
    ///
    /// # Errors
    ///
    /// If the documents cannot be synchronized.
    pub async fn maintain_services(&self) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        let Ok(linked_domains) = queries::service(&inner.service_items.view, LINKED_DOMAINS_SERVICE_ID).await;
        if linked_domains.is_some_and(|service| service.needs_renewal((inner.services.linkage_clock)())) {
            if inner.linkable_documents().await.is_empty() {
                warn!("Linked domains need renewal, but no eligible signing DID is enabled");
            } else if let Err(error) = inner.renew(true).await {
                warn!(
                    error = error_chain(&error),
                    "Renewing the linked domains failed; the published credentials stay"
                );
            }
        }
        inner.synchronize_services().await
    }

    /// Renews the credentials of every linked domain, as after the `did:web` was overwritten at start, then
    /// synchronizes the documents.
    ///
    /// # Errors
    ///
    /// If the command is refused, the store fails, or the documents cannot be synchronized.
    pub async fn renew_existing_linked_domains_credentials(&self) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let _guard = inner.service_lifecycle.lock().await;
        let Ok(linked_domains) = queries::service(&inner.service_items.view, LINKED_DOMAINS_SERVICE_ID).await;
        if linked_domains.is_some_and(|service| service.is_active()) {
            inner.renew(false).await?;
            inner.synchronize_services().await?;
        }
        Ok(())
    }
}

/// The ID of one of the two services, which are IDs.
fn service_id(id: &str) -> Id {
    Id::new(id).expect("the IDs of the services are IDs")
}

impl Inner {
    /// Adds or replaces the service `service_id` of the document `id`.
    async fn add_service(
        &self,
        id: &str,
        service_id: &str,
        service: identity_kit::did::Service,
    ) -> Result<(), IdentityError> {
        let command = AddService {
            document_id: document_id(id)?,
            service_id: service_id.to_string(),
            service: Box::new(service),
        };
        self.execute_on_document(&add_service(self.size.clone()), command)
            .await?;
        Ok(())
    }

    /// Removes the service `service_id` of the document `id`.
    async fn remove_service(&self, id: &str, service_id: &str) -> Result<(), IdentityError> {
        let command = RemoveService {
            document_id: document_id(id)?,
            service_id: service_id.to_string(),
        };
        self.execute_on_document(&remove_service(self.size.clone()), command)
            .await?;
        Ok(())
    }

    /// The verification methods of the documents that can publish, which sign the Domain Linkage Credentials.
    async fn verification_methods(&self) -> Vec<identity_kit::did::VerificationMethod> {
        self.linkable_documents()
            .await
            .iter()
            .flat_map(|document| document.methods(None).cloned().collect::<Vec<_>>())
            .collect()
    }

    /// Renews the credentials of the linked domains.
    async fn renew(&self, only_if_expiring: bool) -> Result<(), IdentityError> {
        let command = RenewLinkedDomainsCredentials {
            service_id: service_id(LINKED_DOMAINS_SERVICE_ID),
            verification_methods: self.verification_methods().await,
            only_if_expiring,
        };
        self.execute_on_service(
            &renew_linked_domains_credentials(self.size.clone(), Arc::clone(&self.services)),
            command,
        )
        .await?;
        Ok(())
    }

    /// Synchronizes the documents with the services after a written command, and tells how it went.
    async fn synchronized(&self) -> ServiceChange {
        let failure = self.synchronize_services().await.err();
        if let Some(error) = &failure {
            warn!(
                error = error_chain(error),
                "Documents not synchronized with the services after a change"
            );
        }
        ServiceChange {
            documents_not_synchronized: failure,
        }
    }

    /// Brings the service entries of every document that can be updated in line with the services, as
    /// `synchronize_services` of the context before does, also after an interrupted removal. A change of a document
    /// that fails does not stop the others; the first failure is answered.
    async fn synchronize_services(&self) -> Result<(), IdentityError> {
        let Ok(services) = queries::all_services(&self.service_items.view).await;
        let documents = self.all_documents().await;
        let mut failure = None;
        for service in services.values() {
            let steps = match synchronization_steps(service, &documents) {
                Ok(steps) => steps,
                Err(error) => {
                    failure.get_or_insert(IdentityError::Service(error));
                    continue;
                }
            };
            for step in steps {
                let done = match step {
                    Step::Add {
                        document_id,
                        service_id,
                        entry,
                    } => self.add_service(&document_id, &service_id, *entry).await,
                    Step::Remove {
                        document_id,
                        service_id,
                    } => self.remove_service(&document_id, &service_id).await,
                };
                if let Err(error) = done {
                    failure.get_or_insert(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// A change of a document that brings its entry of a service in line with the service.
enum Step {
    Add {
        document_id: String,
        service_id: String,
        entry: Box<identity_kit::did::Service>,
    },
    Remove {
        document_id: String,
        service_id: String,
    },
}

/// The changes of `documents` that bring their entries of `service` in line with it: in every document that can be
/// updated, the entry of an active service where the document can publish it, none for a service that is not active.
fn synchronization_steps(service: &Service, documents: &IndexMap<String, Document>) -> Result<Vec<Step>, ServiceError> {
    let mut steps = Vec::new();
    for document in documents.values() {
        let Some(did_document) = &document.document else {
            continue;
        };
        if !document.did_method.is_some_and(|method| method.supports_update()) {
            continue;
        }
        let service_url = did_document
            .id
            .join(&format!("#{}", service.service_id))
            .map_err(|error| ServiceError::InvalidDidError(error.to_string()))?;
        let current = did_document.service(&service_url);
        let desired = if service.service_id == LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID {
            let presentations: Vec<_> = service
                .presentations
                .iter()
                .filter(|presentation| presentation.holder == did_document.id.as_str())
                .cloned()
                .collect();
            if service.is_active() && document_can_link(document) && !presentations.is_empty() {
                Some(linked_verifiable_presentation_service(
                    &service.service_id,
                    did_document.id.as_str(),
                    &presentations,
                )?)
            } else {
                None
            }
        } else if service.is_active() && document_can_link(document) {
            let Some(mut entry) = service.service.clone() else {
                continue;
            };
            entry.id = service_url;
            Some(entry)
        } else if service.is_active() {
            continue;
        } else {
            None
        };
        match desired {
            Some(entry) if current != Some(&entry) => steps.push(Step::Add {
                document_id: document.document_id.clone(),
                service_id: service.service_id.clone(),
                entry: Box::new(entry),
            }),
            None if current.is_some() => steps.push(Step::Remove {
                document_id: document.document_id.clone(),
                service_id: service.service_id.clone(),
            }),
            _ => {}
        }
    }
    Ok(steps)
}

/// `decider`, refusing with [`ServiceError::DocumentTooLarge`] a decision that writes events after which a document
/// of `documents` could not take the entry of the service: the changes of the synchronization that would follow are
/// decided on `documents` beforehand, and one too large for an event of its document refuses the command, so that
/// nothing is written. A decision that writes nothing is not checked. `documents` are those of the read model, which
/// the lock of the service lifecycle keeps from changing by the services.
fn with_fitting_documents<C>(
    decider: ServiceDecider<C>,
    documents: IndexMap<String, Document>,
    size: EventSize,
) -> ServiceDecider<C>
where
    C: Send + 'static,
{
    let decider = Arc::new(decider);
    let documents = Arc::new(documents);
    architecturekit::Decider::new(move |command: C, state: ServiceState| {
        let decider = Arc::clone(&decider);
        let documents = Arc::clone(&documents);
        let size = size.clone();
        async move {
            let events = decider.decide(command, state.clone()).await?;
            if events.is_empty() {
                return Ok(events);
            }
            let mut after = state;
            for event in &events {
                after.apply(event);
            }
            documents_take(&after.0, &documents, &size).await?;
            Ok(events)
        }
    })
}

/// Whether every document of `documents` can take the changes that bring its entry of `service` in line with it,
/// decided as the synchronization decides them.
async fn documents_take(
    service: &Service,
    documents: &IndexMap<String, Document>,
    size: &EventSize,
) -> Result<(), ServiceError> {
    for step in synchronization_steps(service, documents)? {
        let Step::Add {
            document_id,
            service_id,
            entry,
        } = step
        else {
            continue;
        };
        let (Ok(id), Some(document)) = (Id::new(document_id.clone()), documents.get(&document_id)) else {
            continue;
        };
        let state = DocumentState {
            created: true,
            document: document.clone(),
        };
        let command = AddService {
            document_id: id,
            service_id,
            service: entry,
        };
        if let Err(DocumentError::TooLarge) = add_service(size.clone()).decide(command, state).await {
            return Err(ServiceError::DocumentTooLarge);
        }
    }
    Ok(())
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
