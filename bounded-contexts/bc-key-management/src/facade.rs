//! The application facade of the key management context: executes its commands through an `ArchitectureKit`
//! [`Store`], keeps the read models up to date with projections, and offers one method per use case of the HTTP routes
//! and of the identity context.
//!
//! - **Order:** a use case asks every authorization question first, then calls the key provider or the identity
//!   context, then executes one command. The deciders call nothing.
//! - **Answers:** a command answers from what it wrote, never from a read model.
//! - **Reads of state:** what a use case decides on before its command, the added provider and its settings, or a
//!   key and its reference, is read from the events of its subject, which do not lag as a read model may. So is the
//!   key that signs for the identity context, which can sign as soon as the request that created it has answered.
//! - **Read your writes:** a command then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in time is logged,
//!   and the command answers as carried out, which it was.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.

use crate::access::queries::{KeyProvidersQuery, KeysQuery};
use crate::access::{Access, LIST_PROVIDER_KEYS, TEST_CONNECTION};
use crate::error::{KeyError, KeyProviderError};
use crate::key::{
    adopt_key, create_key, delete_key, key_id, AdoptKey, CreateKey, DeleteKey, Key, KeyAdopted, KeyCreated, KeyDecider,
    KeyEvent, Status,
};
use crate::key_providers::{
    add_key_provider, normalize_name, remove_key_provider, AddKeyProvider, KeyProviderAdded, KeyProviders,
    KeyProvidersDecider, KeyProvidersEvent, RemoveKeyProvider, AGGREGATE_ID,
};
use crate::projections::{self, KeyItem, KeyProviderItem};
use crate::queries;
use crate::subjects::{KEYS, KEY_PROVIDERS};
use crate::usage::{KeyUsage, KeyUsageError};
use crate::values::{
    ConnectionError, KeyProviderAdapter, KeyProviderAdapters, KeyProviderSettings, KeyProviderType, KeyReference,
    KeyRefusal, ProviderKeys,
};
use crate::Id;
use agent_shared::signing_algorithms::CREDENTIAL_SIGNING_ALGORITHMS;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    step_stored, wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError,
    Permanent, ProjectionOptions, ProjectionRun, ReadError, ReadOptions, Reconnect, RegisterSchemasError, Revision,
    Revisioned, State, Store, Subject, Subjects,
};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::StreamExt as _;
use identity_kit::jose::{Jwk, JwsAlgorithm, KeyType};
use identity_kit::keys::{KeyId, KeySigner, KeySpec, KeyStore, KeyStoreError};
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::warn;

/// The client of the database the key management context runs on.
pub use architecturekit::eventsourcingdb::Client;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The schemas of every event type of the key management context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [KeyProvidersEvent::schemas(), KeyEvent::schemas()].concat()
}

/// Why the key management context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the key management event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the key management context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the key management context failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyManagementError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// The list of key providers refused the command, or the provider is not added.
    #[error(transparent)]
    KeyProvider(KeyProviderError),
    /// The key refused the command.
    #[error(transparent)]
    Key(KeyError),
    /// The instance has no adapter for the provider type.
    #[error("This instance has no adapter for `{0}` key providers")]
    Unsupported(KeyProviderType),
    /// A recorded key that is not deleted lives in the provider.
    #[error("The `{0}` key provider still has keys; delete them first")]
    HasKeys(KeyProviderType),
    #[error("Keys can't be created for {0}")]
    UnsupportedAlgorithm(JwsAlgorithm),
    /// The key is of no algorithm in [`CREDENTIAL_SIGNING_ALGORITHMS`].
    #[error("The key labelled `{0}` is not an ES256, EdDSA, ML-DSA-44, ML-DSA-65 or ML-DSA-87 key")]
    UnsupportedKey(String),
    /// The provider refuses the key before anything is created.
    #[error(transparent)]
    Refused(#[from] KeyRefusal),
    /// The provider failed, or answered with a refusal of its own.
    #[error(transparent)]
    Provider(KeyStoreError),
    #[error("No key in the provider is labelled `{0}`")]
    LabelNotFound(String),
    #[error("The key labelled `{0}` is already recorded")]
    AlreadyRecorded(String),
    #[error("There is no key `{0}`")]
    KeyNotFound(String),
    /// Something still signs with the key, as [`KeyUsage`] tells.
    #[error("Key `{id}` is the key of `{user}`; remove it from there first")]
    InUse { id: String, user: String },
    /// What uses keys could not be asked.
    #[error(transparent)]
    KeyUsage(KeyUsageError),
    /// The provider created the key, but it was neither recorded nor deleted again, so the provider still has it.
    #[error("The provider created key `{key}`, but it could not be recorded ({cause}) nor deleted again ({deletion})")]
    Abandoned {
        key: KeyId,
        cause: Box<KeyManagementError>,
        deletion: KeyStoreError,
    },
    /// The provider created the key, and the store could not tell whether it recorded it, nor be read to find out, so
    /// the provider still has it. The message names the key in the provider, and neither failure.
    #[error(
        "The provider created key `{key}`, but whether it was recorded could not be found out, so it is kept in the \
         provider; if it is not among the keys, adopt it, or delete it in the provider"
    )]
    Unresolved {
        key: KeyId,
        #[source]
        cause: Box<KeyManagementError>,
        read: StoreFailure,
    },
    #[error(transparent)]
    Store(StoreFailure),
}

impl KeyManagementError {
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

/// The failure of the store a failed read is. A read writes nothing, so none is of unknown outcome: a range without
/// room for an event, which no read of the context asks for, is unexpected.
fn read_failure(error: ReadError) -> StoreFailure {
    match error {
        ReadError::Transient(error) => StoreFailure::Unavailable(error),
        ReadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        ReadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
        ReadError::EmptyRange(range) => StoreFailure::Unexpected(Box::new(range)),
    }
}

/// Why a key cannot be given to sign with.
#[derive(Debug, thiserror::Error)]
pub enum SigningKeyError {
    /// The key's events could not be read. The key may still sign.
    #[error(transparent)]
    Store(StoreFailure),
    /// The key was never recorded, was deleted, or its provider no longer holds it.
    #[error("There is no key `{0}`")]
    NotFound(String),
    /// This instance has no adapter for the key's provider.
    #[error("This instance has no adapter for `{0}` key providers")]
    Unsupported(KeyProviderType),
    /// The provider could not be asked whether it holds the key. The key may still sign.
    #[error(transparent)]
    Provider(KeyStoreError),
    /// The provider cannot sign with the key as it was recorded, such as with another algorithm.
    #[error(transparent)]
    Unusable(KeyStoreError),
}

/// A key this instance recorded: its ID, and what names the key in its provider.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedKey {
    pub id: String,
    pub reference: KeyReference,
}

impl From<KeyItem> for RecordedKey {
    fn from(item: KeyItem) -> Self {
        Self {
            id: item.id,
            reference: item.reference,
        }
    }
}

/// What the context runs with besides its database.
pub struct Settings {
    /// Whether development providers, the in-memory one, may be used: the `development` profile.
    pub development_providers_allowed: bool,
    /// The adapters, or the factories that build them, of every provider type the instance can connect to.
    pub adapters: KeyProviderAdapters,
    /// What signs with the keys, asked before a key is deleted.
    pub key_usage: Arc<dyn KeyUsage>,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Key management projection reconnects"
    );
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does not show it in
/// time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_for(view, written).await {
        warn!(read_model, error = %error, "Key management read model behind a command");
    }
}

pub(crate) struct Deciders {
    add_key_provider: KeyProvidersDecider<AddKeyProvider>,
    pub(crate) remove_key_provider: KeyProvidersDecider<RemoveKeyProvider>,
    create_key: KeyDecider<CreateKey>,
    adopt_key: KeyDecider<AdoptKey>,
    delete_key: KeyDecider<DeleteKey>,
}

/// An added provider, as the events of the list of providers say: its settings, the adapter built from them, and the
/// last event of the list.
struct AddedProvider {
    settings: Option<KeyProviderSettings>,
    adapter: Arc<dyn KeyProviderAdapter>,
    read_at: Option<Revision>,
}

/// What a key is created with, and when the list of providers was read for it.
struct Creation {
    provider_type: KeyProviderType,
    settings: Option<KeyProviderSettings>,
    label: Option<String>,
    algorithm: JwsAlgorithm,
    providers_read_at: Option<Revision>,
}

/// What the use cases share, also with the task that finishes a creation.
pub(crate) struct Inner {
    store: Store,
    pub(crate) deciders: Deciders,
    key_providers: Arc<projections::KeyProviders>,
    keys: Arc<projections::Keys>,
    adapters: KeyProviderAdapters,
    development_providers_allowed: bool,
    key_usage: Arc<dyn KeyUsage>,
}

impl Inner {
    pub(crate) async fn execute<C, S, D>(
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

    /// The state of `subject` as its events say, with the ID of its last event, or `None` for a subject without events.
    async fn load<S: State>(&self, subject: &Subject) -> Result<(S, Option<Revision>), StoreFailure> {
        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions::default();
        let events = self.store.read(&subjects, &options).await.map_err(read_failure)?;
        let mut events = std::pin::pin!(events);
        let mut state = S::default();
        let mut last = None;
        while let Some(stored) = events.next().await {
            let stored = stored.map_err(read_failure)?;
            state = step_stored(&state, &stored).map_err(|error| read_failure(error.into()))?;
            last = Some(
                stored
                    .id()
                    .parse::<Revision>()
                    .map_err(|error| StoreFailure::Unexpected(Box::new(error)))?,
            );
        }
        Ok((state, last))
    }

    /// The provider of `provider_type`, if it is added and may be used under the profile, and the instance has an
    /// adapter for it.
    async fn added_provider(&self, provider_type: KeyProviderType) -> Result<AddedProvider, KeyManagementError> {
        let (providers, read_at) = self
            .load::<KeyProviders>(&KEY_PROVIDERS)
            .await
            .map_err(KeyManagementError::Store)?;
        let Some(provider) = providers.visible_provider(provider_type, self.development_providers_allowed) else {
            return Err(KeyManagementError::KeyProvider(KeyProviderError::NotFound(
                provider_type,
            )));
        };
        let Some(adapter) = self.adapters.get(provider_type, provider.settings.as_ref()) else {
            return Err(KeyManagementError::Unsupported(provider_type));
        };
        Ok(AddedProvider {
            settings: provider.settings.clone(),
            adapter,
            read_at,
        })
    }

    /// The key `id` as its events say.
    async fn load_key(&self, id: &Id) -> Result<Key, StoreFailure> {
        Ok(self.load::<Key>(&KEYS.build(&[id])).await?.0)
    }

    /// Records the key the provider created as `key`, and answers with it.
    async fn record_created(
        &self,
        adapter: &dyn KeyProviderAdapter,
        key: &KeyId,
        creation: Creation,
    ) -> Result<RecordedKey, RecordFailure> {
        let Creation {
            provider_type,
            settings,
            label,
            algorithm,
            providers_read_at,
        } = creation;
        let id = key_id(provider_type, settings.as_ref(), &adapter.key_identity(key));
        let public_key = adapter.public_jwk(key).await.map_err(|error| RecordFailure::Unread {
            cause: KeyManagementError::Provider(error),
            id: id.clone(),
        })?;
        let reference = KeyReference {
            provider_type,
            settings,
            provider_key_id: key.clone(),
            label,
            algorithm,
            public_key,
        };
        let written = self
            .execute(
                &self.deciders.create_key,
                CreateKey {
                    key_id: id.clone(),
                    reference: reference.clone(),
                    providers_read_at,
                },
            )
            .await
            .map_err(|error| RecordFailure::Unwritten {
                cause: KeyManagementError::store(error, KeyManagementError::Key),
                attempt: Some(Box::new((id.clone(), reference))),
            })?;
        read_your_writes(&self.keys.view, &written, "keys").await;
        // The key is recorded from here on: a failure is answered, and the key kept in the provider.
        let created = written_event::<KeyCreated>(&written)
            .map_err(|error| {
                RecordFailure::Written(KeyManagementError::Store(StoreFailure::Unexpected(Box::new(error))))
            })?
            .ok_or_else(|| {
                RecordFailure::Written(KeyManagementError::Store(StoreFailure::OutcomeUnknown(
                    "no key was written".to_string(),
                )))
            })?;
        Ok(RecordedKey {
            id: id.to_string(),
            reference: created.data.reference,
        })
    }

    /// Answers a creation of `key` by how its record went: a key whose record was written is never deleted from the
    /// provider, also when reading what was written fails; a key whose public key could not be read is settled by
    /// [`Inner::settle_unread`], any other failure by [`Inner::settle_unrecorded`].
    pub(crate) async fn finish_creation(
        &self,
        adapter: &dyn KeyProviderAdapter,
        key: KeyId,
        recorded: Result<RecordedKey, RecordFailure>,
    ) -> Result<RecordedKey, KeyManagementError> {
        match recorded {
            Ok(recorded) => Ok(recorded),
            Err(RecordFailure::Written(cause)) => Err(cause),
            Err(RecordFailure::Unread { cause, id }) => self.settle_unread(adapter, key, cause, &id).await,
            Err(RecordFailure::Unwritten { cause, attempt }) => {
                self.settle_unrecorded(adapter, key, cause, attempt.map(|attempt| *attempt))
                    .await
            }
        }
    }

    /// Settles a key the provider created as `key` whose record failed with `cause`: answers with the key if it is
    /// recorded after all, else deletes it from the provider again. A key that may be recorded ([`may_be_recorded`])
    /// is read first: recorded with the public key the provider gave, it is this key, by this request or another one,
    /// and kept; recorded with another public key, it is another key under the same name, as one the in-memory
    /// provider lost on a restart, and this one is deleted. If that read fails, the key is kept in the provider.
    pub(crate) async fn settle_unrecorded(
        &self,
        adapter: &dyn KeyProviderAdapter,
        key: KeyId,
        cause: KeyManagementError,
        attempt: Option<(Id, KeyReference)>,
    ) -> Result<RecordedKey, KeyManagementError> {
        if let Some((id, reference)) = attempt.filter(|_| may_be_recorded(&cause)) {
            match self.load_key(&id).await {
                Ok(recorded) => {
                    if let Some(recorded) = recorded
                        .reference
                        .filter(|recorded| recorded.public_key == reference.public_key)
                        .filter(|_| recorded.status == Status::Recorded)
                    {
                        return Ok(RecordedKey {
                            id: id.to_string(),
                            reference: recorded,
                        });
                    }
                }
                Err(read) => {
                    return Err(KeyManagementError::Unresolved {
                        key,
                        cause: Box::new(cause),
                        read,
                    })
                }
            }
        }
        delete_unrecorded(adapter, key, cause).await
    }

    /// Settles a key the provider created as `key`, to be recorded as `id`, whose public key could not be read, with
    /// `cause`. A key recorded under `id` names the same provider key: another request may have adopted it by its label
    /// meanwhile, which without the public key cannot be told apart from another key under the same name, as one the
    /// in-memory provider lost on a restart. So it is kept in the provider, and the creation fails with `cause`. A key
    /// not recorded is deleted from the provider again. If the read fails, the key is kept in the provider.
    pub(crate) async fn settle_unread(
        &self,
        adapter: &dyn KeyProviderAdapter,
        key: KeyId,
        cause: KeyManagementError,
        id: &Id,
    ) -> Result<RecordedKey, KeyManagementError> {
        match self.load_key(id).await {
            Ok(recorded)
                if recorded.status == Status::Recorded
                    && recorded.reference.as_ref().is_some_and(|recorded| {
                        adapter.key_identity(&recorded.provider_key_id) == adapter.key_identity(&key)
                    }) =>
            {
                Err(cause)
            }
            Ok(_) => delete_unrecorded(adapter, key, cause).await,
            Err(read) => Err(KeyManagementError::Unresolved {
                key,
                cause: Box::new(cause),
                read,
            }),
        }
    }
}

/// Deletes a key the provider created as `key`, whose record failed with `cause`, from the provider again, and fails
/// with `cause`, or with [`KeyManagementError::Abandoned`] if the deletion fails too.
async fn delete_unrecorded(
    adapter: &dyn KeyProviderAdapter,
    key: KeyId,
    cause: KeyManagementError,
) -> Result<RecordedKey, KeyManagementError> {
    match adapter.delete(&key).await {
        Ok(()) => Err(cause),
        Err(deletion) => Err(KeyManagementError::Abandoned {
            key,
            cause: Box::new(cause),
            deletion,
        }),
    }
}

/// How recording a key the provider created failed.
pub(crate) enum RecordFailure {
    /// Before the record was written, or with the store unable to tell whether it was. `attempt` is the ID and the
    /// reference the key was to be recorded with, once known.
    Unwritten {
        cause: KeyManagementError,
        attempt: Option<Box<(Id, KeyReference)>>,
    },
    /// Before the record was attempted, as the public key could not be read. `id` is the ID the key was to be
    /// recorded with.
    Unread { cause: KeyManagementError, id: Id },
    /// After the record was written: the key is recorded.
    Written(KeyManagementError),
}

/// Whether a key whose record failed with `cause` may be recorded nonetheless: the store failed in any way, so it may
/// have written the event or not have shown one written before, or the key was found recorded. Another request may have
/// adopted the key by its label while it was being created.
fn may_be_recorded(cause: &KeyManagementError) -> bool {
    matches!(
        cause,
        KeyManagementError::Store(_) | KeyManagementError::Key(KeyError::AlreadyRecorded)
    )
}

/// The key management context, running.
pub struct KeyManagement {
    pub(crate) inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for KeyManagement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyManagement")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl KeyManagement {
    /// Starts the key management context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict
    /// retries, as the stores of the holder and library contexts.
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
        let key_providers = Arc::new(projections::KeyProviders::default());
        let keys = Arc::new(projections::Keys::default());
        let runs: Vec<ProjectionRun> = vec![
            store.start_projection(
                Subjects::tree(KEY_PROVIDERS.clone()),
                Arc::clone(&key_providers),
                token.clone(),
                ProjectionOptions::named("key-management-key-providers"),
            ),
            store.start_projection(
                Subjects::tree(KEYS.root()),
                Arc::clone(&keys),
                token.clone(),
                ProjectionOptions::named("key-management-keys"),
            ),
        ];
        let Settings {
            development_providers_allowed,
            adapters,
            key_usage,
        } = settings;
        let key_management = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders {
                    add_key_provider: add_key_provider(size.clone(), development_providers_allowed),
                    remove_key_provider: remove_key_provider(development_providers_allowed),
                    create_key: create_key(size.clone()),
                    adopt_key: adopt_key(size),
                    delete_key: delete_key(),
                },
                key_providers,
                keys,
                adapters,
                development_providers_allowed,
                key_usage,
            }),
            token,
            supervision: Supervision::start("key-management", runs),
        };
        wait_caught_up(&key_management.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(key_management)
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

    // Key providers.

    /// `POST /v0/add-key-provider`: `add-key-provider` with the name trimmed. Answers with the provider as written.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn add_key_provider(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
        name: &str,
        settings: Option<KeyProviderSettings>,
    ) -> Result<KeyProviderAdded, KeyManagementError> {
        access
            .authorize_command(AGGREGATE_ID, AddKeyProvider::OPERATION)
            .await?;
        let written = self
            .inner
            .execute(
                &self.inner.deciders.add_key_provider,
                AddKeyProvider {
                    provider_type,
                    name: normalize_name(name),
                    settings,
                },
            )
            .await
            .map_err(|error| KeyManagementError::store(error, KeyManagementError::KeyProvider))?;
        read_your_writes(&self.inner.key_providers.view, &written, "key-providers").await;
        written_event::<KeyProviderAdded>(&written)
            .map_err(|error| KeyManagementError::Store(StoreFailure::Unexpected(Box::new(error))))?
            .map(|added| added.data)
            .ok_or_else(|| {
                KeyManagementError::Store(StoreFailure::OutcomeUnknown("no provider was written".to_string()))
            })
    }

    /// `POST /v0/remove-key-provider`: `remove-key-provider`, refused while the `keys` read model holds a key of the
    /// provider type.
    ///
    /// # Errors
    ///
    /// If the caller may not, the provider has keys, the command is refused, or the store fails.
    pub async fn remove_key_provider(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
    ) -> Result<(), KeyManagementError> {
        access
            .authorize_command(AGGREGATE_ID, RemoveKeyProvider::OPERATION)
            .await?;
        let Ok(keys) = queries::keys(&self.inner.keys.view).await;
        if keys.iter().any(|key| key.reference.provider_type == provider_type) {
            return Err(KeyManagementError::HasKeys(provider_type));
        }
        let written = self
            .inner
            .execute(
                &self.inner.deciders.remove_key_provider,
                RemoveKeyProvider { provider_type },
            )
            .await
            .map_err(|error| KeyManagementError::store(error, KeyManagementError::KeyProvider))?;
        read_your_writes(&self.inner.key_providers.view, &written, "key-providers").await;
        Ok(())
    }

    /// `get-all-key-providers`: in the order they were added, those that may not be used under the profile left out.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn key_providers(&self, access: &Access) -> Result<Vec<KeyProviderItem>, KeyManagementError> {
        access.authorize_query::<KeyProvidersQuery>().await?;
        let Ok(providers) =
            queries::key_providers(&self.inner.key_providers.view, self.inner.development_providers_allowed).await;
        Ok(providers)
    }

    /// `POST /v0/test-key-provider-connection`: whether an added provider can be reached. The outer `Result` fails
    /// when the check could not be made; the inner one is the provider's answer. Nothing is stored.
    ///
    /// # Errors
    ///
    /// If the caller may not, the provider is not added, the instance has no adapter for it, or the store fails.
    pub async fn test_key_provider_connection(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
    ) -> Result<Result<(), ConnectionError>, KeyManagementError> {
        access
            .authorize_command(&provider_type.to_string(), TEST_CONNECTION)
            .await?;
        access.authorize_query::<KeyProvidersQuery>().await?;
        let provider = self.inner.added_provider(provider_type).await?;
        Ok(provider.adapter.test_connection().await)
    }

    /// `GET /v0/get-key-provider-keys/{provider_type}`: the keys an added provider holds and the instance may use, as
    /// the provider reports them. The outer `Result` fails when the request could not be made; the inner one is the
    /// provider's answer. Nothing is stored.
    ///
    /// # Errors
    ///
    /// If the caller may not, the provider is not added, the instance has no adapter for it, or the store fails.
    pub async fn key_provider_keys(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
    ) -> Result<Result<ProviderKeys, ConnectionError>, KeyManagementError> {
        access
            .authorize_command(&provider_type.to_string(), LIST_PROVIDER_KEYS)
            .await?;
        access.authorize_query::<KeyProvidersQuery>().await?;
        let provider = self.inner.added_provider(provider_type).await?;
        Ok(provider.adapter.list_keys().await)
    }

    // Keys.

    /// `POST /v0/create-key`: creates a key in an added provider and records it with `create-key`, under the ID of
    /// where it is. The private key never leaves the provider.
    ///
    /// Once the provider is asked to create the key, creating and recording it finish even when the returned future is
    /// dropped. A key that cannot be recorded is deleted from the provider again, which frees its label too. When the
    /// store cannot tell whether it recorded the key, or the record conflicts or finds the key recorded, the key's
    /// events are read: a key recorded with the public key the provider gave, also by another request that adopted
    /// it meanwhile, is answered, any other is deleted again, and if the read fails too, the key is kept in the
    /// provider ([`KeyManagementError::Unresolved`]). When the provider cannot give the key's public key, the key's
    /// events are read as well: a key recorded meanwhile, as by an adoption, is kept, and the creation fails. A key
    /// whose record was written is never deleted.
    ///
    /// # Errors
    ///
    /// If the caller may not, the provider is not added, keys are not created for `algorithm`, the provider refuses or
    /// fails the key, the command is refused, or the store fails.
    pub async fn create_key(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
        algorithm: JwsAlgorithm,
        label: Option<String>,
    ) -> Result<RecordedKey, KeyManagementError> {
        access
            .authorize_command(&provider_type.to_string(), CreateKey::OPERATION)
            .await?;
        access.authorize_query::<KeyProvidersQuery>().await?;
        let AddedProvider {
            settings,
            adapter,
            read_at,
        } = self.inner.added_provider(provider_type).await?;
        let Some(key_type) = key_type(algorithm) else {
            return Err(KeyManagementError::UnsupportedAlgorithm(algorithm));
        };
        let spec = match label.clone() {
            Some(label) => KeySpec::new(key_type, algorithm).with_label(label),
            None => KeySpec::new(key_type, algorithm),
        };
        adapter.check_spec(&spec)?;

        let inner = Arc::clone(&self.inner);
        let creation = tokio::spawn(async move {
            let key = adapter.create_key(spec).await.map_err(KeyManagementError::Provider)?;
            let creation = Creation {
                provider_type,
                settings,
                label,
                algorithm,
                providers_read_at: read_at,
            };
            let recorded = inner.record_created(adapter.as_ref(), &key, creation).await;
            inner.finish_creation(adapter.as_ref(), key, recorded).await
        });
        creation
            .await
            .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))
    }

    /// `POST /v0/adopt-key`: records with `adopt-key` the key an added provider holds under `label`, which the
    /// instance did not record, under the ID of where it is, such as a key whose creation was interrupted after the
    /// provider created it.
    ///
    /// # Errors
    ///
    /// If the caller may not, the provider is not added, no key has the label, the key is recorded already, it is not
    /// a key keys are created for, the provider refuses or fails it, the command is refused, or the store fails.
    pub async fn adopt_key(
        &self,
        access: &Access,
        provider_type: KeyProviderType,
        label: String,
    ) -> Result<RecordedKey, KeyManagementError> {
        access
            .authorize_command(&provider_type.to_string(), AdoptKey::OPERATION)
            .await?;
        access.authorize_query::<KeyProvidersQuery>().await?;
        let AddedProvider {
            settings,
            adapter,
            read_at,
        } = self.inner.added_provider(provider_type).await?;
        let Some(key) = adapter.find_key(&label).await.map_err(KeyManagementError::Provider)? else {
            return Err(KeyManagementError::LabelNotFound(label));
        };
        let id = key_id(provider_type, settings.as_ref(), &adapter.key_identity(&key));
        let recorded = self.inner.load_key(&id).await.map_err(KeyManagementError::Store)?;
        if recorded.status == Status::Recorded {
            return Err(KeyManagementError::AlreadyRecorded(label));
        }

        let public_key = adapter.public_jwk(&key).await.map_err(KeyManagementError::Provider)?;
        let Some((algorithm, key_type)) =
            key_algorithm(&public_key).and_then(|algorithm| Some((algorithm, key_type(algorithm)?)))
        else {
            return Err(KeyManagementError::UnsupportedKey(label));
        };
        adapter.check_spec(&KeySpec::new(key_type, algorithm).with_label(label.clone()))?;

        let written = self
            .inner
            .execute(
                &self.inner.deciders.adopt_key,
                AdoptKey {
                    key_id: id.clone(),
                    reference: KeyReference {
                        provider_type,
                        settings,
                        provider_key_id: key,
                        label: Some(label),
                        algorithm,
                        public_key,
                    },
                    providers_read_at: read_at,
                },
            )
            .await
            .map_err(|error| KeyManagementError::store(error, KeyManagementError::Key))?;
        read_your_writes(&self.inner.keys.view, &written, "keys").await;
        let adopted = written_event::<KeyAdopted>(&written)
            .map_err(|error| KeyManagementError::Store(StoreFailure::Unexpected(Box::new(error))))?
            .ok_or_else(|| KeyManagementError::Store(StoreFailure::OutcomeUnknown("no key was written".to_string())))?;
        Ok(RecordedKey {
            id: id.to_string(),
            reference: adopted.data.reference,
        })
    }

    /// `POST /v0/delete-key`: deletes a key from its provider, which frees its label, and records it with
    /// `delete-key`. The provider need not be added any more: the key is reached with the settings it was recorded
    /// with. A key the provider no longer has counts as deleted there, so an interrupted deletion can be retried. A key
    /// that something still signs with is kept. The deletion is recorded only if the key's events are still those read
    /// before the provider was asked, so that a key recorded again meanwhile stays recorded (a conflict otherwise).
    ///
    /// # Errors
    ///
    /// If the caller may not, there is no such key, something signs with it, the instance has no adapter for its
    /// provider, the provider fails to delete it, the command is refused, or the store fails.
    pub async fn delete_key(&self, access: &Access, id: &str) -> Result<(), KeyManagementError> {
        access.authorize_command(id, DeleteKey::OPERATION).await?;
        let not_found = || KeyManagementError::KeyNotFound(id.to_string());
        let key_id = Id::new(id).map_err(|_| not_found())?;
        let (key, read_at) = self
            .inner
            .load::<Key>(&KEYS.build(&[&key_id]))
            .await
            .map_err(KeyManagementError::Store)?;
        let Some(reference) = key.reference.filter(|_| key.status == Status::Recorded) else {
            return Err(not_found());
        };
        if let Some(user) = self
            .inner
            .key_usage
            .user(id)
            .await
            .map_err(KeyManagementError::KeyUsage)?
        {
            return Err(KeyManagementError::InUse {
                id: id.to_string(),
                user,
            });
        }
        let Some(adapter) = self
            .inner
            .adapters
            .get(reference.provider_type, reference.settings.as_ref())
        else {
            return Err(KeyManagementError::Unsupported(reference.provider_type));
        };
        match adapter.delete(&reference.provider_key_id).await {
            Ok(()) | Err(KeyStoreError::NotFound(_)) => {}
            Err(error) => return Err(KeyManagementError::Provider(error)),
        }

        let written = self
            .inner
            .execute(&self.inner.deciders.delete_key, DeleteKey { key_id, read_at })
            .await
            .map_err(|error| KeyManagementError::store(error, KeyManagementError::Key))?;
        read_your_writes(&self.inner.keys.view, &written, "keys").await;
        Ok(())
    }

    /// `get-all-keys`: the keys recorded and not deleted, in the order they were recorded.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn keys(&self, access: &Access) -> Result<Vec<RecordedKey>, KeyManagementError> {
        access.authorize_query::<KeysQuery>().await?;
        let Ok(keys) = queries::keys(&self.inner.keys.view).await;
        Ok(keys.into_iter().map(RecordedKey::from).collect())
    }

    /// `get-key-by-id`: the reference of a recorded key that is not deleted, from the read model, for the read-model
    /// scenarios of the model (feature `test_utils`). Not authorized: it is internal and has no route; what signs for
    /// identity reads the key from its events ([`KeyManagement::signing_key`]).
    #[cfg(feature = "test_utils")]
    pub async fn key(&self, id: &str) -> Option<KeyReference> {
        let Ok(key) = queries::key(&self.inner.keys.view, id).await;
        key
    }

    // For the identity context.

    /// The key `id` as a signer, signing inside its provider with the algorithm the key was recorded for, for the
    /// identity context. The key is read from its events, so a key recorded by a request that has answered signs. Its
    /// public key is the recorded one, so the provider is only asked whether it still holds the key, reached with the
    /// settings the key was recorded with, whether or not its provider is still added.
    ///
    /// Not authorized: it is asked for by whatever signs for something that names the key, which authorized that.
    ///
    /// # Errors
    ///
    /// If there is no such key, the instance has no adapter for its provider, the provider no longer holds it or cannot
    /// be asked, the provider cannot sign with it, or the store fails.
    pub async fn signing_key(&self, id: &str) -> Result<KeySigner<Arc<dyn KeyStore>>, SigningKeyError> {
        let not_found = || SigningKeyError::NotFound(id.to_string());
        let key_id = Id::new(id).map_err(|_| not_found())?;
        let key = self.inner.load_key(&key_id).await.map_err(SigningKeyError::Store)?;
        let Some(reference) = key.reference.filter(|_| key.status == Status::Recorded) else {
            return Err(not_found());
        };
        let Some(adapter) = self
            .inner
            .adapters
            .get(reference.provider_type, reference.settings.as_ref())
        else {
            return Err(SigningKeyError::Unsupported(reference.provider_type));
        };
        let store: Arc<dyn KeyStore> = adapter;
        match store.exists(&reference.provider_key_id).await {
            Ok(true) => {}
            Ok(false) => return Err(not_found()),
            Err(error) => return Err(SigningKeyError::Provider(error)),
        }
        KeySigner::from_public_jwk(
            store,
            reference.provider_key_id,
            reference.algorithm,
            reference.public_key,
        )
        .map_err(SigningKeyError::Unusable)
    }

    /// Records `reference` with `adopt-key` under the ID of where it is, without asking its provider, for tests of
    /// other contexts that cannot reach the provider (feature `test_utils`). `identity` is the provider's name for the
    /// key, as `KeyProviderAdapter::key_identity` of the provider's adapter gives it for `reference.provider_key_id`,
    /// so that the key gets the ID creating or adopting it gives it.
    ///
    /// # Errors
    ///
    /// If the command is refused or the store fails.
    #[cfg(feature = "test_utils")]
    pub async fn record_key(&self, reference: KeyReference, identity: &str) -> Result<RecordedKey, KeyManagementError> {
        let id = key_id(reference.provider_type, reference.settings.as_ref(), identity);
        let written = self
            .inner
            .execute(
                &self.inner.deciders.adopt_key,
                AdoptKey {
                    key_id: id.clone(),
                    reference: reference.clone(),
                    providers_read_at: None,
                },
            )
            .await
            .map_err(|error| KeyManagementError::store(error, KeyManagementError::Key))?;
        read_your_writes(&self.inner.keys.view, &written, "keys").await;
        Ok(RecordedKey {
            id: id.to_string(),
            reference,
        })
    }
}

impl Drop for KeyManagement {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// The type of the keys created for `algorithm`, or `None` when keys aren't created for it: only for
/// [`CREDENTIAL_SIGNING_ALGORITHMS`].
fn key_type(algorithm: JwsAlgorithm) -> Option<KeyType> {
    if !CREDENTIAL_SIGNING_ALGORITHMS.contains(&algorithm) {
        return None;
    }
    KeyType::for_algorithm(algorithm)
}

/// The algorithm of [`CREDENTIAL_SIGNING_ALGORITHMS`] `public_key` signs with: by its `kty` and `crv`, and for an `AKP`
/// key by its `alg`, which names its parameter set.
fn key_algorithm(public_key: &Jwk) -> Option<JwsAlgorithm> {
    CREDENTIAL_SIGNING_ALGORITHMS
        .into_iter()
        .filter(|algorithm| (public_key.kty(), public_key.crv()) == algorithm.jwk_type())
        .find(|algorithm| public_key.kty() != "AKP" || public_key.alg() == Some(algorithm.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::{check_read_options, UpperBound};

    /// A read writes nothing: a range without room for an event is unexpected, not of unknown outcome.
    #[test]
    fn a_read_of_an_empty_range_is_unexpected() {
        let options = ReadOptions {
            upper_bound: UpperBound::BeforeEvent(Revision::from(0)),
            ..ReadOptions::default()
        };
        let error = ReadError::from(check_read_options(&options).unwrap_err());

        assert!(
            matches!(read_failure(error), StoreFailure::Unexpected(_)),
            "an empty range"
        );
    }
}
