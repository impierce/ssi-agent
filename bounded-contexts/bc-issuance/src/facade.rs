//! The application facade of the issuance context: executes its commands through an `ArchitectureKit` [`Store`], keeps
//! the read models up to date with projections, and offers one method per use case.
//!
//! - **Order:** a use case asks the checker first, reads what it decides on, gathers what it needs from outside (the
//!   time, new IDs, the configuration), then executes its commands.
//! - **Answers:** a command answers from what it wrote, never from a read model.
//! - **Reads of state:** what a use case decides on, or a query that looks up one instance by its ID, is read from the
//!   events of its subject ([`Store::load`]), which do not lag as a read model may.
//! - **Read your writes:** a use case of the routes waits until the read models show the events it wrote, up to
//!   [`READ_YOUR_WRITES`] for all its commands together, and not at all, or no longer, while a projection has stopped.
//!   A read model that does not catch up in time is logged, and the use case answers as carried out, which it was.
//! - **Conflicts:** no command is decided again after a conflict, but for the index allocation, which chooses another
//!   index, as before, and, since the review of the cut-over, `add-credentials` and the start, which decide again on
//!   the state as it is then. A conflicting creation of an offer is an offer that existed. The store has no conflict
//!   retries.
//! - **Log:** the commands are logged by the last segment of their subject: the hashed segment for nonces and public
//!   offers, never the nonce or the offer ID.

use crate::access::Access;
use crate::credential::{
    add_notification, create_signed_credential, create_unsigned_credential, sign_credential, update_credential_status,
    AddNotification, CreateSignedCredential, CreateUnsignedCredential, Credential, CredentialDecider, CredentialEvent,
    SignCredential, UpdateCredentialStatus,
};
use crate::error::{NonceError, PublicOfferError, ReissuanceError, ServerConfigError, StatusListError};
use crate::nonce::{generate_nonce, redeem_nonce, GenerateNonce, NonceDecider, NonceEvent, RedeemNonce};
use crate::offer::{
    add_credentials, create_credential_offer, create_credential_response, send_credential_offer,
    verify_credential_request, AddCredentials, CreateCredentialOffer, CreateCredentialResponse, Offer, OfferDecider,
    OfferEvent, SendCredentialOffer, VerifyCredentialRequest,
};
use crate::projections;
use crate::public_offer::{
    self, change_public_offer, create_public_offer, Change, ChangePublicOffer, CreatePublicOffer, PublicOffer,
    PublicOfferDecider, PublicOfferEvent,
};
use crate::queries::{self, PublicOfferItem, PublicOfferSummary, ReissuanceItem};
use crate::reissuance::{
    create_reissuance, CreateReissuance, NewReissuance, Reissuance, ReissuanceCreated, ReissuanceDecider,
    ReissuanceEvent,
};
use crate::server_config::{
    ServerConfig, ServerConfigCommand, ServerConfigDecider, ServerConfigEvent, ServerMetadataInitialized,
};
use crate::services::Services;
use crate::signing::StatusListSigner;
use crate::status_list::{
    add_index, create_status_list, update_index, AddIndex, CreateStatusList, StatusListDecider, StatusListEvent,
    StatusListState, UpdateIndex,
};
use crate::subjects::{self, Aggregate, CredentialId, ReissuanceId, StatusListId};
use crate::templates::{ReissuancePolicy, SigningAtCreationPolicy, Templates};
use agent_secret_manager::subject::Subject as Issuer;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError, LoadError, Permanent,
    Phase, ProjectionOptions, ProjectionRun, Reconnect, RegisterSchemasError, Revisioned, State, Store, Subject,
    Subjects,
};
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use identity_kit::status_list::{StatusListToken, StatusType};
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::warn;
use url::Url;

/// The client of the database the issuance context runs on.
pub use architecturekit::eventsourcingdb::Client as DatabaseClient;
/// How long the use cases of the routes wait for their read models to show what they wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The schemas of every event type of the issuance context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [
        NonceEvent::schemas(),
        PublicOfferEvent::schemas(),
        ReissuanceEvent::schemas(),
        StatusListEvent::schemas(),
        ServerConfigEvent::schemas(),
        CredentialEvent::schemas(),
        OfferEvent::schemas(),
    ]
    .concat()
}

/// Why the issuance context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the issuance event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the issuance context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case failed: the caller may not, a decider refused, or the store failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure<D: std::error::Error + 'static> {
    #[error(transparent)]
    Unauthorized(#[from] AuthorizationError),
    #[error(transparent)]
    Refused(D),
    #[error(transparent)]
    Store(#[from] StoreFailure),
}

impl<D: std::error::Error + 'static> From<ExecuteError<D>> for Failure<D> {
    fn from(error: ExecuteError<D>) -> Self {
        match classify(error) {
            Ok(refusal) => Self::Refused(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

/// What the context runs with besides its database.
pub struct Settings {
    /// The time, new IDs and random values.
    pub services: Services,
    /// Signs the Status List Tokens.
    pub status_list_signer: Arc<dyn StatusListSigner>,
    /// The keys of the instance, through the secret manager: sign credentials, verify key proofs and resolve the keys
    /// of access tokens.
    pub issuer: Arc<Issuer>,
    /// The templates of the library context.
    pub templates: Arc<dyn Templates>,
    /// Which templates are signed at creation.
    pub signing_at_creation: Arc<dyn SigningAtCreationPolicy>,
    /// Which reissuances are allowed.
    pub reissuance_policy: Arc<dyn ReissuancePolicy>,
}

/// How often the index allocation tries again after another index was added to the list it chose at the same time,
/// as before.
pub const ALLOCATION_ATTEMPTS: usize = 5;

/// How often the start prepares the server config when another instance changed it at the same time.
pub const PREPARE_ATTEMPTS: usize = 3;

/// An entry of a status list given to a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusListEntry {
    pub status_list_id: StatusListId,
    pub index: usize,
}

/// The URL of the status list `id`: the configured `ietf_oauth_token_status_list_uri` with the ID as a further path
/// segment, as the credentials carry it and `sub` of its token names it.
///
/// # Errors
///
/// If the configured URL cannot take a path segment.
pub fn status_list_url(id: &StatusListId) -> Result<Url, StatusListTokenError> {
    let mut url = agent_shared::config::config().ietf_oauth_token_status_list_uri.clone();
    url.path_segments_mut()
        .map_err(|()| StatusListTokenError::StatusListUrlParsingError)?
        .push(id.as_str());
    Ok(url)
}

/// The Status List Token of the list `id` with the entries `list`, issued at `iat`, signed by `signer`.
pub(crate) async fn signed_token(
    signer: &dyn StatusListSigner,
    id: &StatusListId,
    list: identity_kit::status_list::StatusList,
    iat: chrono::DateTime<chrono::Utc>,
) -> Result<String, StatusListTokenError> {
    let token = StatusListToken::new(status_list_url(id)?.to_string(), iat, list);
    signer
        .sign(&token)
        .await
        .map_err(|_| StatusListTokenError::JwtEncodeError)
}

/// Why a Status List Token was not served.
#[derive(Debug, thiserror::Error)]
pub enum StatusListTokenError {
    #[error("Failed to encode the status list token as JWT.")]
    JwtEncodeError,
    #[error("Failed to parse the `sub` url for the status list")]
    StatusListUrlParsingError,
    #[error(transparent)]
    Store(#[from] StoreFailure),
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Issuance projection reconnects"
    );
}

/// The failure of the store a failed load is. A load writes nothing, so none is of unknown outcome.
pub(crate) fn load_failure(error: LoadError) -> StoreFailure {
    match error {
        LoadError::Transient(error) => StoreFailure::Unavailable(error),
        LoadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        LoadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
    }
}

/// The deadline of the waits of a use case that starts now: [`READ_YOUR_WRITES`] from now.
pub(crate) fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + READ_YOUR_WRITES
}

pub(crate) struct Deciders {
    pub(crate) generate_nonce: NonceDecider<GenerateNonce>,
    pub(crate) redeem_nonce: NonceDecider<RedeemNonce>,
    pub(crate) create_public_offer: PublicOfferDecider<CreatePublicOffer>,
    pub(crate) change_public_offer: PublicOfferDecider<ChangePublicOffer>,
    pub(crate) create_reissuance: ReissuanceDecider<CreateReissuance>,
    pub(crate) create_status_list: StatusListDecider<CreateStatusList>,
    pub(crate) add_index: StatusListDecider<AddIndex>,
    pub(crate) update_index: StatusListDecider<UpdateIndex>,
    pub(crate) server_config: ServerConfigDecider,
    pub(crate) create_unsigned_credential: CredentialDecider<CreateUnsignedCredential>,
    pub(crate) create_signed_credential: CredentialDecider<CreateSignedCredential>,
    pub(crate) sign_credential: CredentialDecider<SignCredential>,
    pub(crate) add_notification: CredentialDecider<AddNotification>,
    pub(crate) update_credential_status: CredentialDecider<UpdateCredentialStatus>,
    pub(crate) create_credential_offer: OfferDecider<CreateCredentialOffer>,
    pub(crate) add_credentials: OfferDecider<AddCredentials>,
    pub(crate) send_credential_offer: OfferDecider<SendCredentialOffer>,
    pub(crate) verify_credential_request: OfferDecider<VerifyCredentialRequest>,
    pub(crate) create_credential_response: OfferDecider<CreateCredentialResponse>,
}

impl Deciders {
    pub(crate) fn new(size: &EventSize, services: &Services, issuer: &Arc<Issuer>) -> Self {
        Self {
            generate_nonce: generate_nonce(size.clone(), services.clone()),
            redeem_nonce: redeem_nonce(size.clone(), services.clone()),
            create_public_offer: create_public_offer(size.clone(), services.clone()),
            change_public_offer: change_public_offer(size.clone(), services.clone()),
            create_reissuance: create_reissuance(size.clone(), services.clone()),
            create_status_list: create_status_list(size.clone(), services.clone()),
            add_index: add_index(size.clone(), services.clone()),
            update_index: update_index(size.clone(), services.clone()),
            server_config: crate::server_config::decide(size.clone(), services.clone()),
            create_unsigned_credential: create_unsigned_credential(size.clone(), services.clone()),
            create_signed_credential: create_signed_credential(size.clone(), services.clone()),
            sign_credential: sign_credential(size.clone(), services.clone(), Arc::clone(issuer)),
            add_notification: add_notification(size.clone(), services.clone()),
            update_credential_status: update_credential_status(size.clone(), services.clone()),
            create_credential_offer: create_credential_offer(size.clone(), services.clone()),
            add_credentials: add_credentials(size.clone(), services.clone()),
            // The outbound policy of `agent_issuance`: a client of the defaults of `reqwest`, following redirects.
            send_credential_offer: send_credential_offer(size.clone(), services.clone(), reqwest::Client::new()),
            verify_credential_request: verify_credential_request(size.clone(), services.clone(), Arc::clone(issuer)),
            create_credential_response: create_credential_response(size.clone(), services.clone()),
        }
    }
}

/// What the use cases share.
pub(crate) struct Inner {
    pub(crate) store: Store,
    pub(crate) deciders: Deciders,
    pub(crate) services: Services,
    pub(crate) public_offers: Arc<projections::PublicOffers>,
    pub(crate) public_offers_run: ProjectionRun,
    pub(crate) reissuances: Arc<projections::Reissuances>,
    pub(crate) reissuances_run: ProjectionRun,
    pub(crate) status_lists: Arc<projections::StatusLists>,
    pub(crate) status_lists_run: ProjectionRun,
    pub(crate) credentials: Arc<projections::Credentials>,
    pub(crate) credentials_run: ProjectionRun,
    pub(crate) offers: Arc<projections::Offers>,
    pub(crate) offers_run: ProjectionRun,
    pub(crate) server_configs: Arc<projections::ServerConfigs>,
    pub(crate) server_configs_run: ProjectionRun,
    pub(crate) status_list_signer: Arc<dyn StatusListSigner>,
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) templates: Arc<dyn Templates>,
    pub(crate) signing_at_creation: Arc<dyn SigningAtCreationPolicy>,
    pub(crate) reissuance_policy: Arc<dyn ReissuancePolicy>,
    /// The client of the database, to observe a subject.
    pub(crate) client: DatabaseClient,
}

impl Inner {
    pub(crate) async fn execute<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, Failure<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        Ok(eventsourcingdb::execute(&self.store, decider, command).await?)
    }

    /// Executes `command`, logging the detail of a refusal only as a sensitive value.
    pub(crate) async fn execute_with_detail<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
        detail: for<'a> fn(&'a D) -> Option<&'a str>,
    ) -> Result<Vec<StoredEvent>, Failure<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        Ok(eventsourcingdb::execute_with_detail(&self.store, decider, command, detail).await?)
    }

    /// The state of `subject` as its events say, read by the store.
    pub(crate) async fn load<S: State>(&self, subject: &Subject) -> Result<S, StoreFailure> {
        self.store.load(subject).await.map_err(load_failure)
    }
}

/// Waits until `view` shows `written`, until `deadline` at the latest, and not at all, or no longer, once `run`, the
/// projection of the view, has stopped, which its supervision logs. A view that does not show it in time is no
/// failure: the commands were carried out, and their answer does not come from the view.
pub(crate) async fn read_your_writes<V: Revisioned<Error = Infallible> + ?Sized>(
    view: &V,
    run: &ProjectionRun,
    written: &[StoredEvent],
    deadline: tokio::time::Instant,
    read_model: &'static str,
) {
    if run.status().phase == Phase::Stopped {
        return;
    }
    let revision = architecturekit::revision_of(written);
    tokio::select! {
        waited = eventsourcingdb::read_your_writes::wait_until(view, revision, deadline) => {
            if let Err(error) = waited {
                warn!(read_model, error = %error, "Issuance read model behind a command");
            }
        }
        () = run.done() => {}
    }
}

/// The issuance context, running.
pub struct Issuance {
    pub(crate) inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for Issuance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuance")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Issuance {
    /// Starts the issuance context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or a projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(
        client: DatabaseClient,
        source: impl Into<String>,
        settings: Settings,
    ) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        // A second client of the same database, to observe a subject (D2), which the store does not offer.
        let observer = DatabaseClient::new(client.get_base_url().clone(), client.get_api_token());
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let public_offers = Arc::new(projections::PublicOffers::default());
        let public_offers_run = store.start_projection(
            Subjects::tree(Aggregate::PublicOffer.root()),
            Arc::clone(&public_offers),
            token.clone(),
            ProjectionOptions::named("issuance-public-offers"),
        );
        let reissuances = Arc::new(projections::Reissuances::default());
        let reissuances_run = store.start_projection(
            Subjects::tree(Aggregate::Reissuance.root()),
            Arc::clone(&reissuances),
            token.clone(),
            ProjectionOptions::named("issuance-reissuances"),
        );
        let status_lists = Arc::new(projections::StatusLists::default());
        let status_lists_run = store.start_projection(
            Subjects::tree(Aggregate::StatusList.root()),
            Arc::clone(&status_lists),
            token.clone(),
            ProjectionOptions::named("issuance-status-lists"),
        );
        let credentials = Arc::new(projections::Credentials::default());
        let credentials_run = store.start_projection(
            Subjects::tree(Aggregate::Credential.root()),
            Arc::clone(&credentials),
            token.clone(),
            ProjectionOptions::named("issuance-credentials"),
        );
        let offers = Arc::new(projections::Offers::default());
        let offers_run = store.start_projection(
            Subjects::tree(Aggregate::Offer.root()),
            Arc::clone(&offers),
            token.clone(),
            ProjectionOptions::named("issuance-offers"),
        );
        let server_configs = Arc::new(projections::ServerConfigs::default());
        let server_configs_run = store.start_projection(
            Subjects::tree(Aggregate::ServerConfig.root()),
            Arc::clone(&server_configs),
            token.clone(),
            ProjectionOptions::named("issuance-server-configs"),
        );
        let runs: Vec<ProjectionRun> = vec![
            public_offers_run.clone(),
            reissuances_run.clone(),
            status_lists_run.clone(),
            credentials_run.clone(),
            offers_run.clone(),
            server_configs_run.clone(),
        ];
        let Settings {
            services,
            status_list_signer,
            issuer,
            templates,
            signing_at_creation,
            reissuance_policy,
        } = settings;
        let issuance = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders::new(&size, &services, &issuer),
                services,
                public_offers,
                public_offers_run,
                reissuances,
                reissuances_run,
                status_lists,
                status_lists_run,
                credentials,
                credentials_run,
                offers,
                offers_run,
                server_configs,
                server_configs_run,
                status_list_signer,
                issuer,
                templates,
                signing_at_creation,
                reissuance_policy,
                client: observer,
            }),
            token,
            supervision: Supervision::start("issuance", runs),
        };
        wait_caught_up(&issuance.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(issuance)
    }

    /// The projections of the read models, watched since the start: a run that ends with a failure has been logged at
    /// `error`, and [`Supervision::is_ready`] tells the readiness probe whether the read models can be relied on.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// A token that is cancelled when the context stops, for what runs on the context, such as the projections of
    /// [`Issuance::start_projection_of`].
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }

    /// Starts `projection` on the events of every instance of `aggregate`, from the first one on, named `name`, until
    /// `token` is cancelled: for the bridge of the integration events and the like.
    pub fn start_projection_of<P: architecturekit::Projection>(
        &self,
        aggregate: Aggregate,
        projection: Arc<P>,
        name: &str,
        token: CancellationToken,
    ) -> ProjectionRun {
        self.inner.store.start_projection(
            Subjects::tree(aggregate.root()),
            projection,
            token,
            ProjectionOptions::named(name),
        )
    }

    /// The ID of the last event of `aggregate` the read model of its instances has seen, `None` before the first, or
    /// for an aggregate without such a read model: where a consumer of offers, credentials or reissuances that
    /// starts now begins to act.
    pub async fn revision_of(&self, aggregate: Aggregate) -> Option<architecturekit::Revision> {
        let Ok(revision) = match aggregate {
            Aggregate::Offer => self.inner.offers.view.revision().await,
            Aggregate::Credential => self.inner.credentials.view.revision().await,
            Aggregate::Reissuance => self.inner.reissuances.view.revision().await,
            Aggregate::PublicOffer => self.inner.public_offers.view.revision().await,
            Aggregate::StatusList => self.inner.status_lists.view.revision().await,
            Aggregate::ServerConfig => self.inner.server_configs.view.revision().await,
            Aggregate::Nonce => Ok(None),
        };
        revision
    }

    /// For tests: waits until every read model shows those of `written` that are events of its subjects, after a use
    /// case that waits for no read model (the start of the server config, the reaction to template events, the index
    /// allocation) or a refusal, which writes nothing and waits for nothing.
    ///
    /// # Errors
    ///
    /// If a read model does not show them within [`READ_YOUR_WRITES`].
    #[cfg(any(test, feature = "test_utils"))]
    pub async fn wait_for_read_models(
        &self,
        written: &[StoredEvent],
    ) -> Result<(), architecturekit::NotCaughtUp<Infallible>> {
        use eventsourcingdb::read_your_writes::wait_for;

        let of = |aggregate: Aggregate| -> Vec<StoredEvent> {
            let prefix = format!("/issuance/{}/", aggregate.name());
            written
                .iter()
                .filter(|event| event.subject().starts_with(&prefix))
                .cloned()
                .collect()
        };
        wait_for(&self.inner.public_offers.view, &of(Aggregate::PublicOffer)).await?;
        wait_for(&self.inner.reissuances.view, &of(Aggregate::Reissuance)).await?;
        wait_for(&self.inner.status_lists.view, &of(Aggregate::StatusList)).await?;
        wait_for(&self.inner.credentials.view, &of(Aggregate::Credential)).await?;
        wait_for(&self.inner.offers.view, &of(Aggregate::Offer)).await?;
        wait_for(&self.inner.server_configs.view, &of(Aggregate::ServerConfig)).await
    }

    /// Stops the projections and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
    }

    /// `POST /openid4vci/nonce`: generates a nonce of 64 hexadecimal characters from 32 random bytes, records it and
    /// answers with it.
    ///
    /// # Errors
    ///
    /// If the caller may not, the nonce is refused (a nonce drawn twice), or the store fails.
    pub async fn generate_nonce(&self, access: &Access) -> Result<String, Failure<NonceError>> {
        let mut bytes = [0_u8; 32];
        self.inner.services.randomness().fill(&mut bytes);
        let c_nonce = bytes.iter().fold(String::with_capacity(64), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        access.authorize_command(&c_nonce, GenerateNonce::OPERATION).await?;
        self.inner
            .execute(
                &self.inner.deciders.generate_nonce,
                GenerateNonce {
                    c_nonce: c_nonce.clone(),
                },
            )
            .await?;
        Ok(c_nonce)
    }

    /// The credential endpoint: redeems the nonce of a key proof, once. A nonce that was never generated is refused as
    /// [`NonceError::NotGenerated`], one already redeemed as [`NonceError::AlreadyRedeemed`]; of two redemptions at the
    /// same time, the one that loses the race is refused as redeemed, since only a redemption writes on a generated
    /// nonce.
    ///
    /// # Errors
    ///
    /// If the caller may not, the nonce is refused, or the store fails.
    pub async fn redeem_nonce(&self, access: &Access, c_nonce: &str) -> Result<(), Failure<NonceError>> {
        access.authorize_command(c_nonce, RedeemNonce::OPERATION).await?;
        match self
            .inner
            .execute(
                &self.inner.deciders.redeem_nonce,
                RedeemNonce {
                    c_nonce: c_nonce.to_string(),
                },
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(Failure::Store(StoreFailure::Conflict)) => Err(Failure::Refused(NonceError::AlreadyRedeemed)),
            Err(failure) => Err(failure),
        }
    }

    /// `POST /v0/create-public-offer`, once the offer and the template are checked ([`Issuance::create_public_offer`]):
    /// makes the offer `offer_id` a public offer for `template_id`, online, unless it is one and not deleted, and waits
    /// for the `public-offers` read model.
    ///
    /// # Errors
    ///
    /// If the caller may not, the public offer exists ([`PublicOfferError::AlreadyExists`]) or is too large, or the
    /// store fails.
    pub(crate) async fn record_public_offer(
        &self,
        access: &Access,
        offer_id: &str,
        template_id: &str,
    ) -> Result<(), Failure<PublicOfferError>> {
        let deadline = deadline();
        access
            .authorize_command(&public_offer::aggregate_id(offer_id), CreatePublicOffer::OPERATION)
            .await?;
        let written = self
            .inner
            .execute(
                &self.inner.deciders.create_public_offer,
                CreatePublicOffer {
                    offer_id: offer_id.to_string(),
                    template_id: template_id.to_string(),
                },
            )
            .await?;
        self.wait_for_public_offers(&written, deadline).await;
        Ok(())
    }

    /// For tests of other crates: makes the offer `offer_id` a public offer for `template_id` without checking the offer
    /// and the template, as [`Issuance::create_public_offer`] does first.
    ///
    /// # Errors
    ///
    /// As [`Issuance::create_public_offer`] once its checks passed.
    #[cfg(feature = "test_utils")]
    pub async fn record_public_offer_unchecked(
        &self,
        access: &Access,
        offer_id: &str,
        template_id: &str,
    ) -> Result<(), Failure<PublicOfferError>> {
        self.record_public_offer(access, offer_id, template_id).await
    }

    /// `POST /v0/take-public-offer-offline`, `POST /v0/take-public-offer-online` and `POST /v0/delete-public-offer`:
    /// changes the public offer of `offer_id`, which must exist and not be deleted, and waits for the `public-offers`
    /// read model. Taking an offline offer offline, or an online one online, writes nothing.
    ///
    /// # Errors
    ///
    /// If the caller may not, there is no such public offer, or it is deleted ([`PublicOfferError::NotFound`]), or
    /// the store fails.
    pub async fn change_public_offer(
        &self,
        access: &Access,
        offer_id: &str,
        change: Change,
    ) -> Result<(), Failure<PublicOfferError>> {
        let deadline = deadline();
        access
            .authorize_command(&public_offer::aggregate_id(offer_id), change.operation())
            .await?;
        let written = self
            .inner
            .execute(
                &self.inner.deciders.change_public_offer,
                ChangePublicOffer {
                    offer_id: offer_id.to_string(),
                    change,
                },
            )
            .await?;
        self.wait_for_public_offers(&written, deadline).await;
        Ok(())
    }

    async fn wait_for_public_offers(&self, written: &[StoredEvent], deadline: tokio::time::Instant) {
        read_your_writes(
            &self.inner.public_offers.view,
            &self.inner.public_offers_run,
            written,
            deadline,
            "public-offers",
        )
        .await;
    }

    /// `get-public-offer`: the public offer of the offer `offer_id`, deleted or not, from the state of its subject;
    /// `None` if the offer is no public offer. The credential offer route, the credential endpoint and the token
    /// endpoint of the authorization context read it; none asks the checker.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn public_offer(&self, offer_id: &str) -> Result<Option<PublicOfferItem>, StoreFailure> {
        let state: PublicOffer = self.inner.load(&subjects::public_offer(offer_id)).await?;
        Ok(queries::public_offer(&state))
    }

    /// `GET /v0/get-all-public-offers`: every public offer that is not deleted, newest first, with the number of
    /// responses of its offer, which the caller is asked `issuance.offers.get` for, offer by offer, as before.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn list_public_offers(&self, access: &Access) -> Result<Vec<PublicOfferSummary>, AuthorizationError> {
        access.authorize_query(None, "issuance.public_offers.list").await?;
        let summaries = queries::list_public_offers(&self.inner.public_offers.view, &self.inner.offers.view).await;
        for summary in &summaries {
            access.authorize_query(Some(&summary.id), "issuance.offers.get").await?;
        }
        Ok(summaries)
    }

    /// `POST /v0/reissue-credential`, once the credential and the template are checked: records the reissuance under a
    /// new ID of the ID source, at the time of the clock, waits for the `reissuances` read model and answers with the
    /// record written. The new credential and offer are created after it.
    ///
    /// # Errors
    ///
    /// If the caller may not, the reissuance is too large ([`ReissuanceError::TooLarge`]), or the store fails.
    pub async fn create_reissuance(
        &self,
        access: &Access,
        reissuance: NewReissuance,
    ) -> Result<ReissuanceItem, Failure<ReissuanceError>> {
        self.create_reissuance_until(access, reissuance, deadline()).await
    }

    /// [`Self::create_reissuance`] within a use case: waits for the read model until `deadline`, that of the use case.
    pub(crate) async fn create_reissuance_until(
        &self,
        access: &Access,
        reissuance: NewReissuance,
        deadline: tokio::time::Instant,
    ) -> Result<ReissuanceItem, Failure<ReissuanceError>> {
        let reissuance_id = ReissuanceId::new(self.inner.services.new_id().to_string())
            .map_err(|error| Failure::Store(StoreFailure::Unexpected(Box::new(error))))?;
        access
            .authorize_command(reissuance_id.as_str(), CreateReissuance::OPERATION)
            .await?;
        let written = self
            .inner
            .execute(
                &self.inner.deciders.create_reissuance,
                CreateReissuance {
                    reissuance_id,
                    reissuance,
                },
            )
            .await?;
        read_your_writes(
            &self.inner.reissuances.view,
            &self.inner.reissuances_run,
            &written,
            deadline,
            "reissuances",
        )
        .await;
        let created = eventsourcingdb::read_your_writes::written_event::<ReissuanceCreated>(&written)
            .map_err(|error| Failure::Store(StoreFailure::Unexpected(Box::new(error))))?
            .ok_or_else(|| Failure::Store(StoreFailure::OutcomeUnknown("no reissuance was written".to_string())))?;
        Ok(ReissuanceItem::from(&created.data))
    }

    /// `GET /v0/get-credential-reissuance/<id>`: the reissuance `id`, from the state of its subject; `None` for one
    /// never created, and for an ID that is no ID of a reissuance.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the store fails.
    pub async fn reissuance(&self, access: &Access, id: &str) -> Result<Option<ReissuanceItem>, Failure<Infallible>> {
        access
            .authorize_query(Some(id), "issuance.credential_reissuances.get")
            .await?;
        let Ok(id) = ReissuanceId::new(id) else {
            return Ok(None);
        };
        let state: Reissuance = self.inner.load(&subjects::reissuance(&id)).await?;
        Ok(queries::reissuance(&state))
    }

    /// `GET /v0/list-all-credential-reissuances`: every reissuance, in the order of their creation.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn list_reissuances(&self, access: &Access) -> Result<Vec<ReissuanceItem>, AuthorizationError> {
        access
            .authorize_query(None, "issuance.credential_reissuances.list")
            .await?;
        Ok(queries::list_reissuances(&self.inner.reissuances.view).await)
    }

    /// The index allocation, for every credential the instance signs on a new entry: takes a `VALID` index into use on
    /// a status list with room and answers with it. The list is the first one the `status-lists` read model shows with
    /// fewer than 70% of its entries in use; without one, a new list is created under an ID of the ID source. The
    /// index is drawn at random from those not in use in the state of the list, which the store loads. When another
    /// index was added to the list at the same time (a conflict, or the index drawn is in use), it draws again; when
    /// the list has no room any more, which the read model may not show yet, it takes another list; at most
    /// [`ALLOCATION_ATTEMPTS`] times.
    ///
    /// # Errors
    ///
    /// If the caller may not, the last attempt is refused or conflicts, or the store fails.
    pub async fn allocate_index(&self, access: &Access) -> Result<StatusListEntry, Failure<StatusListError>> {
        self.allocate_index_until(access, deadline()).await
    }

    /// [`Self::allocate_index`] within a use case: a list it creates is waited for in the read model until `deadline`,
    /// that of the use case.
    pub(crate) async fn allocate_index_until(
        &self,
        access: &Access,
        deadline: tokio::time::Instant,
    ) -> Result<StatusListEntry, Failure<StatusListError>> {
        let mut full: HashSet<String> = HashSet::new();
        let mut attempt = 1;
        loop {
            let status_list_id = self.status_list_with_room(access, &full, deadline).await?;
            let state: StatusListState = self.inner.load(&subjects::status_list(&status_list_id)).await?;
            let outcome = match state.unused_index(self.inner.services.randomness()) {
                None => Err(Failure::Refused(StatusListError::NoRoom)),
                Some(index) => {
                    access
                        .authorize_command(status_list_id.as_str(), AddIndex::OPERATION)
                        .await?;
                    self.inner
                        .execute(
                            &self.inner.deciders.add_index,
                            AddIndex {
                                id: status_list_id.clone(),
                                index,
                                status: StatusType::VALID,
                            },
                        )
                        .await
                        .map(|_| StatusListEntry {
                            status_list_id: status_list_id.clone(),
                            index,
                        })
                }
            };
            match outcome {
                Err(Failure::Refused(StatusListError::NoRoom)) if attempt < ALLOCATION_ATTEMPTS => {
                    full.insert(status_list_id.to_string());
                }
                Err(
                    Failure::Store(StoreFailure::Conflict) | Failure::Refused(StatusListError::IndexAlreadyUsed(_)),
                ) if attempt < ALLOCATION_ATTEMPTS => {}
                outcome => return outcome,
            }
            attempt += 1;
        }
    }

    /// The first list the read model shows with room, but those in `full`, or else a new list.
    async fn status_list_with_room(
        &self,
        access: &Access,
        full: &HashSet<String>,
        deadline: tokio::time::Instant,
    ) -> Result<StatusListId, Failure<StatusListError>> {
        let lists = queries::list_status_lists(&self.inner.status_lists.view).await;
        if let Some(list) = lists
            .iter()
            .find(|list| list.used_indices.len() < crate::status_list::LIMIT && !full.contains(&list.id))
        {
            if let Ok(id) = StatusListId::new(list.id.clone()) {
                return Ok(id);
            }
        }
        let id = StatusListId::new(self.inner.services.new_id().to_string())
            .map_err(|error| Failure::Store(StoreFailure::Unexpected(Box::new(error))))?;
        access
            .authorize_command(id.as_str(), CreateStatusList::OPERATION)
            .await?;
        let written = self
            .inner
            .execute(
                &self.inner.deciders.create_status_list,
                CreateStatusList { id: id.clone() },
            )
            .await?;
        // The next allocation chooses its list from the read model: it takes this one once the read model shows it.
        read_your_writes(
            &self.inner.status_lists.view,
            &self.inner.status_lists_run,
            &written,
            deadline,
            "status-lists",
        )
        .await;
        Ok(id)
    }

    /// `PATCH /v0/credentials/<id>`, after the credential's status changed: sets the status of the index `index` of the
    /// list `status_list_id`, the last path segment of the credential's status list URL. An ID that is no ID of a
    /// status list names none.
    ///
    /// # Errors
    ///
    /// If the caller may not, the list was never created ([`StatusListError::AggregateNotFound`]), the index is not in
    /// use or the status does not fit, or the store fails.
    pub async fn update_index(
        &self,
        access: &Access,
        status_list_id: &str,
        index: usize,
        status: StatusType,
    ) -> Result<(), Failure<StatusListError>> {
        access.authorize_command(status_list_id, UpdateIndex::OPERATION).await?;
        let Ok(id) = StatusListId::new(status_list_id) else {
            return Err(Failure::Refused(StatusListError::AggregateNotFound));
        };
        self.inner
            .execute(&self.inner.deciders.update_index, UpdateIndex { id, index, status })
            .await?;
        Ok(())
    }

    /// `GET /ietf-oauth-token-status-list/<status_list_id>`: the list as a Status List Token, signed now, with `sub` its
    /// URL and `iat` the time of the clock; `None` for a list never created, and for an ID that is no ID of a list.
    ///
    /// Public, so it reads one event however long the history of the list is: every event of a list carries all of it.
    /// The `status-lists` read model could lag, and show a revoked credential as valid.
    ///
    /// # Errors
    ///
    /// If the store fails, the URL cannot be built or the token cannot be signed.
    pub async fn status_list_token(&self, status_list_id: &str) -> Result<Option<String>, StatusListTokenError> {
        let Ok(id) = StatusListId::new(status_list_id) else {
            return Ok(None);
        };
        let Some(event) = self.last_event(&subjects::status_list(&id)).await? else {
            return Ok(None);
        };
        let state = architecturekit::step_stored(&StatusListState::default(), &event)
            .map_err(|error| load_failure(error.into()))?;
        signed_token(
            self.inner.status_list_signer.as_ref(),
            &id,
            state.list,
            self.inner.services.now(),
        )
        .await
        .map(Some)
    }

    /// Executes `command` on the server config, waits for the `server-configs` read model to show what it wrote, until
    /// `deadline`, that of the use case, and answers whether it wrote anything.
    async fn change_server_config(
        &self,
        access: &Access,
        command: ServerConfigCommand,
        deadline: tokio::time::Instant,
    ) -> Result<bool, Failure<ServerConfigError>> {
        access
            .authorize_command(crate::server_config::AGGREGATE_ID, command.operation_name())
            .await?;
        let written = self.inner.execute(&self.inner.deciders.server_config, command).await?;
        // The metadata routes read the `server-configs` read model, and the template routes answer once the reaction
        // to their events has changed the server config: they then show the change, as before.
        read_your_writes(
            &self.inner.server_configs.view,
            &self.inner.server_configs_run,
            &written,
            deadline,
            "server-configs",
        )
        .await;
        Ok(!written.is_empty())
    }

    /// The start: initializes the metadata of the server config from the configuration if they were not initialized,
    /// or else moves them to the configured public URL and sets the first display entry of the configuration; then
    /// sets the enabled DID methods, sorted, as binding methods and the enabled signing algorithms. It decides from the
    /// state of the server config, and each decider writes nothing for a command that changes nothing. When another
    /// instance changed the server config at the same time (a conflict), it loads the state again and prepares once
    /// more, at most [`PREPARE_ATTEMPTS`] times. Its commands wait for the read model with one deadline together.
    ///
    /// # Errors
    ///
    /// If the caller may not, a command is refused, the last attempt conflicts, or the store fails.
    pub async fn prepare_server_config(&self, access: &Access) -> Result<(), Failure<ServerConfigError>> {
        let deadline = deadline();
        let mut attempt = 1;
        loop {
            match self.prepare_server_config_once(access, deadline).await {
                Err(Failure::Store(StoreFailure::Conflict)) if attempt < PREPARE_ATTEMPTS => attempt += 1,
                prepared => return prepared,
            }
        }
    }

    async fn prepare_server_config_once(
        &self,
        access: &Access,
        deadline: tokio::time::Instant,
    ) -> Result<(), Failure<ServerConfigError>> {
        use agent_shared::config::{
            config, get_all_enabled_did_methods, get_all_enabled_signing_algorithms_supported,
            get_preferred_signing_algorithm,
        };
        use agent_shared::UrlAppendHelpers as _;
        use oid4vci::credential_issuer::authorization_server_metadata::AuthorizationServerMetadata;
        use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;

        let public_url = config().public_url.clone();
        let display = config().display.first().map(|display| vec![serde_json::json!(display)]);
        let mut cryptographic_binding_methods_supported: Vec<_> = get_all_enabled_did_methods()
            .into_iter()
            .map(|did_method| did_method.to_string())
            .collect();
        cryptographic_binding_methods_supported.sort();
        let signing_algorithms_supported = get_all_enabled_signing_algorithms_supported();

        let state: ServerConfig = self.inner.load(&subjects::server_config()).await?;
        if state.initialized {
            self.change_server_config(
                access,
                ServerConfigCommand::UpdateIssuerUrl {
                    url: public_url.clone(),
                },
                deadline,
            )
            .await?;
            self.change_server_config(access, ServerConfigCommand::UpdateIssuerDisplay { display }, deadline)
                .await?;
        } else {
            // If `enable_interactive_authorization_flow` is enabled, then the `require_pushed_authorization_requests`
            // field will be set to `None`, and the `interactive_authorization_endpoint` and
            // `require_interactive_authorization_request` fields will be set to the corresponding values. If
            // `enable_interactive_authorization_flow` is disabled, then the `require_pushed_authorization_requests`
            // field will be set to `Some(true)`, and the `interactive_authorization_endpoint` and
            // `require_interactive_authorization_request` fields will be set to `None`.
            // Keep in mind: the pre-authorized code flow is still supported, independent of what is enabled/required here.
            let (
                require_pushed_authorization_requests,
                interactive_authorization_endpoint,
                require_interactive_authorization_request,
            ) = if config().enable_interactive_authorization_flow {
                (None, Some(public_url.append_path_segment("auth/par")), Some(true))
            } else {
                (Some(true), None, None)
            };
            let initialized = ServerMetadataInitialized {
                // TODO: Move this to `agent_authorization`.
                authorization_server_metadata: Box::new(AuthorizationServerMetadata {
                    issuer: public_url.clone(),
                    authorization_endpoint: Some(public_url.append_path_segment("auth/authorize")),
                    token_endpoint: Some(public_url.append_path_segment("auth/token")),
                    pushed_authorization_request_endpoint: Some(public_url.append_path_segment("auth/par")),
                    require_pushed_authorization_requests,
                    interactive_authorization_endpoint,
                    require_interactive_authorization_request,
                    ..Default::default()
                }),
                credential_issuer_metadata: Box::new(CredentialIssuerMetadata {
                    credential_issuer: public_url.clone().into(),
                    credential_endpoint: public_url.append_path_segment("openid4vci/credential"),
                    nonce_endpoint: Some(public_url.append_path_segment("openid4vci/nonce")),
                    display,
                    ..Default::default()
                }),
                cryptographic_binding_methods_supported: cryptographic_binding_methods_supported.clone(),
                signing_algorithms_supported: signing_algorithms_supported.clone(),
            };
            self.change_server_config(
                access,
                ServerConfigCommand::InitializeServerMetadata(Box::new(initialized)),
                deadline,
            )
            .await?;
        }
        self.change_server_config(
            access,
            ServerConfigCommand::UpdateCryptographicBindingMethods {
                cryptographic_binding_methods_supported,
            },
            deadline,
        )
        .await?;
        self.change_server_config(
            access,
            ServerConfigCommand::UpdateSigningAlgorithms {
                signing_algorithms_supported,
                preferred_signing_algorithm: get_preferred_signing_algorithm(),
            },
            deadline,
        )
        .await?;
        Ok(())
    }

    /// The reaction to template events: adds or replaces the configuration of a template, with the public URL and the
    /// preferred signing algorithm of the configuration, and answers whether anything was written.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn update_credential_configuration(
        &self,
        access: &Access,
        credential_configuration: agent_shared::config::CredentialConfiguration,
        provisioned: bool,
    ) -> Result<bool, Failure<ServerConfigError>> {
        let public_url = agent_shared::config::config().public_url.clone();
        self.change_server_config(
            access,
            ServerConfigCommand::UpdateCredentialConfiguration {
                credential_configuration: Box::new(credential_configuration),
                provisioned,
                public_url,
                preferred_signing_algorithm: agent_shared::config::get_preferred_signing_algorithm(),
            },
            deadline(),
        )
        .await
    }

    /// The reaction to template events: removes the configuration of a template, and answers whether anything was
    /// written.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn remove_credential_configuration(
        &self,
        access: &Access,
        credential_configuration_id: &str,
        provisioned: bool,
    ) -> Result<bool, Failure<ServerConfigError>> {
        self.change_server_config(
            access,
            ServerConfigCommand::RemoveCredentialConfiguration {
                credential_configuration_id: credential_configuration_id.to_string(),
                provisioned,
            },
            deadline(),
        )
        .await
    }

    /// The server config, from the state of its subject, for the decisions of other use cases.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn server_config(&self) -> Result<ServerConfig, StoreFailure> {
        self.inner.load(&subjects::server_config()).await
    }

    /// The server config as the `server-configs` read model shows it, for the public metadata routes, which are
    /// frequent; the default before its first event.
    async fn server_config_of_read_model(&self) -> ServerConfig {
        use architecturekit::KeyedView as _;

        let Ok(server_config) = self.inner.server_configs.view.get(subjects::SERVER_CONFIG_ID).await;
        server_config.unwrap_or_default()
    }

    /// `GET /.well-known/openid-credential-issuer`: the credential issuer metadata with every `display` entry of the
    /// configuration, from the `server-configs` read model; `None` before the server config has an event.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn credential_issuer_metadata(
        &self,
    ) -> Result<Option<oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata>, StoreFailure>
    {
        // TODO: remove this once the Identity Bounded Context is the single source of truth for display data.
        // This is a temporary workaround to ensure the credential issuer metadata has the correct display information.
        let display = agent_shared::config::config()
            .display
            .iter()
            .map(|display| serde_json::json!(display))
            .collect();
        Ok(queries::credential_issuer_metadata(
            &self.server_config_of_read_model().await,
            display,
        ))
    }

    /// `GET /.well-known/oauth-authorization-server`, from the `server-configs` read model; `None` before the server
    /// config has an event.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn authorization_server_metadata(
        &self,
    ) -> Result<
        Option<oid4vci::credential_issuer::authorization_server_metadata::AuthorizationServerMetadata>,
        StoreFailure,
    > {
        Ok(queries::authorization_server_metadata(
            &self.server_config_of_read_model().await,
        ))
    }

    /// `GET /vct/<credential_configuration_id>/<version>`: the SD-JWT VC type metadata of a configuration, from the
    /// `server-configs` read model.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn type_metadata(
        &self,
        encoded_credential_configuration_id: &str,
        version: &str,
    ) -> Result<Option<identity_kit::sd_jwt_vc::TypeMetadata>, StoreFailure> {
        Ok(queries::type_metadata(
            &self.server_config_of_read_model().await,
            encoded_credential_configuration_id,
            version,
            agent_shared::config::config().public_url.as_str(),
        ))
    }

    /// `GET /v0/credentials/<credential_id>`: the credential, from the state of its subject; `None` for one never
    /// created, and for an ID that is no ID of a credential.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the store fails.
    pub async fn credential(
        &self,
        access: &Access,
        credential_id: &str,
    ) -> Result<Option<Credential>, Failure<Infallible>> {
        access
            .authorize_query(Some(credential_id), "issuance.credentials.get")
            .await?;
        let Ok(id) = CredentialId::new(credential_id) else {
            return Ok(None);
        };
        let state: Credential = self.inner.load(&subjects::credential(&id)).await?;
        Ok(queries::credential(&state))
    }

    /// `GET /v0/credentials`: every credential, newest first, from the `credentials` read model.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn list_credentials(&self, access: &Access) -> Result<Vec<Credential>, AuthorizationError> {
        access.authorize_query(None, "issuance.credentials.list").await?;
        Ok(queries::list_credentials(&self.inner.credentials.view).await)
    }

    /// `GET /v0/offers/<offer_id>`: the offer, from the state of its subject; `None` for one never created.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the store fails.
    pub async fn offer(&self, access: &Access, offer_id: &str) -> Result<Option<Offer>, Failure<Infallible>> {
        access.authorize_query(Some(offer_id), "issuance.offers.get").await?;
        let state: Offer = self.inner.load(&subjects::offer(offer_id)).await?;
        Ok(queries::offer(&state))
    }

    /// `GET /v0/offers`: every offer, newest first, from the `offers` read model.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn list_offers(&self, access: &Access) -> Result<Vec<Offer>, AuthorizationError> {
        access.authorize_query(None, "issuance.offers.list").await?;
        Ok(queries::list_offers(&self.inner.offers.view).await)
    }

    /// `GET /openid4vci/credential-offer/<offer_id>`: the offer by value; `None` for an offer never created and for a
    /// public offer that is offline or deleted.
    ///
    /// Public, and an offer has an event per issuance, so the offer is read from the `offers` read model, and from its
    /// events only while the read model does not show it. Whether a public offer is online is read from its events.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn credential_offer(
        &self,
        offer_id: &str,
    ) -> Result<Option<oid4vci::credential_offer::CredentialOfferParameters>, StoreFailure> {
        use architecturekit::KeyedView as _;

        let public_offer: PublicOffer = self.inner.load(&subjects::public_offer(offer_id)).await?;
        let Ok(shown) = self.inner.offers.view.get(offer_id).await;
        let offer: Offer = match shown {
            Some(offer) => offer,
            None => self.inner.load(&subjects::offer(offer_id)).await?,
        };
        Ok(queries::credential_offer(&offer, &public_offer))
    }

    /// The token endpoint of the authorization context: the ID and transaction code of the offer whose pre-authorized
    /// code is `pre_authorized_code`, from the `offers` read model.
    pub async fn offer_of_pre_authorized_code(&self, pre_authorized_code: &str) -> Option<(String, Option<String>)> {
        queries::offer_of_pre_authorized_code(&self.inner.offers.view, pre_authorized_code)
            .await
            .map(|offer| (offer.offer_id, offer.tx_code))
    }
}
