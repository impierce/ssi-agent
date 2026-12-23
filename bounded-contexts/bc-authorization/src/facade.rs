//! The application facade of the authorization context: executes its commands through an `ArchitectureKit`
//! [`Store`], keeps the read models up to date with projections, and offers one method per use case of the routes under
//! `/auth` and of the start of the application.
//!
//! - **Order:** a use case reads what it decides on, gathers what it needs from outside (the time, the `OpenID4VP`
//!   request of the verification context, the offers of the issuance context, the signed access token), then executes
//!   one command. The verification of an `OpenID4VP` response is the one call inside a decision.
//! - **Answers:** a command answers from what it wrote, never from a read model.
//! - **Reads of state:** what a use case decides on before its command, a request or a code, is read from the events of
//!   its subject, which do not lag as a read model may. The clients, registered at start, and the consent page are read
//!   from the read models.
//! - **Read your writes:** a command then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in time is logged,
//!   and the command answers as carried out, which it was.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.

use crate::access::Access;
use crate::client::{register_client, Client, ClientDecider, RegisterClient};
use crate::code::{create_code, redeem_code, Code, CodeCreated, CodeDecider, CodeEvent, CreateCode, RedeemCode};
use crate::error::{AccessTokenError, AuthorizationCodeError, ClientError, OAuth2AuthorizationRequestError};
use crate::failures::{
    ConsentError, ConsentQueryError, InteractiveAuthorizationError, OAuth2AuthorizationError, PushedAuthorizationError,
    RegistrationError, TokenIssuanceError,
};
use crate::ports::{Offers, OpenId4VpPresentationService, TokenSigner};
use crate::projections::{self, ClientItem};
use crate::queries;
use crate::request::{
    ask_for_openid4vp_request, create_request, grant_consent, reject_consent, submit_openid4vp_response, CreateRequest,
    GrantConsent, OpenId4VpRequest, RejectConsent, Request, RequestCreated, RequestDecider, RequestEvent,
    RequestExpired, SubmitOpenId4VpResponse,
};
use crate::subjects::Aggregate;
use crate::token::{issue_token, IssueToken, TokenDecider, TokenEvent, TokenIssued};
use crate::values::{
    AccessTokenClaims, ClientRegistration, Clock, ConsentPageViewModel, ConsentStatus, INTERACTION_TYPE_OPENID4VP,
    UNIME_CLIENT_ID,
};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError, LoadError, Permanent,
    ProjectionOptions, ProjectionRun, ReadError, ReadOptions, Reconnect, RegisterSchemasError, Revisioned, State,
    Store, Subject, Subjects,
};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::TryStreamExt as _;
use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
use oid4vci::authorization_request::AuthorizationRequest;
use oid4vci::token_request::TokenRequest;
use oid4vci::token_response::TokenResponse;
use oid4vci::wallet::{AuthorizationRequestByReference, PushedAuthorizationResponse};
use oid4vci::{
    InteractionType, InteractiveAuthorizationRequest, InteractiveAuthorizationResponse, InteractiveAuthorizationStatus,
};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::{debug, warn};
use url::Url;

/// The client of the database the authorization context runs on.
pub use architecturekit::eventsourcingdb::Client as DatabaseClient;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// How long a pushed or interactive authorization request is valid, in seconds.
// TODO: Make this configurable?
pub const REQUEST_EXPIRES_IN: i64 = 3600; // 1 hour
/// How long an authorization code is valid, in seconds.
// TODO: make this configurable?
pub const CODE_EXPIRES_IN: i64 = 600; // 10 minutes
/// How long an access token is valid, in seconds.
pub const ACCESS_TOKEN_EXPIRES_IN: u64 = 3600; // 1 hour

const PLACEHOLDER_CLIENT_ID: &str = "client_id";

/// The schemas of every event type of the authorization context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [
        crate::client::ClientEvent::schemas(),
        RequestEvent::schemas(),
        CodeEvent::schemas(),
        TokenEvent::schemas(),
    ]
    .concat()
}

/// Why the authorization context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the authorization event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the authorization context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// The query of the consent page, which `GET /auth/authorize` redirects a pending request to.
#[derive(Deserialize, Serialize)]
pub struct GetConsentQuery {
    pub request_uri: String,
}

/// Where `GET /auth/authorize` sends the user agent.
#[derive(Debug, PartialEq)]
pub enum AuthorizationRedirect {
    /// To the consent page, for a pending request.
    ToConsent(String),
    /// To the client's redirect URI, with a code, `error=access_denied` or `error=server_error`.
    ToClient(Url),
}

/// What the context runs with besides its database.
pub struct Settings {
    /// Creates and verifies the `OpenID4VP` requests of interactive authorization requests.
    pub presentations: Arc<dyn OpenId4VpPresentationService>,
    /// The offers of the issuance context.
    pub offers: Arc<dyn Offers>,
    /// Signs access tokens.
    pub signer: Arc<dyn TokenSigner>,
    /// The time now.
    pub clock: Clock,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Authorization projection reconnects"
    );
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does not show it in
/// time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_for(view, written).await {
        warn!(read_model, error = %error, "Authorization read model behind a command");
    }
}

/// The failure of the store a failed read is. A read writes nothing, so none is of unknown outcome.
fn read_failure(error: ReadError) -> StoreFailure {
    match error {
        ReadError::Transient(error) => StoreFailure::Unavailable(error),
        ReadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        ReadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
        ReadError::EmptyRange(range) => StoreFailure::Unexpected(Box::new(range)),
    }
}

/// The failure of the store a failed load is. A load writes nothing, so none is of unknown outcome.
fn load_failure(error: LoadError) -> StoreFailure {
    match error {
        LoadError::Transient(error) => StoreFailure::Unavailable(error),
        LoadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        LoadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
    }
}

/// The failure of a command, a refusal of its decider or a failure of the store.
pub(crate) enum Failed<D> {
    Refused(D),
    Store(StoreFailure),
}

impl<D: std::error::Error + 'static> From<ExecuteError<D>> for Failed<D> {
    fn from(error: ExecuteError<D>) -> Self {
        match classify(error) {
            Ok(refusal) => Self::Refused(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

/// The event of type `E` among `written`, or the failure of the store that its absence or form is.
fn the_written<E: architecturekit::Event>(written: &[StoredEvent]) -> Result<E, StoreFailure> {
    written_event::<E>(written)
        .map_err(|error| StoreFailure::Unexpected(Box::new(error)))?
        .map(|envelope| envelope.data)
        .ok_or_else(|| StoreFailure::OutcomeUnknown(format!("no event `{}` was written", E::EVENT_TYPE)))
}

pub(crate) struct Deciders {
    register_client: ClientDecider<RegisterClient>,
    create_request: RequestDecider<CreateRequest>,
    grant_consent: RequestDecider<GrantConsent>,
    reject_consent: RequestDecider<RejectConsent>,
    submit_openid4vp_response: RequestDecider<SubmitOpenId4VpResponse>,
    create_code: CodeDecider<CreateCode>,
    redeem_code: CodeDecider<RedeemCode>,
    issue_token: TokenDecider<IssueToken>,
}

/// What the use cases share.
pub(crate) struct Inner {
    store: Store,
    deciders: Deciders,
    clients: Arc<projections::Clients>,
    presentations: Arc<dyn OpenId4VpPresentationService>,
    offers: Arc<dyn Offers>,
    signer: Arc<dyn TokenSigner>,
    clock: Clock,
}

impl Inner {
    async fn execute<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, Failed<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        eventsourcingdb::execute(&self.store, decider, command)
            .await
            .map_err(Failed::from)
    }

    /// The state of `subject` as its events say, read by the store.
    pub(crate) async fn load<S: State>(&self, subject: &Subject) -> Result<S, StoreFailure> {
        self.store.load(subject).await.map_err(load_failure)
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    async fn client(&self, client_id: &str) -> Option<ClientItem> {
        let Ok(client) = queries::client(&self.clients.view, client_id).await;
        client
    }

    /// Checks `request` against the registration of its client, for `unime` only.
    async fn check_against_registration(&self, request: &AuthorizationRequest) -> Result<(), RegistrationCheck> {
        // TODO: Currently there is no way of validating these parameters for unknown Clients (Clients that are not
        // registered in the Authorization Server). Therefore, as of now we can only validate the request for known
        // Clients. See: https://github.com/openid/OpenID4VCI/issues/94
        if request.client_id != UNIME_CLIENT_ID {
            return Ok(());
        }
        let client = self
            .client(&request.client_id)
            .await
            .ok_or(RegistrationCheck::InvalidClientId)?;
        request
            .redirect_uri
            .as_ref()
            .filter(|redirect_uri| client.redirect_uris.contains(redirect_uri))
            .ok_or(RegistrationCheck::InvalidRedirectUri)?;
        if !client.response_types.contains(&request.response_type) {
            return Err(RegistrationCheck::InvalidResponseType);
        }
        // todo: add scope validation
        if client.require_pkce {
            if let Some(code_challenge_method) = request.code_challenge_method.as_ref() {
                if !client.code_challenge_methods_supported.contains(code_challenge_method) {
                    return Err(RegistrationCheck::InvalidCodeChallengeMethod);
                }
                if request.code_challenge.is_none() {
                    return Err(RegistrationCheck::MissingCodeChallenge);
                }
            } else {
                return Err(RegistrationCheck::MissingCodeChallenge);
            }
        }
        Ok(())
    }

    /// Records `request` under a new ID, expiring an hour from now; an interactive one with the `OpenID4VP` request the
    /// presentation service creates for it under a new `state` of its own, a UUID, asked before the decision. A
    /// conflict of the service's write is a conflict of the store, and nothing is written.
    async fn create_request(
        &self,
        request: AuthorizationRequest,
        interaction_type: Option<InteractionType>,
    ) -> Result<RequestCreated, Failed<OAuth2AuthorizationRequestError>> {
        let id = uuid::Uuid::new_v4().urn().to_string();
        let expires_at = self.now() + REQUEST_EXPIRES_IN;
        let presentation_request_state = matches!(interaction_type, Some(InteractionType::OpenId4VpPresentation))
            .then(|| uuid::Uuid::new_v4().to_string());
        let openid4vp_request = ask_for_openid4vp_request(
            self.presentations.as_ref(),
            interaction_type.as_ref(),
            presentation_request_state.as_deref(),
        )
        .await;
        if openid4vp_request == OpenId4VpRequest::Conflict {
            return Err(Failed::Store(StoreFailure::Conflict));
        }
        let written = self
            .execute(
                &self.deciders.create_request,
                CreateRequest {
                    id,
                    pushed_authorization_request: request,
                    expires_at,
                    interaction_type,
                    openid4vp_request,
                },
            )
            .await?;
        the_written::<RequestCreated>(&written).map_err(Failed::Store)
    }

    /// Creates a new code for what `request` was made with, with the redirect URI `redirect_uri`, and answers with the
    /// code.
    async fn create_code(
        &self,
        request: &RequestCreated,
        redirect_uri: Option<Url>,
    ) -> Result<String, Failed<AuthorizationCodeError>> {
        let written = self
            .execute(
                &self.deciders.create_code,
                CreateCode {
                    authorization_code_id: uuid::Uuid::new_v4().to_string(),
                    client_id: request.client_id.clone(),
                    redirect_uri,
                    code_challenge: request.code_challenge.clone(),
                    code_challenge_method: request.code_challenge_method.clone(),
                    issuer_state: request.issuer_state.clone(),
                    expires_in: CODE_EXPIRES_IN,
                    now: self.now(),
                },
            )
            .await?;
        Ok(the_written::<CodeCreated>(&written)
            .map_err(Failed::Store)?
            .authorization_code_id)
    }

    /// The redirect URI of `request`, if its client is registered and lists it. Pushed authorization requests of
    /// unregistered clients are accepted, so the redirect URI is checked again before anything is sent to it.
    async fn registered_redirect_uri(&self, request: &RequestCreated) -> Result<Url, OAuth2AuthorizationError> {
        let redirect_uri = request
            .redirect_uri
            .clone()
            .ok_or(OAuth2AuthorizationError::MissingRedirectUriError)?;
        let client = self
            .client(&request.client_id)
            .await
            .ok_or(OAuth2AuthorizationError::UnauthorizedClient)?;
        if !client.redirect_uris.contains(&redirect_uri) {
            return Err(OAuth2AuthorizationError::UnauthorizedClient);
        }
        Ok(redirect_uri)
    }
}

/// Why a request was refused against the registration of its client.
enum RegistrationCheck {
    InvalidClientId,
    InvalidRedirectUri,
    InvalidResponseType,
    MissingCodeChallenge,
    InvalidCodeChallengeMethod,
}

impl From<RegistrationCheck> for PushedAuthorizationError {
    fn from(check: RegistrationCheck) -> Self {
        match check {
            RegistrationCheck::InvalidClientId => Self::InvalidClientIdError,
            RegistrationCheck::InvalidRedirectUri => Self::InvalidRedirectUriError,
            RegistrationCheck::InvalidResponseType => Self::InvalidResponseTypeError,
            RegistrationCheck::MissingCodeChallenge => Self::MissingCodeChallengeError,
            RegistrationCheck::InvalidCodeChallengeMethod => Self::InvalidCodeChallengeMethodError,
        }
    }
}

impl From<RegistrationCheck> for InteractiveAuthorizationError {
    fn from(check: RegistrationCheck) -> Self {
        match check {
            RegistrationCheck::InvalidClientId => Self::InvalidClientIdError,
            RegistrationCheck::InvalidRedirectUri => Self::InvalidRedirectUriError,
            RegistrationCheck::InvalidResponseType => Self::InvalidResponseTypeError,
            RegistrationCheck::MissingCodeChallenge => Self::MissingCodeChallengeError,
            RegistrationCheck::InvalidCodeChallengeMethod => Self::InvalidCodeChallengeMethodError,
        }
    }
}

/// Appends the authorization response parameter and, if the request carried one, `state` to the redirect URI, keeping
/// its query (RFC 6749, sections 3.1.2 and 4.1.2).
fn redirect_to_client(mut redirect_uri: Url, (key, value): (&str, &str), state: &str) -> Url {
    {
        let mut query = redirect_uri.query_pairs_mut();
        query.append_pair(key, value);
        if !state.is_empty() {
            query.append_pair("state", state);
        }
    }
    redirect_uri
}

/// The authorization context, running.
pub struct Authorization {
    pub(crate) inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Authorization {
    /// Starts the authorization context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict
    /// retries, as the stores of the other contexts.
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
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let clients = Arc::new(projections::Clients::default());
        let runs: Vec<ProjectionRun> = vec![store.start_projection(
            Subjects::tree(Aggregate::Client.root()),
            Arc::clone(&clients),
            token.clone(),
            ProjectionOptions::named("authorization-clients"),
        )];
        let Settings {
            presentations,
            offers,
            signer,
            clock,
        } = settings;
        let authorization = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders {
                    register_client: register_client(size.clone()),
                    create_request: create_request(size.clone()),
                    grant_consent: grant_consent(size.clone(), Arc::clone(&clock)),
                    reject_consent: reject_consent(size.clone(), Arc::clone(&clock)),
                    submit_openid4vp_response: submit_openid4vp_response(
                        size.clone(),
                        Arc::clone(&presentations),
                        Arc::clone(&clock),
                    ),
                    create_code: create_code(size.clone()),
                    redeem_code: redeem_code(size.clone(), Arc::clone(&clock)),
                    issue_token: issue_token(size),
                },
                clients,
                presentations,
                offers,
                signer,
                clock,
            }),
            token,
            supervision: Supervision::start("authorization", runs),
        };
        wait_caught_up(&authorization.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(authorization)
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

    /// At start: registers `registration` unless its client is registered, as by an earlier start or another instance.
    /// Answers whether it registered it. The question to the checker is asked only when the client is to be
    /// registered.
    ///
    /// # Errors
    ///
    /// If the caller may not register it, the command is refused, or the store fails.
    pub async fn register_client_unless_registered(
        &self,
        access: &Access,
        registration: ClientRegistration,
    ) -> Result<bool, RegistrationError> {
        let client_id = registration.client_id.clone();
        let subject = crate::client::subject(&client_id);
        let client: Client = self.inner.load(&subject).await.map_err(RegistrationError::Store)?;
        if client.registration.is_some() {
            debug!(client_id, "Client already registered");
            self.wait_for_registration(&subject).await?;
            return Ok(false);
        }
        access
            .authorize_command(&client_id, RegisterClient::OPERATION)
            .await
            .map_err(RegistrationError::Authorization)?;
        match self
            .inner
            .execute(&self.inner.deciders.register_client, RegisterClient { registration })
            .await
        {
            Ok(written) => {
                read_your_writes(&self.inner.clients.view, &written, "clients").await;
                Ok(true)
            }
            // Registered by another instance meanwhile.
            Err(Failed::Refused(ClientError::AlreadyRegistered) | Failed::Store(StoreFailure::Conflict)) => {
                debug!(client_id, "Client already registered");
                self.wait_for_registration(&subject).await?;
                Ok(false)
            }
            Err(Failed::Refused(refusal)) => Err(RegistrationError::Client(refusal)),
            Err(Failed::Store(failure)) => Err(RegistrationError::Store(failure)),
        }
    }

    /// Waits until the `clients` read model shows the events of the client `subject`, written by another start, so that
    /// the routes find the client once the start has registered it. It reads the events themselves, which a load of
    /// the state does not give.
    async fn wait_for_registration(&self, subject: &Subject) -> Result<(), RegistrationError> {
        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions::default();
        let events = self
            .inner
            .store
            .read(&subjects, &options)
            .await
            .map_err(|error| RegistrationError::Store(read_failure(error)))?;
        let written: Vec<StoredEvent> = events
            .try_collect()
            .await
            .map_err(|error| RegistrationError::Store(read_failure(error)))?;
        read_your_writes(&self.inner.clients.view, &written, "clients").await;
        Ok(())
    }

    /// `POST /auth/par` with a pushed authorization request: records it under a new ID, its `request_uri`, valid for an
    /// hour. Only a request of `unime` is checked against the registration of its client.
    ///
    /// # Errors
    ///
    /// If the request is refused against the registration of `unime`, is too large to be kept, or the store fails.
    pub async fn push_authorization_request(
        &self,
        request: AuthorizationRequest,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        self.inner.check_against_registration(&request).await?;
        let created = self
            .inner
            .create_request(request, None)
            .await
            .map_err(|failure| match failure {
                Failed::Refused(OAuth2AuthorizationRequestError::TooLarge) => PushedAuthorizationError::TooLarge,
                Failed::Refused(refusal) => PushedAuthorizationError::Internal(refusal.to_string()),
                Failed::Store(failure) => PushedAuthorizationError::Store(failure),
            })?;
        Ok(PushedAuthorizationResponse {
            request_uri: created.oauth2_authorization_request_id,
            expires_in: REQUEST_EXPIRES_IN,
        })
    }

    /// `POST /auth/par` with an interactive authorization request: records it under a new ID, its `auth_session`, with
    /// the `OpenID4VP` request the verification context creates for it, and answers with that request.
    ///
    /// # Errors
    ///
    /// If the interaction type is not `OpenID4VP`, the request is refused against the registration of `unime`, the
    /// `OpenID4VP` request cannot be created, the request is too large to be kept, or the store fails.
    pub async fn interactive_authorization_request(
        &self,
        interactive_authorization_request: InteractiveAuthorizationRequest,
    ) -> Result<InteractiveAuthorizationResponse, InteractiveAuthorizationError> {
        let InteractiveAuthorizationRequest {
            authorization_request,
            interaction_types_supported,
        } = interactive_authorization_request;
        if interaction_types_supported != INTERACTION_TYPE_OPENID4VP {
            return Err(InteractiveAuthorizationError::UnsupportedInteractionTypesError(
                interaction_types_supported,
            ));
        }
        self.inner.check_against_registration(&authorization_request).await?;
        let created = self
            .inner
            .create_request(authorization_request, Some(InteractionType::OpenId4VpPresentation))
            .await
            .map_err(|failure| match failure {
                Failed::Refused(OAuth2AuthorizationRequestError::TooLarge) => InteractiveAuthorizationError::TooLarge,
                Failed::Refused(refusal) => InteractiveAuthorizationError::Internal(refusal.to_string()),
                Failed::Store(StoreFailure::Conflict) => InteractiveAuthorizationError::Conflict,
                Failed::Store(failure) => InteractiveAuthorizationError::Store(failure),
            })?;
        let openid4vp_request = created.openid4vp_request.ok_or_else(|| {
            InteractiveAuthorizationError::Internal(
                "Failed to retrieve OpenID4VP request from OAuth2 authorization request".to_string(),
            )
        })?;
        Ok(InteractiveAuthorizationResponse {
            status: InteractiveAuthorizationStatus::RequireInteraction,
            code: None,
            interaction_type: Some(InteractionType::OpenId4VpPresentation),
            auth_session: Some(created.oauth2_authorization_request_id),
            openid4vp_request: Some(openid4vp_request),
            request_uri: None,
            expires_in: None,
        })
    }

    /// `POST /auth/par` with the follow-up of an interactive authorization request: takes the `OpenID4VP` response for
    /// the request `auth_session` and, if the verification context verifies it before the request expires, answers
    /// with a new authorization code. The code verifier of the follow-up is not looked at.
    ///
    /// # Errors
    ///
    /// If the response is missing, the request does not exist, the command is refused, the request has expired, or the
    /// store fails.
    pub async fn interactive_authorization_follow_up(
        &self,
        auth_session: String,
        openid4vp_response: Option<serde_json::Value>,
        // TODO: support PKCE?
        _code_verifier: Option<String>,
    ) -> Result<InteractiveAuthorizationResponse, InteractiveAuthorizationError> {
        let openid4vp_response =
            openid4vp_response.ok_or(InteractiveAuthorizationError::MissingOpenId4VPResponseError)?;
        let request: Request = self
            .inner
            .load(&crate::request::subject(&auth_session))
            .await
            .map_err(InteractiveAuthorizationError::Store)?;
        // Without this check, the command would be refused for an unknown `auth_session` as an invalid response.
        let Some(record) = request.record else {
            return Err(InteractiveAuthorizationError::RequestNotFound);
        };
        let written = self
            .inner
            .execute(
                &self.inner.deciders.submit_openid4vp_response,
                SubmitOpenId4VpResponse {
                    id: auth_session,
                    openid4vp_response,
                },
            )
            .await
            .map_err(|failure| match failure {
                Failed::Refused(refusal) => {
                    InteractiveAuthorizationError::InvalidOpenId4VPResponseError(refusal.to_string())
                }
                Failed::Store(failure) => InteractiveAuthorizationError::Store(failure),
            })?;
        let expired = written_event::<RequestExpired>(&written)
            .map_err(|error| InteractiveAuthorizationError::Store(StoreFailure::Unexpected(Box::new(error))))?
            .is_some();
        if expired || self.inner.now() > record.expires_at {
            return Err(InteractiveAuthorizationError::ExpiredAuthorizationRequestError);
        }
        let redirect_uri = record.redirect_uri.clone();
        let code = self
            .inner
            .create_code(&record, redirect_uri)
            .await
            .map_err(|failure| match failure {
                Failed::Refused(refusal) => InteractiveAuthorizationError::Internal(refusal.to_string()),
                Failed::Store(failure) => InteractiveAuthorizationError::Store(failure),
            })?;
        Ok(InteractiveAuthorizationResponse {
            status: InteractiveAuthorizationStatus::Ok,
            code: Some(code),
            interaction_type: None,
            auth_session: None,
            openid4vp_request: None,
            request_uri: None,
            expires_in: Some(CODE_EXPIRES_IN),
        })
    }

    /// `GET /auth/authorize`: where the user agent goes next for the pushed request `request_uri` of `client_id`: to the
    /// consent page while consent is pending, to the client with a new code once it is granted, or with
    /// `error=access_denied` once it is denied. Each call for a granted request creates a new code; a code that cannot
    /// be created sends the user agent to the client with `error=server_error`.
    ///
    /// # Errors
    ///
    /// If the request does not exist, has expired, is of another client, has no redirect URI, its client or redirect
    /// URI is not registered, or the store fails.
    pub async fn authorize(
        &self,
        AuthorizationRequestByReference { client_id, request_uri }: AuthorizationRequestByReference,
    ) -> Result<AuthorizationRedirect, OAuth2AuthorizationError> {
        let request: Request = self
            .inner
            .load(&crate::request::subject(&request_uri))
            .await
            .map_err(OAuth2AuthorizationError::Store)?;
        let Some(record) = request.record else {
            return Err(OAuth2AuthorizationError::RequestNotFound);
        };
        if self.inner.now() > record.expires_at {
            return Err(OAuth2AuthorizationError::ExpiredAuthorizationRequestError);
        }
        if client_id != record.client_id {
            return Err(OAuth2AuthorizationError::InvalidClientIdError);
        }
        match request.consent_status {
            ConsentStatus::Pending => {
                let encoded = to_form_urlencoded_string(&GetConsentQuery { request_uri })
                    .map_err(|error| OAuth2AuthorizationError::Internal(error.to_string()))?;
                Ok(AuthorizationRedirect::ToConsent(format!("/auth/consent?{encoded}")))
            }
            ConsentStatus::Expired => Err(OAuth2AuthorizationError::ExpiredAuthorizationRequestError),
            ConsentStatus::Granted => {
                let redirect_uri = self.inner.registered_redirect_uri(&record).await?;
                if let Ok(code) = self.inner.create_code(&record, Some(redirect_uri.clone())).await {
                    return Ok(AuthorizationRedirect::ToClient(redirect_to_client(
                        redirect_uri,
                        ("code", &code),
                        &record.state,
                    )));
                }
                // The redirect URI is validated, so the failure is reported to the client (RFC 6749, section
                // 4.1.2.1). `eventsourcingdb::execute` has logged the refusal or the failure.
                debug!("Authorization code not created; redirecting to the client with `server_error`");
                Ok(AuthorizationRedirect::ToClient(redirect_to_client(
                    redirect_uri,
                    ("error", "server_error"),
                    &record.state,
                )))
            }
            ConsentStatus::Rejected => {
                let redirect_uri = self.inner.registered_redirect_uri(&record).await?;
                Ok(AuthorizationRedirect::ToClient(redirect_to_client(
                    redirect_uri,
                    ("error", "access_denied"),
                    &record.state,
                )))
            }
        }
    }

    /// `get-consent-page`, `GET /auth/consent`: what the consent page shows of the request `request_uri`, whatever its
    /// consent status, from the events of the request and the read model of clients. A request whose expiry has passed is
    /// refused as unknown.
    ///
    /// # Errors
    ///
    /// If there is no such request, its expiry has passed, its client is not registered, or the store fails.
    pub async fn consent_page(&self, request_uri: &str) -> Result<ConsentPageViewModel, ConsentQueryError> {
        let request: Request = self
            .inner
            .load(&crate::request::subject(request_uri))
            .await
            .map_err(|error| ConsentQueryError::Internal(error_chain(&error)))?;
        let record = request
            .record
            .filter(|record| self.inner.now() <= record.expires_at)
            .ok_or(ConsentQueryError::RequestNotFound)?;
        let client = self
            .inner
            .client(&record.client_id)
            .await
            .ok_or(ConsentQueryError::ClientNotFound)?;
        Ok(queries::consent_page_view(
            client,
            record.authorization_details,
            request_uri,
        ))
    }

    /// `POST /auth/consent`: records the end-user's decision on the request `request_uri` of `client_id`, and answers
    /// with where the user agent goes next, `/auth/authorize` with the client ID and the request URI. A request whose
    /// expiry has passed records that it expired, and is answered the same way.
    ///
    /// # Errors
    ///
    /// If the request does not exist, is of another client, its client is not registered, its consent is decided, or
    /// the store fails.
    pub async fn decide_consent(
        &self,
        client_id: String,
        request_uri: String,
        consent_given: bool,
    ) -> Result<String, ConsentError> {
        let request: Request = self
            .inner
            .load(&crate::request::subject(&request_uri))
            .await
            .map_err(ConsentError::Store)?;
        let Some(record) = request.record else {
            return Err(ConsentError::RequestNotFound);
        };
        if record.client_id != client_id {
            return Err(ConsentError::ClientMismatch);
        }
        // Pushed authorization requests of unregistered clients are accepted, but only registered clients can be
        // given consent.
        if self.inner.client(&client_id).await.is_none() {
            return Err(ConsentError::ClientNotFound);
        }
        if request.consent_status.is_decided() {
            return Err(ConsentError::ConsentAlreadyDecided);
        }
        let id = request_uri.clone();
        let result = if consent_given {
            self.inner
                .execute(&self.inner.deciders.grant_consent, GrantConsent { id })
                .await
        } else {
            self.inner
                .execute(&self.inner.deciders.reject_consent, RejectConsent { id })
                .await
        };
        // The decider refuses a second decision, and "state as read" a concurrent one, so of two concurrent decisions
        // only the first is recorded.
        result.map_err(|failure| match failure {
            Failed::Refused(OAuth2AuthorizationRequestError::ConsentAlreadyDecided)
            | Failed::Store(StoreFailure::Conflict) => ConsentError::ConsentAlreadyDecided,
            Failed::Refused(OAuth2AuthorizationRequestError::NotFound) => ConsentError::RequestNotFound,
            Failed::Refused(refusal) => ConsentError::Internal(refusal.to_string()),
            Failed::Store(failure) => ConsentError::Store(failure),
        })?;
        Ok(format!(
            "/auth/authorize?client_id={}&request_uri={}",
            urlencoding::encode(&client_id),
            urlencoding::encode(&request_uri),
        ))
    }

    /// `POST /auth/token`: exchanges an authorization code or a pre-authorized code for an access token, valid for an
    /// hour. The token is signed before its record is written.
    ///
    /// # Errors
    ///
    /// If the client, the code, the pre-authorized code or the transaction code is invalid, the public offer of the
    /// issuer state is inactive or deleted, the issuance context cannot be asked, signing fails, or the store fails.
    // TODO: Handle authorization_details merging/downscoping logic.
    // Per OID4VCI spec Section 6.1 and 6.2  https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-successful-token-response
    // - If authorization_details is present in both the Authorization Request
    //   (stored in authorization_state) and the Token Request, the Token Request
    //   may represent a downscoped subset.
    // - The server should validate that the Token Request's authorization_details
    //   is a subset of what was authorized in the Authorization Request:
    // "[...] it is RECOMMENDED that the AS would accept a request from the Wallet containing a subset of credential_configuration_id parameters
    // received in the original Authorization Request and issue a token for the reduced set."
    // - The Token Response MUST include authorization_details if it was present
    //   in either the Authorization Request or Token Request.
    // - Each entry must be enriched with credential_identifiers (within the authorization_details).
    //
    // For now, we pass through the Token Request's authorization_details as-is.
    pub async fn issue_token(&self, token_request: TokenRequest) -> Result<TokenResponse, TokenIssuanceError> {
        use TokenIssuanceError::{Internal, InvalidClientIdError};

        let (client_id, issuer_state, authorization_details) = match token_request {
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code,
                tx_code,
                authorization_details,
            } => {
                let offer_id = self.pre_authorized_offer(&pre_authorized_code, tx_code).await?;
                // TODO: The `client_id` claim in the Pre-Authorized Code request is optional (see https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-15.html#section-6.1-5),
                // but it is required in the JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens
                // (see https://datatracker.ietf.org/doc/html/rfc9068#section-2.2-2.10). So as a temporary workaround,
                // we will use a placeholder client ID. This is not ideal, but it is ok for now since the Access Token
                // is opaque to the Client, and it is validated by the Credential Issuer which for now is the same as
                // the Authorization Server.
                warn!("Using placeholder client_id: {}", PLACEHOLDER_CLIENT_ID);
                (PLACEHOLDER_CLIENT_ID.to_string(), Some(offer_id), authorization_details)
            }
            TokenRequest::AuthorizationCode {
                client_id,
                code,
                code_verifier,
                redirect_uri,
                authorization_details,
            } => {
                let client = self.inner.client(&client_id).await.ok_or(InvalidClientIdError)?;
                let issuer_state = self
                    .redeem(client.client_id.clone(), code, redirect_uri, code_verifier)
                    .await?;
                (client.client_id, issuer_state, authorization_details)
            }
        };

        if let Some(offer_id) = issuer_state.as_deref() {
            let public_offer = self
                .inner
                .offers
                .public_offer(offer_id)
                .await
                .map_err(|error| Internal(error.to_string()))?;
            // No public-offer record means this is a normal offer; deleted offers must stay visible here.
            if public_offer.is_some_and(|offer| !offer.active || offer.deleted) {
                return Err(TokenIssuanceError::InactivePublicOfferError);
            }
        }

        let issued_at = u64::try_from(self.inner.now()).unwrap_or_default();
        let command = IssueToken {
            access_token_id: uuid::Uuid::new_v4().to_string(),
            // TODO: Since we do not support user authentication yet, we will use a placeholder user ID. When we do
            // support user authentication, for example through SIOPv2, then this value will be the user's DID.
            user_id: "user_id".to_string(),
            client_id,
            // TODO: support scopes
            scopes: None,
            access_token_expires_in: ACCESS_TOKEN_EXPIRES_IN,
            // TODO: support refresh tokens
            refresh_token_expires_in: None,
            issuer_state,
            issued_at,
        };
        let record = command.issued();
        let issuer = self.inner.signer.issuer();
        let claims = AccessTokenClaims {
            iss: issuer.clone(),
            sub: record.user_id.clone(),
            // TODO: Could/should this be a DID?
            aud: issuer,
            exp: record.access_token_expires_at,
            iat: record.issued_at,
            jti: record.access_token_id.clone(),
            scope: record.scopes.clone(),
            client_id: record.client_id.clone(),
            issuer_state: record.issuer_state.clone(),
        };
        let access_token = self
            .inner
            .signer
            .sign(&claims)
            .await
            .map_err(|error| Internal(error.to_string()))?;

        let written = self
            .inner
            .execute(&self.inner.deciders.issue_token, command)
            .await
            .map_err(|failure| match failure {
                Failed::Refused(refusal @ (AccessTokenError::AlreadyIssued | AccessTokenError::TooLarge)) => {
                    Internal(refusal.to_string())
                }
                Failed::Store(failure) => TokenIssuanceError::Store(failure),
            })?;
        if the_written::<TokenIssued>(&written).map_err(TokenIssuanceError::Store)? != record {
            return Err(Internal("the access token was recorded with other values".to_string()));
        }

        Ok(TokenResponse {
            access_token,
            // TODO: should this be included in the aggregate?
            token_type: "bearer".to_string(),
            expires_in: Some(ACCESS_TOKEN_EXPIRES_IN),
            scope: None,
            refresh_token: None,
            // TODO: Ensure that the `credential_identifier` parameter in `authorization_details` is populated correctly before returning.
            // See section 6.2 of the OID4VCI spec: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-successful-token-response
            authorization_details,
        })
    }

    /// The ID of the offer of `pre_authorized_code`, if `tx_code` is the transaction code it requires.
    async fn pre_authorized_offer(
        &self,
        pre_authorized_code: &str,
        tx_code: Option<String>,
    ) -> Result<String, TokenIssuanceError> {
        use TokenIssuanceError::{
            Internal, InvalidPreAuthorizedCodeError, InvalidTxCodeError, MissingTxCodeError, UnrequestedTxCodeError,
        };

        // TODO: make sure that the Pre-Authorized Code is short-lived and single-use.
        // See https://github.com/impierce/ssi-agent/issues/240
        let offer = self
            .inner
            .offers
            .by_pre_authorized_code(pre_authorized_code)
            .await
            .map_err(|error| Internal(error.to_string()))?
            .ok_or(InvalidPreAuthorizedCodeError)?;

        match (offer.tx_code.as_ref(), tx_code) {
            (Some(_), None) => return Err(MissingTxCodeError),
            (None, Some(_provided_tx_code)) => return Err(UnrequestedTxCodeError),
            (Some(expected_tx_code), Some(provided_tx_code)) => {
                if provided_tx_code != *expected_tx_code {
                    return Err(InvalidTxCodeError);
                }
            }
            (None, None) => {}
        }
        Ok(offer.offer_id)
    }

    /// Redeems `code` for `client_id`, and answers with the issuer state of the code. Any failure of the redemption is
    /// an invalid code.
    async fn redeem(
        &self,
        client_id: String,
        code: String,
        redirect_uri: Option<Url>,
        code_verifier: Option<String>,
    ) -> Result<Option<String>, TokenIssuanceError> {
        self.inner
            .execute(
                &self.inner.deciders.redeem_code,
                RedeemCode {
                    code: code.clone(),
                    client_id,
                    redirect_uri,
                    code_verifier,
                },
            )
            .await
            .map_err(|failure| {
                TokenIssuanceError::InvalidAuthorizationCodeError(match failure {
                    Failed::Refused(refusal) => refusal.to_string(),
                    Failed::Store(failure) => failure.to_string(),
                })
            })?;
        let redeemed: Code = self
            .inner
            .load(&crate::code::subject(&code))
            .await
            .map_err(TokenIssuanceError::Store)?;
        Ok(redeemed
            // This error should never happen, since the code was just redeemed.
            .record
            .ok_or(TokenIssuanceError::MissingAuthorizationCodeError)?
            .issuer_state)
    }

    // The queries of the read models by ID, which no route serves, for tests (feature `test_utils`).

    /// `get-client-by-id`.
    #[cfg(feature = "test_utils")]
    pub async fn client(&self, client_id: &str) -> Option<ClientItem> {
        self.inner.client(client_id).await
    }

    /// `get-oauth2-authorization-request-by-id`, answered by the projection of `oauth2-authorization-requests` over the
    /// events of the request's subject, since no running instance keeps that read model.
    #[cfg(feature = "test_utils")]
    pub async fn request(&self, id: &str) -> Option<projections::RequestItem> {
        let requests = self
            .project_subject(crate::request::subject(id), projections::Requests::default())
            .await?;
        let Ok(request) = queries::request(&requests.view, id).await;
        request
    }

    /// `get-authorization-code-by-id`, answered by the projection of `authorization-codes` over the events of the
    /// code's subject, since no running instance keeps that read model.
    #[cfg(feature = "test_utils")]
    pub async fn code(&self, code: &str) -> Option<projections::CodeItem> {
        let codes = self
            .project_subject(crate::code::subject(code), projections::Codes::default())
            .await?;
        let Ok(code) = queries::code(&codes.view, code).await;
        code
    }

    /// `get-access-token-by-id`, answered by the projection of `access-tokens` over the events of the token's subject,
    /// since no running instance keeps that read model.
    #[cfg(feature = "test_utils")]
    pub async fn access_token(&self, id: &str) -> Option<projections::TokenItem> {
        let tokens = self
            .project_subject(crate::token::subject(id), projections::Tokens::default())
            .await?;
        let Ok(token) = queries::access_token(&tokens.view, id).await;
        token
    }

    /// `projection` after the events of `subject`, by a run of it that stops once it has caught up; `None` if the run
    /// fails before.
    #[cfg(feature = "test_utils")]
    async fn project_subject<P: architecturekit::Projection>(&self, subject: Subject, projection: P) -> Option<Arc<P>> {
        let projection = Arc::new(projection);
        let token = CancellationToken::new();
        let run = self.inner.store.start_projection(
            Subjects::exact(subject),
            Arc::clone(&projection),
            token.clone(),
            ProjectionOptions::default(),
        );
        let caught_up = wait_caught_up(&[&run]).await;
        token.cancel();
        run.done().await;
        caught_up.ok().map(|()| projection)
    }
}

impl Drop for Authorization {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_parameters_are_encoded_and_keep_the_query() {
        let redirect_uri: Url = "https://client.example/cb?tenant=a".parse().unwrap();

        assert_eq!(
            redirect_to_client(redirect_uri.clone(), ("code", "c"), "s&code=evil").as_str(),
            "https://client.example/cb?tenant=a&code=c&state=s%26code%3Devil"
        );
        assert_eq!(
            redirect_to_client(redirect_uri, ("error", "access_denied"), "").as_str(),
            "https://client.example/cb?tenant=a&error=access_denied"
        );
    }
}
