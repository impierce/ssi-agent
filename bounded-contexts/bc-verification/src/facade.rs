//! The application facade of the verification context: executes its commands through an `ArchitectureKit` [`Store`],
//! keeps the read model up to date with a projection, and offers one method per use case of the routes and of the
//! authorization context.
//!
//! - **Order:** a use case asks the checker every question it will need first, then gathers what it needs from outside
//!   (the request the relying party builds), then executes its commands. Signing a request object and verifying a
//!   response happen inside their decisions.
//! - **Answers:** a command answers from what it wrote, never from the read model.
//! - **Read your writes:** a use case of the routes then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`] for all its commands together, so that a query after it sees them. A read model that does
//!   not catch up in time is logged, and the use case answers as carried out, which it was. It does not wait while
//!   the projection of the read model has stopped. The use cases of the authorization context do not wait: nothing
//!   there reads the read model.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.
//! - **Log:** the commands are logged by the segment of their subject, never by `state`; a refused response once, on
//!   the line `Command rejected`, by its message, its detail only as a sensitive value.

use crate::access::{Access, GET_OPERATION, LIST_OPERATION};
use crate::error::AuthorizationRequestError;
use crate::generic_oid4vc::{GenericAuthorizationResponse, OID4VPAuthorizationRequest, OID4VPAuthorizationResponse};
use crate::ports::RelyingParty;
use crate::projections::{AuthorizationRequestItem, AuthorizationRequests};
use crate::queries;
use crate::request::{
    create_authorization_request, sign_authorization_request_object, verify_authorization_response,
    verify_openid4vp_response_again, AuthorizationRequestCreated, AuthorizationRequestEvent,
    AuthorizationRequestObjectSigned, CreateAuthorizationRequest, FormUrlEncodedAuthorizationRequestCreated,
    RequestDecider, SignAuthorizationRequestObject, VerifyAuthorizationResponse,
};
use crate::subjects;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError, Phase, Projection,
    ProjectionOptions, ProjectionRun, Reconnect, RegisterSchemasError, Revisioned, State, Store, Subjects,
};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use oid4vp::dcql::dcql_query::DcqlQuery;
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::fmt;
use std::sync::Arc;
use tracing::warn;

/// The client of the database the verification context runs on.
pub use architecturekit::eventsourcingdb::Client as DatabaseClient;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The name of the projection of the read model, as `/readyz` and the log name it.
const PROJECTION_NAME: &str = "verification-authorization-requests";

/// The schemas of every event type of the verification context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    AuthorizationRequestEvent::schemas()
}

/// Why the verification context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the verification event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("the read model of the verification context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the verification context failed.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// A decider refused the command.
    #[error(transparent)]
    Refused(AuthorizationRequestError),
    /// The relying party could not build the request, with its message.
    #[error("Failed to create Authorization Request: {0}")]
    AuthorizationRequestBuilderError(String),
    /// The response names no request: it has no `state`.
    #[error("The authorization response has no `state`")]
    MissingState,
    #[error(transparent)]
    Store(StoreFailure),
}

/// What the context runs with besides its database.
pub struct Settings {
    /// Builds, signs and verifies as the instance.
    pub relying_party: Arc<dyn RelyingParty>,
}

/// A request created by [`Verification::create_authorization_request`].
#[derive(Clone, Debug, PartialEq)]
pub struct CreatedRequest {
    /// The ID of the request, its `state`.
    pub state: String,
    /// The request by reference.
    pub form_url_encoded_authorization_request: String,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Verification projection reconnects"
    );
}

/// The event of type `E` among `written`, or the failure of the store that its absence or form is.
fn the_written<E: architecturekit::Event>(written: &[StoredEvent]) -> Result<E, StoreFailure> {
    written_event::<E>(written)
        .map_err(|error| StoreFailure::Unexpected(Box::new(error)))?
        .map(|envelope| envelope.data)
        .ok_or_else(|| StoreFailure::OutcomeUnknown(format!("no event `{}` was written", E::EVENT_TYPE)))
}

impl From<ExecuteError<AuthorizationRequestError>> for VerificationError {
    fn from(error: ExecuteError<AuthorizationRequestError>) -> Self {
        match classify(error) {
            Ok(refusal) => Self::Refused(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

struct Deciders {
    create: RequestDecider<CreateAuthorizationRequest>,
    sign: RequestDecider<SignAuthorizationRequestObject>,
    verify: RequestDecider<VerifyAuthorizationResponse>,
    /// That of the authorization context, which takes an identical `OpenID4VP` response again.
    verify_again: RequestDecider<VerifyAuthorizationResponse>,
}

/// What the use cases share.
struct Inner {
    store: Store,
    deciders: Deciders,
    requests: Arc<AuthorizationRequests>,
    /// The run of the projection of `requests`.
    projection: ProjectionRun,
    relying_party: Arc<dyn RelyingParty>,
}

/// The deadline of the waits of a use case that starts now: [`READ_YOUR_WRITES`] from now.
fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + READ_YOUR_WRITES
}

impl Inner {
    async fn execute<C, S>(
        &self,
        decider: &architecturekit::Decider<C, S, AuthorizationRequestError>,
        command: C,
    ) -> Result<Vec<StoredEvent>, VerificationError>
    where
        C: Command + CommandOperation + Clone,
        S: State,
    {
        // A refusal is logged once, by its message, with what was wrong with a response only as a sensitive value.
        Ok(
            eventsourcingdb::execute_with_detail(&self.store, decider, command, AuthorizationRequestError::detail)
                .await?,
        )
    }

    /// Waits until the read model shows `written`, so that a query after the use case sees it, until `deadline` at the
    /// latest, and not at all, or no longer, once the projection has stopped, which its supervision logs. A read model
    /// that does not show it in time is no failure: the commands were carried out, and their answer does not come from
    /// the read model.
    async fn read_your_writes(&self, written: &[StoredEvent], deadline: tokio::time::Instant) {
        if self.projection.status().phase == Phase::Stopped {
            return;
        }
        let revision = architecturekit::revision_of(written);
        tokio::select! {
            waited = eventsourcingdb::read_your_writes::wait_until(&self.requests.view, revision, deadline) => {
                if let Err(error) = waited {
                    warn!(
                        read_model = "authorization-requests",
                        error = %error,
                        "Verification read model behind a command"
                    );
                }
            }
            () = self.projection.done() => {}
        }
    }

    /// Creates the request `state` with a new nonce, built by the relying party, and answers with the events written and
    /// what they hold.
    async fn create(
        &self,
        state: &str,
        dcql_query: Option<DcqlQuery>,
    ) -> Result<
        (
            Vec<StoredEvent>,
            (AuthorizationRequestCreated, FormUrlEncodedAuthorizationRequestCreated),
        ),
        VerificationError,
    > {
        let nonce = agent_shared::generate_random_string();
        let request = self
            .relying_party
            .build_request(state, &nonce, dcql_query, None)
            .await
            .map_err(VerificationError::AuthorizationRequestBuilderError)?;
        let written = self
            .execute(
                &self.deciders.create,
                CreateAuthorizationRequest {
                    state: state.to_string(),
                    request,
                },
            )
            .await?;
        let created = (
            the_written(&written).map_err(VerificationError::Store)?,
            the_written(&written).map_err(VerificationError::Store)?,
        );
        Ok((written, created))
    }
}

/// The verification context, running.
pub struct Verification {
    inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verification")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Verification {
    /// Starts the verification context on the database of `client`: registers the schemas of the events, starts the
    /// projection, which rebuilds the read model from the first event on, and returns once it has caught up. Every
    /// event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict retries, as
    /// the stores of the other contexts.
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
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let requests = Arc::new(AuthorizationRequests::default());
        let projection = store.start_projection(
            Subjects::tree(subjects::root()),
            Arc::clone(&requests),
            token.clone(),
            ProjectionOptions::named(PROJECTION_NAME),
        );
        let runs: Vec<ProjectionRun> = vec![projection.clone()];
        let Settings { relying_party } = settings;
        let verification = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders {
                    create: create_authorization_request(size.clone()),
                    sign: sign_authorization_request_object(size.clone(), Arc::clone(&relying_party)),
                    verify: verify_authorization_response(size.clone(), Arc::clone(&relying_party)),
                    verify_again: verify_openid4vp_response_again(size, Arc::clone(&relying_party)),
                },
                requests,
                projection,
                relying_party,
            }),
            token,
            supervision: Supervision::start("verification", runs),
        };
        wait_caught_up(&verification.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(verification)
    }

    /// The projection of the read model, watched since the start: a run that ends with a failure has been logged at
    /// `error`, and [`Supervision::is_ready`] tells the readiness probe whether the read model can be relied on.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the projection and waits until it has stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
    }

    /// A token that is cancelled when the context stops, for what runs on the context, such as the projections of
    /// [`Verification::start_request_projection`].
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }

    /// Starts `projection` on the events of every request, from the first one on, named `name`, until `token` is
    /// cancelled: for the bridge of the integration events.
    pub fn start_request_projection<P: Projection<Event = AuthorizationRequestEvent>>(
        &self,
        projection: Arc<P>,
        name: &str,
        token: CancellationToken,
    ) -> ProjectionRun {
        self.inner.store.start_projection(
            Subjects::tree(subjects::root()),
            projection,
            token,
            ProjectionOptions::named(name),
        )
    }

    /// The ID of the last event the read model has seen, `None` before the first: where a consumer that starts now
    /// begins to act.
    pub async fn revision(&self) -> Option<architecturekit::Revision> {
        let Ok(revision) = self.inner.requests.view.revision().await;
        revision
    }

    /// Waits until the read model shows `written`, up to [`READ_YOUR_WRITES`], for a test that reads it after events
    /// written without a wait: by a use case of the authorization context, or by the test itself.
    #[cfg(test)]
    pub(crate) async fn wait_for_read_model(
        &self,
        written: &[StoredEvent],
    ) -> Result<(), architecturekit::NotCaughtUp<std::convert::Infallible>> {
        eventsourcingdb::read_your_writes::wait_for(&self.inner.requests.view, written).await
    }

    /// `POST /v0/authorization_requests`: creates the request `state`, 64 random hexadecimal characters without one,
    /// with a new nonce, an `OpenID4VP` request with `dcql_query` or else a `SIOPv2` request, or starts it over, signs
    /// its request object, and answers with its request by reference. The checker is asked whether the caller may
    /// create it, and whether the instance may sign it and read it back, before anything is built or written.
    ///
    /// # Errors
    ///
    /// If a question is refused, the request cannot be built, an event would be too large, signing fails, or the store
    /// fails. A request whose signing fails stays created without request object.
    pub async fn create_authorization_request(
        &self,
        access: &Access,
        state: Option<String>,
        dcql_query: Option<DcqlQuery>,
    ) -> Result<CreatedRequest, VerificationError> {
        let state = state.unwrap_or_else(agent_shared::generate_random_string);
        let internal = access.as_internal();
        access
            .authorize_command(&state, CreateAuthorizationRequest::OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        internal
            .authorize_command(&state, SignAuthorizationRequestObject::OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        internal
            .authorize_query(Some(&state), GET_OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        let deadline = deadline();
        let (created, (_, by_reference)) = self.inner.create(&state, dcql_query).await?;
        let signed = self
            .inner
            .execute(
                &self.inner.deciders.sign,
                SignAuthorizationRequestObject { state: state.clone() },
            )
            .await;
        let written = match signed {
            Ok(written) => written,
            Err(error) => {
                self.inner.read_your_writes(&created, deadline).await;
                return Err(error);
            }
        };
        self.inner.read_your_writes(&written, deadline).await;
        the_written::<AuthorizationRequestObjectSigned>(&written).map_err(VerificationError::Store)?;
        Ok(CreatedRequest {
            state,
            form_url_encoded_authorization_request: by_reference.form_url_encoded_authorization_request,
        })
    }

    /// For an interactive authorization of the authorization context: creates the `OpenID4VP` request `state` with
    /// `dcql_query` and a new nonce, or starts it over, without signing it, and answers with the request as written,
    /// without waiting for the read model. The checker is asked whether the caller may create it and read it back
    /// first.
    ///
    /// # Errors
    ///
    /// If a question is refused, the request cannot be built, it would be too large, or the store fails.
    pub async fn create_openid4vp_request(
        &self,
        access: &Access,
        state: &str,
        dcql_query: DcqlQuery,
    ) -> Result<OID4VPAuthorizationRequest, VerificationError> {
        access
            .authorize_command(state, CreateAuthorizationRequest::OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        access
            .authorize_query(Some(state), GET_OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        let (_, (created, _)) = self.inner.create(state, Some(dcql_query)).await?;
        created
            .authorization_request
            .as_oid4vp_authorization_request()
            .cloned()
            .ok_or_else(|| {
                VerificationError::AuthorizationRequestBuilderError(
                    "the request is not an OID4VP authorization request".to_string(),
                )
            })
    }

    /// `POST /redirect`, and the follow-up of an interactive authorization of the authorization context: verifies a
    /// wallet's response to the request its `state` names. The checker is asked first.
    ///
    /// # Errors
    ///
    /// If the response has no `state`, the question is refused, the response is refused (also for a request never
    /// created, `MissingAuthorizationRequest`), its event would be too large, or the store fails.
    pub async fn verify_authorization_response(
        &self,
        access: &Access,
        authorization_response: GenericAuthorizationResponse,
    ) -> Result<(), VerificationError> {
        let state = authorization_response
            .state()
            .cloned()
            .ok_or(VerificationError::MissingState)?;
        access
            .authorize_command(&state, VerifyAuthorizationResponse::OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        let deadline = deadline();
        let written = self
            .inner
            .execute(
                &self.inner.deciders.verify,
                VerifyAuthorizationResponse {
                    state,
                    authorization_response,
                },
            )
            .await?;
        self.inner.read_your_writes(&written, deadline).await;
        Ok(())
    }

    /// The follow-up of an interactive authorization of the authorization context: verifies the wallet's `OpenID4VP`
    /// response to the request its `state` names, as [`Verification::verify_authorization_response`] does, but takes a
    /// response to a request verified already again, without writing, if the relying party verifies it to the
    /// decoded VP token recorded, so that a follow-up retried after the authorization context failed to write completes.
    /// It does not wait for the read model. A `SIOPv2` response is no answer to an interactive authorization and is
    /// not taken here. The checker is asked first.
    ///
    /// # Errors
    ///
    /// As [`Verification::verify_authorization_response`].
    pub async fn verify_openid4vp_response(
        &self,
        access: &Access,
        response: OID4VPAuthorizationResponse,
    ) -> Result<(), VerificationError> {
        let state = response.state.clone().ok_or(VerificationError::MissingState)?;
        access
            .authorize_command(&state, VerifyAuthorizationResponse::OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        self.inner
            .execute(
                &self.inner.deciders.verify_again,
                VerifyAuthorizationResponse {
                    state,
                    authorization_response: GenericAuthorizationResponse::OID4VP(response),
                },
            )
            .await?;
        Ok(())
    }

    /// `GET /v0/authorization_requests/<authorization_request_id>`: the request, `None` for one never created.
    ///
    /// # Errors
    ///
    /// If the question is refused.
    pub async fn authorization_request(
        &self,
        access: &Access,
        authorization_request_id: &str,
    ) -> Result<Option<AuthorizationRequestItem>, VerificationError> {
        access
            .authorize_query(Some(authorization_request_id), GET_OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        let Ok(item) = queries::authorization_request(&self.inner.requests.view, authorization_request_id).await;
        Ok(item)
    }

    /// `GET /v0/authorization_requests`: every request, newest first.
    ///
    /// # Errors
    ///
    /// If the question is refused.
    pub async fn authorization_requests(
        &self,
        access: &Access,
    ) -> Result<Vec<AuthorizationRequestItem>, VerificationError> {
        access
            .authorize_query(None, LIST_OPERATION)
            .await
            .map_err(VerificationError::Authorization)?;
        let Ok(items) = queries::authorization_requests(&self.inner.requests.view).await;
        Ok(items)
    }

    /// `GET /request/<request_id>`, public: the signed request object, `None` for a request never created or not
    /// signed.
    pub async fn request_object(&self, request_id: &str) -> Option<String> {
        let Ok(object) = queries::request_object(&self.inner.requests.view, request_id).await;
        object
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
