//! A small application facade: executes the commands of the holder context through an `ArchitectureKit` [`Store`]
//! and keeps the read models up to date with projections. It stands where `HolderState` and the holder handlers of
//! `agent_api_http` stand today, without the HTTP layer.
//!
//! A command answers with the events it wrote, from which a caller takes the revision to read its own writes (see
//! [`Holder::wait_for`]), as `CommandAnswer` of the kit's `httpapi` does. The queries are the functions of
//! [`crate::queries`] on the views of [`Holder::received_offers_view`], [`Holder::holder_credentials_view`] and
//! [`Holder::presentations_view`].

use crate::error::{CredentialError, OfferError, PresentationError};
use crate::holder_credential::{add_credential, AddCredential, HolderCredential, HolderCredentialEvent};
use crate::presentation::{create_presentation, CreatePresentation, Presentation, PresentationEvent};
use crate::projections::{
    HolderCredentialItem, HolderCredentials, PresentationItem, Presentations, ReceivedOfferItem, ReceivedOffers,
};
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    AcceptCredentialOffer, CredentialResponseReceived, ReceiveCredentialOffer, ReceivedOfferDecider,
    ReceivedOfferEvent, RejectCredentialOffer, SendCredentialRequest,
};
use crate::size::EventSize;
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use crate::Id;
use agent_holder::services::HolderServices;
use agent_shared::config::{get_preferred_did_method, get_preferred_signing_algorithm};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    decode, wait_caught_up, wait_for_written, CancellationToken, Categorized, Category, CaughtUpError, Command,
    Decider, Event as _, EventSchema, Events, ExecuteError, InMemoryView, LoadError, NotCaughtUp, ProjectionOptions,
    ProjectionRun, Reconnect, RegisterSchemasError, Revisioned, State, Store, Subjects,
};
use shared_kernel::authorization::CommandOperation;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, warn};

/// The client of the database the holder context runs on.
pub use architecturekit::eventsourcingdb::Client;

/// How long [`Holder::wait_for`] waits for a view to show a write.
pub const READ_YOUR_WRITES: Duration = Duration::from_secs(5);

/// The schemas of every event type of the holder context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [
        ReceivedOfferEvent::schemas(),
        HolderCredentialEvent::schemas(),
        PresentationEvent::schemas(),
    ]
    .concat()
}

/// Why the holder context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the holder's event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the holder context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// `error` and its sources, each after a colon, for one log line.
#[must_use]
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        // Some errors repeat the text of their source in their own; it is shown once.
        if !chain.ends_with(&cause_text) {
            chain.push_str(": ");
            chain.push_str(&cause_text);
        }
        source = cause.source();
    }
    chain
}

/// The ID of the aggregate a subject of the context names: its last segment.
fn aggregate_id(subject: &str) -> &str {
    subject.rsplit('/').next().unwrap_or(subject)
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Holder projection reconnects"
    );
}

/// Why accepting an offer failed: at one of its steps.
#[derive(Debug)]
pub enum AcceptError<E = Infallible> {
    /// Accepting the offer or requesting its credential failed.
    Offer(ExecuteError<OfferError>),
    /// Adding a received credential failed.
    Credential(ExecuteError<CredentialError>),
    /// The check of a step refused it (see [`Holder::accept_credential_offer_checked`]).
    Stopped(E),
}

impl<E: fmt::Display> fmt::Display for AcceptError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offer(error) => write!(f, "accepting the offer or requesting its credential failed: {error}"),
            Self::Credential(error) => write!(f, "adding a received credential failed: {error}"),
            Self::Stopped(error) => write!(f, "a step of accepting the offer was refused: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for AcceptError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Offer(error) => Some(error),
            Self::Credential(error) => Some(error),
            Self::Stopped(error) => Some(error),
        }
    }
}

/// The category of the step that failed; a refused step has the category of its refusal.
impl<E: Categorized> Categorized for AcceptError<E> {
    fn category(&self) -> Option<Category> {
        match self {
            Self::Offer(error) => error.category(),
            Self::Credential(error) => error.category(),
            Self::Stopped(error) => error.category(),
        }
    }
}

/// Why accepting an offer failed, and what it wrote before, by read model.
#[derive(Debug)]
pub struct AcceptFailure<E> {
    pub error: AcceptError<E>,
    pub written: Accepted,
}

impl<E: fmt::Display> fmt::Display for AcceptFailure<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl<E: std::error::Error + 'static> std::error::Error for AcceptFailure<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl<E: Categorized> Categorized for AcceptFailure<E> {
    fn category(&self) -> Option<Category> {
        self.error.category()
    }
}

/// A step of the accept flow after the offer was accepted, which a caller checks before it is taken (see
/// [`Holder::accept_credential_offer_checked`]).
#[derive(Debug, Clone)]
pub enum AcceptStep {
    /// The credential request (`request-credential-after-acceptance`).
    RequestCredential,
    /// Reading the credentials received, before the first of them is added (`keep-received-credentials`). The facade
    /// takes them from the written event; the step is asked all the same, since the HTTP handler read them from the
    /// read model and authorized that read.
    ReadReceivedCredentials,
    /// Adding one of the credentials received.
    AddCredential(AddCredential),
}

/// What accepting an offer wrote, by the read model whose subjects it wrote to, so that a caller waits on each
/// view only for the events it reads.
#[derive(Debug, Default)]
pub struct Accepted {
    pub received_offer: Vec<StoredEvent>,
    pub holder_credentials: Vec<StoredEvent>,
}

struct Deciders {
    receive_credential_offer: ReceivedOfferDecider<ReceiveCredentialOffer>,
    accept_credential_offer: ReceivedOfferDecider<AcceptCredentialOffer>,
    send_credential_request: ReceivedOfferDecider<SendCredentialRequest>,
    reject_credential_offer: ReceivedOfferDecider<RejectCredentialOffer>,
    add_credential: Decider<AddCredential, HolderCredential, CredentialError>,
    create_presentation: Decider<CreatePresentation, Presentation, PresentationError>,
}

/// The holder context, running.
pub struct Holder {
    store: Store,
    deciders: Deciders,
    pub(crate) received_offers: Arc<ReceivedOffers>,
    pub(crate) credentials: Arc<HolderCredentials>,
    pub(crate) presentations: Arc<Presentations>,
    token: CancellationToken,
    runs: Vec<ProjectionRun>,
}

impl fmt::Debug for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Holder")
            .field("runs", &self.runs)
            .finish_non_exhaustive()
    }
}

impl Holder {
    /// Starts the holder context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance.
    ///
    /// The store is built here, without conflict retries: accepting an offer and requesting its credential call the
    /// credential issuer while they decide, and deciding again would repeat the token request, which redeems the
    /// pre-authorized code, or the credential request. `ArchitectureKit` sets retries for a whole store only.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or a projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(
        client: Client,
        source: impl Into<String>,
        services: Arc<HolderServices>,
    ) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let received_offers = Arc::new(ReceivedOffers::default());
        let holder_credentials = Arc::new(HolderCredentials::default());
        let presentations = Arc::new(Presentations::default());
        let runs = vec![
            store.start_projection(
                Subjects::tree(RECEIVED_OFFERS.root()),
                Arc::clone(&received_offers),
                token.clone(),
                ProjectionOptions::named("holder-received-offers"),
            ),
            store.start_projection(
                Subjects::tree(HOLDER_CREDENTIALS.root()),
                Arc::clone(&holder_credentials),
                token.clone(),
                ProjectionOptions::named("holder-credentials"),
            ),
            store.start_projection(
                Subjects::tree(PRESENTATIONS.root()),
                Arc::clone(&presentations),
                token.clone(),
                ProjectionOptions::named("holder-presentations"),
            ),
        ];
        let holder = Self {
            store,
            deciders: Deciders {
                receive_credential_offer: receive_credential_offer(Arc::clone(&services)),
                accept_credential_offer: accept_credential_offer(Arc::clone(&services)),
                send_credential_request: send_credential_request(
                    Arc::clone(&services),
                    Id::generate,
                    chrono::Utc::now,
                    size.clone(),
                ),
                reject_credential_offer: reject_credential_offer(),
                add_credential: add_credential(Arc::clone(&services), chrono::Utc::now, size.clone()),
                create_presentation: create_presentation(
                    services,
                    get_preferred_did_method(),
                    get_preferred_signing_algorithm(),
                    chrono::Utc::now,
                    size,
                ),
            },
            received_offers,
            credentials: holder_credentials,
            presentations,
            token,
            runs,
        };
        wait_caught_up(&holder.runs.iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(holder)
    }

    /// The view of `received-offers`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn received_offers_view(&self) -> &InMemoryView<String, ReceivedOfferItem> {
        &self.received_offers.view
    }

    /// The view of `holder-credentials`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn holder_credentials_view(&self) -> &InMemoryView<String, HolderCredentialItem> {
        &self.credentials.view
    }

    /// The view of `presentations`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn presentations_view(&self) -> &InMemoryView<String, PresentationItem> {
        &self.presentations.view
    }

    /// The offer `received_offer_id` as its events in the database say, without waiting for the read model: what a
    /// command on it answers with. An offer without events is the default item.
    ///
    /// # Errors
    ///
    /// If its events cannot be read.
    pub async fn load_received_offer(&self, received_offer_id: &Id) -> Result<ReceivedOfferItem, LoadError> {
        let mut item: ReceivedOfferItem = self.store.load(&RECEIVED_OFFERS.build(&[received_offer_id])).await?;
        item.received_offer_id = received_offer_id.to_string();
        Ok(item)
    }

    /// The runs of the projections, for health checks.
    #[must_use]
    pub fn runs(&self) -> &[ProjectionRun] {
        &self.runs
    }

    /// Stops the projections and waits until they have stopped. A projection that had stopped before with a failure
    /// is logged at `error`, with its cause.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in &self.runs {
            run.done().await;
            if let Some(failure) = run.error() {
                error!(
                    projection = run.name().unwrap_or_default(),
                    error = error_chain(&*failure),
                    "Holder projection had stopped with a failure"
                );
            }
        }
    }

    /// Waits until `view` shows `written`, which must be events of the subjects the view reads.
    ///
    /// # Errors
    ///
    /// If the view does not show them within [`READ_YOUR_WRITES`]. The events are written all the same.
    pub async fn wait_for<V: Revisioned<Error = Infallible>>(
        view: &V,
        written: &[StoredEvent],
    ) -> Result<(), NotCaughtUp<Infallible>> {
        wait_for_written(view, written, READ_YOUR_WRITES).await
    }

    /// Executes `command` with `decider`, and logs it as the command handler of `agent_holder` does: the command at
    /// `debug` by its aggregate ID and operation name, a refusal at `debug`, a failure at `error` with its causes, and
    /// every event written at `debug` by its aggregate ID, event ID and type.
    async fn execute<C, S, D>(
        &self,
        decider: &Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, ExecuteError<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        let subject = command.subject();
        let id = aggregate_id(subject.as_str());
        debug!(
            aggregate_id = id,
            operation = command.operation_name(),
            "Executing command"
        );
        let result = self.store.execute(decider, command).await;
        match &result {
            Ok(written) => {
                for event in written {
                    debug!(
                        aggregate_id = aggregate_id(event.subject()),
                        event_id = event.id(),
                        event_type = event.ty(),
                        "Event committed"
                    );
                }
            }
            // Refused by a rule; reported to the caller as a client error.
            Err(ExecuteError::Decider(error)) => debug!(aggregate_id = id, error = %error, "Command rejected"),
            Err(error) => error!(aggregate_id = id, error = error_chain(error), "Command failed"),
        }
        result
    }

    /// `receive-credential-offer`, from the public credential offer endpoint.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn receive_credential_offer(
        &self,
        command: ReceiveCredentialOffer,
    ) -> Result<Vec<StoredEvent>, ExecuteError<OfferError>> {
        self.store
            .execute(&self.deciders.receive_credential_offer, command)
            .await
    }

    /// `POST /holder/offers/{offer_id}/accept`, as is: accepts the offer, then, within the same call, requests its
    /// credential (`request-credential-after-acceptance`) and adds every credential received
    /// (`keep-received-credentials`). Nothing resumes a call that fails halfway.
    ///
    /// The handler of today first looks the offer up in the read model; this facade leaves that to the decider,
    /// which refuses an offer that was never received with the same error, and does not lag behind.
    ///
    /// # Errors
    ///
    /// If one of the commands fails.
    pub async fn accept_credential_offer(&self, received_offer_id: Id) -> Result<Accepted, AcceptError> {
        self.accept_credential_offer_checked(received_offer_id, |_| async { Ok(()) })
            .await
            .map_err(|failure| failure.error)
    }

    /// [`Holder::accept_credential_offer`], with `check` asked before each [`AcceptStep`]: a step it refuses is not
    /// taken, and the call fails with [`AcceptError::Stopped`]. The HTTP API authorizes each step as an internal
    /// operation this way. A failure carries the events written before it.
    ///
    /// # Errors
    ///
    /// If one of the commands fails, or `check` refuses a step.
    pub async fn accept_credential_offer_checked<E, F, Fut>(
        &self,
        received_offer_id: Id,
        mut check: F,
    ) -> Result<Accepted, AcceptFailure<E>>
    where
        F: FnMut(AcceptStep) -> Fut + Send,
        Fut: Future<Output = Result<(), E>> + Send,
    {
        let mut written = Accepted::default();
        let fail = |error, written| AcceptFailure { error, written };

        match self
            .execute(
                &self.deciders.accept_credential_offer,
                AcceptCredentialOffer {
                    received_offer_id: received_offer_id.clone(),
                },
            )
            .await
        {
            Ok(events) => written.received_offer.extend(events),
            Err(error) => return Err(fail(AcceptError::Offer(error), written)),
        }

        if let Err(error) = check(AcceptStep::RequestCredential).await {
            return Err(fail(AcceptError::Stopped(error), written));
        }
        let requested = match self
            .execute(
                &self.deciders.send_credential_request,
                SendCredentialRequest {
                    received_offer_id: received_offer_id.clone(),
                },
            )
            .await
        {
            Ok(events) => events,
            Err(error) => return Err(fail(AcceptError::Offer(error), written)),
        };
        written.received_offer.extend(requested.iter().cloned());

        if let Err(error) = check(AcceptStep::ReadReceivedCredentials).await {
            return Err(fail(AcceptError::Stopped(error), written));
        }
        for event in requested
            .iter()
            .filter(|event| event.ty() == CredentialResponseReceived::EVENT_TYPE)
        {
            let response = match decode::<CredentialResponseReceived>(event) {
                Ok(response) => response,
                Err(failure) => {
                    return Err(fail(AcceptError::Offer(ExecuteError::Permanent(failure)), written));
                }
            };
            for received in response.data.credentials {
                let command = AddCredential {
                    holder_credential_id: received.holder_credential_id,
                    received_offer_id: Some(received_offer_id.to_string()),
                    credential: received.credential.signed().clone(),
                };
                if let Err(error) = check(AcceptStep::AddCredential(command.clone())).await {
                    return Err(fail(AcceptError::Stopped(error), written));
                }
                match self.add_credential(command).await {
                    Ok(added) => written.holder_credentials.extend(added),
                    Err(error) => return Err(fail(AcceptError::Credential(error), written)),
                }
            }
        }
        Ok(written)
    }

    /// `reject-credential-offer`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn reject_credential_offer(
        &self,
        received_offer_id: Id,
    ) -> Result<Vec<StoredEvent>, ExecuteError<OfferError>> {
        self.store
            .execute(
                &self.deciders.reject_credential_offer,
                RejectCredentialOffer { received_offer_id },
            )
            .await
    }

    /// `add-credential`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn add_credential(
        &self,
        command: AddCredential,
    ) -> Result<Vec<StoredEvent>, ExecuteError<CredentialError>> {
        self.execute(&self.deciders.add_credential, command).await
    }

    /// `create-presentation`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn create_presentation(
        &self,
        command: CreatePresentation,
    ) -> Result<Vec<StoredEvent>, ExecuteError<PresentationError>> {
        self.execute(&self.deciders.create_presentation, command).await
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn a_failed_accept_names_its_step_and_keeps_its_category_and_cause() {
        let failure = AcceptFailure::<Infallible> {
            error: AcceptError::Offer(ExecuteError::Decider(OfferError::BatchCredentialRequestError)),
            written: Accepted::default(),
        };
        assert_eq!(failure.category(), Some(Category::Domain));
        assert_eq!(
            failure.to_string(),
            "accepting the offer or requesting its credential failed: Batch Credential Request are not supported"
        );
        assert!(failure.source().is_some());
        assert_eq!(
            AcceptError::<Infallible>::Credential(ExecuteError::Decider(CredentialError::CredentialTooLarge))
                .category(),
            Some(Category::Domain)
        );
    }
}
