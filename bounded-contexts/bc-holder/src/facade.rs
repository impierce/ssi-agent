//! A small application facade: executes the commands of the holder context through an `ArchitectureKit` [`Store`]
//! and keeps the read models up to date with projections. It stands where `HolderState` and the holder handlers of
//! `agent_api_http` stand today, without the HTTP layer.
//!
//! A command answers with the events it wrote, from which a caller takes the revision to read its own writes (see
//! [`Holder::wait_for`]), as `CommandAnswer` of the kit's `httpapi` does. The queries are the functions of
//! [`crate::queries`] on the views of [`Holder::received_offers`], [`Holder::holder_credentials`] and
//! [`Holder::presentations`].

use crate::error::{CredentialError, OfferError, PresentationError};
use crate::holder_credential::{add_credential, AddCredential, HolderCredential, HolderCredentialEvent};
use crate::presentation::{create_presentation, CreatePresentation, Presentation, PresentationEvent};
use crate::projections::{HolderCredentials, Presentations, ReceivedOffers};
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    AcceptCredentialOffer, CredentialResponseReceived, ReceiveCredentialOffer, ReceivedOfferDecider,
    ReceivedOfferEvent, RejectCredentialOffer, SendCredentialRequest,
};
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use crate::Id;
use agent_holder::services::HolderServices;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    decode, wait_caught_up, wait_for_written, CancellationToken, CaughtUpError, Decider, Event as _, EventSchema,
    Events, ExecuteError, NotCaughtUp, ProjectionOptions, ProjectionRun, RegisterSchemasError, Revisioned, Store,
    Subjects,
};
use std::convert::Infallible;
use std::fmt;

/// The client of the database the holder context runs on.
pub use architecturekit::eventsourcingdb::Client;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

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

/// Why the holder context did not start.
#[derive(Debug)]
pub enum StartError {
    /// The schemas could not be registered.
    RegisterSchemas(RegisterSchemasError),
    /// A read model could not be built.
    CaughtUp(CaughtUpError),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegisterSchemas(error) => error.fmt(f),
            Self::CaughtUp(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StartError {}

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

/// Why accepting an offer failed, and what it wrote before, by read model.
#[derive(Debug)]
pub struct AcceptFailure<E> {
    pub error: AcceptError<E>,
    pub written: Accepted,
}

/// A step of the accept flow after the offer was accepted, which a caller checks before it is taken (see
/// [`Holder::accept_credential_offer_checked`]).
#[derive(Debug, Clone)]
pub enum AcceptStep {
    /// The credential request (`request-credential-after-acceptance`).
    RequestCredential,
    /// Keeping the credentials received (`keep-received-credentials`), before the first of them is added.
    KeepReceivedCredentials,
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
    pub received_offers: Arc<ReceivedOffers>,
    pub holder_credentials: Arc<HolderCredentials>,
    pub presentations: Arc<Presentations>,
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
        let store = Store::builder(client, source).build();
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
                send_credential_request: send_credential_request(Arc::clone(&services), || {
                    uuid::Uuid::new_v4().to_string()
                }),
                reject_credential_offer: reject_credential_offer(),
                add_credential: add_credential(Arc::clone(&services)),
                create_presentation: create_presentation(services, chrono::Utc::now),
            },
            received_offers,
            holder_credentials,
            presentations,
            token,
            runs,
        };
        wait_caught_up(&holder.runs.iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(holder)
    }

    /// The runs of the projections, for health checks.
    #[must_use]
    pub fn runs(&self) -> &[ProjectionRun] {
        &self.runs
    }

    /// Stops the projections.
    pub fn stop(&self) {
        self.token.cancel();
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
            .store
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
            .store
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

        if let Err(error) = check(AcceptStep::KeepReceivedCredentials).await {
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
                // A generated UUID, which is always an `Id`.
                let Ok(holder_credential_id) = Id::new(received.holder_credential_id) else {
                    continue;
                };
                let command = AddCredential {
                    holder_credential_id,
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
        self.store.execute(&self.deciders.add_credential, command).await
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
        self.store.execute(&self.deciders.create_presentation, command).await
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
