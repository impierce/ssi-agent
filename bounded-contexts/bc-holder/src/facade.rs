//! A small application facade: executes the commands of the holder context through an `ArchitectureKit` [`Store`],
//! keeps the read models up to date with projections, and answers the queries. It stands where `HolderState` and
//! the holder handlers of `agent_api_http` stand today.

use crate::error::Refusal;
use crate::holder_credential::{add_credential, AddCredential, HolderCredential, HolderCredentialEvent};
use crate::presentation::{create_presentation, CreatePresentation, Presentation, PresentationEvent};
use crate::projections::{HolderCredentials, Presentations, ReceivedOffers};
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    AcceptCredentialOffer, ReceiveCredentialOffer, ReceivedOffer, ReceivedOfferDecider, ReceivedOfferEvent,
    RejectCredentialOffer, SendCredentialRequest,
};
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use crate::{Dependencies, Id};
use agent_holder::credential::error::CredentialError;
use agent_holder::offer::aggregate::{Offer as ReceivedOfferView, OfferCredential};
use agent_holder::offer::error::OfferError;
use agent_holder::presentation::error::PresentationError;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_for_written, CancellationToken, Command, Decider, EventSchema, Events, ExecuteError, NotCaughtUp,
    ProjectionOptions, ProjectionRun, RegisterSchemasError, Revisioned, State, Store, SubjectScheme, Subjects,
};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// How long a command waits for the read model it changed, so that a query right after it sees its events.
const READ_YOUR_WRITES: Duration = Duration::from_secs(5);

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

/// Why a command of the facade failed.
#[derive(Debug)]
pub enum HolderError<D> {
    /// The decider refused the command, or the store failed.
    Execute(ExecuteError<D>),
    /// The command succeeded, but the read model did not show it in time.
    NotCaughtUp(NotCaughtUp<Infallible>),
}

impl<D: fmt::Debug> fmt::Display for HolderError<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Execute(error) => write!(f, "{error:?}"),
            Self::NotCaughtUp(error) => error.fmt(f),
        }
    }
}

/// Why accepting an offer failed: at one of its three steps.
#[derive(Debug)]
pub enum AcceptError {
    Offer(HolderError<Refusal<OfferError>>),
    Credential(HolderError<Refusal<CredentialError>>),
}

struct Deciders {
    receive_credential_offer: ReceivedOfferDecider<ReceiveCredentialOffer>,
    accept_credential_offer: ReceivedOfferDecider<AcceptCredentialOffer>,
    send_credential_request: ReceivedOfferDecider<SendCredentialRequest>,
    reject_credential_offer: ReceivedOfferDecider<RejectCredentialOffer>,
    add_credential: Decider<AddCredential, HolderCredential, Refusal<CredentialError>>,
    create_presentation: Decider<CreatePresentation, Presentation, Refusal<PresentationError>>,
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

fn tree(scheme: &SubjectScheme) -> Subjects {
    Subjects::tree(scheme.root())
}

impl Holder {
    /// Registers the schemas of the events and starts the projections, which rebuild the read models from the first
    /// event on. The store must not retry conflicts (see [`Dependencies`]); its source is the public URL of the
    /// `UniCore` instance.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered.
    pub async fn start(store: Store, dependencies: &Dependencies) -> Result<Self, RegisterSchemasError> {
        store.register_schemas(schemas()).await?;
        let token = CancellationToken::new();
        let received_offers = Arc::new(ReceivedOffers::default());
        let holder_credentials = Arc::new(HolderCredentials::default());
        let presentations = Arc::new(Presentations::default());
        let runs = vec![
            store.start_projection(
                tree(&RECEIVED_OFFERS),
                received_offers.clone(),
                token.clone(),
                ProjectionOptions::named("holder-received-offers"),
            ),
            store.start_projection(
                tree(&HOLDER_CREDENTIALS),
                holder_credentials.clone(),
                token.clone(),
                ProjectionOptions::named("holder-credentials"),
            ),
            store.start_projection(
                tree(&PRESENTATIONS),
                presentations.clone(),
                token.clone(),
                ProjectionOptions::named("holder-presentations"),
            ),
        ];
        Ok(Self {
            store,
            deciders: Deciders {
                receive_credential_offer: receive_credential_offer(dependencies),
                accept_credential_offer: accept_credential_offer(dependencies),
                send_credential_request: send_credential_request(dependencies),
                reject_credential_offer: reject_credential_offer(),
                add_credential: add_credential(dependencies),
                create_presentation: create_presentation(dependencies),
            },
            received_offers,
            holder_credentials,
            presentations,
            token,
            runs,
        })
    }

    /// Stops the projections.
    pub fn stop(&self) {
        self.token.cancel();
    }

    /// Executes `command` and waits until `view` shows its events.
    async fn execute<C, S, D, V>(
        &self,
        decider: &Decider<C, S, D>,
        command: C,
        view: &V,
    ) -> Result<Vec<StoredEvent>, HolderError<D>>
    where
        C: Command + Clone,
        S: State,
        V: Revisioned<Error = Infallible>,
    {
        let written = self
            .store
            .execute(decider, command)
            .await
            .map_err(HolderError::Execute)?;
        wait_for_written(view, &written, READ_YOUR_WRITES)
            .await
            .map_err(HolderError::NotCaughtUp)?;
        Ok(written)
    }

    /// `receive-credential-offer`, from the public credential offer endpoint.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn receive_credential_offer(
        &self,
        command: ReceiveCredentialOffer,
    ) -> Result<ReceivedOfferView, HolderError<Refusal<OfferError>>> {
        let id = command.received_offer_id.clone();
        self.execute(
            &self.deciders.receive_credential_offer,
            command,
            &self.received_offers.view,
        )
        .await?;
        Ok(self.received_offers.get(id.as_str()).await.unwrap_or_default())
    }

    /// `POST /holder/offers/{offer_id}/accept`, as is: accepts the offer, then, within the same call, requests its
    /// credential (`request-credential-after-acceptance`) and adds every credential received
    /// (`keep-received-credentials`). Nothing resumes a call that fails halfway.
    ///
    /// # Errors
    ///
    /// If the offer was never received, or one of the commands fails.
    pub async fn accept_credential_offer(&self, received_offer_id: Id) -> Result<ReceivedOfferView, AcceptError> {
        let offers = &self.received_offers;
        if offers.get(received_offer_id.as_str()).await.is_none() {
            return Err(AcceptError::Offer(HolderError::Execute(ExecuteError::Decider(
                Refusal(OfferError::MissingCredentialOfferError),
            ))));
        }
        self.execute(
            &self.deciders.accept_credential_offer,
            AcceptCredentialOffer {
                received_offer_id: received_offer_id.clone(),
            },
            &offers.view,
        )
        .await
        .map_err(AcceptError::Offer)?;
        self.execute(
            &self.deciders.send_credential_request,
            SendCredentialRequest {
                received_offer_id: received_offer_id.clone(),
            },
            &offers.view,
        )
        .await
        .map_err(AcceptError::Offer)?;

        let credentials = offers
            .get(received_offer_id.as_str())
            .await
            .map(|offer| offer.credentials)
            .unwrap_or_default();
        for OfferCredential {
            holder_credential_id,
            credential,
        } in credentials
        {
            // A generated UUID, which is always an `Id`.
            let Ok(holder_credential_id) = Id::new(holder_credential_id) else {
                continue;
            };
            self.add_credential(AddCredential {
                holder_credential_id,
                received_offer_id: Some(received_offer_id.to_string()),
                credential,
            })
            .await
            .map_err(AcceptError::Credential)?;
        }
        Ok(offers.get(received_offer_id.as_str()).await.unwrap_or_default())
    }

    /// `reject-credential-offer`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn reject_credential_offer(
        &self,
        received_offer_id: Id,
    ) -> Result<ReceivedOfferView, HolderError<Refusal<OfferError>>> {
        self.execute(
            &self.deciders.reject_credential_offer,
            RejectCredentialOffer {
                received_offer_id: received_offer_id.clone(),
            },
            &self.received_offers.view,
        )
        .await?;
        Ok(self
            .received_offers
            .get(received_offer_id.as_str())
            .await
            .unwrap_or_default())
    }

    /// `add-credential`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn add_credential(&self, command: AddCredential) -> Result<(), HolderError<Refusal<CredentialError>>> {
        self.execute(&self.deciders.add_credential, command, &self.holder_credentials.view)
            .await
            .map(|_| ())
    }

    /// `create-presentation`.
    ///
    /// # Errors
    ///
    /// If the command fails.
    pub async fn create_presentation(
        &self,
        command: CreatePresentation,
    ) -> Result<(), HolderError<Refusal<PresentationError>>> {
        self.execute(&self.deciders.create_presentation, command, &self.presentations.view)
            .await
            .map(|_| ())
    }

    /// The state of a received offer as its deciders see it, read from the events.
    ///
    /// # Errors
    ///
    /// If the events cannot be read.
    pub async fn load_received_offer(&self, id: &Id) -> Result<ReceivedOffer, architecturekit::LoadError> {
        self.store.load(&RECEIVED_OFFERS.build(&[id])).await
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
