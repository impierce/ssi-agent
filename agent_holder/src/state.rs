use agent_shared::application_state::{CommandHandler, CqrsComponentBuilder};
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, QueryOperation};
use shared_kernel::event_bus::EventBusHandle;
use shared_kernel::view_repository::DynViewRepository;
use std::sync::Arc;

use crate::credential::aggregate::Credential;
use crate::credential::queries::all_credentials::AllHolderCredentialsView;
use crate::credential::queries::HolderCredentialView;
use crate::offer::aggregate::Offer;
use crate::offer::queries::all_offers::AllReceivedOffersView;
use crate::offer::queries::ReceivedOfferView;
use crate::port::HolderPort;
use crate::presentation::aggregate::Presentation;
use crate::presentation::views::all_presentations::AllPresentationsView;
use crate::presentation::views::PresentationView;

impl QueryOperation for HolderCredentialView {
    const OPERATION_NAME: &'static str = "holder.credentials.get";
}

impl QueryOperation for AllHolderCredentialsView {
    const OPERATION_NAME: &'static str = "holder.credentials.list";
}

impl QueryOperation for PresentationView {
    const OPERATION_NAME: &'static str = "holder.presentations.get";
}

impl QueryOperation for AllPresentationsView {
    const OPERATION_NAME: &'static str = "holder.presentations.list";
}

impl QueryOperation for ReceivedOfferView {
    const OPERATION_NAME: &'static str = "holder.offers.get";
}

impl QueryOperation for AllReceivedOffersView {
    const OPERATION_NAME: &'static str = "holder.offers.list";
}

/// What the HTTP API holds of the holder context: the port it calls, and the checker that authorizes each call. A
/// deployment replaces the checker after start by cloning the state and assigning `authorization_checker`.
#[derive(Clone)]
pub struct HolderState {
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub holder: Arc<dyn HolderPort>,
}

impl HolderState {
    /// The state of `holder`, which allows every caller until the checker is replaced.
    #[must_use]
    pub fn new(holder: Arc<dyn HolderPort>) -> Self {
        Self {
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            holder,
        }
    }
}

/// The holder context on `cqrs-es`: the command handlers and view repositories of its aggregates. It implements
/// [`HolderPort`] in `crate::cqrs_holder`.
#[derive(Clone)]
pub struct CqrsHolder {
    pub command: CommandHandlers,
    pub query: Queries,
}

/// The command handlers are used to execute commands on the aggregates.
#[derive(Clone)]
pub struct CommandHandlers {
    pub credential: CommandHandler<Credential>,
    pub presentation: CommandHandler<Presentation>,
    pub offer: CommandHandler<Offer>,
}

/// This type is used to define the queries that are used to query the view repositories. We make use of `dyn` here, so
/// that any type of repository that implements the `ViewRepository` trait can be used, but the corresponding `View` and
/// `Aggregate` types must be the same.
pub type Queries = ViewRepositories<
    dyn DynViewRepository<HolderCredentialView, Credential>,
    dyn DynViewRepository<AllHolderCredentialsView, Credential>,
    dyn DynViewRepository<PresentationView, Presentation>,
    dyn DynViewRepository<AllPresentationsView, Presentation>,
    dyn DynViewRepository<ReceivedOfferView, Offer>,
    dyn DynViewRepository<AllReceivedOffersView, Offer>,
>;

pub struct ViewRepositories<C1, C2, P1, P2, O1, O2>
where
    C1: DynViewRepository<HolderCredentialView, Credential> + ?Sized,
    C2: DynViewRepository<AllHolderCredentialsView, Credential> + ?Sized,
    P1: DynViewRepository<PresentationView, Presentation> + ?Sized,
    P2: DynViewRepository<AllPresentationsView, Presentation> + ?Sized,
    O1: DynViewRepository<ReceivedOfferView, Offer> + ?Sized,
    O2: DynViewRepository<AllReceivedOffersView, Offer> + ?Sized,
{
    pub holder_credential: Arc<C1>,
    pub all_holder_credentials: Arc<C2>,
    pub presentation: Arc<P1>,
    pub all_presentations: Arc<P2>,
    pub received_offer: Arc<O1>,
    pub all_received_offers: Arc<O2>,
}

impl Clone for Queries {
    fn clone(&self) -> Self {
        ViewRepositories {
            holder_credential: self.holder_credential.clone(),
            all_holder_credentials: self.all_holder_credentials.clone(),
            presentation: self.presentation.clone(),
            all_presentations: self.all_presentations.clone(),
            received_offer: self.received_offer.clone(),
            all_received_offers: self.all_received_offers.clone(),
        }
    }
}

/// Constructs the CQRS components and initializes the state for the Holder bounded context on `cqrs-es`.
///
/// Registers command handlers and view repositories for held credentials, presentations,
/// and received credential offers using the provided [`CqrsComponentBuilder`].
pub async fn holder_state<CCB: CqrsComponentBuilder>(
    builder: &CCB,
    services: Arc<crate::services::HolderServices>,
    event_bus: &EventBusHandle,
) -> HolderState {
    HolderState::new(Arc::new(cqrs_holder(builder, services, event_bus).await))
}

/// Constructs the CQRS components of the Holder bounded context.
pub async fn cqrs_holder<CCB: CqrsComponentBuilder>(
    builder: &CCB,
    services: Arc<crate::services::HolderServices>,
    _event_bus: &EventBusHandle,
) -> CqrsHolder {
    let (holder_credential_command_handler, holder_credential, all_holder_credentials) = builder
        .commands_and_queries::<Credential, Credential, AllHolderCredentialsView>(services.clone(), vec![])
        .await;

    let (presentation_command_handler, presentation, all_presentations) = builder
        .commands_and_queries::<Presentation, Presentation, AllPresentationsView>(services.clone(), vec![])
        .await;

    let (received_offer_command_handler, received_offer, all_received_offers) = builder
        .commands_and_queries::<Offer, Offer, AllReceivedOffersView>(services.clone(), vec![])
        .await;

    CqrsHolder {
        command: CommandHandlers {
            credential: holder_credential_command_handler,
            presentation: presentation_command_handler,
            offer: received_offer_command_handler,
        },
        query: ViewRepositories {
            holder_credential,
            all_holder_credentials,
            presentation,
            all_presentations,
            received_offer,
            all_received_offers,
        },
    }
}
