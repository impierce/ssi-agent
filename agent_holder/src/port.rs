//! The port of the holder context: what the HTTP layer needs from it, in the language of `model/holder`, the five
//! commands and the seven queries. Two adapters implement it: [`crate::state::CqrsHolder`] on `cqrs-es`, and the
//! facade of `bc-holder` on `EventSourcingDB`.
//!
//! The port lives in `agent_holder` because `bc-holder` depends on this crate: both adapters can implement it here
//! without a dependency cycle, and its answers are the view types of this crate, which are the response types of the
//! HTTP API.
//!
//! Every method takes the [`Access`] it runs with. An adapter checks it at the same points as the HTTP handlers did
//! before the port, with the same operation names, including the internal steps of the accept flow, which run as
//! [`Caller::Internal`].

use crate::credential::{aggregate::Credential, error::CredentialError, signed::SignedCredential};
use crate::offer::{aggregate::Offer, error::OfferError};
use crate::presentation::{aggregate::Presentation, error::PresentationError};
use cqrs_es::{persist::PersistenceError, AggregateError};
use identity_kit::vc::Jwt;
use oid4vci::credential_offer::CredentialOffer;
use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, AuthorizationOperation,
    AuthorizationRequest, Caller, CommandOperation, QueryOperation,
};
use std::error::Error;
use std::sync::Arc;

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// The holder context, as the HTTP layer and the identity context use it.
#[async_trait::async_trait]
pub trait HolderPort: Send + Sync {
    /// `receive-credential-offer` under a new ID, from the public credential offer endpoint.
    async fn receive_credential_offer(
        &self,
        access: &Access,
        credential_offer: CredentialOffer,
    ) -> Result<(), HolderError>;

    /// `accept-credential-offer`, then, as is, the credential request (`request-credential-after-acceptance`) and
    /// the adding of every received credential (`keep-received-credentials`). Answers with the offer after them.
    async fn accept_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<Offer, HolderError>;

    /// `reject-credential-offer`.
    async fn reject_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<(), HolderError>;

    /// `add-credential` under a new ID, without a received offer. Answers with the holder credential.
    async fn add_credential(&self, access: &Access, credential: SignedCredential) -> Result<Credential, HolderError>;

    /// `create-presentation` under a new ID, of the holder credentials `holder_credential_ids` names. Answers with
    /// the presentation, or [`HolderError::NotFound`] if one of the holder credentials does not exist.
    async fn create_presentation(
        &self,
        access: &Access,
        holder_credential_ids: Vec<String>,
    ) -> Result<Presentation, HolderError>;

    /// `get-all-holder-credential-offers`, newest first.
    async fn received_offers(&self, access: &Access) -> Result<Vec<Offer>, HolderError>;

    /// `get-holder-offer-by-id`.
    async fn received_offer(&self, access: &Access, received_offer_id: &str) -> Result<Option<Offer>, HolderError>;

    /// `get-all-holder-credentials`, newest first.
    async fn holder_credentials(&self, access: &Access) -> Result<Vec<Credential>, HolderError>;

    /// `get-holder-credential-by-id`.
    async fn holder_credential(
        &self,
        access: &Access,
        holder_credential_id: &str,
    ) -> Result<Option<Credential>, HolderError>;

    /// `get-all-holder-presentations`, newest first.
    async fn presentations(&self, access: &Access) -> Result<Vec<Presentation>, HolderError>;

    /// `get-holder-presentation-by-id`.
    async fn presentation(&self, access: &Access, presentation_id: &str) -> Result<Option<Presentation>, HolderError>;

    /// `get-signed-holder-presentation`: `None` for an unknown presentation and for one without signed form.
    async fn signed_presentation(&self, access: &Access, presentation_id: &str) -> Result<Option<Jwt>, HolderError>;
}

/// Who calls, and the checker that decides what they may do.
#[derive(Clone)]
pub struct Access {
    authorization_checker: Arc<dyn AuthorizationChecker>,
    caller: Caller,
}

impl Access {
    #[must_use]
    pub fn new(authorization_checker: Arc<dyn AuthorizationChecker>, caller: Caller) -> Self {
        Self {
            authorization_checker,
            caller,
        }
    }

    /// For public protocol endpoints and other contexts, which protocol-specific checks authorize: every operation is
    /// allowed, for [`Caller::Anonymous`].
    #[must_use]
    pub fn public() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Anonymous)
    }

    /// The same checker, for a fixed, trusted continuation of an operation already authorized. The checker must
    /// explicitly permit the operation for [`Caller::Internal`].
    #[must_use]
    pub fn internal(&self) -> Self {
        Self::new(self.authorization_checker.clone(), Caller::Internal)
    }

    #[must_use]
    pub fn authorization_checker(&self) -> Arc<dyn AuthorizationChecker> {
        self.authorization_checker.clone()
    }

    #[must_use]
    pub fn caller(&self) -> Caller {
        self.caller.clone()
    }

    /// Checks whether the caller may execute `command` on `aggregate_id`, as `cqrs-es`'s command handler does.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_command<C: CommandOperation + Sync>(
        &self,
        aggregate_id: &str,
        command: &C,
    ) -> Result<(), HolderError> {
        agent_shared::handlers::authorize_command(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            command,
        )
        .await
        .map_err(HolderError::Authorization)
    }

    /// Checks whether the caller may ask the query of `V`, for `resource_id`, as `cqrs-es`'s query handler does.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_query<V: QueryOperation>(&self, resource_id: Option<&str>) -> Result<(), HolderError> {
        self.authorization_checker
            .is_authorized(&AuthorizationRequest {
                caller: self.caller.clone(),
                operation: AuthorizationOperation::Query {
                    resource_id: resource_id.map(str::to_owned),
                    operation_name: V::OPERATION_NAME,
                },
            })
            .await
            .map_err(HolderError::Authorization)
    }
}

/// Why a command or query of the [`HolderPort`] failed. The HTTP layer answers each with the status code and problem
/// type it answered with before the port.
#[derive(Debug, thiserror::Error)]
pub enum HolderError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    #[error(transparent)]
    Offer(OfferError),
    #[error(transparent)]
    Credential(CredentialError),
    #[error(transparent)]
    Presentation(PresentationError),
    /// Only `bc-holder` refuses it (B-20).
    #[error(
        "The Credential Offer has been rejected or its credentials have been received, and cannot be accepted anymore"
    )]
    OfferNotAcceptable,
    /// Only `bc-holder` refuses it (B-22).
    #[error("A Credential Offer has already been received under this ID")]
    OfferAlreadyReceived,
    /// Only `bc-holder` refuses it (B-27): its event would exceed the size limit of `EventSourcingDB`.
    #[error("The credential is too large to be kept")]
    CredentialTooLarge,
    /// Only `bc-holder` refuses it (B-27): its event would exceed the size limit of `EventSourcingDB`.
    #[error("The presentation is too large to be kept")]
    PresentationTooLarge,
    /// A resource the request names does not exist.
    #[error("Not found")]
    NotFound,
    /// The result of a successful command is missing: on `cqrs-es` from the view after it, on `bc-holder` from the
    /// events it wrote. Neither can happen.
    #[error("The result of the command is missing")]
    MissingResult,
    #[error(transparent)]
    Store(StoreError),
}

/// A failure of the store or of a read model.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The command lost a race with another write to the same aggregate. Nothing was written.
    #[error("Aggregate conflict")]
    Conflict,
    /// The store could not be reached.
    #[error("Database connection error: {0}")]
    Unavailable(BoxError),
    /// Stored events could not be read as events of the context.
    #[error("Deserialization error: {0}")]
    Deserialization(BoxError),
    #[error("Unexpected error: {0}")]
    Unexpected(BoxError),
    /// Only `EventSourcingDB`: an event read failed its verification.
    #[error("Event could not be verified: {0}")]
    Unverified(BoxError),
    /// Only `EventSourcingDB`: the write may or may not have been stored.
    #[error("Outcome unknown: {0}")]
    OutcomeUnknown(BoxError),
}

impl<E: Into<HolderError> + std::error::Error> From<AggregateError<E>> for HolderError {
    fn from(error: AggregateError<E>) -> Self {
        match error {
            AggregateError::UserError(error) => error.into(),
            AggregateError::AggregateConflict => Self::Store(StoreError::Conflict),
            AggregateError::DatabaseConnectionError(error) => Self::Store(StoreError::Unavailable(error)),
            AggregateError::DeserializationError(error) => Self::Store(StoreError::Deserialization(error)),
            AggregateError::UnexpectedError(error) => Self::Store(StoreError::Unexpected(error)),
        }
    }
}

impl From<PersistenceError> for HolderError {
    fn from(error: PersistenceError) -> Self {
        AggregateError::<OfferError>::from(error).into()
    }
}

impl From<OfferError> for HolderError {
    fn from(error: OfferError) -> Self {
        Self::Offer(error)
    }
}

impl From<CredentialError> for HolderError {
    fn from(error: CredentialError) -> Self {
        Self::Credential(error)
    }
}

impl From<PresentationError> for HolderError {
    fn from(error: PresentationError) -> Self {
        Self::Presentation(error)
    }
}
