//! Who may do what in the holder context: the [`Access`] every use case of [`crate::api`] runs with, the names of
//! its queries for authorization, and the [`HolderError`] the use cases fail with.
//!
//! The use cases check the access at the same points as the HTTP handlers of the `cqrs-es` implementation did, with
//! the same operation names, including the internal steps of the accept flow, which run as [`Caller::Internal`].

use crate::error::{CredentialError, OfferError, PresentationError};
use eventsourcingdb::WriteRefusal;
use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, Caller, QueryOperation,
};
use std::error::Error;
use std::sync::Arc;

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// The queries of the holder context, by the operation names authorization rules use for them.
pub mod queries {
    use shared_kernel::authorization::QueryOperation;

    /// `get-holder-offer-by-id`.
    pub struct ReceivedOffer;
    /// `get-all-holder-credential-offers`.
    pub struct ReceivedOffers;
    /// `get-holder-credential-by-id`.
    pub struct HolderCredential;
    /// `get-all-holder-credentials`.
    pub struct HolderCredentials;
    /// `get-holder-presentation-by-id` and `get-signed-holder-presentation`.
    pub struct Presentation;
    /// `get-all-holder-presentations`.
    pub struct Presentations;

    impl QueryOperation for ReceivedOffer {
        const OPERATION_NAME: &'static str = "holder.offers.get";
    }

    impl QueryOperation for ReceivedOffers {
        const OPERATION_NAME: &'static str = "holder.offers.list";
    }

    impl QueryOperation for HolderCredential {
        const OPERATION_NAME: &'static str = "holder.credentials.get";
    }

    impl QueryOperation for HolderCredentials {
        const OPERATION_NAME: &'static str = "holder.credentials.list";
    }

    impl QueryOperation for Presentation {
        const OPERATION_NAME: &'static str = "holder.presentations.get";
    }

    impl QueryOperation for Presentations {
        const OPERATION_NAME: &'static str = "holder.presentations.list";
    }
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

    /// Checks whether the caller may execute the command named `operation_name` on `aggregate_id`, as `cqrs-es`'s
    /// command handler does.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_command(&self, aggregate_id: &str, operation_name: &'static str) -> Result<(), HolderError> {
        agent_shared::handlers::authorize_command_operation(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            operation_name,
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
        agent_shared::handlers::authorize_query::<V>(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            resource_id,
        )
        .await
        .map_err(HolderError::Authorization)
    }
}

/// Why a use case of [`crate::api`] failed. The HTTP layer answers each with a status code and problem type.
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
    /// A resource the request names does not exist.
    #[error("Not found")]
    NotFound,
    /// The result of a successful command is missing from the events it wrote, which cannot happen.
    #[error("The result of the command is missing")]
    MissingResult,
    #[error(transparent)]
    Store(StoreError),
}

/// A failure of the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The command lost a race with another write to the same aggregate. Nothing was written.
    #[error("Aggregate conflict")]
    Conflict,
    /// The store could not be reached.
    #[error("Database connection error: {0}")]
    Unavailable(BoxError),
    /// The database refused the write because it accepts no further events. Nothing was written.
    #[error("Database accepts no further events: {0}")]
    WritesRefused(WriteRefusal),
    #[error("Unexpected error: {0}")]
    Unexpected(BoxError),
    /// An event read failed its verification.
    #[error("Event could not be verified: {0}")]
    Unverified(BoxError),
    /// The write may or may not have been stored.
    #[error("Outcome unknown: {0}")]
    OutcomeUnknown(BoxError),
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
