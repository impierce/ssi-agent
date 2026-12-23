//! Why a use case of the facade failed, one enum per route as the services of the context had them, with their
//! variants and messages, so that the routes answer as before. The variants added by this crate (`TooLarge`, `Store`)
//! are failures of `EventSourcingDB`, documented in `model/authorization/BEHAVIOUR-CHANGES.md`.

use eventsourcingdb::StoreFailure;
use thiserror::Error;

// TODO: improve error handling
#[derive(Debug, Error)]
pub enum PushedAuthorizationError {
    #[error("Invalid client ID")]
    InvalidClientIdError,
    #[error("Invalid redirect URI")]
    InvalidRedirectUriError,
    #[error("Invalid response type")]
    InvalidResponseTypeError,
    #[error("Missing code challenge")]
    MissingCodeChallengeError,
    #[error("Invalid code challenge method")]
    InvalidCodeChallengeMethodError,
    /// The request would exceed the size limit of an event.
    #[error("The authorization request is too large to be kept")]
    TooLarge,
    #[error("Internal error: {0}")]
    Internal(String),
    #[error(transparent)]
    Store(StoreFailure),
}

// TODO: improve error handling
#[derive(Debug, Error)]
pub enum InteractiveAuthorizationError {
    #[error("Invalid client ID")]
    InvalidClientIdError,
    #[error("Invalid redirect URI")]
    InvalidRedirectUriError,
    #[error("Invalid response type")]
    InvalidResponseTypeError,
    #[error("Missing code challenge")]
    MissingCodeChallengeError,
    #[error("Invalid code challenge method")]
    InvalidCodeChallengeMethodError,
    #[error("Request not found or expired")]
    RequestNotFound,
    #[error("Expired authorization request")]
    ExpiredAuthorizationRequestError,
    #[error("Missing redirect URI")]
    MissingRedirectUriError,
    #[error("Missing `openid4vp_response` in the request")]
    MissingOpenId4VPResponseError,
    #[error("Invalid `openid4vp_response`: {0}")]
    InvalidOpenId4VPResponseError(String),
    #[error("Unsupported interaction types: {0}")]
    UnsupportedInteractionTypesError(String),
    /// The request would exceed the size limit of an event.
    #[error("The authorization request is too large to be kept")]
    TooLarge,
    /// The creation of an interactive request conflicted with another write, its own or that of its `OpenID4VP`
    /// request; nothing of the request is recorded, and trying again may pass.
    #[error("The authorization request conflicted with another write")]
    Conflict,
    #[error("Internal error: {0}")]
    Internal(String),
    #[error(transparent)]
    Store(StoreFailure),
}

// TODO: improve error handling
#[derive(Debug, Error)]
pub enum OAuth2AuthorizationError {
    #[error("Request not found or expired")]
    RequestNotFound,
    #[error("Expired authorization request")]
    ExpiredAuthorizationRequestError,
    #[error("Invalid client ID")]
    InvalidClientIdError,
    #[error("Missing redirect URI")]
    MissingRedirectUriError,
    #[error("The client is not registered, or the redirect URI is not one of its registered redirect URIs")]
    UnauthorizedClient,
    #[error("Internal error: {0}")]
    Internal(String),
    #[error(transparent)]
    Store(StoreFailure),
}

// TODO: improve error handling
#[derive(Debug, Error)]
pub enum ConsentQueryError {
    #[error("Request not found or expired")]
    RequestNotFound,
    #[error("Client not found")]
    ClientNotFound,
    #[error("Internal error: {0}")]
    Internal(String),
}

// TODO: improve error handling
#[derive(Debug, Error)]
pub enum ConsentError {
    #[error("Request not found or expired")]
    RequestNotFound,
    #[error("Client not found")]
    ClientNotFound,
    #[error("The authorization request belongs to another client")]
    ClientMismatch,
    #[error("Consent has already been given or denied")]
    ConsentAlreadyDecided,
    #[error("Internal error: {0}")]
    Internal(String),
    #[error(transparent)]
    Store(StoreFailure),
}

#[derive(Debug, Error)]
pub enum TokenIssuanceError {
    #[error("Invalid client ID")]
    InvalidClientIdError,
    #[error("Invalid authorization code: {0}")]
    InvalidAuthorizationCodeError(String),
    #[error("Missing authorization code")]
    MissingAuthorizationCodeError,

    #[error("Transaction code is missing.")]
    MissingTxCodeError,
    #[error("Wrong transaction code provided.")]
    InvalidTxCodeError,
    #[error("TxCode not requested but provided.")]
    UnrequestedTxCodeError,
    #[error("Pre-Authorized Code is invalid.")]
    InvalidPreAuthorizedCodeError,
    #[error("Public offer is inactive or deleted.")]
    InactivePublicOfferError,

    #[error("Internal error: {0}")]
    Internal(String),
    #[error(transparent)]
    Store(StoreFailure),
}

/// Why the client of the instance could not be registered at start.
#[derive(Debug, Error)]
pub enum RegistrationError {
    #[error(transparent)]
    Authorization(shared_kernel::authorization::AuthorizationError),
    #[error(transparent)]
    Client(crate::error::ClientError),
    #[error(transparent)]
    Store(StoreFailure),
}
