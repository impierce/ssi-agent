//! The errors the deciders refuse a command with. The variants and messages of the `cqrs-es` implementation are kept,
//! since the invariants of the model name them; the variants added by this crate (`AlreadyRegistered`,
//! `AlreadyCreated`, `NotFound`, `AlreadyIssued`, `TooLarge`, `ResponseToAnotherRequest`) are refusals the
//! implementation before it did not make, documented in `model/authorization/BEHAVIOUR-CHANGES.md`. Each enum
//! implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
use thiserror::Error;

/// Why a client refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum ClientError {
    #[error("The client is already registered")]
    AlreadyRegistered,
    /// The event of the registration would exceed the size limit of an event.
    #[error("The client is too large to be kept")]
    TooLarge,
}

/// Why an `OAuth2` authorization request refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum OAuth2AuthorizationRequestError {
    #[error("Failed to create OpenID4VP presentation request: {0}")]
    OpenID4VpCreationError(String),
    #[error("Failed to verify OpenID4VP presentation response: {0}")]
    OpenID4VpVerificationError(String),
    /// The response is no answer to the `OpenID4VP` request of the request: its `state` is another, or the request has
    /// none.
    #[error("The OpenID4VP response does not answer the OpenID4VP request of the authorization request")]
    ResponseToAnotherRequest,
    #[error("Consent has already been given or denied")]
    ConsentAlreadyDecided,
    #[error("The authorization request already exists")]
    AlreadyCreated,
    #[error("There is no such authorization request")]
    NotFound,
    /// The event of the request would exceed the size limit of an event.
    #[error("The authorization request is too large to be kept")]
    TooLarge,
}

/// Why an authorization code refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum AuthorizationCodeError {
    #[error("Authorization code has already been redeemed")]
    RedeemedAuthorizationCodeError,
    #[error("Authorization code has expired")]
    ExpiredAuthorizationCodeError,
    #[error("Invalid client ID provided")]
    InvalidClientIdError,
    #[error("Invalid redirect URI provided")]
    InvalidRedirectUriError,
    #[error("Missing code verifier for PKCE")]
    MissingCodeVerifierError,
    #[error("Invalid code verifier provided for PKCE")]
    InvalidCodeVerifierError,
    #[error("The authorization code already exists")]
    AlreadyCreated,
    #[error("There is no such authorization code")]
    NotFound,
    /// The event of the code would exceed the size limit of an event.
    #[error("The authorization code is too large to be kept")]
    TooLarge,
}

/// Why an access token refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum AccessTokenError {
    #[error("The access token is already issued")]
    AlreadyIssued,
    /// The event of the token would exceed the size limit of an event.
    #[error("The access token is too large to be kept")]
    TooLarge,
}

macro_rules! domain {
    ($($error:ty),*) => {
        $(impl Categorized for $error {
            fn category(&self) -> Option<Category> {
                Some(Category::Domain)
            }
        })*
    };
}

domain!(
    ClientError,
    OAuth2AuthorizationRequestError,
    AuthorizationCodeError,
    AccessTokenError
);
