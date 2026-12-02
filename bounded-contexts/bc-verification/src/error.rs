//! The errors the deciders refuse a command with. The variants and messages of `agent_verification` are kept, since
//! the invariants of the model name them, but for the detail of a refused response, which is no part of the message:
//! it can carry the nonce of the request and values of the response, which are not logged. [`AuthorizationRequestError::detail`]
//! gives it. `TooLarge` is a refusal `agent_verification` did not make, documented in
//! `model/verification/BEHAVIOUR-CHANGES.md`. Every refusal is of the category `Domain`.

use architecturekit::{Categorized, Category};
use thiserror::Error;

/// Why an authorization request refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum AuthorizationRequestError {
    #[error("Missing Authorization Request error")]
    MissingAuthorizationRequest,
    #[error("Failed to sign Authorization Request: {0}")]
    AuthorizationRequestSigningError(String),
    /// The detail is not part of the message.
    #[error("Invalid SIOPv2 Authorization Response")]
    InvalidSIOPv2AuthorizationResponse(String),
    /// The detail is not part of the message.
    #[error("Invalid OID4VP Authorization Response")]
    InvalidOID4VPAuthorizationResponse(String),
    /// An event of the command would exceed the size limit of an event.
    #[error("The authorization request is too large to be kept")]
    TooLarge,
}

impl AuthorizationRequestError {
    /// What was wrong with a refused response, or why signing failed; `None` for the other refusals. A response's detail
    /// can carry the nonce of the request and values of the response: it is logged only as a sensitive value.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::AuthorizationRequestSigningError(detail)
            | Self::InvalidSIOPv2AuthorizationResponse(detail)
            | Self::InvalidOID4VPAuthorizationResponse(detail) => Some(detail),
            Self::MissingAuthorizationRequest | Self::TooLarge => None,
        }
    }
}

impl Categorized for AuthorizationRequestError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}
