//! The errors the deciders refuse a command with. The invariants of the model name the variants, as in
//! `OfferError::MissingCredentialOfferError`, and the HTTP API answers with the messages, which are those of the
//! `cqrs-es` implementation this crate replaced. Variants it did not have are refusals it did not make, each
//! documented in `model/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`], so that the kit tells a refusal
//! apart from a failure.

use architecturekit::{Categorized, Category};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OfferError {
    #[error("The Credential Offer could not be retrieved from the `credential_offer_uri`")]
    CredentialOfferByReferenceRetrievalError,
    #[error("The Credential Issuer Metadata could not be retrieved")]
    CredentialIssuerMetadataRetrievalError,
    #[error("The Credential Offer has already been accepted and cannot be rejected anymore")]
    CredentialOfferStatusNotPendingError,
    #[error("The Credential Offer is missing")]
    MissingCredentialOfferError,
    #[error("The Authorization Server Metadata could not be retrieved")]
    AuthorizationServerMetadataRetrievalError,
    #[error("The pre-authorized code is missing from the Credential Offer")]
    MissingPreAuthorizedCodeError,
    #[error("The Authorization Server Metadata is missing the `token_endpoint` parameter")]
    MissingTokenEndpointError,
    #[error("An error occurred while requesting the access token")]
    TokenResponseError,
    #[error("The Credential Offer has not been accepted yet")]
    CredentialOfferStatusNotAcceptedError,
    #[error("The Token Response is missing from the Credential Offer")]
    MissingTokenResponseError,
    #[error("The Credential Configurations are missing from the Credential Offer")]
    MissingCredentialConfigurationsError,
    #[error("The Credential Configuration is missing from the Credential Configurations")]
    MissingCredentialConfigurationError,
    #[error("An error occurred while requesting the credentials")]
    CredentialResponseError,
    #[error("Deferred Credential Responses are not supported")]
    UnsupportedDeferredCredentialResponseError,
    #[error("Batch Credential Request are not supported")]
    BatchCredentialRequestError,
    #[error("Only credential JWTs and `vc+sd-jwt` credentials are supported")]
    UnsupportedCredentialFormatError,
    #[error("The received credential is invalid: {0}")]
    InvalidCredentialError(String),
    #[error("A Credential Offer has already been received under this ID")]
    CredentialOfferAlreadyReceivedError,
    #[error(
        "The Credential Offer has been rejected or its credentials have been received, and cannot be accepted anymore"
    )]
    CredentialOfferNotAcceptableError,
    #[error("The received credential is too large to be kept")]
    CredentialTooLargeError,
    #[error("The Credential Offer is too large to be kept")]
    CredentialOfferTooLargeError,
    #[error("The Token Response is too large to be kept")]
    TokenResponseTooLargeError,
}

/// - `Domain`: the offer or what the issuer offers or sends does not allow it, for example a credential configuration
///   the issuer's metadata does not list; asking again unchanged will not help. `InvalidCredentialError` is `Domain`
///   also where the issuer key of a `vc+sd-jwt` credential could not be resolved, as for `CredentialError`.
/// - `Transient`: the issuer could not be reached before anything was exchanged with it; asking again may help.
/// - none: the token or credential request failed after it was sent; the issuer may have redeemed the
///   pre-authorized code or issued the credential, so asking again may not work the same way.
/// - `Permanent`: the state of the offer lacks what receiving and accepting it always record.
impl Categorized for OfferError {
    fn category(&self) -> Option<Category> {
        match self {
            Self::CredentialOfferStatusNotPendingError
            | Self::MissingCredentialOfferError
            | Self::MissingPreAuthorizedCodeError
            | Self::MissingTokenEndpointError
            | Self::CredentialOfferStatusNotAcceptedError
            | Self::UnsupportedDeferredCredentialResponseError
            | Self::BatchCredentialRequestError
            | Self::UnsupportedCredentialFormatError
            | Self::InvalidCredentialError(_)
            | Self::CredentialOfferAlreadyReceivedError
            | Self::CredentialOfferNotAcceptableError
            | Self::CredentialTooLargeError
            | Self::CredentialOfferTooLargeError
            | Self::TokenResponseTooLargeError
            | Self::MissingCredentialConfigurationError => Some(Category::Domain),
            Self::CredentialOfferByReferenceRetrievalError
            | Self::CredentialIssuerMetadataRetrievalError
            | Self::AuthorizationServerMetadataRetrievalError => Some(Category::Transient),
            Self::TokenResponseError | Self::CredentialResponseError => None,
            Self::MissingTokenResponseError | Self::MissingCredentialConfigurationsError => Some(Category::Permanent),
        }
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    #[error("Failed to decode the credential as a JWT or a `vc+sd-jwt` credential")]
    CredentialDecodingError,
    #[error("Credential invalid: {0}")]
    InvalidCredential(String),
    #[error("Credential status invalid")]
    InvalidCredentialStatus,
    #[error("The credential is too large to be kept")]
    CredentialTooLarge,
}

/// Every variant is categorised `Domain`, as a refusal of the credential handed in. `InvalidCredential` is one too
/// when the issuer key of a `vc+sd-jwt` credential could not be resolved, which may be a network failure, such as a
/// `did:web` document that could not be fetched: the validator reports every failure to resolve a key alike
/// (`model/FINDINGS.md`, section 7). A status list token that cannot be fetched or read is no refusal: the status check
/// is then skipped, with a warning, and the credential is kept.
impl Categorized for CredentialError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum PresentationError {
    #[error("Failed to serialize presentation: {0}")]
    SerializationError(String),
    #[error("Failed to build presentation: {0}")]
    PresentationBuilderError(String),
    #[error("Invalid URL: {0}")]
    InvalidUrlError(String),
    #[error("Missing identifier: {0}")]
    MissingIdentifierError(String),
    #[error("Failed to sign presentation: {0}")]
    SigningError(String),
    #[error("Failed to get a key identifier for signing the presentation")]
    KeyIdError,
    #[error("A presentation holds either credential JWTs or `vc+sd-jwt` credentials, not both")]
    MixedCredentialFormatsError,
    #[error("The presentation is too large to be kept")]
    PresentationTooLargeError,
}

/// Mixing formats and a presentation too large to be kept are refusals; a missing identifier or key is a matter of the configuration; signing may use a
/// remote key manager, which may be reachable later.
impl Categorized for PresentationError {
    fn category(&self) -> Option<Category> {
        match self {
            Self::MixedCredentialFormatsError | Self::PresentationTooLargeError => Some(Category::Domain),
            Self::SigningError(_) => Some(Category::Transient),
            Self::SerializationError(_)
            | Self::PresentationBuilderError(_)
            | Self::InvalidUrlError(_)
            | Self::MissingIdentifierError(_)
            | Self::KeyIdError => Some(Category::Permanent),
        }
    }
}
