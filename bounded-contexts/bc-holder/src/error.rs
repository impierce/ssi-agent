//! The errors the deciders refuse a command with. The variants and their messages are those of the error enums of
//! `agent_holder`, since the invariants of the model name them, as in `OfferError::MissingCredentialOfferError`, and
//! the HTTP API answers with the messages. Variants that `agent_holder` does not have are refusals it does not make,
//! each documented in `model/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`], so that the kit and its
//! `httpapi` tell a refusal apart from a failure.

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
        #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
        use OfferError::*;
        match self {
            CredentialOfferStatusNotPendingError
            | MissingCredentialOfferError
            | MissingPreAuthorizedCodeError
            | MissingTokenEndpointError
            | CredentialOfferStatusNotAcceptedError
            | UnsupportedDeferredCredentialResponseError
            | BatchCredentialRequestError
            | UnsupportedCredentialFormatError
            | InvalidCredentialError(_)
            | CredentialOfferAlreadyReceivedError
            | CredentialOfferNotAcceptableError
            | CredentialTooLargeError
            | MissingCredentialConfigurationError => Some(Category::Domain),
            CredentialOfferByReferenceRetrievalError
            | CredentialIssuerMetadataRetrievalError
            | AuthorizationServerMetadataRetrievalError => Some(Category::Transient),
            TokenResponseError | CredentialResponseError => None,
            MissingTokenResponseError | MissingCredentialConfigurationsError => Some(Category::Permanent),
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
        #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
        use PresentationError::*;
        match self {
            MixedCredentialFormatsError | PresentationTooLargeError => Some(Category::Domain),
            SigningError(_) => Some(Category::Transient),
            SerializationError(_)
            | PresentationBuilderError(_)
            | InvalidUrlError(_)
            | MissingIdentifierError(_)
            | KeyIdError => Some(Category::Permanent),
        }
    }
}

/// `presentation_claims` of `agent_holder`, which builds the claims of a presentation, refuses with the error enum of
/// `agent_holder`.
impl From<agent_holder::presentation::error::PresentationError> for PresentationError {
    fn from(error: agent_holder::presentation::error::PresentationError) -> Self {
        use agent_holder::presentation::error::PresentationError as Theirs;
        match error {
            Theirs::SerializationError(reason) => Self::SerializationError(reason),
            Theirs::PresentationBuilderError(reason) => Self::PresentationBuilderError(reason),
            Theirs::InvalidUrlError(reason) => Self::InvalidUrlError(reason),
            Theirs::MissingIdentifierError(reason) => Self::MissingIdentifierError(reason),
            Theirs::SigningError(reason) => Self::SigningError(reason),
            Theirs::KeyIdError => Self::KeyIdError,
            Theirs::MixedCredentialFormatsError => Self::MixedCredentialFormatsError,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_holder::credential::error::CredentialError as TheirCredentialError;
    use agent_holder::offer::error::OfferError as TheirOfferError;
    use agent_holder::presentation::error::PresentationError as TheirPresentationError;

    /// Every variant of `$ours` has the name and the message of the variant of `$theirs`; tuple variants are compared
    /// with the reason `"reason"`.
    macro_rules! same {
        ($ours:ident, $theirs:ident; $($unit:ident),*; $($tuple:ident),*) => {
            $(
                assert_eq!($ours::$unit.to_string(), $theirs::$unit.to_string(), stringify!($unit));
            )*
            $(
                assert_eq!(
                    $ours::$tuple("reason".to_string()).to_string(),
                    $theirs::$tuple("reason".to_string()).to_string(),
                    stringify!($tuple)
                );
            )*
        };
    }

    /// The messages are part of the HTTP API, so they stay those of `agent_holder`.
    #[test]
    fn messages_are_those_of_agent_holder() {
        same!(OfferError, TheirOfferError;
            CredentialOfferByReferenceRetrievalError, CredentialIssuerMetadataRetrievalError,
            CredentialOfferStatusNotPendingError, MissingCredentialOfferError, AuthorizationServerMetadataRetrievalError,
            MissingPreAuthorizedCodeError, MissingTokenEndpointError, TokenResponseError,
            CredentialOfferStatusNotAcceptedError, MissingTokenResponseError, MissingCredentialConfigurationsError,
            MissingCredentialConfigurationError, CredentialResponseError, UnsupportedDeferredCredentialResponseError,
            BatchCredentialRequestError, UnsupportedCredentialFormatError;
            InvalidCredentialError);
        same!(CredentialError, TheirCredentialError;
            CredentialDecodingError, InvalidCredentialStatus;
            InvalidCredential);
        same!(PresentationError, TheirPresentationError;
            KeyIdError, MixedCredentialFormatsError;
            SerializationError, PresentationBuilderError, InvalidUrlError, MissingIdentifierError, SigningError);
    }

    #[test]
    fn takes_over_the_presentation_errors_of_agent_holder() {
        for theirs in [
            TheirPresentationError::SerializationError("reason".to_string()),
            TheirPresentationError::PresentationBuilderError("reason".to_string()),
            TheirPresentationError::InvalidUrlError("reason".to_string()),
            TheirPresentationError::MissingIdentifierError("reason".to_string()),
            TheirPresentationError::SigningError("reason".to_string()),
            TheirPresentationError::KeyIdError,
            TheirPresentationError::MixedCredentialFormatsError,
        ] {
            let (message, debug) = (theirs.to_string(), format!("{theirs:?}"));
            let ours = PresentationError::from(theirs);
            assert_eq!(ours.to_string(), message);
            assert_eq!(format!("{ours:?}"), debug);
        }
    }
}
