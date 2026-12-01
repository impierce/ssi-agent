use agent_holder::credential::error::CredentialError;
use agent_holder::offer::error::OfferError;
use agent_holder::presentation::error::PresentationError;
use architecturekit::{Categorized, Category};
use std::error::Error;
use std::fmt;

/// The error a decider of the holder context refuses a command with: one of the error enums of `agent_holder`,
/// which the model names in its invariants.
///
/// The wrapper exists for the orphan rule alone: [`Categorized`] is foreign, and so are the error enums.
#[derive(Debug, PartialEq)]
pub struct Refusal<E>(pub E);

impl<E> From<E> for Refusal<E> {
    fn from(error: E) -> Self {
        Self(error)
    }
}

impl<E: fmt::Display> fmt::Display for Refusal<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<E: Error + 'static> Error for Refusal<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

/// - `Domain`: the offer or what the issuer offers or sends does not allow it; asking again unchanged will not help.
/// - `Transient`: the issuer could not be reached before anything was exchanged with it; asking again may help.
/// - none: the token or credential request failed after it was sent; the issuer may have redeemed the
///   pre-authorized code or issued the credential, so asking again may not work the same way.
/// - `Permanent`: the state of the offer lacks what accepting it always records.
impl Categorized for Refusal<OfferError> {
    fn category(&self) -> Option<Category> {
        #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
        use OfferError::*;
        match self.0 {
            CredentialOfferStatusNotPendingError
            | MissingCredentialOfferError
            | MissingPreAuthorizedCodeError
            | MissingTokenEndpointError
            | CredentialOfferStatusNotAcceptedError
            | UnsupportedDeferredCredentialResponseError
            | BatchCredentialRequestError
            | UnsupportedCredentialFormatError
            | InvalidCredentialError(_) => Some(Category::Domain),
            CredentialOfferByReferenceRetrievalError
            | CredentialIssuerMetadataRetrievalError
            | AuthorizationServerMetadataRetrievalError => Some(Category::Transient),
            TokenResponseError | CredentialResponseError => None,
            MissingTokenResponseError | MissingCredentialConfigurationsError | MissingCredentialConfigurationError => {
                Some(Category::Permanent)
            }
        }
    }
}

/// Every refusal is about the credential handed in.
impl Categorized for Refusal<CredentialError> {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

/// Mixing formats is a refusal; a missing identifier or key is a matter of the configuration; signing may use a
/// remote key manager, which may be reachable later.
impl Categorized for Refusal<PresentationError> {
    fn category(&self) -> Option<Category> {
        #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
        use PresentationError::*;
        match self.0 {
            MixedCredentialFormatsError => Some(Category::Domain),
            SigningError(_) => Some(Category::Transient),
            SerializationError(_)
            | PresentationBuilderError(_)
            | InvalidUrlError(_)
            | MissingIdentifierError(_)
            | KeyIdError => Some(Category::Permanent),
        }
    }
}
