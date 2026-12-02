use thiserror::Error;

#[derive(Error, Debug, strum::VariantNames)]
pub enum OfferError {
    #[error("Credential Offer does not exist")]
    MissingCredentialOfferError,
    #[error("Failed to send the Credential Offer to the `target_url`: {0}")]
    SendCredentialOfferError(#[source] reqwest::Error),
    #[error("The `target_url` did not accept the Credential Offer: HTTP status {0}")]
    CredentialOfferNotAcceptedError(u16),
    #[error("Credential is missing")]
    MissingCredentialError,
    #[error("Missing `Proof` in Credential Request")]
    MissingProofError,
    #[error("Invalid `Proof` in Credential Request: {0}")]
    InvalidProofError(String),
    #[error("Missing `iss` claim in `Proof`")]
    MissingProofIssuerError,
    #[error("Grant Type `authorization_code` is not supported")]
    UnsupportedTokenRequestGrantTypeError,
    #[error("Invalid `credential_offer_uri`: {0}")]
    InvalidCredentialOfferUriError(#[source] url::ParseError),
    #[error("Transaction code is missing.")]
    MissingTxCodeError,
    #[error("Wrong transaction code provided.")]
    InvalidTxCodeError,
    #[error("TxCode not requested but provided.")]
    UnrequestedTxCodeError,
    #[error("Pre-Authorized Code is invalid.")]
    InvalidPreAuthorizedCodeError,
    #[error("Credential configuration IDs should not be empty when creating a credential offer.")]
    MissingCredentialConfigurationIdsError,
    #[error("Credential configuration not known:{0}")]
    UnknownCredentialConfiguration(String),
    #[error("Credential identifier not supported")]
    UnsupportedCredentialIdentifierError,
    #[error("The Credential Offer belongs to another holder")]
    HolderMismatchError,
}
