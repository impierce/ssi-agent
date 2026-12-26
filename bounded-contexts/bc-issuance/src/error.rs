//! The errors the deciders refuse a command with. The variants and messages of `agent_issuance` are kept where the
//! invariants of the model name them; the variants added by this crate are refusals the implementation before it did
//! not make, documented in `model/issuance/BEHAVIOUR-CHANGES.md`. `TooLarge` refuses an event over the size limit of
//! `EventSourcingDB`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use agent_shared::config::SupportedDidMethod;
use architecturekit::{Categorized, Category};
use identity_kit::jose::JwsAlgorithm;
use thiserror::Error;

/// Why a nonce refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum NonceError {
    #[error("The nonce is already generated")]
    AlreadyGenerated,
    #[error("The nonce was never generated")]
    NotGenerated,
    #[error("The nonce is already redeemed")]
    AlreadyRedeemed,
    /// The event of the nonce would exceed the size limit of an event.
    #[error("The nonce is too large to be kept")]
    TooLarge,
}

/// Why a status list refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum StatusListError {
    #[error("The status list already exists")]
    AlreadyCreated,
    #[error("Status list aggregate not found")]
    AggregateNotFound,
    #[error("Index `{0}` is already used")]
    IndexAlreadyUsed(usize),
    #[error("Index `{0}` is outside the status list")]
    IndexOutOfRange(usize),
    #[error("Failed to set index `{0}` due to error: {1}")]
    FailedToSetIndex(usize, String),
    #[error("Index `{0}` is not in use")]
    IndexNotInUse(usize),
    /// 70% of the entries are in use; the rest holds random values.
    #[error("The status list has no room for another index")]
    NoRoom,
    /// The event of the list would exceed the size limit of an event.
    #[error("The status list is too large to be kept")]
    TooLarge,
}

/// Why a public offer refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum PublicOfferError {
    #[error("Public offer already exists")]
    AlreadyExists,
    #[error("Public offer not found")]
    NotFound,
    /// The event of the public offer would exceed the size limit of an event.
    #[error("The public offer is too large to be kept")]
    TooLarge,
}

/// Why a reissuance refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum ReissuanceError {
    #[error("Reissuance relation already exists")]
    AlreadyExists,
    /// The event of the reissuance would exceed the size limit of an event.
    #[error("The reissuance is too large to be kept")]
    TooLarge,
}

/// Why the server config refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum ServerConfigError {
    #[error("The server metadata are already initialized")]
    AlreadyInitialized,
    #[error("Cannot update provisioned credential configuration during runtime")]
    UpdateProvisionedCredentialConfigurationError,
    #[error("Cannot remove provisioned credential configuration during runtime")]
    RemoveProvisionedCredentialConfigurationError,
    #[error("Unsupported credential format identifier: `{0}`")]
    UnsupportedCredentialFormatIdentifierError(String),
    /// The event of the server config would exceed the size limit of an event, as a credential configuration with an
    /// embedded logo may.
    #[error("The server config is too large to be kept")]
    TooLarge,
}

/// Why a credential refused a command. The detail of a payload that fails its schema, of a credential that cannot be
/// built and of a signing that failed is no part of the message, since it can carry claims: [`CredentialError::detail`]
/// gives it, and [`CredentialError::message_with_detail`] the message `agent_issuance` answered.
#[derive(Debug, Error, Clone, PartialEq, strum::VariantNames)]
pub enum CredentialError {
    // TODO: Remove this error when fixing: https://github.com/impierce/ssi-agent/issues/136
    #[error("Credential format not supported: `{0}`")]
    UnsupportedCredentialFormat(serde_json::Value),
    /// The detail is not part of the message.
    #[error("The credential data payload is invalid")]
    InvalidCredentialPayloadError(String),
    #[error("Could not find valid data or missing data to be signed")]
    InvalidCredentialDataError,
    /// The detail is not part of the message.
    #[error("Failed to create the credential")]
    BuildCredentialError(String),
    /// The document of the preferred DID method has no signing key for the credential's algorithm, so nothing signs it;
    /// no other algorithm signs instead.
    #[error("The `{did_method}` document has no signing key for {algorithm}")]
    NoSigningKeyForAlgorithm {
        algorithm: JwsAlgorithm,
        did_method: SupportedDidMethod,
    },
    /// The configured preferred signing algorithm is none `identity-kit` signs with.
    #[error("The preferred signing algorithm {0:?} can't sign credentials")]
    UnsupportedPreferredSigningAlgorithm(jsonwebtoken::Algorithm),
    /// The credential's format can't be signed with its algorithm.
    #[error("A `{format}` credential can't be signed with {algorithm}")]
    UnsupportedSigningAlgorithmForFormat {
        algorithm: JwsAlgorithm,
        format: &'static str,
    },
    #[error("The credential has no status list entry, or not the one the update names: it has not been issued yet, it was signed outside UniCore, or it was signed again meanwhile")]
    NoStatusListEntry,
    /// The detail is not part of the message.
    #[error("Failed to sign the credential")]
    SigningError(String),
    #[error("Credential not found")]
    NotFound,
    /// An event of the credential would exceed the size limit of an event.
    #[error("The credential is too large to be kept")]
    TooLarge,
}

impl CredentialError {
    /// Why the payload failed its schema, the credential could not be built or signing failed; `None` for the other
    /// refusals. It can carry claims: it is logged only as a sensitive value.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::InvalidCredentialPayloadError(detail)
            | Self::BuildCredentialError(detail)
            | Self::SigningError(detail) => Some(detail),
            _ => None,
        }
    }

    /// The message with the detail, as `agent_issuance` answered it.
    #[must_use]
    pub fn message_with_detail(&self) -> String {
        match self.detail() {
            Some(detail) => format!("{self}: {detail}"),
            None => self.to_string(),
        }
    }
}

/// Why an offer refused a command. The detail of a failed delivery and of an invalid key proof is no part of the
/// message, since it can carry the offer and its codes, or values of the proof: [`OfferError::detail`] gives it.
#[derive(Debug, Error, Clone, PartialEq, Eq, strum::VariantNames)]
pub enum OfferError {
    #[error("Credential Offer does not exist")]
    MissingCredentialOfferError,
    /// The detail is not part of the message.
    #[error("Failed to send the Credential Offer to the `target_url`")]
    SendCredentialOfferError(String),
    #[error("The `target_url` did not accept the Credential Offer: HTTP status {0}")]
    CredentialOfferNotAcceptedError(u16),
    #[error("Credential is missing")]
    MissingCredentialError,
    #[error("Missing `Proof` in Credential Request")]
    MissingProofError,
    /// The detail is not part of the message.
    #[error("Invalid `Proof` in Credential Request")]
    InvalidProofError(String),
    #[error("Invalid `credential_offer_uri`: {0}")]
    InvalidCredentialOfferUriError(url::ParseError),
    #[error("Credential configuration IDs should not be empty when creating a credential offer.")]
    MissingCredentialConfigurationIdsError,
    #[error("Credential configuration not known:{0}")]
    UnknownCredentialConfiguration(String),
    #[error("Credential identifier not supported")]
    UnsupportedCredentialIdentifierError,
    #[error("The Credential Offer belongs to another holder")]
    HolderMismatchError,
    /// An event of the offer would exceed the size limit of an event.
    #[error("The offer is too large to be kept")]
    TooLarge,
}

impl OfferError {
    /// Why a delivery failed or a key proof is invalid; `None` for the other refusals. It can carry the offer, its
    /// codes or values of the proof: it is logged only as a sensitive value.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::SendCredentialOfferError(detail) | Self::InvalidProofError(detail) => Some(detail),
            _ => None,
        }
    }

    /// The message with the detail, as `agent_issuance` answered it.
    #[must_use]
    pub fn message_with_detail(&self) -> String {
        match self.detail() {
            Some(detail) => format!("{self}: {detail}"),
            None => self.to_string(),
        }
    }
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
    NonceError,
    StatusListError,
    PublicOfferError,
    ReissuanceError,
    ServerConfigError,
    CredentialError,
    OfferError
);
