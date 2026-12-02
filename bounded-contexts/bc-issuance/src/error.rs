//! The errors the deciders refuse a command with. The variants and messages of `agent_issuance` are kept where the
//! invariants of the model name them; the variants added by this crate are refusals the implementation before it did
//! not make, documented in `model/issuance/BEHAVIOUR-CHANGES.md`. `TooLarge` refuses an event over the size limit of
//! `EventSourcingDB`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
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
    ServerConfigError
);
