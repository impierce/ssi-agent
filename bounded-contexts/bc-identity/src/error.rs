//! The errors the deciders refuse a command with. The variants and messages that `agent_identity` has are kept, since
//! the invariants of the model name them and the HTTP API answers with the messages; the variants added by this crate
//! (`AlreadyCreated`, `NotFound`, `TooLarge`, ...) are refusals `agent_identity` did not make, documented in
//! `model/identity/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
use thiserror::Error;

/// Why the profile refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProfileError {
    #[error("The resource cannot be modified at runtime because it was provisioned")]
    ConfigurationConflict,
    /// The profile is created once.
    #[error("The profile has been created already")]
    AlreadyCreated,
    /// The profile has not been created.
    #[error("There is no profile")]
    NotFound,
    /// The event of the profile would exceed the size limit of an event.
    #[error("The profile is too large to be kept")]
    TooLarge,
}

impl Categorized for ProfileError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

/// Why a connection refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    #[error("Connection not found")]
    ConnectionNotFound,
    #[error("Failed to fetch credential issuer metadata for '{0}'")]
    CredentialIssuerMetadataFetchFailed(String),
    #[error("Domain Missing for connection '{0}'")]
    MissingDomain(String),
    /// The connection has been added already, and maybe removed since.
    #[error("The connection has been added already")]
    AlreadyExists,
    /// The pending changes name no DIDs, which no sync writes.
    #[error("The pending changes of the connection name no DIDs")]
    PendingChangesWithoutDids,
    /// The event of the connection would exceed the size limit of an event.
    #[error("The connection is too large to be kept")]
    TooLarge,
}

impl Categorized for ConnectionError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

/// Why a document refused a command. The variants are those of `agent_identity`, the source of
/// `ProduceDocumentError` written as its message, and those this crate adds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DocumentError {
    #[error("Error while handling document command: {0}")]
    GenericError(String),
    #[error("Error while producing DID document: {0}")]
    ProduceDocumentError(String),
    #[error("Missing document")]
    MissingDocumentError,
    #[error("Missing did_method")]
    MissingDidMethodError,
    #[error("Error while adding service: {0}")]
    AddServiceError(String),
    #[error("Invalid DID: {0}")]
    InvalidDidError(String),
    #[error("Error while building Verification Method: {0}")]
    VerificationMethodBuilderError(String),
    #[error("Unsupported signing algorithm: {0:?}")]
    UnsupportedSigningAlgorithmError(jsonwebtoken::Algorithm),
    #[error("A fixed algorithm is required for this DID method: `{0}`")]
    MissingFixedAlgorithmError(agent_shared::config::SupportedDidMethod),
    #[error("Key not found: {0}")]
    MissingKeyError(String),
    #[error("Error while inserting Verification Method: {0}")]
    VerificationMethodInsertionError(String),
    #[error("Failed to generate DID from key with Key ID: {0}")]
    GenerateDidError(String),
    #[error("Opaque origin not supported")]
    OpaqueOriginError,
    #[error("Host must be a domain name")]
    HostError,
    #[error("Invalid domain or origin: {0}")]
    InvalidOriginError(String),
    #[error("Only `did:web` documents add public keys")]
    DidWebOnlyError,
    #[error("The key of `{0}` names no supported algorithm")]
    NoKeyAlgorithmError(String),
    #[error("The document has no verification method `{0}`")]
    UnknownVerificationMethodError(String),
    #[error("`{0}` is not the verification method of an added key")]
    NotAnAddedKeyError(String),
    #[error("`{0}` is the selected signing key of its algorithm; select another key or deselect it first")]
    SelectedSigningKeyError(String),
    /// The document has been created already.
    #[error("The document has been created already")]
    AlreadyCreated,
    /// The event of the document would exceed the size limit of an event.
    #[error("The document is too large to be kept")]
    TooLarge,
}

impl Categorized for DocumentError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

impl From<agent_identity::document::error::DocumentError> for DocumentError {
    fn from(error: agent_identity::document::error::DocumentError) -> Self {
        use agent_identity::document::error::DocumentError as Before;
        match error {
            Before::GenericError(text) => Self::GenericError(text),
            Before::ProduceDocumentError(error) => Self::ProduceDocumentError(error.to_string()),
            Before::MissingDocumentError => Self::MissingDocumentError,
            Before::MissingDidMethodError => Self::MissingDidMethodError,
            Before::AddServiceError(text) => Self::AddServiceError(text),
            Before::InvalidDidError(text) => Self::InvalidDidError(text),
            Before::VerificationMethodBuilderError(text) => Self::VerificationMethodBuilderError(text),
            Before::UnsupportedSigningAlgorithmError(algorithm) => Self::UnsupportedSigningAlgorithmError(algorithm),
            Before::MissingFixedAlgorithmError(method) => Self::MissingFixedAlgorithmError(method),
            Before::MissingKeyError(text) => Self::MissingKeyError(text),
            Before::VerificationMethodInsertionError(text) => Self::VerificationMethodInsertionError(text),
            Before::GenerateDidError(key_id) => Self::GenerateDidError(key_id.to_string()),
            Before::OpaqueOriginError => Self::OpaqueOriginError,
            Before::HostError => Self::HostError,
            Before::InvalidOriginError(text) => Self::InvalidOriginError(text),
            Before::DidWebOnlyError => Self::DidWebOnlyError,
            Before::NoKeyAlgorithmError(method) => Self::NoKeyAlgorithmError(method.to_string()),
            Before::UnknownVerificationMethodError(method) => Self::UnknownVerificationMethodError(method.to_string()),
            Before::NotAnAddedKeyError(method) => Self::NotAnAddedKeyError(method.to_string()),
            Before::SelectedSigningKeyError(method) => Self::SelectedSigningKeyError(method.to_string()),
        }
    }
}

/// Why a service refused a command. The variants and messages are those of `agent_identity`, and `TooLarge`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ServiceError {
    #[error("Service already exists")]
    AlreadyExists,
    #[error("Service not found")]
    NotFound,
    #[error("Verification Method with ID `{0}` is missing a fragment compnent")]
    MissingVerificationMethodFragment(String),
    #[error("Verification Method with ID `{0}` is missing an algorithm parameter")]
    MissingVerificationMethodAlgorithm(String),
    #[error("Verification Method with ID `{0}` has an unsupported algorithm")]
    UnsupportedVerificationMethodAlgorithm(String),
    #[error("At least one linked DID is required, but none were generated.")]
    EmptyLinkedDidsError,
    #[error("At least one origin is required.")]
    EmptyOriginsError,
    #[error("At least one presentation ID is required.")]
    EmptyPresentationIds,
    #[error("Presentation `{0}` was not found or has not been signed.")]
    PresentationNotFound(String),
    #[error("Presentation `{0}` is invalid: {1}")]
    PresentationInvalid(String, String),
    #[error("Invalid URL: {0}")]
    InvalidUrlError(String),
    #[error("Invalid DID: {0}")]
    InvalidDidError(String),
    #[error("Failed to build the Domain Linkage Credential: {0}")]
    DomainLinkageCredentialBuilderError(String),
    #[error("Failed to serialize credential: {0}")]
    SerializationError(String),
    #[error("Failed to sign proof: {0}")]
    SigningError(String),
    #[error("Invalid timestamp")]
    InvalidTimestampError,
    #[error("Invalid service endpoint: {0}")]
    InvalidServiceEndpointError(String),
    #[error("Error producing document: {0}")]
    ProduceDocumentError(String),
    #[error("Error building service: {0}")]
    ServiceBuilderError(String),
    /// The event of the service would exceed the size limit of an event.
    #[error("The service is too large to be kept")]
    TooLarge,
}

impl Categorized for ServiceError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

impl From<agent_identity::service::error::ServiceError> for ServiceError {
    fn from(error: agent_identity::service::error::ServiceError) -> Self {
        use agent_identity::service::error::ServiceError as Before;
        match error {
            Before::AlreadyExists => Self::AlreadyExists,
            Before::NotFound => Self::NotFound,
            Before::MissingVerificationMethodFragment(text) => Self::MissingVerificationMethodFragment(text),
            Before::MissingVerificationMethodAlgorithm(text) => Self::MissingVerificationMethodAlgorithm(text),
            Before::UnsupportedVerificationMethodAlgorithm(text) => Self::UnsupportedVerificationMethodAlgorithm(text),
            Before::EmptyLinkedDidsError => Self::EmptyLinkedDidsError,
            Before::EmptyOriginsError => Self::EmptyOriginsError,
            Before::EmptyPresentationIds => Self::EmptyPresentationIds,
            Before::PresentationNotFound(text) => Self::PresentationNotFound(text),
            Before::PresentationInvalid(id, reason) => Self::PresentationInvalid(id, reason),
            Before::InvalidUrlError(text) => Self::InvalidUrlError(text),
            Before::InvalidDidError(text) => Self::InvalidDidError(text),
            Before::DomainLinkageCredentialBuilderError(text) => Self::DomainLinkageCredentialBuilderError(text),
            Before::SerializationError(text) => Self::SerializationError(text),
            Before::SigningError(text) => Self::SigningError(text),
            Before::InvalidTimestampError => Self::InvalidTimestampError,
            Before::InvalidServiceEndpointError(text) => Self::InvalidServiceEndpointError(text),
            Before::ProduceDocumentError(text) => Self::ProduceDocumentError(text),
            Before::ServiceBuilderError(text) => Self::ServiceBuilderError(text),
        }
    }
}
