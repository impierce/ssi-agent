//! The errors the deciders refuse a command with. The variants and their messages are those the HTTP API answered
//! with before the cut-over, since the invariants of the model name them and the HTTP API answers with the messages.
//! The variants added by this crate are refusals the implementation before it did not make, each documented in
//! `model/library/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
use identity_kit::jose::JwsAlgorithm;
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    #[error("Template not found: {0}")]
    TemplateNotFound(String),
    #[error("Catalog name is required")]
    MissingCatalogName(String),
    #[error("Catalog not found: {0}")]
    CatalogNotFound(String),
    #[error("A catalog has already been created with id: {0}")]
    CatalogAlreadyCreated(String),
    #[error("The catalog is too large to be kept")]
    CatalogTooLarge,
}

impl Categorized for CatalogError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    #[error("Invalid JSON Schema: {0}")]
    InvalidSchema(String),
    #[error("Invalid status transition: {0}")]
    InvalidStatusTransition(String),
    #[error("Invalid status on create: only Draft or Published are allowed")]
    InvalidStatusOnCreate,
    #[error("Invalid schema_properties_attributes key(s): {0}")]
    InvalidSchemaPropertiesAttributes(String),
    #[error("Cannot remove immutable schema properties: {0}")]
    NonRemovablePropertyViolation(String),
    #[error("Disallowed OpenBadges 3.0 schema properties: {0}")]
    DisallowedOpenBadgesProperties(String),
    #[error("Missing required OpenBadges 3.0 schema properties: {0}")]
    MissingRequiredOpenBadgesProperties(String),
    #[error("Invalid type for required OpenBadges 3.0 schema properties: {0}")]
    InvalidRequiredPropertyType(String),
    #[error("Invalid type or format for OpenBadges 3.0 schema properties: {0}")]
    InvalidOpenBadgesPropertyType(String),
    #[error("A title is required when creating or updating a template")]
    MissingTitle,
    #[error("Archived templates are immutable except for status changes")]
    ArchivedTemplateImmutable,
    #[error("Deleted templates are terminal and cannot be changed")]
    DeletedTemplateTerminal,
    #[error("Published templates must be archived before they can be deleted")]
    ArchiveBeforeDeleteRequired,
    #[error("Invalid expiration value: {0}")]
    InvalidExpiration(String),
    #[error("Invalid type: {0}")]
    InvalidType(String),
    #[error("schemaPropertiesAttributes are not allowed for W3C VC 1.1 templates")]
    SchemaPropertiesAttributesNotAllowed,
    #[error("Duplicate schemaPropertiesAttributes key after trimming: `{0}`")]
    DuplicateSchemaPropertiesAttributeKey(String),
    #[error("A template must not be in \"Draft\" stage when making it public")]
    DraftTemplateCannotBePublic,
    #[error("No Source Template found with id: `{0}`")]
    SourceTemplateNotFound(String),
    #[error("The `id` field is required to update a template.")]
    TemplateIdMissing,
    #[error("No Template found with id: `{0}`")]
    TemplateNotFound(String),
    #[error("Invalid origin: {0}")]
    InvalidOrigin(String),
    #[error("A template's data model can't be changed")]
    DataModelImmutable,
    #[error("A template's holder type can't be changed")]
    HolderTypeImmutable,
    #[error("A template has already been created with id: `{0}`")]
    TemplateAlreadyCreated(String),
    /// `UniCore` doesn't sign credentials with the algorithm (see `CREDENTIAL_SIGNING_ALGORITHMS`).
    #[error("Credentials can't be signed with {0}; use ES256, EdDSA, ML-DSA-44, ML-DSA-65 or ML-DSA-87")]
    UnsupportedSigningAlgorithm(JwsAlgorithm),
    /// The template's credentials are issued in a format the algorithm can't sign.
    #[error("The template's credentials are issued as `{format}`, which can't be signed with {algorithm}; use ES256 or EdDSA")]
    UnsupportedSigningAlgorithmForFormat {
        algorithm: JwsAlgorithm,
        format: &'static str,
    },
    #[error("The template is too large to be kept")]
    TemplateTooLarge,
}

impl Categorized for TemplateError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}
