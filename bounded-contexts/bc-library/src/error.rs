//! The errors the deciders refuse a command with. The variants and their messages are those of the error enums of
//! `agent_library`, since the invariants of the model name them and the HTTP API answers with the messages. The
//! variants `agent_library` does not have are refusals it does not make, each documented in
//! `model/library/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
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
    #[error("The template is too large to be kept")]
    TemplateTooLarge,
}

impl Categorized for TemplateError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

/// The refusals of the checks this crate takes from `agent_library`, with the variant of the same name.
impl From<agent_library::template::error::TemplateError> for TemplateError {
    fn from(error: agent_library::template::error::TemplateError) -> Self {
        #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
        use agent_library::template::error::TemplateError::*;
        match error {
            InvalidSchema(reason) => Self::InvalidSchema(reason),
            InvalidStatusTransition(reason) => Self::InvalidStatusTransition(reason),
            InvalidStatusOnCreate => Self::InvalidStatusOnCreate,
            InvalidSchemaPropertiesAttributes(reason) => Self::InvalidSchemaPropertiesAttributes(reason),
            NonRemovablePropertyViolation(reason) => Self::NonRemovablePropertyViolation(reason),
            DisallowedOpenBadgesProperties(reason) => Self::DisallowedOpenBadgesProperties(reason),
            MissingRequiredOpenBadgesProperties(reason) => Self::MissingRequiredOpenBadgesProperties(reason),
            InvalidRequiredPropertyType(reason) => Self::InvalidRequiredPropertyType(reason),
            InvalidOpenBadgesPropertyType(reason) => Self::InvalidOpenBadgesPropertyType(reason),
            MissingTitle => Self::MissingTitle,
            ArchivedTemplateImmutable => Self::ArchivedTemplateImmutable,
            DeletedTemplateTerminal => Self::DeletedTemplateTerminal,
            ArchiveBeforeDeleteRequired => Self::ArchiveBeforeDeleteRequired,
            InvalidExpiration(reason) => Self::InvalidExpiration(reason),
            InvalidType(reason) => Self::InvalidType(reason),
            SchemaPropertiesAttributesNotAllowed => Self::SchemaPropertiesAttributesNotAllowed,
            DuplicateSchemaPropertiesAttributeKey(key) => Self::DuplicateSchemaPropertiesAttributeKey(key),
            DraftTemplateCannotBePublic => Self::DraftTemplateCannotBePublic,
            SourceTemplateNotFound(id) => Self::SourceTemplateNotFound(id),
            TemplateIdMissing => Self::TemplateIdMissing,
            TemplateNotFound(id) => Self::TemplateNotFound(id),
            InvalidOrigin(reason) => Self::InvalidOrigin(reason),
            DataModelImmutable => Self::DataModelImmutable,
            HolderTypeImmutable => Self::HolderTypeImmutable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_library::catalog::error::CatalogError as Theirs;
    use agent_library::template::error::TemplateError as TheirTemplateError;

    /// The variants both crates have keep the message of `agent_library`, which the HTTP API answers with.
    #[test]
    fn messages_are_those_of_agent_library() {
        let reason = || "reason".to_string();
        for (ours, theirs) in [
            (
                CatalogError::TemplateNotFound(reason()),
                Theirs::TemplateNotFound(reason()),
            ),
            (
                CatalogError::MissingCatalogName(reason()),
                Theirs::MissingCatalogName(reason()),
            ),
            (
                CatalogError::CatalogNotFound(reason()),
                Theirs::CatalogNotFound(reason()),
            ),
        ] {
            assert_eq!(ours.to_string(), theirs.to_string());
        }
        for theirs in [
            TheirTemplateError::InvalidSchema(reason()),
            TheirTemplateError::InvalidStatusTransition(reason()),
            TheirTemplateError::InvalidStatusOnCreate,
            TheirTemplateError::InvalidSchemaPropertiesAttributes(reason()),
            TheirTemplateError::NonRemovablePropertyViolation(reason()),
            TheirTemplateError::DisallowedOpenBadgesProperties(reason()),
            TheirTemplateError::MissingRequiredOpenBadgesProperties(reason()),
            TheirTemplateError::InvalidRequiredPropertyType(reason()),
            TheirTemplateError::InvalidOpenBadgesPropertyType(reason()),
            TheirTemplateError::MissingTitle,
            TheirTemplateError::ArchivedTemplateImmutable,
            TheirTemplateError::DeletedTemplateTerminal,
            TheirTemplateError::ArchiveBeforeDeleteRequired,
            TheirTemplateError::InvalidExpiration(reason()),
            TheirTemplateError::InvalidType(reason()),
            TheirTemplateError::SchemaPropertiesAttributesNotAllowed,
            TheirTemplateError::DuplicateSchemaPropertiesAttributeKey(reason()),
            TheirTemplateError::DraftTemplateCannotBePublic,
            TheirTemplateError::SourceTemplateNotFound(reason()),
            TheirTemplateError::TemplateIdMissing,
            TheirTemplateError::TemplateNotFound(reason()),
            TheirTemplateError::InvalidOrigin(reason()),
            TheirTemplateError::DataModelImmutable,
            TheirTemplateError::HolderTypeImmutable,
        ] {
            let message = theirs.to_string();
            let variant = format!("{theirs:?}");
            let ours = TemplateError::from(theirs);
            assert_eq!(ours.to_string(), message);
            assert_eq!(format!("{ours:?}"), variant);
        }
    }
}
