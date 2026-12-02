use std::collections::HashMap;

pub use super::aggregate::{DataModel, Display, Expiration, HolderType, PropertyAttribute, Status, Visibility};
pub use super::origin::TemplateOrigin;
pub use super::public_content::PublicTemplateContent;
use agent_shared::config::Authorization;
use identity_kit::jose::JwsAlgorithm;
use serde::Deserialize;
use shared_kernel::authorization::CommandOperation;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum TemplateCommand {
    CreateNewTemplate {
        template_id: String,
        source_template_id: Option<String>,
        title: String,
        display: Box<Option<Display>>,
        data_model: DataModel,
        holder_type: HolderType,
        tags: Option<Vec<String>>,
        status: Status,
        visibility: Visibility,
        credential_expiration: Option<Expiration>,
        /// The algorithm credentials of the template are signed with; without one, the preferred signing algorithm.
        #[serde(default)]
        signing_algorithm: Option<JwsAlgorithm>,
        description: Option<String>,
        r#type: Vec<String>,
        schema: Box<Option<serde_json::Value>>,
        schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
        holder_authorization: Authorization,
        #[serde(default)]
        origin: Option<Box<TemplateOrigin>>,
    },
    UpdateTitle {
        template_id: String,
        title: String,
    },
    UpdateDisplay {
        template_id: String,
        display: Display,
    },
    UpdateTags {
        template_id: String,
        tags: Vec<String>,
    },
    UpdateStatus {
        template_id: String,
        status: Status,
    },
    UpdateVisibility {
        template_id: String,
        visibility: Visibility,
    },
    UpdateDescription {
        template_id: String,
        description: String,
    },
    UpdateType {
        template_id: String,
        r#type: Vec<String>,
    },
    UpdateSchema {
        template_id: String,
        schema: serde_json::Value,
    },
    UpdateSchemaPropertiesAttributes {
        template_id: String,
        schema_properties_attributes: HashMap<String, PropertyAttribute>,
    },
    UpdateCredentialExpiration {
        template_id: String,
        credential_expiration: Expiration,
    },
    UpdateHolderAuthorization {
        template_id: String,
        holder_authorization: Authorization,
    },
    /// Signs the template's credentials with `signing_algorithm` from now on, or with the preferred signing algorithm
    /// when it is `None`. Credentials created before keep the algorithm they were created with.
    UpdateSigningAlgorithm {
        template_id: String,
        // Required, though nullable: an absent `signing_algorithm` must not match this variant, or the untagged
        // deserialization would read `DeleteTemplate` as clearing it.
        #[serde(deserialize_with = "Option::deserialize")]
        signing_algorithm: Option<JwsAlgorithm>,
    },
    /// Replaces the template's content with `content` and its origin with `origin` in one step: every field is
    /// validated first, and the events of all fields are committed together or not at all. Only fields that change
    /// emit an event; the origin always does, last. A schema can't be removed, so a `content` without one keeps the
    /// template's. The data model and holder type can't change.
    ///
    /// Before `UpdateOrigin`, which would otherwise match the same fields when deserializing.
    ReplaceContent {
        template_id: String,
        content: Box<PublicTemplateContent>,
        #[serde(deserialize_with = "Option::deserialize")]
        origin: Option<TemplateOrigin>,
    },
    /// Replaces the origin, or removes it with `None`.
    UpdateOrigin {
        template_id: String,
        // Required, though nullable: an absent `origin` must not match this variant, or the
        // untagged deserialization would read `DeleteTemplate` as removing the origin.
        #[serde(deserialize_with = "Option::deserialize")]
        origin: Option<TemplateOrigin>,
    },
    DeleteTemplate {
        template_id: String,
    },
}

impl CommandOperation for TemplateCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::CreateNewTemplate { .. } => "library.templates.create",
            Self::UpdateTitle { .. } => "library.templates.title.update",
            Self::UpdateDisplay { .. } => "library.templates.display.update",
            Self::UpdateTags { .. } => "library.templates.tags.update",
            Self::UpdateStatus { .. } => "library.templates.status.update",
            Self::UpdateVisibility { .. } => "library.templates.visibility.update",
            Self::UpdateDescription { .. } => "library.templates.description.update",
            Self::UpdateType { .. } => "library.templates.types.update",
            Self::UpdateSchema { .. } => "library.templates.schema.update",
            Self::UpdateSchemaPropertiesAttributes { .. } => "library.templates.schema_properties.update",
            Self::UpdateCredentialExpiration { .. } => "library.templates.credential_expiration.update",
            Self::UpdateHolderAuthorization { .. } => "library.templates.holder_authorization.update",
            Self::UpdateSigningAlgorithm { .. } => "library.templates.signing_algorithm.update",
            Self::ReplaceContent { .. } => "library.templates.content.replace",
            Self::UpdateOrigin { .. } => "library.templates.origin.update",
            Self::DeleteTemplate { .. } => "library.templates.delete",
        }
    }

    /// The template a copy is created from.
    fn resource_id(&self) -> Option<&str> {
        match self {
            Self::CreateNewTemplate { source_template_id, .. } => source_template_id.as_deref(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_names_its_source_as_the_resource() {
        let command = TemplateCommand::CreateNewTemplate {
            template_id: "copy".to_string(),
            source_template_id: Some("source".to_string()),
            title: "Copy".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            signing_algorithm: None,
            description: None,
            r#type: Vec::new(),
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            origin: None,
        };

        assert_eq!(command.resource_id(), Some("source"));
    }
}
