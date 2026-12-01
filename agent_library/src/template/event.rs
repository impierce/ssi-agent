use std::collections::HashMap;

pub use super::aggregate::{DataModel, Display, Expiration, HolderType, PropertyAttribute, Status, Visibility};
pub use super::origin::TemplateOrigin;
use agent_shared::config::Authorization;
use cqrs_es::DomainEvent;
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use strum::Display;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Display)]
pub enum TemplateEvent {
    TemplateCreated {
        template_id: String,
        source_template_id: Option<String>,
        title: String,
        display: Box<Option<Display>>,
        data_model: DataModel,
        holder_type: HolderType,
        modified_at: String,
        tags: Option<Vec<String>>,
        status: Status,
        visibility: Visibility,
        credential_expiration: Expiration,
        /// Absent from events stored before templates had a signing algorithm, and from those of templates without one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signing_algorithm: Option<JwsAlgorithm>,
        description: Option<String>,
        r#type: Vec<String>,
        schema: Box<Option<serde_json::Value>>,
        schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
        holder_authorization: Authorization,
        // Absent from events stored before origins existed, and from those of templates without one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<Box<TemplateOrigin>>,
    },
    TitleUpdated {
        template_id: String,
        title: String,
        modified_at: String,
    },
    DisplayUpdated {
        template_id: String,
        display: Display,
        modified_at: String,
    },
    TagsUpdated {
        template_id: String,
        tags: Vec<String>,
        modified_at: String,
    },
    StatusUpdated {
        template_id: String,
        status: Status,
        modified_at: String,
    },
    VisibilityUpdated {
        template_id: String,
        visibility: Visibility,
        modified_at: String,
    },
    DescriptionUpdated {
        template_id: String,
        description: String,
        modified_at: String,
    },
    TypeUpdated {
        template_id: String,
        r#type: Vec<String>,
        modified_at: String,
    },
    SchemaUpdated {
        template_id: String,
        schema: serde_json::Value,
        modified_at: String,
    },
    SchemaPropertiesAttributesUpdated {
        template_id: String,
        schema_properties_attributes: HashMap<String, PropertyAttribute>,
        modified_at: String,
    },
    CredentialExpirationUpdated {
        template_id: String,
        credential_expiration: Expiration,
        modified_at: String,
    },
    HolderAuthorizationUpdated {
        template_id: String,
        holder_authorization: Authorization,
        modified_at: String,
    },
    /// The template's credentials are signed with `signing_algorithm` from now on, or with the preferred signing
    /// algorithm when it is `None`.
    SigningAlgorithmUpdated {
        template_id: String,
        signing_algorithm: Option<JwsAlgorithm>,
        modified_at: String,
    },
    OriginUpdated {
        template_id: String,
        origin: Option<TemplateOrigin>,
        modified_at: String,
    },
    TemplateDeleted {
        template_id: String,
    },
}

impl DomainEvent for TemplateEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
