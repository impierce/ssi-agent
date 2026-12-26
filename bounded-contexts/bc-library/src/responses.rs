//! The answers of the HTTP API: a template, a public template and a catalog, as the routes of the library context
//! serialize them. Moved from `agent_api_http` at the cut-over, with their serialized forms and schemas unchanged.

use crate::origin::TemplateOrigin;
use crate::public_content::PublicTemplateContent;
use crate::values::{
    CatalogDisplay, CatalogVisibility, DataModel, Display, Expiration, HolderType, PropertyAttribute, Status,
    Visibility,
};
use crate::views::{CatalogView, Template};
use agent_shared::config::Authorization;
use agent_shared::signing_algorithms::credential_signing_algorithm_schema;
use chrono::{DateTime, Utc};
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Data transfer object for Templates.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Template)]
pub struct TemplateDto {
    #[serde(rename = "id")]
    pub template_id: String,
    pub title: String,
    pub display: Display,
    pub data_model: DataModel,
    pub holder_type: HolderType,
    pub modified_at: Option<String>,
    pub tags: Option<Vec<String>>,
    #[schema(inline)]
    pub status: Status,
    pub visibility: Visibility,
    pub credential_expiration: Expiration,
    /// The algorithm the template's credentials are signed with; `null` signs them with the preferred signing
    /// algorithm.
    #[schema(schema_with = signing_algorithm_schema)]
    pub signing_algorithm: Option<JwsAlgorithm>,
    pub description: Option<String>,
    pub r#type: Vec<String>,
    pub schema: Option<serde_json::Value>,
    pub schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
    pub holder_authorization: Authorization,
    /// Where the template was imported from, if it was.
    pub origin: Option<TemplateOrigin>,
}

impl From<Template> for TemplateDto {
    fn from(value: Template) -> Self {
        // An empty `display.name` — or no stored `display` at all — means no explicit display name
        // has been set: fall back to the current title so the API always surfaces a usable name,
        // without baking the title into the stored template (which would stop later title updates
        // from being reflected here).
        let display = Display::resolve(value.display, &value.title);

        Self {
            template_id: value.template_id,
            title: value.title,
            display,
            data_model: value.data_model,
            holder_type: value.holder_type,
            modified_at: value.modified_at,
            tags: value.tags,
            status: value.status,
            visibility: value.visibility,
            credential_expiration: value.credential_expiration,
            signing_algorithm: value.signing_algorithm,
            description: value.description,
            r#type: value.r#type,
            schema: *value.schema,
            schema_properties_attributes: value.schema_properties_attributes,
            holder_authorization: value.holder_authorization,
            origin: value.origin,
        }
    }
}

/// A credential signing algorithm, or `null` for the preferred signing algorithm.
#[must_use]
pub fn signing_algorithm_schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
    utoipa::openapi::schema::OneOfBuilder::new()
        .item(credential_signing_algorithm_schema())
        .item(utoipa::openapi::schema::Object::with_type(
            utoipa::openapi::schema::Type::Null,
        ))
        .into()
}

// Compared to the internal `TemplateDto` this omits `sourceTemplateId`, `origin`,
// `signingAlgorithm` and `holderAuthorization` (issuance-side configuration). `status` and `visibility` are omitted as
// well: every template returned here is by definition published and public, so both fields would
// be constants. `modifiedAt` is kept because, absent a versioning system, it is the only signal a
// reader has of how fresh a template is.
//
// Data transfer object for publicly available Templates.
//
// A reduced projection of a template, carrying only what is needed to understand, render and refer
// to it. `id` is not part of the public content, so it does not change the template origin digest.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PublicTemplate)]
pub struct PublicTemplateDto {
    /// Identifier of the template at this agent, stable for the template's lifetime. An importer
    /// records it as `sourceTemplateId` of its copy's origin.
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub display: Display,
    pub data_model: DataModel,
    pub holder_type: HolderType,
    pub r#type: Vec<String>,
    pub tags: Option<Vec<String>>,
    pub credential_expiration: Expiration,
    pub schema: Option<serde_json::Value>,
    pub schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
    pub modified_at: Option<String>,
}

impl From<Template> for PublicTemplateDto {
    fn from(value: Template) -> Self {
        let id = value.template_id.clone();
        let modified_at = value.modified_at.clone();

        // Exhaustive on both sides: a field added to `PublicTemplateContent`, the input of the
        // template origin digest, fails to compile here until this projection carries it too.
        let PublicTemplateContent {
            title,
            description,
            display,
            data_model,
            holder_type,
            r#type,
            tags,
            credential_expiration,
            schema,
            schema_properties_attributes,
        } = PublicTemplateContent::from(value);

        Self {
            id,
            title,
            description,
            display,
            data_model,
            holder_type,
            r#type,
            tags,
            credential_expiration,
            schema,
            schema_properties_attributes,
            modified_at,
        }
    }
}

/// Data transfer object for Catalogs.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = Catalog)]
pub struct CatalogDto {
    #[serde(rename = "id")]
    pub catalog_id: String,
    pub display: CatalogDisplay,
    pub template_ids: Vec<String>,
    pub visibility: CatalogVisibility,
    pub modified_at: DateTime<Utc>,
}

impl From<CatalogView> for CatalogDto {
    fn from(v: CatalogView) -> Self {
        Self {
            catalog_id: v.catalog_id,
            display: v.display,
            template_ids: v.template_ids,
            visibility: v.visibility,
            modified_at: v.modified_at,
        }
    }
}
