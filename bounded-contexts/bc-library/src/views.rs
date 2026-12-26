//! What callers see of a template and a catalog: the answers of the queries and of the commands that answer with the
//! template or catalog they wrote, and the names under which reading them is authorized. Moved from the `cqrs-es` implementation at
//! the cut-over, with their serialized forms unchanged.

use crate::origin::TemplateOrigin;
use crate::values::{
    CatalogDisplay, CatalogVisibility, DataModel, Display, Expiration, HolderType, PropertyAttribute, Status,
    Visibility,
};
use agent_shared::config::Authorization;
use chrono::{DateTime, Utc};
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use shared_kernel::authorization::QueryOperation;
use std::collections::HashMap;
use utoipa::ToSchema;

/// A template as callers see it.
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Template {
    #[serde(rename = "id")]
    pub template_id: String,
    pub source_template_id: Option<String>,
    pub title: String,
    pub display: Option<Display>,
    pub data_model: DataModel,
    pub holder_type: HolderType,
    pub modified_at: Option<String>,
    pub tags: Option<Vec<String>>,
    pub status: Status,
    pub visibility: Visibility,
    pub credential_expiration: Expiration,
    pub description: Option<String>,
    pub r#type: Vec<String>,
    /// JSON schema which defines the structure of the actual content of the credential.
    pub schema: Box<Option<serde_json::Value>>,
    pub schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
    pub holder_authorization: Authorization,
    /// The algorithm credentials of this template are signed with. Without one, they are signed with the preferred
    /// signing algorithm.
    #[serde(default)]
    pub signing_algorithm: Option<JwsAlgorithm>,
    /// Where the template was imported from. Unrelated to `source_template_id`.
    #[serde(default)]
    pub origin: Option<TemplateOrigin>,
}

/// A catalog as callers see it.
#[derive(Debug, Clone, Deserialize, Default, Serialize, ToSchema)]
pub struct CatalogView {
    #[serde(rename = "id")]
    pub catalog_id: String,
    pub display: CatalogDisplay,
    pub template_ids: Vec<String>,
    pub visibility: CatalogVisibility,
    pub modified_at: DateTime<Utc>,
    pub deleted: bool,
}

/// Reading one template, `get-template-by-id`.
impl QueryOperation for Template {
    const OPERATION_NAME: &'static str = "library.templates.get";
}

/// Reading one catalog, `get-catalog-by-id`.
impl QueryOperation for CatalogView {
    const OPERATION_NAME: &'static str = "library.catalogs.get";
}

/// Listing the templates, `get-all-templates`. Only its operation name is used.
pub struct AllTemplatesView;

impl QueryOperation for AllTemplatesView {
    const OPERATION_NAME: &'static str = "library.templates.list";
}

/// Listing the catalogs, `get-all-catalogs`. Only its operation name is used.
pub struct AllCatalogsView;

impl QueryOperation for AllCatalogsView {
    const OPERATION_NAME: &'static str = "library.catalogs.list";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operation names are those authorization rules name today.
    #[test]
    fn query_operation_names_are_those_published() {
        assert_eq!(Template::OPERATION_NAME, "library.templates.get");
        assert_eq!(AllTemplatesView::OPERATION_NAME, "library.templates.list");
        assert_eq!(CatalogView::OPERATION_NAME, "library.catalogs.get");
        assert_eq!(AllCatalogsView::OPERATION_NAME, "library.catalogs.list");
    }
}
