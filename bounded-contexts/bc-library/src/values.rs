//! The values of the library context: what a template and a catalog are made of, as the HTTP API, the events and
//! the issuance context take them. Moved from the `cqrs-es` implementation at the cut-over, with their serialized forms unchanged.

use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use utoipa::ToSchema;

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, ToSchema)]
#[schema(as = TemplateLogo)]
pub struct Logo {
    pub uri: String,
    pub alt_text: Option<String>,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, ToSchema)]
pub struct Display {
    pub name: String,
    pub logo: Option<Logo>,
}

impl Display {
    /// Resolves the display name against the template `title`.
    ///
    /// `name` is a `String` and cannot express "not provided", so an empty (or whitespace-only)
    /// name stands in for it and falls back to the title. The fallback is resolved on read rather
    /// than materialized into the aggregate on write, which keeps the link live: as long as no
    /// explicit display name was given, later title updates keep flowing through to every reader.
    #[must_use]
    pub fn resolved_name(&self, title: &str) -> String {
        if self.name.trim().is_empty() {
            title.to_string()
        } else {
            self.name.clone()
        }
    }

    /// Resolves a template's stored `display` into one that is always present and always carries a
    /// name. A template may have no `display` at all, but wallets and verifiers render a name and a
    /// logo from it unconditionally, so readers are given an object either way — derived from the
    /// title when nothing was stored.
    #[must_use]
    pub fn resolve(display: Option<Display>, title: &str) -> Display {
        match display {
            Some(display) => Display {
                name: display.resolved_name(title),
                logo: display.logo,
            },
            None => Display {
                name: title.to_string(),
                logo: None,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, ToSchema)]
pub enum DataModel {
    // See https://www.w3.org/TR/vc-data-model-1.1/
    #[serde(rename = "w3c_vc_data_model_v1-1")]
    W3CVcDataModelV1_1,
    // See https://www.w3.org/TR/vc-data-model-2.0/
    #[serde(rename = "w3c_vc_data_model_v2-0")]
    #[default]
    W3CVcDataModelV2_0,
    // See https://www.imsglobal.org/spec/ob/v3p0/
    #[serde(rename = "open_badges_3-0")]
    OpenBadges3_0,
    // See https://op.europa.eu/en/web/eu-vocabularies/dataset/-/resource?uri=http://publications.europa.eu/resource/dataset/snb-model
    #[serde(rename = "european_learning_model_v3-3")]
    EuropeanLearningModelV3_3,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HolderType {
    #[default]
    Individual,
    Organization,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Draft,
    Published,
    Archived,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    #[default]
    Private,
    Public,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum Expiration {
    /// Never expires.
    Never,
    /// Relative duration in ISO 8601 format, e.g. `"P3DT4H"` or seconds as `"PT86400S"`.
    Duration(String),
    /// Absolute datetime in ISO 8601 format, e.g. `"2026-12-31T23:59:59Z"`.
    DateTime(String),
}

impl Default for Expiration {
    /// Defaults to a relative 90-day expiration (`P90D`).
    fn default() -> Self {
        Expiration::Duration("P90D".to_string())
    }
}

// A rendering hint for a schema property, carrying type information that standard JSON Schema
// keywords cannot express.
//
// This is metadata only: UniCore stores and returns it verbatim and never validates anything
// against it. Marking a property as `country` does not make UniCore reject a non-string schema
// or an issued value that is not a country code — keeping the hint, the schema and the values
// consistent is the caller's responsibility.
//
// `country`: the property holds a country, expected to be a `string` carrying an ISO 3166-1
// alpha-2 code (e.g. `"NL"`). Frontends can use this to render a flag or a country picker
// instead of a plain text field.
// `skill`: this hint tells the frontends to render a skill picker rather than a plain
// text field. The skills themselves are stored as a JSON Schema `const` within the property;
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FormFieldType {
    Country,
    Skill,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
#[allow(
    clippy::doc_markdown,
    reason = "the field descriptions are those the OpenAPI specification publishes"
)]
pub struct PropertyAttribute {
    pub selectively_disclosable: bool,
    /// Whether this property is non-removable — it must remain present in the schema
    /// and cannot be removed by the caller. Determined by the data model; system-controlled only.
    /// For OpenBadges 3.0 templates, only the required standard fields are non-removable.
    /// Defaults to `false`.
    #[serde(default)]
    pub non_removable: bool,
    /// Allows the caller to store additional type information not supported by standard JSON Schema keywords.
    /// This can be used by frontends to preserve field type information for visualizations.
    /// Purely a rendering hint that UniCore stores as given and never validates against the
    /// schema or the issued values.
    #[serde(default)]
    pub r#type: Option<FormFieldType>,
}

impl PropertyAttribute {
    /// Creates a new `PropertyAttribute`.
    #[must_use]
    pub fn new(selectively_disclosable: bool, non_removable: bool) -> Self {
        Self {
            selectively_disclosable,
            non_removable,
            r#type: None,
        }
    }

    /// Returns whether this property is selectively disclosable.
    #[must_use]
    pub fn is_selectively_disclosable(&self) -> bool {
        self.selectively_disclosable
    }

    /// Returns a copy of this attribute with `non_removable` forced to `false`.
    /// Use at API boundaries to ensure callers cannot set system-controlled flags.
    #[must_use]
    pub fn strip_non_removable(self) -> Self {
        Self {
            non_removable: false,
            ..self
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, Serialize, PartialEq, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDisplay {
    #[schema(min_length = 1)]
    pub name: String,
    pub description: String,
    pub icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, ToSchema)]
pub enum CatalogVisibility {
    Public,
    #[default]
    Private,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The type of a field, which standard JSON Schema keywords cannot express (a country, say), is kept under `type`
    /// and read back unchanged; it is left out when absent, and an unknown one is refused.
    #[test]
    fn the_type_of_a_property_attribute_survives_a_round_trip() {
        let expected = PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: Some(FormFieldType::Country),
        };

        let json = serde_json::to_value(&expected).unwrap();
        assert_eq!(json["type"], serde_json::json!("country"));
        assert_eq!(json.get("nonRemovable"), Some(&serde_json::json!(false)));
        assert_eq!(serde_json::from_value::<PropertyAttribute>(json).unwrap(), expected);

        let without_type: PropertyAttribute =
            serde_json::from_value(serde_json::json!({ "selectivelyDisclosable": true })).unwrap();
        assert_eq!(without_type.r#type, None);
        assert!(serde_json::to_value(&without_type).unwrap().get("type").is_none());

        assert!(serde_json::from_value::<PropertyAttribute>(
            serde_json::json!({ "selectivelyDisclosable": false, "type": "not-a-real-type" })
        )
        .is_err());
    }
}
