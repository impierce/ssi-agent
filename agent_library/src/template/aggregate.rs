use std::collections::HashMap;

use agent_shared::config::Authorization;
use agent_shared::signed_credential_format::SignedCredentialFormat;
use agent_shared::signing_algorithms::{CREDENTIAL_SIGNING_ALGORITHMS, JWT_VC_JSON_SIGNING_ALGORITHMS};
use cqrs_es::{event_sink::EventSink, Aggregate};
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

use super::open_badges::{
    ensure_schema_required_keys, validate_open_badges_required_properties, validate_open_badges_schema_properties,
};
pub use super::open_badges::{is_open_badges_standard_property, open_badges_required_leaf_paths};
use super::{
    command::TemplateCommand, error::TemplateError, event::TemplateEvent, origin::TemplateOrigin,
    public_content::PublicTemplateContent,
};
use crate::json_schema_validation::template_schema_validator;

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, utoipa::ToSchema)]
#[schema(as = TemplateLogo)]
pub struct Logo {
    pub uri: String,
    pub alt_text: Option<String>,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, utoipa::ToSchema)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, utoipa::ToSchema)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HolderType {
    #[default]
    Individual,
    Organization,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Draft,
    Published,
    Archived,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    #[default]
    Private,
    Public,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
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
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Eq, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FormFieldType {
    Country,
    Skill,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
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
    pub fn new(selectively_disclosable: bool, non_removable: bool) -> Self {
        Self {
            selectively_disclosable,
            non_removable,
            r#type: None,
        }
    }

    /// Returns whether this property is selectively disclosable.
    pub fn is_selectively_disclosable(&self) -> bool {
        self.selectively_disclosable
    }

    /// Returns a copy of this attribute with `non_removable` forced to `false`.
    /// Use at API boundaries to ensure callers cannot set system-controlled flags.
    pub fn strip_non_removable(self) -> Self {
        Self {
            non_removable: false,
            ..self
        }
    }
}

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
    /// The algorithm credentials of this template are signed with. Without one, they are signed with the preferred
    /// signing algorithm.
    #[serde(default)]
    pub signing_algorithm: Option<JwsAlgorithm>,
    pub description: Option<String>,
    pub r#type: Vec<String>,
    /// JSON schema which defines the structure of the actual content of the credential.
    pub schema: Box<Option<serde_json::Value>>,
    pub schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
    pub holder_authorization: Authorization,
    /// Where the template was imported from. Unrelated to `source_template_id`.
    #[serde(default)]
    pub origin: Option<TemplateOrigin>,
}

impl Aggregate for Template {
    type Command = TemplateCommand;
    type Event = TemplateEvent;
    type Error = TemplateError;
    type Services = ();

    const TYPE: &'static str = "template";

    async fn handle(
        &mut self,
        command: Self::Command,
        _services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        for event in self.decide(command)? {
            sink.write(event, self).await;
        }

        Ok(())
    }

    fn apply(&mut self, event: Self::Event) {
        use TemplateEvent::*;

        match event {
            TemplateCreated {
                template_id,
                source_template_id,
                title,
                display,
                data_model,
                holder_type,
                modified_at,
                tags,
                status,
                visibility,
                credential_expiration,
                signing_algorithm,
                description,
                r#type,
                schema,
                schema_properties_attributes,
                holder_authorization,
                origin,
            } => {
                self.template_id = template_id;
                self.source_template_id = source_template_id;
                self.title = title;
                self.display = *display;
                self.data_model = data_model;
                self.holder_type = holder_type;
                self.modified_at.replace(modified_at);
                self.tags = tags;
                self.status = status;
                self.visibility = visibility;
                self.credential_expiration = credential_expiration;
                self.signing_algorithm = signing_algorithm;
                self.description = description;
                self.r#type = r#type;
                self.schema = schema;
                self.schema_properties_attributes = schema_properties_attributes;
                self.holder_authorization = holder_authorization;
                self.origin = origin.map(|origin| *origin);
            }
            TitleUpdated {
                template_id: _,
                title,
                modified_at,
            } => {
                self.title = title;
                self.modified_at.replace(modified_at);
            }
            DisplayUpdated {
                template_id: _,
                display,
                modified_at,
            } => {
                self.display = Some(display);
                self.modified_at.replace(modified_at);
            }
            TagsUpdated {
                template_id: _,
                tags,
                modified_at,
            } => {
                self.tags = if tags.is_empty() { None } else { Some(tags) };
                self.modified_at.replace(modified_at);
            }
            StatusUpdated {
                template_id: _,
                status,
                modified_at,
            } => {
                self.status = status;
                self.modified_at.replace(modified_at);
            }
            VisibilityUpdated {
                template_id: _,
                visibility,
                modified_at,
            } => {
                self.visibility = visibility;
                self.modified_at.replace(modified_at);
            }
            DescriptionUpdated {
                template_id: _,
                description,
                modified_at,
            } => {
                self.description = if description.is_empty() {
                    None
                } else {
                    Some(description)
                };
                self.modified_at.replace(modified_at);
            }
            TypeUpdated {
                template_id: _,
                r#type,
                modified_at,
            } => {
                self.r#type = r#type;
                self.modified_at.replace(modified_at);
            }
            SchemaUpdated {
                template_id: _,
                schema,
                modified_at,
            } => {
                *self.schema = Some(schema);
                self.modified_at.replace(modified_at);
            }
            SchemaPropertiesAttributesUpdated {
                template_id: _,
                schema_properties_attributes,
                modified_at,
            } => {
                // No attributes are stored as `None`, as `CreateNewTemplate` stores them.
                self.schema_properties_attributes =
                    (!schema_properties_attributes.is_empty()).then_some(schema_properties_attributes);
                self.modified_at.replace(modified_at);
            }
            CredentialExpirationUpdated {
                template_id: _,
                credential_expiration,
                modified_at,
            } => {
                self.credential_expiration = credential_expiration;
                self.modified_at.replace(modified_at);
            }
            HolderAuthorizationUpdated {
                template_id: _,
                holder_authorization,
                modified_at,
            } => {
                self.holder_authorization = holder_authorization;
                self.modified_at.replace(modified_at);
            }
            SigningAlgorithmUpdated {
                template_id: _,
                signing_algorithm,
                modified_at,
            } => {
                self.signing_algorithm = signing_algorithm;
                self.modified_at.replace(modified_at);
            }
            OriginUpdated {
                template_id: _,
                origin,
                modified_at,
            } => {
                self.origin = origin;
                self.modified_at.replace(modified_at);
            }
            TemplateDeleted { template_id } => {
                *self = Self::default();
                self.template_id = template_id;
                self.status = Status::Deleted;
            }
        }
    }
}

fn validate_json_schema(schema: &serde_json::Value) -> Result<(), TemplateError> {
    template_schema_validator(schema)
        .map(|_| ())
        .map_err(TemplateError::InvalidSchema)?;

    // The schema describes the claims of a credential, which are an object. Arrays belong to its properties.
    if is_array_schema(schema) {
        return Err(TemplateError::InvalidSchema(
            "The schema of a template describes an object and cannot be an array. \
             Define arrays as properties of the schema."
                .to_string(),
        ));
    }
    Ok(())
}

/// Whether a schema node describes an array: its `type` is `"array"`, or a list of types that has it.
pub fn is_array_schema(schema: &serde_json::Value) -> bool {
    match schema.get("type") {
        Some(serde_json::Value::String(r#type)) => r#type == "array",
        Some(serde_json::Value::Array(types)) => types.iter().any(|r#type| r#type.as_str() == Some("array")),
        _ => false,
    }
}

/// Validates that no property of an Open Badges template schema (at any nesting level) has `"type": "array"`.
///
/// The shape of an Open Badges credential is given by the standard, and UniCore checks the schema against it property
/// by property. Templates of the other data models may hold arrays, see ADR 0012.
fn validate_open_badges_schema_no_array_types(schema: &serde_json::Value) -> Result<(), TemplateError> {
    if is_array_schema(schema) {
        return Err(TemplateError::InvalidSchema(
            "Array types are not supported in Open Badges template schemas. \
             Define only object and scalar fields."
                .to_string(),
        ));
    }

    if let Some(properties) = schema.get("properties").and_then(|p| p.as_object()) {
        for value in properties.values() {
            validate_open_badges_schema_no_array_types(value)?;
        }
    }

    Ok(())
}

/// Normalizes and validates the `type` field.
///
/// - Drops blank/whitespace-only entries.
/// - For OpenBadges 3.0: enforces that exactly one badge-specific subtype is present,
///   that no extra types are included, and defaults to `['VerifiableCredential', 'OpenBadgeCredential']`
///   for empty or incomplete input.
/// - For all other data models: ensures `VerifiableCredential` is present (adds it if missing),
///   deduplicates, and applies canonical ordering (VerifiableCredential first).
fn normalize_and_validate_type(type_input: Vec<String>, data_model: &DataModel) -> Result<Vec<String>, TemplateError> {
    // Drop blank/whitespace-only entries.
    let filtered: Vec<String> = type_input.into_iter().filter(|t| !t.trim().is_empty()).collect();

    match data_model {
        DataModel::OpenBadges3_0 => normalize_open_badges_type(filtered),
        _ => normalize_standard_type(filtered),
    }
}

fn normalize_standard_type(filtered: Vec<String>) -> Result<Vec<String>, TemplateError> {
    const VC: &str = "VerifiableCredential";

    // Empty input defaults to ['VerifiableCredential'].
    if filtered.is_empty() {
        return Ok(vec![VC.to_string()]);
    }

    // Deduplicate preserving first-seen order.
    let mut seen = std::collections::HashSet::new();
    let deduped: Vec<String> = filtered.into_iter().filter(|t| seen.insert(t.clone())).collect();

    // Canonical order: VerifiableCredential first, then extras.
    let mut result = vec![VC.to_string()];
    for t in &deduped {
        if t != VC {
            result.push(t.clone());
        }
    }

    Ok(result)
}

fn normalize_open_badges_type(filtered: Vec<String>) -> Result<Vec<String>, TemplateError> {
    const OBC: &str = "OpenBadgeCredential";
    const AC: &str = "AchievementCredential";
    const VC: &str = "VerifiableCredential";

    // Empty or only-VC input defaults to ['VerifiableCredential', 'OpenBadgeCredential'].
    if filtered.is_empty() || (filtered.len() == 1 && filtered[0] == VC) {
        return Ok(vec![VC.to_string(), OBC.to_string()]);
    }

    let has_obc = filtered.contains(&OBC.to_string());
    let has_ac = filtered.contains(&AC.to_string());

    if has_obc && has_ac {
        return Err(TemplateError::InvalidType(
            "OpenBadges type cannot include both `OpenBadgeCredential` and `AchievementCredential`".to_string(),
        ));
    }

    // No extra types allowed beyond VC, OBC, AC.
    let allowed = [VC, OBC, AC];
    let extras: Vec<&str> = filtered
        .iter()
        .filter(|t| !allowed.contains(&t.as_str()))
        .map(|t| t.as_str())
        .collect();
    if !extras.is_empty() {
        return Err(TemplateError::InvalidType(format!(
            "OpenBadges type includes disallowed extra entries: [{}]",
            extras.join(", ")
        )));
    }

    // Must contain exactly one badge-specific subtype; deduplicate preserving order.
    let badge_type = if has_obc { OBC } else { AC };

    Ok(vec![VC.to_string(), badge_type.to_string()])
}

/// Trims a description. A blank one is absent, so `CreateNewTemplate` and `UpdateDescription` store the same value for
/// the same input.
fn normalize_description(description: &str) -> Option<String> {
    let description = description.trim();
    (!description.is_empty()).then(|| description.to_string())
}

/// Normalizes a tags vector: trims each entry, drops empty entries, deduplicates
/// preserving first-seen order.  Returns `None` when the result would be empty.
fn normalize_tags(tags: Option<Vec<String>>) -> Option<Vec<String>> {
    let tags = tags?;

    let mut seen = std::collections::HashSet::new();
    let normalized: Vec<String> = tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .filter(|t| seen.insert(t.clone()))
        .collect();

    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

impl Template {
    /// The events of `ReplaceContent`: each field's own update command, decided in turn against the template as the
    /// earlier ones left it, so every field is validated by the same rules as on its own and nothing is emitted unless
    /// all of them pass. A command that changes no public content emits nothing; the origin is always set, last.
    fn replace_content(
        &self,
        template_id: String,
        content: PublicTemplateContent,
        origin: Option<TemplateOrigin>,
    ) -> Result<Vec<TemplateEvent>, TemplateError> {
        use TemplateCommand::*;

        ensure_template_editable(&self.status)?;
        if content.data_model != self.data_model {
            return Err(TemplateError::DataModelImmutable);
        }
        if content.holder_type != self.holder_type {
            return Err(TemplateError::HolderTypeImmutable);
        }

        let PublicTemplateContent {
            title,
            description,
            display,
            r#type,
            tags,
            credential_expiration,
            schema,
            schema_properties_attributes,
            ..
        } = content;

        let mut commands = vec![
            UpdateTitle {
                template_id: template_id.clone(),
                title,
            },
            UpdateDisplay {
                template_id: template_id.clone(),
                display,
            },
            // Empty tags and an empty description clear the field.
            UpdateTags {
                template_id: template_id.clone(),
                tags: tags.unwrap_or_default(),
            },
            UpdateCredentialExpiration {
                template_id: template_id.clone(),
                credential_expiration,
            },
            UpdateDescription {
                template_id: template_id.clone(),
                description: description.unwrap_or_default(),
            },
            UpdateType {
                template_id: template_id.clone(),
                r#type,
            },
        ];
        if let Some(schema) = schema {
            commands.push(UpdateSchema {
                template_id: template_id.clone(),
                schema,
            });
        }
        // No attributes clear them, except for W3C VC 1.1, which never has any.
        let schema_properties_attributes = schema_properties_attributes.unwrap_or_default();
        if self.data_model != DataModel::W3CVcDataModelV1_1 || !schema_properties_attributes.is_empty() {
            commands.push(UpdateSchemaPropertiesAttributes {
                template_id: template_id.clone(),
                schema_properties_attributes,
            });
        }

        let mut template = self.clone();
        let mut events = Vec::new();
        for command in commands {
            let before = template.public_content();
            let emitted = template.decide(command)?;
            for event in &emitted {
                template.apply(event.clone());
            }
            if template.public_content() != before {
                events.extend(emitted);
            }
        }

        if let Some(ref origin) = origin {
            origin.validate()?;
        }

        #[cfg(not(test))]
        let modified_at = chrono::Utc::now().to_rfc3339();
        #[cfg(test)]
        let modified_at = test_utils::modified_at();

        events.push(TemplateEvent::OriginUpdated {
            template_id,
            origin,
            modified_at,
        });
        Ok(events)
    }

    /// The events `command` emits against this template, or why it is refused. Nothing is written.
    fn decide(&self, command: TemplateCommand) -> Result<Vec<TemplateEvent>, TemplateError> {
        use TemplateCommand::*;
        use TemplateEvent::*;

        match command {
            CreateNewTemplate {
                template_id,
                source_template_id,
                title,
                display,
                data_model,
                holder_type,
                tags,
                status,
                visibility,
                credential_expiration,
                signing_algorithm,
                description,
                r#type,
                schema,
                schema_properties_attributes,
                holder_authorization,
                origin,
            } => {
                // Only Draft and Published are allowed on creation.
                if matches!(status, Status::Archived | Status::Deleted) {
                    return Err(TemplateError::InvalidStatusOnCreate);
                }

                // Validate that a title is provided
                let title = title.trim().to_string();
                if title.is_empty() {
                    return Err(TemplateError::MissingTitle);
                }

                // Normalize type (defaults, canonical order, dedup).
                let r#type = normalize_and_validate_type(r#type, &data_model)?;

                // Normalize tags.
                let tags = normalize_tags(tags);

                // Normalized like `UpdateDescription`, so the same input stores the same description either way.
                let description = description.as_deref().and_then(normalize_description);

                // Trimmed like `UpdateSchemaPropertiesAttributes`.
                let schema_properties_attributes = schema_properties_attributes
                    .map(trim_and_deduplicate_attribute_keys)
                    .transpose()?;

                // Validate the credential expiration value if provided.
                let credential_expiration = credential_expiration.unwrap_or_default();
                validate_expiration(&credential_expiration)?;

                if let Some(signing_algorithm) = signing_algorithm {
                    validate_signing_algorithm(signing_algorithm, &data_model, &holder_type)?;
                }

                if let Some(ref origin) = origin {
                    origin.validate()?;
                }

                // W3C VC 1.1 does not expose claim metadata and must not have
                // schemaPropertiesAttributes.
                if data_model == DataModel::W3CVcDataModelV1_1
                    && schema_properties_attributes.as_ref().is_some_and(|a| !a.is_empty())
                {
                    return Err(TemplateError::SchemaPropertiesAttributesNotAllowed);
                }

                // For OpenBadges 3.0 templates, validate that the required properties are present
                // in the user-supplied schema. They are NOT auto-added.
                let schema = if data_model == DataModel::OpenBadges3_0 {
                    let mut s = (*schema).unwrap_or(serde_json::json!({"type": "object"}));
                    // Ensure schema has "type": "object" and "properties"
                    if let Some(obj) = s.as_object_mut() {
                        obj.entry("type").or_insert(serde_json::json!("object"));
                        obj.entry("properties").or_insert(serde_json::json!({}));
                    }
                    validate_open_badges_required_properties(&s)?;
                    // Ensure required keys are included in schema.required
                    ensure_schema_required_keys(&mut s);
                    Box::new(Some(s))
                } else {
                    schema
                };

                if let Some(ref s) = *schema {
                    validate_json_schema(s)?;

                    if data_model == DataModel::OpenBadges3_0 {
                        validate_open_badges_schema_no_array_types(s)?;
                        validate_open_badges_schema_properties(s)?;
                    }
                }

                if let Some(ref attrs) = schema_properties_attributes {
                    if !attrs.is_empty() {
                        validate_schema_properties_attributes(&schema, attrs)?;
                    }
                }

                // For OpenBadges 3.0 templates, auto-populate non_removable attributes
                // for schema properties. Only required standard fields are non-removable.
                let schema_properties_attributes = if data_model == DataModel::OpenBadges3_0 {
                    if let Some(ref s) = *schema {
                        let leaf_paths = collect_leaf_paths(s);
                        let required_paths = open_badges_required_leaf_paths();
                        let mut attrs = schema_properties_attributes.unwrap_or_default();
                        for key in leaf_paths {
                            let is_required = required_paths.contains(&key);
                            let attr = attrs.entry(key).or_insert(PropertyAttribute {
                                selectively_disclosable: false,
                                non_removable: false,
                                r#type: None,
                            });
                            attr.non_removable = is_required;
                        }
                        Some(attrs)
                    } else {
                        schema_properties_attributes
                    }
                } else {
                    // Normalize empty map to None.
                    schema_properties_attributes.filter(|a| !a.is_empty())
                };

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![TemplateCreated {
                    template_id,
                    source_template_id,
                    title,
                    display,
                    data_model,
                    holder_type,
                    modified_at,
                    tags,
                    status,
                    visibility,
                    credential_expiration,
                    signing_algorithm,
                    description,
                    r#type,
                    schema,
                    schema_properties_attributes,
                    holder_authorization,
                    origin,
                }])
            }
            UpdateTitle { template_id, title } => {
                ensure_template_editable(&self.status)?;

                let title = title.trim().to_string();
                if title.is_empty() {
                    return Err(TemplateError::MissingTitle);
                }

                if self.title == title {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![TitleUpdated {
                    template_id,
                    title,
                    modified_at,
                }])
            }
            UpdateDisplay { template_id, display } => {
                ensure_template_editable(&self.status)?;

                // An empty `display.name` is stored verbatim: it means "no explicit display name",
                // and the read paths resolve it to the current title. Materializing the title here
                // would freeze it, so later title updates would no longer reach the wallet.
                if self.display.as_ref() == Some(&display) {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![DisplayUpdated {
                    template_id,
                    display,
                    modified_at,
                }])
            }
            UpdateTags { template_id, tags } => {
                ensure_template_editable(&self.status)?;

                // Normalize: trim, dedup, drop empty.  Empty result is stored as None via apply.
                let normalized = normalize_tags(Some(tags));
                if self.tags == normalized {
                    return Ok(vec![]);
                }
                let tags = normalized.unwrap_or_default();

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![TagsUpdated {
                    template_id,
                    tags,
                    modified_at,
                }])
            }
            UpdateStatus { template_id, status } => {
                ensure_status_transition_allowed(&self.status, &status)?;

                if self.status == status {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![StatusUpdated {
                    template_id,
                    status,
                    modified_at,
                }])
            }
            UpdateVisibility {
                template_id,
                visibility,
            } => {
                ensure_template_editable(&self.status)?;

                if self.status == Status::Draft && visibility == Visibility::Public {
                    return Err(TemplateError::DraftTemplateCannotBePublic);
                }

                if self.visibility == visibility {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![VisibilityUpdated {
                    template_id,
                    visibility,
                    modified_at,
                }])
            }
            UpdateDescription {
                template_id,
                description,
            } => {
                ensure_template_editable(&self.status)?;

                // An empty description clears the field (stored as None via apply).
                let normalized = normalize_description(&description);
                if self.description == normalized {
                    return Ok(vec![]);
                }
                let description = normalized.unwrap_or_default();

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![DescriptionUpdated {
                    template_id,
                    description,
                    modified_at,
                }])
            }
            UpdateType { template_id, r#type } => {
                ensure_template_editable(&self.status)?;

                let r#type = normalize_and_validate_type(r#type, &self.data_model)?;
                if self.r#type == r#type {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![TypeUpdated {
                    template_id,
                    r#type,
                    modified_at,
                }])
            }
            UpdateSchema { template_id, schema } => {
                ensure_template_editable(&self.status)?;

                validate_json_schema(&schema)?;

                if self.data_model == DataModel::OpenBadges3_0 {
                    validate_open_badges_schema_no_array_types(&schema)?;
                    validate_open_badges_schema_properties(&schema)?;
                    validate_open_badges_required_properties(&schema)?;
                }

                // Ensure required keys are included in schema.required for OpenBadges 3.0
                let mut schema = schema;
                if self.data_model == DataModel::OpenBadges3_0 {
                    ensure_schema_required_keys(&mut schema);
                }

                // Enforce non-removable properties: reject if any property with non_removable=true
                // is missing from the new schema.
                if let Some(ref existing_attrs) = self.schema_properties_attributes {
                    let new_property_paths = collect_property_paths(&schema);
                    let immutable_missing: Vec<&str> = existing_attrs
                        .iter()
                        .filter(|(_, attr)| attr.non_removable)
                        .filter(|(k, _)| !new_property_paths.contains(*k))
                        .map(|(k, _)| k.as_str())
                        .collect();

                    if !immutable_missing.is_empty() {
                        return Err(TemplateError::NonRemovablePropertyViolation(format!(
                            "The following non-removable properties cannot be removed from the schema: [{}]",
                            immutable_missing.join(", ")
                        )));
                    }
                }

                if self.schema.as_ref().as_ref() == Some(&schema) {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                let mut events = vec![SchemaUpdated {
                    template_id: template_id.clone(),
                    schema: schema.clone(),
                    modified_at: modified_at.clone(),
                }];

                // Prune schema_properties_attributes whose keys no longer exist in the new schema.
                if let Some(ref existing_attrs) = self.schema_properties_attributes {
                    let new_property_paths = collect_property_paths(&schema);
                    let pruned: HashMap<String, PropertyAttribute> = existing_attrs
                        .iter()
                        .filter(|(k, _)| new_property_paths.contains(*k))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();

                    if pruned.len() != existing_attrs.len() {
                        events.push(SchemaPropertiesAttributesUpdated {
                            template_id,
                            schema_properties_attributes: pruned,
                            modified_at,
                        });
                    }
                }

                Ok(events)
            }
            UpdateSchemaPropertiesAttributes {
                template_id,
                schema_properties_attributes,
            } => {
                ensure_template_editable(&self.status)?;

                // W3C VC 1.1 does not expose claim metadata and must not have
                // schemaPropertiesAttributes.
                if self.data_model == DataModel::W3CVcDataModelV1_1 {
                    return Err(TemplateError::SchemaPropertiesAttributesNotAllowed);
                }

                // Trim keys and detect collisions after trimming.
                let schema_properties_attributes = trim_and_deduplicate_attribute_keys(schema_properties_attributes)?;

                validate_schema_properties_attributes(&self.schema, &schema_properties_attributes)?;

                // The `non_removable` flag is system-determined by the data model and cannot
                // be altered through any command. Override it with the existing values.
                let schema_properties_attributes = enforce_non_removable_flag(
                    schema_properties_attributes,
                    &self.schema_properties_attributes,
                    &self.data_model,
                );

                if self.schema_properties_attributes.as_ref() == Some(&schema_properties_attributes)
                    || (self.schema_properties_attributes.is_none() && schema_properties_attributes.is_empty())
                {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![SchemaPropertiesAttributesUpdated {
                    template_id,
                    schema_properties_attributes,
                    modified_at,
                }])
            }
            DeleteTemplate { template_id } => {
                ensure_template_can_be_deleted(&self.status)?;
                Ok(vec![TemplateDeleted { template_id }])
            }
            UpdateCredentialExpiration {
                template_id,
                credential_expiration,
            } => {
                ensure_template_editable(&self.status)?;

                validate_expiration(&credential_expiration)?;

                if self.credential_expiration == credential_expiration {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![CredentialExpirationUpdated {
                    template_id,
                    credential_expiration,
                    modified_at,
                }])
            }
            UpdateHolderAuthorization {
                template_id,
                holder_authorization,
            } => {
                ensure_template_editable(&self.status)?;

                if self.holder_authorization == holder_authorization {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![HolderAuthorizationUpdated {
                    template_id,
                    holder_authorization,
                    modified_at,
                }])
            }
            UpdateSigningAlgorithm {
                template_id,
                signing_algorithm,
            } => {
                ensure_template_editable(&self.status)?;

                if let Some(signing_algorithm) = signing_algorithm {
                    validate_signing_algorithm(signing_algorithm, &self.data_model, &self.holder_type)?;
                }

                if self.signing_algorithm == signing_algorithm {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![SigningAlgorithmUpdated {
                    template_id,
                    signing_algorithm,
                    modified_at,
                }])
            }
            ReplaceContent {
                template_id,
                content,
                origin,
            } => self.replace_content(template_id, *content, origin),
            UpdateOrigin { template_id, origin } => {
                ensure_template_editable(&self.status)?;

                if let Some(ref origin) = origin {
                    origin.validate()?;
                }

                if self.origin == origin {
                    return Ok(vec![]);
                }

                #[cfg(not(test))]
                let modified_at = chrono::Utc::now().to_rfc3339();
                #[cfg(test)]
                let modified_at = test_utils::modified_at();

                Ok(vec![OriginUpdated {
                    template_id,
                    origin,
                    modified_at,
                }])
            }
        }
    }
}

fn ensure_template_editable(status: &Status) -> Result<(), TemplateError> {
    match status {
        Status::Draft | Status::Published => Ok(()),
        Status::Archived => Err(TemplateError::ArchivedTemplateImmutable),
        Status::Deleted => Err(TemplateError::DeletedTemplateTerminal),
    }
}

fn ensure_status_transition_allowed(current: &Status, next: &Status) -> Result<(), TemplateError> {
    use Status::*;

    match (current, next) {
        (Deleted, _) => Err(TemplateError::DeletedTemplateTerminal),
        (Draft, Draft | Published | Archived | Deleted) => Ok(()),
        (Published, Published | Archived) => Ok(()),
        (Published, Deleted) => Err(TemplateError::ArchiveBeforeDeleteRequired),
        (Archived, Archived | Published | Deleted) => Ok(()),
        (from, to) => Err(TemplateError::InvalidStatusTransition(format!(
            "cannot transition template status from `{}` to `{}`",
            status_name(from),
            status_name(to)
        ))),
    }
}

fn ensure_template_can_be_deleted(status: &Status) -> Result<(), TemplateError> {
    match status {
        Status::Draft | Status::Archived => Ok(()),
        Status::Published => Err(TemplateError::ArchiveBeforeDeleteRequired),
        Status::Deleted => Err(TemplateError::DeletedTemplateTerminal),
    }
}

fn status_name(status: &Status) -> &'static str {
    match status {
        Status::Draft => "draft",
        Status::Published => "published",
        Status::Archived => "archived",
        Status::Deleted => "deleted",
    }
}

/// Whether the credentials of a template of `data_model` for holders of `holder_type` are issued as `jwt_vc_json`.
/// Neither changes during a template's life.
pub fn issues_jwt_vc_json(data_model: &DataModel, holder_type: &HolderType) -> bool {
    *data_model == DataModel::W3CVcDataModelV1_1 || *holder_type == HolderType::Organization
}

/// The formats the credentials of a template can be issued in, the default one first.
///
/// Only W3C VC 2.0 templates for individuals can also be issued as `dc+sd-jwt`: an SD-JWT VC is no W3C credential, so
/// an Open Badge or a European Digital Credential issued as one would no longer be one.
pub fn credential_formats(data_model: &DataModel, holder_type: &HolderType) -> &'static [SignedCredentialFormat] {
    if issues_jwt_vc_json(data_model, holder_type) {
        &[SignedCredentialFormat::JwtVcJson]
    } else if *data_model == DataModel::W3CVcDataModelV2_0 {
        &[SignedCredentialFormat::VcSdJwt, SignedCredentialFormat::DcSdJwt]
    } else {
        &[SignedCredentialFormat::VcSdJwt]
    }
}

/// Refuses an algorithm UniCore doesn't sign credentials with, or not in the format the template's credentials are
/// issued in. Whether a key signs with it is checked when a credential is created.
fn validate_signing_algorithm(
    signing_algorithm: JwsAlgorithm,
    data_model: &DataModel,
    holder_type: &HolderType,
) -> Result<(), TemplateError> {
    if !CREDENTIAL_SIGNING_ALGORITHMS.contains(&signing_algorithm) {
        return Err(TemplateError::UnsupportedSigningAlgorithm(signing_algorithm));
    }
    if issues_jwt_vc_json(data_model, holder_type) && !JWT_VC_JSON_SIGNING_ALGORITHMS.contains(&signing_algorithm) {
        return Err(TemplateError::UnsupportedSigningAlgorithmForFormat {
            algorithm: signing_algorithm,
            format: "jwt_vc_json",
        });
    }
    Ok(())
}

fn validate_expiration(expiration: &Expiration) -> Result<(), TemplateError> {
    match expiration {
        Expiration::Never => Ok(()),
        Expiration::Duration(s) => iso8601::duration(s)
            .map(|_| ())
            .map_err(|_| TemplateError::InvalidExpiration(format!("`{s}` is not a valid ISO 8601 duration"))),
        Expiration::DateTime(s) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|_| ())
            .map_err(|e| TemplateError::InvalidExpiration(format!("`{s}` is not a valid ISO 8601 datetime: {e}"))),
    }
}

/// Collects the JSON Pointer paths (RFC 6901) of all leaf properties in a JSON Schema: `/fieldName`, `/parent/child`.
///
/// - An object with defined, non-empty sub-properties is not a leaf; its descendants are collected instead.
/// - An object without sub-properties is a leaf.
/// - An array is a leaf, whatever else its schema holds: paths never descend into `items`, and `properties` say
///   nothing about an array.
fn collect_leaf_paths(schema: &serde_json::Value) -> std::collections::HashSet<String> {
    let mut paths = std::collections::HashSet::new();
    collect_paths_with_prefix(schema, "", false, &mut paths);
    paths
}

/// Collects the JSON Pointer paths (RFC 6901) of all properties in a JSON Schema: the leaves of
/// [`collect_leaf_paths`] and the objects that hold them. These are the paths a `schemaPropertiesAttributes` key may
/// address: a leaf, or an object or array as a whole (ADR 0012).
fn collect_property_paths(schema: &serde_json::Value) -> std::collections::HashSet<String> {
    let mut paths = std::collections::HashSet::new();
    collect_paths_with_prefix(schema, "", true, &mut paths);
    paths
}

fn collect_paths_with_prefix(
    schema: &serde_json::Value,
    prefix: &str,
    include_objects: bool,
    paths: &mut std::collections::HashSet<String>,
) {
    let properties = match schema.get("properties").and_then(|p| p.as_object()) {
        Some(p) => p,
        None => return,
    };

    for (key, value) in properties {
        // RFC 6901: escape `~` as `~0` and `/` as `~1` in key segments.
        let escaped_key = key.replace('~', "~0").replace('/', "~1");
        let path = format!("{}/{}", prefix, escaped_key);

        let has_sub_properties = !is_array_schema(value)
            && value
                .get("properties")
                .and_then(|p| p.as_object())
                .is_some_and(|p| !p.is_empty());

        if has_sub_properties {
            collect_paths_with_prefix(value, &path, include_objects, paths);
        }
        if include_objects || !has_sub_properties {
            paths.insert(path);
        }
    }
}

fn validate_schema_properties_attributes(
    schema: &Option<serde_json::Value>,
    attributes: &HashMap<String, PropertyAttribute>,
) -> Result<(), TemplateError> {
    let property_paths = match schema {
        Some(s) => collect_property_paths(s),
        None => std::collections::HashSet::new(),
    };

    let mut invalid_keys: Vec<&str> = attributes
        .keys()
        .filter(|k| !property_paths.contains(*k))
        .map(|k| k.as_str())
        .collect();

    if !invalid_keys.is_empty() {
        invalid_keys.sort();
        return Err(TemplateError::InvalidSchemaPropertiesAttributes(format!(
            "The following keys do not match any field in schema.properties: [{}]",
            invalid_keys.join(", ")
        )));
    }

    Ok(())
}

/// Trims each key in `attributes` and returns a new map with trimmed keys.
/// Returns an error if two distinct keys collide after trimming.
fn trim_and_deduplicate_attribute_keys(
    attributes: HashMap<String, PropertyAttribute>,
) -> Result<HashMap<String, PropertyAttribute>, TemplateError> {
    let mut result: HashMap<String, PropertyAttribute> = HashMap::new();
    for (key, value) in attributes {
        let trimmed = key.trim().to_string();
        if result.contains_key(&trimmed) {
            return Err(TemplateError::DuplicateSchemaPropertiesAttributeKey(trimmed));
        }
        result.insert(trimmed, value);
    }
    Ok(result)
}

/// Ensures the `non_removable` flag on each property attribute is the system-determined one. Users cannot alter
/// `non_removable` through commands.
///
/// An attribute the template already has keeps its flag. One it doesn't have gets the flag the data model gives it,
/// as on create: an Open Badges template that lost the attribute of a required property gets a non-removable one
/// back.
fn enforce_non_removable_flag(
    mut new_attrs: HashMap<String, PropertyAttribute>,
    existing_attrs: &Option<HashMap<String, PropertyAttribute>>,
    data_model: &DataModel,
) -> HashMap<String, PropertyAttribute> {
    let required_paths = if *data_model == DataModel::OpenBadges3_0 {
        open_badges_required_leaf_paths()
    } else {
        Vec::new()
    };
    for (key, new_attr) in &mut new_attrs {
        new_attr.non_removable = match existing_attrs.as_ref().and_then(|existing| existing.get(key)) {
            Some(existing_attr) => existing_attr.non_removable,
            None => required_paths.contains(key),
        };
    }
    new_attrs
}

#[cfg(test)]
#[path = "aggregate_tests.rs"]
mod document_tests;

#[cfg(feature = "test_utils")]
pub mod test_utils {
    use super::*;
    use rstest::fixture;

    #[fixture]
    pub fn template_id() -> String {
        "template_id".to_string()
    }

    #[fixture]
    pub fn title() -> String {
        "Sample Template".to_string()
    }

    #[fixture]
    pub fn display() -> Option<Display> {
        Some(Display {
            name: "Sample Display".to_string(),
            logo: None,
        })
    }

    #[fixture]
    pub fn data_model() -> DataModel {
        DataModel::W3CVcDataModelV2_0
    }

    #[fixture]
    pub fn holder_type() -> HolderType {
        HolderType::Individual
    }

    #[fixture]
    pub fn modified_at() -> String {
        "2024-01-01T00:00:00Z".to_string()
    }

    #[fixture]
    pub fn tags() -> Option<Vec<String>> {
        Some(vec!["tag1".to_string(), "tag2".to_string()])
    }

    #[fixture]
    pub fn status() -> Status {
        Status::Draft
    }

    #[fixture]
    pub fn visibility() -> Visibility {
        Visibility::Private
    }

    #[fixture]
    pub fn description() -> Option<String> {
        Some("Sample description".to_string())
    }

    #[fixture]
    pub fn r#type() -> Vec<String> {
        vec![
            "VerifiableCredential".to_string(),
            "Type1".to_string(),
            "Type2".to_string(),
        ]
    }

    #[fixture]
    pub fn schema() -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" }
            }
        }))
    }

    #[fixture]
    pub fn schema_properties_attributes() -> Option<HashMap<String, PropertyAttribute>> {
        let mut config = HashMap::new();
        config.insert(
            "/name".to_string(),
            PropertyAttribute {
                selectively_disclosable: true,
                non_removable: false,
                r#type: None,
            },
        );
        Some(config)
    }

    /// A template with nested objects, lists and tables as a form builder writes it, and claims that satisfy it:
    /// `schema`, `schemaPropertiesAttributes` and `claims`.
    fn structured_template_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("structured_template_fixture.json"))
            .expect("structured_template_fixture.json must be valid JSON")
    }

    pub fn structured_schema() -> serde_json::Value {
        structured_template_fixture()["schema"].clone()
    }

    pub fn structured_schema_properties_attributes() -> HashMap<String, PropertyAttribute> {
        serde_json::from_value(structured_template_fixture()["schemaPropertiesAttributes"].clone())
            .expect("the fixture's attributes must be property attributes")
    }

    pub fn structured_claims() -> serde_json::Value {
        structured_template_fixture()["claims"].clone()
    }
}
