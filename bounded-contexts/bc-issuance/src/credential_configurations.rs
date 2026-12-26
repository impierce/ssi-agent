//! Keeps the credential configurations of the issuer in step with the templates of the library context: the
//! configuration of a published template is advertised, that of any other template is not. The template ID is the
//! credential configuration ID.
//!
//! [`CredentialConfigurationProjection`] says what an event of a template means for its configuration;
//! [`TemplateReaction`](crate::template_reaction::TemplateReaction) feeds it the events of the library context. The
//! deciders of the server config write nothing for a configuration it has, or does not have, so every event may be
//! reacted to on every instance, at every start, without a read model and without a position kept anywhere
//! (`model/issuance/FINDINGS.md`, section 8, D7).

use crate::access::Access;
use crate::error::ServerConfigError;
use crate::facade::{Failure, Issuance};
use agent_shared::config::CredentialConfiguration;
use architecturekit::{Categorized, Category};
use bc_library::is_array_schema;
use bc_library::issues_jwt_vc_json;
use bc_library::open_badges::is_open_badges_standard_property;
use bc_library::template::TemplateEvent;
use bc_library::values::{DataModel, Display, FormFieldType, PropertyAttribute, Status};
use bc_library::views::Template;
use eventsourcingdb::StoreFailure;
use oid4vc_core::claim_path_pointer::{ClaimPathElement, ClaimPathPointer};
use oid4vci::credential_issuer::credential_configurations_supported::{
    ClaimDescription, ClaimDescriptionDisplay, CredentialConfigurationsSupportedDisplay, CredentialMetadata,
    Logo as OidcLogo,
};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;

/// A change of the credential configuration of a template that the store did not make. A command the decider refuses
/// is no such failure: it would be refused again.
#[derive(Debug, thiserror::Error)]
#[error("the credential configuration of the template {template_id} could not be changed")]
pub struct CredentialConfigurationFailure {
    template_id: String,
    #[source]
    cause: StoreFailure,
}

impl CredentialConfigurationFailure {
    /// Whether the database accepts no further events.
    pub(crate) fn is_refused_write(&self) -> bool {
        matches!(self.cause, StoreFailure::WritesRefused { .. })
    }

    #[cfg(test)]
    pub(crate) fn of(cause: StoreFailure) -> Self {
        Self {
            template_id: "t1".to_string(),
            cause,
        }
    }
}

/// A conflict and a database that cannot be reached may pass, and so may a database that accepts no further events,
/// as `ArchitectureKit` sorts it. So may a write whose outcome is unknown: the command is decided again on the server
/// config as it is then, and its decider writes nothing for a change that is there. Any other failure will not pass.
impl Categorized for CredentialConfigurationFailure {
    fn category(&self) -> Option<Category> {
        match self.cause {
            StoreFailure::Conflict
            | StoreFailure::Unavailable(_)
            | StoreFailure::WritesRefused { .. }
            | StoreFailure::OutcomeUnknown(_) => Some(Category::Transient),
            StoreFailure::Unverified(_) | StoreFailure::Unexpected(_) => Some(Category::Permanent),
        }
    }
}

pub struct CredentialConfigurationProjection {
    issuance: Arc<Issuance>,
}

impl CredentialConfigurationProjection {
    #[must_use]
    pub fn new(issuance: Arc<Issuance>) -> Self {
        Self { issuance }
    }

    /// Reacts to `event`, an event of the template `template`, which is the template as its events say after `event`.
    /// A command the decider refuses is logged, and the event counts as reacted to.
    ///
    /// # Errors
    ///
    /// If the store fails to change the server config. Reacting to the event again makes up for it.
    pub async fn react(
        &self,
        event: &TemplateEvent,
        template: &Template,
    ) -> Result<(), CredentialConfigurationFailure> {
        let template_id = template.template_id.as_str();
        match event {
            // On creation the event holds the full template; only published templates have a configuration.
            TemplateEvent::Created(created) => {
                if created.status == Status::Published {
                    self.update_credential_configuration(template_id, credential_configuration_from_template(template))
                        .await
                } else {
                    Ok(())
                }
            }

            // When the status changes to Archived or Deleted, remove the credential configuration; for any other
            // transition (e.g. Draft → Published) sync with the template.
            TemplateEvent::StatusUpdated(updated) => {
                if matches!(updated.status, Status::Archived | Status::Deleted) {
                    self.remove_credential_configuration(template_id).await
                } else {
                    self.sync(template).await
                }
            }

            // For partial updates rebuild the full credential configuration from the template.
            TemplateEvent::TitleUpdated(_)
            | TemplateEvent::DisplayUpdated(_)
            | TemplateEvent::TypeUpdated(_)
            | TemplateEvent::SchemaUpdated(_)
            | TemplateEvent::SchemaPropertiesAttributesUpdated(_)
            | TemplateEvent::HolderAuthorizationUpdated(_)
            | TemplateEvent::SigningAlgorithmUpdated(_) => self.sync(template).await,

            // When a template is deleted, remove the corresponding credential configuration.
            TemplateEvent::Deleted(_) => self.remove_credential_configuration(template_id).await,

            TemplateEvent::TagsUpdated(_)
            | TemplateEvent::VisibilityUpdated(_)
            | TemplateEvent::DescriptionUpdated(_)
            | TemplateEvent::CredentialExpirationUpdated(_)
            | TemplateEvent::OriginUpdated(_) => Ok(()),
        }
    }

    /// Converges the credential configurations of `templates`, every template of the library context as its events
    /// say, deleted ones included: the configuration of every published template is derived again, and the
    /// configuration of every other one is removed, unless it is provisioned.
    ///
    /// A configuration is otherwise derived only when its template changes, so one that an earlier version derived
    /// differently would be advertised as it was until then; a removal whose event was committed but not reacted to
    /// before a stop, or whose command failed, is made up for here. A configuration that is already current is
    /// written again by no decider, and neither is the removal of one the server config does not have.
    ///
    /// A configuration whose ID is no template of `templates` is left alone: it may be provisioned, or derived from a
    /// template the instance no longer has, and the server config cannot tell these apart.
    ///
    /// # Errors
    ///
    /// If the store fails to change the server config, at the first template it fails for. Converging again makes up
    /// for it.
    pub async fn resync(&self, templates: &[Template]) -> Result<(), CredentialConfigurationFailure> {
        for template in templates {
            if template.status == Status::Published {
                self.update_credential_configuration(
                    &template.template_id,
                    credential_configuration_from_template(template),
                )
                .await?;
            } else {
                match self
                    .issuance
                    .remove_credential_configuration(&Access::internal(), &template.template_id, false)
                    .await
                {
                    Ok(_) | Err(Failure::Refused(ServerConfigError::RemoveProvisionedCredentialConfigurationError)) => {
                    }
                    Err(error) => {
                        let refusal = refusal(&template.template_id, error)?;
                        warn!(
                            template_id = template.template_id,
                            error = %refusal,
                            "Failed to remove credential configuration of a template"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Keeps the credential configuration of `template` synchronized for published templates only.
    async fn sync(&self, template: &Template) -> Result<(), CredentialConfigurationFailure> {
        let template_id = template.template_id.as_str();
        match template.status {
            Status::Published => {
                self.update_credential_configuration(template_id, credential_configuration_from_template(template))
                    .await
            }
            Status::Draft | Status::Archived | Status::Deleted => {
                self.remove_credential_configuration(template_id).await
            }
        }
    }

    /// Adds or replaces the credential configuration of a template; the decider writes nothing for the configuration
    /// the server config has.
    async fn update_credential_configuration(
        &self,
        template_id: &str,
        credential_configuration: CredentialConfiguration,
    ) -> Result<(), CredentialConfigurationFailure> {
        match self
            .issuance
            .update_credential_configuration(&Access::internal(), credential_configuration, false)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) => {
                let refusal = refusal(template_id, error)?;
                warn!(template_id, error = %refusal, "Failed to update credential configuration of a template");
                Ok(())
            }
        }
    }

    /// Removes the credential configuration associated with the given template ID; the decider writes nothing for a
    /// configuration the server config does not have.
    async fn remove_credential_configuration(&self, template_id: &str) -> Result<(), CredentialConfigurationFailure> {
        match self
            .issuance
            .remove_credential_configuration(&Access::internal(), template_id, false)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) => {
                let refusal = refusal(template_id, error)?;
                warn!(template_id, error = %refusal, "Failed to remove credential configuration of a template");
                Ok(())
            }
        }
    }
}

/// The refusal `error` is, with which a command on the credential configuration of the template `template_id` ended:
/// the reaction logs it and goes on.
///
/// # Errors
///
/// If `error` is a failure of the store, which is a failure of the reaction.
fn refusal(
    template_id: &str,
    error: Failure<ServerConfigError>,
) -> Result<Failure<ServerConfigError>, CredentialConfigurationFailure> {
    match error {
        Failure::Store(cause) => Err(CredentialConfigurationFailure {
            template_id: template_id.to_string(),
            cause,
        }),
        refused => Ok(refused),
    }
}

/// Derives a `CredentialConfiguration` from a `Template`.
///
/// The display name is taken from `template.display.name` if set, falling back to `template.title`.
/// An empty (or whitespace-only) `display.name` counts as unset: `Display.name` cannot currently
/// express "not provided", so clients that submit a `display` object before a title is known (for
/// instance when uploading a logo first) end up storing `""`. Resolving the fallback here rather
/// than materializing it into the aggregate keeps the link live: as long as no explicit display
/// name was given, later title updates keep flowing into the issuer metadata.
/// When the format is "vc+sd-jwt", claims are derived from `schema.properties`, and are mandatory where the
/// schema requires them.
///
/// The `credential_definition.type` array prefers the template's explicit `type` values.
/// Narrow fallbacks are only used when the template does not yet provide any type values.
#[must_use]
pub fn credential_configuration_from_template(template: &Template) -> CredentialConfiguration {
    let format = if issues_jwt_vc_json(&template.data_model, &template.holder_type) {
        "jwt_vc_json"
    } else {
        "vc+sd-jwt"
    }
    .to_string();

    let type_ = if template.r#type.is_empty() {
        match template.data_model {
            DataModel::W3CVcDataModelV1_1 | DataModel::W3CVcDataModelV2_0 => {
                vec!["VerifiableCredential".to_string()]
            }
            DataModel::OpenBadges3_0 => {
                vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()]
            }
            DataModel::EuropeanLearningModelV3_3 => template.r#type.clone(),
        }
    } else {
        template.r#type.clone()
    };

    let resolved_display = Display::resolve(template.display.clone(), &template.title);
    let logo = resolved_display.logo.as_ref().and_then(|logo| {
        logo.uri.parse().ok().map(|uri| OidcLogo {
            uri,
            alt_text: logo.alt_text.clone(),
        })
    });
    let display = Some(vec![CredentialConfigurationsSupportedDisplay {
        name: resolved_display.name,
        locale: None,
        logo,
        description: None,
        background_image: None,
        background_color: None,
        text_color: None,
    }]);

    let claims = if format == "vc+sd-jwt" {
        build_claims_from_schema(template, Some("credentialSubject."))
    } else if format == "dc+sd-jwt" {
        build_claims_from_schema(template, None)
    } else {
        None
    };

    CredentialConfiguration {
        credential_configuration_id: template.template_id.clone(),
        format,
        type_,
        credential_metadata: CredentialMetadata { display, claims },
        authorization: template.holder_authorization.clone(),
        signing_algorithm: template.signing_algorithm,
    }
}

/// The `format` of a value claim, from the schema `format` of its property.
const VALUE_FORMATS: [&str; 4] = ["country", "date", "date-time", "uri"];

/// Builds the claims descriptions of the template schema (`OpenID4VCI` 1.0, Appendix B.2), in the order of the schema's
/// `properties`, which a Wallet takes as the display order (Appendix B.3).
///
/// - Every property has a description, with its schema `title` as display name. An Object's description comes before
///   those of its properties. In an Open Badges template, only the properties the template adds have a display name:
///   those of OB 3.0 and `UniCore`'s own are named by the standard.
/// - An array has a description of its own. The properties of its items are described with `null` at the array's
///   position (Appendix C.1). Items that are values are described only when they carry a `format`.
/// - A display object carries a `format` for a Table (`table`), and for a value whose type a Wallet can show in a
///   better way (see [`VALUE_FORMATS`]).
/// - A claim is mandatory when every credential of the template holds it: the schema lists its property in
///   `required`, and likewise every object above it. Through an array, the array has to hold at least one item
///   (`minItems`). Whether a claim is selectively disclosable plays no part in that.
fn build_claims_from_schema(template: &Template, prefix: Option<&str>) -> Option<Vec<ClaimDescription>> {
    let schema = template.schema.as_ref().as_ref()?;
    let prefix: Vec<ClaimPathElement> = prefix
        .iter()
        .flat_map(|value| value.split('.').filter(|segment| !segment.is_empty()))
        .map(|segment| ClaimPathElement::String(segment.to_string()))
        .collect();

    let mut builder = ClaimsBuilder {
        attributes: template.schema_properties_attributes.as_ref(),
        open_badges: template.data_model == DataModel::OpenBadges3_0,
        prefix_len: prefix.len(),
        claims: Vec::new(),
    };
    builder.describe_properties(schema, &prefix, Some(""), true);

    if builder.claims.is_empty() {
        None
    } else {
        Some(builder.claims)
    }
}

struct ClaimsBuilder<'a> {
    attributes: Option<&'a HashMap<String, PropertyAttribute>>,
    /// Whether the template is an Open Badges template, whose standard properties get no display name.
    open_badges: bool,
    /// The number of path elements before the template's properties, such as `credentialSubject`.
    prefix_len: usize,
    claims: Vec<ClaimDescription>,
}

impl ClaimsBuilder<'_> {
    /// Describes the properties of the object `schema` at `path`.
    ///
    /// `pointer` is the JSON Pointer of `schema` that `schemaPropertiesAttributes` keys use, `None` inside an array:
    /// a key never leads into `items`. `always_present` is whether every credential holds an object at `path`.
    fn describe_properties(
        &mut self,
        schema: &serde_json::Value,
        path: &[ClaimPathElement],
        pointer: Option<&str>,
        always_present: bool,
    ) {
        let Some(properties) = schema.get("properties").and_then(|value| value.as_object()) else {
            return;
        };
        let required: Vec<&str> = schema
            .get("required")
            .and_then(|value| value.as_array())
            .map(|names| names.iter().filter_map(|name| name.as_str()).collect())
            .unwrap_or_default();

        for (property_name, property_schema) in properties {
            // A property name is one path element, whatever characters it holds.
            let mut property_path = path.to_vec();
            property_path.push(ClaimPathElement::String(property_name.clone()));
            // RFC 6901: escape `~` as `~0` and `/` as `~1`.
            let property_pointer =
                pointer.map(|pointer| format!("{pointer}/{}", property_name.replace('~', "~0").replace('/', "~1")));
            let mandatory = always_present && required.contains(&property_name.as_str());

            self.describe(
                property_schema,
                property_path,
                property_pointer.as_deref(),
                mandatory,
                true,
            );
        }
    }

    /// Describes the value of `schema` at `path`, then what it holds. Without `always_describe`, a value is described
    /// only when its display object has a `format`.
    fn describe(
        &mut self,
        schema: &serde_json::Value,
        path: Vec<ClaimPathElement>,
        pointer: Option<&str>,
        mandatory: bool,
        always_describe: bool,
    ) {
        let format = self.format(schema, pointer);
        if always_describe || format.is_some() {
            let name = schema
                .get("title")
                .and_then(|title| title.as_str())
                .filter(|title| !title.trim().is_empty())
                .filter(|_| !(self.open_badges && self.is_open_badges_standard_property(&path)));
            self.push(&path, mandatory, name, format);
        }

        // An array holds items, also when its schema carries `properties`, which say nothing about an array.
        if is_array_schema(schema) {
            let Some(items) = schema.get("items") else {
                return;
            };
            // Every item is there only if the array has to be one and holds at least one item.
            let has_items = mandatory
                && has_only_type(schema, "array")
                && schema
                    .get("minItems")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|min_items| min_items >= 1);
            let mut items_path = path;
            items_path.push(ClaimPathElement::Null);
            self.describe(items, items_path, None, has_items, false);
        } else if has_nested_object_properties(schema) {
            // What is inside is always there only if the value has to be an object: `null`, or any value where no
            // type is given, satisfies the schema without it.
            let always_present = mandatory && has_only_type(schema, "object");
            self.describe_properties(schema, &path, pointer, always_present);
        }
    }

    /// Whether `path` leads to a property of OB 3.0 or of `UniCore`'s own, rather than one the template adds.
    fn is_open_badges_standard_property(&self, path: &[ClaimPathElement]) -> bool {
        let property_names: Option<Vec<&str>> = path[self.prefix_len..]
            .iter()
            .map(|element| match element {
                ClaimPathElement::String(name) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        property_names.is_some_and(|property_names| is_open_badges_standard_property(&property_names))
    }

    /// The `format` of the display object of the value of `schema`: `table` for a Table, one of [`VALUE_FORMATS`] for
    /// a value. Objects, Lists and values without one of these formats need none: the data shows what they are.
    fn format(&self, schema: &serde_json::Value, pointer: Option<&str>) -> Option<&'static str> {
        let schema_format = schema.get("format").and_then(|format| format.as_str());
        if is_array_schema(schema) {
            return (schema_format == Some("table")).then_some("table");
        }
        if is_object_schema(schema) {
            return None;
        }
        if let Some(format) = VALUE_FORMATS.iter().find(|format| Some(**format) == schema_format) {
            return Some(format);
        }
        let attribute_type = pointer
            .and_then(|pointer| self.attributes?.get(pointer))
            .and_then(|attribute| attribute.r#type);
        (attribute_type == Some(FormFieldType::Country)).then_some("country")
    }

    fn push(&mut self, path: &[ClaimPathElement], mandatory: bool, name: Option<&str>, format: Option<&str>) {
        let Ok(path) = ClaimPathPointer::try_new(path.to_vec()) else {
            return;
        };
        let display = if name.is_none() && format.is_none() {
            vec![]
        } else {
            vec![ClaimDescriptionDisplay {
                name: name.map(str::to_string),
                locale: None,
                additional_parameters: format
                    .map(|format| serde_json::Map::from_iter([("format".to_string(), format.into())]))
                    .unwrap_or_default(),
            }]
        };

        self.claims.push(ClaimDescription {
            path,
            mandatory,
            display,
        });
    }
}

fn has_nested_object_properties(schema: &serde_json::Value) -> bool {
    schema
        .get("properties")
        .and_then(|value| value.as_object())
        .is_some_and(|properties| !properties.is_empty())
}

/// Whether the `type` of this schema includes `"object"`.
fn is_object_schema(schema: &serde_json::Value) -> bool {
    match schema.get("type") {
        Some(serde_json::Value::String(r#type)) => r#type == "object",
        Some(serde_json::Value::Array(types)) => types.iter().any(|r#type| r#type.as_str() == Some("object")),
        _ => false,
    }
}

/// Whether a value of this schema has to be of this type: its `type` is this one and nothing else.
fn has_only_type(schema: &serde_json::Value, expected: &str) -> bool {
    match schema.get("type") {
        Some(serde_json::Value::String(r#type)) => r#type == expected,
        Some(serde_json::Value::Array(types)) => {
            !types.is_empty() && types.iter().all(|r#type| r#type.as_str() == Some(expected))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bc_library::values::{HolderType, Logo};
    use eventsourcingdb::WriteRefusal;

    /// A conflict, a database that accepts no further events and a write whose outcome is unknown may pass, so the run
    /// of the reaction applies the event again; a failure that will not pass ends the run.
    #[test]
    fn a_store_failure_has_the_category_the_run_of_the_reaction_acts_on() {
        let failure = CredentialConfigurationFailure::of;
        assert_eq!(failure(StoreFailure::Conflict).category(), Some(Category::Transient));
        for cause in [WriteRefusal::CapacityExceeded, WriteRefusal::LicenseInvalid] {
            assert_eq!(
                failure(StoreFailure::WritesRefused {
                    cause,
                    source: "the database refused the write".into()
                })
                .category(),
                Some(Category::Transient)
            );
        }
        assert_eq!(
            failure(StoreFailure::OutcomeUnknown("the database did not answer".to_string())).category(),
            Some(Category::Transient)
        );
        assert_eq!(
            failure(StoreFailure::Unexpected("the data does not match its schema".into())).category(),
            Some(Category::Permanent)
        );
    }

    #[test]
    fn test_v1_data_model_produces_jwt_vc_json_format() {
        let template = Template {
            template_id: "t1".to_string(),
            data_model: DataModel::W3CVcDataModelV1_1,
            r#type: vec!["VerifiableCredential".to_string()],
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        assert_eq!(config.format, "jwt_vc_json");
    }

    #[test]
    fn test_v2_data_model_produces_vc_sd_jwt_format() {
        let template = Template {
            template_id: "t2".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            r#type: vec!["VerifiableCredential".to_string()],
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        assert_eq!(config.format, "vc+sd-jwt");
    }

    #[test]
    fn test_display_name_takes_precedence_over_title() {
        let template = Template {
            template_id: "t4".to_string(),
            display: Some(Display {
                name: "Display Name".to_string(),
                logo: None,
            }),
            title: "Fallback Title".to_string(),
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        let name = config
            .credential_metadata
            .display
            .as_ref()
            .unwrap()
            .first()
            .unwrap()
            .name
            .clone();
        assert_eq!(name, "Display Name");
    }

    #[test]
    fn test_title_used_as_fallback_display_name() {
        let template = Template {
            template_id: "t5".to_string(),
            display: None,
            title: "My Title".to_string(),
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        let name = config
            .credential_metadata
            .display
            .as_ref()
            .unwrap()
            .first()
            .unwrap()
            .name
            .clone();
        assert_eq!(name, "My Title");
    }

    #[test]
    fn test_title_used_as_fallback_when_display_name_is_empty() {
        for name in ["", "   "] {
            let template = Template {
                template_id: "t6".to_string(),
                display: Some(Display {
                    name: name.to_string(),
                    logo: Some(Logo {
                        uri: "https://example.com/logo.png".to_string(),
                        alt_text: None,
                    }),
                }),
                title: "My Title".to_string(),
                ..Default::default()
            };
            let config = credential_configuration_from_template(&template);
            let display = config.credential_metadata.display.as_ref().unwrap().first().unwrap();

            assert_eq!(display.name, "My Title");
            // The rest of the display object is unaffected by the fallback.
            assert_eq!(
                display.logo.as_ref().map(|logo| logo.uri.to_string()),
                Some("https://example.com/logo.png".to_string())
            );
        }
    }

    #[test]
    fn test_vc_sd_jwt_includes_claims_from_schema_properties() {
        use std::collections::HashMap;

        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "age": { "type": "integer" }
            },
            "required": ["age"]
        });

        // Whether a claim is selectively disclosable says nothing about whether it is always there.
        let mut attrs = HashMap::new();
        attrs.insert("/name".to_string(), PropertyAttribute::new(false, false));
        attrs.insert("/age".to_string(), PropertyAttribute::new(true, false));

        let template = Template {
            template_id: "t7".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(attrs),
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        assert_eq!(config.format, "vc+sd-jwt");

        let claims = config.credential_metadata.claims.expect("claims should be present");
        assert_eq!(claims.len(), 2);

        // "name" is not required by the schema, so mandatory = false
        let name_claim = claims
            .iter()
            .find(|c| {
                c.path.as_ref()
                    == &[
                        ClaimPathElement::String("credentialSubject".to_string()),
                        ClaimPathElement::String("name".to_string()),
                    ]
            })
            .expect("name claim should exist");
        assert!(!name_claim.mandatory);

        // "age" is required by the schema, so mandatory = true
        let age_claim = claims
            .iter()
            .find(|c| {
                c.path.as_ref()
                    == &[
                        ClaimPathElement::String("credentialSubject".to_string()),
                        ClaimPathElement::String("age".to_string()),
                    ]
            })
            .expect("age claim should exist");
        assert!(age_claim.mandatory);
    }

    #[test]
    fn test_vc_sd_jwt_claim_not_required_by_schema_is_not_mandatory() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" }
            }
        });

        let template = Template {
            template_id: "t_default_mandatory".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        let claim = config
            .credential_metadata
            .claims
            .expect("claims should be present")
            .into_iter()
            .next()
            .expect("claim should exist");

        assert!(!claim.mandatory);
    }

    /// The claims descriptions of a `vc+sd-jwt` template with this schema and these attributes.
    fn claims_of(
        schema: serde_json::Value,
        attributes: Option<HashMap<String, PropertyAttribute>>,
    ) -> Vec<ClaimDescription> {
        let template = Template {
            template_id: "t_claims".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            schema: Box::new(Some(schema)),
            schema_properties_attributes: attributes,
            ..Default::default()
        };
        credential_configuration_from_template(&template)
            .credential_metadata
            .claims
            .expect("claims should be present")
    }

    fn paths(claims: &[ClaimDescription]) -> Vec<serde_json::Value> {
        claims.iter().map(|claim| serde_json::json!(claim.path)).collect()
    }

    /// The credential holds one key named `No. of credits`, so the path to it has one element for it.
    #[test]
    fn test_property_name_with_dots_is_one_path_element() {
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "No. of credits": { "type": "string" },
                    "grades": {
                        "type": "object",
                        "properties": { "v1.2": { "type": "string" } }
                    }
                }
            }),
            None,
        );

        assert_eq!(
            paths(&claims),
            vec![
                serde_json::json!(["credentialSubject", "No. of credits"]),
                serde_json::json!(["credentialSubject", "grades"]),
                serde_json::json!(["credentialSubject", "grades", "v1.2"]),
            ]
        );
    }

    #[test]
    fn test_object_is_described_before_its_properties() {
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "criteria": {
                                "type": "object",
                                "properties": {
                                    "narrative": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }),
            None,
        );

        assert_eq!(
            paths(&claims),
            vec![
                serde_json::json!(["credentialSubject", "achievement"]),
                serde_json::json!(["credentialSubject", "achievement", "name"]),
                serde_json::json!(["credentialSubject", "achievement", "criteria"]),
                serde_json::json!(["credentialSubject", "achievement", "criteria", "narrative"]),
            ]
        );
    }

    #[test]
    fn test_properties_of_array_items_are_described_through_null() {
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "achievements": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "tasks": { "type": "array", "items": { "type": "string", "format": "uri" } }
                            }
                        }
                    }
                }
            }),
            None,
        );

        assert_eq!(
            paths(&claims),
            vec![
                serde_json::json!(["credentialSubject", "achievements"]),
                serde_json::json!(["credentialSubject", "achievements", null, "name"]),
                serde_json::json!(["credentialSubject", "achievements", null, "tasks"]),
                serde_json::json!(["credentialSubject", "achievements", null, "tasks", null]),
            ]
        );
    }

    /// The training record of issue #534, verbatim.
    #[test]
    fn test_claims_describe_objects_labels_and_value_formats() {
        let claims = claims_of(
            serde_json::json!({
              "type": "object",
              "properties": {
                "Trainee": {
                  "title": "Trainee",
                  "type": "object",
                  "properties": {
                    "Full name": { "title": "Full name", "type": "string" },
                    "Nationality": { "title": "Nationality", "type": "string", "format": "country" }
                  },
                  "required": ["Full name"]
                },
                "Skills": { "title": "Skills", "type": "array", "items": { "type": "string" } },
                "Websites": { "title": "Websites", "type": "array", "items": { "type": "string", "format": "uri" } },
                "Courses": {
                  "title": "Courses",
                  "type": "array",
                  "format": "table",
                  "minItems": 1,
                  "items": {
                    "type": "object",
                    "properties": {
                      "Code": { "title": "Code", "type": "string" },
                      "Title": { "title": "Title", "type": "string" },
                      "Country": { "title": "Country", "type": "string", "format": "country" },
                      "Completed on": { "title": "Completed on", "type": "string", "format": "date" }
                    },
                    "required": ["Code", "Title"]
                  }
                }
              },
              "required": ["Trainee", "Courses"]
            }),
            None,
        );

        let expected: Vec<ClaimDescription> = serde_json::from_value(serde_json::json!([
          { "path": ["credentialSubject", "Trainee"], "mandatory": true, "display": [{ "name": "Trainee" }] },
          { "path": ["credentialSubject", "Trainee", "Full name"], "mandatory": true, "display": [{ "name": "Full name" }] },
          { "path": ["credentialSubject", "Trainee", "Nationality"], "display": [{ "name": "Nationality", "format": "country" }] },
          { "path": ["credentialSubject", "Skills"], "display": [{ "name": "Skills" }] },
          { "path": ["credentialSubject", "Websites"], "display": [{ "name": "Websites" }] },
          { "path": ["credentialSubject", "Websites", null], "display": [{ "format": "uri" }] },
          { "path": ["credentialSubject", "Courses"], "mandatory": true, "display": [{ "name": "Courses", "format": "table" }] },
          { "path": ["credentialSubject", "Courses", null, "Code"], "mandatory": true, "display": [{ "name": "Code" }] },
          { "path": ["credentialSubject", "Courses", null, "Title"], "mandatory": true, "display": [{ "name": "Title" }] },
          { "path": ["credentialSubject", "Courses", null, "Country"], "display": [{ "name": "Country", "format": "country" }] },
          { "path": ["credentialSubject", "Courses", null, "Completed on"], "display": [{ "name": "Completed on", "format": "date" }] }
        ]))
        .unwrap();
        assert_eq!(claims, expected);
    }

    /// The claims follow the order of `properties` as the schema was written, not the order of the property names.
    #[test]
    fn test_claims_follow_the_order_of_the_schema_properties() {
        let schema: serde_json::Value = serde_json::from_str(
            r#"{
                "type": "object",
                "properties": {
                    "Zeta": { "type": "string" },
                    "Alpha": {
                        "type": "object",
                        "properties": { "Two": { "type": "string" }, "One": { "type": "string" } }
                    },
                    "Mid": { "type": "string" }
                }
            }"#,
        )
        .unwrap();

        assert_eq!(
            paths(&claims_of(schema, None)),
            vec![
                serde_json::json!(["credentialSubject", "Zeta"]),
                serde_json::json!(["credentialSubject", "Alpha"]),
                serde_json::json!(["credentialSubject", "Alpha", "Two"]),
                serde_json::json!(["credentialSubject", "Alpha", "One"]),
                serde_json::json!(["credentialSubject", "Mid"]),
            ]
        );
    }

    /// A display object holds what the schema gives: a `title` as name, and only the formats a Wallet knows.
    #[test]
    fn test_display_holds_title_and_known_formats_only() {
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "untitled": { "type": "string" },
                    "blank title": { "title": " ", "type": "string" },
                    "email": { "title": "Email", "type": "string", "format": "email" },
                    "born": { "type": "string", "format": "date-time" },
                    "group": { "type": "object", "format": "table", "properties": { "a": { "type": "string" } } },
                    "list": { "title": "List", "type": "array", "format": "uri", "items": { "type": "string" } }
                }
            }),
            None,
        );
        let display = |path: serde_json::Value| -> serde_json::Value {
            let claim = claims
                .iter()
                .find(|claim| serde_json::json!(claim.path) == path)
                .expect("claim should exist");
            serde_json::json!(claim.display)
        };

        assert_eq!(
            display(serde_json::json!(["credentialSubject", "untitled"])),
            serde_json::json!([])
        );
        assert_eq!(
            display(serde_json::json!(["credentialSubject", "blank title"])),
            serde_json::json!([])
        );
        assert_eq!(
            display(serde_json::json!(["credentialSubject", "email"])),
            serde_json::json!([{ "name": "Email" }])
        );
        assert_eq!(
            display(serde_json::json!(["credentialSubject", "born"])),
            serde_json::json!([{ "format": "date-time" }])
        );
        assert_eq!(
            display(serde_json::json!(["credentialSubject", "group"])),
            serde_json::json!([])
        );
        assert_eq!(
            display(serde_json::json!(["credentialSubject", "list"])),
            serde_json::json!([{ "name": "List" }])
        );
    }

    /// In an Open Badges template, the properties of OB 3.0 and `UniCore`'s own are named by the standard: only the
    /// properties the template adds get the display name of their `title`. Formats stay.
    #[test]
    fn test_open_badges_template_names_only_added_properties() {
        let template = Template {
            template_id: "t_open_badges".to_string(),
            data_model: DataModel::OpenBadges3_0,
            schema: Box::new(Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "title": "Achievement",
                        "type": "object",
                        "properties": {
                            "name": { "title": "Name", "type": "string" },
                            "criteria": {
                                "title": "Criteria",
                                "type": "object",
                                "properties": { "narrative": { "title": "Narrative", "type": "string" } }
                            }
                        }
                    },
                    "profile": {
                        "title": "Profile",
                        "type": "object",
                        "properties": {
                            "givenName": { "title": "Given name", "type": "string" },
                            "dateOfBirth": { "title": "Date of birth", "type": "string", "format": "date" }
                        }
                    },
                    "narrative": {
                        "title": "Narrative",
                        "type": "object",
                        "properties": { "en": { "title": "English", "type": "string" } }
                    }
                }
            }))),
            ..Default::default()
        };

        let claims = credential_configuration_from_template(&template)
            .credential_metadata
            .claims
            .expect("claims should be present");

        let expected: Vec<ClaimDescription> = serde_json::from_value(serde_json::json!([
          { "path": ["credentialSubject", "achievement"] },
          { "path": ["credentialSubject", "achievement", "name"] },
          { "path": ["credentialSubject", "achievement", "criteria"] },
          { "path": ["credentialSubject", "achievement", "criteria", "narrative"] },
          { "path": ["credentialSubject", "profile"] },
          { "path": ["credentialSubject", "profile", "givenName"] },
          { "path": ["credentialSubject", "profile", "dateOfBirth"], "display": [{ "format": "date" }] },
          { "path": ["credentialSubject", "narrative"] },
          { "path": ["credentialSubject", "narrative", "en"], "display": [{ "name": "English" }] }
        ]))
        .unwrap();
        assert_eq!(claims, expected);
    }

    /// A value whose `schemaPropertiesAttributes` type is `country` is a country, also when its schema has no `format`.
    #[test]
    fn test_country_attribute_gives_country_format() {
        let country = PropertyAttribute {
            r#type: Some(FormFieldType::Country),
            ..PropertyAttribute::new(false, false)
        };
        let attributes = HashMap::from([
            ("/Nationality".to_string(), country.clone()),
            ("/Address/Land~1Region".to_string(), country),
        ]);
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "Nationality": { "type": "string" },
                    "Address": {
                        "type": "object",
                        "properties": {
                            "Land/Region": { "type": "string" },
                            "City": { "type": "string" }
                        }
                    }
                }
            }),
            Some(attributes),
        );

        let formats: Vec<serde_json::Value> = claims
            .iter()
            .map(|claim| serde_json::json!(claim.display.first().map(|display| &display.additional_parameters)))
            .collect();
        assert_eq!(
            formats,
            vec![
                serde_json::json!({ "format": "country" }),
                serde_json::Value::Null,
                serde_json::json!({ "format": "country" }),
                serde_json::Value::Null,
            ]
        );
    }

    /// A nested claim is always there only when every level down to it is required.
    #[rstest::rstest]
    #[case::required_at_every_level(&["achievement"], &["criteria"], &["narrative"], true)]
    #[case::leaf_optional(&["achievement"], &["criteria"], &[], false)]
    #[case::object_in_between_optional(&["achievement"], &[], &["narrative"], false)]
    #[case::top_level_object_optional(&[], &["criteria"], &["narrative"], false)]
    fn test_nested_claim_is_mandatory_when_required_at_every_level(
        #[case] required_at_root: &[&str],
        #[case] required_in_achievement: &[&str],
        #[case] required_in_criteria: &[&str],
        #[case] mandatory: bool,
    ) {
        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "required": required_at_root,
                "properties": {
                    "achievement": {
                        "type": "object",
                        "required": required_in_achievement,
                        "properties": {
                            "criteria": {
                                "type": "object",
                                "required": required_in_criteria,
                                "properties": {
                                    "narrative": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }),
            None,
        );

        let narrative = claims.last().expect("claim should exist");
        assert_eq!(
            serde_json::json!(narrative.path),
            serde_json::json!(["credentialSubject", "achievement", "criteria", "narrative"])
        );
        assert_eq!(narrative.mandatory, mandatory);
    }

    /// A required property that may be something else than an object, such as `null`, need not hold what the schema
    /// requires of an object.
    #[rstest::rstest]
    #[case::object(serde_json::json!("object"), true)]
    #[case::object_in_type_list(serde_json::json!(["object"]), true)]
    #[case::nullable_object(serde_json::json!(["object", "null"]), false)]
    #[case::no_type(serde_json::Value::Null, false)]
    fn test_claim_in_required_property_is_mandatory_only_in_an_object(
        #[case] address_type: serde_json::Value,
        #[case] mandatory: bool,
    ) {
        let mut schema = serde_json::json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": {
                    "type": address_type,
                    "required": ["street"],
                    "properties": { "street": { "type": "string" } }
                }
            }
        });
        if schema["properties"]["address"]["type"].is_null() {
            schema["properties"]["address"].as_object_mut().unwrap().remove("type");
        }

        let claims = claims_of(schema, None);

        assert_eq!(claims.len(), 2);
        // The property itself is always there: the schema requires it.
        assert!(claims[0].mandatory);
        assert_eq!(claims[1].mandatory, mandatory);
    }

    /// Through an array, a claim is always there only when the array is, with at least one item, and the items require
    /// it.
    #[rstest::rstest]
    #[case::array_required_with_items(serde_json::json!("array"), &["Courses"], Some(1), &["Code"], true)]
    #[case::array_optional(serde_json::json!("array"), &[], Some(1), &["Code"], false)]
    #[case::array_may_be_empty(serde_json::json!("array"), &["Courses"], Some(0), &["Code"], false)]
    #[case::no_min_items(serde_json::json!("array"), &["Courses"], None, &["Code"], false)]
    #[case::item_property_optional(serde_json::json!("array"), &["Courses"], Some(1), &[], false)]
    #[case::nullable_array(serde_json::json!(["array", "null"]), &["Courses"], Some(1), &["Code"], false)]
    fn test_claim_through_array_is_mandatory_when_always_in_every_item(
        #[case] courses_type: serde_json::Value,
        #[case] required_at_root: &[&str],
        #[case] min_items: Option<u64>,
        #[case] required_in_items: &[&str],
        #[case] mandatory: bool,
    ) {
        let items_always_there = !required_at_root.is_empty()
            && courses_type == serde_json::json!("array")
            && min_items.is_some_and(|min_items| min_items >= 1);
        let mut courses = serde_json::json!({
            "type": courses_type,
            "items": {
                "type": "object",
                "required": required_in_items,
                "properties": { "Code": { "type": "string" } }
            }
        });
        let mut websites = serde_json::json!({
            "type": courses["type"],
            "items": { "type": "string", "format": "uri" }
        });
        if let Some(min_items) = min_items {
            courses["minItems"] = min_items.into();
            websites["minItems"] = min_items.into();
        }

        let claims = claims_of(
            serde_json::json!({
                "type": "object",
                "required": required_at_root.iter().flat_map(|name| [*name, "Websites"]).collect::<Vec<_>>(),
                "properties": { "Courses": courses, "Websites": websites }
            }),
            None,
        );

        assert_eq!(
            paths(&claims),
            vec![
                serde_json::json!(["credentialSubject", "Courses"]),
                serde_json::json!(["credentialSubject", "Courses", null, "Code"]),
                serde_json::json!(["credentialSubject", "Websites"]),
                serde_json::json!(["credentialSubject", "Websites", null]),
            ]
        );
        assert_eq!(claims[1].mandatory, mandatory);
        // The items of a List of values are there whenever the List holds at least one.
        assert_eq!(claims[3].mandatory, items_always_there);
    }

    /// The leaves of nested objects, the objects, the lists and tables and what their items hold, in schema order.
    #[test]
    fn test_structured_schema_claims() {
        use bc_library::test_utils::{structured_schema, structured_schema_properties_attributes};

        let claims = claims_of(structured_schema(), Some(structured_schema_properties_attributes()));

        let expected: Vec<ClaimDescription> = serde_json::from_value(serde_json::json!([
          { "path": ["credentialSubject", "Full name"], "mandatory": true, "display": [{ "name": "Full name" }] },
          { "path": ["credentialSubject", "Address"], "mandatory": true, "display": [{ "name": "Address" }] },
          { "path": ["credentialSubject", "Address", "Street"], "mandatory": true, "display": [{ "name": "Street" }] },
          { "path": ["credentialSubject", "Address", "City"], "display": [{ "name": "City" }] },
          { "path": ["credentialSubject", "Address", "Country"], "display": [{ "name": "Country", "format": "country" }] },
          { "path": ["credentialSubject", "Address", "Coordinates"], "display": [{ "name": "Coordinates" }] },
          { "path": ["credentialSubject", "Address", "Coordinates", "Latitude"], "display": [{ "name": "Latitude" }] },
          { "path": ["credentialSubject", "Address", "Coordinates", "Longitude"], "display": [{ "name": "Longitude" }] },
          { "path": ["credentialSubject", "Skills"], "mandatory": true, "display": [{ "name": "Skills" }] },
          { "path": ["credentialSubject", "Accreditations"], "display": [{ "name": "Accreditations" }] },
          { "path": ["credentialSubject", "Accreditations", null], "display": [{ "format": "uri" }] },
          { "path": ["credentialSubject", "Work experience"], "display": [{ "name": "Work experience" }] },
          { "path": ["credentialSubject", "Work experience", null, "Employer"], "display": [{ "name": "Employer" }] },
          { "path": ["credentialSubject", "Work experience", null, "Since"], "display": [{ "name": "Since", "format": "date" }] },
          { "path": ["credentialSubject", "Work experience", null, "Roles"], "display": [{ "name": "Roles" }] },
          { "path": ["credentialSubject", "Completed classes"], "mandatory": true, "display": [{ "name": "Completed classes", "format": "table" }] },
          { "path": ["credentialSubject", "Completed classes", null, "Code"], "display": [{ "name": "Code" }] },
          { "path": ["credentialSubject", "Completed classes", null, "Name"], "display": [{ "name": "Name" }] },
          { "path": ["credentialSubject", "Completed classes", null, "Passed on"], "display": [{ "name": "Passed on", "format": "date" }] },
          { "path": ["credentialSubject", "Credits"], "display": [{ "name": "Credits" }] }
        ]))
        .unwrap();
        assert_eq!(claims, expected);
    }

    /// The claims descriptions of every data model never break the rules of `OpenID4VCI` 1.0, Appendix B.3.
    #[rstest::rstest]
    fn test_claims_descriptions_pass_appendix_b3(
        #[values(
            DataModel::W3CVcDataModelV1_1,
            DataModel::W3CVcDataModelV2_0,
            DataModel::OpenBadges3_0,
            DataModel::EuropeanLearningModelV3_3
        )]
        data_model: DataModel,
        #[values(HolderType::Individual, HolderType::Organization)] holder_type: HolderType,
    ) {
        use bc_library::test_utils::{structured_schema, structured_schema_properties_attributes};
        use oid4vc_core::claim_path_pointer::{check_claims_description_paths, ClaimPathSemantics};

        let template = Template {
            template_id: "t_appendix_b3".to_string(),
            data_model: data_model.clone(),
            holder_type: holder_type.clone(),
            schema: Box::new(Some(structured_schema())),
            schema_properties_attributes: Some(structured_schema_properties_attributes()),
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        let claims = config.credential_metadata.claims.unwrap_or_default();
        assert_eq!(
            config.format == "vc+sd-jwt",
            !claims.is_empty(),
            "{data_model:?}, {holder_type:?}"
        );
        assert_eq!(
            check_claims_description_paths(claims.iter().map(|claim| &claim.path), ClaimPathSemantics::Json),
            Ok(())
        );
    }

    #[test]
    fn test_jwt_vc_json_format_does_not_include_claims() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" }
            }
        });

        let template = Template {
            template_id: "t9".to_string(),
            data_model: DataModel::W3CVcDataModelV1_1,
            schema: Box::new(Some(schema)),
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        assert_eq!(config.format, "jwt_vc_json");
        assert!(config.credential_metadata.claims.is_none());
    }

    #[test]
    fn test_vc_sd_jwt_no_schema_yields_no_claims() {
        let template = Template {
            template_id: "t10".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            schema: Box::new(None),
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        assert!(config.credential_metadata.claims.is_none());
    }

    #[test]
    fn test_w3c_v1_data_model_type_includes_verifiable_credential() {
        let template = Template {
            template_id: "t11".to_string(),
            data_model: DataModel::W3CVcDataModelV1_1,
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        assert_eq!(config.type_, vec!["VerifiableCredential".to_string()]);
    }

    #[test]
    fn test_w3c_v2_data_model_type_includes_verifiable_credential() {
        let template = Template {
            template_id: "t12".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        assert_eq!(config.type_, vec!["VerifiableCredential".to_string()]);
    }

    #[test]
    fn test_non_empty_template_type_is_used_for_projection() {
        let template = Template {
            template_id: "t12_custom".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            r#type: vec![
                "VerifiableCredential".to_string(),
                "UniversityDegreeCredential".to_string(),
            ],
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        assert_eq!(
            config.type_,
            vec![
                "VerifiableCredential".to_string(),
                "UniversityDegreeCredential".to_string(),
            ]
        );
    }

    #[test]
    fn test_vc_sd_jwt_claims_are_prefixed_with_credential_subject() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" }
            }
        });

        let template = Template {
            template_id: "t_prefix".to_string(),
            data_model: DataModel::W3CVcDataModelV2_0,
            schema: Box::new(Some(schema)),
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        let claims = config.credential_metadata.claims.expect("claims should be present");
        assert_eq!(claims.len(), 1);
        assert_eq!(
            claims[0].path.as_ref(),
            &[
                ClaimPathElement::String("credentialSubject".to_string()),
                ClaimPathElement::String("name".to_string()),
            ]
        );
    }

    #[test]
    fn test_open_badges_empty_type_defaults_to_ob_fallback() {
        let template = Template {
            template_id: "t13".to_string(),
            data_model: DataModel::OpenBadges3_0,
            ..Default::default()
        };
        let config = credential_configuration_from_template(&template);
        assert_eq!(
            config.type_,
            vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string(),]
        );
    }

    #[test]
    fn test_open_badges_non_empty_template_type_is_used_for_projection() {
        let template = Template {
            template_id: "t13_custom".to_string(),
            data_model: DataModel::OpenBadges3_0,
            r#type: vec!["VerifiableCredential".to_string(), "AchievementCredential".to_string()],
            ..Default::default()
        };

        let config = credential_configuration_from_template(&template);
        assert_eq!(
            config.type_,
            vec!["VerifiableCredential".to_string(), "AchievementCredential".to_string(),]
        );
    }
}
