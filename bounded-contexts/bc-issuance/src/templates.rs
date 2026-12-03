//! The templates issuance reads, through its port [`Templates`], which the composition implements over the facade of
//! the library context, and what issuing from a template checks: that it is published, that the claims satisfy its
//! schema, and the expiry it allows. The policies of the context the composition chooses are here too: which templates
//! are signed at creation ([`SigningAtCreationPolicy`]) and which reissuances are allowed ([`ReissuancePolicy`]).

use crate::credential::CredentialExpiry;
use agent_shared::handlers::QueryHandlerError;
use async_trait::async_trait;
use bc_library::is_array_schema;
use bc_library::json_schema_validation::template_schema_validator;
use bc_library::values::{Expiration, Status};
use bc_library::views::Template;
use chrono::{DateTime, Utc};
use serde_json::Value;
use shared_kernel::authorization::Caller;

#[async_trait]
pub trait Templates: Send + Sync {
    /// The template `template_id`, read as `caller`: `None` if it was never created or is deleted.
    ///
    /// # Errors
    ///
    /// If `caller` may not read it, or it could not be read.
    async fn template(&self, caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError>;
}

/// Templates in memory, for tests: every caller may read every template.
#[cfg(feature = "test_utils")]
#[derive(Default)]
pub struct InMemoryTemplates {
    templates: std::sync::RwLock<std::collections::HashMap<String, Template>>,
}

#[cfg(feature = "test_utils")]
impl InMemoryTemplates {
    /// Keeps `template` under its ID, replacing the one there.
    ///
    /// # Panics
    ///
    /// If the lock is poisoned.
    pub fn insert(&self, template: Template) {
        self.templates
            .write()
            .unwrap()
            .insert(template.template_id.clone(), template);
    }
}

#[cfg(feature = "test_utils")]
#[async_trait]
impl Templates for InMemoryTemplates {
    async fn template(&self, _caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError> {
        Ok(self
            .templates
            .read()
            .unwrap()
            .get(template_id)
            .filter(|template| template.status != Status::Deleted)
            .cloned())
    }
}

/// One violation of the template schema by a credential's claims.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct SchemaViolation {
    /// JSON pointer to the offending value within the claims; empty for the claims object itself.
    pub path: String,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TemplateIssuanceError {
    #[error(transparent)]
    Query(#[from] QueryHandlerError),
    #[error("The template identifier must not be empty")]
    MissingTemplateId,
    #[error("No template found with id: `{0}`")]
    TemplateNotFound(String),
    #[error("Credential issuance requires the template to be Published.")]
    TemplateNotPublished,
    #[error("Invalid template expiration: {0}")]
    InvalidExpiration(String),
    #[error("The template requires an expiration date not after {0}")]
    ExpirationExceedsTemplateLimit(String),
    #[error("The template's schema is not a valid JSON Schema: {0}")]
    InvalidSchema(String),
    #[error("The credential does not match the template schema. Violations:\n{descriptions}")]
    SchemaValidation {
        violations: Vec<SchemaViolation>,
        descriptions: String,
    },
}

/// The published template `template_id`.
///
/// # Errors
///
/// If the ID is empty, the template cannot be read, does not exist or is not published.
pub async fn published_template(
    templates: &dyn Templates,
    caller: Caller,
    template_id: &str,
) -> Result<Template, TemplateIssuanceError> {
    if template_id.is_empty() {
        return Err(TemplateIssuanceError::MissingTemplateId);
    }
    let template = templates
        .template(caller, template_id)
        .await?
        .ok_or_else(|| TemplateIssuanceError::TemplateNotFound(template_id.to_owned()))?;
    if template.status != Status::Published {
        return Err(TemplateIssuanceError::TemplateNotPublished);
    }
    Ok(template)
}

/// Checks the `credentialSubject` of `credential`, or `credential` itself without one, against the schema of
/// `template`.
///
/// # Errors
///
/// If the schema is no valid schema, or the claims violate it.
pub fn validate_credential_against_template(
    credential: &Value,
    template: &Template,
) -> Result<(), TemplateIssuanceError> {
    if let Some(schema) = template.schema.as_ref() {
        let data = credential.get("credentialSubject").unwrap_or(credential);
        let validator = template_schema_validator(schema).map_err(TemplateIssuanceError::InvalidSchema)?;
        let (violations, descriptions): (Vec<SchemaViolation>, Vec<String>) = validator
            .iter_errors(data)
            .enumerate()
            .map(|(i, e)| {
                (
                    SchemaViolation {
                        path: e.instance_path().to_string(),
                        message: e.to_string(),
                    },
                    format!(
                        "  [{}] Path `{}`: {} (schema path: {})",
                        i + 1,
                        e.instance_path(),
                        e,
                        e.schema_path()
                    ),
                )
            })
            .unzip();
        if !violations.is_empty() {
            return Err(TemplateIssuanceError::SchemaValidation {
                violations,
                descriptions: descriptions.join("\n"),
            });
        }
    }
    Ok(())
}

/// The expiry of a credential of `template`: `explicit` if it is not later than the template allows, or else the
/// template's, a duration counted from `now`.
///
/// # Errors
///
/// If the template's expiration cannot be read, or `explicit` is later than it allows.
pub fn template_credential_expiry(
    template: &Template,
    explicit: Option<CredentialExpiry>,
    now: DateTime<Utc>,
) -> Result<CredentialExpiry, TemplateIssuanceError> {
    let deadline = expiration_to_credential_expiry(&template.credential_expiration, now)?;
    if let Some(explicit) = explicit {
        validate_expiry_within_template_deadline(&explicit, &deadline)?;
        Ok(explicit)
    } else {
        Ok(deadline)
    }
}

/// The expiry `expiration` gives a credential created at `now`.
///
/// # Errors
///
/// If the time or duration does not parse.
pub fn expiration_to_credential_expiry(
    expiration: &Expiration,
    now: DateTime<Utc>,
) -> Result<CredentialExpiry, TemplateIssuanceError> {
    match expiration {
        Expiration::Never => Ok(CredentialExpiry::Never),
        Expiration::DateTime(s) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|dt| CredentialExpiry::Fixed(dt.with_timezone(&chrono::Utc)))
            .map_err(|e| TemplateIssuanceError::InvalidExpiration(format!("{s}: {e}"))),
        Expiration::Duration(s) => iso8601::duration(s)
            .map_err(|_| TemplateIssuanceError::InvalidExpiration(s.clone()))
            .map(|d| {
                let delta = match d {
                    iso8601::Duration::YMDHMS {
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                        millisecond,
                    } => {
                        chrono::Duration::days(i64::from(year) * 365 + i64::from(month) * 30 + i64::from(day))
                            + chrono::Duration::hours(i64::from(hour))
                            + chrono::Duration::minutes(i64::from(minute))
                            + chrono::Duration::seconds(i64::from(second))
                            + chrono::Duration::milliseconds(i64::from(millisecond))
                    }
                    iso8601::Duration::Weeks(w) => chrono::Duration::weeks(i64::from(w)),
                };
                CredentialExpiry::Fixed(now + delta)
            }),
    }
}

/// Checks that `explicit` is not later than `deadline`.
///
/// # Errors
///
/// If it is.
pub fn validate_expiry_within_template_deadline(
    explicit: &CredentialExpiry,
    deadline: &CredentialExpiry,
) -> Result<(), TemplateIssuanceError> {
    match (explicit, deadline) {
        (_, CredentialExpiry::Never) => Ok(()),
        (CredentialExpiry::Fixed(requested), CredentialExpiry::Fixed(limit)) if requested <= limit => Ok(()),
        (_, CredentialExpiry::Fixed(limit)) => Err(TemplateIssuanceError::ExpirationExceedsTemplateLimit(
            limit.to_rfc3339(),
        )),
    }
}

/// Whether the schema of a template fixes every leaf with `const`, as a template of a public offer must: no schema, or
/// one that is no object, does too.
#[must_use]
pub fn schema_has_only_consts(schema: Option<&Value>) -> bool {
    fn leaf_is_const(prop: &Value) -> bool {
        let Some(obj) = prop.as_object() else {
            return false;
        };
        // If this has nested properties, it's a container—recurse into children. An array is no container: `properties`
        // say nothing about it, so it is fixed only by a `const` of its own.
        if let Some(nested_props) = obj
            .get("properties")
            .and_then(|p| p.as_object())
            .filter(|_| !is_array_schema(prop))
        {
            return nested_props.values().all(leaf_is_const);
        }
        // If this is a leaf and has const, it's valid.
        obj.contains_key("const")
    }

    match schema {
        None => true,
        Some(root) if !root.is_object() => true,
        Some(root) => root
            .get("properties")
            .and_then(|p| p.as_object())
            .is_some_and(|properties| properties.values().all(leaf_is_const)),
    }
}

/// Decides whether the Credentials created from a template are signed when they are created.
///
/// Otherwise a Credential is signed, and given its status-list index, only when a wallet redeems its
/// Offer.
#[async_trait]
pub trait SigningAtCreationPolicy: Send + Sync {
    async fn signs_at_creation(&self, template_id: &str) -> bool;
}

/// Signs no Credential at creation.
pub struct SignOnRedemption;

#[async_trait]
impl SigningAtCreationPolicy for SignOnRedemption {
    async fn signs_at_creation(&self, _template_id: &str) -> bool {
        false
    }
}

/// What a reissuance policy is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReissuancePolicyRequest {
    pub original_credential_id: String,
    pub credential_configuration_id: String,
    pub triggered_by: Option<String>,
    pub trigger_type: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReissuancePolicyError {
    #[error("Reissuance is not allowed")]
    NotAllowed,
}

/// Decides whether a reissuance is allowed.
#[async_trait]
pub trait ReissuancePolicy: Send + Sync {
    async fn authorize(&self, request: &ReissuancePolicyRequest) -> Result<(), ReissuancePolicyError>;
}

/// Allows every reissuance.
#[derive(Debug, Default)]
pub struct NoOpReissuancePolicy;

#[async_trait]
impl ReissuancePolicy for NoOpReissuancePolicy {
    async fn authorize(&self, _request: &ReissuancePolicyRequest) -> Result<(), ReissuancePolicyError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A stored schema that refers to another document validates no credential.
    #[test]
    fn schema_referring_to_another_document_validates_nothing() {
        let template = Template {
            schema: Box::new(Some(json!({
                "type": "object",
                "properties": { "name": { "$ref": "https://schemas.example.org/name.json" } }
            }))),
            ..Default::default()
        };

        let error = validate_credential_against_template(&json!({ "name": "Ferris" }), &template).unwrap_err();

        assert!(
            matches!(&error, TemplateIssuanceError::InvalidSchema(message)
                if message.ends_with("a template schema cannot refer to another document")),
            "{error}"
        );
    }

    #[test]
    fn a_duration_counts_from_the_time_given() {
        let now: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(
            expiration_to_credential_expiry(&Expiration::Duration("P1D".to_string()), now).unwrap(),
            CredentialExpiry::Fixed("2026-01-02T00:00:00Z".parse().unwrap())
        );
    }

    #[test]
    fn only_schemas_of_constants_are_eligible_for_public_offers() {
        assert!(schema_has_only_consts(None));
        assert!(schema_has_only_consts(Some(&json!({
            "properties": { "a": { "const": 1 }, "b": { "properties": { "c": { "const": "x" } } } }
        }))));
        assert!(!schema_has_only_consts(Some(
            &json!({ "properties": { "a": { "type": "string" } } })
        )));
        assert!(!schema_has_only_consts(Some(&json!({ "type": "object" }))));
        assert!(!schema_has_only_consts(Some(&json!({
            "properties": { "a": { "type": "array", "items": { "type": "string" }, "properties": {} } }
        }))));
    }

    #[tokio::test]
    async fn the_noop_reissuance_policy_allows_requests() {
        let request = ReissuancePolicyRequest {
            original_credential_id: "original-credential-id".to_string(),
            credential_configuration_id: "credential-configuration-id".to_string(),
            triggered_by: Some("unitrust".to_string()),
            trigger_type: Some("manual".to_string()),
        };

        assert_eq!(NoOpReissuancePolicy.authorize(&request).await, Ok(()));
    }
}
