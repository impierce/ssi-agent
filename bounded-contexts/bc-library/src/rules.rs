//! The rules the deciders of a template apply to the values of a command, as the `cqrs-es` implementation before the cut-over applies them. The checks
//! of Open Badges 3.0 schemas and of origins are those of the `cqrs-es` implementation before the cut-over.

use crate::error::TemplateError;
use crate::json_schema_validation::template_schema_validator;
use crate::open_badges::open_badges_required_leaf_paths;
use crate::values::{DataModel, Expiration, HolderType, PropertyAttribute, Status};
use agent_shared::signing_algorithms::{CREDENTIAL_SIGNING_ALGORITHMS, JWT_VC_JSON_SIGNING_ALGORITHMS};
use identity_kit::jose::JwsAlgorithm;
use std::collections::{HashMap, HashSet};

pub(crate) fn validate_json_schema(schema: &serde_json::Value) -> Result<(), TemplateError> {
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
#[must_use]
pub fn is_array_schema(schema: &serde_json::Value) -> bool {
    match schema.get("type") {
        Some(serde_json::Value::String(r#type)) => r#type == "array",
        Some(serde_json::Value::Array(types)) => types.iter().any(|r#type| r#type.as_str() == Some("array")),
        _ => false,
    }
}

/// No property of an Open Badges template schema, at any depth, is an array.
pub(crate) fn validate_open_badges_schema_no_array_types(schema: &serde_json::Value) -> Result<(), TemplateError> {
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

/// Drops blank entries; for Open Badges 3.0, requires exactly one badge type and nothing else, for the other data
/// models adds `VerifiableCredential` first and drops duplicates.
pub(crate) fn normalize_and_validate_type(
    type_input: Vec<String>,
    data_model: &DataModel,
) -> Result<Vec<String>, TemplateError> {
    let filtered: Vec<String> = type_input.into_iter().filter(|t| !t.trim().is_empty()).collect();

    match data_model {
        DataModel::OpenBadges3_0 => normalize_open_badges_type(&filtered),
        _ => Ok(normalize_standard_type(filtered)),
    }
}

fn normalize_standard_type(filtered: Vec<String>) -> Vec<String> {
    const VC: &str = "VerifiableCredential";

    if filtered.is_empty() {
        return vec![VC.to_string()];
    }

    let mut seen = HashSet::new();
    let deduped: Vec<String> = filtered.into_iter().filter(|t| seen.insert(t.clone())).collect();

    let mut result = vec![VC.to_string()];
    for t in &deduped {
        if t != VC {
            result.push(t.clone());
        }
    }
    result
}

fn normalize_open_badges_type(filtered: &[String]) -> Result<Vec<String>, TemplateError> {
    const OBC: &str = "OpenBadgeCredential";
    const AC: &str = "AchievementCredential";
    const VC: &str = "VerifiableCredential";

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

    let allowed = [VC, OBC, AC];
    let extras: Vec<&str> = filtered
        .iter()
        .filter(|t| !allowed.contains(&t.as_str()))
        .map(String::as_str)
        .collect();
    if !extras.is_empty() {
        return Err(TemplateError::InvalidType(format!(
            "OpenBadges type includes disallowed extra entries: [{}]",
            extras.join(", ")
        )));
    }

    let badge_type = if has_obc { OBC } else { AC };

    Ok(vec![VC.to_string(), badge_type.to_string()])
}

/// Trims a description. A blank one is absent.
pub(crate) fn normalize_description(description: &str) -> Option<String> {
    let description = description.trim();
    (!description.is_empty()).then(|| description.to_string())
}

/// Trims each tag, drops blank ones and duplicates, keeping the first; `None` if none remain.
pub(crate) fn normalize_tags(tags: Option<Vec<String>>) -> Option<Vec<String>> {
    let tags = tags?;

    let mut seen = HashSet::new();
    let normalized: Vec<String> = tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .filter(|t| seen.insert(t.clone()))
        .collect();

    (!normalized.is_empty()).then_some(normalized)
}

pub(crate) fn ensure_template_editable(status: &Status) -> Result<(), TemplateError> {
    match status {
        Status::Draft | Status::Published => Ok(()),
        Status::Archived => Err(TemplateError::ArchivedTemplateImmutable),
        Status::Deleted => Err(TemplateError::DeletedTemplateTerminal),
    }
}

pub(crate) fn ensure_status_transition_allowed(current: &Status, next: &Status) -> Result<(), TemplateError> {
    #[allow(clippy::enum_glob_use, reason = "a match on pairs of every variant")]
    use Status::*;

    match (current, next) {
        (Deleted, _) => Err(TemplateError::DeletedTemplateTerminal),
        (Draft, Draft | Published | Archived | Deleted)
        | (Published, Published | Archived)
        | (Archived, Archived | Published | Deleted) => Ok(()),
        (Published, Deleted) => Err(TemplateError::ArchiveBeforeDeleteRequired),
        (from, to) => Err(TemplateError::InvalidStatusTransition(format!(
            "cannot transition template status from `{}` to `{}`",
            status_name(from),
            status_name(to)
        ))),
    }
}

pub(crate) fn ensure_template_can_be_deleted(status: &Status) -> Result<(), TemplateError> {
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

pub(crate) fn validate_expiration(expiration: &Expiration) -> Result<(), TemplateError> {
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

/// The JSON Pointers (RFC 6901) of the leaf properties of a schema. An object with sub-properties is no leaf; an
/// array is one, whatever its schema holds.
pub(crate) fn collect_leaf_paths(schema: &serde_json::Value) -> HashSet<String> {
    let mut paths = HashSet::new();
    collect_paths_with_prefix(schema, "", false, &mut paths);
    paths
}

/// The JSON Pointers of every property of a schema: the leaves and the objects that hold them.
pub(crate) fn collect_property_paths(schema: &serde_json::Value) -> HashSet<String> {
    let mut paths = HashSet::new();
    collect_paths_with_prefix(schema, "", true, &mut paths);
    paths
}

fn collect_paths_with_prefix(
    schema: &serde_json::Value,
    prefix: &str,
    include_objects: bool,
    paths: &mut HashSet<String>,
) {
    let Some(properties) = schema.get("properties").and_then(|p| p.as_object()) else {
        return;
    };

    for (key, value) in properties {
        let escaped_key = key.replace('~', "~0").replace('/', "~1");
        let path = format!("{prefix}/{escaped_key}");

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

/// Whether the credentials of a template of `data_model` for holders of `holder_type` are issued as `jwt_vc_json`.
/// Neither changes during a template's life.
#[must_use]
pub fn issues_jwt_vc_json(data_model: &DataModel, holder_type: &HolderType) -> bool {
    *data_model == DataModel::W3CVcDataModelV1_1 || *holder_type == HolderType::Organization
}

/// Refuses an algorithm `UniCore` doesn't sign credentials with, or not in the format the template's credentials are
/// issued in. Whether a key signs with it is checked when a credential is created.
pub(crate) fn validate_signing_algorithm(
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

pub(crate) fn validate_schema_properties_attributes(
    schema: Option<&serde_json::Value>,
    attributes: &HashMap<String, PropertyAttribute>,
) -> Result<(), TemplateError> {
    let property_paths = schema.map(collect_property_paths).unwrap_or_default();

    let mut invalid_keys: Vec<&str> = attributes
        .keys()
        .filter(|k| !property_paths.contains(*k))
        .map(String::as_str)
        .collect();

    if !invalid_keys.is_empty() {
        invalid_keys.sort_unstable();
        return Err(TemplateError::InvalidSchemaPropertiesAttributes(format!(
            "The following keys do not match any field in schema.properties: [{}]",
            invalid_keys.join(", ")
        )));
    }

    Ok(())
}

/// The attributes with trimmed keys; refuses two keys that are equal once trimmed.
pub(crate) fn trim_and_deduplicate_attribute_keys(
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

/// Gives every attribute the `non_removable` flag of the system: the one the template has for it, or else the one the
/// data model gives it, as on creation.
pub(crate) fn enforce_non_removable_flag(
    mut new_attrs: HashMap<String, PropertyAttribute>,
    existing_attrs: Option<&HashMap<String, PropertyAttribute>>,
    data_model: &DataModel,
) -> HashMap<String, PropertyAttribute> {
    let required_paths = if *data_model == DataModel::OpenBadges3_0 {
        open_badges_required_leaf_paths()
    } else {
        Vec::new()
    };
    for (key, new_attr) in &mut new_attrs {
        new_attr.non_removable = match existing_attrs.and_then(|existing| existing.get(key)) {
            Some(existing_attr) => existing_attr.non_removable,
            None => required_paths.contains(key),
        };
    }
    new_attrs
}
