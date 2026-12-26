use crate::error::{
    aggregate_conflict, database_connection_error, type_url, unexpected_error, writes_refused, IntoApiErrorExt,
};
use bc_library::error::{CatalogError, TemplateError};
use bc_library::facade::LibraryError;
use eventsourcingdb::StoreFailure;
use http_api_problem::ApiError;
use hyper::StatusCode;

/// The refusals of the library context map to their problem details directly; a failure of `EventSourcingDB` is
/// answered as the holder routes answer one.
impl IntoApiErrorExt for LibraryError {
    fn into_api_error(self) -> ApiError {
        match self {
            LibraryError::Authorization(error) => error.into_api_error(),
            LibraryError::Template(error) => error.into_api_error(),
            LibraryError::Catalog(error) => error.into_api_error(),
            LibraryError::Store(error) => error.into_api_error(),
        }
    }
}

impl IntoApiErrorExt for StoreFailure {
    fn into_api_error(self) -> ApiError {
        match self {
            StoreFailure::Conflict => aggregate_conflict(),
            StoreFailure::Unavailable(error) => database_connection_error(Box::new(error)),
            StoreFailure::WritesRefused { cause, .. } => writes_refused(cause),
            StoreFailure::Unexpected(error) => unexpected_error(error),
            StoreFailure::Unverified(error) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Event Verification Failed")
                .type_url(type_url("persistence#event-verification-failed"))
                .source_in_a_box(Box::new(error))
                .finish(),
            StoreFailure::OutcomeUnknown(error) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Outcome Unknown")
                .type_url(type_url("persistence#outcome-unknown"))
                .message("The request may or may not have been carried out. Read the resource before trying again.")
                .source_in_a_box(Box::<dyn std::error::Error + Send + Sync>::from(error))
                .finish(),
        }
    }
}

impl IntoApiErrorExt for TemplateError {
    fn into_api_error(self) -> ApiError {
        match self {
            TemplateError::InvalidSchema(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid JSON Schema")
                .source(self)
                .finish(),
            TemplateError::InvalidStatusTransition(_) => ApiError::builder(StatusCode::CONFLICT)
                .title("Invalid Status Transition")
                .type_url(type_url("library#invalid-status-transition"))
                .source(self)
                .finish(),
            TemplateError::InvalidSchemaPropertiesAttributes(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Schema Properties Attributes")
                .type_url(type_url("library#invalid-schema-properties-attributes"))
                .source(self)
                .finish(),
            TemplateError::NonRemovablePropertyViolation(_) => ApiError::builder(StatusCode::CONFLICT)
                .title("Non-removable Property Violation")
                .type_url(type_url("library#non-removable-property-violation"))
                .source(self)
                .finish(),
            TemplateError::DisallowedOpenBadgesProperties(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Disallowed OpenBadges Schema Properties")
                .type_url(type_url("library#disallowed-open-badges-properties"))
                .source(self)
                .finish(),
            TemplateError::MissingRequiredOpenBadgesProperties(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Missing Required OpenBadges Schema Properties")
                .type_url(type_url("library#missing-required-open-badges-properties"))
                .source(self)
                .finish(),
            TemplateError::InvalidRequiredPropertyType(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Required Property Type")
                .type_url(type_url("library#invalid-required-property-type"))
                .source(self)
                .finish(),
            TemplateError::InvalidOpenBadgesPropertyType(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid OpenBadges Property Type")
                .type_url(type_url("library#invalid-open-badges-property-type"))
                .source(self)
                .finish(),
            TemplateError::MissingTitle => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Missing Title")
                .type_url(type_url("library#missing-title"))
                .source(self)
                .finish(),
            TemplateError::ArchivedTemplateImmutable => ApiError::builder(StatusCode::CONFLICT)
                .title("Archived Template Immutable")
                .type_url(type_url("library#archived-template-immutable"))
                .source(self)
                .finish(),
            TemplateError::DeletedTemplateTerminal => ApiError::builder(StatusCode::CONFLICT)
                .title("Deleted Template Terminal")
                .type_url(type_url("library#deleted-template-terminal"))
                .source(self)
                .finish(),
            TemplateError::ArchiveBeforeDeleteRequired => ApiError::builder(StatusCode::CONFLICT)
                .title("Archive Before Delete Required")
                .type_url(type_url("library#archive-before-delete-required"))
                .source(self)
                .finish(),
            TemplateError::InvalidExpiration(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Expiration")
                .type_url(type_url("library#invalid-expiration"))
                .source(self)
                .finish(),
            TemplateError::InvalidType(_) => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Invalid Type")
                .type_url(type_url("library#invalid-type"))
                .source(self)
                .finish(),
            TemplateError::InvalidStatusOnCreate => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Invalid Status On Create")
                .type_url(type_url("library#invalid-status-on-create"))
                .source(self)
                .finish(),
            TemplateError::SchemaPropertiesAttributesNotAllowed => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Schema Properties Attributes Not Allowed")
                .type_url(type_url("library#schema-properties-attributes-not-allowed"))
                .source(self)
                .finish(),
            TemplateError::DuplicateSchemaPropertiesAttributeKey(_) => {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Duplicate Schema Properties Attribute Key")
                    .type_url(type_url("library#duplicate-schema-properties-attribute-key"))
                    .source(self)
                    .finish()
            }
            TemplateError::DraftTemplateCannotBePublic => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Draft Template Cannot Be Public")
                .type_url(type_url("library#draft-template-cannot-be-public"))
                .source(self)
                .finish(),
            TemplateError::SourceTemplateNotFound(ref id) => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Source Template Not Found")
                .type_url(type_url("library#source-template-not-found"))
                .message(format!("No Source Template found with id: `{id}`"))
                .source(self)
                .finish(),
            TemplateError::TemplateIdMissing => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Template ID Missing")
                .type_url(type_url("library#template-id-missing"))
                .message("The `id` field is required to update a template.")
                .source(self)
                .finish(),
            TemplateError::TemplateNotFound(ref template_id) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Template Not Found")
                .type_url(type_url("library#template-not-found"))
                .message(format!("No Template found with id: `{template_id}`"))
                .source(self)
                .finish(),
            TemplateError::InvalidOrigin(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Template Origin")
                .type_url(type_url("library#invalid-template-origin"))
                .source(self)
                .finish(),
            TemplateError::DataModelImmutable => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Data Model Immutable")
                .type_url(type_url("library#data-model-immutable"))
                .source(self)
                .finish(),
            TemplateError::HolderTypeImmutable => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Holder Type Immutable")
                .type_url(type_url("library#holder-type-immutable"))
                .source(self)
                .finish(),
            TemplateError::UnsupportedSigningAlgorithm(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Unsupported Signing Algorithm")
                .type_url(type_url("library#unsupported-signing-algorithm"))
                .source(self)
                .finish(),
            TemplateError::UnsupportedSigningAlgorithmForFormat { .. } => {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Unsupported Signing Algorithm For Format")
                    .type_url(type_url("library#unsupported-signing-algorithm-for-format"))
                    .source(self)
                    .finish()
            }
            TemplateError::TemplateAlreadyCreated(_) => ApiError::builder(StatusCode::CONFLICT)
                .title("Template Already Created")
                .type_url(type_url("library#template-already-created"))
                .source(self)
                .finish(),
            TemplateError::TemplateTooLarge => ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
                .title("Template Too Large")
                .type_url(type_url("library#template-too-large"))
                .source(self)
                .finish(),
        }
    }
}

impl IntoApiErrorExt for CatalogError {
    fn into_api_error(self) -> ApiError {
        match self {
            CatalogError::TemplateNotFound(_) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Template Not Found")
                .type_url(type_url("library#catalog-template-not-found"))
                .message("No matching template found".to_string())
                .source(self)
                .finish(),
            CatalogError::MissingCatalogName(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Catalog Name Missing")
                .type_url(type_url("library#missing-catalog-name"))
                .message("Catalog name must have a non-empty value".to_string())
                .source(self)
                .finish(),
            CatalogError::CatalogNotFound(_) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Catalog Not Found")
                .type_url(type_url("library#catalog-not-found"))
                .message("Catalog not found".to_string())
                .source(self)
                .finish(),
            CatalogError::CatalogAlreadyCreated(_) => ApiError::builder(StatusCode::CONFLICT)
                .title("Catalog Already Created")
                .type_url(type_url("library#catalog-already-created"))
                .source(self)
                .finish(),
            CatalogError::CatalogTooLarge => ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
                .title("Catalog Too Large")
                .type_url(type_url("library#catalog-too-large"))
                .source(self)
                .finish(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::{assert_problems, into_json_value};
    use eventsourcingdb::WriteRefusal;
    use serde_json::json;

    macro_rules! assert_problem_details {
        ($error:expr, $expected:expr) => {
            assert_eq!(
                into_json_value($error.into_api_error().into_axum_response()).await,
                $expected,
            );
        };
    }

    #[tokio::test]
    async fn template_errors_successfully_convert_to_problem_details() {
        assert_problem_details!(
            TemplateError::InvalidSchema("bad schema".to_string()),
            json!({
                "type": "https://httpstatuses.com/400",
                "title": "Invalid JSON Schema",
                "status": 400,
                "detail": "Invalid JSON Schema: bad schema"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidStatusTransition("draft -> draft".to_string()),
            json!({
                "type": type_url("library#invalid-status-transition"),
                "title": "Invalid Status Transition",
                "status": 409,
                "detail": "Invalid status transition: draft -> draft"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidSchemaPropertiesAttributes("bad key".to_string()),
            json!({
                "type": type_url("library#invalid-schema-properties-attributes"),
                "title": "Invalid Schema Properties Attributes",
                "status": 400,
                "detail": "Invalid schema_properties_attributes key(s): bad key"
            })
        );

        assert_problem_details!(
            TemplateError::NonRemovablePropertyViolation("/name".to_string()),
            json!({
                "type": type_url("library#non-removable-property-violation"),
                "title": "Non-removable Property Violation",
                "status": 409,
                "detail": "Cannot remove immutable schema properties: /name"
            })
        );

        assert_problem_details!(
            TemplateError::DisallowedOpenBadgesProperties("achievement.foo".to_string()),
            json!({
                "type": type_url("library#disallowed-open-badges-properties"),
                "title": "Disallowed OpenBadges Schema Properties",
                "status": 400,
                "detail": "Disallowed OpenBadges 3.0 schema properties: achievement.foo"
            })
        );

        assert_problem_details!(
            TemplateError::MissingRequiredOpenBadgesProperties("/achievement/name".to_string()),
            json!({
                "type": type_url("library#missing-required-open-badges-properties"),
                "title": "Missing Required OpenBadges Schema Properties",
                "status": 400,
                "detail": "Missing required OpenBadges 3.0 schema properties: /achievement/name"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidRequiredPropertyType("/achievement/name".to_string()),
            json!({
                "type": type_url("library#invalid-required-property-type"),
                "title": "Invalid Required Property Type",
                "status": 400,
                "detail": "Invalid type for required OpenBadges 3.0 schema properties: /achievement/name"
            })
        );

        assert_problem_details!(
            TemplateError::MissingTitle,
            json!({
                "type": type_url("library#missing-title"),
                "title": "Missing Title",
                "status": 400,
                "detail": "A title is required when creating or updating a template"
            })
        );

        assert_problem_details!(
            TemplateError::ArchivedTemplateImmutable,
            json!({
                "type": type_url("library#archived-template-immutable"),
                "title": "Archived Template Immutable",
                "status": 409,
                "detail": "Archived templates are immutable except for status changes"
            })
        );

        assert_problem_details!(
            TemplateError::DeletedTemplateTerminal,
            json!({
                "type": type_url("library#deleted-template-terminal"),
                "title": "Deleted Template Terminal",
                "status": 409,
                "detail": "Deleted templates are terminal and cannot be changed"
            })
        );

        assert_problem_details!(
            TemplateError::ArchiveBeforeDeleteRequired,
            json!({
                "type": type_url("library#archive-before-delete-required"),
                "title": "Archive Before Delete Required",
                "status": 409,
                "detail": "Published templates must be archived before they can be deleted"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidExpiration("PXD".to_string()),
            json!({
                "type": type_url("library#invalid-expiration"),
                "title": "Invalid Expiration",
                "status": 400,
                "detail": "Invalid expiration value: PXD"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidType("bad type".to_string()),
            json!({
                "type": type_url("library#invalid-type"),
                "title": "Invalid Type",
                "status": 422,
                "detail": "Invalid type: bad type"
            })
        );

        assert_problem_details!(
            TemplateError::InvalidStatusOnCreate,
            json!({
                "type": type_url("library#invalid-status-on-create"),
                "title": "Invalid Status On Create",
                "status": 422,
                "detail": "Invalid status on create: only Draft or Published are allowed"
            })
        );

        assert_problem_details!(
            TemplateError::SchemaPropertiesAttributesNotAllowed,
            json!({
                "type": type_url("library#schema-properties-attributes-not-allowed"),
                "title": "Schema Properties Attributes Not Allowed",
                "status": 422,
                "detail": "schemaPropertiesAttributes are not allowed for W3C VC 1.1 templates"
            })
        );

        assert_problem_details!(
            TemplateError::DuplicateSchemaPropertiesAttributeKey("/name".to_string()),
            json!({
                "type": type_url("library#duplicate-schema-properties-attribute-key"),
                "title": "Duplicate Schema Properties Attribute Key",
                "status": 422,
                "detail": "Duplicate schemaPropertiesAttributes key after trimming: `/name`"
            })
        );

        assert_problem_details!(
            TemplateError::DraftTemplateCannotBePublic,
            json!({
                "type": type_url("library#draft-template-cannot-be-public"),
                "title": "Draft Template Cannot Be Public",
                "status": 422,
                "detail": "A template must not be in \"Draft\" stage when making it public"
            })
        );

        assert_problem_details!(
            TemplateError::SourceTemplateNotFound("source-id".to_string()),
            json!({
                "type": type_url("library#source-template-not-found"),
                "title": "Source Template Not Found",
                "status": 422,
                "detail": "No Source Template found with id: `source-id`"
            })
        );

        assert_problem_details!(
            TemplateError::TemplateIdMissing,
            json!({
                "type": type_url("library#template-id-missing"),
                "title": "Template ID Missing",
                "status": 400,
                "detail": "The `id` field is required to update a template."
            })
        );

        assert_problem_details!(
            TemplateError::TemplateNotFound("missing-id".to_string()),
            json!({
                "type": type_url("library#template-not-found"),
                "title": "Template Not Found",
                "status": 404,
                "detail": "No Template found with id: `missing-id`"
            })
        );

        assert_problem_details!(
            TemplateError::DataModelImmutable,
            json!({
                "type": type_url("library#data-model-immutable"),
                "title": "Data Model Immutable",
                "status": 422,
                "detail": "A template's data model can't be changed"
            })
        );

        assert_problem_details!(
            TemplateError::HolderTypeImmutable,
            json!({
                "type": type_url("library#holder-type-immutable"),
                "title": "Holder Type Immutable",
                "status": 422,
                "detail": "A template's holder type can't be changed"
            })
        );
    }

    #[test]
    fn every_template_error_maps_to_a_problem_type() {
        use TemplateError::*;

        let error = || "error".to_string();
        assert_problems([
            (InvalidSchema(error()), StatusCode::BAD_REQUEST, None),
            (
                InvalidStatusTransition(error()),
                StatusCode::CONFLICT,
                Some("library#invalid-status-transition"),
            ),
            (
                InvalidSchemaPropertiesAttributes(error()),
                StatusCode::BAD_REQUEST,
                Some("library#invalid-schema-properties-attributes"),
            ),
            (
                NonRemovablePropertyViolation(error()),
                StatusCode::CONFLICT,
                Some("library#non-removable-property-violation"),
            ),
            (
                DisallowedOpenBadgesProperties(error()),
                StatusCode::BAD_REQUEST,
                Some("library#disallowed-open-badges-properties"),
            ),
            (
                MissingRequiredOpenBadgesProperties(error()),
                StatusCode::BAD_REQUEST,
                Some("library#missing-required-open-badges-properties"),
            ),
            (
                InvalidRequiredPropertyType(error()),
                StatusCode::BAD_REQUEST,
                Some("library#invalid-required-property-type"),
            ),
            (
                InvalidOpenBadgesPropertyType(error()),
                StatusCode::BAD_REQUEST,
                Some("library#invalid-open-badges-property-type"),
            ),
            (MissingTitle, StatusCode::BAD_REQUEST, Some("library#missing-title")),
            (
                ArchivedTemplateImmutable,
                StatusCode::CONFLICT,
                Some("library#archived-template-immutable"),
            ),
            (
                DeletedTemplateTerminal,
                StatusCode::CONFLICT,
                Some("library#deleted-template-terminal"),
            ),
            (
                ArchiveBeforeDeleteRequired,
                StatusCode::CONFLICT,
                Some("library#archive-before-delete-required"),
            ),
            (
                InvalidExpiration(error()),
                StatusCode::BAD_REQUEST,
                Some("library#invalid-expiration"),
            ),
            (
                InvalidType(error()),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#invalid-type"),
            ),
            (
                InvalidStatusOnCreate,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#invalid-status-on-create"),
            ),
            (
                SchemaPropertiesAttributesNotAllowed,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#schema-properties-attributes-not-allowed"),
            ),
            (
                DuplicateSchemaPropertiesAttributeKey(error()),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#duplicate-schema-properties-attribute-key"),
            ),
            (
                DraftTemplateCannotBePublic,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#draft-template-cannot-be-public"),
            ),
            (
                SourceTemplateNotFound(error()),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#source-template-not-found"),
            ),
            (
                TemplateIdMissing,
                StatusCode::BAD_REQUEST,
                Some("library#template-id-missing"),
            ),
            (
                TemplateNotFound(error()),
                StatusCode::NOT_FOUND,
                Some("library#template-not-found"),
            ),
            (
                UnsupportedSigningAlgorithm(identity_kit::jose::JwsAlgorithm::RS256),
                StatusCode::BAD_REQUEST,
                Some("library#unsupported-signing-algorithm"),
            ),
            (
                UnsupportedSigningAlgorithmForFormat {
                    algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
                    format: "jwt_vc_json",
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("library#unsupported-signing-algorithm-for-format"),
            ),
            (
                TemplateAlreadyCreated(error()),
                StatusCode::CONFLICT,
                Some("library#template-already-created"),
            ),
            (
                TemplateTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("library#template-too-large"),
            ),
        ]);
    }

    #[test]
    fn every_catalog_error_maps_to_a_problem_type() {
        assert_problems([
            (
                CatalogError::TemplateNotFound("template-1".to_string()),
                StatusCode::NOT_FOUND,
                Some("library#catalog-template-not-found"),
            ),
            (
                CatalogError::MissingCatalogName(String::new()),
                StatusCode::BAD_REQUEST,
                Some("library#missing-catalog-name"),
            ),
            (
                CatalogError::CatalogNotFound("catalog-1".to_string()),
                StatusCode::NOT_FOUND,
                Some("library#catalog-not-found"),
            ),
            (
                CatalogError::CatalogAlreadyCreated("catalog-1".to_string()),
                StatusCode::CONFLICT,
                Some("library#catalog-already-created"),
            ),
            (
                CatalogError::CatalogTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("library#catalog-too-large"),
            ),
        ]);
    }

    /// A failure of `EventSourcingDB` is answered as one of the holder context.
    #[test]
    fn every_store_failure_maps_to_a_problem_type() {
        assert_problems([
            (
                LibraryError::Store(StoreFailure::Conflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                LibraryError::Store(StoreFailure::OutcomeUnknown("failed".to_string())),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#outcome-unknown"),
            ),
            (
                LibraryError::Store(StoreFailure::WritesRefused {
                    cause: WriteRefusal::CapacityExceeded,
                    source: "refused".into(),
                }),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#capacity-exceeded"),
            ),
            (
                LibraryError::Store(StoreFailure::WritesRefused {
                    cause: WriteRefusal::LicenseInvalid,
                    source: "refused".into(),
                }),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#license-invalid"),
            ),
        ]);
    }
}
