use crate::{
    error::{type_url, IntoApiErrorExt},
    DOCUMENTATION_URL,
};
use agent_issuance::application::signing_at_creation::SigningAtCreationError;
use agent_issuance::{
    application::access_token_validation_service::AccessTokenValidationError,
    application::credential_creation::CreateCredentialError, application::template_issuance::TemplateIssuanceError,
    credential::error::CredentialError, offer::error::OfferError, public_offer::error::PublicOfferError,
    refresh::service::RefreshError, reissuance::error::ReissuanceError, server_config::error::ServerConfigError,
    status_list::error::StatusListError,
};
use axum::Json;
use http_api_problem::ApiError;
use hyper::StatusCode;
use oid4vci::errors::{
    AuthorizationErrorResponse, CredentialErrorResponse, ErrorStatusCode, NotificationErrorResponse, OID4VCError,
    TokenErrorResponse,
};

impl IntoApiErrorExt for CredentialError {
    fn into_api_error(self) -> ApiError {
        use CredentialError::*;

        match self {
            // UniCore API Problem Details
            UnsupportedCredentialFormat(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unsupported Credential Format")
                .type_url(type_url("issuance#unsupported-credential-format"))
                .source(self)
                .finish(),
            InvalidCredentialPayloadError(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Credential Payload")
                .type_url(type_url("issuance#invalid-credential-payload"))
                .source(self)
                .finish(),
            InvalidIdentifierError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Identifier")
                .type_url(type_url("issuance#invalid-identifier"))
                .source(self)
                .finish(),
            InvalidExpirationDateError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Expiration Date")
                .type_url(type_url("issuance#invalid-expiration-date"))
                .source(self)
                .finish(),
            NoStatusListEntry => ApiError::builder(StatusCode::CONFLICT)
                .title("No Status List Entry")
                .type_url(type_url("issuance#no-status-list-entry"))
                .source(self)
                .finish(),
            InvalidCredentialStatus => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(format!(
                    "{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"
                ))
                .source(self)
                .finish(),
            BuildCredentialError(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(format!(
                    "{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"
                ))
                .source(self)
                .finish(),
            NoSigningKeyForAlgorithm { .. } => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("No Signing Key For Algorithm")
                .type_url(type_url("issuance#no-signing-key-for-algorithm"))
                .source(self)
                .finish(),
            UnsupportedSigningAlgorithmForFormat { .. } => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Unsupported Signing Algorithm For Format")
                .type_url(type_url("issuance#unsupported-signing-algorithm-for-format"))
                .source(self)
                .finish(),
            SigningError(_) => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Signing Key Failed")
                .type_url(type_url("identity#signing-key-failed"))
                .source(self)
                .finish(),

            // Public API Errors

            // `/openid4vci/credential` endpoint
            InvalidCredentialDataError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            InvalidIssuerDidError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            KeyIdError | UnsupportedPreferredSigningAlgorithm(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),

            // `/openid4vci/notification` endpoint
            InvalidNotificationIdError => ApiError::new(StatusCode::BAD_REQUEST),
        }
    }
}

impl IntoApiErrorExt for OfferError {
    fn into_api_error(self) -> ApiError {
        use OfferError::*;

        match self {
            // UniCore API Problem Details
            MissingCredentialOfferError => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Missing Credential Offer")
                .type_url(type_url("issuance#missing-credential-offer"))
                .source(self)
                .finish(),
            SendCredentialOfferError(_) | CredentialOfferNotAcceptedError(_) => {
                ApiError::builder(StatusCode::BAD_GATEWAY)
                    .title("Send Credential Offer Error")
                    .type_url(type_url("issuance#send-credential-offer-error"))
                    .source(self)
                    .finish()
            }
            InvalidCredentialOfferUriError(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(type_url("unexpected#unexpected-error"))
                .source(self)
                .finish(),

            // Public API Errors

            // `/auth/token` endpoint
            UnsupportedTokenRequestGrantTypeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            MissingTxCodeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            InvalidTxCodeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            InvalidPreAuthorizedCodeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            UnrequestedTxCodeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),

            // `/openid4vci/credential` endpoint
            MissingCredentialError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            MissingProofError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            InvalidProofError(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            MissingProofIssuerError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            MissingCredentialConfigurationIdsError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            UnknownCredentialConfiguration(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            UnsupportedCredentialIdentifierError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            HolderMismatchError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoApiErrorExt for ServerConfigError {
    fn into_api_error(self) -> ApiError {
        use ServerConfigError::*;
        match self {
            // UniCore API Problem Details
            UpdateProvisionedCredentialConfigurationError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Update Provisioned Credential Configuration Error")
                .type_url(type_url("issuance#update-provisioned-credential-configuration-error"))
                .source(self)
                .finish(),
            RemoveProvisionedCredentialConfigurationError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Remove Provisioned Credential Configuration Error")
                .type_url(type_url("issuance#remove-provisioned-credential-configuration-error"))
                .source(self)
                .finish(),
            UnsupportedCredentialFormatIdentifierError(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Unsupported Credential Format Identifier Error")
                .type_url(type_url("issuance#unsupported-credential-format-identifier-error"))
                .source(self)
                .finish(),
        }
    }
}

// TODO: Clearly indicate which errors can occur in the API endpoints (ApiError) and which in the Public endpoints (PublicError).
// Add problem details in the docs for the ApiErrors and ref them via type_url.
impl IntoApiErrorExt for StatusListError {
    fn into_api_error(self) -> ApiError {
        use StatusListError::*;
        match self {
            AggregateNotFound => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            FailedToSetIndex(_, _) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            IndexAlreadyUsed(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            IndexOutOfRange(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            JwtEncodeError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            StatusListEncodingError(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            StatusListNotFound(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            StatusListQueryError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            StatusListUrlParsingError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoApiErrorExt for ReissuanceError {
    fn into_api_error(self) -> ApiError {
        match self {
            ReissuanceError::OriginalCredentialNotFound(credential_id) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Original Credential Not Found")
                .type_url(type_url("issuance#original-credential-not-found"))
                .message(format!("Original credential `{credential_id}` was not found."))
                .finish(),
            ReissuanceError::CredentialConfigurationNotFound(configuration_id) => {
                ApiError::builder(StatusCode::NOT_FOUND)
                    .title("Credential Configuration Not Found")
                    .type_url(type_url("issuance#no-credential-configuration-found"))
                    .message(format!("Credential configuration `{configuration_id}` was not found."))
                    .finish()
            }
            ReissuanceError::InvalidCredentialPayload => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Credential Type")
                .type_url(type_url("issuance#invalid-credential-type"))
                .message("Credential payload must be a JSON object.")
                .finish(),
            ReissuanceError::UnsupportedCredentialFormat(format) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Unsupported Credential Format")
                .type_url(type_url("issuance#unsupported-credential-format"))
                .message(format!("Credential format is not supported for reissuance: {format}"))
                .finish(),
            ReissuanceError::NotAllowed(error) => ApiError::builder(StatusCode::FORBIDDEN)
                .title("Reissuance Not Allowed")
                .type_url(type_url("issuance#reissuance-not-allowed"))
                .message(error.to_string())
                .finish(),
            ReissuanceError::OriginalCredentialNotIssued => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Original Credential Not Issued")
                .type_url(type_url("issuance#original-credential-not-issued"))
                .message("Only issued credentials can be reissued.")
                .finish(),
            ReissuanceError::CredentialConfigurationMismatch => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Credential Configuration Mismatch")
                .type_url(type_url("issuance#credential-configuration-mismatch"))
                .message("The requested configuration must match the original credential type.")
                .finish(),
            ReissuanceError::AlreadyExists => ApiError::builder(StatusCode::CONFLICT)
                .title("Reissuance Already Exists")
                .type_url(type_url("issuance#reissuance-already-exists"))
                .message("The reissuance relation already exists.")
                .finish(),
            ReissuanceError::Failed(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Credential Reissuance Failed")
                .type_url(type_url("issuance#credential-reissuance-failed"))
                .source(self)
                .message("Unable to create the reissuance relation.")
                .finish(),
            ReissuanceError::RefreshCapabilityFailed => create_refresh_capability_failed(self),
            ReissuanceError::Template(error) => error.into_api_error(),
            ReissuanceError::SigningAtCreation(error) => error.into_api_error(),
            ReissuanceError::ReplacementRejected(error) => error.into_api_error(),
            ReissuanceError::Authorization(error) => error.into_api_error(),
            ReissuanceError::Persistence(error) => error.into_api_error(),
        }
    }
}

impl IntoApiErrorExt for RefreshError {
    fn into_api_error(self) -> ApiError {
        match self {
            RefreshError::NotFound => issuance_problem(
                StatusCode::NOT_FOUND,
                "Refresh Reference Not Found",
                "refresh-reference-not-found",
                "The refresh token is unknown or no longer refreshes a credential.",
            ),
            RefreshError::Unavailable => issuance_problem(
                StatusCode::FORBIDDEN,
                "Credential Refresh Unavailable",
                "credential-refresh-unavailable",
                "The credential cannot be refreshed.",
            ),
            RefreshError::PreparationFailed => issuance_problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Credential Refresh Preparation Failed",
                "credential-refresh-preparation-failed",
                "Preparing the replacement credential failed.",
            ),
            RefreshError::Failed => issuance_problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Credential Refresh Failed",
                "credential-refresh-failed",
                "The credential refresh failed.",
            ),
        }
    }
}

/// A problem documented under `anchor` in the issuance problem details.
fn issuance_problem(status: StatusCode, title: &str, anchor: &str, message: &str) -> ApiError {
    ApiError::builder(status)
        .title(title)
        .type_url(type_url(&format!("issuance#{anchor}")))
        .message(message)
        .finish()
}

impl IntoApiErrorExt for CreateCredentialError {
    fn into_api_error(self) -> ApiError {
        match self {
            Self::RefreshCapability => create_refresh_capability_failed(self),
            Self::Credential(error) => error.into_api_error(),
        }
    }
}

impl IntoApiErrorExt for SigningAtCreationError {
    fn into_api_error(self) -> ApiError {
        match self {
            Self::IndexAllocation(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .source(self)
                .finish(),
            Self::Credential(error) => error.into_api_error(),
        }
    }
}

/// An opted-in credential is never issued without its refresh capability.
fn create_refresh_capability_failed(error: impl std::error::Error + Send + Sync + 'static) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Create Refresh Capability Failed")
        .type_url(type_url("issuance#create-refresh-capability-failed"))
        .message("The credential's refresh capability could not be created, so the credential was not issued.")
        .source(error)
        .finish()
}

impl IntoApiErrorExt for TemplateIssuanceError {
    fn into_api_error(self) -> ApiError {
        use TemplateIssuanceError::*;
        let message = self.to_string();
        let (status, title, anchor) = match self {
            Query(error) => return error.into_api_error(),
            MissingTemplateId => (StatusCode::BAD_REQUEST, "Missing Template ID", "missing-template-id"),
            TemplateNotFound(_) => (StatusCode::NOT_FOUND, "Template Not Found", "template-not-found"),
            TemplateNotPublished => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Template Not Published",
                "template-not-published",
            ),
            InvalidExpiration(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid Template Expiration",
                "invalid-template-expiration",
            ),
            ExpirationExceedsTemplateLimit(_) => (
                StatusCode::BAD_REQUEST,
                "Expiration Exceeds Template Limit",
                "expiration-exceeds-template-limit",
            ),
            InvalidSchema(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid Template Schema",
                "invalid-template-schema",
            ),
            SchemaValidation { violations, .. } => {
                return ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Credential Schema Validation Failed")
                    .type_url(type_url("issuance#credential-schema-validation-failed"))
                    .message(message)
                    .field("violations", violations)
                    .finish()
            }
        };
        ApiError::builder(status)
            .title(title)
            .type_url(type_url(&format!("issuance#{anchor}")))
            .message(message)
            .finish()
    }
}

impl IntoApiErrorExt for PublicOfferError {
    fn into_api_error(self) -> ApiError {
        use PublicOfferError::*;

        match self {
            AlreadyExists => ApiError::new(StatusCode::CONFLICT),
            NotFound => ApiError::new(StatusCode::NOT_FOUND),
            TemplateNotFound => ApiError::new(StatusCode::NOT_FOUND),
            TemplateNotEligible => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Template Not Eligible for Public Offer")
                .type_url(type_url("issuance#template-not-eligible-for-public-offer"))
                .message("Public offers require templates that only contain constant values.")
                .finish(),
        }
    }
}

pub enum PublicError {
    AuthorizationError(OID4VCError<AuthorizationErrorResponse>),
    TokenError(OID4VCError<TokenErrorResponse>),
    CredentialError(OID4VCError<CredentialErrorResponse>),
    NotificationError(OID4VCError<NotificationErrorResponse>),
    AccessTokenError(AccessTokenValidationError),
    /// No bearer token in the `Authorization` header: a challenge without error code (RFC 6750, section 3.1).
    MissingAccessToken,
    InternalServerError,
    NotFoundError,
    UnsupportedMediaType,
}

impl axum::response::IntoResponse for PublicError {
    fn into_response(self) -> axum::response::Response {
        match self {
            // Returned instead of redirecting, because the redirect URI cannot be trusted when the authorization
            // request itself is invalid (RFC 6749, section 4.1.2.1).
            PublicError::AuthorizationError(oid4vc_error) => {
                (StatusCode::BAD_REQUEST, axum::Json(oid4vc_error)).into_response()
            }
            PublicError::TokenError(oid4vc_error) => {
                let status = oid4vc_error.error.status_code();
                (status, axum::Json(oid4vc_error)).into_response()
            }
            PublicError::CredentialError(oid4vc_error) => {
                let status = oid4vc_error.error.status_code();
                (status, axum::Json(oid4vc_error)).into_response()
            }
            PublicError::NotificationError(oid4vc_error) => {
                let status = oid4vc_error.error.status_code();
                (status, axum::Json(oid4vc_error)).into_response()
            }
            PublicError::AccessTokenError(_) => (
                StatusCode::UNAUTHORIZED,
                [("WWW-Authenticate", "Bearer error=\"invalid_token\"")],
                Json(serde_json::json!({"error": "invalid_token"})),
            )
                .into_response(),
            PublicError::MissingAccessToken => {
                (StatusCode::UNAUTHORIZED, [("WWW-Authenticate", "Bearer")]).into_response()
            }
            PublicError::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            PublicError::NotFoundError => StatusCode::NOT_FOUND.into_response(),
            PublicError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
        }
    }
}

pub trait IntoPublicError: std::error::Error {
    fn into_public_error(self) -> PublicError;
}

impl IntoPublicError for CredentialError {
    fn into_public_error(self) -> PublicError {
        use CredentialError::*;
        match self {
            UnsupportedCredentialFormat(_) => PublicError::InternalServerError,
            InvalidCredentialPayloadError(_) => PublicError::InternalServerError,
            InvalidIdentifierError => PublicError::InternalServerError,
            InvalidCredentialDataError => PublicError::InternalServerError,
            InvalidExpirationDateError => PublicError::InternalServerError,
            InvalidCredentialStatus => PublicError::InternalServerError,
            BuildCredentialError(_) => PublicError::InternalServerError,
            InvalidIssuerDidError => PublicError::InternalServerError,
            KeyIdError
            | SigningError(_)
            | UnsupportedPreferredSigningAlgorithm(_)
            | NoSigningKeyForAlgorithm { .. }
            | UnsupportedSigningAlgorithmForFormat { .. } => PublicError::InternalServerError,
            NoStatusListEntry => PublicError::InternalServerError,
            InvalidNotificationIdError => NotificationErrorResponse::InvalidNotificationId.into(),
        }
    }
}

impl IntoPublicError for OfferError {
    fn into_public_error(self) -> PublicError {
        use OfferError::*;
        match self {
            // `/auth/token` endpoint
            MissingTxCodeError => PublicError::TokenError(OID4VCError::new(TokenErrorResponse::InvalidRequest)),
            InvalidTxCodeError => PublicError::TokenError(OID4VCError::new(TokenErrorResponse::InvalidGrant)),
            InvalidPreAuthorizedCodeError => {
                PublicError::TokenError(OID4VCError::new(TokenErrorResponse::InvalidGrant))
            }
            UnrequestedTxCodeError => PublicError::TokenError(OID4VCError::new(TokenErrorResponse::InvalidRequest)),

            // `/openid4vci/credential` endpoint
            MissingCredentialOfferError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidCredentialRequest))
            }
            MissingCredentialError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidCredentialRequest))
            }
            MissingProofError => PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidProof)),
            InvalidProofError(_) => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidProof))
            }
            MissingProofIssuerError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidProof))
            }
            MissingCredentialConfigurationIdsError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::InvalidCredentialRequest))
            }
            UnknownCredentialConfiguration(_) => PublicError::CredentialError(OID4VCError::new(
                CredentialErrorResponse::UnknownCredentialConfiguration,
            )),
            UnsupportedCredentialIdentifierError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::UnknownCredentialIdentifier))
            }
            HolderMismatchError => {
                PublicError::CredentialError(OID4VCError::new(CredentialErrorResponse::CredentialRequestDenied))
            }
            // Internal errors that shouldn't reach the public API
            SendCredentialOfferError(_) | CredentialOfferNotAcceptedError(_) => PublicError::InternalServerError,
            UnsupportedTokenRequestGrantTypeError => PublicError::InternalServerError,
            InvalidCredentialOfferUriError(_) => PublicError::InternalServerError,
        }
    }
}

impl IntoPublicError for PublicOfferError {
    fn into_public_error(self) -> PublicError {
        match self {
            PublicOfferError::NotFound => PublicError::NotFoundError,
            _ => PublicError::InternalServerError,
        }
    }
}

impl IntoPublicError for ServerConfigError {
    fn into_public_error(self) -> PublicError {
        use ServerConfigError::*;
        match self {
            UpdateProvisionedCredentialConfigurationError => PublicError::InternalServerError,
            RemoveProvisionedCredentialConfigurationError => PublicError::InternalServerError,
            UnsupportedCredentialFormatIdentifierError(_) => PublicError::InternalServerError,
        }
    }
}

impl IntoPublicError for StatusListError {
    fn into_public_error(self) -> PublicError {
        use StatusListError::*;
        match self {
            AggregateNotFound => PublicError::InternalServerError,
            FailedToSetIndex(_, _) => PublicError::InternalServerError,
            IndexAlreadyUsed(_) => PublicError::InternalServerError,
            IndexOutOfRange(_) => PublicError::InternalServerError,
            JwtEncodeError => PublicError::InternalServerError,
            StatusListEncodingError(_) => PublicError::InternalServerError,
            StatusListNotFound(_) => PublicError::NotFoundError,
            StatusListQueryError => PublicError::InternalServerError,
            StatusListUrlParsingError => PublicError::InternalServerError,
        }
    }
}

impl From<StatusListError> for PublicError {
    fn from(err: StatusListError) -> Self {
        err.into_public_error()
    }
}

impl From<CredentialErrorResponse> for PublicError {
    fn from(err: CredentialErrorResponse) -> Self {
        PublicError::CredentialError(OID4VCError::new(err))
    }
}

impl From<AuthorizationErrorResponse> for PublicError {
    fn from(err: AuthorizationErrorResponse) -> Self {
        PublicError::AuthorizationError(OID4VCError::new(err))
    }
}

impl From<TokenErrorResponse> for PublicError {
    fn from(err: TokenErrorResponse) -> Self {
        PublicError::TokenError(OID4VCError::new(err))
    }
}

impl From<NotificationErrorResponse> for PublicError {
    fn from(err: NotificationErrorResponse) -> Self {
        PublicError::NotificationError(OID4VCError::new(err))
    }
}

impl From<AccessTokenValidationError> for PublicError {
    fn from(err: AccessTokenValidationError) -> Self {
        PublicError::AccessTokenError(err)
    }
}

pub fn internal_server_error() -> PublicError {
    PublicError::InternalServerError
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::error::tests::{assert_problems, into_json_value};
    use crate::DOCUMENTATION_URL;
    use agent_library::json_schema_validation::JsonSchemaError;
    use axum::response::IntoResponse as _;
    use identity_kit::status_list::StatusListError as TokenStatusListError;
    use serde_json::{json, Value};

    const UNEXPECTED: Option<&str> = Some("unexpected#unexpected-error");

    async fn public_response(error: PublicError) -> (StatusCode, Value) {
        let response = error.into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// Asserts the status code and OpenID4VCI `error` code of each public error; `None` means an empty body.
    pub async fn assert_public_errors<E: IntoPublicError>(cases: Vec<(E, StatusCode, Option<&str>)>) {
        for (error, status, error_code) in cases {
            let description = error.to_string();
            let (actual_status, body) = public_response(error.into_public_error()).await;

            assert_eq!(actual_status, status, "{description}");
            assert_eq!(body.get("error").and_then(Value::as_str), error_code, "{description}");
        }
    }

    #[test]
    fn credential_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                CredentialError::UnsupportedCredentialFormat(json!("ldp_vc")),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("issuance#unsupported-credential-format"),
            ),
            (
                CredentialError::InvalidCredentialPayloadError(JsonSchemaError::InvalidJsonData("{".to_string())),
                StatusCode::BAD_REQUEST,
                Some("issuance#invalid-credential-payload"),
            ),
            (
                CredentialError::InvalidIdentifierError,
                StatusCode::BAD_REQUEST,
                Some("issuance#invalid-identifier"),
            ),
            (
                CredentialError::InvalidExpirationDateError,
                StatusCode::BAD_REQUEST,
                Some("issuance#invalid-expiration-date"),
            ),
            (
                CredentialError::InvalidCredentialStatus,
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
            (
                CredentialError::BuildCredentialError("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
            (
                CredentialError::InvalidCredentialDataError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                CredentialError::InvalidIssuerDidError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (CredentialError::KeyIdError, StatusCode::INTERNAL_SERVER_ERROR, None),
            (
                CredentialError::UnsupportedPreferredSigningAlgorithm(jsonwebtoken::Algorithm::HS256),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                CredentialError::SigningError("error".to_string()),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("identity#signing-key-failed"),
            ),
            (
                CredentialError::UnsupportedSigningAlgorithmForFormat {
                    algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
                    format: "jwt_vc_json",
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("issuance#unsupported-signing-algorithm-for-format"),
            ),
            (
                CredentialError::InvalidNotificationIdError,
                StatusCode::BAD_REQUEST,
                None,
            ),
        ]);
    }

    #[tokio::test]
    async fn no_signing_key_for_algorithm_is_its_problem_type() {
        let error = CredentialError::NoSigningKeyForAlgorithm {
            algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
            did_method: agent_shared::config::SupportedDidMethod::Web,
        };

        let problem = into_json_value(error.into_api_error().into_axum_response()).await;

        assert_eq!(
            problem,
            json!({
                "type": type_url("issuance#no-signing-key-for-algorithm"),
                "title": "No Signing Key For Algorithm",
                "status": 422,
                "detail": "The `did:web` document has no signing key for ML-DSA-65"
            })
        );
    }

    #[test]
    fn offer_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                OfferError::MissingCredentialOfferError,
                StatusCode::NOT_FOUND,
                Some("issuance#missing-credential-offer"),
            ),
            (
                OfferError::InvalidCredentialOfferUriError(url::ParseError::EmptyHost),
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
        ]);

        // These only occur on the OpenID4VCI endpoints, which map them to `PublicError`s instead.
        assert_problems(
            [
                OfferError::UnsupportedTokenRequestGrantTypeError,
                OfferError::MissingTxCodeError,
                OfferError::InvalidTxCodeError,
                OfferError::InvalidPreAuthorizedCodeError,
                OfferError::UnrequestedTxCodeError,
                OfferError::MissingCredentialError,
                OfferError::MissingProofError,
                OfferError::InvalidProofError("error".to_string()),
                OfferError::MissingProofIssuerError,
                OfferError::MissingCredentialConfigurationIdsError,
                OfferError::UnknownCredentialConfiguration("id".to_string()),
                OfferError::UnsupportedCredentialIdentifierError,
                OfferError::HolderMismatchError,
            ]
            .map(|error| (error, StatusCode::INTERNAL_SERVER_ERROR, None)),
        );
    }

    #[test]
    fn server_config_status_list_and_public_offer_errors_successfully_convert_to_problem_details() {
        assert_problems([(
            ServerConfigError::UnsupportedCredentialFormatIdentifierError("ldp_vc".to_string()),
            StatusCode::BAD_REQUEST,
            Some("issuance#unsupported-credential-format-identifier-error"),
        )]);

        assert_problems(
            [
                StatusListError::AggregateNotFound,
                StatusListError::FailedToSetIndex(0, "error".to_string()),
                StatusListError::JwtEncodeError,
                StatusListError::StatusListEncodingError(TokenStatusListError::InvalidBits(3)),
                StatusListError::StatusListNotFound("0".to_string()),
                StatusListError::StatusListQueryError,
                StatusListError::StatusListUrlParsingError,
            ]
            .map(|error| (error, StatusCode::INTERNAL_SERVER_ERROR, None)),
        );

        assert_problems([
            (PublicOfferError::AlreadyExists, StatusCode::CONFLICT, None),
            (PublicOfferError::NotFound, StatusCode::NOT_FOUND, None),
            (PublicOfferError::TemplateNotFound, StatusCode::NOT_FOUND, None),
            (
                PublicOfferError::TemplateNotEligible,
                StatusCode::BAD_REQUEST,
                Some("issuance#template-not-eligible-for-public-offer"),
            ),
        ]);
    }

    #[tokio::test]
    async fn offer_errors_successfully_convert_to_public_errors() {
        assert_public_errors(vec![
            (
                OfferError::MissingTxCodeError,
                StatusCode::BAD_REQUEST,
                Some("invalid_request"),
            ),
            (
                OfferError::InvalidTxCodeError,
                StatusCode::BAD_REQUEST,
                Some("invalid_grant"),
            ),
            (
                OfferError::InvalidPreAuthorizedCodeError,
                StatusCode::BAD_REQUEST,
                Some("invalid_grant"),
            ),
            (
                OfferError::UnrequestedTxCodeError,
                StatusCode::BAD_REQUEST,
                Some("invalid_request"),
            ),
            (
                OfferError::MissingCredentialOfferError,
                StatusCode::BAD_REQUEST,
                Some("invalid_credential_request"),
            ),
            (
                OfferError::MissingCredentialError,
                StatusCode::BAD_REQUEST,
                Some("invalid_credential_request"),
            ),
            (
                OfferError::MissingProofError,
                StatusCode::BAD_REQUEST,
                Some("invalid_proof"),
            ),
            (
                OfferError::InvalidProofError("error".to_string()),
                StatusCode::BAD_REQUEST,
                Some("invalid_proof"),
            ),
            (
                OfferError::MissingProofIssuerError,
                StatusCode::BAD_REQUEST,
                Some("invalid_proof"),
            ),
            (
                OfferError::MissingCredentialConfigurationIdsError,
                StatusCode::BAD_REQUEST,
                Some("invalid_credential_request"),
            ),
            (
                OfferError::UnknownCredentialConfiguration("id".to_string()),
                StatusCode::BAD_REQUEST,
                Some("unknown_credential_configuration"),
            ),
            (
                OfferError::UnsupportedCredentialIdentifierError,
                StatusCode::BAD_REQUEST,
                Some("unknown_credential_identifier"),
            ),
            (
                OfferError::HolderMismatchError,
                StatusCode::BAD_REQUEST,
                Some("credential_request_denied"),
            ),
            (
                OfferError::UnsupportedTokenRequestGrantTypeError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                OfferError::InvalidCredentialOfferUriError(url::ParseError::EmptyHost),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;
    }

    #[tokio::test]
    async fn credential_errors_successfully_convert_to_public_errors() {
        assert_public_errors(vec![(
            CredentialError::InvalidNotificationIdError,
            StatusCode::BAD_REQUEST,
            Some("invalid_notification_id"),
        )])
        .await;
    }

    #[tokio::test]
    async fn internal_issuance_errors_are_not_exposed_through_public_errors() {
        assert_public_errors(
            [
                CredentialError::UnsupportedCredentialFormat(json!("ldp_vc")),
                CredentialError::InvalidCredentialPayloadError(JsonSchemaError::InvalidJsonData("{".to_string())),
                CredentialError::InvalidIdentifierError,
                CredentialError::InvalidCredentialDataError,
                CredentialError::InvalidExpirationDateError,
                CredentialError::InvalidCredentialStatus,
                CredentialError::BuildCredentialError("error".to_string()),
                CredentialError::InvalidIssuerDidError,
                CredentialError::KeyIdError,
                CredentialError::SigningError("error".to_string()),
                CredentialError::UnsupportedPreferredSigningAlgorithm(jsonwebtoken::Algorithm::HS256),
                CredentialError::NoSigningKeyForAlgorithm {
                    algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
                    did_method: agent_shared::config::SupportedDidMethod::Web,
                },
                CredentialError::UnsupportedSigningAlgorithmForFormat {
                    algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
                    format: "jwt_vc_json",
                },
            ]
            .map(|error| (error, StatusCode::INTERNAL_SERVER_ERROR, None))
            .into(),
        )
        .await;

        assert_public_errors(
            [
                ServerConfigError::UpdateProvisionedCredentialConfigurationError,
                ServerConfigError::RemoveProvisionedCredentialConfigurationError,
                ServerConfigError::UnsupportedCredentialFormatIdentifierError("ldp_vc".to_string()),
            ]
            .map(|error| (error, StatusCode::INTERNAL_SERVER_ERROR, None))
            .into(),
        )
        .await;

        assert_public_errors(vec![
            (PublicOfferError::NotFound, StatusCode::NOT_FOUND, None),
            (PublicOfferError::AlreadyExists, StatusCode::INTERNAL_SERVER_ERROR, None),
        ])
        .await;

        assert_public_errors(vec![
            (
                StatusListError::StatusListNotFound("0".to_string()),
                StatusCode::NOT_FOUND,
                None,
            ),
            (
                StatusListError::AggregateNotFound,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                StatusListError::FailedToSetIndex(0, "error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (StatusListError::JwtEncodeError, StatusCode::INTERNAL_SERVER_ERROR, None),
            (
                StatusListError::StatusListEncodingError(TokenStatusListError::InvalidBits(3)),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                StatusListError::StatusListQueryError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                StatusListError::StatusListUrlParsingError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;
    }

    #[tokio::test]
    async fn public_errors_successfully_convert_to_responses() {
        let (status, body) = public_response(AuthorizationErrorResponse::InvalidRequest.into()).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request"))
        );

        let (status, body) = public_response(TokenErrorResponse::InvalidClient.into()).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid_client"))
        );

        let (status, body) = public_response(NotificationErrorResponse::InvalidNotificationId.into()).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_notification_id"))
        );

        let response = PublicError::from(AccessTokenValidationError::InvalidToken).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["WWW-Authenticate"], "Bearer error=\"invalid_token\"");
        assert_eq!(into_json_value(response).await, json!({ "error": "invalid_token" }));

        let (status, _) = public_response(internal_server_error()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn issuance_errors_successfully_convert_to_problem_details() {
        assert_eq!(
            into_json_value(
                CredentialError::InvalidIdentifierError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/issuance#invalid-identifier"),
                "title": "Invalid Identifier",
                "status": 400,
                "detail": "The `id` value could not be parsed to a valid URI"
            }),
        );

        assert_eq!(
            into_json_value(
                CredentialError::InvalidExpirationDateError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/issuance#invalid-expiration-date"),
                "title": "Invalid Expiration Date",
                "status": 400,
                "detail": "Invalid expiration data: The expiration date must not exceed `9999-12-31T23:59:59Z`. Please provide a valid date within the supported range."
            }),
        );

        assert_eq!(
            into_json_value(
                OfferError::MissingCredentialOfferError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/issuance#missing-credential-offer"),
                "title": "Missing Credential Offer",
                "status": 404,
                "detail": "Credential Offer does not exist"
            }),
        );

        assert_eq!(
            into_json_value(
                ServerConfigError::UpdateProvisionedCredentialConfigurationError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/issuance#update-provisioned-credential-configuration-error"),
                "title": "Update Provisioned Credential Configuration Error",
                "status": 400,
                "detail": "Cannot update provisioned credential configuration during runtime"
            }),
        );

        assert_eq!(
            into_json_value(
                ServerConfigError::RemoveProvisionedCredentialConfigurationError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/issuance#remove-provisioned-credential-configuration-error"),
                "title": "Remove Provisioned Credential Configuration Error",
                "status": 400,
                "detail": "Cannot remove provisioned credential configuration during runtime"
            }),
        );
    }
}
