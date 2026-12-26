use crate::{
    error::{type_url, IntoApiErrorExt},
    DOCUMENTATION_URL,
};
use axum::Json;
use bc_issuance::access_token::AccessTokenValidationError;
use bc_issuance::error::{
    CredentialError, OfferError, PublicOfferError, ReissuanceError, ServerConfigError, StatusListError,
};
use bc_issuance::facade::StatusListTokenError;
use bc_issuance::flows::{CredentialEndpointError, InvalidRequest, IssueError, NotificationEndpointError};
use bc_issuance::templates::{ReissuancePolicyError, TemplateIssuanceError};
use eventsourcingdb::StoreFailure;
use http_api_problem::ApiError;
use hyper::StatusCode;
use oid4vci::errors::{
    AuthorizationErrorResponse, CredentialErrorResponse, ErrorStatusCode, NotificationErrorResponse, OID4VCError,
    TokenErrorResponse,
};

fn unexpected(error: impl std::error::Error + Send + Sync + 'static) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Unexpected Error")
        .type_url(format!(
            "{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"
        ))
        .source(error)
        .finish()
}

/// An event the request asks for would exceed the size limit of an event: `413` with the problem type of `what`.
fn too_large(anchor: &str, title: &str, error: impl std::error::Error) -> ApiError {
    ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
        .title(title)
        .type_url(type_url(&format!("issuance#{anchor}")))
        .message(error.to_string())
        .finish()
}

impl IntoApiErrorExt for CredentialError {
    fn into_api_error(self) -> ApiError {
        use CredentialError::*;

        let message = self.message_with_detail();
        match self {
            // UniCore API Problem Details
            UnsupportedCredentialFormat(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unsupported Credential Format")
                .type_url(type_url("issuance#unsupported-credential-format"))
                .message(message)
                .finish(),
            InvalidCredentialPayloadError(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Credential Payload")
                .type_url(type_url("issuance#invalid-credential-payload"))
                .message(message)
                .finish(),
            NoStatusListEntry => ApiError::builder(StatusCode::CONFLICT)
                .title("No Status List Entry")
                .type_url(type_url("issuance#no-status-list-entry"))
                .message(message)
                .finish(),
            BuildCredentialError(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(format!(
                    "{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"
                ))
                .message(message)
                .finish(),
            NoSigningKeyForAlgorithm { .. } => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("No Signing Key For Algorithm")
                .type_url(type_url("issuance#no-signing-key-for-algorithm"))
                .message(message)
                .finish(),
            UnsupportedSigningAlgorithmForFormat { .. } => ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Unsupported Signing Algorithm For Format")
                .type_url(type_url("issuance#unsupported-signing-algorithm-for-format"))
                .message(message)
                .finish(),
            SigningError(_) => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Signing Key Failed")
                .type_url(type_url("identity#signing-key-failed"))
                .message(message)
                .finish(),
            NotFound => ApiError::new(StatusCode::NOT_FOUND),
            TooLarge => too_large("credential-too-large", "Credential Too Large", self),

            // Public API Errors

            // `/openid4vci/credential` endpoint
            InvalidCredentialDataError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            UnsupportedPreferredSigningAlgorithm(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoApiErrorExt for OfferError {
    fn into_api_error(self) -> ApiError {
        use OfferError::*;

        let message = self.message_with_detail();
        match self {
            // UniCore API Problem Details
            MissingCredentialOfferError => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Missing Credential Offer")
                .type_url(type_url("issuance#missing-credential-offer"))
                .message(message)
                .finish(),
            SendCredentialOfferError(_) | CredentialOfferNotAcceptedError(_) => {
                ApiError::builder(StatusCode::BAD_GATEWAY)
                    .title("Send Credential Offer Error")
                    .type_url(type_url("issuance#send-credential-offer-error"))
                    .message(message)
                    .finish()
            }
            InvalidCredentialOfferUriError(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(type_url("unexpected#unexpected-error"))
                .message(message)
                .finish(),
            TooLarge => too_large("offer-too-large", "Offer Too Large", self),

            // Public API Errors

            // `/openid4vci/credential` endpoint
            MissingCredentialError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            MissingProofError => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            InvalidProofError(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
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
            // No route changes the server config: the start and the reaction to template events log their failures.
            AlreadyInitialized | TooLarge => unexpected(self),
        }
    }
}

// TODO: Clearly indicate which errors can occur in the API endpoints (ApiError) and which in the Public endpoints (PublicError).
// Add problem details in the docs for the ApiErrors and ref them via type_url.
impl IntoApiErrorExt for StatusListError {
    fn into_api_error(self) -> ApiError {
        use StatusListError::*;
        match self {
            AlreadyCreated
            | AggregateNotFound
            | FailedToSetIndex(_, _)
            | IndexAlreadyUsed(_)
            | IndexOutOfRange(_)
            | IndexNotInUse(_)
            | NoRoom
            | TooLarge => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoApiErrorExt for ReissuanceError {
    fn into_api_error(self) -> ApiError {
        match self {
            Self::AlreadyExists => ApiError::builder(StatusCode::CONFLICT)
                .title("Reissuance Already Exists")
                .type_url(type_url("issuance#reissuance-already-exists"))
                .message("The reissuance relation already exists.")
                .finish(),
            Self::TooLarge => too_large("reissuance-too-large", "Reissuance Too Large", self),
        }
    }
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
            TooLarge => too_large("public-offer-too-large", "Public Offer Too Large", self),
        }
    }
}

impl IntoApiErrorExt for InvalidRequest {
    fn into_api_error(self) -> ApiError {
        use InvalidRequest::*;

        let problem = |status: StatusCode, title: &str, anchor: &str, message: String| {
            ApiError::builder(status)
                .title(title)
                .type_url(type_url(&format!("issuance#{anchor}")))
                .message(message)
                .finish()
        };
        let message = self.to_string();
        match self {
            CredentialNotObject | CredentialNotString | ClaimsNotObject => problem(
                StatusCode::BAD_REQUEST,
                "Invalid Credential Type",
                "invalid-credential-type",
                message,
            ),
            SignedCredentialFormatUndetected(_) => problem(
                StatusCode::BAD_REQUEST,
                "Invalid Signed Credential Format",
                "invalid-signed-credential-format",
                message,
            ),
            SignedCredentialFormatMismatch { .. } => problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Signed Credential Format Mismatch",
                "signed-credential-format-mismatch",
                message,
            ),
            UnsupportedConfigurationFormat => problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unsupported Credential Configuration Format",
                "unsupported-credential-configuration-format",
                message,
            ),
            EmptyBatch => problem(StatusCode::BAD_REQUEST, "Empty Batch", "empty-batch", message),
            BatchTooLarge(_) => problem(StatusCode::BAD_REQUEST, "Batch Too Large", "batch-too-large", message),
            MissingTemplateIds => problem(
                StatusCode::BAD_REQUEST,
                "Missing Template IDs",
                "missing-template-ids",
                message,
            ),
            OfferTemplateNotFound(_) => problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Template Not Found",
                "template-not-found",
                message,
            ),
            OfferTemplateNotPublished(_) => problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Template Not Published",
                "template-not-published",
                message,
            ),
            UnsupportedCredentialStatus => problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Unsupported Credential Status",
                "unsupported-credential-status",
                message,
            ),
            ReissuancePayloadNotObject => problem(
                StatusCode::BAD_REQUEST,
                "Invalid Credential Type",
                "invalid-credential-type",
                "Credential payload must be a JSON object.".to_string(),
            ),
            ReissuanceFormatNotSupported(_) => problem(
                StatusCode::BAD_REQUEST,
                "Unsupported Credential Format",
                "unsupported-credential-format",
                message,
            ),
            OriginalCredentialNotIssued => problem(
                StatusCode::BAD_REQUEST,
                "Original Credential Not Issued",
                "original-credential-not-issued",
                "Only issued credentials can be reissued.".to_string(),
            ),
            CredentialConfigurationMismatch => problem(
                StatusCode::BAD_REQUEST,
                "Credential Configuration Mismatch",
                "credential-configuration-mismatch",
                "The requested configuration must match the original credential type.".to_string(),
            ),
            PublicOfferTemplateNotFound => ApiError::new(StatusCode::NOT_FOUND),
            PublicOfferTemplateNotEligible => problem(
                StatusCode::BAD_REQUEST,
                "Template Not Eligible for Public Offer",
                "template-not-eligible-for-public-offer",
                "Public offers require templates that only contain constant values.".to_string(),
            ),
        }
    }
}

impl IntoApiErrorExt for ReissuancePolicyError {
    fn into_api_error(self) -> ApiError {
        ApiError::builder(StatusCode::FORBIDDEN)
            .title("Reissuance Not Allowed")
            .type_url(type_url("issuance#reissuance-not-allowed"))
            .message(self.to_string())
            .finish()
    }
}

/// The problem of a use case of the management routes. A credential, offer or original credential that does not exist
/// is `404` without problem type; the routes that answered otherwise before map [`IssueError::NotFound`] and
/// [`IssueError::NoCredentialConfiguration`] themselves.
impl IntoApiErrorExt for IssueError {
    fn into_api_error(self) -> ApiError {
        match self {
            IssueError::Unauthorized(error) => error.into_api_error(),
            IssueError::InvalidRequest(error) => error.into_api_error(),
            IssueError::Template(error) => error.into_api_error(),
            IssueError::NoCredentialConfiguration(configuration_id) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("No Credential Configuration Found")
                .type_url(type_url("issuance#no-credential-configuration-found"))
                .message(format!(
                    "No Credential Configuration found with id: `{configuration_id}`"
                ))
                .finish(),
            IssueError::NotFound => ApiError::new(StatusCode::NOT_FOUND),
            IssueError::Policy(error) => error.into_api_error(),
            IssueError::Credential(error) => error.into_api_error(),
            IssueError::Offer(error) => error.into_api_error(),
            IssueError::StatusList(error) => error.into_api_error(),
            IssueError::PublicOffer(error) => error.into_api_error(),
            IssueError::Reissuance(error) => error.into_api_error(),
            IssueError::IndexAllocationRefused(_) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
            IssueError::Store(failure) => failure.into_api_error(),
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
    /// A write lost a race with another one: `503` `persistence#aggregate-conflict`, as the other routes answer it.
    AggregateConflict,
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
            PublicError::AggregateConflict => crate::error::aggregate_conflict().into_axum_response(),
            PublicError::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            PublicError::NotFoundError => StatusCode::NOT_FOUND.into_response(),
            PublicError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response(),
        }
    }
}

pub trait IntoPublicError: std::error::Error {
    fn into_public_error(self) -> PublicError;
}

impl IntoPublicError for OfferError {
    fn into_public_error(self) -> PublicError {
        use OfferError::*;
        match self {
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
            SendCredentialOfferError(_)
            | CredentialOfferNotAcceptedError(_)
            | InvalidCredentialOfferUriError(_)
            | TooLarge => PublicError::InternalServerError,
        }
    }
}

/// A failure of the store at a protocol route: a conflict is `503` `persistence#aggregate-conflict`, as the other
/// routes answer it; any other failure `500` without body, as before.
fn store_failure(failure: &StoreFailure) -> PublicError {
    match failure {
        StoreFailure::Conflict => PublicError::AggregateConflict,
        _ => PublicError::InternalServerError,
    }
}

impl From<CredentialEndpointError> for PublicError {
    fn from(error: CredentialEndpointError) -> Self {
        match error {
            CredentialEndpointError::AccessToken(error) => PublicError::AccessTokenError(error),
            CredentialEndpointError::InvalidNonce => CredentialErrorResponse::InvalidNonce.into(),
            CredentialEndpointError::Offer(error) => error.into_public_error(),
            CredentialEndpointError::Store(failure) => store_failure(&failure),
            CredentialEndpointError::NoServerMetadata
            | CredentialEndpointError::NoCredentials
            | CredentialEndpointError::Unauthorized(_)
            | CredentialEndpointError::Credential(_)
            | CredentialEndpointError::StatusList(_) => PublicError::InternalServerError,
        }
    }
}

impl From<NotificationEndpointError> for PublicError {
    fn from(error: NotificationEndpointError) -> Self {
        match error {
            NotificationEndpointError::AccessToken(error) => PublicError::AccessTokenError(error),
            NotificationEndpointError::InvalidNotificationRequest
            | NotificationEndpointError::Credential(CredentialError::TooLarge) => {
                NotificationErrorResponse::InvalidNotificationRequest.into()
            }
            NotificationEndpointError::InvalidNotificationId
            | NotificationEndpointError::Credential(CredentialError::NotFound) => {
                NotificationErrorResponse::InvalidNotificationId.into()
            }
            NotificationEndpointError::Store(failure) => store_failure(&failure),
            NotificationEndpointError::Unauthorized(_) | NotificationEndpointError::Credential(_) => {
                PublicError::InternalServerError
            }
        }
    }
}

impl From<StatusListTokenError> for PublicError {
    fn from(error: StatusListTokenError) -> Self {
        match error {
            StatusListTokenError::Store(failure) => store_failure(&failure),
            StatusListTokenError::JwtEncodeError | StatusListTokenError::StatusListUrlParsingError => {
                PublicError::InternalServerError
            }
        }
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
    use axum::response::IntoResponse as _;
    use eventsourcingdb::WriteRefusal;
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

    /// [`assert_public_errors`] for public errors as they are, each with a description.
    async fn assert_public_responses(cases: Vec<(PublicError, &'static str, StatusCode, Option<&str>)>) {
        for (error, description, status, error_code) in cases {
            let (actual_status, body) = public_response(error).await;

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
                CredentialError::InvalidCredentialPayloadError("{".to_string()),
                StatusCode::BAD_REQUEST,
                Some("issuance#invalid-credential-payload"),
            ),
            (
                CredentialError::NoStatusListEntry,
                StatusCode::CONFLICT,
                Some("issuance#no-status-list-entry"),
            ),
            (
                CredentialError::BuildCredentialError("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
            (
                CredentialError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("issuance#credential-too-large"),
            ),
            (
                CredentialError::InvalidCredentialDataError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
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
            (CredentialError::NotFound, StatusCode::NOT_FOUND, None),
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
                OfferError::SendCredentialOfferError("error".to_string()),
                StatusCode::BAD_GATEWAY,
                Some("issuance#send-credential-offer-error"),
            ),
            (
                OfferError::CredentialOfferNotAcceptedError(404),
                StatusCode::BAD_GATEWAY,
                Some("issuance#send-credential-offer-error"),
            ),
            (
                OfferError::InvalidCredentialOfferUriError(url::ParseError::EmptyHost),
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
            (
                OfferError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("issuance#offer-too-large"),
            ),
        ]);

        // These only occur on the OpenID4VCI endpoints, which map them to `PublicError`s instead.
        assert_problems(
            [
                OfferError::MissingCredentialError,
                OfferError::MissingProofError,
                OfferError::InvalidProofError("error".to_string()),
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
        assert_problems([
            (
                ServerConfigError::UnsupportedCredentialFormatIdentifierError("ldp_vc".to_string()),
                StatusCode::BAD_REQUEST,
                Some("issuance#unsupported-credential-format-identifier-error"),
            ),
            (
                ServerConfigError::AlreadyInitialized,
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
            (
                ServerConfigError::TooLarge,
                StatusCode::INTERNAL_SERVER_ERROR,
                UNEXPECTED,
            ),
        ]);

        assert_problems(
            [
                StatusListError::AlreadyCreated,
                StatusListError::AggregateNotFound,
                StatusListError::IndexAlreadyUsed(0),
                StatusListError::IndexOutOfRange(0),
                StatusListError::FailedToSetIndex(0, "error".to_string()),
                StatusListError::IndexNotInUse(0),
                StatusListError::NoRoom,
                StatusListError::TooLarge,
            ]
            .map(|error| (error, StatusCode::INTERNAL_SERVER_ERROR, None)),
        );

        assert_problems([
            (PublicOfferError::AlreadyExists, StatusCode::CONFLICT, None),
            (PublicOfferError::NotFound, StatusCode::NOT_FOUND, None),
            (
                PublicOfferError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("issuance#public-offer-too-large"),
            ),
        ]);
    }

    #[test]
    fn issue_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                IssueError::InvalidRequest(InvalidRequest::PublicOfferTemplateNotFound),
                StatusCode::NOT_FOUND,
                None,
            ),
            (
                IssueError::InvalidRequest(InvalidRequest::PublicOfferTemplateNotEligible),
                StatusCode::BAD_REQUEST,
                Some("issuance#template-not-eligible-for-public-offer"),
            ),
            (
                IssueError::InvalidRequest(InvalidRequest::UnsupportedCredentialStatus),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("issuance#unsupported-credential-status"),
            ),
            (
                IssueError::NoCredentialConfiguration("id".to_string()),
                StatusCode::NOT_FOUND,
                Some("issuance#no-credential-configuration-found"),
            ),
            (IssueError::NotFound, StatusCode::NOT_FOUND, None),
            (
                IssueError::Reissuance(ReissuanceError::AlreadyExists),
                StatusCode::CONFLICT,
                Some("issuance#reissuance-already-exists"),
            ),
            (
                IssueError::IndexAllocationRefused(shared_kernel::authorization::AuthorizationError::Forbidden),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                IssueError::Unauthorized(shared_kernel::authorization::AuthorizationError::Forbidden),
                StatusCode::FORBIDDEN,
                Some("authorization#forbidden"),
            ),
            (
                IssueError::Store(StoreFailure::Conflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
        ]);
    }

    #[tokio::test]
    async fn offer_errors_successfully_convert_to_public_errors() {
        assert_public_errors(vec![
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
                OfferError::InvalidCredentialOfferUriError(url::ParseError::EmptyHost),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (OfferError::TooLarge, StatusCode::INTERNAL_SERVER_ERROR, None),
        ])
        .await;
    }

    #[tokio::test]
    async fn endpoint_errors_successfully_convert_to_public_errors() {
        assert_public_responses(vec![
            (
                CredentialEndpointError::InvalidNonce.into(),
                "invalid nonce",
                StatusCode::BAD_REQUEST,
                Some("invalid_nonce"),
            ),
            (
                CredentialEndpointError::NoCredentials.into(),
                "no credentials",
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                CredentialEndpointError::Credential(CredentialError::TooLarge).into(),
                "a credential too large",
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                CredentialEndpointError::Credential(CredentialError::SigningError("error".to_string())).into(),
                "a key that cannot sign",
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                CredentialEndpointError::Credential(CredentialError::NoSigningKeyForAlgorithm {
                    algorithm: identity_kit::jose::JwsAlgorithm::MlDsa65,
                    did_method: agent_shared::config::SupportedDidMethod::Web,
                })
                .into(),
                "no key for the algorithm",
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                NotificationEndpointError::InvalidNotificationId.into(),
                "unknown notification ID",
                StatusCode::BAD_REQUEST,
                Some("invalid_notification_id"),
            ),
            (
                NotificationEndpointError::Credential(CredentialError::TooLarge).into(),
                "a notification too large",
                StatusCode::BAD_REQUEST,
                Some("invalid_notification_request"),
            ),
            (
                StatusListTokenError::JwtEncodeError.into(),
                "a token not signed",
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;

        let (status, _) = public_response(CredentialEndpointError::Store(StoreFailure::Conflict).into()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        // A database that accepts no further events is answered as any other failure of the store: `500` without body.
        for cause in [WriteRefusal::CapacityExceeded, WriteRefusal::LicenseInvalid] {
            let refused = StoreFailure::WritesRefused {
                cause,
                source: "refused".into(),
            };
            let (status, body) = public_response(CredentialEndpointError::Store(refused).into()).await;
            assert_eq!((status, body), (StatusCode::INTERNAL_SERVER_ERROR, Value::Null));
        }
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

        // The detail a refusal carries is answered as before.
        assert_eq!(
            into_json_value(
                CredentialError::InvalidCredentialPayloadError("`name` is missing".to_string())
                    .into_api_error()
                    .into_axum_response()
            )
            .await["detail"],
            json!("The credential data payload is invalid: `name` is missing"),
        );
    }
}
