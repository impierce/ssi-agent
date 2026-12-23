use crate::error::{type_url, IntoApiErrorExt};
use crate::DOCUMENTATION_URL;
use bc_verification::error::AuthorizationRequestError;
use bc_verification::facade::VerificationError;
use http_api_problem::ApiError;
use hyper::StatusCode;

fn unexpected(error: impl std::error::Error + Send + Sync + 'static) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Unexpected Error")
        .type_url(format!(
            "{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"
        ))
        .source(error)
        .finish()
}

impl IntoApiErrorExt for AuthorizationRequestError {
    fn into_api_error(self) -> ApiError {
        use AuthorizationRequestError::*;

        match self {
            // UniCore API Problem Details
            MissingAuthorizationRequest | AuthorizationRequestSigningError(_) => unexpected(self),
            TooLarge => ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
                .title("Authorization Request Too Large")
                .type_url(type_url("verification#authorization-request-too-large"))
                .message(self.to_string())
                .finish(),

            // Public API Errors

            // `/redirect` endpoint
            InvalidSIOPv2AuthorizationResponse(_) => ApiError::new(StatusCode::BAD_REQUEST),
            InvalidOID4VPAuthorizationResponse(_) => ApiError::new(StatusCode::BAD_REQUEST),
        }
    }
}

impl IntoApiErrorExt for VerificationError {
    fn into_api_error(self) -> ApiError {
        match self {
            VerificationError::Authorization(error) => error.into_api_error(),
            VerificationError::Refused(refusal) => refusal.into_api_error(),
            VerificationError::AuthorizationRequestBuilderError(_) => unexpected(self),
            VerificationError::MissingState => ApiError::new(StatusCode::BAD_REQUEST),
            VerificationError::Store(failure) => failure.into_api_error(),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::error::tests::{assert_problems, into_json_value};
    use eventsourcingdb::StoreFailure;
    use serde_json::json;
    use shared_kernel::authorization::AuthorizationError;

    #[tokio::test]
    async fn verification_errors_successfully_convert_to_problem_details() {
        assert_eq!(
            into_json_value(
                AuthorizationRequestError::MissingAuthorizationRequest
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"),
                "title": "Unexpected Error",
                "status": 500,
                "detail": "Missing Authorization Request error"
            }),
        );
        assert_eq!(
            into_json_value(
                AuthorizationRequestError::TooLarge
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/verification#authorization-request-too-large"),
                "title": "Authorization Request Too Large",
                "status": 413,
                "detail": "The authorization request is too large to be kept"
            }),
        );
    }

    #[test]
    fn every_authorization_request_error_maps_to_a_problem_type() {
        use AuthorizationRequestError::*;

        let unexpected = Some("unexpected#unexpected-error");
        assert_problems([
            (
                MissingAuthorizationRequest,
                StatusCode::INTERNAL_SERVER_ERROR,
                unexpected,
            ),
            (
                AuthorizationRequestSigningError("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                unexpected,
            ),
            (
                InvalidSIOPv2AuthorizationResponse("error".to_string()),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                InvalidOID4VPAuthorizationResponse("error".to_string()),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("verification#authorization-request-too-large"),
            ),
        ]);
    }

    #[test]
    fn every_verification_error_maps_to_a_problem_type() {
        assert_problems([
            (
                VerificationError::Authorization(AuthorizationError::Forbidden),
                StatusCode::FORBIDDEN,
                Some("authorization#forbidden"),
            ),
            (
                VerificationError::Refused(AuthorizationRequestError::TooLarge),
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("verification#authorization-request-too-large"),
            ),
            (
                VerificationError::AuthorizationRequestBuilderError("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
            (VerificationError::MissingState, StatusCode::BAD_REQUEST, None),
            (
                VerificationError::Store(StoreFailure::Conflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                VerificationError::Store(StoreFailure::OutcomeUnknown("failed".to_string())),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#outcome-unknown"),
            ),
        ]);
    }
}
