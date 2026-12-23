use crate::v0::issuance::error::{IntoPublicError, PublicError};
use bc_authorization::failures::{
    ConsentError, ConsentQueryError, InteractiveAuthorizationError, OAuth2AuthorizationError, PushedAuthorizationError,
    TokenIssuanceError,
};
use oid4vci::errors::{AuthorizationErrorResponse, TokenErrorResponse};

impl IntoPublicError for TokenIssuanceError {
    fn into_public_error(self) -> PublicError {
        use TokenIssuanceError::*;
        match self {
            InvalidClientIdError => PublicError::from(TokenErrorResponse::InvalidClient),
            InvalidAuthorizationCodeError(_) => PublicError::from(TokenErrorResponse::InvalidGrant),
            MissingAuthorizationCodeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            MissingTxCodeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidTxCodeError => PublicError::from(TokenErrorResponse::InvalidGrant),
            InvalidPreAuthorizedCodeError => PublicError::from(TokenErrorResponse::InvalidGrant),
            InactivePublicOfferError => PublicError::from(TokenErrorResponse::InvalidGrant),
            UnrequestedTxCodeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            Internal(_) | Store(_) => PublicError::InternalServerError,
        }
    }
}

impl From<TokenIssuanceError> for PublicError {
    fn from(err: TokenIssuanceError) -> Self {
        err.into_public_error()
    }
}

impl IntoPublicError for PushedAuthorizationError {
    fn into_public_error(self) -> PublicError {
        use PushedAuthorizationError::*;
        match self {
            InvalidClientIdError => PublicError::from(TokenErrorResponse::InvalidClient),
            InvalidRedirectUriError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidResponseTypeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            MissingCodeChallengeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidCodeChallengeMethodError => PublicError::from(TokenErrorResponse::InvalidRequest),
            // A request too large to be kept is refused as a malformed one.
            TooLarge => PublicError::from(TokenErrorResponse::InvalidRequest),
            Internal(_) | Store(_) => PublicError::InternalServerError,
        }
    }
}

impl From<PushedAuthorizationError> for PublicError {
    fn from(err: PushedAuthorizationError) -> Self {
        err.into_public_error()
    }
}

impl IntoPublicError for InteractiveAuthorizationError {
    fn into_public_error(self) -> PublicError {
        use InteractiveAuthorizationError::*;
        match self {
            InvalidClientIdError => PublicError::from(TokenErrorResponse::InvalidClient),
            InvalidRedirectUriError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidResponseTypeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            MissingCodeChallengeError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidCodeChallengeMethodError => PublicError::from(TokenErrorResponse::InvalidRequest),
            RequestNotFound => PublicError::from(TokenErrorResponse::InvalidRequest),
            ExpiredAuthorizationRequestError => PublicError::from(TokenErrorResponse::InvalidRequest),
            MissingOpenId4VPResponseError => PublicError::from(TokenErrorResponse::InvalidRequest),
            InvalidOpenId4VPResponseError(_) => PublicError::from(TokenErrorResponse::InvalidRequest),
            UnsupportedInteractionTypesError(_) => PublicError::from(TokenErrorResponse::InvalidRequest),
            // A request too large to be kept is refused as a malformed one.
            TooLarge => PublicError::from(TokenErrorResponse::InvalidRequest),
            Conflict => PublicError::AggregateConflict,
            MissingRedirectUriError => PublicError::InternalServerError,
            Internal(_) | Store(_) => PublicError::InternalServerError,
        }
    }
}

impl From<InteractiveAuthorizationError> for PublicError {
    fn from(err: InteractiveAuthorizationError) -> Self {
        err.into_public_error()
    }
}

impl IntoPublicError for OAuth2AuthorizationError {
    fn into_public_error(self) -> PublicError {
        use OAuth2AuthorizationError::*;
        match self {
            RequestNotFound => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            ExpiredAuthorizationRequestError => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            InvalidClientIdError => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            MissingRedirectUriError => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            UnauthorizedClient => PublicError::from(AuthorizationErrorResponse::UnauthorizedClient),
            Internal(_) | Store(_) => PublicError::InternalServerError,
        }
    }
}

impl From<OAuth2AuthorizationError> for PublicError {
    fn from(err: OAuth2AuthorizationError) -> Self {
        err.into_public_error()
    }
}

impl IntoPublicError for ConsentQueryError {
    fn into_public_error(self) -> PublicError {
        use ConsentQueryError::*;
        match self {
            RequestNotFound => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            // Pushed authorization requests of unregistered clients are accepted, see `PushedAuthorizationService`.
            ClientNotFound => PublicError::from(AuthorizationErrorResponse::UnauthorizedClient),
            Internal(_) => PublicError::InternalServerError,
        }
    }
}

impl From<ConsentQueryError> for PublicError {
    fn from(err: ConsentQueryError) -> Self {
        err.into_public_error()
    }
}

impl IntoPublicError for ConsentError {
    fn into_public_error(self) -> PublicError {
        use ConsentError::*;
        match self {
            RequestNotFound => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            // Pushed authorization requests of unregistered clients are accepted, see `PushedAuthorizationService`.
            ClientNotFound => PublicError::from(AuthorizationErrorResponse::UnauthorizedClient),
            ClientMismatch | ConsentAlreadyDecided => PublicError::from(AuthorizationErrorResponse::InvalidRequest),
            Internal(_) | Store(_) => PublicError::InternalServerError,
        }
    }
}

impl From<ConsentError> for PublicError {
    fn from(err: ConsentError) -> Self {
        err.into_public_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v0::issuance::error::tests::assert_public_errors;
    use eventsourcingdb::{StoreFailure, WriteRefusal};
    use http::StatusCode;

    const INVALID_REQUEST: Option<&str> = Some("invalid_request");
    const INVALID_GRANT: Option<&str> = Some("invalid_grant");
    const INVALID_CLIENT: Option<&str> = Some("invalid_client");

    #[tokio::test]
    async fn token_issuance_errors_successfully_convert_to_public_errors() {
        use TokenIssuanceError::*;

        assert_public_errors(vec![
            (InvalidClientIdError, StatusCode::UNAUTHORIZED, INVALID_CLIENT),
            (
                InvalidAuthorizationCodeError("error".to_string()),
                StatusCode::BAD_REQUEST,
                INVALID_GRANT,
            ),
            (MissingAuthorizationCodeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (MissingTxCodeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (InvalidTxCodeError, StatusCode::BAD_REQUEST, INVALID_GRANT),
            (InvalidPreAuthorizedCodeError, StatusCode::BAD_REQUEST, INVALID_GRANT),
            (InactivePublicOfferError, StatusCode::BAD_REQUEST, INVALID_GRANT),
            (UnrequestedTxCodeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (Internal("error".to_string()), StatusCode::INTERNAL_SERVER_ERROR, None),
            (Store(StoreFailure::Conflict), StatusCode::INTERNAL_SERVER_ERROR, None),
            (
                Store(StoreFailure::WritesRefused {
                    cause: WriteRefusal::CapacityExceeded,
                    source: "refused".into(),
                }),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                Store(StoreFailure::WritesRefused {
                    cause: WriteRefusal::LicenseInvalid,
                    source: "refused".into(),
                }),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;
    }

    #[tokio::test]
    async fn pushed_authorization_errors_successfully_convert_to_public_errors() {
        use PushedAuthorizationError::*;

        assert_public_errors(vec![
            (InvalidClientIdError, StatusCode::UNAUTHORIZED, INVALID_CLIENT),
            (InvalidRedirectUriError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (InvalidResponseTypeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (MissingCodeChallengeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (
                InvalidCodeChallengeMethodError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (TooLarge, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (Internal("error".to_string()), StatusCode::INTERNAL_SERVER_ERROR, None),
            (Store(StoreFailure::Conflict), StatusCode::INTERNAL_SERVER_ERROR, None),
        ])
        .await;
    }

    #[tokio::test]
    async fn interactive_authorization_errors_successfully_convert_to_public_errors() {
        use InteractiveAuthorizationError::*;

        assert_public_errors(vec![
            (InvalidClientIdError, StatusCode::UNAUTHORIZED, INVALID_CLIENT),
            (InvalidRedirectUriError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (InvalidResponseTypeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (MissingCodeChallengeError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (
                InvalidCodeChallengeMethodError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (RequestNotFound, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (
                ExpiredAuthorizationRequestError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (MissingOpenId4VPResponseError, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (
                InvalidOpenId4VPResponseError("error".to_string()),
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                UnsupportedInteractionTypesError("error".to_string()),
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (TooLarge, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (Conflict, StatusCode::SERVICE_UNAVAILABLE, None),
            (MissingRedirectUriError, StatusCode::INTERNAL_SERVER_ERROR, None),
            (Internal("error".to_string()), StatusCode::INTERNAL_SERVER_ERROR, None),
            (Store(StoreFailure::Conflict), StatusCode::INTERNAL_SERVER_ERROR, None),
        ])
        .await;
    }

    /// A conflict at the creation of an interactive request is answered as the other routes answer a conflict.
    #[tokio::test]
    async fn a_conflicting_interactive_request_is_an_aggregate_conflict() {
        let response =
            axum::response::IntoResponse::into_response(InteractiveAuthorizationError::Conflict.into_public_error());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["type"],
            format!(
                "{}problem-details/persistence#aggregate-conflict",
                crate::DOCUMENTATION_URL
            )
        );
    }

    /// Authorization endpoint errors are returned as `400` instead of redirecting, since the redirect URI of an
    /// invalid authorization request cannot be trusted.
    #[tokio::test]
    async fn authorization_endpoint_errors_successfully_convert_to_public_errors() {
        assert_public_errors(vec![
            (
                OAuth2AuthorizationError::RequestNotFound,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                OAuth2AuthorizationError::ExpiredAuthorizationRequestError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                OAuth2AuthorizationError::InvalidClientIdError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                OAuth2AuthorizationError::MissingRedirectUriError,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                OAuth2AuthorizationError::UnauthorizedClient,
                StatusCode::BAD_REQUEST,
                Some("unauthorized_client"),
            ),
            (
                OAuth2AuthorizationError::Internal("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;

        assert_public_errors(vec![
            (
                ConsentQueryError::RequestNotFound,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                ConsentQueryError::ClientNotFound,
                StatusCode::BAD_REQUEST,
                Some("unauthorized_client"),
            ),
            (
                ConsentQueryError::Internal("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;

        assert_public_errors(vec![
            (ConsentError::RequestNotFound, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (ConsentError::ClientMismatch, StatusCode::BAD_REQUEST, INVALID_REQUEST),
            (
                ConsentError::ConsentAlreadyDecided,
                StatusCode::BAD_REQUEST,
                INVALID_REQUEST,
            ),
            (
                ConsentError::Store(StoreFailure::Unexpected("error".into())),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (
                ConsentError::ClientNotFound,
                StatusCode::BAD_REQUEST,
                Some("unauthorized_client"),
            ),
            (
                ConsentError::Internal("error".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
        ])
        .await;
    }
}
