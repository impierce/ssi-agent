use axum::{
    extract::{Json, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use http_api_problem::ApiError;
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use std::sync::Arc;

use crate::error::IntoApiErrorExt;
use crate::v0::issuance::state::IssuanceState;
use crate::v0::openapi::PROTOCOL_TAG;

/// Get the Credential Issuer Metadata
///
/// Returns the metadata of the credential issuer as defined by
/// [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-issuer-metadata).
#[utoipa::path(
    get,
    path = "/.well-known/openid-credential-issuer",
    operation_id = "well_known_openid_credential_issuer",
    tags = ["OpenID4VCI", PROTOCOL_TAG],
    responses(
        (status = 200, description = "Credential issuer metadata", body = CredentialIssuerMetadata),
        (status = 404, description = "The credential issuer metadata is not configured"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn openid_credential_issuer(State(state): State<Arc<IssuanceState>>) -> Result<Response, ApiError> {
    match state
        .issuance
        .credential_issuer_metadata()
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
    {
        Some(credential_issuer_metadata) => Ok((StatusCode::OK, Json(credential_issuer_metadata)).into_response()),
        None => Err(ApiError::new(StatusCode::NOT_FOUND)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v0::issuance::test_utils::{initialize, issuance_state};
    use crate::{
        tests::CREDENTIAL_ISSUER_METADATA,
        v0::issuance::{
            self,
            credentials::tests::{create_test_template, setup_library_state},
        },
    };

    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
    use tower::Service as _;

    pub async fn openid_credential_issuer(app: &mut Router) -> CredentialIssuerMetadata {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/.well-known/openid-credential-issuer")
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn test_openid_credential_issuer_endpoint() {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template(&library_state).await;

        let mut app = issuance::router(issuance_state.clone());

        let credential_issuer_metadata = openid_credential_issuer(&mut app).await;

        assert_eq!(
            credential_issuer_metadata.credential_issuer,
            CREDENTIAL_ISSUER_METADATA.credential_issuer
        );
        assert_eq!(
            credential_issuer_metadata.credential_endpoint,
            CREDENTIAL_ISSUER_METADATA.credential_endpoint
        );
        assert!(credential_issuer_metadata
            .credential_configurations_supported
            .contains_key(&template_id));
    }
}
