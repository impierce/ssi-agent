use crate::v0::issuance::state::IssuanceState;
use crate::v0::openapi::PROTOCOL_TAG;
use axum::{
    extract::State,
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};

use axum::Json;
use bc_issuance::access::Access;
use http_api_problem::ApiError;
use oid4vci::nonce_response::NonceResponse;
use std::sync::Arc;

/// Get a fresh nonce
///
/// Returns a fresh `c_nonce` to be used in key proofs, as defined by
/// [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-nonce-endpoint).
#[utoipa::path(
    post,
    path = "/openid4vci/nonce",
    operation_id = "openid4vci_nonce",
    tags = ["OpenID4VCI", PROTOCOL_TAG],
    responses(
        (
            status = 200,
            description = "Fresh nonce",
            body = NonceResponse,
            headers(("Cache-Control" = String, description = "Always `no-store`")),
        ),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn nonce(State(state): State<Arc<IssuanceState>>) -> Result<Response, ApiError> {
    let fresh_c_nonce = state
        .issuance
        .generate_nonce(&Access::public())
        .await
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR))?;

    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());

    Ok((StatusCode::OK, headers, Json(NonceResponse { c_nonce: fresh_c_nonce })).into_response())
}

#[cfg(test)]
pub mod tests {
    use crate::v0::issuance::test_utils::{initialize, issuance_state};
    use crate::v0::issuance::{
        credentials::tests::{create_test_template, setup_library_state},
        router,
    };

    use super::*;

    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_nonce_endpoint() {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template(&library_state).await;

        let issuance_app = router(issuance_state.clone());

        let request = Request::builder()
            .uri("/openid4vci/nonce")
            .method("POST")
            .body(Body::empty())
            .unwrap();

        let response = issuance_app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
}
