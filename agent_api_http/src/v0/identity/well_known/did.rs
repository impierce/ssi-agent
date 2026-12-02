use crate::v0::identity::IdentityState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use http_api_problem::ApiError;
use hyper::StatusCode;
use identity_kit::did::DidDocument;
use std::sync::Arc;

use crate::v0::openapi::PROTOCOL_TAG;

/// Get the `did:web` DID document
///
/// Returns the enabled `did:web` DID document of this application, as resolved by
/// [did:web](https://w3c-ccg.github.io/did-method-web/) resolvers.
#[utoipa::path(
    get,
    path = "/.well-known/did.json",
    operation_id = "well_known_did_json",
    tags = ["DID", PROTOCOL_TAG],
    responses(
        (status = 200, description = "DID document", body = DidDocument),
        (status = 404, description = "No enabled `did:web` DID document exists"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn did(State(state): State<Arc<IdentityState>>) -> Result<Response, ApiError> {
    state
        .identity
        .did_web_document()
        .await
        .map(|document| (StatusCode::OK, Json(document)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}
