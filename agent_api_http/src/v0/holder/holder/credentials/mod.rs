use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::v0::holder::{access, into_api_error};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_holder::{signed::SignedCredential, state::HolderState, views::Credential};
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// List all credentials
///
/// Retrieves all credentials held by your organisation.
#[utoipa::path(
    get,
    path = "/holder/credentials",
    operation_id = "get_all_holder_credentials",
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "All credentials retrieved successfully", body = [Credential]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credentials(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_credentials = state
        .holder
        .holder_credentials(&access(&state, actor))
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::OK, Json(all_credentials)).into_response())
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HolderCredentialsEndpointRequest {
    /// The credential to add to the holder: a credential JWT, or a VCDM 2.0 credential secured with SD-JWT
    /// (`vc+sd-jwt`) with the disclosures to keep.
    pub credential: SignedCredential,
}

/// Store a credential in the organisation's wallet
///
/// Imports a credential into the organisation's holder wallet: a credential JWT, or a VCDM 2.0 credential secured
/// with SD-JWT (`vc+sd-jwt`). The issuer signature and validity period of a `vc+sd-jwt` credential are verified
/// first; a credential JWT is stored without them being verified. The status of either is checked.
#[utoipa::path(
    post,
    path = "/holder/credentials",
    operation_id = "create_holder_credential",
    tags = ["Identity", "Holder"],
    request_body = HolderCredentialsEndpointRequest,
    responses(
        (status = 201, description = "Credential stored successfully", body = Credential),
        (status = 400, description = "Malformed JSON request body"),
        (status = 422, description = "Request body does not match the expected schema, the credential could not be decoded, the issuer signature or validity period of a `vc+sd-jwt` credential does not hold, or the credential's status is not valid"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or, with the holder on EventSourcingDB, the credential is too large to be kept"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn post_credentials(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    JsonBody(HolderCredentialsEndpointRequest { credential }): JsonBody<HolderCredentialsEndpointRequest>,
) -> Result<Response, ApiError> {
    let holder_credential = state
        .holder
        .add_credential(&access(&state, actor), credential)
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::CREATED, Json(holder_credential)).into_response())
}

/// Get credential by ID
///
/// Retrieves a credential held by your organisation by its ID.
#[utoipa::path(
    get,
    path = "/holder/credentials/{credential_id}",
    operation_id = "get_holder_credential_by_id",
    params(("credential_id" = String, Path, description = "Holder credential ID")),
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "Credential retrieved successfully", body = Credential),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Credential not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credential(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(holder_credential_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .holder
        .holder_credential(&access(&state, actor), &holder_credential_id)
        .await
        .map_err(into_api_error)?
        .map(|holder_credential_view| (StatusCode::OK, Json(holder_credential_view)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}
