use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::handlers::caller;
use crate::utils::serde_explicit_null;
use crate::v0::identity::IdentityState;
use agent_shared::config::Logo;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_identity::facade::ProfileChanges;
use bc_identity::profile::Source;
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::sync::Arc;

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PatchProfileEndpointRequest {
    #[serde(default, with = "serde_explicit_null")]
    pub display_name: Option<Option<String>>,
    #[serde(default, with = "serde_explicit_null")]
    pub description: Option<Option<String>>,
    #[serde(default, with = "serde_explicit_null")]
    pub logo: Option<Option<Logo>>,
    #[serde(default, with = "serde_explicit_null")]
    pub country: Option<Option<String>>,
}

/// Update organisation profile
///
/// Updates your organisation's profile with the given information.
#[utoipa::path(
    patch,
    path = "/profile",
    request_body = PatchProfileEndpointRequest,
    operation_id = "update_profile",
    tags = ["Identity", "Profile"],
    responses(
        (status = 200, description = "Profile updated successfully"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "The profile does not exist yet; UniCore creates it when it starts"),
        (status = 409, description = "The profile was provisioned through configuration and cannot be modified at runtime"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the profile is too large to be kept, such as with a logo embedded as a `data:` URI: an event of it would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn patch_profile(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(PatchProfileEndpointRequest {
        display_name,
        description,
        logo,
        country,
    }): JsonBody<PatchProfileEndpointRequest>,
) -> Result<Response, ApiError> {
    state
        .identity
        .update_profile(
            &state.access(caller(actor)),
            ProfileChanges {
                display_name,
                description,
                logo,
                country,
            },
        )
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok(StatusCode::OK.into_response())
}

#[skip_serializing_none]
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Profile)]
struct GetProfileEndpointResponse {
    display_name: Option<String>,
    description: Option<String>,
    logo: Option<Logo>,
    country: Option<String>,
    source: Source,
}

/// Get organisation profile
///
/// Retrieves the profile information of your organisation.
#[utoipa::path(
    get,
    path = "/profile",
    operation_id = "get_profile",
    tags = ["Identity", "Profile"],
    responses(
        (status = 200, description = "Profile retrieved successfully", body = GetProfileEndpointResponse),
        (status = 404, description = "Profile not found")
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_profile(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    state
        .identity
        .profile(&state.access(caller(actor)))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|profile| {
            (
                StatusCode::OK,
                Json(GetProfileEndpointResponse {
                    display_name: profile.display_name,
                    description: profile.description,
                    logo: profile.logo,
                    country: profile.country,
                    source: profile.source,
                }),
            )
                .into_response()
        })
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}
