use crate::error::{type_url, IntoApiErrorExt};
use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::handlers::caller;
use crate::v0::kms::state::KmsState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
pub use bc_key_management::responses::KeyProviderDto;
use bc_key_management::values::{KeyProviderSettings, KeyProviderType, ProviderKeys};
use http::StatusCode;
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddKeyProviderRequest {
    pub provider_type: KeyProviderType,
    /// A name for the provider, unique among the providers this instance lists. It can't be changed later.
    #[schema(min_length = 1)]
    pub name: String,
    /// Required for `stackit_kms` providers, which keep keys in a key ring of your STACKIT project.
    pub settings: Option<KeyProviderSettings>,
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct KeyProviderTypeRequest {
    pub provider_type: KeyProviderType,
}

/// The outcome of a connection test. It is not stored.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTestResult {
    pub reachable: bool,
    /// Why the provider could not be reached, as reported by the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Add a key provider
///
/// Connects this instance to a key provider. Only one provider of each type can be added. The in-memory provider
/// is only available in the development profile. A `stackit_kms` provider needs its settings. No provider takes a
/// secret.
#[utoipa::path(
    post,
    path = "/add-key-provider",
    operation_id = "add_key_provider",
    tags = ["Key Management"],
    request_body = AddKeyProviderRequest,
    responses(
        (status = 201, description = "Key provider added", body = KeyProviderDto),
        (status = 400, description = "Missing name or settings, settings for another provider type, or a provider type that is not available in this profile"),
        (status = 409, description = "A provider of this type, or with this name, already exists"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the provider is too large to be kept: an event of it would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = "Another request added or removed a key provider at the same time"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn add_key_provider(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AddKeyProviderRequest {
        provider_type,
        name,
        settings,
    }): JsonBody<AddKeyProviderRequest>,
) -> Result<Response, ApiError> {
    let added = state
        .key_management
        .add_key_provider(&state.access(caller(actor)), provider_type, &name, settings)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((
        StatusCode::CREATED,
        Json(KeyProviderDto {
            provider_type: added.provider_type,
            name: added.name,
            settings: added.settings,
        }),
    )
        .into_response())
}

/// List all key providers
///
/// Lists the key providers this instance is connected to, in the order they were added.
#[utoipa::path(
    get,
    path = "/get-all-key-providers",
    operation_id = "get_all_key_providers",
    tags = ["Key Management"],
    responses(
        (status = 200, description = "All key providers retrieved successfully", body = [KeyProviderDto]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_all_key_providers(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let providers: Vec<KeyProviderDto> = state
        .key_management
        .key_providers(&state.access(caller(actor)))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(KeyProviderDto::from)
        .collect();

    Ok((StatusCode::OK, Json(providers)).into_response())
}

/// Remove a key provider
///
/// Disconnects this instance from a key provider. A provider that still has keys isn't removed: delete its keys with
/// `delete-key` first.
#[utoipa::path(
    post,
    path = "/remove-key-provider",
    operation_id = "remove_key_provider",
    tags = ["Key Management"],
    request_body = KeyProviderTypeRequest,
    responses(
        (status = 204, description = "Key provider removed"),
        (status = 404, description = "No provider of this type has been added"),
        (status = 409, description = "The provider still has keys"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = "Another request added or removed a key provider at the same time"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn remove_key_provider(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(KeyProviderTypeRequest { provider_type }): JsonBody<KeyProviderTypeRequest>,
) -> Result<Response, ApiError> {
    state
        .key_management
        .remove_key_provider(&state.access(caller(actor)), provider_type)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Test a key provider connection
///
/// Checks whether an added key provider can be reached with the current credentials. The outcome is returned but
/// not stored, so an unreachable provider is a successful response with `reachable` set to `false`.
#[utoipa::path(
    post,
    path = "/test-key-provider-connection",
    operation_id = "test_key_provider_connection",
    tags = ["Key Management"],
    request_body = KeyProviderTypeRequest,
    responses(
        (status = 200, description = "The connection was tested", body = ConnectionTestResult),
        (status = 404, description = "No provider of this type has been added"),
        (status = 422, description = "Request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn test_key_provider_connection(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(KeyProviderTypeRequest { provider_type }): JsonBody<KeyProviderTypeRequest>,
) -> Result<Response, ApiError> {
    let result = match state
        .key_management
        .test_key_provider_connection(&state.access(caller(actor)), provider_type)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
    {
        Ok(()) => ConnectionTestResult {
            reachable: true,
            message: None,
        },
        Err(error) => ConnectionTestResult {
            reachable: false,
            message: Some(error.to_string()),
        },
    };

    Ok((StatusCode::OK, Json(result)).into_response())
}

/// List the keys in a key provider
///
/// Lists the keys that exist in an added key provider and that this instance's credentials can see, as reported
/// by the provider. Nothing is stored, and the keys are not used by UniCore yet.
#[utoipa::path(
    get,
    path = "/get-key-provider-keys/{provider_type}",
    operation_id = "get_key_provider_keys",
    tags = ["Key Management"],
    params(("provider_type" = KeyProviderType, Path, description = "The type of the added key provider")),
    responses(
        (status = 200, description = "The keys this instance may use, and how many more it may not", body = ProviderKeys),
        (status = 400, description = "Unknown key provider type"),
        (status = 404, description = "No provider of this type has been added"),
        (status = 502, description = "The provider could not be reached"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_key_provider_keys(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    PathParams(provider_type): PathParams<KeyProviderType>,
) -> Result<Response, ApiError> {
    let keys = state
        .key_management
        .key_provider_keys(&state.access(caller(actor)), provider_type)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map_err(|error| {
            ApiError::builder(StatusCode::BAD_GATEWAY)
                .title("Key Provider Unreachable")
                .type_url(type_url("kms#key-provider-unreachable"))
                .message(error.to_string())
                .finish()
        })?;

    Ok((StatusCode::OK, Json(keys)).into_response())
}
