use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::handlers::caller;
use crate::v0::kms::state::KmsState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
pub use bc_key_management::responses::KeyDto;
use bc_key_management::values::KeyProviderType;
use http::StatusCode;
use http_api_problem::ApiError;
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The algorithms a key can be created for. A provider may still refuse one, such as STACKIT KMS every algorithm but
/// `ES256`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, utoipa::ToSchema)]
pub enum CreateKeyAlgorithm {
    ES256,
    EdDSA,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl From<CreateKeyAlgorithm> for JwsAlgorithm {
    fn from(algorithm: CreateKeyAlgorithm) -> Self {
        match algorithm {
            CreateKeyAlgorithm::ES256 => JwsAlgorithm::ES256,
            CreateKeyAlgorithm::EdDSA => JwsAlgorithm::EdDSA,
            CreateKeyAlgorithm::MlDsa44 => JwsAlgorithm::MlDsa44,
            CreateKeyAlgorithm::MlDsa65 => JwsAlgorithm::MlDsa65,
            CreateKeyAlgorithm::MlDsa87 => JwsAlgorithm::MlDsa87,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateKeyRequest {
    pub provider_type: KeyProviderType,
    pub algorithm: CreateKeyAlgorithm,
    /// A name for the key in the provider, which then identifies it there. Without one, the provider names it.
    ///
    /// A labelled request is safe to retry: when the first one created the key, the retry answers `409` instead of
    /// creating a second key.
    pub label: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdoptKeyRequest {
    pub provider_type: KeyProviderType,
    /// The label that names the key in the provider.
    pub label: String,
}

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeleteKeyRequest {
    pub id: String,
}

/// Create a key
///
/// Creates a key in an added key provider. The private key is generated in the provider and never leaves it.
/// The key signs for the `did:web` document once it is added to it with `add-key-to-document` and selected with
/// `select-signing-key`.
#[utoipa::path(
    post,
    path = "/create-key",
    operation_id = "create_key",
    tags = ["Key Management"],
    request_body = CreateKeyRequest,
    responses(
        (status = 201, description = "Key created", body = KeyDto),
        (status = 400, description = "The provider does not support the algorithm or the label"),
        (status = 404, description = "No provider of this type has been added"),
        (status = 409, description = "The provider already has a key with this label, or the key it created is already recorded: the in-memory provider, under the label of a recorded key it lost on a restart. Such a key is deleted from the provider again"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the key is too large to be kept: an event of it would exceed 64 KiB"),
        (status = 502, description = "The provider could not create the key"),
        (status = 503, description = "A key provider, this one or any other, was added or removed while the key was created; the key was deleted from the provider again. If that deletion fails, the answer is `500` and names the key"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn create_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(CreateKeyRequest {
        provider_type,
        algorithm,
        label,
    }): JsonBody<CreateKeyRequest>,
) -> Result<Response, ApiError> {
    let key = state
        .key_management
        .create_key(&state.access(caller(actor)), provider_type, algorithm.into(), label)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::CREATED, Json(KeyDto::from(key))).into_response())
}

/// Adopt a key
///
/// Records a key that exists in an added key provider under `label`, but that this instance didn't record, such as a
/// key whose creation was interrupted after the provider created it. `create-key` answers `409` for its label.
#[utoipa::path(
    post,
    path = "/adopt-key",
    operation_id = "adopt_key",
    tags = ["Key Management"],
    request_body = AdoptKeyRequest,
    responses(
        (status = 201, description = "Key adopted", body = KeyDto),
        (status = 400, description = "The key isn't of an algorithm keys can be created for, or the provider refuses it"),
        (status = 404, description = "No provider of this type has been added, or no key has this label"),
        (status = 409, description = "The key is already recorded"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the key is too large to be kept: an event of it would exceed 64 KiB"),
        (status = 502, description = "The provider could not be asked for the key"),
        (status = 503, description = "The key was recorded by another request at the same time, or a key provider, this one or any other, was added or removed meanwhile"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn adopt_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AdoptKeyRequest { provider_type, label }): JsonBody<AdoptKeyRequest>,
) -> Result<Response, ApiError> {
    let key = state
        .key_management
        .adopt_key(&state.access(caller(actor)), provider_type, label)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::CREATED, Json(KeyDto::from(key))).into_response())
}

/// Delete a key
///
/// Deletes a key from its provider, which schedules its deletion where the provider does so, and frees its label. It
/// no longer signs. The provider doesn't need to be added anymore. The key of a verification method in a DID document
/// isn't deleted: remove the method with `remove-key-from-document` first.
#[utoipa::path(
    post,
    path = "/delete-key",
    operation_id = "delete_key",
    tags = ["Key Management"],
    request_body = DeleteKeyRequest,
    responses(
        (status = 204, description = "Key deleted"),
        (status = 404, description = "There is no such key"),
        (status = 409, description = "The key is the key of a verification method in a DID document"),
        (status = 502, description = "The provider could not delete the key"),
        (status = 503, description = "Another request deleted or recorded the key at the same time. The key may be deleted from the provider already: read the keys before asking again"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn delete_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeleteKeyRequest { id }): JsonBody<DeleteKeyRequest>,
) -> Result<Response, ApiError> {
    state
        .key_management
        .delete_key(&state.access(caller(actor)), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// List all keys
///
/// Lists the keys this instance created or adopted and didn't delete, in the order they were recorded.
#[utoipa::path(
    get,
    path = "/get-all-keys",
    operation_id = "get_all_keys",
    tags = ["Key Management"],
    responses(
        (status = 200, description = "All keys retrieved successfully", body = [KeyDto]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_all_keys(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let keys: Vec<KeyDto> = state
        .key_management
        .keys(&state.access(caller(actor)))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(KeyDto::from)
        .collect();

    Ok((StatusCode::OK, Json(keys)).into_response())
}
