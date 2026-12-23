use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::handlers::caller;
use agent_kms::key::service;
use agent_kms::key_provider::{aggregate::KeyProviderType, settings::KeyProviderSettings};
use agent_kms::policy::keys::{KeyUsage, ListedKey};
use agent_kms::KmsState;
use agent_shared::signing_algorithms::credential_signing_algorithm_schema;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use http::StatusCode;
use http_api_problem::ApiError;
use identity_kit::jose::{Jwk, JwsAlgorithm};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A key a Signature Policy can name: a built-in key of the issuer, or a key this instance created in one of its key
/// providers or imported from one.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Key)]
pub struct KeyDto {
    /// What a Schedule entry of a Signature Policy names the key by.
    pub id: String,
    /// Whether the issuer is configured with the key, outside every key provider. A built-in key can't be deleted.
    pub built_in: bool,
    /// `null` for a built-in key.
    pub provider_type: Option<KeyProviderType>,
    /// The provider's identifier for the key, which names this key for good. `null` for a built-in key.
    pub provider_key_id: Option<String>,
    /// The label the key was created with, which also names it in the provider unless it is moved to another key.
    pub label: Option<String>,
    #[schema(schema_with = credential_signing_algorithm_schema)]
    pub algorithm: JwsAlgorithm,
    pub public_key: Option<Jwk>,
    /// The settings the provider had when the key was recorded, which say where in the provider the key is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<KeyProviderSettings>,
    /// The verification method the key signs as. A key of a provider is added to your organisation's `did:web`
    /// document when it is created or imported, and is `null` here while it isn't in the document, such as a key
    /// recorded without an enabled `did:web` document.
    pub verification_method_id: Option<String>,
    /// Whether the key can sign credentials now. An entry of a Signature Policy that starts now names only keys that
    /// can.
    pub ready: bool,
    /// Why the key can't sign.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// How the Signature Policies use the key: `signing` when an entry in force names it, else `scheduled` when an
    /// entry yet to start does, else `past` when only entries that ended do, else `unused`. A key that is `signing` or
    /// `scheduled` can't be deleted. Credentials signed with a key no longer verify once it is deleted.
    pub usage: KeyUsage,
    /// Whether the key was replaced by another with `replace-signing-key`. A retired key is no longer offered for new
    /// Schedule entries: it keeps signing where an entry still names it, and what it signed keeps verifying.
    pub retired: bool,
}

impl From<ListedKey> for KeyDto {
    fn from(ListedKey { key, usage, retired }: ListedKey) -> Self {
        let built_in = key.is_built_in();
        let (provider_type, provider_key_id, label, settings) = match key.reference {
            Some(reference) => (
                Some(reference.provider_type),
                Some(reference.provider_key_id.into()),
                reference.label,
                reference.settings,
            ),
            None => (None, None, None, None),
        };
        Self {
            id: key.id,
            built_in,
            provider_type,
            provider_key_id,
            label,
            algorithm: key.algorithm,
            public_key: key.public_key,
            settings,
            verification_method_id: key.verification_method,
            ready: key.obstacle.is_none(),
            problem: key.obstacle,
            usage,
            retired,
        }
    }
}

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
pub struct ImportKeyRequest {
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
/// Creates a key in an added key provider and adds its public key to your organisation's `did:web` document, as the
/// verification method the response names. The private key is generated in the provider and never leaves it. Without
/// an enabled `did:web` document, or when the document can't be changed, the key is created all the same and
/// `verificationMethodId` is `null`.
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
        (status = 409, description = "The provider already has a key with this label"),
        (status = 502, description = "The provider could not create the key"),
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
    let key = service::create_key(&state, caller(actor), provider_type, algorithm.into(), label)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    let key = service::listed(&state, key).await;

    Ok((StatusCode::CREATED, Json(KeyDto::from(key))).into_response())
}

/// Import a key
///
/// Records a key that exists in an added key provider under `label`, but that this instance didn't record, such as a
/// key whose creation was interrupted after the provider created it, and adds its public key to your organisation's
/// `did:web` document as `create-key` does. `create-key` answers `409` for its label.
#[utoipa::path(
    post,
    path = "/import-key",
    operation_id = "import_key",
    tags = ["Key Management"],
    request_body = ImportKeyRequest,
    responses(
        (status = 201, description = "Key imported", body = KeyDto),
        (status = 400, description = "The key isn't of an algorithm keys can be created for, or the provider refuses it"),
        (status = 404, description = "No provider of this type has been added, or no key has this label"),
        (status = 409, description = "The key is already recorded"),
        (status = 502, description = "The provider could not be asked for the key"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn import_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(ImportKeyRequest { provider_type, label }): JsonBody<ImportKeyRequest>,
) -> Result<Response, ApiError> {
    let key = service::import_key(&state, caller(actor), provider_type, label)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    let key = service::listed(&state, key).await;

    Ok((StatusCode::CREATED, Json(KeyDto::from(key))).into_response())
}

/// Delete a key
///
/// Removes the verification method of a key from your organisation's `did:web` document and deletes the key from its
/// provider, which schedules its deletion where the provider does so, and frees its label. It no longer signs, and
/// credentials it signed no longer verify. The provider doesn't need to be added anymore. When the provider fails to
/// delete the key, it is no longer in the document, isn't added to it again, and stays listed: delete it again.
///
/// A key stays while a Schedule entry of a Signature Policy that is in force or yet to start names it: name another
/// key there first, such as with `replace-signing-key`. A built-in key isn't a key of a provider and can't be deleted.
#[utoipa::path(
    post,
    path = "/delete-key",
    operation_id = "delete_key",
    tags = ["Key Management"],
    request_body = DeleteKeyRequest,
    responses(
        (status = 204, description = "Key deleted"),
        (status = 404, description = "There is no such key"),
        (status = 409, description = "A Signature Policy names the key, or the `did:web` document the key is in is not enabled"),
        (status = 502, description = "The provider could not delete the key"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn delete_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeleteKeyRequest { id }): JsonBody<DeleteKeyRequest>,
) -> Result<Response, ApiError> {
    service::delete_key(&state, caller(actor), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// List all keys
///
/// Lists every key a Signature Policy can name: the built-in keys the issuer is configured with, then the keys this
/// instance created or imported and didn't delete, in the order they were recorded. Each is listed with the
/// verification method it signs as, whether it can sign credentials now, and how the Signature Policies use it.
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
    let keys: Vec<KeyDto> = service::get_keys(&state, caller(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(KeyDto::from)
        .collect();

    Ok((StatusCode::OK, Json(keys)).into_response())
}
