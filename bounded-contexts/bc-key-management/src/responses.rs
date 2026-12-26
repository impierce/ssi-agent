//! What the HTTP API answers with: the key providers and keys in camelCase. The read-model scenarios of the model
//! compare their results with these shapes.

use crate::facade::RecordedKey;
use crate::projections::{KeyItem, KeyProviderItem};
use crate::values::{KeyProviderSettings, KeyProviderType};
use identity_kit::jose::{Jwk, JwsAlgorithm};
use serde::{Deserialize, Serialize};

/// A key provider this instance is connected to.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = KeyProvider)]
pub struct KeyProviderDto {
    pub provider_type: KeyProviderType,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<KeyProviderSettings>,
}

impl From<KeyProviderItem> for KeyProviderDto {
    fn from(item: KeyProviderItem) -> Self {
        Self {
            provider_type: item.provider_type,
            name: item.name,
            settings: item.settings,
        }
    }
}

/// A key this instance created in one of its key providers.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Key)]
pub struct KeyDto {
    pub id: String,
    pub provider_type: KeyProviderType,
    /// The provider's identifier for the key, which names this key for good.
    pub provider_key_id: String,
    /// The label the key was created with, which also names it in the provider unless it is moved to another key.
    pub label: Option<String>,
    #[schema(schema_with = agent_shared::signing_algorithms::credential_signing_algorithm_schema)]
    pub algorithm: JwsAlgorithm,
    pub public_key: Jwk,
    /// The settings the provider had when the key was recorded, which say where in the provider the key is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<KeyProviderSettings>,
}

impl From<RecordedKey> for KeyDto {
    fn from(RecordedKey { id, reference }: RecordedKey) -> Self {
        Self {
            id,
            provider_type: reference.provider_type,
            provider_key_id: reference.provider_key_id.into(),
            label: reference.label,
            algorithm: reference.algorithm,
            public_key: reference.public_key,
            settings: reference.settings,
        }
    }
}

impl From<KeyItem> for KeyDto {
    fn from(item: KeyItem) -> Self {
        RecordedKey {
            id: item.id,
            reference: item.reference,
        }
        .into()
    }
}
