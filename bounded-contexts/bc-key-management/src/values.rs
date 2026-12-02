//! The values of the key management context: provider types and their settings, what the context records about a key,
//! and the port through which it talks to key providers.

pub use crate::adapter::{
    ConnectionError, InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters, KeyProviderFactory, KeyRefusal,
    ProviderKey, ProviderKeyState, ProviderKeys, UnreachableKeyProvider,
};
pub use crate::settings::{KeyProviderSettings, StackitKmsSettings, StackitRegion};
use identity_kit::{
    jose::{Jwk, JwsAlgorithm},
    keys::KeyId,
};
use serde::{Deserialize, Serialize};
use strum::{Display, EnumString};
use utoipa::ToSchema;

/// The kinds of key providers an instance can connect to. An instance connects to at most one provider of each type,
/// so the type also identifies the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Display, EnumString, ToSchema)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum KeyProviderType {
    /// Keeps keys in memory. Only for development and tests: keys are lost on restart.
    InMemory,
    /// AWS KMS, reached with the AWS credentials and region of the environment `UniCore` runs in.
    AwsKmsAmbient,
    /// STACKIT KMS, in a key ring of a STACKIT project, signed in to with the workload identity of the environment
    /// `UniCore` runs in.
    StackitKms,
}

impl KeyProviderType {
    /// Whether this provider may only be used when `UniCore` runs with the `development` profile.
    #[must_use]
    pub fn is_development_only(self) -> bool {
        matches!(self, Self::InMemory)
    }

    /// Whether a provider of this type is added with [`KeyProviderSettings`]. Other types take none.
    #[must_use]
    pub fn needs_settings(self) -> bool {
        matches!(self, Self::StackitKms)
    }
}

/// Whether a provider of `provider_type` may be used under the instance's profile: a development provider, the
/// in-memory one, only under the `development` profile. One added under it is hidden under any other.
#[must_use]
pub fn is_visible(provider_type: KeyProviderType, development_providers_allowed: bool) -> bool {
    development_providers_allowed || !provider_type.is_development_only()
}

/// What this instance knows about a key in one of its providers. The private key never leaves the provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyReference {
    pub provider_type: KeyProviderType,
    /// The settings the provider had when the key was recorded, which say where in the provider the key is. The key
    /// is reached with them, also once the provider is removed or added again with other settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<KeyProviderSettings>,
    /// The provider's id for the key, which names this key for good: an alias can later name another key, so for
    /// AWS KMS this is the key ARN.
    pub provider_key_id: KeyId,
    /// The label that named the key in the provider when it was recorded, if any.
    pub label: Option<String>,
    /// The one algorithm the key signs with.
    pub algorithm: JwsAlgorithm,
    pub public_key: Jwk,
}
