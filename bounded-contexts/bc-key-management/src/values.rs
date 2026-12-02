//! The values of the key management context: provider types and their settings, what the context records about a key,
//! and the port through which it talks to key providers.

pub use agent_kms::adapter::{
    ConnectionError, InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters, KeyProviderFactory, KeyRefusal,
    ProviderKey, ProviderKeyState, ProviderKeys, UnreachableKeyProvider,
};
pub use agent_kms::key::aggregate::KeyReference;
pub use agent_kms::key_provider::aggregate::KeyProviderType;
pub use agent_kms::key_provider::settings::{KeyProviderSettings, StackitKmsSettings, StackitRegion};

/// Whether a provider of `provider_type` may be used under the instance's profile: a development provider, the
/// in-memory one, only under the `development` profile. One added under it is hidden under any other.
#[must_use]
pub fn is_visible(provider_type: KeyProviderType, development_providers_allowed: bool) -> bool {
    development_providers_allowed || !provider_type.is_development_only()
}
