//! The identity's `did:web` document and the key management context, wired to each other through the ports the
//! identity context owns (`KeySource`) and the key management context owns (`KeyUsage`): the document adds and signs
//! with the context's keys, and the context asks the document before it deletes one.

use async_trait::async_trait;
use bc_identity::facade::Identity;
use bc_identity::key_source::{KeySource, KeySourceError};
use bc_key_management::facade::{KeyManagement, SigningKeyError};
use bc_key_management::usage::{KeyUsage, KeyUsageError};
use eventsourcingdb::error_chain;
use identity_kit::keys::{KeySigner, KeyStore};
use std::sync::Arc;

/// The keys of the key management context, as the keys the `did:web` document adds. A key is read from its events, so
/// a key created by a request that has answered can be added and signs.
pub(crate) struct KmsKeySource(pub Arc<KeyManagement>);

#[async_trait]
impl KeySource for KmsKeySource {
    async fn key(&self, id: &str) -> Result<KeySigner<Arc<dyn KeyStore>>, KeySourceError> {
        self.0
            .signing_key(id)
            .await
            .map_err(|error| key_source_error(id, error))
    }
}

/// Why the KMS can't give the key `id`, by whether asking again can help: a provider that doesn't answer, or a record
/// that can't be read, may later.
fn key_source_error(id: &str, error: SigningKeyError) -> KeySourceError {
    let id = id.to_string();
    match error {
        SigningKeyError::NotFound(_) => KeySourceError::NotFound(id),
        SigningKeyError::Unsupported(_) | SigningKeyError::Unusable(_) => KeySourceError::Unusable {
            id,
            reason: error.to_string(),
        },
        SigningKeyError::Provider(_) | SigningKeyError::Store(_) => KeySourceError::Unavailable {
            id,
            reason: error.to_string(),
        },
    }
}

/// The identity's documents, as what uses the KMS's keys: a key is used by the verification method it was added as,
/// as the events of the documents say. If they cannot be read, the key is not deleted.
pub(crate) struct DocumentKeyUsage(pub Arc<Identity>);

#[async_trait]
impl KeyUsage for DocumentKeyUsage {
    async fn user(&self, id: &str) -> Result<Option<String>, KeyUsageError> {
        let method = self
            .0
            .verification_method_of_key(id)
            .await
            .map_err(|error| KeyUsageError(error_chain(&error)))?;
        Ok(method.map(|method| method.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bc_key_management::values::KeyProviderType;
    use eventsourcingdb::StoreFailure;
    use identity_kit::keys::KeyStoreError;

    fn failure() -> std::io::Error {
        std::io::Error::other("connection refused")
    }

    #[test]
    fn tells_key_management_errors_apart_by_whether_asking_again_can_help() {
        let errors = [
            SigningKeyError::NotFound("key-id".to_string()),
            SigningKeyError::Unsupported(KeyProviderType::AwsKmsAmbient),
            SigningKeyError::Unusable(KeyStoreError::backend(failure())),
            SigningKeyError::Provider(KeyStoreError::backend(failure())),
            SigningKeyError::Store(StoreFailure::Conflict),
        ];

        let kinds: Vec<&str> = errors
            .into_iter()
            .map(|error| match key_source_error("key-id", error) {
                KeySourceError::NotFound(_) => "not found",
                KeySourceError::Unusable { .. } => "unusable",
                KeySourceError::Unavailable { .. } => "unavailable",
            })
            .collect();

        assert_eq!(
            kinds,
            ["not found", "unusable", "unusable", "unavailable", "unavailable"]
        );
    }
}
