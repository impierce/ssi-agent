//! The identity's `did:web` document and the Key Management System, wired to each other through their ports: the
//! document adds and signs with the KMS's keys, and the KMS publishes its keys in the document.

use agent_identity::document::key_source::{KeySource, KeySourceError};
use agent_identity::document::keys::{
    publish_key, published_keys, withdraw_key, DidWebDocumentError, WithdrawKeyError,
};
use agent_identity::state::IdentityState;
use agent_kms::key::publication::{KeyPublication, PublishError, PublishedKey, WithdrawError};
use agent_kms::key::service::{signing_key, SigningKeyError};
use agent_kms::KmsState;
use async_trait::async_trait;
use identity_kit::keys::{KeySigner, KeyStore};
use shared_kernel::cqrs_es::persist::PersistenceError;
use std::collections::HashMap;
use std::sync::Arc;

/// The keys of the Key Management System, as the keys the `did:web` document adds.
pub(crate) struct KmsKeySource(pub Arc<KmsState>);

#[async_trait]
impl KeySource for KmsKeySource {
    async fn key(&self, id: &str) -> Result<KeySigner<Arc<dyn KeyStore>>, KeySourceError> {
        signing_key(&self.0, id)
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
        SigningKeyError::Provider(_) | SigningKeyError::Persistence(_) => KeySourceError::Unavailable {
            id,
            reason: error.to_string(),
        },
    }
}

/// The identity's `did:web` document, as where the KMS's keys are published: a key is published as the verification
/// method it was added as.
pub(crate) struct DocumentKeyPublication(pub Arc<IdentityState>);

#[async_trait]
impl KeyPublication for DocumentKeyPublication {
    async fn published_keys(&self) -> Result<HashMap<String, PublishedKey>, PersistenceError> {
        Ok(published_keys(&self.0)
            .await?
            .into_iter()
            .map(|(key_id, (method, selected_to_sign))| {
                let key = PublishedKey {
                    name: method.to_string(),
                    selected_to_sign,
                };
                (key_id, key)
            })
            .collect())
    }

    async fn publish(&self, id: &str, signer: KeySigner<Arc<dyn KeyStore>>) -> Result<(), PublishError> {
        publish_key(&self.0, id, signer)
            .await
            .map(|_| ())
            .map_err(|error| PublishError(error.to_string()))
    }

    async fn withdraw(&self, id: &str) -> Result<(), WithdrawError> {
        withdraw_key(&self.0, id).await.map_err(|error| match error {
            WithdrawKeyError::SelectedToSign(_) => {
                WithdrawError::Refused(format!("{error}; select another key or deselect it first"))
            }
            WithdrawKeyError::Document(DidWebDocumentError::NoDidWebDocument) => {
                WithdrawError::Refused("the `did:web` document it is a key of is not enabled".to_string())
            }
            WithdrawKeyError::Document(_) => WithdrawError::Failed(error.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_kms::key_provider::aggregate::KeyProviderType;
    use identity_kit::keys::KeyStoreError;

    fn failure() -> std::io::Error {
        std::io::Error::other("connection refused")
    }

    #[test]
    fn tells_kms_errors_apart_by_whether_asking_again_can_help() {
        let errors = [
            SigningKeyError::NotFound("key-id".to_string()),
            SigningKeyError::Unsupported(KeyProviderType::AwsKmsAmbient),
            SigningKeyError::Unusable(KeyStoreError::backend(failure())),
            SigningKeyError::Provider(KeyStoreError::backend(failure())),
            SigningKeyError::Persistence(PersistenceError::UnknownError(Box::new(failure()))),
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
