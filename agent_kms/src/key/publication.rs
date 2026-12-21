//! Where the KMS's keys are published, so that others can verify what the keys sign.

use async_trait::async_trait;
use cqrs_es::persist::PersistenceError;
use identity_kit::keys::{KeySigner, KeyStore};
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;

/// A key as it is published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedKey {
    /// What names the published key, such as the verification method it is in the `did:web` document.
    pub name: String,
    /// Whether the key is selected to sign for its algorithm.
    pub selected_to_sign: bool,
}

/// Why a key could not be published.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct PublishError(pub String);

/// Why a key could not be withdrawn.
#[derive(Debug, Error)]
pub enum WithdrawError {
    /// The key stays published, for the reason given, such as being selected to sign.
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Failed(String),
}

/// Publishes the KMS's keys and withdraws them again, and tells the KMS which of its keys are published, so that a key
/// is published as soon as it is recorded and never deleted while it is selected to sign.
#[async_trait]
pub trait KeyPublication: Send + Sync {
    /// Every published key, by the id the KMS names it.
    ///
    /// # Errors
    ///
    /// Only when what the keys are published in can't be loaded.
    async fn published_keys(&self) -> Result<HashMap<String, PublishedKey>, PersistenceError>;

    /// Publishes the key the KMS names `id`, which signs with `signer`. Where there is nothing to publish it in, the
    /// key is left as it is: [`Self::published_keys`] tells whether it is published. Publishing a published key again
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// When the key can't be published where there is something to publish it in.
    async fn publish(&self, id: &str, signer: KeySigner<Arc<dyn KeyStore>>) -> Result<(), PublishError>;

    /// Withdraws the key the KMS names `id` from where it is published: what it signed no longer verifies. A key that
    /// isn't published is left as it is.
    ///
    /// # Errors
    ///
    /// When the key stays published, such as while it is selected to sign, or can't be withdrawn.
    async fn withdraw(&self, id: &str) -> Result<(), WithdrawError>;
}

/// Nothing to publish keys in, for testing the KMS on its own.
#[cfg(any(test, feature = "test_utils"))]
pub struct NowherePublished;

#[cfg(any(test, feature = "test_utils"))]
#[async_trait]
impl KeyPublication for NowherePublished {
    async fn published_keys(&self) -> Result<HashMap<String, PublishedKey>, PersistenceError> {
        Ok(HashMap::new())
    }

    async fn publish(&self, _id: &str, _signer: KeySigner<Arc<dyn KeyStore>>) -> Result<(), PublishError> {
        Ok(())
    }

    async fn withdraw(&self, _id: &str) -> Result<(), WithdrawError> {
        Ok(())
    }
}

/// Publishes keys in memory, for tests: every key by the name `did:web:example.org#<id>`.
#[cfg(any(test, feature = "test_utils"))]
#[derive(Default)]
pub struct PublishedInMemory {
    keys: std::sync::Mutex<HashMap<String, PublishedKey>>,
    /// Whether publishing and withdrawing fail.
    pub fails: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, feature = "test_utils"))]
impl PublishedInMemory {
    /// Selects the published key `id` to sign.
    ///
    /// # Panics
    ///
    /// When the key isn't published.
    pub fn select_to_sign(&self, id: &str) {
        self.keys
            .lock()
            .unwrap()
            .get_mut(id)
            .expect("the key should be published")
            .selected_to_sign = true;
    }
}

#[cfg(any(test, feature = "test_utils"))]
#[async_trait]
impl KeyPublication for PublishedInMemory {
    async fn published_keys(&self) -> Result<HashMap<String, PublishedKey>, PersistenceError> {
        Ok(self.keys.lock().unwrap().clone())
    }

    async fn publish(&self, id: &str, _signer: KeySigner<Arc<dyn KeyStore>>) -> Result<(), PublishError> {
        if self.fails.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PublishError("the document can't be written".to_string()));
        }
        let key = PublishedKey {
            name: format!("did:web:example.org#{id}"),
            selected_to_sign: false,
        };
        self.keys.lock().unwrap().entry(id.to_string()).or_insert(key);
        Ok(())
    }

    async fn withdraw(&self, id: &str) -> Result<(), WithdrawError> {
        if self.fails.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(WithdrawError::Failed("the document can't be written".to_string()));
        }
        let mut keys = self.keys.lock().unwrap();
        match keys.get(id) {
            Some(key) if key.selected_to_sign => {
                Err(WithdrawError::Refused(format!("`{}` is selected to sign", key.name)))
            }
            _ => {
                keys.remove(id);
                Ok(())
            }
        }
    }
}
