//! Key provider for any HSM with a PKCS#11 module, the interface HSM vendors ship as a shared library.
//!
//! Which library is loaded is decided by the deployment's configuration only, never through the API: loading a library
//! runs its code inside `UniCore`.

use agent_kms::adapter::{
    ConnectionError, KeyProviderAdapter, KeyRefusal, ProviderKey, ProviderKeyState, ProviderKeys,
};
use agent_shared::signing_algorithms::CREDENTIAL_SIGNING_ALGORITHMS;
use async_trait::async_trait;
use identity_kit::{
    jose::{Jwk, JwsAlgorithm},
    keys::{KeyId, KeySpec, KeyStore, KeyStoreCapabilities, KeyStoreError, Pkcs11KeyStore},
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tracing::warn;

mod key_name;
mod token;

use key_name::{check_label, KeyName};
use token::Token;
pub use token::TokenError;

/// Upper bound for one whole operation, waiting for a free session included.
const DEADLINE: Duration = Duration::from_secs(30);
/// Upper bound for creating a key, which takes some HSMs longer.
const CREATION_DEADLINE: Duration = Duration::from_mins(2);

/// The keys of one token of an HSM, reached through the PKCS#11 module of its vendor.
///
/// A key created through it is named `<label>#<thumbprint>`, which pins the key by the thumbprint of its public key; a
/// label alone names the key that has it now.
#[derive(Clone)]
pub struct Pkcs11KeyProvider {
    token: Token,
    deadline: Duration,
}

impl Pkcs11KeyProvider {
    /// The provider for the token labelled `token_label` of the PKCS#11 `module`, logged in to with the PIN in
    /// `pin_file`. All three are only used on first use, so `UniCore` starts without a reachable HSM.
    #[must_use]
    pub fn new(module: PathBuf, token_label: String, pin_file: PathBuf) -> Self {
        Self {
            token: Token::new(module, token_label, pin_file),
            deadline: DEADLINE,
        }
    }

    /// Replaces the upper bound for one whole operation, other than creating a key.
    #[must_use]
    pub fn with_deadline(self, deadline: Duration) -> Self {
        Self { deadline, ..self }
    }

    async fn run<T, F>(
        &self,
        operation: impl FnOnce(Arc<Pkcs11KeyStore>) -> F + Send + 'static,
    ) -> Result<T, KeyStoreError>
    where
        T: Send + 'static,
        F: std::future::Future<Output = Result<T, KeyStoreError>> + Send,
    {
        self.token.run(self.deadline, TokenError::Timeout, operation).await
    }

    /// Runs `operation` on the label of the key `key` names, when that key is still the one `key` pins.
    async fn on_key<T, F>(
        &self,
        key: &KeyId,
        operation: impl FnOnce(Arc<Pkcs11KeyStore>, KeyId) -> F + Send + 'static,
    ) -> Result<T, KeyStoreError>
    where
        T: Send + 'static,
        F: std::future::Future<Output = Result<T, KeyStoreError>> + Send,
    {
        let name = KeyName::parse(key);
        self.run(move |store| async move {
            if let Some(thumbprint) = name.thumbprint {
                let public_key = store.public_jwk(&name.label).await?;
                if self::thumbprint(&name.label, &public_key)? != thumbprint {
                    return Err(KeyStoreError::NotFound(name.label));
                }
            }
            operation(store, name.label).await
        })
        .await
        .map_err(|error| match error {
            KeyStoreError::NotFound(_) => KeyStoreError::NotFound(key.clone()),
            error => error,
        })
    }
}

/// The RFC 7638 thumbprint of the public key of the key labelled `label`.
fn thumbprint(label: &KeyId, public_key: &Jwk) -> Result<String, KeyStoreError> {
    public_key
        .thumbprint_sha256()
        .map_err(|error| KeyStoreError::InvalidKey {
            key: label.clone(),
            reason: "its public key has no thumbprint".to_string(),
            source: Some(Box::new(error)),
        })
}

/// What the operator is shown, without the prefix `KeyStoreError` gives an error of the provider.
fn connection_error(error: KeyStoreError) -> ConnectionError {
    ConnectionError(match error {
        KeyStoreError::Backend(source) => source.to_string(),
        error => error.to_string(),
    })
}

#[async_trait]
impl KeyStore for Pkcs11KeyProvider {
    /// The algorithms credentials can be signed with, less those the token turned out not to have once it is opened.
    fn capabilities(&self) -> KeyStoreCapabilities {
        let algorithms = self
            .token
            .algorithms()
            .unwrap_or_else(|| CREDENTIAL_SIGNING_ALGORITHMS.to_vec());
        KeyStoreCapabilities::new(algorithms)
            .with_generate()
            .with_delete()
            .remote()
    }

    async fn public_jwk(&self, key: &KeyId) -> Result<Jwk, KeyStoreError> {
        self.on_key(key, |store, label| async move { store.public_jwk(&label).await })
            .await
    }

    async fn sign(&self, key: &KeyId, alg: JwsAlgorithm, data: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let data = data.to_vec();
        self.on_key(
            key,
            move |store, label| async move { store.sign(&label, alg, &data).await },
        )
        .await
    }

    async fn exists(&self, key: &KeyId) -> Result<bool, KeyStoreError> {
        match self
            .on_key(key, |store, label| async move { store.exists(&label).await })
            .await
        {
            Err(KeyStoreError::NotFound(_)) => Ok(false),
            result => result,
        }
    }

    /// Creates a key named by its label, or its thumbprint without one. Not cut off by the caller giving up.
    async fn generate(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        if let Some(label) = &spec.label {
            check_label(label).map_err(KeyStoreError::backend)?;
        }
        self.token
            .run(CREATION_DEADLINE, TokenError::CreationTimeout, |store| async move {
                store.generate(spec).await
            })
            .await
    }

    async fn delete(&self, key: &KeyId) -> Result<(), KeyStoreError> {
        self.on_key(key, |store, label| async move { store.delete(&label).await })
            .await
    }
}

#[async_trait]
impl KeyProviderAdapter for Pkcs11KeyProvider {
    /// Logs in and searches the token.
    async fn test_connection(&self) -> Result<(), ConnectionError> {
        self.run(|store| async move { store.exists(&KeyId::new("connection-test")).await })
            .await
            .map(|_| ())
            .map_err(connection_error)
    }

    /// Lists the token's keys credentials can be signed with, by label, which is what a key is adopted by.
    async fn list_keys(&self) -> Result<ProviderKeys, ConnectionError> {
        let mut keys = self
            .run(|store| async move { store.keys().await })
            .await
            .map_err(connection_error)?;
        keys.sort_unstable_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        Ok(ProviderKeys {
            keys: keys
                .into_iter()
                .map(|key| ProviderKey {
                    id: key.id.to_string(),
                    resource_name: None,
                    state: ProviderKeyState::Enabled,
                })
                .collect(),
            hidden_keys: 0,
        })
    }

    /// Refuses algorithms the token doesn't have, once it has been opened, and labels that can't name a key.
    fn check_spec(&self, spec: &KeySpec) -> Result<(), KeyRefusal> {
        if self
            .token
            .algorithms()
            .is_some_and(|algorithms| !algorithms.contains(&spec.alg))
        {
            return Err(KeyRefusal::AlgorithmRefused(format!(
                "The HSM's PKCS#11 module doesn't sign with {}",
                spec.alg
            )));
        }
        spec.label.as_deref().map_or(Ok(()), check_label)
    }

    /// Returns `<label>#<thumbprint>`, with the thumbprint as the label too when `spec` has none.
    async fn create_key(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        if let Some(label) = &spec.label {
            check_label(label).map_err(KeyStoreError::backend)?;
        }
        self.token
            .run(CREATION_DEADLINE, TokenError::CreationTimeout, |store| async move {
                let label = store.generate(spec).await?;
                let pinned = match store.public_jwk(&label).await {
                    Ok(public_key) => thumbprint(&label, &public_key),
                    Err(error) => Err(error),
                };
                match pinned {
                    Ok(thumbprint) => Ok(KeyName::pinned(&label, &thumbprint)),
                    Err(error) => {
                        // Frees the label. The error that matters is the first one.
                        if store.delete(&label).await.is_err() {
                            warn!(%label, "A new key that can't be used could not be deleted from the HSM");
                        }
                        Err(error)
                    }
                }
            })
            .await
    }

    async fn find_key(&self, label: &str) -> Result<Option<KeyId>, KeyStoreError> {
        // A label that can't be given to a key is not looked for either, such as one that reads as a pinned id.
        if check_label(label).is_err() {
            return Ok(None);
        }
        let label = KeyId::new(label);
        match self.public_jwk(&label).await {
            Ok(public_key) => Ok(Some(KeyName::pinned(&label, &thumbprint(&label, &public_key)?))),
            Err(KeyStoreError::NotFound(_)) => Ok(None),
            Err(KeyStoreError::InvalidKey { reason, .. }) => {
                warn!(%label, reason, "The HSM has a key with this label that can't be used");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use identity_kit::jose::KeyType;
    use std::io::Write as _;
    use tempfile::NamedTempFile;

    fn provider(pin_file: &NamedTempFile) -> Pkcs11KeyProvider {
        Pkcs11KeyProvider::new(
            PathBuf::from("/nonexistent/libpkcs11.so"),
            "unicore".to_string(),
            pin_file.path().to_path_buf(),
        )
    }

    #[test]
    fn offers_every_credential_algorithm_before_it_is_connected() {
        let provider = provider(&NamedTempFile::new().unwrap());

        assert_eq!(provider.capabilities().algorithms, CREDENTIAL_SIGNING_ALGORITHMS);
    }

    #[tokio::test]
    async fn tells_when_the_module_can_not_be_loaded() {
        let mut pin_file = NamedTempFile::new().unwrap();
        writeln!(pin_file, "1234").unwrap();

        let error = provider(&pin_file).test_connection().await.unwrap_err();

        assert!(error.to_string().contains("/nonexistent/libpkcs11.so"), "{error}");
    }

    #[tokio::test]
    async fn tells_when_the_pin_file_is_empty() {
        let pin_file = NamedTempFile::new().unwrap();

        let error = provider(&pin_file).test_connection().await.unwrap_err();

        assert_eq!(
            error.to_string(),
            format!("The HSM's PIN file `{}` is empty", pin_file.path().display())
        );
    }

    #[test]
    fn refuses_a_label_that_can_not_name_a_key() {
        let spec = KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label(" ");

        let refusal = provider(&NamedTempFile::new().unwrap()).check_spec(&spec);

        assert!(matches!(refusal, Err(KeyRefusal::InvalidLabel(_))), "{refusal:?}");
    }
}
