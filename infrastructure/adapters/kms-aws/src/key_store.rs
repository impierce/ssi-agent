//! identity-kit's [`KeyStore`] over AWS KMS: keys are generated in, and sign inside, AWS KMS.
//!
//! A key is named by its ARN, its key ID or an alias. A key generated with a label is named by the alias
//! `alias/<label>`, or `alias/<deployment alias>/<label>` under a deployment alias, and by the label itself, as the
//! [`KeyStore`] contract asks. AWS KMS never deletes a key at once but schedules its deletion; a key pending deletion
//! counts as deleted here, and can still be restored in AWS KMS until the waiting period ends.

use crate::{describe, AwsKmsAmbientKeyProvider, MAX_ALIAS_NAME};
use async_trait::async_trait;
use aws_sdk_kms::{
    error::{ProvideErrorMetadata, SdkError},
    primitives::Blob,
    types::{KeyMetadata, KeySpec as AwsKeySpec, KeyState, KeyUsageType, MessageType, SigningAlgorithmSpec, Tag},
    Client,
};
use bc_key_management::adapter::{KeyProviderAdapter as _, KeyRefusal};
use identity_kit::{
    jose::{ecdsa_signature_from_der, ml_dsa_external_mu, Jwk, JwsAlgorithm, KeyType},
    keys::{KeyId, KeySpec, KeyStore, KeyStoreCapabilities, KeyStoreError},
};
use sha2::{Digest as _, Sha256};
use std::future::Future;
use thiserror::Error;

/// The AWS KMS key spec of each algorithm the store signs with. A key of any other spec is reported as unusable, never
/// taken for one of these.
const KEY_SPECS: [(AwsKeySpec, JwsAlgorithm); 5] = [
    (AwsKeySpec::EccNistP256, JwsAlgorithm::ES256),
    (AwsKeySpec::EccNistEdwards25519, JwsAlgorithm::EdDSA),
    (AwsKeySpec::MlDsa44, JwsAlgorithm::MlDsa44),
    (AwsKeySpec::MlDsa65, JwsAlgorithm::MlDsa65),
    (AwsKeySpec::MlDsa87, JwsAlgorithm::MlDsa87),
];
/// AWS KMS signs at most this many bytes of a message it is given whole, which Ed25519 requires.
pub(crate) const MAX_RAW_MESSAGE: usize = 4096;

/// An error reported by AWS KMS, or a request it would refuse.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct AwsKmsError(String);

/// A label a new key is named by, and the alias that names it in AWS KMS.
pub(crate) struct Label {
    pub(crate) name: String,
    pub(crate) alias: String,
}

impl AwsKmsAmbientKeyProvider {
    /// Runs `request` within the deadline, reporting a timeout as a backend error.
    pub(crate) async fn bounded<T>(
        &self,
        request: impl Future<Output = Result<T, KeyStoreError>>,
    ) -> Result<T, KeyStoreError> {
        tokio::time::timeout(self.deadline, Box::pin(request))
            .await
            .unwrap_or_else(|_| {
                Err(KeyStoreError::backend(AwsKmsError(format!(
                    "AWS KMS did not respond within {} seconds",
                    self.deadline.as_secs_f32()
                ))))
            })
    }

    /// The key's metadata, or `None` when it does not exist or is pending deletion.
    pub(crate) async fn metadata(&self, key: &KeyId) -> Result<Option<KeyMetadata>, KeyStoreError> {
        Ok(self
            .described(key)
            .await?
            .filter(|metadata| metadata.key_state() != Some(&KeyState::PendingDeletion)))
    }

    /// The key's metadata in any state, or `None` when it does not exist.
    async fn described(&self, key: &KeyId) -> Result<Option<KeyMetadata>, KeyStoreError> {
        match self
            .client()
            .await
            .describe_key()
            .key_id(self.aws_key_id(key))
            .send()
            .await
        {
            Ok(output) => Ok(output.key_metadata),
            Err(error) if error.code() == Some("NotFoundException") => Ok(None),
            Err(error) => Err(backend(&error)),
        }
    }

    /// The key `key` names right now, by an id that keeps naming it, and the algorithm it signs with. A key ID or key
    /// ARN names itself; a key's spec never changes in AWS KMS, so its algorithm is looked up once. An alias can be
    /// pointed at another key, so it is looked up every time, and the key it names is returned by its ARN.
    async fn resolved(&self, key: &KeyId) -> Result<(KeyId, JwsAlgorithm), KeyStoreError> {
        let cacheable = self.names_one_key(key);
        if let Some(alg) = cacheable
            .then(|| {
                self.algorithms
                    .read()
                    .expect("lock poisoned")
                    .get(key.as_str())
                    .copied()
            })
            .flatten()
        {
            return Ok((key.clone(), alg));
        }
        let metadata = self
            .metadata(key)
            .await?
            .ok_or_else(|| KeyStoreError::NotFound(key.clone()))?;
        let alg = signing_algorithm(&metadata).ok_or_else(|| {
            let reason = match (metadata.key_spec(), metadata.key_usage()) {
                (Some(key_spec), Some(key_usage)) => format!(
                    "AWS KMS key spec {} with usage {} does not sign with a supported algorithm",
                    key_spec.as_str(),
                    key_usage.as_str()
                ),
                _ => "AWS KMS reports no key spec or key usage for it".to_string(),
            };
            KeyStoreError::invalid_key(key.clone(), reason)
        })?;
        let named = if cacheable { key.clone() } else { arn(&metadata) };
        self.algorithms
            .write()
            .expect("lock poisoned")
            .insert(named.as_str().to_string(), alg);
        Ok((named, alg))
    }

    /// The public key of `key` for signing: cached when a key ID or key ARN names it, as fetching it does (and so
    /// creating or adopting the key), otherwise fetched from AWS KMS. An alias can be pointed at another key, so its
    /// public key is never cached: signing resolves it to a key ARN first.
    async fn signing_public_key(&self, key: &KeyId) -> Result<Jwk, KeyStoreError> {
        let cached = self
            .public_keys
            .read()
            .expect("lock poisoned")
            .get(key.as_str())
            .cloned();
        match cached {
            Some(public_key) => Ok(public_key),
            None => self.public_jwk(key).await,
        }
    }

    /// Maps an error of an operation on `key`: an unknown key, or one pending deletion, is `NotFound`.
    async fn key_error<E, R>(&self, key: &KeyId, error: &SdkError<E, R>) -> KeyStoreError
    where
        E: ProvideErrorMetadata + std::error::Error + 'static,
        R: std::fmt::Debug,
    {
        match error.code() {
            Some("NotFoundException") => KeyStoreError::NotFound(key.clone()),
            // AWS KMS reports a key pending deletion, but also one still being imported, as in an invalid state.
            Some("KMSInvalidStateException") if matches!(self.metadata(key).await, Ok(None)) => {
                KeyStoreError::NotFound(key.clone())
            }
            _ => backend(error),
        }
    }

    /// How AWS KMS names `key`: ARNs, key IDs and aliases as they are; any other id is a label, named by its alias.
    fn aws_key_id(&self, key: &KeyId) -> String {
        let id = key.as_str();
        if id.starts_with("arn:") || id.starts_with("alias/") || id.starts_with("mrk-") || is_key_uuid(id) {
            return id.to_string();
        }
        format!("{}{id}", self.alias_prefix())
    }

    /// What every alias that names a label starts with: `alias/<deployment alias>/`, or `alias/` without one.
    fn alias_prefix(&self) -> String {
        match &self.deployment_alias {
            Some(deployment_alias) => format!("alias/{deployment_alias}/"),
            None => "alias/".to_string(),
        }
    }

    /// Whether `key` always names the same key: a key ID or key ARN does, an alias can be pointed at another key.
    fn names_one_key(&self, key: &KeyId) -> bool {
        let id = self.aws_key_id(key);
        !id.starts_with("alias/") && (!id.starts_with("arn:") || !id.contains(":alias/"))
    }

    /// The alias that names a key labelled `label`, if AWS KMS accepts it as an alias name.
    pub(crate) fn alias(&self, label: &str) -> Result<String, KeyRefusal> {
        let alias = self.aws_key_id(&KeyId::new(label));
        let reason = if label.is_empty()
            || !label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || matches!(character, '/' | '_' | '-'))
        {
            "use letters, digits, `/`, `_` and `-`"
        } else if alias == label {
            "it reads as an ARN, key ID or alias, not a label"
        } else if alias.starts_with("alias/aws/") {
            "AWS reserves `alias/aws/`"
        } else if alias.len() > MAX_ALIAS_NAME {
            "an alias name has at most 256 characters"
        } else {
            return Ok(alias);
        };
        Err(KeyRefusal::InvalidLabel(format!(
            "`{label}` can't name an AWS KMS key as `{alias}`: {reason}"
        )))
    }
}

#[async_trait]
impl KeyStore for AwsKmsAmbientKeyProvider {
    fn capabilities(&self) -> KeyStoreCapabilities {
        KeyStoreCapabilities::new(KEY_SPECS.map(|(_, alg)| alg))
            .with_generate()
            .with_delete()
            .remote()
    }

    async fn public_jwk(&self, key: &KeyId) -> Result<Jwk, KeyStoreError> {
        self.bounded(async {
            let (resolved, alg) = self.resolved(key).await?;
            // The public key of an ML-DSA key is read from the key its algorithm was read from, named by its ARN: an
            // alias could be pointed at a key of another parameter set in between.
            let fetched = match alg {
                JwsAlgorithm::MlDsa44 | JwsAlgorithm::MlDsa65 | JwsAlgorithm::MlDsa87 => &resolved,
                _ => key,
            };
            let output = match self
                .client()
                .await
                .get_public_key()
                .key_id(self.aws_key_id(fetched))
                .send()
                .await
            {
                Ok(output) => output,
                Err(error) => return Err(self.key_error(key, &error).await),
            };
            let der = output
                .public_key()
                .ok_or_else(|| KeyStoreError::invalid_key(key.clone(), "AWS KMS returned no public key"))?;
            let key_type = KeyType::for_algorithm(alg).ok_or(KeyStoreError::UnsupportedAlgorithm(alg))?;
            let jwk = Jwk::from_spki_der(key_type, der.as_ref()).map_err(|error| KeyStoreError::InvalidKey {
                key: key.clone(),
                reason: "the public key from AWS KMS does not decode".to_string(),
                source: Some(Box::new(error)),
            })?;
            let jwk = jwk.with_alg(alg.as_str()).with_kid(key.as_str());
            if self.names_one_key(key) {
                self.public_keys
                    .write()
                    .expect("lock poisoned")
                    .insert(key.as_str().to_string(), jwk.clone());
            }
            Ok(jwk)
        })
        .await
    }

    async fn sign(&self, key: &KeyId, alg: JwsAlgorithm, data: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        self.bounded(async {
            let (resolved, key_alg) = self.resolved(key).await?;
            if key_alg != alg {
                return Err(KeyStoreError::AlgorithmMismatch {
                    key: key.clone(),
                    key_alg,
                    requested: alg,
                });
            }
            let mut signing_key = key;

            // ES256 signs a digest, and ML-DSA its external μ, computed here from the public key, so any size works.
            // Ed25519 signs the whole message, and AWS KMS accepts at most 4096 bytes of it; its prehashed variant
            // (Ed25519ph) is a different algorithm from JOSE's EdDSA.
            let (message, message_type, algorithm) = match alg {
                JwsAlgorithm::ES256 => (
                    Sha256::digest(data).to_vec(),
                    MessageType::Digest,
                    SigningAlgorithmSpec::EcdsaSha256,
                ),
                JwsAlgorithm::EdDSA if data.len() > MAX_RAW_MESSAGE => {
                    return Err(KeyStoreError::backend(AwsKmsError(format!(
                        "AWS KMS signs at most {MAX_RAW_MESSAGE} bytes with Ed25519; this signing input has {} bytes",
                        data.len()
                    ))));
                }
                JwsAlgorithm::EdDSA => (data.to_vec(), MessageType::Raw, SigningAlgorithmSpec::Ed25519Sha512),
                JwsAlgorithm::MlDsa44 | JwsAlgorithm::MlDsa65 | JwsAlgorithm::MlDsa87 => {
                    // AWS KMS signs the μ as it is given. Only the key it was computed for signs it validly, so that
                    // key is named by its ARN from here on: an alias could be pointed at another key in between.
                    signing_key = &resolved;
                    let public_key = self.signing_public_key(signing_key).await?;
                    let mu = ml_dsa_external_mu(&public_key, data).map_err(|error| KeyStoreError::InvalidKey {
                        key: key.clone(),
                        reason: "the public key from AWS KMS is no ML-DSA key".to_string(),
                        source: Some(Box::new(error)),
                    })?;
                    (
                        mu.to_vec(),
                        MessageType::ExternalMu,
                        SigningAlgorithmSpec::MlDsaShake256,
                    )
                }
                alg => return Err(KeyStoreError::UnsupportedAlgorithm(alg)),
            };

            let output = match self
                .client()
                .await
                .sign()
                .key_id(self.aws_key_id(signing_key))
                .message(Blob::new(message))
                .message_type(message_type)
                .signing_algorithm(algorithm)
                .send()
                .await
            {
                Ok(output) => output,
                Err(error) => return Err(self.key_error(key, &error).await),
            };
            let signature = output
                .signature()
                .ok_or_else(|| KeyStoreError::backend(AwsKmsError("AWS KMS returned no signature".to_string())))?;

            match alg {
                // AWS KMS returns ECDSA signatures DER-encoded; JWS wants raw `r || s`.
                JwsAlgorithm::ES256 => {
                    ecdsa_signature_from_der(alg, signature.as_ref()).map_err(KeyStoreError::backend)
                }
                _ => Ok(signature.as_ref().to_vec()),
            }
        })
        .await
    }

    async fn exists(&self, key: &KeyId) -> Result<bool, KeyStoreError> {
        self.bounded(async { Ok(self.metadata(key).await?.is_some()) }).await
    }

    /// A labelled key is named by its label, as the [`KeyStore`] contract asks, any other by its ARN.
    async fn generate(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        let label = spec.label.clone();
        let key = self.create_key(spec).await?;
        Ok(label.map_or(key, KeyId::new))
    }

    /// Schedules the key's deletion and frees every label that still names it, so that it can name another key.
    /// Aliases outside this provider's labels, which a deployment's IAM policy may not let it delete, are left. A key
    /// already pending deletion still has its labels when an earlier delete failed to free them.
    async fn delete(&self, key: &KeyId) -> Result<(), KeyStoreError> {
        self.bounded(async {
            let metadata = self
                .described(key)
                .await?
                .ok_or_else(|| KeyStoreError::NotFound(key.clone()))?;
            let client = self.client().await;
            let pending = metadata.key_state() == Some(&KeyState::PendingDeletion);
            if !pending {
                client
                    .schedule_key_deletion()
                    .key_id(metadata.key_id())
                    .send()
                    .await
                    .map_err(|error| backend(&error))?;
            }

            let prefix = self.alias_prefix();
            let labels: Vec<String> = client
                .list_aliases()
                .key_id(metadata.key_id())
                .into_paginator()
                .items()
                .send()
                .try_collect()
                .await
                .map_err(|error| backend(&error))?
                .into_iter()
                .filter_map(|alias| alias.alias_name)
                .filter(|alias| alias.starts_with(&prefix))
                .collect();
            for alias in &labels {
                match client.delete_alias().alias_name(alias).send().await {
                    Err(error) if error.code() != Some("NotFoundException") => return Err(backend(&error)),
                    _ => {}
                }
            }
            if pending && labels.is_empty() {
                return Err(KeyStoreError::NotFound(key.clone()));
            }

            self.algorithms.write().expect("lock poisoned").remove(key.as_str());
            self.public_keys.write().expect("lock poisoned").remove(key.as_str());
            Ok(())
        })
        .await
    }
}

/// The AWS KMS key spec for `spec`, if the store creates such keys.
pub(crate) fn aws_key_spec(spec: &KeySpec) -> Result<AwsKeySpec, KeyStoreError> {
    spec.validate()?;
    KEY_SPECS
        .into_iter()
        .find(|(_, alg)| *alg == spec.alg)
        .map(|(key_spec, _)| key_spec)
        .ok_or(KeyStoreError::UnsupportedAlgorithm(spec.alg))
}

/// Creates a key and names it by its label, returning its ARN. See
/// [`KeyProviderAdapter::create_key`](bc_key_management::adapter::KeyProviderAdapter::create_key) for what happens when it
/// can't be named.
pub(crate) async fn create_named_key(
    client: Client,
    key_spec: AwsKeySpec,
    tags: Vec<Tag>,
    label: Option<Label>,
) -> Result<KeyId, KeyStoreError> {
    let created = client
        .create_key()
        .key_usage(KeyUsageType::SignVerify)
        .key_spec(key_spec)
        .set_tags((!tags.is_empty()).then_some(tags))
        .send()
        .await
        .map_err(|error| backend(&error))?;
    let metadata = created
        .key_metadata()
        .ok_or_else(|| KeyStoreError::backend(AwsKmsError("AWS KMS returned no key metadata".to_string())))?;
    let key = arn(metadata);

    let Some(Label { name, alias }) = label else {
        return Ok(key);
    };
    let Err(error) = client
        .create_alias()
        .alias_name(&alias)
        .target_key_id(metadata.key_id())
        .send()
        .await
    else {
        return Ok(key);
    };

    // AWS KMS may have created the alias although it answered with an error, such as when its response was lost.
    let named = match client.describe_key().key_id(&alias).send().await {
        Ok(output) => output.key_metadata.map(|named| named.key_id),
        Err(lookup) if lookup.code() == Some("NotFoundException") => None,
        Err(lookup) => {
            return Err(KeyStoreError::backend(AwsKmsError(format!(
                "AWS KMS created key {key} but could not tell whether `{name}` names it ({}, then {}); the key is kept",
                describe(&error),
                describe(&lookup)
            ))));
        }
    };
    if named.as_deref() == Some(metadata.key_id()) {
        return Ok(key);
    }

    // Don't leave a key behind that nothing names. Its label, if taken, names another key and stays.
    if let Err(rollback) = client.schedule_key_deletion().key_id(key.as_str()).send().await {
        return Err(KeyStoreError::backend(AwsKmsError(format!(
            "AWS KMS created key {key} but could not name it `{name}` ({}) nor schedule its deletion ({})",
            describe(&error),
            describe(&rollback)
        ))));
    }
    match named {
        Some(_) => Err(KeyStoreError::AlreadyExists(KeyId::new(name))),
        None => Err(backend(&error)),
    }
}

/// The id that names the key for good: its ARN, or its key ID when AWS KMS reports no ARN.
pub(crate) fn arn(metadata: &KeyMetadata) -> KeyId {
    KeyId::new(metadata.arn().unwrap_or(metadata.key_id()))
}

fn is_key_uuid(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// The JWS algorithm a key signs with, if this store supports it.
pub(super) fn signing_algorithm(metadata: &KeyMetadata) -> Option<JwsAlgorithm> {
    if metadata.key_usage() != Some(&KeyUsageType::SignVerify) {
        return None;
    }
    let key_spec = metadata.key_spec()?;
    KEY_SPECS
        .into_iter()
        .find(|(spec, _)| spec == key_spec)
        .map(|(_, alg)| alg)
}

fn backend<E, R>(error: &SdkError<E, R>) -> KeyStoreError
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
    R: std::fmt::Debug,
{
    KeyStoreError::backend(AwsKmsError(describe(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_kms::FakeKms;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use identity_kit::jose::{DefaultVerifier, JwsVerifier as _};
    use identity_kit::keys::testsuite;
    use serde_json::json;
    use std::time::Duration;

    #[tokio::test]
    async fn passes_the_identity_kit_key_store_suite() {
        let kms = FakeKms::start().await;

        testsuite::run(&kms.provider()).await;
    }

    #[tokio::test]
    async fn signs_es256_input_larger_than_aws_accepts_whole() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();

        let signature = store.sign(&key, JwsAlgorithm::ES256, &[7; 10_000]).await.unwrap();

        assert_eq!(signature.len(), 64);
    }

    #[tokio::test]
    async fn refuses_ed25519_input_larger_than_aws_accepts() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store
            .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
            .await
            .unwrap();

        let error = store.sign(&key, JwsAlgorithm::EdDSA, &[7; 5_000]).await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "key store backend error: AWS KMS signs at most 4096 bytes with Ed25519; this signing input has 5000 bytes"
        );
    }

    fn ml_dsa_65() -> KeySpec {
        KeySpec::new(KeyType::Akp, JwsAlgorithm::MlDsa65)
    }

    #[test]
    fn ml_dsa_key_specs_map_to_their_algorithms() {
        let created = [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87]
            .map(|alg| aws_key_spec(&KeySpec::new(KeyType::Akp, alg)).unwrap());
        let described = [AwsKeySpec::MlDsa44, AwsKeySpec::MlDsa65, AwsKeySpec::MlDsa87].map(|key_spec| {
            signing_algorithm(
                &KeyMetadata::builder()
                    .key_id("key")
                    .key_spec(key_spec)
                    .key_usage(KeyUsageType::SignVerify)
                    .build()
                    .unwrap(),
            )
        });

        assert_eq!(created, [AwsKeySpec::MlDsa44, AwsKeySpec::MlDsa65, AwsKeySpec::MlDsa87]);
        assert_eq!(
            described,
            [
                Some(JwsAlgorithm::MlDsa44),
                Some(JwsAlgorithm::MlDsa65),
                Some(JwsAlgorithm::MlDsa87)
            ]
        );
    }

    #[tokio::test]
    async fn ml_dsa_signs_external_mu() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store.generate(ml_dsa_65()).await.unwrap();
        let public_key = store.public_jwk(&key).await.unwrap();

        let signature = store.sign(&key, JwsAlgorithm::MlDsa65, b"signing input").await.unwrap();

        let mu = ml_dsa_external_mu(&public_key, b"signing input").unwrap();
        let [request] = &kms.requests("Sign").await[..] else {
            panic!("expected one Sign request");
        };
        assert_eq!(
            (
                &request["MessageType"],
                &request["SigningAlgorithm"],
                &request["Message"]
            ),
            (
                &json!("EXTERNAL_MU"),
                &json!("ML_DSA_SHAKE_256"),
                &json!(STANDARD.encode(mu))
            )
        );
        assert!(DefaultVerifier
            .verify(JwsAlgorithm::MlDsa65, b"signing input", &signature, &public_key)
            .is_ok());
    }

    #[tokio::test]
    async fn a_message_over_4096_bytes_signs_with_ml_dsa() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store.generate(ml_dsa_65()).await.unwrap();
        let message = [7; MAX_RAW_MESSAGE + 1];

        let signature = store.sign(&key, JwsAlgorithm::MlDsa65, &message).await.unwrap();

        let public_key = store.public_jwk(&key).await.unwrap();
        assert!(DefaultVerifier
            .verify(JwsAlgorithm::MlDsa65, &message, &signature, &public_key)
            .is_ok());
    }

    #[tokio::test]
    async fn ml_dsa_signs_with_the_public_key_fetched_before() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store.generate(ml_dsa_65()).await.unwrap();
        store.public_jwk(&key).await.unwrap(); // as creating or adopting the key does

        store.sign(&key, JwsAlgorithm::MlDsa65, b"signing input").await.unwrap();

        assert_eq!(kms.requests("GetPublicKey").await.len(), 1);
    }

    #[tokio::test]
    async fn ml_dsa_signs_with_the_key_its_mu_was_computed_for() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let label = store.generate(ml_dsa_65().with_label("issuer")).await.unwrap();
        let named = store.public_jwk(&label).await.unwrap();
        let other = store.generate(ml_dsa_65()).await.unwrap();
        // The alias is pointed at another key while the public key of the one it named is on its way.
        let fetched = kms.requests("GetPublicKey").await.len();
        kms.delay("GetPublicKey", Duration::from_millis(200));
        let retargeted = async {
            kms.answered("GetPublicKey", fetched + 1).await;
            kms.point_alias("alias/issuer", other.as_str());
        };

        let (signature, ()) = tokio::join!(store.sign(&label, JwsAlgorithm::MlDsa65, b"signing input"), retargeted);

        assert!(DefaultVerifier
            .verify(JwsAlgorithm::MlDsa65, b"signing input", &signature.unwrap(), &named)
            .is_ok());
    }

    #[tokio::test]
    async fn ml_dsa_signs_with_a_labelled_key_without_fetching_its_public_key_again() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let label = store.generate(ml_dsa_65().with_label("issuer")).await.unwrap();

        store
            .sign(&label, JwsAlgorithm::MlDsa65, b"signing input")
            .await
            .unwrap();
        store
            .sign(&label, JwsAlgorithm::MlDsa65, b"signing input")
            .await
            .unwrap();

        assert_eq!(kms.requests("GetPublicKey").await.len(), 1);
    }

    #[tokio::test]
    async fn ml_dsa_signs_with_the_key_an_alias_now_points_at() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let label = store.generate(ml_dsa_65().with_label("issuer")).await.unwrap();
        store
            .sign(&label, JwsAlgorithm::MlDsa65, b"signing input")
            .await
            .unwrap();
        let other = store.generate(ml_dsa_65()).await.unwrap();
        kms.point_alias("alias/issuer", other.as_str());

        let signature = store
            .sign(&label, JwsAlgorithm::MlDsa65, b"signing input")
            .await
            .unwrap();

        let public_key = store.public_jwk(&other).await.unwrap();
        assert!(DefaultVerifier
            .verify(JwsAlgorithm::MlDsa65, b"signing input", &signature, &public_key)
            .is_ok());
    }

    #[tokio::test]
    async fn ml_dsa_public_key_is_read_from_spki() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store.generate(ml_dsa_65()).await.unwrap();

        let public_key = store.public_jwk(&key).await.unwrap();

        assert_eq!((public_key.kty(), public_key.alg()), ("AKP", Some("ML-DSA-65")));
    }

    #[tokio::test]
    async fn ml_dsa_public_key_is_the_one_of_the_key_its_algorithm_was_read_from() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let label = store.generate(ml_dsa_65().with_label("issuer")).await.unwrap();
        let named = store.public_jwk(&label).await.unwrap();
        let other = store
            .generate(KeySpec::new(KeyType::Akp, JwsAlgorithm::MlDsa44))
            .await
            .unwrap();
        // The alias is pointed at a key of another parameter set while the description of the one it named is on its
        // way.
        let described = kms.requests("DescribeKey").await.len();
        kms.delay("DescribeKey", Duration::from_millis(200));
        let retargeted = async {
            kms.answered("DescribeKey", described + 1).await;
            kms.point_alias("alias/issuer", other.as_str());
        };

        let (public_key, ()) = tokio::join!(store.public_jwk(&label), retargeted);

        assert_eq!(public_key.unwrap(), named);
    }

    #[tokio::test]
    async fn deletes_the_new_key_when_its_label_cannot_be_given() {
        let kms = FakeKms::start().await;
        kms.refuse("CreateAlias");

        let _ = kms
            .provider()
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("issuer"))
            .await;

        assert_eq!(kms.key_states(), ["PendingDeletion"]);
    }

    #[tokio::test]
    async fn names_the_key_it_could_neither_label_nor_delete() {
        let kms = FakeKms::start().await;
        kms.refuse("CreateAlias");
        kms.refuse("ScheduleKeyDeletion");

        let error = kms
            .provider()
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("issuer"))
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "key store backend error: AWS KMS created key \
             arn:aws:kms:eu-central-1:123456789012:key/00000000-0000-0000-0000-000000000001 but could not name it \
             `issuer` (LimitExceededException: rejected by the fake) nor schedule its deletion \
             (LimitExceededException: rejected by the fake)"
        );
    }

    #[tokio::test]
    async fn finishes_creating_a_key_after_the_deadline() {
        let kms = FakeKms::start().await;
        kms.delay("CreateKey", Duration::from_millis(200));
        let store = kms.provider().with_deadline(Duration::from_millis(50));

        let result = store.generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256)).await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn signs_with_the_key_an_alias_now_points_at() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let label = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("issuer"))
            .await
            .unwrap();
        store.public_jwk(&label).await.unwrap();
        let ed25519 = store
            .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
            .await
            .unwrap();
        kms.point_alias("alias/issuer", ed25519.as_str());

        let result = store.sign(&label, JwsAlgorithm::EdDSA, b"data").await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn frees_a_label_an_earlier_delete_left_taken() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label("issuer"))
            .await
            .unwrap();
        kms.refuse("DeleteAlias");
        store.delete(&key).await.unwrap_err();
        kms.allow("DeleteAlias");

        let result = store.delete(&key).await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn reports_a_key_deleted_outside_the_store_as_not_found() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        kms.set_key_state(key.as_str(), "PendingDeletion");

        let error = store.sign(&key, JwsAlgorithm::ES256, b"data").await.unwrap_err();

        assert_eq!(error.to_string(), format!("key `{key}` not found"));
    }

    #[tokio::test]
    async fn reports_a_disabled_key_as_a_backend_error() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        kms.set_key_state(key.as_str(), "Disabled");

        let error = store.sign(&key, JwsAlgorithm::ES256, b"data").await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "key store backend error: DisabledException: rejected by the fake"
        );
    }

    #[tokio::test]
    async fn an_unknown_key_spec_is_reported() {
        let kms = FakeKms::start().await;
        let key = KeyId::new(kms.add_rsa_key());

        let error = kms.provider().public_jwk(&key).await.unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "key `{key}` is unusable: AWS KMS key spec RSA_2048 with usage SIGN_VERIFY does not sign with a \
                 supported algorithm"
            )
        );
    }

    const FIRST_KEY: &str = "00000000-0000-0000-0000-000000000001";

    fn first_key_arn() -> KeyId {
        KeyId::new(format!("arn:aws:kms:eu-central-1:123456789012:key/{FIRST_KEY}"))
    }

    fn es256() -> KeySpec {
        KeySpec::new(KeyType::P256, JwsAlgorithm::ES256)
    }

    fn eridani() -> AwsKmsAmbientKeyProvider {
        AwsKmsAmbientKeyProvider::new()
            .with_deployment_alias("eridani")
            .unwrap()
    }

    #[tokio::test]
    async fn creates_a_labelled_key_for_the_kms_under_its_arn() {
        let kms = FakeKms::start().await;

        let key = kms.provider().create_key(es256().with_label("issuer")).await.unwrap();

        assert_eq!(key, first_key_arn());
    }

    #[tokio::test]
    async fn adopts_a_labelled_key_by_its_arn() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        store.generate(es256().with_label("issuer")).await.unwrap();

        let key = store.find_key("issuer").await.unwrap();

        assert_eq!(key, Some(first_key_arn()));
    }

    #[tokio::test]
    async fn names_the_key_although_the_caller_gives_up() {
        let kms = FakeKms::start().await;
        kms.delay("CreateKey", Duration::from_millis(200));
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            kms.provider().create_key(es256().with_label("issuer")),
        )
        .await;

        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(kms.alias_target("alias/issuer").as_deref(), Some(FIRST_KEY));
    }

    #[tokio::test]
    async fn tags_a_key_with_the_deployment_alias() {
        let kms = FakeKms::start().await;
        let store = kms.provider().with_deployment_alias("eridani").unwrap();

        let key = store.create_key(es256()).await.unwrap();

        assert_eq!(
            kms.tags(key.as_str()),
            [("unitrust-alias".to_string(), "eridani".to_string())]
        );
    }

    #[tokio::test]
    async fn does_not_tag_a_key_without_a_deployment_alias() {
        let kms = FakeKms::start().await;

        let key = kms.provider().create_key(es256()).await.unwrap();

        assert!(kms.tags(key.as_str()).is_empty());
    }

    #[tokio::test]
    async fn names_a_labelled_key_under_the_deployment_alias() {
        let kms = FakeKms::start().await;
        let store = kms.provider().with_deployment_alias("eridani").unwrap();

        store.create_key(es256().with_label("issuer")).await.unwrap();

        assert_eq!(kms.alias_target("alias/eridani/issuer").as_deref(), Some(FIRST_KEY));
    }

    #[test]
    fn names_a_label_by_its_alias_under_the_deployment_alias() {
        assert_eq!(eridani().aws_key_id(&KeyId::new("issuer")), "alias/eridani/issuer");
    }

    #[test]
    fn names_a_label_starting_with_aws_under_the_deployment_alias() {
        assert_eq!(
            eridani().alias("aws/issuer"),
            Ok("alias/eridani/aws/issuer".to_string())
        );
    }

    #[test]
    fn refuses_a_label_too_long_for_an_alias_under_the_deployment_alias() {
        // `alias/eridani/` and 243 characters make 257, one more than an alias name may have.
        let label = "a".repeat(243);

        assert!(matches!(eridani().alias(&label), Err(KeyRefusal::InvalidLabel(_))));
    }

    #[test]
    fn refuses_ed25519_keys_for_credentials() {
        let refusal = AwsKmsAmbientKeyProvider::new().check_spec(&KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA));

        assert!(matches!(refusal, Err(KeyRefusal::AlgorithmRefused(_))));
    }

    #[tokio::test]
    async fn deletes_the_new_key_when_its_label_names_another_key() {
        let kms = FakeKms::start().await;
        kms.take_on_create("alias/issuer");

        let _ = kms.provider().create_key(es256().with_label("issuer")).await;

        assert_eq!(kms.key_states(), ["Enabled", "PendingDeletion"]);
    }

    #[tokio::test]
    async fn discards_a_key_without_its_label_when_the_label_names_another_key() {
        let kms = FakeKms::start().await;
        kms.take_on_create("alias/issuer");

        let _ = kms.provider().create_key(es256().with_label("issuer")).await;

        assert_eq!(kms.alias_target("alias/issuer").as_deref(), Some(FIRST_KEY));
    }

    #[tokio::test]
    async fn frees_the_label_of_a_discarded_key() {
        let kms = FakeKms::start().await;
        let store = kms.provider();
        let key = store.create_key(es256().with_label("issuer")).await.unwrap();

        store.delete(&key).await.unwrap();

        assert_eq!(kms.alias_target("alias/issuer"), None);
    }

    #[tokio::test]
    async fn leaves_an_alias_outside_its_labels_when_deleting_a_key() {
        let kms = FakeKms::start().await;
        let store = kms.provider().with_deployment_alias("eridani").unwrap();
        let key = store.create_key(es256().with_label("issuer")).await.unwrap();
        kms.point_alias("alias/operator", key.as_str());

        store.delete(&key).await.unwrap();

        assert_eq!(kms.alias_target("alias/operator").as_deref(), Some(FIRST_KEY));
    }

    #[tokio::test]
    async fn finds_no_key_for_a_label_that_cannot_be_an_alias() {
        let kms = FakeKms::start().await;

        let key = kms.provider().find_key("my issuer").await.unwrap();

        assert_eq!(key, None);
    }

    #[tokio::test]
    async fn keeps_a_key_it_cannot_tell_its_label_names() {
        let kms = FakeKms::start().await;
        kms.refuse("CreateAlias");
        kms.refuse_once_created("DescribeKey");

        let _ = kms.provider().create_key(es256().with_label("issuer")).await;

        assert_eq!(kms.key_states(), ["Enabled"]);
    }

    #[tokio::test]
    async fn keeps_a_key_whose_label_was_given_although_aws_answered_with_an_error() {
        let kms = FakeKms::start().await;
        kms.lose_responses("CreateAlias");

        let key = kms.provider().create_key(es256().with_label("issuer")).await;

        assert_eq!(key.ok(), Some(first_key_arn()));
    }

    #[test]
    fn names_a_label_by_its_alias() {
        assert_eq!(
            AwsKmsAmbientKeyProvider::new().aws_key_id(&KeyId::new("issuer")),
            "alias/issuer"
        );
    }

    #[test]
    fn passes_a_key_id_to_aws_as_it_is() {
        let key_id = "1234abcd-12ab-34cd-56ef-1234567890ab";

        assert_eq!(AwsKmsAmbientKeyProvider::new().aws_key_id(&KeyId::new(key_id)), key_id);
    }

    /// The context derives a key's ID from `key_identity`: for AWS KMS the id itself, which is the key ARN for every
    /// key the provider creates or finds (`first_key_arn`), never a version or an alias of it.
    #[test]
    fn names_a_key_by_the_id_it_is_given() {
        let provider = AwsKmsAmbientKeyProvider::new();

        for id in [
            "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "1234abcd-12ab-34cd-56ef-1234567890ab",
            "alias/issuer",
        ] {
            assert_eq!(provider.key_identity(&KeyId::new(id)), id);
        }
    }

    #[test]
    fn passes_an_alias_to_aws_as_it_is() {
        assert_eq!(
            AwsKmsAmbientKeyProvider::new().aws_key_id(&KeyId::new("alias/issuer")),
            "alias/issuer"
        );
    }

    #[test]
    fn refuses_a_key_id_as_a_label() {
        let refusal = AwsKmsAmbientKeyProvider::new().alias("1234abcd-12ab-34cd-56ef-1234567890ab");

        assert_eq!(
            refusal,
            Err(KeyRefusal::InvalidLabel(
                "`1234abcd-12ab-34cd-56ef-1234567890ab` can't name an AWS KMS key as \
                 `1234abcd-12ab-34cd-56ef-1234567890ab`: it reads as an ARN, key ID or alias, not a label"
                    .to_string()
            ))
        );
    }

    #[test]
    fn refuses_an_alias_aws_reserves_as_a_label() {
        let refusal = AwsKmsAmbientKeyProvider::new().alias("aws/reserved");

        assert_eq!(
            refusal,
            Err(KeyRefusal::InvalidLabel(
                "`aws/reserved` can't name an AWS KMS key as `alias/aws/reserved`: AWS reserves `alias/aws/`"
                    .to_string()
            ))
        );
    }
}
