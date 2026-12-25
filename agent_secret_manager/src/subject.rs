use crate::key_store::issuer_keys;
use crate::stronghold_key_store;
use agent_shared::config::SupportedDidMethod;
use anyhow::{anyhow, bail};
use async_trait::async_trait;
use identity_kit::{
    did::{Did, DidDocument, DidUrl, VerificationRelationship},
    jose::{Jwk, JwsAlgorithm, Signer},
    keys::{KeyId, KeySigner, KeyStore},
    methods::{jwk::DidJwk, key::DidKey, web::DidWeb, web::ReqwestClient},
    resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole},
};
use jsonwebtoken::Algorithm;
use oid4vc_core::{authentication::sign::ExternalSign, Sign, Verify};
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

/// Responsible for signing and verifying data.
///
/// A verification method signs with the configured issuer key of its algorithm, unless it has a key of its own, such
/// as a KMS key (see [`Subject::set_method_key`]).
pub struct Subject {
    /// Holds the configured issuer keys.
    pub key_store: Arc<dyn KeyStore>,
    pub verification_method_ids: Arc<Mutex<HashMap<StorageKey, DidUrl>>>,
    /// Resolves `did:key`, `did:jwk` and `did:web`.
    pub key_resolver: identity_kit::resolver::Resolver,
    /// The keys of the verification methods that don't sign with a configured issuer key.
    method_keys: Mutex<HashMap<DidUrl, MethodKey>>,
    /// Notified whenever an available key fails to sign.
    key_failures: Arc<Notify>,
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subject")
            .field("verification_method_ids", &self.verification_method_ids)
            .field("key_resolver", &self.key_resolver)
            .field("method_keys", &self.method_keys)
            .finish_non_exhaustive()
    }
}

/// The key of a verification method that doesn't sign with a configured issuer key, such as a KMS key. Whatever the
/// key's state, nothing else signs for the method: signatures for it only verify with its own key.
#[derive(Debug, Clone)]
pub enum MethodKey {
    /// Signs for the method. It isn't checked before it signs, so a key deleted or disabled in its provider stays
    /// available until it fails to sign.
    Available(Box<KeySigner<Arc<dyn KeyStore>>>),
    /// Can't sign for the method now, for the given reason, but may again once it is loaded again, such as a key whose
    /// provider can't be reached or that failed the last time it signed.
    Unavailable(String),
    /// Can't sign for the method anymore, for the given reason, such as a key deleted from its provider.
    Gone(String),
}

/// The resolver for `did:key`, `did:jwk` and `did:web`, which fetches `did:web` documents with IdentityKit's hardened
/// HTTP client. With the `allow-localhost` feature, that client may also fetch them from the local network over plain
/// `http`, like the agent's other outbound requests; see
/// `docs/adr/0002-allow-localhost-http-fallback-for-local-testing.md`.
fn key_resolver() -> identity_kit::resolver::Resolver {
    #[cfg(not(feature = "allow-localhost"))]
    let client = ReqwestClient::new();
    #[cfg(feature = "allow-localhost")]
    let client = local_network_client();

    resolver_with(client.expect("Failed to initialize the HTTP client for `did:web`"))
}

/// IdentityKit's HTTP client, which may also reach the local network over plain `http`.
#[cfg(any(feature = "allow-localhost", feature = "test_utils"))]
fn local_network_client() -> Result<ReqwestClient, identity_kit::methods::web::HttpError> {
    ReqwestClient::builder()
        .dangerous_allow_loopback()
        .dangerous_allow_private_network()
        .build()
}

fn resolver_with(client: ReqwestClient) -> identity_kit::resolver::Resolver {
    identity_kit::resolver::Resolver::builder()
        .with(DidKey::new())
        .with(DidJwk)
        .with(DidWeb::new(client))
        .build()
}

/// The configured issuer key that signs with `alg`.
fn issuer_key(alg: JwsAlgorithm) -> anyhow::Result<KeyId> {
    issuer_keys()
        .into_iter()
        .find_map(|(key, key_alg)| (key_alg == alg).then_some(key))
        .ok_or_else(|| anyhow!("No issuer key signs with {alg}"))
}

impl Subject {
    /// Create a new Subject.
    pub async fn new() -> Self {
        Self {
            key_store: Arc::new(stronghold_key_store().await),
            verification_method_ids: Arc::new(Mutex::new(HashMap::new())),
            key_resolver: key_resolver(),
            method_keys: Mutex::default(),
            key_failures: Arc::default(),
        }
    }

    /// IdentityKit's signer with the configured issuer key for `alg`.
    pub async fn issuer_signer(&self, alg: JwsAlgorithm) -> anyhow::Result<KeySigner<Arc<dyn KeyStore>>> {
        Ok(KeySigner::new(Arc::clone(&self.key_store), issuer_key(alg)?, alg).await?)
    }

    /// Gives `method` its own key from now on, instead of the configured issuer key. Only an available key signs.
    pub async fn set_method_key(&self, method: DidUrl, key: MethodKey) {
        self.method_keys.lock().await.insert(method, key);
    }

    /// Forgets the key of every method `keep` refuses, so that it signs with the configured issuer key again.
    pub async fn retain_method_keys(&self, keep: impl Fn(&DidUrl) -> bool) {
        self.method_keys.lock().await.retain(|method, _| keep(method));
    }

    /// The key of `method`, or `None` when it signs with the configured issuer key.
    pub async fn method_key(&self, method: &DidUrl) -> Option<MethodKey> {
        self.method_keys.lock().await.get(method).cloned()
    }

    /// Notified whenever an available key fails to sign and becomes [`MethodKey::Unavailable`]. A failure while nobody
    /// waits is kept for the next wait, so none is missed.
    pub fn key_failures(&self) -> Arc<Notify> {
        Arc::clone(&self.key_failures)
    }

    /// Signs `message` for the verification method `method`: with its own key if it has one, else with the configured
    /// issuer key for `alg`.
    ///
    /// # Errors
    ///
    /// Fails, naming `method`, when its key isn't available or fails to sign; then nothing else signs for it. A key that
    /// fails to sign becomes [`MethodKey::Unavailable`], naming the failure, and [`Subject::key_failures`] is notified.
    pub async fn sign_for_method(&self, method: &DidUrl, alg: JwsAlgorithm, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        let key = self.method_keys.lock().await.get(method).cloned();
        let signer = match key {
            None => return Ok(self.issuer_signer(alg).await?.sign(message).await?),
            Some(MethodKey::Unavailable(reason) | MethodKey::Gone(reason)) => {
                bail!("The key of `{method}` can't sign: {reason}")
            }
            Some(MethodKey::Available(signer)) => signer,
        };

        let error = match signer.sign(message).await {
            Ok(signature) => return Ok(signature),
            Err(error) => error,
        };
        if let Some(key @ MethodKey::Available(_)) = self.method_keys.lock().await.get_mut(method) {
            *key = MethodKey::Unavailable(format!("it failed to sign: {error}"));
            self.key_failures.notify_one();
        }
        bail!("The key `{}` of `{method}` can't sign: {error}", signer.key_id())
    }

    pub async fn get_public_key(&self, key_id: KeyId) -> anyhow::Result<Jwk> {
        Ok(self.key_store.public_jwk(&key_id).await?)
    }

    pub async fn insert_verification_method_id(
        &self,
        key: StorageKey,
        verification_method_id: DidUrl,
    ) -> anyhow::Result<()> {
        self.verification_method_ids
            .lock()
            .await
            .insert(key, verification_method_id);
        Ok(())
    }

    /// Points the signing cache of `did_method` at `methods`, the verification method that signs for each algorithm.
    /// Algorithms not in `methods` have no method for `did_method` anymore, so `methods` covers every document of
    /// `did_method`, not only one.
    pub async fn set_signing_methods(
        &self,
        did_method: SupportedDidMethod,
        methods: impl IntoIterator<Item = (JwsAlgorithm, DidUrl)>,
    ) {
        let mut cache = self.verification_method_ids.lock().await;
        cache.retain(|key, _| key.did_method != did_method);
        for (alg, method) in methods {
            cache.insert(StorageKey::new(did_method, alg), method);
        }
    }

    pub async fn get_verification_method_id(&self, key: StorageKey) -> Option<DidUrl> {
        self.verification_method_ids.lock().await.get(&key).cloned()
    }

    /// Resolves the DID document of `did`.
    pub async fn resolve_document(&self, did: &Did) -> anyhow::Result<DidDocument> {
        self.key_resolver
            .resolve(did)
            .await
            .map_err(|err| anyhow!("Failed to resolve DID Document for DID: `{did}`, error: {err}"))?
            .document
            .ok_or_else(|| anyhow!("Failed to resolve DID Document for DID: `{did}`"))
    }

    /// Resolves the public key for a given DID URL, whatever the DID document lists it for.
    pub async fn resolve_public_key(&self, did_url: &str) -> anyhow::Result<Jwk> {
        self.resolve_public_key_for(did_url, None).await
    }

    async fn resolve_public_key_for(
        &self,
        did_url: &str,
        relationship: Option<VerificationRelationship>,
    ) -> anyhow::Result<Jwk> {
        let did_url = DidUrl::parse(did_url).map_err(|err| anyhow!("Failed to parse DID URL: {err}"))?;

        self.resolve_verification_method_key(&did_url, relationship).await
    }

    /// Resolves the public key of the verification method `did_url`, which must be usable for `relationship` when one
    /// is given.
    async fn resolve_verification_method_key(
        &self,
        did_url: &DidUrl,
        relationship: Option<VerificationRelationship>,
    ) -> anyhow::Result<Jwk> {
        self.key_resolver
            .resolve_public_key(did_url, relationship)
            .await
            .map_err(|err| anyhow!("Failed to resolve public key for DID URL: `{did_url}`, error: {err}"))
    }
}

#[async_trait]
impl KeyResolver for Subject {
    async fn resolve_key(&self, key: &KeyReference, role: KeyRole) -> Result<Jwk, KeyResolutionError> {
        let KeyReference::DidUrl(did_url) = key else {
            return Err(KeyResolutionError::unsupported(key));
        };

        self.resolve_verification_method_key(did_url, Some(role.relationship()))
            .await
            .map_err(KeyResolutionError::msg)
    }
}

/// This module contains implementations for `Subject` for testing purposes.
/// It is only available when the `test_utils` feature is enabled.
#[cfg(feature = "test_utils")]
mod default_subject {
    use super::*;

    impl Subject {
        const DID_KEY_ES256_VERIFICATION_METHOD_ID: &str = "did:key:zDnaeRwT4g6AZCHzxvNL7DLjqTaT88am4XR6TUGrKr6DXj6Tz#zDnaeRwT4g6AZCHzxvNL7DLjqTaT88am4XR6TUGrKr6DXj6Tz";
        const DID_KEY_EDDSA_VERIFICATION_METHOD_ID: &str =
            "did:key:z6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt#z6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt";
        const DID_JWK_ES256_VERIFICATION_METHOD_ID: &str =
            "did:jwk:eyJhbGciOiJFUzI1NiIsImNydiI6IlAtMjU2Iiwia2lkIjoib09ZMmRNVlU3R0s1YWwxcTdFQXh1b1lsb3hNUWx2NVpOWk9hdGlVWFFIZyIsImt0eSI6IkVDIiwieCI6IkZtazEzZ08yU0dMYnVYZUwyNHFKUEhDTm5jbkk2bEJ1NlpRTDJFVlp2NEUiLCJ5IjoiZnoyS3ZNaHVmelVwTWVMOS1LMnJlOWZ3QTNtemcxYnBmYmNlSVFTdWloWSJ9#0";
        const DID_JWK_EDDSA_VERIFICATION_METHOD_ID: &str =
            "did:jwk:eyJhbGciOiJFZERTQSIsImNydiI6IkVkMjU1MTkiLCJraWQiOiJiUUtRUnphb3A3Q2dFdnFWcThVbGdMR3NkRi1SLWhuTEZrS0ZacVcyVk4wIiwia3R5IjoiT0tQIiwieCI6Ikdsbks5ZVBzODAyWHhBZ2xST1F6b0d1cm05UXB2MElGUEViZE1DSUxOX1UifQ#0";
    }

    impl Subject {
        /// This subject, resolving `did:web` documents on the local network over plain `http` as well, for tests
        /// that serve them from mock servers.
        pub fn with_local_network_resolver(mut self) -> Self {
            self.key_resolver =
                resolver_with(local_network_client().expect("Failed to initialize the HTTP client for `did:web`"));
            self
        }
    }

    // This `Default` implementation for `Subject` returns a new `Subject` with the Verification Method IDs already preloaded.
    impl Subject {
        pub async fn test_subject() -> Self {
            let verification_method_ids = Arc::new(Mutex::new(HashMap::from_iter(vec![
                (
                    StorageKey::new(SupportedDidMethod::Key, JwsAlgorithm::ES256),
                    Self::DID_KEY_ES256_VERIFICATION_METHOD_ID.parse().unwrap(),
                ),
                (
                    StorageKey::new(SupportedDidMethod::Key, JwsAlgorithm::EdDSA),
                    Self::DID_KEY_EDDSA_VERIFICATION_METHOD_ID.parse().unwrap(),
                ),
                (
                    StorageKey::new(SupportedDidMethod::Jwk, JwsAlgorithm::ES256),
                    Self::DID_JWK_ES256_VERIFICATION_METHOD_ID.parse().unwrap(),
                ),
                (
                    StorageKey::new(SupportedDidMethod::Jwk, JwsAlgorithm::EdDSA),
                    Self::DID_JWK_EDDSA_VERIFICATION_METHOD_ID.parse().unwrap(),
                ),
            ])));

            Self {
                key_store: Arc::new(stronghold_key_store().await),
                verification_method_ids,
                key_resolver: key_resolver(),
                method_keys: Mutex::default(),
                key_failures: Arc::default(),
            }
        }
    }
}

#[async_trait]
impl Verify for Subject {
    /// The key verifies what a holder or verifier signs as itself, such as ID Tokens and key proofs, so the DID document
    /// must list it for authentication.
    async fn public_key(&self, did_url: &str) -> anyhow::Result<Vec<u8>> {
        let public_key_jwk = self
            .resolve_public_key_for(did_url, Some(VerificationRelationship::Authentication))
            .await?;

        match public_key_jwk.kty() {
            "OKP" => Ok(public_key_jwk.ed25519_public_bytes()?.to_vec()),
            "EC" => Ok(public_key_jwk.p256_public_bytes()?.to_vec()),
            kty => Err(anyhow!("Unsupported key type `{kty}` for DID URL: `{did_url}`")),
        }
    }
}

/// OID4VC names algorithms as `jsonwebtoken` does; one IdentityKit can't sign with has no key here.
#[async_trait]
impl Sign for Subject {
    async fn key_id(&self, subject_syntax_type: &str, algorithm: Algorithm) -> Option<String> {
        let method = SupportedDidMethod::from_str(subject_syntax_type).ok()?;

        self.get_verification_method_id(StorageKey::new(method, JwsAlgorithm::try_from(algorithm).ok()?))
            .await
            .as_ref()
            .map(ToString::to_string)
    }

    /// Signs for the verification method the signing cache names for `subject_syntax_type` and `algorithm`, or with the
    /// configured issuer key when it names none.
    async fn sign(&self, message: &str, subject_syntax_type: &str, algorithm: Algorithm) -> anyhow::Result<Vec<u8>> {
        let alg = JwsAlgorithm::try_from(algorithm)?;
        match self.key_id(subject_syntax_type, algorithm).await {
            Some(method) => self.sign_for_method(&method.parse()?, alg, message.as_bytes()).await,
            None => Ok(self.issuer_signer(alg).await?.sign(message.as_bytes()).await?),
        }
    }

    fn external_signer(&self) -> Option<Arc<dyn ExternalSign>> {
        None
    }
}

#[async_trait]
impl oid4vc_core::Subject for Subject {
    async fn identifier(&self, subject_syntax_type: &str, algorithm: Algorithm) -> anyhow::Result<String> {
        let method = SupportedDidMethod::from_str(subject_syntax_type)
            .map_err(|e| anyhow!("Failed to parse SupportedDidMethod from string: {}", e))?;

        self.get_verification_method_id(StorageKey::new(method, JwsAlgorithm::try_from(algorithm)?))
            .await
            .as_ref()
            .map(DidUrl::did)
            .map(ToString::to_string)
            .ok_or_else(|| anyhow!("Failed to get verification method ID"))
    }
}

/// Names an entry of the signing cache: the verification method that signs for `did_method` with `algorithm`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct StorageKey {
    pub did_method: SupportedDidMethod,
    pub algorithm: JwsAlgorithm,
}

impl StorageKey {
    /// The entry of `did_method` and `algorithm`.
    pub fn new(did_method: SupportedDidMethod, algorithm: JwsAlgorithm) -> Self {
        Self { did_method, algorithm }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_shared::config::{default_issuer_eddsa_key_id, default_issuer_es256_key_id, SecretManagerConfig};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use identity_kit::jose::{DefaultVerifier, JwsVerifier, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySpec};
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519};

    const ES256_SIGNED_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpqd2s6ZXlKaGJHY2lPaUpGVXpJMU5pSXNJbU55ZGlJNklsQXRNalUySWl3aWEybGtJam9pTkVGMVdXaFNRMk5HYkc0eWJuUm5VMTlxT1hCRlFtUkxkekl3VUhRdGJHRnFXVWh0V1RkQk1FMUdUU0lzSW10MGVTSTZJa1ZESWl3aWVDSTZJakpNV0dwT1JFOTZWM1J3WlZOWk0ydGlUbEkyWm14YVRVUjRZV2gxYXpKMlVXMWpkWFprUVRodk5EUWlMQ0o1SWpvaVpFRjJSVlpzV0UxSFVFdGFjMnRXV1RSWlZ6QnpPRUk0UzNZM2Myc3hZemt5VDA1WVJFcHZlRjlJY3lKOSMwIn0.eyJpc3MiOiJkaWQ6andrOmV5SmhiR2NpT2lKRlV6STFOaUlzSW1OeWRpSTZJbEF0TWpVMklpd2lhMmxrSWpvaU5FRjFXV2hTUTJOR2JHNHliblJuVTE5cU9YQkZRbVJMZHpJd1VIUXRiR0ZxV1VodFdUZEJNRTFHVFNJc0ltdDBlU0k2SWtWRElpd2llQ0k2SWpKTVdHcE9SRTk2VjNSd1pWTlpNMnRpVGxJMlpteGFUVVI0WVdoMWF6SjJVVzFqZFhaa1FUaHZORFFpTENKNUlqb2laRUYyUlZac1dFMUhVRXRhYzJ0V1dUUlpWekJ6T0VJNFMzWTNjMnN4WXpreVQwNVlSRXB2ZUY5SWN5SjkiLCJzdWIiOiJkaWQ6andrOmV5SmhiR2NpT2lKRlV6STFOaUlzSW1OeWRpSTZJbEF0TWpVMklpd2lhMmxrSWpvaU5FRjFXV2hTUTJOR2JHNHliblJuVTE5cU9YQkZRbVJMZHpJd1VIUXRiR0ZxV1VodFdUZEJNRTFHVFNJc0ltdDBlU0k2SWtWRElpd2llQ0k2SWpKTVdHcE9SRTk2VjNSd1pWTlpNMnRpVGxJMlpteGFUVVI0WVdoMWF6SjJVVzFqZFhaa1FUaHZORFFpTENKNUlqb2laRUYyUlZac1dFMUhVRXRhYzJ0V1dUUlpWekJ6T0VJNFMzWTNjMnN4WXpreVQwNVlSRXB2ZUY5SWN5SjkiLCJhdWQiOiJkaWQ6andrOmV5SmhiR2NpT2lKRlV6STFOaUlzSW1OeWRpSTZJbEF0TWpVMklpd2lhMmxrSWpvaVlrNDNiSEpaWVhOUlZrNDNMVUpZY0MxMFdFVldTR1l0YVhkTWRsVnRiWHByVUZsc2VHWlRWRkZvVlNJc0ltdDBlU0k2SWtWRElpd2llQ0k2SW1odVkyNU5UM2sxU0dGWGJ6SmFTbmhCWW5sWU1GOW1NVTFHU1dsMlRrRmtUMjFXYjNSWGVWZG9ielFpTENKNUlqb2libE5wYkhwMllsTmFYMUp1VWpOU2RreHdkRWxITmpkVWJWVkVhR1ZQWVZGNlltczJhVFJmWDBkeVFTSjkiLCJleHAiOjE3MjMwMjkyMjUsImlhdCI6MTcyMzAyODYyNSwibm9uY2UiOiJ0aGlzIGlzIGEgbm9uY2UifQ.w202CZKOeGM9k35tysJylksBUGI3fvkOgsPPVrfXYZzurns7KF5plMiR_KHH4H_GpYg57Nf2JWa3YEcXGDTVdw";
    const EDDSA_SIGNED_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDpqd2s6ZXlKaGJHY2lPaUpGWkVSVFFTSXNJbU55ZGlJNklrVmtNalUxTVRraUxDSnJhV1FpT2lKSmJWOVpNRkZQTm05SFgyczVNbTlzY1RWTWRIUTJZVkE0YzE5QmJFRmhWVUl6UzBkelVFY3RlR0kwSWl3aWEzUjVJam9pVDB0UUlpd2llQ0k2SWxaUGFrUjBRblozY0daalNraHlUelpMVjFOUGRYTlZVR1ptUWt3eVIxOUtjWFp0VVRZNFMzaDRWalFpZlEjMCJ9.eyJpc3MiOiJkaWQ6andrOmV5SmhiR2NpT2lKRlpFUlRRU0lzSW1OeWRpSTZJa1ZrTWpVMU1Ua2lMQ0pyYVdRaU9pSkpiVjlaTUZGUE5tOUhYMnM1TW05c2NUVk1kSFEyWVZBNGMxOUJiRUZoVlVJelMwZHpVRWN0ZUdJMElpd2lhM1I1SWpvaVQwdFFJaXdpZUNJNklsWlBha1IwUW5aM2NHWmpTa2h5VHpaTFYxTlBkWE5WVUdabVFrd3lSMTlLY1hadFVUWTRTM2g0VmpRaWZRIiwic3ViIjoiZGlkOmp3azpleUpoYkdjaU9pSkZaRVJUUVNJc0ltTnlkaUk2SWtWa01qVTFNVGtpTENKcmFXUWlPaUpKYlY5Wk1GRlBObTlIWDJzNU1tOXNjVFZNZEhRMllWQTRjMTlCYkVGaFZVSXpTMGR6VUVjdGVHSTBJaXdpYTNSNUlqb2lUMHRRSWl3aWVDSTZJbFpQYWtSMFFuWjNjR1pqU2toeVR6WkxWMU5QZFhOVlVHWm1Ra3d5UjE5S2NYWnRVVFk0UzNoNFZqUWlmUSIsImF1ZCI6ImRpZDpqd2s6ZXlKaGJHY2lPaUpGWkVSVFFTSXNJbU55ZGlJNklrVmtNalUxTVRraUxDSnJhV1FpT2lKdFFqSXhUV2t5Y1V0WVZtTTFOREpVWWt0U09UZ3lUelpUWjFKWVZrWlFaVzV3TTNGWWRIRlRla3R2SWl3aWEzUjVJam9pVDB0UUlpd2llQ0k2SWprM1JVRXpSSE5vUmpONlIwSllTVjlVYnpObVJrUnJNVTFxV1VaYVV6bFZiMUpVYmxCT1NIUlpVV01pZlEiLCJleHAiOjE3MjMwMzE3MTQsImlhdCI6MTcyMzAzMTExNCwibm9uY2UiOiJ0aGlzIGlzIGEgbm9uY2UifQ.oGRYpwH4QvWZs0bZkgAuxq6MqNYdoX44KxNfRl7GzXCnv_0D_c19rhYMwzn04R7udNCthFDr7GUhXLQgROlUDw";

    lazy_static::lazy_static! {
        static ref SECRET_MANAGER_CONFIG: SecretManagerConfig = SecretManagerConfig {
            stronghold_password: "sup3rSecr3t".to_string(),
            stronghold_path: "/tmp/stronghold".to_string(),
            issuer_eddsa_key_id: default_issuer_eddsa_key_id(),
            issuer_es256_key_id: default_issuer_es256_key_id(),
        };
    }

    /// A verification method of the `did:web` document.
    fn method() -> DidUrl {
        "did:web:example.org#own-key".parse().unwrap()
    }

    /// A key of its own for a verification method, apart from the configured issuer keys.
    async fn own_key() -> KeySigner<Arc<dyn KeyStore>> {
        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap()
    }

    async fn issuer_public_key(subject: &Subject) -> Jwk {
        subject
            .get_public_key(KeyId::new(default_issuer_es256_key_id()))
            .await
            .unwrap()
    }

    fn did_web() -> String {
        SupportedDidMethod::Web.to_string()
    }

    #[tokio::test]
    async fn signs_for_a_did_method_with_the_key_of_its_verification_method() {
        let subject = Subject::test_subject().await;
        let key = own_key().await;
        subject
            .insert_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256), method())
            .await
            .unwrap();
        subject
            .set_method_key(method(), MethodKey::Available(Box::new(key.clone())))
            .await;

        let signature = Sign::sign(&subject, "message", &did_web(), Algorithm::ES256)
            .await
            .unwrap();

        assert!(DefaultVerifier
            .verify(JwsAlgorithm::ES256, b"message", &signature, key.public_jwk())
            .is_ok());
    }

    #[tokio::test]
    async fn signs_for_a_did_method_without_a_verification_method_with_the_configured_issuer_key() {
        let subject = Subject::test_subject().await;

        let signature = Sign::sign(&subject, "message", &did_web(), Algorithm::ES256)
            .await
            .unwrap();

        assert!(DefaultVerifier
            .verify(
                JwsAlgorithm::ES256,
                b"message",
                &signature,
                &issuer_public_key(&subject).await
            )
            .is_ok());
    }

    #[tokio::test]
    async fn signs_for_a_verification_method_without_its_own_key_with_the_configured_issuer_key() {
        let subject = Subject::test_subject().await;
        subject
            .insert_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256), method())
            .await
            .unwrap();

        let signature = Sign::sign(&subject, "message", &did_web(), Algorithm::ES256)
            .await
            .unwrap();

        assert!(DefaultVerifier
            .verify(
                JwsAlgorithm::ES256,
                b"message",
                &signature,
                &issuer_public_key(&subject).await
            )
            .is_ok());
    }

    #[tokio::test]
    async fn signs_for_no_added_verification_method_with_the_configured_issuer_key() {
        let subject = Subject::test_subject().await;
        subject
            .set_method_key(
                "did:web:example.org#other-key".parse().unwrap(),
                MethodKey::Available(Box::new(own_key().await)),
            )
            .await;

        let signature = subject
            .sign_for_method(&method(), JwsAlgorithm::ES256, b"message")
            .await
            .unwrap();

        assert!(DefaultVerifier
            .verify(
                JwsAlgorithm::ES256,
                b"message",
                &signature,
                &issuer_public_key(&subject).await
            )
            .is_ok());
    }

    #[tokio::test]
    async fn names_the_verification_method_whose_key_can_no_longer_sign() {
        let subject = Subject::test_subject().await;
        let key = own_key().await;
        key.store().delete(key.key_id()).await.unwrap();
        subject
            .set_method_key(method(), MethodKey::Available(Box::new(key)))
            .await;

        let error = subject
            .sign_for_method(&method(), JwsAlgorithm::ES256, b"message")
            .await
            .unwrap_err();

        assert!(error.to_string().contains("`did:web:example.org#own-key`"), "{error}");
    }

    #[tokio::test]
    async fn a_key_that_fails_to_sign_becomes_unavailable() {
        let subject = Subject::test_subject().await;
        let key = own_key().await;
        key.store().delete(key.key_id()).await.unwrap();
        subject
            .set_method_key(method(), MethodKey::Available(Box::new(key)))
            .await;

        let _ = subject
            .sign_for_method(&method(), JwsAlgorithm::ES256, b"message")
            .await;

        assert!(matches!(
            subject.method_key(&method()).await,
            Some(MethodKey::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn a_key_that_fails_to_sign_is_reported() {
        let subject = Subject::test_subject().await;
        let key = own_key().await;
        key.store().delete(key.key_id()).await.unwrap();
        subject
            .set_method_key(method(), MethodKey::Available(Box::new(key)))
            .await;
        let _ = subject
            .sign_for_method(&method(), JwsAlgorithm::ES256, b"message")
            .await;

        let reported = tokio::time::timeout(std::time::Duration::from_secs(1), subject.key_failures().notified()).await;

        assert!(reported.is_ok());
    }

    #[tokio::test]
    async fn signs_for_no_verification_method_whose_key_is_not_available() {
        let subject = Subject::test_subject().await;
        subject
            .set_method_key(
                method(),
                MethodKey::Unavailable("its provider no longer holds it".to_string()),
            )
            .await;

        let error = subject
            .sign_for_method(&method(), JwsAlgorithm::ES256, b"message")
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "The key of `did:web:example.org#own-key` can't sign: its provider no longer holds it"
        );
    }

    #[tokio::test]
    async fn es256_signed_jwt_successfully_verified() {
        let subject = Arc::new(Subject::test_subject().await);

        let mut split = ES256_SIGNED_JWT.rsplitn(2, '.');
        let (signature, message) = (split.next().unwrap(), split.next().unwrap());

        // Decode the signature.
        let signature_bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();

        // Resolve the public key from the DID Document
        let public_key_bytes = subject.public_key("did:jwk:eyJhbGciOiJFUzI1NiIsImNydiI6IlAtMjU2Iiwia2lkIjoiNEF1WWhSQ2NGbG4ybnRnU19qOXBFQmRLdzIwUHQtbGFqWUhtWTdBME1GTSIsImt0eSI6IkVDIiwieCI6IjJMWGpORE96V3RwZVNZM2tiTlI2ZmxaTUR4YWh1azJ2UW1jdXZkQThvNDQiLCJ5IjoiZEF2RVZsWE1HUEtac2tWWTRZVzBzOEI4S3Y3c2sxYzkyT05YREpveF9IcyJ9#0").await.unwrap();

        // Verify the signature
        let public_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key_bytes);
        assert!(public_key.verify(message.as_bytes(), &signature_bytes).is_ok());
    }

    #[tokio::test]
    async fn eddsa_signed_jwt_successfully_verified() {
        let subject = Arc::new(Subject::test_subject().await);

        let mut split = EDDSA_SIGNED_JWT.rsplitn(2, '.');
        let (signature, message) = (split.next().unwrap(), split.next().unwrap());

        // Decode the signature.
        let signature_bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();

        // Resolve the public key from the DID Document
        let public_key_bytes = subject.public_key("did:jwk:eyJhbGciOiJFZERTQSIsImNydiI6IkVkMjU1MTkiLCJraWQiOiJJbV9ZMFFPNm9HX2s5Mm9scTVMdHQ2YVA4c19BbEFhVUIzS0dzUEcteGI0Iiwia3R5IjoiT0tQIiwieCI6IlZPakR0QnZ3cGZjSkhyTzZLV1NPdXNVUGZmQkwyR19KcXZtUTY4S3h4VjQifQ#0").await.unwrap();

        // Verify the signature
        let public_key = UnparsedPublicKey::new(&ED25519, public_key_bytes);
        assert!(public_key.verify(message.as_bytes(), &signature_bytes).is_ok());
    }

    /// The public key of the `did:web` document [`serve_did_web`] serves.
    fn did_web_public_key() -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        })
    }

    /// Serves a `did:web` document on `localhost` and returns the DID URL of its verification method.
    /// The document lists the method for `relationship` only.
    async fn serve_did_web(relationship: &str) -> (wiremock::MockServer, String) {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };

        let server = MockServer::start().await;
        let did = format!("did:web:localhost%3A{}", server.address().port());
        let did_url = format!("{did}#key-0");
        let document = serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": did_url,
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": did_web_public_key()
            }],
            relationship: [did_url]
        });
        Mock::given(method("GET"))
            .and(path("/.well-known/did.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(document))
            .mount(&server)
            .await;

        (server, did_url)
    }

    #[cfg(not(feature = "allow-localhost"))]
    #[tokio::test]
    async fn does_not_resolve_did_web_on_the_local_network() {
        let subject = Subject::test_subject().await;
        let (server, did_url) = serve_did_web("authentication").await;

        assert!(subject.resolve_public_key(&did_url).await.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
    }

    #[cfg(feature = "allow-localhost")]
    mod allow_localhost_tests {
        use super::*;

        #[tokio::test]
        async fn resolves_did_web_on_the_local_network() {
            let subject = Subject::test_subject().await;
            let (_server, did_url) = serve_did_web("assertionMethod").await;

            let public_key = subject.resolve_public_key(&did_url).await.unwrap();

            assert_eq!(serde_json::json!(public_key), did_web_public_key());
        }

        #[tokio::test]
        async fn verifies_with_authentication_keys_only() {
            let subject = Subject::test_subject().await;

            let (_server, did_url) = serve_did_web("authentication").await;
            assert!(Verify::public_key(&subject, &did_url).await.is_ok());

            for relationship in ["assertionMethod", "keyAgreement"] {
                let (_server, did_url) = serve_did_web(relationship).await;
                assert!(Verify::public_key(&subject, &did_url).await.is_err(), "{relationship}");
            }
        }
    }
}
