use crate::subject::{StorageKey, Subject};
use agent_shared::config::SupportedDidMethod;
use async_trait::async_trait;
use identity_kit::did::DidUrl;
use identity_kit::jose::{JwsAlgorithm, SignError, Signer};
use std::sync::Arc;

/// Signs for one verification method of the [`Subject`], with that method as `kid`, as IdentityKit's [`Signer`]. It
/// signs with the method's key even when another method signs for its algorithm in the meantime, so that its
/// signatures always verify with the key their `kid` names.
pub struct SubjectSigner {
    subject: Arc<Subject>,
    method: DidUrl,
    alg: JwsAlgorithm,
    /// Whether only the method's own key signs, and never a configured issuer key.
    own_key_only: bool,
}

impl SubjectSigner {
    /// A signer for the verification method `subject` signs with for `did_method` and `alg` now. `None` if `subject`
    /// has no such method.
    pub async fn new(subject: Arc<Subject>, did_method: SupportedDidMethod, alg: JwsAlgorithm) -> Option<Self> {
        let method = subject
            .get_verification_method_id(StorageKey::new(did_method, alg))
            .await?;

        Some(Self::for_method(subject, method, alg))
    }

    /// A signer for the verification method `method`, whose key signs with `alg`: its own key if it has one, else
    /// the configured issuer key for `alg`.
    pub fn for_method(subject: Arc<Subject>, method: DidUrl, alg: JwsAlgorithm) -> Self {
        Self {
            subject,
            method,
            alg,
            own_key_only: false,
        }
    }

    /// A signer for the verification method `method` that signs with the method's own key of `alg` only, such as a
    /// KMS key. It fails to sign when the method has no key of its own: no configured issuer key signs in its place.
    pub fn for_own_key(subject: Arc<Subject>, method: DidUrl, alg: JwsAlgorithm) -> Self {
        Self {
            subject,
            method,
            alg,
            own_key_only: true,
        }
    }

    /// The verification method this signer signs for, which its signatures name as `kid`.
    pub fn method(&self) -> &DidUrl {
        &self.method
    }
}

#[async_trait]
impl Signer for SubjectSigner {
    fn alg(&self) -> JwsAlgorithm {
        self.alg
    }

    fn kid(&self) -> Option<&str> {
        Some(self.method.as_str())
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignError> {
        if self.own_key_only {
            self.subject.sign_with_method_key(&self.method, signing_input).await
        } else {
            self.subject
                .sign_for_method(&self.method, self.alg, signing_input)
                .await
        }
        .map_err(SignError::msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::MethodKey;
    use agent_shared::config::get_preferred_did_method;
    use identity_kit::jose::{encode_compact, DefaultVerifier, JwsHeader, JwsVerifier, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
    use jsonwebtoken::Algorithm;
    use jsonwebtoken::{DecodingKey, Validation};
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    #[case::es256(Algorithm::ES256)]
    #[case::eddsa(Algorithm::EdDSA)]
    #[tokio::test]
    async fn signs_jws_verifiable_with_the_resolved_key(#[case] algorithm: Algorithm) {
        let subject = Arc::new(Subject::test_subject().await);
        let signer = SubjectSigner::new(
            subject.clone(),
            get_preferred_did_method(),
            JwsAlgorithm::try_from(algorithm).unwrap(),
        )
        .await
        .unwrap();
        let kid = signer.kid().unwrap().to_string();

        let header = JwsHeader::new(signer.alg()).with_typ("JWT").with_kid(&kid);
        let payload = json!({
            "iss": "test-issuer",
            "sub": "test-subject",
            "iat": 1234567890
        });
        let jwt = encode_compact(&header, &serde_json::to_vec(&payload).unwrap(), &signer)
            .await
            .unwrap();

        let public_key = subject.resolve_public_key(&kid).await.unwrap();
        let decoding_key = DecodingKey::from_jwk(&serde_json::from_value(json!(public_key)).unwrap()).unwrap();
        let mut validation = Validation::new(algorithm);
        validation.required_spec_claims = Default::default();

        let token = jsonwebtoken::decode::<serde_json::Value>(&jwt, &decoding_key, &validation).unwrap();

        assert_eq!(token.header.kid, Some(kid));
        assert_eq!(token.claims, payload);
    }

    #[tokio::test]
    async fn signs_with_the_key_its_kid_names_after_another_method_signs_for_its_algorithm() {
        let subject = Arc::new(Subject::test_subject().await);
        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        let key = KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap();
        let method: DidUrl = "did:web:example.org#own-key".parse().unwrap();
        let signing = StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256);
        subject
            .insert_verification_method_id(signing.clone(), method.clone())
            .await
            .unwrap();
        subject
            .set_method_key(method, MethodKey::Available(Box::new(key.clone())))
            .await;
        let signer = SubjectSigner::new(subject.clone(), SupportedDidMethod::Web, JwsAlgorithm::ES256)
            .await
            .unwrap();
        subject
            .insert_verification_method_id(signing, "did:web:example.org#configured-key".parse().unwrap())
            .await
            .unwrap();

        let signature = signer.sign(b"message").await.unwrap();

        assert!(DefaultVerifier
            .verify(JwsAlgorithm::ES256, b"message", &signature, key.public_jwk())
            .is_ok());
    }

    #[tokio::test]
    async fn a_signer_for_a_method_s_own_key_never_signs_with_a_configured_key() {
        let subject = Arc::new(Subject::test_subject().await);
        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        let key = KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap();
        let method: DidUrl = "did:web:example.org#own-key".parse().unwrap();
        let own = SubjectSigner::for_own_key(subject.clone(), method.clone(), JwsAlgorithm::ES256);
        let either = SubjectSigner::for_method(subject.clone(), method.clone(), JwsAlgorithm::ES256);

        // The configured issuer key signs for a method without a key, but not in the place of a key of its own.
        let configured = either.sign(b"message").await;
        let not_loaded = own.sign(b"message").await.unwrap_err();
        subject
            .set_method_key(
                method.clone(),
                MethodKey::Unavailable("its provider is unreachable".into()),
            )
            .await;
        let unavailable = own.sign(b"message").await.unwrap_err();
        subject
            .set_method_key(method, MethodKey::Available(Box::new(key.clone())))
            .await;
        let signature = own.sign(b"message").await.unwrap();

        assert!(configured.is_ok());
        assert_eq!(
            not_loaded.to_string(),
            "The key of `did:web:example.org#own-key` can't sign: it isn't loaded"
        );
        assert_eq!(
            unavailable.to_string(),
            "The key of `did:web:example.org#own-key` can't sign: its provider is unreachable"
        );
        assert!(DefaultVerifier
            .verify(JwsAlgorithm::ES256, b"message", &signature, key.public_jwk())
            .is_ok());
    }

    #[tokio::test]
    async fn an_algorithm_without_a_verification_method_has_no_signer() {
        let subject = Arc::new(Subject::test_subject().await);

        let signer = SubjectSigner::new(subject, get_preferred_did_method(), JwsAlgorithm::RS256).await;

        assert!(signer.is_none());
    }
}
