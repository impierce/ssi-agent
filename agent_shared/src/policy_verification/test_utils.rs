//! Issuers with several keys, and credentials signed more than once, for tests of verification by the Default
//! Verification Policy.

use crate::{
    algorithm_policies::{
        install_algorithm_policies, remove_algorithm_policies, AlgorithmPolicies, PoliciesUnavailable,
    },
    config::set_config,
    sd_jwt_json::SdJwtJson,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use identity_kit::{
    did::{Did, DidDocument},
    jose::{JwsAlgorithm, KeyType, Signer},
    keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore as _},
    methods::{
        jwk::DidJwk,
        key::DidKey,
        web::{document_url, DidWeb, HttpClient, HttpError, HttpResponse},
    },
    resolver::{DocumentKeyResolver, Resolver},
    sd_jwt_vc::{KeyBinding, SdJwt},
    vc::Timestamp,
};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, sync::Arc};

/// Policies whose Default Verification Policy accepts the algorithms given, whatever the time.
pub struct FixedPolicies(pub Vec<JwsAlgorithm>);

#[async_trait]
impl AlgorithmPolicies for FixedPolicies {
    async fn credential_signing_algorithms(
        &self,
        _template_id: Option<&str>,
    ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        Ok(vec![JwsAlgorithm::ES256])
    }

    async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        Ok(self.0.clone())
    }
}

/// Policies that can't be read.
pub struct UnavailablePolicies;

#[async_trait]
impl AlgorithmPolicies for UnavailablePolicies {
    async fn credential_signing_algorithms(
        &self,
        _template_id: Option<&str>,
    ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        Err(PoliciesUnavailable("the store is unreachable".to_owned()))
    }

    async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        Err(PoliciesUnavailable("the store is unreachable".to_owned()))
    }
}

/// Makes policies decide while it lives: it enables the `kms` feature flag and installs policies, and restores both
/// when dropped. Both are global, so tests that hold one run `#[serial]`.
#[must_use = "policies decide only while the guard lives"]
pub struct PoliciesGuard {
    flag_before: bool,
}

impl PoliciesGuard {
    /// Makes `policies` decide.
    pub fn install(policies: Arc<dyn AlgorithmPolicies>) -> Self {
        let flag_before = std::mem::replace(&mut set_config().feature.kms, true);
        install_algorithm_policies(policies);
        Self { flag_before }
    }

    /// Makes policies decide whose Default Verification Policy accepts `algorithms`.
    pub fn accepting(algorithms: &[JwsAlgorithm]) -> Self {
        Self::install(Arc::new(FixedPolicies(algorithms.to_vec())))
    }
}

impl Drop for PoliciesGuard {
    fn drop(&mut self) {
        remove_algorithm_policies();
        set_config().feature.kms = self.flag_before;
    }
}

/// An issuer, or a holder, with one key per algorithm. Each key is the verification method
/// `<did>#<algorithm in lowercase>` of its DID document, for assertion and authentication.
pub struct TestIssuer {
    pub did: Did,
    signers: Vec<KeySigner<Arc<InMemoryKeyStore>>>,
}

impl TestIssuer {
    /// The issuer `did` with a new key for each of `algorithms`.
    ///
    /// # Panics
    ///
    /// When `did` is not a DID, or an algorithm is not one of ES256, EdDSA and ML-DSA-65.
    pub async fn new(did: &str, algorithms: &[JwsAlgorithm]) -> Self {
        let did = Did::parse(did).expect("a DID");
        let store = Arc::new(InMemoryKeyStore::new());

        let mut signers = Vec::new();
        for algorithm in algorithms {
            let key_type = match algorithm {
                JwsAlgorithm::ES256 => KeyType::P256,
                JwsAlgorithm::EdDSA => KeyType::Ed25519,
                JwsAlgorithm::MlDsa65 => KeyType::Akp,
                other => panic!("no test key for {other}"),
            };
            let key = store
                .generate(KeySpec::new(key_type, *algorithm))
                .await
                .expect("a generated key");
            let signer = KeySigner::new(Arc::clone(&store), key, *algorithm)
                .await
                .expect("a signer")
                .with_kid(format!("{did}#{}", algorithm.as_str().to_lowercase()));
            signers.push(signer);
        }

        Self { did, signers }
    }

    /// Signs with the key of `algorithm`. Its `kid` is the verification method of that key.
    ///
    /// # Panics
    ///
    /// When the issuer has no key of `algorithm`.
    #[must_use]
    pub fn signer(&self, algorithm: JwsAlgorithm) -> &KeySigner<Arc<InMemoryKeyStore>> {
        self.signers
            .iter()
            .find(|signer| signer.alg() == algorithm)
            .expect("a key of the algorithm")
    }

    /// The verification method of the key of `algorithm`.
    #[must_use]
    pub fn kid(&self, algorithm: JwsAlgorithm) -> String {
        self.signer(algorithm).kid().expect("a `kid`").to_owned()
    }

    /// The DID document of the issuer.
    #[must_use]
    pub fn document(&self) -> DidDocument {
        let methods: Vec<Value> = self
            .signers
            .iter()
            .map(|signer| {
                json!({
                    "id": signer.kid(),
                    "type": "JsonWebKey",
                    "controller": self.did.as_str(),
                    "publicKeyJwk": signer.public_jwk(),
                })
            })
            .collect();
        let ids: Vec<Value> = methods.iter().map(|method| method["id"].clone()).collect();

        serde_json::from_value(json!({
            "id": self.did.as_str(),
            "verificationMethod": methods,
            "assertionMethod": ids,
            "authentication": ids,
        }))
        .expect("a DID document")
    }

    /// Resolves the keys of the issuer, and nothing else.
    #[must_use]
    pub fn resolver(&self) -> DocumentKeyResolver {
        DocumentKeyResolver::new(self.document())
    }

    /// The compact SD-JWT `sd_jwt` as a signature with the key of `algorithm` alone makes it: the same payload,
    /// Disclosures and Key Binding JWT, and a protected header that differs in `alg` and `kid` only.
    ///
    /// # Panics
    ///
    /// When `sd_jwt` is not a compact SD-JWT, or the issuer has no key of `algorithm`.
    pub async fn sign_again(&self, sd_jwt: &str, algorithm: JwsAlgorithm) -> String {
        let (jwt, disclosures) = sd_jwt.split_once('~').expect("a compact SD-JWT");
        let mut parts = jwt.split('.');
        let (protected, payload) = (parts.next().expect("a header"), parts.next().expect("a payload"));

        let mut header: Map<String, Value> =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).expect("a base64url header"))
                .expect("a JOSE header");
        header.insert("alg".to_owned(), json!(algorithm.as_str()));
        header.insert("kid".to_owned(), json!(self.kid(algorithm)));

        let signing_input = format!(
            "{}.{payload}",
            URL_SAFE_NO_PAD.encode(Value::Object(header).to_string())
        );
        let signature = self
            .signer(algorithm)
            .sign(signing_input.as_bytes())
            .await
            .expect("a signature");

        format!("{signing_input}.{}~{disclosures}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// The compact SD-JWT `sd_jwt` in JWS General JSON Serialization, with one signature per algorithm of
    /// `algorithms`, in that order. The signature `sd_jwt` has is kept for its algorithm.
    ///
    /// # Panics
    ///
    /// As [`sign_again`](Self::sign_again).
    pub async fn sign_with(&self, sd_jwt: &str, algorithms: &[JwsAlgorithm]) -> SdJwtJson {
        let signed_with = SdJwtJson::from_compact(&[sd_jwt])
            .expect("a compact SD-JWT")
            .algorithms()
            .remove(0);

        let mut compact = Vec::new();
        for algorithm in algorithms {
            compact.push(if signed_with == Some(*algorithm) {
                sd_jwt.to_owned()
            } else {
                self.sign_again(sd_jwt, *algorithm).await
            });
        }
        let compact: Vec<&str> = compact.iter().map(String::as_str).collect();
        SdJwtJson::from_compact(&compact).expect("signatures over one payload")
    }
}

/// `sd_jwt` as the SD-JWT+KB its holder presents to `audience`: with a Key Binding JWT signed by `holder` over the
/// compact form of the first signature.
///
/// # Panics
///
/// When `sd_jwt` is not an SD-JWT, or `holder` fails to sign.
pub async fn with_key_binding(sd_jwt: &SdJwtJson, audience: &str, nonce: &str, holder: &dyn Signer) -> SdJwtJson {
    let first = SdJwt::parse(&sd_jwt.compact(0).expect("a first signature"))
        .expect("a compact SD-JWT")
        .sign_key_binding(&KeyBinding::new(audience, nonce, Timestamp::now()), holder)
        .await
        .expect("a Key Binding JWT")
        .to_string();

    let mut compact = vec![first];
    compact.extend((1..sd_jwt.signatures.len()).filter_map(|index| sd_jwt.compact(index)));
    let compact: Vec<&str> = compact.iter().map(String::as_str).collect();
    SdJwtJson::from_compact(&compact).expect("signatures over one payload")
}

/// `sd_jwt` with signature `index` replaced by another one of the same length.
///
/// # Panics
///
/// When `sd_jwt` has no signature `index`.
#[must_use]
pub fn with_tampered_signature(sd_jwt: &SdJwtJson, index: usize) -> SdJwtJson {
    let mut tampered = sd_jwt.clone();
    let signature = &mut tampered.signatures[index].signature;
    let mut bytes = URL_SAFE_NO_PAD.decode(&*signature).expect("a base64url signature");
    for byte in bytes.iter_mut().take(16) {
        *byte ^= 0xff;
    }
    *signature = URL_SAFE_NO_PAD.encode(bytes);
    tampered
}

/// Serves `did:web` documents from memory.
struct Documents(HashMap<String, Vec<u8>>);

#[async_trait]
impl HttpClient for Documents {
    async fn get(&self, url: &url::Url) -> Result<HttpResponse, HttpError> {
        Ok(match self.0.get(url.as_str()) {
            Some(document) => HttpResponse::new(200, document.clone()),
            None => HttpResponse::new(404, Vec::new()),
        })
    }
}

/// Resolves `did:key`, `did:jwk`, and the `did:web` documents given, without a network.
///
/// # Panics
///
/// When one of `documents` is not that of a `did:web`.
#[must_use]
pub fn resolver_with_documents(documents: &[DidDocument]) -> Resolver {
    let documents = documents
        .iter()
        .map(|document| {
            (
                document_url(&document.id).expect("a `did:web`").to_string(),
                serde_json::to_vec(document).expect("a serialized DID document"),
            )
        })
        .collect();

    Resolver::builder()
        .with(DidKey::new())
        .with(DidJwk)
        .with(DidWeb::new(Documents(documents)))
        .build()
}
