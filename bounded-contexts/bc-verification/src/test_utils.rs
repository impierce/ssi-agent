//! Test helpers of the verification context, for the tests of this crate and of the crates that run the context
//! (feature `test_utils`): a relying party that records what it is asked and holds a verification at a gate, and a
//! wallet and a credential issuer on Ed25519 keys of an in-memory key store, which sign ID tokens and a `jwt_vc_json`
//! credential and presentation that the real token validator verifies.

#![allow(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    reason = "test helpers, which panic on what a test does not expect"
)]

use crate::generic_oid4vc::{
    GenericAuthorizationRequest, OID4VPAuthorizationRequest, OID4VPAuthorizationResponse, SIOPv2AuthorizationRequest,
    SIOPv2AuthorizationResponse,
};
use crate::ports::{BuiltRequest, RelyingParty};
use async_trait::async_trait;
use identity_kit::jose::{JwsAlgorithm, KeyType};
use identity_kit::keys::{InMemoryKeyStore, KeySpec, KeyStore as _};
use jsonwebtoken::{Algorithm, Header};
use oid4vc_core::Subject as _;
use oid4vc_manager::methods::key_method::KeySubject;
use oid4vp::dcql::dcql_query::DcqlQuery;
use oid4vp::token::vp_token_validator::DecodedVpToken;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// Where a test holds a call of a fake: the call signals that it has entered, and waits until the test releases it.
/// Either side may come first.
#[derive(Debug, Default)]
pub struct Gate {
    entered: Notify,
    released: Notify,
}

impl Gate {
    /// Waits until a call has entered the gate.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the call through, also one that has not entered yet.
    pub fn release(&self) {
        self.released.notify_one();
    }

    async fn pass(&self) {
        self.entered.notify_one();
        self.released.notified().await;
    }
}

/// A relying party that passes every call on to `inner`, the real one of the tests, records each (`build <dcql or
/// none>`, `sign`, `verify siopv2`, `verify oid4vp`), and holds a verification at a gate if a test sets one. It checks
/// what the context asks outside and in which order; the verification itself is that of `inner`.
pub struct RecordingRelyingParty {
    inner: Arc<dyn RelyingParty>,
    calls: Mutex<Vec<String>>,
    verification_gate: Mutex<Option<Arc<Gate>>>,
}

impl RecordingRelyingParty {
    pub fn new(inner: Arc<dyn RelyingParty>) -> Self {
        Self {
            inner,
            calls: Mutex::new(Vec::new()),
            verification_gate: Mutex::new(None),
        }
    }

    /// The calls asked so far, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Holds every verification at `gate` from now on, after it was recorded and before it is passed on.
    pub fn hold_verifications(&self, gate: Arc<Gate>) {
        *self.verification_gate.lock().unwrap() = Some(gate);
    }

    fn record(&self, call: &str) {
        self.calls.lock().unwrap().push(call.to_string());
    }

    async fn hold(&self) {
        let gate = self.verification_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.pass().await;
        }
    }
}

#[async_trait]
impl RelyingParty for RecordingRelyingParty {
    async fn build_request(
        &self,
        state: &str,
        nonce: &str,
        dcql_query: Option<DcqlQuery>,
        alternative_response_mode: Option<String>,
    ) -> Result<BuiltRequest, String> {
        self.record(if dcql_query.is_some() {
            "build oid4vp"
        } else {
            "build siopv2"
        });
        self.inner
            .build_request(state, nonce, dcql_query, alternative_response_mode)
            .await
    }

    async fn sign_request_object(&self, request: &GenericAuthorizationRequest) -> Result<String, String> {
        self.record("sign");
        self.inner.sign_request_object(request).await
    }

    async fn verify_siopv2_response(
        &self,
        request: &SIOPv2AuthorizationRequest,
        response: &SIOPv2AuthorizationResponse,
    ) -> Result<(), String> {
        self.record("verify siopv2");
        self.hold().await;
        self.inner.verify_siopv2_response(request, response).await
    }

    async fn verify_oid4vp_response(
        &self,
        request: &OID4VPAuthorizationRequest,
        response: &OID4VPAuthorizationResponse,
    ) -> Result<DecodedVpToken, String> {
        self.record("verify oid4vp");
        self.hold().await;
        self.inner.verify_oid4vp_response(request, response).await
    }
}

/// A subject over the Ed25519 key an in-memory key store generates from `seed`, as `did:key` or `did:jwk`.
pub async fn key_subject(seed: [u8; 32]) -> Arc<KeySubject> {
    let store = InMemoryKeyStore::with_seed(seed);
    let key = store
        .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
        .await
        .unwrap();
    Arc::new(KeySubject::from_key_store(Arc::new(store), key, None).await.unwrap())
}

/// The DID of `subject` as `did_method` with `EdDSA`.
pub async fn did_of(subject: &KeySubject, did_method: &str) -> String {
    subject.identifier(did_method, Algorithm::EdDSA).await.unwrap()
}

/// A JWT with `claims`, signed by `subject` with `EdDSA` under its verification method of `did_method`.
pub async fn signed_by(subject: &Arc<KeySubject>, claims: Value, did_method: &str) -> String {
    oid4vc_core::jwt::encode(subject.clone(), Header::new(Algorithm::EdDSA), claims, did_method)
        .await
        .unwrap()
}

/// `jwt` with the signature of `other` instead of its own: it still parses, and only its signature fails.
pub fn with_signature_of(jwt: &str, other: &str) -> String {
    let (signed, _) = jwt.rsplit_once('.').unwrap();
    let (_, signature) = other.rsplit_once('.').unwrap();
    format!("{signed}.{signature}")
}

/// A wallet, its holder, and a credential issuer, each on a key of an in-memory key store from a fixed seed, as
/// `did:key` or `did:jwk`. The credentials have no status, so no status list is fetched.
pub struct Wallet {
    pub holder: Arc<KeySubject>,
    pub issuer: Arc<KeySubject>,
    /// The DID method of the holder and the issuer.
    pub did_method: &'static str,
}

impl Wallet {
    /// The wallet of the conformance tests, as `did:key`.
    pub async fn new() -> Self {
        Self::with_did_method("did:key").await
    }

    /// The wallet of the conformance tests, as `did_method`.
    pub async fn with_did_method(did_method: &'static str) -> Self {
        Self {
            holder: key_subject(*b"conformance-holder-key..........").await,
            issuer: key_subject(*b"conformance-issuer-key..........").await,
            did_method,
        }
    }

    pub async fn holder_did(&self) -> String {
        did_of(&self.holder, self.did_method).await
    }

    pub async fn issuer_did(&self) -> String {
        did_of(&self.issuer, self.did_method).await
    }

    /// The holder's ID token for a request of `client_id` with `nonce`, as a `SIOPv2` provider makes it.
    pub async fn id_token(&self, client_id: &str, nonce: &str) -> String {
        self.id_token_of(&self.holder, client_id, nonce).await
    }

    /// The issuer's ID token, of another key than the holder's.
    pub async fn other_id_token(&self, client_id: &str, nonce: &str) -> String {
        self.id_token_of(&self.issuer, client_id, nonce).await
    }

    async fn id_token_of(&self, subject: &Arc<KeySubject>, client_id: &str, nonce: &str) -> String {
        let did = did_of(subject, self.did_method).await;
        let now = chrono::Utc::now().timestamp();
        signed_by(
            subject,
            json!({ "iss": did, "sub": did, "aud": client_id, "nonce": nonce, "exp": now + 600, "iat": now }),
            self.did_method,
        )
        .await
    }

    /// The holder's VP token for a request with `nonce` of `audience`: one presentation for the credential query
    /// `example-credential`, of a `jwt_vc_json` credential of the type `ExampleCredential` the issuer issued to the
    /// holder, with the claim `example_claim` of the value `example-value`.
    pub async fn vp_token(&self, nonce: &str, audience: &str) -> Value {
        self.vp_token_of(nonce, audience, &[("example-credential", "example-value")])
            .await
    }

    /// The holder's VP token for a request with `nonce` of `audience`: for each of `answers`, a credential query ID and
    /// the value of the claim `example_claim`, one presentation of one credential as [`Wallet::vp_token`] makes it.
    #[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
    pub async fn vp_token_of(&self, nonce: &str, audience: &str, answers: &[(&str, &str)]) -> Value {
        use identity_kit::did::Did;
        use identity_kit::vc::{Jwt, Presentation};
        use oid4vc_core::types::string_or_object::StringOrObject;
        use oid4vp::dcql::dcql_query::CredentialQueryId;
        use oid4vp::token::verifiable_presentation_jwt::VerifiablePresentationJwt;
        use oid4vp::token::vp_token::Presentations;
        use oid4vp::token::vp_token_builder::VpTokenBuilder;

        let holder_did = self.holder_did().await;
        let issuer_did = self.issuer_did().await;
        let now = chrono::Utc::now().timestamp();
        let mut builder = VpTokenBuilder::new();
        for (query_id, value) in answers {
            let credential = signed_by(
                &self.issuer,
                json!({
                    "iss": issuer_did,
                    "sub": holder_did,
                    "iat": 1_767_225_600,
                    "exp": 4_102_444_800_i64,
                    "vc": {
                        "@context": ["https://www.w3.org/2018/credentials/v1"],
                        "type": ["VerifiableCredential", "ExampleCredential"],
                        "issuanceDate": "2026-01-01T00:00:00Z",
                        "issuer": issuer_did,
                        "credentialSubject": { "id": holder_did, "example_claim": value },
                    },
                }),
                self.did_method,
            )
            .await;
            let presentation = VerifiablePresentationJwt::builder()
                .iss(holder_did.clone())
                .sub(holder_did.clone())
                .aud(audience.to_string())
                .nonce(nonce.to_string())
                .exp(now + 600)
                .iat(now)
                .verifiable_presentation(
                    Presentation::new()
                        .with_holder(Did::parse(&holder_did).unwrap())
                        .with_credential(Jwt::new(credential).unwrap()),
                )
                .build()
                .unwrap();
            let presentation = signed_by(
                &self.holder,
                serde_json::to_value(presentation).unwrap(),
                self.did_method,
            )
            .await;
            builder = builder.add_presentations(
                CredentialQueryId::try_new((*query_id).to_string()).unwrap(),
                Presentations::try_new(vec![StringOrObject::from(presentation)]).unwrap(),
            );
        }
        serde_json::to_value(builder.build().unwrap()).unwrap()
    }
}

/// A DCQL query of one `jwt_vc_json` credential of the type `ExampleCredential` with the claim `example_claim` for each
/// of `query_ids`.
pub fn dcql_query(query_ids: &[&str]) -> DcqlQuery {
    serde_json::from_value(json!({
        "credentials": query_ids.iter().map(|id| json!({
            "id": id,
            "format": "jwt_vc_json",
            "meta": { "type_values": [["VerifiableCredential", "ExampleCredential"]] },
            "claims": [{ "path": ["credentialSubject", "example_claim"] }],
        })).collect::<Vec<_>>(),
    }))
    .unwrap()
}
