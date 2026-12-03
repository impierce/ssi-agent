//! The scenarios of the aggregate `offer` against its deciders: wallets on mock servers, holders of the test subject's
//! `did:key` keys, the instance's keys of the test subject. The feature `offer-by-reference` runs with offers by
//! reference, set in memory and set back.

use crate::conformance::{data, decide, model, size, typed_events, ISSUANCE};
use crate::conformance_credential::with_only_feature;
use crate::offer::{
    add_credentials, create_credential_offer, create_credential_response, send_credential_offer,
    verify_credential_request, AddCredentials, CreateCredentialOffer, CreateCredentialResponse, DeliveryMethod,
    DeliveryOptions, OfferEvent, SendCredentialOffer, VerifyCredentialRequest,
};
use crate::services::Services;
use agent_secret_manager::subject::Subject;
use agent_shared::config::config;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::Algorithm;
use model_conformance::{run_features, Fixtures, Message, Outcome, ScenarioAdapter};
use oid4vci::credential_issuer::{
    authorization_server_metadata::AuthorizationServerMetadata, credential_issuer_metadata::CredentialIssuerMetadata,
};
use oid4vci::credential_offer::{GrantType, TxCodeConstraints};
use oid4vci::credential_request::CredentialRequest;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use wiremock::matchers::{method, path, query_param_contains};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub(crate) const OFFER: &str = "offer";

/// The features of the aggregate, by name. Each is run with the configuration its name gives.
const FEATURES: [&str; 2] = ["offer", "offer-by-reference"];

/// The credential issuer of the test configuration.
const ISSUER: &str = "https://my-domain.example.org/";

#[test]
fn every_feature_of_offer_is_run() {
    let features: BTreeSet<String> = model()
        .features_of(ISSUANCE, OFFER)
        .map(|feature| feature.name.clone())
        .collect();
    assert_eq!(features, FEATURES.into_iter().map(String::from).collect());
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateData {
    offer_id: String,
    template_ids: Vec<String>,
    grant_types: Vec<GrantType>,
    tx_code_constraints: Option<TxCodeConstraints>,
    delivery_options: Option<DeliveryOptions>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddData {
    offer_id: String,
    credential_ids: Vec<String>,
    template_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendData {
    offer_id: String,
    delivery_method: DeliveryMethod,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyData {
    offer_id: String,
    credential_issuer_metadata: Box<CredentialIssuerMetadata>,
    authorization_server_metadata: Box<AuthorizationServerMetadata>,
    credential_request: CredentialRequest,
    is_public_offer: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseData {
    offer_id: String,
    signed_credentials: Vec<(Value, Option<String>)>,
}

/// Runs the scenarios of offers on the deciders, with the configuration the facade would read and `issuer`.
pub(crate) struct OfferAdapter {
    pub(crate) issuer: Arc<Subject>,
    pub(crate) services: Services,
}

impl ScenarioAdapter for OfferAdapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let history = typed_events::<OfferEvent>(OFFER, history)?;
        let Message { name, data: when } = when;
        let services = self.services.clone();
        let (public_url, credential_offer_uri, by_value) = {
            let config = config();
            (
                config.public_url.clone(),
                config.credential_offer_uri.clone(),
                config.credential_offer_by_value_enabled,
            )
        };
        match name.as_str() {
            "create-credential-offer" => {
                let CreateData {
                    offer_id,
                    template_ids,
                    grant_types,
                    tx_code_constraints,
                    delivery_options,
                } = data(when)?;
                let command = CreateCredentialOffer {
                    offer_id,
                    template_ids,
                    grant_types,
                    tx_code_constraints,
                    delivery_options,
                    credential_issuer: public_url,
                    credential_offer_uri,
                    by_value,
                    only_if_new: false,
                };
                decide(&create_credential_offer(size(), services), history, command).await
            }
            "add-credentials" => {
                let AddData {
                    offer_id,
                    credential_ids,
                    template_ids,
                } = data(when)?;
                let command = AddCredentials {
                    offer_id,
                    credential_ids,
                    template_ids,
                    by_value,
                };
                decide(&add_credentials(size(), services), history, command).await
            }
            "send-credential-offer" => {
                let SendData {
                    offer_id,
                    delivery_method,
                } = data(when)?;
                let command = SendCredentialOffer {
                    offer_id,
                    delivery_method,
                    public_url,
                };
                let decider = send_credential_offer(size(), services, reqwest::Client::new());
                decide(&decider, history, command).await
            }
            // TODO: refactor test
            "verify-credential-request" => {
                let VerifyData {
                    offer_id,
                    credential_issuer_metadata,
                    authorization_server_metadata,
                    credential_request,
                    is_public_offer,
                } = data(when)?;
                let command = VerifyCredentialRequest {
                    offer_id,
                    credential_issuer_metadata,
                    authorization_server_metadata,
                    credential_request,
                    is_public_offer,
                };
                let decider = verify_credential_request(size(), services, Arc::clone(&self.issuer));
                decide(&decider, history, command).await
            }
            "create-credential-response" => {
                let ResponseData {
                    offer_id,
                    signed_credentials,
                } = data(when)?;
                let command = CreateCredentialResponse {
                    offer_id,
                    signed_credentials,
                };
                decide(&create_credential_response(size(), services), history, command).await
            }
            other => Err(format!("no command `{other}` of `{OFFER}`")),
        }
    }
}

/// Checks that a value is a string of `length` characters each of which `allowed` accepts.
fn random_string(length: usize, allowed: fn(char) -> bool) -> impl Fn(&Value) -> Result<(), String> {
    move |value| match value.as_str() {
        Some(text) if text.chars().count() == length && text.chars().all(allowed) => Ok(()),
        _ => Err(format!("{value} is no random string of {length} characters")),
    }
}

/// Checks that a value is the credential offer string of `offer-1` by value for `template-1` with a random
/// pre-authorized code, with the transaction code constraints `tx_code` if any.
fn offer_by_value(tx_code: Option<Value>) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let encoded = text
            .strip_prefix("openid-credential-offer://?credential_offer=")
            .ok_or_else(|| format!("`{text}` is no credential offer by value"))?;
        let decoded: String = url::form_urlencoded::parse(format!("x={encoded}").as_bytes())
            .next()
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        let mut offer: Value = serde_json::from_str(&decoded).map_err(|error| error.to_string())?;
        let grant = &mut offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"];
        random_string(64, |c| c.is_ascii_hexdigit())(&grant["pre-authorized_code"])?;
        grant["pre-authorized_code"] = json!("<code>");
        let mut expected_grant = json!({ "pre-authorized_code": "<code>" });
        if let Some(tx_code) = &tx_code {
            expected_grant["tx_code"] = tx_code.clone();
        }
        let expected = json!({
            "credential_issuer": ISSUER,
            "credential_configuration_ids": ["template-1"],
            "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": expected_grant },
        });
        if offer == expected {
            Ok(())
        } else {
            Err(format!("the offer is {offer}, not {expected}"))
        }
    }
}

/// A key proof of `holder`'s `did:key` signed with `algorithm` for the credential issuer `audience`.
pub(crate) async fn key_proof(holder: Arc<Subject>, algorithm: Algorithm, audience: &str) -> String {
    let proof = oid4vci::Proof::builder()
        .proof_type(oid4vci::proof::ProofType::Jwt)
        .algorithm(algorithm)
        .signer(holder)
        .aud(audience.to_string())
        .iat(1_767_225_600)
        .subject_syntax_type("did:key".to_string())
        .build()
        .await
        .unwrap();
    match proof {
        oid4vci::Proof::Jwt { jwt } => jwt,
    }
}

/// A key proof whose header names its key by `jwk`; the decider refuses it before it looks at the signature.
fn key_proof_with_jwk() -> String {
    let header = URL_SAFE_NO_PAD.encode(
        json!({
            "alg": "EdDSA",
            "typ": "openid4vci-proof+jwt",
            "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
        })
        .to_string(),
    );
    let claims = URL_SAFE_NO_PAD.encode(json!({ "aud": ISSUER, "iat": 1_767_225_600 }).to_string());
    format!("{header}.{claims}.ZXhhbXBsZS1zaWduYXR1cmU")
}

/// The fixtures of the scenarios: wallets on mock servers, holders of the test subject's `did:key` keys.
async fn fixtures(wallet: &MockServer, refusing_wallet: &MockServer) -> Fixtures {
    use oid4vc_core::Subject as _;

    let holder = Arc::new(Subject::test_subject().await);
    let holder_did = holder.identifier("did:key", Algorithm::EdDSA).await.unwrap();
    let other_did = holder.identifier("did:key", Algorithm::ES256).await.unwrap();

    Fixtures::new()
        .matcher(
            "<random pre-authorized code>",
            random_string(64, |c| c.is_ascii_hexdigit()),
        )
        .matcher(
            "<random 4-digit transaction code>",
            random_string(4, |c| c.is_ascii_digit()),
        )
        .matcher(
            "<credential offer of offer-1 by value: template-1, pre-authorized code with a 4-digit transaction code>",
            offer_by_value(Some(json!({ "input_mode": "numeric", "length": 4 }))),
        )
        .matcher(
            "<credential offer of offer-1 by value: template-1, pre-authorized code>",
            offer_by_value(None),
        )
        .value("<URL of the wallet>", format!("{}/", wallet.uri()))
        .value("<URL of a wallet answering 404>", format!("{}/", refusing_wallet.uri()))
        .value("<URL of an unreachable wallet>", "http://127.0.0.1:9/")
        .value(
            "<key proof of the holder>",
            key_proof(holder.clone(), Algorithm::EdDSA, ISSUER).await,
        )
        .value(
            "<key proof of another holder>",
            key_proof(holder.clone(), Algorithm::ES256, ISSUER).await,
        )
        .value(
            "<key proof of the holder for another issuer>",
            key_proof(holder, Algorithm::EdDSA, "https://other.example.org/").await,
        )
        .value("<key proof of the holder naming its key by jwk>", key_proof_with_jwk())
        .value("<DID of the holder>", holder_did)
        .value("<DID of another holder>", other_did)
}

/// A wallet on a mock server that answers `status` to a credential offer sent to `credential_offer`.
pub(crate) async fn wallet(status: u16) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/credential_offer"))
        .and(query_param_contains("credential_offer", "template-1"))
        .respond_with(ResponseTemplate::new(status))
        .mount(&server)
        .await;
    server
}

async fn offer_behaves_as_modelled(feature: &str, fixtures: Fixtures) {
    let model = with_only_feature(feature);
    let adapter = OfferAdapter {
        issuer: Arc::new(Subject::test_subject().await),
        services: crate::conformance::services(),
    };
    run_features(&model, ISSUANCE, OFFER, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

#[tokio::test]
#[serial_test::serial]
async fn offer_behaves_as_modelled_by_value() {
    let accepting_wallet = wallet(200).await;
    let refusing_wallet = wallet(404).await;
    offer_behaves_as_modelled("offer", fixtures(&accepting_wallet, &refusing_wallet).await).await;
}

/// Sets offers by value back when it is dropped, also when a test fails.
pub(crate) struct ByValueAgain;

impl ByValueAgain {
    /// Sends offers by reference until the value is dropped.
    pub(crate) fn by_reference() -> Self {
        agent_shared::config::set_config().credential_offer_by_value_enabled = false;
        Self
    }
}

impl Drop for ByValueAgain {
    fn drop(&mut self) {
        agent_shared::config::set_config().credential_offer_by_value_enabled = true;
    }
}

/// With offers by reference. The configuration is changed in memory and set back; no file is written.
#[tokio::test]
#[serial_test::serial]
async fn offer_behaves_as_modelled_by_reference() {
    let _by_value_again = ByValueAgain::by_reference();
    let fixtures = Fixtures::new().matcher(
        "<random pre-authorized code>",
        random_string(64, |c| c.is_ascii_hexdigit()),
    );
    offer_behaves_as_modelled("offer-by-reference", fixtures).await;
}
