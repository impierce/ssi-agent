//! The aggregate `offer` and the read model `offers`.

use super::{assert_one_invariant_per_error, command_of, model, with_only_feature, ISSUANCE};
use agent_secret_manager::subject::Subject;
use agent_shared::conformance::CqrsAdapter;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cqrs_es::Aggregate as _;
use jsonwebtoken::Algorithm;
use model_conformance::{assert_inventory, run_features, Fixtures, Inventory};
use serde_json::{json, Value};
use std::any::type_name;
use std::collections::BTreeSet;
use std::sync::Arc;
use strum::VariantNames as _;
use wiremock::matchers::{method, path, query_param_contains};
use wiremock::{Mock, MockServer, ResponseTemplate};

use ::agent_issuance::offer::{aggregate::Offer, command::OfferCommand, error::OfferError, event::OfferEvent};
use ::agent_issuance::services::IssuanceServices;

pub(super) const OFFER: &str = "offer";

/// The features of the aggregate, by name. Each is run with the configuration its name gives.
const FEATURES: [&str; 2] = ["offer", "offer-by-reference"];

/// The error variants no command returns: they belong to the token endpoint, which moved to the authorization
/// context, or to checks of a proof that the library makes.
const UNRETURNED_ERRORS: [&str; 6] = [
    "MissingProofIssuerError",
    "UnsupportedTokenRequestGrantTypeError",
    "MissingTxCodeError",
    "InvalidTxCodeError",
    "UnrequestedTxCodeError",
    "InvalidPreAuthorizedCodeError",
];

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

#[test]
fn offer_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: OFFER,
            aggregate_type: Offer::TYPE,
            aggregate_rust_type: type_name::<Offer>(),
            command_enum: type_name::<OfferCommand>(),
            command_variants: OfferCommand::VARIANTS,
            event_enum: type_name::<OfferEvent>(),
            event_variants: OfferEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        OFFER,
        type_name::<OfferError>(),
        OfferError::VARIANTS,
        &UNRETURNED_ERRORS,
    );
}

/// The command `variant` of an offer, from the data of a scenario.
fn offer_command(variant: &str, data: Value) -> Result<OfferCommand, String> {
    use ::agent_issuance::offer::aggregate::{DeliveryMethod, DeliveryOptions};
    use oid4vci::credential_issuer::{
        authorization_server_metadata::AuthorizationServerMetadata,
        credential_issuer_metadata::CredentialIssuerMetadata,
    };
    use oid4vci::credential_offer::{GrantType, TxCodeConstraints};
    use oid4vci::credential_request::CredentialRequest;

    command_of!(variant, data, OfferCommand {
        CreateCredentialOffer {
            offer_id: String,
            template_ids: Vec<String>,
            grant_types: Vec<GrantType>,
            tx_code_constraints: Option<TxCodeConstraints>,
            delivery_options: Option<DeliveryOptions>,
        },
        AddCredentials { offer_id: String, credential_ids: Vec<String>, template_ids: Vec<String> },
        SendCredentialOffer { offer_id: String, delivery_method: DeliveryMethod },
        VerifyCredentialRequest {
            offer_id: String,
            credential_issuer_metadata: Box<CredentialIssuerMetadata>,
            authorization_server_metadata: Box<AuthorizationServerMetadata>,
            credential_request: CredentialRequest,
            is_public_offer: bool,
        },
        CreateCredentialResponse { offer_id: String, signed_credentials: Vec<(Value, Option<String>)> },
    })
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
async fn key_proof(holder: Arc<Subject>, algorithm: Algorithm, audience: &str) -> String {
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

/// A key proof whose header names its key by `jwk`; the aggregate refuses it before it looks at the signature.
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
async fn wallet(status: u16) -> MockServer {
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
    use agent_secret_manager::service::Service as _;

    let model = with_only_feature(feature);
    let services = IssuanceServices::default().await;
    let adapter = CqrsAdapter::<Offer>::new(&model, ISSUANCE, OFFER, services, offer_command);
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

/// With offers by reference. The configuration is changed in memory and set back, as the tests of the offer routes
/// do; no file is written.
#[tokio::test]
#[serial_test::serial]
async fn offer_behaves_as_modelled_by_reference() {
    use agent_shared::config::set_config;

    /// Sets offers by value back when the test ends, also when it fails.
    struct ByValueAgain;
    impl Drop for ByValueAgain {
        fn drop(&mut self) {
            set_config().credential_offer_by_value_enabled = true;
        }
    }

    let _by_value_again = ByValueAgain;
    set_config().credential_offer_by_value_enabled = false;
    let fixtures = Fixtures::new().matcher(
        "<random pre-authorized code>",
        random_string(64, |c| c.is_ascii_hexdigit()),
    );
    offer_behaves_as_modelled("offer-by-reference", fixtures).await;
}

pub(super) const OFFERS: &str = "offers";

/// Feeds the events of offers into the views of `state`, each under the ID its `offer_id` names, and returns the
/// others.
pub(super) async fn feed_offers(
    state: &mut ::agent_issuance::state::IssuanceState,
    given: Vec<model_conformance::ScopedMessage>,
) -> Result<Vec<model_conformance::ScopedMessage>, String> {
    use ::agent_issuance::offer::views::{all_offers::AllOffersView, OfferView};

    let mut views = super::Views::<Offer, OfferView, AllOffersView>::new(OFFER, "all_offers")?;
    let mut rest = Vec::new();
    for scoped in given {
        if scoped.aggregate.as_deref() == Some(OFFER) {
            let id = super::parameter(&scoped.event, "offer_id")?;
            views.feed(&id, scoped.event).await?;
        } else {
            rest.push(scoped);
        }
    }
    state.query.offer = views.one;
    state.query.all_offers = views.all;
    Ok(rest)
}

/// Answers the queries of the offers through the routes of `agent_api_http`, on the views of the offers and the
/// public offers fed with the scenario's events.
struct OffersAdapter;

impl model_conformance::ReadModelAdapter for OffersAdapter {
    async fn query(
        &self,
        given: Vec<model_conformance::ScopedMessage>,
        query: model_conformance::Message,
    ) -> Result<Value, String> {
        let mut state = super::issuance_state().await;
        let rest = feed_offers(&mut state, given).await?;
        let rest = super::public_offer::feed_public_offers(&mut state, rest).await?;
        if let Some(other) = rest.first() {
            return Err(format!(
                "event `{}` of `{:?}` is not fed",
                other.event.name, other.aggregate
            ));
        }
        let offer_id = || super::parameter(&query, "offer_id");
        let path = match query.name.as_str() {
            "get-offer" => format!("/v0/offers/{}", offer_id()?),
            "list-offers" => "/v0/offers".to_string(),
            "get-credential-offer" => format!("/openid4vci/credential-offer/{}", offer_id()?),
            other => return Err(format!("no query `{other}`")),
        };
        super::get(Arc::new(state), &path).await
    }
}

#[tokio::test]
async fn offers_answer_as_modelled() {
    model_conformance::run_read_model_features(&model(), ISSUANCE, OFFERS, &Fixtures::new(), &[], &OffersAdapter)
        .await
        .assert_conforms();
}
