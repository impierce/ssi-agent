//! Checks the aggregate and views of this crate against the model of the `verification` bounded context under
//! `model/verification`: their command and event names (layer 1), the scenarios of the aggregate's features (layer 2),
//! run with the `cqrs-es` test framework, and those of the read model's features (layer 3), answered by the HTTP API
//! of `agent_api_http`.
//!
//! The model describes `bc-verification`. Where this crate behaves differently, the scenario is listed as a known
//! difference ([`known_differences`]), documented in `model/verification/BEHAVIOUR-CHANGES.md`.
//!
//! The scenarios run against `::agent_verification`, the build of this crate that `agent_api_http` uses. The instance
//! is the test subject of the secret manager; the wallet is played by keys of an in-memory key store. The tests are
//! serial with the other tests of this crate, which change the preferred DID method of the configuration in memory;
//! the values that depend on it are fixtures computed from the services, not literals of the model.

use agent_secret_manager::service::Service as _;
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::{get_preferred_signing_algorithm, SupportedDidMethod};
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cqrs_es::{Aggregate, EventEnvelope, Query as _};
use identity_kit::jose::{JwsAlgorithm, KeyType};
use identity_kit::keys::{InMemoryKeyStore, KeySpec, KeyStore as _};
use jsonwebtoken::{Algorithm, Header};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_documented, assert_inventory, assert_scenario_data, run_features, run_read_model_features,
    Fixtures, Inventory, KnownDifference, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use oid4vc_core::Subject as _;
use oid4vc_manager::methods::key_method::KeySubject;
use serde_json::{json, Value};
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use strum::VariantNames as _;
use tower::ServiceExt as _;

use ::agent_verification::authorization_request::{
    aggregate::AuthorizationRequest, command::AuthorizationRequestCommand, error::AuthorizationRequestError,
    event::AuthorizationRequestEvent, views::all_authorization_requests::AllAuthorizationRequestsView,
};
use ::agent_verification::services::VerificationServices;

const VERIFICATION: &str = "verification";
const AUTHORIZATION_REQUEST: &str = "authorization-request";

/// The aggregates of the `verification` bounded context, by their name in the model.
const AGGREGATES: [&str; 1] = [AUTHORIZATION_REQUEST];

/// The read models of the `verification` bounded context, by their name in the model.
const READ_MODELS: [&str; 1] = ["authorization-requests"];

/// The features of the aggregate, by name. Each is run with the services its name gives.
const FEATURES: [&str; 2] = ["authorization-request", "authorization-request-without-signing-key"];

/// The error variants no command returns, which no invariant names: the builders of the requests fail only on a
/// missing parameter, and the aggregate sets every one.
const UNRETURNED_ERRORS: [&str; 1] = ["AuthorizationRequestBuilderError"];

/// The ID of the view of all requests.
const ALL_AUTHORIZATION_REQUESTS: &str = "all_authorization_requests";

/// The `state`, and so the ID, of the requests of the scenarios.
const STATE: &str = "state-1";

/// The nonce of the requests of the scenarios.
const NONCE: &str = "example-nonce";

/// The request URI of a request, as the test configuration makes it.
fn request_uri(state: &str) -> String {
    format!("https://my-domain.example.org/request/{state}")
}

fn model() -> Model {
    Model::load().unwrap()
}

/// The model with only the feature `feature` among those of aggregates and read models of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(VERIFICATION);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// The features run with services of their own are all the features of the aggregate, so that every one is run.
#[test]
fn every_feature_of_authorization_request_is_run() {
    let mut features: Vec<String> = model()
        .features_of(VERIFICATION, AUTHORIZATION_REQUEST)
        .map(|feature| feature.name.clone())
        .collect();
    features.sort();
    assert_eq!(features, FEATURES);
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_verification_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: VERIFICATION,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), VERIFICATION);
}

#[test]
fn authorization_request_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: VERIFICATION,
            aggregate: AUTHORIZATION_REQUEST,
            aggregate_type: AuthorizationRequest::TYPE,
            aggregate_rust_type: type_name::<AuthorizationRequest>(),
            command_enum: type_name::<AuthorizationRequestCommand>(),
            command_variants: AuthorizationRequestCommand::VARIANTS,
            event_enum: type_name::<AuthorizationRequestEvent>(),
            event_variants: AuthorizationRequestEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

/// Each error variant some command returns is named by exactly one invariant of the aggregate in the model, each
/// invariant names one, and none names a variant of [`UNRETURNED_ERRORS`].
#[test]
fn one_invariant_per_error() {
    let model = model();
    let aggregate = model.aggregate(VERIFICATION, AUTHORIZATION_REQUEST).unwrap();
    let enum_name = type_name::<AuthorizationRequestError>().rsplit("::").next().unwrap();
    let named = |variant: &str| format!("`{enum_name}::{variant}`");
    let mut problems = Vec::new();
    for variant in AuthorizationRequestError::VARIANTS {
        let invariants: Vec<&str> = aggregate
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&named(variant)))
            .map(|invariant| invariant.name.as_str())
            .collect();
        let expected = usize::from(!UNRETURNED_ERRORS.contains(variant));
        if invariants.len() != expected {
            problems.push(format!(
                "{} is named by the invariants {invariants:?}, not by {expected}",
                named(variant)
            ));
        }
    }
    for invariant in &aggregate.invariants {
        if !AuthorizationRequestError::VARIANTS
            .iter()
            .any(|variant| invariant.rule.contains(&named(variant)))
        {
            problems.push(format!(
                "invariant `{}` names no variant of `{enum_name}`",
                invariant.name
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "invariants and errors of aggregate `{AUTHORIZATION_REQUEST}` disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

/// Builds the command `variant` of an enum whose variants are structs or units, from the data of a scenario, which
/// must have exactly the fields of the variant. The enum deserializes untagged, which cannot tell variants apart.
macro_rules! command_of {
    ($variant:expr, $data:expr, $enum:ident { $($name:ident $({ $($field:ident : $ty:ty),* $(,)? })?),* $(,)? }) => {
        match $variant {
            $(stringify!($name) => command_of!(@variant $data, $enum, $name $({ $($field : $ty),* })?),)*
            other => Err(format!("no command `{other}`")),
        }
    };
    (@variant $data:expr, $enum:ident, $name:ident { $($field:ident : $ty:ty),* }) => {{
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Data {
            $($field: $ty),*
        }
        let Data { $($field),* } = from_data($data)?;
        Ok($enum::$name { $($field),* })
    }};
    (@variant $data:expr, $enum:ident, $name:ident) => {{
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Data {}
        let Data {} = from_data($data)?;
        Ok($enum::$name)
    }};
}

/// The command `variant` of an authorization request, from the data of a scenario.
fn authorization_request_command(variant: &str, data: Value) -> Result<AuthorizationRequestCommand, String> {
    use ::agent_verification::generic_oid4vc::GenericAuthorizationResponse;
    use oid4vp::dcql::dcql_query::DcqlQuery;

    command_of!(variant, data, AuthorizationRequestCommand {
        CreateAuthorizationRequest {
            state: String,
            nonce: String,
            dcql_query: Option<DcqlQuery>,
            alternative_response_mode: Option<String>,
        },
        SignAuthorizationRequestObject,
        VerifyAuthorizationResponse { authorization_response: GenericAuthorizationResponse },
    })
}

/// A `did:key` subject over the Ed25519 key an in-memory key store generates from `seed`, in place of a wallet's or
/// a credential issuer's key.
async fn key_subject(seed: [u8; 32]) -> Arc<KeySubject> {
    let store = InMemoryKeyStore::with_seed(seed);
    let key = store
        .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
        .await
        .unwrap();
    Arc::new(KeySubject::from_key_store(Arc::new(store), key, None).await.unwrap())
}

/// The DID of `subject` as `did:key` with `EdDSA`.
async fn did_of(subject: &KeySubject) -> String {
    subject.identifier("did:key", Algorithm::EdDSA).await.unwrap()
}

/// A JWT with `claims`, signed by `subject` with `EdDSA` under its `did:key` verification method.
async fn signed_by(subject: &Arc<KeySubject>, claims: Value) -> String {
    oid4vc_core::jwt::encode(subject.clone(), Header::new(Algorithm::EdDSA), claims, "did:key")
        .await
        .unwrap()
}

/// The holder's VP token for the request of the scenarios with `nonce` for `audience`: one presentation for the
/// credential query `example-credential`, of a `jwt_vc_json` credential of the type `ExampleCredential` that the
/// credential issuer issued to the holder, with the claim `example_claim`.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
async fn vp_token(holder: &Arc<KeySubject>, issuer: &Arc<KeySubject>, nonce: &str, audience: &str) -> Value {
    use identity_kit::did::Did;
    use identity_kit::vc::{Jwt, Presentation};
    use oid4vc_core::types::string_or_object::StringOrObject;
    use oid4vp::dcql::dcql_query::CredentialQueryId;
    use oid4vp::token::verifiable_presentation_jwt::VerifiablePresentationJwt;
    use oid4vp::token::vp_token::Presentations;
    use oid4vp::token::vp_token_builder::VpTokenBuilder;

    let holder_did = did_of(holder).await;
    let issuer_did = did_of(issuer).await;
    let credential = signed_by(
        issuer,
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
                "credentialSubject": { "id": holder_did, "example_claim": "example-value" },
            },
        }),
    )
    .await;
    let now = chrono::Utc::now().timestamp();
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
    let presentation = signed_by(holder, serde_json::to_value(presentation).unwrap()).await;
    let vp_token = VpTokenBuilder::new()
        .add_presentations(
            CredentialQueryId::try_new("example-credential".to_string()).unwrap(),
            Presentations::try_new(vec![StringOrObject::from(presentation)]).unwrap(),
        )
        .build()
        .unwrap();
    serde_json::to_value(vp_token).unwrap()
}

/// The holder's ID token for a request of `client_id`, as a SIOPv2 provider makes it.
async fn id_token(holder: &Arc<KeySubject>, client_id: &str) -> String {
    let holder_did = did_of(holder).await;
    let now = chrono::Utc::now().timestamp();
    signed_by(
        holder,
        json!({
            "iss": holder_did,
            "sub": holder_did,
            "aud": client_id,
            "nonce": NONCE,
            "exp": now + 600,
            "iat": now,
        }),
    )
    .await
}

/// `jwt` with the signature of `other` instead of its own.
fn with_signature_of(jwt: &str, other: &str) -> String {
    let (signed, _) = jwt.rsplit_once('.').unwrap();
    let (_, signature) = other.rsplit_once('.').unwrap();
    format!("{signed}.{signature}")
}

/// The request by reference of a request of `client_id` named `state`.
fn by_reference(client_id: &str, state: &str) -> String {
    let encode = |value: &str| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
    format!(
        "openid://?client_id={}&request_uri={}",
        encode(client_id),
        encode(&request_uri(state))
    )
}

/// Checks that a value is a request object of the request named [`STATE`] with `response_type`, signed by `kid`
/// with `algorithm` and verifying with `public_key`.
fn request_object(
    response_type: &'static str,
    kid: String,
    algorithm: Algorithm,
    public_key: Vec<u8>,
) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let jwt = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let header = jsonwebtoken::decode_header(jwt).map_err(|error| error.to_string())?;
        if header.typ.as_deref() != Some("oauth-authz-req+jwt") {
            return Err(format!("the type is {:?}, not `oauth-authz-req+jwt`", header.typ));
        }
        if header.alg != algorithm || header.kid.as_deref() != Some(kid.as_str()) {
            return Err(format!(
                "signed with {:?} by {:?}, not with {algorithm:?} by `{kid}`",
                header.alg, header.kid
            ));
        }
        let claims: Value =
            oid4vc_core::jwt::decode(jwt, public_key.clone(), algorithm).map_err(|error| error.to_string())?;
        if claims["state"] != STATE || claims["response_type"] != response_type {
            return Err(format!(
                "the request object is of the `state` {} and `response_type` {}",
                claims["state"], claims["response_type"]
            ));
        }
        Ok(())
    }
}

/// The fixtures of the scenarios of the aggregate, for the instance of `services`.
async fn fixtures(services: &VerificationServices) -> Fixtures {
    use oid4vc_core::{Sign as _, Verify as _};

    let did_method = services.relying_party.default_subject_syntax_type().to_string();
    let verifier_did = services
        .verifier
        .identifier(&did_method, get_preferred_signing_algorithm())
        .await
        .unwrap();
    let openid4vp_client_id = format!("decentralized_identifier:{verifier_did}");
    let signing_algorithm = services.relying_party.supported_signing_algorithms[0];
    let kid = services.verifier.key_id(&did_method, signing_algorithm).await.unwrap();
    let public_key = services.verifier.public_key(&kid).await.unwrap();

    let holder = key_subject(*b"conformance-holder-key..........").await;
    let issuer = key_subject(*b"conformance-issuer-key..........").await;
    let holder_id_token = id_token(&holder, &verifier_did).await;
    let other_id_token = id_token(&issuer, &verifier_did).await;

    Fixtures::new()
        .value("<DID of the verifier>", verifier_did.as_str())
        .value("<OpenID4VP client ID of the verifier>", openid4vp_client_id.as_str())
        .value(
            "<SIOPv2 request of state-1 by reference>",
            by_reference(&verifier_did, STATE),
        )
        .value(
            "<SIOPv2 request of the empty state by reference>",
            by_reference(&verifier_did, ""),
        )
        .value(
            "<OpenID4VP request of state-1 by reference>",
            by_reference(&openid4vp_client_id, STATE),
        )
        .matcher(
            "<SIOPv2 request object of state-1 signed by the verifier>",
            request_object("id_token", kid.clone(), signing_algorithm, public_key.clone()),
        )
        .matcher(
            "<OpenID4VP request object of state-1 signed by the verifier>",
            request_object("vp_token", kid, signing_algorithm, public_key),
        )
        .value("<ID token of the holder for state-1>", holder_id_token.as_str())
        .value(
            "<ID token of the holder with an invalid signature>",
            with_signature_of(&holder_id_token, &other_id_token),
        )
        .value(
            "<VP token of the holder for state-1>",
            vp_token(&holder, &issuer, NONCE, &openid4vp_client_id).await,
        )
        .value(
            "<VP token of the holder for another nonce>",
            vp_token(&holder, &issuer, "example-other-nonce", &openid4vp_client_id).await,
        )
        .value("<DID of the holder>", did_of(&holder).await)
        .value("<DID of the credential issuer>", did_of(&issuer).await)
}

/// Runs the scenarios of `feature` with `services`, using the fixtures of `fixtures` its scenarios name.
async fn authorization_request_behaves_as_modelled(
    feature: &str,
    services: Arc<VerificationServices>,
    fixtures: Fixtures,
) {
    let model = with_only_feature(feature);
    let adapter = CqrsAdapter::<AuthorizationRequest>::new(
        &model,
        VERIFICATION,
        AUTHORIZATION_REQUEST,
        services,
        authorization_request_command,
    );
    run_features(
        &model,
        VERIFICATION,
        AUTHORIZATION_REQUEST,
        &fixtures,
        // The known differences are scenarios of the feature `authorization-request`.
        &if feature == "authorization-request" {
            known_differences()
        } else {
            Vec::new()
        },
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
#[serial_test::serial]
async fn authorization_request_behaves_as_modelled_with_the_test_services() {
    let services = VerificationServices::default().await;
    let fixtures = fixtures(&services).await;
    authorization_request_behaves_as_modelled("authorization-request", services, fixtures).await;
}

/// The test subject, whose verification methods cannot sign: each has a key that is unavailable.
async fn subject_without_signing_keys() -> Subject {
    let subject = Subject::test_subject().await;
    for did_method in [SupportedDidMethod::Key, SupportedDidMethod::Jwk] {
        for algorithm in [Algorithm::ES256, Algorithm::EdDSA] {
            let method = subject
                .get_verification_method_id(StorageKey::new(did_method, algorithm))
                .await
                .unwrap();
            subject
                .set_method_key(
                    method,
                    MethodKey::Unavailable("the key provider is unreachable".to_string()),
                )
                .await;
        }
    }
    subject
}

#[tokio::test]
#[serial_test::serial]
async fn authorization_request_behaves_as_modelled_without_signing_key() {
    let services = Arc::new(VerificationServices::new(Arc::new(
        subject_without_signing_keys().await,
    )));
    let verifier_did = services
        .verifier
        .identifier(
            &services.relying_party.default_subject_syntax_type().to_string(),
            get_preferred_signing_algorithm(),
        )
        .await
        .unwrap();
    let fixtures = Fixtures::new().value("<DID of the verifier>", verifier_did);
    authorization_request_behaves_as_modelled("authorization-request-without-signing-key", services, fixtures).await;
}

/// The views of the requests, fed one event at a time through the queries the application registers for them. The
/// events after a `created` belong to the request named by its `state`.
struct Views {
    names: Names,
    one: Arc<MemViewRepository<AuthorizationRequest, AuthorizationRequest>>,
    all: Arc<MemViewRepository<AllAuthorizationRequestsView, AuthorizationRequest>>,
    sequences: HashMap<String, usize>,
    current: Option<String>,
}

impl Views {
    fn new() -> Result<Self, String> {
        Ok(Self {
            names: model()
                .names(VERIFICATION, AUTHORIZATION_REQUEST)
                .map_err(|error| error.0)?,
            one: Arc::default(),
            all: Arc::default(),
            sequences: HashMap::new(),
            current: None,
        })
    }

    async fn feed(&mut self, event: Message) -> Result<(), String> {
        if event.name == "created" {
            let state = event.data["authorization_request"]["state"]
                .as_str()
                .ok_or_else(|| "event `created` without `state`".to_string())?;
            self.current = Some(state.to_string());
        }
        let aggregate_id = self
            .current
            .clone()
            .ok_or_else(|| format!("event `{}` before any `created`", event.name))?;
        let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: AuthorizationRequestEvent = from_tagged(variant, event.data)
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = self.sequences.entry(aggregate_id.clone()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.clone(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        generic_query(Arc::clone(&self.one))
            .dispatch(&aggregate_id, std::slice::from_ref(&envelope))
            .await;
        ListAllQuery::new(Arc::clone(&self.all), ALL_AUTHORIZATION_REQUESTS)
            .dispatch(&aggregate_id, &[envelope])
            .await;
        Ok(())
    }
}

/// The value of the string parameter `name` of `query`, percent-encoded.
fn path_parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(|value| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>())
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

/// Answers the queries of the read model through the routes of `agent_api_http`, on the views of this crate fed with
/// the scenario's events.
struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut views = Views::new()?;
        for ScopedMessage { aggregate, event, .. } in given {
            if aggregate.as_deref() != Some(AUTHORIZATION_REQUEST) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of this context",
                    event.name
                ));
            }
            views.feed(event).await?;
        }
        let mut state = ::agent_verification::verification_state(
            &agent_store::in_memory::InMemory,
            VerificationServices::default().await,
            &Default::default(),
        )
        .await;
        state.query.authorization_request = views.one;
        state.query.all_authorization_requests = views.all;
        let router = agent_api_http::v0::verification::router(Arc::new(state));

        let path = match query.name.as_str() {
            "get-authorization-request" => format!(
                "/v0/authorization_requests/{}",
                path_parameter(&query, "authorization_request_id")?
            ),
            "list-authorization-requests" => "/v0/authorization_requests".to_string(),
            "get-request-object" => format!("/request/{}", path_parameter(&query, "request_id")?),
            other => return Err(format!("no query `{other}`")),
        };
        get(router, &path).await
    }
}

/// The answer of `router` to `GET path`: the JSON of the body, or the body as a string for a request object; `404`
/// is `null`.
async fn get(router: axum::Router, path: &str) -> Result<Value, String> {
    let response = router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .map_err(|error| error.to_string())?,
        )
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let jwt = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|content_type| content_type == "application/oauth-authz-req+jwt");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK if jwt => Ok(Value::String(String::from_utf8_lossy(&body).into_owned())),
        StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        StatusCode::NOT_FOUND => Ok(Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

#[tokio::test]
#[serial_test::serial]
async fn authorization_requests_answer_as_modelled() {
    run_read_model_features(
        &model(),
        VERIFICATION,
        "authorization-requests",
        &Fixtures::new(),
        &known_differences(),
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}

/// The scenarios on which this crate does not behave as the model, which describes `bc-verification`, says, with what
/// it does instead.
fn known_differences() -> Vec<KnownDifference> {
    let verified = || {
        [(
            "siopv2-authorization-response-verified",
            json!({ "id_token": "<ID token of the holder for state-1>", "state": STATE, "validated": true }),
        )]
    };
    vec![
        KnownDifference::rejected(
            AUTHORIZATION_REQUEST,
            "verify-response-of-request-created-again-after-verification",
            "V-B-1",
            "AuthorizationRequestError::InvalidOID4VPAuthorizationResponse",
        ),
        KnownDifference::result(
            "authorization-requests",
            "read-request-created-again-after-verification",
            "V-B-1",
            json!({
                "authorization_request": {
                    "client_id": "did:example:verifier",
                    "redirect_uri": "https://my-domain.example.org/redirect",
                    "state": STATE,
                    "response_type": "id_token",
                    "scope": "openid",
                    "response_mode": "direct_post",
                    "nonce": "example-other-nonce",
                    "client_metadata": { "client_name": "UniCore", "subject_syntax_types_supported": ["did:key"] }
                },
                "form_url_encoded_authorization_request": null,
                "signed_authorization_request_object": null,
                "id_token": "example-id-token",
                "vp_token": null,
                "state": STATE,
                "validated": true
            }),
        ),
        KnownDifference::events(
            AUTHORIZATION_REQUEST,
            "verify-siopv2-response-of-unknown-request",
            "V-B-2",
            verified(),
        ),
        KnownDifference::events(
            AUTHORIZATION_REQUEST,
            "verify-siopv2-response-to-oid4vp-request",
            "V-B-3",
            verified(),
        ),
    ]
}

/// The known differences are those `model/verification/BEHAVIOUR-CHANGES.md` names.
#[test]
fn known_differences_are_documented() {
    let path = Model::default_directory().join("verification/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap();
    assert_documented(
        &markdown,
        "model/verification/BEHAVIOUR-CHANGES.md",
        &model(),
        VERIFICATION,
        &known_differences(),
    );
}
