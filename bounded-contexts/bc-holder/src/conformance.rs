//! Runs the scenarios of the model of the `holder` bounded context under `model/holder` against the deciders of this
//! crate, with the given-when-then support of `ArchitectureKit`. The fixtures are those of `agent_holder`'s
//! `conformance` tests; the fake issuer and the JWT helpers are copied from them, as they live in `#[cfg(test)]`
//! modules another crate cannot reach.

use crate::error::Refusal;
use crate::holder_credential::{add_credential, HolderCredentialEvent};
use crate::presentation::{create_presentation, PresentationEvent};
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    ReceivedOfferEvent,
};
use crate::{event_types, Dependencies};
use agent_holder::services::HolderServices;
use agent_secret_manager::service::Service as _;
use agent_secret_manager::subject::Subject;
use architecturekit::testing::given;
use architecturekit::{Command, Decider, Events, ExecuteError, State};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use model_conformance::scenario::error_variant;
use model_conformance::{run_features, Fixtures, Message, Model, Outcome, ScenarioAdapter};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Debug;

const HOLDER: &str = "holder";
const RECEIVED_OFFER: &str = "received-offer";
const HOLDER_CREDENTIAL: &str = "holder-credential";
const PRESENTATION: &str = "presentation";
const AGGREGATES: [&str; 3] = [RECEIVED_OFFER, HOLDER_CREDENTIAL, PRESENTATION];

fn model() -> Model {
    Model::load().unwrap()
}

/// The typed events of `aggregate` for the `given` events of a scenario, named as the model names them.
fn typed_events<E: Events>(aggregate: &str, messages: Vec<Message>) -> Result<Vec<E>, String> {
    messages
        .into_iter()
        .map(|message| {
            let event_type = event_types::of(aggregate, &message.name);
            E::from_data(&event_type, message.data)
                .ok_or_else(|| format!("no event type `{event_type}`"))?
                .map_err(|error| format!("event `{}` does not deserialize: {error}", message.name))
        })
        .collect()
}

/// An event as the model names it, with the data the store writes, after checking that data against the schema
/// `EventSourcingDB` would check it against.
fn message<E: Events>(event: &E) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) = event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no holder type"))?;
    let data = event.to_data().map_err(|error| error.to_string())?;
    let schemas = E::schemas();
    let schema = schemas
        .iter()
        .find(|schema| schema.event_type() == event_type)
        .ok_or_else(|| format!("no schema for `{event_type}`"))?;
    let validator = jsonschema::validator_for(schema.schema()).map_err(|error| error.to_string())?;
    if let Err(error) = validator.validate(&data) {
        return Err(format!("the data of `{event_type}` does not match its schema: {error}"));
    }
    Ok(Message {
        name: name.to_string(),
        data,
    })
}

/// Decides on the command in `data` given `history`, as executing it would, and returns what the code did.
async fn decide<C, S, E>(
    decider: &Decider<C, S, Refusal<E>>,
    history: Vec<S::Event>,
    data: Value,
) -> Result<Outcome, String>
where
    C: Command + DeserializeOwned,
    S: State,
    E: Debug,
{
    let command: C =
        serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))?;
    let decision = given(decider, history).when(command).await;
    match decision.result() {
        Ok(events) => events
            .iter()
            .map(message)
            .collect::<Result<_, _>>()
            .map(Outcome::Events),
        Err(ExecuteError::Decider(Refusal(error))) => Ok(Outcome::Rejected {
            error: error_variant(error),
        }),
        Err(failure) => Err(format!("the kit refused the command: {failure:?}")),
    }
}

/// Runs the scenarios of one aggregate, by the names of the model.
struct Adapter {
    aggregate: &'static str,
    dependencies: Dependencies,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let dependencies = &self.dependencies;
        let aggregate = self.aggregate;
        let Message { name, data } = when;
        match (aggregate, name.as_str()) {
            (RECEIVED_OFFER, command) => {
                let history = typed_events::<ReceivedOfferEvent>(aggregate, history)?;
                match command {
                    "receive-credential-offer" => decide(&receive_credential_offer(dependencies), history, data).await,
                    "accept-credential-offer" => decide(&accept_credential_offer(dependencies), history, data).await,
                    "send-credential-request" => decide(&send_credential_request(dependencies), history, data).await,
                    "reject-credential-offer" => decide(&reject_credential_offer(), history, data).await,
                    other => Err(format!("no command `{other}`")),
                }
            }
            (HOLDER_CREDENTIAL, "add-credential") => {
                let history = typed_events::<HolderCredentialEvent>(aggregate, history)?;
                decide(&add_credential(dependencies), history, data).await
            }
            (PRESENTATION, "create-presentation") => {
                let history = typed_events::<PresentationEvent>(aggregate, history)?;
                decide(&create_presentation(dependencies), history, data).await
            }
            (aggregate, command) => Err(format!("no command `{command}` of `{aggregate}`")),
        }
    }
}

async fn run(aggregate: &'static str, dependencies: Dependencies, fixtures: &Fixtures) {
    let model = model();
    run_features(
        &model,
        HOLDER,
        aggregate,
        fixtures,
        &[],
        &Adapter {
            aggregate,
            dependencies,
        },
    )
    .await
    .assert_conforms();
}

#[test]
fn every_holder_aggregate_is_tested() {
    let model = model();
    let aggregates: BTreeSet<&str> = model
        .aggregates_of(HOLDER)
        .map(|aggregate| aggregate.name.as_str())
        .collect();
    assert_eq!(aggregates, BTreeSet::from(AGGREGATES));
}

/// The event types of each `Events` enum are those of the events of its aggregate in the model, no more and no
/// fewer.
#[test]
fn event_types_are_those_of_the_model() {
    let model = model();
    let check = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(HOLDER, aggregate)
            .map(|event| event_types::of(aggregate, &event.name))
            .collect();
        let coded: BTreeSet<String> = event_types.iter().map(ToString::to_string).collect();
        assert_eq!(coded, modelled, "the event types of `{aggregate}`");
    };
    check(RECEIVED_OFFER, ReceivedOfferEvent::EVENT_TYPES);
    check(HOLDER_CREDENTIAL, HolderCredentialEvent::EVENT_TYPES);
    check(PRESENTATION, PresentationEvent::EVENT_TYPES);
}

const ALGORITHM: jsonwebtoken::Algorithm = jsonwebtoken::Algorithm::EdDSA;

/// A JWT of `claims` with the header `typ`, signed by the `did:key` of `holder`.
async fn sign_jwt(holder: &Subject, typ: &str, claims: &Value) -> String {
    use oid4vc_core::Sign as _;

    let header = jsonwebtoken::Header {
        typ: Some(typ.to_string()),
        kid: holder.key_id("did:key", ALGORITHM).await,
        ..jsonwebtoken::Header::new(ALGORITHM)
    };
    let message = [
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap()),
    ]
    .join(".");
    let signature = holder.sign(&message, "did:key", ALGORITHM).await.unwrap();
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// A credential JWT issued by the `did:key` of `holder`, with `status` as its status claim if given.
pub(crate) async fn credential_jwt(holder: &Subject, status: Option<Value>) -> String {
    use oid4vc_core::Subject as _;

    let did = holder.identifier("did:key", ALGORITHM).await.unwrap();
    let mut claims = json!({
        "iss": did,
        "sub": did,
        "nbf": 1_704_067_200,
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
        },
    });
    if let Some(status) = status {
        claims["status"] = status;
    }
    sign_jwt(holder, "JWT", &claims).await
}

/// The claims and header of a JWT, unverified.
fn decode_jwt(value: &Value) -> Result<(Value, Value), String> {
    let jwt = value.as_str().ok_or("not a string")?;
    let parts: Vec<&str> = jwt.split('.').collect();
    let [header, claims, _signature] = parts.as_slice() else {
        return Err("not a JWT".to_string());
    };
    let decode = |part: &str| -> Result<Value, String> {
        let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|error| error.to_string())?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    };
    Ok((decode(header)?, decode(claims)?))
}

fn expect(what: &str, actual: &Value, expected: &Value) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{what} is {actual}, not {expected}"))
    }
}

/// Serves issuer metadata with `credential_configurations_supported`, and answers every token request with
/// `token_response` and every credential request with `credential_response`.
pub(crate) async fn serve_fake_issuer(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
) -> url::Url {
    use axum::{routing::get, routing::post, Json};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer_url: url::Url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let credential_issuer_metadata = json!({
        "credential_issuer": issuer_url,
        "credential_endpoint": issuer_url.join("credential").unwrap(),
        "credential_configurations_supported": credential_configurations_supported,
    });
    let authorization_server_metadata = json!({
        "issuer": issuer_url,
        "token_endpoint": issuer_url.join("token").unwrap(),
    });
    let router = axum::Router::new()
        .route(
            "/.well-known/openid-credential-issuer",
            get(move || async move { Json(credential_issuer_metadata) }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { Json(authorization_server_metadata) }),
        )
        .route("/token", post(move || async move { Json(token_response) }))
        .route("/credential", post(move || async move { Json(credential_response) }));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    issuer_url
}

const GENERATED_HOLDER_CREDENTIAL_ID: &str = "holder-credential-1";

#[tokio::test]
#[serial_test::serial]
async fn received_offer_behaves_as_modelled() {
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let configuration = json!({
        "format": "jwt_vc_json",
        "credential_definition": { "type": ["VerifiableCredential"] },
    });
    let issuer_url = serve_fake_issuer(
        json!({ "badge": configuration, "diploma": configuration }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;

    let fixtures = Fixtures::new()
        .value("<credential issuer URL>", issuer_url.as_str().trim_end_matches('/'))
        .value("<credential JWT>", credential)
        .value("<generated holder credential ID>", GENERATED_HOLDER_CREDENTIAL_ID);
    let dependencies = Dependencies::new(services).with_id_generator(|| GENERATED_HOLDER_CREDENTIAL_ID.to_string());
    run(RECEIVED_OFFER, dependencies, &fixtures).await;
}

/// A local server serves a status list token, signed by the holder, in which the index of
/// `<credential JWT with a status claim>` is `INVALID`.
#[tokio::test]
#[serial_test::serial]
async fn holder_credential_behaves_as_modelled() {
    use agent_holder::credential::signed::{issue_vc_sd_jwt, with_forged_signature, SD_JWT};
    use identity_kit::status_list::{StatusList, StatusListToken, StatusType};

    const REVOKED_INDEX: u64 = 7;

    let services = HolderServices::default().await;
    let holder = &services.holder;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_list_uri = format!("http://{}/status_list", listener.local_addr().unwrap());
    let mut status_list = StatusList::new(1, 16).unwrap();
    status_list.set(REVOKED_INDEX, StatusType::INVALID).unwrap();
    let status_list_token = sign_jwt(
        holder,
        StatusListToken::TYP,
        &serde_json::to_value(StatusListToken::new(&status_list_uri, chrono::Utc::now(), status_list)).unwrap(),
    )
    .await;
    let router = axum::Router::new().route(
        "/status_list",
        axum::routing::get(move || async move {
            (
                [(axum::http::header::CONTENT_TYPE, StatusListToken::MEDIA_TYPE)],
                status_list_token,
            )
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let revoked = credential_jwt(
        holder,
        Some(json!({ "status_list": { "idx": REVOKED_INDEX, "uri": status_list_uri } })),
    )
    .await;
    let valid_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() + chrono::Days::new(1)).await;
    let expired_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() - chrono::Days::new(1)).await;

    let fixtures = Fixtures::new()
        .value("<credential JWT>", credential_jwt(holder, None).await)
        .value("<dc+sd-jwt credential>", SD_JWT)
        .value(
            "<vc+sd-jwt credential with a forged issuer signature>",
            with_forged_signature(&valid_vc_sd_jwt).to_string(),
        )
        .value("<expired vc+sd-jwt credential>", expired_vc_sd_jwt.to_string())
        .value("<credential JWT with a status claim>", revoked);
    run(HOLDER_CREDENTIAL, Dependencies::new(services.clone()), &fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn presentation_behaves_as_modelled() {
    use agent_holder::credential::signed::issue_vc_sd_jwt;
    use identity_kit::vc::{validation::decode_presentation_v2, EnvelopedVc, Jwt, PresentationV2};
    use oid4vc_core::{Sign as _, Subject as _};

    let services = HolderServices::default().await;
    let holder = services.holder.identifier("did:key", ALGORITHM).await.unwrap();
    let kid = services.holder.key_id("did:key", ALGORITHM).await.unwrap();
    let credential = credential_jwt(&services.holder, None).await;
    let sd_jwt = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() + chrono::Days::new(1)).await;

    let vcdm_1_1 = {
        let (holder, kid, credential) = (holder.clone(), kid.clone(), credential.clone());
        move |value: &Value| {
            let (header, claims) = decode_jwt(value)?;
            expect("`typ`", &header["typ"], &json!("JWT"))?;
            expect("`kid`", &header["kid"], &json!(kid))?;
            expect("`iss`", &claims["iss"], &json!(holder))?;
            expect("`vp.type`", &claims["vp"]["type"], &json!("VerifiablePresentation"))?;
            expect(
                "`vp.verifiableCredential`",
                &claims["vp"]["verifiableCredential"],
                &json!([credential]),
            )?;
            claims["nbf"].as_i64().map(|_| ()).ok_or_else(|| "no `nbf`".to_string())
        }
    };
    let vcdm_2_0 = {
        let (holder, kid, sd_jwt) = (holder.clone(), kid.clone(), sd_jwt.clone());
        move |value: &Value| {
            let (header, _) = decode_jwt(value)?;
            expect("`kid`", &header["kid"], &json!(kid))?;
            let jwt: Jwt = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
            let decoded = decode_presentation_v2(&jwt).map_err(|error| error.to_string())?;
            expect("`typ`", &json!(decoded.header.typ), &json!(PresentationV2::JWT_TYP))?;
            expect("`iss`", &json!(decoded.claims.iss), &json!(holder))?;
            expect(
                "the holder",
                &json!(decoded.holder().map(identity_kit::did::Uri::as_str)),
                &json!(holder),
            )?;
            if decoded.presentation.verifiable_credential != vec![EnvelopedVc::from_sd_jwt(&sd_jwt)] {
                return Err("does not envelop exactly the `vc+sd-jwt` credential".to_string());
            }
            Ok(())
        }
    };

    let fixtures = Fixtures::new()
        .value("<credential JWT>", credential)
        .value("<vc+sd-jwt credential>", sd_jwt.to_string())
        .matcher("<VCDM 1.1 presentation JWT of the credential JWT>", vcdm_1_1)
        .matcher(
            "<VCDM 2.0 presentation JWT enveloping the vc+sd-jwt credential>",
            vcdm_2_0,
        );
    run(PRESENTATION, Dependencies::new(services), &fixtures).await;
}
