//! Runs the scenarios of the model of the `verification` bounded context under `model/verification` against the
//! deciders of this crate, with the given-when-then support of `ArchitectureKit`, and those of its read model against
//! the projection and queries of this crate, in the shape in which the routes answer.
//!
//! The relying party is the real one of the instance ([`ServicesRelyingParty`]) over the test subject of the secret
//! manager, asked as the facade asks it: to build a request before the decision to create it, inside the decisions to
//! sign and to verify. The wallet and the credential issuer are keys of an in-memory key store ([`Wallet`]); the VP
//! tokens are checked by the real token validator. The model describes this crate, so no scenario is listed as a
//! known difference here.

use crate::error::AuthorizationRequestError;
use crate::event_types;
use crate::generic_oid4vc::GenericAuthorizationResponse;
use crate::ports::RelyingParty;
use crate::projections::AuthorizationRequests;
use crate::queries;
use crate::relying_party::ServicesRelyingParty;
use crate::request::{
    create_authorization_request, sign_authorization_request_object, verify_authorization_response,
    AuthorizationRequestEvent, CreateAuthorizationRequest, SignAuthorizationRequestObject, VerifyAuthorizationResponse,
};
use crate::services::VerificationServices;
use crate::subjects;
use crate::test_utils::{with_signature_of, Wallet};
use agent_secret_manager::service::Service as _;
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::{get_preferred_signing_algorithm, SupportedDidMethod};
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, State};
use eventsourcingdb::EventSize;
use identity_kit::jose::JwsAlgorithm;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, assert_schema_keys, check_scenario_data, run_features, run_read_model_features, Fixtures, Message,
    Model, Outcome, ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use oid4vc_core::Subject as _;
use oid4vp::dcql::dcql_query::DcqlQuery;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::Arc;

pub(crate) const VERIFICATION: &str = "verification";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
const AUTHORIZATION_REQUEST: &str = subjects::AUTHORIZATION_REQUEST;
const AGGREGATES: [&str; 1] = [AUTHORIZATION_REQUEST];
const READ_MODELS: [&str; 1] = ["authorization-requests"];
const COMMANDS: [&str; 3] = [
    "create-authorization-request",
    "sign-authorization-request-object",
    "verify-authorization-response",
];

/// The features of the aggregate, by name. Each is run with the relying party its name gives.
const FEATURES: [&str; 2] = ["authorization-request", "authorization-request-without-signing-key"];

/// The `state`, and so the ID, of the requests of the scenarios whose commands name none.
const STATE: &str = "state-1";

/// The nonce of the requests of the scenarios.
const NONCE: &str = "example-nonce";

/// The time of every event of a read-model scenario, which no query of this context shows.
fn time_of_event() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::UNIX_EPOCH
}

pub(crate) fn model() -> Model {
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

/// The size limit of the events of a store with the source of the database tests.
pub(crate) fn size() -> EventSize {
    EventSize::new("https://unicore.test")
}

/// The typed events for the `given` events of a scenario, named as the model names them.
pub(crate) fn typed_events(messages: Vec<Message>) -> Result<Vec<AuthorizationRequestEvent>, String> {
    messages
        .into_iter()
        .map(|message| {
            let event_type = event_types::of(AUTHORIZATION_REQUEST, &message.name);
            AuthorizationRequestEvent::from_data(&event_type, message.data)
                .ok_or_else(|| format!("no event type `{event_type}`"))?
                .map_err(|error| format!("event `{}` does not deserialize: {error}", message.name))
        })
        .collect()
}

/// An event as the model names it, with the data the store writes, after checking that data against the schema
/// `EventSourcingDB` would check it against.
pub(crate) fn message<E: Events>(event: &E) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) =
        event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no verification type"))?;
    let data = event.to_data().map_err(|error| error.to_string())?;
    let schema = E::schemas()
        .into_iter()
        .find(|schema| schema.event_type() == event_type)
        .ok_or_else(|| format!("no schema for `{event_type}`"))?;
    validate(schema.schema(), &data, &format!("the data of `{event_type}`"))?;
    Ok(Message {
        name: name.to_string(),
        data,
    })
}

/// Decides on `command` given `history`, as executing it would, and returns what the code did.
async fn decide<C, S, E>(decider: &Decider<C, S, E>, history: Vec<S::Event>, command: C) -> Result<Outcome, String>
where
    C: Command,
    S: State,
    E: Debug,
{
    let decision = given(decider, history).when(command).await;
    match decision.result() {
        Ok(events) => events
            .iter()
            .map(message)
            .collect::<Result<_, _>>()
            .map(Outcome::Events),
        Err(ExecuteError::Decider(error)) => Ok(Outcome::Rejected {
            error: error_variant(error),
        }),
        Err(failure) => Err(format!("the kit refused the command: {failure:?}")),
    }
}

fn data<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateData {
    state: String,
    nonce: String,
    dcql_query: Option<DcqlQuery>,
    alternative_response_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyData {
    authorization_response: GenericAuthorizationResponse,
}

/// Runs the scenarios of the aggregate with the relying party `relying_party`, by the names of the model.
pub(crate) struct Adapter {
    pub(crate) relying_party: Arc<dyn RelyingParty>,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        let history = typed_events(history)?;
        let relying_party = Arc::clone(&self.relying_party);
        match name.as_str() {
            "create-authorization-request" => {
                let CreateData {
                    state,
                    nonce,
                    dcql_query,
                    alternative_response_mode,
                } = data(when)?;
                let request = relying_party
                    .build_request(&state, &nonce, dcql_query, alternative_response_mode)
                    .await?;
                decide(
                    &create_authorization_request(size()),
                    history,
                    CreateAuthorizationRequest { state, request },
                )
                .await
            }
            "sign-authorization-request-object" => {
                let Nothing {} = data(when)?;
                let command = SignAuthorizationRequestObject {
                    state: STATE.to_string(),
                };
                decide(
                    &sign_authorization_request_object(size(), relying_party),
                    history,
                    command,
                )
                .await
            }
            "verify-authorization-response" => {
                let VerifyData { authorization_response } = data(when)?;
                let command = VerifyAuthorizationResponse {
                    state: STATE.to_string(),
                    authorization_response,
                };
                decide(&verify_authorization_response(size(), relying_party), history, command).await
            }
            other => Err(format!("no command `{other}` of `{AUTHORIZATION_REQUEST}`")),
        }
    }
}

/// The request by reference of a request of `client_id` named `state`, with the request URI of the test
/// configuration.
fn by_reference(client_id: &str, state: &str) -> String {
    let encode = |value: &str| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
    format!(
        "openid://?client_id={}&request_uri={}",
        encode(client_id),
        encode(&format!("https://my-domain.example.org/request/{state}"))
    )
}

/// Checks that a value is a request object of the request named [`STATE`] with `response_type`, signed by `kid` with
/// `algorithm` and verifying with `public_key`.
fn request_object(
    response_type: &'static str,
    kid: String,
    algorithm: jsonwebtoken::Algorithm,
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

/// The DID of the instance for the preferred DID method and signing algorithm.
pub(crate) async fn verifier_did(services: &VerificationServices) -> String {
    services
        .verifier
        .identifier(
            &services.relying_party.default_subject_syntax_type().to_string(),
            get_preferred_signing_algorithm(),
        )
        .await
        .unwrap()
}

/// The fixtures of the scenarios of the aggregate, for the instance of `services` and the wallet `wallet`.
pub(crate) async fn fixtures(services: &VerificationServices, wallet: &Wallet) -> Fixtures {
    use oid4vc_core::{Sign as _, Verify as _};

    let did_method = services.relying_party.default_subject_syntax_type().to_string();
    let verifier_did = verifier_did(services).await;
    let openid4vp_client_id = format!("decentralized_identifier:{verifier_did}");
    let signing_algorithm = services.relying_party.supported_signing_algorithms[0];
    let kid = services.verifier.key_id(&did_method, signing_algorithm).await.unwrap();
    let public_key = services.verifier.public_key(&kid).await.unwrap();
    let holder_id_token = wallet.id_token(&verifier_did, NONCE).await;
    let other_id_token = wallet.other_id_token(&verifier_did, NONCE).await;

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
            wallet.vp_token(NONCE, &openid4vp_client_id).await,
        )
        .value(
            "<VP token of the holder for another nonce>",
            wallet.vp_token("example-other-nonce", &openid4vp_client_id).await,
        )
        .value("<DID of the holder>", wallet.holder_did().await)
        .value("<DID of the credential issuer>", wallet.issuer_did().await)
}

/// The features run with relying parties of their own are all the features of the aggregate, so that every one is
/// run.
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

/// No schema of the model has a key its validator would ignore, such as a description with a colon not quoted.
#[test]
fn the_schemas_of_the_model_have_no_stray_keys() {
    assert_schema_keys(&model());
}

/// The name inventory: the event types of the `Events` enum are those of the events of the aggregate in the model, no
/// more and no fewer, each the `cloudevents.type` annotation of its event; the commands this crate decides are those
/// of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let modelled: BTreeSet<String> = model
        .events_of(VERIFICATION, AUTHORIZATION_REQUEST)
        .map(|event| {
            let annotated = event
                .metadata
                .annotations
                .get(CLOUDEVENTS_TYPE)
                .unwrap_or_else(|| panic!("event `{}` without `{CLOUDEVENTS_TYPE}`", event.name));
            assert_eq!(
                *annotated,
                event_types::of(AUTHORIZATION_REQUEST, &event.name),
                "{}",
                event.name
            );
            annotated.clone()
        })
        .collect();
    let coded: BTreeSet<String> = AuthorizationRequestEvent::EVENT_TYPES
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(coded, modelled);

    let modelled: BTreeSet<&str> = model
        .commands_of(VERIFICATION, AUTHORIZATION_REQUEST)
        .map(|command| command.name.as_str())
        .collect();
    assert_eq!(COMMANDS.into_iter().collect::<BTreeSet<_>>(), modelled);
}

/// Each error variant is named by exactly one invariant of the aggregate in the model, but for `TooLarge`, which the
/// description of the aggregate names; and each invariant names a variant of the error enum.
#[test]
fn every_refusal_is_named_by_one_invariant() {
    use strum::VariantNames as _;

    let model = model();
    let aggregate = model.aggregate(VERIFICATION, AUTHORIZATION_REQUEST).unwrap();
    let enum_name = "AuthorizationRequestError";
    let mut problems = Vec::new();
    for variant in AuthorizationRequestError::VARIANTS {
        let named = format!("`{enum_name}::{variant}`");
        let invariants: Vec<&str> = aggregate
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&named))
            .map(|invariant| invariant.name.as_str())
            .collect();
        let expected = usize::from(*variant != "TooLarge");
        if invariants.len() != expected {
            problems.push(format!("{named} is named by the invariants {invariants:?}"));
        }
    }
    let source = std::fs::read_to_string(
        Model::default_directory().join("verification/authorization-request/aggregate.esdm.yaml"),
    )
    .unwrap();
    if !source.contains(&format!("`{enum_name}::TooLarge`")) {
        problems.push("the file of the aggregate does not name `TooLarge`".to_string());
    }
    for invariant in &aggregate.invariants {
        if !AuthorizationRequestError::VARIANTS
            .iter()
            .any(|variant| invariant.rule.contains(&format!("`{enum_name}::{variant}`")))
        {
            problems.push(format!(
                "invariant `{}` names no variant of `{enum_name}`",
                invariant.name
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "invariants and errors disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

/// The schemas the store registers are the data schemas of the events of the model.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = model
        .events_of(VERIFICATION, AUTHORIZATION_REQUEST)
        .map(|event| {
            (
                event_types::of(AUTHORIZATION_REQUEST, &event.name),
                event.data.clone().unwrap_or(Value::Null),
            )
        })
        .collect();
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    assert_eq!(
        registered,
        modelled,
        "`src/schemas.json` differs from the model; it should be:\n{}",
        serde_json::to_string_pretty(&modelled).unwrap()
    );
    assert_eq!(crate::schemas::all().len(), registered.len());
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it, and the
/// data of every event also the schema this crate registers for its type.
#[test]
fn scenario_data_match_the_schemas() {
    let model = model();
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    let mut mismatches = check_scenario_data(&model, VERIFICATION);
    for datum in scenario_data(&model, VERIFICATION) {
        let DataOf::Event {
            bounded_context: VERIFICATION,
            aggregate,
            event,
        } = datum.of
        else {
            continue;
        };
        let what = datum.describe();
        match registered.get(&event_types::of(aggregate, event)) {
            Some(schema) => mismatches.extend(validate(schema, datum.data, &format!("{what}, registered")).err()),
            None => mismatches.push(format!("{what}: no registered schema")),
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn authorization_request_behaves_as_modelled() {
    let services = VerificationServices::default().await;
    let fixtures = fixtures(&services, &Wallet::new().await).await;
    let model = with_only_feature("authorization-request");
    let adapter = Adapter {
        relying_party: Arc::new(ServicesRelyingParty(services)),
    };
    run_features(&model, VERIFICATION, AUTHORIZATION_REQUEST, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

/// The test subject, whose verification methods cannot sign: each has a key that is unavailable, as the Key Management
/// System leaves a key its provider cannot reach.
pub(crate) async fn subject_without_signing_keys() -> Subject {
    let subject = Subject::test_subject().await;
    for did_method in [SupportedDidMethod::Key, SupportedDidMethod::Jwk] {
        for algorithm in [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA] {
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
async fn authorization_request_behaves_as_modelled_without_signing_key() {
    let services = Arc::new(VerificationServices::new(Arc::new(
        subject_without_signing_keys().await,
    )));
    let fixtures = Fixtures::new().value("<DID of the verifier>", verifier_did(&services).await);
    let model = with_only_feature("authorization-request-without-signing-key");
    let adapter = Adapter {
        relying_party: Arc::new(ServicesRelyingParty(services)),
    };
    run_features(&model, VERIFICATION, AUTHORIZATION_REQUEST, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

/// The read model after `given`, and the answer to a query. The events after a `created` belong to the request named
/// by its `state`, and are stored on its subject, each with its index in `given` as its ID.
struct ProjectionsAdapter;

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

impl ReadModelAdapter for ProjectionsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let requests = AuthorizationRequests::default();
        let mut current: Option<String> = None;
        for (index, ScopedMessage { aggregate, event, .. }) in given.into_iter().enumerate() {
            if aggregate.as_deref() != Some(AUTHORIZATION_REQUEST) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of this context",
                    event.name
                ));
            }
            if event.name == "created" {
                let state = event.data["authorization_request"]["state"]
                    .as_str()
                    .ok_or_else(|| "event `created` without `state`".to_string())?;
                current = Some(state.to_string());
            }
            let state = current
                .clone()
                .ok_or_else(|| format!("event `{}` before any `created`", event.name))?;
            let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
            let events = typed_events(vec![event])?;
            project(
                &requests,
                stored_events_at(&subjects::of(&state), event_id, time_of_event(), events),
            )
            .await
            .map_err(|error| format!("{error:?}"))?;
        }
        match query.name.as_str() {
            "get-authorization-request" => {
                let id = parameter(&query, "authorization_request_id")?;
                let Ok(item) = queries::authorization_request(&requests.view, &id).await;
                to_json(item)
            }
            "list-authorization-requests" => {
                let Ok(items) = queries::authorization_requests(&requests.view).await;
                to_json(items)
            }
            "get-request-object" => {
                let id = parameter(&query, "request_id")?;
                let Ok(object) = queries::request_object(&requests.view, &id).await;
                to_json(object)
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

fn to_json(value: impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

#[tokio::test]
async fn authorization_requests_answer_as_modelled() {
    run_read_model_features(
        &model(),
        VERIFICATION,
        "authorization-requests",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

/// Every entry of `model/verification/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that show
/// it, and each is a scenario of the model of the context, which this crate passes.
#[test]
fn behaviour_changes_with_a_heading_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("verification/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let headed: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert_eq!(headed, BTreeSet::from(["V-B-1", "V-B-2", "V-B-3"]));
    for entry in &headed {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(VERIFICATION, scenario),
                "{entry} names `{scenario}`, which no feature of `{VERIFICATION}` has"
            );
        }
    }
}
