//! Runs the scenarios of the model of the `authorization` bounded context under `model/authorization` against the
//! deciders of this crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against
//! the projections and queries of this crate, in the shape in which the routes read them.
//!
//! The time of a command is the time of the machine, as the facade takes it; the `OpenID4VP` presentation service is
//! [`FakeVerifier`], asked as the facade asks it: before the decision to create a request, inside the decision to take
//! a response. The model describes this crate, so no scenario is listed as a known difference here.

use crate::client::{register_client, ClientEvent, RegisterClient};
use crate::code::{create_code, redeem_code, CodeEvent, CreateCode, RedeemCode};
use crate::error::{AccessTokenError, AuthorizationCodeError, ClientError, OAuth2AuthorizationRequestError};
use crate::event_types;
use crate::failures::ConsentQueryError;
use crate::projections::{Clients, Codes, Requests, Tokens};
use crate::queries;
use crate::request::{
    ask_for_openid4vp_request, create_request, grant_consent, reject_consent, submit_openid4vp_response, CreateRequest,
    GrantConsent, RejectConsent, RequestEvent, SubmitOpenId4VpResponse,
};
use crate::subjects::{self, Aggregate};
use crate::test_utils::FakeVerifier;
use crate::token::{issue_token, IssueToken, TokenEvent};
use crate::values::{system_clock, ClientRegistration};
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, State};
use eventsourcingdb::EventSize;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use oid4vci::authorization_request::{AuthorizationRequest, CodeChallengeMethod};
use oid4vci::InteractionType;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::Arc;
use url::Url;

pub(crate) const AUTHORIZATION: &str = "authorization";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
const CLIENT: &str = "client";
const REQUEST: &str = "oauth2-authorization-request";
const CODE: &str = "authorization-code";
const TOKEN: &str = "access-token";
const AGGREGATES: [&str; 4] = [CLIENT, REQUEST, CODE, TOKEN];
const READ_MODELS: [&str; 4] = [
    "clients",
    "oauth2-authorization-requests",
    "authorization-codes",
    "access-tokens",
];

/// The commands this crate decides, by aggregate, as the model names them.
const COMMANDS: [(&str, &[&str]); 4] = [
    (CLIENT, &["register-client"]),
    (
        REQUEST,
        &[
            "create-oauth2-authorization-request",
            "grant-consent",
            "reject-consent",
            "submit-openid4vp-response",
        ],
    ),
    (CODE, &["create-authorization-code", "redeem-authorization-code"]),
    (TOKEN, &["issue-access-token"]),
];

/// The ID of the request, and the code, of the scenarios whose commands name none.
const REQUEST_OF_SCENARIOS: &str = "urn:uuid:3f2c1d6e-8a4b-4c3d-9e2f-1a2b3c4d5e6f";
const CODE_OF_SCENARIOS: &str = "example-authorization-code";

/// The code verifier of the scenarios, and its `S256` code challenge.
const CODE_VERIFIER: &str = "example-code-verifier-of-the-conformance-scenarios-0123456789";

fn code_challenge() -> String {
    oid4vci::pkce::code_challenge(CODE_VERIFIER.as_bytes())
}

/// The time of the events of a read-model scenario: the time of the machine, as `EventSourcingDB` gives its events, by
/// which the requests read model takes out a request whose expiry has passed. No query shows it.
fn time_of_event() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

pub(crate) fn model() -> Model {
    Model::load().unwrap()
}

/// The size limit of the events of a store with the source of the database tests.
pub(crate) fn size() -> EventSize {
    EventSize::new("https://unicore.test")
}

/// The time now, in Unix seconds, as the facade takes it.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The typed events of `aggregate` for the `given` events of a scenario, named as the model names them.
pub(crate) fn typed_events<E: Events>(aggregate: &str, messages: Vec<Message>) -> Result<Vec<E>, String> {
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
pub(crate) fn message<E: Events>(event: &E) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) =
        event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no authorization type"))?;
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
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequestData {
    oauth2_authorization_request_id: String,
    pushed_authorization_request: AuthorizationRequest,
    expires_at: i64,
    #[serde(default)]
    interaction_type: Option<InteractionType>,
    #[serde(default)]
    presentation_request_state: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitData {
    openid4vp_response: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCodeData {
    authorization_code_id: String,
    client_id: String,
    redirect_uri: Option<Url>,
    code_challenge: Option<String>,
    code_challenge_method: Option<CodeChallengeMethod>,
    issuer_state: Option<String>,
    expires_in: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemCodeData {
    client_id: String,
    redirect_uri: Option<Url>,
    code_verifier: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueTokenData {
    access_token_id: String,
    user_id: String,
    client_id: String,
    scopes: Option<String>,
    access_token_expires_in: u64,
    refresh_token_expires_in: Option<u64>,
    issuer_state: Option<String>,
}

/// Runs the scenarios of one aggregate, by the names of the model.
pub(crate) struct Adapter {
    pub(crate) aggregate: &'static str,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        match (self.aggregate, name.as_str()) {
            (CLIENT, "register-client") => {
                let history = typed_events::<ClientEvent>(CLIENT, history)?;
                let registration: ClientRegistration = data(when)?;
                decide(&register_client(size()), history, RegisterClient { registration }).await
            }
            (REQUEST, command) => request_outcome(history, command, when).await,
            (CODE, "create-authorization-code") => {
                let history = typed_events::<CodeEvent>(CODE, history)?;
                let CreateCodeData {
                    authorization_code_id,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    issuer_state,
                    expires_in,
                } = data(when)?;
                let command = CreateCode {
                    authorization_code_id,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    issuer_state,
                    expires_in,
                    now: now(),
                };
                decide(&create_code(size()), history, command).await
            }
            (CODE, "redeem-authorization-code") => {
                let history = typed_events::<CodeEvent>(CODE, history)?;
                let RedeemCodeData {
                    client_id,
                    redirect_uri,
                    code_verifier,
                } = data(when)?;
                let command = RedeemCode {
                    code: CODE_OF_SCENARIOS.to_string(),
                    client_id,
                    redirect_uri,
                    code_verifier,
                };
                decide(&redeem_code(size(), system_clock()), history, command).await
            }
            (TOKEN, "issue-access-token") => {
                let history = typed_events::<TokenEvent>(TOKEN, history)?;
                let IssueTokenData {
                    access_token_id,
                    user_id,
                    client_id,
                    scopes,
                    access_token_expires_in,
                    refresh_token_expires_in,
                    issuer_state,
                } = data(when)?;
                let command = IssueToken {
                    access_token_id,
                    user_id,
                    client_id,
                    scopes,
                    access_token_expires_in,
                    refresh_token_expires_in,
                    issuer_state,
                    issued_at: u64::try_from(now()).map_err(|error| error.to_string())?,
                };
                decide(&issue_token(size()), history, command).await
            }
            (aggregate, other) => Err(format!("no command `{other}` of `{aggregate}`")),
        }
    }
}

/// What the deciders of a request do with `command`, given `history`.
async fn request_outcome(history: Vec<Message>, command: &str, when: Value) -> Result<Outcome, String> {
    let verifier = Arc::new(FakeVerifier::default());
    let history = typed_events::<RequestEvent>(REQUEST, history)?;
    let id = REQUEST_OF_SCENARIOS.to_string();
    match command {
        "create-oauth2-authorization-request" => {
            let CreateRequestData {
                oauth2_authorization_request_id,
                pushed_authorization_request,
                expires_at,
                interaction_type,
                presentation_request_state,
            } = data(when)?;
            let openid4vp_request = ask_for_openid4vp_request(
                verifier.as_ref(),
                interaction_type.as_ref(),
                presentation_request_state.as_deref(),
            )
            .await;
            let command = CreateRequest {
                id: oauth2_authorization_request_id,
                pushed_authorization_request,
                expires_at,
                interaction_type,
                openid4vp_request,
            };
            decide(&create_request(size()), history, command).await
        }
        "grant-consent" => {
            let Nothing {} = data(when)?;
            decide(&grant_consent(size(), system_clock()), history, GrantConsent { id }).await
        }
        "reject-consent" => {
            let Nothing {} = data(when)?;
            decide(&reject_consent(size(), system_clock()), history, RejectConsent { id }).await
        }
        "submit-openid4vp-response" => {
            let SubmitData { openid4vp_response } = data(when)?;
            let command = SubmitOpenId4VpResponse { id, openid4vp_response };
            decide(
                &submit_openid4vp_response(size(), verifier, system_clock()),
                history,
                command,
            )
            .await
        }
        other => Err(format!("no command `{other}` of `{REQUEST}`")),
    }
}

fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The ID a `given` event of a read-model scenario carries, by which its subject is chosen.
fn id_of(aggregate: &str, event: &Message) -> Result<String, String> {
    let field = match aggregate {
        CLIENT => "client_id",
        REQUEST => "oauth2_authorization_request_id",
        CODE => "authorization_code_id",
        TOKEN => "access_token_id",
        other => return Err(format!("no aggregate `{other}`")),
    };
    event.data[field]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("event `{}` without `{field}`", event.name))
}

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

/// The read models of this crate after `given`, and the answer to a query. Each event is stored on the subject of the
/// ID its data carry, with its index in `given` as its ID.
struct ProjectionsAdapter;

impl ReadModelAdapter for ProjectionsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let clients = Clients::default();
        let requests = Requests::default();
        let codes = Codes::default();
        let tokens = Tokens::default();
        for (index, ScopedMessage { aggregate, event, .. }) in given.into_iter().enumerate() {
            let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
            let aggregate = aggregate.unwrap_or_default();
            let id = id_of(&aggregate, &event)?;
            let fail = |error: architecturekit::ProjectionError| format!("{error:?}");
            match aggregate.as_str() {
                CLIENT => {
                    let events = typed_events::<ClientEvent>(CLIENT, vec![event])?;
                    let subject = subjects::of(Aggregate::Client, &id);
                    project(&clients, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(fail)?;
                }
                REQUEST => {
                    let events = typed_events::<RequestEvent>(REQUEST, vec![event])?;
                    let subject = subjects::of(Aggregate::OAuth2AuthorizationRequest, &id);
                    project(&requests, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(fail)?;
                }
                CODE => {
                    let events = typed_events::<CodeEvent>(CODE, vec![event])?;
                    let subject = subjects::of(Aggregate::AuthorizationCode, &id);
                    project(&codes, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(fail)?;
                }
                TOKEN => {
                    let events = typed_events::<TokenEvent>(TOKEN, vec![event])?;
                    let subject = subjects::of(Aggregate::AccessToken, &id);
                    project(&tokens, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(fail)?;
                }
                other => return Err(format!("event of `{other}` is no event of this context")),
            }
        }
        match query.name.as_str() {
            "get-client-by-id" => {
                let Ok(client) = queries::client(&clients.view, &parameter(&query, "client_id")?).await;
                to_json(client)
            }
            "get-oauth2-authorization-request-by-id" => {
                let id = parameter(&query, "oauth2_authorization_request_id")?;
                let Ok(request) = queries::request(&requests.view, &id).await;
                to_json(request)
            }
            "get-authorization-code-by-id" => {
                let code = parameter(&query, "authorization_code_id")?;
                let Ok(code) = queries::code(&codes.view, &code).await;
                to_json(code)
            }
            "get-access-token-by-id" => {
                let id = parameter(&query, "access_token_id")?;
                let Ok(token) = queries::access_token(&tokens.view, &id).await;
                to_json(token)
            }
            "get-consent-page" => {
                let request_uri = parameter(&query, "request_uri")?;
                match queries::consent_page(&requests.view, &clients.view, &request_uri, now()).await {
                    Ok(page) => to_json(page),
                    Err(error) => Ok(consent_page_error(&error)),
                }
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The body of the `400` the consent page answers a refusal with.
pub(crate) fn consent_page_error(error: &ConsentQueryError) -> Value {
    match error {
        ConsentQueryError::RequestNotFound => json!({ "error": "invalid_request" }),
        ConsentQueryError::ClientNotFound => json!({ "error": "unauthorized_client" }),
        ConsentQueryError::Internal(message) => json!({ "unexpected": message }),
    }
}

/// Checks that a value is the Unix time `seconds` after the time of the command: between `seconds` after the
/// matcher was made, before the scenarios run, and `seconds` after it is called, after the command.
fn seconds_after_the_command(seconds: i64) -> impl Fn(&Value) -> Result<(), String> {
    let earliest = now() + seconds;
    move |value| {
        let time = value.as_i64().ok_or_else(|| format!("{value} is no integer"))?;
        let latest = now() + seconds;
        if (earliest..=latest).contains(&time) {
            Ok(())
        } else {
            Err(format!("{time} is not between {earliest} and {latest}"))
        }
    }
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_authorization_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: AUTHORIZATION,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The name inventory: the event types of each `Events` enum are those of the events of its aggregate in the model,
/// no more and no fewer, each the `cloudevents.type` annotation of its event; the commands this crate decides are
/// those of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let check_events = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(AUTHORIZATION, aggregate)
            .map(|event| {
                let annotated = event
                    .metadata
                    .annotations
                    .get(CLOUDEVENTS_TYPE)
                    .unwrap_or_else(|| panic!("event `{}` without `{CLOUDEVENTS_TYPE}`", event.name));
                assert_eq!(*annotated, event_types::of(aggregate, &event.name), "{}", event.name);
                annotated.clone()
            })
            .collect();
        let coded: BTreeSet<String> = event_types.iter().map(ToString::to_string).collect();
        assert_eq!(coded, modelled, "the event types of `{aggregate}`");
    };
    check_events(CLIENT, ClientEvent::EVENT_TYPES);
    check_events(REQUEST, RequestEvent::EVENT_TYPES);
    check_events(CODE, CodeEvent::EVENT_TYPES);
    check_events(TOKEN, TokenEvent::EVENT_TYPES);

    for (aggregate, commands) in COMMANDS {
        let modelled: BTreeSet<&str> = model
            .commands_of(AUTHORIZATION, aggregate)
            .map(|command| command.name.as_str())
            .collect();
        let coded: BTreeSet<&str> = commands.iter().copied().collect();
        assert_eq!(coded, modelled, "the commands of `{aggregate}`");
    }
}

/// Each error variant of an aggregate is named by exactly one invariant of the aggregate in the model, but for
/// `TooLarge`, which the description of the aggregate names; and each invariant names a variant of the error enum.
fn assert_one_invariant_per_error(aggregate: &str, enum_name: &str, variants: &[&str]) {
    let model = model();
    let found = model.aggregate(AUTHORIZATION, aggregate).unwrap();
    let mut problems = Vec::new();
    for variant in variants {
        let named = format!("`{enum_name}::{variant}`");
        let invariants: Vec<&str> = found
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
    for invariant in &found.invariants {
        if !variants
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
        "invariants and errors of aggregate `{aggregate}` disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

#[test]
fn every_refusal_is_named_by_one_invariant() {
    use strum::VariantNames as _;

    assert_one_invariant_per_error(CLIENT, "ClientError", ClientError::VARIANTS);
    assert_one_invariant_per_error(
        REQUEST,
        "OAuth2AuthorizationRequestError",
        OAuth2AuthorizationRequestError::VARIANTS,
    );
    assert_one_invariant_per_error(CODE, "AuthorizationCodeError", AuthorizationCodeError::VARIANTS);
    assert_one_invariant_per_error(TOKEN, "AccessTokenError", AccessTokenError::VARIANTS);
}

/// The schemas the store registers are the data schemas of the events of the model.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = AGGREGATES
        .iter()
        .flat_map(|aggregate| {
            model.events_of(AUTHORIZATION, aggregate).map(|event| {
                (
                    event_types::of(aggregate, &event.name),
                    event.data.clone().unwrap_or(Value::Null),
                )
            })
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
    let mut mismatches = check_scenario_data(&model, AUTHORIZATION);
    for datum in scenario_data(&model, AUTHORIZATION) {
        let DataOf::Event {
            bounded_context: AUTHORIZATION,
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

async fn aggregate_behaves_as_modelled(aggregate: &'static str, fixtures: &Fixtures) {
    run_features(
        &model(),
        AUTHORIZATION,
        aggregate,
        fixtures,
        &[],
        &Adapter { aggregate },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn client_behaves_as_modelled() {
    aggregate_behaves_as_modelled(CLIENT, &Fixtures::new()).await;
}

#[tokio::test]
async fn oauth2_authorization_request_behaves_as_modelled() {
    let fixtures = Fixtures::new().value("<code challenge of the code verifier>", code_challenge());
    aggregate_behaves_as_modelled(REQUEST, &fixtures).await;
}

#[tokio::test]
async fn authorization_code_behaves_as_modelled() {
    let fixtures = Fixtures::new()
        .value("<code verifier>", CODE_VERIFIER)
        .value("<code challenge of the code verifier>", code_challenge())
        .matcher(
            "<600 seconds after the time of the command>",
            seconds_after_the_command(600),
        );
    aggregate_behaves_as_modelled(CODE, &fixtures).await;
}

#[tokio::test]
async fn access_token_behaves_as_modelled() {
    let fixtures = Fixtures::new()
        .matcher("<time of the command>", seconds_after_the_command(0))
        .matcher(
            "<3600 seconds after the time of the command>",
            seconds_after_the_command(3600),
        )
        .matcher(
            "<86400 seconds after the time of the command>",
            seconds_after_the_command(86400),
        );
    aggregate_behaves_as_modelled(TOKEN, &fixtures).await;
}

async fn read_model_answers_as_modelled(read_model: &str) {
    run_read_model_features(
        &model(),
        AUTHORIZATION,
        read_model,
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn clients_answer_as_modelled() {
    read_model_answers_as_modelled("clients").await;
}

#[tokio::test]
async fn oauth2_authorization_requests_answer_as_modelled() {
    read_model_answers_as_modelled("oauth2-authorization-requests").await;
}

#[tokio::test]
async fn authorization_codes_answer_as_modelled() {
    read_model_answers_as_modelled("authorization-codes").await;
}

#[tokio::test]
async fn access_tokens_answer_as_modelled() {
    read_model_answers_as_modelled("access-tokens").await;
}

/// Every entry of `model/authorization/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that show
/// it, and each is a scenario of the model of the context, which this crate passes.
#[test]
fn behaviour_changes_with_a_heading_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("authorization/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let headed: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert_eq!(
        headed,
        BTreeSet::from(["A-B-1", "A-B-2", "A-B-3", "A-B-4", "A-B-5", "A-B-6", "A-B-23", "A-B-31"])
    );
    for entry in &headed {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(AUTHORIZATION, scenario),
                "{entry} names `{scenario}`, which no feature of `{AUTHORIZATION}` has"
            );
        }
    }
}
