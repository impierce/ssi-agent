//! Checks the aggregates and views of this crate against the model of the `authorization` bounded context under
//! `model/authorization`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2),
//! run with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered as the services
//! of the routes read the views.
//!
//! The model describes `bc-authorization`. Where this crate behaves differently, the scenario is listed as a known
//! difference ([`known_differences`]), documented in `model/authorization/BEHAVIOUR-CHANGES.md`.
//!
//! The scenarios run against `::agent_authorization`, the build of this crate without `cfg(test)`: under `cfg(test)`,
//! `handle` of the authorization code and of the access token reads a clock fixed at 0 instead of the time.

use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::generic_query::generic_query;
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_documented, assert_inventory, assert_scenario_data, run_features, run_read_model_features,
    Fixtures, Inventory, KnownDifference, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_authorization::domain::access_token::{
    aggregate::AccessToken, command::AccessTokenCommand, event::AccessTokenEvent,
};
use ::agent_authorization::domain::authorization_code::{
    aggregate::AuthorizationCode, command::AuthorizationCodeCommand, event::AuthorizationCodeEvent,
};
use ::agent_authorization::domain::client::{aggregate::Client, command::ClientCommand, event::ClientEvent};
use ::agent_authorization::domain::oauth2_authorization_request::{
    aggregate::OAuth2AuthorizationRequest, command::OAuth2AuthorizationRequestCommand,
    event::OAuth2AuthorizationRequestEvent,
};

const AUTHORIZATION: &str = "authorization";
const CLIENT: &str = "client";
const OAUTH2_AUTHORIZATION_REQUEST: &str = "oauth2-authorization-request";
const AUTHORIZATION_CODE: &str = "authorization-code";
const ACCESS_TOKEN: &str = "access-token";

/// The aggregates of the `authorization` bounded context, by their name in the model. Each has a name inventory test
/// and a scenario test below.
const AGGREGATES: [&str; 4] = [CLIENT, OAUTH2_AUTHORIZATION_REQUEST, AUTHORIZATION_CODE, ACCESS_TOKEN];

/// The read models of the `authorization` bounded context, by their name in the model. Each has a scenario test
/// below.
const READ_MODELS: [&str; 4] = [
    "clients",
    "oauth2-authorization-requests",
    "authorization-codes",
    "access-tokens",
];

/// The code verifier of the scenarios, and its `S256` code challenge.
const CODE_VERIFIER: &str = "example-code-verifier-of-the-conformance-scenarios-0123456789";

fn code_challenge() -> String {
    oid4vci::pkce::code_challenge(CODE_VERIFIER.as_bytes())
}

fn model() -> Model {
    Model::load().unwrap()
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

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), AUTHORIZATION);
}

/// The invariants of the model for refusals of `bc-authorization` that this crate does not make (A-B-1 to A-B-6).
const INVARIANTS_NOT_IN_THIS_CRATE: [&str; 6] = [
    "request-created-once",
    "request-exists",
    "code-created-once",
    "code-exists",
    "registered-once",
    "issued-once",
];

/// Each error variant of an aggregate is named by exactly one invariant of the aggregate in the model, and each
/// invariant names a variant of its error enum, but for those of [`INVARIANTS_NOT_IN_THIS_CRATE`].
fn assert_one_invariant_per_error(aggregate: &str, error_enum: &str, variants: &[&str]) {
    let model = model();
    let found = model.aggregate(AUTHORIZATION, aggregate).unwrap();
    let enum_name = error_enum.rsplit("::").next().unwrap();
    let mut problems = Vec::new();
    for variant in variants {
        let named = format!("`{enum_name}::{variant}`");
        let invariants: Vec<&str> = found
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&named))
            .map(|invariant| invariant.name.as_str())
            .collect();
        if invariants.len() != 1 {
            problems.push(format!("{named} is named by the invariants {invariants:?}, not by one"));
        }
    }
    for invariant in &found.invariants {
        if INVARIANTS_NOT_IN_THIS_CRATE.contains(&invariant.name.as_str()) {
            continue;
        }
        if !variants
            .iter()
            .any(|variant| invariant.rule.contains(&format!("`{enum_name}::{variant}`")))
        {
            problems.push(format!(
                "invariant `{}` names no variant of `{error_enum}`",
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
fn client_names_match() {
    use ::agent_authorization::domain::client::error::ClientError;

    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: AUTHORIZATION,
            aggregate: CLIENT,
            aggregate_type: Client::TYPE,
            aggregate_rust_type: type_name::<Client>(),
            command_enum: type_name::<ClientCommand>(),
            command_variants: ClientCommand::VARIANTS,
            event_enum: type_name::<ClientEvent>(),
            event_variants: ClientEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(CLIENT, type_name::<ClientError>(), ClientError::VARIANTS);
}

#[test]
fn oauth2_authorization_request_names_match() {
    use ::agent_authorization::domain::oauth2_authorization_request::error::OAuth2AuthorizationRequestError;

    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: AUTHORIZATION,
            aggregate: OAUTH2_AUTHORIZATION_REQUEST,
            aggregate_type: OAuth2AuthorizationRequest::TYPE,
            aggregate_rust_type: type_name::<OAuth2AuthorizationRequest>(),
            command_enum: type_name::<OAuth2AuthorizationRequestCommand>(),
            command_variants: OAuth2AuthorizationRequestCommand::VARIANTS,
            event_enum: type_name::<OAuth2AuthorizationRequestEvent>(),
            event_variants: OAuth2AuthorizationRequestEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        OAUTH2_AUTHORIZATION_REQUEST,
        type_name::<OAuth2AuthorizationRequestError>(),
        OAuth2AuthorizationRequestError::VARIANTS,
    );
}

#[test]
fn authorization_code_names_match() {
    use ::agent_authorization::domain::authorization_code::error::AuthorizationCodeError;

    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: AUTHORIZATION,
            aggregate: AUTHORIZATION_CODE,
            aggregate_type: AuthorizationCode::TYPE,
            aggregate_rust_type: type_name::<AuthorizationCode>(),
            command_enum: type_name::<AuthorizationCodeCommand>(),
            command_variants: AuthorizationCodeCommand::VARIANTS,
            event_enum: type_name::<AuthorizationCodeEvent>(),
            event_variants: AuthorizationCodeEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        AUTHORIZATION_CODE,
        type_name::<AuthorizationCodeError>(),
        AuthorizationCodeError::VARIANTS,
    );
}

#[test]
fn access_token_names_match() {
    use ::agent_authorization::domain::access_token::error::AccessTokenError;

    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: AUTHORIZATION,
            aggregate: ACCESS_TOKEN,
            aggregate_type: AccessToken::TYPE,
            aggregate_rust_type: type_name::<AccessToken>(),
            command_enum: type_name::<AccessTokenCommand>(),
            command_variants: AccessTokenCommand::VARIANTS,
            event_enum: type_name::<AccessTokenEvent>(),
            event_variants: AccessTokenEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        ACCESS_TOKEN,
        type_name::<AccessTokenError>(),
        AccessTokenError::VARIANTS,
    );
}

/// Builds the command `variant` of an enum whose variants are structs or units, from the data of a scenario, which
/// must have exactly the fields of the variant. The enums deserialize untagged, which cannot tell variants apart.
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

/// The command `variant` of a client, from the data of a scenario.
fn client_command(variant: &str, data: Value) -> Result<ClientCommand, String> {
    use oid4vci::authorization_request::CodeChallengeMethod;
    use url::Url;

    command_of!(variant, data, ClientCommand {
        RegisterClient {
            client_id: String,
            client_secret: Option<String>,
            client_name: Option<String>,
            logo_uri: Option<String>,
            policy_uri: Option<String>,
            tos_uri: Option<String>,
            redirect_uris: Vec<Url>,
            grant_types: Vec<String>,
            response_types: Vec<String>,
            token_endpoint_auth_method: String,
            require_pkce: bool,
            code_challenge_methods_supported: Vec<CodeChallengeMethod>,
            require_pushed_authorization_request: bool,
        },
    })
}

#[tokio::test]
async fn client_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Client>::new(&model, AUTHORIZATION, CLIENT, (), client_command);

    run_features(
        &model,
        AUTHORIZATION,
        CLIENT,
        &Fixtures::new(),
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The command `variant` of an OAuth2 authorization request, from the data of a scenario.
fn oauth2_authorization_request_command(
    variant: &str,
    data: Value,
) -> Result<OAuth2AuthorizationRequestCommand, String> {
    use oid4vci::{authorization_request::AuthorizationRequest, InteractionType};

    command_of!(variant, data, OAuth2AuthorizationRequestCommand {
        CreateOAuth2AuthorizationRequest {
            oauth2_authorization_request_id: String,
            pushed_authorization_request: AuthorizationRequest,
            expires_at: i64,
            interaction_type: Option<InteractionType>,
        },
        GrantConsent,
        RejectConsent,
        SubmitOpenId4VpResponse { openid4vp_response: Value },
    })
}

/// The issuer state for which [`FakeVerifier`] fails to create an OpenID4VP request.
const STATE_WITHOUT_VERIFIER: &str = "offer-without-verifier";

/// The `vp_token` of the only OpenID4VP response [`FakeVerifier`] verifies.
const VERIFIED_PRESENTATION: &str = "example-verified-presentation";

/// The OpenID4VP presentation service of the scenarios, in place of the verification context. It creates the request
/// `{"response_mode": "iae_post", "state": <state>}` for any state but [`STATE_WITHOUT_VERIFIER`], and verifies a
/// response only if its `vp_token` is [`VERIFIED_PRESENTATION`]. It checks nothing else: no signature, nonce, or tie of
/// the response to the request.
struct FakeVerifier;

#[async_trait::async_trait]
impl ::agent_authorization::services::OpenId4VpPresentationService for FakeVerifier {
    async fn create_openid4vp_presentation_request(&self, state: String) -> anyhow::Result<Value> {
        anyhow::ensure!(state != STATE_WITHOUT_VERIFIER, "the verifier is unavailable");
        Ok(serde_json::json!({ "response_mode": "iae_post", "state": state }))
    }

    async fn verify_openid4vp_response(&self, openid4vp_response: Value) -> anyhow::Result<()> {
        anyhow::ensure!(
            openid4vp_response["vp_token"] == VERIFIED_PRESENTATION,
            "the presentation is not verified"
        );
        Ok(())
    }
}

fn fake_verifier() -> ::agent_authorization::services::OAuth2AuthorizationRequestDomainServices {
    ::agent_authorization::services::OAuth2AuthorizationRequestDomainServices::new(Box::new(FakeVerifier))
}

#[tokio::test]
async fn oauth2_authorization_request_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<OAuth2AuthorizationRequest>::with_services(
        &model,
        AUTHORIZATION,
        OAUTH2_AUTHORIZATION_REQUEST,
        fake_verifier,
        oauth2_authorization_request_command,
    );
    let fixtures = Fixtures::new().value("<code challenge of the code verifier>", code_challenge());

    run_features(
        &model,
        AUTHORIZATION,
        OAUTH2_AUTHORIZATION_REQUEST,
        &fixtures,
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The command `variant` of an authorization code, from the data of a scenario.
fn authorization_code_command(variant: &str, data: Value) -> Result<AuthorizationCodeCommand, String> {
    use oid4vci::authorization_request::CodeChallengeMethod;
    use url::Url;

    command_of!(variant, data, AuthorizationCodeCommand {
        CreateAuthorizationCode {
            authorization_code_id: String,
            client_id: String,
            redirect_uri: Option<Url>,
            code_challenge: Option<String>,
            code_challenge_method: Option<CodeChallengeMethod>,
            issuer_state: Option<String>,
            expires_in: i64,
        },
        RedeemAuthorizationCode { client_id: String, redirect_uri: Option<Url>, code_verifier: Option<String> },
    })
}

/// The time now, in Unix seconds.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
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

#[tokio::test]
async fn authorization_code_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<AuthorizationCode>::new(
        &model,
        AUTHORIZATION,
        AUTHORIZATION_CODE,
        (),
        authorization_code_command,
    );
    let fixtures = Fixtures::new()
        .value("<code verifier>", CODE_VERIFIER)
        .value("<code challenge of the code verifier>", code_challenge())
        .matcher(
            "<600 seconds after the time of the command>",
            seconds_after_the_command(600),
        );

    run_features(
        &model,
        AUTHORIZATION,
        AUTHORIZATION_CODE,
        &fixtures,
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The command `variant` of an access token, from the data of a scenario.
fn access_token_command(variant: &str, data: Value) -> Result<AccessTokenCommand, String> {
    command_of!(variant, data, AccessTokenCommand {
        IssueAccessToken {
            access_token_id: String,
            user_id: String,
            client_id: String,
            scopes: Option<String>,
            access_token_expires_in: u64,
            refresh_token_expires_in: Option<u64>,
            issuer_state: Option<String>,
        },
    })
}

#[tokio::test]
async fn access_token_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<AccessToken>::new(&model, AUTHORIZATION, ACCESS_TOKEN, (), access_token_command);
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

    run_features(
        &model,
        AUTHORIZATION,
        ACCESS_TOKEN,
        &fixtures,
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The view by ID of one aggregate, fed one event at a time through the query the application registers for it
/// (`GenericQuery`). The views of all are written by the application but read by nothing, so they are not fed.
struct Views<A: Aggregate, V: View<A> + Clone> {
    names: Names,
    one: Arc<MemViewRepository<V, A>>,
    sequences: HashMap<String, usize>,
}

impl<A, V> Views<A, V>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
{
    fn new(aggregate: &str) -> Result<Self, String> {
        Ok(Self {
            names: model().names(AUTHORIZATION, aggregate).map_err(|error| error.0)?,
            one: Arc::default(),
            sequences: HashMap::new(),
        })
    }

    /// Feeds `event` as the next event of the aggregate whose ID is the string `id_field` of its data.
    async fn feed(&mut self, id_field: &str, event: Message) -> Result<(), String> {
        let aggregate_id = event.data[id_field]
            .as_str()
            .ok_or_else(|| format!("event `{}` has no `{id_field}`", event.name))?
            .to_string();
        let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = from_tagged(variant, event.data)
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
            .dispatch(&aggregate_id, &[envelope])
            .await;
        Ok(())
    }
}

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

/// The state of the context, with the views fed with `given`.
async fn state_of(given: Vec<ScopedMessage>) -> Result<::agent_authorization::state::AuthorizationState, String> {
    use ::agent_authorization::services::{AuthorizationServices, OAuth2AuthorizationRequestDomainServices};
    use agent_secret_manager::service::Service as _;

    let mut state = ::agent_authorization::authorization_state(
        &agent_store::in_memory::InMemory,
        AuthorizationServices::default().await,
        &Default::default(),
        OAuth2AuthorizationRequestDomainServices::new(Box::new(FakeVerifier)),
    )
    .await;
    let mut clients = Views::<Client, Client>::new(CLIENT)?;
    let mut requests =
        Views::<OAuth2AuthorizationRequest, OAuth2AuthorizationRequest>::new(OAUTH2_AUTHORIZATION_REQUEST)?;
    let mut codes = Views::<AuthorizationCode, AuthorizationCode>::new(AUTHORIZATION_CODE)?;
    let mut tokens = Views::<AccessToken, AccessToken>::new(ACCESS_TOKEN)?;
    for ScopedMessage { aggregate, event, .. } in given {
        match aggregate.as_deref() {
            Some(CLIENT) => clients.feed("client_id", event).await?,
            Some(ACCESS_TOKEN) => tokens.feed("access_token_id", event).await?,
            Some(AUTHORIZATION_CODE) => codes.feed("authorization_code_id", event).await?,
            Some(OAUTH2_AUTHORIZATION_REQUEST) => requests.feed("oauth2_authorization_request_id", event).await?,
            other => {
                return Err(format!(
                    "event `{}` of `{other:?}` is no event of this context",
                    event.name
                ))
            }
        }
    }
    state.query.client = clients.one;
    state.query.oauth2_authorization_request = requests.one;
    state.query.authorization_code = codes.one;
    state.query.access_token = tokens.one;
    Ok(state)
}

/// Answers the queries of the read models of this bounded context, on the views of this crate fed with the scenario's
/// events, as the services of the routes read them (`public_query_handler`); a view not found is `null`.
///
/// The events of each aggregate are fed as events of the ID their data carry.
struct ViewsAdapter;

impl ReadModelAdapter for ViewsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use agent_shared::handlers::public_query_handler;

        let state = state_of(given).await?;
        match query.name.as_str() {
            "get-client-by-id" => {
                answer(public_query_handler(&parameter(&query, "client_id")?, &state.query.client).await)
            }
            "get-oauth2-authorization-request-by-id" => answer(
                public_query_handler(
                    &parameter(&query, "oauth2_authorization_request_id")?,
                    &state.query.oauth2_authorization_request,
                )
                .await,
            ),
            "get-authorization-code-by-id" => answer(
                public_query_handler(
                    &parameter(&query, "authorization_code_id")?,
                    &state.query.authorization_code,
                )
                .await,
            ),
            "get-access-token-by-id" => {
                answer(public_query_handler(&parameter(&query, "access_token_id")?, &state.query.access_token).await)
            }
            "get-consent-page" => consent_page(state, &parameter(&query, "request_uri")?).await,
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The consent page of `request_uri`: the data `ConsentQueryService` gives the template if `GET /auth/consent`
/// answers `200`, its error body if it answers `400`.
async fn consent_page(
    state: ::agent_authorization::state::AuthorizationState,
    request_uri: &str,
) -> Result<Value, String> {
    use ::agent_authorization::application::consent_query_service::ConsentQueryService;
    use agent_secret_manager::service::Service as _;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    let state = Arc::new(state);
    let issuance_state = Arc::new(
        ::agent_issuance::issuance_state(
            &agent_store::in_memory::InMemory,
            ::agent_issuance::services::IssuanceServices::default().await,
            &Default::default(),
        )
        .await,
    );
    let path = format!(
        "/auth/consent?request_uri={}",
        url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    );
    let response = agent_api_http::v0::authorization::router((Arc::clone(&state), issuance_state))
        .oneshot(
            Request::get(&path)
                .body(Body::empty())
                .map_err(|error| error.to_string())?,
        )
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK => {
            let page = ConsentQueryService::prepare_consent_page_data(&state, request_uri.to_string())
                .await
                .map_err(|error| error.to_string())?;
            serde_json::to_value(page).map_err(|error| error.to_string())
        }
        StatusCode::BAD_REQUEST => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

/// The view a query read, as JSON; `null` if there is none.
fn answer<V: serde::Serialize, E: std::fmt::Display>(view: Result<Option<V>, E>) -> Result<Value, String> {
    serde_json::to_value(view.map_err(|error| error.to_string())?).map_err(|error| error.to_string())
}

async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(&model(), AUTHORIZATION, read_model, fixtures, &[], &ViewsAdapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn clients_answer_as_modelled() {
    read_model_answers_as_modelled("clients", &Fixtures::new()).await;
}

#[tokio::test]
async fn access_tokens_answer_as_modelled() {
    read_model_answers_as_modelled("access-tokens", &Fixtures::new()).await;
}

#[tokio::test]
async fn authorization_codes_answer_as_modelled() {
    read_model_answers_as_modelled("authorization-codes", &Fixtures::new()).await;
}

#[tokio::test]
async fn oauth2_authorization_requests_answer_as_modelled() {
    read_model_answers_as_modelled("oauth2-authorization-requests", &Fixtures::new()).await;
}

/// The scenarios on which this crate does not behave as the model, which describes `bc-authorization`, says, with what
/// it does instead.
fn known_differences() -> Vec<KnownDifference> {
    let expired_without_id = || {
        [(
            "expired",
            json!({ "oauth2_authorization_request_id": "", "consent_status": "Expired" }),
        )]
    };
    vec![
        KnownDifference::events(
            OAUTH2_AUTHORIZATION_REQUEST,
            "create-request-again",
            "A-B-1",
            [(
                "created",
                json!({
                    "oauth2_authorization_request_id": "urn:uuid:3f2c1d6e-8a4b-4c3d-9e2f-1a2b3c4d5e6f",
                    "response_type": "code",
                    "state": "",
                    "client_id": "example-client",
                    "redirect_uri": null,
                    "scope": null,
                    "issuer_state": null,
                    "authorization_details": null,
                    "code_challenge": null,
                    "code_challenge_method": null,
                    "expires_at": 4_102_444_800_i64,
                    "openid4vp_request": null
                }),
            )],
        ),
        KnownDifference::events(
            OAUTH2_AUTHORIZATION_REQUEST,
            "grant-consent-of-unknown-request",
            "A-B-2",
            expired_without_id(),
        ),
        KnownDifference::events(
            OAUTH2_AUTHORIZATION_REQUEST,
            "reject-consent-of-unknown-request",
            "A-B-2",
            expired_without_id(),
        ),
        KnownDifference::events(
            OAUTH2_AUTHORIZATION_REQUEST,
            "submit-response-to-unknown-request",
            "A-B-2",
            expired_without_id(),
        ),
        KnownDifference::events(
            AUTHORIZATION_CODE,
            "create-code-again",
            "A-B-3",
            [(
                "created",
                json!({
                    "authorization_code_id": "example-authorization-code",
                    "client_id": "unime",
                    "redirect_uri": "unime://callback",
                    "code_challenge": "<code challenge of the code verifier>",
                    "code_challenge_method": "S256",
                    "issuer_state": "offer-1",
                    "expires_at": "<600 seconds after the time of the command>"
                }),
            )],
        ),
        KnownDifference::rejected(
            AUTHORIZATION_CODE,
            "redeem-unknown-code",
            "A-B-4",
            "AuthorizationCodeError::InvalidClientIdError",
        ),
        KnownDifference::events(
            AUTHORIZATION_CODE,
            "redeem-unknown-code-for-empty-client",
            "A-B-4",
            [("redeemed", json!({ "authorization_code_id": "", "redeemed": true }))],
        ),
        KnownDifference::events(
            CLIENT,
            "register-client-again",
            "A-B-5",
            [(
                "registered",
                json!({
                    "client_id": "unime",
                    "client_secret": null,
                    "client_name": null,
                    "logo_uri": null,
                    "policy_uri": null,
                    "tos_uri": null,
                    "redirect_uris": [],
                    "grant_types": [],
                    "response_types": [],
                    "token_endpoint_auth_method": "none",
                    "require_pkce": false,
                    "code_challenge_methods_supported": [],
                    "require_pushed_authorization_request": false
                }),
            )],
        ),
        KnownDifference::events(
            ACCESS_TOKEN,
            "issue-token-again",
            "A-B-6",
            [(
                "issued",
                json!({
                    "access_token_id": "example-access-token-id",
                    "user_id": "user_id",
                    "client_id": "client_id",
                    "scopes": null,
                    "issued_at": "<time of the command>",
                    "access_token_expires_at": "<3600 seconds after the time of the command>",
                    "refresh_token_expires_at": null,
                    "issuer_state": null
                }),
            )],
        ),
    ]
}

/// The known differences are those `model/authorization/BEHAVIOUR-CHANGES.md` names.
#[test]
fn known_differences_are_documented() {
    let path = Model::default_directory().join("authorization/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap();
    assert_documented(
        &markdown,
        "model/authorization/BEHAVIOUR-CHANGES.md",
        &model(),
        AUTHORIZATION,
        &known_differences(),
    );
}
