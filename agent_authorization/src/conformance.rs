//! Checks the aggregates and views of this crate against the model of the `authorization` bounded context under
//! `model/authorization`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2),
//! run with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered as the services
//! of the routes read the views.
//!
//! The model describes this crate as it is, so there are no known differences.
//!
//! The scenarios run against `::agent_authorization`, the build of this crate without `cfg(test)`: under `cfg(test)`,
//! `handle` of the authorization code and of the access token reads a clock fixed at 0 instead of the time.

use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::generic_query::generic_query;
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_inventory, assert_scenario_data, run_features, run_read_model_features, Fixtures,
    Inventory, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_authorization::domain::client::{aggregate::Client, command::ClientCommand, event::ClientEvent};

const AUTHORIZATION: &str = "authorization";
const CLIENT: &str = "client";

/// The aggregates of the `authorization` bounded context, by their name in the model. Each has a name inventory test
/// and a scenario test below.
const AGGREGATES: [&str; 1] = [CLIENT];

/// The read models of the `authorization` bounded context, by their name in the model. Each has a scenario test
/// below.
const READ_MODELS: [&str; 1] = ["clients"];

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

/// Each error variant of an aggregate is named by exactly one invariant of the aggregate in the model, and each
/// invariant names a variant of its error enum.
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
        },
    );
    assert_one_invariant_per_error(CLIENT, type_name::<ClientError>(), ClientError::VARIANTS);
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

    run_features(&model, AUTHORIZATION, CLIENT, &Fixtures::new(), &[], &adapter)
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
        OAuth2AuthorizationRequestDomainServices::default(),
    )
    .await;
    let mut clients = Views::<Client, Client>::new(CLIENT)?;
    for ScopedMessage { aggregate, event, .. } in given {
        match aggregate.as_deref() {
            Some(CLIENT) => clients.feed("client_id", event).await?,
            other => {
                return Err(format!(
                    "event `{}` of `{other:?}` is no event of this context",
                    event.name
                ))
            }
        }
    }
    state.query.client = clients.one;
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
            other => Err(format!("no query `{other}`")),
        }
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
