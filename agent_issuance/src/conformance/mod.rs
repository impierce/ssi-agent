//! Checks the aggregates and views of this crate against the model of the `issuance` bounded context under
//! `model/issuance`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2),
//! run with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API
//! of `agent_api_http` where a route shapes the answer, or as the services that read the views read them.
//!
//! The model describes `bc-issuance`. Where this crate behaves differently, the scenario is listed as a known difference
//! (`known_differences`), documented in `model/issuance/BEHAVIOUR-CHANGES.md`.
//!
//! The scenarios run against `::agent_issuance`, the build of this crate that `agent_api_http` uses. Every build of
//! the tests has the feature `test_utils`, which fixes times, notification IDs, the root ID of W3C credentials, the
//! status list ID and the first status list index; the model names these values by placeholders, and the fixtures
//! accept what this build produces. One module per aggregate.

mod credential;
mod known_differences;
mod nonce;
mod offer;
mod public_offer;
mod reissuance;
mod server_config;
mod status_list;

use agent_shared::conformance::from_data;
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{assert_coverage, assert_scenario_data, Message, Model, Tested};
use serde::de::DeserializeOwned;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::collections::HashMap;
use std::sync::Arc;

const ISSUANCE: &str = "issuance";

/// The aggregates of the `issuance` bounded context, by their name in the model. Each has a module below.
const AGGREGATES: [&str; 7] = [
    offer::OFFER,
    credential::CREDENTIAL,
    server_config::SERVER_CONFIG,
    nonce::NONCE,
    status_list::STATUS_LIST,
    public_offer::PUBLIC_OFFER,
    reissuance::REISSUANCE,
];

/// The read models of the `issuance` bounded context, by their name in the model.
const READ_MODELS: [&str; 7] = [
    offer::OFFERS,
    credential::CREDENTIALS,
    server_config::SERVER_CONFIGS,
    nonce::NONCES,
    status_list::STATUS_LISTS,
    public_offer::PUBLIC_OFFERS,
    reissuance::REISSUANCES,
];

fn model() -> Model {
    Model::load().unwrap()
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_issuance_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: ISSUANCE,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), ISSUANCE);
}

/// Each error variant some command of `aggregate` returns is named by exactly one invariant of the aggregate in the
/// model, each invariant names one, and none names a variant of `unreturned`, which no command returns; the invariants
/// for refusals of `bc-issuance` that this crate does not make are left out.
fn assert_one_invariant_per_error(aggregate: &str, error_enum: &str, variants: &[&str], unreturned: &[&str]) {
    let model = model();
    let found = model.aggregate(ISSUANCE, aggregate).unwrap();
    let enum_name = error_enum.rsplit("::").next().unwrap();
    let named = |variant: &str| format!("`{enum_name}::{variant}`");
    let mut problems = Vec::new();
    for variant in unreturned {
        if !variants.contains(variant) {
            problems.push(format!("{} is no variant of `{error_enum}`", named(variant)));
        }
    }
    for variant in variants {
        let invariants: Vec<&str> = found
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&named(variant)))
            .map(|invariant| invariant.name.as_str())
            .collect();
        let expected = usize::from(!unreturned.contains(variant));
        if invariants.len() != expected {
            problems.push(format!(
                "{} is named by the invariants {invariants:?}, not by {expected}",
                named(variant)
            ));
        }
    }
    for invariant in &found.invariants {
        if known_differences::INVARIANTS_NOT_IN_THIS_CRATE.contains(&(aggregate, invariant.name.as_str())) {
            continue;
        }
        if !variants.iter().any(|variant| invariant.rule.contains(&named(variant))) {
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

/// Builds the command `variant` of an enum whose variants are structs, from the data of a scenario, which must have
/// exactly the fields of the variant. Some command enums deserialize untagged, which cannot tell variants apart.
macro_rules! command_of {
    ($variant:expr, $data:expr, $enum:path { $($name:ident { $($field:ident : $ty:ty),* $(,)? }),* $(,)? }) => {{
        use $enum as Command;
        match $variant {
            $(stringify!($name) => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields {
                    $($field: $ty),*
                }
                let Fields { $($field),* } = $crate::conformance::from_data($data)?;
                Ok(Command::$name { $($field),* })
            })*
            other => Err(format!("no command `{other}`")),
        }
    }};
}
pub(crate) use command_of;

/// The views of one aggregate, by ID and of all, fed one event at a time through the queries the application
/// registers for them.
struct Views<A: Aggregate, V: View<A> + Clone, W: View<A> + Clone> {
    names: Names,
    one: Arc<MemViewRepository<V, A>>,
    all: Arc<MemViewRepository<W, A>>,
    all_id: &'static str,
    sequences: HashMap<String, usize>,
}

impl<A, V, W> Views<A, V, W>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    W: View<A> + Clone + 'static,
{
    /// The views of `aggregate`, whose view of all has the ID `all_id`.
    fn new(aggregate: &str, all_id: &'static str) -> Result<Self, String> {
        Ok(Self {
            names: model().names(ISSUANCE, aggregate).map_err(|error| error.0)?,
            one: Arc::default(),
            all: Arc::default(),
            all_id,
            sequences: HashMap::new(),
        })
    }

    /// Feeds `event` as the next event of the aggregate `aggregate_id`.
    async fn feed(&mut self, aggregate_id: &str, event: Message) -> Result<(), String> {
        use agent_shared::custom_queries::ListAllQuery;
        use agent_shared::generic_query::generic_query;

        let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = from_tagged(variant, event.data)
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = self.sequences.entry(aggregate_id.to_string()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.to_string(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        generic_query(Arc::clone(&self.one))
            .dispatch(aggregate_id, std::slice::from_ref(&envelope))
            .await;
        ListAllQuery::new(Arc::clone(&self.all), self.all_id)
            .dispatch(aggregate_id, &[envelope])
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

/// The view a query read, as JSON; `null` if there is none.
fn answer<V: serde::Serialize, E: std::fmt::Display>(view: Result<Option<V>, E>) -> Result<serde_json::Value, String> {
    serde_json::to_value(view.map_err(|error| error.to_string())?).map_err(|error| error.to_string())
}

/// The state of the context with in-memory views and the test subject of the secret manager.
async fn issuance_state() -> ::agent_issuance::state::IssuanceState {
    use agent_secret_manager::service::Service as _;

    ::agent_issuance::issuance_state(
        &agent_store::in_memory::InMemory,
        ::agent_issuance::services::IssuanceServices::default().await,
        &Default::default(),
    )
    .await
}

/// The answer of the routes of `agent_api_http` for `state` to `GET path`: the JSON of the body, or the body as a
/// string if it is no JSON; `404` is `null`.
async fn get(state: Arc<::agent_issuance::state::IssuanceState>, path: &str) -> Result<serde_json::Value, String> {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    // The routes of issuance carry the state of the library context, which runs on an `EventSourcingDB`; the reads
    // here do not use it, but the router needs one.
    let database = bc_library::test_database::Database::start().await;
    let library = bc_library::facade::Library::start(database.client(), "https://unicore.test")
        .await
        .map_err(|error| error.to_string())?;
    let library_state = Arc::new(agent_api_http::v0::library::state::LibraryState::new(Arc::new(library)));
    let response = agent_api_http::v0::issuance::router((state, library_state))
        .oneshot(
            Request::get(path)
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
        StatusCode::OK => Ok(serde_json::from_slice(&body)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&body).into_owned()))),
        StatusCode::NOT_FOUND => Ok(serde_json::Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

/// Checks that a value is an RFC 3339 time between the time the matcher was made, before the scenarios run, and the
/// time it is called, after the command.
fn time_of_the_command() -> impl Fn(&serde_json::Value) -> Result<(), String> {
    let earliest = chrono::Utc::now();
    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let time = chrono::DateTime::parse_from_rfc3339(text).map_err(|error| format!("`{text}`: {error}"))?;
        let latest = chrono::Utc::now();
        if (earliest..=latest).contains(&time.to_utc()) {
            Ok(())
        } else {
            Err(format!("`{text}` is not between {earliest} and {latest}"))
        }
    }
}

/// The time the build of the tests records instead of the time of a command: the feature `test_utils` fixes it.
const TEST_TIME: &str = "2010-01-01T00:00:00Z";

/// Checks that a value is the time of the command, as [`time_of_the_command`] does, or [`TEST_TIME`], which the build
/// of the tests records in its place.
fn time_of_the_command_or_test_time() -> impl Fn(&serde_json::Value) -> Result<(), String> {
    let time_of_the_command = time_of_the_command();
    move |value| {
        if value == TEST_TIME {
            Ok(())
        } else {
            time_of_the_command(value)
        }
    }
}

/// The model with only the feature `feature` among the features of aggregates of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    model
        .features
        .retain(|candidate| candidate.scope.bounded_context.as_deref() != Some(ISSUANCE) || candidate.name == feature);
    model
}
