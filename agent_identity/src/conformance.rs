//! Checks the aggregates and views of this crate against the model of the `identity` bounded context under
//! `model/identity`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API of
//! `agent_api_http`, or, for a query without a route, as the code that asks it reads the views.
//!
//! The model describes this crate as it is, so there are no known differences.

use crate::profile::{aggregate::Profile, command::ProfileCommand, event::ProfileEvent};
use crate::services::IdentityServices;
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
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
use tower::ServiceExt as _;

const IDENTITY: &str = "identity";
const PROFILE: &str = "profile";

/// The aggregates of the `identity` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 1] = [PROFILE];

/// The read models of the `identity` bounded context, by their name in the model. Each has a scenario test below.
const READ_MODELS: [&str; 1] = ["profiles"];

/// The ID of the profile, which its events do not carry.
const PROFILE_ID: &str = "PROFILE-001";

fn model() -> Model {
    Model::load().unwrap()
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_identity_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: IDENTITY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), IDENTITY);
}

#[test]
fn profile_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: PROFILE,
            aggregate_type: Profile::TYPE,
            aggregate_rust_type: type_name::<Profile>(),
            command_enum: type_name::<ProfileCommand>(),
            command_variants: ProfileCommand::VARIANTS,
            event_enum: type_name::<ProfileEvent>(),
            event_variants: ProfileEvent::VARIANTS,
        },
    );
}

/// Builds the command `variant` of an enum whose variants are structs, from the data of a scenario, which must have
/// exactly the fields of the variant.
macro_rules! command_of {
    ($variant:expr, $data:expr, $enum:ident { $($name:ident { $($field:ident : $ty:ty),* $(,)? }),* $(,)? }) => {
        match $variant {
            $(stringify!($name) => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Data {
                    $($field: $ty),*
                }
                let Data { $($field),* } = from_data($data)?;
                Ok($enum::$name { $($field),* })
            })*
            other => Err(format!("no command `{other}`")),
        }
    };
}

/// The command `variant` of the profile, from the data of a scenario.
fn profile_command(variant: &str, data: Value) -> Result<ProfileCommand, String> {
    use crate::profile::aggregate::Source;
    use agent_shared::config::Logo;

    command_of!(variant, data, ProfileCommand {
        CreateProfile {
            profile_id: String,
            display_name: Option<String>,
            description: Option<String>,
            logo: Option<Logo>,
            country: Option<String>,
            source: Source,
        },
        UpdateDisplayName { display_name: String, source: Source },
        UpdateDescription { description: Option<String>, source: Source },
        UpdateLogo { logo: Option<Logo>, source: Source },
        UpdateCountry { country: Option<String>, source: Source },
        UpdateSource { source: Source },
    })
}

#[tokio::test]
async fn profile_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Profile>::new(&model, IDENTITY, PROFILE, IdentityServices::default(), profile_command);

    run_features(&model, IDENTITY, PROFILE, &Fixtures::new(), &[], &adapter)
        .await
        .assert_conforms();
}

/// The views of one aggregate, by ID and of all, fed one event at a time through the queries the application
/// registers for them (`GenericQuery` for the view by ID, `ListAllQuery` for the view of all).
struct Views<A: Aggregate, V: View<A> + Clone, AV: View<A> + Clone> {
    names: Names,
    all_name: &'static str,
    one: Arc<MemViewRepository<V, A>>,
    all: Arc<MemViewRepository<AV, A>>,
    sequences: HashMap<String, usize>,
}

impl<A, V, AV> Views<A, V, AV>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    fn new(aggregate: &str, all_name: &'static str) -> Result<Self, String> {
        Ok(Self {
            names: model().names(IDENTITY, aggregate).map_err(|error| error.0)?,
            all_name,
            one: Arc::default(),
            all: Arc::default(),
            sequences: HashMap::new(),
        })
    }

    /// Feeds `event` as the next event of `aggregate_id`.
    async fn feed(&mut self, aggregate_id: &str, event: Message) -> Result<(), String> {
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
        ListAllQuery::new(Arc::clone(&self.all), self.all_name)
            .dispatch(aggregate_id, &[envelope])
            .await;
        Ok(())
    }
}

/// Answers the queries of the read models of this bounded context, on the views of this crate fed with the scenario's
/// events. The queries with a route are answered through the HTTP API of `agent_api_http`; an answer `404` is `null`.
///
/// The profile's events carry no ID; they are fed as events of `PROFILE-001`. The events of the other aggregates are
/// fed as events of the ID their data carry.
///
/// The API links this crate itself, not the build of it under test, so the views and events are those of
/// `::agent_identity`.
struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::agent_identity::profile::aggregate::Profile;

        let services = ::agent_identity::services::IdentityServices::default();
        let mut state =
            ::agent_identity::identity_state(&agent_store::in_memory::InMemory, services, &Default::default()).await;
        let mut profiles = Views::<Profile, Profile, Profile>::new(PROFILE, "all_profiles")?;

        for ScopedMessage { aggregate, event, .. } in given {
            match aggregate.as_deref() {
                Some(PROFILE) => profiles.feed(PROFILE_ID, event).await?,
                other => {
                    return Err(format!(
                        "event `{}` of `{other:?}` is no event of this context",
                        event.name
                    ))
                }
            }
        }
        state.query.profile = profiles.one;
        let state = Arc::new(state);

        let path = match query.name.as_str() {
            "get-profile" => "/v0/profile".to_string(),
            other => return Err(format!("no query `{other}`")),
        };
        get(agent_api_http::v0::identity::router(state), &path).await
    }
}

/// The answer of `router` to `GET path`; `404` is `null`.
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
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        StatusCode::NOT_FOUND => Ok(Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(&model(), IDENTITY, read_model, fixtures, &[], &HttpAdapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn profiles_answer_as_modelled() {
    read_model_answers_as_modelled("profiles", &Fixtures::new()).await;
}
