//! Checks the aggregates and views of this crate against the model of the `key-management` bounded context under
//! `model/key-management`: their command and event names (layer 1), the scenarios of the aggregates' features (layer
//! 2), run with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP
//! API of `agent_api_http`, or, for the query without a route, as the services of this crate read the view.
//!
//! Whether development providers may be used is the instance's profile, not state. The features of `key-providers`
//! and of its read model are therefore split by profile, and each is run with the profile its name gives.
//!
//! The model describes `bc-key-management`. Where this crate behaves otherwise on a scenario, the scenario is a known
//! difference, documented in `model/key-management/BEHAVIOUR-CHANGES.md` ([`known_differences`]).

use crate::key::{aggregate::Key, command::KeyCommand, event::KeyEvent};
use crate::key_provider::{
    aggregate::KeyProviders, command::KeyProviderCommand, event::KeyProviderEvent, services::KeyProviderServices,
};
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_documented, assert_inventory, assert_scenario_data, run_features, run_read_model_features,
    Fixtures, Inventory, KnownDifference, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use strum::VariantNames as _;
use tower::ServiceExt as _;

const KEY_MANAGEMENT: &str = "key-management";
const KEY_PROVIDERS: &str = "key-providers";
const KEY: &str = "key";

/// The aggregates of the `key-management` bounded context, by their name in the model. Each has a name inventory test
/// and a scenario test below.
const AGGREGATES: [&str; 2] = [KEY_PROVIDERS, KEY];

/// The read models of the `key-management` bounded context, by their name in the model. Each has a scenario test
/// below.
const READ_MODELS: [&str; 2] = ["key-providers", "keys"];

/// The features of the aggregate `key-providers`, by name, with whether they are run under the `development` profile.
const KEY_PROVIDERS_FEATURES: [(&str, bool); 2] = [("key-providers", false), ("key-providers-in-development", true)];

/// The features of the read model `key-providers`, by name, with whether they are run under the `development` profile.
const KEY_PROVIDERS_READ_MODEL_FEATURES: [(&str, bool); 2] = [
    ("key-providers-read-model", false),
    ("key-providers-read-model-in-development", true),
];

fn model() -> Model {
    Model::load().unwrap()
}

/// The model with only the feature `feature` among those of aggregates and read models of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(KEY_MANAGEMENT);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
        .read_model_features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_key_management_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: KEY_MANAGEMENT,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The features split by profile are all the features of `key-providers` and its read model, so that every one is run.
#[test]
fn every_feature_of_key_providers_is_run_under_its_profile() {
    let model = model();

    assert_eq!(
        model
            .features_of(KEY_MANAGEMENT, KEY_PROVIDERS)
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        KEY_PROVIDERS_FEATURES.iter().map(|(name, _)| *name).collect(),
        "the features of aggregate `{KEY_PROVIDERS}`"
    );
    assert_eq!(
        model
            .read_model_features_of(KEY_MANAGEMENT, "key-providers")
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        KEY_PROVIDERS_READ_MODEL_FEATURES
            .iter()
            .map(|(name, _)| *name)
            .collect(),
        "the features of read model `key-providers`"
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), KEY_MANAGEMENT);
}

#[test]
fn key_provider_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: KEY_MANAGEMENT,
            aggregate: KEY_PROVIDERS,
            aggregate_type: KeyProviders::TYPE,
            aggregate_rust_type: type_name::<KeyProviders>(),
            command_enum: type_name::<KeyProviderCommand>(),
            command_variants: KeyProviderCommand::VARIANTS,
            event_enum: type_name::<KeyProviderEvent>(),
            event_variants: KeyProviderEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

#[test]
fn key_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: KEY_MANAGEMENT,
            aggregate: KEY,
            aggregate_type: Key::TYPE,
            aggregate_rust_type: type_name::<Key>(),
            command_enum: type_name::<KeyCommand>(),
            command_variants: KeyCommand::VARIANTS,
            event_enum: type_name::<KeyEvent>(),
            event_variants: KeyEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

/// Builds the command `variant` of an enum whose variants are structs or units, from the data of a scenario, which
/// must have exactly the fields of the variant.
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

/// The command `variant` of the key providers, from the data of a scenario.
fn key_provider_command(variant: &str, data: Value) -> Result<KeyProviderCommand, String> {
    use crate::key_provider::{aggregate::KeyProviderType, settings::KeyProviderSettings};

    command_of!(variant, data, KeyProviderCommand {
        AddKeyProvider { provider_type: KeyProviderType, name: String, settings: Option<KeyProviderSettings> },
        RemoveKeyProvider { provider_type: KeyProviderType },
    })
}

/// The command `variant` of a key, from the data of a scenario.
fn key_command(variant: &str, data: Value) -> Result<KeyCommand, String> {
    use crate::key::aggregate::KeyReference;

    command_of!(variant, data, KeyCommand {
        CreateKey { reference: KeyReference },
        AdoptKey { reference: KeyReference },
        DeleteKey {},
    })
}

#[tokio::test]
async fn key_providers_behave_as_modelled() {
    for (feature, development) in KEY_PROVIDERS_FEATURES {
        let model = with_only_feature(feature);
        let services = Arc::new(KeyProviderServices::new(development));
        let adapter =
            CqrsAdapter::<KeyProviders>::new(&model, KEY_MANAGEMENT, KEY_PROVIDERS, services, key_provider_command);

        run_features(&model, KEY_MANAGEMENT, KEY_PROVIDERS, &Fixtures::new(), &[], &adapter)
            .await
            .assert_conforms();
    }
}

#[tokio::test]
async fn key_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Key>::new(&model, KEY_MANAGEMENT, KEY, (), key_command);

    run_features(
        &model,
        KEY_MANAGEMENT,
        KEY,
        &Fixtures::new(),
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The scenarios on which this crate does not behave as `bc-key-management`, which the model describes, each with the
/// entry of `model/key-management/BEHAVIOUR-CHANGES.md` that documents it and what this crate does instead.
fn known_differences() -> Vec<KnownDifference> {
    vec![
        KnownDifference::rejected(KEY, "create-deleted-key", "K-B-1", "KeyError::AlreadyRecorded"),
        KnownDifference::rejected(KEY, "adopt-deleted-key", "K-B-1", "KeyError::AlreadyRecorded"),
    ]
}

#[test]
fn known_differences_are_those_documented() {
    let path = Model::default_directory().join("key-management/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_documented(
        &markdown,
        "BEHAVIOUR-CHANGES.md",
        &model(),
        KEY_MANAGEMENT,
        &known_differences(),
    );
}

/// Answers the queries of the read models of this bounded context, on the views of this crate fed with the scenario's
/// events through the queries the application registers for them (`GenericQuery` for the view of one aggregate,
/// `ListAllQuery` for the view of all keys), under the profile `development` or not. The queries with a route are
/// answered through the HTTP API of `agent_api_http`; `get-key-by-id`, which has none, as `delete_key` and
/// `signing_key` read the view. An answer `404` is `null`.
///
/// The given events carry no key ID: `created` and `adopted` each begin a new key, `key-1`, `key-2`, ... in the order
/// given, and `deleted` ends the key begun last.
///
/// The API links the KMS crate itself, not the build of it under test, so the views and events are those of
/// `::agent_kms`.
struct KmsAdapter {
    development: bool,
}

/// Feeds `event`, of the aggregate whose events `names` names, into `one`, the view by ID, and, if given, into `all`,
/// the view of all named `all_name`, as the event of `aggregate_id` at `sequence`.
async fn feed<A, V, AV>(
    names: &model_conformance::model::Names,
    event: Message,
    aggregate_id: &str,
    sequence: usize,
    one: &Arc<MemViewRepository<V, A>>,
    all: Option<(&Arc<MemViewRepository<AV, A>>, &str)>,
) -> Result<(), String>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    let variant = names.event_variant(&event.name).map_err(|error| error.0)?;
    let payload: A::Event = from_tagged(variant, event.data)
        .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
    let envelope = EventEnvelope {
        aggregate_id: aggregate_id.to_string(),
        sequence,
        payload,
        metadata: HashMap::new(),
    };
    generic_query(Arc::clone(one))
        .dispatch(aggregate_id, std::slice::from_ref(&envelope))
        .await;
    if let Some((all, all_name)) = all {
        ListAllQuery::new(Arc::clone(all), all_name)
            .dispatch(aggregate_id, &[envelope])
            .await;
    }
    Ok(())
}

impl ReadModelAdapter for KmsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::agent_kms::key::{
            aggregate::Key,
            views::{AllKeysView, KeyView},
        };
        use ::agent_kms::key_provider::{aggregate::KeyProviders, views::KeyProvidersView};

        let model = model();
        let provider_names = model.names(KEY_MANAGEMENT, KEY_PROVIDERS).map_err(|error| error.0)?;
        let key_names = model.names(KEY_MANAGEMENT, KEY).map_err(|error| error.0)?;

        let mut state = ::agent_kms::kms_state(
            &agent_store::in_memory::InMemory,
            &shared_kernel::event_bus::EventBusHandle::default(),
            self.development,
            ::agent_kms::adapter::KeyProviderAdapters::default(),
            Arc::new(::agent_kms::key::usage::Unused),
        )
        .await;
        let key_providers = Arc::new(MemViewRepository::<KeyProvidersView, KeyProviders>::default());
        let key = Arc::new(MemViewRepository::<KeyView, Key>::default());
        let all_keys = Arc::new(MemViewRepository::<AllKeysView, Key>::default());

        let mut provider_sequence = 0;
        let mut keys: Vec<(String, usize)> = Vec::new();
        for ScopedMessage { aggregate, event, .. } in given {
            match aggregate.as_deref() {
                Some(KEY_PROVIDERS) => {
                    provider_sequence += 1;
                    feed::<_, _, KeyProvidersView>(
                        &provider_names,
                        event,
                        KeyProviders::ID,
                        provider_sequence,
                        &key_providers,
                        None,
                    )
                    .await?;
                }
                Some(KEY) => {
                    if event.name != "deleted" {
                        keys.push((format!("key-{}", keys.len() + 1), 0));
                    }
                    let (aggregate_id, sequence) = keys
                        .last_mut()
                        .ok_or_else(|| format!("event `{}` before any key began", event.name))?;
                    *sequence += 1;
                    feed(
                        &key_names,
                        event,
                        aggregate_id,
                        *sequence,
                        &key,
                        Some((&all_keys, AllKeysView::ID)),
                    )
                    .await?;
                }
                other => {
                    return Err(format!(
                        "event `{}` of `{other:?}` is no event of this context",
                        event.name
                    ))
                }
            }
        }
        state.query.key_providers = key_providers;
        state.query.key = key;
        state.query.all_keys = all_keys;

        let path = match query.name.as_str() {
            "get-all-key-providers" => "/v0/get-all-key-providers",
            "get-all-keys" => "/v0/get-all-keys",
            "get-key-by-id" => {
                let id = query.data["id"]
                    .as_str()
                    .ok_or_else(|| "query `get-key-by-id` without the parameter `id`".to_string())?;
                let reference = agent_shared::handlers::public_query_handler(id, &state.query.key)
                    .await
                    .map_err(|error| error.to_string())?
                    .and_then(|view| view.reference);
                return serde_json::to_value(reference).map_err(|error| error.to_string());
            }
            other => return Err(format!("no query `{other}`")),
        };
        get(agent_api_http::v0::kms::router(Arc::new(state)), path).await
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

#[tokio::test]
async fn key_providers_answer_as_modelled() {
    for (feature, development) in KEY_PROVIDERS_READ_MODEL_FEATURES {
        let model = with_only_feature(feature);
        run_read_model_features(
            &model,
            KEY_MANAGEMENT,
            "key-providers",
            &Fixtures::new(),
            &[],
            &KmsAdapter { development },
        )
        .await
        .assert_conforms();
    }
}

#[tokio::test]
async fn keys_answer_as_modelled() {
    run_read_model_features(
        &model(),
        KEY_MANAGEMENT,
        "keys",
        &Fixtures::new(),
        &[],
        &KmsAdapter { development: false },
    )
    .await
    .assert_conforms();
}
