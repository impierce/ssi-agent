//! Runs the scenarios of the model of the `key-management` bounded context under `model/key-management` against the
//! deciders of this crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against
//! the projections and queries of this crate, answered in the shape of the HTTP API.
//!
//! Whether development providers may be used is the instance's profile, not state. The features of `key-providers`
//! and of its read model are therefore split by profile, and each is run with the profile its name gives.
//!
//! The model describes this crate, so no scenario is listed as a known difference here.

use crate::event_types;
use crate::key::{adopt_key, create_key, delete_key, AdoptKey, CreateKey, DeleteKey, KeyEvent};
use crate::key_providers::{add_key_provider, remove_key_provider, KeyProvidersEvent};
use crate::projections::{KeyProviders, Keys};
use crate::queries;
use crate::responses::{KeyDto, KeyProviderDto};
use crate::subjects::{KEYS, KEY_PROVIDERS};
use crate::values::KeyReference;
use crate::Id;
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, State, Subject};
use eventsourcingdb::EventSize;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;

pub(crate) const KEY_MANAGEMENT: &str = "key-management";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
pub(crate) const KEY_PROVIDERS_AGGREGATE: &str = "key-providers";
pub(crate) const KEY: &str = "key";
const AGGREGATES: [&str; 2] = [KEY_PROVIDERS_AGGREGATE, KEY];
const READ_MODELS: [&str; 2] = ["key-providers", "keys"];

/// The commands this crate decides, by aggregate, as the model names them.
const KEY_PROVIDERS_COMMANDS: [&str; 2] = ["add-key-provider", "remove-key-provider"];
const KEY_COMMANDS: [&str; 3] = ["create-key", "adopt-key", "delete-key"];

/// The features of the aggregate `key-providers`, by name, with whether they are run under the `development` profile.
const KEY_PROVIDERS_FEATURES: [(&str, bool); 2] = [("key-providers", false), ("key-providers-in-development", true)];

/// The features of the read model `key-providers`, by name, with whether they are run under the `development` profile.
const KEY_PROVIDERS_READ_MODEL_FEATURES: [(&str, bool); 2] = [
    ("key-providers-read-model", false),
    ("key-providers-read-model-in-development", true),
];

/// The ID the key of an aggregate scenario has; the commands of the model name no key.
const KEY_OF_SCENARIOS: &str = "key-1";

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
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(KEY_MANAGEMENT);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
        .read_model_features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// The size limit of the events of a store with the source of the database tests.
pub(crate) fn size() -> EventSize {
    EventSize::new("https://unicore.test")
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
        event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no key management type"))?;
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

fn data<T: serde::de::DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))
}

/// The data of `create-key` and `adopt-key`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    reference: KeyReference,
}

/// The data of `delete-key`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

/// Runs the scenarios of one aggregate, by the names of the model, under a profile.
pub(crate) struct Adapter {
    pub(crate) aggregate: &'static str,
    pub(crate) development: bool,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        match self.aggregate {
            KEY_PROVIDERS_AGGREGATE => {
                let history = typed_events::<KeyProvidersEvent>(KEY_PROVIDERS_AGGREGATE, history)?;
                match name.as_str() {
                    "add-key-provider" => {
                        decide(&add_key_provider(size(), self.development), history, data(when)?).await
                    }
                    "remove-key-provider" => decide(&remove_key_provider(self.development), history, data(when)?).await,
                    other => Err(format!("no command `{other}` of `key-providers`")),
                }
            }
            KEY => {
                let history = typed_events::<KeyEvent>(KEY, history)?;
                let key_id = Id::new(KEY_OF_SCENARIOS).unwrap();
                match name.as_str() {
                    "create-key" => {
                        let Record { reference } = data(when)?;
                        let command = CreateKey {
                            key_id,
                            reference,
                            providers_read_at: None,
                        };
                        decide(&create_key(size()), history, command).await
                    }
                    "adopt-key" => {
                        let Record { reference } = data(when)?;
                        let command = AdoptKey {
                            key_id,
                            reference,
                            providers_read_at: None,
                        };
                        decide(&adopt_key(size()), history, command).await
                    }
                    "delete-key" => {
                        let Nothing {} = data(when)?;
                        decide(&delete_key(), history, DeleteKey { key_id, read_at: None }).await
                    }
                    other => Err(format!("no command `{other}` of `key`")),
                }
            }
            other => Err(format!("no aggregate `{other}`")),
        }
    }
}

pub(crate) fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The read models of this crate after `given`, and the answer to a query in the shape of the HTTP API, under a
/// profile. The given events carry no key ID: `created` and `adopted` each begin a new key, `key-1`, `key-2`, ... in
/// the order given, and `deleted` ends the key begun last. Every event has its index in `given` as its ID.
struct ProjectionsAdapter {
    development: bool,
}

impl ReadModelAdapter for ProjectionsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let key_providers = KeyProviders::default();
        let keys = Keys::default();
        let mut key_count = 0;
        for (index, ScopedMessage { aggregate, event, .. }) in given.into_iter().enumerate() {
            let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
            match aggregate.as_deref() {
                Some(KEY_PROVIDERS_AGGREGATE) => {
                    let events = typed_events::<KeyProvidersEvent>(KEY_PROVIDERS_AGGREGATE, vec![event])?;
                    project(
                        &key_providers,
                        stored_events_at(&KEY_PROVIDERS, event_id, time_of_event(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                Some(KEY) => {
                    if event.name != "deleted" {
                        key_count += 1;
                    }
                    if key_count == 0 {
                        return Err(format!("event `{}` before any key began", event.name));
                    }
                    let subject: Subject = KEYS.build(&[&format!("key-{key_count}")]);
                    let events = typed_events::<KeyEvent>(KEY, vec![event])?;
                    project(&keys, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                }
                other => return Err(format!("event of `{other:?}` is no event of this context")),
            }
        }
        match query.name.as_str() {
            "get-all-key-providers" => {
                let Ok(providers) = queries::key_providers(&key_providers.view, self.development).await;
                to_json(providers.into_iter().map(KeyProviderDto::from).collect::<Vec<_>>())
            }
            "get-all-keys" => {
                let Ok(all) = queries::keys(&keys.view).await;
                to_json(all.into_iter().map(KeyDto::from).collect::<Vec<_>>())
            }
            "get-key-by-id" => {
                let id = query.data["id"]
                    .as_str()
                    .ok_or_else(|| "query `get-key-by-id` without the parameter `id`".to_string())?;
                let Ok(reference) = queries::key(&keys.view, id).await;
                to_json(reference)
            }
            other => Err(format!("no query `{other}`")),
        }
    }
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
            .features_of(KEY_MANAGEMENT, KEY_PROVIDERS_AGGREGATE)
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        KEY_PROVIDERS_FEATURES.iter().map(|(name, _)| *name).collect(),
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
    );
}

/// The name inventory: the event types of each `Events` enum are those of the events of its aggregate in the model,
/// no more and no fewer, each the `cloudevents.type` annotation of its event, which the names of the event and its
/// aggregate give; the commands this crate decides are those of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let check_events = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(KEY_MANAGEMENT, aggregate)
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
    check_events(KEY_PROVIDERS_AGGREGATE, KeyProvidersEvent::EVENT_TYPES);
    check_events(KEY, KeyEvent::EVENT_TYPES);

    let check_commands = |aggregate: &str, commands: &[&str]| {
        let modelled: BTreeSet<&str> = model
            .commands_of(KEY_MANAGEMENT, aggregate)
            .map(|command| command.name.as_str())
            .collect();
        let coded: BTreeSet<&str> = commands.iter().copied().collect();
        assert_eq!(coded, modelled, "the commands of `{aggregate}`");
    };
    check_commands(KEY_PROVIDERS_AGGREGATE, &KEY_PROVIDERS_COMMANDS);
    check_commands(KEY, &KEY_COMMANDS);
}

/// The schemas the store registers are the data schemas of the events of the model.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = AGGREGATES
        .iter()
        .flat_map(|aggregate| {
            model.events_of(KEY_MANAGEMENT, aggregate).map(|event| {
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
    let mut mismatches = check_scenario_data(&model, KEY_MANAGEMENT);
    for datum in scenario_data(&model, KEY_MANAGEMENT) {
        let DataOf::Event {
            bounded_context: KEY_MANAGEMENT,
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
async fn key_providers_behave_as_modelled() {
    for (feature, development) in KEY_PROVIDERS_FEATURES {
        run_features(
            &with_only_feature(feature),
            KEY_MANAGEMENT,
            KEY_PROVIDERS_AGGREGATE,
            &Fixtures::new(),
            &[],
            &Adapter {
                aggregate: KEY_PROVIDERS_AGGREGATE,
                development,
            },
        )
        .await
        .assert_conforms();
    }
}

#[tokio::test]
async fn key_behaves_as_modelled() {
    run_features(
        &model(),
        KEY_MANAGEMENT,
        KEY,
        &Fixtures::new(),
        &[],
        &Adapter {
            aggregate: KEY,
            development: false,
        },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn key_providers_answer_as_modelled() {
    for (feature, development) in KEY_PROVIDERS_READ_MODEL_FEATURES {
        run_read_model_features(
            &with_only_feature(feature),
            KEY_MANAGEMENT,
            "key-providers",
            &Fixtures::new(),
            &[],
            &ProjectionsAdapter { development },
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
        &ProjectionsAdapter { development: false },
    )
    .await
    .assert_conforms();
}

/// Every bug fix of `model/key-management/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that
/// show it, and each is a scenario of the model of the context, which this crate passes.
#[test]
fn behaviour_changes_with_a_heading_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("key-management/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let headed: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert_eq!(headed, BTreeSet::from(["K-B-1"]));
    for entry in &headed {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(KEY_MANAGEMENT, scenario),
                "{entry} names `{scenario}`, which no feature of `{KEY_MANAGEMENT}` has"
            );
        }
    }
}
