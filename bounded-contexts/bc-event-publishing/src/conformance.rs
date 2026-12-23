//! Checks this crate against the model of the `event-publishing` bounded context under `model/event-publishing`: the
//! names of the events and commands, the scenarios of the aggregate's features against the deciders, with the
//! given-when-then support of `ArchitectureKit`, and those of the read model against the projection and its queries,
//! answered in the shape of the routes of `agent_api_http`. The model describes this crate, so no scenario is listed as
//! a known difference here.
//!
//! The registered event types are a fixed list, and whether local network targets are allowed is set per feature, not
//! taken from the feature `allow-localhost`. The read-model scenarios run on `::bc_event_publishing`, whose types the
//! routes of `agent_api_http` turn into their answers.

use crate::domain::event_publisher::{
    config::{EventPublisherConfig, EventPublisherFilter, InvalidPublisherConfig},
    error::{CreateEventPublisherError, EventPublisherError, UpdateEventPublisherError},
    services::{InvalidEventTypes, KnownEventTypes},
};
use crate::publisher::{
    activate_event_publisher, create_event_publisher, deactivate_event_publisher, delete_event_publisher, event_types,
    update_event_publisher, ActivateEventPublisher, CreateEventPublisher, DeactivateEventPublisher,
    DeleteEventPublisher, PublisherDecider, PublisherEvent, PublisherId, Rules, UpdateEventPublisher,
};
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Events, ExecuteError};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use shared_kernel::strum::VariantNames as _;
use std::any::type_name;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

const EVENT_PUBLISHING: &str = "event-publishing";
const EVENT_PUBLISHER: &str = "event-publisher";

/// The aggregates of the `event-publishing` bounded context, by their name in the model.
const AGGREGATES: [&str; 1] = [EVENT_PUBLISHER];

/// The read models of the `event-publishing` bounded context, by their name in the model.
const READ_MODELS: [&str; 1] = ["event-publishers"];

/// The commands of the aggregate, by their name in the model.
const COMMANDS: [&str; 5] = [
    "activate-event-publisher",
    "create-event-publisher",
    "deactivate-event-publisher",
    "delete-event-publisher",
    "update-event-publisher",
];

/// The features of the aggregate, by name. Each is run with the rules its name gives.
const FEATURES: [&str; 2] = ["event-publisher", "event-publisher-allowing-local-network"];

/// The error variants that wrap the errors of another enum, whose variants the invariants name instead.
const WRAPPING_ERRORS: [&str; 6] = [
    "EventPublisherError::CreateEventPublisherError",
    "EventPublisherError::UpdateEventPublisherError",
    "CreateEventPublisherError::InvalidEvents",
    "CreateEventPublisherError::InvalidConfiguration",
    "UpdateEventPublisherError::InvalidEvents",
    "UpdateEventPublisherError::InvalidConfiguration",
];

/// The integration event types registered with the context in the scenarios of the feature `event-publisher`, in
/// place of those of the contexts the stream knows.
const KNOWN_EVENT_TYPES: [&str; 3] = [
    "com.impierce.unicore.issuance.credential.offered",
    "com.impierce.unicore.issuance.credential.issued",
    "com.impierce.unicore.verification.presentation.verified",
];

/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";

/// The ID of the publisher of the scenarios whose commands name none.
const PUBLISHER_ID: &str = "example-publisher-1";

fn model() -> Model {
    Model::load().unwrap()
}

/// The model with only the feature `feature` among those of aggregates of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(EVENT_PUBLISHING);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// The features run with rules of their own are all the features of the aggregate, so that every one is run.
#[test]
fn every_feature_of_event_publisher_is_run() {
    let mut features: Vec<String> = model()
        .features_of(EVENT_PUBLISHING, EVENT_PUBLISHER)
        .map(|feature| feature.name.clone())
        .collect();
    features.sort();
    assert_eq!(features, FEATURES);
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_event_publishing_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: EVENT_PUBLISHING,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The event types of the `Events` enum are those of the events of the aggregate in the model, each the
/// `cloudevents.type` annotation of its event; the commands this crate decides are those of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let modelled: BTreeSet<String> = model
        .events_of(EVENT_PUBLISHING, EVENT_PUBLISHER)
        .map(|event| {
            let annotated = event
                .metadata
                .annotations
                .get(CLOUDEVENTS_TYPE)
                .unwrap_or_else(|| panic!("event `{}` without `{CLOUDEVENTS_TYPE}`", event.name));
            assert_eq!(
                *annotated,
                event_types::of(EVENT_PUBLISHER, &event.name),
                "{}",
                event.name
            );
            annotated.clone()
        })
        .collect();
    let coded: BTreeSet<String> = PublisherEvent::EVENT_TYPES.iter().map(ToString::to_string).collect();
    assert_eq!(coded, modelled);

    let modelled: BTreeSet<&str> = model
        .commands_of(EVENT_PUBLISHING, EVENT_PUBLISHER)
        .map(|command| command.name.as_str())
        .collect();
    assert_eq!(COMMANDS.into_iter().collect::<BTreeSet<_>>(), modelled);
}

/// `Enum::Variant` for each variant of an error enum.
fn variants_of<E>(variants: &[&str]) -> Vec<String> {
    let enum_name = type_name::<E>().rsplit("::").next().unwrap();
    variants
        .iter()
        .map(|variant| format!("{enum_name}::{variant}"))
        .collect()
}

/// Each error variant that wraps no other enum is named by exactly one invariant of the aggregate in the model, and
/// each invariant names at least one such variant.
#[test]
fn one_invariant_per_error() {
    let model = model();
    let aggregate = model.aggregate(EVENT_PUBLISHING, EVENT_PUBLISHER).unwrap();
    let leaves: Vec<String> = [
        variants_of::<EventPublisherError>(EventPublisherError::VARIANTS),
        variants_of::<CreateEventPublisherError>(CreateEventPublisherError::VARIANTS),
        variants_of::<UpdateEventPublisherError>(UpdateEventPublisherError::VARIANTS),
        variants_of::<InvalidEventTypes>(InvalidEventTypes::VARIANTS),
        variants_of::<InvalidPublisherConfig>(InvalidPublisherConfig::VARIANTS),
    ]
    .concat()
    .into_iter()
    .filter(|variant| !WRAPPING_ERRORS.contains(&variant.as_str()))
    // Named by the description of the aggregate: only the implementation on `ArchitectureKit` refuses with it.
    .filter(|variant| variant != "EventPublisherError::TooLarge")
    .collect();
    let source = std::fs::read_to_string(
        model_conformance::Model::default_directory().join("event-publishing/event-publisher/aggregate.esdm.yaml"),
    )
    .unwrap();
    assert!(source.contains("`EventPublisherError::TooLarge`"));
    let mut problems = Vec::new();
    for variant in &leaves {
        let invariants: Vec<&str> = aggregate
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&format!("`{variant}`")))
            .map(|invariant| invariant.name.as_str())
            .collect();
        if invariants.len() != 1 {
            problems.push(format!(
                "`{variant}` is named by the invariants {invariants:?}, not by one"
            ));
        }
    }
    for invariant in &aggregate.invariants {
        if !leaves
            .iter()
            .any(|variant| invariant.rule.contains(&format!("`{variant}`")))
        {
            problems.push(format!("invariant `{}` names no error variant", invariant.name));
        }
    }
    assert!(
        problems.is_empty(),
        "invariants and errors of aggregate `{EVENT_PUBLISHER}` disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

/// The variant of the error that is not a wrapper of another, written `Enum::Variant`.
fn leaf_error(error: &EventPublisherError) -> String {
    match error {
        EventPublisherError::EventPublisherNotFound | EventPublisherError::TooLarge => error_variant(error),
        EventPublisherError::CreateEventPublisherError(error) => match error {
            CreateEventPublisherError::InvalidEvents(error) => error_variant(error),
            CreateEventPublisherError::InvalidConfiguration(error) => error_variant(error),
            other => error_variant(other),
        },
        EventPublisherError::UpdateEventPublisherError(error) => match error {
            UpdateEventPublisherError::InvalidEvents(error) => error_variant(error),
            UpdateEventPublisherError::InvalidConfiguration(error) => error_variant(error),
            other @ UpdateEventPublisherError::EmptyName => error_variant(other),
        },
    }
}

/// Checks that a value is an RFC 3339 time between `earliest` and the time it is checked.
fn time_of_the_command(earliest: DateTime<Utc>) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let time = DateTime::parse_from_rfc3339(text)
            .map_err(|error| format!("`{text}` is no RFC 3339 time: {error}"))?
            .with_timezone(&Utc);
        let latest = Utc::now();
        if (earliest..=latest).contains(&time) {
            Ok(())
        } else {
            Err(format!("{time} is not between {earliest} and {latest}"))
        }
    }
}

/// The typed events for the `given` events of a scenario, named as the model names them.
fn typed_events(messages: Vec<Message>) -> Result<Vec<PublisherEvent>, String> {
    messages
        .into_iter()
        .map(|message| {
            let event_type = event_types::of(EVENT_PUBLISHER, &message.name);
            PublisherEvent::from_data(&event_type, message.data)
                .ok_or_else(|| format!("no event type `{event_type}`"))?
                .map_err(|error| format!("event `{}` does not deserialize: {error}", message.name))
        })
        .collect()
}

/// An event as the model names it, with the data the store writes, after checking that data against the schema
/// `EventSourcingDB` would check it against.
fn message(event: &PublisherEvent) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) =
        event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no event publishing type"))?;
    let data = event.to_data().map_err(|error| error.to_string())?;
    let schema = PublisherEvent::schemas()
        .into_iter()
        .find(|schema| schema.event_type() == event_type)
        .ok_or_else(|| format!("no schema for `{event_type}`"))?;
    validate(schema.schema(), &data, &format!("the data of `{event_type}`"))?;
    Ok(Message {
        name: name.to_string(),
        data,
    })
}

async fn decide<C: Command>(
    decider: &PublisherDecider<C>,
    history: Vec<PublisherEvent>,
    command: C,
) -> Result<Outcome, String> {
    let decision = given(decider, history).when(command).await;
    match decision.result() {
        Ok(events) => events
            .iter()
            .map(message)
            .collect::<Result<_, _>>()
            .map(Outcome::Events),
        Err(ExecuteError::Decider(error)) => Ok(Outcome::Rejected {
            error: leaf_error(error),
        }),
        Err(failure) => Err(format!("the kit refused the command: {failure:?}")),
    }
}

fn id(id: &str) -> Result<PublisherId, String> {
    PublisherId::new(id).ok_or_else(|| format!("`{id}` cannot name a subject"))
}

/// Runs the scenarios of the aggregate with `rules`, by the names of the model.
struct Adapter {
    rules: Rules,
}

fn data<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateData {
    id: String,
    name: String,
    description: Option<String>,
    enabled: bool,
    filter: EventPublisherFilter,
    config: EventPublisherConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateData {
    name: Option<String>,
    filter: Option<EventPublisherFilter>,
    config: Option<EventPublisherConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let history = typed_events(history)?;
        let rules = self.rules.clone();
        let Message { name, data: when } = when;
        match name.as_str() {
            "create-event-publisher" => {
                let CreateData {
                    id: publisher,
                    name,
                    description,
                    enabled,
                    filter,
                    config,
                } = data(when)?;
                let command = CreateEventPublisher {
                    id: id(&publisher)?,
                    name,
                    description,
                    enabled,
                    filter,
                    config,
                };
                decide(&create_event_publisher(rules), history, command).await
            }
            "update-event-publisher" => {
                // Read as the route reads it: `description` left out keeps it, `null` removes it.
                let Value::Object(mut members) = when else {
                    return Err("the data of `update-event-publisher` are no object".to_string());
                };
                let description = members.remove("description").map(data::<Option<String>>).transpose()?;
                let UpdateData { name, filter, config } = data(Value::Object(members))?;
                let command = UpdateEventPublisher {
                    id: id(PUBLISHER_ID)?,
                    name,
                    description,
                    filter,
                    config,
                };
                decide(&update_event_publisher(rules), history, command).await
            }
            "activate-event-publisher" => {
                let Nothing {} = data(when)?;
                let command = ActivateEventPublisher { id: id(PUBLISHER_ID)? };
                decide(&activate_event_publisher(rules), history, command).await
            }
            "deactivate-event-publisher" => {
                let Nothing {} = data(when)?;
                let command = DeactivateEventPublisher { id: id(PUBLISHER_ID)? };
                decide(&deactivate_event_publisher(rules), history, command).await
            }
            "delete-event-publisher" => {
                let Nothing {} = data(when)?;
                let command = DeleteEventPublisher { id: id(PUBLISHER_ID)? };
                decide(&delete_event_publisher(rules), history, command).await
            }
            other => Err(format!("no command `{other}` of `{EVENT_PUBLISHER}`")),
        }
    }
}

fn rules(event_types: &[&str], allow_local_network: bool) -> Rules {
    Rules {
        known_event_types: KnownEventTypes::with_event_types(event_types.iter().copied()),
        allow_local_network_targets: allow_local_network,
        clock: Arc::new(Utc::now),
        size: EventSize::new("https://unicore.test"),
    }
}

async fn deciders_behave_as_modelled(feature: &str, event_types: &[&str], allow_local_network: bool) {
    let model = with_only_feature(feature);
    let adapter = Adapter {
        rules: rules(event_types, allow_local_network),
    };
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command(Utc::now()));
    run_features(&model, EVENT_PUBLISHING, EVENT_PUBLISHER, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn the_deciders_behave_as_modelled_with_local_network_refused() {
    deciders_behave_as_modelled("event-publisher", &KNOWN_EVENT_TYPES, false).await;
}

#[tokio::test]
async fn the_deciders_behave_as_modelled_with_local_network_allowed() {
    deciders_behave_as_modelled(
        "event-publisher-allowing-local-network",
        &["com.impierce.unicore.issuance.credential.issued"],
        true,
    )
    .await;
}

/// The schemas the store registers are the data schemas of the events of the model.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = model
        .events_of(EVENT_PUBLISHING, EVENT_PUBLISHER)
        .map(|event| {
            (
                event_types::of(EVENT_PUBLISHER, &event.name),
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

/// The data of every event in the scenarios matches the schema this crate registers for its type.
#[test]
fn scenario_data_match_the_registered_schemas() {
    let model = model();
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    let mut mismatches = check_scenario_data(&model, EVENT_PUBLISHING);
    for datum in scenario_data(&model, EVENT_PUBLISHING) {
        let DataOf::Event {
            bounded_context: EVENT_PUBLISHING,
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

/// The read model after `given`, and the answer to a query in the shape of the routes. The events after a
/// `created` belong to the publisher named by its `id`, and are stored on its subject, each with its index in
/// `given` as its ID.
struct ProjectionAdapter;

impl ReadModelAdapter for ProjectionAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::bc_event_publishing::publisher::{subjects, PublisherEvent};
        use ::bc_event_publishing::read_model::{self, EventPublishers};
        use agent_api_http::v0::events::queries::get_event_publisher_by_id::EventPublisherDto;

        let publishers = EventPublishers::default();
        let mut current: Option<String> = None;
        for (index, ScopedMessage { aggregate, event, .. }) in given.into_iter().enumerate() {
            if aggregate.as_deref() != Some(EVENT_PUBLISHER) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of this context",
                    event.name
                ));
            }
            if event.name == "created" {
                let id = event.data["id"]
                    .as_str()
                    .ok_or_else(|| "event `created` without `id`".to_string())?;
                current = Some(id.to_string());
            }
            let id = current
                .clone()
                .ok_or_else(|| format!("event `{}` before any `created`", event.name))?;
            let event_type = event_types::of(EVENT_PUBLISHER, &event.name);
            let typed = PublisherEvent::from_data(&event_type, event.data)
                .ok_or_else(|| format!("no event type `{event_type}`"))?
                .map_err(|error| error.to_string())?;
            let subject = subjects::of(&id).ok_or_else(|| format!("`{id}` cannot name a subject"))?;
            let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
            project(
                &publishers,
                stored_events_at(&subject, event_id, chrono::DateTime::UNIX_EPOCH, vec![typed]),
            )
            .await
            .map_err(|error| format!("{error:?}"))?;
        }
        let dto = |item| {
            EventPublisherDto::try_from(item)
                .map_err(|error| format!("{error:?}"))
                .and_then(|dto| serde_json::to_value(dto).map_err(|error| error.to_string()))
        };
        match query.name.as_str() {
            "get-event-publisher-by-id" => {
                let id = query.data["id"]
                    .as_str()
                    .ok_or_else(|| "query without the parameter `id`".to_string())?;
                let Ok(item) = read_model::event_publisher(publishers.view(), id).await;
                item.map_or(Ok(Value::Null), dto)
            }
            "get-event-publisher-list" => {
                let Ok(items) = read_model::event_publishers(publishers.view()).await;
                items
                    .into_iter()
                    .map(dto)
                    .collect::<Result<Vec<_>, _>>()
                    .map(Value::Array)
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

#[tokio::test]
async fn the_read_model_answers_as_modelled() {
    run_read_model_features(
        &model(),
        EVENT_PUBLISHING,
        "event-publishers",
        &Fixtures::new(),
        &[],
        &ProjectionAdapter,
    )
    .await
    .assert_conforms();
}
