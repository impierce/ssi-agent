//! Checks the aggregate and views of this crate against the model of the `event-publishing` bounded context under
//! `model/event-publishing`: their command and event names (layer 1), the scenarios of the aggregate's features
//! (layer 2), run with the `cqrs-es` test framework, and those of the read model's features (layer 3), answered by the
//! HTTP API of `agent_api_http`.
//!
//! The model describes this crate as it is, so there are no known differences. The scenarios run against both
//! implementations: the aggregate on `cqrs-es` and its views, and the deciders and read model on `ArchitectureKit`
//! ([`on_architecturekit`]).
//!
//! The aggregate scenarios run against this crate, with the services built in the test: the registered event types
//! are a fixed list, and whether local network targets are allowed is set per feature, not taken from the feature
//! `allow-localhost`. The read-model scenarios run against `::bc_event_publishing`, the build `agent_api_http` uses.

use crate::domain::event_publisher::{
    aggregate::EventPublisher,
    command::{
        handle::{
            create_event_publisher::CreateEventPublisherError, update_event_publisher::UpdateEventPublisherError,
        },
        EventPublisherCommand,
    },
    config::{EventPublisherConfig, EventPublisherFilter, InvalidPublisherConfig},
    error::EventPublisherError,
    event::EventPublisherEvent,
    services::{EventPublisherDomainServices, InvalidEventTypes, KnownEventTypes},
};
use agent_shared::conformance::{from_data, CqrsAdapter};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Utc};
use model_conformance::model::Names;
use model_conformance::scenario::error_variant;
use model_conformance::{
    assert_coverage, assert_inventory_with_event_types, assert_scenario_data, run_features, run_read_model_features,
    Fixtures, Inventory, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde_json::Value;
use shared_kernel::convert_case::{Case, Casing};
use shared_kernel::cqrs_es::{persist::GenericQuery, Aggregate, EventEnvelope, Query as _};
use shared_kernel::strum::VariantNames as _;
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt as _;

const EVENT_PUBLISHING: &str = "event-publishing";
const EVENT_PUBLISHER: &str = "event-publisher";

/// The aggregates of the `event-publishing` bounded context, by their name in the model.
const AGGREGATES: [&str; 1] = [EVENT_PUBLISHER];

/// The read models of the `event-publishing` bounded context, by their name in the model.
const READ_MODELS: [&str; 1] = ["event-publishers"];

/// The features of the aggregate, by name. Each is run with the services its name gives.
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
/// place of those the application registers from the projectors of every context.
const KNOWN_EVENT_TYPES: [&str; 3] = [
    "com.impierce.unicore.issuance.credential.offered",
    "com.impierce.unicore.issuance.credential.issued",
    "com.impierce.unicore.verification.presentation.verified",
];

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

/// The features run with services of their own are all the features of the aggregate, so that every one is run.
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

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), EVENT_PUBLISHING);
}

#[test]
fn event_publisher_names_match() {
    assert_inventory_with_event_types(
        &model(),
        &Inventory {
            bounded_context: EVENT_PUBLISHING,
            aggregate: EVENT_PUBLISHER,
            aggregate_type: EventPublisher::TYPE,
            aggregate_rust_type: type_name::<EventPublisher>(),
            command_enum: type_name::<EventPublisherCommand>(),
            command_variants: EventPublisherCommand::VARIANTS,
            event_enum: type_name::<EventPublisherEvent>(),
            event_variants: EventPublisherEvent::VARIANTS,
            commands_not_in_code: &[],
        },
        kebab_tag,
    );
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

/// The tag `#[serde(tag = "type", rename_all = "kebab-case")]` gives the variant `variant`.
fn kebab_tag(variant: &str) -> String {
    variant.to_case(Case::Kebab)
}

/// The variant of the tag `tag`.
fn pascal_variant(tag: &str) -> String {
    tag.to_case(Case::Pascal)
}

/// `data` with the member `type` set to `tag`.
fn tagged(tag: &str, data: Value) -> Result<Value, String> {
    let Value::Object(mut members) = data else {
        return Err(format!("the data of `{tag}` are no object"));
    };
    members.insert("type".to_string(), Value::String(tag.to_string()));
    Ok(Value::Object(members))
}

/// The command `variant` of an event publisher, from the data of a scenario, with the member `type` its
/// serialization tags it by. The description of an update is read as the route reads it: left out keeps it, `null`
/// removes it, which the command's own deserialization cannot tell apart.
fn event_publisher_command(variant: &str, data: Value) -> Result<EventPublisherCommand, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Update {
        name: Option<String>,
        filter: Option<EventPublisherFilter>,
        config: Option<EventPublisherConfig>,
    }

    if variant == "UpdateEventPublisher" {
        let Value::Object(mut members) = data else {
            return Err("the data of `UpdateEventPublisher` are no object".to_string());
        };
        let description = members
            .remove("description")
            .map(from_data::<Option<String>>)
            .transpose()?;
        let Update { name, filter, config } = from_data(Value::Object(members))?;
        return Ok(EventPublisherCommand::UpdateEventPublisher {
            name,
            description,
            filter,
            config,
        });
    }
    from_data(tagged(&kebab_tag(variant), data)?)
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

/// Runs the scenarios of `feature` with services that know `event_types` and allow local network targets or not.
async fn event_publisher_behaves_as_modelled(feature: &str, event_types: &[&str], allow_local_network: bool) {
    let model = with_only_feature(feature);
    let services = EventPublisherDomainServices::new(KnownEventTypes::with_event_types(event_types.iter().copied()))
        .with_allow_local_network_targets(allow_local_network);
    let adapter = CqrsAdapter::<EventPublisher>::new(
        &model,
        EVENT_PUBLISHING,
        EVENT_PUBLISHER,
        services,
        event_publisher_command,
    )
    .internally_tagged("type", kebab_tag, pascal_variant)
    .with_error_variant(leaf_error);
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command(Utc::now()));

    run_features(&model, EVENT_PUBLISHING, EVENT_PUBLISHER, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn event_publisher_behaves_as_modelled_with_local_network_refused() {
    event_publisher_behaves_as_modelled("event-publisher", &KNOWN_EVENT_TYPES, false).await;
}

#[tokio::test]
async fn event_publisher_behaves_as_modelled_with_local_network_allowed() {
    event_publisher_behaves_as_modelled(
        "event-publisher-allowing-local-network",
        &["com.impierce.unicore.issuance.credential.issued"],
        true,
    )
    .await;
}

mod read_model {
    //! The read-model scenarios, on `::bc_event_publishing`, whose types the routes of `agent_api_http` use.

    use super::*;
    use ::bc_event_publishing::application::builder::EventPublishingContextBuilder;
    use ::bc_event_publishing::application::views::{
        event_publisher::EventPublisherView,
        event_publisher_list::{EventPublisherListQuery, EventPublisherListView, EVENT_PUBLISHER_LIST_VIEW_ID},
        EventPublisherViewRepositories,
    };
    use ::bc_event_publishing::domain::event_publisher::{
        aggregate::EventPublisher, event::EventPublisherEvent, services::KnownEventTypes,
    };
    use shared_kernel::event_bus::EventBusHandle;
    use shared_kernel::test_utils::in_memory::InMemoryStore;
    use shared_kernel::view_repository::{BoxedViewRepository, ViewRepositoryFactory as _};

    /// The views of the publishers, fed one event at a time through the queries the context registers for them, in
    /// their order. The events after a `created` belong to the publisher named by its `id`.
    struct Views {
        names: Names,
        one: Arc<BoxedViewRepository<EventPublisherView, EventPublisher>>,
        all: Arc<BoxedViewRepository<EventPublisherListView, EventPublisher>>,
        sequences: HashMap<String, usize>,
        current: Option<String>,
    }

    impl Views {
        fn new() -> Result<Self, String> {
            Ok(Self {
                names: model()
                    .names(EVENT_PUBLISHING, EVENT_PUBLISHER)
                    .map_err(|error| error.0)?,
                one: Arc::new(InMemoryStore.create_view_repository("event_publisher")),
                all: Arc::new(InMemoryStore.create_view_repository(EVENT_PUBLISHER_LIST_VIEW_ID)),
                sequences: HashMap::new(),
                current: None,
            })
        }

        async fn feed(&mut self, event: Message) -> Result<(), String> {
            if event.name == "created" {
                let id = event.data["id"]
                    .as_str()
                    .ok_or_else(|| "event `created` without `id`".to_string())?;
                self.current = Some(id.to_string());
            }
            let aggregate_id = self
                .current
                .clone()
                .ok_or_else(|| format!("event `{}` before any `created`", event.name))?;
            let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
            let payload: EventPublisherEvent = from_data(tagged(&kebab_tag(variant), event.data)?)
                .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
            let sequence = self.sequences.entry(aggregate_id.clone()).or_default();
            *sequence += 1;
            let envelope = EventEnvelope {
                aggregate_id: aggregate_id.clone(),
                sequence: *sequence,
                payload,
                metadata: HashMap::new(),
            };
            GenericQuery::new(Arc::clone(&self.one))
                .dispatch(&aggregate_id, std::slice::from_ref(&envelope))
                .await;
            EventPublisherListQuery::new(
                Arc::clone(&self.all),
                Arc::clone(&self.one),
                EVENT_PUBLISHER_LIST_VIEW_ID,
            )
            .dispatch(&aggregate_id, &[envelope])
            .await;
            Ok(())
        }
    }

    /// Answers the queries of the read model through the routes of `agent_api_http`, on the views fed with the
    /// scenario's events. The context is built on empty views, so that it starts no worker, and is then given the fed
    /// ones.
    struct HttpAdapter;

    impl ReadModelAdapter for HttpAdapter {
        async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
            let mut views = Views::new()?;
            for ScopedMessage { aggregate, event, .. } in given {
                if aggregate.as_deref() != Some(EVENT_PUBLISHER) {
                    return Err(format!(
                        "event `{}` of `{aggregate:?}` is no event of this context",
                        event.name
                    ));
                }
                views.feed(event).await?;
            }
            let event_bus = EventBusHandle::new(16);
            let mut context = EventPublishingContextBuilder::new()
                .with_views(EventPublisherViewRepositories::from_factory(&InMemoryStore))
                .with_event_bus(event_bus.clone())
                .with_known_event_types(KnownEventTypes::empty())
                .build(&InMemoryStore)
                .await
                .map_err(|error| error.to_string())?;
            context.views = EventPublisherViewRepositories::new(views.one, views.all);
            let state =
                agent_api_http::v0::events::EventsState::from(event_bus).with_event_publishing(Arc::new(context));
            let router = agent_api_http::v0::events::publishers_router(Arc::new(state));

            let path = match query.name.as_str() {
                "get-event-publisher-by-id" => {
                    let id = query.data["id"]
                        .as_str()
                        .ok_or_else(|| "query without the parameter `id`".to_string())?;
                    format!(
                        "/v0/get-event-publisher-by-id/{}",
                        url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()
                    )
                }
                "get-event-publisher-list" => "/v0/get-event-publisher-list".to_string(),
                other => return Err(format!("no query `{other}`")),
            };
            get(router, &path).await
        }
    }

    /// The JSON answer of `router` to `GET path`; `404` is `null`.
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
    async fn event_publishers_answer_as_modelled() {
        run_read_model_features(
            &model(),
            EVENT_PUBLISHING,
            "event-publishers",
            &Fixtures::new(),
            &[],
            &HttpAdapter,
        )
        .await
        .assert_conforms();
    }
}

mod on_architecturekit {
    //! The scenarios of the model against the deciders and the read model on `ArchitectureKit`, with the given-when-then
    //! support of the kit. The read-model scenarios run on `::bc_event_publishing`, whose types the routes of
    //! `agent_api_http` turn into their answers.

    use super::*;
    use crate::publisher::{
        activate_event_publisher, create_event_publisher, deactivate_event_publisher, delete_event_publisher,
        event_types, update_event_publisher, ActivateEventPublisher, CreateEventPublisher, DeactivateEventPublisher,
        DeleteEventPublisher, PublisherDecider, PublisherEvent, PublisherId, Rules, UpdateEventPublisher,
    };
    use architecturekit::testing::{given, project, stored_events_at};
    use architecturekit::{Command, Events, ExecuteError};
    use eventsourcingdb::EventSize;
    use model_conformance::scenario_data::{scenario_data, validate, DataOf};
    use model_conformance::{check_scenario_data, Outcome, ScenarioAdapter};
    use std::collections::BTreeSet;

    /// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
    const CLOUDEVENTS_TYPE: &str = "cloudevents.type";

    /// The ID of the publisher of the scenarios whose commands name none.
    const PUBLISHER_ID: &str = "example-publisher-1";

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

    /// Runs the scenarios of the aggregate with `rules`, by the names of the model; the commands are read from the
    /// scenario data as the aggregate on `cqrs-es` reads them.
    struct Adapter {
        rules: Rules,
    }

    impl ScenarioAdapter for Adapter {
        async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
            let history = typed_events(history)?;
            let variant = pascal_variant(&when.name);
            let rules = self.rules.clone();
            match event_publisher_command(&variant, when.data)? {
                EventPublisherCommand::CreateEventPublisher {
                    id: publisher,
                    name,
                    description,
                    enabled,
                    filter,
                    config,
                } => {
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
                EventPublisherCommand::UpdateEventPublisher {
                    name,
                    description,
                    filter,
                    config,
                } => {
                    let command = UpdateEventPublisher {
                        id: id(PUBLISHER_ID)?,
                        name,
                        description,
                        filter,
                        config,
                    };
                    decide(&update_event_publisher(rules), history, command).await
                }
                EventPublisherCommand::ActivateEventPublisher => {
                    let command = ActivateEventPublisher { id: id(PUBLISHER_ID)? };
                    decide(&activate_event_publisher(rules), history, command).await
                }
                EventPublisherCommand::DeactivateEventPublisher => {
                    let command = DeactivateEventPublisher { id: id(PUBLISHER_ID)? };
                    decide(&deactivate_event_publisher(rules), history, command).await
                }
                EventPublisherCommand::DeleteEventPublisher => {
                    let command = DeleteEventPublisher { id: id(PUBLISHER_ID)? };
                    decide(&delete_event_publisher(rules), history, command).await
                }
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

    /// The event types of the `Events` enum are those of the events of the aggregate in the model, each the
    /// `cloudevents.type` annotation of its event.
    #[test]
    fn event_types_are_those_of_the_model() {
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
}
