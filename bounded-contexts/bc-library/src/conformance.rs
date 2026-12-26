//! Runs the scenarios of the model of the `library` bounded context under `model/library` against the deciders of
//! this crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against the
//! projections and queries of this crate, answered in the shape of the HTTP API.
//!
//! The model describes this crate, so no scenario is listed as a known difference here.

use crate::catalog::{
    add_template_ids, change_catalog_appearance, create_catalog, delete_catalog, make_catalog_private,
    make_catalog_public, remove_template_ids, AddTemplateIds, CatalogEvent,
};
use crate::event_types;
use crate::projections::{Catalogs, Templates};
use crate::queries;
use crate::responses::{CatalogDto, PublicTemplateDto, TemplateDto};
use crate::subjects::{CATALOGS, TEMPLATES};
use crate::template::{
    create_new_template, delete_template, replace_content, update_credential_expiration, update_description,
    update_display, update_holder_authorization, update_origin, update_schema, update_schema_properties_attributes,
    update_signing_algorithm, update_status, update_tags, update_template, update_title, update_type,
    update_visibility, TemplateEvent,
};
use crate::Id;
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, Projection, Revision, State, Subject, SubjectScheme};
use chrono::{DateTime, Days, Utc};
use eventsourcingdb::EventSize;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;

pub(crate) const LIBRARY: &str = "library";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
pub(crate) const CATALOG: &str = "catalog";
pub(crate) const TEMPLATE: &str = "template";
const AGGREGATES: [&str; 2] = [CATALOG, TEMPLATE];
const READ_MODELS: [&str; 2] = ["catalogs", "templates"];

/// The commands this crate decides, by aggregate, as the model names them.
const CATALOG_COMMANDS: [&str; 7] = [
    "create-catalog",
    "change-catalog-appearance",
    "make-catalog-public",
    "make-catalog-private",
    "add-template-ids",
    "remove-template-ids",
    "delete-catalog",
];
const TEMPLATE_COMMANDS: [&str; 17] = [
    "create-new-template",
    "update-title",
    "update-display",
    "update-tags",
    "update-status",
    "update-visibility",
    "update-description",
    "update-type",
    "update-schema",
    "update-schema-properties-attributes",
    "update-credential-expiration",
    "update-holder-authorization",
    "update-signing-algorithm",
    "update-template",
    "replace-content",
    "update-origin",
    "delete-template",
];

/// The templates that exist for the scenarios of catalogs, as the feature of a catalog names them. `deleted-template`
/// is deleted, so it is not among them.
pub(crate) const TEMPLATES_OF_CATALOG_SCENARIOS: [&str; 3] = ["template-1", "template-2", "template-3"];

pub(crate) fn model() -> Model {
    Model::load().unwrap()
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
    let (_, name) = event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no library type"))?;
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
async fn decide_command<C, S, E>(
    decider: &Decider<C, S, E>,
    history: Vec<S::Event>,
    command: C,
) -> Result<Outcome, String>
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

/// Decides on the command in `data` given `history`.
async fn decide<C, S, E>(decider: &Decider<C, S, E>, history: Vec<S::Event>, data: Value) -> Result<Outcome, String>
where
    C: Command + DeserializeOwned,
    S: State,
    E: Debug,
{
    let command: C =
        serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))?;
    decide_command(decider, history, command).await
}

/// Runs the scenarios of one aggregate, by the names of the model.
pub(crate) struct Adapter {
    pub(crate) aggregate: &'static str,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data } = when;
        match self.aggregate {
            CATALOG => {
                let history = typed_events::<CatalogEvent>(CATALOG, history)?;
                match name.as_str() {
                    "create-catalog" => decide(&create_catalog(size()), history, data).await,
                    "change-catalog-appearance" => decide(&change_catalog_appearance(size()), history, data).await,
                    "make-catalog-public" => decide(&make_catalog_public(), history, data).await,
                    "make-catalog-private" => decide(&make_catalog_private(), history, data).await,
                    "add-template-ids" => {
                        let mut command: AddTemplateIds = serde_json::from_value(data)
                            .map_err(|error| format!("the command does not deserialize: {error}"))?;
                        command.existing_templates = TEMPLATES_OF_CATALOG_SCENARIOS
                            .iter()
                            .map(|id| (Id::new(*id).unwrap(), Revision::from(0)))
                            .collect();
                        decide_command(&add_template_ids(size()), history, command).await
                    }
                    "remove-template-ids" => decide(&remove_template_ids(size()), history, data).await,
                    "delete-catalog" => decide(&delete_catalog(), history, data).await,
                    other => Err(format!("no command `{other}` of `catalog`")),
                }
            }
            TEMPLATE => {
                let history = typed_events::<TemplateEvent>(TEMPLATE, history)?;
                match name.as_str() {
                    "create-new-template" => decide(&create_new_template(size()), history, data).await,
                    "update-title" => decide(&update_title(size()), history, data).await,
                    "update-display" => decide(&update_display(size()), history, data).await,
                    "update-tags" => decide(&update_tags(size()), history, data).await,
                    "update-status" => decide(&update_status(size()), history, data).await,
                    "update-visibility" => decide(&update_visibility(size()), history, data).await,
                    "update-description" => decide(&update_description(size()), history, data).await,
                    "update-type" => decide(&update_type(size()), history, data).await,
                    "update-schema" => decide(&update_schema(size()), history, data).await,
                    "update-schema-properties-attributes" => {
                        decide(&update_schema_properties_attributes(size()), history, data).await
                    }
                    "update-credential-expiration" => {
                        decide(&update_credential_expiration(size()), history, data).await
                    }
                    "update-holder-authorization" => decide(&update_holder_authorization(size()), history, data).await,
                    "update-template" => decide(&update_template(size()), history, data).await,
                    "replace-content" => decide(&replace_content(size()), history, data).await,
                    "update-signing-algorithm" => decide(&update_signing_algorithm(size()), history, data).await,
                    "update-origin" => decide(&update_origin(size()), history, data).await,
                    "delete-template" => decide(&delete_template(), history, data).await,
                    other => Err(format!("no command `{other}` of `template`")),
                }
            }
            other => Err(format!("no aggregate `{other}`")),
        }
    }
}

/// The time at which the n-th event of the `given` of a read-model scenario, counting from 1, was stored, as the
/// features of the read models say: midnight UTC of 1 January 2024 plus n - 1 days.
pub(crate) fn time_of_event(n: usize) -> DateTime<Utc> {
    let first = DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z").unwrap().to_utc();
    first + Days::new(u64::try_from(n - 1).unwrap())
}

/// Projects `given`, events of `aggregate` whose ID is their data's `id_field`, onto `projection`, one event after
/// the other, each on the subject of `scheme` for its ID, at the time the features of the read models give it. Events
/// of other aggregates count for the time.
async fn project_all<P, E>(
    projection: &P,
    aggregate: &str,
    id_field: &str,
    scheme: &SubjectScheme,
    given: Vec<ScopedMessage>,
) -> Result<(), String>
where
    P: Projection<Event = E>,
    P::Error: Debug,
    E: Events,
{
    for (index, scoped) in given.into_iter().enumerate() {
        if scoped.aggregate.as_deref() != Some(aggregate) {
            continue;
        }
        let id = scoped.event.data[id_field]
            .as_str()
            .ok_or_else(|| format!("event `{}` has no `{id_field}`", scoped.event.name))?;
        let subject: Subject = scheme.build(&[id]);
        let events = typed_events::<E>(aggregate, vec![scoped.event])?;
        let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
        project(
            projection,
            stored_events_at(&subject, event_id, time_of_event(index + 1), events),
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    }
    Ok(())
}

fn parameter<'a>(query: &'a Message, name: &str) -> Result<&'a str, String> {
    query.data[name]
        .as_str()
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

pub(crate) fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The read models of this crate after `given`, and the answer to `query` in the shape of the HTTP API.
struct ProjectionsAdapter;

impl ReadModelAdapter for ProjectionsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        match query.name.as_str() {
            name @ ("get-template-by-id" | "get-all-templates" | "get-public-templates") => {
                let templates = Templates::default();
                project_all(&templates, TEMPLATE, "template_id", &TEMPLATES, given).await?;
                match name {
                    "get-template-by-id" => {
                        let Ok(template) = queries::template(&templates.view, parameter(&query, "id")?).await;
                        to_json(template.map(TemplateDto::from))
                    }
                    "get-all-templates" => {
                        let Ok(all) = queries::templates(&templates.view).await;
                        to_json(all.into_iter().map(TemplateDto::from).collect::<Vec<_>>())
                    }
                    _ => {
                        let Ok(public) = queries::public_templates(&templates.view).await;
                        to_json(public.into_iter().map(PublicTemplateDto::from).collect::<Vec<_>>())
                    }
                }
            }
            name @ ("get-catalog-by-id" | "get-all-catalogs") => {
                let catalogs = Catalogs::default();
                project_all(&catalogs, CATALOG, "id", &CATALOGS, given).await?;
                if name == "get-catalog-by-id" {
                    let Ok(catalog) = queries::catalog(&catalogs.view, parameter(&query, "catalog_id")?).await;
                    to_json(catalog.map(CatalogDto::from))
                } else {
                    let Ok(all) = queries::catalogs(&catalogs.view).await;
                    to_json(all.into_iter().map(CatalogDto::from).collect::<Vec<_>>())
                }
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_library_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: LIBRARY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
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
            .events_of(LIBRARY, aggregate)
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
    check_events(CATALOG, CatalogEvent::EVENT_TYPES);
    check_events(TEMPLATE, TemplateEvent::EVENT_TYPES);

    let check_commands = |aggregate: &str, commands: &[&str]| {
        let modelled: BTreeSet<&str> = model
            .commands_of(LIBRARY, aggregate)
            .map(|command| command.name.as_str())
            .collect();
        let coded: BTreeSet<&str> = commands.iter().copied().collect();
        assert_eq!(coded, modelled, "the commands of `{aggregate}`");
    };
    check_commands(CATALOG, &CATALOG_COMMANDS);
    check_commands(TEMPLATE, &TEMPLATE_COMMANDS);
}

/// The schemas the store registers are the data schemas of the events of the model.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = AGGREGATES
        .iter()
        .flat_map(|aggregate| {
            model.events_of(LIBRARY, aggregate).map(|event| {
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
    let mut mismatches = check_scenario_data(&model, LIBRARY);
    for datum in scenario_data(&model, LIBRARY) {
        // An event of another bounded context has no schema registered by this crate.
        let DataOf::Event {
            bounded_context: LIBRARY,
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
async fn catalog_behaves_as_modelled() {
    run_features(
        &model(),
        LIBRARY,
        CATALOG,
        &Fixtures::new(),
        &[],
        &Adapter { aggregate: CATALOG },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn template_behaves_as_modelled() {
    run_features(
        &model(),
        LIBRARY,
        TEMPLATE,
        &Fixtures::new(),
        &[],
        &Adapter { aggregate: TEMPLATE },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn catalogs_answer_as_modelled() {
    run_read_model_features(
        &model(),
        LIBRARY,
        "catalogs",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn templates_answer_as_modelled() {
    run_read_model_features(
        &model(),
        LIBRARY,
        "templates",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

/// Every bug fix of `model/library/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that show it,
/// and each is a scenario of the model of the library context, which this crate passes: the record of what changed
/// stays checked after the implementation it changed from was removed.
#[test]
fn bug_fixes_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("library/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let bug_fixes: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert_eq!(
        bug_fixes,
        BTreeSet::from(["L-B-1", "L-B-2", "L-B-3", "L-B-4", "L-B-16"])
    );
    for entry in &bug_fixes {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(LIBRARY, scenario),
                "{entry} names `{scenario}`, which no feature of `{LIBRARY}` has"
            );
        }
    }
}
