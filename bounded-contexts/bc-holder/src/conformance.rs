//! Runs the scenarios of the model of the `holder` bounded context under `model/holder` against the deciders of this
//! crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against the projections
//! and queries of this crate. The fixtures, the fake issuer and the status list host are those of [`crate::test_utils`].
//!
//! The model describes this crate, so no scenario is listed as a known difference here. The bug fixes of
//! `model/BEHAVIOUR-CHANGES.md` stay tied to scenarios of the model ([`bug_fixes_name_scenarios_of_the_model`]).

use crate::event_types;
use crate::holder_credential::{add_credential, HolderCredentialEvent};
use crate::presentation::{create_presentation, PresentationEvent};
use crate::projections::{HolderCredentials, Presentations, ReceivedOffers};
use crate::queries;
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    ReceivedOfferEvent,
};
use crate::services::HolderServices;
use crate::size::EventSize;
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use crate::test_utils::{
    holder_credential_fixtures, presentation_fixtures, read_model_fixtures, received_offer_fixtures,
};
use agent_secret_manager::service::Service as _;
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, Projection, State, Subject, SubjectScheme};
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    assert_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::Arc;

pub(crate) const HOLDER: &str = "holder";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
pub(crate) const RECEIVED_OFFER: &str = "received-offer";
pub(crate) const HOLDER_CREDENTIAL: &str = "holder-credential";
pub(crate) const PRESENTATION: &str = "presentation";
const AGGREGATES: [&str; 3] = [RECEIVED_OFFER, HOLDER_CREDENTIAL, PRESENTATION];
const READ_MODELS: [&str; 3] = ["received-offers", "holder-credentials", "presentations"];

pub(crate) fn model() -> Model {
    Model::load().unwrap()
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
fn message<E: Events>(event: &E) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) = event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no holder type"))?;
    let data = event.to_data().map_err(|error| error.to_string())?;
    let schemas = E::schemas();
    let schema = schemas
        .iter()
        .find(|schema| schema.event_type() == event_type)
        .ok_or_else(|| format!("no schema for `{event_type}`"))?;
    let validator = jsonschema::validator_for(schema.schema()).map_err(|error| error.to_string())?;
    if let Err(error) = validator.validate(&data) {
        return Err(format!("the data of `{event_type}` does not match its schema: {error}"));
    }
    Ok(Message {
        name: name.to_string(),
        data,
    })
}

/// Decides on the command in `data` given `history`, as executing it would, and returns what the code did.
async fn decide<C, S, E>(decider: &Decider<C, S, E>, history: Vec<S::Event>, data: Value) -> Result<Outcome, String>
where
    C: Command + DeserializeOwned,
    S: State,
    E: Debug,
{
    let command: C =
        serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))?;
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

/// The holder credential ID that `send-credential-request` generates in the scenarios.
pub(crate) const GENERATED_HOLDER_CREDENTIAL_ID: &str = "holder-credential-1";

/// The time of every decision in the scenarios, one instant per test run, in whole seconds: presentations are valid
/// from it, credentials are verified at it. The fixtures issue credentials relative to the time they are made.
fn now() -> chrono::DateTime<chrono::Utc> {
    static NOW: std::sync::LazyLock<chrono::DateTime<chrono::Utc>> = std::sync::LazyLock::new(|| {
        chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0).unwrap_or_default()
    });
    *NOW
}

/// The size limit of the events of a store with the source of the database tests.
fn size() -> EventSize {
    EventSize::new("https://unicore.test")
}

/// Runs the scenarios of one aggregate, by the names of the model.
pub(crate) struct Adapter {
    pub(crate) aggregate: &'static str,
    pub(crate) services: Arc<HolderServices>,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let services = &self.services;
        let aggregate = self.aggregate;
        let Message { name, data } = when;
        match (aggregate, name.as_str()) {
            (RECEIVED_OFFER, command) => {
                let history = typed_events::<ReceivedOfferEvent>(aggregate, history)?;
                match command {
                    "receive-credential-offer" => {
                        decide(&receive_credential_offer(Arc::clone(services), size()), history, data).await
                    }
                    "accept-credential-offer" => {
                        decide(&accept_credential_offer(Arc::clone(services), size()), history, data).await
                    }
                    "send-credential-request" => {
                        let generate_id = || crate::Id::new(GENERATED_HOLDER_CREDENTIAL_ID).unwrap();
                        decide(
                            &send_credential_request(Arc::clone(services), generate_id, now, size()),
                            history,
                            data,
                        )
                        .await
                    }
                    "reject-credential-offer" => decide(&reject_credential_offer(), history, data).await,
                    other => Err(format!("no command `{other}`")),
                }
            }
            (HOLDER_CREDENTIAL, "add-credential") => {
                let history = typed_events::<HolderCredentialEvent>(aggregate, history)?;
                decide(&add_credential(Arc::clone(services), now, size()), history, data).await
            }
            (PRESENTATION, "create-presentation") => {
                let history = typed_events::<PresentationEvent>(aggregate, history)?;
                decide(
                    &create_presentation(
                        Arc::clone(services),
                        agent_shared::config::get_preferred_did_method(),
                        agent_shared::config::get_preferred_signing_algorithm(),
                        now,
                        size(),
                    ),
                    history,
                    data,
                )
                .await
            }
            (aggregate, command) => Err(format!("no command `{command}` of `{aggregate}`")),
        }
    }
}

async fn run(aggregate: &'static str, services: Arc<HolderServices>, fixtures: &Fixtures) {
    let model = model();
    run_features(
        &model,
        HOLDER,
        aggregate,
        fixtures,
        &[],
        &Adapter { aggregate, services },
    )
    .await
    .assert_conforms();
}

/// The read models of this crate after `given`, each event projected on the subject its data names, and the
/// answer to `query`, as the HTTP API would answer with it.
struct ProjectionsAdapter {
    read_model: &'static str,
}

/// Projects `given`, events of `aggregate` whose ID is their data's `id_field`, onto `projection`, one event after
/// the other, each on the subject of `scheme` for its ID.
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
    for (event_id, scoped) in (0_u32..).zip(given) {
        if scoped.aggregate.as_deref() != Some(aggregate) {
            return Err(format!("event `{}` is not one of `{aggregate}`", scoped.event.name));
        }
        let id = scoped.event.data[id_field]
            .as_str()
            .ok_or_else(|| format!("event `{}` has no `{id_field}`", scoped.event.name))?;
        let subject: Subject = scheme.build(&[id]);
        let events = typed_events::<E>(aggregate, vec![scoped.event])?;
        project(
            projection,
            stored_events_at(&subject, event_id, chrono::Utc::now(), events),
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

fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

impl ReadModelAdapter for ProjectionsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use crate::views::{Credential as CredentialView, Offer as OfferView, Presentation as PresentationView};

        match (self.read_model, query.name.as_str()) {
            ("received-offers", name) => {
                let offers = ReceivedOffers::default();
                project_all(&offers, RECEIVED_OFFER, "received_offer_id", &RECEIVED_OFFERS, given).await?;
                match name {
                    "get-all-holder-credential-offers" => {
                        let Ok(items) = queries::received_offers(&offers.view).await;
                        to_json(items.into_iter().map(OfferView::from).collect::<Vec<_>>())
                    }
                    "get-holder-offer-by-id" => {
                        let Ok(item) = queries::received_offer(&offers.view, parameter(&query, "offer_id")?).await;
                        to_json(item.map(OfferView::from))
                    }
                    other => Err(format!("no query `{other}` of `received-offers`")),
                }
            }
            ("holder-credentials", name) => {
                let credentials = HolderCredentials::default();
                project_all(
                    &credentials,
                    HOLDER_CREDENTIAL,
                    "holder_credential_id",
                    &HOLDER_CREDENTIALS,
                    given,
                )
                .await?;
                match name {
                    "get-all-holder-credentials" => {
                        let Ok(items) = queries::holder_credentials(&credentials.view).await;
                        to_json(items.into_iter().map(CredentialView::from).collect::<Vec<_>>())
                    }
                    "get-holder-credential-by-id" => {
                        let Ok(item) =
                            queries::holder_credential(&credentials.view, parameter(&query, "credential_id")?).await;
                        to_json(item.map(CredentialView::from))
                    }
                    other => Err(format!("no query `{other}` of `holder-credentials`")),
                }
            }
            ("presentations", name) => {
                let presentations = Presentations::default();
                project_all(&presentations, PRESENTATION, "presentation_id", &PRESENTATIONS, given).await?;
                match name {
                    "get-all-holder-presentations" => {
                        let Ok(items) = queries::presentations(&presentations.view).await;
                        to_json(items.into_iter().map(PresentationView::from).collect::<Vec<_>>())
                    }
                    "get-holder-presentation-by-id" => {
                        let Ok(item) =
                            queries::presentation(&presentations.view, parameter(&query, "presentation_id")?).await;
                        to_json(item.map(PresentationView::from))
                    }
                    "get-signed-holder-presentation" => {
                        let Ok(signed) =
                            queries::signed_presentation(&presentations.view, parameter(&query, "presentation_id")?)
                                .await;
                        to_json(signed)
                    }
                    other => Err(format!("no query `{other}` of `presentations`")),
                }
            }
            (read_model, _) => Err(format!("no read model `{read_model}`")),
        }
    }
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_holder_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: HOLDER,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The event types of each `Events` enum are those of the events of its aggregate in the model, no more and no
/// fewer: each event's `cloudevents.type` annotation, which is the type the name of the event and its aggregate
/// give.
#[test]
fn event_types_are_those_of_the_model() {
    let model = model();
    let check = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(HOLDER, aggregate)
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
    check(RECEIVED_OFFER, ReceivedOfferEvent::EVENT_TYPES);
    check(HOLDER_CREDENTIAL, HolderCredentialEvent::EVENT_TYPES);
    check(PRESENTATION, PresentationEvent::EVENT_TYPES);
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it, and the
/// data of every event also the schema this crate registers for its type. A scenario cannot state what the code
/// would refuse to store.
#[test]
fn scenario_data_match_the_schemas() {
    let model = model();
    let registered: std::collections::HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    let mut mismatches = check_scenario_data(&model, HOLDER);
    for datum in scenario_data(&model, HOLDER) {
        // An event of another bounded context has no schema registered by this crate.
        let DataOf::Event {
            bounded_context: HOLDER,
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
#[serial_test::serial]
async fn received_offer_behaves_as_modelled() {
    let services = HolderServices::default().await;
    let fixtures = received_offer_fixtures(&services.holder, GENERATED_HOLDER_CREDENTIAL_ID).await;
    run(RECEIVED_OFFER, services, &fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn holder_credential_behaves_as_modelled() {
    let services = HolderServices::default().await;
    let fixtures = holder_credential_fixtures(&services.holder).await;
    run(HOLDER_CREDENTIAL, services, &fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn presentation_behaves_as_modelled() {
    let services = HolderServices::default().await;
    let fixtures = presentation_fixtures(&services.holder, now().timestamp()).await;
    run(PRESENTATION, services, &fixtures).await;
}

async fn read_model_answers_as_modelled(read_model: &'static str) {
    run_read_model_features(
        &model(),
        HOLDER,
        read_model,
        &read_model_fixtures(read_model),
        &[],
        &ProjectionsAdapter { read_model },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn received_offers_answer_as_modelled() {
    read_model_answers_as_modelled("received-offers").await;
}

#[tokio::test]
async fn holder_credentials_answer_as_modelled() {
    read_model_answers_as_modelled("holder-credentials").await;
}

#[tokio::test]
async fn presentations_answer_as_modelled() {
    read_model_answers_as_modelled("presentations").await;
}

/// Every bug fix of `model/BEHAVIOUR-CHANGES.md` names the scenarios that show it, and each is a scenario of the
/// model of the holder context, which this crate passes: the record of what changed stays checked after the
/// implementation it changed from was removed.
#[test]
fn bug_fixes_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let bug_fixes: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert_eq!(bug_fixes, BTreeSet::from(["B-20", "B-21", "B-22", "B-28"]));
    for entry in &bug_fixes {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(HOLDER, scenario),
                "{entry} names `{scenario}`, which no feature of `{HOLDER}` has"
            );
        }
    }
}
