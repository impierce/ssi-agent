//! Runs the scenarios of the model of the `holder` bounded context under `model/holder` against the deciders of this
//! crate, with the given-when-then support of `ArchitectureKit`. The fixtures, the fake issuer and the status list
//! host are those of `agent_holder`'s `test_utils`, which its own conformance tests use as well.

use crate::event_types;
use crate::holder_credential::{add_credential, HolderCredentialEvent};
use crate::presentation::{create_presentation, PresentationEvent};
use crate::received_offer::{
    accept_credential_offer, receive_credential_offer, reject_credential_offer, send_credential_request,
    ReceivedOfferEvent,
};
use agent_holder::services::HolderServices;
use agent_holder::test_utils::{holder_credential_fixtures, presentation_fixtures, received_offer_fixtures};
use agent_secret_manager::service::Service as _;
use architecturekit::testing::given;
use architecturekit::{Command, Decider, Events, ExecuteError, State};
use model_conformance::scenario::error_variant;
use model_conformance::{run_features, Fixtures, Message, Model, Outcome, ScenarioAdapter};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::Arc;

const HOLDER: &str = "holder";
const RECEIVED_OFFER: &str = "received-offer";
const HOLDER_CREDENTIAL: &str = "holder-credential";
const PRESENTATION: &str = "presentation";
const AGGREGATES: [&str; 3] = [RECEIVED_OFFER, HOLDER_CREDENTIAL, PRESENTATION];

fn model() -> Model {
    Model::load().unwrap()
}

/// The typed events of `aggregate` for the `given` events of a scenario, named as the model names them.
fn typed_events<E: Events>(aggregate: &str, messages: Vec<Message>) -> Result<Vec<E>, String> {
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
const GENERATED_HOLDER_CREDENTIAL_ID: &str = "holder-credential-1";

/// Presentations are valid from this time on in the scenarios.
fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_767_225_600, 0).unwrap()
}

/// Runs the scenarios of one aggregate, by the names of the model.
struct Adapter {
    aggregate: &'static str,
    services: Arc<HolderServices>,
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
                        decide(&receive_credential_offer(Arc::clone(services)), history, data).await
                    }
                    "accept-credential-offer" => {
                        decide(&accept_credential_offer(Arc::clone(services)), history, data).await
                    }
                    "send-credential-request" => {
                        let generate_id = || GENERATED_HOLDER_CREDENTIAL_ID.to_string();
                        decide(
                            &send_credential_request(Arc::clone(services), generate_id),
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
                decide(&add_credential(Arc::clone(services)), history, data).await
            }
            (PRESENTATION, "create-presentation") => {
                let history = typed_events::<PresentationEvent>(aggregate, history)?;
                decide(&create_presentation(Arc::clone(services), now), history, data).await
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

#[test]
fn every_holder_aggregate_is_tested() {
    let model = model();
    let aggregates: BTreeSet<&str> = model
        .aggregates_of(HOLDER)
        .map(|aggregate| aggregate.name.as_str())
        .collect();
    assert_eq!(aggregates, BTreeSet::from(AGGREGATES));
}

/// The event types of each `Events` enum are those of the events of its aggregate in the model, no more and no
/// fewer.
#[test]
fn event_types_are_those_of_the_model() {
    let model = model();
    let check = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(HOLDER, aggregate)
            .map(|event| event_types::of(aggregate, &event.name))
            .collect();
        let coded: BTreeSet<String> = event_types.iter().map(ToString::to_string).collect();
        assert_eq!(coded, modelled, "the event types of `{aggregate}`");
    };
    check(RECEIVED_OFFER, ReceivedOfferEvent::EVENT_TYPES);
    check(HOLDER_CREDENTIAL, HolderCredentialEvent::EVENT_TYPES);
    check(PRESENTATION, PresentationEvent::EVENT_TYPES);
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
    let fixtures = presentation_fixtures(&services.holder).await;
    run(PRESENTATION, services, &fixtures).await;
}
