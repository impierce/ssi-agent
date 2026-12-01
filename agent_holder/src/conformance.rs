//! Checks the aggregates of this crate against the model of the `holder` bounded context under `model/holder`:
//! their command and event names (layer 1) and the scenarios of their features (layer 2), run with the `cqrs-es`
//! test framework.

use crate::credential::{aggregate::Credential, command::CredentialCommand, event::CredentialEvent};
use crate::offer::{aggregate::Offer, command::OfferCommand, event::OfferEvent};
use crate::presentation::{aggregate::Presentation, command::PresentationCommand, event::PresentationEvent};
use crate::services::HolderServices;
use crate::test_utils::{holder_credential_fixtures, presentation_fixtures, received_offer_fixtures};
use agent_secret_manager::service::Service as _;
use cqrs_es::{test::TestFramework, Aggregate, DomainEvent as _};
use model_conformance::model::Names;
use model_conformance::scenario::{error_variant, tag, untag};
use model_conformance::{assert_inventory, run_features, Inventory, Message, Model, Outcome, ScenarioAdapter, Skip};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::any::type_name;
use std::fmt::Debug;
use strum::VariantNames as _;

const HOLDER: &str = "holder";

/// The aggregates of the `holder` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 3] = ["received-offer", "holder-credential", "presentation"];

/// Scenarios of the `holder` features the tests do not run: aggregate, scenario and the reason.
const SKIPPED: &[(&str, &str, &str)] = &[];

fn skipped(aggregate: &str) -> Vec<Skip<'static>> {
    SKIPPED
        .iter()
        .filter(|(skipped_aggregate, _, _)| *skipped_aggregate == aggregate)
        .map(|(_, scenario, reason)| (*scenario, *reason))
        .collect()
}

fn model() -> Model {
    Model::load().unwrap()
}

/// Runs scenarios against an aggregate with the `cqrs-es` test framework. Events are read from and written as their
/// externally tagged serialization, `{"Variant": data}`; commands, which deserialize untagged, are built by
/// `command`, by variant.
struct CqrsAdapter<A: Aggregate> {
    names: Names,
    services: A::Services,
    command: fn(&str, Value) -> Result<A::Command, String>,
}

impl<A: Aggregate> CqrsAdapter<A> {
    fn new(
        model: &Model,
        aggregate: &str,
        services: A::Services,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self {
        Self {
            names: model.names(HOLDER, aggregate).unwrap(),
            services,
            command,
        }
    }
}

impl<A> ScenarioAdapter for CqrsAdapter<A>
where
    A: Aggregate,
    A::Event: Serialize + DeserializeOwned,
    A::Error: Debug,
    A::Services: Clone,
{
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|event| {
                let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
                serde_json::from_value(tag(variant, event.data))
                    .map_err(|error| format!("event `{}` does not deserialize as `{variant}`: {error}", event.name))
            })
            .collect::<Result<Vec<A::Event>, String>>()?;
        let variant = self.names.command_variant(&when.name).map_err(|error| error.0)?;
        let command = (self.command)(variant, when.data)
            .map_err(|error| format!("command `{}` does not deserialize as `{variant}`: {error}", when.name))?;

        let result = TestFramework::<A>::with(self.services.clone())
            .given(given)
            .when_async(command)
            .await
            .inspect_result();

        match result {
            Ok(events) => events
                .into_iter()
                .map(|event| {
                    let event_type = event.event_type();
                    let (variant, data) = untag(serde_json::to_value(&event).map_err(|error| error.to_string())?)?;
                    if variant != event_type {
                        return Err(format!(
                            "event `{variant}` is persisted with the `event_type` `{event_type}`"
                        ));
                    }
                    let name = self.names.event_name(&variant).map_err(|error| error.0)?;
                    Ok(Message {
                        name: name.to_string(),
                        data,
                    })
                })
                .collect::<Result<_, _>>()
                .map(Outcome::Events),
            Err(error) => Ok(Outcome::Rejected {
                error: error_variant(&error),
            }),
        }
    }
}

fn from<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| error.to_string())
}

fn offer_command(variant: &str, data: Value) -> Result<OfferCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receive {
        received_offer_id: String,
        credential_offer: oid4vci::credential_offer::CredentialOffer,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ById {
        received_offer_id: String,
    }

    Ok(match variant {
        "ReceiveCredentialOffer" => {
            let Receive {
                received_offer_id,
                credential_offer,
            } = from(data)?;
            OfferCommand::ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            }
        }
        "AcceptCredentialOffer" => OfferCommand::AcceptCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "SendCredentialRequest" => OfferCommand::SendCredentialRequest {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "RejectCredentialOffer" => OfferCommand::RejectCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        other => return Err(format!("no command `{other}`")),
    })
}

fn credential_command(variant: &str, data: Value) -> Result<CredentialCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Add {
        holder_credential_id: String,
        received_offer_id: Option<String>,
        credential: crate::credential::signed::SignedCredential,
    }

    match variant {
        "AddCredential" => {
            let Add {
                holder_credential_id,
                received_offer_id,
                credential,
            } = from(data)?;
            Ok(CredentialCommand::AddCredential {
                holder_credential_id,
                received_offer_id,
                credential,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}

fn presentation_command(variant: &str, data: Value) -> Result<PresentationCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Create {
        presentation_id: String,
        signed_credentials: Vec<crate::credential::signed::SignedCredential>,
    }

    match variant {
        "CreatePresentation" => {
            let Create {
                presentation_id,
                signed_credentials,
            } = from(data)?;
            Ok(PresentationCommand::CreatePresentation {
                presentation_id,
                signed_credentials,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}

#[test]
fn every_holder_aggregate_and_feature_is_tested() {
    let model = model();

    let mut aggregates: Vec<&str> = model
        .aggregates_of(HOLDER)
        .map(|aggregate| aggregate.name.as_str())
        .collect();
    aggregates.sort_unstable();
    let mut tested = AGGREGATES.to_vec();
    tested.sort_unstable();
    assert_eq!(
        aggregates, tested,
        "the aggregates of `holder` in the model are not those tested here"
    );

    for (aggregate, scenario, _) in SKIPPED {
        assert!(
            AGGREGATES.contains(aggregate),
            "scenario `{scenario}` is skipped for `{aggregate}`, which is not a `holder` aggregate"
        );
    }

    for feature in model.features_in(HOLDER) {
        let aggregate = feature.scope.aggregate.as_deref().unwrap_or_default();
        assert!(
            AGGREGATES.contains(&aggregate),
            "feature `{}` ({}) is about `{aggregate}`, whose scenarios no test runs",
            feature.name,
            feature.source
        );
    }
}

#[test]
fn received_offer_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "received-offer",
            aggregate_type: Offer::TYPE,
            aggregate_rust_type: type_name::<Offer>(),
            command_enum: type_name::<OfferCommand>(),
            command_variants: OfferCommand::VARIANTS,
            event_enum: type_name::<OfferEvent>(),
            event_variants: OfferEvent::VARIANTS,
        },
    );
}

#[test]
fn holder_credential_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "holder-credential",
            aggregate_type: Credential::TYPE,
            aggregate_rust_type: type_name::<Credential>(),
            command_enum: type_name::<CredentialCommand>(),
            command_variants: CredentialCommand::VARIANTS,
            event_enum: type_name::<CredentialEvent>(),
            event_variants: CredentialEvent::VARIANTS,
        },
    );
}

#[test]
fn presentation_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "presentation",
            aggregate_type: Presentation::TYPE,
            aggregate_rust_type: type_name::<Presentation>(),
            command_enum: type_name::<PresentationCommand>(),
            command_variants: PresentationCommand::VARIANTS,
            event_enum: type_name::<PresentationEvent>(),
            event_variants: PresentationEvent::VARIANTS,
        },
    );
}

/// The fixtures, the fake issuer and the status list host are those of [`crate::test_utils`], which `bc-holder`
/// shares.
#[tokio::test]
#[serial_test::serial]
async fn received_offer_behaves_as_modelled() {
    let model = model();
    let services = HolderServices::default().await;
    let fixtures = received_offer_fixtures(
        &services.holder,
        &crate::offer::aggregate::test_utils::holder_credential_id(),
    )
    .await;
    let adapter = CqrsAdapter::<Offer>::new(&model, "received-offer", services, offer_command);

    run_features(
        &model,
        HOLDER,
        "received-offer",
        &fixtures,
        &skipped("received-offer"),
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
#[serial_test::serial]
async fn holder_credential_behaves_as_modelled() {
    let model = model();
    let services = HolderServices::default().await;
    let fixtures = holder_credential_fixtures(&services.holder).await;
    let adapter = CqrsAdapter::<Credential>::new(&model, "holder-credential", services, credential_command);

    run_features(
        &model,
        HOLDER,
        "holder-credential",
        &fixtures,
        &skipped("holder-credential"),
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
#[serial_test::serial]
async fn presentation_behaves_as_modelled() {
    let model = model();
    let services = HolderServices::default().await;
    let fixtures = presentation_fixtures(&services.holder).await;
    let adapter = CqrsAdapter::<Presentation>::new(&model, "presentation", services, presentation_command);

    run_features(
        &model,
        HOLDER,
        "presentation",
        &fixtures,
        &skipped("presentation"),
        &adapter,
    )
    .await
    .assert_conforms();
}
