//! Checks the aggregates and views of this crate against the model of the `holder` bounded context under
//! `model/holder`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), run through the views.
//!
//! The model describes `bc-holder`. Where this crate behaves differently, [`known_differences`] lists the scenario,
//! and the tests check the documented outcome instead.

use crate::credential::queries::{all_credentials::AllHolderCredentialsView, HolderCredentialView};
use crate::credential::{aggregate::Credential, command::CredentialCommand, event::CredentialEvent};
use crate::offer::queries::{all_offers::AllReceivedOffersView, ReceivedOfferView};
use crate::offer::{aggregate::Offer, command::OfferCommand, event::OfferEvent};
use crate::port::{Access, HolderError, HolderPort as _};
use crate::presentation::views::{all_presentations::AllPresentationsView, PresentationView};
use crate::presentation::{aggregate::Presentation, command::PresentationCommand, event::PresentationEvent};
use crate::services::HolderServices;
use crate::state::{cqrs_holder, CqrsHolder};
use crate::test_utils::cqrs_adapter::{credential_command, offer_command, presentation_command, CqrsAdapter};
use crate::test_utils::{
    holder_credential_fixtures, presentation_fixtures, read_model_fixtures, received_offer_fixtures,
};
use agent_secret_manager::service::Service as _;
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use agent_store::in_memory::InMemory;
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::scenario::tag;
use model_conformance::{
    assert_documented, assert_inventory, run_features, run_read_model_features, Inventory, KnownDifference, Message,
    Model, ReadModelAdapter, ScopedMessage,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use shared_kernel::view_repository::{BoxedViewRepository, ViewRepositoryFactory as _};
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use strum::VariantNames as _;

const HOLDER: &str = "holder";
const RECEIVED_OFFER: &str = "received-offer";

/// The aggregates of the `holder` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 3] = [RECEIVED_OFFER, "holder-credential", "presentation"];

/// The read models of the `holder` bounded context, by their name in the model. Each has a scenario test below.
const READ_MODELS: [&str; 3] = ["received-offers", "holder-credentials", "presentations"];

/// The file that documents every known difference, relative to the root of the repository.
const BEHAVIOUR_CHANGES: &str = "model/BEHAVIOUR-CHANGES.md";

/// The model describes `bc-holder`. These are the scenarios on which this crate behaves differently, each with the
/// entry of `model/BEHAVIOUR-CHANGES.md` that documents it and what this crate does instead. The tests below check
/// that it does, and [`known_differences_are_those_documented`] that the list and the document agree.
fn known_differences() -> Vec<KnownDifference> {
    let accepted_with_token = || {
        [
            (
                "credential-offer-accepted",
                json!({ "received_offer_id": "offer-1", "status": "Accepted" }),
            ),
            (
                "token-response-received",
                json!({
                    "received_offer_id": "offer-1",
                    "token_response": { "access_token": "token-1", "token_type": "bearer" },
                }),
            ),
        ]
    };
    vec![
        KnownDifference::events(RECEIVED_OFFER, "accept-rejected-offer", "B-20", accepted_with_token()),
        KnownDifference::events(
            RECEIVED_OFFER,
            "accept-offer-with-received-credentials",
            "B-20",
            accepted_with_token(),
        ),
        KnownDifference::events(
            RECEIVED_OFFER,
            "accept-offer-of-several-configurations",
            "B-21",
            accepted_with_token(),
        ),
        KnownDifference::events(
            RECEIVED_OFFER,
            "accept-offer-of-unlisted-configuration",
            "B-28",
            accepted_with_token(),
        ),
        KnownDifference::events(
            RECEIVED_OFFER,
            "receive-offer-again",
            "B-22",
            [(
                "credential-offer-received",
                json!({
                    "received_offer_id": "offer-1",
                    "credential_offer": {
                        "credential_issuer": "<credential issuer URL>",
                        "credential_configuration_ids": ["badge"],
                        "grants": {
                            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" }
                        },
                    },
                    "credential_configurations": {
                        "badge": {
                            "format": "jwt_vc_json",
                            "credential_definition": { "type": ["VerifiableCredential"] },
                        },
                    },
                }),
            )],
        ),
    ]
}

fn model() -> Model {
    Model::load().unwrap()
}

#[test]
fn known_differences_are_those_documented() {
    let path = Model::default_directory().join("BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_documented(&markdown, BEHAVIOUR_CHANGES, &model(), HOLDER, &known_differences());
}

/// Answers the queries of a read model through the [`HolderPort`] of [`CqrsHolder`], as the HTTP handlers do, on the
/// views of this crate, fed through the queries the application registers for them (`GenericQuery` for the view of
/// one aggregate, `ListAllQuery` for the view of all).
struct ViewsAdapter {
    read_model: &'static str,
}

/// The views of `A` after the events of `given`, each an event of `aggregate` whose ID is its data's `id_field`.
async fn views<A, V, AV>(
    aggregate: &str,
    id_field: &str,
    given: Vec<ScopedMessage>,
) -> Result<(Arc<BoxedViewRepository<V, A>>, Arc<BoxedViewRepository<AV, A>>), String>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    let names = model().names(HOLDER, aggregate).map_err(|error| error.0)?;
    let all_name = format!("all_{}s", A::TYPE);
    let one = Arc::new(InMemory.create_view_repository::<V, A>(A::TYPE));
    let all = Arc::new(InMemory.create_view_repository::<AV, A>(&all_name));
    let one_query = generic_query(Arc::clone(&one));
    let all_query = ListAllQuery::new(Arc::clone(&all), &all_name);
    let mut sequences: HashMap<String, usize> = HashMap::new();
    for ScopedMessage {
        aggregate: event_aggregate,
        event,
        ..
    } in given
    {
        if event_aggregate.as_deref() != Some(aggregate) {
            return Err(format!("event `{}` is not one of `{aggregate}`", event.name));
        }
        let aggregate_id = event.data[id_field]
            .as_str()
            .ok_or_else(|| format!("event `{}` has no `{id_field}`", event.name))?
            .to_string();
        let variant = names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = serde_json::from_value(tag(variant, event.data))
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = sequences.entry(aggregate_id.clone()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.clone(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        one_query.dispatch(&aggregate_id, std::slice::from_ref(&envelope)).await;
        all_query.dispatch(&aggregate_id, &[envelope]).await;
    }
    Ok((one, all))
}

fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The adapter on `cqrs-es`, with the views of `views` and in-memory views for the rest.
async fn holder() -> CqrsHolder {
    cqrs_holder(&InMemory, HolderServices::default().await, &Default::default()).await
}

impl ReadModelAdapter for ViewsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let failed = |error: HolderError| error.to_string();
        let access = Access::public();
        match (self.read_model, query.name.as_str()) {
            ("received-offers", name) => {
                let (one, all) = views::<Offer, ReceivedOfferView, AllReceivedOffersView>(
                    RECEIVED_OFFER,
                    "received_offer_id",
                    given,
                )
                .await?;
                let mut holder = holder().await;
                (holder.query.received_offer, holder.query.all_received_offers) = (one, all);
                match name {
                    "get-all-holder-credential-offers" => {
                        to_json(holder.received_offers(&access).await.map_err(failed)?)
                    }
                    "get-holder-offer-by-id" => to_json(
                        holder
                            .received_offer(&access, &parameter(&query, "offer_id")?)
                            .await
                            .map_err(failed)?,
                    ),
                    other => Err(format!("no query `{other}` of `received-offers`")),
                }
            }
            ("holder-credentials", name) => {
                let (one, all) = views::<Credential, HolderCredentialView, AllHolderCredentialsView>(
                    "holder-credential",
                    "holder_credential_id",
                    given,
                )
                .await?;
                let mut holder = holder().await;
                (holder.query.holder_credential, holder.query.all_holder_credentials) = (one, all);
                match name {
                    "get-all-holder-credentials" => to_json(holder.holder_credentials(&access).await.map_err(failed)?),
                    "get-holder-credential-by-id" => to_json(
                        holder
                            .holder_credential(&access, &parameter(&query, "credential_id")?)
                            .await
                            .map_err(failed)?,
                    ),
                    other => Err(format!("no query `{other}` of `holder-credentials`")),
                }
            }
            ("presentations", name) => {
                let (one, all) = views::<Presentation, PresentationView, AllPresentationsView>(
                    "presentation",
                    "presentation_id",
                    given,
                )
                .await?;
                let mut holder = holder().await;
                (holder.query.presentation, holder.query.all_presentations) = (one, all);
                match name {
                    "get-all-holder-presentations" => to_json(holder.presentations(&access).await.map_err(failed)?),
                    "get-holder-presentation-by-id" => to_json(
                        holder
                            .presentation(&access, &parameter(&query, "presentation_id")?)
                            .await
                            .map_err(failed)?,
                    ),
                    "get-signed-holder-presentation" => to_json(
                        holder
                            .signed_presentation(&access, &parameter(&query, "presentation_id")?)
                            .await
                            .map_err(failed)?,
                    ),
                    other => Err(format!("no query `{other}` of `presentations`")),
                }
            }
            (read_model, _) => Err(format!("no read model `{read_model}`")),
        }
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

    let mut read_models: Vec<&str> = model
        .read_models_of(HOLDER)
        .map(|read_model| read_model.name.as_str())
        .collect();
    read_models.sort_unstable();
    let mut tested = READ_MODELS.to_vec();
    tested.sort_unstable();
    assert_eq!(
        read_models, tested,
        "the read models of `holder` in the model are not those tested here"
    );

    for difference in known_differences() {
        assert!(
            AGGREGATES.contains(&difference.unit) || READ_MODELS.contains(&difference.unit),
            "the known difference `{}` is about `{}`, which is no `holder` aggregate or read model",
            difference.scenario,
            difference.unit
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
    let adapter = CqrsAdapter::<Offer>::new(&model, RECEIVED_OFFER, services, offer_command);

    run_features(
        &model,
        HOLDER,
        RECEIVED_OFFER,
        &fixtures,
        &known_differences(),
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
        &known_differences(),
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
    // With `test_utils`, `agent_holder` signs every presentation as valid from 0.
    let fixtures = presentation_fixtures(&services.holder, 0).await;
    let adapter = CqrsAdapter::<Presentation>::new(&model, "presentation", services, presentation_command);

    run_features(
        &model,
        HOLDER,
        "presentation",
        &fixtures,
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

async fn read_model_behaves_as_modelled(read_model: &'static str) {
    run_read_model_features(
        &model(),
        HOLDER,
        read_model,
        &read_model_fixtures(read_model),
        &known_differences(),
        &ViewsAdapter { read_model },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn received_offers_answer_as_modelled() {
    read_model_behaves_as_modelled("received-offers").await;
}

#[tokio::test]
async fn holder_credentials_answer_as_modelled() {
    read_model_behaves_as_modelled("holder-credentials").await;
}

#[tokio::test]
async fn presentations_answer_as_modelled() {
    read_model_behaves_as_modelled("presentations").await;
}
