//! Checks the aggregates of this crate against the model of the `holder` bounded context under `model/holder`:
//! their command and event names.

use crate::credential::{aggregate::Credential, command::CredentialCommand, event::CredentialEvent};
use crate::offer::{aggregate::Offer, command::OfferCommand, event::OfferEvent};
use crate::presentation::{aggregate::Presentation, command::PresentationCommand, event::PresentationEvent};
use cqrs_es::Aggregate;
use model_conformance::{assert_inventory, Inventory, Model};
use std::any::type_name;
use strum::VariantNames as _;

const HOLDER: &str = "holder";

/// The aggregates of the `holder` bounded context, by their name in the model. Each has a name inventory test below.
const AGGREGATES: [&str; 3] = ["received-offer", "holder-credential", "presentation"];

fn model() -> Model {
    Model::load().unwrap()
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
