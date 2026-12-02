//! The aggregate `public-offer` and the read model `public-offers`.

use super::{
    answer, assert_one_invariant_per_error, command_of, issuance_state, model, parameter, time_of_the_command, Views,
    ISSUANCE,
};
use agent_shared::conformance::CqrsAdapter;
use agent_shared::handlers::public_query_handler;
use cqrs_es::Aggregate as _;
use model_conformance::{
    assert_inventory, run_features, run_read_model_features, Fixtures, Inventory, Message, ReadModelAdapter,
    ScopedMessage,
};
use serde_json::Value;
use std::any::type_name;
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_issuance::public_offer::{
    AllPublicOffersView, PublicOffer, PublicOfferCommand, PublicOfferError, PublicOfferEvent, PublicOfferView,
};

pub(super) const PUBLIC_OFFER: &str = "public-offer";
pub(super) const PUBLIC_OFFERS: &str = "public-offers";

/// The error variants no command returns: the route returns them when it checks the template.
const UNRETURNED_ERRORS: [&str; 2] = ["TemplateNotFound", "TemplateNotEligible"];

/// The ID of the public offer of the offer `offer_id`, as the routes build it.
pub(super) fn public_offer_id(offer_id: &str) -> String {
    format!("public_offer:{offer_id}")
}

#[test]
fn public_offer_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: PUBLIC_OFFER,
            aggregate_type: PublicOffer::TYPE,
            aggregate_rust_type: type_name::<PublicOffer>(),
            command_enum: type_name::<PublicOfferCommand>(),
            command_variants: PublicOfferCommand::VARIANTS,
            event_enum: type_name::<PublicOfferEvent>(),
            event_variants: PublicOfferEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        PUBLIC_OFFER,
        type_name::<PublicOfferError>(),
        PublicOfferError::VARIANTS,
        &UNRETURNED_ERRORS,
    );
}

/// The command `variant` of a public offer, from the data of a scenario.
fn public_offer_command(variant: &str, data: Value) -> Result<PublicOfferCommand, String> {
    command_of!(variant, data, PublicOfferCommand {
        Create { offer_id: String, template_id: String },
        TakeOffline { offer_id: String },
        TakeOnline { offer_id: String },
        Delete { offer_id: String },
    })
}

#[tokio::test]
async fn public_offer_behaves_as_modelled() {
    use agent_secret_manager::service::Service as _;

    let model = model();
    let services = ::agent_issuance::services::IssuanceServices::default().await;
    let adapter = CqrsAdapter::<PublicOffer>::new(&model, ISSUANCE, PUBLIC_OFFER, services, public_offer_command);
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command());

    run_features(
        &model,
        ISSUANCE,
        PUBLIC_OFFER,
        &fixtures,
        &super::known_differences::of(PUBLIC_OFFER),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// Feeds the events of public offers into the views of `state`, each under the ID of the public offer its `offer_id`
/// names, and leaves the others to `rest`.
pub(super) async fn feed_public_offers(
    state: &mut ::agent_issuance::state::IssuanceState,
    given: Vec<ScopedMessage>,
) -> Result<Vec<ScopedMessage>, String> {
    let mut views = Views::<PublicOffer, PublicOfferView, AllPublicOffersView>::new(PUBLIC_OFFER, "all_public_offers")?;
    let mut rest = Vec::new();
    for scoped in given {
        if scoped.aggregate.as_deref() == Some(PUBLIC_OFFER) {
            let id = public_offer_id(&parameter(&scoped.event, "offer_id")?);
            views.feed(&id, scoped.event).await?;
        } else {
            rest.push(scoped);
        }
    }
    state.query.public_offer = views.one;
    state.query.all_public_offers = views.all;
    Ok(rest)
}

/// Answers the queries of the public offers: `get-public-offer` as the routes and the token endpoint read the view,
/// `list-public-offers` through the route of `agent_api_http`.
struct PublicOffersAdapter;

impl ReadModelAdapter for PublicOffersAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut state = issuance_state().await;
        let rest = feed_public_offers(&mut state, given).await?;
        let rest = super::offer::feed_offers(&mut state, rest).await?;
        if let Some(other) = rest.first() {
            return Err(format!(
                "event `{}` of `{:?}` is not fed",
                other.event.name, other.aggregate
            ));
        }
        match query.name.as_str() {
            "get-public-offer" => answer(
                public_query_handler(
                    &public_offer_id(&parameter(&query, "offer_id")?),
                    &state.query.public_offer,
                )
                .await,
            ),
            "list-public-offers" => super::get(Arc::new(state), "/v0/get-all-public-offers").await,
            other => Err(format!("no query `{other}`")),
        }
    }
}

#[tokio::test]
async fn public_offers_answer_as_modelled() {
    run_read_model_features(
        &model(),
        ISSUANCE,
        PUBLIC_OFFERS,
        &Fixtures::new(),
        &super::known_differences::of(PUBLIC_OFFERS),
        &PublicOffersAdapter,
    )
    .await
    .assert_conforms();
}
