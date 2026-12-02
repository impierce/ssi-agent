//! The aggregate `nonce` and the read model `nonces`.

use super::{answer, assert_one_invariant_per_error, command_of, issuance_state, model, parameter, Views, ISSUANCE};
use agent_shared::conformance::CqrsAdapter;
use agent_shared::handlers::public_query_handler;
use cqrs_es::Aggregate as _;
use model_conformance::{
    assert_inventory, run_features, run_read_model_features, Fixtures, Inventory, Message, ReadModelAdapter,
    ScopedMessage,
};
use serde_json::Value;
use std::any::type_name;
use strum::VariantNames as _;

use ::agent_issuance::nonce::{
    aggregate::Nonce, command::NonceCommand, error::NonceError, event::NonceEvent, views::NonceView,
};

pub(super) const NONCE: &str = "nonce";
pub(super) const NONCES: &str = "nonces";

#[test]
fn nonce_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: NONCE,
            aggregate_type: Nonce::TYPE,
            aggregate_rust_type: type_name::<Nonce>(),
            command_enum: type_name::<NonceCommand>(),
            command_variants: NonceCommand::VARIANTS,
            event_enum: type_name::<NonceEvent>(),
            event_variants: NonceEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(NONCE, type_name::<NonceError>(), NonceError::VARIANTS, &[]);
}

/// The command `variant` of a nonce, from the data of a scenario.
fn nonce_command(variant: &str, data: Value) -> Result<NonceCommand, String> {
    command_of!(variant, data, NonceCommand {
        GenerateNonce { c_nonce: String },
        RedeemNonce { c_nonce: String },
    })
}

#[tokio::test]
async fn nonce_behaves_as_modelled() {
    use agent_secret_manager::service::Service as _;

    let model = model();
    let services = ::agent_issuance::services::IssuanceServices::default().await;
    let adapter = CqrsAdapter::<Nonce>::new(&model, ISSUANCE, NONCE, services, nonce_command);

    run_features(
        &model,
        ISSUANCE,
        NONCE,
        &Fixtures::new(),
        &super::known_differences::of(NONCE),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// Answers the query of the nonces as `NonceValidationService` reads the view; the events of a nonce are fed under
/// the ID their `c_nonce` names.
struct NoncesAdapter;

impl ReadModelAdapter for NoncesAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut views = Views::<Nonce, NonceView, NonceView>::new(NONCE, "all_nonces")?;
        for ScopedMessage { aggregate, event, .. } in given {
            if aggregate.as_deref() != Some(NONCE) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of a nonce",
                    event.name
                ));
            }
            let id = parameter(&event, "c_nonce")?;
            views.feed(&id, event).await?;
        }
        let mut state = issuance_state().await;
        state.query.nonce = views.one;
        match query.name.as_str() {
            "get-nonce" => answer(public_query_handler(&parameter(&query, "c_nonce")?, &state.query.nonce).await),
            other => Err(format!("no query `{other}`")),
        }
    }
}

#[tokio::test]
async fn nonces_answer_as_modelled() {
    run_read_model_features(&model(), ISSUANCE, NONCES, &Fixtures::new(), &[], &NoncesAdapter)
        .await
        .assert_conforms();
}
