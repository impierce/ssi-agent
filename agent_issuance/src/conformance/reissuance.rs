//! The aggregate `reissuance` and the read model `reissuances`.

use super::{
    assert_one_invariant_per_error, command_of, issuance_state, model, parameter, time_of_the_command_or_test_time,
    Views, ISSUANCE,
};
use agent_shared::conformance::CqrsAdapter;
use cqrs_es::Aggregate as _;
use model_conformance::{
    assert_inventory, run_features, run_read_model_features, Fixtures, Inventory, Message, ReadModelAdapter,
    ScopedMessage,
};
use serde_json::Value;
use std::any::type_name;
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_issuance::reissuance::{
    aggregate::Reissuance,
    command::ReissuanceCommand,
    error::ReissuanceError,
    event::ReissuanceEvent,
    views::{all_reissuances::AllReissuancesView, ReissuanceView},
};

pub(super) const REISSUANCE: &str = "reissuance";
pub(super) const REISSUANCES: &str = "reissuances";

/// The error variants no command returns: the time is parsed from a constant under `test_utils` only.
const UNRETURNED_ERRORS: [&str; 1] = ["BuildReissuanceError"];

#[test]
fn reissuance_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: REISSUANCE,
            aggregate_type: Reissuance::TYPE,
            aggregate_rust_type: type_name::<Reissuance>(),
            command_enum: type_name::<ReissuanceCommand>(),
            command_variants: ReissuanceCommand::VARIANTS,
            event_enum: type_name::<ReissuanceEvent>(),
            event_variants: ReissuanceEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        REISSUANCE,
        type_name::<ReissuanceError>(),
        ReissuanceError::VARIANTS,
        &UNRETURNED_ERRORS,
    );
}

/// The command `variant` of a reissuance, from the data of a scenario.
fn reissuance_command(variant: &str, data: Value) -> Result<ReissuanceCommand, String> {
    command_of!(variant, data, ReissuanceCommand {
        CreateReissuance {
            reissuance_id: String,
            original_credential_id: String,
            new_credential_id: String,
            offer_id: String,
            credential_configuration_id: String,
            reason: Option<String>,
            trigger_type: Option<String>,
            triggered_by: Option<String>,
        },
    })
}

#[tokio::test]
async fn reissuance_behaves_as_modelled() {
    use agent_secret_manager::service::Service as _;

    let model = model();
    let services = ::agent_issuance::services::IssuanceServices::default().await;
    let adapter = CqrsAdapter::<Reissuance>::new(&model, ISSUANCE, REISSUANCE, services, reissuance_command);
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command_or_test_time());

    run_features(&model, ISSUANCE, REISSUANCE, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

/// Answers the queries of the reissuances through the routes of `agent_api_http`. The events of a reissuance are fed
/// under the ID their `reissuance_id` names.
struct ReissuancesAdapter;

impl ReadModelAdapter for ReissuancesAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut views = Views::<Reissuance, ReissuanceView, AllReissuancesView>::new(REISSUANCE, "all_reissuances")?;
        for ScopedMessage { aggregate, event, .. } in given {
            if aggregate.as_deref() != Some(REISSUANCE) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of a reissuance",
                    event.name
                ));
            }
            let id = parameter(&event, "reissuance_id")?;
            views.feed(&id, event).await?;
        }
        let mut state = issuance_state().await;
        state.query.reissuance = views.one;
        state.query.all_reissuances = views.all;
        let path = match query.name.as_str() {
            "get-credential-reissuance" => format!("/v0/get-credential-reissuance/{}", parameter(&query, "id")?),
            "list-credential-reissuances" => "/v0/list-all-credential-reissuances".to_string(),
            other => return Err(format!("no query `{other}`")),
        };
        super::get(Arc::new(state), &path).await
    }
}

#[tokio::test]
async fn reissuances_answer_as_modelled() {
    run_read_model_features(
        &model(),
        ISSUANCE,
        REISSUANCES,
        &Fixtures::new(),
        &[],
        &ReissuancesAdapter,
    )
    .await
    .assert_conforms();
}
