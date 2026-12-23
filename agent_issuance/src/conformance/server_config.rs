//! The aggregate `server-config` and the read model `server-configs`.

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
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_issuance::server_config::{
    aggregate::ServerConfig, command::ServerConfigCommand, error::ServerConfigError, event::ServerConfigEvent,
    views::ServerConfigView,
};
use ::agent_issuance::state::SERVER_CONFIG_ID;

pub(super) const SERVER_CONFIG: &str = "server-config";
pub(super) const SERVER_CONFIGS: &str = "server-configs";

#[test]
fn server_config_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: SERVER_CONFIG,
            aggregate_type: ServerConfig::TYPE,
            aggregate_rust_type: type_name::<ServerConfig>(),
            command_enum: type_name::<ServerConfigCommand>(),
            command_variants: ServerConfigCommand::VARIANTS,
            event_enum: type_name::<ServerConfigEvent>(),
            event_variants: ServerConfigEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        SERVER_CONFIG,
        type_name::<ServerConfigError>(),
        ServerConfigError::VARIANTS,
        &[],
    );
}

/// The command `variant` of the server config, from the data of a scenario.
fn server_config_command(variant: &str, data: Value) -> Result<ServerConfigCommand, String> {
    use agent_shared::config::CredentialConfiguration;
    use jsonwebtoken::Algorithm;
    use oid4vci::credential_issuer::{
        authorization_server_metadata::AuthorizationServerMetadata,
        credential_issuer_metadata::CredentialIssuerMetadata,
    };

    command_of!(variant, data, ServerConfigCommand {
        InitializeServerMetadata {
            authorization_server_metadata: Box<AuthorizationServerMetadata>,
            credential_issuer_metadata: Box<CredentialIssuerMetadata>,
            cryptographic_binding_methods_supported: Vec<String>,
            signing_algorithms_supported: Vec<Algorithm>,
        },
        UpdateIssuerUrl { url: url::Url },
        UpdateIssuerDisplay { display: Option<Vec<Value>> },
        UpdateCryptographicBindingMethods { cryptographic_binding_methods_supported: Vec<String> },
        UpdateSigningAlgorithms { signing_algorithms_supported: Vec<Algorithm> },
        UpdateCredentialConfiguration { credential_configuration: CredentialConfiguration, provisioned: bool },
        RemoveCredentialConfiguration { credential_configuration_id: String, provisioned: bool },
    })
}

#[tokio::test]
async fn server_config_behaves_as_modelled() {
    use agent_secret_manager::service::Service as _;

    let model = model();
    let services = ::agent_issuance::services::IssuanceServices::default().await;
    let adapter = CqrsAdapter::<ServerConfig>::new(&model, ISSUANCE, SERVER_CONFIG, services, server_config_command);

    run_features(&model, ISSUANCE, SERVER_CONFIG, &Fixtures::new(), &[], &adapter)
        .await
        .assert_conforms();
}

/// Feeds the events of the server config into the view of `state`, under `SERVER-CONFIG-001`, and returns the others.
pub(super) async fn feed_server_config(
    state: &mut ::agent_issuance::state::IssuanceState,
    given: Vec<ScopedMessage>,
) -> Result<Vec<ScopedMessage>, String> {
    let mut views = Views::<ServerConfig, ServerConfigView, ServerConfig>::new(SERVER_CONFIG, "all_server_configs")?;
    let mut rest = Vec::new();
    for scoped in given {
        if scoped.aggregate.as_deref() == Some(SERVER_CONFIG) {
            views.feed(SERVER_CONFIG_ID, scoped.event).await?;
        } else {
            rest.push(scoped);
        }
    }
    state.query.server_config = views.one;
    Ok(rest)
}

/// Answers the queries of the server config: `get-server-config` as the services read the view, the others through
/// the routes of `agent_api_http`.
struct ServerConfigsAdapter;

impl ReadModelAdapter for ServerConfigsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut state = issuance_state().await;
        let rest = feed_server_config(&mut state, given).await?;
        if let Some(other) = rest.first() {
            return Err(format!(
                "event `{}` of `{:?}` is not fed",
                other.event.name, other.aggregate
            ));
        }
        let path = match query.name.as_str() {
            "get-server-config" => {
                return answer(public_query_handler(SERVER_CONFIG_ID, &state.query.server_config).await)
            }
            "get-credential-issuer-metadata" => "/.well-known/openid-credential-issuer".to_string(),
            "get-authorization-server-metadata" => "/.well-known/oauth-authorization-server".to_string(),
            "get-sd-jwt-vc-type-metadata" => format!(
                "/vct/{}/{}",
                parameter(&query, "credential_configuration_id")?,
                parameter(&query, "version")?
            ),
            other => return Err(format!("no query `{other}`")),
        };
        super::get(Arc::new(state), &path).await
    }
}

#[tokio::test]
async fn server_configs_answer_as_modelled() {
    run_read_model_features(
        &model(),
        ISSUANCE,
        SERVER_CONFIGS,
        &Fixtures::new(),
        &[],
        &ServerConfigsAdapter,
    )
    .await
    .assert_conforms();
}
