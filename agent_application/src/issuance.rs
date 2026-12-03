//! The issuance context on EventSourcingDB. Its integration events reach the publishers and the server-sent events
//! through the integration event stream ([`bc_issuance::integration_events::INTEGRATION_EVENTS`]).

use agent_secret_manager::subject::Subject;
use bc_issuance::access::Access;
use bc_issuance::facade::{Issuance, Settings};
use bc_issuance::services::Services;
use bc_issuance::signing::InstanceSigner;
use bc_issuance::templates::{NoOpReissuancePolicy, SignOnRedemption, Templates};
use eventsourcingdb::{error_chain, Connection};
use std::io;
use std::sync::Arc;
use tracing::info;

/// Starts the issuance context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires,
/// with `subject`, the instance, reading the templates of the library context through `templates`, and prepares its
/// server config: initializes it, or moves it to the configuration.
pub(crate) async fn start_issuance(subject: Arc<Subject>, templates: Arc<dyn Templates>) -> io::Result<Arc<Issuance>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the issuance context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Issuance context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let settings = Settings {
        services: Services::system(),
        status_list_signer: Arc::new(InstanceSigner::new(Arc::clone(&subject))),
        issuer: subject,
        templates,
        signing_at_creation: Arc::new(SignOnRedemption),
        reissuance_policy: Arc::new(NoOpReissuancePolicy),
    };
    let issuance = tokio::time::timeout(start_timeout, Issuance::start(client, source, settings))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the issuance context on EventSourcingDB: its read models did not catch up within \
                 {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the issuance context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    issuance
        .prepare_server_config(&Access::internal())
        .await
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to prepare the server config of the issuance context: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(issuance))
}
