//! The verification context on EventSourcingDB. Its integration events reach the publishers and the server-sent events
//! through the integration event stream ([`bc_verification::integration_events::INTEGRATION_EVENTS`]).

use bc_verification::facade::{Settings, Verification};
use bc_verification::ports::RelyingParty;
use eventsourcingdb::{error_chain, Connection};
use std::io;
use std::sync::Arc;
use tracing::info;

/// Starts the verification context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires,
/// with `relying_party`, the instance.
pub(crate) async fn start_verification(relying_party: Arc<dyn RelyingParty>) -> io::Result<Arc<Verification>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the verification context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Verification context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let verification = tokio::time::timeout(
        start_timeout,
        Verification::start(client, source, Settings { relying_party }),
    )
    .await
    .map_err(|_| {
        io::Error::other(format!(
            "Failed to start the verification context on EventSourcingDB: its read model did not catch up within \
             {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
        ))
    })?
    .map_err(|error| {
        io::Error::other(format!(
            "Failed to start the verification context on EventSourcingDB: {}",
            error_chain(&error)
        ))
    })?;
    Ok(Arc::new(verification))
}
