//! The authorization context in the application: started on the EventSourcingDB of the configuration, with the
//! client of the wallet UniMe registered.

use bc_authorization::access::Access;
use bc_authorization::facade::{Authorization, Settings};
use bc_authorization::ports::{Offers, OpenId4VpPresentationService, TokenSigner};
use bc_authorization::values::{system_clock, ClientRegistration};
use eventsourcingdb::{error_chain, Connection};
use std::io;
use std::sync::Arc;
use tracing::info;

/// Starts the authorization context on the EventSourcingDB of the configuration, which it requires, and registers the
/// client `unime` unless it is registered.
///
/// Fails when the context cannot start on EventSourcingDB, or the client cannot be registered.
pub(crate) async fn start_authorization(
    presentations: Arc<dyn OpenId4VpPresentationService>,
    offers: Arc<dyn Offers>,
    signer: Arc<dyn TokenSigner>,
) -> io::Result<Arc<Authorization>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the authorization context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Authorization context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let settings = Settings {
        presentations,
        offers,
        signer,
        clock: system_clock(),
    };
    let authorization = tokio::time::timeout(start_timeout, Authorization::start(client, source, settings))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the authorization context on EventSourcingDB: its read models did not catch up \
                 within {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the authorization context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to register the client `unime` of the authorization context: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(authorization))
}
