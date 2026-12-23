//! The event publishing context on EventSourcingDB, and the integration event stream it shares with the server-sent
//! events: the stream observes EventSourcingDB and turns the domain events of the contexts into integration events; the
//! workers of the publishers deliver them.

use bc_event_publishing::facade::{EventPublishing, Settings};
use bc_event_publishing::stream::IntegrationEventStream;
use bc_event_publishing::workers::PublisherWorkers;
use eventsourcingdb::{error_chain, Connection};
use shared_kernel::ContextIntegrationEvents;
use std::io;
use std::sync::Arc;
use tracing::info;

/// The event publishing context, running: the stream, the context and the workers of its publishers.
pub(crate) struct Running {
    pub(crate) stream: Arc<IntegrationEventStream>,
    /// The token the stream was started with: cancelling it stops the stream.
    pub(crate) stream_token: architecturekit::CancellationToken,
    pub(crate) context: Arc<EventPublishing>,
    pub(crate) workers: PublisherWorkers,
}

/// Starts the integration event stream with the integration events of `contexts`, the event publishing context, whose
/// filters may name their types, and the workers of the enabled publishers, on the EventSourcingDB of the
/// configuration (`eventsourcingdb`), which they require.
pub(crate) async fn start_event_publishing(contexts: Vec<ContextIntegrationEvents>) -> io::Result<Running> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the event publishing context: the configuration has no `eventsourcingdb` section. \
             UniCore requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Event publishing context runs on EventSourcingDB"
    );
    // The stream reads, the context writes: a client each.
    let connection = || Connection::from_config(&eventsourcingdb, &public_url);
    let start_timeout = connection().start_timeout;
    let (for_stream, for_context) = (connection(), connection());
    let stream_token = architecturekit::CancellationToken::new();
    let started = tokio::time::timeout(start_timeout, async move {
        let stream =
            IntegrationEventStream::start(for_stream.client, for_stream.source, contexts, stream_token.clone())
                .await
                .map_err(|error| error_chain(&error))?;
        let settings = Settings::system(stream.known_event_types());
        let allow_local_network_targets = settings.allow_local_network_targets;
        let context = EventPublishing::start(for_context.client, for_context.source, settings)
            .await
            .map_err(|error| error_chain(&error))?;
        let stream = Arc::new(stream);
        let workers = PublisherWorkers::start(
            context.store(),
            Arc::clone(&stream) as _,
            allow_local_network_targets,
            context.child_token(),
        )
        .await
        .map_err(|error| error_chain(&error))?;
        // A command of this instance answers after its workers have followed it.
        context.wait_for_workers(&workers);
        Ok::<_, String>(Running {
            stream,
            stream_token,
            context: Arc::new(context),
            workers,
        })
    })
    .await
    .map_err(|_| {
        io::Error::other(format!(
            "Failed to start the event publishing context on EventSourcingDB: it did not catch up within \
             {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
        ))
    })?;
    started.map_err(|error| {
        io::Error::other(format!(
            "Failed to start the event publishing context on EventSourcingDB: {error}"
        ))
    })
}
