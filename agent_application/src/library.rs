//! The library context on EventSourcingDB, and the consumer of its template events in the application: the reaction
//! of issuance, which keeps the credential configurations in step with the templates. The template integration events
//! reach the publishers and the server-sent events through the integration event stream
//! ([`bc_library::integration_events::INTEGRATION_EVENTS`]).
//!
//! The reaction is a projection of `ArchitectureKit` on the tree of the templates (`Library::start_template_projection`):
//! it reads the template events from the first one on, the kit reconnects it after a failure that may pass and ends its
//! run after one that will not, which [`Supervision`] logs once and `/readyz` shows. It acts on the events after
//! `start`, the ID of the last template event when the library context had started, and resyncs at `start` (see
//! [`TemplateReaction`]).

use agent_api_http::v0::library::state::TemplateReactionRun;
use architecturekit::{wait_caught_up, CancellationToken, ProjectionRun, Revisioned as _};
use bc_issuance::facade::Issuance;
use bc_issuance::template_reaction::{TemplateReaction, PROJECTION_NAME as REACTION_NAME};
use bc_library::facade::Library;
use eventsourcingdb::{error_chain, Connection, Supervision};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// How long the application waits, before it serves, for the reaction of issuance to have caught up with the template
/// events: the reaction has then converged the credential configurations. A start that takes longer
/// serves all the same, and logs it.
pub(crate) const CONSUMERS_START_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the library context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires.
pub(crate) async fn start_library() -> io::Result<Arc<Library>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the library context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Library context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let library = tokio::time::timeout(start_timeout, Library::start(client, source))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the library context on EventSourcingDB: its read models did not catch up within \
                 {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the library context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(library))
}

/// The consumers of the template events of the library context. They stop with [`LibraryTasks::stop`], or when the
/// last handle of them is dropped.
pub struct LibraryTasks {
    library: Arc<Library>,
    token: CancellationToken,
    supervision: Supervision,
}

impl LibraryTasks {
    /// Starts the reaction of issuance against `issuance`, acting on the template events after the last one the library
    /// context had read when it started. Waits, up to [`CONSUMERS_START_TIMEOUT`], until it has caught up, so that the
    /// issuer metadata is served with the configurations converged; one that takes longer, or stops before, is logged
    /// and the start goes on. Returns the tasks and the progress and run of the reaction, which the template routes
    /// wait for.
    pub(crate) async fn start(library: Arc<Library>, issuance: Arc<Issuance>) -> (Self, TemplateReactionRun) {
        let Ok(start) = library.templates_view().revision().await;
        let token = library.child_token();
        let reaction = Arc::new(TemplateReaction::new(issuance, start));
        reaction.begin().await;
        let progress = reaction.progress();
        let reaction_run = library.start_template_projection(reaction, REACTION_NAME, token.clone());
        wait_for_the_consumers(&[&reaction_run], CONSUMERS_START_TIMEOUT).await;
        let reaction = TemplateReactionRun {
            progress,
            run: Some(reaction_run.clone()),
        };
        let tasks = Self {
            library,
            token,
            supervision: Supervision::start("library-consumers", vec![reaction_run]),
        };
        (tasks, reaction)
    }

    /// The projection of the reaction, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the reaction and the projections of the library context, and waits until they have stopped. Both are told
    /// to stop before either is waited for.
    pub async fn stop(&self) {
        self.token.cancel();
        let reaction_stopped = async {
            for run in self.supervision.runs() {
                run.done().await;
            }
        };
        futures::future::join(reaction_stopped, self.library.stop()).await;
    }
}

impl Drop for LibraryTasks {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Waits up to `timeout` until `runs` have caught up. A run that ends before, or takes longer, is logged at `warn`:
/// the application serves all the same, with credential configurations that may not have converged yet, and `/readyz`
/// answers `503` until they have.
async fn wait_for_the_consumers(runs: &[&ProjectionRun], timeout: Duration) {
    match tokio::time::timeout(timeout, wait_caught_up(runs)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!(
            error = error_chain(&error),
            "Consumer of template events stopped before it caught up; serving all the same"
        ),
        Err(_) => warn!(
            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            "Consumers of template events have not caught up; serving all the same"
        ),
    }
}
