//! The library context on EventSourcingDB, and the consumers of its template events in the application: the reaction
//! of issuance, which keeps the credential configurations in step with the templates, and the bridge that publishes
//! the template integration events to the event bus.
//!
//! Both are projections of `ArchitectureKit` on the tree of the templates (`Library::start_template_projection`):
//! they read the template events from the first one on, the kit reconnects them after a failure that may pass and
//! ends their run after one that will not, which [`Supervision`] logs once and `/readyz` shows. Both act on the
//! events after `start`, the ID of the last template event when the library context had started. The reaction
//! resyncs at `start` (see [`TemplateReaction`]); the bridge publishes nothing older, as the event bus of a new process
//! held nothing older.

use agent_api_http::v0::library::state::TemplateReactionRun;
use architecturekit::{
    wait_caught_up, CancellationToken, Envelope, Projection, ProjectionRun, Revision, Revisioned as _,
};
use bc_issuance::facade::Issuance;
use bc_issuance::template_reaction::{TemplateReaction, PROJECTION_NAME as REACTION_NAME};
use bc_library::facade::Library;
use bc_library::integration_events::cloud_event;
use bc_library::subjects::TEMPLATES;
use bc_library::template::TemplateEvent;
use eventsourcingdb::{error_chain, Connection, Supervision};
use shared_kernel::event_bus::EventBusHandle;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{info, warn};

/// How long the application waits, before it serves, for the reaction of issuance and the bridge to have caught up
/// with the template events: the reaction has then converged the credential configurations. A start that takes longer
/// serves all the same, and logs it.
pub(crate) const CONSUMERS_START_TIMEOUT: Duration = Duration::from_secs(30);

/// The name of the projection of the bridge, as `/readyz` and the log name it.
const BRIDGE_NAME: &str = "event-bus-template-bridge";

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
    /// Starts the reaction of issuance against `issuance` and the bridge to `event_bus`, each acting on the
    /// template events after the last one the library context had read when it started. Waits, up to
    /// [`CONSUMERS_START_TIMEOUT`], until both have caught up, so that the issuer metadata is served with the
    /// configurations converged; one that takes longer, or stops before, is logged and the start goes on.
    /// Returns the tasks and the progress and run of the reaction, which the template routes wait for.
    pub(crate) async fn start(
        library: Arc<Library>,
        issuance: Arc<Issuance>,
        event_bus: EventBusHandle,
    ) -> (Self, TemplateReactionRun) {
        let Ok(start) = library.templates_view().revision().await;
        let token = library.child_token();
        let reaction = Arc::new(TemplateReaction::new(issuance, start));
        reaction.begin().await;
        let progress = reaction.progress();
        let reaction_run = library.start_template_projection(reaction, REACTION_NAME, token.clone());
        let bridge_run = library.start_template_projection(
            Arc::new(TemplateBridge::new(event_bus, start)),
            BRIDGE_NAME,
            token.clone(),
        );
        wait_for_the_consumers(&[&reaction_run, &bridge_run], CONSUMERS_START_TIMEOUT).await;
        let reaction = TemplateReactionRun {
            progress,
            run: Some(reaction_run.clone()),
        };
        let tasks = Self {
            library,
            token,
            supervision: Supervision::start("library-consumers", vec![reaction_run, bridge_run]),
        };
        (tasks, reaction)
    }

    /// The projections of the reaction and the bridge, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the reaction, the bridge and the projections of the library context, and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
        self.library.stop().await;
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

/// BRIDGE to the event bus, which goes away when the event bus does (once issuance and event publishing are on
/// EventSourcingDB): publishes the integration event of every template event after `start` to the event bus, with the
/// ID `template:<template ID>:<sequence>`, the sequence counted from the first event of the template, as the event
/// store of `cqrs-es` numbered it. Server-sent events and the event publishers read the bus as before.
struct TemplateBridge {
    event_bus: EventBusHandle,
    start: Option<Revision>,
    sequences: Mutex<HashMap<String, usize>>,
}

impl TemplateBridge {
    fn new(event_bus: EventBusHandle, start: Option<Revision>) -> Self {
        Self {
            event_bus,
            start,
            sequences: Mutex::new(HashMap::new()),
        }
    }
}

impl Projection for TemplateBridge {
    type Event = TemplateEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<TemplateEvent>) -> Result<(), Infallible> {
        let Some(template_id) = TEMPLATES.value(&event.subject, "template_id") else {
            return Ok(());
        };
        let sequence = {
            let mut sequences = self.sequences.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let sequence = sequences.entry(template_id.to_string()).or_default();
            *sequence += 1;
            *sequence
        };
        if self.start.is_none_or(|start| event.id > start) {
            if let Some(cloud_event) = cloud_event(&event.data, sequence, event.time) {
                self.event_bus.publish(cloud_event);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::{project, StoredEvent};
    use architecturekit::Subject;
    use futures::StreamExt as _;
    use serde_json::json;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    fn title_updated(id: u32, template_id: &str, title: &str) -> StoredEvent {
        StoredEvent::raw(
            Subject::new(&format!("/library/template/{template_id}")),
            id,
            "com.impierce.unicore.library.template.title-updated",
            json!({ "template_id": template_id, "title": title }),
        )
    }

    /// The bridge numbers the events of each template from its first one, also those up to `start`, and publishes
    /// only those after it; an event on a subject that names no template is skipped.
    #[tokio::test]
    async fn the_bridge_publishes_the_events_after_its_start_numbered_per_template() {
        let event_bus = EventBusHandle::default();
        let mut published = event_bus.subscribe(EventFilter::default());
        let bridge = TemplateBridge::new(event_bus.clone(), Some(Revision::from(1)));

        project(
            &bridge,
            [
                title_updated(0, "a", "First"),
                title_updated(1, "a", "Second"),
                title_updated(2, "b", "First"),
                StoredEvent::raw(
                    Subject::new("/library/template"),
                    3u32,
                    "com.impierce.unicore.library.template.title-updated",
                    json!({ "template_id": "c", "title": "Nowhere" }),
                ),
                title_updated(4, "a", "Third"),
            ],
        )
        .await
        .unwrap();

        let mut ids = Vec::new();
        for _ in 0..2 {
            let event = tokio::time::timeout(Duration::from_secs(1), published.next())
                .await
                .expect("an event is published")
                .unwrap()
                .unwrap();
            ids.push(event.id);
        }
        assert_eq!(ids, ["template:b:1", "template:a:3"]);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), published.next())
                .await
                .is_err(),
            "no further event is published"
        );
    }
}
