//! The workers of the event publishers: one task per enabled publisher, which delivers the integration events its filter
//! matches to its webhook or NATS subject, at most once.
//!
//! The workers follow the publisher events the instance observes in `EventSourcingDB`, not the commands it handles: at
//! the start, the events of every publisher are read and the workers of the enabled ones started; afterwards a
//! projection of the publishers' subjects, from the last event read on, starts, replaces and stops workers as the
//! events come, whichever instance wrote them. The position lives in memory; no event is written for it.
//!
//! A worker starts at "now": it gets the integration events the stream fans out after it subscribed. A worker whose
//! filter and configuration did not change keeps running; one that changed is stopped before its replacement starts, so
//! that no event goes to the old and the new target. A worker that cannot be built is logged and skipped.

use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use crate::infrastructure::http::{HttpEventPublisherWorker, HttpEventPublisherWorkerError, DEFAULT_WEBHOOK_TIMEOUT};
use crate::infrastructure::nats::NatsEventPublisherWorker;
use crate::publisher::{subjects, Publisher, PublisherEvent};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Envelope, Events as _, ProjectionOptions, ReadError, ReadOptions,
    ResumableProjection, Revision, State as _, Store, Subjects,
};
use eventsourcingdb::Supervision;
use futures::{StreamExt as _, TryStreamExt as _};
use shared_kernel::event_bus::EventBus;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::task::AbortHandle;
use tracing::{debug, error, info};

/// The name of the projection of the workers, as `/readyz` and the log name it.
pub(crate) const PROJECTION_NAME: &str = "event-publishing-workers";

/// Why the workers did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the events of the publishers could not be read")]
    Read(#[source] ReadError),
    #[error("the projection of the workers did not start")]
    CaughtUp(#[source] CaughtUpError),
}

struct ActiveWorker {
    handle: AbortHandle,
    filter: EventPublisherFilter,
    config: EventPublisherConfig,
}

/// The running workers, by publisher ID. Dropping the registry stops them.
struct Registry {
    events: Arc<dyn EventBus>,
    allow_local_network: bool,
    workers: Mutex<HashMap<String, ActiveWorker>>,
}

impl Drop for Registry {
    fn drop(&mut self) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, worker) in workers.drain() {
            worker.handle.abort();
        }
    }
}

impl Registry {
    fn spawn(
        &self,
        id: String,
        filter: &EventPublisherFilter,
        config: EventPublisherConfig,
    ) -> Result<AbortHandle, HttpEventPublisherWorkerError> {
        match config {
            EventPublisherConfig::Http(http) => Ok(HttpEventPublisherWorker::with_options(
                id,
                filter,
                http,
                self.events.as_ref(),
                DEFAULT_WEBHOOK_TIMEOUT,
                self.allow_local_network,
            )?
            .spawn()
            .abort_handle()),
            EventPublisherConfig::Nats(nats) => {
                Ok(NatsEventPublisherWorker::spawn_resilient(id, filter, nats, self.events.as_ref()).abort_handle())
            }
        }
    }

    fn start_or_replace(&self, id: &str, filter: &EventPublisherFilter, config: &EventPublisherConfig) {
        let mut workers = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = workers.get(id) {
            if !existing.handle.is_finished() && existing.filter == *filter && existing.config == *config {
                debug!(
                    publisher_id = %id,
                    "Retaining running event publisher worker; filter and configuration unchanged"
                );
                return;
            }
        }
        // ADR 0008: at most once; the old worker stops before the new one starts, so that a rotation never delivers to
        // both.
        if let Some(previous) = workers.remove(id) {
            previous.handle.abort();
        }
        match self.spawn(id.to_string(), filter, config.clone()) {
            Ok(handle) => {
                debug!(publisher_id = %id, "Started background event publisher worker");
                workers.insert(
                    id.to_string(),
                    ActiveWorker {
                        handle,
                        filter: filter.clone(),
                        config: config.clone(),
                    },
                );
            }
            Err(err) => error!(
                publisher_id = %id,
                error_category = err.category(),
                "Failed to start background event publisher worker; skipping publisher"
            ),
        }
    }

    fn stop(&self, id: &str) {
        if let Some(worker) = self.workers.lock().unwrap_or_else(PoisonError::into_inner).remove(id) {
            debug!(publisher_id = %id, "Stopped background event publisher worker");
            worker.handle.abort();
        }
    }

    /// Starts, replaces or stops the worker of the publisher `id` for `event`.
    fn follow(&self, id: &str, event: &PublisherEvent) {
        match event {
            PublisherEvent::Created(created) if created.enabled => {
                self.start_or_replace(id, &created.filter, &created.config);
            }
            PublisherEvent::Updated(updated) if updated.enabled => {
                self.start_or_replace(id, &updated.filter, &updated.config);
            }
            PublisherEvent::Activated(activated) => self.start_or_replace(id, &activated.filter, &activated.config),
            PublisherEvent::Created(_)
            | PublisherEvent::Updated(_)
            | PublisherEvent::Deactivated(_)
            | PublisherEvent::Deleted(_) => self.stop(id),
        }
    }

    fn is_active(&self, id: &str) -> bool {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .is_some_and(|worker| !worker.handle.is_finished())
    }

    fn active_count(&self) -> usize {
        self.workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|worker| !worker.handle.is_finished())
            .count()
    }
}

/// The projection that follows the publisher events after the start.
struct Follower {
    registry: Arc<Registry>,
    position: Mutex<Option<Revision>>,
    progress: eventsourcingdb::Progress,
}

impl architecturekit::Projection for Follower {
    type Event = PublisherEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<PublisherEvent>) -> Result<(), Infallible> {
        if let Some(id) = subjects::EVENT_PUBLISHERS.value(&event.subject, "id") {
            self.registry.follow(id, &event.data);
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.progress.handled(event_id);
    }
}

impl ResumableProjection for Follower {
    async fn checkpoint(&self) -> Result<Option<Revision>, Infallible> {
        Ok(*self.position.lock().unwrap_or_else(PoisonError::into_inner))
    }

    async fn save_checkpoint(&self, event_id: Revision) -> Result<(), Infallible> {
        *self.position.lock().unwrap_or_else(PoisonError::into_inner) = Some(event_id);
        Ok(())
    }
}

/// The workers of the event publishers, running. They stop when this is dropped, or when the token is cancelled.
pub struct PublisherWorkers {
    registry: Arc<Registry>,
    supervision: Supervision,
    progress: eventsourcingdb::Progress,
}

impl std::fmt::Debug for PublisherWorkers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherWorkers")
            .field("active", &self.registry.active_count())
            .finish_non_exhaustive()
    }
}

impl PublisherWorkers {
    /// Starts the workers of the enabled publishers stored in the database of `store`, on the integration events of
    /// `events`, and the projection that follows the publisher events after them. Targets on the local network are
    /// allowed as `allow_local_network` says.
    ///
    /// # Errors
    ///
    /// If the publisher events cannot be read, or the projection fails before it follows the events.
    pub async fn start(
        store: &Store,
        events: Arc<dyn EventBus>,
        allow_local_network: bool,
        token: CancellationToken,
    ) -> Result<Self, StartError> {
        let registry = Arc::new(Registry {
            events,
            allow_local_network,
            workers: Mutex::new(HashMap::new()),
        });
        let (publishers, last) = read_publishers(store).await.map_err(StartError::Read)?;
        let mut started = 0usize;
        for (id, Publisher(publisher)) in publishers {
            if let Some(publisher) = publisher.filter(|publisher| publisher.enabled) {
                registry.start_or_replace(&id, &publisher.filter, &publisher.config);
                started += usize::from(registry.is_active(&id));
            }
        }
        if started > 0 {
            info!(started, "Started the workers of the enabled event publishers");
        }
        let progress = eventsourcingdb::Progress::default();
        if let Some(last) = last {
            progress.handled(last);
        }
        let run = store.start_resumable_projection(
            Subjects::tree(subjects::root()),
            Arc::new(Follower {
                registry: Arc::clone(&registry),
                position: Mutex::new(last),
                progress: progress.clone(),
            }),
            token,
            ProjectionOptions::named(PROJECTION_NAME),
        );
        wait_caught_up(&[&run]).await.map_err(StartError::CaughtUp)?;
        Ok(Self {
            registry,
            supervision: Supervision::start("event-publishing-workers", vec![run]),
            progress,
        })
    }

    /// The projection of the workers, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Whether a worker runs for the publisher `id`.
    #[must_use]
    pub fn is_active(&self, id: &str) -> bool {
        self.registry.is_active(id)
    }

    /// How many workers run.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.registry.active_count()
    }

    /// The ID of the task of the worker of the publisher `id`, if one runs: the same as long as the worker is kept.
    #[cfg(test)]
    pub(crate) fn task_of(&self, id: &str) -> Option<tokio::task::Id> {
        self.registry
            .workers
            .lock()
            .unwrap()
            .get(id)
            .map(|worker| worker.handle.id())
    }

    /// The ID of the last publisher event the workers have followed, for those who wait until a change took effect.
    #[must_use]
    pub fn progress(&self) -> &eventsourcingdb::Progress {
        &self.progress
    }
}

/// Every publisher as its events say, by ID, and the ID of the last event read.
async fn read_publishers(store: &Store) -> Result<(HashMap<String, Publisher>, Option<Revision>), ReadError> {
    let subjects = Subjects::tree(subjects::root());
    let options = ReadOptions::default();
    let mut events = store.read(&subjects, &options).await?.boxed();
    let mut publishers: HashMap<String, Publisher> = HashMap::new();
    let mut last = None;
    while let Some(stored) = events.try_next().await? {
        last = stored.id().parse::<Revision>().ok().or(last);
        apply_stored(&mut publishers, &stored);
    }
    Ok((publishers, last))
}

fn apply_stored(publishers: &mut HashMap<String, Publisher>, stored: &StoredEvent) {
    let Some(id) = subjects::EVENT_PUBLISHERS.value(stored.subject(), "id") else {
        return;
    };
    let Some(Ok(event)) = PublisherEvent::from_data(stored.ty(), stored.data().clone()) else {
        return;
    };
    let publisher = publishers.remove(id).unwrap_or_default();
    publishers.insert(id.to_string(), publisher.evolve(&event));
}

/// Ported from the tests of `EventPublisherSupervisor`: how the registry follows the events of one publisher.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event_publisher::config::{HttpPublisherConfig, MAX_HTTP_HEADERS};
    use crate::publisher::{Created, Updated};
    use crate::stream::FanOut;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn registry() -> Registry {
        Registry {
            events: Arc::new(FanOut::new(16)),
            allow_local_network: true,
            workers: Mutex::new(HashMap::new()),
        }
    }

    fn filter(event_type: &str) -> EventPublisherFilter {
        EventPublisherFilter {
            types: vec![event_type.to_string()],
        }
    }

    fn http(target_url: &str, headers: Option<BTreeMap<String, String>>) -> EventPublisherConfig {
        EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: target_url.to_string(),
            headers,
        })
    }

    fn updated(name: &str, filter: EventPublisherFilter, config: EventPublisherConfig) -> PublisherEvent {
        PublisherEvent::Updated(Updated {
            name: name.to_string(),
            description: None,
            enabled: true,
            filter,
            config,
            occurred_at: Utc::now(),
        })
    }

    fn task_of(registry: &Registry, id: &str) -> tokio::task::Id {
        registry.workers.lock().unwrap()[id].handle.id()
    }

    #[tokio::test]
    async fn a_change_of_name_keeps_the_worker_and_a_change_of_filter_or_configuration_replaces_it() {
        let registry = registry();
        let config = http("https://example.test/v1", None);
        registry.follow(
            "pub-1",
            &PublisherEvent::Created(Created {
                id: "pub-1".to_string(),
                name: "Initial".to_string(),
                description: None,
                enabled: true,
                filter: filter("test.v1"),
                config: config.clone(),
                occurred_at: Utc::now(),
            }),
        );
        let first = task_of(&registry, "pub-1");
        registry.follow("pub-1", &updated("Renamed", filter("test.v1"), config.clone()));
        assert_eq!(task_of(&registry, "pub-1"), first);
        registry.follow("pub-1", &updated("Renamed", filter("test.v2"), config));
        let second = task_of(&registry, "pub-1");
        assert_ne!(second, first);
        registry.follow(
            "pub-1",
            &updated("Renamed", filter("test.v2"), http("https://example.test/v2", None)),
        );
        assert_ne!(task_of(&registry, "pub-1"), second);
        assert_eq!(registry.active_count(), 1);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_configuration_that_cannot_run_stops_the_worker_before_without_logging_its_secrets() {
        let registry = registry();
        registry.follow(
            "pub-rot",
            &updated("Valid", filter("test.rot"), http("https://example.test/v1", None)),
        );
        assert!(registry.is_active("pub-rot"));

        let excessive_headers: BTreeMap<String, String> = (0..=MAX_HTTP_HEADERS)
            .map(|index| (format!("x-header-{index}"), format!("rotated-secret-{index}")))
            .collect();
        registry.follow(
            "pub-rot",
            &updated(
                "Broken",
                filter("test.rot"),
                http(
                    "https://example.test/cap/rotated-path?sig=rotated-query",
                    Some(excessive_headers),
                ),
            ),
        );

        assert!(!registry.is_active("pub-rot"));
        assert_eq!(registry.active_count(), 0);
        assert!(logs_contain("error_category=\"too_many_headers\""));
        assert!(!logs_contain("rotated-secret-"));
        assert!(!logs_contain("rotated-path"));
        assert!(!logs_contain("rotated-query"));
    }
}
