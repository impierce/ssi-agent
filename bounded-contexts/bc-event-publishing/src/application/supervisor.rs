use crate::{
    application::views::event_publisher::EventPublisherView,
    domain::event_publisher::{
        aggregate::EventPublisher,
        config::{EventPublisherConfig, EventPublisherFilter},
        event::EventPublisherEvent,
    },
    infrastructure::{
        http::{HttpEventPublisherWorker, HttpEventPublisherWorkerError, DEFAULT_WEBHOOK_TIMEOUT},
        nats::NatsEventPublisherWorker,
    },
};
use shared_kernel::{
    async_trait,
    cqrs_es::{EventEnvelope, Query},
    event_bus::EventBusHandle,
    view_repository::SoftDeletable as _,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::task::AbortHandle;
use tracing::{debug, error, info, warn};

struct ActiveWorker {
    handle: AbortHandle,
    filter: EventPublisherFilter,
    config: EventPublisherConfig,
}

#[derive(Default)]
struct WorkerRegistry {
    workers: Mutex<HashMap<String, ActiveWorker>>,
}

impl Drop for WorkerRegistry {
    fn drop(&mut self) {
        let mut guard = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, worker) in guard.drain() {
            worker.handle.abort();
        }
    }
}

/// Supervises active background event publisher workers (`HTTP`, `NATS`, etc.),
/// starting, replacing, or stopping Tokio tasks immediately as [`EventPublisherEvent`]s
/// are committed, and hydrating configured publishers from the read model on startup.
///
/// Runtime event publisher supervision is single-replica for v0: workers run in-process on the
/// node handling commands and events rather than synchronizing across replicas (which would cause
/// duplicate webhook deliveries when every replica observes the same change stream).
#[derive(Clone)]
pub struct EventPublisherSupervisor {
    event_bus: EventBusHandle,
    registry: Arc<WorkerRegistry>,
    allow_local_network: bool,
}

impl EventPublisherSupervisor {
    #[must_use]
    pub fn new(event_bus: EventBusHandle) -> Self {
        Self {
            event_bus,
            registry: Arc::new(WorkerRegistry::default()),
            allow_local_network: cfg!(feature = "allow-localhost"),
        }
    }

    pub(crate) fn with_allow_local_network(mut self, allow: bool) -> Self {
        self.allow_local_network = allow;
        self
    }

    /// Hydrates configured publishers from the persisted read model at application startup,
    /// starting background worker tasks for all enabled, non-deleted publishers.
    pub fn hydrate_from_views(&self, views: impl IntoIterator<Item = EventPublisherView>) {
        let mut hydrated_count = 0usize;
        for view in views {
            if !view.is_deleted() && view.enabled {
                if view.id.is_empty() {
                    warn!("Skipping enabled event publisher during startup hydration: view has empty ID");
                    continue;
                }
                if let Some(config) = view.config {
                    if self.start_or_replace_worker(view.id, &view.filter, config) {
                        hydrated_count += 1;
                    }
                } else {
                    warn!(
                        publisher_id = %view.id,
                        "Skipping enabled event publisher during startup hydration: view has no configuration"
                    );
                }
            }
        }
        if hydrated_count > 0 {
            info!(hydrated_count, "Hydrated active event publishers from read model");
        }
    }

    /// Returns the number of currently active (unfinished) publisher worker tasks.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.registry
            .workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|worker| !worker.handle.is_finished())
            .count()
    }

    /// Returns `true` if a background worker task is currently running (not finished) for `id`.
    #[must_use]
    pub fn is_active(&self, id: &str) -> bool {
        self.registry
            .workers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .is_some_and(|worker| !worker.handle.is_finished())
    }

    fn spawn_worker(
        &self,
        id: String,
        filter: &EventPublisherFilter,
        config: EventPublisherConfig,
    ) -> Result<AbortHandle, HttpEventPublisherWorkerError> {
        match config {
            EventPublisherConfig::Http(http_config) => Ok(HttpEventPublisherWorker::with_options(
                id,
                filter,
                http_config,
                &self.event_bus,
                DEFAULT_WEBHOOK_TIMEOUT,
                self.allow_local_network,
            )?
            .spawn()
            .abort_handle()),
            EventPublisherConfig::Nats(nats_config) => {
                Ok(NatsEventPublisherWorker::spawn_resilient(id, filter, nats_config, &self.event_bus).abort_handle())
            }
        }
    }

    fn start_or_replace_worker(&self, id: String, filter: &EventPublisherFilter, config: EventPublisherConfig) -> bool {
        let mut guard = self.registry.workers.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(existing) = guard.get(&id) {
            if !existing.handle.is_finished() && existing.filter == *filter && existing.config == config {
                debug!(
                    publisher_id = %id,
                    "Retaining running event publisher worker; filter and configuration unchanged"
                );
                return true;
            }
        }

        // Abort the previous worker before spawning the replacement to preserve ADR 0008's
        // at-most-once guarantee and avoid dual delivery to old and new targets/secrets during rotation.
        if let Some(previous) = guard.remove(&id) {
            previous.handle.abort();
        }

        match self.spawn_worker(id.clone(), filter, config.clone()) {
            Ok(handle) => {
                debug!(publisher_id = %id, "Started background event publisher worker");
                guard.insert(
                    id,
                    ActiveWorker {
                        handle,
                        filter: filter.clone(),
                        config,
                    },
                );
                true
            }
            Err(err) => {
                error!(
                    publisher_id = %id,
                    error_category = err.category(),
                    "Failed to start background event publisher worker; skipping publisher"
                );
                false
            }
        }
    }

    fn stop_worker(&self, id: &str) {
        let mut guard = self.registry.workers.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(worker) = guard.remove(id) {
            debug!(publisher_id = %id, "Stopped background event publisher worker");
            worker.handle.abort();
        }
    }

    pub(crate) fn deactivate_worker(&self, id: &str) {
        self.stop_worker(id);
    }

    pub(crate) fn remove_publisher(&self, id: &str) {
        self.stop_worker(id);
    }
}

#[async_trait]
impl Query<EventPublisher> for EventPublisherSupervisor {
    async fn dispatch(&self, aggregate_id: &str, events: &[EventEnvelope<EventPublisher>]) {
        for event in events {
            match &event.payload {
                EventPublisherEvent::EventPublisherCreated {
                    enabled,
                    filter,
                    config,
                    ..
                }
                | EventPublisherEvent::EventPublisherUpdated {
                    enabled,
                    filter,
                    config,
                    ..
                } => {
                    if *enabled {
                        self.start_or_replace_worker(aggregate_id.to_string(), filter, config.clone());
                    } else {
                        self.deactivate_worker(aggregate_id);
                    }
                }
                EventPublisherEvent::EventPublisherActivated { filter, config, .. } => {
                    self.start_or_replace_worker(aggregate_id.to_string(), filter, config.clone());
                }
                EventPublisherEvent::EventPublisherDeactivated { .. } => {
                    self.deactivate_worker(aggregate_id);
                }
                EventPublisherEvent::EventPublisherDeleted { .. } => {
                    self.remove_publisher(aggregate_id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{application::views::event_publisher::Status, domain::event_publisher::config::HttpPublisherConfig};
    use chrono::Utc;
    use shared_kernel::event_bus::CloudEvent;
    use std::time::Duration;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn make_view(id: &str, target_url: String, enabled: bool, status: Status) -> EventPublisherView {
        let now = Utc::now();
        EventPublisherView {
            id: id.to_string(),
            name: "Test".to_string(),
            description: None,
            enabled,
            filter: EventPublisherFilter {
                types: vec!["test.supervisor.event".to_string()],
            },
            config: (status == Status::Configured).then_some(EventPublisherConfig::Http(HttpPublisherConfig {
                target_url,
                headers: None,
            })),
            view_status: status,
            created_at: now,
            last_modified_at: now,
        }
    }

    async fn wait_for_request_path(mock_server: &MockServer, expected_path: &str, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(requests) = mock_server.received_requests().await {
                if requests.iter().any(|req| req.url.path() == expected_path) {
                    return;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for request to `{expected_path}`"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn activate_event_starts_and_replaces_worker_directly_from_committed_event() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(32);
        let supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);
        assert_eq!(supervisor.active_count(), 0);

        let filter = EventPublisherFilter {
            types: vec!["test.supervisor.event".to_string()],
        };
        let activated_v1 = EventEnvelope {
            aggregate_id: "pub-1".to_string(),
            sequence: 2,
            payload: EventPublisherEvent::EventPublisherActivated {
                filter: filter.clone(),
                config: EventPublisherConfig::Http(HttpPublisherConfig {
                    target_url: format!("{}/v1", mock_server.uri()),
                    headers: None,
                }),
                occurred_at: Utc::now(),
            },
            metadata: HashMap::new(),
        };

        // Starts directly from the committed event without any prior cache or view DB lookup.
        supervisor.dispatch("pub-1", &[activated_v1]).await;
        assert_eq!(supervisor.active_count(), 1);
        assert!(supervisor.is_active("pub-1"));

        event_bus.publish(CloudEvent::new("test.supervisor.event", "/services/test"));
        wait_for_request_path(&mock_server, "/v1", Duration::from_secs(2)).await;

        // Re-activating with updated config replaces the previous worker cleanly.
        let activated_v2 = EventEnvelope {
            aggregate_id: "pub-1".to_string(),
            sequence: 4,
            payload: EventPublisherEvent::EventPublisherActivated {
                filter,
                config: EventPublisherConfig::Http(HttpPublisherConfig {
                    target_url: format!("{}/v2", mock_server.uri()),
                    headers: None,
                }),
                occurred_at: Utc::now(),
            },
            metadata: HashMap::new(),
        };
        supervisor.dispatch("pub-1", &[activated_v2]).await;
        assert_eq!(supervisor.active_count(), 1);
        assert!(supervisor.is_active("pub-1"));

        event_bus.publish(CloudEvent::new("test.supervisor.event", "/services/test"));
        wait_for_request_path(&mock_server, "/v2", Duration::from_secs(2)).await;

        let deactivated = EventEnvelope {
            aggregate_id: "pub-1".to_string(),
            sequence: 5,
            payload: EventPublisherEvent::EventPublisherDeactivated {
                occurred_at: Utc::now(),
            },
            metadata: HashMap::new(),
        };
        supervisor.dispatch("pub-1", &[deactivated]).await;
        assert_eq!(supervisor.active_count(), 0);
        assert!(!supervisor.is_active("pub-1"));

        mock_server.verify().await;
    }

    #[tokio::test]
    async fn hydrate_from_views_starts_only_enabled_non_deleted_publishers() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/active"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/inactive"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(32);
        let supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);

        supervisor.hydrate_from_views([
            make_view(
                "pub-active",
                format!("{}/active", mock_server.uri()),
                true,
                Status::Configured,
            ),
            make_view(
                "pub-paused",
                format!("{}/inactive", mock_server.uri()),
                false,
                Status::Configured,
            ),
            make_view(
                "pub-deleted",
                format!("{}/inactive", mock_server.uri()),
                true,
                Status::None,
            ),
        ]);

        assert_eq!(supervisor.active_count(), 1);
        assert!(supervisor.is_active("pub-active"));
        assert!(!supervisor.is_active("pub-paused"));
        assert!(!supervisor.is_active("pub-deleted"));

        event_bus.publish(CloudEvent::new("test.supervisor.event", "/services/test"));
        wait_for_request_path(&mock_server, "/active", Duration::from_secs(2)).await;
        mock_server.verify().await;
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn hydrate_from_views_warns_when_enabled_view_lacks_configuration() {
        let supervisor = EventPublisherSupervisor::new(EventBusHandle::new(16)).with_allow_local_network(true);
        let mut missing_config = make_view(
            "pub-no-config",
            "https://example.test/hook".to_string(),
            true,
            Status::Configured,
        );
        missing_config.config = None;

        supervisor.hydrate_from_views([missing_config]);
        assert_eq!(supervisor.active_count(), 0);
        assert!(!supervisor.is_active("pub-no-config"));
        assert!(logs_contain("WARN"));
        assert!(logs_contain("pub-no-config"));
        assert!(logs_contain("view has no configuration"));
    }

    #[tokio::test]
    async fn update_and_delete_events_replace_or_stop_workers_according_to_enabled_state() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/updated"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/disabled"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(32);
        let supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);
        let filter = EventPublisherFilter {
            types: vec!["test.supervisor.update".to_string()],
        };

        // Disabled update on inactive publisher must not start a worker.
        supervisor
            .dispatch(
                "pub-upd",
                &[EventEnvelope {
                    aggregate_id: "pub-upd".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Paused".to_string(),
                        description: None,
                        enabled: false,
                        filter: filter.clone(),
                        config: EventPublisherConfig::Http(HttpPublisherConfig {
                            target_url: format!("{}/disabled", mock_server.uri()),
                            headers: None,
                        }),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        assert!(!supervisor.is_active("pub-upd"));

        // Enabled update starts/replaces worker with the new config.
        supervisor
            .dispatch(
                "pub-upd",
                &[EventEnvelope {
                    aggregate_id: "pub-upd".to_string(),
                    sequence: 3,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Active".to_string(),
                        description: None,
                        enabled: true,
                        filter: filter.clone(),
                        config: EventPublisherConfig::Http(HttpPublisherConfig {
                            target_url: format!("{}/updated", mock_server.uri()),
                            headers: None,
                        }),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        assert!(supervisor.is_active("pub-upd"));

        event_bus.publish(CloudEvent::new("test.supervisor.update", "/services/test"));
        wait_for_request_path(&mock_server, "/updated", Duration::from_secs(2)).await;

        // Deleted event stops the active worker.
        supervisor
            .dispatch(
                "pub-upd",
                &[EventEnvelope {
                    aggregate_id: "pub-upd".to_string(),
                    sequence: 4,
                    payload: EventPublisherEvent::EventPublisherDeleted {
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        assert!(!supervisor.is_active("pub-upd"));
        assert_eq!(supervisor.active_count(), 0);

        mock_server.verify().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn metadata_only_update_retains_running_worker_and_filter_or_config_change_replaces_it() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(80)))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/replaced"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(32);
        let supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);

        let filter_v1 = EventPublisherFilter {
            types: vec!["test.meta.v1".to_string()],
        };
        let config_v1 = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: format!("{}/slow", mock_server.uri()),
            headers: None,
        });

        supervisor
            .dispatch(
                "pub-meta",
                &[EventEnvelope {
                    aggregate_id: "pub-meta".to_string(),
                    sequence: 1,
                    payload: EventPublisherEvent::EventPublisherCreated {
                        id: "pub-meta".to_string(),
                        name: "Initial Name".to_string(),
                        description: None,
                        enabled: true,
                        filter: filter_v1.clone(),
                        config: config_v1.clone(),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        let task_id_before = supervisor
            .registry
            .workers
            .lock()
            .unwrap()
            .get("pub-meta")
            .unwrap()
            .handle
            .id();

        // Trigger an in-flight delivery, then immediately send a metadata-only update.
        event_bus.publish(CloudEvent::new("test.meta.v1", "/services/test"));
        supervisor
            .dispatch(
                "pub-meta",
                &[EventEnvelope {
                    aggregate_id: "pub-meta".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Renamed".to_string(),
                        description: Some("Metadata only".to_string()),
                        enabled: true,
                        filter: filter_v1.clone(),
                        config: config_v1.clone(),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        let task_id_after_metadata = supervisor
            .registry
            .workers
            .lock()
            .unwrap()
            .get("pub-meta")
            .unwrap()
            .handle
            .id();
        assert_eq!(
            task_id_before, task_id_after_metadata,
            "metadata-only update should keep the existing worker running"
        );
        wait_for_request_path(&mock_server, "/slow", Duration::from_secs(2)).await;

        // Changing filter replaces the worker.
        let filter_v2 = EventPublisherFilter {
            types: vec!["test.meta.v2".to_string()],
        };
        supervisor
            .dispatch(
                "pub-meta",
                &[EventEnvelope {
                    aggregate_id: "pub-meta".to_string(),
                    sequence: 3,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Renamed".to_string(),
                        description: Some("Filter changed".to_string()),
                        enabled: true,
                        filter: filter_v2.clone(),
                        config: config_v1,
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        let task_id_after_filter = supervisor
            .registry
            .workers
            .lock()
            .unwrap()
            .get("pub-meta")
            .unwrap()
            .handle
            .id();
        assert_ne!(
            task_id_after_metadata, task_id_after_filter,
            "filter change must replace the running worker"
        );

        // Changing config replaces the worker.
        let config_v2 = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: format!("{}/replaced", mock_server.uri()),
            headers: None,
        });
        supervisor
            .dispatch(
                "pub-meta",
                &[EventEnvelope {
                    aggregate_id: "pub-meta".to_string(),
                    sequence: 4,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Renamed".to_string(),
                        description: Some("Config changed".to_string()),
                        enabled: true,
                        filter: filter_v2,
                        config: config_v2,
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        let task_id_after_config = supervisor
            .registry
            .workers
            .lock()
            .unwrap()
            .get("pub-meta")
            .unwrap()
            .handle
            .id();
        assert_ne!(
            task_id_after_filter, task_id_after_config,
            "config change must replace the running worker"
        );

        event_bus.publish(CloudEvent::new("test.meta.v2", "/services/test"));
        wait_for_request_path(&mock_server, "/replaced", Duration::from_secs(2)).await;
        mock_server.verify().await;
    }

    #[tokio::test]
    async fn finished_worker_is_not_counted_active_and_restarts_on_same_config() {
        let event_bus = EventBusHandle::new(16);
        let supervisor = EventPublisherSupervisor::new(event_bus).with_allow_local_network(true);

        let filter = EventPublisherFilter {
            types: vec!["test.finished.event".to_string()],
        };
        let config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/hook".to_string(),
            headers: None,
        });

        supervisor
            .dispatch(
                "pub-fin",
                &[EventEnvelope {
                    aggregate_id: "pub-fin".to_string(),
                    sequence: 1,
                    payload: EventPublisherEvent::EventPublisherCreated {
                        id: "pub-fin".to_string(),
                        name: "Finish Test".to_string(),
                        description: None,
                        enabled: true,
                        filter: filter.clone(),
                        config: config.clone(),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        assert!(supervisor.is_active("pub-fin"));
        assert_eq!(supervisor.active_count(), 1);

        let initial_id = {
            let guard = supervisor.registry.workers.lock().unwrap();
            let worker = guard.get("pub-fin").unwrap();
            let id = worker.handle.id();
            worker.handle.abort();
            id
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while supervisor.is_active("pub-fin") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "aborted worker task should finish promptly"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(supervisor.active_count(), 0);
        assert!(!supervisor.is_active("pub-fin"));

        // Re-dispatching identical filter & config restarts the finished worker.
        supervisor
            .dispatch(
                "pub-fin",
                &[EventEnvelope {
                    aggregate_id: "pub-fin".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Finish Test Renamed".to_string(),
                        description: None,
                        enabled: true,
                        filter,
                        config,
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        assert!(supervisor.is_active("pub-fin"));
        assert_eq!(supervisor.active_count(), 1);
        let restarted_id = supervisor
            .registry
            .workers
            .lock()
            .unwrap()
            .get("pub-fin")
            .unwrap()
            .handle
            .id();
        assert_ne!(initial_id, restarted_id);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn hydrate_from_views_skips_publisher_with_too_many_headers_without_leaking_secrets() {
        use crate::domain::event_publisher::config::MAX_HTTP_HEADERS;
        use std::collections::BTreeMap;

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/valid"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(32);
        let supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);

        let excessive_headers: BTreeMap<String, String> = (0..=MAX_HTTP_HEADERS)
            .map(|i| (format!("x-header-{i}"), format!("super-secret-header-{i}")))
            .collect();
        let mut invalid_view = make_view(
            "pub-too-many-headers",
            "https://hooks.example.test/cap/secret-cap-path?token=secret-query".to_string(),
            true,
            Status::Configured,
        );
        invalid_view.config = Some(EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://hooks.example.test/cap/secret-cap-path?token=secret-query".to_string(),
            headers: Some(excessive_headers),
        }));

        let valid_view = make_view(
            "pub-valid",
            format!("{}/valid", mock_server.uri()),
            true,
            Status::Configured,
        );

        supervisor.hydrate_from_views([invalid_view, valid_view]);

        assert_eq!(supervisor.active_count(), 1);
        assert!(!supervisor.is_active("pub-too-many-headers"));
        assert!(supervisor.is_active("pub-valid"));
        assert!(logs_contain("ERROR"));
        assert!(logs_contain("pub-too-many-headers"));
        assert!(logs_contain("error_category=\"too_many_headers\""));
        assert!(!logs_contain("super-secret-header-"));
        assert!(!logs_contain("secret-cap-path"));
        assert!(!logs_contain("secret-query"));

        event_bus.publish(CloudEvent::new("test.supervisor.event", "/services/test"));
        wait_for_request_path(&mock_server, "/valid", Duration::from_secs(2)).await;
        mock_server.verify().await;
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn dispatch_update_with_invalid_headers_aborts_previous_worker_without_leaking_secrets() {
        use crate::domain::event_publisher::config::MAX_HTTP_HEADERS;
        use std::collections::BTreeMap;

        let event_bus = EventBusHandle::new(16);
        let supervisor = EventPublisherSupervisor::new(event_bus).with_allow_local_network(true);
        let filter = EventPublisherFilter {
            types: vec!["test.invalid.update".to_string()],
        };

        supervisor
            .dispatch(
                "pub-rot",
                &[EventEnvelope {
                    aggregate_id: "pub-rot".to_string(),
                    sequence: 1,
                    payload: EventPublisherEvent::EventPublisherCreated {
                        id: "pub-rot".to_string(),
                        name: "Valid".to_string(),
                        description: None,
                        enabled: true,
                        filter: filter.clone(),
                        config: EventPublisherConfig::Http(HttpPublisherConfig {
                            target_url: "https://example.test/v1".to_string(),
                            headers: None,
                        }),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;
        assert!(supervisor.is_active("pub-rot"));
        assert_eq!(supervisor.active_count(), 1);

        let excessive_headers: BTreeMap<String, String> = (0..=MAX_HTTP_HEADERS)
            .map(|i| (format!("x-header-{i}"), format!("rotated-secret-{i}")))
            .collect();
        supervisor
            .dispatch(
                "pub-rot",
                &[EventEnvelope {
                    aggregate_id: "pub-rot".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherUpdated {
                        name: "Broken".to_string(),
                        description: None,
                        enabled: true,
                        filter,
                        config: EventPublisherConfig::Http(HttpPublisherConfig {
                            target_url: "https://example.test/cap/rotated-path?sig=rotated-query".to_string(),
                            headers: Some(excessive_headers),
                        }),
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        assert!(!supervisor.is_active("pub-rot"));
        assert_eq!(supervisor.active_count(), 0);
        assert!(logs_contain("error_category=\"too_many_headers\""));
        assert!(!logs_contain("rotated-secret-"));
        assert!(!logs_contain("rotated-path"));
        assert!(!logs_contain("rotated-query"));
    }
}
