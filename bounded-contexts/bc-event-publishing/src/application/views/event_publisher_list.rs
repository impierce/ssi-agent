use crate::{
    application::views::event_publisher::EventPublisherView,
    domain::event_publisher::{aggregate::EventPublisher, event::EventPublisherEvent},
};
use serde::{Deserialize, Serialize};
use shared_kernel::{
    async_trait,
    cqrs_es::{
        persist::{PersistenceError, ViewContext, ViewRepository as _},
        EventEnvelope, Query, View,
    },
    custom_queries::persistence_error_category,
    view_repository::BoxedViewRepository,
};
use std::{
    collections::{
        hash_map::{IntoIter, IntoValues},
        HashMap,
    },
    sync::Arc,
};
use tracing::{debug, error, warn};

pub const EVENT_PUBLISHER_LIST_VIEW_ID: &str = "event-publisher-list";
const MAX_OPTIMISTIC_LOCK_RETRIES: usize = 5;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct EventPublisherListView(HashMap<String, EventPublisherView>);

impl View<EventPublisher> for EventPublisherListView {
    fn update(&mut self, event: &EventEnvelope<EventPublisher>) {
        match &event.payload {
            EventPublisherEvent::EventPublisherCreated { .. } => {
                let mut view = EventPublisherView::default();
                view.update(event);
                self.0.insert(event.aggregate_id.clone(), view);
            }
            EventPublisherEvent::EventPublisherDeleted { .. } => {
                self.0.remove(&event.aggregate_id);
            }
            EventPublisherEvent::EventPublisherUpdated { .. }
            | EventPublisherEvent::EventPublisherActivated { .. }
            | EventPublisherEvent::EventPublisherDeactivated { .. } => {
                if let Some(existing) = self.0.get_mut(&event.aggregate_id) {
                    if existing.is_healthy_for(&event.aggregate_id) {
                        existing.update(event);
                    } else {
                        // Never mutate a zombie (`Status::None` / empty `id`) entry; drop any
                        // pre-existing corrupt entry.
                        self.0.remove(&event.aggregate_id);
                    }
                }
            }
        }
    }
}

impl EventPublisherListView {
    #[must_use]
    pub fn into_values(self) -> IntoValues<String, EventPublisherView> {
        self.0.into_values()
    }

    #[must_use]
    pub fn into_entries(self) -> IntoIter<String, EventPublisherView> {
        self.0.into_iter()
    }

    #[must_use]
    pub(crate) fn has_healthy_entry(&self, aggregate_id: &str) -> bool {
        self.0
            .get(aggregate_id)
            .is_some_and(|entry| entry.is_healthy_for(aggregate_id))
    }

    pub(crate) fn insert(&mut self, aggregate_id: String, view: EventPublisherView) {
        self.0.insert(aggregate_id, view);
    }

    pub(crate) fn remove(&mut self, aggregate_id: &str) -> Option<EventPublisherView> {
        self.0.remove(aggregate_id)
    }
}

/// Projection query maintaining [`EventPublisherListView`] across all event publisher aggregates.
///
/// Unlike a generic list-all query, this query never fabricates a default zombie entry if an
/// earlier `EventPublisherCreated` event failed to persist into the list view; instead, it
/// recovers the missing entry from a healthy per-publisher view in `publisher_repository` before
/// applying subsequent lifecycle events.
pub struct EventPublisherListQuery {
    view_id: String,
    list_repository: Arc<BoxedViewRepository<EventPublisherListView, EventPublisher>>,
    publisher_repository: Arc<BoxedViewRepository<EventPublisherView, EventPublisher>>,
}

impl EventPublisherListQuery {
    #[must_use]
    pub fn new(
        list_repository: Arc<BoxedViewRepository<EventPublisherListView, EventPublisher>>,
        publisher_repository: Arc<BoxedViewRepository<EventPublisherView, EventPublisher>>,
        view_id: &str,
    ) -> Self {
        Self {
            view_id: view_id.to_string(),
            list_repository,
            publisher_repository,
        }
    }

    async fn apply_events(&self, events: &[EventEnvelope<EventPublisher>]) -> Result<(), PersistenceError> {
        if events.is_empty() {
            return Ok(());
        }

        for attempt in 0..=MAX_OPTIMISTIC_LOCK_RETRIES {
            let (mut list_view, view_context) = match self.list_repository.load_with_context(&self.view_id).await? {
                None => (
                    EventPublisherListView::default(),
                    ViewContext::new(self.view_id.clone(), 0),
                ),
                Some((view, context)) => (view, context),
            };

            let mut changed = false;
            for event in events {
                match &event.payload {
                    EventPublisherEvent::EventPublisherCreated { .. } => {
                        list_view.update(event);
                        changed = true;
                    }
                    EventPublisherEvent::EventPublisherDeleted { .. } => {
                        if list_view.remove(&event.aggregate_id).is_some() {
                            changed = true;
                        }
                    }
                    EventPublisherEvent::EventPublisherUpdated { .. }
                    | EventPublisherEvent::EventPublisherActivated { .. }
                    | EventPublisherEvent::EventPublisherDeactivated { .. } => {
                        if !list_view.has_healthy_entry(&event.aggregate_id) {
                            match self.publisher_repository.load(&event.aggregate_id).await {
                                Ok(Some(loaded)) if loaded.is_healthy_for(&event.aggregate_id) => {
                                    list_view.insert(event.aggregate_id.clone(), loaded);
                                }
                                Ok(Some(_) | None) => {
                                    warn!(
                                        publisher_id = %event.aggregate_id,
                                        "Skipping list view update for missing event publisher entry: healthy per-publisher view not found"
                                    );
                                    if list_view.remove(&event.aggregate_id).is_some() {
                                        changed = true;
                                    }
                                    continue;
                                }
                                Err(err) => {
                                    error!(
                                        publisher_id = %event.aggregate_id,
                                        error_category = persistence_error_category(&err),
                                        "Failed to load per-publisher view while recovering missing list entry"
                                    );
                                    if list_view.remove(&event.aggregate_id).is_some() {
                                        changed = true;
                                    }
                                    continue;
                                }
                            }
                        }

                        list_view.update(event);
                        changed = true;
                    }
                }
            }

            if !changed {
                return Ok(());
            }

            match self.list_repository.update_view(list_view, view_context).await {
                Ok(()) => {
                    debug!(
                        view_id = %self.view_id,
                        event_count = events.len(),
                        attempt,
                        "EventPublisherListQuery applied events to list view"
                    );
                    return Ok(());
                }
                Err(PersistenceError::OptimisticLockError) if attempt < MAX_OPTIMISTIC_LOCK_RETRIES => {
                    debug!(
                        view_id = %self.view_id,
                        attempt = attempt + 1,
                        max_retries = MAX_OPTIMISTIC_LOCK_RETRIES,
                        "EventPublisherListQuery encountered optimistic lock conflict; retrying"
                    );
                    tokio::task::yield_now().await;
                }
                Err(err) => return Err(err),
            }
        }

        unreachable!("retry loop returns on success or final error")
    }
}

#[async_trait]
impl Query<EventPublisher> for EventPublisherListQuery {
    async fn dispatch(&self, _aggregate_id: &str, events: &[EventEnvelope<EventPublisher>]) {
        debug!(
            view_id = %self.view_id,
            event_count = events.len(),
            "EventPublisherListQuery dispatching events"
        );
        if let Err(err) = self.apply_events(events).await {
            error!(
                view_id = %self.view_id,
                event_count = events.len(),
                error_category = persistence_error_category(&err),
                "EventPublisherListQuery failed to apply events to list view"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter, HttpPublisherConfig};
    use chrono::Utc;

    #[test]
    fn activated_event_updates_enabled_filter_config_and_timestamp_in_views() {
        let created_at = Utc::now();
        let activated_at = created_at + chrono::Duration::seconds(5);
        let initial_filter = EventPublisherFilter {
            types: vec!["test.initial".to_string()],
        };
        let updated_filter = EventPublisherFilter {
            types: vec!["test.updated".to_string()],
        };
        let initial_config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/v1".to_string(),
            headers: None,
        });
        let updated_config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/v2".to_string(),
            headers: None,
        });

        let mut list = EventPublisherListView::default();
        list.update(&EventEnvelope {
            aggregate_id: "pub-1".to_string(),
            sequence: 1,
            payload: EventPublisherEvent::EventPublisherCreated {
                id: "pub-1".to_string(),
                name: "Test".to_string(),
                description: None,
                enabled: false,
                filter: initial_filter,
                config: initial_config,
                occurred_at: created_at,
            },
            metadata: HashMap::new(),
        });
        list.update(&EventEnvelope {
            aggregate_id: "pub-1".to_string(),
            sequence: 2,
            payload: EventPublisherEvent::EventPublisherActivated {
                filter: updated_filter.clone(),
                config: updated_config.clone(),
                occurred_at: activated_at,
            },
            metadata: HashMap::new(),
        });

        let view = list.into_entries().next().expect("publisher entry").1;
        assert!(view.enabled);
        assert_eq!(view.filter, updated_filter);
        assert_eq!(view.config, Some(updated_config));
        assert_eq!(view.last_modified_at, activated_at);
    }

    #[test]
    fn non_created_events_do_not_fabricate_zombie_entries_in_list_view() {
        let now = Utc::now();
        let filter = EventPublisherFilter {
            types: vec!["test.zombie".to_string()],
        };
        let config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/v1".to_string(),
            headers: None,
        });

        let mut list = EventPublisherListView::default();

        for (sequence, payload) in [
            (
                2,
                EventPublisherEvent::EventPublisherUpdated {
                    name: "Orphan".to_string(),
                    description: None,
                    enabled: true,
                    filter: filter.clone(),
                    config: config.clone(),
                    occurred_at: now,
                },
            ),
            (
                3,
                EventPublisherEvent::EventPublisherActivated {
                    filter,
                    config,
                    occurred_at: now,
                },
            ),
            (4, EventPublisherEvent::EventPublisherDeactivated { occurred_at: now }),
        ] {
            list.update(&EventEnvelope {
                aggregate_id: "pub-missed-create".to_string(),
                sequence,
                payload,
                metadata: HashMap::new(),
            });
            assert_eq!(
                list.0.len(),
                0,
                "non-Created event (seq {sequence}) must not fabricate a zombie entry"
            );
        }

        // Pre-existing zombie entry (`Status::None`, empty `id`) is dropped rather than mutated.
        list.insert("pub-zombie".to_string(), EventPublisherView::default());
        list.update(&EventEnvelope {
            aggregate_id: "pub-zombie".to_string(),
            sequence: 5,
            payload: EventPublisherEvent::EventPublisherDeactivated { occurred_at: now },
            metadata: HashMap::new(),
        });
        assert!(list.0.is_empty());
    }

    #[tokio::test]
    async fn list_query_recovers_missing_entry_from_healthy_publisher_view() {
        use crate::application::views::event_publisher::Status;
        use shared_kernel::test_utils::in_memory::MemViewRepository;

        let created_at = Utc::now();
        let updated_at = created_at + chrono::Duration::seconds(10);
        let filter = EventPublisherFilter {
            types: vec!["test.recover".to_string()],
        };
        let config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/v1".to_string(),
            headers: None,
        });

        let pub_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherView,
            EventPublisher,
        >::default())));
        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherListView,
            EventPublisher,
        >::default())));

        // Seed only per-publisher view (simulating missed `Created` in list view).
        pub_repo
            .update_view(
                EventPublisherView {
                    id: "pub-recover".to_string(),
                    name: "Original".to_string(),
                    description: Some("Desc".to_string()),
                    enabled: true,
                    filter: filter.clone(),
                    config: Some(config.clone()),
                    view_status: Status::Configured,
                    created_at,
                    last_modified_at: created_at,
                },
                ViewContext::new("pub-recover".to_string(), 0),
            )
            .await
            .unwrap();

        let query = EventPublisherListQuery::new(list_repo.clone(), pub_repo, EVENT_PUBLISHER_LIST_VIEW_ID);
        query
            .dispatch(
                "pub-recover",
                &[EventEnvelope {
                    aggregate_id: "pub-recover".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherDeactivated {
                        occurred_at: updated_at,
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        let list = list_repo
            .load(EVENT_PUBLISHER_LIST_VIEW_ID)
            .await
            .unwrap()
            .expect("list view should be created upon recovery");
        let recovered = list
            .into_entries()
            .find(|(id, _)| id == "pub-recover")
            .expect("recovered entry should exist")
            .1;
        assert_eq!(recovered.id, "pub-recover");
        assert_eq!(recovered.name, "Original");
        assert_eq!(recovered.description.as_deref(), Some("Desc"));
        assert_eq!(recovered.view_status, Status::Configured);
        assert_eq!(recovered.created_at, created_at);
        assert_eq!(recovered.last_modified_at, updated_at);
        assert!(!recovered.enabled);
        assert_eq!(recovered.filter, filter);
        assert_eq!(recovered.config, Some(config));
    }

    #[tokio::test]
    async fn list_query_rejects_unhealthy_recovery_source_and_purges_zombie() {
        use crate::application::views::event_publisher::Status;
        use shared_kernel::test_utils::in_memory::MemViewRepository;

        let now = Utc::now();

        let pub_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherView,
            EventPublisher,
        >::default())));
        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherListView,
            EventPublisher,
        >::default())));

        pub_repo
            .update_view(
                EventPublisherView {
                    id: "pub-deleted".to_string(),
                    view_status: Status::None,
                    ..Default::default()
                },
                ViewContext::new("pub-deleted".to_string(), 0),
            )
            .await
            .unwrap();
        pub_repo
            .update_view(
                EventPublisherView {
                    id: "wrong-id".to_string(),
                    view_status: Status::Configured,
                    ..Default::default()
                },
                ViewContext::new("pub-mismatch".to_string(), 0),
            )
            .await
            .unwrap();

        let mut initial_list = EventPublisherListView::default();
        initial_list.insert("pub-deleted".to_string(), EventPublisherView::default());
        list_repo
            .update_view(
                initial_list,
                ViewContext::new(EVENT_PUBLISHER_LIST_VIEW_ID.to_string(), 0),
            )
            .await
            .unwrap();

        let query = EventPublisherListQuery::new(list_repo.clone(), pub_repo, EVENT_PUBLISHER_LIST_VIEW_ID);
        for id in ["pub-deleted", "pub-mismatch", "pub-missing"] {
            query
                .dispatch(
                    id,
                    &[EventEnvelope {
                        aggregate_id: id.to_string(),
                        sequence: 2,
                        payload: EventPublisherEvent::EventPublisherDeactivated { occurred_at: now },
                        metadata: HashMap::new(),
                    }],
                )
                .await;
        }

        let cleaned = list_repo.load(EVENT_PUBLISHER_LIST_VIEW_ID).await.unwrap().unwrap();
        assert_eq!(cleaned.into_entries().count(), 0);
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn list_query_logs_only_error_category_without_secrets_on_recovery_failure() {
        use shared_kernel::{cqrs_es::persist::ViewRepository, test_utils::in_memory::MemViewRepository};

        struct CorruptPubRepo;
        impl ViewRepository<EventPublisherView, EventPublisher> for CorruptPubRepo {
            fn load(
                &self,
                _view_id: &str,
            ) -> impl std::future::Future<Output = Result<Option<EventPublisherView>, PersistenceError>> {
                std::future::ready(Err(PersistenceError::DeserializationError(
                    "invalid type: string \"Bearer recovery-secret-token\", expected map".into(),
                )))
            }
            fn load_with_context(
                &self,
                _view_id: &str,
            ) -> impl std::future::Future<Output = Result<Option<(EventPublisherView, ViewContext)>, PersistenceError>>
            {
                std::future::ready(Ok(None))
            }
            fn update_view(
                &self,
                _view: EventPublisherView,
                _context: ViewContext,
            ) -> impl std::future::Future<Output = Result<(), PersistenceError>> {
                std::future::ready(Ok(()))
            }
        }

        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherListView,
            EventPublisher,
        >::default())));
        let corrupt_query = EventPublisherListQuery::new(
            list_repo.clone(),
            Arc::new(BoxedViewRepository::new(Box::new(CorruptPubRepo))),
            EVENT_PUBLISHER_LIST_VIEW_ID,
        );
        corrupt_query
            .dispatch(
                "pub-corrupt-rec",
                &[EventEnvelope {
                    aggregate_id: "pub-corrupt-rec".to_string(),
                    sequence: 2,
                    payload: EventPublisherEvent::EventPublisherDeactivated {
                        occurred_at: Utc::now(),
                    },
                    metadata: HashMap::new(),
                }],
            )
            .await;

        assert!(logs_contain("error_category=\"deserialization\""));
        assert!(!logs_contain("recovery-secret-token"));
        assert!(list_repo.load(EVENT_PUBLISHER_LIST_VIEW_ID).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn list_query_retries_optimistic_lock_conflicts_and_does_not_retry_other_errors() {
        use shared_kernel::{cqrs_es::persist::ViewRepository, test_utils::in_memory::MemViewRepository};
        use std::sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Mutex,
        };

        struct SharedConflictRepo {
            inner: Arc<MemViewRepository<EventPublisherListView, EventPublisher>>,
            updates: Arc<AtomicUsize>,
            conflicts_remaining: Arc<Mutex<usize>>,
            fail_with_connection: Arc<AtomicBool>,
        }

        impl ViewRepository<EventPublisherListView, EventPublisher> for SharedConflictRepo {
            async fn load(&self, view_id: &str) -> Result<Option<EventPublisherListView>, PersistenceError> {
                self.inner.load(view_id).await
            }

            async fn load_with_context(
                &self,
                view_id: &str,
            ) -> Result<Option<(EventPublisherListView, ViewContext)>, PersistenceError> {
                self.inner.load_with_context(view_id).await
            }

            async fn update_view(
                &self,
                view: EventPublisherListView,
                context: ViewContext,
            ) -> Result<(), PersistenceError> {
                self.updates.fetch_add(1, Ordering::SeqCst);
                if self.fail_with_connection.load(Ordering::SeqCst) {
                    return Err(PersistenceError::ConnectionError("db down".into()));
                }
                {
                    let mut remaining = self.conflicts_remaining.lock().unwrap();
                    if *remaining > 0 {
                        *remaining -= 1;
                        return Err(PersistenceError::OptimisticLockError);
                    }
                }
                self.inner.update_view(view, context).await
            }
        }

        let now = Utc::now();
        let filter = EventPublisherFilter {
            types: vec!["test.retry".to_string()],
        };
        let config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/v1".to_string(),
            headers: None,
        });

        let updates = Arc::new(AtomicUsize::new(0));
        let conflicts_remaining = Arc::new(Mutex::new(2usize));
        let fail_with_connection = Arc::new(AtomicBool::new(false));
        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(SharedConflictRepo {
            inner: Arc::new(MemViewRepository::default()),
            updates: Arc::clone(&updates),
            conflicts_remaining: Arc::clone(&conflicts_remaining),
            fail_with_connection: Arc::clone(&fail_with_connection),
        })));
        let pub_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherView,
            EventPublisher,
        >::default())));
        let query = EventPublisherListQuery::new(list_repo.clone(), pub_repo, EVENT_PUBLISHER_LIST_VIEW_ID);

        let created = EventEnvelope {
            aggregate_id: "pub-retry".to_string(),
            sequence: 1,
            payload: EventPublisherEvent::EventPublisherCreated {
                id: "pub-retry".to_string(),
                name: "Retryable".to_string(),
                description: None,
                enabled: true,
                filter: filter.clone(),
                config: config.clone(),
                occurred_at: now,
            },
            metadata: HashMap::new(),
        };

        // 1. Transient optimistic lock conflicts succeed after retrying.
        query.apply_events(std::slice::from_ref(&created)).await.unwrap();
        assert_eq!(updates.load(Ordering::SeqCst), 3);
        let saved = list_repo.load(EVENT_PUBLISHER_LIST_VIEW_ID).await.unwrap().unwrap();
        assert!(saved.has_healthy_entry("pub-retry"));

        // 2. Exhausting retries returns OptimisticLockError after MAX_OPTIMISTIC_LOCK_RETRIES + 1 attempts.
        updates.store(0, Ordering::SeqCst);
        *conflicts_remaining.lock().unwrap() = MAX_OPTIMISTIC_LOCK_RETRIES + 5;
        let err = query.apply_events(std::slice::from_ref(&created)).await.unwrap_err();
        assert!(matches!(err, PersistenceError::OptimisticLockError));
        assert_eq!(updates.load(Ordering::SeqCst), MAX_OPTIMISTIC_LOCK_RETRIES + 1);

        // 3. Non-optimistic errors fail immediately without retrying.
        updates.store(0, Ordering::SeqCst);
        fail_with_connection.store(true, Ordering::SeqCst);
        let err = query.apply_events(std::slice::from_ref(&created)).await.unwrap_err();
        assert!(matches!(err, PersistenceError::ConnectionError(_)));
        assert_eq!(updates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn list_query_handles_missed_create_update_delete_batch_without_zombie() {
        use shared_kernel::test_utils::in_memory::MemViewRepository;

        let now = Utc::now();
        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherListView,
            EventPublisher,
        >::default())));
        let pub_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherView,
            EventPublisher,
        >::default())));
        let query = EventPublisherListQuery::new(list_repo.clone(), pub_repo, EVENT_PUBLISHER_LIST_VIEW_ID);

        let batch = vec![
            EventEnvelope {
                aggregate_id: "pub-missed".to_string(),
                sequence: 2,
                payload: EventPublisherEvent::EventPublisherUpdated {
                    name: "Never Created".to_string(),
                    description: None,
                    enabled: true,
                    filter: EventPublisherFilter {
                        types: vec!["test.batch".to_string()],
                    },
                    config: EventPublisherConfig::Http(HttpPublisherConfig {
                        target_url: "https://example.test/v1".to_string(),
                        headers: None,
                    }),
                    occurred_at: now,
                },
                metadata: HashMap::new(),
            },
            EventEnvelope {
                aggregate_id: "pub-missed".to_string(),
                sequence: 3,
                payload: EventPublisherEvent::EventPublisherDeleted { occurred_at: now },
                metadata: HashMap::new(),
            },
        ];
        query.apply_events(&batch).await.unwrap();
        assert!(list_repo.load(EVENT_PUBLISHER_LIST_VIEW_ID).await.unwrap().is_none());
    }
}
