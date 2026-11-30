use crate::{
    application::{
        access,
        command::{EventPublishingCommand, EventPublishingCommandError},
        query::{EventPublishingQuery, EventPublishingQueryError},
        supervisor::EventPublisherSupervisor,
        views::{
            event_publisher::EventPublisherView, event_publisher_list::EVENT_PUBLISHER_LIST_VIEW_ID,
            EventPublisherViewRepositories, EventPublishingView,
        },
    },
    domain::event_publisher::aggregate::EventPublisher,
};
use shared_kernel::{
    application_service::ApplicationContext,
    async_trait,
    authorization::Caller,
    command_handler::{self, CommandHandler},
    view_repository::load_by_id,
};

#[derive(Clone)]
pub struct EventPublishingContext {
    pub event_publisher: CommandHandler<EventPublisher>,
    pub views: EventPublisherViewRepositories,
    pub supervisor: EventPublisherSupervisor,
}

impl EventPublishingContext {
    async fn load_event_publisher(&self, id: &str) -> Result<Option<EventPublisherView>, EventPublishingQueryError> {
        Ok(load_by_id(self.views.event_publisher.as_ref(), id)
            .await?
            .filter(|view| view.is_healthy_for(id)))
    }

    async fn event_publisher_by_id(&self, id: &str) -> Result<EventPublishingView, EventPublishingQueryError> {
        if let Some(view) = self.load_event_publisher(id).await? {
            Ok(EventPublishingView::EventPublisher(Box::new(view.redacted())))
        } else {
            Err(EventPublishingQueryError::NotFound(id.to_string()))
        }
    }
}

#[async_trait]
impl ApplicationContext for EventPublishingContext {
    type Command = EventPublishingCommand;
    type Query = EventPublishingQuery;
    type View = EventPublishingView;

    type CommandError = EventPublishingCommandError;
    type QueryError = EventPublishingQueryError;

    async fn handle_command(
        &self,
        aggregate_id: &str,
        command: Self::Command,
        caller: &Caller,
    ) -> Result<String, Self::CommandError> {
        match command {
            EventPublishingCommand::EventPublisher(command) => {
                command_handler::dispatch_with_caller(&self.event_publisher, aggregate_id, command, caller).await?;
            }
        }

        Ok(aggregate_id.to_string())
    }

    async fn handle_query(&self, query: Self::Query) -> Result<Self::View, Self::QueryError> {
        match query {
            EventPublishingQuery::GetEventPublisherById { id } => self.event_publisher_by_id(&id).await,
            EventPublishingQuery::GetEventPublisherList => {
                match self.views.event_publisher_list.load(EVENT_PUBLISHER_LIST_VIEW_ID).await {
                    Ok(Some(view)) => {
                        let mut items: Vec<_> = view
                            .into_entries()
                            .filter(|(id, v)| v.is_healthy_for(id))
                            .map(|(_, v)| v.redacted())
                            .collect();
                        items.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
                        Ok(EventPublishingView::EventPublisherList(items))
                    }
                    Ok(None) => Ok(EventPublishingView::EventPublisherList(vec![])),
                    Err(e) => Err(EventPublishingQueryError::PersistenceError(e)),
                }
            }
        }
    }

    fn command_operation_name(&self, command: &Self::Command) -> &'static str {
        access::command_operation_name(command)
    }

    fn query_resource_id(&self, query: &Self::Query) -> Option<String> {
        match query {
            EventPublishingQuery::GetEventPublisherById { id } => Some(id.clone()),
            EventPublishingQuery::GetEventPublisherList => None,
        }
    }

    fn query_operation_name(&self, query: &Self::Query) -> &'static str {
        access::query_operation_name(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        application::builder::EventPublishingContextBuilder,
        domain::event_publisher::{
            command::EventPublisherCommand,
            config::{EventPublisherConfig, EventPublisherFilter, HttpPublisherConfig, REDACTED_HEADER_VALUE},
            services::KnownEventTypes,
        },
    };
    use shared_kernel::{
        application_service::ApplicationContext,
        event_bus::{CloudEvent, EventBusHandle},
        test_utils::in_memory::InMemoryStore,
    };
    use std::{collections::BTreeMap, time::Duration};
    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn wait_for_request_count(mock_server: &MockServer, expected: usize, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(requests) = mock_server.received_requests().await {
                if requests.len() >= expected {
                    assert_eq!(
                        requests.len(),
                        expected,
                        "received more requests ({}) than expected ({expected})",
                        requests.len()
                    );
                    return;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {expected} request(s)"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn runtime_lifecycle_create_update_deactivate_activate_delete_and_redaction() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("authorization", "Bearer top-secret"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(64);
        let views = EventPublisherViewRepositories::from_factory(&InMemoryStore);

        let context = EventPublishingContextBuilder::new()
            .with_views(views.clone())
            .with_event_bus(event_bus.clone())
            .with_known_event_types(KnownEventTypes::with_event_types([
                "com.impierce.unicore.issuance.credential.issued",
            ]))
            .with_allow_local_network(true)
            .build(&InMemoryStore)
            .await
            .unwrap();

        let pub_id = "pub-1".to_string();
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer top-secret".to_string());

        // 1. Create active HTTP publisher
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::CreateEventPublisher {
                    id: pub_id.clone(),
                    name: "Live Webhook".to_string(),
                    description: Some("Initial description".to_string()),
                    enabled: true,
                    filter: EventPublisherFilter {
                        types: vec!["com.impierce.unicore.issuance.credential.issued".to_string()],
                    },
                    config: EventPublisherConfig::Http(HttpPublisherConfig {
                        target_url: format!("{}/hook", mock_server.uri()),
                        headers: Some(headers),
                    }),
                }
                .into(),
                &Caller::Internal,
            )
            .await
            .unwrap();

        assert_eq!(context.supervisor.active_count(), 1);
        assert!(context.supervisor.is_active(&pub_id));

        // Query returns redacted header value
        let EventPublishingView::EventPublisher(view) = context
            .handle_query(EventPublishingQuery::GetEventPublisherById { id: pub_id.clone() })
            .await
            .unwrap()
        else {
            panic!("expected single publisher view");
        };
        let Some(EventPublisherConfig::Http(redacted_http)) = view.config else {
            panic!("expected HTTP config");
        };
        assert_eq!(
            redacted_http
                .headers
                .as_ref()
                .unwrap()
                .get("authorization")
                .map(String::as_str),
            Some(REDACTED_HEADER_VALUE)
        );

        // Publish matching event -> delivered immediately
        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        wait_for_request_count(&mock_server, 1, Duration::from_secs(2)).await;

        // 2. Deactivate publisher -> stops worker immediately
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::DeactivateEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(!context.supervisor.is_active(&pub_id));

        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(mock_server.received_requests().await.unwrap().len(), 1);

        // 3. Reactivate publisher -> starts worker immediately with preserved secret header
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::ActivateEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(context.supervisor.is_active(&pub_id));

        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        wait_for_request_count(&mock_server, 2, Duration::from_secs(2)).await;
        mock_server.verify().await;

        // 4. Startup hydration from existing views starts active workers
        let restarted_context = EventPublishingContextBuilder::new()
            .with_views(views)
            .with_event_bus(event_bus)
            .with_allow_local_network(true)
            .build(&InMemoryStore)
            .await
            .unwrap();
        assert_eq!(restarted_context.supervisor.active_count(), 1);
        assert!(restarted_context.supervisor.is_active(&pub_id));
        drop(restarted_context);

        // 5. Delete publisher -> stops worker and removes from list
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::DeleteEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert_eq!(context.supervisor.active_count(), 0);
        assert!(matches!(
            context
                .handle_query(EventPublishingQuery::GetEventPublisherById { id: pub_id })
                .await,
            Err(EventPublishingQueryError::NotFound(_))
        ));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn inactive_publisher_activates_after_restart_and_after_update_while_paused() {
        use crate::domain::event_publisher::event::EventPublisherEvent;
        use chrono::Utc;
        use shared_kernel::cqrs_es::{EventEnvelope, Query as _};

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1"))
            .and(header("authorization", "Bearer secret-paused"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2"))
            .and(header("authorization", "Bearer secret-paused"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let event_bus = EventBusHandle::new(64);
        let views = EventPublisherViewRepositories::from_factory(&InMemoryStore);

        let context = EventPublishingContextBuilder::new()
            .with_views(views.clone())
            .with_event_bus(event_bus.clone())
            .with_known_event_types(KnownEventTypes::with_event_types([
                "com.impierce.unicore.issuance.credential.issued",
            ]))
            .with_allow_local_network(true)
            .build(&InMemoryStore)
            .await
            .unwrap();

        let pub_id = "pub-paused".to_string();
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret-paused".to_string());
        let filter = EventPublisherFilter {
            types: vec!["com.impierce.unicore.issuance.credential.issued".to_string()],
        };
        let v1_config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: format!("{}/v1", mock_server.uri()),
            headers: Some(headers),
        });

        // 1. Create publisher initially disabled
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::CreateEventPublisher {
                    id: pub_id.clone(),
                    name: "Paused Webhook".to_string(),
                    description: None,
                    enabled: false,
                    filter: filter.clone(),
                    config: v1_config.clone(),
                }
                .into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert_eq!(context.supervisor.active_count(), 0);

        let activated_envelope = EventEnvelope {
            aggregate_id: pub_id.clone(),
            sequence: 2,
            payload: EventPublisherEvent::EventPublisherActivated {
                filter,
                config: v1_config,
                occurred_at: Utc::now(),
            },
            metadata: std::collections::HashMap::new(),
        };

        // 2. Simulated restart: hydrate inactive view into a fresh supervisor, then dispatch Activated
        let hydrated_supervisor = EventPublisherSupervisor::new(event_bus.clone()).with_allow_local_network(true);
        let list_view = views
            .event_publisher_list
            .load(EVENT_PUBLISHER_LIST_VIEW_ID)
            .await
            .unwrap()
            .unwrap();
        hydrated_supervisor.hydrate_from_views(list_view.into_values());
        assert_eq!(hydrated_supervisor.active_count(), 0);

        hydrated_supervisor
            .dispatch(&pub_id, std::slice::from_ref(&activated_envelope))
            .await;
        assert!(hydrated_supervisor.is_active(&pub_id));
        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        wait_for_request_count(&mock_server, 1, Duration::from_secs(2)).await;
        drop(hydrated_supervisor);

        // 3. Activate via command on original context -> delivers to /v1
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::ActivateEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(context.supervisor.is_active(&pub_id));

        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        wait_for_request_count(&mock_server, 2, Duration::from_secs(2)).await;

        // 4. Deactivate, update target_url to /v2 while paused, then activate -> delivers to /v2
        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::DeactivateEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(!context.supervisor.is_active(&pub_id));

        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::UpdateEventPublisher {
                    name: None,
                    description: None,
                    filter: None,
                    config: Some(EventPublisherConfig::Http(HttpPublisherConfig {
                        target_url: format!("{}/v2", mock_server.uri()),
                        headers: None,
                    })),
                }
                .into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(!context.supervisor.is_active(&pub_id));

        context
            .handle_command(
                &pub_id,
                EventPublisherCommand::ActivateEventPublisher.into(),
                &Caller::Internal,
            )
            .await
            .unwrap();
        assert!(context.supervisor.is_active(&pub_id));

        event_bus.publish(CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        ));
        wait_for_request_count(&mock_server, 3, Duration::from_secs(2)).await;

        mock_server.verify().await;
    }

    #[tokio::test]
    async fn query_by_id_and_list_both_ignore_mismatched_id_views() {
        use crate::application::views::{event_publisher::Status, event_publisher_list::EventPublisherListView};
        use shared_kernel::cqrs_es::persist::ViewContext;

        let views = EventPublisherViewRepositories::from_factory(&InMemoryStore);
        let corrupt = EventPublisherView {
            id: "wrong-id".to_string(),
            name: "Corrupt".to_string(),
            enabled: true,
            view_status: Status::Configured,
            ..Default::default()
        };
        views
            .event_publisher
            .update_view(corrupt.clone(), ViewContext::new("pub-corrupt".to_string(), 0))
            .await
            .unwrap();
        let mut list = EventPublisherListView::default();
        list.insert("pub-corrupt".to_string(), corrupt);
        views
            .event_publisher_list
            .update_view(list, ViewContext::new(EVENT_PUBLISHER_LIST_VIEW_ID.to_string(), 0))
            .await
            .unwrap();

        let context = EventPublishingContextBuilder::new()
            .with_views(views)
            .with_event_bus(EventBusHandle::new(16))
            .build(&InMemoryStore)
            .await
            .unwrap();

        assert!(matches!(
            context
                .handle_query(EventPublishingQuery::GetEventPublisherById {
                    id: "pub-corrupt".to_string(),
                })
                .await,
            Err(EventPublishingQueryError::NotFound(_))
        ));

        let EventPublishingView::EventPublisherList(items) = context
            .handle_query(EventPublishingQuery::GetEventPublisherList)
            .await
            .unwrap()
        else {
            panic!("expected list view");
        };
        assert_eq!(items.len(), 0);
    }
}
