use crate::event_verification::{EventVerificationError, EventVerificationReport, EventVerifier, RawStoredEvent};
use crate::{AggregateHandler, CqrsComponentBuilder};
use agent_shared::{application_state::Command, config::config};
use async_trait::async_trait;
use cqrs_es::CqrsFramework;
use cqrs_es::{Aggregate, Query, View};
use mongo_es::{default_mongo_client, Client, MongoEventRepository, MongoViewRepository};
use mongodb::bson::{self, doc, oid::ObjectId, Document};
use mongodb::options::FindOptions;
use shared_kernel::event_bus::{
    CloudEvent, EventBusError, EventFilter, EventHistoryReader, EventSource, EventSourceStream, HistoryAscendingResult,
    HistoryPosition, Position, ResumeAfter, SourceEvent, StoredEvent, SubscribePosition,
};
use shared_kernel::integration_event::EventProjector;
use shared_kernel::{
    command_handler::{CommandHandler, CommandHandlerFactory},
    streaming_event_store::{StreamingEventStore, REPLAY_BUFFER_EVENTS},
    view_repository::{BoxedViewRepository, DynViewRepository, ViewRepositoryFactory},
};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use tokio_stream::StreamExt;

impl<A> AggregateHandler<A, StreamingEventStore<MongoEventRepository, A>>
where
    A: Aggregate,
{
    async fn new(client: Client, services: A::Services) -> Self {
        let replay = new_event_repository(client.clone())
            .await
            .with_streaming_channel_size(REPLAY_BUFFER_EVENTS);
        let store = StreamingEventStore::new(new_event_repository(client).await, replay);
        Self {
            cqrs: CqrsFramework::new(store, vec![], services),
        }
    }
}

/// Builds the event repository, retrying while MongoDB is still coming up.
///
/// A deployment scheduled alongside its database would otherwise panic before MongoDB accepts
/// connections. A genuine misconfiguration still panics, once the retries are exhausted.
async fn new_event_repository(client: Client) -> MongoEventRepository {
    const MAX_ATTEMPTS: u32 = 5;

    let mut backoff = std::time::Duration::from_millis(500);
    let mut attempt = 1;
    loop {
        match MongoEventRepository::new(client.clone()).await {
            Ok(repository) => return repository,
            Err(error) => {
                assert!(
                    attempt < MAX_ATTEMPTS,
                    "Failed to create MongoEventRepository after {MAX_ATTEMPTS} attempts: {error:?}"
                );
                tracing::warn!(
                    "Failed to create MongoEventRepository (attempt {attempt}), retrying in {backoff:?}: {error:?}"
                );
                tokio::time::sleep(backoff).await;
                backoff *= 2;
                attempt += 1;
            }
        }
    }
}

pub struct MongoDB {
    pub client: Client,
}

impl MongoDB {
    pub async fn new() -> Self {
        let connection_string = config().event_store.connection_string.clone().expect(
            "Missing config parameter `event_store.connection_string` or `UNICORE__EVENT_STORE__CONNECTION_STRING`",
        );
        let client = default_mongo_client(&connection_string).await;
        Self { client }
    }
    // TODO: Run [Client::shutdown] during graceful shutdown to close all open connections.

    /// Verifies all persisted events, one at a time as they are read: the event store can be far
    /// larger than the memory available to the agent.
    pub async fn verify_events_with(
        &self,
        verifiers: &[EventVerifier],
    ) -> Result<EventVerificationReport, EventVerificationError> {
        #[derive(serde::Deserialize)]
        struct RawStoredEventDocument {
            aggregate_type: String,
            aggregate_id: String,
            sequence: i64,
            event_type: String,
            event_version: String,
            payload: serde_json::Value,
        }

        impl From<RawStoredEventDocument> for RawStoredEvent {
            fn from(event: RawStoredEventDocument) -> Self {
                Self {
                    aggregate_type: event.aggregate_type,
                    aggregate_id: event.aggregate_id,
                    sequence: event.sequence,
                    event_type: event.event_type,
                    event_version: event.event_version,
                    payload: event.payload,
                }
            }
        }

        let Some(database) = self.client.default_database() else {
            return Err(EventVerificationError::MissingMongoDefaultDatabase);
        };

        let collection = database.collection::<Document>("events");
        let options = FindOptions::builder()
            .sort(doc! { "aggregate_type": 1, "aggregate_id": 1, "sequence": 1 })
            .build();

        let mut cursor = collection.find(doc! {}).with_options(options).await?;
        let mut report = EventVerificationReport::default();

        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            let event: RawStoredEventDocument = bson::from_document(document)?;
            report.verify(event.into(), verifiers);
        }

        Ok(report)
    }
}

impl CqrsComponentBuilder for MongoDB {
    async fn commands_and_queries<V: View<A> + 'static, A: Aggregate + 'static, AV: View<A> + 'static>(
        &self,
        services: A::Services,
        queries: Vec<Box<dyn Query<A>>>,
    ) -> (
        Arc<dyn Command<A> + Send + Sync>,
        Arc<dyn DynViewRepository<V, A>>,
        Arc<dyn DynViewRepository<AV, A>>,
    )
    where
        <A as Aggregate>::Command: Send + Sync,
    {
        let all_aggregates_name = format!("all_{}s", A::TYPE);

        // Initialize the MongoDB repositories.
        let aggregate: Arc<MongoViewRepository<V, A>> =
            Arc::new(MongoViewRepository::new(A::TYPE, self.client.clone()));
        let all_aggregates: Arc<MongoViewRepository<AV, A>> =
            Arc::new(MongoViewRepository::new(&all_aggregates_name, self.client.clone()));

        (
            Arc::new(
                AggregateHandler::new(self.client.clone(), services)
                    .await
                    .with_parameters(aggregate.clone(), all_aggregates.clone(), queries, &all_aggregates_name),
            ),
            aggregate,
            all_aggregates,
        )
    }
}

impl ViewRepositoryFactory for MongoDB {
    fn create_view_repository<V, A>(&self, name: &str) -> BoxedViewRepository<V, A>
    where
        V: View<A> + Clone + 'static,
        A: Aggregate + 'static,
    {
        BoxedViewRepository::new(Box::new(MongoViewRepository::new(name, self.client.clone())))
    }
}

impl CommandHandlerFactory for MongoDB {
    type Error = std::convert::Infallible;

    fn create_handler<A>(
        &self,
        services: A::Services,
        queries: Vec<Box<dyn Query<A>>>,
    ) -> impl Future<Output = Result<CommandHandler<A>, Self::Error>> + Send
    where
        A: Aggregate + 'static,
        <A as Aggregate>::Command: Send,
    {
        let client = self.client.clone();
        async move {
            let replay = new_event_repository(client.clone())
                .await
                .with_streaming_channel_size(REPLAY_BUFFER_EVENTS);
            let store = StreamingEventStore::new(new_event_repository(client).await, replay);
            Ok(Arc::new(CqrsFramework::new(store, queries, services)) as CommandHandler<A>)
        }
    }
}

/// Projects a raw MongoDB BSON document from the `events` collection into a [`CloudEvent`]
/// using the registered [`EventProjector`]s.
///
/// Returns `None` if the document's `aggregate_type` has no registered integration event projector,
/// if the domain event variant does not map to a public integration event, or if the BSON document
/// is malformed.
#[must_use]
pub fn document_to_cloud_event(document: &bson::Document, projectors: &[EventProjector]) -> Option<CloudEvent> {
    let aggregate_type = document.get_str("aggregate_type").ok()?;
    let projector = projectors.iter().find(|p| p.aggregate_type() == aggregate_type)?;
    let aggregate_id = document.get_str("aggregate_id").ok()?;
    let sequence = usize::try_from(document.get_i64("sequence").ok()?).ok()?;
    let payload_bson = document.get("payload")?;
    let payload: serde_json::Value = bson::from_bson(payload_bson.clone()).ok()?;
    let metadata: HashMap<String, String> = document
        .get_document("metadata")
        .ok()
        .and_then(|doc| bson::from_bson(bson::Bson::Document(doc.clone())).ok())
        .unwrap_or_default();

    projector.project(aggregate_id, sequence, payload, metadata)
}

/// An [`EventSource`] and [`EventHistoryReader`] implementation for MongoDB using change streams.
#[derive(Clone)]
pub struct MongoEventSource {
    client: Client,
    initialized: Arc<tokio::sync::OnceCell<()>>,
    projectors: Arc<std::sync::RwLock<Vec<EventProjector>>>,
}

impl MongoEventSource {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            initialized: Arc::new(tokio::sync::OnceCell::new()),
            projectors: Arc::new(std::sync::RwLock::new(Vec::new())),
        }
    }

    /// Configures the initial set of [`EventProjector`]s applied to stored [`cqrs_es::EventEnvelope`]s.
    #[must_use]
    pub fn with_projectors(self, projectors: &[EventProjector]) -> Self {
        self.register_projectors(projectors);
        self
    }

    /// Registers additional [`EventProjector`]s (e.g., from extension bounded contexts).
    pub fn register_projectors(&self, projectors: &[EventProjector]) {
        let mut guard = match self.projectors.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.extend_from_slice(projectors);
    }

    fn convert_document(&self, document: &bson::Document) -> Option<CloudEvent> {
        let guard = match self.projectors.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        document_to_cloud_event(document, &guard)
    }

    /// The `events` collection, created with its index on first use.
    async fn events_collection(&self) -> Result<mongodb::Collection<Document>, EventBusError> {
        let database = self
            .client
            .default_database()
            .ok_or_else(|| EventBusError::Source("No default database configured on MongoDB client".to_string()))?;
        self.ensure_initialized(&database).await;
        Ok(database.collection::<Document>("events"))
    }

    /// Creates the `events` collection and the index backing `aggregate_type` catch-up queries, once per process.
    ///
    /// `mongo-es` indexes only `{aggregate_id, sequence}` and `{aggregate_id, current_snapshot}`,
    /// leaving the reader's `aggregate_type` filter with nothing to use.
    async fn ensure_initialized(&self, database: &mongodb::Database) {
        self.initialized
            .get_or_init(|| async {
                // Errors when the collection already exists, which is the steady state.
                let _ = database.create_collection("events").await;

                // Spawned, not awaited: `createIndexes` returns only once the build completes, and
                // this runs inside the SSE request path. Queries run unindexed until it lands.
                let collection = database.collection::<bson::Document>("events");
                tokio::spawn(async move {
                    if let Err(error) = collection
                        .create_index(
                            mongodb::IndexModel::builder()
                                .keys(doc! { "aggregate_type": 1, "_id": 1 })
                                .build(),
                        )
                        .await
                    {
                        tracing::warn!(
                            "Failed to create the events index; queries filtering on `aggregate_type` remain unindexed: {error}"
                        );
                    }
                });
            })
            .await;
    }
}

#[async_trait]
impl EventSource for MongoEventSource {
    /// Opens a change-stream listener on the MongoDB `events` collection.
    ///
    /// Supports resuming from a specific position when `SubscribePosition::From` contains a valid serialized BSON [`ResumeToken`].
    async fn open(&self, from: SubscribePosition) -> Result<EventSourceStream, EventBusError> {
        let database = self
            .client
            .default_database()
            .ok_or_else(|| EventBusError::Source("No default database configured on MongoDB client".to_string()))?;

        self.ensure_initialized(&database).await;
        let collection = database.collection::<bson::Document>("events");

        let mut options = mongodb::options::ChangeStreamOptions::default();
        if let SubscribePosition::From(ref pos) = from {
            // Reconnect using the serialized BSON ResumeToken so MongoDB replays all changes
            // starting immediately after the last successfully acknowledged event.
            //
            // Reported rather than ignored: falling through to a live stream would silently skip
            // every event since the checkpoint.
            let resume_token = bson::from_slice::<mongodb::change_stream::event::ResumeToken>(&pos.0)
                .map_err(|_| EventBusError::UnsupportedPosition)?;
            options.resume_after = Some(resume_token);
        }

        let change_stream = collection
            .watch()
            .with_options(options)
            .await
            .map_err(|error| EventBusError::Source(error.to_string()))?;

        let source = self.clone();
        let stream = change_stream.filter_map(move |change_result| match change_result {
            Ok(change) => {
                let Some(document) = change.full_document else {
                    tracing::warn!("Change stream event missing full_document");
                    return None;
                };

                let position = bson::to_vec(&change.id).ok().map(Position);
                // Unmapped internal domain events return `None` here; `position` advances on the next
                // projected integration event (any unmapped events re-scanned on reconnect remain no-ops).
                let cloud_event = source.convert_document(&document)?;
                Some(Ok(SourceEvent::new(cloud_event, position)))
            }
            Err(error) => Some(Err(EventBusError::Source(error.to_string()))),
        });

        Ok(Box::pin(stream))
    }
}

/// Hard ceiling on documents read from MongoDB for a single catch-up query.
///
/// `event_types`, `since` and `until` are applied in Rust after reading, so without this cap a
/// highly selective filter degrades into a full scan.
const MAX_DOCUMENTS_EXAMINED: usize = 10_000;

/// Narrows the registered [`EventProjector`]s to the `aggregate_type` values whose integration
/// event `source` matches `filter.sources`.
fn matching_aggregate_types(projectors: &[EventProjector], filter: &EventFilter) -> Vec<&'static str> {
    projectors
        .iter()
        .filter(|projector| filter.matches_source(projector.source()))
        .map(EventProjector::aggregate_type)
        .collect()
}

/// The stored document of the event `event_id`, an id of the form `{aggregate_type}:{aggregate_id}:{sequence}`, or
/// `None` if the id isn't of that form or no such event is stored.
async fn event_document(
    collection: &mongodb::Collection<Document>,
    event_id: &str,
) -> Result<Option<Document>, EventBusError> {
    let Some((aggregate_type, rest)) = event_id.split_once(':') else {
        return Ok(None);
    };
    let Some((aggregate_id, sequence)) = rest.rsplit_once(':') else {
        return Ok(None);
    };
    let Ok(sequence) = sequence.parse::<i64>() else {
        return Ok(None);
    };
    collection
        .find_one(doc! {
            "aggregate_type": aggregate_type,
            "aggregate_id": aggregate_id,
            "sequence": sequence,
        })
        .await
        .map_err(|error| EventBusError::Source(error.to_string()))
}

/// The `_id` a [`HistoryPosition`] of this reader names.
fn object_id(position: &HistoryPosition) -> Result<ObjectId, EventBusError> {
    let bytes = position
        .as_bytes()
        .try_into()
        .map_err(|_| EventBusError::UnsupportedPosition)?;
    Ok(ObjectId::from_bytes(bytes))
}

#[async_trait]
impl EventHistoryReader for MongoEventSource {
    /// A [`HistoryPosition`] here is a document's `_id`, an `ObjectId` the writing instance generates. It carries the
    /// second the event was stored. With several instances writing, `_id` order is only roughly store order, so a
    /// resume can skip an event another instance stored at about the same moment; resuming after an event id can too.
    async fn history_ascending(
        &self,
        filter: &EventFilter,
        resume: Option<&ResumeAfter>,
        limit: Option<usize>,
    ) -> Result<HistoryAscendingResult, EventBusError> {
        let collection = self.events_collection().await?;

        let mut gap_detected = false;
        let mut truncated = false;
        let mut resume_after: Option<HistoryPosition> = None;
        let mut target_object_id: Option<ObjectId> = None;

        let mut base_query = doc! {};
        let (has_projectors, registered_aggregate_types): (bool, Vec<&str>) = {
            let guard = match self.projectors.read() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            (!guard.is_empty(), matching_aggregate_types(&guard, filter))
        };
        if has_projectors {
            base_query.insert("aggregate_type", doc! { "$in": registered_aggregate_types });
        }
        if let Some(ref target_subject) = filter.subject {
            base_query.insert("aggregate_id", target_subject);
        }

        // 1. Resolve the resume point to a MongoDB _id (ObjectId), after which events follow in exact chronological
        // order via `{ _id: { $gt: target_id } }`. An event id is "aggregate_type:aggregate_id:sequence".
        match resume {
            Some(ResumeAfter::Position(position)) => target_object_id = Some(object_id(position)?),
            Some(ResumeAfter::Event(last_id)) => {
                target_object_id = event_document(&collection, last_id)
                    .await?
                    .and_then(|document| document.get_object_id("_id").ok());
                // If the specified event cannot be found in MongoDB, signal gap_detected to warn the subscriber.
                if target_object_id.is_none() {
                    gap_detected = true;
                }
            }
            None => {}
        }

        let mut events = Vec::new();

        if limit == Some(0) {
            return Ok(HistoryAscendingResult {
                events,
                gap_detected,
                truncated,
                resume_after,
            });
        }

        if let Some(target_id) = target_object_id {
            // Case A: Resume from target_id: scan index in ascending order for matching documents created after target_id.
            let mut query = base_query;
            query.insert("_id", doc! { "$gt": target_id });

            let scan_limit = MAX_DOCUMENTS_EXAMINED;
            let find_options = FindOptions::builder()
                .sort(doc! { "_id": 1 })
                .limit(scan_limit as i64)
                .build();

            let mut cursor = collection
                .find(query)
                .with_options(find_options)
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?;

            let mut examined = 0usize;
            let mut last_examined_id: Option<ObjectId> = None;
            let mut last_returned_id: Option<ObjectId> = None;
            let mut stopped_on_limit = false;
            while cursor
                .advance()
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?
            {
                examined += 1;
                let document = cursor
                    .deserialize_current()
                    .map_err(|error| EventBusError::Source(error.to_string()))?;
                // `_id` is what a position names; a document without an `ObjectId` one can't be resumed after.
                let document_id = document
                    .get_object_id("_id")
                    .map_err(|error| EventBusError::Source(error.to_string()))?;

                if let Some(cloud_event) = self.convert_document(&document) {
                    if filter.matches(&cloud_event) {
                        // One more match than `limit` shows the catch-up stops short; it is left for the next one.
                        if limit.is_some_and(|max_limit| events.len() == max_limit) {
                            stopped_on_limit = true;
                            break;
                        }
                        events.push(cloud_event);
                        last_returned_id = Some(document_id);
                    }
                }
                // Also a document that fails to convert: the scan has to move past it.
                last_examined_id = Some(document_id);
            }

            truncated = stopped_on_limit || examined >= scan_limit;
            if truncated {
                // After the last event returned when the limit stopped the scan, else after the last one examined.
                let resume_id = if stopped_on_limit {
                    last_returned_id
                } else {
                    last_examined_id
                };
                resume_after = resume_id.map(|id| HistoryPosition::new(id.bytes().to_vec()));
            }
        } else if let Some(max_limit) = limit {
            // Case B: No resume point, or one not found, but a limit is requested. Fetch the latest matching documents using descending sort,
            // then reverse the resulting vector so the consumer receives them in ascending (chronological) order.
            let scan_limit = MAX_DOCUMENTS_EXAMINED;
            let find_options = FindOptions::builder()
                .sort(doc! { "_id": -1 })
                .limit(scan_limit as i64)
                .build();

            let mut cursor = collection
                .find(base_query)
                .with_options(find_options)
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?;

            let mut examined = 0usize;
            while cursor
                .advance()
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?
            {
                examined += 1;
                let document = cursor
                    .deserialize_current()
                    .map_err(|error| EventBusError::Source(error.to_string()))?;
                if let Some(cloud_event) = self.convert_document(&document) {
                    if filter.matches(&cloud_event) {
                        events.push(cloud_event);
                        if events.len() >= max_limit {
                            break;
                        }
                    }
                }
            }

            // A short result is only a gap when the bounded scan is what cut it short.
            if events.len() < max_limit && examined >= scan_limit {
                truncated = true;
            }

            events.reverse();
        } else {
            // Case C: Unbounded query without a resume point: scan matching documents in natural chronological order.
            let find_options = FindOptions::builder()
                .sort(doc! { "_id": 1 })
                .limit(MAX_DOCUMENTS_EXAMINED as i64)
                .build();

            let mut cursor = collection
                .find(base_query)
                .with_options(find_options)
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?;

            let mut examined = 0usize;
            while cursor
                .advance()
                .await
                .map_err(|error| EventBusError::Source(error.to_string()))?
            {
                examined += 1;
                let document = cursor
                    .deserialize_current()
                    .map_err(|error| EventBusError::Source(error.to_string()))?;
                if let Some(cloud_event) = self.convert_document(&document) {
                    if filter.matches(&cloud_event) {
                        events.push(cloud_event);
                    }
                }
            }

            if examined >= MAX_DOCUMENTS_EXAMINED {
                truncated = true;
            }
        }

        Ok(HistoryAscendingResult {
            events,
            gap_detected,
            truncated,
            resume_after,
        })
    }

    /// A found document is `None` and logged with the event ID when it has no `ObjectId` `_id` (no position, as
    /// [`EventHistoryReader::history_ascending`] treats it as a gap; an error) or doesn't convert to an integration
    /// event (a warning). Callers can't tell either from an unknown event, so the answer doesn't depend on whether
    /// they may receive it.
    async fn event(&self, event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
        let collection = self.events_collection().await?;
        let Some(document) = event_document(&collection, event_id).await? else {
            return Ok(None);
        };
        let document_id = match document.get_object_id("_id") {
            Ok(document_id) => document_id,
            Err(error) => {
                tracing::error!(event_id, %error, "Stored event has no ObjectId _id, so it has no position");
                return Ok(None);
            }
        };
        let Some(event) = self.convert_document(&document) else {
            tracing::warn!(
                event_id,
                "Stored event doesn't convert to an integration event; answered like an unknown one"
            );
            return Ok(None);
        };
        Ok(Some(StoredEvent {
            event,
            position: HistoryPosition::new(document_id.bytes().to_vec()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cqrs_es::{event_sink::EventSink, DomainEvent, EventEnvelope};
    use serde::{Deserialize, Serialize};
    use shared_kernel::integration_event::{IntegrationEvent, ProjectIntegrationEvent};
    use std::{convert::Infallible, error::Error, fmt};

    #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
    enum TestEvent {
        Created { id: String },
        InternalOnly,
    }

    impl DomainEvent for TestEvent {
        fn event_type(&self) -> String {
            match self {
                Self::Created { .. } => "Created".to_string(),
                Self::InternalOnly => "InternalOnly".to_string(),
            }
        }

        fn event_version(&self) -> String {
            "1".to_string()
        }
    }

    #[derive(Debug)]
    struct TestError;

    impl fmt::Display for TestError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "test error")
        }
    }

    impl Error for TestError {}

    #[derive(Default, Deserialize, Serialize)]
    struct TestAggregate;

    impl Aggregate for TestAggregate {
        const TYPE: &'static str = "template";

        type Command = Infallible;
        type Event = TestEvent;
        type Error = TestError;
        type Services = ();

        async fn handle(
            &mut self,
            command: Self::Command,
            _service: &Self::Services,
            _sink: &EventSink<Self>,
        ) -> Result<(), Self::Error> {
            match command {}
        }

        fn apply(&mut self, _event: Self::Event) {}
    }

    #[derive(Serialize)]
    struct TestIntegrationEvent {
        id: String,
    }

    impl IntegrationEvent for TestIntegrationEvent {
        const SOURCE: &'static str = "/services/template";
        const DOCS: shared_kernel::IntegrationEventGroupDoc = shared_kernel::IntegrationEventGroupDoc {
            name: "TestIntegrationEvent",
            source: "/services/template",
            description: "Test integration event.",
            variants: &[],
        };

        fn event_type(&self) -> &'static str {
            "com.impierce.unicore.template.created"
        }

        fn subject(&self) -> Option<String> {
            Some(self.id.clone())
        }
    }

    impl ProjectIntegrationEvent for TestAggregate {
        type IntegrationEvent = TestIntegrationEvent;

        fn project_integration_event(envelope: &EventEnvelope<Self>) -> Option<CloudEvent> {
            match &envelope.payload {
                TestEvent::Created { id } => TestIntegrationEvent { id: id.clone() }
                    .into_projected_cloud_event(envelope)
                    .ok(),
                TestEvent::InternalOnly => None,
            }
        }
    }

    #[derive(Default, Deserialize, Serialize)]
    struct OfferTestAggregate;

    impl Aggregate for OfferTestAggregate {
        const TYPE: &'static str = "offer";

        type Command = Infallible;
        type Event = TestEvent;
        type Error = TestError;
        type Services = ();

        async fn handle(
            &mut self,
            command: Self::Command,
            _service: &Self::Services,
            _sink: &EventSink<Self>,
        ) -> Result<(), Self::Error> {
            match command {}
        }

        fn apply(&mut self, _event: Self::Event) {}
    }

    #[derive(Serialize)]
    struct OfferTestIntegrationEvent;

    impl IntegrationEvent for OfferTestIntegrationEvent {
        const SOURCE: &'static str = "/services/issuance";
        const DOCS: shared_kernel::IntegrationEventGroupDoc = shared_kernel::IntegrationEventGroupDoc {
            name: "OfferTestIntegrationEvent",
            source: "/services/issuance",
            description: "Offer test integration event.",
            variants: &[],
        };

        fn event_type(&self) -> &'static str {
            "com.impierce.unicore.issuance.credential.offered"
        }

        fn subject(&self) -> Option<String> {
            None
        }
    }

    impl ProjectIntegrationEvent for OfferTestAggregate {
        type IntegrationEvent = OfferTestIntegrationEvent;

        fn project_integration_event(_envelope: &EventEnvelope<Self>) -> Option<CloudEvent> {
            None
        }
    }

    const PROJECTORS: &[EventProjector] = &[
        EventProjector::for_aggregate::<TestAggregate>(),
        EventProjector::for_aggregate::<OfferTestAggregate>(),
    ];

    #[test]
    fn a_position_another_store_gave_is_unsupported() {
        let in_memory_like = HistoryPosition::new(vec![0; 16]);

        assert!(matches!(
            object_id(&in_memory_like),
            Err(EventBusError::UnsupportedPosition)
        ));
    }

    /// Against MongoDB in Docker: the off-by-one of a limit only shows on a real cursor.
    /// A reader of a MongoDB in Docker holding one `Created` event for each of the templates `template_ids`, in
    /// order. The container lives as long as the returned handle.
    #[cfg(feature = "docker-tests")]
    async fn reader_with_templates(
        template_ids: &[&str],
    ) -> (
        testcontainers_modules::testcontainers::ContainerAsync<testcontainers_modules::testcontainers::GenericImage>,
        MongoEventSource,
    ) {
        use testcontainers_modules::testcontainers::{
            core::{IntoContainerPort, WaitFor},
            runners::AsyncRunner,
            GenericImage,
        };

        let container = GenericImage::new("mongo", "9")
            .with_exposed_port(27017.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Waiting for connections"))
            .start()
            .await
            .unwrap();
        let connection_string = format!(
            "mongodb://{}:{}/history?directConnection=true",
            container.get_host().await.unwrap(),
            container.get_host_port_ipv4(27017).await.unwrap()
        );
        let client = Client::with_uri_str(connection_string).await.unwrap();
        let documents = template_ids.iter().map(|id| {
            doc! {
                "aggregate_type": "template",
                "aggregate_id": id,
                "sequence": 1_i64,
                "event_type": "Created",
                "event_version": "1",
                "payload": { "Created": { "id": id } },
                "metadata": {},
            }
        });
        client
            .default_database()
            .unwrap()
            .collection::<Document>("events")
            .insert_many(documents)
            .await
            .unwrap();

        (container, MongoEventSource::new(client).with_projectors(PROJECTORS))
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    async fn resuming_from_a_position_continues_after_the_last_event_returned() {
        let (_container, reader) = reader_with_templates(&["t1", "t2", "t3"]).await;
        let after_first = ResumeAfter::Event("template:t1:1".to_string());
        let truncated = reader
            .history_ascending(&EventFilter::default(), Some(&after_first), Some(1))
            .await
            .unwrap();
        let position = ResumeAfter::Position(truncated.resume_after.unwrap());

        let resumed = reader
            .history_ascending(&EventFilter::default(), Some(&position), Some(1))
            .await
            .unwrap();

        assert_eq!(
            resumed.events.iter().map(|event| event.id.as_str()).collect::<Vec<_>>(),
            ["template:t3:1"]
        );
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    async fn an_event_is_found_by_its_id() {
        let (_container, reader) = reader_with_templates(&["t1", "t2"]).await;

        let event = reader.event("template:t2:1").await.unwrap();

        assert_eq!(event.map(|stored| stored.event.id), Some("template:t2:1".to_string()));
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    async fn an_event_without_an_object_id_is_not_found() {
        let (_container, reader) = reader_with_templates(&["t0"]).await;
        reader
            .client
            .default_database()
            .unwrap()
            .collection::<Document>("events")
            .insert_one(doc! {
                "_id": "not-an-object-id",
                "aggregate_type": "template",
                "aggregate_id": "t1",
                "sequence": 1_i64,
                "event_type": "Created",
                "event_version": "1",
                "payload": { "Created": { "id": "t1" } },
                "metadata": {},
            })
            .await
            .unwrap();

        let event = reader.event("template:t1:1").await.unwrap();

        assert_eq!(event, None);
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn an_event_that_does_not_convert_is_not_found_and_logged() {
        let (_container, reader) = reader_with_templates(&["t0"]).await;
        reader
            .client
            .default_database()
            .unwrap()
            .collection::<Document>("events")
            .insert_one(doc! {
                "aggregate_type": "template",
                "aggregate_id": "t1",
                "sequence": 1_i64,
                "event_type": "Created",
                "event_version": "1",
                "payload": "not an event",
                "metadata": {},
            })
            .await
            .unwrap();

        let event = reader.event("template:t1:1").await.unwrap();

        assert_eq!((event, logs_contain("template:t1:1")), (None, true));
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn an_event_without_an_object_id_that_does_not_convert_either_logs_the_missing_object_id() {
        let (_container, reader) = reader_with_templates(&["t0"]).await;
        reader
            .client
            .default_database()
            .unwrap()
            .collection::<Document>("events")
            .insert_one(doc! {
                "_id": "not-an-object-id",
                "aggregate_type": "template",
                "aggregate_id": "t1",
                "sequence": 1_i64,
                "event_type": "Created",
                "event_version": "1",
                "payload": "not an event",
                "metadata": {},
            })
            .await
            .unwrap();

        let event = reader.event("template:t1:1").await.unwrap();

        assert_eq!((event, logs_contain("has no ObjectId _id")), (None, true));
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    async fn resuming_after_an_events_position_resumes_after_the_event() {
        let (_container, reader) = reader_with_templates(&["t1", "t2", "t3"]).await;
        let position = reader.event("template:t2:1").await.unwrap().unwrap().position;

        let resumed = reader
            .history_ascending(&EventFilter::default(), Some(&ResumeAfter::Position(position)), Some(1))
            .await
            .unwrap();

        assert_eq!(
            resumed.events.iter().map(|event| event.id.as_str()).collect::<Vec<_>>(),
            ["template:t3:1"]
        );
    }

    #[test]
    fn test_document_to_cloud_event_with_timestamp() {
        let doc = doc! {
            "aggregate_type": "template",
            "aggregate_id": "tpl-123",
            "sequence": 1i64,
            "event_type": "Created",
            "payload": {
                "Created": {
                    "id": "tpl-123"
                }
            },
            "metadata": {
                "timestamp": "2026-09-21T07:50:45.686998501Z"
            }
        };

        let cloud_event = document_to_cloud_event(&doc, PROJECTORS).expect("Should project to CloudEvent");
        assert_eq!(cloud_event.id, "template:tpl-123:1");
        assert_eq!(cloud_event.source, "/services/template");
        assert_eq!(cloud_event.event_type, "com.impierce.unicore.template.created");
        assert_eq!(
            cloud_event.time.unwrap().to_rfc3339(),
            "2026-09-21T07:50:45.686998501+00:00"
        );
    }

    #[test]
    fn test_document_to_cloud_event_with_caller() {
        let doc = doc! {
            "aggregate_type": "template",
            "aggregate_id": "tpl-123",
            "sequence": 1i64,
            "event_type": "Created",
            "payload": {
                "Created": {
                    "id": "tpl-123"
                }
            },
            "metadata": {
                "timestamp": "2026-09-21T07:50:45.686998501Z",
                "callerid": "alice@example.test",
                "callertype": "user"
            }
        };

        let cloud_event = document_to_cloud_event(&doc, PROJECTORS).expect("Should project to CloudEvent");
        assert_eq!(cloud_event.extension.callerid.as_deref(), Some("alice@example.test"));
        assert_eq!(cloud_event.extension.callertype.as_deref(), Some("user"));
    }

    #[test]
    fn test_document_to_cloud_event_skips_unmapped_events() {
        let doc = doc! {
            "aggregate_type": "template",
            "aggregate_id": "tpl-123",
            "sequence": 2i64,
            "event_type": "InternalOnly",
            "payload": "InternalOnly",
            "metadata": {}
        };

        assert!(document_to_cloud_event(&doc, PROJECTORS).is_none());
    }

    #[test]
    fn test_matching_aggregate_types_narrows_by_filter_sources() {
        let unfiltered = EventFilter::default();
        assert_eq!(
            matching_aggregate_types(PROJECTORS, &unfiltered),
            vec!["template", "offer"]
        );

        let template_by_uri = EventFilter {
            sources: vec!["/services/template".to_string()],
            ..Default::default()
        };
        assert_eq!(matching_aggregate_types(PROJECTORS, &template_by_uri), vec!["template"]);

        let issuance_by_short_name = EventFilter {
            sources: vec!["issuance".to_string()],
            ..Default::default()
        };
        assert_eq!(
            matching_aggregate_types(PROJECTORS, &issuance_by_short_name),
            vec!["offer"]
        );

        let unknown_source = EventFilter {
            sources: vec!["/services/unknown".to_string()],
            ..Default::default()
        };
        assert!(matching_aggregate_types(PROJECTORS, &unknown_source).is_empty());
    }
}
