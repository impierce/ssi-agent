//! The integration event stream: replaces the event bus. It observes `EventSourcingDB` on `/`, recursively, from the
//! last event stored when it starts, and turns each domain event into zero or one integration event with the pure
//! functions the contexts register ([`ContextIntegrationEvents`]). It fans them out in process, to the workers of the
//! event publishers and to the server-sent events, over a broadcast channel; nothing publishes into it. It also reads
//! the integration events stored before, for the catch-up of the server-sent events, from the database: no history is
//! kept in memory.
//!
//! - **ID:** the integration event of a stored event has the stored event's ID, a decimal number, as its `id`: unique
//!   across contexts, which share one database, and growing with every event, so that `Last-Event-ID` is a position.
//!   The `time` is the stored event's time.
//! - **Catch-up:** reads at most [`MAX_EVENTS_READ_PER_CATCH_UP`] stored events per request, matching or not, and
//!   hands a stored event only to the context whose list names its type.
//! - **Delivery:** at most once. A subscriber gets the events applied after it subscribed; one more than
//!   [`FAN_OUT_CAPACITY`] behind loses the oldest and gets [`EventBusError::Lagged`]. The position of the stream lives
//!   in memory: after a failure that may pass, the projection reads again from the last event it applied, and after a
//!   start, from the last event stored.

use crate::domain::event_publisher::services::KnownEventTypes;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    wait_caught_up, CancellationToken, CaughtUpError, Envelope, LowerBound, Order, ProjectionOptions, ProjectionRun,
    ReadError, ReadOptions, ResumableProjection, Revision, Store, Subject, Subjects, UpperBound,
};
use eventsourcingdb::{Progress, Supervision};
use futures::{StreamExt as _, TryStreamExt as _};
use shared_kernel::event_bus::{BusEventStream, CloudEvent, EventBus, EventBusError, EventFilter};
use shared_kernel::ContextIntegrationEvents;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::broadcast;
use tracing::{debug, warn};

/// How many integration events a subscriber may fall behind before it loses the oldest, as the event bus allowed.
pub const FAN_OUT_CAPACITY: usize = 1024;

/// How many stored events a catch-up reads at most, matching or not, as the reader of the history before examined.
pub const MAX_EVENTS_READ_PER_CATCH_UP: usize = 10_000;

/// The name of the projection of the stream, as `/readyz` and the log name it.
const PROJECTION_NAME: &str = "integration-event-stream";

/// Why reading the integration events of before failed.
#[derive(Debug, thiserror::Error)]
#[error("the integration events could not be read from EventSourcingDB")]
pub struct CatchUpError(#[source] ReadError);

/// Why the stream did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the last event stored could not be read")]
    Read(#[source] ReadError),
    #[error("the integration event stream did not start")]
    CaughtUp(#[source] CaughtUpError),
}

/// The integration events of a catch-up, oldest first.
#[derive(Debug, Default, PartialEq)]
pub struct CatchUp {
    pub events: Vec<CloudEvent>,
    /// The `Last-Event-ID` asked for is no position of this database: not a decimal number, or after its last event.
    /// The events are then the latest ones.
    pub unknown_last_event_id: bool,
    /// The catch-up stopped before the last event stored: on the limit, or after reading
    /// [`MAX_EVENTS_READ_PER_CATCH_UP`] stored events.
    pub truncated: bool,
    /// Where a truncated catch-up after a `Last-Event-ID` goes on: the last stored event it read, matching or not.
    /// `None` for the latest events, which a later request cannot continue.
    pub resume_after: Option<String>,
    /// The end of the range of the catch-up: the ID of the last event stored when it was asked, whatever it read. A live
    /// event at or before it was in reach of the catch-up, delivered there or cut with it, and is not sent again.
    pub up_to: Option<String>,
}

/// What the stream and its projection share.
struct Shared {
    contexts: Vec<ContextIntegrationEvents>,
    fan_out: FanOut,
}

impl Shared {
    /// The integration event of a stored event, from the context whose list names its type; that context alone reads
    /// its data.
    fn integration_event(
        &self,
        event_type: &str,
        data: &serde_json::Value,
    ) -> Result<Option<CloudEvent>, serde_json::Error> {
        match self.contexts.iter().find(|context| context.reads(event_type)) {
            Some(context) => (context.integration_event)(event_type, data),
            None => Ok(None),
        }
    }

    /// The integration event of `stored`, with its ID and time; none for an event whose data its context cannot
    /// decode, which is skipped and logged at `debug` only, since every catch-up meets it again.
    fn of_stored(&self, stored: &StoredEvent) -> Option<CloudEvent> {
        let Ok(event) = self.integration_event(stored.ty(), stored.data()) else {
            debug!(
                event_id = stored.id(),
                event_type = stored.ty(),
                "Catch-up skips a stored event whose data does not decode"
            );
            return None;
        };
        let mut event = event?;
        event.id = stored.id().to_string();
        event.time = Some(*stored.time());
        Some(event)
    }
}

/// The projection of the stream: fans the integration event of each stored event out, and keeps its position in memory.
struct Follower {
    shared: Arc<Shared>,
    position: Mutex<Option<Revision>>,
    progress: Progress,
}

impl architecturekit::Projection for Follower {
    type Event = StoredEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<StoredEvent>) -> Result<(), Infallible> {
        match self.shared.integration_event(event.data.ty(), event.data.data()) {
            Ok(Some(mut integration_event)) => {
                integration_event.id = event.id.to_string();
                integration_event.time = Some(event.time);
                self.shared.fan_out.send(integration_event);
            }
            Ok(None) => {}
            // One event that does not decode must not stop the integration events of every context.
            Err(_) => warn!(
                event_id = %event.id,
                event_type = event.data.ty(),
                "Integration event stream skips a stored event whose data does not decode"
            ),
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

/// The integration event stream, running. It stops when it is dropped, or when the token it was started with is
/// cancelled.
pub struct IntegrationEventStream {
    store: Store,
    /// Cancels the projection of the stream.
    token: CancellationToken,
    shared: Arc<Shared>,
    supervision: Supervision,
    progress: Progress,
}

impl std::fmt::Debug for IntegrationEventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntegrationEventStream").finish_non_exhaustive()
    }
}

/// Every subject, recursively.
fn everything() -> Subjects {
    Subjects::tree(Subject::new("/"))
}

impl IntegrationEventStream {
    /// Starts the stream on the database of `client`, with the integration events of `contexts`, from the last event
    /// stored now on, and returns once it follows the events. It writes nothing; the source is that of the store. It
    /// stops when `token` is cancelled, or when it is dropped.
    ///
    /// # Errors
    ///
    /// If the last event cannot be read, or the projection fails before it follows the events.
    pub async fn start(
        client: architecturekit::eventsourcingdb::Client,
        source: impl Into<String>,
        contexts: Vec<ContextIntegrationEvents>,
        token: CancellationToken,
    ) -> Result<Self, StartError> {
        Self::start_with_capacity(client, source, contexts, token, FAN_OUT_CAPACITY).await
    }

    /// [`IntegrationEventStream::start`], with a fan-out of `capacity` events, for tests.
    #[doc(hidden)]
    pub async fn start_with_capacity(
        client: architecturekit::eventsourcingdb::Client,
        source: impl Into<String>,
        contexts: Vec<ContextIntegrationEvents>,
        token: CancellationToken,
        capacity: usize,
    ) -> Result<Self, StartError> {
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        let last = last_event(&store).await.map_err(StartError::Read)?;
        let shared = Arc::new(Shared {
            contexts,
            fan_out: FanOut::new(capacity),
        });
        let progress = Progress::default();
        let token = token.child_token();
        let run = store.start_resumable_projection(
            everything(),
            Arc::new(Follower {
                shared: Arc::clone(&shared),
                position: Mutex::new(last),
                progress: progress.clone(),
            }),
            token.clone(),
            ProjectionOptions::named(PROJECTION_NAME),
        );
        let stop_on_failure = token.clone().drop_guard();
        wait_caught_up(&[&run]).await.map_err(StartError::CaughtUp)?;
        stop_on_failure.disarm();
        Ok(Self {
            store,
            token,
            shared,
            supervision: Supervision::start("integration-event-stream", vec![run]),
            progress,
        })
    }

    /// The ID of the last stored event the stream has handled, for those who wait until it has fanned out what they
    /// wrote.
    #[must_use]
    pub fn progress(&self) -> &Progress {
        &self.progress
    }

    /// The projection of the stream, watched since the start, for the readiness probe.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// The run of the projection of the stream.
    #[must_use]
    pub fn run(&self) -> &ProjectionRun {
        &self.supervision.runs()[0]
    }

    /// The integration event types of the registered contexts, which the filters of publishers may name.
    #[must_use]
    pub fn known_event_types(&self) -> KnownEventTypes {
        KnownEventTypes::from_contexts(&self.shared.contexts)
    }

    /// The fan-out of the stream, for tests that hand a subscriber an event as if the stream fanned it out now.
    #[doc(hidden)]
    #[must_use]
    pub fn fan_out(&self) -> &FanOut {
        &self.shared.fan_out
    }

    /// The integration event of `stored`, a stored event, if it has one, with its ID and time.
    #[must_use]
    pub fn integration_event_of(&self, stored: &StoredEvent) -> Option<CloudEvent> {
        self.shared.of_stored(stored)
    }

    /// The integration events matching `filter` stored before now: those after `last_event_id`, up to `limit`, or
    /// without it, or for an ID that is no position of this database, the latest `limit`.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub async fn catch_up(
        &self,
        filter: &EventFilter,
        last_event_id: Option<&str>,
        limit: usize,
    ) -> Result<CatchUp, CatchUpError> {
        self.catch_up_reading_at_most(filter, last_event_id, limit, MAX_EVENTS_READ_PER_CATCH_UP)
            .await
    }

    /// [`IntegrationEventStream::catch_up`], reading at most `cap` stored events.
    pub(crate) async fn catch_up_reading_at_most(
        &self,
        filter: &EventFilter,
        last_event_id: Option<&str>,
        limit: usize,
        cap: usize,
    ) -> Result<CatchUp, CatchUpError> {
        let last = last_event(&self.store).await.map_err(CatchUpError)?;
        let after = match last_event_id {
            None => None,
            Some(id) => match id.parse::<Revision>() {
                Ok(position) if last.is_some_and(|last| position <= last) => Some(position),
                _ => {
                    let mut latest = self.latest(filter, limit, last, cap).await?;
                    latest.unknown_last_event_id = true;
                    return Ok(latest);
                }
            },
        };
        match after {
            Some(after) => self.after(filter, after, limit, last, cap).await,
            None => self.latest(filter, limit, last, cap).await,
        }
    }

    /// The matching events after `after`, up to `last`, at most `limit`, oldest first, from at most `cap` stored events.
    async fn after(
        &self,
        filter: &EventFilter,
        after: Revision,
        limit: usize,
        last: Option<Revision>,
        cap: usize,
    ) -> Result<CatchUp, CatchUpError> {
        let mut catch_up = CatchUp {
            up_to: last.map(|last| last.to_string()),
            ..CatchUp::default()
        };
        let Some(last) = last.filter(|last| *last > after) else {
            return Ok(catch_up);
        };
        if limit == 0 {
            // A live-only request asked for no catch-up, so nothing is truncated.
            return Ok(catch_up);
        }
        let options = ReadOptions {
            lower_bound: LowerBound::AfterEvent(after),
            upper_bound: UpperBound::UpToEvent(last),
            order: Order::OldestFirst,
        };
        let subjects = everything();
        let mut events = self
            .store
            .read(&subjects, &options)
            .await
            .map_err(CatchUpError)?
            .boxed();
        let mut read = 0usize;
        let mut read_up_to = after.to_string();
        while let Some(stored) = events.try_next().await.map_err(CatchUpError)? {
            if read == cap {
                catch_up.truncated = true;
                break;
            }
            read += 1;
            if let Some(event) = self.shared.of_stored(&stored).filter(|event| filter.matches(event)) {
                if catch_up.events.len() == limit {
                    catch_up.truncated = true;
                    break;
                }
                catch_up.events.push(event);
            }
            read_up_to = stored.id().to_string();
        }
        if catch_up.truncated {
            catch_up.resume_after = Some(read_up_to);
        }
        Ok(catch_up)
    }

    /// The latest `limit` matching events up to `last`, oldest first, from at most `cap` stored events. Reading stops
    /// at the cap as the reader of the history before stopped: the events that matched are answered, and the catch-up
    /// is truncated, without a position to resume after.
    async fn latest(
        &self,
        filter: &EventFilter,
        limit: usize,
        last: Option<Revision>,
        cap: usize,
    ) -> Result<CatchUp, CatchUpError> {
        let mut catch_up = CatchUp {
            up_to: last.map(|last| last.to_string()),
            ..CatchUp::default()
        };
        let Some(last) = last else {
            return Ok(catch_up);
        };
        if limit == 0 {
            return Ok(catch_up);
        }
        let options = ReadOptions {
            lower_bound: LowerBound::Unbounded,
            upper_bound: UpperBound::UpToEvent(last),
            order: Order::NewestFirst,
        };
        let subjects = everything();
        let mut events = self
            .store
            .read(&subjects, &options)
            .await
            .map_err(CatchUpError)?
            .boxed();
        let mut read = 0usize;
        while let Some(stored) = events.try_next().await.map_err(CatchUpError)? {
            if read == cap {
                catch_up.truncated = true;
                break;
            }
            read += 1;
            if let Some(event) = self.shared.of_stored(&stored).filter(|event| filter.matches(event)) {
                catch_up.events.push(event);
                if catch_up.events.len() == limit {
                    break;
                }
            }
        }
        catch_up.events.reverse();
        Ok(catch_up)
    }
}

impl Drop for IntegrationEventStream {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl EventBus for IntegrationEventStream {
    /// The integration events matching `filter` that the stream applies from now on.
    fn subscribe(&self, filter: EventFilter) -> BusEventStream {
        self.shared.fan_out.subscribe(filter)
    }
}

/// The in-process fan-out of integration events: a broadcast channel. The stream sends into it; the workers of the
/// publishers and the server-sent events subscribe to it. A test sends into one of its own.
#[derive(Clone, Debug)]
pub struct FanOut {
    sender: broadcast::Sender<Arc<CloudEvent>>,
}

impl FanOut {
    /// A fan-out on which a subscriber may fall `capacity` events behind before it loses the oldest.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            sender: broadcast::channel(capacity).0,
        }
    }

    /// Hands `event` to every subscriber there is now.
    pub fn send(&self, event: CloudEvent) {
        // No subscriber is no failure: the fan-out keeps no history.
        let _ = self.sender.send(Arc::new(event));
    }
}

impl EventBus for FanOut {
    /// The events matching `filter` sent from now on.
    fn subscribe(&self, filter: EventFilter) -> BusEventStream {
        let receiver = self.sender.subscribe();
        Box::pin(
            tokio_stream::wrappers::BroadcastStream::new(receiver).filter_map(move |received| {
                let item = match received {
                    Ok(event) => filter.matches(&event).then(|| Ok(event.as_ref().clone())),
                    Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(dropped)) => {
                        Some(Err(EventBusError::Lagged(dropped)))
                    }
                };
                std::future::ready(item)
            }),
        )
    }
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &architecturekit::Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = eventsourcingdb::error_chain(&*reconnect.error),
        "Integration event stream reconnects"
    );
}

/// The ID of the last event stored, `None` in an empty database.
async fn last_event(store: &Store) -> Result<Option<Revision>, ReadError> {
    let options = ReadOptions {
        order: Order::NewestFirst,
        ..ReadOptions::default()
    };
    let subjects = everything();
    let mut events = store.read(&subjects, &options).await?.boxed();
    let Some(event) = events.try_next().await? else {
        return Ok(None);
    };
    Ok(event.id().parse().ok())
}
