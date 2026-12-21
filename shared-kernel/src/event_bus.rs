//! In-process and distributed integration event bus infrastructure.
//!
//! This module provides:
//! - Standardized CNCF [`CloudEvent`] v1.0 schema and [`EventBusHandle`] for external integration event streaming.
//! - [`EventFilter`] for filtering integration events by source, type, subject, and time ranges.
//! - [`EventSource`] and [`EventHistoryReader`] SPI traits allowing persistent backends (such as `MongoDB` Change Streams) to feed live events and fulfill complete historical catch-up queries.

use crate::integration_event::ProjectIntegrationEvent;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cqrs_es::{EventEnvelope, Query};
use futures::stream::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::sync::Arc;
use thiserror::Error;

#[allow(clippy::doc_markdown)]
/// CNCF CloudEvents extension attributes.
///
/// Field names strictly follow the CloudEvents v1.0.2 specification:
/// lowercase alphanumeric characters (`[a-z0-9]`) only without separators.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct Extension {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callerid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callertype: Option<String>,
}

impl Extension {
    #[must_use]
    pub fn new(callerid: Option<String>, callertype: Option<String>) -> Self {
        Self { callerid, callertype }
    }
}

#[allow(clippy::doc_markdown)]
/// A CNCF CloudEvent envelope (v1.0 spec).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct CloudEvent {
    pub id: String,
    pub source: String,
    pub specversion: String,
    #[serde(rename = "type")]
    #[schema(example = "com.impierce.unicore.issuance.credential.offered")]
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datacontenttype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataschema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(flatten)]
    #[schema(inline)]
    pub extension: Extension,
}

impl CloudEvent {
    pub fn new(event_type: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            source: source.into(),
            specversion: "1.0".to_string(),
            event_type: event_type.into(),
            datacontenttype: Some("application/json".to_string()),
            dataschema: None,
            subject: None,
            time: Some(Utc::now()),
            data: None,
            extension: Extension::default(),
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    #[must_use]
    pub fn with_time(mut self, time: DateTime<Utc>) -> Self {
        self.time = Some(time);
        self
    }

    #[must_use]
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }

    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    #[must_use]
    pub fn with_caller(mut self, id: Option<String>, caller_type: Option<String>) -> Self {
        self.extension.callerid = id;
        self.extension.callertype = caller_type;
        self
    }

    #[must_use]
    pub fn with_extension(mut self, extension: Extension) -> Self {
        self.extension = extension;
        self
    }
}

/// Criteria for filtering events on the event bus.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventFilter {
    pub event_types: Vec<String>,
    pub sources: Vec<String>,
    pub subject: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

impl EventFilter {
    /// Returns `true` if `event_type` matches this filter's `event_types` criterion
    /// (or if `self.event_types` is empty).
    #[must_use]
    pub fn matches_event_type(&self, event_type: &str) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|pattern| {
                if pattern == "*" || pattern.eq_ignore_ascii_case(event_type) {
                    return true;
                }
                let event_suffix = event_type.strip_prefix("com.impierce.unicore.").unwrap_or(event_type);
                if let Some(prefix) = pattern.strip_suffix(".*") {
                    let prefix_dot = format!("{}.", prefix.to_ascii_lowercase());
                    if event_type.to_ascii_lowercase().starts_with(&prefix_dot)
                        || event_suffix.to_ascii_lowercase().starts_with(&prefix_dot)
                    {
                        return true;
                    }
                }
                event_suffix.eq_ignore_ascii_case(pattern)
            })
    }

    /// Returns `true` if `source` matches this filter's `sources` criterion
    /// (or if `self.sources` is empty).
    #[must_use]
    pub fn matches_source(&self, source: &str) -> bool {
        self.sources.is_empty()
            || self.sources.iter().any(|source_pattern| {
                let pattern_norm = source_pattern.trim_start_matches("/services/").trim_matches('/');
                let event_source_norm = source.trim_start_matches("/services/").trim_matches('/');
                source_pattern.eq_ignore_ascii_case(source) || pattern_norm.eq_ignore_ascii_case(event_source_norm)
            })
    }

    #[must_use]
    pub fn matches(&self, event: &CloudEvent) -> bool {
        if !self.matches_event_type(&event.event_type) {
            return false;
        }
        if !self.matches_source(&event.source) {
            return false;
        }
        if let Some(ref target_subject) = self.subject {
            if event.subject.as_ref() != Some(target_subject) {
                return false;
            }
        }
        if let Some(since) = self.since {
            match event.time {
                Some(event_time) if event_time < since => return false,
                None => return false,
                _ => {}
            }
        }
        if let Some(until) = self.until {
            match event.time {
                Some(event_time) if event_time > until => return false,
                None => return false,
                _ => {}
            }
        }
        true
    }
}

#[derive(Error, Debug, Clone)]
pub enum EventBusError {
    #[error("Subscriber lagged behind by {0} events")]
    Lagged(u64),
    #[error("Event source error: {0}")]
    Source(String),
    /// Returned by an [`EventSource`] given a [`Position`] it cannot interpret.
    #[error("Position-based subscription is unsupported")]
    UnsupportedPosition,
    /// Reserved for [`EventSource`] and [`EventHistoryReader`] implementations whose backing
    /// stream can terminate; the in-process bus never closes.
    #[error("Event bus stream closed")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position(pub Vec<u8>);

/// Where in the event store's order a catch-up stopped, handed to clients to resume from. It says where in that order
/// to continue, never which event is there, so a client can resume past events it was not sent. Each
/// [`EventHistoryReader`] gives positions in its own format and refuses those of another reader.
///
/// Not a change stream resume token ([`Position`]): the two are read by different stores and can't be swapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPosition(Vec<u8>);

/// What starts a [`HistoryPosition`] as text, so that it is never taken for an event id: those are UUIDs or
/// `{source}:{subject}:{sequence}`, and never contain a `.`-separated prefix of this form.
const HISTORY_POSITION_PREFIX: &str = "position.";

/// A [`HistoryPosition`]'s bytes are written in hex.
const HEX_RADIX: u32 = 16;

impl HistoryPosition {
    /// The position the store encodes as `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The store's encoding of the position.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Display for HistoryPosition {
    /// The position as clients see it: [`HISTORY_POSITION_PREFIX`] and its bytes in lowercase hex.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(HISTORY_POSITION_PREFIX)?;
        self.0.iter().try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

/// A stored event and where it is in the store's order.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    /// The event.
    pub event: CloudEvent,
    /// Its position: a catch-up after the event resumes after this position.
    pub position: HistoryPosition,
}

/// Where a catch-up resumes: after an event the client received, or after a position it was handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeAfter {
    /// After the event with this id.
    Event(String),
    /// After this position in the store's order.
    Position(HistoryPosition),
}

impl ResumeAfter {
    /// Reads a `Last-Event-ID`: a [`HistoryPosition`] as [`HistoryPosition`]'s `Display` writes it, otherwise an
    /// event id.
    ///
    /// # Errors
    ///
    /// Returns [`EventBusError::UnsupportedPosition`] for text that starts like a position but isn't one.
    pub fn parse(last_event_id: &str) -> Result<Self, EventBusError> {
        let Some(hex) = last_event_id.strip_prefix(HISTORY_POSITION_PREFIX) else {
            return Ok(Self::Event(last_event_id.to_string()));
        };
        if hex.is_empty() || hex.len() % 2 != 0 {
            return Err(EventBusError::UnsupportedPosition);
        }
        let digit = |character: u8| char::from(character).to_digit(HEX_RADIX);
        let bytes = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::try_from(digit(pair[0])? * HEX_RADIX + digit(pair[1])?).ok())
            .collect::<Option<Vec<u8>>>()
            .ok_or(EventBusError::UnsupportedPosition)?;
        Ok(Self::Position(HistoryPosition::new(bytes)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscribePosition {
    Live,
    From(Position),
}

/// An item yielded by an [`EventSourceStream`], containing the [`CloudEvent`] and an optional [`Position`] for resuming.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceEvent {
    pub event: CloudEvent,
    pub position: Option<Position>,
}

impl SourceEvent {
    #[must_use]
    pub fn new(event: CloudEvent, position: Option<Position>) -> Self {
        Self { event, position }
    }
}

pub type BusEventStream = Pin<Box<dyn Stream<Item = Result<CloudEvent, EventBusError>> + Send>>;
pub type EventSourceStream = Pin<Box<dyn Stream<Item = Result<SourceEvent, EventBusError>> + Send>>;

/// Port for subscribing to the integration event bus.
pub trait EventBus: Send + Sync {
    fn subscribe(&self, filter: EventFilter) -> BusEventStream;
}

/// SPI for integration event source adapters (e.g., `MongoDB` Change Streams).
#[async_trait]
pub trait EventSource: Send + Sync + 'static {
    async fn open(&self, from: SubscribePosition) -> Result<EventSourceStream, EventBusError>;
}

/// SPI for reading historical events from persistent storage.
#[async_trait]
pub trait EventHistoryReader: Send + Sync + 'static {
    /// Matching events after `resume` in the store's order, or the latest ones without it, as
    /// [`EventBusHandle::history_ascending`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`EventBusError::UnsupportedPosition`] for a [`HistoryPosition`] this reader didn't give, and
    /// [`EventBusError::Source`] when the store fails.
    async fn history_ascending(
        &self,
        filter: &EventFilter,
        resume: Option<&ResumeAfter>,
        limit: Option<usize>,
    ) -> Result<HistoryAscendingResult, EventBusError>;

    /// The stored event with id `event_id` and its position, or `None` if there is none. Found exactly as
    /// [`EventHistoryReader::history_ascending`] finds the event of a [`ResumeAfter::Event`], so resuming after the
    /// position resumes after the event without looking it up again.
    ///
    /// # Errors
    ///
    /// Returns [`EventBusError::Source`] when the store fails.
    async fn event(&self, event_id: &str) -> Result<Option<StoredEvent>, EventBusError>;
}

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

/// How long a published event's identifier is remembered for duplicate suppression.
///
/// A duration rather than an event count because the gap it has to span is one: the change
/// stream's delivery lag behind in-process dispatch, which stretches to the reconnect backoff.
const DEDUP_WINDOW_TTL: Duration = Duration::from_mins(10);

/// Caps memory when [`DEDUP_WINDOW_TTL`] would retain more than this under sustained throughput.
const DEDUP_WINDOW_MAX_ENTRIES: usize = 50_000;

/// Recently published event identifiers, evicted by age and by count.
#[derive(Debug)]
struct DedupWindow {
    ids: HashSet<String>,
    order: VecDeque<(String, Instant)>,
    ttl: Duration,
    max_entries: usize,
}

impl DedupWindow {
    fn new() -> Self {
        Self::with_limits(DEDUP_WINDOW_TTL, DEDUP_WINDOW_MAX_ENTRIES)
    }

    fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ids: HashSet::new(),
            order: VecDeque::new(),
            ttl,
            max_entries,
        }
    }

    /// Records `id`, returning `false` if it was already inside the window — i.e. a duplicate.
    fn insert(&mut self, id: &str) -> bool {
        let now = Instant::now();

        while let Some((_, recorded_at)) = self.order.front() {
            let expired = now.duration_since(*recorded_at) >= self.ttl;
            if !expired && self.order.len() <= self.max_entries {
                break;
            }
            if let Some((oldest_id, _)) = self.order.pop_front() {
                self.ids.remove(&oldest_id);
            }
        }

        if !self.ids.insert(id.to_string()) {
            return false;
        }
        self.order.push_back((id.to_string(), now));
        true
    }
}

/// In-process event bus handle backed by Tokio broadcast channel and recent event history ring-buffer.
#[derive(Clone)]
pub struct EventBusHandle {
    sender: tokio::sync::broadcast::Sender<Arc<CloudEvent>>,
    history: Arc<std::sync::RwLock<RetainedHistory>>,
    history_reader: Arc<std::sync::RwLock<Option<Arc<dyn EventHistoryReader>>>>,
    dedup: Arc<std::sync::RwLock<DedupWindow>>,
}

impl EventBusHandle {
    /// Creates a new `EventBusHandle` with the specified broadcast channel `capacity`.
    ///
    /// The in-memory history keeps the last [`HISTORY_CAPACITY`] events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = tokio::sync::broadcast::channel(capacity);
        Self {
            sender,
            history: Arc::new(std::sync::RwLock::new(RetainedHistory::new())),
            history_reader: Arc::new(std::sync::RwLock::new(None)),
            dedup: Arc::new(std::sync::RwLock::new(DedupWindow::new())),
        }
    }

    /// Sets the persistent history reader SPI implementation.
    ///
    /// History is then served from persistent storage only, so the in-memory ring buffer is
    /// cleared and no longer filled: it would otherwise keep up to [`HISTORY_CAPACITY`] full event payloads that are
    /// never read.
    pub fn set_history_reader(&self, reader: Arc<dyn EventHistoryReader>) {
        {
            let mut lock = match self.history_reader.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *lock = Some(reader);
        }

        let mut history = match self.history.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *history = RetainedHistory::new();
    }
}

/// The in-memory history: recent events in publishing order, each with its sequence number in this history.
///
/// A position here is the history's epoch and an event's sequence number. The epoch is when the history was created,
/// so a position handed out by an earlier process, whose events are gone, is recognised as a gap instead of being
/// read as a sequence number of this one.
#[derive(Debug)]
struct RetainedHistory {
    epoch: u64,
    next_sequence: u64,
    events: VecDeque<(u64, CloudEvent)>,
}

/// Bytes of an in-memory [`HistoryPosition`]: the epoch, then the sequence number, both big-endian `u64`s.
const IN_MEMORY_POSITION_LENGTH: usize = 2 * std::mem::size_of::<u64>();

impl RetainedHistory {
    fn new() -> Self {
        Self {
            // Microseconds since the Unix epoch: distinct per process for any realistic restart.
            epoch: Utc::now().timestamp_micros().unsigned_abs(),
            next_sequence: 0,
            events: VecDeque::with_capacity(HISTORY_CAPACITY),
        }
    }

    fn push(&mut self, event: CloudEvent) {
        if self.events.len() >= HISTORY_CAPACITY {
            self.events.pop_front();
        }
        self.events.push_back((self.next_sequence, event));
        self.next_sequence += 1;
    }

    fn position(&self, sequence: u64) -> HistoryPosition {
        HistoryPosition::new([self.epoch.to_be_bytes(), sequence.to_be_bytes()].concat())
    }

    /// The index of the first retained event after `resume`, or `None` when the events right after it are no longer
    /// retained (or never were), which is a gap.
    fn index_after(&self, resume: &ResumeAfter) -> Result<Option<usize>, EventBusError> {
        match resume {
            ResumeAfter::Event(event_id) => Ok(self
                .events
                .iter()
                .position(|(_, event)| &event.id == event_id)
                .map(|index| index + 1)),
            ResumeAfter::Position(position) => {
                let bytes = position.as_bytes();
                if bytes.len() != IN_MEMORY_POSITION_LENGTH {
                    return Err(EventBusError::UnsupportedPosition);
                }
                let big_endian = |bytes: &[u8]| {
                    bytes
                        .try_into()
                        .map(u64::from_be_bytes)
                        .map_err(|_| EventBusError::UnsupportedPosition)
                };
                let (epoch, sequence) = bytes.split_at(std::mem::size_of::<u64>());
                let (epoch, sequence) = (big_endian(epoch)?, big_endian(sequence)?);
                if epoch != self.epoch || sequence >= self.next_sequence {
                    return Ok(None);
                }
                let oldest = self.events.front().map_or(self.next_sequence, |(oldest, _)| *oldest);
                if sequence + 1 < oldest {
                    return Ok(None);
                }
                // Sequence numbers are contiguous, so the event after `sequence` sits at this offset.
                Ok(Some(
                    usize::try_from(sequence + 1 - oldest).map_err(|_| EventBusError::UnsupportedPosition)?,
                ))
            }
        }
    }
}

/// How many recent events the in-memory history keeps: a reasonable window for subscriber catch-up (e.g. SSE
/// reconnects via `Last-Event-ID`) while bounding memory.
const HISTORY_CAPACITY: usize = 500;

impl Default for EventBusHandle {
    fn default() -> Self {
        Self::new(1024)
    }
}

/// Result of querying historical events in ascending order.
///
/// Contains the list of matching [`CloudEvent`]s plus two independent gap signals:
/// `gap_detected` (the events right after the requested [`ResumeAfter`] are not in memory/storage) and
/// `truncated` (catch-up stopped before all matching events were read).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HistoryAscendingResult {
    pub events: Vec<CloudEvent>,
    /// Set to `true` if a [`ResumeAfter`] was given, but the events right after it are not in retained history: its
    /// event is unknown, or its position was evicted, not yet issued, or of an earlier process.
    pub gap_detected: bool,
    /// Set when the reader stopped on a limit rather than on exhausting matching events.
    ///
    /// Returning fewer than the requested number of *latest* events (no [`ResumeAfter`]) is not
    /// truncation — that is the caller's own limit.
    pub truncated: bool,
    /// Where a truncated catch-up continues: right after the last event returned, or after the last one examined
    /// when the scan stopped first, so that a scan which matched nothing still advances instead of repeating itself.
    /// A position, never an event id, since the caller may withhold the event there.
    pub resume_after: Option<HistoryPosition>,
}

impl EventBusHandle {
    /// Publishes a [`CloudEvent`] to all active subscribers and synchronously appends it to the in-memory ring-buffer.
    ///
    /// In `MongoDB` deployments each event reaches the bus twice — from in-process
    /// [`Query::dispatch`] and from the change stream — so the second copy is dropped if it falls
    /// inside the [`DedupWindow`].
    pub fn publish(&self, event: CloudEvent) {
        {
            let mut dedup = match self.dedup.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if !dedup.insert(&event.id) {
                return;
            }
        }

        {
            // Held while appending, so that `set_history_reader` cannot clear the history in between.
            let history_reader = match self.history_reader.read() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if history_reader.is_none() {
                let mut lock = match self.history.write() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                lock.push(event.clone());
            }
        }

        let _ = self.sender.send(Arc::new(event));
    }

    /// Queries the most recent historical events matching `filter` in descending order up to `limit`.
    #[must_use]
    pub fn history(&self, filter: &EventFilter, limit: usize) -> Vec<CloudEvent> {
        let lock = match self.history.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        lock.events
            .iter()
            .rev()
            .map(|(_, event)| event)
            .filter(|event| filter.matches(event))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Returns historical events in chronological (ascending) order matching `filter`.
    ///
    /// If `resume` is specified:
    /// - If it is found, events after it are returned (`gap_detected = false`), and a catch-up that stops at `limit`
    ///   is `truncated`, with `resume_after` right after the last event returned.
    /// - If the events right after it are no longer retained, the latest `limit` events are returned and
    ///   `gap_detected` is set to `true`.
    ///
    /// When `limit` is `None`, all matching events are returned without truncation.
    ///
    /// # Errors
    ///
    /// Returns an [`EventBusError`] if the underlying [`EventHistoryReader`] fails, and
    /// [`EventBusError::UnsupportedPosition`] for a [`HistoryPosition`] this history didn't give.
    pub async fn history_ascending(
        &self,
        filter: &EventFilter,
        resume: Option<&ResumeAfter>,
        limit: Option<usize>,
    ) -> Result<HistoryAscendingResult, EventBusError> {
        // 1. Delegate to persistent storage reader (e.g. MongoDB) if configured.
        // Storage errors are propagated immediately (fail-closed) to ensure clients are not
        // silently served an incomplete catch-up stream that masks database issues.
        if let Some(reader) = self.history_reader() {
            return reader.history_ascending(filter, resume, limit).await;
        }

        // 2. Fall back to the bounded in-memory ring buffer (e.g. in test or standalone environments).
        let lock = match self.history.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let start = match resume {
            Some(resume) => lock.index_after(resume)?,
            None => None,
        };
        let mut result = HistoryAscendingResult {
            gap_detected: resume.is_some() && start.is_none(),
            ..HistoryAscendingResult::default()
        };

        let Some(start) = start else {
            // No resume point, or a gap: the latest matching events.
            let matching: Vec<&CloudEvent> = lock
                .events
                .iter()
                .map(|(_, event)| event)
                .filter(|event| filter.matches(event))
                .collect();
            let skip = limit.map_or(0, |max_count| matching.len().saturating_sub(max_count));
            result.events = matching.into_iter().skip(skip).cloned().collect();
            return Ok(result);
        };

        // Resume strictly after the resume point, in chronological order.
        let after = lock
            .events
            .iter()
            .skip(start)
            .filter(|(_, event)| filter.matches(event));
        let mut last_sequence = None;
        for (sequence, event) in after {
            // A live-only request (`limit` 0) asked for no catch-up, so nothing is truncated.
            if limit.is_some_and(|max_count| result.events.len() == max_count) {
                result.truncated = limit != Some(0);
                break;
            }
            result.events.push(event.clone());
            last_sequence = Some(*sequence);
        }
        if result.truncated {
            result.resume_after = last_sequence.map(|sequence| lock.position(sequence));
        }

        Ok(result)
    }

    /// The event with id `event_id` in history, or `None` if history doesn't hold it. Looked up where, and as,
    /// [`Self::history_ascending`] looks up the event of a [`ResumeAfter::Event`].
    ///
    /// # Errors
    ///
    /// Returns an [`EventBusError`] if the underlying [`EventHistoryReader`] fails.
    pub async fn event(&self, event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
        if let Some(reader) = self.history_reader() {
            return reader.event(event_id).await;
        }

        let lock = match self.history.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        Ok(lock
            .events
            .iter()
            .find(|(_, event)| event.id == event_id)
            .map(|(sequence, event)| StoredEvent {
                event: event.clone(),
                position: lock.position(*sequence),
            }))
    }

    /// The persistent history reader, if one is set.
    fn history_reader(&self) -> Option<Arc<dyn EventHistoryReader>> {
        let lock = match self.history_reader.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        lock.clone()
    }

    /// Attaches an external [`EventSource`] (such as a database Change Stream) to feed the bus in a background task.
    ///
    /// Supervised loop with exponential backoff that tracks [`Position`] resume tokens to ensure zero dropped events
    /// across stream interruptions and cluster failovers.
    pub fn attach_source<S: EventSource>(&self, source: S) -> tokio::task::JoinHandle<()> {
        let bus = self.clone();
        tokio::spawn(async move {
            let mut backoff_millis = 100u64;
            let mut last_position: Option<Position> = None;
            let mut failed_resume_attempts: usize = 0;
            let mut consecutive_open_failures: usize = 0;
            loop {
                // Initial connect starts from Live; subsequent reconnects resume from the last known stream position.
                let position = match last_position.clone() {
                    Some(pos) => SubscribePosition::From(pos),
                    None => SubscribePosition::Live,
                };
                tracing::info!("Opening EventSource stream from position: {:?}", position);
                match source.open(position).await {
                    Ok(mut stream) => {
                        backoff_millis = 100;
                        failed_resume_attempts = 0;
                        consecutive_open_failures = 0;
                        while let Some(item) = stream.next().await {
                            match item {
                                Ok(source_event) => {
                                    // Update the resume position checkpoint.
                                    if let Some(pos) = source_event.position {
                                        last_position = Some(pos);
                                    }
                                    // Publish to local bus. Duplicates are automatically discarded by the history buffer.
                                    bus.publish(source_event.event);
                                }
                                Err(err) => {
                                    tracing::warn!("EventSource stream item error: {:?}", err);
                                }
                            }
                        }
                        tracing::warn!("EventSource stream ended, reconnecting...");
                    }
                    Err(err) => {
                        // Change streams need a replica set, so on a standalone mongod this fails
                        // permanently. Report the first failure loudly and the repeats quietly.
                        if consecutive_open_failures == 0 {
                            tracing::error!("Failed to open EventSource stream: {:?}", err);
                        } else {
                            tracing::debug!(
                                "Failed to open EventSource stream ({} consecutive failures): {:?}",
                                consecutive_open_failures + 1,
                                err
                            );
                        }
                        consecutive_open_failures += 1;

                        if last_position.is_some() {
                            failed_resume_attempts += 1;
                            if failed_resume_attempts >= 3 {
                                tracing::warn!(
                                    "Failed to resume EventSource from position after 3 consecutive attempts; falling back to SubscribePosition::Live: {:?}",
                                    err
                                );
                                last_position = None;
                                failed_resume_attempts = 0;
                                backoff_millis = 100;
                            }
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(backoff_millis)).await;
                backoff_millis = (backoff_millis * 2).min(10_000);
            }
        })
    }

    /// Converts this `EventBusHandle` into a boxed `Query<A>` integration event publisher for a specific aggregate `A`.
    #[must_use]
    pub fn query<A>(&self) -> Box<dyn Query<A>>
    where
        A: ProjectIntegrationEvent,
    {
        Box::new(self.clone())
    }
}

impl EventBus for EventBusHandle {
    fn subscribe(&self, filter: EventFilter) -> BusEventStream {
        let receiver = self.sender.subscribe();
        let stream = tokio_stream::wrappers::BroadcastStream::new(receiver).filter_map(move |result| {
            let filter = filter.clone();
            async move {
                match result {
                    Ok(event) => {
                        if filter.matches(&event) {
                            Some(Ok(event.as_ref().clone()))
                        } else {
                            None
                        }
                    }
                    Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(dropped_count)) => {
                        Some(Err(EventBusError::Lagged(dropped_count)))
                    }
                }
            }
        });
        Box::pin(stream)
    }
}

#[async_trait]
impl<A> Query<A> for EventBusHandle
where
    A: ProjectIntegrationEvent,
{
    /// Projects cqrs-es [`EventEnvelope<A>`]s into public [`CloudEvent`]s and publishes them onto the event bus.
    async fn dispatch(&self, _aggregate_id: &str, events: &[EventEnvelope<A>]) {
        for envelope in events {
            if let Some(cloud_event) = A::project_integration_event(envelope) {
                self.publish(cloud_event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cloud_event(
        aggregate_type: &str,
        aggregate_id: &str,
        sequence: usize,
        event_type: &str,
        payload: serde_json::Value,
        occurred_at: Option<DateTime<Utc>>,
    ) -> CloudEvent {
        let mut cloud_event = CloudEvent::new(event_type, format!("/services/{aggregate_type}"))
            .with_id(format!("{aggregate_type}:{aggregate_id}:{sequence}"))
            .with_subject(aggregate_id)
            .with_data(payload);
        cloud_event.time = occurred_at.or_else(|| Some(Utc::now()));
        cloud_event
    }

    #[test]
    fn test_event_filter() {
        let event = sample_cloud_event(
            "issuance",
            "cred-1",
            1,
            "com.impierce.unicore.issuance.credential.issued",
            serde_json::json!({}),
            Some(Utc::now()),
        );

        // Exact URI match
        let f1 = EventFilter {
            sources: vec!["/services/issuance".to_string()],
            ..Default::default()
        };
        assert!(f1.matches(&event));

        // Bare service name without /services/ prefix
        let f2 = EventFilter {
            sources: vec!["issuance".to_string()],
            ..Default::default()
        };
        assert!(f2.matches(&event));

        // Non-matching source
        let f3 = EventFilter {
            sources: vec!["/services/verification".to_string()],
            ..Default::default()
        };
        assert!(!f3.matches(&event));

        // Substring non-match: "iss" should not match "/services/issuance"
        let f4 = EventFilter {
            sources: vec!["iss".to_string()],
            ..Default::default()
        };
        assert!(!f4.matches(&event));

        // Type filter matching full type, prefix wildcard, and suffix after com.impierce.unicore.
        let f5 = EventFilter {
            event_types: vec!["com.impierce.unicore.issuance.credential.issued".to_string()],
            ..Default::default()
        };
        assert!(f5.matches(&event));

        let f6 = EventFilter {
            event_types: vec!["com.impierce.unicore.issuance.*".to_string()],
            ..Default::default()
        };
        assert!(f6.matches(&event));

        let f6_suffix = EventFilter {
            event_types: vec!["issuance.credential.issued".to_string()],
            ..Default::default()
        };
        assert!(f6_suffix.matches(&event));

        // Partial non-suffix match should not match
        let f7 = EventFilter {
            event_types: vec!["issued".to_string()],
            ..Default::default()
        };
        assert!(!f7.matches(&event));

        // Timeless event does not match when since is set
        let mut timeless_event = CloudEvent::new("com.impierce.unicore.test", "/services/test");
        timeless_event.time = None;
        let f8 = EventFilter {
            since: Some(Utc::now()),
            ..Default::default()
        };
        assert!(!f8.matches(&timeless_event));
    }

    #[tokio::test]
    async fn test_bus_fanout() {
        let handle = EventBusHandle::new(16);
        let mut stream = handle.subscribe(EventFilter::default());

        let event = sample_cloud_event(
            "issuance",
            "abc",
            1,
            "com.impierce.unicore.issuance.credential.offered",
            serde_json::json!({"id": "abc"}),
            Some(Utc::now()),
        );

        handle.publish(event.clone());

        let received = stream.next().await.unwrap().unwrap();
        assert_eq!(received.subject, Some("abc".to_string()));
    }

    #[tokio::test]
    async fn test_publish_deduplication() {
        let handle = EventBusHandle::new(16);
        let mut stream = handle.subscribe(EventFilter::default());

        let event = sample_cloud_event(
            "issuance",
            "abc",
            1,
            "com.impierce.unicore.issuance.credential.offered",
            serde_json::json!({"id": "abc"}),
            Some(Utc::now()),
        );

        handle.publish(event.clone());
        handle.publish(event.clone());

        let history = handle.history(&EventFilter::default(), 10);
        assert_eq!(history.len(), 1);

        let received = stream.next().await.unwrap().unwrap();
        assert_eq!(received.id, event.id);

        // Ensure second event was not published to subscribers
        tokio::select! {
            _ = stream.next() => panic!("Duplicate event should not be sent on subscriber stream"),
            () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
        }
    }

    #[tokio::test]
    async fn test_history_ascending_filter_with_limit() {
        let handle = EventBusHandle::new(16);

        let target_event = sample_cloud_event(
            "target",
            "1",
            1,
            "com.impierce.unicore.target.created",
            serde_json::json!({}),
            Some(Utc::now()),
        );
        handle.publish(target_event.clone());

        for index in 2..=10 {
            let filler = sample_cloud_event(
                "filler",
                &index.to_string(),
                1,
                "com.impierce.unicore.filler.created",
                serde_json::json!({}),
                Some(Utc::now()),
            );
            handle.publish(filler);
        }

        let filter = EventFilter {
            sources: vec!["/services/target".to_string()],
            ..Default::default()
        };

        // Query with limit Some(5)
        let result = handle.history_ascending(&filter, None, Some(5)).await.unwrap();
        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].id, target_event.id);

        // Query with unbounded limit None
        let result_unbounded = handle.history_ascending(&filter, None, None).await.unwrap();
        assert_eq!(result_unbounded.events.len(), 1);
        assert_eq!(result_unbounded.events[0].id, target_event.id);
    }

    #[tokio::test]
    async fn test_history_ascending_propagates_reader_error() {
        struct FailingReader;

        #[async_trait]
        impl EventHistoryReader for FailingReader {
            async fn history_ascending(
                &self,
                _filter: &EventFilter,
                _resume: Option<&ResumeAfter>,
                _limit: Option<usize>,
            ) -> Result<HistoryAscendingResult, EventBusError> {
                Err(EventBusError::Source("connection timeout".to_string()))
            }

            async fn event(&self, _event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
                unreachable!("this test looks up no event")
            }
        }

        let handle = EventBusHandle::new(16);
        handle.set_history_reader(Arc::new(FailingReader));

        let filter = EventFilter::default();
        let result = handle.history_ascending(&filter, None, None).await;
        assert!(matches!(result, Err(EventBusError::Source(msg)) if msg == "connection timeout"));
    }

    #[tokio::test]
    async fn in_memory_history_is_dropped_once_a_history_reader_is_set() {
        struct EmptyReader;

        #[async_trait]
        impl EventHistoryReader for EmptyReader {
            async fn history_ascending(
                &self,
                _filter: &EventFilter,
                _resume: Option<&ResumeAfter>,
                _limit: Option<usize>,
            ) -> Result<HistoryAscendingResult, EventBusError> {
                Ok(HistoryAscendingResult::default())
            }

            async fn event(&self, _event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
                unreachable!("this test looks up no event")
            }
        }

        let event = |sequence| {
            sample_cloud_event(
                "offer",
                "abc",
                sequence,
                "OfferCreated",
                serde_json::json!({"id": "abc"}),
                None,
            )
        };
        let handle = EventBusHandle::new(16);
        handle.publish(event(1));
        assert_eq!(handle.history(&EventFilter::default(), 10).len(), 1);

        handle.set_history_reader(Arc::new(EmptyReader));
        assert!(handle.history(&EventFilter::default(), 10).is_empty());

        let mut stream = handle.subscribe(EventFilter::default());
        handle.publish(event(2));
        assert!(handle.history(&EventFilter::default(), 10).is_empty());
        assert_eq!(stream.next().await.unwrap().unwrap().id, event(2).id);
    }

    #[tokio::test]
    async fn test_attach_source_resumes_from_last_position() {
        struct MockEventSource {
            attempts: Arc<std::sync::atomic::AtomicUsize>,
        }

        #[async_trait]
        impl EventSource for MockEventSource {
            async fn open(&self, from: SubscribePosition) -> Result<EventSourceStream, EventBusError> {
                let attempt = self.attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if attempt == 0 {
                    assert_eq!(from, SubscribePosition::Live);
                    let event =
                        CloudEvent::new("com.impierce.unicore.test.created", "/services/test").with_id("test:1:1");
                    let source_event = SourceEvent::new(event, Some(Position(vec![42])));
                    let stream = futures::stream::iter(vec![Ok(source_event)]);
                    Ok(Box::pin(stream))
                } else {
                    assert_eq!(from, SubscribePosition::From(Position(vec![42])));
                    let event =
                        CloudEvent::new("com.impierce.unicore.test.updated", "/services/test").with_id("test:1:2");
                    let source_event = SourceEvent::new(event, Some(Position(vec![43])));
                    let stream = futures::stream::iter(vec![Ok(source_event)]);
                    Ok(Box::pin(stream))
                }
            }
        }

        let handle = EventBusHandle::new(16);
        let mut subscriber = handle.subscribe(EventFilter::default());

        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let join_handle = handle.attach_source(MockEventSource {
            attempts: attempts.clone(),
        });

        let first = tokio::time::timeout(std::time::Duration::from_millis(500), subscriber.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.id, "test:1:1");

        // After stream 1 ends, reconnect should pass From(Position(vec![42]))
        let second = tokio::time::timeout(std::time::Duration::from_secs(2), subscriber.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(second.id, "test:1:2");

        join_handle.abort();
    }

    #[tokio::test]
    async fn test_attach_source_falls_back_to_live_on_repeated_resume_failures() {
        struct StalePositionSource {
            calls: Arc<std::sync::atomic::AtomicUsize>,
            recovered: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait]
        impl EventSource for StalePositionSource {
            async fn open(&self, from: SubscribePosition) -> Result<EventSourceStream, EventBusError> {
                let call_idx = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                match from {
                    SubscribePosition::Live if call_idx == 0 => {
                        let event =
                            CloudEvent::new("com.impierce.unicore.test.init", "/services/test").with_id("test:1:1");
                        let source_event = SourceEvent::new(event, Some(Position(vec![99])));
                        Ok(Box::pin(futures::stream::iter(vec![Ok(source_event)])))
                    }
                    SubscribePosition::From(_) => Err(EventBusError::Source("ChangeStreamHistoryLost".to_string())),
                    SubscribePosition::Live => {
                        self.recovered.store(true, std::sync::atomic::Ordering::SeqCst);
                        let event = CloudEvent::new("com.impierce.unicore.test.recovered", "/services/test")
                            .with_id("test:1:2");
                        Ok(Box::pin(futures::stream::iter(vec![Ok(SourceEvent::new(event, None))])))
                    }
                }
            }
        }

        let handle = EventBusHandle::new(16);
        let mut subscriber = handle.subscribe(EventFilter::default());

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recovered = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let join_handle = handle.attach_source(StalePositionSource {
            calls: calls.clone(),
            recovered: recovered.clone(),
        });

        let first = tokio::time::timeout(std::time::Duration::from_millis(500), subscriber.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.id, "test:1:1");

        // After 3 failed attempts from position, attach_source falls back to Live and yields second event
        let second = tokio::time::timeout(std::time::Duration::from_secs(12), subscriber.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(second.id, "test:1:2");
        assert!(recovered.load(std::sync::atomic::Ordering::SeqCst));

        join_handle.abort();
    }

    #[derive(Default, Debug, Serialize, Deserialize)]
    struct MockAggregate;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    enum MockEvent {
        Created,
    }

    impl cqrs_es::DomainEvent for MockEvent {
        fn event_type(&self) -> String {
            "Created".to_string()
        }
        fn event_version(&self) -> String {
            "1.0".to_string()
        }
    }

    impl cqrs_es::Aggregate for MockAggregate {
        const TYPE: &'static str = "Mock";
        type Command = ();
        type Event = MockEvent;
        type Error = std::convert::Infallible;
        type Services = ();

        async fn handle(
            &mut self,
            (): Self::Command,
            (): &Self::Services,
            _: &cqrs_es::event_sink::EventSink<Self>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn apply(&mut self, _: Self::Event) {}
    }

    impl crate::integration_event::IntegrationEvent for MockEvent {
        const SOURCE: &'static str = "/services/mock";
        const DOCS: crate::integration_event::IntegrationEventGroupDoc =
            crate::integration_event::IntegrationEventGroupDoc {
                name: "MockEvent",
                source: "/services/mock",
                description: "Mock integration event.",
                variants: &[],
            };

        fn event_type(&self) -> &'static str {
            "com.impierce.unicore.mock.created"
        }

        fn subject(&self) -> Option<String> {
            None
        }
    }

    impl ProjectIntegrationEvent for MockAggregate {
        type IntegrationEvent = MockEvent;

        fn project_integration_event(envelope: &EventEnvelope<Self>) -> Option<CloudEvent> {
            use crate::integration_event::IntegrationEvent as _;
            envelope.payload.clone().into_projected_cloud_event(envelope).ok()
        }
    }

    #[tokio::test]
    async fn test_query_dispatch_preserves_metadata_timestamp() {
        let handle = EventBusHandle::new(16);
        let mut subscriber = handle.subscribe(EventFilter::default());

        let expected_time = DateTime::parse_from_rfc3339("2026-01-15T10:30:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let mut metadata = std::collections::HashMap::new();
        metadata.insert("timestamp".to_string(), "2026-01-15T10:30:00Z".to_string());

        let envelope = cqrs_es::EventEnvelope {
            aggregate_id: "agg-1".to_string(),
            sequence: 1,
            payload: MockEvent::Created,
            metadata,
        };

        Query::<MockAggregate>::dispatch(&handle, "agg-1", &[envelope]).await;

        let received = subscriber.next().await.unwrap().unwrap();
        assert_eq!(received.time, Some(expected_time));
    }

    #[tokio::test]
    async fn test_query_dispatch_preserves_metadata_caller() {
        let handle = EventBusHandle::new(16);
        let mut subscriber = handle.subscribe(EventFilter::default());

        let mut metadata = std::collections::HashMap::new();
        metadata.insert("timestamp".to_string(), "2026-01-15T10:30:00Z".to_string());
        metadata.insert("callerid".to_string(), "user-123".to_string());
        metadata.insert("callertype".to_string(), "user".to_string());

        let envelope = cqrs_es::EventEnvelope {
            aggregate_id: "agg-1".to_string(),
            sequence: 1,
            payload: MockEvent::Created,
            metadata,
        };

        Query::<MockAggregate>::dispatch(&handle, "agg-1", &[envelope]).await;

        let received = subscriber.next().await.unwrap().unwrap();
        assert_eq!(received.extension.callerid.as_deref(), Some("user-123"));
        assert_eq!(received.extension.callertype.as_deref(), Some("user"));
    }

    #[test]
    fn test_cloud_event_extension_flattening() {
        let event = CloudEvent::new("com.impierce.unicore.test", "/services/test")
            .with_caller(Some("user-123".into()), Some("user".into()));

        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json.get("callerid"), Some(&serde_json::json!("user-123")));
        assert_eq!(json.get("callertype"), Some(&serde_json::json!("user")));
        assert!(json.get("extension").is_none());

        let deserialized: CloudEvent = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.extension.callerid.as_deref(), Some("user-123"));
        assert_eq!(deserialized.extension.callertype.as_deref(), Some("user"));
    }

    #[test]
    fn test_cloud_event_deserialization_without_extension() {
        let json = serde_json::json!({
            "id": "event-1",
            "source": "/services/test",
            "specversion": "1.0",
            "type": "com.impierce.unicore.test",
        });

        let deserialized: CloudEvent = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.extension.callerid, None);
        assert_eq!(deserialized.extension.callertype, None);
    }

    #[tokio::test]
    async fn resuming_after_an_events_position_resumes_after_the_event() {
        let handle = EventBusHandle::new(16);
        for sequence in 1..=3 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }
        let position = handle.event("credential:cred-1:2").await.unwrap().unwrap().position;

        let resumed = handle
            .history_ascending(&EventFilter::default(), Some(&ResumeAfter::Position(position)), None)
            .await
            .unwrap();

        assert_eq!(
            resumed.events.iter().map(|event| event.id.as_str()).collect::<Vec<_>>(),
            ["credential:cred-1:3"]
        );
    }

    #[tokio::test]
    async fn history_ascending_reports_truncation_when_resume_hits_the_limit() {
        let handle = EventBusHandle::new(16);
        for sequence in 1..=5 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }

        let filter = EventFilter::default();

        // Three events follow `cred-1:2`, so a limit of two stops short of exhausting them.
        let result = handle
            .history_ascending(
                &filter,
                Some(&ResumeAfter::Event("credential:cred-1:2".to_string())),
                Some(2),
            )
            .await
            .unwrap();
        assert_eq!(result.events.len(), 2);
        assert!(result.truncated);
        assert!(!result.gap_detected);

        // A limit that exactly covers the remaining events is not truncation.
        let result = handle
            .history_ascending(
                &filter,
                Some(&ResumeAfter::Event("credential:cred-1:2".to_string())),
                Some(3),
            )
            .await
            .unwrap();
        assert_eq!(result.events.len(), 3);
        assert!(!result.truncated);

        // Neither is a limit wider than what remains.
        let result = handle
            .history_ascending(
                &filter,
                Some(&ResumeAfter::Event("credential:cred-1:2".to_string())),
                Some(100),
            )
            .await
            .unwrap();
        assert_eq!(result.events.len(), 3);
        assert!(!result.truncated);
    }

    #[tokio::test]
    async fn history_ascending_does_not_report_truncation_for_the_latest_events() {
        let handle = EventBusHandle::new(16);
        for sequence in 1..=5 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }

        // Without `last_event_id` the caller asked for the latest N; older events being left out
        // is the requested semantics, not a gap.
        let result = handle
            .history_ascending(&EventFilter::default(), None, Some(2))
            .await
            .unwrap();
        assert_eq!(result.events.len(), 2);
        assert!(!result.truncated);

        // An unresolvable `last_event_id` falls back to the same "latest N" shape, and is already
        // signalled by `gap_detected`.
        let result = handle
            .history_ascending(
                &EventFilter::default(),
                Some(&ResumeAfter::Event("credential:cred-1:999".to_string())),
                Some(2),
            )
            .await
            .unwrap();
        assert!(result.gap_detected);
        assert!(!result.truncated);
    }

    #[test]
    fn dedup_window_evicts_by_count() {
        let mut window = DedupWindow::with_limits(Duration::from_mins(10), 3);

        assert!(window.insert("a"));
        assert!(window.insert("b"));
        assert!(window.insert("c"));
        // Still inside the window.
        assert!(!window.insert("a"));

        // "d" pushes the window past its cap, evicting the oldest entry.
        assert!(window.insert("d"));
        assert!(window.insert("a"), "oldest entry should have been evicted");
    }

    #[test]
    fn dedup_window_evicts_by_age() {
        let mut window = DedupWindow::with_limits(Duration::ZERO, DEDUP_WINDOW_MAX_ENTRIES);

        assert!(window.insert("a"));
        // A zero TTL expires every entry before the next insert is checked.
        assert!(window.insert("a"));
    }

    #[tokio::test]
    async fn publish_suppresses_duplicates_beyond_the_history_ring_buffer() {
        let handle = EventBusHandle::new(4096);

        let replayed = sample_cloud_event(
            "credential",
            "cred-0",
            1,
            "com.impierce.unicore.issuance.credential.issued",
            serde_json::json!({}),
            None,
        );
        handle.publish(replayed.clone());

        // Fill well past the 500-event history ring-buffer.
        for sequence in 1..=600 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-filler",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }

        let mut subscriber = handle.subscribe(EventFilter::default());

        // Replayed by the change stream: long gone from the ring-buffer, still inside the window.
        handle.publish(replayed.clone());

        let follow_up = sample_cloud_event(
            "credential",
            "cred-1",
            1,
            "com.impierce.unicore.issuance.credential.issued",
            serde_json::json!({}),
            None,
        );
        handle.publish(follow_up.clone());

        let received = subscriber.next().await.unwrap().unwrap();
        assert_eq!(
            received.id, follow_up.id,
            "replayed duplicate should not have been broadcast"
        );
    }

    #[tokio::test]
    async fn history_ascending_treats_a_zero_limit_as_live_only() {
        let handle = EventBusHandle::new(16);
        for sequence in 1..=5 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }

        // `?limit=0` asks for no catch-up at all, so events existing after the resume point is not
        // truncation. The MongoDB reader returns early for the same reason.
        let result = handle
            .history_ascending(
                &EventFilter::default(),
                Some(&ResumeAfter::Event("credential:cred-1:2".to_string())),
                Some(0),
            )
            .await
            .unwrap();
        assert!(result.events.is_empty());
        assert!(!result.truncated, "a live-only request must not report truncation");

        // Without a resume point the other branches already behaved this way.
        let result = handle
            .history_ascending(&EventFilter::default(), None, Some(0))
            .await
            .unwrap();
        assert!(result.events.is_empty());
        assert!(!result.truncated);
    }

    /// A bus holding the events `credential:cred-1:1` to `credential:cred-1:5`, in order.
    fn five_events() -> EventBusHandle {
        let handle = EventBusHandle::new(BROADCAST_CAPACITY);
        for sequence in 1..=5 {
            handle.publish(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }
        handle
    }

    /// Room for every event these tests publish.
    const BROADCAST_CAPACITY: usize = 16;

    fn ids(result: &HistoryAscendingResult) -> Vec<&str> {
        result.events.iter().map(|event| event.id.as_str()).collect()
    }

    #[tokio::test]
    async fn resuming_from_a_position_continues_after_it() {
        let handle = five_events();
        let after_second = ResumeAfter::Event("credential:cred-1:2".to_string());
        let truncated = handle
            .history_ascending(&EventFilter::default(), Some(&after_second), Some(1))
            .await
            .unwrap();
        let position = ResumeAfter::Position(truncated.resume_after.unwrap());

        let resumed = handle
            .history_ascending(&EventFilter::default(), Some(&position), Some(1))
            .await
            .unwrap();

        assert_eq!(ids(&resumed), ["credential:cred-1:4"]);
    }

    #[tokio::test]
    async fn an_event_id_is_still_accepted() {
        let after_fourth = ResumeAfter::Event("credential:cred-1:4".to_string());

        let resumed = five_events()
            .history_ascending(&EventFilter::default(), Some(&after_fourth), None)
            .await
            .unwrap();

        assert_eq!(ids(&resumed), ["credential:cred-1:5"]);
    }

    #[tokio::test]
    async fn a_position_of_another_history_is_a_gap() {
        let handle = five_events();
        let after_second = ResumeAfter::Event("credential:cred-1:2".to_string());
        let truncated = handle
            .history_ascending(&EventFilter::default(), Some(&after_second), Some(1))
            .await
            .unwrap();
        let earlier_process = {
            let mut bytes = truncated.resume_after.unwrap().as_bytes().to_vec();
            bytes[0] ^= 0xff;
            ResumeAfter::Position(HistoryPosition::new(bytes))
        };

        let resumed = handle
            .history_ascending(&EventFilter::default(), Some(&earlier_process), None)
            .await
            .unwrap();

        assert!(resumed.gap_detected);
    }

    #[tokio::test]
    async fn a_position_another_store_gave_is_unsupported() {
        let mongo_like = ResumeAfter::Position(HistoryPosition::new(vec![0; 12]));

        let result = five_events()
            .history_ascending(&EventFilter::default(), Some(&mongo_like), None)
            .await;

        assert!(matches!(result, Err(EventBusError::UnsupportedPosition)));
    }

    #[test]
    fn a_position_reads_back_as_itself() {
        let position = HistoryPosition::new(vec![0x00, 0xab, 0x10]);

        assert_eq!(
            ResumeAfter::parse(&position.to_string()).unwrap(),
            ResumeAfter::Position(position)
        );
    }

    #[test]
    fn a_last_event_id_that_is_not_a_position_is_an_event_id() {
        assert_eq!(
            ResumeAfter::parse("credential:cred-1:2").unwrap(),
            ResumeAfter::Event("credential:cred-1:2".to_string())
        );
    }

    #[test]
    fn a_position_with_a_character_that_is_not_ascii_is_unsupported() {
        assert!(matches!(
            ResumeAfter::parse("position.a\u{e9}b"),
            Err(EventBusError::UnsupportedPosition)
        ));
    }

    /// In-memory history after `count` events were pushed, so it issued sequence numbers `0..count`.
    fn retained_history(count: usize) -> RetainedHistory {
        let mut history = RetainedHistory::new();
        for sequence in 0..count {
            history.push(sample_cloud_event(
                "credential",
                "cred-1",
                sequence,
                "com.impierce.unicore.issuance.credential.issued",
                serde_json::json!({}),
                None,
            ));
        }
        history
    }

    #[test]
    fn a_position_whose_next_event_was_evicted_is_a_gap() {
        // Two past capacity, so sequences 0 and 1 are evicted and the event after sequence 0 is gone.
        let history = retained_history(HISTORY_CAPACITY + 2);

        let start = history
            .index_after(&ResumeAfter::Position(history.position(0)))
            .unwrap();

        assert_eq!(start, None);
    }

    #[test]
    fn a_position_not_yet_issued_is_a_gap() {
        let history = retained_history(1);

        let start = history
            .index_after(&ResumeAfter::Position(history.position(1)))
            .unwrap();

        assert_eq!(start, None);
    }

    #[test]
    fn a_position_without_hex_digits_is_unsupported() {
        assert!(matches!(
            ResumeAfter::parse("position."),
            Err(EventBusError::UnsupportedPosition)
        ));
    }

    #[test]
    fn a_position_with_an_odd_number_of_hex_digits_is_unsupported() {
        assert!(matches!(
            ResumeAfter::parse("position.abc"),
            Err(EventBusError::UnsupportedPosition)
        ));
    }

    #[test]
    fn text_that_starts_like_a_position_but_is_not_one_is_unsupported() {
        assert!(matches!(
            ResumeAfter::parse("position.xyz"),
            Err(EventBusError::UnsupportedPosition)
        ));
    }
}
