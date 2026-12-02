//! An event publisher on `ArchitectureKit`: a configured forwarder of integration events, from its creation to its
//! deletion. Subject `/event-publishing/event-publisher/<ID>`, the ID a UUID the facade generates.
//!
//! The deciders port the command handlers of the aggregate on `cqrs-es` (`domain::event_publisher::command::handle`)
//! with the same rules and refusals; the time of an event comes from the clock of the settings. Every command declares
//! "state as read", so that of two commands at the same time on one publisher one meets a conflict, which the store
//! decides again (`facade`). An event that would not fit into an event of 64 KiB is refused with
//! [`EventPublisherError::TooLarge`].

use crate::domain::event_publisher::command::handle::create_event_publisher::CreateEventPublisherError;
use crate::domain::event_publisher::command::handle::update_event_publisher::UpdateEventPublisherError;
use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use crate::domain::event_publisher::error::EventPublisherError;
use crate::domain::event_publisher::services::KnownEventTypes;
use crate::schemas::event;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;

/// The event types of the context. [`event_types::name_of`] recovers the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the event publishing context.
    pub const PREFIX: &str = "com.impierce.unicore.event-publishing.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("event-publisher", "created")`.
    #[must_use]
    pub fn name_of(event_type: &str) -> Option<(&str, &str)> {
        event_type.strip_prefix(PREFIX)?.split_once('.')
    }

    /// The event type of an event of the model.
    #[must_use]
    pub fn of(aggregate: &str, event: &str) -> String {
        format!("{PREFIX}{aggregate}.{event}")
    }
}

/// The subjects of the context: one per publisher, by its ID.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use std::sync::LazyLock;

    /// The name of the aggregate in the model, which is also the segment of its root.
    pub const EVENT_PUBLISHER: &str = "event-publisher";

    pub static EVENT_PUBLISHERS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/event-publishing/event-publisher/{id}"));

    /// The root below which the subjects of the publishers are.
    #[must_use]
    pub fn root() -> Subject {
        EVENT_PUBLISHERS.root()
    }

    /// The subject of the publisher `id`, if the ID can be a segment of a subject. The IDs the facade generates are
    /// UUIDs, which always can; an ID that cannot names no publisher.
    #[must_use]
    pub fn of(id: &str) -> Option<Subject> {
        EVENT_PUBLISHERS.try_build(&[id]).ok()
    }
}

/// The ID of a publisher whose ID can be a segment of a subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherId {
    id: String,
    subject: Subject,
}

impl PublisherId {
    /// `id`, if it can be a segment of a subject.
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        Some(Self {
            id: id.to_string(),
            subject: subjects::of(id)?,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// The subject of the publisher.
    #[must_use]
    pub fn subject(&self) -> Subject {
        self.subject.clone()
    }
}

/// An event publisher was created, with its normalized configuration, header values included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Created {
    /// Equal to the ID of the publisher's subject.
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
    pub occurred_at: DateTime<Utc>,
}
event!(Created, "com.impierce.unicore.event-publishing.event-publisher.created");

/// An event publisher was changed; the event carries every value of the publisher but its ID and creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updated {
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
    pub occurred_at: DateTime<Utc>,
}
event!(Updated, "com.impierce.unicore.event-publishing.event-publisher.updated");

/// An event publisher was enabled; the event repeats its filter and configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activated {
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
    pub occurred_at: DateTime<Utc>,
}
event!(
    Activated,
    "com.impierce.unicore.event-publishing.event-publisher.activated"
);

/// An event publisher was disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deactivated {
    pub occurred_at: DateTime<Utc>,
}
event!(
    Deactivated,
    "com.impierce.unicore.event-publishing.event-publisher.deactivated"
);

/// An event publisher was deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deleted {
    pub occurred_at: DateTime<Utc>,
}
event!(Deleted, "com.impierce.unicore.event-publishing.event-publisher.deleted");

#[derive(Clone, Debug, PartialEq, Eq, Events)]
pub enum PublisherEvent {
    Created(Created),
    Updated(Updated),
    Activated(Activated),
    Deactivated(Deactivated),
    Deleted(Deleted),
}

/// A publisher as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configured {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
    pub created_at: DateTime<Utc>,
    pub last_modified_at: DateTime<Utc>,
}

/// A publisher as its events say: none before its creation and after its deletion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Publisher(pub Option<Configured>);

impl State for Publisher {
    type Event = PublisherEvent;

    fn evolve(mut self, event: &PublisherEvent) -> Self {
        match event {
            PublisherEvent::Created(created) => {
                self.0 = Some(Configured {
                    id: created.id.clone(),
                    name: created.name.clone(),
                    description: created.description.clone(),
                    enabled: created.enabled,
                    filter: created.filter.clone(),
                    config: created.config.clone(),
                    created_at: created.occurred_at,
                    last_modified_at: created.occurred_at,
                });
            }
            PublisherEvent::Updated(updated) => {
                if let Some(publisher) = &mut self.0 {
                    publisher.name.clone_from(&updated.name);
                    publisher.description.clone_from(&updated.description);
                    publisher.enabled = updated.enabled;
                    publisher.filter.clone_from(&updated.filter);
                    publisher.config.clone_from(&updated.config);
                    publisher.last_modified_at = updated.occurred_at;
                }
            }
            PublisherEvent::Activated(activated) => {
                if let Some(publisher) = &mut self.0 {
                    publisher.enabled = true;
                    publisher.filter.clone_from(&activated.filter);
                    publisher.config.clone_from(&activated.config);
                    publisher.last_modified_at = activated.occurred_at;
                }
            }
            PublisherEvent::Deactivated(deactivated) => {
                if let Some(publisher) = &mut self.0 {
                    publisher.enabled = false;
                    publisher.last_modified_at = deactivated.occurred_at;
                }
            }
            PublisherEvent::Deleted(_) => self.0 = None,
        }
        self
    }
}

/// Creates the publisher `id`.
#[derive(Clone, Debug)]
pub struct CreateEventPublisher {
    pub id: PublisherId,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: EventPublisherConfig,
}

/// Changes what is given of the publisher `id`: left out keeps a value, a `description` of `Some(None)` removes it.
#[derive(Clone, Debug)]
#[allow(
    clippy::option_option,
    reason = "left out keeps the description, `null` removes it, as the route reads it"
)]
pub struct UpdateEventPublisher {
    pub id: PublisherId,
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub filter: Option<EventPublisherFilter>,
    pub config: Option<EventPublisherConfig>,
}

/// Enables the publisher `id`.
#[derive(Clone, Debug)]
pub struct ActivateEventPublisher {
    pub id: PublisherId,
}

/// Disables the publisher `id`.
#[derive(Clone, Debug)]
pub struct DeactivateEventPublisher {
    pub id: PublisherId,
}

/// Deletes the publisher `id`.
#[derive(Clone, Debug)]
pub struct DeleteEventPublisher {
    pub id: PublisherId,
}

macro_rules! publisher_command {
    ($command:ident, $operation:path) => {
        impl $command {
            /// The operation name of the command, for authorization and the log, as published before.
            pub const OPERATION: &'static str = $operation;
        }

        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                self.id.subject.clone()
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

publisher_command!(
    CreateEventPublisher,
    crate::application::access::CREATE_PUBLISHER_OPERATION
);
publisher_command!(
    UpdateEventPublisher,
    crate::application::access::UPDATE_PUBLISHER_OPERATION
);
publisher_command!(
    ActivateEventPublisher,
    crate::application::access::ACTIVATE_PUBLISHER_OPERATION
);
publisher_command!(
    DeactivateEventPublisher,
    crate::application::access::DEACTIVATE_PUBLISHER_OPERATION
);
publisher_command!(
    DeleteEventPublisher,
    crate::application::access::DELETE_PUBLISHER_OPERATION
);

/// The time now.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// What the deciders take besides the command and the state: the integration event types filters may name, whether
/// targets on the local network are allowed, the clock and the size limit of an event.
#[derive(Clone)]
pub struct Rules {
    pub known_event_types: KnownEventTypes,
    pub allow_local_network_targets: bool,
    pub clock: Clock,
    pub size: EventSize,
}

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules")
            .field("allow_local_network_targets", &self.allow_local_network_targets)
            .finish_non_exhaustive()
    }
}

/// The type of the deciders of a publisher.
pub type PublisherDecider<C> = Decider<C, Publisher, EventPublisherError>;

/// `events`, or [`EventPublisherError::TooLarge`] if one would not fit into the database on `subject`.
fn fitting(
    rules: &Rules,
    subject: &Subject,
    events: Vec<PublisherEvent>,
) -> Result<Vec<PublisherEvent>, EventPublisherError> {
    if rules.size.all_fit(subject, &events) {
        Ok(events)
    } else {
        Err(EventPublisherError::TooLarge)
    }
}

/// Creates a publisher while none exists under its ID: name and description trimmed, filter and configuration
/// validated and normalized.
#[must_use]
pub fn create_event_publisher(rules: Rules) -> PublisherDecider<CreateEventPublisher> {
    Decider::new(move |command: CreateEventPublisher, publisher: Publisher| {
        let rules = rules.clone();
        async move {
            if publisher.0.is_some() {
                return Err(CreateEventPublisherError::AlreadyExists(command.id.id).into());
            }
            let name = command.name.trim().to_string();
            if name.is_empty() {
                return Err(CreateEventPublisherError::EmptyName.into());
            }
            let description = command
                .description
                .map(|description| description.trim().to_string())
                .filter(|description| !description.is_empty());
            let filter = rules
                .known_event_types
                .validate_and_normalize_filter(command.filter)
                .map_err(CreateEventPublisherError::from)?;
            let config = command
                .config
                .normalized_with_local_network(rules.allow_local_network_targets)
                .map_err(CreateEventPublisherError::from)?;
            let event = PublisherEvent::Created(Created {
                id: command.id.id,
                name,
                description,
                enabled: command.enabled,
                filter,
                config,
                occurred_at: (rules.clock)(),
            });
            fitting(&rules, &command.id.subject, vec![event])
        }
    })
}

/// Changes a publisher that exists; publishes nothing when the normalized values equal the kept ones.
#[must_use]
pub fn update_event_publisher(rules: Rules) -> PublisherDecider<UpdateEventPublisher> {
    Decider::new(move |command: UpdateEventPublisher, publisher: Publisher| {
        let rules = rules.clone();
        async move {
            let current = publisher.0.ok_or(EventPublisherError::EventPublisherNotFound)?;
            let name = match command.name {
                Some(name) => {
                    let trimmed = name.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(UpdateEventPublisherError::EmptyName.into());
                    }
                    trimmed
                }
                None => current.name.clone(),
            };
            let description = match command.description {
                Some(Some(description)) => {
                    let trimmed = description.trim().to_string();
                    (!trimmed.is_empty()).then_some(trimmed)
                }
                Some(None) => None,
                None => current.description.clone(),
            };
            let filter = match command.filter {
                Some(filter) => rules
                    .known_event_types
                    .validate_and_normalize_filter(filter)
                    .map_err(UpdateEventPublisherError::from)?,
                None => current.filter.clone(),
            };
            let config = match command.config {
                Some(config) => config
                    .with_preserved_secrets(&current.config)
                    .map_err(UpdateEventPublisherError::from)?
                    .normalized_with_local_network(rules.allow_local_network_targets)
                    .map_err(UpdateEventPublisherError::from)?,
                None => current.config.clone(),
            };
            if name == current.name
                && description == current.description
                && filter == current.filter
                && config == current.config
            {
                return Ok(Vec::new());
            }
            let event = PublisherEvent::Updated(Updated {
                name,
                description,
                enabled: current.enabled,
                filter,
                config,
                occurred_at: (rules.clock)(),
            });
            fitting(&rules, &command.id.subject, vec![event])
        }
    })
}

/// Enables a publisher that exists; publishes nothing for one enabled.
#[must_use]
pub fn activate_event_publisher(rules: Rules) -> PublisherDecider<ActivateEventPublisher> {
    Decider::new(move |command: ActivateEventPublisher, publisher: Publisher| {
        let rules = rules.clone();
        async move {
            let current = publisher.0.ok_or(EventPublisherError::EventPublisherNotFound)?;
            if current.enabled {
                return Ok(Vec::new());
            }
            let event = PublisherEvent::Activated(Activated {
                filter: current.filter,
                config: current.config,
                occurred_at: (rules.clock)(),
            });
            fitting(&rules, &command.id.subject, vec![event])
        }
    })
}

/// Disables a publisher that exists; publishes nothing for one disabled.
#[must_use]
pub fn deactivate_event_publisher(rules: Rules) -> PublisherDecider<DeactivateEventPublisher> {
    Decider::new(move |_command: DeactivateEventPublisher, publisher: Publisher| {
        let rules = rules.clone();
        async move {
            let current = publisher.0.ok_or(EventPublisherError::EventPublisherNotFound)?;
            if !current.enabled {
                return Ok(Vec::new());
            }
            Ok(vec![PublisherEvent::Deactivated(Deactivated {
                occurred_at: (rules.clock)(),
            })])
        }
    })
}

/// Deletes a publisher that exists, always with an event.
#[must_use]
pub fn delete_event_publisher(rules: Rules) -> PublisherDecider<DeleteEventPublisher> {
    Decider::new(move |_command: DeleteEventPublisher, publisher: Publisher| {
        let rules = rules.clone();
        async move {
            publisher.0.ok_or(EventPublisherError::EventPublisherNotFound)?;
            Ok(vec![PublisherEvent::Deleted(Deleted {
                occurred_at: (rules.clock)(),
            })])
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_that_cannot_be_a_segment_names_no_publisher() {
        assert!(PublisherId::new("6f1c2c43-6ad2-4b4c-9b1e-2b5ffb3f1f3a").is_some());
        for id in ["a/b", "", "x y", "pub\u{0}"] {
            assert!(PublisherId::new(id).is_none(), "{id:?}");
        }
        assert_eq!(
            subjects::of("6f1c2c43-6ad2-4b4c-9b1e-2b5ffb3f1f3a").unwrap().as_str(),
            "/event-publishing/event-publisher/6f1c2c43-6ad2-4b4c-9b1e-2b5ffb3f1f3a"
        );
    }
}
