//! A connection to another organisation, known by the URL of its credential issuer: subject
//! `/identity/connection/<id>`. Every command declares "state as read". A connection is added once; it is synced, its
//! changes accepted or removed only while it exists.
//!
//! The calls to the issuer (its metadata, its DID configuration, the DID documents and linked presentations of the
//! DIDs it links) gather what a decision takes: the facade makes them before the decision, once the connection was
//! read from its events and found to allow the command, and hands the outcome to the decider ([`Fetched`]). The
//! deciders call nothing.

use crate::error::ConnectionError::{
    self, AlreadyExists, ConnectionNotFound, CredentialIssuerMetadataFetchFailed, MissingDomain,
    PendingChangesWithoutDids, TooLarge,
};
use crate::schemas::event;
use crate::services::{DidConfigurationError, IdentityServices, LinkedDid};
use crate::subjects::CONNECTIONS;
use crate::values::connection::{
    ConnectionDisplayProperties, DomainLinkageValidation, LinkedVpValidation, LogoProperties, PendingChanges,
    Validation, ValidationResult,
};
use crate::Id;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use identity_kit::did::Did;
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use url::Url;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionAdded {
    pub connection_id: String,
    pub display: Option<ConnectionDisplayProperties>,
    pub url: Url,
    pub dids: Vec<Did>,
    pub first_interacted_at: Option<DateTime<Utc>>,
    pub last_interacted_at: Option<DateTime<Utc>>,
    pub validations: Vec<Validation>,
}
event!(ConnectionAdded, "com.impierce.unicore.identity.connection.added");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionRemoved {
    pub connection_id: String,
}
event!(ConnectionRemoved, "com.impierce.unicore.identity.connection.removed");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionSynced {
    pub connection_id: String,
    pub validations: Vec<Validation>,
    pub pending_changes: Option<PendingChanges>,
    pub last_interacted_at: Option<DateTime<Utc>>,
}
event!(ConnectionSynced, "com.impierce.unicore.identity.connection.synced");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionChangesAccepted {
    pub connection_id: String,
    pub display: Option<ConnectionDisplayProperties>,
    pub dids: Vec<Did>,
    pub last_interacted_at: Option<DateTime<Utc>>,
    pub pending_changes: Option<PendingChanges>,
}
event!(
    ConnectionChangesAccepted,
    "com.impierce.unicore.identity.connection.changes-accepted"
);

#[derive(Clone, Debug, PartialEq, Events)]
pub enum ConnectionEvent {
    Added(ConnectionAdded),
    Removed(ConnectionRemoved),
    Synced(ConnectionSynced),
    ChangesAccepted(ConnectionChangesAccepted),
}

impl ConnectionEvent {
    /// The ID of the connection the event carries.
    #[must_use]
    pub fn connection_id(&self) -> &str {
        match self {
            Self::Added(ConnectionAdded { connection_id, .. })
            | Self::Removed(ConnectionRemoved { connection_id })
            | Self::Synced(ConnectionSynced { connection_id, .. })
            | Self::ChangesAccepted(ConnectionChangesAccepted { connection_id, .. }) => connection_id,
        }
    }
}

/// A connection as its events say. It exists while its ID is set: from `added`, or any later event, to `removed`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Connection {
    /// Whether the subject has any event.
    pub known: bool,
    pub connection_id: String,
    pub url: Option<Url>,
    // TODO: How do we want to make distinction between issuer, holder, and verifier capabilities of the `Connection`?
    pub dids: Vec<Did>,
    pub display: Option<ConnectionDisplayProperties>,
    pub pending_changes: Option<PendingChanges>,
}

impl Connection {
    #[must_use]
    pub fn exists(&self) -> bool {
        !self.connection_id.is_empty()
    }
}

impl State for Connection {
    type Event = ConnectionEvent;

    fn evolve(mut self, event: &ConnectionEvent) -> Self {
        self.known = true;
        match event.clone() {
            ConnectionEvent::Added(added) => {
                self.connection_id = added.connection_id;
                self.display = added.display;
                self.url = Some(added.url);
                self.dids = added.dids;
            }
            ConnectionEvent::Synced(synced) => {
                self.connection_id = synced.connection_id;
                self.pending_changes = synced.pending_changes;
            }
            ConnectionEvent::ChangesAccepted(accepted) => {
                self.connection_id = accepted.connection_id;
                self.display = accepted.display;
                self.dids = accepted.dids;
                self.pending_changes = accepted.pending_changes;
            }
            ConnectionEvent::Removed(_) => self.connection_id = String::new(),
        }
        self
    }
}

/// The type of the deciders of a connection.
pub type ConnectionDecider<C> = Decider<C, Connection, ConnectionError>;

/// The subject of the connection `connection_id`.
#[must_use]
pub fn subject(connection_id: &Id) -> Subject {
    CONNECTIONS.build(&[connection_id])
}

/// Implements the traits of a command of a connection: its operation name, as the context before authorized and logged
/// it, its subject, and "state as read".
macro_rules! connection_command {
    ($command:ident, $operation:literal) => {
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
                subject(&self.connection_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddConnection {
    pub connection_id: Id,
    pub url: Url,
}
connection_command!(AddConnection, "identity.connections.add");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConnection {
    pub connection_id: Id,
}
connection_command!(SyncConnection, "identity.connections.sync");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptConnectionChanges {
    pub connection_id: Id,
}
connection_command!(AcceptConnectionChanges, "identity.connections.changes.accept");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveConnection {
    pub connection_id: Id,
}
connection_command!(RemoveConnection, "identity.connections.remove");

/// What the facade fetched from an issuer for one decision, at `now`.
#[derive(Debug)]
pub struct Fetched {
    pub now: DateTime<Utc>,
    /// The display of the metadata, or why the metadata could not be had.
    pub metadata: Result<Option<ConnectionDisplayProperties>, String>,
    /// The DIDs the DID configuration links, each with the outcome of validating its linkage, or why the DID
    /// configuration could not be had.
    pub linked_dids: Result<Vec<LinkedDid>, DidConfigurationError>,
    /// The validations of the linked presentations the DID documents of the linked DIDs advertise.
    pub presentations: Vec<LinkedVpValidation>,
}

impl Fetched {
    /// Nothing fetched, for a decision that refuses before it looks at what was fetched.
    #[must_use]
    pub fn nothing(now: DateTime<Utc>) -> Self {
        Self {
            now,
            metadata: Err("nothing was fetched".to_string()),
            linked_dids: Ok(vec![]),
            presentations: vec![],
        }
    }

    /// Fetches from the issuer at `url`, at `now`: the metadata first, and only if it could be had, the DID
    /// configuration and the linked presentations, as the context before fetches them.
    pub async fn from(services: &IdentityServices, url: &Url, now: DateTime<Utc>) -> Self {
        let metadata = match services.fetch_credential_issuer_metadata(url).await {
            Ok(metadata) => metadata,
            Err(error) => {
                let reason = match error {
                    CredentialIssuerMetadataFetchFailed(reason) => reason,
                    other => other.to_string(),
                };
                return Self {
                    now,
                    metadata: Err(reason),
                    linked_dids: Ok(vec![]),
                    presentations: vec![],
                };
            }
        };
        let linked_dids = services.fetch_linked_dids(url).await;
        let presentations = match &linked_dids {
            Ok(linked_dids) => Box::pin(services.fetch_linked_vp_validations(linked_dids)).await,
            Err(_) => vec![],
        };
        Self {
            now,
            metadata: Ok(display_of(metadata)),
            linked_dids,
            presentations,
        }
    }
}

/// The first display of `metadata`, if it has a name.
fn display_of(metadata: CredentialIssuerMetadata) -> Option<ConnectionDisplayProperties> {
    metadata
        .display
        .and_then(|displays: Vec<serde_json::Value>| displays.first().cloned())
        .and_then(|display: serde_json::Value| {
            Some(ConnectionDisplayProperties {
                name: display.get("name")?.as_str().map(String::from),
                locale: display
                    .get("locale")
                    .and_then(|locale| locale.as_str().map(String::from)),
                logo: display.get("logo").map(|logo| LogoProperties {
                    uri: logo.get("uri").and_then(|uri| uri.as_str()?.parse().ok()),
                    alt_text: logo.get("alt_text").and_then(|alt| alt.as_str().map(String::from)),
                }),
            })
        })
}

/// One [`DomainLinkageValidation`] per linked DID, or one of the domain as a whole when no DID could be had, and the
/// linked DIDs, as the context before records them.
fn domain_linkage_validations(
    domain: &Url,
    linked_dids: &Result<Vec<LinkedDid>, DidConfigurationError>,
    now: DateTime<Utc>,
) -> (Vec<LinkedDid>, Vec<Validation>) {
    let domain_failure = |error: String| {
        vec![Validation::DomainLinkage(DomainLinkageValidation {
            domain: domain.clone(),
            did: None,
            result: ValidationResult {
                valid: false,
                error: Some(error),
                last_validated_at: now,
            },
        })]
    };
    let linked_dids = match linked_dids {
        Ok(linked_dids) => linked_dids.clone(),
        Err(error) => {
            return (
                vec![],
                domain_failure(format!("Failed to resolve the domain's DID configuration: {error}")),
            );
        }
    };
    if linked_dids.is_empty() {
        return (
            linked_dids,
            domain_failure("No linked DIDs found in the domain's DID configuration".to_string()),
        );
    }
    let validations = linked_dids
        .iter()
        .map(|linked| {
            Validation::DomainLinkage(DomainLinkageValidation {
                domain: domain.clone(),
                did: Some(linked.did.to_string()),
                result: ValidationResult {
                    valid: linked.domain_linkage_valid,
                    error: linked.domain_linkage_error.clone(),
                    last_validated_at: now,
                },
            })
        })
        .collect();
    (linked_dids, validations)
}

/// The events, or [`ConnectionError::TooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, id: &Id, events: Vec<ConnectionEvent>) -> Result<Vec<ConnectionEvent>, ConnectionError> {
    if size.all_fit(&subject(id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Adds a connection once, with what was fetched from its issuer: refused if the connection has an event, or if its
/// metadata could not be had.
#[must_use]
pub fn add_connection(size: EventSize, fetched: Arc<Fetched>) -> ConnectionDecider<AddConnection> {
    Decider::new(move |command: AddConnection, connection: Connection| {
        let size = size.clone();
        let fetched = Arc::clone(&fetched);
        async move {
            if connection.known {
                return Err(AlreadyExists);
            }
            let display = fetched.metadata.clone().map_err(CredentialIssuerMetadataFetchFailed)?;
            let now = fetched.now;
            let (linked_dids, mut validations) = domain_linkage_validations(&command.url, &fetched.linked_dids, now);
            validations.extend(fetched.presentations.iter().cloned().map(Validation::LinkedVp));
            let added = ConnectionAdded {
                connection_id: command.connection_id.to_string(),
                display,
                url: command.url,
                dids: linked_dids.into_iter().map(|linked| linked.did).collect(),
                first_interacted_at: Some(now),
                last_interacted_at: Some(now),
                validations,
            };
            fitting(&size, &command.connection_id, vec![ConnectionEvent::Added(added)])
        }
    })
}

/// Whether `connection` allows a sync, before anything is fetched: it exists and has its URL, which it returns.
///
/// # Errors
///
/// If the connection does not exist or has no URL.
pub fn url_to_sync(connection: &Connection, connection_id: &Id) -> Result<Url, ConnectionError> {
    if !connection.exists() {
        return Err(ConnectionNotFound);
    }
    connection
        .url
        .clone()
        .ok_or_else(|| MissingDomain(connection_id.to_string()))
}

/// Syncs a connection that exists and has its URL with what was fetched from its issuer: proposes the found display
/// and DIDs as pending changes if they differ from the connection's. An unavailable DID configuration proposes the
/// stored DIDs.
#[must_use]
pub fn sync_connection(size: EventSize, fetched: Arc<Fetched>) -> ConnectionDecider<SyncConnection> {
    Decider::new(move |command: SyncConnection, connection: Connection| {
        let size = size.clone();
        let fetched = Arc::clone(&fetched);
        async move {
            let url = url_to_sync(&connection, &command.connection_id)?;
            let display = fetched.metadata.clone().map_err(CredentialIssuerMetadataFetchFailed)?;
            let keep_stored_dids = matches!(fetched.linked_dids, Err(DidConfigurationError::Unavailable(_)));
            let now = fetched.now;
            let (linked_dids, mut validations) = domain_linkage_validations(&url, &fetched.linked_dids, now);
            let dids = if keep_stored_dids {
                connection.dids.clone()
            } else {
                linked_dids.into_iter().map(|linked| linked.did).collect()
            };
            validations.extend(fetched.presentations.iter().cloned().map(Validation::LinkedVp));
            let proposed = PendingChanges {
                dids: Some(dids),
                display,
            };
            let current = PendingChanges {
                dids: Some(connection.dids.clone()),
                display: connection.display.clone(),
            };
            let synced = ConnectionSynced {
                connection_id: command.connection_id.to_string(),
                validations,
                pending_changes: (proposed != current).then_some(proposed),
                last_interacted_at: Some(now),
            };
            fitting(&size, &command.connection_id, vec![ConnectionEvent::Synced(synced)])
        }
    })
}

/// Accepts the pending changes of a connection that exists, at `now`; without pending changes, publishes nothing.
#[must_use]
pub fn accept_connection_changes(now: DateTime<Utc>) -> ConnectionDecider<AcceptConnectionChanges> {
    Decider::new(
        move |command: AcceptConnectionChanges, connection: Connection| async move {
            if !connection.exists() {
                return Err(ConnectionNotFound);
            }
            let Some(pending) = connection.pending_changes else {
                return Ok(vec![]);
            };
            let dids = pending.dids.ok_or(PendingChangesWithoutDids)?;
            Ok(vec![ConnectionEvent::ChangesAccepted(ConnectionChangesAccepted {
                connection_id: command.connection_id.to_string(),
                display: pending.display,
                dids,
                last_interacted_at: Some(now),
                pending_changes: None,
            })])
        },
    )
}

/// Removes a connection that exists.
#[must_use]
pub fn remove_connection() -> ConnectionDecider<RemoveConnection> {
    Decider::new(|command: RemoveConnection, connection: Connection| async move {
        if !connection.exists() {
            return Err(ConnectionNotFound);
        }
        Ok(vec![ConnectionEvent::Removed(ConnectionRemoved {
            connection_id: command.connection_id.to_string(),
        })])
    })
}
