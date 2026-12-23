//! The reaction of issuance to the events of templates in the library context: the issuer advertises the credential
//! configuration of every published template (see [`CredentialConfigurationProjection`]).
//!
//! It is a projection of `ArchitectureKit` on the tree of the templates, which the application starts with
//! `Library::start_template_projection`: the kit reads the events from the first one on, verifies them, reconnects
//! after a failure that may pass, from the last event applied, and ends the run after one that will not pass, which
//! the supervision of the application logs and `/readyz` shows. The reaction keeps each template as its events say, so
//! that a change is decided on the template as it was right after that change. The events up to `start`, the revision
//! of the library's read model when the application started, were reacted to before the restart and are only folded;
//! at `start`, the credential configurations are converged to the templates, as at every start
//! ([`CredentialConfigurationProjection::resync`]); every event after it is reacted to. Its progress, which a route that
//! changed a template waits on, is the ID of the last event handled after that resync.
//!
//! A change of the server config that the store fails to make is a failure of the reaction at the event that asked
//! for it ([`TemplateReactionError`]): the event is not shown as handled, and the kit applies it again after a failure
//! that may pass, such as a conflict with another write to the server config, or ends the run. The resync goes on when
//! the database accepts no further events, so that an instance that starts then gets ready.

use crate::credential_configurations::{CredentialConfigurationFailure, CredentialConfigurationProjection};
use crate::facade::Issuance;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Categorized, Category, Envelope, Events as _, Projection, Revision, Subject};
use bc_library::projections::TemplateItem;
use bc_library::subjects::TEMPLATES;
use bc_library::template::TemplateEvent;
use chrono::{DateTime, Utc};
use eventsourcingdb::{error_chain, Progress};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::warn;

/// The name of the projection of the reaction, as `/readyz` and the log name it.
pub const PROJECTION_NAME: &str = "issuance-template-reaction";

/// A stored template event whose data does not match its type. The run of the reaction ends with it.
#[derive(Debug, thiserror::Error)]
#[error("the template event {event_id} of type {event_type} could not be decoded")]
pub struct UndecodableTemplateEvent {
    event_id: Revision,
    event_type: String,
    #[source]
    cause: serde_json::Error,
}

impl Categorized for UndecodableTemplateEvent {
    fn category(&self) -> Option<Category> {
        Some(Category::Permanent)
    }
}

/// Why the reaction failed at an event. The run tries the event again after a failure that may pass, and ends with
/// any other.
#[derive(Debug, thiserror::Error)]
pub enum TemplateReactionError {
    #[error(transparent)]
    Undecodable(#[from] UndecodableTemplateEvent),
    #[error(transparent)]
    CredentialConfiguration(#[from] CredentialConfigurationFailure),
}

impl Categorized for TemplateReactionError {
    fn category(&self) -> Option<Category> {
        match self {
            Self::Undecodable(error) => error.category(),
            Self::CredentialConfiguration(failure) => failure.category(),
        }
    }
}

#[derive(Default)]
struct Folded {
    templates: HashMap<String, TemplateItem>,
    /// The last event folded: an event the reaction failed at is applied again, and is not folded twice.
    last: Option<Revision>,
    resynced: bool,
    /// The database accepted no further events at the resync, which is done again before the next event.
    resync_refused: bool,
}

impl Folded {
    /// Takes the outcome of a resync. A database that accepts no further events refuses the write for as long as it is
    /// full or its licence is invalid, which would keep the instance unready although it serves everything it can, so
    /// the reaction goes on without it.
    fn resynced(
        &mut self,
        outcome: Result<(), CredentialConfigurationFailure>,
    ) -> Result<(), CredentialConfigurationFailure> {
        self.resync_refused = match outcome {
            Err(failure) if failure.is_refused_write() => {
                warn!(
                    error = error_chain(&failure),
                    "Credential configurations do not follow the templates"
                );
                true
            }
            outcome => {
                outcome?;
                false
            }
        };
        self.resynced = true;
        Ok(())
    }
}

pub struct TemplateReaction {
    projection: CredentialConfigurationProjection,
    start: Option<Revision>,
    folded: Mutex<Folded>,
    progress: Progress,
}

impl TemplateReaction {
    /// A reaction that reacts to the events after `start` and resyncs at `start`.
    #[must_use]
    pub fn new(issuance: Arc<Issuance>, start: Option<Revision>) -> Self {
        Self {
            projection: CredentialConfigurationProjection::new(issuance),
            start,
            folded: Mutex::new(Folded::default()),
            progress: Progress::default(),
        }
    }

    /// How far the reaction has come: the ID of the last template event it handled, once the resync at `start` is
    /// done, `start` itself right after it. A caller that changed a template waits on it.
    #[must_use]
    pub fn progress(&self) -> Progress {
        self.progress.clone()
    }

    /// Without a `start` there is nothing to fold first and no template to converge: the reaction reacts from the
    /// first event on. Call it before the projection starts.
    pub async fn begin(&self) {
        if self.start.is_none() {
            self.folded.lock().await.resynced = true;
        }
    }

    /// Handles the next template event, as the projection does with a stored one.
    ///
    /// # Errors
    ///
    /// If the store fails to change the server config. The event is then not shown as handled; handling it again
    /// reacts to it again.
    pub async fn handle(&self, event: Envelope<TemplateEvent>) -> Result<(), CredentialConfigurationFailure> {
        self.step(event.id, &event.subject, Some((event.data, event.time)))
            .await
    }

    /// Converges the configurations to the templates folded so far, once, and shows `start` as handled. A resync
    /// that fails is not done: the next call converges again. One the database refused because it accepts no further
    /// events is done as far as the progress goes, and the next call converges again as well.
    async fn resync(&self, folded: &mut Folded) -> Result<(), CredentialConfigurationFailure> {
        if folded.resynced && !folded.resync_refused {
            return Ok(());
        }
        let templates: Vec<_> = folded.templates.values().map(|item| item.template.clone()).collect();
        let outcome = self.projection.resync(&templates).await;
        folded.resynced(outcome)?;
        if let Some(start) = self.start {
            self.progress.handled(start);
        }
        Ok(())
    }

    /// Handles the event `id` on `subject`: folds it, if it is a template event of a template, and reacts to it after
    /// the start. Every event moves the progress on once the resync is done, also one that names no template, so that
    /// nobody waits for an event that will never be reacted to. An event the reaction or the resync failed at does not
    /// move the progress on; handled again, it is folded no second time, and reacted to on the template it was folded
    /// into.
    async fn step(
        &self,
        id: Revision,
        subject: &Subject,
        event: Option<(TemplateEvent, DateTime<Utc>)>,
    ) -> Result<(), CredentialConfigurationFailure> {
        let mut folded = self.folded.lock().await;
        if self.start.is_none_or(|start| id > start) {
            self.resync(&mut folded).await?;
        }
        if let (Some((event, time)), Some(template_id)) = (event, TEMPLATES.value(subject, "template_id")) {
            let is_new = folded.last.is_none_or(|last| id > last);
            let item = folded.templates.entry(template_id.to_string()).or_default();
            if is_new {
                item.apply(&event, time);
                template_id.clone_into(&mut item.template.template_id);
            }
            let template = item.template.clone();
            folded.last = folded.last.max(Some(id));
            if folded.resynced {
                self.projection.react(&event, &template).await?;
            }
        }
        if Some(id) == self.start {
            self.resync(&mut folded).await?;
        }
        if folded.resynced {
            self.progress.handled(id);
        }
        Ok(())
    }
}

/// Every stored event of the tree of templates reaches the reaction, also one of a type it does not know, which it
/// skips, so that the resync at `start` and the progress never wait for an event that is not applied.
impl Projection for TemplateReaction {
    type Event = StoredEvent;
    type Error = TemplateReactionError;

    async fn apply(&self, event: Envelope<StoredEvent>) -> Result<(), TemplateReactionError> {
        let decoded = match TemplateEvent::from_data(event.data.ty(), event.data.data().clone()) {
            None => None,
            Some(Ok(decoded)) => Some((decoded, event.time)),
            Some(Err(cause)) => {
                return Err(UndecodableTemplateEvent {
                    event_id: event.id,
                    event_type: event.event_type,
                    cause,
                }
                .into())
            }
        };
        Ok(self.step(event.id, &event.subject, decoded).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eventsourcingdb::{StoreFailure, WriteRefusal};

    /// A full database must not keep an instance unready; the resync is owed until a later one succeeds.
    #[test]
    fn a_resync_the_database_refuses_is_done_and_still_owed() {
        for cause in [WriteRefusal::CapacityExceeded, WriteRefusal::LicenseInvalid] {
            let mut folded = Folded::default();
            let refused = CredentialConfigurationFailure::of(StoreFailure::WritesRefused {
                cause,
                source: "the database refused the write".into(),
            });

            folded.resynced(Err(refused)).unwrap();
            assert!(folded.resynced && folded.resync_refused);

            folded.resynced(Ok(())).unwrap();
            assert!(folded.resynced && !folded.resync_refused);
        }
    }

    #[test]
    fn a_resync_that_fails_otherwise_is_not_done() {
        let mut folded = Folded::default();
        let conflict = CredentialConfigurationFailure::of(StoreFailure::Conflict);

        assert!(folded.resynced(Err(conflict)).is_err());
        assert!(!folded.resynced);
    }
}
