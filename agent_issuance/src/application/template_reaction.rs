//! The reaction of issuance to the events of templates in the library context: the issuer advertises the credential
//! configuration of every published template (see [`CredentialConfigurationProjection`]).
//!
//! It runs as a task of its own, started by the application: it observes the template events from the first on, and
//! keeps each template as its events say, so that a change is decided on the template as it was right after that
//! change. The events up to `start`, the revision of the library's read model when the application started, were
//! reacted to before the restart and are only folded; at `start`, the configurations of every published template are
//! derived again, as at every start; every event after it is reacted to. Observing from the first event closes the gap
//! between that resync and the first new event.

use super::credential_configuration_projection::CredentialConfigurationProjection;
use crate::state::IssuanceState;
use architecturekit::{CancellationToken, Envelope, Revision};
use bc_library::projections::TemplateItem;
use bc_library::subjects::TEMPLATES;
use bc_library::template::TemplateEvent;
use futures::{Stream, StreamExt as _};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, warn};

/// The first delay before observing again after the template events stopped, doubled on every further attempt up to
/// [`MAX_RETRY_DELAY`].
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);

/// How far a [`TemplateReaction`] has come: the ID of the last template event it reacted to, or folded before `start`
/// once the resync at `start` is done. A caller that changed a template waits on it until its events are reacted to.
pub type Processed = watch::Receiver<Option<Revision>>;

pub struct TemplateReaction {
    projection: CredentialConfigurationProjection,
    templates: HashMap<String, TemplateItem>,
    start: Option<Revision>,
    resynced: bool,
    last: Option<Revision>,
    processed: watch::Sender<Option<Revision>>,
}

impl TemplateReaction {
    /// A reaction that reacts to the events after `start` and resyncs at `start`, with the receiver of its progress.
    #[must_use]
    pub fn new(issuance_state: Arc<IssuanceState>, start: Option<Revision>) -> (Self, Processed) {
        let (processed, receiver) = watch::channel(None);
        let reaction = Self {
            projection: CredentialConfigurationProjection::new(issuance_state),
            templates: HashMap::new(),
            start,
            resynced: false,
            last: None,
            processed,
        };
        (reaction, receiver)
    }

    /// The ID of the last event handled, after which observing continues.
    #[must_use]
    pub fn last(&self) -> Option<Revision> {
        self.last
    }

    /// Resyncs every published template as its events said up to `start`, once.
    async fn resync(&mut self) {
        if self.resynced {
            return;
        }
        self.resynced = true;
        let templates: Vec<_> = self.templates.values().map(|item| item.template.clone()).collect();
        self.projection.resync(&templates).await;
        if let Some(start) = self.start {
            self.processed.send_replace(Some(start));
        }
    }

    /// Handles the next template event.
    pub async fn handle(&mut self, event: Envelope<TemplateEvent>) {
        if self.start.is_none_or(|start| event.id > start) {
            self.resync().await;
        }
        let Some(template_id) = TEMPLATES.value(&event.subject, "template_id") else {
            return;
        };
        let item = self.templates.entry(template_id.to_string()).or_default();
        item.apply(&event.data, event.time);
        template_id.clone_into(&mut item.template.template_id);
        if self.resynced {
            self.projection.react(&event.data, &item.template).await;
        }
        self.last = Some(event.id);
        if Some(event.id) == self.start {
            self.resync().await;
        }
        if self.resynced {
            self.processed.send_replace(Some(event.id));
        }
    }

    /// Resyncs at once if there is nothing to fold first.
    pub async fn begin(&mut self) {
        if self.start.is_none() {
            self.resync().await;
        }
    }
}

/// Runs `reaction` on the template events `observe` hands out after the ID it is given, until `token` is cancelled.
/// When the events stop, a failure of the observing projection is logged and observing starts again after the last
/// event handled, after a delay that doubles up to ten seconds.
pub async fn react_to_template_events<S, F>(mut reaction: TemplateReaction, mut observe: F, token: CancellationToken)
where
    F: FnMut(Option<Revision>) -> S,
    S: Stream<Item = Envelope<TemplateEvent>> + Unpin,
{
    reaction.begin().await;
    let mut delay = FIRST_RETRY_DELAY;
    loop {
        let mut events = observe(reaction.last());
        loop {
            tokio::select! {
                () = token.cancelled() => {
                    debug!("Template reaction of issuance stopped");
                    return;
                }
                event = events.next() => match event {
                    Some(event) => {
                        reaction.handle(event).await;
                        delay = FIRST_RETRY_DELAY;
                    }
                    None => break,
                },
            }
        }
        drop(events);
        if token.is_cancelled() {
            return;
        }
        warn!(
            delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "Template events stopped for the reaction of issuance; observing again"
        );
        tokio::select! {
            () = token.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(MAX_RETRY_DELAY);
    }
}
