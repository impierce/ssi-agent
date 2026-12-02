//! The library context on EventSourcingDB, and the tasks of the application that consume its template events: the
//! reaction of issuance, which keeps the credential configurations in step with the templates, and the bridge that
//! publishes the template integration events to the event bus.
//!
//! Both observe the template events from the first one on, and act on those after `start`, the ID of the last
//! template event when the library context had started. The reaction resyncs at `start` (see
//! [`TemplateReaction`]); the bridge publishes nothing older, as the event bus of a new process held nothing older.

use agent_issuance::application::template_reaction::{react_to_template_events, TemplateReaction};
use agent_issuance::state::IssuanceState;
use architecturekit::{CancellationToken, Envelope, Revision, Revisioned as _};
use bc_library::facade::{Library, TemplateEvents};
use bc_library::integration_events::cloud_event;
use bc_library::subjects::TEMPLATES;
use bc_library::template::TemplateEvent;
use eventsourcingdb::{error_chain, Connection};
use futures::{Stream, StreamExt as _};
use shared_kernel::event_bus::EventBusHandle;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

/// Starts the library context on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires.
pub(crate) async fn start_library() -> io::Result<Arc<Library>> {
    let (eventsourcingdb, public_url) = {
        let config = agent_shared::config::config();
        (config.eventsourcingdb.clone(), config.public_url.clone())
    };
    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the library context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Library context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let library = tokio::time::timeout(start_timeout, Library::start(client, source))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the library context on EventSourcingDB: its read models did not catch up within \
                 {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the library context on EventSourcingDB: {}",
                error_chain(&error)
            ))
        })?;
    Ok(Arc::new(library))
}

/// The tasks that consume the template events of the library context. They stop with [`LibraryTasks::stop`], or
/// when the last handle of them is dropped.
pub struct LibraryTasks {
    library: Arc<Library>,
    token: CancellationToken,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl LibraryTasks {
    /// Starts the reaction of issuance against `issuance_state` and the bridge to `event_bus`, from the template events
    /// after the last one the library context had read when it started. Returns the tasks and the progress of the
    /// reaction, which the template routes wait for.
    pub(crate) async fn start(
        library: Arc<Library>,
        issuance_state: Arc<IssuanceState>,
        event_bus: EventBusHandle,
    ) -> (Self, watch::Receiver<Option<Revision>>) {
        let Ok(start) = library.templates_view().revision().await;
        let token = CancellationToken::new();
        let (reaction, processed) = TemplateReaction::new(issuance_state, start);
        let observed = Arc::clone(&library);
        let reaction = tokio::spawn(react_to_template_events(
            reaction,
            move |after| {
                Logged::new(
                    observed.observe_template_events(after),
                    "issuance credential configurations",
                )
            },
            token.clone(),
        ));
        let bridge = tokio::spawn(bridge_template_events(
            Arc::clone(&library),
            event_bus,
            start,
            token.clone(),
        ));
        let tasks = Self {
            library,
            token,
            handles: Mutex::new(vec![reaction, bridge]),
        };
        (tasks, processed)
    }

    /// Stops the tasks and the projections of the library context, and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        let handles: Vec<JoinHandle<()>> = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        for handle in handles {
            let _ = handle.await;
        }
        self.library.stop().await;
    }
}

impl Drop for LibraryTasks {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// The template events of `events`, which logs at `error` why they ended if the projection that observes them
/// failed. The library context stops them when it stops.
struct Logged {
    events: TemplateEvents,
    consumer: &'static str,
}

impl Logged {
    fn new(events: TemplateEvents, consumer: &'static str) -> Self {
        Self { events, consumer }
    }
}

impl Stream for Logged {
    type Item = Envelope<TemplateEvent>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = self.events.poll_next_unpin(context);
        if let Poll::Ready(None) = polled {
            if let Some(failure) = self.events.run().error() {
                error!(
                    consumer = self.consumer,
                    error = error_chain(&*failure),
                    "Template events stopped with a failure"
                );
            }
        }
        polled
    }
}

/// The first delay before observing again after the template events stopped, doubled on every further attempt up to
/// ten seconds.
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);

/// BRIDGE to the event bus, which goes away when the event bus does (once issuance and event publishing are on
/// EventSourcingDB): publishes the integration event of every template event after `start` to `event_bus`, with the
/// ID `template:<template ID>:<sequence>`, the sequence counted from the first event of the template, as the event
/// store of `cqrs-es` numbered it. Server-sent events and the event publishers read the bus as before.
async fn bridge_template_events(
    library: Arc<Library>,
    event_bus: EventBusHandle,
    start: Option<Revision>,
    token: CancellationToken,
) {
    let mut sequences: HashMap<String, usize> = HashMap::new();
    let mut last: Option<Revision> = None;
    let mut delay = FIRST_RETRY_DELAY;
    loop {
        let mut events = Logged::new(library.observe_template_events(last), "event bus bridge");
        loop {
            tokio::select! {
                () = token.cancelled() => {
                    debug!("Template event bridge to the event bus stopped");
                    return;
                }
                event = events.next() => match event {
                    Some(event) => {
                        if let Some(template_id) = TEMPLATES.value(&event.subject, "template_id") {
                            let sequence = sequences.entry(template_id.to_string()).or_default();
                            *sequence += 1;
                            if start.is_none_or(|start| event.id > start) {
                                if let Some(cloud_event) = cloud_event(&event.data, *sequence, event.time) {
                                    event_bus.publish(cloud_event);
                                }
                            }
                        }
                        last = Some(event.id);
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
            "Template events stopped for the event bus bridge; observing again"
        );
        tokio::select! {
            () = token.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        delay = (delay * 2).min(MAX_RETRY_DELAY);
    }
}
