//! The graceful shutdown of the application. A server stops on `SIGTERM`, which a container runtime sends to stop
//! UniCore, and on `SIGINT` (Ctrl+C): it accepts no further connection, answers the requests in flight, and returns
//! ([`serve_until_shutdown`]). [`run`](crate::run) then stops the tasks and the projections of the contexts
//! ([`Contexts::stop`]) and returns, so that the process ends. [`run`](crate::run) listens for the signals from its
//! first line on ([`listen_for_shutdown`]): one that arrives before the server serves ends the start. A second signal
//! ends the process at once.

use crate::identity::IdentityTasks;
use crate::library::LibraryTasks;
use architecturekit::CancellationToken;
use bc_authorization::facade::Authorization;
use bc_event_publishing::facade::EventPublishing;
use bc_event_publishing::stream::IntegrationEventStream;
use bc_event_publishing::workers::PublisherWorkers;
use bc_holder::facade::Holder;
use bc_issuance::facade::Issuance;
use bc_key_management::facade::KeyManagement;
use bc_verification::facade::Verification;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io;
use tracing::{info, warn};

/// How long a server waits, once it is asked to shut down, for the requests in flight to be answered. A response that
/// has not ended by then is not waited for any longer: that of a subscriber of `GET /v0/events`, which does not end by
/// itself, or of a request that takes longer.
pub const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// How long [`run`](crate::run) waits for the tasks and the projections of the contexts to stop.
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(3);

/// Listens for `SIGTERM` and `SIGINT` from this call on, and returns the token the first of them cancels, which is
/// logged. A second signal does not wait for the shutdown the first one started: it ends the process at once, with
/// [`Signal::forced_exit_status`]. If the signals cannot be listened for, which is logged, the token is never
/// cancelled.
///
/// # Panics
///
/// Outside a Tokio runtime.
pub(crate) fn listen_for_shutdown() -> CancellationToken {
    let shutdown = CancellationToken::new();
    let signals = Signals::listen();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            let listening = async {
                let mut signals = signals?;
                let signal = signals.next().await?;
                info!(signal = signal.name, "Shutdown started");
                shutdown.cancel();

                let signal = signals.next().await?;
                // Only one of the listeners of a process that started several servers ends it.
                if FORCED.swap(true, Ordering::SeqCst) {
                    return Ok(());
                }
                let status = signal.forced_exit_status();
                info!(signal = signal.name, status, "Shutdown forced by a second signal");
                std::process::exit(status)
            };
            let listening: io::Result<()> = listening.await;
            if let Err(error) = listening {
                warn!(error = %error, "Cannot listen for shutdown signals; the server runs until its process is killed");
            }
        }
    });
    shutdown
}

/// Whether a second signal is ending the process.
static FORCED: AtomicBool = AtomicBool::new(false);

/// A signal that asks the process to stop.
struct Signal {
    name: &'static str,
    /// Its number, as POSIX defines it.
    number: i32,
}

impl Signal {
    const TERMINATE: Self = Self {
        name: "SIGTERM",
        number: 15,
    };
    const INTERRUPT: Self = Self {
        name: "SIGINT",
        number: 2,
    };
    /// Ctrl+C where there are no POSIX signals, counted as `SIGINT`.
    #[cfg(not(unix))]
    const CTRL_C: Self = Self {
        name: "Ctrl+C",
        number: Self::INTERRUPT.number,
    };

    /// The status the process ends with when this signal forces its end: 128 plus the number of the signal, as a
    /// shell reports a process the signal ended (143 for `SIGTERM`, 130 for `SIGINT`).
    const fn forced_exit_status(&self) -> i32 {
        128 + self.number
    }
}

/// The signals that ask the process to stop, listened for since [`Signals::listen`].
struct Signals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    #[cfg(unix)]
    fn listen() -> io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};

        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    fn listen() -> io::Result<Self> {
        Ok(Self {})
    }

    /// The next signal the process receives.
    #[cfg(unix)]
    async fn next(&mut self) -> io::Result<Signal> {
        tokio::select! {
            Some(()) = self.terminate.recv() => Ok(Signal::TERMINATE),
            Some(()) = self.interrupt.recv() => Ok(Signal::INTERRUPT),
            else => Err(io::Error::other("no further signal can be received")),
        }
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> io::Result<Signal> {
        tokio::signal::ctrl_c().await.map(|()| Signal::CTRL_C)
    }
}

/// Serves `router` on `listener` until `shutdown` completes. The server then accepts no further connection, answers
/// the requests in flight, and returns once every connection is closed, or after `grace_period` at the latest. The
/// connections still open then, such as those of the subscribers of `GET /v0/events`, are closed when the runtime
/// ends, as it does when [`run`](crate::run) returns.
///
/// # Errors
///
/// If the server fails.
pub(crate) async fn serve_until_shutdown(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace_period: Duration,
) -> io::Result<()> {
    let shutting_down = CancellationToken::new();
    let server = axum::serve(listener, router).with_graceful_shutdown({
        let shutting_down = shutting_down.clone();
        async move {
            shutdown.await;
            shutting_down.cancel();
        }
    });
    let grace_period_over = async {
        shutting_down.cancelled().await;
        tokio::time::sleep(grace_period).await;
    };

    tokio::select! {
        served = server => served,
        () = grace_period_over => {
            info!(
                grace_period_ms = u64::try_from(grace_period.as_millis()).unwrap_or(u64::MAX),
                "Connections are still open after the grace period of the shutdown; not waiting for them"
            );
            Ok(())
        }
    }
}

/// What the application runs besides its server: the tasks on the library and identity contexts, the workers of the
/// event publishers, the integration event stream and the projections of every context. Take it from
/// [`ApplicationState::contexts`](crate::ApplicationState::contexts) before the state becomes a router, and stop them
/// once the server has shut down.
#[derive(Clone)]
pub struct Contexts {
    pub(crate) library_tasks: Arc<LibraryTasks>,
    pub(crate) identity_tasks: Arc<IdentityTasks>,
    pub(crate) event_publishing: Arc<EventPublishing>,
    pub(crate) publisher_workers: Arc<PublisherWorkers>,
    pub(crate) integration_events: Arc<IntegrationEventStream>,
    /// The token the integration event stream was started with.
    pub(crate) integration_events_token: CancellationToken,
    pub(crate) issuance: Arc<Issuance>,
    pub(crate) authorization: Arc<Authorization>,
    pub(crate) verification: Arc<Verification>,
    pub(crate) key_management: Option<Arc<KeyManagement>>,
    pub(crate) holder: Arc<Holder>,
}

impl Contexts {
    /// Stops the tasks, the workers of the event publishers, the integration event stream and the projections of
    /// every context, each through its cancellation token, and waits until they have stopped. The read models are
    /// built anew at the next start, so nothing is lost with them.
    pub async fn stop(&self) {
        // The reaction of issuance and the library context; the maintenance, the key retry and the identity context.
        self.library_tasks.stop().await;
        self.identity_tasks.stop().await;
        // The workers stop with the token of the event publishing context, of which theirs is a child.
        self.event_publishing.stop().await;
        for run in self.publisher_workers.supervision().runs() {
            run.done().await;
        }
        self.integration_events_token.cancel();
        for run in self.integration_events.supervision().runs() {
            run.done().await;
        }
        self.issuance.stop().await;
        self.authorization.stop().await;
        self.verification.stop().await;
        if let Some(key_management) = &self.key_management {
            key_management.stop().await;
        }
        self.holder.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::sse::{Event, KeepAlive, Sse};
    use axum::routing::get;
    use std::convert::Infallible;
    use tokio::sync::Notify;

    /// A server on a free port of the loopback interface that shuts down when `shutdown` is notified, its address,
    /// and the task that serves.
    async fn server(
        router: axum::Router,
        shutdown: &Arc<Notify>,
        grace_period: Duration,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = Arc::clone(shutdown);
        let serving = tokio::spawn(serve_until_shutdown(
            listener,
            router,
            async move { shutdown.notified().await },
            grace_period,
        ));
        (address, serving)
    }

    /// Waits until the server at `address` accepts no connection any more.
    async fn accepts_no_connection(address: std::net::SocketAddr) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while tokio::net::TcpStream::connect(address).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the server stops accepting connections");
    }

    /// Once asked to shut down, the server accepts no further connection, answers the request in flight, and returns.
    #[tokio::test]
    async fn a_server_asked_to_shut_down_answers_the_request_in_flight_and_returns() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let router = axum::Router::new().route(
            "/held",
            get({
                let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
                move || async move {
                    entered.notify_one();
                    release.notified().await;
                    "answered"
                }
            }),
        );
        let shutdown = Arc::new(Notify::new());
        let (address, serving) = server(router, &shutdown, Duration::from_secs(60)).await;

        let request = tokio::spawn(reqwest::get(format!("http://{address}/held")));
        entered.notified().await;
        shutdown.notify_one();
        accepts_no_connection(address).await;
        assert!(!serving.is_finished(), "the request in flight is waited for");

        release.notify_one();
        let response = request.await.unwrap().unwrap();
        assert_eq!(response.text().await.unwrap(), "answered");
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("the server returns once the request is answered")
            .unwrap()
            .unwrap();
    }

    /// An open event stream, whose response does not end by itself, keeps the server only for the grace period.
    #[tokio::test]
    async fn a_server_asked_to_shut_down_waits_for_an_open_event_stream_for_the_grace_period_only() {
        let router = axum::Router::new().route(
            "/stream",
            get(|| async {
                Sse::new(futures::stream::pending::<Result<Event, Infallible>>()).keep_alive(KeepAlive::default())
            }),
        );
        let shutdown = Arc::new(Notify::new());
        let (address, serving) = server(router, &shutdown, Duration::from_millis(50)).await;

        let stream = reqwest::get(format!("http://{address}/stream")).await.unwrap();
        assert_eq!(stream.status(), reqwest::StatusCode::OK);
        shutdown.notify_one();

        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("the server returns although the stream is open")
            .unwrap()
            .unwrap();
        drop(stream);
    }
}
