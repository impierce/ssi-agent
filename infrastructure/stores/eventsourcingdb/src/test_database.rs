//! A real `EventSourcingDB` of a test's own (feature `test_utils`), stopped when the test ends.
//!
//! If the environment variable `EVENTSOURCINGDB_BINARY` names an `EventSourcingDB` binary, it runs as a child process
//! on a free port, with a data directory and a log of its own under the temporary directory, which are removed when the
//! database is dropped; if it exits because another process took the port first, it is started again on another one,
//! up to five times. Such a database can be stopped and started again on its data directory and port
//! ([`Database::stop`], [`Database::start_again`]). Otherwise it runs in a Docker container of the image `thenativeweb/eventsourcingdb`, with the tag that
//! `EVENTSOURCINGDB_IMAGE_TAG` names, as `architecturekit::testing::Database` does.
//!
//! For the tests of a database that accepts no further events, [`Database::event_capacity`] reads how many events the
//! database stores and accepts from its health check, and [`Database::fill`] writes events of no context to it.
//!
//! `architecturekit::testing::Database` would start the container, but its feature `testcontainers` needs
//! `testcontainers` 0.28, which cannot share the workspace with `testcontainers-modules` 0.15 (`testcontainers`
//! 0.27): their `bollard` versions pin different `bollard-stubs` 1.x versions exactly. It cannot run a binary either.

use architecturekit::eventsourcingdb::event::EventCandidate;
use architecturekit::eventsourcingdb::Client;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;
use testcontainers_modules::testcontainers::core::{ContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner as _;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt as _};

/// Names the binary to run instead of a container.
const BINARY_VARIABLE: &str = "EVENTSOURCINGDB_BINARY";
/// Names the tag of the image to run, without the binary.
const IMAGE_TAG_VARIABLE: &str = "EVENTSOURCINGDB_IMAGE_TAG";
/// The image tag without `EVENTSOURCINGDB_IMAGE_TAG`: a fixed release rather than `latest`.
const DEFAULT_IMAGE_TAG: &str = "1.3.0";
/// How long a database may take until it answers a ping.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one question whether the database answers may take.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(1);
/// How often a binary is started on another port after it exited because its port was taken.
const PORT_ATTEMPTS: usize = 5;
/// What `EventSourcingDB` logs when its port is taken.
const PORT_TAKEN: &str = "address already in use";
/// How many events [`Database::fill`] writes with one request.
const FILL_BATCH: u64 = 5_000;

/// How many events a database stores, and how many it accepts at most, as its health check reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventCapacity {
    /// `store:eventCount`.
    pub stored: u64,
    /// `store:eventCapacity`.
    pub capacity: u64,
}

impl EventCapacity {
    /// How many events the database accepts before it stores as many as its capacity.
    #[must_use]
    pub fn room(&self) -> u64 {
        self.capacity.saturating_sub(self.stored)
    }
}

enum Running {
    Process {
        child: Child,
        data_directory: PathBuf,
        /// What the process was started with, to start it again.
        binary: PathBuf,
        flags: Vec<String>,
    },
    /// The container stops once it is dropped.
    Container {
        _container: Box<ContainerAsync<GenericImage>>,
    },
}

/// An `EventSourcingDB` that only one test uses, with an API token of its own, so that a client of one test database
/// is refused by every other.
pub struct Database {
    url: url::Url,
    api_token: String,
    running: Running,
}

/// A port that is free when it is asked for. Another process may take it before the database binds it; the database
/// then exits, and [`Database::start_binary`] starts it again on another port. Another test database on the same port
/// refuses the token of this one, so this one is never taken for it.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("finding a free port")
        .port()
}

/// A database process that exited before it answered, with its output.
#[derive(Debug)]
struct Exited {
    status: String,
    output: String,
}

impl Exited {
    /// Whether the database exited because its port was taken.
    fn port_taken(&self) -> bool {
        self.output.contains(PORT_TAKEN)
    }
}

impl std::fmt::Display for Exited {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "EventSourcingDB exited with {} before it answered: {}",
            self.status, self.output
        )
    }
}

/// A random API token of 47 characters: at least 32, which a database with a data directory that is not temporary
/// requires.
fn new_api_token() -> String {
    format!("test-database-{}", uuid::Uuid::new_v4().simple())
}

impl Database {
    /// Starts a database.
    ///
    /// # Panics
    ///
    /// If the database does not start or does not answer in time.
    pub async fn start() -> Self {
        Self::start_with(&[]).await
    }

    /// Starts a database with the further flags of `eventsourcingdb run` in `flags`, such as
    /// `--require-event-schemas`.
    ///
    /// # Panics
    ///
    /// If the database does not start or does not answer in time.
    pub async fn start_with(flags: &[&str]) -> Self {
        if let Some(binary) = std::env::var_os(BINARY_VARIABLE) {
            return Self::start_binary(&PathBuf::from(binary), flags, std::iter::repeat_with(free_port)).await;
        }
        let mut database = Self::start_container(flags).await;
        database.wait_until_reachable().await;
        database
    }

    /// Starts `binary` on the first of `ports`, and on the next one each time it exits because its port was taken,
    /// up to [`PORT_ATTEMPTS`] times.
    async fn start_binary(binary: &Path, flags: &[&str], ports: impl IntoIterator<Item = u16>) -> Self {
        let mut ports = ports.into_iter().take(PORT_ATTEMPTS).peekable();
        loop {
            let port = ports.next().expect("a port to start the database on");
            let mut database = Self::start_process(binary, flags, port);
            match database.wait_until_reachable_or_exited().await {
                Ok(()) => return database,
                Err(exited) if exited.port_taken() && ports.peek().is_some() => {}
                Err(exited) => panic!("{exited}"),
            }
        }
    }

    /// Starts a database in a Docker container, whatever `EVENTSOURCINGDB_BINARY` names: for the tests of the
    /// container path of [`Database::start`].
    ///
    /// # Panics
    ///
    /// If the container does not start or the database does not answer in time.
    pub async fn start_in_container() -> Self {
        let mut database = Self::start_container(&[]).await;
        database.wait_until_reachable().await;
        database
    }

    fn start_process(binary: &Path, flags: &[&str], port: u16) -> Self {
        let api_token = new_api_token();
        let data_directory = std::env::temp_dir().join(format!("eventsourcingdb-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&data_directory).expect("creating the data directory of the database");
        let flags: Vec<String> = flags.iter().map(ToString::to_string).collect();
        let child = Self::spawn(binary, &api_token, &data_directory, port, &flags);
        Self {
            url: format!("http://127.0.0.1:{port}").parse().unwrap(),
            api_token,
            running: Running::Process {
                child,
                data_directory,
                binary: binary.to_path_buf(),
                flags,
            },
        }
    }

    /// Runs `binary` on `data_directory` and `port`. Its output is written to the log next to the data directory,
    /// from its start on at every call.
    fn spawn(binary: &Path, api_token: &str, data_directory: &Path, port: u16, flags: &[String]) -> Child {
        let log = data_directory.with_extension("log");
        let output = std::fs::File::create(&log).expect("creating the log of the database");
        Command::new(binary)
            .arg("run")
            .arg(format!("--api-token={api_token}"))
            .arg(format!("--data-directory={}", data_directory.display()))
            .args(["--http-enabled", "--https-enabled=false"])
            .arg(format!("--http-port={port}"))
            .args(flags)
            .stdout(output.try_clone().expect("sharing the log of the database"))
            .stderr(output)
            .spawn()
            .unwrap_or_else(|error| panic!("starting {}: {error}", binary.display()))
    }

    /// Whether the database runs as a process of the binary that `EVENTSOURCINGDB_BINARY` names. Only such a database
    /// can be stopped and started again ([`Database::stop`], [`Database::start_again`]): one in a container runs on
    /// a temporary data directory.
    #[must_use]
    pub fn is_process(&self) -> bool {
        matches!(self.running, Running::Process { .. })
    }

    /// Stops the process of the database at once, as a crash does, and waits until it has ended. Its data directory
    /// stays, and its port is free from then on.
    ///
    /// # Panics
    ///
    /// If the database runs in a container.
    pub fn stop(&mut self) {
        let Running::Process { child, .. } = &mut self.running else {
            panic!("only a database that runs as a process can be stopped and started again");
        };
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Starts the database again after [`Database::stop`], on its data directory, with its port and its API token,
    /// and waits until it answers. If another process took the port in the meantime, the start is tried again until
    /// the port is free.
    ///
    /// # Panics
    ///
    /// If the database runs in a container, or does not start or answer in time.
    pub async fn start_again(&mut self) {
        let port = self.url.port().expect("the URL of a database process has a port");
        let started = tokio::time::Instant::now();
        loop {
            let Running::Process {
                child,
                data_directory,
                binary,
                flags,
            } = &mut self.running
            else {
                panic!("only a database that runs as a process can be stopped and started again");
            };
            *child = Self::spawn(binary, &self.api_token, data_directory, port, flags);
            match self.wait_until_reachable_or_exited().await {
                Ok(()) => return,
                Err(exited) if exited.port_taken() && started.elapsed() < START_TIMEOUT => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(exited) => panic!("{exited}"),
            }
        }
    }

    async fn start_container(flags: &[&str]) -> Self {
        let tag = std::env::var(IMAGE_TAG_VARIABLE).unwrap_or_else(|_| DEFAULT_IMAGE_TAG.to_string());
        let api_token = new_api_token();
        let mut command = vec![
            "run".to_string(),
            format!("--api-token={api_token}"),
            "--data-directory-temporary".to_string(),
            "--http-enabled".to_string(),
            "--https-enabled=false".to_string(),
            "--http-port=3000".to_string(),
        ];
        command.extend(flags.iter().map(ToString::to_string));
        let container = GenericImage::new("thenativeweb/eventsourcingdb", &tag)
            .with_exposed_port(ContainerPort::Tcp(3000))
            .with_wait_for(WaitFor::Nothing)
            .with_cmd(command)
            .start()
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "starting EventSourcingDB in a container failed: {error}. Set {BINARY_VARIABLE} to the path of an \
                     EventSourcingDB binary to run the database tests without Docker"
                )
            });
        let port = container.get_host_port_ipv4(3000).await.unwrap();
        Self {
            url: format!("http://127.0.0.1:{port}").parse().unwrap(),
            api_token,
            running: Running::Container {
                _container: Box::new(container),
            },
        }
    }

    async fn wait_until_reachable(&mut self) {
        if let Err(exited) = self.wait_until_reachable_or_exited().await {
            panic!("{exited}");
        }
    }

    /// Waits until the database answers, or its process exited.
    ///
    /// # Panics
    ///
    /// If the database does not answer in time.
    async fn wait_until_reachable_or_exited(&mut self) -> Result<(), Exited> {
        let client = self.client();
        let started = tokio::time::Instant::now();
        while started.elapsed() < START_TIMEOUT {
            // A database that exited, for example because another process took its port, is found before the port is
            // asked, which may be answered by that other process.
            if let Running::Process {
                child, data_directory, ..
            } = &mut self.running
            {
                if let Ok(Some(status)) = child.try_wait() {
                    let output = std::fs::read_to_string(data_directory.with_extension("log")).unwrap_or_default();
                    return Err(Exited {
                        status: status.to_string(),
                        output,
                    });
                }
            }
            // Only this database accepts its token. Another process on the port may never answer, so the question is
            // given up after a while, and the exit of the database is looked for again.
            if let Ok(Ok(())) = tokio::time::timeout(ANSWER_TIMEOUT, client.verify_api_token()).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "EventSourcingDB did not answer at {} within {START_TIMEOUT:?}",
            self.url
        );
    }

    /// The URL of the database.
    #[must_use]
    pub fn url(&self) -> &url::Url {
        &self.url
    }

    /// The API token of the database, its own.
    #[must_use]
    pub fn api_token(&self) -> &str {
        &self.api_token
    }

    /// A client of the database.
    #[must_use]
    pub fn client(&self) -> Client {
        Client::new(self.url.clone(), self.api_token.clone())
    }

    /// The number of events the database stores and the number it accepts at most, from its health check
    /// (`GET /api/v2/system/health`); `None` if the health check reports no capacity.
    ///
    /// # Panics
    ///
    /// If the health check does not answer.
    pub async fn event_capacity(&self) -> Option<EventCapacity> {
        let health: serde_json::Value = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("building a client for the health check")
            .get(self.url.join("api/v2/system/health").unwrap())
            .bearer_auth(&self.api_token)
            .send()
            .await
            .expect("asking the health check of the database")
            .json()
            .await
            .expect("reading the health check of the database");
        let observed = |check: &str| health["checks"][check][0]["observedValue"].as_u64();
        Some(EventCapacity {
            stored: observed("store:eventCount")?,
            capacity: observed("store:eventCapacity")?,
        })
    }

    /// Writes `events` events of a type of no context to the subject `/filler`, with raw batch writes.
    ///
    /// # Panics
    ///
    /// If the database refuses a write.
    pub async fn fill(&self, events: u64) {
        let client = self.client();
        let mut left = events;
        while left > 0 {
            let batch = left.min(FILL_BATCH);
            let candidates = (0..batch)
                .map(|_| {
                    EventCandidate::builder()
                        .source("https://unicore.test".to_string())
                        .subject("/filler".to_string())
                        .ty("com.impierce.unicore.test.filler".to_string())
                        .data(serde_json::json!({}))
                        .build()
                })
                .collect();
            client
                .write_events(candidates, vec![])
                .await
                .expect("writing filler events");
            left -= batch;
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        if let Running::Process {
            child, data_directory, ..
        } = &mut self.running
        {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&*data_directory);
            let _ = std::fs::remove_file(data_directory.with_extension("log"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(output: &str) -> Exited {
        Exited {
            status: "exit status: 1".to_string(),
            output: output.to_string(),
        }
    }

    #[test]
    fn a_taken_port_is_told_from_other_exits() {
        assert!(exited(
            r#"{"level":"ERROR","msg":"failed to run HTTP API","error":"listen tcp :41547: bind: address already in use"}"#
        )
        .port_taken());
        assert!(!exited(r#"{"level":"ERROR","msg":"invalid API token"}"#).port_taken());
        assert!(!exited("").port_taken());
    }

    #[test]
    fn the_message_of_an_exit_keeps_its_output() {
        let message = exited("bind: address already in use").to_string();
        assert!(message.starts_with("EventSourcingDB exited with "), "{message}");
        assert!(
            message.ends_with("before it answered: bind: address already in use"),
            "{message}"
        );
    }

    /// Runs only with `EVENTSOURCINGDB_BINARY`: the first port is held by a listener of the test, so the database
    /// exits on it and is started on the next.
    #[tokio::test]
    async fn a_database_whose_port_is_taken_starts_on_another() {
        let Some(binary) = std::env::var_os(BINARY_VARIABLE) else {
            return;
        };
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let database = Database::start_binary(
            &PathBuf::from(binary),
            &[],
            std::iter::once(taken_port).chain(std::iter::repeat_with(free_port)),
        )
        .await;
        assert_ne!(database.url().port(), Some(taken_port));
        database.client().verify_api_token().await.unwrap();
    }

    /// Runs only with `EVENTSOURCINGDB_BINARY`: a database that is stopped answers no longer, and started again it
    /// has its events, on the same URL and with the same API token.
    #[tokio::test]
    async fn a_database_started_again_keeps_its_events() {
        use architecturekit::eventsourcingdb::event::EventCandidate;
        use futures::TryStreamExt as _;

        if std::env::var_os(BINARY_VARIABLE).is_none() {
            return;
        }
        let mut database = Database::start().await;
        assert!(database.is_process());
        let url = database.url().clone();
        let written = database
            .client()
            .write_events(
                vec![EventCandidate::builder()
                    .source("https://unicore.test".to_string())
                    .subject("/kept".to_string())
                    .ty("com.impierce.unicore.test.happened".to_string())
                    .data(serde_json::json!({}))
                    .build()],
                vec![],
            )
            .await
            .unwrap();

        database.stop();
        assert!(database.client().ping().await.is_err());

        database.start_again().await;
        assert_eq!(database.url(), &url);
        let stored: Vec<_> = database
            .client()
            .read_events("/kept", None)
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert_eq!(
            stored
                .iter()
                .map(architecturekit::eventsourcingdb::Event::id)
                .collect::<Vec<_>>(),
            [written[0].id()]
        );
    }

    /// Runs only with `EVENTSOURCINGDB_BINARY`.
    #[tokio::test]
    async fn a_database_gives_up_after_the_last_taken_port() {
        let Some(binary) = std::env::var_os(BINARY_VARIABLE) else {
            return;
        };
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let start = tokio::spawn(async move {
            Database::start_binary(&PathBuf::from(binary), &[], std::iter::repeat(taken_port)).await;
        });
        let panic = start.await.unwrap_err().into_panic();
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("before it answered"), "{message}");
        assert!(message.contains(PORT_TAKEN), "{message}");
    }
}
