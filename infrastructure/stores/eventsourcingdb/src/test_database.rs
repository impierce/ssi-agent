//! A real `EventSourcingDB` of a test's own (feature `test_utils`), stopped when the test ends.
//!
//! If the environment variable `EVENTSOURCINGDB_BINARY` names an `EventSourcingDB` binary, it runs as a child process
//! on a free port, with a data directory and a log of its own under the temporary directory, which are removed when the
//! database is dropped. Otherwise it runs in a Docker container of the image `thenativeweb/eventsourcingdb`, with the tag that
//! `EVENTSOURCINGDB_IMAGE_TAG` names, as `architecturekit::testing::Database` does.
//!
//! `architecturekit::testing::Database` would start the container, but its feature `testcontainers` needs
//! `testcontainers` 0.28, which cannot share the workspace with `testcontainers-modules` 0.15 (`testcontainers`
//! 0.27): their `bollard` versions pin different `bollard-stubs` 1.x versions exactly. It cannot run a binary either.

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

enum Running {
    Process {
        child: Child,
        data_directory: PathBuf,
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
        let mut database = match std::env::var_os(BINARY_VARIABLE) {
            Some(binary) => Self::start_process(&PathBuf::from(binary), flags),
            None => Self::start_container(flags).await,
        };
        database.wait_until_reachable().await;
        database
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

    fn start_process(binary: &Path, flags: &[&str]) -> Self {
        let api_token = new_api_token();
        let data_directory = std::env::temp_dir().join(format!("eventsourcingdb-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&data_directory).expect("creating the data directory of the database");
        // The port is free when it is asked for; another process may take it before the database binds it, which
        // makes the database exit, and the start fails with its output. Another test database on the same port
        // refuses the token of this one, so this one is never taken for it.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("finding a free port")
            .port();
        let log = data_directory.with_extension("log");
        let output = std::fs::File::create(&log).expect("creating the log of the database");
        let child = Command::new(binary)
            .arg("run")
            .arg(format!("--api-token={api_token}"))
            .arg(format!("--data-directory={}", data_directory.display()))
            .args(["--http-enabled", "--https-enabled=false"])
            .arg(format!("--http-port={port}"))
            .args(flags)
            .stdout(output.try_clone().expect("sharing the log of the database"))
            .stderr(output)
            .spawn()
            .unwrap_or_else(|error| panic!("starting {}: {error}", binary.display()));
        Self {
            url: format!("http://127.0.0.1:{port}").parse().unwrap(),
            api_token,
            running: Running::Process { child, data_directory },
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
        let client = self.client();
        let started = tokio::time::Instant::now();
        while started.elapsed() < START_TIMEOUT {
            // A database that exited, for example because another process took its port, is found before the port is
            // asked, which may be answered by that other process.
            if let Running::Process { child, data_directory } = &mut self.running {
                if let Ok(Some(status)) = child.try_wait() {
                    let output = std::fs::read_to_string(data_directory.with_extension("log")).unwrap_or_default();
                    panic!("EventSourcingDB exited with {status} before it answered: {output}");
                }
            }
            // Only this database accepts its token.
            if client.verify_api_token().await.is_ok() {
                return;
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
}

impl Drop for Database {
    fn drop(&mut self) {
        if let Running::Process { child, data_directory } = &mut self.running {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&*data_directory);
            let _ = std::fs::remove_file(data_directory.with_extension("log"));
        }
    }
}
