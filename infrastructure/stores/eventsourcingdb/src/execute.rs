//! Executing a command through a [`Store`], logged as the command handler of `cqrs-es` logged it, and the failures of
//! the store, told apart for the error types of the bounded contexts. A write the database refuses because it accepts
//! no further events has a log line and a failure of its own ([`WriteRefusal`]).

use crate::{aggregate_id, error_chain};
use agent_shared::sensitive_logging::sensitive;
use architecturekit::eventsourcingdb::error::{code, ClientError};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Command, Decider, ExecuteError, Permanent, State, Store, Transient};
use shared_kernel::authorization::CommandOperation;
use tracing::{debug, error};

/// Executes `command` with `decider` on `store`, and logs it as the command handler of `cqrs-es` did: the command at
/// `debug` by its aggregate ID and operation name, a refusal at `debug`, a failure at `error` with its causes, and
/// every event written at `debug` by its aggregate ID, event ID and type. A write the database refuses because it
/// accepts no further events is logged at `error` on a line of its own, `Database accepts no further events`, with its
/// cause, in place of `Command failed`.
///
/// # Errors
///
/// If the command fails, as [`Store::execute`] does.
pub async fn execute<C, S, D>(
    store: &Store,
    decider: &Decider<C, S, D>,
    command: C,
) -> Result<Vec<StoredEvent>, ExecuteError<D>>
where
    C: Command + CommandOperation + Clone,
    S: State,
    D: std::error::Error + 'static,
{
    execute_with_detail(store, decider, command, |_| None).await
}

/// [`execute`], with the detail of a refusal, which `detail` gives, on its line `Command rejected` as a sensitive value
/// (`dev.log_sensitive_values`): for refusals whose detail may carry values of what was sent, which the message of
/// the refusal leaves out.
///
/// # Errors
///
/// If the command fails, as [`Store::execute`] does.
pub async fn execute_with_detail<C, S, D>(
    store: &Store,
    decider: &Decider<C, S, D>,
    command: C,
    detail: for<'a> fn(&'a D) -> Option<&'a str>,
) -> Result<Vec<StoredEvent>, ExecuteError<D>>
where
    C: Command + CommandOperation + Clone,
    S: State,
    D: std::error::Error + 'static,
{
    let subject = command.subject();
    let id = aggregate_id(subject.as_str());
    let operation = command.operation_name();
    debug!(aggregate_id = id, operation, "Executing command");
    let result = store.execute(decider, command).await;
    match &result {
        Ok(written) => {
            for event in written {
                debug!(
                    aggregate_id = aggregate_id(event.subject()),
                    event_id = event.id(),
                    event_type = event.ty(),
                    "Event committed"
                );
            }
        }
        // Refused by a rule; reported to the caller as a client error.
        Err(ExecuteError::Decider(error)) => debug!(
            aggregate_id = id,
            error = %error,
            detail = detail(error).and_then(sensitive),
            "Command rejected"
        ),
        Err(error) => {
            if let Some(cause) = write_refusal(error) {
                error!(
                    aggregate_id = id,
                    operation,
                    cause = cause.as_str(),
                    error = error_chain(error),
                    "Database accepts no further events"
                );
            } else {
                error!(aggregate_id = id, error = error_chain(error), "Command failed");
            }
        }
    }
    result
}

/// Why the database accepts no further events. Events stored before are read as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WriteRefusal {
    /// The database stores as many events as it accepts.
    #[error("the event capacity of the database is reached")]
    CapacityExceeded,
    /// The licence of the database is not valid.
    #[error("the licence of the database is not valid")]
    LicenseInvalid,
}

impl WriteRefusal {
    /// The cause as a log line and a problem type name it: the last segment of the code the database answers with.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CapacityExceeded => "capacity-exceeded",
            Self::LicenseInvalid => "license-invalid",
        }
    }

    /// The cause that `code` names, the code of an error of the database.
    fn of_code(code: &str) -> Option<Self> {
        match code {
            code::CAPACITY_EXCEEDED => Some(Self::CapacityExceeded),
            code::LICENSE_INVALID => Some(Self::LicenseInvalid),
            _ => None,
        }
    }

    /// The cause of `failure`, if the database refused a write with one of the two codes. `ArchitectureKit` sorts both
    /// with the failures that may pass, and keeps the answer of the database as the source of its failure.
    fn of(failure: &Transient) -> Option<Self> {
        match std::error::Error::source(failure)?.downcast_ref::<ClientError>()? {
            ClientError::DbApiError(answer) => Self::of_code(&answer.code),
            _ => None,
        }
    }
}

fn write_refusal<D>(error: &ExecuteError<D>) -> Option<WriteRefusal> {
    match error {
        ExecuteError::Transient(failure) => WriteRefusal::of(failure),
        _ => None,
    }
}

/// A failure of the store, rather than a refusal of the decider.
#[derive(Debug, thiserror::Error)]
pub enum StoreFailure {
    /// A precondition did not hold, for example because the subject changed since its state was read.
    #[error("the data has changed since it was read")]
    Conflict,
    /// The database could not be reached or did not answer as expected; trying again may help.
    #[error(transparent)]
    Unavailable(Transient),
    /// The database refused the write because it accepts no further events. Nothing was written, and trying again
    /// helps only once the database accepts events again; reading the state anew, as after a conflict, does not help.
    #[error("the database accepts no further events: {cause}")]
    WritesRefused {
        cause: WriteRefusal,
        /// The failure as `ArchitectureKit` reports it, with the answer of the database.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// An event read failed its verification.
    #[error(transparent)]
    Unverified(Permanent),
    /// Anything else that wrote nothing, such as data a registered schema refuses, or a read whose answer cannot be
    /// used, such as an event ID that is no revision.
    #[error(transparent)]
    Unexpected(Box<dyn std::error::Error + Send + Sync>),
    /// The events may have been written; the text is the failure with its causes.
    #[error("{0}")]
    OutcomeUnknown(String),
}

/// The refusal of the decider, or the failure of the store, that `error` is.
///
/// # Errors
///
/// If `error` is a failure of the store.
pub fn classify<D>(error: ExecuteError<D>) -> Result<D, StoreFailure>
where
    D: std::error::Error + 'static,
{
    match error {
        ExecuteError::Decider(error) => Ok(error),
        ExecuteError::Transient(Transient::Conflict(_)) => Err(StoreFailure::Conflict),
        ExecuteError::Transient(error) => Err(match WriteRefusal::of(&error) {
            Some(cause) => StoreFailure::WritesRefused {
                cause,
                source: Box::new(error),
            },
            None => StoreFailure::Unavailable(error),
        }),
        ExecuteError::Permanent(error @ Permanent::Unverified(_)) => Err(StoreFailure::Unverified(error)),
        ExecuteError::Permanent(error) => Err(StoreFailure::Unexpected(Box::new(error))),
        ExecuteError::OutcomeUnknown(failure) => Err(StoreFailure::OutcomeUnknown(error_chain(
            &ExecuteError::<D>::OutcomeUnknown(failure),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_database::{Database, EventCapacity};
    use architecturekit::eventsourcingdb::Client;
    use architecturekit::{Decider, Event, Events, Precondition, Subject};
    use serde::{Deserialize, Serialize};
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug, thiserror::Error, PartialEq)]
    #[error("refused")]
    struct Refused;

    #[test]
    fn a_refusal_is_no_failure_of_the_store() {
        assert_eq!(classify(ExecuteError::Decider(Refused)).ok(), Some(Refused));
    }

    #[test]
    fn the_codes_of_a_database_that_accepts_no_further_events_name_their_cause() {
        assert_eq!(
            WriteRefusal::of_code("https://docs.eventsourcingdb.io/errors/capacity-exceeded"),
            Some(WriteRefusal::CapacityExceeded)
        );
        assert_eq!(
            WriteRefusal::of_code("https://docs.eventsourcingdb.io/errors/license-invalid"),
            Some(WriteRefusal::LicenseInvalid)
        );
        assert_eq!(
            WriteRefusal::of_code("https://docs.eventsourcingdb.io/errors/disk-full"),
            None
        );
        assert_eq!(WriteRefusal::of_code(""), None);
        assert_eq!(WriteRefusal::CapacityExceeded.as_str(), "capacity-exceeded");
        assert_eq!(WriteRefusal::LicenseInvalid.as_str(), "license-invalid");
    }

    #[derive(Serialize, Deserialize, Event)]
    #[event(type = "com.impierce.unicore.test.happened")]
    struct Happened {}

    #[derive(Events)]
    enum TestEvent {
        Happened(Happened),
    }

    #[derive(Clone, Default)]
    struct Nothing;

    impl State for Nothing {
        type Event = TestEvent;

        fn evolve(self, _: &TestEvent) -> Self {
            self
        }
    }

    #[derive(Clone)]
    struct MakeHappen;

    impl Command for MakeHappen {
        fn subject(&self) -> Subject {
            Subject::new("/test/thing/thing-1")
        }

        fn preconditions(&self) -> Vec<Precondition> {
            vec![Precondition::on_state_read()]
        }
    }

    impl CommandOperation for MakeHappen {
        fn operation_name(&self) -> &'static str {
            "test.things.make_happen"
        }
    }

    fn make_happen() -> Decider<MakeHappen, Nothing, Refused> {
        Decider::new(|_: MakeHappen, _: Nothing| async { Ok(vec![TestEvent::Happened(Happened {})]) })
    }

    /// What `EventSourcingDB` 1.3.0 answers on the v2 API: its name in the `Server` header, and its items one per line.
    fn answer(items: &str) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .insert_header("server", "EventSourcingDB/1.3.0")
            .set_body_raw(items.to_string(), "application/x-ndjson")
    }

    /// A server that answers as `EventSourcingDB` 1.3.0 does while it refuses every write with `code`: a ping, a
    /// read of a subject without events, and a write, refused with status `200` and an item of the type `error`.
    async fn database_refusing_writes_with(code: &str, description: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(path("/api/v2/system/ping"))
            .respond_with(answer(
                r#"{"type":"event","data":{"specversion":"1.0","id":"0","source":"https://www.eventsourcingdb.io","type":"io.eventsourcingdb.api.ping-received","subject":"/api/v2/system/ping","time":"2026-12-10T12:00:00Z","datacontenttype":"application/json","data":{"message":"pong"}}}"#,
            ))
            .mount(&server)
            .await;
        Mock::given(path("/api/v2/data/read-events"))
            .respond_with(answer("{\"type\":\"end\",\"data\":{}}\n"))
            .mount(&server)
            .await;
        Mock::given(path("/api/v2/data/write-events"))
            .respond_with(answer(&format!(
                "{{\"type\":\"error\",\"data\":{{\"code\":\"{code}\",\"description\":\"{description}\",\"details\":{{}}}}}}\n{{\"type\":\"end\",\"data\":{{}}}}\n"
            )))
            .mount(&server)
            .await;
        server
    }

    async fn execute_on(server: &MockServer) -> ExecuteError<Refused> {
        let client = Client::new(server.uri().parse().unwrap(), "token");
        let store = Store::builder(client, "https://unicore.test").build();
        execute(&store, &make_happen(), MakeHappen).await.unwrap_err()
    }

    /// The lines of the log at `error`.
    fn error_lines(lines: &[&str]) -> Vec<String> {
        lines
            .iter()
            .filter(|line| line.contains("ERROR"))
            .map(ToString::to_string)
            .collect()
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_write_refused_for_capacity_is_a_failure_of_its_own_logged_once() {
        let server = database_refusing_writes_with(
            "https://docs.eventsourcingdb.io/errors/capacity-exceeded",
            "capacity is exceeded: the events would take the store beyond the number of events its license permits",
        )
        .await;

        let failure = classify(execute_on(&server).await).unwrap_err();

        assert!(
            matches!(
                failure,
                StoreFailure::WritesRefused {
                    cause: WriteRefusal::CapacityExceeded,
                    ..
                }
            ),
            "{failure:?}"
        );
        assert_eq!(
            failure.to_string(),
            "the database accepts no further events: the event capacity of the database is reached"
        );
        logs_assert(|lines: &[&str]| {
            let errors = error_lines(lines);
            match errors.as_slice() {
                [line]
                    if line.contains("Database accepts no further events")
                        && line.contains("cause=\"capacity-exceeded\"")
                        && line.contains("aggregate_id=\"thing-1\"")
                        && line.contains("operation=\"test.things.make_happen\"") =>
                {
                    Ok(())
                }
                _ => Err(format!("{errors:?}")),
            }
        });
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_write_refused_for_the_licence_is_a_failure_of_its_own_logged_once() {
        let server = database_refusing_writes_with(
            "https://docs.eventsourcingdb.io/errors/license-invalid",
            "license is invalid: it has expired, so events can no longer be written",
        )
        .await;

        let failure = classify(execute_on(&server).await).unwrap_err();

        assert!(
            matches!(
                failure,
                StoreFailure::WritesRefused {
                    cause: WriteRefusal::LicenseInvalid,
                    ..
                }
            ),
            "{failure:?}"
        );
        assert_eq!(
            failure.to_string(),
            "the database accepts no further events: the licence of the database is not valid"
        );
        logs_assert(|lines: &[&str]| {
            let errors = error_lines(lines);
            match errors.as_slice() {
                [line]
                    if line.contains("Database accepts no further events")
                        && line.contains("cause=\"license-invalid\"") =>
                {
                    Ok(())
                }
                _ => Err(format!("{errors:?}")),
            }
        });
    }

    /// The event capacity of an `EventSourcingDB` without a licence.
    const UNLICENSED_CAPACITY: u64 = 25_000;

    /// Runs only with `EVENTSOURCINGDB_BINARY`, on a database whose health check reports the capacity of one without
    /// a licence: the database is filled to its capacity with raw batch writes, and then refuses the write of a
    /// command.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_database_filled_to_its_capacity_refuses_the_write_of_a_command() {
        let database = Database::start().await;
        if !database.is_process() {
            return;
        }
        let Some(capacity) = database
            .event_capacity()
            .await
            .filter(|capacity| capacity.capacity == UNLICENSED_CAPACITY)
        else {
            return;
        };
        let store = Store::builder(database.client(), "https://unicore.test").build();
        database.fill(capacity.room() - 1).await;
        execute(&store, &make_happen(), MakeHappen)
            .await
            .expect("the last event the database accepts");

        let failure = classify(execute(&store, &make_happen(), MakeHappen).await.unwrap_err()).unwrap_err();

        assert!(
            matches!(
                failure,
                StoreFailure::WritesRefused {
                    cause: WriteRefusal::CapacityExceeded,
                    ..
                }
            ),
            "{failure:?}"
        );
        assert_eq!(
            database.event_capacity().await,
            Some(EventCapacity {
                stored: UNLICENSED_CAPACITY,
                capacity: UNLICENSED_CAPACITY
            })
        );
        logs_assert(|lines: &[&str]| {
            let errors = error_lines(lines);
            match errors.as_slice() {
                [line]
                    if line.contains("Database accepts no further events")
                        && line.contains("cause=\"capacity-exceeded\"") =>
                {
                    Ok(())
                }
                _ => Err(format!("{errors:?}")),
            }
        });
    }

    /// Another code among those the kit sorts with the failures that may pass stays a database that is not available.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_write_refused_for_another_passing_reason_is_a_database_that_is_not_available() {
        let server =
            database_refusing_writes_with("https://docs.eventsourcingdb.io/errors/disk-full", "disk is full").await;

        let failure = classify(execute_on(&server).await).unwrap_err();

        assert!(matches!(failure, StoreFailure::Unavailable(_)), "{failure:?}");
        logs_assert(|lines: &[&str]| {
            let errors = error_lines(lines);
            match errors.as_slice() {
                [line] if line.contains("Command failed") => Ok(()),
                _ => Err(format!("{errors:?}")),
            }
        });
    }
}
