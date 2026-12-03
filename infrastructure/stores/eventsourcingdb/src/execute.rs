//! Executing a command through a [`Store`], logged as the command handler of `cqrs-es` logged it, and the failures of
//! the store, told apart for the error types of the bounded contexts.

use crate::{aggregate_id, error_chain};
use agent_shared::sensitive_logging::sensitive;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Command, Decider, ExecuteError, Permanent, State, Store, Transient};
use shared_kernel::authorization::CommandOperation;
use tracing::{debug, error};

/// Executes `command` with `decider` on `store`, and logs it as the command handler of `cqrs-es` did: the command at
/// `debug` by its aggregate ID and operation name, a refusal at `debug`, a failure at `error` with its causes, and
/// every event written at `debug` by its aggregate ID, event ID and type.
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
    debug!(
        aggregate_id = id,
        operation = command.operation_name(),
        "Executing command"
    );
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
        Err(error) => error!(aggregate_id = id, error = error_chain(error), "Command failed"),
    }
    result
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
        ExecuteError::Transient(error) => Err(StoreFailure::Unavailable(error)),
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

    #[derive(Debug, thiserror::Error, PartialEq)]
    #[error("refused")]
    struct Refused;

    #[test]
    fn a_refusal_is_no_failure_of_the_store() {
        assert_eq!(classify(ExecuteError::Decider(Refused)).ok(), Some(Refused));
    }
}
