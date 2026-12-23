//! What every bounded context that runs on `ArchitectureKit` and `EventSourcingDB` needs alike: connecting from the
//! `eventsourcingdb` section of the configuration ([`connection`]), the IDs of subjects ([`id`]), segments of subjects for IDs of any form ([`segment`]), the size limit of an
//! event ([`size`]), executing a command with the log lines the command handler of `cqrs-es` wrote and telling the
//! failures of the store apart ([`execute`]), reading one's own writes ([`read_your_writes`]), watching the projections ([`supervision`]), the progress of a consumer of events ([`progress`]), and a real database
//! for tests (`test_database`, feature `test_utils`).

pub mod connection;
pub mod execute;
pub mod id;
pub mod progress;
pub mod read_your_writes;
pub mod segment;
pub mod size;
pub mod supervision;
#[cfg(feature = "test_utils")]
pub mod test_database;

pub use connection::Connection;
pub use execute::{classify, execute, execute_with_detail, StoreFailure, WriteRefusal};
pub use id::{IdError, SubjectId};
pub use progress::Progress;
pub use segment::hashed_segment;
pub use size::EventSize;
pub use supervision::Supervision;

/// `error` and its sources, each after a colon, for one log line.
#[must_use]
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        // Some errors repeat the text of their source in their own; it is shown once.
        if !chain.ends_with(&cause_text) {
            chain.push_str(": ");
            chain.push_str(&cause_text);
        }
        source = cause.source();
    }
    chain
}

/// The ID of the aggregate a subject names: its last segment.
#[must_use]
pub fn aggregate_id(subject: &str) -> &str {
    subject.rsplit('/').next().unwrap_or(subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_aggregate_id_is_the_last_segment() {
        assert_eq!(aggregate_id("/library/template/template-1"), "template-1");
        assert_eq!(aggregate_id("template-1"), "template-1");
    }

    #[test]
    fn a_chain_shows_each_cause_once() {
        #[derive(Debug, thiserror::Error)]
        #[error("outer: inner")]
        struct Outer(#[source] Inner);
        #[derive(Debug, thiserror::Error)]
        #[error("inner")]
        struct Inner;
        #[derive(Debug, thiserror::Error)]
        #[error("top")]
        struct Top(#[source] Outer);

        assert_eq!(error_chain(&Top(Outer(Inner))), "top: outer: inner");
    }
}
