//! Watching the projection runs of a bounded context while the application runs. `ArchitectureKit` logs a projection
//! that reconnects, through the observer of its store, but nothing when a run ends with a failure that trying again
//! will not fix, such as an event that fails its verification or cannot be decoded: the read model then stops
//! changing. [`Supervision`] logs such a run once, at `error`, and tells whether the read models can be relied on,
//! for the readiness probe of the application.

use crate::error_chain;
use architecturekit::{Phase, ProjectionRun};
use tracing::{error, Instrument as _};

/// The projection runs of a bounded context, watched. It can be cloned, and every clone watches the same runs.
#[derive(Clone, Debug)]
pub struct Supervision {
    context: &'static str,
    runs: Vec<ProjectionRun>,
}

impl Supervision {
    /// Watches `runs`, the projections of the bounded context `context`: a run that ends with a failure is logged at
    /// `error`, once, with the name of its projection and the failure with its causes. A run that ends because its
    /// token was cancelled is not logged. Each run is watched by a task of its own, which ends with the run.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[must_use]
    pub fn start(context: &'static str, runs: Vec<ProjectionRun>) -> Self {
        for run in &runs {
            let run = run.clone();
            tokio::spawn(
                async move {
                    run.done().await;
                    if let Some(failure) = run.error() {
                        error!(
                            context,
                            projection = run.name().unwrap_or_default(),
                            error = error_chain(&*failure),
                            "Projection stopped with a failure"
                        );
                    }
                }
                .in_current_span(),
            );
        }
        Self { context, runs }
    }

    /// The bounded context whose projections these are.
    #[must_use]
    pub fn context(&self) -> &'static str {
        self.context
    }

    /// The runs watched.
    #[must_use]
    pub fn runs(&self) -> &[ProjectionRun] {
        &self.runs
    }

    /// Whether every run has caught up once and none has stopped, as `architecturekit::httpapi::Health::readiness`
    /// judges it: a run that reconnects after it has caught up counts as ready, since its read model holds what was
    /// stored until then.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.runs.iter().all(|run| {
            let status = run.status();
            status.has_caught_up && status.phase != Phase::Stopped
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_database::Database;
    use architecturekit::eventsourcingdb::event::EventCandidate;
    use architecturekit::eventsourcingdb::Event as StoredEvent;
    use architecturekit::{
        wait_caught_up, CancellationToken, Categorized, Category, Envelope, Projection, ProjectionOptions, Store,
        Subject, Subjects,
    };
    use serde_json::json;
    use std::time::Duration;

    #[derive(Debug, thiserror::Error)]
    #[error("the projection cannot apply its event")]
    struct Broken;

    impl Categorized for Broken {
        fn category(&self) -> Option<Category> {
            Some(Category::Permanent)
        }
    }

    /// A projection that fails permanently on every event of the subject `/broken`.
    struct BreaksOnBroken;

    impl Projection for BreaksOnBroken {
        type Event = StoredEvent;
        type Error = Broken;

        async fn apply(&self, event: Envelope<StoredEvent>) -> Result<(), Broken> {
            if event.subject.as_str() == "/broken" {
                return Err(Broken);
            }
            Ok(())
        }
    }

    async fn write(database: &Database, subject: &str) {
        database
            .client()
            .write_events(
                vec![EventCandidate::builder()
                    .source("https://unicore.test".to_string())
                    .subject(subject.to_string())
                    .ty("com.impierce.unicore.test.happened".to_string())
                    .data(json!({}))
                    .build()],
                vec![],
            )
            .await
            .unwrap();
    }

    async fn until(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the condition did not hold within 10 seconds");
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_run_that_ends_with_a_failure_is_logged_once_and_is_not_ready() {
        let database = Database::start().await;
        write(&database, "/fine").await;
        let store = Store::builder(database.client(), "https://unicore.test").build();
        let token = CancellationToken::new();
        let run = store.start_projection(
            Subjects::tree(Subject::new("/")),
            std::sync::Arc::new(BreaksOnBroken),
            token.clone(),
            ProjectionOptions::named("test-breaks-on-broken"),
        );
        wait_caught_up(&[&run]).await.unwrap();
        let supervision = Supervision::start("test", vec![run.clone()]);
        assert!(supervision.is_ready());

        write(&database, "/broken").await;
        run.done().await;
        assert!(!supervision.is_ready());
        until(|| logs_contain("Projection stopped with a failure")).await;
        assert!(logs_contain("test-breaks-on-broken"));
        assert!(logs_contain("the projection cannot apply its event"));
        logs_assert(|lines| {
            match lines
                .iter()
                .filter(|line| line.contains("Projection stopped with a failure"))
                .count()
            {
                1 => Ok(()),
                count => Err(format!("logged {count} times")),
            }
        });
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_run_stopped_by_its_token_is_not_logged_and_is_not_ready() {
        let database = Database::start().await;
        let store = Store::builder(database.client(), "https://unicore.test").build();
        let token = CancellationToken::new();
        let run = store.start_projection(
            Subjects::tree(Subject::new("/")),
            std::sync::Arc::new(BreaksOnBroken),
            token.clone(),
            ProjectionOptions::named("test-stopped"),
        );
        let supervision = Supervision::start("test", vec![run.clone()]);
        wait_caught_up(&[&run]).await.unwrap();
        assert!(supervision.is_ready());

        token.cancel();
        run.done().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!supervision.is_ready());
        assert!(!logs_contain("Projection stopped with a failure"));
    }

    #[tokio::test]
    async fn a_run_that_has_not_caught_up_is_not_ready() {
        let database = Database::start().await;
        let store = Store::builder(database.client(), "https://unicore.test").build();
        let run = store.start_projection(
            Subjects::tree(Subject::new("/")),
            std::sync::Arc::new(BreaksOnBroken),
            CancellationToken::new(),
            ProjectionOptions::named("test-catching-up"),
        );
        let supervision = Supervision::start("test", vec![run.clone()]);
        if !run.status().has_caught_up {
            assert!(!supervision.is_ready());
        }
        wait_caught_up(&[&run]).await.unwrap();
        assert!(supervision.is_ready());
        assert!(Supervision::start("empty", vec![]).is_ready());
    }
}
