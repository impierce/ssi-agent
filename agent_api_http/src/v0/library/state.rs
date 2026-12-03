//! What the HTTP API holds of the library context: the facade it calls, the checker that authorizes each call, and the
//! progress of the reactions to template events that a handler which changed a template waits for.

use architecturekit::{Phase, ProjectionRun, Revisioned as _};
use bc_library::access::Access;
use bc_library::facade::{Library, Written, READ_YOUR_WRITES};
use eventsourcingdb::Progress;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller};
use std::sync::Arc;
use tracing::warn;

/// The library context as the routes serve it. A deployment replaces the checker after start by cloning the state and
/// assigning `authorization_checker`.
#[derive(Clone)]
pub struct LibraryState {
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub library: Arc<Library>,
    /// The reactions of other contexts to template events, such as the credential configurations of issuance. A
    /// handler that changed a template waits for them (see [`LibraryState::wait_for_template_reactions`]).
    pub template_reactions: Vec<TemplateReactionRun>,
}

/// A reaction of another context to template events, as a template route waits for it.
#[derive(Clone)]
pub struct TemplateReactionRun {
    /// The ID of the last template event the reaction has handled.
    pub progress: Progress,
    /// The run of its projection: a route does not wait for a reaction whose run has stopped. `None` for a reaction
    /// that is not watched.
    pub run: Option<ProjectionRun>,
}

impl LibraryState {
    /// The state of `library`, which allows every caller until the checker is replaced, and waits for no reaction.
    #[must_use]
    pub fn new(library: Arc<Library>) -> Self {
        Self {
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            library,
            template_reactions: Vec::new(),
        }
    }

    /// The access of `caller` with the checker of this state.
    #[must_use]
    pub fn access(&self, caller: Caller) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), caller)
    }

    /// Waits until every reaction to template events has handled the events of `written`, the answer of a command on
    /// a template, so that a caller that changed a template and then uses the result in another context, such as
    /// issuing a credential of a template it published, finds it there. Waits until the deadline of `written`, which
    /// the facade's wait for the read model of templates shares, so that both waits together take at most
    /// [`READ_YOUR_WRITES`]; a reaction that is behind then is logged, and the caller is answered all the same. A
    /// reaction whose run has stopped, which its supervision logs, is not waited for, or no longer.
    pub async fn wait_for_template_reactions<T>(&self, written: &Written<T>) {
        let Some(revision) = written.revision else {
            return;
        };
        if self.template_reactions.is_empty() {
            return;
        }
        let wait = async {
            for reaction in &self.template_reactions {
                match &reaction.run {
                    None => {
                        let Ok(()) = reaction.progress.wait_for(revision).await;
                    }
                    Some(run) if run.status().phase == Phase::Stopped => {}
                    Some(run) => {
                        tokio::select! {
                            waited = reaction.progress.wait_for(revision) => {
                                let Ok(()) = waited;
                            }
                            () = run.done() => {}
                        }
                    }
                }
            }
        };
        if tokio::time::timeout_at(written.deadline, wait).await.is_err() {
            warn!(
                timeout_ms = u64::try_from(READ_YOUR_WRITES.as_millis()).unwrap_or(u64::MAX),
                "Reaction to template events behind a command"
            );
        }
    }
}

/// Issuance reads the templates it issues from through this port. The state the application gives issuance keeps the
/// checker that allows everything: the use cases of issuance ask `library.templates.get` of the checker of the issuance
/// routes, for their caller, before they read.
#[shared_kernel::async_trait]
impl bc_issuance::templates::Templates for LibraryState {
    async fn template(
        &self,
        caller: Caller,
        template_id: &str,
    ) -> Result<Option<bc_library::views::Template>, agent_shared::handlers::QueryHandlerError> {
        use agent_shared::handlers::QueryHandlerError;
        use bc_library::facade::LibraryError;

        self.library
            .template(&self.access(caller), template_id)
            .await
            .map_err(|error| match error {
                LibraryError::Authorization(error) => QueryHandlerError::Authorization(error),
                other => {
                    QueryHandlerError::Persistence(cqrs_es::persist::PersistenceError::UnknownError(Box::new(other)))
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::{CancellationToken, Envelope, Projection, Revision};
    use bc_library::template::TemplateEvent;
    use std::convert::Infallible;
    use std::time::Duration;

    /// A reaction that handles nothing.
    struct NoReaction;

    impl Projection for NoReaction {
        type Event = TemplateEvent;
        type Error = Infallible;

        async fn apply(&self, _event: Envelope<TemplateEvent>) -> Result<(), Infallible> {
            Ok(())
        }
    }

    /// A reaction whose projection has stopped never handles the template events of a command, so a template route
    /// does not wait for it: the wait ends without the deadline, an hour away, having passed.
    #[tokio::test]
    async fn a_stopped_template_reaction_is_not_waited_for() {
        let test_library = crate::tests::TestLibrary::start().await;
        let token = CancellationToken::new();
        token.cancel();
        let run = test_library
            .library
            .start_template_projection(Arc::new(NoReaction), "stopped-reaction", token);
        run.done().await;
        let mut state = (**test_library).clone();
        state.template_reactions.push(TemplateReactionRun {
            progress: Progress::default(),
            run: Some(run),
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3600);
        let written = Written {
            answer: (),
            revision: Some(Revision::from(u32::MAX)),
            deadline,
        };

        tokio::time::timeout(Duration::from_secs(60), state.wait_for_template_reactions(&written))
            .await
            .expect("a stopped reaction is not waited for");
        assert!(tokio::time::Instant::now() < deadline);
    }

    /// A reaction that stops while a template route waits for it ends the wait.
    #[tokio::test]
    async fn a_template_route_stops_waiting_for_a_reaction_that_stops() {
        let test_library = crate::tests::TestLibrary::start().await;
        let token = CancellationToken::new();
        let run =
            test_library
                .library
                .start_template_projection(Arc::new(NoReaction), "stopping-reaction", token.clone());
        run.caught_up().await;
        let mut state = (**test_library).clone();
        state.template_reactions.push(TemplateReactionRun {
            progress: Progress::default(),
            run: Some(run),
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3600);
        let waiting = tokio::spawn(async move {
            let written = Written {
                answer: (),
                revision: Some(Revision::from(u32::MAX)),
                deadline,
            };
            state.wait_for_template_reactions(&written).await;
        });

        token.cancel();

        tokio::time::timeout(Duration::from_secs(60), waiting)
            .await
            .expect("the wait ends once the reaction has stopped")
            .unwrap();
        assert!(tokio::time::Instant::now() < deadline);
    }
}
