//! What the HTTP API holds of the library context: the facade it calls, the checker that authorizes each call, and the
//! progress of the reactions to template events that a handler which changed a template waits for.

use architecturekit::Revisioned as _;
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
    /// The IDs of the last template events that each reaction of another context has handled, such as the credential
    /// configurations of issuance. A handler that changed a template waits for them (see
    /// [`LibraryState::wait_for_template_reactions`]).
    pub template_reactions: Vec<Progress>,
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
    /// [`READ_YOUR_WRITES`]; a reaction that is behind then is logged, and the caller is answered all the same.
    pub async fn wait_for_template_reactions<T>(&self, written: &Written<T>) {
        let Some(revision) = written.revision else {
            return;
        };
        if self.template_reactions.is_empty() {
            return;
        }
        let wait = async {
            for reaction in &self.template_reactions {
                let Ok(()) = reaction.wait_for(revision).await;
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
