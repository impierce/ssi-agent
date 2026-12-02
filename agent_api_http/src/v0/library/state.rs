//! What the HTTP API holds of the library context: the facade it calls, the checker that authorizes each call, and the
//! progress of the reactions to template events that a handler which changed a template waits for.

use architecturekit::{Revision, Revisioned as _};
use bc_library::access::Access;
use bc_library::facade::{Library, READ_YOUR_WRITES};
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller};
use std::sync::Arc;
use tokio::sync::watch;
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
    pub template_reactions: Vec<watch::Receiver<Option<Revision>>>,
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

    /// Waits until every reaction to template events has handled the template events the read model of templates
    /// shows, which include those a command just wrote: a caller that changed a template and then uses the result in
    /// another context, such as issuing a credential of a template it published, finds it there. Waits up to
    /// [`READ_YOUR_WRITES`] in all; a reaction that is behind then is logged, and the caller is answered all the same.
    pub async fn wait_for_template_reactions(&self) {
        if self.template_reactions.is_empty() {
            return;
        }
        let Ok(written) = self.library.templates_view().revision().await;
        let Some(written) = written else {
            return;
        };
        let wait = async {
            for reaction in &self.template_reactions {
                let mut reaction = reaction.clone();
                // A reaction that stopped for good has nothing more to wait for.
                let _ = reaction
                    .wait_for(|handled| handled.is_some_and(|handled| handled >= written))
                    .await;
            }
        };
        if tokio::time::timeout(READ_YOUR_WRITES, wait).await.is_err() {
            warn!(
                timeout_ms = u64::try_from(READ_YOUR_WRITES.as_millis()).unwrap_or(u64::MAX),
                "Reaction to template events behind a command"
            );
        }
    }
}

/// Issuance reads the templates it issues from through this port, with the checker of the routes.
#[shared_kernel::async_trait]
impl agent_issuance::application::templates::Templates for LibraryState {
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
