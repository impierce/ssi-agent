//! Who calls the authorization context, and the checker that decides what they may do. The routes under `/auth` are
//! public and ask nothing; only the registration of a client at start is authorized, under the operation name the
//! context published before its move to `EventSourcingDB`.

use shared_kernel::authorization::{AuthorizationChecker, AuthorizationError, Caller};
use std::sync::Arc;

#[derive(Clone)]
pub struct Access {
    authorization_checker: Arc<dyn AuthorizationChecker>,
    caller: Caller,
}

impl Access {
    #[must_use]
    pub fn new(authorization_checker: Arc<dyn AuthorizationChecker>, caller: Caller) -> Self {
        Self {
            authorization_checker,
            caller,
        }
    }

    /// Every operation is allowed, for [`Caller::Internal`], as the start of the application asks before the move to
    /// `EventSourcingDB`.
    #[must_use]
    pub fn internal() -> Self {
        Self::new(
            Arc::new(shared_kernel::authorization::AllowAllAuthorizationChecker),
            Caller::Internal,
        )
    }

    /// Checks whether the caller may execute the operation `operation_name` on `aggregate_id`, as `cqrs-es`'s command
    /// handler asked.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_command(
        &self,
        aggregate_id: &str,
        operation_name: &'static str,
    ) -> Result<(), AuthorizationError> {
        agent_shared::handlers::authorize_command_operation(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            operation_name,
        )
        .await
    }
}
