//! Who calls the library context, and the checker that decides what they may do. The facade asks the same questions
//! as the HTTP handlers of `agent_library` ask today, at the same points and with the same operation names: those of
//! the commands, and those `agent_library` gives its views for queries.

use crate::facade::LibraryError;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller, QueryOperation};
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

    /// Every operation is allowed, for [`Caller::Anonymous`].
    #[must_use]
    pub fn public() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Anonymous)
    }

    /// The same checker, for a fixed, trusted continuation of an operation already authorized. The checker must
    /// explicitly permit the operation for [`Caller::Internal`].
    #[must_use]
    pub fn internal(&self) -> Self {
        Self::new(Arc::clone(&self.authorization_checker), Caller::Internal)
    }

    #[must_use]
    pub fn caller(&self) -> Caller {
        self.caller.clone()
    }

    /// Checks whether the caller may execute the command named `operation_name` on `aggregate_id`, as `cqrs-es`'s
    /// command handler does.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_command(
        &self,
        aggregate_id: &str,
        operation_name: &'static str,
    ) -> Result<(), LibraryError> {
        agent_shared::handlers::authorize_command_operation(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            operation_name,
        )
        .await
        .map_err(LibraryError::Authorization)
    }

    /// Checks whether the caller may ask the query of `V`, for `resource_id`, as `cqrs-es`'s query handler does.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_query<V: QueryOperation>(&self, resource_id: Option<&str>) -> Result<(), LibraryError> {
        agent_shared::handlers::authorize_query::<V>(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            resource_id,
        )
        .await
        .map_err(LibraryError::Authorization)
    }
}
