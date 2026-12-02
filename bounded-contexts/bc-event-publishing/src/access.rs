//! Who calls the event publishing context, and the checker that decides what they may do. The questions are those the
//! routes asked before the move to `EventSourcingDB`, under the same operation names: a command for the publisher's ID,
//! a query for the publisher's ID or, for the list, for none.

use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, AuthorizationOperation,
    AuthorizationRequest, Caller,
};
use std::sync::Arc;

/// The operation name of reading one or every publisher, as published before.
pub use crate::application::access::READ_PUBLISHERS_OPERATION as READ_OPERATION;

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

    /// Every operation is allowed, for [`Caller::Internal`].
    #[must_use]
    pub fn internal() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Internal)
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

    /// Checks whether the caller may ask the query `operation_name`, for `resource_id`, as the query handler asked.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_query(
        &self,
        resource_id: Option<&str>,
        operation_name: &'static str,
    ) -> Result<(), AuthorizationError> {
        self.authorization_checker
            .is_authorized(&AuthorizationRequest {
                caller: self.caller.clone(),
                operation: AuthorizationOperation::Query {
                    resource_id: resource_id.map(str::to_owned),
                    operation_name,
                },
            })
            .await
    }
}
