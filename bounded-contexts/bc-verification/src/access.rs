//! Who calls the verification context, and the checker that decides what they may do. The questions are those the
//! routes and the authorization context asked before the move to `EventSourcingDB`, under the same operation names:
//! the management routes ask for the caller of the request, the route that creates a request also for the instance
//! (`Caller::Internal`) that signs its request object and reads it back, the public routes as `Caller::Anonymous`
//! with a checker that allows everything, the authorization context as `Caller::Internal`.

use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, AuthorizationOperation,
    AuthorizationRequest, Caller,
};
use std::sync::Arc;

/// The operation name of reading one request, as published before.
pub const GET_OPERATION: &str = "verification.authorization_requests.get";
/// The operation name of reading every request, as published before.
pub const LIST_OPERATION: &str = "verification.authorization_requests.list";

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

    /// Every operation is allowed, for [`Caller::Internal`], as the authorization context asks.
    #[must_use]
    pub fn internal() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Internal)
    }

    /// Every operation is allowed, for [`Caller::Anonymous`], as the public routes `POST /redirect` and
    /// `GET /request/<request_id>` ask.
    #[must_use]
    pub fn public() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Anonymous)
    }

    /// The same checker, for [`Caller::Internal`]: the instance itself continuing what the caller started.
    #[must_use]
    pub fn as_internal(&self) -> Self {
        Self::new(Arc::clone(&self.authorization_checker), Caller::Internal)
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
