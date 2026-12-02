//! Who calls the issuance context, and the checker that decides what they may do. The questions are those the routes
//! and services asked before the move to `EventSourcingDB`, under the same operation names and with the same aggregate
//! IDs (the nonce, `public_offer:<offer_id>`, the ID of a status list or reissuance, `SERVER-CONFIG-001`): the routes
//! for the caller of their request, the public routes as `Caller::Anonymous`, the instance itself as
//! `Caller::Internal`.

use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, AuthorizationOperation,
    AuthorizationRequest, Caller,
};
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

    /// Every operation is allowed, for [`Caller::Internal`], as the instance asks for the work of its routes and of the start.
    #[must_use]
    pub fn internal() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Internal)
    }

    /// Every operation is allowed, for [`Caller::Anonymous`], as the public routes `POST /openid4vci/nonce` and
    /// `GET /ietf-oauth-token-status-list/<status_list_id>` ask.
    #[must_use]
    pub fn public() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Anonymous)
    }

    /// The caller.
    #[must_use]
    pub fn caller(&self) -> Caller {
        self.caller.clone()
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
