//! Who calls the key management context, and the checker that decides what they may do. The operation names are those
//! the context published before its move to `EventSourcingDB`: those of the commands, those of the calls to a provider
//! that record nothing, and those of the queries ([`queries`]).

use crate::facade::KeyManagementError;
use shared_kernel::authorization::{AuthorizationChecker, Caller, QueryOperation};
use std::sync::Arc;

/// The names under which the queries are authorized.
pub mod queries {
    use shared_kernel::authorization::QueryOperation;

    /// `get-all-key-providers`, also asked by every use case that reads an added provider.
    pub struct KeyProvidersQuery;

    impl QueryOperation for KeyProvidersQuery {
        const OPERATION_NAME: &'static str = "kms.key_providers.list";
    }

    /// `get-all-keys`.
    pub struct KeysQuery;

    impl QueryOperation for KeysQuery {
        const OPERATION_NAME: &'static str = "kms.keys.list";
    }
}

/// The operation of `test-key-provider-connection`, which records nothing but calls the provider, so it is authorized
/// like a command, on the provider type.
pub const TEST_CONNECTION: &str = "kms.key_providers.test_connection";

/// The operation of `get-key-provider-keys`, authorized like [`TEST_CONNECTION`].
pub const LIST_PROVIDER_KEYS: &str = "kms.key_providers.keys.list";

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

    /// Every operation is allowed, for [`Caller::Internal`], in tests (feature `test_utils`).
    #[cfg(feature = "test_utils")]
    #[must_use]
    pub fn internal() -> Self {
        Self::new(
            Arc::new(shared_kernel::authorization::AllowAllAuthorizationChecker),
            Caller::Internal,
        )
    }

    #[must_use]
    pub fn caller(&self) -> Caller {
        self.caller.clone()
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
    ) -> Result<(), KeyManagementError> {
        agent_shared::handlers::authorize_command_operation(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            operation_name,
        )
        .await
        .map_err(KeyManagementError::Authorization)
    }

    /// Checks whether the caller may ask the query `Q`, of all items, as `cqrs-es`'s query handler asked.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_query<Q: QueryOperation>(&self) -> Result<(), KeyManagementError> {
        agent_shared::handlers::authorize_query::<Q>(self.authorization_checker.as_ref(), self.caller.clone(), None)
            .await
            .map_err(KeyManagementError::Authorization)
    }
}
