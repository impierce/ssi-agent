//! Who calls the identity context, and the checker that decides what they may do. The operation names are those the
//! context before, on `cqrs-es`, published: those of the commands, and those of the queries ([`queries`]).

use crate::facade::IdentityError;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller, QueryOperation};
use std::sync::Arc;

/// The names under which the queries are authorized, as the context before authorizes its views.
pub mod queries {
    use shared_kernel::authorization::QueryOperation;

    /// `get-profile`.
    pub struct ProfileQuery;

    impl QueryOperation for ProfileQuery {
        const OPERATION_NAME: &'static str = "identity.profile.get";
    }

    /// `get-connection-by-id`, also the read of the answer of `add-connection`.
    pub struct ConnectionQuery;

    impl QueryOperation for ConnectionQuery {
        const OPERATION_NAME: &'static str = "identity.connections.get";
    }

    /// `get-document-by-id`.
    pub struct DocumentQuery;

    impl QueryOperation for DocumentQuery {
        const OPERATION_NAME: &'static str = "identity.documents.get";
    }

    /// `get-all-documents`, and `get-signing-keys`, which the context before authorizes so too.
    pub struct DocumentsQuery;

    impl QueryOperation for DocumentsQuery {
        const OPERATION_NAME: &'static str = "identity.documents.list";
    }

    /// `get-identity-service`.
    pub struct ServiceQuery;

    impl QueryOperation for ServiceQuery {
        const OPERATION_NAME: &'static str = "identity.services.get";
    }

    /// `list-identity-services`.
    pub struct ServicesQuery;

    impl QueryOperation for ServicesQuery {
        const OPERATION_NAME: &'static str = "identity.services.list";
    }

    /// `verify-linked-domains`, of the service of the linked domains.
    pub struct LinkedDomainsVerificationQuery;

    impl QueryOperation for LinkedDomainsVerificationQuery {
        const OPERATION_NAME: &'static str = "identity.services.linked_domains.verify";
    }

    /// `get-all-connections`.
    pub struct ConnectionsQuery;

    impl QueryOperation for ConnectionsQuery {
        const OPERATION_NAME: &'static str = "identity.connections.list";
    }
}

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

    /// Every operation is allowed, for [`Caller::Internal`]: the start of the application and its maintenance.
    #[must_use]
    pub fn internal() -> Self {
        Self::new(Arc::new(AllowAllAuthorizationChecker), Caller::Internal)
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
    ) -> Result<(), IdentityError> {
        agent_shared::handlers::authorize_command_operation(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            aggregate_id,
            operation_name,
        )
        .await
        .map_err(IdentityError::Authorization)
    }

    /// Checks whether the caller may execute the operation `operation_name` on the resource `aggregate_id`, as the
    /// service lifecycle of the context before asked, for the whole operation with the documents it changes.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_command_on_resource(
        &self,
        aggregate_id: &str,
        operation_name: &'static str,
    ) -> Result<(), IdentityError> {
        use shared_kernel::authorization::{AuthorizationOperation, AuthorizationRequest};

        self.authorization_checker
            .is_authorized(&AuthorizationRequest {
                caller: self.caller.clone(),
                operation: AuthorizationOperation::Command {
                    aggregate_id: aggregate_id.to_owned(),
                    resource_id: Some(aggregate_id.to_owned()),
                    operation_name,
                },
            })
            .await
            .map_err(IdentityError::Authorization)
    }

    /// Checks whether the instance itself may ask the query `Q` of `resource_id`, as the continuation of a use case
    /// of the caller, such as reading the answer of a command, as the handlers of the context before asked it.
    ///
    /// # Errors
    ///
    /// If it may not.
    pub async fn authorize_internal_query<Q: QueryOperation>(
        &self,
        resource_id: Option<&str>,
    ) -> Result<(), IdentityError> {
        agent_shared::handlers::authorize_query::<Q>(self.authorization_checker.as_ref(), Caller::Internal, resource_id)
            .await
            .map_err(IdentityError::Authorization)
    }

    /// Checks whether the caller may ask the query `Q`, of the resource `resource_id` or of all, as `cqrs-es`'s query
    /// handler asked.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn authorize_query<Q: QueryOperation>(&self, resource_id: Option<&str>) -> Result<(), IdentityError> {
        agent_shared::handlers::authorize_query::<Q>(
            self.authorization_checker.as_ref(),
            self.caller.clone(),
            resource_id,
        )
        .await
        .map_err(IdentityError::Authorization)
    }
}
