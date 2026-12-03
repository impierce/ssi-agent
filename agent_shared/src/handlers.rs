//! The questions the facades of the contexts ask the installed [`AuthorizationChecker`] before a command or a query,
//! with the operation names the authorization rules use.

use shared_kernel::authorization::{
    AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller, CommandOperation,
    QueryOperation,
};

/// Why a query of another context, such as the templates issuance reads through its port, was not answered.
#[derive(Debug, thiserror::Error)]
pub enum QueryHandlerError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// The context could not answer, for a reason other than authorization; answered as `500`
    /// (`unexpected#unexpected-error`).
    #[error(transparent)]
    Unexpected(Box<dyn std::error::Error + Send + Sync>),
}

/// Checks whether `caller` may ask the query of `V`, for `resource_id`, as the facades of the contexts ask it.
///
/// # Errors
///
/// If the caller may not.
pub async fn authorize_query<V: QueryOperation>(
    authorization_checker: &dyn AuthorizationChecker,
    caller: Caller,
    resource_id: Option<&str>,
) -> Result<(), AuthorizationError> {
    let authorization_request = AuthorizationRequest {
        caller,
        operation: AuthorizationOperation::Query {
            resource_id: resource_id.map(str::to_owned),
            operation_name: V::OPERATION_NAME,
        },
    };

    authorization_checker.is_authorized(&authorization_request).await
}

/// Checks whether the [`Caller`] may execute `command` on `aggregate_id`, without executing it.
///
/// A dry run reports the same authorization failures as the real run with it.
pub async fn authorize_command<C: CommandOperation>(
    authorization_checker: &dyn AuthorizationChecker,
    caller: Caller,
    aggregate_id: &str,
    command: &C,
) -> Result<(), AuthorizationError> {
    authorize_command_operation(authorization_checker, caller, aggregate_id, command.operation_name()).await
}

/// [`authorize_command`] for the command whose operation name is `operation_name`.
///
/// # Errors
///
/// If the caller may not.
pub async fn authorize_command_operation(
    authorization_checker: &dyn AuthorizationChecker,
    caller: Caller,
    aggregate_id: &str,
    operation_name: &'static str,
) -> Result<(), AuthorizationError> {
    let authorization_request = AuthorizationRequest {
        caller,
        operation: AuthorizationOperation::Command {
            aggregate_id: aggregate_id.to_string(),
            resource_id: None,
            operation_name,
        },
    };

    authorization_checker.is_authorized(&authorization_request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_kernel::async_trait;
    use shared_kernel::authorization::Actor;
    use std::sync::{Arc, Mutex};

    struct TestCommand;

    impl CommandOperation for TestCommand {
        fn operation_name(&self) -> &'static str {
            "test.commands.emit"
        }
    }

    struct TestQuery;

    impl QueryOperation for TestQuery {
        const OPERATION_NAME: &'static str = "test.queries.get";
    }

    struct CapturingAuthorizationChecker {
        requests: Arc<Mutex<Vec<AuthorizationRequest>>>,
        answer: Result<(), AuthorizationError>,
    }

    #[async_trait]
    impl AuthorizationChecker for CapturingAuthorizationChecker {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            self.requests.lock().unwrap().push(request.clone());
            self.answer
        }
    }

    fn checker(
        answer: Result<(), AuthorizationError>,
    ) -> (CapturingAuthorizationChecker, Arc<Mutex<Vec<AuthorizationRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        (
            CapturingAuthorizationChecker {
                requests: Arc::clone(&requests),
                answer,
            },
            requests,
        )
    }

    #[tokio::test]
    async fn authorize_command_sends_the_aggregate_id_and_the_operation_name() {
        let (checker, requests) = checker(Ok(()));
        let actor = Actor::user("user@example.test");

        authorize_command(&checker, Caller::Actor(actor.clone()), "aggregate-id", &TestCommand)
            .await
            .unwrap();

        assert_eq!(
            requests.lock().unwrap().as_slice(),
            &[AuthorizationRequest {
                caller: Caller::Actor(actor),
                operation: AuthorizationOperation::Command {
                    aggregate_id: "aggregate-id".to_string(),
                    resource_id: None,
                    operation_name: "test.commands.emit",
                },
            }]
        );
    }

    #[tokio::test]
    async fn authorize_query_sends_the_resource_id_and_the_stable_operation_name() {
        let (checker, requests) = checker(Ok(()));
        let actor = Actor::user("user@example.test");

        authorize_query::<TestQuery>(&checker, Caller::Actor(actor.clone()), Some("resource-id"))
            .await
            .unwrap();

        assert_eq!(
            requests.lock().unwrap().as_slice(),
            &[AuthorizationRequest {
                caller: Caller::Actor(actor),
                operation: AuthorizationOperation::Query {
                    resource_id: Some("resource-id".to_string()),
                    operation_name: "test.queries.get",
                },
            }]
        );
    }

    #[tokio::test]
    async fn a_refusal_of_the_checker_is_returned() {
        let (checker, _) = checker(Err(AuthorizationError::Forbidden));

        assert!(matches!(
            authorize_command(&checker, Caller::Anonymous, "aggregate-id", &TestCommand).await,
            Err(AuthorizationError::Forbidden)
        ));
        assert!(matches!(
            authorize_query::<TestQuery>(&checker, Caller::Anonymous, None).await,
            Err(AuthorizationError::Forbidden)
        ));
    }
}
