use crate::v0::issuance::error::{IntoPublicError, PublicError};
use crate::DOCUMENTATION_URL;
use agent_shared::handlers::{CommandHandlerError, QueryHandlerError};
use cqrs_es::{persist::PersistenceError, AggregateError};
use http_api_problem::ApiError;
use hyper::StatusCode;
use shared_kernel::authorization::AuthorizationError;
use shared_kernel::event_bus::EventBusError;
use tracing::warn;

/// Wraps errors from the `cqrs_es` crate to be returned as API errors.
#[derive(Debug)]
pub enum ErrorWrapper<T: std::error::Error> {
    AggregateError(AggregateError<T>),
    CommandHandlerError(CommandHandlerError<T>),
    QueryHandlerError(QueryHandlerError),
    PersistenceError(PersistenceError),
}

// Helper function to construct type URLs for problem details.
pub fn type_url(path: &str) -> String {
    format!("{DOCUMENTATION_URL}problem-details/{path}")
}

impl<T: std::error::Error + IntoApiErrorExt> http_api_problem::IntoApiError for ErrorWrapper<T>
where
    T: Send + Sync + 'static,
{
    fn into_api_error(self) -> ApiError {
        match self {
            ErrorWrapper::AggregateError(error) => error.into_api_error(),
            ErrorWrapper::CommandHandlerError(error) => error.into_api_error(),
            ErrorWrapper::QueryHandlerError(error) => error.into_api_error(),
            ErrorWrapper::PersistenceError(error) => error.into_api_error(),
        }
    }
}

pub trait IntoApiErrorExt: std::error::Error {
    fn into_api_error(self) -> ApiError;
}

impl IntoApiErrorExt for ApiError {
    fn into_api_error(self) -> ApiError {
        self
    }
}

impl IntoApiErrorExt for AuthorizationError {
    fn into_api_error(self) -> ApiError {
        match self {
            AuthorizationError::Unauthorized => ApiError::builder(StatusCode::UNAUTHORIZED)
                .title("Unauthorized")
                .type_url(type_url("authorization#unauthorized"))
                .message("Authentication is required")
                .finish(),
            AuthorizationError::Forbidden => ApiError::builder(StatusCode::FORBIDDEN)
                .title("Forbidden")
                .type_url(type_url("authorization#forbidden"))
                .message("The request is not authorized")
                .finish(),
            AuthorizationError::Unavailable => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Authorization Unavailable")
                .type_url(type_url("authorization#authorization-unavailable"))
                .message(
                    "The state an authorization decision needs could not be read. The request stopped there; changes it made before that decision are kept.",
                )
                .finish(),
        }
    }
}

/// A create succeeded, but the new resource could not be read back for the response. Never answered as a temporary
/// failure: the resource exists, so a retry would create another one.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("resource `{resource_id}` was created, but could not be read back")]
pub struct CreatedResourceUnavailable {
    /// The new resource's ID, answered in the extension member `resourceId`.
    pub resource_id: String,
}

impl IntoApiErrorExt for CreatedResourceUnavailable {
    fn into_api_error(self) -> ApiError {
        ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .title("Created Resource Unavailable")
            .type_url(type_url("persistence#created-resource-unavailable"))
            .message("The resource was created, but could not be read back. Don't retry: a retry creates another one.")
            .field("resourceId", self.resource_id)
            .finish()
    }
}

/// The resource `resource_id` that a create just made, as `read` read it back for the response. A read that fails or
/// finds nothing is logged and fails as [`CreatedResourceUnavailable`].
pub fn created_resource<T>(
    resource_id: &str,
    read: Result<Option<T>, QueryHandlerError>,
) -> Result<T, CreatedResourceUnavailable> {
    match read {
        Ok(Some(resource)) => return Ok(resource),
        Ok(None) => warn!(resource_id, "A created resource was not found when read back"),
        Err(error) => warn!(resource_id, %error, "Could not read back a created resource"),
    }
    Err(CreatedResourceUnavailable {
        resource_id: resource_id.to_string(),
    })
}

/// A change was saved, but the changed resource could not be read back for the response. Never answered as a
/// temporary failure: the change was made, so a retry would make it again.
///
/// Its wire shape is a contract that other adapters emit too: `500`, type `persistence#changed-resource-unavailable`,
/// title `Changed Resource Unavailable` and the resource's ID in the extension member `resourceId`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("resource `{resource_id}` was changed, but could not be read back")]
pub struct ChangedResourceUnavailable {
    /// The changed resource's ID, answered in the extension member `resourceId`.
    pub resource_id: String,
}

impl IntoApiErrorExt for ChangedResourceUnavailable {
    fn into_api_error(self) -> ApiError {
        ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .title("Changed Resource Unavailable")
            .type_url(type_url("persistence#changed-resource-unavailable"))
            .message(
                "The resource was changed, but could not be read back. Don't retry: a retry makes the change again.",
            )
            .field("resourceId", self.resource_id)
            .finish()
    }
}

/// The resource `resource_id` that a change was just saved to, as `read` read it back for the response. A read that
/// fails or finds nothing (e.g. the resource was deleted right after the change) is logged and fails as
/// [`ChangedResourceUnavailable`].
pub fn changed_resource<T>(
    resource_id: &str,
    read: Result<Option<T>, QueryHandlerError>,
) -> Result<T, ChangedResourceUnavailable> {
    match read {
        Ok(Some(resource)) => return Ok(resource),
        Ok(None) => warn!(resource_id, "A changed resource was not found when read back"),
        Err(error) => warn!(resource_id, %error, "Could not read back a changed resource"),
    }
    Err(ChangedResourceUnavailable {
        resource_id: resource_id.to_string(),
    })
}

impl<T: std::error::Error + IntoPublicError> From<ErrorWrapper<T>> for PublicError {
    fn from(err: ErrorWrapper<T>) -> Self {
        match err {
            ErrorWrapper::AggregateError(error) => PublicError::from(error),
            ErrorWrapper::CommandHandlerError(error) => match error {
                CommandHandlerError::Authorization(_) => PublicError::InternalServerError,
                CommandHandlerError::Aggregate(error) => PublicError::from(error),
            },
            ErrorWrapper::QueryHandlerError(error) => match error {
                QueryHandlerError::Authorization(_) | QueryHandlerError::Persistence(_) => {
                    PublicError::InternalServerError
                }
            },
            ErrorWrapper::PersistenceError(error) => PublicError::from(error),
        }
    }
}

impl<T: std::error::Error + IntoPublicError> From<AggregateError<T>> for PublicError {
    fn from(err: AggregateError<T>) -> Self {
        match err {
            AggregateError::UserError(error) => error.into_public_error(),
            _ => PublicError::InternalServerError,
        }
    }
}

impl<T: IntoApiErrorExt> IntoApiErrorExt for AggregateError<T>
where
    T: Send + Sync + 'static,
{
    fn into_api_error(self) -> ApiError {
        match self {
            AggregateError::UserError(error) => error.into_api_error(),
            AggregateError::AggregateConflict => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
            .title("Aggregate Conflict")
            .type_url(type_url("persistence#aggregate-conflict"))
            .message("The server is currently unable to handle the request due to temporary overloading or maintenance. Please try again later.")
            .finish(),
        AggregateError::DatabaseConnectionError(error) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .title("Database Connection Error")
            .type_url(type_url("persistence#database-connection-error"))
            .source_in_a_box(error)
            .finish(),
        AggregateError::DeserializationError(error) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .title("Deserialization Error")
            .type_url(type_url("persistence#deserialization-error"))
            .message("The system failed to deserialize events from the event store due to a schema mismatch. Data migration is not supported; therefore, the only resolution is to reset the event store by wiping the existing data.")
            .source_in_a_box(error)
            .finish(),
        AggregateError::UnexpectedError(error) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
            .title("Unexpected Error")
            .type_url(type_url("unexpected#unexpected-error"))
            .source_in_a_box(error)
                .finish(),
        }
    }
}

impl<T: IntoApiErrorExt> IntoApiErrorExt for CommandHandlerError<T>
where
    T: Send + Sync + 'static,
{
    fn into_api_error(self) -> ApiError {
        match self {
            CommandHandlerError::Authorization(error) => error.into_api_error(),
            CommandHandlerError::Aggregate(error) => error.into_api_error(),
        }
    }
}

impl IntoApiErrorExt for QueryHandlerError {
    fn into_api_error(self) -> ApiError {
        match self {
            QueryHandlerError::Authorization(error) => error.into_api_error(),
            QueryHandlerError::Persistence(error) => error.into_api_error(),
        }
    }
}

impl IntoApiErrorExt for PersistenceError {
    fn into_api_error(self) -> ApiError {
        AggregateError::<ApiError>::from(self).into_api_error()
    }
}

impl From<PersistenceError> for PublicError {
    fn from(_err: PersistenceError) -> Self {
        PublicError::InternalServerError
    }
}

impl IntoApiErrorExt for EventBusError {
    fn into_api_error(self) -> ApiError {
        match self {
            EventBusError::Lagged(dropped) => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Event Bus Lagged")
                .type_url(type_url("events#event-bus-lagged"))
                .message(format!("Subscriber lagged behind by {dropped} events"))
                .finish(),
            // Driver errors carry hostnames, ports, replica-set topology and auth failure detail.
            // Log them in full; return a fixed `detail`. The problem-details shape is unchanged.
            EventBusError::Source(error) => {
                tracing::error!(error = %error, "Event source error");
                ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                    .title("Event Source Error")
                    .type_url(type_url("events#event-source-error"))
                    .message("The event source is unavailable")
                    .finish()
            }
            EventBusError::UnsupportedPosition => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Unsupported Position")
                .type_url(type_url("events#unsupported-position"))
                .message("Position-based subscription is unsupported")
                .finish(),
            EventBusError::Closed => ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Event Bus Closed")
                .type_url(type_url("events#event-bus-closed"))
                .message("Event bus stream closed")
                .finish(),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use axum::response::Response;
    use http_api_problem::IntoApiError;
    use serde_json::json;
    use std::{error::Error, fmt};

    pub async fn into_json_value(response: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Asserts the status code and problem type each error maps to, since those are what API clients act on.
    #[track_caller]
    pub fn assert_problems<E: IntoApiErrorExt>(cases: impl IntoIterator<Item = (E, StatusCode, Option<&'static str>)>) {
        for (error, status, problem_type) in cases {
            let description = error.to_string();
            let api_error = error.into_api_error();

            assert_eq!(
                (api_error.status(), api_error.type_url()),
                (status, problem_type.map(type_url).as_deref()),
                "{description}"
            );
        }
    }

    #[test]
    fn a_created_resource_that_cannot_be_read_back_is_not_a_temporary_failure() {
        assert_problems([(
            CreatedResourceUnavailable {
                resource_id: "resource-1".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("persistence#created-resource-unavailable"),
        )]);
    }

    #[test]
    fn a_created_resource_that_is_not_found_when_read_back_is_unavailable() {
        let read_back = created_resource::<()>("resource-1", Ok(None));

        assert_eq!(
            read_back,
            Err(CreatedResourceUnavailable {
                resource_id: "resource-1".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn a_changed_resource_that_cannot_be_read_back_answers_with_its_id() {
        let error = ChangedResourceUnavailable {
            resource_id: "resource-1".to_string(),
        };

        assert_eq!(
            into_json_value(error.into_api_error().into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#changed-resource-unavailable"),
                "title": "Changed Resource Unavailable",
                "status": 500,
                "detail": "The resource was changed, but could not be read back. Don't retry: a retry makes the change again.",
                "resourceId": "resource-1"
            }),
        );
    }

    #[test]
    fn a_changed_resource_that_is_not_found_when_read_back_is_unavailable() {
        let read_back = changed_resource::<()>("resource-1", Ok(None));

        assert_eq!(
            read_back,
            Err(ChangedResourceUnavailable {
                resource_id: "resource-1".to_string(),
            })
        );
    }

    #[test]
    fn wrapped_errors_successfully_convert_to_problem_details() {
        let cases: [(ErrorWrapper<ApiError>, StatusCode, &str); 4] = [
            (
                ErrorWrapper::AggregateError(AggregateError::AggregateConflict),
                StatusCode::SERVICE_UNAVAILABLE,
                "persistence#aggregate-conflict",
            ),
            (
                ErrorWrapper::QueryHandlerError(QueryHandlerError::Authorization(AuthorizationError::Unauthorized)),
                StatusCode::UNAUTHORIZED,
                "authorization#unauthorized",
            ),
            (
                ErrorWrapper::QueryHandlerError(QueryHandlerError::Persistence(PersistenceError::OptimisticLockError)),
                StatusCode::SERVICE_UNAVAILABLE,
                "persistence#aggregate-conflict",
            ),
            (
                ErrorWrapper::PersistenceError(PersistenceError::OptimisticLockError),
                StatusCode::SERVICE_UNAVAILABLE,
                "persistence#aggregate-conflict",
            ),
        ];

        for (error, status, problem_type) in cases {
            let description = format!("{error:?}");
            let api_error = IntoApiError::into_api_error(error);

            assert_eq!(api_error.status(), status, "{description}");
            assert_eq!(
                api_error.type_url(),
                Some(type_url(problem_type).as_str()),
                "{description}"
            );
        }
    }

    #[test]
    fn wrapped_errors_successfully_convert_to_public_errors() {
        for error in [
            ErrorWrapper::<TestPublicError>::AggregateError(AggregateError::AggregateConflict),
            ErrorWrapper::QueryHandlerError(QueryHandlerError::Authorization(AuthorizationError::Forbidden)),
            ErrorWrapper::QueryHandlerError(QueryHandlerError::Persistence(PersistenceError::OptimisticLockError)),
            ErrorWrapper::PersistenceError(PersistenceError::OptimisticLockError),
        ] {
            assert!(matches!(PublicError::from(error), PublicError::InternalServerError));
        }

        assert!(matches!(
            PublicError::from(ErrorWrapper::AggregateError(AggregateError::UserError(TestPublicError))),
            PublicError::NotFoundError
        ));
    }

    #[tokio::test]
    async fn persistence_errors_successfully_convert_to_problem_details() {
        assert_eq!(
            into_json_value(
                PersistenceError::OptimisticLockError
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#aggregate-conflict"),
                "title": "Aggregate Conflict",
                "status": 503,
                "detail": "The server is currently unable to handle the request due to temporary overloading or maintenance. Please try again later."
            }),
        );

        assert_eq!(
            into_json_value(
                PersistenceError::ConnectionError("A problem occurred while connecting to the database".into())
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#database-connection-error"),
                "title": "Database Connection Error",
                "status": 500,
                "detail": "A problem occurred while connecting to the database"
            }),
        );

        assert_eq!(
            into_json_value(
                PersistenceError::DeserializationError("A problem occurred while deserializing the data".into())
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#deserialization-error"),
                "title": "Deserialization Error",
                "status": 500,
                "detail": "The system failed to deserialize events from the event store due to a schema mismatch. Data migration is not supported; therefore, the only resolution is to reset the event store by wiping the existing data."
            }),
        );

        assert_eq!(
            into_json_value(
                PersistenceError::UnknownError("An unexpected error occurred".into())
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"),
                "title": "Unexpected Error",
                "status": 500,
                "detail": "An unexpected error occurred"
            }),
        );
    }

    #[tokio::test]
    async fn command_handler_errors_successfully_convert_to_problem_details() {
        assert_eq!(
            into_json_value(
                ErrorWrapper::<ApiError>::CommandHandlerError(CommandHandlerError::Authorization(
                    AuthorizationError::Forbidden
                ))
                .into_api_error()
                .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/authorization#forbidden"),
                "title": "Forbidden",
                "status": 403,
                "detail": "The request is not authorized"
            }),
        );

        assert_eq!(
            into_json_value(
                ErrorWrapper::CommandHandlerError(CommandHandlerError::Aggregate(AggregateError::UserError(
                    ApiError::builder(StatusCode::BAD_REQUEST)
                        .title("Invalid Command")
                        .type_url(type_url("test#invalid-command"))
                        .message("The command is invalid")
                        .finish(),
                )))
                .into_api_error()
                .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/test#invalid-command"),
                "title": "Invalid Command",
                "status": 400,
                "detail": "The command is invalid"
            }),
        );
    }

    #[tokio::test]
    async fn event_bus_errors_successfully_convert_to_problem_details() {
        assert_eq!(
            into_json_value(EventBusError::Lagged(5).into_api_error().into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/events#event-bus-lagged"),
                "title": "Event Bus Lagged",
                "status": 503,
                "detail": "Subscriber lagged behind by 5 events"
            }),
        );

        assert_eq!(
            into_json_value(
                EventBusError::Source("MongoDB error".into())
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/events#event-source-error"),
                "title": "Event Source Error",
                "status": 500,
                "detail": "The event source is unavailable"
            }),
        );

        assert_eq!(
            into_json_value(EventBusError::UnsupportedPosition.into_api_error().into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/events#unsupported-position"),
                "title": "Unsupported Position",
                "status": 400,
                "detail": "Position-based subscription is unsupported"
            }),
        );

        assert_eq!(
            into_json_value(EventBusError::Closed.into_api_error().into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/events#event-bus-closed"),
                "title": "Event Bus Closed",
                "status": 503,
                "detail": "Event bus stream closed"
            }),
        );
    }

    #[test]
    fn command_handler_errors_successfully_convert_to_public_errors() {
        assert!(matches!(
            PublicError::from(ErrorWrapper::<TestPublicError>::CommandHandlerError(
                CommandHandlerError::Authorization(AuthorizationError::Forbidden)
            )),
            PublicError::InternalServerError
        ));

        assert!(matches!(
            PublicError::from(ErrorWrapper::CommandHandlerError(CommandHandlerError::Aggregate(
                AggregateError::UserError(TestPublicError)
            ))),
            PublicError::NotFoundError
        ));
    }

    #[tokio::test]
    async fn an_authorization_read_failure_answers_authorization_unavailable() {
        assert_eq!(
            into_json_value(
                ErrorWrapper::<ApiError>::QueryHandlerError(QueryHandlerError::Authorization(
                    AuthorizationError::Unavailable
                ))
                .into_api_error()
                .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/authorization#authorization-unavailable"),
                "title": "Authorization Unavailable",
                "status": 503,
                "detail": "The state an authorization decision needs could not be read. The request stopped there; changes it made before that decision are kept."
            }),
        );
    }

    #[derive(Debug)]
    struct TestPublicError;

    impl fmt::Display for TestPublicError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("test public error")
        }
    }

    impl Error for TestPublicError {}

    impl IntoPublicError for TestPublicError {
        fn into_public_error(self) -> PublicError {
            PublicError::NotFoundError
        }
    }
}
