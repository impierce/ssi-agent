use crate::DOCUMENTATION_URL;
use agent_shared::handlers::QueryHandlerError;
use eventsourcingdb::WriteRefusal;
use http_api_problem::ApiError;
use hyper::StatusCode;
use shared_kernel::authorization::AuthorizationError;

// Helper function to construct type URLs for problem details.
pub fn type_url(path: &str) -> String {
    format!("{DOCUMENTATION_URL}problem-details/{path}")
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
        }
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// How the OpenAPI documents describe [`aggregate_conflict`] on an operation that has no description of its own for
/// it.
pub(crate) const AGGREGATE_CONFLICT_RESPONSE: &str =
    "A write of the request conflicted with another write recorded at the same time (`persistence#aggregate-conflict`)";

/// A command lost a race with another write to its aggregate.
pub(crate) fn aggregate_conflict() -> ApiError {
    ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
        .title("Aggregate Conflict")
        .type_url(type_url("persistence#aggregate-conflict"))
        .message("The server is currently unable to handle the request due to temporary overloading or maintenance. Please try again later.")
        .finish()
}

/// The event store could not be reached.
pub(crate) fn database_connection_error(error: BoxError) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Database Connection Error")
        .type_url(type_url("persistence#database-connection-error"))
        .source_in_a_box(error)
        .finish()
}

/// The database refused a write because it accepts no further events: `500`, with a problem type, a title and a detail
/// that name the cause. The detail is a fixed text.
pub(crate) fn writes_refused(cause: WriteRefusal) -> ApiError {
    let (title, detail) = match cause {
        WriteRefusal::CapacityExceeded => (
            "Capacity Exceeded",
            "The event capacity of the database is reached. The database accepts no further events.",
        ),
        WriteRefusal::LicenseInvalid => (
            "License Invalid",
            "The licence of the database is not valid. The database accepts no further events.",
        ),
    };
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title(title)
        .type_url(type_url(&format!("persistence#{}", cause.as_str())))
        .message(detail)
        .finish()
}

/// Any other failure the caller cannot act on: of the event store, other than a conflict or a lost connection, or of
/// a service a request depends on.
pub(crate) fn unexpected_error(error: BoxError) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Unexpected Error")
        .type_url(type_url("unexpected#unexpected-error"))
        .source_in_a_box(error)
        .finish()
}

impl IntoApiErrorExt for QueryHandlerError {
    fn into_api_error(self) -> ApiError {
        match self {
            QueryHandlerError::Authorization(error) => error.into_api_error(),
            QueryHandlerError::Unexpected(error) => unexpected_error(error),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use axum::response::Response;
    use serde_json::json;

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

    #[tokio::test]
    async fn query_handler_errors_convert_to_problem_details() {
        assert_eq!(
            into_json_value(
                QueryHandlerError::Authorization(AuthorizationError::Unauthorized)
                    .into_api_error()
                    .into_axum_response()
            )
            .await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/authorization#unauthorized"),
                "title": "Unauthorized",
                "status": 401,
                "detail": "Authentication is required"
            }),
        );

        assert_eq!(
            into_json_value(
                QueryHandlerError::Unexpected("An unexpected error occurred".into())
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
    async fn failures_of_the_event_store_convert_to_problem_details() {
        assert_eq!(
            into_json_value(aggregate_conflict().into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#aggregate-conflict"),
                "title": "Aggregate Conflict",
                "status": 503,
                "detail": "The server is currently unable to handle the request due to temporary overloading or maintenance. Please try again later."
            }),
        );

        assert_eq!(
            into_json_value(
                database_connection_error("A problem occurred while connecting to the database".into())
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
            into_json_value(writes_refused(WriteRefusal::CapacityExceeded).into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#capacity-exceeded"),
                "title": "Capacity Exceeded",
                "status": 500,
                "detail": "The event capacity of the database is reached. The database accepts no further events."
            }),
        );

        assert_eq!(
            into_json_value(writes_refused(WriteRefusal::LicenseInvalid).into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/persistence#license-invalid"),
                "title": "License Invalid",
                "status": 500,
                "detail": "The licence of the database is not valid. The database accepts no further events."
            }),
        );

        assert_eq!(
            into_json_value(unexpected_error("An unexpected error occurred".into()).into_axum_response()).await,
            json!({
                "type": format!("{DOCUMENTATION_URL}problem-details/unexpected#unexpected-error"),
                "title": "Unexpected Error",
                "status": 500,
                "detail": "An unexpected error occurred"
            }),
        );
    }
}
