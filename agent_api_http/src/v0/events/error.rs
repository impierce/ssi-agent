use crate::error::{type_url, IntoApiErrorExt};
use bc_event_publishing::{
    domain::event_publisher::error::{CreateEventPublisherError, EventPublisherError, UpdateEventPublisherError},
    facade::EventPublishingError,
};
use http_api_problem::ApiError;
use hyper::StatusCode;

impl IntoApiErrorExt for EventPublisherError {
    fn into_api_error(self) -> ApiError {
        let message = self.message_with_detail();
        match self {
            EventPublisherError::TooLarge => ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
                .title("Event Publisher Too Large")
                .type_url(type_url("events#event-publisher-too-large"))
                .message(message)
                .finish(),
            EventPublisherError::EventPublisherNotFound => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Event Publisher Not Found")
                .type_url(type_url("events#event-publisher-not-found"))
                .message(message)
                .finish(),
            EventPublisherError::CreateEventPublisherError(CreateEventPublisherError::AlreadyExists(_)) => {
                ApiError::builder(StatusCode::CONFLICT)
                    .title("Event Publisher Already Exists")
                    .type_url(type_url("events#event-publisher-already-exists"))
                    .message(message)
                    .finish()
            }
            EventPublisherError::CreateEventPublisherError(CreateEventPublisherError::EmptyName)
            | EventPublisherError::UpdateEventPublisherError(UpdateEventPublisherError::EmptyName) => {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Invalid Event Publisher Name")
                    .type_url(type_url("events#invalid-event-publisher-name"))
                    .message(message)
                    .finish()
            }
            EventPublisherError::CreateEventPublisherError(CreateEventPublisherError::InvalidEvents(_))
            | EventPublisherError::UpdateEventPublisherError(UpdateEventPublisherError::InvalidEvents(_)) => {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Invalid Event Types")
                    .type_url(type_url("events#invalid-event-types"))
                    .message(message)
                    .finish()
            }
            EventPublisherError::CreateEventPublisherError(CreateEventPublisherError::InvalidConfiguration(_))
            | EventPublisherError::UpdateEventPublisherError(UpdateEventPublisherError::InvalidConfiguration(_)) => {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Invalid Event Publisher Configuration")
                    .type_url(type_url("events#invalid-event-publisher-configuration"))
                    .message(message)
                    .finish()
            }
        }
    }
}

impl IntoApiErrorExt for EventPublishingError {
    fn into_api_error(self) -> ApiError {
        match self {
            EventPublishingError::Authorization(error) => error.into_api_error(),
            EventPublishingError::Refused(refusal) => refusal.into_api_error(),
            EventPublishingError::Store(failure) => failure.into_api_error(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::assert_problems;
    use bc_event_publishing::domain::event_publisher::{config::InvalidPublisherConfig, services::InvalidEventTypes};

    #[test]
    fn event_publisher_errors_map_to_expected_problem_details() {
        assert_problems([
            (
                EventPublisherError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("events#event-publisher-too-large"),
            ),
            (
                EventPublisherError::EventPublisherNotFound,
                StatusCode::NOT_FOUND,
                Some("events#event-publisher-not-found"),
            ),
            (
                CreateEventPublisherError::AlreadyExists("pub-1".to_string()).into(),
                StatusCode::CONFLICT,
                Some("events#event-publisher-already-exists"),
            ),
            (
                CreateEventPublisherError::EmptyName.into(),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("events#invalid-event-publisher-name"),
            ),
            (
                CreateEventPublisherError::InvalidEvents(InvalidEventTypes::EmptyEvents).into(),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("events#invalid-event-types"),
            ),
            (
                UpdateEventPublisherError::InvalidConfiguration(InvalidPublisherConfig::InvalidTargetUrl {
                    url: "bad".to_string(),
                    reason: "invalid".to_string(),
                })
                .into(),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("events#invalid-event-publisher-configuration"),
            ),
            (
                CreateEventPublisherError::InvalidConfiguration(InvalidPublisherConfig::TooManyHeaders {
                    count: 65,
                    max: 64,
                })
                .into(),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("events#invalid-event-publisher-configuration"),
            ),
        ]);
    }

    /// A refused configuration answers the URL or subject it names, as before; only the log leaves it out.
    #[test]
    fn a_refused_configuration_answers_its_url_or_subject() {
        let reason = || "scheme must be `http` or `https`".to_string();
        for (invalid, message) in [
            (
                InvalidPublisherConfig::InvalidTargetUrl {
                    url: "ftp://hooks.example.org/<redacted>".to_string(),
                    reason: reason(),
                },
                "Invalid HTTP target URL `ftp://hooks.example.org/<redacted>`: scheme must be `http` or `https`",
            ),
            (
                InvalidPublisherConfig::InvalidNatsUrl {
                    url: "<redacted>".to_string(),
                    reason: reason(),
                },
                "Invalid NATS URL `<redacted>`: scheme must be `http` or `https`",
            ),
            (
                InvalidPublisherConfig::InvalidNatsSubject {
                    subject: "unicore.events.*".to_string(),
                    reason: reason(),
                },
                "Invalid NATS subject `unicore.events.*`: scheme must be `http` or `https`",
            ),
        ] {
            let refusal = EventPublisherError::from(CreateEventPublisherError::InvalidConfiguration(invalid));
            let detail = refusal.detail().unwrap().to_string();
            assert!(!refusal.to_string().contains(&detail), "{refusal}");
            assert_eq!(refusal.into_api_error().message(), Some(message));
        }
    }
}
