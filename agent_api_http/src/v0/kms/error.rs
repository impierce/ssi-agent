use crate::error::{type_url, unexpected_error, IntoApiErrorExt};
use bc_key_management::error::{KeyError, KeyProviderError};
use bc_key_management::facade::KeyManagementError;
use bc_key_management::values::KeyRefusal;
use http_api_problem::ApiError;
use hyper::StatusCode;
use identity_kit::keys::KeyStoreError;

/// A problem of type `kms#<anchor>` in `docs/problem-details/kms.md`, detailed by `error`.
pub(crate) fn problem<E: std::error::Error + Send + Sync + 'static>(
    status: StatusCode,
    title: &str,
    anchor: &str,
    error: E,
) -> ApiError {
    ApiError::builder(status)
        .title(title)
        .type_url(type_url(&format!("kms#{anchor}")))
        .message(error.to_string())
        .source(error)
        .finish()
}

impl IntoApiErrorExt for KeyProviderError {
    fn into_api_error(self) -> ApiError {
        let (status, title, anchor) = match &self {
            KeyProviderError::AlreadyAdded(_) => (
                StatusCode::CONFLICT,
                "Key Provider Already Added",
                "key-provider-already-added",
            ),
            KeyProviderError::NotFound(_) => (
                StatusCode::NOT_FOUND,
                "Key Provider Not Found",
                "key-provider-not-found",
            ),
            KeyProviderError::DevelopmentOnly(_) => (
                StatusCode::BAD_REQUEST,
                "Key Provider Not Available",
                "key-provider-development-only",
            ),
            KeyProviderError::MissingName => (
                StatusCode::BAD_REQUEST,
                "Key Provider Name Missing",
                "missing-key-provider-name",
            ),
            KeyProviderError::NameTaken(_) => (
                StatusCode::CONFLICT,
                "Key Provider Name Taken",
                "key-provider-name-taken",
            ),
            KeyProviderError::MissingSettings(_) => (
                StatusCode::BAD_REQUEST,
                "Missing Key Provider Settings",
                "missing-key-provider-settings",
            ),
            KeyProviderError::WrongSettings(_) => (
                StatusCode::BAD_REQUEST,
                "Wrong Key Provider Settings",
                "wrong-key-provider-settings",
            ),
            KeyProviderError::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Key Provider Too Large",
                "key-provider-too-large",
            ),
        };

        problem(status, title, anchor, self)
    }
}

/// What a provider answered. Its refusals of the request are client errors; anything else failed at the provider.
impl IntoApiErrorExt for KeyStoreError {
    fn into_api_error(self) -> ApiError {
        let (status, title, anchor) = match &self {
            KeyStoreError::NotFound(_) => (StatusCode::NOT_FOUND, "Key Not Found", "key-not-found"),
            KeyStoreError::AlreadyExists(_) => (StatusCode::CONFLICT, "Key Already Exists", "key-already-exists"),
            KeyStoreError::Unsupported(_)
            | KeyStoreError::UnsupportedAlgorithm(_)
            | KeyStoreError::UnsupportedKeyType(_)
            | KeyStoreError::InvalidSpec { .. } => (
                StatusCode::BAD_REQUEST,
                "Key Not Supported By Provider",
                "key-not-supported-by-provider",
            ),
            KeyStoreError::InvalidKey { .. } => (StatusCode::BAD_REQUEST, "Unsupported Key", "unsupported-key"),
            _ => (StatusCode::BAD_GATEWAY, "Key Provider Error", "key-provider-error"),
        };

        problem(status, title, anchor, self)
    }
}

impl IntoApiErrorExt for KeyRefusal {
    fn into_api_error(self) -> ApiError {
        let (title, anchor) = match &self {
            KeyRefusal::InvalidLabel(_) => ("Invalid Key Label", "invalid-key-label"),
            KeyRefusal::AlgorithmRefused(_) => {
                ("Key Algorithm Refused By Provider", "key-algorithm-refused-by-provider")
            }
        };

        problem(StatusCode::BAD_REQUEST, title, anchor, self)
    }
}

impl IntoApiErrorExt for KeyError {
    fn into_api_error(self) -> ApiError {
        let (status, title, anchor) = match &self {
            KeyError::AlreadyRecorded => (StatusCode::CONFLICT, "Key Already Recorded", "key-already-recorded"),
            KeyError::NotFound => (StatusCode::NOT_FOUND, "Key Not Found", "key-not-found"),
            KeyError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "Key Too Large", "key-too-large"),
        };

        problem(status, title, anchor, self)
    }
}

impl IntoApiErrorExt for KeyManagementError {
    fn into_api_error(self) -> ApiError {
        match self {
            KeyManagementError::Authorization(error) => error.into_api_error(),
            KeyManagementError::KeyProvider(error) => error.into_api_error(),
            KeyManagementError::Key(error) => error.into_api_error(),
            KeyManagementError::Unsupported(_) => problem(
                StatusCode::NOT_IMPLEMENTED,
                "Key Provider Not Supported",
                "key-provider-not-supported",
                self,
            ),
            KeyManagementError::HasKeys(_) => problem(
                StatusCode::CONFLICT,
                "Key Provider Has Keys",
                "key-provider-has-keys",
                self,
            ),
            KeyManagementError::UnsupportedAlgorithm(_) => problem(
                StatusCode::BAD_REQUEST,
                "Unsupported Key Algorithm",
                "unsupported-key-algorithm",
                self,
            ),
            KeyManagementError::UnsupportedKey(_) => {
                problem(StatusCode::BAD_REQUEST, "Unsupported Key", "unsupported-key", self)
            }
            KeyManagementError::Refused(error) => error.into_api_error(),
            KeyManagementError::Provider(error) => error.into_api_error(),
            KeyManagementError::LabelNotFound(_) | KeyManagementError::KeyNotFound(_) => {
                problem(StatusCode::NOT_FOUND, "Key Not Found", "key-not-found", self)
            }
            KeyManagementError::AlreadyRecorded(_) => problem(
                StatusCode::CONFLICT,
                "Key Already Recorded",
                "key-already-recorded",
                self,
            ),
            KeyManagementError::InUse { .. } => problem(StatusCode::CONFLICT, "Key In Use", "key-in-use", self),
            // What failed in the identity context is no detail of this request: it is only the source, logged.
            KeyManagementError::KeyUsage(error) => unexpected_error(Box::new(error)),
            // The key is left in the provider unrecorded; the message names it, so an operator can adopt or delete it.
            KeyManagementError::Abandoned { .. } => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(type_url("unexpected#unexpected-error"))
                .message(self.to_string())
                .source(self)
                .finish(),
            // The key is kept in the provider; the message names it, but neither failure, which the source holds.
            KeyManagementError::Unresolved { .. } => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Outcome Unknown")
                .type_url(type_url("persistence#outcome-unknown"))
                .message(self.to_string())
                .source(self)
                .finish(),
            KeyManagementError::Store(failure) => failure.into_api_error(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::assert_problems;
    use bc_key_management::usage::KeyUsageError;
    use bc_key_management::values::KeyProviderType;
    use eventsourcingdb::StoreFailure;
    use identity_kit::jose::{JwsAlgorithm, KeyType};
    use identity_kit::keys::KeyId;
    use std::error::Error as _;

    fn provider_failure() -> KeyStoreError {
        KeyStoreError::backend(std::io::Error::other("throttled"))
    }

    #[test]
    fn key_provider_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                KeyProviderError::AlreadyAdded(KeyProviderType::AwsKmsAmbient),
                StatusCode::CONFLICT,
                Some("kms#key-provider-already-added"),
            ),
            (
                KeyProviderError::NotFound(KeyProviderType::AwsKmsAmbient),
                StatusCode::NOT_FOUND,
                Some("kms#key-provider-not-found"),
            ),
            (
                KeyProviderError::DevelopmentOnly(KeyProviderType::InMemory),
                StatusCode::BAD_REQUEST,
                Some("kms#key-provider-development-only"),
            ),
            (
                KeyProviderError::MissingName,
                StatusCode::BAD_REQUEST,
                Some("kms#missing-key-provider-name"),
            ),
            (
                KeyProviderError::NameTaken("Keys".to_string()),
                StatusCode::CONFLICT,
                Some("kms#key-provider-name-taken"),
            ),
            (
                KeyProviderError::MissingSettings(KeyProviderType::StackitKms),
                StatusCode::BAD_REQUEST,
                Some("kms#missing-key-provider-settings"),
            ),
            (
                KeyProviderError::WrongSettings(KeyProviderType::AwsKmsAmbient),
                StatusCode::BAD_REQUEST,
                Some("kms#wrong-key-provider-settings"),
            ),
            (
                KeyProviderError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("kms#key-provider-too-large"),
            ),
        ]);
    }

    #[test]
    fn key_store_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                KeyStoreError::NotFound(KeyId::new("issuer")),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                KeyStoreError::AlreadyExists(KeyId::new("issuer")),
                StatusCode::CONFLICT,
                Some("kms#key-already-exists"),
            ),
            (
                KeyStoreError::Unsupported("generate"),
                StatusCode::BAD_REQUEST,
                Some("kms#key-not-supported-by-provider"),
            ),
            (
                KeyStoreError::UnsupportedAlgorithm(JwsAlgorithm::ES384),
                StatusCode::BAD_REQUEST,
                Some("kms#key-not-supported-by-provider"),
            ),
            (
                KeyStoreError::UnsupportedKeyType(KeyType::Rsa2048),
                StatusCode::BAD_REQUEST,
                Some("kms#key-not-supported-by-provider"),
            ),
            (
                KeyStoreError::InvalidSpec {
                    key_type: KeyType::P256,
                    alg: JwsAlgorithm::EdDSA,
                },
                StatusCode::BAD_REQUEST,
                Some("kms#key-not-supported-by-provider"),
            ),
            (
                KeyStoreError::invalid_key(KeyId::new("rsa"), "an RSA key"),
                StatusCode::BAD_REQUEST,
                Some("kms#unsupported-key"),
            ),
            (
                provider_failure(),
                StatusCode::BAD_GATEWAY,
                Some("kms#key-provider-error"),
            ),
        ]);
    }

    #[test]
    fn key_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                KeyError::AlreadyRecorded,
                StatusCode::CONFLICT,
                Some("kms#key-already-recorded"),
            ),
            (KeyError::NotFound, StatusCode::NOT_FOUND, Some("kms#key-not-found")),
            (
                KeyError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("kms#key-too-large"),
            ),
        ]);
    }

    /// The text of a failure of the identity context, which can name its store, is not shown to the caller.
    #[test]
    fn a_failure_of_what_uses_keys_is_answered_without_its_text() {
        let api_error =
            KeyManagementError::KeyUsage(KeyUsageError("the documents cannot be read".to_string())).into_api_error();

        assert_eq!(
            (api_error.status(), api_error.type_url()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(type_url("unexpected#unexpected-error").as_str())
            )
        );
        assert_eq!(api_error.message(), None);
        assert!(api_error.source().is_some());
    }

    #[test]
    fn key_management_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                KeyManagementError::KeyProvider(KeyProviderError::NotFound(KeyProviderType::AwsKmsAmbient)),
                StatusCode::NOT_FOUND,
                Some("kms#key-provider-not-found"),
            ),
            (
                KeyManagementError::Unsupported(KeyProviderType::AwsKmsAmbient),
                StatusCode::NOT_IMPLEMENTED,
                Some("kms#key-provider-not-supported"),
            ),
            (
                KeyManagementError::HasKeys(KeyProviderType::AwsKmsAmbient),
                StatusCode::CONFLICT,
                Some("kms#key-provider-has-keys"),
            ),
            (
                KeyManagementError::UnsupportedAlgorithm(JwsAlgorithm::ES384),
                StatusCode::BAD_REQUEST,
                Some("kms#unsupported-key-algorithm"),
            ),
            (
                KeyManagementError::UnsupportedKey("issuer".to_string()),
                StatusCode::BAD_REQUEST,
                Some("kms#unsupported-key"),
            ),
            (
                KeyManagementError::Refused(KeyRefusal::InvalidLabel("no spaces".to_string())),
                StatusCode::BAD_REQUEST,
                Some("kms#invalid-key-label"),
            ),
            (
                KeyManagementError::Refused(KeyRefusal::AlgorithmRefused("4096 bytes at most".to_string())),
                StatusCode::BAD_REQUEST,
                Some("kms#key-algorithm-refused-by-provider"),
            ),
            (
                KeyManagementError::LabelNotFound("issuer".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                KeyManagementError::KeyNotFound("key-id".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                KeyManagementError::AlreadyRecorded("issuer".to_string()),
                StatusCode::CONFLICT,
                Some("kms#key-already-recorded"),
            ),
            (
                KeyManagementError::Key(KeyError::TooLarge),
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("kms#key-too-large"),
            ),
            (
                KeyManagementError::InUse {
                    id: "key-id".to_string(),
                    user: "did:web:example.org#key".to_string(),
                },
                StatusCode::CONFLICT,
                Some("kms#key-in-use"),
            ),
            (
                KeyManagementError::Abandoned {
                    key: KeyId::new("issuer"),
                    cause: Box::new(KeyManagementError::Provider(provider_failure())),
                    deletion: provider_failure(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
            (
                KeyManagementError::Unresolved {
                    key: KeyId::new("issuer"),
                    cause: Box::new(KeyManagementError::Store(StoreFailure::OutcomeUnknown(
                        "failed".to_string(),
                    ))),
                    read: StoreFailure::OutcomeUnknown("failed".to_string()),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#outcome-unknown"),
            ),
            (
                KeyManagementError::Store(StoreFailure::Conflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                KeyManagementError::Store(StoreFailure::OutcomeUnknown("failed".to_string())),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#outcome-unknown"),
            ),
        ]);
    }
}
