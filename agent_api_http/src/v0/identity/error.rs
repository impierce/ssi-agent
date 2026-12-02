use crate::error::{type_url, unexpected_error, IntoApiErrorExt};
use bc_identity::error::{ConnectionError, DocumentError, ProfileError, ServiceError};
use bc_identity::facade::IdentityError;
use bc_identity::key_source::KeySourceError;
use http_api_problem::ApiError;
use hyper::StatusCode;

/// A problem of type `identity#<anchor>` in `docs/problem-details/identity.md`, detailed by `error`.
fn problem<E: std::error::Error + Send + Sync + 'static>(
    status: StatusCode,
    title: &str,
    anchor: &str,
    error: E,
) -> ApiError {
    ApiError::builder(status)
        .title(title)
        .type_url(type_url(&format!("identity#{anchor}")))
        .message(error.to_string())
        .source(error)
        .finish()
}

/// A problem without a documented type, detailed by `error`.
fn undocumented<E: std::error::Error + Send + Sync + 'static>(status: StatusCode, error: E) -> ApiError {
    ApiError::builder(status)
        .message(error.to_string())
        .source(error)
        .finish()
}

impl IntoApiErrorExt for ConnectionError {
    fn into_api_error(self) -> ApiError {
        use ConnectionError::*;
        match self {
            ConnectionNotFound => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Connection Not Found")
                .type_url(type_url("identity#connection-not-found"))
                .message("No connection found.".to_string())
                .finish(),
            CredentialIssuerMetadataFetchFailed(reason) => ApiError::builder(StatusCode::BAD_GATEWAY)
                .title("Credential Issuer Metadata Fetch Failed")
                .type_url(type_url("identity#credential-issuer-metadata-fetch-failed"))
                .message(format!("Failed to fetch credential issuer metadata: {reason}"))
                .finish(),
            MissingDomain(connection_id) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Missing Domain")
                .type_url(type_url("identity#missing-domain"))
                .message(format!("Connection with id '{connection_id}' is missing a domain"))
                .finish(),
            AlreadyExists => problem(
                StatusCode::CONFLICT,
                "Connection Already Exists",
                "connection-already-exists",
                self,
            ),
            PendingChangesWithoutDids => problem(
                StatusCode::CONFLICT,
                "Pending Changes Without DIDs",
                "pending-changes-without-dids",
                self,
            ),
            TooLarge => problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Connection Too Large",
                "connection-too-large",
                self,
            ),
        }
    }
}

impl IntoApiErrorExt for DocumentError {
    fn into_api_error(self) -> ApiError {
        use DocumentError::*;

        match self {
            OpaqueOriginError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Opaque Origin Not Supported")
                .type_url(type_url("identity#opaque-origin"))
                .message(self.to_string())
                .finish(),
            HostError => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Host Must Be A Domain Name")
                .type_url(type_url("identity#invalid-host"))
                .message(self.to_string())
                .finish(),
            InvalidOriginError(_) => ApiError::builder(StatusCode::BAD_REQUEST)
                .title("Invalid Domain Or Origin")
                .type_url(type_url("identity#invalid-origin"))
                .message(self.to_string())
                .finish(),
            DidWebOnlyError => undocumented(StatusCode::CONFLICT, self),
            NoKeyAlgorithmError(_) => undocumented(StatusCode::BAD_REQUEST, self),
            UnknownVerificationMethodError(_) => undocumented(StatusCode::NOT_FOUND, self),
            NotAnAddedKeyError(_) => problem(StatusCode::CONFLICT, "Not An Added Key", "not-an-added-key", self),
            SelectedSigningKeyError(_) => problem(
                StatusCode::CONFLICT,
                "Selected Signing Key",
                "selected-signing-key",
                self,
            ),
            AlreadyCreated => problem(
                StatusCode::CONFLICT,
                "Document Already Created",
                "document-already-created",
                self,
            ),
            TooLarge => problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Document Too Large",
                "document-too-large",
                self,
            ),
            // TODO: Implement appropriate Problem Details responses
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoApiErrorExt for ProfileError {
    fn into_api_error(self) -> ApiError {
        use ProfileError::*;

        match self {
            ConfigurationConflict => ApiError::builder(StatusCode::CONFLICT)
                .title("Resource Provisioned by Configuration")
                .type_url(type_url("conflict#resource-provisioned-by-configuration"))
                .message("This resource was provisioned and cannot be modified during runtime")
                .finish(),
            AlreadyCreated => problem(
                StatusCode::CONFLICT,
                "Profile Already Created",
                "profile-already-created",
                self,
            ),
            NotFound => problem(StatusCode::NOT_FOUND, "Profile Not Found", "profile-not-found", self),
            TooLarge => problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Profile Too Large",
                "profile-too-large",
                self,
            ),
        }
    }
}

impl IntoApiErrorExt for ServiceError {
    fn into_api_error(self) -> ApiError {
        if let ServiceError::SigningError(_) = self {
            return problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "Signing Key Failed",
                "signing-key-failed",
                self,
            );
        }
        let (status, title, kind) = match &self {
            ServiceError::AlreadyExists => (StatusCode::CONFLICT, "Service already exists", "service-already-exists"),
            ServiceError::NotFound => (StatusCode::NOT_FOUND, "Service not found", "service-not-found"),
            ServiceError::EmptyLinkedDidsError => {
                (StatusCode::BAD_REQUEST, "No eligible signing DID", "no-linked-dids")
            }
            ServiceError::EmptyOriginsError => (StatusCode::BAD_REQUEST, "No Origins Given", "no-origins"),
            ServiceError::EmptyPresentationIds => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "No Presentation IDs Given",
                "empty-presentation-ids",
            ),
            ServiceError::PresentationNotFound(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Presentation Not Found",
                "presentation-not-found",
            ),
            ServiceError::PresentationInvalid(_, _) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Presentation Invalid",
                "presentation-invalid",
            ),
            ServiceError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "Service Too Large", "service-too-large"),
            ServiceError::DocumentTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Document Too Large",
                "document-too-large",
            ),
            // TODO: Implement appropriate Problem Details responses
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Service operation failed",
                "service-operation-failed",
            ),
        };
        ApiError::builder(status)
            .title(title)
            .type_url(type_url(&format!("identity#{kind}")))
            .message(self.to_string())
            .finish()
    }
}

/// The keys `add-key-to-document` adds are keys of the Key Management System, so a missing one is its `key-not-found`.
impl IntoApiErrorExt for KeySourceError {
    fn into_api_error(self) -> ApiError {
        match self {
            KeySourceError::NotFound(_) => {
                crate::v0::kms::error::problem(StatusCode::NOT_FOUND, "Key Not Found", "key-not-found", self)
            }
            KeySourceError::Unusable { .. } => {
                problem(StatusCode::NOT_IMPLEMENTED, "Key Unusable", "key-unusable", self)
            }
            KeySourceError::Unavailable { .. } => {
                problem(StatusCode::BAD_GATEWAY, "Key Unavailable", "key-unavailable", self)
            }
        }
    }
}

impl IntoApiErrorExt for IdentityError {
    fn into_api_error(self) -> ApiError {
        match self {
            IdentityError::Authorization(error) => error.into_api_error(),
            IdentityError::Profile(error) => error.into_api_error(),
            IdentityError::Connection(error) => error.into_api_error(),
            IdentityError::Document(error) => error.into_api_error(),
            IdentityError::Service(error) => error.into_api_error(),
            IdentityError::Key(error) => error.into_api_error(),
            IdentityError::NoDidWebDocument | IdentityError::KeyNotAvailable { .. } => {
                undocumented(StatusCode::CONFLICT, self)
            }
            IdentityError::UnknownDid(_) => undocumented(StatusCode::NOT_FOUND, self),
            // What failed in the holder context or at start is no detail of this request: it is only the source,
            // logged.
            IdentityError::Holder(_) | IdentityError::Start(_) => unexpected_error(Box::new(self)),
            IdentityError::Store(failure) => failure.into_api_error(),
        }
    }
}

/// The answer to a change of the services whose event was written, but whose documents could not be brought in line
/// with it: `500`, saying that the change was carried out. The next change of the services or the hourly maintenance
/// tries again.
pub(crate) fn documents_not_synchronized(error: IdentityError) -> ApiError {
    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
        .title("Documents Not Synchronized")
        .type_url(type_url("identity#documents-not-synchronized"))
        .message(
            "The change was carried out, but the DID documents could not be brought in line with it. They are \
             brought in line by the next change of the services or the hourly maintenance.",
        )
        .source(error)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::assert_problems;
    use eventsourcingdb::StoreFailure;
    use shared_kernel::authorization::AuthorizationError;

    #[test]
    fn connection_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                ConnectionError::ConnectionNotFound,
                StatusCode::NOT_FOUND,
                Some("identity#connection-not-found"),
            ),
            (
                ConnectionError::CredentialIssuerMetadataFetchFailed("https://example.com".to_string()),
                StatusCode::BAD_GATEWAY,
                Some("identity#credential-issuer-metadata-fetch-failed"),
            ),
            (
                ConnectionError::MissingDomain("connection-1".to_string()),
                StatusCode::BAD_REQUEST,
                Some("identity#missing-domain"),
            ),
            (
                ConnectionError::AlreadyExists,
                StatusCode::CONFLICT,
                Some("identity#connection-already-exists"),
            ),
            (
                ConnectionError::PendingChangesWithoutDids,
                StatusCode::CONFLICT,
                Some("identity#pending-changes-without-dids"),
            ),
            (
                ConnectionError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#connection-too-large"),
            ),
        ]);
    }

    #[test]
    fn document_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                DocumentError::OpaqueOriginError,
                StatusCode::BAD_REQUEST,
                Some("identity#opaque-origin"),
            ),
            (
                DocumentError::HostError,
                StatusCode::BAD_REQUEST,
                Some("identity#invalid-host"),
            ),
            (
                DocumentError::InvalidOriginError("origin".to_string()),
                StatusCode::BAD_REQUEST,
                Some("identity#invalid-origin"),
            ),
            (
                DocumentError::MissingDocumentError,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
            ),
            (DocumentError::DidWebOnlyError, StatusCode::CONFLICT, None),
            (
                DocumentError::NoKeyAlgorithmError(method().to_string()),
                StatusCode::BAD_REQUEST,
                None,
            ),
            (
                DocumentError::UnknownVerificationMethodError(method().to_string()),
                StatusCode::NOT_FOUND,
                None,
            ),
            (
                DocumentError::NotAnAddedKeyError(method().to_string()),
                StatusCode::CONFLICT,
                Some("identity#not-an-added-key"),
            ),
            (
                DocumentError::SelectedSigningKeyError(method().to_string()),
                StatusCode::CONFLICT,
                Some("identity#selected-signing-key"),
            ),
            (
                DocumentError::AlreadyCreated,
                StatusCode::CONFLICT,
                Some("identity#document-already-created"),
            ),
            (
                DocumentError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#document-too-large"),
            ),
        ]);
    }

    fn method() -> identity_kit::did::DidUrl {
        "did:web:example.org#key".parse().unwrap()
    }

    #[test]
    fn key_source_errors_successfully_convert_to_problem_details() {
        let reason = || "connection refused".to_string();
        assert_problems([
            (
                KeySourceError::NotFound("key-id".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                KeySourceError::Unusable {
                    id: "key-id".to_string(),
                    reason: reason(),
                },
                StatusCode::NOT_IMPLEMENTED,
                Some("identity#key-unusable"),
            ),
            (
                KeySourceError::Unavailable {
                    id: "key-id".to_string(),
                    reason: reason(),
                },
                StatusCode::BAD_GATEWAY,
                Some("identity#key-unavailable"),
            ),
        ]);
    }

    #[test]
    fn a_key_that_cannot_be_had_is_detailed_by_its_id_and_reason() {
        let error = KeySourceError::Unavailable {
            id: "key-id".to_string(),
            reason: "connection refused".to_string(),
        };

        let api_error = error.into_api_error();

        assert_eq!(
            api_error.message(),
            Some("The key `key-id` is not available now: connection refused")
        );
    }

    #[test]
    fn profile_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                ProfileError::ConfigurationConflict,
                StatusCode::CONFLICT,
                Some("conflict#resource-provisioned-by-configuration"),
            ),
            (
                ProfileError::AlreadyCreated,
                StatusCode::CONFLICT,
                Some("identity#profile-already-created"),
            ),
            (
                ProfileError::NotFound,
                StatusCode::NOT_FOUND,
                Some("identity#profile-not-found"),
            ),
            (
                ProfileError::TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#profile-too-large"),
            ),
        ]);
    }

    #[test]
    fn every_service_error_maps_to_a_problem_type() {
        use ServiceError::*;

        let error = || "error".to_string();
        assert_problems([
            (
                AlreadyExists,
                StatusCode::CONFLICT,
                Some("identity#service-already-exists"),
            ),
            (NotFound, StatusCode::NOT_FOUND, Some("identity#service-not-found")),
            (
                EmptyLinkedDidsError,
                StatusCode::BAD_REQUEST,
                Some("identity#no-linked-dids"),
            ),
            (EmptyOriginsError, StatusCode::BAD_REQUEST, Some("identity#no-origins")),
            (
                EmptyPresentationIds,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("identity#empty-presentation-ids"),
            ),
            (
                PresentationNotFound(error()),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("identity#presentation-not-found"),
            ),
            (
                PresentationInvalid(error(), error()),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("identity#presentation-invalid"),
            ),
            (
                SigningError(error()),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("identity#signing-key-failed"),
            ),
            (
                TooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#service-too-large"),
            ),
            (
                DocumentTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#document-too-large"),
            ),
        ]);

        assert_problems(
            [
                MissingVerificationMethodFragment(error()),
                MissingVerificationMethodAlgorithm(error()),
                UnsupportedVerificationMethodAlgorithm(error()),
                InvalidUrlError(error()),
                InvalidDidError(error()),
                DomainLinkageCredentialBuilderError(error()),
                SerializationError(error()),
                InvalidTimestampError,
                InvalidServiceEndpointError(error()),
                ProduceDocumentError(error()),
                ServiceBuilderError(error()),
            ]
            .map(|error| {
                (
                    error,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Some("identity#service-operation-failed"),
                )
            }),
        );
    }

    /// The errors of the use cases: those of the deciders as above, the questions to the checker as authorization
    /// answers them, the failures of EventSourcingDB as the other contexts on it answer them, and what failed outside
    /// the request without its text.
    #[test]
    fn identity_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                IdentityError::Authorization(AuthorizationError::Forbidden),
                StatusCode::FORBIDDEN,
                Some("authorization#forbidden"),
            ),
            (
                IdentityError::Service(ServiceError::NotFound),
                StatusCode::NOT_FOUND,
                Some("identity#service-not-found"),
            ),
            (
                IdentityError::Profile(ProfileError::TooLarge),
                StatusCode::PAYLOAD_TOO_LARGE,
                Some("identity#profile-too-large"),
            ),
            (IdentityError::NoDidWebDocument, StatusCode::CONFLICT, None),
            (
                IdentityError::KeyNotAvailable {
                    method: method().to_string(),
                    reason: "its provider no longer holds it".to_string(),
                },
                StatusCode::CONFLICT,
                None,
            ),
            (
                IdentityError::UnknownDid("did:web:example.org".to_string()),
                StatusCode::NOT_FOUND,
                None,
            ),
            (
                IdentityError::Key(KeySourceError::NotFound("key-id".to_string())),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                IdentityError::Holder("the holder is unavailable".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
            (
                IdentityError::Store(StoreFailure::Conflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                IdentityError::Store(StoreFailure::OutcomeUnknown("failed".to_string())),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("persistence#outcome-unknown"),
            ),
        ]);
    }

    /// A failure of the holder is no detail of the request: the answer does not carry its text.
    #[test]
    fn a_failure_of_the_holder_is_answered_without_its_text() {
        let api_error = IdentityError::Holder("connection refused".to_string()).into_api_error();

        assert!(!api_error.message().unwrap_or_default().contains("connection refused"));
    }

    #[test]
    fn a_change_whose_documents_were_not_synchronized_says_it_was_carried_out() {
        let api_error = documents_not_synchronized(IdentityError::Store(StoreFailure::Conflict));

        assert_eq!(api_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(api_error.message().unwrap().starts_with("The change was carried out"));
        assert_problems([(
            api_error,
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("identity#documents-not-synchronized"),
        )]);
    }
}
