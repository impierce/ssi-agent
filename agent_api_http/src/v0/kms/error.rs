use crate::error::{type_url, IntoApiErrorExt};
use agent_kms::adapter::KeyRefusal;
use agent_kms::key::{
    error::KeyError,
    service::{DeleteKeyError, RecordKeyError},
};
use agent_kms::key_provider::error::KeyProviderError;
use agent_kms::policy::finding::{Finding, FindingType};
use agent_kms::policy::service::PolicyError;
use agent_kms::policy::signature::error::SignaturePolicyError;
use agent_kms::policy::verification::error::VerificationPolicyError;
use agent_kms::state::{KeyProviderAccessError, RemoveKeyProviderError};
use http_api_problem::{ApiError, ApiErrorBuilder};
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
        };

        problem(status, title, anchor, self)
    }
}

impl IntoApiErrorExt for KeyProviderAccessError {
    fn into_api_error(self) -> ApiError {
        match self {
            KeyProviderAccessError::Authorization(error) => error.into_api_error(),
            KeyProviderAccessError::Query(error) => error.into_api_error(),
            KeyProviderAccessError::NotFound(provider_type) => {
                KeyProviderError::NotFound(provider_type).into_api_error()
            }
            KeyProviderAccessError::Unsupported(_) => problem(
                StatusCode::NOT_IMPLEMENTED,
                "Key Provider Not Supported",
                "key-provider-not-supported",
                self,
            ),
        }
    }
}

impl IntoApiErrorExt for RemoveKeyProviderError {
    fn into_api_error(self) -> ApiError {
        match self {
            RemoveKeyProviderError::Authorization(error) => error.into_api_error(),
            RemoveKeyProviderError::Persistence(error) => error.into_api_error(),
            RemoveKeyProviderError::HasKeys(_) => problem(
                StatusCode::CONFLICT,
                "Key Provider Has Keys",
                "key-provider-has-keys",
                self,
            ),
            RemoveKeyProviderError::Command(error) => error.into_api_error(),
        }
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
        };

        problem(status, title, anchor, self)
    }
}

impl IntoApiErrorExt for RecordKeyError {
    fn into_api_error(self) -> ApiError {
        match self {
            RecordKeyError::Authorization(error) => error.into_api_error(),
            RecordKeyError::Access(error) => error.into_api_error(),
            RecordKeyError::Persistence(error) => error.into_api_error(),
            RecordKeyError::UnsupportedAlgorithm(_) => problem(
                StatusCode::BAD_REQUEST,
                "Unsupported Key Algorithm",
                "unsupported-key-algorithm",
                self,
            ),
            RecordKeyError::UnsupportedKey(_) => {
                problem(StatusCode::BAD_REQUEST, "Unsupported Key", "unsupported-key", self)
            }
            RecordKeyError::Refused(error) => error.into_api_error(),
            RecordKeyError::Provider(error) => error.into_api_error(),
            RecordKeyError::LabelNotFound(_) => problem(StatusCode::NOT_FOUND, "Key Not Found", "key-not-found", self),
            RecordKeyError::AlreadyRecorded(_) => problem(
                StatusCode::CONFLICT,
                "Key Already Recorded",
                "key-already-recorded",
                self,
            ),
            RecordKeyError::Record(error) => error.into_api_error(),
            // The key is left in the provider unrecorded; the message names it, so an operator can import or delete it.
            RecordKeyError::Abandoned { .. } => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(type_url("unexpected#unexpected-error"))
                .message(self.to_string())
                .source(self)
                .finish(),
        }
    }
}

impl IntoApiErrorExt for DeleteKeyError {
    fn into_api_error(self) -> ApiError {
        match self {
            DeleteKeyError::Authorization(error) => error.into_api_error(),
            DeleteKeyError::Persistence(error) => error.into_api_error(),
            DeleteKeyError::NotFound(_) => problem(StatusCode::NOT_FOUND, "Key Not Found", "key-not-found", self),
            DeleteKeyError::InUse { .. } => problem(StatusCode::CONFLICT, "Key In Use", "key-in-use", self),
            DeleteKeyError::Withdrawal { .. } => problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Key Not Withdrawn",
                "key-not-withdrawn",
                self,
            ),
            DeleteKeyError::Unsupported(provider_type) => {
                KeyProviderAccessError::Unsupported(provider_type).into_api_error()
            }
            DeleteKeyError::Provider(error) => error.into_api_error(),
            DeleteKeyError::Record(error) => error.into_api_error(),
        }
    }
}

/// The problem of a policy that isn't saved: a Policy Conflict when two Signature Policies would name the same
/// template, an invalid policy otherwise. Every reason is listed in the extension member `errors`.
fn refusal(findings: &[Finding]) -> ApiErrorBuilder {
    let conflict = findings
        .iter()
        .any(|finding| finding.kind == FindingType::PolicyConflict);
    let (status, title, anchor) = if conflict {
        (StatusCode::CONFLICT, "Policy Conflict", "policy-conflict")
    } else {
        (StatusCode::UNPROCESSABLE_ENTITY, "Invalid Policy", "invalid-policy")
    };

    ApiError::builder(status)
        .title(title)
        .type_url(type_url(&format!("kms#{anchor}")))
        .field("errors", findings)
}

/// `refusal` detailed by `error`.
fn refused<E: std::error::Error + Send + Sync + 'static>(refusal: ApiErrorBuilder, error: E) -> ApiError {
    refusal.message(error.to_string()).source(error).finish()
}

/// The problem of a key that isn't replaced in the Signature Policies. Every reason is listed in the extension
/// member `errors`.
fn replacement_refused<E: std::error::Error + Send + Sync + 'static>(findings: &[Finding], error: E) -> ApiError {
    ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
        .title("Key Not Replaced")
        .type_url(type_url("kms#key-not-replaced"))
        .field("errors", findings)
        .message(error.to_string())
        .source(error)
        .finish()
}

fn signature_policy_not_found<E: std::error::Error + Send + Sync + 'static>(error: E) -> ApiError {
    problem(
        StatusCode::NOT_FOUND,
        "Signature Policy Not Found",
        "signature-policy-not-found",
        error,
    )
}

fn default_signature_policy_not_deletable<E: std::error::Error + Send + Sync + 'static>(error: E) -> ApiError {
    problem(
        StatusCode::CONFLICT,
        "Default Signature Policy Not Deletable",
        "default-signature-policy-not-deletable",
        error,
    )
}

fn policies_not_seeded<E: std::error::Error + Send + Sync + 'static>(error: E) -> ApiError {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "Policies Not Seeded",
        "policies-not-seeded",
        error,
    )
}

impl IntoApiErrorExt for SignaturePolicyError {
    fn into_api_error(self) -> ApiError {
        match &self {
            SignaturePolicyError::NotFound(_) => signature_policy_not_found(self),
            // The ID of a new policy is random, so one that exists is not the caller's mistake.
            SignaturePolicyError::AlreadyExists(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Unexpected Error")
                .type_url(type_url("unexpected#unexpected-error"))
                .message(self.to_string())
                .source(self)
                .finish(),
            SignaturePolicyError::DefaultNotDeletable => default_signature_policy_not_deletable(self),
            SignaturePolicyError::Refused(findings) | SignaturePolicyError::DeletionRefused(findings) => {
                refused(refusal(findings), self)
            }
            SignaturePolicyError::ReplacementRefused(findings) => replacement_refused(&findings.clone(), self),
        }
    }
}

impl IntoApiErrorExt for VerificationPolicyError {
    fn into_api_error(self) -> ApiError {
        match &self {
            VerificationPolicyError::NotSeeded => policies_not_seeded(self),
            VerificationPolicyError::Refused(findings) => refused(refusal(findings), self),
        }
    }
}

impl IntoApiErrorExt for PolicyError {
    fn into_api_error(self) -> ApiError {
        match self {
            PolicyError::Authorization(error) => error.into_api_error(),
            PolicyError::Persistence(error) => error.into_api_error(),
            PolicyError::NotFound(_) => signature_policy_not_found(self),
            PolicyError::DefaultNotDeletable => default_signature_policy_not_deletable(self),
            PolicyError::KeyNotFound(_) => problem(StatusCode::NOT_FOUND, "Key Not Found", "key-not-found", self),
            PolicyError::Refused(ref findings) | PolicyError::DeletionRefused(ref findings) => {
                refused(refusal(findings), self)
            }
            PolicyError::ReplacementRefused(ref findings) => replacement_refused(&findings.clone(), self),
            PolicyError::NotSeeded => policies_not_seeded(self),
            PolicyError::SignaturePolicies(error) => error.into_api_error(),
            PolicyError::VerificationPolicy(error) => error.into_api_error(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::tests::assert_problems;
    use agent_kms::key_provider::aggregate::KeyProviderType;
    use cqrs_es::{persist::PersistenceError, AggregateError};
    use identity_kit::jose::{JwsAlgorithm, KeyType};
    use identity_kit::keys::KeyId;
    use shared_kernel::authorization::AuthorizationError;

    fn finding(kind: FindingType) -> Finding {
        Finding::new(kind, "What is wrong.")
    }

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
        ]);
    }

    #[test]
    fn key_provider_access_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                KeyProviderAccessError::NotFound(KeyProviderType::AwsKmsAmbient),
                StatusCode::NOT_FOUND,
                Some("kms#key-provider-not-found"),
            ),
            (
                KeyProviderAccessError::Unsupported(KeyProviderType::AwsKmsAmbient),
                StatusCode::NOT_IMPLEMENTED,
                Some("kms#key-provider-not-supported"),
            ),
        ]);
    }

    #[test]
    fn remove_key_provider_errors_successfully_convert_to_problem_details() {
        assert_problems([(
            RemoveKeyProviderError::HasKeys(KeyProviderType::AwsKmsAmbient),
            StatusCode::CONFLICT,
            Some("kms#key-provider-has-keys"),
        )]);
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
        ]);
    }

    #[test]
    fn record_key_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                RecordKeyError::UnsupportedAlgorithm(JwsAlgorithm::ES384),
                StatusCode::BAD_REQUEST,
                Some("kms#unsupported-key-algorithm"),
            ),
            (
                RecordKeyError::UnsupportedKey("issuer".to_string()),
                StatusCode::BAD_REQUEST,
                Some("kms#unsupported-key"),
            ),
            (
                RecordKeyError::Refused(KeyRefusal::InvalidLabel("no spaces".to_string())),
                StatusCode::BAD_REQUEST,
                Some("kms#invalid-key-label"),
            ),
            (
                RecordKeyError::Refused(KeyRefusal::AlgorithmRefused("4096 bytes at most".to_string())),
                StatusCode::BAD_REQUEST,
                Some("kms#key-algorithm-refused-by-provider"),
            ),
            (
                RecordKeyError::LabelNotFound("issuer".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                RecordKeyError::AlreadyRecorded("issuer".to_string()),
                StatusCode::CONFLICT,
                Some("kms#key-already-recorded"),
            ),
            (
                RecordKeyError::Abandoned {
                    key: KeyId::new("issuer"),
                    cause: Box::new(RecordKeyError::Provider(provider_failure())),
                    deletion: provider_failure(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
        ]);
    }

    #[test]
    fn delete_key_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                DeleteKeyError::NotFound("key-id".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#key-not-found"),
            ),
            (
                DeleteKeyError::InUse {
                    id: "key-id".to_string(),
                    reason: "the `did:web` document it is a key of is not enabled".to_string(),
                },
                StatusCode::CONFLICT,
                Some("kms#key-in-use"),
            ),
            (
                DeleteKeyError::Withdrawal {
                    id: "key-id".to_string(),
                    reason: "the document can't be stored".to_string(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("kms#key-not-withdrawn"),
            ),
            (
                DeleteKeyError::Unsupported(KeyProviderType::AwsKmsAmbient),
                StatusCode::NOT_IMPLEMENTED,
                Some("kms#key-provider-not-supported"),
            ),
        ]);
    }

    #[test]
    fn policy_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                PolicyError::Authorization(AuthorizationError::Unauthorized),
                StatusCode::UNAUTHORIZED,
                Some("authorization#unauthorized"),
            ),
            (
                PolicyError::Authorization(AuthorizationError::Forbidden),
                StatusCode::FORBIDDEN,
                Some("authorization#forbidden"),
            ),
            (
                PolicyError::Persistence(PersistenceError::OptimisticLockError),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                PolicyError::NotFound("policy-id".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#signature-policy-not-found"),
            ),
            (
                PolicyError::DefaultNotDeletable,
                StatusCode::CONFLICT,
                Some("kms#default-signature-policy-not-deletable"),
            ),
            (
                PolicyError::NotSeeded,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("kms#policies-not-seeded"),
            ),
            (
                PolicyError::Refused(vec![
                    finding(FindingType::EntryInPast),
                    finding(FindingType::PolicyConflict),
                ]),
                StatusCode::CONFLICT,
                Some("kms#policy-conflict"),
            ),
            (
                PolicyError::Refused(vec![finding(FindingType::EntryInPast)]),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("kms#invalid-policy"),
            ),
            (
                PolicyError::DeletionRefused(vec![finding(FindingType::FormatNotSignable)]),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("kms#invalid-policy"),
            ),
            (
                PolicyError::SignaturePolicies(AggregateError::AggregateConflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                PolicyError::SignaturePolicies(AggregateError::UserError(SignaturePolicyError::AlreadyExists(
                    "policy-id".to_string(),
                ))),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
            (
                PolicyError::VerificationPolicy(AggregateError::AggregateConflict),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("persistence#aggregate-conflict"),
            ),
            (
                PolicyError::VerificationPolicy(AggregateError::UserError(VerificationPolicyError::NotSeeded)),
                StatusCode::SERVICE_UNAVAILABLE,
                Some("kms#policies-not-seeded"),
            ),
        ]);
    }

    #[test]
    fn signature_policy_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                SignaturePolicyError::NotFound("policy-id".to_string()),
                StatusCode::NOT_FOUND,
                Some("kms#signature-policy-not-found"),
            ),
            (
                SignaturePolicyError::AlreadyExists("policy-id".to_string()),
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("unexpected#unexpected-error"),
            ),
            (
                SignaturePolicyError::DefaultNotDeletable,
                StatusCode::CONFLICT,
                Some("kms#default-signature-policy-not-deletable"),
            ),
            (
                SignaturePolicyError::Refused(vec![finding(FindingType::PolicyConflict)]),
                StatusCode::CONFLICT,
                Some("kms#policy-conflict"),
            ),
            (
                SignaturePolicyError::Refused(vec![finding(FindingType::NoTemplates)]),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("kms#invalid-policy"),
            ),
        ]);
    }

    #[test]
    fn verification_policy_errors_successfully_convert_to_problem_details() {
        assert_problems([
            (
                VerificationPolicyError::NotSeeded,
                StatusCode::SERVICE_UNAVAILABLE,
                Some("kms#policies-not-seeded"),
            ),
            (
                VerificationPolicyError::Refused(vec![finding(FindingType::ScheduleEmpty)]),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("kms#invalid-policy"),
            ),
        ]);
    }

    #[test]
    fn a_refusal_lists_its_findings_as_errors() {
        let conflict = finding(FindingType::PolicyConflict)
            .with_template("diploma")
            .with_policy("other-policy");
        let error = PolicyError::Refused(vec![conflict]);
        let detail = error.to_string();

        let api_error = error.into_api_error();

        assert_eq!(
            serde_json::to_value(api_error.to_http_api_problem()).unwrap(),
            serde_json::json!({
                "type": type_url("kms#policy-conflict"),
                "title": "Policy Conflict",
                "status": 409,
                "detail": detail,
                "errors": [{
                    "type": "policy-conflict",
                    "message": "What is wrong.",
                    "templateId": "diploma",
                    "policyId": "other-policy"
                }]
            })
        );
    }
}
