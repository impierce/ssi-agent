use agent_library::json_schema_validation::JsonSchemaError;
use agent_shared::config::SupportedDidMethod;
use identity_kit::jose::JwsAlgorithm;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CredentialError {
    // TODO: Remove this error when fixing: https://github.com/impierce/ssi-agent/issues/136
    #[error("Credential format not supported: `{0}`")]
    UnsupportedCredentialFormat(serde_json::Value),
    #[error("The credential data payload is invalid: {0}")]
    InvalidCredentialPayloadError(JsonSchemaError),
    #[error("The `id` value could not be parsed to a valid URI")]
    InvalidIdentifierError,
    #[error("Could not find valid data or missing data to be signed")]
    InvalidCredentialDataError,
    #[error("Invalid expiration data: The expiration date must not exceed `9999-12-31T23:59:59Z`. Please provide a valid date within the supported range.")]
    InvalidExpirationDateError,
    #[error("Unable to create the `credentialStatus`")]
    InvalidCredentialStatus,
    #[error("Failed to create the credential: {0}")]
    BuildCredentialError(String),
    #[error("Invalid issuer DID")]
    InvalidIssuerDidError,
    #[error("Failed to get a key identifier for signing the credential")]
    KeyIdError,
    #[error("The credential has no status list entry, or not the one the update names: it has not been issued yet, it was signed outside UniCore, or it was signed again meanwhile")]
    NoStatusListEntry,
    /// The key of the verification method failed to sign.
    #[error("Failed to sign the credential: {0}")]
    SigningError(String),
    /// The document of the preferred DID method has no signing key for the credential's algorithm, so nothing signs it;
    /// no other algorithm signs instead.
    #[error("The `{did_method}` document has no signing key for {algorithm}")]
    NoSigningKeyForAlgorithm {
        algorithm: JwsAlgorithm,
        did_method: SupportedDidMethod,
    },
    /// A key the Signature Policy in force names can't sign, for the given reason, so nothing signs the credential; no
    /// other key signs instead.
    #[error("{0}")]
    SigningKeyUnusable(String),
    /// The configured preferred signing algorithm, which signs credentials, is one UniCore can't sign credentials with,
    /// such as HS256: a configuration error.
    #[error("The preferred signing algorithm {0:?} can't sign credentials")]
    UnsupportedPreferredSigningAlgorithm(jsonwebtoken::Algorithm),
    /// The credential's format can't be signed with its algorithm, such as `jwt_vc_json` with ML-DSA; nothing is signed
    /// and no other algorithm signs instead.
    #[error("A `{format}` credential can't be signed with {algorithm}")]
    UnsupportedSigningAlgorithmForFormat {
        algorithm: JwsAlgorithm,
        format: &'static str,
    },
    /// The credential's format can't carry the two signatures of Dual Signing, such as `jwt_vc_json`; nothing is
    /// signed, and no single algorithm signs instead.
    #[error("A `{format}` credential can't be signed with two algorithms")]
    DualSigningUnsupportedForFormat { format: &'static str },
    /// The Signature Policies could not be read, so nothing is signed.
    #[error("The keys to sign the credential with are unknown: {0}")]
    SigningPoliciesUnavailable(String),
}
