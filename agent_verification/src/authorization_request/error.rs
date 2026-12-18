use agent_shared::algorithm_policies::PoliciesUnavailable;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum AuthorizationRequestError {
    #[error("Failed to create Authorization Request: {0}")]
    AuthorizationRequestBuilderError(#[source] anyhow::Error),
    #[error("Missing Authorization Request error")]
    MissingAuthorizationRequest,
    #[error("Failed to sign Authorization Request: {0}")]
    AuthorizationRequestSigningError(#[source] anyhow::Error),
    #[error("Invalid SIOPv2 Authorization Response: {0}")]
    InvalidSIOPv2AuthorizationResponse(#[source] anyhow::Error),
    #[error("Invalid OID4VP Authorization Response: {0}")]
    InvalidOID4VPAuthorizationResponse(#[source] anyhow::Error),
    /// Nothing is advertised or accepted without the policies that decide about it.
    #[error(transparent)]
    PoliciesUnavailable(#[from] PoliciesUnavailable),
}
