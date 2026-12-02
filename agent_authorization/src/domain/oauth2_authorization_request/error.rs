use thiserror::Error;

#[derive(Error, Debug, strum::VariantNames)]
pub enum OAuth2AuthorizationRequestError {
    #[error("Failed to create OpenID4VP presentation request: {0}")]
    OpenID4VpCreationError(anyhow::Error),
    #[error("Failed to verify OpenID4VP presentation response: {0}")]
    OpenID4VpVerificationError(anyhow::Error),
    #[error("Consent has already been given or denied")]
    ConsentAlreadyDecided,
}
