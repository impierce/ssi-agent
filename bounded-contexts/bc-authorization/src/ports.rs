//! What the authorization context asks of other contexts and of the signer, each behind a port it owns. The
//! composition root implements them: the presentation service over the verification context
//! (`verification-authorization`), the offers over the issuance context, the signer over the secret manager
//! ([`crate::signing::ConfiguredSigner`]).

use crate::values::AccessTokenClaims;
use async_trait::async_trait;

/// Why the presentation service did not create an `OpenID4VP` request.
#[derive(Debug, thiserror::Error)]
pub enum PresentationRequestError {
    /// The request would be too large to be kept.
    #[error("the OpenID4VP request is too large to be kept")]
    TooLarge,
    /// Writing the request conflicted with another write; trying again may pass.
    #[error("the OpenID4VP request conflicted with another write")]
    Conflict,
    #[error(transparent)]
    Other(anyhow::Error),
}

/// Creates the `OpenID4VP` request of an interactive authorization request and verifies the wallet's response.
#[async_trait]
pub trait OpenId4VpPresentationService: Send + Sync {
    /// Creates an `OpenID4VP` request under `state`, a new ID of one interactive authorization request.
    async fn create_openid4vp_presentation_request(
        &self,
        state: String,
    ) -> Result<serde_json::Value, PresentationRequestError>;

    /// Verifies the wallet's response to the `OpenID4VP` request its `state` names.
    async fn verify_openid4vp_response(&self, openid4vp_response: serde_json::Value) -> anyhow::Result<()>;
}

/// The offer of a pre-authorized code, as the token endpoint needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreAuthorizedOffer {
    /// The ID of the offer, which becomes the issuer state of the token.
    pub offer_id: String,
    /// The transaction code the offer requires, if any.
    pub tx_code: Option<String>,
}

/// The record the issuance context keeps of a public offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicOffer {
    pub active: bool,
    pub deleted: bool,
}

/// What the token endpoint reads of the offers of the issuance context.
#[async_trait]
pub trait Offers: Send + Sync {
    /// The offer whose pre-authorized code is `pre_authorized_code`, if any.
    async fn by_pre_authorized_code(&self, pre_authorized_code: &str) -> anyhow::Result<Option<PreAuthorizedOffer>>;

    /// The record of the public offer `offer_id`, also of one that was deleted; `None` for an offer that is no public
    /// offer.
    async fn public_offer(&self, offer_id: &str) -> anyhow::Result<Option<PublicOffer>>;
}

/// Signs the access tokens the token endpoint issues.
#[async_trait]
pub trait TokenSigner: Send + Sync {
    /// The issuer and audience of the tokens: the public URL of the instance.
    fn issuer(&self) -> String;

    /// The signed JWT of `claims`.
    async fn sign(&self, claims: &AccessTokenClaims) -> anyhow::Result<String>;
}
