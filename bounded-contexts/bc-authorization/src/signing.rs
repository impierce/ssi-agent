//! The signer of access tokens over the signer of the instance, with the preferred signing algorithm and DID method
//! and the public URL of the configuration, read when a token is signed.

use crate::ports::TokenSigner;
use crate::values::AccessTokenClaims;
use agent_shared::config::{config, get_preferred_did_method, get_preferred_signing_algorithm};
use async_trait::async_trait;
use oid4vc_core::{jwt, Sign};
use std::sync::Arc;

/// Signs access tokens with `signer`, as configured.
pub struct ConfiguredSigner(pub Arc<dyn Sign>);

#[async_trait]
impl TokenSigner for ConfiguredSigner {
    fn issuer(&self) -> String {
        // TODO: Could/should this be a DID?
        config().public_url.to_string()
    }

    async fn sign(&self, claims: &AccessTokenClaims) -> anyhow::Result<String> {
        let header = jsonwebtoken::Header::new(get_preferred_signing_algorithm());
        jwt::encode(
            Arc::clone(&self.0),
            header,
            claims,
            &get_preferred_did_method().to_string(),
        )
        .await
    }
}
