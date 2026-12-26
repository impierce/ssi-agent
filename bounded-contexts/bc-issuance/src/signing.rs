//! Signing the Status List Tokens the instance serves: the port [`StatusListSigner`] and its implementation over the
//! instance's keys, [`InstanceSigner`].

use agent_secret_manager::signer::SubjectSigner;
use agent_secret_manager::subject::Subject;
use agent_shared::config::{get_preferred_did_method, get_preferred_signing_algorithm};
use async_trait::async_trait;
use identity_kit::jose::JwsAlgorithm;
use identity_kit::status_list::StatusListToken;
use std::sync::Arc;

/// The token could not be signed.
#[derive(Debug, thiserror::Error)]
#[error("the status list token could not be signed")]
pub struct SigningFailed;

/// Signs a Status List Token as a JWT of type `statuslist+jwt`.
#[async_trait]
pub trait StatusListSigner: Send + Sync {
    /// The signed token, as a compact JWS.
    ///
    /// # Errors
    ///
    /// If it cannot be signed.
    async fn sign(&self, token: &StatusListToken) -> Result<String, SigningFailed>;
}

/// Signs with the key of the instance for the preferred DID method and signing algorithm of the configuration, read
/// when a token is signed, as the token service of `agent_issuance` signs.
pub struct InstanceSigner {
    subject: Arc<Subject>,
}

impl InstanceSigner {
    #[must_use]
    pub fn new(subject: Arc<Subject>) -> Self {
        Self { subject }
    }
}

#[async_trait]
impl StatusListSigner for InstanceSigner {
    async fn sign(&self, token: &StatusListToken) -> Result<String, SigningFailed> {
        let algorithm = JwsAlgorithm::try_from(get_preferred_signing_algorithm()).map_err(|_| SigningFailed)?;
        let signer = SubjectSigner::new(Arc::clone(&self.subject), get_preferred_did_method(), algorithm)
            .await
            .ok_or(SigningFailed)?;
        let jwt = token.sign(&signer).await.map_err(|_| SigningFailed)?;
        Ok(jwt.as_str().to_owned())
    }
}
