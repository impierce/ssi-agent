//! What the context asks before it deletes a key: whether something still signs with it. The identity context
//! answers, through this port, which the composition root implements.

use async_trait::async_trait;

/// Why what uses keys could not be asked.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeyUsageError(pub String);

/// Tells the context what signs with its keys, so that a key is never deleted while something still signs with it.
#[async_trait]
pub trait KeyUsage: Send + Sync {
    /// What signs with the key the context names `id`, such as the verification method it backs, or `None` when
    /// nothing does.
    ///
    /// # Errors
    ///
    /// Only when what uses keys cannot be read.
    async fn user(&self, id: &str) -> Result<Option<String>, KeyUsageError>;
}

/// Nothing signs with any key, for the context on its own.
pub struct Unused;

#[async_trait]
impl KeyUsage for Unused {
    async fn user(&self, _id: &str) -> Result<Option<String>, KeyUsageError> {
        Ok(None)
    }
}
