use crate::policy::finding::{messages, Finding};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignaturePolicyError {
    #[error("No Signature Policy `{0}` exists")]
    NotFound(String),
    #[error("A Signature Policy `{0}` already exists")]
    AlreadyExists(String),
    #[error("The Default Signature Policy can't be deleted")]
    DefaultNotDeletable,
    /// The policy isn't saved, for every reason listed.
    #[error("The Signature Policy is refused: {}", messages(.0))]
    Refused(Vec<Finding>),
    /// The key isn't replaced, for every reason listed.
    #[error("The key can't be replaced: {}", messages(.0))]
    ReplacementRefused(Vec<Finding>),
    /// The policy isn't deleted, for every reason listed.
    #[error("The Signature Policy can't be deleted: {}", messages(.0))]
    DeletionRefused(Vec<Finding>),
}

impl PartialEq for SignaturePolicyError {
    fn eq(&self, other: &Self) -> bool {
        self.to_string() == other.to_string()
    }
}
