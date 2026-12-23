use crate::policy::finding::{messages, Finding};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerificationPolicyError {
    /// The policy is changed before it was seeded.
    #[error("The Default Verification Policy doesn't exist yet")]
    NotSeeded,
    /// The policy isn't saved, for every reason listed.
    #[error("The Default Verification Policy is refused: {}", messages(.0))]
    Refused(Vec<Finding>),
}

impl PartialEq for VerificationPolicyError {
    fn eq(&self, other: &Self) -> bool {
        self.to_string() == other.to_string()
    }
}
