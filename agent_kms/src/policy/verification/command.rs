use crate::policy::schedule::ScheduleEntryDraft;
use chrono::{DateTime, Utc};
use shared_kernel::authorization::CommandOperation;

#[derive(Debug)]
pub enum VerificationPolicyCommand {
    /// Creates the Default Verification Policy with its first entry, unless it exists.
    SeedPolicy { now: DateTime<Utc> },
    UpdatePolicy {
        /// The entries from now on; those of the past are kept as they are.
        schedule: Vec<ScheduleEntryDraft>,
        /// The moment of saving: where entries "from now" start, and what tells past entries from future ones.
        now: DateTime<Utc>,
    },
}

impl CommandOperation for VerificationPolicyCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::SeedPolicy { .. } => "kms.verification_policy.seed",
            Self::UpdatePolicy { .. } => "kms.verification_policy.update",
        }
    }
}
