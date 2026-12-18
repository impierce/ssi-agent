use crate::policy::verification::aggregate::VerificationPolicy;
use cqrs_es::{Aggregate, EventEnvelope, View};
use shared_kernel::authorization::QueryOperation;

/// The Default Verification Policy, as the aggregate holds it.
pub type VerificationPolicyView = VerificationPolicy;

impl View<VerificationPolicy> for VerificationPolicyView {
    fn update(&mut self, event: &EventEnvelope<VerificationPolicy>) {
        self.apply(event.payload.clone());
    }
}

impl QueryOperation for VerificationPolicyView {
    const OPERATION_NAME: &'static str = "kms.verification_policy.get";
}
