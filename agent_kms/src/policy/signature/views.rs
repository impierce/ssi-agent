use crate::policy::signature::aggregate::SignaturePolicies;
use cqrs_es::{Aggregate, EventEnvelope, View};
use shared_kernel::authorization::QueryOperation;

/// The Signature Policies of this instance, as the aggregate holds them: there is only one aggregate, so its state
/// already lists every policy.
pub type SignaturePoliciesView = SignaturePolicies;

impl View<SignaturePolicies> for SignaturePoliciesView {
    fn update(&mut self, event: &EventEnvelope<SignaturePolicies>) {
        self.apply(event.payload.clone());
    }
}

impl QueryOperation for SignaturePoliciesView {
    const OPERATION_NAME: &'static str = "kms.signature_policies.list";
}

/// Reading a single Signature Policy with its summary.
pub(crate) const GET_OPERATION: &str = "kms.signature_policies.get";
