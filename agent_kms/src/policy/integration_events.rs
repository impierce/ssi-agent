use crate::policy::schedule::{ScheduleEntry, SigningEntry};
use crate::policy::signature::{
    aggregate::{SignaturePolicies, DEFAULT_POLICY_ID},
    event::SignaturePolicyEvent,
};
use crate::policy::verification::{aggregate::VerificationPolicy, event::VerificationPolicyEvent};
use chrono::{DateTime, Utc};
use cqrs_es::EventEnvelope;
use serde::{Deserialize, Serialize};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::{IntegrationEvent, ProjectIntegrationEvent};

/// Public integration events emitted when Signature Policies change. A Signature Policy names the keys the
/// credentials of a set of templates are signed with, as a Schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/signature-policy")]
pub enum SignaturePolicyIntegrationEvent {
    /// Default Signature Policy created with its first Schedule entry.
    #[serde(rename = "com.impierce.unicore.signature_policy.seeded")]
    DefaultSignaturePolicySeeded {
        /// Unique identifier of the policy: `default`.
        #[integration_event(subject)]
        policy_id: String,
        /// Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its
        /// `algorithm`.
        schedule: Vec<SigningEntry>,
    },
    /// Signature Policy created.
    #[serde(rename = "com.impierce.unicore.signature_policy.created")]
    SignaturePolicyCreated {
        /// Unique identifier of the created policy.
        #[integration_event(subject)]
        policy_id: String,
        /// Name given to the policy. Absent for a policy shown with a generated name.
        name: Option<String>,
        /// Identifiers of the templates the policy names.
        template_ids: Vec<String>,
        /// Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its
        /// `algorithm`.
        schedule: Vec<SigningEntry>,
    },
    /// Signature Policy updated. Carries the policy as it is from now on.
    #[serde(rename = "com.impierce.unicore.signature_policy.updated")]
    SignaturePolicyUpdated {
        /// Unique identifier of the updated policy; `default` for the Default Signature Policy.
        #[integration_event(subject)]
        policy_id: String,
        /// Name given to the policy. Absent for a policy shown with a generated name, and for the Default.
        name: Option<String>,
        /// Identifiers of the templates the policy names. Empty for the Default.
        template_ids: Vec<String>,
        /// Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its
        /// `algorithm`.
        schedule: Vec<SigningEntry>,
    },
    /// Signature Policy deleted.
    #[serde(rename = "com.impierce.unicore.signature_policy.deleted")]
    SignaturePolicyDeleted {
        /// Unique identifier of the deleted policy.
        #[integration_event(subject)]
        policy_id: String,
    },
    /// Signing key replaced by another in every Signature Policy. Each policy this changed is told by an `updated`
    /// event.
    #[serde(rename = "com.impierce.unicore.signature_policy.key_replaced")]
    SigningKeyReplaced {
        /// Unique identifier of the replaced key, which no new Schedule entry names from now on.
        #[integration_event(subject)]
        key_id: String,
        /// Unique identifier of the key that signs instead.
        replacement_key_id: String,
        /// Moment from which the replacement signs instead (RFC 3339, UTC).
        effective_from: DateTime<Utc>,
    },
}

impl From<SignaturePolicyEvent> for SignaturePolicyIntegrationEvent {
    fn from(event: SignaturePolicyEvent) -> Self {
        match event {
            SignaturePolicyEvent::DefaultSignaturePolicySeeded { schedule, .. } => Self::DefaultSignaturePolicySeeded {
                policy_id: DEFAULT_POLICY_ID.to_string(),
                schedule,
            },
            SignaturePolicyEvent::SignaturePolicyCreated {
                policy_id,
                name,
                template_ids,
                schedule,
                ..
            } => Self::SignaturePolicyCreated {
                policy_id,
                name,
                template_ids,
                schedule,
            },
            SignaturePolicyEvent::SignaturePolicyUpdated {
                policy_id,
                name,
                template_ids,
                schedule,
                ..
            } => Self::SignaturePolicyUpdated {
                policy_id,
                name,
                template_ids,
                schedule,
            },
            SignaturePolicyEvent::SignaturePolicyDeleted { policy_id } => Self::SignaturePolicyDeleted { policy_id },
            SignaturePolicyEvent::SigningKeyReplaced {
                key_id,
                replacement_key_id,
                effective_from,
                ..
            } => Self::SigningKeyReplaced {
                key_id,
                replacement_key_id,
                effective_from,
            },
        }
    }
}

impl ProjectIntegrationEvent for SignaturePolicies {
    type IntegrationEvent = SignaturePolicyIntegrationEvent;

    fn project_integration_event(envelope: &EventEnvelope<Self>) -> Option<CloudEvent> {
        SignaturePolicyIntegrationEvent::from(envelope.payload.clone())
            .into_projected_cloud_event(envelope)
            .ok()
    }
}

/// Public integration events emitted when the Default Verification Policy changes: the Schedule of algorithms
/// accepted for the issuer's signature of a credential and the holder's signature of a presentation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/verification-policy")]
pub enum VerificationPolicyIntegrationEvent {
    /// Default Verification Policy created with its first Schedule entry.
    #[serde(rename = "com.impierce.unicore.verification_policy.seeded")]
    VerificationPolicySeeded {
        /// Unique identifier of the policy: `default`.
        #[integration_event(subject)]
        policy_id: String,
        /// Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `algorithms`.
        schedule: Vec<ScheduleEntry>,
    },
    /// Default Verification Policy updated. Carries the Schedule as it is from now on.
    #[serde(rename = "com.impierce.unicore.verification_policy.updated")]
    VerificationPolicyUpdated {
        /// Unique identifier of the policy: `default`.
        #[integration_event(subject)]
        policy_id: String,
        /// Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `algorithms`.
        schedule: Vec<ScheduleEntry>,
    },
}

impl From<VerificationPolicyEvent> for VerificationPolicyIntegrationEvent {
    fn from(event: VerificationPolicyEvent) -> Self {
        let policy_id = VerificationPolicy::ID.to_string();
        match event {
            VerificationPolicyEvent::VerificationPolicySeeded { schedule, .. } => {
                Self::VerificationPolicySeeded { policy_id, schedule }
            }
            VerificationPolicyEvent::VerificationPolicyUpdated { schedule, .. } => {
                Self::VerificationPolicyUpdated { policy_id, schedule }
            }
        }
    }
}

impl ProjectIntegrationEvent for VerificationPolicy {
    type IntegrationEvent = VerificationPolicyIntegrationEvent;

    fn project_integration_event(envelope: &EventEnvelope<Self>) -> Option<CloudEvent> {
        VerificationPolicyIntegrationEvent::from(envelope.payload.clone())
            .into_projected_cloud_event(envelope)
            .ok()
    }
}
