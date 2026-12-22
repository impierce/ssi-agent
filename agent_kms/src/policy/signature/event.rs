use crate::policy::schedule::SigningEntry;
use chrono::{DateTime, Utc};
use cqrs_es::DomainEvent;
use serde::{Deserialize, Serialize};
use strum::Display;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Display)]
pub enum SignaturePolicyEvent {
    DefaultSignaturePolicySeeded {
        schedule: Vec<SigningEntry>,
        seeded_at: DateTime<Utc>,
    },
    SignaturePolicyCreated {
        policy_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        template_ids: Vec<String>,
        schedule: Vec<SigningEntry>,
        created_at: DateTime<Utc>,
    },
    /// The policy as it is from now on: every field, changed or not.
    SignaturePolicyUpdated {
        policy_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        template_ids: Vec<String>,
        schedule: Vec<SigningEntry>,
        modified_at: DateTime<Utc>,
    },
    SignaturePolicyDeleted {
        policy_id: String,
    },
    /// A key was replaced by another in every policy. The policies it changed are each told by a
    /// `SignaturePolicyUpdated` of the same moment.
    SigningKeyReplaced {
        key_id: String,
        replacement_key_id: String,
        /// From when the replacement signs instead.
        effective_from: DateTime<Utc>,
        replaced_at: DateTime<Utc>,
    },
}

impl DomainEvent for SignaturePolicyEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
