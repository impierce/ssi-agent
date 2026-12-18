use crate::policy::schedule::ScheduleEntry;
use chrono::{DateTime, Utc};
use cqrs_es::DomainEvent;
use serde::{Deserialize, Serialize};
use strum::Display;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Display)]
pub enum SignaturePolicyEvent {
    DefaultSignaturePolicySeeded {
        schedule: Vec<ScheduleEntry>,
        seeded_at: DateTime<Utc>,
    },
    SignaturePolicyCreated {
        policy_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        template_ids: Vec<String>,
        schedule: Vec<ScheduleEntry>,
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
        schedule: Vec<ScheduleEntry>,
        modified_at: DateTime<Utc>,
    },
    SignaturePolicyDeleted {
        policy_id: String,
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
