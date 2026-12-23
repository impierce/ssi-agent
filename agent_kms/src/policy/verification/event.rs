use crate::policy::schedule::ScheduleEntry;
use chrono::{DateTime, Utc};
use cqrs_es::DomainEvent;
use serde::{Deserialize, Serialize};
use strum::Display;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Display)]
pub enum VerificationPolicyEvent {
    VerificationPolicySeeded {
        schedule: Vec<ScheduleEntry>,
        seeded_at: DateTime<Utc>,
    },
    /// The Schedule as it is from now on: every entry, changed or not.
    VerificationPolicyUpdated {
        schedule: Vec<ScheduleEntry>,
        modified_at: DateTime<Utc>,
    },
}

impl DomainEvent for VerificationPolicyEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
