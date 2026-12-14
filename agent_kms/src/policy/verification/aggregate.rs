use crate::policy::schedule::{self, ScheduleEntry, ScheduleEntryDraft};
use crate::policy::verification::{
    command::VerificationPolicyCommand, error::VerificationPolicyError, event::VerificationPolicyEvent,
};
use agent_shared::algorithm_policies::DEFAULT_VERIFICATION_POLICY_SEED;
use chrono::{DateTime, Utc};
use cqrs_es::{event_sink::EventSink, Aggregate};
use serde::{Deserialize, Serialize};

/// The Default Verification Policy: the Schedule of algorithms accepted for the issuer's signature of a credential
/// and the holder's signature of a presentation, in every verification flow. It is the only Verification Policy.
///
/// Not to be confused with the `Policies` of a verification flow, which are unrelated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationPolicy {
    /// Every entry, those of the past included, by `effective_from`. Empty before the policy is seeded.
    pub schedule: Vec<ScheduleEntry>,
    /// `None` before the policy is seeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
}

impl VerificationPolicy {
    /// The ID of the single Verification Policy aggregate, and of the policy.
    pub const ID: &'static str = "default";

    /// The entry in force at `at`. `None` before the policy is seeded.
    #[must_use]
    pub fn resolve(&self, at: DateTime<Utc>) -> Option<&ScheduleEntry> {
        schedule::entry_at(&self.schedule, at)
    }

    /// The Schedule that saving `draft` at `now` stores. An entry accepts any number of algorithms.
    ///
    /// # Errors
    ///
    /// Fails before the policy is seeded, and with every finding that refuses the draft.
    pub fn plan(
        &self,
        draft: &[ScheduleEntryDraft],
        now: DateTime<Utc>,
    ) -> Result<Vec<ScheduleEntry>, VerificationPolicyError> {
        if self.schedule.is_empty() {
            return Err(VerificationPolicyError::NotSeeded);
        }
        schedule::merge(&self.schedule, draft, now, None).map_err(VerificationPolicyError::Refused)
    }
}

impl Aggregate for VerificationPolicy {
    type Command = VerificationPolicyCommand;
    type Event = VerificationPolicyEvent;
    type Error = VerificationPolicyError;
    type Services = ();

    const TYPE: &'static str = "verification_policy";

    async fn handle(
        &mut self,
        command: Self::Command,
        _services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        let events = match command {
            VerificationPolicyCommand::SeedPolicy { now } => {
                if !self.schedule.is_empty() {
                    return Ok(());
                }
                let seeded_at = schedule::whole_seconds(now);
                vec![VerificationPolicyEvent::VerificationPolicySeeded {
                    schedule: vec![ScheduleEntry {
                        effective_from: seeded_at,
                        algorithms: DEFAULT_VERIFICATION_POLICY_SEED.to_vec(),
                    }],
                    seeded_at,
                }]
            }
            VerificationPolicyCommand::UpdatePolicy { schedule, now } => {
                vec![VerificationPolicyEvent::VerificationPolicyUpdated {
                    schedule: self.plan(&schedule, now)?,
                    modified_at: schedule::whole_seconds(now),
                }]
            }
        };

        for event in events {
            sink.write(event, self).await;
        }

        Ok(())
    }

    fn apply(&mut self, event: Self::Event) {
        match event {
            VerificationPolicyEvent::VerificationPolicySeeded { schedule, seeded_at } => {
                self.schedule = schedule;
                self.modified_at = Some(seeded_at);
            }
            VerificationPolicyEvent::VerificationPolicyUpdated { schedule, modified_at } => {
                self.schedule = schedule;
                self.modified_at = Some(modified_at);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::finding::FindingType;
    use crate::policy::schedule::tests::{entry, instant};
    use cqrs_es::test::TestFramework;
    use identity_kit::jose::JwsAlgorithm::{EdDSA, MlDsa65, ES256};

    type Framework = TestFramework<VerificationPolicy>;

    const SEEDED: &str = "2027-01-01T00:00:00Z";
    const NOW: &str = "2027-01-10T12:00:00Z";
    const T1: &str = "2027-03-01T00:00:00Z";

    pub(crate) fn seeded() -> VerificationPolicyEvent {
        VerificationPolicyEvent::VerificationPolicySeeded {
            schedule: vec![entry(SEEDED, &[ES256, EdDSA])],
            seeded_at: instant(SEEDED),
        }
    }

    #[test]
    fn seeds_the_policy_with_es256_and_eddsa_from_that_moment() {
        Framework::with(())
            .given_no_previous_events()
            .when(VerificationPolicyCommand::SeedPolicy { now: instant(SEEDED) })
            .then_expect_events(vec![seeded()]);
    }

    #[test]
    fn seeding_again_changes_nothing() {
        Framework::with(())
            .given(vec![seeded()])
            .when(VerificationPolicyCommand::SeedPolicy { now: instant(NOW) })
            .then_expect_events(vec![]);
    }

    #[test]
    fn an_entry_accepts_more_than_two_algorithms() {
        Framework::with(())
            .given(vec![seeded()])
            .when(VerificationPolicyCommand::UpdatePolicy {
                schedule: vec![ScheduleEntryDraft::at(instant(T1), &[MlDsa65, EdDSA, ES256])],
                now: instant(NOW),
            })
            .then_expect_events(vec![VerificationPolicyEvent::VerificationPolicyUpdated {
                schedule: vec![entry(SEEDED, &[ES256, EdDSA]), entry(T1, &[ES256, EdDSA, MlDsa65])],
                modified_at: instant(NOW),
            }]);
    }

    #[test]
    fn refuses_a_schedule_that_breaks_the_rules() {
        let mut policy = VerificationPolicy::default();
        policy.apply(seeded());

        let error = policy
            .plan(&[ScheduleEntryDraft::at(instant(SEEDED), &[MlDsa65])], instant(NOW))
            .unwrap();

        // Changing the entry in force adds an entry from now.
        assert_eq!(error.last(), Some(&entry(NOW, &[MlDsa65])));

        let error = policy
            .plan(
                &[ScheduleEntryDraft::at(instant("2027-01-05T00:00:00Z"), &[MlDsa65])],
                instant(NOW),
            )
            .unwrap_err();
        let VerificationPolicyError::Refused(findings) = error else {
            panic!("unexpected error");
        };
        assert_eq!(findings[0].kind, FindingType::EntryInPast);
    }

    #[test]
    fn is_not_changed_before_it_is_seeded() {
        Framework::with(())
            .given_no_previous_events()
            .when(VerificationPolicyCommand::UpdatePolicy {
                schedule: vec![],
                now: instant(NOW),
            })
            .then_expect_error(VerificationPolicyError::NotSeeded);
    }

    #[test]
    fn resolves_the_entry_in_force() {
        let mut policy = VerificationPolicy::default();
        policy.apply(seeded());
        policy.apply(VerificationPolicyEvent::VerificationPolicyUpdated {
            schedule: vec![entry(SEEDED, &[ES256, EdDSA]), entry(T1, &[MlDsa65])],
            modified_at: instant(NOW),
        });

        assert_eq!(policy.resolve(instant(NOW)).unwrap().algorithms, [ES256, EdDSA]);
        assert_eq!(policy.resolve(instant(T1)).unwrap().algorithms, [MlDsa65]);
        assert_eq!(policy.resolve(instant("2026-12-31T00:00:00Z")), None);
    }
}
