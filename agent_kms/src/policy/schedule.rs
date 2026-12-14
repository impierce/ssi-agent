//! The Schedule of a policy: its dated list of algorithms. Each entry applies until the next one starts.

use crate::policy::finding::{Finding, FindingType};
use agent_shared::algorithm_policies::POLICY_ALGORITHMS;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::ToSchema;

/// The least time between the starts of two entries.
pub const MINIMUM_GAP_SECONDS: i64 = 60;

/// One entry of a Schedule: the algorithms that apply from `effective_from` until the next entry starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleEntry {
    /// An instant in UTC, in whole seconds.
    pub effective_from: DateTime<Utc>,
    /// In the order of the algorithms policies can name.
    #[schema(value_type = Vec<String>, example = json!(["ES256", "ML-DSA-65"]))]
    pub algorithms: Vec<JwsAlgorithm>,
}

/// When a drafted entry starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveFrom {
    /// The moment of saving.
    Now,
    At(DateTime<Utc>),
}

impl Serialize for EffectiveFrom {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Now => serializer.serialize_str("now"),
            Self::At(instant) => instant.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for EffectiveFrom {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == "now" {
            return Ok(Self::Now);
        }
        DateTime::parse_from_rfc3339(&value)
            .map(|instant| Self::At(instant.with_timezone(&Utc)))
            .map_err(|_| serde::de::Error::custom("expected `now` or an RFC 3339 date-time"))
    }
}

/// An entry as a caller drafts it. Its algorithms are checked when the draft is validated, so one that can't be named
/// is reported instead of failing to parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleEntryDraft {
    /// `now`, or an RFC 3339 date-time.
    #[schema(value_type = String, example = "now")]
    pub effective_from: EffectiveFrom,
    #[schema(example = json!(["ES256", "ML-DSA-65"]))]
    pub algorithms: Vec<String>,
}

impl ScheduleEntryDraft {
    /// An entry that starts when it is saved.
    #[must_use]
    pub fn now(algorithms: &[JwsAlgorithm]) -> Self {
        Self {
            effective_from: EffectiveFrom::Now,
            algorithms: names(algorithms),
        }
    }

    /// An entry that starts at `effective_from`.
    #[must_use]
    pub fn at(effective_from: DateTime<Utc>, algorithms: &[JwsAlgorithm]) -> Self {
        Self {
            effective_from: EffectiveFrom::At(effective_from),
            algorithms: names(algorithms),
        }
    }
}

fn names(algorithms: &[JwsAlgorithm]) -> Vec<String> {
    algorithms.iter().map(ToString::to_string).collect()
}

/// `instant` in whole seconds, the precision of a Schedule.
#[must_use]
pub fn whole_seconds(instant: DateTime<Utc>) -> DateTime<Utc> {
    instant.trunc_subsecs(0)
}

/// The entry of `schedule` in force at `at`: the last one that has started. `None` before the first entry.
#[must_use]
pub fn entry_at(schedule: &[ScheduleEntry], at: DateTime<Utc>) -> Option<&ScheduleEntry> {
    schedule.iter().rev().find(|entry| entry.effective_from <= at)
}

/// The first entry of `schedule` that starts after `at`.
#[must_use]
pub fn next_after(schedule: &[ScheduleEntry], at: DateTime<Utc>) -> Option<&ScheduleEntry> {
    schedule.iter().find(|entry| entry.effective_from > at)
}

/// The algorithms of a drafted entry, in the order of [`POLICY_ALGORITHMS`], or what is wrong with them.
fn algorithms(
    draft: &ScheduleEntryDraft,
    effective_from: DateTime<Utc>,
    max_algorithms: Option<usize>,
    findings: &mut Vec<Finding>,
) -> Option<Vec<JwsAlgorithm>> {
    let count = findings.len();

    if draft.algorithms.is_empty() {
        findings.push(
            Finding::new(
                FindingType::EntryWithoutAlgorithm,
                format!("The entry of {effective_from} names no algorithm."),
            )
            .with_effective_from(effective_from),
        );
    }
    if max_algorithms.is_some_and(|max| draft.algorithms.len() > max) {
        findings.push(
            Finding::new(
                FindingType::TooManyAlgorithms,
                format!("The entry of {effective_from} names more than two algorithms."),
            )
            .with_effective_from(effective_from),
        );
    }

    let mut parsed = Vec::new();
    for name in &draft.algorithms {
        let algorithm = name
            .parse::<JwsAlgorithm>()
            .ok()
            .filter(|algorithm| POLICY_ALGORITHMS.contains(algorithm));
        match algorithm {
            None => findings.push(
                Finding::new(
                    FindingType::AlgorithmNotAllowed,
                    format!("Policies can't name the algorithm `{name}`."),
                )
                .with_algorithm(name)
                .with_effective_from(effective_from),
            ),
            Some(algorithm) if parsed.contains(&algorithm) => findings.push(
                Finding::new(
                    FindingType::DuplicateAlgorithm,
                    format!("The entry of {effective_from} names {algorithm} more than once."),
                )
                .with_algorithm(algorithm.as_str())
                .with_effective_from(effective_from),
            ),
            Some(algorithm) => parsed.push(algorithm),
        }
    }

    if findings.len() > count {
        return None;
    }
    parsed.sort_by_key(|algorithm| POLICY_ALGORITHMS.iter().position(|allowed| allowed == algorithm));
    Some(parsed)
}

/// The Schedule that saving `draft` at `now` gives a policy whose Schedule is `stored`.
///
/// `draft` holds the entries from now on:
/// - An entry of the past is kept as it is, whether `draft` repeats it or not.
/// - The entry in force can be repeated with other algorithms: that doesn't rewrite it, but adds an entry from `now`.
/// - Every stored entry of the future is replaced by the entries of `draft` that start at `now` or later.
///
/// An entry of a Signature Policy names at most `max_algorithms` algorithms.
///
/// # Errors
///
/// Returns every reason `draft` is refused.
pub fn merge(
    stored: &[ScheduleEntry],
    draft: &[ScheduleEntryDraft],
    now: DateTime<Utc>,
    max_algorithms: Option<usize>,
) -> Result<Vec<ScheduleEntry>, Vec<Finding>> {
    let now = whole_seconds(now);
    let mut findings = Vec::new();

    let mut schedule: Vec<ScheduleEntry> = stored
        .iter()
        .filter(|entry| entry.effective_from <= now)
        .cloned()
        .collect();
    let kept = schedule.len();
    let in_force = schedule.last().cloned();
    let mut added: Vec<ScheduleEntry> = Vec::new();

    for entry in draft {
        let effective_from = match entry.effective_from {
            EffectiveFrom::Now => now,
            EffectiveFrom::At(instant) => whole_seconds(instant),
        };
        let Some(algorithms) = algorithms(entry, effective_from, max_algorithms, &mut findings) else {
            continue;
        };

        // An entry that starts now is new even when a stored entry starts in the same second.
        let repeated = stored
            .iter()
            .find(|stored| stored.effective_from == effective_from)
            .filter(|_| effective_from <= now && entry.effective_from != EffectiveFrom::Now);
        match repeated {
            Some(stored) if stored.algorithms == algorithms => {}
            Some(stored) if in_force.as_ref() == Some(stored) => added.push(ScheduleEntry {
                effective_from: now,
                algorithms,
            }),
            Some(_) => findings.push(
                Finding::new(
                    FindingType::PastEntryChanged,
                    format!("The entry of {effective_from} lies in the past and can't be changed."),
                )
                .with_effective_from(effective_from),
            ),
            None if effective_from < now => findings.push(
                Finding::new(
                    FindingType::EntryInPast,
                    format!("The entry of {effective_from} lies in the past."),
                )
                .with_effective_from(effective_from),
            ),
            None => {
                // Saving the algorithms in force again from now changes nothing.
                let unchanged =
                    effective_from == now && in_force.as_ref().is_some_and(|entry| entry.algorithms == algorithms);
                if !unchanged {
                    added.push(ScheduleEntry {
                        effective_from,
                        algorithms,
                    });
                }
            }
        }
    }

    added.sort_by_key(|entry| entry.effective_from);
    schedule.extend(added);

    for index in kept.max(1)..schedule.len() {
        let (before, entry) = (&schedule[index - 1], &schedule[index]);
        if entry.effective_from - before.effective_from < Duration::seconds(MINIMUM_GAP_SECONDS) {
            findings.push(
                Finding::new(
                    FindingType::EntriesTooClose,
                    format!(
                        "The entry of {} starts less than a minute after the entry of {}.",
                        entry.effective_from, before.effective_from
                    ),
                )
                .with_effective_from(entry.effective_from),
            );
        }
    }

    if schedule.is_empty() && findings.is_empty() {
        findings.push(Finding::new(FindingType::ScheduleEmpty, "The Schedule has no entry."));
    }

    if findings.is_empty() {
        Ok(schedule)
    } else {
        Err(findings)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use JwsAlgorithm::{EdDSA, MlDsa65, ES256};

    pub(crate) fn instant(value: &str) -> DateTime<Utc> {
        value.parse().unwrap()
    }

    pub(crate) fn entry(effective_from: &str, algorithms: &[JwsAlgorithm]) -> ScheduleEntry {
        ScheduleEntry {
            effective_from: instant(effective_from),
            algorithms: algorithms.to_vec(),
        }
    }

    fn kinds(findings: &[Finding]) -> Vec<FindingType> {
        findings.iter().map(|finding| finding.kind).collect()
    }

    const NOW: &str = "2027-01-10T12:00:00Z";

    fn stored() -> Vec<ScheduleEntry> {
        vec![
            entry("2026-01-01T00:00:00Z", &[EdDSA]),
            entry("2027-01-01T00:00:00Z", &[ES256]),
            entry("2027-06-01T00:00:00Z", &[MlDsa65]),
        ]
    }

    #[test]
    fn resolves_the_last_entry_that_has_started() {
        let schedule = stored();

        assert_eq!(entry_at(&schedule, instant("2025-12-31T23:59:59Z")), None);
        assert_eq!(entry_at(&schedule, instant("2026-01-01T00:00:00Z")), Some(&schedule[0]));
        assert_eq!(entry_at(&schedule, instant(NOW)), Some(&schedule[1]));
        assert_eq!(next_after(&schedule, instant(NOW)), Some(&schedule[2]));
        assert_eq!(next_after(&schedule, instant("2027-06-01T00:00:00Z")), None);
    }

    #[test]
    fn an_entry_from_now_starts_at_the_moment_of_saving_in_whole_seconds() {
        let now = instant("2027-01-10T12:00:00.750Z");

        let schedule = merge(&[], &[ScheduleEntryDraft::now(&[ES256])], now, Some(2)).unwrap();

        assert_eq!(schedule, [entry(NOW, &[ES256])]);
    }

    #[test]
    fn the_draft_replaces_the_entries_of_the_future_and_keeps_those_of_the_past() {
        let draft = [ScheduleEntryDraft::at(
            instant("2027-03-01T00:00:00Z"),
            &[ES256, MlDsa65],
        )];

        let schedule = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap();

        assert_eq!(
            schedule,
            [
                entry("2026-01-01T00:00:00Z", &[EdDSA]),
                entry("2027-01-01T00:00:00Z", &[ES256]),
                entry("2027-03-01T00:00:00Z", &[ES256, MlDsa65]),
            ]
        );
    }

    #[test]
    fn repeating_the_entries_of_the_past_changes_nothing() {
        let draft = [
            ScheduleEntryDraft::at(instant("2026-01-01T00:00:00Z"), &[EdDSA]),
            ScheduleEntryDraft::at(instant("2027-01-01T00:00:00Z"), &[ES256]),
            ScheduleEntryDraft::at(instant("2027-06-01T00:00:00Z"), &[MlDsa65]),
        ];

        assert_eq!(merge(&stored(), &draft, instant(NOW), Some(2)).unwrap(), stored());
    }

    #[test]
    fn changing_the_entry_in_force_adds_an_entry_from_now() {
        let draft = [ScheduleEntryDraft::at(instant("2027-01-01T00:00:00Z"), &[MlDsa65])];

        let schedule = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap();

        assert_eq!(
            schedule,
            [
                entry("2026-01-01T00:00:00Z", &[EdDSA]),
                entry("2027-01-01T00:00:00Z", &[ES256]),
                entry(NOW, &[MlDsa65]),
            ]
        );
    }

    #[test]
    fn saving_the_algorithms_in_force_from_now_adds_no_entry() {
        let draft = [ScheduleEntryDraft::now(&[ES256])];

        let schedule = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap();

        assert_eq!(schedule, stored()[..2]);
    }

    #[test]
    fn algorithms_are_stored_in_the_order_policies_name_them() {
        let draft = [ScheduleEntryDraft::now(&[MlDsa65, ES256])];

        let schedule = merge(&[], &draft, instant(NOW), Some(2)).unwrap();

        assert_eq!(schedule[0].algorithms, [ES256, MlDsa65]);
    }

    #[test]
    fn refuses_a_new_entry_in_the_past() {
        let draft = [ScheduleEntryDraft::at(instant("2027-01-05T00:00:00Z"), &[ES256])];

        let findings = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap_err();

        assert_eq!(kinds(&findings), [FindingType::EntryInPast]);
    }

    #[test]
    fn refuses_a_change_to_an_entry_of_the_past() {
        let draft = [ScheduleEntryDraft::at(instant("2026-01-01T00:00:00Z"), &[ES256])];

        let findings = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap_err();

        assert_eq!(kinds(&findings), [FindingType::PastEntryChanged]);
    }

    #[test]
    fn refuses_entries_less_than_a_minute_apart() {
        let draft = [
            ScheduleEntryDraft::at(instant("2027-03-01T00:00:00Z"), &[ES256]),
            ScheduleEntryDraft::at(instant("2027-03-01T00:00:59Z"), &[MlDsa65]),
        ];

        let findings = merge(&stored(), &draft, instant(NOW), Some(2)).unwrap_err();

        assert_eq!(kinds(&findings), [FindingType::EntriesTooClose]);
        assert_eq!(findings[0].effective_from, Some(instant("2027-03-01T00:00:59Z")));
    }

    #[test]
    fn refuses_an_entry_less_than_a_minute_after_the_entry_in_force() {
        let stored = [entry("2027-01-10T11:59:30Z", &[ES256])];

        let findings = merge(&stored, &[ScheduleEntryDraft::now(&[MlDsa65])], instant(NOW), Some(2)).unwrap_err();

        assert_eq!(kinds(&findings), [FindingType::EntriesTooClose]);
    }

    #[test]
    fn accepts_entries_a_minute_apart() {
        let draft = [
            ScheduleEntryDraft::at(instant("2027-03-01T00:00:00Z"), &[ES256]),
            ScheduleEntryDraft::at(instant("2027-03-01T00:01:00Z"), &[MlDsa65]),
        ];

        assert!(merge(&stored(), &draft, instant(NOW), Some(2)).is_ok());
    }

    #[test]
    fn refuses_algorithms_an_entry_cannot_hold() {
        let entry = |algorithms: &[&str]| ScheduleEntryDraft {
            effective_from: EffectiveFrom::Now,
            algorithms: algorithms.iter().map(ToString::to_string).collect(),
        };
        let refused = |draft: ScheduleEntryDraft, max| kinds(&merge(&[], &[draft], instant(NOW), max).unwrap_err());

        assert_eq!(refused(entry(&[]), Some(2)), [FindingType::EntryWithoutAlgorithm]);
        assert_eq!(
            refused(entry(&["ES256", "EdDSA", "ML-DSA-65"]), Some(2)),
            [FindingType::TooManyAlgorithms]
        );
        assert_eq!(
            refused(entry(&["ES256", "ES256"]), Some(2)),
            [FindingType::DuplicateAlgorithm]
        );
        assert_eq!(
            refused(entry(&["ML-DSA-44"]), Some(2)),
            [FindingType::AlgorithmNotAllowed]
        );
        assert_eq!(refused(entry(&["HS256"]), None), [FindingType::AlgorithmNotAllowed]);
    }

    #[test]
    fn a_verification_schedule_holds_more_than_two_algorithms() {
        let draft = [ScheduleEntryDraft::now(&[ES256, EdDSA, MlDsa65])];

        assert!(merge(&[], &draft, instant(NOW), None).is_ok());
    }

    #[test]
    fn refuses_a_schedule_without_entries() {
        let findings = merge(&[], &[], instant(NOW), Some(2)).unwrap_err();

        assert_eq!(kinds(&findings), [FindingType::ScheduleEmpty]);
    }

    #[test]
    fn reads_now_and_instants() {
        let draft: ScheduleEntryDraft =
            serde_json::from_value(serde_json::json!({ "effectiveFrom": "now", "algorithms": ["ES256"] })).unwrap();
        assert_eq!(draft.effective_from, EffectiveFrom::Now);

        let draft: ScheduleEntryDraft = serde_json::from_value(
            serde_json::json!({ "effectiveFrom": "2027-03-01T01:00:00+01:00", "algorithms": ["ES256"] }),
        )
        .unwrap();
        assert_eq!(draft.effective_from, EffectiveFrom::At(instant("2027-03-01T00:00:00Z")));

        assert!(serde_json::from_value::<ScheduleEntryDraft>(
            serde_json::json!({ "effectiveFrom": "tomorrow", "algorithms": [] })
        )
        .is_err());
    }
}
