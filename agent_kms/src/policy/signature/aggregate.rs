use crate::policy::finding::{Finding, FindingType};
use crate::policy::keys::KeyUsage;
use crate::policy::ports::{built_in_key_id, TemplateInfo, TemplateStatus};
use crate::policy::schedule::{self, Drafted, EffectiveFrom, EntryKey, SigningEntry};
use crate::policy::signature::{
    command::{SignaturePolicyCommand, SignaturePolicyDraft},
    error::SignaturePolicyError,
    event::SignaturePolicyEvent,
};
use agent_shared::algorithm_policies::{DEFAULT_SIGNATURE_POLICY_SEED, POLICY_ALGORITHMS};
use chrono::{DateTime, Utc};
use cqrs_es::{event_sink::EventSink, Aggregate};
use identity_kit::jose::JwsAlgorithm;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

/// The ID of the Default Signature Policy.
pub const DEFAULT_POLICY_ID: &str = "default";

/// The name of the Default Signature Policy.
pub const DEFAULT_POLICY_NAME: &str = "Default";

/// Names the keys the credentials of a set of templates are signed with, as a Schedule. The algorithm of a signature
/// follows from its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePolicy {
    pub id: String,
    /// `None` for a policy shown with a generated name, and for the Default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The templates the policy names, in the order they were named. A deleted template may remain. Empty for the
    /// Default.
    pub template_ids: Vec<String>,
    /// Every entry, those of the past included, by `effective_from`.
    pub schedule: Vec<SigningEntry>,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

impl SignaturePolicy {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.id == DEFAULT_POLICY_ID
    }
}

/// An entry of a Schedule, and the policy it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntry {
    pub policy_id: String,
    pub entry: SigningEntry,
}

/// An entry that decides for the credentials of a template, with keys whose algorithms can't sign them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsignable {
    pub template_id: String,
    pub resolved: ResolvedEntry,
    /// When another entry decides for the template instead. `None` when none is scheduled.
    pub until: Option<DateTime<Utc>>,
    /// The algorithm that can't sign. `None` when the algorithms can't sign together.
    pub algorithm: Option<JwsAlgorithm>,
    /// What the credentials can't be signed with, such as "The credentials of the template `Badge` are issued as
    /// `jwt_vc_json`, which can't be signed with ML-DSA-65".
    pub reason: String,
}

impl Unsignable {
    /// The finding about this entry, with `message`.
    #[must_use]
    pub fn finding(&self, message: String) -> Finding {
        let finding = Finding::new(FindingType::FormatNotSignable, message)
            .with_template(&self.template_id)
            .with_effective_from(self.resolved.entry.effective_from);
        match self.algorithm {
            Some(algorithm) => finding.with_algorithm(algorithm.as_str()),
            None => finding,
        }
    }

    /// Whether this is what `stored` already was, for no longer than it.
    fn is_within(&self, stored: &Self) -> bool {
        let no_longer = match (self.until, stored.until) {
            (_, None) => true,
            (Some(until), Some(stored_until)) => until <= stored_until,
            (None, Some(_)) => false,
        };
        no_longer
            && self.template_id == stored.template_id
            && self.resolved == stored.resolved
            && self.algorithm == stored.algorithm
    }
}

/// Whether a draft creates a policy or changes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    Create { policy_id: &'a str },
    Update { policy_id: &'a str },
}

/// The Signature Policies of this instance.
///
/// All policies live in one aggregate, so that a Policy Conflict is checked against every policy in the same write:
/// concurrent saves that name the same template conflict instead of both succeeding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePolicies {
    /// The policies by ID: the Default first, the others in the order they were created.
    pub policies: IndexMap<String, SignaturePolicy>,
    /// The keys that were replaced by another, in the order they were, each with the moment its replacement signs
    /// instead. A new entry names none of them, and none signs from that moment on.
    #[serde(default)]
    pub retired_keys: IndexMap<String, DateTime<Utc>>,
}

impl SignaturePolicies {
    /// The ID of the single Signature Policies aggregate.
    pub const ID: &'static str = "signature_policies";

    /// The Default Signature Policy. `None` before it is seeded.
    #[must_use]
    pub fn default_policy(&self) -> Option<&SignaturePolicy> {
        self.policies.get(DEFAULT_POLICY_ID)
    }

    /// The policy other than the Default that names `template_id`. There is at most one.
    #[must_use]
    pub fn policy_naming(&self, template_id: &str) -> Option<&SignaturePolicy> {
        self.policies
            .values()
            .find(|policy| !policy.is_default() && policy.template_ids.iter().any(|id| id == template_id))
    }

    /// The entry in force at `at` for the credentials of `template_id`, and the policy that decides it: the policy that
    /// names the template if one of its entries has started, otherwise the Default. Without a template, the Default.
    /// `None` before the Default is seeded.
    #[must_use]
    pub fn resolve(&self, template_id: Option<&str>, at: DateTime<Utc>) -> Option<ResolvedEntry> {
        let resolved = |policy: &SignaturePolicy| {
            schedule::entry_at(&policy.schedule, at).map(|entry| ResolvedEntry {
                policy_id: policy.id.clone(),
                entry: entry.clone(),
            })
        };

        template_id
            .and_then(|template_id| self.policy_naming(template_id))
            .and_then(resolved)
            .or_else(|| self.default_policy().and_then(resolved))
    }

    /// The entry that replaces [`resolve`](Self::resolve)'s after `at` for the credentials of `template_id`, and the
    /// policy it comes from. `None` when nothing is scheduled.
    #[must_use]
    pub fn next(&self, template_id: Option<&str>, at: DateTime<Utc>) -> Option<ResolvedEntry> {
        let naming = template_id.and_then(|template_id| self.policy_naming(template_id));
        let of_naming = naming.and_then(|policy| schedule::next_after(&policy.schedule, at));
        // The Default applies only until the naming policy's first entry starts.
        let of_default = self
            .default_policy()
            .filter(|_| naming.is_none_or(|policy| schedule::entry_at(&policy.schedule, at).is_none()))
            .and_then(|policy| schedule::next_after(&policy.schedule, at));

        let start = [of_naming, of_default]
            .into_iter()
            .flatten()
            .map(|entry| entry.effective_from)
            .min()?;
        self.resolve(template_id, start)
    }

    /// How the policies use the key `key_id` at `at`, and the policy with the entry that tells it.
    #[must_use]
    pub fn usage(&self, key_id: &str, at: DateTime<Utc>) -> (KeyUsage, Option<&SignaturePolicy>) {
        let mut usage = (KeyUsage::Unused, None);
        for policy in self.policies.values() {
            let in_force = schedule::entry_at(&policy.schedule, at);
            for entry in policy.schedule.iter().filter(|entry| entry.names(key_id)) {
                let of_entry = if Some(entry) == in_force {
                    KeyUsage::Signing
                } else if entry.effective_from > at {
                    KeyUsage::Scheduled
                } else {
                    KeyUsage::Past
                };
                if rank(of_entry) < rank(usage.0) {
                    usage = (of_entry, Some(policy));
                }
            }
        }
        usage
    }

    /// Every entry that decides for the credentials of `template_id` from `now` on, in the order they start, each
    /// with the start of the one after it.
    fn entries_from(&self, template_id: &str, now: DateTime<Utc>) -> Vec<(ResolvedEntry, Option<DateTime<Utc>>)> {
        let mut entries: Vec<ResolvedEntry> = self.resolve(Some(template_id), now).into_iter().collect();
        let mut at = now;
        while let Some(next) = self.next(Some(template_id), at) {
            at = next.entry.effective_from;
            entries.push(next);
        }

        let mut ends: Vec<Option<DateTime<Utc>>> = entries
            .iter()
            .skip(1)
            .map(|next| Some(next.entry.effective_from))
            .collect();
        ends.push(None);
        entries.into_iter().zip(ends).collect()
    }

    /// Every entry that decides from `now` on for one of `templates` whose credentials the algorithms of its keys
    /// can't sign. An archived template is left out.
    #[must_use]
    pub fn unsignable(&self, templates: &[TemplateInfo], now: DateTime<Utc>) -> Vec<Unsignable> {
        let mut unsignable = Vec::new();
        for template in templates.iter().filter(|template| {
            // The entries of a template are only walked when some algorithms can't sign its credentials.
            template.status != TemplateStatus::Archived && !template.format.obstacles(&POLICY_ALGORITHMS).is_empty()
        }) {
            for (resolved, until) in self.entries_from(&template.id, now) {
                for (algorithm, obstacle) in template.format.obstacles(&resolved.entry.algorithms()) {
                    unsignable.push(Unsignable {
                        template_id: template.id.clone(),
                        resolved: resolved.clone(),
                        until,
                        algorithm,
                        reason: format!(
                            "The credentials of the template `{}` are issued as `{}`, which {obstacle}",
                            template.title, template.format
                        ),
                    });
                }
            }
        }
        unsignable
    }

    /// Why these policies don't become `after` by saving or deleting the policy `policy_id` at `now`, for the format
    /// of a template: each entry that can't sign the credentials of a template and decides for it under `after`, but
    /// not here, or for longer than here.
    #[must_use]
    pub fn format_refusals(
        &self,
        after: &Self,
        policy_id: &str,
        templates: &[TemplateInfo],
        now: DateTime<Utc>,
    ) -> Vec<Finding> {
        let now = schedule::whole_seconds(now);
        let stored = self.unsignable(templates, now);
        after
            .unsignable(templates, now)
            .into_iter()
            .filter(|unsignable| !stored.iter().any(|stored| unsignable.is_within(stored)))
            .map(|unsignable| {
                // The templates a policy no longer names follow the Default.
                let under = if unsignable.resolved.policy_id == policy_id {
                    ""
                } else {
                    " under the Default Signature Policy"
                };
                unsignable.finding(format!("{}{under}.", unsignable.reason))
            })
            .collect()
    }

    /// The Schedule that saving the entries `draft` at `now` gives a policy whose Schedule is `stored`, with the keys
    /// `keys` to name.
    ///
    /// # Errors
    ///
    /// Returns every reason `draft` is refused: those of the Schedule, each new entry that names a key that doesn't
    /// exist or was replaced, and each stored entry that would keep a replaced key signing once its replacement signs
    /// instead, such as when the entries a replacement gave the policy are left out.
    pub fn plan_schedule(
        &self,
        stored: &[SigningEntry],
        draft: &[schedule::SigningEntryDraft],
        now: DateTime<Utc>,
        keys: &[EntryKey],
    ) -> Result<Vec<SigningEntry>, Vec<Finding>> {
        // An entry of the past may name a key that is deleted by now: repeating it is no reason to refuse.
        let mut known = keys.to_vec();
        for key in stored.iter().flat_map(|entry| &entry.keys) {
            if !known.iter().any(|known| known.id == key.id) {
                known.push(key.clone());
            }
        }

        let schedule = schedule::merge_signing(stored, draft, now, &known)?;

        let now = schedule::whole_seconds(now);
        let mut findings = Vec::new();
        for (index, entry) in schedule.iter().enumerate() {
            if stored.contains(entry) {
                let ends = schedule.get(index + 1).map(|next| next.effective_from);
                let lasts_beyond = |moment: DateTime<Utc>| ends.is_none_or(|ends| ends > moment);
                for key in &entry.keys {
                    let Some(replaced_from) = self.retired_keys.get(&key.id).copied() else {
                        continue;
                    };
                    if lasts_beyond(replaced_from) && lasts_beyond(now) {
                        findings.push(
                            Finding::new(
                                FindingType::KeyRetired,
                                format!(
                                    "The key `{}` was replaced by another from {replaced_from}, and this Schedule \
                                     would keep it signing after that.",
                                    key.id
                                ),
                            )
                            .with_key(&key.id)
                            .with_algorithm(key.algorithm.as_str())
                            .with_effective_from(entry.effective_from),
                        );
                    }
                }
                continue;
            }
            for key in &entry.keys {
                if !keys.iter().any(|known| known.id == key.id) {
                    findings.push(
                        Finding::new(FindingType::KeyNotFound, format!("No key `{}` exists.", key.id))
                            .with_key(&key.id)
                            .with_effective_from(entry.effective_from),
                    );
                } else if self.retired_keys.contains_key(&key.id) {
                    findings.push(
                        Finding::new(
                            FindingType::KeyRetired,
                            format!(
                                "The key `{}` was replaced by another, so a new entry can't name it.",
                                key.id
                            ),
                        )
                        .with_key(&key.id)
                        .with_algorithm(key.algorithm.as_str())
                        .with_effective_from(entry.effective_from),
                    );
                }
            }
        }
        if findings.is_empty() {
            Ok(schedule)
        } else {
            Err(findings)
        }
    }

    /// The policy that saving `draft` at `now` stores, with the keys `keys` to name.
    ///
    /// # Errors
    ///
    /// Fails when the policy to update doesn't exist or the one to create does, and with every [`Finding`] that refuses
    /// the draft: those of its Schedule, a policy created without templates, and each Policy Conflict.
    pub fn plan(
        &self,
        target: Target<'_>,
        draft: &SignaturePolicyDraft,
        now: DateTime<Utc>,
        keys: &[EntryKey],
    ) -> Result<SignaturePolicy, SignaturePolicyError> {
        let now = schedule::whole_seconds(now);
        let (policy_id, stored) = match target {
            Target::Create { policy_id } if self.policies.contains_key(policy_id) => {
                return Err(SignaturePolicyError::AlreadyExists(policy_id.to_string()));
            }
            Target::Create { policy_id } => (policy_id, None),
            Target::Update { policy_id } => (
                policy_id,
                Some(
                    self.policies
                        .get(policy_id)
                        .ok_or_else(|| SignaturePolicyError::NotFound(policy_id.to_string()))?,
                ),
            ),
        };
        let is_default = policy_id == DEFAULT_POLICY_ID;
        let mut findings = Vec::new();

        let mut template_ids: Vec<String> = Vec::new();
        if !is_default {
            for template_id in &draft.template_ids {
                if !template_ids.contains(template_id) {
                    template_ids.push(template_id.clone());
                }
            }
            if stored.is_none() && template_ids.is_empty() {
                findings.push(Finding::new(
                    FindingType::NoTemplates,
                    "A Signature Policy needs at least one template.",
                ));
            }
        }

        for template_id in &template_ids {
            let other = self
                .policies
                .values()
                .find(|other| !other.is_default() && other.id != policy_id && other.template_ids.contains(template_id));
            if let Some(other) = other {
                findings.push(
                    Finding::new(
                        FindingType::PolicyConflict,
                        format!(
                            "The template `{template_id}` is already named by the Signature Policy `{}`.",
                            other.id
                        ),
                    )
                    .with_template(template_id)
                    .with_policy(&other.id),
                );
            }
        }

        let schedule = self
            .plan_schedule(
                stored.map_or(&[], |stored| stored.schedule.as_slice()),
                &draft.schedule,
                now,
                keys,
            )
            .unwrap_or_else(|schedule_findings| {
                findings.extend(schedule_findings);
                Vec::new()
            });

        if !findings.is_empty() {
            return Err(SignaturePolicyError::Refused(findings));
        }

        let text = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        Ok(SignaturePolicy {
            id: policy_id.to_string(),
            name: text(&draft.name).filter(|_| !is_default),
            description: text(&draft.description),
            template_ids,
            schedule,
            created_at: stored.map_or(now, |stored| stored.created_at),
            modified_at: now,
        })
    }

    /// These policies after `policy` is saved.
    #[must_use]
    pub fn with(mut self, policy: SignaturePolicy) -> Self {
        self.policies.insert(policy.id.clone(), policy);
        self
    }

    /// What replacing `key` by `replacement` from `effective_from` on, at `now`, changes: each policy with an entry
    /// that names `key` then, with the Schedule it gets. In force until `effective_from`, `key` keeps signing.
    ///
    /// # Errors
    ///
    /// Fails with every [`Finding`] that refuses the replacement.
    pub fn plan_replacement(
        &self,
        key: &EntryKey,
        replacement: &EntryKey,
        effective_from: EffectiveFrom,
        now: DateTime<Utc>,
    ) -> Result<Vec<SignaturePolicy>, SignaturePolicyError> {
        let now = schedule::whole_seconds(now);
        let start = effective_from.at(now);
        let mut findings = Vec::new();

        findings.extend(mismatch(key, replacement));
        if start < now {
            findings.push(
                Finding::new(FindingType::EntryInPast, format!("{start} lies in the past.")).with_effective_from(start),
            );
        }
        if !findings.is_empty() {
            return Err(SignaturePolicyError::ReplacementRefused(findings));
        }

        let replaced = |keys: &[EntryKey]| -> Vec<EntryKey> {
            keys.iter()
                .map(|named| if named.id == key.id { replacement } else { named })
                .cloned()
                .collect()
        };

        let mut changed = Vec::new();
        for policy in self.policies.values() {
            let mut names_key = false;
            // The entries of the future, of which those from `start` on name the replacement.
            let mut draft: Vec<Drafted<Vec<EntryKey>>> = policy
                .schedule
                .iter()
                .filter(|entry| entry.effective_from > now)
                .map(|entry| {
                    let replace = entry.effective_from >= start && entry.names(&key.id);
                    names_key |= replace;
                    Drafted {
                        effective_from: EffectiveFrom::At(entry.effective_from),
                        content: Some(if replace {
                            replaced(&entry.keys)
                        } else {
                            entry.keys.clone()
                        }),
                    }
                })
                .collect();
            // What is in force at `start` names the replacement from then on.
            if let Some(in_force) = schedule::entry_at(&policy.schedule, start)
                .filter(|entry| entry.names(&key.id) && (entry.effective_from < start || entry.effective_from <= now))
            {
                names_key = true;
                draft.push(Drafted {
                    effective_from: if start == now {
                        EffectiveFrom::Now
                    } else {
                        EffectiveFrom::At(start)
                    },
                    content: Some(replaced(&in_force.keys)),
                });
            }
            if !names_key {
                continue;
            }

            match schedule::merge_entries(&policy.schedule, draft, now, Vec::new()) {
                Ok(schedule) => changed.push(SignaturePolicy {
                    schedule,
                    modified_at: now,
                    ..policy.clone()
                }),
                Err(refusals) => findings.extend(refusals.into_iter().map(|finding| Finding {
                    message: format!(
                        "In the Signature Policy `{}`: {}",
                        policy.name.as_deref().unwrap_or(&policy.id),
                        finding.message
                    ),
                    ..finding.with_policy(&policy.id)
                })),
            }
        }

        // A key no entry names from then on has nothing to be replaced in.
        if findings.is_empty() && changed.is_empty() {
            findings.push(
                Finding::new(
                    FindingType::ReplacementNotAllowed,
                    format!("No Signature Policy names the key `{}` from {start} on.", key.id),
                )
                .with_key(&key.id)
                .with_effective_from(start),
            );
        }
        if findings.is_empty() {
            Ok(changed)
        } else {
            Err(SignaturePolicyError::ReplacementRefused(findings))
        }
    }

    /// Refuses to save `policy` when one of its entries, or of the Default for a template it no longer names, would
    /// decide for a template whose credentials the algorithms of its keys can't sign.
    fn signable_with(
        &self,
        policy: &SignaturePolicy,
        templates: &[TemplateInfo],
        now: DateTime<Utc>,
    ) -> Result<(), SignaturePolicyError> {
        let findings = self.format_refusals(&self.clone().with(policy.clone()), &policy.id, templates, now);
        if findings.is_empty() {
            Ok(())
        } else {
            Err(SignaturePolicyError::Refused(findings))
        }
    }
}

/// The order in which a use of a key tells how the key is used.
fn rank(usage: KeyUsage) -> u8 {
    match usage {
        KeyUsage::Signing => 0,
        KeyUsage::Scheduled => 1,
        KeyUsage::Past => 2,
        KeyUsage::Unused => 3,
    }
}

/// Why `replacement` can't replace `key` whatever the policies say: it is the key itself, or signs with another
/// algorithm.
fn mismatch(key: &EntryKey, replacement: &EntryKey) -> Option<Finding> {
    if key.id == replacement.id {
        Some(
            Finding::new(
                FindingType::ReplacementNotAllowed,
                format!("The key `{}` can't replace itself.", key.id),
            )
            .with_key(&replacement.id),
        )
    } else if key.algorithm != replacement.algorithm {
        Some(
            Finding::new(
                FindingType::ReplacementNotAllowed,
                format!(
                    "The key `{}` signs with {}, and the key `{}` with {}: a key is replaced by one of its \
                     algorithm.",
                    key.id, key.algorithm, replacement.id, replacement.algorithm
                ),
            )
            .with_key(&replacement.id)
            .with_algorithm(replacement.algorithm.as_str()),
        )
    } else {
        None
    }
}

/// The event of the Default Signature Policy as it starts: with the built-in keys, which every issuer has.
fn seeded(seeded_at: DateTime<Utc>) -> SignaturePolicyEvent {
    SignaturePolicyEvent::DefaultSignaturePolicySeeded {
        schedule: vec![SigningEntry {
            effective_from: seeded_at,
            keys: DEFAULT_SIGNATURE_POLICY_SEED
                .into_iter()
                .map(|algorithm| EntryKey {
                    id: built_in_key_id(algorithm),
                    algorithm,
                })
                .collect(),
        }],
        seeded_at,
    }
}

/// The event of `policy` as it is from now on.
fn updated(policy: SignaturePolicy) -> SignaturePolicyEvent {
    SignaturePolicyEvent::SignaturePolicyUpdated {
        policy_id: policy.id,
        name: policy.name,
        description: policy.description,
        template_ids: policy.template_ids,
        schedule: policy.schedule,
        modified_at: policy.modified_at,
    }
}

impl Aggregate for SignaturePolicies {
    type Command = SignaturePolicyCommand;
    type Event = SignaturePolicyEvent;
    type Error = SignaturePolicyError;
    type Services = ();

    const TYPE: &'static str = "signature_policies";

    async fn handle(
        &mut self,
        command: Self::Command,
        _services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        use SignaturePolicyCommand::{CreatePolicy, DeletePolicy, ReplaceKey, SeedDefaultPolicy, UpdatePolicy};
        use SignaturePolicyEvent::{SignaturePolicyCreated, SignaturePolicyDeleted, SigningKeyReplaced};

        let events = match command {
            SeedDefaultPolicy { now } => {
                if self.default_policy().is_some() {
                    return Ok(());
                }
                vec![seeded(schedule::whole_seconds(now))]
            }
            CreatePolicy {
                policy_id,
                draft,
                now,
                templates,
                keys,
            } => {
                if policy_id == DEFAULT_POLICY_ID {
                    return Err(SignaturePolicyError::AlreadyExists(policy_id));
                }
                let policy = self.plan(Target::Create { policy_id: &policy_id }, &draft, now, &keys)?;
                self.signable_with(&policy, &templates, now)?;
                vec![SignaturePolicyCreated {
                    policy_id: policy.id,
                    name: policy.name,
                    description: policy.description,
                    template_ids: policy.template_ids,
                    schedule: policy.schedule,
                    created_at: policy.created_at,
                }]
            }
            UpdatePolicy {
                policy_id,
                draft,
                now,
                templates,
                keys,
            } => {
                let policy = self.plan(Target::Update { policy_id: &policy_id }, &draft, now, &keys)?;
                self.signable_with(&policy, &templates, now)?;
                vec![updated(policy)]
            }
            DeletePolicy {
                policy_id,
                now,
                templates,
            } => {
                if policy_id == DEFAULT_POLICY_ID {
                    return Err(SignaturePolicyError::DefaultNotDeletable);
                }
                if !self.policies.contains_key(&policy_id) {
                    return Err(SignaturePolicyError::NotFound(policy_id));
                }
                let mut remaining = self.clone();
                remaining.policies.shift_remove(&policy_id);
                let findings = self.format_refusals(&remaining, &policy_id, &templates, now);
                if !findings.is_empty() {
                    return Err(SignaturePolicyError::DeletionRefused(findings));
                }
                vec![SignaturePolicyDeleted { policy_id }]
            }
            ReplaceKey {
                key,
                replacement,
                effective_from,
                now,
            } => {
                let replaced_at = schedule::whole_seconds(now);
                let mut events: Vec<SignaturePolicyEvent> = self
                    .plan_replacement(&key, &replacement, effective_from, now)?
                    .into_iter()
                    .map(updated)
                    .collect();
                events.push(SigningKeyReplaced {
                    key_id: key.id,
                    replacement_key_id: replacement.id,
                    effective_from: effective_from.at(replaced_at),
                    replaced_at,
                });
                events
            }
        };

        for event in events {
            sink.write(event, self).await;
        }

        Ok(())
    }

    fn apply(&mut self, event: Self::Event) {
        match event {
            SignaturePolicyEvent::DefaultSignaturePolicySeeded { schedule, seeded_at } => {
                self.policies.shift_insert(
                    0,
                    DEFAULT_POLICY_ID.to_string(),
                    SignaturePolicy {
                        id: DEFAULT_POLICY_ID.to_string(),
                        name: None,
                        description: None,
                        template_ids: Vec::new(),
                        schedule,
                        created_at: seeded_at,
                        modified_at: seeded_at,
                    },
                );
            }
            SignaturePolicyEvent::SignaturePolicyCreated {
                policy_id,
                name,
                description,
                template_ids,
                schedule,
                created_at,
            } => {
                self.policies.insert(
                    policy_id.clone(),
                    SignaturePolicy {
                        id: policy_id,
                        name,
                        description,
                        template_ids,
                        schedule,
                        created_at,
                        modified_at: created_at,
                    },
                );
            }
            SignaturePolicyEvent::SignaturePolicyUpdated {
                policy_id,
                name,
                description,
                template_ids,
                schedule,
                modified_at,
            } => {
                if let Some(policy) = self.policies.get_mut(&policy_id) {
                    policy.name = name;
                    policy.description = description;
                    policy.template_ids = template_ids;
                    policy.schedule = schedule;
                    policy.modified_at = modified_at;
                }
            }
            SignaturePolicyEvent::SignaturePolicyDeleted { policy_id } => {
                self.policies.shift_remove(&policy_id);
            }
            SignaturePolicyEvent::SigningKeyReplaced {
                key_id,
                replacement_key_id,
                effective_from,
                ..
            } => {
                // Replacing a key by the one it once replaced takes that one back into use.
                self.retired_keys.shift_remove(&replacement_key_id);
                self.retired_keys.insert(key_id, effective_from);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::ports::test_utils::{entry_keys, signing_at, signing_entry as entry, signing_now};
    use crate::policy::ports::CredentialFormat;
    use crate::policy::schedule::tests::instant;
    use crate::policy::schedule::SigningEntryDraft;
    use cqrs_es::test::TestFramework;
    use identity_kit::jose::JwsAlgorithm::{EdDSA, MlDsa65, ES256};

    type Framework = TestFramework<SignaturePolicies>;

    const SEEDED: &str = "2027-01-01T00:00:00Z";
    const SEEDED_LATER: &str = "2027-01-05T00:00:00Z";
    const NOW: &str = "2027-01-10T12:00:00Z";
    const T1: &str = "2027-03-01T00:00:00Z";
    const T2: &str = "2027-06-01T00:00:00Z";

    pub(crate) fn seeded() -> SignaturePolicyEvent {
        SignaturePolicyEvent::DefaultSignaturePolicySeeded {
            schedule: vec![entry(SEEDED, &[ES256])],
            seeded_at: instant(SEEDED),
        }
    }

    fn created(policy_id: &str, template_ids: &[&str], schedule: Vec<SigningEntry>) -> SignaturePolicyEvent {
        SignaturePolicyEvent::SignaturePolicyCreated {
            policy_id: policy_id.to_string(),
            name: None,
            description: None,
            template_ids: template_ids.iter().map(ToString::to_string).collect(),
            schedule,
            created_at: instant(SEEDED),
        }
    }

    fn known() -> Vec<EntryKey> {
        entry_keys(&POLICY_ALGORITHMS)
    }

    fn draft(template_ids: &[&str], schedule: Vec<SigningEntryDraft>) -> SignaturePolicyDraft {
        SignaturePolicyDraft {
            template_ids: template_ids.iter().map(ToString::to_string).collect(),
            schedule,
            ..SignaturePolicyDraft::default()
        }
    }

    pub(crate) fn policies(events: Vec<SignaturePolicyEvent>) -> SignaturePolicies {
        let mut policies = SignaturePolicies::default();
        for event in events {
            policies.apply(event);
        }
        policies
    }

    fn refusals(error: SignaturePolicyError) -> Vec<FindingType> {
        let SignaturePolicyError::Refused(findings) = error else {
            panic!("unexpected error: {error}");
        };
        findings.iter().map(|finding| finding.kind).collect()
    }

    #[test]
    fn seeds_the_default_policy_with_es256_from_that_moment() {
        Framework::with(())
            .given_no_previous_events()
            .when(SignaturePolicyCommand::SeedDefaultPolicy {
                now: instant("2027-01-01T00:00:00.400Z"),
            })
            .then_expect_events(vec![seeded()]);
    }

    #[test]
    fn seeding_again_changes_nothing() {
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::SeedDefaultPolicy { now: instant(NOW) })
            .then_expect_events(vec![]);
    }

    #[test]
    fn creates_a_policy_for_templates() {
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::CreatePolicy {
                policy_id: "policy".to_string(),
                draft: SignaturePolicyDraft {
                    name: Some("  Diplomas ".to_string()),
                    description: Some(" ".to_string()),
                    ..draft(
                        &["diploma", "diploma"],
                        vec![signing_at(instant(T1), &[ES256, MlDsa65])],
                    )
                },
                now: instant(NOW),
                templates: vec![],
                keys: known(),
            })
            .then_expect_events(vec![SignaturePolicyEvent::SignaturePolicyCreated {
                policy_id: "policy".to_string(),
                name: Some("Diplomas".to_string()),
                description: None,
                template_ids: vec!["diploma".to_string()],
                schedule: vec![entry(T1, &[ES256, MlDsa65])],
                created_at: instant(NOW),
            }]);
    }

    #[test]
    fn refuses_a_policy_without_templates() {
        let error = policies(vec![seeded()])
            .plan(
                Target::Create { policy_id: "policy" },
                &draft(&[], vec![signing_now(&[ES256])]),
                instant(NOW),
                &known(),
            )
            .unwrap_err();

        assert_eq!(refusals(error), [FindingType::NoTemplates]);
    }

    #[test]
    fn refuses_a_template_another_policy_names_whatever_their_dates() {
        let policies = policies(vec![
            seeded(),
            created("other", &["diploma"], vec![entry(T2, &[MlDsa65])]),
        ]);

        let error = policies
            .plan(
                Target::Create { policy_id: "policy" },
                &draft(&["badge", "diploma"], vec![signing_now(&[EdDSA])]),
                instant(NOW),
                &known(),
            )
            .unwrap_err();

        let SignaturePolicyError::Refused(findings) = error else {
            panic!("unexpected error");
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, FindingType::PolicyConflict);
        assert_eq!(findings[0].template_id.as_deref(), Some("diploma"));
        assert_eq!(findings[0].policy_id.as_deref(), Some("other"));
    }

    #[test]
    fn a_policy_keeps_its_own_templates_when_updated() {
        let policies = policies(vec![
            seeded(),
            created("policy", &["diploma"], vec![entry(SEEDED, &[EdDSA])]),
        ]);

        let policy = policies
            .plan(
                Target::Update { policy_id: "policy" },
                &draft(&["diploma", "badge"], vec![]),
                instant(NOW),
                &known(),
            )
            .unwrap();

        assert_eq!(policy.template_ids, ["diploma", "badge"]);
        assert_eq!(policy.schedule, [entry(SEEDED, &[EdDSA])]);
        assert_eq!(policy.created_at, instant(SEEDED));
        assert_eq!(policy.modified_at, instant(NOW));
    }

    #[test]
    fn reports_every_reason_a_draft_is_refused() {
        let policies = policies(vec![
            seeded(),
            created("other", &["diploma"], vec![entry(T2, &[MlDsa65])]),
        ]);

        let error = policies
            .plan(
                Target::Create { policy_id: "policy" },
                &draft(&["diploma"], vec![signing_at(instant(SEEDED), &[ES256])]),
                instant(NOW),
                &known(),
            )
            .unwrap_err();

        assert_eq!(refusals(error), [FindingType::PolicyConflict, FindingType::EntryInPast]);
    }

    #[test]
    fn the_default_policy_takes_no_name_and_no_templates() {
        let policy = policies(vec![seeded()])
            .plan(
                Target::Update {
                    policy_id: DEFAULT_POLICY_ID,
                },
                &SignaturePolicyDraft {
                    name: Some("Mine".to_string()),
                    ..draft(&["diploma"], vec![signing_at(instant(T1), &[MlDsa65])])
                },
                instant(NOW),
                &known(),
            )
            .unwrap();

        assert_eq!(policy.name, None);
        assert!(policy.template_ids.is_empty());
        assert_eq!(policy.schedule, [entry(SEEDED, &[ES256]), entry(T1, &[MlDsa65])]);
    }

    #[test]
    fn the_default_policy_cannot_be_deleted() {
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::DeletePolicy {
                policy_id: DEFAULT_POLICY_ID.to_string(),
                now: instant(NOW),
                templates: vec![],
            })
            .then_expect_error(SignaturePolicyError::DefaultNotDeletable);
    }

    #[test]
    fn deletes_a_policy() {
        Framework::with(())
            .given(vec![
                seeded(),
                created("policy", &["diploma"], vec![entry(T1, &[MlDsa65])]),
            ])
            .when(SignaturePolicyCommand::DeletePolicy {
                policy_id: "policy".to_string(),
                now: instant(NOW),
                templates: vec![],
            })
            .then_expect_events(vec![SignaturePolicyEvent::SignaturePolicyDeleted {
                policy_id: "policy".to_string(),
            }]);
    }

    #[test]
    fn a_policy_that_does_not_exist_is_neither_updated_nor_deleted() {
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::DeletePolicy {
                policy_id: "policy".to_string(),
                now: instant(NOW),
                templates: vec![],
            })
            .then_expect_error(SignaturePolicyError::NotFound("policy".to_string()));
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::UpdatePolicy {
                policy_id: "policy".to_string(),
                draft: draft(&["diploma"], vec![]),
                now: instant(NOW),
                templates: vec![],
                keys: known(),
            })
            .then_expect_error(SignaturePolicyError::NotFound("policy".to_string()));
    }

    fn card() -> TemplateInfo {
        TemplateInfo {
            id: "card".to_string(),
            title: "Card".to_string(),
            status: TemplateStatus::Published,
            format: CredentialFormat::JwtVcJson,
            logo: None,
        }
    }

    fn not_signable(message: &str, effective_from: &str) -> Finding {
        Finding::new(
            FindingType::FormatNotSignable,
            format!("The credentials of the template `Card` are issued as `jwt_vc_json`, which {message}"),
        )
        .with_template("card")
        .with_effective_from(instant(effective_from))
    }

    /// The policies refuse this themselves, so that of two saves at once, each allowed without the other, the second
    /// is refused.
    #[test]
    fn no_entry_comes_to_decide_for_a_template_whose_format_it_cannot_sign() {
        let default_signs_with_ml_dsa = SignaturePolicyEvent::SignaturePolicyUpdated {
            policy_id: DEFAULT_POLICY_ID.to_string(),
            name: None,
            description: None,
            template_ids: vec![],
            schedule: vec![entry(SEEDED, &[ES256]), entry(NOW, &[MlDsa65])],
            modified_at: instant(NOW),
        };
        let cards = || created("cards", &["card"], vec![entry(SEEDED, &[ES256])]);

        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::CreatePolicy {
                policy_id: "cards".to_string(),
                draft: draft(&["card"], vec![signing_at(instant(T1), &[ES256, EdDSA])]),
                now: instant(NOW),
                templates: vec![card()],
                keys: known(),
            })
            .then_expect_error(SignaturePolicyError::Refused(vec![not_signable(
                "can't be signed with two algorithms.",
                T1,
            )]));
        Framework::with(())
            .given(vec![seeded()])
            .when(SignaturePolicyCommand::UpdatePolicy {
                policy_id: DEFAULT_POLICY_ID.to_string(),
                draft: draft(&[], vec![signing_at(instant(T1), &[MlDsa65])]),
                now: instant(NOW),
                templates: vec![card()],
                keys: known(),
            })
            .then_expect_error(SignaturePolicyError::Refused(vec![not_signable(
                "can't be signed with ML-DSA-65.",
                T1,
            )]));
        Framework::with(())
            .given(vec![seeded(), cards(), default_signs_with_ml_dsa.clone()])
            .when(SignaturePolicyCommand::UpdatePolicy {
                policy_id: "cards".to_string(),
                draft: draft(&["diploma"], vec![]),
                now: instant(NOW),
                templates: vec![card()],
                keys: known(),
            })
            .then_expect_error(SignaturePolicyError::Refused(vec![not_signable(
                "can't be signed with ML-DSA-65 under the Default Signature Policy.",
                NOW,
            )]));
        Framework::with(())
            .given(vec![seeded(), cards(), default_signs_with_ml_dsa])
            .when(SignaturePolicyCommand::DeletePolicy {
                policy_id: "cards".to_string(),
                now: instant(NOW),
                templates: vec![card()],
            })
            .then_expect_error(SignaturePolicyError::DeletionRefused(vec![not_signable(
                "can't be signed with ML-DSA-65 under the Default Signature Policy.",
                NOW,
            )]));
    }

    #[test]
    fn the_most_specific_policy_decides() {
        let policies = policies(vec![
            seeded(),
            created(
                "policy",
                &["diploma"],
                vec![entry(T1, &[ES256, MlDsa65]), entry(T2, &[MlDsa65])],
            ),
        ]);
        let resolved = |template_id, at| {
            let resolved = policies.resolve(template_id, instant(at)).unwrap();
            (resolved.policy_id, resolved.entry.algorithms())
        };

        // A policy whose first entry lies in the future doesn't apply until then.
        assert_eq!(resolved(Some("diploma"), NOW), ("default".to_string(), vec![ES256]));
        assert_eq!(
            resolved(Some("diploma"), T1),
            ("policy".to_string(), vec![ES256, MlDsa65])
        );
        assert_eq!(resolved(Some("diploma"), T2), ("policy".to_string(), vec![MlDsa65]));
        assert_eq!(resolved(Some("badge"), T2), ("default".to_string(), vec![ES256]));
        assert_eq!(resolved(None, T2), ("default".to_string(), vec![ES256]));
    }

    #[test]
    fn nothing_resolves_before_the_default_policy_is_seeded() {
        assert_eq!(SignaturePolicies::default().resolve(None, instant(NOW)), None);
    }

    #[test]
    fn the_next_entry_is_the_next_change_for_the_template() {
        let policies = policies(vec![
            SignaturePolicyEvent::DefaultSignaturePolicySeeded {
                schedule: vec![
                    entry(SEEDED, &[ES256]),
                    entry("2027-02-01T00:00:00Z", &[EdDSA]),
                    entry("2027-04-01T00:00:00Z", &[ES256]),
                ],
                seeded_at: instant(SEEDED),
            },
            created(
                "policy",
                &["diploma"],
                vec![entry(T1, &[ES256, MlDsa65]), entry(T2, &[MlDsa65])],
            ),
        ]);
        let next = |template_id, at| {
            policies
                .next(template_id, instant(at))
                .map(|next| (next.policy_id, next.entry.effective_from))
        };

        // Until its policy starts, the template follows the changes of the Default.
        assert_eq!(
            next(Some("diploma"), NOW),
            Some(("default".to_string(), instant("2027-02-01T00:00:00Z")))
        );
        assert_eq!(
            next(Some("diploma"), "2027-02-01T00:00:00Z"),
            Some(("policy".to_string(), instant(T1)))
        );
        assert_eq!(next(Some("diploma"), T1), Some(("policy".to_string(), instant(T2))));
        assert_eq!(next(Some("diploma"), T2), None);
        assert_eq!(
            next(Some("badge"), T1),
            Some(("default".to_string(), instant("2027-04-01T00:00:00Z")))
        );
    }

    fn key(id: &str, algorithm: JwsAlgorithm) -> EntryKey {
        EntryKey {
            id: id.to_string(),
            algorithm,
        }
    }

    fn naming(effective_from: &str, keys: &[EntryKey]) -> SigningEntry {
        SigningEntry {
            effective_from: instant(effective_from),
            keys: keys.to_vec(),
        }
    }

    fn updated(policy_id: &str, template_ids: &[&str], schedule: Vec<SigningEntry>) -> SignaturePolicyEvent {
        SignaturePolicyEvent::SignaturePolicyUpdated {
            policy_id: policy_id.to_string(),
            name: None,
            description: None,
            template_ids: template_ids.iter().map(ToString::to_string).collect(),
            schedule,
            modified_at: instant(NOW),
        }
    }

    fn replaced(key_id: &str, replacement_key_id: &str, effective_from: &str) -> SignaturePolicyEvent {
        SignaturePolicyEvent::SigningKeyReplaced {
            key_id: key_id.to_string(),
            replacement_key_id: replacement_key_id.to_string(),
            effective_from: instant(effective_from),
            replaced_at: instant(NOW),
        }
    }

    fn replace(replacement: EntryKey, effective_from: EffectiveFrom) -> SignaturePolicyCommand {
        SignaturePolicyCommand::ReplaceKey {
            key: entry_keys(&[ES256]).remove(0),
            replacement,
            effective_from,
            now: instant(NOW),
        }
    }

    #[test]
    fn replacing_a_key_from_now_adds_an_entry_to_every_policy_that_names_it() {
        let (old, new, ml_dsa) = (
            entry_keys(&[ES256]).remove(0),
            key("rotated", ES256),
            entry_keys(&[MlDsa65]).remove(0),
        );
        let dual = [old.clone(), ml_dsa.clone()];

        Framework::with(())
            .given(vec![
                seeded(),
                created(
                    "dual",
                    &["diploma"],
                    vec![naming(SEEDED, &dual), naming(T1, std::slice::from_ref(&old))],
                ),
                created("other", &["badge"], vec![entry(SEEDED, &[EdDSA])]),
            ])
            .when(replace(new.clone(), EffectiveFrom::Now))
            .then_expect_events(vec![
                updated(
                    DEFAULT_POLICY_ID,
                    &[],
                    vec![entry(SEEDED, &[ES256]), naming(NOW, std::slice::from_ref(&new))],
                ),
                updated(
                    "dual",
                    &["diploma"],
                    vec![
                        naming(SEEDED, &dual),
                        naming(NOW, &[new.clone(), ml_dsa]),
                        naming(T1, std::slice::from_ref(&new)),
                    ],
                ),
                replaced(&old.id, "rotated", NOW),
            ]);
    }

    #[test]
    fn a_scheduled_replacement_leaves_the_key_signing_until_then() {
        const BETWEEN: &str = "2027-04-01T00:00:00Z";
        let (old, new) = (entry_keys(&[ES256]).remove(0), key("rotated", ES256));

        Framework::with(())
            .given(vec![
                seeded(),
                created(
                    "policy",
                    &["diploma"],
                    vec![entry(SEEDED, &[ES256]), entry(T1, &[EdDSA]), entry(T2, &[ES256])],
                ),
            ])
            .when(replace(new.clone(), EffectiveFrom::At(instant(BETWEEN))))
            .then_expect_events(vec![
                updated(
                    DEFAULT_POLICY_ID,
                    &[],
                    vec![entry(SEEDED, &[ES256]), naming(BETWEEN, std::slice::from_ref(&new))],
                ),
                // What is in force then doesn't name the key, so only the later entry changes.
                updated(
                    "policy",
                    &["diploma"],
                    vec![
                        entry(SEEDED, &[ES256]),
                        entry(T1, &[EdDSA]),
                        naming(T2, std::slice::from_ref(&new)),
                    ],
                ),
                replaced(&old.id, "rotated", BETWEEN),
            ]);
    }

    #[test]
    fn a_key_no_entry_names_from_then_on_is_not_replaced() {
        Framework::with(())
            .given(vec![
                seeded(),
                updated(
                    DEFAULT_POLICY_ID,
                    &[],
                    vec![entry(SEEDED, &[ES256]), entry(SEEDED_LATER, &[EdDSA])],
                ),
            ])
            .when(replace(key("rotated", ES256), EffectiveFrom::Now))
            .then_expect_error(SignaturePolicyError::ReplacementRefused(vec![Finding::new(
                FindingType::ReplacementNotAllowed,
                format!(
                    "No Signature Policy names the key `built-in-es256` from {} on.",
                    instant(NOW)
                ),
            )
            .with_key("built-in-es256")
            .with_effective_from(instant(NOW))]));
    }

    #[test]
    fn a_replaced_key_is_retired_until_it_replaces_its_replacement() {
        let (old, new) = (entry_keys(&[ES256]).remove(0), key("rotated", ES256));
        let known = [known(), vec![new.clone()]].concat();
        let retired = policies(vec![
            seeded(),
            updated(
                DEFAULT_POLICY_ID,
                &[],
                vec![entry(SEEDED, &[ES256]), naming(T1, std::slice::from_ref(&new))],
            ),
            replaced(&old.id, "rotated", T1),
        ]);
        let plan = |policies: &SignaturePolicies, schedule: Vec<SigningEntryDraft>| {
            policies.plan(
                Target::Update {
                    policy_id: DEFAULT_POLICY_ID,
                },
                &draft(&[], schedule),
                instant(NOW),
                &known,
            )
        };
        let as_stored = vec![
            signing_at(instant(SEEDED), &[ES256]),
            SigningEntryDraft::at(instant(T1), &["rotated"]),
        ];

        // The key keeps signing where an entry names it, and that entry can be sent as it was read.
        assert_eq!(retired.retired_keys.keys().collect::<Vec<_>>(), [&old.id]);
        assert_eq!(
            plan(&retired, as_stored).unwrap().schedule,
            retired.policies[0].schedule
        );
        let refused = |schedule: Vec<SigningEntryDraft>| {
            let SignaturePolicyError::Refused(findings) = plan(&retired, schedule).unwrap_err() else {
                panic!("unexpected error");
            };
            findings
                .into_iter()
                .map(|finding| (finding.kind, finding.key_id, finding.effective_from))
                .collect::<Vec<_>>()
        };
        let retired_key = |effective_from: &str| {
            (
                FindingType::KeyRetired,
                Some("built-in-es256".to_string()),
                Some(instant(effective_from)),
            )
        };
        // A new entry doesn't name the key.
        assert_eq!(
            refused(vec![
                signing_at(instant(SEEDED), &[ES256]),
                SigningEntryDraft::at(instant(T1), &["rotated"]),
                signing_at(instant(T2), &[ES256]),
            ]),
            [retired_key(T2)]
        );
        // Leaving out the entry the replacement gave the policy would keep the key signing.
        assert_eq!(
            refused(vec![signing_at(instant(SEEDED), &[ES256])]),
            [retired_key(SEEDED)]
        );
        // Another key may sign from before the replacement on.
        assert!(plan(&retired, vec![signing_now(&[EdDSA])]).is_ok());

        let mut back = retired.clone();
        back.apply(replaced("rotated", &old.id, NOW));
        assert_eq!(back.retired_keys.keys().collect::<Vec<_>>(), ["rotated"]);
        assert!(plan(&back, vec![signing_at(instant(T2), &[ES256])]).is_ok());
    }

    #[test]
    fn refuses_a_replacement_that_cannot_be() {
        let old = entry_keys(&[ES256]).remove(0);
        let refused = |given: Vec<SignaturePolicyEvent>, command: SignaturePolicyCommand| {
            let SignaturePolicyCommand::ReplaceKey {
                key,
                replacement,
                effective_from,
                now,
            } = command
            else {
                panic!("not a replacement");
            };
            match policies(given).plan_replacement(&key, &replacement, effective_from, now) {
                Err(SignaturePolicyError::ReplacementRefused(findings)) => findings,
                other => panic!("expected a refusal, got {other:?}"),
            }
        };
        let kinds = |findings: &[Finding]| findings.iter().map(|finding| finding.kind).collect::<Vec<_>>();

        let itself = refused(vec![seeded()], replace(old.clone(), EffectiveFrom::Now));
        let other_algorithm = refused(vec![seeded()], replace(key("other", EdDSA), EffectiveFrom::Now));
        let past = refused(
            vec![seeded()],
            replace(key("rotated", ES256), EffectiveFrom::At(instant(SEEDED))),
        );
        // The entry in force started less than a minute ago.
        let too_close = refused(
            vec![
                seeded(),
                created("policy", &["diploma"], vec![entry("2027-01-10T11:59:30Z", &[ES256])]),
            ],
            replace(key("rotated", ES256), EffectiveFrom::Now),
        );

        assert_eq!(kinds(&itself), [FindingType::ReplacementNotAllowed]);
        assert_eq!(kinds(&other_algorithm), [FindingType::ReplacementNotAllowed]);
        assert_eq!(kinds(&past), [FindingType::EntryInPast]);
        assert_eq!(kinds(&too_close), [FindingType::EntriesTooClose]);
        assert_eq!(too_close[0].policy_id.as_deref(), Some("policy"));
        assert!(too_close[0].message.starts_with("In the Signature Policy `policy`: "));
    }

    #[test]
    fn a_key_is_used_as_the_entry_that_uses_it_most_tells() {
        let policies = policies(vec![
            seeded(),
            created(
                "policy",
                &["diploma"],
                vec![
                    entry(SEEDED, &[EdDSA]),
                    entry(SEEDED_LATER, &[ES256]),
                    entry(T1, &[MlDsa65]),
                ],
            ),
        ]);
        let usage = |algorithm| {
            let (usage, policy) = policies.usage(&entry_keys(&[algorithm])[0].id, instant(NOW));
            (usage, policy.map(|policy| policy.id.as_str()))
        };

        assert_eq!(usage(ES256), (KeyUsage::Signing, Some(DEFAULT_POLICY_ID)));
        assert_eq!(usage(EdDSA), (KeyUsage::Past, Some("policy")));
        assert_eq!(usage(MlDsa65), (KeyUsage::Scheduled, Some("policy")));
        assert_eq!(policies.usage("unknown", instant(NOW)), (KeyUsage::Unused, None));
    }

    #[test]
    fn a_new_entry_names_only_keys_that_exist() {
        let deleted = key("deleted", ES256);
        let policies = policies(vec![
            seeded(),
            created(
                "policy",
                &["diploma"],
                vec![
                    naming(SEEDED, std::slice::from_ref(&deleted)),
                    entry(SEEDED_LATER, &[EdDSA]),
                ],
            ),
        ]);
        let plan = |schedule: Vec<SigningEntryDraft>| {
            policies.plan(
                Target::Update { policy_id: "policy" },
                &draft(&["diploma"], schedule),
                instant(NOW),
                &known(),
            )
        };

        // An entry of the past that names a key deleted since can be sent as it was read.
        let as_read = plan(vec![
            SigningEntryDraft::at(instant(SEEDED), &["deleted"]),
            signing_at(instant(SEEDED_LATER), &[EdDSA]),
        ]);
        let again = plan(vec![SigningEntryDraft::at(instant(T1), &["deleted"])]);

        assert_eq!(as_read.unwrap().schedule, policies.policies["policy"].schedule);
        assert_eq!(refusals(again.unwrap_err()), [FindingType::KeyNotFound]);
    }
}
