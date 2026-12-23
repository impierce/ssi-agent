//! The three jobs of the policy engine: resolve the keys and algorithms in force, validate a drafted policy, and
//! summarise what each template is signed with, now and next. Everything a caller sees of policies is computed here.

use crate::policy::finding::{messages, Finding, FindingType};
use crate::policy::keys::{kms_key, signing_keys, SigningKey};
use crate::policy::ports::{is_built_in_key, TemplateInfo, TemplateLogo, TemplateStatus};
use crate::policy::schedule::{self, EffectiveFrom, EntryKey, ScheduleEntry, ScheduleEntryDraft, SigningEntry};
use crate::policy::signature::{
    aggregate::{
        ResolvedEntry, SignaturePolicies, SignaturePolicy, Target, Unsignable, DEFAULT_POLICY_ID, DEFAULT_POLICY_NAME,
    },
    command::{SignaturePolicyCommand, SignaturePolicyDraft, ValidateSignaturePolicy},
    error::SignaturePolicyError,
    views::{SignaturePoliciesView, GET_OPERATION},
};
use crate::policy::verification::{
    aggregate::VerificationPolicy, command::VerificationPolicyCommand, error::VerificationPolicyError,
};
use crate::state::{all_keys, KmsState};
use agent_shared::algorithm_policies::{
    AlgorithmPolicies, CredentialSigningKey, PoliciesUnavailable, SigningKeyMethod,
};
use agent_shared::config::SupportedDidMethod;
use agent_shared::handlers::{
    authorize_command, command_handler, public_query_handler, query_handler, CommandHandlerError, QueryHandlerError,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cqrs_es::{persist::PersistenceError, AggregateError};
use identity_kit::jose::JwsAlgorithm;
use indexmap::IndexMap;
use shared_kernel::authorization::{
    AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller, QueryOperation,
};
use std::collections::HashSet;
use std::sync::Arc;
use thiserror::Error;
use tracing::info;
use uuid::Uuid;

/// How often a save is tried again when another save of the policies was stored in between.
const SAVE_ATTEMPTS: usize = 3;

/// Why a policy could not be read or saved.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    #[error("No Signature Policy `{0}` exists")]
    NotFound(String),
    #[error("The Default Signature Policy can't be deleted")]
    DefaultNotDeletable,
    #[error("No key `{0}` exists")]
    KeyNotFound(String),
    /// The key isn't replaced, for every reason listed.
    #[error("The key can't be replaced: {}", messages(.0))]
    ReplacementRefused(Vec<Finding>),
    /// The policy isn't saved, for every reason listed.
    #[error("The policy is refused: {}", messages(.0))]
    Refused(Vec<Finding>),
    /// The policy isn't deleted, for every reason listed.
    #[error("The policy can't be deleted: {}", messages(.0))]
    DeletionRefused(Vec<Finding>),
    /// The policies aren't seeded yet.
    #[error("The policies of this instance don't exist yet")]
    NotSeeded,
    #[error(transparent)]
    SignaturePolicies(AggregateError<SignaturePolicyError>),
    #[error(transparent)]
    VerificationPolicy(AggregateError<VerificationPolicyError>),
}

impl From<QueryHandlerError> for PolicyError {
    fn from(error: QueryHandlerError) -> Self {
        match error {
            QueryHandlerError::Authorization(error) => Self::Authorization(error),
            QueryHandlerError::Persistence(error) => Self::Persistence(error),
        }
    }
}

impl From<CommandHandlerError<SignaturePolicyError>> for PolicyError {
    fn from(error: CommandHandlerError<SignaturePolicyError>) -> Self {
        match error {
            CommandHandlerError::Authorization(error) => Self::Authorization(error),
            CommandHandlerError::Aggregate(AggregateError::UserError(error)) => match error {
                SignaturePolicyError::NotFound(policy_id) => Self::NotFound(policy_id),
                SignaturePolicyError::DefaultNotDeletable => Self::DefaultNotDeletable,
                SignaturePolicyError::Refused(findings) => Self::Refused(findings),
                SignaturePolicyError::DeletionRefused(findings) => Self::DeletionRefused(findings),
                SignaturePolicyError::ReplacementRefused(findings) => Self::ReplacementRefused(findings),
                error @ SignaturePolicyError::AlreadyExists(_) => {
                    Self::SignaturePolicies(AggregateError::UserError(error))
                }
            },
            CommandHandlerError::Aggregate(error) => Self::SignaturePolicies(error),
        }
    }
}

impl From<CommandHandlerError<VerificationPolicyError>> for PolicyError {
    fn from(error: CommandHandlerError<VerificationPolicyError>) -> Self {
        match error {
            CommandHandlerError::Authorization(error) => Self::Authorization(error),
            CommandHandlerError::Aggregate(AggregateError::UserError(error)) => match error {
                VerificationPolicyError::NotSeeded => Self::NotSeeded,
                VerificationPolicyError::Refused(findings) => Self::Refused(findings),
            },
            CommandHandlerError::Aggregate(error) => Self::VerificationPolicy(error),
        }
    }
}

/// A Signature Policy as a caller sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePolicyReport {
    pub id: String,
    pub is_default: bool,
    /// The given name, or a generated one that describes what is in force.
    pub name: String,
    pub has_generated_name: bool,
    pub description: Option<String>,
    /// The templates the policy names that the caller can read. Deleted templates are left out.
    pub template_ids: Vec<String>,
    /// How many templates the policy names that the caller can't read.
    pub hidden_template_count: usize,
    pub schedule: Vec<SigningEntry>,
    /// What needs attention about the policy as it is stored, at the moment it is read.
    pub warnings: Vec<Finding>,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

/// What the credentials of a template are signed with, now and next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateSigning {
    pub template_id: String,
    pub template_title: String,
    pub template_logo: Option<TemplateLogo>,
    pub template_status: TemplateStatus,
    pub current: ResolvedEntry,
    pub next: Option<ResolvedEntry>,
}

/// What a Signature Policy means for the templates it decides for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySummary {
    /// The templates the caller can read.
    pub templates: Vec<TemplateSigning>,
    /// How many templates the policy decides for that the caller can't read.
    pub hidden_template_count: usize,
    pub warnings: Vec<Finding>,
}

/// The outcome of validating a drafted Signature Policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validation {
    /// Why saving the draft is refused. Empty when it is allowed.
    pub errors: Vec<Finding>,
    pub warnings: Vec<Finding>,
    /// The summary of the policy as the draft makes it.
    pub summary: PolicySummary,
    /// The name the policy as the draft makes it is shown with when it has none of its own.
    pub suggested_name: String,
}

/// What every template the caller can read is signed with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateSchedules {
    pub templates: Vec<TemplateSigning>,
    /// How many templates exist that the caller can't read.
    pub hidden_template_count: usize,
}

/// What replacing a key in the Signature Policies changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReplacement {
    /// From when the replacement signs instead.
    pub effective_from: DateTime<Utc>,
    /// The policies with an entry that names the replacement from then on.
    pub policy_ids: Vec<String>,
}

/// What a caller sees of the world around the policies, at one moment.
struct Facts {
    now: DateTime<Utc>,
    /// Every template that isn't deleted, by ID.
    templates: IndexMap<String, TemplateInfo>,
    /// The templates the caller can read.
    readable: HashSet<String>,
    did_method: SupportedDidMethod,
    /// Every key a policy can name, by ID.
    keys: IndexMap<String, SigningKey>,
}

impl Facts {
    async fn gather(state: &KmsState, caller: &Caller) -> Result<Self, PolicyError> {
        let templates: IndexMap<String, TemplateInfo> = state
            .policy
            .templates
            .templates()
            .await?
            .into_iter()
            .map(|template| (template.id.clone(), template))
            .collect();

        let mut readable = HashSet::new();
        for template_id in templates.keys() {
            let request = AuthorizationRequest {
                caller: caller.clone(),
                operation: AuthorizationOperation::Query {
                    resource_id: Some(template_id.clone()),
                    operation_name: state.policy.templates.read_operation(),
                },
            };
            if state.authorization_checker.is_authorized(&request).await.is_ok() {
                readable.insert(template_id.clone());
            }
        }

        Ok(Self {
            now: schedule::whole_seconds((state.policy.clock)()),
            templates,
            readable,
            did_method: state.policy.readiness.issuing_did_method(),
            keys: signing_keys(state).await?,
        })
    }

    fn exists(&self, template_id: &str) -> bool {
        self.templates.contains_key(template_id)
    }

    fn all_templates(&self) -> Vec<TemplateInfo> {
        self.templates.values().cloned().collect()
    }

    /// The keys that exist, as an entry names them.
    fn entry_keys(&self) -> Vec<EntryKey> {
        self.keys.values().map(SigningKey::entry_key).collect()
    }

    /// `key` as messages tell it.
    fn described(&self, key: &EntryKey) -> String {
        self.keys
            .get(&key.id)
            .map_or_else(|| format!("The key `{}`", key.id), SigningKey::described)
    }

    fn is_readable(&self, template_id: &str) -> bool {
        self.readable.contains(template_id)
    }

    /// The templates of `policy` that exist and the caller can read, and how many exist that the caller can't.
    fn templates_of<'a>(&'a self, policy: &'a SignaturePolicy) -> (Vec<&'a TemplateInfo>, usize) {
        let existing: Vec<&TemplateInfo> = policy
            .template_ids
            .iter()
            .filter_map(|template_id| self.templates.get(template_id))
            .collect();
        let hidden = existing
            .iter()
            .filter(|template| !self.is_readable(&template.id))
            .count();
        let visible = existing
            .into_iter()
            .filter(|template| self.is_readable(&template.id))
            .collect();
        (visible, hidden)
    }

    /// Why the keys of `entry` can't sign together for the issuing DID, by key. Empty when they can.
    fn obstacles_of<'a>(&self, entry: &'a SigningEntry) -> Vec<(&'a EntryKey, String)> {
        // Both signatures of a dual-signed credential come from the same issuer DID, and these methods have one DID
        // per key.
        if entry.keys.len() > 1 && self.did_method != SupportedDidMethod::Web {
            return entry
                .keys
                .iter()
                .map(|key| {
                    (
                        key,
                        format!(
                            "A `{}` DID has one key, so it can't sign a credential with two keys",
                            self.did_method
                        ),
                    )
                })
                .collect();
        }
        entry
            .keys
            .iter()
            .filter_map(|key| match self.keys.get(&key.id) {
                Some(known) => Some((key, known.obstacle.clone()?)),
                None => Some((key, "It no longer exists".to_string())),
            })
            .collect()
    }
}

/// Takes the template out of every finding about a template the caller can't read. Findings that read the same
/// after that are told once.
fn told(findings: Vec<Finding>, facts: &Facts) -> Vec<Finding> {
    let mut told: Vec<Finding> = Vec::new();
    for finding in redact(findings, facts) {
        if !told.contains(&finding) {
            told.push(finding);
        }
    }
    told
}

fn label(entry: &SigningEntry) -> String {
    entry
        .keys
        .iter()
        .map(|key| key.algorithm.as_str())
        .collect::<Vec<_>>()
        .join(" + ")
}

/// A name that describes what is in force for `policy` now, such as "ES256 → ML-DSA-65 for Diploma". The Default is
/// always called by its own name.
fn generated_name(policy: &SignaturePolicy, facts: &Facts) -> String {
    if policy.is_default() {
        return DEFAULT_POLICY_NAME.to_string();
    }

    let current = schedule::entry_at(&policy.schedule, facts.now);
    let next = schedule::next_after(&policy.schedule, facts.now);
    let algorithms = match (current, next) {
        // Another key of the same algorithms changes nothing a name tells.
        (Some(current), Some(next)) if label(current) != label(next) => {
            format!("{} → {}", label(current), label(next))
        }
        (Some(current), Some(_)) => label(current),
        (Some(entry), None) | (None, Some(entry)) => label(entry),
        (None, None) => "No key".to_string(),
    };

    let (visible, hidden) = facts.templates_of(policy);
    let templates = match (visible.as_slice(), hidden) {
        ([template], 0) => template.title.clone(),
        (visible, hidden) => match visible.len() + hidden {
            0 => "no templates".to_string(),
            1 => "1 template".to_string(),
            count => format!("{count} templates"),
        },
    };

    format!("{algorithms} for {templates}")
}

/// `policy` as the caller sees it, with the `warnings` about it.
fn report(policy: &SignaturePolicy, facts: &Facts, warnings: Vec<Finding>) -> SignaturePolicyReport {
    let (visible, hidden_template_count) = facts.templates_of(policy);
    let (name, has_generated_name) = match &policy.name {
        Some(name) if !policy.is_default() => (name.clone(), false),
        _ => (generated_name(policy, facts), !policy.is_default()),
    };

    SignaturePolicyReport {
        id: policy.id.clone(),
        is_default: policy.is_default(),
        name,
        has_generated_name,
        description: policy.description.clone(),
        template_ids: visible.into_iter().map(|template| template.id.clone()).collect(),
        hidden_template_count,
        schedule: policy.schedule.clone(),
        warnings,
        created_at: policy.created_at,
        modified_at: policy.modified_at,
    }
}

fn template_signing(
    policies: &SignaturePolicies,
    template: &TemplateInfo,
    now: DateTime<Utc>,
) -> Option<TemplateSigning> {
    Some(TemplateSigning {
        template_id: template.id.clone(),
        template_title: template.title.clone(),
        template_logo: template.logo.clone(),
        template_status: template.status,
        current: policies.resolve(Some(&template.id), now)?,
        next: policies.next(Some(&template.id), now),
    })
}

/// The entries of `policies` that decide, now or later, for a template whose credentials their keys can't sign.
/// Worked out once for all policies of a request.
fn unsignable(policies: &SignaturePolicies, facts: &Facts) -> Vec<Unsignable> {
    policies.unsignable(&facts.all_templates(), facts.now)
}

/// The warnings about `policy`, one of `policies`: what doesn't refuse saving but needs attention. `unsignable` is
/// what [`unsignable`] tells of `policies`.
fn warnings(
    policies: &SignaturePolicies,
    policy: &SignaturePolicy,
    facts: &Facts,
    unsignable: &[Unsignable],
) -> Vec<Finding> {
    let mut warnings = Vec::new();
    let in_force = schedule::entry_at(&policy.schedule, facts.now);

    for entry in policy
        .schedule
        .iter()
        .filter(|entry| entry.effective_from > facts.now || Some(*entry) == in_force)
    {
        for (key, obstacle) in facts.obstacles_of(entry) {
            let described = facts.described(key);
            let message = if entry.effective_from > facts.now {
                format!(
                    "{described} can't sign yet: {obstacle}. It signs from {}.",
                    entry.effective_from
                )
            } else {
                format!("{described} can't sign: {obstacle}. Credentials of the affected templates aren't issued.")
            };
            warnings.push(
                Finding::new(FindingType::KeyNotReady, message)
                    .with_key(&key.id)
                    .with_algorithm(key.algorithm.as_str())
                    .with_effective_from(entry.effective_from),
            );
        }
    }

    for unsignable in unsignable
        .iter()
        .filter(|unsignable| unsignable.resolved.policy_id == policy.id && facts.is_readable(&unsignable.template_id))
    {
        let effective_from = unsignable.resolved.entry.effective_from;
        let message = if effective_from > facts.now {
            format!("{}. From {effective_from}, they aren't issued.", unsignable.reason)
        } else {
            format!("{}. They aren't issued.", unsignable.reason)
        };
        warnings.push(unsignable.finding(message));
    }

    if facts.did_method != SupportedDidMethod::Web {
        for entry in policy.schedule.iter().filter(|entry| entry.effective_from > facts.now) {
            // What signed for the templates of this policy just before the entry starts.
            let just_before = entry.effective_from - Duration::seconds(1);
            let before = schedule::entry_at(&policy.schedule, just_before)
                .or_else(|| schedule::entry_at(&policies.default_policy()?.schedule, just_before));
            if before.is_some_and(|before| before.keys != entry.keys) {
                warnings.push(
                    Finding::new(
                        FindingType::DidChangesWithKey,
                        format!(
                            "The issuing DID method is `{}`: changing the key changes your issuer DID.",
                            facts.did_method
                        ),
                    )
                    .with_effective_from(entry.effective_from),
                );
            }
        }
    }

    if !policy.is_default() {
        let (visible, hidden) = facts.templates_of(policy);
        if visible.is_empty() && hidden == 0 {
            warnings.push(Finding::new(
                FindingType::CoversNoTemplates,
                "The policy covers no templates.",
            ));
        }
        for template in visible {
            if template.status == TemplateStatus::Archived {
                warnings.push(
                    Finding::new(
                        FindingType::TemplateArchived,
                        format!("The template `{}` is archived.", template.title),
                    )
                    .with_template(&template.id),
                );
            }
        }
    }

    warnings
}

/// The summary of `policy`, one of `policies`, with the `warnings` about it. The Default decides for every template
/// that resolves to it now.
fn summary(
    policies: &SignaturePolicies,
    policy: &SignaturePolicy,
    facts: &Facts,
    warnings: Vec<Finding>,
) -> PolicySummary {
    let decided: Vec<&TemplateInfo> = if policy.is_default() {
        facts
            .templates
            .values()
            .filter(|template| {
                policies
                    .resolve(Some(&template.id), facts.now)
                    .is_some_and(|resolved| resolved.policy_id == DEFAULT_POLICY_ID)
            })
            .collect()
    } else {
        policy
            .template_ids
            .iter()
            .filter_map(|template_id| facts.templates.get(template_id))
            .collect()
    };

    PolicySummary {
        templates: decided
            .iter()
            .filter(|template| facts.is_readable(&template.id))
            .filter_map(|template| template_signing(policies, template, facts.now))
            .collect(),
        hidden_template_count: decided
            .iter()
            .filter(|template| !facts.is_readable(&template.id))
            .count(),
        warnings,
    }
}

/// Takes the template out of every finding about a template the caller can't read.
fn redact(findings: Vec<Finding>, facts: &Facts) -> Vec<Finding> {
    findings
        .into_iter()
        .map(|finding| match &finding.template_id {
            Some(template_id) if !facts.is_readable(template_id) => Finding {
                message: match &finding.policy_id {
                    Some(policy_id) => {
                        format!("A template you can't see is already named by the Signature Policy `{policy_id}`.")
                    }
                    None => "This concerns a template you can't see.".to_string(),
                },
                template_id: None,
                ..finding
            },
            _ => finding,
        })
        .collect()
}

/// A draft checked against everything known, and the policy it makes.
struct Evaluation {
    errors: Vec<Finding>,
    /// The draft with the templates as they are stored: those the caller named, and those the policy names that the
    /// caller can't read.
    draft: SignaturePolicyDraft,
    /// The policy as the draft makes it, also when saving it is refused, as far as it can be told.
    policy: SignaturePolicy,
}

/// The templates a drafted policy names once saved: those the caller named and may name, and those the stored policy
/// names that the caller can't read. Why a named template is refused is added to `errors`.
fn named_templates(
    policies: &SignaturePolicies,
    policy_id: &str,
    stored: Option<&SignaturePolicy>,
    draft: &SignaturePolicyDraft,
    facts: &Facts,
    errors: &mut Vec<Finding>,
) -> Vec<String> {
    let mut template_ids: Vec<String> = Vec::new();
    let stored_ids = stored.map_or(&[][..], |stored| stored.template_ids.as_slice());
    for template_id in &draft.template_ids {
        if template_ids.contains(template_id) {
            continue;
        }
        match facts
            .templates
            .get(template_id)
            .filter(|_| facts.is_readable(template_id))
        {
            Some(template) if template.status == TemplateStatus::Archived && !stored_ids.contains(template_id) => {
                errors.push(
                    Finding::new(
                        FindingType::TemplateNotNameable,
                        format!("The template `{}` is archived and can't be named.", template.title),
                    )
                    .with_template(template_id),
                );
            }
            Some(_) => template_ids.push(template_id.clone()),
            // A template the caller can't read is not told apart from one that doesn't exist, unless another
            // policy names it: then saving is refused as a Policy Conflict.
            None => match policies
                .policy_naming(template_id)
                .filter(|other| other.id != policy_id)
            {
                Some(other) if facts.exists(template_id) => errors.push(
                    Finding::new(
                        FindingType::PolicyConflict,
                        format!(
                            "A template you can't see is already named by the Signature Policy `{}`.",
                            other.id
                        ),
                    )
                    .with_policy(&other.id),
                ),
                _ => errors.push(
                    Finding::new(
                        FindingType::TemplateNotFound,
                        format!("No template `{template_id}` exists."),
                    )
                    .with_template(template_id),
                ),
            },
        }
    }
    // The caller can't remove what they can't see.
    template_ids.extend(
        stored_ids
            .iter()
            .filter(|template_id| facts.exists(template_id) && !facts.is_readable(template_id))
            .cloned(),
    );
    template_ids
}

fn evaluate(
    policies: &SignaturePolicies,
    target: Target<'_>,
    draft: &SignaturePolicyDraft,
    facts: &Facts,
) -> Result<Evaluation, PolicyError> {
    let (policy_id, stored) = match target {
        Target::Create { policy_id } => (policy_id, None),
        Target::Update { policy_id } => (
            policy_id,
            Some(
                policies
                    .policies
                    .get(policy_id)
                    .ok_or_else(|| PolicyError::NotFound(policy_id.to_string()))?,
            ),
        ),
    };
    let is_default = policy_id == DEFAULT_POLICY_ID;
    let mut errors = Vec::new();

    let template_ids = if is_default {
        Vec::new()
    } else {
        named_templates(policies, policy_id, stored, draft, facts, &mut errors)
    };

    let draft = SignaturePolicyDraft {
        template_ids,
        ..draft.clone()
    };

    let keys = facts.entry_keys();
    let planned = match policies.plan(target, &draft, facts.now, &keys) {
        Ok(policy) => Some(policy),
        Err(SignaturePolicyError::Refused(findings)) => {
            errors.extend(redact(findings, facts));
            None
        }
        Err(error) => return Err(CommandHandlerError::Aggregate(AggregateError::UserError(error)).into()),
    };

    let stored_schedule = stored.map_or(&[][..], |stored| stored.schedule.as_slice());
    // The Schedule is told even when the draft is refused for another reason, so that every finding is reported.
    let schedule = policies
        .plan_schedule(stored_schedule, &draft.schedule, facts.now, &keys)
        .ok();
    for entry in schedule
        .iter()
        .flatten()
        .filter(|entry| !stored_schedule.contains(entry))
    {
        if entry.effective_from > facts.now {
            continue;
        }
        for (key, obstacle) in facts.obstacles_of(entry) {
            errors.push(
                Finding::new(
                    FindingType::KeyNotReady,
                    format!("{} can't sign from now: {obstacle}.", facts.described(key)),
                )
                .with_key(&key.id)
                .with_algorithm(key.algorithm.as_str())
                .with_effective_from(entry.effective_from),
            );
        }
    }

    let policy = planned.unwrap_or_else(|| SignaturePolicy {
        id: policy_id.to_string(),
        name: draft.name.clone().filter(|_| !is_default),
        description: draft.description.clone(),
        template_ids: draft.template_ids.clone(),
        schedule: schedule.unwrap_or_else(|| stored_schedule.to_vec()),
        created_at: stored.map_or(facts.now, |stored| stored.created_at),
        modified_at: facts.now,
    });

    errors.extend(told(
        policies.format_refusals(
            &policies.clone().with(policy.clone()),
            policy_id,
            &facts.all_templates(),
            facts.now,
        ),
        facts,
    ));

    Ok(Evaluation { errors, draft, policy })
}

pub(crate) async fn load_signature_policies(state: &KmsState) -> Result<SignaturePolicies, PersistenceError> {
    Ok(
        public_query_handler(SignaturePolicies::ID, &state.query.signature_policies)
            .await?
            .unwrap_or_default(),
    )
}

async fn load_verification_policy(state: &KmsState) -> Result<VerificationPolicy, PersistenceError> {
    Ok(
        public_query_handler(VerificationPolicy::ID, &state.query.verification_policy)
            .await?
            .unwrap_or_default(),
    )
}

/// How to tell `caller` of the Signature Policy `policy`: by its name, or its ID when it has none, to who may read
/// it, and as a policy without a name to anyone else.
pub(crate) async fn told_as(state: &KmsState, caller: &Caller, policy: &SignaturePolicy) -> String {
    match authorize_query(state, caller, GET_OPERATION, Some(&policy.id)).await {
        Ok(()) => format!(
            "the Signature Policy `{}`",
            policy.name.as_deref().unwrap_or(&policy.id)
        ),
        Err(_) => "a Signature Policy".to_string(),
    }
}

async fn authorize_query(
    state: &KmsState,
    caller: &Caller,
    operation_name: &'static str,
    resource_id: Option<&str>,
) -> Result<(), PolicyError> {
    let request = AuthorizationRequest {
        caller: caller.clone(),
        operation: AuthorizationOperation::Query {
            resource_id: resource_id.map(str::to_owned),
            operation_name,
        },
    };
    state
        .authorization_checker
        .is_authorized(&request)
        .await
        .map_err(PolicyError::Authorization)
}

/// Creates the Default Signature Policy and the Default Verification Policy with their first entries, from this
/// moment, unless they exist.
///
/// # Errors
///
/// Fails when the policies can't be loaded or stored.
pub async fn seed_policies(state: &KmsState) -> Result<(), PolicyError> {
    let now = (state.policy.clock)();

    if load_signature_policies(state).await?.default_policy().is_none() {
        command_handler(
            state.authorization_checker.clone(),
            Caller::Internal,
            SignaturePolicies::ID,
            &state.command.signature_policies,
            SignaturePolicyCommand::SeedDefaultPolicy { now },
        )
        .await?;
        info!("Default Signature Policy seeded");
    }

    if load_verification_policy(state).await?.schedule.is_empty() {
        command_handler(
            state.authorization_checker.clone(),
            Caller::Internal,
            VerificationPolicy::ID,
            &state.command.verification_policy,
            VerificationPolicyCommand::SeedPolicy { now },
        )
        .await?;
        info!("Default Verification Policy seeded");
    }

    Ok(())
}

/// Every Signature Policy, the Default first.
///
/// # Errors
///
/// Fails when the caller isn't authorized or the policies can't be loaded.
pub async fn get_signature_policies(
    state: &KmsState,
    caller: Caller,
) -> Result<Vec<SignaturePolicyReport>, PolicyError> {
    let policies = query_handler(
        state.authorization_checker.clone(),
        caller.clone(),
        SignaturePolicies::ID,
        None,
        &state.query.signature_policies,
    )
    .await?
    .unwrap_or_default();
    let facts = Facts::gather(state, &caller).await?;
    let unsignable = unsignable(&policies, &facts);

    Ok(policies
        .policies
        .values()
        .map(|policy| report(policy, &facts, warnings(&policies, policy, &facts, &unsignable)))
        .collect())
}

/// One Signature Policy with its summary.
///
/// # Errors
///
/// Fails when the caller isn't authorized, the policy doesn't exist, or the policies can't be loaded.
pub async fn get_signature_policy(
    state: &KmsState,
    caller: Caller,
    policy_id: &str,
) -> Result<(SignaturePolicyReport, PolicySummary), PolicyError> {
    authorize_query(state, &caller, GET_OPERATION, Some(policy_id)).await?;

    let policies = load_signature_policies(state).await?;
    let policy = policies
        .policies
        .get(policy_id)
        .ok_or_else(|| PolicyError::NotFound(policy_id.to_string()))?;
    let facts = Facts::gather(state, &caller).await?;

    let warnings = warnings(&policies, policy, &facts, &unsignable(&policies, &facts));

    Ok((
        report(policy, &facts, warnings.clone()),
        summary(&policies, policy, &facts, warnings),
    ))
}

/// Checks a drafted Signature Policy without storing anything: the draft of a new policy, or with `policy_id` the
/// changes to that policy. Allowed to whoever may save what is validated: create a policy, or with `policy_id` update
/// one.
///
/// # Errors
///
/// Fails when the caller isn't authorized, the policy to change doesn't exist, or the policies can't be loaded. What
/// is wrong with the draft is not a failure: it is returned.
pub async fn validate_signature_policy(
    state: &KmsState,
    caller: Caller,
    policy_id: Option<&str>,
    draft: &SignaturePolicyDraft,
) -> Result<Validation, PolicyError> {
    let operation = match policy_id {
        Some(_) => ValidateSignaturePolicy::AsUpdate,
        None => ValidateSignaturePolicy::AsCreate,
    };
    authorize_command(
        state.authorization_checker.as_ref(),
        caller.clone(),
        SignaturePolicies::ID,
        &operation,
    )
    .await
    .map_err(PolicyError::Authorization)?;

    let policies = load_signature_policies(state).await?;
    let facts = Facts::gather(state, &caller).await?;
    let new_policy_id = Uuid::new_v4().to_string();
    let target = match policy_id {
        Some(policy_id) => Target::Update { policy_id },
        None => Target::Create {
            policy_id: &new_policy_id,
        },
    };

    let evaluation = evaluate(&policies, target, draft, &facts)?;
    let policies = policies.with(evaluation.policy.clone());
    let warnings = warnings(&policies, &evaluation.policy, &facts, &unsignable(&policies, &facts));
    let summary = summary(&policies, &evaluation.policy, &facts, warnings);

    Ok(Validation {
        errors: evaluation.errors,
        warnings: summary.warnings.clone(),
        summary,
        suggested_name: generated_name(&evaluation.policy, &facts),
    })
}

/// Saves a drafted Signature Policy, with one save at a time in this process, and again when another instance saved
/// in between: the draft is evaluated against the policies as they are then.
async fn save_signature_policy(
    state: &KmsState,
    caller: Caller,
    policy_id: &str,
    create: bool,
    draft: &SignaturePolicyDraft,
) -> Result<SignaturePolicyReport, PolicyError> {
    let _saving = state.policy_saves.lock().await;

    let mut attempt = 1;
    loop {
        let policies = load_signature_policies(state).await?;
        let facts = Facts::gather(state, &caller).await?;
        let target = if create {
            Target::Create { policy_id }
        } else {
            Target::Update { policy_id }
        };

        // Authorized before the draft is evaluated, so that a caller who may not save learns nothing from it.
        let command = |draft, now| {
            if create {
                SignaturePolicyCommand::CreatePolicy {
                    policy_id: policy_id.to_string(),
                    draft,
                    now,
                    templates: facts.all_templates(),
                    keys: facts.entry_keys(),
                }
            } else {
                SignaturePolicyCommand::UpdatePolicy {
                    policy_id: policy_id.to_string(),
                    draft,
                    now,
                    templates: facts.all_templates(),
                    keys: facts.entry_keys(),
                }
            }
        };
        authorize_command(
            state.authorization_checker.as_ref(),
            caller.clone(),
            SignaturePolicies::ID,
            &command(SignaturePolicyDraft::default(), facts.now),
        )
        .await
        .map_err(PolicyError::Authorization)?;

        let evaluation = evaluate(&policies, target, draft, &facts)?;
        if !evaluation.errors.is_empty() {
            return Err(PolicyError::Refused(evaluation.errors));
        }

        let result = command_handler(
            state.authorization_checker.clone(),
            caller.clone(),
            SignaturePolicies::ID,
            &state.command.signature_policies,
            command(evaluation.draft, facts.now),
        )
        .await;
        match result {
            Ok(()) => break,
            Err(CommandHandlerError::Aggregate(AggregateError::AggregateConflict)) if attempt < SAVE_ATTEMPTS => {
                attempt += 1;
            }
            Err(CommandHandlerError::Aggregate(AggregateError::UserError(SignaturePolicyError::Refused(findings)))) => {
                return Err(PolicyError::Refused(told(findings, &facts)));
            }
            Err(error) => return Err(error.into()),
        }
    }

    let policies = load_signature_policies(state).await?;
    let policy = policies
        .policies
        .get(policy_id)
        .ok_or_else(|| PolicyError::NotFound(policy_id.to_string()))?;
    let facts = Facts::gather(state, &caller).await?;
    let warnings = warnings(&policies, policy, &facts, &unsignable(&policies, &facts));
    Ok(report(policy, &facts, warnings))
}

/// Creates a Signature Policy for templates.
///
/// # Errors
///
/// Fails when the caller isn't authorized, with [`PolicyError::Refused`] and every reason when the draft is refused,
/// or when the policies can't be loaded or stored.
pub async fn create_signature_policy(
    state: &KmsState,
    caller: Caller,
    draft: &SignaturePolicyDraft,
) -> Result<SignaturePolicyReport, PolicyError> {
    save_signature_policy(state, caller, &Uuid::new_v4().to_string(), true, draft).await
}

/// Changes a Signature Policy; `default` names the Default.
///
/// # Errors
///
/// Fails when the caller isn't authorized, the policy doesn't exist, with [`PolicyError::Refused`] and every reason
/// when the draft is refused, or when the policies can't be loaded or stored.
pub async fn update_signature_policy(
    state: &KmsState,
    caller: Caller,
    policy_id: &str,
    draft: &SignaturePolicyDraft,
) -> Result<SignaturePolicyReport, PolicyError> {
    save_signature_policy(state, caller, policy_id, false, draft).await
}

/// Deletes a Signature Policy. Its templates follow the Default from then on.
///
/// # Errors
///
/// Fails when the caller isn't authorized, the policy doesn't exist or is the Default, with
/// [`PolicyError::DeletionRefused`] when the Default can't sign the credentials of a template of the policy, or when
/// the policies can't be loaded or stored.
pub async fn delete_signature_policy(state: &KmsState, caller: Caller, policy_id: &str) -> Result<(), PolicyError> {
    let _saving = state.policy_saves.lock().await;

    let command = |now, templates| SignaturePolicyCommand::DeletePolicy {
        policy_id: policy_id.to_string(),
        now,
        templates,
    };
    // Authorized before the templates are looked at, so that a caller who may not delete learns nothing from them.
    authorize_command(
        state.authorization_checker.as_ref(),
        caller.clone(),
        SignaturePolicies::ID,
        &command((state.policy.clock)(), Vec::new()),
    )
    .await
    .map_err(PolicyError::Authorization)?;

    let facts = Facts::gather(state, &caller).await?;
    let result = command_handler(
        state.authorization_checker.clone(),
        caller,
        SignaturePolicies::ID,
        &state.command.signature_policies,
        command(facts.now, facts.all_templates()),
    )
    .await;
    match result {
        Err(CommandHandlerError::Aggregate(AggregateError::UserError(SignaturePolicyError::DeletionRefused(
            findings,
        )))) => Err(PolicyError::DeletionRefused(told(findings, &facts))),
        result => Ok(result?),
    }
}

/// What every template the caller can read is signed with, now and next, and the policy each entry comes from.
/// Allowed to whoever may list Signature Policies.
///
/// # Errors
///
/// Fails when the caller isn't authorized or the policies can't be loaded.
pub async fn get_template_signing_schedules(
    state: &KmsState,
    caller: Caller,
) -> Result<TemplateSchedules, PolicyError> {
    authorize_query(state, &caller, SignaturePoliciesView::OPERATION_NAME, None).await?;

    let policies = load_signature_policies(state).await?;
    let facts = Facts::gather(state, &caller).await?;

    Ok(TemplateSchedules {
        templates: facts
            .templates
            .values()
            .filter(|template| facts.is_readable(&template.id))
            .filter_map(|template| template_signing(&policies, template, facts.now))
            .collect(),
        hidden_template_count: facts.templates.len() - facts.readable.len(),
    })
}

/// Replaces the key `key_id` by `replacement_key_id`, a key of its algorithm, in every Signature Policy: from
/// `effective_from` on, the entries that name the key name the replacement instead. Until then the key keeps signing.
/// From the moment of saving the key is retired: no new entry can name it.
///
/// # Errors
///
/// Fails when the caller isn't authorized, a key doesn't exist, with [`PolicyError::ReplacementRefused`] and every
/// reason when the replacement is refused, or when the policies can't be loaded or stored.
pub async fn replace_signing_key(
    state: &KmsState,
    caller: Caller,
    key_id: &str,
    replacement_key_id: &str,
    effective_from: EffectiveFrom,
) -> Result<KeyReplacement, PolicyError> {
    let _saving = state.policy_saves.lock().await;

    let command = |key, replacement, now| SignaturePolicyCommand::ReplaceKey {
        key,
        replacement,
        effective_from,
        now,
    };
    // Authorized before the keys are looked at, so that a caller who may not replace learns nothing from them.
    let unknown = || EntryKey {
        id: String::new(),
        algorithm: JwsAlgorithm::ES256,
    };
    authorize_command(
        state.authorization_checker.as_ref(),
        caller.clone(),
        SignaturePolicies::ID,
        &command(unknown(), unknown(), (state.policy.clock)()),
    )
    .await
    .map_err(PolicyError::Authorization)?;

    let mut attempt = 1;
    loop {
        let policies = load_signature_policies(state).await?;
        let facts = Facts::gather(state, &caller).await?;
        let known = |key_id: &str| {
            facts
                .keys
                .get(key_id)
                .ok_or_else(|| PolicyError::KeyNotFound(key_id.to_string()))
        };
        let (key, replacement) = (known(key_id)?, known(replacement_key_id)?);

        let changed =
            match policies.plan_replacement(&key.entry_key(), &replacement.entry_key(), effective_from, facts.now) {
                Ok(changed) => changed,
                Err(SignaturePolicyError::ReplacementRefused(findings)) => {
                    return Err(PolicyError::ReplacementRefused(findings));
                }
                Err(error) => return Err(CommandHandlerError::Aggregate(AggregateError::UserError(error)).into()),
            };
        let start = effective_from.at(facts.now);
        // A replacement that signs from now has to be able to.
        if let Some(obstacle) = replacement
            .obstacle
            .as_ref()
            .filter(|_| start <= facts.now && !changed.is_empty())
        {
            return Err(PolicyError::ReplacementRefused(vec![Finding::new(
                FindingType::KeyNotReady,
                format!("{} can't sign from now: {obstacle}.", replacement.described()),
            )
            .with_key(&replacement.id)
            .with_algorithm(replacement.algorithm.as_str())
            .with_effective_from(start)]));
        }

        let result = command_handler(
            state.authorization_checker.clone(),
            caller.clone(),
            SignaturePolicies::ID,
            &state.command.signature_policies,
            command(key.entry_key(), replacement.entry_key(), facts.now),
        )
        .await;
        match result {
            Ok(()) => {
                return Ok(KeyReplacement {
                    effective_from: start,
                    policy_ids: changed.into_iter().map(|policy| policy.id).collect(),
                });
            }
            Err(CommandHandlerError::Aggregate(AggregateError::AggregateConflict)) if attempt < SAVE_ATTEMPTS => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// The Default Verification Policy.
///
/// # Errors
///
/// Fails when the caller isn't authorized, the policy isn't seeded yet, or it can't be loaded.
pub async fn get_verification_policy(state: &KmsState, caller: Caller) -> Result<VerificationPolicy, PolicyError> {
    query_handler(
        state.authorization_checker.clone(),
        caller,
        VerificationPolicy::ID,
        None,
        &state.query.verification_policy,
    )
    .await?
    .filter(|policy| !policy.schedule.is_empty())
    .ok_or(PolicyError::NotSeeded)
}

/// Changes the Schedule of the Default Verification Policy: `schedule` holds the entries from now on.
///
/// # Errors
///
/// Fails when the caller isn't authorized, with [`PolicyError::Refused`] and every reason when the Schedule is
/// refused, or when the policy can't be loaded or stored.
pub async fn update_verification_policy(
    state: &KmsState,
    caller: Caller,
    schedule: Vec<ScheduleEntryDraft>,
) -> Result<VerificationPolicy, PolicyError> {
    let _saving = state.policy_saves.lock().await;

    let mut attempt = 1;
    loop {
        let result = command_handler(
            state.authorization_checker.clone(),
            caller.clone(),
            VerificationPolicy::ID,
            &state.command.verification_policy,
            VerificationPolicyCommand::UpdatePolicy {
                schedule: schedule.clone(),
                now: (state.policy.clock)(),
            },
        )
        .await;
        match result {
            Ok(()) => break,
            Err(CommandHandlerError::Aggregate(AggregateError::AggregateConflict)) if attempt < SAVE_ATTEMPTS => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }

    Ok(load_verification_policy(state).await?)
}

/// The entry in force at `at` for the credentials of `template_id`, and the policy that decides it. Without a
/// template, the entry of the Default Signature Policy. Read for signing, so it isn't authorized.
///
/// # Errors
///
/// Fails when the policies can't be loaded or aren't seeded.
pub async fn resolve_signing_entry(
    state: &KmsState,
    template_id: Option<&str>,
    at: DateTime<Utc>,
) -> Result<ResolvedEntry, PolicyError> {
    load_signature_policies(state)
        .await?
        .resolve(template_id, at)
        .ok_or(PolicyError::NotSeeded)
}

/// The entry of the Default Verification Policy in force at `at`. Read for verifying, so it isn't authorized.
///
/// # Errors
///
/// Fails when the policy can't be loaded or isn't seeded.
pub async fn resolve_verification_entry(state: &KmsState, at: DateTime<Utc>) -> Result<ScheduleEntry, PolicyError> {
    load_verification_policy(state)
        .await?
        .resolve(at)
        .cloned()
        .ok_or(PolicyError::NotSeeded)
}

/// The policies of a Key Management System, resolved at the time of its clock, for the code that signs and verifies.
pub struct KmsAlgorithmPolicies(pub Arc<KmsState>);

impl KmsAlgorithmPolicies {
    /// How `key` signs now. A built-in key signs as the issuer key configured for its algorithm. A key of the Key
    /// Management System signs as the verification method it is published as, and not at all when it can't sign for
    /// the issuing DID.
    async fn signing_key(&self, key: EntryKey) -> Result<CredentialSigningKey, PersistenceError> {
        let method = if is_built_in_key(&key.id) {
            SigningKeyMethod::Configured
        } else {
            match all_keys(&self.0).await?.keys.swap_remove(&key.id) {
                None => SigningKeyMethod::Unusable(format!("The key `{}` no longer exists", key.id)),
                Some(reference) => {
                    let published = self.0.key_publication.published_keys().await?.remove(&key.id);
                    let key = kms_key(&self.0, key.id.clone(), reference, published).await;
                    let described = key.described();
                    match (key.obstacle, key.verification_method) {
                        (None, Some(verification_method)) => SigningKeyMethod::Published(verification_method),
                        (obstacle, _) => SigningKeyMethod::Unusable(format!(
                            "{described} can't sign: {}",
                            obstacle.unwrap_or_else(|| "It isn't in the `did:web` document".to_string())
                        )),
                    }
                }
            }
        };
        Ok(CredentialSigningKey {
            key_id: Some(key.id),
            algorithm: key.algorithm,
            method,
        })
    }
}

#[async_trait]
impl AlgorithmPolicies for KmsAlgorithmPolicies {
    async fn credential_signing_keys(
        &self,
        template_id: Option<&str>,
    ) -> Result<Vec<CredentialSigningKey>, PoliciesUnavailable> {
        let unavailable = |error: &dyn std::fmt::Display| PoliciesUnavailable(error.to_string());
        let resolved = resolve_signing_entry(&self.0, template_id, (self.0.policy.clock)())
            .await
            .map_err(|error| unavailable(&error))?;

        let mut keys = Vec::with_capacity(resolved.entry.keys.len());
        for key in resolved.entry.keys {
            keys.push(self.signing_key(key).await.map_err(|error| unavailable(&error))?);
        }
        Ok(keys)
    }

    async fn credential_signing_algorithms(
        &self,
        template_id: Option<&str>,
    ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        resolve_signing_entry(&self.0, template_id, (self.0.policy.clock)())
            .await
            .map(|resolved| resolved.entry.algorithms())
            .map_err(|error| PoliciesUnavailable(error.to_string()))
    }

    async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
        resolve_verification_entry(&self.0, (self.0.policy.clock)())
            .await
            .map(|entry| entry.algorithms)
            .map_err(|error| PoliciesUnavailable(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters};
    use crate::key::publication::{KeyPublication, NowherePublished, PublishedInMemory};
    use crate::key::service::{create_key, delete_key, DeleteKeyError};
    use crate::key_provider::aggregate::{KeyProviderType, KeyProviders};
    use crate::key_provider::command::KeyProviderCommand;
    use crate::kms_state;
    use crate::policy::keys::{listed_keys, KeyUsage, ListedKey};
    use crate::policy::ports::test_utils::{signing_at, signing_entry, signing_now, Ready, Templates, TestClock};
    use crate::policy::ports::{CredentialFormat, PolicyPorts};
    use crate::policy::schedule::tests::{entry, instant};
    use crate::policy::schedule::SigningEntryDraft;
    use agent_shared::algorithm_policies::{CredentialSigningKey, SigningKeyMethod};
    use agent_store::in_memory::InMemory;
    use shared_kernel::authorization::{Actor, AuthorizationChecker};
    use shared_kernel::event_bus::EventBusHandle;
    use std::sync::atomic::Ordering;
    use JwsAlgorithm::{EdDSA, MlDsa65, ES256};

    const T0: &str = "2026-01-01T00:00:00Z";
    const T1: &str = "2026-03-01T00:00:00Z";
    const T2: &str = "2026-06-01T00:00:00Z";
    const T3: &str = "2026-09-01T00:00:00Z";

    /// Hides the template `secret` from everyone but internal callers, lets `reader` only read, and `creator` read and
    /// create Signature Policies.
    struct Restricted;

    #[async_trait]
    impl AuthorizationChecker for Restricted {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            let Caller::Actor(actor) = &request.caller else {
                return Ok(());
            };
            match &request.operation {
                AuthorizationOperation::Query {
                    resource_id: Some(resource_id),
                    operation_name: "library.templates.get",
                } if resource_id == "secret" => Err(AuthorizationError::Forbidden),
                AuthorizationOperation::Command { .. } if actor.subject == "reader" => {
                    Err(AuthorizationError::Forbidden)
                }
                AuthorizationOperation::Command { operation_name, .. }
                    if actor.subject == "creator" && *operation_name != "kms.signature_policies.create" =>
                {
                    Err(AuthorizationError::Forbidden)
                }
                _ => Ok(()),
            }
        }
    }

    struct World {
        state: KmsState,
        clock: TestClock,
        ready: Arc<Ready>,
        templates: Arc<Templates>,
    }

    /// A seeded Key Management System at `T0`, issuing with `did_method`, with keys of ES256 and `EdDSA`, and the
    /// templates `diploma`, `badge`, `secret` and the archived `old`.
    async fn world_with(did_method: SupportedDidMethod) -> World {
        world_of(did_method, KeyProviderAdapters::default(), Arc::new(NowherePublished)).await
    }

    /// A world whose in-memory key provider is added, and whose `did:web` document is kept in memory.
    async fn world_with_provider() -> (World, Arc<PublishedInMemory>) {
        let document = Arc::new(PublishedInMemory::default());
        let provider: Arc<dyn KeyProviderAdapter> = Arc::new(InMemoryKeyStore::default());
        let adapters = [(KeyProviderType::InMemory, provider)].into();
        let world = world_of(SupportedDidMethod::Web, adapters, document.clone()).await;
        command_handler(
            world.state.authorization_checker.clone(),
            Caller::Internal,
            KeyProviders::ID,
            &world.state.command.key_providers,
            KeyProviderCommand::AddKeyProvider {
                provider_type: KeyProviderType::InMemory,
                name: "Local keys".to_string(),
                settings: None,
            },
        )
        .await
        .unwrap();
        (world, document)
    }

    /// The ID of a key created in the in-memory provider.
    async fn provider_key(world: &World, algorithm: JwsAlgorithm) -> String {
        create_key(
            &world.state,
            Caller::Internal,
            KeyProviderType::InMemory,
            algorithm,
            None,
        )
        .await
        .unwrap()
        .id
    }

    async fn world_of(
        did_method: SupportedDidMethod,
        adapters: KeyProviderAdapters,
        publication: Arc<dyn KeyPublication>,
    ) -> World {
        let clock = TestClock::at(T0);
        let ready = Arc::new(Ready::with(did_method, &[ES256, EdDSA]));
        let templates = Arc::new(Templates::of(&[
            ("diploma", "Diploma", TemplateStatus::Published),
            ("badge", "Badge", TemplateStatus::Draft),
            ("secret", "Secret", TemplateStatus::Published),
            ("old", "Old", TemplateStatus::Archived),
        ]));
        let policy = PolicyPorts {
            clock: clock.clock(),
            templates: templates.clone(),
            readiness: ready.clone(),
        };
        let mut state = kms_state(
            &InMemory,
            &EventBusHandle::default(),
            true,
            adapters,
            publication,
            policy,
        )
        .await;
        state.authorization_checker = Arc::new(Restricted);
        seed_policies(&state).await.unwrap();
        World {
            state,
            clock,
            ready,
            templates,
        }
    }

    /// A world with a key of ML-DSA-65 too, and the template `card`, whose credentials are issued as `jwt_vc_json`.
    async fn world_with_card() -> World {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        world.templates.add(card(TemplateStatus::Published));
        world
    }

    fn card(status: TemplateStatus) -> TemplateInfo {
        TemplateInfo {
            id: "card".to_string(),
            title: "Card".to_string(),
            status,
            format: CredentialFormat::JwtVcJson,
            logo: None,
        }
    }

    const CARD_AS_JWT_VC_JSON: &str = "The credentials of the template `Card` are issued as `jwt_vc_json`, which";

    async fn world() -> World {
        world_with(SupportedDidMethod::Web).await
    }

    fn user() -> Caller {
        Caller::Actor(Actor::user("admin"))
    }

    fn draft(template_ids: &[&str], schedule: Vec<SigningEntryDraft>) -> SignaturePolicyDraft {
        SignaturePolicyDraft {
            template_ids: template_ids.iter().map(ToString::to_string).collect(),
            schedule,
            ..SignaturePolicyDraft::default()
        }
    }

    fn kinds(findings: &[Finding]) -> Vec<FindingType> {
        findings.iter().map(|finding| finding.kind).collect()
    }

    fn refusal(result: Result<SignaturePolicyReport, PolicyError>) -> Vec<Finding> {
        match result {
            Err(PolicyError::Refused(findings)) => findings,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    async fn signing(world: &World, template_id: &str) -> Vec<JwsAlgorithm> {
        KmsAlgorithmPolicies(Arc::new(world.state.clone()))
            .credential_signing_algorithms(Some(template_id))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn seeds_both_policies_once() {
        let world = world().await;
        world.clock.set(T1);
        seed_policies(&world.state).await.unwrap();

        let policies = get_signature_policies(&world.state, user()).await.unwrap();
        let verification = get_verification_policy(&world.state, user()).await.unwrap();

        assert_eq!(policies.len(), 1);
        assert!(policies[0].is_default);
        assert_eq!(policies[0].name, "Default");
        assert_eq!(policies[0].schedule, [signing_entry(T0, &[ES256])]);
        assert_eq!(verification.schedule, [entry(T0, &[ES256, EdDSA])]);
    }

    #[tokio::test]
    async fn the_verification_policy_is_not_read_before_it_is_seeded() {
        let state = kms_state(
            &InMemory,
            &EventBusHandle::default(),
            true,
            KeyProviderAdapters::default(),
            Arc::new(NowherePublished),
            PolicyPorts::default(),
        )
        .await;

        let result = get_verification_policy(&state, user()).await;

        assert!(matches!(result, Err(PolicyError::NotSeeded)), "{result:?}");
    }

    #[tokio::test]
    async fn the_entry_in_force_follows_the_clock_without_anything_being_stored() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        create_signature_policy(
            &world.state,
            user(),
            &draft(
                &["diploma"],
                vec![
                    signing_at(instant(T1), &[ES256, MlDsa65]),
                    signing_at(instant(T2), &[MlDsa65]),
                ],
            ),
        )
        .await
        .unwrap();

        // Until its first entry starts, the policy leaves its template to the Default.
        assert_eq!(signing(&world, "diploma").await, [ES256]);
        world.clock.set("2026-02-28T23:59:59Z");
        assert_eq!(signing(&world, "diploma").await, [ES256]);
        world.clock.set(T1);
        assert_eq!(signing(&world, "diploma").await, [ES256, MlDsa65]);
        world.clock.set(T2);
        assert_eq!(signing(&world, "diploma").await, [MlDsa65]);
        assert_eq!(signing(&world, "badge").await, [ES256]);
    }

    #[tokio::test]
    async fn the_summary_tells_what_signs_now_and_next() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        let created = create_signature_policy(
            &world.state,
            user(),
            &draft(&["diploma"], vec![signing_at(instant(T1), &[MlDsa65])]),
        )
        .await
        .unwrap();

        let (report, summary) = get_signature_policy(&world.state, user(), &created.id).await.unwrap();

        assert_eq!(report.name, "ML-DSA-65 for Diploma");
        assert!(report.has_generated_name);
        assert_eq!(summary.templates.len(), 1);
        assert_eq!(summary.templates[0].current.policy_id, DEFAULT_POLICY_ID);
        assert_eq!(summary.templates[0].current.entry.algorithms(), [ES256]);
        let next = summary.templates[0].next.as_ref().unwrap();
        assert_eq!(
            (next.policy_id.as_str(), next.entry.effective_from),
            (created.id.as_str(), instant(T1))
        );
        assert!(summary.warnings.is_empty());
    }

    #[tokio::test]
    async fn an_algorithm_without_a_key_refuses_an_entry_from_now_and_warns_about_a_later_one() {
        let world = world().await;

        let refused = refusal(
            create_signature_policy(
                &world.state,
                user(),
                &draft(&["diploma"], vec![signing_now(&[MlDsa65])]),
            )
            .await,
        );
        let later = create_signature_policy(
            &world.state,
            user(),
            &draft(&["diploma"], vec![signing_at(instant(T1), &[MlDsa65])]),
        )
        .await
        .unwrap();
        let (_, summary) = get_signature_policy(&world.state, user(), &later.id).await.unwrap();

        assert_eq!(kinds(&refused), [FindingType::KeyNotReady]);
        assert_eq!(refused[0].algorithm.as_deref(), Some("ML-DSA-65"));
        assert_eq!(kinds(&summary.warnings), [FindingType::KeyNotReady]);
        assert_eq!(summary.warnings[0].effective_from, Some(instant(T1)));
    }

    #[tokio::test]
    async fn an_entry_whose_key_is_missing_when_it_starts_stays_in_force() {
        let world = world().await;
        create_signature_policy(
            &world.state,
            user(),
            &draft(&["diploma"], vec![signing_at(instant(T1), &[ES256, MlDsa65])]),
        )
        .await
        .unwrap();

        world.clock.set(T1);

        // Nothing falls back to the algorithms before: signing fails closed where the key is asked for.
        assert_eq!(signing(&world, "diploma").await, [ES256, MlDsa65]);
    }

    #[tokio::test]
    async fn two_algorithms_cannot_sign_from_now_for_a_did_with_one_key() {
        let world = world_with(SupportedDidMethod::Key).await;

        let refused = refusal(
            create_signature_policy(
                &world.state,
                user(),
                &draft(&["diploma"], vec![signing_now(&[ES256, EdDSA])]),
            )
            .await,
        );

        assert_eq!(kinds(&refused), [FindingType::KeyNotReady, FindingType::KeyNotReady]);
    }

    #[tokio::test]
    async fn a_later_algorithm_change_warns_that_the_did_changes_with_it() {
        let world = world_with(SupportedDidMethod::Key).await;

        let validation = validate_signature_policy(
            &world.state,
            user(),
            Some(DEFAULT_POLICY_ID),
            &draft(&[], vec![signing_at(instant(T1), &[EdDSA])]),
        )
        .await
        .unwrap();

        assert!(validation.errors.is_empty());
        assert_eq!(kinds(&validation.warnings), [FindingType::DidChangesWithKey]);
    }

    #[tokio::test]
    async fn a_template_is_named_by_one_policy_only() {
        let world = world().await;
        let first = create_signature_policy(
            &world.state,
            user(),
            &draft(&["diploma"], vec![signing_at(instant(T1), &[EdDSA])]),
        )
        .await
        .unwrap();

        let refused = refusal(
            create_signature_policy(
                &world.state,
                user(),
                &draft(&["diploma", "badge"], vec![signing_at(instant(T2), &[EdDSA])]),
            )
            .await,
        );

        assert_eq!(kinds(&refused), [FindingType::PolicyConflict]);
        assert_eq!(refused[0].template_id.as_deref(), Some("diploma"));
        assert_eq!(refused[0].policy_id.as_deref(), Some(first.id.as_str()));
        assert_eq!(get_signature_policies(&world.state, user()).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn of_two_concurrent_saves_naming_one_template_one_is_refused() {
        let world = world().await;
        let diploma = draft(&["diploma"], vec![signing_now(&[EdDSA])]);

        let (first, second) = tokio::join!(
            create_signature_policy(&world.state, user(), &diploma),
            create_signature_policy(&world.state, user(), &diploma),
        );

        let refused = match (first, second) {
            (Ok(_), second) => refusal(second),
            (first, Ok(_)) => refusal(first),
            (first, second) => panic!("expected one save to succeed, got {first:?} and {second:?}"),
        };
        assert_eq!(kinds(&refused), [FindingType::PolicyConflict]);
    }

    #[tokio::test]
    async fn a_hidden_template_is_counted_but_never_named() {
        let world = world().await;
        let created = create_signature_policy(
            &world.state,
            Caller::Internal,
            &draft(&["secret", "diploma"], vec![signing_now(&[EdDSA])]),
        )
        .await
        .unwrap();

        let (report, summary) = get_signature_policy(&world.state, user(), &created.id).await.unwrap();
        let schedules = get_template_signing_schedules(&world.state, user()).await.unwrap();
        let refused = refusal(
            create_signature_policy(&world.state, user(), &draft(&["secret"], vec![signing_now(&[EdDSA])])).await,
        );
        let unknown = refusal(
            create_signature_policy(&world.state, user(), &draft(&["nothing"], vec![signing_now(&[EdDSA])])).await,
        );

        assert_eq!(
            (report.template_ids, report.hidden_template_count),
            (vec!["diploma".to_string()], 1)
        );
        assert_eq!(report.name, "EdDSA for 2 templates");
        assert_eq!((summary.templates.len(), summary.hidden_template_count), (1, 1));
        assert_eq!((schedules.templates.len(), schedules.hidden_template_count), (3, 1));
        let conflict = refused
            .iter()
            .find(|finding| finding.kind == FindingType::PolicyConflict)
            .unwrap();
        assert_eq!(conflict.template_id, None);
        assert_eq!(
            conflict.message,
            format!(
                "A template you can't see is already named by the Signature Policy `{}`.",
                created.id
            )
        );
        assert!(kinds(&unknown).contains(&FindingType::TemplateNotFound));
    }

    #[tokio::test]
    async fn a_hidden_template_stays_when_the_policy_is_updated() {
        let world = world().await;
        let created = create_signature_policy(
            &world.state,
            Caller::Internal,
            &draft(&["secret", "diploma"], vec![signing_now(&[EdDSA])]),
        )
        .await
        .unwrap();

        update_signature_policy(&world.state, user(), &created.id, &draft(&["badge"], vec![]))
            .await
            .unwrap();

        let (report, _) = get_signature_policy(&world.state, Caller::Internal, &created.id)
            .await
            .unwrap();
        assert_eq!(report.template_ids, ["badge", "secret"]);
    }

    #[tokio::test]
    async fn validating_reports_everything_and_stores_nothing() {
        let world = world().await;
        create_signature_policy(&world.state, user(), &draft(&["diploma"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();
        let before = get_signature_policies(&world.state, user()).await.unwrap();

        let validation = validate_signature_policy(
            &world.state,
            user(),
            None,
            &draft(
                &["diploma", "old", "badge"],
                vec![
                    signing_at(instant("2025-12-31T00:00:00Z"), &[ES256]),
                    SigningEntryDraft::at(instant(T1), &["no-such-key"]),
                    signing_at(instant(T2), &[ES256, EdDSA, MlDsa65]),
                ],
            ),
        )
        .await
        .unwrap();

        let errors = kinds(&validation.errors);
        for expected in [
            FindingType::TemplateNotNameable,
            FindingType::PolicyConflict,
            FindingType::EntryInPast,
            FindingType::KeyNotFound,
            FindingType::TooManyKeys,
        ] {
            assert!(errors.contains(&expected), "{expected:?} missing in {errors:?}");
        }
        assert_eq!(get_signature_policies(&world.state, user()).await.unwrap(), before);
    }

    #[tokio::test]
    async fn validating_is_allowed_to_whoever_may_save_and_to_nobody_else() {
        let world = world().await;
        let reader = Caller::Actor(Actor::user("reader"));
        let diploma = draft(&["diploma"], vec![signing_now(&[EdDSA])]);

        let validation = validate_signature_policy(&world.state, reader.clone(), None, &diploma).await;
        let saved = create_signature_policy(&world.state, reader, &diploma).await;

        assert!(matches!(
            validation,
            Err(PolicyError::Authorization(AuthorizationError::Forbidden))
        ));
        assert!(matches!(
            saved,
            Err(PolicyError::Authorization(AuthorizationError::Forbidden))
        ));
    }

    #[tokio::test]
    async fn validating_changes_to_a_policy_is_allowed_to_whoever_may_update_it() {
        let world = world().await;
        let creator = Caller::Actor(Actor::user("creator"));
        let diploma = draft(&["diploma"], vec![signing_now(&[EdDSA])]);
        let created = create_signature_policy(&world.state, creator.clone(), &diploma)
            .await
            .unwrap();

        let new = validate_signature_policy(&world.state, creator.clone(), None, &diploma).await;
        let changes = validate_signature_policy(&world.state, creator, Some(&created.id), &diploma).await;

        assert!(new.is_ok());
        assert!(matches!(
            changes,
            Err(PolicyError::Authorization(AuthorizationError::Forbidden))
        ));
    }

    #[tokio::test]
    async fn a_policy_left_without_templates_and_an_archived_template_are_warned_about() {
        let world = world().await;
        let created = create_signature_policy(&world.state, user(), &draft(&["diploma"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();

        let emptied = validate_signature_policy(&world.state, user(), Some(&created.id), &draft(&[], vec![]))
            .await
            .unwrap();

        assert!(emptied.errors.is_empty());
        assert_eq!(kinds(&emptied.warnings), [FindingType::CoversNoTemplates]);
    }

    #[tokio::test]
    async fn a_policy_is_read_with_what_needs_attention_at_that_moment() {
        let world = world().await;
        let unchanged = draft(
            &["diploma"],
            vec![signing_now(&[ES256]), signing_at(instant(T2), &[MlDsa65])],
        );
        let created = create_signature_policy(&world.state, user(), &unchanged).await.unwrap();
        world.clock.set(T1);

        let listed = get_signature_policies(&world.state, user()).await.unwrap();
        let (read, summary) = get_signature_policy(&world.state, user(), &created.id).await.unwrap();
        let validation = validate_signature_policy(&world.state, user(), Some(&created.id), &unchanged)
            .await
            .unwrap();
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        let with_a_key = get_signature_policies(&world.state, user()).await.unwrap();

        assert_eq!(listed[0].warnings, []);
        assert_eq!(kinds(&listed[1].warnings), [FindingType::KeyNotReady]);
        assert_eq!(listed[1].warnings[0].effective_from, Some(instant(T2)));
        assert_eq!(listed[1].warnings[0].algorithm.as_deref(), Some("ML-DSA-65"));
        assert_eq!(read.warnings, listed[1].warnings);
        assert_eq!(summary.warnings, listed[1].warnings);
        assert_eq!(validation.warnings, listed[1].warnings);
        assert_eq!(with_a_key[1].warnings, []);
        assert_eq!(with_a_key[1].modified_at, created.modified_at);
    }

    #[tokio::test]
    async fn a_listed_policy_warns_about_its_templates_as_they_are_now() {
        let world = world().await;
        let created = create_signature_policy(&world.state, user(), &draft(&["diploma"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();

        world.templates.set(
            Templates::of(&[("diploma", "Diploma", TemplateStatus::Archived)])
                .0
                .into_inner()
                .unwrap(),
        );
        let archived = get_signature_policies(&world.state, user()).await.unwrap();
        world.templates.set(vec![]);
        let deleted = get_signature_policies(&world.state, user()).await.unwrap();

        assert_eq!(created.warnings, []);
        assert_eq!(kinds(&archived[1].warnings), [FindingType::TemplateArchived]);
        assert_eq!(kinds(&deleted[1].warnings), [FindingType::CoversNoTemplates]);
    }

    #[tokio::test]
    async fn a_listed_policy_warns_that_the_did_changes_with_a_later_algorithm() {
        let world = world_with(SupportedDidMethod::Key).await;

        let default = update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_at(instant(T1), &[EdDSA])]),
        )
        .await
        .unwrap();
        let listed = get_signature_policies(&world.state, user()).await.unwrap();

        assert_eq!(kinds(&listed[0].warnings), [FindingType::DidChangesWithKey]);
        assert_eq!(listed[0].warnings[0].effective_from, Some(instant(T1)));
        assert_eq!(default.warnings, listed[0].warnings);
    }

    #[tokio::test]
    async fn validating_suggests_the_name_a_draft_without_one_is_shown_with() {
        let world = world().await;
        let named = SignaturePolicyDraft {
            name: Some("Post-quantum".to_string()),
            ..draft(
                &["diploma", "badge", "secret"],
                vec![signing_now(&[ES256]), signing_at(instant(T1), &[EdDSA])],
            )
        };
        let one = draft(&["diploma"], vec![signing_now(&[EdDSA])]);
        let refused = draft(&[], vec![]);
        let default = draft(&[], vec![signing_now(&[EdDSA])]);

        let mut suggested = Vec::new();
        for (caller, policy_id, draft) in [
            (Caller::Internal, None, &named),
            (Caller::Internal, None, &one),
            (Caller::Internal, None, &refused),
            (Caller::Internal, Some(DEFAULT_POLICY_ID), &default),
            // `secret` is hidden from this caller: it is refused as unknown, and not counted.
            (user(), None, &named),
        ] {
            let validation = validate_signature_policy(&world.state, caller, policy_id, draft)
                .await
                .unwrap();
            suggested.push(validation.suggested_name);
        }

        assert_eq!(
            suggested,
            [
                "ES256 → EdDSA for 3 templates",
                "EdDSA for Diploma",
                "No key for no templates",
                "Default",
                "ES256 → EdDSA for 2 templates"
            ]
        );
    }

    #[tokio::test]
    async fn the_entry_in_force_sent_again_from_now_adds_no_entry() {
        let world = world().await;
        let created = create_signature_policy(
            &world.state,
            user(),
            &draft(&["diploma"], vec![signing_now(&[EdDSA, ES256])]),
        )
        .await
        .unwrap();
        world.clock.set(T1);
        let in_force = signing_now(&[ES256, EdDSA]);

        let renamed = update_signature_policy(
            &world.state,
            user(),
            &created.id,
            &SignaturePolicyDraft {
                name: Some("Diplomas".to_string()),
                ..draft(
                    &["diploma", "badge"],
                    vec![in_force.clone(), signing_at(instant(T2), &[EdDSA])],
                )
            },
        )
        .await
        .unwrap();
        let default = update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[ES256])]),
        )
        .await
        .unwrap();
        let verification =
            update_verification_policy(&world.state, user(), vec![ScheduleEntryDraft::now(&[ES256, EdDSA])])
                .await
                .unwrap();
        let changed = update_signature_policy(
            &world.state,
            user(),
            &created.id,
            &draft(&["diploma"], vec![signing_now(&[EdDSA])]),
        )
        .await
        .unwrap();

        assert_eq!(renamed.name, "Diplomas");
        assert_eq!(renamed.template_ids, ["diploma", "badge"]);
        assert_eq!(
            renamed.schedule,
            [signing_entry(T0, &[ES256, EdDSA]), signing_entry(T2, &[EdDSA])]
        );
        assert_eq!(default.schedule, [signing_entry(T0, &[ES256])]);
        assert_eq!(verification.schedule, [entry(T0, &[ES256, EdDSA])]);
        assert_eq!(
            changed.schedule,
            [signing_entry(T0, &[ES256, EdDSA]), signing_entry(T1, &[EdDSA])]
        );
    }

    #[tokio::test]
    async fn a_template_is_told_with_its_logo_to_whoever_can_read_it() {
        let world = world().await;
        let logo = TemplateLogo {
            uri: "https://issuer.example/logo.png".to_string(),
            alt_text: Some("Logo".to_string()),
        };
        world.templates.set(
            ["diploma", "secret"]
                .into_iter()
                .map(|id| TemplateInfo {
                    id: id.to_string(),
                    title: id.to_string(),
                    status: TemplateStatus::Published,
                    format: CredentialFormat::SdJwt,
                    logo: Some(logo.clone()),
                })
                .collect(),
        );

        let schedules = get_template_signing_schedules(&world.state, user()).await.unwrap();
        let (_, summary) = get_signature_policy(&world.state, user(), DEFAULT_POLICY_ID)
            .await
            .unwrap();

        assert_eq!(schedules.hidden_template_count, 1);
        assert_eq!(schedules.templates.len(), 1);
        assert_eq!(schedules.templates[0].template_logo, Some(logo.clone()));
        assert_eq!(summary.templates.len(), 1);
        assert_eq!(summary.templates[0].template_logo, Some(logo));
    }

    #[tokio::test]
    async fn the_templates_of_a_deleted_policy_follow_the_default() {
        let world = world().await;
        let created = create_signature_policy(&world.state, user(), &draft(&["diploma"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();
        assert_eq!(signing(&world, "diploma").await, [EdDSA]);

        delete_signature_policy(&world.state, user(), &created.id)
            .await
            .unwrap();
        let default = delete_signature_policy(&world.state, user(), DEFAULT_POLICY_ID).await;

        assert_eq!(signing(&world, "diploma").await, [ES256]);
        assert!(matches!(default, Err(PolicyError::DefaultNotDeletable)));
    }

    #[tokio::test]
    async fn algorithms_that_cannot_sign_the_format_of_a_template_refuse_the_policy() {
        let world = world_with_card().await;
        let create = |template: &'static str, entry: SigningEntryDraft| {
            let state = &world.state;
            async move { create_signature_policy(state, user(), &draft(&[template], vec![entry])).await }
        };

        let ml_dsa = refusal(create("card", signing_now(&[MlDsa65])).await);
        let later = refusal(create("card", signing_at(instant(T1), &[MlDsa65])).await);
        let two = refusal(create("card", signing_now(&[ES256, EdDSA])).await);
        let both = refusal(create("card", signing_now(&[ES256, MlDsa65])).await);
        let sd_jwt = create("diploma", signing_now(&[ES256, MlDsa65])).await;
        let signable = create("card", signing_now(&[EdDSA])).await;

        assert_eq!(
            ml_dsa,
            [Finding::new(
                FindingType::FormatNotSignable,
                format!("{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65.")
            )
            .with_template("card")
            .with_algorithm("ML-DSA-65")
            .with_effective_from(instant(T0))]
        );
        assert_eq!(kinds(&later), [FindingType::FormatNotSignable]);
        assert_eq!(later[0].effective_from, Some(instant(T1)));
        assert_eq!(
            two,
            [Finding::new(
                FindingType::FormatNotSignable,
                format!("{CARD_AS_JWT_VC_JSON} can't be signed with two algorithms.")
            )
            .with_template("card")
            .with_effective_from(instant(T0))]
        );
        assert_eq!(
            both.iter()
                .map(|finding| finding.algorithm.as_deref())
                .collect::<Vec<_>>(),
            [None, Some("ML-DSA-65")]
        );
        assert!(sd_jwt.is_ok());
        assert!(signable.is_ok());
        assert_eq!(signing(&world, "card").await, [EdDSA]);
    }

    #[tokio::test]
    async fn the_default_policy_takes_no_algorithm_that_cannot_sign_a_template_it_decides_for() {
        let world = world_with_card().await;
        world.clock.set(T1);
        let to_ml_dsa = draft(&[], vec![signing_now(&[MlDsa65])]);

        let refused = refusal(update_signature_policy(&world.state, user(), DEFAULT_POLICY_ID, &to_ml_dsa).await);

        // The Default decides for the template until the first entry of the policy that names it starts.
        let cards = create_signature_policy(
            &world.state,
            user(),
            &draft(&["card"], vec![signing_at(instant(T2), &[ES256])]),
        )
        .await
        .unwrap();
        let until_named = refusal(update_signature_policy(&world.state, user(), DEFAULT_POLICY_ID, &to_ml_dsa).await);

        update_signature_policy(
            &world.state,
            user(),
            &cards.id,
            &draft(&["card"], vec![signing_now(&[ES256])]),
        )
        .await
        .unwrap();
        let saved = update_signature_policy(&world.state, user(), DEFAULT_POLICY_ID, &to_ml_dsa).await;

        assert_eq!(kinds(&refused), [FindingType::FormatNotSignable]);
        assert_eq!(refused[0].template_id.as_deref(), Some("card"));
        assert_eq!(kinds(&until_named), [FindingType::FormatNotSignable]);
        assert!(saved.is_ok());
        assert_eq!(signing(&world, "card").await, [ES256]);
        assert_eq!(signing(&world, "diploma").await, [MlDsa65]);
    }

    /// A world at `T1` whose Default signs with ML-DSA-65, and the policy that signs the credentials of `card` with
    /// ES256.
    async fn world_with_card_under_its_own_policy() -> (World, SignaturePolicyReport) {
        let world = world_with_card().await;
        world.clock.set(T1);
        let cards = create_signature_policy(&world.state, user(), &draft(&["card"], vec![signing_now(&[ES256])]))
            .await
            .unwrap();
        update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[MlDsa65])]),
        )
        .await
        .unwrap();
        (world, cards)
    }

    #[tokio::test]
    async fn a_template_is_not_left_to_a_default_policy_that_cannot_sign_its_format() {
        let (world, cards) = world_with_card_under_its_own_policy().await;

        let unnamed =
            refusal(update_signature_policy(&world.state, user(), &cards.id, &draft(&["diploma"], vec![])).await);
        let deleted = delete_signature_policy(&world.state, user(), &cards.id).await;

        let expected = [Finding::new(
            FindingType::FormatNotSignable,
            format!("{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65 under the Default Signature Policy."),
        )
        .with_template("card")
        .with_algorithm("ML-DSA-65")
        .with_effective_from(instant(T1))];
        assert_eq!(unnamed, expected);
        let Err(error @ PolicyError::DeletionRefused(_)) = deleted else {
            panic!("expected a refused deletion, got {deleted:?}");
        };
        assert_eq!(
            error.to_string(),
            format!("The policy can't be deleted: {}", expected[0].message)
        );
        assert_eq!(signing(&world, "card").await, [ES256]);
    }

    #[tokio::test]
    async fn a_policy_is_deleted_when_the_default_can_sign_for_its_templates() {
        let world = world_with_card().await;
        let cards = create_signature_policy(&world.state, user(), &draft(&["card"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();

        let deleted = delete_signature_policy(&world.state, user(), &cards.id).await;

        assert!(deleted.is_ok());
        assert_eq!(signing(&world, "card").await, [ES256]);
    }

    #[tokio::test]
    async fn an_archived_template_refuses_nothing() {
        let (world, cards) = world_with_card_under_its_own_policy().await;
        world.templates.set(vec![card(TemplateStatus::Archived)]);

        let deleted = delete_signature_policy(&world.state, user(), &cards.id).await;
        let dual = update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_at(instant(T2), &[ES256, MlDsa65])]),
        )
        .await;
        let (_, summary) = get_signature_policy(&world.state, user(), DEFAULT_POLICY_ID)
            .await
            .unwrap();

        assert!(deleted.is_ok());
        assert!(dual.is_ok());
        assert_eq!(summary.warnings, []);
    }

    #[tokio::test]
    async fn the_default_policy_decides_for_a_named_template_until_its_policy_starts() {
        let world = world_with_card().await;
        world.clock.set(T1);
        create_signature_policy(
            &world.state,
            user(),
            &draft(&["card"], vec![signing_at(instant(T2), &[ES256])]),
        )
        .await
        .unwrap();
        let default_to_ml_dsa = |at: &'static str| {
            let state = &world.state;
            let entry = signing_at(instant(at), &[MlDsa65]);
            async move { update_signature_policy(state, user(), DEFAULT_POLICY_ID, &draft(&[], vec![entry])).await }
        };

        let before_the_policy_starts = refusal(default_to_ml_dsa("2026-05-01T00:00:00Z").await);
        // Of two entries that start together, the one of the policy that names the template decides.
        let as_the_policy_starts = default_to_ml_dsa(T2).await;

        assert_eq!(kinds(&before_the_policy_starts), [FindingType::FormatNotSignable]);
        assert!(as_the_policy_starts.is_ok());
    }

    #[tokio::test]
    async fn algorithms_that_cannot_sign_a_template_do_not_come_to_decide_for_it_longer() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        world.clock.set(T1);
        update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[MlDsa65])]),
        )
        .await
        .unwrap();
        // Created under the Default, which can't sign its credentials: only warned about.
        world.templates.add(card(TemplateStatus::Published));
        let cards = create_signature_policy(
            &world.state,
            user(),
            &draft(&["card"], vec![signing_at(instant(T2), &[ES256])]),
        )
        .await
        .unwrap();
        let starting = |at: &'static str| {
            let state = &world.state;
            let id = cards.id.clone();
            let entry = signing_at(instant(at), &[ES256]);
            async move { update_signature_policy(state, user(), &id, &draft(&["card"], vec![entry])).await }
        };

        let later = refusal(starting(T3).await);
        let deleted = delete_signature_policy(&world.state, user(), &cards.id).await;
        let earlier = starting("2026-05-01T00:00:00Z").await;

        assert_eq!(
            later,
            [Finding::new(
                FindingType::FormatNotSignable,
                format!("{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65 under the Default Signature Policy.")
            )
            .with_template("card")
            .with_algorithm("ML-DSA-65")
            .with_effective_from(instant(T1))]
        );
        assert!(matches!(deleted, Err(PolicyError::DeletionRefused(_))));
        assert!(earlier.is_ok());
    }

    #[tokio::test]
    async fn a_refused_deletion_does_not_name_a_hidden_template() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        world.clock.set(T1);
        world.templates.set(vec![TemplateInfo {
            id: "secret".to_string(),
            ..card(TemplateStatus::Published)
        }]);
        let secrets = create_signature_policy(
            &world.state,
            Caller::Internal,
            &draft(&["secret"], vec![signing_now(&[ES256])]),
        )
        .await
        .unwrap();
        update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[MlDsa65])]),
        )
        .await
        .unwrap();

        let deleted = delete_signature_policy(&world.state, user(), &secrets.id).await;

        let Err(PolicyError::DeletionRefused(findings)) = deleted else {
            panic!("expected a refused deletion, got {deleted:?}");
        };
        assert_eq!(
            findings,
            [Finding::new(
                FindingType::FormatNotSignable,
                "This concerns a template you can't see."
            )
            .with_algorithm("ML-DSA-65")
            .with_effective_from(instant(T1))]
        );
    }

    #[tokio::test]
    async fn a_template_added_under_algorithms_that_cannot_sign_its_format_is_warned_about() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        world.clock.set(T1);
        let dual_later = signing_at(instant(T2), &[ES256, MlDsa65]);
        update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[MlDsa65]), dual_later.clone()]),
        )
        .await
        .unwrap();

        world.templates.add(card(TemplateStatus::Published));
        let (_, summary) = get_signature_policy(&world.state, user(), DEFAULT_POLICY_ID)
            .await
            .unwrap();
        // What is stored refuses nothing: only what a save adds does.
        let resaved = update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![dual_later.clone()]),
        )
        .await;
        let added = refusal(
            update_signature_policy(
                &world.state,
                user(),
                DEFAULT_POLICY_ID,
                &draft(&[], vec![dual_later, signing_at(instant(T3), &[MlDsa65])]),
            )
            .await,
        );

        assert_eq!(
            summary
                .warnings
                .iter()
                .map(|warning| (warning.kind, warning.message.as_str()))
                .collect::<Vec<_>>(),
            [
                (
                    FindingType::FormatNotSignable,
                    format!("{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65. They aren't issued.").as_str()
                ),
                (
                    FindingType::FormatNotSignable,
                    format!(
                        "{CARD_AS_JWT_VC_JSON} can't be signed with two algorithms. From {}, they aren't issued.",
                        instant(T2)
                    )
                    .as_str()
                ),
                (
                    FindingType::FormatNotSignable,
                    format!(
                        "{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65. From {}, they aren't issued.",
                        instant(T2)
                    )
                    .as_str()
                ),
            ]
        );
        assert!(resaved.is_ok());
        assert_eq!(kinds(&added), [FindingType::FormatNotSignable]);
        assert_eq!(added[0].effective_from, Some(instant(T3)));
    }

    #[tokio::test]
    async fn a_hidden_template_refuses_algorithms_that_cannot_sign_its_format_without_being_named() {
        let world = world().await;
        world.ready.set(&[ES256, EdDSA, MlDsa65]);
        world.clock.set(T1);
        world.templates.set(vec![
            TemplateInfo {
                id: "secret".to_string(),
                ..card(TemplateStatus::Published)
            },
            TemplateInfo {
                id: "secret-too".to_string(),
                ..card(TemplateStatus::Published)
            },
        ]);
        let to_ml_dsa = draft(&[], vec![signing_now(&[MlDsa65])]);

        let refused = refusal(update_signature_policy(&world.state, user(), DEFAULT_POLICY_ID, &to_ml_dsa).await);
        let validation = validate_signature_policy(&world.state, user(), Some(DEFAULT_POLICY_ID), &to_ml_dsa)
            .await
            .unwrap();

        let hidden = Finding::new(
            FindingType::FormatNotSignable,
            "This concerns a template you can't see.",
        )
        .with_algorithm("ML-DSA-65")
        .with_effective_from(instant(T1));
        let visible = Finding::new(
            FindingType::FormatNotSignable,
            format!("{CARD_AS_JWT_VC_JSON} can't be signed with ML-DSA-65."),
        )
        .with_template("secret-too")
        .with_algorithm("ML-DSA-65")
        .with_effective_from(instant(T1));
        assert_eq!(refused, [hidden, visible]);
        assert_eq!(validation.errors, refused);
        assert_eq!(
            validation
                .warnings
                .iter()
                .map(|warning| warning.template_id.as_deref())
                .collect::<Vec<_>>(),
            [Some("secret-too")]
        );
    }

    #[tokio::test]
    async fn changing_the_default_policy_adds_an_entry_from_now() {
        let world = world().await;
        world.clock.set(T1);

        let default = update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_now(&[EdDSA])]),
        )
        .await
        .unwrap();

        assert_eq!(
            default.schedule,
            [signing_entry(T0, &[ES256]), signing_entry(T1, &[EdDSA])]
        );
        assert_eq!(signing(&world, "diploma").await, [EdDSA]);
    }

    #[tokio::test]
    async fn the_verification_policy_accepts_any_number_of_algorithms_by_the_clock() {
        let world = world().await;
        let policies = KmsAlgorithmPolicies(Arc::new(world.state.clone()));

        let updated = update_verification_policy(
            &world.state,
            user(),
            vec![
                ScheduleEntryDraft::at(instant(T1), &[ES256, EdDSA, MlDsa65]),
                ScheduleEntryDraft::at(instant(T2), &[MlDsa65]),
            ],
        )
        .await
        .unwrap();
        let empty = update_verification_policy(
            &world.state,
            user(),
            vec![ScheduleEntryDraft {
                effective_from: schedule::EffectiveFrom::Now,
                algorithms: vec![],
            }],
        )
        .await;

        assert_eq!(updated.schedule.len(), 3);
        assert_eq!(policies.accepted_algorithms().await.unwrap(), [ES256, EdDSA]);
        world.clock.set(T1);
        assert_eq!(policies.accepted_algorithms().await.unwrap(), [ES256, EdDSA, MlDsa65]);
        world.clock.set(T2);
        assert_eq!(policies.accepted_algorithms().await.unwrap(), [MlDsa65]);
        assert!(
            matches!(empty, Err(PolicyError::Refused(findings)) if kinds(&findings) == [FindingType::EntryWithoutAlgorithm])
        );
    }

    #[tokio::test]
    async fn lists_the_built_in_keys_with_whether_they_can_sign_and_how_policies_use_them() {
        let world = world().await;
        update_signature_policy(
            &world.state,
            user(),
            DEFAULT_POLICY_ID,
            &draft(&[], vec![signing_at(instant(T1), &[EdDSA])]),
        )
        .await
        .unwrap();

        let keys = listed_keys(&world.state).await.unwrap();

        let listed: Vec<_> = keys
            .iter()
            .map(|listed| (listed.key.id.as_str(), listed.key.obstacle.is_none(), listed.usage))
            .collect();
        assert_eq!(
            listed,
            [
                ("built-in-es256", true, KeyUsage::Signing),
                ("built-in-eddsa", true, KeyUsage::Scheduled),
                ("built-in-ml-dsa-65", false, KeyUsage::Unused),
            ]
        );
        assert!(keys.iter().all(|listed| listed.key.is_built_in() && !listed.retired));
        assert!(keys[2].key.obstacle.as_deref().unwrap().contains("ML-DSA-65"));
    }

    #[tokio::test]
    async fn policies_that_are_not_seeded_decide_nothing() {
        let state = kms_state(
            &InMemory,
            &EventBusHandle::default(),
            true,
            KeyProviderAdapters::default(),
            Arc::new(NowherePublished),
            PolicyPorts::default(),
        )
        .await;
        let policies = KmsAlgorithmPolicies(Arc::new(state));

        assert!(policies.credential_signing_algorithms(None).await.is_err());
        assert!(policies.accepted_algorithms().await.is_err());
    }

    #[tokio::test]
    async fn a_policy_names_a_key_of_a_provider_which_signs_as_its_verification_method() {
        let (world, _) = world_with_provider().await;
        let key = provider_key(&world, ES256).await;
        let schedule = vec![SigningEntryDraft::now(&[&key])];
        let created = create_signature_policy(&world.state, user(), &draft(&["diploma"], schedule))
            .await
            .unwrap();
        let policies = KmsAlgorithmPolicies(Arc::new(world.state.clone()));

        let diploma = policies.credential_signing_keys(Some("diploma")).await.unwrap();
        let badge = policies.credential_signing_keys(Some("badge")).await.unwrap();
        let listed = listed_keys(&world.state).await.unwrap();
        let named = listed.iter().find(|listed| listed.key.id == key).unwrap();

        assert_eq!(created.warnings, []);
        assert_eq!(
            diploma,
            [CredentialSigningKey {
                key_id: Some(key.clone()),
                algorithm: ES256,
                method: SigningKeyMethod::Published(format!("did:web:example.org#{key}")),
            }]
        );
        assert_eq!(
            badge,
            [CredentialSigningKey {
                key_id: Some("built-in-es256".to_string()),
                algorithm: ES256,
                method: SigningKeyMethod::Configured,
            }]
        );
        assert_eq!(
            (named.usage, named.retired, &named.key.obstacle),
            (KeyUsage::Signing, false, &None)
        );
    }

    #[tokio::test]
    async fn a_key_that_is_not_in_the_document_signs_for_no_policy() {
        let (world, document) = world_with_provider().await;
        document.fails.store(true, Ordering::Relaxed);
        let key = provider_key(&world, ES256).await;
        let policies = KmsAlgorithmPolicies(Arc::new(world.state.clone()));

        let from_now = vec![SigningEntryDraft::now(&[&key])];
        let now = refusal(create_signature_policy(&world.state, user(), &draft(&["diploma"], from_now)).await);
        let later = vec![SigningEntryDraft::at(instant(T1), &[&key])];
        let scheduled = create_signature_policy(&world.state, user(), &draft(&["diploma"], later))
            .await
            .unwrap();
        world.clock.set(T1);
        let replacement = replace_signing_key(&world.state, user(), "built-in-es256", &key, EffectiveFrom::Now).await;
        let unusable = policies.credential_signing_keys(Some("diploma")).await.unwrap();

        assert_eq!(kinds(&now), [FindingType::KeyNotReady]);
        assert_eq!(now[0].key_id.as_deref(), Some(key.as_str()));
        assert_eq!(kinds(&scheduled.warnings), [FindingType::KeyNotReady]);
        let Err(PolicyError::ReplacementRefused(findings)) = replacement else {
            panic!("expected a refusal, got {replacement:?}");
        };
        assert_eq!(kinds(&findings), [FindingType::KeyNotReady]);
        // No other key signs in its place.
        let [CredentialSigningKey {
            method: SigningKeyMethod::Unusable(reason),
            ..
        }] = unusable.as_slice()
        else {
            panic!("expected a key that can't sign, got {unusable:?}");
        };
        assert!(
            reason.ends_with("can't sign: It isn't in the `did:web` document"),
            "{reason}"
        );
    }

    #[tokio::test]
    async fn replacing_a_key_moves_every_policy_to_the_replacement_and_retires_the_key() {
        let (world, _) = world_with_provider().await;
        let (old, new) = (provider_key(&world, ES256).await, provider_key(&world, ES256).await);
        let schedule = vec![
            SigningEntryDraft::now(&[&old]),
            SigningEntryDraft::at(instant(T2), &[&old]),
        ];
        let diplomas = create_signature_policy(&world.state, user(), &draft(&["diploma"], schedule))
            .await
            .unwrap();
        let badges = create_signature_policy(&world.state, user(), &draft(&["badge"], vec![signing_now(&[EdDSA])]))
            .await
            .unwrap();
        world.clock.set(T1);
        let policies = KmsAlgorithmPolicies(Arc::new(world.state.clone()));
        let usage = |listed: &[ListedKey], id: &str| {
            let listed = listed.iter().find(|listed| listed.key.id == id).unwrap();
            (listed.usage, listed.retired)
        };

        let in_use = delete_key(&world.state, Caller::Internal, &old).await;
        let replaced = replace_signing_key(&world.state, user(), &old, &new, EffectiveFrom::Now)
            .await
            .unwrap();
        let listed = listed_keys(&world.state).await.unwrap();
        let signing = policies.credential_signing_keys(Some("diploma")).await.unwrap();
        let again = vec![
            SigningEntryDraft::now(&[&new]),
            SigningEntryDraft::at(instant(T3), &[&old]),
        ];
        let retired =
            refusal(update_signature_policy(&world.state, user(), &diplomas.id, &draft(&["diploma"], again)).await);
        let deleted = delete_key(&world.state, Caller::Internal, &old).await;
        let (stored, _) = get_signature_policy(&world.state, user(), &diplomas.id).await.unwrap();

        assert!(
            matches!(&in_use, Err(DeleteKeyError::InUse { reason, .. }) if reason.contains("names it")),
            "{in_use:?}"
        );
        assert_eq!(
            (replaced.effective_from, &replaced.policy_ids),
            (instant(T1), &vec![diplomas.id.clone()])
        );
        assert_eq!(usage(&listed, &old), (KeyUsage::Past, true));
        assert_eq!(usage(&listed, &new), (KeyUsage::Signing, false));
        assert_eq!(signing[0].key_id.as_deref(), Some(new.as_str()));
        assert_eq!(kinds(&retired), [FindingType::KeyRetired]);
        // Only entries of the past name the key, so it can go: they stay as they are.
        assert!(deleted.is_ok(), "{deleted:?}");
        assert_eq!(
            stored
                .schedule
                .iter()
                .map(|entry| (entry.effective_from, entry.keys[0].id.as_str()))
                .collect::<Vec<_>>(),
            [
                (instant(T0), old.as_str()),
                (instant(T1), new.as_str()),
                (instant(T2), new.as_str())
            ]
        );
        assert_eq!(
            get_signature_policy(&world.state, user(), &badges.id)
                .await
                .unwrap()
                .0
                .schedule,
            badges.schedule
        );
    }

    /// Lets everyone do everything but read a Signature Policy.
    struct PoliciesUnreadable;

    #[async_trait]
    impl AuthorizationChecker for PoliciesUnreadable {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            match &request.operation {
                AuthorizationOperation::Query { operation_name, .. } if *operation_name == GET_OPERATION => {
                    Err(AuthorizationError::Forbidden)
                }
                _ => Ok(()),
            }
        }
    }

    #[tokio::test]
    async fn a_key_in_use_is_told_with_its_policy_only_to_who_may_read_the_policy() {
        let (mut world, _) = world_with_provider().await;
        let key = provider_key(&world, ES256).await;
        let named = SignaturePolicyDraft {
            name: Some("Secret project".to_string()),
            ..draft(&["diploma"], vec![SigningEntryDraft::now(&[&key])])
        };
        create_signature_policy(&world.state, user(), &named).await.unwrap();
        let reason = |result: Result<(), DeleteKeyError>| match result {
            Err(DeleteKeyError::InUse { reason, .. }) => reason,
            other => panic!("expected a key in use, got {other:?}"),
        };

        let to_a_reader = reason(delete_key(&world.state, user(), &key).await);
        world.state.authorization_checker = Arc::new(PoliciesUnreadable);
        let to_anyone_else = reason(delete_key(&world.state, user(), &key).await);

        assert_eq!(to_a_reader, "the Signature Policy `Secret project` names it");
        assert_eq!(to_anyone_else, "a Signature Policy names it");
    }

    #[tokio::test]
    async fn a_key_is_replaced_only_by_who_may_and_only_by_a_key_that_exists() {
        let (world, _) = world_with_provider().await;
        let key = provider_key(&world, ES256).await;
        let reader = Caller::Actor(Actor::user("reader"));

        let forbidden = replace_signing_key(&world.state, reader, "missing", &key, EffectiveFrom::Now).await;
        let missing = replace_signing_key(&world.state, user(), "built-in-es256", "missing", EffectiveFrom::Now).await;
        let scheduled = replace_signing_key(
            &world.state,
            user(),
            "built-in-es256",
            &key,
            EffectiveFrom::At(instant(T1)),
        )
        .await
        .unwrap();

        // Who may not replace keys doesn't learn which exist.
        assert!(
            matches!(
                forbidden,
                Err(PolicyError::Authorization(AuthorizationError::Forbidden))
            ),
            "{forbidden:?}"
        );
        assert!(
            matches!(&missing, Err(PolicyError::KeyNotFound(id)) if id == "missing"),
            "{missing:?}"
        );
        assert_eq!(scheduled.policy_ids, [DEFAULT_POLICY_ID]);
        let listed = listed_keys(&world.state).await.unwrap();
        let built_in = listed.iter().find(|listed| listed.key.id == "built-in-es256").unwrap();
        assert_eq!((built_in.usage, built_in.retired), (KeyUsage::Signing, true));
    }
}
