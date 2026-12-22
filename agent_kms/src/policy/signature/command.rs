use crate::policy::ports::TemplateInfo;
use crate::policy::schedule::{EffectiveFrom, EntryKey, SigningEntryDraft};
use chrono::{DateTime, Utc};
use shared_kernel::authorization::CommandOperation;

/// What a caller wants a Signature Policy to be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignaturePolicyDraft {
    /// Without a name, the policy is shown with a generated one. Ignored for the Default.
    pub name: Option<String>,
    pub description: Option<String>,
    /// The templates the policy names. Ignored for the Default, which covers every template no other policy names.
    pub template_ids: Vec<String>,
    /// The entries from now on; those of the past are kept as they are.
    pub schedule: Vec<SigningEntryDraft>,
}

#[derive(Debug)]
pub enum SignaturePolicyCommand {
    /// Creates the Default Signature Policy with its first entry, unless it exists.
    SeedDefaultPolicy { now: DateTime<Utc> },
    CreatePolicy {
        policy_id: String,
        draft: SignaturePolicyDraft,
        /// The moment of saving: where entries "from now" start, and what tells past entries from future ones.
        now: DateTime<Utc>,
        /// The templates as they are known at `now`. No entry may come to decide for one whose credentials its
        /// keys can't sign.
        templates: Vec<TemplateInfo>,
        /// The keys that exist at `now`. A new entry names no other.
        keys: Vec<EntryKey>,
    },
    UpdatePolicy {
        policy_id: String,
        draft: SignaturePolicyDraft,
        now: DateTime<Utc>,
        templates: Vec<TemplateInfo>,
        keys: Vec<EntryKey>,
    },
    DeletePolicy {
        policy_id: String,
        now: DateTime<Utc>,
        templates: Vec<TemplateInfo>,
    },
    /// Replaces a key by another of its algorithm in every policy: from `effective_from` on, the entries that name
    /// `key` name `replacement` instead. `key` is retired from the moment of saving.
    ReplaceKey {
        key: EntryKey,
        replacement: EntryKey,
        effective_from: EffectiveFrom,
        now: DateTime<Utc>,
    },
}

impl CommandOperation for SignaturePolicyCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::SeedDefaultPolicy { .. } => "kms.signature_policies.seed",
            Self::CreatePolicy { .. } => CREATE_OPERATION,
            Self::UpdatePolicy { .. } => UPDATE_OPERATION,
            Self::DeletePolicy { .. } => "kms.signature_policies.delete",
            Self::ReplaceKey { .. } => "kms.signature_policies.replace_key",
        }
    }
}

pub(crate) const CREATE_OPERATION: &str = "kms.signature_policies.create";
pub(crate) const UPDATE_OPERATION: &str = "kms.signature_policies.update";

/// Validating a draft changes no state. It is allowed to whoever may save what is validated, so it is authorized like
/// the command that would save it.
#[derive(Debug, Clone, Copy)]
pub enum ValidateSignaturePolicy {
    AsCreate,
    AsUpdate,
}

impl CommandOperation for ValidateSignaturePolicy {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::AsCreate => CREATE_OPERATION,
            Self::AsUpdate => UPDATE_OPERATION,
        }
    }
}
