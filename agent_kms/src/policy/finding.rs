//! What validating a policy finds: errors, which refuse saving, and warnings, which don't.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use strum::Display;
use utoipa::ToSchema;

/// The kinds of findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Display, ToSchema)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum FindingType {
    /// Two Signature Policies other than the Default name the same template.
    PolicyConflict,
    /// A new entry is dated in the past.
    EntryInPast,
    /// Two entries are less than a minute apart.
    EntriesTooClose,
    /// An entry of the Default Verification Policy names no algorithm.
    EntryWithoutAlgorithm,
    /// An entry of a Signature Policy names no key.
    EntryWithoutKey,
    /// An entry of a Signature Policy names more than two keys.
    TooManyKeys,
    /// An entry names an algorithm twice, or two keys of one algorithm.
    DuplicateAlgorithm,
    /// An entry names an algorithm that policies can't name, or a key of one.
    AlgorithmNotAllowed,
    /// An entry names a key that doesn't exist.
    KeyNotFound,
    /// A new entry names a key that was replaced by another.
    KeyRetired,
    /// A key is replaced by itself, or by a key of another algorithm.
    ReplacementNotAllowed,
    /// An entry in the past is changed.
    PastEntryChanged,
    /// The Schedule has no entry.
    ScheduleEmpty,
    /// A Signature Policy other than the Default is created without templates.
    NoTemplates,
    /// A named template doesn't exist.
    TemplateNotFound,
    /// A template is newly named whose status isn't `draft` or `published`.
    TemplateNotNameable,
    /// A key can't sign for the issuing DID: an error for an entry that starts now, a warning for a later one.
    KeyNotReady,
    /// The credentials of a template are issued in a format the algorithms of an entry can't sign: an error when a
    /// save or a deletion makes the entry decide for the template, a warning for what is stored.
    FormatNotSignable,
    /// The issuing DID method has one DID per key, and an entry changes the key.
    DidChangesWithKey,
    /// Every template the policy named was deleted.
    CoversNoTemplates,
    /// A named template is archived.
    TemplateArchived,
}

/// One error or warning about a policy, with what it is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    #[serde(rename = "type")]
    pub kind: FindingType,
    pub message: String,
    /// The template the finding is about. Left out for a template the actor can't read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// The other policy of a Policy Conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// The key the finding is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// The algorithm the finding is about, or that of its key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// The start of the entry the finding is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<DateTime<Utc>>,
}

impl Finding {
    #[must_use]
    pub fn new(kind: FindingType, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            template_id: None,
            policy_id: None,
            key_id: None,
            algorithm: None,
            effective_from: None,
        }
    }

    #[must_use]
    pub fn with_template(mut self, template_id: impl Into<String>) -> Self {
        self.template_id = Some(template_id.into());
        self
    }

    #[must_use]
    pub fn with_policy(mut self, policy_id: impl Into<String>) -> Self {
        self.policy_id = Some(policy_id.into());
        self
    }

    #[must_use]
    pub fn with_key(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    #[must_use]
    pub fn with_algorithm(mut self, algorithm: impl Into<String>) -> Self {
        self.algorithm = Some(algorithm.into());
        self
    }

    #[must_use]
    pub fn with_effective_from(mut self, effective_from: DateTime<Utc>) -> Self {
        self.effective_from = Some(effective_from);
        self
    }
}

/// The messages of `findings`, joined for an error message.
#[must_use]
pub fn messages(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|finding| finding.message.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}
