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
    /// An entry names no algorithm.
    EntryWithoutAlgorithm,
    /// An entry of a Signature Policy names more than two algorithms.
    TooManyAlgorithms,
    /// An entry names an algorithm twice.
    DuplicateAlgorithm,
    /// An entry names an algorithm that policies can't name.
    AlgorithmNotAllowed,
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
    /// No key of an algorithm can sign for the issuing DID: an error for an entry that starts now, a warning for a
    /// later one.
    AlgorithmNotReady,
    /// The credentials of a template are issued in a format the algorithms of an entry can't sign: an error when a
    /// save or a deletion makes the entry decide for the template, a warning for what is stored.
    FormatNotSignable,
    /// The issuing DID method has one DID per algorithm, and an entry changes the algorithm.
    DidChangesWithAlgorithm,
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
