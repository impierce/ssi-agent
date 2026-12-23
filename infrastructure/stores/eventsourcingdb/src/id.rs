use architecturekit::{Schema, SubjectScheme, SubjectValuesError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::LazyLock;

/// The ID of an aggregate instance: a value `EventSourcingDB` allows as a segment of a subject (A-Z, a-z, 0-9, `_`,
/// `-`), of at most `MAX_LEN` characters. A bounded context sets `MAX_LEN` to what the database allows for a subject,
/// 1,024 characters, less the longest prefix of its subjects, so that every subject built with an ID stays within the
/// limit (see [`max_len_after`]). [`architecturekit::Command::subject`] cannot fail, so an ID is checked when a command
/// is built, not when it is executed. The IDs `UniCore` generates are UUIDs, which pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SubjectId<const MAX_LEN: usize>(String);

/// The longest a subject may be, in characters, as `EventSourcingDB` allows it.
pub const MAX_SUBJECT_LEN: usize = 1024;

/// The longest ID that keeps every subject that starts with `prefix` within [`MAX_SUBJECT_LEN`].
#[must_use]
pub const fn max_len_after(prefix: &str) -> usize {
    MAX_SUBJECT_LEN - prefix.len()
}

static SEGMENT: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/{id}"));

/// Why a value is not a [`SubjectId`].
#[derive(Debug, thiserror::Error)]
pub enum IdError {
    #[error(transparent)]
    NotASegment(#[from] SubjectValuesError),
    #[error("an ID takes at most {max} characters, not {length}")]
    TooLong { length: usize, max: usize },
}

impl<const MAX_LEN: usize> SubjectId<MAX_LEN> {
    /// The longest ID.
    pub const MAX_LEN: usize = MAX_LEN;

    /// # Errors
    ///
    /// If `value` is not a segment of a subject, or is longer than `MAX_LEN`.
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.len() > MAX_LEN {
            return Err(IdError::TooLong {
                length: value.len(),
                max: MAX_LEN,
            });
        }
        SEGMENT.check(&[&value])?;
        Ok(Self(value))
    }

    /// A new ID: a random UUID, as the HTTP handlers generate them, which is always an ID.
    #[must_use]
    pub fn generate() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Written as a string. The schema says no more, as that of a `String`, since a registered schema cannot change and
/// the events that hold an ID registered theirs with a `String`.
impl<const MAX_LEN: usize> Schema for SubjectId<MAX_LEN> {
    fn schema() -> serde_json::Value {
        String::schema()
    }
}

impl<const MAX_LEN: usize> TryFrom<String> for SubjectId<MAX_LEN> {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<const MAX_LEN: usize> From<SubjectId<MAX_LEN>> for String {
    fn from(id: SubjectId<MAX_LEN>) -> Self {
        id.0
    }
}

impl<const MAX_LEN: usize> AsRef<str> for SubjectId<MAX_LEN> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<const MAX_LEN: usize> fmt::Display for SubjectId<MAX_LEN> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Id = SubjectId<{ max_len_after("/holder/holder-credential/") }>;

    #[test]
    fn takes_uuids_and_refuses_what_is_no_segment() {
        assert_eq!(Id::MAX_LEN, 998);
        assert!(Id::new(uuid::Uuid::new_v4().to_string()).is_ok());
        assert!(Id::new(Id::generate().as_str()).is_ok());
        assert!(Id::new("offer-1").is_ok());
        assert!(Id::new("a/b").is_err());
        assert!(Id::new("a.b").is_err());
        assert!(Id::new("").is_err());
        assert!(serde_json::from_value::<Id>(serde_json::json!("a b")).is_err());
        assert!(Id::new("a".repeat(Id::MAX_LEN)).is_ok());
        assert!(matches!(
            Id::new("a".repeat(Id::MAX_LEN + 1)),
            Err(IdError::TooLong { length, max }) if length == Id::MAX_LEN + 1 && max == Id::MAX_LEN
        ));
    }
}
