use architecturekit::{Schema, SubjectScheme, SubjectValuesError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::LazyLock;

/// The ID of a received offer, holder credential or presentation: a value `EventSourcingDB` allows as a segment of a
/// subject (A-Z, a-z, 0-9, `_`, `-`), of at most [`Id::MAX_LEN`] characters, so that every subject of the context
/// built with it stays within the 1,024 characters the database allows. [`architecturekit::Command::subject`] cannot
/// fail, so an ID is checked when a command is built, not when it is executed. The IDs `UniCore` generates are UUIDs,
/// which pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Id(String);

static SEGMENT: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/{id}"));

/// Why a value is not an [`Id`].
#[derive(Debug, thiserror::Error)]
pub enum IdError {
    #[error(transparent)]
    NotASegment(#[from] SubjectValuesError),
    #[error("an ID takes at most {max} characters, not {length}", max = Id::MAX_LEN)]
    TooLong { length: usize },
}

impl Id {
    /// The longest ID: what the database allows for a subject, less the longest prefix of a subject of the context,
    /// `/holder/holder-credential/`.
    pub const MAX_LEN: usize = 1024 - "/holder/holder-credential/".len();

    /// # Errors
    ///
    /// If `value` is not a segment of a subject, or is longer than [`Id::MAX_LEN`].
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.len() > Self::MAX_LEN {
            return Err(IdError::TooLong { length: value.len() });
        }
        SEGMENT.check(&[&value])?;
        Ok(Self(value))
    }

    /// A new ID: a random UUID, as the HTTP handlers generated them, which is always an ID.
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
impl Schema for Id {
    fn schema() -> serde_json::Value {
        String::schema()
    }
}

impl TryFrom<String> for Id {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Id> for String {
    fn from(id: Id) -> Self {
        id.0
    }
}

impl AsRef<str> for Id {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_uuids_and_refuses_what_is_no_segment() {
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
            Err(IdError::TooLong { length }) if length == Id::MAX_LEN + 1
        ));
    }
}
