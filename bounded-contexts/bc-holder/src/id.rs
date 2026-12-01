use architecturekit::{SubjectScheme, SubjectValuesError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::LazyLock;

/// The ID of a received offer, holder credential or presentation: a value `EventSourcingDB` allows as a segment of a
/// subject (A-Z, a-z, 0-9, `_`, `-`). [`architecturekit::Command::subject`] cannot fail, so an ID is checked when
/// a command is built, not when it is executed. The IDs `UniCore` generates are UUIDs, which pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Id(String);

static SEGMENT: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/{id}"));

impl Id {
    /// # Errors
    ///
    /// If `value` is not a segment of a subject.
    pub fn new(value: impl Into<String>) -> Result<Self, SubjectValuesError> {
        let value = value.into();
        SEGMENT.check(&[&value])?;
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Id {
    type Error = SubjectValuesError;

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
        assert!(Id::new("offer-1").is_ok());
        assert!(Id::new("a/b").is_err());
        assert!(Id::new("a.b").is_err());
        assert!(Id::new("").is_err());
        assert!(serde_json::from_value::<Id>(serde_json::json!("a b")).is_err());
    }
}
