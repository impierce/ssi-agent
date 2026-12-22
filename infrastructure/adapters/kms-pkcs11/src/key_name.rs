//! How a key on the token is named.

use agent_kms::adapter::KeyRefusal;
use identity_kit::keys::KeyId;

/// The length of an RFC 7638 SHA-256 thumbprint in base64url.
const THUMBPRINT_LENGTH: usize = 43;
const SEPARATOR: char = '#';

/// What a key id names: the key a label names now, or for good the one key with that label and thumbprint.
///
/// PKCS#11 names a key by its label only, which can later name another key. A key id therefore pins the key as
/// `<label>#<thumbprint of its public key>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyName {
    pub label: KeyId,
    pub thumbprint: Option<String>,
}

impl KeyName {
    pub fn parse(key: &KeyId) -> Self {
        match key.as_str().rsplit_once(SEPARATOR) {
            Some((label, thumbprint)) if is_thumbprint(thumbprint) => Self {
                label: KeyId::new(label),
                thumbprint: Some(thumbprint.to_string()),
            },
            _ => Self {
                label: key.clone(),
                thumbprint: None,
            },
        }
    }

    /// The id that names the key with `label` and `thumbprint` for good.
    pub fn pinned(label: &KeyId, thumbprint: &str) -> KeyId {
        KeyId::new(format!("{label}{SEPARATOR}{thumbprint}"))
    }
}

fn is_thumbprint(text: &str) -> bool {
    text.len() == THUMBPRINT_LENGTH
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Refuses a label no key can be named by: an empty one, one with control characters, or one that reads as a pinned
/// key id.
pub fn check_label(label: &str) -> Result<(), KeyRefusal> {
    let reason = if label.trim().is_empty() {
        "A label can't be empty"
    } else if label.chars().any(char::is_control) {
        "A label can't have control characters"
    } else if KeyName::parse(&KeyId::new(label)).thumbprint.is_some() {
        "A label can't end in `#` and a key thumbprint, which is how UniCore names a key for good"
    } else {
        return Ok(());
    };
    Err(KeyRefusal::InvalidLabel(reason.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    #[test]
    fn a_pinned_id_is_parsed_into_its_label_and_thumbprint() {
        let label = KeyId::new("issuer#1");

        let name = KeyName::parse(&KeyName::pinned(&label, THUMBPRINT));

        assert_eq!(
            name,
            KeyName {
                label,
                thumbprint: Some(THUMBPRINT.to_string())
            }
        );
    }

    #[test]
    fn a_label_with_the_separator_pins_nothing() {
        assert_eq!(KeyName::parse(&KeyId::new("issuer#1")).thumbprint, None);
    }

    #[test]
    fn refuses_labels_that_can_not_name_a_key() {
        for label in ["", "  ", "issuer\n", &format!("issuer#{THUMBPRINT}")] {
            assert!(check_label(label).is_err(), "{label:?}");
        }
    }

    #[test]
    fn takes_labels_with_spaces_and_punctuation() {
        assert_eq!(check_label("Issuer key #1 (2026)"), Ok(()));
    }
}
