//! Segments of subjects for IDs that callers choose or present, which may hold any character and be of any length,
//! while a segment of a subject may hold only `A-Za-z0-9_-`.

use sha2::{Digest as _, Sha256};

/// The segment that names the instance `id` of `aggregate` in the subjects of a bounded context: a name-based UUID
/// (version 8, from SHA-256, as RFC 9562 describes it) of `namespace`, the name of the aggregate and the ID, each hashed
/// after its length in bytes (eight bytes, big-endian). Every string, the empty one included, has a segment, of 36
/// characters, and the same ID always the same one.
///
/// `namespace` names the bounded context and versions the construction, for example
/// `unicore/authorization/subject-segment/v1`; a change of how segments are derived needs a new one.
#[must_use]
pub fn hashed_segment(namespace: &str, aggregate: &str, id: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [namespace, aggregate, id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_are_told_apart_by_their_lengths() {
        assert_ne!(hashed_segment("ns", "ab", "c"), hashed_segment("ns", "a", "bc"));
        assert_ne!(hashed_segment("ns1", "a", "b"), hashed_segment("ns2", "a", "b"));
        assert_eq!(hashed_segment("ns", "a", "b"), hashed_segment("ns", "a", "b"));
    }

    #[test]
    fn every_string_has_a_segment_of_36_characters() {
        let long = "a".repeat(2 * 1024 * 1024);
        for id in ["", "a/b", "ä ö\n\u{0}", long.as_str()] {
            let segment = hashed_segment("ns", "aggregate", id);
            assert_eq!(segment.len(), 36);
            assert!(segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
            assert_eq!(uuid::Uuid::parse_str(&segment).unwrap().get_version_num(), 8);
        }
    }
}
