//! SD-JWTs in JWS General JSON Serialization (RFC 9901 §8.3, on top of RFC 7515 §7.2.1): one payload carrying
//! several signatures. A credential signed with two algorithms, Dual Signing, is serialized this way; a credential
//! signed with one keeps the compact serialization.
//!
//! This module only reads and writes the serialization. It verifies nothing.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use identity_kit::jose::{JwsAlgorithm, JwsHeader};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

/// Why a value is not an SD-JWT in JWS General JSON Serialization.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SdJwtJsonError {
    #[error("not a JSON object with `payload` and `signatures`: {0}")]
    NotJson(String),
    #[error("an SD-JWT in JSON serialization needs at least one signature")]
    NoSignature,
    #[error("the protected header of signature {index} is not the base64url of a JOSE header: {reason}")]
    InvalidProtectedHeader { index: usize, reason: String },
    /// RFC 9901 §8.3: `disclosures` and `kb_jwt` live in the first unprotected header only.
    #[error("`{parameter}` is only allowed in the unprotected header of the first signature")]
    MisplacedParameter { parameter: &'static str },
    #[error("a compact SD-JWT has an issuer-signed JWT of three parts, then its disclosures")]
    InvalidCompact,
}

/// The unprotected header of one signature.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnprotectedHeader {
    /// The Disclosures of the SD-JWT. Present in the first signature only, also when there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosures: Option<Vec<String>>,
    /// The Key Binding JWT of an SD-JWT+KB. Present in the first signature only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_jwt: Option<String>,
    /// Every other parameter. None of them is protected against tampering.
    #[serde(flatten)]
    pub additional: Map<String, Value>,
}

impl UnprotectedHeader {
    fn is_empty(&self) -> bool {
        self.disclosures.is_none() && self.kb_jwt.is_none() && self.additional.is_empty()
    }
}

/// One signature over the payload: `signature` signs `protected || '.' || payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// The base64url of the protected JOSE header.
    pub protected: String,
    #[serde(default, skip_serializing_if = "UnprotectedHeader::is_empty")]
    pub header: UnprotectedHeader,
    /// The base64url of the signature.
    pub signature: String,
}

impl Signature {
    /// The protected header. Its `alg` and `kid` name the algorithm and the key of this signature.
    ///
    /// # Errors
    ///
    /// When the protected header is not the base64url of a JOSE header with an algorithm this instance knows.
    pub fn protected_header(&self) -> Result<JwsHeader, String> {
        let json = URL_SAFE_NO_PAD
            .decode(&self.protected)
            .map_err(|error| error.to_string())?;
        serde_json::from_slice(&json).map_err(|error| error.to_string())
    }

    /// The name of the algorithm in the protected header, also when this instance doesn't know the algorithm.
    #[must_use]
    pub fn algorithm_name(&self) -> Option<String> {
        let json = URL_SAFE_NO_PAD.decode(&self.protected).ok()?;
        let header: Map<String, Value> = serde_json::from_slice(&json).ok()?;
        header.get("alg")?.as_str().map(str::to_owned)
    }
}

/// An SD-JWT, or SD-JWT+KB, in JWS General JSON Serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdJwtJson {
    /// The base64url of the payload every signature signs.
    pub payload: String,
    pub signatures: Vec<Signature>,
}

impl SdJwtJson {
    /// Whether `value` looks like a JSON-serialized SD-JWT instead of a compact one. A compact SD-JWT starts with the
    /// base64url of a header and never with a brace.
    #[must_use]
    pub fn is_json(value: &str) -> bool {
        value.trim_start().starts_with('{')
    }

    /// Reads a JSON-serialized SD-JWT. Nothing is verified.
    ///
    /// # Errors
    ///
    /// When `value` is not such an object, has no signature, or carries `disclosures` or `kb_jwt` outside the first
    /// unprotected header.
    pub fn parse(value: &str) -> Result<Self, SdJwtJsonError> {
        let sd_jwt: Self = serde_json::from_str(value).map_err(|error| SdJwtJsonError::NotJson(error.to_string()))?;
        sd_jwt.checked()
    }

    /// Reads a JSON-serialized SD-JWT from a JSON value. Nothing is verified.
    ///
    /// # Errors
    ///
    /// As [`parse`](Self::parse).
    pub fn from_value(value: &Value) -> Result<Self, SdJwtJsonError> {
        let sd_jwt: Self =
            serde_json::from_value(value.clone()).map_err(|error| SdJwtJsonError::NotJson(error.to_string()))?;
        sd_jwt.checked()
    }

    fn checked(self) -> Result<Self, SdJwtJsonError> {
        if self.signatures.is_empty() {
            return Err(SdJwtJsonError::NoSignature);
        }
        for signature in self.signatures.iter().skip(1) {
            if signature.header.disclosures.is_some() {
                return Err(SdJwtJsonError::MisplacedParameter {
                    parameter: "disclosures",
                });
            }
            if signature.header.kb_jwt.is_some() {
                return Err(SdJwtJsonError::MisplacedParameter { parameter: "kb_jwt" });
            }
        }
        Ok(self)
    }

    /// Combines compact SD-JWTs over the same payload and the same Disclosures, one per signature, in the order
    /// given. The Disclosures and the Key Binding JWT are taken from the first.
    ///
    /// # Errors
    ///
    /// When `compact` is empty, one of them is not a compact SD-JWT, or their payloads differ.
    pub fn from_compact(compact: &[&str]) -> Result<Self, SdJwtJsonError> {
        let mut payload: Option<String> = None;
        let mut signatures = Vec::new();

        for (index, sd_jwt) in compact.iter().enumerate() {
            let mut parts = sd_jwt.split('~');
            let jwt = parts.next().ok_or(SdJwtJsonError::InvalidCompact)?;
            let rest: Vec<&str> = parts.collect();
            let mut jwt_parts = jwt.split('.');
            let (Some(protected), Some(jwt_payload), Some(signature), None) =
                (jwt_parts.next(), jwt_parts.next(), jwt_parts.next(), jwt_parts.next())
            else {
                return Err(SdJwtJsonError::InvalidCompact);
            };
            if payload.get_or_insert_with(|| jwt_payload.to_owned()) != jwt_payload {
                return Err(SdJwtJsonError::InvalidCompact);
            }

            // `<jwt>~<disclosure>~...~` ends with an empty part; `<jwt>~...~<kb-jwt>` ends with the Key Binding JWT.
            let header = if index == 0 {
                let (kb_jwt, disclosures) = rest.split_last().ok_or(SdJwtJsonError::InvalidCompact)?;
                UnprotectedHeader {
                    disclosures: Some(disclosures.iter().map(ToString::to_string).collect()),
                    kb_jwt: Some((*kb_jwt).to_owned()).filter(|kb_jwt| !kb_jwt.is_empty()),
                    additional: Map::new(),
                }
            } else {
                UnprotectedHeader::default()
            };
            signatures.push(Signature {
                protected: protected.to_owned(),
                header,
                signature: signature.to_owned(),
            });
        }

        Self {
            payload: payload.ok_or(SdJwtJsonError::NoSignature)?,
            signatures,
        }
        .checked()
    }

    /// The Disclosures, from the first unprotected header.
    #[must_use]
    pub fn disclosures(&self) -> &[String] {
        self.signatures
            .first()
            .and_then(|signature| signature.header.disclosures.as_deref())
            .unwrap_or_default()
    }

    /// The Key Binding JWT of an SD-JWT+KB.
    #[must_use]
    pub fn kb_jwt(&self) -> Option<&str> {
        self.signatures.first()?.header.kb_jwt.as_deref()
    }

    /// The issuer-signed JWT of signature `index` in compact serialization: what that signature alone verifies.
    #[must_use]
    pub fn compact_jwt(&self, index: usize) -> Option<String> {
        let signature = self.signatures.get(index)?;
        Some(format!(
            "{}.{}.{}",
            signature.protected, self.payload, signature.signature
        ))
    }

    /// The compact SD-JWT, or SD-JWT+KB, as signature `index` alone makes it: its issuer-signed JWT, the Disclosures
    /// and the Key Binding JWT.
    ///
    /// The `sd_hash` of a Key Binding JWT is computed over the compact form of the first signature (RFC 9901 §8.1),
    /// so only `compact(0)` is an SD-JWT+KB whose key binding holds.
    #[must_use]
    pub fn compact(&self, index: usize) -> Option<String> {
        let mut compact = self.compact_jwt(index)?;
        for disclosure in self.disclosures() {
            compact.push('~');
            compact.push_str(disclosure);
        }
        compact.push('~');
        if let Some(kb_jwt) = self.kb_jwt() {
            compact.push_str(kb_jwt);
        }
        Some(compact)
    }

    /// The algorithm of each signature, in order. `None` for an algorithm this instance doesn't know.
    #[must_use]
    pub fn algorithms(&self) -> Vec<Option<JwsAlgorithm>> {
        self.signatures
            .iter()
            .map(|signature| signature.protected_header().ok().map(|header| header.alg))
            .collect()
    }

    /// This SD-JWT as a JSON value.
    ///
    /// # Panics
    ///
    /// Never: the serialization holds only strings.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("an SD-JWT in JSON serialization is JSON")
    }
}

impl std::fmt::Display for SdJwtJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_value().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn b64(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(value.to_string())
    }

    fn compact(alg: &str, kid: &str, suffix: &str) -> String {
        format!(
            "{}.{}.c2lnbmF0dXJl{suffix}",
            b64(&json!({ "alg": alg, "kid": kid })),
            b64(&json!({ "iss": "did:web:example.org" })),
        )
    }

    #[test]
    fn combines_two_compact_sd_jwts_over_one_payload() {
        let es256 = compact("ES256", "did:web:example.org#es256", "~WyJhIl0~WyJiIl0~");
        let ml_dsa = compact("ML-DSA-65", "did:web:example.org#ml-dsa", "~WyJhIl0~WyJiIl0~");

        let sd_jwt = SdJwtJson::from_compact(&[&es256, &ml_dsa]).unwrap();

        assert_eq!(sd_jwt.disclosures(), ["WyJhIl0", "WyJiIl0"]);
        assert_eq!(sd_jwt.kb_jwt(), None);
        assert_eq!(
            sd_jwt.algorithms(),
            [Some(JwsAlgorithm::ES256), Some(JwsAlgorithm::MlDsa65)]
        );
        assert_eq!(sd_jwt.compact(0).unwrap(), es256);
        assert_eq!(sd_jwt.compact(1).unwrap(), ml_dsa);
        // RFC 9901 §8.3: Disclosures are in the first unprotected header, and no other.
        assert_eq!(
            sd_jwt.to_value()["signatures"][0]["header"]["disclosures"],
            json!(["WyJhIl0", "WyJiIl0"])
        );
        assert_eq!(sd_jwt.to_value()["signatures"][1].get("header"), None);
        assert_eq!(SdJwtJson::parse(&sd_jwt.to_string()).unwrap(), sd_jwt);
    }

    #[test]
    fn keeps_an_empty_list_of_disclosures() {
        let sd_jwt = SdJwtJson::from_compact(&[&compact("ES256", "kid", "~")]).unwrap();

        assert_eq!(sd_jwt.to_value()["signatures"][0]["header"]["disclosures"], json!([]));
        assert_eq!(sd_jwt.compact(0).unwrap(), compact("ES256", "kid", "~"));
    }

    #[test]
    fn carries_the_key_binding_jwt_in_the_first_header() {
        let with_kb = compact("ES256", "kid", "~WyJhIl0~a.b.c");

        let sd_jwt = SdJwtJson::from_compact(&[&with_kb, &compact("EdDSA", "other", "~WyJhIl0~a.b.c")]).unwrap();

        assert_eq!(sd_jwt.kb_jwt(), Some("a.b.c"));
        assert_eq!(sd_jwt.compact(0).unwrap(), with_kb);
    }

    #[test]
    fn refuses_signatures_over_different_payloads() {
        let other = format!(
            "{}.{}.c2ln~",
            b64(&json!({ "alg": "EdDSA" })),
            b64(&json!({ "iss": "did:web:other.example" }))
        );

        let result = SdJwtJson::from_compact(&[&compact("ES256", "kid", "~"), &other]);

        assert_eq!(result, Err(SdJwtJsonError::InvalidCompact));
    }

    #[test]
    fn refuses_disclosures_outside_the_first_header() {
        let value = json!({
            "payload": "e30",
            "signatures": [
                { "protected": "e30", "signature": "c2ln", "header": { "disclosures": [] } },
                { "protected": "e30", "signature": "c2ln", "header": { "disclosures": ["WyJhIl0"] } },
            ]
        });

        assert_eq!(
            SdJwtJson::from_value(&value),
            Err(SdJwtJsonError::MisplacedParameter {
                parameter: "disclosures"
            })
        );
    }

    #[test]
    fn refuses_an_object_without_signatures() {
        assert_eq!(
            SdJwtJson::parse(r#"{"payload":"e30","signatures":[]}"#),
            Err(SdJwtJsonError::NoSignature)
        );
        assert!(matches!(
            SdJwtJson::parse(r#"{"payload":"e30"}"#),
            Err(SdJwtJsonError::NotJson(_))
        ));
    }

    #[test]
    fn names_an_algorithm_it_does_not_know() {
        let sd_jwt = SdJwtJson::from_compact(&[&compact("XYZ1", "kid", "~")]).unwrap();

        assert_eq!(sd_jwt.algorithms(), [None]);
        assert_eq!(sd_jwt.signatures[0].algorithm_name().as_deref(), Some("XYZ1"));
    }

    #[test]
    fn tells_json_from_compact_serialization() {
        assert!(SdJwtJson::is_json(" {\"payload\":\"e30\"}"));
        assert!(!SdJwtJson::is_json("eyJhbGciOiJFUzI1NiJ9.e30.c2ln~"));
    }
}
