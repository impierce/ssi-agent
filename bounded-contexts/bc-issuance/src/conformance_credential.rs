//! The scenarios of the aggregate `credential` against its deciders, each feature with the issuer its name gives: the
//! test subject of the secret manager, the test subject without verification methods, and the test subject whose keys
//! are unavailable. The clock stands still at a whole second, the time the signed credentials carry.

use crate::conformance::{data, decide, model, size, typed_events, ISSUANCE};
use crate::credential::{
    add_notification, create_signed_credential, create_unsigned_credential, sign_credential, update_credential_status,
    AddNotification, CreateSignedCredential, CreateUnsignedCredential, CredentialEvent, CredentialExpiry,
    CredentialStatus, Data, SignCredential, UpdateCredentialStatus,
};
use crate::services::Services;
use crate::subjects::CredentialId;
use crate::test_utils::{counted_ids, ManualClock, SeededRandomness};
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::{config, get_preferred_did_method, get_preferred_signing_algorithm, SupportedDidMethod};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SubsecRound as _, Utc};
use identity_kit::jose::JwsAlgorithm;
use model_conformance::{run_features, Fixtures, Message, Model, Outcome, ScenarioAdapter};
use oid4vc_core::{Sign as _, Subject as _};
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::notification_request::NotificationRequest;
use oid4vci::proofs::Proofs;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

pub(crate) const CREDENTIAL: &str = "credential";

/// The features of the aggregate, by name. Each is run with the issuer its name gives.
const FEATURES: [&str; 3] = [
    "credential",
    "credential-with-unavailable-issuer-key",
    "credential-without-issuer-did",
];

/// The ID of the credentials of the scenarios, and their `id` as W3C credentials.
const CREDENTIAL_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

/// The holder of the scenarios and the key of its key proof.
const HOLDER: &str = "did:example:holder";
const HOLDER_KEY: &str = "did:example:holder#key-1";

/// The model with only the feature `feature` among the features of aggregates of this bounded context.
pub(crate) fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    model
        .features
        .retain(|candidate| candidate.scope.bounded_context.as_deref() != Some(ISSUANCE) || candidate.name == feature);
    model
}

#[test]
fn every_feature_of_credential_is_run() {
    let features: BTreeSet<String> = model()
        .features_of(ISSUANCE, CREDENTIAL)
        .map(|feature| feature.name.clone())
        .collect();
    assert_eq!(features, FEATURES.into_iter().map(String::from).collect());
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUnsignedData {
    credential_id: String,
    template_id: Option<String>,
    data: Data,
    credential_configuration: Box<CredentialConfigurationsSupportedObject>,
    expires_at: CredentialExpiry,
    #[serde(default)]
    signing_algorithm: Option<JwsAlgorithm>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSignedData {
    credential_id: String,
    template_id: Option<String>,
    signed_credential: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignData {
    credential_id: String,
    subject_id: Option<String>,
    overwrite: bool,
    proofs: Option<Proofs>,
    status_list_id: String,
    index: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationData {
    credential_id: String,
    notification: NotificationRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusData {
    credential_id: String,
    credential_status: CredentialStatus,
}

fn id(credential_id: String) -> Result<CredentialId, String> {
    CredentialId::new(credential_id).map_err(|error| error.to_string())
}

/// The status list URL of `status_list_id` in the test configuration, as the facade builds it.
pub(crate) fn status_list_url(status_list_id: &str) -> Result<url::Url, String> {
    let id = crate::subjects::StatusListId::new(status_list_id).map_err(|error| error.to_string())?;
    crate::facade::status_list_url(&id).map_err(|error| error.to_string())
}

/// Runs the scenarios of credentials on the deciders, with `issuer` and `services`.
pub(crate) struct CredentialAdapter {
    pub(crate) issuer: Arc<Subject>,
    pub(crate) services: Services,
}

impl ScenarioAdapter for CredentialAdapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let history = typed_events::<CredentialEvent>(CREDENTIAL, history)?;
        let Message { name, data: when } = when;
        let services = self.services.clone();
        match name.as_str() {
            "create-unsigned-credential" => {
                let CreateUnsignedData {
                    credential_id,
                    template_id,
                    data: claims,
                    credential_configuration,
                    expires_at,
                    signing_algorithm,
                } = data(when)?;
                let command = CreateUnsignedCredential {
                    credential_id: id(credential_id)?,
                    template_id,
                    data: claims,
                    credential_configuration,
                    expires_at,
                    issuer_name: config().display.first().map(|display| display.name.clone()),
                    signing_algorithm,
                    did_method: get_preferred_did_method(),
                };
                let decider = create_unsigned_credential(size(), services, Arc::clone(&self.issuer));
                decide(&decider, history, command).await
            }
            "create-signed-credential" => {
                let CreateSignedData {
                    credential_id,
                    template_id,
                    signed_credential,
                } = data(when)?;
                let command = CreateSignedCredential {
                    credential_id: id(credential_id)?,
                    template_id,
                    signed_credential,
                };
                decide(&create_signed_credential(size(), services), history, command).await
            }
            "sign-credential" => {
                let SignData {
                    credential_id,
                    subject_id,
                    overwrite,
                    proofs,
                    status_list_id,
                    index,
                } = data(when)?;
                let command = SignCredential {
                    credential_id: id(credential_id)?,
                    subject_id,
                    overwrite,
                    proofs,
                    status_list_url: status_list_url(&status_list_id)?,
                    status_list_id,
                    index,
                    did_method: get_preferred_did_method(),
                    preferred_algorithm: get_preferred_signing_algorithm(),
                };
                let decider = sign_credential(size(), services, Arc::clone(&self.issuer));
                decide(&decider, history, command).await
            }
            "add-notification" => {
                let NotificationData {
                    credential_id,
                    notification,
                } = data(when)?;
                let command = AddNotification {
                    credential_id: id(credential_id)?,
                    notification,
                };
                decide(&add_notification(size(), services), history, command).await
            }
            "update-credential-status" => {
                let StatusData {
                    credential_id,
                    credential_status,
                } = data(when)?;
                let command = UpdateCredentialStatus {
                    credential_id: id(credential_id)?,
                    credential_status,
                };
                decide(&update_credential_status(size(), services), history, command).await
            }
            other => Err(format!("no command `{other}` of `{CREDENTIAL}`")),
        }
    }
}

/// A JSON segment of a JWT, decoded.
fn jwt_segment(text: &str) -> Result<Value, String> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

/// The claims of an SD-JWT with every disclosure put in place of its digest, without `_sd` and `_sd_alg`.
fn disclosed(payload: Value, disclosures: &[&str]) -> Result<Value, String> {
    use sha2::{Digest as _, Sha256};

    fn put(value: Value, by_digest: &mut HashMap<String, (String, Value)>) -> Value {
        match value {
            Value::Object(mut members) => {
                let digests = members.remove("_sd");
                members.remove("_sd_alg");
                for digest in digests
                    .iter()
                    .flat_map(|digests| digests.as_array().into_iter().flatten())
                {
                    if let Some((name, value)) = digest.as_str().and_then(|digest| by_digest.remove(digest)) {
                        members.insert(name, value);
                    }
                }
                Value::Object(
                    members
                        .into_iter()
                        .map(|(name, value)| (name, put(value, by_digest)))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.into_iter().map(|item| put(item, by_digest)).collect()),
            other => other,
        }
    }

    let mut by_digest = HashMap::new();
    for disclosure in disclosures.iter().filter(|disclosure| !disclosure.is_empty()) {
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()));
        let Value::Array(parts) = jwt_segment(disclosure)? else {
            return Err(format!("the disclosure `{disclosure}` is no array"));
        };
        let [_, Value::String(name), value] = &parts[..] else {
            return Err(format!("the disclosure `{disclosure}` is no object property"));
        };
        by_digest.insert(digest, (name.clone(), value.clone()));
    }
    let claims = put(payload, &mut by_digest);
    if !by_digest.is_empty() {
        return Err(format!("{} disclosures are referenced by no digest", by_digest.len()));
    }
    Ok(claims)
}

/// Checks that a value is a credential of the type `typ` signed by the instance's verification method `kid`, as a JWT
/// or, with disclosures, an SD-JWT, whose claims, every disclosure put in place, are `claims`.
pub(crate) fn signed_credential(
    subject: Arc<Subject>,
    kid: String,
    typ: &'static str,
    claims: Value,
) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let mut parts = text.split('~');
        let jwt = parts.next().unwrap_or_default();
        let disclosures: Vec<&str> = parts.collect();
        let header = jsonwebtoken::decode_header(jwt).map_err(|error| error.to_string())?;
        if header.typ.as_deref() != Some(typ) || header.kid.as_deref() != Some(kid.as_str()) {
            return Err(format!(
                "the header names {:?} and {:?}, not `{typ}` and `{kid}`",
                header.typ, header.kid
            ));
        }
        let key = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(subject.resolve_public_key(&kid))
        })
        .map_err(|error| error.to_string())?;
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        let payload: Value = jsonwebtoken::decode(
            jwt,
            &key.to_decoding_key().map_err(|error| error.to_string())?,
            &validation,
        )
        .map_err(|error| format!("the signature does not verify: {error}"))?
        .claims;
        let actual = disclosed(payload, &disclosures)?;
        if actual == claims {
            Ok(())
        } else {
            Err(format!("the claims are\n{actual:#}\nnot\n{claims:#}"))
        }
    }
}

/// A key proof whose header names [`HOLDER_KEY`]; its signature is no signature, which the decider does not check.
fn key_proof() -> String {
    let header =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "typ": "openid4vci-proof+jwt", "kid": HOLDER_KEY }).to_string());
    format!("{header}.e30.ZXhhbXBsZS1zaWduYXR1cmU")
}

/// The `@context` the VC data model 1.1 or 2.0 gives a W3C credential, with `logo_uri`.
fn context(version: u8) -> Value {
    let base = if version == 1 {
        "https://www.w3.org/2018/credentials/v1"
    } else {
        "https://www.w3.org/ns/credentials/v2"
    };
    json!([base, { "logo_uri": { "@id": "https://www.iana.org/assignments/jwt#logo_uri", "@type": "@id" } }])
}

/// The `credentialStatus` and the status claim of the entry `index` of `status_list_id`.
fn status_of(status_list_id: &str, index: usize) -> (Value, Value) {
    let url = format!("https://my-domain.example.org/ietf-oauth-token-status-list/{status_list_id}");
    (
        json!({ "type": "statuslist+jwt", "id": url, "uri": url, "idx": index }),
        json!({ "status_list": { "idx": index, "uri": url } }),
    )
}

/// The DID and the verification method `subject` signs with for the preferred DID method and `algorithm`.
async fn signs_as(subject: &Subject, algorithm: jsonwebtoken::Algorithm) -> (String, String) {
    let did_method = get_preferred_did_method().to_string();
    (
        subject.identifier(&did_method, algorithm).await.unwrap(),
        subject.key_id(&did_method, algorithm).await.unwrap(),
    )
}

/// The fixtures of the scenarios, for an issuer whose DID is `issuer_did` and whose verification method is `kid`,
/// signing at `time`, and which signs with `ES256` as `es256`, a DID and a verification method.
fn fixtures(
    subject: &Arc<Subject>,
    (issuer_did, kid): (&str, &str),
    es256: (&str, &str),
    time: DateTime<Utc>,
) -> Fixtures {
    let urn = format!("urn:uuid:{CREDENTIAL_ID}");
    let signing_time = time.timestamp();
    let signing_date = time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let jwt_vc_json = |issuer_did: &str, status_list_id: &str, index: usize| {
        let (credential_status, status) = status_of(status_list_id, index);
        json!({
            "iss": issuer_did,
            "sub": HOLDER,
            "iat": signing_time,
            "nbf": signing_time,
            "jti": urn,
            "vc": {
                "@context": context(1),
                "type": ["VerifiableCredential"],
                "id": urn,
                "name": "Example",
                "issuer": { "name": "UniCore", "id": issuer_did },
                "credentialSubject": { "name": "Example Holder", "id": HOLDER },
                "issuanceDate": signing_date,
                "validFrom": signing_date,
                "credentialStatus": credential_status,
            },
            "status": status,
        })
    };
    let (credential_status, status) = status_of("status-list-1", 123);
    let vc_sd_jwt = json!({
        "@context": context(2),
        "type": ["VerifiableCredential", "ExampleCredential"],
        "id": urn,
        "name": "Example",
        "issuer": { "name": "UniCore", "id": issuer_did },
        "credentialSubject": { "name": "Example Holder", "id": HOLDER },
        "validUntil": "2030-01-01T00:00:00Z",
        "expirationDate": "2030-01-01T00:00:00Z",
        "issuanceDate": signing_date,
        "validFrom": signing_date,
        "credentialStatus": credential_status,
        "status": status,
        "jti": urn,
        "iss": issuer_did,
        "cnf": { "kid": HOLDER_KEY },
    });
    let dc_sd_jwt = json!({
        "vct": "https://my-domain.example.org/vct/dGVtcGxhdGUtMQ/0",
        "name": "Example Holder",
        "jti": urn,
        "iss": issuer_did,
        "iat": signing_time,
        "nbf": signing_time,
        "status": status,
        "cnf": { "kid": HOLDER_KEY },
    });
    let signer =
        |typ: &'static str, claims: Value| signed_credential(Arc::clone(subject), kid.to_string(), typ, claims);

    Fixtures::new()
        .matcher("<random notification ID>", |value| match value.as_str() {
            Some(text) if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) => Ok(()),
            _ => Err(format!("{value} is no notification ID")),
        })
        .matcher("<time of the command>", move |value| {
            let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
            let actual = DateTime::parse_from_rfc3339(text).map_err(|error| format!("`{text}`: {error}"))?;
            if actual == time {
                Ok(())
            } else {
                Err(format!("`{text}` is not the time of the clock, {time}"))
            }
        })
        .value("<example signed credential>", "example-signed-credential")
        .value("<key proof of did:example:holder#key-1>", key_proof())
        .matcher(
            "<jwt_vc_json credential signed for did:example:holder at index 123 of status-list-1>",
            signer("JWT", jwt_vc_json(issuer_did, "status-list-1", 123)),
        )
        .matcher(
            "<jwt_vc_json credential signed with ES256 for did:example:holder at index 123 of status-list-1>",
            signed_credential(
                Arc::clone(subject),
                es256.1.to_string(),
                "JWT",
                jwt_vc_json(es256.0, "status-list-1", 123),
            ),
        )
        .matcher(
            "<jwt_vc_json credential signed for did:example:holder at index 7 of status-list-2>",
            signer("JWT", jwt_vc_json(issuer_did, "status-list-2", 7)),
        )
        .matcher(
            "<vc+sd-jwt credential signed for did:example:holder at index 123 of status-list-1, bound to did:example:holder#key-1>",
            signer("vc+sd-jwt", vc_sd_jwt),
        )
        .matcher(
            "<dc+sd-jwt credential signed at index 123 of status-list-1, bound to did:example:holder#key-1>",
            signer("dc+sd-jwt", dc_sd_jwt),
        )
}

/// A clock standing still at the last whole second, and services of it.
fn services_at_a_whole_second() -> (DateTime<Utc>, Services) {
    let time = Utc::now().trunc_subsecs(0);
    let clock = ManualClock::at(time);
    (
        time,
        Services::new(clock.clock(), counted_ids(), Arc::new(SeededRandomness::new(0))),
    )
}

async fn credential_behaves_as_modelled(feature: &str, issuer: Subject, fixtures: Fixtures, services: Services) {
    let model = with_only_feature(feature);
    let adapter = CredentialAdapter {
        issuer: Arc::new(issuer),
        services,
    };
    run_features(&model, ISSUANCE, CREDENTIAL, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn credential_behaves_as_modelled_with_the_test_subject() {
    let subject = Arc::new(Subject::test_subject().await);
    let (issuer_did, kid) = signs_as(&subject, get_preferred_signing_algorithm()).await;
    let (es256_did, es256_kid) = signs_as(&subject, jsonwebtoken::Algorithm::ES256).await;
    assert_ne!(kid, es256_kid);
    let (time, services) = services_at_a_whole_second();
    let fixtures = fixtures(&subject, (&issuer_did, &kid), (&es256_did, &es256_kid), time);
    credential_behaves_as_modelled("credential", Subject::test_subject().await, fixtures, services).await;
}

#[tokio::test]
#[serial_test::serial]
async fn credential_behaves_as_modelled_without_issuer_did() {
    let subject = Subject::test_subject().await;
    subject.verification_method_ids.lock().await.clear();
    let (_, services) = services_at_a_whole_second();
    credential_behaves_as_modelled("credential-without-issuer-did", subject, Fixtures::new(), services).await;
}

#[tokio::test]
#[serial_test::serial]
async fn credential_behaves_as_modelled_with_unavailable_issuer_key() {
    let subject = Subject::test_subject().await;
    for did_method in [SupportedDidMethod::Key, SupportedDidMethod::Jwk] {
        for algorithm in [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA] {
            let method = subject
                .get_verification_method_id(StorageKey::new(did_method, algorithm))
                .await
                .unwrap();
            subject
                .set_method_key(
                    method,
                    MethodKey::Unavailable("the key provider is unreachable".to_string()),
                )
                .await;
        }
    }
    let (_, services) = services_at_a_whole_second();
    credential_behaves_as_modelled(
        "credential-with-unavailable-issuer-key",
        subject,
        Fixtures::new(),
        services,
    )
    .await;
}
