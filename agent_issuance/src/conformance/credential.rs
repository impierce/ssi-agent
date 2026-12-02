//! The aggregate `credential` and the read model `credentials`.

use super::{
    assert_one_invariant_per_error, command_of, model, time_of_the_command_or_test_time, with_only_feature, ISSUANCE,
};
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::{get_preferred_did_method, get_preferred_signing_algorithm, SupportedDidMethod};
use agent_shared::conformance::CqrsAdapter;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cqrs_es::Aggregate as _;
use jsonwebtoken::Algorithm;
use model_conformance::{assert_inventory, run_features, Fixtures, Inventory};
use serde_json::{json, Value};
use std::any::type_name;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_issuance::credential::{
    aggregate::Credential, command::CredentialCommand, error::CredentialError, event::CredentialEvent,
};
use ::agent_issuance::services::IssuanceServices;

pub(super) const CREDENTIAL: &str = "credential";

/// The features of the aggregate, by name. Each is run with the services its name gives.
const FEATURES: [&str; 3] = [
    "credential",
    "credential-with-unavailable-issuer-key",
    "credential-without-issuer-did",
];

/// The error variants no command returns: the identifier and expiry errors are never built, the status list URL of
/// the configuration always takes a segment, and the issuer's key ID is looked up as its DID is, which fails first.
const UNRETURNED_ERRORS: [&str; 4] = [
    "InvalidIdentifierError",
    "InvalidExpirationDateError",
    "InvalidCredentialStatus",
    "KeyIdError",
];

/// The ID of the credentials of the scenarios, and their `id` as W3C credentials.
const CREDENTIAL_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

/// The time of signing under the feature `test_utils`, 2010-01-01, as Unix time and in RFC 3339.
const SIGNING_TIME: i64 = 1_262_304_000;
const SIGNING_DATE: &str = "2010-01-01T00:00:00Z";

/// The holder of the scenarios and the key of its key proof.
const HOLDER: &str = "did:example:holder";
const HOLDER_KEY: &str = "did:example:holder#key-1";

#[test]
fn every_feature_of_credential_is_run() {
    let features: BTreeSet<String> = model()
        .features_of(ISSUANCE, CREDENTIAL)
        .map(|feature| feature.name.clone())
        .collect();
    assert_eq!(features, FEATURES.into_iter().map(String::from).collect());
}

#[test]
fn credential_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: CREDENTIAL,
            aggregate_type: Credential::TYPE,
            aggregate_rust_type: type_name::<Credential>(),
            command_enum: type_name::<CredentialCommand>(),
            command_variants: CredentialCommand::VARIANTS,
            event_enum: type_name::<CredentialEvent>(),
            event_variants: CredentialEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        CREDENTIAL,
        type_name::<CredentialError>(),
        CredentialError::VARIANTS,
        &UNRETURNED_ERRORS,
    );
}

/// The command `variant` of a credential, from the data of a scenario.
fn credential_command(variant: &str, data: Value) -> Result<CredentialCommand, String> {
    use ::agent_issuance::credential::aggregate::{CredentialExpiry, CredentialStatus};
    use ::agent_issuance::credential::entity::Data;
    use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
    use oid4vci::notification_request::NotificationRequest;
    use oid4vci::proofs::Proofs;

    command_of!(variant, data, CredentialCommand {
        CreateUnsignedCredential {
            credential_id: String,
            template_id: Option<String>,
            data: Data,
            credential_configuration: Box<CredentialConfigurationsSupportedObject>,
            expires_at: CredentialExpiry,
        },
        CreateSignedCredential { credential_id: String, template_id: Option<String>, signed_credential: Value },
        SignCredential {
            credential_id: String,
            subject_id: Option<String>,
            overwrite: bool,
            proofs: Option<Proofs>,
            status_list_id: String,
            index: usize,
        },
        AddNotification { credential_id: String, notification: NotificationRequest },
        UpdateCredentialStatus { credential_id: String, credential_status: CredentialStatus },
    })
}

/// The status list URL of `status_list_id` in the test configuration.
fn status_list_url(status_list_id: &str) -> String {
    format!("https://my-domain.example.org/ietf-oauth-token-status-list/{status_list_id}")
}

/// A JSON segment of a JWT, decoded.
fn segment(text: &str) -> Result<Value, String> {
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

/// The claims of an SD-JWT with every disclosure put in place of its digest, without `_sd` and `_sd_alg`.
fn disclosed(payload: Value, disclosures: &[&str]) -> Result<Value, String> {
    use sha2::{Digest as _, Sha256};

    let mut by_digest = HashMap::new();
    for disclosure in disclosures.iter().filter(|disclosure| !disclosure.is_empty()) {
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()));
        let Value::Array(parts) = segment(disclosure)? else {
            return Err(format!("the disclosure `{disclosure}` is no array"));
        };
        let [_, Value::String(name), value] = &parts[..] else {
            return Err(format!("the disclosure `{disclosure}` is no object property"));
        };
        by_digest.insert(digest, (name.clone(), value.clone()));
    }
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
    let claims = put(payload, &mut by_digest);
    if !by_digest.is_empty() {
        return Err(format!("{} disclosures are referenced by no digest", by_digest.len()));
    }
    Ok(claims)
}

/// Checks that a value is a credential of the type `typ` signed by the instance's verification method `kid`, as a JWT
/// or, with disclosures, an SD-JWT, whose claims, every disclosure put in place, are `claims`.
fn signed_credential(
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

/// A key proof whose header names [`HOLDER_KEY`]; its signature is no signature, which the aggregate does not check.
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
    let url = status_list_url(status_list_id);
    (
        json!({ "type": "statuslist+jwt", "id": url, "uri": url, "idx": index }),
        json!({ "status_list": { "idx": index, "uri": url } }),
    )
}

/// The fixtures of the scenarios, for an issuer whose DID is `issuer_did` and whose verification method is `kid`.
fn fixtures(subject: Arc<Subject>, issuer_did: &str, kid: &str) -> Fixtures {
    let urn = format!("urn:uuid:{CREDENTIAL_ID}");
    let jwt_vc_json = |status_list_id: &str, index: usize| {
        let (credential_status, status) = status_of(status_list_id, index);
        json!({
            "iss": issuer_did,
            "sub": HOLDER,
            "iat": SIGNING_TIME,
            "nbf": SIGNING_TIME,
            "jti": urn,
            "vc": {
                "@context": context(1),
                "type": ["VerifiableCredential"],
                "id": urn,
                "name": "Example",
                "issuer": { "name": "UniCore", "id": issuer_did },
                "credentialSubject": { "name": "Example Holder", "id": HOLDER },
                "issuanceDate": SIGNING_DATE,
                "validFrom": SIGNING_DATE,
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
        "issuanceDate": SIGNING_DATE,
        "validFrom": SIGNING_DATE,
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
        "iat": SIGNING_TIME,
        "nbf": SIGNING_TIME,
        "status": status,
        "cnf": { "kid": HOLDER_KEY },
    });

    Fixtures::new()
        .matcher("<random notification ID>", |value| match value.as_str() {
            Some(text) if !text.is_empty() => Ok(()),
            _ => Err(format!("{value} is no notification ID")),
        })
        .matcher("<time of the command>", time_of_the_command_or_test_time())
        .value("<example signed credential>", "example-signed-credential")
        .value("<key proof of did:example:holder#key-1>", key_proof())
        .matcher(
            "<jwt_vc_json credential signed for did:example:holder at index 123 of status-list-1>",
            signed_credential(subject.clone(), kid.to_string(), "JWT", jwt_vc_json("status-list-1", 123)),
        )
        .matcher(
            "<jwt_vc_json credential signed for did:example:holder at index 7 of status-list-2>",
            signed_credential(subject.clone(), kid.to_string(), "JWT", jwt_vc_json("status-list-2", 7)),
        )
        .matcher(
            "<vc+sd-jwt credential signed for did:example:holder at index 123 of status-list-1, bound to did:example:holder#key-1>",
            signed_credential(subject.clone(), kid.to_string(), "vc+sd-jwt", vc_sd_jwt),
        )
        .matcher(
            "<dc+sd-jwt credential signed at index 123 of status-list-1, bound to did:example:holder#key-1>",
            signed_credential(subject, kid.to_string(), "dc+sd-jwt", dc_sd_jwt),
        )
}

/// Runs the scenarios of `feature` with services of `subject`.
async fn credential_behaves_as_modelled(feature: &str, subject: Subject, fixtures: Fixtures) {
    let model = with_only_feature(feature);
    let services = Arc::new(IssuanceServices {
        issuer: Arc::new(subject),
    });
    let adapter = CqrsAdapter::<Credential>::new(&model, ISSUANCE, CREDENTIAL, services, credential_command);
    run_features(
        &model,
        ISSUANCE,
        CREDENTIAL,
        &fixtures,
        &super::known_differences::of(CREDENTIAL)
            .into_iter()
            .filter(|difference| model.has_scenario(ISSUANCE, difference.scenario))
            .collect::<Vec<_>>(),
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn credential_behaves_as_modelled_with_the_test_subject() {
    use oid4vc_core::{Sign as _, Subject as _};

    let subject = Arc::new(Subject::test_subject().await);
    let did_method = get_preferred_did_method().to_string();
    let algorithm = get_preferred_signing_algorithm();
    let issuer_did = subject.identifier(&did_method, algorithm).await.unwrap();
    let kid = subject.key_id(&did_method, algorithm).await.unwrap();
    let fixtures = fixtures(subject, &issuer_did, &kid);
    credential_behaves_as_modelled("credential", Subject::test_subject().await, fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn credential_behaves_as_modelled_without_issuer_did() {
    let subject = Subject::test_subject().await;
    subject.verification_method_ids.lock().await.clear();
    credential_behaves_as_modelled("credential-without-issuer-did", subject, Fixtures::new()).await;
}

#[tokio::test]
#[serial_test::serial]
async fn credential_behaves_as_modelled_with_unavailable_issuer_key() {
    let subject = Subject::test_subject().await;
    for did_method in [SupportedDidMethod::Key, SupportedDidMethod::Jwk] {
        for algorithm in [Algorithm::ES256, Algorithm::EdDSA] {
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
    credential_behaves_as_modelled("credential-with-unavailable-issuer-key", subject, Fixtures::new()).await;
}

/// Feeds the events of credentials into the views of `state`, each under the ID its `credential_id` names, and
/// returns the others.
pub(super) async fn feed_credentials(
    state: &mut ::agent_issuance::state::IssuanceState,
    given: Vec<model_conformance::ScopedMessage>,
) -> Result<Vec<model_conformance::ScopedMessage>, String> {
    use ::agent_issuance::credential::views::{all_credentials::AllCredentialsView, CredentialView};

    let mut views = super::Views::<Credential, CredentialView, AllCredentialsView>::new(CREDENTIAL, "all_credentials")?;
    let mut rest = Vec::new();
    for scoped in given {
        if scoped.aggregate.as_deref() == Some(CREDENTIAL) {
            let id = super::parameter(&scoped.event, "credential_id")?;
            views.feed(&id, scoped.event).await?;
        } else {
            rest.push(scoped);
        }
    }
    state.query.credential = views.one;
    state.query.all_credentials = views.all;
    Ok(rest)
}

pub(super) const CREDENTIALS: &str = "credentials";

/// Answers the queries of the credentials through the routes of `agent_api_http`.
struct CredentialsAdapter;

impl model_conformance::ReadModelAdapter for CredentialsAdapter {
    async fn query(
        &self,
        given: Vec<model_conformance::ScopedMessage>,
        query: model_conformance::Message,
    ) -> Result<Value, String> {
        let mut state = super::issuance_state().await;
        let rest = feed_credentials(&mut state, given).await?;
        if let Some(other) = rest.first() {
            return Err(format!(
                "event `{}` of `{:?}` is not fed",
                other.event.name, other.aggregate
            ));
        }
        let path = match query.name.as_str() {
            "get-credential" => format!("/v0/credentials/{}", super::parameter(&query, "credential_id")?),
            "list-credentials" => "/v0/credentials".to_string(),
            other => return Err(format!("no query `{other}`")),
        };
        super::get(Arc::new(state), &path).await
    }
}

#[tokio::test]
async fn credentials_answer_as_modelled() {
    use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;

    let fixtures = Fixtures::new().value(
        "<default credential configuration>",
        serde_json::to_value(CredentialConfigurationsSupportedObject::default()).unwrap(),
    );
    model_conformance::run_read_model_features(&model(), ISSUANCE, CREDENTIALS, &fixtures, &[], &CredentialsAdapter)
        .await
        .assert_conforms();
}
