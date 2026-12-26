//! Fakes of the outside world for the conformance tests of the identity context, shared by this crate and the crates
//! that run it (feature `test_utils`): credential issuers on `127.0.0.1`, and the fixtures that name them.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    reason = "fakes for tests, which panic on what does not hold"
)]

use model_conformance::Fixtures;
use serde_json::Value;
use std::sync::Arc;

/// Whether `value` is an RFC 3339 date and time.
pub fn rfc_3339(value: &Value) -> Result<(), String> {
    let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
    chrono::DateTime::parse_from_rfc3339(text)
        .map(|_| ())
        .map_err(|error| format!("`{text}` is no RFC 3339 date and time: {error}"))
}

/// A credential issuer of the connection scenarios: an HTTP server on `127.0.0.1` at a port of its own.
pub struct FakeIssuer {
    pub server: wiremock::MockServer,
}

impl FakeIssuer {
    pub async fn start() -> Self {
        Self {
            server: wiremock::MockServer::start().await,
        }
    }

    /// The URL of the issuer, as a connection records it.
    #[must_use]
    pub fn url(&self) -> String {
        format!("{}/", self.server.uri())
    }

    /// Answers `GET path` with `response`.
    pub async fn serve(&self, path: &str, response: wiremock::ResponseTemplate) {
        use wiremock::matchers::{method, path as at};

        wiremock::Mock::given(method("GET"))
            .and(at(path))
            .respond_with(response)
            .mount(&self.server)
            .await;
    }

    /// Serves credential issuer metadata with `display`, if any.
    pub async fn serve_metadata(&self, display: Option<Value>) {
        let mut metadata = serde_json::json!({
            "credential_issuer": self.server.uri(),
            "credential_endpoint": format!("{}/credentials", self.server.uri()),
            "credential_configurations_supported": {},
        });
        if let Some(display) = display {
            metadata["display"] = serde_json::json!([display]);
        }
        self.serve(
            "/.well-known/openid-credential-issuer",
            wiremock::ResponseTemplate::new(200).set_body_json(metadata),
        )
        .await;
    }

    /// Serves a DID configuration of `linked_dids`.
    pub async fn serve_did_configuration(&self, linked_dids: Vec<String>) {
        self.serve(
            "/.well-known/did-configuration.json",
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@context": "https://identity.foundation/.well-known/did-configuration/v1",
                "linked_dids": linked_dids,
            })),
        )
        .await;
    }

    /// Why the DID configuration of the issuer could not be had, after it answered `status`, as the code records it.
    #[must_use]
    pub fn did_configuration_error(&self, status: &str) -> String {
        format!(
            "Failed to resolve the domain's DID configuration: HTTP status {status} for url ({}/.well-known/did-configuration.json)",
            self.server.uri()
        )
    }
}

/// A Domain Linkage Credential of `did:key:z6MkoTHsgNNrby8JzCNQ1iRLyW5QQ6R8Xuu6AA8igGrMVPUM` for the origin
/// `https://identity.foundation`, taken from the DIF examples.
pub const FOREIGN_LINKED_DID_JWT: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa29USHNnTk5yYnk4SnpDTlExaVJMeVc1UVE2UjhYdXU2QUE4aWdHck1WUFVNI3o2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSJ9.eyJleHAiOjE3NjQ4NzkxMzksImlzcyI6ImRpZDprZXk6ejZNa29USHNnTk5yYnk4SnpDTlExaVJMeVc1UVE2UjhYdXU2QUE4aWdHck1WUFVNIiwibmJmIjoxNjA3MTEyNzM5LCJzdWIiOiJkaWQ6a2V5Ono2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIiwiaHR0cHM6Ly9pZGVudGl0eS5mb3VuZGF0aW9uLy53ZWxsLWtub3duL2RpZC1jb25maWd1cmF0aW9uL3YxIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmtleTp6Nk1rb1RIc2dOTnJieThKekNOUTFpUkx5VzVRUTZSOFh1dTZBQThpZ0dyTVZQVU0iLCJvcmlnaW4iOiJpZGVudGl0eS5mb3VuZGF0aW9uIn0sImV4cGlyYXRpb25EYXRlIjoiMjAyNS0xMi0wNFQxNDoxMjoxOS0wNjowMCIsImlzc3VhbmNlRGF0ZSI6IjIwMjAtMTItMDRUMTQ6MTI6MTktMDY6MDAiLCJpc3N1ZXIiOiJkaWQ6a2V5Ono2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSIsInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJEb21haW5MaW5rYWdlQ3JlZGVudGlhbCJdfX0.aUFNReA4R5rcX_oYm3sPXqWtso_gjPHnWZsB6pWcGv6m3K8-4JIAvFov3ZTM8HxPOrOL17Qf4vBFdY9oK0HeCQ";

/// A compact JWS whose claims name nothing, so no DID.
pub const JWT_WITHOUT_CLAIMS: &str = "eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl";

/// The fake issuers of the connection scenarios, which must live while they run, and the fixtures that name them.
///
/// - The linked issuer serves metadata with a display, a DID configuration whose Domain Linkage Credential, signed by
///   its `did:web` on `localhost` at its port, links that DID to its origin, the DID document of the DID, which
///   advertises a presentation of a credential the DID issued to itself and a presentation URL that answers `404`,
///   and the presentation.
/// - The unlinked issuer serves metadata and a DID configuration with a credential of a `did:key` for another origin.
/// - The issuers without and with an unavailable DID configuration answer it with `404` and `503`.
/// - The issuer without display serves metadata without one and a DID configuration whose entry names no DID.
/// - The issuer without metadata answers the metadata with `500`.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
pub async fn fake_issuers() -> (Vec<FakeIssuer>, Fixtures) {
    use identity_kit::did::{
        DidDocument, MethodType, VerificationMaterial, VerificationMethod, VerificationRelationship,
    };
    use identity_kit::domain_linkage::DomainLinkageCredentialBuilder;
    use identity_kit::jose::{JwsAlgorithm, JwsHeader, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
    use identity_kit::linked_vp::{self, LinkedPresentationBuilder};
    use identity_kit::vc::{Credential, Jwt, Subject as CredentialSubject};
    use wiremock::ResponseTemplate;

    let linked = FakeIssuer::start().await;
    let port = linked.server.address().port();
    let did: identity_kit::did::Did = format!("did:web:localhost%3A{port}").parse().unwrap();
    let keys: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = keys
        .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
        .await
        .unwrap();
    let method = did.join(&format!("#{}", key.as_str())).unwrap();
    let public_key = keys.public_jwk(&key).await.unwrap();
    let signer = KeySigner::new(Arc::clone(&keys), key, JwsAlgorithm::EdDSA)
        .await
        .unwrap();
    let presentation_url = format!("{}/linked-vp", linked.server.uri());
    let missing_presentation_url = format!("{}/missing-vp", linked.server.uri());
    let mut document = DidDocument::new(did.clone());
    document
        .insert_verification_method(
            VerificationMethod::new(
                method.clone(),
                MethodType::JSON_WEB_KEY_2020,
                did.clone(),
                VerificationMaterial::jwk(&public_key),
            ),
            VerificationRelationship::ALL.iter().copied(),
        )
        .unwrap();
    document
        .insert_service(
            linked_vp::service(
                did.join("#linked-verifiable-presentation-service").unwrap(),
                [
                    presentation_url.parse().unwrap(),
                    missing_presentation_url.parse().unwrap(),
                ],
            )
            .unwrap(),
        )
        .unwrap();
    let credential = Credential::new(
        did.clone(),
        "2026-03-04T12:00:00Z".parse().unwrap(),
        CredentialSubject::new(did.clone()).with_property("name", "Example Issuer"),
    )
    .with_type("OrganizationCredential");
    let header = JwsHeader::new(JwsAlgorithm::EdDSA)
        .with_typ("JWT")
        .with_kid(method.as_str());
    let credential_jwt = Jwt::sign(&header, &credential.to_jwt_claims().unwrap(), &signer)
        .await
        .unwrap();
    let presentation = LinkedPresentationBuilder::new(did.clone())
        .with_credential(credential_jwt.clone())
        .sign(&method, &signer)
        .await
        .unwrap();
    let linkage = DomainLinkageCredentialBuilder::new(
        did.clone(),
        &linked.server.uri().parse().unwrap(),
        "2026-01-01T00:00:00Z".parse().unwrap(),
        "2036-01-01T00:00:00Z".parse().unwrap(),
    )
    .unwrap()
    .sign(&method, &signer)
    .await
    .unwrap();
    linked
        .serve_metadata(Some(serde_json::json!({
            "name": "Example Issuer",
            "locale": "en",
            "logo": { "uri": "https://issuer.example/logo.png", "alt_text": "Logo" },
        })))
        .await;
    linked.serve_did_configuration(vec![linkage.as_str().to_string()]).await;
    linked
        .serve(
            "/.well-known/did.json",
            ResponseTemplate::new(200).set_body_json(&document),
        )
        .await;
    linked
        .serve(
            "/linked-vp",
            ResponseTemplate::new(200).set_body_string(presentation.as_str()),
        )
        .await;
    linked.serve("/missing-vp", ResponseTemplate::new(404)).await;

    let unlinked = FakeIssuer::start().await;
    unlinked
        .serve_metadata(Some(serde_json::json!({ "name": "Unlinked Issuer", "locale": "en" })))
        .await;
    unlinked
        .serve_did_configuration(vec![FOREIGN_LINKED_DID_JWT.to_string()])
        .await;

    let without_did_configuration = FakeIssuer::start().await;
    without_did_configuration
        .serve_metadata(Some(
            serde_json::json!({ "name": "Issuer Without DID Configuration", "locale": "en" }),
        ))
        .await;
    without_did_configuration
        .serve("/.well-known/did-configuration.json", ResponseTemplate::new(404))
        .await;

    let unavailable = FakeIssuer::start().await;
    unavailable
        .serve_metadata(Some(
            serde_json::json!({ "name": "Issuer With Unavailable DID Configuration", "locale": "en" }),
        ))
        .await;
    unavailable
        .serve("/.well-known/did-configuration.json", ResponseTemplate::new(503))
        .await;

    let without_display = FakeIssuer::start().await;
    without_display.serve_metadata(None).await;
    without_display
        .serve_did_configuration(vec![JWT_WITHOUT_CLAIMS.to_string()])
        .await;

    let without_metadata = FakeIssuer::start().await;
    without_metadata
        .serve("/.well-known/openid-credential-issuer", ResponseTemplate::new(500))
        .await;

    let fixtures = Fixtures::new()
        .matcher("<time of the command>", rfc_3339)
        .value("<URL of the linked issuer>", linked.url())
        .value("<DID of the linked issuer>", did.as_str())
        .value("<presentation URL of the linked issuer>", presentation_url)
        .value("<missing presentation URL of the linked issuer>", missing_presentation_url.clone())
        .value(
            "<error of the missing presentation>",
            format!("HTTP status client error (404 Not Found) for url ({missing_presentation_url})"),
        )
        .value("<credential of the linked issuer>", credential_jwt.as_str())
        .value(
            "<decoded credential of the linked issuer>",
            serde_json::to_value(&credential).unwrap(),
        )
        .value("<URL of the unlinked issuer>", unlinked.url())
        .value(
            "<linkage error of the unlinked issuer>",
            format!(
                "Domain linkage verification failed: no domain linkage credential validated: 0: origin \"https://identity.foundation\" is not \"{}\"",
                unlinked.server.uri()
            ),
        )
        .value("<URL of the issuer without DID configuration>", without_did_configuration.url())
        .value(
            "<error of the missing DID configuration>",
            without_did_configuration.did_configuration_error("client error (404 Not Found)"),
        )
        .value("<URL of the issuer with an unavailable DID configuration>", unavailable.url())
        .value(
            "<error of the unavailable DID configuration>",
            unavailable.did_configuration_error("server error (503 Service Unavailable)"),
        )
        .value("<URL of the issuer without display>", without_display.url())
        .value("<URL of the issuer without metadata>", without_metadata.url());
    let issuers = vec![
        linked,
        unlinked,
        without_did_configuration,
        unavailable,
        without_display,
        without_metadata,
    ];
    (issuers, fixtures)
}

/// The test services' `did:web` and the fragments of the verification methods of its configured issuer keys.
pub const DID_WEB: &str = "did:web:my-domain.example.org";
pub const ES256_METHOD: &str = "did:web:my-domain.example.org#oOY2dMVU7GK5al1q7EAxuoYloxMQlv5ZNZOatiUXQHg";
pub const EDDSA_METHOD: &str = "did:web:my-domain.example.org#bQKQRzaop7CgEvqVq8UlgLGsdF-R-hnLFkKFZqW2VN0";

/// The verification method whose key the secret manager of the service scenarios holds as unavailable.
pub const UNAVAILABLE_METHOD: &str = "did:web:my-domain.example.org#unavailable-key";

/// The origins the service scenarios link.
pub const ORIGINS: [&str; 2] = ["https://a.example", "https://b.example"];

fn timestamp(time: chrono::DateTime<chrono::Utc>) -> identity_kit::vc::Timestamp {
    std::time::SystemTime::from(time).try_into().unwrap()
}

/// A Domain Linkage Credential claiming `origin` for the test `did:web`, valid from `from` to `until`, with a
/// signature that verifies nothing.
#[must_use]
pub fn unsigned_credential(
    origin: &str,
    from: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use identity_kit::domain_linkage::DomainLinkageCredentialBuilder;

    let claims = DomainLinkageCredentialBuilder::new(
        DID_WEB.parse().unwrap(),
        &origin.parse().unwrap(),
        timestamp(from),
        timestamp(until),
    )
    .unwrap()
    .jwt_claims();
    Value::String(format!(
        "eyJhbGciOiJFUzI1NiJ9.{}.c2lnbmF0dXJl",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    ))
}

/// Checks that `value` is a Domain Linkage Credential of the test `did:web` for `origin`, valid from the linkage clock
/// of the test services (the Unix epoch) for 365 days, signed under the `kid` `method` with the key of `public_key`.
pub fn signed_credential(
    origin: &'static str,
    method: &'static str,
    public_key: identity_kit::jose::Jwk,
) -> impl Fn(&Value) -> Result<(), String> {
    use identity_kit::domain_linkage::UnverifiedLinkage;
    use identity_kit::jose::{CompactJws, DefaultVerifier};

    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let jws = CompactJws::decode(text).map_err(|error| format!("no JWS: {error}"))?;
        if jws.kid() != Some(method) {
            return Err(format!("signed under the `kid` {:?}, not `{method}`", jws.kid()));
        }
        jws.verify(&DefaultVerifier, &public_key)
            .map_err(|error| format!("the signature does not verify with the key of `{method}`: {error}"))?;
        let jwt = text.parse().map_err(|error| format!("no JWT: {error}"))?;
        let linkage = UnverifiedLinkage::from_jwt(&jwt).map_err(|error| format!("no linkage: {error}"))?;
        let expected_expiry = timestamp(chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::days(365));
        match (linkage.origin.as_str(), linkage.did.as_str(), linkage.expires) {
            (claimed, DID_WEB, Some(expires)) if claimed == origin && expires == expected_expiry => Ok(()),
            other => Err(format!(
                "claims {other:?}, not `{origin}` for `{DID_WEB}` until {expected_expiry}"
            )),
        }
    }
}

/// The signed presentations of the service scenarios, each by its placeholder. The organisation presents, as the
/// holder `did:web:my-domain.example.org`, credentials it issued, signed with its configured ES256 issuer key.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
pub async fn presentations(services: &crate::services::IdentityServices) -> Vec<(&'static str, Value)> {
    use identity_kit::jose::{JwsAlgorithm, JwsHeader, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
    use identity_kit::linked_vp::LinkedPresentationBuilder;
    use identity_kit::vc::{Credential, Jwt, Subject as CredentialSubject};

    let holder: identity_kit::did::Did = DID_WEB.parse().unwrap();
    let method: identity_kit::did::DidUrl = ES256_METHOD.parse().unwrap();
    let signer = services.subject.issuer_signer(JwsAlgorithm::ES256).await.unwrap();
    let credential = |subject: &str| {
        Credential::new(
            holder.clone(),
            "2026-03-04T12:00:00Z".parse().unwrap(),
            CredentialSubject::new(subject.parse::<identity_kit::did::Did>().unwrap())
                .with_property("name", "Example Organisation"),
        )
        .with_type("OrganizationCredential")
    };
    let header = JwsHeader::new(JwsAlgorithm::ES256)
        .with_typ("JWT")
        .with_kid(method.as_str());
    let own = Jwt::sign(&header, &credential(DID_WEB).to_jwt_claims().unwrap(), &signer)
        .await
        .unwrap();
    let other = Jwt::sign(
        &header,
        &credential("did:web:other.example").to_jwt_claims().unwrap(),
        &signer,
    )
    .await
    .unwrap();
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    let stranger = KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap();

    let presentation = |credentials: Vec<Jwt>| {
        credentials.into_iter().fold(
            LinkedPresentationBuilder::new(holder.clone()),
            LinkedPresentationBuilder::with_credential,
        )
    };
    let text = |jwt: Jwt| Value::String(jwt.as_str().to_string());
    vec![
        (
            "<presentation of the organisation>",
            text(presentation(vec![own.clone()]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation of a credential about another subject>",
            text(presentation(vec![other]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation without credentials>",
            text(presentation(vec![]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation signed by a key not in the document>",
            text(presentation(vec![own]).sign(&method, &stranger).await.unwrap()),
        ),
    ]
}

/// The fixtures of the service scenarios, for `services`.
pub async fn service_fixtures(services: &crate::services::IdentityServices) -> Fixtures {
    use agent_shared::config::config;

    let epoch = chrono::DateTime::UNIX_EPOCH;
    let year = chrono::TimeDelta::days(365);
    let (es256_key, eddsa_key) = {
        let secret_manager = &config().secret_manager;
        (
            secret_manager.issuer_es256_key_id.clone(),
            secret_manager.issuer_eddsa_key_id.clone(),
        )
    };
    let es256 = services.subject.get_public_key(es256_key).await.unwrap();
    let eddsa = services.subject.get_public_key(eddsa_key).await.unwrap();
    let mut fixtures = Fixtures::new()
        .value(
            "<unsigned credential for https://a.example expiring in 20 days>",
            unsigned_credential(
                ORIGINS[0],
                epoch + chrono::TimeDelta::days(20) - year,
                epoch + chrono::TimeDelta::days(20),
            ),
        )
        .value("<JWT without claims>", "eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl");
    for origin in ORIGINS {
        fixtures = fixtures
            .value(
                &format!("<unsigned credential for {origin}>"),
                unsigned_credential(origin, epoch, epoch + year),
            )
            .matcher(
                &format!("<credential for {origin} signed by the ES256 issuer key>"),
                signed_credential(origin, ES256_METHOD, es256.clone()),
            )
            .matcher(
                &format!("<credential for {origin} signed by the EdDSA issuer key>"),
                signed_credential(origin, EDDSA_METHOD, eddsa.clone()),
            );
    }
    for (placeholder, presentation) in presentations(services).await {
        fixtures = fixtures.value(placeholder, presentation);
    }
    fixtures
}

/// The signed presentation the holder of the read-model scenarios has for `presentation-1` and `presentation-3`.
pub const HOLDER_PRESENTATION: &str = "eyJhbGciOiJFUzI1NiJ9.eyJ2cCI6e319.c2lnbmF0dXJl";

/// The holder of the read-model scenarios: it has [`HOLDER_PRESENTATION`] for `presentation-1` and `presentation-3`,
/// and nothing else.
pub struct HolderPresentations;

#[async_trait::async_trait]
impl crate::services::LinkedVerifiablePresentationSource for HolderPresentations {
    async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<identity_kit::vc::Jwt>> {
        Ok(
            matches!(presentation_id, "presentation-1" | "presentation-3")
                .then(|| HOLDER_PRESENTATION.parse().unwrap()),
        )
    }
}

/// The origin of the linked domains of [`documents_that_cannot_take_the_linked_domains`], longer than the origins
/// that fill the document.
pub const LONG_ORIGIN: &str = "https://a-linked-domain-with-an-origin-longer-than-those-that-fill-the-document.example";

/// Links [`LONG_ORIGIN`] and `https://b.example` through `identity`, takes the entry of the linked domains out of the
/// enabled `did:web` document, and fills the document with services of other origins until none more fits an event:
/// the document then cannot take an entry of the linked domains, and the documents cannot be synchronized with the
/// services.
pub async fn documents_that_cannot_take_the_linked_domains(identity: &crate::facade::Identity) {
    use crate::error::DocumentError;
    use crate::facade::IdentityError;

    let access = crate::access::Access::internal();
    let change = identity
        .add_linked_domains(
            &access,
            vec![LONG_ORIGIN.parse().unwrap(), "https://b.example".parse().unwrap()],
        )
        .await
        .unwrap();
    assert!(change.documents_not_synchronized.is_none(), "{change:?}");
    let web = identity
        .documents(&access, Some(agent_shared::config::SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    identity
        .remove_service_of_document(&web.document_id, crate::LINKED_DOMAINS_SERVICE_ID)
        .await
        .unwrap();
    let mut index = 0;
    let mut per_service = 20;
    loop {
        let origins: Vec<url::Url> = (0..per_service)
            .map(|origin| format!("https://filler-{index}-{origin}.example").parse().unwrap())
            .collect();
        let service =
            identity_kit::domain_linkage::service(format!("{DID_WEB}#filler-{index}").parse().unwrap(), origins)
                .unwrap();
        match identity
            .add_service_to_document(&web.document_id, &format!("filler-{index}"), service)
            .await
        {
            Ok(()) => index += 1,
            Err(IdentityError::Document(DocumentError::TooLarge)) if per_service > 1 => per_service = 1,
            Err(IdentityError::Document(DocumentError::TooLarge)) => break,
            Err(other) => panic!("{other:?}"),
        }
    }
}
