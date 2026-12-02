//! Fakes of the outside world for the conformance tests of the identity context, shared by `agent_identity` and
//! `bc-identity` (feature `test_utils`): credential issuers on `127.0.0.1`, and the fixtures that name them.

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
