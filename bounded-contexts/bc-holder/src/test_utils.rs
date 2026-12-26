//! Test helpers (feature `test_utils`) shared by the tests of this crate and by those of the crates that run the
//! holder context: signed test credentials, a fake credential issuer, a status list host, and the fixtures of the
//! scenarios of the model under `model/holder`.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::struct_excessive_bools,
    reason = "test helpers, which panic on what a test does not expect"
)]

use crate::signed::{issue_vc_sd_jwt, with_forged_signature, SD_JWT};
use agent_secret_manager::subject::Subject;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use identity_kit::status_list::{StatusList, StatusListToken, StatusType};
use identity_kit::vc::{validation::decode_presentation_v2, EnvelopedVc, Jwt, PresentationV2};
use model_conformance::Fixtures;
use oid4vc_core::{Sign as _, Subject as _};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{Notify, Semaphore};
use url::Url;

/// The algorithm of every key and signature of the tests.
pub const ALGORITHM: jsonwebtoken::Algorithm = jsonwebtoken::Algorithm::EdDSA;

/// A JWT of `claims` with the header `typ`, signed by the `did:key` of `holder`.
pub async fn sign_jwt(holder: &Subject, typ: &str, claims: &Value) -> String {
    let header = jsonwebtoken::Header {
        typ: Some(typ.to_string()),
        kid: holder.key_id("did:key", ALGORITHM).await,
        ..jsonwebtoken::Header::new(ALGORITHM)
    };
    let message = [
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap()),
    ]
    .join(".");
    let signature = holder.sign(&message, "did:key", ALGORITHM).await.unwrap();
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// A credential JWT issued by the `did:key` of `holder`, whose `vc` claim is the credential the scenarios expect as
/// `data.raw`, with `status` as its status claim if given.
pub async fn credential_jwt(holder: &Subject, status: Option<Value>) -> String {
    let did = holder.identifier("did:key", ALGORITHM).await.unwrap();
    let mut claims = json!({
        "iss": did,
        "sub": did,
        "nbf": 1_704_067_200,
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
        },
    });
    if let Some(status) = status {
        claims["status"] = status;
    }
    sign_jwt(holder, "JWT", &claims).await
}

/// The header and claims of a JWT, unverified.
pub fn decode_jwt(value: &Value) -> Result<(Value, Value), String> {
    let jwt = value.as_str().ok_or("not a string")?;
    let parts: Vec<&str> = jwt.split('.').collect();
    let [header, claims, _signature] = parts.as_slice() else {
        return Err("not a JWT".to_string());
    };
    let decode = |part: &str| -> Result<Value, String> {
        let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|error| error.to_string())?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    };
    Ok((decode(header)?, decode(claims)?))
}

fn expect_value(what: &str, actual: &Value, expected: &Value) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{what} is {actual}, not {expected}"))
    }
}

/// Holds the answers of a fake issuer's token endpoint until the test releases them, so that a test can act while a
/// token request is in flight.
#[derive(Debug)]
pub struct TokenGate {
    arrived: Notify,
    released: Semaphore,
}

impl Default for TokenGate {
    fn default() -> Self {
        Self {
            arrived: Notify::new(),
            released: Semaphore::new(0),
        }
    }
}

impl TokenGate {
    /// Waits until a token request has arrived.
    pub async fn arrived(&self) {
        self.arrived.notified().await;
    }

    /// Lets one token request be answered.
    pub fn release(&self) {
        self.released.add_permits(1);
    }

    async fn pass(&self) {
        self.arrived.notify_one();
        self.released.acquire().await.unwrap().forget();
    }
}

/// Which steps of a fake issuer fail. By default, none does.
#[derive(Debug, Clone, Copy, Default)]
pub struct IssuerFailures {
    /// The authorization server metadata is answered with `500`.
    pub authorization_server_metadata: bool,
    /// The authorization server metadata has no `token_endpoint`.
    pub no_token_endpoint: bool,
    /// Every token request is answered with `500`.
    pub token_request: bool,
    /// Every credential request is answered with `500`.
    pub credential_request: bool,
}

/// Serves issuer metadata with `credential_configurations_supported`, answers a token request for the pre-authorized
/// code [`PRE_AUTHORIZED_CODE`] with `token_response`, and a credential request with the access token of
/// `token_response` for one of the supported configurations with `credential_response`. Any other request is answered
/// with `400`.
pub async fn serve_fake_issuer(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
) -> Url {
    serve_issuer(
        credential_configurations_supported,
        token_response,
        credential_response,
        None,
        IssuerFailures::default(),
        None,
    )
    .await
}

/// [`serve_fake_issuer`], with the steps `failures` names failing.
pub async fn serve_failing_issuer(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
    failures: IssuerFailures,
) -> Url {
    serve_issuer(
        credential_configurations_supported,
        token_response,
        credential_response,
        None,
        failures,
        None,
    )
    .await
}

/// A URL on which nothing listens: a port that was free a moment ago, on `127.0.0.1`.
pub async fn unreachable_url() -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    drop(listener);
    url
}

/// Serves `credential_offer` at the returned `credential_offer_uri`, answering a request for it only once `gate`
/// releases it, so that a test can act while an offer by reference is being fetched.
pub async fn serve_credential_offer_with_gate(credential_offer: Value, gate: Arc<TokenGate>) -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri: Url = format!("http://{}/offer", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let router = axum::Router::new().route(
        "/offer",
        axum::routing::get(move || async move {
            gate.pass().await;
            axum::Json(credential_offer)
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    uri
}

/// The pre-authorized code the issuers of [`serve_fake_issuer`] redeem; they refuse a token request with another one.
pub const PRE_AUTHORIZED_CODE: &str = "code-1";

/// [`serve_fake_issuer`], answering a token request only once `gate` releases it.
pub async fn serve_fake_issuer_with_token_gate(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
    gate: Arc<TokenGate>,
) -> Url {
    serve_issuer(
        credential_configurations_supported,
        token_response,
        credential_response,
        Some(gate),
        IssuerFailures::default(),
        None,
    )
    .await
}

/// [`serve_fake_issuer`], calling `on_credential_request` when a credential request has arrived, before it is
/// answered, so that a test can act while a credential request is under way.
pub async fn serve_fake_issuer_telling_of_credential_requests(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
    on_credential_request: impl Fn() + Send + Sync + 'static,
) -> Url {
    serve_issuer(
        credential_configurations_supported,
        token_response,
        credential_response,
        None,
        IssuerFailures::default(),
        Some(Arc::new(on_credential_request)),
    )
    .await
}

async fn serve_issuer(
    credential_configurations_supported: Value,
    token_response: Value,
    credential_response: Value,
    gate: Option<Arc<TokenGate>>,
    failures: IssuerFailures,
    on_credential_request: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Url {
    use axum::http::StatusCode;
    use axum::response::{IntoResponse as _, Response};
    use axum::{routing::get, routing::post, Json};

    let answer = |fails: bool, body: Value| -> Response {
        if fails {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        } else {
            Json(body).into_response()
        }
    };

    let refused = |what: String| -> Response { (StatusCode::BAD_REQUEST, what).into_response() };
    let access_token = token_response["access_token"].as_str().unwrap_or_default().to_string();
    let configuration_ids: Vec<String> = credential_configurations_supported
        .as_object()
        .map(|configurations| configurations.keys().cloned().collect())
        .unwrap_or_default();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer_url: Url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let credential_issuer_metadata = json!({
        "credential_issuer": issuer_url,
        "credential_endpoint": issuer_url.join("credential").unwrap(),
        "credential_configurations_supported": credential_configurations_supported,
    });
    let mut authorization_server_metadata = json!({
        "issuer": issuer_url,
        "token_endpoint": issuer_url.join("token").unwrap(),
    });
    if failures.no_token_endpoint {
        authorization_server_metadata
            .as_object_mut()
            .unwrap()
            .remove("token_endpoint");
    }
    let router = axum::Router::new()
        .route(
            "/.well-known/openid-credential-issuer",
            get(move || async move { Json(credential_issuer_metadata) }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { answer(failures.authorization_server_metadata, authorization_server_metadata) }),
        )
        .route(
            "/token",
            post(move |body: String| async move {
                let form: std::collections::HashMap<String, String> =
                    url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                if form.get("grant_type").map(String::as_str)
                    != Some("urn:ietf:params:oauth:grant-type:pre-authorized_code")
                    || form.get("pre-authorized_code").map(String::as_str) != Some(PRE_AUTHORIZED_CODE)
                {
                    return refused(format!("not the pre-authorized code `{PRE_AUTHORIZED_CODE}`: {body}"));
                }
                if let Some(gate) = gate {
                    gate.pass().await;
                }
                answer(failures.token_request, token_response)
            }),
        )
        .route(
            "/credential",
            post(move |headers: axum::http::HeaderMap, body: String| async move {
                let bearer = format!("Bearer {access_token}");
                if headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    != Some(bearer.as_str())
                {
                    return refused("not the access token of the token response".to_string());
                }
                let request: Value = serde_json::from_str(&body).unwrap_or_default();
                let configuration_id = request["credential_configuration_id"].as_str().unwrap_or_default();
                if !configuration_ids.iter().any(|supported| supported == configuration_id) {
                    return refused(format!("not a supported credential configuration: {body}"));
                }
                if let Some(on_credential_request) = on_credential_request {
                    on_credential_request();
                }
                answer(failures.credential_request, credential_response)
            }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    issuer_url
}

/// Serves a status list token, signed by `holder`, in which `revoked_index` is `INVALID`, and returns its URI.
pub async fn serve_status_list(holder: &Subject, revoked_index: u64) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_list_uri = format!("http://{}/status_list", listener.local_addr().unwrap());
    let mut status_list = StatusList::new(1, 16).unwrap();
    status_list.set(revoked_index, StatusType::INVALID).unwrap();
    let status_list_token = sign_jwt(
        holder,
        StatusListToken::TYP,
        &serde_json::to_value(StatusListToken::new(
            &status_list_uri,
            identity_kit::vc::Timestamp::now(),
            status_list,
        ))
        .unwrap(),
    )
    .await;
    let router = axum::Router::new().route(
        "/status_list",
        axum::routing::get(move || async move {
            (
                [(axum::http::header::CONTENT_TYPE, StatusListToken::MEDIA_TYPE)],
                status_list_token,
            )
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    status_list_uri
}

/// The fixtures of the `received-offer` scenarios. The issuer is a local server: its metadata lists the credential
/// configurations `badge` and `diploma`, its authorization server answers a token request for `code-1` with the access
/// token `token-1`, and its credential endpoint a credential request with that token for a supported configuration
/// with `<credential JWT>`. A second issuer, `<vc+sd-jwt credential issuer URL>`, issues `<vc+sd-jwt credential>`. A command that generates
/// a holder credential ID generates `generated_holder_credential_id`.
pub async fn received_offer_fixtures(holder: &Subject, generated_holder_credential_id: &str) -> Fixtures {
    let credential = credential_jwt(holder, None).await;
    let configuration = json!({
        "format": "jwt_vc_json",
        "credential_definition": { "type": ["VerifiableCredential"] },
    });
    let issuer_url = serve_fake_issuer(
        json!({ "badge": configuration, "diploma": configuration }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;
    let vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() + chrono::Days::new(1))
        .await
        .to_string();
    let vc_sd_jwt_issuer_url = serve_fake_issuer(
        json!({ "badge": configuration }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": vc_sd_jwt }] }),
    )
    .await;
    // More than an event of 64 KiB can keep, in the issuer's metadata of `badge` and in its token response.
    let oversized = "x".repeat(70 * 1024);
    let oversized_metadata_issuer_url = serve_fake_issuer(
        json!({ "badge": {
            "format": "jwt_vc_json",
            "credential_definition": { "type": ["VerifiableCredential"] },
            "scope": oversized,
        }}),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;
    let oversized_token_issuer_url = serve_fake_issuer(
        json!({ "badge": configuration }),
        json!({ "access_token": oversized, "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;
    Fixtures::new()
        .value("<credential issuer URL>", issuer_url.as_str().trim_end_matches('/'))
        .value(
            "<credential issuer URL with oversized metadata>",
            oversized_metadata_issuer_url.as_str().trim_end_matches('/'),
        )
        .value(
            "<credential issuer URL with an oversized token response>",
            oversized_token_issuer_url.as_str().trim_end_matches('/'),
        )
        .value(
            "<vc+sd-jwt credential issuer URL>",
            vc_sd_jwt_issuer_url.as_str().trim_end_matches('/'),
        )
        .value("<vc+sd-jwt credential>", vc_sd_jwt)
        .value("<credential JWT>", credential)
        .value("<generated holder credential ID>", generated_holder_credential_id)
}

/// The fixtures of the `holder-credential` scenarios. A local server serves a status list token, signed by
/// `holder`, in which the index of `<credential JWT with a status claim>` is `INVALID`.
pub async fn holder_credential_fixtures(holder: &Subject) -> Fixtures {
    const REVOKED_INDEX: u64 = 7;

    let status_list_uri = serve_status_list(holder, REVOKED_INDEX).await;
    let revoked = credential_jwt(
        holder,
        Some(json!({ "status_list": { "idx": REVOKED_INDEX, "uri": status_list_uri } })),
    )
    .await;
    let valid_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() + chrono::Days::new(1)).await;
    let expired_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() - chrono::Days::new(1)).await;
    let decoded_vc_sd_jwt = serde_json::to_value(
        crate::signed::verify_sd_jwt_credential(&valid_vc_sd_jwt, holder)
            .await
            .unwrap()
            .credential(),
    )
    .unwrap();
    Fixtures::new()
        .value("<credential JWT>", credential_jwt(holder, None).await)
        .value("<vc+sd-jwt credential>", valid_vc_sd_jwt.to_string())
        .value("<decoded vc+sd-jwt credential>", decoded_vc_sd_jwt)
        .value("<dc+sd-jwt credential>", SD_JWT)
        .value(
            "<vc+sd-jwt credential with a forged issuer signature>",
            with_forged_signature(&valid_vc_sd_jwt).to_string(),
        )
        .value("<expired vc+sd-jwt credential>", expired_vc_sd_jwt.to_string())
        .value("<credential JWT with a status claim>", revoked)
}

/// A credential JWT and a presentation JWT for the read-model scenarios, which only keep and hand them out. Neither
/// is signed.
pub const READ_MODEL_CREDENTIAL_JWT: &str = "eyJhbGciOiJFZERTQSJ9.eyJ2YyI6e319.c2lnbmF0dXJl";
pub const READ_MODEL_PRESENTATION_JWT: &str = "eyJhbGciOiJFZERTQSJ9.eyJ2cCI6e319.c2lnbmF0dXJl";

/// The fixtures of the scenarios of the read model `read_model`: `<credential JWT>` for those of received offers and
/// holder credentials, `<presentation JWT>` for those of presentations.
pub fn read_model_fixtures(read_model: &str) -> Fixtures {
    match read_model {
        "presentations" => Fixtures::new().value("<presentation JWT>", READ_MODEL_PRESENTATION_JWT),
        _ => Fixtures::new().value("<credential JWT>", READ_MODEL_CREDENTIAL_JWT),
    }
}

/// Checks that `value` is a JWT signed with `key`, whatever its claims.
fn verify_signature(value: &Value, key: &jsonwebtoken::DecodingKey) -> Result<(), String> {
    let jwt = value.as_str().ok_or("not a string")?;
    let mut validation = jsonwebtoken::Validation::new(ALGORITHM);
    validation.set_required_spec_claims::<&str>(&[]);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    jsonwebtoken::decode::<Value>(jwt, key, &validation)
        .map(|_| ())
        .map_err(|error| format!("the signature does not verify: {error}"))
}

/// The fixtures of the `presentation` scenarios. The presentations are checked by their structure and their
/// signature with the holder's key, and must be valid from `not_before`, in seconds.
pub async fn presentation_fixtures(holder: &Subject, not_before: i64) -> Fixtures {
    let holder_did = holder.identifier("did:key", ALGORITHM).await.unwrap();
    let kid = holder.key_id("did:key", ALGORITHM).await.unwrap();
    let jwk = holder.resolve_public_key(&kid).await.unwrap();
    let key = jsonwebtoken::DecodingKey::from_jwk(&serde_json::from_value(serde_json::to_value(jwk).unwrap()).unwrap())
        .unwrap();
    let credential = credential_jwt(holder, None).await;
    let sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() + chrono::Days::new(1)).await;

    let vcdm_1_1 = {
        let (holder_did, kid, credential, key) = (holder_did.clone(), kid.clone(), credential.clone(), key.clone());
        move |value: &Value| {
            verify_signature(value, &key)?;
            let (header, claims) = decode_jwt(value)?;
            expect_value("`typ`", &header["typ"], &json!("JWT"))?;
            expect_value("`kid`", &header["kid"], &json!(kid))?;
            expect_value("`iss`", &claims["iss"], &json!(holder_did))?;
            expect_value("`vp.type`", &claims["vp"]["type"], &json!("VerifiablePresentation"))?;
            expect_value(
                "`vp.verifiableCredential`",
                &claims["vp"]["verifiableCredential"],
                &json!([credential]),
            )?;
            expect_value("`nbf`", &claims["nbf"], &json!(not_before))
        }
    };
    let vcdm_2_0 = {
        let (holder_did, kid, sd_jwt) = (holder_did.clone(), kid.clone(), sd_jwt.clone());
        move |value: &Value| {
            verify_signature(value, &key)?;
            let (header, claims) = decode_jwt(value)?;
            expect_value("`kid`", &header["kid"], &json!(kid))?;
            expect_value("`nbf`", &claims["nbf"], &json!(not_before))?;
            let jwt: Jwt = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
            let decoded = decode_presentation_v2(&jwt).map_err(|error| error.to_string())?;
            expect_value("`typ`", &json!(decoded.header.typ), &json!(PresentationV2::JWT_TYP))?;
            expect_value("`iss`", &json!(decoded.claims.iss), &json!(holder_did))?;
            expect_value(
                "the holder",
                &json!(decoded.holder().map(identity_kit::did::Uri::as_str)),
                &json!(holder_did),
            )?;
            if decoded.presentation.verifiable_credential != vec![EnvelopedVc::from_sd_jwt(&sd_jwt)] {
                return Err("does not envelop exactly the `vc+sd-jwt` credential".to_string());
            }
            Ok(())
        }
    };

    Fixtures::new()
        .value("<credential JWT>", credential)
        .value("<vc+sd-jwt credential>", sd_jwt.to_string())
        .matcher("<VCDM 1.1 presentation JWT of the credential JWT>", vcdm_1_1)
        .matcher(
            "<VCDM 2.0 presentation JWT enveloping the vc+sd-jwt credential>",
            vcdm_2_0,
        )
}

/// Starts a test database ([`crate::test_database`]) and names it in the `eventsourcingdb` section of the configuration,
/// which the application requires. The configuration must have been loaded with the settings of the test before, as
/// from environment variables. Keep the database until the test ends.
pub async fn configure_test_database() -> crate::test_database::Database {
    let database = crate::test_database::Database::start().await;
    agent_shared::config::config_mut().eventsourcingdb = Some(agent_shared::config::EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: None,
        start_timeout_ms: None,
    });
    database
}
