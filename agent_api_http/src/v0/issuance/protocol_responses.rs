//! The responses of the routes of the issuance context, pinned case by case, so that a change of the implementation
//! behind the routes keeps them: the protocol routes (the credential offer, the nonce, the credential and notification
//! endpoints, the metadata, the type metadata and the status list token) with their status codes, the headers a client
//! reads and their bodies, and the problem types of the management routes under `/v0`. Values that are random, or
//! fixed only by the build of the tests (codes, nonces, times, the IDs of credentials and status lists), are replaced
//! by placeholders; the rest is compared as it is. Only [`setup`] knows the implementation.

use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use axum::Router;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use oid4vci::credential_offer::{CredentialOffer, CredentialOfferParameters, Grants};
use serde_json::{json, Value};
use std::str::FromStr as _;
use tower::ServiceExt as _;

/// The template of the tests, pre-authorized, `jwt_vc_json`.
const TEMPLATE: &str = "001";
/// A template of the format `vc+sd-jwt`.
const SD_JWT_TEMPLATE: &str = "sd-jwt-template";

/// The contexts behind the routes. This is the only part of the file that knows the implementation.
mod setup {
    use super::{SD_JWT_TEMPLATE, TEMPLATE};
    use crate::tests::TestLibrary;
    use crate::v0::issuance::credentials::tests::{create_test_template_with_auth, setup_library_state};
    use agent_issuance::issuance_state;
    use agent_issuance::services::IssuanceServices;
    use agent_secret_manager::service::Service as _;
    use agent_store::in_memory::InMemory;
    use axum::Router;
    use bc_library::access::Access;
    use bc_library::facade::NewTemplate;
    use bc_library::values::{DataModel, Display, Expiration, HolderType, Status, Visibility};
    use serde_json::json;
    use std::sync::Arc;

    /// The routes of the issuance and authorization contexts, as the application serves them, with the templates
    /// [`TEMPLATE`] and [`SD_JWT_TEMPLATE`] published.
    pub(super) struct Fixture {
        pub(super) app: Router,
        _library: TestLibrary,
        _authorization_database: bc_authorization::test_database::Database,
    }

    pub(super) async fn fixture() -> Fixture {
        let issuance_state = Arc::new(
            issuance_state(
                &InMemory,
                IssuanceServices::default().await,
                &shared_kernel::event_bus::EventBusHandle::default(),
            )
            .await,
        );
        agent_issuance::state::initialize(&issuance_state).await.unwrap();
        let library = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library, true).await;
        assert_eq!(TEMPLATE, crate::tests::TEMPLATE_ID);
        let written = library
            .library
            .create_template_with_id(
                &Access::new(
                    library.authorization_checker.clone(),
                    shared_kernel::authorization::Caller::Anonymous,
                ),
                SD_JWT_TEMPLATE,
                NewTemplate {
                    title: "SD-JWT Template".to_string(),
                    display: Some(Display {
                        name: "SD-JWT Credential".to_string(),
                        logo: None,
                    }),
                    data_model: DataModel::W3CVcDataModelV2_0,
                    holder_type: HolderType::Individual,
                    tags: None,
                    status: Status::Published,
                    visibility: Visibility::Private,
                    credential_expiration: Some(Expiration::Never),
                    description: None,
                    r#type: vec!["VerifiableCredential".to_string()],
                    schema: Some(json!({
                        "type": "object",
                        "properties": {
                            "first_name": { "type": "string", "title": "First name" },
                            "last_name": { "type": "string" }
                        },
                        "required": ["first_name"]
                    })),
                    schema_properties_attributes: None,
                    holder_authorization: agent_shared::config::Authorization {
                        pre_authorized: true,
                        tx_code_constraints: None,
                    },
                    origin: None,
                },
            )
            .await
            .unwrap();
        library.wait_for_template_reactions(&written).await;

        let (authorization, authorization_database) =
            crate::v0::authorization::tests::authorization_app(&issuance_state).await;
        let app = crate::v0::issuance::router((issuance_state, library.state())).merge(authorization);
        Fixture {
            app,
            _library: library,
            _authorization_database: authorization_database,
        }
    }
}

/// The answer to a request: its status, the headers a client reads, and its body as JSON, as a string if it is no
/// JSON, `null` if it is empty.
#[derive(Debug, PartialEq)]
struct Answer {
    status: StatusCode,
    headers: Value,
    body: Value,
}

const HEADERS: [http::HeaderName; 5] = [
    http::header::CONTENT_TYPE,
    http::header::CACHE_CONTROL,
    http::header::WWW_AUTHENTICATE,
    http::header::CONTENT_ENCODING,
    http::header::LOCATION,
];

async fn call(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = HEADERS
        .iter()
        .filter_map(|name| {
            response
                .headers()
                .get(name)
                .map(|value| (name.to_string(), json!(value.to_str().unwrap())))
        })
        .collect::<serde_json::Map<_, _>>();
    let gzip = response.headers().get(http::header::CONTENT_ENCODING).is_some();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = if gzip {
        let mut decoded = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&body[..]), &mut decoded).unwrap();
        decoded.into_bytes().into()
    } else {
        body
    };
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()))
    };
    Answer {
        status,
        headers: Value::Object(headers),
        body,
    }
}

fn answer(status: StatusCode, headers: Value, body: Value) -> Answer {
    Answer { status, headers, body }
}

fn json_post(uri: &str, bearer: Option<&str>, body: &Value) -> Request<Body> {
    let mut request = Request::post(uri).header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref());
    if let Some(bearer) = bearer {
        request = request.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    request.body(Body::from(body.to_string())).unwrap()
}

fn raw_post(uri: &str, bearer: Option<&str>, content_type: &str, body: &str) -> Request<Body> {
    let mut request = Request::post(uri).header(http::header::CONTENT_TYPE, content_type);
    if let Some(bearer) = bearer {
        request = request.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    request.body(Body::from(body.to_string())).unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// The claims of a JWT, without checking its signature.
fn claims_of(jwt: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// Replaces the value at `pointer` of `value`, which must be there, by `placeholder`.
fn replace(value: &mut Value, pointer: &str, placeholder: &str) {
    let shown = value.to_string();
    *value
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("{pointer} in {shown}")) = json!(placeholder);
}

/// Creates the credential of [`TEMPLATE`] for the offer `offer_id`, and the offer with it, and answers with the
/// credential offer string of `POST /v0/offers`.
async fn offer_with_credential(app: &Router, offer_id: &str) -> String {
    let created = call(
        app,
        json_post(
            "/v0/credentials",
            None,
            &json!({
                "templateId": TEMPLATE,
                "offerId": offer_id,
                "credential": { "credentialSubject": { "first_name": "Ferris", "last_name": "Rustacean" } },
                "expiresAt": "never"
            }),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{created:?}");
    offer(app, offer_id).await
}

/// `POST /v0/offers` for [`TEMPLATE`]: the credential offer string.
async fn offer(app: &Router, offer_id: &str) -> String {
    let offered = call(
        app,
        json_post(
            "/v0/offers",
            None,
            &json!({ "offerId": offer_id, "templateIds": [TEMPLATE] }),
        ),
    )
    .await;
    assert_eq!(offered.status, StatusCode::OK, "{offered:?}");
    offered.body.as_str().unwrap().to_string()
}

/// The pre-authorized code of a credential offer string.
fn pre_authorized_code(credential_offer: &str) -> String {
    let CredentialOffer::CredentialOffer(parameters) = CredentialOffer::from_str(credential_offer).unwrap() else {
        panic!("an offer by value");
    };
    let CredentialOfferParameters {
        grants: Some(Grants {
            pre_authorized_code: Some(code),
            ..
        }),
        ..
    } = *parameters
    else {
        panic!("a pre-authorized offer");
    };
    code.pre_authorized_code
}

/// An access token for the offer of `credential_offer`, from the token endpoint.
async fn access_token(app: &Router, credential_offer: &str) -> String {
    let code = pre_authorized_code(credential_offer);
    let answer = call(
        app,
        raw_post(
            "/auth/token",
            None,
            mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
            &format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code={}",
                url::form_urlencoded::byte_serialize(code.as_bytes()).collect::<String>()
            ),
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    answer.body["access_token"].as_str().unwrap().to_string()
}

async fn nonce(app: &Router) -> String {
    let answer = call(app, raw_post("/openid4vci/nonce", None, "application/json", "")).await;
    answer.body["c_nonce"].as_str().unwrap().to_string()
}

/// A credential request for `configuration` with a key proof of the test holder of `did_method` for `nonce`.
async fn credential_request(did_method: &str, configuration: &str, nonce: &str) -> Value {
    let iss = crate::tests::holder_did(did_method).await;
    let proof = crate::tests::key_proof(did_method, Some(iss), nonce).await;
    json!({ "credential_configuration_id": configuration, "proofs": { "jwt": [proof] } })
}

fn oid4vc_error(error: &str) -> Answer {
    answer(
        StatusCode::BAD_REQUEST,
        json!({ "content-type": "application/json" }),
        json!({ "error": error }),
    )
}

fn problem(status: StatusCode, body: Value) -> Answer {
    answer(status, json!({ "content-type": "application/problem+json" }), body)
}

/// The answer without body of `ApiError::new`, as `http_api_problem` writes it.
fn bare(status: StatusCode) -> Answer {
    problem(
        status,
        json!({
            "type": format!("https://httpstatuses.com/{}", status.as_u16()),
            "status": status.as_u16(),
            "title": status.canonical_reason().unwrap(),
        }),
    )
}

/// The member that marks an expected body as compared by its other members only.
const PARTIAL: &str = "<partial>";

/// `expected`, compared by the members of its body only.
fn partial(mut expected: Answer) -> Answer {
    expected.body[PARTIAL] = json!(true);
    expected
}

fn issuance_problem(status: StatusCode, anchor: &str, title: &str, detail: Option<&str>) -> Answer {
    let mut body = json!({
        "type": format!("https://beta.docs.impierce.com/unicore/problem-details/issuance#{anchor}"),
        "status": status.as_u16(),
        "title": title,
    });
    if let Some(detail) = detail {
        body["detail"] = json!(detail);
    }
    problem(status, body)
}

/// The credential offer route, the nonce endpoint, the credential and notification endpoints and the status list
/// token route, along the flow of a wallet, with every answer they give on the way.
#[tokio::test]
#[serial_test::serial]
async fn the_protocol_routes_answer_as_before() {
    let fixture = setup::fixture().await;
    let app = &fixture.app;
    let credential_offer = offer_with_credential(app, "offer-1").await;
    let code = pre_authorized_code(&credential_offer);

    // `GET /openid4vci/credential-offer/<offer_id>`.
    let mut offered = call(app, get("/openid4vci/credential-offer/offer-1")).await;
    assert_eq!(
        offered.body["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"],
        json!(code)
    );
    replace(
        &mut offered.body,
        "/grants/urn:ietf:params:oauth:grant-type:pre-authorized_code/pre-authorized_code",
        "<pre-authorized code>",
    );
    assert_eq!(
        offered,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json" }),
            json!({
                "credential_issuer": "https://my-domain.example.org/",
                "credential_configuration_ids": [TEMPLATE],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "<pre-authorized code>"
                    }
                }
            })
        )
    );
    assert_eq!(
        call(app, get("/openid4vci/credential-offer/unknown")).await,
        bare(StatusCode::NOT_FOUND)
    );

    // `POST /openid4vci/nonce`.
    let mut nonced = call(app, raw_post("/openid4vci/nonce", None, "application/json", "")).await;
    let c_nonce = nonced.body["c_nonce"].as_str().unwrap().to_string();
    assert!(
        c_nonce.len() == 64 && c_nonce.chars().all(|c| c.is_ascii_hexdigit()),
        "{c_nonce}"
    );
    replace(&mut nonced.body, "/c_nonce", "<nonce>");
    assert_eq!(
        nonced,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json", "cache-control": "no-store" }),
            json!({ "c_nonce": "<nonce>" })
        )
    );

    // `POST /openid4vci/credential`, refused before the access token is read.
    let token = access_token(app, &credential_offer).await;
    let request = credential_request("did:key", TEMPLATE, &c_nonce).await;
    let challenge = answer(
        StatusCode::UNAUTHORIZED,
        json!({ "www-authenticate": "Bearer" }),
        Value::Null,
    );
    assert_eq!(
        call(app, json_post("/openid4vci/credential", None, &request)).await,
        challenge
    );
    let invalid_token = answer(
        StatusCode::UNAUTHORIZED,
        json!({ "content-type": "application/json", "www-authenticate": "Bearer error=\"invalid_token\"" }),
        json!({ "error": "invalid_token" }),
    );
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some("invalid"), &request)).await,
        invalid_token
    );
    assert_eq!(
        call(
            app,
            raw_post(
                "/openid4vci/credential",
                Some(&token),
                "text/plain",
                &request.to_string()
            )
        )
        .await,
        answer(StatusCode::UNSUPPORTED_MEDIA_TYPE, json!({}), Value::Null)
    );
    assert_eq!(
        call(
            app,
            raw_post("/openid4vci/credential", Some(&token), "application/json", "{")
        )
        .await,
        oid4vc_error("invalid_credential_request")
    );
    assert_eq!(
        call(
            app,
            raw_post(
                "/openid4vci/credential",
                Some(&token),
                "application/json",
                r#"{"proofs":[]}"#
            )
        )
        .await,
        oid4vc_error("invalid_credential_request")
    );

    // Refused nonces and proofs.
    let never_generated = credential_request("did:key", TEMPLATE, "example-nonce").await;
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some(&token), &never_generated)).await,
        oid4vc_error("invalid_nonce")
    );
    let unknown_configuration = credential_request("did:key", "unknown", &nonce(app).await).await;
    assert_eq!(
        call(
            app,
            json_post("/openid4vci/credential", Some(&token), &unknown_configuration)
        )
        .await,
        oid4vc_error("unknown_credential_configuration")
    );
    let mut tampered = credential_request("did:key", TEMPLATE, &nonce(app).await).await;
    let proof = tampered["proofs"]["jwt"][0].as_str().unwrap().to_string();
    let (signed, _) = proof.rsplit_once('.').unwrap();
    tampered["proofs"]["jwt"][0] = json!(format!("{signed}.{}", URL_SAFE_NO_PAD.encode([0_u8; 64])));
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some(&token), &tampered)).await,
        oid4vc_error("invalid_proof")
    );

    // The credential, signed for the holder of the first verified request.
    let mut issued = call(app, json_post("/openid4vci/credential", Some(&token), &request)).await;
    assert_eq!(issued.status, StatusCode::OK, "{issued:?}");
    let jwt = issued.body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let notification_id = issued.body["notification_id"].as_str().unwrap().to_string();
    replace(&mut issued.body, "/credentials/0/credential", "<credential>");
    replace(&mut issued.body, "/notification_id", "<notification ID>");
    assert_eq!(
        issued,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json" }),
            json!({ "credentials": [{ "credential": "<credential>" }], "notification_id": "<notification ID>" })
        )
    );
    let header = jsonwebtoken::decode_header(&jwt).unwrap();
    assert_eq!(
        (header.typ.as_deref(), header.alg),
        (Some("JWT"), jsonwebtoken::Algorithm::EdDSA)
    );
    let mut claims = claims_of(&jwt);
    let status_list_url = claims["vc"]["credentialStatus"]["uri"].as_str().unwrap().to_string();
    let status_list_id = status_list_url
        .strip_prefix("https://my-domain.example.org/ietf-oauth-token-status-list/")
        .unwrap()
        .to_string();
    for pointer in ["/iat", "/nbf", "/vc/issuanceDate", "/vc/validFrom"] {
        replace(&mut claims, pointer, "<time>");
    }
    for pointer in ["/jti", "/vc/id"] {
        replace(&mut claims, pointer, "<credential URN>");
    }
    for pointer in [
        "/vc/credentialStatus/id",
        "/vc/credentialStatus/uri",
        "/status/status_list/uri",
    ] {
        replace(&mut claims, pointer, "<status list URL>");
    }
    for pointer in ["/vc/credentialStatus/idx", "/status/status_list/idx"] {
        replace(&mut claims, pointer, "<index>");
    }
    let holder = crate::tests::holder_did("did:key").await;
    let issuer = "did:key:z6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt";
    assert_eq!(
        claims,
        json!({
            "iss": issuer,
            "sub": holder,
            "iat": "<time>",
            "nbf": "<time>",
            "jti": "<credential URN>",
            "vc": {
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    { "logo_uri": { "@id": "https://www.iana.org/assignments/jwt#logo_uri", "@type": "@id" } }
                ],
                "type": ["VerifiableCredential"],
                "id": "<credential URN>",
                "name": "Verifiable Credential",
                "issuer": { "id": issuer, "name": "UniCore" },
                "credentialSubject": { "id": holder, "first_name": "Ferris", "last_name": "Rustacean" },
                "issuanceDate": "<time>",
                "validFrom": "<time>",
                "credentialStatus": {
                    "type": "statuslist+jwt",
                    "id": "<status list URL>",
                    "uri": "<status list URL>",
                    "idx": "<index>"
                }
            },
            "status": { "status_list": { "uri": "<status list URL>", "idx": "<index>" } }
        })
    );

    // A redeemed nonce, and another holder.
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some(&token), &request)).await,
        oid4vc_error("invalid_nonce")
    );
    let other_holder = credential_request("did:jwk", TEMPLATE, &nonce(app).await).await;
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some(&token), &other_holder)).await,
        oid4vc_error("credential_request_denied")
    );

    // `POST /openid4vci/notification`.
    let notification = json!({ "notification_id": notification_id, "event": "credential_accepted" });
    assert_eq!(
        call(app, json_post("/openid4vci/notification", None, &notification)).await,
        challenge
    );
    assert_eq!(
        call(
            app,
            json_post("/openid4vci/notification", Some("invalid"), &notification)
        )
        .await,
        invalid_token
    );
    assert_eq!(
        call(
            app,
            raw_post(
                "/openid4vci/notification",
                Some(&token),
                "text/plain",
                &notification.to_string()
            )
        )
        .await,
        answer(StatusCode::UNSUPPORTED_MEDIA_TYPE, json!({}), Value::Null)
    );
    assert_eq!(
        call(
            app,
            raw_post("/openid4vci/notification", Some(&token), "application/json", "{")
        )
        .await,
        oid4vc_error("invalid_notification_request")
    );
    assert_eq!(
        call(
            app,
            json_post(
                "/openid4vci/notification",
                Some(&token),
                &json!({ "event": "credential_accepted" })
            )
        )
        .await,
        oid4vc_error("invalid_notification_request")
    );
    assert_eq!(
        call(
            app,
            json_post(
                "/openid4vci/notification",
                Some(&token),
                &json!({ "notification_id": "unknown", "event": "credential_accepted" })
            )
        )
        .await,
        oid4vc_error("invalid_notification_id")
    );
    assert_eq!(
        call(app, json_post("/openid4vci/notification", Some(&token), &notification)).await,
        answer(StatusCode::NO_CONTENT, json!({}), Value::Null)
    );

    // `GET /ietf-oauth-token-status-list/<id>`.
    for gzip in [false, true] {
        let mut request = Request::get(format!("/ietf-oauth-token-status-list/{status_list_id}"));
        if gzip {
            request = request.header(http::header::ACCEPT_ENCODING, "gzip");
        }
        let mut listed = call(app, request.body(Body::empty()).unwrap()).await;
        let token = listed.body.as_str().unwrap().to_string();
        assert_eq!(
            jsonwebtoken::decode_header(&token).unwrap().typ.as_deref(),
            Some("statuslist+jwt")
        );
        let mut token_claims = claims_of(&token);
        assert_eq!(token_claims["status_list"]["bits"], json!(2));
        replace(&mut token_claims, "/iat", "<time>");
        replace(&mut token_claims, "/status_list/lst", "<list>");
        assert_eq!(
            token_claims,
            json!({ "sub": status_list_url, "iat": "<time>", "status_list": { "bits": 2, "lst": "<list>" } })
        );
        listed.body = json!("<token>");
        let mut headers = json!({ "content-type": "application/statuslist+jwt" });
        if gzip {
            headers["content-encoding"] = json!("gzip");
        }
        assert_eq!(listed, answer(StatusCode::OK, headers, json!("<token>")));
    }
    assert_eq!(
        call(app, get("/ietf-oauth-token-status-list/unknown")).await,
        answer(StatusCode::NOT_FOUND, json!({}), Value::Null)
    );
}

/// An offer without credentials: the credential endpoint waits for them up to `external_server_response_timeout_ms`,
/// then gives up. The only offer of its fixture, since the build of the tests of `agent_issuance` gives every offer the
/// same pre-authorized code.
#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_gives_up_on_an_offer_without_credentials_as_before() {
    let fixture = setup::fixture().await;
    let app = &fixture.app;
    let empty_offer = offer(app, "offer-without-credentials").await;
    let token = access_token(app, &empty_offer).await;
    let waiting = credential_request("did:key", TEMPLATE, &nonce(app).await).await;
    assert_eq!(
        call(app, json_post("/openid4vci/credential", Some(&token), &waiting)).await,
        answer(StatusCode::INTERNAL_SERVER_ERROR, json!({}), Value::Null)
    );
}

/// The credential issuer metadata, the authorization server metadata and the SD-JWT VC type metadata.
#[tokio::test]
#[serial_test::serial]
async fn the_metadata_routes_answer_as_before() {
    let fixture = setup::fixture().await;
    let app = &fixture.app;

    let metadata = call(app, get("/.well-known/openid-credential-issuer")).await;
    assert_eq!(
        metadata,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json" }),
            json!({
                "credential_issuer": "https://my-domain.example.org/",
                "credential_endpoint": "https://my-domain.example.org/openid4vci/credential",
                "nonce_endpoint": "https://my-domain.example.org/openid4vci/nonce",
                "display": [{
                    "name": "UniCore",
                    "locale": "en",
                    "logo": {
                        "uri": "https://www.impierce.com/external/impierce-icon.png",
                        "alt_text": "Impierce Icon"
                    }
                }],
                "credential_configurations_supported": {
                    TEMPLATE: metadata.body["credential_configurations_supported"][TEMPLATE].clone(),
                    SD_JWT_TEMPLATE: metadata.body["credential_configurations_supported"][SD_JWT_TEMPLATE].clone()
                }
            })
        )
    );
    assert_eq!(
        metadata.body["credential_configurations_supported"][TEMPLATE],
        json!({
            "format": "jwt_vc_json",
            "cryptographic_binding_methods_supported": ["did:jwk", "did:key"],
            "credential_signing_alg_values_supported": ["EdDSA"],
            "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["ES256", "EdDSA"] } },
            "credential_metadata": {
                "display": [{ "name": "Verifiable Credential" }]
            },
            "credential_definition": { "type": ["VerifiableCredential"] }
        })
    );
    assert_eq!(
        metadata.body["credential_configurations_supported"][SD_JWT_TEMPLATE],
        json!({
            "format": "vc+sd-jwt",
            "cryptographic_binding_methods_supported": ["did:jwk", "did:key"],
            "credential_signing_alg_values_supported": ["EdDSA"],
            "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["ES256", "EdDSA"] } },
            "credential_metadata": {
                "display": [{ "name": "SD-JWT Credential" }],
                "claims": [
                    { "path": ["credentialSubject", "first_name"], "mandatory": true, "display": [{ "name": "First name" }] },
                    { "path": ["credentialSubject", "last_name"], "mandatory": false }
                ]
            },
            "credential_definition": { "type": ["VerifiableCredential"] }
        })
    );

    assert_eq!(
        call(app, get("/.well-known/oauth-authorization-server")).await,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json" }),
            json!({
                "issuer": "https://my-domain.example.org/",
                "authorization_endpoint": "https://my-domain.example.org/auth/authorize",
                "token_endpoint": "https://my-domain.example.org/auth/token",
                "pushed_authorization_request_endpoint": "https://my-domain.example.org/auth/par",
                "require_pushed_authorization_requests": true
            })
        )
    );

    let encoded = URL_SAFE_NO_PAD.encode(SD_JWT_TEMPLATE);
    assert_eq!(
        call(app, get(&format!("/vct/{encoded}/1"))).await,
        answer(
            StatusCode::OK,
            json!({ "content-type": "application/json" }),
            json!({
                "vct": format!("https://my-domain.example.org/vct/{encoded}/1"),
                "name": SD_JWT_TEMPLATE,
                "display": [{ "locale": "", "name": "SD-JWT Credential" }],
                "claims": [
                    {
                        "path": ["credentialSubject", "first_name"],
                        "display": [{ "locale": "", "label": "First name" }],
                        "mandatory": true,
                        "sd": "always"
                    },
                    { "path": ["credentialSubject", "last_name"], "sd": "always" }
                ]
            })
        )
    );
    let not_found = answer(StatusCode::NOT_FOUND, json!({}), Value::Null);
    assert_eq!(
        call(app, get(&format!("/vct/{}/1", URL_SAFE_NO_PAD.encode("unknown")))).await,
        not_found
    );
    assert_eq!(call(app, get("/vct/not%20base64!/1")).await, not_found);
}

/// The problem types of the management routes under `/v0`, for the refusals a client can bring about.
#[tokio::test]
#[serial_test::serial]
async fn the_management_routes_answer_their_problem_types_as_before() {
    let fixture = setup::fixture().await;
    let app = &fixture.app;
    offer_with_credential(app, "offer-1").await;

    let post = |uri: &str, body: Value| json_post(uri, None, &body);
    let cases = [
        (
            "credential without template",
            post(
                "/v0/credentials",
                json!({ "templateId": "", "offerId": "offer-2", "credential": {} }),
            ),
            issuance_problem(
                StatusCode::BAD_REQUEST,
                "missing-template-id",
                "Missing Template ID",
                Some("The template identifier must not be empty"),
            ),
        ),
        (
            "credential of an unknown template",
            post(
                "/v0/credentials",
                json!({ "templateId": "unknown", "offerId": "offer-2", "credential": {} }),
            ),
            issuance_problem(
                StatusCode::NOT_FOUND,
                "template-not-found",
                "Template Not Found",
                Some("No template found with id: `unknown`"),
            ),
        ),
        (
            "credential that does not satisfy the schema",
            post(
                "/v0/credentials",
                json!({ "templateId": TEMPLATE, "offerId": "offer-2", "credential": { "credentialSubject": {} } }),
            ),
            partial(issuance_problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "credential-schema-validation-failed",
                "Credential Schema Validation Failed",
                None,
            )),
        ),
        (
            "unknown credential",
            get("/v0/credentials/unknown"),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "status of an unknown credential",
            Request::patch("/v0/credentials/unknown")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "credentialStatus": 1 }).to_string()))
                .unwrap(),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "offer without templates",
            post("/v0/offers", json!({ "offerId": "offer-2", "templateIds": [] })),
            issuance_problem(
                StatusCode::BAD_REQUEST,
                "missing-template-ids",
                "Missing Template IDs",
                Some("The `templateIds` field is required and all IDs must not be empty."),
            ),
        ),
        (
            "offer of an unknown template",
            post(
                "/v0/offers",
                json!({ "offerId": "offer-2", "templateIds": ["unknown"] }),
            ),
            issuance_problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "template-not-found",
                "Template Not Found",
                Some("No template found with id: `unknown`"),
            ),
        ),
        ("unknown offer", get("/v0/offers/unknown"), bare(StatusCode::NOT_FOUND)),
        (
            "email of an unknown offer",
            post(
                "/v0/offers/send-offer-to-individual",
                json!({ "offerId": "unknown", "recipientEmail": "holder@example.org" }),
            ),
            issuance_problem(
                StatusCode::NOT_FOUND,
                "missing-credential-offer",
                "Missing Credential Offer",
                Some("Credential Offer does not exist"),
            ),
        ),
        (
            "unknown offer to a wallet",
            post(
                "/v0/offers/send-offer-to-organization",
                json!({ "offerId": "unknown", "targetUrl": "https://wallet.example.org/" }),
            ),
            issuance_problem(
                StatusCode::NOT_FOUND,
                "missing-credential-offer",
                "Missing Credential Offer",
                Some("Credential Offer does not exist"),
            ),
        ),
        (
            "reissuance of an unknown credential",
            post(
                "/v0/reissue-credential",
                json!({
                    "originalCredentialId": "unknown",
                    "credentialConfigurationId": SD_JWT_TEMPLATE,
                    "credential": {}
                }),
            ),
            issuance_problem(
                StatusCode::NOT_FOUND,
                "original-credential-not-found",
                "Original Credential Not Found",
                Some("Original credential `unknown` was not found."),
            ),
        ),
        (
            "unknown reissuance",
            get("/v0/get-credential-reissuance/unknown"),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "public offer of an unknown offer",
            post(
                "/v0/create-public-offer",
                json!({ "offerId": "unknown", "templateId": TEMPLATE }),
            ),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "public offer of a template with values",
            post(
                "/v0/create-public-offer",
                json!({ "offerId": "offer-1", "templateId": TEMPLATE }),
            ),
            issuance_problem(
                StatusCode::BAD_REQUEST,
                "template-not-eligible-for-public-offer",
                "Template Not Eligible for Public Offer",
                Some("Public offers require templates that only contain constant values."),
            ),
        ),
        (
            "unknown public offer taken offline",
            post("/v0/take-public-offer-offline", json!({ "offerId": "unknown" })),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "unknown public offer taken online",
            post("/v0/take-public-offer-online", json!({ "offerId": "unknown" })),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "unknown public offer deleted",
            post("/v0/delete-public-offer", json!({ "offerId": "unknown" })),
            bare(StatusCode::NOT_FOUND),
        ),
        (
            "empty batch",
            post(
                "/v0/create-credentials-batch",
                json!({ "templateId": TEMPLATE, "credentials": [] }),
            ),
            partial(issuance_problem(
                StatusCode::BAD_REQUEST,
                "empty-batch",
                "Empty Batch",
                Some("The `credentials` array must contain at least one row."),
            )),
        ),
    ];
    let mut differences = vec![];
    for (case, request, expected) in cases {
        let mut answered = call(app, request).await;
        if let Some(Value::Bool(true)) = expected.body.get(PARTIAL) {
            // Pinned by the members `expected` names: the detail lists the violations.
            let mut shown = expected.body.clone();
            for (member, value) in shown.as_object_mut().unwrap() {
                if member != PARTIAL {
                    *value = answered.body[member.as_str()].clone();
                }
            }
            answered.body = shown;
        }
        if answered != expected {
            differences.push(format!("{case}: {answered:?}"));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}
