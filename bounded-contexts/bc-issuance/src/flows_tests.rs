//! The use cases of the routes that span several subjects ([`crate::flows`]) against a real `EventSourcingDB`: their
//! order of steps, what a failing step leaves behind, and what a retry of the wallet meets. The instance and the holder
//! are keys of the test subject of the secret manager; the access tokens are signed with the instance's key, as the
//! authorization context signs them.

use crate::access::Access;
use crate::access_token::AccessTokenClaims;
use crate::credential::{CredentialExpiry, Status};
use crate::error::{CredentialError, OfferError};
use crate::eventsourcingdb_tests::{stored, stored_types, write_unreadable, Hold};
use crate::facade::{Issuance, Settings};
use crate::flows::{BatchRow, CredentialEndpointError, InvalidRequest, IssueError, NewCredential, ReissueRequest};
use crate::offer::DeliveryMethod;
use crate::services::{ObservationPoint, Pause, Services};
use crate::templates::{
    InMemoryTemplates, NoOpReissuancePolicy, SignOnRedemption, SigningAtCreationPolicy, TemplateIssuanceError,
};
use crate::test_database::Database;
use crate::test_utils::{fixed_services, ManualClock, PlainSigner};
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::{
    config, get_preferred_did_method, get_preferred_signing_algorithm, set_config, Authorization,
    CredentialConfiguration,
};
use bc_library::values::{Expiration, Status as TemplateStatus};
use bc_library::views::Template;
use identity_kit::did::DidUrl;
use identity_kit::jose::{CompactJws, DefaultVerifier, JwsAlgorithm, KeyType};
use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
use identity_kit::status_list::StatusType;
use oid4vci::credential_request::CredentialRequest;
use serde_json::{json, Value};
use std::sync::Arc;

const SOURCE: &str = "https://unicore.test";
const TEMPLATE: &str = "template-1";
const SD_JWT_TEMPLATE: &str = "sd-jwt-template";

/// Signs every template at creation.
struct SignsEveryTemplateAtCreation;

#[async_trait::async_trait]
impl SigningAtCreationPolicy for SignsEveryTemplateAtCreation {
    async fn signs_at_creation(&self, _template_id: &str) -> bool {
        true
    }
}

fn template(template_id: &str, schema: Option<Value>) -> Template {
    Template {
        template_id: template_id.to_string(),
        status: TemplateStatus::Published,
        credential_expiration: Expiration::Never,
        holder_authorization: Authorization {
            pre_authorized: true,
            tx_code_constraints: None,
        },
        schema: Box::new(schema),
        ..Default::default()
    }
}

/// The context on `database` with the test subject as issuer and the templates [`TEMPLATE`] (`jwt_vc_json`) and
/// [`SD_JWT_TEMPLATE`] (`dc+sd-jwt`) published.
async fn started(database: &Database, services: Services, signs_at_creation: bool) -> Issuance {
    started_with(
        database,
        services,
        signs_at_creation,
        Arc::new(InMemoryTemplates::default()),
    )
    .await
}

/// [`started`], with the templates of the test in `templates`, which it may change later.
async fn started_with(
    database: &Database,
    services: Services,
    signs_at_creation: bool,
    templates: Arc<InMemoryTemplates>,
) -> Issuance {
    let issuer = Arc::new(Subject::test_subject().await);
    started_by(issuer, database, services, signs_at_creation, templates).await
}

/// [`started_with`], with `issuer` as issuer.
async fn started_by(
    issuer: Arc<Subject>,
    database: &Database,
    services: Services,
    signs_at_creation: bool,
    templates: Arc<InMemoryTemplates>,
) -> Issuance {
    templates.insert(template(TEMPLATE, None));
    templates.insert(template(SD_JWT_TEMPLATE, None));
    let signing_at_creation: Arc<dyn SigningAtCreationPolicy> = if signs_at_creation {
        Arc::new(SignsEveryTemplateAtCreation)
    } else {
        Arc::new(SignOnRedemption)
    };
    Issuance::start(
        database.client(),
        SOURCE,
        Settings {
            services,
            status_list_signer: Arc::new(PlainSigner::default()),
            issuer,
            templates,
            signing_at_creation,
            reissuance_policy: Arc::new(NoOpReissuancePolicy),
        },
    )
    .await
    .unwrap()
}

/// [`started`], with the server config prepared and the configurations of the templates added.
async fn prepared(database: &Database, services: Services, signs_at_creation: bool) -> Issuance {
    prepared_with(
        database,
        services,
        signs_at_creation,
        Arc::new(InMemoryTemplates::default()),
    )
    .await
}

/// [`prepared`], with the templates of the test in `templates`, which it may change later.
async fn prepared_with(
    database: &Database,
    services: Services,
    signs_at_creation: bool,
    templates: Arc<InMemoryTemplates>,
) -> Issuance {
    let issuance = started_with(database, services, signs_at_creation, templates).await;
    configure(&issuance).await;
    issuance
}

/// Prepares the server config of `issuance` and adds the configurations of the templates.
async fn configure(issuance: &Issuance) {
    let internal = Access::internal();
    issuance.prepare_server_config(&internal).await.unwrap();
    for configuration in [
        json!({
            "credential_configuration_id": TEMPLATE,
            "format": "jwt_vc_json",
            "credential_metadata": { "display": [{ "name": "Example" }] },
            "type": ["VerifiableCredential"]
        }),
        json!({
            "credential_configuration_id": SD_JWT_TEMPLATE,
            "format": "dc+sd-jwt",
            "display": [{ "name": "SD-JWT VC Credential", "locale": "en" }],
            "claims": [{ "path": ["first_name"], "display": [{ "name": "First Name", "locale": "en" }] }]
        }),
    ] {
        let configuration: CredentialConfiguration = serde_json::from_value(configuration).unwrap();
        issuance
            .update_credential_configuration(&internal, configuration, false)
            .await
            .unwrap();
    }
}

async fn start(database: &Database) -> Issuance {
    prepared(database, fixed_services(&ManualClock::default()), false).await
}

/// An access token of the instance for the offer `offer_id`, as the authorization context signs it.
async fn access_token(offer_id: &str) -> String {
    let issuer = Arc::new(Subject::test_subject().await);
    let public_url = config().public_url.to_string();
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
    let claims = AccessTokenClaims {
        iss: public_url.clone(),
        sub: "example-client".to_string(),
        aud: public_url,
        exp: now + 600,
        iat: now,
        jti: "example-token".to_string(),
        scope: None,
        client_id: "example-client".to_string(),
        issuer_state: Some(offer_id.to_string()),
    };
    oid4vc_core::jwt::encode(
        issuer,
        jsonwebtoken::Header::new(get_preferred_signing_algorithm()),
        claims,
        &get_preferred_did_method().to_string(),
    )
    .await
    .unwrap()
}

/// An access token for `offer_id`, well formed and with a resolvable `kid`, but signed under `did:jwk` rather than the
/// instance's preferred `did:key` method — a key foreign to the issuer.
async fn foreign_access_token(offer_id: &str) -> String {
    let issuer = Arc::new(Subject::test_subject().await);
    let public_url = config().public_url.to_string();
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
    let claims = AccessTokenClaims {
        iss: public_url.clone(),
        sub: "example-client".to_string(),
        aud: public_url,
        exp: now + 600,
        iat: now,
        jti: "example-token".to_string(),
        scope: None,
        client_id: "example-client".to_string(),
        issuer_state: Some(offer_id.to_string()),
    };
    oid4vc_core::jwt::encode(
        issuer,
        jsonwebtoken::Header::new(get_preferred_signing_algorithm()),
        claims,
        "did:jwk",
    )
    .await
    .unwrap()
}

/// A credential request for `configuration` with a key proof of the test holder's `did:key` with `nonce`.
async fn credential_request(configuration: &str, nonce: &str) -> CredentialRequest {
    let holder = Arc::new(Subject::test_subject().await);
    let audience = config().public_url.to_string();
    let oid4vci::Proof::Jwt { jwt } = oid4vci::Proof::builder()
        .proof_type(oid4vci::proof::ProofType::Jwt)
        .algorithm(jsonwebtoken::Algorithm::EdDSA)
        .signer(holder)
        .aud(audience)
        .iat(chrono::Utc::now().timestamp())
        .nonce(nonce.to_string())
        .subject_syntax_type("did:key")
        .build()
        .await
        .unwrap();
    serde_json::from_value(json!({ "credential_configuration_id": configuration, "proofs": { "jwt": [jwt] } })).unwrap()
}

#[allow(clippy::needless_pass_by_value, reason = "takes the `json!` of a test")]
fn unsigned(claims: Value) -> NewCredential {
    NewCredential::Unsigned {
        credential: json!({ "credentialSubject": claims }),
        expires_at: None,
    }
}

fn count(types: &[String], name: &str) -> usize {
    types.iter().filter(|event_type| *event_type == name).count()
}

#[tokio::test]
#[serial_test::serial]
async fn a_credential_is_created_and_offered_once_per_offer() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();

    let first = issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();
    let second = issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();

    assert_eq!(first.body["credentialSubject"]["name"], "Ferris");
    assert_eq!(first.body["id"], format!("urn:uuid:{}", first.credential_id));
    let types = stored_types(&database).await;
    assert_eq!(count(&types, "credential.unsigned-credential-created"), 2);
    assert_eq!(count(&types, "offer.credential-offer-created"), 1, "{types:?}");
    assert_eq!(count(&types, "offer.credentials-added"), 2);
    let offer = issuance.offer(&access, "offer-1").await.unwrap().unwrap();
    assert_eq!(
        offer.credential_ids,
        vec![first.credential_id.clone(), second.credential_id.clone()]
    );
    // The read models show what the use cases wrote when they answer.
    assert_eq!(issuance.list_credentials(&access).await.unwrap().len(), 2);
    assert_eq!(issuance.list_offers(&access).await.unwrap().len(), 1);
    // No offer ID in a subject.
    assert!(stored(&database)
        .await
        .iter()
        .all(|event| !event.subject().contains("offer-1")));
}

/// The route is public, and an offer has an event per issuance.
#[tokio::test]
#[serial_test::serial]
async fn an_offer_is_served_by_reference_without_reading_its_events() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    issuance
        .create_offer(&Access::internal(), "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    issuance.wait_for_read_models(&stored(&database).await).await.unwrap();
    write_unreadable(&database, crate::subjects::offer("offer-1").as_str()).await;

    assert!(issuance.offer(&Access::internal(), "offer-1").await.is_err());
    assert!(issuance.credential_offer("offer-1").await.unwrap().is_some());
    assert!(issuance.credential_offer("unknown").await.unwrap().is_none());
}

#[tokio::test]
#[serial_test::serial]
async fn an_offer_is_answered_unchanged_if_it_exists() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();

    let created = issuance
        .create_offer(&access, "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    let again = issuance
        .create_offer(&access, "offer-1", vec![SD_JWT_TEMPLATE.to_string()], None)
        .await
        .unwrap();

    assert_eq!(again, created);
    assert!(created.starts_with("openid-credential-offer://?credential_offer="));
    assert_eq!(
        count(&stored_types(&database).await, "offer.credential-offer-created"),
        1
    );
}

#[tokio::test]
#[serial_test::serial]
async fn an_offer_created_twice_at_once_is_created_once_and_answered_to_both() {
    let database = Database::start().await;
    let clock = ManualClock::default();
    let mut services = fixed_services(&clock);
    let hold = Arc::new(Hold::new(2));
    services.hold = Some(Arc::clone(&hold));
    let _prepared = prepared(&database, fixed_services(&clock), false).await;
    // The deciders of a second context on the same database are held, so that both read the empty offer.
    let held = started(&database, services, false).await;
    let access = Access::internal();

    let (first, second) = tokio::join!(
        held.create_offer(&access, "offer-1", vec![TEMPLATE.to_string()], None),
        held.create_offer(&access, "offer-1", vec![TEMPLATE.to_string()], None)
    );

    assert!(hold.all_came());
    assert_eq!(first.unwrap(), second.unwrap());
    assert_eq!(
        count(&stored_types(&database).await, "offer.credential-offer-created"),
        1
    );
}

#[tokio::test]
#[serial_test::serial]
async fn templates_are_checked_before_anything_is_written() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();
    let before = stored(&database).await.len();

    assert!(matches!(
        issuance
            .create_credential(&access, "unknown", "offer-1", unsigned(json!({})))
            .await,
        Err(IssueError::Template(_))
    ));
    assert!(matches!(
        issuance
            .create_credential(
                &access,
                TEMPLATE,
                "offer-1",
                NewCredential::Unsigned {
                    credential: json!("no object"),
                    expires_at: None
                }
            )
            .await,
        Err(IssueError::InvalidRequest(InvalidRequest::CredentialNotObject))
    ));
    assert!(matches!(
        issuance
            .create_offer(&access, "offer-1", vec!["unknown".to_string()], None)
            .await,
        Err(IssueError::InvalidRequest(InvalidRequest::OfferTemplateNotFound(_)))
    ));
    assert_eq!(stored(&database).await.len(), before);
}

/// Creates a credential of `template` for the offer `offer_id`, and a nonce.
async fn offered(issuance: &Issuance, template: &str, offer_id: &str, claims: Value) -> (String, String) {
    let created = issuance
        .create_credential(&Access::internal(), template, offer_id, unsigned(claims))
        .await
        .unwrap();
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    (created.credential_id, nonce)
}

#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_signs_and_answers_and_a_retry_with_a_new_nonce_keeps_the_entry() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let (credential_id, nonce) = offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let token = access_token("offer-1").await;

    let response = issuance
        .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
        .await
        .unwrap();

    let body = serde_json::to_value(&response).unwrap();
    assert!(body["credentials"][0]["credential"].as_str().unwrap().contains('.'));
    assert!(body["notification_id"].is_string());
    let credential = issuance
        .credential(&Access::internal(), &credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.status, Status::Issued);
    let entry = credential.credential_status.clone();

    // The same proof again: its nonce is redeemed.
    assert!(matches!(
        issuance
            .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
            .await,
        Err(CredentialEndpointError::InvalidNonce)
    ));

    // A retry with a new nonce, as a wallet does after `invalid_nonce`: signed again on the same entry.
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    issuance
        .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
        .await
        .unwrap();
    let credential = issuance
        .credential(&Access::internal(), &credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.credential_status, entry);
    let types = stored_types(&database).await;
    assert_eq!(count(&types, "credential.signed"), 2);
    assert_eq!(count(&types, "status-list.index-added"), 1);
    assert_eq!(count(&types, "offer.credential-response-created"), 2);
    let offer = issuance.offer(&Access::internal(), "offer-1").await.unwrap().unwrap();
    assert_eq!(offer.successful_issuances, 2);
}

#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_refuses_an_unknown_nonce_and_a_foreign_token_before_writing() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let before = stored(&database).await.len();

    assert!(matches!(
        issuance
            .issue_credentials(
                &Access::internal(),
                &access_token("offer-1").await,
                credential_request(TEMPLATE, "example-unknown-nonce").await
            )
            .await,
        Err(CredentialEndpointError::InvalidNonce)
    ));
    assert!(matches!(
        issuance
            .issue_credentials(
                &Access::internal(),
                "no.token.here",
                credential_request(TEMPLATE, "example").await
            )
            .await,
        Err(CredentialEndpointError::AccessToken(_))
    ));
    assert_eq!(stored(&database).await.len(), before);
}

#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_refuses_a_token_signed_by_a_foreign_key() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let (_, nonce) = offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let before = stored(&database).await.len();

    assert!(matches!(
        issuance
            .issue_credentials(
                &Access::internal(),
                &foreign_access_token("offer-1").await,
                credential_request(TEMPLATE, &nonce).await,
            )
            .await,
        Err(CredentialEndpointError::AccessToken(
            crate::access_token::AccessTokenValidationError::InvalidToken
        ))
    ));
    assert_eq!(stored(&database).await.len(), before);
}

#[tokio::test]
#[serial_test::serial]
async fn a_refused_request_has_used_its_nonce_and_writes_nothing_else() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let (_, nonce) = offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let before = stored_types(&database).await;

    let refused = issuance
        .issue_credentials(
            &Access::internal(),
            &access_token("offer-1").await,
            credential_request(SD_JWT_TEMPLATE, &nonce).await,
        )
        .await;

    assert!(matches!(
        refused,
        Err(CredentialEndpointError::Offer(
            OfferError::UnknownCredentialConfiguration(_)
        ))
    ));
    let after = stored_types(&database).await;
    assert_eq!(after[before.len()..], ["nonce.redeemed".to_string()]);
}

/// The credential endpoint held at `point` while the API client adds the credential of the offer: it answers with it.
async fn credential_added_while_the_endpoint_is_held(point: ObservationPoint) {
    let database = Database::start().await;
    let clock = ManualClock::default();
    let issuance = prepared(&database, fixed_services(&clock), false).await;
    issuance
        .create_offer(&Access::internal(), "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    let token = access_token("offer-1").await;
    let request = credential_request(TEMPLATE, &nonce).await;
    let pause = Arc::new(Pause::at(point));
    let mut services = fixed_services(&clock);
    services.pause = Some(Arc::clone(&pause));
    let held = Arc::new(started(&database, services, false).await);

    let waiting = tokio::spawn({
        let held = Arc::clone(&held);
        async move { held.issue_credentials(&Access::internal(), &token, request).await }
    });
    pause.reached().await;
    issuance
        .create_credential(
            &Access::internal(),
            TEMPLATE,
            "offer-1",
            unsigned(json!({ "name": "Ferris" })),
        )
        .await
        .unwrap();
    pause.release();

    let response = waiting.await.unwrap().unwrap();
    assert!(serde_json::to_value(response).unwrap()["credentials"][0]["credential"].is_string());
}

/// The endpoint has loaded the offer without credentials and is held before it observes the offer's subject; the
/// credential added then is observed, from the last event before the load on.
#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_waits_for_the_credentials_of_the_offer() {
    credential_added_while_the_endpoint_is_held(ObservationPoint::OfferLoaded).await;
}

/// The credential is added between the endpoint's read of the last event of the offer and its load of the offer.
#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_takes_credentials_added_between_its_two_reads() {
    credential_added_while_the_endpoint_is_held(ObservationPoint::LastEventRead).await;
}

#[tokio::test]
#[serial_test::serial]
async fn the_credential_endpoint_gives_up_on_an_offer_without_credentials() {
    struct TimeoutAgain(u64);
    impl Drop for TimeoutAgain {
        fn drop(&mut self) {
            set_config().external_server_response_timeout_ms = self.0;
        }
    }
    let _again = TimeoutAgain(config().external_server_response_timeout_ms);
    set_config().external_server_response_timeout_ms = 200;

    let database = Database::start().await;
    let issuance = start(&database).await;
    issuance
        .create_offer(&Access::internal(), "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();

    let result = issuance
        .issue_credentials(
            &Access::internal(),
            &access_token("offer-1").await,
            credential_request(TEMPLATE, &nonce).await,
        )
        .await;

    assert!(matches!(result, Err(CredentialEndpointError::NoCredentials)));
    let types = stored_types(&database).await;
    assert_eq!(count(&types, "offer.credential-request-verified"), 1);
    assert_eq!(count(&types, "offer.credential-response-created"), 0);
}

#[tokio::test]
#[serial_test::serial]
async fn a_public_offer_signs_its_credentials_on_a_new_entry_for_each_holder_request() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let access = Access::internal();
    let refused = issuance.create_public_offer(&access, "offer-1", TEMPLATE).await;
    // A template without schema fixes every leaf.
    refused.unwrap();
    let token = access_token("offer-1").await;

    for _ in 0..2 {
        let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
        issuance
            .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
            .await
            .unwrap();
    }

    assert_eq!(count(&stored_types(&database).await, "status-list.index-added"), 2);
    let listed = issuance.list_public_offers(&access).await.unwrap();
    assert_eq!(listed[0].amount_issued, 2);
}

#[tokio::test]
#[serial_test::serial]
async fn a_public_offer_needs_its_offer_and_an_eligible_template() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();

    assert!(matches!(
        issuance.create_public_offer(&access, "offer-1", TEMPLATE).await,
        Err(IssueError::NotFound)
    ));
    issuance
        .create_offer(&access, "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    assert!(matches!(
        issuance.create_public_offer(&access, "offer-1", "unknown").await,
        Err(IssueError::InvalidRequest(InvalidRequest::PublicOfferTemplateNotFound))
    ));
    assert!(issuance.public_offer("offer-1").await.unwrap().is_none());
}

#[tokio::test]
#[serial_test::serial]
async fn a_status_is_set_on_the_list_first_and_then_on_the_credential() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let access = Access::internal();
    let created = issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();
    let before = stored_types(&database).await.len();

    issuance
        .update_credential_status(&access, &created.credential_id, StatusType::INVALID)
        .await
        .unwrap();

    let types = stored_types(&database).await;
    assert_eq!(
        types[before..],
        [
            "status-list.index-updated".to_string(),
            "credential.status-updated".to_string()
        ]
    );
    let credential = issuance
        .credential(&access, &created.credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.credential_status.status, StatusType::INVALID);
}

#[tokio::test]
#[serial_test::serial]
async fn a_status_of_a_credential_without_entry_or_beyond_two_bits_is_refused_before_writing() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();
    let created = issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();
    let before = stored(&database).await.len();

    assert!(matches!(
        issuance
            .update_credential_status(&access, &created.credential_id, StatusType::INVALID)
            .await,
        Err(IssueError::Credential(CredentialError::NoStatusListEntry))
    ));
    assert!(matches!(
        issuance
            .update_credential_status(&access, &created.credential_id, StatusType(4))
            .await,
        Err(IssueError::InvalidRequest(InvalidRequest::UnsupportedCredentialStatus))
    ));
    assert!(matches!(
        issuance
            .update_credential_status(&access, "unknown", StatusType::INVALID)
            .await,
        Err(IssueError::NotFound)
    ));
    assert_eq!(stored(&database).await.len(), before);
}

#[tokio::test]
#[serial_test::serial]
async fn a_notification_is_recorded_on_the_credential_of_its_id() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let (credential_id, nonce) = offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let token = access_token("offer-1").await;
    let response = issuance
        .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
        .await
        .unwrap();
    let notification_id = serde_json::to_value(response).unwrap()["notification_id"].clone();

    issuance
        .notify(
            &token,
            json!({ "notification_id": notification_id, "event": "credential_accepted" }),
        )
        .await
        .unwrap();
    assert!(matches!(
        issuance
            .notify(
                &token,
                json!({ "notification_id": "example-unknown", "event": "credential_accepted" })
            )
            .await,
        Err(crate::flows::NotificationEndpointError::InvalidNotificationId)
    ));
    assert!(matches!(
        issuance.notify(&token, json!({ "event": "credential_accepted" })).await,
        Err(crate::flows::NotificationEndpointError::InvalidNotificationRequest)
    ));

    let credential = issuance
        .credential(&Access::internal(), &credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.holder_notifications.len(), 1);
}

#[tokio::test]
#[serial_test::serial]
async fn an_offer_sent_to_a_wallet_is_recorded_only_if_the_wallet_takes_it() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();
    offered(&issuance, TEMPLATE, "offer-1", json!({ "name": "Ferris" })).await;
    let accepting = crate::conformance_offer::wallet(200).await;
    let refusing = crate::conformance_offer::wallet(404).await;
    let before = stored(&database).await.len();

    assert!(matches!(
        issuance
            .send_offer(
                &access,
                "offer-1",
                DeliveryMethod::TargetUrl {
                    target_url: format!("{}/", refusing.uri()).parse().unwrap()
                }
            )
            .await,
        Err(IssueError::Offer(OfferError::CredentialOfferNotAcceptedError(404)))
    ));
    assert!(matches!(
        issuance
            .send_offer(
                &access,
                "offer-1",
                DeliveryMethod::TargetUrl {
                    target_url: "http://127.0.0.1:9/".parse().unwrap()
                }
            )
            .await,
        Err(IssueError::Offer(OfferError::SendCredentialOfferError(_)))
    ));
    assert_eq!(stored(&database).await.len(), before);
    issuance
        .send_offer(
            &access,
            "offer-1",
            DeliveryMethod::TargetUrl {
                target_url: format!("{}/", accepting.uri()).parse().unwrap(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        issuance
            .send_offer(
                &access,
                "unknown",
                DeliveryMethod::Email {
                    recipient_email: "holder@example.org".to_string()
                }
            )
            .await,
        Err(IssueError::Offer(OfferError::MissingCredentialOfferError))
    ));
    assert_eq!(count(&stored_types(&database).await, "offer.credential-offer-sent"), 1);
}

#[tokio::test]
#[serial_test::serial]
async fn a_batch_creates_a_credential_and_an_offer_per_valid_row() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let access = Access::internal();
    let rows = vec![
        BatchRow {
            claims: json!({ "name": "Ferris" }),
            recipient_email: Some("holder@example.org".to_string()),
        },
        BatchRow {
            claims: json!("no object"),
            recipient_email: None,
        },
        BatchRow {
            claims: json!({ "name": "Corro" }),
            recipient_email: Some("  ".to_string()),
        },
    ];

    let verified = issuance
        .verify_credentials_batch(&access, TEMPLATE, None, rows.clone())
        .await
        .unwrap();
    assert_eq!(
        verified
            .iter()
            .map(|outcome| outcome.error.is_none())
            .collect::<Vec<_>>(),
        [true, false, true]
    );
    assert!(!stored_types(&database)
        .await
        .iter()
        .any(|t| t.starts_with("credential.")));

    let outcomes = issuance
        .create_credentials_batch(&access, TEMPLATE, None, rows)
        .await
        .unwrap();

    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0].issued.email_requested, Some(true));
    assert!(outcomes[0].issued.credential_offer.is_some());
    assert!(matches!(
        outcomes[1].error,
        Some(IssueError::InvalidRequest(InvalidRequest::ClaimsNotObject))
    ));
    assert_eq!(outcomes[2].issued.email_requested, Some(false));
    let types = stored_types(&database).await;
    assert_eq!(count(&types, "offer.credential-offer-created"), 2);
    assert_eq!(count(&types, "offer.credential-offer-email-sent"), 1);
    assert!(matches!(
        issuance.create_credentials_batch(&access, TEMPLATE, None, vec![]).await,
        Err(IssueError::InvalidRequest(InvalidRequest::EmptyBatch))
    ));
}

#[tokio::test]
#[serial_test::serial]
async fn a_reissuance_records_the_relation_then_the_credential_and_its_offer() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let access = Access::internal();
    let original = issuance
        .create_credential(
            &access,
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    let before = stored_types(&database).await.len();

    let reissued = issuance
        .reissue_credential(
            &access,
            ReissueRequest {
                original_credential_id: original.credential_id.clone(),
                credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                credential: json!({ "first_name": "Ferris" }),
                expires_at: None,
                reason: Some("Name unchanged".to_string()),
                trigger_type: Some("manual".to_string()),
                triggered_by: None,
            },
        )
        .await
        .unwrap();

    let types = stored_types(&database).await;
    assert_eq!(types[before], "reissuance.created");
    assert_eq!(types[before + 1], "credential.unsigned-credential-created");
    assert!(reissued.credential_offer.is_some());
    assert!(issuance.offer(&access, &reissued.offer_id).await.unwrap().is_some());
    assert!(matches!(
        issuance
            .reissue_credential(
                &access,
                ReissueRequest {
                    original_credential_id: original.credential_id,
                    credential_configuration_id: TEMPLATE.to_string(),
                    credential: json!({}),
                    expires_at: None,
                    reason: None,
                    trigger_type: None,
                    triggered_by: None,
                },
            )
            .await,
        Err(IssueError::InvalidRequest(
            InvalidRequest::ReissuanceFormatNotSupported(_)
        ))
    ));
}

/// Ported from `agent_issuance` (`reissuance/service.rs`,
/// `create_reissuance_prepares_vc_sd_jwt_credential_offer_and_relation`): a `vc+sd-jwt` credential is reissued as a
/// `dc+sd-jwt` one, the relation first, then the new credential, signed at creation, and its offer.
#[tokio::test]
#[serial_test::serial]
async fn a_vc_sd_jwt_credential_is_reissued_with_relation_credential_and_offer() {
    const VC_SD_JWT_TEMPLATE: &str = "vc-sd-jwt-template";
    let database = Database::start().await;
    let templates = Arc::new(InMemoryTemplates::default());
    let issuance = prepared_with(
        &database,
        fixed_services(&ManualClock::default()),
        true,
        Arc::clone(&templates),
    )
    .await;
    let access = Access::internal();
    let vc_sd_jwt: CredentialConfiguration = serde_json::from_value(json!({
        "credential_configuration_id": VC_SD_JWT_TEMPLATE,
        "format": "vc+sd-jwt",
        "type": ["VerifiableCredential"],
        "credential_metadata": { "display": [{ "name": "VC SD-JWT" }] }
    }))
    .unwrap();
    issuance
        .update_credential_configuration(&access, vc_sd_jwt, false)
        .await
        .unwrap();
    templates.insert(template(VC_SD_JWT_TEMPLATE, None));
    let original = issuance
        .create_credential(
            &access,
            VC_SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "credentialSubject": { "first_name": "Ferris" } }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    let before = stored_types(&database).await.len();

    let reissued = issuance
        .reissue_credential(
            &access,
            ReissueRequest {
                original_credential_id: original.credential_id.clone(),
                credential_configuration_id: VC_SD_JWT_TEMPLATE.to_string(),
                credential: json!({ "credentialSubject": { "first_name": "Ferris" } }),
                expires_at: None,
                reason: Some("Name unchanged".to_string()),
                trigger_type: Some("manual".to_string()),
                triggered_by: None,
            },
        )
        .await
        .unwrap();

    let types = stored_types(&database).await;
    assert_eq!(types[before], "reissuance.created");
    assert_eq!(types[before + 1], "credential.unsigned-credential-created");
    assert_eq!(reissued.original_credential_id, original.credential_id);
    let new_credential = issuance
        .credential(&access, &reissued.new_credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new_credential.status, Status::Issued);
    assert!(reissued.credential_offer.is_some());
    let offer = issuance.offer(&access, &reissued.offer_id).await.unwrap().unwrap();
    assert_eq!(offer.credential_ids, std::slice::from_ref(&reissued.new_credential_id));
}

/// Ported from `agent_issuance` (`reissuance/service.rs`, the `create_reissuance_rejects_*` tests): a reissuance is
/// refused before anything is written for an original credential never created, a payload that is no object, and an
/// original credential not issued yet.
#[tokio::test]
#[serial_test::serial]
async fn a_reissuance_is_refused_before_writing_for_an_unknown_or_pending_original_or_a_payload_no_object() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), false).await;
    let access = Access::internal();
    let pending = issuance
        .create_credential(
            &access,
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    let before = stored(&database).await.len();
    let request = |original_credential_id: &str, credential: Value| ReissueRequest {
        original_credential_id: original_credential_id.to_string(),
        credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
        credential,
        expires_at: None,
        reason: None,
        trigger_type: None,
        triggered_by: None,
    };

    assert!(matches!(
        issuance
            .reissue_credential(&access, request("00000000-0000-4000-8000-000000000000", json!({})))
            .await,
        Err(IssueError::NotFound)
    ));
    assert!(matches!(
        issuance
            .reissue_credential(&access, request(&pending.credential_id, json!("no object")))
            .await,
        Err(IssueError::InvalidRequest(InvalidRequest::ReissuancePayloadNotObject))
    ));
    assert!(matches!(
        issuance
            .reissue_credential(
                &access,
                request(&pending.credential_id, json!({ "first_name": "Ferris" }))
            )
            .await,
        Err(IssueError::InvalidRequest(InvalidRequest::OriginalCredentialNotIssued))
    ));
    assert_eq!(stored(&database).await.len(), before, "nothing is written");
}

/// Ported from `agent_issuance` (`reissuance/service.rs`): the template of the new credential is checked as at its
/// creation, published and its schema satisfied, and its expiry is the default of the template; the format must be that
/// of the original credential; nothing is written for a refusal.
#[tokio::test]
#[serial_test::serial]
async fn a_reissuance_checks_the_template_and_the_format_and_takes_the_expiry_of_the_template() {
    let database = Database::start().await;
    let templates = Arc::new(InMemoryTemplates::default());
    let issuance = prepared_with(
        &database,
        fixed_services(&ManualClock::default()),
        true,
        Arc::clone(&templates),
    )
    .await;
    let access = Access::internal();
    let original = issuance
        .create_credential(
            &access,
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    let vc_sd_jwt: CredentialConfiguration = serde_json::from_value(json!({
        "credential_configuration_id": "vc-sd-jwt-template",
        "format": "vc+sd-jwt",
        "type": ["VerifiableCredential"],
        "credential_metadata": { "display": [{ "name": "VC SD-JWT" }] }
    }))
    .unwrap();
    issuance
        .update_credential_configuration(&access, vc_sd_jwt, false)
        .await
        .unwrap();
    templates.insert(template("vc-sd-jwt-template", None));
    let before = stored(&database).await.len();
    let request = |configuration: &str| ReissueRequest {
        original_credential_id: original.credential_id.clone(),
        credential_configuration_id: configuration.to_string(),
        credential: json!({ "first_name": "Ferris" }),
        expires_at: None,
        reason: None,
        trigger_type: None,
        triggered_by: None,
    };

    assert!(matches!(
        issuance
            .reissue_credential(&access, request("vc-sd-jwt-template"))
            .await,
        Err(IssueError::InvalidRequest(
            InvalidRequest::CredentialConfigurationMismatch
        ))
    ));
    let mut archived = template(SD_JWT_TEMPLATE, None);
    archived.status = TemplateStatus::Archived;
    templates.insert(archived);
    assert!(matches!(
        issuance.reissue_credential(&access, request(SD_JWT_TEMPLATE)).await,
        Err(IssueError::Template(TemplateIssuanceError::TemplateNotPublished))
    ));
    templates.insert(template(
        SD_JWT_TEMPLATE,
        Some(json!({ "type": "object", "required": ["dob"], "properties": { "dob": { "type": "string" } } })),
    ));
    assert!(matches!(
        issuance.reissue_credential(&access, request(SD_JWT_TEMPLATE)).await,
        Err(IssueError::Template(TemplateIssuanceError::SchemaValidation { .. }))
    ));
    assert_eq!(stored(&database).await.len(), before, "nothing is written");

    let mut expiring = template(SD_JWT_TEMPLATE, None);
    expiring.credential_expiration = Expiration::DateTime("2099-01-01T00:00:00Z".to_string());
    templates.insert(expiring);
    let reissued = issuance
        .reissue_credential(&access, request(SD_JWT_TEMPLATE))
        .await
        .unwrap();
    let credential = issuance
        .credential(&access, &reissued.new_credential_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(credential.expires_at, Some("2099-01-01T00:00:00Z".parse().unwrap()));
}

/// Ported from `agent_issuance` (`failed_relation_cannot_leave_an_issuable_replacement`): a reissuance whose record is
/// refused, here since another instance recorded one under the same ID, creates no credential and no offer.
#[tokio::test]
#[serial_test::serial]
async fn a_refused_reissuance_record_leaves_no_credential_and_no_offer() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let access = Access::internal();
    let original = issuance
        .create_credential(
            &access,
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    // Another instance, whose ID source counts from 1 as well, records reissuances under the next IDs of this one.
    let other = started(&database, fixed_services(&ManualClock::default()), true).await;
    for _ in 0..5 {
        other
            .create_reissuance(
                &access,
                crate::reissuance::NewReissuance {
                    original_credential_id: "original".to_string(),
                    new_credential_id: "other".to_string(),
                    offer_id: "other-offer".to_string(),
                    credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                    reason: None,
                    trigger_type: None,
                    triggered_by: None,
                },
            )
            .await
            .unwrap();
    }
    let credentials_and_offers = |types: Vec<String>| {
        types
            .into_iter()
            .filter(|ty| ty.starts_with("credential.") || ty.starts_with("offer."))
            .count()
    };
    let before = credentials_and_offers(stored_types(&database).await);

    assert!(matches!(
        issuance
            .reissue_credential(
                &access,
                ReissueRequest {
                    original_credential_id: original.credential_id,
                    credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                    credential: json!({ "first_name": "Ferris" }),
                    expires_at: None,
                    reason: None,
                    trigger_type: None,
                    triggered_by: None,
                },
            )
            .await,
        Err(IssueError::Reissuance(crate::error::ReissuanceError::AlreadyExists))
    ));
    assert_eq!(credentials_and_offers(stored_types(&database).await), before);
}

/// No offer ID, pre-authorized code, transaction code, nonce, access token, claim, signed credential or email reaches a
/// log line of this crate or of the crates it runs on, at any level, through the flows of an offer from its creation to
/// a notification; the refusal of a key proof is logged once, without its detail.
#[tokio::test]
#[serial_test::serial]
async fn the_flows_log_no_secret_and_no_personal_data() {
    use crate::eventsourcingdb_tests::logs::lines_of;

    let database = Database::start().await;
    let issuance = start(&database).await;
    let offer_id = "example-secret-offer-id";
    let claim = "Example Secret Claim";
    let email = "holder-secret@example.org";
    let (logs, (nonce, token, response, offer)) = lines_of(Box::pin(async {
        let (_, nonce) = offered(&issuance, TEMPLATE, offer_id, json!({ "name": claim })).await;
        issuance
            .send_offer(
                &Access::internal(),
                offer_id,
                DeliveryMethod::Email {
                    recipient_email: email.to_string(),
                },
            )
            .await
            .unwrap();
        let token = access_token(offer_id).await;
        let refused_nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
        assert!(issuance
            .issue_credentials(
                &Access::internal(),
                &token,
                credential_request(SD_JWT_TEMPLATE, &refused_nonce).await
            )
            .await
            .is_err());
        let response = issuance
            .issue_credentials(&Access::internal(), &token, credential_request(TEMPLATE, &nonce).await)
            .await
            .unwrap();
        let response = serde_json::to_value(response).unwrap();
        issuance
            .notify(
                &token,
                json!({ "notification_id": response["notification_id"], "event": "credential_accepted" }),
            )
            .await
            .unwrap();
        let offer = issuance.offer(&Access::internal(), offer_id).await.unwrap().unwrap();
        (nonce, token, response, offer)
    }))
    .await;

    let signed = response["credentials"][0]["credential"].as_str().unwrap().to_string();
    let secrets = [
        offer_id,
        claim,
        email,
        nonce.as_str(),
        token.as_str(),
        signed.as_str(),
        offer.pre_authorized_code.as_str(),
    ];
    for line in logs.lines() {
        for secret in secrets {
            assert!(!line.contains(secret), "a secret is logged: {line}");
        }
    }
    let rejected: Vec<&str> = logs.lines().filter(|line| line.contains("Command rejected")).collect();
    assert_eq!(rejected.len(), 1, "{logs}");
    assert!(
        logs.lines()
            .any(|line| line.contains("Executing command") && line.contains("issuance.offers.create")),
        "{logs}"
    );
}

/// An offer whose events would exceed the size limit of an event is refused before anything is written.
#[tokio::test]
#[serial_test::serial]
async fn an_offer_too_large_to_be_kept_is_refused() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let before = stored(&database).await.len();
    let offer_id = "o".repeat(crate::size_tests::LONGEST_OFFER_ID_OF_AN_OFFER * 2);

    assert!(matches!(
        issuance
            .create_offer(&Access::internal(), &offer_id, vec![TEMPLATE.to_string()], None)
            .await,
        Err(IssueError::Offer(OfferError::TooLarge))
    ));
    assert_eq!(stored(&database).await.len(), before);
}

/// Records every question it is asked, and allows all but the operations in `refused`.
struct Recording {
    asked: std::sync::Mutex<Vec<shared_kernel::authorization::AuthorizationRequest>>,
    refused: Vec<&'static str>,
}

impl Recording {
    fn refusing(refused: &[&'static str]) -> Arc<Self> {
        Arc::new(Self {
            asked: std::sync::Mutex::default(),
            refused: refused.to_vec(),
        })
    }

    /// The questions asked since the last call, each as `<caller> <command|query> <operation> <ID>`, with every UUID
    /// as `<id>`.
    fn take(&self) -> Vec<String> {
        use shared_kernel::authorization::{AuthorizationOperation, Caller};

        let id = |id: &str| {
            if uuid::Uuid::parse_str(id).is_ok() {
                "<id>".to_string()
            } else {
                id.to_string()
            }
        };
        std::mem::take(&mut *self.asked.lock().unwrap())
            .iter()
            .map(|request| {
                let caller = match &request.caller {
                    Caller::Actor(_) => "actor",
                    Caller::Internal => "internal",
                    Caller::Anonymous => "anonymous",
                };
                match &request.operation {
                    AuthorizationOperation::Command {
                        aggregate_id,
                        operation_name,
                        ..
                    } => format!("{caller} command {operation_name} {}", id(aggregate_id)),
                    AuthorizationOperation::Query {
                        resource_id,
                        operation_name,
                    } => format!(
                        "{caller} query {operation_name} {}",
                        resource_id.as_deref().map_or_else(|| "-".to_string(), id)
                    ),
                }
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl shared_kernel::authorization::AuthorizationChecker for Recording {
    async fn is_authorized(
        &self,
        request: &shared_kernel::authorization::AuthorizationRequest,
    ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
        use shared_kernel::authorization::AuthorizationOperation;

        self.asked.lock().unwrap().push(request.clone());
        let operation_name = match &request.operation {
            AuthorizationOperation::Command { operation_name, .. }
            | AuthorizationOperation::Query { operation_name, .. } => *operation_name,
        };
        if self.refused.contains(&operation_name) {
            Err(shared_kernel::authorization::AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

fn actor_access(checker: &Arc<Recording>) -> Access {
    Access::new(
        Arc::clone(checker) as Arc<dyn shared_kernel::authorization::AuthorizationChecker>,
        shared_kernel::authorization::Caller::Actor(shared_kernel::authorization::Actor::user("user@example.test")),
    )
}

/// Every use case of the routes asks the checker of the routes the questions, in the order, the routes and services
/// of `agent_issuance` asked (`model/issuance/FINDINGS.md`, section 9, "Authorization questions per use case"), but
/// the reads of an answer after its write, which the answers built from the events written replace (S-B-32).
#[tokio::test]
#[serial_test::serial]
#[allow(clippy::too_many_lines, reason = "one call per use case")]
async fn asks_the_checker_as_the_routes_did() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let checker = Recording::refusing(&[]);
    let access = actor_access(&checker);

    let created = issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query library.templates.get template-1",
            "actor query issuance.configurations.get SERVER-CONFIG-001",
            "actor command issuance.credentials.unsigned.create <id>",
            "internal command issuance.status_lists.create <id>",
            "internal command issuance.status_lists.indices.add <id>",
            "internal command issuance.credentials.sign <id>",
            "actor query issuance.offers.get offer-1",
            "actor command issuance.offers.create offer-1",
            "actor command issuance.offers.credentials.add offer-1",
        ],
        "create a credential and its offer"
    );

    issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Corro" })))
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query library.templates.get template-1",
            "actor query issuance.configurations.get SERVER-CONFIG-001",
            "actor command issuance.credentials.unsigned.create <id>",
            "internal command issuance.status_lists.indices.add <id>",
            "internal command issuance.credentials.sign <id>",
            "actor query issuance.offers.get offer-1",
            "actor command issuance.offers.credentials.add offer-1",
        ],
        "create a credential for an offer that exists"
    );

    issuance
        .create_offer(&access, "offer-2", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query library.templates.get template-1",
            "actor query issuance.offers.get offer-2",
            "actor command issuance.offers.create offer-2",
            "actor query issuance.offers.get offer-2",
        ],
        "create an offer"
    );
    issuance
        .create_offer(&access, "offer-2", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query library.templates.get template-1",
            "actor query issuance.offers.get offer-2",
            "actor query issuance.offers.get offer-2",
        ],
        "create an offer that exists"
    );

    issuance
        .create_credentials_batch(
            &access,
            TEMPLATE,
            None,
            vec![BatchRow {
                claims: json!({ "name": "Ferris" }),
                recipient_email: None,
            }],
        )
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query library.templates.get template-1",
            "actor query issuance.configurations.get SERVER-CONFIG-001",
            "actor command issuance.credentials.unsigned.create <id>",
            "actor command issuance.offers.create <id>",
            "actor command issuance.offers.credentials.add <id>",
            "actor command issuance.credentials.unsigned.create <id>",
            "internal command issuance.status_lists.indices.add <id>",
            "internal command issuance.credentials.sign <id>",
            "actor command issuance.offers.create <id>",
            "actor command issuance.offers.credentials.add <id>",
        ],
        "create a batch"
    );

    issuance
        .update_credential_status(&access, &created.credential_id, StatusType::INVALID)
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query issuance.credentials.get <id>",
            "actor command issuance.credentials.status.update <id>",
            "internal command issuance.status_lists.indices.update <id>",
        ],
        "update the status of a credential"
    );

    let original = issuance
        .create_credential(
            &Access::internal(),
            SD_JWT_TEMPLATE,
            "offer-3",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    issuance
        .reissue_credential(
            &access,
            ReissueRequest {
                original_credential_id: original.credential_id,
                credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                credential: json!({ "first_name": "Ferris" }),
                expires_at: None,
                reason: None,
                trigger_type: None,
                triggered_by: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query issuance.credentials.get <id>",
            "actor query issuance.configurations.get SERVER-CONFIG-001",
            "actor query library.templates.get sd-jwt-template",
            "actor command issuance.credential_reissuances.create <id>",
            "actor command issuance.credentials.unsigned.create <id>",
            "internal command issuance.status_lists.indices.add <id>",
            "internal command issuance.credentials.sign <id>",
            "actor command issuance.offers.create <id>",
            "actor command issuance.offers.credentials.add <id>",
            "actor query issuance.offers.get <id>",
        ],
        "reissue a credential"
    );

    issuance
        .create_public_offer(&access, "offer-2", TEMPLATE)
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query issuance.offers.get offer-2",
            "actor query library.templates.get template-1",
            "actor command issuance.public_offers.create public_offer:offer-2",
        ],
        "create a public offer"
    );
    issuance.list_public_offers(&access).await.unwrap();
    assert_eq!(
        checker.take(),
        [
            "actor query issuance.public_offers.list -",
            "actor query issuance.offers.get offer-2",
        ],
        "list the public offers"
    );

    issuance
        .create_credential(
            &Access::internal(),
            TEMPLATE,
            "offer-2",
            unsigned(json!({ "name": "Ferris" })),
        )
        .await
        .unwrap();
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    issuance
        .issue_credentials(
            &access,
            &access_token("offer-2").await,
            credential_request(TEMPLATE, &nonce).await,
        )
        .await
        .unwrap();
    assert_eq!(
        checker.take(),
        ["internal command issuance.status_lists.indices.add <id>"],
        "the credential endpoint, for a public offer"
    );
}

fn refused_template(result: &Result<impl std::fmt::Debug, IssueError>) -> bool {
    matches!(
        result,
        Err(IssueError::Template(TemplateIssuanceError::Query(
            agent_shared::handlers::QueryHandlerError::Authorization(_)
        )))
    )
}

/// A caller who may not read a template is refused where the routes refused it: `403` when a credential, an offer or a
/// reissuance is created, `404` when a public offer is.
#[tokio::test]
#[serial_test::serial]
async fn a_caller_who_may_not_read_the_template_is_refused_as_before() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let original = issuance
        .create_credential(
            &Access::internal(),
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    let access = actor_access(&Recording::refusing(&["library.templates.get"]));
    let before = stored(&database).await.len();

    let credential = issuance
        .create_credential(&access, TEMPLATE, "offer-2", unsigned(json!({ "name": "Ferris" })))
        .await;
    assert!(refused_template(&credential), "{credential:?}");
    let offer = issuance
        .create_offer(&access, "offer-2", vec![TEMPLATE.to_string()], None)
        .await;
    assert!(refused_template(&offer), "{offer:?}");
    let reissued = issuance
        .reissue_credential(
            &access,
            ReissueRequest {
                original_credential_id: original.credential_id,
                credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                credential: json!({ "first_name": "Ferris" }),
                expires_at: None,
                reason: None,
                trigger_type: None,
                triggered_by: None,
            },
        )
        .await;
    assert!(refused_template(&reissued), "{reissued:?}");
    let public_offer = issuance.create_public_offer(&access, "offer-1", TEMPLATE).await;
    assert!(
        matches!(
            public_offer,
            Err(IssueError::InvalidRequest(InvalidRequest::PublicOfferTemplateNotFound))
        ),
        "{public_offer:?}"
    );
    assert_eq!(stored(&database).await.len(), before);
}

/// A caller who may not read an offer is refused (`403`) where the routes read it for their answer: before an offer
/// that exists is reused or answered, after a reissuance, and for each offer of the list of public offers.
#[tokio::test]
#[serial_test::serial]
async fn a_caller_who_may_not_read_the_offer_is_refused_as_before() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let internal = Access::internal();
    let original = issuance
        .create_credential(
            &internal,
            SD_JWT_TEMPLATE,
            "offer-1",
            NewCredential::Unsigned {
                credential: json!({ "first_name": "Ferris" }),
                expires_at: Some(CredentialExpiry::Never),
            },
        )
        .await
        .unwrap();
    issuance
        .create_public_offer(&internal, "offer-1", SD_JWT_TEMPLATE)
        .await
        .unwrap();
    let access = actor_access(&Recording::refusing(&["issuance.offers.get"]));
    let unauthorized = |result: &Result<_, IssueError>| matches!(result, Err(IssueError::Unauthorized(_)));

    let credential = issuance
        .create_credential(&access, SD_JWT_TEMPLATE, "offer-1", unsigned(json!({})))
        .await
        .map(|_| ());
    assert!(unauthorized(&credential), "{credential:?}");
    let offer = issuance
        .create_offer(&access, "offer-1", vec![SD_JWT_TEMPLATE.to_string()], None)
        .await
        .map(|_| ());
    assert!(unauthorized(&offer), "{offer:?}");
    let before = stored_types(&database).await.len();
    let reissued = issuance
        .reissue_credential(
            &access,
            ReissueRequest {
                original_credential_id: original.credential_id,
                credential_configuration_id: SD_JWT_TEMPLATE.to_string(),
                credential: json!({ "first_name": "Ferris" }),
                expires_at: None,
                reason: None,
                trigger_type: None,
                triggered_by: None,
            },
        )
        .await
        .map(|_| ());
    assert!(unauthorized(&reissued), "{reissued:?}");
    // Refused after the reissuance, its credential and its offer were written, as before.
    assert_eq!(
        count(&stored_types(&database).await[before..], "offer.credentials-added"),
        1
    );
    assert!(matches!(
        issuance.list_public_offers(&access).await,
        Err(shared_kernel::authorization::AuthorizationError::Forbidden)
    ));
}

/// A caller who may read and add to offers but not create them reuses an offer that exists, as before: the creation
/// is asked only for an offer that does not exist.
#[tokio::test]
#[serial_test::serial]
async fn the_creation_of_an_offer_is_asked_only_for_a_new_offer() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), false).await;
    let created = issuance
        .create_offer(&Access::internal(), "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    let access = actor_access(&Recording::refusing(&["issuance.offers.create"]));

    assert_eq!(
        issuance
            .create_offer(&access, "offer-1", vec![TEMPLATE.to_string()], None)
            .await
            .unwrap(),
        created
    );
    issuance
        .create_credential(&access, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await
        .unwrap();
    assert!(matches!(
        issuance
            .create_offer(&access, "offer-2", vec![TEMPLATE.to_string()], None)
            .await,
        Err(IssueError::Unauthorized(_))
    ));
}

/// A caller who may read a credential but not update its status is refused (`403`) before it learns whether the
/// credential has a status list entry, as before.
#[tokio::test]
#[serial_test::serial]
async fn a_status_update_is_authorized_before_a_missing_entry_is_refused() {
    let database = Database::start().await;
    let issuance = start(&database).await;
    let created = issuance
        .create_credential(
            &Access::internal(),
            TEMPLATE,
            "offer-1",
            unsigned(json!({ "name": "Ferris" })),
        )
        .await
        .unwrap();
    let access = actor_access(&Recording::refusing(&["issuance.credentials.status.update"]));

    let updated = issuance
        .update_credential_status(&access, &created.credential_id, StatusType::INVALID)
        .await;
    assert!(matches!(updated, Err(IssueError::Unauthorized(_))), "{updated:?}");
}

/// The steps of the instance within a request ask the checker of the routes as `Caller::Internal`: a refused index
/// allocation fails the signing at creation and the credential endpoint, both `500` as before.
#[tokio::test]
#[serial_test::serial]
async fn a_refused_index_allocation_fails_the_request_as_before() {
    let database = Database::start().await;
    let issuance = prepared(&database, fixed_services(&ManualClock::default()), true).await;
    let refusing = actor_access(&Recording::refusing(&["issuance.status_lists.indices.add"]));

    let created = issuance
        .create_credential(&refusing, TEMPLATE, "offer-1", unsigned(json!({ "name": "Ferris" })))
        .await;
    assert!(
        matches!(created, Err(IssueError::IndexAllocationRefused(_))),
        "{created:?}"
    );

    issuance
        .create_offer(&Access::internal(), "offer-2", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    issuance
        .create_public_offer(&Access::internal(), "offer-2", TEMPLATE)
        .await
        .unwrap();
    issuance
        .create_credential(
            &Access::internal(),
            TEMPLATE,
            "offer-2",
            unsigned(json!({ "name": "Ferris" })),
        )
        .await
        .unwrap();
    let nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    let issued = issuance
        .issue_credentials(
            &refusing,
            &access_token("offer-2").await,
            credential_request(TEMPLATE, &nonce).await,
        )
        .await;
    assert!(
        matches!(issued, Err(CredentialEndpointError::Unauthorized(_))),
        "{issued:?}"
    );
}

/// Two credentials added to one offer at the same time: both deciders read the offer before either decides (held at the
/// decision point), one write conflicts, and its use case decides again on the offer as it is then.
#[tokio::test]
#[serial_test::serial]
async fn two_credentials_added_to_one_offer_at_once_are_both_added() {
    let database = Database::start().await;
    let clock = ManualClock::default();
    let prepared = prepared(&database, fixed_services(&clock), false).await;
    prepared
        .create_offer(&Access::internal(), "offer-1", vec![TEMPLATE.to_string()], None)
        .await
        .unwrap();
    let mut services = fixed_services(&clock);
    let hold = Arc::new(Hold::new(2));
    services.hold = Some(Arc::clone(&hold));
    let held = started(&database, services, false).await;
    let access = Access::internal();
    let (first_id, second_id) = (
        uuid::Uuid::from_u128(901).to_string(),
        uuid::Uuid::from_u128(902).to_string(),
    );

    let (first, second) = tokio::join!(
        held.add_credential_to_offer(&access, "offer-1", &first_id, TEMPLATE),
        held.add_credential_to_offer(&access, "offer-1", &second_id, TEMPLATE)
    );

    assert!(hold.all_came());
    first.unwrap();
    second.unwrap();
    let offer = prepared.offer(&access, "offer-1").await.unwrap().unwrap();
    let mut credential_ids = offer.credential_ids.clone();
    credential_ids.sort();
    assert_eq!(credential_ids, [first_id, second_id]);
    assert_eq!(count(&stored_types(&database).await, "offer.credentials-added"), 2);
}

/// The offer of `POST /v0/credentials` created by two requests at the same time (both held after reading the empty
/// offer): one creates it, the other writes nothing and goes on as for an offer that existed.
#[tokio::test]
#[serial_test::serial]
async fn an_offer_of_a_credential_created_twice_at_once_is_created_once() {
    let database = Database::start().await;
    let clock = ManualClock::default();
    let _prepared = prepared(&database, fixed_services(&clock), false).await;
    let mut services = fixed_services(&clock);
    let hold = Arc::new(Hold::new(2));
    services.hold = Some(Arc::clone(&hold));
    let held = started(&database, services, false).await;
    let access = Access::internal();
    let grants = || (vec![oid4vci::credential_offer::GrantType::PreAuthorizedCode], None);

    let (first, second) = tokio::join!(
        held.create_offer_if_new(&access, "offer-1", vec![TEMPLATE.to_string()], grants(), None),
        held.create_offer_if_new(&access, "offer-1", vec![TEMPLATE.to_string()], grants(), None)
    );

    assert!(hold.all_came());
    let mut written = [first.unwrap().len(), second.unwrap().len()];
    written.sort_unstable();
    assert_eq!(written[0], 0);
    assert!(written[1] > 0);
    assert_eq!(
        count(&stored_types(&database).await, "offer.credential-offer-created"),
        1
    );
}

/// The test subject with a key of its own for ML-DSA-65 of the preferred DID method, and that key.
async fn issuer_with_an_ml_dsa_key() -> (Arc<Subject>, KeySigner<Arc<dyn KeyStore>>) {
    let issuer = Subject::test_subject().await;
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::Akp, JwsAlgorithm::MlDsa65))
        .await
        .unwrap();
    let key = KeySigner::new(store, key, JwsAlgorithm::MlDsa65).await.unwrap();
    let method: DidUrl = "did:web:example.org#added-key".parse().unwrap();
    issuer
        .insert_verification_method_id(
            StorageKey::new(get_preferred_did_method(), JwsAlgorithm::MlDsa65),
            method.clone(),
        )
        .await
        .unwrap();
    issuer
        .set_method_key(method, MethodKey::Available(Box::new(key.clone())))
        .await;
    (Arc::new(issuer), key)
}

/// Credentials of a template that names ML-DSA-65 are signed with the issuer's key for it, whose DID is their `iss`,
/// although the configuration prefers `EdDSA`, in both SD-JWT formats; the reissued ones too.
#[tokio::test]
#[serial_test::serial]
async fn credentials_are_signed_with_the_algorithm_of_their_template() {
    const VC_SD_JWT_TEMPLATE: &str = "vc-sd-jwt-template";

    let database = Database::start().await;
    let (issuer, key) = issuer_with_an_ml_dsa_key().await;
    let templates = Arc::new(InMemoryTemplates::default());
    let services = fixed_services(&ManualClock::default());
    let issuance = started_by(issuer, &database, services, true, Arc::clone(&templates)).await;
    configure(&issuance).await;
    let access = Access::internal();
    let configuration = json!({
        "credential_configuration_id": VC_SD_JWT_TEMPLATE,
        "format": "vc+sd-jwt",
        "credential_metadata": { "display": [{ "name": "Example" }] },
        "type": ["VerifiableCredential"]
    });
    issuance
        .update_credential_configuration(&access, serde_json::from_value(configuration).unwrap(), false)
        .await
        .unwrap();
    for template_id in [SD_JWT_TEMPLATE, VC_SD_JWT_TEMPLATE] {
        templates.insert(Template {
            signing_algorithm: Some(JwsAlgorithm::MlDsa65),
            ..template(template_id, None)
        });

        let created = issuance
            .create_credential(
                &access,
                template_id,
                template_id,
                unsigned(json!({ "credentialSubject": { "first_name": "Ferris" } })),
            )
            .await
            .unwrap();
        let reissued = issuance
            .reissue_credential(
                &access,
                ReissueRequest {
                    original_credential_id: created.credential_id.clone(),
                    credential_configuration_id: template_id.to_string(),
                    credential: json!({ "credentialSubject": { "first_name": "Ferris" } }),
                    expires_at: None,
                    reason: None,
                    trigger_type: None,
                    triggered_by: None,
                },
            )
            .await
            .unwrap();

        for credential_id in [created.credential_id.as_str(), reissued.new_credential_id.as_str()] {
            let credential = issuance.credential(&access, credential_id).await.unwrap().unwrap();
            assert_eq!(credential.signing_algorithm, Some(JwsAlgorithm::MlDsa65));
            let signed = credential.signed.unwrap();
            let jws = CompactJws::decode(signed.as_str().unwrap().split('~').next().unwrap()).unwrap();
            assert!(jws.verify(&DefaultVerifier, key.public_jwk()).is_ok(), "{template_id}");
            let claims: Value = serde_json::from_slice(jws.payload()).unwrap();
            assert_eq!(claims["iss"], "did:web:example.org", "{template_id}");
        }
    }
}
