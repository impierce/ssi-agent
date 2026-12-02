//! Differential tests: the failures of external calls, which the model describes as constraints without scenarios,
//! driven through both implementations of the holder context, `agent_holder` with the `cqrs-es` test framework and
//! this crate with the given-when-then support of `ArchitectureKit`. Each case states the events before, the command
//! and the issuer's failing step, and checks that both refuse with the same error variant, which writes nothing.
//!
//! The commands and events are those of the model, so both adapters take the same input. The fake issuer, the
//! unreachable address and the signed credentials are those of `agent_holder`'s `test_utils`.

use crate::conformance::{model, Adapter, HOLDER, HOLDER_CREDENTIAL, PRESENTATION, RECEIVED_OFFER};
use agent_holder::credential::aggregate::Credential;
use agent_holder::credential::signed::{issue_vc_sd_jwt, with_forged_signature, SD_JWT};
use agent_holder::offer::aggregate::Offer;
use agent_holder::presentation::aggregate::Presentation;
use agent_holder::services::HolderServices;
use agent_holder::test_utils::cqrs_adapter::{credential_command, offer_command, presentation_command, CqrsAdapter};
use agent_holder::test_utils::{
    credential_jwt, decode_jwt, serve_failing_issuer, unreachable_url, IssuerFailures, ALGORITHM,
};
use agent_secret_manager::service::Service as _;
use model_conformance::{Message, Outcome, ScenarioAdapter};
use oid4vc_core::Subject as _;
use serde_json::{json, Value};
use std::sync::Arc;
use url::Url;

/// What both implementations did with one command.
struct Both {
    old: Outcome,
    new: Outcome,
}

/// Runs `when` after `given` through both implementations of `aggregate`.
async fn run_both(services: &Arc<HolderServices>, aggregate: &'static str, given: Vec<Message>, when: Message) -> Both {
    let model = model();
    let old = match aggregate {
        RECEIVED_OFFER => {
            CqrsAdapter::<Offer>::new(&model, HOLDER, aggregate, Arc::clone(services), offer_command)
                .run(given.clone(), when.clone())
                .await
        }
        HOLDER_CREDENTIAL => {
            CqrsAdapter::<Credential>::new(&model, HOLDER, aggregate, Arc::clone(services), credential_command)
                .run(given.clone(), when.clone())
                .await
        }
        PRESENTATION => {
            CqrsAdapter::<Presentation>::new(&model, HOLDER, aggregate, Arc::clone(services), presentation_command)
                .run(given.clone(), when.clone())
                .await
        }
        other => panic!("no aggregate `{other}`"),
    }
    .unwrap();
    let new = Adapter {
        aggregate,
        services: Arc::clone(services),
    }
    .run(given, when)
    .await
    .unwrap();
    Both { old, new }
}

/// Both implementations refuse with `error`, written `Enum::Variant`. A refused command writes no event.
async fn both_refuse(
    services: &Arc<HolderServices>,
    aggregate: &'static str,
    given: Vec<Message>,
    when: Message,
    error: &str,
) {
    let Both { old, new } = run_both(services, aggregate, given, when).await;
    let expected = Outcome::Rejected {
        error: error.to_string(),
    };
    assert_eq!(old, expected, "agent_holder");
    assert_eq!(new, expected, "bc-holder");
}

fn message(name: &str, data: Value) -> Message {
    Message {
        name: name.to_string(),
        data,
    }
}

fn configurations() -> Value {
    json!({
        "badge": { "format": "jwt_vc_json", "credential_definition": { "type": ["VerifiableCredential"] } },
    })
}

fn credential_offer(issuer: &Url) -> Value {
    json!({
        "credential_issuer": issuer.as_str().trim_end_matches('/'),
        "credential_configuration_ids": ["badge"],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" }
        },
    })
}

fn received(issuer: &Url, credential_configurations: &Value) -> Message {
    message(
        "credential-offer-received",
        json!({
            "received_offer_id": "offer-1",
            "credential_offer": credential_offer(issuer),
            "credential_configurations": credential_configurations,
        }),
    )
}

fn accepted() -> Message {
    message(
        "credential-offer-accepted",
        json!({ "received_offer_id": "offer-1", "status": "Accepted" }),
    )
}

fn token_received() -> Message {
    message(
        "token-response-received",
        json!({
            "received_offer_id": "offer-1",
            "token_response": { "access_token": "token-1", "token_type": "bearer" },
        }),
    )
}

fn by_id(command: &str) -> Message {
    message(command, json!({ "received_offer_id": "offer-1" }))
}

/// An issuer that answers a credential request with `credential_response`, with the steps `failures` names failing.
async fn issuer(credential_response: Value, failures: IssuerFailures) -> Url {
    serve_failing_issuer(
        configurations(),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        credential_response,
        failures,
    )
    .await
}

/// Requests the credential of an accepted offer from `issuer`.
async fn request_credential(services: &Arc<HolderServices>, issuer: &Url, error: &str) {
    both_refuse(
        services,
        RECEIVED_OFFER,
        vec![received(issuer, &configurations()), accepted(), token_received()],
        by_id("send-credential-request"),
        error,
    )
    .await;
}

async fn services() -> Arc<HolderServices> {
    HolderServices::default().await
}

#[tokio::test]
#[serial_test::serial]
async fn receiving_an_offer_whose_reference_is_unreachable() {
    let uri = unreachable_url().await.join("offer").unwrap();
    both_refuse(
        &services().await,
        RECEIVED_OFFER,
        vec![],
        message(
            "receive-credential-offer",
            json!({ "received_offer_id": "offer-1", "credential_offer": { "credential_offer_uri": uri } }),
        ),
        "OfferError::CredentialOfferByReferenceRetrievalError",
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn receiving_an_offer_whose_issuer_metadata_is_unreachable() {
    let issuer = unreachable_url().await;
    both_refuse(
        &services().await,
        RECEIVED_OFFER,
        vec![],
        message(
            "receive-credential-offer",
            json!({
                "received_offer_id": "offer-1",
                "credential_offer": { "credential_offer": credential_offer(&issuer) },
            }),
        ),
        "OfferError::CredentialIssuerMetadataRetrievalError",
    )
    .await;
}

/// Accepts a pending offer of `issuer`.
async fn accept(services: &Arc<HolderServices>, issuer: &Url, error: &str) {
    both_refuse(
        services,
        RECEIVED_OFFER,
        vec![received(issuer, &configurations())],
        by_id("accept-credential-offer"),
        error,
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn accepting_when_the_authorization_server_metadata_is_unreachable() {
    let services = services().await;
    let failing = issuer(
        json!({}),
        IssuerFailures {
            authorization_server_metadata: true,
            ..IssuerFailures::default()
        },
    )
    .await;
    accept(
        &services,
        &failing,
        "OfferError::AuthorizationServerMetadataRetrievalError",
    )
    .await;
    accept(
        &services,
        &unreachable_url().await,
        "OfferError::AuthorizationServerMetadataRetrievalError",
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn accepting_without_a_token_endpoint() {
    let failing = issuer(
        json!({}),
        IssuerFailures {
            no_token_endpoint: true,
            ..IssuerFailures::default()
        },
    )
    .await;
    accept(&services().await, &failing, "OfferError::MissingTokenEndpointError").await;
}

#[tokio::test]
#[serial_test::serial]
async fn accepting_when_the_token_request_fails() {
    let failing = issuer(
        json!({}),
        IssuerFailures {
            token_request: true,
            ..IssuerFailures::default()
        },
    )
    .await;
    accept(&services().await, &failing, "OfferError::TokenResponseError").await;
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_when_the_issuer_metadata_is_unreachable() {
    request_credential(
        &services().await,
        &unreachable_url().await,
        "OfferError::CredentialIssuerMetadataRetrievalError",
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_when_the_authorization_server_metadata_is_unreachable() {
    let failing = issuer(
        json!({}),
        IssuerFailures {
            authorization_server_metadata: true,
            ..IssuerFailures::default()
        },
    )
    .await;
    request_credential(
        &services().await,
        &failing,
        "OfferError::AuthorizationServerMetadataRetrievalError",
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_when_the_credential_request_fails() {
    let services = services().await;
    let failing = issuer(
        json!({}),
        IssuerFailures {
            credential_request: true,
            ..IssuerFailures::default()
        },
    )
    .await;
    request_credential(&services, &failing, "OfferError::CredentialResponseError").await;

    let without_credentials = issuer(json!({ "credentials": [] }), IssuerFailures::default()).await;
    request_credential(&services, &without_credentials, "OfferError::CredentialResponseError").await;
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_that_is_deferred() {
    let deferred = issuer(
        json!({ "transaction_id": "transaction-1", "interval": 5 }),
        IssuerFailures::default(),
    )
    .await;
    request_credential(
        &services().await,
        &deferred,
        "OfferError::UnsupportedDeferredCredentialResponseError",
    )
    .await;
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_of_an_unsupported_format() {
    let services = services().await;
    for credential in ["not a credential", SD_JWT] {
        let unsupported = issuer(
            json!({ "credentials": [{ "credential": credential }] }),
            IssuerFailures::default(),
        )
        .await;
        request_credential(&services, &unsupported, "OfferError::UnsupportedCredentialFormatError").await;
    }
}

#[tokio::test]
#[serial_test::serial]
async fn requesting_a_vc_sd_jwt_credential_that_does_not_verify() {
    let services = services().await;
    let valid = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() + chrono::Days::new(1)).await;
    let expired = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() - chrono::Days::new(1)).await;
    for credential in [with_forged_signature(&valid).to_string(), expired.to_string()] {
        let invalid = issuer(
            json!({ "credentials": [{ "credential": credential }] }),
            IssuerFailures::default(),
        )
        .await;
        request_credential(&services, &invalid, "OfferError::InvalidCredentialError").await;
    }
}

/// States `accept-credential-offer` always records, missing from the events: both refuse alike.
#[tokio::test]
#[serial_test::serial]
async fn requesting_a_credential_without_a_token_response_or_configuration() {
    let services = services().await;
    let working = issuer(json!({ "credentials": [] }), IssuerFailures::default()).await;
    both_refuse(
        &services,
        RECEIVED_OFFER,
        vec![received(&working, &configurations()), accepted()],
        by_id("send-credential-request"),
        "OfferError::MissingTokenResponseError",
    )
    .await;
    both_refuse(
        &services,
        RECEIVED_OFFER,
        vec![received(&working, &json!({})), accepted(), token_received()],
        by_id("send-credential-request"),
        "OfferError::MissingCredentialConfigurationError",
    )
    .await;
}

fn add(credential: &str) -> Message {
    message(
        "add-credential",
        json!({ "holder_credential_id": "credential-1", "credential": credential }),
    )
}

#[tokio::test]
#[serial_test::serial]
async fn adding_a_credential_jwt_without_a_vc_claim() {
    // A JWT whose claims are `{"sub":"holder"}`; its signature is not checked.
    both_refuse(
        &services().await,
        HOLDER_CREDENTIAL,
        vec![],
        add("eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJob2xkZXIifQ.c2lnbmF0dXJl"),
        "CredentialError::CredentialDecodingError",
    )
    .await;
}

/// Not a failure: a credential whose status list cannot be fetched is kept by both, with the same event.
#[tokio::test]
#[serial_test::serial]
async fn adding_a_credential_whose_status_list_is_unreachable() {
    let services = services().await;
    let status_list = unreachable_url().await.join("status_list").unwrap();
    let credential = credential_jwt(
        &services.holder,
        Some(json!({ "status_list": { "idx": 7, "uri": status_list } })),
    )
    .await;

    let Both { old, new } = run_both(&services, HOLDER_CREDENTIAL, vec![], add(&credential)).await;
    assert_eq!(old, new);
    let Outcome::Events(events) = new else {
        panic!("the credential is not kept: {new:?}");
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].name, "credential-added");
    assert_eq!(events[0].data["credential"], json!(credential));
}

fn create(signed_credentials: &[String]) -> Message {
    message(
        "create-presentation",
        json!({ "presentation_id": "presentation-1", "signed_credentials": signed_credentials }),
    )
}

/// Restores the signing algorithms of the configuration when dropped.
struct RestoreAlgorithms(std::collections::HashMap<jsonwebtoken::Algorithm, agent_shared::config::ToggleOptions>);

impl Drop for RestoreAlgorithms {
    fn drop(&mut self) {
        agent_shared::config::config_mut().signing_algorithms_supported = std::mem::take(&mut self.0);
    }
}

/// The holder has no key for the preferred signing algorithm, so it has no identifier to sign with.
#[tokio::test]
#[serial_test::serial]
async fn creating_a_presentation_without_an_identifier() {
    use agent_shared::config::{config_mut, ToggleOptions};

    let services = services().await;
    let credential = credential_jwt(&services.holder, None).await;
    let _restore = RestoreAlgorithms(config_mut().signing_algorithms_supported.clone());
    {
        let mut config = config_mut();
        for options in config.signing_algorithms_supported.values_mut() {
            options.preferred = Some(false);
        }
        config.signing_algorithms_supported.insert(
            jsonwebtoken::Algorithm::RS256,
            ToggleOptions {
                enabled: true,
                preferred: Some(true),
            },
        );
    }

    let Both { old, new } = run_both(&services, PRESENTATION, vec![], create(&[credential])).await;
    for (implementation, outcome) in [("agent_holder", old), ("bc-holder", new)] {
        assert_eq!(
            outcome,
            Outcome::Rejected {
                error: "PresentationError::MissingIdentifierError".to_string()
            },
            "{implementation}"
        );
    }
}

/// A presentation of no credential is not refused: both sign a VCDM 1.1 presentation without `verifiableCredential`,
/// with the holder as issuer.
#[tokio::test]
#[serial_test::serial]
async fn creating_a_presentation_of_no_credential() {
    let services = services().await;
    let holder_did = services.holder.identifier("did:key", ALGORITHM).await.unwrap();

    let Both { old, new } = run_both(&services, PRESENTATION, vec![], create(&[])).await;
    for (implementation, outcome) in [("agent_holder", old), ("bc-holder", new)] {
        let Outcome::Events(events) = outcome else {
            panic!("{implementation} refuses a presentation of no credential: {outcome:?}");
        };
        let [created] = events.as_slice() else {
            panic!("{implementation} publishes {events:?}");
        };
        assert_eq!(created.name, "created", "{implementation}");
        let (header, claims) = decode_jwt(&created.data["signed_presentation"]).unwrap();
        assert_eq!(header["typ"], json!("JWT"), "{implementation}");
        assert_eq!(claims["iss"], json!(holder_did), "{implementation}");
        assert_eq!(
            claims["vp"]["type"],
            json!("VerifiablePresentation"),
            "{implementation}"
        );
        assert_eq!(
            claims["vp"].get("verifiableCredential"),
            None,
            "{implementation}: {claims}"
        );
    }
}
