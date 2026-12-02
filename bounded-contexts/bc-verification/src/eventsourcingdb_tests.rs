//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container. The relying party is
//! the real one of the instance over the test subject of the secret manager, wrapped in [`RecordingRelyingParty`],
//! which records what the context asks and holds a verification at a gate; the wallet and the credential issuer are
//! [`Wallet`].

use crate::access::Access;
use crate::error::AuthorizationRequestError;
use crate::facade::{CreatedRequest, Settings, Verification, VerificationError};
use crate::generic_oid4vc::{GenericAuthorizationRequest, GenericAuthorizationResponse};
use crate::integration_events::IntegrationEvents;
use crate::request::{AuthorizationRequestEvent, OID4VPAuthorizationResponseVerified};
use crate::services::VerificationServices;
use crate::subjects;
use crate::test_database::Database;
use crate::test_utils::{dcql_query, Gate, RecordingRelyingParty, Wallet};
use agent_secret_manager::service::Service as _;
use architecturekit::eventsourcingdb::event::EventCandidate;
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Envelope, Projection};
use eventsourcingdb::size::MAX_EVENT_BYTES;
use eventsourcingdb::StoreFailure;
use futures::TryStreamExt as _;
use serde_json::{json, Value};
use shared_kernel::authorization::{
    AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use shared_kernel::event_bus::CloudEvent;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

const SOURCE: &str = "https://unicore.test";

/// The context on a database of its own, with the recording relying party.
struct Context {
    verification: Verification,
    relying_party: Arc<RecordingRelyingParty>,
    services: Arc<VerificationServices>,
}

async fn start(database: &Database) -> Context {
    let services = VerificationServices::default().await;
    let relying_party = Arc::new(RecordingRelyingParty::new(Arc::new(
        crate::relying_party::ServicesRelyingParty(Arc::clone(&services)),
    )));
    let verification = Verification::start(
        database.client(),
        SOURCE,
        Settings {
            relying_party: Arc::clone(&relying_party) as _,
        },
    )
    .await
    .unwrap();
    Context {
        verification,
        relying_party,
        services,
    }
}

/// Every event stored below `/verification`, oldest first.
async fn stored(database: &Database) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(
            "/verification",
            Some(ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

/// The types of the events stored, without the prefix of the aggregate.
async fn stored_types(database: &Database) -> Vec<String> {
    stored(database)
        .await
        .iter()
        .map(|event| {
            event
                .ty()
                .trim_start_matches("com.impierce.unicore.verification.authorization-request.")
                .to_string()
        })
        .collect()
}

impl Context {
    /// Creates the request `state` as the management route does: an `OpenID4VP` request with the DCQL query of
    /// [`dcql_query`] for `example-credential`, or a `SIOPv2` request.
    async fn create(&self, state: &str, openid4vp: bool) -> CreatedRequest {
        self.verification
            .create_authorization_request(
                &Access::internal(),
                Some(state.to_string()),
                openid4vp.then(|| dcql_query(&["example-credential"])),
            )
            .await
            .unwrap()
    }

    /// The request `state` as the read model holds it.
    async fn request(&self, state: &str) -> GenericAuthorizationRequest {
        self.verification
            .authorization_request(&Access::internal(), state)
            .await
            .unwrap()
            .unwrap()
            .authorization_request
            .unwrap()
    }

    /// The holder's `SIOPv2` response to the request `state`.
    async fn siopv2_response(&self, wallet: &Wallet, state: &str) -> GenericAuthorizationResponse {
        let did = crate::conformance::verifier_did(&self.services).await;
        let id_token = wallet.id_token(&did, "example-nonce").await;
        serde_json::from_value(json!({ "id_token": id_token, "state": state })).unwrap()
    }

    /// The holder's `OpenID4VP` response to the request `state`, answering each of `answers` (a credential query and
    /// the value of its claim) with the request's nonce.
    async fn oid4vp_response(
        &self,
        wallet: &Wallet,
        state: &str,
        answers: &[(&str, &str)],
    ) -> GenericAuthorizationResponse {
        let GenericAuthorizationRequest::OID4VP(request) = self.request(state).await else {
            panic!("the request `{state}` is no OpenID4VP request");
        };
        let vp_token = wallet
            .vp_token_of(&request.body.extension.nonce, &request.body.client_id, answers)
            .await;
        serde_json::from_value(json!({ "vp_token": vp_token, "state": state })).unwrap()
    }
}

/// A request created through the management route's use case is written on the subject of its segment, signed, and
/// read back; its `state` is no part of a subject, and the relying party is asked to build, then to sign.
#[tokio::test]
async fn creates_and_signs_a_request_on_the_subject_of_its_segment() {
    let database = Database::start().await;
    let context = start(&database).await;
    let created = context.create("state-1", true).await;
    assert_eq!(created.state, "state-1");
    assert!(created
        .form_url_encoded_authorization_request
        .ends_with("request_uri=https%3A%2F%2Fmy-domain.example.org%2Frequest%2Fstate-1"));

    let events = stored(&database).await;
    assert_eq!(
        stored_types(&database).await,
        ["created", "form-url-encoded-created", "object-signed"]
    );
    for event in &events {
        assert_eq!(event.subject(), subjects::of("state-1").as_str());
        assert!(!event.subject().contains("state-1"));
        assert_eq!(event.source(), SOURCE);
    }
    assert_eq!(context.relying_party.calls(), ["build oid4vp", "sign"]);

    let item = context
        .verification
        .authorization_request(&Access::internal(), "state-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        item.form_url_encoded_authorization_request.as_deref(),
        Some(created.form_url_encoded_authorization_request.as_str())
    );
    assert!(!item.validated);
    assert_eq!(
        context.verification.request_object("state-1").await,
        item.signed_authorization_request_object
    );
    assert_eq!(
        context
            .verification
            .authorization_requests(&Access::internal())
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A command reads the state of a request from its latest `created` on. Before it, on the subject of the request, is
/// an event of a type the request has no rule for, which reading from the first event would fail on; the response is
/// verified all the same.
#[tokio::test]
async fn a_command_reads_the_request_from_its_latest_creation() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    let state = "state-1";
    context.create(state, true).await;
    let written = stored(&database).await;
    let candidate = |ty: &str, data: Value| {
        EventCandidate::builder()
            .source(SOURCE.to_string())
            .subject(subjects::of(state).as_str().to_string())
            .ty(ty.to_string())
            .data(data)
            .build()
    };
    let mut candidates = vec![candidate(
        "com.impierce.unicore.verification.authorization-request.unknown-to-the-request",
        json!({}),
    )];
    candidates.extend(
        written[..2]
            .iter()
            .map(|event| candidate(event.ty(), event.data().clone())),
    );
    database.client().write_events(candidates, vec![]).await.unwrap();
    context
        .verification
        .wait_for_read_model(&stored(&database).await)
        .await
        .unwrap();

    let response = context
        .oid4vp_response(&wallet, state, &[("example-credential", "value")])
        .await;
    context
        .verification
        .verify_authorization_response(&Access::public(), response)
        .await
        .unwrap();
    assert_eq!(
        stored_types(&database).await,
        [
            "created",
            "form-url-encoded-created",
            "object-signed",
            "unknown-to-the-request",
            "created",
            "form-url-encoded-created",
            "oid4vp-authorization-response-verified"
        ]
    );
}

/// Without `state`, the route's use case names the request by 64 random hexadecimal characters.
#[tokio::test]
async fn a_request_without_state_gets_a_random_one() {
    let database = Database::start().await;
    let context = start(&database).await;
    let created = context
        .verification
        .create_authorization_request(&Access::internal(), None, None)
        .await
        .unwrap();
    assert_eq!(created.state.len(), 64);
    assert!(created.state.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(context.verification.request_object(&created.state).await.is_some());
}

/// The checker that allows everything but the operation it names.
struct Refusing(&'static str);

#[async_trait::async_trait]
impl AuthorizationChecker for Refusing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let name = match &request.operation {
            AuthorizationOperation::Command { operation_name, .. }
            | AuthorizationOperation::Query { operation_name, .. } => *operation_name,
        };
        if name == self.0 {
            Err(AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

/// Every question of a use case is asked before the relying party is asked or anything is written: a refused one,
/// also the question whether the instance may sign the request, leaves nothing behind.
#[tokio::test]
async fn questions_are_asked_before_anything_is_built_or_written() {
    let database = Database::start().await;
    let context = start(&database).await;
    for operation in [
        "verification.authorization_requests.create",
        "verification.authorization_requests.sign",
        "verification.authorization_requests.get",
    ] {
        let access = Access::new(Arc::new(Refusing(operation)), Caller::Anonymous);
        let result = context
            .verification
            .create_authorization_request(&access, Some("state-1".to_string()), None)
            .await;
        assert!(
            matches!(
                result,
                Err(VerificationError::Authorization(AuthorizationError::Forbidden))
            ),
            "{operation}: {result:?}"
        );
        let result = context
            .verification
            .create_openid4vp_request(&access, "state-1", dcql_query(&["example-credential"]))
            .await;
        if operation != "verification.authorization_requests.sign" {
            assert!(
                matches!(result, Err(VerificationError::Authorization(_))),
                "{operation}"
            );
        }
    }
    context.create("state-2", false).await;
    let wallet = Wallet::new().await;
    let response = context.siopv2_response(&wallet, "state-2").await;
    let access = Access::new(
        Arc::new(Refusing("verification.authorization_requests.response.verify")),
        Caller::Anonymous,
    );
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&access, response)
            .await,
        Err(VerificationError::Authorization(_))
    ));
    let access = Access::new(
        Arc::new(Refusing("verification.authorization_requests.list")),
        Caller::Anonymous,
    );
    assert!(context.verification.authorization_requests(&access).await.is_err());
    // The authorization context does not sign its requests, so it is not asked whether it may: its request of
    // `state-1` was created while signing was refused.
    let calls = context.relying_party.calls();
    assert_eq!(calls, ["build oid4vp", "build siopv2", "sign"]);
    assert_eq!(
        stored_types(&database).await,
        [
            "created",
            "form-url-encoded-created",
            "created",
            "form-url-encoded-created",
            "object-signed"
        ]
    );
}

/// A response is taken only for a request that was created: the relying party is not asked, nothing is written, the
/// refusal is `MissingAuthorizationRequest`, for either kind.
#[tokio::test]
async fn a_response_to_a_request_never_created_is_refused() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    let siopv2 = context.siopv2_response(&wallet, "state-1").await;
    let oid4vp: GenericAuthorizationResponse = serde_json::from_value(
        json!({ "vp_token": wallet.vp_token("example-nonce", "client").await, "state": "state-1" }),
    )
    .unwrap();
    for response in [siopv2, oid4vp] {
        assert!(matches!(
            context
                .verification
                .verify_authorization_response(&Access::public(), response)
                .await,
            Err(VerificationError::Refused(
                AuthorizationRequestError::MissingAuthorizationRequest
            ))
        ));
    }
    let no_state: GenericAuthorizationResponse = serde_json::from_value(json!({ "id_token": "x" })).unwrap();
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&Access::public(), no_state)
            .await,
        Err(VerificationError::MissingState)
    ));
    assert!(context.relying_party.calls().is_empty());
    assert!(stored(&database).await.is_empty());
}

/// A response whose kind differs from the request's is refused with the error of its kind, before the relying party
/// is asked to verify it.
#[tokio::test]
async fn a_response_of_the_other_kind_is_refused() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.create("oid4vp", true).await;
    context.create("siopv2", false).await;

    let siopv2_to_oid4vp = context.siopv2_response(&wallet, "oid4vp").await;
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&Access::internal(), siopv2_to_oid4vp)
            .await,
        Err(VerificationError::Refused(
            AuthorizationRequestError::InvalidSIOPv2AuthorizationResponse(_)
        ))
    ));
    let oid4vp_to_siopv2: GenericAuthorizationResponse = serde_json::from_value(json!({
        "vp_token": wallet.vp_token("example-nonce", "client").await,
        "state": "siopv2",
    }))
    .unwrap();
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&Access::public(), oid4vp_to_siopv2)
            .await,
        Err(VerificationError::Refused(
            AuthorizationRequestError::InvalidOID4VPAuthorizationResponse(_)
        ))
    ));
    assert!(!context
        .relying_party
        .calls()
        .iter()
        .any(|call| call.starts_with("verify")));
    assert_eq!(stored(&database).await.len(), 6);
}

/// A creation under a `state` that has a request, verified, starts it over: the read model shows the new request
/// without the earlier result, and a response to the new request is verified.
#[tokio::test]
async fn a_creation_under_a_used_state_starts_over() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.create("offer-1", true).await;
    let first = context
        .oid4vp_response(&wallet, "offer-1", &[("example-credential", "first")])
        .await;
    context
        .verification
        .verify_authorization_response(&Access::public(), first.clone())
        .await
        .unwrap();
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&Access::public(), first)
            .await,
        Err(VerificationError::Refused(
            AuthorizationRequestError::InvalidOID4VPAuthorizationResponse(_)
        ))
    ));

    let request = context
        .verification
        .create_openid4vp_request(&Access::internal(), "offer-1", dcql_query(&["example-credential"]))
        .await
        .unwrap();
    // The use case of the authorization context does not wait for the read model.
    context
        .verification
        .wait_for_read_model(&stored(&database).await)
        .await
        .unwrap();
    let item = context
        .verification
        .authorization_request(&Access::internal(), "offer-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        item.authorization_request,
        Some(GenericAuthorizationRequest::OID4VP(Box::new(request)))
    );
    assert!(!item.validated);
    assert_eq!(
        (item.vp_token, item.state, item.signed_authorization_request_object),
        (None, None, None)
    );

    let second = context
        .oid4vp_response(&wallet, "offer-1", &[("example-credential", "second")])
        .await;
    context
        .verification
        .verify_authorization_response(&Access::internal(), second)
        .await
        .unwrap();
    let item = context
        .verification
        .authorization_request(&Access::internal(), "offer-1")
        .await
        .unwrap()
        .unwrap();
    assert!(item.validated);
    assert_eq!(
        item.vp_token.map(
            |token| serde_json::to_value(token).unwrap()["example-credential"][0]["credentialSubject"]["example_claim"]
                .clone()
        ),
        Some(json!("second"))
    );
    assert_eq!(
        stored_types(&database).await,
        [
            "created",
            "form-url-encoded-created",
            "object-signed",
            "oid4vp-authorization-response-verified",
            "created",
            "form-url-encoded-created",
            "oid4vp-authorization-response-verified"
        ]
    );
}

/// Of two responses verified at the same time for one request, one is written, and the other fails with a conflict:
/// both read the request unverified, and the relying party verifies both.
#[tokio::test]
async fn two_responses_for_one_request_are_verified_once() {
    let database = Database::start().await;
    let context = Arc::new(start(&database).await);
    let wallet = Wallet::new().await;
    context.create("state-1", false).await;
    let gate = Arc::new(Gate::default());
    context.relying_party.hold_verifications(Arc::clone(&gate));

    let response = context.siopv2_response(&wallet, "state-1").await;
    let verify = |response: GenericAuthorizationResponse| {
        let context = Arc::clone(&context);
        tokio::spawn(async move {
            context
                .verification
                .verify_authorization_response(&Access::public(), response)
                .await
        })
    };
    let first = verify(response.clone());
    gate.entered().await;
    let second = verify(response);
    gate.entered().await;
    gate.release();
    gate.release();
    let mut results = vec![first.await.unwrap(), second.await.unwrap()];
    results.sort_by_key(Result::is_ok);
    assert!(
        matches!(
            results.as_slice(),
            [Err(VerificationError::Store(StoreFailure::Conflict)), Ok(())]
        ),
        "{results:?}"
    );
    let types = stored_types(&database).await;
    assert_eq!(
        types
            .iter()
            .filter(|ty| *ty == "siopv2-authorization-response-verified")
            .count(),
        1
    );
}

/// A creation that comes while a response to the earlier request is being verified starts the request over, and the
/// verification, decided on the earlier request, fails with a conflict: the new request stays unverified.
#[tokio::test]
async fn a_creation_racing_a_response_wins_over_it() {
    let database = Database::start().await;
    let context = Arc::new(start(&database).await);
    let wallet = Wallet::new().await;
    context.create("state-1", false).await;
    let gate = Arc::new(Gate::default());
    context.relying_party.hold_verifications(Arc::clone(&gate));
    let response = context.siopv2_response(&wallet, "state-1").await;
    let verification = {
        let context = Arc::clone(&context);
        tokio::spawn(async move {
            context
                .verification
                .verify_authorization_response(&Access::public(), response)
                .await
        })
    };
    gate.entered().await;
    context.create("state-1", false).await;
    gate.release();
    assert!(matches!(
        verification.await.unwrap(),
        Err(VerificationError::Store(StoreFailure::Conflict))
    ));
    let item = context
        .verification
        .authorization_request(&Access::internal(), "state-1")
        .await
        .unwrap()
        .unwrap();
    assert!(!item.validated);
    assert!(!stored_types(&database).await.iter().any(|ty| ty.ends_with("verified")));
}

/// The longest claim one credential of the wallet may carry for its verified response to fit into an event, measured
/// with the real token validator: the event of a response with a claim of `length` characters takes `base + length`
/// bytes.
async fn longest_claim(context: &Context, wallet: &Wallet, state: &str) -> usize {
    let GenericAuthorizationRequest::OID4VP(request) = context.request(state).await else {
        panic!("no OpenID4VP request");
    };
    let measure = 1000;
    let claim = "x".repeat(measure);
    let response = context
        .oid4vp_response(wallet, state, &[("example-credential", &claim)])
        .await;
    let GenericAuthorizationResponse::OID4VP(response) = response else {
        panic!("no OpenID4VP response");
    };
    let relying_party = crate::relying_party::ServicesRelyingParty(Arc::clone(&context.services));
    let vp_token = crate::ports::RelyingParty::verify_oid4vp_response(&relying_party, &request, &response)
        .await
        .unwrap();
    let bytes = crate::conformance::size().bytes(
        &subjects::of(state),
        &OID4VPAuthorizationResponseVerified {
            vp_token,
            state: Some(state.to_string()),
            validated: true,
        },
    );
    MAX_EVENT_BYTES - (bytes - measure)
}

/// A response whose decoded VP token makes its event larger than 64 KiB is refused with `TooLarge`, from the measured
/// threshold on: one byte of claim less is written.
#[tokio::test]
async fn a_response_too_large_to_be_kept_is_refused_at_the_measured_threshold() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.create("fits", true).await;
    context.create("too-large", true).await;
    let longest = longest_claim(&context, &wallet, "fits").await;

    let fits = context
        .oid4vp_response(&wallet, "fits", &[("example-credential", &"x".repeat(longest))])
        .await;
    context
        .verification
        .verify_authorization_response(&Access::public(), fits)
        .await
        .unwrap();
    let longest = longest_claim(&context, &wallet, "too-large").await;
    let too_large = context
        .oid4vp_response(
            &wallet,
            "too-large",
            &[("example-credential", &"x".repeat(longest + 1))],
        )
        .await;
    assert!(matches!(
        context
            .verification
            .verify_authorization_response(&Access::public(), too_large)
            .await,
        Err(VerificationError::Refused(AuthorizationRequestError::TooLarge))
    ));
    let types = stored_types(&database).await;
    assert_eq!(types.iter().filter(|ty| ty.ends_with("verified")).count(), 1);
    assert!(context
        .verification
        .authorization_request(&Access::internal(), "too-large")
        .await
        .unwrap()
        .is_some_and(|item| !item.validated));
}

/// A request with a DCQL query or `state` too large to be kept is refused with `TooLarge` before anything is written.
#[tokio::test]
async fn a_request_too_large_to_be_kept_is_refused_before_anything_is_written() {
    let database = Database::start().await;
    let context = start(&database).await;
    let ids: Vec<String> = (0..2000).map(|index| format!("credential-query-{index}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    assert!(matches!(
        context
            .verification
            .create_authorization_request(&Access::internal(), Some("state-1".to_string()), Some(dcql_query(&ids)))
            .await,
        Err(VerificationError::Refused(AuthorizationRequestError::TooLarge))
    ));
    assert!(matches!(
        context
            .verification
            .create_authorization_request(&Access::internal(), Some("s".repeat(MAX_EVENT_BYTES)), None)
            .await,
        Err(VerificationError::Refused(AuthorizationRequestError::TooLarge))
    ));
    assert!(stored(&database).await.is_empty());
    assert_eq!(context.relying_party.calls(), ["build oid4vp", "build siopv2"]);
}

/// The read model is rebuilt from the events on a new start, as another instance or a restart sees it.
#[tokio::test]
async fn rebuilds_the_read_model_on_a_new_start() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.create("state-1", false).await;
    context
        .verification
        .verify_authorization_response(&Access::public(), context.siopv2_response(&wallet, "state-1").await)
        .await
        .unwrap();
    context.create("state-2", true).await;
    let before = context
        .verification
        .authorization_requests(&Access::internal())
        .await
        .unwrap();
    context.verification.stop().await;

    let restarted = start(&database).await;
    let after = restarted
        .verification
        .authorization_requests(&Access::internal())
        .await
        .unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(
        after
            .iter()
            .map(|item| (item.segment.clone(), item.validated))
            .collect::<Vec<_>>(),
        [
            (subjects::segment("state-2"), false),
            (subjects::segment("state-1"), true)
        ]
    );
    assert_eq!(
        serde_json::to_value(&after).unwrap()[1]["id_token"],
        serde_json::to_value(&before).unwrap()[1]["id_token"]
    );
}

/// Odd `state` values, the empty one included, each name a request of their own on a subject of their segment, and
/// are read back by their `state`.
#[tokio::test]
async fn odd_and_empty_states_name_requests_of_their_own() {
    let database = Database::start().await;
    let context = start(&database).await;
    let long = "l".repeat(2048);
    let states = ["", "a/b?c=d \u{e9}", "../..", "state-1\n", long.as_str()];
    for state in states {
        context.create(state, true).await;
    }
    let subjects_written: std::collections::BTreeSet<String> = stored(&database)
        .await
        .iter()
        .map(|event| event.subject().to_string())
        .collect();
    assert_eq!(subjects_written.len(), states.len());
    for state in states {
        assert!(subjects_written.contains(subjects::of(state).as_str()));
        let GenericAuthorizationRequest::OID4VP(request) = context.request(state).await else {
            panic!("no OpenID4VP request");
        };
        assert_eq!(request.body.state.as_deref(), Some(state));
        assert!(context.verification.request_object(state).await.is_some());
    }
    assert!(context.verification.request_object("unknown").await.is_none());
}

/// Feeds every request event to [`IntegrationEvents`] and keeps the integration events, as the bridge of the
/// application does.
#[derive(Default)]
struct Collected {
    numbering: Mutex<IntegrationEvents>,
    events: Mutex<Vec<CloudEvent>>,
}

impl Projection for Collected {
    type Event = AuthorizationRequestEvent;
    type Error = Infallible;

    async fn apply(&self, event: Envelope<AuthorizationRequestEvent>) -> Result<(), Infallible> {
        let next = self
            .numbering
            .lock()
            .unwrap()
            .next(event.subject.as_str(), &event.data, event.time);
        self.events.lock().unwrap().extend(next);
        Ok(())
    }
}

/// The integration events of the requests come from their stored events, with the types, payloads and IDs of the
/// context before: `presentation.requested` with the client ID, `presentation.verified` with the decoded VP token, each
/// with the ID `authorization_request:<state>:<sequence>`, counted over every event of the request.
#[tokio::test]
async fn the_request_events_are_a_source_of_integration_events() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.create("state-1", true).await;
    let response = context
        .oid4vp_response(&wallet, "state-1", &[("example-credential", "value")])
        .await;
    context
        .verification
        .verify_authorization_response(&Access::public(), response)
        .await
        .unwrap();
    context.create("", false).await;

    let collected = Arc::new(Collected::default());
    let run = context.verification.start_request_projection(
        Arc::clone(&collected),
        "test-integration-events",
        context.verification.child_token(),
    );
    architecturekit::wait_caught_up(&[&run]).await.unwrap();
    let events = collected.events.lock().unwrap().clone();
    let summary: Vec<(String, String, Option<String>)> = events
        .iter()
        .map(|event| (event.id.clone(), event.event_type.clone(), event.subject.clone()))
        .collect();
    assert_eq!(
        summary,
        [
            (
                "authorization_request:state-1:1".to_string(),
                "com.impierce.unicore.verification.presentation.requested".to_string(),
                Some("state-1".to_string())
            ),
            (
                "authorization_request:state-1:4".to_string(),
                "com.impierce.unicore.verification.presentation.verified".to_string(),
                Some("state-1".to_string())
            ),
            (
                "authorization_request::1".to_string(),
                "com.impierce.unicore.verification.presentation.requested".to_string(),
                Some(String::new())
            ),
        ]
    );
    for event in &events {
        assert_eq!(event.source, "/services/verification");
        assert!(event.time.is_some());
    }
    let verified: &Value = events[1].data.as_ref().unwrap();
    assert_eq!(verified["validated"], true);
    assert_eq!(verified["state"], "state-1");
    assert_eq!(
        verified["presentations"]["example-credential"][0]["credentialSubject"]["example_claim"],
        "value"
    );
    let requested: &Value = events[0].data.as_ref().unwrap();
    let did = crate::conformance::verifier_did(&context.services).await;
    assert_eq!(requested["client_id"], format!("decentralized_identifier:{did}"));
}

/// Log lines, of every crate and at every level, written into memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The filter of the captured lines: this crate, the crates it runs on, and the protocol crates that verify responses.
const CAPTURED_TARGETS: &str = "bc_verification=trace,eventsourcingdb=trace,architecturekit=trace,oid4vp=debug,\
siopv2=debug,oid4vc_core=debug,oid4vc_manager=debug";

fn subscriber(captured: &Captured) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(CAPTURED_TARGETS))
        .with_ansi(false)
        .with_writer(captured.clone())
        .finish()
}

/// The lines of every test of this binary from the first call on: the global subscriber, since a thread's own default
/// does not see the lines of a callsite another thread reached first.
fn captured() -> &'static Captured {
    static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        tracing::subscriber::set_global_default(subscriber(&captured)).unwrap();
        captured
    })
}

/// The lines `future` writes while it is polled, and its output. The global subscriber is set first, so that every
/// callsite is enabled.
async fn lines_of<T>(future: impl std::future::Future<Output = T>) -> (String, T) {
    use tracing::instrument::WithSubscriber as _;
    captured();
    let local = Captured::default();
    let output = future.with_subscriber(subscriber(&local)).await;
    (local.text(), output)
}

/// The segment of the subject of the request `state`, by which the lines of its commands name it.
fn segment_of(state: &str) -> String {
    subjects::of(state).as_str().rsplit('/').next().unwrap().to_string()
}

/// No `state`, nonce, token, request object, holder DID or claim value reaches a log line of the context, also at
/// `debug`, also for a refused response: of this crate, of the crates it runs on, or of the protocol crates that verify
/// responses. The lines the test wallet writes while it signs are not captured. The lines of executing a command name
/// the request by the segment of its subject, and a refusal is logged once. The span `validate_vp_token` of `oid4vp`
/// records the nonce of the request, and its line of a refusal the nonce presented, on every line within it, at
/// `info` and `error` too (`model/verification/FINDINGS.md`, section 8, "Workarounds and wishes"); its lines are
/// checked for everything else.
#[tokio::test]
async fn states_nonces_and_tokens_are_not_logged() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    let state = "example-secret-state";
    let claim = "example-distinctive-claim-value";
    let (created, ()) = lines_of(async {
        context.create(state, true).await;
    })
    .await;
    let GenericAuthorizationRequest::OID4VP(request) = context.request(state).await else {
        panic!("no OpenID4VP request");
    };
    let nonce = request.body.extension.nonce.clone();
    let wrong: GenericAuthorizationResponse = serde_json::from_value(json!({
        "vp_token": wallet.vp_token("example-wrong-nonce", &request.body.client_id).await,
        "state": state,
    }))
    .unwrap();
    let response = context
        .oid4vp_response(&wallet, state, &[("example-credential", claim)])
        .await;
    let vp_token =
        serde_json::to_string(&response.as_oid4vp_authorization_response().unwrap().extension.vp_token).unwrap();
    let (verified, ()) = lines_of(async {
        assert!(context
            .verification
            .verify_authorization_response(&Access::public(), wrong)
            .await
            .is_err());
        context
            .verification
            .verify_authorization_response(&Access::public(), response)
            .await
            .unwrap();
    })
    .await;
    let object = context.verification.request_object(state).await.unwrap();
    let logs = format!("{created}{verified}");

    let segment = segment_of(state);
    for message in ["Executing command", "Event committed", "Command rejected"] {
        assert!(
            logs.lines()
                .any(|line| line.contains(message) && line.contains(&segment)),
            "no line `{message}` of {segment}: {logs}"
        );
    }
    assert_eq!(
        logs.lines().filter(|line| line.contains("Command rejected")).count(),
        1,
        "a refusal is logged once"
    );
    assert!(logs.contains("oid4vp::"), "the lines of `oid4vp` are captured");
    let holder_did = wallet.holder_did().await;
    let everywhere = [state, object.as_str(), vp_token.as_str(), claim, holder_did.as_str()];
    for line in logs.lines() {
        let in_validate_vp_token = line.contains("validate_vp_token{");
        for secret in everywhere.iter().chain(
            (!in_validate_vp_token)
                .then_some([nonce.as_str(), "example-wrong-nonce"])
                .iter()
                .flatten(),
        ) {
            assert!(!line.contains(secret), "`{secret}` is logged: {line}");
        }
    }
}

/// While the projection of the read model has stopped, no use case waits for it: none logs that the read model is
/// behind, which a wait until the deadline would.
#[tokio::test]
async fn no_use_case_waits_for_a_stopped_read_model() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    context.verification.stop().await;
    assert!(!context.verification.supervision().is_ready());

    let (logs, ()) = lines_of(async {
        context.create("state-1", false).await;
        let request = context
            .verification
            .create_openid4vp_request(&Access::internal(), "state-2", dcql_query(&["example-credential"]))
            .await
            .unwrap();
        let response = oid4vp_response_to(&wallet, &request, "value").await;
        context
            .verification
            .verify_openid4vp_response(&Access::internal(), response)
            .await
            .unwrap();
        let response = context.siopv2_response(&wallet, "state-1").await;
        context
            .verification
            .verify_authorization_response(&Access::public(), response)
            .await
            .unwrap();
    })
    .await;

    assert!(!logs.contains("Verification read model behind a command"), "{logs}");
    assert_eq!(
        stored_types(&database).await,
        [
            "created",
            "form-url-encoded-created",
            "object-signed",
            "created",
            "form-url-encoded-created",
            "oid4vp-authorization-response-verified",
            "siopv2-authorization-response-verified"
        ]
    );
}

/// The holder's `OpenID4VP` response to `request`, with one presentation of the credential `example-credential` with
/// the claim `value`.
async fn oid4vp_response_to(
    wallet: &Wallet,
    request: &crate::generic_oid4vc::OID4VPAuthorizationRequest,
    value: &str,
) -> crate::generic_oid4vc::OID4VPAuthorizationResponse {
    let vp_token = wallet
        .vp_token_of(
            &request.body.extension.nonce,
            &request.body.client_id,
            &[("example-credential", value)],
        )
        .await;
    serde_json::from_value(json!({ "vp_token": vp_token, "state": request.body.state })).unwrap()
}

/// The use case of the authorization context takes the response its request was verified with again, writing
/// nothing, so that a follow-up retried after the authorization context failed to write completes; a response with
/// other credentials is refused as before, and the use case of `POST /redirect` refuses the identical one as before.
#[tokio::test]
async fn the_authorization_context_may_present_the_verified_response_again() {
    let database = Database::start().await;
    let context = start(&database).await;
    let wallet = Wallet::new().await;
    let request = context
        .verification
        .create_openid4vp_request(&Access::internal(), "state-1", dcql_query(&["example-credential"]))
        .await
        .unwrap();
    let response = oid4vp_response_to(&wallet, &request, "value").await;
    context
        .verification
        .verify_openid4vp_response(&Access::internal(), response.clone())
        .await
        .unwrap();
    let verified = stored_types(&database).await;

    context
        .verification
        .verify_openid4vp_response(&Access::internal(), response.clone())
        .await
        .unwrap();
    assert_eq!(stored_types(&database).await, verified, "nothing is written again");

    let other = oid4vp_response_to(&wallet, &request, "other-value").await;
    let refused = context
        .verification
        .verify_openid4vp_response(&Access::internal(), other)
        .await;
    assert!(matches!(
        refused,
        Err(VerificationError::Refused(
            AuthorizationRequestError::InvalidOID4VPAuthorizationResponse(_)
        ))
    ));
    let at_redirect = context
        .verification
        .verify_authorization_response(&Access::public(), GenericAuthorizationResponse::OID4VP(response))
        .await;
    assert!(matches!(
        at_redirect,
        Err(VerificationError::Refused(
            AuthorizationRequestError::InvalidOID4VPAuthorizationResponse(_)
        ))
    ));
    assert_eq!(stored_types(&database).await, verified);
}

#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let context = start(&database).await;
    context.create("state-1", true).await;
    assert_eq!(stored(&database).await.len(), 3);
}
