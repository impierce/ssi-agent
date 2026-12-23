//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container. What the context asks
//! outside is faked ([`FakeVerifier`], [`FakeOffers`], [`FakeSigner`]); the fakes record what they are asked, so that a
//! test sees which calls a failing step leaves out. The time is a [`ManualClock`].

use crate::access::Access;
use crate::client::{register_client, ClientEvent, RegisterClient};
use crate::code::{create_code, CodeEvent, CreateCode};
use crate::error::{AccessTokenError, AuthorizationCodeError, ClientError};
use crate::facade::{Authorization, AuthorizationRedirect, Settings};
use crate::failures::{
    ConsentError, ConsentQueryError, InteractiveAuthorizationError, OAuth2AuthorizationError, PushedAuthorizationError,
    RegistrationError, TokenIssuanceError,
};
use crate::subjects::{self, Aggregate};
use crate::test_database::Database;
use crate::test_utils::{
    CreationFailure, FakeOffers, FakeSigner, FakeVerifier, Gate, ManualClock, VERIFIED_PRESENTATION,
};
use crate::token::{issue_token, IssueToken, TokenEvent};
use crate::values::{ClientRegistration, INTERACTION_TYPE_OPENID4VP, UNIME_CLIENT_ID, UNIME_REDIRECT_URI};
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::testing::given;
use architecturekit::ExecuteError;
use eventsourcingdb::{EventSize, StoreFailure};
use futures::TryStreamExt as _;
use oid4vci::authorization_details::{AuthorizationDetailsObject, OpenidCredential};
use oid4vci::authorization_request::{AuthorizationRequest, CodeChallengeMethod};
use oid4vci::token_request::TokenRequest;
use oid4vci::wallet::AuthorizationRequestByReference;
use oid4vci::{InteractiveAuthorizationRequest, InteractiveAuthorizationStatus};
use serde_json::json;
use std::sync::Arc;

const SOURCE: &str = "https://unicore.test";
const CODE_VERIFIER: &str = "example-code-verifier-of-the-database-tests-0123456789abcdef";
const PRE_AUTHORIZED_CODE: &str = "example-pre-authorized-code";

/// The context on a database of its own, with its fakes and clock.
struct Context {
    authorization: Arc<Authorization>,
    verifier: Arc<FakeVerifier>,
    offers: Arc<FakeOffers>,
    signer: Arc<FakeSigner>,
    clock: ManualClock,
}

async fn start_with(database: &Database, offers: FakeOffers, clock: ManualClock) -> Context {
    let verifier = Arc::new(FakeVerifier::default());
    let offers = Arc::new(offers);
    let signer = Arc::new(FakeSigner::default());
    let authorization = Authorization::start(
        database.client(),
        SOURCE,
        Settings {
            presentations: Arc::clone(&verifier) as _,
            offers: Arc::clone(&offers) as _,
            signer: Arc::clone(&signer) as _,
            clock: clock.clock(),
        },
    )
    .await
    .unwrap();
    Context {
        authorization: Arc::new(authorization),
        verifier,
        offers,
        signer,
        clock,
    }
}

/// The context with `unime` registered, as the start of the application leaves it.
async fn start(database: &Database) -> Context {
    let context = start_with(
        database,
        FakeOffers::default().with_offer(PRE_AUTHORIZED_CODE, "offer-2", None),
        ManualClock::default(),
    )
    .await;
    assert!(context
        .authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap());
    context
}

/// Every event stored below `/authorization`, oldest first.
async fn stored(database: &Database) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(
            "/authorization",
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

/// The types of the events stored, without the prefix of the context.
async fn stored_types(database: &Database) -> Vec<String> {
    stored(database)
        .await
        .iter()
        .map(|event| event.ty().trim_start_matches(crate::event_types::PREFIX).to_string())
        .collect()
}

fn pushed_request() -> AuthorizationRequest {
    AuthorizationRequest {
        response_type: "code".to_string(),
        state: Some("example-client-state".to_string()),
        client_id: UNIME_CLIENT_ID.to_string(),
        redirect_uri: Some(UNIME_REDIRECT_URI.parse().unwrap()),
        code_challenge: Some(oid4vci::pkce::code_challenge(CODE_VERIFIER.as_bytes())),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        scope: None,
        issuer_state: Some("offer-1".to_string()),
        authorization_details: Some(vec![AuthorizationDetailsObject {
            r#type: OpenidCredential::Type,
            locations: None,
            credential_configuration_id: "badge".to_string(),
            credential_identifiers: None,
            claims: None,
        }]),
    }
}

fn interactive_request(issuer_state: Option<&str>) -> InteractiveAuthorizationRequest {
    InteractiveAuthorizationRequest {
        authorization_request: AuthorizationRequest {
            issuer_state: issuer_state.map(ToString::to_string),
            ..pushed_request()
        },
        interaction_types_supported: INTERACTION_TYPE_OPENID4VP.to_string(),
    }
}

/// The `auth_session` of a new interactive request with `issuer_state`, and the `state` of its `OpenID4VP` request.
async fn started(context: &Context, issuer_state: Option<&str>) -> (String, String) {
    let response = context
        .authorization
        .interactive_authorization_request(interactive_request(issuer_state))
        .await
        .unwrap();
    let state = response.openid4vp_request.unwrap()["state"]
        .as_str()
        .unwrap()
        .to_string();
    (response.auth_session.unwrap(), state)
}

/// A response to the `OpenID4VP` request `state` with the presentation `vp_token`.
fn presented(state: &str, vp_token: &str) -> serde_json::Value {
    json!({ "vp_token": vp_token, "state": state })
}

fn by_reference(request_uri: &str) -> AuthorizationRequestByReference {
    AuthorizationRequestByReference {
        client_id: UNIME_CLIENT_ID.to_string(),
        request_uri: request_uri.to_string(),
    }
}

fn code_of(redirect: &AuthorizationRedirect) -> String {
    let AuthorizationRedirect::ToClient(location) = redirect else {
        panic!("not redirected to the client: {redirect:?}");
    };
    location
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map_or_else(|| panic!("no code in {location}"), |(_, code)| code.to_string())
}

fn token_request(code: &str) -> TokenRequest {
    TokenRequest::AuthorizationCode {
        client_id: UNIME_CLIENT_ID.to_string(),
        code: code.to_string(),
        code_verifier: Some(CODE_VERIFIER.to_string()),
        redirect_uri: UNIME_REDIRECT_URI.parse().ok(),
        authorization_details: None,
    }
}

fn pre_authorized(code: &str, tx_code: Option<&str>) -> TokenRequest {
    TokenRequest::PreAuthorizedCode {
        pre_authorized_code: code.to_string(),
        tx_code: tx_code.map(ToString::to_string),
        authorization_details: None,
    }
}

/// A pushed request with consent granted, and the code `GET /auth/authorize` then gives.
async fn granted_code(context: &Context) -> String {
    let authorization = &context.authorization;
    let request_uri = authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;
    authorization
        .decide_consent(UNIME_CLIENT_ID.to_string(), request_uri.clone(), true)
        .await
        .unwrap();
    code_of(&authorization.authorize(by_reference(&request_uri)).await.unwrap())
}

#[tokio::test]
async fn serves_the_authorization_code_flow_with_consent() {
    let database = Database::start().await;
    let context = start(&database).await;
    let authorization = &context.authorization;

    let pushed = authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap();
    assert!(pushed.request_uri.starts_with("urn:uuid:"));
    assert_eq!(pushed.expires_in, 3600);
    let request_uri = pushed.request_uri;

    let redirect = authorization.authorize(by_reference(&request_uri)).await.unwrap();
    assert_eq!(
        redirect,
        AuthorizationRedirect::ToConsent(format!(
            "/auth/consent?request_uri={}",
            urlencoding::encode(&request_uri)
        ))
    );
    let page = authorization.consent_page(&request_uri).await.unwrap();
    assert_eq!((page.client_id.as_str(), page.client_name.as_str()), ("unime", "UniMe"));
    assert_eq!(page.request_uri, request_uri);
    assert_eq!(page.authorization_details, pushed_request().authorization_details);

    let location = authorization
        .decide_consent(UNIME_CLIENT_ID.to_string(), request_uri.clone(), true)
        .await
        .unwrap();
    assert_eq!(
        location,
        format!(
            "/auth/authorize?client_id=unime&request_uri={}",
            urlencoding::encode(&request_uri)
        )
    );
    let redirect = authorization.authorize(by_reference(&request_uri)).await.unwrap();
    let code = code_of(&redirect);
    let AuthorizationRedirect::ToClient(location) = &redirect else {
        unreachable!()
    };
    assert!(location.as_str().starts_with("unime://callback?code="));
    assert!(location.as_str().ends_with("&state=example-client-state"));

    let response = authorization.issue_token(token_request(&code)).await.unwrap();
    assert_eq!(response.token_type, "bearer");
    assert_eq!(response.expires_in, Some(3600));
    let claims = FakeSigner::claims_of(&response.access_token);
    assert_eq!(claims.client_id, "unime");
    assert_eq!(claims.issuer_state.as_deref(), Some("offer-1"));
    assert_eq!(claims.iat, u64::try_from(context.clock.now()).unwrap());
    assert_eq!(claims.exp, claims.iat + 3600);
    assert_eq!(claims.sub, "user_id");
    assert_eq!(
        (claims.iss.as_str(), claims.aud.as_str()),
        ("https://unicore.test/", "https://unicore.test/")
    );
    assert_eq!(context.offers.calls(), ["public offer offer-1"]);

    let token = authorization.access_token(&claims.jti).await.unwrap();
    assert_eq!(token.issued_at, claims.iat);
    assert!(authorization.code(&code).await.unwrap().is_redeemed);

    let events = stored(&database).await;
    let expected = [
        (subjects::of(Aggregate::Client, "unime"), "client.registered"),
        (
            subjects::of(Aggregate::OAuth2AuthorizationRequest, &request_uri),
            "oauth2-authorization-request.created",
        ),
        (
            subjects::of(Aggregate::OAuth2AuthorizationRequest, &request_uri),
            "oauth2-authorization-request.consent-granted",
        ),
        (
            subjects::of(Aggregate::AuthorizationCode, &code),
            "authorization-code.created",
        ),
        (
            subjects::of(Aggregate::AuthorizationCode, &code),
            "authorization-code.redeemed",
        ),
        (subjects::of(Aggregate::AccessToken, &claims.jti), "access-token.issued"),
    ];
    assert_eq!(
        events
            .iter()
            .map(|event| (
                event.subject().to_string(),
                event.ty().to_string(),
                event.source().to_string()
            ))
            .collect::<Vec<_>>(),
        expected
            .iter()
            .map(|(subject, ty)| (
                subject.as_str().to_string(),
                format!("{}{ty}", crate::event_types::PREFIX),
                SOURCE.to_string()
            ))
            .collect::<Vec<_>>()
    );
    for event in &events {
        assert!(!event.subject().contains(&code) && !event.subject().contains(&request_uri));
    }
}

#[tokio::test]
async fn serves_the_interactive_and_the_pre_authorized_flow() {
    let database = Database::start().await;
    let context = start(&database).await;
    let authorization = &context.authorization;

    let response = authorization
        .interactive_authorization_request(interactive_request(Some("offer-1")))
        .await
        .unwrap();
    assert_eq!(response.status, InteractiveAuthorizationStatus::RequireInteraction);
    let state = context.verifier.created().pop().unwrap();
    assert!(uuid::Uuid::parse_str(&state).is_ok(), "{state}");
    assert_eq!(
        response.openid4vp_request,
        Some(json!({ "response_mode": "iae_post", "state": state }))
    );
    let auth_session = response.auth_session.unwrap();
    assert!(auth_session.starts_with("urn:uuid:"));

    let follow_up = authorization
        .interactive_authorization_follow_up(
            auth_session.clone(),
            Some(presented(&state, VERIFIED_PRESENTATION)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(follow_up.status, InteractiveAuthorizationStatus::Ok);
    assert_eq!(follow_up.expires_in, Some(600));
    let code = follow_up.code.unwrap();
    assert_eq!(context.verifier.calls(), ["create", "verify"]);
    let token = authorization.issue_token(token_request(&code)).await.unwrap();
    assert_eq!(
        FakeSigner::claims_of(&token.access_token).issuer_state.as_deref(),
        Some("offer-1")
    );

    let token = authorization
        .issue_token(pre_authorized(PRE_AUTHORIZED_CODE, None))
        .await
        .unwrap();
    let claims = FakeSigner::claims_of(&token.access_token);
    assert_eq!(claims.client_id, "client_id");
    assert_eq!(claims.issuer_state.as_deref(), Some("offer-2"));
    assert_eq!(
        stored_types(&database).await,
        [
            "client.registered",
            "oauth2-authorization-request.created",
            "oauth2-authorization-request.consent-granted",
            "authorization-code.created",
            "authorization-code.redeemed",
            "access-token.issued",
            "access-token.issued",
        ]
    );
}

/// The start registers the client once, also when two instances start at the same time.
#[tokio::test]
async fn registers_the_client_once() {
    let database = Database::start().await;
    let first = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let second = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let access = Access::internal();

    let (one, other) = tokio::join!(
        first
            .authorization
            .register_client_unless_registered(&access, ClientRegistration::unime()),
        second
            .authorization
            .register_client_unless_registered(&access, ClientRegistration::unime()),
    );
    assert_eq!(
        u8::from(one.unwrap()) + u8::from(other.unwrap()),
        1,
        "one of them registers"
    );
    assert!(!first
        .authorization
        .register_client_unless_registered(&access, ClientRegistration::unime())
        .await
        .unwrap());
    assert_eq!(stored_types(&database).await, ["client.registered"]);
    assert!(first.authorization.client(UNIME_CLIENT_ID).await.is_some());
    assert!(second.authorization.client(UNIME_CLIENT_ID).await.is_some());
}

/// A start that finds the client registered by another instance answers once its own read model shows the client.
#[tokio::test]
async fn a_start_that_finds_the_client_registered_waits_for_its_read_model() {
    let database = Database::start().await;
    let other = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let this = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let access = Access::internal();

    assert!(other
        .authorization
        .register_client_unless_registered(&access, ClientRegistration::unime())
        .await
        .unwrap());
    assert!(!this
        .authorization
        .register_client_unless_registered(&access, ClientRegistration::unime())
        .await
        .unwrap());

    assert!(this.authorization.client(UNIME_CLIENT_ID).await.is_some());
}

/// A refused question of the checker leaves the client unregistered.
#[tokio::test]
async fn registering_is_authorized_before_anything_is_written() {
    use shared_kernel::authorization::{
        AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest as Question, Caller,
    };

    struct Refuses(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl AuthorizationChecker for Refuses {
        async fn is_authorized(&self, question: &Question) -> Result<(), AuthorizationError> {
            if let AuthorizationOperation::Command {
                aggregate_id,
                operation_name,
                ..
            } = &question.operation
            {
                self.0.lock().unwrap().push(format!("{operation_name} {aggregate_id}"));
            }
            Err(AuthorizationError::Forbidden)
        }
    }

    let database = Database::start().await;
    let context = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let checker = Arc::new(Refuses(std::sync::Mutex::default()));
    let access = Access::new(Arc::clone(&checker) as _, Caller::Internal);

    let refused = context
        .authorization
        .register_client_unless_registered(&access, ClientRegistration::unime())
        .await;

    assert!(matches!(refused, Err(RegistrationError::Authorization(_))));
    assert_eq!(*checker.0.lock().unwrap(), ["authorization.clients.register unime"]);
    assert!(stored(&database).await.is_empty());
}

/// Of two redemptions of one code that have both read the code, held at the clock their deciders read, one is
/// written and the other conflicts, answered as an invalid code (`invalid_grant` at the token endpoint).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_redemptions_of_one_code_redeem_it_once() {
    let database = Database::start().await;
    let context = start(&database).await;
    let code = granted_code(&context).await;

    context.clock.hold_next_reads(2);
    let redeem = || {
        let authorization = Arc::clone(&context.authorization);
        let request = token_request(&code);
        tokio::spawn(async move { authorization.issue_token(request).await })
    };
    let (one, other) = (redeem(), redeem());
    let outcomes = [one.await.unwrap(), other.await.unwrap()];

    assert!(context.clock.held_reads_came(), "both deciders read the code");
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    let conflict = StoreFailure::Conflict.to_string();
    assert!(
        outcomes.iter().any(|outcome| matches!(
            outcome,
            Err(TokenIssuanceError::InvalidAuthorizationCodeError(message)) if *message == conflict
        )),
        "{outcomes:?}"
    );
    let types = stored_types(&database).await;
    assert_eq!(
        types.iter().filter(|ty| *ty == "authorization-code.redeemed").count(),
        1
    );
    assert_eq!(types.iter().filter(|ty| *ty == "access-token.issued").count(), 1);
    assert_eq!(context.signer.signed().len(), 1);
}

/// Of two decisions on one request that have both read the request, held at the clock their deciders read, one is
/// written and the other conflicts, answered as a decided request (`invalid_request` at `POST /auth/consent`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_decisions_on_one_request_record_one() {
    let database = Database::start().await;
    let context = start(&database).await;
    let request_uri = context
        .authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;

    context.clock.hold_next_reads(2);
    let decide = |consent_given: bool| {
        let authorization = Arc::clone(&context.authorization);
        let request_uri = request_uri.clone();
        tokio::spawn(async move {
            authorization
                .decide_consent(UNIME_CLIENT_ID.to_string(), request_uri, consent_given)
                .await
        })
    };
    let (grant, reject) = (decide(true), decide(false));
    let outcomes = [grant.await.unwrap(), reject.await.unwrap()];

    assert!(context.clock.held_reads_came(), "both deciders read the request");
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert!(outcomes
        .iter()
        .any(|outcome| matches!(outcome, Err(ConsentError::ConsentAlreadyDecided))));
    let decisions = stored_types(&database)
        .await
        .into_iter()
        .filter(|ty| ty.contains("consent-"))
        .count();
    assert_eq!(decisions, 1);
}

/// A response verified while another one grants consent conflicts: the request was decided after it was read.
#[tokio::test]
async fn a_response_verified_while_consent_is_granted_conflicts() {
    let database = Database::start().await;
    let context = start(&database).await;
    let (auth_session, state) = started(&context, Some("offer-1")).await;
    let gate = Arc::new(Gate::default());
    context.verifier.hold_verifications(Arc::clone(&gate));
    let response = || Some(presented(&state, VERIFIED_PRESENTATION));

    let held = context
        .authorization
        .interactive_authorization_follow_up(auth_session.clone(), response(), None);
    let other = async {
        gate.entered().await;
        *context.verifier.verification_gate.lock().unwrap() = None;
        let granted = context
            .authorization
            .interactive_authorization_follow_up(auth_session.clone(), response(), None)
            .await;
        gate.release();
        granted
    };
    let (held, granted) = tokio::join!(held, other);

    assert!(granted.unwrap().code.is_some());
    assert!(matches!(
        held,
        Err(InteractiveAuthorizationError::Store(StoreFailure::Conflict))
    ));
    let types = stored_types(&database).await;
    assert_eq!(types.iter().filter(|ty| ty.ends_with("consent-granted")).count(), 1);
    assert_eq!(types.iter().filter(|ty| *ty == "authorization-code.created").count(), 1);
}

/// The expiry of a submitted response is decided by the time once the verification has answered, as before: a request
/// that expires while its response is verified records `expired`.
#[tokio::test]
async fn a_response_verified_across_the_expiry_records_that_the_request_expired() {
    let database = Database::start().await;
    let context = start(&database).await;
    let (auth_session, state) = started(&context, Some("offer-1")).await;
    let gate = Arc::new(Gate::default());
    context.verifier.hold_verifications(Arc::clone(&gate));

    let held = context.authorization.interactive_authorization_follow_up(
        auth_session,
        Some(presented(&state, VERIFIED_PRESENTATION)),
        None,
    );
    let expire = async {
        gate.entered().await;
        context.clock.advance(3601);
        gate.release();
    };
    let (answered, ()) = tokio::join!(held, expire);

    assert!(matches!(
        answered,
        Err(InteractiveAuthorizationError::ExpiredAuthorizationRequestError)
    ));
    assert_eq!(
        stored_types(&database).await.last().map(String::as_str),
        Some("oauth2-authorization-request.expired")
    );
}

#[tokio::test]
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let (request_uri, code, jti) = {
        let context = start(&database).await;
        let code = granted_code(&context).await;
        let request_uri = context
            .authorization
            .push_authorization_request(pushed_request())
            .await
            .unwrap()
            .request_uri;
        let token = context.authorization.issue_token(token_request(&code)).await.unwrap();
        context.authorization.stop().await;
        (request_uri, code, FakeSigner::claims_of(&token.access_token).jti)
    };

    let context = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let authorization = &context.authorization;

    assert!(!authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap());
    assert_eq!(
        authorization
            .client(UNIME_CLIENT_ID)
            .await
            .unwrap()
            .client_name
            .as_deref(),
        Some("UniMe")
    );
    assert_eq!(
        authorization.consent_page(&request_uri).await.unwrap().client_id,
        "unime"
    );
    assert!(authorization.code(&code).await.unwrap().is_redeemed);
    assert_eq!(authorization.access_token(&jti).await.unwrap().client_id, "unime");
    assert!(context.authorization.supervision().is_ready());
}

/// Anyone can push requests, so no instance keeps them in memory, and the consent page shows one pushed through another
/// instance at once.
#[tokio::test]
async fn keeps_no_read_model_of_requests() {
    let database = Database::start().await;
    let first = start(&database).await;
    let second = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    assert_eq!(first.authorization.supervision().runs().len(), 1, "the clients only");

    let request_uri = first
        .authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;

    let page = second.authorization.consent_page(&request_uri).await.unwrap();
    assert_eq!(page.client_id, "unime");
}

/// Events too large are refused before anything is written, with the refusal of their aggregate.
#[tokio::test]
async fn refuses_events_too_large_before_anything_is_written() {
    let database = Database::start().await;
    let context = start(&database).await;
    let large = "a".repeat(64 * 1024);

    let pushed = context
        .authorization
        .push_authorization_request(AuthorizationRequest {
            state: Some(large.clone()),
            ..pushed_request()
        })
        .await;
    assert!(matches!(pushed, Err(PushedAuthorizationError::TooLarge)));

    let interactive = context
        .authorization
        .interactive_authorization_request(InteractiveAuthorizationRequest {
            authorization_request: AuthorizationRequest {
                scope: Some(large.clone()),
                ..pushed_request()
            },
            interaction_types_supported: INTERACTION_TYPE_OPENID4VP.to_string(),
        })
        .await;
    assert!(matches!(interactive, Err(InteractiveAuthorizationError::TooLarge)));
    // The verification context was asked before the decision, and keeps what it recorded.
    assert_eq!(context.verifier.calls(), ["create"]);

    let other = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let registered = other
        .authorization
        .register_client_unless_registered(
            &Access::internal(),
            ClientRegistration {
                client_id: "example-client".to_string(),
                client_name: Some(large.clone()),
                ..ClientRegistration::unime()
            },
        )
        .await;
    assert!(matches!(
        registered,
        Err(RegistrationError::Client(ClientError::TooLarge))
    ));
    assert_eq!(stored_types(&database).await, ["client.registered"]);

    let size = EventSize::new(SOURCE);
    given(&create_code(size.clone()), Vec::<CodeEvent>::new())
        .when(CreateCode {
            authorization_code_id: "example-authorization-code".to_string(),
            client_id: "unime".to_string(),
            redirect_uri: None,
            code_challenge: None,
            code_challenge_method: None,
            issuer_state: Some(large.clone()),
            expires_in: 600,
            now: 0,
        })
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(AuthorizationCodeError::TooLarge)));
    given(&issue_token(size.clone()), Vec::<TokenEvent>::new())
        .when(IssueToken {
            access_token_id: "example-access-token-id".to_string(),
            user_id: "user_id".to_string(),
            client_id: "unime".to_string(),
            scopes: None,
            access_token_expires_in: 3600,
            refresh_token_expires_in: None,
            issuer_state: Some(large.clone()),
            issued_at: 0,
        })
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(AccessTokenError::TooLarge)));
    given(&register_client(size), Vec::<ClientEvent>::new())
        .when(RegisterClient {
            registration: ClientRegistration {
                tos_uri: Some(large),
                ..ClientRegistration::unime()
            },
        })
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(ClientError::TooLarge)));
}

/// A request whose `OpenID4VP` request cannot be created is not recorded; one whose response is not verified is not
/// decided; a decided or unknown one, and a response to another `OpenID4VP` request, are refused before the
/// verification context is asked.
#[tokio::test]
async fn the_verification_context_is_asked_only_where_the_decision_needs_it() {
    let database = Database::start().await;
    let context = start(&database).await;
    let authorization = &context.authorization;

    context.verifier.fail_creations(Some(CreationFailure::Unavailable));
    let refused = authorization
        .interactive_authorization_request(interactive_request(Some("offer-1")))
        .await;
    assert!(matches!(refused, Err(InteractiveAuthorizationError::Internal(_))));
    assert_eq!(stored_types(&database).await, ["client.registered"]);
    context.verifier.fail_creations(None);

    let (auth_session, state) = started(&context, None).await;
    assert_eq!(context.verifier.calls(), ["create", "create"]);

    let missing = authorization
        .interactive_authorization_follow_up(auth_session.clone(), None, None)
        .await;
    assert!(matches!(
        missing,
        Err(InteractiveAuthorizationError::MissingOpenId4VPResponseError)
    ));
    let unknown = authorization
        .interactive_authorization_follow_up("urn:uuid:unknown".to_string(), Some(json!({})), None)
        .await;
    assert!(matches!(unknown, Err(InteractiveAuthorizationError::RequestNotFound)));
    for other in [
        Some(json!({ "vp_token": VERIFIED_PRESENTATION })),
        Some(presented("", VERIFIED_PRESENTATION)),
        Some(presented("offer-1", VERIFIED_PRESENTATION)),
    ] {
        let refused = authorization
            .interactive_authorization_follow_up(auth_session.clone(), other, None)
            .await;
        assert!(matches!(
            refused,
            Err(InteractiveAuthorizationError::InvalidOpenId4VPResponseError(_))
        ));
    }
    assert_eq!(context.verifier.calls().len(), 2, "not asked for these");

    let unverified = authorization
        .interactive_authorization_follow_up(
            auth_session.clone(),
            Some(presented(&state, "example-unverified-presentation")),
            None,
        )
        .await;
    assert!(matches!(
        unverified,
        Err(InteractiveAuthorizationError::InvalidOpenId4VPResponseError(_))
    ));
    assert_eq!(context.verifier.calls().last().map(String::as_str), Some("verify"));

    authorization
        .interactive_authorization_follow_up(
            auth_session.clone(),
            Some(presented(&state, VERIFIED_PRESENTATION)),
            None,
        )
        .await
        .unwrap();
    let calls = context.verifier.calls().len();
    let decided = authorization
        .interactive_authorization_follow_up(auth_session, Some(presented(&state, VERIFIED_PRESENTATION)), None)
        .await;
    assert!(matches!(
        decided,
        Err(InteractiveAuthorizationError::InvalidOpenId4VPResponseError(_))
    ));
    assert_eq!(
        context.verifier.calls().len(),
        calls,
        "a decided request is refused before"
    );
    assert_eq!(
        stored_types(&database).await,
        [
            "client.registered",
            "oauth2-authorization-request.created",
            "oauth2-authorization-request.consent-granted",
            "authorization-code.created",
        ]
    );
}

/// Each interactive request has an `OpenID4VP` request of its own, also two with the same issuer state or without
/// one, and each completes with a response to its own.
#[tokio::test]
async fn interactive_requests_have_openid4vp_requests_of_their_own() {
    let database = Database::start().await;
    let context = start(&database).await;
    let first = started(&context, Some("offer-1")).await;
    let second = started(&context, Some("offer-1")).await;
    let third = started(&context, None).await;
    let fourth = started(&context, None).await;
    let states = [&first.1, &second.1, &third.1, &fourth.1];
    assert_eq!(context.verifier.created(), states.map(String::clone));
    assert_eq!(
        states.iter().collect::<std::collections::HashSet<_>>().len(),
        4,
        "{states:?}"
    );

    let other = context
        .authorization
        .interactive_authorization_follow_up(first.0.clone(), Some(presented(&second.1, VERIFIED_PRESENTATION)), None)
        .await;
    assert!(matches!(
        other,
        Err(InteractiveAuthorizationError::InvalidOpenId4VPResponseError(_))
    ));
    for (auth_session, state) in [first, second, third, fourth] {
        let completed = context
            .authorization
            .interactive_authorization_follow_up(auth_session, Some(presented(&state, VERIFIED_PRESENTATION)), None)
            .await
            .unwrap();
        assert!(completed.code.is_some());
    }
}

/// An `OpenID4VP` request the verification context refuses as too large is a request too large to be kept; a conflict
/// of its write is a conflict. Neither records the request.
#[tokio::test]
async fn a_too_large_or_conflicting_openid4vp_request_is_answered_as_such() {
    let database = Database::start().await;
    let context = start(&database).await;

    context.verifier.fail_creations(Some(CreationFailure::TooLarge));
    let too_large = context
        .authorization
        .interactive_authorization_request(interactive_request(Some("offer-1")))
        .await;
    assert!(matches!(too_large, Err(InteractiveAuthorizationError::TooLarge)));
    context.verifier.fail_creations(Some(CreationFailure::Conflict));
    let conflict = context
        .authorization
        .interactive_authorization_request(interactive_request(Some("offer-1")))
        .await;
    assert!(matches!(conflict, Err(InteractiveAuthorizationError::Conflict)));
    assert_eq!(stored_types(&database).await, ["client.registered"]);
}

/// What the token endpoint asks of the issuance context and of the signer, and what a failure of each leaves behind.
#[tokio::test]
async fn the_token_endpoint_asks_the_offers_then_signs_then_writes() {
    let database = Database::start().await;
    let offers = FakeOffers::default()
        .with_offer(PRE_AUTHORIZED_CODE, "offer-2", None)
        .with_offer("example-pre-authorized-code-with-tx-code", "offer-3", Some("1234"))
        .with_public_offer("offer-1", false, false)
        .with_public_offer("offer-3", true, true);
    let context = start_with(&database, offers, ManualClock::default()).await;
    let authorization = &context.authorization;
    authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap();
    let tx = "example-pre-authorized-code-with-tx-code";

    for (request, refused) in [
        (
            pre_authorized("example-unknown-pre-authorized-code", None),
            "invalid pre-authorized code",
        ),
        (pre_authorized(tx, None), "missing transaction code"),
        (pre_authorized(tx, Some("0000")), "wrong transaction code"),
        (
            pre_authorized(PRE_AUTHORIZED_CODE, Some("1234")),
            "unrequested transaction code",
        ),
        (pre_authorized(tx, Some("1234")), "deleted public offer"),
    ] {
        let outcome = authorization.issue_token(request).await;
        assert!(
            matches!(
                (refused, &outcome),
                (
                    "invalid pre-authorized code",
                    Err(TokenIssuanceError::InvalidPreAuthorizedCodeError)
                ) | ("missing transaction code", Err(TokenIssuanceError::MissingTxCodeError))
                    | ("wrong transaction code", Err(TokenIssuanceError::InvalidTxCodeError))
                    | (
                        "unrequested transaction code",
                        Err(TokenIssuanceError::UnrequestedTxCodeError)
                    )
                    | (
                        "deleted public offer",
                        Err(TokenIssuanceError::InactivePublicOfferError)
                    )
            ),
            "{refused}: {outcome:?}"
        );
    }
    assert!(context.signer.signed().is_empty());

    let code = granted_code(&context).await;
    let inactive = authorization.issue_token(token_request(&code)).await;
    assert!(matches!(inactive, Err(TokenIssuanceError::InactivePublicOfferError)));
    assert!(context.signer.signed().is_empty());
    assert!(
        authorization.code(&code).await.unwrap().is_redeemed,
        "the code stays redeemed"
    );

    *context.offers.failing.lock().unwrap() = true;
    let unavailable = authorization
        .issue_token(pre_authorized(PRE_AUTHORIZED_CODE, None))
        .await;
    assert!(matches!(unavailable, Err(TokenIssuanceError::Internal(_))));
    assert!(context.signer.signed().is_empty());
    assert!(!stored_types(&database)
        .await
        .iter()
        .any(|ty| ty == "access-token.issued"));
}

/// A token whose signing fails is not recorded (A-B-7).
#[tokio::test]
async fn a_failing_signer_writes_no_token() {
    let database = Database::start().await;
    let context = start(&database).await;
    *context.signer.failing.lock().unwrap() = true;

    let failed = context
        .authorization
        .issue_token(pre_authorized(PRE_AUTHORIZED_CODE, None))
        .await;

    assert!(matches!(failed, Err(TokenIssuanceError::Internal(_))));
    let asked = context.signer.signed();
    assert_eq!(asked.len(), 1);
    assert!(context.authorization.access_token(&asked[0].jti).await.is_none());
    assert_eq!(stored_types(&database).await, ["client.registered"]);
}

/// Expiries are compared with the clock of the facade, which a test moves.
#[tokio::test]
async fn requests_and_codes_expire_by_the_clock() {
    let database = Database::start().await;
    let context = start(&database).await;
    let authorization = &context.authorization;

    let request_uri = authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;
    context.clock.advance(3601);
    let expired = authorization.authorize(by_reference(&request_uri)).await;
    assert!(matches!(
        expired,
        Err(OAuth2AuthorizationError::ExpiredAuthorizationRequestError)
    ));
    // The consent page refuses the request as unknown, although the read model keeps it until a later event; a
    // decision records that the request expired.
    assert!(authorization.request(&request_uri).await.is_some());
    assert!(matches!(
        authorization.consent_page(&request_uri).await,
        Err(ConsentQueryError::RequestNotFound)
    ));
    authorization
        .decide_consent(UNIME_CLIENT_ID.to_string(), request_uri.clone(), true)
        .await
        .unwrap();
    assert_eq!(
        stored_types(&database).await.last().map(String::as_str),
        Some("oauth2-authorization-request.expired")
    );

    let code = granted_code(&context).await;
    context.clock.advance(601);
    let late = authorization.issue_token(token_request(&code)).await;
    assert!(matches!(
        late,
        Err(TokenIssuanceError::InvalidAuthorizationCodeError(_))
    ));
    assert!(!authorization.code(&code).await.unwrap().is_redeemed);
}

/// The requests read model takes out a request whose expiry has passed by the time `EventSourcingDB` gives an event it
/// applies, also when it is rebuilt; the use cases still read the request from its events.
#[tokio::test]
async fn expired_requests_are_taken_out_of_the_requests_read_model() {
    let database = Database::start().await;
    let behind = start_with(&database, FakeOffers::default(), ManualClock::at(1_767_225_600)).await;
    behind
        .authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap();
    let expired = behind
        .authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;
    let current = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    let valid = current
        .authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;

    assert!(behind.authorization.request(&expired).await.is_none());
    assert!(current.authorization.request(&expired).await.is_none());
    assert!(current.authorization.request(&valid).await.is_some());
    assert!(matches!(
        behind.authorization.authorize(by_reference(&expired)).await,
        Ok(AuthorizationRedirect::ToConsent(_))
    ));
    let rebuilt = start_with(&database, FakeOffers::default(), ManualClock::default()).await;
    assert!(rebuilt.authorization.request(&expired).await.is_none());
    assert!(rebuilt.authorization.request(&valid).await.is_some());
}

/// Whatever string a caller sends where a request URI, an auth session or a code is expected names a subject, and an
/// unknown one is refused as unknown.
#[tokio::test]
async fn any_string_a_caller_sends_as_an_id_is_refused_as_unknown() {
    let database = Database::start().await;
    let context = start(&database).await;
    let authorization = &context.authorization;
    let long = "x".repeat(4096);

    for id in ["", "a/b", "../..", "urn:uuid:x y", "\u{e9}\u{0}", long.as_str()] {
        assert!(matches!(
            authorization.authorize(by_reference(id)).await,
            Err(OAuth2AuthorizationError::RequestNotFound)
        ));
        assert!(matches!(
            authorization.consent_page(id).await,
            Err(ConsentQueryError::RequestNotFound)
        ));
        assert!(matches!(
            authorization
                .decide_consent(UNIME_CLIENT_ID.to_string(), id.to_string(), true)
                .await,
            Err(ConsentError::RequestNotFound)
        ));
        assert!(matches!(
            authorization
                .interactive_authorization_follow_up(id.to_string(), Some(json!({})), None)
                .await,
            Err(InteractiveAuthorizationError::RequestNotFound)
        ));
        assert!(matches!(
            authorization.issue_token(token_request(id)).await,
            Err(TokenIssuanceError::InvalidAuthorizationCodeError(_))
        ));
    }
    assert_eq!(stored_types(&database).await, ["client.registered"]);
}

/// The log lines a test writes on its thread, of every crate and at every level, `debug` and `trace` included.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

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

/// The lines of the crates of the authorization context, at every level, of every test of this binary from the first
/// call on: the global subscriber, since a thread's own default does not see the lines of a callsite another thread
/// reached first.
fn captured() -> &'static Captured {
    static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "bc_authorization=trace,eventsourcingdb=trace,architecturekit=trace",
            ))
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        captured
    })
}

/// Neither a code, a request URI, a token nor a `state` reaches a log line, of this crate or of the crates it runs
/// on, among them the lines `eventsourcingdb::execute` writes for the commands, which name the aggregate by the segment
/// of its subject. The lines of other tests may be among those captured; their IDs are others.
#[tokio::test]
async fn codes_and_request_uris_are_not_logged() {
    let captured = captured();
    let database = Database::start().await;
    let context = start(&database).await;
    let request_uri = context
        .authorization
        .push_authorization_request(pushed_request())
        .await
        .unwrap()
        .request_uri;
    let code = granted_code(&context).await;
    let token = context.authorization.issue_token(token_request(&code)).await.unwrap();
    let _ = context.authorization.issue_token(token_request(&code)).await;
    context
        .authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap();

    let logs = captured.text();
    let segment_of = |subject: architecturekit::Subject| subject.as_str().rsplit('/').next().unwrap().to_string();
    let code_segment = segment_of(crate::code::subject(&code));
    let request_segment = segment_of(crate::request::subject(&request_uri));
    for (message, segment) in [
        ("Executing command", &request_segment),
        ("Event committed", &request_segment),
        ("Executing command", &code_segment),
        ("Event committed", &code_segment),
        ("Command rejected", &code_segment),
    ] {
        assert!(
            logs.lines()
                .any(|line| line.contains(message) && line.contains(segment.as_str())),
            "no line `{message}` of {segment}"
        );
    }
    assert!(logs.contains("Client already registered"));
    for secret in [
        code.as_str(),
        request_uri.as_str(),
        token.access_token.as_str(),
        "example-client-state",
    ] {
        assert!(!logs.contains(secret), "`{secret}` is logged");
    }
}

#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let context = start(&database).await;
    granted_code(&context).await;
    assert_eq!(stored(&database).await.len(), 4);
}
