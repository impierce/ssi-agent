pub mod public;
pub mod v0;

pub mod error;
pub mod extractors;
pub mod handlers;
pub mod metrics;
pub mod utils;

use crate::v0::identity::IdentityState;
use crate::v0::kms::KmsState;
use crate::v0::library::state::LibraryState;
use agent_shared::config::{config, log_sensitive_values};
use axum::{
    body::{Body, HttpBody as _},
    extract::{DefaultBodyLimit, MatchedPath, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use bc_holder::state::HolderState;
use bc_identity::key_source::KeySource;
use http::{
    header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION, SET_COOKIE},
    HeaderMap, HeaderName,
};
use http_api_problem::ApiError;
use http_body_util::{BodyExt as _, Collected, Limited};
use hyper::StatusCode;
use shared_kernel::authorization::{ActorExtractor, ToActor};
use std::{sync::Arc, time::Instant};
use tower::ServiceBuilder;
use tower_http::{sensitive_headers::SetSensitiveHeadersLayer, trace::TraceLayer};
use tracing::{debug, error, field, info, info_span, Span};
use v0::verification::VerificationState;

pub const API_VERSION: &str = "/v0";

/// Headers whose values are redacted wherever headers are printed.
const SENSITIVE_HEADERS: [HeaderName; 4] = [AUTHORIZATION, PROXY_AUTHORIZATION, COOKIE, SET_COOKIE];

pub const DOCUMENTATION_URL: &str = "https://beta.docs.impierce.com/unicore/";

#[derive(Default)]
pub struct ApiState {
    pub identity_state: Option<Arc<IdentityState>>,
    pub library_state: Option<Arc<LibraryState>>,
    pub authorization_state: Option<Arc<v0::authorization::AuthorizationState>>,
    pub issuance_state: Option<Arc<v0::issuance::IssuanceState>>,
    pub holder_state: Option<Arc<HolderState>>,
    pub verification_state: Option<Arc<VerificationState>>,
    pub events_state: Option<Arc<v0::events::EventsState>>,
    /// Only present when the `kms` feature flag is enabled.
    pub kms_state: Option<Arc<KmsState>>,
    /// The keys `add-key-to-document` adds to the `did:web` document. Only present when the `kms` feature flag is
    /// enabled; without it, the routes that change the document's keys don't exist.
    pub key_source: Option<Arc<dyn KeySource>>,
}

/// Build the top-level API router.
///
/// This merges the routers for each bounded context that has state available,
/// installs actor extraction middleware, and attaches request tracing/logging.
/// When the configured application URL includes a non-root base path, the
/// router is nested under that path.
pub fn app<E>(state: ApiState, actor_extractor: Arc<E>) -> Router
where
    E: ActorExtractor,
{
    let application_base_path = config().application_url.path().to_owned();
    app_with_base_path(state, actor_extractor, &application_base_path)
}

pub(crate) fn app_with_base_path<E>(
    ApiState {
        identity_state,
        library_state,
        authorization_state,
        issuance_state,
        holder_state,
        verification_state,
        events_state,
        kms_state,
        key_source,
    }: ApiState,
    actor_extractor: Arc<E>,
    application_base_path: &str,
) -> Router
where
    E: ActorExtractor,
{
    let well_known = identity_state
        .clone()
        .map(v0::identity::well_known_router)
        .unwrap_or_default();
    let app = with_request_logging(
        Router::new()
            .merge(
                identity_state
                    .clone()
                    .zip(key_source)
                    .map(v0::identity::document_keys_router)
                    .unwrap_or_default(),
            )
            .merge(identity_state.map(v0::identity::router).unwrap_or_default())
            .merge(library_state.clone().map(v0::library::router).unwrap_or_default())
            .merge(authorization_state.map(v0::authorization::router).unwrap_or_default())
            .merge(issuance_state.map(v0::issuance::router).unwrap_or_default())
            .merge(holder_state.map(v0::holder::router).unwrap_or_default())
            .merge(verification_state.map(v0::verification::router).unwrap_or_default())
            .merge(kms_state.map(v0::kms::router).unwrap_or_default())
            .merge(
                events_state
                    .clone()
                    .map(v0::events::publishers_router)
                    .unwrap_or_default(),
            )
            .merge(public::router(library_state)),
    )
    // The SSE router is merged after the trace layer to ensure SSE event payloads and connections are not logged.
    .merge(events_state.map(v0::events::sse_router).unwrap_or_default());

    let app = if application_base_path == "/" {
        app
    } else {
        Router::new().nest(application_base_path.trim_end_matches('/'), app)
    };
    app.merge(well_known)
        .layer(middleware::from_fn_with_state(actor_extractor, extract_actor::<E>))
        .layer(sensitive_headers())
}

/// Logs the requests to `router`. Used for the built-in routes and exported for custom routes:
/// - every request gets a span named after its route template (never its raw path), which records the response status;
/// - every response gets one line ([`log_response`]): `debug` for success, `info` for client errors and `error` for
///   server errors, with the problem type and title but without headers or bodies;
/// - requests carrying a `NUL` are turned away ([`reject_null_bytes`]), since the event store cannot hold one;
/// - request bodies larger than `max_request_body_bytes` are turned away with `413 Payload Too Large`.
///
/// Merge routes whose traffic must not be logged, such as event streams, after calling this.
pub fn with_request_logging<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    with_request_logging_and_body_limit(router, config().max_request_body_bytes)
}

fn with_request_logging_and_body_limit<S>(router: Router<S>, max_request_body_bytes: usize) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ServiceBuilder::new()
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(|request: &Request<Body>| {
                        let path = request
                            .extensions()
                            .get::<MatchedPath>()
                            .map(MatchedPath::as_str)
                            // The raw path of an unmatched request is client input and may carry personal data.
                            .unwrap_or("<unmatched>");
                        info_span!(
                            "HTTP Request",
                            method = ?request.method(),
                            path,
                            "http.response.status_code" = field::Empty,
                            "otel.status_code" = field::Empty,
                        )
                    })
                    .on_request(())
                    .on_response(())
                    .on_body_chunk(())
                    .on_eos(())
                    .on_failure(()),
            )
            .layer(middleware::from_fn(log_response))
            .layer(middleware::from_fn_with_state(
                max_request_body_bytes,
                reject_null_bytes,
            ))
            // `reject_null_bytes` already caps the body, but extractors such as `Json` apply their own default
            // limit of 2 MiB on top. Raising it to the same value keeps a single limit in charge.
            .layer(DefaultBodyLimit::max(max_request_body_bytes)),
    )
}

/// Marks the headers that carry credentials as sensitive, so that their values are redacted wherever headers are
/// printed. Apply it as the outermost layer.
#[must_use]
pub fn sensitive_headers() -> SetSensitiveHeadersLayer {
    SetSensitiveHeadersLayer::new(SENSITIVE_HEADERS)
}

/// Rejects a `NUL` in the request URI without logging anything, for the SSE router —
/// which stays outside the trace layer so SSE payloads and connections are not logged.
pub(crate) async fn reject_null_byte_uri(request: Request, next: Next) -> Result<impl IntoResponse, Response> {
    if uri_contains_null_byte(request.uri()) {
        return Err(null_byte_rejection().into_axum_response());
    }

    Ok(next.run(request).await)
}

/// Logs one line per request, at a level that follows the response status, and records the status
/// on the request span: `debug` for success, `info` for client errors (with the problem type) and
/// `error` for server errors (with the problem type), which also mark the span as failed. The detail
/// of a server error carries the cause, which can contain personal data, so it gets its own `debug`
/// line, its URLs redacted. Headers and bodies are never logged; the detail of a client error can
/// echo client input and stays out of the log.
async fn log_response(request: Request, next: Next) -> Response {
    let start = Instant::now();
    let response = next.run(request).await;
    let latency_ms = start.elapsed().as_millis();
    let status = response.status();

    let span = Span::current();
    span.record("http.response.status_code", status.as_u16());

    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
        let (response, problem) = problem_summary(response).await;
        error!(
            status = status.as_u16(),
            latency_ms,
            problem_type = problem.type_url,
            problem_title = problem.title,
            "Request failed"
        );
        if let Some(detail) = problem.detail.as_deref() {
            let detail = if log_sensitive_values() {
                detail.to_string()
            } else {
                redact_urls(detail)
            };
            debug!(problem_detail = detail, "Request failure detail");
        }
        response
    } else if status.is_client_error() {
        let (response, problem) = problem_summary(response).await;
        info!(
            status = status.as_u16(),
            latency_ms,
            problem_type = problem.type_url,
            problem_title = problem.title,
            "Request rejected"
        );
        // The detail can echo client input, including personal data.
        if let Some(detail) = problem.detail.as_deref().filter(|_| log_sensitive_values()) {
            debug!(problem_detail = detail, "Request rejection detail");
        }
        response
    } else {
        debug!(status = status.as_u16(), latency_ms, "Request completed");
        response
    }
}

/// Redacts the userinfo, query and fragment of every URL in `text`. The detail of a server error
/// can quote a URL from an underlying error, e.g. a failed request that carried a credential offer,
/// including its pre-authorized code, in its query.
fn redact_urls(text: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(separator) = rest.find("://") {
        let start = rest[..separator]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(index, c)| index + c.len_utf8());
        let end = rest[separator..]
            .find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\'' | '<' | '>' | ','))
            .map_or(rest.len(), |index| separator + index);
        redacted.push_str(&rest[..start]);
        redacted.push_str(&redact_url(&rest[start..end]));
        rest = &rest[end..];
    }
    redacted.push_str(rest);
    redacted
}

fn redact_url(candidate: &str) -> String {
    let Ok(mut url) = url::Url::parse(candidate) else {
        // Unparsable: its parts are unknown, so only the scheme is kept.
        let scheme = candidate.split_once("://").map_or("", |(scheme, _)| scheme);
        return format!("{scheme}://REDACTED");
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("REDACTED");
        let _ = url.set_password(None);
    }
    if url.query().is_some() {
        url.set_query(Some("REDACTED"));
    }
    url.set_fragment(None);
    url.to_string()
}

/// Type, title and detail of a problem details response body (RFC 9457).
#[derive(Default, serde::Deserialize)]
struct ProblemSummary {
    #[serde(rename = "type")]
    type_url: Option<String>,
    title: Option<String>,
    detail: Option<String>,
}

/// Problem details bodies are small; a larger or streamed body is passed through unread.
const MAX_PROBLEM_BODY_BYTES: u64 = 16 * 1024;

/// Reads the type and title from a problem details response, leaving the body intact. Other
/// responses are returned unread.
async fn problem_summary(response: Response) -> (Response, ProblemSummary) {
    let is_problem = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|content_type| content_type.as_bytes().starts_with(b"application/problem+json"));
    let is_small = response
        .body()
        .size_hint()
        .exact()
        .is_some_and(|size| size <= MAX_PROBLEM_BODY_BYTES);
    if !(is_problem && is_small) {
        return (response, ProblemSummary::default());
    }

    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.map(Collected::to_bytes).unwrap_or_default();
    let problem = serde_json::from_slice(&bytes).unwrap_or_default();
    (Response::from_parts(parts, Body::from(bytes)), problem)
}

/// Buffers the request body to turn away requests carrying a `NUL` (see [`uri_contains_null_byte`]
/// and [`body_contains_null_byte`]).
///
/// This runs before authorization, so the body is read through a limit: without one, an
/// unauthenticated client could exhaust the process memory with a single oversized request.
async fn reject_null_bytes(
    State(max_request_body_bytes): State<usize>,
    request: Request,
    next: Next,
) -> Result<impl IntoResponse, Response> {
    let (parts, body) = request.into_parts();

    if uri_contains_null_byte(&parts.uri) {
        return Err(null_byte_rejection().into_axum_response());
    }

    let bytes = match Limited::new(body, max_request_body_bytes).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) if err.is::<http_body_util::LengthLimitError>() => {
            return Err(payload_too_large_rejection(max_request_body_bytes).into_axum_response());
        }
        Err(err) => return Err((StatusCode::BAD_REQUEST, err.to_string()).into_response()),
    };

    if body_contains_null_byte(&bytes) {
        return Err(null_byte_rejection().into_axum_response());
    }

    Ok(next.run(Request::from_parts(parts, Body::from(bytes))).await)
}

/// A `NUL` anywhere in a request is turned away here. The previous event store could not hold one:
/// Postgres rejected it in `text` (`invalid byte sequence for encoding "UTF8": 0x00`) and in `jsonb`
/// (`unsupported Unicode escape sequence`), both surfacing far downstream as a `500`. The check
/// stays with the removal of that store, so the API answers such requests as before.
///
/// A URI spells a `NUL` as `%00`, and both path and query are still percent-encoded here, so they
/// are matched in that form rather than decoded first. The query is included because
/// `Uri::path()` excludes it.
fn uri_contains_null_byte(uri: &http::Uri) -> bool {
    uri.path_and_query()
        .is_some_and(|path_and_query| encoded_null_byte(path_and_query.as_str()))
}

fn encoded_null_byte(percent_encoded: &str) -> bool {
    percent_encoded
        .as_bytes()
        .windows(3)
        .any(|window| window[0] == b'%' && &window[1..] == b"00")
}

/// JSON spells a `NUL` as the escape `\u0000`, which survives parsing as a real `NUL` byte, so the
/// raw body is matched against both spellings.
fn body_contains_null_byte(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return true;
    }

    bytes
        .windows(6)
        .enumerate()
        .filter(|(_, window)| *window == br"\u0000")
        // A backslash that is itself escaped (`\\u0000`) is literal text and stores fine. The escape
        // is only real when an even number of backslashes precedes it.
        .any(|(index, _)| bytes[..index].iter().rev().take_while(|byte| **byte == b'\\').count() % 2 == 0)
}

fn null_byte_rejection() -> ApiError {
    ApiError::builder(StatusCode::BAD_REQUEST)
        .title("Unsupported Character")
        .type_url(error::type_url("request#unsupported-character"))
        .message("The request contains a NUL character, which cannot be stored.")
        .finish()
}

fn payload_too_large_rejection(max_request_body_bytes: usize) -> ApiError {
    ApiError::builder(StatusCode::PAYLOAD_TOO_LARGE)
        .title("Payload Too Large")
        .type_url(error::type_url("request#payload-too-large"))
        .message(format!(
            "The request body exceeds the maximum allowed size of {max_request_body_bytes} bytes."
        ))
        .finish()
}

/// Adapter that lets the actor extractor read values from HTTP headers.
struct HttpActorInput<'a> {
    headers: &'a HeaderMap,
}

impl<'a> HttpActorInput<'a> {
    /// Create a header-backed actor input used by the actor extractor.
    fn from_headers(headers: &'a HeaderMap) -> Self {
        Self { headers }
    }
}

impl ToActor for HttpActorInput<'_> {
    /// Read the header identified by `key` as a UTF-8 string slice.
    fn auth_value(&self, key: &str) -> Option<&str> {
        self.headers.get(key).and_then(|value| value.to_str().ok())
    }
}

/// Extract an optional actor from the request headers and store it in the request extensions when present.
pub async fn extract_actor<E>(State(actor_extractor): State<Arc<E>>, mut request: Request, next: Next) -> Response
where
    E: ActorExtractor,
{
    let input = HttpActorInput::from_headers(request.headers());

    if let Some(actor) = actor_extractor.extract_actor(&input).await {
        request.extensions_mut().insert(actor);
    }

    next.run(request).await
}

/// Require a valid actor in the request headers, returning `401 Unauthorized` when none is present.
///
/// When an actor is found, it is inserted into the request extensions before the request is forwarded to the next handler.
pub async fn require_actor<E>(
    State(actor_extractor): State<Arc<E>>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode>
where
    E: ActorExtractor,
{
    let input = HttpActorInput::from_headers(request.headers());

    if let Some(actor) = actor_extractor.extract_actor(&input).await {
        request.extensions_mut().insert(actor);
    } else {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::RequestActor;
    use agent_shared::config::config;
    use axum::{body::Body, routing::get};
    use http::header::AUTHORIZATION;
    use http::Request;
    use oid4vci::credential_issuer::{
        credential_configurations_supported::CredentialConfigurationsSupportedObject,
        credential_issuer_metadata::CredentialIssuerMetadata,
    };
    use serde_json::json;
    use shared_kernel::authorization::{Actor, NoActorExtractor};
    use std::collections::HashMap;
    use tower::ServiceExt;

    pub const OFFER_ID: &str = "00000000-0000-0000-0000-000000000000";
    pub const TEMPLATE_ID: &str = "001";

    /// The library context on an `EventSourcingDB` of a test's own, which stops when the test drops it. It derefs to
    /// the state the routes serve, so that `&library` is a `&Arc<LibraryState>` and `library.clone()` one of its own.
    pub struct TestLibrary {
        state: Arc<crate::v0::library::state::LibraryState>,
        token: architecturekit::CancellationToken,
        database: Arc<bc_library::test_database::Database>,
    }

    impl TestLibrary {
        /// The library context without other contexts.
        pub async fn start() -> Self {
            let database = Arc::new(bc_library::test_database::Database::start().await);
            let library = Arc::new(
                bc_library::facade::Library::start(database.client(), "https://unicore.test")
                    .await
                    .unwrap(),
            );
            Self {
                state: Arc::new(crate::v0::library::state::LibraryState::new(library)),
                token: architecturekit::CancellationToken::new(),
                database,
            }
        }

        /// The library context whose templates `issuance` reads, without the reaction of issuance to its template
        /// events: the server config gets no configuration of a template.
        pub async fn serving(issuance: &crate::v0::issuance::test_utils::TestIssuance) -> Self {
            let test_library = Self::start().await;
            issuance.templates.set(Arc::new((*test_library.state).clone()));
            issuance.templates.keep(Arc::clone(&test_library.database));
            test_library
        }

        /// The library context with the reaction of issuance to its template events running against `issuance`, as
        /// the application runs it: the credential configuration of a published template follows it, the template
        /// routes wait for the reaction, and the issuance context reads the templates of this library context.
        pub async fn with_issuance(issuance: &crate::v0::issuance::test_utils::TestIssuance) -> Self {
            use architecturekit::Revisioned as _;

            use bc_issuance::template_reaction::{TemplateReaction, PROJECTION_NAME};

            let mut test_library = Self::start().await;
            issuance.templates.set(Arc::new((*test_library.state).clone()));
            issuance.templates.keep(Arc::clone(&test_library.database));
            let library = Arc::clone(&test_library.state.library);
            let Ok(start) = library.templates_view().revision().await;
            let reaction = Arc::new(TemplateReaction::new(Arc::clone(issuance.issuance()), start));
            reaction.begin().await;
            let progress = reaction.progress();
            let run = library.start_template_projection(reaction, PROJECTION_NAME, test_library.token.clone());
            let mut state = (*test_library.state).clone();
            state
                .template_reactions
                .push(crate::v0::library::state::TemplateReactionRun {
                    progress,
                    run: Some(run),
                });
            test_library.state = Arc::new(state);
            test_library
        }

        pub fn state(&self) -> Arc<crate::v0::library::state::LibraryState> {
            Arc::clone(&self.state)
        }
    }

    impl std::ops::Deref for TestLibrary {
        type Target = Arc<crate::v0::library::state::LibraryState>;

        fn deref(&self) -> &Self::Target {
            &self.state
        }
    }

    impl Drop for TestLibrary {
        fn drop(&mut self) {
            self.token.cancel();
        }
    }

    /// A key proof for a Credential Request to UniCore, signed with the test holder's EdDSA key of `did_method`, so
    /// that `did:key` and `did:jwk` act as two different holders. It claims `iss` as its `iss`, if any.
    pub async fn key_proof(did_method: &str, iss: Option<String>, nonce: &str) -> String {
        let holder = Arc::new(agent_secret_manager::subject::Subject::test_subject().await);
        let mut proof_builder = oid4vci::Proof::builder()
            .proof_type(oid4vci::proof::ProofType::Jwt)
            .algorithm(jsonwebtoken::Algorithm::EdDSA)
            .signer(holder)
            .aud(config().public_url.to_string())
            .iat(chrono::Utc::now().timestamp())
            .nonce(nonce.to_string())
            .subject_syntax_type(did_method);
        if let Some(iss) = iss {
            proof_builder = proof_builder.iss(iss);
        }

        let oid4vci::Proof::Jwt { jwt } = proof_builder.build().await.unwrap();
        jwt
    }

    /// The DID of the test holder's EdDSA key of `did_method`.
    pub async fn holder_did(did_method: &str) -> String {
        use oid4vc_core::Subject as _;

        agent_secret_manager::subject::Subject::test_subject()
            .await
            .identifier(did_method, jsonwebtoken::Algorithm::EdDSA)
            .await
            .unwrap()
    }

    /// An EdDSA key UniCore has never been configured with, standing in for an attacker's own key. It is a
    /// self-describing `did:jwk`, so UniCore's resolver resolves it from the token header alone, as it does any
    /// `did:key`/`did:jwk`/`did:web`. Used by the security regression tests to forge a JWT UniCore must reject.
    pub struct ForeignKey {
        signing: ed25519_dalek::SigningKey,
        did: String,
    }

    impl ForeignKey {
        /// A deterministic foreign key, so the tests need no randomness.
        pub fn new() -> Self {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

            let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
            let x = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
            // JCS form (members sorted, no whitespace), as `did:jwk` derives it.
            let jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            let did = format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(jwk.as_bytes()));
            Self { signing, did }
        }

        /// The verification method id to put in a JWT `kid` header.
        pub fn kid(&self) -> String {
            format!("{}#0", self.did)
        }

        /// The DID of this key, usable as an `iss`/`sub`/holder identifier.
        pub fn did(&self) -> &str {
            &self.did
        }

        /// A JWT signed with this foreign key, its `kid` naming the key. The claims are passed verbatim.
        pub fn sign(&self, claims: serde_json::Value) -> String {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            use ed25519_dalek::Signer as _;

            let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": self.kid() });
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
            );
            let signature = self.signing.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }
    }

    #[test]
    fn null_bytes_are_detected_in_every_spelling() {
        let uri = |raw: &str| raw.parse::<http::Uri>().unwrap();
        assert!(uri_contains_null_byte(&uri("/v0/credentials/%00")));
        assert!(!uri_contains_null_byte(&uri("/v0/credentials/00")));
        assert!(!uri_contains_null_byte(&uri("/v0/credentials/abc")));

        // `Uri::path()` excludes the query string, so these were previously missed entirely.
        assert!(uri_contains_null_byte(&uri("/v0/events?subject=%00")));
        assert!(uri_contains_null_byte(&uri("/v0/events?types=a&sources=b%00c")));
        assert!(!uri_contains_null_byte(&uri("/v0/events?subject=abc")));

        assert!(body_contains_null_byte(b"{\"id\": \"a\0b\"}"));
        assert!(body_contains_null_byte(br#"{"id": "a\u0000b"}"#));
        assert!(!body_contains_null_byte(br#"{"id": "ab"}"#));

        // A backslash that is itself escaped leaves the text `\u0000`, which stores fine.
        assert!(!body_contains_null_byte(br#"{"id": "a\\u0000b"}"#));
        assert!(body_contains_null_byte(br#"{"id": "a\\\u0000b"}"#));
    }

    async fn post_body(app: Router, body: Vec<u8>) -> Response {
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    /// A JSON string literal of `len` bytes, including its quotes.
    fn json_body(len: usize) -> Vec<u8> {
        let mut body = vec![b'a'; len];
        body[0] = b'"';
        body[len - 1] = b'"';
        body
    }

    // `reject_null_bytes` runs before authorization and buffers the body, so a body beyond the limit must be turned
    // away before it is read in full, even by a route whose handler never reads the body.
    #[tokio::test]
    async fn reject_null_bytes_rejects_oversized_request_body() {
        let app = Router::new()
            .route("/", axum::routing::post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(1024, reject_null_bytes));

        let response = post_body(app, vec![b'a'; 1025]).await;

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            "application/problem+json"
        );
    }

    #[tokio::test]
    async fn reject_null_bytes_allows_request_body_within_limit() {
        let app = Router::new()
            .route("/", axum::routing::post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(1024, reject_null_bytes));

        let response = post_body(app, vec![b'a'; 1024]).await;

        assert_eq!(response.status(), StatusCode::OK);
    }

    // `Json` applies axum's own default limit of 2 MiB, so raising the configured limit must raise that one too.
    #[tokio::test]
    async fn raised_body_limit_applies_to_json_extractor() {
        let three_mib = 3 * 1024 * 1024;
        let json_route = || {
            Router::new().route(
                "/",
                axum::routing::post(|axum::Json(_): axum::Json<serde_json::Value>| async { StatusCode::OK }),
            )
        };

        let raised = with_request_logging_and_body_limit(json_route(), 4 * 1024 * 1024);
        assert_eq!(post_body(raised, json_body(three_mib)).await.status(), StatusCode::OK);

        let default = with_request_logging_and_body_limit(json_route(), 2 * 1024 * 1024);
        let response = post_body(default, json_body(three_mib)).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            "application/problem+json"
        );
    }

    lazy_static::lazy_static! {
        static ref CREDENTIAL_CONFIGURATIONS_SUPPORTED: HashMap<String, CredentialConfigurationsSupportedObject> =
            vec![(
                TEMPLATE_ID.to_string(),
                serde_json::from_value(json!({
                    "format": "jwt_vc_json",
                    "cryptographic_binding_methods_supported": [
                        "did:jwk",
                        "did:key",
                    ],
                    "credential_signing_alg_values_supported": [
                        "ES256",
                        "EdDSA"
                    ],
                    "credential_definition":{
                        "type": [
                            "VerifiableCredential"
                        ]
                    },
                    "proof_types_supported": {
                        "jwt": {
                            "proof_signing_alg_values_supported": [
                                "ES256",
                                "EdDSA"
                            ],
                        }
                    },
                    "credential_metadata": {
                        "display": [
                            {
                                "name": "Verifiable Credential",
                                "locale": "en",
                                "logo": {
                                    "uri": "https://www.impierce.com/external/impierce-logo.png",
                                    "alt_text": "Impierce Logo",
                                }
                            }
                        ]
                    }}
                ))
                .unwrap()
            )]
            .into_iter()
            .collect();
        pub static ref CREDENTIAL_ISSUER_METADATA: CredentialIssuerMetadata = CredentialIssuerMetadata {
            credential_issuer: config().public_url.clone().into(),
            credential_endpoint: config().public_url.join("openid4vci/credential").unwrap(),
            nonce_endpoint: Some(config().public_url.join("openid4vci/nonce").unwrap()),
            credential_configurations_supported: CREDENTIAL_CONFIGURATIONS_SUPPORTED.clone(),
            display: Some(vec![json!({
                "name": "UniCore",
                "locale": "en",
                "logo": {
                    "uri": "https://www.impierce.com/external/impierce-icon.png",
                    "alt_text": "Impierce Icon",
                }
            })]),
            ..Default::default()
        };
    }

    #[derive(Clone)]
    struct MappingActorExtractor;

    #[async_trait::async_trait]
    impl ActorExtractor for MappingActorExtractor {
        async fn extract_actor(&self, input: &dyn ToActor) -> Option<Actor> {
            input
                .bearer_token()
                .filter(|token| *token == "valid-token")
                .map(|_| Actor::user("user@example.test"))
        }
    }

    #[derive(Clone)]
    struct CustomHeaderActorExtractor;

    #[async_trait::async_trait]
    impl ActorExtractor for CustomHeaderActorExtractor {
        async fn extract_actor(&self, input: &dyn ToActor) -> Option<Actor> {
            input
                .auth_value("x-custom-actor-token")
                .filter(|token| *token == "valid-token")
                .map(|_| Actor::user("custom@example.test"))
        }
    }

    async fn actor_subject(RequestActor(actor): RequestActor) -> String {
        actor
            .map(|actor| actor.subject.to_string())
            .unwrap_or_else(|| "anonymous".to_string())
    }

    #[tokio::test]
    async fn actor_extraction_middleware_stores_mapped_actor_in_request_extensions() {
        let app = Router::new()
            .route("/", get(actor_subject))
            .layer(middleware::from_fn_with_state(
                Arc::new(MappingActorExtractor),
                extract_actor::<MappingActorExtractor>,
            ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(AUTHORIZATION, "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        assert_eq!(body.as_ref(), b"user@example.test");
    }

    #[tokio::test]
    async fn actor_extractor_can_read_custom_auth_values() {
        let app = Router::new()
            .route("/", get(actor_subject))
            .layer(middleware::from_fn_with_state(
                Arc::new(CustomHeaderActorExtractor),
                extract_actor::<CustomHeaderActorExtractor>,
            ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("x-custom-actor-token", "valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        assert_eq!(body.as_ref(), b"custom@example.test");
    }

    #[tokio::test]
    async fn no_actor_extractor_stores_anonymous_actor_extension() {
        let app = Router::new()
            .route("/", get(actor_subject))
            .layer(middleware::from_fn_with_state(
                Arc::new(NoActorExtractor),
                extract_actor::<NoActorExtractor>,
            ));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(AUTHORIZATION, "Bearer valid-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        assert_eq!(body.as_ref(), b"anonymous");
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn sse_response_body_chunks_are_not_logged_by_tracing_layer() {
        let test = v0::events::sse_tests::TestStream::start().await;
        test.write(
            "test.event",
            "/services/test",
            "test-1",
            serde_json::json!({"secret": "sensitive-data"}),
        )
        .await;
        let events_state = test.state();

        let app = app_with_base_path(
            ApiState {
                events_state: Some(events_state),
                ..Default::default()
            },
            Arc::new(NoActorExtractor),
            "/",
        );

        let response = tower::ServiceExt::oneshot(
            app,
            Request::builder()
                .uri("/v0/events?limit=1")
                .header("accept", "text/event-stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("content-type").unwrap(), "text/event-stream");

        let mut body = response.into_body();
        let frame = http_body_util::BodyExt::frame(&mut body).await;
        assert!(frame.is_some());

        // Verify that absolutely nothing was logged for /events
        assert!(!logs_contain("Request completed"));
        assert!(!logs_contain("sensitive-data"));
    }

    #[tokio::test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    async fn event_publisher_routes_are_logged_without_leaking_secrets() {
        let test = v0::events::sse_tests::TestStream::start().await;
        let context = bc_event_publishing::facade::EventPublishing::start(
            test.database.client(),
            "https://unicore.test",
            bc_event_publishing::facade::Settings::system(
                bc_event_publishing::domain::event_publisher::services::KnownEventTypes::with_event_types([
                    "com.impierce.unicore.issuance.credential.issued",
                ]),
            ),
        )
        .await
        .unwrap();

        let events_state =
            Arc::new(v0::events::EventsState::from(Arc::clone(&test.stream)).with_event_publishing(Arc::new(context)));

        let app = app_with_base_path(
            ApiState {
                events_state: Some(events_state),
                ..Default::default()
            },
            Arc::new(NoActorExtractor),
            "/",
        );

        let response = tower::ServiceExt::oneshot(
            app.clone(),
            Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"name":"Secret Hook","filter":{"types":["com.impierce.unicore.issuance.credential.issued"]},"config":{"publisherType":"http","targetUrl":"https://hooks.example.org/cap/secret-path?token=secret-query","headers":{"X-Webhook-Secret":"top-secret-header"}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        // Domain command rejection (422 Unprocessable Content) must also never leak capability paths,
        // query secrets, or webhook headers via `Command rejected` / `Request rejected` logs.
        let rejected_domain = tower::ServiceExt::oneshot(
            app.clone(),
            Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"name":"Rejected Hook","filter":{"types":["com.impierce.unicore.issuance.credential.issued"]},"config":{"publisherType":"http","targetUrl":"htps://hooks.example.org/cap/rejected-secret-path?token=rejected-secret-query","headers":{"X-Webhook-Secret":"rejected-secret-header"}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(rejected_domain.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Deserialization rejection (422 Unprocessable Entity) must also never leak secrets.
        let rejected_422 = tower::ServiceExt::oneshot(
            app,
            Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"name":"Malformed Hook","filter":{"types":["com.impierce.unicore.issuance.credential.issued"]},"config":{"publisherType":"http","targetUrl":"https://hooks.example.org/cap/unprocessable-secret-path?token=unprocessable-secret-query","headers":{"X-Webhook-Secret":"unprocessable-secret-header"},"unexpectedField":true}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(rejected_422.status(), StatusCode::UNPROCESSABLE_ENTITY);

        assert!(logs_contain("Request completed"));
        assert!(logs_contain("Request rejected"));
        assert!(logs_contain("/v0/create-event-publisher"));
        for secret in [
            "secret-path",
            "secret-query",
            "top-secret-header",
            "rejected-secret-path",
            "rejected-secret-query",
            "rejected-secret-header",
            "unprocessable-secret-path",
            "unprocessable-secret-query",
            "unprocessable-secret-header",
        ] {
            assert!(!logs_contain(secret), "leaked `{secret}` in HTTP/command logs");
        }
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn requests_are_logged_once_without_headers_or_bodies() {
        let library = TestLibrary::start().await;
        let app = app_with_base_path(
            ApiState {
                library_state: Some(library.state()),
                ..Default::default()
            },
            Arc::new(NoActorExtractor),
            "/",
        );

        let response = tower::ServiceExt::oneshot(
            app,
            Request::builder()
                .uri("/public/templates")
                .header(AUTHORIZATION, "Bearer secret-token")
                .header("x-api-key", "secret-api-key")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"secret": "secret-body"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        logs_assert(|lines: &[&str]| {
            let request_lines: Vec<_> = lines.iter().filter(|line| line.contains("HTTP Request")).collect();
            match request_lines.as_slice() {
                [line]
                    if line.contains("DEBUG") && line.contains("Request completed") && line.contains("status=200") =>
                {
                    Ok(())
                }
                other => Err(format!("expected one `Request completed` line, got {other:?}")),
            }
        });
        assert!(!logs_contain("secret-token"));
        assert!(!logs_contain("secret-api-key"));
        assert!(!logs_contain("secret-body"));
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn unmatched_paths_are_not_logged() {
        let app = app_with_base_path(ApiState::default(), Arc::new(NoActorExtractor), "/");

        let response = tower::ServiceExt::oneshot(
            app,
            Request::builder()
                .uri("/v0/unknown/jane.doe@example.org")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!logs_contain("jane.doe@example.org"));
    }

    #[tokio::test]
    #[tracing_test::traced_test]
    async fn custom_routers_are_logged_like_built_in_routes() {
        #[derive(Clone)]
        struct ItemState;

        let router = with_request_logging(Router::<ItemState>::new().route(
            "/items/{item_id}",
            get(|State(ItemState)| async {
                ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                    .title("Item Error")
                    .finish()
            }),
        ))
        .with_state(ItemState);

        let response = router
            .clone()
            .oneshot(Request::builder().uri("/items/42").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(logs_contain("Request failed"));
        assert!(logs_contain("Item Error"));
        assert!(logs_contain("/items/{item_id}"));
        assert!(!logs_contain("/items/42"));

        let response = router
            .oneshot(Request::builder().uri("/items/a%00b").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    fn problem_router(status: StatusCode) -> Router {
        Router::new()
            .route(
                "/",
                get(move || async move {
                    ApiError::builder(status)
                        .title("Some Problem")
                        .type_url("https://docs.example.org/problem-details/some-problem")
                        .message("detail with personal data")
                        .finish()
                }),
            )
            .layer(middleware::from_fn(log_response))
    }

    #[test]
    fn urls_in_problem_details_are_redacted() {
        assert_eq!(
            redact_urls(
                "error sending request for url (https://wallet.example/credential_offer?credential_offer=%7B%22secret-code%22%7D): timeout"
            ),
            "error sending request for url (https://wallet.example/credential_offer?REDACTED): timeout"
        );
        assert_eq!(
            redact_urls("see nats://token@nats.example:4222/x#frag, then retry"),
            "see nats://REDACTED@nats.example:4222/x, then retry"
        );
        assert_eq!(redact_urls("no url here"), "no url here");
    }

    #[test]
    fn urls_after_non_ascii_text_are_redacted() {
        assert_eq!(
            redact_urls("failed: \u{201c}https://user:pass@host.example/x"),
            "failed: \u{201c}https://REDACTED@host.example/x"
        );
        assert_eq!(redact_urls("ü→https://h.example/?q=1"), "ü→https://h.example/?REDACTED");
    }

    #[test]
    fn unparsable_urls_are_redacted_to_their_scheme() {
        assert_eq!(
            redact_urls("see https://user:pass@host.example:99999/x#frag"),
            "see https://REDACTED"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    async fn urls_in_server_error_details_are_logged_redacted() {
        let router = Router::new()
            .route(
                "/",
                get(|| async {
                    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                        .title("Send Credential Offer Error")
                        .message("error sending request for url (https://wallet.example/credential_offer?credential_offer=secret-code)")
                        .finish()
                }),
            )
            .layer(middleware::from_fn(log_response));

        let response = router
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(logs_contain("https://wallet.example/credential_offer?REDACTED"));
        assert!(!logs_contain("secret-code"));
    }

    #[tokio::test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    async fn error_details_are_logged_in_full_when_sensitive_values_are_logged() {
        let _enabled = agent_shared::sensitive_logging::SensitiveValuesLogged::enable();
        let server_error = Router::new()
            .route(
                "/",
                get(|| async {
                    ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                        .title("Send Credential Offer Error")
                        .message("error sending request for url (https://wallet.example/credential_offer?credential_offer=secret-code)")
                        .finish()
                }),
            )
            .layer(middleware::from_fn(log_response));

        for router in [server_error, problem_router(StatusCode::CONFLICT)] {
            router
                .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
                .await
                .unwrap();
        }

        assert!(logs_contain("credential_offer=secret-code"));
        assert!(logs_contain("Request rejection detail"));
        assert!(logs_contain("detail with personal data"));
    }

    #[tokio::test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    async fn client_errors_are_logged_at_info_with_the_problem_type() {
        let response = problem_router(StatusCode::CONFLICT)
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            error::tests::into_json_value(response).await["detail"],
            json!("detail with personal data")
        );
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("Request rejected"))
                .collect::<Vec<_>>()
                .as_slice()
            {
                [line]
                    if line.contains("INFO")
                        && line.contains("status=409")
                        && line.contains("problem-details/some-problem")
                        && line.contains("Some Problem") =>
                {
                    Ok(())
                }
                other => Err(format!("expected one `Request rejected` line at INFO, got {other:?}")),
            }
        });
        assert!(!logs_contain("personal data"));
    }

    #[tokio::test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    async fn server_errors_are_logged_at_error_with_the_problem_type_and_the_detail_at_debug() {
        let response = problem_router(StatusCode::INTERNAL_SERVER_ERROR)
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("Request failed"))
                .collect::<Vec<_>>()
                .as_slice()
            {
                [line]
                    if line.contains("ERROR")
                        && line.contains("status=500")
                        && line.contains("problem-details/some-problem")
                        && !line.contains("personal data") =>
                {
                    Ok(())
                }
                other => Err(format!("expected one `Request failed` line at ERROR, got {other:?}")),
            }
        });
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|line| line.contains("personal data"))
                .collect::<Vec<_>>()
                .as_slice()
            {
                [line] if line.contains("DEBUG") && line.contains("Request failure detail") => Ok(()),
                other => Err(format!("expected the detail on one DEBUG line, got {other:?}")),
            }
        });
    }
}
