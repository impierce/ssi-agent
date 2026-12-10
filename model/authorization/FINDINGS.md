# Findings from modelling the authorization context

What came up while the `authorization` bounded context (`agent_authorization`) was written down as an ESDM model:
where the model deliberately differs from the code, where the first draft of the model was wrong, and what the as-is
behaviour turned out to be. The layout follows `model/identity/FINDINGS.md`.

- **Covered:** the aggregates `client`, `oauth2-authorization-request`, `authorization-code` and `access-token`, the
  read models `clients`, `oauth2-authorization-requests`, `authorization-codes` and `access-tokens`, their five
  queries, and the three flows of the routes that send a command after another (policies in
  `model/integration/authorization-policies.esdm.yaml`).
- **How the model is checked:** `agent_authorization/src/conformance.rs` compares names with the code, checks that
  each error variant is named by exactly one invariant, runs every scenario of the four aggregates with the `cqrs-es`
  test framework against a fake OpenID4VP presentation service, answers every read-model scenario as the services of
  the routes read the views (the consent page through `GET /auth/consent` of `agent_api_http`), validates the
  scenario data against the model's schemas, and fails on an aggregate, read model, invariant, command, event or query
  that no test runs.
- **Rule:** the model described `agent_authorization` as it is until step 2; since then it describes
  `bc-authorization` (section 8), and `agent_authorization` passes it with the known differences of
  `BEHAVIOUR-CHANGES.md`. A finding listed here is not fixed by changing the model.
- **Size:** 4 aggregates, 8 commands, 8 events, 9 invariants, 51 aggregate scenarios, 4 read models, 5 queries, 20
  read-model scenarios, no event handler, 3 policies.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the other models.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `ClientRegistered` is `registered` on `client`, `OAuth2AuthorizationRequestCreated` is `created` and `OAuth2AuthorizationRequestExpired` is `expired` on `oauth2-authorization-request`, `AuthorizationCodeCreated` is `created` on `authorization-code`, `AccessTokenIssued` is `issued` on `access-token`. Commands keep the name of their variant. |
| Aggregate names | structs `Client`, `OAuth2AuthorizationRequest`, `AuthorizationCode`, `AccessToken` | their persisted aggregate types, in kebab-case |
| Aggregate identity | the client ID; `urn:uuid:` and a UUID; a UUID; a UUID | `state, client_id`; `generated, uuid-urn`; `generated, uuid`; `generated, uuid` |
| Time inside `handle` | the clock of the machine; under `cfg(test)` of this crate, a clock fixed at 0 for the authorization code and the access token | literal Unix times in the `given` events (one far in the future, one past); `<N seconds after the time of the command>` and `<time of the command>` for the values the code computes, checked to lie between the time before and after the command |
| The OpenID4VP presentation service | `VerificationAuthorizationAdapter`, which creates and verifies authorization requests of the verification context | a fake in the tests (section 6); the model's constraints describe the adapter |
| Work of the services around a command | `PushedAuthorizationService`, `InteractiveAuthorizationService`, `OAuth2AuthorizationService`, `ConsentService`, `TokenIssuanceService` read the read models, check and generate IDs and expiries | constraints on the command; the scenarios show the aggregate alone |
| Commands sent after another in one request | `GET /auth/authorize` after consent, the follow-up at `POST /auth/par` after an OpenID4VP response, `POST /auth/token` after redemption | three policies, "as is, not a subscriber", at most once |
| Read models | a view by ID and a view of all per aggregate; the views of all are written and read by nothing | one read model per aggregate, with a query by ID; the views of all are not fed by the tests |
| Queries | no route reads a view directly; the services read them with `public_query_handler` | internal queries by ID, answered as `public_query_handler` reads them, and `get-consent-page`, answered with what `ConsentQueryService` gives the template when the route answers `200` and the error body when it answers `400` |
| Event types of EventSourcingDB | none in `agent_authorization` | `cloudevents.type` on every event, the types of `bc-authorization` (section 8) |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | the types and enum variants of `agent_authorization` | the name inventory |
| `unicore.event-type`, `unicore.aggregate-type` | events, aggregates | the names `agent_authorization` stores its events under | the name inventory |
| `unicore.event-version` | events | the version `"1"` of each event | none |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | read models, the bounded context, policies, queries | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the route | none |

Not in the model:

- the requests and responses of the routes beyond their `operation_id` and what the constraints say;
- the authorization server metadata, which the issuance context records and serves (query `get-authorization-server-metadata` of issuance);
- result shapes of the internal queries, which are outlined; the read-model features state them by example.

## 2. Where the first draft of the model was wrong

No scenario of the first draft failed against the code. The scenarios were written after reading `handle`, `apply`,
the views, the services and the handlers; the tests confirmed them. Two things changed before the first run, from
reading:

| Draft planned | Reading showed |
| --- | --- |
| Run the scenarios against the crate under test, as the other contexts do. | `handle` of `AuthorizationCode` and `AccessToken` reads a clock fixed at 0 under `cfg(test)`. The scenarios run against `::agent_authorization`, the build without `cfg(test)`, which the dev-dependency on the crate itself provides. |
| Expiries as placeholders in the `given` events. | A fixed past time and a time in 2100 hold for both builds and need no fixture; only the values the code computes are placeholders. |

The guard was proved by three changes, each reverted: renaming the event `consent-rejected` failed the scenarios that
name it ("the model has no event `consent-rejected`"), the scenario data check and the coverage check; changing the
expected `client_id` of `create-code-without-pkce` failed it ("the model expects \"unime\", the code has
\"example-client\""); removing the command `reject-consent` failed the name inventory ("command variant
`...::RejectConsent` is in the code but not in the model") and every scenario that sends it.

## 3. Findings in the as-is behaviour

### OAuth2 authorization requests

| Finding | Where | Verified |
| --- | --- | --- |
| `Expired` is no decision: granting or rejecting consent on an expired request publishes `expired` again, each time. | `OAuth2AuthorizationRequest::consent_decided` | test: `grant-consent-of-expired-request`, `reject-consent-of-expired-request` |
| A decision on a request never created publishes `expired` with an empty request ID; the services read the request first and send no command for an unknown one. | `OAuth2AuthorizationRequest::handle` | test: `grant-consent-of-unknown-request` |
| `create-oauth2-authorization-request` is not checked to be new; created again, the fields are replaced and the consent status is kept. | `apply`, the view | test: `create-request-again`, `grant-consent-of-request-created-again`, `read-request-created-again-after-rejection` |
| The OpenID4VP response is verified before the expiry is looked at, so the verification context records a verification for a request that then only expires. | `SubmitOpenId4VpResponse` | test: `submit-unverified-response-after-expiry`, `submit-verified-response-after-expiry` |
| The aggregate takes an OpenID4VP response for a pushed request that has no OpenID4VP request. The follow-up route reads only that the request exists. | `SubmitOpenId4VpResponse`, `handle_interactive_authorization_request_follow_up` | test: `submit-verified-response-to-pushed-request`; the route by reading |
| The OpenID4VP request is created with the issuer state as its `state`, the empty string without one; the verification context keeps its authorization request under that state as ID. Two interactive requests for the same offer, or two without issuer state, address the same request of the verification context. Changed by the review of the cut-over of the verification context: each interactive request has an OpenID4VP request of its own (A-B-31). | `CreateOAuth2AuthorizationRequest`, `VerificationAuthorizationAdapter` | test (until A-B-31): `create-interactive-request`, `create-interactive-request-without-issuer-state`; the adapter by reading |
| A request without `state` records the empty string, and the redirect then leaves `state` out. | `CreateOAuth2AuthorizationRequest`, `redirect_to_client` | test: `create-pushed-request-with-required-parameters-only`; the redirect by reading |
| `interaction_types_supported` must equal `urn:openid:dcp:iae:openid4vp_presentation`; OpenID4VCI 1.1 defines it as a comma-separated list, so a wallet that supports two types is refused. | `handle_interactive_authorization_request` | reading |
| The interactive flow at `/auth/par` is served whatever `enable_interactive_authorization_flow` says; the flag only changes the authorization server metadata. | `v0::authorization::router`, `agent_issuance::state` | reading |
| The consent page is shown for any request, expired or decided; the error text "Request not found or expired" of an unknown request mentions an expiry no one checks. `ConsentService` does not check the expiry either; the aggregate answers an expired request with `expired` and the user agent is sent to `/auth/authorize`, which refuses it. | `ConsentQueryService`, `ConsentService` | test: `show-consent-page-of-decided-expired-request` (until the review of the cut-over; since then the page refuses an expired request, A-B-23, `refuse-consent-page-of-expired-request`); the rest by reading |
| Only requests of `unime` are checked against a registration (TODO in the code). Pushed requests of any other client ID are recorded; such a request cannot be completed by consent, which requires a registered client. | `PushedAuthorizationService`, `ConsentService` | reading; `show-consent-page-of-unregistered-client` |
| Every consent event repeats the consent status its type implies, and every event repeats the aggregate ID. | `event.rs` | test (the event data of every scenario) |
| `InteractiveAuthorizationError::MissingRedirectUriError` is never returned. | `interactive_authorization_service.rs` | reading |

### Authorization codes

| Finding | Where | Verified |
| --- | --- | --- |
| The code verifier is always compared by its `S256` challenge; a code whose challenge method is `plain` cannot be redeemed with its verifier. Only `unime`'s requests are refused a method other than `S256`. | `RedeemAuthorizationCode` | test: `redeem-code-of-plain-code-challenge` |
| A code without challenge is redeemed with any code verifier or none. | `RedeemAuthorizationCode` | test: `redeem-code-without-pkce`, `redeem-code-without-pkce-or-code-verifier` |
| `create-authorization-code` is not checked to be new; created again, its fields are replaced and it stays redeemed. | `apply`, the view | test: `create-code-again`, `redeem-code-created-again`, `read-code-created-again-after-redemption` |
| A code never created is refused for its empty client ID; redeemed with the empty client ID and without redirect URI it publishes `redeemed` with an empty code. The token endpoint refuses an unregistered client ID first. | `RedeemAuthorizationCode` | test: `redeem-unknown-code`, `redeem-unknown-code-for-empty-client` |
| Each call of `GET /auth/authorize` for a granted request creates a new code. | `OAuth2AuthorizationService` | reading |
| `handle` reads a clock fixed at 0 under `cfg(test)`, so the tests inside the crate never run the code path of production. | `AuthorizationCode::handle`, `AccessToken::handle` | reading; the conformance tests run the other build |

### Clients and access tokens

| Finding | Where | Verified |
| --- | --- | --- |
| Registering checks nothing (TODO in the code); a client registered again is replaced. Only `unime` is ever registered, at start. | `Client::handle`, `initialize_clients` | test: `register-client-again`; the start by reading |
| Of a registration, the secret, the grant types, the token endpoint authentication method and `require_pushed_authorization_request` are read by nothing. | services of the routes | reading |
| Access tokens are issued with the fixed user ID `user_id`, no scopes and no refresh token; for a pre-authorized code with the client ID `client_id` (a documented workaround). | `TokenIssuanceService` | test: `issue-token-for-pre-authorized-code`; the service by reading |
| The token response passes on the `authorization_details` of the token request, not those of the authorization request, and without `credential_identifiers`, which OpenID4VCI 1.0 (section 6.2) requires in it. A TODO in the code names this. | `TokenIssuanceService` | reading |
| The access token is signed after its event is written; a failure of signing answers `500` with the event written. | `TokenIssuanceService` | reading |
| `MissingAccessTokenError`, an inconsistency of the read model, is answered as a client error, `400` `invalid_request`. | `IntoPublicError for TokenIssuanceError` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md` describes the context as "OAuth2, SIOP v2" with the aggregate `OAuth2AuthorizationRequest`; the crate has no SIOPv2 and four aggregates. | `CONTEXT.md` | reading |
| `docs/configuration/CONFIGURATION.md` says `token_endpoint` overrides the token endpoint; the authorization server metadata is built from the public URL and `/auth/token`, and nothing reads `token_endpoint` for it. | `agent_issuance::state`, `ServerConfig` | reading |
| The views of all four aggregates are written and read by nothing; `authorization_state` discards them. | `state.rs` | reading |
| The context publishes no integration events and handles none; the event bus passed to `authorization_state` is unused. | `state.rs` | reading |
| The claims type of the access token, `AccessTokenClaims`, is defined in the issuance context, on which this crate depends. | `agent_issuance::application::access_token_validation_service` | reading |
| The command enums deserialize untagged; `GrantConsent` and `RejectConsent` cannot be told apart that way. Nothing in production deserializes them. | `command.rs` | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model.
- **Services without `Clone`:** `CqrsAdapter` of `agent_shared::conformance` required `Clone` services; the domain
  services of the authorization request hold a boxed trait object. `CqrsAdapter::with_services` takes a function that
  makes the services per scenario; `new` keeps its signature, so the other contexts are unchanged.
- **Error variants:** the name inventory does not look at error enums. A test of this crate checks that each error
  variant is named by exactly one invariant and each invariant names one; the error enums derive
  `strum::VariantNames` for it. `ClientError` and `AccessTokenError` have no variants, and their aggregates no
  invariant.
- **Scenario data:** values that are placeholders are strings in the schema (`expires_at`, `issued_at` and the
  expiries of the access token allow a string for it).
- **Shared state of the tests:** the read-model tests build the services with the test subject of the secret manager;
  no configuration is changed. `git status` stays clean after the tests.
- **Query parameters and results** are not checked against schemas, as for the other contexts.

## 5. Event sizes and subjects

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The routes take request bodies of up
to 2 MiB (`max_request_body_bytes`), and nothing in the context limits a parameter's length.

| Event | Field | Realistic cause |
| --- | --- | --- |
| `oauth2-authorization-request` `created` | `authorization_details`, `scope`, `state`, `issuer_state`, `redirect_uri`, `code_challenge` | the wallet chooses them; a request of a client other than `unime` is not checked at all, and `authorization_details` is a list of any length with claims |
| `oauth2-authorization-request` `created` | `openid4vp_request` | the OpenID4VP request of the verification context, with its fixed DCQL query of two credentials and fourteen claims: a few KiB, not near the limit alone |
| `authorization-code` `created` | `redirect_uri`, `code_challenge`, `issuer_state` | copied from the request, so as large as the wallet sent them |
| `access-token` `issued` | `issuer_state` | copied from the code (authorization code grant), so as large as the wallet sent it; for a pre-authorized code it is the offer ID |
| `client` `registered` | all | fixed values at start; small |

How each aggregate ID is formed (EventSourcingDB allows only `A-Za-z0-9_-` in the segments of a subject):

| Aggregate | ID | Chosen by | Other characters |
| --- | --- | --- | --- |
| `client` | the client ID, `unime` | the code, `UNIME_CLIENT_ID` | none for `unime` |
| `oauth2-authorization-request` | `urn:uuid:` and a UUID v4; it is the `request_uri` of a pushed request and the `auth_session` of an interactive one | generated by the services; later requests name it, and the services read the view under the caller's string before they send a command | `:` |
| `authorization-code` | a UUID v4; the ID is the code value | generated by the services; the token endpoint sends `redeem-authorization-code` to the aggregate named by the request's `code`, any string, and the aggregate refuses one never created | none when generated; the caller's string at redemption may have any |
| `access-token` | a UUID v4; the ID is the `jti` of the token | generated by the token endpoint | none |

Values in the events that would not fit a subject, should a new implementation use them as one: request IDs (`:`),
redirect URIs, issuer states and client IDs (any string the wallet sends).

Events that nothing depends on later, as candidates to leave out of the history (nothing is removed):

- `oauth2-authorization-request` `expired`: every reader decides on `expires_at` by the clock; the `Expired` status
  changes no decision of the aggregate (it is no decision) and the authorize route refuses an expired request before it
  looks at the status.
- `access-token` `issued`: the token endpoint reads it back once, within the request that wrote it, to build the
  claims; the issuance context checks tokens by their signature and never reads it.
- The `consent_status` field of the consent events, implied by the event type.

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which build do the scenarios run against? | `::agent_authorization`, without `cfg(test)`, for all four aggregates. | The crate under test, with expiries the fixed clock of 0 yields | The model describes the production path. |
| How is time expressed? | Literal times in `given` that hold for any run before 2100; matchers that check a computed time lies between the time before and after the command. | Injecting a clock | The code has no clock to inject; no production change is allowed. |
| How is the OpenID4VP presentation service faked? | `FakeVerifier`: it creates `{"response_mode": "iae_post", "state": <state>}` for any state but `offer-without-verifier`, and verifies a response only if its `vp_token` is `example-verified-presentation`. It checks no signature, nonce or tie of the response to the request; it shows what the aggregate does with the service's answers, not what the verification context checks. | `VerificationAuthorizationAdapter` on a verification state | The adapter's verification needs a signed presentation and a stored request; the context's own tests cover it. |
| What are the read-model results? | The view as `public_query_handler` returns it to the services, and the data of the consent page. | Routes only | No route returns a view; the services shape what they read. |
| How is the consent page answered? | Through `GET /auth/consent`: on `200` the data `ConsentQueryService` gives the template, on `400` the error body. | The rendered HTML | The HTML is presentation; the status and the data are the behaviour. |
| Which actors? | `wallet` (public routes), `end-user` (consent page) and `instance` (start and the services' reads). | Roles | The routes are not authorized. |
| How are the flows of the routes modelled? | Three policies, as is, not subscribers, at most once. | Process managers | They keep no state of their own. |
| Placeholders for codes, tokens and secrets? | Obvious example values (`example-authorization-code`, `example-client-secret`, `example-access-token-id`); the code verifier and challenge are fixtures of the test. | Values that look real | Scenario data are documentation. |
| What is the state of `client` and `access-token`? | The client ID; nothing. | The whole struct | No decision reads it. |

## 7. Relations to other contexts

No context mapping: `esdm lint` warns about a mapping that no policy, event handler or read model crosses
(`orphan-context-mapping`), and these relations are calls, ports and reads of views. The model names them in constraints
and actors, as below. The one context mapping is `issuance-conforms-to-library-templates`.

What other contexts use of authorization:

| Context | Use of authorization | Where | Kind |
| --- | --- | --- | --- |
| issuance | Checks the access tokens this context signs, by signature, `iss`, `aud` and `exp`, at the credential and notification endpoints, and takes the issuer state from them; it does not read this context's read models. | `AccessTokenValidationService` | token format, shared signer |
| issuance | Advertises `/auth/authorize`, `/auth/token` and `/auth/par` in its authorization server metadata, and whether interactive authorization is required. | `agent_issuance::state` | configuration of the routes |
| application | Wires the context with `VerificationAuthorizationAdapter`, registers `unime` at start, and checks that the stored events of the four aggregates deserialize. | `agent_application::lib`, `event_verification` | wiring, start-up check |
| API | Serves the routes under `/auth`. | `agent_api_http::v0::authorization` | routes |
| holder (tests) | Until the cut-over of the holder, its tests ran this context as the authorization server of a fake issuer; `bc-holder` tests against a fake credential issuer of its own. | `agent_holder::offer::aggregate` tests (removed) | tests |

What authorization uses of other contexts:

| Context | Use by authorization | Where | Kind |
| --- | --- | --- | --- |
| issuance | The offer of a pre-authorized code and its transaction code, from the view `all_offers`; whether a public offer is active, from the view of public offers; the type `AccessTokenClaims`. The issuance model names the first two as its queries `list-offers` and `get-public-offer`, with the actor `authorization-server`. | `TokenIssuanceService` | direct reads of another context's views, shared type |
| verification | Creates the OpenID4VP request of an interactive authorization and verifies the response, as commands on the verification context's authorization request: `create-authorization-request` and `verify-authorization-response`, whose actor is `authorization-server`. | `VerificationAuthorizationAdapter` (`infrastructure/adapters/verification-authorization`) | port of this context, implemented by verification |
| secret manager | Signs access tokens with the preferred algorithm and DID method. | `AuthorizationServices::signer` | shared code |
| configuration | Public URL, preferred signing algorithm and DID method. | `agent_shared::config` | configuration |

## 8. The new implementation: `bc-authorization`

`bounded-contexts/bc-authorization` implements the authorization context a second time, on ArchitectureKit 1.0.2 and
EventSourcingDB 1.3.0, next to `agent_authorization`, which the application kept running until the cut-over (step 2
of `model/MIGRATION.md`; section 9 says how the cut-over went). The model describes it. Its behaviour is the as-is behaviour, findings of section 3 included,
but for what `BEHAVIOUR-CHANGES.md` lists; `agent_authorization` passes the model with the known differences listed
there. Both pass at commit `cb1b85b8`. What it shares with the other contexts is in the crate `eventsourcingdb`
(`infrastructure/stores/eventsourcingdb`).

- **Size:** 4 aggregates, 8 commands, 8 events, 15 invariants, 53 aggregate scenarios (two added:
  `reject-consent-of-unknown-request`, `submit-response-to-unknown-request`), 4 read models, 5 queries, 20 read-model
  scenarios.

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which subjects and event types? | One subject per instance, `/authorization/<aggregate>/<segment>` (`client`, `oauth2-authorization-request`, `authorization-code`, `access-token`); `com.impierce.unicore.authorization.<aggregate>.<event>`, annotated as `cloudevents.type` on the events of the model. | One subject per client with its requests | Each aggregate decides on its own events only; no decision spans two instances. |
| How does an ID become a segment of a subject? | `subjects::segment`: a name-based UUID (version 8, from SHA-256, as RFC 9562 describes it) of the namespace `unicore/authorization/subject-segment/v1`, the name of the aggregate and the ID, each part hashed after its length in bytes (eight bytes, big-endian). Every string has a segment of 36 characters, the empty one and one longer than a subject may be included; the same ID always has the same one. The IDs clients see and the data of the events are unchanged: the `urn:uuid:` ID of a request (its `request_uri` and `auth_session`), the code value, the `jti` of a token, the client ID. Golden values: `a_segment_is_fixed_per_aggregate_and_id` (for example `unime` → `c2bd6798-4a09-8ace-b2a7-c30251968ee4`, the request `urn:uuid:3f2c1d6e-8a4b-4c3d-9e2f-1a2b3c4d5e6f` → `4e23d81e-551d-85a6-ad84-7449246e60e1`, the code `example-authorization-code` → `1aad2b81-f0fd-86f0-8f69-56e985f4520d`, the empty code → `cc93d894-48e2-8aff-b677-8d231db65753`). | (b) The ID as the segment where it is one, escaped otherwise (each character outside `A-Za-z0-9_-` as `_` and its code point); reversible, but a request ID (`urn:uuid:...`) is never a segment as it is, the length of a caller's string is not bounded, so a long one has no subject, and the segment carries the ID itself. (c) A random segment with a record from ID to segment, which needs a second write and a lookup before every command. | Total for every string a caller sends, fixed length, no lookup, the ID is not repeated in the subject; the same construction as key management's key ID. Changing it needs a new namespace. |
| How is existence checked? | By the deciders from the events of the subject, with "state as read" on every command. A creation is refused on a subject that has one (`AlreadyCreated`, `AlreadyRegistered`, `AlreadyIssued`), every other command on a subject without one (`NotFound`), first among the refusals (A-B-1 to A-B-6). | `on_pristine_subject`; reading the read model | As in the other contexts; the read model lags, and a refusal names the error the model names. |
| Are clients and tokens created once, too? | Yes (A-B-5, A-B-6): a second registration of a client and a second record of a token are refused. The start registers a client only if its events hold none, and counts a refusal or a conflict as registered. | Keep replacing them | One rule for every aggregate; the routes never send either twice. Nothing else of a registration is checked (the TODO is kept). |
| Where are the calls outside? | Gathered by the facade before the decision: the time, the OpenID4VP request of an interactive request, the offers of the issuance context, the signed access token. The verification of an OpenID4VP response stays inside the decider of `submit-openid4vp-response`, as `bc-holder` keeps its calls. | Every call in the facade | The refusals of a submission come in the order existence, decided, verified, expired (scenarios `submit-response-after-consent`, `submit-unverified-response-after-expiry`, `submit-response-to-unknown-request`): asking the verification context before the decision would ask it for decided and unknown requests too. |
| Where does the time come from? | From the clock of the facade's settings (`Settings::clock`). The deciders that compare a time read it when they decide (`grant-consent`, `reject-consent`, `redeem-authorization-code`, and `submit-openid4vp-response` once the verification has answered); the commands that record a time carry it (`expires_at` of a request, `now` of a code, `issued_at` of a token). The scenarios pass the clock of the machine, the database tests a `ManualClock`. Until the review of the cut-over, the facade passed the time with every command (A-B-16). | Pass the time with every command | The old aggregates read the clock inside the decision; a submission verified across the expiry must record `expired`, as before. The clock is a service of the decider, so a test sets it and the decisions stay repeatable. |
| In which order is the token signed and written? | Signed first, with the values the event will hold, then written (A-B-7). A failure of signing writes nothing; the code stays redeemed, as before. | Write, then sign | A token record without a token is a record of nothing handed out. |
| What do use cases decide on before their command? | The request and the code from the events of their subjects; the client of a request from the `clients` read model (it is registered at start, before the routes serve); the consent page from the read models. | The read models, as `agent_authorization` reads its views | The read model lags; requests and codes are written by one request and used by the next, possibly on another instance. |
| How do the use cases answer? | From the events they wrote: the request URI or `auth_session` and the OpenID4VP request of `created`, the code of `created`, an `expired` of a submission, the token's record of `issued` (checked against what was signed). Then a command on a client or a request waits up to 5 seconds for its read model; one on a code or a token waits for nothing, since no instance keeps their read models (A-B-24). | The read models | As in the other contexts. |
| Which ports? | `OpenId4VpPresentationService` (moved, unchanged; the adapter of the verification context implements it); `Offers` (the offer of a pre-authorized code with its transaction code, the record of a public offer), implemented over the issuance context's queries in the composition root at the cut-over; `TokenSigner` (`signing::ConfiguredSigner` over the signer of the instance and the configuration, read when a token is signed). The claims are `values::AccessTokenClaims`, of the same form as the issuance context's type, which issuance keeps for validation. | Depend on `agent_issuance` for its views and claims type | The context reads no other context's views; issuance stays on `cqrs-es`. |
| Which error types? | The refusals of the deciders in `error.rs`, with the variants and messages of `agent_authorization` and the new ones; the failures of the use cases in `failures.rs`, the enums of the services of `agent_authorization` with their variants and messages, plus `TooLarge` (pushed and interactive requests) and `Store`. `MissingAccessTokenError` is gone (A-B-14). | One error type for the facade | The routes map each failure as before; the new variants map to what the route answers a failure of the store with. |
| How are the event schemas written? | `schemas.json`, the data schemas of the model's events; a test compares them. The times allow strings, as the model's schemas do for the placeholders of the scenarios. | The `Event` derive | The values belong to `oid4vci` and `url`. |
| May a command be retried after a conflict? | No. | Retries | A retried decision could decide on a request or code another request has changed. |

### Per command

| Command | Decision | Gathered before, or called inside | Why |
| --- | --- | --- | --- |
| `register-client` | pure | nothing; the start asks the checker before | Nothing outside is asked. |
| `create-oauth2-authorization-request` | pure, on what was gathered | the facade asks the OpenID4VP presentation service for the OpenID4VP request of an interactive request, then decides on its answer (`openid4vp-request-created`) | No refusal of the decision comes before the call in any scenario; the new ID is never created already. |
| `grant-consent`, `reject-consent` | pure | the time | |
| `submit-openid4vp-response` | call inside | the decider asks the OpenID4VP presentation service to verify the response after checking existence and the consent status, before the expiry | The order of the refusals depends on the call. |
| `create-authorization-code` | pure | the time | |
| `redeem-authorization-code` | pure | the time; the PKCE comparison is a function of the command and the state | |
| `issue-access-token` | pure | the time, the offers of the issuance context (pre-authorized code, transaction code, public offer) and the signed token | Every input is known before the decision, and none depends on its outcome. |

### What a failing step leaves behind

| Use case | Steps | Left behind when a step fails |
| --- | --- | --- |
| `push_authorization_request` | check `unime` against the `clients` read model; decide; write | Nothing is written on any refusal. |
| `interactive_authorization_request` | check the interaction type and `unime`; ask the verification context for the OpenID4VP request; decide; write | The verification context keeps the OpenID4VP request it created when the decision refuses the request (too large); a failure of the verification context writes nothing. |
| `interactive_authorization_follow_up` | read the request's events; decide, verifying inside; write; check the expiry; create a code | A response not verified writes nothing; the verification context keeps what it recorded. A code that cannot be created leaves the request granted, and a further follow-up is refused, as before. |
| `authorize` | read the request's events; check; create a code | A code that cannot be created sends the user agent to the client with `error=server_error`, as before. |
| `decide_consent` | read the request's events and the client; decide; write | Nothing on any refusal. |
| `issue_token` | read the client; redeem (decide, write); read the code's issuer state; ask the issuance context; sign; decide; write | Any failure after the redemption leaves the code redeemed, as before; a failure of the issuance context or of signing writes no token. |
| `register_client_unless_registered` | read the client's events; ask the checker; decide; write | A refused question writes nothing. |

### Event sizes and member order

The events a wallet can make large are `oauth2-authorization-request` `created` (its parameters: `state`, `scope`,
`authorization_details`, `issuer_state`, `redirect_uri`, `code_challenge`, for a client other than `unime` without any
check), and, copied from it, `authorization-code` `created` and `access-token` `issued`; a code or token cannot outgrow
the request it comes from. Each aggregate refuses an event of more than 64 KiB with its own `TooLarge`, which the
pushed and interactive requests answer as a refusal of the request, and the others as a failure of the server (database
test `refuses_events_too_large_before_anything_is_written`).

EventSourcingDB keeps the members of objects in lexicographic order. The OpenID4VP request of an interactive request
(`openid4vp_request`), an object, comes back so in the answer to the interactive request; the objects of
`authorization_details` likewise, in the consent page and the read model. Their meaning does not depend on the order;
nothing signs or hashes them. Arrays keep their order.

### Workarounds and wishes

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The registration at start reads the events of the client's subject themselves, besides its state. | `facade.rs` (`wait_for_registration`) | `Store::load` gives the state, not the events or the ID of the last one, which the wait for the `clients` read model needs. Until the review of the cut-over this row said that `Store::load` hands out no state outside a command, and the facade folded every state by hand; that was wrong, ArchitectureKit 1.0.2 has `Store::load`, which the facade now uses. | A load that returns the ID of the last event with the state. |
| Hand-written `Event` and `Schema` implementations, the event type prefix repeated. | `schemas.rs`, `schemas.json` | As in the other contexts. | An event type prefix on the `Events` enum and a schema for a foreign type at its use site. |
| The log lines of executing a command take the last segment of the subject as aggregate ID. | `eventsourcingdb::execute` | It has no other ID; here that is the segment, not the ID. | None needed. |

### What is verified

| Test | Verified |
| --- | --- |
| `bc-authorization` conformance (no database) | The 53 aggregate scenarios against the deciders (the OpenID4VP presentation service a fake, asked as the facade asks it), the 20 read-model scenarios against the projections and queries (the consent page with its data, and the error of its `400`), event types and commands against the model, `schemas.json` and the registered schemas equal to the model's, the scenario data against both, each error variant named by one invariant (`TooLarge` by the description of its aggregate), coverage, the entries with scenarios of `BEHAVIOUR-CHANGES.md`. |
| `agent_authorization` conformance | The same scenarios against `agent_authorization`, with the 9 known differences of A-B-1 to A-B-6, and that list against the file. |
| Unit tests of `bc-authorization` | The segment of a subject: golden values per aggregate and form of ID, every string a subject, aggregates and IDs told apart. |
| Database tests (EventSourcingDB 1.3.0 binary), `eventsourcingdb_tests.rs` | The authorization code flow with consent, the interactive flow and the pre-authorized flow, with subject, type and source of every written event, and no code or request ID in a subject; the client registered once by two instances starting at the same time, and the registration authorized before anything is written; two redemptions of one code redeem it once and issue one token, and two decisions on one request record one, both held at the clock their deciders read until both have read their state; a response verified across the expiry records `expired`; a start that finds the client registered waits for its read model; expired requests taken out of the requests read model, also at a rebuild; a response verified while another grants consent conflicts (held at a gate of the fake); the read models rebuilt on a new start; events too large refused before anything is written, per aggregate; the verification context asked only where the decision needs it; the offers asked, then the signer, then the write, with every refusal of the token endpoint; a failing signer writes no token; expiries by a clock the test moves; any string a caller sends as an ID refused as unknown; no code, request ID, token or `state` in a log line of the crate, of `eventsourcingdb` or of `architecturekit`. |

The fakes (`test_utils`): `FakeVerifier` creates `{"response_mode": "iae_post", "state": <state>}` for any state but
`offer-without-verifier`, verifies a response only if its `vp_token` is `example-verified-presentation`, records every
call, and holds a verification at a gate; it checks no signature, nonce or tie of the response to the request.
`FakeOffers` answers the offers and public offers a test sets, records every call, and fails on request. `FakeSigner`
signs nothing: its token carries the claims in plain text, which the tests read back; it records the claims asked for
and fails on request. They check what the context asks outside, in which order, and what is written when a step fails;
not the behaviour of the verification and issuance contexts or of the secret manager, which their own tests check.

Not verified: the facade behind the routes and the issuance context's use of its tokens (the cut-over); several
instances on one database beyond the start; a database restart while projections run; an unknown outcome of a write.

### Kept as it was

The findings of section 3 that are design questions or protocol matters are kept, not decided: the comparison of the
code verifier by its `S256` challenge whatever the method; which requests are checked against a registration (only
those of `unime`); what of a registration is read; that each call of `GET /auth/authorize` for a granted request
creates a new code; the lifetimes (an hour for requests and tokens, ten minutes for codes); that `expired` is no
decision and is published again on each further decision; what the consent page shows and that it does not look at
the expiry or the consent status; the interaction type compared as a whole string; the OpenID4VP request created with
the issuer state as its `state` (until A-B-31); the fixed user ID, the placeholder client ID of pre-authorized codes, no scopes and no
refresh tokens; the `authorization_details` of the token request passed on; `MissingRedirectUriError` never returned;
any failure of a redemption answered as `invalid_grant`; the log line `Using placeholder client_id` at `warn`.

## 9. Cut-over

Step 3 of `model/MIGRATION.md`: the routes under `/auth` and the consent page in `agent_api_http` call
`bc_authorization::facade::Authorization` through `AuthorizationState` (`agent_api_http/src/v0/authorization/state.rs`);
the application starts the context on EventSourcingDB and registers `unime` (`agent_application/src/authorization.rs`);
the token endpoint reads the issuance context through the port `Offers`, implemented by the new adapter crate
`issuance-authorization` over issuance's views; the verification context is reached through the port
`OpenId4VpPresentationService`, implemented by `verification-authorization` as before; `agent_authorization` (the
`cqrs-es` aggregates, command handlers, views, services and its conformance tests) is deleted. The last commit at which
both implementations passed is `cb1b85b8`; the `beta` branch is the reference for the behaviour before. What a wallet,
client or operator observes differently is in `BEHAVIOUR-CHANGES.md`, section "Cut-over".

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Were the error responses of the routes kept? | Yes: a test written against `agent_authorization` before the handlers changed pins the status code and body of every refusal the routes can be brought to make (`protocol_errors.rs`, 22 cases), and passes unchanged; the error enums of the facade carry the variants and messages of the services, so `error.rs` maps them as before. | Map anew | The responses are part of the protocol. |
| How do the new failures map? | A request too large: `400` `invalid_request` at `POST /auth/par` (A-B-17); a store failure: `500` (`Internal`/`Store`), or the redirect with `error=server_error` where the route answers so today; a conflict: as the route answers a refusal of the same command (A-B-18). | `413` | The routes are protocol routes: a wallet expects the error codes of OAuth 2.0, and `invalid_request` is the code for a malformed request. |
| Where do the routes' types go? | `AuthorizationState` in `agent_api_http`, holding the facade; the router takes it alone, since the token endpoint no longer needs the issuance state. `GetConsentQuery`, `ConsentPageViewModel`, `AuthorizationRedirect` and the constants of `unime` are in `bc-authorization`. | Keep the issuance state in the router | The facade holds the port of the offers. |
| How does the token endpoint read issuance? | Through `Offers`, implemented by `issuance-authorization::IssuanceOffers` over the views `all_offers` and the public offers, as the token endpoint read them. The claims type is the context's own; issuance keeps validating with `AccessTokenClaims` of its own, unchanged. | A dependency of `bc-authorization` on `agent_issuance` | Issuance stays on `cqrs-es`; the dependency would carry it into the new crate. |
| How are tokens signed? | `signing::ConfiguredSigner` over the subject of the instance, with the preferred algorithm, DID method and public URL of the configuration, read when a token is signed, as before. | Read the configuration at start | Tests and deployments that change the configuration keep their behaviour. |
| What becomes of the stored events of `agent_authorization`? | They stay in the event store, unread; the verification of persisted events accepts `client`, `oauth2_authorization_request`, `authorization_code` and `access_token` unread (`retired`). | Carry them over | By decision of the team for every context; requests and codes live an hour and ten minutes, tokens are checked by their signature (A-B-19). |
| When does the context start? | After the holder context and before the identity context, on the configured EventSourcingDB, once the issuance and verification states it reads exist. | With the contexts on the event store | It needs no event store any more. |
| What do the model's annotations name? | `unicore.rust-type`, `unicore.rust-views`, `unicore.rust-fn` and `unicore.crate` name `bc-authorization`; `unicore.event-type` and `unicore.event-version` are removed; `unicore.aggregate-type` stays, as the retired aggregate types. | Keep the names of `agent_authorization` | As for the other contexts. |
| Which tests need a database? | All database tests of `bc-authorization`, the routes in `agent_api_http` (one database per test, `authorization::tests::authorization_app`), the read-model scenarios through the context behind the routes (`agent_api_http/tests/authorization.rs`) and the application tests run in every test run; `docker-tests` of `bc-authorization` keeps `runs_on_a_database_in_a_container`. | Behind `docker-tests` | As decided for the other contexts. |

### Workarounds and findings

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The queries by ID of requests, codes and tokens have no route and no production caller; the facade answers them under the feature `test_utils` only, for the read-model scenarios, those of codes and tokens by projecting the events of one subject (A-B-24). | `facade.rs` | The use cases read requests and codes from their events. | Routes for them, if one is wanted. |
| The tests of the routes of other contexts that need an access token (credential, notification, token status list, reissuance) get it from the routes of the authorization context on a database of their own, signed by the test subject the issuance context checks it against. | `agent_api_http` | They need a real token, as before. | None needed. |
| `agent_shared::conformance` is used by no crate of the contexts on EventSourcingDB. | `agent_shared` | The contexts still on `cqrs-es` use it. | Their cut-overs. |
| `CONTEXT.md` named the context "OAuth2, SIOP v2" with one aggregate (finding of section 3). Resolved: it names `bc-authorization` with its four aggregates. | `CONTEXT.md` | The crate moved. | Done. |
| The TODOs `Move this to agent_authorization` in `agent_issuance` (`state.rs`, `server_config/command.rs`) name the removed crate. | `agent_issuance` | Kept unchanged. | A decision of the team. |

### Ported tests

The tests of `agent_authorization` that the cut-over deleted, gone through one by one, and those of the other crates
that used it. Each is (a) covered by a scenario of the model or a test of `bc-authorization`, (b) ported, or (c) no
longer applicable.

| Group of tests | Tests | (a) covered | (b) ported | (c) not applicable | Covered by, ported to, or why not applicable |
| --- | --- | --- | --- | --- | --- |
| `client/aggregate.rs` | 1 | 1 | 0 | 0 | `register-client`, `register-confidential-client` |
| `access_token/aggregate.rs` | 1 | 1 | 0 | 0 | `issue-token-with-scopes-and-refresh-token` |
| `authorization_code/aggregate.rs` | 8 | 8 | 0 | 0 | `create-code`, `redeem-code`, `redeem-code-twice`, `redeem-expired-code`, `redeem-code-of-other-client`, `redeem-code-with-other-redirect-uri`, `redeem-code-without-code-verifier`, `redeem-code-with-other-code-verifier` |
| `oauth2_authorization_request/aggregate.rs` | 7 | 7 | 0 | 0 | `create-pushed-request`, `grant-consent`, `reject-consent`, the decided ones (`grant-consent-twice`, `grant-consent-after-rejection`, `reject-consent-after-grant`, `reject-consent-twice`, `submit-response-after-consent`, `submit-response-after-rejection`), `grant-consent-of-expired-request` and `reject-consent-of-expired-request`, `submit-verified-response` and `submit-verified-response-after-expiry`, `submit-unverified-response` |
| `application/oauth2_authorization_service.rs` | 1 | 0 | 1 | 0 | `redirect_parameters_are_encoded_and_keep_the_query` in `facade.rs`, unchanged |
| `conformance.rs` | 15 | 10 | 4 | 1 | the tests of `bc-authorization/src/conformance.rs` (coverage, scenario data, the four name inventories as `names_are_those_of_the_model` and `every_refusal_is_named_by_one_invariant`, the four aggregates' features); the four read-model tests through the context behind the routes in `agent_api_http/tests/authorization.rs`, the consent page through `GET /auth/consent`. (c): `known_differences_are_documented` compared `agent_authorization` with the model. |
| **`agent_authorization`, all** | **33** | **27** | **5** | **1** | |
| `agent_api_http` `v0/authorization/mod.rs` | 1 (5 cases) | 0 | 1 | 0 | the same requests, on the facade with a database of its own |
| `agent_api_http` `v0/authorization/error.rs` | 4 | 0 | 4 | 0 | the same mappings, on the error enums of `bc-authorization`, with `TooLarge` and `Store`; `MissingAccessTokenError` is gone (A-B-14) |
| `agent_api_http` `par.rs`, `authorize.rs`, `token.rs` | 6 + 4 + 3 | 0 | 13 | 0 | the same requests and assertions, on the facade with a database per test; the interactive tests with the adapter of the verification context; `test_interactive_authorization_request_flow` stays ignored, as before |
| `agent_api_http` issuance tests that get a token (`credential.rs`, `notification.rs`, `token_status_list.rs`, `reissuance.rs`) | 6 | 0 | 6 | 0 | their tokens from the routes on `bc-authorization` (`authorization_app`) |
| `agent_application` `event_verification.rs` | 1 | 0 | 1 | 0 | the authorization types retired (`retired_authorization_events_are_accepted_unread`, new; no test since the removal of the event store, with which the check went, `model/BEHAVIOUR-CHANGES.md`, B-36) |

The four `README.md` files of the aggregates of `agent_authorization`, which listed the fields of each, are not moved:
the model describes them.

Unrecorded differences found by the ported tests: none.

New tests at the cut-over: `the_protocol_routes_answer_their_errors_as_before` (written against `agent_authorization`
first), `retired_authorization_events_are_accepted_unread`, the read-model scenarios through the context behind the
routes. `retired_authorization_events_are_accepted_unread` is gone, with the check of the event store
(`model/BEHAVIOUR-CHANGES.md`, B-36).

Verified: `cargo test --workspace` with the binary of EventSourcingDB 1.3.0; clippy of the workspace; the OpenAPI
documents regenerated (one change: the description of the `400` of `POST /auth/par` names a request too large to be
kept); the authorization code flow with consent, the pre-authorized code flow and the interactive flow through the
routes, and credentials issued with the tokens of the new context.

Not verified:

- the container path of the database tests, and the restart flow of the application with the event stores Postgres and
  MongoDB (Docker only, not available where this was written);
- several instances on one EventSourcingDB behind one load balancer, where a request is pushed on one instance and
  followed on another: requests and codes are read from their events, so this is expected to work, but the clients
  come from each instance's read model, which is filled at its start;
- a wallet in a flow at the moment of an update; it follows from A-B-19.

### Review of the cut-over

Step 4 of `model/MIGRATION.md`: the findings of an independent review of the cut-over, each checked against the code
before it was acted on; all were confirmed. What changed is listed per item in `BEHAVIOUR-CHANGES.md`, section "Review
of the cut-over".

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| What do the read models hold, and what bounds them? | `clients`: every registered client, only `unime` at start. `oauth2-authorization-requests`: the requests whose expiry has not passed by the time of the latest event it applied, its own events included (A-B-23). `authorization-codes` and `access-tokens`: not kept by a running instance (A-B-24). | Keep every request, code and token until a restart | Every pushed request, an event of up to 64 KiB, stayed in memory on every instance; codes and tokens were kept although no use case reads them. |
| Do `authorization-codes` and `access-tokens` stay in the model? | Yes, with their queries `get-authorization-code-by-id` and `get-access-token-by-id`, which have no route; the facade answers them for tests by the projection over the events of one subject, and the model says that no running instance keeps them. | Take them and their queries out of the model, the tests reading codes and tokens from events | The events `authorization-code` `created` and `access-token` `issued` would have no consumer, which `esdm lint` warns about and which cannot be silenced; the read-model scenarios state what the events of a code and a token say. |
| By which time is a request taken out? | By the time `EventSourcingDB` gave the event the projection applies (`Envelope::time` of ArchitectureKit), compared with the `expires_at` the request carries: a request is taken out by the first event of a request applied after its expiry, so a rebuild keeps the same requests. Nothing is missing upstream for it. | A wall clock in the projection; a timer | A wall clock makes a rebuild keep other requests than the run before; a timer is state outside the events. |
| How does the consent page treat an expired request? | It refuses it as unknown by the clock of the instance, whether the read model still has it or not (A-B-23). | Show it while the read model has it | Whether it is shown would depend on whether another request was pushed since. |

#### Review of the cut-over of the verification context

The review of the verification context's cut-over changed how an interactive request reaches the verification
context (A-B-31).

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Under which `state` is the OpenID4VP request of an interactive request created? | A UUID the facade generates for each interactive request, recorded in `created` as `presentation_request_state`; the follow-up is taken only with a response of that `state`, checked by the decider before the verification context is asked. | (a) The issuer state, or the empty string without one, as before. (b) Key the request of the verification context by the `auth_session` and keep the issuer state as its `state`. | (a) shares one request and nonce among the interactive requests of one issuer state and among all without one. (b) The `state` of a verification request is part of the IDs of its integration events, which subscribers receive; a request keyed apart from its `state` would need a second ID there. |
| Who refuses a SIOPv2 response? | The adapter, before the verification context is asked; the verification facade offers `verify_openid4vp_response`, which takes an OpenID4VP response only. | The verification context, by the kind of the request | The interactive flow presents credentials; the port is for OpenID4VP. |
| How are the failures of creating the OpenID4VP request told apart? | The port answers `PresentationRequestError`: `TooLarge` refuses the request as too large (`400` `invalid_request`), `Conflict` is answered `503` `persistence#aggregate-conflict` without a command (`InteractiveAuthorizationError::Conflict`), anything else refuses it as before (`500`). | Every failure a `500` | The two are answers the routes give elsewhere. |

What remains unbounded: the events themselves, which are never deleted, and with them the time a start takes, which
reads every event of clients and requests ever written to rebuild the read models; and the `clients` read model, by
the number of registrations, one in practice. The instance's clock decides whether a request can be used, and the time
of the database whether the read model keeps it: where the clock of the database runs ahead of that of an instance by
some seconds, the consent page refuses a request up to that many seconds before `GET /auth/authorize` does.
