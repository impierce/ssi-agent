# Findings from modelling the authorization context

What came up while the `authorization` bounded context (`agent_authorization`) was written down as an ESDM model:
what is left out and why, where the model deliberately differs from the code, and what the as-is behaviour turned out
to be.

- **Covered:** the aggregates `client`, `oauth2-authorization-request`, `authorization-code` and `access-token`, the
  read models `clients`, `oauth2-authorization-requests`, `authorization-codes` and `access-tokens`, their five
  queries, the three flows of the routes that send a command after another (policies in
  `model/integration/authorization-policies.esdm.yaml`), one value object (`consent-status`) and two domain services
  (`openid4vp-presentation`, `token-issuance`).
- **Checked by running:** names of commands and events, one invariant per error variant, every scenario of the four
  aggregates against a fake OpenID4VP presentation service, every read-model scenario, and scenario data against the
  schemas, with a test harness in a scratch checkout of `beta` (not part of this repository; see `model/README.md`).
- **Checked by reading:** constraints, policies, the value object, domain services, actors.
- **Rule:** the model describes `agent_authorization` as it is. A finding listed here is not fixed by changing the
  model.
- **Size:** 4 aggregates, 8 commands, 8 events, 9 invariants, 50 aggregate scenarios, 4 read models, 5 queries, 20
  read-model scenarios, 3 policies, 1 value object, 2 domain services, no event handler, no entity.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `ClientRegistered` is `registered`, `OAuth2AuthorizationRequestCreated` is `created` and `...Expired` is `expired`, `AuthorizationCodeCreated` is `created`, `AccessTokenIssued` is `issued`. Commands keep the name of their variant. |
| Aggregate identity | the client ID; `urn:uuid:` and a UUID; a UUID; a UUID | `state, client_id`; `generated, uuid-urn`; `generated, uuid`; `generated, uuid` |
| Time inside `handle` | the clock of the machine; under `cfg(test)` of this crate, a clock fixed at 0 for the authorization code and access token | literal Unix times in the `given` events; `<N seconds after the time of the command>` and `<time of the command>` for computed values, checked to lie between the time before and after the command |
| The OpenID4VP presentation service | `VerificationAuthorizationAdapter`, which creates and verifies authorization requests of the verification context | the domain service `openid4vp-presentation` (a port); a fake drives the tests (section 5) |
| Work of the services around a command | `PushedAuthorizationService`, `InteractiveAuthorizationService`, `OAuth2AuthorizationService`, `ConsentService`, `TokenIssuanceService` read the read models, check and generate IDs and expiries | constraints on the command; the scenarios show the aggregate alone |
| Commands sent after another in one request | `GET /auth/authorize` after consent, the follow-up at `POST /auth/par` after an OpenID4VP response, `POST /auth/token` after redemption | three policies, "as is, not a subscriber", at most once |
| Read models | a view by ID and a view of all per aggregate; the views of all are written and read by nothing | one read model per aggregate, with a query by ID; the views of all are not fed by the tests |
| Queries | no route reads a view directly; the services read them with `public_query_handler` | internal queries by ID, and `get-consent-page` answered with what `ConsentQueryService` gives the template on `200` and the error body on `400` |

Not in the model:

- the requests and responses of the routes beyond their `operation_id` and what the constraints say;
- the authorization server metadata, which the issuance context records and serves;
- result shapes of the internal queries, which are outlined; the read-model features state them by example.

## 2. Findings in the as-is behaviour

### OAuth2 authorization requests

| Finding | Where | Verified |
| --- | --- | --- |
| `Expired` is no decision: granting or rejecting consent on an expired request publishes `expired` again, each time. | `OAuth2AuthorizationRequest::consent_decided` | test: `grant-consent-of-expired-request` |
| A decision on a request never created publishes `expired` with an empty request ID; the services read the request first and send no command for an unknown one. | `OAuth2AuthorizationRequest::handle` | test: `grant-consent-of-unknown-request` |
| `create-oauth2-authorization-request` is not checked to be new; created again, the fields are replaced and the consent status is kept. | `apply`, the view | test: `create-request-again`, `grant-consent-of-request-created-again` |
| The OpenID4VP response is verified before the expiry is looked at, so the verification context records a verification for a request that then only expires. | `SubmitOpenId4VpResponse` | test: `submit-unverified-response-after-expiry`, `submit-verified-response-after-expiry` |
| A request without `state` records the empty string, and the redirect then leaves `state` out. | `CreateOAuth2AuthorizationRequest`, `redirect_to_client` | test: `create-pushed-request-with-required-parameters-only` |
| `interaction_types_supported` must equal `urn:openid:dcp:iae:openid4vp_presentation`; OpenID4VCI 1.1 defines it as a comma-separated list, so a wallet that supports two types is refused. | `handle_interactive_authorization_request` | reading |
| The consent page is shown for any request, expired or decided; the error text "Request not found or expired" of an unknown request mentions an expiry no one checks. The aggregate answers an expired request with `expired` and the user agent is sent to `/auth/authorize`, which refuses it. | `ConsentQueryService`, `ConsentService` | test: `show-consent-page-of-decided-expired-request`; rest by reading |
| Only requests of `unime` are checked against a registration (TODO in the code). For `unime`, since #584, both a supported `code_challenge_method` and the `code_challenge` itself must be present. Pushed requests of any other client ID are recorded but cannot be completed by consent, which requires a registered client. | `PushedAuthorizationService`, `InteractiveAuthorizationService`, `ConsentService` | reading; `show-consent-page-of-unregistered-client` |
| `InteractiveAuthorizationError::MissingRedirectUriError` is never returned. | `interactive_authorization_service.rs` | reading |

### Authorization codes

| Finding | Where | Verified |
| --- | --- | --- |
| The code verifier is always compared by its `S256` challenge; a code whose challenge method is `plain` cannot be redeemed with its verifier. Only `unime`'s requests are refused a method other than `S256`. | `RedeemAuthorizationCode` | test: `redeem-code-of-plain-code-challenge` |
| `create-authorization-code` is not checked to be new; created again, its fields are replaced and it stays redeemed. | `apply`, the view | test: `create-code-again`, `redeem-code-created-again` |
| A code never created is refused for its empty client ID; redeemed with the empty client ID and without redirect URI it publishes `redeemed` with an empty code. The token endpoint refuses an unregistered client ID first. | `RedeemAuthorizationCode` | test: `redeem-unknown-code` |
| Each call of `GET /auth/authorize` for a granted request creates a new code. | `OAuth2AuthorizationService` | reading |

### Clients and access tokens

| Finding | Where | Verified |
| --- | --- | --- |
| Registering checks nothing (TODO in the code); a client registered again is replaced. Only `unime` is ever registered, at start. | `Client::handle`, `initialize_clients` | test: `register-client-again`; start by reading |
| Of a registration, the secret, the grant types, the token endpoint authentication method and `require_pushed_authorization_request` are read by nothing. | services of the routes | reading |
| Access tokens are issued with the fixed user ID `user_id`, no scopes and no refresh token; for a pre-authorized code with the client ID `client_id` (a documented workaround). | `TokenIssuanceService` | test: `issue-token-for-pre-authorized-code`; service by reading |
| The token response passes on the `authorization_details` of the token request, not those of the authorization request, and without `credential_identifiers`, which OpenID4VCI 1.0 (section 6.2) requires in it. A TODO names this. | `TokenIssuanceService` | reading |
| The access token is signed after its event is written; a failure of signing answers `500` with the event written. | `TokenIssuanceService` | reading |
| Any failure of redeeming, a storage failure included, and an inconsistency of the read model (`MissingAccessTokenError`) are answered as a client error, `400` `invalid_grant` / `invalid_request`. | `IntoPublicError for TokenIssuanceError` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md:23` describes the context as "OAuth2, SIOP v2" with the aggregate `OAuth2AuthorizationRequest`; the crate has no SIOPv2 and four aggregates. | `CONTEXT.md` | reading |
| `docs/configuration/CONFIGURATION.md:137` says `token_endpoint` overrides the token endpoint; the metadata is built from the public URL and `/auth/token`, and nothing reads `token_endpoint` for it. | `agent_issuance/src/state.rs:278`, `agent_shared/src/config/mod.rs:143` | reading |
| The views of all four aggregates are written and read by nothing; `authorization_state` discards them. | `state.rs` | reading |
| The context publishes no integration events and handles none; the event bus passed to `authorization_state` is unused. | `state.rs` | reading |
| The claims type of the access token, `AccessTokenClaims`, is defined in the issuance context, on which this crate depends. | `agent_issuance::application::access_token_validation_service` | reading |
| The command enums deserialize untagged; `GrantConsent` and `RejectConsent` cannot be told apart that way. Nothing in production deserializes them. | `command.rs` | reading |

## 3. Build under test

`handle` of `AuthorizationCode` and `AccessToken` reads a clock fixed at 0 under `cfg(test)`, so the unit tests of the
crate never run the production path. The scenarios were run against the crate built without `cfg(test)`.

## 4. Decisions made while modelling

| Question | Decision | Why |
| --- | --- | --- |
| Which build do the scenarios run against? | `::agent_authorization`, without `cfg(test)`, for all four aggregates. | The model describes the production path; the code has no clock to inject and no production change is allowed. |
| How is time expressed? | Literal times in `given` that hold for any run before 2100; matchers that check a computed time lies between the time before and after the command. | No clock to inject. |
| How is the OpenID4VP presentation service faked? | A fake that creates `{"response_mode": "iae_post", "state": <state>}` for any state but `offer-without-verifier`, and verifies a response only if its `vp_token` is `example-verified-presentation`. It shows what the aggregate does with the service's answers, not what the verification context checks. | The adapter's verification needs a signed presentation and a stored request; the verification context's own tests cover it. |
| How is the consent page answered? | Through `GET /auth/consent`: on `200` the data `ConsentQueryService` gives the template, on `400` the error body. | The HTML is presentation; the status and the data are the behaviour. |
| Which actors? | `wallet` (public routes), `end-user` (consent page) and `instance` (start and the services' reads). | The routes are not authorized. |
| How are the flows of the routes modelled? | Three policies, as is, not subscribers, at most once. | They keep no state of their own. |
| Which value object and domain services? | `consent-status` (the request's consent state) and the two service ports `openid4vp-presentation` and `token-issuance`. | Real domain types and ports with meaning beyond a command's constraint. |

## 5. Relations to other contexts

No context mapping: `esdm lint` warns about a mapping that no policy, event handler or read model crosses
(`orphan-context-mapping`), and these relations are calls, ports and reads of views. The model names them in
constraints and actors.

What other contexts use of authorization:

| Context | Use of authorization | Where | Kind |
| --- | --- | --- | --- |
| issuance | Checks the access tokens this context signs, by signature, `iss`, `aud` and `exp`, at the credential and notification endpoints, and takes the issuer state from them; it does not read this context's read models. | `AccessTokenValidationService` | token format, shared signer |
| issuance | Advertises `/auth/authorize`, `/auth/token` and `/auth/par` in its authorization server metadata, and whether interactive authorization is required. | `agent_issuance::state` | configuration of the routes |
| application | Wires the context with `VerificationAuthorizationAdapter`, registers `unime` at start, and checks that the stored events of the four aggregates deserialize. | `agent_application::lib`, `event_verification` | wiring, start-up check |
| API | Serves the routes under `/auth`. | `agent_api_http::v0::authorization` | routes |

What authorization uses of other contexts:

| Context | Use by authorization | Where | Kind |
| --- | --- | --- | --- |
| issuance | The offer of a pre-authorized code and its transaction code, from the view `all_offers`; whether a public offer is active, from the view of public offers; the type `AccessTokenClaims`. | `TokenIssuanceService` | direct reads of another context's views, shared type |
| verification | Creates the OpenID4VP request of an interactive authorization and verifies the response, as commands on the verification context's authorization request, actor `authorization-server`. | `VerificationAuthorizationAdapter` | port of this context, implemented by verification |
| secret manager | Signs access tokens with the preferred algorithm and DID method. | `AuthorizationServices::signer` | shared code |
| configuration | Public URL, preferred signing algorithm and DID method. | `agent_shared::config` | configuration |
