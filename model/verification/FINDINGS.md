# Findings from modelling the verification context

What came up while the `verification` bounded context (`agent_verification`) was written down as an ESDM model:
where the model deliberately differs from the code, where the first draft of the model was wrong, and what the as-is
behaviour turned out to be. The layout follows `model/authorization/FINDINGS.md`.

- **Covered:** the aggregate `authorization-request`, the read model `authorization-requests`, its three queries, the
  integration events of the context (event handler in `model/integration/verification-event-handlers.esdm.yaml`) and
  the flow of the route that signs a request right after creating it (policy in
  `model/integration/verification-policies.esdm.yaml`).
- **How the model is checked:** `agent_verification/src/conformance.rs` compares names with the code, checks that
  each error variant a command returns is named by exactly one invariant, runs every scenario of the aggregate with
  the `cqrs-es` test framework, with the test subject of the secret manager as the instance and keys of an in-memory
  key store as wallet and credential issuer, answers every read-model scenario through the routes of
  `agent_api_http`, validates the scenario data against the model's schemas, and fails on an aggregate, read model,
  invariant, command, event or query that no test runs.
- **Rule:** the model describes `agent_verification` as it is. There is no second implementation yet, so there are no
  known differences. A finding listed here is not fixed by changing the model.
- **Size:** 1 aggregate, 3 commands, 5 events, 4 invariants, 20 aggregate scenarios, 1 read model, 3 queries, 10
  read-model scenarios, 1 event handler, 1 policy.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the other models.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `AuthorizationRequestCreated` is `created`, `FormUrlEncodedAuthorizationRequestCreated` is `form-url-encoded-created`, `AuthorizationRequestObjectSigned` is `object-signed`. `SIOPv2AuthorizationResponseVerified` and `OID4VPAuthorizationResponseVerified` keep their names (`siopv2-authorization-response-verified`, `oid4vp-authorization-response-verified`), as do the commands. |
| Aggregate name | struct `AuthorizationRequest` | its persisted aggregate type, `authorization-request` |
| Aggregate identity | the `state` of the request, passed in by the caller | `generated, state-parameter`; the description says who chooses it |
| Errors | five variants of `AuthorizationRequestError` | four invariants; `AuthorizationRequestBuilderError` is never returned, so no invariant names it and the test checks that none does |
| One error for several rules | `InvalidOID4VPAuthorizationResponse` for a second response of either kind, an OpenID4VP response to a SIOPv2 request and an invalid VP token | one invariant, `verified-once-and-vp-token-valid`, whose rule names all three |
| Values of the configuration and of keys | the client ID, the request by reference and the signed request object depend on the preferred DID method, the enabled signing algorithms and the keys of the secret manager | placeholders (`<DID of the verifier>`, `<OpenID4VP client ID of the verifier>`, `<SIOPv2 request of state-1 by reference>`, ...) that the test computes from the services; a matcher checks that a request object is a JWT of type `oauth-authz-req+jwt`, signed with the first enabled algorithm by the instance's verification method for it, that verifies and carries the request's `state` and `response_type` |
| Signed values of the wallet | ID tokens and VP tokens signed by a wallet | placeholders (`<ID token of the holder for state-1>`, `<VP token of the holder for state-1>`, ...); the test signs them with in-memory keys |
| Work around the commands | `POST /v0/authorization_requests` generates the state and nonce and sends two commands; `POST /redirect` parses a form and reads the read model first; `VerificationAuthorizationAdapter` of the crate `verification-authorization` sends both commands for the authorization context | constraints on the commands; one policy for the route's sign after create |
| Read model | the view by ID and the view of all, which hold the aggregate's own struct | one read model with a query per route |
| Event types of EventSourcingDB | none yet | no `cloudevents.type` annotation; it is decided with the new implementation |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | the aggregate, commands, events | the types and enum variants of `agent_verification` | the name inventory |
| `unicore.event-type`, `unicore.aggregate-type` | events, the aggregate | the names `agent_verification` stores its events under | the name inventory |
| `unicore.event-version` | events | the version `"1"` of each event | none |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | the read model, the bounded context, the event handler and the policy | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the route | none |

Not in the model:

- the protocol objects beyond the properties the model refers to: the requests' client metadata, DCQL queries and VP
  tokens are open objects;
- the HTTP layer beyond the `operation_id` of each command and query and what the constraints say.

## 2. Where the first draft of the model was wrong

No scenario of the first draft failed against the code. The scenarios were written after printing the events of
both kinds of request once and reading `handle`, `apply`, the view, the routes and the adapter; the tests confirmed
them. Two things changed before the first green run:

| Draft claimed | Test or reading showed |
| --- | --- |
| The VP token of an OpenID4VP response is an object in the command's schema. | The scenario data check failed: a placeholder is a string, so the schema allows a string for it. |
| The values that depend on the DID method can be literals in the model. | The other tests of this crate change the preferred DID method of the configuration in memory and do not set it back; the order of the serial tests decides which one is left. The values became placeholders computed from the services, and the conformance tests are serial too. |

The guard was proved by three changes, each reverted: renaming the event `object-signed` in the model failed the
scenarios that name it ("the model has no event `object-signed`"), the scenario data check ("event `object-signed`:
not in the model") and the coverage check ("event `request-object-signed` of `authorization-request` is published in
no scenario"); changing the expected `expirationDate` of `verify-oid4vp-response` failed it ("the model expects
\"2101-01-01T00:00:00Z\", the code has \"2100-01-01T00:00:00Z\""); removing the command
`sign-authorization-request-object` failed the name inventory ("command variant
`...::AuthorizationRequestCommand::SignAuthorizationRequestObject` is in the code but not in the model"), every
scenario that sends it ("the model has no command `sign-authorization-request-object` for this aggregate") and the
scenario data check.

## 3. Findings in the as-is behaviour

### Authorization requests

| Finding | Where | Verified |
| --- | --- | --- |
| `create-authorization-request` is not checked to be new. Created again, the request and the request by reference are replaced; the signed request object, the ID token or VP token and `validated` are kept, so a request created again after a verified response refuses every response to the new request, and the view shows the earlier response with the new request. | `handle`, `apply`, the view | test: `create-request-again`, `verify-response-of-request-created-again-after-verification`, `read-request-created-again-after-verification` |
| The authorization context creates the OpenID4VP request of an interactive authorization under the issuer state of its request, the empty string without one. Two interactive authorizations for the same offer, or two without issuer state, share one authorization request here; once the first is verified, the second cannot be. | `VerificationAuthorizationAdapter`, `handle` | test: `create-request-with-empty-state`, `verify-response-of-request-created-again-after-verification`; the adapter by reading |
| A second response is refused with `InvalidOID4VPAuthorizationResponse` ("Nonce has already been validated.") also when it is a SIOPv2 response. | `handle` | test: `verify-siopv2-response-again` |
| `validated` is always `true` in the verified events; a refused response writes no event. The integration event `com.impierce.unicore.verification.presentation.failed`, which `docs/integration-events.md` documents, is never published. | `handle`, `VerificationIntegrationEvent` | test (every verified event of the scenarios); the integration event by reading |
| `AuthorizationRequestBuilderError` is never returned: the request builders fail only on a missing parameter, and the aggregate sets each. | `handle` | reading; `one_invariant_per_error` checks that no invariant names it |
| The SIOPv2 client metadata give the first enabled algorithm as `id_token_signed_response_alg`, not the preferred one, while the client ID is the DID for the preferred one. | `VerificationServices::new`, `CreateAuthorizationRequest` | test: `create-siopv2-request` |
| `alternative_response_mode` is never sent: the route sends none, and the authorization context changes `response_mode` to `iae_post` in its copy of the request after reading it back. The recorded request says `direct_post` while the wallet is given `iae_post`. | `authorization_requests`, `VerificationAuthorizationAdapter` | test: `create-oid4vp-request`; the adapter by reading |
| The empty `state` of the authorization context gives the request URI `.../request/`, which no route serves; the authorization context does not sign its requests, so nothing fetches it. | `CreateAuthorizationRequest` | test: `create-request-with-empty-state` |
| A request object is signed again on every `sign-authorization-request-object`; only the route sends it, once, right after creating. | `handle` | test: `sign-request-again` |
| The verified events record the response's `state`, which is always the aggregate's ID; the view sets `state` only from them. | `apply`, the view | test: the read-model scenarios |

### Routes

| Finding | Where | Verified |
| --- | --- | --- |
| The management routes return the requests without their IDs, by ID and in the list. | `AuthorizationRequestResponse` | test: the read-model scenarios |
| `POST /redirect` answers a refused response with `400` without problem details and a missing request with `500`; the route reads the read model first and answers `404`, so the `500` is not reached from it. | `redirect`, `IntoApiErrorExt for AuthorizationRequestError` | reading |
| `GET /request/<request_id>` answers the same request object on every call, also after a response was verified. | `request` | test: `get-request-object` |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md` names the aggregates `Presentation` and `VerificationRequest` and the file `src/presentation/aggregate.rs`; the crate has one aggregate, `AuthorizationRequest`, in `src/authorization_request/aggregate.rs`. | `CONTEXT.md` | reading |
| `src/authorization_request/queries.rs` is not part of the crate: no `mod` declares it. It defines a second `AuthorizationRequestView` that handles three of the five events. | `authorization_request/mod.rs` | reading |
| The aggregate tests of this crate change the preferred DID method of the global configuration and leave it changed, which ADR 0003 rules out for unit tests. | `aggregate.rs` tests | reading; the conformance tests work around it (section 2) |
| The client name, logo and description of the requests come from the configuration, with a TODO to take them from the identity context. | `CreateAuthorizationRequest` | reading |
| The integration event of a SIOPv2 response carries no ID token; that of an OpenID4VP response carries the decoded VP token as the event stores it. | `VerificationIntegrationEvent` | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model.
- **Several features of one aggregate:** the signing failure needs services of its own. As in the identity tests, each
  feature is run with only itself in the model (`with_only_feature`), and a test checks that the features run are
  all the features of the aggregate.
- **Error variants never returned:** the check of one invariant per error variant takes a list of variants no
  command returns; they must be named by no invariant.
- **Global configuration:** the conformance tests change no configuration. They are `#[serial_test::serial]`, as the
  tests of this crate that change it, and read the DID method from the services, which fix it when they are built.
- **Scenario data:** values that are placeholders are strings in the schema (`vp_token` of the command).
- **Shared state of the tests:** the test subject of the secret manager is read from its stronghold file; nothing is
  written. `git status` stays clean after the tests.
- **Query results** are not checked against schemas, as for the other contexts.

## 5. Event sizes and subjects

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The management route takes request
bodies of up to 2 MiB (`max_request_body_bytes`), as does `/redirect`, and nothing in the context limits a value's
length.

| Event | Field | Realistic cause |
| --- | --- | --- |
| `oid4vp-authorization-response-verified` | `vp_token` | the decoded credentials of every presentation, with all their claims; a credential with an embedded image or many claims, or several credentials, exceeds the limit |
| `created` | `authorization_request.dcql_query`, `state` | the API client chooses the DCQL query and the state; the fixed query of the authorization context is a few KiB |
| `object-signed` | `signed_authorization_request_object` | the request of `created` in base64url, a third larger |
| `siopv2-authorization-response-verified` | `id_token` | the wallet chooses the ID token's claims |
| `form-url-encoded-created` | `form_url_encoded_authorization_request` | the state, percent-encoded in the request URI |

How the aggregate ID is formed (EventSourcingDB allows only `A-Za-z0-9_-` in the segments of a subject):

| Aggregate | ID | Chosen by | Other characters |
| --- | --- | --- | --- |
| `authorization-request` | the request's `state`: 64 random hexadecimal characters; the `state` of the body of `POST /v0/authorization_requests`; or the issuer state of the authorization context's request, the empty string without one | the route, the API client, or the authorization context; `POST /redirect` and the authorization context name the request by the `state` of the wallet's response | any for a state the API client chooses or an issuer state; the empty string is a possible ID |

Values in the events that would not fit a subject, should a new implementation use them as one: client IDs (`:`),
request URIs, states.

Events that nothing depends on later, as candidates to leave out of the history (nothing is removed):

- `form-url-encoded-created`: follows from the client ID of `created`, the configured request URI and the ID; the
  route reads it back once, within the request that wrote it.
- `object-signed`: the route `GET /request/<request_id>` serves it; it could be signed when it is fetched.
- The `state` and `validated` fields of the verified events: `state` is the aggregate's ID, `validated` is always
  `true`.

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which build do the scenarios run against? | `::agent_verification`, the build `agent_api_http` uses. | The crate under test | The read-model tests need the view types of the build the router uses; nothing in the crate differs under `cfg(test)`. |
| How are the instance's values expressed? | Placeholders computed from the services before the scenarios run. | Literals of the test configuration, with the preferred DID method set by the test | The tests must not change the configuration; the other tests of the crate leave it changed. |
| How are wallets and credential issuers faked? | Ed25519 keys of an in-memory key store from fixed seeds, as `did:key`; the test signs ID tokens and a VCDM 1.1 `jwt_vc_json` credential and presentation with them. The VP token is checked by the real `VpTokenValidator`. The credential has no status, so no status list is fetched and the status check is not exercised. | Mocks of the validator | The verification is the behaviour of the context. |
| How is a failure of signing produced? | The test subject with every verification method given an unavailable key (`MethodKey::Unavailable`), as the Key Management System leaves a key its provider cannot reach. | A mock signer | No production change is allowed; the subject offers this seam. |
| How is an ID token with an invalid signature made? | The holder's ID token with the signature of another key's token. | A random string | The ID token must still parse; only the signature fails. |
| What are the read-model results? | The JSON bodies of `GET /v0/authorization_requests/<id>` and `GET /v0/authorization_requests`, and the body of `GET /request/<id>`; `404` is `null`. | The views | The routes shape the answer. |
| How are the events of a read-model scenario assigned to requests? | Each `created` names the request by its `state`; the events after it belong to that request. | An ID field in the scenarios | The events carry no ID; `created` carries the state, which is the ID. |
| Which actors? | `api-client` (management routes), `wallet` (public routes), `instance` (signing and the routes' reads) and `authorization-server` (the adapter of the authorization context). | Roles | The routes take no role. |
| How is the route's sign after create modelled? | A policy, as is, not a subscriber, at most once. | A constraint only | It is a command sent after another, as in the authorization model. |
| Placeholders for nonces and states? | Obvious example values (`example-nonce`, `state-1`, `example-id-token`, `example-signed-request-object`). | Random values | Scenario data are documentation. |

## 7. Relations to other contexts

No context mapping: `esdm lint` warns about a mapping that no policy, event handler or read model crosses
(`orphan-context-mapping`), and these relations are calls, ports and reads of views. The model names them in constraints
and actors, as below. The one context mapping is `issuance-conforms-to-library-templates`.

What other contexts use of verification:

| Context | Use of verification | Where | Kind |
| --- | --- | --- | --- |
| authorization | Creates the OpenID4VP request of an interactive authorization (`create-authorization-request`), reads it back from the view by ID (`get-authorization-request`), and verifies the wallet's response (`verify-authorization-response`), as `Caller::Internal` and the actor `authorization-server`; implements the port `OpenId4VpPresentationService` of the authorization context. The authorization model names the calls in the constraints `openid4vp-request-of-the-verification-context` and `verified-by-the-verification-context`. | `VerificationAuthorizationAdapter` (`infrastructure/adapters/verification-authorization`) | commands and a read of this context's view, through an adapter |
| event publishing, server-sent events | Receive the integration events `presentation.requested` and `presentation.verified` from the event bus. | event handlers `publish-verification-integration-events` and `forward-verification-integration-events`; `VerificationIntegrationEvent`, `agent_application::integration_projector` | integration events |
| application | Wires the context, registers its integration event projector for the MongoDB change stream and history, and checks that its stored events deserialize. | `agent_application::lib`, `integration_projector`, `event_verification` | wiring, start-up check |
| API | Serves `/v0/authorization_requests`, `/request/<request_id>` and `/redirect`. | `agent_api_http::v0::verification` | routes |

What verification uses of other contexts:

| Context | Use by verification | Where | Kind |
| --- | --- | --- | --- |
| secret manager | The instance's DIDs and keys: signs request objects, resolves the keys of ID tokens, presentations and credentials. | `VerificationServices::verifier`, `RelyingPartyManager` | shared code |
| shared | Checks the status of presented credentials by fetching their status list tokens. | `CredentialStatusChecker` | shared code, outbound HTTP |
| configuration | Request and redirect URIs, display, enabled DID methods and signing algorithms, `vp_formats_supported`. | `agent_shared::config` | configuration |
