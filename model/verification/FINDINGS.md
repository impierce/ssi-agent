# Findings from modelling the verification context

What came up while the `verification` bounded context (`agent_verification`) was written down as an ESDM model:
where the model deliberately differs from the code, where the first draft of the model was wrong, and what the as-is
behaviour turned out to be. The layout follows `model/authorization/FINDINGS.md`.

- **Covered:** the aggregate `authorization-request`, the read model `authorization-requests`, its three queries, the
  integration events of the context (event handler in `model/integration/verification-event-handlers.esdm.yaml`) and
  the flow of the route that signs a request right after creating it (policy in
  `model/integration/verification-policies.esdm.yaml`).
- **How the model is checked:** `bounded-contexts/bc-verification/src/conformance.rs` runs every scenario against the
  deciders, projection and queries of `bc-verification` (section 8), and `agent_api_http/tests/verification.rs` the
  read-model scenarios through the routes (section 9). Until the cut-over, `agent_verification/src/conformance.rs`
  compared names with the code, checks that each error variant a command returns is named by exactly one invariant, runs every
  scenario of the aggregate with the `cqrs-es` test framework, with the test subject of the secret manager as the
  instance and keys of an in-memory key store as wallet and credential issuer, answers every read-model scenario
  through the routes of `agent_api_http`, validates the scenario data against the model's schemas, and fails on an
  aggregate, read model, invariant, command, event or query that no test runs.
- **Rule:** since step 2, the model describes `bc-verification`; until the cut-over, `agent_verification` passed it
  with the known differences of `BEHAVIOUR-CHANGES.md`. Sections 1 to 7 record the model as it was written for `agent_verification`;
  a finding listed there is not fixed by changing the model.
- **Size:** 1 aggregate, 3 commands, 5 events, 4 invariants, 22 aggregate scenarios (20 of step 1, two added in step
  2), 1 read model, 3 queries, 10 read-model scenarios, 1 event handler, 1 policy.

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
| The authorization context creates the OpenID4VP request of an interactive authorization under the issuer state of its request, the empty string without one. Two interactive authorizations for the same offer, or two without issuer state, share one authorization request here; once the first is verified, the second cannot be. Changed by the review of the cut-over: each interactive authorization has a request of its own (`model/authorization/BEHAVIOUR-CHANGES.md`, A-B-31). | `VerificationAuthorizationAdapter`, `handle` | test: `create-request-with-empty-state`, `verify-response-of-request-created-again-after-verification`; the adapter by reading |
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

## 8. The new implementation: `bc-verification`

`bounded-contexts/bc-verification` implements the verification context a second time, on ArchitectureKit 1.0.2 and
EventSourcingDB 1.3.0, next to `agent_verification`, which the application kept running until the cut-over (step 2 of
`model/MIGRATION.md`; section 9 says how the cut-over went). The model describes it. Its behaviour is the as-is behaviour, findings of section 3 included,
but for what `BEHAVIOUR-CHANGES.md` lists; until the cut-over, `agent_verification` passed the model with the known
differences listed there (`known_differences` in `agent_verification/src/conformance.rs`, deleted with the crate). Both
passed at commit `5386bdda`; the last commit with both is `883cd9fd`. What it shares with the other contexts is in the
crate `eventsourcingdb` (`infrastructure/stores/eventsourcingdb`). Until the cut-over it took the protocol types
(`generic_oid4vc`) and the services of the instance (`VerificationServices`) from `agent_verification`.

- **Size:** 1 aggregate, 3 commands, 5 events, 4 invariants, 22 aggregate scenarios (two added:
  `verify-siopv2-response-of-unknown-request`, `verify-siopv2-response-to-oid4vp-request`; one changed:
  `verify-response-of-request-created-again-after-verification`), 1 read model, 3 queries, 10 read-model scenarios
  (one changed: `read-request-created-again-after-verification`).

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which subject and event types? | One subject per request, `/verification/authorization-request/<segment>`; `com.impierce.unicore.verification.authorization-request.<event>`, annotated as `cloudevents.type` on the events of the model. | One subject per caller | Each decision is on one request only. |
| How does a `state` become a segment of a subject? | `subjects::segment`: `eventsourcingdb::hashed_segment` of the namespace `unicore/verification/subject-segment/v1`, the aggregate name `authorization-request` and the `state`: a name-based UUID (version 8, from SHA-256, as RFC 9562 describes it), each part hashed after its length in bytes. Every string has a segment of 36 characters, the empty one and one longer than a subject may be included. The construction moved from `bc-authorization` into the shared crate (`segment.rs`), and `bc-authorization` uses it under its own namespace, with its golden values unchanged. Golden values: `a_segment_is_fixed_per_id` (`state-1` → `ddbbdb4e-b3f2-8abd-9aa8-9d496d66c064`, the empty `state` → `0caaae57-abc7-8033-8379-eb244c4d3866`, `offer-1` → `e902adb1-5cc4-8c37-9b92-4fba12fd7860`, 64 hexadecimal characters → `8fa16ef0-68a9-867c-8a32-071fd108dbe6`). | (b) The `state` as the segment where it is one, escaped otherwise: the empty `state` and a long one have no subject. (c) A random segment with a record from `state` to segment: a second write and a lookup before every command. | Total for every string, fixed length, no lookup; the same construction as the authorization context. Changing it needs a new namespace. |
| What does a creation under a `state` that has a request do? | It starts the request over (V-B-1): `created` replaces the request, and the state and the read model drop the request by reference, the signed request object, the verified response and `validated` of before. | (a) Created once, as in the other contexts: the authorization context creates one request per issuer state, and the empty `state` for every interactive authorization without one, so every second such authorization would fail. (b) Keep replacing the request and keeping the result. | Callers reuse a `state`; a request created again must be answerable. |
| Which response is taken? | One for a created request (V-B-2), of the request's kind (V-B-3), while none was verified since the request was created; checked in this order before the relying party is asked. A response of the other kind is refused with the error of its own kind; a request never created with `MissingAuthorizationRequest`. | A new error variant for the kind | The invariants name the existing errors; the routes map them as before. |
| Where are the calls outside? | Building a request (the DID of the instance, the configuration) is gathered by the facade before the decision; signing a request object and verifying a response happen inside their decisions, through the port `ports::RelyingParty` (real: `relying_party::ServicesRelyingParty` over `VerificationServices`). See the table per command. | Every call in the facade | The refusals come in the order existence, verified once, kind, validation; signing must sign the request the decision reads. |
| Is there a clock in the settings? | No. No decision of this context compares or records a time; the token validator checks the times of presentations and credentials against the machine's clock itself. | A clock in `Settings`, as `bc-authorization` has | It would reach nothing; the validator takes no time. |
| Which error types? | The refusals of the deciders in `error.rs`, with the variants and messages of `agent_verification`, `TooLarge` added and `AuthorizationRequestBuilderError` moved to the facade's `VerificationError` (a failure to build, before the decision). The detail of a refused response is a field, not part of the message (V-B-8). | Keep the detail in the message | The detail can carry the nonce of the request and values of the response, and the message is logged. |
| In which order are the questions asked? | Every question of a use case first (V-B-9): the route's creation asks create (caller), sign and get (`Caller::Internal`) before anything is built or written. | The order of the route | Nothing is left behind by a refused question. |
| How do the use cases answer? | From the events they wrote (V-B-11): the request by reference, the OpenID4VP request of the authorization context; then each command waits up to 5 seconds for its read model. | The read model | As in the other contexts. |
| How is the read model keyed? | By the segment of the subject; a query hashes the `state` it is asked for. | Each event carrying the `state` | The events keep the payloads of the model; only `created` carries the `state`, inside the request. |
| How do the integration events get the request's ID? | `integration_events::IntegrationEvents` learns it from `created` of each subject and numbers every event of a request from its first, as the event store of `cqrs-es` did; same types, payloads and IDs (`authorization_request:<state>:<sequence>`). Since the cut-over of event publishing the integration event stream takes the ID from the `state` of `created` or of the verified response and gives each the ID of its stored event (`stored_integration_event`); `IntegrationEvents`, `cloud_event` and `AGGREGATE_TYPE` were removed after the removal of the previous foundation (`model/FINDINGS.md`, section 8). | The `state` field of the verified events | It is the response's `state`; the ID of the request is that of its `created`. |
| How are the event schemas written? | `schemas.json`, the data schemas of the model's events; a test compares them. | The `Event` derive | The values belong to `oid4vp` and `siopv2`. |
| May a command be retried after a conflict? | No. A caller may send the request again: at `/redirect` a response answered `503` is verified again, with the keys of the presented DIDs resolved and the status lists fetched again, so its outcome may differ if a status changed in between; at the follow-up of an interactive authorization, a response verified already is taken again without writing (V-B-19), so a follow-up whose verification was written but whose decision in the authorization context failed completes when retried. | Retries | A retried verification could decide on a request created again meanwhile. |
| From which event is the state of a request read? | From its latest `created` on (`State::from_latest`): `created` replaces the request and keeps nothing of before. | From the first event | A `state` used many times, as the management route may reuse one, kept every request ever created under it to be read by each command, and the write window grew with it. |

### Per command

| Command | Decision | Gathered before, or called inside | Why |
| --- | --- | --- | --- |
| `create-authorization-request` | pure, on what was gathered | the facade asks the relying party to build the request (the DID of the instance for the preferred DID method and signing algorithm, the configuration, a new nonce) | No refusal of the decision but `TooLarge` depends on anything; nothing of the build depends on the state. |
| `sign-authorization-request-object` | call inside | the decider asks the relying party to sign the request it read, after checking that it exists | The request object must be that of the request the decision reads; existence is refused first. |
| `verify-authorization-response` | call inside | the decider asks the relying party to verify the response after checking existence, that none was verified (the decider of the authorization context's use case instead verifies a response to a verified request and compares its decoded VP token with the one recorded, V-B-19) and the kind: the ID token's signature, or the VP token against the request's DCQL query, nonce and client ID, with the keys of the presented DIDs and, for credentials with a status, their status lists over the network | The order of the refusals depends on it, and the check reads the request's nonce and query. |

### What a failing step leaves behind

| Use case | Steps | Left behind when a step fails |
| --- | --- | --- |
| `create_authorization_request` (route) | ask create, sign, get; build; decide and write the request; decide, sign and write the request object; wait for the read model | A refused question or a failure to build writes nothing; a request too large writes nothing; a failure to sign leaves the request created without request object, as before (`404` at `GET /request/<state>`); a request object too large, which `agent_verification` did not refuse, leaves it the same way: the route answers `413`, and the request is in the list and at `GET /v0/authorization_requests/<state>` without request object. |
| `create_openid4vp_request` (authorization context) | ask create, get; build; decide and write | Nothing on any failure. |
| `verify_authorization_response` (`/redirect`) | ask verify; decide, verifying inside; write; wait for the read model | A refused response writes nothing; the relying party may have fetched status lists. |
| `verify_openid4vp_response` (authorization context) | ask verify; decide, verifying inside; write | As at `/redirect`. A verified response stays verified when the authorization context then fails to write its decision; the retried follow-up is taken again without writing (V-B-19). |

### Requests that share a `state`

A `state` names one request; requests created under one `state` share it, and a creation starts it over (V-B-1). The
management route creates requests under a `state` the API client chooses, or 64 random hexadecimal characters; since
the review of the cut-over the authorization context creates the request of each interactive authorization under a
UUID of its own (A-B-31), so interactive authorizations no longer share requests. Where an API client reuses a `state`:

- each creation replaces the pending request and its nonce, so only a response to the request created last verifies;
  that was so before;
- a creation after a verified response takes the result out of the read model: `GET /v0/authorization_requests/<id>`
  shows the new request, `validated` `false` and no VP token, which `agent_verification` kept (V-B-1); the result stays
  in the events and its integration event was published;
- a response to the earlier request, sent after a later one was verified, is refused as verified already;
- of a creation and a response at the same time, one is written and the other answered `503` (V-B-6).

Until the review, the same held for the interactive authorizations of one issuer state and for all without one, and
an `issuer_state` from about 21 KiB, percent-encoded into the request by reference, made the verification context
refuse the request as too large, which the authorization context answered `500`.

### Event sizes

Every event is checked against 64 KiB before it is written, with `AuthorizationRequestError::TooLarge` (V-B-5). The
events that can be large are `oid4vp-authorization-response-verified` (the decoded claims of every presented
credential), `created` (a DCQL query or `state` of the API client), `object-signed` (the request of `created`, signed)
and `form-url-encoded-created` (the `state`, percent-encoded). Measured with the wallet of the tests and the real token
validator, for a `state` of 64 hexadecimal characters and the source `https://unicore.test` of the tests, which each event
carries, so that a longer public URL lowers the thresholds by its extra length
(`size_tests::measured_thresholds_of_a_verified_response`; the
database test `a_response_too_large_to_be_kept_is_refused_at_the_measured_threshold` writes the longest claim that fits
and refuses one character more):

| Presented | Bytes of the event | Fits |
| --- | --- | --- |
| one `jwt_vc_json` credential with one claim | 1,180 with an empty claim | a claim of up to 64,356 characters |
| further credentials, one per credential query | 376 more per credential with an empty claim | 171 credentials with an empty claim, 46 with a claim of 1 KiB, 14 of 4 KiB, 3 of 16 KiB |

A credential with an embedded image of a few dozen KiB does not fit. Payload changes that would raise the threshold
most, not made: (1) keeping only the claims the DCQL query asked for instead of the whole decoded credential; (2)
keeping the presentations as presented, or a digest of them, instead of the decoded credentials; (3) leaving out what
every decoded credential repeats (`@context`, `type`, `issuer`, `credentialSubject.id`, the dates), about 360 bytes of
the 376 per credential; (4) leaving out `state` and `validated`, which follow from the subject and are always `true`.

### Workarounds and wishes

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| Hand-written `Event` and `Schema` implementations, the event type prefix repeated. | `schemas.rs`, `schemas.json` | As in the other contexts. | An event type prefix on the `Events` enum and a schema for a foreign type at its use site. |
| The log lines of executing a command take the last segment of the subject as aggregate ID. | `eventsourcingdb::execute` | It has no other ID; here that is the segment, not the `state`. | None needed. |
| The token validator logs the client ID of a request at `info` (`Validating VP token against DCQL query`). | `oid4vp` | Outside this repository; the client ID is the DID of the instance. | A `debug` line in `oid4vp`. |
| The span `validate_vp_token` of the token validator records the nonce of the request, and so does every line within it, at `info` and `error` too; its line of a refused presentation names the nonce presented. Found by the log test of the review of the cut-over, which checks those lines for everything else. | `oid4vp` | Outside this repository. | A span in `oid4vp` that skips the nonce. |
| `bc-verification` depended on `agent_verification` for the protocol types and the services of the instance until the cut-over. | `Cargo.toml` | They moved with the cut-over. | Done (section 9). |

### What is verified

| Test | Verified |
| --- | --- |
| `bc-verification` conformance (no database) | The 22 aggregate scenarios against the deciders, with the real relying party over the test subject, a wallet and a credential issuer on keys of an in-memory key store and the real token validator, one feature with a subject whose keys cannot sign; the 10 read-model scenarios against the projection and queries; event types and commands against the model; `schemas.json` and the registered schemas equal to the model's; the scenario data against both; no stray keys in the schemas of the model; each error variant named by one invariant (`TooLarge` by the description of the aggregate); coverage; the entries with scenarios of `BEHAVIOUR-CHANGES.md`. |
| `agent_verification` conformance (until the cut-over; deleted with the crate) | The same scenarios against `agent_verification`, with the 4 known differences of V-B-1 to V-B-3, and that list against the file. |
| Unit tests of `bc-verification` and `eventsourcingdb` | The segment of a subject: golden values, every string a subject, `state` values told apart, a namespace of its own; the shared construction; the measured thresholds. |
| Database tests (EventSourcingDB 1.3.0 binary), `eventsourcingdb_tests.rs` | A request created and signed on the subject of its segment, with no `state` in a subject; a random `state` without one; every question asked before anything is built or written; a response to a request never created and one of the other kind refused before the relying party is asked; a creation under a used `state` starting over, and the new request verified; two responses verified at the same time written once (held at a gate of the relying party); a creation racing a response wins and the response is not written; a response and a request too large refused, the response at the measured threshold; the read model rebuilt on a new start; odd and empty `state` values naming requests of their own; the request events as the source of the integration events, with types, payloads and IDs; no `state`, nonce, request object, VP token, holder DID or claim value in a log line of the crate, of `eventsourcingdb`, `architecturekit` or the protocol crates (but the nonce in the span of `oid4vp`), and a refusal logged once. Since the review of the cut-over: the state read from the latest `created`; the use case of the authorization context taking the verified response again; no wait while the projection has stopped. |

The fakes (`test_utils`): `RecordingRelyingParty` passes every call on to the real relying party, records it and holds a
verification at a gate; it checks what the context asks outside and in which order. `Wallet` (holder and issuer keys of
`agent_verification`'s conformance tests) signs ID tokens and a VCDM 1.1 `jwt_vc_json` credential and presentation;
the real `VpTokenValidator` verifies them, so signatures, nonce, audience and the DCQL query are checked as in
production. The credentials have no status, so no status list is fetched and the status check is not exercised.

Not verified: several instances on one database; a database restart while the projection runs; an unknown outcome of a
write; the status check of credentials with a status.

### Kept as it was

The findings of section 3 that are protocol matters or design questions are kept, not decided: what is checked inside a
response of the right kind (the ID token by the relying party of `oid4vc-manager`, the VP token by the token
validator); how responses are told apart when parsed (`GenericAuthorizationResponse`, untagged, an
`id_token` first); which key signs the request object (the first enabled signing algorithm) and that it is signed again
on every command; the client ID (the DID for the preferred DID method, prefixed with `decentralized_identifier:` for
OpenID4VP) and the client metadata from the configuration; `alternative_response_mode` sent by no caller; the response's
`state` recorded in the verified events and `validated` always `true`; the request URI of the empty `state`; the
request object answered after a response was verified; the second response refused with the error of an OpenID4VP
response whatever its kind; the management routes answering requests without their IDs.

## 9. Cut-over

Step 3 of `model/MIGRATION.md`: the routes `/v0/authorization_requests`, `/request/<request_id>` and `/redirect` in
`agent_api_http` call `bc_verification::facade::Verification` through `VerificationState`
(`agent_api_http/src/v0/verification/state.rs`); the application starts the context on EventSourcingDB before the
authorization context and runs the bridge of its integration events (`agent_application/src/verification.rs`); the
authorization context reaches it through its port `OpenId4VpPresentationService`, implemented by
`verification-authorization` over the facade; `agent_verification` (the `cqrs-es` aggregate, command, events, views,
state, integration events and its conformance tests) is deleted. The last commit at which both implementations passed is
`5386bdda`; the `beta` branch is the reference for the behaviour before. What a wallet, client or operator observes
differently is in `BEHAVIOUR-CHANGES.md`, section "Cut-over".

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Were the responses of the protocol routes kept? | Yes: a test written against `agent_verification` before the handlers changed pins the status code, content type and body of every answer of `GET /request/<request_id>` and `POST /redirect` it could be brought to give (`protocol_responses.rs`, `the_protocol_routes_answer_as_before`), and passes unchanged; a second test pins the two outcomes V-B-1 and V-B-3 change, with what `agent_verification` answered. | Map anew | The routes are part of the protocol. |
| How do the new failures map? | A request or request object too large: `413` `verification#authorization-request-too-large` at `POST /v0/authorization_requests`; a response too large: `400` without detail at `/redirect`, as any refused response; a request never created at `/redirect`: `404`, as the route answered after reading its view; a failure of the store: as the library and identity routes answer it (`StoreFailure`), a conflict `503` `persistence#aggregate-conflict` (V-B-13, V-B-14). | `400` for too large at the management route | The management route is no protocol route; `413` is what the other contexts answer. |
| Where do the routes' types go? | `VerificationState` in `agent_api_http`, holding the facade and the checker of the management routes, which a deployment may replace; the response type `AuthorizationRequestResponse` stays in `agent_api_http`, built from `projections::AuthorizationRequestItem`, so the OpenAPI schema keeps its name. | The item as the OpenAPI schema | The schema names and descriptions are those of the routes. |
| Where do the code that reaches outside and the protocol types go? | Into `bc-verification`, with `git mv`: `services.rs` (`VerificationServices`), `generic_oid4vc.rs`; changed where the lints of the workspace asked (`#[must_use]`, no wildcard arms, backticks). | A crate of their own | One crate per bounded context. |
| How do the integration events reach the event bus? | `VerificationBridge`, a projection of ArchitectureKit on the request events (`Verification::start_request_projection`) in the application, as `ConnectionBridge` and `TemplateBridge`: it numbers every event of a request from the first and learns the request's ID from its `created` (`IntegrationEvents`), and publishes those after the revision of the read model at start. The event projector of `authorization_request` only documents them (`EventProjector::documented`). The cut-over of event publishing removed the bridge (`model/event-publishing/FINDINGS.md`, section 10); `Verification::start_request_projection` and `Verification::revision`, which only it used, were removed after the removal of the previous foundation (`model/FINDINGS.md`, section 8). | A projection inside the facade | One bridge per context, in the application, which owns the event bus. |
| When does the context start? | After the holder context, before the authorization context, which asks it for OpenID4VP requests; the bridge starts right after it. | With the contexts on the event store | It needs no event store any more. |
| What becomes of the stored events of `agent_verification`? | They stay in the event store, unread; the verification of persisted events accepts `authorization_request` unread (`retired`); since the removal of the event store UniCore neither opens nor checks it (`model/BEHAVIOUR-CHANGES.md`, B-36). | Carry them over | By decision of the team for every context; requests are answered within minutes (V-B-15). |
| What do the model's annotations name? | `unicore.rust-type`, `unicore.rust-views`, `unicore.rust-fn` and `unicore.crate` name `bc-verification` and the bridge of the application; `unicore.event-type` and `unicore.event-version` are removed; `unicore.aggregate-type` stays, as the retired aggregate type. | Keep the names of `agent_verification` | As for the other contexts. |
| Which tests need a database? | All database tests of `bc-verification`, the routes in `agent_api_http` (one database per test; the interactive authorization tests run the verification and authorization contexts on one database), the read-model scenarios through HTTP (`agent_api_http/tests/verification.rs`) and the application tests run in every test run; `docker-tests` of `bc-verification` keeps `runs_on_a_database_in_a_container`. | Behind `docker-tests` | As decided for the other contexts. |

### Workarounds and findings

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The bridge reads every request event from the first at every start. | `agent_application/src/verification.rs` | The IDs of the integration events need the sequence of each request and its `state`, which only `created` carries. | A position of the bridge kept in EventSourcingDB. |
| A request event written but not yet bridged when a process stops is published by no instance; with several instances each publishes every event (V-B-17). | `agent_application/src/verification.rs` | As for the identity and library bridges. | The event bus served from EventSourcingDB (step 8), or a bridge with a position kept in EventSourcingDB that one instance runs. |
| `test_redirect_endpoint` of `agent_api_http` answered the OpenID4VP request of the management route with a SIOPv2 response, which V-B-3 refuses; ported with a SIOPv2 request. Its check that the integration event reaches an event publisher waited 100 ms; the bridge is tested in the application, waiting for the event on the bus with a timeout. | `relying_party/redirect.rs`, `agent_application/tests/eventsourcingdb.rs` | The test showed the behaviour V-B-3 changes. | None needed. |
| The aggregate tests of `agent_verification` set the preferred DID method of the global configuration and left it set; their variants for a verifier on `did:jwk` were not ported at the cut-over, since no test may change the configuration without restoring it. The holder on `did:key` and `did:jwk` was ported. | `relying_party.rs` tests | ADR 0003. | Done in the review of the cut-over: `VerificationServices::for_did_method` builds the relying party on a DID method of its own, and the variants are ported. |
| `CONTEXT.md` named the aggregates `Presentation` and `VerificationRequest` (finding of section 3). Resolved: it names `bc-verification` with `AuthorizationRequest`. | `CONTEXT.md` | The crate moved. | Done. |
| `src/authorization_request/queries.rs` of `agent_verification`, which no `mod` declared (finding of section 3), is deleted with the crate. | | | Done. |

### Ported tests

The tests of `agent_verification` that the cut-over deleted, gone through one by one, and those of the other crates that
used it. Each is (a) covered by a scenario of the model or a test of `bc-verification`, (b) ported, or (c) no longer
applicable.

| Group of tests | Tests | (a) covered | (b) ported | (c) not applicable | Covered by, ported to, or why not applicable |
| --- | --- | --- | --- | --- | --- |
| `authorization_request/aggregate.rs` | 5 (16 cases) | 2 | 3 | 0 | (a) `test_create_authorization_request` by `create-siopv2-request`, `test_sign_authorization_request_object` by `sign-siopv2-request`, both for the DID method of the test configuration; (b) `test_verify_siopv2_authorization_response` to `verifies_siopv2_responses_of_did_key_and_did_jwk_holders`, `test_verify_oid4vp_authorization_response` and `test_verify_oid4vp_authorization_response_nonce_mismatch` to `verifies_oid4vp_responses_of_did_key_and_did_jwk_holders_and_refuses_another_nonce` (the message of the validator is the detail of the refusal now, V-B-8), in `relying_party.rs`; the variants for a verifier on `did:jwk`, of these and of `test_create_authorization_request` and `test_sign_authorization_request_object`, ported in the review of the cut-over (`builds_and_signs_requests_of_a_verifier_on_did_key_and_did_jwk`, with the golden client IDs, requests by reference and `kid` of `agent_verification`) |
| `integration_events.rs` | 3 | 0 | 3 | 0 | `a_verified_siopv2_response_is_presentation_verified_without_its_id_token`, `a_verified_oid4vp_response_carries_its_presentations`, `a_response_not_validated_would_be_presentation_failed` in `integration_events.rs`, on the events of `bc-verification` |
| `conformance.rs` | 9 | 7 | 1 | 1 | the tests of `bc-verification/src/conformance.rs` (`every_feature_of_authorization_request_is_run`, `every_verification_aggregate_and_read_model_is_tested`, `scenario_data_match_the_schemas`, `names_are_those_of_the_model`, `every_refusal_is_named_by_one_invariant`, `authorization_request_behaves_as_modelled`, `..._without_signing_key`); (b) the read-model test through HTTP in `agent_api_http/tests/verification.rs`; (c) `known_differences_are_documented` compared `agent_verification` with the model |
| **`agent_verification`, all** | **17** | **9** | **7** | **1** | |
| `agent_api_http` `v0/verification/authorization_requests.rs` | 2 | 0 | 2 | 0 | the same requests and assertions, on the facade with a database of its own |
| `agent_api_http` `v0/verification/relying_party/request.rs` | 1 | 0 | 1 | 0 | the same, on the facade |
| `agent_api_http` `v0/verification/relying_party/redirect.rs` | 2 (4 cases) | 0 | 2 | 0 | `invalid_authorization_responses_are_client_errors` unchanged on the facade; `test_redirect_endpoint` with a SIOPv2 request (see above), its event delivery in `the_application_bridges_the_verification_events_after_its_start` |
| `agent_api_http` `v0/verification/error.rs` | 2 | 0 | 2 | 0 | the same mappings, on the errors of `bc-verification`, with `TooLarge`; one test added for `VerificationError` |
| `agent_api_http` `v0/authorization/authorization_server/par.rs` | 5 | 0 | 5 | 0 | the interactive tests with the adapter over the facade, the verification and authorization contexts on one database; `test_interactive_authorization_request_flow` stays ignored, as before |
| `agent_application` `integration_projector.rs` | 1 | 0 | 1 | 0 | `projects_verification_events` became `verification_events_are_documented_and_not_projected_from_the_event_store`, which went with the event projectors at the cut-over of event publishing; `the_contexts_with_integration_events_are_listed_with_their_types` (`integration_events.rs`) checks the listing since |
| `agent_application` `event_verification.rs` | 0 | | | | `retired_verification_events_are_accepted_unread`, new; no test since the removal of the event store, with which the check went (`model/BEHAVIOUR-CHANGES.md`, B-36) |

The `README.md` of the aggregate of `agent_verification`, which listed its fields, is not moved: the model describes
them.

Unrecorded differences found by the ported tests: none.

New tests at the cut-over: `the_protocol_routes_answer_as_before` and `the_protocol_routes_answer_the_recorded_bug_fixes`
(written against `agent_verification` first), `the_bridge_publishes_the_events_after_its_start_numbered_per_request`,
`the_application_bridges_the_verification_events_after_its_start`, `retired_verification_events_are_accepted_unread`,
`every_verification_error_maps_to_a_problem_type`, the read-model scenarios through HTTP. Two of them are gone:
`the_bridge_publishes_the_events_after_its_start_numbered_per_request` with the bridge, at the cut-over of event
publishing (`model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-12), and
`retired_verification_events_are_accepted_unread` with the check of the event store (`model/BEHAVIOUR-CHANGES.md`, B-36).

Verified: `cargo test --workspace` with the binary of EventSourcingDB 1.3.0; clippy of the workspace; the OpenAPI
documents regenerated (one change: the description of the `413` of `POST /v0/authorization_requests` names a request or
request object too large to be kept); the integration events
documentation unchanged. The interactive authorization flow through the routes with the adapter over the facade was
not verified at the cut-over, although it was written so here: only the creation ran through the real adapter, the
tests of the follow-up replaced the verification with a fake. Since the review of the cut-over, the tests of the
`interactive` module of `par.rs` present a credential of the test wallet through the real adapter and relying party.

Not verified:

- the container path of the database tests, and the restart flow of the application with the event stores Postgres and
  MongoDB (Docker only, not available where this was written);
- several instances on one EventSourcingDB, and a reconnect of the bridge after EventSourcingDB went away;
- the status check of presented credentials with a status (no fake serves a status list);
- a wallet in a flow at the moment of an update; it follows from V-B-15.

### TODOs

Moved with code, unchanged: `TODO(oid4vc)` in `generic_oid4vc.rs` and before signing in `relying_party.rs`; the TODO on
the display data of the identity context, which the aggregate had twice, once per kind of request, and which is once in
`with_display` of `relying_party.rs`, the function both kinds share now; the TODOs of the response schemas and
of the standardized error in `agent_api_http`; the TODOs of the adapter (configurable claims, invalidating `state`).
Deleted with code at the cut-over, without asking: the TODO of `agent_verification`'s aggregate tests to add `did:web`
("Probably should be moved to E2E test"), twice. Restored in the review of the cut-over, word for word, on the two
tests of `relying_party.rs` the two tests it stood on were ported to. None names a deleted file.

### Review of the cut-over

Step 4 of `model/MIGRATION.md`: the findings of an independent review of the cut-over, each checked against the code
before it was acted on; all were confirmed. What changed is listed per item in `BEHAVIOUR-CHANGES.md`, section "Review
of the cut-over".

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| How is a response bound to its interactive authorization? | The authorization context generates a UUID per interactive authorization as the `state` of its OpenID4VP request and takes a follow-up only with a response of that `state` (A-B-31). | Key the request here by the `auth_session` and keep the issuer state as its `state` | The `state` is part of the IDs of the integration events of a request, which subscribers receive. |
| How is a verified response recognized when a follow-up is retried? | The relying party verifies it again, and its decoded VP token is compared with the one recorded; equal, nothing is written and the use case answers as verified (V-B-19). | Record the VP token as presented, or a digest of it | The event holds the decoded token; a new field holding the presented token would add to the event size and to what is kept. |
| Which use cases wait for the read model? | Those of the routes, once per use case with one deadline, and not while its projection has stopped (V-B-20). | Every command, 5 seconds each | Nothing in the authorization context reads the read model; a stopped projection does not catch up. |
| Are verified or replaced requests taken out of the read model after a time? | No. | Take them out after a time | `GET /v0/authorization_requests/<id>` answers the result of a verified request, which clients poll; taking it out would answer `404`. |
| Where is the detail of a refusal logged? | On the line `Command rejected` of `eventsourcingdb::execute_with_detail`, as a sensitive value. | A second line in the facade | One line per refusal (`docs/logging/README.md`). |
