# Findings: verification

What came up while `agent_verification` was written down as an ESDM model of the code as it is.

**Checked by running:** every command, event, error and invariant name; all 21 scenarios of the aggregate against the
`cqrs-es` aggregate; all 10 read-model scenarios through the routes; scenario data against the model's schemas
(in a scratch checkout, not part of this repository). **Checked by reading only:** policy, event handler, actors, value objects,
domain services and the routes' own behaviour. Each finding says which.

## 1. Not modelled, and why

| What | Why |
| --- | --- |
| Entities | The aggregate has no part with an identity of its own. |
| Process managers, dynamic consistency boundaries | None exist: the two commands of `POST /v0/authorization_requests` are a policy without state, and every rule is decided within one request. |
| Building and signing of requests, and the check of an ID token, as domain services | They are methods of libraries called inside the command handlers, and named by the commands' constraints and the invariants. Only the check of a VP token and of a credential's status are services. |
| Client metadata, claims of ID tokens and credentials | Open objects; their shape belongs to the protocol libraries (`siopv2`, `oid4vp`). |
| HTTP status codes | Only where a constraint needs one. |

## 2. Deliberate differences from the code

| Topic | Code | Model |
| --- | --- | --- |
| Names | `AuthorizationRequestCreated`, `AuthorizationRequestObjectSigned`, `FormUrlEncodedAuthorizationRequestCreated` | `created`, `object-signed`, `form-url-encoded-created`; the events of the responses keep their names |
| Errors | five variants of `AuthorizationRequestError` | four invariants; `AuthorizationRequestBuilderError` was not reached in any test and has none |
| `InvalidOID4VPAuthorizationResponse` | one variant for a repeated response, a response of the wrong kind and an invalid VP token | one invariant, `verified-once-and-vp-token-valid`, naming all three |
| Values that depend on keys and configuration | DIDs, client IDs, JWTs | placeholders (`<DID of the verifier>`), computed by the test |
| Value objects | types of `siopv2`, `oid4vp`, `dcql` and two untagged enums of `generic_oid4vc.rs` | four value objects; `unicore.rust-type` names the type |
| Read model | one view by ID and one of all, both holding the aggregate struct | one read model with a query per route |

## 3. Inconsistencies, dead code, bugs, improvements

Paths without a crate are in `agent_verification/src/`.

### Bugs and risky behaviour

| Finding | Where | Verified |
| --- | --- | --- |
| An empty DCQL query (`{"credentials": []}`) is accepted. | `authorization_request/aggregate.rs:49` | ran; scenario `create-oid4vp-request-with-empty-dcql-query` |
| A query is not validated when created: duplicate credential IDs and formats the instance can never verify (`ldp_vc`, `mso_mdoc`) are taken, and the wallet's response fails later. `dcql` offers a validation that is never called. | `authorization_request/aggregate.rs:49` | ran |
| If the instance has no DID for the preferred method, creating a request panics instead of returning an error. | `authorization_request/aggregate.rs:60` | reading |
| `id_token_signed_response_alg` is the first enabled algorithm, not the preferred one. | `services.rs:41` | reading |

### Inconsistencies

| Finding | Where | Verified |
| --- | --- | --- |
| `PresentationFailed` is a documented integration event that nothing publishes. A refused response leaves no event at all. | `integration_events.rs:45`, `docs/integration-events.md:144` | reading, inventory |
| A second response of either kind is refused with "Nonce has already been validated", under the error for invalid OpenID4VP responses, also for SIOPv2. | `authorization_request/aggregate.rs:189` | ran |
| The response to `POST /v0/authorization_requests` is the form-encoded request; a caller who let the route choose the `state` has to parse the ID out of it or list all requests. | `agent_api_http/src/v0/verification/authorization_requests.rs:26` | reading |
| A refused authorization response answers `400` without saying what was wrong; an unknown request answers `500`. | `agent_api_http/src/v0/verification/error.rs` | reading |
| For interactive authorization, `response_mode` becomes `iae_post` only in the copy handed out, not in the stored request or its events; the command's `alternative_response_mode` is there for this but every caller passes `None`. | `infrastructure/adapters/verification-authorization/src/lib.rs:121`, `authorization_request/command.rs:15` | reading |
| The adapter asks for one fixed credential query. | `infrastructure/adapters/verification-authorization/src/lib.rs:32` (TODO) | reading |
| Logo and name shown to the wallet come from the configuration, not from the identity profile; without a display name, `client_name` is empty. | `authorization_request/aggregate.rs:80`, `:117` (TODOs), `:119` | reading |
| `CONTEXT.md` names aggregates `Presentation` and `VerificationRequest` and a file `src/presentation/aggregate.rs`; none exists. | `CONTEXT.md:22` | reading |

### Dead code and tests

| Finding | Where | Verified |
| --- | --- | --- |
| `authorization_request/queries.rs` is no module of the crate. Its `AuthorizationRequestView` handles three of the five events and would not compile. | `authorization_request/queries.rs:1` | reading |
| `AuthorizationRequestBuilderError` can only follow from a missing field that the handler always sets. | `authorization_request/aggregate.rs:106`, `:142` | reading |
| A test changes the preferred DID method for the whole process and leaves it changed, against ADR 0003. | `authorization_request/aggregate.rs:341` | reading |

### Improvements

- Refuse an empty or invalid DCQL query, and a `state` already in use, when the request is created.
- Publish an event for a refused response, or remove `presentation.failed` from code and documentation.
- Return the request ID from `POST /v0/authorization_requests`.
- Split `InvalidOID4VPAuthorizationResponse` into "already answered", "wrong kind" and "invalid VP token".

## 4. Choices made for the model

| Question | Choice |
| --- | --- |
| The actor `instance` | Reads through the redirect route and signs by policy; it is the caller `Internal` or no caller at all. |
| The credential status check is used by the holder context too | Modelled in each context that uses it, since a domain service belongs to one context. |
| Identity of the aggregate | The `state` parameter, chosen by the caller or the route. |
