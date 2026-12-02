# Behaviour changes of `bc-verification`

Where the verification context on `bounded-contexts/bc-verification` behaves differently from the context before, on
`agent_verification` and `cqrs-es`, as a wallet, a client or an operator would observe it. The decisions behind them
are in `FINDINGS.md`, section 8.

- **Both pass:** `agent_verification` passes the model with the known differences of the entries V-B-1 to V-B-3; both
  implementations pass at commit `5386bdda` (branch `claude/foundation-verification`).
- **Scope:** the commands, events, read model and queries of the context, the facade
  (`bc-verification/src/facade.rs`) with what it asks of the relying party of the instance, and the integration events
  of the context.
- **Type of an entry:** "bug fix" where `bc-verification` fixes a bug of `agent_verification`; "foundation
  (ArchitectureKit)" or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it
  was decided while building `bc-verification`.
- **What the model describes:** the behaviour of `bc-verification`. Its aggregate and read-model scenarios pass against
  `bc-verification`.
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-verification/src/conformance.rs`). `agent_verification` lists exactly those scenarios as known differences
  (`known_differences_are_documented` in `agent_verification/src/conformance.rs`).
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  What is checked inside a response of the right kind, how responses are told apart when parsed, which key signs a
  request object and what the client ID is are kept.

## Entries with scenarios

### V-B-1: A creation under a used `state` starts the request over

- **Type:** bug fix
- **Before:** `create-authorization-request` under a `state` that has a request replaces the request and its request by
  reference, and keeps the signed request object, the ID token or decoded VP token, the response's `state` and
  `validated`. After a verified response, no response to the new request is taken (`InvalidOID4VPAuthorizationResponse`),
  and the read model shows the new request with the earlier response. The authorization context creates the request
  of an interactive authorization under the issuer state of its request, or the empty string without one, so a second
  interactive authorization with the same issuer state was not completed once the first was.
- **After:** the request starts over: the request and its request by reference are replaced, and the earlier request
  object and verified response no longer count, so a response to the new request is verified. A reader of the read
  model (`GET /v0/authorization_requests/<id>`, the list) sees the new request without the earlier response: `id_token`,
  `vp_token`, `state` and `signed_authorization_request_object` are `null` and `validated` is `false` until the new
  request is signed and answered. `GET /request/<id>` answers `404` for a request created again until its request
  object is signed again; the management route signs it in the same request. The earlier response stays in the events,
  and its integration event `presentation.verified` was published when it was verified.
- **Scenarios:** `verify-response-of-request-created-again-after-verification`, `read-request-created-again-after-verification`

### V-B-2: A response is taken only for a created request

- **Type:** bug fix
- **Before:** `agent_verification` made this check for OpenID4VP responses only.
- **After:** a response of either kind to a request never created is refused with `MissingAuthorizationRequest`,
  before the relying party is asked, and nothing is written.
- **Scenarios:** `verify-siopv2-response-of-unknown-request`

### V-B-3: A response is taken only for a request of its kind

- **Type:** bug fix
- **Before:** `agent_verification` made this check for OpenID4VP responses only.
- **After:** a SIOPv2 response to an OpenID4VP request is refused with `InvalidSIOPv2AuthorizationResponse`, before the
  relying party is asked, and nothing is written; an OpenID4VP response to a SIOPv2 request is refused with
  `InvalidOID4VPAuthorizationResponse`, as before. A response after a verified one is refused with
  `InvalidOID4VPAuthorizationResponse` first, whatever its kind, as before.
- **Scenarios:** `verify-siopv2-response-to-oid4vp-request`

## Commands and events

| ID | Before (`agent_verification`) | After (`bc-verification`) | Where | Type |
| --- | --- | --- | --- | --- |
| V-B-4 | Events are stored by aggregate type `authorization_request` and ID, the request's `state`, with their Rust variant name and version `1`. | On the subjects `/verification/authorization-request/<segment>`, where the segment is a name-based UUID (version 8, SHA-256) of a fixed namespace, the aggregate and the `state`; with the types `com.impierce.unicore.verification.authorization-request.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. The `state` stays what wallets and clients see. | `lib.rs` (`subjects::segment`), `schemas.json` | foundation (EventSourcingDB) |
| V-B-5 | Requests, request objects and responses of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `AuthorizationRequestError::TooLarge`: a request with a large DCQL query or `state`, the request object of such a request, and a verified OpenID4VP response whose decoded VP token is large. Measured with the credentials of the tests: one credential with a claim of up to 64,356 characters, 46 credentials with a claim of 1 KiB each, 14 of 4 KiB, 3 of 16 KiB (`FINDINGS.md`, section 8). | `request.rs` | foundation (EventSourcingDB) |
| V-B-6 | A command that loses a race fails with `AggregateConflict` with the event stores Postgres and MongoDB; the in-memory store detects none. | Every command declares "state as read"; a conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again. Of two responses verified at the same time for one request, one is written; a response decided on a request created again meanwhile is not written (tests `two_responses_for_one_request_are_verified_once`, `a_creation_racing_a_response_wins_over_it`). | `facade.rs` | foundation (ArchitectureKit) |
| V-B-7 | Events carry the caller's type (`anonymous`, `internal`, an actor's ID and type) and the time as metadata; the integration events carry them as `callerid` and `callertype`. | No caller: EventSourcingDB records the time of an event, not who caused it. The integration events carry the time of the event and no caller. | `facade.rs`, `integration_events.rs` | choice |
| V-B-8 | The command handler logs `Executing command`, `Command rejected` with the message of the refusal, `Command failed`, and the event store `Event committed`, each with the aggregate ID, the request's `state`. The message of a refused response carries its detail. | The same lines, at the same levels, with the operation names of `agent_verification`, but with the segment of the subject as aggregate ID. The message of a refused response no longer carries its detail (`Invalid SIOPv2 Authorization Response`, `Invalid OID4VP Authorization Response`); the facade logs `Authorization request refused a command` at `debug` with the detail only as a sensitive value (`dev.log_sensitive_values`). It also logs `Verification read model behind a command` and `Verification projection reconnects` at `warn`. | `error.rs`, `facade.rs` | choice |
| V-B-9 | The route that creates a request asks the checker whether the caller may create it, creates it, then whether the instance may sign it, signs it, then whether it may read it back. | Every question of a use case is asked before the request is built or anything is written: a refused question leaves nothing behind, also the question about signing (test `questions_are_asked_before_anything_is_built_or_written`). The questions, callers and operation names are those of before. | `facade.rs` | choice |
| V-B-10 | The aggregate builds the request inside the command, with the DID of the instance; a DID that cannot be resolved ends the request with a panic. | The facade builds the request before the decision (`ports::RelyingParty::build_request`); a failure to build it is `VerificationError::AuthorizationRequestBuilderError` and writes nothing. | `facade.rs`, `relying_party.rs` | choice |
| V-B-11 | The routes and the authorization context read the request back from the view after creating it. | The use cases answer from the events they wrote: the request by reference, and the OpenID4VP request for the authorization context; then each command waits up to 5 seconds for the read model. | `facade.rs` | choice |

## Read models and queries

| ID | Before (`agent_verification`) | After (`bc-verification`) | Where | Type |
| --- | --- | --- | --- | --- |
| V-B-12 | The views by ID and of all are kept by the event store's view repository; a command answers after its views are updated. | The read model is in memory, rebuilt from all events at every start; `Verification::start` returns once it has caught up. Each instance has a read model of its own (test `rebuilds_the_read_model_on_a_new_start`). EventSourcingDB keeps the members of objects in lexicographic order, so the members of the decoded VP token and of the open objects of a request (client metadata) come back so; arrays keep their order. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

Apart from V-B-1, no difference was found in what the queries answer: the read-model scenarios pass against the
projection and queries of `bc-verification` and, but for `read-request-created-again-after-verification`, against the
views of `agent_verification` behind the routes.
