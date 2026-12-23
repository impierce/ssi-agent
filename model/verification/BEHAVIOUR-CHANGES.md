# Behaviour changes of `bc-verification`

Where the verification context on `bounded-contexts/bc-verification` behaves differently from the context before, on
`agent_verification` and `cqrs-es`, as a wallet, a client or an operator would observe it. The decisions behind them
are in `FINDINGS.md`, sections 8 and 9.

- **Cut over:** `agent_verification` was removed at the cut-over (step 3 of `model/MIGRATION.md`). Both implementations
  passed the model, `agent_verification` with the known differences of the entries V-B-1 to V-B-3, at `5386bdda`
  (branch `claude/foundation-verification`). The last commit with both is `883cd9fd`: after `5386bdda` only a record and
  the tests of the protocol routes, written against `agent_verification`, were added (the review of the cut-over read
  the commits between, and did not run them again). The `beta` branch is the reference for the behaviour before.
- **Scope:** the commands, events, read model and queries of the context, the facade
  (`bc-verification/src/facade.rs`) with what it asks of the relying party of the instance, the integration events of
  the context, and, since the cut-over, the routes `/v0/authorization_requests`, `/request/<request_id>` and
  `/redirect`, the use of the context by the authorization context and the start of the application (section
  "Cut-over").
- **Type of an entry:** "bug fix" where `bc-verification` fixes a bug of `agent_verification`; "foundation
  (ArchitectureKit)" or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it
  was decided while building `bc-verification`.
- **What the model describes:** the behaviour of `bc-verification`. Its aggregate and read-model scenarios pass against
  `bc-verification`, the read-model scenarios also through the HTTP API (`agent_api_http/tests/verification.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-verification/src/conformance.rs`). Until the cut-over, `agent_verification` listed exactly those scenarios as
  known differences.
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
  and its integration event `presentation.verified` was published when it was verified. Since the review of the
  cut-over, the authorization context creates the request of each interactive authorization under a `state` of its
  own (`model/authorization/BEHAVIOUR-CHANGES.md`, A-B-31), so a creation under a used `state` comes from the
  management route, under a `state` the API client chose.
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
| V-B-6 | A command that loses a race fails with `AggregateConflict` with the event stores Postgres and MongoDB; the in-memory store detects none. | Every command declares "state as read"; a conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again. Of two responses verified at the same time for one request, one is written; a response decided on a request created again meanwhile is not written (tests `two_responses_for_one_request_are_verified_once`, `a_creation_racing_a_response_wins_over_it`, which holds the response until the creation was written). In the other order, a response written while a creation under its `state` is decided, the creation conflicts: `503` `persistence#aggregate-conflict` at `POST /v0/authorization_requests`, and at `/auth/par` the interactive request is answered `503` (A-B-31), which its `state` of its own, a UUID, makes all but impossible (not tested). | `facade.rs` | foundation (ArchitectureKit) |
| V-B-7 | Events carry the caller's type (`anonymous`, `internal`, an actor's ID and type) and the time as metadata; the integration events carry them as `callerid` and `callertype`. | No caller: EventSourcingDB records the time of an event, not who caused it. The integration events carry the time of the event and no caller. | `facade.rs`, `integration_events.rs` | choice |
| V-B-8 | The command handler logs `Executing command`, `Command rejected` with the message of the refusal, `Command failed`, and the event store `Event committed`, each with the aggregate ID, the request's `state`. The message of a refused response carries its detail. | The same lines, at the same levels, with the operation names of `agent_verification`, but with the segment of the subject as aggregate ID. The message of a refused response no longer carries its detail (`Invalid SIOPv2 Authorization Response`, `Invalid OID4VP Authorization Response`); the detail is a sensitive value (`dev.log_sensitive_values`) on the one line `Command rejected` (`eventsourcingdb::execute_with_detail`); until the review of the cut-over, the facade logged it on a second line, `Authorization request refused a command`, at `debug`. The protocol crate `oid4vp` logs the nonce of a request in its span `validate_vp_token`, at `info` and `error` too (`FINDINGS.md`, section 8, "Workarounds and wishes"). It also logs `Verification read model behind a command` and `Verification projection reconnects` at `warn`. | `error.rs`, `facade.rs` | choice |
| V-B-9 | The route that creates a request asks the checker whether the caller may create it, creates it, then whether the instance may sign it, signs it, then whether it may read it back. | Every question of a use case is asked before the request is built or anything is written: a refused question leaves nothing behind, also the question about signing (test `questions_are_asked_before_anything_is_built_or_written`). The questions, callers and operation names are those of before. | `facade.rs` | choice |
| V-B-10 | The aggregate builds the request inside the command, with the DID of the instance; a DID that cannot be resolved ends the request with a panic. | The facade builds the request before the decision (`ports::RelyingParty::build_request`); a failure to build it is `VerificationError::AuthorizationRequestBuilderError` and writes nothing. | `facade.rs`, `relying_party.rs` | choice |
| V-B-11 | The routes and the authorization context read the request back from the view after creating it. | The use cases answer from the events they wrote: the request by reference, and the OpenID4VP request for the authorization context; a use case of the routes then waits for the read model to show what its commands wrote, up to 5 seconds for all of them together (V-B-20). | `facade.rs` | choice |
| V-B-19 | The authorization context's follow-up verified its response through the command of `agent_verification`; a response to a request verified already was refused (`Nonce has already been validated.`), also the response the request was verified with. | The use case of the authorization context (`verify_openid4vp_response`) takes an OpenID4VP response to a request verified already again, writing nothing, if the relying party verifies it to the decoded VP token recorded: the identical response, or another presentation of the same credentials for the same request; any other is refused as before. So a follow-up retried after the authorization context failed to write its decision, a conflict or a failure of the store, completes instead of being refused. The relying party is asked again, and fetches status lists again. The event holds the decoded VP token, not the token as presented, so the comparison is of the decoded credentials. `POST /redirect` refuses a second response as before (test `the_authorization_context_may_present_the_verified_response_again`, `the_adapter_takes_a_verified_response_again`). | `request.rs` (`verify_openid4vp_response_again`), `facade.rs` | choice |
| V-B-20 | A command answered after its views were updated, which `cqrs-es` did within the command. | A use case of the routes waits for the read model once, after its commands, up to 5 seconds for all of them together: `POST /v0/authorization_requests` after signing, or after a failed signing for the creation; `POST /redirect` after the verification. It does not wait while the projection of the read model has stopped, and stops waiting when it stops; the use cases of the authorization context do not wait, since nothing there reads the read model. Until the review of the cut-over each command waited up to 5 seconds, so that with the projection stopped `POST /v0/authorization_requests` answered 10 seconds late, and the authorization context 5 seconds at the creation and at the follow-up (test `no_use_case_waits_for_a_stopped_read_model`). | `facade.rs` | foundation (ArchitectureKit) |

## Read models and queries

| ID | Before (`agent_verification`) | After (`bc-verification`) | Where | Type |
| --- | --- | --- | --- | --- |
| V-B-12 | The views by ID and of all are kept by the event store's view repository; a command answers after its views are updated. | The read model is in memory, rebuilt from all events at every start; `Verification::start` returns once it has caught up. Each instance has a read model of its own (test `rebuilds_the_read_model_on_a_new_start`). EventSourcingDB keeps the members of objects in lexicographic order, so the members of the decoded VP token and of the open objects of a request (client metadata) come back so; arrays keep their order. In memory are every request created since the first event and, for a verified OpenID4VP response, its decoded VP token with every claim of the presented credentials, until the instance stops; a request created again replaces what was held for its `state`. Nothing but the events in the database bounds it, up to 64 KiB per request and per verified response (V-B-5); a verified request is not taken out, since the queries answer its result. The start reads every request event twice, once for the read model, within `eventsourcingdb.start_timeout_ms`, once for the bridge of the integration events, which the application waits for up to 30 seconds and then serves anyway (V-B-17; superseded by the cut-over of event publishing, `model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-7 and P-B-12: there is no bridge, and the integration event stream starts at the last event stored when the instance starts, so the start reads the request events once). With several instances on one database, `GET /v0/authorization_requests/<id>`, the list and `GET /request/<id>` on another instance than the one that created the request can answer `404` or an earlier state until its projection has read the events; with Postgres and MongoDB the instances shared the views. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

Apart from V-B-1, no difference was found in what the queries answer: until the cut-over, the read-model scenarios
passed against the projection and queries of `bc-verification` and, but for
`read-request-created-again-after-verification`, against the views of `agent_verification` behind the routes. Since the
cut-over they run on `bc-verification` behind the routes.

## Cut-over

What a wallet, a client or an operator observes differently since the routes of the verification context, the
authorization context and the start of the application use `bc-verification`, and `agent_verification` is gone. The
protocol routes keep their paths, requests, answers and error responses: the status codes, content types and bodies of
`GET /request/<request_id>` and `POST /redirect` are pinned by `the_protocol_routes_answer_as_before`
(`agent_api_http/src/v0/verification/protocol_responses.rs`), written against `agent_verification` and passing unchanged
on `bc-verification`; `the_protocol_routes_answer_the_recorded_bug_fixes` pins the two outcomes V-B-1 and V-B-3 change.

| ID | Before (`agent_verification`) | After (`bc-verification`) | Where | Type |
| --- | --- | --- | --- | --- |
| V-B-13 | Requests and responses of any size are recorded. | `POST /v0/authorization_requests` answers a request, or a request object, too large to be kept (V-B-5) with `413` `verification#authorization-request-too-large`; for a request object too large, the request was created before and stays, without request object, in the list and at `GET /v0/authorization_requests/<id>` (`GET /request/<id>` answers `404`); the description of its `413` in the OpenAPI documents says so. `POST /redirect` answers a response too large to be kept with `400` without detail, as any refused response; the authorization context refuses it as an invalid presentation (`400` `invalid_request` at `/auth/par`). | `agent_api_http/src/v0/verification/error.rs`, `relying_party/redirect.rs` | choice |
| V-B-14 | A command that loses a race fails with `AggregateConflict` with the event stores Postgres and MongoDB, answered `503` `persistence#aggregate-conflict`; a failure of the event store is answered as the routes answer it. | With every configuration (V-B-6): a conflict is answered `503` `persistence#aggregate-conflict` at `POST /v0/authorization_requests` and `POST /redirect`, a failure of EventSourcingDB as the other contexts answer it (`persistence#database-connection-error`, `persistence#outcome-unknown`, ...). The read routes read the read model in memory and do not fail on the store. The OpenAPI documents list the `503` of both routes and the `500` of `/redirect` since the review of the cut-over. | `error.rs` | foundation (EventSourcingDB) |
| V-B-15 | Authorization requests and responses are events of the aggregate type `authorization_request` in the event store. | They are events of EventSourcingDB. Those recorded before the update are not carried over: a request created before is unknown afterwards (`404` at `GET /v0/authorization_requests/<id>`, `GET /request/<id>` and `POST /redirect`, missing from the list), so a client waiting for a response creates the request again, and an interactive authorization in progress starts again. The earlier events stay in the event store, unread; the verification of persisted events accepts them unread (superseded by `model/BEHAVIOUR-CHANGES.md`, B-36: UniCore neither opens nor checks the event store; that check and its test went with it). There is no way back: an earlier release reads none of what is recorded after the update. | `agent_application/src/event_verification.rs` | choice |
| V-B-16 | The context is built with the other contexts on the event store. | UniCore starts the verification context on EventSourcingDB after the holder context and before the authorization context, and does not start without it (`Failed to start the verification context ...`). It logs `Verification context runs on EventSourcingDB` at `info`. `/readyz` answers `503` while the projection of its read model (`verification-authorization-requests`) or the bridge of its integration events (`event-bus-verification-bridge`) has not caught up or has stopped; one that stops with a failure is logged once at `error` with `context` `verification` or `verification-consumers`. **Superseded** in part by P-B-12: the bridge and the context `verification-consumers` are gone, and `/readyz` answers `503` while the integration event stream (`integration-event-stream`) has not caught up or has stopped. | `agent_application/src/verification.rs`, `lib.rs` | foundation (EventSourcingDB) |
| V-B-17 | The integration events `presentation.requested` and `presentation.verified` are published by a query of `cqrs-es` after the events are committed, in the writing process, with the caller; with the event store MongoDB also from its change stream, and the catch-up of server-sent events reads them from MongoDB. | A bridge of the application, a projection of the request events, publishes them to the event bus with the same types, payloads and IDs (`authorization_request:<state>:<sequence>`), the time of the event and no caller (V-B-7), for the events written after the start of the process. An event written but not yet bridged when a process stops is published by no instance; with several instances on one database, each publishes every event to its own event bus. The MongoDB change stream and its catch-up no longer carry them; the numbering of a request continues after it is created again. **Superseded** by the cut-over of event publishing (P-B-1, P-B-2, P-B-7, P-B-21): the bridge and the event bus are gone. The integration event stream turns the stored request events into the integration events; their `id` is the ID of the stored event, a decimal position, no longer `authorization_request:<state>:<sequence>`, so nothing is numbered per request; the catch-up of server-sent events reads them from EventSourcingDB with every configuration (test `the_application_bridges_the_verification_events_after_its_start`, which reads them from the stream; the two tests of the bridge's numbering went with the bridge). The request of an interactive authorization has a UUID of its own as `state` since the review of the cut-over (A-B-31), so its events carry that UUID as request ID and `state`, no longer the issuer state. | `agent_application/src/verification.rs` | foundation (EventSourcingDB) |
| V-B-18 | The authorization context's interactive authorization creates and verifies its OpenID4VP request through the command handlers and views of `agent_verification`, under the issuer state of the request, or the empty string without one, as `state`. | Through the facade (`create_openid4vp_request`, `verify_openid4vp_response`). Since the review of the cut-over, each interactive authorization has an OpenID4VP request of its own, under a UUID the authorization context generates, and a response is taken only for the request of its `auth_session` (A-B-31): a second interactive authorization with the issuer state of an earlier one, or without issuer state, completes with a code whether the earlier one is pending or verified; a follow-up whose `openid4vp_response` is a SIOPv2 response, or whose `state` is not that of the request of its `auth_session`, is refused with `400` `invalid_request` before a response is verified; one with a presentation too large to be kept is refused with `400` `invalid_request`. The follow-ups that completed before with an OpenID4VP presentation complete as before. Tests of the `interactive` module of `agent_api_http/src/v0/authorization/authorization_server/par.rs`: `a_presentation_the_verification_context_verifies_completes_with_a_code`, `interactive_authorizations_with_one_issuer_state_complete_each`, `an_interactive_authorization_after_a_verified_one_completes`, `a_response_to_the_request_of_another_authorization_is_refused`, `a_siopv2_follow_up_is_refused`, with the adapter over the facade and a presentation of the test wallet. | `infrastructure/adapters/verification-authorization` | bug fix |

## Review of the cut-over

What the review of the cut-over (step 4 of `model/MIGRATION.md`) changed or recorded, per item of its worklist; each
finding was checked against the code before it was acted on. The new entries are V-B-19 and V-B-20, and A-B-31 of the
authorization context; V-B-1, V-B-6, V-B-8, V-B-11 to V-B-14, V-B-17 and V-B-18 are amended.

| Item | Done |
| --- | --- |
| V1 (W1, WR3) | Verified: the adapter passed SIOPv2 responses on, and interactive authorizations shared a request under the issuer state or the empty string. Each interactive authorization has an OpenID4VP request of its own under a UUID, recorded as `presentation_request_state`; the follow-up takes only an OpenID4VP response of that `state` (A-B-31). Tests through `/auth/par` with the real adapter and a presentation of the test wallet; V-B-1 and V-B-18 corrected. |
| V2 (W2) | Verified. `AuthorizationRequest` is read from the latest `created` on (`from_latest`); test `a_command_reads_the_request_from_its_latest_creation`. |
| V3 (W3) | Verified. The port answers `PresentationRequestError`: too large `400` `invalid_request`, conflict `503` `persistence#aggregate-conflict` at `/auth/par` (A-B-31). |
| V4 (W4, WR4) | Verified. The use case of the authorization context takes the verified response again without writing (V-B-19); `/redirect` unchanged. |
| V5 (W5) | Verified. One deadline per use case of the routes, no wait while the projection has stopped, none in the use cases of the authorization context (V-B-20). |
| V6 (W6) | Verified. `VerificationServices::for_did_method`; the variants of a verifier on `did:jwk` are ported to `relying_party.rs` (`builds_and_signs_requests_of_a_verifier_on_did_key_and_did_jwk` and the two verification tests). |
| V7 (W7) | Verified. The TODO to add `did:web` is back, word for word, in `verifies_siopv2_responses_of_did_key_and_did_jwk_holders` and `verifies_oid4vp_responses_of_did_key_and_did_jwk_holders_and_refuses_another_nonce`, the two tests the two it stood on were ported to. |
| V8 (W8) | Verified. The log test captures `eventsourcingdb`, `architecturekit` and the protocol crates, asserts the lines of the commands by segment, and the absence of the holder DID, a claim value and the VP token; it found the nonce in the span of `oid4vp` (V-B-8). |
| V8 (W9) | Verified. Test of the numbering after a request is created again; the bridge test reads the queued events with `now_or_never` instead of waiting 100 ms. Both tests went with the bridge at the cut-over of event publishing (P-B-12). |
| V8 (W10) | Verified. `503` at `POST /v0/authorization_requests`, `500` and `503` at `/redirect`, and `503` at `/auth/par` in the annotations; the OpenAPI documents regenerated (V-B-14). |
| V8 (W11) | Verified. A refusal is logged once, on `Command rejected`, with its detail as a sensitive value (V-B-8). |
| V9 (WR1) | V-B-18 rewritten; its claims are tested through `/auth/par`, the presentation too large to be kept included (`a_presentation_too_large_to_be_kept_is_refused`). |
| V9 (WR2) | `FINDINGS.md`, section 9: the flow through the routes with the adapter is verified since the review; before, only the creation ran through the real adapter. |
| V9 (WR3) | Recorded in `FINDINGS.md`, section 8, "Requests that share a `state`"; for interactive authorizations resolved by A-B-31. |
| V9 (WR4) | Recorded in `FINDINGS.md`, section 8: the retry of a follow-up (V-B-19) and of `/redirect` after a `503`, which verifies again. |
| V9 (WR5) | Recorded in V-B-12 and the migration guide. Verified or replaced requests are not taken out of the read model: `GET /v0/authorization_requests/<id>` answers the result of a verified request, which clients read. |
| V9 (WR6) | Verified by reading the commits: `883cd9fd` is the last commit with both implementations; named here, in `FINDINGS.md` and in `model/MIGRATION.md`. The conformance of `agent_verification` is marked as historical. |
| V9 (WR7) | `FINDINGS.md`, section 8: no "as before" for a request object too large; the `413` with the request left; the thresholds measured for the source `https://unicore.test`. |
| V9 (WR8) | V-B-6 records the order in which the response writes first. |
| V9 (WR9) | Nothing: the commit is pushed and pull requests are squash-merged; the commits of the review follow the rule. |
