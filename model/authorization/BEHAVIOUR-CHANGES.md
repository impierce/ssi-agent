# Behaviour changes of `bc-authorization`

Where the authorization context on `bounded-contexts/bc-authorization` behaves differently from the context before, on
`agent_authorization` and `cqrs-es`, as a wallet, a client or an operator would observe it. The decisions behind them
are in `FINDINGS.md`, sections 8 and 9.

- **Cut over:** `agent_authorization` was removed at the cut-over (step 3 of `model/MIGRATION.md`). The last commit at
  which both implementations passed the model, `agent_authorization` with the known differences of the entries A-B-1
  to A-B-6, is `cb1b85b8` (branch `claude/foundation-authorization`). The `beta` branch is the reference for the
  behaviour before.
- **Scope:** the commands, events, read models and queries of the context, the facade
  (`bc-authorization/src/facade.rs`) with what it asks of the verification and issuance contexts and of the signer,
  and, since the cut-over, the routes under `/auth` and the start of the application (section "Cut-over").
- **Type of an entry:** "bug fix" where `bc-authorization` fixes a bug of `agent_authorization`; "foundation
  (ArchitectureKit)" or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it
  was decided while building `bc-authorization`.
- **What the model describes:** the behaviour of `bc-authorization`. Its aggregate and read-model scenarios pass
  against `bc-authorization`, the read-model scenarios also through the context behind the routes
  (`agent_api_http/tests/authorization.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-authorization/src/conformance.rs`). Until the cut-over, `agent_authorization` listed exactly those scenarios as
  known differences.
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  The design questions and protocol matters among them are kept, not decided.

## Entries with scenarios

### A-B-1: A request is created once

- **Type:** bug fix
- **Before:** `create-oauth2-authorization-request` on a request that exists replaces its fields and keeps its consent
  status (finding "`create-oauth2-authorization-request` is not checked to be new"). Through the routes it cannot
  happen, since every request gets a new ID.
- **After:** it is refused with `OAuth2AuthorizationRequestError::AlreadyCreated`. The read model still takes such
  histories, which `bc-authorization` does not write (`read-request-created-again-after-rejection`).
- **Scenarios:** `create-request-again`

### A-B-2: Decisions are made on created requests only

- **Type:** bug fix
- **Before:** granting or rejecting consent on a request never created publishes `expired` with an empty request ID,
  and so does a verified OpenID4VP response; the routes read the request first and send no command for an unknown
  one (finding "A decision on a request never created publishes `expired` with an empty ID").
- **After:** `grant-consent`, `reject-consent` and `submit-openid4vp-response` on a request never created are refused
  with `OAuth2AuthorizationRequestError::NotFound`, before the response is verified.
- **Scenarios:** `grant-consent-of-unknown-request`, `reject-consent-of-unknown-request`, `submit-response-to-unknown-request`

### A-B-3: A code is created once

- **Type:** bug fix
- **Before:** `create-authorization-code` on a code that exists replaces its fields and keeps it redeemed (finding
  "`create-authorization-code` is not checked to be new"). Through the routes it cannot happen, since every code is a
  new UUID.
- **After:** it is refused with `AuthorizationCodeError::AlreadyCreated`. The read model still takes such histories
  (`read-code-created-again-after-redemption`).
- **Scenarios:** `create-code-again`

### A-B-4: Only a created code is redeemed

- **Type:** bug fix
- **Before:** a code never created is refused for its empty client ID (`InvalidClientIdError`); redeemed for the empty
  client ID without redirect URI, it publishes `redeemed` with an empty code. The token endpoint refuses an
  unregistered client ID first (finding "A code never created ...").
- **After:** `redeem-authorization-code` on a code never created is refused with `AuthorizationCodeError::NotFound`,
  before anything else is compared. At the token endpoint both answer `400` `invalid_grant`, as before.
- **Scenarios:** `redeem-unknown-code`, `redeem-unknown-code-for-empty-client`

### A-B-5: A client is registered once

- **Type:** choice
- **Before:** a client registered again is replaced (finding "Registering checks nothing; a client registered again is
  replaced"). Only the start registers a client, and only if the `clients` read model does not have it.
- **After:** a second registration of a client is refused with `ClientError::AlreadyRegistered`. The start registers
  the client only if its events hold no registration, and counts a refusal or a conflict, as from another instance
  starting at the same time, as registered. Nothing else of a registration is checked (the TODO is kept). The read model
  still takes such histories (`read-client-registered-again`).
- **Scenarios:** `register-client-again`

### A-B-6: A token is issued once

- **Type:** choice
- **Before:** `issue-access-token` on a token that exists replaces it. Through the token endpoint it cannot happen,
  since every token gets a new UUID.
- **After:** it is refused with `AccessTokenError::AlreadyIssued`; the token endpoint answers `500` and writes nothing.
  The read model still takes such histories (`read-token-issued-again`).
- **Scenarios:** `issue-token-again`

### A-B-23: An expired request leaves the requests read model, and the consent page refuses it

- **Type:** choice
- **Before:** the view of a request kept it, also after its expiry; the
  consent page (`GET /auth/consent`) showed a request whatever its expiry, and its error text of an unknown request,
  "Request not found or expired", mentioned an expiry nothing checked (finding of section 3 of `FINDINGS.md`).
- **After:** the `oauth2-authorization-requests` read model takes out every request whose expiry is before the time
  `EventSourcingDB` gave an event it applies, the request's own events included, so that a rebuild keeps the same
  requests; an event of a request it does not keep adds nothing. The consent page refuses a request whose expiry has
  passed by the clock of the instance as an unknown one, `400` `invalid_request`, whether the read model still has it
  or not. `GET /auth/authorize`, `POST /auth/consent` and the follow-up at `POST /auth/par` read the request from its
  events, as before (tests `a_request_is_taken_out_by_the_first_event_after_its_expiry`,
  `expired_requests_are_taken_out_of_the_requests_read_model`,
  `the_protocol_routes_answer_redirects_expiries_and_successes_as_before`).
- **Scenarios:** `read-expired-request`, `refuse-consent-page-of-expired-request`

### A-B-31: An interactive authorization has an OpenID4VP request of its own

- **Type:** choice
- **Before:** the OpenID4VP request of an interactive request was created in the verification context under the
  issuer state of the request as its `state`, or the empty string without one, so that interactive requests with the
  same issuer state, and all without one, shared one request of the verification context and its nonce. The follow-up
  took any response the verification context verified for the request its `state` named, of either kind, also for a
  pushed request.
- **After:** the facade generates a `state` for each interactive request, a UUID, creates the OpenID4VP request under
  it and records it in `created` as `presentation_request_state`; the `state` of the `openid4vp_request` a wallet
  receives is that UUID, no longer the issuer state or the empty string, and the integration events of the verification
  context for it carry it as request ID and `state`. A response is taken only for the request of its `auth_session`:
  the follow-up is refused with `400` `invalid_request` before the verification context is asked when the response's
  `state` is another or the request has none, such as a pushed request
  (`OAuth2AuthorizationRequestError::ResponseToAnotherRequest`), and the adapter refuses a SIOPv2 response with `400`
  `invalid_request`. An OpenID4VP request the verification context refuses as too large is a request too large to be
  kept (`400` `invalid_request`), a conflict of its write `503` `persistence#aggregate-conflict`; neither writes the
  request (tests `interactive_requests_have_openid4vp_requests_of_their_own`,
  `a_too_large_or_conflicting_openid4vp_request_is_answered_as_such`, and the tests of the `interactive` module of
  `agent_api_http/src/v0/authorization/authorization_server/par.rs`, which present a credential of the test wallet to
  the verification context). The schema of `created` gained the member, so a database that registered the earlier
  schema refuses the start of this release (`the schema ... differs from the registered one`); no release wrote it.
- **Scenarios:** `create-interactive-request`, `submit-response-to-another-request`,
  `submit-verified-response-to-pushed-request`

## Commands and events

| ID | Before (`agent_authorization`) | After (`bc-authorization`) | Where | Type |
| --- | --- | --- | --- | --- |
| A-B-7 | The access token is signed after its event is written; a failure of signing answers `500` with the event written. | The token is signed first, with the values its event will hold, and written only once it is signed; a failure of signing answers `500` and writes nothing (test `a_failing_signer_writes_no_token`). | `facade.rs` (`issue_token`) | bug fix |
| A-B-8 | Events are stored by aggregate type and ID with their Rust variant name and version `1`. | On the subjects `/authorization/<aggregate>/<segment>`, where the segment is a name-based UUID (version 8, SHA-256) of a fixed namespace, the aggregate and the ID; with the types `com.impierce.unicore.authorization.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. The IDs clients see are unchanged (`request_uri`, `auth_session`, the code, the `jti`). | `lib.rs` (`subjects::segment`), `schemas.json` | foundation (EventSourcingDB) |
| A-B-9 | Requests, codes, tokens and clients of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `TooLarge` of the aggregate, category `Domain`: a request with large parameters a wallet chose (`state`, `scope`, `authorization_details`, `issuer_state`, `redirect_uri`, `code_challenge`), and, in principle, a code, token or client (test `refuses_events_too_large_before_anything_is_written`). | `client.rs`, `request.rs`, `code.rs`, `token.rs` | foundation (EventSourcingDB) |
| A-B-10 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | Every command declares "state as read"; a conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again. Of two redemptions of one code, or two decisions on one request, one is written (tests `two_redemptions_of_one_code_redeem_it_once`, `two_decisions_on_one_request_record_one`). | `facade.rs` | foundation (ArchitectureKit) |
| A-B-11 | Events carry the caller's type (`anonymous`, `internal`) and the time as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| A-B-12 | The command handler logs `Executing command`, `Command rejected`, `Command failed`, the event store `Event committed`, each with the aggregate ID: the request ID, the code, the token ID or the client ID. | The same lines, at the same levels, with the operation names of `agent_authorization`, but with the segment of the subject as aggregate ID, so that no code or request URI is logged. The facade also logs `Authorization read model behind a command` and `Authorization projection reconnects` at `warn`. The registration at start logs `Client already registered` at `debug` with the client ID, instead of a `Debug` dump of the registration. To find the lines of one request, code or token, an operator computes the segment of its ID with `bc_authorization::subjects::segment`, which calls `eventsourcingdb::hashed_segment`: the first 16 bytes of the SHA-256 of the namespace `unicore/authorization/subject-segment/v1`, the aggregate name (`oauth2-authorization-request`, `authorization-code`, `access-token`, `client`) and the ID, each preceded by its length in bytes as eight bytes big-endian, as a UUID of version 8 and the RFC 9562 variant. | `facade.rs`, `eventsourcingdb/src/execute.rs`, `lib.rs` (`subjects::segment`), `eventsourcingdb/src/segment.rs` | foundation (ArchitectureKit) |
| A-B-14 | The use cases read requests and codes from the views by ID before and after their commands. | They read requests and codes from the events of their subjects, which do not lag; an answer comes from the events a command wrote: the OpenID4VP request of an interactive request, the issuer state of a redeemed code, the token. The variant `MissingAccessTokenError` (`400` `invalid_request`), a token missing from the view after it was written, cannot happen any more and is gone. | `facade.rs` | choice |
| A-B-15 | The OpenID4VP request of an interactive request is created by the aggregate, inside the command. | The facade asks for it before the decision; the decision refuses a request whose OpenID4VP request could not be created, as before (`openid4vp-request-created`). The verification of a response stays inside the decision. | `request.rs`, `facade.rs` | choice |
| A-B-16 | The aggregates read the clock of the machine inside the decision (codes and tokens fixed at 0 under `cfg(test)` of the crate); `submit-openid4vp-response` read it after the verification of the response. | The time comes from a clock of the facade's settings; tests set it. The deciders of `grant-consent`, `reject-consent`, `submit-openid4vp-response` (once the verification has answered) and `redeem-authorization-code` read it when they decide; the facade passes it with the commands that record a time (`create-oauth2-authorization-request`, `create-authorization-code`, `issue-access-token`). Until the review of the cut-over, the facade read it before every command, so a response verified across the expiry recorded `consent-granted` where it was `expired` before (test `a_response_verified_across_the_expiry_records_that_the_request_expired`). | `facade.rs`, `request.rs`, `code.rs`, `values.rs` | choice |

## Read models and queries

| ID | Before (`agent_authorization`) | After (`bc-authorization`) | Where | Type |
| --- | --- | --- | --- | --- |
| A-B-13 | The views by ID and of all are kept by the event store's view repository; a command answers after its view is updated. | Each instance keeps two read models in memory, `clients` and `oauth2-authorization-requests`, and rebuilds them at every start by reading every event of clients and requests ever written; `Authorization::start` returns once they have caught up. In memory are every registered client and the requests whose expiry has not passed (A-B-23); the codes and tokens are not held (A-B-24). The views of all, which nothing read, are gone. A command answers from the events it wrote; one on a client or request then waits up to 5 seconds for its read model (test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
| A-B-24 | The views of codes and tokens are kept for every code and token. | No running instance keeps the `authorization-codes` and `access-tokens` read models: their projections are not started, `/readyz` does not depend on them, and no command waits for them. Their queries, which have no route, are answered for tests by the projection over the events of one subject. | `facade.rs`, `projections.rs` | choice |
| A-B-25 | A command answered after its views were updated, which `cqrs-es` did within the command. | A command on a client or a request waits up to 5 seconds for its read model and answers after it: if the projection of `oauth2-authorization-requests` has stopped, `POST /auth/par` (pushed, interactive and follow-up) and `POST /auth/consent` each answer 5 seconds later, as carried out, with `Authorization read model behind a command` at `warn`; if that of `clients` has stopped, the registration at start does. Redemptions and tokens wait for nothing. | `facade.rs` | foundation (ArchitectureKit) |

Until the cut-over, no difference was found in what the queries answer: the 20 read-model scenarios passed against the
projections and queries of `bc-authorization` and against the views of `agent_authorization`. Since the cut-over they
run on `bc-authorization` behind the routes.

## Cut-over

What a wallet, a client or an operator observes differently since the routes under `/auth`, the start of the
application and the token endpoint's reads of the issuance context use `bc-authorization`, and `agent_authorization` is
gone. The routes keep their paths, requests, answers and error responses: the `error` codes and status codes of every
refusal they made before are pinned by `the_protocol_routes_answer_their_errors_as_before`
(`agent_api_http/src/v0/authorization/protocol_errors.rs`), written against `agent_authorization` and passing
unchanged on `bc-authorization`.

| ID | Before (`agent_authorization`) | After (`bc-authorization`) | Where | Type |
| --- | --- | --- | --- | --- |
| A-B-17 | Requests of any size are recorded. | A pushed or interactive request too large to be kept (A-B-9) is answered `400` `invalid_request` at `POST /auth/par`, as the other refusals of a request there; the OpenAPI documents say so in the description of its `400`. A code too large to be kept, which a request that fits cannot cause, sends the user agent to the client with `error=server_error` at `GET /auth/authorize`, as any failure to create a code there, and is a `500` at the follow-up of `POST /auth/par`; a token too large is a `500` at `POST /auth/token`. | `agent_api_http/src/v0/authorization/error.rs` | choice |
| A-B-18 | A command that loses a race fails with `AggregateConflict`, with the event stores Postgres and MongoDB; the in-memory store detects none. A failure of the event store is answered as the route answers any failure there. | With every configuration (A-B-10): a decision on consent that conflicts is `400` `invalid_request`, as a decided request; a redemption that conflicts, or fails in any other way, is `400` `invalid_grant`, as before; a follow-up of `POST /auth/par` that conflicts is a `500`, as any failure there other than a refusal. A failure of EventSourcingDB is a `500` on every route, a code that cannot be created at `GET /auth/authorize` the redirect with `error=server_error`. | `error.rs`, `facade.rs` | foundation (EventSourcingDB) |
| A-B-19 | Clients, requests, codes and tokens are events of the aggregate types `client`, `oauth2_authorization_request`, `authorization_code` and `access_token` in the event store. | They are events of EventSourcingDB. Those recorded before the update are not carried over: the client `unime` is registered again at the first start; a `request_uri`, `auth_session` or code handed out before the update and not used is unknown afterwards (`400` `invalid_request` at `/auth/authorize`, `/auth/consent` and the follow-up at `/auth/par`; `400` `invalid_grant` at `/auth/token`), so a flow in progress during the update starts again; an access token handed out before stays valid until it expires, since the issuance context checks tokens by their signature and never read their records. The earlier events stay in the event store, unread; the verification of persisted events accepts them unread (test `retired_authorization_events_are_accepted_unread`). There is no way back: an earlier release reads none of what is recorded after the update. | `agent_application/src/event_verification.rs` | choice |
| A-B-20 | The context is built with the other contexts on the event store; the start registers `unime` unless the `clients` view has it. | UniCore starts the authorization context on EventSourcingDB after the holder context, and does not start without it (`Failed to start the authorization context ...`). It logs `Authorization context runs on EventSourcingDB` at `info`, and registers `unime` unless the client's events hold a registration (A-B-5). `/readyz` answers `503` while a projection of its read models (`authorization-clients`, `authorization-oauth2-authorization-requests`; `authorization-authorization-codes` and `authorization-access-tokens` until the review of the cut-over, A-B-24) has not caught up or has stopped; one that stops with a failure is logged once at `error` with `context` `authorization`. | `agent_application/src/authorization.rs`, `lib.rs` | foundation (EventSourcingDB) |
| A-B-21 | `POST /auth/par` logs the `state` of a pushed request at `debug`, as a field of `Received pushed authorization request`. | The field is gone; the request is still logged in full only through `dev.log_sensitive_values`. | `agent_api_http/src/v0/authorization/authorization_server/par.rs` | choice |
| A-B-22 | The token endpoint reads the offers of a pre-authorized code and the public offers from the views of the issuance context, and builds the claims with the issuance context's type. | It reads them through the port `Offers`, which `issuance-authorization` implements over the same views, and builds the claims with a type of its own of the same form. What it answers is unchanged. | `infrastructure/adapters/issuance-authorization` | choice |
| A-B-26 | The members of the objects in `openid4vp_request` of the interactive response and in `authorization_details` on the consent page came in the order the event store kept them. | They come in lexicographic order, as `EventSourcingDB` stores the members of objects; arrays keep their order. Their meaning does not depend on it. | `request.rs`, `projections.rs` | foundation (EventSourcingDB) |
| A-B-27 | An interactive request was not refused for its size; the verification context kept the `OpenID4VP` request created for it either way. | An interactive request too large to be kept (A-B-17) is refused after the verification context created its `OpenID4VP` request, which stays there, unused. | `facade.rs` | foundation (EventSourcingDB) |
| A-B-28 | With the event stores Postgres and MongoDB, the instances shared the views. | Each instance has read models of its own, filled from the events it reads: the consent page of a request pushed through another instance can answer `400` `invalid_request` until this instance's read model has applied its event; the use cases read requests and codes from their events and see it at once. | `facade.rs`, `queries.rs` | foundation (ArchitectureKit) |
| A-B-29 | With the in-memory event store, clients, requests, codes and tokens were lost at a restart. | They are events of `EventSourcingDB`, kept across restarts, whatever `event_store` says; a deployment needs `EventSourcingDB` (A-B-20). | `agent_application/src/authorization.rs` | foundation (EventSourcingDB) |
| A-B-30 | A code that could not be created at `GET /auth/authorize` was logged `Failed to create authorization code` at `error`. | `eventsourcingdb::execute` logs the failed command once, a refusal at `debug` and a failure of the store at `error`; the facade adds `Authorization code not created; redirecting to the client with server_error` at `debug`. | `facade.rs` | choice |


## Review of the cut-over

What the review of the cut-over (step 4 of `model/MIGRATION.md`) changed or recorded, per item of its worklist. The
new entries are A-B-23 to A-B-30; A-B-12, A-B-13, A-B-16 and A-B-20 are amended.

| Item | Done |
| --- | --- |
| Z1 | Verified. `Requests` takes out expired requests by the time of the events it applies, and the consent page refuses an expired request (A-B-23); the projections of `Codes` and `Tokens` are no longer started and no command waits for them; the model keeps both read models for their queries (A-B-24; `FINDINGS.md`, section 9, "Review of the cut-over"). |
| Z2 | Verified. The facade reads states with `Store::load`; the registration at start reads the client's events themselves, to wait for them in the read model. |
| Z3 | Verified. The deciders of consent, submission and redemption read the clock of the settings; that of `submit-openid4vp-response` after the verification (A-B-16). |
| Z4 | Verified. `register_client_unless_registered` waits for the `clients` read model also when it finds the client registered or loses to another instance (test `a_start_that_finds_the_client_registered_waits_for_its_read_model`). |
| Z5 | Verified. The `error` line of a code not created at `GET /auth/authorize` is replaced by a `debug` line (A-B-30). |
| Z6 | Verified. Tests of `issuance-authorization` against the views of issuance: an offer by pre-authorized code with and without transaction code, an unknown code, a public offer active, offline, deleted and unknown. |
| Z7 | Verified. The races of two redemptions and two decisions are held at the clock both deciders read, so that both have read their state; the log test captures the lines of `eventsourcingdb` and `architecturekit` as well; the consent page is checked for the client, the credentials and the form fields. |
| Z8 | Verified. `the_protocol_routes_answer_redirects_expiries_and_successes_as_before` pins the cases of the worklist but the redirect with `error=server_error`, which no route can be brought to without a failing store; each answer is that of `agent_authorization` at `9abe0cea` but the consent page of an expired request (A-B-23). |
| ZR1 | Recorded: A-B-25 to A-B-29. |
| ZR2 | Recorded: A-B-13 says what is held in memory and what is replayed at start; A-B-16 says when the time is read, and what held between the cut-over and the review. |
| ZR3 | Recorded: A-B-12 and the migration guide say how the segment of an ID is computed. |
| ZR4 | Recorded in `model/MIGRATION.md`, "Open across contexts". |
