# Behaviour changes of `bc-authorization`

Where the authorization context on `bounded-contexts/bc-authorization` behaves differently from the context before, on
`agent_authorization` and `cqrs-es`, as a wallet, a client or an operator would observe it. The decisions behind them
are in `FINDINGS.md`, section 8.

- **State:** step 2 of `model/MIGRATION.md`: `bc-authorization` exists next to `agent_authorization`, which the
  application still runs. The routes, the start of the application and the issuance context use `agent_authorization`
  until the cut-over. The last commit at which both implementations pass the model, `agent_authorization` with the
  known differences of the entries A-B-1 to A-B-6, is `cb1b85b8` (branch `claude/foundation-authorization`).
- **Scope:** the commands, events, read models and queries of the context, and the facade
  (`bc-authorization/src/facade.rs`) with what it asks of the verification and issuance contexts and of the signer.
- **Type of an entry:** "bug fix" where `bc-authorization` fixes a bug of `agent_authorization`; "foundation
  (ArchitectureKit)" or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it
  was decided while building `bc-authorization`.
- **What the model describes:** the behaviour of `bc-authorization`. Its aggregate and read-model scenarios pass
  against `bc-authorization`.
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-authorization/src/conformance.rs`). `agent_authorization` lists exactly those scenarios as known differences
  (`known_differences_are_documented` in `agent_authorization/src/conformance.rs`).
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

## Commands and events

| ID | Before (`agent_authorization`) | After (`bc-authorization`) | Where | Type |
| --- | --- | --- | --- | --- |
| A-B-7 | The access token is signed after its event is written; a failure of signing answers `500` with the event written. | The token is signed first, with the values its event will hold, and written only once it is signed; a failure of signing answers `500` and writes nothing (test `a_failing_signer_writes_no_token`). | `facade.rs` (`issue_token`) | bug fix |
| A-B-8 | Events are stored by aggregate type and ID with their Rust variant name and version `1`. | On the subjects `/authorization/<aggregate>/<segment>`, where the segment is a name-based UUID (version 8, SHA-256) of a fixed namespace, the aggregate and the ID; with the types `com.impierce.unicore.authorization.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. The IDs clients see are unchanged (`request_uri`, `auth_session`, the code, the `jti`). | `lib.rs` (`subjects::segment`), `schemas.json` | foundation (EventSourcingDB) |
| A-B-9 | Requests, codes, tokens and clients of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `TooLarge` of the aggregate, category `Domain`: a request with large parameters a wallet chose (`state`, `scope`, `authorization_details`, `issuer_state`, `redirect_uri`, `code_challenge`), and, in principle, a code, token or client (test `refuses_events_too_large_before_anything_is_written`). | `client.rs`, `request.rs`, `code.rs`, `token.rs` | foundation (EventSourcingDB) |
| A-B-10 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | Every command declares "state as read"; a conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again. Of two redemptions of one code, or two decisions on one request, one is written (tests `two_redemptions_of_one_code_redeem_it_once`, `two_decisions_on_one_request_record_one`). | `facade.rs` | foundation (ArchitectureKit) |
| A-B-11 | Events carry the caller's type (`anonymous`, `internal`) and the time as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| A-B-12 | The command handler logs `Executing command`, `Command rejected`, `Command failed`, the event store `Event committed`, each with the aggregate ID: the request ID, the code, the token ID or the client ID. | The same lines, at the same levels, with the operation names of `agent_authorization`, but with the segment of the subject as aggregate ID, so that no code or request URI is logged. The facade also logs `Authorization read model behind a command` and `Authorization projection reconnects` at `warn`. The registration at start logs `Client already registered` at `debug` with the client ID, instead of a `Debug` dump of the registration. | `facade.rs`, `eventsourcingdb/src/execute.rs` | foundation (ArchitectureKit) |
| A-B-14 | The use cases read requests and codes from the views by ID before and after their commands. | They read requests and codes from the events of their subjects, which do not lag; an answer comes from the events a command wrote: the OpenID4VP request of an interactive request, the issuer state of a redeemed code, the token. The variant `MissingAccessTokenError` (`400` `invalid_request`), a token missing from the view after it was written, cannot happen any more and is gone. | `facade.rs` | choice |
| A-B-15 | The OpenID4VP request of an interactive request is created by the aggregate, inside the command. | The facade asks for it before the decision; the decision refuses a request whose OpenID4VP request could not be created, as before (`openid4vp-request-created`). The verification of a response stays inside the decision. | `request.rs`, `facade.rs` | choice |
| A-B-16 | The aggregates of codes and tokens read the clock of the machine, fixed at 0 under `cfg(test)` of the crate. | The facade takes the time from a clock of its settings and passes it with every command that compares or records a time; tests set it. | `facade.rs`, `values.rs` | choice |

## Read models and queries

| ID | Before (`agent_authorization`) | After (`bc-authorization`) | Where | Type |
| --- | --- | --- | --- | --- |
| A-B-13 | The views by ID and of all are kept by the event store's view repository; a command answers after its view is updated. | The read models by ID are in memory, rebuilt from all events at every start; `Authorization::start` returns once they have caught up. The views of all, which nothing read, are gone. A command answers from the events it wrote and then waits up to 5 seconds for its read model. Each instance has read models of its own (test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

No difference was found in what the queries answer: the 20 read-model scenarios pass against the projections and
queries of `bc-authorization` and against the views of `agent_authorization`.
