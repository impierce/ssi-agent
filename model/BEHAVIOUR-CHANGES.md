# Behaviour changes of `bc-holder`

> **Cut over.** The `cqrs-es` implementation `agent_holder` was removed at the cut-over (step 3 of
> `model/MIGRATION.md`); `bc-holder` is the only holder implementation, and the application requires EventSourcingDB.
> The last commit at which both implementations passed is `e7c0bede` (branch `claude/foundation-library`). The `beta`
> branch is the reference for the behaviour before. Every entry below now applies to every deployment, not only to one
> with an `eventsourcingdb` section; the entries of the cut-over itself are under [Cut-over](#cut-over). This file stays
> the record: "Before" is `agent_holder`, "After" is `bc-holder`.

Where `bounded-contexts/bc-holder` behaves differently from `agent_holder`, as a caller or an operator would observe
it. The decisions behind them are in `model/FINDINGS.md`, section 7.

- **Scope:** the commands, events, read models and queries of the holder context, the facade
  (`bc-holder/src/facade.rs`), and the holder routes of the HTTP API when the application runs the holder context on
  `bc-holder`.
- **Wiring (until the cut-over):** the holder routes called a port (`agent_holder::port::HolderPort`) with two adapters: `CqrsHolder` on
  `agent_holder`, the default, and `bc_holder::facade::Holder`, used when the configuration has an `eventsourcingdb`
  section. Both answer through UniCore's own HTTP layer (handlers, RFC 9457 problem details), not through
  ArchitectureKit's `httpapi`, which is not used. "Before" is the adapter on `cqrs-es`, "After" the one on `bc-holder`.
- **Checked over HTTP:** until the cut-over, the holder API tests (`agent_api_http/tests/holder.rs`) ran every test
  body against both adapters, with `bc-holder` on a real EventSourcingDB (feature `docker-tests`); now they run once,
  on `bc-holder`, in every test run. The tests that expect different
  outcomes are those of B-20, B-21, B-27 and B-28. Every route asks the authorization checker the same questions in
  the same order on both (`every_call_is_authorized_as_the_handlers_of_agent_holder_did`); a refusal can come at another point only
  where the outcome of a step differs, as in B-5.
- **Type of an entry:** "bug fix" where `bc-holder` fixes a bug of `agent_holder`; "foundation (ArchitectureKit)" or
  "foundation (EventSourcingDB)" where the change follows from them; "choice" where it was decided in the spike.
- **HTTP status codes:** the adapter on `bc-holder` answers every error the adapter on `cqrs-es` has with the same
  status code and problem type. Cases only `bc-holder` has get the code of the closest case of `cqrs-es` and a problem
  type of their own, except the size refusals of B-27, whose codes the team chose (B-3, B-4, B-23).
- **What the model describes:** the behaviour of `bc-holder`. Its aggregate and read-model scenarios pass against
  `bc-holder`. Until the cut-over, `agent_holder` passed them too, except the scenarios a bug-fix entry names, for
  which `agent_holder/src/conformance.rs` listed and checked the outcome `agent_holder` showed instead.
- **Kept in step by a test:** the bug-fix entries are B-20, B-21, B-22 and B-28, and every scenario each names under
  "Scenarios" is one of the model (`bug_fixes_name_scenarios_of_the_model` in `bc-holder/src/conformance.rs`). Until the
  cut-over, a test also checked that they were exactly the known differences of `agent_holder`.
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold for both implementations, unless
  they are marked as fixed there.

## Bug fixes

Each entry is fixed in `bc-holder` only. `agent_holder` keeps the behaviour under "Before".

### B-20: A rejected or completed offer is no longer accepted

- **Type:** bug fix
- **Before:** an offer is accepted in any status; a warning is logged if it is not `Pending`. Accepting a rejected
  offer requests a token, writes `credential-offer-accepted` and `token-response-received`, and the flow goes on to
  request and keep a credential. Accepting an offer whose credentials were received does the same, and keeps a
  second credential under a new holder credential ID.
- **After:** an offer is accepted while its status is `Pending` or `Accepted`. `Accepted` is how a flow that failed
  after acceptance is retried; a warning is still logged. A `Rejected` or `CredentialsReceived` offer is refused
  with `OfferError::CredentialOfferNotAcceptableError` (category `Domain`), before the issuer is called. Nothing is
  written.
- **Why it is a bug:** a rejection is undone without anyone deciding so, and a completed offer obtains a credential
  that was issued once only. The code carries a TODO that asks this question.
- **Consequence:** an offer whose flow failed while its credential was being added stays `CredentialsReceived`
  without a kept credential. Accepting it again no longer retries the flow (see the accept flow in section 3 of
  `FINDINGS.md`).
- **Over HTTP:** `POST /holder/offers/{offer_id}/accept` of a rejected or completed offer answers `201` with the offer
  before, and `409` with the problem type `holder#credential-offer-not-acceptable` after (test
  `accepting_a_rejected_offer`).
- **Fix in `agent_holder`:** in `agent_holder/src/offer/aggregate.rs`, `Offer::handle`, branch
  `AcceptCredentialOffer`: refuse a status of `Rejected` or `CredentialsReceived` instead of only logging the warning.
  A new variant of `OfferError` in `agent_holder/src/offer/error.rs`, and its status code (`409`, as the other status
  errors) in `agent_api_http/src/v0/holder/error.rs`.
- **Scenarios:** `accept-rejected-offer`, `accept-offer-with-received-credentials`

### B-21: An offer of several credential configurations is refused when it is accepted

- **Type:** bug fix
- **Before:** an offer of several credential configurations is accepted: the authorization server metadata is
  fetched and the token request redeems the pre-authorized code. Its credential request is then refused with
  `OfferError::BatchCredentialRequestError`, and the offer stays `Accepted`.
- **After:** accepting it is refused with `OfferError::BatchCredentialRequestError`, before the issuer is called.
  Nothing is written. The credential request keeps its check, which no offer accepted by `bc-holder` reaches, since
  nothing is carried over from `agent_holder` (B-24).
- **Why it is a bug:** the offer can never obtain its credentials, yet accepting it uses up the pre-authorized code
  and leaves an accepted offer behind.
- **Over HTTP:** both answer `501` with the problem type `holder#unsupported-batch-credential-request`; the offer is
  `Accepted` after it before, and still `Pending` after (test `accepting_an_offer_of_several_configurations`).
- **Fix in `agent_holder`:** in `agent_holder/src/offer/aggregate.rs`, `Offer::handle`, branch
  `AcceptCredentialOffer`: refuse an offer with more than one `credential_configuration_ids` before
  `get_authorization_server_metadata`. Keep the check of `SendCredentialRequest`.
- **Scenarios:** `accept-offer-of-several-configurations`

### B-22: An offer is received only once under its ID

- **Type:** bug fix
- **Before:** receiving an offer under an ID that already has one fetches the offer and the issuer metadata again and
  writes a second `credential-offer-received`. It replaces the credential offer and credential configurations and
  keeps status, token response and credentials. The API generates the ID, so this is reached only by a caller that
  reuses one.
- **After:** it is refused with `OfferError::CredentialOfferAlreadyReceivedError` (category `Domain`), before the offer
  is fetched by reference or the issuer metadata is fetched. Nothing is written. The command declares "state as
  read" instead of "unconditionally", so of two receipts under one new ID at the same time, one fails with
  `Transient::Conflict` instead of replacing the other (test
  `a_receipt_racing_another_under_the_same_id_fails_with_a_conflict`).
- **Why it is a bug:** an accepted or completed offer silently gets another offer and other configurations beside its
  token response and credentials.
- **Over HTTP:** not reachable through the API, which receives every offer under a new UUID. Were it reached, the
  answer would be `409` with the problem type `holder#credential-offer-already-received`, and `503` for the race.
- **Fix in `agent_holder`:** in `agent_holder/src/offer/aggregate.rs`, `Offer::handle`, branch
  `ReceiveCredentialOffer`: refuse first if `self.credential_offer` is set. A new variant of `OfferError`, and its
  status code in `agent_api_http/src/v0/holder/error.rs`.
- **Scenarios:** `receive-offer-again`

### B-28: An offer of a configuration the issuer does not list is refused when it is accepted

- **Type:** bug fix
- **Before:** an offer whose credential configuration ID the issuer's metadata does not list is received with
  `credential_configurations: {}`. Accepting it fetches the authorization server metadata and redeems the
  pre-authorized code. Its credential request is then refused with `OfferError::MissingCredentialConfigurationError`,
  and the offer stays `Accepted`; every further credential request is refused the same way.
- **After:** accepting it is refused with `OfferError::MissingCredentialConfigurationError` (category `Domain`),
  before the issuer is called. Nothing is written; the offer stays `Pending`. The credential request keeps its check,
  which no offer accepted by `bc-holder` reaches.
- **Why it is a bug:** the offer can never obtain its credential, yet accepting it uses up the pre-authorized code and
  leaves an accepted offer behind. The same class as B-21.
- **Over HTTP:** both answer `422` with the problem type `holder#missing-credential-configuration`; the offer is
  `Accepted` after it before, and still `Pending` after (test `accepting_an_offer_of_an_unlisted_configuration`).
- **Fix in `agent_holder`:** in `agent_holder/src/offer/aggregate.rs`, `Offer::handle`, branch
  `AcceptCredentialOffer`: refuse an offer whose `credential_configurations` lacks its credential configuration ID
  before `get_authorization_server_metadata`. Keep the check of `SendCredentialRequest`.
- **Scenarios:** `accept-offer-of-unlisted-configuration`

## Commands and errors

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-1 | An ID of a received offer, holder credential or presentation may be any string. | An ID must be a subject segment: `A-Z`, `a-z`, `0-9`, `_`, `-`, not empty, and at most 998 characters, so that every subject stays within the 1,024 characters EventSourcingDB allows. Another value is refused when the command is built. The IDs the API generates are UUIDs, which pass. Over HTTP, no difference: a command on a path ID that is no segment or too long is answered as one on an unknown ID (`404`, `holder#credential-offer-not-found`), as before, and a query finds nothing (`404`) (test `unknown_holder_resources_return_not_found`, with `a.b` and an ID of 1,100 characters). | `eventsourcingdb/src/id.rs`, `api.rs` (was `port.rs`) | foundation (EventSourcingDB) |
| B-2 | A command that loses a race with another write to the same aggregate fails with `AggregateConflict`, answered with `503` and `persistence#aggregate-conflict`. The in-memory event store detects no conflict: both writes commit. | It fails with `Transient::Conflict`, answered with the same `503` and problem type. Conflicts are detected whatever `event_store` says, so with `in_memory` a race that committed twice before now answers `503`. An accept that loses its race loses it after its token request has redeemed the pre-authorized code (section 3 of `FINDINGS.md`). | `facade.rs`, `api.rs` (was `port.rs`) | foundation (ArchitectureKit) |
| B-3 | Each error variant has its own status code, for example `404` for `MissingCredentialOfferError`, `409` for `CredentialOfferStatusNotPendingError`, `502` for `TokenResponseError`. | Each error variant names a category, which the HTTP API does not use. Until the cut-over, every variant was mapped to the variant of `agent_holder` with its name; since, `agent_api_http/src/v0/holder/error.rs` maps the error enums of `bc-holder` directly, each variant to the status code, problem type and detail of its namesake in `agent_holder` (test `refusals_of_bc_holder_keep_their_problem_details`). The two new variants of B-20 and B-22 answer `409`, those of B-27 `413`, `502`, `422`, `502` and `502` (B-23). A failure of the database that is no conflict answers as a failure of the event store: `500` with `persistence#database-connection-error` (`Transient::Other`) or `unexpected#unexpected-error` (`Permanent::Other`). | `error.rs`, `api.rs` (was `port.rs`) | foundation (ArchitectureKit) |
| B-4 | A write whose outcome is unknown surfaces as an error of the event store, answered with `500` (`persistence#database-connection-error` or `unexpected#unexpected-error`). | It is `ExecuteError::OutcomeUnknown`, answered with `500` and the problem type `persistence#outcome-unknown`, whose detail says that the request may have been carried out. An event that fails its verification (`Permanent::Unverified`) answers `500` with `persistence#event-verification-failed`. | `api.rs` (was `port.rs`), `agent_api_http/src/v0/holder/error.rs` | foundation (ArchitectureKit) |
| B-5 | Accepting an offer first looks it up in the read model and answers `MissingCredentialOfferError` if the read model does not hold it. | The decider alone refuses an offer that was never received, with the same error (`404`). The query is still authorized, but not asked. An offer that was received but is not yet in the read model is accepted rather than refused; through the HTTP API of one instance, receiving waits for the read model (B-7), so this needs another writer. A caller who may read offers but not accept them, accepting an offer that does not exist, is answered `404` before, since the lookup ends the call, and `403` after, since the command is authorized before the decider refuses it (test `accepting_an_unknown_offer_without_leave_to_accept`). | `facade.rs` (`accept_credential_offer`), `api.rs` (was `port.rs`) | choice |
| B-6 | After accepting, the handler reads the received credentials from the read model. | The facade takes them from the written `credential-response-received` event. Same credentials; no wait for the read model. | `facade.rs` (`accept_credential_offer`) | choice |
| B-7 | A command answers with the view after it (for example the offer after accepting it). | A command of the facade answers with the events it wrote. Through the HTTP API, a command answers from what it wrote, not from a read model: adding a credential and creating a presentation from the written event, accepting an offer from the offer's events in the database. It then waits until the read models show the write, up to 5 seconds, so that a following query sees it, as before; also after an accept that failed halfway. A read model that does not catch up in time is logged at `warn` (`Holder read model behind a command`), and the command answers as carried out; a query right after it may not see the write yet (test `commands_answer_without_waiting_for_a_read_model_that_lags`). | `facade.rs` (`wait_for`, `load_received_offer`), `api.rs` (was `port.rs`) | foundation (ArchitectureKit) |
| B-8 | A presentation's `nbf` is the current time in seconds, or absent if the clock is before 1970. | `nbf` is always the time of the injected clock, in seconds (checked by the presentation scenarios). The same clock is the time at which a credential's validity and status are checked; for a received credential it is read when the credential was received (B-43). | `presentation.rs`, `holder_credential.rs`, `received_offer.rs` | choice |
| B-23 | The holder routes answer with the problem types of `docs/problem-details/holder.md` and of the event store. | Eight problem types only this adapter answers with: `holder#credential-offer-not-acceptable` (`409`, B-20), `holder#credential-offer-already-received` (`409`, B-22, not reachable), `holder#credential-too-large` (`413` for a credential added, `502` for one the issuer sent, B-27), `holder#presentation-too-large` (`422`, B-27), `holder#credential-offer-too-large` and `holder#token-response-too-large` (`502`, B-27), `persistence#outcome-unknown` (`500`, B-4) and `persistence#event-verification-failed` (`500`, B-4). Each code is the one `cqrs-es` answers in the closest case: `409` as the other refusals for the status of an offer, `500` as a failure of the event store. The codes of B-27 were chosen by the team (`FINDINGS.md`, section 7): `413` since the credential is the content of the request; `502` since the request is fine but what the issuer sent cannot be kept, as when it does not verify (`holder#invalid-credential`); `422` since the presentation request is well-formed but cannot be carried out. The two refusals of an offer and a token response follow the rule for what the issuer sent. | `agent_api_http/src/v0/holder/error.rs` | choice |
| B-27 | A credential, presentation, offer or token response of any size is kept. | An event of EventSourcingDB takes at most 64 KiB as stored, including its hash; the limit is fixed. Every event of `bc-holder` whose data has no bound is checked by its decider before it decides, with the escapes the database writes, and refused before anything is written: adding a credential of about 40 KiB and more (`credential-added` holds the credential and its decoded content) with `CredentialError::CredentialTooLarge`; a credential request whose credential would not fit into `credential-added` (about 40 KiB) or `credential-response-received` (about 63 KiB) with `OfferError::CredentialTooLargeError`, after the issuer has issued it: the credential is lost and the offer stays `Accepted`; a presentation of more than about 48 KiB of credentials (`created`) with `PresentationError::PresentationTooLargeError`; a received offer whose `credential-offer-received`, with the credential configurations of the issuer's metadata, would not fit, with `OfferError::CredentialOfferTooLargeError`; and a token response that would not fit into `token-response-received`, with `OfferError::TokenResponseTooLargeError`, after the token request has redeemed the pre-authorized code: the offer keeps its status. `credential-offer-accepted` and `credential-offer-rejected` hold an ID and a status only and always fit (test `events_of_bounded_size_fit_with_the_longest_id`). All refusals are category `Domain`; over HTTP they answer `413`, `502` (`OfferError::CredentialTooLargeError`, also for a too-large `credential-added` while an offer is accepted), `422`, `502` and `502` (B-23). Without the check, the database refuses the write as a permanent failure (`500`), and an accept fails after `credential-response-received`, leaving a `CredentialsReceived` offer without its credential that B-20 no longer accepts. The same check refuses, with the same errors, a value nested so deeply, or with a member name `serde_json` reserves (`$serde_json::private::…`), that the event could not be parsed again: the database would store it, but every projection would stop at it and the context would not start again. Tests: `refuses_claims_nested_too_deep_to_be_read_back`, `a_credential_too_large_to_be_added_is_refused_before_anything_is_written`, `a_credential_too_large_for_its_response_is_refused_the_same_way`, `a_presentation_too_large_to_be_kept_is_refused`, `the_size_check_keeps_what_the_database_takes`, the scenarios `receive-offer-too-large-for-an-event` and `accept-offer-with-token-response-too-large-for-an-event`, and over HTTP `adding_a_credential_too_large_for_an_event`. | `eventsourcingdb/src/size.rs`, `holder_credential.rs`, `received_offer.rs`, `presentation.rs`, `api.rs` | foundation (EventSourcingDB) |

Compared by differential tests (`bc-holder/src/differential.rs` until the cut-over, `external_failures.rs` on `bc-holder`
alone since), with the same refusal from both: an unreachable
offer reference, issuer metadata or authorization server metadata, a missing token endpoint, a failed token or
credential request, an empty, deferred, unsupported or invalid credential response, missing token response or
credential configuration, a credential JWT without `vc` claim, and a holder without identifier for the preferred
signing algorithm. A credential whose status list cannot be fetched is kept by both, with the same event, and both
sign a presentation of no credential.

## Read models and queries

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-9 | The views are kept by the view repository of the event store and are available at start. | The read models are in memory and rebuilt from all events at every start. Start takes longer as the events grow. | `projections.rs`, `facade.rs` | choice (team) |
| B-10 | Queries answer from the start on. | `Holder::start` returns only once every read model has caught up, so no query sees a half-built read model. The application starts only then, and does not start if the database cannot be reached or refuses a schema, or if the read models have not caught up within `eventsourcingdb.start_timeout_ms` (default 5 minutes); its error names the cause (test `the_application_does_not_start_without_its_eventsourcingdb`). | `facade.rs` (`start`), `agent_application` | foundation (ArchitectureKit) |
| B-11 | The views are updated before the command returns, in the event store that every instance shares. | A read model lags behind the written events by the time its projection takes. Each instance has read models of its own in memory: a write through one instance shows on another only once that instance's projection has read it. | `projections.rs` | foundation (ArchitectureKit) |

No difference found in what the queries answer. The 16 read-model scenarios
(`model/holder/read-model-features.esdm.yaml`) pass against the views of `agent_holder`, fed through `GenericQuery`
and `ListAllQuery` and read through the holder port of `CqrsHolder`, as the HTTP handlers read them, and against the
projections and queries of `bc-holder`.
They cover every query: the shape of the answers, the newest-first order of the lists, an empty list, and `null` for
an unknown ID. A second receipt of an offer, which `agent_holder` writes and `bc-holder` does not (B-22, and nothing is
carried over, B-24), replaces the offer and keeps status and token response in both (`read-offer-received-again`).

## Stored events and operations

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-12 | Events are stored by aggregate type and ID with their Rust variant name (`CredentialOfferReceived`). | Events are stored on the subject `/holder/<aggregate>/<id>` with the type `com.impierce.unicore.holder.<aggregate>.<event>` and the source given at start. The data is the same. | `lib.rs`, event structs | foundation (EventSourcingDB) |
| B-13 | Stored event data is not checked against a schema. | `Holder::start` registers a schema per event type; the database refuses data that does not match, and a registered schema cannot change. A changed event shape needs a new event type. The schemas say what the model says; the status of `credential-offer-accepted`, `credential-response-received` and `credential-offer-rejected` is the one constant each sets. These three schemas were narrowed on this branch under the same types, so a database that registered the earlier ones refuses the start. | `data.rs`, `facade.rs` | foundation (EventSourcingDB) |
| B-15 | Events are read as stored. | Every event read is checked against its hash; a mismatch fails reading with `Permanent::Unverified` and stops a projection. | store | foundation (ArchitectureKit) |
| B-16 | A subject with an event of a type the aggregate does not know fails to load. | The same for commands. A projection skips such an event. | `projections.rs` | foundation (ArchitectureKit) |
| B-17 | The context logs with `tracing`: the command handler logs `Executing command`, `Command rejected` and `Command failed`, the event store `Event committed`, a query `Failed to load view`. | Every command of the facade goes through `eventsourcingdb::execute`, which logs the same lines, at the same levels, with the same fields: `aggregate_id` and `operation` (the operation names of `agent_holder`), and for `Event committed` the event ID and type in place of the sequence. `Command failed` carries the causes of the failure. Until the review of the cut-over, receiving and rejecting an offer bypassed it and logged nothing. No query can fail, so there is no `Failed to load view`. ArchitectureKit logs with the `log` crate, under targets starting with `architecturekit`; without a logger for it, its messages are dropped. In the application, the `tracing` subscriber also takes `log` records (`tracing-subscriber`'s `tracing-log`), so they appear in UniCore's log, filtered by `RUST_LOG`; not checked at runtime. The store logs one line, at `error`, for a write that fails after its caller stopped waiting. `bc-holder` also logs a projection that reconnects at `warn` (`Holder projection reconnects`), and one that stops with a failure once, at `error`, when it stops (`Projection stopped with a failure`, B-34), both with the causes. | `facade.rs`, `eventsourcingdb/src/execute.rs`, `eventsourcingdb/src/supervision.rs`, store | foundation (ArchitectureKit) |
| B-18 | The deciders log `Requested nonce` with the nonce at `debug`. | The same line logs whether a nonce was received, and the nonce only as a sensitive value (`dev.log_sensitive_values`), since it is the body of the issuer's answer (`docs/logging/README.md`). The other lines of the aggregate are the same: the token request and response, the received credentials with their IDs, and the warning on accepting an offer that is not pending, which names the offer and no longer its status, always `Accepted` (B-20). | `received_offer.rs` | choice |
| B-19 | A projection is not involved. | If the database cannot be reached, a projection retries with a delay from 1 second up to 1 minute, and logs each attempt at `warn`; a projection that fails permanently stops, is logged once at `error`, and its read model no longer changes. Since B-34, `/readyz` answers `503` while a projection has not caught up or has stopped; one that reconnects after it has caught up stays ready. Commands are still carried out, each after B-7's wait of 5 seconds, and queries answer from the read model as it stands. | `facade.rs`, `eventsourcingdb/src/supervision.rs` | foundation (ArchitectureKit) |
| B-24 | The holder's events are in the event store with those of every other context. `verify_persisted_events` checks them at start, and `/readyz` waits for it. | They are in EventSourcingDB, a second database to run, secure and back up. The event store holds none, so switching the configuration does not carry them over, and the verification of persisted events does not cover them; the registered schemas check them on write instead (B-13). | `agent_application` | foundation (EventSourcingDB) |
| B-25 | Every event is stored with the metadata `timestamp`, `callertype` and, for an actor, `callerid`. | The holder's events carry no caller: EventSourcingDB records the time of each event, not who caused it. | `api.rs` (was `port.rs`), `facade.rs` | choice |
| B-26 | `/v0/configuration` shows no such section. | With the holder on EventSourcingDB, it shows `eventsourcingdb` with `url`, `source`, `start_timeout_ms` if set, and the API token as `<REDACTED>`; startup logs `Holder context runs on EventSourcingDB` at `info` with the host. | `agent_shared` config, `agent_application` | choice |

B-14 is withdrawn: integers above 2^53 in event data are stored and read back exactly by EventSourcingDB 1.3.0, with
and without a registered schema (test `keeps_integers_beyond_two_to_the_fifty_third`).

No difference found in: conflict retries (neither implementation retries a conflicting command), the events each
command writes and their data (the scenarios compare it exactly), and, apart from B-20 to B-22, B-27 and B-28, the
refusals of each command and the external calls each command makes, in their order.

## Cut-over

What a client or an operator observes differently because `agent_holder` was removed and the application requires
EventSourcingDB. No configuration key was removed: `event_store` stays, for the contexts not yet moved.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-29 | The `eventsourcingdb` section is optional; without it, the holder context runs on `event_store`. | The section is required. Without it, the application does not start, and its error says that the configuration has no `eventsourcingdb` section and names the settings it needs (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`). Start-up also does what B-10 says for every deployment: it registers the schemas, rebuilds the read models and fails if EventSourcingDB cannot be reached (tests `the_application_does_not_start_without_an_eventsourcingdb_section`, `the_application_does_not_start_without_its_eventsourcingdb`). | `agent_application` (`holder_state`) | foundation (EventSourcingDB) |
| B-30 | A deployment on the default reads its holder offers, credentials and presentations from the event store, and `verify_persisted_events` checks their events against the event types of `agent_holder`; one that does not deserialize keeps `/readyz` from turning ready. | They are not carried over (B-24): after the update, the holder routes list nothing received before it. The events stay in the event store, unread. The verification of persisted events accepts their aggregate types (`holder_credential`, `presentation`, `received_offer`) whatever their payload, so they neither count as incompatible nor keep the application from turning ready (superseded by B-36: UniCore neither opens nor checks the event store; that check and its test went with it). Linked Verifiable Presentations published from the holder's presentations stop resolving: `GET /linked-verifiable-presentations/{presentation_id}` finds the ID among the published ones of the identity context, then reads the signed presentation from the holder, which no longer has it, and answers `404`, while the DID document still lists the service. Remedy: create the presentations again, publish them with `POST /v0/add-linked-verifiable-presentations`, and withdraw the old IDs with `POST /v0/remove-linked-verifiable-presentations`. Not carried over by decision of the team: historical events are not supported. | `agent_application::event_verification` | choice |
| B-31 | `/v0/configuration` shows `eventsourcingdb` and start-up logs `Holder context runs on EventSourcingDB` only for a deployment that sets the section (B-26). | Both for every deployment. | `agent_application` | foundation (EventSourcingDB) |
| B-32 | The holder's events take space in the event store only. | They are written to EventSourcingDB, which runs on its free tier, an evaluation licence. UniCore runs on the free tier for now; unlimited use requires a licence of EventSourcingDB. According to the vendor's documentation of its limits, an evaluation licence allows at most 25,000 events, and the binary logs `evaluation license has limited capacity` with `maxEvents` 25000 at start. A write beyond the limit answers `500`, on the management routes with `persistence#capacity-exceeded`, and is logged once at `error` with its cause (B-44; before B-44, as observed on 2026-12-10, with `persistence#database-connection-error`); reads and `/readyz` answer as before, and a UniCore that starts for the first time on a full database does not start (`docs/configuration/CONFIGURATION.md`, "Running without a licence"). Every received offer writes an event, through the public credential offer endpoint too, and counts against that limit; its offer is kept in the in-memory read model of every instance until a restart rebuilds the read models from the events. Several instances of UniCore on one EventSourcingDB see each other's writes late (B-11), now for every deployment. | EventSourcingDB | foundation (EventSourcingDB) |
| B-33 | A holder route can answer `500` with `persistence#deserialization-error` when stored events do not deserialize. | Not any more; `bc-holder` never raised it. A stored event that does not match its type fails as `unexpected#unexpected-error` or `persistence#event-verification-failed` (B-3, B-4). | `agent_api_http/src/v0/holder/error.rs` | foundation (ArchitectureKit) |

## Review of the cut-over

What a client or an operator observes differently after the findings of the review of the cut-over (step 4 of
`model/MIGRATION.md`) were worked off. "Before" is the cut-over as first merged.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-34 | `/readyz` answers `200` once the persisted events of the event store are verified, whatever the holder's projections do; a projection that stops with a failure is logged only if the context is stopped, which the application never does (B-19). | `/readyz` answers `503` also while a projection of the holder has not caught up or has stopped, with a failure or because it was stopped; a projection that reconnects after it has caught up keeps it ready, as `architecturekit::httpapi::Health::readiness` judges. A projection that stops with a failure is logged once, at `error`, when it stops (`Projection stopped with a failure`, with `context`, `projection` and the failure with its causes), by `eventsourcingdb::Supervision`. `/healthz` and `/livez` are unchanged: they answer `200` while the process serves. The OpenAPI summary of `/readyz` says so (tests `the_application_is_not_ready_while_the_projections_of_the_holder_do_not_run`, `a_run_that_ends_with_a_failure_is_logged_once_and_is_not_ready`). | `eventsourcingdb/src/supervision.rs`, `agent_application/src/probes/readiness.rs` | choice |

## Removal of the previous foundation

What a client, an operator or an application built on `agent_application` observes differently because step 9 of
`model/MIGRATION.md` removed `cqrs-es`, `agent_store`, the event store of `event_store` and the verification of
persisted events (`model/FINDINGS.md`, section 8). "Before" is the release in which every context runs on
EventSourcingDB and the application still opens the event store.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-35 | The `event_store` section (`UNICORE__EVENT_STORE__*`) is read; `type` defaults to `mongodb`, the `development` profile defaults it to `in_memory`, and the `production` profile refuses `in_memory` and a store without `connection_string`. | A configuration file with an `event_store` section (also an empty or null one, `event_store: ~`, `event_store: {}`, and the key in any letter case, such as `Event_Store:`, since `config` lowercases keys), or an environment that sets `UNICORE__EVENT_STORE` or any `UNICORE__EVENT_STORE__*` variable (in any letter case), keeps UniCore from starting: loading the configuration fails with a message that names the migration guide by its title, 'Removing the previous event store', and where it is (`docs/migration-guides` of the UniCore repository), without echoing any value. The `production` profile no longer checks an event store. `/v0/configuration` shows no `event_store` section (test `refuses_the_removed_event_store_section_from_yaml_and_env`). | `agent_shared/src/config/provisioned.rs`, `agent_shared/src/config/mod.rs` | choice |
| B-36 | At start, the application opens the event store and verifies the events left in it, accepting those of every context unread; `/readyz` answers `200` once that verification is done and every projection has caught up. A store that cannot be opened keeps UniCore from starting; an event that does not deserialize keeps `/readyz` at `503`. | The previous event store is neither opened nor verified: its database can be stopped. `run` marks the application ready right after the start, and `/readyz` answers `200` once every projection has caught up. An application built on `agent_application` calls `ApplicationState::mark_ready` where it called `verify_persisted_events` or `verify_persisted_events_with`, which are removed; `agent_application::integration_projector` is `agent_application::integration_events` (tests `the_application_is_not_ready_until_it_is_marked_ready`, `readiness_is_granted_explicitly`). | `agent_application/src/lib.rs` | foundation (EventSourcingDB) |
| B-37 | The problem types `events#event-bus-lagged` (`503`), `events#event-bus-closed` (`503`), `events#unsupported-position` and `persistence#deserialization-error` (`500`) are documented and mapped from `EventBusError` and `cqrs_es` errors, though no route answered them since the contexts moved. | They are removed from the code and from `docs/problem-details`; no route answers differently. A subscriber of `GET /v0/events` that falls behind gets a `lagged` frame, as before. | `agent_api_http/src/error.rs`, `shared-kernel/src/event_bus.rs`, `docs/problem-details` | foundation (EventSourcingDB) |
| B-38 | The integration tests of `agent_application` with the `docker-tests` feature start PostgreSQL and MongoDB and test a restart on each store. | The restart test runs on EventSourcingDB in every test run (`application_state_survives_a_restart` in `agent_application/tests/restart.rs`); `docker-tests` starts NATS and `grafana/otel-lgtm` only. The Compose services `cqrs-postgres-db`, `pg-admin` and `fuzz-postgres` are removed. | `agent_application/tests`, `agent_application/docker` | choice |

## Shutdown of the process

What an operator or an application built on `agent_application` observes when the process is asked to stop. "Before"
is the application without a shutdown of its own.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-39 | The process handled no signal. `SIGTERM` and `SIGINT` ended it at once where the default action of the signal applies; as process 1 of a container, where it does not, the process ran until the container runtime killed it after its stop timeout. Requests in flight were cut, and neither the tasks nor the projections of the contexts were stopped. `start_server` did not return. | On `SIGTERM` or `SIGINT` the server logs `Shutdown started` at `info`, with the signal, accepts no further connection and answers the requests in flight. It returns once every connection is closed, or 5 seconds after the signal at the latest (`SHUTDOWN_GRACE_PERIOD`): a response that has not ended by then, such as that of a subscriber of `GET /v0/events`, which does not end by itself, is not waited for, which is logged at `info`, and ends with the process. `run` then stops the tasks on the library and identity contexts, the projection that starts and stops the workers of the event publishers, the integration event stream and the projections of every context through their cancellation tokens (`Contexts::stop`): every one of them is told to stop before any is waited for, and they are waited for up to 3 seconds together. What has not stopped by then is logged at `warn` (`Tasks and projections have not stopped in time; not waiting for them`) and ends with the process, as do the workers of the event publishers, the tasks that deliver. `run` logs `Shutdown complete` at `info` and returns: the process ends with status 0, once blocking work in flight has returned, such as a name lookup by the operating system, which the Tokio runtime waits for when it is dropped. `start_server` returns when its server has shut down. An application built on `agent_application` that serves the router itself takes `ApplicationState::contexts` before it builds the router and calls `Contexts::stop`, which bounds its wait itself. Tests: `a_server_asked_to_shut_down_answers_the_request_in_flight_and_returns`, `a_server_asked_to_shut_down_waits_for_an_open_event_stream_for_the_grace_period_only`, `stopping_the_contexts_stops_every_projection`, `stopping_the_contexts_tells_every_context_to_stop_before_it_waits_for_one`, `a_stop_that_does_not_end_keeps_no_other_from_stopping_and_is_waited_for_up_to_the_bound`, `the_process_ends_on_sigterm_with_a_subscriber_connected`, `the_process_ends_on_sigint`. | `agent_application/src/shutdown.rs`, `agent_application/src/lib.rs` | choice |
| B-41 | The signals are listened for from the moment the server serves. A signal that arrives while the application starts gets the default action of the signal: the process ends at once, and as process 1 of a container, where a signal without a handler is discarded, the start goes on. | `run` listens for `SIGTERM` and `SIGINT` from its first line on. A signal while the application starts ends the start: the process logs `Shutdown started` at `info`, with the signal, drops what has started so far, logs `Shutdown complete` and ends with status 0. Each context that had started cancels its projections and tasks when it is dropped; they are not waited for and end with the process. The start reacts to the signal at its next wait, such as a request to EventSourcingDB. `start_server` listens from its call on, as before. Test: `the_process_ends_on_sigterm_during_its_start`. | `agent_application/src/lib.rs`, `agent_application/src/shutdown.rs` | choice |
| B-42 | After the first `SIGTERM` or `SIGINT`, a further signal has no effect: the process ends when the shutdown the first one started has ended. | A second `SIGTERM` or `SIGINT` ends the process at once: it logs `Shutdown forced by a second signal` at `info`, with the signal and the status, and ends with status 128 plus the number of that signal, as a shell reports a process the signal ended: 143 for `SIGTERM`, 130 for `SIGINT`. Requests in flight are cut, and the tasks and projections are not stopped. Ctrl+C twice ends a `cargo run` at once. Test: `a_second_signal_ends_the_process_at_once`. | `agent_application/src/shutdown.rs` | choice |

## Credential request

What a client of `POST /v0/holder/offers/{offer_id}/accept` observes. "Before" is `bc-holder` as cut over.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-43 | `send-credential-request` reads the clock before its requests to the issuer and verifies a received `vc+sd-jwt` credential at that time. An issuer sets `validFrom` when it signs, during the credential request. When a second boundary lies between the two, the credential is refused with `502` `holder#invalid-credential` (`not valid before ...`); the issuer has issued it all the same. `agent_holder` verified at the current time, after the credential response. | The clock is read once the credential response has arrived, and the credential is verified at that time, the time it was received. No tolerance is added: a credential whose `validFrom` is later than the holder's clock at receipt is refused as before. The holder credential ID is generated before the decision, and `add-credential` and `create-presentation` read the clock before the decision, both as before (B-8). Tests: `verifies_a_received_credential_at_the_time_it_was_received` (`bc-holder`), with a clock that advances while the credential request is under way; `the_holder_accepts_the_offers_of_the_issuer_of_the_same_application` (`agent_application/tests/holder_and_issuer.rs`), which accepts `vc+sd-jwt` and `jwt_vc_json` offers of the issuer of the same application. | `bounded-contexts/bc-holder/src/received_offer.rs` | bug fix |

## Configuration route

What a client of `GET /v0/configuration` observes. "Before" is the route as it serialized the configuration itself.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-40 | `GET /v0/configuration` shows URLs as they are configured. | URLs in the answer of `GET /v0/configuration` are shown without credentials: the username and the password of a URL are shown as `REDACTED`, and so is every value of its query, of which the names stay (`http://REDACTED:REDACTED@localhost:3000/?key=REDACTED`), as in the configuration UniCore logs at start (`ApplicationConfiguration::redacted`), so a query that holds no credential is shown the same way (`https://cdn.example/logo.png?v=2` as `https://cdn.example/logo.png?v=REDACTED`). The same holds with `provisioned=true` (`ApplicationConfiguration::redacted_provisioned`). A URL without username, password and query is shown unchanged. A URL is a string with a scheme and an authority (`scheme://`), as every URL setting has: a setting that holds other text is shown as configured, also where the text reads like a URL (a display name `Example: what?why`), in the answer of the route and in the configuration logged at start, which showed such text as `example: what?why=REDACTED` before. Tests: `urls_in_the_configuration_are_served_without_credentials` (`agent_api_http/tests/configuration.rs`), `redacted_configuration_contains_no_secrets`, `redacted_configuration_shows_text_as_configured`, `urls_with_an_authority_are_shown_without_credentials_whatever_their_scheme`. | `agent_api_http/src/v0/configuration.rs`, `agent_shared/src/config/mod.rs` | bug fix |

## Database that accepts no further events

What a client or an operator observes when EventSourcingDB refuses a write because its event capacity is reached or its
licence is not valid. "Before" is UniCore as it answered and logged every failure the database may recover from alike.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| B-44 | A write the database refuses with the code `capacity-exceeded` or `license-invalid` fails as a database that cannot be reached: the management routes answer `500` with `persistence#database-connection-error`, the title `Database Connection Error` and the detail `transient failure: writing "<subject>"`, and the command handler logs `Command failed` at `error`. | The management routes answer `500` with a problem type of the cause: `persistence#capacity-exceeded` (title `Capacity Exceeded`, detail `The event capacity of the database is reached. The database accepts no further events.`) or `persistence#license-invalid` (title `License Invalid`, detail `The licence of the database is not valid. The database accepts no further events.`). The detail is a fixed text. The command handler logs the refused command once at `error`, as `Database accepts no further events` with `aggregate_id`, `operation`, `cause` (`capacity-exceeded` or `license-invalid`) and `error`, the failure with the answer of the database, in place of `Command failed`. Unchanged: the status `500`; the line `Request failed` of the response; the protocol routes of the credential issuer and of the authorization server, which answer `500` without a problem type of the cause, as for any other failure of the store; the refused write is not tried again within the request; a reaction treats the failure as one that may pass, as `ArchitectureKit` sorts it; reads, `/readyz` and the start (B-32). `StoreFailure::WritesRefused` carries the cause (`WriteRefusal`), `StoreError::WritesRefused` for the holder. Tests: `a_database_filled_to_its_capacity_refuses_the_write_of_a_command`, `a_write_refused_for_capacity_is_a_failure_of_its_own_logged_once`, `a_write_refused_for_the_licence_is_a_failure_of_its_own_logged_once` (the last two against a server that answers as EventSourcingDB 1.3.0 answers a refused write, with the code of the cause; `license-invalid` was not produced with a database), `the_application_names_the_cause_once_its_eventsourcingdb_accepts_no_further_events`. | `infrastructure/stores/eventsourcingdb/src/execute.rs`, `agent_api_http/src/error.rs` | choice |
