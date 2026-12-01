# Behaviour changes of `bc-holder`

Where `bounded-contexts/bc-holder` behaves differently from `agent_holder`, as a caller or an operator would observe
it. The decisions behind them are in `model/FINDINGS.md`, section 7.

- **Scope:** the commands, events, read models and queries of the holder context, and the facade
  (`bc-holder/src/facade.rs`) that stands where the HTTP handlers stand today.
- **Not wired yet:** the HTTP routes still run on `agent_holder`. Entries about HTTP describe what changes once the
  routes call `bc-holder`, if they answer through ArchitectureKit's `httpapi`.
- **Type of an entry:** "bug fix" where `bc-holder` fixes a bug of `agent_holder`; "foundation (ArchitectureKit)" or
  "foundation (EventSourcingDB)" where the change follows from them; "choice" where it was decided in the spike.
- **What the model describes:** the behaviour of `bc-holder`. Its aggregate and read-model scenarios pass against
  `bc-holder`. `agent_holder` passes them too, except the scenarios a bug-fix entry names: for those,
  `agent_holder/src/conformance.rs` lists the outcome `agent_holder` shows instead, and the tests check it.
- **Kept in step by a test:** the scenarios each entry names under "Scenarios" are exactly those listed as known
  differences in `agent_holder/src/conformance.rs` (`known_differences_are_those_documented`).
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
  Nothing is written. The credential request still refuses such an offer, for one accepted before.
- **Why it is a bug:** the offer can never obtain its credentials, yet accepting it uses up the pre-authorized code
  and leaves an accepted offer behind.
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
  `Transient::Conflict` instead of replacing the other.
- **Why it is a bug:** an accepted or completed offer silently gets another offer and other configurations beside its
  token response and credentials.
- **Fix in `agent_holder`:** in `agent_holder/src/offer/aggregate.rs`, `Offer::handle`, branch
  `ReceiveCredentialOffer`: refuse first if `self.credential_offer` is set. A new variant of `OfferError`, and its
  status code in `agent_api_http/src/v0/holder/error.rs`.
- **Scenarios:** `receive-offer-again`

## Commands and errors

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-1 | An ID of a received offer, holder credential or presentation may be any string. | An ID must be a subject segment: `A-Z`, `a-z`, `0-9`, `_`, `-`, not empty. Another value is refused when the command is built. The IDs the API generates are UUIDs, which pass. | `id.rs` | foundation (EventSourcingDB) |
| B-2 | A command that loses a race with another write to the same aggregate fails with `AggregateConflict`, answered with `503`. | It fails with `Transient::Conflict`. Through `httpapi`, the answer is `409 Conflict`. | `facade.rs` | foundation (ArchitectureKit) |
| B-3 | Each error variant has its own status code, for example `404` for `MissingCredentialOfferError`, `409` for `CredentialOfferStatusNotPendingError`, `502` for `TokenResponseError`. | Each error variant names a category. Through `httpapi`, the code follows the category: `422` for a refusal (`Domain`), `503` for `Transient`, `500` for `Permanent` and for a failed token or credential request (no category). Variants and messages are those of `agent_holder`, plus the two new variants of B-20 and B-22. | `error.rs` | foundation (ArchitectureKit) |
| B-4 | A write whose outcome is unknown surfaces as an error of the event store. | It is `ExecuteError::OutcomeUnknown`, which belongs to no category. Through `httpapi`, the answer is `500` with the message that the request may have succeeded. | `facade.rs` | foundation (ArchitectureKit) |
| B-5 | Accepting an offer first looks it up in the read model and answers `MissingCredentialOfferError` if the read model does not hold it. | The decider alone refuses an offer that was never received, with the same error. An offer that was received but is not yet in the read model is accepted rather than refused. | `facade.rs` (`accept_credential_offer`) | choice |
| B-6 | After accepting, the handler reads the received credentials from the read model. | The facade takes them from the written `credential-response-received` event. Same credentials; no wait for the read model. | `facade.rs` (`accept_credential_offer`) | choice |
| B-7 | A command answers with the view after it (for example the offer after accepting it). | A command answers with the events it wrote. A caller that needs the view waits for the events on that view, up to 5 seconds; a view that has not caught up by then is not a failed command. | `facade.rs` (`wait_for`) | foundation (ArchitectureKit) |
| B-8 | A presentation's `nbf` is the current time in seconds, or absent if the clock is before 1970. | `nbf` is always the time of the injected clock, in seconds. | `presentation.rs` | choice |

Compared by differential tests (`bc-holder/src/differential.rs`), with the same refusal from both: an unreachable
offer reference, issuer metadata or authorization server metadata, a missing token endpoint, a failed token or
credential request, an empty, deferred, unsupported or invalid credential response, missing token response or
credential configuration, a credential JWT without `vc` claim, and a holder without identifier for the preferred
signing algorithm. A credential whose status list cannot be fetched is kept by both, with the same event, and both
sign a presentation of no credential.

## Read models and queries

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-9 | The views are kept by the view repository of the event store and are available at start. | The read models are in memory and rebuilt from all events at every start. Start takes longer as the events grow. | `projections.rs`, `facade.rs` | choice (team) |
| B-10 | Queries answer from the start on. | `Holder::start` returns only once every read model has caught up, so no query sees a half-built read model. | `facade.rs` (`start`) | foundation (ArchitectureKit) |
| B-11 | The views are updated before the command returns. | A read model lags behind the written events by the time its projection takes. | `projections.rs` | foundation (ArchitectureKit) |

No difference found in what the queries answer. The 16 read-model scenarios
(`model/holder/read-model-features.esdm.yaml`) pass against the views of `agent_holder`, fed through `GenericQuery`
and `ListAllQuery` and read as the HTTP handlers read them, and against the projections and queries of `bc-holder`.
They cover every query: the shape of the answers, the newest-first order of the lists, an empty list, and `null` for
an unknown ID. A second receipt of an offer, which `bc-holder` no longer writes (B-22) but may find in stored events,
replaces the offer and keeps status and token response in both (`read-offer-received-again`).

## Stored events and operations

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Type |
| --- | --- | --- | --- | --- |
| B-12 | Events are stored by aggregate type and ID with their Rust variant name (`CredentialOfferReceived`). | Events are stored on the subject `/holder/<aggregate>/<id>` with the type `com.impierce.unicore.holder.<aggregate>.<event>` and the source given at start. The data is the same. | `lib.rs`, event structs | foundation (EventSourcingDB) |
| B-13 | Stored event data is not checked against a schema. | `Holder::start` registers a schema per event type; the database refuses data that does not match, and a registered schema cannot change. A changed event shape needs a new event type. | `data.rs`, `facade.rs` | foundation (EventSourcingDB) |
| B-14 | Integers in event data keep their value. | EventSourcingDB reads numbers as 64-bit floating-point numbers, so an integer above 2^53 in data the issuer sends (for example `expires_in` of a token response) is stored changed. Not tested. | `data.rs` | foundation (EventSourcingDB) |
| B-15 | Events are read as stored. | Every event read is checked against its hash; a mismatch fails reading with `Permanent::Unverified` and stops a projection. | store | foundation (ArchitectureKit) |
| B-16 | A subject with an event of a type the aggregate does not know fails to load. | The same for commands. A projection skips such an event. | `projections.rs` | foundation (ArchitectureKit) |
| B-17 | The context logs with `tracing`. | ArchitectureKit logs with the `log` crate, under targets starting with `architecturekit`; without a logger for it, its messages are dropped. | store | foundation (ArchitectureKit) |
| B-18 | The "Received credentials" debug line lists the holder credential IDs, and the credentials when sensitive values are logged. | It logs the count only. | `received_offer.rs` | choice |
| B-19 | A projection is not involved. | If the database cannot be reached, a projection retries with a delay from 1 second up to 1 minute; a projection that fails permanently stops, and its read model no longer changes. | `facade.rs` | foundation (ArchitectureKit) |

No difference found in: conflict retries (neither implementation retries a conflicting command), the events each
command writes and their data (the scenarios compare it exactly), and, apart from B-20 to B-22, the refusals of each
command and the external calls each command makes, in their order.
