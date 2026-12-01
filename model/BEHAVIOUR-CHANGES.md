# Behaviour changes of `bc-holder`

Where `bounded-contexts/bc-holder` behaves differently from `agent_holder`, as a caller or an operator would observe
it. The decisions behind them are in `model/FINDINGS.md`, section 7.

- **Scope:** the commands, events, read models and queries of the holder context, and the facade
  (`bc-holder/src/facade.rs`) that stands where the HTTP handlers stand today.
- **Not wired yet:** the HTTP routes still run on `agent_holder`. Entries about HTTP describe what changes once the
  routes call `bc-holder`, if they answer through ArchitectureKit's `httpapi`.
- **Source of a change:** "ArchitectureKit" or "EventSourcingDB" where it follows from them, "choice" where it was
  decided in the spike.
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold for both implementations. The 20
  scenarios of `model/holder` pass against both.

## Commands and errors

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Source |
| --- | --- | --- | --- | --- |
| B-1 | An ID of a received offer, holder credential or presentation may be any string. | An ID must be a subject segment: `A-Z`, `a-z`, `0-9`, `_`, `-`, not empty. Another value is refused when the command is built. The IDs the API generates are UUIDs, which pass. | `id.rs` | EventSourcingDB (subject rules) |
| B-2 | A command that loses a race with another write to the same aggregate fails with `AggregateConflict`, answered with `503`. | It fails with `Transient::Conflict`. Through `httpapi`, the answer is `409 Conflict`. | `facade.rs` | ArchitectureKit |
| B-3 | Each error variant has its own status code, for example `404` for `MissingCredentialOfferError`, `409` for `CredentialOfferStatusNotPendingError`, `502` for `TokenResponseError`. | Each error variant names a category. Through `httpapi`, the code follows the category: `422` for a refusal (`Domain`), `503` for `Transient`, `500` for `Permanent` and for a failed token or credential request (no category). Variants and messages are unchanged. | `error.rs` | ArchitectureKit |
| B-4 | A write whose outcome is unknown surfaces as an error of the event store. | It is `ExecuteError::OutcomeUnknown`, which belongs to no category. Through `httpapi`, the answer is `500` with the message that the request may have succeeded. | `facade.rs` | ArchitectureKit |
| B-5 | Accepting an offer first looks it up in the read model and answers `MissingCredentialOfferError` if the read model does not hold it. | The decider alone refuses an offer that was never received, with the same error. An offer that was received but is not yet in the read model is accepted rather than refused. | `facade.rs` (`accept_credential_offer`) | choice |
| B-6 | After accepting, the handler reads the received credentials from the read model. | The facade takes them from the written `credential-response-received` event. Same credentials; no wait for the read model. | `facade.rs` (`accept_credential_offer`) | choice |
| B-7 | A command answers with the view after it (for example the offer after accepting it). | A command answers with the events it wrote. A caller that needs the view waits for the events on that view, up to 5 seconds; a view that has not caught up by then is not a failed command. | `facade.rs` (`wait_for`) | ArchitectureKit |
| B-8 | A presentation's `nbf` is the current time in seconds, or absent if the clock is before 1970. | `nbf` is always the time of the injected clock, in seconds. | `presentation.rs` | choice |

## Read models and queries

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Source |
| --- | --- | --- | --- | --- |
| B-9 | The views are kept by the view repository of the event store and are available at start. | The read models are in memory and rebuilt from all events at every start. Start takes longer as the events grow. | `projections.rs`, `facade.rs` | choice (team) |
| B-10 | Queries answer from the start on. | `Holder::start` returns only once every read model has caught up, so no query sees a half-built read model. | `facade.rs` (`start`) | ArchitectureKit (documented idiom) |
| B-11 | The views are updated before the command returns. | A read model lags behind the written events by the time its projection takes. | `projections.rs` | ArchitectureKit |

No difference found in: the shape of the answers (tested against the view types of `agent_holder`), the newest-first
order of the lists, the keys of the items, and the effect of an offer received again (status and credentials kept).

## Stored events and operations

| ID | Before (`agent_holder`) | After (`bc-holder`) | Where | Source |
| --- | --- | --- | --- | --- |
| B-12 | Events are stored by aggregate type and ID with their Rust variant name (`CredentialOfferReceived`). | Events are stored on the subject `/holder/<aggregate>/<id>` with the type `com.impierce.unicore.holder.<aggregate>.<event>` and the source given at start. The data is the same. | `lib.rs`, event structs | EventSourcingDB |
| B-13 | Stored event data is not checked against a schema. | `Holder::start` registers a schema per event type; the database refuses data that does not match, and a registered schema cannot change. A changed event shape needs a new event type. | `data.rs`, `facade.rs` | EventSourcingDB |
| B-14 | Integers in event data keep their value. | EventSourcingDB reads numbers as 64-bit floating-point numbers, so an integer above 2^53 in data the issuer sends (for example `expires_in` of a token response) is stored changed. Not tested. | `data.rs` | EventSourcingDB |
| B-15 | Events are read as stored. | Every event read is checked against its hash; a mismatch fails reading with `Permanent::Unverified` and stops a projection. | store | ArchitectureKit |
| B-16 | A subject with an event of a type the aggregate does not know fails to load. | The same for commands. A projection skips such an event. | `projections.rs` | ArchitectureKit |
| B-17 | The context logs with `tracing`. | ArchitectureKit logs with the `log` crate, under targets starting with `architecturekit`; without a logger for it, its messages are dropped. | store | ArchitectureKit |
| B-18 | The "Received credentials" debug line lists the holder credential IDs, and the credentials when sensitive values are logged. | It logs the count only. | `received_offer.rs` | choice |
| B-19 | A projection is not involved. | If the database cannot be reached, a projection retries with a delay from 1 second up to 1 minute; a projection that fails permanently stops, and its read model no longer changes. | `facade.rs` | ArchitectureKit |

No difference found in: conflict retries (neither implementation retries a conflicting command), the events each
command writes and their data (the scenarios compare it exactly), the refusals of each command, and the external calls
each command makes, in their order.
