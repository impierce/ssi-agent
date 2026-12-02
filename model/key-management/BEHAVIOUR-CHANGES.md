# Behaviour changes of `bc-key-management`

Where the key management context on `bounded-contexts/bc-key-management` behaves differently from the context before,
on `agent_kms` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, section 8.

- **Both pass:** the last commit at which both implementations pass the model, with the known differences of the
  entries below, is `abfb59c2` (branch `claude/foundation-key-management`).
- **Scope:** the commands, events, read models and queries of the context, and the facade
  (`bc-key-management/src/facade.rs`) with what it asks of key providers and of the identity context.
- **Type of an entry:** "bug fix" where `bc-key-management` fixes a bug of `agent_kms`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-key-management`.
- **What the model describes:** the behaviour of `bc-key-management`. Its aggregate and read-model scenarios pass
  against `bc-key-management`.
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-key-management/src/conformance.rs`). `agent_kms` lists exactly those scenarios as known differences
  (`known_differences_are_those_documented` in `agent_kms/src/conformance.rs`).
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  The inconsistency of the profile (keys of a hidden in-memory provider are listed) is a design question and is kept.

## Entries with scenarios

### K-B-1: A deleted key may be recorded again under its ID

- **Type:** choice, a consequence of K-B-2
- **Before:** a deleted key stays deleted; creating or adopting it under its ID is refused with
  `KeyError::AlreadyRecorded`. Through the services this cannot happen: every key gets a new random ID.
- **After:** the ID of a key is derived from where it is (K-B-2), so a provider key that was deleted and is recorded
  again has the same ID. Its subject takes the new record: the invariant `recorded-once` is replaced by
  `not-recorded-already`, which refuses only a key that is recorded. This happens when a key whose deletion was
  cancelled in AWS KMS is adopted again, and when an in-memory key is created again under the label of a deleted one
  (test `a_deleted_key_adopted_again_keeps_its_id`).
- **Scenarios:** `create-deleted-key`, `adopt-deleted-key`

## Commands and events

| ID | Before (`agent_kms`) | After (`bc-key-management`) | Where | Type |
| --- | --- | --- | --- | --- |
| K-B-2 | Every key gets a random UUID. Whether a key is adopted already is read from the `keys` read model, which may lag, so two requests can adopt one provider key under two IDs (finding "Whether a key is adopted already is read from the `keys` read model"). | The ID of a key is a name-based UUID (version 8, SHA-256) of its provider type, the location its provider's settings name (STACKIT project, region and key ring) and the provider's name for the key, the same for every version of it (`KeyProviderAdapter::key_identity`, which replaces `same_key`). One provider key has one subject. Adopting reads the key's events and refuses a recorded key with `AlreadyRecorded` (`409`, the message naming the label, as before); of two adoptions at the same time one records the key and the other fails with a conflict, or with `KeyError::AlreadyRecorded` (`409`, "The key is already recorded") if it read the key after the first wrote it (test `two_adoptions_of_one_key_record_it_once`). A key recorded with the settings of another service account but the same key ring is the same key now, and is refused; before, it was recorded a second time. | `key.rs` (`key_id`), `facade.rs` | bug fix |
| K-B-3 | A key created in the in-memory provider under the label of a recorded key the provider lost, after a restart, is recorded a second time, under a new ID. | It has the ID of the recorded key, so the decider refuses it with `KeyError::AlreadyRecorded` (`409`), and the key is deleted from the provider again (test `a_creation_refused_by_the_decider_deletes_the_key_again`). Deleting the recorded key first, which counts a key the provider no longer has as deleted, lets it be created again (K-B-1). | `facade.rs` | choice |
| K-B-4 | Creating and adopting read the provider and its settings from the `key-providers` read model, which may lag, and record the key whatever happened to the provider meanwhile. | They read the provider from the events of `key-providers`, and the command requires that `key-providers` has had no event since (a precondition on the ID of its last event). A provider added, removed or added again while a key is created makes the record fail with a conflict, and the key is deleted from the provider again (test `a_creation_during_which_the_providers_change_fails_with_a_conflict`). | `key.rs`, `facade.rs` | bug fix |
| K-B-5 | The authorization checker is asked: for creating and adopting, the operation on a new random key ID, then `kms.key_providers.list`, then the operation on the same ID again by the command handler; for deleting and removing a provider, the operation twice. | Every question is asked once, before any call to a provider and before any write. Creating and adopting are asked on the provider type (`kms.keys.create in_memory`), since the key's ID is known only once the provider has answered; then `kms.key_providers.list`. The other questions and their order are unchanged (test `asks_the_authorization_checker_its_questions`; test `asks_the_provider_nothing_before_every_question_is_answered`). | `facade.rs` | choice |
| K-B-6 | Providers and keys of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `KeyProviderError::TooLarge` or `KeyError::TooLarge`, category `Domain`: a provider's name or settings, a key's label or reference. A key whose record is too large is deleted from the provider again (test `refuses_events_too_large_before_anything_is_written`). | `key_providers.rs`, `key.rs`, `eventsourcingdb/src/size.rs` | foundation (EventSourcingDB) |
| K-B-7 | A created key whose record fails is deleted from the provider again, whatever the failure. | Also, but not when the store cannot tell whether the event was written (`StoreFailure::OutcomeUnknown`): then the key is kept in the provider, where adopting it records it or answers that it is recorded, since its ID is the same (K-B-2). | `facade.rs` | choice |
| K-B-8 | Events are stored by aggregate type and ID with their Rust variant name; `KeyDeleted` as the bare string `"KeyDeleted"`. | On the subjects `/key-management/key-providers` and `/key-management/key/<id>`, with the types `com.impierce.unicore.key-management.<aggregate>.<event>`. The data is that of the model, `deleted` as `{}`; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| K-B-9 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again (test `two_deletions_of_one_key_record_it_once`). | `facade.rs` | foundation (ArchitectureKit) |
| K-B-10 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| K-B-11 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_kms`. The facade also logs `Key management read model behind a command` and `Key management projection reconnects` at `warn`. | `facade.rs`, `eventsourcingdb/src/execute.rs` | foundation (ArchitectureKit) |
| K-B-12 | Deleting and signing read the key from the view by ID, which may lag. | Both read the key from its events, so a key recorded by a request that has answered can be deleted and signs (test `serves_the_use_cases_of_the_routes_and_of_identity`). | `facade.rs` | choice |

## Read models and queries

| ID | Before (`agent_kms`) | After (`bc-key-management`) | Where | Type |
| --- | --- | --- | --- | --- |
| K-B-13 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `KeyManagement::start` returns once they have caught up. A command answers from the events it wrote and then waits up to 5 seconds for its read model; a query right after a command whose read model lags may not see it. Each instance has read models of its own (test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

No difference was found in what the queries answer: the 13 read-model scenarios pass against the views of `agent_kms`
through the HTTP API and against the projections and queries of `bc-key-management` in the shapes of the HTTP API.
