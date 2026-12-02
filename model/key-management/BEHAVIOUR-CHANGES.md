# Behaviour changes of `bc-key-management`

Where the key management context on `bounded-contexts/bc-key-management` behaves differently from the context before,
on `agent_kms` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, sections 8 and 9.

- **Cut over:** `agent_kms` was removed at the cut-over (step 3 of `model/MIGRATION.md`). The last commit at which both
  implementations passed the model, with the known differences of the entry K-B-1, is `abfb59c2` (branch
  `claude/foundation-key-management`). The `beta` branch is the reference for the behaviour before.
- **Scope:** the commands, events, read models and queries of the context, the facade
  (`bc-key-management/src/facade.rs`) with what it asks of key providers and of the identity context, and, since the
  cut-over, the routes of the context, the identity context's use of its keys and the start of the application (section
  "Cut-over").
- **Type of an entry:** "bug fix" where `bc-key-management` fixes a bug of `agent_kms`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-key-management` or cutting over.
- **What the model describes:** the behaviour of `bc-key-management`. Its aggregate and read-model scenarios pass
  against `bc-key-management`, the read-model scenarios also through the HTTP API (`agent_api_http/tests/kms.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-key-management/src/conformance.rs`). Until the cut-over, `agent_kms` listed exactly those scenarios as known
  differences.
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
| K-B-2 | Every key gets a random UUID. Whether a key is adopted already is read from the `keys` read model, which may lag, so two requests can adopt one provider key under two IDs (finding "Whether a key is adopted already is read from the `keys` read model"). | The ID of a key is a name-based UUID (version 8, SHA-256) of a fixed namespace, a fixed name of its provider type, the location its provider's settings name (STACKIT project, region and key ring; project and key ring as UUIDs in lowercase, so that another letter case or form of them names the same location) and the provider's name for the key, the same for every version of it (`KeyProviderAdapter::key_identity`, which replaces `same_key`; for STACKIT KMS the key ID in lowercase without its version). The parts are hashed in a fixed order, each after its length, independent of how JSON is written; a test pins one ID per provider type (`a_key_id_is_fixed_per_provider_type`). One provider key has one subject. Adopting reads the key's events and refuses a recorded key with `AlreadyRecorded` (`409`, the message naming the label, as before); of two adoptions at the same time one records the key and the other fails with a conflict, or with `KeyError::AlreadyRecorded` (`409`, "The key is already recorded") if it read the key after the first wrote it (test `two_adoptions_of_one_key_record_it_once`). A key recorded with the settings of another service account but the same key ring is the same key now, and is refused; before, it was recorded a second time. | `key.rs` (`key_id`), `facade.rs` | bug fix |
| K-B-3 | A key created in the in-memory provider under the label of a recorded key the provider lost, after a restart, is recorded a second time, under a new ID. | It has the ID of the recorded key, so the decider refuses it with `KeyError::AlreadyRecorded` (`409`), and the key is deleted from the provider again (test `a_creation_refused_by_the_decider_deletes_the_key_again`). Deleting the recorded key first, which counts a key the provider no longer has as deleted, lets it be created again (K-B-1). | `facade.rs` | choice |
| K-B-4 | Creating and adopting read the provider and its settings from the `key-providers` read model, which may lag, and record the key whatever happened to the provider meanwhile. | They read the provider from the events of `key-providers`, and the command requires that `key-providers` has had no event since (a precondition on the ID of its last event). A provider added, removed or added again while a key is created makes the record fail with a conflict, and the key is deleted from the provider again (test `a_creation_during_which_the_providers_change_fails_with_a_conflict`). | `key.rs`, `facade.rs` | bug fix |
| K-B-5 | The authorization checker is asked: for creating and adopting, the operation on a new random key ID, then `kms.key_providers.list`, then the operation on the same ID again by the command handler; for deleting and removing a provider, the operation twice. | Every question is asked once, before any call to a provider and before any write. Creating and adopting are asked on the provider type (`kms.keys.create in_memory`), since the key's ID is known only once the provider has answered; then `kms.key_providers.list`. The other questions and their order are unchanged (test `asks_the_authorization_checker_its_questions`; test `asks_the_provider_nothing_before_every_question_is_answered`). | `facade.rs` | choice |
| K-B-6 | Providers and keys of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `KeyProviderError::TooLarge` or `KeyError::TooLarge`, category `Domain`: a provider's name or settings, a key's label or reference. A key whose record is too large is deleted from the provider again (test `refuses_events_too_large_before_anything_is_written`). | `key_providers.rs`, `key.rs`, `eventsourcingdb/src/size.rs` | foundation (EventSourcingDB) |
| K-B-7 | A created key whose record fails is deleted from the provider again, whatever the failure. | Also, but not when the store cannot tell whether the event was written (`StoreFailure::OutcomeUnknown`): then the key's events are read. A key they record is answered as created (`201`); one they do not record is deleted from the provider again; if they cannot be read either, the key is kept in the provider and the request fails with `500` `persistence#outcome-unknown`, the message naming the key in the provider (`KeyManagementError::Unresolved`). A key whose event was written is never deleted from the provider, also when reading back what was written fails (tests `a_creation_of_unknown_outcome_reads_whether_the_key_is_recorded`, `a_creation_whose_record_was_written_keeps_the_key`). A kept key with a label can be adopted; one without a label cannot be, and is deleted in the provider by hand if it is not listed. | `facade.rs` | choice |
| K-B-8 | Events are stored by aggregate type and ID with their Rust variant name; `KeyDeleted` as the bare string `"KeyDeleted"`. | On the subjects `/key-management/key-providers` and `/key-management/key/<id>`, with the types `com.impierce.unicore.key-management.<aggregate>.<event>`. The data is that of the model, `deleted` as `{}`; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| K-B-9 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again (test `two_deletions_of_one_key_record_it_once`). | `facade.rs` | foundation (ArchitectureKit) |
| K-B-10 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| K-B-11 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_kms`. The facade also logs `Key management read model behind a command` and `Key management projection reconnects` at `warn`. | `facade.rs`, `eventsourcingdb/src/execute.rs` | foundation (ArchitectureKit) |
| K-B-12 | Deleting and signing read the key from the view by ID, which may lag. | Both read the key from its events, so a key recorded by a request that has answered can be deleted and signs (test `serves_the_use_cases_of_the_routes_and_of_identity`). | `facade.rs` | choice |

## Read models and queries

| ID | Before (`agent_kms`) | After (`bc-key-management`) | Where | Type |
| --- | --- | --- | --- | --- |
| K-B-13 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `KeyManagement::start` returns once they have caught up. A command answers from the events it wrote and then waits up to 5 seconds for its read model; a query right after a command whose read model lags may not see it. Each instance has read models of its own (test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

Until the cut-over, no difference was found in what the queries answer: the 13 read-model scenarios passed against the
views of `agent_kms` through the HTTP API and against the projections and queries of `bc-key-management` in the shapes
of the HTTP API. Since the cut-over they run through the HTTP API on `bc-key-management`.

## Cut-over

What a client or an operator observes differently since the routes and the identity context use `bc-key-management`
and `agent_kms` is gone. Only with the `kms` feature flag: without it, the context does not start and has no routes, as
before. The HTTP API keeps its routes, request and response bodies.

| ID | Before (`agent_kms`) | After (`bc-key-management`) | Where | Type |
| --- | --- | --- | --- | --- |
| K-B-14 | Key providers and keys are events of the aggregate types `key_providers` and `key` in the event store (`event_store`). | They are events of EventSourcingDB. Providers and keys recorded before the update are not carried over: the routes list only what is added, created or adopted after it, and a key ID of before names no key. The keys stay in their providers. The earlier events stay in the event store, unread; the verification of persisted events accepts them unread, so that such an event store still becomes ready (test `retired_key_events_are_accepted_unread`). Adopting a key again gives it a new ID (K-B-2). There is no way back: an earlier release reads none of what is recorded after the update. | `agent_application/src/event_verification.rs` | choice |
| K-B-15 | The identity context finds the keys of its `did:web` document by the IDs it recorded when they were added (`added_keys` of the document; the identity events `PublicKeyAdded` keep them). | The identity context keeps its events and IDs; after the update no key has such an ID. At start each added key is reported gone (`A key of the did:web document is gone; nothing signs for it`, `warn`); its verification method stays in the DID document, so earlier signatures still verify. An algorithm whose selected method has such a key signs with the configured issuer key instead, and `GET /v0/get-signing-keys` shows the problem. Adding linked domains and renewing their Domain Linkage Credentials fail, since they sign for every method of the document; the credentials expire unrenewed. `delete-key` does not refuse a re-adopted key that backs a method until the method is re-added with it. The remedy, per added method: adopt its key again, deselect the method if it is selected (`deselect-signing-key`), remove it (`remove-key-from-document`), add the key again with its new ID (`add-key-to-document`; the method gets the same ID, the thumbprint of the same public key), select it again (`select-signing-key`). Adding the key without removing the method first changes nothing, since the document holds the method already. Between removing and adding, the method is not in the DID document. | identity on `cqrs-es`, `agent_application/src/document_keys.rs` | choice |
| K-B-16 | A key too large for the event store, or a write that loses a race, is answered as `cqrs-es` answers it. | `413` `kms#key-provider-too-large` or `kms#key-too-large` (K-B-6); `503` `persistence#aggregate-conflict` for a conflict (K-B-2, K-B-4, K-B-9); `500` `persistence#outcome-unknown`, `persistence#event-verification-failed`, `persistence#database-connection-error` or `unexpected#unexpected-error` for failures of EventSourcingDB, as the holder and library routes answer them; `409` `kms#key-already-recorded` also from the decider (K-B-2, K-B-3). A failure of the identity context asked before a deletion is `500` `unexpected#unexpected-error` (before, as a failure of the event store). The OpenAPI documents list `413` for `add-key-provider`, `create-key` and `adopt-key`, and `503` for `create-key` and `adopt-key`. | `agent_api_http/src/v0/kms/error.rs` | choice |
| K-B-17 | With the `kms` feature flag, the context needs the event store only, and is built with the other contexts. | UniCore starts the key management context on EventSourcingDB after the holder context and before the identity context loads its keys, and does not start without it (`Failed to start the key management context ...`). It logs `Key management context runs on EventSourcingDB` at `info`. `/readyz` answers `503` while a projection of its read models (`key-management-key-providers`, `key-management-keys`) has not caught up or has stopped; one that stops with a failure is logged once at `error` with `context` `key-management`. | `agent_application/src/lib.rs` | foundation (EventSourcingDB) |
| K-B-18 | The identity context signs with a key read from the view by ID. | It signs with a key read from its events (K-B-12), so a key created by a request that has answered can be added to the document and selected at once (test `a_kms_key_signs_with_the_key_its_provider_holds`). | `agent_application/src/document_keys.rs` | choice |
