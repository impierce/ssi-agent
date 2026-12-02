# Behaviour changes of `bc-identity`

Where the identity context on `bounded-contexts/bc-identity` behaves differently from the context before, on
`agent_identity` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, section 8.

- **State:** step 2 of `model/MIGRATION.md`. The application still runs `agent_identity`; nothing of this list is
  observable through the HTTP API yet. The last commit at which both implementations pass the model, with the known
  differences named below, is named in `FINDINGS.md`, section 8.
- **Scope:** the commands, events, read models and queries of the context, and the facade
  (`bc-identity/src/facade.rs`) with what it asks of other contexts and of the network.
- **Type of an entry:** "bug fix" where `bc-identity` fixes a bug of `agent_identity`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-identity`.
- **What the model describes:** the behaviour of `bc-identity`. Its aggregate and read-model scenarios pass against
  `bc-identity`; `agent_identity` passes them with the known differences of the entries with a heading
  (`known_differences` in `agent_identity/src/conformance.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-identity/src/conformance.rs`); `agent_identity` lists exactly those scenarios as known differences
  (`known_differences_are_documented` in `agent_identity/src/conformance.rs`).
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  The design questions among them are kept, not decided.

## Entries with scenarios

### I-B-1: The profile is created once

- **Type:** bug fix
- **Before:** `create-profile` on an existing profile replaces every field of it (finding "The profile is not checked
  to exist"). The start of the application sends it for an existing profile that is not provisioned when no display
  is configured, which replaces a display set at runtime with empty fields at every start.
- **After:** `create-profile` on a created profile is refused with `ProfileError::AlreadyCreated`. The start creates
  the profile only when its events hold none (I-B-8).
- **Scenarios:** `create-profile-again`

### I-B-2: The profile is updated only once created

- **Type:** bug fix
- **Before:** an update before the creation makes a profile with that field (finding "The profile is not checked to
  exist").
- **After:** every update, `update-source` included, on a profile never created is refused with
  `ProfileError::NotFound`. The read model still takes such events, which `bc-identity` does not write
  (`read-profile-updated-without-creation`).
- **Scenarios:** `update-display-name-without-profile`

### I-B-3: A connection is added once

- **Type:** bug fix
- **Before:** `add-connection` on a connection that exists replaces it and keeps its pending changes, and one on a
  removed connection adds it again, which the view by ID then still answers as removed (findings "`add-connection` is
  not checked to be new" and "A connection added again after its removal"). Through the API it cannot happen, since
  the handler generates the ID.
- **After:** `add-connection` on a connection that has an event, a removed one included, is refused with
  `ConnectionError::AlreadyExists`, before the issuer is fetched. The read model still takes such histories, which
  `bc-identity` does not write (`list-connection-added-again-after-removal`, `read-connection-added-again-after-removal`).
- **Scenarios:** `add-connection-again`, `add-removed-connection-again`

### I-B-4: Accepting pending changes without DIDs is refused

- **Type:** bug fix
- **Before:** `accept-connection-changes` unwraps the DIDs of the pending changes and panics on pending changes
  without them, which no sync writes.
- **After:** it is refused with `ConnectionError::PendingChangesWithoutDids`.
- **Scenarios:** `accept-pending-changes-without-dids`

### I-B-5: A document is created once

- **Type:** bug fix
- **Before:** `create-document` on an existing document replaces its DID document, which loses its keys and services,
  while the state keeps the added keys and selections (finding "`create-document` is not checked to be new"). The start
  creates every document of a method other than `did:web` again, at every start.
- **After:** `create-document` on a created document is refused with `DocumentError::AlreadyCreated`.
  `Identity::ensure_documents` creates a document only for a configured DID method, and fixed algorithm, that has none,
  and keeps the keys and services of an existing one (I-B-8).
- **Scenarios:** `create-document-again`

### I-B-6: The status of a document is updated only once it has a DID document

- **Type:** bug fix
- **Before:** `update-document-status` checks nothing and publishes, for a document never created, an event with an
  empty document ID (finding "`update-document-status` checks nothing").
- **After:** it is refused with `DocumentError::MissingDocumentError`, as the other changes of a document without DID
  document are. It still publishes the status the document has, which is a design question.
- **Scenarios:** `update-status-of-unknown-document`

## Commands and events

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-7 | Profiles, connections, documents and services of any size are kept. | An event of more than 64 KiB is refused before anything is written, with the `TooLarge` refusal of its aggregate: `ProfileError::TooLarge` for a logo embedded as a `data:` URI of about 64 KiB, `ConnectionError::TooLarge` for an `added` or `synced` whose validations hold the credentials of many or large linked presentations, `DocumentError::TooLarge` for a DID document with very many services, origins or keys, `ServiceError::TooLarge` for the Domain Linkage Credentials of very many origins and verification methods (tests `refuses_a_logo_too_large_for_an_event`; database tests `refuses_events_too_large_before_anything_is_written`, `refuses_a_connection_too_large_for_an_event`, `refuses_a_document_too_large_for_an_event`, `refuses_a_service_too_large_for_an_event`). The thresholds are in `FINDINGS.md`, section 8. | `profile.rs`, `connection.rs`, `document.rs`, `service.rs` | foundation (EventSourcingDB) |
| I-B-8 | The start compares the configuration with the profile of the read model and sends commands: an existing profile that is not provisioned is created again when no display is configured; `update-source` is sent at every start with a provisioned display or over a provisioned profile, also when nothing differs. | `Identity::ensure_profile` decides from the events of the profile and sends a command only for what differs: no creation of an existing profile, no `update-source` for a source the profile has. Starting twice writes nothing the second time (database test `starting_twice_changes_nothing_the_second_time`). Likewise `Identity::ensure_documents` for the documents: it creates only what is missing, updates a status that differs, and updates the keys of an existing `did:key` or `did:jwk` document only if the configured keys differ; `agent_identity` created every document of a method other than `did:web` again at every start, and a `did:web` document without DID document (database test `ensuring_the_documents_twice_changes_nothing_and_keeps_added_keys`). | `facade.rs` | bug fix |
| I-B-9 | `PATCH /v0/profile` asks the authorization checker for each field just before its command. `POST /v0/connections` asks for `identity.connections.get` (as the instance) after the connection was added, to read its answer. | Every question is asked before the first command and before anything is fetched; the questions are the same (database tests `asks_every_question_before_the_first_write`, `asks_every_question_before_the_issuer_is_fetched`). | `facade.rs` | choice |
| I-B-10 | Events are stored by aggregate type and ID with their Rust variant name. | On the subjects `/identity/profile`, `/identity/connection/<id>`, `/identity/document/<id>` and `/identity/service/<id>`, with the types `com.impierce.unicore.identity.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| I-B-11 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again (database tests `two_changes_of_one_subject_end_in_one_conflict`, `two_additions_of_one_connection_add_it_once`). | `facade.rs` | foundation (ArchitectureKit) |
| I-B-12 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. The integration events of connections carry no caller either (`integration_events.rs`). | `facade.rs` | choice |
| I-B-13 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_identity` (`eventsourcingdb::execute`). The facade also logs `Identity read model behind a command` and `Identity projection reconnects` at `warn`. | `facade.rs` | foundation (ArchitectureKit) |
| I-B-14 | A connection fetches from its issuer inside the command, `add-connection` also for a connection that exists. The times of interaction are those of `IdentityServices::now`, fixed under the feature `test_utils`. `POST /v0/connections` answers with the connection read from the read model, `500` if it is not there. | The facade reads the connection from its events, refuses a command it does not allow before anything is fetched, fetches, then decides on what was fetched. The times are those of the clock of the facade (`Settings::clock`); the validations of linked presentations still take `IdentityServices::now`. `add_connection` answers with the connection as the event it wrote says (database test `serves_the_use_cases_of_connections`). | `facade.rs`, `connection.rs` | choice |
| I-B-16 | `update-public-keys` writes the signing cache of the secret manager inside the command, before its events are written and whether or not they are. | The decision writes no cache. After every use case that changes the documents' keys or selections, and at start, the facade tells a `SigningCache` every document (`SubjectSigningCache` keeps the cache of the `Subject` as `keys::synchronize_subject` does); a refused or failed command leaves the cache as it was (database test `serves_the_use_cases_of_documents`). | `document.rs`, `configuration.rs`, `facade.rs` | bug fix |
| I-B-17 | A `did:key` or `did:jwk` document is created again at every start, so a changed issuer key gives it a new DID. | It is created once and keeps its DID; a changed issuer key only updates its keys at start, and the verification method keeps the fragment of the DID it was created with. Whether such a document should get a new DID is a design question for the cut-over. | `facade.rs` | choice |
| I-B-18 | The signing cache follows the views, which the command handler updated before it answered. | It follows the `documents` read model, which the command waited for (up to 5 seconds); a read model that lags leaves the cache one change behind until the next use case or start. | `facade.rs` | foundation (ArchitectureKit) |
| I-B-19 | A service command names its service by any string; one that makes no DID URL as a fragment is refused with `ServiceError::InvalidDidError` after the credentials were signed (scenario `link-under-invalid-service-id`, removed from the model). | The ID of a service is a segment of its subject (`A-Za-z0-9_-`), which always makes a DID URL; the facade names the two services by their constant IDs. The invariant `service-id-makes-a-did-url` is a defensive check of the constraint `defensive-state-checks` now. | `service.rs` | foundation (EventSourcingDB) |
| I-B-20 | A use case on services writes its event, then synchronizes the documents; a failure there fails the request although the event was written (finding "`lifecycle::execute` writes the service's event, then synchronizes"). | The order is kept, and the answer says what happened: the use case answers `Ok(ServiceChange)`, whose `documents_not_synchronized` holds the failure, logged at `warn`; the next use case on services or the next maintenance synchronizes again (database test `a_failing_synchronization_answers_that_the_command_was_written`). | `facade.rs` | bug fix |
| I-B-21 | The services fill in their commands from the views of documents and synchronize the documents from the views. | The same, from the `documents` and `services` read models, which every command waited for; the lock of the service lifecycle is the facade's (`Inner::service_lifecycle`), per instance, as before. | `facade.rs` | foundation (ArchitectureKit) |

## Read models and queries

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-15 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `Identity::start` returns once they have caught up. A command answers from the events it wrote and then waits up to 5 seconds for its read model (database test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
