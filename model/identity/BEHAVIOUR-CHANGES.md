# Behaviour changes of `bc-identity`

Where the identity context on `bounded-contexts/bc-identity` behaves differently from the context before, on
`agent_identity` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, sections 8 and 9.

- **Cut over:** `agent_identity` was removed at the cut-over (step 3 of `model/MIGRATION.md`). The last commit at which
  both implementations passed the model, with the known differences of the entries I-B-1 to I-B-6, is `91624116`
  (branch `claude/foundation-identity`). The `beta` branch is the reference for the behaviour before.
- **Scope:** the commands, events, read models and queries of the context, the facade
  (`bc-identity/src/facade.rs`) with what it asks of other contexts and of the network, and, since the cut-over, the
  routes of the context, the start of the application, its background tasks and the integration events of connections
  (section "Cut-over").
- **Type of an entry:** "bug fix" where `bc-identity` fixes a bug of `agent_identity`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-identity` or cutting over.
- **What the model describes:** the behaviour of `bc-identity`. Its aggregate and read-model scenarios pass against
  `bc-identity`, the read-model scenarios also through the HTTP API (`agent_api_http/tests/identity.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-identity/src/conformance.rs`). Until the cut-over, `agent_identity` listed exactly those scenarios as known
  differences.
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
  and keeps the keys and services of an existing one; what it updates of an existing one is in I-B-8 and I-B-17.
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
| I-B-8 | The start compares the configuration with the profile of the read model and sends commands: an existing profile that is not provisioned is created again when no display is configured; `update-source` is sent at every start with a provisioned display or over a provisioned profile, also when nothing differs. | `Identity::ensure_profile` decides from the events of the profile and sends a command only for what differs: no creation of an existing profile, no `update-source` for a source the profile has. Starting twice writes nothing the second time (database test `starting_twice_changes_nothing_the_second_time`). Likewise `Identity::ensure_documents` for the documents: it creates a document only where the configured method and fixed algorithm have none, updates a status that differs, sends `update-public-keys` for every enabled `did:key` and `did:jwk` document, whose decision writes nothing while the configured key is the document's (I-B-17), and for an enabled `did:web` document only while it has no verification method of a configured key, which a start that stopped between creating it and updating its keys leaves (database test `a_did_web_document_without_its_keys_gets_them_at_the_next_start`). It does not apply a change of `signing_algorithms_supported` to an existing `did:web` document, as before. `agent_identity` created every document of a method other than `did:web` again at every start, and a `did:web` document without DID document (database test `ensuring_the_documents_twice_changes_nothing_and_keeps_added_keys`). | `facade.rs` | bug fix |
| I-B-9 | `PATCH /v0/profile` asks the authorization checker for each field just before its command. `POST /v0/connections` asks for `identity.connections.get` (as the instance) after the connection was added, to read its answer. | Every question is asked before the first command and before anything is fetched; the questions are the same (database tests `asks_every_question_before_the_first_write`, `asks_every_question_before_the_issuer_is_fetched`). | `facade.rs` | choice |
| I-B-10 | Events are stored by aggregate type and ID with their Rust variant name. | On the subjects `/identity/profile`, `/identity/connection/<id>`, `/identity/document/<id>` and `/identity/service/<id>`, with the types `com.impierce.unicore.identity.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| I-B-11 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again (database tests `two_changes_of_one_subject_end_in_one_conflict`, `two_additions_of_one_connection_add_it_once`). | `facade.rs` | foundation (ArchitectureKit) |
| I-B-12 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. The integration events of connections carry no caller either (`integration_events.rs`). | `facade.rs` | choice |
| I-B-13 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_identity` (`eventsourcingdb::execute`). The facade also logs `Identity read model behind a command` and `Identity projection reconnects` at `warn`. | `facade.rs` | foundation (ArchitectureKit) |
| I-B-14 | A connection fetches from its issuer inside the command, `add-connection` also for a connection that exists. The times of interaction are those of `IdentityServices::now`, fixed under the feature `test_utils`. `POST /v0/connections` answers with the connection read from the read model, `500` if it is not there. | The facade reads the connection from its events, refuses a command it does not allow before anything is fetched, fetches, then decides on what was fetched. The times are those of the clock of the facade (`Settings::clock`); the validations of linked presentations still take `IdentityServices::now`. `add_connection` answers with the connection as the event it wrote says (database test `serves_the_use_cases_of_connections`). | `facade.rs`, `connection.rs` | choice |
| I-B-16 | `update-public-keys` writes the signing cache of the secret manager inside the command, before its events are written and whether or not they are. | The decision writes no cache. After every use case that changes the documents' keys or selections, and at start, the facade tells a `SigningCache` every document as the events of the documents say (`SubjectSigningCache` keeps the cache of the `Subject` as the context before did); a refused or failed command leaves the cache as it was (database test `serves_the_use_cases_of_documents`). | `document.rs`, `configuration.rs`, `facade.rs` | bug fix |
| I-B-17 | A `did:key` or `did:jwk` document is created again at every start, under the same document ID, so a changed issuer key gives it the DID of the new key; a signing key selected under the earlier DID stays recorded and no longer signs. | It is created once, and at every start `update-public-keys` gives it the DID of the configured issuer key: nothing is written while that is its DID and it has the key's verification method; after the configured key changed, one `public-key-updated` replaces the DID document with that of the new DID, after a `signing-key-deselected` for each signing key selected under the earlier DID (scenarios `update-public-keys-of-did-key-document-unchanged`, `update-public-keys-of-did-key-document-of-changed-issuer-key`). The earlier DID is in no document anymore: selecting one of its methods answers `404`, and the signing cache, told the documents at start, signs for `did:key` and `did:jwk` with the methods of the new DIDs. What the earlier key signed still verifies against the earlier DID, which a verifier derives from the DID itself. Such a document has no added keys, which only `did:web` takes, and no services, which are synchronized into `did:web` documents only (database test `a_changed_issuer_key_gives_a_did_key_document_the_did_of_the_new_key`, which verifies a signature made after the second start against the DID). | `document.rs`, `facade.rs` | bug fix |
| I-B-18 | The signing cache follows the views, which the command handler updated before it answered, under the lock of the documents' keys. | It follows the events of the documents, read from the database after the command, under the lock of the documents' keys, which a key use case holds from its check of the key's availability (`select-signing-key`) through its command to the cache; a `documents` read model that lags does not hold it back (test `a_deselected_or_removed_key_no_longer_signs_while_the_read_model_lags`). If the events cannot be read, the cache follows the read model, which is logged at `warn` (`Documents not read for the signing cache; ...`). | `facade.rs` | foundation (ArchitectureKit) |
| I-B-19 | A service command names its service by any string; one that makes no DID URL as a fragment is refused with `ServiceError::InvalidDidError` after the credentials were signed (scenario `link-under-invalid-service-id`, removed from the model). | The ID of a service is a segment of its subject (`A-Za-z0-9_-`), which always makes a DID URL; the facade names the two services by their constant IDs. The invariant `service-id-makes-a-did-url` is a defensive check of the constraint `defensive-state-checks` now. | `service.rs` | foundation (EventSourcingDB) |
| I-B-20 | A use case on services writes its event, then synchronizes the documents; a failure there fails the request although the event was written (finding "`lifecycle::execute` writes the service's event, then synchronizes"). | The order is kept, and the answer says what happened: the use case answers `Ok(ServiceChange)`, whose `documents_not_synchronized` holds the failure, logged at `warn`; the next use case on services or the next maintenance synchronizes again; a change of a document that fails does not stop the changes of the other documents and services. A change of the services after which a document could not take its entry is refused before it is written (I-B-34), so this answer remains for other failures, such as of the store, and for a removal (database test `a_failing_synchronization_answers_that_the_command_was_written`). | `facade.rs` | bug fix |
| I-B-21 | The services fill in their commands from the views of documents and synchronize the documents from the views. | The same, from the `documents` and `services` read models, which every command waited for; the lock of the service lifecycle is the facade's (`Inner::service_lifecycle`), per instance, as before. | `facade.rs` | foundation (ArchitectureKit) |

## Read models and queries

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-15 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `Identity::start` returns once they have caught up. A command answers from the events it wrote and then waits up to 5 seconds for its read model (database test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |

## Cut-over

What a client or an operator observes differently since the routes, the start of the application and the other
contexts use `bc-identity` and `agent_identity` is gone. The HTTP API keeps its routes, request and response bodies;
the OpenAPI documents changed only by added responses and descriptions (`FINDINGS.md`, section 9).

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-22 | The profile, documents, services and connections are events of the aggregate types `profile`, `document`, `service` and `connection` in the event store (`event_store`), with the views in its view repositories. | They are events of EventSourcingDB (I-B-10). The events of before are not carried over (I-B-23); they stay in the event store, unread, and the verification of persisted events accepts them as retired types, whatever their payload (test `retired_identity_events_are_accepted_unread`). | `agent_application/src/event_verification.rs` | foundation (EventSourcingDB) |
| I-B-23 | A start reads the identity events of earlier starts. | The first start after the update finds no identity events in EventSourcingDB and creates what the configuration describes. **Lost until set up again:** a profile set at runtime (it is created from the first configured display, or empty without one, the display name then falling back to the host of `application_url`); the keys of the Key Management System added to the `did:web` document, so their verification methods are missing from the DID document and what they signed (credentials, presentations, Domain Linkage Credentials) no longer verifies for a verifier that resolves the DID; the selected signing keys, so the configured issuer keys sign; the `LinkedDomains` and `LinkedVerifiablePresentations` entries of the DID documents; the linked domains and their Domain Linkage Credentials, so `/.well-known/did-configuration.json` answers `404` and a verifier of a linked domain no longer finds the DID linked to it; the published presentations, whose URLs answer `404`; the connections, and the IDs of documents, which are created under new IDs. **Kept:** the `did:web`, with the verification methods of the configured issuer keys under the same IDs, as long as `public_url` is unchanged, and the `did:key` and `did:jwk` DIDs, as long as the configured issuer keys are the same; what the configured issuer keys signed still verifies. At that first start the check of a drifted public URL finds no `did:web` document, so a public URL changed in the same update gives a new `did:web` without `overwrite_previous_did_web`. The operator's steps are in the migration guide (`docs/migration-guides/Migrating the identity context to EventSourcingDB.md`). By team decision; importing the earlier events is the option not taken (`FINDINGS.md`, section 9). | `agent_application/src/identity.rs` | choice |
| I-B-24 | The identity context is built on the event store with the other contexts; its start (`initialize`) runs after the authorization context's. | UniCore starts the identity context on EventSourcingDB after the holder context and before the key management context, and does not start without it (`Failed to start the identity context ...`), nor when bringing the profile or the documents in line with the configuration fails (`Failed to initialize the identity context: ...`); a renewal of the linked domains or a maintenance of the services that fails at start is logged at `warn` and the start goes on (I-B-34). It logs `Identity context runs on EventSourcingDB` at `info`. Its read models are rebuilt before UniCore serves (I-B-15). | `agent_application/src/lib.rs`, `identity.rs` | foundation (EventSourcingDB) |
| I-B-25 | `/readyz` does not show the identity context. | `/readyz` answers `503` while a projection of its read models (`identity-profiles`, `identity-documents`, `identity-services`, `identity-connections`) or the bridge of its integration events (`event-bus-connection-bridge`) has not caught up or has stopped; one that stops with a failure is logged once at `error` with `context` `identity` or `identity-consumers` (test `the_application_bridges_the_connection_events_after_its_start`). | `agent_application/src/lib.rs` | foundation (ArchitectureKit) |
| I-B-26 | A change of the profile, a connection, a document or a service is kept whatever its size. | `413` with `identity#profile-too-large`, `identity#connection-too-large`, `identity#document-too-large` or `identity#service-too-large` (I-B-7); nothing is changed. The OpenAPI documents name it in the `413` of `update_profile`, `add_connection`, `sync_connection_by_id`, `add_key_to_document`, `add_linked_domains` and `add_linked_verifiable_presentations`; the last two also answer `identity#document-too-large` for a DID document that could not take the service entry (I-B-34). | `agent_api_http/src/v0/identity/error.rs` | foundation (EventSourcingDB) |
| I-B-27 | A change of the services whose documents cannot be brought in line afterwards answers `500` without a type, after its event was written (finding of section 3). | `500` `identity#documents-not-synchronized`, whose message says that the change was carried out and that the next change or the hourly maintenance brings the documents in line (I-B-20; test `a_change_whose_documents_were_not_synchronized_says_it_was_carried_out`). A change after which a document could not take the service entry is `413` instead, with nothing written (I-B-34). The OpenAPI documents list the `500` for the four changes of services. | `agent_api_http/src/v0/identity/services/linked_domains.rs`, `error.rs` | bug fix |
| I-B-28 | `PATCH /v0/profile` before the profile exists creates a profile with the field (finding of section 3). | `404` `identity#profile-not-found` (I-B-2; test `patch_profile_without_a_profile_answers_not_found`). The start creates the profile, so a running instance has one. The refusals of a creation (`identity#profile-already-created`, `identity#document-already-created`, `identity#connection-already-exists`, all `409`) and `identity#pending-changes-without-dids` (`409`, I-B-4) are mapped, but no route causes them. | `agent_api_http/src/v0/identity/error.rs` | bug fix |
| I-B-29 | A conflict is `503` `persistence#aggregate-conflict` with the PostgreSQL and MongoDB event stores; failures of the event store are `500` by their kind; a failure of the holder context while publishing or serving a presentation is `500` without a type, logged at `error` as `Service management failed`. | A conflict is `503` `persistence#aggregate-conflict` with every configuration (I-B-11); failures of EventSourcingDB are `500` `persistence#database-connection-error`, `persistence#outcome-unknown`, `persistence#event-verification-failed` or `unexpected#unexpected-error`, as the holder, library and key management routes answer them; a failure of the holder context is `500` `unexpected#unexpected-error` without the failure's text, which the HTTP layer logs at `debug` (test `a_failure_of_the_holder_is_answered_without_its_text`). | `agent_api_http/src/v0/identity/error.rs` | foundation (EventSourcingDB) |
| I-B-30 | The queries of the profile, documents, services and connections read the views of the event store and fail with it (`500`). | They are answered from the read models in memory and fail on no failure of storage; while a projection has not caught up or has stopped, they may answer from a read model that lags, and `/readyz` answers `503`. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
| I-B-31 | The connection integration events are projected from the event store by the event bus (`EventProjector::for_aggregate::<Connection>`), with the caller of the command (`callerid`, `callertype`); with MongoDB, the catch-up of server-sent events holds them. | A bridge in the application (`ConnectionBridge`, a projection of ArchitectureKit on the connection events) publishes them to the event bus with the same types, payloads and IDs (`connection:<id>:<sequence>`, counted from the first event of the connection), the time of the event and no caller (I-B-12), for the events after the start of the instance only; the event projector only documents them (`EventProjector::documented`). With MongoDB, the catch-up of server-sent events holds no connection events. An event written but not yet bridged when the process stops is published by no instance (tests `the_bridge_publishes_the_events_after_its_start_numbered_per_connection`, `the_application_bridges_the_connection_events_after_its_start`). | `agent_application/src/identity.rs`, `integration_projector.rs` | foundation (EventSourcingDB) |
| I-B-32 | The hourly maintenance and the retry of signing keys stop when the identity state is dropped. A retry that cannot read the documents logs `Retrying the unavailable signing keys failed` at `warn`. | Both stop with the token of the application's identity tasks (`IdentityTasks`), which the router keeps; the retry reads the read models in memory and cannot fail that way. The maintenance logs its failure as before, with the failure as the field `error` (tests `maintains_every_hour_and_logs_a_failure`, `retries_keys_after_doubling_waits_and_again_after_a_failure`). | `agent_application/src/identity.rs` | choice |
| I-B-33 | The issuing of Domain Linkage Credentials logs the whole DID configuration, the credentials included, at `debug` (`Configuration Resource: ...`). The start logs `Display is already configured, no action needed.` and `No display configured, creating a new one.` at `info`, and the copy of a missing profile `No profile found` at `warn`. | It logs the number of origins and credentials (`Domain Linkage Credentials issued`). The start logs none of the three lines: it decides from the events and writes nothing when nothing differs (I-B-8). | `values/service.rs`, `facade.rs` | choice |

## Review of the cut-over

What the review of the cut-over (step 4 of `model/MIGRATION.md`) changed or recorded.

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-34 | A change of the services is written, then the documents are synchronized; a document too large for the new entry fails the request after the write, every later change of the services and the hourly maintenance, and the start. | `add-linked-domains` and `add-linked-verifiable-presentations` decide, before their events are written, the changes of the documents the synchronization would make, and are refused with `413` `identity#document-too-large` (`ServiceError::DocumentTooLarge`) if a document could not take its entry; nothing is written. The removals are not checked, since they make the entries smaller. A synchronization that fails, at start or in the maintenance, no longer ends the start: it is logged at `warn` (`Maintaining the identity services at start failed; ...`), and the hourly maintenance tries again (tests `a_failing_synchronization_answers_that_the_command_was_written`, `a_failing_maintenance_does_not_end_the_start`). | `facade.rs`, `agent_application/src/identity.rs` | bug fix |
| I-B-35 | `PATCH /v0/profile` copies the profile into the display of the global configuration after its commands; if the view of the profile cannot be read, the request answers `500`, although the commands were written. | The same, with the profile folded from its events: if they cannot be read, the use case fails with the failure of the store (`500` `persistence#...`), although its commands were written, and the start fails likewise in `ensure_profile`. Until the next change of the profile that succeeds, or the next start, issuance and verification read the display as it was before the request. Between the cut-over and the review, such a failure was logged at `warn` and the request answered `200`. | `facade.rs` | choice |
