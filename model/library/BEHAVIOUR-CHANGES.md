# Behaviour changes of `bc-library`

Where the library context on `bounded-contexts/bc-library` behaves differently from the library context before, on
`agent_library` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, sections 8 and 9.

- **Cut over:** `agent_library` was removed at the cut-over (step 3 of `model/MIGRATION.md`). The last commit at which
  both implementations passed the model, with the known differences of the bug-fix entries below, is `22a47199`
  (branch `claude/foundation-library`). The `beta` branch is the reference for the behaviour before.
- **Scope:** the commands, events, read models and queries of the library context, the facade
  (`bc-library/src/facade.rs`), and, since the cut-over, the routes of the library context, the issuance context's
  reading of templates and its reaction to template events, and the template integration events (section "Cut-over").
- **Type of an entry:** "bug fix" where `bc-library` fixes a bug of `agent_library`; "foundation (ArchitectureKit)" or
  "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-library` or cutting over.
- **What the model describes:** the behaviour of `bc-library`. Its aggregate and read-model scenarios pass against
  `bc-library`, the read-model scenarios also through the HTTP API (`agent_api_http/tests/library.rs`).
- **Kept in step by a test:** every bug fix with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`bug_fixes_name_scenarios_of_the_model` in `bc-library/src/conformance.rs`). Until the
  cut-over, `agent_library` showed another outcome for exactly those scenarios.
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  They are design questions and were left open.

## Bug fixes

Each entry was fixed in `bc-library` only; until the cut-over, `agent_library` kept the behaviour under "Before".

### L-B-1: A template or catalog is created once

- **Type:** bug fix (findings "The aggregate does not check that a template exists" and "A catalog created again after
  its deletion stays deleted")
- **Before:** creating a template under an ID that has one replaces it, also after its deletion. Creating a catalog
  again replaces its display and visibility; after its deletion it stays deleted.
- **After:** refused with `TemplateError::TemplateAlreadyCreated` or `CatalogError::CatalogAlreadyCreated`, both new
  variants of category `Domain`, if the subject has any event. Nothing is written. The commands declare "state as
  read", so of two creations under one new ID at the same time, one fails with a conflict instead of replacing the
  other (test `a_creation_racing_another_under_the_same_id_fails_with_a_conflict`).
- **Over HTTP:** not reachable; the handlers generate every ID.
- **Scenarios:** `create-catalog-again`, `create-catalog-again-after-deletion`, `create-template-again`, `create-template-again-after-deletion`

### L-B-2: Only a created template or catalog that is not deleted is changed or deleted

- **Type:** bug fix (findings "The aggregate does not check that a template exists" and "The aggregate takes every
  command for a catalog that was never created")
- **Before:** the aggregates take an update or deletion of a template or catalog that was never created: a template
  as a draft, a catalog as an empty one. A deleted template is refused with `TemplateError::DeletedTemplateTerminal`.
  Only the HTTP handlers prevent the first: they read the read model first and answer `404`.
- **After:** the deciders refuse a template that was never created or is deleted, with `delete-template` or the
  status `deleted`, with `TemplateError::TemplateNotFound`, before any other rule; a catalog that was never created
  or is deleted with `CatalogError::CatalogNotFound`. The check is on the events of the subject, so it does not lag.
  `DeletedTemplateTerminal` is no longer returned; the invariant `deleted-template-final` is replaced by
  `template-exists`, `deleted-catalog-unchanged` by `catalog-exists`.
- **Over HTTP:** the same `404` the handlers answered. A caller who may read but not change, acting on a template or
  catalog that does not exist, is answered `403` instead of `404`: the command is authorized before the decider
  refuses it (test `asks_the_authorization_checker_as_the_handlers_did` for the questions).
- **Scenarios:** `change-appearance-of-unknown-catalog`, `delete-unknown-catalog`, `update-title-of-unknown-template`, `delete-unknown-template`, `update-title-of-deleted-template`, `update-display-of-deleted-template`, `update-tags-of-deleted-template`, `update-status-of-deleted-template`, `update-visibility-of-deleted-template`, `update-description-of-deleted-template`, `update-type-of-deleted-template`, `update-schema-of-deleted-template`, `update-attributes-of-deleted-template`, `update-credential-expiration-of-deleted-template`, `update-holder-authorization-of-deleted-template`, `replace-content-of-deleted-template`, `update-origin-of-deleted-template`, `delete-deleted-template`, `delete-template-deleted-by-status`

### L-B-3: `POST /v0/update-template` writes all fields or none

- **Type:** bug fix (finding "`POST /v0/update-template` is not atomic")
- **Before:** the handler sends one command per field, in a fixed order, and stops at the first refusal; the fields
  before it stay written. `{status: archived, visibility: public}` archives a published template and is then refused.
- **After:** one command, `update-template`, decides every given field as its own command does, in the same order, on
  the template the fields before it left, and writes all events in one write, or none. The per-field commands stay
  and can be executed on their own. Without fields, nothing is written.
- **Consequences:** the facade asks the authorization checker about the command of every given field before the
  command is decided, in the order of the fields. The questions are the same as before; when a field is refused,
  the questions of the fields after it are asked as well, where the handler stopped. A malformed origin is still
  refused before any command is authorized; for a template that does not exist, it is answered `400` instead of
  `404`, since the facade no longer reads the template first. The events of one request are written together, so a
  reader of the events sees them at once.
- **Over HTTP:** `{status: archived, visibility: public}` on a published template answers `409` in both; the template
  stays published after it, where it was archived before. The route sends the one command; the test
  `update_template_writes_all_fields_or_none` checks it on the facade, not over HTTP.
- **Scenarios:** `update-template-of-several-fields`, `update-template-refused-in-the-middle`, `update-template-with-invalid-origin`, `update-template-without-fields`, `update-template-of-unknown-template`

### L-B-4: `modified_at` of a catalog is the time of its last event

- **Type:** bug fix (finding "`modified_at` of a catalog is the time the view applied its last event")
- **Before:** the view sets `modified_at` to the time it applies an event; rebuilding the views sets every catalog to
  the time of the rebuild.
- **After:** the time EventSourcingDB stored the catalog's last event at. A rebuild keeps it (test
  `rebuilds_the_read_models_on_a_new_start`).
- **Scenarios:** `list-catalogs-newest-first`, `list-leaves-out-deleted-catalogs`, `read-catalog-with-added-and-removed-templates`, `read-catalog-with-a-template-added-twice`, `read-private-catalog`

### L-B-16: `replace-content` keeps a display whose name is emptied

- **Type:** bug fix
- **Before:** `replace-content` publishes the event of a field only if the public content of the template changes.
  A display rendered alike is dropped: replacing an explicit name equal to the title by an empty name keeps the
  explicit name, so a later change of the title does not reach readers of the display.
- **After:** the event of the display is also published when an explicit name is replaced by an empty one. The reverse,
  an empty name or no display replaced by a name equal to the title, publishes nothing, as before: public content
  always spells the name out, and keeping it would detach the display from later titles. The other fields are decided
  as before.
- **Over HTTP:** not reachable; no route sends `replace-content`.
- **Scenarios:** `replace-content-clearing-display-name`

## Commands and events

| ID | Before (`agent_library`) | After (`bc-library`) | Where | Type |
| --- | --- | --- | --- | --- |
| L-B-5 | Every template event but `deleted` carries `modified_at`, the clock's time of the decision, taken inside the aggregate (fixed under `#[cfg(test)]`). | No event carries a time; the deciders read no clock. The time of a change is the time of its event in EventSourcingDB, which the read model takes from the envelope, in RFC 3339 as before. Until the cut-over, the scenarios ran against `agent_library` through an adapter that checked and removed `modified_at`. | `template.rs`, `projections.rs` | choice |
| L-B-6 | Whether the templates of `add-template-ids` exist is read from the `templates` read model, which may lag: a template created a moment before can be refused, one deleted a moment before added. | The facade reads each template from its events before the command is decided, and the command requires that none of them has an event newer than the one read (a precondition on the ID of its last event). A template changed between the read and the write makes the command fail with a conflict, also for a change that is no deletion (test `adding_a_template_that_changed_since_it_was_read_fails_with_a_conflict`). An ID that is no subject segment names no template. | `catalog.rs`, `facade.rs` | bug fix |
| L-B-7 | `POST /v0/duplicate-template` reads the source from the read model. | From its events: a source created a moment before is found. | `facade.rs` | choice |
| L-B-8 | IDs may be any string. | An ID in a command is a subject segment of at most 1,006 characters. The facade answers an ID that is none as an unknown template or catalog. | `lib.rs`, `facade.rs` | foundation (EventSourcingDB) |
| L-B-9 | Events are stored by aggregate type and ID with their Rust variant name. | On the subjects `/library/catalog/<id>` and `/library/template/<id>`, with the types `com.impierce.unicore.library.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. The schema of `catalog` `created` lost a stray key ``a `data:` URI included.`` (an unquoted description in the model) under the same type, so a database that registered the earlier one refuses the start. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| L-B-10 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again. | `facade.rs` | foundation (ArchitectureKit) |
| L-B-11 | Values of any size are kept. | An event of more than 64 KiB is refused before anything is written, with `TemplateError::TemplateTooLarge` or `CatalogError::CatalogTooLarge`, category `Domain`. Every decider checks every event it decides on. Where: a template's logo as a `data:` URI and its schema (`created`, `display-updated`, `schema-updated`, the events of `replace-content` and `update-template`), its attributes and description; a catalog's icon (`created`, `appearance-changed`) and the IDs of `template-ids-added` and `template-ids-removed` (an ID the catalog lists, repeated) (test `refuses_events_too_large_before_anything_is_written`). | `catalog.rs`, `template.rs`, `eventsourcingdb/src/size.rs` | foundation (EventSourcingDB) |
| L-B-12 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| L-B-13 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_library`; `update-template` logs the operation `library.templates.update`, which no authorization rule uses. The facade also logs `Library read model behind a command` and `Library projection reconnects` at `warn`. | `facade.rs`, `eventsourcingdb/src/execute.rs` | foundation (ArchitectureKit) |
| L-B-17 | The handlers of creations and of changes of a catalog write the command, then read the answer through the query handler, authorized for `Caller::Internal` (creations, templates of a catalog) or the caller (appearance, visibility). A checker that refuses that read leaves the command written and answers with an authorization error. | Every question of a use case is asked before its command is written, the read of the answer included; the questions and their order are unchanged. A refused read refuses the command, and nothing is written (test `a_refused_read_of_the_answer_refuses_a_creation_before_it_is_written`). | `facade.rs` | bug fix |

## Read models and queries

| ID | Before (`agent_library`) | After (`bc-library`) | Where | Type |
| --- | --- | --- | --- | --- |
| L-B-14 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `Library::start` returns once they have caught up. A command answers from the events it wrote, folded from the database, and then waits up to 5 seconds for the read model; a query right after a command whose read model lags may not see it (test `commands_answer_without_waiting_for_a_read_model_that_lags`). Each instance has read models of its own. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
| L-B-15 | The handlers sort the lists of templates by `modifiedAt`, ties by ID; the view of all catalogs keeps them in the order it first saw them. | The queries sort: templates by the time of their last event, ties by ID; catalogs by the ID of the event that created them. The same order. A tie of times is no longer a scenario: two events in different writes do not share a time. | `queries.rs` | choice |

Until the cut-over, no difference was found in what the queries answer, but for L-B-4: the 19 read-model scenarios
passed against the views of `agent_library` through the HTTP API and against the projections and queries of
`bc-library`. Since the cut-over they run through the HTTP API on `bc-library`.

Until the cut-over, no difference was found in: the events each command writes and their data, but for `modified_at`
(L-B-5), and, apart from L-B-1 to L-B-3 and L-B-11, the refusals of each command, in their order. A template with a
structured schema, through its life, was decided alike by both (now `a_structured_template_goes_through_its_life`, on
`bc-library` alone). Every use case asks the authorization checker the same questions, in the same order, as the
handlers of `agent_library` asked (`asks_the_authorization_checker_as_the_handlers_did`), but for L-B-2 and L-B-3
where a command is refused.

## Cut-over

What a client or an operator observes differently since the routes, the issuance context and the event bus use
`bc-library` and `agent_library` is gone. The HTTP API keeps its routes, request and response bodies, but for L-B-20
and the entries above.

| ID | Before (`agent_library`) | After (`bc-library`) | Where | Type |
| --- | --- | --- | --- | --- |
| L-B-18 | Templates and catalogs are events of the aggregate types `template` and `catalog` in the event store (`event_store`). | They are events of EventSourcingDB. Templates and catalogs created before the update are not carried over: the routes list only what is created after it. The earlier events stay in the event store, unread; the verification of persisted events accepts them unread, so that such an event store still becomes ready (superseded by `model/BEHAVIOUR-CHANGES.md`, B-36: UniCore neither opens nor checks the event store). The credential configurations derived from templates before the update stay in the server config of issuance, which is not migrated, and the issuer metadata goes on advertising them: offers, credentials, reissuance (also of credentials issued from such a template) and public offers answer for them as for an unknown template, since the template is not found. The resync at start leaves them alone (L-B-26), since the server config cannot tell them from configurations created otherwise. Their IDs are not created again, since the routes generate the ID of every new template. | `agent_application/src/event_verification.rs`, `agent_issuance` | choice |
| L-B-19 | The issuance context derives the credential configuration of a template inside the template's command (a query of `cqrs-es`), so a template published by a request is advertised, and can issue, when the request is answered. At every start, the configurations of all published templates are derived again from the view. | Issuance reacts to the template events in a projection of ArchitectureKit on the tree of the templates (`TemplateReaction`), and converges the configurations at every start from the events up to the start (L-B-26). A route that changed a template (`create-new-template`, `duplicate-template`, `update-template`, `delete-template`) waits until the read model of templates and the reaction have handled the events its command wrote, both within one deadline of 5 seconds from the write (L-B-27); then it answers. If that takes longer, the route answers all the same and logs `Reaction to template events behind a command` at `warn`: a caller that issues a credential of a template it has just published can then be answered `404` `No Credential Configuration Found`, and the issuer metadata may not list it yet, until the reaction catches up. Every instance reacts to every template event, also to those another instance wrote; before, only the instance that wrote a template derived its configuration. A failure of a derived command is logged at `warn` as before. The kit reconnects the reaction after a failure that may pass, logged at `warn` (`Library projection reconnects`); a failure that will not pass ends it, logged once at `error`, and `/readyz` answers `503` (L-B-25, L-B-29). Template events written by other means than the routes are reacted to as well (test `the_application_runs_the_library_context_on_eventsourcingdb`, which writes one directly to EventSourcingDB). | `agent_issuance/src/application/template_reaction.rs`, `agent_application/src/library.rs`, `agent_api_http/src/v0/library/state.rs` | foundation (EventSourcingDB) |
| L-B-20 | A template's `schema` keeps the order of the members of its objects as the caller sent them: `GET /v0/get-template-by-id/{id}`, `GET /v0/list-all-templates` and `GET /public/templates` answer with it, and the claims of the credential configuration (the issuer metadata, and the type metadata of an SD-JWT VC) follow the order of the schema's `properties`, which a wallet takes as the display order. | EventSourcingDB stores the members of every JSON object of an event in lexicographic order, at every depth. A schema is answered with its members, and its `properties`, in that order, and the claims of the credential configuration follow it. JSON objects carry no order, but clients that render the properties of a template, or wallets that show the claims, in their order see them in another order. The origin digest is not affected: it is computed over the JCS form, whose members are sorted anyway. | `template.rs`, the events of templates | foundation (EventSourcingDB) |
| L-B-21 | The template integration events (`docs/integration-events.md`) are published to the event bus inside the template's command, with the ID `template:<template ID>:<sequence>`, the time of the command and the caller (`callerid`, `callertype`). A committed command's event is published by the instance that wrote it. | The same types and payloads, published by a projection of ArchitectureKit in the application that reads the template events in EventSourcingDB (a bridge to the event bus, `TemplateBridge`, which goes away with the event bus), after the command was answered. The ID keeps its form, the sequence counted from the first event of the template; the time is the time EventSourcingDB stored the event at; no caller is carried (L-B-12). With several instances, every instance publishes every template event, also those another instance wrote, to its own event bus and so to its own server-sent events and event publishers: a consumer that reads more than one instance gets one copy per instance, each with the same event ID. Before, only MongoDB's change stream brought the events of other instances. Events committed before the start of an instance are not published by it, and a template event committed but not yet published when the process stopped is published by no instance at all: it is lost for the event bus, where the command published it before. What would close the gap: a position of the bridge kept in EventSourcingDB (a resumable projection with a stored checkpoint), shared by the instances. **Superseded** by the cut-over of event publishing (`model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-1, P-B-6, P-B-7): `TemplateBridge` and the event bus are gone. The integration event stream turns the stored template events into the integration events, and their `id` is the ID of the stored event, a decimal position, no longer `template:<template ID>:<sequence>`. | `agent_application/src/library.rs`, `bc-library/src/integration_events.rs` | foundation (EventSourcingDB) |
| L-B-22 | Server-sent events (`GET /v0/events`) and the event publishers carry the template integration events live. On connecting, and on resuming with `Last-Event-ID`, the catch-up holds the latest events: from the history ring buffer in memory with the event stores Postgres and in-memory, from MongoDB with the event store MongoDB, template events included in both. | Live, and with Postgres and in-memory also in the catch-up and on resuming, as before: the bridge publishes to the event bus, which keeps them in its ring buffer. With MongoDB, the catch-up is read from MongoDB, which holds no template events since the update: the catch-up on connecting holds no template events, and resuming after a template event's ID is answered with a `lagged` frame (the ID is not found), then the live events. Template events stored in MongoDB before the update are no longer part of the catch-up either. What would keep it: a history reader that reads template events from EventSourcingDB and merges them with MongoDB's by time, or the event bus on EventSourcingDB, which step 8 of `model/MIGRATION.md` brings. **Superseded** by P-B-2 and P-B-3: with every configuration the catch-up reads EventSourcingDB, the template events included, also those stored before the start of the instance; a `Last-Event-ID` of the form of before is answered with a `lagged` frame. | `agent_application/src/integration_projector.rs` (now `integration_events.rs`), `shared-kernel/src/integration_event.rs` | foundation (EventSourcingDB) |
| L-B-23 | A template or catalog too large for the event store is kept; a store failure is answered as one of `cqrs-es`. | `413` `library#template-too-large` or `library#catalog-too-large` (L-B-11); `503` `persistence#aggregate-conflict` when a listed template changed while `add-templates-to-catalog` ran (L-B-6); `500` `persistence#outcome-unknown`, `persistence#event-verification-failed`, `persistence#database-connection-error` or `unexpected#unexpected-error` for failures of EventSourcingDB, as the holder routes answer them. `409` `library#template-already-created` and `library#catalog-already-created` are mapped, but no route can cause them (L-B-1). The OpenAPI documents of the routes list `413`, and `503` for `add-templates-to-catalog`. | `agent_api_http/src/v0/library/error.rs` | choice |
| L-B-24 | The library context needs the event store only. | UniCore starts the library context on EventSourcingDB after the holder context, and does not start without it (`Failed to start the library context on EventSourcingDB: ...`). It logs `Library context runs on EventSourcingDB` at `info`. `/readyz` did not show the library's projections until L-B-25. | `agent_application/src/library.rs` | foundation (EventSourcingDB) |

## Review of the cut-over

What a client or an operator observes differently after the findings of the review of the cut-over (step 4 of
`model/MIGRATION.md`) were worked off. "Before" is the cut-over as first merged.

| ID | Before | After | Where | Type |
| --- | --- | --- | --- | --- |
| L-B-25 | `/readyz` does not show the library's projections; one that stops with a failure is logged only if the context is stopped, which the application never does. | As for the holder (`model/BEHAVIOUR-CHANGES.md`, B-34): `/readyz` answers `503` while a projection of the library's read models (`library-templates`, `library-catalogs`) has not caught up or has stopped, and one that stops with a failure is logged once, at `error`, with `context` `library` (`Projection stopped with a failure`), by `eventsourcingdb::Supervision` (test `the_application_is_not_ready_while_the_projections_of_the_library_do_not_run`). | `bc-library/src/facade.rs`, `agent_application/src/lib.rs` | choice |
| L-B-26 | At start, the resync derives the configuration of every published template again; a configuration whose template is no longer published stays, if its removal was lost: an archived or deleted template whose event was committed but not reacted to before a stop, or whose derived removal failed, stays advertised for good. | The resync converges: the configuration of every template of the library context that is not published, deleted ones included, is removed, unless it is provisioned; the configurations of published templates are derived again. A configuration whose ID is no template of the library context is left alone (L-B-18) (test `test_resync_removes_configurations_of_templates_that_are_not_published`). | `agent_issuance/src/application/credential_configuration_projection.rs` | choice |
| L-B-27 | A template route waits up to 5 seconds for the read model of templates, then up to another 5 seconds for the reaction, on the revision the read model shows: up to 10 seconds, and after a first wait that timed out it may answer before the reaction handled its own events. | Both waits share one deadline, 5 seconds after the write, and wait for the revision of the events the command wrote (`Written` of the facade) (test `a_template_route_waits_at_most_read_your_writes_in_all`). | `bc-library/src/facade.rs`, `agent_api_http/src/v0/library/state.rs` | choice |
| L-B-28 | The resync runs in a task after the router is built, so the issuer metadata can be served before the configurations are converged. | The application waits, before it serves, until the reaction and the bridge have caught up with the template events, which includes the resync, for at most 30 seconds (`CONSUMERS_START_TIMEOUT`); one that takes longer or stops before is logged at `warn` (`Consumers of template events have not caught up; serving all the same`), and the application serves all the same, with `/readyz` at `503` until they have. **Superseded** in part by P-B-12: there is no bridge, and the application waits for the reaction only. | `agent_application/src/library.rs` | choice |
| L-B-29 | An event the reaction or the bridge cannot read ends their stream; they observe again from the last event handled every 10 seconds at most, logging at `warn` and `error` each time, and every later template event waits behind it. | The kit ends the run of the reaction or the bridge with a failure that will not pass; it is logged once, at `error` (`Projection stopped with a failure`, `context` `library-consumers`), and `/readyz` answers `503` (`issuance-template-reaction`, `event-bus-template-bridge`). Nothing retries it; a restart reads the events again. Template routes wait out their deadline while the reaction is stopped (L-B-27). An event on a subject that names no template, or of a type the reaction does not know, moves the progress of the reaction on (test `test_events_the_reaction_skips_move_its_progress_on`). **Superseded** in part by P-B-12 and P-B-18: there is no bridge (`event-bus-template-bridge`); the integration event stream skips a stored event whose data it cannot decode, logs it at `warn` and goes on. | `agent_application/src/library.rs`, `template_reaction.rs` | foundation (ArchitectureKit) |
| L-B-30 | `POST /v0/add-templates-to-catalog` reads every given template from its events before the size of the event is checked. | Whether the event of the IDs the catalog does not list yet fits is checked before any template is read, which bounds the reads of one request. A request too large for an event is answered `413` `library#catalog-too-large` also when its IDs name no template or the catalog does not exist, where it was answered `404` before (test `adding_more_template_ids_than_an_event_holds_is_refused_before_reading_them`). | `bc-library/src/facade.rs`, `catalog.rs` | choice |
