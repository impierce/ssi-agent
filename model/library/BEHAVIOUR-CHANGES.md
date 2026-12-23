# Behaviour changes of `bc-library`

Where `bounded-contexts/bc-library` behaves differently from `agent_library`, as a caller or an operator would observe
it. The decisions behind them are in `FINDINGS.md`, section 8.

- **Scope:** the commands, events, read models and queries of the library context, and the facade
  (`bc-library/src/facade.rs`) with one method per use case of the HTTP handlers and of the issuance context. No
  route and no other context calls `bc-library` yet; the application runs the library on `agent_library` only.
- **Type of an entry:** "bug fix" where `bc-library` fixes a bug of `agent_library`; "foundation (ArchitectureKit)" or
  "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-library`.
- **What the model describes:** the behaviour of `bc-library`. Its aggregate and read-model scenarios pass against
  `bc-library`. `agent_library` passes them too, except the scenarios a bug-fix entry names: for those,
  `agent_library/src/conformance.rs` lists the outcome `agent_library` shows instead, and the tests check it.
- **Kept in step by a test:** the scenarios each entry names under "Scenarios" are exactly those listed as known
  differences in `agent_library/src/conformance.rs` (`known_differences_are_those_documented`).
- **Both pass:** at commit `a84ddb3f` both implementations pass the model with these differences.
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold for both implementations, unless an
  entry here says otherwise. They are design questions and were left open.

## Bug fixes

Each entry is fixed in `bc-library` only. `agent_library` keeps the behaviour under "Before".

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
  refuses it (test `asks_the_authorization_checker_as_the_handlers_do` for the questions).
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
  stays published after it, where it was archived before (test `update_template_writes_all_fields_or_none`).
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
| L-B-5 | Every template event but `deleted` carries `modified_at`, the clock's time of the decision, taken inside the aggregate (fixed under `#[cfg(test)]`). | No event carries a time; the deciders read no clock. The time of a change is the time of its event in EventSourcingDB, which the read model takes from the envelope, in RFC 3339 as before. The scenarios run against `agent_library` through `TimedAdapter`, which checks and removes `modified_at`. | `template.rs`, `projections.rs`, `agent_library/src/conformance.rs` | choice |
| L-B-6 | Whether the templates of `add-template-ids` exist is read from the `templates` read model, which may lag: a template created a moment before can be refused, one deleted a moment before added. | The facade reads each template from its events before the command is decided, and the command requires that none of them has an event newer than the one read (a precondition on the ID of its last event). A template changed between the read and the write makes the command fail with a conflict, also for a change that is no deletion (test `adding_a_template_that_changed_since_it_was_read_fails_with_a_conflict`). An ID that is no subject segment names no template. | `catalog.rs`, `facade.rs` | bug fix |
| L-B-7 | `POST /v0/duplicate-template` reads the source from the read model. | From its events: a source created a moment before is found. | `facade.rs` | choice |
| L-B-8 | IDs may be any string. | An ID in a command is a subject segment of at most 1,006 characters. The facade answers an ID that is none as an unknown template or catalog. | `lib.rs`, `facade.rs` | foundation (EventSourcingDB) |
| L-B-9 | Events are stored by aggregate type and ID with their Rust variant name. | On the subjects `/library/catalog/<id>` and `/library/template/<id>`, with the types `com.impierce.unicore.library.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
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

No difference found in what the queries answer, but for L-B-4. The 19 read-model scenarios pass against the views of
`agent_library` through the HTTP API and against the projections and queries of `bc-library`, answered in the shapes
of the HTTP API.

No difference found in: the events each command writes and their data, but for `modified_at` (L-B-5), and, apart from
L-B-1 to L-B-3 and L-B-11, the refusals of each command, in their order. A template with a structured schema, through
its life, is decided alike by both (test `a_structured_template_is_decided_alike`). Every use case asks the
authorization checker the same questions, in the same order, as the handler of `agent_library`
(`asks_the_authorization_checker_as_the_handlers_do`), but for L-B-2 and L-B-3 where a command is refused.
