# Findings from modelling the library context

What came up while the `library` bounded context (`agent_library`) was written down as an ESDM model: where the model
deliberately differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned
out to be. The layout follows `model/FINDINGS.md`.

- **Covered:** the aggregates `catalog` and `template`, the read models `catalogs` and `templates`, their five
  queries, and the integration events of templates.
- **How the model is checked:** `bc-library/src/conformance.rs` runs every scenario of both aggregates against the
  deciders of `bc-library` and every read-model scenario against its projections and queries, checks its event types
  and commands against the model, and its registered schemas against the model's event schemas;
  `agent_api_http/tests/library.rs` answers every read-model scenario through the HTTP API on `bc-library` and a real
  EventSourcingDB. Until the cut-over (section 9), `agent_library/src/conformance.rs` compared names with the code,
  ran every scenario with the `cqrs-es` test framework and answered every read-model scenario through the HTTP API,
  with the known differences of `BEHAVIOUR-CHANGES.md`. The scenario data are validated against the model's schemas,
  and the tests fail on an aggregate, read model, invariant, command, event or query that no test runs.
- **Rule:** the model describes `bc-library` (section 8), the only implementation since the cut-over (section 9).
  Sections 1 to 7 were written for `agent_library` as it was; a finding of section 3 that `bc-library` fixes says so.
  The annotations `unicore.rust-type`, `unicore.rust-views` and `unicore.crate` name the code of `bc-library` since the
  cut-over; `unicore.aggregate-type` names the aggregate types the events of `agent_library` are stored under.
- **Size:** 2 aggregates, 23 commands, 21 events, 26 invariants, 157 aggregate scenarios, 2 read models, 5 queries,
  19 read-model scenarios, 1 event handler, no policy.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the holder model.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `CatalogCreated` is `created` on `catalog`, `TemplateDeleted` is `deleted` on `template`. Commands keep the name of their variant (`create-new-template`, `add-template-ids`). |
| Aggregate identity | ID passed in by the caller, a UUID generated in the HTTP handler | `identifiedBy: generated, uuid` |
| Read models | two views per aggregate, one by ID and one of all; public templates are filtered from the view of all at query time | one read model per aggregate; `templates` has three queries, public templates among them |
| Query results | the views, turned into response types by the HTTP handlers, which also sort the lists | the results of the HTTP API, since the handlers decide shape and order |
| Checks before a command | the HTTP handlers read the catalog or template from its view first and answer `404` | the invariants `template-exists` and `catalog-exists` of `bc-library` (L-B-2); `agent_library` shows the as-is outcome as known differences |
| `POST /v0/update-template` | one command per field given, sent in turn by the handler | the command `update-template` of `bc-library` (L-B-3); the per-field commands stay, with the constraint `sent-by-update-template` |
| Template existence for catalogs | `CatalogServices::check_all_templates_exist` reads the view of templates | the invariant `listed-templates-exist` of `catalog`, with the templates the scenarios assume named in the feature's description; in `bc-library` they come with the command (L-B-6) |
| Time of a change | `modified_at` taken from the clock inside the aggregate, fixed to `2024-01-01T00:00:00Z` under `#[cfg(test)]` | no time in the events (L-B-5); the read-model features give the n-th event the time 2024-01-01 plus n - 1 days |
| Integration events | `TemplateIntegrationEvent`, published by `EventBusHandle` as a query of `cqrs-es` | the event handler `publish-template-integration-events` in `model/integration` |
| Event types of EventSourcingDB | none | `cloudevents.type` on every event, `com.impierce.unicore.library.<aggregate>.<event>` |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | the types and enum variants of `agent_library` | the name inventory |
| `unicore.event-type`, `unicore.aggregate-type` | events, aggregates | the names `agent_library` stores its events under | the name inventory |
| `unicore.event-version` | events | the version `"1"` of each event | none |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | read models, the bounded context, the event handler | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the HTTP API | none |

Not in the model:

- the requests of the HTTP API beyond their `operation_id` and what the constraints say;
- result shapes of the queries, which are only outlined; the read-model features state them by example;
- the reaction of the issuance context to template events (section 7), which the issuance model has since modelled as
  the policy `derive-credential-configurations-from-templates`.

## 2. Where the first draft of the model was wrong

Every scenario, written from `handle`, `apply`, the views and the handlers, matched the code on its first run. Two
probes added after that (`update-type-with-spaces`, `update-open-badges-schema`) matched too. The tests corrected
only how the model was written:

| Draft did | Test showed |
| --- | --- |
| Shared schemas between the documents of one file through YAML anchors. | The loader of `model-conformance` reads each document on its own and refused the alias, which also failed the holder tests, since every test loads the whole model. `esdm lint` accepted it. The schemas are now repeated per document. |
| Merged an anchor that itself merges another (`<<: *published`, with `published` merging `draft`). | The loader merged one level only; the event lacked its fields. Every merge now names a plain anchor. |

## 3. Findings in the as-is behaviour

### Templates

| Finding | Where | Verified |
| --- | --- | --- |
| `POST /v0/update-template` is not atomic. It sends one command per field, in a fixed order, and stops at the first refusal; the commands before it stay written and the request fails. `{status: archived, visibility: public}` archives the template and is then refused. Fixed in `bc-library` (L-B-3). | `update_template` in `agent_api_http/src/v0/templates/mod.rs` | reading; the refusal by scenario `update-visibility-of-archived-template` |
| A template is deleted in two ways with different results. `delete-template` publishes `deleted`, resets the state and emits the integration event `template.deleted`. The status `deleted`, which `POST /v0/update-template` accepts for a draft or archived template, publishes `status-updated`, keeps the content and emits `template.status_updated`. | `UpdateStatus`, `DeleteTemplate` | test: `delete-draft-template-by-status`, `delete-template-deleted-by-status`, `read-template-deleted-by-status` |
| The lifecycle is not the one of the glossary (`Draft → Published → Archived → Deleted`). A draft can be archived or deleted without being published, and an archived template published again. | `ensure_status_transition_allowed`; `docs/glossary/ubiquitous-language.md` | test: `archive-draft-template`, `publish-archived-template` |
| A template can be created as a public draft, which `update-visibility` refuses to make (`DraftTemplateCannotBePublic`). The two rules contradict each other. | `CreateNewTemplate`, `UpdateVisibility` | test: `create-public-draft-template`, `make-draft-template-public` |
| The aggregate does not check that a template exists. An update or a deletion of a template that was never created succeeds; a creation under an existing ID replaces the template, also after its deletion. Only the HTTP handlers prevent this: they read the view first and generate the ID. `ReplaceContent` has no handler in this repository. Fixed in `bc-library` (L-B-1, L-B-2). | `Template::decide` | test: `update-title-of-unknown-template`, `delete-unknown-template`, `create-template-again`, `create-template-again-after-deletion` |
| A schema that describes no object, such as `{type: string}`, is taken. The code's comment says the schema describes an object; only an array is refused. | `validate_json_schema` | test: `create-template-with-schema-of-a-string` |
| Credential types are not trimmed; only blank entries are dropped. `docs/template-model.md` says entries are trimmed. | `normalize_and_validate_type` | test: `update-type-with-spaces` |
| A credential expiration in the past is taken. | `validate_expiration` | test: `update-credential-expiration-to-past-date` |
| `nonRemovable` is system-controlled only at the HTTP layer and in `update-schema-properties-attributes`. On creation the aggregate keeps a caller's value for every data model but Open Badges 3.0. `POST /v0/duplicate-template` copies the attributes as stored. | `CreateNewTemplate`, `strip_non_removable` in the handlers | test: `create-template-with-non-removable-attribute` |
| The check `NonRemovablePropertyViolation` cannot fail through the HTTP API: only the required properties of Open Badges 3.0 templates are non-removable there, and their removal is refused earlier by `MissingRequiredOpenBadgesProperties`. | `UpdateSchema` | reading; the check itself by test: `update-schema-removing-non-removable-property` |
| `update-schema-properties-attributes` replaces the whole map. The attributes of non-removable properties that the new map leaves out are dropped, and with them the flag. | `UpdateSchemaPropertiesAttributes` | test: `update-attributes-of-open-badges-template` |
| On creation, every leaf of an Open Badges 3.0 schema gets an attribute; a leaf added by `update-schema` gets none. | `CreateNewTemplate`, `UpdateSchema` | test: `create-open-badges-template`, `update-open-badges-schema` |
| `replace-content` always publishes `origin-updated`, also for an unchanged origin; `update-origin` publishes nothing then. | `replace_content` | test: `replace-content-unchanged`, `update-origin-unchanged` |
| `replace-content` drops the event of a field whose public content does not change. A display whose explicit name equals the title, replaced by one with an empty name, renders alike and is dropped: the explicit name stays, and a later title change does not reach readers of the display. Fixed in `bc-library` (L-B-16). | `replace_content` | test: `replace-content-clearing-display-name` |
| A root schema that is an array only through a combinator, such as `{"allOf": [{"type": "array"}]}`, is taken: `is_array_schema` looks at the immediate `type` only. Holds for `bc-library` too, which uses the same function. | `is_array_schema`; `validate_json_schema` of `bc-library/src/rules.rs` | reading |
| The check that no property of an Open Badges 3.0 schema is an array recurses only through direct `properties`; an array property under `allOf`, `anyOf`, `oneOf`, `items` or `$defs` passes. Holds for `bc-library` too, whose copy of the check recurses alike. | `validate_open_badges_schema_no_array_types` of `agent_library` and of `bc-library/src/rules.rs` | reading |
| `source_template_id` is stored, but no query shows it. | `TemplateDto` | test: `read-template` |
| The logo of a display and the icon of a catalog are unchecked strings; a `data:` URI is stored in the event. | `Display`, `CatalogDisplay` | test: `update-display` |
| A template deleted from the library stays listed in every catalog that holds it. Draft and archived templates can be added to a catalog. | no such reaction; `check_all_templates_exist` | reading; test: `add-template-ids` |
| `TemplateError::SourceTemplateNotFound`, `TemplateIdMissing` and `TemplateNotFound` are never returned by the aggregate; the HTTP handlers raise them. | `TemplateError` | reading |

### Catalogs

| Finding | Where | Verified |
| --- | --- | --- |
| A catalog created again after its deletion stays deleted: `CatalogCreated` does not clear `deleted`. Every later command is refused and the read model hides it. Not reachable through the API, which generates the ID. Fixed in `bc-library` (L-B-1). | `Catalog::apply` | test: `change-catalog-created-again-after-deletion`, `create-catalog-again-after-deletion` |
| `modified_at` of a catalog is the time the view applied its last event, not the time of a change; the events carry no time. Rebuilding the views sets every catalog to the time of the rebuild. The aggregate sets its own `modified_at` in `apply` and never reads it. Fixed in `bc-library` (L-B-4). | `CatalogView::update`, `Catalog::apply` | test: placeholder `<time of projection>`; reading |
| An ID given twice in `add-template-ids` is added twice, and the catalog lists it twice. | `AddTemplateIds` | test: `add-template-id-twice`, `read-catalog-with-a-template-added-twice` |
| `make-catalog-public`, `make-catalog-private` and `change-catalog-appearance` publish an event when nothing changes; the update commands of templates publish none then. | `Catalog::handle` | test: `make-public-catalog-public`, `change-catalog-appearance-to-the-same` |
| The aggregate takes every command for a catalog that was never created; `CatalogNotFound` means "deleted". Fixed in `bc-library` (L-B-2). | `Catalog::handle` | test: `change-appearance-of-unknown-catalog`, `delete-unknown-catalog` |
| Whether a template exists is read from the view of templates, which may lag behind the template's events: a template created a moment before can be refused, one deleted a moment before added. Fixed in `bc-library` (L-B-6). | `CatalogServiceImpl` | reading |
| `CatalogError::MissingCatalogName` carries a message its `Display` does not show. | `catalog/error.rs` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| Responses of catalogs use snake_case (`template_ids`, `modified_at`), those of templates camelCase. | `CatalogDto`, `TemplateDto` | test: the read-model scenarios |
| Catalogs are listed by when they were created, templates by their last change. | `get_all_catalogs`, `get_templates` | test: `list-catalogs-newest-first`, `list-templates-newest-change-first` |
| Catalog events have no integration events. | `integration_events.rs` | reading |
| The command enums deserialize untagged, which cannot tell variants of the same fields apart: `{catalog_id}` is always `MakeCatalogPublic`. Nothing in production deserializes them; the tests build commands per variant. | `CatalogCommand`, `TemplateCommand` | reading |
| `modified_at` is taken from the clock under `#[cfg(not(test))]` and fixed under `#[cfg(test)]`, so the unit tests of the crate never run the code path of production. Fixed in `bc-library` (L-B-5). | `Template::decide`, `replace_content` | reading |
| No command removes a catalog's or a template's events; deleting keeps the full history. | no such command | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model.
- **YAML:** `esdm lint` accepts aliases across the documents of a file; the loader of `model-conformance` does not,
  and merges one level of `<<` only (section 2).
- **New shared checks:** `model_conformance::coverage` fails on an aggregate or read model no test runs, on a
  feature no runner reaches, and on an invariant, command, event or query no scenario exercises.
  `model_conformance::scenario_data` validates the data of every event and command of every scenario against the
  model's schemas. Both are used by `agent_holder`, `bc-holder` and `agent_library`.
- **Read models through HTTP:** `agent_library` dev-depends on `agent_api_http`. The API links the library crate
  itself, not the build under test, so the read-model test feeds the views of `::agent_library`.
- **Query parameters and results** are not checked against schemas, as for the holder.

## 5. Event sizes

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The HTTP API takes request bodies
of up to 2 MiB (`max_request_body_bytes`), and no field below is limited in length.

| Event | Field | Realistic cause |
| --- | --- | --- |
| `template` `created` | `display.logo.uri` | a logo embedded as a `data:` URI; a PNG of 50 KiB is about 67 KiB in base64 |
| `template` `created`, `schema-updated` | `schema` | a schema derived from a large standard; the European Learning Model schema bundled in this crate is 76 KiB |
| `template` `created`, `schema-properties-attributes-updated` | `schema_properties_attributes` | one entry per property of a large schema, each with its JSON Pointer |
| `template` `display-updated` | `display.logo.uri` | as above |
| `template` events of `replace-content` | `schema`, `display` | an imported template carries its source's schema and logo |
| `catalog` `created`, `appearance-changed` | `display.icon` | an icon embedded as a `data:` URI |
| `template` `created`, `description-updated` | `description` | a long text pasted in; unlikely |
| `catalog` `template-ids-added` | `template_ids` | about 1,700 template IDs in one request; each must name an existing template, so unlikely |
| `catalog` `template-ids-removed` | `template_ids` | an ID the catalog lists, repeated some thousands of times in one request: each repetition is kept. Refused by `bc-library` (L-B-11), stored by `agent_library` |

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Through what are the read models compared? | The HTTP API of `agent_api_http`, on views of this crate fed through `GenericQuery` and `ListAllQuery`; `404` is `null`. | The views; the functions of `agent_library::queries` | The handlers sort the lists and shape the responses (display resolved, fields left out); that is what a caller sees. |
| One read model of templates or two? | One, with three queries; public templates are a query. | A read model of public templates | The code derives them at query time from the view of all (`docs/adr/0004-public-templates-view-derived-at-query-time.md`). |
| How are the checks of the HTTP handlers before a command modelled? | As constraints on the command; the scenarios show the aggregate without them. | Invariants; scenarios through the API | ESDM scenarios run on the aggregate. The findings of section 3 follow from the difference. |
| How is `POST /v0/update-template` modelled? | A constraint on each update command. | A policy; a process manager | It reacts to no event and keeps no state. |
| How is the template check of `add-template-ids` modelled? | As the invariant `listed-templates-exist`, with the templates the scenarios assume named in the feature's description and seeded into a real view. | A constraint without scenarios; a mock of `CatalogServices` | It is the main rule of the command and needs scenarios; the real `CatalogServiceImpl` also covers the soft delete of the view. |
| Which rules are invariants? | Every refusal of the aggregates, one invariant per error variant, phrased over the kept template or catalog. | Constraints for input rules | As in the holder model: a scenario can only expect a rejection by an invariant. |
| How is a no-op modelled? | A scenario whose `then` publishes no events. | Leave it out | Most template updates and two catalog commands end so; it is behaviour. |
| How are the integration events modelled? | An event handler, `at-most-once`, with a side effect of type `other`. | A policy; leaving them out | They leave the model and emit no command. The bus in the process is at most once; the change stream of MongoDB is described in prose. |
| How is the reaction of the issuance context to template events modelled? | Not in this model; it is recorded in section 7. Since the issuance context was modelled, it is the policy `derive-credential-configurations-from-templates` of issuance, across the context mapping `issuance-conforms-to-library-templates`. | A policy or event handler in this model | The issuance context was not modelled then, so its commands could not be named; the policy belongs to the context that reacts. |
| How is `modified_at` compared? | A matcher that accepts any RFC 3339 time. | The fixed value of `#[cfg(test)]` | The scenarios should not depend on a test switch in production code. |
| How are commands built in the tests? | Per variant, from a struct with exactly the variant's fields (`command_of!`). | Deserializing the command enum | It deserializes untagged and cannot tell variants of the same fields apart. |
| Where does the adapter on `cqrs-es` live? | In `agent_shared::conformance` behind `test_utils`, taking the bounded context as a parameter; `agent_holder` re-exports it. | A dependency of `agent_library` on `agent_holder`; a copy | Both contexts run on `cqrs-es`; `agent_shared` already depends on it. |
| Where do the coverage and scenario-data checks live? | In `model-conformance`, which gains a dependency on `jsonschema`. | A copy per context | The holder had them in `bc-holder`; every context needs them. |
| Which actors? | `api-client` for the management API, `public-reader` for `GET /public/templates`. `replace-content` has none. | Roles | The context allows every caller; `replace-content` has no route. |
| Which state? | `template`: every field a decision compares. `catalog`: `template_ids` and `deleted`. | The whole aggregate struct | As in the holder model: what the decisions need. |
| How deep are the schemas? | Full for the context's own types; a JSON Schema of claims and `tx_code_constraints` are open. | Open objects throughout | The scenario data are validated against them. |

## 7. Relations to other contexts

The other sides are modelled in their contexts: the reaction of issuance to template events is the policy
`derive-credential-configurations-from-templates`, across the context mapping `issuance-conforms-to-library-templates`;
event publishing forwards the template integration events with the event handler `forward-library-integration-events`.

| Context | Use of the library | Where | Kind |
| --- | --- | --- | --- |
| issuance | Issuing a credential reads the template by ID, requires it to be published, validates the claims against its schema and derives the expiry from it. | `agent_issuance::application::template_issuance`, `v0/issuance/credentials.rs` | query of `templates` |
| issuance | Reissuance reads the published template named by the credential configuration ID. | `agent_issuance::reissuance::service` | query of `templates` |
| issuance | `CredentialConfigurationProjection` runs as a query of template events, inside the command that wrote them. It reads the template from its view and adds, replaces or removes the issuer's credential configuration of the same ID, by status. A failure is logged and the template command succeeds. At start, `resync_credential_configurations` derives the configuration of every published template again. | `agent_issuance::application::credential_configuration_projection`, `agent_application::lib` | reaction to events, synchronous; the template ID is the credential configuration ID |
| issuance | The credential aggregate uses the credential type schemas of `json_schema_validation`. | `agent_issuance::credential::aggregate` | shared code |
| event publishing | Template integration events reach event publishing and server-sent events through the event bus. | `publish-template-integration-events` | integration events |
| application | The stored events of both aggregates are checked to deserialize at start. | `agent_application::event_verification` | start-up check |
| holder, authorization | Tests create templates to issue credentials. | tests of `agent_holder::offer`, `v0/authorization` | tests only |

## 8. The new implementation: `bc-library`

`bounded-contexts/bc-library` implements the library context a second time, on ArchitectureKit 1.0.2 and
EventSourcingDB 1.3.0, next to `agent_library`. The model describes it. Its behaviour is the as-is behaviour, findings
of section 3 included, but for the bugs it fixes and what the new stack changes (`BEHAVIOUR-CHANGES.md`). This section
was written before the cut-over; section 9 says what the cut-over changed of it. What the crates share with `bc-holder` is in the crate `eventsourcingdb`
(`infrastructure/stores/eventsourcingdb`).

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which subjects and event types? | `/library/catalog/<id>`, `/library/template/<id>`; `com.impierce.unicore.library.<aggregate>.<event>`. | Plural subjects; the Rust variant names | As the holder context; the types follow from the model. |
| Where do decisions get the time from? | Nowhere: no decider reads a clock. The events carry no `modified_at`; the read model takes the time of the event from the envelope (L-B-5, L-B-4). | A clock passed to the deciders, as in the holder context | A decision does not depend on the time; the database records it anyway. |
| How is existence checked? | By the deciders, from a `created` flag of the state, with "state as read" on every command (L-B-1, L-B-2). | `on_pristine_subject` and `on_populated_subject` | Their failure is a conflict, not the refusal the model names, and a deleted subject is populated. |
| How are the templates of `add-template-ids` checked? | The facade reads each from its events and puts those that exist, with the ID of their last event, into the command; the decider refuses the others, and the command requires each to be on that event (`on_event_id`) (L-B-6). | An `isEventQlQueryTrue` precondition per template; reading the read model | The query precondition makes every other write wait while it runs and fails as a conflict, not as `TemplateNotFound`; the read model lags. |
| What does a deleted template answer? | `TemplateNotFound`, as the HTTP API did; `DeletedTemplateTerminal` is not returned (L-B-2). | Keep `DeletedTemplateTerminal` for deleted templates | Decided for the migration; through the API the handler answered `404` already. |
| How is `update-template` decided? | One command with the optional fields; each field decided by the rules of its own command on the evolving template, in the order of the handler; one write (L-B-3). | A list of per-field commands executed in one write with `Store::write` | `Store::write` decides nothing; one decider keeps the rules in one place and the precondition on the state read. |
| Which error types? | `bc-library` owns `CatalogError` and `TemplateError`, with the variants and messages of `agent_library`, the new variants `CatalogAlreadyCreated`, `CatalogTooLarge`, `TemplateAlreadyCreated`, `TemplateTooLarge`, all `Domain`. | The enums of `agent_library` | They lack the new refusals; changing them changes `agent_library`. |
| What is reused from `agent_library`? | The value types, the template as callers see it (`Template`, `CatalogView`), the public content, the origin check, the JSON Schema validator and the Open Badges 3.0 checks, which were made `pub` for it. The other rules are copied into `rules.rs`. | Copy everything; reuse `Template::decide` | The Open Badges checks are 600 lines; `Template::decide` reads a clock. |
| How are the event schemas written? | `schemas.json`, the data schemas of the model's events, implemented by hand for each event; a test compares them with the model. | The `Event` derive | The value types belong to other crates and cannot derive `Schema`; the model already holds the schemas. |
| What does the facade answer with? | The types callers use today: `Template` and `CatalogView` of `agent_library`. A command answers from the events it wrote, folded from the database. | Own answer types | Step 3 can switch the handlers and issuance without new conversions. |
| How is authorization done? | `Access` of `bc-library`, as `Access` of the holder port, asking the same questions as the handlers, with the operation names of `agent_library` and its view types for queries. | Authorization in the handlers | As in the holder context; a test compares the questions of every use case with the handlers. |
| How do other contexts get template events? | `Library::observe_template_events(after)`: a resumable projection over the tree of templates that hands each typed event with its envelope to a stream. Since the review, `Library::start_template_projection` instead (section 9). | Reading `observe_events` of the client | The projection verifies events, reconnects and runs upcasters as the read models do. |
| How are known differences named? | IDs `L-B-<n>`; `model-conformance` takes a prefix of capital letters before `B-`. | `B-<n>` continuing the holder's numbers | One file per context. |
| How does `agent_library` run a model without `modified_at` and without `update-template`? | `TimedAdapter` adds `modified_at` to given events and checks and removes it from published ones; `Inventory::commands_not_in_code` skips `update-template`, whose scenarios are known differences that cannot be expressed. | Keep `modified_at` in the model | The model describes `bc-library`. |
| How do the read-model features give times? | The n-th given event was stored at 2024-01-01 plus n - 1 days; both adapters stamp events so. The tie of two templates changed at the same time is no scenario any more. | Placeholders with fixtures | Literal times keep the results readable; a tie cannot be given with event times. |
| When is the read of a command's answer authorized? | Before the command is written, after the questions the handler asked before it, so that the questions and their order stay those of the handler (L-B-17). | Answer from the written events without authorizing the read | The checker keeps the say over the read; a committed command is never answered with a refusal. |
| May a command be retried after a conflict? | No; the store has no conflict retries. | Retries | As in the holder context; the deciders are cheap, but a retry would hide the race of L-B-6. |

### Workarounds and sacrifices

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| Hand-written `Event` and `Schema` implementations for every event. | `schemas.rs`, `catalog.rs`, `template.rs` | The value types belonged to `agent_library`; since the cut-over they are `bc-library`'s, but `Authorization` still belongs to `agent_shared`. | Deriving `Schema` for the value types of `bc-library`, and a schema for `Authorization`. |
| The event data repeat the ID, and the visibility events their constant value. | `catalog.rs`, `template.rs` | The scenarios compare the as-is data. | Leaner events under new types. |
| `add-template-ids` refuses with a conflict when a listed template changed in any way between the read and the write. | `catalog.rs` | `on_event_id` checks the last event, not whether the template is deleted. | A precondition "subject has no event of type X", cheaper than an EventQL query. |
| `update-template` has an operation name, `library.templates.update`, only for the log. | `template.rs` | `execute` logs the operation of a command; authorization asks per field. | None needed. |
| The facade folds stored events itself to answer with the time of the last event. | `facade.rs` (`fold`) | `Store::load` hands out the state without the envelope. | A load that returns the last event with the state. |
| Read models are rebuilt from the first event at every start. | `facade.rs` | As decided for the holder context. | A view in a database with a checkpoint. |
| The Open Badges 3.0 checks of `agent_library` were made `pub` for `bc-library`. | `agent_library/src/template/open_badges.rs` | Copying 600 lines would risk drift. | Done at the cut-over: `bc-library/src/open_badges.rs`. |

### Wishes for ArchitectureKit and EventSourcingDB

- A precondition that a subject has no event of a given type (or none of a set of types), checked from the index as
  `isSubjectOnEventId` is. It would express "the template is not deleted" without failing on other changes.
- A load of a state together with the envelope of its last event (ID and time).
- A schema for a field at its use site, or a derive that takes a schema for a foreign type.
- The `Event` derive taking an event type prefix from the enum.

### What is verified

| Test | Verified |
| --- | --- |
| `bc-library` conformance (no database) | The 157 aggregate scenarios against the deciders, the 19 read-model scenarios against the projections and queries in the shapes of the HTTP API, the event types and commands against the model, the registered schemas equal to the model's, the scenario data against the model's and the registered schemas, coverage. |
| `agent_library` conformance | The same scenarios against `agent_library`, with the 34 known differences of `BEHAVIOUR-CHANGES.md`, and that list against the file. |
| `a_structured_template_goes_through_its_life` (until the cut-over `a_structured_template_is_decided_alike`, step by step in both implementations) | A template with nested objects, lists and tables through its life, on `bc-library`. |
| Database tests (`docker-tests`, EventSourcingDB 1.3.0 binary) | Every use case of the facade; subject, type and source of written events; a racing creation fails with a conflict; a template changed between read and write fails `add-template-ids` with a conflict; `update-template` writes all fields or none, and the handler of `agent_library` writes some; the read models are rebuilt on a new start; too-large events are refused before anything is written; the observe stream from the start and after an event; commands answer while the read model lags; every use case asks the authorization checker what the handler asks. |

Not verified:

- the facade behind the HTTP routes, the issuance context on it, and its answers over HTTP (step 3);
- a database restart while projections run, large numbers of events, several instances on one database;
- an unknown outcome or a failed verification of an event;
- the `isEventQlQueryTrue` alternative of the template check, which was not built.

## 9. Cut-over

Step 3 of `model/MIGRATION.md`: the routes of `agent_api_http/src/v0/library`, `v0/templates` and
`public/templates.rs` call `bc_library::facade::Library`; the issuance context reads templates through a port of its
own and reacts to template events in a projection (a task of the application until the review, see "Review of the cut-over"); the template integration events reach the event bus
through a bridge; `agent_library` (the `cqrs-es` aggregates, command handlers, views, view repositories, queries,
services, the known differences and the differential tests) is deleted. The last commit at which both implementations
passed is `22a47199` (branch `claude/foundation-library`); the `beta` branch is the reference for the behaviour
before. What a client or operator observes differently is in `BEHAVIOUR-CHANGES.md`, section "Cut-over".

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Where do the value types, the template and catalog as callers see them, the response types and the checks go? | Into `bc-library`, with `git mv` where a file moved whole: `values.rs` (was `template/aggregate.rs`, the value types kept, the aggregate removed), `views.rs` (was `template/views/mod.rs`; `Template`, `CatalogView` and the query operation names), `origin.rs`, `public_content.rs`, `open_badges.rs`, `json_schema_validation.rs` with `json_schemas/`, `integration_events.rs`, `structured_template_fixture.json`. The response types of the routes (`TemplateDto`, `PublicTemplateDto`, `CatalogDto`) moved from `agent_api_http` into `responses.rs`; the routes re-export them. `is_array_schema` is in `rules.rs`, exported. | A crate of their own; keep the DTOs in `agent_api_http` | One crate per bounded context. The conformance tests answer in the shapes of the HTTP API, and `bc-library` cannot depend on `agent_api_http`, which depends on it. |
| How are the errors answered? | `LibraryError` and the error enums of `bc-library` are mapped directly in `agent_api_http/src/v0/library/error.rs`. Problem types, titles and details of the existing refusals are unchanged; `TemplateAlreadyCreated` and `CatalogAlreadyCreated` are `409`, `TemplateTooLarge` and `CatalogTooLarge` `413`; a failure of the store is answered as the holder routes answer one. | Convert to the error enums of `agent_library` | They are gone; the holder cut-over did the same. |
| Where does the state of the routes live? | `LibraryState` in `agent_api_http/src/v0/library/state.rs`: the facade, the checker, and the progress of the reactions a template route waits for. | `bc-library`, as `HolderState` is in `bc-holder` | The wait for a reaction of another context belongs to the composition, not to the context. |
| How does issuance read templates? | Through `agent_issuance::application::templates::Templates`, a port with one method (`template(caller, id)`), which issuing and reissuing use. `LibraryState` implements it in `agent_api_http`; since the issuance cut-over, the application gives issuance a `LibraryState` of its own, which allows every read, and the use cases of issuance ask `library.templates.get` of the checker of the issuance routes before they read (`model/issuance/FINDINGS.md`, section 9); the tests of issuance use `InMemoryTemplates`. Issuance depends on `bc-library` for its values (`Template`, `Status`, `Expiration`, the JSON Schema validator), not for the facade. | A dependency on `Library`; the port implemented in `agent_application` | The port lets the issuance tests run without a database. It is implemented where the routes are composed (`issuance_state.zip(library_state)`), since a deployment replaces the checker of the state the routes serve with, which an implementation captured at start in `agent_application` would not see. |
| How does issuance react to template events? | `TemplateReaction` (`agent_issuance/src/application/template_reaction.rs`) folds every template event into the template as its events say, and hands the event and the template after it to `CredentialConfigurationProjection::react`, which decides as the `cqrs-es` query did. Since the review, it is a projection of the kit ("Review of the cut-over" below). | Keep a query of the read model per event, as `sync_from_view` did | The template after the event is exact: a read model may lag or already show a later change. |
| How are restarts and the gap between resync and observing handled? | The reaction observes from the first template event on. `start` is the revision of the read model of templates once the library context has started. Events up to `start` are folded only; at `start` the configurations of all published templates are derived again, as `resync_credential_configurations` did, which leaves a configuration that is current alone; events after `start` are reacted to. A derived command is issued only where it was issued before. | Resync from the read model, then observe after its revision | The read model's list and its revision cannot be read together; a template changed between them would be derived twice or not at all. Folding from the first event costs one more pass over the template events at start. |
| How do the routes keep read-your-writes across the reaction? | Until the review (see "Review of the cut-over" for what holds now): a template route waits, after its command, until every reaction shows the revision of the read model of templates, up to `READ_YOUR_WRITES` (5 seconds), then answers; a timeout is logged at `warn`. The wait is in `LibraryState::wait_for_template_reactions`. | Plain eventual consistency: answer at once | Clients publish a template and issue from it in the next request; the configuration existed when the request was answered before. The revision of the read model, not of the command's own events, is waited for, because the facade does not hand out the IDs of the events a command wrote; it may wait for a later write too, within the same bound. |
| How do the template integration events reach the event bus? | Until the review, a task of the application (`bridge_template_events` in `agent_application/src/library.rs`, marked as a bridge; now the projection `TemplateBridge`, see "Review of the cut-over") observes the template events, counts the events of each template, and publishes each event after `start` as `TemplateIntegrationEvent` with the ID `template:<id>:<sequence>`. The template projector of `core_event_projectors` documents the events and makes their types known to the event publishers, and projects nothing from the event store (`EventProjector::documented`, new in `shared-kernel`). | Publish from inside the facade; a projector over EventSourcingDB in the event bus | The library publishes nothing through `cqrs-es`; the bus goes away with step 8 and its bridge with it. |
| What becomes of SSE catch-up with MongoDB? | Not kept: the history reader of MongoDB holds no template events since the cut-over (`BEHAVIOUR-CHANGES.md`, L-B-22). | A history reader that merges MongoDB's history with the template events of EventSourcingDB, ordered by time, resolving `Last-Event-ID` in either | Merging two stores into one ordered history with resume positions in both is a workaround the event bus on EventSourcingDB makes unnecessary. |
| Do the tasks stop? | `LibraryTasks` holds the token and the tasks; `stop` cancels them, waits for them and stops the projections of the library context. The router keeps a handle; when the last handle is dropped the token is cancelled. The application has no graceful shutdown today, so `stop` is called by nobody but tests. Since B-39 (`model/BEHAVIOUR-CHANGES.md`), `run` calls it once its server has shut down. | A graceful shutdown of the server | It changes how every context ends; out of scope. |
| Which tests need a database? | Every library test that needs one runs in every test run: `bc-library`'s database tests, the routes of `agent_api_http` (`TestLibrary`, one database per test, the issuance reaction running against the test's issuance state), the read-model scenarios through HTTP and the end-to-end test of the application. `docker-tests` of `bc-library` keeps `runs_on_a_database_in_a_container`. | Keep them behind `docker-tests` | As decided for the holder. |
| How do tests that named their templates get them? | `Library::create_template_with_id` (feature `test_utils`) creates a template under a given ID, which must be a subject segment; the tests that used IDs with spaces (`SD-JWT VC`) use one without. | Generate IDs and pass them on | Many issuance tests use the template ID as the credential configuration ID of their requests. |
| What of the tests of `agent_library`? | The model's scenarios and the tests moved with their files (origin, public content, JSON Schema validation, Open Badges, integration events) cover the rules. The differential test of a structured template is `a_structured_template_goes_through_its_life`, on `bc-library` alone; the comparison of the authorization questions with the handlers is a list of the questions the handlers asked. The aggregate tests that no scenario or test of `bc-library` covered were ported after the cut-over ("Ported tests of the aggregates" below). | Drop them | Edge cases of the rules, of Open Badges 3.0 schemas and of attributes in particular, were tested only there. |
| What do the model's annotations name? | `unicore.rust-type`, `unicore.rust-views`, `unicore.crate` and `unicore.rust-fn` name `bc-library` and the application; `unicore.event-type` and `unicore.event-version` are removed; `unicore.aggregate-type` stays, as the retired aggregate types. | Keep the names of `agent_library` | As for the holder. |
| How is `replace-content` reached? | `Library::replace_template_content`, added after the cut-over: no route sends the command, and the facade had no use case for it, so only the decider reached it. The use case asks the checker for `library.templates.content.replace` on the template, as the command handler before did, sets `non_removable` as `update_template` does, and writes the events of the changed fields and the origin in one write. Test: `replace_template_content_writes_all_fields_or_none`. | A route; no use case | An application built on UniCore keeps a copy of a template in line with its source with this command; the deciders are not a use case of the crate. A route has no caller. |

### Workarounds and findings

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| EventSourcingDB stores the members of every JSON object of an event in lexicographic order (probed: `{"zeta":1,"alpha":{"y":1,"b":2}}` is read back as `{"alpha":{"b":2,"y":1},"zeta":1}`). A template's schema loses the order of its `properties`, which the issuer's claims follow (L-B-20). Not worked around; the test of the SD-JWT VC type metadata expects the new order. | EventSourcingDB | Storing the schema as JSON text, or an order list next to it, would change the events and the model. | An option of EventSourcingDB to keep the data of an event as written, or a decision of the team to store schemas as text. |
| Both the reaction and the bridge fold or count every template event from the first one at every start. | `template_reaction.rs`, `library.rs` | The resync needs every template; the IDs need the sequence of each template. | A checkpoint kept in EventSourcingDB or with the reaction; a read of the template events up to a revision with their states. |
| Every instance reacts to every template event and issues the same commands of the server configuration as the others; most are left out because the configuration is current, and the rest are no-ops recorded by the aggregate. | issuance on the event store | The issuance context is not on EventSourcingDB yet, so there is no shared position. | Issuance on EventSourcingDB (step 7). |
| The wait of a route for the reaction and the wait for the read model share one deadline of `READ_YOUR_WRITES` from the write (since the review; two waits of that time each before). | `LibraryState` | One bound for both waits. | None since the review: commands hand out the revision of the events they wrote (`Written<T>`). |
| The code moved from `agent_library` did not follow the lints of the workspace; `bc-library` does. It was changed where the lints asked for it (`LazyLock` for `lazy_static`, `let ... else`, `# Errors` sections); the descriptions of `PropertyAttribute`'s fields keep their wording, which the OpenAPI document publishes, under an allowed `doc_markdown`. | `bc-library` | The OpenAPI documents stay unchanged. | Rewording them in a change of the API's documentation. |
| `agent_shared::conformance` (the adapter on `cqrs-es` for the model's scenarios) is used by no crate of the library, holder or key management context now; the conformance tests of the contexts still on `cqrs-es` use it (`agent_identity`, `agent_authorization`, `agent_verification`, `agent_issuance`, `bc-event-publishing`). | `agent_shared` | The other contexts need it. | Their cut-overs. |

Not ported, and why:

- The `cqrs-es` plumbing among the tests of the aggregates ("Ported tests of the aggregates" below, category (c)).
- The tests of the handlers that seeded the views directly with chosen times (`public/templates.rs`) now create the
  templates through the facade; they check the order by time, not given times.

Verified:

- `cargo test --workspace` with the binary of EventSourcingDB 1.3.0; clippy of the workspace; the OpenAPI documents
  regenerated (changes: `413` descriptions of seven routes, a `503` of `add-templates-to-catalog`).
- The end-to-end test of the application: a template published over HTTP is advertised when the request is answered;
  its integration event reaches the event bus with the ID `template:<id>:1`; a new start derives the configuration
  again, publishes no event from before it, and goes on with `template:<id>:2`.
- The reaction: resync at the start revision, events up to it folded only, a second start changes nothing
  (`agent_issuance/tests/credential_configuration_projection.rs`).

Not verified:

- several instances on one EventSourcingDB and one event store, and their duplicate commands of the server
  configuration;
- a failure of the observing projection while the application runs, and the reconnect of the tasks after it;
- a reaction slower than the bound of the wait;
- SSE with the event store MongoDB (the tests of MongoDB need Docker, which is not available where this was written);
- the order of claims in a wallet.

### Ported tests of the aggregates

The unit tests of `agent_library` that the cut-over deleted, gone through one by one after it: `template/aggregate.rs`
with its test module `aggregate_tests.rs` (92 test functions, 120 cases with those of `rstest`), the catalog
aggregate's (11; "22" counted the attributes `#[rstest]` and `#[tokio::test]` of each, as the "261" given earlier for the
template counted attributes and cases), the views' (6) and `conformance.rs` (9). The tests of the files that moved
whole (origin, public content, JSON Schema validation, Open Badges, integration events) moved with them and are not
counted. Each test is (a) covered by a scenario of the model or a test of `bc-library`, (b) ported, or (c) no longer
applicable. The ported tests assert what the tests they were ported from asserted, the messages of refusals included,
against the deciders, `apply` and the value types: `bc-library/src/template_tests.rs` (67), `values.rs` (1),
`public_content.rs` (1). They are unit tests: every one is an input-validation edge case, not a command outcome the
model lacks.

| Group of tests | Tests | (a) covered | (b) ported | (c) not applicable | Covered by, or why not applicable |
| --- | --- | --- | --- | --- | --- |
| Template: creation, title, display, status, tags, description, types, expiration, deletion, unchanged fields | 22 | 19 | 2 | 1 | `create-template`, `create-template-with-defaults`, `create-template-with-blank-title`, `create-archived-template`, `create-open-badges-template-of-another-type`, `update-title-to-blank`, `update-display`, the `*-of-archived-template` and `*-unchanged` scenarios, `update-tags`, `update-description`, `update-type-of-open-badges-template-to-both-subtypes`, `update-credential-expiration`, the status scenarios, `delete-published-template`, `delete-archived-template`. (c): a status change of a template deleted with `delete-template` is refused as `TemplateNotFound`, not `DeletedTemplateTerminal` (L-B-2; `update-status-of-deleted-template`). |
| Template: schemas and attributes | 23 | 12 | 11 | 0 | `create-template-with-invalid-schema`, `update-schema`, `update-schema-to-invalid-schema`, `create-template-with-attribute-of-no-property`, `create-template-with-attributes-but-no-schema`, `create-vcdm-1-1-template-with-attributes`, `update-attributes-of-no-property`, `update-attributes-of-vcdm-1-1-template`, `update-attributes-with-keys-equal-once-trimmed`, `update-schema-removing-non-removable-property`, `update-attributes-of-open-badges-template` |
| Template: Open Badges 3.0 schemas | 20 | 5 | 15 | 0 | `create-open-badges-template`, `create-open-badges-template-with-email-without-format`, `create-open-badges-template-with-array`, `create-open-badges-template-with-disallowed-property`, `update-open-badges-schema-with-disallowed-property` |
| Template: nested objects, lists and tables | 30 | 0 | 30 | 0 | |
| Template: origins | 14 | 6 | 6 | 2 | `create-template-with-origin`, `create-template-with-invalid-origin`, `update-origin`, `remove-origin`, `update-origin-to-invalid-origin`, `update-origin-of-archived-template`. (c): a view without `origin` read back from a view repository, and the command enum of `cqrs-es` read as the right variant (`cqrs-es` plumbing; views in memory, L-B-14, and one type per command). |
| Template: `replace-content` | 11 | 5 | 5 | 1 | `replace-content`, `replace-content-unchanged`, `replace-content-with-blank-title`, `replace-content-with-invalid-origin`, `replace-content-of-archived-template`, `replace-content-of-another-data-model`, `replace-content-of-another-holder-type`. (c): `replace-content` and `update-origin` told apart by the untagged command enum (`cqrs-es` plumbing). |
| Catalog aggregate | 11 | 11 | 0 | 0 | `create-catalog`, `change-catalog-appearance`, `make-catalog-public`, `add-template-ids`, `add-listed-template-ids`, `add-unknown-template-ids`, `add-deleted-template-id`, `remove-template-ids`, `remove-unlisted-template-ids`, `delete-catalog`, `delete-deleted-catalog` |
| Views of templates | 6 | 6 | 0 | 0 | `read-template-after-every-change`, `read-deleted-template`, `list-leaves-out-deleted-templates` |
| `conformance.rs` | 9 | 8 | 0 | 1 | the tests of the same names in `bc-library/src/conformance.rs`; the two name checks are `names_are_those_of_the_model`. (c): `known_differences_are_those_documented` compared `agent_library` with the model; `bug_fixes_name_scenarios_of_the_model` keeps the bug fixes tied to scenarios. |
| **All** | **146** | **72** | **69** | **5** | |

Unrecorded differences found by the ported tests: none. Every ported test passed against `bc-library` as written,
so no defect was fixed and no entry was added to `BEHAVIOUR-CHANGES.md`. The one test that `bc-library` answers
otherwise is the refusal of a deleted template, which L-B-2 records.

### Review of the cut-over

Step 4 of `model/MIGRATION.md`: the findings of the review of the cut-over, worked off. Where a decision above changed,
this table says so; `BEHAVIOUR-CHANGES.md` has L-B-25 to L-B-30.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| How do the reaction of issuance and the bridge read the template events? | Each is a projection of ArchitectureKit on the tree of the templates, started with `Library::start_template_projection` on a token from `Library::child_token`: `TemplateReaction` (`agent_issuance`) and `TemplateBridge` (`agent_application/src/library.rs`). The kit reads from the first event, verifies, reconnects after a failure that may pass from the last event applied, and ends the run after one that will not. `Library::observe_template_events`, its forwarding projection, the checkpoint that saved nothing, the two retry loops and the progress channel are removed. This replaces the rows "How does issuance react to template events?", "How do other contexts get template events?" (section 8) and "How do the template integration events reach the event bus?" as to the mechanism. | Resumable projections with an in-memory checkpoint, as the review proposed | A plain projection keeps its position across reconnects within a run (the kit's `RebuildWriter`) and reads from the first event at every start, which both need: the reaction folds every template, the bridge counts the events of each. A resumable one with an in-memory checkpoint does the same with more code. |
| What does the reaction get? | Every stored event of the tree (`eventsourcingdb::Event`), decoded with `TemplateEvent::from_data`; an unknown type or a subject without a template ID is skipped but moves the progress on and can trigger the resync at `start`. An event that does not decode ends the run (`UndecodableTemplateEvent`, permanent). | The enum `TemplateEvent` as the event type | With the enum, the kit applies only known types and reports the others to `seen`, which cannot run the resync, an async call; the resync at `start` would wait for the next event. |
| How does a route wait for the reaction? | `Progress` (shared crate `eventsourcingdb`) implements `Revisioned`; the reaction moves it on, the route waits with `Revisioned::wait_for` until the deadline of the facade's `Written`, which the wait for the read model shares (5 seconds in all), and, since the review of the issuance cut-over, not while the run of the reaction's projection has stopped (`TemplateReactionRun`). The facade's template commands return `Written<T>`: the answer, the revision of the events written and the deadline. | A `watch` channel of the reaction; a second wait of its own | The kit's waiting reads one's own writes on a revision; one deadline keeps a request within 5 seconds. |
| What is waited for before serving? | Both consumers to have caught up (`wait_caught_up`), for at most 30 seconds; then the application serves and logs at `warn`. | No wait; an unbounded wait | The issuer metadata is served converged in the usual case; a slow server config must not keep UniCore from starting. |
| What does the resync remove? | The configuration of every template of the library context that is not published, deleted ones included, unless it is provisioned. A configuration whose ID is no template of the library context is kept. | Remove every non-provisioned configuration whose ID is no published template | The server config cannot tell a configuration derived from a template of the event store before the update from one created through `POST /v0/credential-configurations`, which releases up to `v1.0.0-beta.22` offered (removed in `368a438f`), with `provisioned: false` as well. Removing those would drop configurations that never came from a template. |
| How is `add-templates-to-catalog` bounded? | The facade checks that the event of the IDs the catalog does not list fits before it reads any template, reading the catalog first only if the IDs given do not fit as they are (`template_ids_added_fit`). | A limit on the number of IDs | The event size is the limit that holds anyway, and the decider checks it again on the state it decides on. |

Findings recorded in the review:

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The facade folds stored events itself to answer a command and to read templates for `add-templates-to-catalog` (`Library::fold`), with `step_stored` and a `State` that keeps the last event: the item needs the time of each event, which a `State` of the kit does not get. | `bc-library/src/facade.rs` | `State::evolve` takes the event without its envelope. | A `State` that gets the envelope, or a load that returns the time of each event. |
| The port through which issuance reads templates (`agent_issuance::application::templates::Templates`) answers with `agent_shared::handlers::QueryHandlerError`, an error of the `cqrs-es` era, and `LibraryState` wraps a `LibraryError` into a `PersistenceError` of `cqrs-es` for it. | `agent_issuance/src/application/templates.rs`, `agent_api_http/src/v0/library/state.rs` | Issuance is on `cqrs-es` and maps that error. | An error of the port's own when issuance is migrated (step 7). |
| The credential configurations of templates from before the update stay advertised and do not work (L-B-18). | `agent_issuance` | See the decision on what the resync removes. | A list of the IDs of the templates in the event store, read once at start (their aggregate IDs of type `template`), or a decision of the team to remove every non-provisioned configuration. |
| A template event committed but not yet published when a process stops is published by no instance (L-B-21). | `agent_application/src/library.rs` | The bridge keeps its position in memory. | A position of the bridge kept in EventSourcingDB. |

Not verified: a reconnect of the reaction or the bridge after a database that went away and came back while UniCore
runs (the kit's behaviour; its own tests cover it), and a run of the reaction that ends with a failure in a running
application (the unit test checks that an undecodable event is a permanent failure, the supervision test that such a
run is logged once and not ready).

