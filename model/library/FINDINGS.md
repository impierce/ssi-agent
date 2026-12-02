# Findings from modelling the library context

What came up while the `library` bounded context (`agent_library`) was written down as an ESDM model: where the model
deliberately differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned
out to be. The layout follows `model/FINDINGS.md`.

- **Covered:** the aggregates `catalog` and `template`, the read models `catalogs` and `templates`, their five
  queries, and the integration events of templates.
- **How the model is checked:** `agent_library/src/conformance.rs` compares names with the code, runs every
  scenario of both aggregates with the `cqrs-es` test framework, answers every read-model scenario through the HTTP
  API of `agent_api_http` on the views of this crate, validates the scenario data against the model's schemas, and
  fails on an aggregate, read model, invariant, command, event or query that no test runs.
- **Rule:** the model describes `agent_library` as it is. There is no second implementation yet, so there are no
  known differences. A finding listed here is not fixed by changing the model.
- **Size:** 2 aggregates, 22 commands, 21 events, 24 invariants, 150 aggregate scenarios, 2 read models, 5 queries,
  20 read-model scenarios, 1 event handler, no policy.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the holder model.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `CatalogCreated` is `created` on `catalog`, `TemplateDeleted` is `deleted` on `template`. Commands keep the name of their variant (`create-new-template`, `add-template-ids`). |
| Aggregate identity | ID passed in by the caller, a UUID generated in the HTTP handler | `identifiedBy: generated, uuid` |
| Read models | two views per aggregate, one by ID and one of all; public templates are filtered from the view of all at query time | one read model per aggregate; `templates` has three queries, public templates among them |
| Query results | the views, turned into response types by the HTTP handlers, which also sort the lists | the results of the HTTP API, since the handlers decide shape and order |
| Checks before a command | the HTTP handlers read the catalog or template from its view first and answer `404` | constraints on the command (`catalog-read-first`, `sent-by-update-template`, `template-read-first`); the scenarios show what the aggregate does without them |
| `POST /v0/update-template` | one command per field given, sent in turn by the handler | each command on its own, with the constraint `one-command-per-field`. It is no policy: it reacts to no event. |
| Template existence for catalogs | `CatalogServices::check_all_templates_exist` reads the view of templates | the invariant `listed-templates-exist` of `catalog`, with the templates the scenarios assume named in the feature's description |
| Time of a change | `modified_at` taken from the clock inside the aggregate, fixed to `2024-01-01T00:00:00Z` under `#[cfg(test)]` | the placeholder `<time of the change>`, checked to be RFC 3339 |
| Integration events | `TemplateIntegrationEvent`, published by `EventBusHandle` as a query of `cqrs-es` | the event handler `publish-template-integration-events` in `model/integration` |
| Event types of EventSourcingDB | none yet | no `cloudevents.type` annotation; it is decided with the new implementation |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | the types and enum variants of `agent_library` | the name inventory |
| `unicore.event-type`, `unicore.event-version`, `unicore.aggregate-type` | events, aggregates | the names `agent_library` stores its events under | the name inventory |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | read models, the bounded context, the event handler | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the HTTP API | none |

Not in the model:

- the requests of the HTTP API beyond their `operation_id` and what the constraints say;
- result shapes of the queries, which are only outlined; the read-model features state them by example;
- the reaction of the issuance context to template events (section 7).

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
| `POST /v0/update-template` is not atomic. It sends one command per field, in a fixed order, and stops at the first refusal; the commands before it stay written and the request fails. `{status: archived, visibility: public}` archives the template and is then refused. | `update_template` in `agent_api_http/src/v0/templates/mod.rs` | reading; the refusal by scenario `update-visibility-of-archived-template` |
| A template is deleted in two ways with different results. `delete-template` publishes `deleted`, resets the state and emits the integration event `template.deleted`. The status `deleted`, which `POST /v0/update-template` accepts for a draft or archived template, publishes `status-updated`, keeps the content and emits `template.status_updated`. | `UpdateStatus`, `DeleteTemplate` | test: `delete-draft-template-by-status`, `delete-template-deleted-by-status`, `read-template-deleted-by-status` |
| The lifecycle is not the one of the glossary (`Draft → Published → Archived → Deleted`). A draft can be archived or deleted without being published, and an archived template published again. | `ensure_status_transition_allowed`; `docs/glossary/ubiquitous-language.md` | test: `archive-draft-template`, `publish-archived-template` |
| A template can be created as a public draft, which `update-visibility` refuses to make (`DraftTemplateCannotBePublic`). The two rules contradict each other. | `CreateNewTemplate`, `UpdateVisibility` | test: `create-public-draft-template`, `make-draft-template-public` |
| The aggregate does not check that a template exists. An update or a deletion of a template that was never created succeeds; a creation under an existing ID replaces the template, also after its deletion. Only the HTTP handlers prevent this: they read the view first and generate the ID. `ReplaceContent` has no handler in this repository. | `Template::decide` | test: `update-title-of-unknown-template`, `delete-unknown-template`, `create-template-again`, `create-template-again-after-deletion` |
| A schema that describes no object, such as `{type: string}`, is taken. The code's comment says the schema describes an object; only an array is refused. | `validate_json_schema` | test: `create-template-with-schema-of-a-string` |
| Credential types are not trimmed; only blank entries are dropped. `docs/template-model.md` says entries are trimmed. | `normalize_and_validate_type` | test: `update-type-with-spaces` |
| A credential expiration in the past is taken. | `validate_expiration` | test: `update-credential-expiration-to-past-date` |
| `nonRemovable` is system-controlled only at the HTTP layer and in `update-schema-properties-attributes`. On creation the aggregate keeps a caller's value for every data model but Open Badges 3.0. `POST /v0/duplicate-template` copies the attributes as stored. | `CreateNewTemplate`, `strip_non_removable` in the handlers | test: `create-template-with-non-removable-attribute` |
| The check `NonRemovablePropertyViolation` cannot fail through the HTTP API: only the required properties of Open Badges 3.0 templates are non-removable there, and their removal is refused earlier by `MissingRequiredOpenBadgesProperties`. | `UpdateSchema` | reading; the check itself by test: `update-schema-removing-non-removable-property` |
| `update-schema-properties-attributes` replaces the whole map. The attributes of non-removable properties that the new map leaves out are dropped, and with them the flag. | `UpdateSchemaPropertiesAttributes` | test: `update-attributes-of-open-badges-template` |
| On creation, every leaf of an Open Badges 3.0 schema gets an attribute; a leaf added by `update-schema` gets none. | `CreateNewTemplate`, `UpdateSchema` | test: `create-open-badges-template`, `update-open-badges-schema` |
| `replace-content` always publishes `origin-updated`, also for an unchanged origin; `update-origin` publishes nothing then. | `replace_content` | test: `replace-content-unchanged`, `update-origin-unchanged` |
| `source_template_id` is stored, but no query shows it. | `TemplateDto` | test: `read-template` |
| The logo of a display and the icon of a catalog are unchecked strings; a `data:` URI is stored in the event. | `Display`, `CatalogDisplay` | test: `update-display` |
| A template deleted from the library stays listed in every catalog that holds it. Draft and archived templates can be added to a catalog. | no such reaction; `check_all_templates_exist` | reading; test: `add-template-ids` |
| `TemplateError::SourceTemplateNotFound`, `TemplateIdMissing` and `TemplateNotFound` are never returned by the aggregate; the HTTP handlers raise them. | `TemplateError` | reading |

### Catalogs

| Finding | Where | Verified |
| --- | --- | --- |
| A catalog created again after its deletion stays deleted: `CatalogCreated` does not clear `deleted`. Every later command is refused and the read model hides it. Not reachable through the API, which generates the ID. | `Catalog::apply` | test: `change-catalog-created-again-after-deletion` |
| `modified_at` of a catalog is the time the view applied its last event, not the time of a change; the events carry no time. Rebuilding the views sets every catalog to the time of the rebuild. The aggregate sets its own `modified_at` in `apply` and never reads it. | `CatalogView::update`, `Catalog::apply` | test: placeholder `<time of projection>`; reading |
| An ID given twice in `add-template-ids` is added twice, and the catalog lists it twice. | `AddTemplateIds` | test: `add-template-id-twice`, `read-catalog-with-a-template-added-twice` |
| `make-catalog-public`, `make-catalog-private` and `change-catalog-appearance` publish an event when nothing changes; the update commands of templates publish none then. | `Catalog::handle` | test: `make-public-catalog-public`, `change-catalog-appearance-to-the-same` |
| The aggregate takes every command for a catalog that was never created; `CatalogNotFound` means "deleted". | `Catalog::handle` | test: `change-appearance-of-unknown-catalog`, `delete-unknown-catalog` |
| Whether a template exists is read from the view of templates, which may lag behind the template's events: a template created a moment before can be refused, one deleted a moment before added. | `CatalogServiceImpl` | reading |
| `CatalogError::MissingCatalogName` carries a message its `Display` does not show. | `catalog/error.rs` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| Responses of catalogs use snake_case (`template_ids`, `modified_at`), those of templates camelCase. | `CatalogDto`, `TemplateDto` | test: the read-model scenarios |
| Catalogs are listed by when they were created, templates by their last change. | `get_all_catalogs`, `get_templates` | test: `list-catalogs-newest-first`, `list-templates-newest-change-first` |
| Catalog events have no integration events. | `integration_events.rs` | reading |
| The command enums deserialize untagged, which cannot tell variants of the same fields apart: `{catalog_id}` is always `MakeCatalogPublic`. Nothing in production deserializes them; the tests build commands per variant. | `CatalogCommand`, `TemplateCommand` | reading |
| `modified_at` is taken from the clock under `#[cfg(not(test))]` and fixed under `#[cfg(test)]`, so the unit tests of the crate never run the code path of production. | `Template::decide`, `replace_content` | reading |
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
| How is the reaction of the issuance context to template events modelled? | Not; it is recorded in section 7. | A policy or event handler in this model | The issuance context is not modelled, so its commands cannot be named. |
| How is `modified_at` compared? | A matcher that accepts any RFC 3339 time. | The fixed value of `#[cfg(test)]` | The scenarios should not depend on a test switch in production code. |
| How are commands built in the tests? | Per variant, from a struct with exactly the variant's fields (`command_of!`). | Deserializing the command enum | It deserializes untagged and cannot tell variants of the same fields apart. |
| Where does the adapter on `cqrs-es` live? | In `agent_shared::conformance` behind `test_utils`, taking the bounded context as a parameter; `agent_holder` re-exports it. | A dependency of `agent_library` on `agent_holder`; a copy | Both contexts run on `cqrs-es`; `agent_shared` already depends on it. |
| Where do the coverage and scenario-data checks live? | In `model-conformance`, which gains a dependency on `jsonschema`. | A copy per context | The holder had them in `bc-holder`; every context needs them. |
| Which actors? | `api-client` for the management API, `public-reader` for `GET /public/templates`. `replace-content` has none. | Roles | The context allows every caller; `replace-content` has no route. |
| Which state? | `template`: every field a decision compares. `catalog`: `template_ids` and `deleted`. | The whole aggregate struct | As in the holder model: what the decisions need. |
| How deep are the schemas? | Full for the context's own types; a JSON Schema of claims and `tx_code_constraints` are open. | Open objects throughout | The scenario data are validated against them. |

## 7. Relations to other contexts

None of the other sides is modelled yet, so there is no context mapping.

| Context | Use of the library | Where | Kind |
| --- | --- | --- | --- |
| issuance | Issuing a credential reads the template by ID, requires it to be published, validates the claims against its schema and derives the expiry from it. | `agent_issuance::application::template_issuance`, `v0/issuance/credentials.rs` | query of `templates` |
| issuance | Reissuance reads the published template named by the credential configuration ID. | `agent_issuance::reissuance::service` | query of `templates` |
| issuance | `CredentialConfigurationProjection` runs as a query of template events, inside the command that wrote them. It reads the template from its view and adds, replaces or removes the issuer's credential configuration of the same ID, by status. A failure is logged and the template command succeeds. At start, `resync_credential_configurations` derives the configuration of every published template again. | `agent_issuance::application::credential_configuration_projection`, `agent_application::lib` | reaction to events, synchronous; the template ID is the credential configuration ID |
| issuance | The credential aggregate uses the credential type schemas of `json_schema_validation`. | `agent_issuance::credential::aggregate` | shared code |
| event publishing | Template integration events reach event publishing and server-sent events through the event bus. | `publish-template-integration-events` | integration events |
| application | The stored events of both aggregates are checked to deserialize at start. | `agent_application::event_verification` | start-up check |
| holder, authorization | Tests create templates to issue credentials. | tests of `agent_holder::offer`, `v0/authorization` | tests only |
