# Findings from modelling the library context

What came up while the `library` bounded context (`agent_library`) was written down as an ESDM model: what is left out
and why, where the model deliberately differs from the code, and what the as-is behaviour turned out to be.

- **Covered:** the aggregates `catalog` and `template`, the read models `catalogs` and `templates`, their five
  queries, the integration events of templates, four value objects (`expiration`, `template-origin`,
  `property-attribute`, `public-template-content`) and one domain service (`template-schema-validation`).
- **Checked by running:** names of commands and events, every scenario of both aggregates, every read-model scenario
  through the HTTP API, and scenario data against the schemas, with a test harness in a scratch checkout of `beta` (not part of this repository; see `model/README.md`).
- **Checked by reading:** constraints, the event handler, value objects, the domain service, actors.
- **Rule:** the model describes `agent_library` as it is. A finding listed here is not fixed by changing the model.
- **Size:** 2 aggregates, 23 commands, 22 events, 26 invariants, 160 aggregate scenarios, 2 read models, 5 queries,
  20 read-model scenarios, 1 event handler, 4 value objects, 1 domain service, no policy, no entity.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `CatalogCreated` is `created` on `catalog`, `TemplateDeleted` is `deleted` on `template`. Commands keep the name of their variant (`create-new-template`, `add-template-ids`). |
| Aggregate identity | ID passed in by the caller, a UUID generated in the HTTP handler | `identifiedBy: generated, uuid` |
| Read models | two views per aggregate, one by ID and one of all; public templates filtered from the view of all at query time | one read model per aggregate; `templates` has three queries, public templates among them |
| Query results | the views, turned into response types by the HTTP handlers, which also sort the lists | the results of the HTTP API, since the handlers decide shape and order |
| Checks before a command | the HTTP handlers read the catalog or template from its view first and answer `404` | constraints on the command (`catalog-read-first`, `sent-by-update-template`, `template-read-first`); the scenarios show what the aggregate does without them |
| `POST /v0/update-template` | one command per field given, sent in turn by the handler | each command on its own, with the constraint `one-command-per-field`. No policy: it reacts to no event. |
| Template existence for catalogs | `CatalogServices::check_all_templates_exist` reads the view of templates | the invariant `listed-templates-exist` of `catalog`, with the templates the scenarios assume named in the feature's description |
| Time of a change | `modified_at` taken from the clock inside the aggregate, fixed to `2024-01-01T00:00:00Z` under `#[cfg(test)]` | the placeholder `<time of the change>`, checked to be RFC 3339 |
| Integration events | `TemplateIntegrationEvent`, published by `EventBusHandle` as a query of `cqrs-es` | the event handler `publish-template-integration-events` in `model/integration` |

Not in the model:

- the requests of the HTTP API beyond their `operation_id` and what the constraints say;
- result shapes of the queries, which are only outlined; the read-model features state them by example;
- the reaction of the issuance context to template events (section 4);
- the Open Badges schema validation helpers (`open_badges.rs`) as a separate domain service: their rules are already
  the `open-badges-*` invariants of the `template` aggregate.

## 2. Findings in the as-is behaviour

### Templates

| Finding | Where | Verified |
| --- | --- | --- |
| `POST /v0/update-template` is not atomic. It sends one command per field, in a fixed order, and stops at the first refusal; the commands before it stay written and the request fails. `{status: archived, visibility: public}` archives the template and is then refused. | `update_template` in `agent_api_http/src/v0/templates/mod.rs` | reading; the refusal by scenario `update-visibility-of-archived-template` |
| A template is deleted in two ways with different results. `delete-template` publishes `deleted`, resets the state and emits `template.deleted`. The status `deleted`, which `POST /v0/update-template` accepts for a draft or archived template, publishes `status-updated`, keeps the content and emits `template.status_updated`. | `UpdateStatus`, `DeleteTemplate` | test: `delete-draft-template-by-status`, `read-template-deleted-by-status` |
| The lifecycle is not the one of the glossary (`Draft → Published → Archived → Deleted`). A draft can be archived or deleted without being published, and an archived template published again. | `ensure_status_transition_allowed`; `docs/glossary/ubiquitous-language.md` | test: `archive-draft-template`, `publish-archived-template` |
| A template can be created as a public draft, which `update-visibility` refuses to make (`DraftTemplateCannotBePublic`). The two rules contradict each other. | `CreateNewTemplate`, `UpdateVisibility` | test: `create-public-draft-template`, `make-draft-template-public` |
| The aggregate does not check that a template exists. An update or a deletion of a template that was never created succeeds; a creation under an existing ID replaces the template, also after its deletion. Only the HTTP handlers prevent this. `ReplaceContent` has no handler in this repository. | `Template::decide` | test: `update-title-of-unknown-template`, `create-template-again` |
| A schema that describes no object, such as `{type: string}`, is taken. The code's comment says the schema describes an object; only an array is refused. | `validate_json_schema`, `aggregate.rs:406` | test: `create-template-with-schema-of-a-string` |
| Credential types are not trimmed; only blank entries are dropped. `docs/template-model.md` says entries are trimmed. | `normalize_and_validate_type` | test: `update-type-with-spaces` |
| A credential expiration in the past is taken. | `validate_expiration`, `aggregate.rs:1252` | test: `update-credential-expiration-to-past-date` |
| A signing algorithm is checked only against the supported set and the credential format; whether a key can sign with it is checked only when a credential is created, not here. The public content and `GET /public/templates` carry no signing algorithm (`public_content.rs:18`), so an importer never learns the source's one. | `validate_signing_algorithm`, `aggregate.rs:1235` | test: `create-template-with-unsupported-signing-algorithm`, `update-signing-algorithm-of-jwt-vc-json-template-to-post-quantum` |
| `nonRemovable` is system-controlled only at the HTTP layer and in `update-schema-properties-attributes`. On creation the aggregate keeps a caller's value for every data model but Open Badges 3.0. `POST /v0/duplicate-template` copies the attributes as stored. | `CreateNewTemplate`, `strip_non_removable` in the handlers | test: `create-template-with-non-removable-attribute` |
| The check `NonRemovablePropertyViolation` cannot fail through the HTTP API: only the required properties of Open Badges 3.0 templates are non-removable there, and their removal is refused earlier by `MissingRequiredOpenBadgesProperties`. | `UpdateSchema` | reading; the check by test: `update-schema-removing-non-removable-property` |
| `update-schema-properties-attributes` replaces the whole map. The attributes of non-removable properties the new map leaves out are dropped, and with them the flag. | `UpdateSchemaPropertiesAttributes` | test: `update-attributes-of-open-badges-template` |
| On creation, every leaf of an Open Badges 3.0 schema gets an attribute; a leaf added by `update-schema` gets none. | `CreateNewTemplate`, `UpdateSchema` | test: `create-open-badges-template`, `update-open-badges-schema` |
| `replace-content` always publishes `origin-updated`, also for an unchanged origin; `update-origin` publishes nothing then. The signing algorithm is not part of the public content, so `replace-content` keeps it. | `replace_content` | test: `replace-content-unchanged`, `update-origin-unchanged` |
| `source_template_id` is stored, but no query shows it. | `TemplateDto` | test: `read-template` |
| The logo of a display and the icon of a catalog are unchecked strings; a `data:` URI is stored in the event. | `Display`, `CatalogDisplay` | test: `update-display` |
| A template deleted from the library stays listed in every catalog that holds it. Draft and archived templates can be added to a catalog. | no such reaction; `check_all_templates_exist` | reading; test: `add-template-ids` |
| `TemplateError::SourceTemplateNotFound`, `TemplateIdMissing` and `TemplateNotFound` are never returned by the aggregate; the HTTP handlers raise them. | `template/error.rs` | reading |

### Catalogs

| Finding | Where | Verified |
| --- | --- | --- |
| A catalog created again after its deletion stays deleted: `CatalogCreated` does not clear `deleted`. Every later command is refused and the read model hides it. Not reachable through the API, which generates the ID. | `Catalog::apply` | test: `change-catalog-created-again-after-deletion` |
| `modified_at` of a catalog is the time the view applied its last event, not the time of a change; the events carry no time. Rebuilding the views sets every catalog to the time of the rebuild. The aggregate sets its own `modified_at` in `apply` and never reads it. | `CatalogView::update`, `Catalog::apply` | test: placeholder `<time of projection>`; reading |
| An ID given twice in `add-template-ids` is added twice, and the catalog lists it twice. | `AddTemplateIds` | test: `add-template-id-twice` |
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

## 3. Decisions made while modelling

| Question | Decision | Why |
| --- | --- | --- |
| Through what are the read models compared? | The HTTP API of `agent_api_http`, on views fed through `GenericQuery` and `ListAllQuery`; `404` is `null`. | The handlers sort the lists and shape the responses; that is what a caller sees. |
| One read model of templates or two? | One, with three queries; public templates are a query. | The code derives them at query time (`docs/adr/0004-public-templates-view-derived-at-query-time.md`). |
| How are the HTTP handler checks before a command modelled? | As constraints on the command; the scenarios show the aggregate without them. | ESDM scenarios run on the aggregate. The findings of section 2 follow from the difference. |
| Which rules are invariants? | Every refusal of the aggregates, one invariant per error variant, phrased over the kept template or catalog. | A scenario can only expect a rejection by an invariant. |
| Which value objects and domain services? | The domain types with validation or a digest (`expiration`, `template-origin`, `property-attribute`, `public-template-content`) and the schema validator. The Open Badges helpers stay invariants. | Modelling what has real domain meaning without duplicating the aggregate's invariants. |
| How is `modified_at` compared? | A matcher that accepts any RFC 3339 time. | The scenarios should not depend on a test switch in production code. |
| How are commands built in the tests? | Per variant, from a struct with exactly the variant's fields (`command_of!`). | The command enum deserializes untagged and cannot tell variants of the same fields apart. |

## 4. Relations to other contexts

`issuance-conforms-to-library-templates` in `model/integration/issuance-context-mappings.esdm.yaml` is the one context
mapping; the linter would call the others orphaned.

| Context | Use of the library | Where | Kind |
| --- | --- | --- | --- |
| issuance | Issuing a credential reads the template by ID, requires it published, validates the claims against its schema and derives the expiry from it. | `agent_issuance::application::template_issuance`, `v0/issuance/credentials.rs` | query of `templates` |
| issuance | Reissuance reads the published template named by the credential configuration ID. | `agent_issuance::reissuance::service` | query of `templates` |
| issuance | `CredentialConfigurationProjection` runs as a query of template events, inside the command that wrote them, and adds, replaces or removes the issuer's credential configuration of the same ID by status; a failure is logged and the command succeeds. At start, `resync_credential_configurations` (`agent_application/src/lib.rs:383`) derives the configuration of every published template again. | `agent_issuance::application::credential_configuration_projection` | reaction to events, synchronous |
| issuance | The credential aggregate uses the credential type schemas of `json_schema_validation`. | `agent_issuance::credential::aggregate` | shared code |
| event publishing | Template integration events reach event publishing and server-sent events through the event bus. | `publish-template-integration-events` | integration events |
| application | The stored events of both aggregates are checked to deserialize at start. | `agent_application::event_verification` | start-up check |
