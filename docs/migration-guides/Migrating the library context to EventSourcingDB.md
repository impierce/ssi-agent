# Migrating the library context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the library context, the credential
templates and catalogs, runs on [EventSourcingDB](https://www.eventsourcingdb.io). It follows the release that moved
the holder context there; if you skipped that one, read
[Migrating the holder context to EventSourcingDB](./Migrating%20the%20holder%20context%20to%20EventSourcingDB.md) first.
The other contexts stay on the event store (`event_store`), so UniCore still needs both.

## 1. Run and configure EventSourcingDB

Nothing changes if the holder context runs on EventSourcingDB already: the library context uses the same
`eventsourcingdb` section and the same database. Without it, UniCore does not start, and its error says which settings
are missing. The library's events count towards the 25,000 events of the evaluation licence.

## 2. What changes

- **Data:** templates and catalogs created before the update are not carried over. The library routes list only what is
  created after it. Re-create the templates and catalogs you need, for example by reading them from the old release's
  API (`GET /v0/list-all-templates`, `GET /v0/get-all-catalogs`) before updating; the re-created ones get new IDs. The
  earlier events stay in the event store, unread.
- **Credential configurations of earlier templates:** the issuer metadata goes on advertising the credential
  configurations of templates published before the update, since issuance keeps them and cannot tell them from
  configurations created otherwise. They no longer work: offers and public offers of them, and reissuing credentials
  issued from them, are answered as for an unknown template. Clients that pick a configuration from the issuer metadata
  should use those of the re-created templates.
- **Start-up:** UniCore starts the library context after the holder context, rebuilds the library's read models from
  EventSourcingDB before it serves requests, and does not start if EventSourcingDB cannot be reached.
- **Credential configurations:** the issuer derives the configuration of a template from its events, in a projection
  of its own. At every start, before it serves (for at most 30 seconds), it converges the configurations to the
  templates: those of published templates are derived again, those of templates no longer published are removed. A
  request that creates, changes or deletes a template waits until its change is shown and derived, up to 5 seconds in
  all, so that a template published by one request can issue in the next; if it takes longer, UniCore logs `Reaction
  to template events behind a command` and answers all the same, and the configuration follows shortly after.
- **Readiness:** `/readyz` answers `503` also while the library's read models, the derivation of the credential
  configurations or the publishing of template integration events are not running.
- **Order of schema members:** EventSourcingDB stores the members of JSON objects in alphabetical order. A template's
  `schema` is answered with its `properties` in that order, and the claims of the credential configuration (and of the
  SD-JWT VC type metadata) follow it.
- **Template integration events:** the same types and payloads, published to server-sent events and the event
  publishers once EventSourcingDB has stored the event, independent of the request that caused it. An event stored
  while UniCore stops, before it was published, is not published after the restart. They carry the time EventSourcingDB stored them at, and no `callerid` or
  `callertype`. With the event store MongoDB, the catch-up of `GET /v0/events` holds no template events, and resuming
  after a template event's ID starts with a `lagged` frame; live template events are delivered as before. Superseded
  by the release that moved event publishing: the `id` of an event is the position of its stored event, a decimal
  number, and the catch-up of `GET /v0/events` holds the template events with every configuration
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), section 3).
- **Several instances:** each instance keeps the library's read models in memory, and sees what another instance
  writes once it has read it. Each instance derives credential configurations and publishes integration events for
  every template event, also those of other instances, so a consumer of several instances gets each template integration
  event once per instance, with the same ID.
- **HTTP API:** the routes, request and response bodies are unchanged. These requests are answered differently:

| Request | Before | After |
| --- | --- | --- |
| `POST /v0/update-template` with several fields, one of which is refused | the fields before the refused one are written, then `4xx` | nothing is written, the same `4xx` |
| `POST /v0/update-template` with a malformed `origin` for a template that does not exist | `404` | `400` `library#invalid-template-origin` |
| a caller who may read but not change, changing a template or catalog that does not exist | `404` | `403` |
| a template or catalog whose change would be stored as an event of more than 64 KiB (a logo or icon embedded as a `data:` URI, a large schema) | `201`/`200`/`204` | `413` `library#template-too-large` or `library#catalog-too-large` |
| `POST /v0/add-templates-to-catalog` while a listed template changes | the template is added, even if it was deleted meanwhile | `503` `persistence#aggregate-conflict`; nothing is written |
| a checker that allows creating a template or catalog but refuses UniCore's own read of it | the template or catalog is created, then `403` | `403`, nothing is created |
| `POST /v0/add-templates-to-catalog` with more template IDs than an event of 64 KiB holds | `404` for an unknown template or catalog, or after every template was read | `413` `library#catalog-too-large`, before any template is read |

New server errors: `persistence#outcome-unknown` and `persistence#event-verification-failed` (`500`); see
[persistence problem details](../problem-details/persistence.md). The full list of differences is in
`model/library/BEHAVIOUR-CHANGES.md`.

## 3. What changes for developers

For developers of an application built on UniCore:

- The crate `agent_library` is removed. The context is `bounded-contexts/bc-library`, whose facade
  (`bc_library::facade::Library`) has one method per use case. The enums `TemplateCommand` and `CatalogCommand`, the
  command handlers and view repositories of `LibraryState` (its fields `command` and `query`) have no counterpart:
  call the method of the facade, with a `bc_library::access::Access` that names the caller. In place of
  `library_state`, start the facade with `Library::start` and build the state with `LibraryState::new`.
- `LibraryState` is now `agent_api_http::v0::library::LibraryState`, which `agent_application` re-exports under the
  name of before. It holds the facade (`library`) and the authorization checker; `LibraryState::access` builds the
  `Access` of a caller.
- `agent_library::queries::get_template` and `get_catalog` are `Library::template` and `Library::catalog`.
- The views are in `bc_library::views`, with their serialized forms unchanged: `TemplateView` is `Template` there,
  and `CatalogView` keeps its name.
- `TemplateDto`, `PublicTemplateDto` and `CatalogDto` moved from `agent_api_http` to `bc_library::responses`;
  `agent_api_http` re-exports them at the paths of before.
- `TemplateIntegrationEvent` is `bc_library::integration_events::TemplateIntegrationEvent`, with the same variants. It
  is no longer re-exported at the root of the crate.
- `json_schema_validation` keeps its module name in `bc_library`. The modules `open_badges`, `origin` and
  `public_content` of `agent_library::template` are modules of `bc_library`.
