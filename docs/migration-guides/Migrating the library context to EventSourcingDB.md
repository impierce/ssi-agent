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
  created after it, and the issuer advertises only the credential configurations of templates published after it.
  Re-create the templates and catalogs you need, for example by reading them from the old release's API
  (`GET /v0/list-all-templates`, `GET /v0/get-all-catalogs`) before updating. The earlier events stay in the event
  store, unread.
- **Start-up:** UniCore starts the library context after the holder context, rebuilds the library's read models from
  EventSourcingDB before it serves requests, and does not start if EventSourcingDB cannot be reached.
- **Credential configurations:** the issuer derives the configuration of a template from its events in a task of its
  own. A request that creates, changes or deletes a template waits up to 5 seconds for it, so that a template published
  by one request can issue in the next; if it takes longer, UniCore logs `Reaction to template events behind a
  command` and answers all the same, and the configuration follows shortly after.
- **Order of schema members:** EventSourcingDB stores the members of JSON objects in alphabetical order. A template's
  `schema` is answered with its `properties` in that order, and the claims of the credential configuration (and of the
  SD-JWT VC type metadata) follow it.
- **Template integration events:** the same types and payloads, published to server-sent events and the event
  publishers after the request was answered. They carry the time EventSourcingDB stored them at, and no `callerid` or
  `callertype`. With the event store MongoDB, the catch-up of `GET /v0/events` holds no template events, and resuming
  after a template event's ID starts with a `lagged` frame; live template events are delivered as before.
- **Several instances:** each instance keeps the library's read models in memory, and sees what another instance
  writes once it has read it. Each instance derives credential configurations and publishes integration events for
  every template event, also those of other instances.
- **HTTP API:** the routes, request and response bodies are unchanged. These requests are answered differently:

| Request | Before | After |
| --- | --- | --- |
| `POST /v0/update-template` with several fields, one of which is refused | the fields before the refused one are written, then `4xx` | nothing is written, the same `4xx` |
| `POST /v0/update-template` with a malformed `origin` for a template that does not exist | `404` | `400` `library#invalid-template-origin` |
| a caller who may read but not change, changing a template or catalog that does not exist | `404` | `403` |
| a template or catalog whose change would be stored as an event of more than 64 KiB (a logo or icon embedded as a `data:` URI, a large schema) | `201`/`200`/`204` | `413` `library#template-too-large` or `library#catalog-too-large` |
| `POST /v0/add-templates-to-catalog` while a listed template changes | the template is added, even if it was deleted meanwhile | `503` `persistence#aggregate-conflict`; nothing is written |
| a checker that allows creating a template or catalog but refuses UniCore's own read of it | the template or catalog is created, then `403` | `403`, nothing is created |

New server errors: `persistence#outcome-unknown` and `persistence#event-verification-failed` (`500`); see
[persistence problem details](../problem-details/persistence.md). The full list of differences is in
`model/library/BEHAVIOUR-CHANGES.md`.
