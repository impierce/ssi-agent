# Migrating event publishing to EventSourcingDB

This guide is for operators, developers and subscribers updating to the first release in which event publishing — the
event publishers (`/v0/create-event-publisher` and the routes next to it), their webhook and NATS deliveries, and the
server-sent events of `GET /v0/events` — runs on [EventSourcingDB](https://www.eventsourcingdb.io). It follows the
releases that moved every other context there; if you skipped them, read their guides in this directory first.

With this release, no context reads the event store of `event_store` (PostgreSQL, MongoDB or memory) any more. The
application still opens it at start, only to check the events left in it, which it accepts unread; the release of the guide
[Removing the previous event store](./Removing%20the%20previous%20event%20store.md) removes the check and the setting.

There is no way back: the publishers configured after the update are in EventSourcingDB only, which an earlier release
neither reads nor lists.

## 1. Run and configure EventSourcingDB

Nothing changes if the other contexts run on EventSourcingDB already: event publishing uses the same `eventsourcingdb`
section and the same database. UniCore does not start without it (`Failed to start the event publishing context ...`).
Each command on a publisher (create, update, activate, deactivate, delete) is one event of the 25,000 of the evaluation
licence; deliveries, server-sent event connections and the progress of a worker write nothing.

## 2. What is not carried over

The publishers configured before the update, in the aggregate type `event_publisher` of the event store, are **not
carried over**. They stay in the event store, unread; the check of persisted events at start accepts them without
reading them, until the release that removes the event store, which no longer opens it.

- After the update, `GET /v0/get-event-publisher-list` is empty, and **no webhook or NATS subject receives events**
  until its publisher is created again. Note the publishers before the update (the list answers them, with header
  values redacted as `****`: keep the real values at hand), and create them again afterwards. They get new IDs.
- Events of the other contexts stored before the update were delivered to publishers when they happened; they are not
  delivered to publishers again. The catch-up of `GET /v0/events` does return them (section 3).

## 3. What changes for subscribers of `GET /v0/events`

The frames, their fields, the filters (`types`, `sources`, `subject`, `since`, `until`), `limit` and the `lagged` and
`truncated` frames are unchanged, but for these, listed with their entries in
`model/event-publishing/BEHAVIOUR-CHANGES.md`:

- **The `id` of an event changes form** (P-B-1): it was `<aggregate type>:<aggregate ID>:<sequence>`, such as
  `template:6f1c…:2`; it is now the position of the stored event in EventSourcingDB, a decimal number, such as
  `1234`. A client that stored a `Last-Event-ID` before the update gets a `lagged` frame with the warning
  `Last-Event-ID evicted from history` when it reconnects with it, then the latest `limit` events (P-B-3); afterwards
  it resumes normally. A client that parsed IDs, or compared them as text, has to treat them as opaque, or as numbers
  that grow with every event.
- **The catch-up holds every context's events**, read from EventSourcingDB, also those stored before the instance
  started and those another instance wrote (P-B-2). With MongoDB it held none of the template, connection,
  verification and issuance events since those contexts moved; with PostgreSQL or the in-memory store it held only the
  last 500 events of the process.
- **Without `Last-Event-ID`, the catch-up is the latest `limit` events of all stored ones** (100 by default), not of
  the events since the process started: a client that reconnects without `Last-Event-ID` receives again events it may
  have received before the update.
- **The catch-up reads at most 10,000 stored events per request** (P-B-15). A filter that matches few of the stored
  events can stop it before `limit` events matched; it then emits a `truncated` frame. After a `Last-Event-ID`, its
  `resume_after` is the last stored event read; without one, `resume_after` is `null` and the frame has no `id`.
- The `resume_after` of a `truncated` frame may name an event that is not itself in the stream; resuming after it
  continues with the next one that is (P-B-4).
- **The response ends after a `truncated` frame with a cursor** (P-B-22). The cursor is then the last `id` the client
  received: a client that reconnects with it, as a browser `EventSource` does on its own, reads on from the cut, and
  reaches the live stream once a catch-up ends without a `truncated` frame. A client that reads the stream itself has
  to reconnect after such a frame.

The payloads, types, `source` and `subject` of every integration event are unchanged; they carry no `callerid` or
`callertype`, as since each context moved to EventSourcingDB.

## 4. What changes for webhook receivers and NATS subscribers

The body (the CloudEvent as JSON), the headers (`content-type: application/cloudevents+json` and the configured ones)
and the NATS message are unchanged, but for the `id` of the CloudEvent (P-B-1). Delivery stays at most once: events
stored while UniCore did not run are not delivered (P-B-7).

## 5. What changes for operators

- **Several instances:** every instance runs the workers of every enabled publisher, and a change made through one
  instance takes effect on all without a restart (P-B-6). The instance that handles a command answers once its own
  workers have followed it (P-B-14); the workers of the other instances follow shortly after, so a publisher
  deactivated or deleted through one instance may still deliver an event from another one in between. A webhook therefore receives each event once per running
  instance, as it did with MongoDB. Run one instance, or make receivers idempotent on the CloudEvent `id`, which is the
  same on every instance.
- **Size:** a publisher whose configuration does not fit into an event of 64 KiB (very long or very many header values)
  is refused with `413` `events#event-publisher-too-large` (P-B-9).
- **Concurrent changes** of one publisher are applied one after the other; after repeated conflicts a command answers
  `503` `persistence#aggregate-conflict` (P-B-8).
- **`/readyz`** answers `503` while the integration event stream, the read model of the publishers or the projection
  of the workers has not caught up or has stopped; the bridges of the other contexts are gone (P-B-12). The answer has
  no body. A projection that stops with a failure is named in the log, at `error`: `Projection stopped with a failure`,
  with `projection` `integration-event-stream`, `event-publishing-event-publishers` or `event-publishing-workers`.

## 6. What changes for applications built on `agent_application`

`ApplicationState::register_event_projectors` and `ApplicationState::event_bus` are removed (P-B-13), and so are
`VerificationTasks` and `IssuanceTasks`, and `core_event_projectors` and the re-export `EventProjector` of
`agent_application::integration_projector`. Instead:

- **Adding integration events:** describe the integration events of each further context as a
  `shared_kernel::ContextIntegrationEvents`: the documentation of its integration event enum, whose variants list its
  types; the types of the stored domain events it reads, one list per aggregate; and the pure function from a stored
  event's type and data to its integration event, as the `INTEGRATION_EVENTS` of the core contexts do. Build the
  application state with `agent_application::state_with_integration_events(subject, contexts)` in place of
  `state(subject)` and `register_event_projectors`. The integration event stream then turns the stored events of
  these contexts into integration events for the workers and `GET /v0/events`, and the filters of the publishers may
  name their types (P-B-17).
- **Documenting them:** `agent_application::integration_event_docs(&contexts)` gives the documentation of the core
  contexts followed by those contexts, in place of the projectors' documentation; `core_integration_event_docs()` and
  `core_integration_events()` give those of the core contexts alone.
- **Subscribing:** in place of `event_bus()`, subscribe to the integration events with
  `ApplicationState::integration_events`, which implements `EventBus::subscribe` with the same filter.
- **Contexts outside EventSourcingDB:** the stream observes the EventSourcingDB of the configuration only. A context
  that keeps its events elsewhere, for example in an event store of `cqrs-es`, cannot bring its events into the stream,
  whatever it registers; nothing publishes into the stream.
