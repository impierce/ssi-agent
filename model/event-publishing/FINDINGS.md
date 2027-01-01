# Findings: event publishing

What came up while `bc-event-publishing` was written down as an ESDM model of the code as it is.

**Checked by running:** every command, event, error and invariant name; all 42 scenarios of the aggregate, 2 of them
with local network targets allowed; all 9 read-model scenarios through the routes; scenario data against the model's
schemas (in a scratch checkout, not part of this repository). **Checked by reading only:** delivery by the workers, the event bus,
server-sent events and the domain service. Each finding says which.

Paths starting with `domain/`, `application/` or `infrastructure/` are in `bounded-contexts/bc-event-publishing/src/`.

## 1. Not modelled, and why

| What | Why |
| --- | --- |
| Entities | A publisher has no part with an identity of its own; headers are a map. |
| Process managers, dynamic consistency boundaries | None exist: a worker keeps no state of a process, and every rule is decided within one publisher. |
| Server-sent events as a query | A query needs a read model with projections, and the stream reads the bus and its history instead. They are event handlers in `model/integration/event-publishing-event-handlers.esdm.yaml`. |
| One event handler for all source contexts | `esdm lint` warns for each pair of source contexts without a context mapping, and there is no relation between those contexts to state. There is one handler per source context. |
| The event bus itself | Infrastructure of `shared-kernel`; its limits are constraints of the handlers. |
| The value objects for URLs, subjects and header names | The code has strings checked while a configuration is normalized; the rules are invariants. |

## 2. Deliberate differences from the code

| Topic | Code | Model |
| --- | --- | --- |
| Names | `EventPublisherCreated`, stored as `event-publisher-created` | `created`; the annotation `unicore.event-type` has the stored name |
| Errors | nested error enums per command | 14 invariants, matched by the innermost variant |
| `update-event-publisher`, description `null` | removes it in the route, keeps it in the command's own JSON | removes it, as the route does |
| Registered event types in the scenarios | filled from the projectors of every context at start | three fixed types, so the scenarios check the matching rules, not the real list |
| Header values in the read model | stored in full, replaced by `****` in the routes' answers | as the routes answer |
| Delivery | workers, supervisor, broadcast channel | side effects of the event handlers; no scenario delivers, the crate's own tests do |

## 3. Inconsistencies, dead code, bugs, improvements

### Delivery

| Finding | Where | Verified |
| --- | --- | --- |
| Each event is sent once. A timeout, a refused connection or a status other than `2xx` is logged and the event is lost to that publisher (ADR 0008 accepts this). | `infrastructure/http.rs:246`, `infrastructure/nats.rs:220` | reading |
| An enabled publisher whose worker cannot be built reads as enabled; only the log tells. No route shows whether a publisher delivers. | `application/supervisor.rs:184` | reading |
| With several instances on one MongoDB, each delivers every event, and a change to a publisher reaches the others only at their next start. The code says single replica only. | `application/supervisor.rs:50` | reading |
| At start, publishers are found through the view of all. One missing there gets no worker and is not listed, although its own view and events exist. | `application/builder.rs:161` | reading |
| A slow target delays its publisher's next events by up to 10 seconds each; 1024 events behind, the oldest are dropped. | `infrastructure/http.rs:12`, `shared-kernel/src/event_bus.rs:364` | reading |
| After three failed attempts to resume the change stream, the bus continues with live events and skips those in between; the comment above promises that none are dropped. | `shared-kernel/src/event_bus.rs:592`, `:538` | reading |

### Server-sent events

| Finding | Where | Verified |
| --- | --- | --- |
| When the latest events are cut short by the limit of 10000 examined documents, the `truncated` frame has no ID to resume after, so the client cannot fetch the rest. | `agent_store/src/mongodb.rs:542`, `agent_api_http/src/v0/events/mod.rs:404` | reading |
| Without MongoDB, the history is the last 500 events of the process and empty after a restart. | `shared-kernel/src/event_bus.rs` | reading |

### Commands and API

| Finding | Where | Verified |
| --- | --- | --- |
| The command enum cannot express "remove the description" in JSON: `null` is read as "keep". Only the route reads it as "remove". | `domain/event_publisher/command/mod.rs:19`, `agent_api_http/src/v0/events/commands/update_event_publisher.rs:26` | reading |
| A filter is checked against the registered types only when it is set. A type removed in a later release stays in the filter and never matches. | `domain/event_publisher/services.rs:109` | reading |
| Patterns that differ only in case are all kept, although matching ignores case. | `domain/event_publisher/services.rs:109` | reading |
| Whether targets in the local network are allowed is fixed when the crate is built (`allow-localhost`), read in five places, and cannot be configured. | `domain/event_publisher/services.rs:151`, `application/builder.rs:101`, `application/supervisor.rs:66`, `infrastructure/http.rs:121`, `domain/event_publisher/config.rs:368` | reading |
| A NATS publisher cannot authenticate: user information in the URL is refused and there is no other field. | `infrastructure/nats.rs:129` | URL rule ran; rest by reading |
| One lock for all publishers: commands run one at a time in the process. | `application/builder.rs:39`, `:51` | reading |
| `deactivate` stops the worker also when it publishes nothing. | `application/builder.rs:61` | reading |
| `AlreadyExists` (`409`) cannot occur through the route, which generates the ID, and is not in the OpenAPI description. | `domain/event_publisher/command/handle/create_event_publisher.rs:36` | reading |
| A deleted publisher can be created again under its ID. Only the aggregate allows it; the route never does. | same file | ran: `create-publisher-after-deletion` |
| `updated` and `activated` repeat the whole configuration and filter, and `updated` the unchanged `enabled`. | `domain/event_publisher/event/mod.rs:22` | ran |

### Documentation

| Finding | Where | Verified |
| --- | --- | --- |
| The ADR in file 0011 is titled "ADR 0010", a number another ADR has. It says publishers list exact types in a setting `events.types`; today filters also take short types, `prefix.*` and `*`, and publishers are created through the API. | `docs/adr/0011-stream-based-event-publishers-and-cloudevents.md:29` | reading |
| `CONTEXT.md` has no entry for this context. | `CONTEXT.md:20` | reading |
| Changes to publishers and all events of the holder context have no integration event; the documentation does not say so. | `docs/integration-events.md` | reading |

### Improvements

- Show per publisher whether its worker runs and the last failure.
- Retry failed deliveries, or let a publisher catch up from the history.
- Find publishers at start from their events, not from the view of all.
- Make local network targets a setting, read in one place.

## 4. Choices made for the model

| Question | Choice |
| --- | --- |
| Actors | `api-client` only. Clients of `GET /v0/events` send no command and no modelled query, and the linter refuses an actor nothing names. |
| Reactions | Event handlers, since none sends a command. |
| `event-type-registry` | A domain service: it holds the registered types and decides whether a pattern is known. |
