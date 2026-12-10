# Findings from modelling the event publishing context

What came up while the `event-publishing` bounded context (`bc-event-publishing`) was written down as an ESDM model:
where the model deliberately differs from the code, where the first draft of the model was wrong, and what the as-is
behaviour turned out to be. The layout follows `model/authorization/FINDINGS.md`. Section 8 lists what the event bus,
its history reader, the streaming event store and the MongoDB change stream provide today, as they are to be replaced
by observing EventSourcingDB.

- **Covered:** the aggregate `event-publisher`, the read model `event-publishers` and its two queries, and how the
  context reacts to events: the workers of the publishers (`supervise-event-publisher-workers`), the delivery of the
  integration events of the library, identity, verification and issuance contexts
  (`forward-<context>-integration-events`) and the server-sent events of `GET /v0/events`
  (`stream-integration-events-as-server-sent-events`), all in
  `model/integration/event-publishing-event-handlers.esdm.yaml`. The webhook receiver and the NATS server are external
  systems in `model/event-publishing/external-systems.esdm.yaml`.
- **How the model is checked:** `bounded-contexts/bc-event-publishing/src/conformance.rs` compares names with the
  code, checks that each error variant that wraps no other enum is named by exactly one invariant, runs every scenario
  of the aggregate with the `cqrs-es` test framework, answers every read-model scenario through the routes of
  `agent_api_http`, validates the scenario data against the model's schemas, and fails on an aggregate, read model,
  invariant, command, event or query that no test runs. The event handlers are prose that no test runs; the existing
  tests of the crate and of `agent_api_http` cover the workers and the server-sent events.
- **Rule:** the model describes `bc-event-publishing` as it is. Sections 1 to 8 were written for the implementation on
  `cqrs-es`; the implementation on `ArchitectureKit` and EventSourcingDB and its cut-over are in sections 9 and 10, the
  differences a client can observe in `BEHAVIOUR-CHANGES.md`. A finding listed here is not fixed by changing the
  model.
- **Size:** 1 aggregate, 5 commands, 5 events, 14 invariants, 42 aggregate scenarios, 1 read model, 2 queries, 9
  read-model scenarios, 6 event handlers, no policy.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the other models.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants, persisted under the kebab-case of the variant (`event-publisher-created`) | kebab-case. An event drops its aggregate's name: `EventPublisherCreated` is `created`, and so on. Commands keep the name of their variant, which is also their serialized tag. `unicore.event-type` is the kebab-case name the events are stored under. |
| Tagging | events and commands are tagged internally, by a member `type` | the data of the scenarios leave `type` out; the test adds it, and removes it from the events the code publishes after checking it is the `event_type` |
| Aggregate state | `EventPublisher::None` or `Configured` | the same, as `None` or `{"Configured": ...}` |
| Errors | `EventPublisherError` wraps `CreateEventPublisherError` and `UpdateEventPublisherError`, which wrap `InvalidEventTypes` and `InvalidPublisherConfig` | one invariant per variant that wraps nothing; a refusal is matched by the innermost variant. `EmptyName` of create and update share the invariant `name-not-empty`. |
| Time | `Utc::now()` in every event | `<time of the command>` in `then`, checked to lie between the start of the run and the check; literal times in `given` |
| Registered event types | the projectors of every context, at start, extended by applications | a fixed list of three types in the test's services (section 6) |
| Local network targets | allowed by the build feature `allow-localhost` | a feature of the model for each setting; the test sets it on the services, whatever the build |
| Update of the description | the HTTP route reads `description` as a double option; the command enum cannot be deserialized so | the scenario data follow the route: left out keeps it, `null` removes it |
| Read model | the view by ID and the view of all | one read model; the queries answer as the routes, with header values redacted and `publisherType` added |
| Workers, server-sent events | queries of the `cqrs-es` framework and tasks on the event bus | event handlers, at most once |
| Event types of EventSourcingDB | none yet | no `cloudevents.type` annotation; it is decided with the new implementation |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | the aggregate, commands, events | the types and enum variants of `bc-event-publishing` | the name inventory |
| `unicore.event-type`, `unicore.aggregate-type` | events, the aggregate | the names the events are stored under | the name inventory, with the kebab-case mapping |
| `unicore.event-version` | events | the version `"1"` of each event | none |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | the read model, the bounded context, the event handlers | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the route | none |

Not in the model:

- the integration events themselves, which are CloudEvents and not events of an aggregate; `docs/integration-events.md`
  lists them. The event handlers name the domain events of the contexts they come from, which the handlers
  `publish-<context>-integration-events` of the library, identity, verification and issuance contexts turn into
  integration events;
- the HTTP layer beyond the `operation_id` of each command and query and what the constraints say.

## 2. Where the first draft of the model was wrong

No scenario of the first draft failed against the code. The scenarios were written after reading the handlers of the
commands, the validation of filters and configurations, the views, the supervisor and the routes; the tests confirmed
them. What changed before the first green run:

| Draft planned | Test or reading showed |
| --- | --- |
| Use `CqrsAdapter` of `agent_shared::conformance` as it was. | It reads and writes externally tagged events and matches a refusal by the outermost error variant. It gained `internally_tagged` and `with_error_variant`; the other contexts use it unchanged. |
| Use `assert_inventory` as it was. | It expects an event to be stored under the name of its variant; these are stored in kebab-case, and the inventory failed for every event. `model-conformance` gained `assert_inventory_with_event_types`, which takes the mapping; `assert_inventory` is unchanged. |
| Lead the read-model scenarios through a context built on the fed views. | Building the context starts a worker for every enabled publisher of the views. The test builds it on empty views and gives it the fed ones afterwards. |
| One event handler for the integration events of all contexts. | `esdm lint` warns about an event handler across contexts without a context mapping. There is one per context the events come from. |

The guard was proved by three changes, each reverted: renaming the event `deactivated` to `paused` in the model failed
the scenarios that name it ("the model has no event `deactivated`"), the read-model scenarios, the scenario data check
("event `deactivated`: not in the model") and the coverage check ("event `paused` of `event-publisher` is published in
no scenario"); changing the expected `natsUrl` of `create-nats-publisher` failed it ("the model expects
\"nats.example.org:4222\", the code has \"nats://nats.example.org:4222\""); removing the command
`activate-event-publisher` failed the name inventory ("command variant `...::EventPublisherCommand::ActivateEventPublisher`
is in the code but not in the model"), every scenario that sends it ("the model has no command
`activate-event-publisher` for this aggregate") and the scenario data check.

## 3. Findings in the as-is behaviour

### Event publishers

| Finding | Where | Verified |
| --- | --- | --- |
| A deleted publisher can be created again under its ID; the aggregate returns to `None` on deletion. Only the route generates IDs, so it happens only with a reused UUID. | `apply`, `create_event_publisher` | test: `create-publisher-after-deletion`, `read-publisher-created-again-after-deletion` |
| The `id` of `create-event-publisher` is not compared with the aggregate ID; the route passes the same value. The views treat an entry whose `id` differs from the aggregate ID as broken and leave it out. | `create_event_publisher`, `is_healthy_for` | reading |
| The command enum deserializes `description: null` of an update as "keep"; the route reads the same JSON as "remove", with `serde_with::rust::double_option`. | `EventPublisherCommand`, `UpdateEventPublisherRequest` | reading; the test builds the command as the route does |
| An update compares the normalized values with the kept ones and publishes nothing when they are equal; activating an enabled publisher and deactivating a disabled one publish nothing either. Deleting always publishes. | the command handlers | test: `update-without-change`, `activate-enabled-publisher`, `deactivate-disabled-publisher` |
| `activated` and `updated` repeat the filter and configuration the publisher has; `updated` repeats `enabled`, which an update never changes. | `activate_event_publisher`, `update_event_publisher` | test: `activate-disabled-publisher`, `update-name-and-filter` |
| A filter pattern is kept as given, trimmed: exact types match ignoring case, so patterns differing only in case are all kept. A pattern of a prefix no registered type has (for example `com.impierce.unicore.connection.*` when only issuance and verification types are registered) is refused. | `KnownEventTypes::validate_and_normalize`, `EventFilter::matches_event_type` | test: `create-http-publisher`, `create-publisher-with-unknown-event-type`; case by reading |
| The placeholder `****` keeps a header's value only for a header the publisher has, matched ignoring case; for another one it stays and is refused as a value. | `with_preserved_headers`, `normalize_http_headers` | test: `update-headers-keeping-redacted-value`, `update-with-redaction-placeholder-for-new-header` |
| Whether local network targets are allowed is fixed when the crate is built (`allow-localhost`); a deployment cannot choose it. | `EventPublisherDomainServices::new`, `EventPublishingContextBuilder::new` | reading |
| A NATS publisher connects without credentials: user information in the URL is refused, and nothing else carries any. | `NatsPublisherConfig::normalized`, `spawn_resilient` | test: `create-nats-publisher-with-http-url` for the URL rule; credentials by reading |
| A worker that cannot be built is logged and skipped; the command succeeds and the publisher reads as enabled without a worker. | `EventPublisherSupervisor::start_or_replace_worker` | reading |
| A deactivated or deleted publisher's worker is stopped after the command, also when nothing was published or the publisher did not exist; `deactivated` and `deleted` stop it again when the query runs. | `SerializedEventPublisherHandler`, `EventPublisherSupervisor::dispatch` | reading |
| All commands of all publishers are handled one at a time per process, under one lock. | `SerializedEventPublisherHandler` | reading |

### Delivery

| Finding | Where | Verified |
| --- | --- | --- |
| Delivery is at most once: an event is sent once, without retry; a failure or non-`2xx` answer is only logged. Events published while a publisher had no worker (disabled, process down, worker starting) are never sent to it. ADR 0008 states the same. | `HttpEventPublisherWorker::run`, `NatsEventPublisherWorker::run` | reading; ADR 0008 |
| Workers run in the process that handled the command. Another instance on the same event store learns of a change only at its next start; with MongoDB, every instance's workers deliver every event, so a publisher on two instances delivers twice. The supervisor's documentation calls this single-replica for v0. | `EventPublisherSupervisor` | reading |
| A worker delivers one event at a time; a target slow to answer (up to 10 seconds) delays the following ones, and after 1024 waiting events the oldest are dropped with a warning. | `HttpEventPublisherWorker::run`, `EventBusHandle` | reading |
| With a store other than MongoDB, only events of this process reach the bus; template events, since the cut-over of the library, from every instance (`publish-template-integration-events`). | `agent_application::lib`, `agent_application::library` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md` does not list the context. | `CONTEXT.md` | reading |
| ADR `0011-stream-based-event-publishers-and-cloudevents.md` is titled "ADR 0010", a number `0010-template-origin-digest-over-canonical-public-content.md` has too. It says publishers dispatch only events whose type is listed exactly; filters also take short types, prefixes and `*`, ignoring case. It describes a configuration `events.types`; publishers are configured through the API instead. | `docs/adr` | reading |
| The context's own events have no integration events, so changes to publishers are not delivered to publishers or server-sent events. | `EventPublisher` has no `ProjectIntegrationEvent` | reading |
| The `/v0/events` route and the publisher routes belong to `agent_api_http::v0::events`; they read the context's views through `EventPublishingContext`, and the server-sent events read the bus directly. | `agent_api_http::v0::events` | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model.
- **Internally tagged events:** `CqrsAdapter` of `agent_shared::conformance` gained `internally_tagged`, which adds the
  tag to the data of the given events and takes it off the published ones, checking it is their `event_type`. The
  other contexts use the externally tagged default.
- **Wrapped errors:** `CqrsAdapter` gained `with_error_variant`, which names the error variant a refusal is matched by.
- **Event types other than the variant:** `model-conformance` gained `check_inventory_with_event_types` and
  `assert_inventory_with_event_types`.
- **Two builds of the crate:** the aggregate scenarios run against the crate under test, whose `pub(crate)` setter of
  the local network switch they need; the read-model scenarios run against `::bc_event_publishing`, the build
  `agent_api_http` uses, through a dev-dependency of the crate on itself. Under `cfg(test)` only `PartialEq` on
  `EventPublisherError` differs.
- **Docker:** no conformance test needs Docker; the NATS test behind `docker-tests` is unchanged.
- **Shared state of the tests:** nothing is written to files. `git status` stays clean after the tests.
- **Query results** are not checked against schemas, as for the other contexts.

## 5. Event sizes and subjects

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The routes take request bodies of up
to 2 MiB (`max_request_body_bytes`); nothing in the context limits a value's length.

| Event | Field | Realistic cause |
| --- | --- | --- |
| `created`, `updated` | `config.headers` | up to 64 headers of any valid length |
| `created`, `updated`, `activated` | `filter.types` | any number of patterns that differ only in case |
| `created`, `updated` | `name`, `description`, `config.targetUrl` | free text of the API client |
| `deactivated`, `deleted` | none | a time only |

How the aggregate ID is formed (EventSourcingDB allows only `A-Za-z0-9_-` in the segments of a subject):

| Aggregate | ID | Chosen by | Other characters |
| --- | --- | --- | --- |
| `event-publisher` | a UUID v4 | `POST /v0/create-event-publisher`; the other routes take any non-empty string without NUL and refuse one that names no publisher | none for the IDs the route generates |

Values in the events that would not fit a subject, should a new implementation use them as one: target URLs, NATS URLs
and subjects (`.`), filter patterns (`.`, `*`).

Events that nothing depends on later, as candidates to leave out of the history (nothing is removed):

- none as a whole: every event changes what the workers run and the routes answer;
- the `filter` and `config` of `activated` and the `enabled` of `updated`, which repeat the state;
- the `id` of `created`, which repeats the aggregate ID.

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which build do the aggregate scenarios run against? | The crate under test, with services built in the test. | `::bc_event_publishing`, whose switch for local network targets is `pub(crate)` | The switch must be set per feature, independently of `allow-localhost`, which `--all-features` turns on. |
| Which event types are registered? | `issuance.credential.offered`, `issuance.credential.issued` and `verification.presentation.verified`, a fake of the registry the application fills from the projectors. It checks the matching rules; it does not check which types the application registers. | The projectors of `agent_application` | A dependency on the application for a list of names. |
| How is time expressed? | Literal times in `given`; a matcher for `<time of the command>` that checks an RFC 3339 time between the start of the run and the check. | Injecting a clock | The code has no clock; no production change is allowed. |
| What are the read-model results? | The JSON bodies of `GET /v0/get-event-publisher-by-id/<id>` and `GET /v0/get-event-publisher-list`; `404` is `null`. | The views | The routes redact headers and reshape the views. |
| How are the events of a read-model scenario assigned to publishers? | Each `created` names the publisher by its `id`; the events after it belong to that publisher. | An ID field in the scenarios | The other events carry no ID. |
| Which fakes for webhook receivers and NATS servers? | None: no scenario delivers. The read-model test builds a context whose views are empty at start, so no worker runs. | A fake receiver per scenario | Delivery is outside the aggregate and the read model; the existing tests of the workers use wiremock and a NATS container. |
| How are the reactions modelled? | Event handlers: one for the workers, one per source context for delivery, one for server-sent events. | Policies | No reaction sends a command. |
| Which actors? | `api-client` only; the server-sent events are an event handler, and their clients no actor of a command or query. | An actor `event-subscriber` | `esdm lint` warns about an actor no command or query names. |
| Placeholders for secrets? | Obvious example values (`Bearer example-webhook-token`, `x-example: example-value`). | Values that look real | Scenario data are documentation. |

## 7. Relations to other contexts

No context mapping: each event handler names the events of one source context, so none crosses two contexts, and
`esdm lint` warns about a mapping that no policy, event handler or read model crosses (`orphan-context-mapping`).

What other contexts use of event publishing:

| Context | Use of event publishing | Where | Kind |
| --- | --- | --- | --- |
| API | Serves the publisher routes and `GET /v0/events`; builds `EventsState` with the context. | `agent_api_http::v0::events` | routes |
| application | Builds the context on the event store, registers the event types of the projectors of every context and of extensions, and checks that the context's stored events deserialize. | `agent_application::lib`, `event_verification` | wiring, start-up check |
| verification (tests) | A test of the redirect route uses an HTTP worker to check that `presentation.verified` is delivered. | `agent_api_http::v0::verification::relying_party::redirect` tests | tests |

What event publishing uses of other contexts:

| Context | Use by event publishing | Where | Kind |
| --- | --- | --- | --- |
| issuance, verification, identity, library | Their integration events, from the event bus, delivered to publishers and server-sent events; their event types, to validate filters. In the model, the handlers `forward-issuance-integration-events`, `forward-verification-integration-events`, `forward-identity-integration-events` and `forward-library-integration-events`. | `EventBusHandle`, `KnownEventTypes::from_projectors` | integration events, published language |
| shared kernel | The event bus, `CloudEvent`, `EventFilter`, the command handler and view repositories. | `shared_kernel` | shared code |
| event stores | The MongoDB change stream and history reader feed the bus and the catch-up of server-sent events. | `agent_store::MongoEventSource` | infrastructure |

## 8. What the event bus and the stores provide

Read from `shared_kernel::event_bus`, `shared_kernel::streaming_event_store`, `agent_store::mongodb`,
`agent_application::lib` and `agent_api_http::v0::events`. These are to be replaced by observing EventSourcingDB; the
table says what each provides to the publishers' workers and to `GET /v0/events`, so that the replacement can provide
the same or record the difference.

### Event bus (`EventBusHandle`)

| Function | Publishers' workers | `GET /v0/events` |
| --- | --- | --- |
| Feeding | Each context registers the bus as a query of the `cqrs-es` framework (`EventBusHandle::query`). After an aggregate's events are committed, the framework dispatches them in the same process, and the bus projects each with `ProjectIntegrationEvent` into a CloudEvent, skipping events without an integration event. With MongoDB, the change stream feeds it as well. Since the cut-over of the library, the template events come from a projection of ArchitectureKit in the application on the template events in EventSourcingDB, a bridge that every instance runs (`publish-template-integration-events`). | the same |
| Identity of an event | `aggregate_type:aggregate_id:sequence`, the same from both feeds; `time` and the caller extensions come from the event's metadata. | the same; the ID is the frame's `id`, with `%`, CR and LF percent-encoded |
| Delivery guarantee | At most once. A tokio broadcast channel of 1024 events: a subscriber more than 1024 behind loses the oldest and gets `Lagged(n)`; publishing never waits for subscribers. Nothing is persisted for a subscriber. | the same for the live part; a `lagged` frame with the number |
| Ordering | The order of `publish` calls in the process: per aggregate, commit order; across aggregates, the order in which the commits' queries ran, interleaved with change stream events. | catch-up in history order, then live order |
| Replay and resume | None for subscribers: a subscription sees only events published after it. | Catch-up from the history (below), by `Last-Event-ID` or the latest `limit` (default 100, at most 1000, 0 for none); the subscription is opened before the history is read. A `truncated` frame carries the ID to resume after. |
| Deduplication | `publish` drops an event whose ID it published within the last 10 minutes, at most 50000 IDs remembered, so the change stream's copy of an event dispatched in process is dropped. | also skips live events whose ID the catch-up sent |
| Filtering | `EventFilter` per subscription, by type only (the publisher's patterns: exact ignoring case, short type, `prefix.*`, `*`). | by types, sources (`/services/<name>` or the bare name), subject, `since` and `until`; an event without time does not match a time bound |

### History reader

| Function | Without MongoDB | With MongoDB (`MongoEventSource` as `EventHistoryReader`) |
| --- | --- | --- |
| What it holds | The last 500 events this process published, in memory, lost at restart. | The stored domain events of the aggregates whose projector is registered, projected again on each read; no template events since the cut-over of the library, which stores them in EventSourcingDB. |
| Order | publish order | the `_id` of the stored documents, ascending |
| Resume after an ID | events after it; an ID no longer held sets `gap_detected` and returns the latest `limit` | the document of `aggregate_type`, `aggregate_id`, `sequence` of the ID; events after its `_id`; not found sets `gap_detected` |
| Limits | `limit` | `limit`, and at most 10000 documents examined per request; types, `since` and `until` are applied after reading, `sources` maps to aggregate types and `subject` to the aggregate ID before; `truncated` and `resume_after` report a cut |
| Failures | none | a database error answers `500` |

The publishers' workers do not use the history.

### MongoDB change stream (`MongoEventSource` as `EventSource`)

| Function | Behaviour |
| --- | --- |
| What it observes | Inserts into the `events` collection by any process, projected into CloudEvents with the registered projectors; events without an integration event are skipped. |
| Start | From now (`SubscribePosition::Live`) at the start of the process: events written while the process was down are not fed to the bus. |
| Resume | After a broken stream, from the resume token of the last projected event; after three failed resumptions, from now, losing what was written in between. Reconnection backs off from 100 ms to 10 s. |
| Delivery guarantee | At most once into the bus, and at most once from there. |
| Purpose | Feeds the bus with events of other instances on the same database; for events of this process it is a second copy that deduplication drops. |

### Streaming event store (`StreamingEventStore`)

It loads an aggregate by applying its events while reading them from a MongoDB stream, and refuses a stream with a
gap in the sequence; committing and loading events are those of `cqrs-es`. With MongoDB it loads the `event-publisher`
aggregate like every other one; it provides nothing to the workers or the server-sent events. The context's views are
updated by the queries of the framework after each commit, in process; at start, the workers of enabled publishers
are started from the views, choosing per publisher the more recently changed of its entry by ID and its entry in the
view of all.

## 9. New implementation

`bc-event-publishing` on `ArchitectureKit` 1.0.2 and EventSourcingDB 1.3.0, next to the aggregate on `cqrs-es` in the
same crate until the cut-over: `publisher.rs` (events, state, commands, deciders, subjects), `facade.rs`, `access.rs`,
`read_model.rs`, `stream.rs` (the integration event stream), `workers.rs`. Both passed the model at `01ddceff`.

### How it is checked

`src/conformance.rs` runs every aggregate scenario of both features against the deciders (`architecturekit::testing`),
every read-model scenario against the projection `EventPublishers` with the answers turned into the DTOs of
`agent_api_http`, checks the event types against the `cloudevents.type` annotations, the registered schemas against
the model (`src/schemas.json`), the scenario data against both, and that every error variant that wraps none is named
by one invariant (`TooLarge` by the description of the aggregate). `src/eventsourcingdb_tests.rs` runs the facade and
the workers against a real database, `src/stream_tests.rs` the stream, `agent_api_http::v0::events::sse_tests` the
server-sent events, `agent_application/tests/eventsourcingdb.rs` all of it through the router. Each database test
passed ten runs alone (`--exact`).

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Subjects and event types | `/event-publishing/event-publisher/<ID>`; `com.impierce.unicore.event-publishing.event-publisher.<event>`. The ID is the UUID the facade generates (an `IdSource` of the settings; the route generated it before), used as it is. An ID a caller sends to the other routes that cannot be a segment names no publisher: `404`, as before for any unknown ID. | A hashed segment of the ID | Only the facade creates publishers, always with a UUID; no ID a caller chooses becomes a subject. |
| Events | The five events of the model, unchanged, with `occurred_at` from the clock of the settings; `created` keeps the `id`, `updated` the `enabled` and `activated` the filter and configuration they repeat (section 5). | Drop the repeated values, take the time of the stored event | The model and the read model stay as they were; the repetitions cost a few hundred bytes per event. |
| Clock | A `Clock` (`Arc<dyn Fn() -> DateTime<Utc>>`) in the settings, `Utc::now` in production; tests inject a fixed or counting one. | The time EventSourcingDB stores | The event's own time is set by the database after the decision; the deciders need it to decide the answer of `created`. |
| E1: the lock of all commands | Removed. Every command declares "state as read" on its publisher's subject; the store decides a command again after a conflict, up to `CONFLICT_RETRIES` (3) times, so two commands on one publisher both take effect as under the lock (P-B-8). The workers need no serialisation: they follow the publisher events in the order stored, in one projection. | Keep a per-process lock; no retries and `503` for every conflict | A precondition gives the guarantee per publisher on every instance, which the lock gave per process only; retrying keeps the answers of before for concurrent updates. |
| Size | Every event is checked with `EventSize` before it is written; too large is `EventPublisherError::TooLarge`, `413` `events#event-publisher-too-large`. Measured: a single header value of 64,561 bytes fits with the fields of the tests (`a_publisher_too_large_for_an_event_is_refused`). | Limits on each field | The 64 KiB limit of the event is what matters; the fields of section 5 share it. |
| Answers | Creating answers from the `created` written; updating from the state the command was decided on, with the event written, without a second read (P-B-20); the other commands with the ID. | The read model, as before | Rule of `model/MIGRATION.md`; an update without change writes nothing and answers the state read. |
| Read model | `event-publishers`, in memory, every publisher that exists by ID, its header values included (redacted by the queries); a deletion takes it out. Bounded by the publishers API clients create and do not delete. The routes wait up to 5 seconds (`READ_YOUR_WRITES`) for it after a command. | Keep deleted publishers, as the views did | The views kept them only to hide them. |
| Authorization | `Access` of the context, the operation names of before (`event_publishing.publishers.*`); a command asks for the ID, a query for the ID or none. | `ApplicationContext` of `shared-kernel` | As the other contexts. |
| Member order | Header names are lowercased and kept in a `BTreeMap`, already in lexicographic order, as EventSourcingDB stores them: not observable. `filter.types` is an array: order kept. The integration events are built from typed structs: their payloads keep the order of their fields; values decoded from stored data (the `presentations` of `presentation.verified`) have lexicographic member order, as since the cut-over of verification. | An order field | Nothing new to record for the open decision of `model/MIGRATION.md`. |
| Free tier | One event per publisher command; nothing per delivery, per server-sent event connection or per position. | | 25,000 events for all contexts. |

## 10. Cut-over

The routes of the publishers call `bc_event_publishing::facade::EventPublishing`; `GET /v0/events` and the workers read
the integration event stream; the application starts the stream after every context that has integration events, then
the context and its workers (`agent_application/src/event_publishing.rs`). Deleted: the aggregate, commands, events,
views, supervisor, context builder and services of `cqrs-es` in `bc-event-publishing`, the bridges `TemplateBridge`,
`ConnectionBridge`, `VerificationBridge` and the three bridges of `IssuanceTasks`, the types `VerificationTasks` and
`IssuanceTasks` themselves, `EventProjector::documented` in `agent_application::integration_projector`, the event bus of the
application, its attachment of the MongoDB change stream and its history reader. The event type lists of the contexts
replace the projectors for the filters (E7) and for `docs/integration-events.md`, which is generated unchanged.

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| E2: what replaces the event bus | `IntegrationEventStream`: a resumable projection of `ArchitectureKit` on `/`, recursively, whose position lives in memory and starts at the last event stored when the instance starts, turning each stored event into zero or one CloudEvent with the pure function of each context (`ContextIntegrationEvents` of `shared-kernel`: the documentation, whose variants are the type list, the types of the stored events it reads, and `fn(event type, data) -> Result<Option<CloudEvent>, serde_json::Error>`, exposed as `INTEGRATION_EVENTS` by `bc-issuance`, `bc-library`, `bc-identity` and `bc-verification`). It fans them out over a broadcast channel of 1,024 (`FanOut`); the workers and the server-sent events subscribe through the `EventBus` port; nothing publishes into it. It is supervised and part of `/readyz`. The holder, key management, authorization and event publishing contexts publish no integration events: they register none. | Keep the bus and feed it from EventSourcingDB | `model/MIGRATION.md`: patterns that only provide what EventSourcingDB offers are removed. |
| E3: server-sent events | Subscribe to the stream first; read the catch-up from EventSourcingDB (`IntegrationEventStream::catch_up`, through the stream's own `Store`, never a bare client of the database): after the `Last-Event-ID` position, oldest first, up to `limit`, or the latest `limit` newest first, filters applied to the integration events; then the live events, skipping one at or before the end of the catch-up's range, the last event stored when it was asked, also after a cut without a cursor (P-B-16); after a cut with a cursor the response ends (P-B-22). Frames, limits, `lagged` and `truncated` unchanged. `gap_detected` becomes an unknown `Last-Event-ID`: not a decimal number, or after the last event (P-B-3). | A cache of recent events | No history in memory; the database is the history. |
| E4: ID of an integration event | The stored event's ID, bare (`"1234"`): unique across contexts in the one database, a position usable as `Last-Event-ID`, comparable as a number. `time` is the stored event's time; `subject` is the real ID from the event data; the `sources` filter matches `source` as before (`/services/<name>` or the bare name). Breaking for stored `Last-Event-ID`s and for clients that parse IDs (P-B-1). | `<source>:<ID>` | The `source` is in the event already; a bare number needs no parsing to compare positions. |
| E5: delivery guarantee | At most once (ADR 0008): a worker gets the events fanned out after it subscribed; events while it did not run are not sent (P-B-7). Not built: a position per publisher kept in EventSourcingDB (a resumable projection per worker whose checkpoint is an event), which would give at least once. Its cost: an event per stored position, against the free tier's 25,000 events for every context; one per delivered event would double the events of a deployment per publisher, one every N events or seconds would redeliver up to N events after a restart. | At least once | Decision of the brief; the free tier. |
| E6: several instances | Every instance observes everything: the server-sent events of every instance are complete; a publisher enabled while two instances run delivers twice, as with MongoDB before; the workers follow the publisher events of any instance without a restart (`changes_through_another_instance_take_effect`, P-B-6). | One instance runs the workers | No leader election exists; the free tier has no room for a lease per instance. |
| E7: filter validation | `KnownEventTypes::from_contexts` with the type lists of the stream; the registry is filled at start and not extended. | Projectors | They are removed. |
| Further contexts | `state_with_integration_events(subject, contexts)` takes the `ContextIntegrationEvents` of contexts an application adds; the stream, the filters and `integration_event_docs` take them after the core contexts (P-B-17). `state` and `state_with_holder_services` keep their signatures. | A parameter of `state`; an options struct | The smallest addition to the construction of the state; callers of `state` do not change. |
| E8: sensitive payloads | Offer IDs, pre-authorized and transaction codes, credentials, claims and presentations are in the integration events as before; no new log line carries them: the stream and the workers log IDs (event IDs, publisher IDs), hosts and counts only. | | `docs/logging/README.md`. |
| Workers | `PublisherWorkers`: at start, the publisher events are read and every enabled publisher gets a worker; a resumable projection of the publishers' subjects, from the last event read on, then starts, keeps, replaces and stops workers as the events come. The rules of the supervisor before are ported (`workers::tests`): a worker with an unchanged filter and configuration is kept, the old one stops before the new one starts, a worker that cannot be built is logged by its error category. | Start workers from the commands this instance handles | E6. |
| Events of before | Not carried over (P-B-11): publishers are created again after the update; the aggregate type `event_publisher` is accepted unread by the verification of persisted events, until the removal of the event store (`model/BEHAVIOUR-CHANGES.md`, B-36). | An import | As the other contexts, by decision of the team; an import was not asked for. |
| The event store of `cqrs-es` | No context reads it at run time. The application still opens it, for PostgreSQL and MongoDB, only to verify the events left in it (`EventVerification`, `event_verification`), whose verifiers accept every aggregate type unread. | Remove it now | Deleting `event_verification`, `agent_store` and the `event_store` section is step 9, which is done (`model/BEHAVIOUR-CHANGES.md`, B-36). |

### Section 8, row by row

| What the bus and the stores provided | What provides it now |
| --- | --- |
| Feeding: queries of `cqrs-es`, the change stream, the bridges | The stream observes every stored event of every context; the contexts publish into nothing. |
| Identity of an event: `aggregate_type:aggregate_id:sequence` | The stored event's ID (P-B-1); `time` the stored event's time; no caller (since the contexts' cut-overs). |
| Delivery guarantee: at most once, broadcast of 1,024, `Lagged(n)` | The same: a broadcast of 1,024, `EventBusError::Lagged(n)`, a `lagged` frame with the number (`a_live_subscriber_that_falls_behind_gets_a_lagged_frame`). |
| Ordering: publish order in the process | The order the events were stored, the same on every instance. |
| Replay and resume: none for workers; catch-up from the history | The same for workers (E5); the catch-up reads the database (P-B-2). |
| Deduplication: 10 minutes, 50,000 IDs | Not needed: one source; the live events in the range of the catch-up are skipped by position (P-B-5, P-B-16). |
| Filtering: by type for workers; types, sources, subject, `since`, `until` for server-sent events | Unchanged (`EventFilter`), applied to the integration events of the stream and the catch-up. |
| History reader without MongoDB: last 500 events of the process | The database: every stored event, of every instance. |
| History reader with MongoDB: stored events of the registered projectors, 10,000 documents per request, `gap_detected` | The database, all contexts, at most 10,000 stored events read per request (`MAX_EVENTS_READ_PER_CATCH_UP`, P-B-15); an unknown ID (P-B-3). |
| Change stream: events of other instances, resume token, three resumptions then live | Observing EventSourcingDB: every instance; after a failure that may pass, the projection reads again from its last event; the kit retries with growing delays and the supervision logs a run that stops. |
| Streaming event store: loads the aggregate from MongoDB | `Store::execute` and `Store::load` of `ArchitectureKit`. |
| Supervisor driven from the command path: the worker of the process that handled a command started or stopped before the route answered | The workers of every instance follow the stored publisher events; the facade of the instance that handles a command waits, within the deadline it shares with the read model, until its workers have followed the events written (`EventPublishing::wait_for_workers`, P-B-14). |
| Views updated in process; workers hydrated from the views at start | The read model is a projection; the workers are started from the stored publisher events. |

### What `ArchitectureKit` and EventSourcingDB lack

- **A position to start from "now":** the kit has no option to start a projection at the end of the stream; the
  stream and the workers use a resumable projection whose in-memory checkpoint is the last event read at start.
- **The last event ID:** read as the first event of a newest-first read of `/`; the database has no call for it.

### Ported tests of the aggregate on `cqrs-es`

| Tests deleted with the code | Now |
| --- | --- |
| The tests of the command handlers and of `apply` (`creating_an_http_publisher_succeeds`, `creating_with_invalid_url_or_unknown_event_is_rejected`, `updating_preserves_redacted_headers_and_skips_unchanged_writes`, `activating_a_paused_publisher_emits_activated_event_with_current_state`, `activating_an_already_enabled_publisher_is_idempotent`, `deactivating_an_active_publisher_emits_deactivated_event`, `deleting_a_publisher_emits_deleted_and_rejects_subsequent_commands`, `applying_activated_updates_enabled_filter_config_and_timestamp`) | Covered by the aggregate scenarios, which run against the deciders (`the_deciders_behave_as_modelled_*`), and by `a_publisher_is_updated_deactivated_activated_and_deleted` |
| The supervisor's tests of starting, replacing, keeping and stopping workers (`activate_event_starts_and_replaces_worker_directly_from_committed_event`, `update_and_delete_events_replace_or_stop_workers_according_to_enabled_state`, `metadata_only_update_retains_running_worker_and_filter_or_config_change_replaces_it`, `finished_worker_is_not_counted_active_and_restarts_on_same_config`, `dispatch_update_with_invalid_headers_aborts_previous_worker_without_leaking_secrets`) | Ported to `workers::tests` (`a_change_of_name_keeps_the_worker_and_a_change_of_filter_or_configuration_replaces_it`, `a_configuration_that_cannot_run_stops_the_worker_before_without_logging_its_secrets`) and covered by `changes_through_another_instance_take_effect`; the restart of a finished worker by an unchanged configuration is kept in `Registry::start_or_replace`, by reading |
| Hydration of workers from the views at start (`hydrate_from_views_*`, `startup_hydration_*`, `build_does_not_start_workers_before_command_handler_creation_succeeds`) | `the_enabled_publishers_have_workers_from_the_start`; the cross-checks between the two views are no longer applicable: there is one read model, and the workers start from the stored events |
| The consistency of the two views and the list query's recovery (`event_publisher_list::*`, `non_created_events_do_not_mutate_uncreated_or_deleted_publisher_view`, `query_by_id_and_list_both_ignore_mismatched_id_views`, `list_projection_recovers_missed_create_from_per_publisher_view_on_update`) | No longer applicable: the read model is one projection of the stored events; the read-model scenarios run against it |
| The lock and cancellation after commit (`caller_cancellation_after_commit_*`, `retry_reconciliation_stops_stale_worker_on_deactivate_ok_and_delete_not_found`, `delete_ok_reconciles_worker_even_without_supervisor_dispatch`, `failed_deactivate_or_delete_does_not_stop_active_worker`) | No longer applicable: there is no lock (E1), a write the kit has begun finishes on a task of its own, and the workers follow the stored events, not the commands; `two_updates_at_the_same_time_both_take_effect` covers concurrent commands |
| `runtime_lifecycle_create_update_deactivate_activate_delete_and_redaction` of the context | `a_publisher_is_updated_deactivated_activated_and_deleted`, `a_created_publisher_is_answered_and_read_with_its_headers_redacted`, `test_event_publisher_http_routes_lifecycle_and_validation` |
| `extend_from_projectors_keeps_variants_when_two_enums_share_the_same_name` | `known_event_types_are_those_of_every_context` |
| `test_committed_create_and_update_return_500_when_view_projection_fails` (`agent_api_http`) | No longer applicable: no answer comes from the read model (P-B-10) |
| The bus-based tests of `GET /v0/events` (`agent_api_http`) and the bridges' tests (`the_bridge_publishes_the_events_after_its_start_numbered_per_*`) | `agent_api_http::v0::events::sse_tests` (the assertions pinned at `9c92a94d`, but for the IDs, and for the times, which are those the database stored the events at, read back where the pins set them: in the `time` of a frame and the bounds of the closed `since`/`until` window; the byte equality of a frame's `data` and the clamp of `limit` to 1000 are pinned again; the deduplication between catch-up and live events is pinned by `a_live_event_in_the_range_of_the_catch_up_is_skipped`), `stream_tests`, and the application tests that pin the payloads, types and subjects |
