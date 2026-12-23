# ADR 0013: ArchitectureKit and EventSourcingDB as the Foundation of Every Context

**Status**: Accepted  
**Date**: 2026-12-03  
**Context**: How every bounded context stores its events, builds its read models and publishes integration events.
Supersedes [ADR 0008](./0008-event-publisher-delivery-guarantees-and-lag-handling.md),
[ADR 0011](./0011-stream-based-event-publishers-and-cloudevents.md) and
[ADR 0007](./0007-soft-deleted-views-hidden-by-application-queries.md).

---

## Context

UniCore was built on `cqrs-es`: aggregates in an event store chosen with `event_store` (PostgreSQL through
`postgres-es`, MongoDB through `mongo-es`, or memory), views in view repositories of the same store, an in-process
event bus fed by a query of every aggregate, a streaming event store for its history, and a verification of the
persisted events at start. Much of this code only provided what an event store with subjects, preconditions and
observation offers itself.

The eight bounded contexts moved, one at a time, to [ArchitectureKit](https://docs.eventsourcingdb.io/docs/architecturekit)
and [EventSourcingDB](https://www.eventsourcingdb.io) (`model/MIGRATION.md`). After the last one, nothing read the
previous event store any more.

---

## Decision

Every bounded context (`bounded-contexts/bc-*`) runs on ArchitectureKit and EventSourcingDB, in the one database of the
`eventsourcingdb` section. The previous foundation is removed: `cqrs-es`, `postgres-es`, `mongo-es`, `agent_store`,
the MongoDB store crate, the `cqrs-es` parts of `shared-kernel` and `agent_shared`, the verification of persisted
events and the `event_store` section, which the start now refuses.

- **Write model.** A command is decided by a decider of its context against the state read from its subject, and
  written with a precondition on that state. What is the same for every context (connection, subject IDs, size check,
  executing a command with its log lines, telling a refusal from a store failure, reading one's own writes, supervising
  projections) is in `infrastructure/stores/eventsourcingdb`.
- **Subjects.** Each context names its subjects under a namespace of its own. A context whose IDs are chosen by callers
  names its subjects by a segment derived from the ID (`hashed_segment`).
- **Event size.** An event takes at most 64 KiB. A payload that does not fit is refused, and nothing is stored outside
  the events.
- **Read models.** Read models live in memory, built by projections that observe the database. Every instance builds
  them from all events at start and follows the events of every instance. `/readyz` answers `200` once every
  projection has caught up and the application called `mark_ready`. A read model hides what its context deletes in
  its queries; there are no view repositories.
- **No client access to the database.** Everything a client needs goes through UniCore's API, also where that is a
  thin layer over the database, such as server-sent events.
- **Integration events.** The integration event stream (`bc_event_publishing::stream::IntegrationEventStream`)
  observes the database from the last event stored when the instance starts, turns each stored event into zero or one
  CloudEvent with the pure function of its context (`INTEGRATION_EVENTS`, a `shared_kernel::ContextIntegrationEvents`),
  and fans them out to the workers of the event publishers and the server-sent events through the `EventBus` port.
  The ID of an integration event is the ID of its stored event. The catch-up of server-sent events reads the
  database.
  - Delivery to publishers is at most once. The stream's position lives in memory and is not stored: an event stored
    while no instance ran reaches no worker.
  - Every instance observes everything: server-sent events are complete on each instance, and a publisher delivers
    once per running instance.
- **Licence.** EventSourcingDB runs on its free tier, an evaluation licence of at most 25,000 events, which every
  context shares. UniCore runs on the free tier for now; unlimited use requires a licence of EventSourcingDB.

---

## Rationale

- Subjects, preconditions and observation replace the event bus, its history reader, the streaming event store, the
  view repositories and the verification of persisted events, which existed to provide them.
- One database for every context gives integration events one order and one ID space, so an event ID is a position a
  client can resume from.
- At most once delivery and positions in memory keep the free tier's events for the contexts: a stored position per
  publisher would cost an event per position written.

---

## Alternatives Considered

### Keep `cqrs-es` with a store for EventSourcingDB

Keeps aggregates and view repositories, but also every pattern that only exists to provide what EventSourcingDB
offers, and a second model of consistency next to the database's preconditions.

### At least once delivery with a position per publisher in EventSourcingDB

Gives redelivery after a restart. Costs an event per stored position against the 25,000 events of the free tier, or
redelivers up to N events after a restart when the position is stored every N events.

### One instance runs the workers

Would avoid duplicate deliveries with several instances, but needs leader election, which does not exist, and a lease
per instance, for which the free tier has no room.

---

## Consequences

- UniCore does not start without the `eventsourcingdb` section, and refuses a configuration with `event_store`
  (`docs/migration-guides/Removing the previous event store.md`). The previous database is no longer opened.
- The events of before each context's cut-over are not carried over; each context's migration guide says what that
  means for a deployment.
- Read models in memory grow with what a context records, on every instance.
- The free tier's 25,000 events bound a deployment; each context's findings say how many events its commands write.
- Tests that need EventSourcingDB run in every test run, against the binary `EVENTSOURCINGDB_BINARY` names or else a
  container, not behind a feature. For this database, that departs from section 3 of
  [ADR 0003](./0003-hermetic-test-architecture-and-config-decoupling.md), which puts database tests in feature-gated
  test targets.
- What each context does differently from its implementation on `cqrs-es` is recorded in `model/BEHAVIOUR-CHANGES.md`
  and `model/<context>/BEHAVIOUR-CHANGES.md`; the decisions are in the `FINDINGS.md` next to them.

---

## Related Documentation

- `model/MIGRATION.md`: the order of the migration and what is open across contexts
- `model/event-publishing/FINDINGS.md`, section 10: the decisions on the integration event stream
- `docs/configuration/CONFIGURATION.md`: the `eventsourcingdb` section
