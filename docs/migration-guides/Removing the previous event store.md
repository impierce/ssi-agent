# Removing the previous event store

This guide is for operators and developers updating to the first release in which UniCore no longer has an `event_store`
section. It follows the releases that moved every context to [EventSourcingDB](https://www.eventsourcingdb.io); if you
skipped them, read their guides in this directory first, since each says what of its context is not carried over.

Since the release that moved event publishing, no context read the event store of `event_store` (PostgreSQL, MongoDB or
memory); UniCore only opened it at start to check the events left in it. This release removes it: UniCore neither
opens nor checks it, and the setting is gone.

## 1. Remove the `event_store` section

UniCore refuses to start while the configuration file has an `event_store` section, even an empty one and in any letter case, or the environment sets
`UNICORE__EVENT_STORE` or any `UNICORE__EVENT_STORE__*` variable, such as `UNICORE__EVENT_STORE__TYPE` or
`UNICORE__EVENT_STORE__CONNECTION_STRING`. The error names this guide. Remove them, including from Helm values, Compose
files and secrets that inject the connection string.

The `production` profile no longer requires a connection string of an event store. UniCore still requires the
`eventsourcingdb` section ([configuration](../configuration/CONFIGURATION.md#eventsourcingdb)).

## 2. The previous database

UniCore no longer connects to the PostgreSQL or MongoDB database of the event store. You can stop it and remove it from
the deployment, but archive it first if anything of before the move of each context matters to you: the events of
before are not carried over to EventSourcingDB, and the previous database is the only record of them. In particular,
keep it for credentials issued before the move of the issuance context: the status lists they name are not in
EventSourcingDB, so their status can neither be read nor changed through UniCore (see
[Migrating the issuance context to EventSourcingDB](./Migrating%20the%20issuance%20context%20to%20EventSourcingDB.md)).

There is no way back to an earlier release that read the previous database with what was written since: everything
written since each context moved is in EventSourcingDB only.

## 3. Readiness of an application built on UniCore

For developers of an application that embeds `agent_application`: `verify_persisted_events` and
`verify_persisted_events_with` are removed. Call `ApplicationState::mark_ready` once everything of the application has
started; `/readyz` answers `200` from then on, as soon as the projections of every context have caught up. `run` calls it
right after the start. The module `integration_projector` is now `integration_events`, with the same items.

## 4. What else is gone

- The Docker Compose services `cqrs-postgres-db` and `pg-admin` of `agent_application/docker/compose.yaml`, and
  `agent_application/docker/db/init.sql`.
- The problem types nothing produced any more: `events#event-bus-lagged` (a subscriber that falls behind gets a `lagged`
  frame, as before), `events#event-bus-closed`, `events#unsupported-position` and `persistence#deserialization-error`.
