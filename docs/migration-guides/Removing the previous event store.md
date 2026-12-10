# Removing the previous event store

This guide is for operators and developers updating to the first release in which UniCore no longer has an `event_store`
section. It follows the releases that moved every context to [EventSourcingDB](https://www.eventsourcingdb.io); if you
skipped them, read their guides in this directory first, since each says what of its context is not carried over.

Since the release that moved event publishing, no context read the event store of `event_store` (PostgreSQL, MongoDB or
memory); UniCore only opened it at start to check the events left in it. This release removes it: UniCore neither
opens nor checks it, and the setting is gone.

## 1. Remove the `event_store` section

UniCore refuses to start while the configuration file has an `event_store` section, even an empty one and in any
letter case, or the environment sets `UNICORE__EVENT_STORE` or any `UNICORE__EVENT_STORE__*` variable, such as
`UNICORE__EVENT_STORE__TYPE` or `UNICORE__EVENT_STORE__CONNECTION_STRING`. The error names this guide. Remove them,
including from Helm values, Compose files and secrets that inject the connection string. Do this before you deploy the
new release: it does not start with the configuration of before.

The `production` profile no longer requires a connection string of an event store. UniCore still requires the
`eventsourcingdb` section ([configuration](../configuration/CONFIGURATION.md#eventsourcingdb)).

## 2. The previous database

UniCore no longer connects to the PostgreSQL or MongoDB database of the event store. You can stop it and remove it from
the deployment, but archive it first if anything of before the move of each context matters to you: the events of
before are not carried over to EventSourcingDB, and the previous database is the only record of them. In particular,
keep it for credentials issued before the move of the issuance context: the status lists they name are not in
EventSourcingDB, so their status can neither be read nor changed through UniCore (see
[Migrating the issuance context to EventSourcingDB](./Migrating%20the%20issuance%20context%20to%20EventSourcingDB.md)).

Before you stop or remove it:

- If an application built on UniCore keeps data of its own in the same database, do not stop or remove the database
  before that data is moved: UniCore no longer needs it, but that application may.
- An archive of the previous database holds what UniCore stored there before each context moved: issued credentials
  and their claims, offers, profile and connection data. Restrict access to it as you do to production data, and delete
  it once it is no longer needed.

There is no way back to an earlier release that read the previous database with what was written since: everything
written since each context moved is in EventSourcingDB only.

## 3. Readiness of an application built on UniCore

For developers of an application that embeds `agent_application`: `verify_persisted_events` and
`verify_persisted_events_with` are removed. Call `ApplicationState::mark_ready` once everything of the application has
started; `/readyz` answers `200` from then on, as soon as the projections of every context have caught up. `run` calls it
right after the start. If `mark_ready` is never called, `/readyz` answers `503` for as long as the process runs.

The module `integration_projector` of `agent_application` is now `integration_events`. It has the items of the release
before: `core_integration_events`, `core_integration_event_docs` and `integration_event_docs`, and the re-exports
`ContextIntegrationEvents` and `IntegrationEventGroupDoc` of `shared-kernel`. `core_event_projectors` and the re-export
`EventProjector` are not among them: they went with the release that moved event publishing
([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), section 6).

The key `event_store` of the configuration is refused whoever would read it. An application built on UniCore that read
it for a store of its own has to move that setting to another key.

The crates of the contexts went with the releases that moved them, and the guide of each context says where their
items are now: `agent_holder`, `agent_library`, `agent_kms`, `agent_identity`, `agent_authorization`,
`agent_verification` and `agent_issuance`. Each is replaced by a crate under `bounded-contexts/`. The state types of
the routes (`LibraryState`, `KmsState`, `IdentityState`, `AuthorizationState`, `VerificationState` and `IssuanceState`)
are in `agent_api_http`; `HolderState` is in `bc_holder::state`.

These public crates, modules and items are removed as well, with nothing in their place; each was built on `cqrs-es` or
the previous event store:

- The crate `agent_store` (the MongoDB, PostgreSQL and in-memory stores, the event source and the event verification).
- From `shared-kernel`: the re-export `cqrs_es`; the modules `application_service`, `command_handler`,
  `custom_queries`, `service_registry`, `streaming_event_store`, `test_utils` and `view_repository`; the feature
  `test-utils`; in `integration_event`, `EventProjector`, `ProjectIntegrationEvent`, `collect_projector_docs` and
  `IntegrationEvent::into_projected_cloud_event`; in `event_bus`, `EventBusHandle`, `HistoryAscendingResult`,
  `EventSource`, `EventSourceStream`, `EventHistoryReader`, `SourceEvent`, `Position`, `SubscribePosition`, and
  `EventBusError::Source` and `EventBusError::UnsupportedPosition`.
- From `agent_shared`: the modules `application_state`, `conformance` (added while the contexts moved; no release
  before that has it), `custom_queries` and `generic_query`; in `handlers`, the command and query handlers and
  `CommandHandlerError` (the authorization helpers `authorize_query`, `authorize_command` and
  `authorize_command_operation` stay). `QueryHandlerError::Persistence(PersistenceError)` is now
  `QueryHandlerError::Unexpected(Box<dyn Error + Send + Sync>)`.
- From `agent_api_http`: in `handlers`, everything but `caller`; in `error`, `ErrorWrapper` and the problem mappings
  of the `cqrs_es` errors, `CommandHandlerError` and `EventBusError`.
- From `agent_application`: the module `event_verification` and its re-exports `core_event_verifiers`,
  `EventVerifier`, `EventVerificationReport` and `EventVerificationError`; `EventVerification` and the field
  `ApplicationState::event_verification`.

## 4. What else is gone

- The Docker Compose services `cqrs-postgres-db` and `pg-admin` of `agent_application/docker/compose.yaml`, and
  `agent_application/docker/db/` with `init.sql` and the pgAdmin `pgadmin4/servers.json`.
- The Docker Compose service `fuzz-postgres` of `agent_application/docker/compose.fuzz.yaml`: UniCore under fuzzing
  stores its events in EventSourcingDB only.
- The problem types nothing produced any more: `events#event-bus-lagged` (a subscriber that falls behind gets a `lagged`
  frame, as before), `events#event-bus-closed`, `events#unsupported-position` and `persistence#deserialization-error`.
