# Event Store Infrastructure

What the bounded contexts share to store their events.

## Available Stores

- **eventsourcingdb** — what the bounded contexts on ArchitectureKit and EventSourcingDB share: connecting from the
  `eventsourcingdb` section, subject IDs, the size check, executing a command with its log lines, telling a refusal
  from a store failure, reading one's own writes, supervising projections, and a database for tests

Every bounded context runs on EventSourcingDB
([ADR 0013](../../docs/adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md)). Each one builds its own
`Store`, deciders and projections with this crate; there is no other store to choose.
