# EventSourcingDB

What the bounded contexts on [ArchitectureKit](https://docs.eventsourcingdb.io/docs/architecturekit) and
EventSourcingDB share. Each context builds its own `Store` and projections; this crate holds what is the same for
all of them.

| Module | What |
| --- | --- |
| `connection` | The client, source and start timeout from the `eventsourcingdb` section of the configuration. |
| `id` | `SubjectId`, an ID that is a segment of a subject and keeps every subject of its context within 1,024 characters. |
| `size` | `EventSize`, whether an event fits into the 64 KiB the database takes. |
| `execute` | Executing a command with the log lines the command handler of `cqrs-es` wrote, and `classify`, which tells a refusal of the decider from a failure of the store. |
| `read_your_writes` | Waiting until a view shows what a command wrote, and finding a written event. |
| `test_database` | A real database for tests (feature `test_utils`): the binary that `EVENTSOURCINGDB_BINARY` names, or else a container of `thenativeweb/eventsourcingdb`. |

The package shares its name with the client SDK, on which ArchitectureKit depends. Name it with its version in
Cargo commands, as in `cargo test -p eventsourcingdb@0.1.0`.
