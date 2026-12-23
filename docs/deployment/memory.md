# Memory

## Recommended requests and limits

| Resource | Value |
| --- | --- |
| Memory request | `128Mi` |
| Memory limit | `512Mi` |

These values were measured on the previous foundation, with a MongoDB event store (see [Measurements](#measurements)),
and have not been measured again since every context runs on EventSourcingDB. There, an idle instance used about
45 MiB; under sustained load from 16 concurrent clients (template changes, credential and offer creation, catalog
changes and list requests), memory peaked at 324 MiB and returned to about 80 MiB within seconds after the load ended.
See [What memory grows with](#what-memory-grows-with).

## What memory grows with

- **Read models.** Every context keeps its read models in memory, built from all of its events at start and kept up
  to date by projections. They hold everything a context recorded unless a projection takes it out, so memory grows
  with the credentials, offers, templates and other records of a deployment, on every instance. The issuance context
  keeps every credential with its claims and signed credential and every offer with its codes
  (`model/issuance/FINDINGS.md`, section 8).
- **Startup.** Each context reads all of its events to build its read models before UniCore is ready.
- **Commands.** A command reads the events of its subject to decide, so a subject with many events, such as the server
  config, costs more per command.

## Allocator

The agent uses [jemalloc](https://jemalloc.net) on Linux and macOS. On Linux, including the Docker image, a background
thread returns freed memory to the system after one second, so resident memory falls back after a burst instead of
staying at its peak. The options can be overridden with the `_RJEM_MALLOC_CONF` environment variable, e.g.
`_RJEM_MALLOC_CONF=dirty_decay_ms:5000`. Other platforms use jemalloc's defaults, since jemalloc supports the
background thread only on Linux.

## Measurements

Measured on the previous foundation, with a release build against MongoDB, on a copy of an event store with 2,357 events, 258 of them server config
events (13 MB). Values are resident memory.

| Scenario | Before | After |
| --- | --- | --- |
| Idle after startup | 244 MiB | 45 MiB |
| 200 template edits outside the credential configuration, 4 clients: peak | 1.29 GB | 66 MiB |
| 200 title changes of published templates, 4 clients: peak / 10 s later | 1.63 GB / 1.67 GB | 161 MiB / 53 MiB |
| Mixed load, 16 clients, 3 minutes: peak / 10 s later | 1.53 GB / 1.51 GB | 324 MiB / 81 MiB |
| Mixed load, 16 clients, 3 minutes: requests completed | 6,847 | 12,721 |
