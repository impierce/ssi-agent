# Migration of the bounded contexts

Plan and state of moving every bounded context from `cqrs-es` to ArchitectureKit and EventSourcingDB. It is the place
to look first when work is picked up again. Decisions and findings are in the files named below, not here.

## Goal

No dependency on `cqrs-es`, the MongoDB and Postgres event stores and the crates around them. Every context is
described by the ESDM model in `model/` and checked against it.

## Steps per context

Each context goes through the same steps, on a branch of its own that is stacked on the one before.

| Step | Result | Check |
| --- | --- | --- |
| 1. Model as is | `model/<context>/`: aggregates, commands, events, invariants, read models, queries, actors, policies, scenarios | `esdm lint`; name inventory and every scenario against the existing crate |
| 2. New implementation | `bounded-contexts/bc-<context>` on ArchitectureKit and EventSourcingDB | the same scenarios; database tests against a real EventSourcingDB |
| 3. Port and adapters | the HTTP handlers call a port; the existing implementation stays the default, the new one runs when the configuration has the `eventsourcingdb` section | existing API tests against both adapters; generated OpenAPI files unchanged unless recorded |
| 4. Review | findings of independent reviewers worked off | all suites; CI |

The existing implementation of a context is removed only in the last step of the whole migration, once every
context runs on the new one. Until then both run side by side and are compared.

## Rules

- The model describes the new implementation. Where the existing one differs, it carries a tested list of known
  differences.
- Bugs of the existing behaviour may be fixed in the new implementation. Every behaviour that differs is recorded
  in the context's `BEHAVIOUR-CHANGES.md`, with a test that ties the bug fixes to scenarios. Design questions are
  recorded, not decided.
- Decisions, workarounds and findings go into the context's `FINDINGS.md`.
- The existing path must not change for any client.

## Records

| Context | Findings and decisions | Behaviour changes |
| --- | --- | --- |
| Across contexts, and `holder` | `model/FINDINGS.md` | `model/BEHAVIOUR-CHANGES.md` |
| Every further context | `model/<context>/FINDINGS.md` | `model/<context>/BEHAVIOUR-CHANGES.md` |

## Order and state

| # | Context | Crate today | Aggregates | Commands | State |
| --- | --- | --- | --- | --- | --- |
| 1 | holder | `agent_holder` | 3 | 6 | steps 1 to 4 done |
| 2 | library | `agent_library` | 2 | 22 | step 1 started |
| 3 | key management | `agent_kms` | 2 | 5 | not started |
| 4 | identity | `agent_identity` | 4 | 25 | not started |
| 5 | authorization | `agent_authorization` | 4 | 8 | not started |
| 6 | verification | `agent_verification` | 1 | 3 | not started |
| 7 | issuance | `agent_issuance` | 7 | 27 | not started |
| 8 | event publishing | `bc-event-publishing` | 1 | 2 | not started |
| 9 | removal of the existing implementations, `agent_store` and the `cqrs-es` parts of `shared-kernel` | | | | not started |

Why this order: `library` has no external calls, so it shows the new stack with decisions that depend on state
alone. Key management and identity follow because the later contexts sign through them. Issuance is last among the
contexts with HTTP routes because it reacts to the others and needs the event bus fed from EventSourcingDB, which
event publishing shares.

## Open across contexts

- Shared pieces of `bc-holder` (test database, size check, authorization helpers of the port) are to move into a
  crate of their own before the third context copies them.
- The event bus, server-sent events and integration events read the existing event stores; they need a source that
  observes EventSourcingDB before a context that publishes there is switched.
