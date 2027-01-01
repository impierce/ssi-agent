# UniCore model

An [ESDM](https://www.esdm.io) 0.15.0 model, in YAML, of the bounded contexts of UniCore. It describes the code as it is
on `beta` at `ad42321`, not as it should be. What is odd, missing or could not be modelled is in the findings documents,
starting with [`FINDINGS.md`](FINDINGS.md).

## Layout

| Path | Content |
| --- | --- |
| `<context>/` | bounded context, actors, aggregates with commands and events, scenarios, read models, queries, entities, value objects, domain services, `FINDINGS.md` |
| `integration/` | what spans aggregates or contexts: policies, event handlers, context mappings |
| `stories/` | domain stories: issuing, holding, verifying and identity from the user's side |
| `domain.esdm.yaml`, `subdomains.esdm.yaml`, `external-systems.esdm.yaml` | the domain, its subdomains, external systems more than one context uses |
| `schemas/` | the ESDM schemas of version 0.15.0, which the files declare |

Annotations (`unicore.*`) link the elements to Rust types, event types, operations and `operation_id`s.

## Contexts

| Context | Aggregates | Commands | Events | Invariants | Scenarios | Read models | Queries |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [Authorization](authorization/FINDINGS.md) | 4 | 8 | 8 | 9 | 50 + 20 | 4 | 5 |
| [Event publishing](event-publishing/FINDINGS.md) | 1 | 5 | 5 | 14 | 42 + 9 | 1 | 2 |
| [Holder](holder/FINDINGS.md) | 3 | 6 | 7 | 10 | 31 + 19 | 3 | 8 |
| [Identity](identity/FINDINGS.md) | 4 | 25 | 25 | 30 | 174 + 51 | 4 | 12 |
| [Issuance](issuance/FINDINGS.md) | 7 | 27 | 30 | 30 | 128 + 50 | 7 | 17 |
| [Key management](key-management/FINDINGS.md) | 2 | 5 | 5 | 9 | 39 + 13 | 2 | 3 |
| [Library](library/FINDINGS.md) | 2 | 23 | 22 | 26 | 160 + 20 | 2 | 5 |
| [Verification](verification/FINDINGS.md) | 1 | 3 | 5 | 4 | 21 + 10 | 1 | 3 |
| **Total** | 24 | 102 | 107 | 132 | 645 + 192 | 24 | 55 |

Scenarios: of the aggregates + of the read models. Besides: 13 policies, 10 event handlers, 3 context mappings, 5
external systems, 6 subdomains, 8 domain stories.

## Use

```sh
esdm lint -d model
esdm view -d model
```

The linter prints nothing when the model is valid. `.github/workflows/lint-model.yaml` runs it on every pull request and
fails on warnings too.

## In step with the code

`agent_application/tests/model.rs` compares the model with the code:

- Every aggregate, command and event in the code is in the model, and the other way round, by its Rust path. The names
  aggregates and events are persisted under match as well.
- Every HTTP operation is named by an `openapi-operation-id` in the model, and each of those exists in
  `openapi-full.yaml`.

So a new command, event or operation fails the test until it is added here, or to the list of exceptions in the test with
a reason. Not checked: queries without an HTTP operation, the fields of commands and events, and whether descriptions,
rules and scenarios are right.

```sh
cargo test -p agent_application --test model
```
