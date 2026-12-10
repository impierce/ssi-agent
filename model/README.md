# UniCore model

An [ESDM](https://www.esdm.io) 0.15.0 model, in YAML, of the whole UniCore domain: eight bounded contexts, written
context by context. It describes the code as it is (for `holder`, `library` and `key-management`, the implementations
`bc-holder`, `bc-library` and `bc-key-management` on ArchitectureKit and EventSourcingDB, which replaced `agent_holder`,
`agent_library` and `agent_kms`): aggregates, commands, events, invariants, read models, queries, actors, policies and
scenarios. Annotations (`unicore.*`) link every element to the code. The tests of each crate load the model and compare
it with the code. The scenarios are the specification that a second implementation on ArchitectureKit and
EventSourcingDB is tested against, and the model is a reference for readers of the domain. The migration plan and its
state are in [`MIGRATION.md`](MIGRATION.md).

## Layout

| Path | Content |
| --- | --- |
| `<context>/` | one directory per bounded context: `bounded-context.esdm.yaml` (language), `actors.esdm.yaml`, `queries.esdm.yaml`, `read-models.esdm.yaml`, one directory per aggregate (`aggregate`, `commands`, `events` and `feature` files), the features of the read models, `FINDINGS.md`, and for `library` and `key-management` `BEHAVIOUR-CHANGES.md` |
| `integration/` | what spans contexts: 13 policies, 10 event handlers, 1 context mapping; files named `<context>-policies`, `<context>-event-handlers` and `<context>-context-mappings`, by the context they belong to |
| `domain.esdm.yaml`, `external-systems.esdm.yaml` | the domain and the external systems of the holder; `event-publishing/external-systems.esdm.yaml` has those of event publishing |
| `schemas/` | the ESDM schemas of version 0.15.0, which the files declare |
| `released-schemas.json` | the schema of every event type as released, by event type; a test of `agent_application` compares it with the schemas the contexts register ([`MIGRATION.md`](MIGRATION.md)) |
| `FINDINGS.md` | findings and decisions of `holder`, and the conventions of the whole model (sections 1, 4 and 6) |
| `BEHAVIOUR-CHANGES.md` | where `bc-holder` differs from the removed `agent_holder` |
| `MIGRATION.md` | plan and state of the migration |
| `RESOLVED-TODOS.md` | TODO comments removed from the code as solved by the migration, each with the reason |
| `AFTER-MIGRATION.md` | what is kept only for the upgrade or to answer as the previous implementation answered, and when each can go |
| `EVENTS.md` | one table over all events, for the review of which belong in the history |

## Contexts

Counts are taken from the files. Scenarios are those of aggregates plus those of read models.

| Context | Crate | Aggregates | Commands | Events | Scenarios | Findings | Behaviour changes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [Holder](holder/) | `bc-holder` | 3 | 6 | 7 | 29 + 16 | [`FINDINGS.md`](FINDINGS.md) (also the conventions) | [`BEHAVIOUR-CHANGES.md`](BEHAVIOUR-CHANGES.md) |
| [Library](library/) | `bc-library` | 2 | 23 | 21 | 157 + 19 | [`library/FINDINGS.md`](library/FINDINGS.md) | [`library/BEHAVIOUR-CHANGES.md`](library/BEHAVIOUR-CHANGES.md) |
| [Key management](key-management/) | `bc-key-management` | 2 | 5 | 5 | 38 + 13 | [`key-management/FINDINGS.md`](key-management/FINDINGS.md) | [`key-management/BEHAVIOUR-CHANGES.md`](key-management/BEHAVIOUR-CHANGES.md) |
| [Identity](identity/) | `bc-identity` | 4 | 25 | 25 | 169 + 49 | [`identity/FINDINGS.md`](identity/FINDINGS.md) | [`identity/BEHAVIOUR-CHANGES.md`](identity/BEHAVIOUR-CHANGES.md) |
| [Authorization](authorization/) | `bc-authorization` | 4 | 8 | 8 | 53 + 20 | [`authorization/FINDINGS.md`](authorization/FINDINGS.md) | [`authorization/BEHAVIOUR-CHANGES.md`](authorization/BEHAVIOUR-CHANGES.md) |
| [Verification](verification/) | `bc-verification` | 1 | 3 | 5 | 22 + 10 | [`verification/FINDINGS.md`](verification/FINDINGS.md) | [`verification/BEHAVIOUR-CHANGES.md`](verification/BEHAVIOUR-CHANGES.md) |
| [Event publishing](event-publishing/) | `bc-event-publishing` | 1 | 5 | 5 | 42 + 9 | [`event-publishing/FINDINGS.md`](event-publishing/FINDINGS.md) | [`event-publishing/BEHAVIOUR-CHANGES.md`](event-publishing/BEHAVIOUR-CHANGES.md) |
| [Issuance](issuance/) | `bc-issuance` | 7 | 27 | 30 | 122 + 49 | [`issuance/FINDINGS.md`](issuance/FINDINGS.md) | [`issuance/BEHAVIOUR-CHANGES.md`](issuance/BEHAVIOUR-CHANGES.md) |
| Total | | 24 | 102 | 106 | 630 + 185 | | |

The numbers in the `FINDINGS.md` files may differ from these where the model changed after they were written; the files
are the source.

## Conventions in brief

The full list with the alternatives not taken is in [`FINDINGS.md`](FINDINGS.md) sections 1, 4 and 6.

- Names are kebab-case. An event drops its aggregate's name where it would repeat it (`created`, not
  `template-created`). Commands keep the name of their Rust variant. The Rust name is an annotation.
- Aggregates are named by their persisted aggregate type, not by the Rust struct.
- A refusal of a command is an invariant of the aggregate, and its rule names the error variant it covers. A scenario
  can only expect a rejection by a named invariant.
- What the HTTP handlers and services do around a command is a constraint on the command. The scenarios show the
  aggregate without it.
- Flows that the code sends after another command, without a subscriber, are policies marked "as is, not a
  subscriber", with delivery at most once.
- Values the code takes from the clock, from randomness, from signing or from the configuration are placeholders in
  angle brackets (`<time of the command>`); the tests supply them or check their form.
- The model describes the code, not the intended behaviour. A finding is not fixed by changing the model.
- The files must not share YAML anchors across documents or merge an anchor that itself merges one: the loader of
  `model-conformance` reads each document on its own and one level of `<<`.
- A description in a flow mapping (`{ type: string, description: ... }`) that contains a comma is quoted; unquoted,
  the text after the comma is a key of the schema. `schema_keys` of `model-conformance` fails on such keys.

## Differences between contexts

The contexts were modelled one after the other and differ in these ways.

| Topic | What differs |
| --- | --- |
| Failures of external calls | In `holder` and `key-management`, constraints on the command, without scenarios; the tests of the crates cover them (in `key-management` the database tests of `bc-key-management`, against a fake provider). In `identity`, `authorization`, `verification` and `issuance`, an invariant per error variant that refuses the command, with scenarios against fakes; outcomes that do not refuse are scenarios too. `event-publishing` has no external call in the aggregate; delivery to webhook receivers and NATS is the side effect of event handlers, without scenarios. `library` has no external call. |
| Error variants and invariants | Every invariant names one error variant of the code in its rule (`event-publishing` shares one invariant between two variants). Only the tests of `authorization`, `verification`, `event-publishing` and `issuance` check that each error variant is named by exactly one invariant (`authorization` and `verification`: but `TooLarge`, which the description of each aggregate names). |
| Implementation checked | `holder`, `library` and `key-management`: `bc-holder`, `bc-library` and `bc-key-management`, the new implementations, alone; until their cut-overs also `agent_holder`, `agent_library` and `agent_kms`, with tested lists of known differences. `identity` and `authorization`: `bc-identity` and `bc-authorization` alone; until their cut-overs also `agent_identity` and `agent_authorization`, with tested lists of known differences. `verification`, `issuance` and `event-publishing`: `bc-verification`, `bc-issuance` and `bc-event-publishing` alone; until their cut-overs also `agent_verification` and `agent_issuance`, with tested lists of known differences, and the event publishing context on `cqrs-es`, with none. Where they differ from the code they replaced is in their `BEHAVIOUR-CHANGES.md`. |
| Event types of EventSourcingDB | `holder`, `library`, `key-management`, `identity` and `authorization` have them (`cloudevents.type`), and no `unicore.event-type` or `unicore.event-version`. The others decide them with the new implementation. |
| Reading the read models | Through the HTTP API of `agent_api_http` where a route answers (`event-publishing`, `issuance`), as the services read the views where none does; `authorization` through `bc-authorization` behind its routes, the consent page through `GET /auth/consent` and the queries by ID through the facade; `holder`, `library`, `key-management`, `identity` and `verification` through the projections of `bc-holder`, `bc-library`, `bc-key-management`, `bc-identity` and `bc-verification`, answered in the shape of the HTTP API, and `library`, `key-management`, `identity` and `verification` also through the HTTP API. The query results are not checked against schemas in any context. |
| Policies | "As is, not a subscriber" in `holder`, `identity`, `authorization`, `verification` and `issuance`. `derive-credential-configurations-from-templates` is the only one that follows another context's events (`TemplateReaction`, a projection of ArchitectureKit on the template events in EventSourcingDB, which the application runs). |
| Integration events | `library`, `identity`, `verification` and `issuance` have `publish-<context>-integration-events`; `event-publishing` has `forward-<context>-integration-events` for each of them. `holder`, `key-management`, `authorization` and the events of `event-publishing` itself have none. |
| Cross-context relations | One context mapping, `issuance-conforms-to-library-templates`. The linter warns about a mapping that no policy, event handler or read model crosses, so the other relations (calls, ports, reads of views) are named in constraints, in actors and in the section "Relations to other contexts" of each `FINDINGS.md`. |
| Features split by configuration | `key-management` (profile), `identity` (public URL, issuer keys), `verification` (signing key), `issuance` (offers by reference, signing) and `event-publishing` (local network targets) have several features per unit, each run with its own services; a test checks that the features run are all there are. |
| Time | `given` events carry literal times. A time the code takes from the clock is a placeholder (`<time of the command>`) that the test checks to be RFC 3339 or to lie between the times before and after the command. The events of `library` carry no time; its read-model features give the n-th `given` event the time 2024-01-01 plus n - 1 days. |
| Build the scenarios run against | The aggregates of `issuance` run against the deciders of `bc-issuance` with the time of the machine, counted IDs and random values from a fixed seed; those of `authorization` against the deciders of `bc-authorization` with the time of the machine; those of `verification` against the deciders of `bc-verification` with the relying party of the test subject; those of `event-publishing` against the crate under test, its read models against `::bc_event_publishing`. |
| Events left out | `DocumentDeleted` of `identity` was in the code of `agent_identity` but published by no command; the model leaves it out, the inventory listed it as left out until the cut-over, and `bc-identity` has no such event. |
| Query names | `get-all-<x>` (`holder`, `library`, `key-management`, `identity`), `list-<x>` (`verification`, `issuance`, and `identity` for services), `get-event-publisher-list`. The tests send these names; they were not unified. |
| Actor names | `api-client` in every context. The authorization context is `authorization-server` in `issuance` and `verification`; the key-management context is `key-management` in `identity`; `wallet` is a caller of the public routes in `authorization`, `issuance` and `verification`; `credential-issuer` in `holder` is also the name of an external system. Other callers are named by their role (`end-user`, `public-resolver`, `public-reader`, `verifier`, `instance`). |

## Annotation keys

| Key | On | Contexts | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | all | name inventory (`model_conformance::inventory`); none in `holder`, `library`, `key-management`, `identity` and `authorization` |
| `unicore.aggregate-type` | aggregates | all; in `holder`, `library`, `key-management`, `identity` and `authorization` the aggregate types of the removed crates | name inventory; none in `holder`, `library`, `key-management`, `identity` and `authorization` |
| `unicore.event-type` | events | all but `holder`, `library`, `key-management`, `identity` and `authorization` | name inventory (`event-publishing` with the mapping to its kebab-case stored names) |
| `unicore.event-version` | events | all but `holder`, `library`, `key-management`, `identity` and `authorization` | none |
| `cloudevents.type` | events | `holder`, `library`, `key-management`, `identity`, `authorization` | `event_types_are_those_of_the_model` in `bc-holder`, `names_are_those_of_the_model` in `bc-library`, `bc-key-management`, `bc-authorization` and `bc-identity` |
| `unicore.operation` | commands, queries | commands: all; queries: all but `authorization`, whose queries are internal | none |
| `unicore.openapi-operation-id` | commands, queries | all | none |
| `unicore.rust-views` | read models | all | none |
| `unicore.rust-fn` | policies, event handlers, a few queries | `integration/`; queries of `authorization` and `identity` | none |
| `unicore.crate` | bounded contexts | all | none |

A command or query that no route serves has no `unicore.openapi-operation-id`; one that is not authorized has no
`unicore.operation`. No element has labels.

## How the model is checked

Lint, with the ESDM binary of version 0.15.0, from the repository root:

```sh
esdm lint -d model
```

It prints nothing for this model, warnings included. CI (`.github/workflows/lint-model.yaml`) fails only on errors.

Conformance tests, one set per crate, in the module `conformance` of each. They load the whole model, so a change to any
file can fail the tests of any context:

```sh
cargo test -p model-conformance -p bc-key-management -p bc-identity -p bc-authorization -p bc-verification \
  -p bc-event-publishing -p bc-issuance -p bc-library -p bc-holder conformance
```

The read-model scenarios of `issuance` run against the projections of `bc-issuance`, without a database.

The crates have tests that, with names that vary a little by crate:

- compare the names of aggregates, commands and events with the code (`<aggregate>_names_match`; in `bc-holder`,
  `bc-library` and `bc-key-management` the event types and, in `bc-library` and `bc-key-management`, the commands);
- run every scenario of every aggregate against the code (`<aggregate>_behaves_as_modelled`);
- answer every read-model scenario (`<read model>_answer_as_modelled`);
- validate the data of every scenario against the schemas of the model (`scenario_data_match_the_schemas`; in
  `bc-holder`, `bc-library` and `bc-key-management` also against the schemas the store registers);
- fail on an aggregate, read model, feature, invariant, command, event or query that no test runs
  (`every_<context>_aggregate_and_read_model_is_tested`).

`model-conformance` itself checks the whole model for keys that are no JSON Schema keywords in the schemas of commands,
events, queries and read models (`the_schemas_of_this_repository_have_no_stray_keys`).

A failing test names the element and the difference, for example:

```text
the model has no event `consent-rejected`
the model expects "unime", the code has "example-client"
command variant `...::RejectConsent` is in the code but not in the model
event `paused` of `event-publisher` is published in no scenario
```

What no test reads: policies, event handlers, context mappings, domain services, actors, constraints, the descriptions
of states and read models, and the annotations marked "none" in the table above.

## How to add or change something

1. Change the YAML next to the aggregate it belongs to. Keep the names and annotations above: a new command or event
   needs `unicore.rust-type`, and an event `unicore.event-type` and `unicore.event-version` (in `holder`, `library` and
   `key-management`, `cloudevents.type` instead).
2. Add scenarios that exercise it. Every invariant, command, event and query needs one, or the coverage test fails.
   Placeholders must be known to the test of the context.
3. Run `esdm lint -d model`; it must print nothing.
4. Run the conformance tests above. A test that fails because the model is wrong is fixed in the model; one that fails
   because the code differs is a finding, recorded in the context's `FINDINGS.md`.
5. Update the `FINDINGS.md` of the context where a decision or a finding came up, and `EVENTS.md` where an event was
   added, removed or renamed.
6. Do not hand-edit `schemas/`; the version is pinned to 0.15.0.
