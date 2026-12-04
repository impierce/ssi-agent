# What the migration left behind

What UniCore keeps only to guide an operator through the move from `cqrs-es` and the MongoDB, PostgreSQL and in-memory
event stores to ArchitectureKit on EventSourcingDB, or to answer as the previous implementation answered, and when
each can go. Taken at `abc82f17`; every entry was checked in the code or records at that commit, and paths are
relative to the repository root.

Nothing here reads data of the previous store, so nothing has to stay for a later upgrade: A can go once the
deployments are upgraded, B whenever its answer may change, C stays as regression net with its descriptions reworded.

## A. Upgrade-only code and documentation

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| Refusal of the removed `event_store` section (file key in any case, `UNICORE__EVENT_STORE`, `UNICORE__EVENT_STORE__*`), with a message naming the migration guide | `agent_shared/src/config/provisioned.rs:26-53`, called at `:104` and `:117` | Stops a deployment that has not been through "Removing the previous event store" (B-35, R1 in `model/FINDINGS.md`) | Once every deployment runs a release without the section | A leftover `event_store` section is ignored like any unknown key; about 30 lines and one `format!` less |
| Test of that refusal (YAML, empty/null/mixed-case keys, env vars, `load_provisioned_config`) | `agent_shared/src/config/provisioned.rs:130-189` | Pins the refusal and that the message names the guide | With the refusal | One `#[serial]` test less |
| "Event store _(removed)_" section of the configuration reference | `docs/configuration/CONFIGURATION.md:280-284` | Tells operators the section is gone and points to the guide | With the refusal | The reference lists only settings that exist |
| Statement of the refusal in the ADR of the new foundation | `docs/adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md:29-31`, `:94` | Records the consequence of the removal | With the refusal (reword the consequence) | ADR no longer claims the start refuses `event_store` |
| Migration guide "Removing the previous event store" (configuration, old database, `mark_ready`, removed crates and items, removed Compose services) | `docs/migration-guides/Removing the previous event store.md:1-80` | Upgrade steps for operators and for applications built on `agent_application` | Once deployments and embedding applications are upgraded; the refusal message names it, so it goes with or after the refusal | Nothing in code; the refusal message would name a missing document if the guide went first |
| Eight per-context guides "Migrating … to EventSourcingDB" (holder, library, key management, identity, authorization, verification, issuance, event publishing) | `docs/migration-guides/Migrating the * to EventSourcingDB.md`, `Migrating event publishing to EventSourcingDB.md`; linked from `docs/README.md:21` | Per-release upgrade steps and "before/after" tables for each context | Once no deployment is on a release before its context moved | Nothing in code; their before/after tables are also the only operator-facing list of behaviour changes |

### Older deprecations of the same kind (before the migration)

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| `warn_deprecated_settings`: warns that `domain_linkage_enabled` and `event_publishers` (file or `UNICORE__EVENT_PUBLISHERS*`) are ignored | `agent_shared/src/config/provisioned.rs:4-23`, `:55-62`; called at `agent_application/src/lib.rs:150`; test `agent_shared/src/config/provisioned.rs:193-243` | Settings moved to the API; operators get a hint | Now: both settings predate the migration, and every context was set up again since | The two keys are ignored silently; two statics, three functions and a test go |
| `did_jwk`, `did_key`, `did_web` accepted as input for `SupportedDidMethod` | `agent_shared/src/config/mod.rs:659-669` | Older spelling of the DID methods in configuration | When configurations use `did:jwk`/`did:key`/`did:web` only | A configuration with the underscore form is refused at load |
| `/healthz` alias of `/livez` | `agent_application/src/probes/liveness.rs:18-30`, route `agent_application/src/lib.rs:408`, test `liveness.rs:37` | Older probe path | When probes and tooling use `/livez` (applications built on UniCore may poll `/healthz`) | `/healthz` answers `404`; one OpenAPI operation less |
| Tests that `creator` is refused on template requests | `agent_api_http/src/v0/templates/mod.rs:462`, `:496` | Guard the field removed by "Migrating templates to beta.19" | Any time; `deny_unknown_fields` (`:26`, `:193`) refuses it anyway | Two tests less |
| Migration guide "Migrating templates to beta.19" | `docs/migration-guides/Migrating templates to beta.19.md` | Route renames and removed fields of an earlier beta | When no client is on a release before beta.19 | Nothing in code |
| Fixed key IDs `ed25519-0`, `es256-0`, `rs256-0` whose algorithm is implied by the name | `agent_secret_manager/src/key_store.rs:32-34`, `:126-130`; test `:393-395` | Stronghold snapshots written before algorithms were recorded | Not while such snapshots are in use: snapshots are carried over (see D) | Keys of older snapshots have no known algorithm unless configured |

## B. Compatibility with the previous implementation that costs code

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| `NUL` anywhere in path, query or body refused with `400` `request#unsupported-character` | `agent_api_http/src/lib.rs:357-406` | PostgreSQL could not store `NUL`; kept so the API answers as before (R8) | When the answer may change | About 40 lines of middleware less; such requests reach the routes and are answered by their own checks; clients relying on `request#unsupported-character` notice. Its message ("cannot be stored") was not re-checked against EventSourcingDB |
| Write conflict answered `503` "Aggregate Conflict", type `persistence#aggregate-conflict`, with an overload message | `agent_api_http/src/error.rs:41-47`, test `:142-143`; `docs/problem-details/persistence.md:5-14`; used by every context's error mapping (`agent_api_http/src/v0/*/error.rs`) | The problem `cqrs-es` errors were mapped to | When clients may see a new status/type | A plain `409` conflict with a neutral title is possible; clients that retry on `503` or match the type notice |
| Holder errors mapped "as the handlers of `cqrs-es`", new refusals mapped to "the closest case of `cqrs-es`" | `agent_api_http/src/v0/holder/error.rs:232-245`, `:373`, `:568-569` | Same problem details for the holder routes after the cut-over | When problem types of the holder may change | New refusals could get their own type and status; clients matching problem types notice |
| Error variants and messages of `cqrs-es` kept (e.g. `MissingCredentialOfferError`, `CredentialOfferStatusNotPendingError`: variant names ending in `Error`) | `bounded-contexts/bc-holder/src/error.rs:1-4`, `:13-33`; `bc-authorization/src/error.rs:1-4`; `bc-identity/src/error.rs:1-4`; `bc-key-management/src/error.rs:1-4`; `bc-library/src/error.rs:1-2`; `bc-issuance/src/error.rs:1`; `bc-verification/src/error.rs:1` | The model's invariants name the variants; the HTTP API answers with the messages | When messages and model names may change together | Shorter, consistent variant names; message text is client-visible, variant names are not |
| Operation names and authorization aggregate IDs of `cqrs-es` (e.g. `holder.offers.receive`, `key_providers`) | `bounded-contexts/bc-holder/src/received_offer.rs:156`; `bc-library/src/catalog.rs:152-157`; `bc-library/src/template.rs:499-504`; `bc-key-management/src/key_providers.rs:19-21`; test `bc-holder/src/api.rs:448-452` | Authorization rules and log searches use them | Only with a renaming of operations, which operators' rules follow | Little code is saved; operators with authorization rules or log queries notice |
| Authorization questions asked at the points and in the order of the `cqrs-es` handlers | `bounded-contexts/bc-library/src/access.rs:1-3`; `bc-holder/src/access.rs:4`; `bc-issuance/src/access.rs:2`; `bc-verification/src/access.rs:2`; pinned by the tests in C | An authorization checker sees the same requests as before | When a use case may ask one question at its boundary | Fewer checker calls per use case; a checker that logs or counts requests notices |
| Event data repeats what subject and type already say (IDs, new status, visibility) | `bounded-contexts/bc-holder/src/received_offer.rs:38-39`; `bc-holder/src/data.rs:1-3`, `:210-211`; `bc-library/src/catalog.rs:22-23`; `bc-library/src/template.rs:41-42` | The model's scenarios compare event data exactly with what the `cqrs-es` events wrote | Before events of a release are kept for good; after that only with new event types and upcasters | Smaller events; changes registered event schemas, scenarios and integration event mapping; no HTTP client notices |
| Projections replace an item on a second creation event, which no decider writes | `bounded-contexts/bc-library/src/projections.rs:67-71`; `bc-holder/src/projections.rs:87-92` | Reproduces `cqrs-es` view behaviour | Any time | Plain insert; nobody notices |
| Template rules applied in the order of the `cqrs-es` aggregate, one long function | `bounded-contexts/bc-library/src/template.rs:6`, `:269`, `:549-553` (`#[allow(clippy::too_many_lines)]`); `bc-library/src/rules.rs:1-2` | Same first refusal for a request that breaks several rules | When the order of refusals may change | Rules can be split and reordered; a client sending several faults may get a different first refusal |
| Profile copied into the global configuration display, and the signing cache synchronized, at the points the `cqrs-es` context did | `bounded-contexts/bc-identity/src/configuration.rs:5-7`, `:70-75` | Issuance and verification read the profile from the configuration as before | When other contexts read the profile from the identity facade | One process-local copy and observer less; no client notices |
| An unknown `Last-Event-ID` answered with a `lagged` frame "Last-Event-ID evicted from history" | `agent_api_http/src/v0/events/mod.rs:306-311` | The wording of the ring buffer of the removed event bus | When SSE clients may see a new signal | A frame that says the ID is unknown; SSE clients matching the text notice |
| Known-difference machinery of `model-conformance` (`Deviation`, `KnownDifference`, `check_documented`, `assert_documented`, the deviation path of the runners) | `model-conformance/src/differences.rs:17-107`, `:161-250`; `model-conformance/src/scenario.rs:31`, `:180-240`, `:369-430`; every context passes `&[]` (e.g. `bounded-contexts/bc-authorization/src/conformance.rs:641`) | Ran one model against two implementations before each cut-over | Now in this workspace; applications built on UniCore may use the crate | A few hundred lines of test tooling less; `documented_scenarios` (`differences.rs:109`) stays while the tests of C8 read the records |
| Authorization items of `shared-kernel` kept for applications built on UniCore: `AuthorizationCheckerFor`, `AuthorizationConfigurationError`, `Actor::id`, `Actor::type_name`, `ActorSubject::id`, `ActorSubject::type_name`, `Actor::service_account`, `Actor::with_caller_id` | `shared-kernel/src/authorization.rs:39-46`, `:118-140`, `:257-277`; R9 in `model/FINDINGS.md` | API of before, unused in this workspace | When embedding applications no longer use them | Smaller public API; embedding applications that use them fail to compile |

### Comments that only describe history

131 lines in 71 `.rs` files mention `cqrs-es`, the cut-over, "as before" or "before the move" (grep at `abc82f17`). Most
only explain where a rule came from and could be reworded to state the rule. Examples:

- `infrastructure/stores/eventsourcingdb/src/execute.rs:1`, `:11` ("logged as the command handler of `cqrs-es` logged
  it"): the log lines already follow `docs/logging/README.md`; only the reference is historical.
- `bounded-contexts/bc-event-publishing/src/facade.rs:15-17` (retries "as the lock of the implementation on `cqrs-es`
  serialized them").
- `bounded-contexts/bc-library/src/values.rs:2`, `views.rs:2-3`, `responses.rs:2` ("moved from … at the cut-over, with
  their serialized forms unchanged").
- `bounded-contexts/bc-verification/src/relying_party.rs:121` (`#[allow(deprecated, reason = "… as before")]`).
- `bounded-contexts/bc-holder/src/api.rs:191`, `bc-holder/src/eventsourcingdb_tests.rs:263`.

## C. Test fixtures and records taken from the previous implementation

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| Tests of the authorization questions per use case, "as the handlers on `cqrs-es` asked" | `bounded-contexts/bc-library/src/eventsourcingdb_tests.rs:770-776`; `bc-key-management/src/eventsourcingdb_tests.rs:588-591`; `agent_api_http/tests/holder.rs:608-612` | Guard which operation names each use case asks, and in which order | Keep as regression net; drop the reference to `cqrs-es` from the descriptions | Without them, a changed question goes unnoticed by tests |
| Holder API tests labelled by behaviour-change IDs that compare with `cqrs-es` (B-20, B-21, B-27, B-28, conflicts) | `agent_api_http/tests/holder.rs:437`, `:462`, `:485`, `:507`, `:551`, `:778`, `:827` | Guard today's refusals and conflict answer | Keep; reword to state the rule, drop the IDs if `BEHAVIOUR-CHANGES.md` is archived | — |
| Protocol answers of the authorization routes "as answered at `9abe0cea`" | `agent_api_http/src/v0/authorization/protocol_errors.rs:410-414` | Guard redirects, expiries and success bodies | Keep; drop the commit reference | — |
| Server-sent events assertions "pinned before the cut-over" | `agent_api_http/src/v0/events/sse_tests.rs:1-6` | Guard frames, filters, catch-up, `lagged`, `truncated` | Keep; reword the header | — |
| Structured template walk-through, once compared with `cqrs-es` | `bounded-contexts/bc-library/src/structured_template.rs:1-3`, fixture `bc-library/src/structured_template_fixture.json` | Covers nested objects, lists and tables the scenarios do not | Keep; reword | — |
| External failure cases of the holder, once differential | `bounded-contexts/bc-holder/src/external_failures.rs:1-4` | Guard refusal variant and no write per failing issuer step | Keep; reword | — |
| Edge cases ported from the aggregate tests | `bounded-contexts/bc-library/src/template_tests.rs:1-2` | Guard template rules | Keep; drop the reference to the removed tests and `FINDINGS.md` section | — |
| Tests that every bug fix in a `BEHAVIOUR-CHANGES.md` names scenarios of the model | `bounded-contexts/bc-holder/src/conformance.rs:444`; `bc-authorization/src/conformance.rs:723`; `bc-identity/src/conformance.rs:905`; `bc-issuance/src/conformance.rs:1179`; `bc-verification/src/conformance.rs:630`; `bc-key-management/src/conformance.rs:471`; `bc-library/src/conformance.rs:476` | Keep the record of changes checked against the model | With the records (E); the scenarios stay and keep guarding the fixes | Archiving the records first breaks these seven tests |
| "Ported tests" tables, one row per removed aggregate test | `model/library/FINDINGS.md:317`; `model/authorization/FINDINGS.md:359`; `model/identity/FINDINGS.md:410`; `model/issuance/FINDINGS.md:650`; `model/key-management/FINDINGS.md:304`; `model/verification/FINDINGS.md:368`; `model/event-publishing/FINDINGS.md:335` | Show nothing was dropped at each cut-over | Now: archive with the records | Nothing in code |
| Test that the keys of the test snapshot are served as the earlier storage reported them | `agent_secret_manager/src/key_store.rs:393-395` | Snapshots are carried over (older than this migration) | Keep while snapshots of before are in use | — |

## D. Old data left behind in deployments

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| The PostgreSQL or MongoDB database of `event_store`: events and view tables/collections of every context before its move | `docs/migration-guides/Removing the previous event store.md:22-40`; nothing opens it (refused at `agent_shared/src/config/provisioned.rs:44-53`) | Not carried over to EventSourcingDB; only record of before | After archiving, if anything of before matters; restrict the archive as production data | Nothing for UniCore |
| Status lists of credentials issued before the issuance context moved | `docs/migration-guides/Removing the previous event store.md:26-29`; `Migrating the issuance context to EventSourcingDB.md:41` | Not in EventSourcingDB; their status URLs answer `404` | When no credential issued before the move is in use, or the previous instance no longer serves them | Their status can no longer be read from the archive |
| Data of an application built on UniCore in the same database | `docs/migration-guides/Removing the previous event store.md:33-34` | That application may still read it | Only after that application has moved it | Must stay until then |
| Stronghold snapshot | `agent_secret_manager/src/key_store.rs:28-34` | Holds the keys; carried over | Stays | — |
| An EventSourcingDB written by an earlier commit of the migration branches (e.g. the authorization context's `created` before A-B-31) | `model/MIGRATION.md`, "Open across contexts", paragraph on schemas | A registered schema cannot change; the start refuses a differing one | Set up again; no release wrote it | — |
| Local Docker volumes of the removed Compose services `cqrs-postgres-db`, `pg-admin`, `fuzz-postgres` | `docs/migration-guides/Removing the previous event store.md:73-80` | Developer machines | Any time | — |

## E. Documents of the migration

| What | Where (`path:line`) | Why it is there | When it can go | What removing it changes |
| --- | --- | --- | --- | --- |
| Plan and state of the migration | `model/MIGRATION.md:1-216` | Steps, order, decisions, per-context state | Archive after the upgrade; move "Open across contexts" (`:110-216`) to `model/FINDINGS.md` first: much of it describes the system now (event size, member order, read models in memory, races, `/readyz`) | Nothing in code |
| Behaviour changes, root and per context | `model/BEHAVIOUR-CHANGES.md`; `model/{authorization,event-publishing,identity,issuance,key-management,library,verification}/BEHAVIOUR-CHANGES.md` | Before/after per change, with tests | History; archive after C8's tests are changed, and after code comments citing IDs (e.g. `L-B-17`, `K-B-5`, `B-20`) are reworded | Seven tests fail if removed first |
| Findings, root and per context | `model/FINDINGS.md` (sections 7 and 8 are cut-over and removal history, `:235`, `:430`); `model/<context>/FINDINGS.md` | Decisions, workarounds, open questions | Split: history (cut-over, removal, ported tests) archived; open design questions (e.g. `model/library/FINDINGS.md` section 3) and limits stay | — |
| TODOs removed as solved | `model/RESOLVED-TODOS.md` | Audit of removed TODOs | History; archive | — |
| Migration guides | `docs/migration-guides/` (see A) | Upgrade steps | See A | — |
| ADRs superseded or annotated by the new foundation | `docs/adr/0007-*.md`, `0008-*.md`, `0011-*.md` (superseded); `0003-*.md`, `0004-*.md` (annotated) | Record of earlier decisions | Stay as ADR record; superseded ones may be archived by the owner | — |
| ADR 0013 | `docs/adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md` | Describes the foundation as it is | Stays (only `:29-31`, `:94` change with A) | — |
| ESDM model, model README, events overview | `model/*.esdm.yaml`, `model/<context>/`, `model/README.md`, `model/EVENTS.md` | Describe the system as it is; checked by conformance tests | Stay; `model/README.md:5-6` names the replaced crates and could be reworded | — |
| Memory figures measured on the previous foundation | `docs/deployment/memory.md:10-12`, `:37-38` | Only measurement available | Stays; the figures are of a MongoDB event store | — |

## Not found

- No reader, verifier or decoder of data of the previous store: the event verification and `agent_store` are gone
  (`Cargo.lock` has no `cqrs-es`, `mongo-es`, `postgres-es`, `mongodb`, `bson`, `sqlx`).
- No `serde` alias or upcaster for an event of the previous implementation; the only upcaster notes are for future
  EventSourcingDB types (`bounded-contexts/bc-holder/src/lib.rs:14`).
- No environment variable or Cargo feature kept as an alias for a removed one.
- No MongoDB or PostgreSQL in Docker Compose, `.env.example`, CI workflows or scripts (`.github/`, `agent_application/docker/`,
  `scripts/`, `dev/`); no Helm chart or Kubernetes manifest in the repository.
- No start-time warning about data left in the previous database.
- Not compatibility but related leftovers recorded in `model/FINDINGS.md` section 8: `EventBusError::Closed` (produced by
  nothing), `Extension::new` (called by nothing), unused workspace dependencies and the feature `local_development`.

## Not checked

- Whether EventSourcingDB stores a `NUL` in event data (relevant to the `NUL` rule in B).
- Whether applications built on UniCore poll `/healthz`, use `model-conformance`'s known differences or the
  `shared-kernel` authorization items.
- Published documentation outside the repository that links to the migration guides.
- No build or test was run; line numbers are from reading the files at `abc82f17`.
