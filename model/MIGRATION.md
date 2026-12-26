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
| 3. Cut over | the HTTP handlers and the other contexts call the new implementation; the `cqrs-es` code of the context is removed | existing API tests against the new implementation; generated OpenAPI files unchanged unless recorded |
| 4. Review | findings of independent reviewers worked off | all suites; CI |

Between steps 2 and 3 both implementations exist and are compared: the same scenarios, differential tests for
failing external calls, and a tested list of known differences. The commit at which both pass is named in the
context's `BEHAVIOUR-CHANGES.md`. After the cut-over, the `beta` branch remains the reference for the behaviour
before.

`holder` was built with both implementations behind one port, chosen by configuration, and is cut over: the port
and `agent_holder` are removed, and the handlers call `bc_holder::facade::Holder` (`model/FINDINGS.md`, section 7,
"Cut-over"). `library` was built without a port: `bc-library` offers a facade with one method per use case, and is cut
over: the handlers and the issuance context use it, and `agent_library` is removed, without a configuration switch
(`model/library/FINDINGS.md`, section 9). `key management` followed the library: `bc-key-management` offers a facade
with one method per use case of the routes and of the identity context, the calls to key providers happen in the facade
around pure deciders, and `agent_kms` is removed (`model/key-management/FINDINGS.md`, sections 8 and 9). `identity`
followed: `bc-identity` offers a facade with one method per use case of the routes, the start of the application and
the other contexts, the application runs its maintenance, the retry of signing keys and a bridge of its integration
events, and `agent_identity` is removed (`model/identity/FINDINGS.md`, sections 8 and 9). `authorization` followed:
`bc-authorization` offers a facade with one method per use case of the routes under `/auth` and of the start, reads the
issuance context through a port of its own (`Offers`, implemented by `issuance-authorization`), names its subjects by a
hash of each ID, and `agent_authorization` is removed (`model/authorization/FINDINGS.md`, sections 8 and 9).
`verification` followed: `bc-verification` offers a facade with one method per use case of its routes and of the
authorization context, asks the instance through a port of its own (`RelyingParty`), names its subjects by a hash of
the `state`, starts a request over when it is created again, the application runs a bridge of its integration events,
and `agent_verification` is removed (`model/verification/FINDINGS.md`, sections 8 and 9). `issuance` followed:
`bc-issuance` offers a facade with one method per use case of its routes, the start and the authorization context,
names the subjects of IDs a caller chooses by a hash, runs the reaction to template events and decides every
existence on the events of a subject, the application runs a bridge of its integration events, and `agent_issuance`
is removed (`model/issuance/FINDINGS.md`, sections 8 and 9). `event publishing` followed: `bc-event-publishing` offers a
facade with one method per use case of the publisher routes, and the integration event stream replaced the event bus:
it observes EventSourcingDB and turns the domain events of the contexts into integration events with a pure function
each context exposes, for the workers of the publishers and the server-sent events, whose catch-up it reads from
EventSourcingDB; the bridges and the event bus are gone from the application (`model/event-publishing/FINDINGS.md`,
sections 9 and 10).

## Rules

- The model describes the new implementation. Where the existing one differs, it carries a tested list of known
  differences.
- Bugs of the existing behaviour may be fixed in the new implementation. Every behaviour that differs is recorded
  in the context's `BEHAVIOUR-CHANGES.md`, with a test that ties the bug fixes to scenarios. Design questions are
  recorded, not decided.
- Decisions, workarounds and findings go into the context's `FINDINGS.md`.
- Until a context is cut over, its existing path must not change for any client.
- Patterns that exist only to provide what EventSourcingDB offers are removed, not ported: the event bus and its
  history reader, the streaming event store, the view repositories, the verification of persisted events. Their
  function comes from observing and reading EventSourcingDB.
- No client connects to EventSourcingDB. Everything a client needs goes through UniCore's API, even where that is a
  thin layer over the database, for example server-sent events over observed events.
- A payload that does not fit an event of 64 KiB is refused, and the place is recorded in the context's
  `FINDINGS.md`. Nothing is stored outside the events.
- EventSourcingDB runs on its free tier, without a licence.

## Decisions of the team

| Date | Decision |
| --- | --- |
| 2026-12-02 | The migration covers this repository. Repositories that build on it are not kept working during the migration. |
| 2026-12-02 | Payloads over the event size limit are refused and recorded; the limit is discussed with the vendor. |
| 2026-12-02 | No licence for EventSourcingDB; the free tier is used. |
| 2026-12-02 | Workarounds that EventSourcingDB makes unnecessary are removed. Clients reach the database only through UniCore's API. |

## Records

| Context | Findings and decisions | Behaviour changes |
| --- | --- | --- |
| Across contexts, and `holder` | `model/FINDINGS.md` | `model/BEHAVIOUR-CHANGES.md` |
| Every further context | `model/<context>/FINDINGS.md` | `model/<context>/BEHAVIOUR-CHANGES.md` |

## Order and state

| # | Context | Crate today | Aggregates | Commands | State |
| --- | --- | --- | --- | --- | --- |
| 1 | holder | `bc-holder` (was `agent_holder`) | 3 | 6 | cut over: `bc-holder` only, `agent_holder` removed; step 4: review of the cut-over worked off |
| 2 | library | `bc-library` (was `agent_library`) | 2 | 23 | cut over: `bc-library` only, `agent_library` removed; step 4: review of the cut-over worked off |
| 3 | key management | `bc-key-management` (was `agent_kms`) | 2 | 5 | cut over: `bc-key-management` only, `agent_kms` removed; step 4 open |
| 4 | identity | `bc-identity` (was `agent_identity`) | 4 | 25 | cut over: `bc-identity` only, `agent_identity` removed (`model/identity/FINDINGS.md`, section 9); step 4: review of the cut-over worked off (`model/identity/BEHAVIOUR-CHANGES.md`, section "Review of the cut-over") |
| 5 | authorization | `bc-authorization` (was `agent_authorization`) | 4 | 8 | cut over: `bc-authorization` only, `agent_authorization` removed (`model/authorization/FINDINGS.md`, section 9); both passed at `cb1b85b8`; step 4: review of the cut-over worked off (`model/authorization/BEHAVIOUR-CHANGES.md`, section "Review of the cut-over") |
| 6 | verification | `bc-verification` (was `agent_verification`) | 1 | 3 | cut over: `bc-verification` only, `agent_verification` removed (`model/verification/FINDINGS.md`, section 9); both passed at `5386bdda`, the last commit with both is `883cd9fd`; step 4: review of the cut-over worked off (`model/verification/BEHAVIOUR-CHANGES.md`, section "Review of the cut-over") |
| 7 | issuance | `bc-issuance` (was `agent_issuance`) | 7 | 27 | cut over: `bc-issuance` only, `agent_issuance` removed (`model/issuance/FINDINGS.md`, section 9); both passed at `a9adeb9b`, the last commit with both is `cc231e69`; step 4: review of the cut-over worked off (`model/issuance/BEHAVIOUR-CHANGES.md`, section "Review of the cut-over") |
| 8 | event publishing | `bc-event-publishing` | 1 | 5 | cut over: the facade, the integration event stream and the workers of `bc-event-publishing`, the aggregate on `cqrs-es` and the event bus of the application removed (`model/event-publishing/FINDINGS.md`, section 10); both passed at `01ddceff`, the last commit with both is `2b192d3f`; step 4 open |
| 9 | removal of what is left: `agent_store`, the `cqrs-es` parts of `shared-kernel`, the event bus, the `event_store` configuration, the dependencies | | | | done on `claude/foundation-removal`: `agent_store`, `infrastructure/stores/mongodb`, `cqrs-es`, `mongo-es`, `postgres-es` (and with them `mongodb`, `bson`, `sqlx`), the `cqrs-es` parts of `shared-kernel` and `agent_shared`, `agent_application::event_verification` and `event_store` removed; `event_store` is refused at start; an application built on `agent_application` calls `ApplicationState::mark_ready` instead of `verify_persisted_events`, and `integration_projector` is `integration_events` (`model/FINDINGS.md`, section 8; `model/BEHAVIOUR-CHANGES.md`, B-35 to B-38; ADR 0013). The leftovers of the cut-over of event publishing in the contexts and the glossary of the model of event publishing were removed and rewritten in the step after, on `claude/foundation-leftovers` (section 8, "Leftovers in the contexts"). Left: the authorization items of `shared-kernel` (`AuthorizationCheckerFor`, `AuthorizationConfigurationError`, `Actor::id`, `Actor::type_name`, `ActorSubject::id`, `ActorSubject::type_name`, `Actor::service_account`, `Actor::with_caller_id`), kept for applications built on UniCore, unused in this workspace (R9); `EventBusError::Closed`, reserved and produced by nothing (R6); `Extension::new`, which nothing calls; and the items unused already before the removal (section 8, "End state": unused workspace dependencies, `futures` of `agent_application`, the feature `local_development`) |

The as-is models of all eight contexts exist and are checked by the conformance tests of their crates; the entry
point is [`README.md`](README.md).

Why this order: `library` has no external calls, so it shows the new stack with decisions that depend on state
alone. Key management and identity follow because the later contexts sign through them. Issuance is last among the
contexts with HTTP routes because it reacts to the others and needs the event bus fed from EventSourcingDB, which
event publishing shares.

## Open across contexts

- The application requires EventSourcingDB since the cut-over of `holder`: it does not start without the
  `eventsourcingdb` section. Step 9 removed `event_store`: the application refuses a configuration that sets it and
  no longer opens the previous database (`model/BEHAVIOUR-CHANGES.md`, B-35, B-36). The
  free tier is an evaluation licence of at most 25,000 events (`model/BEHAVIOUR-CHANGES.md`, B-32), which every context
  moved there shares; issuance writes about ten events per credential issued through an offer.
- The pieces every context on EventSourcingDB needs are in the crate `eventsourcingdb`
  (`infrastructure/stores/eventsourcingdb`): connecting from the configuration, subject IDs, the size check, executing
  a command with the log lines `cqrs-es` wrote (with the detail of a refusal as a sensitive value,
  `execute_with_detail`), telling store failures apart, reading one's own writes, and the test
  database. The authorization helper of the holder context (`bc_holder::access::Access`) answers with `HolderError`;
  each context has its own as long as their errors differ.
- Server-sent events and integration events come from the integration event stream (`bc_event_publishing::stream`),
  which observes EventSourcingDB on `/` from the last event stored when the instance starts, and turns each domain
  event into zero or one integration event with the pure function of its context (`INTEGRATION_EVENTS` of
  `bc-issuance`, `bc-library`, `bc-identity`, `bc-verification`); the catch-up of server-sent events reads
  EventSourcingDB. The ID of an integration event is the ID of its stored event
  (`model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-1). Delivery stays at most once: an event stored while no
  instance ran reaches no worker, and every instance delivers every event to its enabled publishers (P-B-6, P-B-7). The
  bridges, the event bus and `EventProjector::documented` are gone; step 9 removed what of them was left in
  `shared-kernel` and `agent_store`, and the step after it what was left unused in the contexts (`model/FINDINGS.md`,
  section 8, "Leftovers in the contexts").
- The issuance context reacts to template events in a projection of ArchitectureKit (`bc_issuance::template_reaction`,
  started by `LibraryTasks`), which folds every template event at each start and converges the credential
  configurations to the templates, and template routes wait for it (`LibraryState::wait_for_template_reactions`).
  Every instance reacts to every event and sends the same commands of the server config, whose deciders write nothing
  for no change, so it needs no position (`model/issuance/FINDINGS.md`, section 9, D7). A reaction with effects beyond
  the server config would need one kept in EventSourcingDB.
- The tests that need EventSourcingDB run in every test run, on the binary `EVENTSOURCINGDB_BINARY` names or else in a
  container; CI downloads a pinned binary. `docker-tests` of a context on EventSourcingDB keeps only the tests of the
  container path.
- EventSourcingDB stores the members of JSON objects in lexicographic order, at every depth of an event's data, so
  data whose member order matters must carry the order explicitly (an order list next to it, or an array instead of
  an object) or be stored in a form that keeps it (JSON as text). The library context loses the order of a template
  schema's `properties` (`model/library/BEHAVIOUR-CHANGES.md`, L-B-20); the issuance context loses the order of the
  claims of a credential, so the members of a signed payload and the order of the disclosures and digests of an SD-JWT
  credential are lexicographic (`model/issuance/BEHAVIOUR-CHANGES.md`, S-B-20). Undecided: a decision of the team is
  open, for both. Event publishing has no such data (`model/event-publishing/FINDINGS.md`, section 9).
- The aggregate unit tests of a context are ported with its cut-over, not dropped: each is covered by a scenario or a
  test of the new crate, ported to the deciders, rules and value types, or recorded as no longer applicable, and a
  ported test that fails is a defect or a behaviour change to record. The library context deleted them at its
  cut-over and ported them afterwards (`model/library/FINDINGS.md`, section 9, "Ported tests of the aggregates").
- Each context on EventSourcingDB has an authorization helper of its own (`bc_holder::access::Access`, `Access` of
  `bc-library`, of `bc-key-management`, of `bc-identity`, of `bc-authorization` and of `bc-verification`), as long as
  their errors differ.
- The authorization context's events of before its cut-over are not carried over either: requests and codes in
  progress at the update are unknown afterwards, and the wallet starts its flow again; access tokens handed out stay
  valid until they expire (`model/authorization/BEHAVIOUR-CHANGES.md`, A-B-19). It reads the offers of the issuance
  context through its port `Offers` over the facade of issuance (`issuance-authorization`). Issuance checks the access
  tokens with a claims type of its own, of the same form as the authorization context's.
- The issuance context's events of before its cut-over are not carried over either: offers, credentials, status lists,
  nonces, public offers and reissuances of before are unknown afterwards, and the server config is built again at
  start. Credentials already issued name status lists the instance no longer has: their status list URLs answer `404`,
  so verifiers cannot read their status, and it cannot be changed (`model/issuance/BEHAVIOUR-CHANGES.md`, S-B-25; the
  migration guide of the context, which also says what an operator who relies on revocations of before plans for).
- A context whose aggregate IDs are chosen by callers or are values a caller presents names its subjects by a segment
  derived from the ID (`eventsourcingdb::hashed_segment`, a name-based UUID of SHA-256, as key management's key ID),
  under a namespace of its own: the authorization context and the verification context, whose aggregate ID is a
  `state` a caller chooses, the empty string included.
- The identity context's events of before its cut-over are not carried over, by decision of the team: a deployment
  loses what was changed at runtime (the profile, the keys added to the `did:web` document and the selected ones, the
  services, linked domains, published presentations and connections) and sets it up again
  (`model/identity/BEHAVIOUR-CHANGES.md`, I-B-23; the migration guide of the context). The identity context names keys
  of the key management context by ID in its events (`PublicKeyAdded`), both on EventSourcingDB now; a key that is
  deleted and adopted again keeps its ID (K-B-1, K-B-2).
- The verification context's events of before its cut-over are not carried over either: requests created before the
  update are unknown afterwards, and a client waiting for a response creates the request again
  (`model/verification/BEHAVIOUR-CHANGES.md`, V-B-15). Its integration events reached the event bus through a bridge
  until the cut-over of event publishing, with a gap (V-B-17); they come from the integration event stream now,
  which reaches no worker with an event stored while no instance ran (P-B-7).
- A schema registered with EventSourcingDB cannot change, and the start refuses a schema that differs from the one
  registered (ArchitectureKit asks for a new event type and an upcaster instead). The review of the verification
  context's cut-over added the member `presentation_request_state` to the authorization context's `created`
  (`model/authorization/BEHAVIOUR-CHANGES.md`, A-B-31) without a new type, since no release wrote the earlier one: a
  database written by an earlier commit of these branches refuses the start and is set up again.
  [`released-schemas.json`](released-schemas.json) holds the schema of every event type as released, for all contexts,
  and the test `released_event_schemas_are_unchanged` of `agent_application` fails when a schema in it differs from the
  one a context registers or its event type is gone; an event type it does not hold passes. UniCore is before 1.0 and
  breaks between releases by decision, with databases set up anew, so a released schema may change, but only
  deliberately: either the change comes as a new event type and the released one stays as it is, or the snapshot is
  written again (`cargo test -p agent_application write_released_schemas -- --ignored`) and the migration guide of the
  release states that databases have to be set up anew. The sync with `beta` that brought ML-DSA signing changed
  released schemas and wrote the snapshot again, so a database written before it is set up anew.
  Writing the snapshot for a release adds the event types new in that release.
- A state a single event type resets completely is read from its latest event of that type on (`State::from_latest`):
  so far the verification context's request (`created`) and the issuance context's status list (`index-added`, which carries the whole list and every index in use; `model/issuance/FINDINGS.md`, section 8). No other state is read that way, and no context keeps a
  state cache or snapshots: a command reads its subject from the first event. In the authorization and key management
  contexts that costs little more, since the events that set a state completely are the first or only events of their
  subjects (a client's registration, a token's issue), or, as every event of a key in key management, of subjects
  with a few events at most. These subjects take an event at every call of a command, also at one that changes
  nothing, and so grow for as long as they are used; each of their commands reads all of their events:
  - the identity context's profile (`/identity/profile`): one event per field of every `PATCH /v0/profile`;
  - a connection (`/identity/connection/<id>`): one `synced` per sync, with every validation;
  - the service of the linked domains (`/identity/service/linked-domains-service`): one event per addition, removal
    and renewal of its credentials, each with the whole DID configuration resource;
  - a document (`/identity/document/<id>`): every event carries the whole DID document, and adding a service or
    setting the status writes one also without a change;
  - a catalog of the library context: making it public or private and changing its appearance write one at every
    call.
- Checks that span two subjects stay races: deleting a key asks the identity context's `documents` read model whether
  a verification method uses it, and no precondition spans the key and the document
  (`model/key-management/FINDINGS.md`, section 8).
- `/readyz` answers `503`, with an empty body, while a projection of the holder, verification, authorization,
  library, identity, issuance, event publishing or (with the `kms` feature flag) key management context, the reaction
  of issuance to templates, the integration event stream or the workers of the publishers has not caught up or has
  stopped, through `eventsourcingdb::Supervision`
  (`model/BEHAVIOUR-CHANGES.md`, B-34; `model/library/BEHAVIOUR-CHANGES.md`; `model/key-management/BEHAVIOUR-CHANGES.md`,
  K-B-17; `model/identity/BEHAVIOUR-CHANGES.md`, I-B-25; `model/verification/BEHAVIOUR-CHANGES.md`, V-B-16; `model/issuance/BEHAVIOUR-CHANGES.md`, S-B-31; `model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-12); every context on EventSourcingDB adds its own to
  `ReadinessState`. On `SIGTERM` and `SIGINT` the application shuts its server down and then stops the tasks and the
  projections of every context (`Contexts::stop`; `model/BEHAVIOUR-CHANGES.md`, B-39).
- The open question of the identity context: how the start should treat a provisioned profile
  (`model/identity/FINDINGS.md`, section 9). Whether a `did:key` or `did:jwk` document gets a new DID when the
  configured issuer key changes is decided: it does (`model/identity/BEHAVIOUR-CHANGES.md`, I-B-17).
- Read models in memory keep everything a context ever recorded unless a projection takes it out, and every instance
  rebuilds them from all events at start. Each context's findings should say what its read models hold and what
  bounds them, as the authorization context's do (`model/authorization/FINDINGS.md`, section 9, "Review of the
  cut-over").
- The design questions of section 3 of `model/library/FINDINGS.md` (two ways to delete a template, the lifecycle
  against the glossary, public drafts, duplicate IDs in a catalog, events published for no change) are open.
- Opened by the issuance context: claims of more than about 48 KiB are created, but the credential signed from them does
  not fit an event, so the credential endpoint fails for them (`model/issuance/BEHAVIOUR-CHANGES.md`, S-B-18, S-B-28);
  the size of a signed credential is not known before signing, so the creation does not refuse them. Its read models
  in memory hold every credential with its claims and signed credential and every offer with its codes, none taken out
  (`model/issuance/FINDINGS.md`, section 8); the lists of credentials and offers answer them all.
