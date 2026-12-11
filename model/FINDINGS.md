# Findings from modelling UniCore

What came up while the domain was written down as an [ESDM](https://www.esdm.io) model: where the model deliberately
differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned out to be.

- **Covered here:** the `holder` bounded context, now `bc-holder` alone; `agent_holder` was removed at the cut-over
  (section 7, "Cut-over"). The model covers all eight bounded contexts; [`README.md`](README.md) lists them with
  their findings.
- **How the model is checked:** `model-conformance` and `bounded-contexts/bc-holder/src/conformance.rs` run every
  scenario against the deciders and the read models of `bc-holder`. Until the cut-over, `agent_holder/src/conformance.rs`
  compared names and ran them against `agent_holder` too.
- **Rule:** the model describes the code as it is: on this branch, the behaviour of `bc-holder`. A finding listed
  here is not fixed by changing the model.
- **Bugs are fixed in `bc-holder` only:** actual bugs of the as-is behaviour are fixed in `bc-holder`, each documented
  in `model/BEHAVIOUR-CHANGES.md`. Until the cut-over, `agent_holder` stayed unchanged, and the scenarios on which it
  differed were listed as known differences with its outcome, and tested. Other findings are recorded in section 3 and left as they are.
- **Decisions:** section 6 lists every decision the modelling forced, with the alternative not taken. Section 7
  lists those of the `bc-holder` spike.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `PresentationCreated` is `created` on `presentation`. |
| Aggregate names | structs `Offer`, `Credential`, `Presentation` | the persisted aggregate types: `received-offer`, `holder-credential`, `presentation` |
| Aggregate identity | ID passed in by the caller, a UUID generated in the HTTP handler | `identifiedBy: generated, uuid` |
| Read models | two views per aggregate, one by ID and one of all | one read model per aggregate with a "by ID" and a "list" query |
| Accept flow | `accept_credential_offer` of the holder port, which the handler of `POST /holder/offers/{offer_id}/accept` calls, sends `SendCredentialRequest` and `AddCredential` itself, in each adapter | two policies, marked "as is, not a subscriber", with delivery at most once |
| Actors | every caller is allowed (`AllowAllAuthorizationChecker`); the credential offer endpoint is public | `api-client` and `credential-issuer` |
| Failures of external calls | error variants of the aggregate | constraints on the command, without scenarios. ESDM ties a rejection to an invariant over state, and an unreachable issuer is not one. Tests in `bc-holder` (`external_failures.rs`, differential tests until the cut-over) check the refusals. |
| Input rules | checks on the command's data | invariants over the kept state, for example `credential-decodable` on `holder-credential` |
| OpenID4VCI payloads | typed (`CredentialOfferParameters`, `TokenResponse`, ...) | open objects with the few properties the model refers to |
| Signed values in scenarios | real credentials and presentations | placeholders such as `<credential JWT>`, filled in by the test fixtures |

The model describes `bc-holder`; its annotations link it to its code. Until the cut-over they named `agent_holder`
where the table says so now for `bc-holder`:

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `cloudevents.type` | events | the event type `bc-holder` writes to EventSourcingDB | `event_types_are_those_of_the_model` in `bc-holder` |
| `unicore.rust-type` | aggregates, commands, events | the state, command and event types of `bc-holder` | none (the name inventory of `agent_holder` until the cut-over) |
| `unicore.aggregate-type` | aggregates | the names `agent_holder` stored its events under in the event store, which are retired | none |
| `unicore.rust-views`, `unicore.crate` | read models, the bounded context | the projections and the crate of `bc-holder` | none |
| `unicore.rust-fn` | policies | the function of `bc-holder`'s facade that carries the policy out | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the HTTP API, which both implementations shared | `operation_names_are_those_published` for the commands |

The `state` of an aggregate is what its decisions need in `bc-holder`: `received-offer` keeps no credentials, and
`holder-credential` and `presentation` keep nothing, since no decision on them depends on earlier events.

Not in the model yet:

- the use of holder presentations by the identity context (linked verifiable presentations), which the identity
  model states from its side (`model/identity/FINDINGS.md`);
- the HTTP layer beyond the `operation_id` of each command and query;
- result shapes of the queries, which are only outlined; the read-model features state them by example.

## 2. Where the first draft of the model was wrong

Found by running the scenarios against the code. The model now states what the code does.

| Draft claimed | Code does |
| --- | --- |
| A credential request for an offer that was never received is refused for the missing offer. | It is refused for its status: an unknown offer has the default status `Pending` (`CredentialOfferStatusNotAcceptedError`). |
| The status of a credential with a status claim is always checked when it is added. | The rule is narrower; see the invariant `credential-status-valid` of `holder-credential`. |
| A credential configuration of format `jwt_vc_json` needs only its `format`. | It also needs `credential_definition`; without it the event does not deserialize. |

## 3. Findings in the as-is behaviour

### Received offers

| Finding | Where |
| --- | --- |
| Fixed in `bc-holder` (B-20). An offer can be accepted in any status. A rejected or completed offer is accepted again, which obtains another credential under a new ID. A warning is logged. | `AcceptCredentialOffer`, with a TODO in the code |
| The accept flow is not resumed after a failure between its steps. The offer stays `Accepted` or `CredentialsReceived` without a kept credential until it is accepted again. In `bc-holder`, an `Accepted` offer is accepted again; a `CredentialsReceived` one no longer is (B-20). | `accept_credential_offer` of both adapters of the holder port |
| A transaction code is never sent with the token request, so an offer that requires one cannot be redeemed. | `AcceptCredentialOffer` (`tx_code: None`) |
| Only the pre-authorized code grant is supported. | `AcceptCredentialOffer`, with a TODO in the code |
| Fixed in `bc-holder` (B-21). An offer of several credential configurations is refused only at the credential request, after it was accepted and a token was obtained. | `SendCredentialRequest` |
| Fixed in `bc-holder` (B-28). An offer whose credential configuration the issuer's metadata does not list is received with no configurations, accepted, and refused only at the credential request; it stays `Accepted` for good. | `SendCredentialRequest` |
| Only the first credential of an issuer's response is kept; further ones are dropped. | `SendCredentialRequest` |
| A failed nonce request is ignored and the credential is requested without a nonce. | `SendCredentialRequest` |
| Fixed in `bc-holder` (B-22). Receiving is not limited to new offers; a second receipt under the same ID replaces the first. Not reachable through the API, which generates the ID. | `ReceiveCredentialOffer` |
| The offer keeps the received credentials, which duplicates `holder-credential`. | `Offer::credentials`, with a TODO in the code |
| Three checks cannot fail for an accepted offer: missing token response, missing credential configurations, and an offer of no configuration (the type is non-empty). | `SendCredentialRequest` |
| The aggregate's own state never holds its ID; only the view sets it. | `Offer::apply` |
| In `bc-holder`, the token response is lost when accepting loses a race with another write to the offer: the token request was answered, and the pre-authorized code redeemed, but the write fails with a conflict. | `accept_credential_offer`, test `a_decision_on_a_state_that_has_moved_on_fails_with_a_conflict` |
| In `bc-holder`, an issued credential is lost the same way when the credential request loses a race: `send-credential-request` declares "state as read", so if a concurrent accept of the same `Accepted` offer writes first, the write of `credential-response-received` fails with a conflict after the issuer has issued the credential. | `send_credential_request`, not tested |
| A received offer never ends on its own: it does not expire, and no command removes it. A pending offer stays pending. | no such command |

### Holder credentials

| Finding | Where |
| --- | --- |
| The same credential can be added any number of times, each time under a new ID. | `AddCredential`, no check against kept credentials |
| A credential whose status list token cannot be fetched or read is kept: the status check is skipped with a warning. This is deliberate in the code. | `CredentialStatusChecker::check_credential_status`, with a TODO in the code |
| No command removes a holder credential. | no such command |

### Presentations

| Finding | Where |
| --- | --- |
| A request without credential IDs is not refused. Both implementations sign a VCDM 1.1 presentation without `verifiableCredential`, with the holder's DID as `iss` (differential test `creating_a_presentation_of_no_credential`). | `create_presentation` of the holder port, `presentation_claims` |
| No command removes a presentation. | no such command |

### Across the context

| Finding | Where |
| --- | --- |
| Aggregates call external systems while handling a command: the credential issuer and the host of a status list. | `Offer::handle`, `Credential::handle` |
| Application logic lived in the HTTP handlers. It moved to the adapters of the holder port (section 7); the handlers only translate requests and errors. The TODO stays. | TODO in `accept`, issue #114 |

## 4. Findings about the tooling

- **Fixed linter:** the rules of `esdm lint` cannot be configured or silenced. Errors fail a run; warnings are
  reported. The holder model has neither.
- **Rejections need invariants:** a scenario can only expect a rejection by a named invariant of the aggregate.
- **Pinned version:** the model is written for ESDM 0.15.0, whose schemas are in `model/schemas`.
- **Download in CI:** `lint-model.yaml` downloads the ESDM binary from the vendor's storage. The URL for 0.15.0
  was checked to exist; the workflow itself has not run yet. No checksum is published for 0.15.0, so the download
  is not pinned to one.
- **Scenario data are validated:** `esdm lint` does not check scenario data against the schemas. The test
  `scenario_data_match_the_schemas` of `bc-holder` checks the data of every event and command of every scenario
  against the schema the model gives it, and the data of every event also against the schema `bc-holder` registers.
  Read-model results and query parameters are not checked.
- **What no test reads:** the loader refuses a feature scoped to neither an aggregate nor a read model, and
  `every_holder_aggregate_and_read_model_is_tested` fails on an invariant no scenario expects (`check_coverage` of
  `model-conformance`; its test `finds_invariants_no_scenario_covers`). Policies, constraints,
  actors and the descriptions of states and read models are prose that no test reads.
- **Scenario comparison is exact:** `null` matches only `null`, an absent member only an absent one, and arrays in
  order.
- **Presentations in scenarios:** the test checks their signature with the holder's key and their structure (`typ`,
  `kid`, holder, `nbf`, the credential they carry). `nbf` is the injected time for `bc-holder`, and 0 for `agent_holder`, which signs
  every presentation as valid from 0 when built with `test_utils`.
- **`std::any::type_name`:** the name inventory compares its output with `unicore.rust-type`; its format is not
  guaranteed to be stable.
- **Base branch:** `next` is a release branch of semantic-release, so this work is based on `foundation`.

## 5. Event review (in progress, nothing decided)

Not applied to any code. It is a list of questions, kept here until they are decided.

Question: which of the 102 recorded events belong in the history, and which only record a step of a protocol
exchange? 102 is the count of the event definitions of the time of this pass, before the model of every context
was written; the model has 106 events now (`EVENTS.md` has one row for each).

Tests applied:

1. **Business fact:** would someone outside engineering name it and care that it happened?
2. **Lifetime:** does it still matter after the request or the next few minutes?
3. **Self-contained:** does the event say what happened on its own?
4. **Derived:** is it another representation of something already recorded?
5. **Sensitive payload:** does it put a secret or personal data into a log that is never deleted?

First pass, from the event definitions. Only authorization is checked against the code.

| Context | Events | Keep | To discuss |
| --- | --- | --- | --- |
| Authorization | 8 | 3 | 5 |
| Holder | 7 | 5 | 2 |
| Identity | 26 | 25 | 1 |
| Issuance | 30 | 22 | 8 |
| Key management | 5 | 5 | 0 |
| Library | 21 | 21 | 0 |
| Verification | 5 | 3 | 2 |
| Total | 102 | 84 | 18 |

Events to discuss:

| Context | Event | Reason |
| --- | --- | --- |
| Authorization | `OAuth2AuthorizationRequestCreated` | a session that matters only until consent or expiry |
| Authorization | `OAuth2AuthorizationRequestExpired` | written only when someone acts on a request after its deadline; follows from `expires_at` |
| Authorization | `AuthorizationCodeCreated`, `AuthorizationCodeRedeemed` | a single-use code valid for 10 minutes |
| Authorization | `AccessTokenIssued` | the token is a signed JWT carrying the same data |
| Holder | `TokenResponseReceived` | protocol step of the accept flow |
| Holder | `CredentialResponseReceived` | carries the credential that `CredentialAdded` records again |
| Identity | `ConnectionSynced` | result of a repeated sync; to check how often it is written |
| Issuance | `NonceGenerated`, `NonceRedeemed` | a short-lived nonce |
| Issuance | `FormUrlEncodedCredentialOfferCreated` | another representation of the offer |
| Issuance | `CredentialRequestVerified` | protocol step before the credential response |
| Issuance | `TxCodeGenerated` | a short-lived value for one offer |
| Issuance | `StatusListCreated`, `IndexAdded`, `IndexUpdated` | each carries the whole status list, which follows from the credentials' status |
| Verification | `FormUrlEncodedAuthorizationRequestCreated` | another representation of the request |
| Verification | `AuthorizationRequestObjectSigned` | the signed form of the request |

Also kept for a second pass: what the kept events carry. Several hold full snapshots, for example the whole DID
document on every change. `ConsentGranted` and `ConsentRejected` carry only an ID and a status, so they say nothing
without the request event before them.

## 6. Decisions

Decisions the modelling forced, and what was chosen. "Team" marks a decision of the maintainers; the others were
made while writing the model and can be revisited.

### Scope and rules

| Question | Decision | Alternative not taken | By |
| --- | --- | --- | --- |
| Which context first? | `holder`: small, and it still has external systems, read models and a flow across aggregates. | `issuance`, the core, with 7 aggregates | Team |
| Describe the code as it is, or as it should be? | As it is. Where model and code disagree, the model is changed. On this branch, the model describes `bc-holder`. | Model the intended behaviour | Team |
| Fix findings while modelling? | Actual bugs are fixed in the new implementation and documented in `model/BEHAVIOUR-CHANGES.md`; the old implementation is unchanged. Other findings are recorded in section 3. | Record only; fix in both implementations | Team |
| Which base branch? | `foundation`. | `next`, a release branch of semantic-release | Team |

### Modelling

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| How are events named? | Kebab-case of the Rust name; the aggregate's name is dropped where the event would repeat it. The Rust name is an annotation. | Keep every name and accept the linter's warning | The linter cannot be configured. |
| How are aggregates named? | By their persisted aggregate type (`received_offer`, `holder_credential`). | By the struct (`Offer`, `Credential`) | The struct names clash with those of `issuance`. |
| How is an aggregate identified? | `generated`, `uuid`. | `state` with an ID field | `Offer` never stores its ID in its state. |
| How is a refused command expressed? | As an invariant of the aggregate, with the error variant in its rule. | none | ESDM allows a rejection only by a named invariant. |
| What about rules on a command's input? | Phrased as invariants over the kept state, for example "a kept credential is decodable". | Constraints without scenarios | They are the main rules of `holder-credential` and need scenarios. |
| What about failures of external calls? | Constraints on the command, without scenarios. | Invariants such as "issuer reachable" | They are not rules over state. |
| What about checks that cannot fail? | One constraint (`defensive-state-checks`), no invariant and no scenario. | An invariant each | A scenario for them cannot be reached through events. |
| How is the accept flow in the HTTP handler modelled? | Two policies, described as "as is, not a subscriber", at most once. | Leave it out, or a process manager | The flow is real behaviour; it keeps no state of its own. |
| One read model or two per aggregate? | One, with two queries. | One per view | ESDM describes what a read model exposes, not how it is stored. |
| Which actors? | `api-client` for the management API, `credential-issuer` for the public offer endpoint. | Roles | `holder` allows every caller. To revisit with a context that checks permissions. |
| How deep are payload schemas? | OpenID4VCI structures are open objects with the properties the model refers to. | Full schemas | The code's OpenAPI description leaves them open too. |
| How do scenarios name signed values? | Placeholders in angle brackets; the test supplies real values and fails on an unknown placeholder. | Real tokens in the model | Tokens are long, expire, and depend on test keys. |

### Checking the model against the code

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Where does the loader live? | A crate of its own, `model-conformance`, without a dependency on the CQRS framework. | Inside each context | All contexts reuse it. |
| Where do the holder tests live? | Unit tests in `agent_holder` (`conformance.rs`). | An integration test | They reuse the fake issuer and signed credentials of the existing tests. |
| How is a rejection matched? | By the error variant the invariant's rule names. | A hand-written table from error to invariant | One place to maintain. |
| How is event data compared? | Exactly: `null` only matches `null`, absent only absent, arrays in order. | Treat `null` and absent alike | The events serialize `None` as `null`; the OpenID4VCI types leave it out. |
| May the tests change production code? | Only `strum::VariantNames` on the command and event enums. | none | Needed to list variants. |
| May the tests change test helpers? | The fake issuer takes its answers as parameters and gained a `/token` route, and switches that make a step fail. It answers only a token request for its pre-authorized code and a credential request with its access token for a configuration it supports, as do the issuers of the API tests. | A second fake issuer | Existing tests are unchanged otherwise. |
| What fails the lint job? | Errors. Warnings are reported. | `--warnings-as-errors` | Warnings of later contexts are meant to become a backlog. |
| Which ESDM version? | 0.15.0, with its schemas in `model/schemas`. | Latest at run time | Reproducible runs. |

## 7. Decisions of the `bc-holder` spike

`bounded-contexts/bc-holder` implements the holder context a second time, on ArchitectureKit, next to `agent_holder`.
It is a technical spike: the behaviour is the as-is behaviour, findings of section 3 included, but for the bugs it
fixes (B-20 to B-22, B-28) and the size limit of its events (B-27). The 27 aggregate scenarios and 16 read-model
scenarios are its acceptance test. The application runs the holder routes on it when the configuration has an
`eventsourcingdb` section, and on `agent_holder` otherwise; the holder API tests run against both. None of these decisions is final. Where `bc-holder` behaves differently from
`agent_holder`, `model/BEHAVIOUR-CHANGES.md` lists it.

Since the cut-over (step 3, [Cut-over](#cut-over) below), `bc-holder` is the only holder implementation and
`agent_holder` is deleted. The tables of the spike stay as its record; where the cut-over changed a decision or
removed a workaround, the cut-over subsection says so.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Replace `agent_holder` or build next to it? | A new crate next to it; the behaviour of `agent_holder` is unchanged, and it stays the default of the application. | Port in place | Both implementations run the same scenarios and serve the same API tests. |
| What is reused from `agent_holder`? | The services, `SignedCredential`, the verification helpers, `presentation_claims`, and the view types as response types. | Copies | One place for protocol logic; responses keep their shape. |
| Which subjects? | `/holder/<aggregate>/<id>` with the aggregate names of the model, for example `/holder/received-offer/{id}`. | Plural or flat subjects | The whole context can be read as one tree. |
| Which event types? | `com.impierce.unicore.holder.<aggregate>.<event>` in kebab-case, without a version suffix. | snake_case as in the integration events | The type follows from the model's names and stays distinct from integration events. |
| Which source? | One per store, passed to `Holder::start`, meant to be the public URL of the instance. | A tag URI, which the EventSourcingDB documentation recommends | Not wired into the application yet; the URL already names the instance. |
| Where do calls to the credential issuer happen? | Inside the decider. See "Workarounds and sacrifices". | Before the decider, in the facade | As is: the aggregate makes these calls today. |
| How do deciders get what they call? | The function that creates a decider takes it as parameters: the services, an ID generator, a clock, the size limit of an event, and for presentations the preferred DID method and signing algorithm, which `Holder::start` reads from the configuration once. | One `Dependencies` struct for all deciders | The documented idiom; the signature shows what each decider depends on. |
| When are the ID generator and the clock read? | Once per decision. The ID generator, and the clock of `add-credential` and `create-presentation`, are read before the decision, outside its future. `send-credential-request` reads the clock inside the decision, once the credential response has arrived: a received credential is verified at the time it was received (B-43). The clock dates a presentation and is the time at which a credential's validity and status are checked (`verify_sd_jwt_credential_at`, `check_credential_status_at`). | Every read inside the decision; every read before it | The documented idiom for a clock, where the time of the command is the time of the check. The issuer signs the credential during the credential request and sets `validFrom` then, so a time read before the request is earlier than the credential's validity can begin. |
| May a command be retried after a conflict? | No. `Holder::start` builds its store without conflict retries. | Retries; a store passed in by the caller | A retry would repeat the token request, which redeems the pre-authorized code. Retries are set per store. |
| Which precondition per command? | "State as read" for receive, accept, credential request and reject; none for add credential and create presentation. | "Subject must exist" for commands on a received offer | The latter two read no state. Receiving reads it since B-22. The existence check stays in the decider so the error is the one the model names. |
| Which error types? | `bc-holder` owns `OfferError`, `CredentialError` and `PresentationError`, with the variant names and messages of `agent_holder`, new variants for the refusals only it makes (B-20, B-22, B-27), and implements `Categorized` on them. | A wrapper around the enums of `agent_holder` | The documented idiom; no wrapper type in every match. A test compares every message. |
| Which category has a failed token or credential request? | None ("outcome unknown"). | Transient | The issuer may have acted already. |
| What do events carry? | The same data as today, including the ID and status the subject and type already express. | Leaner events | The scenarios compare event data exactly. |
| Which types are in the event data? | Types `bc-holder` owns. Owned structs derive their schema; the issuer's protocol objects and signed values sit in owned newtypes with private, boxed values and hand-written schemas. | Protocol types in the events; mirrors of the protocol types | The protocol types keep the exact as-is shape; mirrors would copy the protocol into the events. |
| How are large event variants handled? | The protocol values are boxed inside their newtypes. | A lint exception for large enum variants | The `Events` derive takes one event per variant, not a `Box` of one. |
| Which ID type do commands hold? | `Id`, a string checked against the rules for a subject segment and a length that keeps every subject within 1,024 characters, when it is built or deserialized. The ID generator of the credential request and the holder credential ID of a received credential in the event data are `Id`s too, so the accept flow adds every received credential. | A `Subject`, as the documentation's commands hold | The commands deserialize from the model's data (`received_offer_id`), and the events write the ID as a string. |
| What are the read model items? | Types `bc-holder` owns, without `Serialize`. The answers turn them into the view types of `agent_holder`. | The view types of `agent_holder` as items | The documented idiom: an item describes what a view stores, an answer what a caller sees. |
| How are queries answered? | One function per query of the model, over any `View` or `KeyedView` of the items. A list is ordered newest first by the ID of the event that added each item, which the item holds (`QueryExt::order_by_descending`), not by the order of the view. | Methods on the projections | The documented idiom; a view in a database fits the same functions. |
| What does a command of the facade return? | The events it wrote. A caller waits for them on the view it reads (`Holder::wait_for`). Accepting an offer returns its events by view. | The view after the command | The documented idiom; a view that lags is not a failed command. |
| Where is the accept flow? | In the facade, in one call, as the HTTP handler does it today. The credentials to add come from the written `credential-response-received` event. | Subscribers to events; reading them from the read model | As is (see the two policies in the model); the written event does not lag. |
| How are the read models stored? | In memory, rebuilt from the events at start. `Holder::start` returns once they have caught up. | A database | Decided by the team for a start. |
| How do the database tests start EventSourcingDB? | A helper in `bc-holder` starts the binary that `EVENTSOURCINGDB_BINARY` names as a child process, or else a container, one database per test. | ArchitectureKit's container support | Its container dependency conflicts with the workspace's, and it cannot run a binary. |
| Which image tag do the database tests use? | `1.3.0`, unless `EVENTSOURCINGDB_IMAGE_TAG` names another. | `latest` | The EventSourcingDB documentation advises against `latest`. |
| Which feature gates the database tests? | `docker-tests`, as in the other crates of the workspace. | A new name such as `eventsourcingdb-tests` | One gate name across the workspace; the binary is an opt-in. |
| Where do the test fixtures live? | In `agent_holder::test_utils`, used by the conformance tests of both crates. | Copies in `bc-holder` | No second copy to keep in step. |
| How is a second receipt refused (B-22)? | The decider refuses an offer that was received (`CredentialOfferAlreadyReceivedError`); the command declares "state as read", so a receipt racing another one fails with a conflict. | `on_pristine_subject` alone | Its refusal is a conflict, not a refusal by an invariant, so no scenario can express it. |
| Which errors do the fixes use? | Two new variants of `OfferError`, `CredentialOfferNotAcceptableError` (B-20) and `CredentialOfferAlreadyReceivedError` (B-22), category `Domain`; B-21 keeps `BatchCredentialRequestError`, B-28 `MissingCredentialConfigurationError`, now category `Domain`. | Reuse `CredentialOfferStatusNotPendingError` | Its message speaks of rejecting an accepted offer. |
| In which order does accepting check? | Offer received, then status, then number of configurations, then the calls to the issuer. | Status after the authorization server metadata | A refused offer causes no call to the issuer. |
| One invariant or two for the number of configurations? | One, `single-credential-configuration`, for accepting and the credential request. | A second invariant for accepting | A rejection is matched by the error variant its invariant names, and both use the same. |
| Where are the known differences listed? | In `agent_holder/src/conformance.rs`, with the entry ID and the outcome of `agent_holder`; the runner checks that outcome and fails if `agent_holder` behaves as the model says. | A second model for `agent_holder`; skipping the scenarios | The difference stays checked in both directions. |
| How does an entry name its scenarios? | A bug-fix entry is a section `### B-<n>: ...` with a line `- **Scenarios:**`; a test compares them with the list. | A column of the tables | Each entry is read on its own; the tables stay narrow. |
| Where do the differential tests live? | In `bc-holder`, which depends on both; the `cqrs-es` adapter moved to `agent_holder::test_utils`. | A crate of their own | No new crate; the adapters are those of the conformance tests. |
| How are the read models compared? | Read-model features with a `result` per query; `agent_holder`'s views are fed through `GenericQuery` and `ListAllQuery` and read through the `HolderPort` of `CqrsHolder`, as the HTTP handlers read them; `bc-holder`'s projections are read through its queries and answers; an unknown ID answers `null`. | `then.readModel`; through the HTTP handlers | The answers are what a caller sees; the handlers add only authorization and status codes. |
| How does the HTTP layer reach the holder context? | Through a port, `agent_holder::port::HolderPort`: the five commands and seven queries of the model, with two adapters, `CqrsHolder` (`agent_holder`) and `bc_holder::facade::Holder` (`bc-holder/src/port.rs`). | The handlers choose between two sets of calls; ArchitectureKit's `httpapi` | One HTTP layer, one set of tests, and the application logic out of the handlers. `httpapi` would answer with other status codes and problem types (B-2 to B-4 before). |
| Where does the port live? | In `agent_holder`, next to the view types it answers with. | A crate of its own; `bc-holder`; `agent_api_http` | `bc-holder` depends on `agent_holder`, so both adapters can implement a trait there without a cycle. A crate of its own would still need the view and error types of `agent_holder`. |
| What does `ApiState.holder_state` hold? | `HolderState`, still cloneable with a public `authorization_checker`, now with the port (`holder: Arc<dyn HolderPort>`) instead of the command handlers and view repositories, which moved to `CqrsHolder`. | A new state type next to `HolderState` | A deployment that replaces the checker after start by cloning the state keeps working unchanged. |
| Who authorizes? | Each adapter, with the checker and caller it is handed (`Access`), at the same points and with the same operation names as the handlers before; shared helpers build the requests. | The HTTP handlers, before they call the port | The accept flow authorizes its internal steps between its commands, which a handler cannot do around one call. A test checks the requests of every route against both adapters. |
| How are the internal steps of accepting authorized on `bc-holder`? | `Holder::accept_credential_offer_checked` asks a check before each step (`AcceptStep`); the adapter authorizes it as `Caller::Internal`. The read of the offer before accepting is authorized but not asked (B-5). | Splitting the facade's accept into steps that the adapter calls | The flow stays in one place in the facade. |
| How are errors answered? | The port has one error type, `HolderError`. Its variants map to the status codes and problem types the handlers answered with; `bc-holder`'s refusals are mapped to the variants of `agent_holder` with their name. | The categories of `Categorized` | The categories would change status codes (B-3). |
| Which code for cases only `bc-holder` has? | The code of the closest case of `cqrs-es`, with a problem type of its own: `409` for the two new refusals of an offer's status, `503` for a conflict (as `AggregateConflict`), `500` for an unknown outcome and a failed verification (as a failure of the event store). The size refusals of B-27 are decided below. | `503` for an unknown outcome | `503` invites a retry, which can carry a command out twice. |
| Which code for a credential or presentation too large to be kept (B-27)? | `413` for a credential added through `POST /v0/holder/credentials`; `502` for the credential the issuer sent while an offer is accepted (`HolderError::ReceivedCredentialTooLarge`); `422` for a presentation whose credentials are too large together. Each keeps its problem type and title. | `501` for all three, as the other credentials UniCore does not keep (`holder#unsupported-credential-format`) | Decided by the team: each code names what cannot be kept. The added credential is the content of the request; the accept request is fine, but what the issuer sent cannot be kept, as when it does not verify (`502`); the presentation request is well-formed but cannot be carried out. |
| What does a command answer with through the port? | What it wrote: adding a credential and creating a presentation answer from the written event, accepting from the offer's events, which the facade loads from the database (`Holder::load_received_offer`, with `State` implemented on the item of `received-offers`). A read model that lags behind is never answered as a failure (B-7). | The read model, and `500` if it lags | ArchitectureKit's documentation of `NotCaughtUp`: the write has succeeded, so it is answered as a success; a failure invites a retry that stores the command twice. |
| Do commands wait for their read models? | Yes, every command, up to 5 seconds, also after an accept that failed halfway, so that a query after it sees it, as with `cqrs-es`. A wait that times out is logged at `warn`. | Answer at once and let a caller retry its read | The API tests read right after writing; clients do too. |
| Who generates IDs? | The adapters, UUIDs as the handlers did. | The handlers | Application logic. |
| How is the implementation chosen? | An optional `eventsourcingdb` section of the configuration: present, the holder runs on `bc-holder`; absent, on the event store. | A type of `event_store`; a feature flag | Only the holder moves; the other contexts keep `event_store`. A feature flag would need the section anyway. |
| Which source by default? | `public_url`, unless the section names one. | A required setting | The decision above: the public URL names the instance. |
| How do the application tests reach a local issuer? | `state_with_holder_services`, hidden from the documentation, takes the holder services. | A feature that allows plain `http` | The production wallet refuses issuers on `127.0.0.1` over plain `http`, and the test must not weaken it. |
| How are the API tests run against both? | One body per test, generated twice by a macro: `cqrs_es::*`, and `eventsourcingdb::*` with `docker-tests`, each with a database of its own. Tests whose outcome differs say so per adapter (B-20, B-21). | Two copies; `rstest` cases | One body, so a difference cannot hide in a copy. |

### Workarounds and sacrifices

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| Deciders call external systems: the credential issuer (receive, accept, credential request); the host of a status list, with an HTTP client built inside `agent_shared` (add credential); the issuer's DID, resolved over the network for a `did:web` issuer of a `vc+sd-jwt` credential (add credential, credential request); and the key manager, which signs (create presentation). This is the main sacrifice of the spike. | `received_offer.rs`, `holder_credential.rs`, `presentation.rs` | As is, the calls are part of the decision. Moving them out changes events and flow. | Pure deciders and a process manager: accepting records only the decision; a process manager reacts to it, requests the token once and records the response through a further command. The credential request and the status check follow the same pattern. |
| No conflict retries for any command of the store. | `facade.rs` (`Holder::start`) | Two deciders must not decide twice. ArchitectureKit sets retries per store. | A retry setting per command or decider. |
| Newtypes with hand-written schemas around values of other crates. | `data.rs` | The orphan rule forbids implementing `Schema` for them, and the derive cannot describe them. | A schema for a field at its use site, or `Schema` implemented by the protocol crates. |
| Hand-written schemas for the status each event of a received offer sets, `{ "const": <status> }` as in the model, through a unit type per status (`AcceptedStatus`, `CredentialsReceivedStatus`, `RejectedStatus`). | `data.rs` | The `Schema` derive refuses enums and cannot express a constant. | A schema attribute on a field, or a derive for constants. |
| Event data repeats the ID and the status. | `received_offer.rs`, `holder_credential.rs`, `presentation.rs` | The scenarios compare the as-is data exactly. | Leaner events in the model, with an upcaster for stored events. |
| Commands hold an `Id`, not a `Subject`. | `eventsourcingdb/src/id.rs` and every command | The commands take the model's data; the subject scheme cannot deserialize an ID into a subject. | Deserializing a subject through a `SubjectScheme`. |
| The event type prefix is repeated in every event. | every `#[event(type = ...)]` | The `Event` derive takes the type as a string literal only. | A prefix on the `Events` enum, or a constant as the type. |
| A caller waits on each view only for the events written to its subjects; accepting splits its events by view. | `facade.rs` (`Accepted`) | `wait_for_written` waits for the highest event ID, which may lie in a subject the view does not read. | A wait that takes only the events of the view's subjects. |
| An own database helper for tests. | `eventsourcingdb/src/test_database.rs` | ArchitectureKit's container support conflicts with the workspace's container tooling and cannot run a binary. | A `testing::Database` that runs a binary, or a compatible container dependency. |
| A `vc+sd-jwt` credential whose issuer key cannot be resolved is refused as invalid, category `Domain`, also when resolving failed on the network, such as a `did:web` document that could not be fetched. | `error.rs` (`InvalidCredential`, `InvalidCredentialError`) | `verify_sd_jwt_credential` of `agent_holder` turns every validator error into a message; the validator of `identity_kit` reports a failed resolution as `ValidationError::KeyResolution` with an opaque cause (`KeyResolutionError::Failed`), which does not say whether the network failed. | A resolver error that tells a failed fetch apart, and a variant of the error for it with category `Transient`. |
| The error enums repeat those of `agent_holder`. | `error.rs` | The model names the variants; the HTTP API answers with the messages. | Retiring `agent_holder`. |
| Errors of `bc-holder` are mapped to those of `agent_holder` variant by variant, and two to variants of their own in `HolderError`. | `port.rs` | The HTTP layer maps the errors of `agent_holder`. | Mapping the errors of `bc-holder` in the HTTP layer once `agent_holder` is retired. |
| The commands of `bc-holder` repeat the operation names of `agent_holder` (`OPERATION`), for authorization and the log; a test keeps them equal. | `received_offer.rs`, `holder_credential.rs`, `presentation.rs` | Authorization rules and log searches use the names `agent_holder` published. | Retiring `agent_holder`, or names both take from one place. |
| The adapter on `bc-holder` asks the authorization checker about reads it does not make: the lookup of the offer before accepting (B-5), the read of the received credentials (`AcceptStep::ReadReceivedCredentials`) and the reads of the answers after a command, which come from what was written. | `port.rs` | Every route asks the same questions as before, so that a checker allows and refuses the same requests. | A checker that authorizes the operations of the model rather than the steps of `agent_holder`. |
| The holder's events carry no caller (B-25). | `facade.rs` | The data of the events is fixed by the scenarios and the registered schemas; EventSourcingDB has no field for metadata. | A caller in the event data, with new event types, or a metadata field of EventSourcingDB. |
| `/readyz` does not show the state of the holder's projections (B-19), and the application never calls `Holder::stop`; dropping the holder cancels its projections without waiting for them. | `agent_application` | `Holder::runs` and `Holder::stop` exist, but the application holds the holder as `dyn HolderPort`, and readiness is one flag set once at start. | Readiness that asks `Holder::runs`, and a shutdown that calls `Holder::stop`, with the holder kept as `Holder` next to the port. |
| A credential or presentation whose event would exceed 64 KiB is refused (B-27); a credential the issuer sent is lost then. The size is estimated from the serialized data, with the escapes the database writes and 512 bytes for the fields it adds (348 measured). | `eventsourcingdb/src/size.rs` | EventSourcingDB limits an event to 64 KiB, fixed, and its documentation advises keeping large content elsewhere. The holder keeps a credential twice (`credential-response-received` and `credential-added`, which adds its decoded content). | Payloads outside the event, with a reference in it; or not storing the credential twice, which changes the events. |
| `Holder::start` registers the schemas of every event type, although the event shapes of the spike may still change; a database that registered an earlier shape refuses the start (B-13). | `facade.rs` | EventSourcingDB checks data only against registered schemas, and the kit registers them from the code. | Event types that are final, or a new type per changed shape with an upcaster. |
| The event `created` of `presentation` has the generic type `com.impierce.unicore.holder.presentation.created`, which the EventSourcingDB guidance on naming event types advises against. | `presentation.rs` | The type follows from the model's name of the event, which drops the aggregate's name. | A more specific name in the model, such as `presentation-created`, under a new type. |
| The feature `test_utils` of `agent_holder` pulls `model-conformance`, `axum` and `tokio` into a production crate, and the database helper is a feature-gated module of the library of the shared crate `eventsourcingdb` (`test_database`). | `agent_holder/Cargo.toml`, `eventsourcingdb/src/test_database.rs` | The fixtures and helpers are shared by the tests of several crates. | A crate for test support of the holder context. |
| A test process that is killed leaves the EventSourcingDB it started as a child process running. | `eventsourcingdb/src/test_database.rs` | The database is stopped when its `Database` is dropped, which a killed process does not do. | Starting the database in a process group the test runner ends, or the container path. |
| A test seam in the application, `state_with_holder_services`. | `agent_application` | The wallet of the application refuses local issuers. | A wallet whose HTTP client the configuration chooses. |

### What is verified against a real EventSourcingDB

The database tests (`docker-tests`) ran against EventSourcingDB 1.3.0, started from its Linux binary through
`EVENTSOURCINGDB_BINARY`, with ArchitectureKit 1.0.2 and its client SDK 4.2.1 on the v2 API. Every test has a
database of its own.

| Test | Verified |
| --- | --- |
| `holds_credentials_of_accepted_offers` | Receive, accept with credential request and added credential, refused reject, refused accept and receipt of the completed offer, refused accept of an unknown offer, create presentation. Written events carry the subject, type and source. |
| `registers_the_schema_of_every_event_type` | Every event type has the schema of the code registered; a second start registers the same schemas again; data that does not match is refused (`event-schema-violated`) as a permanent failure. |
| `runs_on_a_database_that_requires_event_schemas` | With `--require-event-schemas`, the commands work, and an event type without a schema is refused (`event-schema-unregistered`). |
| `a_decision_on_a_state_that_has_moved_on_fails_with_a_conflict` | A reject written while an accept waits for the token response makes the accept fail with `Transient::Conflict` (`precondition-violated` on `isSubjectOnEventId`); the offer stays rejected. The token request had been answered. |
| `projections_read_the_subject_tree_of_their_aggregate` | A tree includes the subjects below the root and excludes a sibling whose name starts the same (`/holder/received-offer-archive`). The projection skips an event below an item and an event of an unknown type, and its view still reaches the revision of the latter. |
| `reads_its_own_writes_by_waiting_for_the_written_events` | Waiting for the written events on the view of their subjects shows the write; waiting on another view times out. |
| `a_credential_too_large_to_be_added_is_refused_before_anything_is_written`, `a_credential_too_large_for_its_response_is_refused_the_same_way`, `a_presentation_too_large_to_be_kept_is_refused` | The three cases of B-27: a credential of about 40 KiB, one of about 63 KiB and a presentation of about 48 KiB of credentials are refused by their deciders; nothing is written and an accepted offer stays `Accepted`. |
| `keeps_integers_beyond_two_to_the_fifty_third` | 9007199254740993, 9223372036854775807 and 18446744073709551615 in event data are read back exactly, in a type with a registered schema and in one without. |
| `the_size_check_keeps_what_the_database_takes` | Of ever larger credentials, each is kept or refused by the check, never by the database, and the largest kept comes within 64 bytes of the estimated limit; an event over 64 KiB is refused by the database with `event-too-large`. |
| `a_receipt_racing_another_under_the_same_id_fails_with_a_conflict` | B-22: a receipt by reference, held while its offer is fetched, fails with `Transient::Conflict` once another receipt under the same ID has written; the offer that was written stays. |
| `failures_of_the_store_map_to_holder_errors` (named `failures_of_the_store_map_to_errors_of_the_port` in the spike) | Data the registered schema refuses is `Permanent::Other`, mapped to `StoreError::Unexpected`; a command on a stopped database is `Transient::Other`, mapped to `StoreError::Unavailable`. The race test maps its conflict to `StoreError::Conflict`. |
| `commands_answer_without_waiting_for_a_read_model_that_lags` | With the projections stopped, every command through the port is carried out and answers from what it wrote; the read model still shows the state before. |
| `rebuilds_the_read_models_on_a_new_start` | A new start rebuilds all three read models to equal items. |

Through the HTTP API, with the same binary:

| Test | Verified |
| --- | --- |
| `agent_api_http/tests/holder.rs`, `eventsourcingdb::*` (17 tests) | Every holder API test body passes on `bc-holder` as on `agent_holder`, but for the outcomes of B-5, B-20, B-21, B-27 and B-28, which differ as documented; the authorization requests of every route, made by an actor, are those of `agent_holder` and of the handlers before the port (also checked against the code before the port); a refused internal step of accepting answers `403` and leaves the same written; lists are newest first; IDs that are no subject segment or too long answer `404`. |
| `eventsourcingdb_answers_a_conflict_with_503`, `eventsourcingdb_answers_a_stopped_database_with_500` | A real race answers `503` `persistence#aggregate-conflict`; a stopped database answers `500` `persistence#database-connection-error`. |
| `signed_presentation_is_subject_to_authorization` | A replaced checker is asked and its refusal answered with `403`. |
| `publishes_signed_presentations_of_the_holder` (`agent_application`; until the removal of `agent_holder` also on `cqrs-es`) | The identity context reads a signed presentation of the holder through the port, without the checker of the holder routes, and `None` for an unknown ID. |
| `agent_application/tests/eventsourcingdb.rs` | The application's real router, with the holder on EventSourcingDB by configuration and the other contexts on the in-memory event store: receive an offer on the public endpoint, accept it, read the credential, create a presentation and read it back, signed too; a second start on the same database rebuilds the offer and the presentation. A database that cannot be reached stops the start, with its cause in the error. |

The tests above ran from the EventSourcingDB binary (`EVENTSOURCINGDB_BINARY`) where the spike was written, and
from the container `thenativeweb/eventsourcingdb:1.3.0` in the Docker-backed CI job.

Not verified:

- signature verification, recursive preconditions, `from_latest`, the state cache and upcasters, none of which
  `bc-holder` uses;
- a database restart while projections run, and large numbers of events;
- an unknown outcome and a failed verification: the kit's failures cannot be built outside it, and no test makes the
  database produce them; their mapping to `HolderError` is read, their answers over HTTP are tested from the port's
  errors;
- the `log` records of ArchitectureKit in UniCore's log (B-17);
- the application on Postgres or MongoDB with the holder on EventSourcingDB, and several instances sharing one
  database (B-11).

### Cut-over

Step 3 of `model/MIGRATION.md`: the HTTP handlers and the identity context call `bc-holder`, the application requires
EventSourcingDB, and `agent_holder` (the `cqrs-es` aggregates, command handlers, views and queries, `CqrsHolder`, the
known differences and the `cqrs-es` test adapter) is deleted. The last commit at which both implementations passed is
`e7c0bede` (branch `claude/foundation-library`); the `beta` branch is the reference for the behaviour before.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Keep the port trait `HolderPort`? | No. The use cases are methods of `bc_holder::facade::Holder` in `api.rs`, each taking the `Access` it runs with, under the names of the port; the handlers and the identity context (`HolderPresentations`) call them on `HolderState.holder: Arc<Holder>`. | Keep the trait as a seam for a fake | Nothing implements it but `Holder`: no handler test uses a fake, the holder API tests run on a real database, and a second implementation is not planned. A trait can come back with the first fake that needs it. |
| How do the use cases and the facade's commands share names? | The facade's commands, which answer with the events they wrote, are `execute_*` (`execute_receive_credential_offer`, ...); the use cases keep the port's names. | A type of their own for the use cases; methods on `HolderState` | The handlers hold one type; `HolderState` is data the deployment clones and changes. |
| Where do `Access`, `HolderError`, `HolderState`, the response types, the services, `SignedCredential`, `presentation_claims` and the test helpers go? | Into `bc-holder`, with `git mv`: `access.rs` (was `agent_holder/src/port.rs`), `state.rs`, `views.rs` (the view structs of the aggregates, was `offer/aggregate.rs`), `services.rs`, `signed.rs`, `presentation_claims.rs`, `test_utils.rs`. The query operation names, which were attached to the view types, are marker types in `access::queries`. | A crate of their own for the API types | One crate per bounded context; nothing else uses them. |
| How are errors answered? | `HolderError` carries the error enums of `bc-holder`, and the HTTP layer maps them directly. The variants `HolderError::OfferNotAcceptable`, `OfferAlreadyReceived`, `CredentialTooLarge`, `ReceivedCredentialTooLarge` and `PresentationTooLarge` are gone, since they are variants of the error enums; a credential the issuer sent that is too large for `credential-added` is answered as `OfferError::CredentialTooLargeError`. `StoreError::Deserialization`, which only `cqrs-es` raised, is gone. Status codes, problem types, titles and details are unchanged (test `refusals_of_bc_holder_keep_their_problem_details`). | Keep the error enums of `agent_holder` as types of the API | The workarounds "The error enums repeat those of `agent_holder`" and "Errors of `bc-holder` are mapped to those of `agent_holder` variant by variant" are removed. |
| How do the operation names stay those published? | A test compares each command's `OPERATION` with its name as a literal (`operation_names_are_those_published`). | Taking the names from one place | The workaround "The commands of `bc-holder` repeat the operation names of `agent_holder`" is reduced to this test. |
| How is the configuration section required? | `eventsourcingdb` stays an `Option` in `ApplicationConfiguration`; the start of the application refuses its absence with an error that names the settings (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`). | A field without `Option` | The configuration is loaded by the tests of every crate and outside the application; a missing required field fails loading with a generic deserialization error, everywhere, instead of the start with a clear one. |
| What happens to the holder's events in an existing event store? | They stay, unread and not carried over (B-24, B-30). The verification of persisted events accepts their aggregate types (`holder_credential`, `presentation`, `received_offer`) unread (`event_verification::retired`); since the removal of the event store UniCore neither opens nor checks it (`model/BEHAVIOUR-CHANGES.md`, B-36). | Remove their verifiers, so that such an event store never becomes ready; move them into EventSourcingDB | Readiness of existing deployments; carrying data over is a decision of the team (B-24). |
| Which client-visible function used a pattern to be removed? | None. The holder registered no integration event projector and no query of the event bus, and `holder_state` ignored the event bus, so neither server-sent events nor integration events carried holder events. The view repositories of `CqrsHolder` and the holder's persisted-event verification are removed with it. | | Nothing to observe in EventSourcingDB behind the API. |
| How do the tests reach a database? | The test database helper is unchanged: the binary `EVENTSOURCINGDB_BINARY` names, or else a container. The holder's database tests run in every test run (`cargo test --workspace`); `docker-tests` of `bc-holder` gates `runs_on_a_database_in_a_container`, which forces the container path (`Database::start_in_container`). | Keep them behind `docker-tests` | The decision of the team for this step. |
| How do the tests that start the application get a database? | Each starts its own and names it in the configuration (`bc_holder::test_utils::configure_test_database`); the three tests of `startup.rs` run one at a time, `run.rs` passes it through environment variables. | One database per test binary | The configuration is global per process; a database outlives no test. |
| What becomes of the differential tests? | They stay as `external_failures.rs`, on `bc-holder` alone, each checking the refusal both implementations made. | Delete them | They are the only tests of the failures of external calls. |
| How do the bug-fix entries of `model/BEHAVIOUR-CHANGES.md` stay tied to the model? | `bug_fixes_name_scenarios_of_the_model` (`bc-holder/src/conformance.rs`): the bug-fix entries are B-20, B-21, B-22 and B-28, each names scenarios, and each scenario exists in the model of the holder. `model-conformance` keeps its support for known differences, which the library uses. | `assert_documented` with an empty list | That function ties scenarios to a list of known differences, which the holder no longer has. |
| What do the model's annotations name? | `unicore.rust-type`, `unicore.rust-views` and `unicore.crate` name the types and crate of `bc-holder`. `unicore.event-type` and `unicore.event-version`, the names `cqrs-es` stored events under, are removed; `unicore.aggregate-type` stays, as the names of the retired aggregate types in the event store. | Keep the names of `agent_holder` | They named deleted code. |
| What of the tests of other crates that used `agent_holder`'s `test_utils`? | `agent_identity`, `agent_issuance` and `agent_authorization` declared it as a dev-dependency without using it; it is removed. `agent_api_http` and `agent_application` use `bc_holder::test_utils` and a test database. | | |
| Where does CI get EventSourcingDB? | Every job that runs database tests sets `EVENTSOURCINGDB_BINARY`: `build`, `test-allow-localhost` and `test-docker` of `format-lint-test.yaml`, and `coverage`, through the action `.github/actions/install-eventsourcingdb`, which downloads the Linux binary of 1.3.0 from `https://eventsourcingdb.s3.fr-par.scw.cloud/1.3.0/eventsourcingdb-linux-amd64`, checks a pinned SHA-256 and exports the variable. The tests behind `docker-tests` that force the container path (`Database::start_in_container`) pull the image instead. | The container in every job | The binary starts faster and needs no image pull. |

Not ported, and why:

- The aggregate tests of `agent_holder` against a real UniCore issuer (`bootstrap_issuer_server`): two of them were
  expected to panic, since the token they compared is created anew each run. The model's scenarios, the external
  failures and the API tests cover the holder against fake issuers;
  `the_holder_accepts_the_offers_of_the_issuer_of_the_same_application`
  (`agent_application/tests/holder_and_issuer.rs`) runs the holder of a started UniCore against its own issuer over
  HTTP, for a `vc+sd-jwt` and a `jwt_vc_json` credential, each offered by value and by reference.
- The `cqrs-es` test of `log_token_response`; `bc-holder` logs the token response itself (B-18).

Workarounds and findings:

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The CI checks the binary against a checksum taken from the binary downloaded on 2026-12-01, not one the vendor publishes: none was found next to the binary. The documentation site could not be reached from where this was written, so the download location was confirmed by its `HEAD` response only. | `.github/actions/install-eventsourcingdb/action.yaml` (was `.github/workflows/format-lint-test.yaml`, `coverage.yaml`) | A pinned checksum detects a changed binary; it cannot tell a changed binary from a tampered one. | Checksums or signatures published by the vendor. |
| UniCore runs on the free tier of EventSourcingDB for now; unlimited use requires a licence of EventSourcingDB. The free tier is an evaluation licence, which allows at most 25,000 events, according to the vendor's documentation of its limits, and which the binary logs at start (`evaluation license has limited capacity`). With every holder event in it, the holder context stops being able to write once that many are stored. Every write then answers `500`, on the management routes with the problem type `persistence#capacity-exceeded`, and is logged once at `error` with its cause (`model/BEHAVIOUR-CHANGES.md`, B-44); reads and `/readyz` answer as before, and a UniCore that starts for the first time on a full database does not start (`docs/configuration/CONFIGURATION.md`, "Running without a licence"). | the decision to run without a licence (`model/MIGRATION.md`) | Decided by the team. | A licence of EventSourcingDB. |
| Until B-39 the application never called `Holder::stop`: it had no graceful shutdown, and dropping the holder cancelled its projections without waiting for them. Since B-39, `run` shuts its server down on `SIGTERM` and `SIGINT` and then stops the projections of every context (`Contexts::stop`). `/readyz` answers `503` while a projection of the holder has not caught up or has stopped, since the review of the cut-over (B-34). | `agent_application` | Resolved with B-39. | — |
| The feature `test_utils` of `bc-holder` pulls `model-conformance`, `axum` and `tokio` into the production crate as optional dependencies; `bc-holder` depends on itself with `test_utils` for its own tests. | `bc-holder/Cargo.toml` | The fixtures and helpers are shared by the tests of several crates. | A crate for test support of the holder context. |

Review of the cut-over (step 4):

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| How is a projection that stops with a failure noticed while the application runs? | `eventsourcingdb::Supervision` (shared crate) watches the runs of a context: a task per run waits for it to stop and logs a failure once, at `error`; `Supervision::is_ready` judges the runs as `architecturekit::httpapi::Health::readiness` does (caught up once, not stopped). `Holder::start` starts it; `Holder::stop` no longer logs. | `Health::readiness` of the kit; a reconnect observer | `Health` needs the kit's feature `http` and answers with its own body; `/readyz` keeps its answer and asks `Supervision::is_ready` of every context through `ReadinessState::with_projections`. The reconnect observer is not called when a run stops. |
| Which events are size-checked? | Every event whose data has no bound, in its decider: also `credential-offer-received` (`OfferError::CredentialOfferTooLargeError`) and `token-response-received` (`OfferError::TokenResponseTooLargeError`), both `502` as the other things the issuer sends (B-23, B-27). `credential-offer-accepted` and `credential-offer-rejected` hold an ID and a status only; a test checks that they fit with the longest ID. | A check in the facade after the decider; one error for every event | The store writes what the decider returns, so a check after it cannot refuse; a refusal names what cannot be kept. |
| How do test databases stay apart? | Each has a random API token of its own, and the helper checks its child process before it asks the port with the token. | One shared token | A database that lost its port to another test's database would otherwise answer the other's ping. |

Suspected, not verified:

| What | Where | Why it may happen | What would verify it |
| --- | --- | --- | --- |
| After EventSourcingDB loses its data while UniCore runs (a temporary data directory, a restore of an older backup), the projections reconnect from their checkpoint, the ID of the last event they applied. If the database then numbers its events from 0 again, new events have IDs at or below that checkpoint and may never reach the read models until UniCore restarts and rebuilds them; commands would still be carried out, each after B-7's wait. | ArchitectureKit's projections, `bc-holder` | An in-memory projection reads again from its checkpoint after a reconnect; the database numbers events from 0. | A database test that starts the holder, writes events, restarts the database process on the same port with an empty data directory, writes again and reads the read model; the same with a backup restored. |


## 8. Removal of the previous foundation

Step 9 of `model/MIGRATION.md`: every bounded context runs on ArchitectureKit 1.0.2 and EventSourcingDB 1.3.0, and what
is left of `cqrs-es`, the MongoDB and PostgreSQL event stores and the code around them is removed. Started from
`29560059` of `claude/foundation-event-publishing`, on `claude/foundation-removal`.

### Inventory before the removal

Taken at `29560059` with `cargo tree -i <crate> --workspace -e normal,dev,build` and a grep of the sources, so that the
deletion can be checked against it. "Used by" names what still referred to an item at that commit.

Dependencies:

| Crate | Pulled in by | Used by |
| --- | --- | --- |
| `cqrs-es` 0.5.0 | `agent_store`, `shared-kernel`, `agent_shared`, `agent_api_http`, `mongo-es`, `postgres-es` | the items below; no context |
| `mongo-es` 0.4.2 | `agent_store`, `infrastructure/stores/mongodb` | `agent_store::mongodb` |
| `postgres-es` 0.5.0 | `agent_store` | `agent_store::postgres` |
| `mongodb` 3.9.1 (driver), `bson` | `agent_store`, `mongo-es` | `agent_store::mongodb` (`MongoEventSource`, history reader, event verification) |
| `sqlx` 0.8 (PostgreSQL) | `agent_store`, `postgres-es` | `agent_store::postgres`; nothing else uses PostgreSQL |
| `testcontainers-modules` feature `postgres` | `agent_application` (dev) | `tests/postgres.rs` |

Crates and modules:

| What | Where | Used by |
| --- | --- | --- |
| `agent_store` (`MongoDB::new`, `Postgres::new`, the in-memory store, `MongoEventSource`, the history reader, `event_verification`) | `agent_store/` | `agent_application` (`EventVerification`, `event_verification`), `agent_api_http` (dev-dependency, unused) |
| `mongodb` (workspace crate: a `CqrsFramework` over `mongo-es`) | `infrastructure/stores/mongodb` | nothing |
| `event_verification` (the verifiers of the retired aggregate types, `core_event_verifiers`) | `agent_application/src/event_verification.rs` | `ApplicationState::verify_persisted_events(_with)`, `run`, the application tests |
| `EventVerification` (`Postgres`, `MongoDb`, `InMemory`), `ApplicationState::event_verification`, `verify_persisted_events`, `verify_persisted_events_with` | `agent_application/src/lib.rs` | `run` (it marks the application ready), the application tests, applications built on `agent_application` |
| `integration_projector` | `agent_application/src/integration_projector.rs` | still used: `core_integration_events`, `integration_event_docs` and the generator of `docs/integration-events.md` live there under the name of the removed projectors |
| `command_handler`, `view_repository`, `streaming_event_store`, `custom_queries`, `application_service`, `service_registry` (built on `application_service`), `test_utils` (`MockCommandHandler`, `in_memory::MemViewRepository`), the re-export `cqrs_es` | `shared-kernel/src` | `agent_store`, `infrastructure/stores/mongodb`, `agent_shared` (`application_state`, `handlers` and their tests) |
| `event_bus`: `EventBusHandle`, `HistoryAscendingResult`, `DedupWindow`, `EventSource`, `EventSourceStream`, `EventHistoryReader`, `Position`, `SubscribePosition`, `SourceEvent`, the `cqrs_es::Query` impl | `shared-kernel/src/event_bus.rs` | `agent_store::mongodb`; staying and used: `CloudEvent`, `Extension`, `EventFilter`, `EventBus`, `BusEventStream`, `EventBusError` |
| `integration_event`: `EventProjector`, `ProjectIntegrationEvent`, `collect_projector_docs`, `IntegrationEvent::into_projected_cloud_event` | `shared-kernel/src/integration_event.rs` | nothing; staying: `IntegrationEvent`, `ContextIntegrationEvents`, the docs types and renderers |
| `application_state` (`Command`, `CommandHandler`, `CqrsComponents`, `CqrsComponentBuilder`), `generic_query`, `custom_queries` (`CustomQuery`, `ListAllQuery`; `newest_first` is re-exported by `agent_api_http::utils`, and nothing calls it) | `agent_shared/src` | `agent_store`, `agent_api_http::handlers` |
| `handlers`: `command_handler`, `public_command_handler`, `query_handler`, `public_query_handler`, `live_query_handler`, `CommandHandlerError`, `QueryHandlerError::Persistence(PersistenceError)` | `agent_shared/src/handlers.rs` | `agent_api_http::handlers`, `error.rs`; `QueryHandlerError` by the port `Templates` of `bc-issuance` and `LibraryState`; staying: `authorize_query`, `authorize_command`, `authorize_command_operation`, used by the `Access` of every context |
| `conformance::CqrsAdapter` (the scenarios on the `cqrs-es` test framework) and the optional dependency on `model-conformance` | `agent_shared/src/conformance.rs` | nothing: every context runs its scenarios on its deciders |
| `handlers.rs`: `command_handler`, `internal_command_handler`, `public_command_handler`, `query_handler`, `internal_query_handler`, `public_query_handler`, `authorize_command` | `agent_api_http/src/handlers.rs` | nothing but `caller`, which every route module uses |
| `ErrorWrapper` and the `IntoApiErrorExt`/`PublicError` impls of `AggregateError`, `PersistenceError`, `CommandHandlerError` | `agent_api_http/src/error.rs` | nothing but their tests; the helpers `aggregate_conflict`, `database_connection_error` and `unexpected_error` are used by the holder, library and other errors; `deserialization_error` only by `AggregateError` |
| `IntoApiErrorExt for EventBusError` (`Event Bus Lagged` `503`, `Event Source Error`, `Unsupported Position`, `Event Bus Closed`) | `agent_api_http/src/error.rs` | nothing but its test: `GET /v0/events` answers a lag with a `lagged` frame and a failed catch-up with its own `events#event-source-error` |

Configuration, tests, CI and deployment:

| What | Where |
| --- | --- |
| `event_store` (`EventStoreConfig`, `EventStoreType`, `EventStorePostgresConfig`), its production checks ("in-memory", "connection string") and its development default `in_memory` | `agent_shared/src/config/mod.rs` |
| `UNICORE__EVENT_STORE__CONNECTION_STRING` set by the `test_utils` configuration | `agent_shared/src/config/provisioned.rs` |
| `event_store:` in the example, fuzz and test configurations | `agent_application/example.config.yaml`, `agent_application/docker/fuzz.config.yaml`, `agent_shared/tests/test.config.yaml` |
| The restart tests on the previous stores, which assert that it holds no events, and their shared flow | `agent_application/tests/mongodb.rs`, `postgres.rs`, `common/mod.rs` (`docker-tests`) |
| `config_mut().event_store = ...` and `UNICORE__EVENT_STORE__TYPE` in the application tests | `agent_application/tests/eventsourcingdb.rs`, `startup.rs` |
| `cqrs-postgres-db` and `pg-admin` (with `db/init.sql`, `db/pgadmin4/servers.json`) | `agent_application/docker/compose.yaml` |
| `fuzz-postgres` | `agent_application/docker/compose.fuzz.yaml`, `scripts/fuzz-openapi.sh`, `docs/testing/fuzzing.md` |
| MongoDB in the quick start | `docs/introduction/quick-start.md` |
| `RUSTSEC-2026-0459` (`libsqlite3-sys`, recorded because of `sqlx`) | `.cargo/audit.toml` |
| CI: the job `test-docker` runs the `docker-tests` of `agent_application` (`postgres`, `mongodb`, `telemetry`) and of the contexts; no Helm chart or Kubernetes manifest is in the repository | `.github/workflows/format-lint-test.yaml` |
| Documentation of the previous foundation | ADRs 0008, 0011 (and others, judged in the ADR of the new foundation), `CONTEXT.md`, `README.md`, `.github/copilot-instructions.md`, `docs/configuration/CONFIGURATION.md`, `docs/deployment/memory.md`, `docs/problem-details/events.md` and `persistence.md`, `infrastructure/stores/README.md`, `shared-kernel/README.md`, `agent_store/README.md`, `AGENTS.md` (`CLAUDE.md`) |

Left in the contexts by the cut-over of event publishing (`model/event-publishing/FINDINGS.md`, section 10), each to be
checked with a grep before it goes (removed in the step after, see "Leftovers in the contexts"): `bc-issuance` (`IntegrationEvents`, `cloud_event`, `OFFER`, `CREDENTIAL`,
`REISSUANCE`, `WithIntegrationEvent::AGGREGATE_TYPE` and `aggregate_id`, `Issuance::start_projection_of`,
`revision_of`), `bc-identity` (`integration_events::cloud_event`, `AGGREGATE_TYPE`,
`Identity::start_connection_projection`, `connections_view`), `bc-verification` (`IntegrationEvents`, `cloud_event`,
`AGGREGATE_TYPE`, `Verification::start_request_projection`, `revision()`), `bc-library`
(`integration_events::cloud_event`, `AGGREGATE_TYPE`), `bc-event-publishing` (the `test-utils` feature, the
dev-dependency on `agent_shared` with `test_utils`, the `RwLock` of `KnownEventTypes`).

### Decisions

| Question | Decision | Alternative | Why |
| --- | --- | --- | --- |
| R1: what a configuration with `event_store` does | Refused at load, with a message that names the migration guide by its title and where it is (`docs/migration-guides` of the UniCore repository), not by a path a deployment without a checkout cannot open, and not by a URL, since the guides are not known to be published (B-35); the YAML key and `UNICORE__EVENT_STORE` / `UNICORE__EVENT_STORE__*` in any letter case count; so do an empty or null section (`event_store: ~`, `event_store:`, `event_store: {}`), since `config` 0.14.1 returns it as a value, and the key in other letter case (`Event_Store:`), since `config` lowercases the keys of a file, as it did when the section was read. | Ignore it with a warning, as `event_publishers` is | A deployment that updates would otherwise start without a sign that its previous database is no longer read; the refusal costs one edit of the configuration. |
| R2: what marks the application ready | `ApplicationState::mark_ready`, which `run` calls right after the start; an application built on `agent_application` calls it where it called `verify_persisted_events` (B-36). The projections still gate `/readyz`. | Mark ready inside `ApplicationState::new`; keep a no-op `verify_persisted_events` | An embedding application decides when everything of its own has started, as before; a no-op under the old name would hide that nothing is verified any more. |
| R3: `integration_projector` | Renamed to `integration_events`, items unchanged. | Delete it, move its items to `bc-event-publishing` | Still used: the type lists of the stream and the generator of `docs/integration-events.md` live there; only its name refers to the removed projectors. |
| R4: the restart test on the previous stores | One restart test on EventSourcingDB in `agent_application/tests/restart.rs`, run in every test run, with every assertion of before but those on the previous store (B-38). | Delete it with the stores | It is the only test that restarts the whole application on the same database. |
| R5: `QueryHandlerError` | Keeps its name and `Authorization`; `Persistence(PersistenceError)` becomes `Unexpected(Box<dyn Error + Send + Sync>)`, answered `500 unexpected#unexpected-error` as before. | Replace it with each context's own error | The port `Templates` of `bc-issuance` and `LibraryState` use it; the answer stays the same. |
| R6: `EventBusError` | `Lagged` and `Closed` stay; `Source` and `UnsupportedPosition` and the problem mapping of the error go (B-37). `Lagged` is produced by the integration event stream and handled by its subscribers. `Closed` is reserved for an implementation of `EventBus` whose stream can end: nothing produces it, the workers of `bc-event-publishing` (`http.rs`, `nats.rs`) and the catch-all arm of `GET /v0/events` (frame `{"error": "Event bus error"}`) match it as part of the port's contract. | Keep the mapping | No route answered with it since the event publishing context moved. |
| R7: `service_registry` | Deleted with `application_service`, which it was built on. | Keep it | Nothing used it. |
| R8: the `NUL` check of `agent_api_http` | Kept; its comment names the previous store as the reason it was added. | Remove it with PostgreSQL | Removing it would change what the API answers (`request#unsupported-character`). |
| R9: the leftovers in the contexts (inventory, last paragraph), and the items of `shared-kernel/src/authorization.rs` this removal left without a user: `AuthorizationCheckerFor`, `AuthorizationConfigurationError`, `Actor::id`, `Actor::type_name`, `ActorSubject::id`, `ActorSubject::type_name`, `Actor::service_account`, `Actor::with_caller_id` | The leftovers in the contexts are removed in the step after, on `claude/foundation-leftovers` (see "Leftovers in the contexts"). The `shared-kernel` items are kept for applications built on UniCore, unused in this workspace; the doc of `Actor::caller_id` no longer speaks of event provenance, and that of `QueryOperation` no longer describes the removed view lookup as current (its TODO is unchanged). | Remove them in this step | The contexts' leftovers are inside the contexts and work; removing them changes the contexts' code and conformance tests, which is each context's step 4. The `shared-kernel` items are public API of an application built on UniCore (the authorization of its own routes); their callers in the workspace wrote the caller metadata of `cqrs-es` and are gone with it. |

### What was removed

- Crates: `agent_store`, `infrastructure/stores/mongodb`. Dependencies: `cqrs-es`, `mongo-es`, `postgres-es` and with
  them `mongodb`, `bson`, `sqlx` and `libsqlite3-sys`; from `shared-kernel` also `tokio`, `tokio-stream`, `tracing`,
  `url` and the feature `test-utils`; from `agent_shared` `model-conformance`, `indexmap` and `time`; the `postgres`
  feature of `testcontainers-modules`; the advisory ignore `RUSTSEC-2026-0459`.
- Modules: `agent_application::event_verification`, `EventVerification` and `verify_persisted_events(_with)`;
  `shared-kernel`'s `application_service`, `command_handler`, `custom_queries`, `service_registry`,
  `streaming_event_store`, `view_repository` and `test_utils`, the `cqrs_es` parts of `event_bus` and the projectors of
  `integration_event`; `agent_shared`'s `application_state`, `conformance`, `custom_queries`, `generic_query` and the
  handlers but the authorization helpers; `agent_api_http`'s handlers but `caller`, and the error impls of `cqrs_es`
  and `EventBusError`; `newest_first` and `newest_first_ref` of `agent_api_http::utils`, which nothing called, and
  with them the `indexmap` dependency of `agent_api_http`.
- Configuration: `event_store` and its production checks. Tests: `agent_application/tests/mongodb.rs`, `postgres.rs`,
  `common/`. Docker: `cqrs-postgres-db`, `pg-admin`, `fuzz-postgres`, `agent_application/docker/db/`.
- Documentation: ADR 0013 describes the new foundation; ADRs 0007, 0008 and 0011 are superseded by it, ADR 0004 is
  annotated; the event store is gone from the configuration, quick start, memory, problem details, `CONTEXT.md`,
  `AGENTS.md`, the copilot instructions and the READMEs of `shared-kernel` and `infrastructure/stores`.

### Leftovers in the contexts

Removed in the step after the removal, on `claude/foundation-leftovers`, without a change of behaviour: no route,
stored event, integration event, log line or model scenario answers differently. Each item was checked with a grep of
the whole workspace (sources, tests, benches, fuzz targets, documentation, `model/`) first.

| Context | Removed | Used before by |
| --- | --- | --- |
| `bc-issuance` | `integration_events::IntegrationEvents`, `cloud_event`, the constants `OFFER`, `CREDENTIAL`, `REISSUANCE`, `WithIntegrationEvent::AGGREGATE_TYPE` and `aggregate_id`; `Issuance::start_projection_of`, `Issuance::revision_of` | the bridges of `IssuanceTasks` |
| `bc-identity` | `integration_events::cloud_event`, `AGGREGATE_TYPE`; `Identity::start_connection_projection`, `Identity::connections_view` | `ConnectionBridge` |
| `bc-verification` | `integration_events::IntegrationEvents`, `cloud_event`, `AGGREGATE_TYPE`; `Verification::start_request_projection`, `Verification::revision` | `VerificationBridge` |
| `bc-library` | `integration_events::cloud_event`, `AGGREGATE_TYPE` | `TemplateBridge` |
| `bc-event-publishing` | the `RwLock` of `KnownEventTypes`, which nothing writes after construction (an `Arc<HashSet<String>>` now) | the registry extended by the projectors before E7 |

The tests of these items assert the integration events of the stored events through `INTEGRATION_EVENTS` of each
context now, as the integration event stream makes them; what was asserted only of the removed items (the IDs
`<aggregate type>:<ID>:<sequence>`, the time set by `cloud_event`, a poisoned lock) went with them.

Kept, though named in the inventory or found alongside:

- The feature `test-utils` of `bc-event-publishing`: it exposes `HttpEventPublisherWorker::new_allowing_local_network`,
  which the tests of the credential endpoint of `agent_api_http` use.
- The dev-dependency of `bc-event-publishing` on `agent_shared` with `test_utils`: the test `tests/logging.rs` loads
  the test configuration through it, and fails without it.
- `Issuance::child_token`, `Verification::child_token` and `stop` of both: the lifecycle of a context, as in the
  other contexts; their documentation no longer names the removed projections.
- `Identity::documents_view` and `Identity::services_view`: read access, unused in this workspace, and never used by a
  bridge.
- The model of the event publishing context names the integration event stream in its description and glossary
  (`Integration Event Stream`, with `Event Bus` as a term to avoid), and no longer the event bus.

### End state

`cargo tree -i <crate> --workspace` matches no package for `cqrs-es`, `mongo-es`, `postgres-es`, `mongodb`, `bson` and
`sqlx`, and `Cargo.lock` has none of them. What remains of the previous foundation is in the documentation of the
contexts, which compares their behaviour with the implementation on `cqrs-es`. The leftovers of R9 in the contexts are
removed (see "Leftovers in the contexts").

Left outside the contexts, on purpose: the `shared-kernel` authorization items of R9, kept for applications built on
UniCore and unused in this workspace; `EventBusError::Closed`, reserved and produced by nothing (R6); and
`Extension::new` of `shared_kernel::event_bus`, which nothing calls (it was not called at `29560059` either).

Found unused during the removal and not touched by it, since they were unused already at `29560059` and none of them
was used by the removed crates:

- the `[workspace.dependencies]` `derive_more`, `mockall`, `serde_json_path_to_error`, `strum_macros` and `temp-env`,
  which no member uses (`agent_shared` declares its own `temp-env`);
- `futures` as a normal dependency of `agent_application`, used only by its tests;
- the feature `local_development` of `agent_shared`, which nothing enables or reads.
