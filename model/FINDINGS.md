# Findings from modelling UniCore

What came up while the domain was written down as an [ESDM](https://www.esdm.io) model: where the model deliberately
differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned out to be.

- **Covered so far:** the `holder` bounded context (`agent_holder`).
- **How the model is checked:** `model-conformance` and `agent_holder/src/conformance.rs` compare names with the
  code and run every scenario against the aggregates.
- **Rule:** the model describes the code as it is. A finding listed here is not fixed by changing the model.
- **Findings stay in the code for now:** the current work does not refine business logic. Gaps and mistakes are
  recorded in section 3 and left as they are.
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
| Accept flow | the handler of `POST /holder/offers/{offer_id}/accept` sends `SendCredentialRequest` and `AddCredential` itself | two policies, marked "as is, not a subscriber", with delivery at most once |
| Actors | every caller is allowed (`AllowAllAuthorizationChecker`); the credential offer endpoint is public | `api-client` and `credential-issuer` |
| Failures of external calls | error variants of the aggregate | constraints on the command, without scenarios. ESDM ties a rejection to an invariant over state, and an unreachable issuer is not one. |
| Input rules | checks on the command's data | invariants over the kept state, for example `credential-decodable` on `holder-credential` |
| OpenID4VCI payloads | typed (`CredentialOfferParameters`, `TokenResponse`, ...) | open objects with the few properties the model refers to |
| Signed values in scenarios | real credentials and presentations | placeholders such as `<credential JWT>`, filled in by the test fixtures |

Not in the model yet:

- the use of holder presentations by the identity context (linked verifiable presentations);
- the HTTP layer beyond the `operation_id` of each command and query;
- result shapes of the queries, which are only outlined.

## 2. Where the first draft of the model was wrong

Found by running the scenarios against the code. The model now states what the code does.

| Draft claimed | Code does |
| --- | --- |
| A credential request for an offer that was never received is refused for the missing offer. | It is refused for its status: an unknown offer has the default status `Pending` (`CredentialOfferStatusNotAcceptedError`). |
| The status of a credential with a status claim is always checked when it is added. | The status is not checked, and the credential is kept, if the claim names no status list or the status list token cannot be fetched or read. |
| A credential configuration of format `jwt_vc_json` needs only its `format`. | It also needs `credential_definition`; without it the event does not deserialize. |

## 3. Findings in the as-is behaviour

### Received offers

| Finding | Where |
| --- | --- |
| An offer can be accepted in any status. A rejected or completed offer is accepted again, which obtains another credential under a new ID. A warning is logged. | `AcceptCredentialOffer`, with a TODO in the code |
| The accept flow is not resumed after a failure between its steps. The offer stays `Accepted` or `CredentialsReceived` without a kept credential until it is accepted again. | handler of `POST /holder/offers/{offer_id}/accept` |
| A transaction code is never sent with the token request, so an offer that requires one cannot be redeemed. | `AcceptCredentialOffer` (`tx_code: None`) |
| Only the pre-authorized code grant is supported. | `AcceptCredentialOffer`, with a TODO in the code |
| An offer of several credential configurations is refused only at the credential request, after it was accepted and a token was obtained. | `SendCredentialRequest` |
| Only the first credential of an issuer's response is kept; further ones are dropped. | `SendCredentialRequest` |
| A failed nonce request is ignored and the credential is requested without a nonce. | `SendCredentialRequest` |
| Receiving is not limited to new offers; a second receipt under the same ID replaces the first. Not reachable through the API, which generates the ID. | `ReceiveCredentialOffer` |
| The offer keeps the received credentials, which duplicates `holder-credential`. | `Offer::credentials`, with a TODO in the code |
| The access token of the issuer is recorded in an event. | `TokenResponseReceived` |
| Three checks cannot fail for an accepted offer: missing token response, missing credential configurations, and an offer of no configuration (the type is non-empty). | `SendCredentialRequest` |
| The aggregate's own state never holds its ID; only the view sets it. | `Offer::apply` |
| A received offer never ends on its own: it does not expire, and no command removes it. A pending offer stays pending. | no such command |

### Holder credentials

| Finding | Where |
| --- | --- |
| The issuer signature of a credential JWT is not verified when it is added; that of a `vc+sd-jwt` credential is. | `AddCredential`, stated in the API description |
| A credential whose status cannot be determined is kept (see section 2). | `AddCredential` |
| The status of a credential is checked once, when it is added, and not again. | `AddCredential`, the only caller of the status check |
| The same credential can be added any number of times, each time under a new ID. | `AddCredential`, no check against kept credentials |
| No command removes a holder credential. | no such command |

### Presentations

| Finding | Where |
| --- | --- |
| A presentation is not bound to a verifier: the command takes neither an audience nor a nonce. | `CreatePresentation` |
| A request without credential IDs is not refused before the presentation is built. Not checked what the builder does with it. | handler of `POST /holder/presentations`, `presentation_claims` |
| No command removes a presentation. | no such command |

### Across the context

| Finding | Where |
| --- | --- |
| Aggregates call external systems while handling a command: the credential issuer and the host of a status list. | `Offer::handle`, `Credential::handle` |
| Application logic lives in the HTTP handlers. | TODO in `accept`, issue #114 |

## 4. Findings about the tooling

- **Fixed linter:** the rules of `esdm lint` cannot be configured or silenced. Errors fail a run; warnings are
  reported. The holder model has neither.
- **Rejections need invariants:** a scenario can only expect a rejection by a named invariant of the aggregate.
- **Pinned version:** the model is written for ESDM 0.15.0, whose schemas are in `model/schemas`.
- **Download in CI not verified:** `lint-model.yaml` downloads the ESDM binary from the vendor's storage. The URL
  follows the documented pattern but was not reachable when the workflow was written, and no checksum is
  published for 0.15.0.
- **Scenario comparison is exact:** `null` matches only `null`, an absent member only an absent one, and arrays in
  order.
- **Presentations in scenarios:** the test checks their structure (`typ`, `kid`, holder, the credential they
  carry), not their signature.
- **`std::any::type_name`:** the name inventory compares its output with `unicore.rust-type`; its format is not
  guaranteed to be stable.
- **Base branch:** `next` is a release branch of semantic-release, so this work is based on `foundation`.

## 5. Event review (in progress, nothing decided)

Not applied to any code. It is a list of questions, kept here until they are decided.

Question: which of the 102 recorded events belong in the history, and which only record a step of a protocol
exchange?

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
| Authorization | `AuthorizationCodeCreated`, `AuthorizationCodeRedeemed` | a single-use code valid for 10 minutes; its ID is the code |
| Authorization | `AccessTokenIssued` | the token is a signed JWT carrying the same data |
| Holder | `TokenResponseReceived` | protocol step; carries the issuer's access token |
| Holder | `CredentialResponseReceived` | carries the credential that `CredentialAdded` records again |
| Identity | `ConnectionSynced` | result of a repeated sync; to check how often it is written |
| Issuance | `NonceGenerated`, `NonceRedeemed` | a short-lived nonce |
| Issuance | `FormUrlEncodedCredentialOfferCreated` | another representation of the offer |
| Issuance | `CredentialRequestVerified` | protocol step before the credential response |
| Issuance | `TxCodeGenerated` | carries the transaction code |
| Issuance | `StatusListCreated`, `IndexAdded`, `IndexUpdated` | each carries the whole status list, which follows from the credentials' status |
| Verification | `FormUrlEncodedAuthorizationRequestCreated` | another representation of the request |
| Verification | `AuthorizationRequestObjectSigned` | the signed form of the request |

Also kept for a second pass: what the kept events carry. Several hold secrets, personal data or full snapshots,
for example pre-authorized codes, recipient email addresses, presented tokens and the whole DID document on every
change. `ConsentGranted` and `ConsentRejected` carry only an ID and a status, so they say nothing without the
request event before them.

## 6. Decisions

Decisions the modelling forced, and what was chosen. "Team" marks a decision of the maintainers; the others were
made while writing the model and can be revisited.

### Scope and rules

| Question | Decision | Alternative not taken | By |
| --- | --- | --- | --- |
| Which context first? | `holder`: small, and it still has external systems, read models and a flow across aggregates. | `issuance`, the core, with 7 aggregates | Team |
| Describe the code as it is, or as it should be? | As it is. Where model and code disagree, the model is changed. | Model the intended behaviour | Team |
| Fix findings while modelling? | No. They are recorded in section 3. | Fix as found | Team |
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
| May the tests change test helpers? | The fake issuer takes its answers as parameters and gained a `/token` route. | A second fake issuer | Existing tests are unchanged otherwise. |
| What fails the lint job? | Errors. Warnings are reported. | `--warnings-as-errors` | Warnings of later contexts are meant to become a backlog. |
| Which ESDM version? | 0.15.0, with its schemas in `model/schemas`. | Latest at run time | Reproducible runs. |

## 7. Decisions of the `bc-holder` spike

`bounded-contexts/bc-holder` implements the holder context a second time, on ArchitectureKit, next to `agent_holder`.
It is a technical spike: the behaviour is the as-is behaviour, findings of section 3 included, and the same 20
scenarios are its acceptance test. None of these decisions is final.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Replace `agent_holder` or build next to it? | A new crate next to it; `agent_holder` and the application are unchanged. | Port in place | Both implementations run the same scenarios. |
| What is reused from `agent_holder`? | Services, `SignedCredential`, the error enums, verification helpers and the view types. | Copies | Responses of the API would keep their shape. |
| Which subjects? | `/holder/<aggregate>/<id>` with the aggregate names of the model, for example `/holder/received-offer/{id}`. | Plural or flat subjects | The whole context can be read as one tree. |
| Which event types? | `com.impierce.unicore.holder.<aggregate>.<event>` in kebab-case, without a version suffix. | snake_case as in the integration events | The type follows from the model's names and stays distinct from integration events. |
| Which source? | One per store, meant to be the public URL of the instance. | One per context | Not wired into the application yet. |
| Where do calls to the credential issuer happen? | Inside the decider, through dependencies it captures. | Before the decider, in the facade | As is: the aggregate makes these calls today. |
| May a command be retried after a conflict? | No, the store runs without conflict retries. | Retries | A retry would repeat the token request, which redeems the pre-authorized code. |
| Which precondition per command? | "State as read" for accept, credential request and reject; none for receive, add credential and create presentation. | "Subject must exist" for commands on a received offer | As is: the latter three read no state. The existence check stays in the decider so the error is the one the model names. |
| How do the existing errors fit? | A wrapper sorts each variant into a category: refused by a rule, temporary, permanent, or outcome unknown. | New error types | A failed token or credential request is "outcome unknown": the issuer may have acted already. |
| What do events carry? | The same data as today, including the ID and status the subject and type already express. | Leaner events | The scenarios compare event data exactly. |
| How are IDs and time obtained? | IDs from an injected generator; time from the clock. | The `test_utils` feature switches of `agent_holder` | No conditional compilation in the new crate. |
| How are types of other crates described in event schemas? | Thin wrappers with hand-written schemas. | Derived schemas | The derive cannot describe types of other crates. |
| Where is the accept flow? | In the facade, in one call, as the HTTP handler does it today. | Subscribers to events | As is (see the two policies in the model). |
| How are the read models stored? | In memory, rebuilt from the events at start. | A database | Decided by the team for a start. |
| How do the database tests start EventSourcingDB? | With the workspace's own container tooling, behind the `docker-tests` feature. | ArchitectureKit's container support | Its container dependency conflicts with the workspace's. |

Not verified: nothing ran against a real EventSourcingDB, because its image could not be pulled where the spike was
written. The database tests compile but have never run.
