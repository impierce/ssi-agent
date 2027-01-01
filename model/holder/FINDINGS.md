# Findings from modelling the holder context

What came up while the `holder` bounded context (`agent_holder`) was written down as an [ESDM](https://www.esdm.io)
model. The model describes the code as it is; a finding listed here is not fixed by changing the model.

- **Code:** `beta` at `ad42321`. Paths are relative to the repository; `offer.rs` stands for
  `agent_holder/src/offer/aggregate.rs`, `http/` for `agent_api_http/src/v0/holder/`.
- **Size:** 3 aggregates, 6 commands, 7 events, 10 invariants, 31 aggregate scenarios, 3 read models, 8 queries, 19
  read-model scenarios, 3 actors, 1 entity, 2 value objects, 2 domain services. The two policies of the accept flow are in
  `model/integration/holder-policies.esdm.yaml`.
- **Verified by running:** every scenario, against the aggregates with a local credential issuer and status list server,
  and through the HTTP API (`get-signed-presentation`: on the view) for the read models; the names, event types and
  fields of commands and events. This ran in a scratch checkout; no test in this repository runs the model.
- **Verified by reading:** constraints, domain services, value objects, the entity, actors and policies.

## 1. Not in the model

| What | Why |
| --- | --- |
| Failures of external calls as rejections (issuer unreachable, token refused, deferred response, signing failed) | A scenario can expect a rejection only by an invariant over state. They are constraints on the command, with the error variant. |
| `MissingTokenResponseError`, `MissingCredentialConfigurationsError` as invariants | No sequence of events leads there (section 3), and the linter warns about an invariant without a scenario. They are in the constraint `defensive-state-checks`. |
| Context mapping between `identity` and `holder` | `esdm lint` warns about a mapping between two contexts that no policy, event handler or read model crosses (`orphan-context-mapping`). The identity context reads presentations through a port; that is the query `get-signed-presentation` with the actor `identity`. |
| A process manager for the accept flow | There is none: one HTTP handler sends three commands and keeps nothing. |
| The choice of key, DID method and proof for a credential request | Logic of the `oid4vci` crate. |

## 2. Where the model differs from the code

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` variants; structs `Offer`, `Credential`, `Presentation` | kebab-case; aggregates by their persisted type: `received-offer`, `holder-credential`, `presentation`. `PresentationCreated` is `created`. |
| Identity | the ID is passed in by the HTTP handler, a UUID | `identifiedBy: generated, uuid` |
| Read models | two views per aggregate, by ID and of all | one read model per aggregate with a query for each |
| Accept flow | the handler of `POST /holder/offers/{offer_id}/accept` sends `SendCredentialRequest` and `AddCredential` itself | two policies marked "as is, not a subscriber", at most once |
| Rules on a command's input | checks in `handle` | invariants over the kept state, such as `credential-decodable` |
| OpenID4VCI payloads | typed (`CredentialOfferParameters`, `TokenResponse`, ...) | open objects with the members the model refers to |
| Signed values in scenarios | tokens | placeholders such as `<credential JWT>`, filled in by the test |
| `CredentialStatusChecker` | in `agent_shared`, shared with verification | the domain service `credential-status-check` of this context |
| `nbf` of a presentation | the time of signing; `0` when built with the feature `test_utils` (`agent_holder/src/presentation/aggregate.rs:62-72`) | the time of signing |

## 3. Findings in the code

"Scenario" names the scenario that shows it; the rest is by reading.

### Received offers

| Finding | Where |
| --- | --- |
| **An offer whose parameter holds `&`, `#` or `+` is refused or altered.** The handler puts the decoded parameter unencoded into a new URL and parses that. `credential_offer_uri=https://i.example/o?id=1&t=2`, correctly encoded by the issuer, answers `400`; a fragment is cut off, `%2F` becomes `/`, and `a+b` in an offer by value becomes `a b`. Checked by running the parser on such strings. Build `CredentialOffer` from the parameter instead. | `http/openid4vci/mod.rs:47-55` |
| **Acceptance can end without a kept credential.** `send-credential-request` takes any JWT; `add-credential` then refuses one without a `vc` claim, such as a VCDM 2.0 `vc+jwt`, or with a revoked status. The request answers `422`, and the offer is `CredentialsReceived` with a credential no holder credential exists for. The comment above the check says this is prevented. Scenario `add-jwt-without-vc-claim` for the second half. | `offer.rs:247-258`, `agent_holder/src/credential/aggregate.rs:57` |
| The accept flow is not resumed after a failure between its steps. The only way on is to accept again, which redeems the pre-authorized code a second time; an issuer that takes a code once refuses that, and the offer is stuck. | `http/holder/offers/accept.rs:69-124` |
| An offer is accepted in any status, also rejected or completed. A warning is logged. The problem documentation says otherwise. Scenarios `accept-rejected-offer`, `accept-completed-offer`. | `offer.rs:113-119` (TODO), `docs/problem-details/holder.md:23` |
| A transaction code is never sent, and there is no way to enter one: an offer with `tx_code` is accepted, and the token request then fails as `502`. | `offer.rs:141` |
| An offered configuration the issuer does not list is dropped silently when the offer is received. The offer is accepted and a token obtained before it is refused. Scenarios `receive-offer-of-unlisted-configuration`, `request-credential-of-unlisted-configuration`. | `offer.rs:98-104`, `offer.rs:230-232` |
| An offer of several configurations is refused only after it was accepted and a token obtained. Scenario `request-credentials-for-several-configurations`. | `offer.rs:210`, `offer.rs:286-288` |
| Only the pre-authorized code grant is supported. Without it, the authorization server metadata is fetched before the offer is refused. | `offer.rs:128-145` (TODO) |
| The authorization server metadata is always fetched from the credential issuer's URL. `authorization_servers` in the issuer metadata and `authorization_server` in the grant are ignored, so an issuer with a separate authorization server does not work. | `offer.rs:128-131`, `offer.rs:200-203` |
| Only the first credential of a response is kept; others are dropped without a log line. | `offer.rs:252-253` |
| A failed nonce request is ignored without a log line; the credential request then fails at an issuer that requires one. | `offer.rs:215` |
| After a second acceptance the offer is `Accepted` but still holds the credentials of the first. Scenario `read-completed-offer-accepted-again`. | `agent_holder/src/offer/queries/mod.rs:22-32` |
| The offer keeps the received credentials, which `holder-credential` keeps again. | `offer.rs:49-52` (TODO) |
| Errors of the wallet are mapped with `map_err(\|_\| ..)`: why an issuer could not be reached is in no error of this crate. | `offer.rs:85`, `offer.rs:96`, `offer.rs:131`, `offer.rs:162`, `offer.rs:245` |
| Dead checks: an accepted offer always has a credential offer, a token response and credential configurations, and the identifiers of an offer are never empty (`0 => vec![]`). | `offer.rs:184`, `offer.rs:189`, `offer.rs:205-211` |
| `apply` never sets `received_offer_id`, so the aggregate does not know its ID; only the view sets it. The other two aggregates set theirs. | `offer.rs:333-341` |
| A received offer never ends on its own: no expiry, no command removes it. | no such command |
| `GET /credential_offer` changes state, and its `200` says nothing about the ID of the offer. Its OpenAPI description lacks the `502` it answers when the issuer cannot be reached. | `http/openid4vci/mod.rs:37-74` |

### Holder credentials and presentations

| Finding | Where |
| --- | --- |
| A presentation of no credentials is signed and kept, answered `201`. The identity context refuses to publish it. Scenario `present-no-credential`. | `http/holder/presentations/mod.rs:112-142`, `agent_holder/src/presentation/aggregate.rs:154` |
| The same credential can be added any number of times, each time under a new ID. Scenario `list-credentials-newest-first`. | `agent_holder/src/credential/aggregate.rs:47-93` |
| The status of a credential is checked when it is added and never again; a credential revoked later is still listed and presented. | as above |
| A status that cannot be checked counts as valid. Scenario `add-credential-whose-status-cannot-be-checked`. | `agent_shared/src/credential_status_checker.rs:179` (TODO), `:202-206` |
| No command removes a holder credential or a presentation. | no such command |
| A `vc+sd-jwt` credential is presented with every disclosure it carries; the holder cannot choose. | `agent_holder/src/presentation/aggregate.rs:166-174` |

### Across the context

| Finding | Where |
| --- | --- |
| Aggregates call external systems while they handle a command: the credential issuer and the host of a status list. Two concurrent acceptances both redeem the code, and one fails when its events are stored. | `offer.rs:81-162`, `agent_holder/src/credential/aggregate.rs:78-85` |
| The flow across aggregates lives in the HTTP handler. | `http/holder/offers/accept.rs:49-52` (TODO, issue #114) |
| Dead code: the three command enums derive an untagged `Deserialize` nothing uses. It would read every `OfferCommand` with only an ID as `AcceptCredentialOffer`. | `agent_holder/src/offer/command.rs:5-6`, `credential/command.rs:5-6`, `presentation/command.rs:5-6` |
| `holder_state` takes the event bus and ignores it: the context has no integration events. | `agent_holder/src/state.rs:105` |
| `CONTEXT.md` names the aggregates `Holder` and `CredentialContainer` in `src/holder/aggregate.rs`; none of them exist. | `CONTEXT.md:21` |
| The credential README lists `credential_id` and `offer_id`, which are `holder_credential_id` and `received_offer_id`, and leaves out `data`. | `agent_holder/src/credential/README.md` |

## 4. Choices made

| Question | Choice |
| --- | --- |
| Is `OfferCredential` an entity? | Yes, `received-credential`: it has an ID of its own, which the holder credential made from it takes over. |
| Which types are value objects? | `signed-credential`, which refuses other strings, and `received-offer-status`. Not the OpenID4VCI types, which are another crate's, nor `Data`, a wrapper of one member. |
| How are refusals that only the API rules out modelled? | Scenarios run on the aggregate, so "not reached through the API" is said in their description (`receive-offer-again`, `add-credential-under-used-id`). |
