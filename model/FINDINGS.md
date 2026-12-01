# Findings from modelling UniCore

What came up while the domain was written down as an [ESDM](https://www.esdm.io) model: where the model deliberately
differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned out to be.

- **Covered so far:** the `holder` bounded context (`agent_holder`).
- **How the model is checked:** `model-conformance` and `agent_holder/src/conformance.rs` compare names with the
  code and run every scenario against the aggregates.
- **Rule:** the model describes the code as it is. A finding listed here is not fixed by changing the model.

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

### Holder credentials

| Finding | Where |
| --- | --- |
| The issuer signature of a credential JWT is not verified when it is added; that of a `vc+sd-jwt` credential is. | `AddCredential`, stated in the API description |
| A credential whose status cannot be determined is kept (see section 2). | `AddCredential` |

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
