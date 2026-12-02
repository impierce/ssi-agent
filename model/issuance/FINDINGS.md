# Findings from modelling the issuance context

**State:** in progress. Done: `nonce`, `status_list`. Open, in this order: `public_offer`, `reissuance`,
`server_config`, `credential`, `offer`, then the integration events and the policy on the library's template events.

What came up while the `issuance` bounded context (`agent_issuance`) was written down as an ESDM model: where the model
deliberately differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned
out to be. The layout follows `model/authorization/FINDINGS.md`.

- **How the model is checked:** `agent_issuance/src/conformance/` (one module per aggregate) compares names with the
  code, checks that each error variant a command returns is named by exactly one invariant, runs every scenario of the
  aggregates with the `cqrs-es` test framework, answers every read-model scenario as the routes or services read the
  views, validates the scenario data against the model's schemas, and fails on an aggregate, read model, invariant,
  command, event or query that no test runs.
- **Rule:** the model describes `agent_issuance` as it is. There is no second implementation yet, so there are no
  known differences. A finding listed here is not fixed by changing the model.

## 3. Findings in the as-is behaviour

### Nonces

| Finding | Where | Verified |
| --- | --- | --- |
| The aggregate takes every command: a nonce is redeemed again, redeemed without being generated, and generated again as not redeemed. Only the credential endpoint's read of the `nonces` read model refuses a redeemed or unknown nonce. | `Nonce::handle` | test: `redeem-nonce-again`, `redeem-unknown-nonce`, `generate-redeemed-nonce-again` |
| `redeemed` records the nonce of the command, which is not compared with the aggregate's. | `Nonce::handle` | test: `redeem-other-nonce` |
| Nonces never expire. | `Nonce`, `NonceValidationService` | reading |
| The nonce is read from the key proofs before their signature is checked, and redeemed before the offer verifies the proof; a request refused later has used its nonce up. | `credential` route | reading |

### Status lists

| Finding | Where | Verified |
| --- | --- | --- |
| `create-status-list` is not checked to be new: created again, a list is empty and no index is in use, so the credentials on it read as `VALID` and their indices can be given out again. Only the index allocation creates lists, with a new UUID. | `StatusListAggregate::handle` | test: `create-status-list-again` |
| `update-index` does not check that the index is in use; the status of an index not in use is overwritten by a random value in the same event. | `StatusListAggregate::handle` | test: `update-unused-index` |
| Every change draws the random values of all entries not in use again, so consecutive tokens of a list differ in every unused entry. | `fill_status_list_with_random_values` | test: the matchers of `add-index`, `update-index` |
| The status 3, which Token Status List leaves to applications, can be set (`PATCH /v0/credentials/<id>` allows 0 to 3); it is recorded as a number. A status beyond two bits is refused by `status-settable`, also when an index is added. | `patch_credential`, `StatusListAggregate::handle` | test: `update-index-to-status-three`, `add-index-with-status-beyond-two-bits` |
| An index beyond the list is refused with `IndexOutOfRange` when it is added and with `FailedToSetIndex` when it is updated. | `StatusListAggregate::handle` | test: `add-index-beyond-the-list`, `update-index-beyond-the-list` |
| The Status List Token has no `exp` and no `ttl`, which Token Status List recommends, and no `iss`; it is signed again on every request, with `iat` the time of the request. | `TokenStatusListService` | test: `get-status-list-token` |
| The documentation of `TokenStatusListService::create_status_list_jwt_token` says the list is built just in time from the credentials and filled to 30% with random values; it serves the list as stored. The comment of `fill_status_list_with_random_values` names `patch_credential` as what keeps lists at 70%; it is `status_list_with_room`. | `token_status_list_service.rs`, `status_list/aggregate.rs` | reading |
| The 70% limit is checked when a list is chosen, not when an index is added: concurrent signings can fill a list beyond it, to every entry. | `status_list_with_room`, `add_index` | reading |
| `JwtEncodeError`, `StatusListEncodingError`, `StatusListNotFound`, `StatusListQueryError` and `StatusListUrlParsingError` are never returned by a command; the token service returns the first, third, fourth and fifth. | `status_list/error.rs` | reading; `status_list_names_match` checks that no invariant names them |
| The credentials' `credentialStatus` has `type` `statuslist+jwt`, the media type of the token, not a type of the W3C data model; ELM credentials have `CredentialStatus`. | `build_signed_w3c_credential_data` | reading |
