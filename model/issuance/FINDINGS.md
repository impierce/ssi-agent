# Findings from modelling the issuance context

**State:** in progress. Done: `nonce`. Open, in this order: `status_list`, `public_offer`, `reissuance`,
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
