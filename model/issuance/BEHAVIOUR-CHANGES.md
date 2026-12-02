# Behaviour changes of `bc-issuance`

Where the issuance context on `bounded-contexts/bc-issuance` behaves differently from the context before, on
`agent_issuance` and `cqrs-es`, as a wallet, a client, an operator or another context would observe it. The decisions
behind them are in `FINDINGS.md`, section 8.

- **State:** step 2 of `model/MIGRATION.md` is in progress: `bc-issuance` holds the aggregates `nonce`,
  `status-list`, `public-offer`, `reissuance` and `server-config`; `credential` and `offer` follow. The application
  still runs `agent_issuance`, which passes the model with the known differences of the entries below
  (`known_differences` in `agent_issuance/src/conformance/known_differences.rs`).
- **Scope:** the commands, events, read models and queries of those five aggregates, and the facade
  (`bc-issuance/src/facade.rs`) with its use cases for them. The routes, the credential endpoint and the start still
  run on `agent_issuance`.
- **Type of an entry:** "bug fix" where `bc-issuance` fixes a bug of `agent_issuance`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-issuance`.
- **What the model describes:** the behaviour of `bc-issuance`. Its aggregate and read-model scenarios pass against
  `bc-issuance`.
- **Kept in step by tests:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-issuance/src/conformance.rs`); `agent_issuance` lists exactly those scenarios as known differences
  (`known_differences_are_documented` in `agent_issuance/src/conformance/known_differences.rs`).
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  The design questions among them are kept, not decided.

## Entries with scenarios

### S-B-1: A nonce is redeemed once, and only a generated one

- **Type:** bug fix
- **Before:** the aggregate takes every `redeem-nonce`: a nonce never generated, one already redeemed, and a command
  whose nonce is not the aggregate's, each recorded as redeemed. Only the credential endpoint's read of the `nonces`
  read model refuses a redeemed or unknown nonce first, and that read and the command are not atomic, so two
  credential requests with one nonce can both pass (finding "The aggregate takes every command").
- **After:** the decider refuses a nonce never generated, or whose value differs from the command's, with
  `NonceError::NotGenerated`, and a redeemed one with `NonceError::AlreadyRedeemed`, checked on the state it reads
  with "state as read": of two redemptions at the same time one is written and the other refused as redeemed. No read
  model is read before (`model/issuance/FINDINGS.md`, section 8, D1).
- **Scenarios:** `redeem-nonce-again`, `redeem-unknown-nonce`, `redeem-other-nonce`

### S-B-2: A nonce is generated once

- **Type:** bug fix
- **Before:** `generate-nonce` for an existing nonce records it again as not redeemed, so a redeemed nonce could be
  redeemed again. The route draws 64 random hexadecimal characters, so it does not happen in practice.
- **After:** it is refused with `NonceError::AlreadyGenerated`.
- **Scenarios:** `generate-redeemed-nonce-again`
