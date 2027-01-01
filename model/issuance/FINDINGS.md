# Findings from modelling the issuance context

The model describes the crate `agent_issuance` and its routes as they are on `beta`. A finding listed here is not fixed
by changing the model.

Size: 7 aggregates, 27 commands, 30 events, 30 invariants, 128 scenarios; 7 read models, 17 queries, 50 scenarios; 1
entity, 6 value objects, 6 domain services.

**Verified by running:** a test harness in a scratch checkout (not part of this repository) runs every scenario against
the real aggregates, views and routes, checks that each error variant a command returns is named by exactly one
invariant, compares names with the code and validates the scenario data against the schemas. Below, "test" names such a
scenario. **Verified by reading only:** entities, value objects, domain services, constraints of commands, policies,
event handlers, and every finding without "test".

## 1. Not modelled

- **The inside of protocol objects** (metadata, credential configurations, requests, offers): open objects in the
  schemas, with the properties the model refers to. Their types belong to the OpenID4VC and identity libraries.
- **`POST /v0/verify-credentials-batch`** (`http/credentials.rs:593`): sends no command and reads no read model of this
  context. Its checks are those of `create-unsigned-credential`.
- **Orchestration as domain services:** nonce validation, index allocation, the reissuance service and the status list
  token service read a view and send commands. They are constraints, policies or queries.
- **Process managers and dynamic consistency boundaries:** the code has none. The polling of the credential endpoint
  keeps no state.

## 2. Where the model deliberately differs

- **Names:** kebab-case; an event drops its aggregate's name (`CredentialSigned` is `signed`). The command variants
  `Create`, `Delete`, ... of a public offer get the aggregate's name. The annotations link to the Rust names.
- **`credential-configuration` is an entity of `server-config`:** the code keeps a list of a shared configuration
  struct. Each has an ID and is replaced or removed by it.
- **`credential-status-entry` is a value object**, though its file is `issuance/credential/entity.rs`: it has no
  identity of its own and is compared as a whole.
- **Random, signed and time values** (codes, status lists, credentials, tokens, key proofs) are placeholders. The tests
  check their form, signature and claims.
- **Invariants for failures of the environment:** an unreachable wallet, a missing or unavailable key. The code refuses
  the command with them, so the model names them.

## 3. Findings

### Signing algorithms

- The credential endpoint answers `500` for `NoSigningKeyForAlgorithm` and `UnsupportedSigningAlgorithmForFormat`; the
  management API answers `422` (`http/error.rs`). A wallet cannot tell a configuration mistake from an outage.
- A preferred signing algorithm that does not fit credentials is found only when a credential is signed
  (`UnsupportedPreferredSigningAlgorithm`, `issuance/credential/error.rs:42`), not at the start of the instance. Test:
  `credential-with-unsupported-preferred-algorithm`.
- `update_signing_algorithms` (`issuance/state.rs:340`) compares only the proof algorithms. A changed preferred
  algorithm reaches the configurations through the resync, so only those of published templates.

### Credential configurations from templates

- The resync at start derives the configurations of published templates only
  (`issuance/application/credential_configuration_projection.rs:172-186`). A configuration left behind by a failed
  removal stays advertised until the template changes again.
- A failed update or removal is logged at `warn` and not retried (same file, lines 115 and 163).
- Templates are derived as `jwt_vc_json` or `vc+sd-jwt`, never as `dc+sd-jwt`, the SD-JWT VC format of OpenID4VCI 1.0
  (line 207). The branch for `dc+sd-jwt` at line 248 is dead code.

### Server config

- `initialize-server-metadata` is not checked to be new; sent again, the metadata no longer advertise the configurations
  the aggregate keeps (`issuance/server_config/aggregate.rs:224`). Test: `initialize-server-metadata-again`.
- `update-issuer-url` moves the endpoints but not the `vct` of `dc+sd-jwt` configurations (line 82). Test:
  `update-issuer-url`.
- A configuration added before the initialization has no binding methods or proof algorithms, and default metadata (line
  126). Test: `add-credential-configuration-before-initialization`.
- Each event that changes a configuration carries all of them twice, in the metadata and in the list, so events grow
  with the number of templates (`issuance/server_config/event.rs`).
- The stored display is not what wallets see: the metadata route replaces it by the configured one
  (`http/credential_issuer/well_known/openid_credential_issuer.rs:40-42`).
- The SD-JWT VC type metadata name the configuration by its ID and give displays an empty `locale`, which is no language
  tag (`http/ietf_oauth_sd_jwt_vc.rs:70-110`). Test: `read-type-metadata-of-vc-sd-jwt-configuration`.

### Credentials

- **A public offer with a credential the API client signed answers `500`:** the endpoint signs every credential of a
  public offer again, and such a credential has no data to sign (`http/credential_issuer/credential.rs`, `enum
  Signing`). Test for the refusal: `sign-credential-signed-by-the-api-client`.
- A credential the API client signed stays `Pending` in the read model, while its integration event says `issued`
  (`issuance/integration_events.rs:169`). Test: `read-credential-signed-by-the-api-client`.
- `create-unsigned-credential` is not checked to be new; created again, the old signed credential is kept with the new
  data (`issuance/credential/aggregate.rs:522`). Test: `create-unsigned-credential-again`.
- A `vc+sd-jwt` credential has no `iat`, `nbf` or `exp`; its times are only in the W3C data. Test:
  `sign-vc-sd-jwt-credential-bound-to-a-key`.
- `PATCH /v0/credentials/<id>` changes the credential, then the status list. If the second command fails, the two
  disagree (`http/credentials.rs:897`).
- Schema errors are dropped by searching their text for `issued`, `validFrom`, ..., so an unrelated error that mentions
  one of the words is dropped too (`issuance/credential/aggregate.rs:1057`).
- Never returned in the tested paths: `InvalidIdentifierError` and `InvalidExpirationDateError` are never built.
  `InvalidCredentialStatus`, `InvalidIssuerDidError` and `KeyIdError` have no scenario that reaches them
  (`issuance/credential/error.rs:14-26`).

### Offers

- **An offer of several credentials signs all and hands out one:** the response takes only the last
  (`issuance/offer/aggregate.rs:374`). `CONTEXT.md:77` defines an offer as one credential, but `POST /v0/credentials`
  adds any number to one offer. Test: `create-credential-response-of-two-credentials`.
- `create-credential-offer` is not checked to be new; created again, the offer gets a new code and keeps its credentials
  and holder. Test: `create-offer-again`.
- `POST /v0/offers` takes the grant and transaction code of the first template only (`http/offers/mod.rs:127-135`).
- The order of `credential_configuration_ids` after `add-credentials` is not defined, as a `HashSet` merges them
  (`issuance/offer/aggregate.rs:194`).
- The offer goes to `<target URL>/credential_offer`, not to the `credential_offer_endpoint` of the wallet's metadata
  (lines 240-247, a TODO).
- `offer_link` of the aggregate and the read model is never set (`issuance/offer/aggregate.rs:56`,
  `issuance/offer/views/mod.rs:68`).
- Creating the offer and adding the credential is written twice: `execute` (`http/credentials.rs:385`) and
  `ensure_offer_contains_credential` (`issuance/application/credential_offer.rs:51`).
- Error variants that the token endpoint of `agent_authorization` has taken over are never returned here:
  `MissingProofIssuerError`, `UnsupportedTokenRequestGrantTypeError`, `MissingTxCodeError`, `InvalidTxCodeError`,
  `UnrequestedTxCodeError`, `InvalidPreAuthorizedCodeError` (`issuance/offer/error.rs:18-30`).

### Public offers

- **A deleted public offer can reappear:** the aggregate takes commands after the deletion
  (`issuance/public_offer/aggregate.rs:44-69`), and the next event puts an entry with an empty ID into the list
  (`issuance/public_offer/views/mod.rs:52-56`). Test: `list-deleted-public-offer-taken-offline`.
- `POST /v0/create-public-offer` checks neither that the template is published nor that the offer is of it
  (`http/public_offers.rs:199`).
- The rule that every field of the schema is fixed by `const` lives in the HTTP route, not in the crate
  (`http/public_offers.rs:31`).
- The aggregate ID is built in two places (`http/public_offers.rs:26`,
  `agent_authorization/src/application/token_issuance_service.rs:65`).
- `PublicOfferState` is exported and used nowhere (`issuance/public_offer/state.rs:5`).

### Reissuances

- `POST /v0/reissue-credential` documents `409` for a second reissuance, but every call generates a new reissuance ID.
  The `409` and the invariant `created-once` are never reached from the route (`http/reissuance.rs:59,81`).
- A failure after the first command leaves a reissuance without credential or offer, as a comment says
  (`issuance/reissuance/service.rs:176`).
- The list has no defined order; the other lists are newest first (`http/reissuance.rs:134`).

### Nonces and status lists

- The nonce is used up before the key proof is verified, so a refused request needs a new one
  (`http/credential_issuer/credential.rs:85,108`).
- `create-status-list` is not checked to be new; created again, every credential on the list reads as valid
  (`issuance/status_list/aggregate.rs:84`). Test: `create-status-list-again`.
- `update-index` takes an index that is not in use, and its status is lost (line 118). Test: `update-unused-index`.
- Two comments are wrong: lists are not built just in time (`.../application/token_status_list_service.rs:14-16`), and
  `patch_credential` does not keep the limit (`issuance/status_list/aggregate.rs:182`).

### General

- `CONTEXT.md:20` names two of the seven aggregates.
- The tests always have `test_utils`, so the production branches for times, IDs and codes are never run
  (`agent_issuance/Cargo.toml:48`).
