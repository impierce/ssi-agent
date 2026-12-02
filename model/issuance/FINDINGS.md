# Findings from modelling the issuance context

**State:** in progress. Done: `nonce`, `status_list`, `public_offer`, `reissuance`. Open, in this order: `reissuance`,
`server_config`, `credential`, `offer`, then the integration events and the policies of the routes.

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

### Public offers

| Finding | Where | Verified |
| --- | --- | --- |
| A deleted public offer is taken offline and online, and deleted again on every call. | `PublicOffer::handle` | test: `take-deleted-public-offer-offline`, `delete-deleted-public-offer` |
| `deleted` takes a public offer out of the view of all; an event after it puts an entry back that has only what that event sets, which `GET /v0/get-all-public-offers` lists with an empty ID and template. | `AllPublicOffersView` | test: `list-deleted-public-offer-taken-offline` |
| The events record the `offer_id` of the command, which is not compared with the aggregate's; the routes derive the ID from it, so the two agree. | `PublicOffer::handle` | test: `take-public-offer-offline-under-other-offer-id` |
| `POST /v0/create-public-offer` does not check that the template is published, nor that it is a template of the offer; it only requires an offer of that ID and a template whose schema fixes every leaf with `const`. A template that cannot be read is answered `404` like a missing one. | `create_public_offer` | reading |
| The routes are documented without `operation_id`; utoipa uses the handler names, `all_public_offers`, `create_public_offer`, ... | `public_offers.rs` | reading |
| `amountIssued` of the list counts the credential responses of the offer, read from the `offers` read model per public offer. | `all_public_offers` | test: `list-public-offers` (0 without offer events) |
| The prefix `public_offer:` is built in two places, the routes and the token endpoint of the authorization context, which a TODO there names. | `public_offer_aggregate_id`, `TokenIssuanceService::can_redeem_offer` | reading |
| `TemplateNotFound` and `TemplateNotEligible` are errors of the route, never of a command. | `public_offer/error.rs` | reading; `public_offer_names_match` |

### Reissuances

| Finding | Where | Verified |
| --- | --- | --- |
| `POST /v0/reissue-credential` documents `409` for "a reissuance of the original credential already exists", but generates a new reissuance ID on every call: an original credential is reissued any number of times and `created-once` is never reached from the route. | `credential_reissuances` | reading; `create-reissuance-again` shows the invariant |
| The template of the new credential is not compared with the original credential's; only the format of the configurations is. | `ReissuanceService::create` | reading |
| The reissuance is recorded before the new credential and the offer are created; a failure after it leaves a reissuance without credential or offer (a comment in the code says so). | `ReissuanceService::create` | reading |
| Only `dc+sd-jwt` and `vc+sd-jwt` configurations can be reissued; templates are never derived as `dc+sd-jwt`. | `ReissuanceService::create`, `credential_configuration_from_template` | reading |
| The list of reissuances comes from a `HashMap`, in no defined order, unlike the other lists, which are newest first. | `AllReissuancesView`, `all_credential_reissuances` | reading; `list-reissuances` has one entry for it |
| Under the feature `test_utils` the time of `created` is fixed to `2010-01-01T00:00:00Z`; every build of the tests has it. | `Reissuance::handle` | test: the matcher of `<time of the command>` accepts it |

### Server config

| Finding | Where | Verified |
| --- | --- | --- |
| `initialize-server-metadata` is not checked to be new; sent again, it replaces the metadata and keeps the credential configurations, which the new metadata do not advertise (a comment on `advertises_credential_configurations` names this). | `ServerConfig::handle` | test: `initialize-server-metadata-again` |
| `update-issuer-url` moves the endpoints but not the `vct` of `dc+sd-jwt` configurations, which stays under the public URL it was derived with. | `ServerConfig::with_issuer_url` | test: `update-issuer-url` |
| A credential configuration added before the initialization gets no binding methods and no proof signing algorithms, and the metadata the defaults of the library (`https://example.com`). The start initializes before the resync, so this needs a template event before the start finished. | `ServerConfig::with_credential_configuration` | test: `add-credential-configuration-before-initialization` |
| Removing a configuration that is not there writes `credential-configuration-removed` all the same. | `ServerConfig::handle` | test: `remove-unknown-credential-configuration` |
| Each configuration-changing event carries every configuration twice (in the metadata and in the configurations) and the whole credential issuer metadata. | `ServerConfigEvent` | test (every scenario) |
| The credential signing algorithm of a configuration is the preferred one of the global configuration at the time of the command; the proof signing algorithms are those of the state. | `with_credential_configuration`, `UpdateSigningAlgorithms` | test: `update-signing-algorithms` |
| No production code sends a provisioned configuration; `provisioned-not-replaced-at-runtime` and `provisioned-not-removed-at-runtime` are reached only by tests. | `CredentialConfigurationProjection`, `resync_credential_configurations` | reading |
| Templates are derived as `jwt_vc_json` or `vc+sd-jwt`, never as `dc+sd-jwt`, which the aggregate, the routes and reissuance support. `vc+sd-jwt` with `credential_definition` is not a format of OpenID4VCI 1.0, whose SD-JWT VC format is `dc+sd-jwt`. | `credential_configuration_from_template` | reading |
| `GET /.well-known/openid-credential-issuer` replaces the stored display by every `display` entry of the configuration (a TODO names this), while the start stores only the first; `update-issuer-display` changes nothing a wallet sees. | `openid_credential_issuer`, `load_server_metadata` | test: `read-credential-issuer-metadata` |
| The SD-JWT VC type metadata name the configuration by its ID (`name`), give displays and claim displays the empty `locale`, which is no language tag, leave out the `format` of claim displays, and ignore the version of the path but echo it in `vct`. | `type_metadata` | test: `read-type-metadata-of-vc-sd-jwt-configuration`, `read-type-metadata-of-dc-sd-jwt-configuration` |
| The authorization server metadata are kept and served by this context (a TODO says to move them to the authorization context). | `load_server_metadata` | reading |
| The untagged `ServerConfigCommand` deserializes a command for a credential configuration as `UpdateIssuerDisplay`, the first variant whose fields all may be absent. Nothing in production deserializes it. | `server_config/command.rs` | test (a probe while writing the conformance tests) |
