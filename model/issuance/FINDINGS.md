# Findings from modelling the issuance context

**State:** step 1 done. All seven aggregates (`nonce`, `status-list`, `public-offer`, `reissuance`, `server-config`,
`credential`, `offer`), their read models, the integration events and the flows of the routes are modelled and tested.

What came up while the `issuance` bounded context (`agent_issuance`) was written down as an ESDM model: where the model
deliberately differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned
out to be. The layout follows `model/authorization/FINDINGS.md`.

- **Covered:** the aggregates above, the read models `nonces`, `status-lists`, `public-offers`, `reissuances`,
  `server-configs`, `credentials` and `offers`, their seventeen queries, the integration events of offers, credentials
  and reissuances (`publish-issuance-integration-events` in `model/integration/issuance-event-handlers.esdm.yaml`,
  `forward-issuance-integration-events` in `model/integration/event-publishing-event-handlers.esdm.yaml`), the
  reaction to the library's template events and the flows of the routes (policies in
  `model/integration/issuance-policies.esdm.yaml`), and the relation to the library
  (`model/integration/issuance-context-mappings.esdm.yaml`).
- **How the model is checked:** `agent_issuance/src/conformance/`, one module per aggregate, compares names with the
  code, checks that each error variant a command returns is named by exactly one invariant, runs every scenario of
  the aggregates with the `cqrs-es` test framework, answers every read-model scenario through the routes of
  `agent_api_http` where a route answers, and as the services read the views otherwise, validates the scenario data
  against the model's schemas, and fails on an aggregate, read model, invariant, command, event or query that no test
  runs.
- **Rule:** the model describes `agent_issuance` as it is. There is no second implementation yet, so there are no
  known differences. A finding listed here is not fixed by changing the model.
- **Size:** 7 aggregates, 27 commands, 30 events, 28 invariants, 122 aggregate scenarios, 7 read models, 17 queries,
  50 read-model scenarios, 2 event handlers, 6 policies, 1 context mapping.

| Aggregate | Commands | Events | Invariants | Scenarios |
| --- | --- | --- | --- | --- |
| `nonce` | 2 | 2 | 0 | 6 |
| `status-list` | 3 | 3 | 4 | 13 |
| `public-offer` | 4 | 4 | 2 | 15 |
| `reissuance` | 1 | 1 | 1 | 3 |
| `server-config` | 7 | 7 | 3 | 23 |
| `credential` | 5 | 5 | 7 | 30 |
| `offer` | 5 | 8 | 11 | 32 |

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the other models.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `CredentialSigned` is `signed` and `CredentialStatusUpdated` `status-updated` on `credential`, `NonceGenerated` is `generated`, `StatusListCreated` `created`, `ReissuanceCreated` `created`. Commands get descriptive names where the variant is short: `Create` of a public offer is `create-public-offer`. |
| Aggregate names | structs `Offer`, `Credential`, `StatusListAggregate`, ... | the persisted aggregate types, in kebab-case |
| Aggregate identity | see section 5 | `generated` with a generator naming the form, `static` for the server config |
| Values of the test build | the feature `test_utils` fixes times, notification IDs, the `id` of W3C credentials and the first status list index | placeholders (`<time of the command>`, `<random notification ID>`) whose matchers accept the production value and the fixed one; the scenarios use the fixed credential UUID as ID |
| Random and signed values | pre-authorized codes, transaction codes, status lists with random entries, signed credentials, status list tokens, key proofs | placeholders; matchers check the form of random values, the entries a list must have, and the signature and every claim of signed values |
| Configuration | the public URL, the display, the preferred DID method and algorithm, offers by value | the test configuration, named in the features' descriptions; `offer-by-reference` runs with offers by reference, set in memory and set back |
| External calls inside `handle` | `send-credential-offer` fetches the wallet's URL; signing goes through the secret manager | invariants for the failures, with scenarios against fake wallets and issuers without keys or DID (section 6) |
| Work of the routes and services around a command | the credential endpoint, the creation of credentials and offers, the reissuance service, the index allocation, the start | constraints on the commands and six policies, "as is, not a subscriber" |
| The projection of template events | a projection of ArchitectureKit on the template events in EventSourcingDB (`TemplateReaction`), which the application runs, since the cut-over of the library; a query of `cqrs-es` on the library's aggregate before | the policy `derive-credential-configurations-from-templates`, conformist to the library |
| Read models | a view by ID and a view of all per aggregate | one read model per aggregate; queries for what routes and services read |
| Event types of EventSourcingDB | none yet | no `cloudevents.type` annotation; it is decided with the new implementation |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | the types and enum variants of `agent_issuance` | the name inventory |
| `unicore.event-type`, `unicore.aggregate-type` | events, aggregates | the names the events are stored under | the name inventory |
| `unicore.event-version` | events | the version `"1"` of each event | none |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | read models, the bounded context, policies, event handlers | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the route (for the public offer routes, which declare none, the handler name utoipa uses) | none |

Not in the model:

- the protocol objects beyond the properties the model refers to: metadata, credential configurations and requests
  are open objects in the schemas;
- the HTTP layer beyond the `operation_id` of each command and query and what the constraints say;
- the verify run of a batch (`POST /v0/verify-credentials-batch`), which sends no command and has no read model of its
  own: its checks are those of `create-unsigned-credential`;
- the credential configuration projection's derivation of claim descriptions from a template schema, which
  `tests/credential_configuration_projection.rs` covers; the policy states its rules in prose.

## 2. Where the first draft of the model was wrong

The scenarios were written from `handle`, `apply`, the views, the routes and the services. The serializations of the
server config and offer events were printed once by a probe before the scenarios were written. The tests then
corrected:

| Draft claimed | Test showed |
| --- | --- |
| A configuration added before the initialization has an empty list of binding methods. | The list is left out of the serialization when empty. |
| The claim descriptions of a configuration carry an empty `display` when they have none. | An empty `display` is left out. |
| The issuer display of the test configuration has `impierce-logo.png` and the alt text `UniCore Logo`. | It has `impierce-icon.png` and `Impierce Icon`. |
| The SD-JWT VC type metadata name the language of displays `lang`. | They name it `locale`, as the empty string. |
| A signed credential can be a `given` event with the placeholder of a signed credential. | A placeholder whose fixture is a matcher checks results only; `given` uses an example string. |
| The command of a credential configuration can be deserialized as the enum. | The enum is untagged and deserializes it as `UpdateIssuerDisplay`; the tests build every command by variant. |

The guard was proved by three changes, each reverted: renaming the event `tx-code-generated` of `offer` in the model
failed the scenarios that name it ("the model has no event `tx-code-generated`"), the scenario data check ("event
`tx-code-generated`: not in the model") and the coverage check ("event `tx-code-issued` of `offer` is published in no
scenario"); changing the expected `reason` of `create-reissuance` failed it ("the model expects \"Name unchanged\", the
code has \"Name changed\""); removing the command `take-public-offer-online` failed the name inventory ("command
variant `agent_issuance::public_offer::command::PublicOfferCommand::TakeOnline` is in the code but not in the model"),
every scenario that sends it ("the model has no command `take-public-offer-online` for this aggregate") and the
scenario data check.

## 3. Findings in the as-is behaviour

### Nonces

| Finding | Where | Verified |
| --- | --- | --- |
| The aggregate takes every command: a nonce is redeemed again, redeemed without being generated, and generated again as not redeemed. Only the credential endpoint's read of the `nonces` read model refuses a redeemed or unknown nonce. | `Nonce::handle` | test: `redeem-nonce-again`, `redeem-unknown-nonce`, `generate-redeemed-nonce-again` |
| `redeemed` records the nonce of the command, which is not compared with the aggregate's. | `Nonce::handle` | test: `redeem-other-nonce` |
| The nonce is redeemed before the offer verifies the key proof; a request refused later has used its nonce up. | `credential` route | reading |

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
| No production code sends a provisioned configuration; `provisioned-not-replaced-at-runtime` and `provisioned-not-removed-at-runtime` are reached only by tests. | `CredentialConfigurationProjection` (`resync_credential_configurations` before the cut-over of the library) | reading |
| Templates are derived as `jwt_vc_json` or `vc+sd-jwt`, never as `dc+sd-jwt`, which the aggregate, the routes and reissuance support. `vc+sd-jwt` with `credential_definition` is not a format of OpenID4VCI 1.0, whose SD-JWT VC format is `dc+sd-jwt`. | `credential_configuration_from_template` | reading |
| `GET /.well-known/openid-credential-issuer` replaces the stored display by every `display` entry of the configuration (a TODO names this), while the start stores only the first; `update-issuer-display` changes nothing a wallet sees. | `openid_credential_issuer`, `load_server_metadata` | test: `read-credential-issuer-metadata` |
| The SD-JWT VC type metadata name the configuration by its ID (`name`), give displays and claim displays the empty `locale`, which is no language tag, leave out the `format` of claim displays, and ignore the version of the path but echo it in `vct`. | `type_metadata` | test: `read-type-metadata-of-vc-sd-jwt-configuration`, `read-type-metadata-of-dc-sd-jwt-configuration` |
| The authorization server metadata are kept and served by this context (a TODO says to move them to the authorization context). | `load_server_metadata` | reading |
| The untagged `ServerConfigCommand` deserializes a command for a credential configuration as `UpdateIssuerDisplay`, the first variant whose fields all may be absent. Nothing in production deserializes it. | `server_config/command.rs` | test (a probe while writing the conformance tests) |

### Credentials

| Finding | Where | Verified |
| --- | --- | --- |
| `create-unsigned-credential` is not checked to be new; created again, the data are replaced and a signed credential and its status list entry are kept. | `Credential::apply` | test: `create-unsigned-credential-again` |
| A credential the API client signed stays `Pending` in the read model and has the default credential configuration of the OpenID4VCI library; the integration event of `signed-credential-created` says `issued`. | `Credential`, `IssuanceIntegrationEvent` | test: `read-credential-signed-by-the-api-client`; the integration event by reading |
| A credential the API client signed cannot be signed by the instance (`credential-data-present`). The credential endpoint signs every credential of a public offer again, so a public offer with such a credential answers `500`. | `Credential::handle`, `credential` route | test: `sign-credential-signed-by-the-api-client`; the route by reading |
| A `dc+sd-jwt` credential gets no `sub`; the holder is only in `cnf`, and only with a key proof. | `sign_dc_sd_jwt` | test: `sign-dc-sd-jwt-credential` |
| A `vc+sd-jwt` credential has no `iat`, `nbf` or `exp`; the times are only in `issuanceDate`, `validFrom` and `validUntil` of the data. `jwt_vc_json` and `dc+sd-jwt` credentials have `iat`, `nbf` and, with an expiry, `exp`. | `Credential::handle` | test: `sign-vc-sd-jwt-credential-bound-to-a-key`, `sign-jwt-vc-json-credential` |
| A `jwt_vc_json` credential has the header `typ` `JWT`. | `Credential::handle` | test: `sign-jwt-vc-json-credential` |
| Every claim of a `vc+sd-jwt` credential subject, `id` included, and every top-level claim of a `dc+sd-jwt` credential is concealed, each as a whole. | `Credential::handle`, `sign_dc_sd_jwt` | test: the matchers of the SD-JWT scenarios |
| The aggregate takes every notification, for a credential never created too, and keeps duplicates. | `Credential::handle` | test: `add-notification-to-unknown-credential`, `add-notification-again` |
| `PATCH /v0/credentials/<id>` changes the credential's status, then the status list's, in two commands; a failure of the second leaves the credential's status changed and the list as it was. | `patch_credential` | reading |
| Under the feature `test_utils` every W3C credential gets the `id` `urn:uuid:123e4567-e89b-12d3-a456-426614174000`, whatever its ID, and every notification ID is `notification_id`; every build of the tests has the feature. | `build_unsigned_w3c_credential_data`, `Credential::handle` | reading; the scenarios use that UUID as ID |
| The schema errors dropped at creation, for what signing adds, are those whose text contains `issuer/id`, `credentialSubject/id`, `issuanceDate`, `validFrom`, `issued`, or `issuer` and `id`; any other error mentioning these words is dropped too. | `filter_schema_errors` | reading |
| `InvalidIdentifierError`, `InvalidExpirationDateError` are never built; `InvalidCredentialStatus` needs a status list URL that cannot take a path segment; `KeyIdError` needs a verification method that has a DID but no key ID, the same lookup. | `credential/error.rs` | reading; `credential_names_match` |
| The ELM `displayParameter` carries the image content `[PLACEHOLDER]` (a TODO). | `build_unsigned_w3c_credential_data` | reading |

### Offers

| Finding | Where | Verified |
| --- | --- | --- |
| The credential response holds only the last credential of the command: an offer of several credentials signs all of them and hands out one. `CONTEXT.md` defines an offer as one issued credential, while `POST /v0/credentials` adds any number of credentials to an offer of the same ID. | `Offer::handle` | test: `create-credential-response-of-two-credentials` |
| A signed credential that is no string is answered as the empty string. | `Offer::handle` | test: `create-credential-response-of-non-string-credential` |
| `create-credential-offer` is not checked to be new: created again, an offer gets a new pre-authorized code and keeps its credentials and holder. `POST /v0/offers` reads the read model first and answers the existing offer unchanged, whatever templates it is given. | `Offer::handle`, `offers` route | test: `create-offer-again`; the route by reading |
| An offer of the authorization code flow records a pre-authorized code too, which its offer does not carry. | `Offer::handle` | test: `create-authorization-code-offer` |
| The templates of `add-credentials` are merged through a `HashSet`: with more than one template the order of `credential_configuration_ids` is not defined. | `Offer::handle` | reading; the scenarios use one template |
| The aggregate sets the delivery options to none; the read model keeps them. `offer_link` of the read model is never set. | `Offer::apply`, `OfferView` | test: `read-redeemed-offer` |
| A public offer records the holder of its last verified credential request. | `Offer::handle` | test: `verify-credential-request-of-another-holder-for-public-offer` |
| A template whose configuration the metadata no longer hold, unpublished after the offer was made, fails the credential request as an invalid proof. | `CredentialIssuer::validate_proofs_for_configuration` | test: `verify-credential-request-for-template-without-configuration` |
| Every credential response counts as an issuance, also a second one of the same holder. | `Offer::apply`, `OfferView` | test: `read-offer-responded-twice` |
| `POST /v0/offers` takes the grant and the transaction code constraints of the first template only. | `offers` route | reading |
| An offer is sent to a wallet at `<target URL>credential_offer`, not at the `credential_offer_endpoint` of its metadata (a TODO); redirects are followed. | `Offer::handle` | test: `send-offer-to-wallet`; the rest by reading |
| The instance sends no email: `credential-offer-email-sent` and its integration event `offer.email_sent` ask a subscriber to send it. | `Offer::handle`, `IssuanceIntegrationEvent` | test: `send-offer-by-email`; the event by reading |
| The credential endpoint polls the `offers` read model every 100 ms, up to `external_server_response_timeout_ms`, until the offer has credentials. | `credential` route | reading |
| `GET /openid4vci/credential-offer/<id>` serves the offer by value also when offers are sent by value, and hides a public offer that is offline or deleted. | `credential_offer_uri` | test: `get-credential-offer`, `get-credential-offer-of-offline-public-offer` |
| `MissingProofIssuerError`, `UnsupportedTokenRequestGrantTypeError`, `MissingTxCodeError`, `InvalidTxCodeError`, `UnrequestedTxCodeError` and `InvalidPreAuthorizedCodeError` are never returned; the token endpoint moved to the authorization context. | `offer/error.rs` | reading; `offer_names_match` |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md` names the aggregates `Offer` and `Credential`; the crate has seven. It says the `Offer` aggregate contains credential templates and issue state; it holds template IDs. | `CONTEXT.md` | reading |
| The command enums of credentials, public offers and the server config deserialize untagged; the variants cannot be told apart that way. Nothing in production deserializes them. | `command.rs` | test (a probe for the server config) |
| Every build of the tests has the feature `test_utils`, which fixes times, notification IDs, the `id` of W3C credentials, the first status list ID and index; the tests of the crate never run the production code paths for them. | `Cargo.toml`, `aggregate.rs` | reading |
| Every view of all is read by a route or a service except that of nonces and of the server config, which `issuance_state` discards. | `state.rs` | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model.
- **Cross-context policy:** a policy that handles the library's events and emits issuance commands needs a context
  mapping, or the linter warns; `issuance-conforms-to-library-templates` (conformist) is the first context mapping of
  the model.
- **Several features of one aggregate:** `credential` and `offer` need other services or configuration for some
  scenarios. As in the identity tests, each feature is run with only itself in the model, and a test checks that the
  features run are all the features of the aggregate.
- **Macro of the tests:** the command builder names its helper struct `Fields`, since a command of credentials has a
  field of the type `Data`.
- **Configuration:** the tests change no file. The by-reference feature sets `credential_offer_by_value_enabled` in
  memory and sets it back when the test ends, also on failure, as the tests of the offer routes do; the tests that
  depend on it are serial. `git status` stays clean after the tests.
- **Generated scenarios:** the larger features were written as data and dumped to YAML once; the YAML files are the
  source.
- **Policies and event handlers** are prose that no test reads, as in the other models.
- **Query results** are not checked against schemas, as for the other contexts.

## 5. Event sizes and subjects

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The management routes take request
bodies of up to 2 MiB (`max_request_body_bytes`), and nothing in the context limits a claim's or a field's length.

| Event | Field | Realistic cause and size |
| --- | --- | --- |
| `server-config` `credential-configuration-updated`, `-removed`, `cryptographic-binding-methods-updated`, `signing-algorithms-updated` | `credential_issuer_metadata`, `credential_configurations` | every configuration twice, in every event. A configuration without claims is about 450 bytes, so 64 KiB is reached at about 70 published templates; with 20 claim descriptions (about 2.5 KB each copy) at about 13; a logo given as a `data:` URI of a template can exceed it alone. |
| `credential` `unsigned-credential-created` | `data`, `credential_configuration` | the claims of the API client, for example an embedded image or a long list; plus the configuration with its claim descriptions |
| `credential` `signed`, `offer` `credential-response-created` | `signed_credential`, `credential_response` | the signed credential: base64url of the data and its disclosures, about a third larger than the claims; the credential is in both events |
| `credential` `notification-received` | `notification.event_description` | chosen by the wallet |
| `credential` `signed-credential-created` | `signed_credential` | chosen by the API client |
| `status-list` `index-added` | `used_indices`, `status_list` | every index in use and the whole list: at 70% (5734 indices) about 28 KB, at every entry about 37 KB, plus at most 2.8 KB of `lst`; below the limit |
| `offer` `credential-offer-created`, `credential-offer-email-sent`, `form-url-encoded-credential-offer-created` | template IDs, offer ID, credential offer string | the offer by value grows with the number and length of template IDs; small in practice |
| `reissuance` `created` | `reason`, `trigger_type`, `triggered_by` | chosen by the API client |

How each aggregate ID is formed (EventSourcingDB allows only `A-Za-z0-9_-` in the segments of a subject):

| Aggregate | ID | Chosen by | Other characters |
| --- | --- | --- | --- |
| `nonce` | the nonce, 64 random hexadecimal characters | the nonce route; the credential endpoint names it by the `nonce` of the key proof | none when generated; the wallet's string at redemption may have any |
| `status-list` | a UUID v4 (`"0"` under `test_utils`); the last path segment of the status list URL | the index allocation; `PATCH /v0/credentials/<id>` names it by the credential's URL | `-` only |
| `public-offer` | `public_offer:` and the offer's ID | the API client, through the offer ID | `:`, and any character of the offer ID |
| `reissuance` | a UUID v4 | the reissuance route | none |
| `server-config` | `SERVER-CONFIG-001` | constant | none |
| `credential` | a UUID v4 | the routes that create credentials and the reissuance service; the notification endpoint finds it by notification ID | none |
| `offer` | the ID the API client gives to `POST /v0/offers` or `POST /v0/credentials`, or a UUID v4 (batch, reissuance); the `issuer_state` of the access token names it at the credential endpoint | the API client or the route | any for an ID the API client chooses |

Values in the events that would not fit a subject, should a new implementation use them as one: status list URLs,
credential offer strings and URIs, DIDs (`:`), template IDs and offer IDs chosen by the API client.

Events that nothing depends on later, as candidates to leave out of the history (nothing is removed):

- `offer` `form-url-encoded-credential-offer-created`: follows from the offer and the configuration of the time.
- `offer` `tx-code-generated`: repeats the transaction code and delivery options of `credential-offer-created`.
- `offer` `credential-offer-sent`: only sets a status that the next event replaces.
- The status fields that the event type implies: `is_redeemed` of nonces, `status` of the offer and credential events.
- `status-list` `index` and `status` of `index-added` and `index-updated` ("metadata" in the code), and the whole
  list in every event, which the indices in use and the statuses set would give but for the random entries.
- `server-config` events repeat the whole metadata and every configuration; the changed configuration would do.
- `public-offer`: the `offer_id` of every event but `created` repeats the aggregate's ID.

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which build do the scenarios run against? | `::agent_issuance`, the build `agent_api_http` uses, with `test_utils` as every build of the tests. | The crate under test | The read-model tests need the view types of the router's build; both have the feature. |
| How are values the test build fixes expressed? | Placeholders whose matchers accept the production form and the fixed value. | Literals of the test build | The model describes production. |
| How are wallets faked for sending offers? | `wiremock` servers that answer `GET /credential_offer` with a `credential_offer` naming `template-1` with `200` or `404`, and `127.0.0.1:9` as an unreachable one. They check the path and that the offer is there, not its encoding. | No delivery scenarios | The failures are invariants of the aggregate. |
| How are holders faked? | The `did:key` keys of the test subject (EdDSA and ES256), signing real key proofs that the library verifies; a key proof by `jwk` is built unsigned, since it is refused before its signature is looked at; the key proof given to `sign-credential` is unsigned, since the aggregate reads only its `kid`. | In-memory keys | The test subject's keys resolve as `did:key`; no new dependency. |
| How are issuer failures produced? | The test subject with every verification method given an unavailable key, and with an empty signing cache. | A mock signer | No production change is allowed. |
| How are signed credentials checked? | The matcher verifies the signature with the key the `kid` names, checks the header's `typ` and `kid`, puts every disclosure in place of its digest and compares all claims. It does not check salts, decoys or `_sd_alg`. | Compare with fixed JWTs | SD-JWTs carry random salts. |
| How are status lists with random entries checked? | The matcher decodes the list and checks the entries the placeholder names, and that every other entry is 0 or 1 and both occur. | Compare with fixed lists | The entries are random. |
| What are the read-model results? | The JSON bodies of the routes where a route answers (`404` is `null`), the view as `public_query_handler` returns it for internal queries. | Views only | The routes shape the answers. |
| How are offers by reference tested? | A feature of its own with the flag set in memory and set back. | Leave it out | It is a configuration production uses. |
| How are the flows of the routes modelled? | Six policies, as is, not subscribers, at most once; the template projection as a policy with a context mapping. | Process managers | They keep no state of their own. |
| Placeholders for codes and secrets? | Obvious example values (`example-pre-authorized-code`, `example-nonce`, `holder@example.org`). | Values that look real | Scenario data are documentation. |

## 7. Relations to other contexts

The library's side is the policy `derive-credential-configurations-from-templates` and the context mapping
`issuance-conforms-to-library-templates` (conformist). The other relations have no context mapping: `esdm lint` warns
about a mapping that no policy, event handler or read model crosses (`orphan-context-mapping`), and these relations
are calls, ports and reads of views. The model names them in constraints and actors, as below.

What other contexts use of issuance:

| Context | Use of issuance | Where | Kind |
| --- | --- | --- | --- |
| authorization | The token endpoint finds the offer of a pre-authorized code in the view of all offers (query `list-offers`) and compares its transaction code; it reads the public offer of an offer ID (query `get-public-offer`); both name the actor `authorization-server`. It builds access tokens with `AccessTokenClaims` of this crate. | `TokenIssuanceService` | direct reads of this context's views, shared type |
| holder (tests) | Until the cut-over of the holder, its tests ran this context as the credential issuer of a fake issuer; `bc-holder` tests against a fake credential issuer of its own. | `agent_holder::offer::aggregate` tests (removed) | tests |
| application | Wires the context, starts the reaction to template events (`TemplateReaction`), which resyncs the configurations at start and which it waits for, up to 30 seconds, before it serves, initializes the server config, registers the integration event projectors, checks that the stored events deserialize. | `agent_application::lib`, `library`, `integration_projector`, `event_verification` | wiring, start-up |
| event publishing, server-sent events | Receive the integration events of offers, credentials and reissuances. | event handlers `publish-issuance-integration-events` and `forward-issuance-integration-events`; `IssuanceIntegrationEvent` | integration events |
| API | Serves `/v0` issuance routes, the OpenID4VCI routes, the metadata, the status lists and `/vct`. | `agent_api_http::v0::issuance` | routes |

What issuance uses of other contexts:

| Context | Use by issuance | Where | Kind |
| --- | --- | --- | --- |
| library | Template events, observed in EventSourcingDB; templates read through the port `Templates`, which `LibraryState` implements over the facade of the library; the JSON schema validation of claims; the template's holder authorization, expiry, status and schema. The model has the events in the policy `derive-credential-configurations-from-templates` and the relation in the context mapping `issuance-conforms-to-library-templates`. | `TemplateReaction`, `CredentialConfigurationProjection`, `template_issuance`, routes | events, queries, shared code |
| authorization | The access tokens it signs, at the credential and notification endpoints; the authorization server's routes, which the metadata advertise. | `AccessTokenValidationService`, `load_server_metadata` | token format, configuration |
| secret manager | Signs credentials and status list tokens, resolves the keys of proofs and tokens. | `IssuanceServices`, `SubjectSigner` | shared code |
| configuration | Public URL, display, DID methods, signing algorithms, status list and credential offer URIs, offers by value, the polling timeout. | `agent_shared::config` | configuration |

## 8. Decisions on read models and polling

These become consistency questions on EventSourcingDB, where a read model lags the events:

- The credential endpoint polls the `offers` read model until an offer has credentials, reads the holder from it,
  decides per credential how to sign it from the `credentials` read model, and reads the signed credentials and the
  response back from both.
- The nonce is checked to be unredeemed on the `nonces` read model before `redeem-nonce`, which takes a redeemed
  nonce too.
- The index allocation chooses a status list with room from the view of all lists and an unused index from the
  list's view, and retries on a conflict or `index-unused`.
- `POST /v0/offers` and `POST /v0/credentials` create an offer only if the `offers` read model has none of the ID;
  `create-public-offer` requires the offer there.
- `PATCH /v0/credentials/<id>` sends the entry it reads from the `credentials` read model; the aggregate refuses an
  entry it no longer has.
- The start decides from the `server-configs` read model whether to initialize or update the server config; the
  template reaction skips commands that the read model says change nothing, and keeps each template as its events
  say. A template route waits, within one deadline of 5 seconds from the write, until the library's `templates` read
  model and the reaction have handled the events its command wrote, and answers all the same after it.
- The reissuance service and the creation of credentials read the credential, the server config and the template
  from read models before their commands.
- The notification endpoint finds the credential of a notification ID in the view of all credentials.
- The authorization context reads the view of all offers and the public offers' view at its token endpoint.
