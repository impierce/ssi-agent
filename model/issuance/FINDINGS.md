# Findings from modelling the issuance context

**State:** cut over (step 3 of `model/MIGRATION.md`): `bounded-contexts/bc-issuance` holds all seven aggregates, their
read models and every use case of the routes, the start and the other contexts; the routes, the application and the
authorization context run on it, and `agent_issuance` is deleted (section 9). Step 1 (the model as is) and step 2 (the
new implementation, section 8) are done.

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
- **How the model is checked:** until the cut-over, `agent_issuance/src/conformance/`, one module per aggregate, compares names with the
  code, checks that each error variant a command returns is named by exactly one invariant, runs every scenario of
  the aggregates with the `cqrs-es` test framework, answers every read-model scenario through the routes of
  `agent_api_http` where a route answers, and as the services read the views otherwise, validates the scenario data
  against the model's schemas, and fails on an aggregate, read model, invariant, command, event or query that no test
  runs.
- **Rule:** the model described `agent_issuance` as it is until step 2 began. It now describes `bc-issuance`, which
  `bc-issuance/src/conformance*.rs` check; until the cut-over, `agent_issuance` passed it with the known differences of
  `BEHAVIOUR-CHANGES.md` (section 8). A finding of section 3
  is fixed only by an entry of `BEHAVIOUR-CHANGES.md`.
- **Size:** 7 aggregates, 27 commands, 30 events, 36 invariants, 130 aggregate scenarios, 7 read models, 17 queries,
  49 read-model scenarios, 2 event handlers, 6 policies, 1 context mapping.

| Aggregate | Commands | Events | Invariants | Scenarios |
| --- | --- | --- | --- | --- |
| `nonce` | 2 | 2 | 3 | 6 |
| `status-list` | 3 | 3 | 7 | 15 |
| `public-offer` | 4 | 4 | 2 | 16 |
| `reissuance` | 1 | 1 | 1 | 3 |
| `server-config` | 7 | 7 | 4 | 28 |
| `credential` | 5 | 5 | 8 | 30 |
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
| Event types of EventSourcingDB | `bc-issuance` writes `com.impierce.unicore.issuance.<aggregate>.<event>` | the `cloudevents.type` annotation on every event (section 8) |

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
| The credential signing algorithm of a configuration is its template's or else the preferred one of the global configuration at the time of the command; the proof signing algorithms are those of the state. A changed preferred algorithm reaches the configurations with the resync at the next start. | `with_credential_configuration`, `UpdateSigningAlgorithms` | test: `update-signing-algorithms`, `add-credential-configuration-with-signing-algorithm`, `test_resync_replaces_an_algorithm_preferred_before` |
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

## 8. The new implementation: `bc-issuance`

`bounded-contexts/bc-issuance` implements the issuance context a second time, on ArchitectureKit 1.0.2 and
EventSourcingDB 1.3.0, next to `agent_issuance`, which the application still runs (step 2 of `model/MIGRATION.md`).
The context is the largest, so step 2 is done in three parts: the aggregates `nonce`, `status-list`, `public-offer`,
`reissuance` and `server-config` (part 1), then `credential` and `offer` with every use case of the routes as a method
of the facade (part 2), then the routes and the cut-over (part 3). The model describes `bc-issuance` for all seven
aggregates and their read models; their behaviour is the as-is behaviour, findings of section 3 included, but for what
`BEHAVIOUR-CHANGES.md` lists (S-B-1 to S-B-24). `agent_issuance` passes the same scenarios with the known differences listed there
(`agent_issuance/src/conformance/known_differences.rs`). What it shares with the other contexts is in the crate
`eventsourcingdb` (`infrastructure/stores/eventsourcingdb`).

- **Size of the five aggregates:** 17 commands (the model's; the code has 13 command types, the changes of a public
  offer being one with three operations and the server config one enum), 17 events, 17 invariants (8 added:
  `generated-once`, `nonce-generated`, `redeemed-once`, `created-once` and `room-left` and `index-in-use` of
  `status-list`, `initialized-once`; `public-offer-created` reworded), 68 aggregate scenarios (8 added:
  `take-deleted-public-offer-online`, `add-index-up-to-the-limit`, `add-index-beyond-the-limit`, and five
  `*-unchanged` of the server config; 11 changed to refusals or to no events), 5 read models, 12 queries, 32
  read-model scenarios (one changed: `list-deleted-public-offer-taken-offline`).
- **Size of `credential` and `offer` (part 2):** 10 commands, 13 events, 19 invariants (1 added: `credential-created`),
  62 aggregate scenarios (1 changed to a refusal: `add-notification-to-unknown-credential`), 2 read models, 5
  queries, 17 read-model scenarios (none changed); and the 6 policies of the flows as use cases of the facade
  (`src/flows.rs`).

### Decisions

D1 to D11 are those of the brief of the team for step 2; the others were taken while building.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which subjects and event types? | One subject per aggregate instance, `/issuance/<aggregate>/<segment>`; `com.impierce.unicore.issuance.<aggregate>.<event>`, annotated as `cloudevents.type` on the events of the model. | One subject per offer with its credentials and public offer | Each decision of these five aggregates is on one instance only. |
| How does an ID become a segment? | Nonces and the offer IDs of public offers through `eventsourcingdb::hashed_segment` under `unicore/issuance/subject-segment/v1` (`subjects::segment`); the UUIDs of status lists and reissuances, which the context generates, and `SERVER-CONFIG-001` as they are, checked to be segments (`SubjectId`). Golden values: `a_segment_is_fixed_per_aggregate_and_id` (`example-nonce` → `4360ac8a-2309-80c4-83d7-77cd78b3cde9`, the empty nonce → `3accd23b-7d93-8988-ac86-b5b7ad3d4c87`, the offer `offer-1` → `094ab880-02e8-807e-87d4-46f4ac674292`), computed independently of the crate. The events carry the real IDs. | The offer ID with the prefix `public_offer:` as the ID, escaped | Rule 4 of the brief; any string a wallet or API client sends has a subject of fixed length. |
| How is a status list or reissuance ID that a caller presents handled? | `GET /ietf-oauth-token-status-list/<id>`, `PATCH /v0/credentials/<id>` (through the URL of the credential) and `GET /v0/get-credential-reissuance/<id>` name an instance by an ID the context generated; an ID that is no segment names none (`None`, `AggregateNotFound`). | Hashed segments for these too | They are UUIDs of the context; a hash would add nothing but a second form of the same ID. |
| Where do time, IDs and random values come from? (rule 5) | `services::Services`: a clock, an ID source and `Randomness`, given to the facade and to the deciders; production takes the machine's (`Services::system`), the tests fixed ones (`test_utils`: `ManualClock`, `counted_ids`, `SeededRandomness`). Nothing depends on a feature: the status list ID `"0"`, the index 123 and the time `2010-01-01T00:00:00Z` of `agent_issuance`'s `test_utils` are gone. | The feature `test_utils` | Rule 5 of the brief. |
| How do the concurrency tests make two deciders read the same state? | `Services::decision_point`, which a decider awaits after it got its state; under `cfg(test)` only, a `Hold` of the database tests holds the next deciders there until all have come. In every other build it does nothing. | Holding the clock, as the authorization context does | Not every decider reads the clock (a redemption of a nonce reads nothing). |
| D1: how are nonces checked? | By the decider of `redeem-nonce` on the state of the nonce's subject, "state as read": never generated or of another value `NotGenerated`, redeemed `AlreadyRedeemed`; a conflict of two redemptions is answered as `AlreadyRedeemed`, since on a generated nonce only a redemption writes (S-B-1). `generate-nonce` is refused for a nonce generated already (S-B-2). | Deciding again after a conflict | It gives the same answer with a second read. |
| D1: what becomes of the `nonces` read model? | No projection keeps it; nothing in production reads it. The model keeps the read model and its query, answered from the state of the nonce's subject (`queries::nonce`), so that `agent_issuance` passes its read-model scenarios unchanged. | Remove the read model and `get-nonce` from the model | `agent_issuance`'s conformance tests change only by the list of known differences until the cut-over; the query costs nothing without a projection. To remove at the cut-over. |
| D1: how is "only if none exists" decided for public offers? | `created-once-unless-deleted` in the decider of the public offer's subject. That the offer exists is checked by the route on the offer's state, which comes with the aggregate `offer` (part 2). | The `offers` read model | D1. |
| D1: the start | `Issuance::prepare_server_config` loads the server config with `Store::load`: initializes if it is not initialized, else sends the URL and the display; then the binding methods and the signing algorithms, each decider writing nothing for no change (S-B-10, S-B-11). The application still runs `agent_issuance`'s start until the cut-over. | Reading a read model first, as before | D1. |
| D1: which queries keep a read model? | Those that list: `list-public-offers` (`public-offers`), `list-credential-reissuances` (`reissuances`), `list-status-lists` (`status-lists`, which the index allocation reads to find a list with room). Every query of one instance by the ID of its subject is answered from its state, loaded by the store: `get-nonce`, `get-status-list`, `get-public-offer`, `get-credential-reissuance`, and every query of the server config. The public `get-status-list-token` reads the last event of the list alone, and the public `get-credential-offer` the `offers` read model (S-B-37). | Read models for all | Rule 3 of the brief. |
| Is the `server-configs` read model kept in memory for the public metadata routes? | No: `credential_issuer_metadata`, `authorization_server_metadata` and `type_metadata` load the server config on every call. | A read model in memory, which the routes read without a read of the database | Rule 3: they look up the subject. The cost grows with the events of the server config, one per change of a template; to weigh at the cut-over (section 9), where the routes are switched. |
| D3: who chooses the index? | The facade (`allocate_index`): it takes the first list the `status-lists` read model shows with fewer than 5734 indices in use, or creates one under an ID of the ID source, loads the list's state with `Store::load` and draws an unused index from the randomness; the decider of `add-index` takes an unused index of a created list below 8192, refuses one in use (`IndexAlreadyUsed`) and refuses beyond 70% (`NoRoom`, S-B-8). On a conflict or `IndexAlreadyUsed` it draws again, on `NoRoom` (or a loaded list without room) it takes another list or a new one; five attempts in all, as before. | The decider draws the index (the command has no index) | D3 says the facade loads the state, which it needs only to draw the index; the command and the invariants of the model stay as they were, and the old crate passes them. |
| D3: how is the state of a list read? | From its latest `index-added` on (`State::from_latest`): that event carries the whole list and every index in use, and a list takes up to 5734 of them. `created` precedes every `index-added`, so a list without one is read from its first event; an `index-updated` after the latest `index-added` is read too. | From the first event | A list of 5734 events of about 30 KB each would be read for every index added. |
| D4: what do server config events carry? | What changed (S-B-9): see `BEHAVIOUR-CHANGES.md`. The state derives the credential issuer metadata, and advertises every configuration. The event payloads of `agent_issuance` for every scenario are in `agent_issuance/src/conformance/server_config_as_is.json`, generated from the model before the change: `agent_issuance` runs each scenario with the `given` events of before and is expected to write the events of before. | Carry the metadata moved by `issuer-url-updated` | The URL is what the command sets; the endpoints follow from it and the state. |
| D4: what limit remains? | One configuration over 64 KiB, which a template with about 466 claim descriptions, or with a logo given as a `data:` URI of 64,343 characters, reaches (section "Event sizes"). | | |
| D5: which plain duplication is dropped? | Of these aggregates: nothing beyond D4. `is_redeemed` of nonce events and the `index` and `status` of `index-added` and `index-updated` are kept: a few bytes each, which say what the event did without reading the list, and dropping them would change the payload of every scenario. The `offer_id` of every public offer event is kept: with hashed subjects it is the only place the offer ID is (rule 4). The whole list in every status list event is kept (D3). The offer's events (`form-url-encoded-credential-offer-created`, `tx-code-generated`, `credential-offer-sent`) are decided with the aggregate `offer`. | Drop `is_redeemed` | No client gains from it. |
| D6: member order | Checked per event of the five aggregates: nonces, public offers and reissuances have no object whose order a client sees; the status list is the object `{bits, lst}`, read into a typed list (not observable); `used_indices` is an array (kept). In the server config, the metadata are read into typed structs and served in the order of their fields (not observable); `credential_configurations_supported` and `credential_configurations`, maps, were in the order of a `HashMap` and are in lexicographic order of the IDs now (`BTreeMap`): the order was not defined before and is not observable as a change; the display arrays and the claim descriptions are arrays (kept); the members of a stored issuer display entry (a JSON object) come back sorted, which only `get-server-config` shows, since `GET /.well-known/openid-credential-issuer` serves the display of the configuration. | An order field | The open decision of the team (`model/MIGRATION.md`). |
| D7: the deciders of the reaction to template events | `update-credential-configuration` and `remove-credential-configuration` write nothing for a configuration the state has, or does not have (S-B-11, scenarios `update-credential-configuration-unchanged`, `remove-unknown-credential-configuration`), so the reaction, which moves into `bc-issuance` in part 3, can send the commands of every template event on every instance and needs no position of its own: what it converges to depends only on the templates. A reaction that has effects beyond the server config, such as sending a message or counting, would need a position kept in EventSourcingDB. | A stored position | D7. |
| Which use cases wait for a read model? | Those of the routes whose answer a later query of a list reads: the creation and changes of public offers, the creation of a reissuance; once per use case with one deadline of 5 seconds, and not while the projection has stopped, as the verification context does. The nonces, the index allocation, the status updates and the server config wait for nothing: no read model of theirs is read by a route after them, or the read model only steers the allocation, whose decider checks the limit. | Every command | As the verification context. |
| What do the read models hold, and what bounds them? | `public-offers`: one item per public offer ever created, deleted ones included (the list leaves them out), of its offer ID, template ID, two flags and a time; bounded by the public offers an API client creates. `reissuances`: one item per reissuance, with its reason, trigger and name of up to 64 KiB together; bounded by the reissuances created. `status-lists`: one item per list, with the list (2 KB) and the indices in use (5734 at most); one list per 5734 credentials signed. None is taken out. | Taking deleted public offers out | A public offer created again after its deletion keeps its place in the list. |
| May a command be retried after a conflict? | The index allocation retries (D3), as before; since the review of the cut-over also `add-credentials`, which decides again on the offer as it is then, up to five times (`two_credentials_added_to_one_offer_at_once_are_both_added`), and the start (`prepare_server_config`, section 9). A conflicting creation of an offer is an offer that existed (D1). A conflict of a public offer is a failure of the store (`StoreFailure::Conflict`), as in the other contexts. | | Two credentials posted for one offer at once both belong to it. |
| How do the use cases ask the checker? | `Access`, under the operation names and with the aggregate IDs `agent_issuance` used: the nonce, `public_offer:<offer ID>`, the ID of the list or reissuance, `SERVER-CONFIG-001`; the lists with the query operation names `issuance.public_offers.list` and `issuance.credential_reissuances.list`, a reissuance with `issuance.credential_reissuances.get`. Which questions each use case asks, of which checker, is in section 9, "Authorization questions per use case". | | The routes keep the questions they asked when they are switched, but the reads of an answer after its write (S-B-32). |
| How is the Status List Token signed? | Through the port `signing::StatusListSigner`; `InstanceSigner` signs with the instance's key for the preferred DID method and signing algorithm, as `TokenStatusListService` did; `iat` is the time of the clock. The tests sign with `PlainSigner`, the conformance tests with the test subject. | The secret manager in the facade | The tests of the facade need no keys. |
| How are the event schemas written? | `schemas.json`, the data schemas of the model's events; a test compares them. | The `Event` derive | The values belong to `oid4vci`, `identity-kit` and `agent_shared`. |
| How are the read-model scenarios of `public-offers` run before the offers are here? | Part 1 held `list-public-offer-with-issuances` back; since part 2 it runs, `amountIssued` counted in the `offers` read model. | | |
| Subjects of credentials and offers | A credential under its UUID, which the routes and the reissuance generate (`/issuance/credential/<id>`; an ID that is no segment names none, `404`); an offer under the hashed segment of its ID (`/issuance/offer/<segment>`, golden values in `a_segment_is_fixed_per_aggregate_and_id`), since the API client chooses it. | Hashed segments for credentials too | Rule 4 of the brief. |
| Which external calls happen inside a decision? | The signing of a credential (through the secret manager, `agent_secret_manager::subject::Subject` given as `Settings::issuer`), the delivery of an offer to a wallet, and the verification of key proofs by the `OpenID4VCI` library: each after the state checks that precede it, as in the holder context. Signing must be inside, since an issuer without DID is refused before a credential without data (`sign-unknown-credential`, `sign-credential-without-issuer-did`); the delivery and the proof check come after `offer-created` and, for proofs, after the configuration is checked to be offered, so that nothing is sent or resolved for an offer that does not exist. | Call in the facade before the decider, the decider checking a revision | The order of refusals of the model; a signed credential decided on a state that conflicts is thrown away, which costs a signature. |
| What does the facade read from the configuration? | Everything a decider used to read itself: the issuer's name of the first display entry (creation), the status list URL, the preferred DID method and signing algorithm (signing), the public URL, the base of `credential_offer_uri` and whether offers go by value (offers), the public URL of the email link. The commands carry them. | Deciders read `agent_shared::config` | As for the server config in part 1: a decision must not read the configuration, and the scenarios fill them as the facade does. |
| D1: "an offer only if none exists" | `CreateCredentialOffer::only_if_new`: the decider writes nothing for an offer that exists, on the state it reads ("state as read"); a conflict of two creations at once is answered as an offer that existed (`an_offer_created_twice_at_once_is_created_once_and_answered_to_both`), at `POST /v0/offers` and, since the review of the cut-over, at `POST /v0/credentials` (`an_offer_of_a_credential_created_twice_at_once_is_created_once`), whose credential is then added to it. `POST /v0/offers` answers the credential offer string it wrote, or else that of the state. The model's command stays "not checked to be new" (`create-offer-again`), as the brief asks. | `Store::load` first, then create | Without a precondition two requests at once both create the offer, the second replacing its pre-authorized code. |
| D1: the other reads | `PATCH /v0/credentials/<id>`, the reissuance and the creation of credentials read the credential and the server config with `Store::load`; the credential endpoint reads the server config, the public offer, the offer and each credential from their subjects. The notification endpoint finds the credential of a notification ID in the `credentials` read model, the token endpoint of the authorization context the offer of a pre-authorized code in the `offers` read model (`Issuance::offer_of_pre_authorized_code`). | | D1. |
| D2: how does the credential endpoint wait for credentials? | It reads the ID of the last event of the offer's subject, then the offer's state with `Store::load`; without credentials it observes the subject in `EventSourcingDB` (`observe_events`) after that event, and loads the state again on each event, until the offer has credentials or `external_server_response_timeout_ms` has passed (`NoCredentials`, a `500` as before). The ID is read before the state, so no event between the two is missed. | Wait on a notification of the `offers` projection, then load | No read model and no fixed interval. The kit has no observation of one subject from a revision and no revision for `Store::load` (`fold` is private): a second client of the same database observes, and the ID is read with `Store::read`, newest first. |
| D5: which events of the offer are kept? | All three: `form-url-encoded-credential-offer-created` (the credential offer string the delivery sends, which `POST /v0/offers`, the batch and the read model answer), `tx-code-generated` (the integration event `offer.tx_code_generated`), `credential-offer-sent` (the scenario `send-offer-to-wallet` and the only record of a delivery and its target). `status` of the events and `is_redeemed` are kept as in part 1. The signed credential stays in `signed` of the credential and in `credential-response-created` of the offer: the credential endpoint answers from the response it wrote, but `GET /v0/offers/<id>` and the `offers` read model show the response. | Drop `credential-offer-sent` | A client would lose the record of a delivery. |
| D6: member order of credentials and offers | Checked per event: `data.raw` of `unsigned-credential-created` is a JSON object of the API client's claims and comes back with its members in lexicographic order at every depth; the credential is signed from that state, so the members of the signed payload, and the order of the disclosures and digests of an SD-JWT credential, are in lexicographic order where they were in the order of the request before (`agent_issuance` keeps the order with `preserve_order`), and `GET /v0/credentials/<id>` shows the claims so: order changed and observable (S-B-20), not their values. The credential configuration, the offer by value, the credential response and the notifications are read into typed structs (not observable; the maps of a configuration, `proof_types_supported`, were in the order of a `HashMap`); `credential_configuration_ids`, `credential_ids`, the claim descriptions and the display arrays are arrays (kept). | An order field | The open decision of the team (`model/MIGRATION.md`). |
| Which use cases wait for read models? | Every use case of the routes that writes credentials or offers waits once, with one deadline of 5 seconds, for the `credentials` and `offers` read models to show what it wrote, and not while a projection has stopped: the creations, the batch, `POST /v0/offers`, the delivery, `PATCH`, the reissuance, the credential endpoint and the notification endpoint (a list may be read next). `offer_of_pre_authorized_code`, which the authorization context calls, waits for nothing. | No wait for the protocol routes | The routes of `cqrs-es` answered after their views were updated. |
| PATCH: which subject first? | The status list, then the credential (S-B-13): a failure between them leaves the status a verifier sees changed and the credential to be updated by a retry, which writes the list again with the same status. Before anything is written, the use case refuses a status beyond two bits, a credential never created and one without entry, on the state it loaded. | The credential first, as before | A revocation shown as done while verifiers still see the credential valid is the worse state. |
| Messages of refusals | The messages of `CredentialError` and `OfferError` that carried a detail (a schema error with claims, a delivery error with the URL of the offer and its codes, a proof error) no longer do; the detail is a sensitive value on the one line `Command rejected` (`eventsourcingdb::execute_with_detail`), and `message_with_detail` gives the message `agent_issuance` answered, for the routes of part 3. | Keep the messages | Rule 7. |
| What do the read models of part 2 hold, and what bounds them? | `credentials`: one item per credential ever created, its state with claims, configuration, signed credential and every notification, up to 64 KiB per event; bounded by the credentials the API client and the reissuances create. `offers`: one item per offer, its state with the offer, codes, delivery options and last response; bounded by the offers created. `server-configs`: one item, the server config, bounded by the configurations. None is taken out. | Taking out credentials of a revoked status | The list routes answer every credential and offer. |
| Metadata routes | Answered from `server-configs`, a projection in memory, supervised and in `/readyz` (`issuance-server-configs`); `get-server-config` and every decision read the state with `Store::load`. | Load the state on every call, as part 1 did | The routes are public and frequent (the brief, "Added after run 1"). A metadata route can lag behind a change of the server config by the time the projection takes (S-B-23). |
| Registered schemas of placeholder fields | The model types `status_list` of the status list events as `[object, string]` and `used_indices` of `index-added` as `[array, string]`, so that scenarios can hold placeholders; the registered schemas (`schemas.json`) have the one type the code writes (`PLACEHOLDER_FIELDS` of `conformance.rs`), and the check of the scenario data resolves the placeholders first (`the_registered_schemas_refuse_the_placeholders_of_the_scenarios`). No other event of the context had a looser registered type, but `signed_credential` of `signed-credential-created`, untyped, now `string` in the model and registered. A database written by an earlier commit of this branch refuses the start (a registered schema cannot change); no release wrote one. | Placeholders the scenario data check knows | The conformance mechanism validates the raw scenario data against the model; resolving them for the registered check needed only the test. |

### Per command

| Command | Decision | Gathered before | Why |
| --- | --- | --- | --- |
| `generate-nonce` | pure | the nonce, 32 bytes of the randomness | |
| `redeem-nonce` | pure | nothing | |
| `create-status-list` | pure | the ID, of the ID source | |
| `add-index` | pure, with the randomness of the entries not in use | the list (read model), its state (`Store::load`), the index (randomness) | D3 |
| `update-index` | pure, with the randomness of the entries not in use | nothing | |
| `create-public-offer` | pure, with the clock | nothing in this part; the offer and the template are checked by the route (part 3) | |
| `take-public-offer-offline`, `-online`, `delete-public-offer` | pure | nothing | |
| `create-reissuance` | pure, with the clock | the ID, of the ID source | |
| the server config | pure | the public URL and the preferred signing algorithm of the configuration, which the command carries | The decision must not read the configuration. |
| `create-unsigned-credential` | pure, with the clock and the randomness (notification ID) | the template, its configuration (server config state), the issuer's name, the expiry (template and clock), the ID | |
| `create-signed-credential` | pure, with the randomness | the template, the format of the credential | |
| `sign-credential` | calls the secret manager (issuer DID, signing) | the entry (index allocation, or the entry the credential has), the status list URL, DID method, algorithm | Order of refusals: issuer DID before data. |
| `add-notification` | pure | the credential (`credentials` read model, by notification ID) | |
| `update-credential-status` | pure | the entry, from the credential's state | |
| `create-credential-offer` | pure, with the randomness (pre-authorized and transaction codes) | the configuration (issuer, `credential_offer_uri`, by value), the grants of the first template | |
| `add-credentials` | pure | whether offers go by value | |
| `send-credential-offer` | calls the wallet, after `offer-created` | the public URL for the email link | Order of refusals. |
| `verify-credential-request` | calls the `OpenID4VCI` library and the secret manager to resolve the keys of the proofs, after the offer and configuration checks | the metadata (server config state), whether the offer is a public offer (its state) | Order of refusals. |
| `create-credential-response` | pure | the signed credentials, from the events written (or the state of a credential handed out as it is), and their notification IDs | |

### What a failing step leaves behind

| Use case | Steps | Left behind when a step fails |
| --- | --- | --- |
| `allocate_index` | choose a list (read model) or create one; load it; draw; add | A created list whose index was not added stays, empty; the next allocation takes it. A refusal of the last attempt writes nothing more. |
| `prepare_server_config` | load; initialize or move and display; binding methods; signing algorithms | What was written before the failing command stays; the next start sends the rest. |
| the others of part 1 | ask; decide; write; wait | Nothing on a refusal. |
| `create_credential` (`POST /v0/credentials`) | template and configuration; create the credential; sign at creation (allocate, sign); create the offer if none exists; add the credential; wait | A credential without offer, or without the signing at creation, or an offer without it; a retry creates another credential under a new ID (as before; the old one stays, unoffered or in the offer). Tested: refusals before anything is written (`templates_are_checked_before_anything_is_written`). |
| `create_credentials_batch` | validate all rows; ask for every command; per row: create, sign at creation, create the offer, add, send by email | Per row, what it created up to the failing step, which the outcome names (`issued`); the other rows go on (`a_batch_creates_a_credential_and_an_offer_per_valid_row` for a row that fails validation; `test_create_batch_reports_what_a_failing_row_had_created` and `test_create_batch_reports_the_offer_of_a_row_whose_email_fails` of the routes for a row refused at the addition to the offer and at the sending). |
| `create_offer` (`POST /v0/offers`) | templates; create unless it exists | Nothing, or the offer. A conflict is answered as an existing offer. |
| `send_offer` | decide (deliver inside); write | The wallet received the offer if the write fails after a delivery; a retry sends it again. A refused delivery writes nothing (`an_offer_sent_to_a_wallet_is_recorded_only_if_the_wallet_takes_it`). |
| `update_credential_status` | read the credential; update the list; update the credential | The list changed, the credential not; a retry writes both (S-B-13). Refusals before the list are tested (`a_status_of_a_credential_without_entry_or_beyond_two_bits_is_refused_before_writing`); a failure of the second write was not produced by a test (no fake store). |
| `reissue_credential` | checks; policy; reissuance; credential; sign at creation; offer; add | A reissuance without credential or offer, as before (a comment in the code says so); a retry records another reissuance. |
| `create_public_offer` | offer (state); template (port); eligibility; create | Nothing before the create (`a_public_offer_needs_its_offer_and_an_eligible_template`). |
| `notify` | token; request; credential by notification ID (read model); add | Nothing; a retry adds it. |

The credential endpoint (`issue_credentials`), and what a retry of the wallet meets after each step fails:

| Step | Left behind when it fails | A retry of the wallet |
| --- | --- | --- |
| 1. Check the access token, its `issuer_state` | Nothing. | The same. |
| 2. Redeem the nonce of the proofs | Nothing; a store failure is no longer answered `invalid_nonce` (S-B-14). | With the same proof: refused as redeemed, if the redemption was written. |
| 3. Read the server config and the public offer | The nonce redeemed. | `invalid_nonce` with the same proof; with a new nonce (the wallet fetches one on `invalid_nonce`, as OpenID4VCI says), all steps again. |
| 4. Verify the credential request | The nonce redeemed; a refused proof writes nothing more (`a_refused_request_has_used_its_nonce_and_writes_nothing_else`). | As step 3. |
| 5. Wait for credentials (D2) | The nonce, the verified request (`the_credential_endpoint_gives_up_on_an_offer_without_credentials`). | With a new nonce: verified again for the same holder (an offer belongs to the holder of its first request; a public offer to any), then as before. |
| 6. Allocate an entry and sign each credential | The above, entries allocated, credentials signed up to the failing one. | With a new nonce: credentials signed already are signed again on the entry they have, keeping its status; the others get an entry. A public offer's credentials get a new entry each time, so a retry after a failure here uses up entries (as before). |
| 7. Create the credential response | The above, every credential signed. | With a new nonce: all signed again on their entries, and the response written (`the_credential_endpoint_signs_and_answers_and_a_retry_with_a_new_nonce_keeps_the_entry`). |
| 8. Wait for the read models | Nothing more; the response is answered. | |

No step leaves the wallet stuck: the access token stays valid until it expires, and each retry with a new nonce converges
on one credential per entry. The nonce is redeemed before the proof is verified, as before (section 3, "Nonces").

### Event sizes

Every event is checked against 64 KiB before it is written, with `TooLarge` of its aggregate. Measured for the source
`https://unicore.test` of the tests and the longest time of the clock (nine digits of fractions of a second); a longer
public URL lowers each by its extra length (`size_tests.rs`; the database tests write at the threshold and are refused
one character beyond it):

| Event | Field | Fits |
| --- | --- | --- |
| `public-offer` `created` | the offer ID (with `template-1`) | up to 64,807 characters |
| `reissuance` `created` | the reason (with UUIDs, `manual`, `example-operator`) | up to 64,511 characters |
| `server-config` `credential-configuration-updated` | one configuration | 466 claim descriptions of the form of `size_tests.rs` (a path of two elements and a display, about 130 bytes each), or a logo of 64,343 characters of base64 without claims |
| `status-list` `index-added` | the list of random statuses and the indices in use | 32,185 bytes at 70% (5734 indices), 43,365 bytes with every entry in use, which only a list of `agent_issuance` can have; below the limit, not 37 KB as estimated in section 5 |
| `nonce` | the nonce | 64 characters; a nonce never generated is refused before its size counts |
| `credential` `unsigned-credential-created` | a claim of a `jwt_vc_json` credential with the configuration of the scenarios | 64,098 characters |
| `credential` `signed` | the signed credential | 64,635 characters |
| `credential` `notification-received` | `event_description` | 64,675 characters |
| `offer` `credential-offer-created` | the offer ID, which it holds twice (ID and `credential_offer_uri`) | 32,106 characters; refused beyond (`an_offer_too_large_to_be_kept_is_refused`) |
| `offer` `credential-response-created` | the credential, with an offer ID of a UUID | 64,677 characters |
| `offer` `credential-response-created` | the offer ID, with a signed credential of 64,635 characters | 78 characters |
| `credential` `signed-credential-created` | the credential the API client signed | 64,690 characters |

The thresholds of credentials and offers are measured by `measured_thresholds_of_credentials_and_offers`; unlike part
1, only the offer is written at a size beyond it by a database test. A credential signed by the instance is about a
third larger than its claims, so claims of more than about 48 KiB are created but cannot be signed (`TooLarge` at the
credential endpoint, a `500`); a credential the API client signed, of more than 64,690 characters, is refused at
creation.

A credential response holds one credential, the last of the offer, as before (`create-credential-response-of-two-credentials`),
so the credentials of an offer with several do not add up in it: each is checked on its own when it is created and when
it is signed (`measured_thresholds_of_a_response`). The response holds the offer ID besides. What remains is measured
there: a signed credential of 64,635 characters, the longest `signed` takes, fits the response of an offer whose ID has
at most 78 characters (a UUID among them), and each character less of the credential leaves one more for the ID; and a credential the API client signed of
64,678 to 64,690 characters fits its creation but not a response. Both are created with `201`; the credential endpoint
then answers `500` (`OfferError::TooLarge`), after it has written, on every request of a wallet, the redemption of the
nonce and `credential-request-verified`, and for each credential it signs `signed`, with `index-added` before it for a
credential on a new entry (the first request for an offer, every request for a public offer). A retry with a new nonce
writes the same again, the entries of an offer that is no public offer kept. The size of a signed credential is known
only once the decider of `sign-credential` has signed it, and the nonce and the verification are written before the
credentials are read, in the order of the refusals of before; checking the response first would need the signing out
of the decider, which the review did not do.

### Workarounds and wishes

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| Hand-written `Event` and `Schema` implementations, the event type prefix repeated. | `schemas.rs`, `schemas.json` | As in the other contexts. | An event type prefix on the `Events` enum and a schema for a foreign type at its use site. |
| `State::from_latest` takes one event type; the status list is read from its latest `index-added`, and `created` is read from the first event, which works since `created` precedes every `index-added`. | `status_list.rs` | | `from_latest` with several types. |
| The scenarios of `agent_issuance` for the server config run on a table of the payloads of before (`server_config_as_is.json`). | `agent_issuance/src/conformance` | D4 changes every payload. | The cut-over removes it. |
| `Services::decision_point` is a call in every decider that does something only in the tests of this crate. | `services.rs` | Deterministic concurrency tests (rule 6). | A hook of the kit between reading the state and deciding. |
| The placeholders of status lists keep `status_list` and `used_indices` loose in the model; the registered schemas are strict, and the check of the scenario data resolves the placeholders first (`PLACEHOLDER_FIELDS`). | `conformance.rs`, `schemas.json` | A scenario with 5734 indices written out is not readable. | Placeholders that the scenario data check knows. |
| A second client of the database observes the offer's subject; the ID of its last event is read with `Store::read` newest first. | `facade.rs`, `flows.rs` (`offer_with_credentials`) | The store neither observes one subject nor returns the revision of a loaded state. | `Store::load` with its revision, and an observation of a subject from a revision. |
| The failures of an observation and of a read are `StoreFailure::Unexpected` or `Unavailable`, as the kit's `Transient` cannot be built outside it. | `flows.rs` | | A public constructor of `Transient`. |

### What is verified

| Test | Verified |
| --- | --- |
| `bc-issuance` conformance (no database) | The 68 aggregate scenarios of the five aggregates against the deciders, the 31 read-model scenarios of their read models (one held back) against the projections and the states, event types and commands against the model, `schemas.json` and the registered schemas equal to the model's, the scenario data against both, each error variant but `TooLarge` named by one invariant (the descriptions of the aggregates name `TooLarge`), coverage of the five aggregates, the entries with scenarios of `BEHAVIOUR-CHANGES.md`. |
| `agent_issuance` conformance | The same scenarios against `agent_issuance`, with the known differences of S-B-1 to S-B-11 and that list against the file; the server config's scenarios with the payloads of before. |
| Unit tests of `bc-issuance` | Golden segments; every string a subject; the measured size thresholds. |
| Database tests (EventSourcingDB 1.3.0 binary), `eventsourcingdb_tests.rs` | Per aggregate the happy path with subject, type and source of the events written, and no nonce or offer ID in a subject; every refusal that depends on the state, writing nothing; two redemptions of one nonce redeem it once (held at the decision point); a public offer created twice at once is created once; two index allocations on one list, both written after a retry; two allocations on a list with room for one take two lists, and the list stays at 70%; a full list leads to a new list; the index and the nonce from the randomness of the services; status updates of indices in use only, the token of the list; the start initializing once and writing nothing on a second start; configurations written only when they change; size refusals at the measured thresholds; a second start on the same database seeing the state and rebuilding the lists; no nonce or offer ID in a log line of the crate, of `eventsourcingdb` or of `architecturekit`, a refusal logged once; no wait while the projections have stopped. Behind `docker-tests`: the context on a database in a container. |

| `bc-issuance` conformance, part 2 | The 62 scenarios of `credential` (three features, with the test subject, without DID, with unavailable keys) and `offer` (by value and by reference, wallets on mock servers, holders of the test subject's keys) against the deciders; the signed credentials verified with the issuer's key, claim for claim and header for header, with the time of a clock standing at a whole second; the 17 read-model scenarios of `credentials` and `offers` and `list-public-offer-with-issuances`. |
| `agent_issuance` conformance, part 2 | The same scenarios, with the known difference S-B-12. |
| Differential tests of failing external calls | The scenarios `send-offer-to-wallet-refusing-it` (`404`), `send-offer-to-unreachable-wallet`, `sign-credential-without-issuer-did` and the feature `credential-with-unavailable-issuer-key` run against both crates with the same fakes and expect the same refusal; the facade's delivery is tested against the same wallets (`an_offer_sent_to_a_wallet_is_recorded_only_if_the_wallet_takes_it`). |
| Database tests of the flows (`flows_tests.rs`) | Each use case of `src/flows.rs` once through, with the steps of the tables above: an offer created once per ID and answered unchanged, also for two creations at once (held at the decision point); refusals before anything is written; the credential endpoint signing and answering, refusing a redeemed nonce, a refused proof having used its nonce only, the retry with a new nonce on the same entry, the wait for credentials added after the request (D2) and the end of the wait; a public offer signed on a new entry per request, `amountIssued`; the status on the list first; notifications; deliveries; the batch and its verify run; the reissuance in its order; no offer ID, code, nonce, token, claim, signed credential or email in a log line, one line per refusal; an offer too large. |

Not verified: several instances on one database beyond the conflicts above; a database restart while the projections
run; an unknown outcome of a write; a failure of the store between two steps of a flow (no fake store: the tables
above are by reading for those); the container path (no Docker where this was written); the token signed by
`InstanceSigner` through the facade (the conformance test signs through it, the database tests with `PlainSigner`).

A database restart while the projections run has been verified since: the tests
`the_read_models_follow_again_after_the_database_was_stopped_and_started_again` (`bc-library`) and
`the_application_follows_again_after_its_eventsourcingdb_was_stopped_and_started_again`
(`agent_application/tests/eventsourcingdb.rs`) stop the database and start it again on its data under a running
context and a running application. The read models, the reaction of issuance among them, follow again without a new
start. Both run only with `EVENTSOURCINGDB_BINARY`.

### Not done in step 2

Done in part 3, the cut-over (section 9):

- Part 3: the routes and the start of the application on the facade, the reaction to template events (D7), the
  authorization context's port `Offers` over `Issuance::public_offer` and `Issuance::offer_of_pre_authorized_code`
  (D9), the bridge of integration events (D8), the retired aggregate types (D11), the migration guide for credentials
  in the field (D10), the error responses of the routes (the errors of the facade carry what they need:
  `IssueError`, `CredentialEndpointError`, `NotificationEndpointError`, `message_with_detail`), the OpenAPI schemas of
  the types that move (`utoipa` is no dependency of `bc-issuance` yet), and the removal of `agent_issuance`.

### Kept as it was

The findings of section 3 that are design questions are kept: the status 3 (`update-index-to-status-three`), what
the Status List Token carries and that it is signed on every request, the random values drawn again on every change,
the formats derived from templates, what the metadata advertise and the type metadata, the configuration added before
the initialization with the defaults of the library, the `vct` not moved with the issuer URL, the reissuances any
number per credential, the public offer created again after deletion. Of part 2: one credential handed out per
response (`create-credential-response-of-two-credentials`), `create-credential-offer` again (`create-offer-again`),
the holder a public offer records (`verify-credential-request-of-another-holder-for-public-offer`), the formats and
claims of signed credentials, a credential created again (`create-unsigned-credential-again`; the routes generate a new
UUID), duplicate notifications (`add-notification-again`), the nonce redeemed before the proof is verified, a
credential the API client signed that a public offer cannot sign again, the email a subscriber sends, the offer sent
to `credential_offer` of the wallet's URL.

### TODOs

Copied with code that moves at the cut-over, unchanged: the TODO on versioning the `vct` (`server_config.rs`), the
TODO to move the authorization server metadata to the authorization context (`facade.rs`), the two TODOs of the type
metadata (`queries.rs`); of part 2, every TODO of the signing and building of credentials (`credential.rs`), of the
error of unsupported formats (`error.rs`), of sending offers and of strong typing of signed credentials (`offer.rs`),
and of the access token claims and checks (`access_token.rs`). They stand in `agent_issuance` and `agent_api_http`
too until the cut-over removes those. The TODO of the credential endpoint to replace its polling by a channel
(`agent_api_http`, `credential.rs`) is made outdated by D2; the three TODOs "provide full type" of the offer view's
OpenAPI schema move with the routes in part 3. Not copied, until the review of the cut-over put them back (section 9,
"TODOs"): "rename to `DataCredentialCreated`?" (credential events), "add proper errors within NonceError" (nonce
aggregate), "refactor test" (offer aggregate tests).

### The questions of the former section 8, answered

Section 8 of step 1 listed the reads of read models that become consistency questions on EventSourcingDB:

| Question | Answer |
| --- | --- |
| The credential endpoint polls the `offers` read model, reads the holder from it, decides how to sign from the `credentials` read model, reads the response back. | It waits on the offer's subject (D2), takes the holder from the event it wrote, decides from the states of the credentials, answers from the response it wrote. |
| The nonce is checked on the `nonces` read model before `redeem-nonce`. | The decider checks it (D1, S-B-1). |
| The index allocation chooses a list from the view of all lists and an index from the list's view, and retries. | A list from the read model, the index from the list's state, the limit in the decider (D3, S-B-8). |
| `POST /v0/offers` and `POST /v0/credentials` create an offer only if the `offers` read model has none; `create-public-offer` requires the offer there. | On the offer's subject: `only_if_new` on the state read, a conflict answered as an existing offer; `create-public-offer` loads the offer's state (D1). |
| `PATCH /v0/credentials/<id>` sends the entry it reads from the `credentials` read model. | The entry of the credential's state; the list first, then the credential (S-B-13). |
| The start decides from the `server-configs` read model; the template reaction skips commands that change nothing. | From the state (`prepare_server_config`); the deciders write nothing for no change (D1, D7, S-B-10, S-B-11). |
| The reissuance service and the creation of credentials read the credential, the server config and the template from read models. | The states of the credential and the server config; the template through the port `Templates`. |
| The notification endpoint finds the credential of a notification ID in the view of all credentials. | The `credentials` read model, by something that is not the subject (D1); the decider refuses a credential never created (S-B-12). |
| The authorization context reads the views of all offers and of public offers. | The public offer from its state (`Issuance::public_offer`); the offer of a pre-authorized code from the `offers` read model (`Issuance::offer_of_pre_authorized_code`); the port over them in part 3 (D9). |

## 9. Cut-over

Step 3 of `model/MIGRATION.md`: the routes of `agent_api_http::v0::issuance` call `bc_issuance::facade::Issuance`
through `IssuanceState` (`agent_api_http/src/v0/issuance/state.rs`); the application starts the context on
EventSourcingDB, prepares its server config, starts the reaction to template events (`bc_issuance::template_reaction`,
through `LibraryTasks`) and the bridge of its integration events (`agent_application/src/issuance.rs`), and adds their
projections to `/readyz`; the authorization context reads the offers through its port `Offers`, implemented by
`issuance-authorization` over the facade; `agent_issuance` (aggregates, commands, events, views, services, state,
integration events and its conformance tests) is deleted. The last commit with both implementations is `cc231e69`; the
`beta` branch is the reference for the behaviour before. What a wallet, client, operator or subscriber observes
differently is in `BEHAVIOUR-CHANGES.md`, section "Cut-over" (S-B-25 to S-B-31).

### Decisions

D1 to D11 are those of the brief of the team; how part 3 settled the ones it was left is in the table, with the others
taken while cutting over.

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Were the answers of the routes kept? | Yes: before any route changed, `agent_api_http/src/v0/issuance/protocol_responses.rs` pinned against `agent_issuance` the status, the headers a client reads (`Content-Type`, `Cache-Control`, `WWW-Authenticate`, `Content-Encoding`) and the bodies of the credential offer route, the nonce endpoint, the credential endpoint (missing, invalid token, wrong media type, malformed and invalid request, unknown nonce, unknown configuration, invalid proof, success, redeemed nonce, another holder, an offer without credentials), the notification endpoint, the metadata routes, `/vct` and the status list token, and the problem types of the `/v0` refusals a client can bring about; only the part that sets up the contexts changed at the cut-over, and every assertion passes unchanged. | Pin only the protocol routes | The `/v0` problem types are part of what API clients read. |
| How do the errors of the facade map to HTTP? | `agent_api_http/src/v0/issuance/error.rs` maps `IssueError`, its `InvalidRequest`, `TemplateIssuanceError` and the refusals of each aggregate to the status, problem type, title and detail `agent_issuance`'s routes answered, the detail from `message_with_detail`; the routes that answered a missing resource differently (`POST /v0/reissue-credential`: `issuance#original-credential-not-found`, `issuance#no-credential-configuration-found` titled "Credential Configuration Not Found") map `NotFound` and `NoCredentialConfiguration` themselves. New refusals: `TooLarge` is `413` with a problem type per aggregate (S-B-28); a lost race at a protocol route `503` (S-B-27); a notification too large `invalid_notification_request` (S-B-29). | One mapping for all routes | The pins: the answers are those of before. |
| Where do the types of the routes go? | `IssuanceState` and the request and response types of the routes stay in `agent_api_http`; the types the routes answer as they are (`Credential`, `Offer`, `ReissuanceItem` as `Reissuance`, `Data`, `Status`, `CredentialStatus`, `CredentialExpiry`, `DeliveryOptions`, `SchemaViolation`) derive `utoipa::ToSchema` in `bc-issuance` with the attributes of `agent_issuance` (`openapi.rs` holds its hand-written schemas); the three TODOs "provide full type" moved with the fields of `Offer`. Their doc comments became plain comments, since `utoipa` would put them into the schemas as descriptions. | Response types of their own in `agent_api_http` | The OpenAPI documents stay unchanged (they are, after regeneration), without a second copy of each type. |
| How is the template reaction moved (D7)? | `bc_issuance::template_reaction::TemplateReaction`, the reaction of `agent_issuance` over the facade, and `credential_configurations.rs`, the derivation of configurations from templates, moved unchanged with its unit tests; the reaction sends `update-credential-configuration` and `remove-credential-configuration` for every template event and at every start, and reads no read model: the deciders write nothing for what the server config has (S-B-11). It needs no stored position: what it converges to depends only on the templates, so reacting to an event again, on another instance or after a restart, writes nothing. A reaction with an effect beyond the server config, such as sending a message, would need one. Template routes wait for its progress as before. | A position kept in EventSourcingDB, once per event | D7. |
| Do the template routes answer once the metadata show the change? | Yes: every change of the server config waits, up to 5 seconds and not while the projection has stopped, for the `server-configs` read model to show it, so the reaction reports its progress only once the metadata routes of this instance show the change, as with `cqrs-es` (S-B-23). | The tests wait for the read model | The routes of `agent_issuance` showed the change at once; a client that publishes a template and reads the metadata next would otherwise see the metadata of before. |
| Does a new status list wait for its read model? | Yes: the index allocation waits for the `status-lists` read model to show a list it created, so that the next allocation takes it rather than creating another. | No wait | Without it, allocations in a row created a list each (found by the database test `the_first_allocation_creates_a_list_and_later_ones_take_it`, which raced). |
| How do the integration events reach the event bus (D8)? | `IssuanceTasks` in the application, marked as a bridge to go away with the event bus: three projections of ArchitectureKit (`Issuance::start_projection_of`), one per tree of offers, credentials and reissuances, number the events of each subject from the first (`bc_issuance::integration_events::IntegrationEvents`) and publish those after the revision the read model of the tree had when the context started. The types, payloads, subjects and IDs were pinned before the change (`the_application_publishes_the_issuance_integration_events`) and are unchanged but for the caller (S-B-26). The event projectors only document them (`EventProjector::documented`). The cut-over of event publishing removed the bridge (`model/event-publishing/FINDINGS.md`, section 10); `Issuance::start_projection_of`, `Issuance::revision_of`, `IntegrationEvents`, `cloud_event`, the constants `OFFER`, `CREDENTIAL`, `REISSUANCE` and `WithIntegrationEvent::AGGREGATE_TYPE` and `aggregate_id`, which only it used, were removed after the removal of the previous foundation (`model/FINDINGS.md`, section 8). | One projection over the whole tree of the context | Typed events per tree; the revision of each read model is the start of its bridge. |
| What becomes of the start? | `issuance::start_issuance` starts the context with the timeout of `eventsourcingdb.start_timeout_ms`, prepares the server config (`prepare_server_config`) and fails with an error naming the cause; the issuance context starts before the authorization context, which reads its offers, and reads the templates through a `LibraryState` of the library context, which now starts before it; that state allows every read, and the use cases ask `library.templates.get` of the checker of the issuance routes before they read (since the review of the cut-over, "Authorization questions per use case"). | Keep the start of `agent_issuance` | D1. |
| Are the events of `agent_issuance` carried over (D10)? | No; the verification of persisted events accepts `server_config`, `credential`, `reissuance`, `offer`, `public_offer`, `nonce` and `status_list` unread (D11; no test: since the removal of the event store UniCore neither opens nor checks it, and the check went with its tests (`model/BEHAVIOUR-CHANGES.md`, B-36)). What that means for credentials in the field is S-B-25 and the migration guide: their status lists answer `404`. | An import | Decision of the team. |
| How do the tests of the routes run the context? | `agent_api_http/src/v0/issuance/test_utils.rs`: `TestIssuance` starts the context on a database of the test's own; the templates it reads are those of the library context the test starts after it (`LateTemplates`), with or without the reaction (`TestLibrary::with_issuance`, `TestLibrary::serving`); the databases live as long as the context, so a router of the test keeps them. A test that reads a read model after a use case that waits for none waits with `Issuance::wait_for_read_models` (test builds only) or reads the state. | Keep the database handles in every test | Many tests return only a router. |
| What is kept of the `nonces` read model? | The read model and `get-nonce` stay in the model, answered from the state of the nonce's subject; no projection keeps it. | Remove them from the model, as section 8 planned | `esdm lint` warns about an event without consumer (`esdm/modeling/event-without-consumer`) for the nonce events without it. |

### Workarounds and findings

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The bridge reads every event of offers, credentials and reissuances from the first at every start. | `agent_application/src/issuance.rs` | The IDs of the integration events need the sequence of each subject. | A position of the bridge kept in EventSourcingDB, or the event bus served from EventSourcingDB (step 8). |
| An event written but not yet bridged when a process stops is published by no instance; with several instances each publishes every event (S-B-26). | `agent_application/src/issuance.rs` | As for the other bridges. | As above. |
| `Issuance::record_public_offer_unchecked`, behind the feature `test_utils`, makes an offer a public offer without the checks of `create_public_offer`. | `facade.rs` | Tests of the token and credential endpoints made public offers of templates with claims that are no constants by sending the command directly. | Tests on a template of constants. |
| A backend of a test that answers an integration event with a request to the routes runs on the test's runtime. | `agent_api_http/src/v0/issuance/credential_issuer/credential.rs` | The test of `agent_issuance` sent the request inside the matcher of the mock server with `block_on`, which, with database clients, never finished. | None needed. |
| A database written by an earlier commit of this branch refuses to start, since registered schemas changed (section 8). No release wrote one. | | | Nothing to build. |
| `CONTEXT.md` named `agent_issuance` and its aggregates `Offer` and `Credential` (finding of section 3). | `CONTEXT.md` | The crate moved. | Done: it names `bc-issuance` and its seven aggregates. |

### Authorization questions per use case

Since the review of the cut-over, the use cases ask the checker what the routes and services of `agent_issuance` asked
(at `c81dbc5e`): the same operations, for the same caller, with the same IDs, in the same order among the other
refusals. "Routes" is the checker of the state the routes serve with, which a deployment may replace; "allow-all" a
checker that allows every request. The routes of `agent_issuance` passed their state to the steps they took within the
request (`signing_at_creation::sign_at_creation`, `index_allocation::status_list_with_room` and `add_index`), so these
asked the checker of the routes; the start (`state::initialize`) and the reaction to template events
(`CredentialConfigurationProjection`) held the state `agent_application::state()` had built, with a checker that allows
every request, and a deployment replaces the checker only in the states of the routes. `library.templates.get` went to
the checker of the library routes (`Extension<LibraryState>`); since the review it goes to the checker of the issuance
routes, which a deployment replaces along with the other checkers of the routes. Callers: A the caller of the request,
I `Caller::Internal`, P `Caller::Anonymous`.

| Use case | Before (`agent_issuance`), in order | Now (`bc-issuance`) |
| --- | --- | --- |
| `POST /v0/credentials` | Routes: A `library.templates.get` (template); A `issuance.configurations.get` (`SERVER-CONFIG-001`); A `issuance.credentials.unsigned.create` or `.signed.create` (credential); signing at creation: I `issuance.status_lists.create` (new list, when none has room), I `issuance.status_lists.indices.add` (list), I `issuance.credentials.sign` (credential); A `issuance.offers.get` (offer); A `issuance.offers.create` (offer, only when it does not exist); A `issuance.offers.credentials.add` (offer); reads of the answer: I `issuance.offers.get` (offer), I `issuance.credentials.get` (credential). | The same, without the two reads of the answer (S-B-32). |
| `POST /v0/verify-credentials-batch`, `POST /v0/create-credentials-batch` | Routes: A `library.templates.get`; A `issuance.configurations.get`; per valid row A `issuance.credentials.unsigned.create`, A `issuance.offers.create`, A `issuance.offers.credentials.add`, with an email A `issuance.offers.send`. The creation then, per row: A `issuance.credentials.unsigned.create`; signing at creation as above (I); A `issuance.offers.create`; A `issuance.offers.credentials.add`; the read of the answer I `issuance.offers.get`; with an email A `issuance.offers.send`. | The same, without the read of the answer per row (S-B-32). |
| `POST /v0/offers` | Routes: A `library.templates.get` per template; A `issuance.offers.get`; A `issuance.offers.create` only for an offer that does not exist; A `issuance.offers.get` (the answer). | The same. |
| `POST /v0/reissue-credential` | Routes: A `issuance.credentials.get` (original); A `issuance.configurations.get`; A `library.templates.get`; A `issuance.credential_reissuances.create`; A `issuance.credentials.unsigned.create`; signing at creation as above (I); A `issuance.offers.create`; A `issuance.offers.credentials.add`; A `issuance.offers.get` (the answer). | The same. |
| `PATCH /v0/credentials/<id>` | Routes: A `issuance.credentials.get`; A `issuance.credentials.status.update` (before a credential without entry is refused); I `issuance.status_lists.indices.update` (list). | The same. |
| `POST /v0/create-public-offer` | Routes: A `issuance.offers.get`; A `library.templates.get` (a refusal answered `404`, as a missing template); A `issuance.public_offers.create` (`public_offer:<offer ID>`). | The same. |
| `GET /v0/get-all-public-offers` | Routes: A `issuance.public_offers.list`; A `issuance.offers.get` per listed offer, newest first. | The same. |
| Gets, lists, deliveries, changes of public offers | Routes: A the one question of the route. | The same. |
| `POST /openid4vci/credential` | Nonce, verification, signing and response: no question or allow-all P. Index allocation, routes: I `issuance.status_lists.create` once per request when no list has room for all new entries, I `issuance.status_lists.indices.add` per new entry. | Allow-all P for nonce, verification, signing and response; the index allocation of each new entry asks the routes as I: `issuance.status_lists.create` when no list has room, `issuance.status_lists.indices.add` (entries of one response can be on different lists, S-B-35). |
| `POST /openid4vci/nonce`, `POST /openid4vci/notification` | Allow-all P. | The same. |
| Credential offer, metadata, `/vct`, status list token, the port `Offers` of the authorization context | No question. | The same. |
| Start, reaction to template events | Allow-all I: the server config operations. | The same (`Access::internal`). |

Tests: `asks_the_checker_as_the_routes_did` (the questions of each use case in order),
`a_caller_who_may_not_read_the_template_is_refused_as_before`, `a_caller_who_may_not_read_the_offer_is_refused_as_before`,
`the_creation_of_an_offer_is_asked_only_for_a_new_offer`, `a_status_update_is_authorized_before_a_missing_entry_is_refused`,
`a_refused_index_allocation_fails_the_request_as_before` (`flows_tests.rs`); the statuses in
`issue_errors_successfully_convert_to_problem_details`. What remains different: the reads of the answer (S-B-32), and
the index allocation of the credential endpoint per entry rather than per request.

### Ported tests

The tests of `agent_issuance` that the cut-over deleted (counted by their test attributes, cases of `rstest` once), and
those of other crates that used it. Each is (a) covered by a scenario of the model or a test of `bc-issuance`, (b)
ported, or (c) no longer applicable.

| Group of tests | Tests | (a) | (b) | (c) | Covered by, ported to, or why not applicable |
| --- | --- | --- | --- | --- | --- |
| `application/credential_configuration_projection.rs` | 28 | 0 | 28 | 0 | moved with the code to `credential_configurations.rs`, unchanged |
| `tests/credential_configuration_projection.rs` | 22 | 0 | 20 | 2 | `template_reaction_tests.rs`, on a database; the archiving right after a publish without a view; a later start checked to write nothing instead of to send no command; (c) the two that repaired a view of the server config (`..._repairs_a_server_config_view_that_lacks_it`, `..._repairs_metadata_replaced_by_a_late_initialization`): the reaction reads no read model, and a second initialization is refused (S-B-10) |
| `application/nonce_validation_service.rs` | 8 | 8 | 0 | 0 | `nonces_of` and the decider of `redeem-nonce`: scenarios `redeem-nonce`, `redeem-nonce-again`, `redeem-unknown-nonce`, `redeem-other-nonce`; `the_credential_endpoint_refuses_an_unknown_nonce_and_a_foreign_token_before_writing`; the pins of `invalid_nonce` |
| `application/template_issuance.rs` | 3 | 0 | 3 | 0 | `templates.rs` (`schema_referring_to_another_document_validates_nothing`, run 2) |
| `conformance/*` | 29 | 0 | 0 | 29 | compared `agent_issuance` with the model; `bc-issuance/src/conformance*.rs` run the same scenarios against `bc-issuance` |
| `credential/aggregate.rs` | 20 | 17 | 2 | 1 | (a) the scenarios of `credential` (creation, signing as `jwt_vc_json`, `vc+sd-jwt` and `dc+sd-jwt` with the matchers of signed credentials, signing again on the entry it has, status updates of the entry it has, the feature without issuer key); (b) `the_status_list_id_is_the_last_segment_of_the_status_list_url`, `a_credential_that_never_expires_is_never`; (c) `test_sign_credential_rejects_invalid_or_missing_jti_sources`: the `jti` is the URN of the credential's UUID (S-B-19) |
| `offer/aggregate.rs` | 14 | 13 | 1 | 0 | (a) the scenarios of `offer` and `the_credential_endpoint_waits_for_the_credentials_of_the_offer` (the just-in-time flow); (b) `the_did_of_a_did_url_drops_path_query_and_fragment` |
| `nonce/aggregate.rs` | 4 | 4 | 0 | 0 | the scenarios of `nonce` |
| `public_offer/aggregate.rs` | 24 | 24 | 0 | 0 | the scenarios of `public-offer` and the database tests of `public_offers` |
| `public_offer/views/mod.rs` | 6 | 6 | 0 | 0 | the read-model scenarios of `public-offers` |
| `server_config/aggregate.rs` | 20 | 20 | 0 | 0 | the scenarios of `server-config` |
| `tests/server_config_initialization.rs` | 4 | 1 | 3 | 0 | (a) `the_start_initializes_once_and_a_second_start_writes_nothing`; (b) the three that started on a server config differing from the configuration: `the_start_brings_a_server_config_that_differs_in_line_with_the_configuration` (public URL, display, binding methods and signing algorithms, each on a database of its own) and `the_start_moves_endpoints_of_another_url_to_the_configured_public_url`; the deciders behind them by the scenarios `update-issuer-url`, `update-issuer-display`, `update-signing-algorithms` and their `-unchanged` |
| `status_list/aggregate.rs` | 3 | 2 | 1 | 0 | (a) `an_index_is_added_once` by the scenario `add-used-index`, `an_index_outside_the_status_list_is_refused` by `add-index-beyond-the-list`; (b) `an_unused_index_skips_the_used_ones` (`status_list.rs`, on given draws; since the review of the cut-over) |
| `status_list/application/index_allocation.rs` | 2 | 2 | 0 | 0 | `the_first_allocation_creates_a_list_and_later_ones_take_it`, `an_index_in_use_is_updated_and_served_in_the_token` |
| `reissuance/aggregate.rs` | 1 | 1 | 0 | 0 | scenario `create-reissuance` |
| `reissuance/policy.rs` | 1 | 0 | 1 | 0 | `the_noop_reissuance_policy_allows_requests` (run 2) |
| `reissuance/service.rs` | 11 | 2 | 9 | 0 | (a) `a_reissuance_records_the_relation_then_the_credential_and_its_offer` (relation, credential, offer, signed at creation, a configuration of another format refused; `dc+sd-jwt`) and the route tests of `reissuance.rs`; (b) `a_vc_sd_jwt_credential_is_reissued_with_relation_credential_and_offer` (since the review of the cut-over), `a_reissuance_is_refused_before_writing_for_an_unknown_or_pending_original_or_a_payload_no_object`, `a_reissuance_checks_the_template_and_the_format_and_takes_the_expiry_of_the_template`, `a_refused_reissuance_record_leaves_no_credential_and_no_offer` |
| `integration_events.rs` | 5 | 0 | 5 | 0 | `bc_issuance::integration_events` tests, on the events of `bc-issuance`; caller metadata is gone (S-B-26) |
| `utils/generate_tx_code.rs` | 2 | 0 | 2 | 0 | `a_transaction_code_has_the_length_and_alphabet_of_its_constraints` |
| **`agent_issuance`, all** | **207** | **100** | **75** | **32** | |
| `agent_api_http` issuance routes (`credentials.rs`, `offers`, `public_offers.rs`, `reissuance.rs`, `credential_issuer/*`, `nonce`, `ietf_oauth_sd_jwt_vc.rs`, `error.rs`) | 95 | 0 | 95 | 0 | the same requests and assertions on the facade, a database per test; fixed values of the test build replaced by the values of the credential (S-B-19); the error mappings on the errors of `bc-issuance`; the two pure tests of the type metadata moved to `bc-issuance/src/queries.rs`; `test_create_batch_reports_what_a_failing_row_had_created`, which failed a command through a wrapped command handler, fails the row through the authorization checker, which refuses the addition of the credential to the offer as the second of three rows is written: the row answers `403` with the IDs of its credential and its offer, the offer holds no credential, the other rows are created; `test_create_batch_reports_the_offer_of_a_row_whose_email_fails` does the same for the sending of the offer |
| `agent_api_http` authorization tests that set up issuance (`authorize.rs`, `par.rs`, `token.rs`, `protocol_errors.rs`, `mod.rs`) | 32 | 0 | 32 | 0 | on the facade, the public offers of the token tests through `record_public_offer_unchecked` |
| `issuance-authorization` | 4 | 0 | 4 | 0 | on the facade, offers created through `create_offer` and public offers through `create_public_offer` |
| `agent_application` `integration_projector.rs` | 2 | 0 | 1 | 1 | `issuance_events_are_documented_and_not_projected_from_the_event_store`, which went with the event projectors at the cut-over of event publishing; `the_contexts_with_integration_events_are_listed_with_their_types` (`integration_events.rs`) checks the listing since; (c) the projection of an envelope with caller metadata |
| `agent_application` `event_verification.rs` | 1 | 0 | 1 | 0 | `retired_issuance_events_are_accepted_unread`; no test since the removal of the event store, with which the check went (`model/BEHAVIOUR-CHANGES.md`, B-36) |
| `agent_application` restart tests (`tests/common`) | 1 | 0 | 1 | 0 | the reissuance written through the facade, kept in EventSourcingDB |

Unrecorded differences found by the ported tests: none; the pins found one, the caller of the integration events
(S-B-26), and a test of `bc-issuance` raced (see "Does a new status list wait for its read model?").

New tests at the cut-over: the pins of `protocol_responses.rs` (four tests),
`the_application_publishes_the_issuance_integration_events`,
`the_bridge_publishes_the_events_after_its_start_numbered_per_offer`, `retired_issuance_events_are_accepted_unread`,
`issuance_events_are_documented_and_not_projected_from_the_event_store`, `endpoint_errors_successfully_convert_to_public_errors`,
`issue_errors_successfully_convert_to_problem_details`, and the ported tests above. Three of them are gone:
`the_bridge_publishes_the_events_after_its_start_numbered_per_offer` with the bridge and
`issuance_events_are_documented_and_not_projected_from_the_event_store` with the event projectors, at the cut-over of
event publishing (`model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-12, P-B-13), and
`retired_issuance_events_are_accepted_unread` with the check of the event store (`model/BEHAVIOUR-CHANGES.md`, B-36).

### TODOs

Moved with code, unchanged: the two TODOs of the credential endpoint ("replace this polling solution with a call to the
`TxChannelRegistry` ...", "this contains quite some domain logic and should actually be moved there"), with the comment
before the second, to the steps of `issue_credentials` in `bc-issuance/src/flows.rs` that now wait for the credentials
and allocate the index; the TODO on the display of the credential issuer metadata to `Issuance::credential_issuer_metadata`
(`facade.rs`); the three TODOs "provide full type" to the fields of `Offer` (`offer.rs`); the TODO of the problem types
of `error.rs` and the TODO "stronger types" of the reissuance request stay in `agent_api_http`. The TODOs of
`agent_issuance` that `bc-issuance` had copied in run 2 (section 8) are the only ones left of them. Made outdated by
this work, and removed after the migration with the reason in [`../RESOLVED-TODOS.md`](../RESOLVED-TODOS.md): the TODO
on polling (D2 waits on the subject, no polling is left), the TODO on the domain logic of the index allocation, and
"add proper errors within NonceError". Not solved: the TODO "Clearly indicate
which errors can occur in the API endpoints (ApiError) and which in the Public endpoints (PublicError)" stands where it
stood. None names a deleted file. Four TODOs the cut-over had left behind are back since the review of the cut-over,
unchanged, next to the code that took their place: "rename to `DataCredentialCreated`?" of the event of an unsigned
credential (`UnsignedCredentialCreated`, `credential.rs`), "add proper errors within NonceError" of the nonce aggregate
(the deciders of `nonce.rs`), "refactor test" of the offer test that needed a large stack (the scenarios of
`verify-credential-request`, `conformance_offer.rs`), and "This mirrors the `public_offer_aggregate_id()` ..." of the
adapter of the authorization context (`issuance-authorization`, `public_offer`). The second and the fourth may be
outdated: `NonceError` has variants of its own, and the adapter no longer builds an aggregate ID.

### What is verified

`cargo test --workspace` with the binary of EventSourcingDB 1.3.0; `cargo clippy` of the workspace, with and without
all targets and features; the OpenAPI documents regenerated, unchanged; `docs/integration-events.md` unchanged
(`integration_events_docs_are_up_to_date`); `esdm lint` prints nothing; the suite of `bc-issuance` and the issuance tests
of `agent_api_http` five times each, each new or changed database or route test ten times alone.

Not verified:

- the container path of the database tests, and the restart flow of the application with the event stores Postgres and
  MongoDB (Docker only, not available where this was written; CI runs them);
- several instances on one EventSourcingDB beyond the conflicts of section 8, and a reconnect of the bridge after
  EventSourcingDB went away;
- what a wallet in a flow at the moment of an update meets (S-B-25), and the credential endpoint for an access token of
  before, by reading.

### Review of the cut-over

Step 4 of `model/MIGRATION.md`: the findings of an independent review of the cut-over, each checked against the code
before it was acted on. What a client or operator observes differently is in `BEHAVIOUR-CHANGES.md`, section "Review of
the cut-over".

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which questions do the use cases ask the checker? | Those of before ("Authorization questions per use case" above), but for the reads of an answer after its write (S-B-32). | | The checker of a deployment answers what it answered before. |
| Does the sum of the credentials of an offer limit its response? | No: a response holds the last credential of the offer only (`measured_thresholds_of_a_response`); what fails at the credential endpoint is in section 8, "Event sizes". The review assumed the sum. | Refuse `add-credentials` by the sum of the claims | It would refuse offers that work. |
| What does a conflict of `POST /v0/credentials` on its offer mean? | A creation that loses is an offer that existed; `add-credentials` decides again, up to five times (S-B-33). | `503` | As `POST /v0/offers` decides it. |
| Which statuses and problem types do the routes document? | The OpenAPI documents name `413` at `POST /v0/credentials`, `POST /v0/offers`, both routes that send an offer, `POST /v0/create-public-offer` and `POST /v0/reissue-credential`, with the problem types each can answer, and `503` at the credential and notification endpoints; the batch routes answer the `413` of a row in its `status`. `docs/problem-details/issuance.md` has a section per problem type the routes answer, `issuance#unsupported-credential-status` among them, which had none before. `ServerConfigError::TooLarge` is `500` `unexpected#unexpected-error`, as `AlreadyInitialized`: no route changes the server config (the start and the reaction to template events log their failures), so `issuance#server-config-too-large` is no problem type of the routes. The section "Credential Reissuance Failed" is removed: `agent_issuance` answered `issuance#credential-reissuance-failed` only for a failure to parse the fixed time of its `test_utils` feature, which no production build had, and `bc-issuance` takes the time from its clock, so no route answers it, before or now. The status list token route only reads, so it answers no conflict. | A problem type of its own for the server config | Nothing answers it. |
| Were TODOs lost? | Four, put back unchanged next to the code that took their place (section 9, "TODOs"). | | Rule of `CLAUDE.md`. |
| How long does a use case wait for its read models? | One deadline per use case, passed to its steps: the index allocation, the creation of a status list, the reissuance record and signing at creation wait until the deadline of the use case they are a step of; the start's commands share one. The credential endpoint takes its deadline after its wait for the credentials of the offer (D2), which may last `external_server_response_timeout_ms`. `Issuance::allocate_index` and `Issuance::create_reissuance`, called on their own, take a deadline of their own. | A deadline per command | The module doc of the facade: one deadline for all commands of a use case. A deadline taken before the wait for credentials would leave nothing of it after a wait of 5 seconds or more. |
| What if two instances start at once? | An instance whose change of the server config conflicts loads it again and prepares once more, up to three times (`PREPARE_ATTEMPTS`); the deciders write nothing for what the other instance wrote (S-B-34, `two_instances_starting_at_once_both_start`, the second instance held at the decision point until both have read). Instances with a different configuration (a rolling update) each write theirs; the last one wins, as before. | Fail the start, as before | A restart would succeed; the start of several instances at once, as an orchestrator does, should not need one. |
| Does a template route wait for a reaction that has stopped? | No: `LibraryState` keeps the run of each reaction with its progress (`TemplateReactionRun`), and a route waits for a reaction only while its run has not stopped, as `read_your_writes` does for a read model (`a_stopped_template_reaction_is_not_waited_for`, `a_template_route_stops_waiting_for_a_reaction_that_stops`). | Wait until the deadline | A reaction that ended after a permanent error would make every template route answer 5 seconds late. |
| How is the wait of the credential endpoint for credentials tested? | Held at two points (`Services::observation_point`, a hook of the tests of the crate, as `decision_point`): after its load of the offer without credentials, where the credential added then is observed from the last event before the load (`the_credential_endpoint_waits_for_the_credentials_of_the_offer`), and between its read of the last event and its load (`the_credential_endpoint_takes_credentials_added_between_its_two_reads`). | Add the credential once `credential-request-verified` is stored | The endpoint could load after the credential was added, and the test passed without observing. |
| Records corrected by the review | The model's notification command names the `credentials` read model and `invalid_notification_id` without any credential (S-B-21); the table of ported tests counts `an_unused_index_skips_the_used_ones` as ported and the reissuance of a `vc+sd-jwt` credential as tested; S-B-31 says what `/readyz` answers, and its test checks the names; the allocation of an entry per credential is S-B-35. | | |
| What does a verifier conclude for credentials issued before the update? | Not recorded here: it is the verifier's policy. The migration guide says so, and that an operator who relies on revocations of before plans for it before updating (S-B-25). | | |
