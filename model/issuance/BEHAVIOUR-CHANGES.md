# Behaviour changes of `bc-issuance`

Where the issuance context on `bounded-contexts/bc-issuance` behaves differently from the context before, on
`agent_issuance` and `cqrs-es`, as a wallet, a client, an operator or another context would observe it. The decisions
behind them are in `FINDINGS.md`, section 8.

- **State:** cut over (step 3 of `model/MIGRATION.md`): the routes, the start of the application and the other
  contexts run on `bc-issuance`, and `agent_issuance` is deleted. Both implementations passed the model at `a9adeb9b`,
  `agent_issuance` with the known differences of the entries with scenarios below; the last commit with both is
  `cc231e69`. The `beta` branch is the reference for the behaviour before.
- **Scope:** the commands, events, read models and queries of the seven aggregates, the facade
  (`bc-issuance/src/facade.rs`, `src/flows.rs`) with its use cases, and, since the cut-over, the routes, the start, the
  bridge of the integration events (gone since the cut-over of event publishing,
  `model/event-publishing/BEHAVIOUR-CHANGES.md`, P-B-12) and the port of the authorization context (section
  "Cut-over").
- **Type of an entry:** "bug fix" where `bc-issuance` fixes a bug of `agent_issuance`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-issuance`.
- **What the model describes:** the behaviour of `bc-issuance`. Its aggregate and read-model scenarios pass against
  `bc-issuance`.
- **Kept in step by tests:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-issuance/src/conformance.rs`); until the cut-over, `agent_issuance` listed exactly those scenarios as known
  differences (`known_differences_are_documented`, deleted with the crate).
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

### S-B-3: A deleted public offer is not changed

- **Type:** bug fix
- **Before:** a deleted public offer is taken offline and online, and deleted again on every call (finding "A deleted
  public offer is taken offline and online, and deleted again"); the routes answer `204`.
- **After:** taking it offline or online, or deleting it, is refused with `PublicOfferError::NotFound`, which the routes
  answer `404`, as for a public offer never created. A deleted public offer is still created again.
- **Scenarios:** `take-deleted-public-offer-offline`, `take-deleted-public-offer-online`, `delete-deleted-public-offer`

### S-B-4: A command on a public offer names its offer

- **Type:** bug fix
- **Before:** the events record the `offer_id` of the command, which is not compared with the aggregate's; the routes
  derive the aggregate's ID from it, so the two agree.
- **After:** a command whose offer is not the one the public offer was created for is refused with
  `PublicOfferError::NotFound`. In production the subject is derived from the offer ID of the command, so it cannot
  happen; no client observes a difference.
- **Scenarios:** `take-public-offer-offline-under-other-offer-id`

### S-B-5: The list of public offers keeps deleted ones out

- **Type:** bug fix
- **Before:** `deleted` takes a public offer out of the view of all, and a later event puts an entry back with only
  what that event sets, which `GET /v0/get-all-public-offers` lists with an empty ID and template (finding
  "`deleted` takes a public offer out of the view of all").
- **After:** the read model keeps a deleted public offer as deleted, whatever event follows, and the list leaves it out.
  Since S-B-3 no such event follows but a new `created`.
- **Scenarios:** `list-deleted-public-offer-taken-offline`

### S-B-6: A status list is created once

- **Type:** bug fix
- **Before:** `create-status-list` for an existing list replaces it by an empty one with no index in use, so the
  credentials on it read as `VALID` and their indices can be given out again (finding "`create-status-list` is not
  checked to be new"). Only the index allocation creates lists, with a new UUID.
- **After:** it is refused with `StatusListError::AlreadyCreated`.
- **Scenarios:** `create-status-list-again`

### S-B-7: Only an index in use is updated

- **Type:** bug fix
- **Before:** `update-index` on an index not in use writes `index-updated`, whose list gives that index a random value
  all the same (finding "`update-index` does not check that the index is in use").
- **After:** it is refused with `StatusListError::IndexNotInUse`, after the checks of the list and of the status.
  `PATCH /v0/credentials/<id>` sends only the index of the credential, which is in use.
- **Scenarios:** `update-unused-index`

### S-B-8: The 70% limit of a status list is checked when an index is added

- **Type:** bug fix
- **Before:** the limit is checked only when the index allocation chooses a list from the view of all lists, so
  allocations at the same time can fill a list beyond 70%, up to every entry (finding "The 70% limit is checked when a
  list is chosen, not when an index is added").
- **After:** `add-index` refuses an index while 5734 entries are in use with `StatusListError::NoRoom`, on the state
  it reads with "state as read"; the index allocation then takes another list, or a new one
  (`model/issuance/FINDINGS.md`, section 8, D3). An allocation that took the list to 70% is unchanged
  (`add-index-up-to-the-limit`).
- **Scenarios:** `add-index-beyond-the-limit`

### S-B-9: Server config events carry what changed

- **Type:** choice (D4 of `model/issuance/FINDINGS.md`, section 8), for the size limit of EventSourcingDB
- **Before:** every event of the server config but the initialization carries the whole credential issuer metadata,
  and those that change configurations every configuration a second time, so an event passes 64 KiB at about 70
  templates, or 13 with claim descriptions (finding "Each configuration-changing event carries every configuration
  twice").
- **After:** `issuer-url-updated` carries the URL, `issuer-display-updated` the display,
  `cryptographic-binding-methods-updated` the binding methods, `signing-algorithms-updated` the signing algorithms and
  the credential signing algorithms the configurations get, `credential-configuration-updated` the one configuration
  with whether it is provisioned and its holder authorization, `credential-configuration-removed` its ID. The state
  derives the metadata, which advertise every configuration; what the metadata routes and `get-server-config` answer is
  unchanged. The size limit now applies to one configuration (finding section 8, "Event sizes"). No client reads the
  events; the event payloads of `agent_issuance` are listed in `agent_issuance/src/conformance/server_config_as_is.json`.
- **Scenarios:** `update-issuer-url`, `update-issuer-url-of-metadata-without-endpoints`, `update-issuer-display`, `remove-issuer-display`, `update-cryptographic-binding-methods`, `update-signing-algorithms`, `add-vc-sd-jwt-credential-configuration`, `add-jwt-vc-json-credential-configuration`, `add-dc-sd-jwt-credential-configuration`, `add-second-credential-configuration`, `replace-credential-configuration`, `replace-provisioned-credential-configuration-by-provisioned`, `provision-credential-configuration`, `add-credential-configuration-before-initialization`, `remove-credential-configuration`, `remove-provisioned-credential-configuration-as-provisioned`

### S-B-10: The server metadata are initialized once

- **Type:** bug fix
- **Before:** `initialize-server-metadata` sent again replaces the metadata and keeps the credential configurations,
  which the new metadata then do not advertise (finding "`initialize-server-metadata` is not checked to be new"); the
  start sends it only when the read model has no server config, so a read model behind the events at start could send
  it again.
- **After:** it is refused with `ServerConfigError::AlreadyInitialized`, and the start decides from the state of the
  server config. The metadata always advertise every configuration of the state, also one added before the
  initialization.
- **Scenarios:** `initialize-server-metadata-again`

### S-B-11: A server config command that changes nothing writes nothing

- **Type:** bug fix
- **Before:** every command of the server config writes its event, also one that changes nothing, and removing a
  configuration that is not there writes `credential-configuration-removed` (finding "Removing a configuration that is
  not there writes the event all the same"); the start and the reaction to template events read the read model first
  to leave out commands that change nothing.
- **After:** the deciders write nothing for a URL, display, binding methods or signing algorithms the server config
  has, a configuration equal to the one it has, or a configuration it does not have. The start sends its commands
  without reading a read model, and so can the reaction to template events (D7).
- **Scenarios:** `remove-unknown-credential-configuration`, `update-issuer-url-unchanged`, `update-issuer-display-unchanged`, `update-cryptographic-binding-methods-unchanged`, `update-signing-algorithms-unchanged`, `update-credential-configuration-unchanged`

### S-B-12: A notification is added only to a credential that was created

- **Type:** bug fix
- **Before:** the aggregate takes a notification for any credential, also one never created (finding "The aggregate
  takes every notification"); only the notification endpoint's lookup of the notification ID in the view of all
  credentials keeps a notification from naming no credential.
- **After:** `add-notification` is refused with `CredentialError::NotFound` for a credential never created, on the
  state of the credential's subject. The notification endpoint still finds the credential by its notification ID in
  the `credentials` read model first, so a wallet sees no difference. Duplicate notifications are kept, a design
  question.
- **Scenarios:** `add-notification-to-unknown-credential`

## Entries without scenarios

What the use cases of the facade do differently from the routes and services of `agent_issuance`, which no scenario of
the model shows. Each is tested by the database tests named (`bc-issuance/src/flows_tests.rs`), or by reading where
said.

| ID | Before (`agent_issuance`) | After (`bc-issuance`) | Where | Type |
| --- | --- | --- | --- | --- |
| S-B-13 | `PATCH /v0/credentials/<id>` reads the entry from the `credentials` read model, changes the credential's status, then the status list's; a failure of the second leaves the credential's status changed and the list as it was (finding "`PATCH /v0/credentials/<id>` changes the credential's status, then the status list's"). | The entry is read from the state of the credential; a status beyond two bits, a credential never created and one without entry are refused before anything is written; the list is written first, then the credential, so a failure between them leaves the status a verifier sees changed and the credential to be updated by a retry (`a_status_is_set_on_the_list_first_and_then_on_the_credential`, `a_status_of_a_credential_without_entry_or_beyond_two_bits_is_refused_before_writing`). | `flows.rs` (`update_credential_status`) | choice |
| S-B-14 | The credential endpoint polls the `offers` read model every 100 ms, up to `external_server_response_timeout_ms`, until the offer has credentials, and reads the holder, the credentials and the response from read models; any failure of redeeming the nonce, a failure of the event store included, is answered `invalid_nonce`. | It waits on the offer's subject in EventSourcingDB, from the event before the state it loaded, up to the same timeout (D2); it decides from the states of the offer, the public offer, the server config and each credential, and answers from the events it wrote. Only a refused nonce is `invalid_nonce`; a failure of the store is a failure of the store (`the_credential_endpoint_waits_for_the_credentials_of_the_offer`, `the_credential_endpoint_gives_up_on_an_offer_without_credentials`, `the_credential_endpoint_signs_and_answers_and_a_retry_with_a_new_nonce_keeps_the_entry`). What a retry meets after each step is in `FINDINGS.md`, section 8. | `flows.rs` (`issue_credentials`) | foundation (EventSourcingDB) |
| S-B-15 | `POST /v0/offers` and `POST /v0/credentials` create an offer only if the `offers` read model has none; two requests at once can both create it, the second replacing its pre-authorized code; `POST /v0/create-public-offer` requires the offer in the read model. | Decided on the offer's subject: `create-credential-offer` with `only_if_new` writes nothing for an offer that exists, on the state it reads; of two at once, one creates it and the other is answered the same credential offer string (`an_offer_created_twice_at_once_is_created_once_and_answered_to_both`, `an_offer_is_answered_unchanged_if_it_exists`); since the review of the cut-over the same at `POST /v0/credentials`, whose credential is added to the offer the other request created, and two credentials added to one offer at once are both added (S-B-33); the public offer loads the offer's state (`a_public_offer_needs_its_offer_and_an_eligible_template`). | `flows.rs`, `offer.rs` | bug fix |
| S-B-16 | `add-credentials` merges the templates of the offer and of the command through a set; with more than one, the order of `credential_configuration_ids` is not defined. | The templates not offered yet are offered after those of the offer, in their order. No scenario has two templates. | `offer.rs` | bug fix |
| S-B-17 | The messages of `InvalidCredentialPayloadError`, `BuildCredentialError`, `SigningError`, `SendCredentialOfferError` and `InvalidProofError` carry their detail, which the command handler logs at `debug` with `Command rejected`; `Sending credential offer` logs the offer ID. | The messages leave the detail out; the detail is a sensitive value on the one line `Command rejected` (`eventsourcingdb::execute_with_detail`), and `message_with_detail` gives the message of before for the routes. No log line carries an offer ID (`the_flows_log_no_secret_and_no_personal_data`). | `error.rs`, `offer.rs` | choice |
| S-B-18 | Credentials, notifications, offers and credential responses of any size are kept. | An event of more than 64 KiB is refused with `CredentialError::TooLarge` or `OfferError::TooLarge` before anything is written: claims of a `jwt_vc_json` credential up to about 64,098 characters, a signed credential up to 64,635, a notification description up to 64,675, an offer ID up to 32,106, a credential in a response up to 64,677 with an offer ID of a UUID (`FINDINGS.md`, section 8, "Event sizes"; `an_offer_too_large_to_be_kept_is_refused`, `measured_thresholds_of_a_response`). Claims of more than about 48 KiB are created but their signed credential is too large, so the credential endpoint fails for them. A response holds one credential, the last of the offer, so several credentials of an offer do not add up; it holds the offer ID too, so a signed credential that fits `signed` does not fit the response of an offer with a long ID, nor does a credential the API client signed of 64,678 to 64,690 characters: these are created and fail at the credential endpoint, which writes the redemption, the verification and the signing again on every request (`FINDINGS.md`, section 8). | `credential.rs`, `offer.rs` | foundation (EventSourcingDB) |
| S-B-19 | Under the feature `test_utils`, which every build of the tests has, the notification ID is `notification_id`, the times of creation and signing are 2010-01-01, every W3C credential has the `id` `urn:uuid:123e4567-e89b-12d3-a456-426614174000` and the pre-authorized code is one random value per process. | The notification ID and the pre-authorized code are 32 random bytes of the services, the times those of their clock, the `id` that of the credential's UUID, in every build; tests inject fixed services. | `credential.rs`, `offer.rs` | choice |
| S-B-20 | The claims of a credential keep the order of the request, in `GET /v0/credentials/<id>` and in the signed credential. | EventSourcingDB keeps the members of objects in lexicographic order at every depth, so the claims come back so, and the credential is signed from them: the members of the payload, and the order of the digests and disclosures of an SD-JWT credential, are in lexicographic order (D6 of `FINDINGS.md`, section 8). The values are unchanged; the scenarios compare claims, not their order. By reading. | `credential.rs` | foundation (EventSourcingDB) |
| S-B-21 | The notification endpoint answers `500` while the view of all credentials does not exist, before any credential was created; of credentials with the same notification ID, it finds one in no defined order. | Without credentials it answers `invalid_notification_id`; of several with the same notification ID (which 32 random bytes make all but impossible), the first by its first event. | `flows.rs` (`notify`), `queries.rs` | bug fix |
| S-B-22 | Credentials and offers are events of the aggregate types `credential` and `offer`, by their ID. | On the subjects `/issuance/credential/<UUID>` and `/issuance/offer/<segment>`, the segment a hash of the offer ID; with the types `com.impierce.unicore.issuance.credential.<event>` and `com.impierce.unicore.issuance.offer.<event>`; the store registers their schemas. The routes generate UUIDs for credentials, so an ID of a credential that is no segment names none (`404`). | `lib.rs` (`subjects`), `schemas.json` | foundation (EventSourcingDB) |
| S-B-23 | The metadata routes read the view of the server config, which `cqrs-es` updated within the command. | They read the `server-configs` read model in memory, which follows the events of the server config by the time its projection takes. Since the cut-over, every change of the server config waits, up to 5 seconds, for the read model to show it, so a template route, which answers once the reaction to its event has changed the server config, answers once the metadata show the change, as before; another instance, whose read model follows by itself, can answer the metadata of before for that time. The decisions read the state. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
| S-B-24 | A command answered after its views were updated, which `cqrs-es` did within the command. | A use case of the routes waits once, with one deadline of 5 seconds, for the `credentials` and `offers` read models to show what it wrote, and not while a projection has stopped; it answers from the events it wrote, also when a read model does not catch up in time (`a_credential_is_created_and_offered_once_per_offer`). | `flows.rs` | foundation (ArchitectureKit) |

## Cut-over

What a wallet, client, operator or subscriber observes differently since the routes, the start and the other contexts
run on `bc-issuance` (`FINDINGS.md`, section 9). The answers of the protocol routes and the problem types of the
management routes were pinned against `agent_issuance` before the routes changed
(`agent_api_http/src/v0/issuance/protocol_responses.rs`) and pass unchanged; the integration events were pinned the
same way (`the_application_publishes_the_issuance_integration_events`) and changed only as S-B-26 says.

| ID | Before (`agent_issuance`) | After (`bc-issuance`) | Where | Type |
| --- | --- | --- | --- | --- |
| S-B-25 | Offers, credentials, status lists, nonces, public offers, reissuances and the server config were kept in the event store of `event_store` (PostgreSQL, MongoDB or memory) and read after an update. | They are kept in EventSourcingDB; the events of before are not carried over (D10). After the update the instance knows no offer, credential, status list, nonce, public offer or reissuance of before: an offer or public offer of before is unknown to `GET /openid4vci/credential-offer/<id>` (`404`) and to the token endpoint (`invalid_grant`); an access token handed out for one is accepted, but the credential endpoint finds no offer to verify the request against and answers `invalid_credential_request`; a nonce of before is `invalid_nonce`; `GET`, `PATCH /v0/credentials/<id>` and the lists know no credential of before (`404`, empty lists). **Credentials already issued** keep the URL of their status list in `credentialStatus` and `status`; `GET /ietf-oauth-token-status-list/<id>` answers `404` without body for every list of before, so a verifier cannot read the status of such a credential, and a status set before the update (a revocation, a suspension) is no longer served; the status of these credentials can no longer be changed through UniCore. The server config is built again at the first start from the configuration and the templates. The events of `agent_issuance` stay in the event store, unread; the verification of persisted events accepts them (D11). | `agent_application/src/issuance.rs`, `event_verification.rs` | choice (decision of the team) |
| S-B-26 | The integration events of offers, credentials and reissuances were projected from the event store by the event bus (`EventProjector::for_aggregate`), with the caller of the command (`callertype`, `callerid`); with MongoDB, the catch-up of server-sent events held them. | A bridge in the application (`IssuanceTasks`, three projections of ArchitectureKit on the trees of offers, credentials and reissuances) publishes them with the same types, payloads, subjects and IDs (`offer:<id>:<sequence>`, `credential:<id>:<sequence>`, `reissuance:<id>:<sequence>`, counted from the first event of the subject, so the same on every instance; pinned before the change), the time of the event and no caller, for the events after the start of the instance only. With several instances, every instance publishes every event, also those another instance wrote, to its own event bus. With MongoDB, the catch-up of server-sent events holds no issuance events. An event written but not yet bridged when the process stops is published by no instance. The event projectors only document them (`EventProjector::documented`). **Superseded** by the cut-over of event publishing (P-B-1, P-B-2, P-B-6, P-B-7): `IssuanceTasks`, the bridge, the event projectors and the event bus are gone. The integration event stream turns the stored events into the integration events; their `id` is the ID of the stored event, a decimal position, no longer `offer:<id>:<sequence>` and its siblings; the catch-up of server-sent events reads them from EventSourcingDB with every configuration, also those stored before the start of the instance. Test: `the_application_publishes_the_issuance_integration_events`, which reads them from the stream; the test of the bridge's numbering went with the bridge. | `agent_application/src/issuance.rs`, `integration_events.rs`, `bc-issuance/src/integration_events.rs` | foundation (EventSourcingDB) |
| S-B-27 | A failure of the event store at the protocol routes (credential, notification, status list token) was `500` without body, a lost race too. | A conflict of two writes is `503` `persistence#aggregate-conflict`, as the other routes answer it; any other failure of the store stays `500` without body. Test: `endpoint_errors_successfully_convert_to_public_errors`. | `agent_api_http/src/v0/issuance/error.rs` | foundation (EventSourcingDB) |
| S-B-28 | Credentials, offers, public offers and reissuances of any size were kept. | An event over 64 KiB is refused before anything is written (S-B-18): at the management routes with `413` and the problem types `issuance#credential-too-large`, `issuance#offer-too-large`, `issuance#public-offer-too-large`, `issuance#reissuance-too-large` (since the review of the cut-over in the OpenAPI documents and in `docs/problem-details/issuance.md`); at the credential endpoint, a signed credential or a credential response too large is `500` without body, as any failure to sign; claims of more than about 48 KiB are created with `201` and fail there, as do a credential of an offer with a long ID whose response does not fit and a credential the API client signed of 64,678 to 64,690 characters (`FINDINGS.md`, section 8, "Event sizes": what each request of a wallet writes before the `500`). Test: `credential_errors_successfully_convert_to_problem_details` and the other mappings of `error.rs`. | `agent_api_http/src/v0/issuance/error.rs` | foundation (EventSourcingDB) |
| S-B-29 | A notification with a description of any size was kept. | A notification whose event would exceed 64 KiB (an `event_description` of more than about 64,675 characters) is `400` `invalid_notification_request`. Test: `endpoint_errors_successfully_convert_to_public_errors`. | `agent_api_http/src/v0/issuance/error.rs` | foundation (EventSourcingDB) |
| S-B-30 | `GET /v0/list-all-credential-reissuances` listed the reissuances in no defined order (a `HashMap`). | In the order of their creation. Test: `a_reissuance_is_recorded_under_a_new_id_and_listed`. | `projections.rs`, `queries.rs` | bug fix |
| S-B-31 | The application initialized the server config with `agent_issuance::state::initialize`, which panicked on a failure, and `/readyz` showed no projection of issuance. | The start prepares the server config through the facade, before the authorization context starts, and fails with an error naming the cause; the application then starts the reaction to template events and the bridge, and waits for them, up to 30 seconds each, before it serves. `/readyz` answers `503` until the projections of issuance (`issuance-public-offers`, `issuance-reissuances`, `issuance-status-lists`, `issuance-credentials`, `issuance-offers`, `issuance-server-configs`), the reaction (`issuance-template-reaction`, as before) and the bridge (`event-bus-issuance-offer-bridge`, `-credential-`, `-reissuance-`) have caught up, and while one has stopped; it answers the status only, the names are those of their log lines. Test: `the_application_publishes_the_issuance_integration_events` checks that the supervisions `/readyz` asks watch these names (since the review of the cut-over; the bridges are gone since the cut-over of event publishing, P-B-12, and the test checks the others), and reads `/readyz`; `the_application_is_not_ready_while_the_runs_of_any_supervision_have_stopped` checks that `/readyz` watches the runs of every supervision of the application and answers `503` once those of any one have stopped. | `agent_application/src/lib.rs`, `issuance.rs` | foundation (ArchitectureKit) |

## Review of the cut-over

What the review of the cut-over (step 4 of `model/MIGRATION.md`) changed or recorded; each finding was checked against
the code before it was acted on (`FINDINGS.md`, section 9, "Review of the cut-over"). The new entries are S-B-32 to
S-B-35 and S-B-37; S-B-15, S-B-18, S-B-28 and S-B-31 are amended.

| ID | Before (`agent_issuance`) | After (`bc-issuance`) | Where | Type |
| --- | --- | --- | --- | --- |
| S-B-32 | `POST /v0/credentials` read its answer after the writes, through the query handlers, as `Caller::Internal`: the offer (`issuance.offers.get`) and the credential (`issuance.credentials.get`); `POST /v0/create-credentials-batch` read the offer of each row so (`issuance.offers.get`). | The answers are built from the events written, so these reads, and their questions to the checker, are gone; every other question of the routes is asked as before, in the same order (`FINDINGS.md`, section 9, "Authorization questions per use case"; test `asks_the_checker_as_the_routes_did`). | `flows.rs` | foundation (ArchitectureKit) |
| S-B-33 | `POST /v0/credentials` for an offer that two requests created at once: `cqrs-es` refused the second creation (`503` `persistence#aggregate-conflict`), its credential written and in no offer; two credentials added to one offer at once, the second refused so. | The creation that loses the race writes nothing and the request goes on as for an offer that existed; `add-credentials` decides again after a conflict, up to five times, so both credentials are in the offer (`an_offer_of_a_credential_created_twice_at_once_is_created_once`, `two_credentials_added_to_one_offer_at_once_are_both_added`). | `flows.rs` | bug fix |
| S-B-34 | Instances that started at the same time on one event store both sent their changes of the server config (`agent_issuance::state::initialize`); a conflict of the two failed the start of one, with a panic (S-B-31). | An instance whose change of the server config conflicts with another's at the start loads the server config again and prepares it once more, up to three times; both start (`two_instances_starting_at_once_both_start`). | `facade.rs` (`prepare_server_config`) | bug fix |
| S-B-35 | The credential endpoint counted the credentials of a response that needed a new status list entry and chose one list with room for all of them; the entries of one response were on one list. | Each credential takes its entry on its own (`allocate_index`), so the entries of one response can be on different lists: a wallet or verifier sees a `status_list` URL per credential, as before, which may differ between the credentials of one response. | `flows.rs` (`issue_credentials`) | choice |
| S-B-37 | `GET /openid4vci/credential-offer/<offer_id>` and `GET /ietf-oauth-token-status-list/<status_list_id>`, both public, each read one view. | The offer is read from the `offers` read model, and from its events only while the read model does not show it; whether a public offer is online is read from its events. The status list is read from its last event, which carries the whole list. Neither reads the history of an offer or a list, which grows with every issuance. A template added to an offer on one instance can be missing from the answer of another until its read model shows it. Tests: `an_offer_is_served_by_reference_without_reading_its_events`, `the_token_is_made_from_the_last_event_of_the_list_alone`. | `facade.rs` | foundation (ArchitectureKit) |

## Failures of the reaction to template events

| ID | Before (`bc-issuance` until then) | After | Where | Type |
| --- | --- | --- | --- | --- |
| S-B-36 | When the store did not make a change of the server config that the reaction to a template event asked for (a conflict with another write to the server config, a database that could not be reached), the reaction logged it at `warn` (`Failed to update credential configuration of a template`, or `remove`) and showed the event as handled. The resync at the start did the same. The configuration then stayed as it was until the template changed again or the instance started again. | Such a failure is a failure of the reaction at that event (`TemplateReactionError`), with the category of the store's failure, and the event is not shown as handled. After a failure that may pass (a conflict, a database that cannot be reached, a write whose outcome is unknown) the run of `issuance-template-reaction` reads again from that event, after the delays of the kit (1 second, doubling up to 60), and reacts to it again; the library context logs it at `warn` (`Library projection reconnects`). After any other failure the run ends: the supervision logs it at `error` and `/readyz` answers `503`, as for every projection. A resync that fails is done again with the event it failed at; one the database refuses because it accepts no further events is logged at `warn` (`Credential configurations do not follow the templates`), does not keep `/readyz` at `503`, and is done again before the next template event or at the next start. A template route that waits for the reaction answers after at most 5 seconds all the same (`Reaction to template events behind a command`). A command the decider refuses (a provisioned configuration under the ID of the template, an unsupported format, a server config too large) is logged at `warn` as before, and the event counts as handled. Tests: `test_a_reaction_whose_change_conflicts_fails_and_handles_the_event_again`, `test_the_run_of_the_reaction_applies_an_event_again_after_a_conflict`, `test_a_refused_change_is_no_failure_of_the_reaction`, `a_store_failure_has_the_category_the_run_of_the_reaction_acts_on`, `a_resync_the_database_refuses_is_done_and_still_owed`. | `template_reaction.rs`, `credential_configurations.rs` | bug fix |
