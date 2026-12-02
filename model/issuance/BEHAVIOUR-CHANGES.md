# Behaviour changes of `bc-issuance`

Where the issuance context on `bounded-contexts/bc-issuance` behaves differently from the context before, on
`agent_issuance` and `cqrs-es`, as a wallet, a client, an operator or another context would observe it. The decisions
behind them are in `FINDINGS.md`, section 8.

- **State:** step 2 of `model/MIGRATION.md` is done: `bc-issuance` holds all seven aggregates, their read models and
  every use case of the routes as a method of its facade. Both pass the model at `a9adeb9b`: `bc-issuance` as it is,
  `agent_issuance` with the known differences of the entries below (`known_differences` in
  `agent_issuance/src/conformance/known_differences.rs`). The application still runs `agent_issuance`; the cut-over
  follows.
- **Scope:** the commands, events, read models and queries of the seven aggregates, and the facade
  (`bc-issuance/src/facade.rs`, `src/flows.rs`) with its use cases. The routes, the start and the other contexts still
  run on `agent_issuance`, so a client observes the entries without scenarios only after the cut-over.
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
| S-B-15 | `POST /v0/offers` and `POST /v0/credentials` create an offer only if the `offers` read model has none; two requests at once can both create it, the second replacing its pre-authorized code; `POST /v0/create-public-offer` requires the offer in the read model. | Decided on the offer's subject: `create-credential-offer` with `only_if_new` writes nothing for an offer that exists, on the state it reads; of two at once, one creates it and the other is answered the same credential offer string (`an_offer_created_twice_at_once_is_created_once_and_answered_to_both`, `an_offer_is_answered_unchanged_if_it_exists`); the public offer loads the offer's state (`a_public_offer_needs_its_offer_and_an_eligible_template`). | `flows.rs`, `offer.rs` | bug fix |
| S-B-16 | `add-credentials` merges the templates of the offer and of the command through a set; with more than one, the order of `credential_configuration_ids` is not defined. | The templates not offered yet are offered after those of the offer, in their order. No scenario has two templates. | `offer.rs` | bug fix |
| S-B-17 | The messages of `InvalidCredentialPayloadError`, `BuildCredentialError`, `SigningError`, `SendCredentialOfferError` and `InvalidProofError` carry their detail, which the command handler logs at `debug` with `Command rejected`; `Sending credential offer` logs the offer ID. | The messages leave the detail out; the detail is a sensitive value on the one line `Command rejected` (`eventsourcingdb::execute_with_detail`), and `message_with_detail` gives the message of before for the routes. No log line carries an offer ID (`the_flows_log_no_secret_and_no_personal_data`). | `error.rs`, `offer.rs` | choice |
| S-B-18 | Credentials, notifications, offers and credential responses of any size are kept. | An event of more than 64 KiB is refused with `CredentialError::TooLarge` or `OfferError::TooLarge` before anything is written: claims of a `jwt_vc_json` credential up to about 64,098 characters, a signed credential up to 64,635, a notification description up to 64,675, an offer ID up to 32,106, a credential in a response up to 64,677 (`FINDINGS.md`, section 8, "Event sizes"; `an_offer_too_large_to_be_kept_is_refused`). Claims of more than about 48 KiB are created but their signed credential is too large, so the credential endpoint fails for them. | `credential.rs`, `offer.rs` | foundation (EventSourcingDB) |
| S-B-19 | Under the feature `test_utils`, which every build of the tests has, the notification ID is `notification_id`, the times of creation and signing are 2010-01-01, every W3C credential has the `id` `urn:uuid:123e4567-e89b-12d3-a456-426614174000` and the pre-authorized code is one random value per process. | The notification ID and the pre-authorized code are 32 random bytes of the services, the times those of their clock, the `id` that of the credential's UUID, in every build; tests inject fixed services. | `credential.rs`, `offer.rs` | choice |
| S-B-20 | The claims of a credential keep the order of the request, in `GET /v0/credentials/<id>` and in the signed credential. | EventSourcingDB keeps the members of objects in lexicographic order at every depth, so the claims come back so, and the credential is signed from them: the members of the payload, and the order of the digests and disclosures of an SD-JWT credential, are in lexicographic order (D6 of `FINDINGS.md`, section 8). The values are unchanged; the scenarios compare claims, not their order. By reading. | `credential.rs` | foundation (EventSourcingDB) |
| S-B-21 | The notification endpoint answers `500` while the view of all credentials does not exist, before any credential was created; of credentials with the same notification ID, it finds one in no defined order. | Without credentials it answers `invalid_notification_id`; of several with the same notification ID (which 32 random bytes make all but impossible), the first by its first event. | `flows.rs` (`notify`), `queries.rs` | bug fix |
| S-B-22 | Credentials and offers are events of the aggregate types `credential` and `offer`, by their ID. | On the subjects `/issuance/credential/<UUID>` and `/issuance/offer/<segment>`, the segment a hash of the offer ID; with the types `com.impierce.unicore.issuance.credential.<event>` and `com.impierce.unicore.issuance.offer.<event>`; the store registers their schemas. The routes generate UUIDs for credentials, so an ID of a credential that is no segment names none (`404`). | `lib.rs` (`subjects`), `schemas.json` | foundation (EventSourcingDB) |
| S-B-23 | The metadata routes read the view of the server config, which `cqrs-es` updated within the command. | They read the `server-configs` read model in memory, which follows the events of the server config by the time its projection takes; right after a change of the configurations, a route can answer the metadata of before. The decisions read the state. | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
| S-B-24 | A command answered after its views were updated, which `cqrs-es` did within the command. | A use case of the routes waits once, with one deadline of 5 seconds, for the `credentials` and `offers` read models to show what it wrote, and not while a projection has stopped; it answers from the events it wrote, also when a read model does not catch up in time (`a_credential_is_created_and_offered_once_per_offer`). | `flows.rs` | foundation (ArchitectureKit) |

## Entries to come

- With the cut-over (part 3 of step 2, step 3): the events of `agent_issuance` are not carried over (D10 of
  `FINDINGS.md`, section 8): offers, credentials, status lists, nonces, public offers and reissuances of before are
  unknown afterwards, and the status list URLs of credentials already issued name lists the instance no longer has;
  an entry of its own will say what the status list route answers for them and what a verifier sees.
