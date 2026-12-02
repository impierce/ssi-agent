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

## Entries to come

- With the cut-over (part 3 of step 2, step 3): the events of `agent_issuance` are not carried over (D10 of
  `FINDINGS.md`, section 8): offers, credentials, status lists, nonces, public offers and reissuances of before are
  unknown afterwards, and the status list URLs of credentials already issued name lists the instance no longer has;
  an entry of its own will say what the status list route answers for them and what a verifier sees.
- With the aggregates `credential` and `offer` (part 2): the wait of the credential endpoint for the credentials of an
  offer (D2) and what follows from D1 for offers and credentials.
