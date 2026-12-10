# Migrating the issuance context to EventSourcingDB

This guide is for operators, API clients and developers updating to the first release in which the issuance context,
the credential issuer of the instance (`/v0/credentials`, `/v0/offers`, the public offers and reissuances, the
OpenID4VCI routes, the metadata, `/vct` and the status lists), runs on [EventSourcingDB](https://www.eventsourcingdb.io).
It follows the releases that moved the holder, library, key management, identity, authorization and verification
contexts there; if you skipped them, read their guides in this directory first. With it, every context but event
publishing runs on EventSourcingDB; the event store (`event_store`) keeps only the event publishers.

There is no way back: the offers, credentials, status lists and reissuances recorded after the update are in
EventSourcingDB only, which an earlier release neither reads nor lists.

## 1. Run and configure EventSourcingDB

Nothing changes if the other contexts run on EventSourcingDB already: the issuance context uses the same
`eventsourcingdb` section and the same database. UniCore does not start without it (`Failed to start the issuance
context ...`). Its events count towards the 25,000 events of the evaluation licence: a credential created through
`POST /v0/credentials` with a new offer is about four events, a credential request six more (the nonce generated and
redeemed, the verified request, the status list entry, the signed credential, the response; the first one a status
list too), and every change of a template's configuration one.

## 2. What is not carried over

The events the context recorded before the update, in the aggregate types `offer`, `credential`, `status_list`,
`nonce`, `public_offer`, `reissuance` and `server_config` of the event store, are **not carried over**. They stay in the
event store, unread; the check of persisted events at start accepts them without reading them, until the release that
removes the event store, which no longer opens it
([Removing the previous event store](./Removing%20the%20previous%20event%20store.md)). After the update the instance
knows nothing it issued before:

- **Offers and public offers** of before are unknown: `GET /openid4vci/credential-offer/<id>` answers `404`, the token
  endpoint answers `invalid_grant` for their pre-authorized codes, and the credential endpoint answers
  `invalid_credential_request` for an access token handed out for one before the update. Create the offers again.
- **Nonces** of before are `invalid_nonce`; a wallet fetches a new one, as OpenID4VCI says.
- **Credentials** of before are unknown to `GET`, `PATCH /v0/credentials/<id>` (`404`), to the lists, to the
  notification endpoint (`invalid_notification_id`) and to `POST /v0/reissue-credential` (`404`).
- **Status lists** of before are unknown. **This affects credentials already issued**: they carry the URL of their
  status list (`credentialStatus`, `status`), and `GET /ietf-oauth-token-status-list/<id>` answers `404` without body
  for every list of before. A verifier can no longer read the status of such a credential: a status set before the
  update, a revocation or a suspension, is no longer served, and the status of these credentials can no longer be
  changed through UniCore. What a verifier concludes from a status list it cannot fetch is the verifier's policy. If you
  rely on revocations or suspensions of credentials issued before the update, plan for it before you update: issue
  them again, or keep the previous instance serving their status lists. If credentials in the field must stay
  revocable, issue them again after the update.
- **Reissuances** of before are no longer listed.
- **The server config** (the credential issuer metadata and the credential configurations) is built again at the first
  start, from the configuration and from the templates of the library context; the metadata a wallet reads are the same
  as before.

To keep the number of flows interrupted small, update when no wallet is in the middle of a credential request.

## 3. What changes for wallets and clients

The routes, their requests, their answers and their error responses are unchanged, but for these, listed with their
entries in `model/issuance/BEHAVIOUR-CHANGES.md`:

- A nonce is redeemed once, and only one that was generated; of two requests with one nonce, one is answered
  `invalid_nonce` (S-B-1, S-B-2).
- The credential endpoint waits for the credentials of an offer on the offer itself, no longer by polling every 100 ms,
  up to the same `external_server_response_timeout_ms` (S-B-14).
- A public offer that was deleted can no longer be taken offline or online or deleted again (`404`) (S-B-3).
- `GET /v0/list-all-credential-reissuances` lists in the order of creation (S-B-30); the list of public offers no longer
  shows deleted ones with empty IDs (S-B-5).
- `PATCH /v0/credentials/<id>` changes the status list first, then the credential; a status beyond the two bits, a
  credential without entry or never created is refused before anything is written (S-B-13).
- **Sizes:** a request whose event would exceed the 64 KiB of an EventSourcingDB event is refused with `413` and the
  problem types `issuance#credential-too-large`, `issuance#offer-too-large`, `issuance#public-offer-too-large` or
  `issuance#reissuance-too-large` (`docs/problem-details/issuance.md`); a notification with a description of more than about 64 KiB is `400`
  `invalid_notification_request` (S-B-18, S-B-28, S-B-29). **Claims of more than about 48 KiB** are created with `201`,
  but the credential signed from them does not fit an event, so the credential endpoint answers `500` when a wallet asks
  for it; the size of a signed credential is not known before it is signed, so the creation cannot refuse them. A
  credential response holds one credential, the last of the offer, as before, so an offer with several credentials is
  not limited by their sum; but it holds the offer ID too, so a signed credential close to the limit does not fit the
  response of an offer with a long ID, nor does a credential your backend signed of 64,678 to 64,690 characters: the
  credential endpoint answers `500`, and each request of the wallet writes the redemption of its nonce, the verified
  request and the signed credentials again. Keep offer IDs short (a UUID) when credentials are large.
- **Member order:** the claims of a credential come back with their members in lexicographic order, at every depth, in
  `GET /v0/credentials/<id>` and in the signed credential, whose payload, and the order of the disclosures and digests
  of an SD-JWT credential, follow it (S-B-20). Their values are unchanged. This is an open decision of the team, as for
  the template schemas of the library context (`model/library/BEHAVIOUR-CHANGES.md`, L-B-20).
- A lost race of two writes at the credential, notification or status list routes is `503`
  `persistence#aggregate-conflict`, no longer `500` (S-B-27).
- The integration events of offers, credentials and reissuances carry no `callerid` or `callertype` (S-B-26).
- The authorization checker of the routes is asked the questions it was asked before, in the same order, but for the
  reads of an answer after its write as `Caller::Internal` (`issuance.offers.get`, `issuance.credentials.get`), which
  are gone (S-B-32).
- In the builds of the tests only: the `id` of W3C credentials, the notification IDs, the times, the pre-authorized
  codes and the first status list are no longer fixed values (S-B-19).

## 4. What changes for operators

- `/readyz` answers `503` while a read model of the context (`issuance-public-offers`, `issuance-reissuances`,
  `issuance-status-lists`, `issuance-credentials`, `issuance-offers`, `issuance-server-configs`), the reaction to template
  events (`issuance-template-reaction`) or the bridge of its integration events (`event-bus-issuance-offer-bridge`,
  `event-bus-issuance-credential-bridge`, `event-bus-issuance-reissuance-bridge`) has not caught up or has stopped
  (S-B-31). The bridge is gone since the release that moved event publishing: `/readyz` then answers `503` while the
  integration event stream has not caught up or has stopped
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), section 5).
- The context logs `Issuance context runs on EventSourcingDB` at `info` at start. The log lines of its commands name an
  offer, nonce or public offer by the hashed segment of its subject, never by its ID; a refused command is logged once,
  on `Command rejected`, its detail only with `dev.log_sensitive_values` (S-B-17).
- The start prepares the server config before the authorization context starts, and fails with an error naming the
  cause instead of a panic (S-B-31). Instances that start at the same time on one database, also with a configuration
  that differs, as in a rolling update, all start: an instance whose change of the server config conflicts with
  another's prepares it again on the state the other wrote, up to three times (S-B-34).
- Each instance keeps the read models in memory, until it stops: every credential with its claims and signed credential,
  every offer with its codes, every public offer, reissuance and status list, and the server config. They are rebuilt
  from all events at start, so the start takes longer the more credentials were issued; the bridge reads the events of
  offers, credentials and reissuances a second time, and the application waits up to 30 seconds for it before it serves.
  Since the release that moved event publishing there is no bridge and no second read; the application waits up to
  30 seconds for the reaction to template events only.
- With several instances on one database, the lists and the metadata of another instance than the one that wrote can
  show the state of before until its read models have read the events (S-B-23, S-B-24). The decisions read the events
  of their subject and do not lag.
- The integration events reach the event bus through a bridge of each instance, which publishes the events written after
  its start: an event written but not yet bridged when a process stops is published by no instance, and with several
  instances on one database each publishes every event to its own event bus. With the event store MongoDB, they no
  longer come from its change stream, and the catch-up of server-sent events from MongoDB no longer includes them
  (S-B-26). Superseded by the release that moved event publishing: there is no bridge and no event bus, the `id` of
  an event is the position of its stored event, a decimal number, and the catch-up of server-sent events holds the
  issuance events with every configuration
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), sections 3 and 4).
- The configuration is unchanged; `external_server_response_timeout_ms` bounds the wait of the credential endpoint as
  before.

## 5. What changes for developers

- `agent_issuance` is removed. The context is `bounded-contexts/bc-issuance`, whose facade (`bc_issuance::facade::Issuance`)
  has one method per use case; the routes call it through `agent_api_http::v0::issuance::IssuanceState`.
- The authorization context reads the offers through its port `Offers`, implemented by `issuance-authorization` over the
  facade.
- The integration event types (`IssuanceIntegrationEvent`) moved to `bc_issuance::integration_events`, with the same
  types and payloads.
- `agent_application` no longer re-exports `SERVER_CONFIG_ID`; it is `bc_issuance::subjects::SERVER_CONFIG_ID`.
