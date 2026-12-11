# Migrating the authorization context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the authorization context, the
OAuth 2.0 authorization server under `/auth`, runs on [EventSourcingDB](https://www.eventsourcingdb.io). It follows the
releases that moved the holder, library, key management and identity contexts there; if you skipped them, read their
guides in this directory first. The issuance and verification contexts stay on the event store (`event_store`).

There is no way back: the clients, authorization requests, authorization codes and access tokens recorded after the
update are in EventSourcingDB only, which an earlier release neither reads nor lists.

## 1. Run and configure EventSourcingDB

Nothing changes if the other contexts run on EventSourcingDB already: the authorization context uses the same
`eventsourcingdb` section and the same database. UniCore does not start without it (`Failed to start the authorization
context ...`). Its events count towards the 25,000 events of the evaluation licence: every pushed or interactive
request, every consent decision, every code and its redemption, and every access token is an event.

## 2. What is not carried over

The events the context recorded before the update, in the aggregate types `client`, `oauth2_authorization_request`,
`authorization_code` and `access_token` of the event store, are **not carried over**. They stay in the event store,
unread; the check of persisted events at start accepts them without reading them. The release that removes the event store no longer opens it
([Removing the previous event store](./Removing%20the%20previous%20event%20store.md)).

- **The client `unime`** is registered again at the first start, as at the first start of any instance.
- **Authorization requests in progress** at the update are unknown afterwards: a `request_uri` or `auth_session` handed
  out before the update is refused as unknown (`400` `invalid_request`) at `/auth/authorize`, `/auth/consent` and the
  follow-up at `/auth/par`. The wallet starts the flow again with a new pushed or interactive request. Requests are
  valid for an hour.
- **Authorization codes** handed out before the update and not yet redeemed are unknown afterwards: `/auth/token`
  answers `400` `invalid_grant`. The wallet starts the flow again. Codes are valid for ten minutes.
- **Access tokens** handed out before the update stay valid until they expire, an hour after they were issued: the
  issuance context checks them by their signature, issuer, audience and expiry, and never read the record the
  authorization context kept of them. Their records are not carried over.
- **Pre-authorized codes** belong to the offers of the issuance context, which stay in the event store; they are
  exchanged for tokens after the update as before.

To keep the number of flows interrupted small, update when few wallets are in a flow.

## 3. What changes for wallets and clients

The routes, their requests, their answers and their error responses (`error` codes and status codes) are unchanged,
but for these, listed with their entries in `model/authorization/BEHAVIOUR-CHANGES.md`:

- A pushed or interactive authorization request whose event would exceed 64 KiB, by the size of the parameters the
  wallet sends, is refused with `400` `invalid_request` (A-B-9, A-B-17).
- Of two requests that decide on one authorization request at the same time, or redeem one code, one fails as the
  route answers such a refusal today (A-B-10, A-B-18).
- An access token whose signing fails is not recorded (A-B-7).
- The consent page (`GET /auth/consent`) of a request whose hour has passed answers `400` `invalid_request`, as for an
  unknown request (A-B-23).
- The members of JSON objects in `openid4vp_request` of the interactive response and in `authorization_details` on the
  consent page come in lexicographic order (A-B-26).
- With several instances, the consent page of a request pushed through another instance can answer `400`
  `invalid_request` until this instance has read the request's event (A-B-28).

## 4. What changes for operators

- `/readyz` answers `503` while a read model of the context has not caught up or has stopped (`authorization-clients`,
  `authorization-oauth2-authorization-requests`).
- The context logs `Authorization context runs on EventSourcingDB` at `info` at start. The log lines of its commands
  name an instance by the segment of its subject, not by its ID (A-B-12). To find the lines of one request, code or
  token whose ID you hold, compute its segment as `bc_authorization::subjects::segment` does, through `eventsourcingdb::hashed_segment`: take the SHA-256 of the
  namespace `unicore/authorization/subject-segment/v1`, the aggregate name (`oauth2-authorization-request`,
  `authorization-code`, `access-token` or `client`) and the ID, each preceded by its length in bytes as eight bytes
  big-endian; its first 16 bytes, as a UUID of version 8 and the RFC 9562 variant, are the segment.
- Each instance keeps two read models in memory, the registered clients and the requests whose hour has not passed,
  and rebuilds them from all events of clients and requests at start, so the start takes longer the more requests
  were recorded. Codes and tokens are not held in memory (A-B-13, A-B-23, A-B-24).
- Clients, requests, codes and tokens are kept across restarts, also where `event_store` is the in-memory store
  (A-B-29).
- A code that cannot be created at `GET /auth/authorize` is no longer logged `Failed to create authorization code` at
  `error`; the failed command is logged once (A-B-30).

## 5. What changes for developers

For developers of an application built on UniCore:

- The crate `agent_authorization` is removed. The context is `bounded-contexts/bc-authorization`, whose facade
  (`bc_authorization::facade::Authorization`) has one method per use case. The services of
  `agent_authorization::application` are its methods `push_authorization_request`,
  `interactive_authorization_request`, `interactive_authorization_follow_up`, `authorize`, `consent_page`,
  `decide_consent` and `issue_token`. The command handlers and view repositories of `AuthorizationState` (its fields
  `command` and `query`) have no counterpart. In place of `authorization_state`, start the facade with
  `Authorization::start` and build the state with `AuthorizationState::new`.
- `AuthorizationState` is now `agent_api_http::v0::authorization::AuthorizationState`, which `agent_application`
  re-exports under the name of before. It holds the facade (`authorization`) alone. Its fields `authorization_checker`
  and `signer` are gone; the signer is a setting of the facade (`bc_authorization::facade::Settings`), a
  `bc_authorization::ports::TokenSigner`.
- The trait `OpenId4VpPresentationService` moved from `agent_authorization::services` to `bc_authorization::ports`.
  Its method `create_openid4vp_presentation_request` now answers
  `Result<serde_json::Value, PresentationRequestError>`, where it answered `anyhow::Result<serde_json::Value>`.
