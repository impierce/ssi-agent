# Migrating the verification context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the verification context, the
relying party of the instance (`/v0/authorization_requests`, `/request/<request_id>`, `/redirect`), runs on
[EventSourcingDB](https://www.eventsourcingdb.io). It follows the releases that moved the holder, library, key
management, identity and authorization contexts there; if you skipped them, read their guides in this directory first.
The issuance context stays on the event store (`event_store`).

There is no way back: the authorization requests and verified responses recorded after the update are in
EventSourcingDB only, which an earlier release neither reads nor lists.

## 1. Run and configure EventSourcingDB

Nothing changes if the other contexts run on EventSourcingDB already: the verification context uses the same
`eventsourcingdb` section and the same database. UniCore does not start without it (`Failed to start the verification
context ...`). Its events count towards the 25,000 events of the evaluation licence: a request created through the
management route is three events (the request, the request by reference, the request object), one of the authorization
context two, and every verified response one.

## 2. What is not carried over

The events the context recorded before the update, in the aggregate type `authorization_request` of the event store,
are **not carried over**. They stay in the event store, unread; the check of persisted events at start accepts them
without reading them. The release that removes the event store no longer opens it
([Removing the previous event store](./Removing%20the%20previous%20event%20store.md)).

- **Requests created before the update** are unknown afterwards: `GET /v0/authorization_requests/<id>` answers `404`,
  the list no longer shows them, `GET /request/<id>` answers `404`, and a wallet's response to one at `/redirect` is
  answered `404`. A client that is waiting for a response creates the request again; with the same `state`, it starts
  over.
- **Interactive authorizations in progress** at the update are refused at their follow-up (`400` `invalid_request` at
  `/auth/par`), since the authorization context's own requests are not carried over either; the wallet starts the flow
  again.
- **Verified responses** recorded before the update are no longer shown. Their integration events were published when
  they were verified and are not published again.

To keep the number of flows interrupted small, update when few wallets are answering a request.

## 3. What changes for wallets and clients

The routes, their requests, their answers and their error responses are unchanged, but for these, listed with their
entries in `model/verification/BEHAVIOUR-CHANGES.md`:

- A request created again under a `state` that has one starts over: a response to the new request is verified, and the
  earlier response is no longer shown (V-B-1).
- A response is taken only for a request that was created (V-B-2), and only for a request of its kind (V-B-3).
- `POST /v0/authorization_requests` answers `413` for a request, or its request object, too large to be kept; `/redirect`
  answers `400` for a response too large to be kept (V-B-5, V-B-13).
- Of two responses to one request verified at the same time, one is taken and the other answered `503`
  `persistence#aggregate-conflict` (V-B-6, V-B-14).
- The integration events carry no `callerid` or `callertype` (V-B-7).
- An interactive authorization at `/auth/par` has an OpenID4VP request of its own: its `state` is a UUID, no longer the
  issuer state or the empty string, and the integration events of that request carry the UUID as request ID and
  `state`. A follow-up is taken only with an OpenID4VP response of that `state`; a SIOPv2 response, or one of another
  `state`, is answered `400` `invalid_request` (V-B-18; `model/authorization/BEHAVIOUR-CHANGES.md`, A-B-31).
- A follow-up retried after the authorization context failed to record its decision completes with the presentation
  verified before (V-B-19); `/redirect` still refuses a second response.

## 4. What changes for operators

- `/readyz` answers `503` while the read model of the context (`verification-authorization-requests`) or the bridge of
  its integration events (`event-bus-verification-bridge`) has not caught up or has stopped. The bridge is gone since
  the release that moved event publishing: `/readyz` then answers `503` while the integration event stream has not
  caught up or has stopped
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), section 5).
- The context logs `Verification context runs on EventSourcingDB` at `info` at start. The log lines of its commands name
  a request by the segment of its subject, not by its `state`; a refused response is logged once, on `Command
  rejected`, without its detail but with `dev.log_sensitive_values`.
- Each instance keeps the read model in memory, until it stops: every request recorded and, for each verified
  OpenID4VP response, the decoded VP token with every claim of the presented credentials, which is personal data. Only
  the events in the database bound it, up to 64 KiB per request and per verified response. It is rebuilt from all
  events at start, so the start takes longer the more requests were recorded; the bridge of the integration events
  reads them all a second time, and the application waits up to 30 seconds for it before it serves (V-B-12). Since
  the release that moved event publishing there is no bridge, no second read and no such wait.
- With several instances on one database, the read routes of another instance than the one that created or verified a
  request can answer `404` or the earlier state until its read model has read the events; with Postgres and MongoDB
  the instances shared the views (V-B-12).
- `POST /v0/authorization_requests` and `/redirect` wait up to 5 seconds for the read model after their commands, and
  not while its projection has stopped (`/readyz` `503`); the authorization context does not wait for it (V-B-20).
- The integration events (`presentation.requested`, `presentation.verified`) reach the event bus through a bridge of
  each instance, which publishes the events written after its start: an event written but not yet bridged when a process
  stops is published by no instance, and with several instances on one database each publishes every event to its own
  event bus. With the event store MongoDB, they no longer come from its change stream, and the catch-up of server-sent
  events from MongoDB no longer includes them. Superseded by the release that moved event publishing: there is no
  bridge and no event bus, the `id` of an event is the position of its stored event, a decimal number, and the
  catch-up of server-sent events holds the verification events with every configuration
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), sections 3 and 4).

## 5. What changes for developers

For developers of an application built on UniCore:

- The crate `agent_verification` is removed. The context is `bounded-contexts/bc-verification`, whose facade
  (`bc_verification::facade::Verification`) has one method per use case. The enum `AuthorizationRequestCommand`, the
  command handlers and view repositories of `VerificationState` (its fields `command` and `query`) have no
  counterpart: call `Verification::create_authorization_request`, `create_openid4vp_request`,
  `verify_authorization_response` or `verify_openid4vp_response`, and read with `authorization_request`,
  `authorization_requests` or `request_object`. In place of `verification_state`, start the facade with
  `Verification::start` and build the state with `VerificationState::new`.
- `VerificationState` is now `agent_api_http::v0::verification::VerificationState`, which `agent_application`
  re-exports under the name of before. It holds the facade (`verification`) and the authorization checker.
- `VerificationAuthorizationAdapter::new` of `infrastructure/adapters/verification-authorization` takes the facade,
  an `Arc<Verification>`, where it took an `Arc<VerificationState>`.
- The modules `services` (`VerificationServices`) and `generic_oid4vc` keep their names in `bc_verification`.
- `VerificationIntegrationEvent` is `bc_verification::integration_events::VerificationIntegrationEvent`, with the same
  variants. It is no longer re-exported at the root of the crate.
