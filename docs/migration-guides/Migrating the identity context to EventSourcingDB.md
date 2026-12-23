# Migrating the identity context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the identity context, your
organisation's profile, its DID documents, the services they publish (linked domains and linked verifiable
presentations) and the connections to other organisations, runs on [EventSourcingDB](https://www.eventsourcingdb.io).
It follows the releases that moved the holder, library and key management contexts there; if you skipped them, read
[Migrating the holder context to EventSourcingDB](./Migrating%20the%20holder%20context%20to%20EventSourcingDB.md),
[Migrating the library context to EventSourcingDB](./Migrating%20the%20library%20context%20to%20EventSourcingDB.md) and
[Migrating the key management context to EventSourcingDB](./Migrating%20the%20key%20management%20context%20to%20EventSourcingDB.md)
first. The other contexts stay on the event store (`event_store`).

There is no way back: what the identity context records after the update is in EventSourcingDB only, which an earlier
release neither reads nor lists. An earlier release reads the identity events it wrote itself, which stay in the event
store, but not the changes made after the update. Keep a backup of the event store from before the update if you may
need to return to the earlier release.

## 1. Run and configure EventSourcingDB

Nothing changes if the holder, library and key management contexts run on EventSourcingDB already: the identity context
uses the same `eventsourcingdb` section and the same database. Its events count towards the 25,000 events of the
evaluation licence: every change of the profile, a document, a service or a connection writes one or more events.

## 2. Before updating: write down what was changed at runtime

The identity context's events of earlier releases are **not carried over**. They stay in the event store, unread; the
verification of persisted events accepts them, until the release that removes the event store, which no longer opens
it ([Removing the previous event store](./Removing%20the%20previous%20event%20store.md)). At the first start after the
update, the identity context starts empty and creates what the configuration describes. With the earlier release, read
and keep:

- `GET /v0/profile`: the profile, if it was changed with `PATCH /v0/profile`;
- `GET /v0/documents`: the `id` of each document, and of the `did:web` document `added_keys` (which verification method
  uses which key `id` of the Key Management System) and `signing_methods` (which method signs for which algorithm);
- `GET /v0/services`: the `origins` of the linked domains, and the `presentation_id` of every published presentation;
- `GET /v0/connections`: the `url` of every connection.

Do not change `public_url` in the same update. The check that refuses a public URL that would change the `did:web`
reads the `did:web` document in EventSourcingDB, and at the first start there is none: a changed public URL then gives
the instance a new `did:web` without asking for `overwrite_previous_did_web`. If `overwrite_previous_did_web` is set,
it has no effect at that start; remove it.

## 3. What keeps working, and what is lost

Kept, because it is derived from the configuration and the configured issuer keys, which the secret manager holds:

- the `did:web` of the instance, as long as `public_url` is unchanged, with the verification methods of the configured
  issuer keys under the same IDs; credentials and presentations they signed still verify;
- the `did:key` and `did:jwk` DIDs, as long as the configured issuer keys are the same;
- signing: the configured issuer keys sign for every algorithm, as after a fresh installation.

Lost until it is set up again (section 4):

- **the profile set at runtime:** the profile is created from the first `display` of the configuration, or empty
  without one, and the display name falls back to the host of `application_url`;
- **the keys added to the `did:web` document:** their verification methods are no longer in the DID document, so a
  verifier that resolves the DID cannot verify the credentials, presentations and Domain Linkage Credentials they
  signed; the selected signing keys are gone with them, and the configured issuer keys sign;
- **the services of the DID documents:** the `LinkedDomains` and `LinkedVerifiablePresentations` entries are no longer
  in the DID document;
- **the linked domains and their Domain Linkage Credentials:** `GET /.well-known/did-configuration.json` answers `404`,
  so a verifier of a linked domain no longer finds the DID linked to it, and `GET /v0/verify-linked-domains` answers
  that no domain is linked;
- **the published presentations:** `GET /linked-verifiable-presentations/{id}` answers `404`;
- **the connections:** `GET /v0/connections` lists none, and the IDs of before answer `404`;
- **the IDs of the documents:** each document is created under a new `id`.

## 4. After updating: set up again what was changed at runtime

Until the keys of the `did:web` document are added again (step 2), the key management context answers that none of
them is in use, since no document of the identity context names them. Deleting such a key is then not refused, and
what it signed would never verify again, not even after the key is added again. Add the keys back before anyone
deletes keys of the Key Management System.

1. **Profile:** put the profile into the configuration as `display` (it is then provisioned and cannot be changed at
   runtime), or set it again with `PATCH /v0/profile`.
2. **Keys of the `did:web` document** (only with the `kms` feature flag): for every verification method in `added_keys`,
   add its key again with `POST /v0/add-key-to-document` and the key's `id` in the key management context. A key
   recorded before the key management context moved to EventSourcingDB has a new `id` since; adopt it again first, as
   [its guide](./Migrating%20the%20key%20management%20context%20to%20EventSourcingDB.md) describes, and skip its
   section 4, which this update replaces. The verification method gets the same ID as before, since it is named by the
   thumbprint of the same public key. Then select every method that was in `signing_methods` with
   `POST /v0/select-signing-key`. Until a key is added again, what it signed does not verify.
3. **Linked domains:** link the origins again with `POST /v0/add-linked-domains`. New Domain Linkage Credentials are
   issued, for every verification method the document has then, so add the keys first. Check the result with
   `GET /v0/verify-linked-domains`.
4. **Published presentations:** publish them again with `POST /v0/add-linked-verifiable-presentations` and their IDs.
   The presentations are read from the holder context; one the holder no longer has cannot be published.
5. **Connections:** add them again with `POST /v0/connections` and their URLs. They get new IDs; update every client
   that stored the IDs of before.
6. **Documents:** read the new `id` of each document with `GET /v0/documents` where a client stored one.

## 5. What else changes

- **Start-up:** UniCore starts the identity context on EventSourcingDB after the holder context and before the key
  management context, rebuilds its read models before it serves requests, and does not start if EventSourcingDB cannot
  be reached or refuses a schema. It logs `Identity context runs on EventSourcingDB` at `info`. The start writes nothing
  when the profile and the documents are as the configuration describes. `/readyz` answers `503` while a projection of
  the identity context (`identity-profiles`, `identity-documents`, `identity-services`, `identity-connections`) or the
  bridge of its integration events (`event-bus-connection-bridge`) has not caught up or has stopped. The bridge is
  gone since the release that moved event publishing: `/readyz` then answers `503` while the integration event
  stream has not caught up or has stopped
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), section 5).
- **Integration events:** `com.impierce.unicore.connection.invitation.created` and
  `com.impierce.unicore.connection.established` keep their types, payloads and IDs
  (`connection:<connection ID>:<sequence>`), with the time of the event and without the caller who caused it. They
  reach the event bus through a bridge from EventSourcingDB, from the start of the instance on; with the MongoDB event
  store, the catch-up of server-sent events holds no connection events. An event written while the instance stops,
  but not yet published, is published by no instance. Superseded by the release that moved event publishing: there
  is no bridge and no event bus, the `id` of an event is the position of its stored event, a decimal number, and the
  catch-up of server-sent events holds the connection events with every configuration
  ([Migrating event publishing to EventSourcingDB](./Migrating%20event%20publishing%20to%20EventSourcingDB.md), sections 3 and 4).
- **Several instances:** each instance keeps the read models in memory and sees what another instance writes once it
  has read it. The hourly maintenance runs on every instance. Every instance publishes every connection integration
  event, also those another instance wrote, to its own event bus, server-sent events and event publishers: a consumer
  that reads more than one instance gets one copy per instance, each with the same event ID. Before, with the
  PostgreSQL event store, only the instance that wrote the event published it. The signing cache of an instance
  follows the keys and selections another instance changed only at its next change of keys, retry of an unavailable
  key or restart, as before.
- **Changed issuer keys:** a `did:key` or `did:jwk` document gets the DID of the configured issuer key at every start,
  so a changed key gives it the DID of the new key, and a signing key selected under the earlier DID is deselected.
- **Start-up and maintenance:** a maintenance of the services that fails at start, such as when a DID document cannot
  take a service entry, is logged at `warn` and the start goes on; the hourly maintenance tries again.
- **HTTP API:** the routes, request and response bodies are unchanged. These requests are answered differently:

| Request | Before | After |
| --- | --- | --- |
| a change whose event would exceed 64 KiB: a profile with a large embedded logo, a connection whose issuer links many or large presentations, a DID document with very many keys, origins or presentations, the credentials of very many linked domains | `200`, `201` or `204` | `413` `identity#profile-too-large`, `identity#connection-too-large`, `identity#document-too-large` or `identity#service-too-large`; nothing is changed, except that a `PATCH /v0/profile` with several fields changes them in the order display name, description, logo, country and keeps the fields before the one refused |
| `PATCH /v0/profile` before the profile exists (which the start creates) | creates a profile with the field | `404` `identity#profile-not-found` |
| a change of the services whose DID documents could not be brought in line with it afterwards | `500` without a type | `500` `identity#documents-not-synchronized`; the change is kept |
| two changes of one document, service, connection or the profile at the same time | a conflict only with the PostgreSQL or MongoDB event store | `503` `persistence#aggregate-conflict` with every configuration |
| a request while EventSourcingDB fails | `500` by the kind of failure of the event store | `500` `persistence#database-connection-error`, `persistence#outcome-unknown`, `persistence#event-verification-failed` or `unexpected#unexpected-error` |
| `POST /v0/add-linked-verifiable-presentations` or `GET /linked-verifiable-presentations/{id}` while the holder context fails | `500` without a type | `500` `unexpected#unexpected-error`, without the failure's text |
| the queries of the profile, documents, services and connections while a store fails | `500` | answered from memory; `/readyz` tells whether the read models are current |
| `PATCH /v0/profile` with several fields | each field is authorized just before its change | every field is authorized before the first change |
| `POST /v0/add-linked-domains` or `POST /v0/add-linked-verifiable-presentations` whose service entry a DID document could not take within 64 KiB | the change is written, then `500`, and every later change of the services and the start fail | `413` `identity#document-too-large`; nothing is changed |
| `POST /v0/connections` or `POST /v0/connections/sync-connection` for an issuer whose host resolves to an address the outbound policy does not permit, that answers more than 1 MiB of metadata or takes longer than 30 seconds | the metadata are fetched | `502` `identity#credential-issuer-metadata-fetch-failed`, naming the step that failed |

The full list of differences is in `model/identity/BEHAVIOUR-CHANGES.md`, and the problem types in
[identity problem details](../problem-details/identity.md) and [persistence problem details](../problem-details/persistence.md).

## 6. What changes for developers

For developers of an application built on UniCore:

- The crate `agent_identity` is removed. The context is `bounded-contexts/bc-identity`, whose facade
  (`bc_identity::facade::Identity`) has one method per use case. The enums `ConnectionCommand`, `DocumentCommand`,
  `ProfileCommand` and `ServiceCommand`, and the command handlers and view repositories of `IdentityState` (its fields
  `command` and `query`) have no counterpart: call the method of the facade, with a `bc_identity::access::Access`
  that names the caller. In place of `identity_state`, start the facade with `Identity::start` and build the state
  with `IdentityState::new`.
- `IdentityState` is now `agent_api_http::v0::identity::IdentityState`, which `agent_application` re-exports under the
  name of before. It holds the facade (`identity`) and the authorization checker; `IdentityState::access` builds the
  `Access` of a caller. Its fields `services`, `service_lifecycle_lock` and `document_keys_lock` are gone; the
  services are a setting of the facade (`bc_identity::facade::Settings`).
- `agent_identity::queries::get_connection`, `get_service` and `list_services` are `Identity::connection`,
  `Identity::service` and `Identity::services`. The queries of the facade answer `ProfileDto`, `ConnectionDto`,
  `ServiceDto` and `SigningKeyDto` of `bc_identity::responses`.
- The functions of `agent_identity::document::keys` that change a document (`add_key_to_document`,
  `remove_key_from_document`, `select_signing_key`, `deselect_signing_key`) are methods of the facade.
- The modules `key_source` (`KeySource`, `KeySourceError`, `NoKeys`), `keys` and `web` of `agent_identity::document`
  are modules of `bc_identity`. `dns` and `services` (`IdentityServices`, `LinkedVerifiablePresentationSource`) keep
  their module names.
- `ConnectionIntegrationEvent` is `bc_identity::integration_events::ConnectionIntegrationEvent`, with the same
  variants. It is no longer re-exported at the root of the crate.

## Not built: carrying the earlier events over

Importing the identity events of the event store into EventSourcingDB at the first start was not built; the team
decided for every context not to carry historical events over. It would need: reading the retired event types
`profile`, `connection`, `document` and `service` of the event store at start, a dependency of the context on the event
store it no longer has; converting each event to the event of the model, whose data are the same; writing them under
the subjects of the context (the IDs of connections and documents are UUIDs, which fit a subject, the IDs of the
services and the profile are fixed); checking every converted event against the 64 KiB of an event and the registered
schemas, and deciding what to do with one that does not fit; replacing the key IDs in `PublicKeyAdded` by the IDs the
key management context gives the same keys now, a map from the retired key events; and a marker so that it runs once
per database. The time of every imported event would be the time of the import.
