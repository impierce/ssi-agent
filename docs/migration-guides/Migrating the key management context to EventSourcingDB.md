# Migrating the key management context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the key management context, the key
providers and keys behind the `kms` feature flag, runs on [EventSourcingDB](https://www.eventsourcingdb.io). It follows
the releases that moved the holder and library contexts there; if you skipped them, read
[Migrating the holder context to EventSourcingDB](./Migrating%20the%20holder%20context%20to%20EventSourcingDB.md) and
[Migrating the library context to EventSourcingDB](./Migrating%20the%20library%20context%20to%20EventSourcingDB.md)
first. Without the `kms` feature flag, nothing in this guide applies. The other contexts, identity among them, stay on
the event store (`event_store`).

There is no way back: key providers and keys recorded after the update are in EventSourcingDB only, which an earlier
release neither reads nor lists. The identity context stays in the event store, so the changes to the DID document made
after the update are there too, and an earlier release reads them; but they name keys by the IDs of this release, which
an earlier release does not know. Keep a backup of the event store from before the update if you may need to return to
the earlier release.

## 1. Run and configure EventSourcingDB

Nothing changes if the holder and library contexts run on EventSourcingDB already: the key management context uses the
same `eventsourcingdb` section and the same database. Its events count towards the 25,000 events of the evaluation
licence.

## 2. Before updating: write down your providers and keys

Key providers and keys recorded before the update are **not carried over**. The keys stay in their providers (AWS KMS,
STACKIT KMS); only UniCore's record of them is left behind, in the event store, unread. The in-memory provider of the
`development` profile loses its keys on every restart anyway.

With the earlier release, read and keep:

- `GET /v0/get-all-key-providers`: the type, name and settings of every provider;
- `GET /v0/get-all-keys`: every key with its `id`, `providerType`, `providerKeyId` and `label`;
- `GET /v0/documents?did_method=did:web`: `added_keys` (which verification method uses which key `id`) and
  `signing_methods` (which method signs for which algorithm).

Every key you will adopt again needs a label in its provider: an alias in AWS KMS, a display name in STACKIT KMS. A key
created without a label has none; give it one in the provider before you adopt it.

## 3. After updating: record providers and keys again

1. Add every provider again with `POST /v0/add-key-provider`, with the same type and settings.
2. Adopt every key with `POST /v0/adopt-key`, by its provider type and label. The answer has the key's new `id`. Key IDs
   are now derived from the key itself, so adopting the same key again later gives the same `id`, but it differs from
   the `id` the earlier release gave the key.

Adopting looks the label up where the provider as added now keeps keys: for STACKIT KMS, the key ring its settings name;
for AWS KMS, the account and region UniCore runs in. An earlier release refused to remove a provider that still had
keys, so the keys it recorded are in the key ring of the provider's settings, unless a key was recorded while its
provider was being removed. Such a key, recorded with other STACKIT settings, is found only while the provider is added
with those settings, and a provider that has keys cannot be removed to change them: the keys of one key ring at a time
can be recorded. Decide which key ring the provider uses before adopting any key.

A STACKIT KMS key that was rotated needs care. The earlier release signs with the version it recorded (the number at the
end of `providerKeyId`), but adopting takes the newest enabled version, which has another public key. Compare that number
with the newest enabled version before adopting. If they differ, disable the newer versions in STACKIT KMS until the key
is adopted. Do not undo a wrong adoption with `delete-key`: it schedules the key for deletion in STACKIT KMS.

Every key an earlier release recorded is of an algorithm adopting takes: STACKIT KMS keys sign with ES256 only, and AWS
KMS refused Ed25519 keys from the first release that recorded keys on.

## 4. After updating: the identity context

If you update to a release in which the identity context runs on EventSourcingDB as well, skip this section: the
identity context's events are not carried over either, and
[Migrating the identity context to EventSourcingDB](./Migrating%20the%20identity%20context%20to%20EventSourcingDB.md)
says how to add the keys to the `did:web` document again.

The identity context keeps its events and names the keys of the `did:web` document by the `id` the earlier release gave
them. After the update, no key has such an `id`:

- At start, every key added to the `did:web` document is reported gone (`A key of the did:web document is gone;
  nothing signs for it`, at `warn`). Its verification method stays in the document, so signatures made with it before
  still verify.
- An algorithm whose selected verification method is backed by such a key signs with the configured issuer key
  instead; `GET /v0/get-signing-keys` shows the selected method with its problem.
- Adding linked domains and renewing the Domain Linkage Credentials of linked domains fail, since they sign for every
  verification method of the document, and a method whose key is gone cannot sign. Linked-domain credentials then
  expire unrenewed.
- `delete-key` does not see that a newly adopted key backs a verification method until the method is re-added below:
  deleting the key before that is not refused, and would delete the key the method stands for in its provider.

For every verification method in `added_keys`, once its key is adopted again (section 3), and only if the adopted
`publicKey` is that of the verification method, since signatures made with a removed method no longer verify:

1. If it is selected in `signing_methods`, deselect it with `POST /v0/deselect-signing-key` for its algorithm; the
   configured issuer key signs meanwhile.
2. Remove it with `POST /v0/remove-key-from-document`.
3. Add the key again with `POST /v0/add-key-to-document` and the key's new `id`. The verification method has the same
   ID as before, since it is named by the thumbprint of the same public key.
4. If it was selected, select it again with `POST /v0/select-signing-key`.

Between steps 2 and 3 the method is not in the DID document, so a verifier that resolves it then cannot verify
signatures made with it. Do both steps right after each other. Adding linked domains and renewing them work again once
every method has its key.

## 5. What else changes

- **Start-up:** with the `kms` feature flag, UniCore starts the key management context on EventSourcingDB, rebuilds its
  read models before it serves requests, and does not start if EventSourcingDB cannot be reached. `/readyz` answers
  `503` while the projections of the key management context have not caught up or have stopped.
- **Several instances:** each instance keeps the read models in memory and sees what another instance writes once it
  has read it.
- **HTTP API:** the routes, request and response bodies are unchanged. These requests are answered differently:

| Request | Before | After |
| --- | --- | --- |
| a provider or key whose record would be an event of more than 64 KiB (a very long name or label) | `201` | `413` `kms#key-provider-too-large` or `kms#key-too-large`; a key created in the provider is deleted again |
| `POST /v0/create-key` or `POST /v0/adopt-key` while a provider is added or removed | the key is recorded | `503` `persistence#aggregate-conflict`; a created key is deleted from the provider again |
| `POST /v0/create-key` when EventSourcingDB fails, or cannot tell whether it recorded the key | the key is deleted from the provider again; `500` | the key's record is read: `201` if it is recorded, else the key is deleted again and `500` `persistence#outcome-unknown`; if the record cannot be read either, the key is kept in the provider and `500` `persistence#outcome-unknown` names it |
| `POST /v0/adopt-key` for a key while `POST /v0/create-key` creates it under that label | the adoption records it, the creation deletes it from the provider | the adoption records it, the creation answers `201` with that key and keeps it |
| two `POST /v0/adopt-key` for one key at the same time | both record it, under two IDs | one records it, the other answers `503` `persistence#aggregate-conflict` or `409` `kms#key-already-recorded` |
| `POST /v0/create-key` in the in-memory provider under the label of a recorded key the provider lost on a restart | `201`, a second record | `409` `kms#key-already-recorded`; delete the recorded key first |
| `POST /v0/adopt-key` for a key recorded with other STACKIT settings of the same key ring (another service account) | `201`, a second record | `409` `kms#key-already-recorded` |
| `POST /v0/delete-key`, `POST /v0/add-key-provider` or `POST /v0/remove-key-provider` racing another request on the same key or on the providers | a conflict only with the PostgreSQL or MongoDB event store | `503` `persistence#aggregate-conflict` with every configuration; `delete-key` also when the key was deleted and adopted again meanwhile |
| `POST /v0/test-key-provider-connection`, `GET /v0/get-key-provider-keys/{provider_type}` while EventSourcingDB cannot be read | answered from the event store | `500` `persistence#database-connection-error`; the provider is not asked |
| `GET /v0/get-all-key-providers`, `GET /v0/get-all-keys` while a store fails | `500` when the event store fails | answered from memory; `/readyz` tells whether the read models are current |
| an authorization checker asked about creating or adopting a key | asked twice, on a new random key ID | asked once, on the provider type (`in_memory`, `aws_kms_ambient`, `stackit_kms`) |

New server errors: `persistence#outcome-unknown`, `persistence#event-verification-failed` and
`persistence#database-connection-error` (`500`); see [persistence problem details](../problem-details/persistence.md).
The full list of differences is in `model/key-management/BEHAVIOUR-CHANGES.md`.

## 6. What changes for developers

For developers of an application built on UniCore:

- The crate `agent_kms` is removed. The context is `bounded-contexts/bc-key-management`, whose facade
  (`bc_key_management::facade::KeyManagement`) has one method per use case. The functions of `agent_kms::key::service`
  and `agent_kms::state` are its methods: `create_key`, `adopt_key`, `delete_key`, `signing_key` and `keys` (was
  `get_keys`); `key_providers` (was `get_key_providers`), `test_key_provider_connection`, `key_provider_keys` (was
  `list_key_provider_keys`) and `remove_key_provider`. Those that ask the authorization checker take a
  `bc_key_management::access::Access` that names the caller. In place of `kms_state`, start the facade with
  `KeyManagement::start` and build the state with `KmsState::new`.
- `KmsState` is now `agent_api_http::v0::kms::KmsState`, which `agent_application` re-exports. It holds the facade
  (`key_management`) and the authorization checker; `KmsState::access` builds the `Access` of a caller. Its fields
  `command`, `query`, `adapters`, `development_providers_allowed` and `key_usage` are gone; the last three are
  settings of the facade (`bc_key_management::facade::Settings`).
- `agent_kms::adapter` is `bc_key_management::adapter`, with `KeyProviderAdapter`, `KeyProviderFactory` and
  `KeyProviderAdapters`. `agent_kms::key::usage` (`KeyUsage`, `Unused`) is `bc_key_management::usage`, and
  `agent_kms::key_provider::settings` is `bc_key_management::settings`. `KeyProviderType` and `KeyReference` are in
  `bc_key_management::values`.
- `KeyDto` and `KeyProviderDto` moved from `agent_api_http` to `bc_key_management::responses`; `agent_api_http`
  re-exports them at the paths of before.
