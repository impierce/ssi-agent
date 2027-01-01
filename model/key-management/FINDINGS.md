# Findings from modelling the key management context

What came up while the `key-management` bounded context (`agent_kms`) was written down as an [ESDM](https://www.esdm.io)
model. The model describes the code as it is; a finding listed here is not fixed by changing the model.

- **Code:** `beta` at `ad42321`. Paths are relative to the repository; `service.rs` stands for
  `agent_kms/src/key/service.rs`, `state.rs` for `agent_kms/src/state.rs`, `http/` for `agent_api_http/src/v0/kms/`.
- **Size:** 2 aggregates, 5 commands, 5 events, 9 invariants, 39 aggregate scenarios, 2 read models, 3 queries, 13
  read-model scenarios, 1 actor, 1 entity, 3 value objects, 1 domain service, 2 external systems, 2 context mappings.
- **Verified by running:** every scenario, against the aggregates and through the HTTP API (`get-key-by-id`, which has no
  route: on the view); the names, event types and fields of commands and events. This ran in a scratch checkout; no test
  in this repository runs the model. No key provider was contacted.
- **Verified by reading:** constraints, `key-provider-access`, value objects, the entity, external systems, mappings.

## 1. Not in the model

| What | Why |
| --- | --- |
| Refusals of the services (`RecordKeyError`, `DeleteKeyError`, `RemoveKeyProviderError`, `KeyProviderAccessError`) as invariants | They are decided outside the aggregates, on views, by the provider or by the identity context. A scenario runs on one aggregate. They are constraints on the commands. |
| A scenario that sets the application profile | ESDM scenarios cannot name configuration. The features are split by profile instead (`key-providers`, `key-providers-in-development`), and the test sets the profile for each. |
| Context mapping with identity | `esdm lint` warns about a mapping between two contexts that no policy, event handler or read model crosses (`orphan-context-mapping`). `identity` calls `signing-key`, and the port `KeyUsage` asks the identity query `get-verification-method-of-key` before a key is deleted (`agent_application/src/document_keys.rs`). Both are in constraints. |
| The ports `KeyProviderAdapter`, `KeyProviderFactory` and `KeyUsage` | ESDM has no kind for a port. The systems behind the first two are the external systems `aws-kms` and `stackit-kms`. |
| Limits of each provider, such as on labels and algorithms, as rules of their own | They are in `infrastructure/adapters/kms-*`; the constraints name what a caller sees. |
| Read-model scenarios that delete a key recorded between others | Key events carry no ID. The test numbers keys in the order recorded, and `deleted` ends the last one. |

## 2. Where the model differs from the code

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` variants such as `KeyProviderAdded` | kebab-case; events without the aggregate's name: `added`, `created` |
| State | `Key` is an enum `Unrecorded`, `Recorded`, `Deleted` | an object with `status` |
| `KeyDeleted`, `DeleteKey` | unit variants, stored as the string `"KeyDeleted"` | empty data `{}` |
| Work around a command | `create_key`, `adopt_key`, `delete_key`, `remove_key_provider` read views, call the provider, then send the command | constraints on the command |
| Calls that record nothing | `test_key_provider_connection`, `list_key_provider_keys`, `signing_key` | the domain service `key-provider-access` |
| Query results | views, turned into responses by the HTTP handlers | the response (camelCase); for `get-key-by-id` the view (snake_case) |
| Read models | `KeyView` by ID and `AllKeysView` of all | one read model `keys` with two queries |

## 3. Findings in the code

"Scenario" names the scenario that shows it; the rest is by reading.

### Key providers

| Finding | Where |
| --- | --- |
| **Using a provider needs the permission to list providers.** Creating and adopting a key, testing a connection and listing a provider's keys read the providers as the caller, so a caller allowed only `kms.keys.create` is refused for `kms.key_providers.list`. The comment says the operation is checked by the caller of the function. | `state.rs:190-200` |
| Keys of the in-memory provider are listed outside the `development` profile, where the provider is hidden. Scenarios `list-keys-of-hidden-in-memory-provider`, `list-leaves-out-hidden-in-memory-provider`. | `state.rs:116-117`, `service.rs:363` |
| Outside that profile a hidden in-memory provider can be neither removed nor added again, so it stays in the aggregate. Scenarios `remove-hidden-in-memory-provider`, `add-hidden-in-memory-provider-again`. | `agent_kms/src/key_provider/aggregate.rs:98`, `:134-138` |
| Removing such a provider while it has keys answers `409`, not `404`: keys are checked before the provider. | `state.rs:253-260` |
| A provider can be removed while a key is being created in it: the check reads the view of all keys. That key then belongs to no added provider. It can still sign and be deleted, with the settings it was recorded with. | `state.rs:253-260` |
| Names are compared exactly: `keys` can be added next to `Keys`. Scenario `add-provider-with-name-of-another-in-other-case`. | `agent_kms/src/key_provider/aggregate.rs:110-115` |
| A provider is not contacted when it is added; wrong settings show at its first use. | `http/key_providers.rs` (`add_key_provider`) |
| Settings always deserialize as those of STACKIT. A second provider type with settings needs the type to tell them apart, as the comment says. | `agent_kms/src/key_provider/settings.rs:26-33` |
| `get-key-provider-keys` is always empty for the in-memory provider, also when keys were created in it. | `agent_kms/src/adapter.rs:199-201` |
| The application profile is not in the events, so the same events give different answers after a restart with another profile. | `state.rs:116-117` |

### Keys

| Finding | Where |
| --- | --- |
| Two requests at the same time can adopt one key under two IDs: the check reads the view of all keys, and each request writes its own aggregate. Deleting one of them deletes the key of both. | `service.rs:177-183` |
| Whether something signs with a key is asked once, before the provider deletes it. A verification method added in between keeps a deleted key. | `service.rs:277-286` |
| A key is deleted in the provider before this is recorded. If recording fails, a key is listed that no longer signs; deleting it again repairs it. | `service.rs:286-298` |
| A key that could be neither recorded nor deleted again stays in the provider (`Abandoned`, `500`). It can be adopted if it has a label; without one, nothing here reaches it. | `service.rs:131-140` |
| The errors `KeyError::AlreadyRecorded` and `NotFound` are not reached through the API but for two deletions at the same time: new keys get a new UUID, and the service looks the key up first. Scenarios `create-recorded-key`, `delete-deleted-key` show the aggregate alone. | `service.rs:163`, `service.rs:271-276` |
| `RecordKeyError::UnsupportedAlgorithm` is not reached through the API, whose schema refuses other algorithms (`422`). | `http/keys.rs` (`CreateKeyRequest`) |

### Across the context

| Finding | Where |
| --- | --- |
| Enabling the KMS on an existing PostgreSQL database needs its tables created by hand. Documented. | `docs/configuration/CONFIGURATION.md:352-353` |
| One instance per deployment is assumed: a key added or removed through another instance is not picked up for signing. Documented. | `docs/configuration/CONFIGURATION.md:350` |
| Stale documentation in the API: "the keys are not used by UniCore yet", while the `did:web` document signs with them. | `http/key_providers.rs:223` |
| `KeyDto` is "a key this instance created", but lists adopted keys too. | `http/keys.rs:19` |
| The OpenAPI description leaves out answers the API gives: `501` without an adapter for the provider type, `500` for an abandoned key. | `http/keys.rs:114-187`, `http/key_providers.rs:190-235` |
| `kms_state` takes the event bus and ignores it: the context has no integration events. | `state.rs:65` |
| A view of all key providers is built and dropped, as there is one aggregate. | `state.rs:72-76` |
| References are snake_case, the settings inside them camelCase, in events and views alike. | `agent_kms/src/key_provider/settings.rs:41` |
| `CONTEXT.md` does not list `agent_kms` among the bounded contexts. | `CONTEXT.md:16-25` |

## 4. Choices made

| Question | Choice |
| --- | --- |
| Which rules are invariants? | One per error of the aggregates (`KeyProviderError`, `KeyError`). |
| Are the key providers external systems? | AWS KMS and STACKIT KMS, each with a context mapping of kind `anti-corruption-layer`, its adapter. Not the in-memory provider, which is part of this context. |
| Is the query of one key by ID modelled, though it has no route? | Yes: deleting a key and signing with it read that view. |
| Which actors? | `api-client` only. The identity context calls functions, not commands. |
