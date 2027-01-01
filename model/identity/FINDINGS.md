# Findings from modelling the identity context

The model describes `agent_identity` as it is, at `ad42321`. A finding listed here is not fixed by changing the model.

- **Covered:** the aggregates `connection`, `document`, `profile` and `service`, their read models and twelve queries,
  entities, value objects, and the domain services. The integration events of connections are in
  `model/integration/identity-event-handlers.esdm.yaml`, the synchronization of the documents' services in
  `model/integration/identity-policies.esdm.yaml`.
- **Size:** 4 aggregates, 25 commands, 25 events (26 variants in the code), 30 invariants, 174 aggregate scenarios, 4
  read models, 12 queries, 51 read-model scenarios, 3 entities, 12 value objects, 4 domain services, 4 actors.
- **Checked by running:** the names of commands and events, every scenario of the aggregates with the `cqrs-es` test
  framework, every read-model scenario through the HTTP API of `agent_api_http`, and the scenario data against the
  schemas. Credential issuers are fakes. "Scenario" below names one that shows the finding, "probe" a test that was run
  once and not kept.
- **Checked by reading only:** constraints, descriptions, entities, value objects, domain services and annotations.

Paths are relative to `agent_identity/src/`, `api/` is `agent_api_http/src/v0/identity/`.

## 1. Not modelled

| What | Why |
| --- | --- |
| `DocumentEvent::DocumentDeleted` (`document/event.rs:40`) | The aggregate and the view apply it, but no command publishes it, and `esdm lint` warns about an event without publisher. |
| Error variants nothing returns, or only an impossible state causes | ESDM ties a refusal to an invariant, and an invariant needs a scenario. Those that are reachable in theory are the constraints `defensive-state-checks`; the dead ones are in section 3. |
| `process-manager` | The retry of signing keys (`document/keys.rs:388`) and the hourly maintenance (`service/lifecycle.rs`) are loops on a timer, with their state in memory, not driven by events. They appear in constraints. |
| `dynamic-consistency-boundary` | No decision reads several streams. What a service command needs from documents and the holder is read from the read models before the command is sent. |
| The signing keys the secret manager holds (`MethodKey`: available, unavailable, gone) | In memory, owned by `agent_secret_manager`. The domain service `signing-method-selection` takes them as an argument. |
| Fetched presentations and DID documents, DNS | The systems they come from are not in `model/external-systems.esdm.yaml`; the domain services describe the calls. |
| Request and response shapes of the HTTP API | Out of scope for ESDM; commands and queries name the `operation_id`. |

## 2. Where the model differs from the code

| Topic | Code | Model |
| --- | --- | --- |
| Event names | `ConnectionAdded`, `DocumentCreated`, `ProfileCreated` | `added`, `created`, `created`: an event drops its aggregate's name |
| `ServiceCommand` | the lifecycle fills in `verification_methods`, `signed_presentations` and `linkable_documents` | the command as the aggregate receives it |
| Calls to the outside inside `handle` | fetches, secret manager, signing | an invariant per failure that refuses the command; scenarios for outcomes that do not |
| Configuration and services the aggregate reads | `IdentityServices`, `config()` | not state; the features of `document` are split by what they need |
| Synchronizing the documents' services | called after each service command and by maintenance | a policy, although nothing subscribes |
| Read models | two views per aggregate, by ID and of all | one read model |
| Time and signed values | fixed clocks of the tests, JWTs | placeholders, checked by value, time or signature |
| ML-DSA public keys in scenarios | 1312 to 2592 bytes | a few bytes; the code does not check the length when a key is added |
| Value objects such as `did-web-identifier` and `linked-origin` | the library types `Did` and `Url`, validated by functions | a value object, annotated with the type and the functions |

## 3. Findings in the code

### Most important

| Finding | Where | Verified |
| --- | --- | --- |
| **A profile set at runtime is lost at the next start if no display is configured.** Without a display, every start sends `create-profile` with `null` in every field, unless the profile is `Provisioned`. No display is the default of the production profile (`agent_shared/src/config/mod.rs:290`). Fix: only create when there is no profile. | `state.rs:391` | probe |
| **One key that cannot sign stops all linked domains.** Linking and renewing sign with every verification method of the document, so any added key that is unavailable or gone, selected or not, refuses the command. Until the key is removed no domain can be linked, and the published credentials are not renewed and expire. | `service/aggregate.rs:200-224`, `service/lifecycle.rs:71` | scenarios `link-with-key-that-cannot-sign`, `renew-with-key-that-cannot-sign` |
| **After a `did:web` is overwritten, published presentations are no longer advertised.** The synchronization matches them by the old DID, and publishing one again is a no-op as its ID counts as published. They are still served and listed. Only withdrawing, then publishing one the new DID signed, helps. | `service/lifecycle.rs:121`, `service/aggregate.rs:385` | probe |
| **Dropping the display from the configuration clears a provisioned profile only in part.** The description stays and the source stays `Provisioned` if there was nothing to clear; `update-source` is not sent. | `state.rs:336-390` | probe (description), reading |

### Connections

| Finding | Where | Verified |
| --- | --- | --- |
| `add-connection` is not checked to be new; the connection is replaced, its pending changes stay. After a removal it is listed again but answers `404` by ID, as `deleted` stays set. The API cannot cause it: it generates the ID. | `connection/aggregate.rs:158`, `connection/views/mod.rs:36` | scenarios `add-connection-again`, `read-connection-added-again-after-removal` |
| `removed` carries the connection ID of the command, not compared with that of the aggregate. | `connection/aggregate.rs:249` | scenario `remove-connection-under-another-id` |
| `accept-connection-changes` panics on pending changes without DIDs. No sync writes them. Fix: make `PendingChanges::dids` a plain list. | `connection/aggregate.rs:243` | reading |
| A DID configuration without entries counts as unavailable and keeps the DIDs; one whose entries name no DID proposes to remove them. | `services.rs:640`, `connection/aggregate.rs:196` | reading |
| The integration event of an added connection is `connection.invitation.created`, though nothing is invited; each sync publishes `connection.established` again, with or without changes; a removal publishes nothing. | `integration_events.rs:41-50` | reading |
| With `test_utils`, `IdentityServices::now` is a fixed time, so no test runs the clock of production. | `services.rs:207` | reading |

### Documents

| Finding | Where | Verified |
| --- | --- | --- |
| `create-document` is not checked to be new. Created again, the document loses its keys and services, while added keys and selections stay in the state. At each start this happens to every `did:key` and `did:jwk` document, which grows their streams by two events per start. | `document/aggregate.rs:78`, `state.rs:509-560` | scenario `create-document-again`; the start by reading |
| A `did:web` document takes any fixed algorithm; only `update-public-keys` refuses an unsupported one. Nothing creates one so. | `document/aggregate.rs:86` | scenario `create-did-web-document-with-unsupported-fixed-algorithm` |
| `update-document-status` checks nothing: it publishes the status the document has, and for a document never created an event with an empty ID. | `document/aggregate.rs:214` | scenarios `update-status-unchanged`, `update-status-of-unknown-document` |
| `update-public-keys` changes the signing cache before its events are written, and ignores `public_key_jwks` (TODO in the code). | `document/aggregate.rs:131`, `:173` | reading |
| `add-public-key` does not check the status, only the handler does. | `document/aggregate.rs:253` | scenario `add-public-key-to-disabled-did-web-document` |
| Adding a configured issuer key as a key of the Key Management System answers `500`. So do the other document errors without a mapping. | `api/error.rs:92` | scenario `add-configured-issuer-key`; the status by reading |
| `select-signing-key` finds the document among all, whatever its status; the other key operations use only the enabled `did:web` document. | `document/keys.rs:228` | reading |
| Deselecting an ML-DSA key leaves the algorithm without key to sign with, without a warning. The API documents it. | `document/keys.rs:185` | scenario `deselect-ml-dsa-signing-key`, and `list-signing-keys-with-added-ml-dsa-key` |
| The fields and comments of `signing_methods` and `SigningKeyDeselected` still say that the configured issuer key signs without a selection; for ML-DSA none does. | `document/aggregate.rs:49`, `document/event.rs:64` | reading |
| `overwrite-previous-did-web` publishes an event also when the new DID is the old one. | `document/aggregate.rs:190` | scenario `overwrite-did-web-with-own-public-url` |

### Services

| Finding | Where | Verified |
| --- | --- | --- |
| A verification method may name any algorithm IdentityKit knows. One without configured issuer key and without key of its own, such as `RS256`, fails as `SigningError`, answered with `503` "Signing Key Failed", although a retry cannot help. | `service/aggregate.rs:209`, `api/error.rs:113` | scenario `link-with-method-of-algorithm-without-issuer-key`; the status by reading |
| Linking one more domain issues the credentials of every linked domain again. | `service/aggregate.rs:260` | scenario `link-further-domain` |
| Unlinking on an inactive service does not look at the origins; on an active one an opaque origin is refused. The API refuses it earlier. | `service/aggregate.rs:331` | scenarios `unlink-opaque-origin-without-linked-domains`, `unlink-opaque-origin` |
| If bringing the documents in line fails, the request fails although the service's event was written. | `service/lifecycle.rs:97` | reading |
| A published presentation the holder no longer has answers `404` but stays listed and advertised. | `service/lifecycle.rs` (`published_linked_verifiable_presentation`) | scenario `read-published-presentation-the-holder-lost` |

### Profile

| Finding | Where | Verified |
| --- | --- | --- |
| No command checks that the profile exists; an update makes one with that field. Every update publishes, also without a change. | `profile/aggregate.rs` | scenarios `update-display-name-without-profile`, `update-display-name-unchanged` |
| `PATCH /v0/profile` sends a command per field; if one fails the earlier ones stay. Clearing the display name stores the empty string, clearing another field `null`. | `api/profiles/mod.rs:65` | scenario `clear-display-name-at-runtime`; the rest by reading |
| Whether a runtime change is refused depends on the source of the last event, not on the configuration now. The decision what to update at start sits outside the aggregate (TODO in the code). | `state.rs:195` | scenario `update-display-name-of-profile-provisioned-later` |
| The profile is copied into the global configuration, which issuance and verification read (TODO in the code). The country is not copied. | `state.rs:154-190` | reading |

### Dead code and wording

- Never returned: `DocumentError::GenericError` (`document/error.rs:11`); `ServiceError::AlreadyExists`,
  `MissingVerificationMethodFragment`, `SerializationError`, `InvalidServiceEndpointError` and `ProduceDocumentError`
  (`service/error.rs:6-40`).
- `ConnectionCommand`, `DocumentCommand` and `ProfileCommand` deserialize untagged, which cannot tell variants of the
  same fields apart; nothing deserializes them. The derives can go.
- The view of all profiles is built and read by nothing (`state.rs`, `_all_profiles`).
- `CONTEXT.md:24` names the aggregates `IdentityProfile` and `DIDDocument`, and no connection; the code has `Profile`,
  `Document`, `Service` and `Connection`.
