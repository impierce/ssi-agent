# Findings from modelling the identity context

What came up while the `identity` bounded context (`agent_identity`) was written down as an ESDM model: where the model
deliberately differs from the code, where the first draft of the model was wrong, and what the as-is behaviour turned
out to be. The layout follows `model/library/FINDINGS.md`.

- **Covered:** the aggregates `connection`, `document`, `profile` and `service`, the read models `connections`,
  `documents`, `profiles` and `services`, their twelve queries, the integration events of connections and the
  synchronization of the documents' services.
- **How the model is checked:** until the cut-over, `agent_identity/src/conformance.rs` compared names with the code,
  ran every scenario of the four aggregates with the `cqrs-es` test framework and answered every read-model scenario
  through the HTTP API on its views. Since the cut-over (section 9), `bc-identity/src/conformance.rs` runs every
  scenario against the deciders and the projections of `bc-identity`, validates the scenario data and the registered
  schemas against the model, and fails on an aggregate, read model, invariant, command, event or query that no test
  runs; `agent_api_http/tests/identity.rs` answers every read-model scenario through the HTTP API on `bc-identity`
  (or, for `get-verification-method-of-key`, as the key management context asks it).
- **Rule:** the model described `agent_identity` as it is when it was written (sections 1 to 7); since step 2 it
  describes `bc-identity` (section 8), which is the only implementation since the cut-over (section 9). A finding
  listed here is not fixed by changing the model.
- **Size:** 4 aggregates, 25 commands, 25 events (26 variants in the code), 34 invariants, 169 aggregate scenarios, 4
  read models, 12 queries, 49 read-model scenarios, 1 event handler, 1 policy, 1 domain service.

## 1. Where the model differs from the code

These differences are deliberate. The model is at the logical level; the annotations (`unicore.*`) link back to the
code, as in the other models.

| Topic | Code | Model |
| --- | --- | --- |
| Names | `PascalCase` enum variants | kebab-case. An event drops its aggregate's name where it would repeat it: `ConnectionAdded` is `added` on `connection`, `DocumentCreated` is `created` on `document`, `ProfileCreated` is `created` on `profile`. Commands keep the name of their variant. |
| Aggregate identity | connections: a UUID the HTTP handler generates; documents: a UUID generated at start; the profile: `PROFILE-001`; services: `linked-domains-service` and `linked-verifiable-presentation-service`, named by each command | `generated, uuid`; `static, PROFILE-001`; `state, service_id` |
| `DocumentEvent::DocumentDeleted` | a variant that the aggregate and the view apply, but that no command publishes | left out of the model: `esdm lint` warns about an event without publisher. The name inventory leaves it out explicitly (`assert_inventory_except`). |
| `ServiceCommand` | not deserializable; `lifecycle::execute` fills in `verification_methods`, `signed_presentations` and `linkable_documents` before it sends the command | the command as the aggregate receives it, with what the lifecycle fills in as command data; the lifecycle is a constraint |
| External calls inside `handle` | `Connection` fetches issuer metadata, the DID configuration, DID documents and linked presentations; `Document` reads issuer keys from the secret manager; `Service` signs Domain Linkage Credentials there | constraints on the command, and invariants for the failures that refuse a command, each with scenarios against fakes; outcomes that do not refuse (a missing or unavailable DID configuration, an invalid linkage or presentation) are scenarios that show what the event records |
| Configuration the aggregate reads | `IdentityServices::public_url`, the configured issuer key IDs and signing algorithms | not state: the features of `document` are split by what they need (`document`, `document-of-ip-public-url`, `document-without-issuer-keys`), each run with its services |
| Work of the handlers around a command | `add_key_to_document`, `select_signing_key` and the others find the document and authorize first; `PATCH /v0/profile` sends one command per field; `lifecycle::execute` fills in, locks and synchronizes | constraints on the command; the scenarios show the aggregate alone |
| Synchronizing the documents' services | `synchronize_services`, called after every service command and by maintenance | the policy `synchronize-document-services`, as is, not a subscriber |
| Verifying linked domains | `lifecycle::verify` fetches over the network and resolves DNS | the domain service `linked-domains-verification`, prose that no conformance test reads |
| Read models | two views per aggregate, by ID and of all; the profile's view of all is its view by ID | one read model per aggregate |
| Query results | the views, turned into responses by the HTTP handlers | the results of the HTTP API; `get-verification-method-of-key`, which has no route, as `verification_method_of_key` returns it |
| Time | `IdentityServices::now`, fixed to 2026-03-04T12:00:00Z under the feature `test_utils`; `linkage_clock`, the Unix epoch in `IdentityServices::default()` | the placeholder `<time of the command>`, checked to be RFC 3339; the linkage clock stated in the feature's description |
| Signed values | Domain Linkage Credentials, presentations, credentials | placeholders: `<credential for O signed by the A issuer key>` is checked by its signature, `kid`, origin, DID and validity; the others are values the test builds |
| Event types of EventSourcingDB | none yet | no `cloudevents.type` annotation; it is decided with the new implementation |

| Annotation | On | Names | Checked by |
| --- | --- | --- | --- |
| `unicore.rust-type` | aggregates, commands, events | the types of `bc-identity` (until the cut-over, those of `agent_identity`) | none since the cut-over; the name inventory of `agent_identity` before |
| `unicore.aggregate-type` | aggregates | the names `agent_identity` stored its events under, the retired aggregate types | none since the cut-over |
| `cloudevents.type` | events | the event types of `bc-identity` in EventSourcingDB | `names_are_those_of_the_model` in `bc-identity` |
| `unicore.rust-views`, `unicore.crate`, `unicore.rust-fn` | read models, the bounded context, the policy, the event handler, a query | views, crate and functions of the code | none |
| `unicore.operation`, `unicore.openapi-operation-id` | commands, queries | the operation name of authorization and the `operation_id` of the HTTP API | none |

Not in the model:

- the requests of the HTTP API beyond their `operation_id` and what the constraints say;
- result shapes of the queries, which are only outlined; the read-model features state them by example;
- the start of the context (`Identity::ensure_profile`, `ensure_documents`, `maintain_services`; `initialize` before the
  cut-over) beyond the constraints of the commands it sends, and the background tasks of the application (the hourly
  maintenance and the retry of signing keys);
- the signing cache of the secret manager, which `get-signing-keys` reads, beyond the constraints of that query.

## 2. Where the first draft of the model was wrong

The serializations of DID documents and of the first service and connection events were taken from a probe run before
the scenarios were written; everything else was written from `handle`, `apply`, the views and the handlers.

| Draft did | Test showed |
| --- | --- |
| Expected `get-all-connections` with `url` `https://other-issuer.example` to find nothing, the stored URL being `https://other-issuer.example/`. | The handler parses the filter as a URL, which adds the path `/`; the connection is found (`list-connections-of-url-written-otherwise`). |
| Made the issuer keys missing by changing the configured key IDs and building the services afterwards. | `Subject::new` generates every configured issuer key it lacks and writes it into the Stronghold snapshot of the tests, a file under version control; other tests running meanwhile did the same. The test now gives the subject an empty key store and leaves the configuration alone. |
| Used `eyJhbGciOiJub25lIn0...` as a credential that cannot be read. | A JWS with `alg` `none`, or a payload that is not JSON, does not deserialize as an entry of a DID configuration at all; `eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl` does, and names nothing. |
| Named the configured EdDSA issuer key `ed25519-0` in a feature description. | The test configuration names it `UVDxWhG2rB39FkaR7I27mHeUNrGtUgcr`; the fixture reads the key IDs from the configuration. |

## 3. Findings in the as-is behaviour

### Connections

| Finding | Where | Verified |
| --- | --- | --- |
| A connection added again after its removal is listed by `get-all-connections` but answers `404` by ID: `ConnectionAdded` does not clear the `deleted` flag of the view by ID, while the view of all adds the entry again. Not reachable through the API, whose handler generates the ID. | `ConnectionView::update`, `AllConnectionsView` | test: `list-connection-added-again-after-removal`, `read-connection-added-again-after-removal` |
| `add-connection` is not checked to be new; added again, the connection is replaced and its pending changes kept. | `Connection::handle` | test: `add-connection-again` |
| `removed` carries the connection ID of the command, which the aggregate does not compare with its own; the view of all removes the entry of that ID. The API sends the command to the aggregate of the same ID. | `RemoveConnection`, `AllConnectionsView` | test: `remove-connection-under-another-id`; the view by reading |
| `accept-connection-changes` unwraps the pending DIDs. Pending changes without DIDs, which no sync writes, make it panic. | `AcceptConnectionChanges` | reading |
| Adding does not tell a missing DID configuration from an unavailable one; syncing does: a missing one proposes to remove the DIDs, an unavailable one keeps them. | `Connection::handle` | test: `add-connection-with-unavailable-did-configuration`, `sync-connection-without-did-configuration`, `sync-connection-with-unavailable-did-configuration` |
| A sync without changes publishes `synced`, which the integration events publish as `connection.established`, as they do for an acceptance. | `Connection::handle`, `integration_events.rs` | test: `sync-connection-without-changes`; the integration event by reading |
| The integration event of an added connection is `connection.invitation.created`; nothing is invited. | `ConnectionIntegrationEvent` | reading |
| The display is the first display of the metadata, and only if it has a name. | `get_display_from_metadata` | test: `add-connection-without-display`; the rest by reading |
| `IdentityServices::now` is fixed under the feature `test_utils`, so the tests of the crate never run the code path of production. | `services.rs` | reading |
| The metadata and DID configuration are fetched inside `handle`; a slow issuer holds the command. | `Connection::handle` | reading |

### Documents

| Finding | Where | Verified |
| --- | --- | --- |
| `create-document` is not checked to be new. Created again, the DID document loses its keys and services, but the state keeps the added keys and the selected signing keys, which then name verification methods the document no longer has. At start, the instance creates again every document of a method other than `did:web`, and a `did:web` document without DID document. | `Document::handle`, `Document::apply`, `initialize_documents` | test: `create-document-again`; the state by reading |
| `update-document-status` checks nothing: it publishes the status the document has, and for a document never created an event with an empty document ID. | `UpdateDocumentStatus` | test: `update-status-unchanged`, `update-status-of-unknown-document` |
| A `did:web` document takes a fixed algorithm; its keys are then those of that algorithm alone. Nothing at start creates one so. | `CreateDocument` | test: `create-did-web-document-with-fixed-algorithm`, `update-public-keys-of-did-web-document-with-fixed-algorithm` |
| `update-public-keys` publishes one event per algorithm, each with the whole document, and writes the signing cache of the secret manager inside `handle`, before the events are written and whether or not they are. | `UpdatePublicKeys` | test: `update-public-keys-of-did-web-document`; the cache by reading |
| `add-public-key` does not check the status; a disabled `did:web` document takes a key. The handlers find only an enabled one. | `AddPublicKey` | test: `add-public-key-to-disabled-did-web-document` |
| A key added again under another key ID is a no-op; the key ID it was added with stays. | `AddPublicKey` | test: `add-public-key-again-under-another-key-id` |
| Adding the configured issuer key as a key of the Key Management System is refused with `VerificationMethodInsertionError`, which the API answers with `500`, like most document errors (`_ => 500`). | `AddPublicKey`, `IntoApiErrorExt for DocumentError` | test: `add-configured-issuer-key`; the status by reading |
| A configured issuer key can be selected as signing key, and a document of any method takes a selection. `select_signing_key` finds the document by the DID of the method among all documents, whatever their status; adding, removing and deselecting use only the enabled `did:web` document. | `SelectSigningKey`, `keys.rs` | test: `select-configured-issuer-key`, `select-key-of-did-key-document`; the handlers by reading |
| `overwrite-previous-did-web` publishes an event also when the new DID is the old one. | `OverwritePreviousDidWeb` | test: `overwrite-did-web-with-own-public-url` |
| A service may share its fragment with a verification method. | `AddService` | probe run while modelling; not kept as a scenario |
| `MissingKeyError` hardly happens: the secret manager generates every configured issuer key it lacks when it opens. Only keys lost while the instance runs lead to it. | `stronghold_key_store`, `ensure_issuer_keys` | test: `document-without-issuer-keys` with an empty key store; the generation by reading and by the corrected draft (section 2) |
| `DocumentDeleted` is applied by the aggregate and the view but published by no command. `DocumentError::GenericError` and `InvalidOriginError` are never returned by the aggregate (`normalize_origin` in the handlers returns the latter). | `event.rs`, `error.rs` | reading |
| `get-signing-keys` is authorized as `identity.documents.list`. | `get_signing_keys` | reading |

### Services

| Finding | Where | Verified |
| --- | --- | --- |
| Linking a further domain issues the credentials of every linked domain again, with the verification methods of now. | `AddLinkedDomains` | test: `link-further-domain` |
| A credential whose expiry cannot be read counts as expiring and makes the hourly maintenance renew every credential. | `Service::needs_renewal` | test: `renew-unreadable-credentials` |
| Unlinking on an inactive service does not check the origins; on an active one, an opaque origin is refused with `500`. | `RemoveLinkedDomains` | test: `unlink-opaque-origin-without-linked-domains`, `unlink-opaque-origin` |
| The first invalid presentation of a request refuses all; IDs published already are skipped before their presentation is looked at. | `AddLinkedVerifiablePresentations` | test: `publish-valid-and-invalid-presentations`, `publish-published-presentation` |
| A published presentation is read from the holder context each time it is served; one the holder no longer has answers `404` while it is listed as published. | `published_linked_verifiable_presentation` | test: `read-published-presentation-the-holder-lost` |
| `lifecycle::execute` writes the service's event, then synchronizes the documents; a failure there fails the request after the event was written. | `lifecycle.rs` | reading |
| `ServiceError::AlreadyExists`, `MissingVerificationMethodFragment`, `SerializationError`, `InvalidServiceEndpointError` and `ProduceDocumentError` are never returned. Most service errors are answered with `500`. | `service/error.rs`, `IntoApiErrorExt for ServiceError` | reading |
| A deleted service is revived by its next event, as `docs/adr/0007` intends. | `Service::apply`, `ServiceView` | test: `link-domain-after-unlinking-all`, `publish-after-withdrawing-all`, `list-revived-service` |

### Profile

| Finding | Where | Verified |
| --- | --- | --- |
| The profile is not checked to exist; an update before creation makes a profile with that field. Created again, it is replaced. | `Profile::handle` | test: `update-display-name-without-profile`, `create-profile-again`, `read-profile-updated-without-creation` |
| Every update publishes its event, also without a change. | `Profile::handle` | test: `update-display-name-unchanged` |
| `PATCH /v0/profile` clears the display name to the empty string, the other fields to `null`; the profile then shows `displayName: ""`. | `patch_profile` | test: `clear-display-name-at-runtime`, `read-profile-after-updates` |
| Whether a runtime change is refused depends on the source of the last event, not on the configuration now. | `Profile::handle` | test: `update-display-name-of-profile-provisioned-later` |
| The profile is copied into the global configuration after every `PATCH` and at start (`query_profile`), which issuance and verification read; the code marks it as a temporary workaround. | `state.rs` | reading |

### Across the context

| Finding | Where | Verified |
| --- | --- | --- |
| `CONTEXT.md` names the aggregates of the context `IdentityProfile` and `DIDDocument`; the code has `Profile`, `Document`, `Service` and `Connection`. | `CONTEXT.md` | reading |
| The command enums of connections, documents and the profile deserialize untagged, which cannot tell variants of the same fields apart; nothing in production deserializes them. `ServiceCommand` does not deserialize at all. | `command.rs` | reading |
| Only connections have integration events. | `state.rs`, `integration_events.rs` | reading |

## 4. Findings about the tooling

- **Lint:** `esdm lint -d model` prints nothing for this model. It warns about an event no command publishes, so
  `DocumentDeleted` is left out of the model; `model_conformance::assert_inventory_except` checks that the code has
  the variant and the model does not.
- **Features split by configuration:** what the aggregate reads from its services or the configuration is not state.
  As for the profile of key management, the features of `document` are split, and `every_feature_of_document_is_run`
  checks that the split covers them all.
- **Fakes of the outside world:** the credential issuers of the connection scenarios are `wiremock` servers on
  `127.0.0.1` at random ports, so their URLs, DIDs and the error messages that name them are fixtures.
- **Scenario data:** the schemas are validated on the data as written, with placeholders, so every value that is a
  placeholder is a string in its schema; a decoded credential, which is an object, has no type in the schema.
- **Shared state of the tests:** the configuration and the Stronghold snapshot of the tests are shared by every test
  of the process. A test must not change the configured issuer key IDs: the secret manager of any test running then
  generates keys into the snapshot (section 2).
- **Query parameters and results** are not checked against schemas, as for the other contexts.

## 5. Event sizes and subjects

Events that could exceed 64 KiB, the size limit of an event in EventSourcingDB. The HTTP API takes request bodies of
up to 2 MiB (`max_request_body_bytes`).

| Event | Field | Realistic cause |
| --- | --- | --- |
| `connection` `added`, `synced` | `validations` | every presentation the issuer's DIDs link is recorded with each embedded credential twice, as JWT and decoded; a presentation may be up to 5 MiB, and one with a few credentials that embed images, as Open Badges do, exceeds 64 KiB. The content is chosen by the other organisation. |
| `service` `linked-domains-added`, `linked-domains-credentials-renewed`, `linked-domains-removed` | `resource` | one Domain Linkage Credential of about 1 KiB per linked origin and verification method of every document that can publish services, added keys included; with three keys, about 20 linked origins exceed 64 KiB |
| `document` `created`, `public-key-updated`, `did-web-overwritten`, `service-added`, `service-removed`, `public-key-added`, `public-key-removed` | `document` | every event carries the whole DID document; it grows with the linked origins, with the URL of every published presentation (about 80 bytes each) and with the added keys; some hundreds of presentations or origins exceed 64 KiB |
| `profile` `created`, `logo-updated` | `logo.uri` | a logo embedded as a `data:` URI |
| `service` `linked-verifiable-presentations-added`, `-removed` | `presentations`, `presentation_ids` | presentation IDs are chosen by the caller and not limited in length or number |

EventSourcingDB allows only `A-Za-z0-9_-` in the segments of a subject. No aggregate ID the context writes events
under has other characters:

| Aggregate | ID | Formed by |
| --- | --- | --- |
| `connection` | a UUID | `post_connection`; sync, accept and remove take the ID of the request, any string, but write only for an existing connection, so the aggregate is read under a caller's string and refused |
| `document` | a UUID | `initialize_documents`, or the ID of the document found in the read model |
| `profile` | `PROFILE-001` | `state::PROFILE_ID` |
| `service` | `linked-domains-service`, `linked-verifiable-presentation-service` | `state.rs`, by the kind of command |

Values in the events that would not fit a subject, should a new implementation use them as one: DIDs (`did:web:` with
`%3A` for a port), DID URLs (`#`), URLs and origins, presentation IDs (any string the caller chooses, `a b/c` in the
scenarios) and the key IDs of the Key Management System in `added_keys`.

## 6. Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| How are failures of external calls inside `handle` modelled? | An invariant per error variant that refuses the command, phrased over what the outside gives, with a constraint that describes the call, and scenarios against fakes. Outcomes that do not refuse are scenarios too. | Constraints without scenarios, as in the holder model | The code distinguishes them in `handle`; only an invariant lets a scenario expect a refusal. |
| How are refusals that no command of the aggregate causes modelled? | Where a history of events, even one no command writes, makes the check fail, an invariant with a scenario (`connection-has-url`, `document-has-did-method`, `select-method-without-algorithm`, `unlink-domain-without-credential-of-the-rest`). Where the code rules the failure out before, or only an inconsistent resource would cause it, the constraint `defensive-state-checks` without a scenario: `AddServiceError`, `GenerateDidError`, `ProduceDocumentError`, `DomainLinkageCredentialBuilderError`, `ServiceBuilderError`, `InvalidTimestampError`, and `NotFound` and `InvalidUrlError` of `remove-linked-domains` on a resource that is missing or holds an unreadable credential. | An invariant each | As in the holder model; a scenario needs a history that makes the check fail, and the last two would need fixtures of broken resources for refusals that share their variant with a tested rule. |
| How is `DocumentDeleted` handled? | Left out of the model; the inventory lists it as left out. | Model it and accept the warning; model a command for it | The lint must print nothing, and no command publishes it. |
| What is the command data of a service command? | What the aggregate receives, the lifecycle's additions included. | The request of the API | The aggregate decides on what the lifecycle fills in. |
| How are the fakes built? | Issuers: `wiremock` servers; presentations and credentials: signed in the test with the configured issuer key or an in-memory key; the secret manager: the one of the tests, with an unavailable method key or an empty key store. | Mocks of `IdentityServices` | The real services run, with their HTTP clients, validators and signing. |
| Which actors? | `api-client`, `instance` (start and maintenance, `Caller::Internal`), `public-resolver` (`/.well-known` and the published presentations) and `key-management`. | Roles | The context allows every caller. |
| Which state? | What the decisions compare; the profile keeps only its source. | The whole aggregate struct | As in the other models. |
| How deep are the schemas? | DID documents, verification methods, services and validation results are open objects with the properties the model refers to. | Full schemas of DID Core | The data are those of IdentityKit, which the context passes on. |
| Is `verify-linked-domains` a query? | A domain service, prose. | A query with scenarios | It reads the network and DNS, not a read model. |

## 7. Relations to other contexts

As before the cut-over; the "Where" column names the code since it (section 9). No context mapping: `esdm lint` warns about a mapping that no policy, event handler or read model crosses
(`orphan-context-mapping`), and these relations are calls, ports and reads of views. The model names them in constraints
and actors, as below. The one context mapping is `issuance-conforms-to-library-templates`.

What other contexts use of identity:

| Context | Use of identity | Where | Kind |
| --- | --- | --- | --- |
| key management | Before it deletes a key, it asks whether a document has the key as a verification method (`DocumentKeyUsage`). The model has it as the query `get-verification-method-of-key`, with the actor `key-management`. | `agent_application::document_keys` over `Identity::verification_method_of_key`, query `get-verification-method-of-key` | port of key management, implemented with this context's read model |
| issuance, verification, authorization, holder | They sign through the same `Subject`, whose signing cache this context points at the signing key of each algorithm and DID method. | `configuration::SubjectSigningCache`, chosen by `facade::Settings::new` | shared secret manager |
| issuance, verification | They read the display of the global configuration, into which this context copies the profile. | `configuration::ConfigurationDisplay`, chosen by `facade::Settings::new` | shared mutable configuration |
| event publishing | Connection integration events reach event publishing and server-sent events through the event bus. | event handlers `publish-connection-integration-events` and `forward-identity-integration-events`; `ConnectionBridge` in `agent_application/src/identity.rs` | integration events |
| application | Starts the context, runs the maintenance and the retry of unavailable keys, and accepts the stored events of the four retired aggregate types unread. | `agent_application/src/identity.rs`, `lib.rs`, `event_verification.rs` | wiring, start-up |

What identity uses of other contexts:

| Context | Use by identity | Where | Kind |
| --- | --- | --- | --- |
| key management | The keys of the Key Management System to add to the `did:web` document and to sign with (`KmsKeySource`, `signing_key`). | `bc_identity::key_source`, `agent_application::document_keys` | port of this context, implemented by key management |
| holder | The signed presentations to publish and serve (`HolderPresentations`, `signed_presentation`). The model names the holder's query `get-signed-holder-presentation` in the constraint `presentations-from-the-holder` of `add-linked-verifiable-presentations` and in the query `get-linked-verifiable-presentation`. | `bc_identity::services::LinkedVerifiablePresentationSource`, implemented in `agent_application::lib` | port of this context, implemented by holder |
| secret manager | The configured issuer keys, signing for verification methods, and DID resolution. | `agent_secret_manager::subject::Subject` | shared code |
| configuration | Public URL, DID methods, signing algorithms, displays, `overwrite_previous_did_web`. | `agent_shared::config` | configuration |

## 8. The new implementation: `bc-identity`

**State:** all four aggregates done: `profile`, `connection`, `document` and `service` (deciders, scenarios, read
models, facade, database tests), and cut over (section 9). This section describes step 2, when `bc-identity` was built
next to `agent_identity`; where the cut-over changed a decision, section 9 says so.

`bounded-contexts/bc-identity` implements the identity context a second time, on ArchitectureKit 1.0.2 and
EventSourcingDB 1.3.0, next to `agent_identity`, which the application kept running until the cut-over (step 2 of
`model/MIGRATION.md`). The model describes it. Its behaviour is the as-is behaviour, findings of section 3 included,
but for what `BEHAVIOUR-CHANGES.md` lists; `agent_identity` passed the model with the known differences listed there.
Both passed at commit `91624116`.

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Which subjects and event types? | `/identity/profile`, `/identity/connection/<id>`, `/identity/document/<id>`, `/identity/service/<id>`; `com.impierce.unicore.identity.<aggregate>.<event>`, annotated as `cloudevents.type` on the events of the model. | `/identity/profile/PROFILE-001` | The profile is one per instance; its ID is a constant that `create-profile` carries as data, so the subject names none. The service IDs (`linked-domains-service`, `linked-verifiable-presentation-service`) and the UUIDs of connections and documents are segments of a subject. |
| How is existence checked? | By the deciders from the events of the subject, with "state as read" on every command. A creation is refused on a subject that has one, every other command on a subject without one (I-B-1, I-B-2). | `on_pristine_subject`; reading the read model | As in the library and key management contexts; the read model lags, and a refusal names the error the model names. |
| In which order are refusals checked? | As `agent_identity` checks them, the new existence checks after: a runtime creation over a provisioned profile is refused with `ConfigurationConflict`, not `AlreadyCreated`. | Existence first | The scenario `create-profile-at-runtime-over-provisioned-profile` pins the order. |
| What does the start of the application do with the profile? | `Identity::ensure_profile` decides from the events of the profile and sends a command only for a field or source that differs (I-B-8). | Port `initialize_display` as is | The start must be idempotent: starting twice writes nothing the second time. |
| How is the copy of the profile into the global configuration kept? | The facade tells a `ProfileObserver` the profile, folded from its events, after `update_profile` and `ensure_profile`, the points at which `agent_identity` calls `query_profile`. `configuration::ConfigurationDisplay` copies it as `query_profile` does. The application chooses it at the cut-over. | A projection | The copy must follow the request that changed the profile before it answers, as today; a projection follows later. |
| How are the event schemas written? | `schemas.json`, the data schemas of all 25 events of the model; a test compares them, and the store registers those of the aggregates implemented. | The `Event` derive | The values in the events belong to other crates (`Logo` of `agent_shared`, IdentityKit's DID documents) and cannot derive `Schema`. |
| How does a command answer? | From the events it wrote or from the events of its subject, then it waits up to 5 seconds for its read model. | The read model | As in the other contexts. |
| Where do the calls to an issuer happen? | In the facade, before the decision: it authorizes, reads the connection from its events and refuses what the connection does not allow, fetches (`connection::Fetched`), then executes one decider built with what was fetched. A failed fetch of the metadata is part of what was fetched; the decider refuses with it after its own checks. | Calls inside the decider, as `bc-holder` does | The fetches gather input for one decision and do not depend on its outcome; a decider built with them is pure and repeatable. The order of refusals the scenarios pin down stays: existence and URL are checked before the fetch, then the metadata. |
| Where does the code that fetches and validates live? | `agent_identity::services::IdentityServices` (metadata, DID configuration, linked presentations) and the value types of the events (`Validation`, `PendingChanges`, `ConnectionDisplayProperties`) stay in `agent_identity`, which `bc-identity` depends on; the pure helpers (`display_of`, `domain_linkage_validations`) are ported. | Move them into `bc-identity` now | Moving them would change `agent_identity`, which the application runs, beyond what the step needs; the cut-over moves them and removes the dependency. |
| How are the fakes shared? | The fake issuers of the connection scenarios moved from the conformance tests of `agent_identity` into `agent_identity::test_fakes` (feature `test_utils`), which both crates use. | Copy them | One set of fakes keeps the two implementations checked against the same issuers. |
| Where do the reads of the secret manager of a document happen? | Inside the deciders of `create-document` and `update-public-keys`, which hold the services, as `bc-holder` keeps its calls inside. | Read the issuer keys in the facade before | Which keys are read depends on the state (the fixed algorithm of the document) and on the configuration, and the refusals (missing document, missing DID method, unsupported algorithm, missing key) interleave with the reads in the order the scenarios pin down. The reads change nothing outside. |
| How is the signing cache of the shared `Subject` kept? | The deciders write no cache. After every use case that changes the documents' keys or selections, and at start, the facade tells a `SigningCache` every document, and the keys it loaded; `SubjectSigningCache` does what `agent_identity::document::keys` does, through the functions that module now exposes (`synchronize_subject_with`, `set_loaded_keys`, `unavailability`, `signing_keys_of`, `load_key`, `signing_key`). | A projection | The cache must follow before the request answers, and a selection is refused while its key cannot sign, which a projection cannot tell. |
| Where does the code of the documents' keys live? | The decisions are ported into `bc-identity` (`document.rs`); the keys' bookkeeping in the `Subject` stays in `agent_identity::document::keys`, whose functions over an `IndexMap` of documents became public (no change of behaviour: `agent_identity` calls the same code). The state of a document is `agent_identity`'s `Document`, wrapped, so that its read model has the shape of the HTTP API and the cache functions take it. | Port all of `keys.rs` now | The functions are shared until the cut-over moves them. |
| Where does signing for linked domains happen? | Inside the deciders of `add-linked-domains` and `renew-linked-domains-credentials`, which hold the services and sign through the secret manager (`issue_linked_domains` of `agent_identity`). | Sign in the facade | The origins signed for are those of the state and the command, canonical and merged, and "nothing to do" (all linked already, nothing expiring) is decided before signing; signing outside would decide twice. A signature has no effect outside. |
| How does a use case on services answer when the documents cannot be synchronized? | `Ok(ServiceChange)`, with the failure in `documents_not_synchronized`, logged at `warn` (I-B-20). | A process manager; failing as before | The event is written; the answer must say so. The next use case or maintenance synchronizes, as before. |
| How are the IDs of services checked? | The two IDs are constants; commands take an `Id`, a segment of a subject. The scenario of a service ID that makes no DID URL was removed (I-B-19). | Keep any string and encode it into the subject | A string that makes no DID URL fragment is not a segment either; the facade never sends one. |
| How are the integration events of connections made? | `integration_events::cloud_event` turns a stored connection event into the `ConnectionIntegrationEvent` of `agent_identity` with the ID `connection:<id>:<sequence>`; `ConnectionIntegrationEvents` is a projection that counts the events of each connection and hands each integration event to an `IntegrationEventSink`; `Identity::start_connection_integration_events` starts it from the first event. Not wired. The integration event stream gives them the ID of their stored event; `cloud_event` and `AGGREGATE_TYPE` were removed after the removal of the previous foundation (`model/FINDINGS.md`, section 8). | Events with a caller | The events of `bc-identity` record no caller (I-B-12). |

### Per command: pure decision or call inside

| Command | Decision | External calls, where | Why |
| --- | --- | --- | --- |
| `create-profile`, `update-display-name`, `update-description`, `update-logo`, `update-country`, `update-source` | pure | none | The profile decides on its source and existence alone. |
| `add-connection` | pure, on what was fetched | facade, before: metadata, DID configuration, DID documents, linked presentations | The fetches gather input; the connection is read from its events and refused if it has one before anything is fetched. |
| `sync-connection` | pure, on what was fetched | facade, before, at the URL read from the events | As `add-connection`; existence and URL are refused before the fetch, as `agent_identity` refuses them before its calls. |
| `accept-connection-changes` | pure | none; the time comes from the clock of the facade | |
| `remove-connection` | pure | none | |
| `create-document` | call inside | the decider reads the public key of the configured issuer key of the fixed algorithm from the secret manager (`did:key`, `did:jwk`) | The read depends on the command and the configuration and is interleaved with three refusals. |
| `update-public-keys` | call inside | the decider reads the public key of each algorithm from the secret manager; the signing cache follows after the write (I-B-16) | The algorithms depend on the state; the refusals interleave with the reads. |
| `add-linked-domains`, `renew-linked-domains-credentials` | call inside | the decider signs a Domain Linkage Credential per origin and verification method through the secret manager; the facade fills in the verification methods from the `documents` read model before, and synchronizes the documents after | The origins to sign for are decided from the state. |
| `remove-linked-domains`, `remove-linked-verifiable-presentations` | pure | none; the facade synchronizes the documents after | |
| `add-linked-verifiable-presentations` | pure | the facade asks the holder for the signed presentations and reads the documents that can publish before; the decider validates the presentations against those documents, which reaches nothing outside | The holder's answers are input of one decision. |
| `overwrite-previous-did-web`, `update-document-status`, `add-service`, `remove-service`, `add-public-key`, `remove-public-key`, `select-signing-key`, `deselect-signing-key` | pure | the facade asks the `KeySource` for the key of `add-public-key` and the signing cache whether a selected key can sign before the decision, and tells the cache after | The key and its availability are input of one decision. |

### Event sizes, measured

| Event | What fits into 64 KiB | How measured |
| --- | --- | --- |
| `profile` `logo-updated` | a `data:` URI of about 65,000 bytes | database test `refuses_events_too_large_before_anything_is_written` |
| `document` `public-key-added` | 85 added P-256 keys besides the two issuer keys of a `did:web` document (about 750 bytes per method: the JWK and its ID in the method and in five relationships) | database test `refuses_a_document_too_large_for_an_event`; every document event carries the whole DID document, so services, origins and presentation URLs share the same 64 KiB |
| `service` `linked-domains-added` | 35 linked origins with the two issuer keys of a `did:web` document (70 Domain Linkage Credentials of about 0.9 KiB each); with three keys about 23 | database test `refuses_a_service_too_large_for_an_event`; `linked-domains-credentials-renewed` and `-removed` carry the same resource |
| `connection` `added` | 56 linked presentations of one small credential each (the presentation of the linked issuer of the fakes: an `OrganizationCredential` of a few claims, as JWT and decoded, about 1.1 KiB per validation) | database test `refuses_a_connection_too_large_for_an_event`; `synced` carries the same validations |

A credential with an embedded image, as Open Badges carry them, takes its size twice (JWT and decoded), so one badge of
32 KiB or more alone exceeds the limit. Payload changes that would raise the thresholds most, not made: not storing the
decoded credential next to its JWT (halves the size of every credential), storing the validations of linked
presentations without the credentials (the credentials can be fetched again), or only the outcome of each validation.

### Member order

| Place | Depends on member order? | What was done |
| --- | --- | --- |
| profile events | no | nothing |
| document events: the DID document | Served at `/.well-known/did.json` and in `GET /v0/documents`: the members of its objects (`publicKeyJwk`, services) come back in lexicographic order. Nothing hashes or signs the DID document, and the thumbprint of a key, its method ID, is computed from the JWK when it is added, not from what is read back. Arrays (methods, relationships, origins) keep their order. | Recorded; nothing to do |
| `added_keys`, `signing_methods` of a document | Their order is that of the events, not of an object in an event. | nothing |
| service events: the DID configuration resource (`/.well-known/did-configuration.json`) and the service entries | The Domain Linkage Credentials are JWT strings in an array, so their bytes and signatures stay; the members of the resource and of the entries come back in lexicographic order, which no verifier depends on. | Recorded; nothing to do |
| `connection` `added`, `synced`: the decoded credentials of linked presentations | No decision reads them; the HTTP API shows them. A client sees their members in lexicographic order, not in the order of the credential. The JWT of each credential, a string, keeps its bytes and signature. | Recorded; nothing to do |

### What a failing step leaves behind

| Use case | Steps | Left behind when a step fails |
| --- | --- | --- |
| `add_connection`, `sync_connection` | authorize (command, and the read of the answer); read the connection's events; fetch metadata, DID configuration, DID documents, presentations; decide; write | A refused question, a connection that refuses the command, or metadata that cannot be had: nothing fetched further, nothing written. A DID configuration or presentation that cannot be had is recorded in the event, as before. |
| `add_key_to_document` | find the `did:web` document; authorize; ask the `KeySource`; decide; write; load the key into the signing cache; tell the cache | The key source failing or the command refused: nothing written, the cache unchanged. |
| `add_linked_domains`, `renew` | authorize; lock; fill in the verification methods; sign inside the decision; decide the changes of the documents on the read model (`add_linked_domains` only); write; synchronize the documents | A key that cannot sign: refused, nothing written. A document that could not take the entry: refused, nothing written (I-B-34). Synchronization failing otherwise: the service event stays written, the answer says so (I-B-20). |
| `add_linked_verifiable_presentations` | authorize; lock; ask the holder; read the documents; validate; decide the changes of the documents; write; synchronize | The holder failing: nothing written; an invalid presentation refuses all; a document that could not take the entry refuses it (I-B-34). |
| `ensure_profile`, `ensure_documents` | read the events; send what differs | A command that fails ends the start; the commands before it stay written, and the next start continues from them. |

### Workarounds and sacrifices

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| `bc-identity` depends on `agent_identity` for the code that reaches outside and the value types of its events: `IdentityServices` (fetching issuers, DID resolution, validation of presentations), the signing of Domain Linkage Credentials, the keys' bookkeeping in the `Subject`, `Document`, `Service`, `Validation` and their parts. Some of their functions became public for it. | `Cargo.toml`, `agent_identity` | Moving them now would change the crate the application runs beyond what step 2 needs. | The cut-over moves them into `bc-identity` and removes the dependency, and with it `cqrs-es` from `bc-identity`. |
| The facade folds the events of a subject itself (`Inner::load`). | `facade.rs` | `Store::load` hands out no state outside a command. | A load of a state, as the key management context wishes too. |
| The service lifecycle reads the read models after the commands waited for them; the signing cache folds the events of every document after a key use case (since the review of the cut-over, I-B-18). | `facade.rs` | The documents of all subjects are needed; no event read spans them cheaply. | A read of the latest state of every subject below a root. |
| Hand-written `Event` and `Schema` implementations, the event type prefix repeated. | `schemas.rs`, `schemas.json` | As in the other contexts. | As the key management context wishes. |

### Wishes for ArchitectureKit and EventSourcingDB

- A load of the state of a subject outside a command, with the ID of its last event.
- A larger event, or events that hold a large value by reference within the database: credentials of linked
  presentations, DID documents and Domain Linkage Credentials outgrow 64 KiB with realistic data.
- An event type prefix on the `Events` enum and a schema for a foreign type at its use site.

### What is verified

| Test | Verified |
| --- | --- |
| `bc-identity` conformance (no database) | The 169 aggregate scenarios of the four aggregates against the deciders (the three features of `document` with their services; connections against the fake issuers; services against the fake presentations and a secret manager with an unavailable key), the 49 read-model scenarios against the projections and queries in the shapes of the HTTP API, the event types and commands against the model, `schemas.json` and the registered schemas equal to the model's, the scenario data against both, coverage, the entries with scenarios of `BEHAVIOUR-CHANGES.md`. |
| `agent_identity` conformance | The same scenarios against `agent_identity`, with the known differences of I-B-1 to I-B-6, and that list against the file. |
| Database tests (EventSourcingDB 1.3.0 binary), `eventsourcingdb_tests.rs` | Every use case of the facade with subject and type of the written events; the profile observer told; creation once under concurrency (profile, connection); the idempotent starts (profile twice; documents twice, with an added key and a service, disabled and enabled again, a drifted public URL refused); size refusals at measured thresholds with nothing written; authorization before every external call (issuer, holder, key source, signer) with nothing written; a failing signer and a failing holder; a failing synchronization answered honestly; the integration events of connections from the first event; the signing cache following selection and deselection; the read models rebuilt on a new start. |

Not verified: the facade behind the HTTP routes and the application (the cut-over); several instances on one database;
a database restart while projections run; the hourly maintenance as a task and the retry of unavailable keys
(`spawn_maintenance`, `spawn_key_retry`), which are not ported; `verify_linked_domains` (`lifecycle::verify`), a
domain service without events, not ported.

### For the cut-over

Done; section 9 says how. The list as it was written at step 2:

- Route the identity handlers of `agent_api_http` to `Identity`; keep request and response bodies (the DTOs of
  `responses.rs` are the shapes of today). `POST /v0/connections` keeps generating the ID and normalizing the URL.
- Start the context in `agent_application` with `SubjectSigningCache` on the shared `Subject` and
  `ConfigurationDisplay`, replacing `initialize`: `ensure_profile` (first display, provisioned or not),
  `ensure_documents` (refusing to start as before), `renew_existing_linked_domains_credentials` after an overwrite,
  `maintain_services`; spawn the hourly maintenance and the retry of unavailable keys again (port `spawn_key_retry`,
  for which `agent_identity::document::keys::signing_key` is public).
- Adapt `Identity::verification_method_of_key` to `bc_key_management::usage::KeyUsage`, the holder's presentations to
  `LinkedVerifiablePresentationSource`, and key management's signing keys to `KeySource`, as today.
- Start `start_connection_integration_events` with a sink into the event bus, replacing the `cqrs-es` query of
  connections; port `lifecycle::verify` for `GET /v0/verify-linked-domains`.
- Add the projections to `/readyz` through `supervision()`; register the identity schemas.
- Move what `bc-identity` uses of `agent_identity` into it and remove `agent_identity`, its event verification at
  start and its tables or collections.
- Answer `ServiceChange::documents_not_synchronized` in the routes of services (today: an error after the write).
- What breaks for existing deployments when identity's old events are not carried over: the profile set at runtime is
  replaced by the configured display; the documents are created anew, so a `did:key` or `did:jwk` DID stays the same
  only if the issuer keys are, while the `did:web` is the same DID but loses its added keys of the Key Management
  System, its selected signing keys and its services until they are added again; linked domains and published
  presentations are gone (`/.well-known/did-configuration.json` answers `404`) until linked and published again, and
  the published Domain Linkage Credentials are no longer served; connections are gone. Carrying the events over (an
  import of the old events into the new subjects, with the data of the model, which are the same) would avoid all of
  it; it is a decision of the team.
- What breaks for other contexts: none while `agent_identity` runs; after the cut-over, key management asks the new
  context which key a method uses (keys added before are gone if the events are not carried over, K-B-15), and
  issuance, verification and holder sign through the cache that `SubjectSigningCache` keeps.

## 9. Cut-over

Step 3 of `model/MIGRATION.md`: the routes of `agent_api_http/src/v0/identity` call `bc_identity::facade::Identity`;
the application starts the context on EventSourcingDB and runs its maintenance, the retry of signing keys and the bridge
of its integration events (`agent_application/src/identity.rs`); key management's `KeyUsage`, identity's `KeySource`
and the holder's presentations are implemented over the facades in the composition root; `agent_identity` (the
`cqrs-es` aggregates, command handlers, views, queries, state, service lifecycle and its conformance tests) is deleted.
The last commit at which both implementations passed is `91624116`; the `beta` branch is the reference for the
behaviour before. What a client or operator observes differently is in `BEHAVIOUR-CHANGES.md`, section "Cut-over".

### Decisions

| Question | Decision | Alternative not taken | Why |
| --- | --- | --- | --- |
| Where do the code that reaches outside, the value types and the test fakes go? | Into `bc-identity`, with `git mv` where a file moved whole: `services.rs`, `dns.rs`, `web.rs`, `key_source.rs`, `keys.rs` (was `document/keys.rs`, without the use cases on `IdentityState`), `test_fakes.rs`; the value types of the aggregate files into `values/connection.rs`, `values/document.rs` and `values/service.rs` (was `*/aggregate.rs`, the aggregates removed), which return the error enums of `bc-identity`, so the conversions from those of `agent_identity` are gone. `lifecycle::verify` became `verification.rs`; `ConnectionIntegrationEvent` moved into `integration_events.rs`. | A crate of its own for the values | One crate per bounded context, as for the library and key management. |
| How do the routes reach the context? | `IdentityState` in `agent_api_http/src/v0/identity/state.rs`: the facade and the checker, which a deployment may replace; errors of the facade are mapped directly in `error.rs`. The response types of the routes stay in `agent_api_http`, built from the DTOs of `bc-identity`, so the OpenAPI schemas keep their names (`Connection`, `Profile`, `Document`, `SigningKey`, ...). | The DTOs of `bc-identity` as OpenAPI schemas | The schema names and descriptions are those of the routes; the DTOs serve the conformance tests too. |
| How does a change of the services answer when its documents could not be synchronized (I-B-20)? | `500` `identity#documents-not-synchronized`, with a message that the change was carried out, listed in the OpenAPI documents (I-B-27). | `204`, logging only; `202` | The caller learns that the DID documents do not show the change yet, and that repeating the request changes nothing; every change of the services is idempotent. |
| How does the application keep the process-local state other contexts read? | `facade::Settings::new` builds the settings with `SubjectSigningCache` on the subject of the services and `ConfigurationDisplay`; the settings that keep none (`Settings::isolated`, `NoSigningCache`, `NoProfileObserver`) exist only under `cfg(test)` or the feature `test_utils`, so a production build cannot choose them. | A `Default` for `Settings`; the application choosing the two | No way to start the context without the cache by accident. |
| How does the start work? | `identity::ensure` in the application: `ensure_profile` with the first display and whether it is provisioned, `ensure_documents` with the configuration and the key source, `renew_existing_linked_domains_credentials` after an overwrite and `maintain_services` (a failure of either logged at `warn`, I-B-34); a failure of the profile or the documents ends the start. The context starts after the holder context, whose presentations it publishes, and before the key management context, which asks it whether a key is in use. | Port `initialize` as is | Idempotent, decided from the events (I-B-8); the order of the steps is that of `initialize`. |
| How do the background tasks run? | `IdentityTasks` in the application: the hourly maintenance and the retry of signing keys as tasks, and the bridge as a projection, all on a child token of the context's, which the router keeps; the retry asks the facade (`retry_unavailable_keys`), which holds a lock of the documents' keys while it changes the cache, as `document_keys_lock` did. The loops are generic over what they maintain and retry, so their tests run on a paused clock with fakes. | Tasks inside the facade | The timing is the application's; the facade offers the use cases. |
| How do the connection integration events reach the event bus? | `ConnectionBridge`, a projection of ArchitectureKit on the connection events (`Identity::start_connection_projection`), marked as a bridge that goes with the event bus: it counts the events of each connection from the first and publishes those after the revision of the `connections` read model at start, as `TemplateBridge` does; the event projector of `connection` only documents them (`EventProjector::documented`). The projection `ConnectionIntegrationEvents` and the sink of step 2 are removed. The cut-over of event publishing removed the bridge (`model/event-publishing/FINDINGS.md`, section 10); `Identity::start_connection_projection` and `Identity::connections_view`, which only it used, were removed after the removal of the previous foundation (`model/FINDINGS.md`, section 8). | The projection of step 2 with a sink | One bridge per context, in the application, as for the templates. |
| What becomes of the stored events of `agent_identity`? | They stay in the event store, unread; the verification of persisted events accepts `profile`, `connection`, `document` and `service` unread (`retired`); since the removal of the event store UniCore neither opens nor checks it (`model/BEHAVIOUR-CHANGES.md`, B-36). | Carry them over | By decision of the team for every context; what is lost and the operator's steps are in I-B-23 and the migration guide. |
| What do the model's annotations name? | `unicore.rust-type`, `unicore.rust-views`, `unicore.crate` and `unicore.rust-fn` name `bc-identity`; `unicore.event-type` and `unicore.event-version` are removed; `unicore.aggregate-type` stays, as the retired aggregate types. | Keep the names of `agent_identity` | As for the holder, library and key management. |
| Which tests need a database? | All database tests of `bc-identity`, the routes in `agent_api_http` (one database per test), the read-model scenarios through HTTP (`agent_api_http/tests/identity.rs`) and the application tests run in every test run; `docker-tests` of `bc-identity` keeps `runs_on_a_database_in_a_container`. | Behind `docker-tests` | As decided for the holder. |

### Workarounds and findings

| What | Where | Why | What would remove it |
| --- | --- | --- | --- |
| The code moved from `agent_identity` did not follow the lints of the workspace; it was changed where the lints asked (`# Errors` and `# Panics` sections, `#[must_use]`, `Box::pin` of two large futures, `normalized` takes a slice); the descriptions the OpenAPI documents publish keep their wording under an allowed `doc_markdown`, and the test fakes allow the documentation lints. | `bc-identity` | The OpenAPI documents stay unchanged. | Rewording them in a change of the API's documentation. |
| `IdentityServices::now`, the time of the validations of linked presentations, is fixed under the feature `test_utils`, which the dev-dependencies of the application enable, so the tests of the workspace never run the code path of production there (finding of section 3). | `services.rs` | Kept as it was; the connection scenarios depend on it. | A clock in `IdentityServices`, as the facade has one. |
| The bridge and the read models count or fold every connection event from the first at every start. | `agent_application/src/identity.rs`, `projections.rs` | The IDs of the integration events need the sequence of each connection. | A position of the bridge kept in EventSourcingDB, as for the templates. |
| A connection event written but not yet bridged when a process stops is published by no instance (I-B-31). | `agent_application/src/identity.rs` | The bridge keeps its position in memory, as the template bridge does. | A position of the bridge kept in EventSourcingDB, or the event bus served from EventSourcingDB (step 8). |
| Every instance runs the hourly maintenance, and with it the renewal and synchronization of the services. | `agent_application/src/identity.rs` | As before; the lock of the service lifecycle is per instance. | A process manager with a position in EventSourcingDB, or one instance per database. |
| Every instance publishes every connection integration event to its own event bus, so a consumer of several instances gets one copy per instance with the same ID; before, with PostgreSQL, only the writing instance published (I-B-31). | `agent_application/src/identity.rs` | The bridge reads all connection events; it cannot tell which instance wrote one. | The event bus served from EventSourcingDB (step 8), or a bridge with a position kept in EventSourcingDB that one instance runs. |
| The signing cache of an instance follows changes of keys and selections that another instance made only at its own next key use case, retry of an unavailable key or restart, when it folds the document events again; as before, where the code said it assumes a single instance. | `facade.rs` | The cache is process-local, and nothing tells an instance of another's writes but the projections. | A projection of the document events that tells the cache, under the lock of the documents' keys. |
| The signing cache is told every document folded from all document events after each key use case, at start and on each retry, not from the `documents` read model, which may lag (I-B-18). | `facade.rs` | `Store::load` hands out no state of all subjects below a root. | A read of the latest state of every subject below a root (wish of section 8). |
| `bc-identity` depends on `cqrs-es` only through `agent_shared` (configuration, authorization of commands and queries) and `shared-kernel` (authorization, the event bus's `CloudEvent`, `IntegrationEvent`), as `bc-library` and `bc-key-management` do. | `Cargo.toml` | Those crates hold the `cqrs-es` parts of every context still on it. | Step 9 of `model/MIGRATION.md`. |

Wishes for ArchitectureKit and EventSourcingDB, beyond those of section 8: a position of a projection kept in
EventSourcingDB, so that a bridge publishes once per event across restarts and instances; an event of more than 64 KiB
for the DID documents and Domain Linkage Credentials, which grow with keys and linked domains.

### Ported tests

The tests of `agent_identity` that the cut-over deleted, gone through one by one, and those of the other crates that
used it. Each is (a) covered by a scenario of the model or a test of `bc-identity`, (b) ported, or (c) no longer
applicable.

| Group of tests | Tests | (a) covered | (b) ported | (c) not applicable | Covered by, ported to, or why not applicable |
| --- | --- | --- | --- | --- | --- |
| `connection/aggregate.rs` | 8 | 8 | 0 | 0 | `add-connection-of-issuer-with-unverifiable-linkage`, `sync-connection-with-changes`, `add-connection-without-did-configuration`, `sync-connection-without-did-configuration`, `sync-connection-with-unavailable-did-configuration`, `accept-connection-changes`, `remove-connection`, `remove-removed-connection` |
| `document/aggregate.rs` | 22 | 22 | 0 | 0 | `create-did-web-document`, `create-did-key-document`, `create-did-jwk-document`, `update-public-keys-of-did-web-document`, `update-public-keys-keeps-added-keys`, `disable-document`, `enable-document`, `add-service`, `add-public-key`, `add-public-key-again`, `add-public-key-without-algorithm`, `add-public-key-to-did-key-document`, `remove-public-key`, `remove-configured-issuer-key`, `remove-selected-public-key`, `select-added-key`, `select-selected-key-again`, `select-unknown-method`, `select-method-without-algorithm`, `deselect-signing-key`, `deselect-without-selection`, `overwrite-other-did`, `overwrite-did-web-with-added-key-and-services` |
| `service/aggregate.rs` | 17 | 14 | 2 | 1 | `link-domain`, `link-domains-out-of-order`, `link-further-domain`, `link-linked-domain-again`, `link-without-origin`, `renew-credentials`, `renew-credentials-with-other-methods`, `unlink-domain`, `unlink-last-domain`, `unlink-unlinked-domain`, `unlink-without-linked-domains`, `withdraw-presentation`, `withdraw-presentations-in-published-order`, `publish-after-withdrawing-all` with `list-revived-service`; ported in `values/service.rs`: `applying_presentation_deltas_keeps_order_and_skips_published_ones` (on the methods the decider and the projection share), `presentation_url_treats_the_id_as_one_encoded_path_segment`. (c): `persisted_service_events_rebuild_the_same_aggregate_and_projection` compared the aggregate with its view (`cqrs-es` plumbing; one fold per read model now, the replay covered by `link-domain-after-unlinking-all`). |
| `profile/aggregate.rs` | 6 | 6 | 0 | 0 | `create-profile`, `update-display-name-at-runtime`, `update-display-name-of-provisioned-profile-at-runtime`, `update-display-name-of-provisioned-profile-by-configuration`, `update-source-of-provisioned-profile`, `read-profile-after-updates` |
| `service/event.rs` | 2 | 0 | 0 | 2 | An equality of service events that ignored the resource, for the `cqrs-es` test framework, which compared re-signed credentials; the events of `bc-identity` compare whole. |
| `service/lifecycle.rs` | 1 | 0 | 1 | 0 | `linked_domains_due_for_renewal_with_a_key_that_cannot_sign_do_not_fail_maintenance` in `keys_tests.rs`, now also that the published credentials stay |
| `integration_events.rs` | 2 | 0 | 2 | 0 | `an_added_connection_is_an_invitation`, `a_synced_connection_is_established_and_a_removed_one_is_not_published` in `integration_events.rs` |
| `tests/profile_initialization.rs`, `tests/profile_reconciliation.rs` | 8 | 0 | 8 | 0 | `profile_start_tests.rs`, with the settings of the application (`ConfigurationDisplay`), the histories written as events; `querying_a_missing_profile_leaves_the_configured_display_unchanged` is `a_missing_profile_leaves_the_configured_display_unchanged` |
| `document/keys.rs` | 25 | 0 | 25 | 0 | `keys_tests.rs`, on the facade with a database and the signing cache of the subject; the errors are those of the facade |
| `services.rs`, `dns.rs`, `document/web.rs` | 43 | 0 | 43 | 0 | moved with the files, unchanged |
| `conformance.rs` | 18 | 13 | 4 | 1 | the tests of `bc-identity/src/conformance.rs` (names, coverage, scenario data, the aggregates' features); the four read-model tests through HTTP in `agent_api_http/tests/identity.rs`. (c): `known_differences_are_documented` compared `agent_identity` with the model. |
| **`agent_identity`, all** | **152** | **63** | **85** | **4** | |
| `agent_api_http` `v0/identity/error.rs` | 10 | 0 | 10 | 0 | into 9 tests of the problem details of the errors of `bc-identity`, the new variants included; `AddKeyError`, `DidWebDocumentError`, `SelectSigningKeyError` and `ServiceManagementError` are variants of `IdentityError` now |
| `agent_api_http` `v0/identity/connections` | 15 | 1 | 14 | 0 | the URL tests unchanged; the routes on a database of their own. (a): `removed_connection_stays_hidden_after_repository_round_trip`, which wrote a view directly, by `a_removed_connection_is_no_longer_listed` |
| `agent_api_http` `v0/identity/documents`, `services` | 29 | 0 | 29 | 0 | the same requests on the facade with a database per test; the routes of documents (and of connections and the profile) run with the isolated settings, without a signing cache, so every key can sign there, while those of services run with the signing cache of their subject; the cache behind the key routes is tested in `keys_tests.rs` and in the application (`signs_through_the_cache_after_the_start_and_after_key_changes`, `a_key_that_cannot_sign_cannot_be_selected`); the hourly task of `automatic_renewal_only_runs_near_expiry_and_stops_after_removal` is tested in the application (`maintains_every_hour_and_logs_a_failure`), the renewals with `maintain_services` (`maintenance_renews_only_near_expiry_and_stops_after_removal`) |
| `agent_api_http` `tests/profile.rs` | 4 | 0 | 4 | 0 | on a database each; one test added for `404` before the profile exists |
| `agent_application` (`integration_projector.rs`, `tests/common/mod.rs`) | 2 | 0 | 2 | 0 | the connection projector documents and projects nothing; the restart flow adds and selects the key through the facade (Docker only) |

Unrecorded differences found by the ported tests: none.

New tests at application level: a key that cannot sign cannot be selected (`a_key_that_cannot_sign_cannot_be_selected`);
the issuance signer follows the start, a selection and a deselection
(`signs_through_the_cache_after_the_start_and_after_key_changes`); the bridge publishes only events after the start,
numbered per connection (`the_application_bridges_the_connection_events_after_its_start`); `/readyz` answers `503` once the
projections of the context stopped (`the_application_is_not_ready_while_the_projections_of_the_identity_context_do_not_run`,
added by the review of the cut-over); identity events are retired
(no test: `retired_identity_events_are_accepted_unread` went with the check of the event store, `model/BEHAVIOUR-CHANGES.md`, B-36).
Since the cut-over of event publishing there is no bridge: the test named after it reads the connection events from
the integration event stream, with the IDs of their stored events (`model/event-publishing/BEHAVIOUR-CHANGES.md`,
P-B-1).

Verified: `cargo test --workspace` with the binary of EventSourcingDB 1.3.0; clippy of the workspace; the OpenAPI
documents regenerated (changes: the `413` descriptions of seven routes, a `500` of the four changes of services; at
the review of the cut-over: the `404` of `update_profile`, the `413` of `remove_linked_domains` reduced to the request
body, the `413` of `add_linked_domains` and `add_linked_verifiable_presentations` extended to the DID document); the
read-model scenarios through the HTTP API; the integration events documentation unchanged.

Not verified:

- the restart flow of the application with the event stores Postgres and MongoDB (Docker only, not available where this
  was written), and the container path of the database tests;
- the steps of the migration guide against an instance written by an earlier release; they follow from the code (the
  start creates what the configuration describes; adding a key names its method by the thumbprint of its public key);
- several instances on one EventSourcingDB, and a reconnect of the bridge after EventSourcingDB went away;
- SSE catch-up with the event store MongoDB.

### Open questions of the team

- **I-B-17**, decided by the review of the cut-over: a `did:key` or `did:jwk` document gets the DID of the
  configured issuer key at every start, so a changed key gives it a new DID, as before the migration; what was selected
  under the earlier DID is deselected.
- **The start's handling of a provisioned profile:** a provisioned display overwrites every field of the profile that
  differs at every start, also changes made while the profile was not provisioned; a display that is no longer
  provisioned replaces a provisioned profile with the default display, and without a display the profile is cleared to
  an empty display name. Kept as it was (I-B-8 only stopped the writes of what does not differ); whether the start
  should rather keep what the profile has is open.
