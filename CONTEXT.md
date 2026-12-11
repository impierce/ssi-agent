# AI Context & Code Navigation

This guide helps AI agents and developers navigate the ssi-agent codebase by mapping domain concepts to implementation patterns and code locations.

## Architecture Overview

UniCore uses **domain-driven design (DDD)** with the **CQRS-ES pattern** (Command Query Responsibility Segregation + Event Sourcing):

- **Bounded Contexts**: Organized as separate crates (e.g., `bounded-contexts/bc-issuance`, `bounded-contexts/bc-holder`). Each context owns its domain model, commands, queries, and events.
- **CQRS**: Commands modify state, queries read state. Separated for clarity and independent optimization.
- **Event Sourcing**: All state changes are captured as immutable events. State is reconstructed by replaying events. Enables audit trails, temporal queries, and event-driven integration.
- **Aggregates**: Domain-driven design root entities that group related data and enforce business invariants.

## Bounded Context Mapping

Find where domain concepts live in code:

| Context               | Domain Focus                        | Primary Aggregates                    | Key Files                                               |
| --------------------- | ----------------------------------- | ------------------------------------- | ------------------------------------------------------- |
| `bc-issuance`         | Issuance Flow, Credential Offer     | `Offer`, `Credential`, `PublicOffer`, `Reissuance`, `Nonce`, `StatusList`, `ServerConfig` | `src/offer.rs`, `src/credential.rs`, `src/flows.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-holder`           | Holder, Wallet, Credential Storage  | `ReceivedOffer`, `HolderCredential`, `Presentation` | `src/received_offer.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-verification`     | Verification, relying party         | `AuthorizationRequest`                | `src/request.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-authorization`    | OAuth 2.0 authorization server      | `Client`, `OAuth2AuthorizationRequest`, `AuthorizationCode`, `AccessToken` | `src/request.rs`, `src/code.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-identity`         | DID, Profile, Service, Connection   | `Profile`, `Document`, `Service`, `Connection` | `src/document.rs`, `src/profile.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `agent_api_http`      | HTTP API, Handlers, Routing         | N/A (presentation layer)              | `src/lib.rs`, `src/v0/`                                 |
| `bc-library`          | Templates, Catalogs                 | `Template`, `Catalog`                 | `src/template.rs`, `src/catalog.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-key-management`   | Key providers, Keys                 | `KeyProvider`, `Key`                  | `src/key.rs`, `src/key_providers.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `bc-event-publishing` | Event publishers, integration event stream | `EventPublisher`              | `src/publisher.rs`, `src/stream.rs`, `src/facade.rs` (on ArchitectureKit and EventSourcingDB) |
| `shared-kernel`       | Authorization, integration events   | N/A (infrastructure)                  | `src/authorization.rs`, `src/integration_event.rs`, `src/event_bus.rs` |

## Key Architectural Patterns

### Events

Events represent domain facts (e.g., `CredentialIssued`, `PresentationVerified`). Named in past tense. Each event is immutable and belongs to an aggregate.

**Location**: the file of their aggregate in the crate of its context, with the state and the deciders (e.g., `bounded-contexts/bc-issuance/src/offer.rs`).

### Commands

Commands request a state change (e.g., `IssueCredential`, `VerifyPresentation`). Each is decided by a decider of its aggregate: a function of the command and the state read from the events of the subject, which answers the events to write or a refusal.

**Pattern**: Facade (`src/facade.rs`) receives command → reads the state of the subject → decider answers events → ArchitectureKit writes them in one request, on the condition that the subject is as read.

### Queries

Queries read state via projections (read models). CQRS separates reads from writes for independent optimization.

**Location**: `src/queries.rs` of a context, over the read models that `src/projections.rs` builds; `bc-event-publishing` has both in `src/read_model.rs`.

### Aggregate Pattern

Aggregates group related entities under a root entity. The root enforces business rules and only the root is directly mutable from outside.

**Example**: `Offer` aggregate (in `bc-issuance`) contains offer metadata, the IDs of its templates and credentials, and issue state.

## Persistence Layer

- **Write Model**: Events in EventSourcingDB, written by the deciders of each context through ArchitectureKit, with a
  precondition on the subject they read
- **Read Model**: Projections of each context that observe EventSourcingDB and keep their read models in memory
- What every context shares lives in `infrastructure/stores/eventsourcingdb`; see
  [ADR 0013](docs/adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md)

## Cross-Context Integration

Contexts communicate via:

1. **HTTP (API boundary)** — External consumers call REST endpoints
2. **Events** — Integration events from the integration event stream of `bc-event-publishing`, delivered by event publishers (HTTP or NATS) and `GET /v0/events`
3. **Queries** — Read-only access to specific data

No direct database access between contexts; all coupling is intentional and explicit.

## Language

Terms with a fixed meaning in this codebase. Pick these words; avoid the alternatives.

### Issuance

**Credential Offer**:
The unit a wallet redeems: one holder, one pre-authorized code, one issued credential. Offers are
not shared between holders: an offer belongs to the holder of its first verified Credential Request,
identified by the DID of the key its proof is signed with.
_Avoid_: invitation, link

**Public Offer**:
One offer for one template whose schema fixes every claim, redeemable by any number of wallets for
identical content. The complement of batch issuance.

**Batch Issuance**:
Creating one credential and one offer per row of caller-supplied claims for a single template. A
batch is an application-level orchestration, not an aggregate: it keeps no state and emits no
events of its own; the resulting credentials and offers are the only record.
_Avoid_: bulk import, mass issuance, batch aggregate

**Row**:
One entry of a batch: the claims for one holder, optionally with the holder's email address.
_Avoid_: item, record, entry

**Claims**:
The object a holder's credential asserts, validated as-is against the template schema. A template
schema describes claims only, never the credential envelope (`credentialSubject`, `type`, `@context`).
_Avoid_: credential subject, payload, data

**Verify Run**:
A batch evaluated for validity and authorization without creating anything. A query, so it leaves
no events.
_Avoid_: dry run, preview, validation-only mode

**Signing at Creation**:
Signing a credential, without holder binding, and giving it its status-list index when it is created,
so it is Issued without a wallet redeeming its offer. A wallet that redeems the offer gets it signed again,
bound to its key, on the same status-list entry. The `SigningAtCreationPolicy` of the issuance context decides per
template; by default no template's credentials are (`bounded-contexts/bc-issuance/src/templates.rs`).
_Avoid_: pre-signing, eager issuance

**Credential Offer String**:
The `openid-credential-offer://…` value a wallet consumes, which a QR code encodes.
_Avoid_: offer link, offer URL, offer URI

### Library

**Template Origin**:
Where a template was imported from: `publisherUri` (who published it), `sourceTemplateId` there, and `digest` of the
public content at import time (`bounded-contexts/bc-library/src/origin.rs`). Not the same as
`source_template_id`, which names the local template a local copy was made from.
_Avoid_: source template, parent template

**Public Content**:
The fields of the public template projection without `id` and `modifiedAt`; the input of the origin digest
(`PublicTemplateContent::digest` in `bounded-contexts/bc-library/src/public_content.rs`). See ADR 0010.

## When to Update This Guide

Update when:

- Adding or renaming a bounded context
- Introducing new architectural patterns
- Clarifying how concepts map to code
- Adding new aggregates or command types

---

**Last updated**: 2026-12-10
