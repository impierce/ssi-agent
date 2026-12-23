# AI Context & Code Navigation

This guide helps AI agents and developers navigate the ssi-agent codebase by mapping domain concepts to implementation patterns and code locations.

## Architecture Overview

UniCore uses **domain-driven design (DDD)** with the **CQRS-ES pattern** (Command Query Responsibility Segregation + Event Sourcing):

- **Bounded Contexts**: Organized as separate crates (e.g., `agent_issuance`, `agent_holder`). Each context owns its domain model, commands, queries, and events.
- **CQRS**: Commands modify state, queries read state. Separated for clarity and independent optimization.
- **Event Sourcing**: All state changes are captured as immutable events. State is reconstructed by replaying events. Enables audit trails, temporal queries, and event-driven integration.
- **Aggregates**: Domain-driven design root entities that group related data and enforce business invariants.

## Bounded Context Mapping

Find where domain concepts live in code:

| Context               | Domain Focus                        | Primary Aggregates                    | Key Files                                               |
| --------------------- | ----------------------------------- | ------------------------------------- | ------------------------------------------------------- |
| `agent_issuance`      | Issuance Flow, Credential Offer     | `Offer`, `Credential`                 | `src/offer/aggregate.rs`, `src/credential/aggregate.rs` |
| `agent_holder`        | Holder, Wallet, Credential Storage  | `Holder`, `CredentialContainer`       | `src/holder/aggregate.rs`                               |
| `agent_verification`  | Verification, Presentation          | `Presentation`, `VerificationRequest` | `src/presentation/aggregate.rs`                         |
| `agent_authorization` | OAuth2, SIOP v2                     | `OAuth2AuthorizationRequest`          | `src/domain/oauth2_authorization_request/`              |
| `agent_identity`      | DID, Profile, Service               | `IdentityProfile`, `DIDDocument`      | `src/document/aggregate.rs`, `src/profile/aggregate.rs` |
| `agent_api_http`      | HTTP API, Handlers, Routing         | N/A (presentation layer)              | `src/handlers.rs`, `src/v0/`                            |
| `shared-kernel`       | CQRS Patterns, Dependency Injection | N/A (infrastructure)                  | `src/application_service.rs`, `src/command_handler.rs`  |

## Key Architectural Patterns

### Events

Events represent domain facts (e.g., `CredentialIssued`, `PresentationVerified`). Named in past tense. Each event is immutable and belongs to an aggregate.

**Location**: `src/domain/*/events.rs` or inline in aggregate files.

### Commands

Commands request a state change (e.g., `IssueCredential`, `VerifyPresentation`). Handled by an aggregate which either succeeds or fails atomically.

**Pattern**: Agent receives command → applies to aggregate → emits events → persists.

### Queries

Queries read state via projections (read models). CQRS separates reads from writes for independent optimization.

**Location**: Usually in `src/queries/` or service layer files.

### Aggregate Pattern

Aggregates group related entities under a root entity. The root enforces business rules and only the root is directly mutable from outside.

**Example**: `Offer` aggregate (in `agent_issuance`) contains offer metadata, credential templates, and issue state.

## Persistence Layer

- **Write Model**: Event store (PostgreSQL via `cqrs-es` crate)
- **Read Model**: Projections that materialize events into queryable views
- Both live in `infrastructure/stores/` (Postgres adapter)

## Cross-Context Integration

Contexts communicate via:

1. **HTTP (API boundary)** — External consumers call REST endpoints
2. **Events** — Published via event publisher (HTTP or NATS)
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
bound to its key, on the same status-list entry. `IssuanceState::signing_at_creation` decides per template;
by default no template's credentials are (`agent_issuance/src/application/signing_at_creation.rs`).
_Avoid_: pre-signing, eager issuance

**Credential Offer String**:
The `openid-credential-offer://…` value a wallet consumes, which a QR code encodes.
_Avoid_: offer link, offer URL, offer URI

### Library

**Template Origin**:
Where a template was imported from: `publisherUri` (who published it), `sourceTemplateId` there, and `digest` of the
public content at import time (`agent_library/src/template/origin.rs`). Not the same as
`source_template_id`, which names the local template a local copy was made from.
_Avoid_: source template, parent template

**Public Content**:
The fields of the public template projection without `id` and `modifiedAt`; the input of the origin digest
(`PublicTemplateContent::digest` in `agent_library/src/template/public_content.rs`). See ADR 0010.

### Deployment

**Operator**:
Whoever runs a deployment and is responsible for its infrastructure: the hosting provider of a hosted
deployment, the tenant's own IT of a self-hosted one. A caller of its own, never a user, service account
or role. See ADR 0013.
_Avoid_: for a tenant's administrators, who are administrators

**Tenant**:
The organisation that uses a deployment, acting through its users and service accounts and the roles
they hold.

**Administrator**:
A tenant user who manages the deployment's content and integrations through the roles they hold, up to
the Superadministrator. Never the operator.
_Avoid_: operator

**Provisioned Resource**:
A resource the operator created, through the operator API or provisioning configuration. Works like any
other resource of its kind, is visible to the tenant with `provisioned: true`, and only the operator may
change or remove it.
_Avoid_: managed, system, internal

## When to Update This Guide

Update when:

- Adding or renaming a bounded context
- Introducing new architectural patterns
- Clarifying how concepts map to code
- Adding new aggregates or command types

---

**Last updated**: 2026-06-17
