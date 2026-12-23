# ADR 0013: Operators Provision the Deployment, Tenants Own Its Content

**Status**: Proposed  
**Date**: 2026-12-01  
**Context**: Who may set up a deployment's infrastructure and configuration, and how, in hosted and
self-hosted deployments. First applied to event publishers ([ADR 0011](./0011-stream-based-event-publishers-and-cloudevents.md)).

---

## Context

A UniCore deployment is used by one organisation, the **tenant**, and run by someone else, the
**operator**: the hosting provider for a hosted (SaaS) deployment, or the organisation's own IT for a
self-hosted one. The two need different things:

- The operator wires the deployment into its infrastructure: an event publisher that feeds a
  shared email service, a monitoring account, the signing-key provider. Some of this must keep
  working whatever the tenant does, and the operator has no business reading credentials, holders
  or templates.
- The tenant manages its content and its own integrations, such as webhooks, through roles. It
  must not be able to break, or even be confused by, what the operator set up.

UniCore does not separate the two today:

- The **development API key** holds every attribute and is static. It is used beyond development
  because nothing else can set up a deployment from outside.
- Configuration-backed principals (`provisioned:monitoring`, `provisioned:unitrust-ui`) each have
  their own environment variables and code path.
- Event publishers were configuration-file entries until ADR 0011 made them runtime resources. Now
  any caller holding `event_publishing.publishers.*` can change or delete a publisher the operator
  relies on, including a tenant's Superadministrator. The `event_publishers` setting is ignored, so
  a deployment that relied on it loses those publishers on upgrade until someone recreates them.
- Some resources can already be provisioned through configuration: an identity profile records
  `Source::Provisioned` and refuses runtime changes with `409`
  (`conflict#resource-provisioned-by-configuration`), and provisioned credential configurations
  refuse updates with `400`. Each resource does this its own way, and only configuration can
  provision.

## Language

**Operator**: Whoever runs a deployment and is responsible for its infrastructure. The hosting
provider for a hosted deployment; the tenant's own IT for a self-hosted one. One deployment has one
operator.
_Avoid_: for the tenant's own administrators, who are administrators

**Tenant**: The organisation that uses a deployment, acting through its users and service accounts
and the roles they hold.

**Administrator**: A tenant user who manages the deployment's content and integrations through the
roles they hold, up to the Superadministrator. Never an operator, even when the same people are both.
_Avoid_: operator

**Provisioned resource**: A resource the operator created. It works like any other resource of its
kind, but only the operator may change or remove it.
_Avoid_: managed, system, internal

**Provisioning source**: Where the operator's intent for a deployment is declared: the operator
API, or the deployment's provisioning configuration.

## Decision

### 1. The operator is a caller of its own

`ActorSubject` gains an `Operator` variant, so the operator is neither a user nor a service account,
and events record `callertype = operator`. This holds for self-hosted deployments too: their IT is
the operator, and a tenant role, the Superadministrator included, never acts as one. There is no
setting that turns a tenant role into the operator.

### 2. Operator credentials are API keys first

An operator authenticates with an **operator credential** declared with the deployment: an API key,
of which several may be valid at once so that keys can be rotated without downtime. Only hashes of
the keys are configured. With no operator credential configured, the operator API is off; a
deployment provisioned through configuration alone needs none.

Short-lived tokens signed by a key the deployment trusts (a JWKS URL or public key), addressed to the
deployment, are the intended next form for an operator that runs many deployments. They authenticate
the same caller, so they can be added without changing what an operator may do.

### 3. Operator operations are separate from tenant operations

Operator operations have their own namespace, `operator.*`, and a policy that only an operator
caller satisfies. They can never be granted to a role or a tenant actor. In turn the operator holds
no tenant attribute, so it cannot read or change tenant content. A tenant's Superadministrator holds
every tenant attribute and still no operator one.

### 4. Provisioned resources are read-only to the tenant, and visible to it

A resource created by an operator caller carries `provisioned: true`, recorded in the event that
creates it. Tenant commands that would change, pause or remove it are refused with `409`
(`conflict#resource-provisioned`), as provisioned profiles already are.

Tenant queries return it with the flag. A tenant can always find out where its data leaves the
deployment, such as to an email service in a hosted one, which it needs as the controller of that
data. Whether a screen shows provisioned resources is the client's choice: a webhooks screen leaves
them out, a screen listing everything that receives the tenant's events would show them read-only.

### 5. Provisioning is declarative and idempotent

The operator API sets a resource to a desired state under a **stable id the operator chooses**,
such as `email-delivery`: create it if missing, update it if different, do nothing otherwise. A
separate call removes it. The operator never has to know what is already there, so the same request
can be repeated on every rollout.

### 6. One mechanism, two provisioning sources

- **Operator API**, under `/operator/v0`, for an operator with tooling of its own, such as a hosted
  control plane.
- **Provisioning configuration**, for an operator without one, such as a self-hosted deployment run
  with Helm or Compose: the same desired state, declared as configuration (environment variables or
  a mounted file) next to the deployment's other settings.

At startup UniCore applies the provisioning configuration through the **same operator commands**,
with an operator caller, so both sources produce the same events and the same provisioned
resources. Resources record which source provisioned them; on every startup, resources from the
configuration that it no longer lists are removed, while resources from the operator API are left
alone. A deployment uses one source; using both is allowed but each owns only what it created.

Provisioning configuration replaces the ignored `event_publishers` setting: a publisher an operator
needs is declared there, or set through the operator API, and is provisioned rather than recreated
by hand.

### 7. Wiring inside a deployment uses streams, not publishers

A component that is part of the deployment and needs its events, such as the web client's login
waiting for a verified presentation, reads the event stream (`/v0/events`) as a provisioned service
account with read access to the events it needs. It does not depend on a publisher that calls back
into it. Publishers are for systems outside the deployment.

### 8. Operator routes can be kept off the tenant's network

Operator routes can be served on a separate listener that only cluster-internal tooling reaches.
By default they share the main listener, so a single-container deployment needs nothing more.

### 9. The development API key is for development only

The development API key is accepted only under the `development` profile; any other profile refuses
to start with it configured. What it was used for outside development moves to operator
credentials (setting up a deployment) or tenant service accounts (automation on behalf of a tenant).

## Scope and order

1. Operator caller, credential and operator policy (decisions 1 to 3).
2. Event publishers: `provisioned` flag, tenant refusals, operator API and provisioning
   configuration for publishers. A hosted deployment's email publisher becomes provisioned.
3. Configuration-backed principals: the monitoring and web client accounts become provisioned
   service accounts declared the same way, replacing their dedicated variables.
4. Resources that configuration already provisions, such as identity profiles and credential
   configurations, move onto the same mechanism and the same `409`.
5. Further operator-owned setup as it comes up, such as extensions a deployment enables for its
   tenant, each following decisions 4 to 6.

## How it plays out

| | Hosted (SaaS) | Self-hosted |
| --- | --- | --- |
| Operator | The hosting provider | The tenant's IT |
| Operator credential | Held by the provider's control plane | None, unless the tenant's IT wants the operator API |
| Provisioning source | Operator API, called by the control plane on every rollout | Provisioning configuration in the deployment's values |
| Email publisher | Provisioned, read-only to the tenant | Not present unless the operator declares one |
| Webhooks and other tenant integrations | Tenant, at runtime | Tenant, at runtime |

## Consequences

- Nothing the operator sets up can be changed or removed by a tenant, Superadministrator included.
- A hosted operator needs no access to tenant content to provision, upgrade or repair a deployment.
- A self-hosted deployment needs no extra component: provisioning configuration is applied by
  UniCore itself. Changing what is provisioned there is a configuration change and a rollout, not
  a change in the web client.
- Configuration shrinks to bootstrap settings (event store, secret manager, operator credentials)
  plus, for deployments without operator tooling, the provisioning configuration.
- Every operator change is an event with `callertype = operator`, so the tenant's audit trail shows
  what the operator did without the operator seeing the tenant's data.
- Existing deployments that use the development API key outside development must switch before the
  key is refused.
- "Operator" means only the party in this ADR. Existing documentation that calls a tenant's
  administrator an operator is reworded.

## Considered Options

- **Configuration only, no operator API.** Simplest, and enough for self-hosted deployments. A
  hosted deployment would need a rollout for every change to operator setup, and the configuration
  file would keep growing instead of shrinking.
- **The operator as a tenant service account with every attribute.** No new caller type, but it
  reads and changes tenant content, and the tenant could revoke or impersonate it.
- **Tenant Superadministrator as the operator**, or a setting that makes it one for a self-hosted
  deployment. It would let a self-hosted tenant change its wiring in the web client, but needs
  operator screens there and two authorisation modes, blurs the audit trail, and a hosted deployment
  with the setting on would hand the provider's wiring to the tenant.
- **Hiding provisioned resources from tenant queries.** Tidier lists, but the tenant could not see
  where its events leave the deployment.
- **Signed tokens as the only operator credential.** No shared secret in the deployment and a short
  lifetime, but the operator needs a signing key and token issuance before its first call, and a
  self-hosted operator needs tooling to mint tokens. Kept as the next form (decision 2).
- **Another word for the operator**, such as host or provider. Both already mean other things here
  (network hosts, key and identity providers), and "operator" is the common term for whoever runs a
  service.
- **A separate operator service next to UniCore.** Clean isolation, but one more component to run
  and secure in every self-hosted deployment.
