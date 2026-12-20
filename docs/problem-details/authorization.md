# Authorization

UniCore's authorization layer determines whether a request is allowed to perform an operation. The following errors may be encountered during authorization checks:

## Unauthorized

This error is raised when the request is performed without an identifiable actor, where one is required. The system returns a `401 Unauthorized` error.

## Forbidden

This error is raised when the request is authenticated or otherwise identified, but the actor does not have the permission to perform the requested operation. The system returns a `403 Forbidden` error.

### Resolution

Authenticate or provide sufficient permissions for the requested management operation.

## Authorization Unavailable

This error is raised when the state an authorization decision needs could not be read, for example because the store
that holds it is unreachable. The request stops at that decision. A request that makes several changes, such as
updating a template field by field or issuing a batch of credentials, keeps the changes it made before it. A list is
not answered partially. The system returns a `503 Service Unavailable` error with the title `Authorization Unavailable`.

### Resolution

Retry the request later. After a request that makes several changes, read the resource first to see which changes
were made.

Authorization checks can include both the requested operation and the target aggregate instance. This allows permission
models to be broad, such as allowing a command type in general, or scoped to a specific credential, offer, profile, or
other aggregate instance.
