# Persistence

UniCore's persistence layer is responsible for storing and retrieving the system's state and events. The following errors may be encountered during persistence operations:

## Aggregate Conflict

This error is raised when a command is rejected due to an aggregate conflict, often caused by optimistic locking
failures or concurrent modifications. The system returns a `503 Service Unavailable` error, indicating that the server
is temporarily unable to process the request—possibly due to overload.

### Resolution

Retry the operation after a brief wait. If the problem persists, investigate system load and database performance to address potential concurrency or performance issues.

## Database Connection Error

This error occurs when the system is unable to establish a connection with the database during persistence operations.
It can be caused by network issues, misconfigured database settings, or downtime on the database server.

### Resolution

Verify the database connection settings and ensure that the database server is operational. Consult system logs for additional details to diagnose and resolve connection issues.

## Deserialization Error

This error is raised when the system fails to deserialize events from the event store. Typically, this occurs due to a
schema mismatch—often resulting from changes in the event format without supporting data migration.

### Resolution

Because data migration is currently not supported in UniCore, the only resolution is to reset the event store by wiping the existing data.

## Event Verification Failed

Only while the holder context runs on EventSourcingDB. An event read from the database does not match its hash. This
may point to a change of the stored events outside UniCore.

### Resolution

Stop writing to the affected context and investigate the database. Do not retry the operation.

## Outcome Unknown

Only while the holder context runs on EventSourcingDB. The connection to the database failed while events were written,
so it is not known whether they were stored.

### Resolution

Read the resource the request was about before trying again: retrying a request that was carried out can carry it out
twice.

## Read Model Behind

Only while the holder context runs on EventSourcingDB. The request was carried out, but the read model that answers with
its result did not show it within 5 seconds.

### Resolution

Do not repeat the request. Read the resource again a little later.
