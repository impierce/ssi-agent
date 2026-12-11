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

## Capacity Exceeded

The database refused to write the events of a request because it stores as many events as it accepts. An EventSourcingDB
without a licence accepts 25,000 events in total (see
[Running without a licence](../configuration/CONFIGURATION.md#running-without-a-licence)). The system returns a
`500 Internal Server Error`. Nothing was written. Requests that only read are answered as before.

UniCore logs each refused command at `error`, as `Database accepts no further events` with
`cause="capacity-exceeded"`.

### Resolution

Retrying does not help while the database stores as many events as it accepts. The health check of the database
reports both numbers (`store:eventCount`, `store:eventCapacity`). Unlimited use requires a licence of EventSourcingDB.

## License Invalid

The database refused to write the events of a request because its licence is not valid, for example because it has
expired. UniCore tells this from the code of the database's answer, `license-invalid`. The system returns a
`500 Internal Server Error`. Nothing was written.

UniCore logs each refused command at `error`, as `Database accepts no further events` with `cause="license-invalid"`.

### Resolution

Check the licence of the database and what the database logged at its start. The health check of the database reports
the time its licence has left (`license:remaining`).

## Event Verification Failed

An event read from the database does not match its hash. This
may point to a change of the stored events outside UniCore.

### Resolution

Stop writing to the affected context and investigate the database. Do not retry the operation.

## Outcome Unknown

The connection to the database failed while events were written,
so it is not known whether they were stored.

`create-key` reads the key's events when this happens, and answers from them; it fails with this error only when they
cannot be read either. The key the provider created is then kept there, and the message names it by its ID in the
provider.

### Resolution

Read the resource the request was about before trying again: retrying a request that was carried out can carry it out
twice. After `create-key`, if `get-all-keys` does not list the key the message names, adopt it with `adopt-key` by its
label, or, if it has none, delete it in the provider.
