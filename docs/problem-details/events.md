# Events

UniCore's event streaming subsystem broadcasts domain events conforming to the CNCF CloudEvents specification. The following errors may occur when consuming or subscribing to events:

## Event Bus Lagged

This occurs when a subscriber of `GET /v0/events` falls behind the live stream and events were dropped from its buffer. The stream goes on and emits an SSE `lagged` event frame with the number of events dropped; a `Last-Event-ID` that is no position of the event store is reported by a `lagged` frame as well, followed by the latest events.

### Resolution

Reconnect with the latest acknowledged `Last-Event-ID` to replay the events after it from the event store. If that ID is reported as `lagged`, clients maintaining cached projections should trigger a full state refresh against the primary REST API endpoints before resuming stream consumption.

## Event Source Error

This error occurs when the event store (EventSourcingDB) cannot be read for the catch-up of `GET /v0/events`. The system returns a `500 Internal Server Error`, without the detail of the failure.

### Resolution

Verify that EventSourcingDB is healthy and reachable from UniCore. Check the application logs for the detail of the failure and retry the request.

## Event Bus Closed

This error occurs when the internal broadcast channel or event streaming bus has shut down, usually during application termination or reconfiguration. The system returns a `503 Service Unavailable` error.

### Resolution

Wait for the service to finish restarting and reconnect.

## Catch-Up Truncated

This is not an error response but an SSE `truncated` event frame, emitted when historical catch-up stopped early because more events matched than could be sent. The connection continues into the live stream, so events between the last one replayed and the moment the subscription opened were not delivered.

The frame carries a `resume_after` cursor, both in its payload and as the frame's own `id`. A catch-up without `Last-Event-ID` that stopped on the number of stored events it reads has no cursor: `resume_after` is `null` and the frame has no `id`.

### Resolution

Reconnect using `resume_after` as the `Last-Event-ID` to continue from that point, repeating until no `truncated` frame is emitted. A browser `EventSource` does this automatically, since the cursor is the frame's `id`. Clients maintaining cached projections should instead refresh state against the primary REST API endpoints.

## Delivery guarantees

`GET /v0/events` is a **live feed, not a source of truth.**

- Catch-up is bounded by the `limit` parameter, which defaults to 100 and is capped at 1000. A `truncated` frame tells you when more events matched than were sent, and carries a cursor to continue from.
- A subscriber that reconnects can miss events. Where that is detectable the stream says so, with a `lagged` or `truncated` frame, but it is not detectable in every case.
- The catch-up reads at most 10,000 stored events per request, so a filter that matches few of them can stop it early. It then emits a `truncated` frame, with a cursor to continue from after a `Last-Event-ID`, and without one otherwise.

Use it for an activity feed, a notification channel, or anything else that tolerates a missed event. Do not build a projection, a synchronisation process or an audit trail on it — those must reconcile against the REST API endpoints rather than treat this stream as complete.

## Event Publisher Too Large

This error occurs when a created or updated event publisher, with its name, description, filter and configuration, does not fit into a single event of the event store (64 KiB). The system returns a `413 Content Too Large` error.

### Resolution

Shorten the description, the list of `filter.types` or the custom HTTP headers, and retry.

## Event Publisher Not Found

This error occurs when a requested runtime event publisher ID does not exist or has already been deleted. The system returns a `404 Not Found` error.

### Resolution

Verify the event publisher ID via `GET /v0/get-event-publisher-list` and retry with a valid active or paused publisher ID.

## Event Publisher Already Exists

This error occurs if a `CreateEventPublisher` command targets an aggregate identifier that is already in use by an existing event publisher. `POST /v0/create-event-publisher` generates a fresh UUID v4 automatically, so this `409 Conflict` only arises on internal command replay or duplicate aggregate creation.

### Resolution

Retry `POST /v0/create-event-publisher` to generate a new publisher identifier, or use `POST /v0/update-event-publisher` to update an existing publisher.

## Invalid Event Publisher Name

This error occurs when the `name` field for an event publisher is empty or contains only whitespace. The system returns a `422 Unprocessable Content` error.

### Resolution

Provide a non-empty human-readable `name` for the event publisher.

## Invalid Event Types

This error occurs when `filter.types` is empty, contains a blank entry, or includes a pattern that does not match any registered integration event type. The system returns a `422 Unprocessable Content` error.

### Resolution

Specify at least one valid CloudEvent `type` pattern in `filter.types` (an exact event type, a dot-bounded prefix wildcard such as `com.impierce.unicore.issuance.*`, or `*`).

## Invalid Event Publisher Configuration

This error occurs when the transport configuration in `config` is invalid (for example, a non-HTTP/HTTPS or disallowed internal/non-global `targetUrl`, more than 64 custom HTTP headers, a reserved HTTP header such as `Content-Type`/`Content-Length`/`Host`, an invalid HTTP header name or unpreserved `"****"` placeholder value, omitting or reusing `"****"` headers across a target URL origin change, an invalid `natsUrl` scheme/host or embedded credentials, or an empty/malformed/wildcard NATS `subject` containing `*` or `>`). The system returns a `422 Unprocessable Content` error.

### Resolution

Correct the transport configuration fields (`targetUrl` / `headers` for `"http"`, or `natsUrl` / `subject` for `"nats"`) according to the error detail message.

## Event Publishing Unavailable

This error occurs when the runtime event publishing service is not initialized on the running node. The system returns a `503 Service Unavailable` error.

### Resolution

Ensure the application is started with the event publishing context wired and retry once initialization completes.

## Event Publisher Missing Configuration

This internal error occurs if a persisted event publisher read-model view is missing its transport configuration. The system returns a `500 Internal Server Error`.

### Resolution

Delete and recreate the affected event publisher, or inspect the read-model database for corrupted view documents.

