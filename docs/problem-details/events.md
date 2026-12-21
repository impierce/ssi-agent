# Events

UniCore's event streaming subsystem broadcasts domain events conforming to the CNCF CloudEvents specification. The following errors may occur when consuming or subscribing to events:

## Event Bus Lagged

This error occurs when an event consumer or subscriber falls behind the real-time event stream and intermediate messages were evicted from the buffer. The system returns a `503 Service Unavailable` error (or emits an SSE `lagged` event frame).

### Resolution

For Server-Sent Events (SSE) connections, reconnecting with the latest acknowledged `Last-Event-ID` will replay historical events from persistent storage. An event id the caller doesn't receive is answered exactly like an unknown one, with a `lagged` frame. One whose delivery can't be decided (logged as an error naming the event) is answered like an unknown one during the same outage: `503 Authorization Unavailable` once a catch-up event is to be checked, otherwise a `lagged` frame (see Delivery Undecided). If the gap cannot be filled (e.g., evicted from retention), clients maintaining cached projections should trigger a full state refresh against the primary REST API endpoints before resuming stream consumption.

## Event Source Error

This error occurs when the underlying event store or streaming adapter (such as MongoDB Change Streams) encounters a failure while querying history or reading live oplog records. The system returns a `500 Internal Server Error`.

### Resolution

Verify that the underlying database cluster is healthy, accessible, and properly configured for change streams (e.g. MongoDB replica set). Check application logs for detailed database driver diagnostics and retry the operation.

## Unsupported Position

This error is returned when an event subscription request provides a resume position this event store can't read. A `Last-Event-ID` that starts with `position.` is refused this way when what follows isn't an even number of hex digits, or when it has the wrong length for this event store, such as a position from another kind of store. The system returns a `400 Bad Request` error.

A well-formed position is not refused. MongoDB resumes after the stored event it names, wherever it came from, without a `lagged` frame. The in-memory history answers a position from an earlier process, one whose following events were evicted, or one not yet issued with a `lagged` frame and the latest events, as it does an unknown event id.

### Resolution

Ensure that the resume token or position identifier was obtained from a valid prior event stream response and has not been corrupted or tampered with.

## Event Bus Closed

This error occurs when the internal broadcast channel or event streaming bus has shut down, usually during application termination or reconfiguration. The system returns a `503 Service Unavailable` error.

### Resolution

Wait for the service to finish restarting and reconnect.

## Catch-Up Truncated

This is not an error response but an SSE `truncated` event frame, emitted when historical catch-up stopped early because more events matched than could be sent. The connection continues into the live stream.

Only events the caller receives count toward `limit`, and the frame is sent only when such events were left out. One catch-up checks at most 2000 events, twice the largest `limit`, and reads the event store at most 20 times. Looking up the `Last-Event-ID` event counts as one check and one read, whether or not the event exists. When it stops at either bound before it can tell, it sends the frame too, resuming after the last event it checked. When it finds an event left out after checking withheld ones, it resumes after the withheld events it checked.

Without `Last-Event-ID`, catch-up sends the latest events the caller receives, among the latest 2000 matching ones. After a `Last-Event-ID` event that doesn't exist or that the caller doesn't receive, it does the same among the latest 1999, since looking up that event used one check. When another visible event exists or the check budget runs out before that can be decided, the frame is sent without a cursor (`resume_after` is `null` and the frame has no `id`): the events left out are older than those sent, and the stream only resumes forward. The same frame, also without a cursor, is sent when the MongoDB event store stops scanning before it finds the latest `limit` matching events. To read older events, narrow the request with `until` or `subject`, or use the REST API endpoints.

After a resume point, the frame carries a `resume_after` cursor, both in its payload and as the frame's own `id`. The cursor is a position in the event store's order, written `position.` followed by hex digits, not an event id. Treat it as opaque. It never names an item or an event, so a stream never names an event it didn't send you. It may reveal when events were stored and how many were stored in between. With MongoDB it is the stored document's `_id`, which carries the second the event was stored. With several UniCore instances writing, `_id` order is only roughly the order events were stored in, so resuming from a position can skip an event stored at about the same moment by another instance. Resuming after an event id has the same limit.

### Resolution

When the frame carries a cursor, reconnect using `resume_after` as the `Last-Event-ID` to continue from that point, repeating until no `truncated` frame is emitted. A browser `EventSource` does this automatically, since the cursor is the frame's `id`. Clients maintaining cached projections should instead refresh state against the primary REST API endpoints.

## Delivery Undecided

This is not an error response but an SSE `error` frame that ends the stream. Each live event is delivered only if the caller may receive it at that moment, as the authorization checker decides. When the checker gives no answer, the stream closes rather than skip the event. The frame names why:

- `{"error":"Authorization unavailable"}`: the state the decision needs could not be read.
- `{"error":"Forbidden"}` or `{"error":"Unauthorized"}`: the authorization checker refused the caller instead of deciding the event, for example because it no longer lets them stream events.

Catch-up events are decided before the stream opens, so there an undecidable event answers `503 Authorization Unavailable` instead (see `problem-details/authorization`). The `Last-Event-ID` event is the exception: when its delivery can't be decided, it is answered like an unknown event, so an outage doesn't reveal that a withheld event exists. Its failure counts as the failure of the first catch-up event check, which answers `503 Authorization Unavailable` as it would after an unknown event; with no catch-up event to check (such as `limit=0`), the stream opens with a `lagged` frame. So during an outage, resuming after an event the caller did receive answers the same way.

### Resolution

After `Authorization unavailable`, reconnect later with the last received frame's `id` as `Last-Event-ID`, or with `since`. The event that could not be decided is sent again if the caller may receive it. After `Forbidden` or `Unauthorized`, a reconnect is refused the same way until the caller's access is restored.

## Delivery guarantees

`GET /v0/events` is a **live feed, not a source of truth.**

- Catch-up is bounded by the `limit` parameter, which defaults to 100 and is capped at 1000. A `truncated` frame tells you when more events matched than were sent, and after a resume point carries a cursor to continue from.
- A subscriber that reconnects can miss events. Where that is detectable the stream says so, with a `lagged` or `truncated` frame, but it is not detectable in every case.
- These guarantees assume the default MongoDB event store. On other event stores the stream is best-effort and considerably more limited, and nothing in the response distinguishes them.

Use it for an activity feed, a notification channel, or anything else that tolerates a missed event. Do not build a projection, a synchronisation process or an audit trail on it — those must reconcile against the REST API endpoints rather than treat this stream as complete.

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

