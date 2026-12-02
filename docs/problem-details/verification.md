## Authorization Request Too Large

The authorization request, or its signed request object, is too large to be kept: an event of EventSourcingDB may take
at most 64 KiB. A DCQL query or a `state` of that size causes it. Answered with `413` by
`POST /v0/authorization_requests`. A request too large is not created; a request whose request object is too large stays
created without a request object, and `GET /request/<state>` answers `404` for it. Create the request with a smaller
DCQL query or `state`.
