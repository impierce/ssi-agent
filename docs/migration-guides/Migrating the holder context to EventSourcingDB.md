# Migrating the holder context to EventSourcingDB

This guide is for operators and developers updating to the first release in which the holder context, the
credentials and presentations your organisation holds itself, runs on [EventSourcingDB](https://www.eventsourcingdb.io).
Every other context stays on the event store (`event_store`), so UniCore needs both.

## 1. Run EventSourcingDB

UniCore is tested against EventSourcingDB 1.3.0. Run it next to UniCore, for example with Docker Compose:

```yaml
services:
  eventsourcingdb:
    image: thenativeweb/eventsourcingdb:1.3.0
    restart: always
    command: >
      run
      --api-token=${EVENTSOURCINGDB_API_TOKEN}
      --data-directory=/var/lib/eventsourcingdb
      --http-enabled
      --https-enabled=false
    volumes:
      - eventsourcingdb:/var/lib/eventsourcingdb

volumes:
  eventsourcingdb:
```

With a data directory that is kept, EventSourcingDB requires an API token of at least 32 characters. Without a
licence, EventSourcingDB runs with an evaluation licence, which allows at most 25,000 events. Keep its data
directory, and back it up, as you do the event store.

## 2. Configure UniCore

The `eventsourcingdb` section is required. Without it, UniCore does not start, and its error says which settings are
missing.

| Environment variable                  | `config.yaml`               |
| ------------------------------------- | --------------------------- |
| `UNICORE__EVENTSOURCINGDB__URL`       | `eventsourcingdb.url`       |
| `UNICORE__EVENTSOURCINGDB__API_TOKEN` | `eventsourcingdb.api_token` |

The other settings, `source` and `start_timeout_ms`, are optional. See
[Configuration](../configuration/CONFIGURATION.md#eventsourcingdb).

UniCore sends the API token with every request to EventSourcingDB. Reach EventSourcingDB over `https` wherever the
connection leaves a network you trust; the `http` of the examples is for a container next to UniCore.

Software that builds on this repository must add the `eventsourcingdb` section to its configuration and its
deployments, and no longer finds the crate `agent_holder`: the holder context is `bc-holder`
(`bc_holder::facade::Holder`, its use cases in `bc_holder::api`, `bc_holder::state::HolderState`).

## 3. What changes

- **Data:** offers, credentials and presentations received before the update are not carried over. The holder routes
  list only what is received after it. The earlier events stay in the event store, unread.
- **Linked Verifiable Presentations:** a presentation published as a Linked Verifiable Presentation before the update
  answers `404` at `GET /linked-verifiable-presentations/{presentation_id}`, while the DID document still lists the
  service. Create the presentations again, publish them with `POST /v0/add-linked-verifiable-presentations`, and
  withdraw the old IDs with `POST /v0/remove-linked-verifiable-presentations`.
- **No way back:** going back to an earlier release shows the holder data of the event store again, as it was before
  the update, and drops from view what was written to EventSourcingDB since.
- **Start-up:** UniCore rebuilds the holder's read models from EventSourcingDB before it serves requests, and does not
  start if EventSourcingDB cannot be reached.
- **Readiness:** `/readyz` answers `503` also while the holder's read models are being built or one of their
  projections has stopped; a projection that stops with a failure is logged once, at `error`
  (`Projection stopped with a failure`). `/healthz` and `/livez` are unchanged.
- **One instance per EventSourcingDB:** each instance keeps the holder's read models in memory, and sees what another
  instance writes only once it has read it.
- **HTTP API:** the routes, request and response bodies are unchanged. These requests are answered differently:

| Request | Before | After |
| --- | --- | --- |
| `POST /v0/holder/offers/{offer_id}/accept` of a rejected offer, or one whose credentials were received | `201`, a credential is requested again | `409` `holder#credential-offer-not-acceptable` |
| `POST /v0/holder/offers/{offer_id}/accept` of an offer of several credential configurations, or of one the issuer does not list | `501` or `422`, after the pre-authorized code was redeemed; the offer stays `Accepted` | the same answer, before the issuer is called; the offer stays `Pending` |
| `POST /v0/holder/credentials` with a credential of about 40 KiB or more | `201` | `413` `holder#credential-too-large` |
| `POST /v0/holder/offers/{offer_id}/accept` when the issuer sends a credential too large to be kept | `201` | `502` `holder#credential-too-large` |
| `POST /v0/holder/presentations` of credentials of about 48 KiB together or more | `201` | `422` `holder#presentation-too-large` |
| `GET /credential_offer` of an offer whose issuer metadata, for the offered configuration, takes about 64 KiB or more | `200` | `502` `holder#credential-offer-too-large` |
| `POST /v0/holder/offers/{offer_id}/accept` when the token response takes about 64 KiB or more | `201` | `502` `holder#token-response-too-large`; the pre-authorized code is redeemed, the offer stays as it was |
| a caller who may not accept offers accepting an unknown offer | `404` | `403` |

A write that loses a race with another write to the same offer answers `503` `persistence#aggregate-conflict`, as
before; with the `in_memory` event store, which detected no conflict, such a race committed twice before.

New server errors: `persistence#outcome-unknown` and `persistence#event-verification-failed` (`500`); see
[persistence problem details](../problem-details/persistence.md). `persistence#deserialization-error` is no longer
answered by the holder routes; a stored event that does not match its type answers `500` with
`unexpected#unexpected-error` or `persistence#event-verification-failed`.
