# Monitoring

UniCore offers a variety of monitoring options to ensure a healthy deployment and successful operations.

## Probes

UniCore implements conventional probe endpoints to monitor the availability and health of the service. [Standard Kubernetes probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/) are served at the following endpoints:

- `/livez`: Liveness probe. Answers `200` whenever UniCore serves.
- `/healthz`: Backwards-compatible alias for `/livez`
- `/readyz`: Readiness probe. Answers `200` or `503`, with an empty body.

### Readiness

`/readyz` answers `200` once the start is complete, the projections of every context have caught up with the events
of [EventSourcingDB](../configuration/CONFIGURATION.md#eventsourcingdb), and none of them has stopped. The projections
are the read models of the contexts, the derivation of the credential configurations from the templates, the
integration event stream and the workers of the event publishers. It answers `503`:

- after a start that waited its 30 seconds for the derivation of the credential configurations, until that derivation
  has caught up;
- once a projection has stopped. One that stops with a failure is logged once, at `error`:
  `Projection stopped with a failure`, with the fields `context` and `projection`. The answer of `/readyz` does not
  name the projection. A stopped projection is not started again; a restart of UniCore builds it anew.

A projection stops with a failure that trying again does not resolve: EventSourcingDB refuses the API token or a
write, or a stored event cannot be decoded or does not match its hash. This holds for the derivation of the
credential configurations as well (`context` `library-consumers`, `projection` `issuance-template-reaction`), which
writes to the server config for a template event. `/readyz` then answers `503` until a restart, and again after it
while the cause remains.

A projection that has lost its connection to EventSourcingDB and tries again counts as ready, since its read model
holds what was stored until then: `/readyz` keeps answering `200` while the database cannot be reached. Each attempt
is logged at `warn`.

### During the start

UniCore opens its port only after every context has read its events. Until then no probe answers: a connection to
`/livez`, `/healthz` or `/readyz` is refused. The contexts start one after another, each within
[`eventsourcingdb.start_timeout_ms`](../configuration/CONFIGURATION.md#start_timeout_ms) (5 minutes by default), and
the start takes longer as the events grow.

For Kubernetes probes this means:

- Give the container a startup probe, or the liveness probe an initial delay, that allows for the start. A liveness
  probe that begins before the port is open fails, and the container is restarted while it still reads its events.
- The time to allow for is bounded by `start_timeout_ms` per context, not as a whole: the waits can add up to eight
  times the value, seven without key management, plus the 30 seconds of the derivation of the credential
  configurations. A start that takes longer than `start_timeout_ms` for one context ends with an error that names
  the context.
- Use `/livez` for the liveness probe and `/readyz` for the readiness probe as they are.

```yaml
startupProbe:
  httpGet:
    path: /livez
    port: 3033
  periodSeconds: 10
  failureThreshold: 30 # 5 minutes; raise it as the events grow
livenessProbe:
  httpGet:
    path: /livez
    port: 3033
readinessProbe:
  httpGet:
    path: /readyz
    port: 3033
```

## Shutdown

UniCore shuts down on `SIGTERM`, which Docker and Kubernetes send to stop a container, and on `SIGINT`. It accepts no further connection, answers the requests in flight for up to 5 seconds, stops its background tasks and projections, for which it waits up to 3 seconds, and exits with status `0`. A subscriber of `GET /v0/events` stays connected until the process ends. The workers of the event publishers run until then too: a delivery that is under way when the process ends is not completed. The start and the end of the shutdown are logged at `info` (`Shutdown started`, `Shutdown complete`).

A signal while UniCore starts ends the start: the same two lines are logged, and the process exits with status `0` without having served. A second signal ends the process at once, with status `143` for `SIGTERM` and `130` for `SIGINT`, which is logged at `info` (`Shutdown forced by a second signal`).

Without OpenTelemetry export, the waits of the shutdown add up to 8 seconds, within the default stop timeouts of Docker (10 seconds) and Kubernetes (30 seconds). The process ends after them once blocking work in flight has returned, such as a name lookup by the operating system. With OpenTelemetry export, it flushes its traces, logs and metrics before, each for up to 5 seconds if the collector does not answer: the stop timeout of the container has to allow for up to 23 seconds.

## Metadata

The following endpoints provide metadata about the service itself and allow for more detailed deployment monitoring:

- `/version`: Returns the version and the git commit hash
- `/info`: Returns the version, the git commit hash, a Docker build timestamp and the container uptime

:::warning

Although the `/version` and `/info` endpoints do not contain sensitive data, they are **not intended to be exposed to the public internet**.

:::

## Metrics

Metrics are exported via **OpenTelemetry** (OTLP push), activated by setting the standard `OTEL_EXPORTER_OTLP_*` environment variables. There is no `/metrics` endpoint to scrape.

See [Metrics](../metrics/README.md) for the available metrics, how to activate the export, and how to add new metrics.
