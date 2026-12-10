# Monitoring

UniCore offers a variety of monitoring options to ensure a healthy deployment and successful operations.

## Probes

UniCore implements conventional probe endpoints to monitor the availability and health of the service. [Standard Kubernetes probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/) are served at the following endpoints:

- `/livez`: Liveness probe
- `/healthz`: Backwards-compatible alias for `/livez`
- `/readyz`: Readiness probe

## Shutdown

UniCore shuts down on `SIGTERM`, which Docker and Kubernetes send to stop a container, and on `SIGINT`. It accepts no further connection, answers the requests in flight for up to 5 seconds, stops its background tasks and projections, for which it waits up to 3 seconds, and exits with status `0`. A subscriber of `GET /v0/events` stays connected until the process ends. The start and the end of the shutdown are logged at `info` (`Shutdown started`, `Shutdown complete`).

Without OpenTelemetry export, the process ends 8 seconds after the signal at the latest, within the default stop timeouts of Docker (10 seconds) and Kubernetes (30 seconds). With OpenTelemetry export, it then flushes its traces, logs and metrics, each for up to 5 seconds if the collector does not answer: the stop timeout of the container has to allow for up to 23 seconds.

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
