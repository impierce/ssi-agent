# Shared Kernel

What the bounded contexts and the application share. The bounded contexts run on ArchitectureKit and EventSourcingDB
([ADR 0013](../docs/adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md)); what they share to store their
events is in `infrastructure/stores/eventsourcingdb`.

| Module | What |
| --- | --- |
| [`authorization`](src/authorization.rs) | The authorization primitives of the commands and queries of the contexts: the caller, the requests to the authorization context and the operation names of commands. |
| [`event_bus`](src/event_bus.rs) | The CNCF `CloudEvent`, the `EventFilter` of integration events, and the port `EventBus`, which the integration event stream of `bc-event-publishing` implements and the workers and server-sent events subscribe through. |
| [`integration_event`](src/integration_event.rs) | The `IntegrationEvent` contract of each context, its documentation (`docs/integration-events.md`), and `ContextIntegrationEvents`, which turns a stored domain event into its integration event. |
