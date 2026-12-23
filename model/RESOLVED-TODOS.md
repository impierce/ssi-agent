# TODOs removed as solved

TODO comments that the migration to ArchitectureKit and EventSourcingDB solved, removed from the code after the
migration, each with the reason. A TODO is listed here only if what it asks for is done or what it describes no
longer exists; a TODO whose condition is now met but whose work is not done stays in the code (second table).

## Removed

| TODO | Where it stood | Why it is solved |
| --- | --- | --- |
| "replace this polling solution with a call to the `TxChannelRegistry` as described here: https://github.com/impierce/ssi-agent/issues/75" | `bc-issuance/src/flows.rs`, credential endpoint; before the cut-over in `agent_api_http`, `credential.rs` | The credential endpoint no longer polls a read model. `offer_with_credentials` loads the state of the offer and, if it has no credentials yet, observes the events of the offer's subject in EventSourcingDB until one adds them or the timeout passes (`model/issuance/FINDINGS.md`, decision D2). This is what the registry of issue 75 was meant to provide: waiting for the event instead of asking again. Tests: `the_credential_endpoint_waits_for_the_credentials_of_the_offer`, `the_credential_endpoint_takes_credentials_added_between_its_two_reads`. |
| "this contains quite some domain logic and should actually be moved there." (on "Find a status list which is not full") | `bc-issuance/src/flows.rs`, credential endpoint; before in `agent_api_http`, `credential.rs` | The logic left the HTTP layer. `Issuance::allocate_index` of the context picks a list with room, draws an unused index from the state of the list (`StatusListState::unused_index`) and the decider of `add-index` refuses a used index or a full list; the endpoint only calls it. Tests: `an_unused_index_skips_the_used_ones`, `a_full_list_leads_to_a_new_list`. |
| "add proper errors within NonceError" | `bc-issuance/src/nonce.rs` | `NonceError` was an empty enum. It now has `AlreadyGenerated`, `NotGenerated`, `AlreadyRedeemed` and `TooLarge`, and the deciders of the nonce answer with them. |
| "This mirrors the `public_offer_aggregate_id()`. Aggregate IDs should be generated in a consistent way in a single place." | `infrastructure/adapters/issuance-authorization/src/lib.rs` | The adapter no longer builds an ID. It calls `Issuance::public_offer` with the offer ID; the subject of a public offer is derived in one place, the subjects of `bc-issuance`, and `public_offer_aggregate_id` no longer exists. |
| "Replace this view-based contract with typed query values when the direct repository query API is redesigned, or when multiple authorized operations need to return the same view type. The current handler receives no query value, so the view type is temporarily the only compile-time place to associate a stable operation identity. ..." | `shared-kernel/src/authorization.rs`, `QueryOperation` | The direct repository query API and its handler are removed. `QueryOperation` is implemented by any type that stands for a query, and the contexts name each authorized query with a marker type of its own (`bc-identity`, `bc-holder`, `bc-key-management`: `access.rs`), so several operations can answer with the same view. `bc-library` still implements it on its views, one operation per view, by choice. |
| "Read a dedicated `PublicTemplatesView` here once in-memory views built via event replay exist as a general facility. Deriving from `all_templates` makes every request deserialize the full template set ..." | `agent_api_http/src/public/templates.rs` | The cost the TODO names is gone: the read model of templates is in memory and built by replay (ADR 0013), and `public_templates` of `bc-library` filters it without reading or deserializing stored views. ADR 0004 is annotated accordingly: its decision to derive the list at query time holds. |

## Looked at and kept

These were candidates. They stay because the work they ask for is not done, or their question is still open.

| TODO | Where | Why it stays |
| --- | --- | --- |
| "instead of contructing `TypeMetadata` here, we should store it as a View/Read Model and simply query it here." | `bc-issuance/src/queries.rs` | The type metadata are still built per request. |
| "Move this route to `../library` once the library context is properly implemented." | `agent_api_http/src/v0/issuance/mod.rs` | The library context exists now; the route has not moved. |
| "These should not be part of this Aggregate. Instead, an Event Subscriber should be listening ... We can do this once we have a mechanism implemented that can both listen to events as well as trigger commands." | `bc-holder/src/views.rs` | Such a mechanism exists now (reactions on projections); the offer still keeps the credentials. |
| "have a second look at this to see if we really need this, or if we can just use the `uuid` crate to validate the id." | `agent_api_http/src/v0/events/commands/mod.rs` | The check is still used by four requests; the question is open. |
| "This does not belong here, but with the current architecture for now we need it ..." | `bc-authorization/src/request.rs`, `openid4vp_request` | The event still carries the OpenID4VP request. |
| "refactor state handling according to https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.3 ..." | `bc-authorization/src/request.rs` | The shortcut its second sentence names is gone: each interactive authorization has a `state` of its own (`model/authorization/BEHAVIOUR-CHANGES.md`, A-B-31). Whether the handling now follows section 5.3 in full was not checked. |
| The two TODOs on invalidating a value after its use | `bc-authorization/src/request.rs`, `infrastructure/adapters/verification-authorization/src/lib.rs` | Questions for the team; not decided by the migration. |
