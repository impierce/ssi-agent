# Findings

What came up while UniCore was written down as an ESDM model of the code as it is, on `beta` at `ad42321`. This file is
the overview; details, with file and line, are in the `FINDINGS.md` of each context. Nothing here is fixed in the code,
and the model describes the behaviour with its flaws.

## 1. How far to trust the model

- **Run:** every scenario, of aggregates and read models, against the real code, and the names of all commands and events
  compared with the Rust enums. This used a test harness in a scratch checkout, which is not part of this repository.
- **Read only:** constraints in prose, policies, event handlers, actors, entities, value objects, domain services,
  context mappings, domain stories.

## 2. Not modelled, or the linter fails

| What | Why |
| --- | --- |
| `DocumentEvent::DocumentDeleted` (identity) | No command publishes it, and the linter warns about an event without publisher. |
| Most relations between contexts as context mappings | The linter calls a mapping orphaned (`orphan-context-mapping`) unless a policy, event handler or read model crosses the two contexts. Here most relations are function calls, ports or direct reads of another context's view. They are named in constraints and in the findings of the contexts. |
| Errors that no sequence of events reaches | An invariant needs a scenario (linter). They are constraints or listed as dead code. |
| Failures of external systems as rejections | A scenario rejects only by an invariant over the aggregate's state. They are constraints, apart from those the code itself treats as refusals. |
| Scenarios that depend on configuration or keys | ESDM has no place for configuration in a scenario. The features are split by setting instead. |
| Process managers, dynamic consistency boundaries | The code has none. Flows over several aggregates live in HTTP handlers and services that keep no state, modelled as policies marked "as is: not a subscriber". |
| Authorization rules and the HTTP API | ESDM has no kind for them. Commands and queries name their operation and `operation_id`. |

## 3. Most important findings in the code

| Finding | Context |
| --- | --- |
| A profile set at runtime is overwritten with nothing at the next start if no display is configured, the default in production. Run. | [identity](identity/FINDINGS.md) |
| One verification method whose key cannot sign blocks linking new domains and renewing the credentials of all linked ones. Run. | [identity](identity/FINDINGS.md) |
| After the instance's `did:web` is overwritten, published presentations are no longer advertised. Run. | [identity](identity/FINDINGS.md) |
| An offer of several credentials signs all of them and hands out only the last. Run. | [issuance](issuance/FINDINGS.md) |
| A public offer with a credential the API client signed answers `500`. The refusal is run, the status read. | [issuance](issuance/FINDINGS.md) |
| A deleted public offer comes back in the list, with an empty ID, when it is changed again. Run. | [issuance](issuance/FINDINGS.md) |
| `GET /credential_offer` refuses or alters offers whose parameter holds `&`, `#` or `+`. The parser was run. | [holder](holder/FINDINGS.md) |
| Accepting an offer can end as `CredentialsReceived` although no credential was kept. Half run, half read. | [holder](holder/FINDINGS.md) |
| `POST /v0/update-template` sends a command per field and stops at the first refusal, leaving the earlier changes. Read. | [library](library/FINDINGS.md) |
| Creating or adopting a key needs the permission to list key providers. Read. | [key management](key-management/FINDINGS.md) |
| `presentation.failed` is documented, and nothing publishes it. Read. | [verification](verification/FINDINGS.md) |
| An empty or invalid DCQL query is accepted when a request is created. Run. | [verification](verification/FINDINGS.md) |

## 4. Across contexts

- **Creating again is rarely refused.** Most aggregates accept their creating command a second time and replace part of
  the state. The API generates the IDs, so callers mostly cannot cause it, but nothing in the aggregates prevents it.
- **Contexts read each other's views.** Authorization reads the offers of issuance, issuance reads the templates of
  library, and authorization and issuance share a claims type. None of this is a declared contract.
- **Flows are not resumable.** Accepting an offer, issuing and reissuing send several commands in one request. A failure
  in between leaves the earlier steps, and nothing picks the flow up again.
- **Integration events come from the in-process event bus,** not from a position in the event store.
- **`CONTEXT.md:16-25` is out of date.** It names aggregates that do not exist (`Holder`, `CredentialContainer`,
  `Presentation`, `VerificationRequest`), only some of the real ones, and not key management.
- **Production branches are not tested.** Crates built with `test_utils` or `cfg(test)` use fixed clocks, IDs and codes.
- **Untagged `Deserialize` on command enums** is used by nothing in production and could not tell several variants apart.

## 5. Improvements worth doing first

1. Create the profile at start only if there is none.
2. Sign linked domains with the keys that can sign, and report the others.
3. Refuse a second credential in one offer, or hand out all of them.
4. Refuse commands on a deleted public offer.
5. Build a received offer from the decoded query parameter instead of from a new URL.
6. Validate the DCQL query when a request is created.
7. Publish `presentation.failed` or drop it from the documentation.
8. Bring `CONTEXT.md` in line with the code.
9. Add the scenario harness as a test. `agent_application/tests/model.rs` checks names only, not behaviour.

## 6. Choices made for the model

| Question | Choice |
| --- | --- |
| Which subdomains, and are they core, supporting or generic? | A judgement, nothing in the code says so: exchange of credentials and organisational identity are core, credential design is supporting, the rest generic. |
| How are names formed? | kebab-case; an event drops its aggregate's name (`CredentialSigned` is `signed`). The annotations hold the Rust names. |
| What is an invariant? | A rule whose violation returns an error of the aggregate. Checks of handlers and services are constraints. |
| How are the two views per aggregate modelled? | One read model with several queries. |
| How are signed, random and time values written? | As placeholders such as `<credential JWT>`. |
