# Behaviour changes of `bc-identity`

Where the identity context on `bounded-contexts/bc-identity` behaves differently from the context before, on
`agent_identity` and `cqrs-es`, as a caller or an operator would observe it. The decisions behind them are in
`FINDINGS.md`, section 8.

- **State:** step 2 of `model/MIGRATION.md`. The application still runs `agent_identity`; nothing of this list is
  observable through the HTTP API yet. The last commit at which both implementations pass the model, with the known
  differences named below, is named in `FINDINGS.md`, section 8.
- **Scope:** the commands, events, read models and queries of the context, and the facade
  (`bc-identity/src/facade.rs`) with what it asks of other contexts and of the network.
- **Type of an entry:** "bug fix" where `bc-identity` fixes a bug of `agent_identity`; "foundation (ArchitectureKit)"
  or "foundation (EventSourcingDB)" where the change follows from the new stack; "choice" where it was decided while
  building `bc-identity`.
- **What the model describes:** the behaviour of `bc-identity`. Its aggregate and read-model scenarios pass against
  `bc-identity`; `agent_identity` passes them with the known differences of the entries with a heading
  (`known_differences` in `agent_identity/src/conformance.rs`).
- **Kept in step by a test:** an entry with a heading of its own names the scenarios that show it, and each is a
  scenario of the model (`behaviour_changes_with_a_heading_name_scenarios_of_the_model` in
  `bc-identity/src/conformance.rs`); `agent_identity` lists exactly those scenarios as known differences
  (`known_differences_are_documented` in `agent_identity/src/conformance.rs`).
- **Unchanged as-is behaviour:** the findings of section 3 of `FINDINGS.md` hold, unless an entry here says otherwise.
  The design questions among them are kept, not decided.

## Entries with scenarios

### I-B-1: The profile is created once

- **Type:** bug fix
- **Before:** `create-profile` on an existing profile replaces every field of it (finding "The profile is not checked
  to exist"). The start of the application sends it for an existing profile that is not provisioned when no display
  is configured, which replaces a display set at runtime with empty fields at every start.
- **After:** `create-profile` on a created profile is refused with `ProfileError::AlreadyCreated`. The start creates
  the profile only when its events hold none (I-B-4).
- **Scenarios:** `create-profile-again`

### I-B-2: The profile is updated only once created

- **Type:** bug fix
- **Before:** an update before the creation makes a profile with that field (finding "The profile is not checked to
  exist").
- **After:** every update, `update-source` included, on a profile never created is refused with
  `ProfileError::NotFound`. The read model still takes such events, which `bc-identity` does not write
  (`read-profile-updated-without-creation`).
- **Scenarios:** `update-display-name-without-profile`

## Commands and events

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-3 | A profile of any size is kept. | An event of more than 64 KiB is refused before anything is written, with `ProfileError::TooLarge`: a logo embedded as a `data:` URI of about 64 KiB, or a description or name of that size (test `refuses_a_logo_too_large_for_an_event`; database test `refuses_events_too_large_before_anything_is_written`). | `profile.rs` | foundation (EventSourcingDB) |
| I-B-4 | The start compares the configuration with the profile of the read model and sends commands: an existing profile that is not provisioned is created again when no display is configured; `update-source` is sent at every start with a provisioned display or over a provisioned profile, also when nothing differs. | `Identity::ensure_profile` decides from the events of the profile and sends a command only for what differs: no creation of an existing profile, no `update-source` for a source the profile has. Starting twice writes nothing the second time (database test `starting_twice_changes_nothing_the_second_time`). | `facade.rs` | bug fix |
| I-B-5 | `PATCH /v0/profile` asks the authorization checker for each field just before its command. | Every question is asked before the first command (database test `asks_every_question_before_the_first_write`). | `facade.rs` | choice |
| I-B-6 | Events are stored by aggregate type and ID with their Rust variant name. | On the subjects `/identity/profile`, `/identity/connection/<id>`, `/identity/document/<id>` and `/identity/service/<id>`, with the types `com.impierce.unicore.identity.<aggregate>.<event>`. The data is that of the model; the store registers its schemas at start, and the database refuses data that does not match. | `lib.rs`, `schemas.json` | foundation (EventSourcingDB) |
| I-B-7 | A command that loses a race fails with `AggregateConflict`; the in-memory store detects none. | A conflict is `StoreFailure::Conflict`, whatever the configuration; no command is decided again (database test `two_changes_of_one_subject_end_in_one_conflict`). | `facade.rs` | foundation (ArchitectureKit) |
| I-B-8 | Events carry the caller's ID and type as metadata. | No caller: EventSourcingDB records the time of an event, not who caused it. | `facade.rs` | choice |
| I-B-9 | The command handler logs `Executing command`, `Command rejected`, `Command failed` and the event store `Event committed`. | The same lines, at the same levels, with the operation names of `agent_identity` (`eventsourcingdb::execute`). The facade also logs `Identity read model behind a command` and `Identity projection reconnects` at `warn`. | `facade.rs` | foundation (ArchitectureKit) |

## Read models and queries

| ID | Before (`agent_identity`) | After (`bc-identity`) | Where | Type |
| --- | --- | --- | --- | --- |
| I-B-10 | The views are kept by the event store's view repository; a command answers after its view is updated. | The read models are in memory, rebuilt from all events at every start; `Identity::start` returns once they have caught up. A command answers from the events it wrote and then waits up to 5 seconds for its read model (database test `rebuilds_the_read_models_on_a_new_start`). | `facade.rs`, `projections.rs` | foundation (ArchitectureKit) |
