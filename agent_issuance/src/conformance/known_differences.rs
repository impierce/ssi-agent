//! The known differences: scenarios of the model, which describes `bc-issuance`, on which this crate behaves
//! differently, each documented by an entry of `model/issuance/BEHAVIOUR-CHANGES.md`, and the invariants of the model
//! for refusals of `bc-issuance` that this crate does not make.

use super::{model, ISSUANCE};
use model_conformance::{assert_documented, KnownDifference, Message, Model};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The invariants of the model for refusals of `bc-issuance` that this crate does not make, by aggregate.
pub(super) const INVARIANTS_NOT_IN_THIS_CRATE: [(&str, &str); 8] = [
    ("credential", "credential-created"),
    ("nonce", "generated-once"),
    ("nonce", "nonce-generated"),
    ("nonce", "redeemed-once"),
    ("status-list", "created-once"),
    ("status-list", "room-left"),
    ("status-list", "index-in-use"),
    ("server-config", "initialized-once"),
];

/// An event of a scenario, as the model names it.
#[derive(Clone, Debug, Deserialize, PartialEq)]
struct Named {
    event: String,
    data: Value,
}

/// The payloads of the server config's events in a scenario of the model and as this crate writes them
/// (`server_config_as_is.json`): `bc-issuance` writes what changed, this crate the whole metadata and every
/// configuration (S-B-9). `then_old` is what this crate writes on the scenario's command.
#[derive(Debug, Deserialize)]
struct AsIs {
    unit: String,
    scenario: String,
    given_new: Vec<Named>,
    given_old: Vec<Named>,
    then_new: Option<Vec<Named>>,
    then_old: Option<Vec<Named>>,
}

static AS_IS: LazyLock<Vec<AsIs>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("server_config_as_is.json")).expect("`server_config_as_is.json` is valid")
});

/// The `given` events of a scenario of `unit` as this crate writes them, for those `given` as the model writes them.
///
/// # Errors
///
/// If no scenario of `unit` has these `given` events.
pub(super) fn as_is_given(unit: &str, given: Vec<Message>) -> Result<Vec<Message>, String> {
    if given.is_empty() {
        return Ok(given);
    }
    let named: Vec<Named> = given
        .into_iter()
        .map(|message| Named {
            event: message.name,
            data: message.data,
        })
        .collect();
    let entry = AS_IS
        .iter()
        .find(|entry| entry.unit == unit && entry.given_new == named)
        .ok_or_else(|| format!("`server_config_as_is.json` has no scenario of `{unit}` with these events"))?;
    Ok(entry
        .given_old
        .iter()
        .map(|event| Message {
            name: event.event.clone(),
            data: event.data.clone(),
        })
        .collect())
}

/// The entry of `model/issuance/BEHAVIOUR-CHANGES.md` that documents what this crate writes on the server-config
/// scenario `scenario`.
fn server_config_entry(scenario: &str) -> &'static str {
    match scenario {
        "initialize-server-metadata-again" => "S-B-10",
        "remove-unknown-credential-configuration" => "S-B-11",
        scenario if scenario.ends_with("-unchanged") => "S-B-11",
        _ => "S-B-9",
    }
}

/// The server-config scenarios on which this crate writes other events than the model says.
fn server_config_differences() -> Vec<KnownDifference> {
    AS_IS
        .iter()
        .filter(|entry| entry.unit == "server-config")
        .filter_map(|entry| {
            let old = entry.then_old.as_ref()?;
            (entry.then_new.as_ref() != Some(old)).then(|| {
                let scenario: &'static str = Box::leak(entry.scenario.clone().into_boxed_str());
                KnownDifference::events(
                    "server-config",
                    scenario,
                    server_config_entry(scenario),
                    old.iter().map(|event| {
                        let name: &'static str = Box::leak(event.event.clone().into_boxed_str());
                        (name, event.data.clone())
                    }),
                )
            })
        })
        .collect()
}

/// The scenarios on which this crate shows a documented difference, with what it does instead.
pub(super) fn known_differences() -> Vec<KnownDifference> {
    let mut differences = listed_differences();
    differences.extend(server_config_differences());
    differences
}

/// The known differences but those of the server config's payloads.
fn listed_differences() -> Vec<KnownDifference> {
    let nonce = |c_nonce: &str, is_redeemed: bool| json!({ "c_nonce": c_nonce, "is_redeemed": is_redeemed });
    vec![
        KnownDifference::events(
            "nonce",
            "generate-redeemed-nonce-again",
            "S-B-2",
            [("generated", nonce("example-nonce", false))],
        ),
        KnownDifference::events(
            "nonce",
            "redeem-nonce-again",
            "S-B-1",
            [("redeemed", nonce("example-nonce", true))],
        ),
        KnownDifference::events(
            "nonce",
            "redeem-unknown-nonce",
            "S-B-1",
            [("redeemed", nonce("example-nonce", true))],
        ),
        KnownDifference::events(
            "nonce",
            "redeem-other-nonce",
            "S-B-1",
            [("redeemed", nonce("example-other-nonce", true))],
        ),
        KnownDifference::events(
            "public-offer",
            "take-deleted-public-offer-offline",
            "S-B-3",
            [("taken-offline", json!({ "offer_id": "offer-1" }))],
        ),
        KnownDifference::events("public-offer", "take-deleted-public-offer-online", "S-B-3", []),
        KnownDifference::events(
            "public-offer",
            "delete-deleted-public-offer",
            "S-B-3",
            [("deleted", json!({ "offer_id": "offer-1" }))],
        ),
        KnownDifference::events(
            "public-offer",
            "take-public-offer-offline-under-other-offer-id",
            "S-B-4",
            [("taken-offline", json!({ "offer_id": "offer-2" }))],
        ),
        KnownDifference::events(
            "status-list",
            "create-status-list-again",
            "S-B-6",
            [(
                "created",
                json!({ "id": "status-list-1", "status_list": "<empty status list>", "used_indices": [] }),
            )],
        ),
        KnownDifference::events(
            "status-list",
            "update-unused-index",
            "S-B-7",
            [(
                "index-updated",
                json!({
                    "id": "status-list-1",
                    "status_list": "<list: random everywhere>",
                    "index": 200,
                    "status": "SUSPENDED"
                }),
            )],
        ),
        KnownDifference::events(
            "status-list",
            "add-index-beyond-the-limit",
            "S-B-8",
            [(
                "index-added",
                json!({
                    "id": "status-list-1",
                    "status_list": "<list: 123 VALID; random elsewhere>",
                    "used_indices": "<5734 indices in use, then 123>",
                    "index": 123,
                    "status": "VALID"
                }),
            )],
        ),
        KnownDifference::events(
            "credential",
            "add-notification-to-unknown-credential",
            "S-B-12",
            [(
                "notification-received",
                json!({
                    "credential_id": "123e4567-e89b-12d3-a456-426614174000",
                    "notification": { "notification_id": "notification-1", "event": "credential_accepted" }
                }),
            )],
        ),
        KnownDifference::result(
            "public-offers",
            "list-deleted-public-offer-taken-offline",
            "S-B-5",
            json!([{ "id": "", "templateId": "", "amountIssued": 0, "status": "Inactive" }]),
        ),
    ]
}

/// The known differences of `unit`.
pub(super) fn of(unit: &str) -> Vec<KnownDifference> {
    known_differences()
        .into_iter()
        .filter(|difference| difference.unit == unit)
        .collect()
}

/// The known differences are those `model/issuance/BEHAVIOUR-CHANGES.md` names.
#[test]
fn known_differences_are_documented() {
    let path = Model::default_directory().join("issuance/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_documented(
        &markdown,
        "model/issuance/BEHAVIOUR-CHANGES.md",
        &model(),
        ISSUANCE,
        &known_differences(),
    );
}
