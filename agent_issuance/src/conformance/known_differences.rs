//! The known differences: scenarios of the model, which describes `bc-issuance`, on which this crate behaves
//! differently, each documented by an entry of `model/issuance/BEHAVIOUR-CHANGES.md`, and the invariants of the model
//! for refusals of `bc-issuance` that this crate does not make.

use super::{model, ISSUANCE};
use model_conformance::{assert_documented, KnownDifference, Model};
use serde_json::json;

/// The invariants of the model for refusals of `bc-issuance` that this crate does not make, by aggregate.
pub(super) const INVARIANTS_NOT_IN_THIS_CRATE: [(&str, &str); 6] = [
    ("nonce", "generated-once"),
    ("nonce", "nonce-generated"),
    ("nonce", "redeemed-once"),
    ("status-list", "created-once"),
    ("status-list", "room-left"),
    ("status-list", "index-in-use"),
];

/// The scenarios on which this crate shows a documented difference, with what it does instead.
pub(super) fn known_differences() -> Vec<KnownDifference> {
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
