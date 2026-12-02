//! The measured size thresholds of the events of this crate, for the source of the database tests,
//! `https://unicore.test`; a longer public URL lowers each by its extra length. `model/issuance/FINDINGS.md`, section 8,
//! "Event sizes", records them; the database tests write at a threshold and are refused one character beyond it.

use crate::conformance::size;
use crate::public_offer::{PublicOfferCreated, PublicOfferEvent};
use crate::reissuance::{ReissuanceCreated, ReissuanceEvent};
use crate::server_config::{CredentialConfigurationUpdated, ServerConfigEvent};
use crate::status_list::{empty_list, IndexAdded, StatusListEvent, ENTRIES, LIMIT};
use crate::subjects::{self, ReissuanceId, StatusListId};
use agent_shared::config::Authorization;
use architecturekit::Events;
use identity_kit::status_list::{StatusList, StatusType};
use rand::{Rng as _, SeedableRng as _};

/// A time with nine digits of fractions of a second, the longest a time of the clock is written with.
fn worst_time() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_767_225_600, 123_456_789).unwrap()
}

/// The longest value of `length` for which `fits` holds, searched up to 70,000.
pub(crate) fn longest(fits: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (0, 70_000);
    assert!(fits(low) && !fits(high));
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if fits(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

/// The created event of the public offer of an offer ID of `length` characters and the template `template-1`.
pub(crate) fn public_offer_created(length: usize) -> (String, Vec<PublicOfferEvent>) {
    let offer_id = "o".repeat(length);
    let event = PublicOfferEvent::Created(PublicOfferCreated {
        offer_id: offer_id.clone(),
        template_id: "template-1".to_string(),
        created_at: worst_time(),
    });
    (offer_id, vec![event])
}

/// The longest offer ID whose public offer fits, with the template `template-1`.
pub(crate) const LONGEST_OFFER_ID: usize = 64_807;

/// The longest reason of a reissuance with the other fields of [`reissuance_created`] that fits.
pub(crate) const LONGEST_REASON: usize = 64_511;

pub(crate) fn reissuance_created(reason_length: usize) -> Vec<ReissuanceEvent> {
    vec![ReissuanceEvent::Created(ReissuanceCreated {
        reissuance_id: uuid::Uuid::nil().to_string(),
        original_credential_id: uuid::Uuid::nil().to_string(),
        new_credential_id: uuid::Uuid::nil().to_string(),
        offer_id: uuid::Uuid::nil().to_string(),
        credential_configuration_id: "template-1".to_string(),
        reason: Some("r".repeat(reason_length)),
        trigger_type: Some("manual".to_string()),
        triggered_by: Some("example-operator".to_string()),
        created_at: worst_time(),
    })]
}

#[test]
fn measured_thresholds_of_public_offers_and_reissuances() {
    let fits_offer = |length| {
        let (offer_id, events) = public_offer_created(length);
        size().all_fit(&subjects::public_offer(&offer_id), &events)
    };
    assert_eq!(longest(fits_offer), LONGEST_OFFER_ID);

    let reissuance = subjects::reissuance(&ReissuanceId::new(uuid::Uuid::nil().to_string()).unwrap());
    assert_eq!(
        longest(|length| size().all_fit(&reissuance, &reissuance_created(length))),
        LONGEST_REASON
    );
}

/// A list of every entry, in use or not, with random statuses of two bits: the least compressible list there is.
fn random_list(seed: u64) -> StatusList {
    let mut generator = rand::rngs::StdRng::seed_from_u64(seed);
    let mut list = empty_list();
    for index in 0..ENTRIES as u64 {
        list.set(index, StatusType(generator.random_range(0..4))).unwrap();
    }
    list
}

/// The bytes `index-added` takes as stored with `used` indices in use, the largest ones first, as a list of random
/// statuses.
fn index_added_bytes(used: usize) -> usize {
    let id = StatusListId::new(uuid::Uuid::nil().to_string()).unwrap();
    let used_indices: Vec<usize> = (ENTRIES - used..ENTRIES).collect();
    let event = IndexAdded {
        id: id.to_string(),
        status_list: random_list(0),
        index: used_indices[used - 1],
        used_indices,
        status: StatusType::VALID,
    };
    let fits = size().all_fit(
        &subjects::status_list(&id),
        &[StatusListEvent::IndexAdded(event.clone())],
    );
    assert!(fits);
    size().bytes(&subjects::status_list(&id), &event)
}

/// The whole list and every index in use stay well below the limit: at 70% (5734 indices, the most the decider takes)
/// and with every entry in use, which only lists of before the limit could have.
#[test]
fn a_status_list_fits_at_the_limit_and_with_every_entry_in_use() {
    assert_eq!(index_added_bytes(LIMIT), 32_185);
    assert_eq!(index_added_bytes(ENTRIES), 43_365);
}

/// The configuration event of a template of the test configuration with `claims` claim descriptions, each with a name
/// and a display of 20 characters, and a logo of `logo` characters.
pub(crate) fn configuration_updated(claims: usize, logo: usize) -> Vec<ServerConfigEvent> {
    let claims: Vec<_> = (0..claims)
        .map(|index| {
            serde_json::json!({
                "path": ["credentialSubject", format!("claim-{index:06}-of-the-template")],
                "mandatory": false,
                "display": [{ "name": format!("Claim {index:06} name...") , "locale": "en" }]
            })
        })
        .collect();
    let mut display = serde_json::json!({ "name": "Example" });
    if logo > 0 {
        display["logo"] = serde_json::json!({ "uri": format!("data:image/png;base64,{}", "A".repeat(logo)) });
    }
    let credential_configuration = serde_json::from_value(serde_json::json!({
        "format": "vc+sd-jwt",
        "credential_definition": { "type": ["VerifiableCredential", "ExampleCredential"] },
        "cryptographic_binding_methods_supported": ["did:jwk", "did:key"],
        "credential_signing_alg_values_supported": ["EdDSA"],
        "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["EdDSA", "ES256"] } },
        "credential_metadata": { "display": [display], "claims": claims }
    }))
    .unwrap();
    vec![ServerConfigEvent::CredentialConfigurationUpdated(
        CredentialConfigurationUpdated {
            credential_configuration_id: "template-1".to_string(),
            provisioned: false,
            credential_configuration,
            authorization: Authorization {
                pre_authorized: true,
                tx_code_constraints: None,
            },
        },
    )]
}

/// The most claim descriptions a configuration without logo fits with.
pub(crate) const MOST_CLAIMS: usize = 466;
/// The longest logo, as the characters of base64 of a `data:` URI, a configuration without claims fits with.
pub(crate) const LONGEST_LOGO: usize = 64_343;

#[test]
fn measured_thresholds_of_a_credential_configuration() {
    let subject = subjects::server_config();
    assert_eq!(
        longest(|claims| size().all_fit(&subject, &configuration_updated(claims, 0))),
        MOST_CLAIMS
    );
    assert_eq!(
        longest(|logo| size().all_fit(&subject, &configuration_updated(0, logo))),
        LONGEST_LOGO
    );
    let one = configuration_updated(0, 0);
    let bytes = one[0].to_data().unwrap().to_string().len();
    assert!(bytes < 1_000, "{bytes}");
}
