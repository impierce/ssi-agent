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

/// The ID of the credentials of the measurements.
fn credential_id() -> crate::subjects::CredentialId {
    crate::subjects::CredentialId::new(uuid::Uuid::nil().to_string()).unwrap()
}

/// The unsigned credential of `jwt_vc_json` with the configuration of the scenarios and a claim of `length` characters.
pub(crate) fn unsigned_credential_created(length: usize) -> Vec<crate::credential::CredentialEvent> {
    use crate::credential::{CredentialEvent, Data, UnsignedCredentialCreated};

    let configuration = serde_json::from_value(serde_json::json!({
        "format": "jwt_vc_json",
        "credential_definition": { "type": ["VerifiableCredential"] },
        "cryptographic_binding_methods_supported": ["did:jwk", "did:key"],
        "credential_signing_alg_values_supported": ["EdDSA"],
        "proof_types_supported": { "jwt": { "proof_signing_alg_values_supported": ["EdDSA", "ES256"] } },
        "credential_metadata": { "display": [{ "name": "Example" }] }
    }))
    .unwrap();
    vec![CredentialEvent::UnsignedCredentialCreated(UnsignedCredentialCreated {
        credential_id: uuid::Uuid::nil().to_string(),
        template_id: Some("template-1".to_string()),
        data: Data {
            raw: serde_json::json!({
                "credentialSubject": { "name": "n".repeat(length) },
                "type": ["VerifiableCredential"],
                "id": format!("urn:uuid:{}", uuid::Uuid::nil()),
                "name": "Example",
                "issuer": { "name": "UniCore" },
            }),
        },
        notification_id: Some("0".repeat(64)),
        credential_configuration: Box::new(configuration),
        created_at: Some(worst_time()),
        expires_at: None,
        signing_algorithm: None,
    })]
}

/// A credential signed by the instance, of `length` characters, on an entry of a list of a UUID.
pub(crate) fn credential_signed(length: usize) -> Vec<crate::credential::CredentialEvent> {
    use crate::credential::{CredentialEvent, CredentialSigned, CredentialStatus, Status};

    vec![CredentialEvent::Signed(CredentialSigned {
        credential_id: uuid::Uuid::nil().to_string(),
        signed_credential: serde_json::Value::String("s".repeat(length)),
        credential_status: CredentialStatus {
            index: 8191,
            status: StatusType::VALID,
            status_list_url: format!(
                "https://my-domain.example.org/ietf-oauth-token-status-list/{}",
                uuid::Uuid::nil()
            ),
        },
        status: Status::Issued,
    })]
}

/// A notification with a description of `length` characters.
pub(crate) fn notification_received(length: usize) -> Vec<crate::credential::CredentialEvent> {
    use crate::credential::{CredentialEvent, NotificationReceived};

    vec![CredentialEvent::NotificationReceived(NotificationReceived {
        credential_id: uuid::Uuid::nil().to_string(),
        notification: serde_json::from_value(serde_json::json!({
            "notification_id": "0".repeat(64),
            "event": "credential_failure",
            "event_description": "d".repeat(length),
        }))
        .unwrap(),
    })]
}

/// The events of `create-credential-offer` of an offer ID of `length` characters for `template-1`, by value, with a
/// transaction code of 6 digits and an email.
pub(crate) fn credential_offer_created(length: usize) -> (String, Vec<crate::offer::OfferEvent>) {
    use crate::offer::{CredentialOfferCreated, DeliveryOptions, OfferEvent, OfferStatus, TxCodeGenerated};
    use oid4vci::credential_offer::{
        CredentialConfigurationIds, CredentialOffer, CredentialOfferParameters, GrantType, Grants, PreAuthorizedCode,
    };

    let offer_id = "o".repeat(length);
    let credential_offer = CredentialOffer::CredentialOffer(Box::new(CredentialOfferParameters {
        credential_issuer: "https://my-domain.example.org/".parse::<url::Url>().unwrap().into(),
        credential_configuration_ids: CredentialConfigurationIds::try_new(vec!["template-1".to_string()]).unwrap(),
        grants: Some(Grants {
            authorization_code: None,
            pre_authorized_code: Some(PreAuthorizedCode {
                pre_authorized_code: "0".repeat(64),
                tx_code: None,
                ..Default::default()
            }),
        }),
    }));
    let mut uri: url::Url = "https://my-domain.example.org/openid4vci/credential-offer"
        .parse()
        .unwrap();
    uri.path_segments_mut().unwrap().push(&offer_id);
    let delivery_options = Some(DeliveryOptions {
        recipient_email: Some("holder@example.org".to_string()),
    });
    let events = vec![
        OfferEvent::CredentialOfferCreated(CredentialOfferCreated {
            offer_id: offer_id.clone(),
            grant_types: vec![GrantType::PreAuthorizedCode],
            credential_offer: credential_offer.clone(),
            credential_offer_uri: CredentialOffer::CredentialOfferUri(uri),
            pre_authorized_code: "0".repeat(64),
            status: OfferStatus::Created,
            tx_code: Some("000000".to_string()),
            delivery_options: delivery_options.clone(),
        }),
        OfferEvent::TxCodeGenerated(TxCodeGenerated {
            offer_id: offer_id.clone(),
            tx_code: "000000".to_string(),
            delivery_options,
        }),
    ];
    (offer_id, events)
}

/// The response of an offer of a UUID with a credential of `length` characters.
pub(crate) fn credential_response_created(length: usize) -> Vec<crate::offer::OfferEvent> {
    credential_response_of(&uuid::Uuid::nil().to_string(), length)
}

/// The response of the offer `offer_id` with a credential of `length` characters.
fn credential_response_of(offer_id: &str, length: usize) -> Vec<crate::offer::OfferEvent> {
    use crate::offer::{CredentialResponseCreated, OfferEvent, OfferStatus};

    vec![OfferEvent::CredentialResponseCreated(CredentialResponseCreated {
        offer_id: offer_id.to_string(),
        credential_response: serde_json::from_value(serde_json::json!({
            "credentials": [{ "credential": "c".repeat(length) }],
            "notification_id": "0".repeat(64),
        }))
        .unwrap(),
        status: OfferStatus::Issued,
    })]
}

/// The longest claim of an unsigned credential of [`unsigned_credential_created`] that fits.
pub(crate) const LONGEST_CLAIM: usize = 64_098;
/// The longest signed credential of [`credential_signed`] that fits.
pub(crate) const LONGEST_SIGNED_CREDENTIAL: usize = 64_635;
/// The longest description of a notification that fits.
pub(crate) const LONGEST_NOTIFICATION_DESCRIPTION: usize = 64_675;
/// The longest offer ID whose offer fits: it is in the event twice, as ID and in the `credential_offer_uri`.
pub(crate) const LONGEST_OFFER_ID_OF_AN_OFFER: usize = 32_106;
/// The longest credential of a credential response that fits.
pub(crate) const LONGEST_RESPONSE_CREDENTIAL: usize = 64_677;
/// The longest credential the API client signed whose `signed-credential-created` fits.
pub(crate) const LONGEST_CLIENT_SIGNED_CREDENTIAL: usize = 64_690;
/// The longest offer ID whose response holds a signed credential of [`LONGEST_SIGNED_CREDENTIAL`] characters.
pub(crate) const LONGEST_OFFER_ID_OF_A_LONGEST_RESPONSE: usize = 78;

/// A response holds the one credential handed out, the last of the offer, so the credentials of an offer do not add
/// up in it. It holds the offer ID besides: a credential that fits `signed` fits the response of an offer whose ID is
/// a UUID, not that of an offer with a long ID; a credential the API client signed can fit its creation but not a
/// response.
#[test]
fn measured_thresholds_of_a_response() {
    let credential = subjects::credential(&credential_id());
    let client_signed = |length: usize| {
        vec![crate::credential::CredentialEvent::SignedCredentialCreated(
            crate::credential::SignedCredentialCreated {
                credential_id: uuid::Uuid::nil().to_string(),
                template_id: Some("template-1".to_string()),
                signed_credential: serde_json::Value::String("s".repeat(length)),
                notification_id: Some("0".repeat(64)),
            },
        )]
    };
    assert_eq!(
        longest(|length| size().all_fit(&credential, &client_signed(length))),
        LONGEST_CLIENT_SIGNED_CREDENTIAL
    );
    assert_eq!(
        longest(|length| {
            let offer_id = "o".repeat(length);
            size().all_fit(
                &subjects::offer(&offer_id),
                &credential_response_of(&offer_id, LONGEST_SIGNED_CREDENTIAL),
            )
        }),
        LONGEST_OFFER_ID_OF_A_LONGEST_RESPONSE
    );
}

#[test]
fn measured_thresholds_of_credentials_and_offers() {
    let credential = subjects::credential(&credential_id());
    assert_eq!(
        longest(|length| size().all_fit(&credential, &unsigned_credential_created(length))),
        LONGEST_CLAIM
    );
    assert_eq!(
        longest(|length| size().all_fit(&credential, &credential_signed(length))),
        LONGEST_SIGNED_CREDENTIAL
    );
    assert_eq!(
        longest(|length| size().all_fit(&credential, &notification_received(length))),
        LONGEST_NOTIFICATION_DESCRIPTION
    );
    assert_eq!(
        longest(|length| {
            let (offer_id, events) = credential_offer_created(length);
            size().all_fit(&subjects::offer(&offer_id), &events)
        }),
        LONGEST_OFFER_ID_OF_AN_OFFER
    );
    let offer = subjects::offer(&uuid::Uuid::nil().to_string());
    assert_eq!(
        longest(|length| size().all_fit(&offer, &credential_response_created(length))),
        LONGEST_RESPONSE_CREDENTIAL
    );
}
