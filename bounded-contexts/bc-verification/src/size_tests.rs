//! The measured thresholds of the size limit for the verified response of `OpenID4VP`, with the wallet of the tests and
//! the real token validator: how many credentials of a given size a response may present before its event exceeds
//! 64 KiB. `model/verification/FINDINGS.md` lists them.

use crate::conformance::size;
use crate::generic_oid4vc::{GenericAuthorizationRequest, GenericAuthorizationResponse};
use crate::ports::RelyingParty as _;
use crate::relying_party::ServicesRelyingParty;
use crate::request::OID4VPAuthorizationResponseVerified;
use crate::subjects;
use crate::test_utils::{dcql_query, Wallet};
use agent_secret_manager::service::Service as _;
use agent_verification::services::VerificationServices;
use eventsourcingdb::size::MAX_EVENT_BYTES;
use serde_json::json;

/// A `state` as the management route generates it.
const STATE: &str = "8f14e45fceea167a5a36dedd4bea2543c4a7f1e0b2d3c4e5f60718293a4b5c6d";

/// The bytes the verified event of a response takes that presents `count` credentials, each with a claim of `length`
/// characters, each for a credential query of its own.
async fn event_bytes(relying_party: &ServicesRelyingParty, wallet: &Wallet, count: usize, length: usize) -> usize {
    let ids: Vec<String> = (0..count).map(|index| format!("credential-{index}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let built = relying_party
        .build_request(STATE, "example-nonce", Some(dcql_query(&ids)), None)
        .await
        .unwrap();
    let GenericAuthorizationRequest::OID4VP(request) = built.authorization_request else {
        panic!("no OpenID4VP request");
    };
    let claim = "x".repeat(length);
    let answers: Vec<(&str, &str)> = ids.iter().map(|id| (*id, claim.as_str())).collect();
    let vp_token = wallet
        .vp_token_of("example-nonce", &request.body.client_id, &answers)
        .await;
    let GenericAuthorizationResponse::OID4VP(response) =
        serde_json::from_value(json!({ "vp_token": vp_token, "state": STATE })).unwrap()
    else {
        panic!("no OpenID4VP response");
    };
    let vp_token = relying_party.verify_oid4vp_response(&request, &response).await.unwrap();
    size().bytes(
        &subjects::of(STATE),
        &OID4VPAuthorizationResponseVerified {
            vp_token,
            state: Some(STATE.to_string()),
            validated: true,
        },
    )
}

/// The most credentials with a claim of `length` characters that fit, measured: estimated from the growth of the event
/// by one credential, then moved until that count fits and one more does not.
async fn most_credentials(relying_party: &ServicesRelyingParty, wallet: &Wallet, length: usize) -> usize {
    let one = event_bytes(relying_party, wallet, 1, length).await;
    let two = event_bytes(relying_party, wallet, 2, length).await;
    let per_credential = two - one;
    let mut most = (MAX_EVENT_BYTES - (one - per_credential)) / per_credential;
    while event_bytes(relying_party, wallet, most, length).await > MAX_EVENT_BYTES {
        most -= 1;
    }
    while event_bytes(relying_party, wallet, most + 1, length).await <= MAX_EVENT_BYTES {
        most += 1;
    }
    most
}

#[tokio::test]
async fn measured_thresholds_of_a_verified_response() {
    let relying_party = ServicesRelyingParty(VerificationServices::default().await);
    let wallet = Wallet::new().await;

    let empty = event_bytes(&relying_party, &wallet, 1, 0).await;
    let per_credential = event_bytes(&relying_party, &wallet, 2, 0).await - empty;
    let mut measured = vec![
        ("bytes of the event with one credential and an empty claim", empty),
        ("bytes per further credential with an empty claim", per_credential),
        ("longest claim of one credential", MAX_EVENT_BYTES - empty),
    ];
    for length in [0, 1024, 4096, 16_384] {
        measured.push((
            match length {
                0 => "credentials with an empty claim",
                1024 => "credentials with a claim of 1 KiB",
                4096 => "credentials with a claim of 4 KiB",
                _ => "credentials with a claim of 16 KiB",
            },
            most_credentials(&relying_party, &wallet, length).await,
        ));
    }
    assert_eq!(
        measured,
        [
            ("bytes of the event with one credential and an empty claim", 1180),
            ("bytes per further credential with an empty claim", 376),
            ("longest claim of one credential", 64_356),
            ("credentials with an empty claim", 171),
            ("credentials with a claim of 1 KiB", 46),
            ("credentials with a claim of 4 KiB", 14),
            ("credentials with a claim of 16 KiB", 3),
        ]
    );
}
