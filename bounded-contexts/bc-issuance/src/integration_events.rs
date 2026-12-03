//! The integration events of offers, credentials and reissuances, with the types and payloads
//! `docs/integration-events.md` documents, from the stored events of this crate. The integration event stream of the
//! application turns each stored event of the three aggregates into its integration event through
//! [`INTEGRATION_EVENTS`], with the ID and time of the stored event. [`cloud_event`] and [`IntegrationEvents`], which
//! number them per aggregate as the event bus did, are no longer used by the application.

use crate::credential::{CredentialEvent, Status};
use crate::offer::{DeliveryOptions, OfferEvent};
use crate::reissuance::ReissuanceEvent;
use chrono::{DateTime, Utc};
use identity_kit::status_list::StatusType;
use serde::{Deserialize, Serialize};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent;
use std::collections::HashMap;
use url::Url;

/// Public integration events emitted by the credential issuance bounded context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/issuance")]
pub enum IssuanceIntegrationEvent {
    /// Credential offer created and ready for holder interaction.
    #[serde(rename = "com.impierce.unicore.issuance.credential.offered")]
    CredentialOffered {
        /// Unique identifier of the credential offer.
        #[integration_event(subject)]
        offer_id: String,
        /// Configuration IDs of the credentials included in this offer.
        credential_configuration_ids: Vec<String>,
        /// Pre-authorized code for OID4VCI token exchange, if applicable.
        #[serde(skip_serializing_if = "Option::is_none")]
        pre_authorized_code: Option<String>,
        /// Optional transaction PIN code required to redeem the offer.
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_code: Option<String>,
        /// Optional out-of-band delivery options (such as recipient email).
        #[serde(skip_serializing_if = "Option::is_none")]
        delivery_options: Option<DeliveryOptions>,
    },
    /// Transaction code generated for a credential offer.
    #[serde(rename = "com.impierce.unicore.issuance.offer.tx_code_generated")]
    TxCodeGenerated {
        /// Unique identifier of the credential offer.
        #[integration_event(subject)]
        offer_id: String,
        /// Generated transaction PIN code required to redeem the offer.
        tx_code: String,
        /// Optional out-of-band delivery options (such as recipient email).
        #[serde(skip_serializing_if = "Option::is_none")]
        delivery_options: Option<DeliveryOptions>,
    },
    /// Credential offer delivery via email requested.
    #[serde(rename = "com.impierce.unicore.issuance.offer.email_sent")]
    CredentialOfferEmailSent {
        /// Unique identifier of the credential offer.
        #[integration_event(subject)]
        offer_id: String,
        /// Email address of the offer recipient.
        recipient_email: String,
        /// URL-encoded OID4VCI credential offer URI.
        form_url_encoded_credential_offer: String,
        /// Public landing page URL for redeeming the credential offer.
        offer_link: Url,
    },
    /// Holder credential request verified against an offer.
    #[serde(rename = "com.impierce.unicore.issuance.credential.request_verified")]
    CredentialRequestVerified {
        /// Unique identifier of the credential offer being redeemed.
        #[integration_event(subject)]
        offer_id: String,
        /// DID or subject identifier of the holder, if authenticated.
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_id: Option<String>,
    },
    /// Verifiable credential cryptographically signed and issued.
    #[serde(rename = "com.impierce.unicore.issuance.credential.issued")]
    CredentialIssued {
        /// Unique identifier of the issued credential.
        #[integration_event(subject)]
        credential_id: String,
        /// Lifecycle status of the credential (`"pending"` or `"issued"`).
        status: String,
    },
    /// Credential status updated or revoked on the status list.
    #[serde(rename = "com.impierce.unicore.issuance.credential.revoked")]
    CredentialRevoked {
        /// Unique identifier of the revoked credential.
        #[integration_event(subject)]
        credential_id: String,
    },
    /// Credential reissued from an existing credential and linked to a new offer.
    #[serde(rename = "com.impierce.unicore.issuance.credential.reissued")]
    CredentialReissued {
        /// Unique identifier of the reissuance record.
        #[integration_event(subject)]
        reissuance_id: String,
        /// Identifier of the original credential being superseded.
        original_credential_id: String,
        /// Identifier of the newly created replacement credential.
        new_credential_id: String,
        /// Identifier of the new credential offer created for the reissued credential.
        offer_id: String,
    },
}

/// The aggregate types of the IDs of the integration events, as the event stores of `cqrs-es` named them.
pub const OFFER: &str = "offer";
pub const CREDENTIAL: &str = "credential";
pub const REISSUANCE: &str = "reissuance";

/// An event of an aggregate whose events have integration events.
pub trait WithIntegrationEvent {
    /// The aggregate type in the IDs of the integration events.
    const AGGREGATE_TYPE: &'static str;

    /// The ID of the aggregate instance in the IDs and subjects of the integration events.
    fn aggregate_id(&self) -> &str;

    /// The integration event of the event, if it has one.
    fn integration_event(&self) -> Option<IssuanceIntegrationEvent>;
}

impl WithIntegrationEvent for OfferEvent {
    const AGGREGATE_TYPE: &'static str = OFFER;

    fn aggregate_id(&self) -> &str {
        self.offer_id()
    }

    fn integration_event(&self) -> Option<IssuanceIntegrationEvent> {
        match self {
            OfferEvent::CredentialOfferCreated(created) => {
                let credential_configuration_ids = match &created.credential_offer {
                    oid4vci::credential_offer::CredentialOffer::CredentialOffer(payload) => {
                        payload.credential_configuration_ids.iter().cloned().collect()
                    }
                    oid4vci::credential_offer::CredentialOffer::CredentialOfferUri(_) => Vec::new(),
                };
                Some(IssuanceIntegrationEvent::CredentialOffered {
                    offer_id: created.offer_id.clone(),
                    credential_configuration_ids,
                    pre_authorized_code: Some(created.pre_authorized_code.clone()),
                    tx_code: created.tx_code.clone(),
                    delivery_options: created.delivery_options.clone(),
                })
            }
            OfferEvent::TxCodeGenerated(generated) => Some(IssuanceIntegrationEvent::TxCodeGenerated {
                offer_id: generated.offer_id.clone(),
                tx_code: generated.tx_code.clone(),
                delivery_options: generated.delivery_options.clone(),
            }),
            OfferEvent::CredentialOfferEmailSent(sent) => Some(IssuanceIntegrationEvent::CredentialOfferEmailSent {
                offer_id: sent.offer_id.clone(),
                recipient_email: sent.recipient_email.clone(),
                form_url_encoded_credential_offer: sent.form_url_encoded_credential_offer.clone(),
                offer_link: sent.offer_link.clone(),
            }),
            OfferEvent::CredentialRequestVerified(verified) => {
                Some(IssuanceIntegrationEvent::CredentialRequestVerified {
                    offer_id: verified.offer_id.clone(),
                    subject_id: verified.subject_id.clone(),
                })
            }
            OfferEvent::CredentialsAdded(_)
            | OfferEvent::FormUrlEncodedCredentialOfferCreated(_)
            | OfferEvent::CredentialOfferSent(_)
            | OfferEvent::CredentialResponseCreated(_) => None,
        }
    }
}

impl WithIntegrationEvent for CredentialEvent {
    const AGGREGATE_TYPE: &'static str = CREDENTIAL;

    fn aggregate_id(&self) -> &str {
        self.credential_id()
    }

    fn integration_event(&self) -> Option<IssuanceIntegrationEvent> {
        match self {
            CredentialEvent::SignedCredentialCreated(created) => Some(IssuanceIntegrationEvent::CredentialIssued {
                credential_id: created.credential_id.clone(),
                status: "issued".to_string(),
            }),
            CredentialEvent::Signed(signed) => Some(IssuanceIntegrationEvent::CredentialIssued {
                credential_id: signed.credential_id.clone(),
                status: match signed.status {
                    Status::Pending => "pending",
                    Status::Issued => "issued",
                }
                .to_string(),
            }),
            CredentialEvent::StatusUpdated(updated) if updated.credential_status.status == StatusType::INVALID => {
                Some(IssuanceIntegrationEvent::CredentialRevoked {
                    credential_id: updated.credential_id.clone(),
                })
            }
            CredentialEvent::UnsignedCredentialCreated(_)
            | CredentialEvent::NotificationReceived(_)
            | CredentialEvent::StatusUpdated(_) => None,
        }
    }
}

impl WithIntegrationEvent for ReissuanceEvent {
    const AGGREGATE_TYPE: &'static str = REISSUANCE;

    fn aggregate_id(&self) -> &str {
        let ReissuanceEvent::Created(created) = self;
        &created.reissuance_id
    }

    fn integration_event(&self) -> Option<IssuanceIntegrationEvent> {
        let ReissuanceEvent::Created(created) = self;
        Some(IssuanceIntegrationEvent::CredentialReissued {
            reissuance_id: created.reissuance_id.clone(),
            original_credential_id: created.original_credential_id.clone(),
            new_credential_id: created.new_credential_id.clone(),
            offer_id: created.offer_id.clone(),
        })
    }
}

/// The integration event of `event`, the `sequence`th event of its aggregate instance, at `time`, with the ID
/// `<aggregate type>:<ID>:<sequence>` the event stores of `cqrs-es` gave it, and no caller.
#[must_use]
pub fn cloud_event<E: WithIntegrationEvent>(event: &E, sequence: usize, time: DateTime<Utc>) -> Option<CloudEvent> {
    let mut cloud_event = event.integration_event()?.into_cloud_event(None, None).ok()?;
    cloud_event.id = format!("{}:{}:{sequence}", E::AGGREGATE_TYPE, event.aggregate_id());
    cloud_event.time = Some(time);
    Some(cloud_event)
}

/// Numbers the events of each aggregate instance from its first one, as the event stores of `cqrs-es` numbered them,
/// and gives the integration event of each that has one.
#[derive(Debug, Default)]
pub struct IntegrationEvents {
    sequences: HashMap<String, usize>,
}

impl IntegrationEvents {
    /// The integration event of `event`, the next event of the subject `subject`, at `time`, if it has one.
    pub fn next<E: WithIntegrationEvent>(
        &mut self,
        subject: &str,
        event: &E,
        time: DateTime<Utc>,
    ) -> Option<CloudEvent> {
        let sequence = self.sequences.entry(subject.to_string()).or_default();
        *sequence += 1;
        cloud_event(event, *sequence, time)
    }
}

/// The integration events of the issuance context, for the integration event stream of the application.
pub const INTEGRATION_EVENTS: shared_kernel::ContextIntegrationEvents = shared_kernel::ContextIntegrationEvents {
    docs: <IssuanceIntegrationEvent as IntegrationEvent>::DOCS,
    stored_event_types: &[
        <OfferEvent as architecturekit::Events>::EVENT_TYPES,
        <CredentialEvent as architecturekit::Events>::EVENT_TYPES,
        <ReissuanceEvent as architecturekit::Events>::EVENT_TYPES,
    ],
    integration_event,
};

/// The integration event of a stored event of an offer, a credential or a reissuance, by its type and data, with the
/// payload, type and subject of [`WithIntegrationEvent::integration_event`]; the stream sets its ID and time.
/// `Ok(None)` for an event of another aggregate or context, or of a type without integration event.
///
/// # Errors
///
/// If the data of an event of an offer, a credential or a reissuance does not decode.
pub fn integration_event(event_type: &str, data: &serde_json::Value) -> Result<Option<CloudEvent>, serde_json::Error> {
    use architecturekit::Events as _;
    let integration_event = if let Some(event) = OfferEvent::from_data(event_type, data.clone()) {
        event?.integration_event()
    } else if let Some(event) = CredentialEvent::from_data(event_type, data.clone()) {
        event?.integration_event()
    } else if let Some(event) = ReissuanceEvent::from_data(event_type, data.clone()) {
        event?.integration_event()
    } else {
        return Ok(None);
    };
    integration_event
        .map(|integration_event| integration_event.into_cloud_event(None, None))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::{CredentialSigned, CredentialStatus, CredentialStatusUpdated, SignedCredentialCreated};
    use crate::offer::{CredentialOfferCreated, CredentialOfferEmailSent, OfferStatus, TxCodeGenerated};
    use crate::reissuance::ReissuanceCreated;

    fn time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-15T10:30:00Z").unwrap().to_utc()
    }

    #[test]
    fn a_signed_credential_created_is_credential_issued() {
        let event = CredentialEvent::SignedCredentialCreated(SignedCredentialCreated {
            credential_id: "cred-1".to_string(),
            template_id: None,
            signed_credential: serde_json::json!({}),
            notification_id: None,
        });
        assert_eq!(
            event.integration_event(),
            Some(IssuanceIntegrationEvent::CredentialIssued {
                credential_id: "cred-1".to_string(),
                status: "issued".to_string(),
            })
        );
        let signed = CredentialEvent::Signed(CredentialSigned {
            credential_id: "cred-1".to_string(),
            signed_credential: serde_json::json!("jwt"),
            credential_status: CredentialStatus::default(),
            status: Status::Issued,
        });
        assert_eq!(event.integration_event(), signed.integration_event());
    }

    #[test]
    fn only_an_invalid_status_is_credential_revoked() {
        let updated = |status| {
            CredentialEvent::StatusUpdated(CredentialStatusUpdated {
                credential_id: "cred-2".to_string(),
                credential_status: CredentialStatus {
                    status,
                    ..CredentialStatus::default()
                },
            })
        };
        assert_eq!(updated(StatusType::VALID).integration_event(), None);
        assert_eq!(
            updated(StatusType::INVALID).integration_event(),
            Some(IssuanceIntegrationEvent::CredentialRevoked {
                credential_id: "cred-2".to_string(),
            })
        );
    }

    #[test]
    fn a_reissuance_is_credential_reissued_with_the_id_of_before_and_no_caller() {
        let event = ReissuanceEvent::Created(ReissuanceCreated {
            reissuance_id: "reissue-1".to_string(),
            original_credential_id: "cred-old".to_string(),
            new_credential_id: "cred-new".to_string(),
            offer_id: "offer-1".to_string(),
            credential_configuration_id: "config-1".to_string(),
            reason: Some("expired".to_string()),
            trigger_type: None,
            triggered_by: None,
            created_at: time(),
        });

        let projected = IntegrationEvents::default()
            .next("/issuance/reissuance/reissue-1", &event, time())
            .unwrap();
        assert_eq!(projected.id, "reissuance:reissue-1:1");
        assert_eq!(projected.time, Some(time()));
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.issuance.credential.reissued"
        );
        assert_eq!(projected.source, "/services/issuance");
        assert_eq!(projected.subject.as_deref(), Some("reissue-1"));
        assert_eq!(projected.extension.callerid, None);
        assert_eq!(projected.extension.callertype, None);
    }

    #[test]
    fn a_tx_code_and_an_email_carry_their_values() {
        let generated = OfferEvent::TxCodeGenerated(TxCodeGenerated {
            offer_id: "offer-1".to_string(),
            tx_code: "123456".to_string(),
            delivery_options: Some(DeliveryOptions {
                recipient_email: Some("holder@example.test".to_string()),
            }),
        });
        let integration = generated.integration_event().unwrap();
        assert_eq!(
            integration.event_type(),
            "com.impierce.unicore.issuance.offer.tx_code_generated"
        );
        assert_eq!(integration.subject().as_deref(), Some("offer-1"));
        let cloud_event = integration.clone().into_cloud_event(None, None).unwrap();
        let data = cloud_event.data.as_ref().unwrap();
        assert_eq!(data["tx_code"], "123456");
        assert_eq!(data["delivery_options"]["recipient_email"], "holder@example.test");
        assert_eq!(
            IssuanceIntegrationEvent::from_cloud_event(&cloud_event).unwrap(),
            integration
        );

        let emailed = OfferEvent::CredentialOfferEmailSent(CredentialOfferEmailSent {
            offer_id: "offer-1".to_string(),
            recipient_email: "holder@example.test".to_string(),
            form_url_encoded_credential_offer: "openid-credential-offer://...".to_string(),
            offer_link: Url::parse("https://example.test/public/offers/offer-1").unwrap(),
            status: OfferStatus::Pending,
        });
        let integration = emailed.integration_event().unwrap();
        assert_eq!(
            integration.event_type(),
            "com.impierce.unicore.issuance.offer.email_sent"
        );
        assert_eq!(integration.subject().as_deref(), Some("offer-1"));
    }

    #[test]
    fn an_offer_created_is_credential_offered_with_its_configurations_numbered_per_offer() {
        let credential_offer = oid4vci::credential_offer::CredentialOffer::CredentialOffer(Box::new(
            oid4vci::credential_offer::CredentialOfferParameters {
                credential_issuer: Url::parse("https://issuer.example.test").unwrap().into(),
                credential_configuration_ids: oid4vci::credential_offer::CredentialConfigurationIds::try_new(vec![
                    "tmpl-diploma".to_string(),
                ])
                .unwrap(),
                grants: None,
            },
        ));
        let created = OfferEvent::CredentialOfferCreated(CredentialOfferCreated {
            offer_id: "offer-1".to_string(),
            grant_types: vec![oid4vci::credential_offer::GrantType::PreAuthorizedCode],
            credential_offer,
            credential_offer_uri: oid4vci::credential_offer::CredentialOffer::CredentialOfferUri(
                Url::parse("https://issuer.example.test/offers/offer-1").unwrap(),
            ),
            pre_authorized_code: "code-abc".to_string(),
            status: OfferStatus::Created,
            tx_code: None,
            delivery_options: None,
        });

        let integration = created.integration_event().unwrap();
        assert_eq!(
            integration,
            IssuanceIntegrationEvent::CredentialOffered {
                offer_id: "offer-1".to_string(),
                credential_configuration_ids: vec!["tmpl-diploma".to_string()],
                pre_authorized_code: Some("code-abc".to_string()),
                tx_code: None,
                delivery_options: None,
            }
        );
        let cloud_event = integration.clone().into_cloud_event(None, None).unwrap();
        let data = cloud_event.data.as_ref().unwrap();
        assert_eq!(
            data["credential_configuration_ids"],
            serde_json::json!(["tmpl-diploma"])
        );
        assert!(data.get("credential_ids").is_none());

        // The events of each subject are numbered from its first one, also those without an integration event.
        let mut numbering = IntegrationEvents::default();
        let first = numbering.next("/issuance/offer/a", &created, time()).unwrap();
        let other = numbering.next("/issuance/offer/b", &created, time()).unwrap();
        let again = numbering.next("/issuance/offer/a", &created, time()).unwrap();
        assert_eq!(
            [first.id, other.id, again.id],
            ["offer:offer-1:1", "offer:offer-1:1", "offer:offer-1:2"]
        );
    }

    /// The pure function of the stream gives the integration event of a stored event, with the payload, type and
    /// subject of the bridge before, and none for a type without integration event or of another context.
    #[test]
    fn the_integration_event_of_a_stored_event_is_that_of_its_typed_event() {
        use architecturekit::Events as _;
        let event = ReissuanceEvent::Created(ReissuanceCreated {
            reissuance_id: "reissue-1".to_string(),
            original_credential_id: "cred-old".to_string(),
            new_credential_id: "cred-new".to_string(),
            offer_id: "offer-1".to_string(),
            credential_configuration_id: "config-1".to_string(),
            reason: None,
            trigger_type: None,
            triggered_by: None,
            created_at: time(),
        });
        let projected = integration_event(event.event_type(), &event.to_data().unwrap())
            .unwrap()
            .unwrap();
        let expected = event.integration_event().unwrap().into_cloud_event(None, None).unwrap();
        assert_eq!(
            (
                &projected.event_type,
                &projected.source,
                &projected.subject,
                &projected.data
            ),
            (
                &expected.event_type,
                &expected.source,
                &expected.subject,
                &expected.data
            )
        );
        assert!(INTEGRATION_EVENTS
            .event_types()
            .any(|event_type| event_type == "com.impierce.unicore.issuance.credential.reissued"));
        assert_eq!(
            integration_event("com.impierce.unicore.library.template.created", &serde_json::json!({})).unwrap(),
            None
        );
        assert!(integration_event(event.event_type(), &serde_json::json!({ "unexpected": true })).is_err());
    }
}
