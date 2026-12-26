//! The values of the services: the service as its read model holds it, the published presentations, and the
//! issuing of Domain Linkage Credentials that the deciders of the linked domains call.

use crate::error::ServiceError;
use crate::services::IdentityServices;
use agent_secret_manager::signer::SubjectSigner;
use chrono::{DateTime, TimeDelta, Utc};
use identity_kit::{
    did::{DidUrl, Service as DocumentService, VerificationMethod},
    domain_linkage::{self, DomainLinkageConfiguration, DomainLinkageCredentialBuilder},
    linked_vp,
    vc::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::SystemTime};
use tracing::debug;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceResource {
    LinkedDomains(DomainLinkageConfiguration),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Service {
    #[serde(rename = "id")]
    pub service_id: String,
    pub service: Option<DocumentService>,
    pub presentations: Vec<LinkedVerifiablePresentation>,
    pub resource: Option<ServiceResource>,
    pub is_deleted: bool,
    /// The origins the published Domain Linkage Credentials claim, sorted and deduplicated. These
    /// are whatever the caller linked at runtime and bear no relation to the deployment's own DID.
    pub origins: Vec<Url>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LinkedVerifiablePresentation {
    pub presentation_id: String,
    /// The DID that signed the presentation and is the subject of its credentials.
    pub holder: String,
    /// The absolute URL at which the presentation was published when it was added.
    #[schema(value_type = String)]
    pub url: Url,
}

pub const LINKED_DOMAINS_VALIDITY_DAYS: u32 = 365;
pub const LINKED_DOMAINS_RENEWAL_WINDOW_DAYS: i64 = 30;

impl Service {
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.is_deleted && (self.service.is_some() || !self.presentations.is_empty())
    }

    #[must_use]
    pub fn needs_renewal(&self, now: DateTime<Utc>) -> bool {
        if !self.is_active() {
            return false;
        }
        let Some(ServiceResource::LinkedDomains(configuration)) = &self.resource else {
            return false;
        };
        let threshold = now + TimeDelta::days(LINKED_DOMAINS_RENEWAL_WINDOW_DAYS);
        let threshold = Timestamp::try_from(SystemTime::from(threshold)).unwrap_or(Timestamp::MAX);
        configuration.linked_dids.is_empty()
            || configuration.entries().any(|(_, linkage)| {
                linkage
                    .ok()
                    .and_then(|linkage| linkage.expires)
                    .is_none_or(|expiration| expiration <= threshold)
            })
    }

    #[must_use]
    pub fn is_published(&self, presentation_id: &str) -> bool {
        self.presentations
            .iter()
            .any(|presentation| presentation.presentation_id == presentation_id)
    }

    /// Shared by the decider and the projection, so both replay the delta identically.
    pub fn apply_linked_verifiable_presentations_added(
        &mut self,
        service_id: String,
        presentations: Vec<LinkedVerifiablePresentation>,
    ) {
        self.service_id = service_id;
        for presentation in presentations {
            if !self.is_published(&presentation.presentation_id) {
                self.presentations.push(presentation);
            }
        }
        self.is_deleted = false;
    }

    /// Shared by the decider and the projection, so both replay the delta identically.
    pub fn apply_linked_verifiable_presentations_removed(&mut self, service_id: String, presentation_ids: &[String]) {
        self.service_id = service_id;
        self.presentations
            .retain(|presentation| !presentation_ids.contains(&presentation.presentation_id));
        self.is_deleted = self.presentations.is_empty();
    }
}

/// The URL at which the presentation `presentation_id` is published below `public_url`.
///
/// # Errors
///
/// If `public_url` cannot have path segments.
pub fn linked_verifiable_presentation_url(public_url: &Url, presentation_id: &str) -> Result<Url, ServiceError> {
    let mut url = public_url.clone();
    url.path_segments_mut()
        .map_err(|()| ServiceError::InvalidUrlError(public_url.to_string()))?
        .pop_if_empty()
        .push("linked-verifiable-presentations")
        .push(presentation_id);
    Ok(url)
}

/// The service entry that publishes `presentations` in the DID document of `document_did`.
///
/// # Errors
///
/// Without presentations, or if the entry cannot be built.
pub fn linked_verifiable_presentation_service(
    service_id: &str,
    document_did: &str,
    presentations: &[LinkedVerifiablePresentation],
) -> Result<DocumentService, ServiceError> {
    use ServiceError::{EmptyPresentationIds, InvalidDidError, ServiceBuilderError};

    if presentations.is_empty() {
        return Err(EmptyPresentationIds);
    }
    let id =
        DidUrl::parse(&format!("{document_did}#{service_id}")).map_err(|error| InvalidDidError(error.to_string()))?;

    linked_vp::service(id, presentations.iter().map(|presentation| presentation.url.clone()))
        .map_err(|error| ServiceBuilderError(error.to_string()))
}

/// Reduces a URL to its origin: scheme, host and non-default port, with no path.
///
/// Credentials claim origins, so a caller who supplies a URL with a path must end up linking the same
/// domain as one who supplies the bare origin. Canonicalizing on the way in is what keeps the stored
/// set, the credentials' claims and the published endpoint all speaking about the same thing.
fn canonical_origin(url: &Url) -> Result<Url, ServiceError> {
    url.origin()
        .ascii_serialization()
        .parse()
        .map_err(|err: url::ParseError| ServiceError::InvalidUrlError(err.to_string()))
}

/// Canonicalizes, sorts and deduplicates origins so that a given set always produces byte-identical
/// output, regardless of the order or spelling the caller used.
///
/// # Errors
///
/// If an origin is opaque.
pub fn normalized(origins: &[Url]) -> Result<Vec<Url>, ServiceError> {
    let mut origins = origins.iter().map(canonical_origin).collect::<Result<Vec<_>, _>>()?;
    origins.sort_unstable();
    origins.dedup();
    Ok(origins)
}

/// Builds the `LinkedDomains` service entry for `origins`.
///
/// The DID Configuration specification allows a `serviceEndpoint` to be *either* a bare origin string
/// or an object with an `origins` array, so a single linked domain is written in the simpler string
/// form and only multiple domains use the array.
///
/// # Errors
///
/// Without origins, or if the entry cannot be built.
pub fn linked_domains_service(service_id: &str, origins: &[Url]) -> Result<DocumentService, ServiceError> {
    if origins.is_empty() {
        return Err(ServiceError::EmptyOriginsError);
    }
    // This service is DID method-agnostic. When added to an enabled DID Document, its placeholder
    // value is replaced with the appropriate DID method-specific identifier.
    let id = DidUrl::parse(&format!("did:place:holder#{service_id}"))
        .map_err(|err| ServiceError::InvalidDidError(err.to_string()))?;

    domain_linkage::service(id, origins.iter().cloned())
        .map_err(|err| ServiceError::ServiceBuilderError(err.to_string()))
}

/// Issues one Domain Linkage Credential per (origin, verification method) pair — each credential
/// claims exactly one origin, so linking N domains with M signing keys publishes N×M credentials —
/// and pairs them with the `LinkedDomains` service entry naming every origin.
///
/// Emitted in `(origin, verification method)` order so that a given set of inputs always produces a
/// byte-identical `did-configuration.json`.
///
/// # Errors
///
/// If a verification method names no algorithm it signs with, a key cannot sign, or nothing was signed.
pub async fn issue_linked_domains(
    services: &Arc<IdentityServices>,
    service_id: &str,
    verification_methods: Vec<VerificationMethod>,
    origins: &[Url],
    issuance_date: DateTime<Utc>,
) -> Result<(DocumentService, ServiceResource), ServiceError> {
    use ServiceError::{
        DomainLinkageCredentialBuilderError, EmptyLinkedDidsError, InvalidTimestampError,
        MissingVerificationMethodAlgorithm, SigningError, UnsupportedVerificationMethodAlgorithm,
    };

    let subject = &services.subject;
    let expiration_date = issuance_date
        // TODO: make this configurable
        .checked_add_signed(TimeDelta::days(LINKED_DOMAINS_VALIDITY_DAYS.into()))
        .ok_or(InvalidTimestampError)?;
    let timestamp =
        |time: DateTime<Utc>| Timestamp::try_from(SystemTime::from(time)).map_err(|_| InvalidTimestampError);
    let (issuance_date, expiration_date) = (timestamp(issuance_date)?, timestamp(expiration_date)?);

    let mut configuration = DomainLinkageConfiguration::new();

    for origin in origins {
        for verification_method in &verification_methods {
            let verification_method_id = &verification_method.id;
            let alg = verification_method
                .public_key_jwk()
                .and_then(|jwk| jwk.alg())
                .ok_or_else(|| MissingVerificationMethodAlgorithm(verification_method_id.to_string()))?;
            let alg = alg
                .parse()
                .map_err(|_| UnsupportedVerificationMethodAlgorithm(alg.to_string()))?;

            let signer = SubjectSigner::for_method(subject.clone(), verification_method_id.clone(), alg);
            let credential = DomainLinkageCredentialBuilder::new(
                verification_method_id.did().clone(),
                origin,
                issuance_date,
                expiration_date,
            )
            .map_err(|err| DomainLinkageCredentialBuilderError(err.to_string()))?
            .sign(verification_method_id, &signer)
            .await
            .map_err(|err| SigningError(err.to_string()))?;

            configuration = configuration.with_credential(credential);
        }
    }

    if configuration.linked_dids.is_empty() {
        return Err(EmptyLinkedDidsError);
    }

    debug!(
        origins = origins.len(),
        credentials = configuration.linked_dids.len(),
        "Domain Linkage Credentials issued"
    );

    Ok((
        linked_domains_service(service_id, origins)?,
        ServiceResource::LinkedDomains(configuration),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applying_presentation_deltas_keeps_order_and_skips_published_ones() {
        let presentation = |id: &str| LinkedVerifiablePresentation {
            presentation_id: id.into(),
            holder: "did:web:my-domain.example.org".into(),
            url: format!("https://my-domain.example.org/linked-verifiable-presentations/{id}")
                .parse()
                .unwrap(),
        };
        let service_id = || crate::LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID.to_string();
        let mut service = Service::default();

        service.apply_linked_verifiable_presentations_added(
            service_id(),
            vec![presentation("a"), presentation("b"), presentation("c")],
        );
        service.apply_linked_verifiable_presentations_added(service_id(), vec![presentation("c"), presentation("d")]);
        assert_eq!(service.presentations, ["a", "b", "c", "d"].map(presentation).to_vec());

        service.apply_linked_verifiable_presentations_removed(service_id(), &["b".into(), "d".into()]);
        assert_eq!(service.presentations, ["a", "c"].map(presentation).to_vec());
        assert!(!service.is_deleted);

        service.apply_linked_verifiable_presentations_removed(service_id(), &["a".into(), "c".into()]);
        assert!(service.presentations.is_empty());
        assert!(service.is_deleted);

        service.apply_linked_verifiable_presentations_added(service_id(), vec![presentation("e")]);
        assert!(!service.is_deleted);
        assert!(service.is_active());
    }

    #[test]
    fn presentation_url_treats_the_id_as_one_encoded_path_segment() {
        let url =
            linked_verifiable_presentation_url(&"https://example.org/unicore/".parse().unwrap(), "contains/?# a space")
                .unwrap();

        assert_eq!(
            url.as_str(),
            "https://example.org/unicore/linked-verifiable-presentations/contains%2F%3F%23%20a%20space"
        );
    }
}

/// The times of the Domain Linkage Credentials of the tests.
#[cfg(feature = "test_utils")]
pub mod test_utils {
    use chrono::{DateTime, TimeDelta, Utc};

    /// The time the credentials of the tests are issued at: the Unix epoch.
    #[must_use]
    pub fn issuance_date() -> DateTime<Utc> {
        DateTime::UNIX_EPOCH
    }

    /// The time the credentials of the tests expire at, a year after they are issued.
    #[must_use]
    pub fn expiration_date() -> DateTime<Utc> {
        issuance_date() + TimeDelta::days(365)
    }
}
