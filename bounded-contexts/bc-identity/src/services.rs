use crate::dns::CnameResolver;
use crate::error::{ConnectionError, ServiceError};
use crate::values::connection::{LinkedCredentialValidation, LinkedVpValidation, ValidationResult};
use crate::values::document::{Document, Status};
use agent_secret_manager::subject::Subject;
use chrono::{DateTime, Utc};
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
use identity_kit::{
    did::{Did, DidDocument},
    domain_linkage::{DomainLinkageConfiguration, DomainLinkageValidator},
    jose::DefaultVerifier,
    linked_vp::{self, LinkedVpError, LinkedVpValidationOptions, LinkedVpValidator},
    resolver::{CompositeKeyResolver, DocumentKeyResolver},
    sd_jwt_vc::{SdJwtCredentialValidator, SdJwtValidationOptions},
    vc::{
        validation::{
            decode_credential, extract_holder, extract_issuer, CredentialValidationOptions, FailFast, StatusPolicy,
            SubjectHolderRelationship,
        },
        CredentialV2, EnvelopedVc, Jwt,
    },
};
use oid4vc_core::utils::jwt::get_unverified_jwt_claims;
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use reqwest::{redirect, Client, StatusCode};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::lookup_host;
use tracing::{debug, warn};
use url::{Host, Url};

const OUTBOUND_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const LINKED_VP_RESPONSE_LIMIT: usize = 5 * 1024 * 1024;
const DID_CONFIGURATION_RESPONSE_LIMIT: usize = 1024 * 1024;
const CREDENTIAL_ISSUER_METADATA_RESPONSE_LIMIT: usize = 1024 * 1024;

/// Why a domain's DID configuration could not be fetched or parsed.
#[derive(Debug, thiserror::Error)]
pub enum DidConfigurationError {
    /// The domain does not publish a DID configuration (`404`/`410`), so it links no DIDs.
    #[error("{0}")]
    NotFound(String),
    /// The DID configuration could not be retrieved or understood, which says nothing about the
    /// DIDs the domain links.
    #[error("{0}")]
    Unavailable(String),
}

/// A DID extracted from a domain's DID configuration, together with the outcome of its domain
/// linkage verification.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkedDid {
    pub did: Did,
    pub domain_linkage_valid: bool,
    pub domain_linkage_error: Option<String>,
}

/// Where the signed presentations that can be published as Linked Verifiable Presentations come from.
#[async_trait::async_trait]
pub trait LinkedVerifiablePresentationSource: Send + Sync {
    async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<Jwt>>;
}

/// Offers no presentations, for deployments and tests that do not publish any.
pub struct NoLinkedVerifiablePresentations;

#[async_trait::async_trait]
impl LinkedVerifiablePresentationSource for NoLinkedVerifiablePresentations {
    async fn signed_presentation(&self, _presentation_id: &str) -> anyhow::Result<Option<Jwt>> {
        Ok(None)
    }
}

impl LinkedDid {
    /// A DID whose domain linkage could not be established.
    pub fn unverified(did: Did, error: impl Into<String>) -> Self {
        Self {
            did,
            domain_linkage_valid: false,
            domain_linkage_error: Some(error.into()),
        }
    }
}

#[must_use]
pub fn document_can_link(document: &Document) -> bool {
    document.document.is_some()
        && document.status != Status::Disabled
        && document.did_method.is_some_and(|method| method.supports_update())
}

/// Checks that a presentation can be published as a Linked Verifiable Presentation and returns its
/// holder DID. The holder must own one of the `linkable_documents`, have signed the presentation,
/// and be the subject of every credential in it; a presentation without credentials is rejected.
///
/// # Errors
///
/// [`ServiceError::PresentationNotFound`] without a presentation, [`ServiceError::PresentationInvalid`] for one that
/// cannot be published.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
pub async fn validate_linked_verifiable_presentation(
    presentation_id: &str,
    presentation: Option<&Jwt>,
    linkable_documents: &[DidDocument],
) -> Result<String, ServiceError> {
    let invalid = |reason: String| ServiceError::PresentationInvalid(presentation_id.to_owned(), reason);
    let presentation = presentation.ok_or_else(|| ServiceError::PresentationNotFound(presentation_id.to_owned()))?;
    let holder = extract_holder(presentation).map_err(|error| invalid(error.to_string()))?;
    let holder_document = linkable_documents
        .iter()
        .find(|document| document.id == holder)
        .ok_or_else(|| {
            invalid(format!(
                "holder DID `{holder}` has no enabled document that can publish services"
            ))
        })?;
    // Only the holder's own signature is checked: the embedded credentials are signed by their issuers, whose keys
    // the holder's document doesn't hold, so their errors are not the presentation's.
    let options = LinkedVpValidationOptions::new().with_subject_holder(SubjectHolderRelationship::Any);
    match LinkedVpValidator::new(DocumentKeyResolver::new(holder_document.clone()), DefaultVerifier)
        .validate_any(presentation, &holder, &options)
        .await
    {
        Ok(_) => {}
        Err(LinkedVpError::Presentation(error)) if error.presentation.is_none() => {}
        Err(error) => return Err(invalid(error.to_string())),
    }
    // The subject IDs of each embedded credential, in either form of presentation.
    let subject_ids: Vec<Vec<String>> =
        if linked_vp::is_vcdm2(presentation).map_err(|error| invalid(error.to_string()))? {
            linked_vp::decode_v2(presentation)
                .map_err(|error| invalid(error.to_string()))?
                .credentials
                .into_iter()
                .map(|decoded| decoded.map(|decoded| subject_ids(decoded.credential().credential_subject.iter())))
                .collect::<Result<_, _>>()
        } else {
            linked_vp::decode(presentation)
                .map_err(|error| invalid(error.to_string()))?
                .credentials
                .into_iter()
                .map(|decoded| decoded.map(|decoded| subject_ids(decoded.credential.credential_subject.iter())))
                .collect::<Result<_, _>>()
        }
        .map_err(|error| invalid(error.to_string()))?;
    if subject_ids.is_empty() {
        return Err(invalid("the presentation contains no credentials".to_owned()));
    }
    if subject_ids
        .iter()
        .any(|ids| !ids.iter().any(|id| id == holder.as_str()))
    {
        return Err(invalid(format!(
            "holder DID `{holder}` is not the subject of every embedded credential"
        )));
    }
    Ok(holder.to_string())
}

/// Identity services.
pub struct IdentityServices {
    pub subject: Arc<Subject>,
    pub public_url: Url,
    pub linkage_clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    /// Resolves a linked domain's `CNAME` chain when verifying that it points at this deployment.
    pub cname_resolver: Arc<dyn CnameResolver>,
    pub client: Client,
    /// Whether outbound identity resources on the local network may use `http`. Only `true` in
    /// local development builds; public HTTP and sensitive address ranges remain blocked. See
    /// `docs/adr/0002-allow-localhost-http-fallback-for-local-testing.md`.
    pub allow_local_network_outbound: bool,
    pub linked_verifiable_presentations: Arc<dyn LinkedVerifiablePresentationSource>,
}

impl IdentityServices {
    /// The services of `subject` at `public_url`, with the system clock and DNS, an HTTP client that follows no
    /// redirect, and no presentations to publish.
    ///
    /// # Panics
    ///
    /// If the HTTP client cannot be built.
    pub fn new(subject: Arc<Subject>, public_url: Url) -> Self {
        Self {
            subject,
            public_url,
            linkage_clock: Arc::new(Utc::now),
            cname_resolver: crate::dns::system_resolver(),
            // Credential issuer metadata is only read from the issuer's own `.well-known` URL.
            client: Client::builder()
                .redirect(redirect::Policy::none())
                .build()
                .expect("Failed to build the HTTP client"),
            allow_local_network_outbound: cfg!(feature = "allow-localhost"),
            linked_verifiable_presentations: Arc::new(NoLinkedVerifiablePresentations),
        }
    }

    /// The services of the tests: a subject of its own that resolves DIDs on the local network, outbound requests
    /// to the local network allowed, and the linkage clock at the Unix epoch.
    ///
    /// # Panics
    ///
    /// If the URL of the tests does not parse, which it does.
    #[cfg(feature = "test_utils")]
    #[allow(clippy::should_implement_trait)]
    pub fn default() -> Arc<Self>
    where
        Self: Sized,
    {
        let subject = futures::executor::block_on(async { Subject::new().await }).with_local_network_resolver();

        // Tests drive outbound identity resources from mock servers on `127.0.0.1`, which the
        // production policy rejects.
        Arc::new(Self {
            allow_local_network_outbound: true,
            linkage_clock: Arc::new(crate::values::service::test_utils::issuance_date),
            ..Self::new(Arc::new(subject), "https://my-domain.example.org/".parse().unwrap())
        })
    }

    #[must_use]
    /// The time of the validations of linked presentations: fixed to 2026-03-04T12:00:00Z under the feature
    /// `test_utils`, the system clock otherwise.
    ///
    /// # Panics
    ///
    /// Under the feature `test_utils`, if the fixed time does not parse, which it does.
    pub fn now(&self) -> DateTime<Utc> {
        #[cfg(feature = "test_utils")]
        return "2026-03-04T12:00:00Z".parse::<DateTime<Utc>>().unwrap();

        #[cfg(not(feature = "test_utils"))]
        Utc::now()
    }

    /// The credential issuer metadata of the issuer at `issuer_url`, from its `.well-known` URL, under the outbound
    /// policy of the other fetches of a connection: the addresses of the host are checked and pinned, no redirect is
    /// followed, the request has a time limit and the response a size limit.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::CredentialIssuerMetadataFetchFailed`] if it cannot be fetched or read. Its message says
    /// which step failed, without the text of the remote answer.
    pub async fn fetch_credential_issuer_metadata(
        &self,
        issuer_url: &Url,
    ) -> Result<CredentialIssuerMetadata, ConnectionError> {
        let failed = |reason: &str| ConnectionError::CredentialIssuerMetadataFetchFailed(reason.to_string());
        let mut url = issuer_url.clone();
        let path = url.path().trim_end_matches('/');
        url.set_path(&format!("/.well-known/openid-credential-issuer{path}"));

        let addresses = resolve_outbound_url(&url, self.allow_local_network_outbound)
            .await
            .map_err(|_| failed("the address of the issuer is not permitted or could not be resolved"))?;
        let client = pinned_outbound_client(&url, &addresses).map_err(|_| failed("no client for the issuer"))?;
        let response = client
            .get(url.as_str())
            .send()
            .await
            .map_err(|_| failed("the issuer could not be reached"))?;

        // Redirects are not followed, so anything but a success is a failed fetch.
        if !response.status().is_success() {
            return Err(ConnectionError::CredentialIssuerMetadataFetchFailed(format!(
                "credential issuer metadata endpoint answered with HTTP status {}",
                response.status()
            )));
        }

        let body = read_limited_response(
            response,
            CREDENTIAL_ISSUER_METADATA_RESPONSE_LIMIT,
            "Credential issuer metadata",
        )
        .await
        .map_err(|_| {
            failed(&format!(
                "the response could not be read within the {CREDENTIAL_ISSUER_METADATA_RESPONSE_LIMIT}-byte limit"
            ))
        })?;
        serde_json::from_slice(&body).map_err(|_| failed("the response is no credential issuer metadata"))
    }

    /// Fetches the domain's DID configuration and validates each linked DID against it.
    ///
    /// Returns an error when the DID configuration cannot be fetched or parsed, e.g. because its
    /// owner has not linked the domain, so callers can tell that apart from a configuration whose
    /// linked DIDs fail validation.
    ///
    /// # Errors
    ///
    /// See above.
    pub async fn fetch_linked_dids(&self, url: &Url) -> Result<Vec<LinkedDid>, DidConfigurationError> {
        let config = self.fetch_domain_linkage_configuration(url).await?;
        let linked_dids = extract_linked_dids(&config);

        if linked_dids.is_empty() {
            debug!(host = url.host_str(), "No linked DIDs found in the DID configuration");
            return Ok(vec![]);
        }

        // The subject resolves the key of each DID, including the DID methods IdentityKit doesn't.
        let validator = DomainLinkageValidator::new(Arc::clone(&self.subject), DefaultVerifier);
        let options = CredentialValidationOptions::new();
        let mut results = Vec::with_capacity(linked_dids.len());

        // Linkage is tracked per DID rather than aggregated into a single boolean: a single failing
        // DID must not make the other linked DIDs of the same domain indistinguishable from it.
        for did in linked_dids {
            let result = match validator.validate_linkage(&config, &did, url, &options).await {
                Ok(_) => {
                    debug!(%did, "Domain linkage verified");
                    LinkedDid {
                        did,
                        domain_linkage_valid: true,
                        domain_linkage_error: None,
                    }
                }
                Err(error) => {
                    debug!(%did, error = %error, "Domain linkage verification failed");
                    LinkedDid::unverified(did, format!("Domain linkage verification failed: {error}"))
                }
            };
            results.push(result);
        }

        Ok(results)
    }

    pub async fn fetch_linked_vp_validations(&self, linked_dids: &[LinkedDid]) -> Vec<LinkedVpValidation> {
        let mut validations = Vec::new();

        // Presentations are fetched regardless of `domain_linkage_valid`: a DID whose linkage could
        // not be established is not proof of forgery, and the resulting validation is surfaced to
        // the user flagged as unlinked rather than being silently withheld. The DID Document is
        // never trusted to direct outbound requests — see `resolve_outbound_url`.
        for linked_did in linked_dids {
            let did = &linked_did.did;
            let document = match self.subject.resolve_document(did).await {
                Ok(document) => document,
                Err(error) => {
                    warn!("Failed to resolve DID {did} for linked VP validation: {error}");
                    continue;
                }
            };

            for url in linked_verifiable_presentation_urls(&document) {
                validations
                    .push(Box::pin(self.validate_linked_verifiable_presentation(linked_did, &document, url)).await);
            }
        }

        validations
    }

    async fn validate_linked_verifiable_presentation(
        &self,
        linked_did: &LinkedDid,
        holder_document: &DidDocument,
        url: Url,
    ) -> LinkedVpValidation {
        let last_validated_at = self.now();
        let did = linked_did.did.to_string();

        let (valid, error, credentials) = match Box::pin(self.validated_credentials(holder_document, &url)).await {
            Ok((credentials, presentation_error)) => {
                let invalid = credentials.iter().filter(|c| !c.result.valid).count();
                let error = presentation_error
                    .or_else(|| {
                        credentials
                            .is_empty()
                            .then(|| "the presentation contains no credentials".to_owned())
                    })
                    .or_else(|| {
                        (invalid > 0).then(|| {
                            format!(
                                "{invalid} of {} embedded credentials failed validation",
                                credentials.len()
                            )
                        })
                    });
                (error.is_none(), error, credentials)
            }
            Err(error) => (false, Some(error.to_string()), Vec::new()),
        };

        LinkedVpValidation {
            url,
            did,
            domain_linkage_valid: linked_did.domain_linkage_valid,
            result: ValidationResult {
                valid,
                error,
                last_validated_at,
            },
            credentials,
        }
    }

    /// The embedded credentials, each with its own outcome, and the presentation's own error when
    /// its signature could not be verified.
    ///
    /// A presentation that fails to verify does not invalidate the credentials inside it: each one
    /// carries its issuer's signature, checked separately below against that issuer's DID Document.
    /// Reporting them flagged rather than discarding them is what [`LinkedVpValidation`] documents,
    /// and it keeps what a holder publishes legible — plainly marked unverified — while a signing
    /// fault is fixed. What is lost with the presentation is the proof that *this holder* assembled
    /// this set, so nothing here may be shown as the holder's own without that caveat.
    #[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
    async fn validated_credentials(
        &self,
        holder_document: &DidDocument,
        url: &Url,
    ) -> anyhow::Result<(Vec<LinkedCredentialValidation>, Option<String>)> {
        let presentation_jwt: Jwt = self.fetch_linked_verifiable_presentation(url).await?.parse()?;
        // The holder's key comes from the document already resolved; the issuers' keys are resolved by the subject.
        let resolver = CompositeKeyResolver::new()
            .with(DocumentKeyResolver::new(holder_document.clone()))
            .with_shared(self.subject.clone());
        let validator = LinkedVpValidator::new(resolver, DefaultVerifier);
        let mut credential_options = CredentialValidationOptions::new();
        credential_options.status = StatusPolicy::SkipUnsupported;
        let options = LinkedVpValidationOptions::new()
            .with_credentials(credential_options.clone())
            .with_subject_holder(SubjectHolderRelationship::Any)
            .with_fail_fast(FailFast::AllErrors);

        if linked_vp::is_vcdm2(&presentation_jwt).unwrap_or(false) {
            return Ok(self
                .validated_credentials_v2(&validator, &presentation_jwt, &holder_document.id, &options, url)
                .await);
        }

        // What the presentation carries, one entry of `verifiableCredential` each, read without verifying anything, so
        // that credentials can be reported whatever their outcome.
        let entries = presented_entries(&presentation_jwt);
        let credential_jwts = || entries.iter().filter_map(serde_json::Value::as_str);
        let last_validated_at = self.now();
        let result = |credential_jwt: &str, error: Option<String>| LinkedCredentialValidation {
            credential: credential_jwt
                .parse()
                .ok()
                .and_then(|jwt| decode_credential(&jwt).ok())
                .map(|decoded| decoded.credential),
            credential_v2: None,
            jwt: credential_jwt.to_owned(),
            result: ValidationResult {
                valid: error.is_none(),
                error,
                last_validated_at,
            },
        };

        // Every embedded credential is reported with its own outcome. A credential that fails to
        // validate neither disappears from the response nor marks the others as untrustworthy; the
        // caller derives the presentation-level verdict from these per-credential results.
        match validator
            .validate(&presentation_jwt, &holder_document.id, &options)
            .await
        {
            Ok(_) => Ok((credential_jwts().map(|jwt| result(jwt, None)).collect(), None)),
            Err(LinkedVpError::Presentation(error)) if error.presentation.is_none() => {
                // Each entry fails alone, under its index. An entry that is not a string can't be reported as a
                // credential, so it fails the presentation instead.
                let mut credentials = Vec::with_capacity(entries.len());
                let mut malformed = Vec::new();
                for (index, entry) in entries.iter().enumerate() {
                    let error = error.credentials.get(&index);
                    match entry.as_str() {
                        Some(credential_jwt) => credentials.push(result(
                            credential_jwt,
                            error.map(|error| match credential_jwt.parse::<Jwt>() {
                                Ok(jwt) => credential_error(&jwt, error),
                                Err(_) => format!("Failed to decode credential: {error}"),
                            }),
                        )),
                        None => malformed
                            .extend(error.map(|error| {
                                format!("Entry {index} of the presentation is not a credential: {error}")
                            })),
                    }
                }
                Ok((credentials, (!malformed.is_empty()).then(|| malformed.join("; "))))
            }
            Err(error) => {
                warn!("Failed to validate the linked presentation at '{url}': {error}");
                // The credentials weren't validated with the presentation, so each one is validated on its own. They
                // are read one by one, so that a malformed entry, which fails decoding the presentation as a whole,
                // doesn't hide the others.
                let credential_validator = validator.presentation_validator().credential_validator();
                let mut credentials = Vec::with_capacity(entries.len());
                for credential_jwt in credential_jwts() {
                    let error = match credential_jwt.parse::<Jwt>() {
                        Ok(jwt) => credential_validator
                            .validate(&jwt, &credential_options)
                            .await
                            .err()
                            .map(|error| credential_error(&jwt, &error)),
                        Err(error) => {
                            warn!("Failed to decode a linked credential: {error}");
                            Some(format!("Failed to decode credential: {error}"))
                        }
                    };
                    credentials.push(result(credential_jwt, error));
                }
                Ok((credentials, Some(error.to_string())))
            }
        }
    }

    /// [`validated_credentials`](Self::validated_credentials) for a VCDM 2.0 presentation (`vp+jwt`): each credential
    /// unwrapped from its envelope, reported with its own outcome, and the presentation's own error when its signature
    /// could not be verified.
    async fn validated_credentials_v2(
        &self,
        validator: &LinkedVpValidator<CompositeKeyResolver>,
        presentation_jwt: &Jwt,
        holder: &Did,
        options: &LinkedVpValidationOptions,
        url: &Url,
    ) -> (Vec<LinkedCredentialValidation>, Option<String>) {
        // What the presentation carries, one envelope each, read without verifying anything.
        let decoded = linked_vp::decode_v2(presentation_jwt);
        let entries: Vec<(&EnvelopedVc, Option<CredentialV2>)> = match &decoded {
            Ok(decoded) => decoded
                .presentation
                .verifiable_credential
                .iter()
                .zip(&decoded.credentials)
                .map(|(envelope, credential)| {
                    (
                        envelope,
                        credential
                            .as_ref()
                            .ok()
                            .map(|credential| credential.credential().clone()),
                    )
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        let last_validated_at = self.now();
        let result = |(envelope, credential): &(&EnvelopedVc, Option<CredentialV2>), error: Option<String>| {
            LinkedCredentialValidation {
                credential: None,
                credential_v2: credential.clone(),
                jwt: envelope.data().to_owned(),
                result: ValidationResult {
                    valid: error.is_none(),
                    error,
                    last_validated_at,
                },
            }
        };
        let issued_by = |credential: &Option<CredentialV2>, error: &dyn std::fmt::Display| match credential {
            Some(credential) => format!(
                "Failed to validate credential issued by '{}': {error}",
                credential.issuer.id()
            ),
            None => format!("Failed to decode credential: {error}"),
        };

        match validator.validate_v2(presentation_jwt, holder, options).await {
            Ok(_) => (entries.iter().map(|entry| result(entry, None)).collect(), None),
            Err(LinkedVpError::Presentation(error)) if error.presentation.is_none() => {
                // Each envelope fails alone, under its index.
                let credentials = entries
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        let error = error.credentials.get(&index).map(|error| issued_by(&entry.1, error));
                        result(entry, error)
                    })
                    .collect();
                (credentials, None)
            }
            Err(error) => {
                warn!("Failed to validate the linked presentation at '{url}': {error}");
                // The credentials weren't validated with the presentation, so each one is validated on its own.
                let credential_validator = validator.presentation_validator().credential_validator();
                let mut credentials = Vec::with_capacity(entries.len());
                for entry in &entries {
                    let (envelope, credential) = entry;
                    let outcome = if envelope.is_sd_jwt() {
                        match envelope.to_sd_jwt() {
                            Ok(sd_jwt) => SdJwtCredentialValidator::new(
                                credential_validator.resolver(),
                                credential_validator.verifier(),
                            )
                            .validate_v2(
                                &sd_jwt,
                                &SdJwtValidationOptions::new().with_status(options.credentials.status),
                            )
                            .await
                            .map(|_| ())
                            .map_err(|error| error.to_string()),
                            Err(error) => Err(error.to_string()),
                        }
                    } else {
                        match envelope.to_jwt() {
                            Ok(jwt) => credential_validator
                                .validate_v2(&jwt, &options.credentials)
                                .await
                                .map(|_| ())
                                .map_err(|error| error.to_string()),
                            Err(error) => Err(error.to_string()),
                        }
                    };
                    credentials.push(result(entry, outcome.err().map(|error| issued_by(credential, &error))));
                }
                (credentials, Some(error.to_string()))
            }
        }
    }

    /// Fetches a linked verifiable presentation under an outbound-network policy.
    ///
    /// SECURITY: `url` originates from a `serviceEndpoint` in a resolved DID Document and is
    /// therefore chosen by whoever published that document. Without these checks a hostile DID
    /// could make the agent issue requests to link-local or otherwise sensitive services on its
    /// behalf (SSRF). Redirects are not followed, and the vetted DNS results are pinned to the
    /// request so they cannot change between validation and connection.
    async fn fetch_linked_verifiable_presentation(&self, url: &Url) -> anyhow::Result<String> {
        let addresses = resolve_outbound_url(url, self.allow_local_network_outbound)
            .await
            .map_err(|error| anyhow::anyhow!("Refused to fetch linked VP from '{url}': {error}"))?;
        let client = pinned_outbound_client(url, &addresses)?;

        let response = client.get(url.as_str()).send().await?;
        if response.status().is_redirection() {
            anyhow::bail!(
                "Linked VP endpoint '{url}' responded with a redirect, which is not followed for security reasons"
            );
        }

        let body = read_limited_response(response.error_for_status()?, LINKED_VP_RESPONSE_LIMIT, "Linked VP").await?;
        String::from_utf8(body).map_err(|error| anyhow::anyhow!("Linked VP response is not valid UTF-8: {error}"))
    }

    async fn fetch_domain_linkage_configuration(
        &self,
        url: &Url,
    ) -> Result<DomainLinkageConfiguration, DidConfigurationError> {
        let mut url = url.clone();
        url.set_path("/.well-known/did-configuration.json");

        debug!(host = url.host_str(), "Fetching DID configuration");

        let addresses = resolve_outbound_url(&url, self.allow_local_network_outbound)
            .await
            .map_err(|error| {
                DidConfigurationError::Unavailable(format!("Refused to fetch DID configuration from '{url}': {error}"))
            })?;
        let client = pinned_outbound_client(&url, &addresses)
            .map_err(|error| DidConfigurationError::Unavailable(error.to_string()))?;
        let response = client
            .get(url.as_str())
            .send()
            .await
            .map_err(|error| DidConfigurationError::Unavailable(error.to_string()))?;
        if response.status().is_redirection() {
            return Err(DidConfigurationError::Unavailable(format!(
                "DID configuration endpoint '{url}' responded with a redirect, which is not followed for security reasons"
            )));
        }
        let response = response.error_for_status().map_err(|error| match error.status() {
            Some(StatusCode::NOT_FOUND | StatusCode::GONE) => DidConfigurationError::NotFound(error.to_string()),
            _ => DidConfigurationError::Unavailable(error.to_string()),
        })?;
        let response = read_limited_response(response, DID_CONFIGURATION_RESPONSE_LIMIT, "DID configuration")
            .await
            .map_err(|error| DidConfigurationError::Unavailable(error.to_string()))?;
        // Linked Data Proof entries are carried along and not validated.
        let config: DomainLinkageConfiguration = serde_json::from_slice(&response).map_err(|error| {
            DidConfigurationError::Unavailable(
                format!("failed to deserialize DomainLinkageConfiguration from JSON: {error}"),
                // TODO: Add more detailed error info.
            )
        })?;
        // A configuration without entries is malformed rather than one that links no DIDs, so a sync keeps the DIDs
        // it knows.
        if config.linked_dids.is_empty() {
            return Err(DidConfigurationError::Unavailable(
                "the DID configuration contains no linked DIDs".to_string(),
            ));
        }
        Ok(config)
    }
}

/// The IDs of `subjects`.
fn subject_ids<'a>(subjects: impl Iterator<Item = &'a identity_kit::vc::Subject>) -> Vec<String> {
    subjects
        .filter_map(|subject| subject.id.as_ref().map(|id| id.as_str().to_owned()))
        .collect()
}

/// The entries of the presentation's `vp.verifiableCredential`, one credential or a list of them, read without
/// decoding or verifying anything else.
fn presented_entries(presentation_jwt: &Jwt) -> Vec<serde_json::Value> {
    let Ok(claims) = presentation_jwt
        .decode()
        .and_then(|jws| jws.claims::<serde_json::Value>())
    else {
        return Vec::new();
    };
    match claims.pointer("/vp/verifiableCredential") {
        Some(entry @ serde_json::Value::String(_)) => vec![entry.clone()],
        Some(serde_json::Value::Array(entries)) => entries.clone(),
        _ => Vec::new(),
    }
}

/// Why a linked credential failed validation, naming its issuer as the credential claims it.
fn credential_error(credential_jwt: &Jwt, error: &impl std::fmt::Display) -> String {
    match extract_issuer(credential_jwt) {
        Ok(issuer) => {
            warn!("Failed to validate linked credential issued by {issuer}: {error}");
            format!("Failed to validate credential issued by '{issuer}': {error}")
        }
        Err(extract_error) => {
            warn!("Failed to extract linked credential issuer: {extract_error}");
            format!("Failed to extract credential issuer: {extract_error}")
        }
    }
}

/// Extracts the subject DID of every linked-DID JWT in a domain linkage configuration, without
/// verifying their signatures. Used both to discover DIDs to validate and, for self-verification,
/// to compare a fetched configuration against the DIDs `UniCore` expects to have published.
///
/// Deduplicated: a configuration linking one DID to several origins carries one credential per
/// origin, and every caller here is interested in the distinct DIDs rather than in the credentials.
pub(crate) fn extract_linked_dids(config: &DomainLinkageConfiguration) -> Vec<Did> {
    let mut dids: Vec<Did> = Vec::new();
    for did in config.jwts().filter_map(|(_, jwt)| linked_did_subject(jwt)) {
        if !dids.contains(&did) {
            dids.push(did);
        }
    }
    dids
}

/// Groups the DIDs a domain linkage configuration links by the origin each credential claims.
///
/// Each Domain Linkage Credential claims exactly one origin, so this is what says which DIDs `UniCore`
/// published *for a given origin* — the unit a verifier of that origin actually checks.
#[must_use]
pub fn linked_dids_by_origin(config: &DomainLinkageConfiguration) -> HashMap<Url, BTreeSet<Did>> {
    let mut by_origin: HashMap<Url, BTreeSet<Did>> = HashMap::new();
    for (_, linkage) in config.entries() {
        let Ok(linkage) = linkage else { continue };
        let Ok(origin) = linkage.origin.parse() else { continue };
        by_origin.entry(origin).or_default().insert(linkage.did);
    }
    by_origin
}

/// The subject DID a linked-DID JWT names, read **without verifying its signature**.
fn linked_did_subject(jwt: &Jwt) -> Option<Did> {
    let claims = get_unverified_jwt_claims(&serde_json::json!(jwt.as_str())).ok()?;
    claims
        .get("sub")
        .or_else(|| claims.get("iss"))
        .and_then(|value| value.as_str())?
        .parse()
        .ok()
}

/// Resolves and vets every address that may be used for an outbound identity-resource request.
async fn resolve_outbound_url(url: &Url, allow_local_network: bool) -> Result<Vec<SocketAddr>, String> {
    if !matches!(url.scheme(), "https" | "http") {
        return Err(format!("scheme '{}' is not permitted", url.scheme()));
    }

    let host = url.host().ok_or_else(|| "URL has no host".to_string())?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = match host {
        Host::Domain(host) => lookup_host((host, port))
            .await
            .map_err(|error| format!("failed to resolve host '{host}': {error}"))?
            .collect::<Vec<_>>(),
        Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
    };

    if addresses.is_empty() {
        return Err(format!("host '{host}' did not resolve to any address"));
    }

    for address in &addresses {
        let ip = address.ip();
        let allowed = if is_globally_routable(ip) {
            url.scheme() == "https"
        } else if is_local_network(ip) {
            allow_local_network
        } else {
            false
        };

        if !allowed {
            return Err(format!(
                "scheme '{}' is not permitted for resolved address {ip}",
                url.scheme()
            ));
        }
    }

    Ok(addresses)
}

/// Builds a per-request client whose resolver is pinned to addresses that passed policy checks.
fn pinned_outbound_client(url: &Url, addresses: &[SocketAddr]) -> anyhow::Result<Client> {
    let mut builder = Client::builder()
        .redirect(redirect::Policy::none())
        .timeout(OUTBOUND_REQUEST_TIMEOUT)
        // A configured proxy would resolve the target independently and bypass the pinned result.
        .no_proxy();

    if let Some(Host::Domain(host)) = url.host() {
        builder = builder.resolve_to_addrs(host, addresses);
    }

    builder.build().map_err(Into::into)
}

async fn read_limited_response(
    mut response: reqwest::Response,
    limit: usize,
    resource: &str,
) -> anyhow::Result<Vec<u8>> {
    if response.content_length().is_some_and(|length| length > limit as u64) {
        anyhow::bail!("{resource} response exceeds the {limit}-byte limit");
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > limit {
            anyhow::bail!("{resource} response exceeds the {limit}-byte limit");
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Whether `ip` is a public address, i.e. not one that could reach the agent's own host or network.
///
/// Hand-rolled because `IpAddr::is_global` is still unstable.
fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || ip.is_unspecified()
                // 0.0.0.0/8 (current network)
                || a == 0
                // 100.64.0.0/10 (carrier-grade NAT)
                || (a == 100 && (b & 0xc0) == 0x40)
                // 192.0.0.0/24 (IETF protocol assignments)
                || (a == 192 && b == 0 && ip.octets()[2] == 0)
                // 240.0.0.0/4 (reserved)
                || a >= 240)
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return false;
            }
            if let Some(ipv4) = ip.to_ipv4() {
                return is_globally_routable(IpAddr::V4(ipv4));
            }
            let first = ip.segments()[0];
            !(ip.is_multicast()
                || ip.is_unspecified()
                // fc00::/7 (unique local)
                || (first & 0xfe00) == 0xfc00
                // fec0::/10 (deprecated site-local)
                || (first & 0xffc0) == 0xfec0
                // fe80::/10 (link-local)
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return true;
            }
            if let Some(ipv4) = ip.to_ipv4() {
                return is_local_network(IpAddr::V4(ipv4));
            }
            let first = ip.segments()[0];
            (first & 0xfe00) == 0xfc00
        }
    }
}

/// The URLs of the document's linked VP services. Each URL is read on its own, so that a malformed one doesn't
/// hide the others of the same service.
fn linked_verifiable_presentation_urls(document: &DidDocument) -> Vec<Url> {
    document
        .service
        .iter()
        .filter(|service| service.has_type(linked_vp::SERVICE_TYPE))
        .flat_map(|service| service.service_endpoint.uris())
        .filter_map(|uri| {
            Url::parse(uri.as_str())
                .inspect_err(|error| warn!("Failed to parse linked VP URL '{uri}': {error}"))
                .ok()
        })
        .collect()
}

#[cfg(test)]
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
mod tests {
    use super::*;
    use identity_kit::{
        did::{DidUrl, MethodType, VerificationMaterial, VerificationMethod, VerificationRelationship},
        jose::{Jwk, JwsAlgorithm, JwsHeader, KeyType},
        keys::{InMemoryKeyStore, KeyId, KeySigner, KeySpec, KeyStore},
        linked_vp::{LinkedPresentationBuilder, LinkedPresentationV2Builder},
        sd_jwt_vc::{SdJwt, SdJwtCredentialV2Builder},
        vc::{Credential, Subject as CredentialSubject},
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    const LINKED_DID_JWT: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa29USHNnTk5yYnk4SnpDTlExaVJMeVc1UVE2UjhYdXU2QUE4aWdHck1WUFVNI3o2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSJ9.eyJleHAiOjE3NjQ4NzkxMzksImlzcyI6ImRpZDprZXk6ejZNa29USHNnTk5yYnk4SnpDTlExaVJMeVc1UVE2UjhYdXU2QUE4aWdHck1WUFVNIiwibmJmIjoxNjA3MTEyNzM5LCJzdWIiOiJkaWQ6a2V5Ono2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIiwiaHR0cHM6Ly9pZGVudGl0eS5mb3VuZGF0aW9uLy53ZWxsLWtub3duL2RpZC1jb25maWd1cmF0aW9uL3YxIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmtleTp6Nk1rb1RIc2dOTnJieThKekNOUTFpUkx5VzVRUTZSOFh1dTZBQThpZ0dyTVZQVU0iLCJvcmlnaW4iOiJpZGVudGl0eS5mb3VuZGF0aW9uIn0sImV4cGlyYXRpb25EYXRlIjoiMjAyNS0xMi0wNFQxNDoxMjoxOS0wNjowMCIsImlzc3VhbmNlRGF0ZSI6IjIwMjAtMTItMDRUMTQ6MTI6MTktMDY6MDAiLCJpc3N1ZXIiOiJkaWQ6a2V5Ono2TWtvVEhzZ05OcmJ5OEp6Q05RMWlSTHlXNVFRNlI4WHV1NkFBOGlnR3JNVlBVTSIsInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJEb21haW5MaW5rYWdlQ3JlZGVudGlhbCJdfX0.aUFNReA4R5rcX_oYm3sPXqWtso_gjPHnWZsB6pWcGv6m3K8-4JIAvFov3ZTM8HxPOrOL17Qf4vBFdY9oK0HeCQ";
    const TEST_DID: &str = "did:key:z6MkoTHsgNNrby8JzCNQ1iRLyW5QQ6R8Xuu6AA8igGrMVPUM";

    /// A `did:web` holder served by a mock server, whose keys sign its credentials and presentations.
    struct Holder {
        document: DidDocument,
        keys: Arc<dyn KeyStore>,
    }

    impl Holder {
        fn new(mock_server: &MockServer) -> Self {
            let did: Did = format!("did:web:localhost%3A{}", mock_server.address().port())
                .parse()
                .unwrap();
            Self {
                document: DidDocument::new(did),
                keys: Arc::new(InMemoryKeyStore::new()),
            }
        }

        fn did(&self) -> &str {
            self.document.id.as_str()
        }

        /// Generates an Ed25519 key and adds it to the document under every relationship, with its key id as the
        /// fragment.
        async fn add_key(&mut self) -> DidUrl {
            self.add_key_as(MethodType::JSON_WEB_KEY_2020, VerificationMaterial::jwk)
                .await
        }

        /// As [`Self::add_key`], with the key as `publicKeyMultibase`.
        async fn add_multikey(&mut self) -> DidUrl {
            self.add_key_as(MethodType::MULTIKEY, |jwk| {
                VerificationMaterial::multibase(jwk.to_multikey().unwrap())
            })
            .await
        }

        async fn add_key_as(
            &mut self,
            method_type: MethodType,
            material: impl FnOnce(&Jwk) -> VerificationMaterial,
        ) -> DidUrl {
            let key = self
                .keys
                .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA))
                .await
                .unwrap();
            let id = self.document.id.join(&format!("#{}", key.as_str())).unwrap();
            let jwk = self.keys.public_jwk(&key).await.unwrap();
            let method = VerificationMethod::new(id.clone(), method_type, self.document.id.clone(), material(&jwk));
            self.document
                .insert_verification_method(method, VerificationRelationship::ALL.iter().copied())
                .unwrap();
            id
        }

        async fn signer(&self, method: &DidUrl) -> KeySigner<Arc<dyn KeyStore>> {
            let key = KeyId::new(method.fragment().unwrap());
            KeySigner::new(Arc::clone(&self.keys), key, JwsAlgorithm::EdDSA)
                .await
                .unwrap()
        }

        fn credential(&self) -> Credential {
            let subject =
                CredentialSubject::new(self.document.id.clone()).with_property("Content", "Awesome collaboration!");
            Credential::new(
                self.document.id.clone(),
                "2026-03-04T12:00:00Z".parse().unwrap(),
                subject,
            )
            .with_type("Endorsement")
        }

        async fn credential_jwt(&self, credential: &Credential, method: &DidUrl) -> Jwt {
            let header = JwsHeader::new(JwsAlgorithm::EdDSA)
                .with_typ("JWT")
                .with_kid(method.as_str());
            Jwt::sign(
                &header,
                &credential.to_jwt_claims().unwrap(),
                &self.signer(method).await,
            )
            .await
            .unwrap()
        }

        async fn presentation_jwt(&self, credentials: Vec<Jwt>, method: &DidUrl) -> Jwt {
            credentials
                .into_iter()
                .fold(
                    LinkedPresentationBuilder::new(self.document.id.clone()),
                    LinkedPresentationBuilder::with_credential,
                )
                .sign(method, &self.signer(method).await)
                .await
                .unwrap()
        }

        fn credential_v2(&self) -> CredentialV2 {
            let subject = CredentialSubject::new(self.document.id.clone()).with_property("name", "Example LLC");
            CredentialV2::new(self.document.id.clone(), subject)
                .with_type("OrganizationCredential")
                .with_valid_from("2026-03-04T12:00:00Z".parse().unwrap())
        }

        /// `credential` secured with SD-JWT, its subject's name concealed.
        async fn sd_jwt_credential(&self, credential: &CredentialV2, method: &DidUrl) -> SdJwt {
            SdJwtCredentialV2Builder::new(credential.clone())
                .with_kid(method.as_str())
                .conceal(["credentialSubject", "name"])
                .sign(&self.signer(method).await)
                .await
                .unwrap()
                .into_sd_jwt()
        }

        /// A VCDM 2.0 presentation (`vp+jwt`) of `credentials`, each disclosed in full.
        async fn presentation_v2_jwt(&self, credentials: &[SdJwt], method: &DidUrl) -> Jwt {
            credentials
                .iter()
                .fold(
                    LinkedPresentationV2Builder::new(self.document.id.clone()),
                    |builder, sd_jwt| builder.with_credential(EnvelopedVc::from_sd_jwt(sd_jwt)),
                )
                .sign(method, &self.signer(method).await)
                .await
                .unwrap()
        }

        /// A presentation of `credential_jwt` followed by an entry that is not a JWT and one that is not even a string.
        async fn presentation_jwt_with_malformed_entries(&self, credential_jwt: Jwt, method: &DidUrl) -> Jwt {
            self.presentation_jwt_with_entries(credential_jwt, ["not-a-jwt".into(), 42.into()], method)
                .await
        }

        /// A presentation of `credential_jwt` followed by `entries` as they are.
        async fn presentation_jwt_with_entries(
            &self,
            credential_jwt: Jwt,
            entries: impl IntoIterator<Item = serde_json::Value>,
            method: &DidUrl,
        ) -> Jwt {
            let mut claims = LinkedPresentationBuilder::new(self.document.id.clone())
                .with_credential(credential_jwt)
                .jwt_claims()
                .unwrap();
            claims.additional["vp"]["verifiableCredential"]
                .as_array_mut()
                .unwrap()
                .extend(entries);
            let header = JwsHeader::new(JwsAlgorithm::EdDSA)
                .with_typ("JWT")
                .with_kid(method.as_str());
            Jwt::sign(&header, &claims, &self.signer(method).await).await.unwrap()
        }

        /// Serves the document, linking `presentation_jwt`, and the presentation.
        async fn serve(mut self, mock_server: &MockServer, presentation_jwt: &Jwt) {
            let presentation_url: Url = format!("{}/linked-vp", mock_server.uri()).parse().unwrap();
            let service_id = self
                .document
                .id
                .join("#linked-verifiable-presentation-service")
                .unwrap();
            self.document
                .insert_service(linked_vp::service(service_id, [presentation_url]).unwrap())
                .unwrap();

            self.serve_document(mock_server).await;
            Mock::given(method("GET"))
                .and(path("/linked-vp"))
                .respond_with(ResponseTemplate::new(200).set_body_string(presentation_jwt.as_str()))
                .mount(mock_server)
                .await;
        }

        /// Serves the document alone, as an issuer that links no presentation does.
        async fn serve_document(&self, mock_server: &MockServer) {
            Mock::given(method("GET"))
                .and(path("/.well-known/did.json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&self.document))
                .mount(mock_server)
                .await;
        }
    }

    /// A linked DID whose domain linkage is treated as established, so that tests can exercise the
    /// linked VP path in isolation from domain linkage.
    fn verified_linked_did(did: &str) -> LinkedDid {
        LinkedDid {
            did: did.parse().unwrap(),
            domain_linkage_valid: true,
            domain_linkage_error: None,
        }
    }

    #[test]
    fn test_decode_linked_did_jwt() {
        let jwt = serde_json::json!(LINKED_DID_JWT);
        let claims = get_unverified_jwt_claims(&jwt).unwrap();
        assert_eq!(
            claims["sub"],
            "did:key:z6MkoTHsgNNrby8JzCNQ1iRLyW5QQ6R8Xuu6AA8igGrMVPUM"
        );
        assert_eq!(
            claims["iss"],
            "did:key:z6MkoTHsgNNrby8JzCNQ1iRLyW5QQ6R8Xuu6AA8igGrMVPUM"
        );
    }

    #[test]
    fn unavailable_credential_is_omitted_from_json() {
        let validation = LinkedCredentialValidation {
            credential: None,
            credential_v2: None,
            jwt: "invalid.jwt".to_string(),
            result: ValidationResult {
                valid: false,
                error: Some("credential could not be decoded".to_string()),
                last_validated_at: "2026-03-04T12:00:00Z".parse().unwrap(),
            },
        };

        let json = serde_json::to_value(validation).unwrap();
        assert!(json.get("credential").is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_returns_validated_credentials() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_key().await;
        let credential = holder.credential();
        let credential_jwt = holder.credential_jwt(&credential, &method).await;
        let presentation_jwt = holder.presentation_jwt(vec![credential_jwt], &method).await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let services = IdentityServices::default();
        let resolved_document = services
            .subject
            .resolve_document(&holder_did.parse().unwrap())
            .await
            .unwrap();
        assert_eq!(linked_verifiable_presentation_urls(&resolved_document).len(), 1);
        let validations = services
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(validations[0].result.valid);
        assert!(validations[0].domain_linkage_valid);
        assert_eq!(validations[0].did, holder_did);
        assert_eq!(validations[0].credentials.len(), 1);
        assert!(validations[0].credentials[0].result.valid);
        assert_eq!(validations[0].credentials[0].credential, Some(credential));

        let unverified = LinkedDid::unverified(holder_did.parse().unwrap(), "Domain linkage failed");
        let unverified_validations = services.fetch_linked_vp_validations(&[unverified]).await;

        assert_eq!(unverified_validations.len(), 1);
        assert!(!unverified_validations[0].domain_linkage_valid);
        assert!(unverified_validations[0].result.valid);
        assert!(unverified_validations[0].result.error.is_none());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_resolves_multibase_holder_keys() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_multikey().await;
        let credential_jwt = holder.credential_jwt(&holder.credential(), &method).await;
        let presentation_jwt = holder.presentation_jwt(vec![credential_jwt], &method).await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(validations[0].result.valid, "{:?}", validations[0].result.error);
        assert!(validations[0].credentials[0].result.valid);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_resolves_the_keys_of_other_issuers() {
        let holder_server = MockServer::start().await;
        let issuer_server = MockServer::start().await;
        let mut holder = Holder::new(&holder_server);
        let mut issuer = Holder::new(&issuer_server);
        let holder_did = holder.did().to_owned();
        let holder_method = holder.add_key().await;
        let issuer_method = issuer.add_key().await;

        // Issued to the holder by another DID, whose key is not in the holder's document.
        let credential = Credential::new(
            issuer.document.id.clone(),
            "2026-03-04T12:00:00Z".parse().unwrap(),
            CredentialSubject::new(holder.document.id.clone()).with_property("Content", "Great collab!"),
        )
        .with_type("Endorsement");
        let credential_jwt = issuer.credential_jwt(&credential, &issuer_method).await;
        let presentation_jwt = holder.presentation_jwt(vec![credential_jwt], &holder_method).await;
        issuer.serve_document(&issuer_server).await;
        holder.serve(&holder_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(validations[0].result.valid, "{:?}", validations[0].result.error);
        assert_eq!(validations[0].credentials.len(), 1);
        assert!(validations[0].credentials[0].result.valid);
        assert_eq!(validations[0].credentials[0].credential, Some(credential));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_credentials_next_to_a_malformed_entry() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_key().await;
        let credential = holder.credential();
        let credential_jwt = holder.credential_jwt(&credential, &method).await;
        let presentation_jwt = holder
            .presentation_jwt_with_malformed_entries(credential_jwt.clone(), &method)
            .await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(!validations[0].result.valid);
        let error = validations[0].result.error.as_deref().unwrap();
        assert!(
            error.starts_with("Entry 2 of the presentation is not a credential"),
            "{error}"
        );
        let credentials = &validations[0].credentials;
        assert_eq!(credentials.len(), 2);
        assert_eq!(credentials[0].jwt, credential_jwt.as_str());
        assert!(credentials[0].result.valid);
        assert_eq!(credentials[0].credential, Some(credential));
        assert_eq!(credentials[1].jwt, "not-a-jwt");
        assert!(!credentials[1].result.valid);
        assert!(credentials[1].credential.is_none());
    }

    #[tokio::test]
    async fn a_presentation_with_a_malformed_entry_cannot_be_published() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let method = holder.add_key().await;
        let credential_jwt = holder.credential_jwt(&holder.credential(), &method).await;

        // Each malformed entry alone fails publication: one that is not a JWT, and one that is not even a string.
        for entry in [serde_json::json!("not-a-jwt"), serde_json::json!(42)] {
            let presentation_jwt = holder
                .presentation_jwt_with_entries(credential_jwt.clone(), [entry.clone()], &method)
                .await;

            let result = validate_linked_verifiable_presentation(
                "presentation",
                Some(&presentation_jwt),
                &[holder.document.clone()],
            )
            .await;

            assert!(
                matches!(result, Err(ServiceError::PresentationInvalid(..))),
                "{entry}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_vcdm2_presentation_can_be_published() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let method = holder.add_key().await;
        let sd_jwt = holder.sd_jwt_credential(&holder.credential_v2(), &method).await;
        let presentation_jwt = holder.presentation_v2_jwt(&[sd_jwt], &method).await;

        let result = validate_linked_verifiable_presentation(
            "presentation",
            Some(&presentation_jwt),
            &[holder.document.clone()],
        )
        .await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn a_vcdm2_presentation_of_another_subject_cannot_be_published() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let method = holder.add_key().await;
        let credential = CredentialV2::new(
            holder.document.id.clone(),
            CredentialSubject::new("did:example:other".parse::<Did>().unwrap()).with_property("name", "Other LLC"),
        );
        let sd_jwt = holder.sd_jwt_credential(&credential, &method).await;
        let presentation_jwt = holder.presentation_v2_jwt(&[sd_jwt], &method).await;

        let result = validate_linked_verifiable_presentation(
            "presentation",
            Some(&presentation_jwt),
            &[holder.document.clone()],
        )
        .await;

        assert!(
            matches!(&result, Err(ServiceError::PresentationInvalid(_, reason)) if reason.contains("not the subject")),
            "{result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_empty_presentations_as_invalid() {
        for vcdm2 in [false, true] {
            let mock_server = MockServer::start().await;
            let mut holder = Holder::new(&mock_server);
            let holder_did = holder.did().to_owned();
            let method = holder.add_key().await;
            let presentation_jwt = if vcdm2 {
                holder.presentation_v2_jwt(&[], &method).await
            } else {
                holder.presentation_jwt(Vec::new(), &method).await
            };
            holder.serve(&mock_server, &presentation_jwt).await;

            let validations = IdentityServices::default()
                .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
                .await;

            assert_eq!(validations.len(), 1, "vcdm2: {vcdm2}");
            assert!(!validations[0].result.valid, "vcdm2: {vcdm2}");
            assert_eq!(
                validations[0].result.error.as_deref(),
                Some("the presentation contains no credentials"),
                "vcdm2: {vcdm2}"
            );
            assert!(validations[0].credentials.is_empty(), "vcdm2: {vcdm2}");
        }
    }

    /// `sd_jwt` with the signature of its issuer-signed JWT replaced.
    fn forged(sd_jwt: &SdJwt) -> SdJwt {
        let serialized = sd_jwt.to_string();
        let (jwt, disclosures) = serialized.split_once('~').unwrap();
        let (signed, _signature) = jwt.rsplit_once('.').unwrap();
        format!("{signed}.c2lnbmF0dXJl~{disclosures}").parse().unwrap()
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_returns_the_credentials_of_a_vcdm2_presentation() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_key().await;
        let credential = holder.credential_v2();
        let sd_jwt = holder.sd_jwt_credential(&credential, &method).await;
        let presentation_jwt = holder.presentation_v2_jwt(std::slice::from_ref(&sd_jwt), &method).await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(validations[0].result.valid, "{:?}", validations[0].result.error);
        assert_eq!(validations[0].credentials.len(), 1);
        let validation = &validations[0].credentials[0];
        assert!(validation.result.valid, "{:?}", validation.result.error);
        assert_eq!(validation.credential, None);
        // The concealed name is disclosed in the presentation, so it is part of the credential.
        assert_eq!(validation.credential_v2, Some(credential));
        assert_eq!(validation.jwt, sd_jwt.to_string());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_a_forged_credential_of_a_vcdm2_presentation() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_key().await;
        let credential = holder.credential_v2();
        let genuine = holder.sd_jwt_credential(&credential, &method).await;
        let forged = forged(&holder.sd_jwt_credential(&credential, &method).await);
        let presentation_jwt = holder.presentation_v2_jwt(&[genuine, forged], &method).await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(!validations[0].result.valid);
        assert_eq!(validations[0].credentials.len(), 2);
        assert!(validations[0].credentials[0].result.valid);
        let forged = &validations[0].credentials[1];
        assert!(!forged.result.valid);
        assert!(
            forged.result.error.as_deref().unwrap().contains(&holder_did),
            "{:?}",
            forged.result.error
        );
        // Decoded without its signature verified.
        assert_eq!(forged.credential_v2, Some(credential));
    }

    /// As [`fetch_linked_vp_validations_reports_credentials_of_an_unverifiable_presentation`], for a VCDM 2.0
    /// presentation.
    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_credentials_of_an_unverifiable_vcdm2_presentation() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let issuing_method = holder.add_key().await;
        let presenting_method = holder.add_key().await;
        let credential = holder.credential_v2();
        let sd_jwt = holder.sd_jwt_credential(&credential, &issuing_method).await;
        let presentation_jwt = holder.presentation_v2_jwt(&[sd_jwt], &presenting_method).await;
        assert!(holder.document.remove_verification_method(&presenting_method).is_some());
        holder.serve(&mock_server, &presentation_jwt).await;

        let validations = IdentityServices::default()
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(!validations[0].result.valid);
        assert!(validations[0].result.error.is_some());
        assert_eq!(validations[0].credentials.len(), 1);
        assert!(
            validations[0].credentials[0].result.valid,
            "{:?}",
            validations[0].credentials[0].result.error
        );
        assert_eq!(validations[0].credentials[0].credential_v2, Some(credential));
    }

    #[test]
    fn linked_verifiable_presentation_urls_skips_only_malformed_urls() {
        let document: DidDocument = serde_json::from_value(serde_json::json!({
            "id": "did:web:example.org",
            "service": [{
                "id": "did:web:example.org#linked-verifiable-presentation-service",
                "type": "LinkedVerifiablePresentation",
                "serviceEndpoint": ["https://example.org/vp-1", "https://example.org:99999/vp-2"]
            }]
        }))
        .unwrap();

        assert_eq!(
            linked_verifiable_presentation_urls(&document),
            vec!["https://example.org/vp-1".parse::<Url>().unwrap()]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_each_embedded_credential_separately() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let method = holder.add_key().await;
        let credential = holder.credential();
        let credential_jwt = holder.credential_jwt(&credential, &method).await;

        // Same credential with a corrupted signature: the issuer still resolves, but the signature
        // no longer verifies.
        let tampered_jwt: Jwt = {
            let (payload, signature) = credential_jwt.as_str().rsplit_once('.').unwrap();
            let mut signature: Vec<char> = signature.chars().collect();
            signature[0] = if signature[0] == 'A' { 'B' } else { 'A' };
            format!("{payload}.{}", signature.into_iter().collect::<String>())
                .parse()
                .unwrap()
        };

        let presentation_jwt = holder
            .presentation_jwt(vec![credential_jwt, tampered_jwt.clone()], &method)
            .await;
        holder.serve(&mock_server, &presentation_jwt).await;

        let services = IdentityServices::default();
        let validations = services
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);

        // A partially valid presentation must not be reported as valid ...
        assert!(!validations[0].result.valid);
        assert_eq!(
            validations[0].result.error.as_deref(),
            Some("1 of 2 embedded credentials failed validation")
        );

        // ... while both credentials are still returned, each with its own outcome.
        assert_eq!(validations[0].credentials.len(), 2);
        assert!(validations[0].credentials[0].result.valid);
        assert_eq!(validations[0].credentials[0].credential, Some(credential));

        assert!(!validations[0].credentials[1].result.valid);
        assert!(validations[0].credentials[1].result.error.is_some());
        // Content is still surfaced, decoded without verifying the signature.
        assert_eq!(
            validations[0].credentials[1].credential.as_ref().unwrap().types,
            validations[0].credentials[0].credential.as_ref().unwrap().types
        );
        assert_eq!(validations[0].credentials[1].jwt, tampered_jwt.as_str());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_keeps_linkage_separate_from_vp_errors() {
        let mock_server = MockServer::start().await;
        let holder_did = format!("did:web:localhost%3A{}", mock_server.address().port());
        let presentation_url = format!("{}/linked-vp", mock_server.uri());
        let holder_document = serde_json::json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": holder_did,
            "service": [{
                "id": format!("{holder_did}#linked-verifiable-presentation-service"),
                "type": "LinkedVerifiablePresentation",
                "serviceEndpoint": presentation_url
            }]
        });

        Mock::given(method("GET"))
            .and(path("/.well-known/did.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(holder_document))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/linked-vp"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-a-jwt"))
            .mount(&mock_server)
            .await;

        let services = IdentityServices::default();
        let unverified = LinkedDid::unverified(holder_did.parse().unwrap(), "Failed to resolve DID");
        let validations = services.fetch_linked_vp_validations(&[unverified]).await;

        // The presentation is still discovered and returned, flagged as not linked to the domain.
        assert_eq!(validations.len(), 1);
        assert!(!validations[0].domain_linkage_valid);
        assert!(!validations[0].result.valid);
        let error = validations[0].result.error.as_deref().unwrap();
        assert!(!error.contains("not verifiably linked"));
    }

    /// The failure a stale `kid` produces: the presentation is well-formed and its credentials are
    /// genuine, but its signing key is not in the holder's DID Document, so the presentation cannot
    /// be verified. What it carries must still be reported, flagged, rather than vanish.
    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_credentials_of_an_unverifiable_presentation() {
        let mock_server = MockServer::start().await;
        let mut holder = Holder::new(&mock_server);
        let holder_did = holder.did().to_owned();
        let issuing_method = holder.add_key().await;
        let presenting_method = holder.add_key().await;
        let credential = holder.credential();
        let credential_jwt = holder.credential_jwt(&credential, &issuing_method).await;
        let presentation_jwt = holder.presentation_jwt(vec![credential_jwt], &presenting_method).await;

        // The document served to the world never carries the key the presentation was signed with,
        // exactly as a `kid` naming a method that was never published behaves.
        assert!(holder.document.remove_verification_method(&presenting_method).is_some());
        holder.serve(&mock_server, &presentation_jwt).await;

        let services = IdentityServices::default();
        let validations = services
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        // The presentation is unverifiable, and says so rather than blaming its credentials.
        assert!(!validations[0].result.valid);
        assert!(validations[0].result.error.is_some());
        // The credential inside it is intact, independently verified against its issuer.
        assert_eq!(validations[0].credentials.len(), 1);
        assert!(validations[0].credentials[0].result.valid);
        assert_eq!(validations[0].credentials[0].credential, Some(credential));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fetch_linked_vp_validations_reports_invalid_presentations() {
        let mock_server = MockServer::start().await;
        let holder_did = format!("did:web:localhost%3A{}", mock_server.address().port());
        let presentation_url = format!("{}/linked-vp", mock_server.uri());
        let holder_document = serde_json::json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": holder_did,
            "service": [{
                "id": format!("{holder_did}#linked-verifiable-presentation-service"),
                "type": "LinkedVerifiablePresentation",
                "serviceEndpoint": presentation_url
            }]
        });

        Mock::given(method("GET"))
            .and(path("/.well-known/did.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(holder_document))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/linked-vp"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-a-jwt"))
            .mount(&mock_server)
            .await;

        let services = IdentityServices::default();
        let validations = services
            .fetch_linked_vp_validations(&[verified_linked_did(&holder_did)])
            .await;

        assert_eq!(validations.len(), 1);
        assert!(!validations[0].result.valid);
        assert!(validations[0].result.error.is_some());
        assert!(validations[0].credentials.is_empty());
    }

    #[tokio::test]
    async fn test_fetch_linked_dids_extracts_dids() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/.well-known/did-configuration.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@context": "https://identity.foundation/.well-known/did-configuration/v1",
                "linked_dids": [LINKED_DID_JWT]
            })))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = true;

        let issuer_url: Url = mock_server.uri().parse().unwrap();
        let dids = services.fetch_linked_dids(&issuer_url).await.unwrap();

        assert_eq!(dids.len(), 1);
        assert_eq!(dids[0].did.as_str(), TEST_DID);

        // Validation will fail because the origin in the JWT is "identity.foundation" and we are fetching the did from the mockserver.
        assert!(!dids[0].domain_linkage_valid);
        assert!(dids[0].domain_linkage_error.is_some());
    }

    #[tokio::test]
    async fn test_fetch_linked_dids_empty_fails() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/.well-known/did-configuration.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@context": "https://identity.foundation/.well-known/did-configuration/v1",
                "linked_dids": []
            })))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = true;

        let issuer_url: Url = mock_server.uri().parse().unwrap();
        let result = services.fetch_linked_dids(&issuer_url).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn outbound_policy_rejects_local_destinations_by_default() {
        for url in [
            "file:///etc/passwd",             // non-http scheme
            "https://127.0.0.1/vp",           // loopback
            "https://localhost/vp",           // loopback by name
            "https://169.254.169.254/latest", // cloud metadata service
            "https://10.0.0.1/vp",            // private
            "https://192.168.1.1/vp",         // private
            "https://[::1]/vp",               // IPv6 loopback
            "https://[fd00::1]/vp",           // IPv6 unique local
        ] {
            let url: Url = url.parse().unwrap();
            assert!(
                resolve_outbound_url(&url, false).await.is_err(),
                "expected '{url}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn domain_linkage_fetch_rejects_local_destinations_by_default() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/did-configuration.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@context": "https://identity.foundation/.well-known/did-configuration/v1",
                "linked_dids": []
            })))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = false;
        let origin: Url = mock_server.uri().replace("127.0.0.1", "localhost").parse().unwrap();

        let error = services.fetch_domain_linkage_configuration(&origin).await.unwrap_err();

        assert!(matches!(
            error,
            DidConfigurationError::Unavailable(message)
                if message.contains("Refused to fetch DID configuration")
        ));
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn credential_issuer_metadata_fetch_rejects_local_destinations_by_default() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-credential-issuer"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "credential_issuer": mock_server.uri(),
                "credential_endpoint": format!("{}/credential", mock_server.uri()),
                "credential_configurations_supported": {}
            })))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = false;
        let issuer: Url = mock_server.uri().replace("127.0.0.1", "localhost").parse().unwrap();

        let error = services.fetch_credential_issuer_metadata(&issuer).await.unwrap_err();

        assert_eq!(
            error,
            ConnectionError::CredentialIssuerMetadataFetchFailed(
                "the address of the issuer is not permitted or could not be resolved".to_string()
            )
        );
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn credential_issuer_metadata_over_the_size_limit_is_refused() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-credential-issuer"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("x".repeat(CREDENTIAL_ISSUER_METADATA_RESPONSE_LIMIT + 1)),
            )
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = true;

        let error = services
            .fetch_credential_issuer_metadata(&mock_server.uri().parse().unwrap())
            .await
            .unwrap_err();

        assert!(
            matches!(&error, ConnectionError::CredentialIssuerMetadataFetchFailed(message)
                if message.contains("-byte limit")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn credential_issuer_metadata_is_only_read_from_successful_responses() {
        for status in [302, 304, 500] {
            let mock_server = MockServer::start().await;
            let metadata = serde_json::json!({
                "credential_issuer": mock_server.uri(),
                "credential_endpoint": format!("{}/credential", mock_server.uri()),
                "credential_configurations_supported": {}
            });
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-credential-issuer"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("Location", format!("{}/redirected", mock_server.uri()))
                        .set_body_json(metadata.clone()),
                )
                .mount(&mock_server)
                .await;
            // Valid metadata behind the redirect, which must not be followed.
            Mock::given(method("GET"))
                .and(path("/redirected"))
                .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                .mount(&mock_server)
                .await;

            let subject = Arc::new(Subject::new().await);
            let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
            services.allow_local_network_outbound = true;

            let error = services
                .fetch_credential_issuer_metadata(&mock_server.uri().parse().unwrap())
                .await
                .unwrap_err();

            assert!(
                matches!(&error, ConnectionError::CredentialIssuerMetadataFetchFailed(message)
                    if message.contains(&format!("HTTP status {status}"))),
                "{status}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn domain_linkage_redirects_are_not_followed() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/did-configuration.json"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", "/redirected"))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/redirected"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@context": "https://identity.foundation/.well-known/did-configuration/v1",
                "linked_dids": []
            })))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = true;
        let origin: Url = mock_server.uri().parse().unwrap();

        let error = services.fetch_domain_linkage_configuration(&origin).await.unwrap_err();

        assert!(matches!(
            error,
            DidConfigurationError::Unavailable(message)
                if message.contains("responded with a redirect")
        ));
        assert_eq!(mock_server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn domain_linkage_response_size_is_limited() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/did-configuration.json"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; DID_CONFIGURATION_RESPONSE_LIMIT + 1]))
            .mount(&mock_server)
            .await;

        let subject = Arc::new(Subject::new().await);
        let mut services = IdentityServices::new(subject, mock_server.uri().parse().unwrap());
        services.allow_local_network_outbound = true;
        let origin: Url = mock_server.uri().parse().unwrap();

        let error = services.fetch_domain_linkage_configuration(&origin).await.unwrap_err();

        assert!(matches!(
            error,
            DidConfigurationError::Unavailable(message)
                if message.contains("response exceeds")
        ));
    }

    #[tokio::test]
    async fn outbound_policy_allows_local_network_destinations_when_configured() {
        for url in [
            "http://127.0.0.1:3033/vp",
            "http://10.0.0.1/vp",
            "http://192.168.1.1/vp",
            "http://[::1]/vp",
            "http://[fd00::1]/vp",
        ] {
            let url: Url = url.parse().unwrap();
            assert!(resolve_outbound_url(&url, false).await.is_err());
            assert!(resolve_outbound_url(&url, true).await.is_ok());
        }
    }

    #[tokio::test]
    async fn local_network_policy_still_rejects_public_http_and_sensitive_destinations() {
        for url in [
            "http://93.184.216.34/vp",
            "http://169.254.169.254/latest",
            "https://169.254.169.254/latest",
            "http://[fe80::1]/vp",
            "https://[fe80::1]/vp",
        ] {
            let url: Url = url.parse().unwrap();
            assert!(
                resolve_outbound_url(&url, true).await.is_err(),
                "expected '{url}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn outbound_policy_allows_public_https() {
        let url: Url = "https://93.184.216.34/vp".parse().unwrap();

        assert!(resolve_outbound_url(&url, false).await.is_ok());
    }

    #[tokio::test]
    async fn linked_vp_client_uses_pinned_dns_results() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/linked-vp"))
            .respond_with(ResponseTemplate::new(200).set_body_string("presentation"))
            .mount(&mock_server)
            .await;

        let url: Url = format!("http://linked-vp.invalid:{}/linked-vp", mock_server.address().port())
            .parse()
            .unwrap();
        let client = pinned_outbound_client(&url, &[*mock_server.address()]).unwrap();
        let response = client.get(url).send().await.unwrap();

        let body = read_limited_response(response, LINKED_VP_RESPONSE_LIMIT, "Linked VP")
            .await
            .unwrap();
        assert_eq!(body, b"presentation");
    }

    #[tokio::test]
    async fn linked_vp_response_size_is_limited() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/linked-vp"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; LINKED_VP_RESPONSE_LIMIT + 1]))
            .mount(&mock_server)
            .await;

        let services = IdentityServices::default();
        let url: Url = format!("{}/linked-vp", mock_server.uri()).parse().unwrap();

        let error = services.fetch_linked_verifiable_presentation(&url).await.unwrap_err();
        assert!(error.to_string().contains("response exceeds"));
    }

    #[tokio::test]
    async fn linked_vp_redirects_are_not_followed() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/linked-vp"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", "/redirected"))
            .mount(&mock_server)
            .await;

        let services = IdentityServices::default();
        let url: Url = format!("{}/linked-vp", mock_server.uri()).parse().unwrap();

        let error = services.fetch_linked_verifiable_presentation(&url).await.unwrap_err();
        assert!(error.to_string().contains("responded with a redirect"));
    }

    #[test]
    fn globally_routable_addresses_are_accepted() {
        for ip in ["93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"] {
            assert!(
                is_globally_routable(ip.parse().unwrap()),
                "expected '{ip}' to be allowed"
            );
        }

        // IPv4-mapped IPv6 must be judged by the address it maps to.
        assert!(!is_globally_routable("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable("::10.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable("0.0.0.1".parse().unwrap()));
    }
}
