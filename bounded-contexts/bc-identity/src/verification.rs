//! The domain service `linked-domains-verification` of the model: verifies every linked domain the way an external
//! verifier would, over the network and DNS. It reads the `services` read model and writes no event.

use crate::dns::CnameCheck;
use crate::services::{linked_dids_by_origin, IdentityServices};
use crate::values::service::{Service, ServiceResource};
use serde::Serialize;
use url::Url;

/// The outcome of verifying every linked domain, mirroring what an external verifier would see.
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
pub struct LinkedDomainsVerification {
    /// Whether every linked domain verified.
    pub valid: bool,
    /// Why verification could not be attempted at all, e.g. because no domain is linked. `None` when
    /// the per-origin results below carry the outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub origins: Vec<LinkedDomainVerification>,
}

impl LinkedDomainsVerification {
    fn failure(message: impl Into<String>) -> Self {
        Self {
            valid: false,
            message: Some(message.into()),
            origins: Vec::new(),
        }
    }
}

/// The outcome of verifying one linked domain.
#[allow(
    clippy::doc_markdown,
    reason = "the descriptions are published in the OpenAPI documents as they are"
)]
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
pub struct LinkedDomainVerification {
    #[schema(value_type = String, example = "https://example.org")]
    pub origin: Url,
    /// Whether an external verifier resolving this origin would accept the linkage. This is the
    /// authoritative result; `dns` is a diagnostic, because a domain can be served correctly without
    /// a `CNAME` record — an apex domain cannot have one.
    pub valid: bool,
    /// Whether this origin's published configuration validates against the DIDs UniCore linked to it.
    pub linkage_valid: bool,
    /// Whether this origin's DNS points at the deployment.
    pub dns: CnameCheck,
    /// What went wrong, or `None` when this origin verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Verifies every domain `linked_domains` links the way an external verifier would: for each origin it resolves that
/// origin's `/.well-known/did-configuration.json` over the network and validates it against the DIDs `UniCore` linked
/// to *that* origin, proving DNS, HTTPS and the `/.well-known/` hosting are genuinely reachable rather than merely
/// internally consistent.
///
/// Each origin's `CNAME` record is resolved fresh alongside it. That check cannot be authoritative — apex domains have
/// no `CNAME` — so it only explains a failure rather than causing one.
pub(crate) async fn verify(services: &IdentityServices, linked_domains: Option<Service>) -> LinkedDomainsVerification {
    let Some(Service {
        is_deleted: false,
        resource: Some(ServiceResource::LinkedDomains(config)),
        origins,
        ..
    }) = linked_domains
    else {
        return LinkedDomainsVerification::failure("No domains are linked.");
    };

    // Which DIDs `UniCore` published for which origin. Each credential claims exactly one origin, so
    // coverage has to be checked per (origin, DID) pair rather than per DID.
    let expected = linked_dids_by_origin(&config);
    if expected.is_empty() {
        return LinkedDomainsVerification::failure("No linked DIDs are configured.");
    }

    let deployment = services.public_url.clone();
    let mut results = Vec::with_capacity(origins.len());

    for origin in origins {
        let dns = CnameCheck::resolve(&services.cname_resolver, &origin, &deployment).await;
        let expected_dids = expected.get(&origin).cloned().unwrap_or_default();

        let (linkage_valid, mut problems) = if expected_dids.is_empty() {
            (
                false,
                vec!["no Domain Linkage Credential was issued for this origin".to_string()],
            )
        } else {
            match services.fetch_linked_dids(&origin).await {
                Ok(actual) => {
                    let problems: Vec<String> = expected_dids
                        .iter()
                        .filter_map(|did| match actual.iter().find(|linked| linked.did == *did) {
                            Some(linked) if linked.domain_linkage_valid => None,
                            Some(linked) => Some(format!(
                                "{did}: {}",
                                linked
                                    .domain_linkage_error
                                    .clone()
                                    .unwrap_or_else(|| "domain linkage is invalid".to_string())
                            )),
                            None => Some(format!(
                                "{did}: not found in the published domain linkage configuration"
                            )),
                        })
                        .collect();
                    (problems.is_empty(), problems)
                }
                Err(error) => (
                    false,
                    vec![format!(
                        "Failed to fetch the published domain linkage configuration: {error}"
                    )],
                ),
            }
        };

        // A missing or misdirected CNAME is usually *why* the fetch failed, so it is reported
        // alongside the failure to make it actionable.
        if !linkage_valid {
            problems.extend(dns.failure(&deployment));
        }

        results.push(LinkedDomainVerification {
            origin,
            valid: linkage_valid,
            linkage_valid,
            dns,
            message: (!problems.is_empty()).then(|| problems.join("; ")),
        });
    }

    LinkedDomainsVerification {
        valid: results.iter().all(|result| result.valid),
        message: None,
        origins: results,
    }
}
