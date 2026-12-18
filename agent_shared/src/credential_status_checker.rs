use anyhow::bail;
use async_trait::async_trait;
use flate2::read::GzDecoder;
use identity_kit::{
    did::DidUrl,
    resolver::{KeyReference, KeyResolver, KeyRole},
    status_list::{Status, StatusListToken, StatusType},
    vc::{
        validation::{CredentialStatus, StatusCheck, StatusError, TimeOptions},
        Timestamp,
    },
};
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation};
use reqwest::{header, redirect::Policy, Client, ClientBuilder};
use std::{
    io::Read,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tracing::{debug, warn};
use url::{Host, Url};

/// The largest status list token, compressed or not, the checker reads. The status list URI comes from the credential,
/// so its server decides how much it sends. This is the body limit of IdentityKit's `ReqwestClient`.
const MAX_STATUS_LIST_TOKEN_SIZE: usize = 1 << 20;

/// The clock skew tolerated between the status list issuer and this verifier for `iat` and `exp`, the default leeway of
/// the `jsonwebtoken` crate.
const CLOCK_SKEW_LEEWAY: chrono::TimeDelta = chrono::TimeDelta::seconds(60);

/// How long fetching a status list token takes at most, an estimate of how long a status list request should take.
const STATUS_LIST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Decides which addresses a status list token may be fetched from.
pub trait AddressGuard: Send + Sync {
    /// Whether a status list token at a URI with `scheme` may be fetched from `ip`.
    fn permits(&self, scheme: &str, ip: IpAddr) -> bool;
}

/// Permits public addresses over `https`, and with `allow_local_network` also the local machine and private networks
/// over any scheme. Link-local, metadata and reserved addresses are never permitted.
#[derive(Debug, Clone, Copy)]
pub struct PublicAddressGuard {
    allow_local_network: bool,
}

impl PublicAddressGuard {
    pub fn new(allow_local_network: bool) -> Self {
        Self { allow_local_network }
    }
}

impl AddressGuard for PublicAddressGuard {
    fn permits(&self, scheme: &str, ip: IpAddr) -> bool {
        if is_metadata_endpoint(ip) {
            false
        } else if is_globally_routable(ip) {
            scheme == "https"
        } else {
            self.allow_local_network && is_local_network(ip)
        }
    }
}

/// Whether `ip` is a public address, i.e. not one that could reach the agent's own host or network.
///
/// Hand-rolled because `IpAddr::is_global` is still unstable.
fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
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
                || (a == 192 && b == 0 && c == 0)
                // 198.18.0.0/15 (benchmarking)
                || (a == 198 && (b & 0xfe) == 18)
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
            let [first, second, third, fourth, ..] = ip.segments();
            !(ip.is_multicast()
                || ip.is_unspecified()
                // 100::/64 (discard-only) and 100:0:0:1::/64 (dummy prefix)
                || (first == 0x0100 && second == 0 && third == 0 && fourth <= 1)
                // 2001:db8::/32 and 3fff::/20 (documentation)
                || (first == 0x2001 && second == 0x0db8)
                || (first == 0x3fff && (second & 0xf000) == 0)
                // fc00::/7 (unique local)
                || (first & 0xfe00) == 0xfc00
                // fec0::/10 (deprecated site-local)
                || (first & 0xffc0) == 0xfec0
                // fe80::/10 (link-local)
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Whether `ip` is a cloud provider's instance metadata endpoint inside a range [`is_local_network`] permits: the IPv6
/// endpoints of AWS and Google Cloud are unique local. The IPv4 endpoints are link-local or carrier-grade NAT, refused
/// anyway.
fn is_metadata_endpoint(ip: IpAddr) -> bool {
    const IPV6_METADATA_ENDPOINTS: [Ipv6Addr; 2] = [
        // AWS
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
        // Google Cloud
        Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    ];

    matches!(ip, IpAddr::V6(ip) if IPV6_METADATA_ENDPOINTS.contains(&ip))
}

/// Whether `ip` is on the local machine or a private network.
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
            (ip.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[derive(Error, Debug)]
pub enum CredentialStatusCheckerError {
    #[error("Failed to get credential status: {0}")]
    FailedToGetCredentialStatus(String),
    #[error("Credential status is invalid")]
    CredentialStatusInvalid,
}

pub struct CredentialStatusChecker {
    /// Resolves the key that signed a status list token.
    pub key_resolver: Arc<dyn KeyResolver>,
    /// Vets the addresses of a status list URI before it is fetched. Without a guard, any address is fetched from and
    /// redirects are followed.
    pub address_guard: Option<Arc<dyn AddressGuard>>,
}

impl CredentialStatusChecker {
    /// A checker resolving status list token keys with `key_resolver`, fetching from any address.
    pub fn new(key_resolver: Arc<dyn KeyResolver>) -> Self {
        Self {
            key_resolver,
            address_guard: None,
        }
    }

    /// This checker, fetching a status list token only from the addresses `address_guard` permits, without
    /// following redirects or a configured proxy.
    pub fn with_address_guard(mut self, address_guard: Arc<dyn AddressGuard>) -> Self {
        self.address_guard = Some(address_guard);
        self
    }

    // TODO: in the future it would be nice to have a flag every time it's called or only in the config to choose between strict validation also failing on operational errors or lenient validation as is currently.
    /// Checks the status read by [`CredentialStatusChecker::status_at`]: a status other than `VALID` fails with
    /// `CredentialStatusInvalid`, while an operational error (the status list token cannot be fetched or decoded) is
    /// logged and skipped.
    ///
    /// The status list token is checked against the current time, with `CLOCK_SKEW_LEEWAY`.
    pub async fn check_credential_status(
        &self,
        status_claim: serde_json::Value,
    ) -> Result<(), CredentialStatusCheckerError> {
        self.check_credential_status_at(status_claim, chrono::Utc::now()).await
    }

    /// [`CredentialStatusChecker::check_credential_status`], checking the status list token against `now` instead.
    pub async fn check_credential_status_at(
        &self,
        status_claim: serde_json::Value,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), CredentialStatusCheckerError> {
        match self.status_at(status_claim, now).await {
            Ok(None) => Ok(()),
            Ok(Some(status)) if status.is_valid() => Ok(()),
            Ok(Some(_)) => Err(CredentialStatusCheckerError::CredentialStatusInvalid),
            // Unable to verify status is not a validation failure, so it's logged as a warning and the validation is skipped.
            Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(e)) => {
                warn!("Unable to verify credential status, skipping status check: {}", e);
                Ok(())
            }
            // Actual validation failures propagate as errors
            Err(e) => Err(e),
        }
    }

    /// The status of a credential as its status list token holds it at `now`, or `None` when its `status` claim names no
    /// status list. The steps, as per the OAuth Token Status List specification:
    /// 1. Tries to parse the `status` claim from the credential
    /// 2. Fetch the status list token JWT
    /// 3. Decompress, validate and decode the status list token JWT
    /// 4. Retrieve the status at the specified index from the `StatusList`
    ///
    /// Unlike [`CredentialStatusChecker::check_credential_status_at`], an operational issue (can't fetch, decode, etc.)
    /// is returned as `FailedToGetCredentialStatus` rather than skipped.
    pub async fn status_at(
        &self,
        status_claim: serde_json::Value,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<StatusType>, CredentialStatusCheckerError> {
        if let Some(status_list_ref) = serde_json::from_value::<Status>(status_claim)
            .ok()
            .and_then(|status| status.status_list)
        {
            debug!(uri = %status_list_ref.uri, index = status_list_ref.idx, "Checking credential status");

            let client = self
                .client_for(&status_list_ref.uri)
                .await
                .map_err(CredentialStatusCheckerError::FailedToGetCredentialStatus)?;

            // The `accept_header` parameter determines the expected response format, currently we can only process the JWT format.
            let mut response = client
                .get(&status_list_ref.uri)
                .header(header::ACCEPT, StatusListToken::MEDIA_TYPE)
                .header(header::ACCEPT_ENCODING, "gzip")
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;
            if response.status().is_redirection() {
                return Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(
                    "The status list server responded with a redirect, which is not followed".to_string(),
                ));
            }

            // TODO: Move this logic to IdentityKit
            let is_gzipped = response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_some_and(|encoding| encoding == "gzip");

            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?
            {
                if bytes.len() + chunk.len() > MAX_STATUS_LIST_TOKEN_SIZE {
                    return Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(format!(
                        "The status list token is larger than {MAX_STATUS_LIST_TOKEN_SIZE} bytes"
                    )));
                }
                bytes.extend_from_slice(&chunk);
            }

            // Check if the response is gzip encoded and decompress if necessary.
            let status_list_jwt = if is_gzipped {
                decompress_gzip(&bytes)
                    .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))
            } else {
                String::from_utf8(bytes)
                    .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))
            }?;

            let jwt_header = decode_header(&status_list_jwt)
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;
            let kid = jwt_header
                .kid
                .ok_or(CredentialStatusCheckerError::FailedToGetCredentialStatus(
                    "No KID found".to_string(),
                ))?;

            let kid = DidUrl::parse(&kid)
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;
            let public_key_jwk = self
                .key_resolver
                .resolve_key(&KeyReference::DidUrl(kid), KeyRole::Issuer)
                .await
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;

            let decoding_key = public_key_jwk
                .to_decoding_key()
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;

            // TODO: move this logic to IdentityKit.
            let status_list_token = decode_status_list_token(&status_list_jwt, &decoding_key, now)
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;

            let now = Timestamp::try_from(SystemTime::from(now))
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;

            // Checks that `sub` is the referenced URI, that the token was issued by `now` and hasn't expired, each with
            // the leeway, and that the index is in range.
            let status = status_list_token
                .status_of(
                    &status_list_ref,
                    TimeOptions::at(now)
                        .with_leeway(CLOCK_SKEW_LEEWAY.to_std().expect("the clock skew leeway is positive")),
                )
                .map_err(|e| CredentialStatusCheckerError::FailedToGetCredentialStatus(e.to_string()))?;

            Ok(Some(status))
        } else {
            warn!("Unable to parse `status` claim as per the OAuth Token Status List specification, skipping credential status check");
            Ok(None)
        }
    }

    /// The client to fetch the status list token at `uri` with. With an address guard, it reaches only the addresses
    /// the guard permits, pinned so that they aren't resolved again, and follows no redirects.
    async fn client_for(&self, uri: &str) -> Result<Client, String> {
        let builder = Client::builder().timeout(STATUS_LIST_REQUEST_TIMEOUT);
        let Some(address_guard) = &self.address_guard else {
            // 3xx redirects should be followed, but infinite loops are caught after 5 redirects.
            return build(builder.redirect(Policy::limited(5)));
        };

        let url = Url::parse(uri).map_err(|e| e.to_string())?;
        if !matches!(url.scheme(), "https" | "http") {
            return Err("The status list URI's scheme is not permitted".to_string());
        }
        let port = url.port_or_known_default().unwrap_or(443);
        let addresses: Vec<SocketAddr> = match url.host() {
            Some(Host::Domain(host)) => {
                tokio::time::timeout(STATUS_LIST_REQUEST_TIMEOUT, tokio::net::lookup_host((host, port)))
                    .await
                    .map_err(|_| "Resolving the status list host timed out".to_string())?
                    .map_err(|e| e.to_string())?
                    .collect()
            }
            Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
            Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
            None => return Err("The status list URI has no host".to_string()),
        };
        if addresses.is_empty() {
            return Err("The status list host resolves to no address".to_string());
        }
        if let Some(address) = addresses
            .iter()
            .find(|address| !address_guard.permits(url.scheme(), address.ip()))
        {
            warn!(target_host = url.host_str(), ip = %address.ip(), "Refused to fetch a status list token");
            return Err(format!("The status list address {} is not permitted", address.ip()));
        }

        let mut builder = builder
            .redirect(Policy::none())
            // A configured proxy would resolve the host itself and bypass the vetted addresses.
            .no_proxy();
        if let Some(Host::Domain(host)) = url.host() {
            builder = builder.resolve_to_addrs(host, &addresses);
        }
        build(builder)
    }
}

fn build(builder: ClientBuilder) -> Result<Client, String> {
    builder.build().map_err(|e| e.to_string())
}

/// Checks the `status` claims of the credentials in a presentation, with the same lenient handling as
/// [`CredentialStatusChecker::check_credential_status`].
#[async_trait]
impl StatusCheck for CredentialStatusChecker {
    /// Checks the status list token against the validation time of `time`. Its leeway is not used: the status list
    /// issuer's clock is tolerated with `CLOCK_SKEW_LEEWAY`, whatever the presentation's caller allows.
    async fn check(&self, status: CredentialStatus<'_>, time: TimeOptions) -> Result<(), StatusError> {
        let CredentialStatus::StatusClaim(status) = status else {
            return Err(StatusError::Unsupported(status.mechanism()));
        };
        let status_claim = serde_json::to_value(status).map_err(|e| StatusError::Invalid(e.to_string()))?;

        let now = SystemTime::try_from(time.now()).map_err(|e| StatusError::Invalid(e.to_string()))?;

        self.check_credential_status_at(status_claim, now.into())
            .await
            .map_err(|e| StatusError::Invalid(e.to_string()))
    }
}

/// Decompresses a gzip-encoded response body of at most [`MAX_STATUS_LIST_TOKEN_SIZE`] bytes once decompressed.
pub fn decompress_gzip(data: &[u8]) -> std::io::Result<String> {
    let mut decompressed = String::new();
    GzDecoder::new(data)
        .take(MAX_STATUS_LIST_TOKEN_SIZE as u64 + 1)
        .read_to_string(&mut decompressed)?;
    if decompressed.len() > MAX_STATUS_LIST_TOKEN_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("The decompressed status list token is larger than {MAX_STATUS_LIST_TOKEN_SIZE} bytes"),
        ));
    }
    Ok(decompressed)
}

/// Verifies the signature of a status list token JWT and decodes its claims. Tokens issued after `now`, beyond
/// `CLOCK_SKEW_LEEWAY`, are rejected; `sub` and `exp` are checked by [`StatusListToken::status_of`].
pub fn decode_status_list_token(
    status_list_jwt: &str,
    decoding_key: &DecodingKey,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<StatusListToken> {
    let header = decode_header(status_list_jwt)?;
    if header.typ.as_deref() != Some(StatusListToken::TYP) {
        bail!("Invalid `typ` in the status list token header: {:?}", header.typ);
    }

    let mut validation = Validation::new(header.alg);
    validation.set_required_spec_claims(&["sub"]);
    validation.validate_exp = false;
    validation.validate_aud = false;

    let status_list_token = decode::<StatusListToken>(status_list_jwt, decoding_key, &validation)?.claims;

    if status_list_token.iat > (now + CLOCK_SKEW_LEEWAY).timestamp() {
        bail!(
            "The status list token is issued in the future: `iat` is {}",
            status_list_token.iat
        );
    }

    Ok(status_list_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    use flate2::{write::GzEncoder, Compression};
    use identity_kit::{
        methods::key::DidKey,
        resolver::Resolver,
        status_list::{StatusList, StatusType},
    };
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use std::io::Write;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    /// The `did:key` of the Ed25519 key of RFC 8032, section 7.1, test 1.
    const TEST_DID: &str = "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw";

    /// The PKCS #8 encoding of that key's secret.
    const TEST_PKCS8: [u8; 48] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, 0x9d, 0x61,
        0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69,
        0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    ];

    /// That key's public key.
    const TEST_PUBLIC_KEY: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1,
        0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// The index set to `INVALID` in the status list of [`status_list_token`]. Every other index is `VALID`, but
    /// [`SUSPENDED_INDEX`].
    const INVALID_INDEX: u64 = 123;
    /// The index set to `SUSPENDED` in the status list of [`status_list_token`].
    const SUSPENDED_INDEX: u64 = 124;

    fn checker() -> CredentialStatusChecker {
        CredentialStatusChecker::new(Arc::new(Resolver::builder().with(DidKey::new()).build()))
    }

    /// Permits the addresses for which `permits` holds.
    struct Guard(fn(IpAddr) -> bool);

    impl AddressGuard for Guard {
        fn permits(&self, _scheme: &str, ip: IpAddr) -> bool {
            (self.0)(ip)
        }
    }

    #[test]
    fn test_public_address_guard_permits_public_https_and_local_network_only_when_allowed() {
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let private: IpAddr = "10.0.0.1".parse().unwrap();
        let metadata: IpAddr = "169.254.169.254".parse().unwrap();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let ipv6_metadata: IpAddr = "fd00:ec2::254".parse().unwrap();
        let google_ipv6_metadata: IpAddr = "fd20:ce::254".parse().unwrap();
        let benchmarking: IpAddr = "198.18.0.1".parse().unwrap();
        let ipv6_documentation: IpAddr = "2001:db8::1".parse().unwrap();
        let ipv6_documentation_3fff: IpAddr = "3fff::1".parse().unwrap();
        let ipv6_discard: IpAddr = "100::1".parse().unwrap();
        let ipv6_dummy: IpAddr = "100:0:0:1::1".parse().unwrap();

        let production = PublicAddressGuard::new(false);
        assert!(production.permits("https", public));
        assert!(production.permits("https", "2606:4700::1111".parse().unwrap()));
        assert!(!production.permits("http", public));
        for ip in [
            loopback,
            private,
            metadata,
            mapped_loopback,
            ipv6_metadata,
            google_ipv6_metadata,
            benchmarking,
            ipv6_documentation,
            ipv6_documentation_3fff,
            ipv6_discard,
            ipv6_dummy,
        ] {
            assert!(!production.permits("https", ip), "{ip}");
        }

        let local = PublicAddressGuard::new(true);
        assert!(local.permits("http", loopback));
        assert!(local.permits("http", private));
        assert!(local.permits("http", mapped_loopback));
        assert!(local.permits("http", "fd00:ec2::253".parse().unwrap()));
        assert!(local.permits("http", "fd20:ce::253".parse().unwrap()));
        for ip in [
            metadata,
            ipv6_metadata,
            google_ipv6_metadata,
            benchmarking,
            ipv6_documentation,
        ] {
            assert!(!local.permits("http", ip), "{ip}");
        }
    }

    #[tokio::test]
    async fn test_status_list_token_at_an_address_the_guard_refuses_is_not_fetched() {
        let (mock_server, uri) = serve(
            sign(&status_list_token("unused", chrono::Utc::now())).into_bytes(),
            false,
        )
        .await;
        let checker = checker().with_address_guard(Arc::new(Guard(|_| false)));

        let result = checker
            .status_at(status_claim(&uri, INVALID_INDEX), chrono::Utc::now())
            .await;

        assert!(
            matches!(
                result,
                Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(_))
            ),
            "{result:?}"
        );
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_status_list_token_at_an_address_the_guard_permits_is_fetched_without_redirects() {
        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());
        let jwt = sign(&status_list_token(&uri, chrono::Utc::now()));
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(jwt, StatusListToken::MEDIA_TYPE))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/moved"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", uri.as_str()))
            .mount(&mock_server)
            .await;
        let checker = checker().with_address_guard(Arc::new(Guard(|ip| ip.is_loopback())));

        let result = checker.check_credential_status(status_claim(&uri, INVALID_INDEX)).await;
        assert!(result.is_err(), "the status list token is fetched and checked");

        let moved = format!("{}/moved", mock_server.uri());
        let result = checker
            .status_at(status_claim(&moved, INVALID_INDEX), chrono::Utc::now())
            .await;
        assert!(
            matches!(
                result,
                Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(_))
            ),
            "{result:?}"
        );
        let status_list_requests = mock_server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/status_list")
            .count();
        assert_eq!(status_list_requests, 1, "the redirect is not followed");
    }

    fn status_list_token(sub: &str, iat: chrono::DateTime<chrono::Utc>) -> StatusListToken {
        let mut status_list = StatusList::new(2, 1024).unwrap();
        status_list.set(INVALID_INDEX, StatusType::INVALID).unwrap();
        status_list.set(SUSPENDED_INDEX, StatusType::SUSPENDED).unwrap();
        StatusListToken::new(sub, timestamp(iat), status_list)
    }

    fn timestamp(time: chrono::DateTime<chrono::Utc>) -> Timestamp {
        Timestamp::try_from(SystemTime::from(time)).unwrap()
    }

    fn sign(status_list_token: &StatusListToken) -> String {
        let header = Header {
            typ: Some(StatusListToken::TYP.to_string()),
            kid: Some(format!("{TEST_DID}#{}", TEST_DID.trim_start_matches("did:key:"))),
            ..Header::new(Algorithm::EdDSA)
        };
        encode(&header, status_list_token, &EncodingKey::from_ed_der(&TEST_PKCS8)).unwrap()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Serves `body` at `/status_list`, gzip-encoded if `gzipped`. Returns the server and the URI.
    async fn serve(body: Vec<u8>, gzipped: bool) -> (MockServer, String) {
        let mock_server = MockServer::start().await;
        let mut response = ResponseTemplate::new(200).set_body_raw(body, StatusListToken::MEDIA_TYPE);
        if gzipped {
            response = response.insert_header("Content-Encoding", "gzip");
        }
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(response)
            .mount(&mock_server)
            .await;
        let uri = format!("{}/status_list", mock_server.uri());
        (mock_server, uri)
    }

    fn status_claim(uri: &str, idx: u64) -> serde_json::Value {
        serde_json::json!({
            "status_list": {
                "idx": idx,
                "uri": uri,
            }
        })
    }

    #[tokio::test]
    async fn test_check_jwt_status_claim() {
        let checker = checker();

        // A credential with no "status" claim should be considered valid.
        let result = checker.check_credential_status(serde_json::json!({})).await;

        assert!(result.is_ok(), "Empty status claim should be gracefully skipped");

        // A credential with a "status" claim that has an unrecognized status type should be considered valid (since we don't know how to check the status, we shouldn't fail the validation just because of that).
        let result = checker
            .check_credential_status(serde_json::json!({
                "id": "https://example.com/status/123",
                "type": "UnrecognizedStatusType"
            }))
            .await;

        assert!(result.is_ok(), "Unrecognized status type should be gracefully skipped");

        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());
        let jwt = sign(&status_list_token(&uri, chrono::Utc::now()));
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Encoding", "gzip")
                    .set_body_raw(gzip(jwt.as_bytes()), StatusListToken::MEDIA_TYPE),
            )
            .mount(&mock_server)
            .await;

        let result = checker.check_credential_status(status_claim(&uri, INVALID_INDEX)).await;

        assert!(result.is_err(), "Invalid credential status should fail");

        let result = checker.check_credential_status(status_claim(&uri, 2)).await;

        assert!(result.is_ok(), "Valid credential status should pass");
    }

    #[tokio::test]
    async fn test_status_check_rejects_an_invalid_status_claim() {
        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());
        let jwt = sign(&status_list_token(&uri, chrono::Utc::now()));
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Encoding", "gzip")
                    .set_body_raw(gzip(jwt.as_bytes()), StatusListToken::MEDIA_TYPE),
            )
            .mount(&mock_server)
            .await;
        let status = |idx| serde_json::from_value::<Status>(status_claim(&uri, idx)).unwrap();

        let result = checker()
            .check(
                CredentialStatus::StatusClaim(&status(INVALID_INDEX)),
                TimeOptions::at(Timestamp::now()),
            )
            .await;

        assert!(matches!(result, Err(StatusError::Invalid(_))), "{result:?}");

        let result = checker()
            .check(
                CredentialStatus::StatusClaim(&status(2)),
                TimeOptions::at(Timestamp::now()),
            )
            .await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn test_status_check_checks_the_status_list_token_against_the_validation_time() {
        let now = chrono::Utc::now();
        let validation_time = now - chrono::TimeDelta::seconds(600);
        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());

        // Valid at the validation time, but expired beyond the leeway by now.
        let mut token = status_list_token(&uri, validation_time - chrono::TimeDelta::seconds(600));
        token.exp = Some((now - chrono::TimeDelta::seconds(300)).timestamp());
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(sign(&token), StatusListToken::MEDIA_TYPE))
            .mount(&mock_server)
            .await;
        let status = serde_json::from_value::<Status>(status_claim(&uri, INVALID_INDEX)).unwrap();

        let result = checker()
            .check(
                CredentialStatus::StatusClaim(&status),
                TimeOptions::at(timestamp(validation_time)),
            )
            .await;

        assert!(matches!(result, Err(StatusError::Invalid(_))), "{result:?}");
    }

    #[tokio::test]
    async fn test_status_at_reads_the_status_of_the_index() {
        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                sign(&status_list_token(&uri, chrono::Utc::now())),
                StatusListToken::MEDIA_TYPE,
            ))
            .mount(&mock_server)
            .await;

        for (index, expected) in [
            (INVALID_INDEX, StatusType::INVALID),
            (SUSPENDED_INDEX, StatusType::SUSPENDED),
            (1, StatusType::VALID),
        ] {
            let status = checker()
                .status_at(status_claim(&uri, index), chrono::Utc::now())
                .await
                .unwrap();
            assert_eq!(status, Some(expected), "index {index}");
        }

        let status = checker()
            .status_at(serde_json::json!({ "other": "mechanism" }), chrono::Utc::now())
            .await
            .unwrap();
        assert_eq!(status, None, "a claim naming no status list has no status");
    }

    #[tokio::test]
    async fn test_status_list_token_for_another_uri_is_not_used() {
        let jwt = sign(&status_list_token(
            "https://example.org/other_status_list",
            chrono::Utc::now(),
        ));
        let (_mock_server, uri) = serve(gzip(jwt.as_bytes()), true).await;

        let result = checker()
            .status_at(status_claim(&uri, INVALID_INDEX), chrono::Utc::now())
            .await;

        assert!(
            matches!(
                result,
                Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(_))
            ),
            "A status list token whose `sub` isn't the referenced URI must not be used, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_status_list_token_larger_than_the_limit_is_not_read() {
        let (_mock_server, uri) = serve(vec![b'a'; MAX_STATUS_LIST_TOKEN_SIZE + 1], false).await;

        let result = checker()
            .status_at(status_claim(&uri, INVALID_INDEX), chrono::Utc::now())
            .await;

        assert!(
            matches!(&result, Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(e)) if e.contains("larger than")),
            "{result:?}"
        );
    }

    #[test]
    fn test_decompress_gzip_limits_the_decompressed_size() {
        let at_limit = vec![b'a'; MAX_STATUS_LIST_TOKEN_SIZE];
        assert_eq!(
            decompress_gzip(&gzip(&at_limit)).unwrap().len(),
            MAX_STATUS_LIST_TOKEN_SIZE
        );

        let over_limit = vec![b'a'; MAX_STATUS_LIST_TOKEN_SIZE + 1];
        assert!(decompress_gzip(&gzip(&over_limit)).is_err());
    }

    #[test]
    fn test_decode_status_list_token_tolerates_clock_skew_for_iat() {
        let decoding_key = DecodingKey::from_ed_der(&TEST_PUBLIC_KEY);
        let now = chrono::Utc::now();

        let jwt = sign(&status_list_token(
            "https://example.org/status_list",
            now + chrono::TimeDelta::seconds(30),
        ));
        assert!(decode_status_list_token(&jwt, &decoding_key, now).is_ok());

        let jwt = sign(&status_list_token(
            "https://example.org/status_list",
            now + chrono::TimeDelta::seconds(120),
        ));
        assert!(decode_status_list_token(&jwt, &decoding_key, now).is_err());
    }

    #[test]
    fn test_decode_status_list_token_checks_iat_against_the_given_time() {
        let decoding_key = DecodingKey::from_ed_der(&TEST_PUBLIC_KEY);
        let validation_time = chrono::Utc::now() - chrono::TimeDelta::seconds(600);

        // Issued after the validation time beyond the leeway, but before the wall clock.
        let jwt = sign(&status_list_token(
            "https://example.org/status_list",
            validation_time + chrono::TimeDelta::seconds(120),
        ));
        assert!(decode_status_list_token(&jwt, &decoding_key, validation_time).is_err());
    }

    #[tokio::test]
    async fn test_status_list_token_tolerates_clock_skew_for_exp() {
        let now = chrono::Utc::now();
        let mock_server = MockServer::start().await;
        let uri = format!("{}/status_list", mock_server.uri());

        let mut just_expired = status_list_token(&uri, now - chrono::TimeDelta::seconds(600));
        just_expired.exp = Some((now - chrono::TimeDelta::seconds(30)).timestamp());
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(sign(&just_expired), StatusListToken::MEDIA_TYPE))
            .mount(&mock_server)
            .await;

        let result = checker()
            .status_at(status_claim(&uri, INVALID_INDEX), chrono::Utc::now())
            .await;

        assert!(
            matches!(result, Ok(Some(status)) if status == StatusType::INVALID),
            "A token that expired within the leeway should be used, got {result:?}"
        );

        let mut expired = just_expired;
        expired.exp = Some((now - chrono::TimeDelta::seconds(120)).timestamp());
        mock_server.reset().await;
        Mock::given(method("GET"))
            .and(path("/status_list"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(sign(&expired), StatusListToken::MEDIA_TYPE))
            .mount(&mock_server)
            .await;

        let result = checker()
            .status_at(status_claim(&uri, INVALID_INDEX), chrono::Utc::now())
            .await;

        assert!(
            matches!(
                result,
                Err(CredentialStatusCheckerError::FailedToGetCredentialStatus(_))
            ),
            "An expired token should not be used, got {result:?}"
        );
    }
}
