//! Checks the aggregates and views of this crate against the model of the `identity` bounded context under
//! `model/identity`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API of
//! `agent_api_http`, or, for a query without a route, as the code that asks it reads the views.
//!
//! The model describes `bc-identity`. Where this crate behaves differently, the scenario is listed as a known
//! difference with what this crate does instead, documented in `model/identity/BEHAVIOUR-CHANGES.md`.

use crate::connection::{aggregate::Connection, command::ConnectionCommand, event::ConnectionEvent};
use crate::document::{aggregate::Document, command::DocumentCommand, event::DocumentEvent};
use crate::profile::{aggregate::Profile, command::ProfileCommand, event::ProfileEvent};
use crate::service::{aggregate::Service, command::ServiceCommand, event::ServiceEvent};
use crate::services::IdentityServices;
use crate::test_fakes::fake_issuers;
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_documented, assert_inventory, assert_inventory_except, assert_scenario_data, run_features,
    run_read_model_features, Deviation, Fixtures, Inventory, KnownDifference, Message, Model, ReadModelAdapter,
    ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use strum::VariantNames as _;
use tower::ServiceExt as _;

const IDENTITY: &str = "identity";
const PROFILE: &str = "profile";
const DOCUMENT: &str = "document";
const SERVICE: &str = "service";
const CONNECTION: &str = "connection";

/// The aggregates of the `identity` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 4] = [PROFILE, DOCUMENT, SERVICE, CONNECTION];

/// The read models of the `identity` bounded context, by their name in the model. Each has a scenario test below.
const READ_MODELS: [&str; 4] = ["profiles", "documents", "services", "connections"];

/// The ID of the profile, which its events do not carry.
const PROFILE_ID: &str = "PROFILE-001";

/// The features of the aggregate `document`, by name. Each is run with the services or configuration its name gives.
const DOCUMENT_FEATURES: [&str; 3] = ["document", "document-of-ip-public-url", "document-without-issuer-keys"];

/// The event variants of a document no command publishes, which the model leaves out.
const UNPUBLISHED_DOCUMENT_EVENTS: [&str; 1] = ["DocumentDeleted"];

fn model() -> Model {
    Model::load().unwrap()
}

/// The model with only the feature `feature` among those of aggregates and read models of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(IDENTITY);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
        .read_model_features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// The features run with services or a configuration of their own are all the features of their aggregate, so that
/// every one is run.
#[test]
fn every_feature_of_document_is_run() {
    assert_eq!(
        model()
            .features_of(IDENTITY, DOCUMENT)
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        DOCUMENT_FEATURES.into_iter().collect(),
        "the features of aggregate `{DOCUMENT}`"
    );
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_identity_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: IDENTITY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), IDENTITY);
}

#[test]
fn profile_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: PROFILE,
            aggregate_type: Profile::TYPE,
            aggregate_rust_type: type_name::<Profile>(),
            command_enum: type_name::<ProfileCommand>(),
            command_variants: ProfileCommand::VARIANTS,
            event_enum: type_name::<ProfileEvent>(),
            event_variants: ProfileEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

#[test]
fn document_names_match() {
    assert_inventory_except(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: DOCUMENT,
            aggregate_type: Document::TYPE,
            aggregate_rust_type: type_name::<Document>(),
            command_enum: type_name::<DocumentCommand>(),
            command_variants: DocumentCommand::VARIANTS,
            event_enum: type_name::<DocumentEvent>(),
            event_variants: DocumentEvent::VARIANTS,
            commands_not_in_code: &[],
        },
        &UNPUBLISHED_DOCUMENT_EVENTS,
    );
}

#[test]
fn connection_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: CONNECTION,
            aggregate_type: Connection::TYPE,
            aggregate_rust_type: type_name::<Connection>(),
            command_enum: type_name::<ConnectionCommand>(),
            command_variants: ConnectionCommand::VARIANTS,
            event_enum: type_name::<ConnectionEvent>(),
            event_variants: ConnectionEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

#[test]
fn service_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: SERVICE,
            aggregate_type: Service::TYPE,
            aggregate_rust_type: type_name::<Service>(),
            command_enum: type_name::<ServiceCommand>(),
            command_variants: ServiceCommand::VARIANTS,
            event_enum: type_name::<ServiceEvent>(),
            event_variants: ServiceEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

/// Builds the command `variant` of an enum whose variants are structs, from the data of a scenario, which must have
/// exactly the fields of the variant.
macro_rules! command_of {
    ($variant:expr, $data:expr, $enum:ident { $($name:ident { $($field:ident : $ty:ty),* $(,)? }),* $(,)? }) => {
        match $variant {
            $(stringify!($name) => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Data {
                    $($field: $ty),*
                }
                let Data { $($field),* } = from_data($data)?;
                Ok($enum::$name { $($field),* })
            })*
            other => Err(format!("no command `{other}`")),
        }
    };
}

/// The command `variant` of the profile, from the data of a scenario.
fn profile_command(variant: &str, data: Value) -> Result<ProfileCommand, String> {
    use crate::profile::aggregate::Source;
    use agent_shared::config::Logo;

    command_of!(variant, data, ProfileCommand {
        CreateProfile {
            profile_id: String,
            display_name: Option<String>,
            description: Option<String>,
            logo: Option<Logo>,
            country: Option<String>,
            source: Source,
        },
        UpdateDisplayName { display_name: String, source: Source },
        UpdateDescription { description: Option<String>, source: Source },
        UpdateLogo { logo: Option<Logo>, source: Source },
        UpdateCountry { country: Option<String>, source: Source },
        UpdateSource { source: Source },
    })
}

/// The command `variant` of a document, from the data of a scenario.
fn document_command(variant: &str, data: Value) -> Result<DocumentCommand, String> {
    use crate::document::aggregate::Status;
    use agent_shared::config::SupportedDidMethod;
    use identity_kit::did::{Did, DidUrl, Service};
    use identity_kit::jose::Jwk;
    use jsonwebtoken::Algorithm;
    use url::Url;

    command_of!(variant, data, DocumentCommand {
        CreateDocument { document_id: String, did_method: SupportedDidMethod, with_fixed_algorithm: Option<Algorithm> },
        OverwritePreviousDidWeb { previous_did: Did, public_url: Url },
        UpdateDocumentStatus { status: Status },
        UpdatePublicKeys { public_key_jwks: Vec<Jwk> },
        AddService { service_id: String, service: Box<Service> },
        RemoveService { service_id: String },
        AddPublicKey { public_key: Box<Jwk>, key_id: String },
        RemovePublicKey { verification_method_id: DidUrl },
        SelectSigningKey { verification_method_id: DidUrl },
        DeselectSigningKey { algorithm: Algorithm },
    })
}

/// Runs the scenarios of the document feature `feature` with `services`.
async fn document_behaves_as_modelled(feature: &str, services: Arc<IdentityServices>) {
    let model = with_only_feature(feature);
    let adapter = CqrsAdapter::<Document>::new(&model, IDENTITY, DOCUMENT, services, document_command);

    let differences: Vec<KnownDifference> = known_differences()
        .into_iter()
        .filter(|difference| model.has_scenario(IDENTITY, difference.scenario))
        .collect();
    run_features(&model, IDENTITY, DOCUMENT, &Fixtures::new(), &differences, &adapter)
        .await
        .assert_conforms();
}

/// With the test services: the public URL `https://my-domain.example.org/` and the secret manager of the tests.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_with_the_test_services() {
    document_behaves_as_modelled("document", IdentityServices::default()).await;
}

/// With a public URL whose host is an IP address.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_with_an_ip_public_url() {
    let services = with_services(IdentityServices::default(), |services| {
        services.public_url = "https://192.0.2.1/".parse().unwrap();
    });
    document_behaves_as_modelled("document-of-ip-public-url", services).await;
}

/// With a secret manager whose key store holds no keys, so none under the configured issuer key IDs.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_without_issuer_keys() {
    use agent_secret_manager::subject::Subject;
    use identity_kit::keys::InMemoryKeyStore;

    let mut subject = Subject::new().await;
    subject.key_store = Arc::new(InMemoryKeyStore::new());
    let services = with_services(IdentityServices::default(), |services| {
        services.subject = Arc::new(subject)
    });
    document_behaves_as_modelled("document-without-issuer-keys", services).await;
}

/// `services` changed by `change`.
fn with_services(services: Arc<IdentityServices>, change: impl FnOnce(&mut IdentityServices)) -> Arc<IdentityServices> {
    let mut services = IdentityServices {
        subject: Arc::clone(&services.subject),
        public_url: services.public_url.clone(),
        linkage_clock: Arc::clone(&services.linkage_clock),
        cname_resolver: Arc::clone(&services.cname_resolver),
        client: services.client.clone(),
        allow_local_network_outbound: services.allow_local_network_outbound,
        linked_verifiable_presentations: Arc::clone(&services.linked_verifiable_presentations),
    };
    change(&mut services);
    Arc::new(services)
}

/// The command `variant` of a service, from the data of a scenario.
fn service_command(variant: &str, data: Value) -> Result<ServiceCommand, String> {
    use identity_kit::did::{DidDocument, VerificationMethod};
    use identity_kit::vc::Jwt;
    use url::Url;

    command_of!(variant, data, ServiceCommand {
        AddLinkedDomains { service_id: String, verification_methods: Vec<VerificationMethod>, origins: Vec<Url> },
        RenewLinkedDomainsCredentials {
            service_id: String,
            verification_methods: Vec<VerificationMethod>,
            only_if_expiring: bool,
        },
        RemoveLinkedDomains { service_id: String, origins: Vec<Url> },
        AddLinkedVerifiablePresentations {
            presentation_ids: Vec<String>,
            signed_presentations: HashMap<String, Jwt>,
            linkable_documents: Vec<DidDocument>,
        },
        RemoveLinkedVerifiablePresentations { presentation_ids: Vec<String> },
    })
}

/// The test services' `did:web` and the fragments of the verification methods of its configured issuer keys.
const DID_WEB: &str = "did:web:my-domain.example.org";
const ES256_METHOD: &str = "did:web:my-domain.example.org#oOY2dMVU7GK5al1q7EAxuoYloxMQlv5ZNZOatiUXQHg";
const EDDSA_METHOD: &str = "did:web:my-domain.example.org#bQKQRzaop7CgEvqVq8UlgLGsdF-R-hnLFkKFZqW2VN0";

/// The verification method whose key the secret manager of the service scenarios holds as unavailable.
const UNAVAILABLE_METHOD: &str = "did:web:my-domain.example.org#unavailable-key";

/// The origins the service scenarios link.
const ORIGINS: [&str; 2] = ["https://a.example", "https://b.example"];

/// A Domain Linkage Credential claiming `origin` for the test `did:web`, valid from `from` to `until`, with a
/// signature that verifies nothing.
fn unsigned_credential(
    origin: &str,
    from: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use identity_kit::domain_linkage::DomainLinkageCredentialBuilder;

    let claims = DomainLinkageCredentialBuilder::new(DID_WEB.parse().unwrap(), &origin.parse().unwrap(), from, until)
        .unwrap()
        .jwt_claims();
    Value::String(format!(
        "eyJhbGciOiJFUzI1NiJ9.{}.c2lnbmF0dXJl",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    ))
}

/// Checks that `value` is a Domain Linkage Credential of the test `did:web` for `origin`, valid from the linkage clock
/// of the test services (the Unix epoch) for 365 days, signed under the `kid` `method` with the key of `public_key`.
fn signed_credential(
    origin: &'static str,
    method: &'static str,
    public_key: identity_kit::jose::Jwk,
) -> impl Fn(&Value) -> Result<(), String> {
    use identity_kit::domain_linkage::UnverifiedLinkage;
    use identity_kit::jose::{CompactJws, DefaultVerifier};

    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let jws = CompactJws::decode(text).map_err(|error| format!("no JWS: {error}"))?;
        if jws.kid() != Some(method) {
            return Err(format!("signed under the `kid` {:?}, not `{method}`", jws.kid()));
        }
        jws.verify(&DefaultVerifier, &public_key)
            .map_err(|error| format!("the signature does not verify with the key of `{method}`: {error}"))?;
        let jwt = text.parse().map_err(|error| format!("no JWT: {error}"))?;
        let linkage = UnverifiedLinkage::from_jwt(&jwt).map_err(|error| format!("no linkage: {error}"))?;
        let expected_expiry = chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::days(365);
        match (linkage.origin.as_str(), linkage.did.as_str(), linkage.expires) {
            (claimed, DID_WEB, Some(expires)) if claimed == origin && expires == expected_expiry => Ok(()),
            other => Err(format!(
                "claims {other:?}, not `{origin}` for `{DID_WEB}` until {expected_expiry}"
            )),
        }
    }
}

/// The signed presentations of the service scenarios, each by its placeholder. The organisation presents, as the
/// holder `did:web:my-domain.example.org`, credentials it issued, signed with its configured ES256 issuer key.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
async fn presentations(services: &IdentityServices) -> Vec<(&'static str, Value)> {
    use identity_kit::jose::{JwsAlgorithm, JwsHeader, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
    use identity_kit::linked_vp::LinkedPresentationBuilder;
    use identity_kit::vc::{Credential, Jwt, Subject as CredentialSubject};

    let holder: identity_kit::did::Did = DID_WEB.parse().unwrap();
    let method: identity_kit::did::DidUrl = ES256_METHOD.parse().unwrap();
    let signer = services
        .subject
        .issuer_signer(jsonwebtoken::Algorithm::ES256)
        .await
        .unwrap();
    let credential = |subject: &str| {
        Credential::new(
            holder.clone(),
            "2026-03-04T12:00:00Z".parse().unwrap(),
            CredentialSubject::new(subject.parse::<identity_kit::did::Did>().unwrap())
                .with_property("name", "Example Organisation"),
        )
        .with_type("OrganizationCredential")
    };
    let header = JwsHeader::new(JwsAlgorithm::ES256)
        .with_typ("JWT")
        .with_kid(method.as_str());
    let own = Jwt::sign(&header, &credential(DID_WEB).to_jwt_claims().unwrap(), &signer)
        .await
        .unwrap();
    let other = Jwt::sign(
        &header,
        &credential("did:web:other.example").to_jwt_claims().unwrap(),
        &signer,
    )
    .await
    .unwrap();
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    let stranger = KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap();

    let presentation = |credentials: Vec<Jwt>| {
        credentials.into_iter().fold(
            LinkedPresentationBuilder::new(holder.clone()),
            LinkedPresentationBuilder::with_credential,
        )
    };
    let text = |jwt: Jwt| Value::String(jwt.as_str().to_string());
    vec![
        (
            "<presentation of the organisation>",
            text(presentation(vec![own.clone()]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation of a credential about another subject>",
            text(presentation(vec![other]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation without credentials>",
            text(presentation(vec![]).sign(&method, &signer).await.unwrap()),
        ),
        (
            "<presentation signed by a key not in the document>",
            text(presentation(vec![own]).sign(&method, &stranger).await.unwrap()),
        ),
    ]
}

/// The fixtures of the service scenarios, for `services`.
async fn service_fixtures(services: &IdentityServices) -> Fixtures {
    use agent_shared::config::config;

    let epoch = chrono::DateTime::UNIX_EPOCH;
    let year = chrono::TimeDelta::days(365);
    let (es256_key, eddsa_key) = {
        let secret_manager = &config().secret_manager;
        (
            secret_manager.issuer_es256_key_id.clone(),
            secret_manager.issuer_eddsa_key_id.clone(),
        )
    };
    let es256 = services.subject.get_public_key(es256_key).await.unwrap();
    let eddsa = services.subject.get_public_key(eddsa_key).await.unwrap();
    let mut fixtures = Fixtures::new()
        .value(
            "<unsigned credential for https://a.example expiring in 20 days>",
            unsigned_credential(
                ORIGINS[0],
                epoch + chrono::TimeDelta::days(20) - year,
                epoch + chrono::TimeDelta::days(20),
            ),
        )
        .value("<JWT without claims>", "eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl");
    for origin in ORIGINS {
        fixtures = fixtures
            .value(
                &format!("<unsigned credential for {origin}>"),
                unsigned_credential(origin, epoch, epoch + year),
            )
            .matcher(
                &format!("<credential for {origin} signed by the ES256 issuer key>"),
                signed_credential(origin, ES256_METHOD, es256.clone()),
            )
            .matcher(
                &format!("<credential for {origin} signed by the EdDSA issuer key>"),
                signed_credential(origin, EDDSA_METHOD, eddsa.clone()),
            );
    }
    for (placeholder, presentation) in presentations(services).await {
        fixtures = fixtures.value(placeholder, presentation);
    }
    fixtures
}

/// With the test services, whose secret manager holds the key of [`UNAVAILABLE_METHOD`] as unavailable.
#[tokio::test]
#[serial_test::serial]
async fn service_behaves_as_modelled() {
    use agent_secret_manager::subject::MethodKey;

    let model = model();
    let services = IdentityServices::default();
    services
        .subject
        .set_method_key(
            UNAVAILABLE_METHOD.parse().unwrap(),
            MethodKey::Unavailable("its key provider does not answer".to_string()),
        )
        .await;
    let fixtures = service_fixtures(&services).await;
    let adapter = CqrsAdapter::<Service>::new(&model, IDENTITY, SERVICE, services, service_command);

    run_features(&model, IDENTITY, SERVICE, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
}

/// The command `variant` of a connection, from the data of a scenario.
fn connection_command(variant: &str, data: Value) -> Result<ConnectionCommand, String> {
    use url::Url;

    command_of!(variant, data, ConnectionCommand {
        AddConnection { connection_id: String, url: Url },
        SyncConnection { connection_id: String },
        AcceptConnectionChanges { connection_id: String },
        RemoveConnection { connection_id: String },
    })
}

/// Against the fake issuers of [`fake_issuers`], with the test services, which may fetch from the local network.
#[tokio::test]
#[serial_test::serial]
async fn connection_behaves_as_modelled() {
    let model = model();
    let (_issuers, fixtures) = fake_issuers().await;
    let adapter = CqrsAdapter::<Connection>::new(
        &model,
        IDENTITY,
        CONNECTION,
        IdentityServices::default(),
        connection_command,
    );

    run_features(&model, IDENTITY, CONNECTION, &fixtures, &known_differences(), &adapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn profile_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Profile>::new(&model, IDENTITY, PROFILE, IdentityServices::default(), profile_command);

    run_features(
        &model,
        IDENTITY,
        PROFILE,
        &Fixtures::new(),
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// The scenarios on which this crate does not behave as the model, which describes `bc-identity`, says, with the
/// entry of `model/identity/BEHAVIOUR-CHANGES.md` that documents each and what this crate does instead.
fn known_differences() -> Vec<KnownDifference> {
    let as_in = |scenario: &'static str, of: &str| KnownDifference {
        unit: CONNECTION,
        scenario,
        entry: "I-B-3",
        outcome: Deviation::Events(then_events(CONNECTION, of)),
    };
    vec![
        KnownDifference::events(
            DOCUMENT,
            "create-document-again",
            "I-B-5",
            [(
                "created",
                json!({
                    "document_id": "document-1",
                    "did_method": "did:web",
                    "status": "SignAndValidate",
                    "document": {
                        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
                        "id": "did:web:my-domain.example.org",
                    },
                    "with_fixed_algorithm": null,
                }),
            )],
        ),
        KnownDifference::events(
            DOCUMENT,
            "update-status-of-unknown-document",
            "I-B-6",
            [("status-updated", json!({ "document_id": "", "status": "Disabled" }))],
        ),
        as_in("add-connection-again", "add-connection-of-linked-issuer"),
        as_in(
            "add-removed-connection-again",
            "add-connection-without-did-configuration",
        ),
        KnownDifference::not_expressible(
            CONNECTION,
            "accept-pending-changes-without-dids",
            "I-B-4",
            "`agent_identity` unwraps the pending DIDs and panics",
        ),
        KnownDifference::events(
            PROFILE,
            "create-profile-again",
            "I-B-1",
            [(
                "created",
                json!({
                    "profile_id": "PROFILE-001",
                    "display_name": "Example Organisation",
                    "description": "Issues diplomas.",
                    "logo": { "uri": "https://example.org/logo.png", "alt_text": "Logo" },
                    "country": "NL",
                    "source": "Provisioned",
                }),
            )],
        ),
        KnownDifference::events(
            PROFILE,
            "update-display-name-without-profile",
            "I-B-2",
            [(
                "display-name-updated",
                json!({ "display_name": "Other Organisation", "source": "Runtime" }),
            )],
        ),
    ]
}

/// The events the scenario `scenario` of `unit` expects.
fn then_events(unit: &str, scenario: &str) -> Vec<model_conformance::model::EventData> {
    let model = model();
    let found = model
        .features_of(IDENTITY, unit)
        .flat_map(|feature| &feature.scenarios)
        .find(|candidate| candidate.name == scenario)
        .unwrap_or_else(|| panic!("no scenario `{scenario}` of `{unit}`"));
    match &found.then {
        model_conformance::model::Then::Events(events) => events.clone(),
        other => panic!("scenario `{scenario}` expects no events: {other:?}"),
    }
}

/// The known differences are those `model/identity/BEHAVIOUR-CHANGES.md` names.
#[test]
fn known_differences_are_documented() {
    let path = Model::default_directory().join("identity/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap();
    assert_documented(
        &markdown,
        "model/identity/BEHAVIOUR-CHANGES.md",
        &model(),
        IDENTITY,
        &known_differences(),
    );
}

/// The views of one aggregate, by ID and of all, fed one event at a time through the queries the application
/// registers for them (`GenericQuery` for the view by ID, `ListAllQuery` for the view of all).
struct Views<A: Aggregate, V: View<A> + Clone, AV: View<A> + Clone> {
    names: Names,
    all_name: &'static str,
    one: Arc<MemViewRepository<V, A>>,
    all: Arc<MemViewRepository<AV, A>>,
    sequences: HashMap<String, usize>,
}

impl<A, V, AV> Views<A, V, AV>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    fn new(aggregate: &str, all_name: &'static str) -> Result<Self, String> {
        Ok(Self {
            names: model().names(IDENTITY, aggregate).map_err(|error| error.0)?,
            all_name,
            one: Arc::default(),
            all: Arc::default(),
            sequences: HashMap::new(),
        })
    }

    /// Feeds `event` as the next event of `aggregate_id`.
    async fn feed(&mut self, aggregate_id: &str, event: Message) -> Result<(), String> {
        let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = from_tagged(variant, event.data)
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = self.sequences.entry(aggregate_id.to_string()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.to_string(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        generic_query(Arc::clone(&self.one))
            .dispatch(aggregate_id, std::slice::from_ref(&envelope))
            .await;
        ListAllQuery::new(Arc::clone(&self.all), self.all_name)
            .dispatch(aggregate_id, &[envelope])
            .await;
        Ok(())
    }
}

/// The value of the string `field` of the data of `event`.
fn field(data: &Value, field: &str, event: &str) -> Result<String, String> {
    data[field]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("event `{event}` has no `{field}`"))
}

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

/// Answers the queries of the read models of this bounded context, on the views of this crate fed with the scenario's
/// events. The queries with a route are answered through the HTTP API of `agent_api_http`; an answer `404` is `null`.
///
/// The profile's events carry no ID; they are fed as events of `PROFILE-001`. The events of the other aggregates are
/// fed as events of the ID their data carry.
///
/// The API links this crate itself, not the build of it under test, so the views and events are those of
/// `::agent_identity`.
struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::agent_identity::connection::{
            aggregate::Connection,
            views::{all_connections::AllConnectionsView, ConnectionView},
        };
        use ::agent_identity::document::{
            aggregate::Document, key_source::NoKeys, keys, views::all_documents::AllDocumentsView,
        };
        use ::agent_identity::profile::aggregate::Profile;
        use ::agent_identity::service::{aggregate::Service, views::all_services::AllServicesView};

        let defaults = ::agent_identity::services::IdentityServices::default();
        let identity_services = Arc::new(::agent_identity::services::IdentityServices {
            subject: Arc::clone(&defaults.subject),
            public_url: defaults.public_url.clone(),
            linkage_clock: Arc::clone(&defaults.linkage_clock),
            cname_resolver: Arc::clone(&defaults.cname_resolver),
            client: defaults.client.clone(),
            allow_local_network_outbound: defaults.allow_local_network_outbound,
            linked_verifiable_presentations: Arc::new(HolderPresentations),
        });
        let mut state = ::agent_identity::identity_state(
            &agent_store::in_memory::InMemory,
            identity_services,
            &Default::default(),
        )
        .await;
        let mut profiles = Views::<Profile, Profile, Profile>::new(PROFILE, "all_profiles")?;
        let mut documents = Views::<Document, Document, AllDocumentsView>::new(DOCUMENT, "all_documents")?;
        let mut services = Views::<Service, Service, AllServicesView>::new(SERVICE, "all_services")?;
        let mut connections =
            Views::<Connection, ConnectionView, AllConnectionsView>::new(CONNECTION, "all_connections")?;

        for ScopedMessage { aggregate, event, .. } in given {
            match aggregate.as_deref() {
                Some(PROFILE) => profiles.feed(PROFILE_ID, event).await?,
                Some(DOCUMENT) => {
                    let document_id = field(&event.data, "document_id", &event.name)?;
                    documents.feed(&document_id, event).await?;
                }
                Some(CONNECTION) => {
                    let connection_id = field(&event.data, "connection_id", &event.name)?;
                    connections.feed(&connection_id, event).await?;
                }
                Some(SERVICE) => {
                    let service_id = field(&event.data, "service_id", &event.name)?;
                    services.feed(&service_id, event).await?;
                }
                other => {
                    return Err(format!(
                        "event `{}` of `{other:?}` is no event of this context",
                        event.name
                    ))
                }
            }
        }
        state.query.profile = profiles.one;
        state.query.document = documents.one;
        state.query.all_documents = documents.all;
        state.query.connection = connections.one;
        state.query.all_connections = connections.all;
        state.query.service = services.one;
        state.query.all_services = services.all;
        let state = Arc::new(state);

        let router = || agent_api_http::v0::identity::router(Arc::clone(&state));
        match query.name.as_str() {
            "get-profile" => get(router(), "/v0/profile").await,
            "get-all-documents" => {
                let filter = match query.data.get("did_method").and_then(Value::as_str) {
                    Some(did_method) => format!("?did_method={did_method}"),
                    None => String::new(),
                };
                get(router(), &format!("/v0/documents{filter}")).await
            }
            "get-document-by-id" => {
                let document_id = parameter(&query, "document_id")?;
                get(router(), &format!("/v0/documents/{document_id}")).await
            }
            "get-did-web-document" => {
                get(
                    agent_api_http::v0::identity::well_known_router(Arc::clone(&state)),
                    "/.well-known/did.json",
                )
                .await
            }
            "get-signing-keys" => {
                keys::load_signing_keys(&state, &NoKeys)
                    .await
                    .map_err(|error| error.to_string())?;
                let router = agent_api_http::v0::identity::document_keys_router((Arc::clone(&state), Arc::new(NoKeys)));
                get(router, "/v0/get-signing-keys").await
            }
            "get-verification-method-of-key" => {
                let method = keys::verification_method_of_key(&state, &parameter(&query, "key_id")?)
                    .await
                    .map_err(|error| error.to_string())?;
                serde_json::to_value(method).map_err(|error| error.to_string())
            }
            "get-all-connections" => {
                let mut filters = url::form_urlencoded::Serializer::new(String::new());
                for name in ["url", "did"] {
                    if let Some(value) = query.data.get(name).and_then(Value::as_str) {
                        filters.append_pair(name, value);
                    }
                }
                get(router(), &format!("/v0/connections?{}", filters.finish())).await
            }
            "get-connection-by-id" => {
                let connection_id = parameter(&query, "connection_id")?;
                get(router(), &format!("/v0/connections/{connection_id}")).await
            }
            "list-identity-services" => get(router(), "/v0/services").await,
            "get-identity-service" => {
                let service_id = parameter(&query, "service_id")?;
                get(router(), &format!("/v0/services/{service_id}")).await
            }
            "get-did-configuration" => {
                get(
                    agent_api_http::v0::identity::well_known_router(Arc::clone(&state)),
                    "/.well-known/did-configuration.json",
                )
                .await
            }
            "get-linked-verifiable-presentation" => {
                let presentation_id = parameter(&query, "presentation_id")?;
                get(router(), &format!("/linked-verifiable-presentations/{presentation_id}")).await
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The signed presentation the holder of the read-model scenarios has for `presentation-1` and `presentation-3`.
const HOLDER_PRESENTATION: &str = "eyJhbGciOiJFUzI1NiJ9.eyJ2cCI6e319.c2lnbmF0dXJl";

/// The holder of the read-model scenarios: it has [`HOLDER_PRESENTATION`] for `presentation-1` and `presentation-3`,
/// and nothing else.
struct HolderPresentations;

#[async_trait::async_trait]
impl ::agent_identity::services::LinkedVerifiablePresentationSource for HolderPresentations {
    async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<identity_kit::vc::Jwt>> {
        Ok(
            matches!(presentation_id, "presentation-1" | "presentation-3")
                .then(|| HOLDER_PRESENTATION.parse().unwrap()),
        )
    }
}

/// The answer of `router` to `GET path`: the JSON of the body, or the body as a string for `application/jwt`; `404`
/// is `null`.
async fn get(router: axum::Router, path: &str) -> Result<Value, String> {
    let response = router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .map_err(|error| error.to_string())?,
        )
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let jwt = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|content_type| content_type == "application/jwt");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK if jwt => Ok(Value::String(String::from_utf8_lossy(&body).into_owned())),
        StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        StatusCode::NOT_FOUND => Ok(Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(&model(), IDENTITY, read_model, fixtures, &[], &HttpAdapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn profiles_answer_as_modelled() {
    read_model_answers_as_modelled("profiles", &Fixtures::new()).await;
}

#[tokio::test]
async fn connections_answer_as_modelled() {
    read_model_answers_as_modelled("connections", &Fixtures::new()).await;
}

#[tokio::test]
async fn services_answer_as_modelled() {
    let epoch = chrono::DateTime::UNIX_EPOCH;
    let year = chrono::TimeDelta::days(365);
    let mut fixtures = Fixtures::new().value("<signed presentation of presentation-1>", HOLDER_PRESENTATION);
    for origin in ORIGINS {
        fixtures = fixtures.value(
            &format!("<unsigned credential for {origin}>"),
            unsigned_credential(origin, epoch, epoch + year),
        );
    }
    read_model_answers_as_modelled("services", &fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn documents_answer_as_modelled() {
    read_model_answers_as_modelled("documents", &Fixtures::new()).await;
}
