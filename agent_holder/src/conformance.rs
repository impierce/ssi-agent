//! Checks the aggregates of this crate against the model of the `holder` bounded context under `model/holder`:
//! their command and event names (layer 1) and the scenarios of their features (layer 2), run with the `cqrs-es`
//! test framework.

use crate::credential::{aggregate::Credential, command::CredentialCommand, event::CredentialEvent};
use crate::offer::{aggregate::Offer, command::OfferCommand, event::OfferEvent};
use crate::presentation::{aggregate::Presentation, command::PresentationCommand, event::PresentationEvent};
use crate::services::HolderServices;
use agent_secret_manager::service::Service as _;
use agent_secret_manager::subject::Subject;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cqrs_es::{test::TestFramework, Aggregate, DomainEvent as _};
use model_conformance::model::Names;
use model_conformance::scenario::{error_variant, tag, untag};
use model_conformance::{
    assert_inventory, run_features, Fixtures, Inventory, Message, Model, Outcome, ScenarioAdapter, Skip,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::any::type_name;
use std::fmt::Debug;
use strum::VariantNames as _;

const HOLDER: &str = "holder";

/// The aggregates of the `holder` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 3] = ["received-offer", "holder-credential", "presentation"];

/// Scenarios of the `holder` features the tests do not run: aggregate, scenario and the reason.
const SKIPPED: &[(&str, &str, &str)] = &[];

fn skipped(aggregate: &str) -> Vec<Skip<'static>> {
    SKIPPED
        .iter()
        .filter(|(skipped_aggregate, _, _)| *skipped_aggregate == aggregate)
        .map(|(_, scenario, reason)| (*scenario, *reason))
        .collect()
}

fn model() -> Model {
    Model::load().unwrap()
}

/// Runs scenarios against an aggregate with the `cqrs-es` test framework. Events are read from and written as their
/// externally tagged serialization, `{"Variant": data}`; commands, which deserialize untagged, are built by
/// `command`, by variant.
struct CqrsAdapter<A: Aggregate> {
    names: Names,
    services: A::Services,
    command: fn(&str, Value) -> Result<A::Command, String>,
}

impl<A: Aggregate> CqrsAdapter<A> {
    fn new(
        model: &Model,
        aggregate: &str,
        services: A::Services,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self {
        Self {
            names: model.names(HOLDER, aggregate).unwrap(),
            services,
            command,
        }
    }
}

impl<A> ScenarioAdapter for CqrsAdapter<A>
where
    A: Aggregate,
    A::Event: Serialize + DeserializeOwned,
    A::Error: Debug,
    A::Services: Clone,
{
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|event| {
                let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
                serde_json::from_value(tag(variant, event.data))
                    .map_err(|error| format!("event `{}` does not deserialize as `{variant}`: {error}", event.name))
            })
            .collect::<Result<Vec<A::Event>, String>>()?;
        let variant = self.names.command_variant(&when.name).map_err(|error| error.0)?;
        let command = (self.command)(variant, when.data)
            .map_err(|error| format!("command `{}` does not deserialize as `{variant}`: {error}", when.name))?;

        let result = TestFramework::<A>::with(self.services.clone())
            .given(given)
            .when_async(command)
            .await
            .inspect_result();

        match result {
            Ok(events) => events
                .into_iter()
                .map(|event| {
                    let event_type = event.event_type();
                    let (variant, data) = untag(serde_json::to_value(&event).map_err(|error| error.to_string())?)?;
                    if variant != event_type {
                        return Err(format!(
                            "event `{variant}` is persisted with the `event_type` `{event_type}`"
                        ));
                    }
                    let name = self.names.event_name(&variant).map_err(|error| error.0)?;
                    Ok(Message {
                        name: name.to_string(),
                        data,
                    })
                })
                .collect::<Result<_, _>>()
                .map(Outcome::Events),
            Err(error) => Ok(Outcome::Rejected {
                error: error_variant(&error),
            }),
        }
    }
}

fn from<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| error.to_string())
}

fn offer_command(variant: &str, data: Value) -> Result<OfferCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receive {
        received_offer_id: String,
        credential_offer: oid4vci::credential_offer::CredentialOffer,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ById {
        received_offer_id: String,
    }

    Ok(match variant {
        "ReceiveCredentialOffer" => {
            let Receive {
                received_offer_id,
                credential_offer,
            } = from(data)?;
            OfferCommand::ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            }
        }
        "AcceptCredentialOffer" => OfferCommand::AcceptCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "SendCredentialRequest" => OfferCommand::SendCredentialRequest {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "RejectCredentialOffer" => OfferCommand::RejectCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        other => return Err(format!("no command `{other}`")),
    })
}

fn credential_command(variant: &str, data: Value) -> Result<CredentialCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Add {
        holder_credential_id: String,
        received_offer_id: Option<String>,
        credential: crate::credential::signed::SignedCredential,
    }

    match variant {
        "AddCredential" => {
            let Add {
                holder_credential_id,
                received_offer_id,
                credential,
            } = from(data)?;
            Ok(CredentialCommand::AddCredential {
                holder_credential_id,
                received_offer_id,
                credential,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}

fn presentation_command(variant: &str, data: Value) -> Result<PresentationCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Create {
        presentation_id: String,
        signed_credentials: Vec<crate::credential::signed::SignedCredential>,
    }

    match variant {
        "CreatePresentation" => {
            let Create {
                presentation_id,
                signed_credentials,
            } = from(data)?;
            Ok(PresentationCommand::CreatePresentation {
                presentation_id,
                signed_credentials,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}

const ALGORITHM: jsonwebtoken::Algorithm = jsonwebtoken::Algorithm::EdDSA;

/// A JWT of `claims` with the header `typ`, signed by the `did:key` of `holder`.
async fn sign_jwt(holder: &Subject, typ: &str, claims: &Value) -> String {
    use oid4vc_core::Sign as _;

    let header = jsonwebtoken::Header {
        typ: Some(typ.to_string()),
        kid: holder.key_id("did:key", ALGORITHM).await,
        ..jsonwebtoken::Header::new(ALGORITHM)
    };
    let message = [
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap()),
    ]
    .join(".");
    let signature = holder.sign(&message, "did:key", ALGORITHM).await.unwrap();
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// A credential JWT issued by the `did:key` of `holder`, whose `vc` claim is the credential the scenarios expect as
/// `data.raw`, with `status` as its status claim if given.
async fn credential_jwt(holder: &Subject, status: Option<Value>) -> String {
    use oid4vc_core::Subject as _;

    let did = holder.identifier("did:key", ALGORITHM).await.unwrap();
    let mut claims = json!({
        "iss": did,
        "sub": did,
        "nbf": 1_704_067_200,
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
        },
    });
    if let Some(status) = status {
        claims["status"] = status;
    }
    sign_jwt(holder, "JWT", &claims).await
}

/// The claims and header of a JWT, unverified.
fn decode_jwt(value: &Value) -> Result<(Value, Value), String> {
    let jwt = value.as_str().ok_or("not a string")?;
    let parts: Vec<&str> = jwt.split('.').collect();
    let [header, claims, _signature] = parts.as_slice() else {
        return Err("not a JWT".to_string());
    };
    let decode = |part: &str| -> Result<Value, String> {
        let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|error| error.to_string())?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    };
    Ok((decode(header)?, decode(claims)?))
}

fn expect(what: &str, actual: &Value, expected: &Value) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{what} is {actual}, not {expected}"))
    }
}

#[test]
fn every_holder_aggregate_and_feature_is_tested() {
    let model = model();

    let mut aggregates: Vec<&str> = model
        .aggregates_of(HOLDER)
        .map(|aggregate| aggregate.name.as_str())
        .collect();
    aggregates.sort_unstable();
    let mut tested = AGGREGATES.to_vec();
    tested.sort_unstable();
    assert_eq!(
        aggregates, tested,
        "the aggregates of `holder` in the model are not those tested here"
    );

    for (aggregate, scenario, _) in SKIPPED {
        assert!(
            AGGREGATES.contains(aggregate),
            "scenario `{scenario}` is skipped for `{aggregate}`, which is not a `holder` aggregate"
        );
    }

    for feature in model.features_in(HOLDER) {
        let aggregate = feature.scope.aggregate.as_deref().unwrap_or_default();
        assert!(
            AGGREGATES.contains(&aggregate),
            "feature `{}` ({}) is about `{aggregate}`, whose scenarios no test runs",
            feature.name,
            feature.source
        );
    }
}

#[test]
fn received_offer_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "received-offer",
            aggregate_type: Offer::TYPE,
            aggregate_rust_type: type_name::<Offer>(),
            command_enum: type_name::<OfferCommand>(),
            command_variants: OfferCommand::VARIANTS,
            event_enum: type_name::<OfferEvent>(),
            event_variants: OfferEvent::VARIANTS,
        },
    );
}

#[test]
fn holder_credential_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "holder-credential",
            aggregate_type: Credential::TYPE,
            aggregate_rust_type: type_name::<Credential>(),
            command_enum: type_name::<CredentialCommand>(),
            command_variants: CredentialCommand::VARIANTS,
            event_enum: type_name::<CredentialEvent>(),
            event_variants: CredentialEvent::VARIANTS,
        },
    );
}

#[test]
fn presentation_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: HOLDER,
            aggregate: "presentation",
            aggregate_type: Presentation::TYPE,
            aggregate_rust_type: type_name::<Presentation>(),
            command_enum: type_name::<PresentationCommand>(),
            command_variants: PresentationCommand::VARIANTS,
            event_enum: type_name::<PresentationEvent>(),
            event_variants: PresentationEvent::VARIANTS,
        },
    );
}

/// The issuer is a local server: its metadata lists the credential configurations `badge` and `diploma`, its
/// authorization server answers every token request with the access token `token-1`, and its credential endpoint
/// every credential request with `<credential JWT>`.
#[tokio::test]
#[serial_test::serial]
async fn received_offer_behaves_as_modelled() {
    let model = model();
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let credential_configuration = json!({
        "format": "jwt_vc_json",
        "credential_definition": { "type": ["VerifiableCredential"] },
    });
    let issuer_url = crate::offer::aggregate::tests::serve_fake_issuer(
        json!({ "badge": credential_configuration, "diploma": credential_configuration }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;

    let fixtures = Fixtures::new()
        .value("<credential issuer URL>", issuer_url.as_str().trim_end_matches('/'))
        .value("<credential JWT>", credential)
        .value(
            "<generated holder credential ID>",
            crate::offer::aggregate::test_utils::holder_credential_id(),
        );
    let adapter = CqrsAdapter::<Offer>::new(&model, "received-offer", services, offer_command);

    run_features(
        &model,
        HOLDER,
        "received-offer",
        &fixtures,
        &skipped("received-offer"),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// A local server serves a status list token, signed by the holder, in which the index of
/// `<credential JWT with a status claim>` is `INVALID`.
#[tokio::test]
#[serial_test::serial]
async fn holder_credential_behaves_as_modelled() {
    use crate::credential::signed::{issue_vc_sd_jwt, with_forged_signature, SD_JWT};
    use identity_kit::status_list::{StatusList, StatusListToken, StatusType};

    const REVOKED_INDEX: u64 = 7;

    let model = model();
    let services = HolderServices::default().await;
    let holder = &services.holder;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_list_uri = format!("http://{}/status_list", listener.local_addr().unwrap());
    let mut status_list = StatusList::new(1, 16).unwrap();
    status_list.set(REVOKED_INDEX, StatusType::INVALID).unwrap();
    let status_list_token = sign_jwt(
        holder,
        StatusListToken::TYP,
        &serde_json::to_value(StatusListToken::new(&status_list_uri, chrono::Utc::now(), status_list)).unwrap(),
    )
    .await;
    let router = axum::Router::new().route(
        "/status_list",
        axum::routing::get(move || async move {
            (
                [(axum::http::header::CONTENT_TYPE, StatusListToken::MEDIA_TYPE)],
                status_list_token,
            )
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let revoked = credential_jwt(
        holder,
        Some(json!({ "status_list": { "idx": REVOKED_INDEX, "uri": status_list_uri } })),
    )
    .await;
    let valid_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() + chrono::Days::new(1)).await;
    let expired_vc_sd_jwt = issue_vc_sd_jwt(holder, chrono::Utc::now() - chrono::Days::new(1)).await;

    let fixtures = Fixtures::new()
        .value("<credential JWT>", credential_jwt(holder, None).await)
        .value("<dc+sd-jwt credential>", SD_JWT)
        .value(
            "<vc+sd-jwt credential with a forged issuer signature>",
            with_forged_signature(&valid_vc_sd_jwt).to_string(),
        )
        .value("<expired vc+sd-jwt credential>", expired_vc_sd_jwt.to_string())
        .value("<credential JWT with a status claim>", revoked);
    let adapter = CqrsAdapter::<Credential>::new(&model, "holder-credential", services.clone(), credential_command);

    run_features(
        &model,
        HOLDER,
        "holder-credential",
        &fixtures,
        &skipped("holder-credential"),
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
#[serial_test::serial]
async fn presentation_behaves_as_modelled() {
    use crate::credential::signed::issue_vc_sd_jwt;
    use identity_kit::vc::{validation::decode_presentation_v2, EnvelopedVc, Jwt, PresentationV2};
    use oid4vc_core::{Sign as _, Subject as _};

    let model = model();
    let services = HolderServices::default().await;
    let holder = services.holder.identifier("did:key", ALGORITHM).await.unwrap();
    let kid = services.holder.key_id("did:key", ALGORITHM).await.unwrap();
    let credential = credential_jwt(&services.holder, None).await;
    let sd_jwt = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() + chrono::Days::new(1)).await;

    let vcdm_1_1 = {
        let (holder, kid, credential) = (holder.clone(), kid.clone(), credential.clone());
        move |value: &Value| {
            let (header, claims) = decode_jwt(value)?;
            expect("`typ`", &header["typ"], &json!("JWT"))?;
            expect("`kid`", &header["kid"], &json!(kid))?;
            expect("`iss`", &claims["iss"], &json!(holder))?;
            expect("`vp.type`", &claims["vp"]["type"], &json!("VerifiablePresentation"))?;
            expect(
                "`vp.verifiableCredential`",
                &claims["vp"]["verifiableCredential"],
                &json!([credential]),
            )?;
            claims["nbf"].as_i64().map(|_| ()).ok_or_else(|| "no `nbf`".to_string())
        }
    };
    let vcdm_2_0 = {
        let (holder, kid, sd_jwt) = (holder.clone(), kid.clone(), sd_jwt.clone());
        move |value: &Value| {
            let (header, _) = decode_jwt(value)?;
            expect("`kid`", &header["kid"], &json!(kid))?;
            let jwt: Jwt = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
            let decoded = decode_presentation_v2(&jwt).map_err(|error| error.to_string())?;
            expect("`typ`", &json!(decoded.header.typ), &json!(PresentationV2::JWT_TYP))?;
            expect("`iss`", &json!(decoded.claims.iss), &json!(holder))?;
            expect(
                "the holder",
                &json!(decoded.holder().map(|holder| holder.as_str())),
                &json!(holder),
            )?;
            if decoded.presentation.verifiable_credential != vec![EnvelopedVc::from_sd_jwt(&sd_jwt)] {
                return Err("does not envelop exactly the `vc+sd-jwt` credential".to_string());
            }
            Ok(())
        }
    };

    let fixtures = Fixtures::new()
        .value("<credential JWT>", credential)
        .value("<vc+sd-jwt credential>", sd_jwt.to_string())
        .matcher("<VCDM 1.1 presentation JWT of the credential JWT>", vcdm_1_1)
        .matcher(
            "<VCDM 2.0 presentation JWT enveloping the vc+sd-jwt credential>",
            vcdm_2_0,
        );
    let adapter = CqrsAdapter::<Presentation>::new(&model, "presentation", services, presentation_command);

    run_features(
        &model,
        HOLDER,
        "presentation",
        &fixtures,
        &skipped("presentation"),
        &adapter,
    )
    .await
    .assert_conforms();
}
