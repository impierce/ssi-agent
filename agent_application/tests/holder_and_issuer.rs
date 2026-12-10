//! The holder of a started UniCore against the issuer of the same UniCore, over HTTP: the application listens on a
//! local port, which is its public URL, and its holder asks the issuer for the offer, the metadata, a token, a nonce
//! and the credential as any wallet does. Each file in `tests/` runs in its own process, so the configuration this
//! test changes is that of this test binary only.

use agent_application::{router, state_with_holder_services};
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::config::{config_mut, EventSourcingDbConfig};
use bc_holder::services::HolderServices;
use bc_holder::test_database::Database;
use reqwest::{Client, StatusCode, Url};
use serde_json::{json, Value};
use std::sync::Arc;

async fn get(client: &Client, url: Url) -> (StatusCode, Value) {
    let response = client.get(url).send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn post(client: &Client, url: Url, body: Value) -> (StatusCode, reqwest::header::HeaderMap, String) {
    let response = client.post(url).json(&body).send().await.unwrap();
    (
        response.status(),
        response.headers().clone(),
        response.text().await.unwrap(),
    )
}

#[tokio::test]
async fn the_holder_accepts_the_offers_of_the_issuer_of_the_same_application() {
    let database = Database::start().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_url: Url = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
    {
        let mut config = config_mut();
        config.eventsourcingdb = Some(EventSourcingDbConfig {
            url: database.url().clone(),
            api_token: database.api_token().to_string(),
            source: None,
            start_timeout_ms: None,
        });
        config.public_url = public_url.clone();
        config.token_endpoint = public_url.join("auth/token").unwrap();
        config.credential_endpoint = public_url.join("openid4vci/credential").unwrap();
        config.credential_offer_uri = public_url.join("openid4vci/credential-offer/").unwrap();
        config.ietf_oauth_token_status_list_uri = public_url.join("ietf-oauth-token-status-list").unwrap();
    }

    // The wallet of these holder services reaches 127.0.0.1 over plain `http`.
    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    state.mark_ready();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = Client::new();
    let url = |path: &str| public_url.join(path).unwrap();

    // A template of the default data model, whose credentials are `vc+sd-jwt`, and one of the data model 1.1, whose
    // credentials are `jwt_vc_json`.
    let mut template_ids = Vec::new();
    for data_model in [None, Some("w3c_vc_data_model_v1-1")] {
        let mut template = json!({
            "title": "Membership",
            "display": { "name": "Membership" },
            "holderType": "individual",
            "status": "published",
            "visibility": "private",
            "type": ["VerifiableCredential"],
            "schema": {
                "type": "object",
                "properties": { "first_name": { "type": "string" } },
                "required": ["first_name"]
            },
            "holderAuthorization": { "pre_authorized": true }
        });
        if let Some(data_model) = data_model {
            template["dataModel"] = json!(data_model);
        }
        let (status, _, template) = post(&client, url("v0/create-new-template"), template).await;
        assert_eq!(status, StatusCode::CREATED, "{template}");
        let template: Value = serde_json::from_str(&template).unwrap();
        template_ids.push(template["id"].as_str().unwrap().to_string());
    }
    let [sd_jwt_template_id, jwt_template_id] = template_ids.as_slice() else {
        unreachable!()
    };

    for (offer_id, template_id, format, by_value, parameter) in [
        (
            "vc-sd-jwt-by-value",
            sd_jwt_template_id,
            "vc+sd-jwt",
            true,
            "credential_offer=",
        ),
        (
            "vc-sd-jwt-by-reference",
            sd_jwt_template_id,
            "vc+sd-jwt",
            false,
            "credential_offer_uri=",
        ),
        (
            "jwt-vc-json-by-value",
            jwt_template_id,
            "jwt_vc_json",
            true,
            "credential_offer=",
        ),
        (
            "jwt-vc-json-by-reference",
            jwt_template_id,
            "jwt_vc_json",
            false,
            "credential_offer_uri=",
        ),
    ] {
        // The issuer creates a credential and its offer.
        config_mut().credential_offer_by_value_enabled = by_value;
        let (status, headers, body) = post(
            &client,
            url("v0/credentials"),
            json!({
                "templateId": template_id,
                "offerId": offer_id,
                "credential": { "credentialSubject": { "first_name": "Ferris" } }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{offer_id}: {body}");
        let credential_path = headers["location"]
            .to_str()
            .unwrap()
            .trim_start_matches('/')
            .to_string();
        let credential_id = credential_path.rsplit('/').next().unwrap();
        let (status, _, credential_offer) = post(
            &client,
            url("v0/offers"),
            json!({ "offerId": offer_id, "templateIds": [template_id] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{offer_id}: {credential_offer}");
        let (_, query) = credential_offer.split_once('?').unwrap();
        assert!(query.starts_with(parameter), "{offer_id}");

        // The holder receives the offer on its public endpoint, and reads the issuer's metadata.
        let mut credential_offer_endpoint = url("credential_offer");
        credential_offer_endpoint.set_query(Some(query));
        let (status, body) = get(&client, credential_offer_endpoint).await;
        assert_eq!(status, StatusCode::OK, "{offer_id}: {body}");
        let (status, received_offers) = get(&client, url("v0/holder/offers")).await;
        assert_eq!(status, StatusCode::OK);
        let pending: Vec<&Value> = received_offers
            .as_array()
            .unwrap()
            .iter()
            .filter(|offer| offer["status"] == "Pending")
            .collect();
        assert_eq!(pending.len(), 1, "{offer_id}: {received_offers}");
        let received_offer_id = pending[0]["id"].as_str().unwrap();
        assert_eq!(
            pending[0]["credential_offer"]["credential_issuer"],
            public_url.as_str(),
            "{offer_id}"
        );
        assert_eq!(
            pending[0]["credential_configurations"][template_id]["format"], format,
            "{offer_id}"
        );

        // It accepts the offer: a token, a nonce and the credential from the issuer.
        let (status, _, accepted) = post(
            &client,
            url(&format!("v0/holder/offers/{received_offer_id}/accept")),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{offer_id}: {accepted}");
        let accepted: Value = serde_json::from_str(&accepted).unwrap();
        assert_eq!(accepted["status"], "CredentialsReceived", "{offer_id}");
        let holder_credential_id = accepted["credentials"][0]["holder_credential_id"].as_str().unwrap();

        // The holder holds the credential the issuer signed, about the holder and with the claims of the issuer.
        let (status, issued) = get(&client, url(&credential_path)).await;
        assert_eq!(status, StatusCode::OK, "{offer_id}");
        assert_eq!(issued["status"], "Issued", "{offer_id}");
        let (status, offer) = get(&client, url(&format!("v0/offers/{offer_id}"))).await;
        assert_eq!(status, StatusCode::OK, "{offer_id}");
        assert_eq!(offer["credential_ids"], json!([credential_id]), "{offer_id}");
        let (status, held) = get(&client, url(&format!("v0/holder/credentials/{holder_credential_id}"))).await;
        assert_eq!(status, StatusCode::OK, "{offer_id}");
        assert_eq!(held["received_offer_id"], received_offer_id, "{offer_id}");
        assert!(held["signed"].is_string(), "{offer_id}");
        assert_eq!(held["signed"], issued["signed"], "{offer_id}");
        let subject = &held["data"]["raw"]["credentialSubject"];
        assert_eq!(subject["first_name"], "Ferris", "{offer_id}");
        assert!(subject["id"].is_string(), "{offer_id}");
        assert_eq!(subject["id"], offer["subject_id"], "{offer_id}");
        let (status, credentials) = get(&client, url("v0/holder/credentials")).await;
        assert_eq!(status, StatusCode::OK, "{offer_id}");
        assert!(
            credentials
                .as_array()
                .unwrap()
                .iter()
                .any(|credential| credential["id"] == holder_credential_id),
            "{offer_id}: {credentials}"
        );
    }
}
