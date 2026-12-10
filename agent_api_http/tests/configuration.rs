//! The route of the configuration. A test binary of its own, since its test provisions the configuration of the
//! process through the environment.

use agent_api_http::v0::configuration::configuration;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    routing::get,
    Router,
};
use http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn urls_in_the_configuration_are_served_without_credentials() {
    // Set before the configuration is read for the first time, which loads it.
    std::env::set_var(
        "UNICORE__EVENTSOURCINGDB__URL",
        "http://url-user:url-password@localhost:3000/?key=query-value",
    );
    let app = Router::new().route("/configuration", get(configuration));

    for uri in ["/configuration", "/configuration?provisioned=true"] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();

        for credential in ["url-user", "url-password", "query-value"] {
            assert!(!text.contains(credential), "`{credential}` in the answer of {uri}");
        }
        let configuration: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            configuration["eventsourcingdb"]["url"],
            json!("http://REDACTED:REDACTED@localhost:3000/?key=REDACTED"),
            "{uri}"
        );
    }
}
