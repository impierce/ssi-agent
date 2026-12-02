//! How templates and catalogs follow an authorization checker that hides resources and reports the caller's access.

use crate::v0::library::router;
use crate::API_VERSION;
use agent_library::{library_state, state::LibraryState};
use agent_store::in_memory::InMemory;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::StatusCode,
    Router,
};
use serde_json::{json, Value};
use shared_kernel::{
    async_trait,
    authorization::{
        AuthorizationChecker, AuthorizationError, AuthorizationRequest, Caller, CallerAccess, FilteredRead,
        ReadDecision, ReadRequest,
    },
};
use std::sync::Arc;
use tower::ServiceExt;

const HIDDEN_ID: &str = "hidden-template";

/// Allows every operation, hides [`HIDDEN_ID`] and reports `caller_access` for every other resource.
struct HidingChecker {
    caller_access: Option<CallerAccess>,
}

impl HidingChecker {
    fn decide(&self, read: ReadRequest<'_>) -> ReadDecision {
        if read.resource_id == HIDDEN_ID {
            ReadDecision::Hidden
        } else {
            ReadDecision::Allowed(self.caller_access.clone())
        }
    }
}

#[async_trait]
impl AuthorizationChecker for HidingChecker {
    async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        Ok(())
    }

    async fn authorize_read(
        &self,
        _caller: &Caller,
        read: ReadRequest<'_>,
    ) -> Result<ReadDecision, AuthorizationError> {
        Ok(self.decide(read))
    }

    async fn filter_reads(&self, _caller: &Caller, reads: &mut [FilteredRead<'_>]) -> Result<(), AuthorizationError> {
        for read in reads {
            read.decision = self.decide(read.read);
        }
        Ok(())
    }
}

/// A library holding the templates `visible-template` and [`HIDDEN_ID`], and the catalog `catalog` listing both.
async fn library() -> LibraryState {
    let state = library_state(&InMemory, &Default::default(), vec![]).await;
    let app = router(Arc::new(state.clone()));
    for template_id in ["visible-template", HIDDEN_ID] {
        create_template(&state, template_id).await;
    }
    let (status, catalog) = send(
        &app,
        "POST",
        "/create-new-catalog",
        json!({ "display": { "name": "Catalog", "description": "" } }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let catalog_id = catalog["id"].as_str().unwrap();
    let (status, _) = send(
        &app,
        "POST",
        "/add-templates-to-catalog",
        json!({ "catalogId": catalog_id, "templateIds": ["visible-template", HIDDEN_ID] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    state
}

async fn create_template(state: &LibraryState, template_id: &str) {
    use agent_library::template::{
        aggregate::{DataModel, Expiration, HolderType, Status, Visibility},
        command::TemplateCommand,
    };

    crate::handlers::public_command_handler(
        template_id,
        &state.command.template,
        TemplateCommand::CreateNewTemplate {
            template_id: template_id.to_string(),
            source_template_id: None,
            title: template_id.to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Some(Expiration::Never),
            signing_algorithm: None,
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: agent_shared::config::Authorization::default(),
            origin: None,
        },
    )
    .await
    .unwrap();
}

fn with_checker(mut state: LibraryState, checker: impl AuthorizationChecker + 'static) -> Router {
    state.authorization_checker = Arc::new(checker);
    router(Arc::new(state))
}

async fn send(app: &Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(format!("{API_VERSION}{path}"))
        .header("content-type", "application/json")
        .body(if method == "GET" {
            Body::empty()
        } else {
            Body::from(body.to_string())
        })
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn catalog_id(app: &Router) -> String {
    let (_, catalogs) = send(app, "GET", "/get-all-catalogs", Value::Null).await;
    catalogs[0]["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn responses_carry_caller_access_when_the_extension_provides_it() {
    let caller_access = CallerAccess {
        attributes: vec!["templates.read".to_string()],
    };
    let app = with_checker(
        library().await,
        HidingChecker {
            caller_access: Some(caller_access),
        },
    );

    let (_, template) = send(&app, "GET", "/get-template-by-id/visible-template", Value::Null).await;

    assert_eq!(template["callerAccess"], json!({ "attributes": ["templates.read"] }));
}

#[tokio::test]
async fn a_catalog_write_answers_with_the_catalog_as_the_caller_sees_it() {
    let app = with_checker(library().await, HidingChecker { caller_access: None });
    let catalog_id = catalog_id(&app).await;

    let (_, catalog) = send(
        &app,
        "POST",
        "/remove-templates-from-catalog",
        json!({ "catalogId": catalog_id, "templateIds": [] }),
    )
    .await;

    assert_eq!(catalog["template_ids"], json!(["visible-template"]));
}
