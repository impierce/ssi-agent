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
        AuthorizationChecker, AuthorizationError, AuthorizationRequest, Caller, CallerAccess, ReadDecision, ReadRequest,
    },
};
use std::sync::Arc;
use tower::ServiceExt;

const HIDDEN_ID: &str = "hidden-template";
const MISSING_ID: &str = "missing-template";

/// Allows every operation, hides [`HIDDEN_ID`] and reports `caller_access` for every other resource.
struct HidingChecker {
    caller_access: Option<CallerAccess>,
}

#[async_trait]
impl AuthorizationChecker for HidingChecker {
    async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        Ok(())
    }

    async fn authorize_reads(
        &self,
        _caller: &Caller,
        reads: &[ReadRequest<'_>],
    ) -> Result<Vec<ReadDecision>, AuthorizationError> {
        Ok(reads
            .iter()
            .map(|read| {
                if read.resource_id == HIDDEN_ID {
                    ReadDecision::Hidden
                } else {
                    ReadDecision::Allowed(self.caller_access.clone())
                }
            })
            .collect())
    }
}

/// Denies every operation.
struct DenyingChecker;

#[async_trait]
impl AuthorizationChecker for DenyingChecker {
    async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        Err(AuthorizationError::Forbidden)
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
async fn without_an_extension_template_and_catalog_behaviour_is_unchanged() {
    let app = router(Arc::new(library().await));

    let (_, templates) = send(&app, "GET", "/list-all-templates", Value::Null).await;

    let mut listed: Vec<(String, bool)> = templates
        .as_array()
        .unwrap()
        .iter()
        .map(|template| {
            (
                template["id"].as_str().unwrap().to_string(),
                template.get("callerAccess").is_some(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        vec![(HIDDEN_ID.to_string(), false), ("visible-template".to_string(), false)]
    );
}

#[tokio::test]
async fn a_list_returns_only_items_the_extension_allows() {
    let app = with_checker(library().await, HidingChecker { caller_access: None });

    let (_, templates) = send(&app, "GET", "/list-all-templates", Value::Null).await;

    assert_eq!(templates.as_array().unwrap().len(), 1);
    assert_eq!(templates[0]["id"], "visible-template");
}

#[tokio::test]
async fn an_unviewable_template_answers_like_a_missing_one() {
    let app = with_checker(library().await, HidingChecker { caller_access: None });

    let hidden = send(&app, "GET", &format!("/get-template-by-id/{HIDDEN_ID}"), Value::Null).await;
    let missing = send(&app, "GET", &format!("/get-template-by-id/{MISSING_ID}"), Value::Null).await;

    assert_eq!(hidden, missing);
}

#[tokio::test]
async fn adding_an_unviewable_template_to_a_catalog_answers_like_a_missing_one() {
    let app = with_checker(library().await, HidingChecker { caller_access: None });
    let catalog_id = catalog_id(&app).await;
    let add = |template_id: &str| json!({ "catalogId": catalog_id, "templateIds": [template_id] });

    let (hidden_status, hidden_body) = send(&app, "POST", "/add-templates-to-catalog", add(HIDDEN_ID)).await;
    let (missing_status, missing_body) = send(&app, "POST", "/add-templates-to-catalog", add(MISSING_ID)).await;

    assert_eq!(
        (hidden_status, hidden_body.to_string().replace(HIDDEN_ID, MISSING_ID)),
        (missing_status, missing_body.to_string())
    );
}

#[tokio::test]
async fn catalog_contents_omit_templates_the_extension_hides() {
    let app = with_checker(library().await, HidingChecker { caller_access: None });
    let catalog_id = catalog_id(&app).await;

    let (_, catalog) = send(&app, "GET", &format!("/get-catalog-by-id/{catalog_id}"), Value::Null).await;

    assert_eq!(catalog["template_ids"], json!(["visible-template"]));
}

#[tokio::test]
async fn responses_carry_caller_access_when_the_extension_provides_it() {
    let caller_access = CallerAccess {
        attributes: vec!["templates.read".to_string()],
        manages_access: true,
    };
    let app = with_checker(
        library().await,
        HidingChecker {
            caller_access: Some(caller_access),
        },
    );

    let (_, template) = send(&app, "GET", "/get-template-by-id/visible-template", Value::Null).await;

    assert_eq!(
        template["callerAccess"],
        json!({ "attributes": ["templates.read"], "managesAccess": true })
    );
}

#[tokio::test]
async fn a_missing_catalog_is_authorized_like_any_other() {
    let app = with_checker(library().await, DenyingChecker);

    let (status, _) = send(&app, "GET", &format!("/get-catalog-by-id/{MISSING_ID}"), Value::Null).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}
