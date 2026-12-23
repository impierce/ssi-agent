//! How templates and catalogs answer with the caller's access that an authorization checker reports.

use crate::v0::library::router;
use crate::API_VERSION;
use agent_library::{library_state, state::LibraryState};
use agent_store::in_memory::InMemory;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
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

/// Allows every operation and reports `caller_access` for every read.
struct ReportingChecker {
    caller_access: CallerAccess,
}

#[async_trait]
impl AuthorizationChecker for ReportingChecker {
    async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        Ok(())
    }

    async fn authorize_read(
        &self,
        _caller: &Caller,
        _read: ReadRequest<'_>,
    ) -> Result<ReadDecision, AuthorizationError> {
        Ok(ReadDecision::Allowed(Some(self.caller_access.clone())))
    }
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

#[tokio::test]
async fn responses_carry_caller_access_when_the_extension_provides_it() {
    let mut state = library_state(&InMemory, &Default::default(), vec![]).await;
    create_template(&state, "template").await;
    state.authorization_checker = Arc::new(ReportingChecker {
        caller_access: CallerAccess {
            attributes: vec!["templates.read".to_string()],
        },
    });
    let app = router(Arc::new(state));
    let request = Request::get(format!("{API_VERSION}/get-template-by-id/template"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let template: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(template["callerAccess"], json!({ "attributes": ["templates.read"] }));
}
