pub mod openapi;
pub mod queries;
use crate::error::{changed_resource, created_resource, IntoApiErrorExt};
use crate::extractors::{JsonBody, RequestActor};
use crate::handlers::{authorize_command, caller, command_handler};
use crate::API_VERSION;
use agent_library::catalog::{
    aggregate::{CatalogDisplay, CatalogVisibility},
    command::CatalogCommand,
    error::CatalogError,
    views::CatalogView,
};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};

use agent_library::queries::{get_catalog, get_changed_catalog, readable_template_ids, templates_not_found, Viewed};
use agent_library::state::LibraryState;
use http::StatusCode;
use http_api_problem::ApiError;
use hyper::header;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CallerAccess;
use std::sync::Arc;

/// Data transfer object for Catalogs.
#[derive(Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = Catalog)]
pub struct CatalogDto {
    #[serde(rename = "id")]
    pub catalog_id: String,
    pub display: CatalogDisplay,
    pub template_ids: Vec<String>,
    pub visibility: CatalogVisibility,
    pub modified_at: DateTime<Utc>,
    /// What the caller may do with this catalog, when the authorization layer reports it.
    #[serde(default, rename = "callerAccess", skip_serializing_if = "Option::is_none")]
    pub caller_access: Option<CallerAccess>,
}

impl From<Viewed<CatalogView>> for CatalogDto {
    fn from(Viewed { view, caller_access }: Viewed<CatalogView>) -> Self {
        Self {
            catalog_id: view.catalog_id,
            display: view.display,
            template_ids: view.template_ids,
            visibility: view.visibility,
            modified_at: view.modified_at,
            caller_access,
        }
    }
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateCatalogRequest {
    pub display: CatalogDisplay,
    #[serde(default)]
    #[schema(default = "Private")]
    pub visibility: CatalogVisibility,
}

/// Create a new catalog
///
/// Creates a new catalog with the provided display information.
#[utoipa::path(
    post,
    path = "/create-new-catalog",
    operation_id = "create_new_catalog",
    tags = ["Library", "Catalog"],
    request_body(
        content = CreateCatalogRequest,
        ),
    responses(
        (status = 201, description = "Catalog created successfully", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body, or an empty catalog name"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "`Created Resource Unavailable`, with its ID in `resourceId`: the catalog was created, but could not be read back. Don't retry. Any other `500` may or may not have created the catalog, for example when the store committed but its acknowledgement was lost: check the catalog list before retrying"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn create_catalog(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(CreateCatalogRequest { display, visibility }): JsonBody<CreateCatalogRequest>,
) -> Result<Response, ApiError> {
    let catalog_id = uuid::Uuid::new_v4().to_string();

    let command = CatalogCommand::CreateCatalog {
        catalog_id: catalog_id.clone(),
        display,
        visibility,
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the created catalog
    let catalog_view = created_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((
        StatusCode::CREATED,
        [(
            header::LOCATION,
            format!("{API_VERSION}/get-catalog-by-id/{catalog_id}"),
        )],
        Json(CatalogDto::from(catalog_view)),
    )
        .into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(default, rename_all = "camelCase")]
pub struct AddTemplatesRequest {
    pub catalog_id: String,
    pub template_ids: Vec<String>,
}

/// Add one or more templates to a catalog
///
/// Adds one or more templates to a catalog by their IDs.
#[utoipa::path(
    post,
    path = "/add-templates-to-catalog",
    operation_id = "add_templates_to_catalog",
    tags = ["Library", "Catalog"],
    request_body(
        content = AddTemplatesRequest,
        ),
    responses(
        (status = 200, description = "Catalog updated successfully", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The catalog was changed, but could not be read back: `Changed Resource Unavailable`, with its ID in `resourceId`. Don't retry"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn add_templates_to_catalog(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AddTemplatesRequest {
        catalog_id,
        template_ids,
    }): JsonBody<AddTemplatesRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    let command = CatalogCommand::AddTemplateIds {
        catalog_id: catalog_id.clone(),
        template_ids: template_ids.clone(),
    };
    // Authorized before the templates are looked up, so a caller who may not add templates is refused whatever they
    // name.
    authorize_command(
        state.authorization_checker.as_ref(),
        actor.clone(),
        &catalog_id,
        &command,
    )
    .await
    .map_err(IntoApiErrorExt::into_api_error)?;

    // A template hidden from the caller is refused exactly like a missing one, as the catalog itself refuses those.
    let not_found = templates_not_found(&state, caller(actor.clone()), &template_ids)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    if !not_found.is_empty() {
        return Err(CatalogError::TemplateNotFound(not_found.join(", ")).into_api_error());
    }

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the updated catalog
    let catalog_view = changed_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((StatusCode::OK, Json(CatalogDto::from(catalog_view))).into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(default, rename_all = "camelCase")]
pub struct RemoveTemplatesRequest {
    pub catalog_id: String,
    pub template_ids: Vec<String>,
}

/// Remove one or more templates from a catalog
///
/// Removes one or more templates from a catalog by their ID. Templates hidden from the caller are left in place, as
/// removing a template that isn't in the catalog changes nothing.
#[utoipa::path(
    post,
    path = "/remove-templates-from-catalog",
    operation_id = "remove_templates_from_catalog",
    tags = ["Library", "Catalog"],
    request_body(
        content = RemoveTemplatesRequest,
        ),
    responses(
        (status = 200, description = "Template(s) removed successfully", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The catalog was changed, but could not be read back: `Changed Resource Unavailable`, with its ID in `resourceId`. Don't retry"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn remove_templates_from_catalog(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(RemoveTemplatesRequest {
        catalog_id,
        template_ids,
    }): JsonBody<RemoveTemplatesRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    // A hidden template is answered like a missing one, and removing a missing one changes nothing.
    let template_ids = readable_template_ids(&state, caller(actor.clone()), template_ids)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    let command = CatalogCommand::RemoveTemplateIds {
        catalog_id: catalog_id.clone(),
        template_ids,
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the updated catalog
    let catalog_view = changed_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((StatusCode::OK, Json(CatalogDto::from(catalog_view))).into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeCatalogAppearanceRequest {
    #[serde(default)]
    pub catalog_id: String,
    pub display: CatalogDisplay,
}

/// Changes a catalog's display information
///
/// Changes a catalog's display information such as name, description, and icon.
#[utoipa::path(
    post,
    path = "/change-catalog-appearance",
    operation_id = "change_catalog_appearance",
    tags = ["Library", "Catalog"],
    request_body(
        content = ChangeCatalogAppearanceRequest,
        ),
    responses(
        (status = 200, description = "Catalog appearance updated successfully", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The catalog was changed, but could not be read back: `Changed Resource Unavailable`, with its ID in `resourceId`. Don't retry"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn change_catalog_appearance(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(ChangeCatalogAppearanceRequest { catalog_id, display }): JsonBody<ChangeCatalogAppearanceRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    let command = CatalogCommand::ChangeCatalogAppearance {
        catalog_id: catalog_id.clone(),
        display: display.clone(),
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the updated catalog
    let catalog_view = changed_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((StatusCode::OK, Json(CatalogDto::from(catalog_view))).into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(default, rename_all = "camelCase")]
pub struct MakeCatalogPublicRequest {
    pub catalog_id: String,
}

/// Make catalog public
///
/// Updates a catalog's visibility to public.
#[utoipa::path(
    post,
    path = "/make-catalog-public",
    operation_id = "make_catalog_public",
    tags = ["Library", "Catalog"],
    request_body(
        content = MakeCatalogPublicRequest,
        ),
    responses(
        (status = 200, description = "Catalog made public successfully", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The catalog was changed, but could not be read back: `Changed Resource Unavailable`, with its ID in `resourceId`. Don't retry"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn make_catalog_public(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(MakeCatalogPublicRequest { catalog_id }): JsonBody<MakeCatalogPublicRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    let command = CatalogCommand::MakeCatalogPublic {
        catalog_id: catalog_id.clone(),
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the updated catalog
    let catalog_view = changed_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((StatusCode::OK, Json(CatalogDto::from(catalog_view))).into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(default, rename_all = "camelCase")]
pub struct MakeCatalogPrivateRequest {
    pub catalog_id: String,
}

/// Make catalog private
///
/// Updates a catalog's visibility to private. If not otherwise specified, the default visibility is private.
#[utoipa::path(
    post,
    path = "/make-catalog-private",
    operation_id = "make_catalog_private",
    tags = ["Library", "Catalog"],
    request_body(
        content = MakeCatalogPrivateRequest,
        ),
    responses(
        (status = 200, description = "Catalog made private successfully.", body = CatalogDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The catalog was changed, but could not be read back: `Changed Resource Unavailable`, with its ID in `resourceId`. Don't retry"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn make_catalog_private(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(MakeCatalogPrivateRequest { catalog_id }): JsonBody<MakeCatalogPrivateRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    let command = CatalogCommand::MakeCatalogPrivate {
        catalog_id: catalog_id.clone(),
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;

    // Return the updated catalog
    let catalog_view = changed_resource(
        &catalog_id,
        get_changed_catalog(&state, caller(actor), &catalog_id).await,
    )
    .map_err(IntoApiErrorExt::into_api_error)?;
    Ok((StatusCode::OK, Json(CatalogDto::from(catalog_view))).into_response())
}

#[derive(Deserialize, Serialize, Default, utoipa::ToSchema)]
#[serde(default, rename_all = "camelCase")]
pub struct DeleteCatalogRequest {
    pub catalog_id: String,
}

/// Delete a catalog
///
/// Deletes a catalog.
#[utoipa::path(
    post,
    path = "/delete-catalog",
    operation_id = "delete_catalog",
    tags = ["Library", "Catalog"],
    request_body(
        content = DeleteCatalogRequest,
        ),
    responses(
        (status = 204, description = "Catalog deleted"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Catalog not found"),
        (status = 422, description = "Request body does not match the expected schema"),
    )
    )]
#[axum_macros::debug_handler]
pub(crate) async fn delete_catalog(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeleteCatalogRequest { catalog_id }): JsonBody<DeleteCatalogRequest>,
) -> Result<Response, ApiError> {
    get_catalog(&state, caller(actor.clone()), &catalog_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .ok_or_else(|| CatalogError::CatalogNotFound(catalog_id.clone()).into_api_error())?;

    let command = CatalogCommand::DeleteCatalog {
        catalog_id: catalog_id.clone(),
    };

    command_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &catalog_id,
        &state.command.catalog,
        command,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::public_command_handler;
    use agent_library::library_state;
    use agent_store::in_memory::InMemory;
    use serde_json::json;
    use shared_kernel::{
        async_trait,
        authorization::{
            Actor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
            FilteredRead, QueryOperation, ReadDecision,
        },
    };
    use std::sync::Mutex;

    struct CapturingAuthorizationChecker {
        requests: Arc<Mutex<Vec<AuthorizationRequest>>>,
    }

    #[async_trait]
    impl AuthorizationChecker for CapturingAuthorizationChecker {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(())
        }
    }

    async fn catalog_state(requests: Arc<Mutex<Vec<AuthorizationRequest>>>, catalog_id: &str) -> Arc<LibraryState> {
        let mut state = library_state(&InMemory, &Default::default(), vec![]).await;

        public_command_handler(
            catalog_id,
            &state.command.catalog,
            CatalogCommand::CreateCatalog {
                catalog_id: catalog_id.to_string(),
                display: CatalogDisplay {
                    name: "Catalog".to_string(),
                    description: String::new(),
                    icon: None,
                },
                visibility: CatalogVisibility::Private,
            },
        )
        .await
        .unwrap();

        state.authorization_checker = Arc::new(CapturingAuthorizationChecker { requests });
        Arc::new(state)
    }

    fn get_catalog_operation(catalog_id: &str) -> AuthorizationOperation {
        AuthorizationOperation::Query {
            resource_id: Some(catalog_id.to_string()),
            operation_name: "library.catalogs.get",
        }
    }

    fn catalog_command(catalog_id: &str, operation_name: &'static str) -> AuthorizationOperation {
        AuthorizationOperation::Command {
            aggregate_id: catalog_id.to_string(),
            resource_id: None,
            operation_name,
        }
    }

    fn operations(requests: &Mutex<Vec<AuthorizationRequest>>) -> Vec<(Caller, AuthorizationOperation)> {
        requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| (request.caller.clone(), request.operation.clone()))
            .collect()
    }

    /// The changed catalog is read back filtered for the actor, which authorizes nothing more.
    #[tokio::test]
    async fn adding_templates_to_a_catalog_preserves_the_authorization_boundary() {
        let catalog_id = "catalog-1";
        let actor = Actor::user("user@example.test");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = catalog_state(Arc::clone(&requests), catalog_id).await;

        add_templates_to_catalog(
            State(state),
            RequestActor(Some(actor.clone())),
            JsonBody(AddTemplatesRequest {
                catalog_id: catalog_id.to_string(),
                template_ids: Vec::new(),
            }),
        )
        .await
        .unwrap();

        // The command is authorized once before the templates are looked up, and once as it runs.
        let caller = Caller::Actor(actor);
        assert_eq!(
            operations(&requests),
            [
                (caller.clone(), get_catalog_operation(catalog_id)),
                (
                    caller.clone(),
                    catalog_command(catalog_id, "library.catalogs.templates.add")
                ),
                (caller, catalog_command(catalog_id, "library.catalogs.templates.add")),
            ]
        );
    }

    /// The changed catalog is read back filtered for the actor, which authorizes nothing more.
    #[tokio::test]
    async fn removing_templates_from_a_catalog_preserves_the_authorization_boundary() {
        let catalog_id = "catalog-1";
        let actor = Actor::user("user@example.test");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = catalog_state(Arc::clone(&requests), catalog_id).await;

        remove_templates_from_catalog(
            State(state),
            RequestActor(Some(actor.clone())),
            JsonBody(RemoveTemplatesRequest {
                catalog_id: catalog_id.to_string(),
                template_ids: Vec::new(),
            }),
        )
        .await
        .unwrap();

        let caller = Caller::Actor(actor);
        assert_eq!(
            operations(&requests),
            [
                (caller.clone(), get_catalog_operation(catalog_id)),
                (caller, catalog_command(catalog_id, "library.catalogs.templates.remove")),
            ]
        );
    }

    /// Allows everything but adding templates to catalogs.
    struct DeniesAddingTemplates;

    #[async_trait]
    impl AuthorizationChecker for DeniesAddingTemplates {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            match request.operation {
                AuthorizationOperation::Command {
                    operation_name: "library.catalogs.templates.add",
                    ..
                } => Err(AuthorizationError::Forbidden),
                _ => Ok(()),
            }
        }
    }

    #[tokio::test]
    async fn adding_a_missing_template_without_permission_to_add_answers_forbidden() {
        let catalog_id = "catalog-1";
        let mut state = (*catalog_state(Arc::default(), catalog_id).await).clone();
        state.authorization_checker = Arc::new(DeniesAddingTemplates);

        let error = add_templates_to_catalog(
            State(Arc::new(state)),
            RequestActor(Some(Actor::user("user@example.test"))),
            JsonBody(AddTemplatesRequest {
                catalog_id: catalog_id.to_string(),
                template_ids: vec!["missing-template".to_string()],
            }),
        )
        .await
        .unwrap_err();

        assert_eq!(
            (error.status(), error.title()),
            (StatusCode::FORBIDDEN, Some("Forbidden"))
        );
    }

    /// Allows everything and hides the template with the given ID from actors.
    struct HidingTemplateFromActors(&'static str);

    #[async_trait]
    impl AuthorizationChecker for HidingTemplateFromActors {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn filter_reads(
            &self,
            caller: &Caller,
            reads: &mut [FilteredRead<'_>],
        ) -> Result<(), AuthorizationError> {
            if !matches!(caller, Caller::Actor(_)) {
                return Ok(());
            }
            for filtered in reads.iter_mut().filter(|filtered| filtered.read.resource_id == self.0) {
                filtered.decision = ReadDecision::Hidden;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn removing_a_hidden_template_leaves_it_in_the_catalog() {
        let catalog_id = "catalog-1";
        let state = catalog_state(Arc::default(), catalog_id).await;
        let template_id = crate::v0::issuance::credentials::tests::create_test_template(&state).await;
        public_command_handler(
            catalog_id,
            &state.command.catalog,
            CatalogCommand::AddTemplateIds {
                catalog_id: catalog_id.to_string(),
                template_ids: vec![template_id.clone()],
            },
        )
        .await
        .unwrap();
        let mut state = (*state).clone();
        state.authorization_checker = Arc::new(HidingTemplateFromActors(crate::tests::TEMPLATE_ID));
        let state = Arc::new(state);

        remove_templates_from_catalog(
            State(Arc::clone(&state)),
            RequestActor(Some(Actor::user("user@example.test"))),
            JsonBody(RemoveTemplatesRequest {
                catalog_id: catalog_id.to_string(),
                template_ids: vec![template_id],
            }),
        )
        .await
        .unwrap();

        let catalog = get_catalog(&state, Caller::Internal, catalog_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(catalog.view.template_ids, [crate::tests::TEMPLATE_ID]);
    }

    /// Allows everything, but can't decide reads of catalogs it is asked to filter.
    struct CannotFilterCatalogs;

    #[async_trait]
    impl AuthorizationChecker for CannotFilterCatalogs {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn filter_reads(
            &self,
            _caller: &Caller,
            reads: &mut [FilteredRead<'_>],
        ) -> Result<(), AuthorizationError> {
            if reads
                .iter()
                .any(|filtered| filtered.read.operation_name == CatalogView::OPERATION_NAME)
            {
                return Err(AuthorizationError::Unavailable);
            }
            Ok(())
        }
    }

    /// The change is saved before the catalog is read back, so a failed read-back must not ask for a retry. It is
    /// filtered, not authorized, so a catalog the change hides from its writer is still answered.
    #[rstest::rstest]
    #[case::add_templates("/add-templates-to-catalog", json!({ "catalogId": "catalog-1", "templateIds": [] }))]
    #[case::remove_templates("/remove-templates-from-catalog", json!({ "catalogId": "catalog-1", "templateIds": [] }))]
    #[case::change_appearance(
        "/change-catalog-appearance",
        json!({ "catalogId": "catalog-1", "display": { "name": "Renamed", "description": "" } })
    )]
    #[case::make_public("/make-catalog-public", json!({ "catalogId": "catalog-1" }))]
    #[case::make_private("/make-catalog-private", json!({ "catalogId": "catalog-1" }))]
    #[tokio::test]
    async fn a_changed_catalog_that_cannot_be_read_back_answers_with_its_id(
        #[case] path: &str,
        #[case] body: serde_json::Value,
    ) {
        let mut state = (*catalog_state(Arc::default(), "catalog-1").await).clone();
        state.authorization_checker = Arc::new(CannotFilterCatalogs);
        let app = crate::v0::library::router(Arc::new(state));
        let request = axum::extract::Request::post(format!("{API_VERSION}{path}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();

        let status = response.status();
        let problem = crate::error::tests::into_json_value(response).await;
        assert_eq!(
            (status, &problem["title"], &problem["resourceId"]),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!("Changed Resource Unavailable"),
                &json!("catalog-1")
            )
        );
    }

    mod endpoints {
        use super::*;
        use crate::{tests::TEMPLATE_ID, v0::issuance::credentials::tests::create_test_template};
        use axum::{
            body::{to_bytes, Body},
            extract::Request,
            Router,
        };
        use serde_json::{json, Value};
        use tower::ServiceExt;

        async fn setup() -> Router {
            let state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);
            create_test_template(&state).await;

            crate::v0::library::router(state)
        }

        async fn send(app: &Router, request: Request<Body>) -> (StatusCode, http::HeaderMap, Value) {
            let response = app.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

            (status, headers, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }

        async fn post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
            let (status, _, body) = send(
                app,
                Request::post(format!("{API_VERSION}{path}"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;

            (status, body)
        }

        async fn get(app: &Router, path: &str) -> (StatusCode, Value) {
            let (status, _, body) = send(
                app,
                Request::get(format!("{API_VERSION}{path}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            (status, body)
        }

        async fn create(app: &Router, name: &str) -> String {
            let (status, headers, catalog) = send(
                app,
                Request::post(format!("{API_VERSION}/create-new-catalog"))
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "display": { "name": name, "description": "Description" } }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);

            let catalog_id = catalog["id"].as_str().unwrap().to_string();
            assert_eq!(
                headers[header::LOCATION],
                format!("{API_VERSION}/get-catalog-by-id/{catalog_id}").as_str()
            );
            assert_eq!(catalog["display"]["name"], name);
            assert_eq!(catalog["visibility"], "Private");
            assert_eq!(catalog["template_ids"], json!([]));

            catalog_id
        }

        #[tokio::test]
        async fn catalog_lifecycle() {
            let app = setup().await;
            let catalog_id = create(&app, "Catalog").await;

            let (status, catalog) = get(&app, &format!("/get-catalog-by-id/{catalog_id}")).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["id"], catalog_id.as_str());

            let (status, catalog) = post(
                &app,
                "/add-templates-to-catalog",
                json!({ "catalogId": catalog_id, "templateIds": [TEMPLATE_ID] }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["template_ids"], json!([TEMPLATE_ID]));

            let (status, catalog) = post(
                &app,
                "/remove-templates-from-catalog",
                json!({ "catalogId": catalog_id, "templateIds": [TEMPLATE_ID] }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["template_ids"], json!([]));

            let (status, catalog) = post(
                &app,
                "/change-catalog-appearance",
                json!({ "catalogId": catalog_id, "display": { "name": "Renamed", "description": "Other" } }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["display"]["name"], "Renamed");
            assert_eq!(catalog["display"]["description"], "Other");

            let (status, catalog) = post(&app, "/make-catalog-public", json!({ "catalogId": catalog_id })).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["visibility"], "Public");

            let (status, catalog) = post(&app, "/make-catalog-private", json!({ "catalogId": catalog_id })).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalog["visibility"], "Private");

            let (status, catalogs) = get(&app, "/get-all-catalogs").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalogs.as_array().unwrap().len(), 1);
            assert_eq!(catalogs[0]["id"], catalog_id.as_str());

            let (status, _) = post(&app, "/delete-catalog", json!({ "catalogId": catalog_id })).await;
            assert_eq!(status, StatusCode::NO_CONTENT);

            let (status, _) = get(&app, &format!("/get-catalog-by-id/{catalog_id}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            let (status, catalogs) = get(&app, "/get-all-catalogs").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalogs, json!([]));
        }

        #[tokio::test]
        async fn get_all_catalogs_is_empty_without_catalogs() {
            let app = setup().await;

            let (status, catalogs) = get(&app, "/get-all-catalogs").await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(catalogs, json!([]));
        }

        #[tokio::test]
        async fn empty_catalog_names_are_rejected() {
            let app = setup().await;

            let (status, _) = post(
                &app,
                "/create-new-catalog",
                json!({ "display": { "name": "  ", "description": "" } }),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let catalog_id = create(&app, "Catalog").await;
            let (status, _) = post(
                &app,
                "/change-catalog-appearance",
                json!({ "catalogId": catalog_id, "display": { "name": "", "description": "" } }),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn adding_an_unknown_template_is_rejected() {
            let app = setup().await;
            let catalog_id = create(&app, "Catalog").await;

            let (status, _) = post(
                &app,
                "/add-templates-to-catalog",
                json!({ "catalogId": catalog_id, "templateIds": ["unknown-template"] }),
            )
            .await;

            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn adding_a_deleted_template_is_rejected() {
            let app = setup().await;
            let catalog_id = create(&app, "Catalog").await;
            let (status, _) = post(
                &app,
                "/update-template",
                json!({ "id": TEMPLATE_ID, "status": "archived" }),
            )
            .await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let (status, _) = post(&app, "/delete-template", json!({ "id": TEMPLATE_ID })).await;
            assert_eq!(status, StatusCode::NO_CONTENT);

            let (status, _) = post(
                &app,
                "/add-templates-to-catalog",
                json!({ "catalogId": catalog_id, "templateIds": [TEMPLATE_ID] }),
            )
            .await;

            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn mutations_on_unknown_or_deleted_catalogs_return_not_found() {
            let app = setup().await;
            let deleted_catalog_id = create(&app, "Catalog").await;
            let (status, _) = post(&app, "/delete-catalog", json!({ "catalogId": deleted_catalog_id })).await;
            assert_eq!(status, StatusCode::NO_CONTENT);

            for catalog_id in ["unknown-catalog", deleted_catalog_id.as_str()] {
                for (path, body) in [
                    (
                        "/add-templates-to-catalog",
                        json!({ "catalogId": catalog_id, "templateIds": [TEMPLATE_ID] }),
                    ),
                    (
                        "/remove-templates-from-catalog",
                        json!({ "catalogId": catalog_id, "templateIds": [TEMPLATE_ID] }),
                    ),
                    (
                        "/change-catalog-appearance",
                        json!({ "catalogId": catalog_id, "display": { "name": "Renamed", "description": "" } }),
                    ),
                    ("/make-catalog-public", json!({ "catalogId": catalog_id })),
                    ("/make-catalog-private", json!({ "catalogId": catalog_id })),
                    ("/delete-catalog", json!({ "catalogId": catalog_id })),
                ] {
                    let (status, _) = post(&app, path, body).await;
                    assert_eq!(status, StatusCode::NOT_FOUND, "{path} for catalog '{catalog_id}'");
                }
            }
        }
    }
}
