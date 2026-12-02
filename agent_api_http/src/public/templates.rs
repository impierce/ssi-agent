use crate::v0::library::state::LibraryState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
pub use bc_library::responses::PublicTemplateDto;
use http_api_problem::ApiError;
use hyper::StatusCode;
use std::sync::Arc;

/// List all public templates
///
/// Lists every template that is publicly visible and published. No authentication is required.
#[utoipa::path(
    get,
    path = "/templates",
    operation_id = "get_public_templates",
    tags = ["Public"],
    responses(
        (status = 200, description = "All public templates retrieved successfully", body = [PublicTemplateDto])
    )
)]
// TODO: Read a dedicated `PublicTemplatesView` here once in-memory views built via event replay
// exist as a general facility. Deriving from `all_templates` makes every request deserialize the
// full template set — private and draft ones included — just to discard most of it. See
// `docs/adr/0004-public-templates-view-derived-at-query-time.md` for why that refactor was deferred
// and what it entails.
#[axum_macros::debug_handler]
pub(crate) async fn get_public_templates(State(state): State<Arc<LibraryState>>) -> Result<Response, ApiError> {
    let public_templates: Vec<PublicTemplateDto> = state
        .library
        .public_templates()
        .await
        .into_iter()
        .map(PublicTemplateDto::from)
        .collect();

    Ok((StatusCode::OK, Json(public_templates)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestLibrary;
    use axum::body::Body;
    use bc_library::access::Access;
    use bc_library::facade::NewTemplate;
    use bc_library::public_content::PublicTemplateContent;
    use bc_library::template::TemplateChanges;
    use bc_library::values::{Display, Status, Visibility};
    use bc_library::views::Template;
    use http::Request;
    use tower::ServiceExt as _;

    /// Creates a template titled `Title of <name>` and brings it to `status` and `visibility`.
    async fn template(library: &TestLibrary, name: &str, status: Status, visibility: Visibility) -> Template {
        let access = Access::public();
        let created = library
            .library
            .create_template(
                &access,
                NewTemplate {
                    title: format!("Title of {name}"),
                    status: if status == Status::Draft {
                        Status::Draft
                    } else {
                        Status::Published
                    },
                    ..NewTemplate::default()
                },
            )
            .await
            .unwrap()
            .into_answer();
        let id = created.template_id;
        if visibility == Visibility::Public {
            update(library, &id, |changes| changes.visibility = Some(Visibility::Public)).await;
        }
        if matches!(status, Status::Archived | Status::Deleted) {
            update(library, &id, |changes| changes.status = Some(Status::Archived)).await;
        }
        if status == Status::Deleted {
            library.library.delete_template(&access, &id).await.unwrap();
        }
        library
            .library
            .template(&access, &id)
            .await
            .unwrap()
            .unwrap_or_default()
    }

    async fn update(library: &TestLibrary, id: &str, change: impl FnOnce(&mut TemplateChanges)) {
        let mut changes = TemplateChanges::default();
        change(&mut changes);
        library
            .library
            .update_template(&Access::public(), id, changes)
            .await
            .unwrap();
    }

    fn titles(body: &serde_json::Value) -> Vec<&str> {
        body.as_array()
            .unwrap()
            .iter()
            .map(|template| template["title"].as_str().unwrap())
            .collect()
    }

    async fn get_public_templates(library: &TestLibrary) -> (StatusCode, serde_json::Value) {
        let response = crate::public::router(Some(library.state()))
            .oneshot(Request::builder().uri("/public/templates").body(Body::empty()).unwrap())
            .await
            .unwrap();

        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn returns_only_public_and_published_templates() {
        let library = TestLibrary::start().await;
        template(&library, "public-published", Status::Published, Visibility::Public).await;
        template(&library, "public-draft", Status::Draft, Visibility::Private).await;
        template(&library, "public-archived", Status::Archived, Visibility::Public).await;
        template(&library, "public-deleted", Status::Deleted, Visibility::Public).await;
        template(&library, "private-published", Status::Published, Visibility::Private).await;

        let (status, body) = get_public_templates(&library).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(titles(&body), vec!["Title of public-published"]);
    }

    #[tokio::test]
    async fn returns_an_empty_list_when_no_templates_are_public() {
        let library = TestLibrary::start().await;
        template(&library, "private-published", Status::Published, Visibility::Private).await;

        let (status, body) = get_public_templates(&library).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!([]));
    }

    #[tokio::test]
    async fn returns_an_empty_list_without_templates() {
        let library = TestLibrary::start().await;

        let (status, body) = get_public_templates(&library).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, serde_json::json!([]));
    }

    #[tokio::test]
    async fn sorts_by_most_recently_modified_first() {
        let library = TestLibrary::start().await;
        template(&library, "oldest", Status::Published, Visibility::Public).await;
        template(&library, "middle", Status::Published, Visibility::Public).await;
        template(&library, "newest", Status::Published, Visibility::Public).await;

        let (_, body) = get_public_templates(&library).await;

        assert_eq!(
            titles(&body),
            vec!["Title of newest", "Title of middle", "Title of oldest"]
        );
    }

    #[tokio::test]
    async fn does_not_expose_internal_fields() {
        let library = TestLibrary::start().await;
        let created = library
            .library
            .create_template(
                &Access::public(),
                NewTemplate {
                    title: "Title of public-published".to_string(),
                    status: Status::Published,
                    description: Some("A description".to_string()),
                    r#type: vec!["VerifiableCredential".to_string()],
                    schema: Some(serde_json::json!({ "type": "object" })),
                    holder_authorization: agent_shared::config::Authorization {
                        pre_authorized: false,
                        tx_code_constraints: None,
                    },
                    origin: Some(bc_library::origin::TemplateOrigin {
                        publisher_uri: "https://issuer.example".to_string(),
                        source_template_id: "0b7c".to_string(),
                        digest: format!("sha256-{}", "a".repeat(64)),
                        check_for_updates: true,
                    }),
                    ..NewTemplate::default()
                },
            )
            .await
            .unwrap();
        update(&library, &created.template_id, |changes| {
            changes.visibility = Some(Visibility::Public);
        })
        .await;

        let (_, body) = get_public_templates(&library).await;

        let template = &body.as_array().unwrap()[0];
        let keys: Vec<&String> = template.as_object().unwrap().keys().collect();

        for internal_field in [
            "sourceTemplateId",
            "origin",
            "status",
            "visibility",
            "holderAuthorization",
        ] {
            assert!(
                !keys.contains(&&internal_field.to_string()),
                "`{internal_field}` must not be exposed publicly, got: {keys:?}"
            );
        }

        assert_eq!(template["id"], created.template_id.as_str());
        // `modifiedAt` is deliberately public: it is the only freshness signal a reader has.
        assert!(template["modifiedAt"].is_string());
        assert_eq!(template["title"], "Title of public-published");
        assert_eq!(template["display"]["name"], "Title of public-published");
        assert_eq!(template["description"], "A description");
        assert_eq!(template["type"], serde_json::json!(["VerifiableCredential"]));
        assert_eq!(template["schema"], serde_json::json!({ "type": "object" }));
    }

    #[test]
    fn projection_without_id_and_modified_at_is_the_public_content() {
        let template = Template {
            template_id: "public-published".to_string(),
            title: "Title of public-published".to_string(),
            status: Status::Published,
            visibility: Visibility::Public,
            modified_at: Some("2026-01-01T00:00:00Z".to_string()),
            description: Some("A description".to_string()),
            display: Some(Display {
                name: String::new(),
                logo: None,
            }),
            tags: Some(vec!["education".to_string()]),
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(Some(serde_json::json!({ "type": "object" }))),
            ..Template::default()
        };

        let mut projection = serde_json::to_value(PublicTemplateDto::from(template.clone())).unwrap();
        let projection_object = projection.as_object_mut().unwrap();
        projection_object.remove("id");
        projection_object.remove("modifiedAt");

        assert_eq!(projection, serde_json::to_value(template.public_content()).unwrap());
        assert_eq!(
            serde_json::from_value::<PublicTemplateContent>(projection)
                .unwrap()
                .digest(),
            template.public_content().digest()
        );
    }
}
