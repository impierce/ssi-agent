// TODO: further refactor the API's folder structure to reflect the API's routes.
#[allow(clippy::module_inception)]
// Endpoint handlers
pub mod holder;
pub mod openid4vci;

pub mod error;
pub mod openapi;

use crate::error::IntoApiErrorExt as _;
use crate::handlers::caller;
use crate::v0::holder::holder::{
    credentials::credentials,
    offers::{accept::accept, reject::reject, *},
};
use crate::API_VERSION;
use agent_holder::port::{Access, HolderError};
use agent_holder::state::HolderState;
use axum::routing::get;
use axum::{routing::post, Router};
use holder::{
    credentials::{credential, post_credentials},
    presentations::{get_presentations, post_presentations, presentation, presentation_signed::presentation_signed},
};
use http_api_problem::ApiError;
use shared_kernel::authorization::Actor;
use std::sync::Arc;

pub fn router(holder_state: Arc<HolderState>) -> Router {
    Router::new()
        .nest(
            API_VERSION,
            Router::new()
                .route("/holder/credentials", get(credentials).post(post_credentials))
                .route("/holder/credentials/{credential_id}", get(credential))
                .route("/holder/presentations", get(get_presentations).post(post_presentations))
                .route("/holder/presentations/{presentation_id}", get(presentation))
                .route(
                    "/holder/presentations/{presentation_id}/signed",
                    get(presentation_signed),
                )
                .route("/holder/offers", get(offers))
                .route("/holder/offers/{offer_id}", get(offer))
                .route("/holder/offers/{offer_id}/accept", post(accept))
                .route("/holder/offers/{offer_id}/reject", post(reject)),
        )
        // TODO: move this behind some sort of authentication?
        .route("/credential_offer", get(openid4vci::offers_params))
        .with_state(holder_state)
}

/// The access of a request of `actor`, checked by the checker of `state`.
pub(crate) fn access(state: &HolderState, actor: Option<Actor>) -> Access {
    Access::new(state.authorization_checker.clone(), caller(actor))
}

pub(crate) fn into_api_error(error: HolderError) -> ApiError {
    error.into_api_error()
}
