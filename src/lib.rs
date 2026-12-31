pub mod core;
pub mod features;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::response::Redirect;
use axum::routing::get;
use tower::ServiceBuilder;
use tower_http::timeout::TimeoutLayer;

use crate::core::assets::get_asset;
use crate::core::error::answer_not_found;
use crate::core::middlewares::client_ip::attach_client_ip;
use crate::core::middlewares::csrf_protection::require_same_origin_form;
use crate::core::middlewares::origin_secret::require_origin_secret;
use crate::core::middlewares::response_headers::add_response_headers;
use crate::core::state::AppState;
use crate::features::auth::middlewares::renew_expired_access::renew_expired_access;
use crate::features::{account, auth, health, legal, oauth};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

pub fn app(app_state: AppState) -> Router {
    let middleware_stack = ServiceBuilder::new()
        .layer(middleware::from_fn(add_response_headers))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            require_origin_secret,
        ))
        .layer(middleware::from_fn(attach_client_ip));

    let browser_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/account") }))
        .merge(auth::router::router())
        .merge(account::router::router())
        .merge(oauth::router::browser_router())
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            renew_expired_access,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            require_same_origin_form,
        ));

    Router::new()
        .merge(browser_routes)
        .merge(legal::router::router())
        .nest("/health", health::router::router())
        .nest("/.well-known", oauth::router::discovery_router())
        .nest("/oauth", oauth::router::router())
        .route("/assets/{*asset_path}", get(get_asset))
        .fallback(answer_not_found)
        .layer(middleware_stack)
        .with_state(app_state)
}
