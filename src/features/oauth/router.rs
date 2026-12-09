use axum::Router;
use axum::routing::{get, post};

use crate::core::state::AppState;
use crate::features::oauth::handlers::get_authorize::get_authorize;
use crate::features::oauth::handlers::get_brand_css::get_brand_css;
use crate::features::oauth::handlers::get_discovery::get_discovery;
use crate::features::oauth::handlers::get_end_session::get_end_session;
use crate::features::oauth::handlers::get_jwks::get_jwks;
use crate::features::oauth::handlers::post_token::post_token;

pub fn discovery_router() -> Router<AppState> {
    Router::new().route("/openid-configuration", get(get_discovery))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/jwks", get(get_jwks))
        .route("/token", post(post_token))
}

pub fn browser_router() -> Router<AppState> {
    Router::new()
        .route("/oauth/authorize", get(get_authorize))
        .route("/oauth/end-session", get(get_end_session))
        .route("/brand/{brand_file_name}", get(get_brand_css))
}
