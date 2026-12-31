use axum::Router;
use axum::routing::get;

use crate::core::state::AppState;
use crate::features::legal::handlers::get_privacy_page::get_privacy_page;
use crate::features::legal::handlers::get_terms_page::get_terms_page;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/privacy", get(get_privacy_page))
        .route("/terms", get(get_terms_page))
}
