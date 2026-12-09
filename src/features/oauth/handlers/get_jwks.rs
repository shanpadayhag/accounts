use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::IntoResponse;

use crate::core::state::AppState;

const PUBLIC_KEYS_CACHE: HeaderValue = HeaderValue::from_static("public, max-age=3600");

pub async fn get_jwks(State(app_state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, PUBLIC_KEYS_CACHE)],
        Json(app_state.app_config.id_token_keyring.jwks()),
    )
}
