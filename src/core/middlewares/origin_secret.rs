use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use crate::core::state::AppState;

const ORIGIN_SECRET_HEADER: &str = "x-accounts-origin-secret";
const HEALTH_PATH: &str = "/health";

pub async fn require_origin_secret(
    State(app_state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if request.uri().path() != HEALTH_PATH && !came_through_vercel(request.headers(), &app_state) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(request).await)
}

fn came_through_vercel(request_headers: &HeaderMap, app_state: &AppState) -> bool {
    app_state
        .app_config
        .origin_secret
        .as_ref()
        .is_none_or(|origin_secret| {
            request_headers
                .get(ORIGIN_SECRET_HEADER)
                .is_some_and(|presented_secret| {
                    origin_secret.is_matched_by(presented_secret.as_bytes())
                })
        })
}
