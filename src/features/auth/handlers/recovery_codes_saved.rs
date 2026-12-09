use axum::Form;
use axum::extract::State;
use axum::response::Response;
use serde::Deserialize;

use crate::core::error::AppError;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::handlers::continue_sign_in::continue_after_sign_in;
use crate::features::sessions::entities::current_session::CurrentSession;

#[derive(Deserialize)]
pub struct RecoveryCodesSavedForm {
    pub request: Option<String>,
}

pub async fn post_recovery_codes_saved(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(saved_form): Form<RecoveryCodesSavedForm>,
) -> Result<Response, AppError> {
    continue_after_sign_in(
        &app_state,
        &request_context,
        saved_form.request.as_deref(),
        current_session.session_id,
        Vec::new(),
    )
    .await
}
