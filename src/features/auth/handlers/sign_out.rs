use axum::extract::State;
use axum::response::Response;

use crate::core::cookie::build_expired_host_cookie;
use crate::core::error::AppError;
use crate::core::page::redirect_with_cookies;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::sign_out::SignOut;
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::sessions::entities::session::{ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME};

pub async fn post_sign_out(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
) -> Result<Response, AppError> {
    SignOut::new(&app_state)
        .execute(current_session, &request_context)
        .await?;
    Ok(redirect_with_cookies(
        "/sign-in",
        vec![
            build_expired_host_cookie(ACCESS_COOKIE_NAME),
            build_expired_host_cookie(REFRESH_COOKIE_NAME),
        ],
    ))
}
