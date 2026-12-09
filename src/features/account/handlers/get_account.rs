use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use crate::core::error::AppError;
use crate::core::page::render_page;
use crate::core::state::AppState;
use crate::core::utc_instant::UtcInstant;
use crate::features::account::actions::find_account_profile::FindAccountProfile;
use crate::features::account::actions::find_account_security::FindAccountSecurity;
use crate::features::account::entities::account_view::{AccountNotice, app_rows, device_rows};
use crate::features::account::pages::AccountPage;
use crate::features::client_grants::actions::list_client_grants::ListClientGrants;
use crate::features::sessions::actions::list_live_sessions::ListLiveSessions;
use crate::features::sessions::entities::current_session::CurrentSession;

#[derive(Deserialize)]
pub struct NoticeQuery {
    pub notice: Option<String>,
}

pub async fn get_account(
    State(app_state): State<AppState>,
    current_session: CurrentSession,
    Query(notice_query): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    let account_notice = notice_query
        .notice
        .as_deref()
        .and_then(AccountNotice::from_key);
    render_account_page(
        &app_state,
        current_session,
        account_notice,
        None,
        StatusCode::OK,
    )
    .await
}

pub async fn render_account_page(
    app_state: &AppState,
    current_session: CurrentSession,
    account_notice: Option<AccountNotice>,
    error: Option<&str>,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    let db_pool = &app_state.db_pool;
    let profile = FindAccountProfile::new()
        .execute(db_pool, current_session.user_id)
        .await?;
    let account_security = FindAccountSecurity::new()
        .execute(db_pool, current_session.user_id)
        .await?;
    let live_sessions = ListLiveSessions::new()
        .execute(db_pool, current_session.user_id)
        .await?;
    let client_grants = ListClientGrants::new()
        .execute(db_pool, current_session.user_id)
        .await?;
    let now = UtcInstant::now();
    Ok(render_page(
        status_code,
        &AccountPage {
            profile,
            recovery_codes_remaining: account_security.recovery_codes_remaining,
            devices: device_rows(&live_sessions, current_session.session_id, now),
            apps: app_rows(&client_grants, now),
            notice: account_notice.map(AccountNotice::message),
            error,
        },
    ))
}
