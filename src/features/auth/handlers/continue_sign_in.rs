use axum::http::HeaderValue;
use axum::response::Response;
use serde::Deserialize;
use uuid::Uuid;

use crate::core::cookie::{build_expired_host_cookie, build_host_cookie};
use crate::core::error::AppError;
use crate::core::page::redirect_with_cookies;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth_challenges::entities::auth_challenge::AUTH_CHALLENGE_COOKIE_NAME;
use crate::features::authorization_codes::actions::issue_authorization_code::IssueAuthorizationCode;
use crate::features::known_browsers::entities::known_browser::{
    KNOWN_BROWSER_COOKIE_NAME, KNOWN_BROWSER_VALID_FOR_SECONDS,
};
use crate::features::oauth::entities::app_redirect::app_redirect_url;
use crate::features::remembered_devices::entities::remembered_device::{
    REMEMBERED_DEVICE_COOKIE_NAME, REMEMBERED_DEVICE_VALID_FOR_SECONDS,
};
use crate::features::sessions::entities::session::IssuedSessionTokens;

pub const ACCOUNT_PATH: &str = "/account";

#[derive(Deserialize)]
pub struct RequestQuery {
    pub request: Option<String>,
}

pub fn signed_in_cookies(
    session_tokens: &IssuedSessionTokens,
    browser_token: &str,
    device_token: Option<&str>,
) -> Vec<HeaderValue> {
    let [access_cookie, refresh_cookie] = session_tokens.to_set_cookie_values();
    let mut set_cookie_values = vec![
        access_cookie,
        refresh_cookie,
        build_expired_host_cookie(AUTH_CHALLENGE_COOKIE_NAME),
        build_host_cookie(
            KNOWN_BROWSER_COOKIE_NAME,
            browser_token,
            KNOWN_BROWSER_VALID_FOR_SECONDS,
        ),
    ];
    if let Some(device_token) = device_token {
        set_cookie_values.push(build_host_cookie(
            REMEMBERED_DEVICE_COOKIE_NAME,
            device_token,
            REMEMBERED_DEVICE_VALID_FOR_SECONDS,
        ));
    }
    set_cookie_values
}

pub fn challenge_cookie(challenge_token: &str) -> HeaderValue {
    build_host_cookie(
        AUTH_CHALLENGE_COOKIE_NAME,
        challenge_token,
        crate::features::auth_challenges::entities::auth_challenge::AUTH_CHALLENGE_VALID_FOR_SECONDS,
    )
}

pub async fn continue_after_sign_in(
    app_state: &AppState,
    request_context: &RequestContext,
    request_id: Option<&str>,
    session_id: Uuid,
    set_cookie_values: Vec<HeaderValue>,
) -> Result<Response, AppError> {
    let Some(request_id) =
        request_id.and_then(|request_text| Uuid::parse_str(request_text.trim()).ok())
    else {
        return Ok(redirect_with_cookies(ACCOUNT_PATH, set_cookie_values));
    };
    let Some(issued_code) = IssueAuthorizationCode::new(&app_state.db_pool)
        .execute(request_id, session_id, request_context)
        .await?
    else {
        return Ok(redirect_with_cookies(ACCOUNT_PATH, set_cookie_values));
    };
    Ok(redirect_with_cookies(
        &app_redirect_url(
            &issued_code.redirect_uri,
            &[
                ("code", &issued_code.code),
                ("state", &issued_code.state),
                ("iss", app_state.app_config.issuer()),
            ],
        ),
        set_cookie_values,
    ))
}
