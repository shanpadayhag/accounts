use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::core::cookie::read_cookie;
use crate::core::error::AppError;
use crate::core::page::{PageBrand, allowing_redirect_to_app, render_page};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::verify_sign_in_code::{SignInCodeEntry, VerifySignInCode};
use crate::features::auth::error::AuthError;
use crate::features::auth::form_input::{FormFailure, form_failure};
use crate::features::auth::handlers::authenticator_setup::back_to_sign_in;
use crate::features::auth::handlers::continue_sign_in::{
    RequestQuery, continue_after_sign_in, signed_in_cookies,
};
use crate::features::auth::pages::{EnterCodePage, EnterRecoveryCodePage};
use crate::features::auth_challenges::entities::auth_challenge::AUTH_CHALLENGE_COOKIE_NAME;
use crate::features::authorization_requests::actions::find_page_brand::FindPageBrand;
use crate::features::known_browsers::entities::known_browser::KNOWN_BROWSER_COOKIE_NAME;
use crate::features::sessions::entities::presented_session::PresentedSession;

#[derive(Deserialize)]
pub struct CodeForm {
    pub request: Option<String>,
    pub code: String,
    pub remember: Option<String>,
}

#[derive(Deserialize)]
pub struct RecoveryCodeForm {
    pub request: Option<String>,
    pub recovery_code: String,
}

#[derive(Clone, Copy)]
enum CodeKind {
    Authenticator,
    Recovery,
}

pub async fn get_enter_code(
    State(app_state): State<AppState>,
    request_headers: HeaderMap,
    Query(request_query): Query<RequestQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(request_query.request.as_deref())
        .await?;
    if read_cookie(&request_headers, AUTH_CHALLENGE_COOKIE_NAME).is_none() {
        return Ok(back_to_sign_in(brand.as_ref()));
    }
    Ok(code_page(
        CodeKind::Authenticator,
        brand,
        None,
        StatusCode::OK,
    ))
}

pub async fn get_enter_recovery_code(
    State(app_state): State<AppState>,
    request_headers: HeaderMap,
    Query(request_query): Query<RequestQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(request_query.request.as_deref())
        .await?;
    if read_cookie(&request_headers, AUTH_CHALLENGE_COOKIE_NAME).is_none() {
        return Ok(back_to_sign_in(brand.as_ref()));
    }
    Ok(code_page(CodeKind::Recovery, brand, None, StatusCode::OK))
}

pub async fn post_enter_code(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    presented_session: PresentedSession,
    request_headers: HeaderMap,
    Form(code_form): Form<CodeForm>,
) -> Result<Response, AppError> {
    let should_remember_device = code_form.remember.is_some();
    verify_code(
        &app_state,
        &request_context,
        &presented_session,
        &request_headers,
        code_form.request.as_deref(),
        code_form.code.trim(),
        should_remember_device,
        CodeKind::Authenticator,
    )
    .await
}

pub async fn post_enter_recovery_code(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    presented_session: PresentedSession,
    request_headers: HeaderMap,
    Form(recovery_form): Form<RecoveryCodeForm>,
) -> Result<Response, AppError> {
    verify_code(
        &app_state,
        &request_context,
        &presented_session,
        &request_headers,
        recovery_form.request.as_deref(),
        recovery_form.recovery_code.trim(),
        false,
        CodeKind::Recovery,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_code(
    app_state: &AppState,
    request_context: &RequestContext,
    presented_session: &PresentedSession,
    request_headers: &HeaderMap,
    request_id: Option<&str>,
    entered_code: &str,
    should_remember_device: bool,
    code_kind: CodeKind,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(request_id)
        .await?;
    let Some(challenge_token) = read_cookie(request_headers, AUTH_CHALLENGE_COOKIE_NAME) else {
        return Ok(back_to_sign_in(brand.as_ref()));
    };
    let verify_result = VerifySignInCode::new(app_state)
        .execute(
            SignInCodeEntry {
                challenge_token,
                entered_code,
                should_remember_device,
                presented_browser_token: read_cookie(request_headers, KNOWN_BROWSER_COOKIE_NAME),
            },
            request_context,
            presented_session,
        )
        .await;
    match verify_result {
        Ok(verified_sign_in) => {
            let set_cookie_values = signed_in_cookies(
                &verified_sign_in.session_tokens,
                &verified_sign_in.browser_token,
                verified_sign_in.device_token.as_deref().map(String::as_str),
            );
            continue_after_sign_in(
                app_state,
                request_context,
                brand
                    .as_ref()
                    .map(|page_brand| page_brand.request_id.as_str()),
                verified_sign_in.session_tokens.session_id,
                set_cookie_values,
            )
            .await
        }
        Err(AuthError::InvalidChallenge) => Ok(back_to_sign_in(brand.as_ref())),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) => Ok(code_page(
                code_kind,
                brand,
                Some(&failure_message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )),
            FormFailure::Throttled(throttle_message) => Ok(code_page(
                code_kind,
                brand,
                Some(&throttle_message),
                StatusCode::TOO_MANY_REQUESTS,
            )),
        },
    }
}

fn code_page(
    code_kind: CodeKind,
    brand: Option<PageBrand>,
    error: Option<&str>,
    status_code: StatusCode,
) -> Response {
    let app_origin = brand
        .as_ref()
        .map(|page_brand| page_brand.app_origin.clone());
    let page_response = match code_kind {
        CodeKind::Authenticator => render_page(status_code, &EnterCodePage { brand, error }),
        CodeKind::Recovery => render_page(status_code, &EnterRecoveryCodePage { brand, error }),
    };
    allowing_redirect_to_app(page_response, app_origin.as_deref())
}
