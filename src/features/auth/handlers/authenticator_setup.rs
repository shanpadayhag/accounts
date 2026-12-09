use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use crate::core::cookie::read_cookie;
use crate::core::error::AppError;
use crate::core::page::{
    PageBrand, allowing_redirect_to_app, redirect_with_cookies, render_page,
    render_page_with_cookies, with_request_query,
};
use crate::core::qr_svg::render_qr_svg;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::confirm_authenticator_setup::ConfirmAuthenticatorSetup;
use crate::features::auth::actions::show_authenticator_setup::ShowAuthenticatorSetup;
use crate::features::auth::error::AuthError;
use crate::features::auth::form_input::{FormFailure, form_failure};
use crate::features::auth::handlers::continue_sign_in::{RequestQuery, signed_in_cookies};
use crate::features::auth::pages::{RecoveryCodesPage, SetUpAuthenticatorPage};
use crate::features::auth_challenges::entities::auth_challenge::AUTH_CHALLENGE_COOKIE_NAME;
use crate::features::authorization_requests::actions::find_page_brand::FindPageBrand;
use crate::features::known_browsers::entities::known_browser::KNOWN_BROWSER_COOKIE_NAME;
use crate::features::sessions::entities::presented_session::PresentedSession;

pub const RECOVERY_CODES_SAVED_PATH: &str = "/sign-in/recovery-codes/saved";

#[derive(Deserialize)]
pub struct AuthenticatorSetupForm {
    pub request: Option<String>,
    pub code: String,
}

pub async fn get_authenticator_setup(
    State(app_state): State<AppState>,
    request_headers: HeaderMap,
    Query(request_query): Query<RequestQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(request_query.request.as_deref())
        .await?;
    render_setup_page(&app_state, &request_headers, brand, None, StatusCode::OK).await
}

pub async fn post_authenticator_setup(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    presented_session: PresentedSession,
    request_headers: HeaderMap,
    Form(setup_form): Form<AuthenticatorSetupForm>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(setup_form.request.as_deref())
        .await?;
    let Some(challenge_token) = read_cookie(&request_headers, AUTH_CHALLENGE_COOKIE_NAME) else {
        return Ok(back_to_sign_in(brand.as_ref()));
    };
    let confirm_result = ConfirmAuthenticatorSetup::new(&app_state)
        .execute(
            challenge_token,
            setup_form.code.trim(),
            &request_context,
            &presented_session,
            read_cookie(&request_headers, KNOWN_BROWSER_COOKIE_NAME),
        )
        .await;
    match confirm_result {
        Ok(confirmed_setup) => {
            let set_cookie_values = signed_in_cookies(
                &confirmed_setup.session_tokens,
                &confirmed_setup.browser_token,
                None,
            );
            let app_origin = brand
                .as_ref()
                .map(|page_brand| page_brand.app_origin.clone());
            let codes_response = render_page_with_cookies(
                StatusCode::OK,
                &RecoveryCodesPage {
                    brand,
                    recovery_codes: confirmed_setup
                        .recovery_codes
                        .iter()
                        .map(|recovery_code| recovery_code.as_str())
                        .collect(),
                    continue_action: RECOVERY_CODES_SAVED_PATH,
                },
                set_cookie_values,
            );
            Ok(allowing_redirect_to_app(
                codes_response,
                app_origin.as_deref(),
            ))
        }
        Err(AuthError::InvalidChallenge) => Ok(back_to_sign_in(brand.as_ref())),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) => {
                render_setup_page(
                    &app_state,
                    &request_headers,
                    brand,
                    Some(&failure_message),
                    StatusCode::UNPROCESSABLE_ENTITY,
                )
                .await
            }
            FormFailure::Throttled(throttle_message) => {
                render_setup_page(
                    &app_state,
                    &request_headers,
                    brand,
                    Some(&throttle_message),
                    StatusCode::TOO_MANY_REQUESTS,
                )
                .await
            }
        },
    }
}

async fn render_setup_page(
    app_state: &AppState,
    request_headers: &HeaderMap,
    brand: Option<PageBrand>,
    error: Option<&str>,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    let Some(challenge_token) = read_cookie(request_headers, AUTH_CHALLENGE_COOKIE_NAME) else {
        return Ok(back_to_sign_in(brand.as_ref()));
    };
    let authenticator_setup = match ShowAuthenticatorSetup::new(app_state)
        .execute(challenge_token)
        .await
    {
        Ok(authenticator_setup) => authenticator_setup,
        Err(AuthError::InvalidChallenge) => return Ok(back_to_sign_in(brand.as_ref())),
        Err(auth_error) => return Err(auth_error.into()),
    };
    let qr_svg = render_qr_svg(&authenticator_setup.otpauth_uri).ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!("the setup link does not fit a QR code"))
    })?;
    Ok(render_page(
        status_code,
        &SetUpAuthenticatorPage {
            brand,
            qr_svg: &qr_svg,
            manual_entry_key: &authenticator_setup.manual_entry_key,
            error,
        },
    ))
}

pub fn back_to_sign_in(brand: Option<&PageBrand>) -> Response {
    redirect_with_cookies(&with_request_query("/sign-in", brand), Vec::new())
}
