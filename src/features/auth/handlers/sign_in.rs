use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::core::cookie::read_cookie;
use crate::core::error::AppError;
use crate::core::page::{
    PageBrand, allowing_redirect_to_app, redirect_with_cookies, render_page, with_request_query,
};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::sign_in::{SignIn, SignInDetails, SignInOutcome};
use crate::features::auth::form_input::{FormFailure, check_email, form_failure};
use crate::features::auth::handlers::continue_sign_in::{
    challenge_cookie, continue_after_sign_in, signed_in_cookies,
};
use crate::features::auth::pages::{CheckEmailPage, SignInPage};
use crate::features::authorization_requests::actions::find_page_brand::FindPageBrand;
use crate::features::known_browsers::entities::known_browser::KNOWN_BROWSER_COOKIE_NAME;
use crate::features::remembered_devices::entities::remembered_device::REMEMBERED_DEVICE_COOKIE_NAME;
use crate::features::sessions::entities::presented_session::PresentedSession;

const WRONG_CREDENTIALS_MESSAGE: &str =
    "That email and password don't match. Check them and try again.";

#[derive(Deserialize)]
pub struct SignInQuery {
    pub request: Option<String>,
    pub reset: Option<String>,
}

#[derive(Deserialize)]
pub struct SignInForm {
    pub request: Option<String>,
    pub email: String,
    pub password: String,
}

pub async fn get_sign_in(
    State(app_state): State<AppState>,
    Query(sign_in_query): Query<SignInQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(sign_in_query.request.as_deref())
        .await?;
    let notice = if sign_in_query.reset.is_some() {
        Some("Password saved. Sign in with your new password.")
    } else {
        None
    };
    let app_origin = brand
        .as_ref()
        .map(|page_brand| page_brand.app_origin.clone());
    Ok(allowing_redirect_to_app(
        render_page(
            StatusCode::OK,
            &SignInPage {
                brand,
                email: "",
                notice,
                error: None,
            },
        ),
        app_origin.as_deref(),
    ))
}

pub async fn post_sign_in(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    presented_session: PresentedSession,
    request_headers: HeaderMap,
    Form(sign_in_form): Form<SignInForm>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(sign_in_form.request.as_deref())
        .await?;
    let Some(email) = check_email(&sign_in_form.email) else {
        return Ok(sign_in_refused(
            brand,
            &sign_in_form.email,
            WRONG_CREDENTIALS_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };
    let sign_in_result = SignIn::new(&app_state)
        .execute(
            SignInDetails {
                email,
                password: Zeroizing::new(sign_in_form.password),
                device_token: read_cookie(&request_headers, REMEMBERED_DEVICE_COOKIE_NAME),
                presented_browser_token: read_cookie(&request_headers, KNOWN_BROWSER_COOKIE_NAME),
            },
            &request_context,
            &presented_session,
        )
        .await;
    match sign_in_result {
        Ok(sign_in_outcome) => {
            respond_to_outcome(&app_state, &request_context, sign_in_outcome, brand, email).await
        }
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(_) => Ok(sign_in_refused(
                brand,
                email,
                WRONG_CREDENTIALS_MESSAGE,
                StatusCode::UNPROCESSABLE_ENTITY,
            )),
            FormFailure::Throttled(throttle_message) => Ok(sign_in_refused(
                brand,
                email,
                &throttle_message,
                StatusCode::TOO_MANY_REQUESTS,
            )),
        },
    }
}

pub async fn respond_to_outcome(
    app_state: &AppState,
    request_context: &RequestContext,
    sign_in_outcome: SignInOutcome,
    brand: Option<PageBrand>,
    email: &str,
) -> Result<Response, AppError> {
    match sign_in_outcome {
        SignInOutcome::VerifyEmail => Ok(render_page(
            StatusCode::OK,
            &CheckEmailPage {
                brand,
                email,
                notice: Some("Confirm your email first. Open the link we sent, or send a new one."),
            },
        )),
        SignInOutcome::SetUpAuthenticator { challenge_token } => Ok(redirect_with_cookies(
            &with_request_query("/sign-in/authenticator", brand.as_ref()),
            vec![challenge_cookie(&challenge_token)],
        )),
        SignInOutcome::EnterCode { challenge_token } => Ok(redirect_with_cookies(
            &with_request_query("/sign-in/code", brand.as_ref()),
            vec![challenge_cookie(&challenge_token)],
        )),
        SignInOutcome::SignedIn {
            session_tokens,
            browser_token,
        } => {
            continue_after_sign_in(
                app_state,
                request_context,
                brand
                    .as_ref()
                    .map(|page_brand| page_brand.request_id.as_str()),
                session_tokens.session_id,
                signed_in_cookies(&session_tokens, &browser_token, None),
            )
            .await
        }
    }
}

fn sign_in_refused(
    brand: Option<PageBrand>,
    email: &str,
    error_message: &str,
    status_code: StatusCode,
) -> Response {
    let app_origin = brand
        .as_ref()
        .map(|page_brand| page_brand.app_origin.clone());
    allowing_redirect_to_app(
        render_page(
            status_code,
            &SignInPage {
                brand,
                email,
                notice: None,
                error: Some(error_message),
            },
        ),
        app_origin.as_deref(),
    )
}
