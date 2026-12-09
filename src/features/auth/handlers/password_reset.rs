use axum::Form;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::Response;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::core::cookie::build_expired_host_cookie;
use crate::core::error::AppError;
use crate::core::page::render_page;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::complete_password_reset::CompletePasswordReset;
use crate::features::auth::actions::request_password_reset::RequestPasswordReset;
use crate::features::auth::form_input::{
    FormFailure, INVALID_EMAIL_MESSAGE, check_email, form_failure,
};
use crate::features::auth::handlers::sign_in::respond_to_outcome;
use crate::features::auth::pages::{ForgotPasswordPage, ForgotPasswordSentPage, ResetPasswordPage};
use crate::features::known_browsers::entities::known_browser::KNOWN_BROWSER_COOKIE_NAME;
use crate::features::remembered_devices::entities::remembered_device::REMEMBERED_DEVICE_COOKIE_NAME;
use crate::features::sessions::entities::session::{ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME};

#[derive(Deserialize)]
pub struct ForgotPasswordForm {
    pub email: String,
}

#[derive(Deserialize)]
pub struct ResetPasswordQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetPasswordForm {
    pub token: String,
    pub password: String,
}

pub async fn get_forgot_password() -> Response {
    render_page(
        StatusCode::OK,
        &ForgotPasswordPage {
            brand: None,
            email: "",
            error: None,
        },
    )
}

pub async fn post_forgot_password(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(forgot_form): Form<ForgotPasswordForm>,
) -> Result<Response, AppError> {
    let refuse = |error_message: &str, status_code: StatusCode| {
        render_page(
            status_code,
            &ForgotPasswordPage {
                brand: None,
                email: &forgot_form.email,
                error: Some(error_message),
            },
        )
    };
    let Some(email) = check_email(&forgot_form.email) else {
        return Ok(refuse(
            INVALID_EMAIL_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };
    match RequestPasswordReset::new(&app_state)
        .execute(email, &request_context)
        .await
    {
        Ok(()) => Ok(render_page(
            StatusCode::OK,
            &ForgotPasswordSentPage { brand: None, email },
        )),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) => {
                Ok(refuse(&failure_message, StatusCode::UNPROCESSABLE_ENTITY))
            }
            FormFailure::Throttled(throttle_message) => {
                Ok(refuse(&throttle_message, StatusCode::TOO_MANY_REQUESTS))
            }
        },
    }
}

pub async fn get_reset_password(Query(reset_query): Query<ResetPasswordQuery>) -> Response {
    render_page(
        StatusCode::OK,
        &ResetPasswordPage {
            brand: None,
            token: reset_query.token.as_deref().unwrap_or_default(),
            error: None,
        },
    )
}

pub async fn post_reset_password(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(reset_form): Form<ResetPasswordForm>,
) -> Result<Response, AppError> {
    let reset_result = CompletePasswordReset::new(&app_state)
        .execute(
            reset_form.token.trim(),
            Zeroizing::new(reset_form.password),
            &request_context,
        )
        .await;
    match reset_result {
        Ok(sign_in_outcome) => {
            let mut response =
                respond_to_outcome(&app_state, &request_context, sign_in_outcome, None, "").await?;
            for cleared_cookie_name in [
                ACCESS_COOKIE_NAME,
                REFRESH_COOKIE_NAME,
                REMEMBERED_DEVICE_COOKIE_NAME,
                KNOWN_BROWSER_COOKIE_NAME,
            ] {
                response.headers_mut().append(
                    header::SET_COOKIE,
                    build_expired_host_cookie(cleared_cookie_name),
                );
            }
            Ok(response)
        }
        Err(auth_error) => {
            let (failure_message, status_code) = match form_failure(auth_error)? {
                FormFailure::Message(failure_message) => {
                    (failure_message, StatusCode::UNPROCESSABLE_ENTITY)
                }
                FormFailure::Throttled(throttle_message) => {
                    (throttle_message, StatusCode::TOO_MANY_REQUESTS)
                }
            };
            Ok(render_page(
                status_code,
                &ResetPasswordPage {
                    brand: None,
                    token: &reset_form.token,
                    error: Some(&failure_message),
                },
            ))
        }
    }
}
