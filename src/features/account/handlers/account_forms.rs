use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::core::error::AppError;
use crate::core::page::redirect_with_cookies;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::account::actions::change_password::{ChangePassword, PasswordChange};
use crate::features::account::actions::confirm_identity::IdentityProof;
use crate::features::account::actions::request_email_change::{
    EmailChangeRequest, RequestEmailChange,
};
use crate::features::account::actions::sign_out_of_app::SignOutOfApp;
use crate::features::account::actions::update_account_profile::UpdateAccountProfile;
use crate::features::account::entities::account_profile::ProfileChanges;
use crate::features::account::entities::account_view::{AccountNotice, notice_location};
use crate::features::account::error::AccountError;
use crate::features::account::form_failure::account_form_failure;
use crate::features::account::handlers::get_account::render_account_page;
use crate::features::auth::form_input::{
    FormFailure, INVALID_EMAIL_MESSAGE, INVALID_NAME_MESSAGE, check_email, check_name,
};
use crate::features::sessions::entities::current_session::CurrentSession;

#[derive(Deserialize)]
pub struct NameForm {
    pub name: String,
}

#[derive(Deserialize)]
pub struct EmailChangeForm {
    pub email: String,
    pub password: String,
    pub code: String,
}

#[derive(Deserialize)]
pub struct PasswordChangeForm {
    pub password: String,
    pub code: String,
    pub new_password: String,
}

pub async fn post_name(
    State(app_state): State<AppState>,
    current_session: CurrentSession,
    Form(name_form): Form<NameForm>,
) -> Result<Response, AppError> {
    let Some(checked_name) = check_name(&name_form.name) else {
        return failed_form(
            &app_state,
            current_session,
            INVALID_NAME_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    };
    UpdateAccountProfile::new()
        .execute(
            &app_state.db_pool,
            current_session.user_id,
            &ProfileChanges {
                name: checked_name.to_owned(),
            },
        )
        .await?;
    Ok(redirect_with_cookies(
        &notice_location(AccountNotice::NameSaved),
        Vec::new(),
    ))
}

pub async fn post_email(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(email_change_form): Form<EmailChangeForm>,
) -> Result<Response, AppError> {
    let Some(new_email) = check_email(&email_change_form.email) else {
        return failed_form(
            &app_state,
            current_session,
            INVALID_EMAIL_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    };
    let request_result = RequestEmailChange::new(&app_state)
        .execute(
            current_session,
            EmailChangeRequest {
                password: Zeroizing::new(email_change_form.password),
                entered_code: email_change_form.code.trim(),
                new_email,
            },
            &request_context,
        )
        .await;
    match request_result {
        Ok(()) | Err(AccountError::EmailTaken) => Ok(redirect_with_cookies(
            &notice_location(AccountNotice::EmailLinkSent),
            Vec::new(),
        )),
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

pub async fn post_password(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(password_change_form): Form<PasswordChangeForm>,
) -> Result<Response, AppError> {
    let change_result = ChangePassword::new(&app_state)
        .execute(
            current_session,
            PasswordChange {
                identity_proof: IdentityProof {
                    password: Zeroizing::new(password_change_form.password),
                    entered_code: password_change_form.code.trim(),
                },
                new_password: Zeroizing::new(password_change_form.new_password),
            },
            &request_context,
        )
        .await;
    match change_result {
        Ok(()) => Ok(redirect_with_cookies(
            &notice_location(AccountNotice::PasswordChanged),
            Vec::new(),
        )),
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

pub async fn post_app_sign_out(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Path(client_id): Path<String>,
) -> Result<Response, AppError> {
    SignOutOfApp::new(&app_state)
        .execute(current_session, &client_id, &request_context)
        .await?;
    Ok(redirect_with_cookies(
        &notice_location(AccountNotice::AppSignedOut),
        Vec::new(),
    ))
}

pub async fn answer_failure(
    app_state: &AppState,
    current_session: CurrentSession,
    account_error: AccountError,
) -> Result<Response, AppError> {
    match account_form_failure(account_error)? {
        FormFailure::Message(failure_message) => {
            failed_form(
                app_state,
                current_session,
                &failure_message,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        FormFailure::Throttled(throttle_message) => {
            failed_form(
                app_state,
                current_session,
                &throttle_message,
                StatusCode::TOO_MANY_REQUESTS,
            )
            .await
        }
    }
}

async fn failed_form(
    app_state: &AppState,
    current_session: CurrentSession,
    failure_message: &str,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    render_account_page(
        app_state,
        current_session,
        None,
        Some(failure_message),
        status_code,
    )
    .await
}
