use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::core::cookie::{build_expired_host_cookie, read_cookie};
use crate::core::error::AppError;
use crate::core::page::{ErrorPage, redirect_with_cookies, render_page, render_page_with_cookies};
use crate::core::qr_svg::render_qr_svg;
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::account::actions::confirm_authenticator_replacement::ConfirmAuthenticatorReplacement;
use crate::features::account::actions::confirm_email_change::ConfirmEmailChange;
use crate::features::account::actions::confirm_identity::IdentityProof;
use crate::features::account::actions::delete_account::DeleteAccount;
use crate::features::account::actions::end_all_sessions::EndAllSessions;
use crate::features::account::actions::end_other_session::EndOtherSession;
use crate::features::account::actions::find_account_profile::FindAccountProfile;
use crate::features::account::actions::regenerate_recovery_codes::RegenerateRecoveryCodes;
use crate::features::account::actions::start_authenticator_replacement::StartAuthenticatorReplacement;
use crate::features::account::entities::account_view::{AccountNotice, notice_location};
use crate::features::account::error::AccountError;
use crate::features::account::form_failure::account_form_failure;
use crate::features::account::handlers::account_forms::answer_failure;
use crate::features::account::pages::{
    AccountDeletedPage, ConfirmEmailPage, ConfirmSignOutPage, NewRecoveryCodesPage,
    ReplaceAuthenticatorPage,
};
use crate::features::auth::actions::show_authenticator_setup::ShowAuthenticatorSetup;
use crate::features::auth::error::AuthError;
use crate::features::auth::form_input::FormFailure;
use crate::features::auth::handlers::continue_sign_in::challenge_cookie;
use crate::features::auth_challenges::entities::auth_challenge::AUTH_CHALLENGE_COOKIE_NAME;
use crate::features::email_tokens::actions::find_pending_email_change::FindPendingEmailChange;
use crate::features::known_browsers::entities::known_browser::KNOWN_BROWSER_COOKIE_NAME;
use crate::features::remembered_devices::entities::remembered_device::REMEMBERED_DEVICE_COOKIE_NAME;
use crate::features::sessions::entities::current_session::CurrentSession;
use crate::features::sessions::entities::session::{ACCESS_COOKIE_NAME, REFRESH_COOKIE_NAME};

const AUTHENTICATOR_SETUP_PATH: &str = "/account/authenticator";
const SIGN_OUT_EVERYWHERE_PATH: &str = "/account/sign-out-everywhere";
const BAD_LINK_TITLE: &str = "This link doesn't work";
const BAD_LINK_MESSAGE: &str =
    "It may be used or expired. Start the email change again from your account page.";
const TAKEN_TITLE: &str = "That address is taken";
const TAKEN_MESSAGE: &str =
    "Another account started using that email first, so yours stays as it was.";

#[derive(Deserialize)]
pub struct IdentityForm {
    pub password: String,
    pub code: String,
}

#[derive(Deserialize)]
pub struct CodeForm {
    pub code: String,
}

#[derive(Deserialize)]
pub struct PasswordForm {
    pub password: String,
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub password: String,
    pub code: String,
    pub confirmation: String,
}

#[derive(Deserialize)]
pub struct LinkTokenForm {
    pub token: String,
}

pub async fn post_replace_authenticator(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(identity_form): Form<IdentityForm>,
) -> Result<Response, AppError> {
    let start_result = StartAuthenticatorReplacement::new(&app_state)
        .execute(
            current_session,
            IdentityProof {
                password: Zeroizing::new(identity_form.password),
                entered_code: identity_form.code.trim(),
            },
            &request_context,
        )
        .await;
    match start_result {
        Ok(challenge_token) => Ok(redirect_with_cookies(
            AUTHENTICATOR_SETUP_PATH,
            vec![challenge_cookie(&challenge_token)],
        )),
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

pub async fn get_authenticator_setup(
    State(app_state): State<AppState>,
    current_session: CurrentSession,
    request_headers: HeaderMap,
) -> Result<Response, AppError> {
    render_replacement_page(
        &app_state,
        current_session,
        &request_headers,
        None,
        StatusCode::OK,
    )
    .await
}

pub async fn post_authenticator_setup(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    request_headers: HeaderMap,
    Form(code_form): Form<CodeForm>,
) -> Result<Response, AppError> {
    let Some(challenge_token) = read_cookie(&request_headers, AUTH_CHALLENGE_COOKIE_NAME) else {
        return Ok(back_to_account("#authenticator"));
    };
    let confirm_result = ConfirmAuthenticatorReplacement::new(&app_state)
        .execute(
            current_session,
            challenge_token,
            code_form.code.trim(),
            &request_context,
        )
        .await;
    match confirm_result {
        Ok(()) => Ok(redirect_with_cookies(
            &notice_location(AccountNotice::AuthenticatorReplaced),
            vec![build_expired_host_cookie(AUTH_CHALLENGE_COOKIE_NAME)],
        )),
        Err(AccountError::WrongCode) => {
            let failure_message =
                String::from("That code didn't work. Check the new app and try again.");
            render_replacement_page(
                &app_state,
                current_session,
                &request_headers,
                Some(&failure_message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

async fn render_replacement_page(
    app_state: &AppState,
    current_session: CurrentSession,
    request_headers: &HeaderMap,
    error: Option<&str>,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    let Some(challenge_token) = read_cookie(request_headers, AUTH_CHALLENGE_COOKIE_NAME) else {
        return Ok(back_to_account("#authenticator"));
    };
    let authenticator_setup = match ShowAuthenticatorSetup::new(app_state)
        .execute(challenge_token)
        .await
    {
        Ok(authenticator_setup) => authenticator_setup,
        Err(AuthError::InvalidChallenge) => return Ok(back_to_account("#authenticator")),
        Err(auth_error) => return Err(auth_error.into()),
    };
    let qr_svg = render_qr_svg(&authenticator_setup.otpauth_uri).ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!("the setup link does not fit a QR code"))
    })?;
    let profile = FindAccountProfile::new()
        .execute(&app_state.db_pool, current_session.user_id)
        .await?;
    Ok(render_page(
        status_code,
        &ReplaceAuthenticatorPage {
            profile,
            qr_svg: &qr_svg,
            manual_entry_key: &authenticator_setup.manual_entry_key,
            error,
        },
    ))
}

pub async fn post_recovery_codes(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(identity_form): Form<IdentityForm>,
) -> Result<Response, AppError> {
    let regenerate_result = RegenerateRecoveryCodes::new(&app_state)
        .execute(
            current_session,
            IdentityProof {
                password: Zeroizing::new(identity_form.password),
                entered_code: identity_form.code.trim(),
            },
            &request_context,
        )
        .await;
    match regenerate_result {
        Ok(recovery_codes) => {
            let profile = FindAccountProfile::new()
                .execute(&app_state.db_pool, current_session.user_id)
                .await?;
            Ok(render_page(
                StatusCode::OK,
                &NewRecoveryCodesPage {
                    profile,
                    recovery_codes: recovery_codes
                        .iter()
                        .map(|recovery_code| recovery_code.as_str())
                        .collect(),
                },
            ))
        }
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

pub async fn post_recovery_codes_saved(_current_session: CurrentSession) -> Response {
    redirect_with_cookies(
        &notice_location(AccountNotice::RecoveryCodesSaved),
        Vec::new(),
    )
}

pub async fn get_device_sign_out(
    State(app_state): State<AppState>,
    current_session: CurrentSession,
    Path(ended_session_id): Path<String>,
) -> Result<Response, AppError> {
    let ended_session_id = parse_session_id(&ended_session_id)?;
    render_device_confirmation(
        &app_state,
        current_session,
        ended_session_id,
        None,
        StatusCode::OK,
    )
    .await
}

pub async fn post_device_sign_out(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Path(ended_session_id): Path<String>,
    Form(password_form): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let ended_session_id = parse_session_id(&ended_session_id)?;
    let end_result = EndOtherSession::new(&app_state)
        .execute(
            current_session,
            ended_session_id,
            Zeroizing::new(password_form.password),
            &request_context,
        )
        .await;
    match end_result {
        Ok(()) => Ok(redirect_with_cookies(
            &notice_location(AccountNotice::DeviceSignedOut),
            Vec::new(),
        )),
        Err(account_error @ (AccountError::WrongPassword | AccountError::Throttled { .. })) => {
            let (failure_message, status_code) = confirmation_failure(account_error)?;
            render_device_confirmation(
                &app_state,
                current_session,
                ended_session_id,
                Some(&failure_message),
                status_code,
            )
            .await
        }
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

async fn render_device_confirmation(
    app_state: &AppState,
    current_session: CurrentSession,
    ended_session_id: Uuid,
    error: Option<&str>,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    let profile = FindAccountProfile::new()
        .execute(&app_state.db_pool, current_session.user_id)
        .await?;
    let form_action = format!("/account/devices/{ended_session_id}/sign-out");
    Ok(render_page(
        status_code,
        &ConfirmSignOutPage {
            profile,
            heading: "Sign out that device?",
            explanation: "It's signed out of Accounts and of every app it opened. Enter your password to confirm.",
            form_action: &form_action,
            button_label: "Sign out device",
            error,
        },
    ))
}

pub async fn get_sign_out_everywhere(
    State(app_state): State<AppState>,
    current_session: CurrentSession,
) -> Result<Response, AppError> {
    render_everywhere_confirmation(&app_state, current_session, None, StatusCode::OK).await
}

pub async fn post_sign_out_everywhere(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(password_form): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let end_result = EndAllSessions::new(&app_state)
        .execute(
            current_session,
            Zeroizing::new(password_form.password),
            &request_context,
        )
        .await;
    match end_result {
        Ok(()) => Ok(redirect_with_cookies(
            "/sign-in",
            expired_cookies(&[
                ACCESS_COOKIE_NAME,
                REFRESH_COOKIE_NAME,
                REMEMBERED_DEVICE_COOKIE_NAME,
            ]),
        )),
        Err(account_error) => {
            let (failure_message, status_code) = confirmation_failure(account_error)?;
            render_everywhere_confirmation(
                &app_state,
                current_session,
                Some(&failure_message),
                status_code,
            )
            .await
        }
    }
}

async fn render_everywhere_confirmation(
    app_state: &AppState,
    current_session: CurrentSession,
    error: Option<&str>,
    status_code: StatusCode,
) -> Result<Response, AppError> {
    let profile = FindAccountProfile::new()
        .execute(&app_state.db_pool, current_session.user_id)
        .await?;
    Ok(render_page(
        status_code,
        &ConfirmSignOutPage {
            profile,
            heading: "Sign out everywhere?",
            explanation: "Every device is signed out of Accounts and every app, this one too, and remembered devices are forgotten. Enter your password to confirm.",
            form_action: SIGN_OUT_EVERYWHERE_PATH,
            button_label: "Sign out everywhere",
            error,
        },
    ))
}

pub async fn post_delete_account(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    current_session: CurrentSession,
    Form(delete_form): Form<DeleteForm>,
) -> Result<Response, AppError> {
    let delete_result = DeleteAccount::new(&app_state)
        .execute(
            current_session,
            IdentityProof {
                password: Zeroizing::new(delete_form.password),
                entered_code: delete_form.code.trim(),
            },
            &delete_form.confirmation,
            &request_context,
        )
        .await;
    match delete_result {
        Ok(()) => Ok(render_page_with_cookies(
            StatusCode::OK,
            &AccountDeletedPage { brand: None },
            expired_cookies(&[
                ACCESS_COOKIE_NAME,
                REFRESH_COOKIE_NAME,
                REMEMBERED_DEVICE_COOKIE_NAME,
                KNOWN_BROWSER_COOKIE_NAME,
            ]),
        )),
        Err(account_error) => answer_failure(&app_state, current_session, account_error).await,
    }
}

#[derive(Deserialize)]
pub struct LinkTokenQuery {
    pub token: Option<String>,
}

pub async fn get_confirm_email(
    State(app_state): State<AppState>,
    Query(link_token_query): Query<LinkTokenQuery>,
) -> Result<Response, AppError> {
    let link_token = link_token_query.token.unwrap_or_default();
    let pending_email_change = FindPendingEmailChange::new()
        .execute(&app_state.db_pool, &link_token)
        .await?;
    let Some(pending_email_change) = pending_email_change else {
        return Ok(link_problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            BAD_LINK_TITLE,
            BAD_LINK_MESSAGE,
        ));
    };
    Ok(render_page(
        StatusCode::OK,
        &ConfirmEmailPage {
            brand: None,
            current_email: &pending_email_change.current_email,
            new_email: &pending_email_change.new_email,
            link_token: &link_token,
            error: None,
        },
    ))
}

pub async fn post_confirm_email(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(link_token_form): Form<LinkTokenForm>,
) -> Result<Response, AppError> {
    match ConfirmEmailChange::new(&app_state)
        .execute(&link_token_form.token, &request_context)
        .await
    {
        Ok(()) => Ok(redirect_with_cookies(
            &notice_location(AccountNotice::EmailChanged),
            Vec::new(),
        )),
        Err(AccountError::InvalidLink) => Ok(link_problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            BAD_LINK_TITLE,
            BAD_LINK_MESSAGE,
        )),
        Err(AccountError::EmailTaken) => Ok(link_problem(
            StatusCode::CONFLICT,
            TAKEN_TITLE,
            TAKEN_MESSAGE,
        )),
        Err(account_error) => Err(account_error.into()),
    }
}

fn confirmation_failure(account_error: AccountError) -> Result<(String, StatusCode), AccountError> {
    Ok(match account_form_failure(account_error)? {
        FormFailure::Message(failure_message) => {
            (failure_message, StatusCode::UNPROCESSABLE_ENTITY)
        }
        FormFailure::Throttled(throttle_message) => {
            (throttle_message, StatusCode::TOO_MANY_REQUESTS)
        }
    })
}

fn parse_session_id(session_id_text: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(session_id_text).map_err(|_| AppError::NotFound)
}

fn link_problem(status_code: StatusCode, title: &str, message: &str) -> Response {
    render_page(status_code, &ErrorPage { title, message })
}

fn back_to_account(section_anchor: &str) -> Response {
    redirect_with_cookies(&format!("/account{section_anchor}"), Vec::new())
}

fn expired_cookies(cookie_names: &[&str]) -> Vec<HeaderValue> {
    cookie_names
        .iter()
        .map(|cookie_name| build_expired_host_cookie(cookie_name))
        .collect()
}
