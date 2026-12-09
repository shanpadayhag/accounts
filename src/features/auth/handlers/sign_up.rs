use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::core::error::AppError;
use crate::core::page::{PageBrand, render_page};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::resend_verification_email::ResendVerificationEmail;
use crate::features::auth::actions::sign_up::{SignUp, SignUpDetails};
use crate::features::auth::form_input::{
    FormFailure, INVALID_EMAIL_MESSAGE, INVALID_NAME_MESSAGE, check_email, check_name, form_failure,
};
use crate::features::auth::handlers::continue_sign_in::RequestQuery;
use crate::features::auth::pages::{CheckEmailPage, SignUpPage};
use crate::features::authorization_requests::actions::find_page_brand::FindPageBrand;

const AGE_MESSAGE: &str = "Accounts is for people 16 or older.";
const TERMS_MESSAGE: &str = "Agree to the terms and privacy notice to create an account.";

#[derive(Deserialize)]
pub struct SignUpForm {
    pub request: Option<String>,
    pub invite_code: Option<String>,
    pub name: String,
    pub email: String,
    pub password: String,
    pub age_confirmed: Option<String>,
    pub terms_version: Option<String>,
}

#[derive(Deserialize)]
pub struct ResendForm {
    pub request: Option<String>,
    pub email: String,
}

pub async fn get_sign_up(
    State(app_state): State<AppState>,
    Query(request_query): Query<RequestQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(request_query.request.as_deref())
        .await?;
    Ok(render_page(
        StatusCode::OK,
        &SignUpPage {
            brand,
            needs_invite: !app_state.app_config.open_signups,
            invite_code: "",
            name: "",
            email: "",
            terms_version: &app_state.app_config.terms_version,
            error: None,
        },
    ))
}

pub async fn post_sign_up(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(sign_up_form): Form<SignUpForm>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(sign_up_form.request.as_deref())
        .await?;
    let refuse = |brand: Option<PageBrand>, error_message: &str, status_code: StatusCode| {
        render_page(
            status_code,
            &SignUpPage {
                brand,
                needs_invite: !app_state.app_config.open_signups,
                invite_code: sign_up_form.invite_code.as_deref().unwrap_or_default(),
                name: &sign_up_form.name,
                email: &sign_up_form.email,
                terms_version: &app_state.app_config.terms_version,
                error: Some(error_message),
            },
        )
    };
    let Some(name) = check_name(&sign_up_form.name) else {
        return Ok(refuse(
            brand,
            INVALID_NAME_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };
    let Some(email) = check_email(&sign_up_form.email) else {
        return Ok(refuse(
            brand,
            INVALID_EMAIL_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };
    if sign_up_form.age_confirmed.as_deref() != Some("yes") {
        return Ok(refuse(brand, AGE_MESSAGE, StatusCode::UNPROCESSABLE_ENTITY));
    }
    if sign_up_form.terms_version.as_deref() != Some(app_state.app_config.terms_version.as_str()) {
        return Ok(refuse(
            brand,
            TERMS_MESSAGE,
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }
    let sign_up_result = SignUp::new(&app_state)
        .execute(
            SignUpDetails {
                invite_code: sign_up_form.invite_code.as_deref(),
                name,
                email,
                password: Zeroizing::new(sign_up_form.password.clone()),
                signed_up_via_client_id: brand
                    .as_ref()
                    .map(|page_brand| page_brand.client_id.as_str()),
                request_id: brand
                    .as_ref()
                    .map(|page_brand| page_brand.request_id.as_str()),
            },
            &request_context,
        )
        .await;
    match sign_up_result {
        Ok(()) => Ok(render_page(
            StatusCode::OK,
            &CheckEmailPage {
                brand,
                email,
                notice: None,
            },
        )),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) => Ok(refuse(
                brand,
                &failure_message,
                StatusCode::UNPROCESSABLE_ENTITY,
            )),
            FormFailure::Throttled(throttle_message) => Ok(refuse(
                brand,
                &throttle_message,
                StatusCode::TOO_MANY_REQUESTS,
            )),
        },
    }
}

pub async fn post_resend_verification(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(resend_form): Form<ResendForm>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(resend_form.request.as_deref())
        .await?;
    let Some(email) = check_email(&resend_form.email) else {
        return Err(AppError::BadRequest(String::from(INVALID_EMAIL_MESSAGE)));
    };
    let resend_result = ResendVerificationEmail::new(&app_state)
        .execute(
            email,
            brand
                .as_ref()
                .map(|page_brand| page_brand.request_id.as_str()),
            &request_context,
        )
        .await;
    let (notice, status_code) = match resend_result {
        Ok(()) => (
            String::from("If that address is waiting to be confirmed, a new link is on its way."),
            StatusCode::OK,
        ),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) => {
                (failure_message, StatusCode::UNPROCESSABLE_ENTITY)
            }
            FormFailure::Throttled(throttle_message) => {
                (throttle_message, StatusCode::TOO_MANY_REQUESTS)
            }
        },
    };
    Ok(render_page(
        status_code,
        &CheckEmailPage {
            brand,
            email,
            notice: Some(&notice),
        },
    ))
}
