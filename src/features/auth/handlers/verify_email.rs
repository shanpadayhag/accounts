use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use crate::core::error::AppError;
use crate::core::page::{
    allowing_redirect_to_app, redirect_with_cookies, render_page, with_request_query,
};
use crate::core::request_context::RequestContext;
use crate::core::state::AppState;
use crate::features::auth::actions::verify_email::VerifyEmail;
use crate::features::auth::form_input::{FormFailure, form_failure};
use crate::features::auth::handlers::continue_sign_in::challenge_cookie;
use crate::features::auth::pages::{SignInPage, VerifyEmailPage};
use crate::features::authorization_requests::actions::find_page_brand::FindPageBrand;

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: Option<String>,
    pub request: Option<String>,
}

#[derive(Deserialize)]
pub struct VerifyEmailForm {
    pub token: String,
    pub request: Option<String>,
}

pub async fn get_verify_email(
    State(app_state): State<AppState>,
    Query(verify_query): Query<VerifyEmailQuery>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(verify_query.request.as_deref())
        .await?;
    Ok(render_page(
        StatusCode::OK,
        &VerifyEmailPage {
            brand,
            token: verify_query.token.as_deref().unwrap_or_default(),
        },
    ))
}

pub async fn post_verify_email(
    State(app_state): State<AppState>,
    request_context: RequestContext,
    Form(verify_form): Form<VerifyEmailForm>,
) -> Result<Response, AppError> {
    let brand = FindPageBrand::new(&app_state.db_pool)
        .execute(verify_form.request.as_deref())
        .await?;
    match VerifyEmail::new(&app_state)
        .execute(verify_form.token.trim(), &request_context)
        .await
    {
        Ok(challenge_token) => Ok(redirect_with_cookies(
            &with_request_query("/sign-in/authenticator", brand.as_ref()),
            vec![challenge_cookie(&challenge_token)],
        )),
        Err(auth_error) => match form_failure(auth_error)? {
            FormFailure::Message(failure_message) | FormFailure::Throttled(failure_message) => {
                let app_origin = brand
                    .as_ref()
                    .map(|page_brand| page_brand.app_origin.clone());
                Ok(allowing_redirect_to_app(
                    render_page(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &SignInPage {
                            brand,
                            email: "",
                            notice: None,
                            error: Some(&failure_message),
                        },
                    ),
                    app_origin.as_deref(),
                ))
            }
        },
    }
}
