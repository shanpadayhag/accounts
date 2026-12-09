use axum::Router;
use axum::routing::{get, post};

use crate::core::state::AppState;
use crate::features::account::handlers::account_forms::{
    post_app_sign_out, post_email, post_name, post_password,
};
use crate::features::account::handlers::account_security_forms::{
    get_authenticator_setup, get_confirm_email, get_device_sign_out, get_sign_out_everywhere,
    post_authenticator_setup, post_confirm_email, post_delete_account, post_device_sign_out,
    post_recovery_codes, post_recovery_codes_saved, post_replace_authenticator,
    post_sign_out_everywhere,
};
use crate::features::account::handlers::get_account::get_account;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/account", get(get_account))
        .route("/account/name", post(post_name))
        .route("/account/email", post(post_email))
        .route(
            "/confirm-email",
            get(get_confirm_email).post(post_confirm_email),
        )
        .route("/account/password", post(post_password))
        .route(
            "/account/authenticator/replace",
            post(post_replace_authenticator),
        )
        .route(
            "/account/authenticator",
            get(get_authenticator_setup).post(post_authenticator_setup),
        )
        .route("/account/recovery-codes", post(post_recovery_codes))
        .route(
            "/account/recovery-codes/saved",
            post(post_recovery_codes_saved),
        )
        .route(
            "/account/devices/{session_id}/sign-out",
            get(get_device_sign_out).post(post_device_sign_out),
        )
        .route(
            "/account/sign-out-everywhere",
            get(get_sign_out_everywhere).post(post_sign_out_everywhere),
        )
        .route(
            "/account/apps/{client_id}/sign-out",
            post(post_app_sign_out),
        )
        .route("/account/delete", post(post_delete_account))
}
