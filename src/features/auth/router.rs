use axum::Router;
use axum::routing::{get, post};

use crate::core::state::AppState;
use crate::features::auth::handlers::{
    authenticator_setup, password_reset, recovery_codes_saved, sign_in, sign_in_code, sign_out,
    sign_up, verify_email,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/sign-up",
            get(sign_up::get_sign_up).post(sign_up::post_sign_up),
        )
        .route(
            "/sign-up/verify/resend",
            post(sign_up::post_resend_verification),
        )
        .route(
            "/verify-email",
            get(verify_email::get_verify_email).post(verify_email::post_verify_email),
        )
        .route(
            "/sign-in",
            get(sign_in::get_sign_in).post(sign_in::post_sign_in),
        )
        .route(
            "/sign-in/authenticator",
            get(authenticator_setup::get_authenticator_setup)
                .post(authenticator_setup::post_authenticator_setup),
        )
        .route(
            "/sign-in/code",
            get(sign_in_code::get_enter_code).post(sign_in_code::post_enter_code),
        )
        .route(
            "/sign-in/recovery-code",
            get(sign_in_code::get_enter_recovery_code).post(sign_in_code::post_enter_recovery_code),
        )
        .route(
            "/sign-in/recovery-codes/saved",
            post(recovery_codes_saved::post_recovery_codes_saved),
        )
        .route(
            "/forgot-password",
            get(password_reset::get_forgot_password).post(password_reset::post_forgot_password),
        )
        .route(
            "/reset-password",
            get(password_reset::get_reset_password).post(password_reset::post_reset_password),
        )
        .route("/sign-out", post(sign_out::post_sign_out))
}
