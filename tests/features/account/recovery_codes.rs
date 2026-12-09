use axum::http::StatusCode;
use sqlx::PgPool;

use crate::account::support::post_account_form;
use crate::support::{
    STRONG_PASSWORD, location, next_totp_code, read_recovery_codes, response_text,
    sign_up_with_authenticator,
};

#[sqlx::test]
async fn new_codes_are_shown_once_and_every_old_one_stops_working(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let new_codes = read_recovery_codes(&response_text(response).await);
    assert_eq!(new_codes.len(), 10);
    assert!(
        new_codes
            .iter()
            .all(|new_code| !signed_in_person.recovery_codes.contains(new_code))
    );
    let old_code_response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[0]),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(old_code_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let new_code_response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[("password", STRONG_PASSWORD), ("code", &new_codes[0])],
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(new_code_response.status(), StatusCode::OK);
    let saved_response = post_account_form(
        &db_pool,
        "/account/recovery-codes/saved",
        &[("saved", "yes")],
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(location(&saved_response), "/account?notice=recovery-codes");
}

#[sqlx::test]
async fn new_codes_need_the_password_and_a_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[("password", STRONG_PASSWORD), ("code", "")],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        !response_text(response)
            .await
            .contains("aria-label=\"Recovery codes\"")
    );
}
