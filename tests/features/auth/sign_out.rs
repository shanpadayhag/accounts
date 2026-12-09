use accounts::features::security_log::entities::security_event::SecurityEventType;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    STRONG_PASSWORD, account_status, build_test_app, cookie_pair, enter_code, find_set_cookie,
    location, next_totp_code, post_form, recorded_event_types, refresh_cookie_only,
    session_cookie_header, set_cookie_headers, sign_in, sign_in_to_code_step,
    sign_up_with_authenticator,
};

#[sqlx::test]
async fn sign_out_ends_this_session_only_and_keeps_the_remembered_device(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let challenge_cookie = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let code_response = enter_code(
        &db_pool,
        &challenge_cookie,
        &next_totp_code(&signed_in_person.totp_secret),
        true,
    )
    .await;
    let code_cookies = set_cookie_headers(&code_response);
    let second_session_cookies = session_cookie_header(&code_cookies);
    let device_cookie = cookie_pair(&find_set_cookie(&code_cookies, "__Host-accounts_device"));

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-out",
        &[],
        &second_session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in");
    let set_cookies = set_cookie_headers(&response);
    for cookie_name in ["__Host-accounts_access", "__Host-accounts_refresh"] {
        assert!(find_set_cookie(&set_cookies, cookie_name).contains("Max-Age=0"));
    }
    assert!(
        !set_cookies
            .iter()
            .any(|set_cookie| set_cookie.starts_with("__Host-accounts_device=")),
        "sign-out keeps the remembered device"
    );
    assert_eq!(
        account_status(&db_pool, &second_session_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &refresh_cookie_only(&second_session_cookies)).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK,
        "only this session ends"
    );
    let device_sign_in = sign_in(
        &db_pool,
        &signed_in_person.email,
        STRONG_PASSWORD,
        &device_cookie,
    )
    .await;
    assert_eq!(location(&device_sign_in), "/account");
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::SessionRevoked)
    );
}

#[sqlx::test]
async fn sign_out_without_a_session_goes_to_sign_in(db_pool: PgPool) {
    let response = post_form(build_test_app(db_pool), "/sign-out", &[], "").await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in");
}

#[sqlx::test]
async fn sign_out_tells_every_app_the_person_used_which_session_ended(db_pool: PgPool) {
    crate::support::register_app(
        &db_pool,
        "daibx",
        "DaiBX",
        crate::support::DAIBX_CALLBACK,
        None,
    )
    .await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    crate::support::run_statement(
        &db_pool,
        "INSERT INTO accounts.client_grants (user_id, client_id) SELECT id, 'daibx' FROM accounts.users",
    )
    .await;

    post_form(
        build_test_app(db_pool.clone()),
        "/sign-out",
        &[],
        &signed_in_person.session_cookies,
    )
    .await;

    let logout_rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT app_messages.client_id, app_messages.sid = accounts_sessions.id
         FROM accounts.app_messages
         JOIN accounts.accounts_sessions ON accounts_sessions.revoked_reason = 'signed_out'
         WHERE app_messages.kind = 'logout'",
    )
    .fetch_all(&db_pool)
    .await
    .expect("the outbox should read");
    assert_eq!(logout_rows, [(String::from("daibx"), true)]);
}
