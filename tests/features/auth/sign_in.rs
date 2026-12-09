use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, Params, Version};
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    STRONG_PASSWORD, account_status, build_test_app, cookie_pair, enter_code, find_set_cookie,
    form_error, get_with_cookies, location, next_totp_code, recorded_event_types, response_text,
    run_statement, session_cookie_header, set_cookie_headers, sign_in, sign_in_to_code_step,
    sign_up, sign_up_with_authenticator, start_authenticator_setup, unique_email,
};

const WRONG_PASSWORD: &str = "seven quiet docks drift past a violet lantern";

async fn remember_this_device(db_pool: &PgPool, email: &str, totp_secret: &[u8]) -> String {
    let challenge_cookie = sign_in_to_code_step(db_pool, email).await;
    let code_response = enter_code(
        db_pool,
        &challenge_cookie,
        &next_totp_code(totp_secret),
        true,
    )
    .await;
    assert_eq!(code_response.status(), StatusCode::SEE_OTHER);
    cookie_pair(&find_set_cookie(
        &set_cookie_headers(&code_response),
        "__Host-accounts_device",
    ))
}

#[sqlx::test]
async fn the_sign_in_page_renders(db_pool: PgPool) {
    let response = crate::support::get(build_test_app(db_pool), "/sign-in").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response_text(response)
            .await
            .contains("action=\"/sign-in\"")
    );
}

#[sqlx::test]
async fn a_correct_password_asks_for_a_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "").await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/code");
    let set_cookies = set_cookie_headers(&response);
    assert!(find_set_cookie(&set_cookies, "__Host-accounts_challenge").contains("Max-Age=300"));
    assert!(
        !set_cookies
            .iter()
            .any(|set_cookie| set_cookie.starts_with("__Host-accounts_access=")),
        "no session before the code step"
    );
}

#[sqlx::test]
async fn a_wrong_password_and_an_unknown_email_get_the_same_answer(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let wrong_password_response =
        sign_in(&db_pool, &signed_in_person.email, WRONG_PASSWORD, "").await;
    let unknown_email_response = sign_in(&db_pool, &unique_email(), STRONG_PASSWORD, "").await;

    assert_eq!(
        wrong_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        unknown_email_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let wrong_password_message = form_error(&response_text(wrong_password_response).await);
    assert_eq!(
        form_error(&response_text(unknown_email_response).await),
        wrong_password_message
    );
    assert!(wrong_password_message.contains("match"));
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::SignInFailed)
    );
}

#[sqlx::test]
async fn an_unverified_account_hears_about_its_email_only_after_a_correct_password(
    db_pool: PgPool,
) {
    let email = unique_email();
    sign_up(&db_pool, &email).await;

    let wrong_password_response = sign_in(&db_pool, &email, WRONG_PASSWORD, "").await;
    let correct_password_response = sign_in(&db_pool, &email, STRONG_PASSWORD, "").await;

    assert_eq!(
        wrong_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(correct_password_response.status(), StatusCode::OK);
    assert!(set_cookie_headers(&correct_password_response).is_empty());
    assert!(
        response_text(correct_password_response)
            .await
            .contains("Confirm your email first")
    );
}

#[sqlx::test]
async fn an_account_that_never_finished_setup_goes_back_to_authenticator_setup(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;

    let response = sign_in(&db_pool, &setup_start.email, STRONG_PASSWORD, "").await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/authenticator");
    let challenge_cookie = cookie_pair(&find_set_cookie(
        &set_cookie_headers(&response),
        "__Host-accounts_challenge",
    ));
    let setup_response = get_with_cookies(
        build_test_app(db_pool),
        "/sign-in/authenticator",
        &challenge_cookie,
    )
    .await;
    assert_eq!(setup_response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn a_remembered_device_skips_the_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let device_cookie = remember_this_device(
        &db_pool,
        &signed_in_person.email,
        &signed_in_person.totp_secret,
    )
    .await;

    let response = sign_in(
        &db_pool,
        &signed_in_person.email,
        STRONG_PASSWORD,
        &device_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/account");
    assert_eq!(
        account_status(
            &db_pool,
            &session_cookie_header(&set_cookie_headers(&response))
        )
        .await,
        StatusCode::OK
    );
    let sign_in_count = recorded_event_types(&db_pool, &signed_in_person.email)
        .await
        .into_iter()
        .filter(|event_type| *event_type == SecurityEventType::SignInSucceeded)
        .count();
    assert_eq!(sign_in_count, 2);
}

#[sqlx::test]
async fn a_device_past_30_days_asks_for_a_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let device_cookie = remember_this_device(
        &db_pool,
        &signed_in_person.email,
        &signed_in_person.totp_secret,
    )
    .await;
    run_statement(
        &db_pool,
        "UPDATE accounts.remembered_devices SET expires_at = now() - interval '1 minute'",
    )
    .await;

    let response = sign_in(
        &db_pool,
        &signed_in_person.email,
        STRONG_PASSWORD,
        &device_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/code");
}

#[sqlx::test]
async fn a_device_remembered_for_another_account_asks_for_a_code(db_pool: PgPool) {
    let device_owner = sign_up_with_authenticator(&db_pool).await;
    let other_person = sign_up_with_authenticator(&db_pool).await;
    let device_cookie =
        remember_this_device(&db_pool, &device_owner.email, &device_owner.totp_secret).await;

    let response = sign_in(
        &db_pool,
        &other_person.email,
        STRONG_PASSWORD,
        &device_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/code");
}

#[sqlx::test]
async fn repeated_failures_are_throttled(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    for _ in 0..6 {
        let failed_response = sign_in(&db_pool, &signed_in_person.email, WRONG_PASSWORD, "").await;
        assert_eq!(failed_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    let blocked_response = sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "").await;

    assert_eq!(blocked_response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response_text(blocked_response)
            .await
            .contains("Too many attempts")
    );
}

#[sqlx::test]
async fn a_password_stored_with_outdated_settings_is_rehashed(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let outdated_params = Params::new(8192, 1, 1, None).expect("valid outdated settings");
    let outdated_hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, outdated_params)
        .hash_password(STRONG_PASSWORD.as_bytes())
        .expect("hashing should succeed")
        .to_string();
    sqlx::query("UPDATE accounts.users SET password_hash = $1")
        .bind(&outdated_hash)
        .execute(&db_pool)
        .await
        .expect("storing the outdated hash should succeed");

    let response = sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "").await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let rehashed_user = FindUserByEmail::new(&db_pool)
        .execute(&signed_in_person.email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert_ne!(rehashed_user.password_hash, outdated_hash);
    assert!(
        rehashed_user.password_hash.contains("m=19456,t=2,p=1"),
        "{}",
        rehashed_user.password_hash
    );
}
