use accounts::features::security_log::entities::security_event::SecurityEventType;
use axum::body::Body;
use axum::http::{Response, StatusCode};
use sqlx::PgPool;

use crate::support::{
    account_status, build_test_app, enter_code, find_set_cookie, location, next_totp_code,
    post_form, recorded_event_types, response_text, session_cookie_header, set_cookie_headers,
    sign_in_to_code_step, sign_up_with_authenticator,
};

async fn enter_recovery_code(
    db_pool: &PgPool,
    challenge_cookie: &str,
    recovery_code: &str,
) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/recovery-code",
        &[("recovery_code", recovery_code)],
        challenge_cookie,
    )
    .await
}

#[sqlx::test]
async fn an_authenticator_code_signs_in(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let challenge_cookie = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;

    let response = enter_code(
        &db_pool,
        &challenge_cookie,
        &next_totp_code(&signed_in_person.totp_secret),
        false,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/account");
    let set_cookies = set_cookie_headers(&response);
    assert!(find_set_cookie(&set_cookies, "__Host-accounts_access").contains("Max-Age=900"));
    assert!(find_set_cookie(&set_cookies, "__Host-accounts_refresh").contains("Max-Age=604800"));
    assert!(find_set_cookie(&set_cookies, "__Host-accounts_challenge").contains("Max-Age=0"));
    assert!(
        !set_cookies
            .iter()
            .any(|set_cookie| set_cookie.starts_with("__Host-accounts_device=")),
        "the device is only remembered when ticked"
    );
    assert_eq!(
        account_status(&db_pool, &session_cookie_header(&set_cookies)).await,
        StatusCode::OK
    );
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::SignInSucceeded)
    );
}

#[sqlx::test]
async fn an_authenticator_code_that_was_already_used_is_refused(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let used_code = next_totp_code(&signed_in_person.totp_secret);
    let first_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let first_response = enter_code(&db_pool, &first_challenge, &used_code, false).await;
    assert_eq!(first_response.status(), StatusCode::SEE_OTHER);

    let second_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let reused_response = enter_code(&db_pool, &second_challenge, &used_code, false).await;

    assert_eq!(reused_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test]
async fn a_recovery_code_signs_in_once_however_it_is_typed(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let typed_recovery_code = signed_in_person.recovery_codes[0]
        .replace('-', "")
        .to_lowercase();
    let first_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;

    let first_response =
        enter_recovery_code(&db_pool, &first_challenge, &typed_recovery_code).await;

    assert_eq!(first_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&first_response), "/account");
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::RecoveryCodeUsed)
    );
    let second_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let reused_response = enter_recovery_code(
        &db_pool,
        &second_challenge,
        &signed_in_person.recovery_codes[0],
    )
    .await;
    assert_eq!(reused_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        response_text(reused_response)
            .await
            .contains("name=\"recovery_code\"")
    );
    let another_response = enter_recovery_code(
        &db_pool,
        &second_challenge,
        &signed_in_person.recovery_codes[1],
    )
    .await;
    assert_eq!(another_response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn ticking_remember_keeps_the_device_for_30_days(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let challenge_cookie = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;

    let response = enter_code(
        &db_pool,
        &challenge_cookie,
        &next_totp_code(&signed_in_person.totp_secret),
        true,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let device_cookie = find_set_cookie(&set_cookie_headers(&response), "__Host-accounts_device");
    for cookie_attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=2592000",
    ] {
        assert!(
            device_cookie.contains(cookie_attribute),
            "missing {cookie_attribute} in {device_cookie}"
        );
    }
}

#[sqlx::test]
async fn signing_in_again_ends_the_session_this_browser_already_had(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let challenge_cookie = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;

    let response = enter_code(
        &db_pool,
        &format!("{}; {challenge_cookie}", signed_in_person.session_cookies),
        &next_totp_code(&signed_in_person.totp_secret),
        false,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let new_session_cookies = session_cookie_header(&set_cookie_headers(&response));
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &new_session_cookies).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn the_code_pages_send_a_browser_without_a_challenge_back_to_sign_in(db_pool: PgPool) {
    let unknown_challenge = "__Host-accounts_challenge=qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw";
    let code_response = enter_code(&db_pool, unknown_challenge, "123456", false).await;
    let recovery_response =
        enter_recovery_code(&db_pool, unknown_challenge, "ABCD-EFGH-JKLM").await;
    let page_response =
        crate::support::get_with_cookies(build_test_app(db_pool.clone()), "/sign-in/code", "")
            .await;

    for response in [code_response, recovery_response, page_response] {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response), "/sign-in");
    }
}

#[sqlx::test]
async fn wrong_codes_are_throttled_across_challenges(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let first_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    for _ in 0..5 {
        let wrong_response = enter_code(&db_pool, &first_challenge, "000000", false).await;
        assert_eq!(wrong_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    let sixth_on_first = enter_code(&db_pool, &first_challenge, "000000", false).await;
    assert_eq!(sixth_on_first.status(), StatusCode::SEE_OTHER);

    let second_challenge = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let wrong_on_second = enter_code(&db_pool, &second_challenge, "000000", false).await;
    assert_eq!(wrong_on_second.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let blocked_response = enter_code(
        &db_pool,
        &second_challenge,
        &next_totp_code(&signed_in_person.totp_secret),
        false,
    )
    .await;

    assert_eq!(blocked_response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response_text(blocked_response)
            .await
            .contains("Too many attempts")
    );
}
