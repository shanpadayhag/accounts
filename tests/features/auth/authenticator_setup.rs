use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    account_status, build_test_app, current_totp_code, find_set_cookie, get_with_cookies, location,
    post_form, read_pending_totp_secret, read_recovery_codes, recorded_event_types, response_text,
    run_statement, session_cookie_header, set_cookie_headers, start_authenticator_setup,
    text_between, wrong_code_for,
};

fn assert_host_cookie(set_cookie: &str, expected_max_age: &str) {
    for cookie_attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/",
        expected_max_age,
    ] {
        assert!(
            set_cookie.contains(cookie_attribute),
            "missing {cookie_attribute} in {set_cookie}"
        );
    }
}

#[sqlx::test]
async fn the_setup_page_shows_a_qr_code_and_the_key_for_typing_in(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;

    let response = get_with_cookies(
        build_test_app(db_pool),
        "/sign-in/authenticator",
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let setup_page = response_text(response).await;
    let manual_entry_key = text_between(&setup_page, "aria-label=\"Setup key\">", "</p>");
    assert_eq!(manual_entry_key.split(' ').count(), 8);
    assert!(text_between(&setup_page, "<div class=\"qr\">", "</div>").starts_with("<svg"));
    assert!(!setup_page.contains("otpauth://"));
}

#[sqlx::test]
async fn the_setup_page_sends_a_browser_without_a_challenge_back_to_sign_in(db_pool: PgPool) {
    for challenge_cookie in [
        "",
        "__Host-accounts_challenge=qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw",
    ] {
        let response = get_with_cookies(
            build_test_app(db_pool.clone()),
            "/sign-in/authenticator",
            challenge_cookie,
        )
        .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response), "/sign-in");
    }
}

#[sqlx::test]
async fn turning_it_on_signs_in_and_shows_ten_recovery_codes_once(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;
    let totp_secret = read_pending_totp_secret(&db_pool, &setup_start.challenge_cookie).await;

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/authenticator",
        &[("code", &current_totp_code(&totp_secret))],
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let set_cookies = set_cookie_headers(&response);
    assert_host_cookie(
        &find_set_cookie(&set_cookies, "__Host-accounts_access"),
        "Max-Age=900",
    );
    assert_host_cookie(
        &find_set_cookie(&set_cookies, "__Host-accounts_refresh"),
        "Max-Age=604800",
    );
    assert_host_cookie(
        &find_set_cookie(&set_cookies, "__Host-accounts_challenge"),
        "Max-Age=0",
    );
    let recovery_codes = read_recovery_codes(&response_text(response).await);
    assert_eq!(recovery_codes.len(), 10);
    for recovery_code in &recovery_codes {
        assert_eq!(recovery_code.len(), 14, "{recovery_code}");
        assert_eq!(recovery_code.matches('-').count(), 2, "{recovery_code}");
        for set_cookie in &set_cookies {
            assert!(!set_cookie.contains(recovery_code.as_str()));
        }
    }
    let mut distinct_codes = recovery_codes.clone();
    distinct_codes.sort();
    distinct_codes.dedup();
    assert_eq!(distinct_codes.len(), 10);
    assert_eq!(
        account_status(&db_pool, &session_cookie_header(&set_cookies)).await,
        StatusCode::OK
    );
    let set_up_user = FindUserByEmail::new(&db_pool)
        .execute(&setup_start.email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert!(set_up_user.is_mfa_enabled);
    assert!(
        recorded_event_types(&db_pool, &setup_start.email)
            .await
            .contains(&SecurityEventType::MfaSetUp)
    );
    let logged_details: Vec<String> =
        sqlx::query_scalar("SELECT details::text FROM accounts.security_events")
            .fetch_all(&db_pool)
            .await
            .expect("reading the log should succeed");
    for recovery_code in &recovery_codes {
        assert!(
            logged_details
                .iter()
                .all(|logged_detail| !logged_detail.contains(recovery_code.as_str()))
        );
    }
}

#[sqlx::test]
async fn a_challenge_that_already_succeeded_cannot_turn_it_on_again(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;
    let totp_secret = read_pending_totp_secret(&db_pool, &setup_start.challenge_cookie).await;
    let entered_code = current_totp_code(&totp_secret);
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/authenticator",
        &[("code", &entered_code)],
        &setup_start.challenge_cookie,
    )
    .await;

    let response = post_form(
        build_test_app(db_pool),
        "/sign-in/authenticator",
        &[("code", &entered_code)],
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in");
}

#[sqlx::test]
async fn the_fifth_wrong_code_starts_over(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;
    let totp_secret = read_pending_totp_secret(&db_pool, &setup_start.challenge_cookie).await;

    for wrong_try in 1..=5 {
        let wrong_response = post_form(
            build_test_app(db_pool.clone()),
            "/sign-in/authenticator",
            &[("code", &wrong_code_for(&current_totp_code(&totp_secret)))],
            &setup_start.challenge_cookie,
        )
        .await;
        if wrong_try == 5 {
            assert_eq!(wrong_response.status(), StatusCode::SEE_OTHER);
            assert_eq!(location(&wrong_response), "/sign-in");
        } else {
            assert_eq!(wrong_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert!(
                response_text(wrong_response)
                    .await
                    .contains("That code didn&#39;t work")
            );
        }
    }

    let correct_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/authenticator",
        &[("code", &current_totp_code(&totp_secret))],
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(correct_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&correct_response), "/sign-in");
    let set_up_user = FindUserByEmail::new(&db_pool)
        .execute(&setup_start.email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert!(!set_up_user.is_mfa_enabled);
}

#[sqlx::test]
async fn an_expired_challenge_starts_over(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;
    let totp_secret = read_pending_totp_secret(&db_pool, &setup_start.challenge_cookie).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.auth_challenges SET expires_at = now() - interval '1 minute'",
    )
    .await;

    let response = post_form(
        build_test_app(db_pool),
        "/sign-in/authenticator",
        &[("code", &current_totp_code(&totp_secret))],
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in");
}

#[sqlx::test]
async fn a_code_that_is_not_six_digits_is_refused_on_the_page(db_pool: PgPool) {
    let setup_start = start_authenticator_setup(&db_pool).await;

    let response = post_form(
        build_test_app(db_pool),
        "/sign-in/authenticator",
        &[("code", "12ab")],
        &setup_start.challenge_cookie,
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        response_text(response)
            .await
            .contains("aria-label=\"Setup key\"")
    );
}

#[sqlx::test]
async fn saving_the_recovery_codes_continues_to_the_account_page(db_pool: PgPool) {
    let signed_in_person = crate::support::sign_up_with_authenticator(&db_pool).await;

    let response = post_form(
        build_test_app(db_pool),
        "/sign-in/recovery-codes/saved",
        &[("saved", "yes")],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/account");
}
