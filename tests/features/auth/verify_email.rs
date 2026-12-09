use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    build_test_app, form_error, get, latest_link_token, location, post_form, recorded_event_types,
    response_text, set_cookie_headers, sign_up, unique_email,
};

async fn sign_up_and_read_link_token(db_pool: &PgPool, email: &str) -> String {
    sign_up(db_pool, email).await;
    latest_link_token(email, 1).await
}

#[sqlx::test]
async fn opening_the_link_shows_a_confirm_button_without_spending_the_token(db_pool: PgPool) {
    let email = unique_email();
    let link_token = sign_up_and_read_link_token(&db_pool, &email).await;

    let response = get(
        build_test_app(db_pool.clone()),
        &format!("/verify-email?token={link_token}"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response_text(response)
            .await
            .contains(&format!("value=\"{link_token}\""))
    );
    let unverified_user = FindUserByEmail::new(&db_pool)
        .execute(&email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert!(!unverified_user.is_email_verified);
}

#[sqlx::test]
async fn confirming_marks_the_email_verified_and_starts_authenticator_setup(db_pool: PgPool) {
    let email = unique_email();
    let link_token = sign_up_and_read_link_token(&db_pool, &email).await;

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/verify-email",
        &[("token", &link_token)],
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/authenticator");
    let set_cookies = set_cookie_headers(&response);
    let challenge_cookie = set_cookies
        .iter()
        .find(|set_cookie| set_cookie.starts_with("__Host-accounts_challenge="))
        .expect("a challenge cookie should be set");
    for cookie_attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=300",
    ] {
        assert!(
            challenge_cookie.contains(cookie_attribute),
            "missing {cookie_attribute} in {challenge_cookie}"
        );
    }
    let verified_user = FindUserByEmail::new(&db_pool)
        .execute(&email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert!(verified_user.is_email_verified);
    assert!(
        recorded_event_types(&db_pool, &email)
            .await
            .contains(&SecurityEventType::EmailVerified)
    );
}

#[sqlx::test]
async fn a_used_an_expired_and_an_unknown_link_get_the_same_message(db_pool: PgPool) {
    let used_link_token = sign_up_and_read_link_token(&db_pool, &unique_email()).await;
    post_form(
        build_test_app(db_pool.clone()),
        "/verify-email",
        &[("token", &used_link_token)],
        "",
    )
    .await;
    let expired_link_token = sign_up_and_read_link_token(&db_pool, &unique_email()).await;
    sqlx::query("UPDATE accounts.email_tokens SET expires_at = now() - interval '1 minute' WHERE used_at IS NULL")
        .execute(&db_pool)
        .await
        .expect("expiring the link should succeed");

    let mut error_messages = Vec::new();
    for refused_token in [
        used_link_token.as_str(),
        expired_link_token.as_str(),
        "qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw",
    ] {
        let response = post_form(
            build_test_app(db_pool.clone()),
            "/verify-email",
            &[("token", refused_token)],
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(set_cookie_headers(&response).is_empty());
        error_messages.push(form_error(&response_text(response).await));
    }

    error_messages.dedup();
    assert_eq!(
        error_messages.len(),
        1,
        "messages differ: {error_messages:?}"
    );
    assert!(error_messages[0].contains("ask for a new one"));
}
