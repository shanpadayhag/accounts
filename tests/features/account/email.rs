use accounts::features::security_log::entities::security_event::SecurityEventType;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::account::support::{page_error, post_account_form};
use crate::auth::password_reset::{complete_reset, reset_link_token};
use crate::support::{
    STRONG_PASSWORD, build_test_app, count_emails_after_a_pause, get, get_with_cookies,
    latest_link_token, location, next_totp_code, recorded_event_types, response_text, sign_in,
    sign_up_with_authenticator, unique_email, wrong_code_for,
};

async fn profile_page(db_pool: &PgPool, cookie_header: &str) -> String {
    response_text(
        get_with_cookies(build_test_app(db_pool.clone()), "/account", cookie_header).await,
    )
    .await
}

#[sqlx::test]
async fn a_new_email_gets_a_link_and_takes_over_only_once_confirmed(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let new_email = unique_email();

    let request_response = post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&request_response), "/account?notice=email-link");
    let link_token = latest_link_token(&new_email, 1).await;
    assert!(
        profile_page(&db_pool, &signed_in_person.session_cookies)
            .await
            .contains(&signed_in_person.email)
    );
    let confirm_page = response_text(
        get(
            build_test_app(db_pool.clone()),
            &format!("/confirm-email?token={link_token}"),
        )
        .await,
    )
    .await;
    assert!(confirm_page.contains(&signed_in_person.email) && confirm_page.contains(&new_email));
    let confirm_response =
        post_account_form(&db_pool, "/confirm-email", &[("token", &link_token)], "").await;
    assert_eq!(location(&confirm_response), "/account?notice=email");
    assert!(
        profile_page(&db_pool, &signed_in_person.session_cookies)
            .await
            .contains(&new_email)
    );
    let reused_response =
        post_account_form(&db_pool, "/confirm-email", &[("token", &link_token)], "").await;
    assert_eq!(reused_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        recorded_event_types(&db_pool, &new_email)
            .await
            .contains(&SecurityEventType::EmailChanged)
    );
}

#[sqlx::test]
async fn confirming_a_new_email_cancels_a_reset_link_sent_to_the_old_one(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let new_email = unique_email();
    let old_reset_token = reset_link_token(&db_pool, &signed_in_person).await;
    post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    let change_token = latest_link_token(&new_email, 1).await;
    post_account_form(&db_pool, "/confirm-email", &[("token", &change_token)], "").await;

    let reset_response = complete_reset(
        &db_pool,
        &old_reset_token,
        "copper kettles hum beneath amber lanterns",
    )
    .await;

    assert_eq!(reset_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        location(&sign_in(&db_pool, &new_email, STRONG_PASSWORD, "").await),
        "/sign-in/code"
    );
}

#[sqlx::test]
async fn a_recovery_code_works_instead_of_an_authenticator_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let new_email = unique_email();

    let response = post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[0]),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&response), "/account?notice=email-link");
    latest_link_token(&new_email, 1).await;
}

#[sqlx::test]
async fn a_wrong_password_or_code_sends_nothing(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let new_email = unique_email();

    let wrong_password_response = post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", "not the password at all, sorry"),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    let wrong_code_response = post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", STRONG_PASSWORD),
            (
                "code",
                &wrong_code_for(&next_totp_code(&signed_in_person.totp_secret)),
            ),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(
        wrong_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        page_error(wrong_password_response).await,
        "That password isn't right. Check it and try again."
    );
    assert_eq!(
        wrong_code_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(
        page_error(wrong_code_response)
            .await
            .starts_with("That code didn't work.")
    );
    assert_eq!(count_emails_after_a_pause(&new_email).await, 0);
}

#[sqlx::test]
async fn a_taken_address_gets_the_same_answer_and_no_email(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let other_person = sign_up_with_authenticator(&db_pool).await;
    let emails_before = count_emails_after_a_pause(&other_person.email).await;

    let response = post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &other_person.email),
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[0]),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&response), "/account?notice=email-link");
    assert_eq!(
        count_emails_after_a_pause(&other_person.email).await,
        emails_before
    );
}

#[sqlx::test]
async fn confirming_after_the_address_was_taken_keeps_the_old_email(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let new_email = unique_email();
    post_account_form(
        &db_pool,
        "/account/email",
        &[
            ("email", &new_email),
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[0]),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    let link_token = latest_link_token(&new_email, 1).await;
    sqlx::query(
        "INSERT INTO accounts.users (id, security_ref, name, email, password_hash, terms_version, terms_presented_at)
         VALUES (gen_random_uuid(), gen_random_uuid(), 'Someone Else', $1, 'unused', 'test-terms-1', now())",
    )
    .bind(&new_email)
    .execute(&db_pool)
    .await
    .expect("seeding the other account should succeed");

    let response =
        post_account_form(&db_pool, "/confirm-email", &[("token", &link_token)], "").await;

    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        profile_page(&db_pool, &signed_in_person.session_cookies)
            .await
            .contains(&signed_in_person.email)
    );
}

#[sqlx::test]
async fn an_unknown_link_gets_the_error_page(db_pool: PgPool) {
    let get_response = get(
        build_test_app(db_pool.clone()),
        "/confirm-email?token=made-up",
    )
    .await;
    let post_response =
        post_account_form(&db_pool, "/confirm-email", &[("token", "made-up")], "").await;

    assert_eq!(get_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(post_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        response_text(post_response)
            .await
            .contains("This link doesn")
    );
}
