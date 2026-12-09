use axum::http::StatusCode;
use data_encoding::BASE32_NOPAD;
use sqlx::PgPool;
use uuid::Uuid;

use crate::account::support::{
    grant_both_apps, page_error, post_account_form, queued_messages, second_browser,
    session_ids_newest_first,
};
use crate::support::{
    STRONG_PASSWORD, account_status, build_test_app, cookie_pair, current_totp_code,
    find_set_cookie, get_with_cookies, location, next_totp_code, response_text, set_cookie_headers,
    sign_in, sign_up_with_authenticator, text_between,
};

const NEW_PASSWORD: &str = "copper kettles hum beneath amber lanterns";

fn logout_rows_for(session_id: Uuid) -> Vec<(String, String, Option<Uuid>)> {
    vec![
        (
            String::from("daibx"),
            String::from("logout"),
            Some(session_id),
        ),
        (
            String::from("study-aid"),
            String::from("logout"),
            Some(session_id),
        ),
    ]
}

#[sqlx::test]
async fn changing_the_password_keeps_this_browser_and_signs_out_the_others_everywhere(
    db_pool: PgPool,
) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let other_browser = second_browser(
        &db_pool,
        &signed_in_person,
        &signed_in_person.recovery_codes[0],
    )
    .await;
    let other_session_id = session_ids_newest_first(&db_pool).await[0];
    grant_both_apps(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/password",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
            ("new_password", NEW_PASSWORD),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&response), "/account?notice=password");
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
    assert_eq!(
        account_status(&db_pool, &other_browser).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        queued_messages(&db_pool).await,
        logout_rows_for(other_session_id)
    );
    assert_eq!(
        location(&sign_in(&db_pool, &signed_in_person.email, NEW_PASSWORD, "").await),
        "/sign-in/code"
    );
    assert_eq!(
        sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "")
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[sqlx::test]
async fn a_wrong_password_or_a_weak_new_one_changes_nothing(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let wrong_password_response = post_account_form(
        &db_pool,
        "/account/password",
        &[
            ("password", "definitely not the right password"),
            ("code", &signed_in_person.recovery_codes[0]),
            ("new_password", NEW_PASSWORD),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    let weak_password_response = post_account_form(
        &db_pool,
        "/account/password",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[1]),
            ("new_password", "short"),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(
        page_error(wrong_password_response).await,
        "That password isn't right. Check it and try again."
    );
    assert_eq!(
        weak_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(page_error(weak_password_response).await.contains("15"));
    assert_eq!(
        location(&sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "").await),
        "/sign-in/code"
    );
}

async fn start_replacement(
    db_pool: &PgPool,
    session_cookies: &str,
    second_factor: &str,
) -> (String, Vec<u8>) {
    let start_response = post_account_form(
        db_pool,
        "/account/authenticator/replace",
        &[("password", STRONG_PASSWORD), ("code", second_factor)],
        session_cookies,
    )
    .await;
    assert_eq!(location(&start_response), "/account/authenticator");
    let challenge_cookie = cookie_pair(&find_set_cookie(
        &set_cookie_headers(&start_response),
        "__Host-accounts_challenge",
    ));
    let browser_cookies = format!("{session_cookies}; {challenge_cookie}");
    let setup_page = response_text(
        get_with_cookies(
            build_test_app(db_pool.clone()),
            "/account/authenticator",
            &browser_cookies,
        )
        .await,
    )
    .await;
    let manual_entry_key =
        text_between(&setup_page, "aria-label=\"Setup key\">", "</p>").replace(' ', "");
    let new_secret = BASE32_NOPAD
        .decode(manual_entry_key.as_bytes())
        .expect("a base32 key");
    (browser_cookies, new_secret)
}

#[sqlx::test]
async fn replacing_the_authenticator_swaps_the_secret_and_signs_out_the_others_everywhere(
    db_pool: PgPool,
) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let other_browser = second_browser(
        &db_pool,
        &signed_in_person,
        &signed_in_person.recovery_codes[0],
    )
    .await;
    let other_session_id = session_ids_newest_first(&db_pool).await[0];
    grant_both_apps(&db_pool).await;
    let (browser_cookies, new_secret) = start_replacement(
        &db_pool,
        &signed_in_person.session_cookies,
        &signed_in_person.recovery_codes[1],
    )
    .await;

    let confirm_response = post_account_form(
        &db_pool,
        "/account/authenticator",
        &[("code", &current_totp_code(&new_secret))],
        &browser_cookies,
    )
    .await;

    assert_eq!(location(&confirm_response), "/account?notice=authenticator");
    assert!(
        find_set_cookie(
            &set_cookie_headers(&confirm_response),
            "__Host-accounts_challenge"
        )
        .contains("Max-Age=0")
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
    assert_eq!(
        account_status(&db_pool, &other_browser).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        queued_messages(&db_pool).await,
        logout_rows_for(other_session_id)
    );
    let old_code_response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(
        old_code_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "the old app's codes stop working"
    );
}

#[sqlx::test]
async fn a_wrong_code_for_the_new_app_keeps_the_old_one(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let (browser_cookies, _) = start_replacement(
        &db_pool,
        &signed_in_person.session_cookies,
        &signed_in_person.recovery_codes[0],
    )
    .await;

    let confirm_response = post_account_form(
        &db_pool,
        "/account/authenticator",
        &[("code", "000000")],
        &browser_cookies,
    )
    .await;

    assert_eq!(confirm_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(response_text(confirm_response).await.contains("Setup key"));
    let old_code_response = post_account_form(
        &db_pool,
        "/account/recovery-codes",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(old_code_response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn starting_a_replacement_needs_the_password_and_a_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/authenticator/replace",
        &[("password", STRONG_PASSWORD), ("code", "123")],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(set_cookie_headers(&response).is_empty());
    let no_step_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        "/account/authenticator",
        &signed_in_person.session_cookies,
    )
    .await;
    assert_eq!(location(&no_step_response), "/account#authenticator");
}
