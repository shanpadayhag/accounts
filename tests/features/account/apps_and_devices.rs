use axum::http::StatusCode;
use sqlx::PgPool;

use crate::account::support::{
    grant_both_apps, post_account_form, queued_messages, second_browser, session_ids_newest_first,
};
use crate::support::{
    STRONG_PASSWORD, account_status, build_test_app, count_rows, find_set_cookie, form_error,
    get_with_cookies, location, response_text, set_cookie_headers, sign_up_with_authenticator,
};

#[sqlx::test]
async fn signing_out_another_device_needs_the_password_and_ends_only_that_one(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let other_browser = second_browser(
        &db_pool,
        &signed_in_person,
        &signed_in_person.recovery_codes[0],
    )
    .await;
    let other_session_id = session_ids_newest_first(&db_pool).await[0];
    grant_both_apps(&db_pool).await;
    let device_path = format!("/account/devices/{other_session_id}/sign-out");

    let confirm_page = get_with_cookies(
        build_test_app(db_pool.clone()),
        &device_path,
        &signed_in_person.session_cookies,
    )
    .await;
    let wrong_password_response = post_account_form(
        &db_pool,
        &device_path,
        &[("password", "not my password, not even close")],
        &signed_in_person.session_cookies,
    )
    .await;
    let response = post_account_form(
        &db_pool,
        &device_path,
        &[("password", STRONG_PASSWORD)],
        &signed_in_person.session_cookies,
    )
    .await;

    assert!(
        response_text(confirm_page)
            .await
            .contains("Sign out that device?")
    );
    assert_eq!(
        wrong_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(location(&response), "/account?notice=device");
    assert_eq!(
        account_status(&db_pool, &other_browser).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
    let queued = queued_messages(&db_pool).await;
    assert_eq!(queued.len(), 2);
    assert!(
        queued
            .iter()
            .all(|(_, kind, sid)| kind == "logout" && *sid == Some(other_session_id))
    );
}

#[sqlx::test]
async fn this_browser_or_an_unknown_device_is_refused(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let this_session_id = session_ids_newest_first(&db_pool).await[0];

    let this_browser_response = post_account_form(
        &db_pool,
        &format!("/account/devices/{this_session_id}/sign-out"),
        &[("password", STRONG_PASSWORD)],
        &signed_in_person.session_cookies,
    )
    .await;
    let unknown_response = post_account_form(
        &db_pool,
        "/account/devices/0193a1b2-0000-7000-8000-000000000000/sign-out",
        &[("password", STRONG_PASSWORD)],
        &signed_in_person.session_cookies,
    )
    .await;
    let malformed_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        "/account/devices/not-an-id/sign-out",
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(
        this_browser_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(form_error(&response_text(this_browser_response).await).contains("use Sign out"));
    assert_eq!(unknown_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(malformed_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn signing_out_everywhere_ends_every_session_and_tells_every_app(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let other_browser = second_browser(
        &db_pool,
        &signed_in_person,
        &signed_in_person.recovery_codes[0],
    )
    .await;
    grant_both_apps(&db_pool).await;

    let wrong_password_response = post_account_form(
        &db_pool,
        "/account/sign-out-everywhere",
        &[("password", "wrong wrong wrong wrong wrong")],
        &signed_in_person.session_cookies,
    )
    .await;
    let response = post_account_form(
        &db_pool,
        "/account/sign-out-everywhere",
        &[("password", STRONG_PASSWORD)],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(
        wrong_password_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(location(&response), "/sign-in");
    let set_cookies = set_cookie_headers(&response);
    for cookie_name in [
        "__Host-accounts_access",
        "__Host-accounts_refresh",
        "__Host-accounts_device",
    ] {
        assert!(
            find_set_cookie(&set_cookies, cookie_name).contains("Max-Age=0"),
            "{cookie_name}"
        );
    }
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &other_browser).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(count_rows(&db_pool, "remembered_devices").await, 0);
    assert_eq!(
        queued_messages(&db_pool).await,
        [
            (String::from("daibx"), String::from("logout"), None),
            (String::from("study-aid"), String::from("logout"), None),
        ]
    );
}

#[sqlx::test]
async fn signing_out_of_one_app_tells_only_that_app(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    grant_both_apps(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/apps/study-aid/sign-out",
        &[],
        &signed_in_person.session_cookies,
    )
    .await;
    let unused_app_response = post_account_form(
        &db_pool,
        "/account/apps/savings-tracker/sign-out",
        &[],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&response), "/account?notice=app");
    assert_eq!(unused_app_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        queued_messages(&db_pool).await,
        [(String::from("study-aid"), String::from("logout"), None)]
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
}
