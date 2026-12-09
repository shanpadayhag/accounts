use axum::http::StatusCode;
use sqlx::PgPool;

use crate::account::support::{grant_both_apps, post_account_form};
use crate::support::{
    build_test_app, get_with_cookies, location, response_text, sign_up_with_authenticator,
};

#[sqlx::test]
async fn the_page_shows_profile_codes_this_browser_and_the_apps_used(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    grant_both_apps(&db_pool).await;

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        "/account",
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let page = response_text(response).await;
    assert!(page.contains(&signed_in_person.email));
    assert!(page.contains("<span class=\"num\">10</span> of"));
    assert!(page.contains("<span class=\"tag\">This browser</span>"));
    assert!(
        page.contains(
            "<strong>DaiBX</strong><span>First used 23 Oct 2026 · last used today</span>"
        )
    );
    assert!(page.contains("action=\"/account/apps/study-aid/sign-out\""));
    assert!(page.contains("erases your data in DaiBX and Study Aid"));
}

#[sqlx::test]
async fn a_known_notice_is_shown_and_an_unknown_one_is_ignored(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let known_page = response_text(
        get_with_cookies(
            build_test_app(db_pool.clone()),
            "/account?notice=name",
            &signed_in_person.session_cookies,
        )
        .await,
    )
    .await;
    let unknown_page = response_text(
        get_with_cookies(
            build_test_app(db_pool.clone()),
            "/account?notice=%3Cb%3Ehi",
            &signed_in_person.session_cookies,
        )
        .await,
    )
    .await;

    assert!(known_page.contains("role=\"status\"><svg"));
    assert!(known_page.contains("Name saved."));
    assert!(!unknown_page.contains("role=\"status\""));
    assert!(!unknown_page.contains("<b>hi"));
}

#[sqlx::test]
async fn every_account_page_sends_a_browser_without_a_session_to_sign_in(db_pool: PgPool) {
    for page_path in [
        "/account",
        "/account/authenticator",
        "/account/sign-out-everywhere",
    ] {
        let response = get_with_cookies(build_test_app(db_pool.clone()), page_path, "").await;
        assert_eq!(
            (response.status(), location(&response)),
            (StatusCode::SEE_OTHER, "/sign-in"),
            "{page_path}"
        );
    }
    for form_path in [
        "/account/name",
        "/account/email",
        "/account/password",
        "/account/authenticator/replace",
        "/account/recovery-codes",
        "/account/sign-out-everywhere",
        "/account/apps/daibx/sign-out",
        "/account/delete",
    ] {
        let response = post_account_form(&db_pool, form_path, &[("name", "x")], "").await;
        assert_eq!(
            (response.status(), location(&response)),
            (StatusCode::SEE_OTHER, "/sign-in"),
            "{form_path}"
        );
    }
}

#[sqlx::test]
async fn saving_a_name_trims_it_and_refuses_an_empty_one(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let saved_response = post_account_form(
        &db_pool,
        "/account/name",
        &[("name", "  Ana Reyes  ")],
        &signed_in_person.session_cookies,
    )
    .await;
    let empty_response = post_account_form(
        &db_pool,
        "/account/name",
        &[("name", "   ")],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&saved_response), "/account?notice=name");
    assert_eq!(empty_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = response_text(empty_response).await;
    assert!(page.contains("Enter a name of 1 to 100 characters."));
    assert!(page.contains("value=\"Ana Reyes\""));
}
