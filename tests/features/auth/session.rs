use accounts::features::security_log::entities::security_event::SecurityEventType;
use axum::body::Body;
use axum::http::{Response, StatusCode};
use sqlx::PgPool;

use crate::account::support::{
    grant_both_apps, logout_rows_for, queued_messages, session_ids_newest_first,
};
use crate::support::{
    account_status, build_test_app, cookie_value, find_set_cookie, get_with_cookies, location,
    recorded_event_types, refresh_cookie_only, response_text, run_statement, session_cookie_header,
    set_cookie_headers, sign_up_with_authenticator,
};

async fn open_account_with(db_pool: &PgPool, cookie_header: &str) -> Response<Body> {
    get_with_cookies(build_test_app(db_pool.clone()), "/account", cookie_header).await
}

fn refresh_max_age_seconds(set_cookies: &[String]) -> i64 {
    find_set_cookie(set_cookies, "__Host-accounts_refresh")
        .split("; ")
        .find_map(|cookie_attribute| cookie_attribute.strip_prefix("Max-Age="))
        .and_then(|max_age_text| max_age_text.parse().ok())
        .expect("the refresh cookie should have a Max-Age")
}

#[sqlx::test]
async fn the_account_page_greets_the_signed_in_person(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = open_account_with(&db_pool, &signed_in_person.session_cookies).await;

    assert_eq!(response.status(), StatusCode::OK);
    let account_page = response_text(response).await;
    assert!(account_page.contains("value=\"Shan Padayhag\""));
    assert!(account_page.contains(&signed_in_person.email));
}

#[sqlx::test]
async fn the_account_page_sends_a_browser_without_a_session_to_sign_in(db_pool: PgPool) {
    for cookie_header in [
        "",
        "__Host-accounts_access=qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw",
    ] {
        let response = open_account_with(&db_pool, cookie_header).await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response), "/sign-in");
    }
}

#[sqlx::test]
async fn a_session_idle_over_7_days_or_older_than_30_days_is_over(db_pool: PgPool) {
    let idle_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_sessions SET last_seen_at = now() - interval '7 days 1 minute'",
    )
    .await;
    let old_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_sessions SET created_at = now() - interval '30 days 1 minute' WHERE last_seen_at > now() - interval '1 day'",
    )
    .await;

    for signed_in_person in [&idle_person, &old_person] {
        assert_eq!(
            account_status(&db_pool, &signed_in_person.session_cookies).await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            account_status(
                &db_pool,
                &refresh_cookie_only(&signed_in_person.session_cookies)
            )
            .await,
            StatusCode::SEE_OTHER
        );
    }
}

#[sqlx::test]
async fn a_revoked_session_or_an_expired_access_token_is_refused(db_pool: PgPool) {
    let revoked_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_sessions SET revoked_at = now()",
    )
    .await;
    let expired_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_session_tokens SET expires_at = now() - interval '1 second' WHERE kind = 'access'",
    )
    .await;

    assert_eq!(
        account_status(&db_pool, &revoked_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &expired_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test]
async fn a_refresh_token_is_never_accepted_as_an_access_token(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let refresh_value = cookie_value(&signed_in_person.session_cookies, "__Host-accounts_refresh");

    let response =
        open_account_with(&db_pool, &format!("__Host-accounts_access={refresh_value}")).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn a_missing_access_cookie_is_renewed_from_the_refresh_cookie(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_sessions SET last_seen_at = now() - interval '1 day'",
    )
    .await;

    let response = open_account_with(
        &db_pool,
        &refresh_cookie_only(&signed_in_person.session_cookies),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let set_cookies = set_cookie_headers(&response);
    let renewed_cookies = session_cookie_header(&set_cookies);
    for cookie_name in ["__Host-accounts_access", "__Host-accounts_refresh"] {
        assert_ne!(
            cookie_value(&renewed_cookies, cookie_name),
            cookie_value(&signed_in_person.session_cookies, cookie_name)
        );
    }
    assert_eq!(refresh_max_age_seconds(&set_cookies), 604_800);
    assert_eq!(
        account_status(&db_pool, &renewed_cookies).await,
        StatusCode::OK
    );
    let is_recently_seen: bool =
        sqlx::query_scalar("SELECT bool_and(last_seen_at > now() - interval '1 minute') FROM accounts.accounts_sessions")
            .fetch_one(&db_pool)
            .await
            .expect("reading the session should succeed");
    assert!(is_recently_seen);
}

#[sqlx::test]
async fn the_previous_refresh_token_works_once_more_within_30_seconds(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let old_refresh_cookie = refresh_cookie_only(&signed_in_person.session_cookies);
    assert_eq!(
        account_status(&db_pool, &old_refresh_cookie).await,
        StatusCode::OK
    );

    let second_response = open_account_with(&db_pool, &old_refresh_cookie).await;

    assert_eq!(second_response.status(), StatusCode::OK);
    let second_cookies = session_cookie_header(&set_cookie_headers(&second_response));
    assert_eq!(
        account_status(&db_pool, &second_cookies).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn a_third_use_of_a_replaced_refresh_token_ends_the_session(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let old_refresh_cookie = refresh_cookie_only(&signed_in_person.session_cookies);
    let first_response = open_account_with(&db_pool, &old_refresh_cookie).await;
    let first_cookies = session_cookie_header(&set_cookie_headers(&first_response));
    open_account_with(&db_pool, &old_refresh_cookie).await;

    let third_response = open_account_with(&db_pool, &old_refresh_cookie).await;

    assert_eq!(third_response.status(), StatusCode::SEE_OTHER);
    let cleared_cookies = set_cookie_headers(&third_response);
    for cookie_name in ["__Host-accounts_access", "__Host-accounts_refresh"] {
        assert!(find_set_cookie(&cleared_cookies, cookie_name).contains("Max-Age=0"));
    }
    assert_eq!(
        account_status(&db_pool, &first_cookies).await,
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test]
async fn reusing_a_refresh_token_after_30_seconds_ends_the_session_here_and_in_every_app(
    db_pool: PgPool,
) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let session_id = session_ids_newest_first(&db_pool).await[0];
    grant_both_apps(&db_pool).await;
    let old_refresh_cookie = refresh_cookie_only(&signed_in_person.session_cookies);
    let first_response = open_account_with(&db_pool, &old_refresh_cookie).await;
    let renewed_cookies = session_cookie_header(&set_cookie_headers(&first_response));
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_session_tokens SET replaced_at = now() - interval '31 seconds' WHERE replaced_at IS NOT NULL",
    )
    .await;

    let reused_response = open_account_with(&db_pool, &old_refresh_cookie).await;

    assert_eq!(reused_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        account_status(&db_pool, &renewed_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        account_status(&db_pool, &refresh_cookie_only(&renewed_cookies)).await,
        StatusCode::SEE_OTHER
    );
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::RefreshTokenReuseDetected)
    );
    assert_eq!(
        queued_messages(&db_pool).await,
        logout_rows_for(Some(session_id))
    );
}

#[sqlx::test]
async fn an_access_token_is_never_accepted_as_a_refresh_token(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let access_value = cookie_value(&signed_in_person.session_cookies, "__Host-accounts_access");

    let response =
        open_account_with(&db_pool, &format!("__Host-accounts_refresh={access_value}")).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn a_renewed_refresh_token_never_outlives_the_30_day_session(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.accounts_sessions SET created_at = now() - interval '29 days'",
    )
    .await;

    let response = open_account_with(
        &db_pool,
        &refresh_cookie_only(&signed_in_person.session_cookies),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let refresh_max_age = refresh_max_age_seconds(&set_cookie_headers(&response));
    assert!(
        (86_000..=86_400).contains(&refresh_max_age),
        "{refresh_max_age}"
    );
}
