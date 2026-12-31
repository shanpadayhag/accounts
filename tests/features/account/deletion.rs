use accounts::features::security_log::entities::security_event::SecurityEventType;
use axum::http::StatusCode;
use serde_json::Value;
use sqlx::PgPool;

use crate::account::support::{grant_both_apps, page_error, post_account_form, queued_messages};
use crate::support::{
    STRONG_PASSWORD, account_status, capture_logs, count_rows, find_set_cookie, next_totp_code,
    response_text, set_cookie_headers, sign_up_with_authenticator,
};

#[sqlx::test]
async fn deleting_erases_the_account_at_once_and_tells_every_app_to_erase(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    grant_both_apps(&db_pool).await;

    let response = post_account_form(
        &db_pool,
        "/account/delete",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
            ("confirmation", "delete my account"),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let set_cookies = set_cookie_headers(&response);
    for cookie_name in [
        "__Host-accounts_access",
        "__Host-accounts_refresh",
        "__Host-accounts_device",
        "__Host-accounts_browser",
    ] {
        assert!(
            find_set_cookie(&set_cookies, cookie_name).contains("Max-Age=0"),
            "{cookie_name}"
        );
    }
    assert!(
        response_text(response)
            .await
            .contains("Your account is deleted")
    );
    assert_eq!(count_rows(&db_pool, "users").await, 0);
    assert_eq!(count_rows(&db_pool, "client_grants").await, 0);
    assert_eq!(count_rows(&db_pool, "accounts_sessions").await, 0);
    assert_eq!(
        queued_messages(&db_pool).await,
        [
            (String::from("daibx"), String::from("erase"), None),
            (String::from("study-aid"), String::from("erase"), None),
        ]
    );
    let deletion_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM accounts.security_events WHERE event_type = $1")
            .bind(SecurityEventType::AccountDeleted)
            .fetch_one(&db_pool)
            .await
            .expect("the log should read");
    assert_eq!(deletion_events, 1, "the security log outlives the account");
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test]
async fn the_wrong_confirmation_or_code_deletes_nothing(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let wrong_text_response = post_account_form(
        &db_pool,
        "/account/delete",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &signed_in_person.recovery_codes[0]),
            ("confirmation", "delete it"),
        ],
        &signed_in_person.session_cookies,
    )
    .await;
    let wrong_code_response = post_account_form(
        &db_pool,
        "/account/delete",
        &[
            ("password", STRONG_PASSWORD),
            ("code", "000000"),
            ("confirmation", "delete my account"),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(
        page_error(wrong_text_response).await,
        "Type delete my account to confirm."
    );
    assert_eq!(
        wrong_code_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(count_rows(&db_pool, "users").await, 1);
    assert!(queued_messages(&db_pool).await.is_empty());
}

#[sqlx::test]
async fn a_deletion_leaves_one_log_line_with_only_the_reference(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let security_ref: sqlx::types::Uuid =
        sqlx::query_scalar("SELECT security_ref FROM accounts.users")
            .fetch_one(&db_pool)
            .await
            .expect("the person should exist");
    let (captured_logs, _subscriber_guard) = capture_logs();

    post_account_form(
        &db_pool,
        "/account/delete",
        &[
            ("password", STRONG_PASSWORD),
            ("code", &next_totp_code(&signed_in_person.totp_secret)),
            ("confirmation", "delete my account"),
        ],
        &signed_in_person.session_cookies,
    )
    .await;

    let deletion_lines: Vec<Value> = captured_logs
        .lines()
        .into_iter()
        .filter(|log_line| log_line["message"] == "account deleted")
        .collect();
    assert_eq!(deletion_lines.len(), 1);
    let mut field_names: Vec<&str> = deletion_lines[0]
        .as_object()
        .expect("a line should be an object")
        .keys()
        .map(String::as_str)
        .collect();
    field_names.sort_unstable();
    assert_eq!(
        field_names,
        ["level", "message", "security_ref", "target", "timestamp"]
    );
    assert_eq!(deletion_lines[0]["security_ref"], security_ref.to_string());
}
