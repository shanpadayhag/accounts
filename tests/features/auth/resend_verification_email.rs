use axum::body::Body;
use axum::http::{Response, StatusCode};
use sqlx::PgPool;

use crate::support::{
    build_test_app, count_emails_after_a_pause, latest_link_token, post_form, response_text,
    sign_up, unique_email,
};

const SENT_NOTICE: &str = "If that address is waiting to be confirmed, a new link is on its way.";

async fn resend(db_pool: &PgPool, email: &str) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-up/verify/resend",
        &[("email", email)],
        "",
    )
    .await
}

#[sqlx::test]
async fn resend_sends_a_fresh_link_that_replaces_the_old_one(db_pool: PgPool) {
    let email = unique_email();
    sign_up(&db_pool, &email).await;
    let first_link_token = latest_link_token(&email, 1).await;

    let response = resend(&db_pool, &email).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response_text(response).await.contains(SENT_NOTICE));
    let fresh_link_token = latest_link_token(&email, 2).await;
    assert_ne!(fresh_link_token, first_link_token);
    let old_link_response = post_form(
        build_test_app(db_pool.clone()),
        "/verify-email",
        &[("token", &first_link_token)],
        "",
    )
    .await;
    assert_eq!(old_link_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let fresh_link_response = post_form(
        build_test_app(db_pool),
        "/verify-email",
        &[("token", &fresh_link_token)],
        "",
    )
    .await;
    assert_eq!(fresh_link_response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn resend_answers_an_unknown_email_the_same_way_and_sends_nothing(db_pool: PgPool) {
    let unknown_email = unique_email();

    let response = resend(&db_pool, &unknown_email).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response_text(response).await.contains(SENT_NOTICE));
    assert_eq!(count_emails_after_a_pause(&unknown_email).await, 0);
}

#[sqlx::test]
async fn resend_sends_nothing_for_an_already_verified_email(db_pool: PgPool) {
    let email = unique_email();
    sign_up(&db_pool, &email).await;
    let link_token = latest_link_token(&email, 1).await;
    post_form(
        build_test_app(db_pool.clone()),
        "/verify-email",
        &[("token", &link_token)],
        "",
    )
    .await;

    let response = resend(&db_pool, &email).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(count_emails_after_a_pause(&email).await, 1);
}

#[sqlx::test]
async fn resend_is_refused_after_three_requests_an_hour(db_pool: PgPool) {
    let email = unique_email();
    for _ in 0..3 {
        assert_eq!(resend(&db_pool, &email).await.status(), StatusCode::OK);
    }

    let response = resend(&db_pool, &email).await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response_text(response).await.contains("Too many attempts"));
}
