use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use sqlx::PgPool;

use crate::support::{
    STRONG_PASSWORD, build_test_app, count_emails_after_a_pause, count_sent_account_emails,
    create_invite_code, form_request, post_form, response_text, send, sign_up_fields,
    sign_up_with_authenticator, text_between, unique_email,
};

async fn sign_up(db_pool: &PgPool, email: &str) -> Response<Body> {
    let invite_code = create_invite_code(db_pool).await;
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&invite_code, email, STRONG_PASSWORD),
        "",
    )
    .await
}

async fn request_reset(db_pool: &PgPool, email: &str) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/forgot-password",
        &[("email", email)],
        "",
    )
    .await
}

async fn resend_verification(db_pool: &PgPool, email: &str) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-up/verify/resend",
        &[("email", email)],
        "",
    )
    .await
}

async fn request_reset_from(db_pool: &PgPool, email: &str, client_ip: &str) -> Response<Body> {
    let mut request: Request<Body> = form_request("/forgot-password", &[("email", email)], "");
    request.headers_mut().insert(
        "x-vercel-forwarded-for",
        client_ip.parse().expect("a header value"),
    );
    send(build_test_app(db_pool.clone()), request).await
}

async fn page_message(response: Response<Body>) -> String {
    let page_text = response_text(response).await;
    let after_role = page_text
        .split_once("role=\"alert\"")
        .or_else(|| page_text.split_once("role=\"status\""))
        .expect("the page should show a message")
        .1;
    text_between(after_role, "<p>", "</p>").to_owned()
}

#[sqlx::test]
async fn the_fourth_sign_up_for_one_address_in_an_hour_is_refused(db_pool: PgPool) {
    let email = unique_email();
    for _ in 0..3 {
        assert_eq!(sign_up(&db_pool, &email).await.status(), StatusCode::OK);
    }

    let response = sign_up(&db_pool, &email).await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(page_message(response).await.contains("Too many attempts"));
}

#[sqlx::test]
async fn sign_up_checks_its_limit_before_the_invite(db_pool: PgPool) {
    let email = unique_email();
    for _ in 0..3 {
        resend_verification(&db_pool, &email).await;
    }

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields("not-a-real-invite", &email, STRONG_PASSWORD),
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
async fn sign_up_reset_and_resend_share_ten_requests_an_hour_per_ip_address(db_pool: PgPool) {
    for request_number in 0..10 {
        let email = unique_email();
        let response = match request_number % 3 {
            0 => sign_up(&db_pool, &email).await,
            1 => request_reset(&db_pool, &email).await,
            _ => resend_verification(&db_pool, &email).await,
        };
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "request {request_number}"
        );
    }

    let refused_response = request_reset(&db_pool, &unique_email()).await;
    let other_address_response = request_reset_from(&db_pool, &unique_email(), "203.0.113.9").await;

    assert_eq!(refused_response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(other_address_response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn a_full_daily_cap_refuses_known_and_unknown_addresses_alike(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    count_sent_account_emails(&db_pool, 99).await;

    let mut refusal_messages = Vec::new();
    for response in [
        request_reset(&db_pool, &signed_in_person.email).await,
        request_reset(&db_pool, &unique_email()).await,
        resend_verification(&db_pool, &signed_in_person.email).await,
        resend_verification(&db_pool, &unique_email()).await,
    ] {
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        refusal_messages.push(page_message(response).await);
    }

    refusal_messages.dedup();
    assert_eq!(
        refusal_messages.len(),
        1,
        "messages differ: {refusal_messages:?}"
    );
    assert!(
        refusal_messages[0].contains("hours"),
        "{}",
        refusal_messages[0]
    );
    assert_eq!(count_emails_after_a_pause(&signed_in_person.email).await, 1);
}

#[sqlx::test]
async fn a_full_daily_cap_refuses_sign_up_without_creating_an_account(db_pool: PgPool) {
    count_sent_account_emails(&db_pool, 100).await;
    let email = unique_email();

    let response = sign_up(&db_pool, &email).await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        FindUserByEmail::new(&db_pool)
            .execute(&email)
            .await
            .expect("lookup should succeed"),
        None
    );
}

#[sqlx::test]
async fn made_up_addresses_do_not_use_up_the_daily_cap(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    count_sent_account_emails(&db_pool, 98).await;
    for _ in 0..3 {
        assert_eq!(
            request_reset(&db_pool, &unique_email()).await.status(),
            StatusCode::OK
        );
    }

    let last_real_send = request_reset(&db_pool, &signed_in_person.email).await;
    let first_refused = request_reset(&db_pool, &unique_email()).await;

    assert_eq!(last_real_send.status(), StatusCode::OK);
    assert_eq!(first_refused.status(), StatusCode::TOO_MANY_REQUESTS);
}
