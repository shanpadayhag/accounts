use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sqlx::PgPool;

use crate::support::{APP_ORIGIN, STRONG_PASSWORD, build_test_app, send};

fn sign_in_request(
    extra_headers: &[(&str, &str)],
    content_type: &str,
    request_body: &str,
) -> Request<Body> {
    let mut request_builder = Request::builder()
        .method(Method::POST)
        .uri("/sign-in")
        .header(header::CONTENT_TYPE, content_type);
    for (header_name, header_value) in extra_headers {
        request_builder = request_builder.header(*header_name, *header_value);
    }
    request_builder
        .body(Body::from(request_body.to_owned()))
        .expect("test request should build")
}

fn sign_in_form_body() -> String {
    format!(
        "email=someone%40accounts.test&password={}",
        STRONG_PASSWORD.replace(' ', "+")
    )
}

#[sqlx::test]
async fn a_form_posted_from_another_site_is_refused_with_403(db_pool: PgPool) {
    for refused_headers in [
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "same-site")],
        vec![("origin", "https://evil.example")],
        vec![],
    ] {
        let response = send(
            build_test_app(db_pool.clone()),
            sign_in_request(
                &refused_headers,
                "application/x-www-form-urlencoded",
                &sign_in_form_body(),
            ),
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{refused_headers:?}"
        );
    }
}

#[sqlx::test]
async fn a_json_body_is_refused_with_415(db_pool: PgPool) {
    let response = send(
        build_test_app(db_pool),
        sign_in_request(
            &[("sec-fetch-site", "same-origin")],
            "application/json",
            &format!("{{\"email\":\"someone@accounts.test\",\"password\":\"{STRONG_PASSWORD}\"}}"),
        ),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[sqlx::test]
async fn a_same_origin_form_reaches_the_page(db_pool: PgPool) {
    for accepted_headers in [
        vec![("sec-fetch-site", "same-origin")],
        vec![("origin", APP_ORIGIN)],
    ] {
        let response = send(
            build_test_app(db_pool.clone()),
            sign_in_request(
                &accepted_headers,
                "application/x-www-form-urlencoded",
                &sign_in_form_body(),
            ),
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{accepted_headers:?}"
        );
    }
}
