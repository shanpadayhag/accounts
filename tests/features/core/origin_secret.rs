use accounts::core::config::app_config::AppConfig;
use accounts::core::config::origin_secret::OriginSecret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::PgPool;

use crate::support::{build_test_app_with, send, test_app_config};

const ORIGIN_SECRET: &str = "a-made-up-origin-secret-for-tests-only";

async fn status_of(db_pool: &PgPool, path: &str, presented_secret: Option<&str>) -> StatusCode {
    let app_config = AppConfig {
        origin_secret: OriginSecret::new(String::from(ORIGIN_SECRET)),
        ..test_app_config()
    };
    let mut request_builder = Request::get(path).header("x-vercel-forwarded-for", "180.191.77.129");
    if let Some(presented_secret) = presented_secret {
        request_builder = request_builder.header("x-accounts-origin-secret", presented_secret);
    }
    let request = request_builder
        .body(Body::empty())
        .expect("test request should build");
    send(build_test_app_with(db_pool.clone(), app_config), request)
        .await
        .status()
}

#[sqlx::test]
async fn only_calls_that_came_through_vercel_reach_a_page(db_pool: PgPool) {
    for path in [
        "/sign-in",
        "/privacy",
        "/.well-known/openid-configuration",
        "/nowhere",
    ] {
        assert_eq!(
            status_of(&db_pool, path, None).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        assert_eq!(
            status_of(
                &db_pool,
                path,
                Some("a-guess-that-is-long-enough-to-be-one")
            )
            .await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        status_of(&db_pool, "/sign-in", Some(ORIGIN_SECRET)).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn the_health_check_answers_a_direct_call(db_pool: PgPool) {
    assert_eq!(status_of(&db_pool, "/health", None).await, StatusCode::OK);
}
