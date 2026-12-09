use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{build_test_app, get, header_text, response_text};

#[sqlx::test]
async fn serves_the_stylesheet_as_css(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/assets/accounts.css").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "content-type"),
        "text/css; charset=utf-8"
    );
    assert!(response_text(response).await.contains("--brand"));
}

#[sqlx::test]
async fn serves_a_client_logo_as_svg(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/assets/clients/daibx.svg").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header_text(&response, "content-type"), "image/svg+xml");
}

#[sqlx::test]
async fn serves_a_font_as_woff2(db_pool: PgPool) {
    let response = get(
        build_test_app(db_pool),
        "/assets/fonts/Geist-Variable.woff2",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header_text(&response, "content-type"), "font/woff2");
}

#[sqlx::test]
async fn an_unknown_asset_renders_the_not_found_page(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/assets/../Cargo.toml").await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
