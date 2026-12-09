use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{build_test_app, get, header_text, response_text};

#[sqlx::test]
async fn an_unknown_path_renders_the_not_found_page_in_the_layout(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/no-such-page").await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        header_text(&response, "content-type"),
        "text/html; charset=utf-8"
    );
    let page_html = response_text(response).await;
    assert!(page_html.starts_with("<!doctype html>"));
    assert!(page_html.contains("<title>Page not found · Accounts</title>"));
    assert!(page_html.contains(r#"<link rel="stylesheet" href="/assets/accounts.css">"#));
    assert!(page_html.contains("One account for DaiBX, Study Aid and Savings Tracker"));
    assert!(!page_html.contains("<script"));
}
