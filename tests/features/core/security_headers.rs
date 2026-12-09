use sqlx::PgPool;

use crate::support::{build_test_app, get, header_text};

const PAGE_POLICY: &str =
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

#[sqlx::test]
async fn a_rendered_page_carries_every_security_header(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/no-such-page").await;

    assert_eq!(
        header_text(&response, "content-security-policy"),
        PAGE_POLICY
    );
    assert_eq!(header_text(&response, "cache-control"), "no-store");
    assert_eq!(header_text(&response, "referrer-policy"), "no-referrer");
    assert_eq!(header_text(&response, "x-content-type-options"), "nosniff");
}

#[sqlx::test]
async fn the_health_answer_carries_every_security_header(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/health").await;

    assert_eq!(
        header_text(&response, "content-security-policy"),
        PAGE_POLICY
    );
    assert_eq!(header_text(&response, "cache-control"), "no-store");
    assert_eq!(header_text(&response, "referrer-policy"), "no-referrer");
    assert_eq!(header_text(&response, "x-content-type-options"), "nosniff");
}

#[sqlx::test]
async fn an_asset_may_be_cached_but_keeps_the_other_headers(db_pool: PgPool) {
    let response = get(build_test_app(db_pool), "/assets/accounts.css").await;

    assert_eq!(
        header_text(&response, "cache-control"),
        "public, max-age=3600"
    );
    assert_eq!(
        header_text(&response, "content-security-policy"),
        PAGE_POLICY
    );
    assert_eq!(header_text(&response, "x-content-type-options"), "nosniff");
}
