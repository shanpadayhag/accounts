use accounts::core::config::app_config::DEFAULT_TERMS_VERSION;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    STRONG_PASSWORD, TEST_CONTACT_EMAIL, build_test_app, build_test_app_with, create_invite_code,
    get, post_form, response_text, sign_up_fields, test_app_config, unique_email,
};

const LEGAL_PATHS: [&str; 2] = ["/privacy", "/terms"];

#[sqlx::test]
async fn both_pages_open_without_signing_in_and_say_how_to_reach_the_owner(db_pool: PgPool) {
    for (legal_path, page_title) in [("/privacy", "Privacy"), ("/terms", "Terms")] {
        let response = get(build_test_app(db_pool.clone()), legal_path).await;

        assert_eq!(response.status(), StatusCode::OK, "{legal_path}");
        let page_html = response_text(response).await;
        assert!(page_html.contains(&format!("<title>{page_title} · Accounts</title>")));
        assert!(page_html.contains("Shan Padayhag"));
        assert!(page_html.contains(&format!("href=\"mailto:{TEST_CONTACT_EMAIL}\"")));
        for refused_markup in ["<script", "<form", " style="] {
            assert!(!page_html.contains(refused_markup), "{refused_markup}");
        }
    }
}

#[sqlx::test]
async fn both_pages_open_when_the_database_is_away(db_pool: PgPool) {
    db_pool.close().await;

    for legal_path in LEGAL_PATHS {
        let response = get(build_test_app(db_pool.clone()), legal_path).await;

        assert_eq!(response.status(), StatusCode::OK, "{legal_path}");
    }
}

#[sqlx::test]
async fn the_sign_up_form_links_to_both_pages_without_losing_what_was_typed(db_pool: PgPool) {
    let sign_up_page = response_text(get(build_test_app(db_pool.clone()), "/sign-up").await).await;

    for legal_path in LEGAL_PATHS {
        assert!(sign_up_page.contains(&format!("<a href=\"{legal_path}\" target=\"_blank\">")));
        let response = get(build_test_app(db_pool.clone()), legal_path).await;
        assert_eq!(response.status(), StatusCode::OK, "{legal_path}");
    }
}

#[sqlx::test]
async fn signing_up_records_the_published_terms_version_the_terms_page_shows(db_pool: PgPool) {
    let mut app_config = test_app_config();
    app_config.terms_version = String::from(DEFAULT_TERMS_VERSION);
    let email = unique_email();
    let invite_code = create_invite_code(&db_pool).await;
    let mut form_fields = sign_up_fields(&invite_code, &email, STRONG_PASSWORD);
    form_fields.retain(|(field_name, _)| *field_name != "terms_version");
    form_fields.push(("terms_version", "2027-01"));

    let terms_page = response_text(
        get(
            build_test_app_with(db_pool.clone(), app_config.clone()),
            "/terms",
        )
        .await,
    )
    .await;
    let response = post_form(
        build_test_app_with(db_pool.clone(), app_config),
        "/sign-up",
        &form_fields,
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(terms_page.contains("Version 2027-01"));
    let created_user = FindUserByEmail::new(&db_pool)
        .execute(&email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert_eq!(created_user.terms_version, "2027-01");
}

#[sqlx::test]
async fn the_pages_keep_the_promises_the_launch_depends_on(db_pool: PgPool) {
    let privacy_page = response_text(get(build_test_app(db_pool.clone()), "/privacy").await).await;
    let terms_page = response_text(get(build_test_app(db_pool), "/terms").await).await;

    for expected_text in [
        "data protection officer",
        "within 15 days",
        "within 30 days",
        "National Privacy Commission",
        "only when you ask",
        "https://study-aid-00.vercel.app/privacy",
    ] {
        assert!(privacy_page.contains(expected_text), "{expected_text}");
    }
    for expected_text in [
        "16 or older",
        "invite",
        "free",
        "Delete account",
        "by email",
    ] {
        assert!(terms_page.contains(expected_text), "{expected_text}");
    }
}
