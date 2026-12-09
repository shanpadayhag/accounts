use accounts::core::config::app_config::{AppConfig, Deployment};
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::support::{
    APP_ORIGIN, DAIBX_CALLBACK, DAIBX_PREVIEW_PATTERN, STRONG_PASSWORD, authorize_path,
    build_test_app, build_test_app_with, create_invite_code, get, get_with_cookies, header_text,
    latest_link_token, location, post_form, query_value, register_app, response_text,
    run_statement, session_cookie_header, set_cookie_headers, sign_in_to_app, sign_up_fields,
    sign_up_with_authenticator, start_app_sign_in, test_app_config, unique_email,
};

const STUDY_AID_CALLBACK: &str = "https://study-aid.vercel.app/backend/auth/callback";
const STUDY_AID_PREVIEW_PATTERN: &str =
    "https://study-aid-web-*-shans-projects-a71057cb.vercel.app/backend/auth/callback";

async fn register_both_apps(db_pool: &PgPool) {
    register_app(
        db_pool,
        "daibx",
        "DaiBX",
        DAIBX_CALLBACK,
        Some(DAIBX_PREVIEW_PATTERN),
    )
    .await;
    register_app(
        db_pool,
        "study-aid",
        "Study Aid",
        STUDY_AID_CALLBACK,
        Some(STUDY_AID_PREVIEW_PATTERN),
    )
    .await;
}

fn assert_error_page(status: StatusCode, response_location: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        response_location.is_empty(),
        "the error page never redirects"
    );
}

#[sqlx::test]
async fn an_unknown_or_retired_app_gets_the_error_page(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.clients SET retired_at = now() WHERE id = 'study-aid'",
    )
    .await;

    for authorize_target in [
        authorize_path("nobody", DAIBX_CALLBACK, &[]),
        authorize_path("study-aid", STUDY_AID_CALLBACK, &[]),
        authorize_path("daibx", DAIBX_CALLBACK, &[("client_id", "")]),
    ] {
        let response = get(build_test_app(db_pool.clone()), &authorize_target).await;
        assert_error_page(response.status(), location(&response));
        assert!(
            response_text(response)
                .await
                .contains("This sign-in link doesn")
        );
    }
}

#[sqlx::test]
async fn a_redirect_that_is_not_registered_exactly_gets_the_error_page(db_pool: PgPool) {
    register_both_apps(&db_pool).await;

    for near_miss in [
        format!("{DAIBX_CALLBACK}/"),
        format!("{DAIBX_CALLBACK}/extra"),
        DAIBX_CALLBACK.replace("callback", "Callback"),
        String::from("https://evil.example/backend/auth/callback"),
        String::from(
            "https://study-aid-web-abc123-shans-projects-a71057cb.vercel.app/backend/auth/callback",
        ),
    ] {
        let response = get(
            build_test_app(db_pool.clone()),
            &authorize_path("daibx", &near_miss, &[]),
        )
        .await;
        assert_error_page(response.status(), location(&response));
    }
}

#[sqlx::test]
async fn a_request_without_s256_pkce_gets_the_error_page(db_pool: PgPool) {
    register_both_apps(&db_pool).await;

    for missing_pkce in [
        vec![("code_challenge", "")],
        vec![("code_challenge_method", "plain")],
        vec![("code_challenge_method", "")],
    ] {
        let response = get(
            build_test_app(db_pool.clone()),
            &authorize_path("daibx", DAIBX_CALLBACK, &missing_pkce),
        )
        .await;
        assert_error_page(response.status(), location(&response));
    }
}

#[sqlx::test]
async fn other_mistakes_go_back_to_the_app_with_error_state_and_iss(db_pool: PgPool) {
    register_both_apps(&db_pool).await;

    for (mistake, expected_error) in [
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("scope", "profile")], "invalid_scope"),
        (vec![("nonce", "")], "invalid_request"),
    ] {
        let response = get(
            build_test_app(db_pool.clone()),
            &authorize_path("daibx", DAIBX_CALLBACK, &mistake),
        )
        .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let app_location = location(&response);
        assert!(
            app_location.starts_with(&format!("{DAIBX_CALLBACK}?")),
            "{app_location}"
        );
        assert_eq!(
            query_value(app_location, "error").as_deref(),
            Some(expected_error)
        );
        assert_eq!(
            query_value(app_location, "state").as_deref(),
            Some("state-123")
        );
        assert_eq!(
            query_value(app_location, "iss").as_deref(),
            Some(APP_ORIGIN)
        );
        assert_eq!(query_value(app_location, "code"), None);
    }
}

#[sqlx::test]
async fn a_dev_pattern_matches_only_its_own_apps_preview_addresses_and_prod_ignores_it(
    db_pool: PgPool,
) {
    register_both_apps(&db_pool).await;
    let daibx_preview =
        "https://dai-bx-web-git-feature-shans-projects-a71057cb.vercel.app/backend/auth/callback";
    let prod_config = AppConfig {
        deployment: Deployment::Prod,
        ..test_app_config()
    };

    let dev_response = get(
        build_test_app(db_pool.clone()),
        &authorize_path("daibx", daibx_preview, &[]),
    )
    .await;
    let other_app_response = get(
        build_test_app(db_pool.clone()),
        &authorize_path("study-aid", daibx_preview, &[]),
    )
    .await;
    let prod_response = get(
        build_test_app_with(db_pool.clone(), prod_config),
        &authorize_path("daibx", daibx_preview, &[]),
    )
    .await;

    assert!(location(&dev_response).starts_with("/sign-in?request="));
    assert_error_page(other_app_response.status(), location(&other_app_response));
    assert_error_page(prod_response.status(), location(&prod_response));
}

#[sqlx::test]
async fn a_good_request_shows_the_apps_branded_sign_in_page(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    let request_id = start_app_sign_in(&db_pool, "daibx", DAIBX_CALLBACK, "").await;

    let response = get(
        build_test_app(db_pool),
        &format!("/sign-in?request={request_id}"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        header_text(&response, "content-security-policy")
            .contains("form-action 'self' https://dai-bx.vercel.app;")
    );
    let sign_in_page = response_text(response).await;
    assert!(sign_in_page.contains("Sign in to DaiBX"));
    assert!(sign_in_page.contains("href=\"/brand/daibx.css\""));
    assert!(sign_in_page.contains(&format!("name=\"request\" value=\"{request_id}\"")));
}

#[sqlx::test]
async fn an_expired_or_unknown_request_or_a_retired_app_gets_the_neutral_page(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    let expired_request_id = start_app_sign_in(&db_pool, "daibx", DAIBX_CALLBACK, "").await;
    run_statement(
        &db_pool,
        "UPDATE accounts.authorization_requests SET expires_at = now() - interval '1 second'",
    )
    .await;
    let retired_request_id = start_app_sign_in(&db_pool, "study-aid", STUDY_AID_CALLBACK, "").await;
    run_statement(
        &db_pool,
        "UPDATE accounts.clients SET retired_at = now() WHERE id = 'study-aid'",
    )
    .await;

    for request_id in [
        expired_request_id.as_str(),
        retired_request_id.as_str(),
        "0193a4f2-7c1e-7d4b-9a55-2f0d6c1b8e21",
        "not-a-request",
    ] {
        let response = get(
            build_test_app(db_pool.clone()),
            &format!("/sign-in?request={request_id}"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert!(header_text(&response, "content-security-policy").contains("form-action 'self';"));
        let sign_in_page = response_text(response).await;
        assert!(sign_in_page.contains("Sign in to Accounts"));
        assert!(!sign_in_page.contains("/brand/"));
    }
}

#[sqlx::test]
async fn finishing_a_branded_sign_in_goes_back_to_the_app_with_a_code(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let request_id = start_app_sign_in(&db_pool, "daibx", DAIBX_CALLBACK, "").await;

    let response = sign_in_to_app(&db_pool, &signed_in_person, &request_id).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let app_location = location(&response).to_owned();
    assert!(
        app_location.starts_with(&format!("{DAIBX_CALLBACK}?")),
        "{app_location}"
    );
    assert_eq!(
        query_value(&app_location, "code").map(|code| code.len()),
        Some(43)
    );
    assert_eq!(
        query_value(&app_location, "state").as_deref(),
        Some("state-123")
    );
    assert_eq!(
        query_value(&app_location, "iss").as_deref(),
        Some(APP_ORIGIN)
    );
    let set_cookies = set_cookie_headers(&response);
    assert!(
        set_cookies
            .iter()
            .any(|set_cookie| set_cookie.starts_with("__Host-accounts_access="))
    );
    let spent_request_response = get(
        build_test_app(db_pool),
        &format!("/sign-in?request={request_id}"),
    )
    .await;
    assert!(
        !response_text(spent_request_response)
            .await
            .contains("Sign in to DaiBX")
    );
}

#[sqlx::test]
async fn a_live_accounts_session_goes_straight_back_with_a_code(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &authorize_path("study-aid", STUDY_AID_CALLBACK, &[("state", "other-state")]),
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let app_location = location(&response);
    assert!(
        app_location.starts_with(&format!("{STUDY_AID_CALLBACK}?")),
        "{app_location}"
    );
    assert!(query_value(app_location, "code").is_some());
    assert_eq!(
        query_value(app_location, "state").as_deref(),
        Some("other-state")
    );
    assert_eq!(
        query_value(app_location, "iss").as_deref(),
        Some(APP_ORIGIN)
    );
}

#[sqlx::test]
async fn a_live_session_with_only_the_refresh_cookie_is_renewed_and_goes_straight_back(
    db_pool: PgPool,
) {
    register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &authorize_path("daibx", DAIBX_CALLBACK, &[]),
        &crate::support::refresh_cookie_only(&signed_in_person.session_cookies),
    )
    .await;

    assert!(location(&response).starts_with(&format!("{DAIBX_CALLBACK}?code=")));
    assert!(!session_cookie_header(&set_cookie_headers(&response)).is_empty());
}

#[sqlx::test]
async fn signing_up_from_an_app_keeps_its_branding_through_the_email_link(db_pool: PgPool) {
    register_both_apps(&db_pool).await;
    let request_id = start_app_sign_in(&db_pool, "daibx", DAIBX_CALLBACK, "").await;
    let email = unique_email();
    let invite_code = create_invite_code(&db_pool).await;
    let mut form_fields = sign_up_fields(&invite_code, &email, STRONG_PASSWORD);
    form_fields.push(("request", &request_id));

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &form_fields,
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let created_user_client: Option<String> =
        sqlx::query_scalar("SELECT signed_up_via_client_id FROM accounts.users WHERE email = $1")
            .bind(&email)
            .fetch_one(&db_pool)
            .await
            .expect("reading the user should succeed");
    assert_eq!(created_user_client.as_deref(), Some("daibx"));
    assert!(
        FindUserByEmail::new(&db_pool)
            .execute(&email)
            .await
            .expect("lookup")
            .is_some()
    );
    let link_token = latest_link_token(&email, 1).await;
    let email_text = crate::support::read_latest_email(&email, 1).await.text_body;
    assert!(
        email_text.contains(&format!("?token={link_token}&request={request_id}")),
        "{email_text}"
    );
    let verify_page = get(
        build_test_app(db_pool),
        &format!("/verify-email?token={link_token}&request={request_id}"),
    )
    .await;
    assert!(
        response_text(verify_page)
            .await
            .contains("/brand/daibx.css")
    );
}

#[sqlx::test]
async fn the_brand_stylesheet_carries_the_apps_colors_with_a_long_cache(db_pool: PgPool) {
    register_both_apps(&db_pool).await;

    let response = get(build_test_app(db_pool.clone()), "/brand/daibx.css").await;
    let unknown_response = get(build_test_app(db_pool.clone()), "/brand/nobody.css").await;
    let wrong_suffix_response = get(build_test_app(db_pool), "/brand/daibx.js").await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "content-type"),
        "text/css; charset=utf-8"
    );
    assert_eq!(
        header_text(&response, "cache-control"),
        "public, max-age=86400"
    );
    assert!(
        response_text(response)
            .await
            .contains("--brand: light-dark(#2456f0, #6b92ff);")
    );
    assert_eq!(unknown_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(wrong_suffix_response.status(), StatusCode::NOT_FOUND);
}
