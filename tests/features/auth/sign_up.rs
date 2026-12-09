use accounts::core::config::app_config::AppConfig;
use accounts::core::config::smtp_settings::SmtpSettings;
use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::http::StatusCode;
use sqlx::PgPool;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{
    STRONG_PASSWORD, TEST_TERMS_VERSION, build_test_app, build_test_app_with,
    count_emails_after_a_pause, create_invite_code, form_error, latest_link_token, post_form,
    recorded_event_types, response_text, sign_up_fields, test_app_config, unique_email,
};

#[sqlx::test]
async fn sign_up_shows_check_your_email_creates_an_unverified_account_and_emails_a_link(
    db_pool: PgPool,
) {
    let invite_code = create_invite_code(&db_pool).await;
    let email = unique_email();

    let response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&invite_code, &email, STRONG_PASSWORD),
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let check_email_page = response_text(response).await;
    assert!(check_email_page.contains("Check your email"));
    assert!(check_email_page.contains(&email));
    let created_user = FindUserByEmail::new(&db_pool)
        .execute(&email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist");
    assert!(!created_user.is_email_verified);
    assert_eq!(created_user.name, "Shan Padayhag");
    assert_eq!(created_user.terms_version, TEST_TERMS_VERSION);
    assert!(created_user.password_hash.starts_with("$argon2id$"));
    assert_eq!(latest_link_token(&email, 1).await.len(), 43);
    assert_eq!(
        recorded_event_types(&db_pool, &email).await,
        vec![SecurityEventType::SignUp, SecurityEventType::InviteUsed]
    );
}

#[sqlx::test]
async fn sign_up_explains_each_invalid_field(db_pool: PgPool) {
    let invite_code = create_invite_code(&db_pool).await;
    let long_name = "x".repeat(101);
    let invalid_forms: Vec<Vec<(&str, &str)>> = vec![
        vec![("name", "  ")],
        vec![("name", &long_name)],
        vec![("email", "not an email")],
        vec![("password", "too short")],
        vec![("password", "passwordpassword")],
        vec![("invite_code", "")],
        vec![("age_confirmed", "no")],
        vec![("terms_version", "an-old-version")],
    ];

    let mut error_messages = Vec::new();
    for invalid_fields in invalid_forms {
        let email = unique_email();
        let mut form_fields = sign_up_fields(&invite_code, &email, STRONG_PASSWORD);
        for (field_name, field_value) in invalid_fields {
            form_fields.retain(|(existing_name, _)| *existing_name != field_name);
            form_fields.push((field_name, field_value));
        }

        let response = post_form(
            build_test_app(db_pool.clone()),
            "/sign-up",
            &form_fields,
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        error_messages.push(form_error(&response_text(response).await));
    }

    error_messages.sort();
    error_messages.dedup();
    assert!(
        error_messages.len() >= 7,
        "each field should explain itself: {error_messages:?}"
    );
}

#[sqlx::test]
async fn sign_up_gives_one_message_for_unknown_used_expired_or_malformed_invites(db_pool: PgPool) {
    let used_invite_code = create_invite_code(&db_pool).await;
    post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&used_invite_code, &unique_email(), STRONG_PASSWORD),
        "",
    )
    .await;
    let expired_invite_code = create_invite_code(&db_pool).await;
    sqlx::query("UPDATE accounts.invites SET expires_at = now() - interval '1 minute' WHERE used_at IS NULL")
        .execute(&db_pool)
        .await
        .expect("expiring the invite should succeed");

    let mut error_messages = Vec::new();
    for refused_code in [
        "K7QM-2XRD-9FTB-0011",
        used_invite_code.as_str(),
        expired_invite_code.as_str(),
        "nonsense",
    ] {
        let response = post_form(
            build_test_app(db_pool.clone()),
            "/sign-up",
            &sign_up_fields(refused_code, &unique_email(), STRONG_PASSWORD),
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        error_messages.push(form_error(&response_text(response).await));
    }

    error_messages.dedup();
    assert_eq!(
        error_messages.len(),
        1,
        "messages differ: {error_messages:?}"
    );
}

#[sqlx::test]
async fn sign_up_answers_a_taken_email_exactly_like_a_new_one(db_pool: PgPool) {
    let email = unique_email();
    let first_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&create_invite_code(&db_pool).await, &email, STRONG_PASSWORD),
        "",
    )
    .await;
    let second_invite_code = create_invite_code(&db_pool).await;

    let repeated_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&second_invite_code, &email.to_uppercase(), STRONG_PASSWORD),
        "",
    )
    .await;

    assert_eq!(first_response.status(), StatusCode::OK);
    assert_eq!(repeated_response.status(), StatusCode::OK);
    assert_eq!(
        response_text(first_response).await,
        response_text(repeated_response)
            .await
            .replace(&email.to_uppercase(), &email)
    );
    assert_eq!(count_emails_after_a_pause(&email).await, 1);
    let untouched_invite_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-up",
        &sign_up_fields(&second_invite_code, &unique_email(), STRONG_PASSWORD),
        "",
    )
    .await;
    assert_eq!(untouched_invite_response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn sign_up_skips_the_invite_when_open_signups_is_on(db_pool: PgPool) {
    let open_app_config = AppConfig {
        open_signups: true,
        ..test_app_config()
    };
    let email = unique_email();
    let mut form_fields = sign_up_fields("", &email, STRONG_PASSWORD);
    form_fields.retain(|(field_name, _)| *field_name != "invite_code");

    let response = post_form(
        build_test_app_with(db_pool, open_app_config),
        "/sign-up",
        &form_fields,
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn sign_up_page_asks_for_an_invite_only_while_signups_are_closed(db_pool: PgPool) {
    let closed_page =
        response_text(crate::support::get(build_test_app(db_pool.clone()), "/sign-up").await).await;
    let open_page = response_text(
        crate::support::get(
            build_test_app_with(
                db_pool,
                AppConfig {
                    open_signups: true,
                    ..test_app_config()
                },
            ),
            "/sign-up",
        )
        .await,
    )
    .await;

    assert!(closed_page.contains("name=\"invite_code\""));
    assert!(!open_page.contains("name=\"invite_code\""));
    assert!(closed_page.contains(&format!("value=\"{TEST_TERMS_VERSION}\"")));
}

#[sqlx::test]
async fn sign_up_refuses_a_password_found_in_breaches(db_pool: PgPool) {
    let breached_password = "an otherwise fine long passphrase";
    let password_sha1_hex = {
        use sha1::{Digest, Sha1};
        data_encoding::HEXUPPER.encode(&Sha1::digest(breached_password.as_bytes()))
    };
    let hibp_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("{}:9\r\n", &password_sha1_hex[5..])),
        )
        .mount(&hibp_server)
        .await;
    let hibp_app_config = AppConfig {
        hibp_api_base_url: hibp_server.uri(),
        ..test_app_config()
    };

    let response = post_form(
        build_test_app_with(db_pool.clone(), hibp_app_config),
        "/sign-up",
        &sign_up_fields(
            &create_invite_code(&db_pool).await,
            &unique_email(),
            breached_password,
        ),
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(form_error(&response_text(response).await).contains("breach"));
}

#[sqlx::test]
async fn sign_up_rolls_back_entirely_when_the_verification_email_fails(db_pool: PgPool) {
    let base_app_config = test_app_config();
    let broken_mail_config = AppConfig {
        smtp_settings: SmtpSettings {
            port: 9,
            ..base_app_config.smtp_settings.clone()
        },
        ..base_app_config
    };
    let invite_code = create_invite_code(&db_pool).await;
    let email = unique_email();

    let response = post_form(
        build_test_app_with(db_pool.clone(), broken_mail_config),
        "/sign-up",
        &sign_up_fields(&invite_code, &email, STRONG_PASSWORD),
        "",
    )
    .await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let missing_user = FindUserByEmail::new(&db_pool)
        .execute(&email)
        .await
        .expect("lookup should succeed");
    assert!(missing_user.is_none());
    let retry_response = post_form(
        build_test_app(db_pool),
        "/sign-up",
        &sign_up_fields(&invite_code, &email, STRONG_PASSWORD),
        "",
    )
    .await;
    assert_eq!(retry_response.status(), StatusCode::OK);
}
