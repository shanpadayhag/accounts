use accounts::features::client_grants::actions::record_client_grant::RecordClientGrant;
use accounts::features::clients::actions::register_client::RegisterClient;
use accounts::features::clients::entities::brand_colors::BrandColors;
use accounts::features::clients::entities::client::ClientSettings;
use accounts::features::security_log::entities::security_event::SecurityEventType;
use accounts::features::users::actions::find_user_by_email::FindUserByEmail;
use axum::body::Body;
use axum::http::{Response, StatusCode};
use sqlx::PgPool;

use crate::support::{
    STRONG_PASSWORD, SignedInPerson, account_status, build_test_app, cookie_pair,
    count_emails_after_a_pause, count_rows, enter_code, find_set_cookie, form_error,
    latest_link_token, location, next_totp_code, post_form, recorded_event_types, response_text,
    run_statement, session_cookie_header, set_cookie_headers, sign_in, sign_in_to_code_step,
    sign_up_with_authenticator, unique_email,
};

const NEW_PASSWORD: &str = "amber kettle hums beneath nine slow bridges";

async fn request_reset(db_pool: &PgPool, email: &str) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/forgot-password",
        &[("email", email)],
        "",
    )
    .await
}

pub(crate) async fn complete_reset(
    db_pool: &PgPool,
    link_token: &str,
    password: &str,
) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        "/reset-password",
        &[("token", link_token), ("password", password)],
        "",
    )
    .await
}

pub(crate) async fn reset_link_token(
    db_pool: &PgPool,
    signed_in_person: &SignedInPerson,
) -> String {
    let request_response = request_reset(db_pool, &signed_in_person.email).await;
    assert_eq!(request_response.status(), StatusCode::OK);
    latest_link_token(&signed_in_person.email, 2).await
}

fn app_settings(display_name: &str) -> ClientSettings {
    ClientSettings {
        display_name: display_name.to_owned(),
        brand_colors: BrandColors {
            brand_light: String::from("#2456f0"),
            brand_ink_light: String::from("#ffffff"),
            brand_text_light: String::from("#2456f0"),
            brand_dark: String::from("#6b92ff"),
            brand_ink_dark: String::from("#050b1f"),
            brand_text_dark: String::from("#7d9fff"),
        },
        logo: String::from("daibx.svg"),
        redirect_uris: vec![String::from("https://app.example/backend/auth/callback")],
        redirect_uri_patterns: Vec::new(),
        post_sign_out_uris: Vec::new(),
        backchannel_uri: String::from("https://app.example/backend/auth/backchannel"),
    }
}

#[sqlx::test]
async fn the_forgot_password_page_answers_known_and_unknown_emails_the_same(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let unknown_email = unique_email();

    let known_response = request_reset(&db_pool, &signed_in_person.email).await;
    let unknown_response = request_reset(&db_pool, &unknown_email).await;

    assert_eq!(known_response.status(), StatusCode::OK);
    assert_eq!(unknown_response.status(), StatusCode::OK);
    assert_eq!(
        response_text(known_response)
            .await
            .replace(&signed_in_person.email, "EMAIL"),
        response_text(unknown_response)
            .await
            .replace(&unknown_email, "EMAIL")
    );
    latest_link_token(&signed_in_person.email, 2).await;
    assert_eq!(count_emails_after_a_pause(&unknown_email).await, 0);
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::PasswordResetRequested)
    );
}

#[sqlx::test]
async fn a_malformed_email_is_explained_on_the_page(db_pool: PgPool) {
    let response = request_reset(&db_pool, "not-an-email").await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        form_error(&response_text(response).await),
        "Enter a valid email address."
    );
}

#[sqlx::test]
async fn the_fourth_request_in_an_hour_is_refused(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    for _ in 0..3 {
        assert_eq!(
            request_reset(&db_pool, &signed_in_person.email)
                .await
                .status(),
            StatusCode::OK
        );
    }

    let fourth_response = request_reset(&db_pool, &signed_in_person.email).await;

    assert_eq!(fourth_response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response_text(fourth_response)
            .await
            .contains("Too many attempts")
    );
}

#[sqlx::test]
async fn opening_the_link_shows_the_new_password_form_without_spending_the_token(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;

    let page_response = crate::support::get(
        build_test_app(db_pool.clone()),
        &format!("/reset-password?token={link_token}"),
    )
    .await;

    assert_eq!(page_response.status(), StatusCode::OK);
    assert!(
        response_text(page_response)
            .await
            .contains(&format!("value=\"{link_token}\""))
    );
    assert_eq!(
        location(&complete_reset(&db_pool, &link_token, NEW_PASSWORD).await),
        "/sign-in/code"
    );
}

#[sqlx::test]
async fn a_reset_ends_every_session_and_device_and_still_asks_for_a_code(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let challenge_cookie = sign_in_to_code_step(&db_pool, &signed_in_person.email).await;
    let remembered_response = enter_code(
        &db_pool,
        &challenge_cookie,
        &next_totp_code(&signed_in_person.totp_secret),
        true,
    )
    .await;
    let remembered_cookies = set_cookie_headers(&remembered_response);
    let remembered_session_cookies = session_cookie_header(&remembered_cookies);
    let device_cookie = cookie_pair(&find_set_cookie(
        &remembered_cookies,
        "__Host-accounts_device",
    ));
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;

    let response = complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/sign-in/code");
    let set_cookies = set_cookie_headers(&response);
    let reset_challenge_cookie =
        cookie_pair(&find_set_cookie(&set_cookies, "__Host-accounts_challenge"));
    for cleared_cookie in [
        "__Host-accounts_access",
        "__Host-accounts_refresh",
        "__Host-accounts_device",
        "__Host-accounts_browser",
    ] {
        assert!(find_set_cookie(&set_cookies, cleared_cookie).contains("Max-Age=0"));
    }
    assert_eq!(count_rows(&db_pool, "known_browsers").await, 0);
    for old_session_cookies in [
        &signed_in_person.session_cookies,
        &remembered_session_cookies,
    ] {
        assert_eq!(
            account_status(&db_pool, old_session_cookies).await,
            StatusCode::SEE_OTHER
        );
    }
    assert_eq!(
        sign_in(&db_pool, &signed_in_person.email, STRONG_PASSWORD, "")
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let device_sign_in = sign_in(
        &db_pool,
        &signed_in_person.email,
        NEW_PASSWORD,
        &device_cookie,
    )
    .await;
    assert_eq!(location(&device_sign_in), "/sign-in/code");
    let code_response = post_form(
        build_test_app(db_pool.clone()),
        "/sign-in/recovery-code",
        &[("recovery_code", &signed_in_person.recovery_codes[0])],
        &reset_challenge_cookie,
    )
    .await;
    assert_eq!(location(&code_response), "/account");
    assert!(
        recorded_event_types(&db_pool, &signed_in_person.email)
            .await
            .contains(&SecurityEventType::PasswordResetCompleted)
    );
}

#[sqlx::test]
async fn a_reset_tells_every_app_the_person_used_to_sign_them_out(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let user_id = FindUserByEmail::new(&db_pool)
        .execute(&signed_in_person.email)
        .await
        .expect("lookup should succeed")
        .expect("the account should exist")
        .id;
    for (client_id, display_name) in [("daibx", "DaiBX"), ("study-aid", "Study Aid")] {
        RegisterClient::new(&db_pool)
            .execute(client_id, app_settings(display_name))
            .await
            .expect("registering should succeed");
        RecordClientGrant::new()
            .execute(&db_pool, user_id, client_id)
            .await
            .expect("recording should succeed");
    }
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;

    complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;

    let queued_messages: Vec<(String, String, uuid::Uuid, Option<uuid::Uuid>)> = sqlx::query_as(
        "SELECT client_id, kind::text, subject, sid FROM accounts.app_messages ORDER BY client_id",
    )
    .fetch_all(&db_pool)
    .await
    .expect("listing should succeed");
    assert_eq!(
        queued_messages,
        vec![
            (String::from("daibx"), String::from("logout"), user_id, None),
            (
                String::from("study-aid"),
                String::from("logout"),
                user_id,
                None
            ),
        ]
    );
}

#[sqlx::test]
async fn a_used_link_is_refused(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;
    complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;

    let reused_response = complete_reset(
        &db_pool,
        &link_token,
        "copper lanterns sway over quiet harbour stones",
    )
    .await;

    assert_eq!(reused_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(form_error(&response_text(reused_response).await).contains("ask for a new one"));
}

#[sqlx::test]
async fn a_link_older_than_30_minutes_is_refused_and_changes_nothing(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.email_tokens SET expires_at = now() - interval '1 minute' WHERE purpose = 'password_reset'",
    )
    .await;

    let response = complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn a_refused_new_password_keeps_the_link_usable(db_pool: PgPool) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;

    let weak_response = complete_reset(&db_pool, &link_token, "short").await;
    let strong_response = complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;

    assert_eq!(weak_response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        response_text(weak_response)
            .await
            .contains(&format!("value=\"{link_token}\""))
    );
    assert_eq!(strong_response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn the_first_code_sign_in_after_a_reset_queues_an_alert_from_a_once_known_browser(
    db_pool: PgPool,
) {
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let link_token = reset_link_token(&db_pool, &signed_in_person).await;
    let reset_response = complete_reset(&db_pool, &link_token, NEW_PASSWORD).await;
    let reset_challenge_cookie = cookie_pair(&find_set_cookie(
        &set_cookie_headers(&reset_response),
        "__Host-accounts_challenge",
    ));

    let response = enter_code(
        &db_pool,
        &format!(
            "{reset_challenge_cookie}; {}",
            signed_in_person.browser_cookie
        ),
        &next_totp_code(&signed_in_person.totp_secret),
        false,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(count_rows(&db_pool, "pending_sign_in_alerts").await, 1);
}
