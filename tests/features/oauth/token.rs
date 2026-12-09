use accounts::core::security::es256_jwt::verify_es256_jwt;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use data_encoding::BASE64;
use serde_json::{Map, Value};
use sqlx::PgPool;

use crate::support::{
    APP_ORIGIN, CODE_VERIFIER, DAIBX_CALLBACK, SignedInPerson, TEST_CLIENT_IP, account_status,
    authorize_path, build_test_app, count_rows, get_with_cookies, header_text, location,
    query_value, register_app, response_text, run_statement, send, session_cookie_header,
    set_cookie_headers, sign_in_to_app, sign_up_with_authenticator, start_app_sign_in,
    test_app_config,
};

pub(crate) const STUDY_AID_CALLBACK: &str = "https://study-aid.vercel.app/backend/auth/callback";
const WRONG_VERIFIER: &str = "a-different-verifier-that-is-long-enough-to-be-well-formed";

pub(crate) struct RegisteredApps {
    pub(crate) daibx_secret: String,
    pub(crate) study_aid_secret: String,
}

pub(crate) async fn register_both_apps(db_pool: &PgPool) -> RegisteredApps {
    RegisteredApps {
        daibx_secret: register_app(db_pool, "daibx", "DaiBX", DAIBX_CALLBACK, None).await,
        study_aid_secret: register_app(db_pool, "study-aid", "Study Aid", STUDY_AID_CALLBACK, None)
            .await,
    }
}

pub(crate) async fn code_for(
    db_pool: &PgPool,
    signed_in_person: &SignedInPerson,
    client_id: &str,
    redirect_uri: &str,
) -> String {
    let authorize_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &authorize_path(client_id, redirect_uri, &[]),
        &signed_in_person.session_cookies,
    )
    .await;
    query_value(location(&authorize_response), "code").expect("a live session gets a code")
}

pub(crate) async fn exchange(
    db_pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    form_fields: &[(&str, &str)],
) -> Response<Body> {
    let basic_credentials = BASE64.encode(format!("{client_id}:{client_secret}").as_bytes());
    let request = Request::post("/oauth/token")
        .header(header::AUTHORIZATION, format!("Basic {basic_credentials}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-vercel-forwarded-for", TEST_CLIENT_IP)
        .body(Body::from(
            serde_urlencoded::to_string(form_fields).expect("the form should encode"),
        ))
        .expect("the request should build");
    send(build_test_app(db_pool.clone()), request).await
}

pub(crate) async fn exchange_code(
    db_pool: &PgPool,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Response<Body> {
    exchange(
        db_pool,
        client_id,
        client_secret,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ],
    )
    .await
}

async fn error_code(response: Response<Body>) -> String {
    let body: Value =
        serde_json::from_str(&response_text(response).await).expect("the body is JSON");
    body["error"].as_str().unwrap_or_default().to_owned()
}

pub(crate) async fn verified_claims(response: Response<Body>) -> Map<String, Value> {
    let body: Value =
        serde_json::from_str(&response_text(response).await).expect("the body is JSON");
    let id_token = body["id_token"].as_str().expect("an ID token");
    verify_es256_jwt(
        id_token,
        &test_app_config().id_token_keyring.published_keys(),
    )
    .expect("the ID token verifies against the published keys")
}

#[sqlx::test]
async fn a_good_code_buys_one_signed_id_token_and_nothing_else(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let code = code_for(&db_pool, &signed_in_person, "daibx", DAIBX_CALLBACK).await;

    let response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header_text(&response, "cache-control"), "no-store");
    let body_text = response_text(response).await;
    let body: Map<String, Value> = serde_json::from_str(&body_text).expect("the body is JSON");
    let mut body_keys: Vec<&str> = body.keys().map(String::as_str).collect();
    body_keys.sort_unstable();
    assert_eq!(body_keys, ["expires_in", "id_token", "token_type"]);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 300);
    let claims = verify_es256_jwt(
        body["id_token"].as_str().expect("an ID token"),
        &test_app_config().id_token_keyring.published_keys(),
    )
    .expect("the ID token verifies");
    assert_eq!(claims["iss"], APP_ORIGIN);
    assert_eq!(claims["aud"], "daibx");
    assert_eq!(claims["azp"], "daibx");
    assert_eq!(claims["nonce"], "nonce-456");
    assert_eq!(claims["email"], signed_in_person.email.as_str());
    assert_eq!(claims["email_verified"], true);
    assert_eq!(
        claims["exp"]
            .as_i64()
            .zip(claims["iat"].as_i64())
            .map(|(exp, iat)| exp - iat),
        Some(300)
    );
    for claim_name in ["sub", "sid", "name", "auth_time"] {
        assert!(claims.contains_key(claim_name), "missing {claim_name}");
    }
    assert_eq!(count_rows(&db_pool, "client_grants").await, 1);
}

#[sqlx::test]
async fn a_wrong_secret_an_unknown_app_or_no_credentials_is_an_invalid_client(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let code = code_for(&db_pool, &signed_in_person, "daibx", DAIBX_CALLBACK).await;

    let wrong_secret_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.study_aid_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    let unknown_app_response = exchange_code(
        &db_pool,
        "nobody",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    let no_credentials_response = send(
        build_test_app(db_pool.clone()),
        Request::post("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}"
            )))
            .expect("the request should build"),
    )
    .await;

    for response in [
        wrong_secret_response,
        unknown_app_response,
        no_credentials_response,
    ] {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(header_text(&response, "www-authenticate").starts_with("Basic"));
        assert_eq!(error_code(response).await, "invalid_client");
    }
    let good_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    assert_eq!(
        good_response.status(),
        StatusCode::OK,
        "a refused client never spends the code"
    );
}

#[sqlx::test]
async fn another_app_redirect_or_verifier_is_an_invalid_grant_and_leaves_the_code(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let code = code_for(&db_pool, &signed_in_person, "daibx", DAIBX_CALLBACK).await;

    let other_app_response = exchange_code(
        &db_pool,
        "study-aid",
        &registered_apps.study_aid_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    let other_redirect_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        &format!("{DAIBX_CALLBACK}/"),
        CODE_VERIFIER,
    )
    .await;
    let wrong_verifier_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        WRONG_VERIFIER,
    )
    .await;

    for response in [
        other_app_response,
        other_redirect_response,
        wrong_verifier_response,
    ] {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(header_text(&response, "cache-control"), "no-store");
        assert_eq!(error_code(response).await, "invalid_grant");
    }
    let good_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    assert_eq!(good_response.status(), StatusCode::OK);
}

#[sqlx::test]
async fn an_expired_or_made_up_code_is_an_invalid_grant(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let code = code_for(&db_pool, &signed_in_person, "daibx", DAIBX_CALLBACK).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.authorization_codes SET expires_at = now() - interval '1 second'",
    )
    .await;

    let expired_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    let made_up_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        "qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw",
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;

    assert_eq!(error_code(expired_response).await, "invalid_grant");
    assert_eq!(error_code(made_up_response).await, "invalid_grant");
}

#[sqlx::test]
async fn a_reused_code_is_refused_and_ends_the_session_behind_it_everywhere(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let study_aid_code =
        code_for(&db_pool, &signed_in_person, "study-aid", STUDY_AID_CALLBACK).await;
    let study_aid_response = exchange_code(
        &db_pool,
        "study-aid",
        &registered_apps.study_aid_secret,
        &study_aid_code,
        STUDY_AID_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    assert_eq!(study_aid_response.status(), StatusCode::OK);
    let code = code_for(&db_pool, &signed_in_person, "daibx", DAIBX_CALLBACK).await;
    let first_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;
    assert_eq!(first_response.status(), StatusCode::OK);

    let reuse_response = exchange_code(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &code,
        DAIBX_CALLBACK,
        CODE_VERIFIER,
    )
    .await;

    assert_eq!(reuse_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_code(reuse_response).await, "invalid_grant");
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
    let logout_rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT client_id, sid IS NOT NULL FROM accounts.app_messages WHERE kind = 'logout' ORDER BY client_id",
    )
    .fetch_all(&db_pool)
    .await
    .expect("the outbox should read");
    assert_eq!(
        logout_rows,
        [
            (String::from("daibx"), true),
            (String::from("study-aid"), true)
        ]
    );
    let reuse_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accounts.security_events WHERE event_type = 'code_reuse_detected'",
    )
    .fetch_one(&db_pool)
    .await
    .expect("the log should read");
    assert_eq!(reuse_events, 1);
}

#[sqlx::test]
async fn other_grants_and_missing_fields_are_refused(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;

    let refresh_response = exchange(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &[("grant_type", "refresh_token"), ("refresh_token", "x")],
    )
    .await;
    let missing_verifier_response = exchange(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &[
            ("grant_type", "authorization_code"),
            ("code", "x"),
            ("redirect_uri", DAIBX_CALLBACK),
        ],
    )
    .await;

    assert_eq!(refresh_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_code(refresh_response).await, "unsupported_grant_type");
    assert_eq!(
        error_code(missing_verifier_response).await,
        "invalid_request"
    );
}

#[sqlx::test]
async fn repeated_wrong_secrets_from_one_address_are_slowed_down(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;

    for _ in 0..6 {
        let response = exchange(
            &db_pool,
            "daibx",
            "not-the-secret",
            &[("grant_type", "authorization_code")],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked_response = exchange(
        &db_pool,
        "daibx",
        &registered_apps.daibx_secret,
        &[("grant_type", "authorization_code")],
    )
    .await;

    assert_eq!(blocked_response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        header_text(&blocked_response, "retry-after")
            .parse::<u64>()
            .is_ok_and(|seconds| seconds > 0)
    );
}

#[sqlx::test]
async fn a_second_app_in_the_same_browser_signs_in_without_any_prompt(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let request_id = start_app_sign_in(&db_pool, "daibx", DAIBX_CALLBACK, "").await;
    let daibx_sign_in_response = sign_in_to_app(&db_pool, &signed_in_person, &request_id).await;
    let browser_cookies = session_cookie_header(&set_cookie_headers(&daibx_sign_in_response));
    let daibx_code = query_value(location(&daibx_sign_in_response), "code").expect("a DaiBX code");
    let daibx_claims = verified_claims(
        exchange_code(
            &db_pool,
            "daibx",
            &registered_apps.daibx_secret,
            &daibx_code,
            DAIBX_CALLBACK,
            CODE_VERIFIER,
        )
        .await,
    )
    .await;

    let study_aid_response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &authorize_path("study-aid", STUDY_AID_CALLBACK, &[]),
        &browser_cookies,
    )
    .await;

    let study_aid_location = location(&study_aid_response);
    assert!(
        study_aid_location.starts_with(&format!("{STUDY_AID_CALLBACK}?")),
        "{study_aid_location}"
    );
    let study_aid_code = query_value(study_aid_location, "code").expect("a Study Aid code");
    let study_aid_claims = verified_claims(
        exchange_code(
            &db_pool,
            "study-aid",
            &registered_apps.study_aid_secret,
            &study_aid_code,
            STUDY_AID_CALLBACK,
            CODE_VERIFIER,
        )
        .await,
    )
    .await;
    assert_eq!(study_aid_claims["aud"], "study-aid");
    assert_eq!(study_aid_claims["sub"], daibx_claims["sub"]);
    assert_eq!(study_aid_claims["sid"], daibx_claims["sid"]);
    assert_eq!(count_rows(&db_pool, "client_grants").await, 2);
}
