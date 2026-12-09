use axum::http::StatusCode;
use serde_json::Value;
use sqlx::PgPool;

use crate::oauth::token::{
    RegisteredApps, STUDY_AID_CALLBACK, code_for, exchange_code, register_both_apps,
};
use crate::support::{
    CODE_VERIFIER, DAIBX_CALLBACK, SignedInPerson, account_status, build_test_app,
    get_with_cookies, location, response_text, session_cookie_header, set_cookie_headers,
    sign_in_to_app, sign_up_with_authenticator, start_app_sign_in,
};

const DAIBX_SIGNED_OUT: &str = "https://dai-bx.vercel.app/signed-out";

async fn id_token_for(
    db_pool: &PgPool,
    registered_apps: &RegisteredApps,
    signed_in_person: &SignedInPerson,
    client_id: &str,
) -> String {
    let (callback, secret) = match client_id {
        "daibx" => (DAIBX_CALLBACK, registered_apps.daibx_secret.as_str()),
        _ => (
            STUDY_AID_CALLBACK,
            registered_apps.study_aid_secret.as_str(),
        ),
    };
    let code = code_for(db_pool, signed_in_person, client_id, callback).await;
    let response = exchange_code(db_pool, client_id, secret, &code, callback, CODE_VERIFIER).await;
    let body: Value =
        serde_json::from_str(&response_text(response).await).expect("the body is JSON");
    body["id_token"].as_str().expect("an ID token").to_owned()
}

fn end_session_path(id_token_hint: &str, post_logout_redirect_uri: Option<&str>) -> String {
    let mut query_pairs = vec![("id_token_hint", id_token_hint), ("state", "bye-789")];
    query_pairs.extend(
        post_logout_redirect_uri.map(|redirect_uri| ("post_logout_redirect_uri", redirect_uri)),
    );
    format!(
        "/oauth/end-session?{}",
        serde_urlencoded::to_string(&query_pairs).expect("the query should encode")
    )
}

async fn logout_rows(db_pool: &PgPool) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT client_id, sid IS NOT NULL FROM accounts.app_messages ORDER BY client_id",
    )
    .fetch_all(db_pool)
    .await
    .expect("the outbox should read")
}

#[sqlx::test]
async fn ends_the_browsers_session_named_in_the_hint_and_tells_only_the_other_apps(
    db_pool: PgPool,
) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    id_token_for(&db_pool, &registered_apps, &signed_in_person, "study-aid").await;
    let id_token_hint = id_token_for(&db_pool, &registered_apps, &signed_in_person, "daibx").await;

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &end_session_path(&id_token_hint, Some(DAIBX_SIGNED_OUT)),
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        format!("{DAIBX_SIGNED_OUT}?state=bye-789")
    );
    let set_cookies = set_cookie_headers(&response);
    assert!(
        set_cookies
            .iter()
            .any(|set_cookie| set_cookie.starts_with("__Host-accounts_access=;"))
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        logout_rows(&db_pool).await,
        [(String::from("study-aid"), true)]
    );
}

#[sqlx::test]
async fn a_hint_for_another_session_ends_nothing(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let id_token_hint = id_token_for(&db_pool, &registered_apps, &signed_in_person, "daibx").await;
    let request_id = start_app_sign_in(&db_pool, "study-aid", STUDY_AID_CALLBACK, "").await;
    let second_browser_response = sign_in_to_app(&db_pool, &signed_in_person, &request_id).await;
    let second_browser_cookies =
        session_cookie_header(&set_cookie_headers(&second_browser_response));

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &end_session_path(&id_token_hint, Some(DAIBX_SIGNED_OUT)),
        &second_browser_cookies,
    )
    .await;

    assert_eq!(
        location(&response),
        format!("{DAIBX_SIGNED_OUT}?state=bye-789")
    );
    assert!(set_cookie_headers(&response).is_empty());
    assert_eq!(
        account_status(&db_pool, &second_browser_cookies).await,
        StatusCode::OK
    );
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
    assert!(logout_rows(&db_pool).await.is_empty());
}

#[sqlx::test]
async fn an_unregistered_return_address_or_a_bad_hint_gets_the_error_page(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let id_token_hint = id_token_for(&db_pool, &registered_apps, &signed_in_person, "daibx").await;
    let forged_hint = format!("{}x", &id_token_hint[..id_token_hint.len() - 1]);

    for refused_path in [
        end_session_path(
            &id_token_hint,
            Some("https://dai-bx.vercel.app/signed-out/"),
        ),
        end_session_path(&id_token_hint, Some("https://evil.example.com/signed-out")),
        end_session_path(&forged_hint, Some(DAIBX_SIGNED_OUT)),
        String::from("/oauth/end-session"),
    ] {
        let response = get_with_cookies(
            build_test_app(db_pool.clone()),
            &refused_path,
            &signed_in_person.session_cookies,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{refused_path}");
        assert!(location(&response).is_empty());
        assert!(
            response_text(response)
                .await
                .contains("This sign-out link doesn")
        );
    }
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::OK
    );
}

#[sqlx::test]
async fn without_a_return_address_the_browser_lands_on_sign_in(db_pool: PgPool) {
    let registered_apps = register_both_apps(&db_pool).await;
    let signed_in_person = sign_up_with_authenticator(&db_pool).await;
    let id_token_hint = id_token_for(&db_pool, &registered_apps, &signed_in_person, "daibx").await;

    let response = get_with_cookies(
        build_test_app(db_pool.clone()),
        &end_session_path(&id_token_hint, None),
        &signed_in_person.session_cookies,
    )
    .await;

    assert_eq!(location(&response), "/sign-in");
    assert_eq!(
        account_status(&db_pool, &signed_in_person.session_cookies).await,
        StatusCode::SEE_OTHER
    );
}
