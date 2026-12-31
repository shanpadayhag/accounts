use axum::body::Body;
use axum::http::{Response, StatusCode};
use sqlx::PgPool;
use uuid::Uuid;

use crate::support::{
    DAIBX_CALLBACK, SignedInPerson, build_test_app, enter_code, post_form, register_app,
    response_text, session_cookie_header, set_cookie_headers, sign_in_to_code_step,
};

pub const STUDY_AID_CALLBACK: &str = "https://study-aid.vercel.app/backend/auth/callback";

pub async fn post_account_form(
    db_pool: &PgPool,
    path: &str,
    form_fields: &[(&str, &str)],
    cookie_header: &str,
) -> Response<Body> {
    post_form(
        build_test_app(db_pool.clone()),
        path,
        form_fields,
        cookie_header,
    )
    .await
}

pub async fn second_browser(
    db_pool: &PgPool,
    signed_in_person: &SignedInPerson,
    recovery_code: &str,
) -> String {
    let challenge_cookie = sign_in_to_code_step(db_pool, &signed_in_person.email).await;
    let code_response = enter_code(db_pool, &challenge_cookie, recovery_code, false).await;
    assert_eq!(code_response.status(), StatusCode::SEE_OTHER);
    session_cookie_header(&set_cookie_headers(&code_response))
}

pub async fn grant_both_apps(db_pool: &PgPool) {
    register_app(db_pool, "daibx", "DaiBX", DAIBX_CALLBACK, None).await;
    register_app(db_pool, "study-aid", "Study Aid", STUDY_AID_CALLBACK, None).await;
    sqlx::query(
        "INSERT INTO accounts.client_grants (user_id, client_id, first_used_at, last_used_at)
         SELECT users.id, clients.id, timestamptz '2026-10-23 10:00Z', now()
         FROM accounts.users CROSS JOIN accounts.clients",
    )
    .execute(db_pool)
    .await
    .expect("granting should succeed");
}

pub async fn session_ids_newest_first(db_pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT id FROM accounts.accounts_sessions ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(db_pool)
    .await
    .expect("sessions should list")
}

pub async fn queued_messages(db_pool: &PgPool) -> Vec<(String, String, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT client_id, kind::text, sid FROM accounts.app_messages ORDER BY client_id, sid",
    )
    .fetch_all(db_pool)
    .await
    .expect("the outbox should read")
}

pub async fn page_error(response: Response<Body>) -> String {
    crate::support::form_error(&response_text(response).await).replace("&#39;", "'")
}

pub fn logout_rows_for(session_id: Option<Uuid>) -> Vec<(String, String, Option<Uuid>)> {
    ["daibx", "study-aid"]
        .map(|client_id| (String::from(client_id), String::from("logout"), session_id))
        .to_vec()
}
