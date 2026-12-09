use accounts::core::security::es256_jwt::verify_es256_jwt;
use accounts::features::app_messages::actions::deliver_app_messages::DeliverAppMessages;
use accounts::features::app_messages::actions::queue_app_messages::{
    AppMessageAudience, QueueAppMessages,
};
use accounts::features::app_messages::entities::app_message::AppMessageKind;
use accounts::features::client_grants::actions::record_client_grant::RecordClientGrant;
use accounts::features::scheduled_jobs::actions::run_minute_jobs::RunMinuteJobs;
use data_encoding::BASE64URL_NOPAD;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{
    APP_ORIGIN, DAIBX_CALLBACK, register_app_listening_at, run_statement, test_app_config,
    test_app_state,
};

struct QueuedMessage {
    message_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct MessageRow {
    attempts: i32,
    last_response_status: Option<i16>,
    is_delivered: bool,
    is_failed: bool,
    minutes_until_next_attempt: i64,
}

async fn app_answering(status_code: u16) -> MockServer {
    let app_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/backend/auth/backchannel"))
        .respond_with(ResponseTemplate::new(status_code))
        .mount(&app_server)
        .await;
    app_server
}

async fn queue_logout_for(db_pool: &PgPool, app_server: &MockServer) -> QueuedMessage {
    register_app_listening_at(
        db_pool,
        "daibx",
        "DaiBX",
        DAIBX_CALLBACK,
        &format!("{}/backend/auth/backchannel", app_server.uri()),
    )
    .await;
    let user_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO accounts.users (id, security_ref, name, email, password_hash, terms_version, terms_presented_at)
         VALUES ($1, $2, 'Ana Reyes', $3, 'unused', 'test-terms-1', now())",
    )
    .bind(user_id)
    .bind(Uuid::now_v7())
    .bind(format!("{user_id}@accounts.test"))
    .execute(db_pool)
    .await
    .expect("seeding a person should succeed");
    RecordClientGrant::new()
        .execute(db_pool, user_id, "daibx")
        .await
        .expect("granting should succeed");
    let session_id = Uuid::now_v7();
    let mut connection = db_pool.acquire().await.expect("a connection");
    let message_ids = QueueAppMessages::new()
        .execute(
            &mut connection,
            AppMessageAudience::EveryGrantedApp,
            user_id,
            AppMessageKind::Logout,
            Some(session_id),
        )
        .await
        .expect("queueing should succeed");
    QueuedMessage {
        message_id: message_ids[0],
        user_id,
        session_id,
    }
}

async fn message_row(db_pool: &PgPool) -> MessageRow {
    sqlx::query_as(
        "SELECT attempts, last_response_status,
                delivered_at IS NOT NULL AS is_delivered,
                failed_at IS NOT NULL AS is_failed,
                round(extract(epoch FROM next_attempt_at - now()) / 60)::int8 AS minutes_until_next_attempt
         FROM accounts.app_messages",
    )
    .fetch_one(db_pool)
    .await
    .expect("one message")
}

async fn logged_event_count(db_pool: &PgPool, event_type: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM accounts.security_events WHERE event_type::text = $1")
        .bind(event_type)
        .fetch_one(db_pool)
        .await
        .expect("the log should read")
}

async fn deliver_due(db_pool: &PgPool) {
    run_statement(
        db_pool,
        "UPDATE accounts.app_messages SET next_attempt_at = now() - interval '1 second'",
    )
    .await;
    DeliverAppMessages::new(&test_app_state(db_pool.clone()))
        .deliver_due(10)
        .await
        .expect("delivering should run");
}

#[sqlx::test]
async fn an_app_answering_200_gets_a_signed_logout_token_and_the_message_is_delivered(
    db_pool: PgPool,
) {
    let app_server = app_answering(200).await;
    let queued_message = queue_logout_for(&db_pool, &app_server).await;

    let delivery_tally = DeliverAppMessages::new(&test_app_state(db_pool.clone()))
        .deliver_now(&[queued_message.message_id])
        .await
        .expect("delivering should run");

    assert_eq!(delivery_tally.delivered_count, 1);
    let message = message_row(&db_pool).await;
    assert_eq!(
        (
            message.attempts,
            message.last_response_status,
            message.is_delivered
        ),
        (1, Some(200), true)
    );
    assert_eq!(
        logged_event_count(&db_pool, "app_told_to_sign_out").await,
        1
    );
    let received_requests = app_server
        .received_requests()
        .await
        .expect("requests are recorded");
    assert_eq!(received_requests.len(), 1);
    let form_body = String::from_utf8(received_requests[0].body.clone()).expect("a text body");
    let form_pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(&form_body).expect("a form body");
    assert_eq!(form_pairs.len(), 1);
    assert_eq!(form_pairs[0].0, "logout_token");
    let logout_token = &form_pairs[0].1;
    let header: Value = serde_json::from_slice(
        &BASE64URL_NOPAD
            .decode(
                logout_token
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .as_bytes(),
            )
            .expect("a base64url header"),
    )
    .expect("a JSON header");
    assert_eq!(header["typ"], "logout+jwt");
    let claims = verify_es256_jwt(
        logout_token,
        &test_app_config().id_token_keyring.published_keys(),
    )
    .expect("the logout token verifies");
    assert_eq!(claims["iss"], APP_ORIGIN);
    assert_eq!(claims["aud"], "daibx");
    assert_eq!(claims["sub"], queued_message.user_id.to_string());
    assert_eq!(claims["sid"], queued_message.session_id.to_string());
    assert_eq!(claims["jti"], queued_message.message_id.to_string());
    assert!(claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
}

#[sqlx::test]
async fn an_app_answering_400_has_the_message_marked_failed_for_good(db_pool: PgPool) {
    let app_server = app_answering(400).await;
    let queued_message = queue_logout_for(&db_pool, &app_server).await;

    DeliverAppMessages::new(&test_app_state(db_pool.clone()))
        .deliver_now(&[queued_message.message_id])
        .await
        .expect("delivering should run");
    deliver_due(&db_pool).await;

    let message = message_row(&db_pool).await;
    assert_eq!(
        (
            message.attempts,
            message.last_response_status,
            message.is_failed
        ),
        (1, Some(400), true)
    );
    assert_eq!(logged_event_count(&db_pool, "app_message_failed").await, 1);
    assert_eq!(
        app_server
            .received_requests()
            .await
            .map(|requests| requests.len()),
        Some(1)
    );
}

#[sqlx::test]
async fn an_app_answering_500_is_retried_after_1_then_2_then_4_minutes(db_pool: PgPool) {
    let app_server = app_answering(500).await;
    let queued_message = queue_logout_for(&db_pool, &app_server).await;

    DeliverAppMessages::new(&test_app_state(db_pool.clone()))
        .deliver_now(&[queued_message.message_id])
        .await
        .expect("delivering should run");
    let after_first_attempt = message_row(&db_pool).await;
    deliver_due(&db_pool).await;
    let after_second_attempt = message_row(&db_pool).await;
    deliver_due(&db_pool).await;
    let after_third_attempt = message_row(&db_pool).await;

    assert_eq!(
        (
            after_first_attempt.attempts,
            after_first_attempt.minutes_until_next_attempt
        ),
        (1, 1)
    );
    assert_eq!(
        (
            after_second_attempt.attempts,
            after_second_attempt.minutes_until_next_attempt
        ),
        (2, 2)
    );
    assert_eq!(
        (
            after_third_attempt.attempts,
            after_third_attempt.minutes_until_next_attempt
        ),
        (3, 4)
    );
    assert_eq!(after_third_attempt.last_response_status, Some(500));
    assert!(!after_third_attempt.is_delivered && !after_third_attempt.is_failed);
    assert_eq!(logged_event_count(&db_pool, "app_message_failed").await, 0);
}

#[sqlx::test]
async fn a_message_not_delivered_within_seven_days_fails_for_good(db_pool: PgPool) {
    let app_server = app_answering(503).await;
    queue_logout_for(&db_pool, &app_server).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.app_messages SET created_at = now() - interval '7 days', attempts = 12",
    )
    .await;

    deliver_due(&db_pool).await;

    let message = message_row(&db_pool).await;
    assert_eq!((message.attempts, message.is_failed), (13, true));
    assert_eq!(logged_event_count(&db_pool, "app_message_failed").await, 1);
}

#[sqlx::test]
async fn messages_that_are_not_due_yet_wait(db_pool: PgPool) {
    let app_server = app_answering(200).await;
    queue_logout_for(&db_pool, &app_server).await;

    let delivery_tally = DeliverAppMessages::new(&test_app_state(db_pool.clone()))
        .deliver_due(10)
        .await
        .expect("delivering should run");

    assert_eq!(
        delivery_tally.delivered_count, 0,
        "a fresh message belongs to the request that wrote it"
    );
    assert_eq!(
        app_server
            .received_requests()
            .await
            .map(|requests| requests.len()),
        Some(0)
    );
}

#[sqlx::test]
async fn the_minute_job_delivers_messages_that_are_due(db_pool: PgPool) {
    let app_server = app_answering(200).await;
    queue_logout_for(&db_pool, &app_server).await;
    run_statement(
        &db_pool,
        "UPDATE accounts.app_messages SET next_attempt_at = now() - interval '1 second'",
    )
    .await;

    let minute_job_tally = RunMinuteJobs::new(&test_app_state(db_pool.clone()))
        .execute()
        .await;

    assert_eq!(minute_job_tally.app_messages.delivered_count, 1);
    assert!(message_row(&db_pool).await.is_delivered);
}
