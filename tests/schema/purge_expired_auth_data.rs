use sqlx::PgPool;
use sqlx::types::Uuid;

use crate::support::{
    count_rows, purge, random_hash, seed_accounts_session, seed_client, seed_user,
};

async fn seed_authorization_request(db_pool: &PgPool, expires_in: &str) {
    sqlx::query(
        "INSERT INTO accounts.authorization_requests
             (id, client_id, redirect_uri, state, nonce, code_challenge, expires_at)
         VALUES (gen_random_uuid(), 'daibx', 'https://app.test/callback', 'state', 'nonce',
             'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', now() + $1::interval)",
    )
    .bind(expires_in)
    .execute(db_pool)
    .await
    .expect("seed request insert should succeed");
}

async fn seed_authorization_code(
    db_pool: &PgPool,
    user_id: Uuid,
    accounts_session_id: Uuid,
    expires_in: &str,
) {
    sqlx::query(
        "INSERT INTO accounts.authorization_codes
             (id, code_hash, client_id, user_id, accounts_session_id, redirect_uri, code_challenge,
              nonce, auth_time, expires_at)
         VALUES (gen_random_uuid(), $1, 'daibx', $2, $3, 'https://app.test/callback',
             'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'nonce', now(), now() + $4::interval)",
    )
    .bind(random_hash())
    .bind(user_id)
    .bind(accounts_session_id)
    .bind(expires_in)
    .execute(db_pool)
    .await
    .expect("seed code insert should succeed");
}

async fn seed_app_message(db_pool: &PgPool, user_id: Uuid, delivered_ago: Option<&str>) {
    sqlx::query(
        "INSERT INTO accounts.app_messages (id, client_id, kind, subject, delivered_at)
         VALUES (gen_random_uuid(), 'daibx', 'logout', $1, now() - $2::interval)",
    )
    .bind(user_id)
    .bind(delivered_ago)
    .execute(db_pool)
    .await
    .expect("seed message insert should succeed");
}

#[sqlx::test]
async fn deletes_expired_codes_and_requests_and_keeps_live_ones(db_pool: PgPool) {
    seed_client(&db_pool, "daibx").await;
    let user_id = seed_user(&db_pool, "person@accounts.test").await;
    let accounts_session_id = seed_accounts_session(&db_pool, user_id, "1 minute").await;
    seed_authorization_request(&db_pool, "-1 minute").await;
    seed_authorization_request(&db_pool, "10 minutes").await;
    seed_authorization_code(&db_pool, user_id, accounts_session_id, "-1 second").await;
    seed_authorization_code(&db_pool, user_id, accounts_session_id, "60 seconds").await;

    purge(&db_pool).await;

    assert_eq!(
        count_rows(&db_pool, "accounts.authorization_requests").await,
        1
    );
    assert_eq!(
        count_rows(&db_pool, "accounts.authorization_codes").await,
        1
    );
}

#[sqlx::test]
async fn deletes_messages_delivered_over_30_days_ago_and_keeps_the_rest(db_pool: PgPool) {
    seed_client(&db_pool, "daibx").await;
    let user_id = seed_user(&db_pool, "person@accounts.test").await;
    seed_app_message(&db_pool, user_id, Some("31 days")).await;
    seed_app_message(&db_pool, user_id, Some("29 days")).await;
    seed_app_message(&db_pool, user_id, None).await;

    purge(&db_pool).await;

    assert_eq!(count_rows(&db_pool, "accounts.app_messages").await, 2);
}

#[sqlx::test]
async fn deletes_idle_too_old_and_revoked_accounts_sessions(db_pool: PgPool) {
    let user_id = seed_user(&db_pool, "person@accounts.test").await;
    seed_accounts_session(&db_pool, user_id, "8 days").await;
    seed_accounts_session(&db_pool, user_id, "1 hour").await;
    let revoked_session_id = seed_accounts_session(&db_pool, user_id, "1 hour").await;
    sqlx::query("UPDATE accounts.accounts_sessions SET revoked_at = now() WHERE id = $1")
        .bind(revoked_session_id)
        .execute(&db_pool)
        .await
        .expect("revoke should succeed");
    sqlx::query(
        "INSERT INTO accounts.accounts_sessions (id, user_id, created_at, last_seen_at)
         VALUES (gen_random_uuid(), $1, now() - interval '31 days', now())",
    )
    .bind(user_id)
    .execute(&db_pool)
    .await
    .expect("old session insert should succeed");

    purge(&db_pool).await;

    assert_eq!(count_rows(&db_pool, "accounts.accounts_sessions").await, 1);
}

#[sqlx::test]
async fn deletes_what_daibx_purged_once_it_expires(db_pool: PgPool) {
    let user_id = seed_user(&db_pool, "person@accounts.test").await;
    sqlx::query(
        "INSERT INTO accounts.security_events (id, event_type, occurred_at)
         VALUES (gen_random_uuid(), 'sign_up', now() - interval '13 months'),
                (gen_random_uuid(), 'sign_up', now())",
    )
    .execute(&db_pool)
    .await
    .expect("security events insert should succeed");
    for (table_name, extra_columns, extra_values) in [
        ("accounts.auth_challenges", "purpose,", "'mfa_verify',"),
        ("accounts.email_tokens", "purpose,", "'verify_email',"),
        ("accounts.remembered_devices", "", ""),
        ("accounts.known_browsers", "", ""),
    ] {
        for expires_in in ["-1 minute", "1 hour"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {table_name} (id, user_id, {extra_columns} token_hash, expires_at)
                 VALUES (gen_random_uuid(), $1, {extra_values} $2, now() + $3::interval)"
            )))
            .bind(user_id)
            .bind(random_hash())
            .bind(expires_in)
            .execute(&db_pool)
            .await
            .expect("expiring row insert should succeed");
        }
    }
    sqlx::query(
        "INSERT INTO accounts.invites (id, code_hash, expires_at)
         VALUES (gen_random_uuid(), $1, now() - interval '1 day'), (gen_random_uuid(), $2, now() + interval '1 day')",
    )
    .bind(random_hash())
    .bind(random_hash())
    .execute(&db_pool)
    .await
    .expect("invites insert should succeed");
    sqlx::query(
        "INSERT INTO accounts.auth_throttles (key, failures, window_started_at)
         VALUES ('old', 1, now() - interval '2 days'), ('new', 1, now())",
    )
    .execute(&db_pool)
    .await
    .expect("throttles insert should succeed");

    purge(&db_pool).await;

    for table_name in [
        "accounts.security_events",
        "accounts.auth_challenges",
        "accounts.email_tokens",
        "accounts.remembered_devices",
        "accounts.known_browsers",
        "accounts.invites",
        "accounts.auth_throttles",
    ] {
        assert_eq!(count_rows(&db_pool, table_name).await, 1, "{table_name}");
    }
}
