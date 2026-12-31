use serde_json::Value;
use sqlx::PgPool;
use sqlx::types::Uuid;

use crate::support::{random_hash, seed_accounts_session, seed_client, seed_user};

const EXPORT_STATEMENT: &str = include_str!("../../ops/export-person.sql");
const TABLES_WITHOUT_A_PERSON: [&str; 3] =
    ["_sqlx_migrations", "authorization_requests", "clients"];
const WITHHELD_COLUMNS: [&str; 11] = [
    "password_hash",
    "totp_secret_encrypted",
    "totp_last_used_step",
    "pending_totp_secret",
    "token_hash",
    "code_hash",
    "code_phc",
    "salt",
    "state",
    "nonce",
    "code_challenge",
];

async fn export_person(db_pool: &PgPool, account_email: &str) -> Vec<Value> {
    let statement = EXPORT_STATEMENT.replace(":'account_email'", "$1");
    let exported_documents: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
        .bind(account_email)
        .fetch_all(db_pool)
        .await
        .expect("the export should run");
    exported_documents
        .iter()
        .map(|document| serde_json::from_str(document).expect("the export should be JSON"))
        .collect()
}

async fn seed_row(db_pool: &PgPool, statement: &str, person_id: Uuid) {
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .bind(person_id)
        .bind(random_hash())
        .execute(db_pool)
        .await
        .unwrap_or_else(|insert_error| panic!("{statement} should work: {insert_error}"));
}

async fn seed_person_with_everything(db_pool: &PgPool, account_email: &str) -> Uuid {
    let person_id = seed_user(db_pool, account_email).await;
    seed_accounts_session(db_pool, person_id, "1 hour").await;
    for statement in [
        "WITH unused AS (SELECT $2::bytea) INSERT INTO accounts.client_grants (user_id, client_id) VALUES ($1, 'daibx')",
        "INSERT INTO accounts.accounts_session_tokens (id, accounts_session_id, kind, token_hash, expires_at)
         SELECT gen_random_uuid(), id, 'access', $2, now() FROM accounts.accounts_sessions WHERE user_id = $1",
        "INSERT INTO accounts.authorization_codes (id, code_hash, client_id, user_id, accounts_session_id, redirect_uri,
             code_challenge, nonce, auth_time, expires_at)
         SELECT gen_random_uuid(), $2, 'daibx', $1, id, 'https://app.test/callback', 'challenge', 'nonce', now(), now()
         FROM accounts.accounts_sessions WHERE user_id = $1",
        "INSERT INTO accounts.auth_challenges (id, user_id, purpose, token_hash, expires_at)
         VALUES (gen_random_uuid(), $1, 'mfa_verify', $2, now())",
        "INSERT INTO accounts.email_tokens (id, user_id, purpose, token_hash, expires_at)
         VALUES (gen_random_uuid(), $1, 'verify_email', $2, now())",
        "INSERT INTO accounts.remembered_devices (id, user_id, token_hash, expires_at)
         VALUES (gen_random_uuid(), $1, $2, now())",
        "INSERT INTO accounts.known_browsers (id, user_id, token_hash, expires_at)
         VALUES (gen_random_uuid(), $1, $2, now())",
        "INSERT INTO accounts.recovery_codes (id, user_id, code_phc, code_hash)
         VALUES (gen_random_uuid(), $1, 'secret', $2)",
        "INSERT INTO accounts.invites (id, code_hash, expires_at, used_at, used_by_user_id)
         VALUES (gen_random_uuid(), $2, now(), now(), $1)",
        "WITH unused AS (SELECT $2::bytea) INSERT INTO accounts.pending_sign_in_alerts (id, user_id, signed_in_at, sign_in_method)
         VALUES (gen_random_uuid(), $1, now(), 'authenticator')",
        "WITH unused AS (SELECT $2::bytea) INSERT INTO accounts.app_messages (id, client_id, kind, subject)
         VALUES (gen_random_uuid(), 'daibx', 'logout', $1)",
        "WITH unused AS (SELECT $2::bytea) INSERT INTO accounts.auth_throttles (key)
         SELECT 'signin:acct:' || encode(sha256(convert_to(email, 'UTF8')), 'hex') FROM accounts.users WHERE id = $1",
        "WITH unused AS (SELECT $2::bytea) INSERT INTO accounts.security_events (id, event_type, subject_ref)
         SELECT gen_random_uuid(), 'sign_up', security_ref FROM accounts.users WHERE id = $1",
    ] {
        seed_row(db_pool, statement, person_id).await;
    }
    person_id
}

#[sqlx::test]
async fn an_export_holds_every_table_and_column_kept_about_a_person(db_pool: PgPool) {
    seed_client(&db_pool, "daibx").await;
    seed_person_with_everything(&db_pool, "ana@accounts.test").await;
    let kept_columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns
         WHERE table_schema = 'accounts'",
    )
    .fetch_all(&db_pool)
    .await
    .expect("catalog query should succeed");

    let exported = export_person(&db_pool, "Ana@Accounts.test").await;

    assert_eq!(exported.len(), 1);
    for (table_name, column_name) in kept_columns {
        if TABLES_WITHOUT_A_PERSON.contains(&table_name.as_str()) {
            continue;
        }
        let exported_row = match table_name.as_str() {
            "users" => &exported[0]["person"],
            "accounts_session_tokens" => &exported[0]["accounts_sessions"][0]["tokens"][0],
            _ => &exported[0][&table_name][0],
        };
        assert_eq!(
            exported_row.get(&column_name).is_some(),
            !WITHHELD_COLUMNS.contains(&column_name.as_str()),
            "{table_name}.{column_name}"
        );
    }
}

#[sqlx::test]
async fn an_export_holds_nothing_about_anyone_else(db_pool: PgPool) {
    seed_client(&db_pool, "daibx").await;
    let ana_id = seed_person_with_everything(&db_pool, "ana@accounts.test").await;
    let ben_id = seed_person_with_everything(&db_pool, "ben@accounts.test").await;

    let exported_text = export_person(&db_pool, "ana@accounts.test").await[0].to_string();

    assert!(exported_text.contains(&ana_id.to_string()));
    assert!(!exported_text.contains(&ben_id.to_string()));
    assert!(!exported_text.contains("ben@accounts.test"));
    assert!(
        export_person(&db_pool, "nobody@accounts.test")
            .await
            .is_empty()
    );
}
