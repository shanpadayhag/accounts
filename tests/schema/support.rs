use sqlx::types::Uuid;
use sqlx::{PgPool, Postgres, Transaction};

pub async fn begin_as_role(db_pool: &PgPool, role_name: &str) -> Transaction<'static, Postgres> {
    let mut role_transaction = db_pool.begin().await.expect("transaction should begin");
    sqlx::query(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role_name}")))
        .execute(&mut *role_transaction)
        .await
        .expect("the role should exist");
    role_transaction
}

pub async fn is_refused_for_role(db_pool: &PgPool, role_name: &str, statement: &str) -> bool {
    let mut role_transaction = begin_as_role(db_pool, role_name).await;
    let statement_result = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .execute(&mut *role_transaction)
        .await;
    match statement_result {
        Err(sqlx::Error::Database(database_error)) => {
            database_error.code().as_deref() == Some("42501")
        }
        _ => false,
    }
}

pub async fn seed_client(db_pool: &PgPool, client_id: &str) {
    sqlx::query(
        "INSERT INTO accounts.clients (id, display_name, brand_light, brand_ink_light, brand_text_light,
             brand_dark, brand_ink_dark, brand_text_dark, logo, secret_hash, redirect_uris, backchannel_uri)
         VALUES ($1, 'Test App', '#2456f0', '#ffffff', '#2456f0', '#6b92ff', '#050b1f', '#7d9fff',
             'test.svg', $2, ARRAY['https://app.test/callback'], 'https://app.test/backchannel')",
    )
    .bind(client_id)
    .bind(random_hash())
    .execute(db_pool)
    .await
    .expect("seed client insert should succeed");
}

pub async fn seed_user(db_pool: &PgPool, email: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO accounts.users (id, security_ref, name, email, password_hash, terms_version, terms_presented_at)
         VALUES (gen_random_uuid(), gen_random_uuid(), 'Test Person', $1, '$argon2id$placeholder', 'draft-1', now())
         RETURNING id",
    )
    .bind(email)
    .fetch_one(db_pool)
    .await
    .expect("seed user insert should succeed")
}

pub async fn seed_accounts_session(db_pool: &PgPool, user_id: Uuid, age: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO accounts.accounts_sessions (id, user_id, created_at, last_seen_at)
         VALUES (gen_random_uuid(), $1, now() - $2::interval, now() - $2::interval)
         RETURNING id",
    )
    .bind(user_id)
    .bind(age)
    .fetch_one(db_pool)
    .await
    .expect("seed session insert should succeed")
}

pub async fn count_rows(db_pool: &PgPool, table_name: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table_name}"
    )))
    .fetch_one(db_pool)
    .await
    .expect("row count should succeed")
}

pub async fn purge(db_pool: &PgPool) {
    sqlx::query("SELECT accounts.purge_expired_auth_data()")
        .execute(db_pool)
        .await
        .expect("purge should run");
}

pub fn random_hash() -> Vec<u8> {
    Uuid::new_v4()
        .as_bytes()
        .iter()
        .chain(Uuid::new_v4().as_bytes())
        .copied()
        .collect()
}
