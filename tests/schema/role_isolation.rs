use sqlx::PgPool;

use crate::support::{begin_as_role, is_refused_for_role, seed_user};

async fn create_daibx_stand_ins(db_pool: &PgPool) {
    sqlx::query(
        "DO $$ BEGIN CREATE ROLE daibx_app LOGIN NOINHERIT;
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$",
    )
    .execute(db_pool)
    .await
    .expect("the DaiBX stand-in role should exist");
    sqlx::query("CREATE TABLE public.tasks (id uuid PRIMARY KEY, name text NOT NULL)")
        .execute(db_pool)
        .await
        .expect("the DaiBX stand-in table should be created");
    sqlx::query("GRANT USAGE ON SCHEMA public TO daibx_app")
        .execute(db_pool)
        .await
        .expect("the DaiBX role should use public");
    sqlx::query("GRANT SELECT ON public.tasks TO daibx_app")
        .execute(db_pool)
        .await
        .expect("the DaiBX role should read its own table");
}

#[sqlx::test]
async fn the_accounts_role_cannot_read_daibx_tables(db_pool: PgPool) {
    create_daibx_stand_ins(&db_pool).await;

    assert!(is_refused_for_role(&db_pool, "accounts_app", "SELECT * FROM public.tasks").await);
}

#[sqlx::test]
async fn the_daibx_role_cannot_read_accounts_users(db_pool: PgPool) {
    create_daibx_stand_ins(&db_pool).await;
    seed_user(&db_pool, "person@accounts.test").await;

    assert!(is_refused_for_role(&db_pool, "daibx_app", "SELECT * FROM accounts.users").await);
}

#[sqlx::test]
async fn the_accounts_role_reads_and_writes_its_own_tables(db_pool: PgPool) {
    let user_id = seed_user(&db_pool, "person@accounts.test").await;
    let mut app_transaction = begin_as_role(&db_pool, "accounts_app").await;

    let renamed_rows = sqlx::query("UPDATE accounts.users SET name = 'Renamed' WHERE id = $1")
        .bind(user_id)
        .execute(&mut *app_transaction)
        .await
        .expect("the app role should change a user");

    assert_eq!(renamed_rows.rows_affected(), 1);
}

#[sqlx::test]
async fn the_accounts_role_cannot_change_or_remove_the_security_log(db_pool: PgPool) {
    assert!(
        is_refused_for_role(
            &db_pool,
            "accounts_app",
            "DELETE FROM accounts.security_events"
        )
        .await
    );
    assert!(
        is_refused_for_role(
            &db_pool,
            "accounts_app",
            "UPDATE accounts.security_events SET details = '{}'"
        )
        .await
    );
}

#[sqlx::test]
async fn the_accounts_role_cannot_change_the_schema(db_pool: PgPool) {
    assert!(
        is_refused_for_role(
            &db_pool,
            "accounts_app",
            "CREATE TABLE accounts.planted (id int)"
        )
        .await
    );
}
