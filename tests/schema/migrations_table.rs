use sqlx::PgPool;

#[sqlx::test]
async fn keeps_the_migration_history_in_the_accounts_schema(db_pool: PgPool) {
    let migration_tables: Vec<String> = sqlx::query_scalar(
        "SELECT schemaname::text FROM pg_tables WHERE tablename = '_sqlx_migrations' ORDER BY 1",
    )
    .fetch_all(&db_pool)
    .await
    .expect("catalog query should succeed");

    assert_eq!(migration_tables, vec![String::from("accounts")]);
}
