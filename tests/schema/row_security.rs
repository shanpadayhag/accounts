use sqlx::PgPool;

#[sqlx::test]
async fn enables_row_level_security_on_every_accounts_table(db_pool: PgPool) {
    let tables_without_row_security: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class
         WHERE relnamespace = 'accounts'::regnamespace AND relkind = 'r'
           AND relname <> '_sqlx_migrations' AND NOT relrowsecurity
         ORDER BY relname",
    )
    .fetch_all(&db_pool)
    .await
    .expect("catalog query should succeed");

    assert!(
        tables_without_row_security.is_empty(),
        "tables without row level security: {tables_without_row_security:?}"
    );
}

#[sqlx::test]
async fn every_accounts_table_is_open_to_the_app_role(db_pool: PgPool) {
    let closed_tables: Vec<String> = sqlx::query_scalar(
        "SELECT accounts_table.tablename::text
         FROM pg_tables AS accounts_table
         WHERE accounts_table.schemaname = 'accounts'
           AND accounts_table.tablename NOT IN ('_sqlx_migrations', 'security_events')
           AND NOT (
               has_table_privilege('accounts_app', 'accounts.' || quote_ident(accounts_table.tablename), 'SELECT')
               AND has_table_privilege('accounts_app', 'accounts.' || quote_ident(accounts_table.tablename), 'DELETE')
               AND EXISTS (
                   SELECT FROM pg_policies AS app_policy
                   WHERE app_policy.schemaname = 'accounts'
                     AND app_policy.tablename = accounts_table.tablename
                     AND 'accounts_app' = ANY (app_policy.roles)
               )
           )
         ORDER BY 1",
    )
    .fetch_all(&db_pool)
    .await
    .expect("catalog query should succeed");

    assert!(
        closed_tables.is_empty(),
        "tables closed to accounts_app: {closed_tables:?}"
    );
}
