use sqlx::PgPool;
use uuid::Uuid;

use crate::operator::client_cli::run_operator;
use crate::support::{DAIBX_CALLBACK, register_app};

async fn seed_messages(db_pool: &PgPool) -> (Uuid, Uuid) {
    register_app(db_pool, "daibx", "DaiBX", DAIBX_CALLBACK, None).await;
    let pending_id = Uuid::now_v7();
    let failed_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO accounts.app_messages (id, client_id, kind, subject, attempts, last_response_status, failed_at)
         VALUES ($1, 'daibx', 'logout', gen_random_uuid(), 3, 500, NULL),
                ($2, 'daibx', 'erase', gen_random_uuid(), 1, 400, now()),
                (gen_random_uuid(), 'daibx', 'logout', gen_random_uuid(), 1, 200, NULL)",
    )
    .bind(pending_id)
    .bind(failed_id)
    .execute(db_pool)
    .await
    .expect("seeding messages should succeed");
    sqlx::query(
        "UPDATE accounts.app_messages SET delivered_at = now() WHERE last_response_status = 200",
    )
    .execute(db_pool)
    .await
    .expect("marking one delivered should succeed");
    (pending_id, failed_id)
}

fn printed(db_pool: &PgPool, message_state: &str) -> String {
    let cli_output = run_operator(db_pool, &["messages", message_state]);
    assert!(cli_output.status.success(), "{cli_output:?}");
    String::from_utf8_lossy(&cli_output.stdout).into_owned()
}

#[sqlx::test]
async fn lists_pending_and_failed_messages_apart(db_pool: PgPool) {
    let (pending_id, failed_id) = seed_messages(&db_pool).await;

    let pending_output = printed(&db_pool, "pending");
    let failed_output = printed(&db_pool, "failed");

    assert!(
        pending_output.contains(&format!(
            "{pending_id} daibx logout attempts=3 last_status=500"
        )),
        "{pending_output}"
    );
    assert!(
        pending_output.contains("1 pending app messages."),
        "{pending_output}"
    );
    assert!(!pending_output.contains(&failed_id.to_string()));
    assert!(
        failed_output.contains(&format!(
            "{failed_id} daibx erase attempts=1 last_status=400"
        )),
        "{failed_output}"
    );
    assert!(
        failed_output.contains("1 failed app messages."),
        "{failed_output}"
    );
}

#[sqlx::test]
async fn says_so_when_there_is_nothing_to_list(db_pool: PgPool) {
    assert_eq!(
        printed(&db_pool, "failed").trim(),
        "No failed app messages."
    );
}
