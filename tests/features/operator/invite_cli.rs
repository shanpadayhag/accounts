use accounts::features::invites::actions::redeem_invite::RedeemInvite;
use sqlx::PgPool;
use uuid::Uuid;

use crate::operator::client_cli::run_operator;

async fn seed_redeeming_user(db_pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO accounts.users (id, security_ref, name, email, password_hash, terms_version, terms_presented_at)
         VALUES ($1, gen_random_uuid(), 'Invited Person', $1::text || '@accounts.test', 'unused', 'draft-1', now())
         RETURNING id",
    )
    .bind(Uuid::now_v7())
    .fetch_one(db_pool)
    .await
    .expect("seed user insert should succeed")
}

#[sqlx::test]
async fn creates_an_invite_that_works_for_one_sign_up(db_pool: PgPool) {
    let cli_output = run_operator(&db_pool, &["invite", "create"]);

    assert!(cli_output.status.success(), "{cli_output:?}");
    let printed_output = String::from_utf8_lossy(&cli_output.stdout);
    let invite_code = printed_output
        .lines()
        .find_map(|output_line| output_line.strip_prefix("Invite code: "))
        .expect("the CLI should print the invite code")
        .trim()
        .to_owned();
    let redeeming_user_id = seed_redeeming_user(&db_pool).await;
    let redeem_invite = RedeemInvite::new();

    assert!(
        redeem_invite
            .execute(&db_pool, &invite_code, redeeming_user_id)
            .await
            .is_ok()
    );
    assert!(
        redeem_invite
            .execute(&db_pool, &invite_code, redeeming_user_id)
            .await
            .is_err()
    );
}
