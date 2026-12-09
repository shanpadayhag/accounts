use sqlx::PgExecutor;
use uuid::Uuid;

use crate::core::utc_instant::UtcInstant;
use crate::features::client_grants::entities::client_grant::ClientGrant;

#[derive(Default)]
pub struct PostgresClientGrantSource;

impl PostgresClientGrantSource {
    pub async fn upsert(
        &self,
        executor: impl PgExecutor<'_>,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "INSERT INTO accounts.client_grants (user_id, client_id)
             VALUES ($1, $2)
             ON CONFLICT (user_id, client_id) DO UPDATE SET last_used_at = now()",
            user_id,
            client_id,
        )
        .execute(executor)
        .await?;
        Ok(())
    }

    pub async fn list_for_user(
        &self,
        executor: impl PgExecutor<'_>,
        user_id: Uuid,
    ) -> Result<Vec<ClientGrant>, sqlx::Error> {
        let grant_rows = sqlx::query!(
            r#"SELECT client_grants.client_id, clients.display_name, clients.logo,
                      (extract(epoch FROM client_grants.first_used_at) * 1000)::int8 AS "first_used_unix_millis!",
                      (extract(epoch FROM client_grants.last_used_at) * 1000)::int8 AS "last_used_unix_millis!"
               FROM accounts.client_grants
               JOIN accounts.clients ON clients.id = client_grants.client_id
               WHERE client_grants.user_id = $1 AND clients.retired_at IS NULL
               ORDER BY client_grants.first_used_at, client_grants.client_id"#,
            user_id,
        )
        .fetch_all(executor)
        .await?;
        Ok(grant_rows
            .into_iter()
            .map(|grant_row| ClientGrant {
                client_id: grant_row.client_id,
                display_name: grant_row.display_name,
                logo: grant_row.logo,
                first_used_at: UtcInstant::from_unix_millis(grant_row.first_used_unix_millis),
                last_used_at: UtcInstant::from_unix_millis(grant_row.last_used_unix_millis),
            })
            .collect())
    }
}
