use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::client_grants::data_sources::postgres::client_grant_source::PostgresClientGrantSource;
use crate::features::client_grants::entities::client_grant::ClientGrant;
use crate::features::client_grants::error::ClientGrantError;

#[derive(Default)]
pub struct ListClientGrants {
    postgres_client_grant_source: PostgresClientGrantSource,
}

impl ListClientGrants {
    pub fn new() -> Self {
        Self {
            postgres_client_grant_source: PostgresClientGrantSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        user_id: Uuid,
    ) -> Result<Vec<ClientGrant>, ClientGrantError> {
        Ok(self
            .postgres_client_grant_source
            .list_for_user(executor, user_id)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::client_grants::actions::record_client_grant::RecordClientGrant;
    use crate::features::client_grants::actions::record_client_grant::tests::{
        seed_client, seed_user,
    };

    #[sqlx::test]
    async fn lists_only_that_persons_live_apps_in_first_use_order(db_pool: PgPool) {
        let user_id = seed_user(&db_pool, "person@example.com").await;
        let other_user_id = seed_user(&db_pool, "other@example.com").await;
        seed_client(&db_pool, "daibx", "DaiBX").await;
        seed_client(&db_pool, "study-aid", "Study Aid").await;
        seed_client(&db_pool, "savings-tracker", "Savings Tracker").await;
        for (granted_user_id, client_id) in [
            (user_id, "study-aid"),
            (user_id, "daibx"),
            (user_id, "savings-tracker"),
            (other_user_id, "daibx"),
        ] {
            RecordClientGrant::new()
                .execute(&db_pool, granted_user_id, client_id)
                .await
                .expect("recording should succeed");
        }
        sqlx::query("UPDATE accounts.clients SET retired_at = now() WHERE id = 'savings-tracker'")
            .execute(&db_pool)
            .await
            .expect("retiring should succeed");

        let listed_client_ids: Vec<String> = ListClientGrants::new()
            .execute(&db_pool, user_id)
            .await
            .expect("listing should succeed")
            .into_iter()
            .map(|client_grant| client_grant.client_id)
            .collect();

        assert_eq!(listed_client_ids, vec!["study-aid", "daibx"]);
    }
}
