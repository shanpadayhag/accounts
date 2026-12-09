use sqlx::PgPool;

use crate::features::clients::actions::check_client_settings::check_client_settings;
use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::entities::client::ClientSettings;
use crate::features::clients::entities::client_event::client_event;
use crate::features::clients::error::ClientError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::SecurityEventType;

pub struct UpdateClient<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
    record_security_event: RecordSecurityEvent,
}

impl<'a> UpdateClient<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_client_source: PostgresClientSource,
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        client_id: &str,
        client_settings: ClientSettings,
    ) -> Result<(), ClientError> {
        let checked_settings = check_client_settings(client_settings)?;
        let mut transaction = self.db_pool.begin().await?;
        let was_updated = self
            .postgres_client_source
            .update(&mut *transaction, client_id, &checked_settings)
            .await?;
        if !was_updated {
            return Err(ClientError::NotFound);
        }
        self.record_security_event
            .execute(
                &mut *transaction,
                &client_event(SecurityEventType::ClientChanged, client_id),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::clients::actions::check_client_settings::tests::daibx_settings;
    use crate::features::clients::actions::find_client::FindClient;
    use crate::features::clients::actions::register_client::RegisterClient;

    #[sqlx::test]
    async fn changes_the_settings_and_logs_it(db_pool: PgPool) {
        RegisterClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");

        UpdateClient::new(&db_pool)
            .execute(
                "daibx",
                ClientSettings {
                    display_name: String::from("DaiBX Planner"),
                    ..daibx_settings()
                },
            )
            .await
            .expect("update should succeed");

        let stored_client = FindClient::new(&db_pool)
            .execute("daibx")
            .await
            .expect("lookup should succeed")
            .expect("the client should exist");
        assert_eq!(stored_client.display_name, "DaiBX Planner");
        let changed_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM accounts.security_events WHERE event_type = 'client_changed'",
        )
        .fetch_one(&db_pool)
        .await
        .expect("count should succeed");
        assert_eq!(changed_count, 1);
    }

    #[sqlx::test]
    async fn refuses_an_unknown_client(db_pool: PgPool) {
        let update_result = UpdateClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await;

        assert!(matches!(update_result, Err(ClientError::NotFound)));
    }
}
