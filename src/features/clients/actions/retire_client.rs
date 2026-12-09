use sqlx::PgPool;

use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::entities::client_event::client_event;
use crate::features::clients::error::ClientError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::SecurityEventType;

pub struct RetireClient<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
    record_security_event: RecordSecurityEvent,
}

impl<'a> RetireClient<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_client_source: PostgresClientSource,
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(&self, client_id: &str) -> Result<(), ClientError> {
        let mut transaction = self.db_pool.begin().await?;
        let was_retired = self
            .postgres_client_source
            .retire(&mut *transaction, client_id)
            .await?;
        if !was_retired {
            return Err(ClientError::NotFound);
        }
        self.record_security_event
            .execute(
                &mut *transaction,
                &client_event(SecurityEventType::ClientRetired, client_id),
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
    async fn retires_a_client_once_and_logs_it(db_pool: PgPool) {
        RegisterClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");
        let retire_client = RetireClient::new(&db_pool);

        retire_client
            .execute("daibx")
            .await
            .expect("retiring should succeed");

        let stored_client = FindClient::new(&db_pool)
            .execute("daibx")
            .await
            .expect("lookup should succeed")
            .expect("the client should still exist");
        assert!(stored_client.is_retired);
        assert!(matches!(
            retire_client.execute("daibx").await,
            Err(ClientError::NotFound)
        ));
        let retired_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM accounts.security_events WHERE event_type = 'client_retired'",
        )
        .fetch_one(&db_pool)
        .await
        .expect("count should succeed");
        assert_eq!(retired_count, 1);
    }
}
