use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::features::clients::actions::check_client_settings::{
    check_client_id, check_client_settings,
};
use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::entities::client::ClientSettings;
use crate::features::clients::entities::client_event::client_event;
use crate::features::clients::entities::client_secret::generate_client_secret;
use crate::features::clients::error::ClientError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::SecurityEventType;

pub struct RegisterClient<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
    record_security_event: RecordSecurityEvent,
}

impl<'a> RegisterClient<'a> {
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
    ) -> Result<Zeroizing<String>, ClientError> {
        check_client_id(client_id)?;
        let checked_settings = check_client_settings(client_settings)?;
        let new_client_secret = generate_client_secret();
        let mut transaction = self.db_pool.begin().await?;
        let was_inserted = self
            .postgres_client_source
            .insert(
                &mut *transaction,
                client_id,
                &checked_settings,
                &new_client_secret.secret_hash,
            )
            .await?;
        if !was_inserted {
            return Err(ClientError::AlreadyExists);
        }
        self.record_security_event
            .execute(
                &mut *transaction,
                &client_event(SecurityEventType::ClientRegistered, client_id),
            )
            .await?;
        transaction.commit().await?;
        Ok(new_client_secret.secret)
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::clients::actions::check_client_settings::tests::daibx_settings;
    use crate::features::clients::actions::find_client::FindClient;

    async fn count_client_events(db_pool: &PgPool, event_type: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM accounts.security_events
             WHERE event_type::text = $1 AND details->>'client_id' = 'daibx'",
        )
        .bind(event_type)
        .fetch_one(db_pool)
        .await
        .expect("count should succeed")
    }

    #[sqlx::test]
    async fn registers_a_client_whose_secret_is_stored_hashed(db_pool: PgPool) {
        let client_secret = RegisterClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");

        let stored_client = FindClient::new(&db_pool)
            .execute("daibx")
            .await
            .expect("lookup should succeed")
            .expect("the client should exist");
        assert!(stored_client.secret_matches(&client_secret));
        assert_ne!(stored_client.secret_hash, client_secret.as_bytes());
        assert_eq!(count_client_events(&db_pool, "client_registered").await, 1);
    }

    #[sqlx::test]
    async fn refuses_a_second_client_with_the_same_id(db_pool: PgPool) {
        let register_client = RegisterClient::new(&db_pool);
        register_client
            .execute("daibx", daibx_settings())
            .await
            .expect("first registration should succeed");

        let second_result = register_client.execute("daibx", daibx_settings()).await;

        assert!(matches!(second_result, Err(ClientError::AlreadyExists)));
        assert_eq!(count_client_events(&db_pool, "client_registered").await, 1);
    }
}
