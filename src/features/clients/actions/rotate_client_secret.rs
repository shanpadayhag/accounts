use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::entities::client_event::client_event;
use crate::features::clients::entities::client_secret::{
    PREVIOUS_SECRET_VALID_FOR_SECONDS, generate_client_secret,
};
use crate::features::clients::error::ClientError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::SecurityEventType;

pub struct RotateClientSecret<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
    record_security_event: RecordSecurityEvent,
}

impl<'a> RotateClientSecret<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_client_source: PostgresClientSource,
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(&self, client_id: &str) -> Result<Zeroizing<String>, ClientError> {
        let new_client_secret = generate_client_secret();
        let mut transaction = self.db_pool.begin().await?;
        let was_rotated = self
            .postgres_client_source
            .rotate_secret(
                &mut *transaction,
                client_id,
                &new_client_secret.secret_hash,
                PREVIOUS_SECRET_VALID_FOR_SECONDS,
            )
            .await?;
        if !was_rotated {
            return Err(ClientError::NotFound);
        }
        self.record_security_event
            .execute(
                &mut *transaction,
                &client_event(SecurityEventType::ClientChanged, client_id),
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
    use crate::features::clients::actions::register_client::RegisterClient;

    async fn stored_secret_matches(db_pool: &PgPool, presented_secret: &str) -> bool {
        FindClient::new(db_pool)
            .execute("daibx")
            .await
            .expect("lookup should succeed")
            .expect("the client should exist")
            .secret_matches(presented_secret)
    }

    #[sqlx::test]
    async fn keeps_the_previous_secret_until_it_expires(db_pool: PgPool) {
        let old_secret = RegisterClient::new(&db_pool)
            .execute("daibx", daibx_settings())
            .await
            .expect("registration should succeed");

        let new_secret = RotateClientSecret::new(&db_pool)
            .execute("daibx")
            .await
            .expect("rotation should succeed");

        assert!(stored_secret_matches(&db_pool, &new_secret).await);
        assert!(stored_secret_matches(&db_pool, &old_secret).await);

        sqlx::query(
            "UPDATE accounts.clients SET previous_secret_expires_at = now() - interval '1 second'",
        )
        .execute(&db_pool)
        .await
        .expect("expiry should apply");

        assert!(stored_secret_matches(&db_pool, &new_secret).await);
        assert!(!stored_secret_matches(&db_pool, &old_secret).await);
    }
}
