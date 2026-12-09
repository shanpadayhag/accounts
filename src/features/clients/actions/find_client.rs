use sqlx::PgPool;

use crate::features::clients::data_sources::postgres::client_source::PostgresClientSource;
use crate::features::clients::entities::client::Client;
use crate::features::clients::error::ClientError;

pub struct FindClient<'a> {
    db_pool: &'a PgPool,
    postgres_client_source: PostgresClientSource,
}

impl<'a> FindClient<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_client_source: PostgresClientSource,
        }
    }

    pub async fn execute(&self, client_id: &str) -> Result<Option<Client>, ClientError> {
        Ok(self
            .postgres_client_source
            .find(self.db_pool, client_id)
            .await?)
    }
}
