use sqlx::PgPool;

use crate::features::app_messages::data_sources::postgres::app_message_source::PostgresAppMessageSource;
use crate::features::app_messages::entities::app_message::{AppMessageState, ListedAppMessage};
use crate::features::app_messages::error::AppMessageError;

pub struct ListAppMessages<'a> {
    db_pool: &'a PgPool,
    postgres_app_message_source: PostgresAppMessageSource,
}

impl<'a> ListAppMessages<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_app_message_source: PostgresAppMessageSource,
        }
    }

    pub async fn execute(
        &self,
        message_state: AppMessageState,
    ) -> Result<Vec<ListedAppMessage>, AppMessageError> {
        Ok(self
            .postgres_app_message_source
            .list(self.db_pool, message_state == AppMessageState::Failed)
            .await?)
    }
}
