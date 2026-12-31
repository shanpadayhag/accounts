use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::email_tokens::data_sources::postgres::email_token_source::PostgresEmailTokenSource;
use crate::features::email_tokens::entities::email_token::EmailTokenPurpose;
use crate::features::email_tokens::error::EmailTokenError;

#[derive(Default)]
pub struct RetireEmailTokens {
    postgres_email_token_source: PostgresEmailTokenSource,
}

impl RetireEmailTokens {
    pub fn new() -> Self {
        Self {
            postgres_email_token_source: PostgresEmailTokenSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        user_id: Uuid,
        purpose: EmailTokenPurpose,
    ) -> Result<(), EmailTokenError> {
        Ok(self
            .postgres_email_token_source
            .retire_unused(executor, user_id, purpose)
            .await?)
    }
}
