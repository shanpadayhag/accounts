use sqlx::PgExecutor;

use crate::core::security::opaque_token::hash_opaque_token;
use crate::features::email_tokens::data_sources::postgres::email_token_source::PostgresEmailTokenSource;
use crate::features::email_tokens::entities::email_token::PendingEmailChange;
use crate::features::email_tokens::error::EmailTokenError;

const MAX_LINK_TOKEN_LENGTH: usize = 128;

#[derive(Default)]
pub struct FindPendingEmailChange {
    postgres_email_token_source: PostgresEmailTokenSource,
}

impl FindPendingEmailChange {
    pub fn new() -> Self {
        Self {
            postgres_email_token_source: PostgresEmailTokenSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        link_token: &str,
    ) -> Result<Option<PendingEmailChange>, EmailTokenError> {
        if link_token.is_empty() || link_token.len() > MAX_LINK_TOKEN_LENGTH {
            return Ok(None);
        }
        Ok(self
            .postgres_email_token_source
            .find_live_email_change(executor, &hash_opaque_token(link_token))
            .await?)
    }
}
