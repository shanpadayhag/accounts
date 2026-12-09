use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::authorization_requests::data_sources::postgres::authorization_request_source::PostgresAuthorizationRequestSource;
use crate::features::authorization_requests::error::AuthorizationRequestError;

#[derive(Default)]
pub struct DeleteAuthorizationRequest {
    postgres_authorization_request_source: PostgresAuthorizationRequestSource,
}

impl DeleteAuthorizationRequest {
    pub fn new() -> Self {
        Self {
            postgres_authorization_request_source: PostgresAuthorizationRequestSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        request_id: Uuid,
    ) -> Result<bool, AuthorizationRequestError> {
        Ok(self
            .postgres_authorization_request_source
            .delete(executor, request_id)
            .await?)
    }
}
