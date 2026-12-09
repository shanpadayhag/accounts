use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::authorization_requests::data_sources::postgres::authorization_request_source::PostgresAuthorizationRequestSource;
use crate::features::authorization_requests::entities::authorization_request::{
    AUTHORIZATION_REQUEST_VALID_FOR_SECONDS, NewAuthorizationRequest,
};
use crate::features::authorization_requests::error::AuthorizationRequestError;

#[derive(Default)]
pub struct CreateAuthorizationRequest {
    postgres_authorization_request_source: PostgresAuthorizationRequestSource,
}

impl CreateAuthorizationRequest {
    pub fn new() -> Self {
        Self {
            postgres_authorization_request_source: PostgresAuthorizationRequestSource,
        }
    }

    pub async fn execute(
        &self,
        executor: impl PgExecutor<'_>,
        new_request: &NewAuthorizationRequest,
    ) -> Result<Uuid, AuthorizationRequestError> {
        Ok(self
            .postgres_authorization_request_source
            .insert(
                executor,
                new_request,
                AUTHORIZATION_REQUEST_VALID_FOR_SECONDS,
            )
            .await?)
    }
}
