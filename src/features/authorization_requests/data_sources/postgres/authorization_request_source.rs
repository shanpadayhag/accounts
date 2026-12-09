use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::authorization_requests::entities::authorization_request::{
    AuthorizationRequest, NewAuthorizationRequest,
};

#[derive(Default)]
pub struct PostgresAuthorizationRequestSource;

impl PostgresAuthorizationRequestSource {
    pub async fn insert(
        &self,
        executor: impl PgExecutor<'_>,
        new_request: &NewAuthorizationRequest,
        valid_for_seconds: i64,
    ) -> Result<Uuid, sqlx::Error> {
        sqlx::query_scalar!(
            "INSERT INTO accounts.authorization_requests
                 (id, client_id, redirect_uri, state, nonce, code_challenge, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7::float8))
             RETURNING id",
            Uuid::now_v7(),
            new_request.client_id,
            new_request.redirect_uri,
            new_request.state,
            new_request.nonce,
            new_request.code_challenge,
            valid_for_seconds as f64,
        )
        .fetch_one(executor)
        .await
    }

    pub async fn find_live(
        &self,
        executor: impl PgExecutor<'_>,
        request_id: Uuid,
    ) -> Result<Option<AuthorizationRequest>, sqlx::Error> {
        sqlx::query_as!(
            AuthorizationRequest,
            "SELECT authorization_requests.id, authorization_requests.client_id,
                    clients.display_name AS client_display_name, clients.logo AS client_logo,
                    authorization_requests.redirect_uri, authorization_requests.state,
                    authorization_requests.nonce, authorization_requests.code_challenge
             FROM accounts.authorization_requests
             JOIN accounts.clients ON clients.id = authorization_requests.client_id
             WHERE authorization_requests.id = $1
               AND authorization_requests.expires_at > now()
               AND clients.retired_at IS NULL",
            request_id,
        )
        .fetch_optional(executor)
        .await
    }

    pub async fn delete(
        &self,
        executor: impl PgExecutor<'_>,
        request_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        let deleted_result = sqlx::query!(
            "DELETE FROM accounts.authorization_requests WHERE id = $1",
            request_id,
        )
        .execute(executor)
        .await?;
        Ok(deleted_result.rows_affected() == 1)
    }
}
