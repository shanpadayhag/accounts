use sqlx::PgExecutor;
use uuid::Uuid;

use crate::features::authorization_codes::entities::authorization_code::{
    CodeOwner, ConsumedRequest, StoredAuthorizationCode,
};

#[derive(Default)]
pub struct PostgresAuthorizationCodeSource;

pub struct NewAuthorizationCode<'a> {
    pub code_hash: &'a [u8],
    pub owner: &'a CodeOwner,
    pub session_id: Uuid,
    pub consumed_request: &'a ConsumedRequest,
    pub valid_for_seconds: i64,
}

impl PostgresAuthorizationCodeSource {
    pub async fn consume_live_request(
        &self,
        executor: impl PgExecutor<'_>,
        request_id: Uuid,
    ) -> Result<Option<ConsumedRequest>, sqlx::Error> {
        sqlx::query_as!(
            ConsumedRequest,
            "DELETE FROM accounts.authorization_requests
             USING accounts.clients
             WHERE authorization_requests.id = $1
               AND authorization_requests.expires_at > now()
               AND clients.id = authorization_requests.client_id
               AND clients.retired_at IS NULL
             RETURNING authorization_requests.client_id, authorization_requests.redirect_uri,
                       authorization_requests.state, authorization_requests.nonce,
                       authorization_requests.code_challenge",
            request_id,
        )
        .fetch_optional(executor)
        .await
    }

    pub async fn find_live_session_owner(
        &self,
        executor: impl PgExecutor<'_>,
        session_id: Uuid,
    ) -> Result<Option<CodeOwner>, sqlx::Error> {
        sqlx::query_as!(
            CodeOwner,
            "SELECT users.id AS user_id, users.security_ref
             FROM accounts.accounts_sessions
             JOIN accounts.users ON users.id = accounts_sessions.user_id
             WHERE accounts_sessions.id = $1
               AND accounts_sessions.revoked_at IS NULL
               AND accounts_sessions.created_at > now() - interval '30 days'
               AND accounts_sessions.last_seen_at > now() - interval '7 days'",
            session_id,
        )
        .fetch_optional(executor)
        .await
    }

    pub async fn insert(
        &self,
        executor: impl PgExecutor<'_>,
        new_code: NewAuthorizationCode<'_>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "INSERT INTO accounts.authorization_codes
                 (id, code_hash, client_id, user_id, accounts_session_id, redirect_uri,
                  code_challenge, nonce, auth_time, expires_at)
             SELECT $1, $2, $3, $4, accounts_sessions.id, $5, $6, $7, accounts_sessions.created_at,
                    now() + make_interval(secs => $8::float8)
             FROM accounts.accounts_sessions
             WHERE accounts_sessions.id = $9",
            Uuid::now_v7(),
            new_code.code_hash,
            new_code.consumed_request.client_id,
            new_code.owner.user_id,
            new_code.consumed_request.redirect_uri,
            new_code.consumed_request.code_challenge,
            new_code.consumed_request.nonce,
            new_code.valid_for_seconds as f64,
            new_code.session_id,
        )
        .execute(executor)
        .await?;
        Ok(())
    }

    pub async fn find_for_update(
        &self,
        executor: impl PgExecutor<'_>,
        code_hash: &[u8],
    ) -> Result<Option<StoredAuthorizationCode>, sqlx::Error> {
        sqlx::query_as!(
            StoredAuthorizationCode,
            r#"SELECT authorization_codes.id, authorization_codes.client_id,
                      authorization_codes.user_id, authorization_codes.accounts_session_id,
                      authorization_codes.redirect_uri, authorization_codes.code_challenge,
                      authorization_codes.nonce,
                      extract(epoch FROM authorization_codes.auth_time)::int8 AS "auth_time_unix_seconds!",
                      authorization_codes.used_at IS NOT NULL AS "is_used!",
                      authorization_codes.expires_at <= now() AS "is_expired!",
                      (accounts_sessions.revoked_at IS NULL
                        AND accounts_sessions.created_at > now() - interval '30 days'
                        AND accounts_sessions.last_seen_at > now() - interval '7 days') AS "is_session_live!"
               FROM accounts.authorization_codes
               JOIN accounts.accounts_sessions
                 ON accounts_sessions.id = authorization_codes.accounts_session_id
               WHERE authorization_codes.code_hash = $1
               FOR UPDATE OF authorization_codes"#,
            code_hash,
        )
        .fetch_optional(executor)
        .await
    }

    pub async fn mark_used(
        &self,
        executor: impl PgExecutor<'_>,
        code_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "UPDATE accounts.authorization_codes SET used_at = now() WHERE id = $1",
            code_id,
        )
        .execute(executor)
        .await?;
        Ok(())
    }
}
