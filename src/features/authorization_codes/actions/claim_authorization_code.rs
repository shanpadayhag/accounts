use sqlx::PgConnection;

use crate::core::security::opaque_token::hash_opaque_token;
use crate::features::authorization_codes::data_sources::postgres::authorization_code_source::PostgresAuthorizationCodeSource;
use crate::features::authorization_codes::entities::authorization_code::StoredAuthorizationCode;
use crate::features::authorization_codes::error::AuthorizationCodeError;

#[derive(Debug, PartialEq, Eq)]
pub enum ClaimedCode {
    Unknown,
    Expired,
    Refused,
    AlreadyUsed(StoredAuthorizationCode),
    Claimed(StoredAuthorizationCode),
}

#[derive(Default)]
pub struct ClaimAuthorizationCode {
    postgres_authorization_code_source: PostgresAuthorizationCodeSource,
}

impl ClaimAuthorizationCode {
    pub fn new() -> Self {
        Self {
            postgres_authorization_code_source: PostgresAuthorizationCodeSource,
        }
    }

    pub async fn execute(
        &self,
        connection: &mut PgConnection,
        presented_code: &str,
        is_redeemable: impl FnOnce(&StoredAuthorizationCode) -> bool,
    ) -> Result<ClaimedCode, AuthorizationCodeError> {
        let Some(stored_code) = self
            .postgres_authorization_code_source
            .find_for_update(&mut *connection, &hash_opaque_token(presented_code))
            .await?
        else {
            return Ok(ClaimedCode::Unknown);
        };
        if stored_code.is_used {
            return Ok(ClaimedCode::AlreadyUsed(stored_code));
        }
        if stored_code.is_expired || !stored_code.is_session_live {
            return Ok(ClaimedCode::Expired);
        }
        if !is_redeemable(&stored_code) {
            return Ok(ClaimedCode::Refused);
        }
        self.postgres_authorization_code_source
            .mark_used(&mut *connection, stored_code.id)
            .await?;
        Ok(ClaimedCode::Claimed(stored_code))
    }
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::core::request_context::RequestContext;
    use crate::features::authorization_codes::actions::issue_authorization_code::IssueAuthorizationCode;
    use crate::features::authorization_codes::actions::issue_authorization_code::tests::{
        seed_request, seed_session,
    };
    use crate::features::client_grants::actions::record_client_grant::tests::{
        seed_client, seed_user,
    };

    async fn issue_code(db_pool: &PgPool) -> String {
        seed_client(db_pool, "daibx", "DaiBX").await;
        let user_id = seed_user(db_pool, "person@example.com").await;
        let session_id = seed_session(db_pool, user_id).await;
        let request_id = seed_request(db_pool, "daibx").await;
        IssueAuthorizationCode::new(db_pool)
            .execute(request_id, session_id, &RequestContext::default())
            .await
            .expect("issuing should run")
            .expect("a code")
            .code
            .to_string()
    }

    async fn claim(db_pool: &PgPool, presented_code: &str, is_redeemable: bool) -> ClaimedCode {
        let mut connection = db_pool.acquire().await.expect("a connection");
        ClaimAuthorizationCode::new()
            .execute(&mut connection, presented_code, |_| is_redeemable)
            .await
            .expect("claiming should run")
    }

    #[sqlx::test]
    async fn claims_a_code_once_and_then_reports_it_used(db_pool: PgPool) {
        let code = issue_code(&db_pool).await;

        let first_claim = claim(&db_pool, &code, true).await;
        let second_claim = claim(&db_pool, &code, true).await;

        let ClaimedCode::Claimed(claimed_code) = first_claim else {
            panic!("the first claim should succeed: {first_claim:?}");
        };
        assert_eq!(claimed_code.client_id, "daibx");
        assert_eq!(claimed_code.nonce, "nonce-456");
        assert!(matches!(second_claim, ClaimedCode::AlreadyUsed(_)));
    }

    #[sqlx::test]
    async fn leaves_a_code_unused_when_the_caller_refuses_it(db_pool: PgPool) {
        let code = issue_code(&db_pool).await;

        assert_eq!(claim(&db_pool, &code, false).await, ClaimedCode::Refused);
        assert!(matches!(
            claim(&db_pool, &code, true).await,
            ClaimedCode::Claimed(_)
        ));
    }

    #[sqlx::test]
    async fn treats_a_code_from_an_ended_session_as_expired(db_pool: PgPool) {
        let code = issue_code(&db_pool).await;
        sqlx::query("UPDATE accounts.accounts_sessions SET revoked_at = now()")
            .execute(&db_pool)
            .await
            .expect("revoking should succeed");

        assert_eq!(claim(&db_pool, &code, true).await, ClaimedCode::Expired);
    }

    #[sqlx::test]
    async fn reports_unknown_and_expired_codes(db_pool: PgPool) {
        let code = issue_code(&db_pool).await;
        sqlx::query(
            "UPDATE accounts.authorization_codes SET expires_at = now() - interval '1 second'",
        )
        .execute(&db_pool)
        .await
        .expect("expiring should succeed");

        assert_eq!(claim(&db_pool, &code, true).await, ClaimedCode::Expired);
        assert_eq!(
            claim(
                &db_pool,
                "qL3n0Y7k_Wm2-Rx8VbT5cZpJ4hGd6sFa1eN9uKoXyQw",
                true
            )
            .await,
            ClaimedCode::Unknown
        );
    }
}
