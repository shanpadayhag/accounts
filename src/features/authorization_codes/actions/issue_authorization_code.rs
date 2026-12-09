use sqlx::PgPool;
use uuid::Uuid;

use crate::core::request_context::RequestContext;
use crate::core::security::opaque_token::{generate_opaque_token, hash_opaque_token};
use crate::features::authorization_codes::data_sources::postgres::authorization_code_source::{
    NewAuthorizationCode, PostgresAuthorizationCodeSource,
};
use crate::features::authorization_codes::entities::authorization_code::{
    AUTHORIZATION_CODE_VALID_FOR_SECONDS, IssuedAuthorizationCode,
};
use crate::features::authorization_codes::error::AuthorizationCodeError;
use crate::features::security_log::actions::record_security_event::RecordSecurityEvent;
use crate::features::security_log::entities::security_event::{
    NewSecurityEvent, SecurityEventDetails, SecurityEventType,
};

pub struct IssueAuthorizationCode<'a> {
    db_pool: &'a PgPool,
    postgres_authorization_code_source: PostgresAuthorizationCodeSource,
    record_security_event: RecordSecurityEvent,
}

impl<'a> IssueAuthorizationCode<'a> {
    pub fn new(db_pool: &'a PgPool) -> Self {
        Self {
            db_pool,
            postgres_authorization_code_source: PostgresAuthorizationCodeSource,
            record_security_event: RecordSecurityEvent::new(),
        }
    }

    pub async fn execute(
        &self,
        request_id: Uuid,
        session_id: Uuid,
        request_context: &RequestContext,
    ) -> Result<Option<IssuedAuthorizationCode>, AuthorizationCodeError> {
        let mut issue_transaction = self.db_pool.begin().await?;
        let Some(code_owner) = self
            .postgres_authorization_code_source
            .find_live_session_owner(&mut *issue_transaction, session_id)
            .await?
        else {
            return Ok(None);
        };
        let Some(consumed_request) = self
            .postgres_authorization_code_source
            .consume_live_request(&mut *issue_transaction, request_id)
            .await?
        else {
            return Ok(None);
        };
        let code = generate_opaque_token();
        self.postgres_authorization_code_source
            .insert(
                &mut *issue_transaction,
                NewAuthorizationCode {
                    code_hash: &hash_opaque_token(&code),
                    owner: &code_owner,
                    session_id,
                    consumed_request: &consumed_request,
                    valid_for_seconds: AUTHORIZATION_CODE_VALID_FOR_SECONDS,
                },
            )
            .await?;
        self.record_security_event
            .execute(
                &mut *issue_transaction,
                &NewSecurityEvent {
                    event_type: SecurityEventType::CodeIssued,
                    subject_ref: Some(code_owner.security_ref),
                    client_ip: request_context.client_ip,
                    user_agent: request_context.user_agent.clone(),
                    details: SecurityEventDetails::default()
                        .with_text("client_id", &consumed_request.client_id)?,
                },
            )
            .await?;
        issue_transaction.commit().await?;
        Ok(Some(IssuedAuthorizationCode {
            code,
            client_id: consumed_request.client_id,
            redirect_uri: consumed_request.redirect_uri,
            state: consumed_request.state,
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use sqlx::PgPool;

    use super::*;
    use crate::features::authorization_requests::actions::create_authorization_request::CreateAuthorizationRequest;
    use crate::features::authorization_requests::entities::authorization_request::NewAuthorizationRequest;
    use crate::features::client_grants::actions::record_client_grant::tests::{
        seed_client, seed_user,
    };
    use crate::features::sessions::actions::create_session::CreateSession;
    use crate::features::sessions::entities::presented_session::PresentedSession;

    pub(crate) const CODE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    pub(crate) async fn seed_request(db_pool: &PgPool, client_id: &str) -> Uuid {
        CreateAuthorizationRequest::new()
            .execute(
                db_pool,
                &NewAuthorizationRequest {
                    client_id: client_id.to_owned(),
                    redirect_uri: String::from("https://dai-bx.vercel.app/backend/auth/callback"),
                    state: String::from("state-123"),
                    nonce: String::from("nonce-456"),
                    code_challenge: String::from(CODE_CHALLENGE),
                },
            )
            .await
            .expect("creating the request should succeed")
    }

    pub(crate) async fn seed_session(db_pool: &PgPool, user_id: Uuid) -> Uuid {
        let mut connection = db_pool.acquire().await.expect("a connection");
        CreateSession::new()
            .execute(
                &mut connection,
                user_id,
                &RequestContext::default(),
                &PresentedSession::default(),
            )
            .await
            .expect("creating the session should succeed")
            .session_id
    }

    async fn code_rows(db_pool: &PgPool) -> Vec<(Vec<u8>, String, Uuid, Uuid, String, bool)> {
        sqlx::query_as(
            "SELECT authorization_codes.code_hash, authorization_codes.client_id, authorization_codes.user_id,
                    authorization_codes.accounts_session_id, authorization_codes.nonce,
                    authorization_codes.auth_time = accounts_sessions.created_at
                      AND authorization_codes.expires_at BETWEEN now() + interval '59 seconds' AND now() + interval '60 seconds'
             FROM accounts.authorization_codes
             JOIN accounts.accounts_sessions ON accounts_sessions.id = authorization_codes.accounts_session_id",
        )
        .fetch_all(db_pool)
        .await
        .expect("listing codes should succeed")
    }

    #[sqlx::test]
    async fn issues_a_hashed_one_minute_code_and_spends_the_request(db_pool: PgPool) {
        seed_client(&db_pool, "daibx", "DaiBX").await;
        let user_id = seed_user(&db_pool, "person@example.com").await;
        let session_id = seed_session(&db_pool, user_id).await;
        let request_id = seed_request(&db_pool, "daibx").await;

        let issued_code = IssueAuthorizationCode::new(&db_pool)
            .execute(request_id, session_id, &RequestContext::default())
            .await
            .expect("issuing should run")
            .expect("the request and session are live");

        assert_eq!(issued_code.code.len(), 43);
        assert_eq!(issued_code.state, "state-123");
        assert_eq!(
            issued_code.redirect_uri,
            "https://dai-bx.vercel.app/backend/auth/callback"
        );
        assert_eq!(
            code_rows(&db_pool).await,
            vec![(
                hash_opaque_token(&issued_code.code).to_vec(),
                String::from("daibx"),
                user_id,
                session_id,
                String::from("nonce-456"),
                true,
            )]
        );
        let again = IssueAuthorizationCode::new(&db_pool)
            .execute(request_id, session_id, &RequestContext::default())
            .await
            .expect("issuing should run");
        assert!(again.is_none(), "a request gives one code");
    }

    #[sqlx::test]
    async fn issues_nothing_for_an_expired_request_a_retired_app_or_an_ended_session(
        db_pool: PgPool,
    ) {
        seed_client(&db_pool, "daibx", "DaiBX").await;
        seed_client(&db_pool, "study-aid", "Study Aid").await;
        let user_id = seed_user(&db_pool, "person@example.com").await;
        let session_id = seed_session(&db_pool, user_id).await;
        let expired_request_id = seed_request(&db_pool, "daibx").await;
        sqlx::query(
            "UPDATE accounts.authorization_requests SET expires_at = now() - interval '1 second'",
        )
        .execute(&db_pool)
        .await
        .expect("expiring should succeed");
        let retired_request_id = seed_request(&db_pool, "study-aid").await;
        sqlx::query("UPDATE accounts.clients SET retired_at = now() WHERE id = 'study-aid'")
            .execute(&db_pool)
            .await
            .expect("retiring should succeed");
        let ended_session_id = seed_session(&db_pool, user_id).await;
        sqlx::query("UPDATE accounts.accounts_sessions SET revoked_at = now() WHERE id = $1")
            .bind(ended_session_id)
            .execute(&db_pool)
            .await
            .expect("ending should succeed");
        let live_request_id = seed_request(&db_pool, "daibx").await;

        for (request_id, tried_session_id) in [
            (expired_request_id, session_id),
            (retired_request_id, session_id),
            (live_request_id, ended_session_id),
        ] {
            let issued_code = IssueAuthorizationCode::new(&db_pool)
                .execute(request_id, tried_session_id, &RequestContext::default())
                .await
                .expect("issuing should run");
            assert!(issued_code.is_none());
        }
        assert!(code_rows(&db_pool).await.is_empty());
    }
}
